// 文件职责：覆盖 sboption 子包的 Listable 双态编解码、未知字段无损 Round-Trip、空值/畸形输入防御与规则锚点定位测试。
package sboption_test

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/singbox/sboption"
)

func chk(t testing.TB, cond bool, msg string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(msg, args...)
	}
}

func TestListable_DualModeRoundTripAndBoundaries(t *testing.T) {
	t.Parallel()
	type sampleRule struct {
		RuleSet sboption.Listable[string] `json:"rule_set,omitzero"`
		Port    sboption.Listable[uint16] `json:"port,omitzero"`
	}
	for _, tc := range []struct {
		name, input, wantJSON string
		wantItems             []string
		wantPorts             []uint16
		wantErr               bool
	}{
		{"scalar", `{"rule_set":"geosite-hok","port":853}`, `{"rule_set":"geosite-hok","port":853}`, []string{"geosite-hok"}, []uint16{853}, false},
		{"single_arr", `{"rule_set":["geosite-apple"],"port":[443]}`, `{"rule_set":["geosite-apple"],"port":[443]}`, []string{"geosite-apple"}, []uint16{443}, false},
		{"multi_arr", `{"rule_set":["geosite-ad1","geosite-ad2"],"port":[443,853]}`, `{"rule_set":["geosite-ad1","geosite-ad2"],"port":[443,853]}`, []string{"geosite-ad1", "geosite-ad2"}, []uint16{443, 853}, false},
		{"empty", `{}`, `{}`, nil, nil, false}, {"null", `{"rule_set":null,"port":null}`, `{}`, nil, nil, false},
		{"overflow", `{"port":70000}`, "", nil, nil, true}, {"bad_type", `{"rule_set":{"bad":true}}`, "", nil, nil, true},
	} {
		var r sampleRule
		err := json.Unmarshal([]byte(tc.input), &r)
		chk(t, tc.wantErr == (err != nil), "%s: err=%v", tc.name, err)
		if tc.wantErr {
			continue
		}
		cloned := r.RuleSet.Clone()
		out, err := json.Marshal(r)
		chk(t, slices.Equal(r.RuleSet.Slice(), tc.wantItems) && slices.Equal(r.Port.Slice(), tc.wantPorts) && r.RuleSet.Len() == len(tc.wantItems) && r.RuleSet.IsEmpty() == (len(tc.wantItems) == 0) &&
			slices.Equal(cloned.Slice(), r.RuleSet.Slice()) && cloned.Scalar == r.RuleSet.Scalar && err == nil && string(out) == tc.wantJSON, "%s mismatch out=%s err=%v", tc.name, out, err)
	}
	b1, e1 := json.Marshal(sboption.ScalarOf("stun"))
	b2, e2 := json.Marshal(sboption.ListOf("a"))
	chk(t, e1 == nil && string(b1) == `"stun"` && e2 == nil && string(b2) == `["a"]` && sboption.ListOf[string]().IsZero(), "ScalarOf/ListOf")
}

func TestDocument_ZeroByteLossRoundTripAndConcurrency(t *testing.T) {
	t.Parallel()
	complexJSON := `{"ntp":{"enabled":true,"server":"time.apple.com","server_port":123},"certificate":{"store":"mozilla"},"log":{"disabled":false,"level":"warn","timestamp":true,"custom_log_field":"keep-me"},"dns":{"final":"dns_proxy","strategy":"prefer_ipv4","disable_cache":false,"reverse_mapping":true,"servers":[{"tag":"dns_proxy","type":"https","server":"1.1.1.1","detour":"#VPS","headers":{"X-Custom":"1"}}],"rules":[{"rule_set":"geosite-hok","client_subnet":"203.0.113.0/24","server":"dns_proxy","custom_dns_rule_flag":42}]},"inbounds":[{"type":"tun","tag":"tun-in","address":["198.18.0.1/30"],"auto_route":true}],"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["node-vr","#DC"],"interrupt_exist_connections":true},{"type":"vless","tag":"node-vr","server":"198.51.100.10","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","packet_encoding":"xudp","tls":{"enabled":true,"server_name":"example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"pub123","short_id":"a1b2"}}},{"type":"direct","tag":"#DC"}],"endpoints":[{"type":"tailscale","tag":"ts-ep","auth_key":"test-ep-key","accept_routes":true}],"http_clients":[{"tag":"hc-proxy","detour":"Proxy","connect_timeout":"5s"}],"services":[{"type":"api","listen":"127.0.0.1","secret":"test-sec","extra_svc":true}],"route":{"final":"Proxy","auto_detect_interface":true,"default_domain_resolver":{"server":"dns_proxy"},"custom_route_attr":"preserved","rule_set":[{"tag":"geosite-hok","type":"remote","format":"binary","url":"https://example.com/hok.srs","custom_rs_field":"rs-ok"}],"rules":[{"action":"sniff","timeout":"1s"},{"type":"logical","mode":"or","action":"hijack-dns","rules":[{"port":53},{"protocol":"dns"}]},{"action":"route","rule_set":"geosite-hok","outbound":"Proxy","inbound":["tun-in"]}]},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"test-sec","access_control_allow_private_network":true},"cache_file":{"enabled":true,"store_dns":true},"v2ray_api":{"listen":"127.0.0.1:10085"}}}`
	doc, err := sboption.ParseDocument([]byte(complexJSON))
	chk(t, err == nil, "ParseDocument: %v", err)
	doc.Log.Level = "error"
	outPretty, err := doc.MarshalPretty()
	var wantMap, gotMap map[string]any
	_ = json.Unmarshal([]byte(complexJSON), &wantMap)
	wantMap["log"].(map[string]any)["level"] = "error"
	chk(t, err == nil && json.Unmarshal([]byte(outPretty), &gotMap) == nil, "unmarshal")
	wb, _ := json.Marshal(wantMap)
	gb, _ := json.Marshal(gotMap)
	chk(t, string(wb) == string(gb), "lossless mismatch")
	emptyOut, e1 := sboption.ParseDocument([]byte(`{"outbounds":[]}`))
	c1, ec1 := emptyOut.MarshalCompact()
	noOut, e2 := sboption.ParseDocument([]byte(`{"inbounds":[{"type":"mixed"}]}`))
	c2, ec2 := noOut.MarshalCompact()
	_, eBad := sboption.ParseDocument([]byte(`{broken`))
	chk(t, e1 == nil && ec1 == nil && c1 == `{"outbounds":[]}` && e2 == nil && ec2 == nil && !strings.Contains(c2, "outbounds") && eBad != nil, "bounds")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if d, e := sboption.ParseDocument([]byte(complexJSON)); e != nil {
				t.Error(e)
			} else if _, e := d.MarshalPretty(); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
}

func TestRuleAnchors_And_AnswerInvertRoundTripClone(t *testing.T) {
	t.Parallel()
	privTrue := true
	routeRules := []sboption.RouteRule{
		{Action: "sniff"}, {Action: "hijack-dns", Port: sboption.ScalarOf[uint16](53)}, {IPIsPrivate: &privTrue, Outbound: "#DC"},
		{Action: "route", ClashMode: "global", Outbound: "Proxy"}, {Action: "route", RuleSet: sboption.ScalarOf("geosite-hok"), Outbound: "#Auto"},
		{Action: "reject", RuleSet: sboption.ListOf("geosite-ad1", "geosite-ad2")}, {Action: "route", RuleSet: sboption.ListOf("geosite-cn"), Outbound: "#DC"},
		{Action: "route", RuleSet: sboption.ListOf("geoip-cn", "geoip-private"), Outbound: "#DC"}, {Action: "route", Network: sboption.ScalarOf("udp"), PortRange: sboption.ListOf("1024:65535"), Outbound: "#DC"},
	}
	isDirect := func(out string) bool { return out == "#DC" || out == "direct" }
	dohC, dohD := []string{"223.5.5.5/32"}, []string{"dns.alidns.com"}
	dnsRules := []sboption.DNSRule{{ClashMode: "Direct", Server: "dns_local"}, {Server: "dns_tailscale", DomainSuffix: sboption.ListOf("ts.net")}, {DomainSuffix: sboption.ListOf("openai.com"), Server: "dns_proxy"}, {RuleSet: sboption.ScalarOf("geosite-cn"), Server: "dns_local"}}
	chk(t, sboption.IsSniffRouteRule(routeRules[0]) && sboption.IsHijackDNSRouteRule(routeRules[1]) && sboption.IsPrivateIPRouteRule(routeRules[2]) && sboption.IsAdBlockRouteRule(routeRules[5]) && sboption.IsRegionSplitRouteRule(routeRules[6]) &&
		sboption.DNSBypassRejectInsertIndex(routeRules) == 3 && sboption.BlockRouteInsertIndex(routeRules) == 4 && sboption.CustomRouteInsertIndex(routeRules) == 5 && sboption.TrafficRouteInsertIndex(routeRules) == 6 && sboption.STUNRejectInsertIndex(routeRules, isDirect) == 8 &&
		sboption.IsManagedSTUNRejectRouteRule(sboption.RouteRule{Action: "reject", Protocol: sboption.ScalarOf("stun")}) &&
		!sboption.IsManagedSTUNRejectRouteRule(sboption.RouteRule{Action: "reject", Protocol: sboption.ScalarOf("stun"), SourceIPCIDR: sboption.ListOf("192.0.2.10/32")}) &&
		sboption.IsManagedDNSBypassRejectRouteRule(sboption.RouteRule{Action: "reject", Port: sboption.ScalarOf[uint16](853)}, dohC, dohD) &&
		sboption.IsManagedDNSBypassRejectRouteRule(sboption.RouteRule{Action: "reject", IPCIDR: sboption.ListOf("223.5.5.5/32"), Port: sboption.ListOf[uint16](443, 853)}, dohC, dohD) &&
		!sboption.IsManagedDNSBypassRejectRouteRule(sboption.RouteRule{Action: "reject", Port: sboption.ScalarOf[uint16](853), SourceIPCIDR: sboption.ListOf("192.0.2.10/32")}, dohC, dohD) &&
		sboption.IsManagedIPv6RejectRouteRule(sboption.RouteRule{Type: "logical", Mode: "and", Action: "reject", Rules: []sboption.RouteRule{{DomainSuffix: sboption.ListOf("openai.com")}, {IPCIDR: sboption.ListOf("::/0")}}}) &&
		sboption.CustomDNSInsertIndex(dnsRules) == 2 && sboption.TrafficDNSInsertIndex(dnsRules) == 3 && sboption.BeforeGeositeCNDNSInsertIndex(dnsRules) == 3, "anchors/predicates")
	var dr, scalarDR sboption.DNSRule
	var rr sboption.RouteRule
	chk(t, json.Unmarshal([]byte(`{"domain":["nas.example.com"],"action":"predefined","rcode":"NOERROR","answer":["nas.example.com. 60 IN A 192.0.2.10"],"invert":true}`), &dr) == nil, "DNSRule")
	drClone := dr.Clone()
	drClone.Answer.Items[0], *drClone.Invert = "mutated", false
	b, e1 := json.Marshal(dr)
	_ = json.Unmarshal([]byte(`{"action":"predefined","rcode":"NOERROR","answer":"nas.example.com. 60 IN A 192.0.2.10"}`), &scalarDR)
	bs, e2 := json.Marshal(scalarDR)
	_ = json.Unmarshal([]byte(`{"type":"logical","mode":"and","rules":[{"rule_set":["geosite-ad1"]},{"domain_suffix":["ok.example.com"],"invert":true}],"action":"reject"}`), &rr)
	rrClone := rr.Clone()
	*rrClone.Rules[1].Invert = false
	chk(t, slices.Equal(dr.Answer.Slice(), []string{"nas.example.com. 60 IN A 192.0.2.10"}) && dr.Invert != nil && *dr.Invert && len(dr.Extra) == 0 &&
		dr.Answer.Items[0] == "nas.example.com. 60 IN A 192.0.2.10" && e1 == nil && strings.Contains(string(b), `"answer":["nas.example.com. 60 IN A 192.0.2.10"]`) && strings.Contains(string(b), `"invert":true`) &&
		e2 == nil && strings.Contains(string(bs), `"answer":"nas.example.com. 60 IN A 192.0.2.10"`) && len(rr.Rules) == 2 && *rr.Rules[1].Invert && len(rr.Rules[1].Extra) == 0 && sboption.IsAdBlockRouteRule(rr), "clone/marshal")
}
