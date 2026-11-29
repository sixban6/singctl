package netdiag

import (
	"fmt"
	"slices"
	"strings"
)

type BackboneTag struct{ Tag, Carrier, Route, ASN, Notes string }
type backboneRule struct {
	patterns                 []string
	tag, carrier, route, asn string
}

var domesticBackboneRules = []backboneRule{
	{[]string{"59.43."}, "CN2 (59.43)", "中国电信", "CN2", "AS4809"},
	{[]string{"202.97."}, "163 (202.97)", "中国电信", "163", "AS4134"},
	{[]string{"218.105.", "210.51."}, "9929 (CU-Premium)", "中国联通", "9929", "AS9929"},
	{[]string{"219.158."}, "4837 (CU-169)", "中国联通", "4837", "AS4837"},
	{[]string{"223.120."}, "CMIN2 (223.120)", "中国移动", "CMIN2", "AS58807"},
	{[]string{"221.183.", "221.179.", "183.91.", "cmi.chinamobile"}, "CMI (AS9808)", "中国移动", "CMI", "AS9808"},
	{[]string{"10099", "cug.chinaunicom"}, "CUG (AS10099)", "中国联通", "10099", "AS10099"},
}
var transitHostRules = []backboneRule{
	{[]string{"ntt.net", "gin.ntt"}, "NTT", "国际中转", "NTT", "AS2914"},
	{[]string{"pccw", "btn.net"}, "PCCW", "国际中转", "PCCW", "AS3491"},
	{[]string{"telia", "arelion"}, "Arelion/Telia", "国际中转", "Arelion", "AS1299"},
	{[]string{"he.net", "hurricane"}, "HE", "国际中转", "HE", "AS6939"},
	{[]string{"cogentco.com"}, "Cogent", "国际中转", "Cogent", "AS174"},
	{[]string{"tatacommunications"}, "Tata", "国际中转", "Tata", "AS6453"},
	{[]string{"softbank"}, "Softbank (软银)", "日本直连", "Softbank", "AS17676"},
	{[]string{"iij.net"}, "IIJ", "日本直连", "IIJ", "AS2497"},
	{[]string{"level3", "lumen"}, "Lumen", "国际中转", "Lumen", "AS3356"},
}

func InspectHop(ip, host string) (tag string, carrier string, route string, asn string) {
	cleanIP, lowerHost := strings.TrimSpace(ip), strings.ToLower(host)
	for _, r := range domesticBackboneRules {
		for _, p := range r.patterns {
			if strings.HasPrefix(cleanIP, p) || strings.Contains(lowerHost, p) {
				return r.tag, r.carrier, r.route, r.asn
			}
		}
	}
	for _, r := range transitHostRules {
		for _, p := range r.patterns {
			if strings.Contains(lowerHost, p) {
				return r.tag, r.carrier, r.route, r.asn
			}
		}
	}
	return "", "", "", ""
}

var transitTags = []string{"NTT", "PCCW", "Arelion/Telia", "HE", "Cogent", "Softbank (软银)", "IIJ"}

func ClassifyRoute(hops []HopInfo) (identified string, routeType string, details string) {
	routes := map[string]bool{}
	var overseas []string
	for _, hop := range hops {
		if hop.IP == "" || hop.IP == "*" {
			continue
		}
		tag, _, route, _ := InspectHop(hop.IP, hop.Host)
		if route != "" {
			routes[route] = true
		}
		if slices.Contains(transitTags, tag) {
			overseas = append(overseas, tag)
		}
	}
	for _, r := range []struct {
		ok                 bool
		desc, code, detail string
	}{
		{routes["CN2"] && !routes["163"], "电信 CN2 GIA (AS4809 精品骨干网)", "CN2_GIA", "全程途经 59.43.*.* 节点，无 202.97 拥堵骨干跳点，晚高峰稳定性极高"},
		{routes["CN2"] && routes["163"], "电信 CN2 GT (AS4809 半程优化)", "CN2_GT", "国内省级节点走 163 (202.97)，国际出海口接入 CN2 (59.43)，晚高峰表现居中"},
		{routes["163"], "电信 163 传统骨干网 (AS4134)", "163", "全程途经 202.97.*.*，晚高峰国际出口拥堵严重，丢包率较高"},
		{routes["10099"], "联通 CUG 10099 / 9929 (政企精品网)", "CU9929", "途经 AS10099/AS9929 精品出口，晚高峰极其平稳，媲美 CN2 GIA"},
		{routes["9929"], "联通 9929 A网 (AS9929 CU-Premium)", "CU9929", "途经 218.105/210.51 节点，专线级品质，晚高峰极度稳定"},
		{routes["4837"], "联通 169 普通骨干网 (AS4837)", "CU4837", "途经 219.158.*.*，容量大性价比高，晚高峰中等负载"},
		{routes["CMIN2"], "移动 CMIN2 (AS58807 精品骨干网)", "CMIN2", "途经 223.120.*.*，移动高端精品线路，晚高峰极速稳定"},
		{routes["CMI"], "移动 CMI (AS9808 国际骨干网)", "CMI", "途经 221.183/221.179，亚太地区（港/新/日）直连极佳，欧美一般"},
	} {
		if r.ok {
			return r.desc, r.code, r.detail
		}
	}
	if len(overseas) > 0 {
		return fmt.Sprintf("国际转接 / 直连 (%s)", overseas[0]), "TIER1", fmt.Sprintf("出境后经由 %s 骨干网传输，受国际互联及本地运营商出口影响", overseas[0])
	}
	return "普通国际互联线路", "UNKNOWN", "未检测到典型的三网精品骨干跳点，走普通公网 BGP 互联"
}
