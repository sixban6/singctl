// 文件职责：负责「局域网单设备禁止/允许走外网代理」规则向 sing-box 配置树 (*sboption.Document) 的路由+DNS 双层锚点编译与原地热同步。
package singbox

import (
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

// NormalizeDirectDeviceCIDRs 将局域网设备 IP 列表规范化为去重后的 /32 或 /128 CIDR 列表。
func NormalizeDirectDeviceCIDRs(rawIPs []string) []string {
	if len(rawIPs) == 0 {
		return nil
	}
	out, seen := make([]string, 0, len(rawIPs)), make(map[string]struct{}, len(rawIPs))
	for _, raw := range rawIPs {
		cidr := NormalizeSourceIPCIDR(raw)
		if cidr == "" {
			continue
		}
		if _, dup := seen[cidr]; !dup {
			seen[cidr], out = struct{}{}, append(out, cidr)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
func resolveDirectOutboundTagInDoc(doc *sboption.Document) string {
	if doc == nil {
		return "#DC"
	}
	for _, ob := range doc.Outbounds {
		if ob.Tag == "#DC" {
			return "#DC"
		}
	}
	for _, ob := range doc.Outbounds {
		if strings.EqualFold(strings.TrimSpace(ob.Type), "direct") && strings.TrimSpace(ob.Tag) != "" {
			return ob.Tag
		}
	}
	return "#DC"
}
func isManagedDirectDeviceRouteRule(r sboption.RouteRule) bool {
	act := strings.ToLower(strings.TrimSpace(r.Action))
	if (act != "" && act != "route") || (r.Outbound != "#DC" && !strings.EqualFold(strings.TrimSpace(r.Outbound), "direct")) || r.SourceIPCIDR.IsEmpty() {
		return false
	}
	return len(r.Extra) == 0 && r.Type == "" && r.Mode == "" && len(r.Rules) == 0 && r.ClashMode == "" &&
		r.Invert == nil && r.IPIsPrivate == nil && r.Network.IsEmpty() && r.Protocol.IsEmpty() &&
		r.Port.IsEmpty() && r.PortRange.IsEmpty() && r.RuleSet.IsEmpty() && r.Domain.IsEmpty() &&
		r.DomainSuffix.IsEmpty() && r.DomainKeyword.IsEmpty() && r.DomainRegex.IsEmpty() && r.IPCIDR.IsEmpty()
}
func isManagedDirectDeviceDNSRule(r sboption.DNSRule) bool {
	act := strings.ToLower(strings.TrimSpace(r.Action))
	if (act != "" && act != "route") || r.Server != "dns_local" || r.SourceIPCIDR.IsEmpty() {
		return false
	}
	return len(r.Extra) == 0 && r.Type == "" && r.Mode == "" && len(r.Rules) == 0 && r.ClashMode == "" &&
		r.ClientSubnet == "" && r.Rcode == "" && r.Answer.IsEmpty() && r.Strategy == "" &&
		r.Invert == nil && r.DisableCache == nil && r.RewriteTTL == nil && r.RuleSet.IsEmpty() &&
		r.Domain.IsEmpty() && r.DomainSuffix.IsEmpty() && r.DomainKeyword.IsEmpty() &&
		r.DomainRegex.IsEmpty() && r.QueryType.IsEmpty()
}

// ApplyDirectDevicesToDoc 在 sing-box 配置树中幂等同步受管「单设备全直连」路由与 DNS 规则。
func ApplyDirectDevicesToDoc(doc *sboption.Document, directDevices []string, platform string) bool {
	if doc == nil {
		return false
	}
	changed := false
	if doc.Route != nil && len(doc.Route.Rules) > 0 {
		if kept := slices.DeleteFunc(slices.Clone(doc.Route.Rules), isManagedDirectDeviceRouteRule); len(kept) != len(doc.Route.Rules) {
			doc.Route.Rules, changed = kept, true
		}
	}
	if doc.DNS != nil && len(doc.DNS.Rules) > 0 {
		if kept := slices.DeleteFunc(slices.Clone(doc.DNS.Rules), isManagedDirectDeviceDNSRule); len(kept) != len(doc.DNS.Rules) {
			doc.DNS.Rules, changed = kept, true
		}
	}
	if strings.EqualFold(strings.TrimSpace(platform), PlatformIOS) {
		return changed
	}
	cidrs := NormalizeDirectDeviceCIDRs(directDevices)
	if len(cidrs) == 0 {
		return changed
	}
	if doc.DNS != nil {
		doc.DNS.Rules = slices.Insert(doc.DNS.Rules, sboption.TrafficDNSInsertIndex(doc.DNS.Rules),
			sboption.DNSRule{Server: "dns_local", SourceIPCIDR: sboption.ListOf(cidrs...)})
	}
	if doc.Route == nil {
		doc.Route = &sboption.RouteOptions{}
	}
	doc.Route.Rules = slices.Insert(doc.Route.Rules, sboption.TrafficRouteInsertIndex(doc.Route.Rules),
		sboption.RouteRule{Action: "route", SourceIPCIDR: sboption.ListOf(cidrs...), Outbound: resolveDirectOutboundTagInDoc(doc)})
	return true
}

// SyncDirectDevicesInConfigJSON 在不重新拉取远程订阅的前提下，对现有 sing-box config.json 原地幂等更新单设备直连规则。
func SyncDirectDevicesInConfigJSON(rawJSON string, directDevices []string) (string, error) {
	out, _, err := patchDocumentJSON(rawJSON, marshalPretty, false, "failed to parse config.json", func(doc *sboption.Document) (bool, error) {
		ApplyDirectDevicesToDoc(doc, directDevices, "")
		return true, nil
	})
	return out, err
}
