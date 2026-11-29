// 文件职责：提供保护用户隐私的省市运营商 EDNS Client Subnet (/24) 计算与全国三大运营商骨干 DNS 映射表。
package netx

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/execx"
)

const DefaultClientSubnet = "202.96.199.0/24"

var publicAnycastCIDRs = []string{
	"223.5.5.0/24", "223.6.6.0/24", "119.29.29.0/24", "119.28.28.0/24", "114.114.114.0/24", "114.114.115.0/24",
	"180.76.76.0/24", "180.184.1.0/24", "180.184.2.0/24", "1.2.4.0/24", "210.2.4.0/24", "117.50.10.0/24", "117.50.20.0/24",
	"8.8.8.0/24", "8.8.4.0/24", "1.1.1.0/24", "1.0.0.0/24", "9.9.9.0/24", "149.112.112.0/24",
	"208.67.222.0/24", "208.67.220.0/24", "94.140.14.0/24", "94.140.15.0/24",
}

func ipInAnyCIDR(ip net.IP, cidrs []string) bool {
	return slices.ContainsFunc(cidrs, func(c string) bool { _, n, err := net.ParseCIDR(c); return err == nil && n.Contains(ip) })
}

func IsPublicAnycastDNS(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	return ip != nil && ipInAnyCIDR(ip, publicAnycastCIDRs)
}

func ToIPv4Subnet24(ipStr string) string {
	if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.Mask(net.CIDRMask(24, 32)).String() + "/24"
		}
	}
	return ""
}

func ResolveClientSubnet(ctx context.Context, dnsServer string) string {
	if ip := net.ParseIP(strings.TrimSpace(dnsServer)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsUnspecified() && !ip4.IsMulticast() &&
			!IsPrivateIP(ip4.String()) && !isReservedLocalIPv4(ip4) && !IsPublicAnycastDNS(ip4.String()) {
			if sub := ToIPv4Subnet24(dnsServer); sub != "" {
				return sub
			}
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if r, c, i := detectDomesticCarrierRegion(probeCtx); r != "" || c != "" || i != "" {
		if sub := LookupRegionalISPSubnet(r, c, i); sub != "" {
			return sub
		}
	}
	return DefaultClientSubnet
}

func isReservedLocalIPv4(ip4 net.IP) bool {
	return ipInAnyCIDR(ip4, []string{"127.0.0.0/8", "169.254.0.0/16", "198.18.0.0/15", "100.64.0.0/10"})
}

type ispSubnets struct{ Telecom, Unicom, Mobile string }

const packedRegionalSubnets = "上海=202.96.209,210.22.70,211.136.112|浙江,杭州,温州=202.101.172,221.12.1,211.140.13|宁波=202.101.172,221.12.33,211.140.13|" +
	"江苏,南京,无锡=218.2.135,221.6.4,221.131.143|苏州=61.177.7,221.6.4,221.131.143|安徽,合肥=61.132.163,218.104.78,211.138.180|" +
	"福建,福州=218.85.157,218.104.128,211.138.151|厦门=218.85.152,218.104.128,211.138.151|江西,南昌=202.101.224,220.248.192,211.141.90|" +
	"山东,济南=219.146.1,202.102.128,211.137.191|青岛=219.146.0,202.102.128,211.137.191|广东,广州,东莞,佛山=202.96.128,210.21.196,211.136.192|" +
	"深圳=202.96.134,210.21.196,211.136.192|广西,南宁=202.103.224,221.7.128,211.138.240|海南,海口=202.100.192,221.11.132,211.138.164|" +
	"北京=219.141.136,202.106.0,221.130.33|天津=219.150.32,202.99.96,211.137.160|河北,石家庄=219.148.162,202.99.160,211.138.13|" +
	"山西,太原=219.149.194,202.99.192,211.138.106|内蒙古,呼和浩特=202.99.224,202.99.224,211.138.91|湖北,武汉=202.103.24,218.104.111,211.137.58|" +
	"湖南,长沙=222.246.129,58.20.127,211.142.210|河南,郑州=222.88.88,202.102.224,211.138.24|四川,成都=61.139.2,119.6.6,211.137.96|" +
	"重庆=61.128.128,221.5.203,218.201.4|云南,昆明=222.172.200,221.3.131,211.139.29|贵州,贵阳=202.98.192,221.13.28,211.139.5|" +
	"西藏,拉萨=202.98.224,221.13.65,211.139.73|陕西,西安=218.30.19,221.11.1,211.137.130|甘肃,兰州=202.100.64,221.7.34,218.203.160|" +
	"青海,西宁=202.100.128,221.207.58,211.138.75|宁夏,银川=222.75.152,221.199.13,218.203.123|新疆,乌鲁木齐=61.128.114,221.7.1,218.202.152|" +
	"辽宁,沈阳=219.148.204,202.96.64,211.137.32|大连=219.148.204,202.96.69,211.137.32|吉林,长春=219.149.6,202.98.0,211.137.241|黑龙江,哈尔滨=219.147.198,202.97.224,211.137.241"

const packedEngRegions = "shanghai=上海|zhejiang=浙江|hangzhou=杭州|ningbo=宁波|wenzhou=温州|jiangsu=江苏|nanjing=南京|suzhou=苏州|wuxi=无锡|anhui=安徽|hefei=合肥|" +
	"fujian=福建|fuzhou=福州|xiamen=厦门|jiangxi=江西|nanchang=南昌|shandong=山东|jinan=济南|qingdao=青岛|guangdong=广东|guangzhou=广州|shenzhen=深圳|dongguan=东莞|foshan=佛山|" +
	"guangxi=广西|nanning=南宁|hainan=海南|haikou=海口|beijing=北京|tianjin=天津|hebei=河北|shijiazhuang=石家庄|shanxi=山西|taiyuan=太原|inner mongolia=内蒙古|nei mongol=内蒙古|hohhot=呼和浩特|" +
	"hubei=湖北|wuhan=武汉|hunan=湖南|changsha=长沙|henan=河南|zhengzhou=郑州|sichuan=四川|chengdu=成都|chongqing=重庆|yunnan=云南|kunming=昆明|guizhou=贵州|guiyang=贵阳|" +
	"tibet=西藏|xizang=西藏|lhasa=拉萨|shaanxi=陕西|xi'an=西安|xian=西安|gansu=甘肃|lanzhou=兰州|qinghai=青海|xining=西宁|ningxia=宁夏|yinchuan=银川|xinjiang=新疆|urumqi=乌鲁木齐|" +
	"liaoning=辽宁|shenyang=沈阳|dalian=大连|jilin=吉林|changchun=长春|heilongjiang=黑龙江|harbin=哈尔滨"

var getRegionalTables = sync.OnceValues(func() (map[string]ispSubnets, map[string]string) {
	subs, eng := make(map[string]ispSubnets, 70), make(map[string]string, 75)
	for rec := range strings.SplitSeq(packedRegionalSubnets, "|") {
		if names, vals, ok := strings.Cut(rec, "="); ok {
			p := strings.Split(vals, ",")
			ent := ispSubnets{p[0] + ".0/24", p[1] + ".0/24", p[2] + ".0/24"}
			for n := range strings.SplitSeq(names, ",") {
				subs[n] = ent
			}
		}
	}
	for rec := range strings.SplitSeq(packedEngRegions, "|") {
		if k, v, ok := strings.Cut(rec, "="); ok {
			eng[k] = v
		}
	}
	return subs, eng
})

func LookupRegionalISPSubnet(region, city, isp string) string {
	table, engMap := getRegionalTables()
	lowerISP := strings.ToLower(isp)
	carrier := "telecom"
	if strings.Contains(lowerISP, "联通") || strings.Contains(lowerISP, "unicom") || strings.Contains(lowerISP, "cnc") || strings.Contains(lowerISP, "as4837") {
		carrier = "unicom"
	} else if strings.Contains(lowerISP, "移动") || strings.Contains(lowerISP, "铁通") || strings.Contains(lowerISP, "mobile") || strings.Contains(lowerISP, "cmcc") || strings.Contains(lowerISP, "as9808") {
		carrier = "mobile"
	}
	pick := func(e ispSubnets) string {
		if carrier == "unicom" && e.Unicom != "" {
			return e.Unicom
		}
		if carrier == "mobile" && e.Mobile != "" {
			return e.Mobile
		}
		if e.Telecom != "" {
			return e.Telecom
		}
		return DefaultClientSubnet
	}
	for _, raw := range []string{city, region} {
		cand := strings.TrimSpace(raw)
		if cand == "" {
			continue
		}
		lower := strings.ToLower(cand)
		for eng, zh := range engMap {
			if lower == eng || strings.Contains(lower, eng) {
				cand = zh
				break
			}
		}
		for _, suffix := range []string{"壮族自治区", "回族自治区", "维吾尔自治区", "自治区", "特别行政区", "省", "市"} {
			cand = strings.TrimSuffix(cand, suffix)
		}
		if e, ok := table[cand]; ok {
			return pick(e)
		}
		for k, e := range table {
			if strings.Contains(cand, k) || strings.Contains(k, cand) {
				return pick(e)
			}
		}
	}
	if carrier == "unicom" {
		return "202.106.0.0/24"
	}
	if carrier == "mobile" {
		return "211.136.112.0/24"
	}
	return DefaultClientSubnet
}

func detectDomesticCarrierRegion(ctx context.Context) (region, city, isp string) {
	if r, c, i := ParseIPIPNetOutput(httpGetText(ctx, "http://myip.ipip.net", 1500*time.Millisecond)); r != "" || c != "" {
		return r, c, i
	}
	if body := httpGetText(ctx, "http://cip.cc", 1500*time.Millisecond); body != "" {
		for line := range strings.SplitSeq(body, "\n") {
			if key, val, ok := strings.Cut(line, ":"); ok {
				switch strings.TrimSpace(key) {
				case "地址":
					if fields := strings.Fields(val); len(fields) >= 2 {
						region = fields[1]
						if len(fields) >= 3 {
							city = fields[2]
						}
					}
				case "运营商":
					isp = strings.TrimSpace(val)
				}
			}
		}
		if region != "" || city != "" {
			return region, city, isp
		}
	}
	if ip := strings.TrimSpace(httpGetText(ctx, "http://members.3322.org/dyndns/getip", 1200*time.Millisecond)); net.ParseIP(ip) != nil {
		raw := httpGetText(ctx, fmt.Sprintf("http://ip-api.com/json/%s?lang=zh-CN&fields=status,regionName,city,isp", ip), 1500*time.Millisecond)
		var resp struct{ Status, RegionName, City, ISP string }
		if raw != "" && json.Unmarshal([]byte(raw), &resp) == nil && resp.Status == "success" {
			return resp.RegionName, resp.City, resp.ISP
		}
	}
	return "", "", ""
}

func ParseIPIPNetOutput(body string) (region, city, isp string) {
	idx := strings.Index(body, "来自于：")
	if idx < 0 {
		idx = strings.Index(body, "来自于:")
	}
	if idx < 0 {
		return "", "", ""
	}
	fields := strings.Fields(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(body[idx:]), "来自于："), "来自于:"))
	if len(fields) >= 2 {
		region = fields[1]
	}
	if len(fields) >= 3 {
		city, isp = fields[2], fields[2]
	}
	if len(fields) >= 4 {
		isp = fields[len(fields)-1]
	}
	return region, city, isp
}

func httpGetText(ctx context.Context, url string, timeout time.Duration) string {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil); err == nil {
		req.Header.Set("User-Agent", "curl/8.0.0")
		if resp, err := (&http.Client{Timeout: timeout}).Do(req); err == nil {
			defer resp.Body.Close()
			if b, err := io.ReadAll(io.LimitReader(resp.Body, 4096)); err == nil && len(b) > 0 {
				return string(b)
			}
		}
	}
	if _, err := exec.LookPath("curl"); err == nil {
		if out, err := execx.Output(reqCtx, timeout, "curl", "-s", "-H", "User-Agent: curl/8.0.0", "--max-time", "2", url); err == nil && len(out) > 0 {
			return string(out)
		}
	}
	return ""
}
