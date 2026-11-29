// 文件职责：覆盖 ipgeo 的国家映射、双通道批量解析回退、/24 网段共享、0600 持久化与并发竞态单测。
package ipgeo_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"singctl/internal/netdiag/ipgeo"
	"singctl/internal/testkit"
)

func TestCountryHelpersAndAddressGuards(t *testing.T) {
	for _, tc := range []struct{ code, want string }{{"US", "🇺🇸"}, {"jp", "🇯🇵"}, {"SG", "🇸🇬"}, {"", ""}, {"X", ""}, {"12", ""}, {"INVALID", ""}} {
		if got := ipgeo.CountryCodeToFlag(tc.code); got != tc.want {
			t.Errorf("CountryCodeToFlag(%q)=%q want %q", tc.code, got, tc.want)
		}
	}
	if ipgeo.FormatGeoLabel("US", "United States", "Los Angeles") != "美国 · Los Angeles" ||
		ipgeo.FormatGeoLabel("SG", "Singapore", "Singapore") != "新加坡" ||
		ipgeo.ComputeSubnetCIDR("198.51.100.42") != "198.51.100.0/24" ||
		ipgeo.ComputeSubnetCIDR("2001:db8:abcd:1234::1") != "2001:db8:abcd::/48" ||
		ipgeo.ComputeSubnetCIDR("not-an-ip") != "" {
		t.Fatal("FormatGeoLabel or ComputeSubnetCIDR mismatch")
	}
	if !ipgeo.IsPrivateOrLoopbackIP("127.0.0.1") || !ipgeo.IsPrivateOrLoopbackIP("192.168.1.1") || !ipgeo.IsPrivateOrLoopbackIP("invalid") ||
		!ipgeo.IsRFC5737DocumentationIP("192.0.2.1") || !ipgeo.IsRFC5737DocumentationIP("198.51.100.5") || !ipgeo.IsRFC5737DocumentationIP("203.0.113.9") {
		t.Fatal("IP range helpers mismatch")
	}
}

func TestResolver_BatchFallbackSubnetAnd0600Persistence(t *testing.T) {
	ipAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var queries []string
		_ = json.NewDecoder(r.Body).Decode(&queries)
		var out []map[string]string
		for _, q := range queries {
			if q == "8.8.8.8" {
				out = append(out, map[string]string{"status": "success", "query": "8.8.8.8", "country": "United States", "countryCode": "US", "city": "Mountain View", "isp": "Google LLC"})
			} else {
				out = append(out, map[string]string{"status": "fail", "query": q})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer ipAPISrv.Close()

	geoJSSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{"ip": "1.1.1.1", "country": "Australia", "country_code": "AU", "city": "Sydney", "organization_name": "Cloudflare"}})
	}))
	defer geoJSSrv.Close()

	cacheFile := filepath.Join(t.TempDir(), "geo_cache.json")
	r := ipgeo.NewResolver(cacheFile)
	r.HTTPClient, r.IPAPIBatchURL, r.GeoJSBatchURL = ipAPISrv.Client(), ipAPISrv.URL, geoJSSrv.URL

	if loop := r.Resolve("127.0.0.1"); loop.Country != "本地" || loop.Geo != "本地网络" {
		t.Fatalf("loopback geo: %+v", loop)
	}
	batch := r.ResolveBatch(t.Context(), []string{"8.8.8.8", "1.1.1.1", "10.0.0.1"})
	if batch["8.8.8.8"].CountryCode != "US" || batch["8.8.8.8"].Flag != "🇺🇸" || batch["1.1.1.1"].CountryCode != "AU" || batch["1.1.1.1"].ISP != "Cloudflare" || batch["10.0.0.1"].Country != "本地" {
		t.Fatalf("batch mismatch: %+v", batch)
	}
	if sub := r.ResolveCachedOrEnqueue([]string{"8.8.8.99"}); sub["8.8.8.99"].CountryCode != "US" {
		t.Fatalf("/24 subnet sharing failed: %+v", sub["8.8.8.99"])
	}

	r.Flush()
	testkit.AssertPerm0600(t, cacheFile)
	r2 := ipgeo.NewResolver(cacheFile)
	if got := r2.Resolve("1.1.1.1"); got.CountryCode != "AU" || r2.Revision() == 0 {
		t.Fatalf("reload failed: %+v rev=%d", got, r2.Revision())
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			r.SeedCountry(ip, "JP")
			_ = r.Resolve(ip)
			_ = r.ResolveCachedOrEnqueue([]string{ip, "203.0.113.10"})
			r.Flush()
		})
	}
	wg.Wait()
}
