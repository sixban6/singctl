// 文件职责：校验 Cloudflare Token 活性探测、记录巡检与 <tag>.cdn.<zone> 空闲子域名自动分配逻辑。
package fleet_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"singctl/internal/fleet"
)

func TestCloudflareDNSClient_VerifyToken_And_SuggestFreeSubdomain(t *testing.T) {
	var recordsByName map[string][]fleet.CFDNSRecord
	recordsByName = map[string][]fleet.CFDNSRecord{
		"los.cdn.example.com": {
			{ID: "rec-other", Type: "A", Name: "los.cdn.example.com", Content: "198.51.100.99", Proxied: false},
		},
	}

	var tokenActive bool = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			if !tokenActive {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"tok-1","status":"active"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
			name := r.URL.Query().Get("name")
			recs := recordsByName[name]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  recs,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cf := &fleet.CloudflareDNSClient{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	}

	// 1. VerifyToken active vs inactive vs network error
	ok, msg := cf.VerifyToken(t.Context(), "cf-test-token-12345")
	if !ok || !strings.Contains(strings.ToLower(msg), "active") {
		t.Fatalf("expected active token verification, got ok=%v msg=%q", ok, msg)
	}
	tokenActive = false
	ok, msg = cf.VerifyToken(t.Context(), "bad-token")
	if ok || msg == "" {
		t.Fatalf("expected failed token verification, got ok=%v msg=%q", ok, msg)
	}
	tokenActive = true

	// 2. InspectDomainRecords
	recs, err := cf.InspectDomainRecords(t.Context(), "cf-test-token-12345", "z1", "los.cdn.example.com")
	if err != nil || len(recs) != 1 || recs[0].Content != "198.51.100.99" {
		t.Fatalf("InspectDomainRecords unexpected: recs=%+v err=%v", recs, err)
	}

	// 3. SuggestFreeSubdomain skips los.cdn.example.com (pointed to 198.51.100.99) -> picks los1.cdn.example.com
	cand, alreadyMatches, err := cf.SuggestFreeSubdomain(t.Context(), "cf-test-token-12345", "z1", "example.com", "los", "203.0.113.10")
	if err != nil {
		t.Fatalf("SuggestFreeSubdomain failed: %v", err)
	}
	if cand != "los1.cdn.example.com" || alreadyMatches {
		t.Fatalf("expected los1.cdn.example.com (alreadyMatches=false), got %q already=%v", cand, alreadyMatches)
	}

	// 4. When los.cdn.example.com already points to our VPS IP, reuse it directly (alreadyMatches=true)
	recordsByName["los.cdn.example.com"] = []fleet.CFDNSRecord{
		{ID: "rec-self", Type: "A", Name: "los.cdn.example.com", Content: "203.0.113.10", Proxied: false},
	}
	cand, alreadyMatches, err = cf.SuggestFreeSubdomain(t.Context(), "cf-test-token-12345", "z1", "example.com", "los", "203.0.113.10")
	if err != nil {
		t.Fatalf("SuggestFreeSubdomain reuse failed: %v", err)
	}
	if cand != "los.cdn.example.com" || !alreadyMatches {
		t.Fatalf("expected los.cdn.example.com (alreadyMatches=true), got %q already=%v", cand, alreadyMatches)
	}

	// 5. Free primary domain when no conflict exists -> picks <label>.cdn.<zone>
	delete(recordsByName, "sg.cdn.example.com")
	cand, alreadyMatches, err = cf.SuggestFreeSubdomain(t.Context(), "cf-test-token-12345", "z1", "example.com", "sg", "203.0.113.10")
	if err != nil || cand != "sg.cdn.example.com" || alreadyMatches {
		t.Fatalf("expected free sg.cdn.example.com, got cand=%q already=%v err=%v", cand, alreadyMatches, err)
	}
}
