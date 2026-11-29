// 文件职责：验证 httpx 零反射泛型 Handler、StatusError 状态码映射、MaxBytesReader 防 OOM 解码与 sync.Pool Gzip。
package httpx_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"singctl/internal/common/httpx"
)

func TestHandle_HandleBody_StatusErrors_MaxBytes_And_Gzip(t *testing.T) {
	type sampleReq struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	type sampleResp struct {
		Greeting string `json:"greeting"`
	}
	errByName := map[string]error{"unauth": httpx.Unauthorized("login required"), "forbid": httpx.Forbidden("denied"), "missing": httpx.NotFound("not found"), "conflict": httpx.Conflict("already exists"), "ratelimit": httpx.RateLimited("too many requests"), "badgw": httpx.BadGateway("upstream down"), "boom": httpx.Internal("internal error")}
	h := httpx.HandleBody(func(_ *http.Request, req sampleReq) (sampleResp, error) {
		if strings.TrimSpace(req.Name) == "" {
			return sampleResp{}, httpx.BadRequest("name is required")
		}
		if err, ok := errByName[req.Name]; ok {
			return sampleResp{}, err
		}
		return sampleResp{Greeting: "hi " + req.Name}, nil
	})
	for _, tc := range []struct {
		body, sub string
		code      int
	}{
		{`{"name":"alice","count":2}`, `"greeting":"hi alice"`, 200}, {``, `"error"`, 400}, {`{"name":`, `"error"`, 400}, {`{"name":"a"}{"extra":1}`, `"error"`, 400},
		{`{"name":""}`, `"name is required"`, 400}, {`{"name":"unauth"}`, `"login required"`, 401}, {`{"name":"forbid"}`, `"denied"`, 403}, {`{"name":"missing"}`, `"not found"`, 404},
		{`{"name":"conflict"}`, `"already exists"`, 409}, {`{"name":"ratelimit"}`, `"too many requests"`, 429}, {`{"name":"badgw"}`, `"upstream down"`, 502}, {`{"name":"boom"}`, `"internal error"`, 500},
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/api/test", strings.NewReader(tc.body)))
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.sub) {
			t.Fatalf("%s: code=%d body=%s", tc.body, rec.Code, rec.Body.String())
		}
	}
	_, errBig := httpx.DecodeJSON[sampleReq](httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/big", strings.NewReader(`{"name":"`+strings.Repeat("x", 2048)+`"}`)), 256, false)
	recEmpty, rootCause := httptest.NewRecorder(), errors.New("db offline")
	httpx.HandleBodyAllowEmpty(func(_ *http.Request, req sampleReq) (sampleResp, error) {
		return sampleResp{Greeting: "empty:" + req.Name}, nil
	})(recEmpty, httptest.NewRequest(http.MethodPost, "/api/opt", nil))
	largePayload := map[string]string{"blob": strings.Repeat("abcdef0123456789", 128)}
	req, rec := httptest.NewRequest(http.MethodGet, "/api/large", nil), httptest.NewRecorder()
	req.Header.Set("Accept-Encoding", "gzip")
	httpx.PoolGzip(httpx.Handle(func(*http.Request) (map[string]string, error) { return largePayload, nil }))(rec, req)
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	raw, _ := io.ReadAll(zr)
	_ = zr.Close()
	var decoded map[string]string
	if errBig == nil || recEmpty.Code != http.StatusOK || !strings.Contains(recEmpty.Body.String(), `"empty:"`) || !errors.Is(httpx.NewStatusError(http.StatusServiceUnavailable, "unavailable", rootCause), rootCause) ||
		rec.Header().Get("Content-Encoding") != "gzip" || err != nil || json.Unmarshal(raw, &decoded) != nil || decoded["blob"] != largePayload["blob"] {
		t.Fatal("maxBytes/StatusError/gzip failed")
	}
}
