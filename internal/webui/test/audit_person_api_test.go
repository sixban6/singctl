// 文件职责：覆盖手动同人多设备分组 WebUI API（GET/POST/DELETE /api/audit/profiles/persons 与 POST /api/audit/profiles/persons/link）的鉴权、校验、0600 持久化、缓存失效与并发安全契约。
package webui_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

type auditPersonsListResp struct {
	Persons []config.AuditPersonGroup `json:"persons"`
}

type auditPersonMutResp struct {
	OK      bool                      `json:"ok"`
	Person  config.AuditPersonGroup   `json:"person"`
	Persons []config.AuditPersonGroup `json:"persons"`
	Message string                    `json:"message"`
}

type auditPersonDelResp struct {
	OK      bool                      `json:"ok"`
	Removed bool                      `json:"removed"`
	Persons []config.AuditPersonGroup `json:"persons"`
	Message string                    `json:"message"`
}

func TestAuditPersonAPI_CRUDLinkValidationAndPersistence(t *testing.T) {
	t.Parallel()
	cfgPath := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "person-api-secret"
	})
	tk := srv.SessionToken()

	// 1. 鉴权门禁：未携带令牌全部拒绝 401
	for _, ep := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/audit/profiles/persons", ""},
		{http.MethodPost, "/api/audit/profiles/persons", `{"name":"Alice","deviceIps":["192.168.1.10","192.168.1.11"]}`},
		{http.MethodPost, "/api/audit/profiles/persons/link", `{"ipA":"192.168.1.10","ipB":"192.168.1.11"}`},
		{http.MethodDelete, "/api/audit/profiles/persons", `{"id":"p_missing"}`},
	} {
		mustCode(t, srv, ep.method, ep.path, ep.body, http.StatusUnauthorized)
	}

	// 2. 初始 GET 返回空数组而非 null
	rawInit := mustCode(t, srv, http.MethodGet, "/api/audit/profiles/persons", nil, http.StatusOK, tk).Body.String()
	chk(t, strings.Contains(rawInit, `"persons":[]`), "expected non-nil empty JSON array, got: "+rawInit)
	initResp := doJSON[auditPersonsListResp](t, srv, http.MethodGet, "/api/audit/profiles/persons", nil, tk)
	chk(t, len(initResp.Persons) == 0, initResp)

	// 3. POST /api/audit/profiles/persons 表驱动非法载荷拦截 (400)
	for _, badBody := range []string{
		`{not-json`,
		`{"name":"","deviceIps":["192.168.1.10","192.168.1.11"]}`,
		`{"name":"Bad\nName","deviceIps":["192.168.1.10","192.168.1.11"]}`,
		`{"name":"Single","deviceIps":["192.168.1.10"]}`,
		`{"name":"Dup","deviceIps":["192.168.1.10","192.168.1.10"]}`,
		`{"name":"CIDR","deviceIps":["192.168.1.0/24","192.168.1.11"]}`,
		`{"name":"Inject","deviceIps":["192.168.1.10;id","192.168.1.11"]}`,
		`{"id":"../bad","name":"BadID","deviceIps":["192.168.1.10","192.168.1.11"]}`,
	} {
		mustCode(t, srv, http.MethodPost, "/api/audit/profiles/persons", badBody, http.StatusBadRequest, tk)
	}

	// 4. POST /api/audit/profiles/persons 创建与 0600 落盘
	created := doJSON[auditPersonMutResp](t, srv, http.MethodPost, "/api/audit/profiles/persons",
		`{"name":"成员甲","deviceIps":["192.168.1.20","192.168.1.21"]}`, tk)
	chk(t, created.OK && strings.HasPrefix(created.Person.ID, "p_") && created.Person.Name == "成员甲", created)
	chk(t, slices.Equal(created.Person.DeviceIPs, []string{"192.168.1.20", "192.168.1.21"}), created.Person)
	chk(t, len(created.Persons) == 1 && created.Message != "", created)
	testkit.AssertPerm0600(t, cfgPath)
	diskCfg := loadCfg(t, cfgPath)
	chk(t, len(diskCfg.Audit.Persons) == 1 && diskCfg.Audit.Persons[0].ID == created.Person.ID, diskCfg.Audit.Persons)

	// 5. 按 ID 更新分组（改名 + 增设备）
	updated := doJSON[auditPersonMutResp](t, srv, http.MethodPost, "/api/audit/profiles/persons",
		`{"id":"`+created.Person.ID+`","name":"成员甲-全设备","deviceIps":["192.168.1.20","192.168.1.21","192.168.1.22"]}`, tk)
	chk(t, updated.OK && updated.Person.ID == created.Person.ID && updated.Person.Name == "成员甲-全设备" && len(updated.Person.DeviceIPs) == 3, updated)

	// 6. POST /api/audit/profiles/persons/link 非法参数拦截 (400)
	for _, badLink := range []string{
		`{"ipA":"192.168.1.30","ipB":"192.168.1.30"}`,
		`{"ipA":"bad-ip","ipB":"192.168.1.31"}`,
		`{"ipA":"192.168.1.30","ipB":"192.168.1.0/24"}`,
		`{"ipA":"192.168.1.30","ipB":"192.168.1.31","name":"bad\x00name"}`,
	} {
		mustCode(t, srv, http.MethodPost, "/api/audit/profiles/persons/link", badLink, http.StatusBadRequest, tk)
	}

	// 7. POST /api/audit/profiles/persons/link 一键新建 + 归并已有分组
	linked := doJSON[auditPersonMutResp](t, srv, http.MethodPost, "/api/audit/profiles/persons/link",
		`{"ipA":"192.168.1.30","ipB":"192.168.1.31"}`, tk)
	chk(t, linked.OK && linked.Person.Name == "成员 1" && len(linked.Persons) == 2, linked)
	testkit.AssertPerm0600(t, cfgPath)

	// 将 .32 并入 .30 所在分组并改名
	joined := doJSON[auditPersonMutResp](t, srv, http.MethodPost, "/api/audit/profiles/persons/link",
		`{"ipA":"192.168.1.30","ipB":"192.168.1.32","name":"成员乙"}`, tk)
	chk(t, joined.OK && joined.Person.ID == linked.Person.ID && joined.Person.Name == "成员乙" && len(joined.Person.DeviceIPs) == 3, joined)

	// GET 验证最新列表
	listed := doJSON[auditPersonsListResp](t, srv, http.MethodGet, "/api/audit/profiles/persons", nil, tk)
	chk(t, len(listed.Persons) == 2, listed)

	// 8. DELETE /api/audit/profiles/persons 参数校验 (400)
	for _, badDel := range []string{
		`{}`,
		`{"deviceIp":"not-an-ip"}`,
		`{"deviceIp":"192.168.1.30","associatedIps":["bad-ip"]}`,
	} {
		mustCode(t, srv, http.MethodDelete, "/api/audit/profiles/persons", badDel, http.StatusBadRequest, tk)
	}

	// 9. DELETE 按 deviceIp + associatedIps 解除归属（3 -> 2 保留；再解绑 2 -> 自动解散）
	unbind1 := doJSON[auditPersonDelResp](t, srv, http.MethodDelete, "/api/audit/profiles/persons",
		`{"deviceIp":"192.168.1.32","associatedIps":["192.168.1.39"]}`, tk)
	chk(t, unbind1.OK && unbind1.Removed && len(unbind1.Persons) == 2, unbind1)
	testkit.AssertPerm0600(t, cfgPath)

	unbind2 := doJSON[auditPersonDelResp](t, srv, http.MethodDelete, "/api/audit/profiles/persons",
		`{"deviceIp":"192.168.1.30"}`, tk)
	chk(t, unbind2.OK && unbind2.Removed && len(unbind2.Persons) == 1, unbind2)

	// 幂等解绑不存在设备 -> ok=true, removed=false
	unbindNoop := doJSON[auditPersonDelResp](t, srv, http.MethodDelete, "/api/audit/profiles/persons",
		`{"deviceIp":"192.168.1.99"}`, tk)
	chk(t, unbindNoop.OK && !unbindNoop.Removed && len(unbindNoop.Persons) == 1, unbindNoop)

	// 10. DELETE 按 ID 解散整个分组 + 幂等删除 + 磁盘清理校验
	delByID := doJSON[auditPersonDelResp](t, srv, http.MethodDelete, "/api/audit/profiles/persons",
		`{"id":"`+created.Person.ID+`"}`, tk)
	chk(t, delByID.OK && delByID.Removed && len(delByID.Persons) == 0, delByID)
	testkit.AssertPerm0600(t, cfgPath)

	delNoop := doJSON[auditPersonDelResp](t, srv, http.MethodDelete, "/api/audit/profiles/persons",
		`{"id":"`+created.Person.ID+`"}`, tk)
	chk(t, delNoop.OK && !delNoop.Removed && len(delNoop.Persons) == 0, delNoop)

	afterDisk := loadCfg(t, cfgPath)
	chk(t, len(afterDisk.Audit.Persons) == 0, afterDisk.Audit.Persons)
}

func TestAuditPersonAPI_CacheInvalidationAndConcurrency(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))

	tz := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 3, 20, 0, 0, 0, tz)
	sTS := now.Format(time.RFC3339)

	var connCalls atomic.Int32
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		connCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{"id": "c1", "upload": 4096, "download": 32768, "start": sTS, "chains": []string{"DIRECT"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.50", "destinationIP": "203.0.113.10", "destinationPort": "443", "host": "app.example.com"}},
				{"id": "c2", "upload": 4096, "download": 32768, "start": sTS, "chains": []string{"DIRECT"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.51", "destinationIP": "203.0.113.11", "destinationPort": "443", "host": "app.example.com"}},
			},
		})
	}))
	t.Cleanup(clashSrv.Close)

	col := audit.NewCollector(&config.Config{})
	col.SetEndpointsForTest([]string{clashSrv.URL}, "", filepath.Join(dir, "audit-state.json"))
	col.SetProfileHistoryPathForTest(filepath.Join(dir, "profile-history.json"), 64<<10)
	col.SetNowFuncForTest(func() time.Time { return now })

	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "person-cache-secret"
		o.AuditCollector = col
	})
	tk := srv.SessionToken()

	// 预热 /api/audit 缓存（第 2 次命中 1500ms SWR 缓存，不新增 clash 请求）
	mustCode(t, srv, http.MethodGet, "/api/audit", nil, http.StatusOK, tk)
	callsAfterFirst := connCalls.Load()
	mustCode(t, srv, http.MethodGet, "/api/audit", nil, http.StatusOK, tk)
	chk(t, connCalls.Load() == callsAfterFirst, "expected /api/audit cache hit before mutation")

	// 调用 POST /api/audit/profiles/persons/link 后必须失效审计与概览缓存
	doJSON[auditPersonMutResp](t, srv, http.MethodPost, "/api/audit/profiles/persons/link",
		`{"ipA":"192.168.1.50","ipB":"192.168.1.51","name":"并发测试成员"}`, tk)
	mustCode(t, srv, http.MethodGet, "/api/audit", nil, http.StatusOK, tk)
	chk(t, connCalls.Load() > callsAfterFirst, "expected audit cache invalidated after person link mutation")

	// 并发读写压测（在 -race 下验证 cfgMu 与 config.Store 零竞争）
	raceN(8, func(i int) {
		if i%2 == 0 {
			_ = testkit.DoWebUIReq(t, srv, http.MethodGet, "/api/audit/profiles/persons", nil, tk)
		} else {
			_ = testkit.DoWebUIReq(t, srv, http.MethodPost, "/api/audit/profiles/persons",
				`{"name":"并发成员","deviceIps":["192.168.1.50","192.168.1.51"]}`, tk)
		}
	})
}
