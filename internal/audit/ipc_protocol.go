// 文件职责：定义 singctl dm 与 singctl-web 之间 Unix Domain Socket 审计 IPC 协议路由、错误哨兵与紧凑 JSON 载荷。
package audit

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

var (
	// ErrIPCUnavailable 表示 Unix Socket 审计服务未运行、套接字不存在或传输不可达，调用方可透明降级至本地 Collector。
	ErrIPCUnavailable = errors.New("audit ipc: unavailable")
	// ErrIPCAlreadyRunning 表示目标 Unix Socket 正由活跃实例占用，拒绝抢占或覆盖。
	ErrIPCAlreadyRunning = errors.New("audit ipc: socket already served by active instance")
)

const (
	ipcRouteHealth            = "/v1/health"
	ipcRouteCollect           = "/v1/collect"
	ipcRouteProfileOverview   = "/v1/profile/overview"
	ipcRouteProfileDevice     = "/v1/profile/device"
	ipcRouteProfileClear      = "/v1/profile/clear"
	ipcRouteProfileMerge      = "/v1/profile/merge"
	ipcRouteProfileSplit      = "/v1/profile/split"
	ipcRouteProfileReclassify = "/v1/profile/reclassify"
	ipcRouteConnectionsClose  = "/v1/connections/close"
	ipcRouteDriftEvaluate     = "/v1/drift/evaluate"
	ipcRouteDriftCommit       = "/v1/drift/commit"
	ipcRouteConfigReload      = "/v1/config/reload"

	ipcMaxRequestBodyBytes = 1 << 20
	ipcDialTimeout         = 150 * time.Millisecond
	ipcDefaultReqTimeout   = 8 * time.Second
	ipcDefaultCloseTimeout = 2 * time.Second
)

// DefaultIPCSocketPath 返回默认审计 IPC Unix 套接字路径（Linux 上位于 /tmp tmpfs，23 字节零闪存磨损且远低于 sun_path 上限）。
func DefaultIPCSocketPath() string {
	return filepath.Join(os.TempDir(), "singctl-audit.sock")
}

type ipcErrorResponse struct {
	Error string `json:"error"`
}

type ipcHealthResponse struct {
	OK bool `json:"ok"`
}

type ipcCollectRequest struct {
	Options CollectOptions `json:"options"`
}

type ipcProfileOverviewRequest struct {
	Range DeviceProfileRange `json:"range"`
}

type ipcProfileDeviceRequest struct {
	DeviceIP string             `json:"deviceIp"`
	Range    DeviceProfileRange `json:"range"`
}

type ipcProfileClearRequest struct {
	DeviceIP string `json:"deviceIp"`
}

type ipcProfileClearResponse struct {
	Cleared bool `json:"cleared"`
}

type ipcProfileMergeRequest struct {
	PrimaryIP string `json:"primaryIp"`
	AliasIP   string `json:"aliasIp"`
}

type ipcProfileSplitRequest struct {
	IPA string `json:"ipA"`
	IPB string `json:"ipB,omitempty"`
}

type ipcProfileSplitResponse struct {
	OK bool `json:"ok"`
}

type ipcProfileReclassifyResponse struct {
	Updated int `json:"updated"`
}

type ipcDriftCommitRequest struct {
	Applied  []DriftPolicyPlannedGrant  `json:"applied,omitempty"`
	Consumed []IdentityPolicyRevocation `json:"consumed,omitempty"`
}

type ipcDriftCommitResponse struct {
	Changed bool `json:"changed"`
}

type ipcConfigReloadResponse struct {
	OK bool `json:"ok"`
}
