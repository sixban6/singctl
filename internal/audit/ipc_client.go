// 文件职责：实现 singctl-web 访问守护进程权威 Collector 的 Unix Socket 审计 IPC 客户端（长连接池、0ms 缺失快失败与语义错误透传）。
package audit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// IPCClient 通过复用长连接的 Unix Domain Socket 调用守护进程内托管的权威 audit.Collector。
type IPCClient struct {
	sockPath   string
	transport  *http.Transport
	httpClient *http.Client
}

// NewIPCClient 创建面向指定 Unix 套接字的池化审计 IPC 客户端。
func NewIPCClient(sockPath string) *IPCClient {
	path := cmp.Or(strings.TrimSpace(sockPath), DefaultIPCSocketPath())
	dialer := &net.Dialer{Timeout: ipcDialTimeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		},
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	return &IPCClient{
		sockPath:   path,
		transport:  tr,
		httpClient: &http.Client{Transport: tr, Timeout: ipcDefaultReqTimeout},
	}
}

// Close 释放长连接池中的空闲套接字连接。
func (c *IPCClient) Close() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func (c *IPCClient) doJSON(ctx context.Context, method, route string, reqBody, dst any) error {
	if c == nil || c.httpClient == nil || strings.TrimSpace(c.sockPath) == "" {
		return ErrIPCUnavailable
	}
	// 0ms 快路径（规则 05）：套接字不存在时零拨号延迟直接返回 ErrIPCUnavailable，由上层无缝降级。
	if _, err := os.Stat(c.sockPath); err != nil {
		return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("audit ipc marshal %s: %w", route, err)
		}
		body = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://audit.ipc"+route, body)
	if err != nil {
		return fmt.Errorf("audit ipc request %s: %w", route, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if dst == nil {
			return nil
		}
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			return fmt.Errorf("%w: decode %s: %v", ErrIPCUnavailable, route, err)
		}
		return nil
	}

	var errResp ipcErrorResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&errResp)
	msg := cmp.Or(strings.TrimSpace(errResp.Error), resp.Status)

	// 400（参数/业务校验错误）与 502（下游 Clash API 错误）属于语义错误，直接透传而不伪装成 IPC 不可用。
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusBadGateway {
		return errors.New(msg)
	}
	return fmt.Errorf("%w: status %d: %s", ErrIPCUnavailable, resp.StatusCode, msg)
}

func (c *IPCClient) Health(ctx context.Context) error {
	var resp ipcHealthResponse
	if err := c.doJSON(ctx, http.MethodGet, ipcRouteHealth, nil, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%w: unhealthy", ErrIPCUnavailable)
	}
	return nil
}

func (c *IPCClient) Collect(ctx context.Context, opts CollectOptions) (*Report, error) {
	var rep Report
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteCollect, ipcCollectRequest{Options: opts}, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

func (c *IPCClient) BuildHouseProfileOverview(ctx context.Context, rng DeviceProfileRange) (*HouseProfileOverview, error) {
	var ov HouseProfileOverview
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteProfileOverview, ipcProfileOverviewRequest{Range: rng}, &ov); err != nil {
		return nil, err
	}
	return &ov, nil
}

func (c *IPCClient) BuildDeviceProfile(ctx context.Context, deviceIP string, rng DeviceProfileRange) (*DeviceProfileReport, error) {
	var prof DeviceProfileReport
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteProfileDevice, ipcProfileDeviceRequest{DeviceIP: deviceIP, Range: rng}, &prof); err != nil {
		return nil, err
	}
	return &prof, nil
}

func (c *IPCClient) ClearDeviceProfile(ctx context.Context, deviceIP string) (bool, error) {
	var resp ipcProfileClearResponse
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteProfileClear, ipcProfileClearRequest{DeviceIP: deviceIP}, &resp); err != nil {
		return false, err
	}
	return resp.Cleared, nil
}

func (c *IPCClient) MergeDeviceIdentities(ctx context.Context, primaryIP, aliasIP string) error {
	return c.doJSON(ctx, http.MethodPost, ipcRouteProfileMerge, ipcProfileMergeRequest{PrimaryIP: primaryIP, AliasIP: aliasIP}, nil)
}

func (c *IPCClient) SplitDeviceIdentities(ctx context.Context, ipA, ipB string) (bool, error) {
	var resp ipcProfileSplitResponse
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteProfileSplit, ipcProfileSplitRequest{IPA: ipA, IPB: ipB}, &resp); err != nil {
		return false, err
	}
	return resp.OK, nil
}

func (c *IPCClient) ReclassifyProfiles(ctx context.Context) (int, error) {
	var resp ipcProfileReclassifyResponse
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteProfileReclassify, nil, &resp); err != nil {
		return 0, err
	}
	return resp.Updated, nil
}

func (c *IPCClient) CloseConnections(ctx context.Context, req CloseConnectionsRequest) (CloseConnectionsResult, error) {
	var res CloseConnectionsResult
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteConnectionsClose, req, &res); err != nil {
		return CloseConnectionsResult{}, err
	}
	return res, nil
}

func (c *IPCClient) EvaluateIdentityDrift(ctx context.Context) (*IdentityDriftSnapshot, error) {
	var snap IdentityDriftSnapshot
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteDriftEvaluate, nil, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (c *IPCClient) CommitDriftPolicySync(ctx context.Context, applied []DriftPolicyPlannedGrant, consumed []IdentityPolicyRevocation) (bool, error) {
	var resp ipcDriftCommitResponse
	if err := c.doJSON(ctx, http.MethodPost, ipcRouteDriftCommit, ipcDriftCommitRequest{Applied: applied, Consumed: consumed}, &resp); err != nil {
		return false, err
	}
	return resp.Changed, nil
}

func (c *IPCClient) NotifyConfigReload(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, ipcRouteConfigReload, nil, nil)
}
