// 文件职责：实现 singctl dm 托管的 Unix Domain Socket 审计 IPC 服务端（0600 权限、陈旧套接字恢复、防抢占与有界停机）。
package audit

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/config"
)

// IPCServer 在守护进程内通过 Unix Domain Socket 对外暴露权威 Collector 能力，避免跨进程重复持有大内存状态。
type IPCServer struct {
	sockPath       string
	collector      *Collector
	cfgProvider    func() *config.Config
	onReloadConfig func()

	mu         sync.Mutex
	listener   net.Listener
	httpSrv    *http.Server
	serveDone  chan struct{}
	stopAfter  func() bool
	ownsSocket bool
	running    atomic.Bool
}

// NewIPCServer 使用显式依赖注入构造审计 IPC 服务端（不传输配置密钥，通过 cfgProvider 本地读取配置）。
func NewIPCServer(sockPath string, collector *Collector, cfgProvider func() *config.Config, onReloadConfig func()) *IPCServer {
	return &IPCServer{
		sockPath:       cmp.Or(strings.TrimSpace(sockPath), DefaultIPCSocketPath()),
		collector:      collector,
		cfgProvider:    cfgProvider,
		onReloadConfig: onReloadConfig,
	}
}

// Running 返回当前 IPC 服务端是否处于活跃监听状态。
func (s *IPCServer) Running() bool {
	return s != nil && s.running.Load()
}

// SocketPath 返回该服务端绑定的 Unix 套接字路径。
func (s *IPCServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.sockPath
}

func (s *IPCServer) currentConfig() *config.Config {
	if s != nil && s.cfgProvider != nil {
		if cfg := s.cfgProvider(); cfg != nil {
			return cfg
		}
	}
	return &config.Config{}
}

// Start 校验并回收陈旧套接字（绝不抢占活跃套接字），监听 0600 Unix Socket 并启动请求服务。
func (s *IPCServer) Start(ctx context.Context) error {
	if s == nil {
		return errors.New("audit ipc: nil server")
	}
	if s.collector == nil {
		return errors.New("audit ipc: nil collector")
	}
	if strings.TrimSpace(s.sockPath) == "" {
		return errors.New("audit ipc: empty socket path")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	s.mu.Lock()
	if s.running.Load() {
		s.mu.Unlock()
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(s.sockPath), 0700); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("audit ipc: mkdir parent: %w", err)
	}
	if err := prepareSocketPath(ctx, s.sockPath); err != nil {
		s.mu.Unlock()
		return err
	}

	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("audit ipc: listen unix %s: %w", s.sockPath, err)
	}
	if uln, ok := ln.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(s.sockPath, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.sockPath)
		s.mu.Unlock()
		return fmt.Errorf("audit ipc: chmod 0600 %s: %w", s.sockPath, err)
	}

	srv := &http.Server{
		Handler:           s.buildMux(),
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	done := make(chan struct{})
	s.listener = ln
	s.httpSrv = srv
	s.serveDone = done
	s.ownsSocket = true
	s.running.Store(true)
	if ctx != nil {
		s.stopAfter = context.AfterFunc(ctx, func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), ipcDefaultCloseTimeout)
			defer cancel()
			_ = s.Close(shutCtx)
		})
	}
	s.mu.Unlock()

	go func() {
		defer func() {
			s.running.Store(false)
			close(done)
		}()
		_ = srv.Serve(ln)
	}()
	return nil
}

func prepareSocketPath(ctx context.Context, sockPath string) error {
	fi, err := os.Lstat(sockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("audit ipc: stat %s: %w", sockPath, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("audit ipc: path %s exists and is not a unix socket", sockPath)
	}
	probeBase := context.Background()
	if ctx != nil && ctx.Err() == nil {
		probeBase = ctx
	}
	probeCtx, cancel := context.WithTimeout(probeBase, ipcDialTimeout)
	defer cancel()
	conn, dialErr := (&net.Dialer{Timeout: ipcDialTimeout}).DialContext(probeCtx, "unix", sockPath)
	if dialErr == nil {
		_ = conn.Close()
		return ErrIPCAlreadyRunning
	}
	if rmErr := os.Remove(sockPath); rmErr != nil && !os.IsNotExist(rmErr) {
		return fmt.Errorf("audit ipc: remove stale socket %s: %w", sockPath, rmErr)
	}
	return nil
}

// Close 优雅停止 IPC HTTP 服务并在确认由当前实例创建时清理套接字文件（幂等、并发安全）。
func (s *IPCServer) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.listener
	done := s.serveDone
	owns := s.ownsSocket
	stopAfter := s.stopAfter
	s.httpSrv, s.listener, s.serveDone, s.ownsSocket, s.stopAfter = nil, nil, nil, false, nil
	s.running.Store(false)
	s.mu.Unlock()

	if stopAfter != nil {
		stopAfter()
	}
	var shutErr error
	if srv != nil {
		shutCtx := ctx
		var cancel context.CancelFunc
		if shutCtx == nil {
			shutCtx, cancel = context.WithTimeout(context.Background(), ipcDefaultCloseTimeout)
			defer cancel()
		}
		if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			shutErr = err
			_ = srv.Close()
		}
	} else if ln != nil {
		_ = ln.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(ipcDefaultCloseTimeout):
		}
	}
	if owns && s.sockPath != "" {
		_ = os.Remove(s.sockPath)
	}
	return shutErr
}

func (s *IPCServer) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ipcRouteHealth, func(w http.ResponseWriter, _ *http.Request) {
		writeIPCJSON(w, http.StatusOK, ipcHealthResponse{OK: true})
	})
	mux.HandleFunc("POST "+ipcRouteCollect, s.handleCollect)
	mux.HandleFunc("POST "+ipcRouteProfileOverview, s.handleProfileOverview)
	mux.HandleFunc("POST "+ipcRouteProfileDevice, s.handleProfileDevice)
	mux.HandleFunc("POST "+ipcRouteProfileClear, s.handleProfileClear)
	mux.HandleFunc("POST "+ipcRouteProfileMerge, s.handleProfileMerge)
	mux.HandleFunc("POST "+ipcRouteProfileSplit, s.handleProfileSplit)
	mux.HandleFunc("POST "+ipcRouteProfileReclassify, s.handleProfileReclassify)
	mux.HandleFunc("POST "+ipcRouteConnectionsClose, s.handleConnectionsClose)
	mux.HandleFunc("POST "+ipcRouteDriftEvaluate, s.handleDriftEvaluate)
	mux.HandleFunc("POST "+ipcRouteDriftCommit, s.handleDriftCommit)
	mux.HandleFunc("POST "+ipcRouteConfigReload, s.handleConfigReload)
	return mux
}

func decodeIPCBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if dst == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, ipcMaxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		writeIPCError(w, http.StatusBadRequest, "invalid json payload: "+err.Error())
		return false
	}
	return true
}

func writeIPCJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeIPCError(w http.ResponseWriter, status int, msg string) {
	writeIPCJSON(w, status, ipcErrorResponse{Error: msg})
}

func (s *IPCServer) handleCollect(w http.ResponseWriter, r *http.Request) {
	var req ipcCollectRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	rep := s.collector.CollectWithConfig(r.Context(), s.currentConfig(), req.Options)
	writeIPCJSON(w, http.StatusOK, rep)
}

func (s *IPCServer) handleProfileOverview(w http.ResponseWriter, r *http.Request) {
	var req ipcProfileOverviewRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	ov := s.collector.BuildHouseProfileOverview(r.Context(), s.currentConfig(), req.Range)
	writeIPCJSON(w, http.StatusOK, ov)
}

func (s *IPCServer) handleProfileDevice(w http.ResponseWriter, r *http.Request) {
	var req ipcProfileDeviceRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	prof := s.collector.BuildDeviceProfile(r.Context(), s.currentConfig(), req.DeviceIP, req.Range)
	writeIPCJSON(w, http.StatusOK, prof)
}

func (s *IPCServer) handleProfileClear(w http.ResponseWriter, r *http.Request) {
	var req ipcProfileClearRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	cleared := s.collector.ClearDeviceProfile(req.DeviceIP)
	writeIPCJSON(w, http.StatusOK, ipcProfileClearResponse{Cleared: cleared})
}

func (s *IPCServer) handleProfileMerge(w http.ResponseWriter, r *http.Request) {
	var req ipcProfileMergeRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	if err := s.collector.MergeDeviceIdentities(req.PrimaryIP, req.AliasIP); err != nil {
		writeIPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeIPCJSON(w, http.StatusOK, ipcHealthResponse{OK: true})
}

func (s *IPCServer) handleProfileSplit(w http.ResponseWriter, r *http.Request) {
	var req ipcProfileSplitRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	ok := s.collector.SplitDeviceIdentities(req.IPA, req.IPB)
	writeIPCJSON(w, http.StatusOK, ipcProfileSplitResponse{OK: ok})
}

func (s *IPCServer) handleProfileReclassify(w http.ResponseWriter, _ *http.Request) {
	updated := s.collector.ReclassifyProfiles()
	writeIPCJSON(w, http.StatusOK, ipcProfileReclassifyResponse{Updated: updated})
}

func (s *IPCServer) handleConnectionsClose(w http.ResponseWriter, r *http.Request) {
	var req CloseConnectionsRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	res, err := s.collector.CloseConnections(r.Context(), req)
	if err != nil {
		writeIPCError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeIPCJSON(w, http.StatusOK, res)
}

func (s *IPCServer) handleDriftEvaluate(w http.ResponseWriter, _ *http.Request) {
	snap := s.collector.EvaluateIdentityDrift(s.currentConfig())
	writeIPCJSON(w, http.StatusOK, snap)
}

func (s *IPCServer) handleDriftCommit(w http.ResponseWriter, r *http.Request) {
	var req ipcDriftCommitRequest
	if !decodeIPCBody(w, r, &req) {
		return
	}
	changed := s.collector.CommitDriftPolicySync(req.Applied, req.Consumed)
	writeIPCJSON(w, http.StatusOK, ipcDriftCommitResponse{Changed: changed})
}

func (s *IPCServer) handleConfigReload(w http.ResponseWriter, _ *http.Request) {
	if s.onReloadConfig != nil {
		s.onReloadConfig()
	}
	s.collector.UpdateConfig(s.currentConfig())
	writeIPCJSON(w, http.StatusOK, ipcConfigReloadResponse{OK: true})
}
