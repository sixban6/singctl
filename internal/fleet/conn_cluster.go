// 文件职责：负责 Fleet 多节点连接快照 10s 单飞缓存、15s 失败负缓存、conn-ctl Base64 安全管道调用与全集群封禁/解封/白名单广播。
package fleet

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"singctl/internal/deploy"
)

const (
	connNodeCacheTTL    = 10 * time.Second
	connNodeErrCacheTTL = 15 * time.Second
)

type connNodeCacheEntry struct {
	snap      deploy.NodeConnectionsSnapshot
	err       error
	fetchedAt time.Time
	errUntil  time.Time
}

type ConnClusterOpItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

type ConnClusterCoordinator struct {
	mgr       *Manager
	Now       func() time.Time
	mu        sync.Mutex
	nodeCache map[string]connNodeCacheEntry
	inflight  map[string]*connFlight
}

type connFlight struct {
	done chan struct{}
	snap deploy.NodeConnectionsSnapshot
	err  error
}

func NewConnClusterCoordinator(mgr *Manager) *ConnClusterCoordinator {
	return &ConnClusterCoordinator{
		mgr:       mgr,
		nodeCache: make(map[string]connNodeCacheEntry),
		inflight:  make(map[string]*connFlight),
	}
}

func BuildRemoteConnCtlScript(subcommand string, payload any) (string, error) {
	switch subcommand {
	case "snapshot", "close-proxy", "kill-host", "ban", "unban", "whitelist":
	default:
		return "", fmt.Errorf("invalid conn-ctl subcommand: %q", subcommand)
	}
	var raw []byte
	if payload != nil {
		var err error
		if raw, err = json.Marshal(payload); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("set -e\nCONNCTL_B64='%s'\nprintf '%%s' \"$CONNCTL_B64\" | base64 -d | singctl --config /etc/singctl/singctl.yaml sr conn-ctl %s\n",
		base64.StdEncoding.EncodeToString(raw), subcommand), nil
}

func (c *ConnClusterCoordinator) runner() RunnerFunc {
	if c != nil && c.mgr != nil {
		return c.mgr.runner()
	}
	return DefaultSSHRunner
}

func (c *ConnClusterCoordinator) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *ConnClusterCoordinator) ListEnabledNodes() []Node {
	if c == nil || c.mgr == nil || c.mgr.Store == nil {
		return nil
	}
	all, err := c.mgr.Store.List()
	if err != nil {
		return nil
	}
	return selectFleetNodes(all, nil, true)
}

func (c *ConnClusterCoordinator) FindEnabledNode(id string) (Node, bool) {
	for _, n := range c.ListEnabledNodes() {
		if n.ID == id {
			return n, true
		}
	}
	return Node{}, false
}

func (c *ConnClusterCoordinator) InvalidateNode(id string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if id == "" || id == "all" {
		clear(c.nodeCache)
	} else {
		delete(c.nodeCache, id)
	}
	c.mu.Unlock()
}

func (c *ConnClusterCoordinator) GetNodeSnapshot(ctx context.Context, nodeID string, forceRefresh bool) (deploy.NodeConnectionsSnapshot, error) {
	if c == nil {
		return deploy.NodeConnectionsSnapshot{}, fmt.Errorf("conn coordinator unavailable")
	}
	ctx = cmp.Or(ctx, context.Background())
	if !forceRefresh {
		now := c.now()
		c.mu.Lock()
		if ent, ok := c.nodeCache[nodeID]; ok {
			if ent.err != nil {
				if now.Before(ent.errUntil) {
					err := ent.err
					c.mu.Unlock()
					return deploy.NodeConnectionsSnapshot{}, err
				}
			} else if !ent.fetchedAt.IsZero() && now.Sub(ent.fetchedAt) < connNodeCacheTTL {
				snap := ent.snap
				c.mu.Unlock()
				return snap, nil
			}
		}
		if fl, ok := c.inflight[nodeID]; ok {
			c.mu.Unlock()
			select {
			case <-fl.done:
				return fl.snap, fl.err
			case <-ctx.Done():
				return deploy.NodeConnectionsSnapshot{}, ctx.Err()
			}
		}
		fl := &connFlight{done: make(chan struct{})}
		c.inflight[nodeID] = fl
		c.mu.Unlock()

		snap, err := c.fetchNodeSnapshotLive(ctx, nodeID)
		c.mu.Lock()
		delete(c.inflight, nodeID)
		c.storeCacheLocked(nodeID, snap, err)
		fl.snap, fl.err = snap, err
		close(fl.done)
		c.mu.Unlock()
		return snap, err
	}
	snap, err := c.fetchNodeSnapshotLive(ctx, nodeID)
	c.mu.Lock()
	c.storeCacheLocked(nodeID, snap, err)
	c.mu.Unlock()
	return snap, err
}

func (c *ConnClusterCoordinator) storeCacheLocked(nodeID string, snap deploy.NodeConnectionsSnapshot, err error) {
	now := c.now()
	if err == nil {
		c.nodeCache[nodeID] = connNodeCacheEntry{snap: snap, fetchedAt: now}
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	c.nodeCache[nodeID] = connNodeCacheEntry{err: err, errUntil: now.Add(connNodeErrCacheTTL)}
}

func (c *ConnClusterCoordinator) fetchNodeSnapshotLive(ctx context.Context, nodeID string) (deploy.NodeConnectionsSnapshot, error) {
	node, ok := c.FindEnabledNode(nodeID)
	if !ok {
		return deploy.NodeConnectionsSnapshot{}, fmt.Errorf("未找到已启用的舰队节点 %q", nodeID)
	}
	script, err := BuildRemoteConnCtlScript("snapshot", map[string]string{"view": "all"})
	if err != nil {
		return deploy.NodeConnectionsSnapshot{}, err
	}
	callCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 15*time.Second)
	defer cancel()
	out, _, rErr := c.runner()(callCtx, node, script)
	if rErr != nil {
		msg := rErr.Error()
		if strings.Contains(msg, "unknown command") || strings.Contains(msg, "conn-ctl") {
			return deploy.NodeConnectionsSnapshot{
				Capabilities: deploy.ConnectionCapabilities{RemoteRPC: false},
				FetchedAt:    time.Now().Format(time.RFC3339),
			}, nil
		}
		return deploy.NodeConnectionsSnapshot{}, rErr
	}
	var snap deploy.NodeConnectionsSnapshot
	if jErr := json.Unmarshal(ExtractJSONObjectBytes(out), &snap); jErr != nil {
		return deploy.NodeConnectionsSnapshot{}, fmt.Errorf("解析子节点 %s 连接快照失败: %w", nodeID, jErr)
	}
	snap.Capabilities.RemoteRPC = true
	return snap, nil
}

func (c *ConnClusterCoordinator) ExecNodeAction(ctx context.Context, nodeID, subcommand string, payload any) ([]byte, error) {
	node, ok := c.FindEnabledNode(nodeID)
	if !ok {
		return nil, fmt.Errorf("未找到已启用的舰队节点 %q", nodeID)
	}
	script, err := BuildRemoteConnCtlScript(subcommand, payload)
	if err != nil {
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 15*time.Second)
	defer cancel()
	out, _, rErr := c.runner()(callCtx, node, script)
	c.InvalidateNode(nodeID)
	if rErr != nil {
		return nil, rErr
	}
	return ExtractJSONObjectBytes(out), nil
}

func (c *ConnClusterCoordinator) BroadcastAction(ctx context.Context, subcommand string, payload any) []ConnClusterOpItem {
	nodes := c.ListEnabledNodes()
	if len(nodes) == 0 {
		return nil
	}
	res := make([]ConnClusterOpItem, len(nodes))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			_, err := c.ExecNodeAction(ctx, n.ID, subcommand, payload)
			item := ConnClusterOpItem{ID: n.ID, Name: n.Name, Success: err == nil}
			if err != nil {
				item.Message = err.Error()
			} else {
				item.Message = "已同步"
			}
			res[i] = item
		})
	}
	wg.Wait()
	return res
}
