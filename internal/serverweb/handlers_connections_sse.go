// 文件职责：提供连接全景 SSE 实时流、按节点分桶单飞帧缓存与本机/远端差异化推送节流。
package serverweb

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/swrcache"
	"singctl/internal/deploy"
)

const (
	connSnapshotTTL        = 2 * time.Second
	connSnapshotMaxWait    = 180 * time.Millisecond
	connSSELocalInterval   = 2500 * time.Millisecond
	connSSERemoteInterval  = 10 * time.Second
	connSSELocalFrameTTL   = 1500 * time.Millisecond
	connSSERemoteFrameTTL  = 9 * time.Second
	connSSEMaxNodes        = 64
	maxActiveConnSSEClient = 8
)

type connSSEFlight struct {
	done chan struct{}
	raw  []byte
	err  error
}

type connSSEBucket struct {
	frame     []byte
	fetchedAt time.Time
	gen       uint64
	inflight  *connSSEFlight
}

type connCaches struct {
	localSnap  *swrcache.Bounded[deploy.NodeConnectionsSnapshot]
	sseCount   atomic.Int32
	sseMu      sync.Mutex
	sseBuckets map[string]*connSSEBucket
}

func newConnCaches(s *Server) *connCaches {
	return &connCaches{
		localSnap: swrcache.NewBounded(connSnapshotTTL, connSnapshotMaxWait, func(ctx context.Context) (deploy.NodeConnectionsSnapshot, error) {
			return s.collectLocalConnectionsSnapshot(ctx, "all"), nil
		}),
		sseBuckets: make(map[string]*connSSEBucket),
	}
}

func connSSEPolicy(node string) (interval, frameTTL time.Duration) {
	if node == "local" {
		return connSSELocalInterval, connSSELocalFrameTTL
	}
	return connSSERemoteInterval, connSSERemoteFrameTTL
}

func (c *connCaches) getOrBuildSSEFrame(ctx context.Context, node string, frameTTL time.Duration, build func(context.Context) ([]byte, error)) ([]byte, error) {
	c.sseMu.Lock()
	if c.sseBuckets == nil {
		c.sseBuckets = make(map[string]*connSSEBucket)
	}
	b := c.sseBuckets[node]
	if b != nil && len(b.frame) > 0 && time.Since(b.fetchedAt) < frameTTL {
		raw := b.frame
		c.sseMu.Unlock()
		return raw, nil
	}
	if b != nil && b.inflight != nil {
		fl := b.inflight
		c.sseMu.Unlock()
		select {
		case <-fl.done:
			return fl.raw, fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if b == nil {
		if len(c.sseBuckets) >= connSSEMaxNodes {
			var oldestKey string
			var oldestAt time.Time
			found := false
			for k, cand := range c.sseBuckets {
				if cand.inflight != nil {
					continue
				}
				if !found || cand.fetchedAt.Before(oldestAt) {
					oldestKey, oldestAt, found = k, cand.fetchedAt, true
				}
			}
			if found {
				delete(c.sseBuckets, oldestKey)
			}
		}
		b = &connSSEBucket{}
		c.sseBuckets[node] = b
	}
	startGen := b.gen
	fl := &connSSEFlight{done: make(chan struct{})}
	b.inflight = fl
	c.sseMu.Unlock()

	// 严禁持全局 sseMu 跨远端 SSH 或快照采集 I/O。
	raw, err := build(ctx)

	c.sseMu.Lock()
	b.inflight = nil
	if err == nil && len(raw) > 0 && b.gen == startGen {
		b.frame = raw
		b.fetchedAt = time.Now()
	}
	fl.raw, fl.err = raw, err
	close(fl.done)
	c.sseMu.Unlock()
	return raw, err
}

func (c *connCaches) invalidateSSE(node string) {
	c.sseMu.Lock()
	defer c.sseMu.Unlock()
	if node == "" || node == "all" {
		for k, b := range c.sseBuckets {
			b.gen++
			b.frame = nil
			b.fetchedAt = time.Time{}
			if b.inflight == nil {
				delete(c.sseBuckets, k)
			}
		}
		return
	}
	if b, ok := c.sseBuckets[node]; ok {
		b.gen++
		b.frame = nil
		b.fetchedAt = time.Time{}
		if b.inflight == nil {
			delete(c.sseBuckets, node)
		}
	}
}

func (s *Server) handleConnectionsSSE(w http.ResponseWriter, r *http.Request) {
	if s.connCaches != nil && s.connCaches.sseCount.Add(1) > maxActiveConnSSEClient {
		s.connCaches.sseCount.Add(-1)
		writeJSONError(w, http.StatusTooManyRequests, "实时连接流并发已达上限，请稍后再试")
		return
	}
	if s.connCaches != nil {
		defer s.connCaches.sseCount.Add(-1)
	}
	flusher, ok := startServerSSE(w, true)
	if !ok {
		return
	}
	node := cmp.Or(strings.TrimSpace(r.URL.Query().Get("node")), "local")
	interval, frameTTL := connSSEPolicy(node)
	buildFrame := func(ctx context.Context) ([]byte, error) {
		payload, err := s.buildEnrichedConnectionPayload(ctx, node, "all", false)
		if err != nil {
			return nil, err
		}
		return json.Marshal(payload)
	}
	sendFrame := func() bool {
		s.markRequestClientTrusted(r)
		var raw []byte
		var err error
		if s.connCaches != nil {
			raw, err = s.connCaches.getOrBuildSSEFrame(r.Context(), node, frameTTL, buildFrame)
		} else {
			raw, err = buildFrame(r.Context())
		}
		if err != nil || len(raw) == 0 {
			return false
		}
		if _, wErr := fmt.Fprintf(w, "data: %s\n\n", raw); wErr != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !sendFrame() {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !sendFrame() {
				return
			}
		}
	}
}

func (s *Server) invalidateConnectionCaches(node string) {
	if s.connCaches != nil {
		if s.connCaches.localSnap != nil {
			s.connCaches.localSnap.Invalidate()
		}
		s.connCaches.invalidateSSE(node)
	}
	if s.connCluster != nil {
		s.connCluster.InvalidateNode(node)
	}
	s.invalidateStatusCaches()
}
