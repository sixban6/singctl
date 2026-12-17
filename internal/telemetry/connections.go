// 文件职责：提供服务端 sing-box Clash API 活跃连接明细采集、按连接 ID 速率计算及精准/过滤/全量踢断能力。
package telemetry

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/config"
)

const maxConnRateCursorEntries = 4096

var validClashConnIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

type connRateCursor struct {
	upload, download int64
	seenAt           time.Time
}

type ProxyQuery struct {
	Search   string `json:"search,omitempty"`
	Outbound string `json:"outbound,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	User     string `json:"user,omitempty"`
}

type CloseFilter struct {
	Mode       string   `json:"mode"` // id | ids | filter | all
	ID         string   `json:"id,omitempty"`
	IDs        []string `json:"ids,omitempty"`
	Target     string   `json:"target,omitempty"`
	RootDomain string   `json:"rootDomain,omitempty"`
	Outbound   string   `json:"outbound,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	User       string   `json:"user,omitempty"`
	SourceIP   string   `json:"sourceIp,omitempty"`
}

type ProxyConnectionItem struct {
	ID            string   `json:"id"`
	Network       string   `json:"network"`
	Type          string   `json:"type"`
	Protocol      string   `json:"protocol"`
	InboundType   string   `json:"inboundType,omitempty"`
	InboundTag    string   `json:"inboundTag,omitempty"`
	User          string   `json:"user,omitempty"`
	SourceIP      string   `json:"sourceIp"`
	SourcePort    string   `json:"sourcePort,omitempty"`
	DestIP        string   `json:"destIp"`
	DestPort      string   `json:"destPort"`
	Host          string   `json:"host"`
	SniffHost     string   `json:"sniffHost,omitempty"`
	Target        string   `json:"target"`
	RootDomain    string   `json:"rootDomain"`
	IsIP          bool     `json:"isIp"`
	Chains        []string `json:"chains"`
	Outbound      string   `json:"outbound"`
	Rule          string   `json:"rule,omitempty"`
	RulePayload   string   `json:"rulePayload,omitempty"`
	UploadBytes   int64    `json:"uploadBytes"`
	DownloadBytes int64    `json:"downloadBytes"`
	TotalBytes    int64    `json:"totalBytes"`
	UploadBps     int64    `json:"uploadBps"`
	DownloadBps   int64    `json:"downloadBps"`
	Start         string   `json:"start"`
	DurationSec   int64    `json:"durationSec"`
}

type ProxyConnectionsSnapshot struct {
	Enabled       bool                  `json:"enabled"`
	Reachable     bool                  `json:"reachable"`
	SourceMode    string                `json:"sourceMode"` // caddy_l4_loopback | direct
	TotalCount    int                   `json:"totalCount"`
	UpBps         int64                 `json:"upBps"`
	DownBps       int64                 `json:"downBps"`
	UploadTotal   int64                 `json:"uploadTotal"`
	DownloadTotal int64                 `json:"downloadTotal"`
	Items         []ProxyConnectionItem `json:"items"`
	Message       string                `json:"message,omitempty"`
}

func ValidateProxyConnectionID(id string) error {
	trimmed := strings.TrimSpace(id)
	if !validClashConnIDRe.MatchString(trimmed) {
		return fmt.Errorf("非法的连接 ID 格式: %q", id)
	}
	return nil
}

func parseInboundTypeAndTag(rawType, inbound, inboundName string) (string, string) {
	inType, inTag := strings.TrimSpace(inbound), strings.TrimSpace(inboundName)
	if a, b, ok := strings.Cut(strings.TrimSpace(rawType), "/"); ok {
		inType = cmp.Or(inType, strings.TrimSpace(a))
		inTag = cmp.Or(inTag, strings.TrimSpace(b))
	} else if inType == "" {
		inType = strings.TrimSpace(rawType)
	}
	return inType, inTag
}

func (c *Collector) ListConnections(ctx context.Context, q ProxyQuery) (ProxyConnectionsSnapshot, error) {
	_, _, enabled, payload, err := c.fetchVerifiedConnections(ctx)
	if err != nil {
		return ProxyConnectionsSnapshot{
			Enabled:    enabled,
			Reachable:  false,
			SourceMode: "caddy_l4_loopback",
			Items:      []ProxyConnectionItem{},
			Message:    err.Error(),
		}, err
	}

	now := time.Now()
	c.mu.Lock()
	if c.connCursors == nil {
		c.connCursors = make(map[string]connRateCursor, len(payload.Connections))
	}
	var aggUpBps, aggDnBps int64
	if !c.connLastTotalSample.IsZero() {
		if dt := now.Sub(c.connLastTotalSample).Seconds(); dt >= 0.02 {
			if payload.UploadTotal >= c.connLastUpTotal {
				aggUpBps = int64(float64(payload.UploadTotal-c.connLastUpTotal) / dt)
			}
			if payload.DownloadTotal >= c.connLastDn {
				aggDnBps = int64(float64(payload.DownloadTotal-c.connLastDn) / dt)
			}
		}
	} else {
		aggUpBps, aggDnBps = c.connLastUpBps, c.connLastDnBps
	}
	c.connLastTotalSample, c.connLastUpTotal, c.connLastDn = now, payload.UploadTotal, payload.DownloadTotal
	c.connLastUpBps, c.connLastDnBps = aggUpBps, aggDnBps

	searchQ := strings.ToLower(strings.TrimSpace(q.Search))
	obFilter := strings.ToUpper(strings.TrimSpace(q.Outbound))
	if obFilter == "DC" {
		obFilter = "DIRECT"
	}
	protoFilter := strings.ToLower(strings.TrimSpace(q.Protocol))
	userFilter := strings.ToLower(strings.TrimSpace(q.User))

	seenIDs := make(map[string]struct{}, len(payload.Connections))
	directSourceCount, loopbackSourceCount := 0, 0
	items := make([]ProxyConnectionItem, 0, len(payload.Connections))

	for _, conn := range payload.Connections {
		seenIDs[conn.ID] = struct{}{}
		var upBps, dnBps int64
		if prev, ok := c.connCursors[conn.ID]; ok {
			if dt := now.Sub(prev.seenAt).Seconds(); dt >= 0.02 {
				if conn.Upload >= prev.upload {
					upBps = int64(float64(conn.Upload-prev.upload) / dt)
				}
				if conn.Download >= prev.download {
					dnBps = int64(float64(conn.Download-prev.download) / dt)
				}
			}
		}
		if len(c.connCursors) < maxConnRateCursorEntries || c.connCursors[conn.ID].seenAt != (time.Time{}) {
			c.connCursors[conn.ID] = connRateCursor{upload: conn.Upload, download: conn.Download, seenAt: now}
		}

		srcIP := strings.TrimSpace(conn.Metadata.SourceIP)
		if addr, err := netip.ParseAddr(srcIP); err == nil {
			if addr.Unmap().IsLoopback() {
				loopbackSourceCount++
			} else {
				directSourceCount++
			}
		}

		host, sniffHost, dstIP := strings.TrimSpace(conn.Metadata.Host), strings.TrimSpace(conn.Metadata.SniffHost), strings.TrimSpace(conn.Metadata.DestinationIP)
		target := cmp.Or(host, sniffHost, dstIP, "unknown")
		root := cmp.Or(config.ExtractRootDomain(target), target)
		_, parseErr := netip.ParseAddr(target)
		inType, inTag := parseInboundTypeAndTag(conn.Metadata.Type, conn.Metadata.Inbound, conn.Metadata.InboundName)
		user := cmp.Or(strings.TrimSpace(conn.Metadata.InboundUser), strings.TrimSpace(conn.Metadata.User))
		proto := classifyProtocol(conn.Metadata.Type)
		outLabel := classifyOutbound(conn.Chains)

		var durSec int64
		if st, pErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(conn.Start)); pErr == nil {
			durSec = max(int64(0), int64(now.Sub(st).Seconds()))
		}

		item := ProxyConnectionItem{
			ID:            conn.ID,
			Network:       strings.ToLower(strings.TrimSpace(conn.Metadata.Network)),
			Type:          strings.TrimSpace(conn.Metadata.Type),
			Protocol:      proto,
			InboundType:   inType,
			InboundTag:    inTag,
			User:          user,
			SourceIP:      srcIP,
			SourcePort:    strings.TrimSpace(conn.Metadata.SourcePort),
			DestIP:        dstIP,
			DestPort:      strings.TrimSpace(conn.Metadata.DestinationPort),
			Host:          host,
			SniffHost:     sniffHost,
			Target:        target,
			RootDomain:    root,
			IsIP:          (host == "" && sniffHost == "") || parseErr == nil,
			Chains:        slices.Clone(conn.Chains),
			Outbound:      outLabel,
			Rule:          strings.TrimSpace(conn.Rule),
			RulePayload:   strings.TrimSpace(conn.RulePayload),
			UploadBytes:   conn.Upload,
			DownloadBytes: conn.Download,
			TotalBytes:    conn.Upload + conn.Download,
			UploadBps:     upBps,
			DownloadBps:   dnBps,
			Start:         strings.TrimSpace(conn.Start),
			DurationSec:   durSec,
		}
		if !matchesProxyQuery(item, searchQ, obFilter, protoFilter, userFilter) {
			continue
		}
		items = append(items, item)
	}
	for id := range c.connCursors {
		if _, alive := seenIDs[id]; !alive {
			delete(c.connCursors, id)
		}
	}
	c.mu.Unlock()

	slices.SortFunc(items, func(a, b ProxyConnectionItem) int {
		return cmp.Or(
			cmp.Compare(b.UploadBps+b.DownloadBps, a.UploadBps+a.DownloadBps),
			cmp.Compare(b.TotalBytes, a.TotalBytes),
			strings.Compare(a.ID, b.ID),
		)
	})

	sourceMode := "caddy_l4_loopback"
	if directSourceCount > 0 && loopbackSourceCount == 0 {
		sourceMode = "direct"
	} else if directSourceCount > loopbackSourceCount {
		sourceMode = "direct"
	}
	return ProxyConnectionsSnapshot{
		Enabled:       true,
		Reachable:     true,
		SourceMode:    sourceMode,
		TotalCount:    len(payload.Connections),
		UpBps:         aggUpBps,
		DownBps:       aggDnBps,
		UploadTotal:   payload.UploadTotal,
		DownloadTotal: payload.DownloadTotal,
		Items:         items,
	}, nil
}

func matchesProxyQuery(it ProxyConnectionItem, searchQ, obFilter, protoFilter, userFilter string) bool {
	if obFilter != "" && obFilter != "ALL" && !strings.EqualFold(it.Outbound, obFilter) {
		return false
	}
	if protoFilter != "" && protoFilter != "all" && !strings.EqualFold(it.Protocol, protoFilter) && !strings.Contains(strings.ToLower(it.Type), protoFilter) {
		return false
	}
	if userFilter != "" && !strings.EqualFold(it.User, userFilter) {
		return false
	}
	if searchQ != "" {
		fields := []string{it.Target, it.RootDomain, it.DestIP, it.DestPort, it.SourceIP, it.User, it.InboundTag, it.Rule, it.Protocol}
		matched := false
		for _, f := range fields {
			if strings.Contains(strings.ToLower(f), searchQ) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (c *Collector) CloseConnection(ctx context.Context, id string) error {
	if err := ValidateProxyConnectionID(id); err != nil {
		return err
	}
	addr, secret, enabled := c.resolveConfigSnapshot()
	if !enabled || !isLoopbackAddr(addr) {
		return errors.New("本地回环遥测控制器未启用或不可用")
	}
	cCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 3*time.Second)
	defer cancel()
	return c.clash().CloseConnectionAt(cCtx, "http://"+addr, secret, strings.TrimSpace(id))
}

func (c *Collector) CloseConnections(ctx context.Context, filter CloseFilter) (closed int, failed int, err error) {
	addr, secret, enabled := c.resolveConfigSnapshot()
	if !enabled || !isLoopbackAddr(addr) {
		return 0, 0, errors.New("本地回环遥测控制器未启用或不可用")
	}
	mode := strings.ToLower(strings.TrimSpace(filter.Mode))
	cCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 8*time.Second)
	defer cancel()

	if mode == "all" {
		if err := c.clash().CloseAllConnectionsAt(cCtx, "http://"+addr, secret); err != nil {
			return 0, 0, err
		}
		return 1, 0, nil
	}

	var targetIDs []string
	switch mode {
	case "id":
		if err := ValidateProxyConnectionID(filter.ID); err != nil {
			return 0, 0, err
		}
		targetIDs = []string{strings.TrimSpace(filter.ID)}
	case "ids":
		for _, raw := range filter.IDs {
			if err := ValidateProxyConnectionID(raw); err != nil {
				return 0, 0, err
			}
			t := strings.TrimSpace(raw)
			if !slices.Contains(targetIDs, t) {
				targetIDs = append(targetIDs, t)
			}
		}
	case "filter":
		snap, lErr := c.ListConnections(cCtx, ProxyQuery{
			Outbound: filter.Outbound,
			Protocol: filter.Protocol,
			User:     filter.User,
		})
		if lErr != nil {
			return 0, 0, lErr
		}
		tMatch := strings.ToLower(strings.TrimSpace(filter.Target))
		rMatch := strings.ToLower(strings.TrimSpace(filter.RootDomain))
		sMatch := strings.TrimSpace(filter.SourceIP)
		for _, it := range snap.Items {
			if tMatch != "" && !strings.EqualFold(it.Target, tMatch) && !strings.EqualFold(it.DestIP, tMatch) {
				continue
			}
			if rMatch != "" && !strings.EqualFold(it.RootDomain, rMatch) {
				continue
			}
			if sMatch != "" && it.SourceIP != sMatch {
				continue
			}
			targetIDs = append(targetIDs, it.ID)
		}
	default:
		return 0, 0, fmt.Errorf("不支持的关闭模式: %q", filter.Mode)
	}

	if len(targetIDs) == 0 {
		return 0, 0, nil
	}
	var okCnt, failCnt atomic.Int32
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	cl := c.clash()
	baseURL := "http://" + addr
	for _, id := range targetIDs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if cErr := cl.CloseConnectionAt(cCtx, baseURL, secret, id); cErr != nil {
				failCnt.Add(1)
			} else {
				okCnt.Add(1)
			}
		})
	}
	wg.Wait()
	return int(okCnt.Load()), int(failCnt.Load()), nil
}
