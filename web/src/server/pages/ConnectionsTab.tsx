import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useAsyncAction, useVisibilityInterval } from '../../hooks';
import { CardSkeleton, ErrorRetryBanner, InfoBanner, TableSkeleton, useToast } from '../../ui';
import { api, getBasePath } from '../api';
import { CONN_CACHE_KEY } from '../prefetch';
import type { CloseProxyFilter, HostSocketItem, NodeConnectionsSnapshot, ProxyConnectionItem } from '../types';
import { BansAndWhitelistView } from './connections/BansAndWhitelistView';
import { BanActionPopover, BanPromptTarget } from './connections/BanActionPopover';
import { ConnectionDetailDrawer, InspectedConnection } from './connections/ConnectionDetailDrawer';
import { ConnectionsHeaderAndKpi, ConnViewTab } from './connections/ConnectionsHeaderAndKpi';
import { HostConnectionsView } from './connections/HostConnectionsView';
import { ProxyConnectionsView } from './connections/ProxyConnectionsView';

const readLocalSnapshot = (): NodeConnectionsSnapshot | null => {
  try {
    const raw = sessionStorage.getItem(CONN_CACHE_KEY);
    return raw ? (JSON.parse(raw) as NodeConnectionsSnapshot) : null;
  } catch {
    return null;
  }
};

const writeLocalSnapshot = (snap: NodeConnectionsSnapshot) => {
  try {
    sessionStorage.setItem(CONN_CACHE_KEY, JSON.stringify(snap));
  } catch {
    /* ignore storage quota */
  }
};

export const ConnectionsTab: React.FC<{ active?: boolean }> = ({ active = true }) => {
  const { success, error: toastError } = useToast();
  const { busyKey, run } = useAsyncAction();

  const [selectedNode, setSelectedNode] = useState('local');
  const [view, setView] = useState<ConnViewTab>('proxy');
  const [snapshot, setSnapshot] = useState<NodeConnectionsSnapshot | null>(() => readLocalSnapshot());
  const [loading, setLoading] = useState(() => !readLocalSnapshot());
  const [fetchErr, setFetchErr] = useState<string | null>(null);
  const [udpNotice, setUdpNotice] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [streamLive, setStreamLive] = useState(false);
  const [docVisible, setDocVisible] = useState(
    () => typeof document === 'undefined' || document.visibilityState === 'visible',
  );
  const [hoveringRow, setHoveringRow] = useState(false);
  const [selectionCount, setSelectionCount] = useState(0);
  const [inspected, setInspected] = useState<InspectedConnection>(null);
  const [banPrompt, setBanPrompt] = useState<BanPromptTarget | null>(null);

  const autoFrozen = hoveringRow || selectionCount > 0 || inspected !== null || banPrompt !== null;
  const freezeRef = useRef(false);
  freezeRef.current = paused || autoFrozen;

  const applySnapshot = useCallback((nodeId: string, next: NodeConnectionsSnapshot) => {
    setSnapshot(next);
    setFetchErr(null);
    setLoading(false);
    if (nodeId === 'local') writeLocalSnapshot(next);
  }, []);

  const loadSnapshot = useCallback(async (nodeId: string, forceRefresh = false) => {
    if (!snapshot && !forceRefresh) setLoading(true);
    try {
      const next = await api.getConnectionsSnapshot(nodeId, 'all', forceRefresh);
      applySnapshot(nodeId, next);
    } catch (err: unknown) {
      const msg = err instanceof Error && err.message ? err.message : '连接快照获取失败';
      setFetchErr(msg);
      setLoading(false);
    }
  }, [applySnapshot, snapshot]);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const onVisibilityChange = () => setDocVisible(document.visibilityState === 'visible');
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => document.removeEventListener('visibilitychange', onVisibilityChange);
  }, []);

  useEffect(() => {
    if (!active || !docVisible) return;
    void loadSnapshot(selectedNode, false);
  }, [active, selectedNode]);

  useEffect(() => {
    if (!active || !docVisible || paused || autoFrozen) {
      setStreamLive(false);
      return;
    }
    const MAX_RECONNECT_ATTEMPTS = 5;
    const RECONNECT_BASE_MS = 5000;
    const RECONNECT_MAX_MS = 60000;
    let cancelled = false;
    let es: EventSource | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempts = 0;

    const openStream = () => {
      if (cancelled) return;
      try {
        es = new EventSource(`${getBasePath()}/api/server/connections/stream?node=${encodeURIComponent(selectedNode)}`, { withCredentials: true });
        es.onopen = () => {
          if (!cancelled) {
            attempts = 0;
            setStreamLive(true);
          }
        };
        es.onmessage = (ev) => {
          if (cancelled || freezeRef.current) return;
          try {
            applySnapshot(selectedNode, JSON.parse(ev.data) as NodeConnectionsSnapshot);
            attempts = 0;
            setStreamLive(true);
          } catch { /* ignore */ }
        };
        es.onerror = () => {
          if (cancelled) return;
          setStreamLive(false);
          es?.close();
          es = null;
          if (attempts < MAX_RECONNECT_ATTEMPTS) {
            const delay = Math.min(RECONNECT_BASE_MS * Math.pow(2, attempts), RECONNECT_MAX_MS);
            attempts += 1;
            reconnectTimer = setTimeout(() => {
              reconnectTimer = null;
              openStream();
            }, delay);
          }
        };
      } catch {
        setStreamLive(false);
      }
    };

    openStream();
    return () => {
      cancelled = true;
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      es?.close();
      es = null;
    };
  }, [active, docVisible, selectedNode, paused, autoFrozen, applySnapshot]);

  useVisibilityInterval(
    () => { if (!freezeRef.current) void loadSnapshot(selectedNode, false); },
    active && docVisible && !paused && !autoFrozen && !streamLive ? 12000 : null,
    { refreshOnVisible: true },
  );

  const fleetNodes = useMemo(() => snapshot?.fleetNodes || [], [snapshot?.fleetNodes]);
  const geoMap = useMemo(() => snapshot?.geoMap || {}, [snapshot?.geoMap]);

  const handleCloseProxy = (payload: { id?: string; filter?: CloseProxyFilter }) => {
    const key = payload.id ? `close:${payload.id}` : payload.filter?.mode === 'all' ? 'close-all' : 'close-batch';
    void run(key, () => api.closeProxyConnections(selectedNode, payload), {
      errorMessage: '断开代理连接失败',
      successMessage: (r) => r.message || '代理连接已断开',
      onSuccess: () => void loadSnapshot(selectedNode, true),
    });
  };

  const handleQuickWarpSwitch = (domain: string, currentOutbound: string) => {
    const targetOut = currentOutbound.toUpperCase() === 'WARP' ? 'DC' : 'WARP';
    void run(`sw:${domain}`, () => api.quickSwitchWarpTarget(domain, targetOut, { node: selectedNode }), {
      errorMessage: '切流出站失败',
      successMessage: (r) => r.message || `已切换 ${domain} → ${targetOut}`,
      onSuccess: () => void loadSnapshot(selectedNode, true),
    });
  };

  const handleKillSocket = (sock: HostSocketItem) => {
    setUdpNotice(null);
    void run(`kill:${sock.peerIp}`, () => api.killHostConnections({
      node: selectedNode,
      mode: 'socket',
      proto: sock.proto,
      localIp: sock.localIp,
      localPort: sock.localPort,
      peerIp: sock.peerIp,
      peerPort: sock.peerPort,
    }), {
      errorMessage: '踢断会话失败',
      successMessage: (r) => r.message || `已踢断 ${sock.peerIp}`,
      onSuccess: (r) => {
        if (r.udpWarning) setUdpNotice(r.udpWarning);
        void loadSnapshot(selectedNode, true);
      },
    });
  };

  const handleConfirmBan = (opts: { target: string; ttl: string; scope: 'local' | 'cluster'; killActive: boolean; reason: string; proto?: string }) => {
    void run('ban:modal', async () => {
      if (opts.killActive && opts.scope === 'local' && !opts.target.includes('/')) {
        return api.killHostConnections({
          node: selectedNode,
          mode: 'peer',
          proto: opts.proto,
          peerIp: opts.target,
          alsoBan: { enabled: true, ttl: opts.ttl, reason: opts.reason },
        });
      }
      return api.banConnectionTarget({
        node: opts.scope === 'cluster' ? 'all' : selectedNode,
        target: opts.target,
        ttl: opts.ttl,
        scope: opts.scope,
        killActive: opts.killActive,
        reason: opts.reason,
      });
    }, {
      errorMessage: '封禁执行失败',
      successMessage: (r) => r.message || `已封禁 ${opts.target}`,
      onSuccess: (r) => {
        if (r.udpWarning) setUdpNotice(r.udpWarning);
        setBanPrompt(null);
        void loadSnapshot(selectedNode, true);
      },
    });
  };

  return (
    <div className="space-y-5">
      <ConnectionsHeaderAndKpi
        selectedNode={selectedNode}
        onSelectNode={(n) => { setSelectedNode(n); setSelectionCount(0); setFetchErr(null); }}
        fleetNodes={fleetNodes}
        view={view}
        onChangeView={setView}
        paused={paused}
        autoFrozen={autoFrozen}
        streamLive={streamLive}
        refreshing={busyKey === 'refresh'}
        onTogglePause={() => setPaused((p) => !p)}
        onManualRefresh={() => void run('refresh', () => loadSnapshot(selectedNode, true), { errorMessage: '刷新连接快照失败' })}
        snapshot={snapshot}
      />

      {fetchErr && <ErrorRetryBanner error={fetchErr} onRetry={() => void loadSnapshot(selectedNode, true)} label="实时连接采集失败" />}
      {udpNotice && (
        <InfoBanner tone="warn" title="UDP 断流提示">
          {udpNotice}
        </InfoBanner>
      )}

      {loading && !snapshot ? (
        <div className="space-y-4">
          <CardSkeleton rows={3} />
          <div className="rounded-2xl glass-card"><TableSkeleton rows={6} cols={5} /></div>
        </div>
      ) : !snapshot ? (
        <ErrorRetryBanner error={fetchErr || '暂无连接数据'} onRetry={() => void loadSnapshot(selectedNode, true)} />
      ) : (
        <>
          {view === 'proxy' && (
            <ProxyConnectionsView
              proxy={snapshot.proxy}
              busyKey={busyKey}
              onHoverRow={setHoveringRow}
              onSelectionChange={setSelectionCount}
              onInspect={(item: ProxyConnectionItem) => setInspected({ kind: 'proxy', item })}
              onCloseProxy={handleCloseProxy}
              onQuickWarpSwitch={handleQuickWarpSwitch}
              onSwitchToHost={() => setView('host')}
            />
          )}
          {view === 'host' && (
            <HostConnectionsView
              host={snapshot.host}
              geoMap={geoMap}
              busyKey={busyKey}
              onHoverRow={setHoveringRow}
              onInspect={(item: HostSocketItem) => setInspected({ kind: 'host', item })}
              onKillSocket={handleKillSocket}
              onOpenBanModal={(sock) => setBanPrompt({ target: sock.peerIp, proto: sock.proto, service: sock.service, isSocket: true })}
              onWhitelistPeer={(ip) => void run(`wl:${ip}`, () => api.addWhitelistTarget(ip, 'local', selectedNode), {
                errorMessage: '加入白名单失败',
                successMessage: (r) => r.message || `已放行 ${ip}`,
                onSuccess: () => void loadSnapshot(selectedNode, true),
              })}
            />
          )}
          {view === 'bans' && (
            <BansAndWhitelistView
              bans={snapshot.bans || []}
              whitelist={snapshot.whitelist || { builtin: [], custom: [] }}
              geoMap={geoMap}
              busyKey={busyKey}
              onManualBan={(target, ttl, scope) => void run('ban:manual', () => api.banConnectionTarget({
                node: scope === 'cluster' ? 'all' : selectedNode, target, ttl, scope, killActive: true, reason: '手动封禁',
              }), {
                errorMessage: '封禁失败',
                successMessage: (r) => r.message || `已封禁 ${target}`,
                onSuccess: () => void loadSnapshot(selectedNode, true),
              })}
              onUnban={(target, scope, clusterWide) => void run(`unban:${target}`, () => api.unbanConnectionTarget({
                node: clusterWide ? 'all' : selectedNode, target, scope,
              }), {
                errorMessage: '解封失败',
                successMessage: (r) => r.message || `已解封 ${target}`,
                onSuccess: () => void loadSnapshot(selectedNode, true),
              })}
              onClearDynamicBans={() => {
                if (!window.confirm('确定清空当前动态黑名单与 fail2ban 拦截记录？内置恶意网段将继续保留。')) return;
                void run('unban:all', () => api.unbanConnectionTarget({ node: selectedNode, target: 'all', scope: 'local' }), {
                  errorMessage: '清空失败',
                  successMessage: (r) => r.message || '动态封禁已清空',
                  onSuccess: () => void loadSnapshot(selectedNode, true),
                });
              }}
              onAddWhitelist={(target, clusterWide) => void run('wl:add', () => api.addWhitelistTarget(target, clusterWide ? 'cluster' : 'local', selectedNode), {
                errorMessage: '添加白名单失败',
                successMessage: (r) => r.message || `已添加白名单 ${target}`,
                onSuccess: () => void loadSnapshot(selectedNode, true),
              })}
              onRemoveWhitelist={(target, clusterWide) => void run('wl:del', () => api.removeWhitelistTarget(target, clusterWide ? 'cluster' : 'local', selectedNode), {
                errorMessage: '移除白名单失败',
                successMessage: (r) => r.message || `已移除白名单 ${target}`,
                onSuccess: () => void loadSnapshot(selectedNode, true),
              })}
            />
          )}
        </>
      )}

      <ConnectionDetailDrawer
        target={inspected}
        geoMap={geoMap}
        onClose={() => setInspected(null)}
        onCloseProxy={(id) => handleCloseProxy({ id })}
        onQuickWarpSwitch={handleQuickWarpSwitch}
        onKillSocket={handleKillSocket}
        onBanSocket={(sock) => setBanPrompt({ target: sock.peerIp, proto: sock.proto, service: sock.service, isSocket: true })}
        onWhitelistPeer={(ip) => {
          void api.addWhitelistTarget(ip, 'local', selectedNode)
            .then((r) => { success(r.message || `已加入白名单 ${ip}`); void loadSnapshot(selectedNode, true); })
            .catch((e) => toastError(e instanceof Error ? e.message : '操作失败'));
        }}
      />

      <BanActionPopover
        prompt={banPrompt}
        submitting={busyKey === 'ban:modal'}
        onClose={() => setBanPrompt(null)}
        onConfirm={handleConfirmBan}
      />
    </div>
  );
};
