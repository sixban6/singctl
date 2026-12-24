import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { ActiveDestinationGroup, WarpPresetItem, WarpRoutingConfig, WarpRoutingMode, WarpRoutingStatusResponse, WarpConnectionsResponse } from '../types';
import { api } from '../api';
import { WARP_CONNS_CACHE_KEY, WARP_ROUTING_CACHE_KEY } from '../prefetch';
import { peekCachedQuery, useAsyncAction, useVisibilityInterval, writeCachedQuery } from '../../hooks';
import { useToast } from '../../ui';
import {
  ClusterOverviewBar, connsCacheKeyForNode, CustomRulesBuckets, DEFAULT_ROUTING, isLikelyIPOrCIDR,
  LiveConnectionsPanel, previewCleanRuleTarget, routingCacheKeyForNode, WarpHeroAndPresets,
} from './warp/WarpSections';

export const WarpTab: React.FC<{ active?: boolean; onRefreshParent?: () => void }> = ({ active = true, onRefreshParent }) => {
  const { success } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [selectedNode, setSelectedNode] = useState('local'), [syncCluster, setSyncCluster] = useState(false), [switchingNode, setSwitchingNode] = useState(false);
  const cachedConns = peekCachedQuery<WarpConnectionsResponse>(WARP_CONNS_CACHE_KEY);
  const [data, setData] = useState<WarpRoutingStatusResponse | null>(() => peekCachedQuery<WarpRoutingStatusResponse>(WARP_ROUTING_CACHE_KEY) ?? null);
  const [loading, setLoading] = useState(() => !peekCachedQuery(WARP_ROUTING_CACHE_KEY));
  const [connEnabled, setConnEnabled] = useState(() => cachedConns?.enabled ?? true), [connMsg, setConnMsg] = useState(() => cachedConns?.message ?? '');
  const [connections, setConnections] = useState<ActiveDestinationGroup[]>(() => cachedConns?.destinations ?? []);
  const [connQuery, setConnQuery] = useState(''), [connFilter, setConnFilter] = useState<'all' | 'DC' | 'WARP'>('all'), [autoRefreshConn, setAutoRefreshConn] = useState(true);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null), rollbackRef = useRef<WarpRoutingStatusResponse | null>(null);

  const loadRouting = useCallback((forceRefresh = false, nodeTarget = selectedNode) => run('loadR', () => api.getWarpRouting(forceRefresh, nodeTarget), {
    errorMessage: '获取 WARP 分流配置失败',
    onSuccess: (res) => { setData(res); writeCachedQuery(routingCacheKeyForNode(nodeTarget), res); },
  }).finally(() => { setLoading(false); setSwitchingNode(false); }), [run, selectedNode]);

  const loadConnections = useCallback((nodeTarget = selectedNode) => {
    if (nodeTarget === 'all') { setConnEnabled(true); setConnMsg(''); setConnections([]); return Promise.resolve(); }
    return run('conns', () => api.getWarpConnections(connQuery, connFilter, nodeTarget), {
      silentError: true,
      onSuccess: (res) => { setConnEnabled(res.enabled); setConnMsg(res.message || ''); setConnections(res.destinations || []); if (!connQuery && connFilter === 'all') writeCachedQuery(connsCacheKeyForNode(nodeTarget), res); },
    });
  }, [connQuery, connFilter, run, selectedNode]);

  const handleSelectNode = useCallback((nextNode: string) => {
    if (nextNode === selectedNode) return;
    if (debounceRef.current) { clearTimeout(debounceRef.current); debounceRef.current = null; }
    rollbackRef.current = null; setSelectedNode(nextNode);
    const cachedR = peekCachedQuery<WarpRoutingStatusResponse>(routingCacheKeyForNode(nextNode));
    if (cachedR) setData((prev) => ({ ...cachedR, nodes: cachedR.nodes?.length ? cachedR.nodes : prev?.nodes }));
    else setSwitchingNode(true);
    const cachedC = peekCachedQuery<WarpConnectionsResponse>(connsCacheKeyForNode(nextNode));
    if (cachedC && nextNode !== 'all') { setConnEnabled(cachedC.enabled); setConnMsg(cachedC.message || ''); setConnections(cachedC.destinations || []); }
    else setConnections([]);
    void loadRouting(false, nextNode); void loadConnections(nextNode);
  }, [loadConnections, loadRouting, selectedNode]);

  useEffect(() => { if (active) { void loadRouting(false, selectedNode); void loadConnections(selectedNode); } }, [active, selectedNode, loadRouting, loadConnections]);
  const connPollMs = selectedNode === 'local' ? 5000 : 12000;
  useVisibilityInterval(() => { void loadConnections(selectedNode); }, active && autoRefreshConn && selectedNode !== 'all' ? connPollMs : null);
  useEffect(() => () => { if (debounceRef.current) clearTimeout(debounceRef.current); }, []);

  const applyRoutingRes = useCallback((res: Awaited<ReturnType<typeof api.updateWarpRouting>>, fallbackNodes?: WarpRoutingStatusResponse['nodes']) => {
    const nextData: WarpRoutingStatusResponse = { selectedNode: res.selectedNode || selectedNode, nodes: res.nodes || fallbackNodes, daemon: res.daemon, routing: res.routing, presets: res.presets, dcConnCount: res.dcConnCount, warpConnCount: res.warpConnCount };
    setData(nextData); writeCachedQuery(routingCacheKeyForNode(selectedNode), nextData);
    success(res.message); void loadConnections(selectedNode);
  }, [loadConnections, selectedNode, success]);

  const commitRoutingUpdate = useCallback((nextRouting: WarpRoutingConfig, snap: WarpRoutingStatusResponse | null) =>
    run('save', () => api.updateWarpRouting(nextRouting, { node: selectedNode === 'all' ? 'all' : selectedNode, viewNode: selectedNode, syncCluster: selectedNode === 'all' || syncCluster }), {
      errorMessage: '更新 WARP 分流配置失败',
      onSuccess: (res) => { applyRoutingRes(res, snap?.nodes); rollbackRef.current = null; },
      onError: () => { if (snap) setData(snap); rollbackRef.current = null; },
    }), [applyRoutingRes, run, selectedNode, syncCluster]);

  const scheduleUpdate = (mutator: (prev: WarpRoutingStatusResponse) => { nextRouting: WarpRoutingConfig; nextPresets: WarpPresetItem[] }, immediate = false) => {
    if (!data) return;
    if (!rollbackRef.current) rollbackRef.current = data;
    const { nextRouting, nextPresets } = mutator(data);
    setData({ ...data, routing: nextRouting, presets: nextPresets });
    if (debounceRef.current) { clearTimeout(debounceRef.current); debounceRef.current = null; }
    if (immediate) void commitRoutingUpdate(nextRouting, rollbackRef.current);
    else debounceRef.current = setTimeout(() => { void commitRoutingUpdate(nextRouting, rollbackRef.current); }, 250);
  };

  const handleAddRules = (bucket: 'warp' | 'direct', rawText: string) => {
    if (!data || !rawText.trim()) return;
    const tokens = rawText.split(/[\s,;，；\n]+/).map((t) => t.trim()).filter(Boolean);
    if (!tokens.length) return;
    const r: WarpRoutingConfig = { ...data.routing, warpDomains: [...(data.routing.warpDomains || [])], warpCidrs: [...(data.routing.warpCidrs || [])], directDomains: [...(data.routing.directDomains || [])], directCidrs: [...(data.routing.directCidrs || [])] };
    for (const token of tokens) {
      const parsed = previewCleanRuleTarget(token), val = parsed ? parsed.value : token, isCidr = parsed?.kind === 'cidr' || isLikelyIPOrCIDR(token);
      const [addKey, dropKey] = bucket === 'warp' ? (isCidr ? ['warpCidrs', 'directCidrs'] as const : ['warpDomains', 'directDomains'] as const) : (isCidr ? ['directCidrs', 'warpCidrs'] as const : ['directDomains', 'warpDomains'] as const);
      r[dropKey] = r[dropKey].filter((x) => x !== val);
      if (!r[addKey].includes(val)) r[addKey].push(val);
    }
    scheduleUpdate((prev) => ({ nextRouting: r, nextPresets: prev.presets }), true);
  };

  const handleWarpAction = (action: 'rekey' | 'ensure', nodeOverride?: string) => {
    const targetNode = nodeOverride || selectedNode, key = nodeOverride ? `node:${nodeOverride}:${action}` : `act:${action}`;
    void run(key, () => api.runWarpAction(action, targetNode), {
      errorMessage: 'WARP 操作执行失败', successMessage: (r) => r.message,
      onSuccess: async (res) => { if (!nodeOverride) setData((p) => (p ? { ...p, daemon: res.daemon } : p)); await loadRouting(true, selectedNode); void loadConnections(selectedNode); onRefreshParent?.(); },
    });
  };

  const clusterNodes = data?.nodes || [], routing = data?.routing || DEFAULT_ROUTING;
  const activeNodeMeta = useMemo(() => clusterNodes.find((n) => n.id === selectedNode), [clusterNodes, selectedNode]);
  const healthyNodeCount = useMemo(() => clusterNodes.filter((n) => n.daemon?.tunnelHealthy).length, [clusterNodes]);

  if (loading && !data) {
    return <div className="p-10 rounded-2xl glass-card flex items-center justify-center gap-3 text-slate-400 text-xs font-mono"><RefreshCw className="w-4 h-4 animate-spin text-amber-400" /><span>正在加载 WARP 智能分流控制中心...</span></div>;
  }

  const currentScopeLabel = selectedNode === 'all' ? `全集群总览 (${clusterNodes.length} 台)` : activeNodeMeta?.name || (selectedNode === 'local' ? '主控本机' : selectedNode);
  const actingNodeKey = busyKey?.startsWith('node:') ? busyKey.slice(5) : null;
  const acting = busyKey === 'act:rekey' ? 'rekey' : busyKey === 'act:ensure' ? 'ensure' : busyKey === 'telemetry' ? 'enable_telemetry' : null;
  const switchingTarget = busyKey?.startsWith('sw:') ? busyKey.slice(3) : null;

  return (
    <div className="space-y-6">
      <ClusterOverviewBar clusterNodes={clusterNodes} healthyNodeCount={healthyNodeCount} selectedNode={selectedNode} syncCluster={syncCluster} setSyncCluster={setSyncCluster} switchingNode={switchingNode} actingNodeKey={actingNodeKey} acting={acting} onSelectNode={handleSelectNode} onWarpAction={handleWarpAction} />
      <WarpHeroAndPresets daemon={data?.daemon} routing={routing} presets={data?.presets || []} dcConnCount={data?.dcConnCount ?? 0} warpConnCount={data?.warpConnCount ?? 0} selectedNode={selectedNode} hasCluster={clusterNodes.length > 1} syncCluster={syncCluster} currentScopeLabel={currentScopeLabel} saving={isKeyBusy('save')} acting={acting}
        onModeChange={(mode: WarpRoutingMode) => { if (data && data.routing.mode !== mode) scheduleUpdate((p) => ({ nextRouting: { ...p.routing, mode }, nextPresets: p.presets }), true); }}
        onTogglePreset={(presetId) => scheduleUpdate((p) => { const nextVal = !(p.presets.find((x) => x.id === presetId)?.enabled ?? p.routing.presets?.[presetId]); return { nextRouting: { ...p.routing, presets: { ...p.routing.presets, [presetId]: nextVal } }, nextPresets: p.presets.map((x) => (x.id === presetId ? { ...x, enabled: nextVal } : x)) }; })}
        onWarpAction={(a) => handleWarpAction(a)} onRefreshRouting={() => void loadRouting(true, selectedNode)} />
      <LiveConnectionsPanel selectedNode={selectedNode} clusterNodes={clusterNodes} connEnabled={connEnabled} connMsg={connMsg} connections={connections} connQuery={connQuery} setConnQuery={setConnQuery} connFilter={connFilter} setConnFilter={setConnFilter} autoRefreshConn={autoRefreshConn} setAutoRefreshConn={setAutoRefreshConn} loadingConn={isKeyBusy('conns')} switchingTarget={switchingTarget} routingMode={routing.mode} enablingTelemetry={acting === 'enable_telemetry'}
        onSelectNode={handleSelectNode} onRefreshConnections={() => void loadConnections(selectedNode)}
        onEnableTelemetry={() => void run<{ message?: string }>('telemetry', () => (selectedNode === 'local' ? api.enableTelemetry() : api.runWarpAction('enable_telemetry', selectedNode)), { errorMessage: '开启实时遥测失败', successMessage: (r) => r.message || '实时遥测已开启', onSuccess: () => { void loadConnections(selectedNode); } })}
        onQuickSwitch={(target, outbound) => void run(`sw:${target}`, () => api.quickSwitchWarpTarget(target, outbound, { node: selectedNode, viewNode: selectedNode, syncCluster: selectedNode === 'all' || syncCluster }), { errorMessage: '切换失败', onSuccess: (res) => applyRoutingRes(res, data?.nodes) })} />
      <CustomRulesBuckets routing={routing} onAddRules={handleAddRules}
        onRemoveRule={(bucket, kind, value) => {
          if (!data) return;
          const key = bucket === 'warp' ? (kind === 'domain' ? 'warpDomains' : 'warpCidrs') : (kind === 'domain' ? 'directDomains' : 'directCidrs');
          scheduleUpdate((prev) => ({ nextRouting: { ...prev.routing, [key]: (prev.routing[key] || []).filter((x) => x !== value) }, nextPresets: prev.presets }), true);
        }} />
    </div>
  );
};
