import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CLIENT_INVALIDATE_EVENT, ClientInvalidateScope, peekCachedQuery, useVisibilityInterval, writeCachedQuery } from '../../../hooks';
import { useToast } from '../../../ui';
import { clientApi } from '../../api';
import { AUDIT_DEFAULT_CACHE_KEY } from '../../cacheKeys';
import { AuditAIReview, AuditFlowRecord, AuditReport } from '../../types';
import {
  AuditPresetFilter, AuditRefreshCadence, AuditSelectedDevice, AuditSortKey, AuditViewMode,
  computeFlowsTelemetry, filterAndSortAuditFlows, groupFlowsByTarget, normalizeAuditFlows,
} from './auditFlowModel';
import { FLOW_RENDER_STEP, getFlowCacheKey } from './auditHelpers';

const MOBILE_RENDER_STEP = 30;
const getRenderStep = () => (typeof window !== 'undefined' && window.innerWidth < 768 ? MOBILE_RENDER_STEP : FLOW_RENDER_STEP);

export function useAuditFlowsController({
  active, drawerBlockingRefresh, setCachedReview, getCachedReview, flushCachedReviews,
}: {
  active: boolean; drawerBlockingRefresh: boolean;
  setCachedReview: (flowOrKey: AuditFlowRecord | string, target: string, rev: AuditAIReview, skipStorage?: boolean) => void;
  getCachedReview: (f: AuditFlowRecord) => AuditAIReview | null; flushCachedReviews: () => void;
}) {
  const { error } = useToast();
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedDevice, setSelectedDevice] = useState<AuditSelectedDevice | null>(null);
  const [selectedChain, setSelectedChain] = useState('');
  const [networkFilter, setNetworkFilter] = useState<'' | 'tcp' | 'udp'>('');
  const [axisFilter, setAxisFilter] = useState<'' | 'security' | 'privacy'>('');
  const [onlyActive, setOnlyActive] = useState(true);
  const [preset, setPreset] = useState<AuditPresetFilter>('all');
  const [hideWhitelisted, setHideWhitelisted] = useState(false);
  const [viewMode, setViewMode] = useState<AuditViewMode>('list');
  const [refreshMs, setRefreshMs] = useState<AuditRefreshCadence>(3000);
  const [sortBy, setSortBy] = useState<AuditSortKey>('active');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [visibleLimit, setVisibleLimit] = useState<number>(getRenderStep);
  const [hoverPaused, setHoverPaused] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [detailFlowKey, setDetailFlowKey] = useState<string | null>(null);

  const [report, setReport] = useState<AuditReport | null>(() => peekCachedQuery<AuditReport>(AUDIT_DEFAULT_CACHE_KEY) ?? null);
  const [loading, setLoading] = useState<boolean>(() => !peekCachedQuery<AuditReport>(AUDIT_DEFAULT_CACHE_KEY));
  const [refreshing, setRefreshing] = useState(false);
  const [filterTransitioning, setFilterTransitioning] = useState(false);
  const [lastUpdated, setLastUpdated] = useState('');

  const requestSeqRef = useRef(0), abortCtrlRef = useRef<AbortController | null>(null), inFlightRef = useRef(false);
  const actionInFlightRef = useRef(0), pointerDownUntilRef = useRef(0);
  const hasLoadedReportRef = useRef<boolean>(Boolean(peekCachedQuery(AUDIT_DEFAULT_CACHE_KEY)));
  const sectionAnchorRef = useRef<HTMLDivElement>(null), tableContainerRef = useRef<HTMLDivElement>(null), flowScrollRef = useRef<HTMLDivElement>(null);

  const loadAudit = useCallback(async (silent = false) => {
    if (silent && (inFlightRef.current || actionInFlightRef.current > 0 || Date.now() < pointerDownUntilRef.current)) return;
    if (!silent) abortCtrlRef.current?.abort();
    const ctrl = new AbortController(); abortCtrlRef.current = ctrl; inFlightRef.current = true;
    const seq = ++requestSeqRef.current;
    if (!silent) { if (!hasLoadedReportRef.current) setLoading(true); else setFilterTransitioning(true); }
    setRefreshing(true);
    const qs = new URLSearchParams({ sort: 'active', dir: 'desc' });
    if (!silent) qs.set('fresh', '1');
    try {
      const rep = await clientApi.getAudit(qs, ctrl.signal);
      if (ctrl.signal.aborted || seq !== requestSeqRef.current) return;
      if (silent && (actionInFlightRef.current > 0 || Date.now() < pointerDownUntilRef.current)) return;
      let synced = false;
      for (const f of rep.flows || []) if (f.aiReview) { setCachedReview(f, f.target, f.aiReview, true); synced = true; }
      if (synced) flushCachedReviews();
      hasLoadedReportRef.current = true; writeCachedQuery(AUDIT_DEFAULT_CACHE_KEY, rep); setReport(rep); setLastUpdated(new Date().toLocaleTimeString());
    } catch (e) {
      if (!ctrl.signal.aborted && (e as Error)?.name !== 'AbortError' && !silent) error((e as Error).message || '加载审计数据失败');
    } finally {
      if (seq === requestSeqRef.current) { inFlightRef.current = false; setLoading(false); setRefreshing(false); setFilterTransitioning(false); }
    }
  }, [setCachedReview, flushCachedReviews, error]);

  useEffect(() => { void loadAudit(hasLoadedReportRef.current); return () => { inFlightRef.current = false; abortCtrlRef.current?.abort(); }; }, [loadAudit]);
  const prevActiveRef = useRef(active);
  useEffect(() => { const became = !prevActiveRef.current && active; prevActiveRef.current = active; if (became) void loadAudit(true); }, [active, loadAudit]);
  useEffect(() => {
    const onInv = (ev: Event) => { const s = (ev as CustomEvent<ClientInvalidateScope>).detail; if (!s || s === 'all' || s === 'audit') void loadAudit(true); };
    window.addEventListener(CLIENT_INVALIDATE_EVENT, onInv);
    return () => window.removeEventListener(CLIENT_INVALIDATE_EVENT, onInv);
  }, [loadAudit]);

  const refreshAutoPausedReason = selectedKeys.size > 0 ? '勾选批处理中已暂缓刷新' : detailFlowKey ? '详情抽屉打开中已暂缓刷新' : hoverPaused ? '阅读中已暂缓重排' : '';
  useVisibilityInterval(() => { void loadAudit(true); }, active && refreshMs > 0 && !refreshAutoPausedReason && !drawerBlockingRefresh ? refreshMs : null);

  const normalizedFlows = useMemo(() => normalizeAuditFlows(report, getCachedReview), [report, getCachedReview]);
  const totalAllFlows = normalizedFlows.length;
  const totalActiveFlows = useMemo(() => normalizedFlows.reduce((acc, f) => acc + ((f.activeConns || 0) > 0 ? 1 : 0), 0), [normalizedFlows]);
  const { filteredFlows: processedFlows, presetCounts } = useMemo(
    () => filterAndSortAuditFlows(normalizedFlows, report, { searchQuery, selectedDevice, selectedChain, networkFilter, onlyActive, axisFilter, preset, hideWhitelisted, sortBy, sortDir }),
    [normalizedFlows, report, searchQuery, selectedDevice, selectedChain, networkFilter, onlyActive, axisFilter, preset, hideWhitelisted, sortBy, sortDir],
  );
  const telemetry = useMemo(() => computeFlowsTelemetry(processedFlows), [processedFlows]);
  const targetGroups = useMemo(() => (viewMode === 'grouped' ? groupFlowsByTarget(processedFlows, sortBy, sortDir) : []), [viewMode, processedFlows, sortBy, sortDir]);
  const hasAnyFilter = Boolean(searchQuery.trim() || selectedDevice || selectedChain || networkFilter || axisFilter || preset !== 'all' || hideWhitelisted);
  const handleResetAllFilters = useCallback(() => { setSearchQuery(''); setSelectedDevice(null); setSelectedChain(''); setNetworkFilter(''); setAxisFilter(''); setPreset('all'); setHideWhitelisted(false); }, []);

  useEffect(() => { setVisibleLimit(getRenderStep()); setSelectedKeys(new Set()); if (flowScrollRef.current) flowScrollRef.current.scrollTop = 0; }, [searchQuery, selectedDevice, selectedChain, networkFilter, onlyActive, axisFilter, preset, hideWhitelisted, sortBy, sortDir]);
  const visibleFlows = useMemo(() => processedFlows.slice(0, visibleLimit), [processedFlows, visibleLimit]);

  useEffect(() => {
    const el = flowScrollRef.current;
    if (el && visibleLimit < processedFlows.length && el.clientHeight > 0 && el.scrollHeight - el.scrollTop - el.clientHeight < 200) setVisibleLimit((p) => Math.min(processedFlows.length, p + getRenderStep()));
  }, [visibleLimit, processedFlows.length]);

  useEffect(() => {
    if (!active) return;
    const onWinScroll = () => {
      pointerDownUntilRef.current = Math.max(pointerDownUntilRef.current, Date.now() + 1500);
      if (window.innerWidth >= 768 || viewMode !== 'list' || visibleLimit >= processedFlows.length) return;
      if (document.documentElement.scrollHeight - window.scrollY - window.innerHeight < 520) setVisibleLimit((p) => Math.min(processedFlows.length, p + MOBILE_RENDER_STEP));
    };
    window.addEventListener('scroll', onWinScroll, { passive: true });
    return () => window.removeEventListener('scroll', onWinScroll);
  }, [active, viewMode, visibleLimit, processedFlows.length]);

  const handleFlowTableScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    pointerDownUntilRef.current = Math.max(pointerDownUntilRef.current, Date.now() + 1000);
    const el = e.currentTarget;
    if (visibleLimit < processedFlows.length && el.scrollHeight - el.scrollTop - el.clientHeight < 280) setVisibleLimit((p) => Math.min(processedFlows.length, p + getRenderStep()));
  }, [visibleLimit, processedFlows.length]);

  const handleSort = (key: string) => {
    const k = key as AuditSortKey;
    if (sortBy !== k) { setSortBy(k); setSortDir('desc'); } else if (sortDir === 'desc') setSortDir('asc'); else { setSortBy('active'); setSortDir('desc'); }
  };

  const selectedFlows = useMemo(() => (selectedKeys.size === 0 ? [] : processedFlows.filter((f) => selectedKeys.has(getFlowCacheKey(f)))), [processedFlows, selectedKeys]);
  const selectedActiveCount = useMemo(() => selectedFlows.reduce((acc, f) => acc + ((f.activeConns || 0) > 0 ? 1 : 0), 0), [selectedFlows]);
  const detailIndex = useMemo(() => (detailFlowKey ? processedFlows.findIndex((f) => getFlowCacheKey(f) === detailFlowKey) : -1), [processedFlows, detailFlowKey]);

  return {
    report, loading, refreshing, filterTransitioning, lastUpdated, loadAudit, actionInFlightRef, pointerDownUntilRef,
    sectionAnchorRef, tableContainerRef, flowScrollRef, searchQuery, setSearchQuery, selectedDevice, setSelectedDevice,
    selectedChain, setSelectedChain, networkFilter, setNetworkFilter, axisFilter, setAxisFilter, onlyActive, setOnlyActive,
    preset, setPreset, hideWhitelisted, setHideWhitelisted, viewMode, setViewMode, refreshMs, setRefreshMs, sortBy, setSortBy,
    sortDir, setSortDir, setVisibleLimit, setHoverPaused, selectedKeys, setSelectedKeys, selectedFlows, selectedActiveCount,
    detailFlowKey, setDetailFlowKey, detailIndex, detailFlow: detailIndex >= 0 ? processedFlows[detailIndex] : null,
    refreshAutoPausedReason, totalAllFlows, totalActiveFlows, processedFlows, visibleFlows, presetCounts, telemetry, targetGroups,
    hasAnyFilter, handleResetAllFilters, handleFlowTableScroll, handleSort,
    handleToggleSelectKey: (fk: string) => setSelectedKeys((p) => { const n = new Set(p); if (n.has(fk)) n.delete(fk); else n.add(fk); return n; }),
    handleToggleSelectAllVisible: () => setSelectedKeys(visibleFlows.length > 0 && visibleFlows.every((f) => selectedKeys.has(getFlowCacheKey(f))) ? new Set() : new Set(visibleFlows.map(getFlowCacheKey))),
  };
}
