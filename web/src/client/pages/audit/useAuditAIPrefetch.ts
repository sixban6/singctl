import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useToast } from '../../../ui';
import { clientApi } from '../../api';
import { AuditAIReview, AuditFlowRecord } from '../../types';
import { AUDIT_AI_ENABLE_KEY, getFlowCacheKey, getFlowTargetKey, loadSavedAICache, persistAICache } from './auditHelpers';

const updateTargetSet = (setter: React.Dispatch<React.SetStateAction<Set<string>>>, keys: string[], add: boolean) =>
  setter((prev) => { const next = new Set(prev); keys.forEach((k) => (add ? next.add(k) : next.delete(k))); return next; });

export function useAuditAICache() {
  const { success, error } = useToast();
  const [aiEnabled, setAiEnabled] = useState<boolean>(() => { try { return localStorage.getItem(AUDIT_AI_ENABLE_KEY) !== '0'; } catch { return true; } });
  const aiCacheRef = useRef<Map<string, AuditAIReview>>(loadSavedAICache());
  const [aiRevTick, setAiRevTick] = useState(0);
  const [pendingTargets, setPendingTargets] = useState<Set<string>>(() => new Set());

  const handleToggleAI = useCallback((checked: boolean) => {
    setAiEnabled(checked);
    try { localStorage.setItem(AUDIT_AI_ENABLE_KEY, checked ? '1' : '0'); } catch { /* ignore */ }
  }, []);

  const setCachedReview = useCallback((flowOrKey: AuditFlowRecord | string, target: string, rev: AuditAIReview, skipStorage = false) => {
    if (!rev) return;
    const cache = aiCacheRef.current, k = typeof flowOrKey === 'string' ? flowOrKey : getFlowCacheKey(flowOrKey), tgt = (target || '').toLowerCase();
    const prev = cache.get(k) || (tgt ? cache.get(`tgt:${tgt}`) : undefined);
    const isNewLLM = Boolean(rev.source && rev.source !== 'builtin_expert');
    if (isNewLLM || !prev?.source || prev.source === 'builtin_expert') {
      cache.set(k, rev); if (tgt) cache.set(`tgt:${tgt}`, rev);
      if (isNewLLM && !skipStorage) persistAICache(cache);
    }
  }, []);

  const flushCachedReviews = useCallback(() => { persistAICache(aiCacheRef.current); setAiRevTick((t) => t + 1); }, []);
  const getCachedReview = useCallback((f: AuditFlowRecord): AuditAIReview | null => {
    void aiRevTick;
    const cache = aiCacheRef.current, tgt = (f.target || '').toLowerCase();
    return cache.get(getFlowCacheKey(f)) || (tgt ? cache.get(`tgt:${tgt}`) : undefined) || f.aiReview || null;
  }, [aiRevTick]);

  const reviewSingleFlow = useCallback(async (f: AuditFlowRecord, force = false) => {
    const tk = getFlowTargetKey(f); updateTargetSet(setPendingTargets, [tk], true);
    try {
      const res = await clientApi.reviewAuditBatch([f], force);
      const rev = res.results?.[getFlowCacheKey(f)] || res.results?.[f.target] || res.results?.[tk];
      if (rev) { setCachedReview(f, f.target, rev, false); setAiRevTick((t) => t + 1); success(res.usedRemote ? 'AI 深度研判已更新' : '已使用内置离线知识库研判'); }
    } catch (e) { error((e as Error).message || 'AI 研判失败'); }
    finally { updateTargetSet(setPendingTargets, [tk], false); }
  }, [setCachedReview, success, error]);

  const reviewBatchFlows = useCallback(async (flows: AuditFlowRecord[], force = false) => {
    const seen = new Set<string>(), unique: AuditFlowRecord[] = [];
    for (const f of flows) { const tk = getFlowTargetKey(f); if (!seen.has(tk)) { seen.add(tk); unique.push(f); if (unique.length >= 25) break; } }
    if (!unique.length) return;
    const tks = unique.map(getFlowTargetKey); updateTargetSet(setPendingTargets, tks, true);
    try {
      const res = await clientApi.reviewAuditBatch(unique, force);
      let updated = 0;
      unique.forEach((f) => { const rev = res.results?.[getFlowCacheKey(f)] || res.results?.[f.target] || res.results?.[getFlowTargetKey(f)]; if (rev) { setCachedReview(f, f.target, rev, true); updated++; } });
      if (updated > 0) { flushCachedReviews(); success(res.usedRemote ? `已完成 ${updated} 个目标的 AI 深度研判` : `已使用内置知识库研判 ${updated} 个目标`); }
    } catch (e) { error((e as Error).message || '批量 AI 研判失败'); }
    finally { updateTargetSet(setPendingTargets, tks, false); }
  }, [setCachedReview, flushCachedReviews, success, error]);

  return { aiEnabled, handleToggleAI, setCachedReview, getCachedReview, flushCachedReviews, pendingTargets, reviewSingleFlow, reviewBatchFlows };
}

export function useAuditViewportPrefetch({
  active, aiEnabled, processedFlows, visibleFlowsCount, lastUpdated, flowScrollRef, tableContainerRef, getCachedReview, setCachedReview, flushCachedReviews,
}: {
  active: boolean; aiEnabled: boolean; processedFlows: AuditFlowRecord[]; visibleFlowsCount: number; lastUpdated: string;
  flowScrollRef: React.RefObject<HTMLDivElement>; tableContainerRef: React.RefObject<HTMLDivElement>;
  getCachedReview: (f: AuditFlowRecord) => AuditAIReview | null;
  setCachedReview: (flowOrKey: AuditFlowRecord | string, target: string, rev: AuditAIReview, skipStorage?: boolean) => void;
  flushCachedReviews: () => void;
}) {
  const [pendingPrefetchTargets, setPendingPrefetchTargets] = useState<Set<string>>(() => new Set());
  const [prefetchStatusText, setPrefetchStatusText] = useState('');
  const aiInFlightRef = useRef(false), aiRescheduleRef = useRef(false);

  const scheduleAIPrefetch = useCallback(async () => {
    if (!aiEnabled || !processedFlows.length) { setPrefetchStatusText(''); return; }
    if (aiInFlightRef.current) { aiRescheduleRef.current = true; return; }
    const vh = window.innerHeight || document.documentElement.clientHeight || 800;
    const isBox = Boolean(flowScrollRef.current && flowScrollRef.current.clientHeight > 0);
    const el = isBox ? flowScrollRef.current : tableContainerRef.current;
    const bounds = isBox && el ? el.getBoundingClientRect() : null;
    const vTop = bounds ? Math.max(0, bounds.top) : 0, vBot = bounds ? Math.min(vh, bounds.bottom) : vh;
    const rows = el?.querySelectorAll(isBox ? 'tbody tr' : '[data-audit-flow-row="1"]') || [];
    let firstVis = -1, lastVis = -1;
    rows.forEach((tr, idx) => { const r = tr.getBoundingClientRect(); if (r.height > 0 && r.bottom >= vTop - 40 && r.top <= vBot + 40) { if (firstVis === -1) firstVis = idx; lastVis = idx; } });
    if (firstVis === -1) { firstVis = 0; lastVis = Math.min(processedFlows.length - 1, 14); }
    const prefetchEnd = Math.min(processedFlows.length - 1, lastVis + Math.max(12, lastVis - firstVis + 1) * 2);
    const pickBatch = (start: number, end: number, max: number) => {
      const seen = new Set<string>(), out: AuditFlowRecord[] = [];
      for (let i = start; i <= end; i++) { const f = processedFlows[i]; if (!f) continue; const tk = getFlowTargetKey(f); if (!seen.has(tk) && !getCachedReview(f)) { seen.add(tk); out.push(f); if (out.length >= max) break; } }
      return out;
    };
    let batch = pickBatch(firstVis, lastVis, 8), label = '可视区';
    if (!batch.length) { batch = pickBatch(lastVis + 1, prefetchEnd, 10); label = '预取区'; }
    if (!batch.length) { setPrefetchStatusText(''); return; }
    aiInFlightRef.current = true; aiRescheduleRef.current = false;
    const targets = batch.map(getFlowTargetKey);
    if (label === '可视区') updateTargetSet(setPendingPrefetchTargets, targets, true);
    setPrefetchStatusText(`${label} ${batch.length} 条…`);
    try {
      const res = await clientApi.reviewAuditBatch(batch, false);
      if (res?.results) {
        let updated = false;
        batch.forEach((f) => { const rev = res.results[getFlowCacheKey(f)] || res.results[f.target] || res.results[getFlowTargetKey(f)]; if (rev) { setCachedReview(f, f.target, rev, true); updated = true; } });
        if (updated) flushCachedReviews();
      }
    } catch { /* silent */ }
    finally {
      aiInFlightRef.current = false; updateTargetSet(setPendingPrefetchTargets, targets, false); setPrefetchStatusText('');
      if (aiRescheduleRef.current) window.setTimeout(() => void scheduleAIPrefetch(), 80);
    }
  }, [aiEnabled, processedFlows, flowScrollRef, tableContainerRef, getCachedReview, setCachedReview, flushCachedReviews]);

  useEffect(() => {
    if (!active || !aiEnabled) { if (!aiEnabled) setPrefetchStatusText(''); return; }
    const t = window.setTimeout(() => void scheduleAIPrefetch(), 180);
    return () => window.clearTimeout(t);
  }, [active, aiEnabled, processedFlows.length, lastUpdated, scheduleAIPrefetch]);

  useEffect(() => {
    if (!active || !aiEnabled) return;
    let timer: number | null = null;
    const onScroll = () => { if (timer) window.clearTimeout(timer); timer = window.setTimeout(() => void scheduleAIPrefetch(), 320); };
    const scrollEl = flowScrollRef.current;
    window.addEventListener('scroll', onScroll, { passive: true }); scrollEl?.addEventListener('scroll', onScroll, { passive: true });
    return () => { window.removeEventListener('scroll', onScroll); scrollEl?.removeEventListener('scroll', onScroll); if (timer) window.clearTimeout(timer); };
  }, [active, aiEnabled, visibleFlowsCount, flowScrollRef, scheduleAIPrefetch]);

  return { pendingPrefetchTargets, prefetchStatusText };
}
