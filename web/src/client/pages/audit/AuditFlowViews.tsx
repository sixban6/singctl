import React, { useState } from 'react';
import { Ban, Bot, CheckSquare, ChevronDown, ChevronRight, Copy, Globe, Laptop, ShieldCheck, ShieldOff, Unplug, X } from 'lucide-react';
import { Badge, Button, formatBytes as fmtBytes } from '../../../ui';
import { AuditAIReview, AuditFlowRecord, AuditRouteRuleDeleteRequest, AuditRouteRuleUpsertRequest, ClientRoutingReport } from '../../types';
import { AuditActionCell } from './AuditActionCell';
import { AuditTargetGroup, formatCompactRule } from './auditFlowModel';
import { checkIsDualAlert, fmtBps, formatOutboundMeta, formatRelativeSeen, getFlowCacheKey, getFlowTargetKey, isProtectedBootstrapTarget } from './auditHelpers';

const THREAT_TONE: Record<string, 'danger' | 'warn' | 'accent' | 'ok'> = { high_risk: 'danger', suspicious: 'warn', notice: 'accent' };

export const AuditBulkBar: React.FC<{
  selectedCount: number; selectedActiveCount: number; visibleCount: number; busy: boolean;
  onSelectAllVisible: () => void; onClearSelection: () => void; onBlockBatch: (deviceOnly: boolean) => void;
  onWhitelistBatch: () => void; onReviewBatch: () => void; onCloseBatchConnections: () => void;
}> = ({ selectedCount, selectedActiveCount, visibleCount, busy, onSelectAllVisible, onClearSelection, onBlockBatch, onWhitelistBatch, onReviewBatch, onCloseBatchConnections }) => {
  if (!selectedCount) return null;
  return (
    <div className="fixed bottom-mobile-nav inset-x-3 md:sticky md:inset-x-auto md:bottom-3 md:mx-4 md:mb-3 z-30 rounded-2xl border border-accent/45 bg-slate-900/95 backdrop-blur-xl shadow-2xl px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2.5 animate-sc-in">
      <div className="flex items-center gap-2.5 text-xs">
        <span className="inline-flex items-center gap-1.5 font-semibold text-primary"><CheckSquare className="w-4 h-4 text-accent" />已选 <span className="font-mono tnum text-accent">{selectedCount}</span> 条</span>
        {selectedCount < visibleCount && <button type="button" onClick={onSelectAllVisible} className="text-accent hover:underline cursor-pointer">全选当前可见 ({visibleCount})</button>}
        <button type="button" onClick={onClearSelection} className="inline-flex items-center gap-0.5 text-muted hover:text-primary cursor-pointer"><X className="w-3.5 h-3.5" />清空</button>
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <Button size="xs" variant="danger" loading={busy} icon={<Laptop className="w-3 h-3" />} onClick={() => onBlockBatch(true)} title="仅对所选记录的来源设备批量添加阻断规则（单次原子重载）">仅设备批量拉黑</Button>
        <Button size="xs" variant="secondary" className="border-rose-500/35 text-rose-300 hover:bg-rose-500/15" disabled={busy} icon={<Globe className="w-3 h-3" />} onClick={() => onBlockBatch(false)} title="对所选目标执行全屋批量拉黑（单次原子重载）">全屋拉黑</Button>
        <Button size="xs" variant="secondary" disabled={busy} icon={<ShieldCheck className="w-3 h-3" />} onClick={onWhitelistBatch}>批量放行</Button>
        <Button size="xs" variant="secondary" disabled={busy} icon={<Bot className="w-3 h-3" />} onClick={onReviewBatch}>批量 AI 研判</Button>
        {selectedActiveCount > 0 && <Button size="xs" variant="secondary" disabled={busy} icon={<Unplug className="w-3 h-3" />} onClick={onCloseBatchConnections}>断开活跃 ({selectedActiveCount})</Button>}
      </div>
    </div>
  );
};

export const AuditTargetGroupList: React.FC<{
  groups: AuditTargetGroup[]; busyFlowKeys: Set<string>; getCachedReview: (f: AuditFlowRecord) => AuditAIReview | null;
  onSelectFlowDetail: (flowKey: string) => void; onBlockGlobal: (sampleFlow: AuditFlowRecord) => void;
  onWhitelistAction: (action: 'add' | 'remove', target: string) => void; onCopyTarget: (target: string) => void; emptyText: string;
}> = ({ groups, busyFlowKeys, getCachedReview, onSelectFlowDetail, onBlockGlobal, onWhitelistAction, onCopyTarget, emptyText }) => {
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const toggleExpand = (k: string) => setExpanded((p) => { const n = new Set(p); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  if (!groups.length) return <div className="py-12 px-4 text-center text-xs sm:text-sm text-muted">{emptyText}</div>;

  return (
    <div className="divide-y divide-[var(--border-subtle)] md:max-h-[68vh] md:min-h-[360px] md:overflow-y-auto md:overscroll-contain">
      {groups.map((g) => {
        const isOpen = expanded.has(g.targetKey), rev = getCachedReview(g.sampleFlow);
        const busy = g.flows.some((f) => busyFlowKeys.has(getFlowCacheKey(f)));
        const riskTone = g.allWhitelisted ? 'ok' : (THREAT_TONE[g.maxThreat] || 'ok');
        return (
          <div key={g.targetKey}>
            <div onClick={() => toggleExpand(g.targetKey)} className="px-3.5 sm:px-5 py-3 hover:bg-surfaceHover/55 transition-colors cursor-pointer flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <span className="mt-0.5 text-muted shrink-0">{isOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}</span>
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-mono text-xs font-semibold text-primary break-all">{g.target}</span>
                    <button type="button" onClick={(e) => { e.stopPropagation(); onCopyTarget(g.target); }} className="text-muted hover:text-primary p-0.5 cursor-pointer" title="复制目标"><Copy className="w-3 h-3" /></button>
                    <Badge tone="neutral"><span className="inline-flex items-center gap-1"><Laptop className="w-2.5 h-2.5" />{g.deviceCount} 台设备</span></Badge>
                    {g.appName && <Badge tone="accent">{g.appName}</Badge>}
                    {g.pcdnKind === 'upload' && <Badge tone="danger">PCDN 偷跑</Badge>}
                    {g.pcdnKind === 'swarm' && <Badge tone="danger">PCDN 蜂群</Badge>}
                    <Badge tone={riskTone}>{g.allWhitelisted ? '已放行' : `${g.maxThreatLabel} · ${g.maxRiskScore}分`}</Badge>
                    {rev && <Badge tone={rev.verdict === 'safe_to_block' ? 'danger' : rev.verdict === 'caution' ? 'warn' : 'accent'}>AI: {rev.verdictText}</Badge>}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
                    <span className="truncate max-w-md">涉及设备: {g.deviceLabels.slice(0, 4).join('、')}{g.deviceLabels.length > 4 ? ` 等 ${g.deviceLabels.length} 台` : ''}</span>
                    <span className="font-mono tnum">{g.activeConns > 0 ? <span className="text-emerald-400 font-semibold">{g.activeConns} 活跃</span> : '历史'} / {g.connCount} 次 · {formatRelativeSeen(g.lastSeen)}</span>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-3 shrink-0" onClick={(e) => e.stopPropagation()}>
                <div className="text-right font-mono tnum text-[11px] whitespace-nowrap space-y-0.5">
                  <div><span className="text-[10px] font-sans text-muted mr-1.5">实时</span>
                    {g.currentUploadBps > 0 || g.currentDownloadBps > 0 ? <span><span className={g.currentUploadBps > 0 ? 'text-emerald-400 font-semibold' : 'text-muted'}>↑{fmtBps(g.currentUploadBps)}</span> <span className={g.currentDownloadBps > 0 ? 'text-sky-400' : 'text-muted'}>↓{fmtBps(g.currentDownloadBps)}</span></span> : <span className="text-muted">{g.activeConns > 0 ? '空闲' : '—'}</span>}
                  </div>
                  <div className="text-secondary"><span className="text-[10px] font-sans text-muted mr-1.5">累计</span>↑{fmtBytes(g.uploadBytes)} / ↓{fmtBytes(g.downloadBytes)}</div>
                </div>
                {!isProtectedBootstrapTarget(g.target) ? (
                  <div className="flex items-center gap-1.5">
                    <Button size="xs" variant="danger" loading={busy} icon={<Ban className="w-3 h-3" />} onClick={() => onBlockGlobal(g.sampleFlow)}>全屋拉黑</Button>
                    <Button size="xs" variant={g.allWhitelisted ? 'ghost' : 'secondary'} disabled={busy} icon={g.allWhitelisted ? <ShieldOff className="w-3 h-3" /> : <ShieldCheck className="w-3 h-3" />}
                      onClick={() => onWhitelistAction(g.allWhitelisted ? 'remove' : 'add', g.target)}>{g.allWhitelisted ? '移出' : '放行'}</Button>
                  </div>
                ) : <Badge tone="neutral">核心保护</Badge>}
              </div>
            </div>
            {isOpen && (
              <div className="bg-surface2/45 border-t border-subtle/70 divide-y divide-[var(--border-subtle)]/60">
                {g.flows.map((f) => {
                  const fk = getFlowCacheKey(f), outMeta = formatOutboundMeta(f.outbound);
                  return (
                    <div key={fk} onClick={() => onSelectFlowDetail(fk)} className="pl-10 pr-4 py-2 hover:bg-surfaceHover/50 transition-colors cursor-pointer flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className="font-medium text-primary">{f.deviceName || f.deviceIp}</span>
                        <span className="font-mono text-[11px] text-muted">{f.deviceIp}</span>
                        <span className="uppercase font-mono text-[10.5px] text-muted">{f.network}{f.destPort ? `:${f.destPort}` : ''}</span>
                        <Badge tone={outMeta.tone}>{outMeta.label}</Badge>
                        {f.rule && <span className="font-mono text-[10.5px] text-muted truncate max-w-[180px]">{f.rule}</span>}
                      </div>
                      <div className="flex items-center gap-3 font-mono tnum text-[11px] text-secondary">
                        {(f.activeConns || 0) > 0 && <span className="text-emerald-400">{f.activeConns}活跃 · ↑{fmtBps(f.currentUploadBps)}</span>}
                        <span>↑{fmtBytes(f.uploadBytes)} / ↓{fmtBytes(f.downloadBytes)}</span><span className="text-accent">详情 →</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

export const AuditFlowMobileCards: React.FC<{
  flows: AuditFlowRecord[]; selectedKeys: Set<string>; busyFlowKeys: Set<string>; pendingTargets: Set<string>;
  filterTransitioning: boolean; isAuditOnlyMode: boolean; routingReport?: ClientRoutingReport | null;
  getCachedReview: (f: AuditFlowRecord) => AuditAIReview | null; onToggleSelect: (fk: string) => void; onSelectFlowDetail: (fk: string) => void;
  onMarkPointerInteraction: () => void; onReviewSingleFlow: (f: AuditFlowRecord, force: boolean) => void;
  onBlockFlow: (f: AuditFlowRecord, deviceOnly: boolean) => void; onWhitelistAction: (action: 'add' | 'remove', target: string) => void;
  onCloseFlowConnections: (f: AuditFlowRecord) => void; onSetThrottle: (f: AuditFlowRecord, rateKbps: number) => void;
  onUpsertRouteRule?: (req: AuditRouteRuleUpsertRequest) => void; onDeleteRouteRule?: (req: AuditRouteRuleDeleteRequest) => void;
  onFilterByDevice: (f: AuditFlowRecord) => void; onFilterByChain: (chain: string) => void; onFilterBySubnet: (cidr: string) => void;
  onCopyTarget: (target: string) => void; emptyText: string;
}> = ({
  flows, selectedKeys, busyFlowKeys, pendingTargets, filterTransitioning, isAuditOnlyMode,
  routingReport = null, getCachedReview, onToggleSelect, onSelectFlowDetail, onMarkPointerInteraction,
  onReviewSingleFlow, onBlockFlow, onWhitelistAction, onCloseFlowConnections, onSetThrottle,
  onUpsertRouteRule, onDeleteRouteRule, onFilterByDevice, onFilterByChain, onFilterBySubnet, onCopyTarget, emptyText,
}) => {
  if (!flows.length) return <div className="py-12 px-4 text-center text-xs text-muted">{emptyText}</div>;
  return (
    <div className="divide-y divide-[var(--border-subtle)]">
      {flows.map((f) => {
        const fk = getFlowCacheKey(f), tk = getFlowTargetKey(f), rev = getCachedReview(f);
        const dual = checkIsDualAlert(f, rev), checked = selectedKeys.has(fk);
        const outMeta = formatOutboundMeta(f.outbound), activeCnt = Number(f.activeConns || 0);
        const upPct = Math.min(100, Math.round(((f.uploadBytes || 0) / Math.max(1, (f.uploadBytes || 0) + (f.downloadBytes || 0))) * 100));
        const riskTone = f.state === 'whitelisted' ? 'ok' : (THREAT_TONE[f.threat] || 'ok');
        return (
          <div key={fk} data-audit-flow-row="1" onClick={() => onSelectFlowDetail(fk)}
            className={`audit-mobile-card p-3.5 space-y-2.5 transition-colors cursor-pointer ${dual ? 'bg-rose-500/[0.06]' : checked ? 'bg-accent/[0.06]' : ''}`}>
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-start gap-2 min-w-0 flex-1">
                <input type="checkbox" checked={checked} onClick={(e) => e.stopPropagation()} onChange={() => onToggleSelect(fk)} className="mt-1 accent-emerald-500 shrink-0" aria-label={`选择 ${f.target}`} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1 flex-wrap">
                    <span className="font-mono text-xs font-semibold text-primary break-all">{f.target}</span>
                    {f.destPort ? <span className="font-mono text-[10.5px] text-muted">:{f.destPort}</span> : null}
                    <button type="button" onClick={(e) => { e.stopPropagation(); onCopyTarget(f.target); }} className="text-muted hover:text-primary p-0.5" title="复制目标"><Copy className="w-3 h-3" /></button>
                  </div>
                  <div className="mt-1 flex items-center gap-1.5 flex-wrap text-[11px] text-muted">
                    <button type="button" onClick={(e) => { e.stopPropagation(); onFilterByDevice(f); }} className="font-medium text-secondary hover:text-accent">{f.deviceName || f.deviceIp}</button>
                    <span className="uppercase font-mono text-[10px]">{f.network}</span>
                    {f.rule && <span className="px-1.5 py-0.5 rounded bg-surface2 border border-subtle font-mono text-[10px]">{formatCompactRule(f.rule)}</span>}
                    {!(isAuditOnlyMode && outMeta.tone === 'neutral') && <button type="button" onClick={(e) => { e.stopPropagation(); onFilterByChain(f.outbound || 'DIRECT'); }}><Badge tone={outMeta.tone}>{outMeta.label}</Badge></button>}
                  </div>
                </div>
              </div>
              <Badge tone={riskTone} dot={f.threat === 'high_risk' || f.threat === 'suspicious'}>{f.state === 'whitelisted' ? '已放行' : `${f.threatLabel || '正常'} · ${f.riskScore || 0}`}</Badge>
            </div>
            <div className="rounded-xl bg-surface2/55 border border-subtle/80 px-2.5 py-2 space-y-1.5">
              <div className="flex items-center justify-between gap-2 font-mono tnum text-[11px]">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${activeCnt > 0 ? 'bg-emerald-400 animate-pulse' : 'bg-slate-600'}`} />
                  <span className="text-[10px] text-muted font-sans shrink-0">实时</span>
                  {activeCnt > 0 && ((f.currentUploadBps || 0) > 0 || (f.currentDownloadBps || 0) > 0) ? (
                    <span className="truncate"><span className={(f.currentUploadBps || 0) > 0 ? 'text-emerald-400 font-semibold' : 'text-muted'}>↑{fmtBps(f.currentUploadBps)}</span> <span className={(f.currentDownloadBps || 0) > 0 ? 'text-sky-400' : 'text-muted'}>↓{fmtBps(f.currentDownloadBps)}</span></span>
                  ) : activeCnt > 0 ? <span className="text-muted">空闲</span> : <span className="text-muted">历史 · {formatRelativeSeen(f.lastSeen)}</span>}
                </div>
                <div className="flex items-center gap-1.5 shrink-0"><span className="text-[10px] text-muted font-sans">累计</span><span className="text-secondary">↑{fmtBytes(f.uploadBytes)} / ↓{fmtBytes(f.downloadBytes)}</span></div>
              </div>
              <div className="h-1 rounded-full bg-sky-500/35 overflow-hidden"><div className="h-full bg-emerald-400" style={{ width: `${upPct}%` }} /></div>
            </div>
            {(f.reasons?.[0] || rev) && (
              <div className="text-[11px] space-y-1">
                {f.reasons?.[0] && <div className="text-secondary line-clamp-1">{f.reasons[0]}</div>}
                {rev ? <div className="flex items-center gap-1.5 flex-wrap"><Badge tone={rev.verdict === 'safe_to_block' ? 'danger' : rev.verdict === 'caution' ? 'warn' : 'accent'}>{rev.verdictText}</Badge><span className="text-muted line-clamp-1">{rev.category} · {rev.impact}</span></div>
                  : !pendingTargets.has(tk) && <div onClick={(e) => e.stopPropagation()}><Button size="xs" variant="ghost" icon={<Bot className="w-3 h-3" />} onClick={() => onReviewSingleFlow(f, false)}>AI 研判</Button></div>}
              </div>
            )}
            <div className="pt-0.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-1 flex-wrap">
                {f.pcdnKind === 'upload' && <Badge tone="danger">PCDN 偷跑</Badge>}
                {f.pcdnKind === 'swarm' && <Badge tone="danger">PCDN 蜂群</Badge>}
                {(f.throttledRateKbps || 0) > 0 && <Badge tone="accent">限速 {f.throttledRateKbps}K</Badge>}
              </div>
              <AuditActionCell flow={f} isBusy={busyFlowKeys.has(fk)} isDualAlert={dual} disabled={filterTransitioning} isAuditOnlyMode={isAuditOnlyMode} routingReport={routingReport}
                onMarkPointerInteraction={onMarkPointerInteraction} onBlockFlow={onBlockFlow} onWhitelistAction={onWhitelistAction} onCloseFlowConnections={onCloseFlowConnections}
                onSetThrottle={onSetThrottle} onUpsertRouteRule={onUpsertRouteRule} onDeleteRouteRule={onDeleteRouteRule} onFilterByDevice={onFilterByDevice}
                onFilterBySubnet={onFilterBySubnet} onCopyTarget={onCopyTarget} />
            </div>
          </div>
        );
      })}
    </div>
  );
};
