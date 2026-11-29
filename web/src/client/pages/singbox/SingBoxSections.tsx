import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  ArrowDown, ArrowRightLeft, ArrowUp, ArrowUpCircle, Box, Check, ChevronDown, FileCode, Laptop, Link2,
  Play, Plus, Power, RefreshCw, RotateCcw, RotateCw, Save, Search, SlidersHorizontal, Sparkles, Trash2, X, Zap,
} from 'lucide-react';
import { Badge, Button, FIELD_CLS, FormField, InfoBanner, SectionCard, ToggleSwitch, useToast } from '../../../ui';
import { useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import {
  AuditRouteRuleDeleteRequest, AuditRouteRuleUpsertRequest, ClientConfigSubDTO, ClientRoutingPresetState,
  ClientRoutingReport, ClientSingBoxStatus, SbConfigResponse, SbProxiesSnapshot, SbProxyMode, SbTrafficSnapshot,
} from '../../types';

const MODE_OPTIONS: { key: SbProxyMode; label: string; activePillLabel: string; tag: string; hint: string; recommended?: boolean }[] = [
  { key: 'rule', label: '智能分流', activePillLabel: '智能分流', tag: '默认', hint: '按分流规则智能决定直连与代理（日常默认推荐）', recommended: true },
  { key: 'global', label: '全局代理', activePillLabel: '全局代理中', tag: '排障', hint: '临时排障：除基础放行外全部流量经 GLOBAL 策略组代理' },
  { key: 'direct', label: '全局直连', activePillLabel: '全局直连中', tag: '直连', hint: '临时对比：所有流量暂走宽带直连，排查代理链路问题' },
];

const formatByteRate = (bytesPerSec: number) => {
  const v = Math.max(0, Number(bytesPerSec) || 0);
  return v < 1024 ? `${v.toFixed(0)} B/s` : v < 1048576 ? `${(v / 1024).toFixed(1)} KB/s` : `${(v / 1048576).toFixed(2)} MB/s`;
};

export const SingBoxControlBar: React.FC<{
  sb?: ClientSingBoxStatus; sbRunning: boolean; busy: boolean; traffic: SbTrafficSnapshot | null;
  currentMode: SbProxyMode; switchingMode: boolean; hideRoutingModeSwitch?: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
  onNavigate: (tab: string, sub?: string) => void; onModeSwitch: (nextMode: SbProxyMode) => void;
}> = ({ sb, sbRunning, busy, traffic, currentMode, switchingMode, hideRoutingModeSwitch = false, onAction, onNavigate, onModeSwitch }) => {
  const [modeMenuOpen, setModeMenuOpen] = useState(false);
  const [modeMenuPos, setModeMenuPos] = useState<{ top: number; left: number; width: number } | null>(null);
  const modeTriggerRef = useRef<HTMLButtonElement>(null), modeDropdownRef = useRef<HTMLDivElement>(null);

  const updateModeMenuPosition = useCallback(() => {
    const trigger = modeTriggerRef.current;
    if (!trigger || typeof window === 'undefined') return;
    const rect = trigger.getBoundingClientRect(), vw = window.innerWidth, vh = window.innerHeight, menuWidth = vw < 640 ? 156 : 176, margin = 12;
    const left = Math.min(Math.max(margin, rect.left + rect.width / 2 < vw / 2 ? rect.left : rect.right - menuWidth), Math.max(margin, vw - menuWidth - margin));
    const estHeight = modeDropdownRef.current?.offsetHeight || 116, bottomSafe = vw < 768 ? 76 : 16;
    let top = rect.bottom + 6;
    if (top + estHeight > vh - bottomSafe && rect.top - estHeight - 6 > margin) top = rect.top - estHeight - 6;
    setModeMenuPos({ top, left, width: menuWidth });
  }, []);

  useLayoutEffect(() => {
    if (!modeMenuOpen) return;
    updateModeMenuPosition();
    window.addEventListener('resize', updateModeMenuPosition);
    window.addEventListener('scroll', updateModeMenuPosition, true);
    return () => { window.removeEventListener('resize', updateModeMenuPosition); window.removeEventListener('scroll', updateModeMenuPosition, true); };
  }, [modeMenuOpen, updateModeMenuPosition]);

  useEffect(() => {
    if (!modeMenuOpen) return;
    const onDown = (e: PointerEvent) => { const t = e.target as Node; if (!modeTriggerRef.current?.contains(t) && !modeDropdownRef.current?.contains(t)) setModeMenuOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setModeMenuOpen(false); };
    document.addEventListener('pointerdown', onDown); document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('pointerdown', onDown); document.removeEventListener('keydown', onKey); };
  }, [modeMenuOpen]);

  const currentModeMeta = MODE_OPTIONS.find((m) => m.key === currentMode) || MODE_OPTIONS[0], isNonDefault = currentMode !== 'rule';
  const memMB = (Number(traffic?.memory) || 0) / 1048576, memLabel = memMB > 0 ? `${memMB.toFixed(0)} MB` : '';

  return (
    <div className="console-card rounded-2xl px-4 py-3 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-2">
        {sbRunning ? <Button size="sm" variant="secondary" disabled={busy} icon={<RotateCw className="w-3.5 h-3.5" />} onClick={() => onAction('sb-restart')}>重启内核</Button>
          : <Button size="sm" variant="primary" disabled={busy} icon={<Play className="w-3.5 h-3.5" />} onClick={() => onAction('sb-start')}>启动内核</Button>}
        <Button size="sm" variant="secondary" disabled={busy} icon={<ArrowUpCircle className="w-3.5 h-3.5" />} onClick={() => onAction(sb?.installed ? 'sb-update' : 'sb-install')}>{sb?.installed ? '更新内核' : '安装内核'}</Button>
        {sbRunning && <Button size="sm" variant="danger" disabled={busy} icon={<Power className="w-3.5 h-3.5" />} onClick={() => onAction('sb-stop', {}, '确认停止 sing-box？这会中断当前代理连接。')}>停止内核</Button>}
        <span className="hidden sm:inline-block h-4 w-px bg-slate-800 mx-0.5" aria-hidden="true" />
        <Button size="sm" variant="secondary" disabled={busy} onClick={() => onAction('sb-gen')} icon={<Sparkles className="w-3.5 h-3.5" />}>从订阅生成配置</Button>
      </div>

      {sbRunning && (
        <div className="flex flex-wrap items-center justify-between sm:justify-end gap-2">
          <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 text-[11px] sm:text-xs font-mono tnum">
            <div className="inline-flex items-center gap-1.5 sm:gap-2 px-2 sm:px-2.5 py-1 rounded-lg bg-surface2 border border-subtle text-secondary">
              <span className="inline-flex items-center gap-0.5 text-cyan-300"><ArrowUp className="w-3 h-3" />{formatByteRate(traffic?.up ?? 0)}</span>
              <span className="opacity-30">|</span>
              <span className="inline-flex items-center gap-0.5 text-emerald-300"><ArrowDown className="w-3 h-3" />{formatByteRate(traffic?.down ?? 0)}</span>
            </div>
            <button type="button" onClick={() => onNavigate('audit')} title="点击前往「行为与审计」查看设备与活跃连接"
              className="inline-flex items-center gap-1 sm:gap-1.5 px-2 sm:px-2.5 py-1 rounded-lg bg-surface2 border border-subtle text-secondary hover:text-primary hover:border-strong transition-colors cursor-pointer">
              <Box className="w-3 h-3 text-muted shrink-0" /><span><span className="hidden sm:inline">连接 </span>{traffic?.connections ?? 0}</span>
            </button>
            {memLabel && <span className="hidden sm:inline-flex items-center px-2 py-1 rounded-lg bg-surface2 border border-subtle text-muted">内存 {memLabel}</span>}
          </div>

          {!hideRoutingModeSwitch && (
            <div className="shrink-0">
              <button ref={modeTriggerRef} type="button" disabled={switchingMode} aria-haspopup="listbox" aria-expanded={modeMenuOpen} title={currentModeMeta.hint}
                onClick={() => setModeMenuOpen((p) => { if (!p) updateModeMenuPosition(); return !p; })}
                className={`inline-flex items-center gap-1.5 h-8 px-2.5 sm:px-3 rounded-xl text-xs font-medium border transition-all cursor-pointer disabled:opacity-60 ${
                  isNonDefault ? 'bg-amber-500/15 text-amber-300 border-amber-500/35 hover:bg-amber-500/25' : 'bg-surface2 text-primary border-subtle hover:border-strong'
                }`}>
                {isNonDefault ? <Zap className="w-3.5 h-3.5 text-amber-400 shrink-0" /> : <SlidersHorizontal className="w-3.5 h-3.5 text-emerald-400 shrink-0" />}
                <span>{currentModeMeta.activePillLabel}</span>
                <ChevronDown className={`w-3.5 h-3.5 opacity-75 transition-transform ${modeMenuOpen ? 'rotate-180' : ''}`} />
              </button>
              {modeMenuOpen && modeMenuPos && typeof document !== 'undefined' && createPortal(
                <div ref={modeDropdownRef} role="listbox" aria-label="切换分流策略" style={{ top: `${modeMenuPos.top}px`, left: `${modeMenuPos.left}px`, width: `${modeMenuPos.width}px` }}
                  className="fixed z-[100] rounded-xl bg-slate-900/95 backdrop-blur-xl border border-slate-700/90 shadow-2xl shadow-black/60 p-1 space-y-0.5">
                  {MODE_OPTIONS.map((opt) => {
                    const active = currentMode === opt.key;
                    return (
                      <button key={opt.key} type="button" role="option" aria-selected={active} disabled={switchingMode} title={opt.hint}
                        onClick={() => { setModeMenuOpen(false); onModeSwitch(opt.key); }}
                        className={`w-full text-left px-2.5 py-2 sm:py-1.5 rounded-lg transition-colors cursor-pointer flex items-center justify-between gap-1.5 ${active ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/25' : 'text-slate-200 hover:bg-slate-800/85 border border-transparent'}`}>
                        <div className="flex items-center gap-1.5 min-w-0"><span className="text-xs font-medium truncate">{opt.label}</span><span className={`text-[10px] leading-none px-1 py-0.5 rounded shrink-0 ${opt.recommended ? 'bg-emerald-500/15 text-emerald-400' : 'bg-slate-800 text-slate-400'}`}>{opt.tag}</span></div>
                        {active && <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />}
                      </button>
                    );
                  })}
                </div>, document.body)}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const MATCH_LABEL: Record<string, string> = { domain: '精确域名', ip_cidr: 'IP/CIDR' };

export const SmartRoutingSection: React.FC<{
  routing: ClientRoutingReport | null; routingLoading: boolean; sbRunning: boolean; proxiesSnap: SbProxiesSnapshot | null;
  savingId: string | null; resetting: boolean; customRuleBusy?: boolean; onReload: () => void; onOpenResetConfirm: () => void;
  onUpdatePreset: (item: ClientRoutingPresetState, nextEnabled: boolean, nextOutbound?: string, toastLabel?: string) => void;
  onUpsertCustomRule?: (req: AuditRouteRuleUpsertRequest) => void;
  onDeleteCustomRule?: (req: AuditRouteRuleDeleteRequest) => void; onJumpToGroup: (groupTag: string) => void;
}> = ({ routing, routingLoading, sbRunning, proxiesSnap, savingId, resetting, customRuleBusy = false, onReload, onOpenResetConfirm, onUpdatePreset, onUpsertCustomRule, onDeleteCustomRule, onJumpToGroup }) => {
  const [activeCategory, setActiveCategory] = useState('ai'), [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    if (activeCategory !== 'all' && routing?.categories?.length && !routing.categories.some((c) => c.id === activeCategory)) setActiveCategory(routing.categories[0].id);
  }, [routing, activeCategory]);

  const categoryCounts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const it of routing?.items || []) c[it.category] = (c[it.category] || 0) + 1;
    return c;
  }, [routing]);

  const groupMap = useMemo(() => new Map((proxiesSnap?.groups || []).map((g) => [g.name, g])), [proxiesSnap]);
  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (routing?.items || []).filter((it) => {
      if (!q && activeCategory !== 'all' && it.category !== activeCategory) return false;
      return !q || [it.name, it.id, it.description, it.domainsSummary, it.effectiveDest, it.categoryLabel].some((s) => s.toLowerCase().includes(q));
    });
  }, [routing, activeCategory, searchQuery]);

  const isCrossCategoryView = activeCategory === 'all' || Boolean(searchQuery.trim()), directLabel = routing?.directTag || '#DC';
  const catBtnCls = (on: boolean) => `px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${on ? 'bg-[var(--accent)] text-white shadow-sm' : 'bg-surface2 text-secondary hover:text-primary border border-subtle'}`;
  const customRules = routing?.customRules || [];

  return (
    <SectionCard title="智能分流开关中心" icon={<SlidersHorizontal className="w-4 h-4" />}
      subtitle={routing ? `已开启 ${routing.enabledCount}/${routing.totalCount} 项代理分流 · 关闭默认直连 (${routing.directTag}) · 切换后即时热生效` : '加载分流规则列表…'}
      actions={<div className="flex flex-wrap items-center gap-2">{routing && routing.customCount > 0 && <Badge tone="accent">已自定义 {routing.customCount} 项</Badge>}<Button size="xs" loading={routingLoading} onClick={onReload} icon={<RefreshCw className="w-3 h-3" />}>刷新</Button><Button size="xs" variant="ghost" disabled={!routing || resetting || !!savingId} onClick={onOpenResetConfirm} icon={<RotateCcw className="w-3 h-3" />}>恢复推荐默认</Button></div>}>
      <div className="space-y-4">
        {routing && !routing.hasConfig && <InfoBanner tone="warn">尚未检测到 <code className="font-mono">config.json</code>，当前预设策略将预先保存，点击上方「从订阅生成配置」或启动内核时自动生效。</InfoBanner>}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-1 sm:pb-0 sm:flex-wrap">
            {(routing?.categories || []).map((cat) => <button key={cat.id} type="button" onClick={() => setActiveCategory(cat.id)} className={catBtnCls(!searchQuery.trim() && activeCategory === cat.id)}>{cat.label} ({categoryCounts[cat.id] || 0})</button>)}
            <button type="button" onClick={() => setActiveCategory('all')} className={catBtnCls(!searchQuery.trim() && activeCategory === 'all')}>全部 ({routing?.items.length ?? 0})</button>
          </div>
          <div className="relative w-full lg:w-64 shrink-0">
            <Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input type="text" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="搜索服务或域名…" className="sc-input w-full h-8 pl-8 pr-7 text-xs" />
            {searchQuery && <button type="button" onClick={() => setSearchQuery('')} aria-label="清空搜索" className="absolute right-2 top-1/2 -translate-y-1/2 text-muted hover:text-primary cursor-pointer"><X className="w-3.5 h-3.5" /></button>}
          </div>
        </div>

        {!searchQuery.trim() && activeCategory !== 'all' && routing?.categories && (
          <div className="rounded-xl bg-surface2/70 border border-subtle px-3.5 py-2 text-xs text-secondary">{routing.categories.find((c) => c.id === activeCategory)?.description}</div>
        )}

        {routingLoading && !routing ? <div className="py-10 text-center text-xs text-muted">正在加载分流规则…</div>
          : filteredItems.length === 0 ? <div className="py-10 text-center text-xs text-muted">未找到匹配「{searchQuery}」的分流服务</div>
          : (
            <div className="divide-y divide-subtle rounded-xl border border-subtle bg-surface1 overflow-hidden">
              {filteredItems.map((item) => {
                const isSaving = savingId === item.id, groupOptions = routing?.groups || [];
                const liveGroup = item.enabled ? groupMap.get(item.effectiveDest) : undefined, resolvedLeaf = liveGroup?.resolvedNode || liveGroup?.now;
                return (
                  <div key={item.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 hover:bg-surface2/40 transition-colors">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-primary">{item.name}</span>
                        {isCrossCategoryView && <span className="text-[11px] px-2 py-0.5 rounded-md bg-surface2 text-secondary border border-subtle">{item.categoryLabel}</span>}
                        {item.enabled ? <Badge tone={item.effectiveDest === '#VPS' || item.effectiveDest === 'AI' ? 'accent' : 'ok'}>走 {item.effectiveDest}</Badge> : <Badge tone="neutral">直连 {directLabel}</Badge>}
                        {item.enabled && sbRunning && resolvedLeaf && (
                          <button type="button" onClick={() => onJumpToGroup(item.effectiveDest)} title={`点击前往「节点选择」切换 ${item.effectiveDest} 的具体节点`}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-surface2/80 border border-subtle text-secondary hover:text-primary hover:border-strong transition-colors cursor-pointer max-w-[240px]">
                            <span className="truncate">→ {resolvedLeaf}{(liveGroup?.resolvedDelay || 0) > 0 ? ` (${liveGroup?.resolvedDelay}ms)` : ''}</span>
                          </button>
                        )}
                        {item.customized && <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 border border-amber-500/20">已自定义</span>}
                      </div>
                      <p className="text-xs text-secondary leading-relaxed">{item.description}</p>
                      <div className="text-[11px] font-mono text-muted truncate">{item.domainsSummary}</div>
                    </div>
                    <div className="flex items-center justify-between sm:justify-end gap-3 w-full sm:w-auto shrink-0 pt-1 sm:pt-0">
                      <div className="flex items-center gap-1.5 flex-1 min-w-0 sm:flex-initial">
                        <span className="text-[11px] text-muted hidden md:inline">节点组</span>
                        <select aria-label={`${item.name} 目标策略组`} value={item.selectedGroup} disabled={isSaving || resetting || groupOptions.length === 0}
                          onChange={(e) => {
                            const nextGroup = e.target.value;
                            if (nextGroup) onUpdatePreset(item, true, nextGroup, item.enabled ? `「${item.name}」分流组已切换至 ${nextGroup}（${routing?.hasConfig ? '已热生效' : '已保存'}）` : `已开启「${item.name}」并指派至 ${nextGroup}（${routing?.hasConfig ? '已热生效' : '已保存'}）`);
                          }}
                          title={item.enabled ? `当前流量路由至 ${item.selectedGroup}，可独立切换其他分组` : `当前直连 ${directLabel}，选择分组或开启右侧开关后即刻代理`}
                          className={`sc-input h-8 px-2.5 text-xs font-mono w-full sm:w-auto min-w-[104px] transition-opacity ${item.enabled ? 'text-primary' : 'text-muted opacity-70'}`}>
                          {!groupOptions.some((g) => g.tag === item.selectedGroup) && item.selectedGroup && <option value={item.selectedGroup}>{item.selectedGroup}</option>}
                          {groupOptions.map((g) => <option key={g.tag} value={g.tag}>{g.tag}{g.tag === item.defaultOutbound ? ' (推荐)' : ''}</option>)}
                        </select>
                      </div>
                      <ToggleSwitch checked={item.enabled} disabled={isSaving || resetting} label={`切换 ${item.name} 分流开关`} onChange={(next) => onUpdatePreset(item, next)} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}

        {routing && customRules.length > 0 && onUpsertCustomRule && onDeleteCustomRule && (
          <div className="pt-3 border-t border-subtle space-y-2.5">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2 text-xs font-semibold text-primary"><ArrowRightLeft className="w-3.5 h-3.5 text-accent" /><span>审计页快捷定向出口规则 ({customRules.length})</span></div>
              <span className="text-[11px] text-muted">优先级高于上方内置预设（同时作用于路由与 DNS）</span>
            </div>
            <div className="divide-y divide-subtle rounded-xl border border-subtle bg-surface1 overflow-hidden">
              {customRules.map((r) => (
                <div key={`${r.matchType || 'domain_suffix'}|${r.target}|${r.sourceIp || ''}`} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3.5 py-2.5 hover:bg-surface2/40 transition-colors">
                  <div className="flex items-center gap-1.5 flex-wrap min-w-0">
                    <span className="font-mono text-xs font-semibold text-primary break-all">{r.target}</span>
                    <Badge tone="neutral">{MATCH_LABEL[r.matchType || ''] || '主域名'}</Badge>
                    {r.sourceIp && <Badge tone="accent"><span className="inline-flex items-center gap-1 font-mono"><Laptop className="w-2.5 h-2.5" />{r.sourceIp}</span></Badge>}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <select aria-label={`修改 ${r.target} 定向出口`} disabled={customRuleBusy || resetting} value={r.outbound}
                      onChange={(e) => { if (e.target.value && e.target.value !== r.outbound) onUpsertCustomRule({ target: r.target, matchType: r.matchType, outbound: e.target.value, sourceIp: r.sourceIp, closeConnections: true }); }}
                      className="sc-input h-8 px-2 text-xs font-mono min-w-[110px]">
                      <option value="direct">直连 {directLabel}</option>
                      {(routing.groups || []).map((g) => <option key={g.tag} value={g.tag}>{g.tag}</option>)}
                    </select>
                    <Button size="xs" variant="ghost" disabled={customRuleBusy || resetting} icon={<Trash2 className="w-3.5 h-3.5 text-rose-400" />}
                      onClick={() => onDeleteCustomRule({ target: r.target, matchType: r.matchType, sourceIp: r.sourceIp, closeConnections: true })} title="移除规则并恢复默认分流">移除</Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </SectionCard>
  );
};

export const SingBoxConfigEditorSection: React.FC<{
  sbCfg: SbConfigResponse | null; jsonText: string; onJsonTextChange: (next: string) => void;
  selectedBackup: string; onSelectedBackupChange: (next: string) => void; savingCfg: boolean; preserveManual: boolean;
  togglingPreserve: boolean; onTogglePreserve: (next: boolean) => void; onReload: () => void; onFormatJson: () => void;
  onSaveConfig: () => void; onOpenRestoreConfirm: () => void;
}> = ({ sbCfg, jsonText, onJsonTextChange, selectedBackup, onSelectedBackupChange, savingCfg, preserveManual, togglingPreserve, onTogglePreserve, onReload, onFormatJson, onSaveConfig, onOpenRestoreConfirm }) => (
  <SectionCard title="sing-box config.json" icon={<FileCode className="w-4 h-4" />} subtitle={sbCfg ? `${sbCfg.path}${sbCfg.exists ? '' : '（尚未生成）'}` : '加载中…'}
    actions={
      <>
        <div className="inline-flex items-center gap-2 px-2.5 h-7 rounded-lg bg-surface2 border border-subtle text-xs text-secondary select-none"
          title="开启后，定时刷新订阅、更新版本或重新生成配置时自动合并保留你对 config.json 的改动；关闭则按最新订阅与默认模板全新覆盖">
          <span className="cursor-pointer" onClick={() => onTogglePreserve(!preserveManual)}>保留手动修改</span>
          <ToggleSwitch checked={preserveManual} disabled={togglingPreserve} onChange={onTogglePreserve} label="切换是否保留 config.json 手动修改" />
        </div>
        <Button size="xs" onClick={onReload} icon={<RefreshCw className="w-3 h-3" />}>重新加载</Button>
        <Button size="xs" onClick={onFormatJson}>格式化 JSON</Button>
        <Button size="xs" variant="primary" loading={savingCfg} onClick={onSaveConfig} icon={<Save className="w-3 h-3" />}>校验并保存</Button>
      </>
    }>
    <div className="space-y-3">
      {sbCfg?.backups?.length ? (
        <div className="flex flex-wrap items-center gap-2 p-2.5 rounded-xl bg-surface2 border border-subtle">
          <span className="text-xs text-secondary">历史备份恢复：</span>
          <select value={selectedBackup} onChange={(e) => onSelectedBackupChange(e.target.value)} className="h-8 px-2.5 rounded-lg bg-surface1 border border-subtle text-xs text-primary font-mono focus:outline-none">
            <option value="">选择备份时间点…</option>
            {sbCfg.backups.map((b) => <option key={b} value={b}>{b.replace(/^.*\.webui-bak-/, '')}</option>)}
          </select>
          <Button size="xs" disabled={!selectedBackup} onClick={onOpenRestoreConfirm} icon={<RotateCcw className="w-3 h-3" />}>恢复所选备份</Button>
        </div>
      ) : null}
      <textarea value={jsonText} onChange={(e) => onJsonTextChange(e.target.value)} spellCheck={false} rows={20}
        className="w-full p-3.5 rounded-xl bg-[var(--console-bg)] text-slate-200 border border-subtle font-mono text-xs leading-relaxed focus:outline-none focus:border-strong" />
      <p className="text-xs text-muted">保存前自动创建 `.webui-bak-时间戳` 备份，并通过 `sing-box check` 校验语义合法性后热重载生效；右上角「保留手动修改」开启时，定时刷新订阅与更新版本会自动合并保留手改内容。</p>
    </div>
  </SectionCard>
);

const EMPTY_SUB: ClientConfigSubDTO = { name: '', url: '', skip_tls_verify: false, remove_emoji: false };

export const SubscriptionsPanel: React.FC<{
  busy: boolean; onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void; onSaved?: () => void;
}> = ({ busy, onAction, onSaved }) => {
  const { error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [cfgPath, setCfgPath] = useState(''), [subs, setSubs] = useState<ClientConfigSubDTO[]>([{ ...EMPTY_SUB }]);
  const [hy2Up, setHy2Up] = useState(0), [hy2Down, setHy2Down] = useState(0);

  const loadSubs = useCallback(() => run('load', () => clientApi.getConfig(), {
    errorMessage: '加载订阅配置失败',
    onSuccess: (res) => { setCfgPath(res.path || ''); setSubs(res.config.subs?.length ? res.config.subs : [{ ...EMPTY_SUB }]); setHy2Up(res.config.hy2?.up || 0); setHy2Down(res.config.hy2?.down || 0); },
  }), [run]);

  useEffect(() => { void loadSubs(); }, [loadSubs]);
  const updateSub = (idx: number, patch: Partial<ClientConfigSubDTO>) => setSubs((p) => p.map((s, i) => (i === idx ? { ...s, ...patch } : s)));
  const loading = isKeyBusy('load'), saving = isKeyBusy('save');

  const handleSave = () => {
    const validSubs = subs.filter((s) => s.name.trim() || s.url.trim()), bad = validSubs.find((s) => !s.url.trim());
    if (bad) { error(`订阅「${bad.name || '未命名'}」缺少订阅 URL`); return; }
    void run('save', () => clientApi.saveSbSubs({ subs: validSubs, hy2: { up: Math.max(0, Number(hy2Up) || 0), down: Math.max(0, Number(hy2Down) || 0) } }), {
      successMessage: '订阅源与 Hysteria2 带宽已保存（已自动备份原配置）',
      onSuccess: async () => { await loadSubs(); onSaved?.(); },
    });
  };

  return (
    <SectionCard title="机场订阅列表与带宽参数" icon={<Link2 className="w-4 h-4" />}
      subtitle={cfgPath ? `${cfgPath} · 仅更新订阅与 Hysteria2 速率，自动保留其余设置与注释` : '多订阅时请为每个订阅指定唯一名称'}
      actions={<div className="flex flex-wrap items-center gap-2"><Button size="xs" disabled={loading || saving} onClick={() => void loadSubs()} icon={<RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />}>重新加载</Button><Button size="xs" disabled={loading || saving} onClick={() => setSubs((p) => [...p, { ...EMPTY_SUB }])} icon={<Plus className="w-3 h-3" />}>添加订阅</Button></div>}>
      <div className="space-y-4">
        <div className="space-y-2.5">
          {subs.map((sub, idx) => (
            <div key={idx} className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-center p-3 rounded-xl bg-surface2 border border-subtle">
              <input type="text" placeholder="名称" value={sub.name} onChange={(e) => updateSub(idx, { name: e.target.value })} className={`${FIELD_CLS} bg-surface1 md:col-span-2`} />
              <input type="text" placeholder="https://订阅地址" value={sub.url} onChange={(e) => updateSub(idx, { url: e.target.value })} className={`${FIELD_CLS} bg-surface1 md:col-span-6 font-mono`} />
              <div className="md:col-span-3 flex items-center gap-3 text-xs text-primary">
                <label className="inline-flex items-center gap-1.5 cursor-pointer"><input type="checkbox" checked={sub.skip_tls_verify} onChange={(e) => updateSub(idx, { skip_tls_verify: e.target.checked })} className="accent-[var(--accent)]" />跳过TLS</label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer"><input type="checkbox" checked={sub.remove_emoji} onChange={(e) => updateSub(idx, { remove_emoji: e.target.checked })} className="accent-[var(--accent)]" />去Emoji</label>
              </div>
              <div className="md:col-span-1 flex justify-end"><button type="button" onClick={() => setSubs((p) => (p.length > 1 ? p.filter((_, i) => i !== idx) : [{ ...EMPTY_SUB }]))} className="p-1.5 rounded-lg text-muted hover:text-red-400 hover:bg-surfaceHover transition-colors cursor-pointer" title="删除此行"><Trash2 className="w-4 h-4" /></button></div>
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-subtle">
          <FormField label="Hysteria2 上行速率 (Mbps，0 表示不覆盖)"><input type="number" min={0} value={hy2Up || ''} placeholder="例如 30" onChange={(e) => setHy2Up(Math.max(0, Number(e.target.value) || 0))} className={`${FIELD_CLS} font-mono tnum`} /></FormField>
          <FormField label="Hysteria2 下行速率 (Mbps，0 表示不覆盖)"><input type="number" min={0} value={hy2Down || ''} placeholder="例如 300" onChange={(e) => setHy2Down(Math.max(0, Number(e.target.value) || 0))} className={`${FIELD_CLS} font-mono tnum`} /></FormField>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-subtle">
          <span className="text-[11px] text-secondary">修改订阅并保存后，可直接点击右侧按钮立即重新生成 `config.json` 并热重载。</span>
          <div className="flex flex-wrap items-center gap-2"><Button variant="secondary" disabled={busy || saving} onClick={() => onAction('sb-gen')} icon={<Zap className="w-3.5 h-3.5" />}>生成配置并热重载</Button><Button variant="primary" loading={saving} disabled={loading || busy} onClick={handleSave} icon={<Save className="w-3.5 h-3.5" />}>保存订阅与带宽</Button></div>
        </div>
      </div>
    </SectionCard>
  );
};
