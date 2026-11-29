import React, { useState } from 'react';
import { AlertTriangle, Clock, Dog, GitBranch, RefreshCw, RotateCcw, Settings2, ShieldCheck, Zap } from 'lucide-react';
import { Badge, Button, FIELD_CLS, FormField, InfoBanner, SectionCard, SELECT_CLS, StatusDot, TEXTAREA_CLS, ToggleSwitch } from '../../../ui';
import { CacheResponse, WatchdogActiveFailover, WatchdogEventItem, WatchdogGuardCategory, WatchdogGuardItem, WatchdogReport, WatchdogSelectorGroup } from '../../types';

export const DEFAULT_FO_GROUPS = ['Proxy', 'AI', '#VPS'];
export const DEFAULT_FO_URLS = ['https://www.gstatic.com/generate_204', 'https://cp.cloudflare.com/generate_204'];

export const parseClampedInt = (raw: string, fallback: number, minVal: number, maxVal: number): number => {
  const n = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(n) ? Math.min(maxVal, Math.max(minVal, n)) : fallback;
};

export const sanitizeDigits = (raw: string): string => raw.replace(/[^\d]/g, '');
const fmtKB = (bytes: number): string => ((Number(bytes) || 0) < 1024 ? `${Number(bytes) || 0} B` : `${((Number(bytes) || 0) / 1024).toFixed(1)} KB`);

export const WatchdogControlBarCard: React.FC<{
  report: WatchdogReport | null; busy: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}> = ({ report, busy, onAction }) => {
  const dm = report?.daemon, rt = report?.runtime, embedded = Boolean(dm?.webEmbedded || report?.webui?.embedded);
  return (
    <SectionCard title="守护进程控制台" icon={<Dog className="w-4 h-4" />} badge={embedded ? <Badge tone="accent">低内存合体模式</Badge> : undefined}
      actions={
        <div className="flex items-center gap-2">
          {dm?.running ? (
            <>
              <Button size="xs" disabled={busy} onClick={() => onAction('dm-restart')}>平滑重启</Button>
              <Button size="xs" variant="danger" disabled={busy} onClick={() => onAction('dm-stop', {}, embedded ? '当前处于单进程合体模式，停止看门狗将同步关闭内嵌 WebUI。若只需暂停自动守护，建议关闭下方开关即可。确定停止？' : '确认停止看门狗守护进程？')}>停止</Button>
            </>
          ) : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('dm-start')}>启动守护</Button>}
        </div>
      }>
      <div className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 px-3.5 py-2.5 space-y-1">
            <div className="text-[11px] text-secondary">进程状态</div>
            <div className={`text-xs sm:text-[13px] font-semibold tnum flex items-center gap-1.5 ${dm?.running ? 'text-emerald-400' : 'text-slate-300'}`}>
              <StatusDot tone={dm?.running ? 'ok' : 'neutral'} pulse={Boolean(dm?.running)} />
              <span>{dm?.running ? '运行中' : '未运行'}</span>
            </div>
            <div className="text-[11px] text-muted font-mono truncate">
              {dm?.running ? `PID ${dm.pid || '-'}${dm.daemonVersion ? ` · v${dm.daemonVersion.replace(/^v/, '')}` : ''}` : '守护进程已停止'}
            </div>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 px-3.5 py-2.5 space-y-1">
            <div className="text-[11px] text-secondary">上次健康巡检</div>
            <div className={`text-xs sm:text-[13px] font-semibold tnum flex items-center gap-1.5 ${
              rt?.lastHealthAt ? (rt.lastHealthOK ? 'text-emerald-400' : 'text-rose-400') : 'text-slate-300'
            }`}>
              <span>{rt?.lastHealthAt ? (rt.lastHealthOK ? `✓ 正常${rt.lastHealthDelayMs ? ` · ${rt.lastHealthDelayMs}ms` : ''}` : '✗ 异常') : '等待首轮巡检'}</span>
            </div>
            <div className="text-[11px] text-muted font-mono truncate">
              {rt?.lastHealthAt ? rt.lastHealthAt : '守护进程运行后自动周期巡检'}
            </div>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 px-3.5 py-2.5 space-y-1">
            <div className="text-[11px] text-secondary">熔断与重启</div>
            <div className="text-xs sm:text-[13px] font-semibold tnum flex items-center gap-1.5 text-primary">
              <span>{`${dm?.restarts || 0} / ${dm?.maxRestarts || 3}`}</span>
              <span className="text-[11px] font-normal text-secondary">（1小时内）</span>
            </div>
            <div className="text-[11px] text-muted font-mono truncate">
              {`累计重启 ${dm?.totalRestarts || 0} 次`}
            </div>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 px-3.5 py-2.5 space-y-1">
            <div className="text-[11px] text-secondary">守护日志占用</div>
            <div className="text-xs sm:text-[13px] font-semibold tnum flex items-center gap-1.5 text-primary">
              <span>{fmtKB(dm?.logSizeBytes || 0)}</span>
            </div>
            <div className="text-[11px] text-muted font-mono truncate">
              {`上限 ${fmtKB(dm?.logMaxBytes || 524288)}`}
            </div>
          </div>
        </div>
        {embedded && <div className="text-[11px] text-secondary px-1">提示：单进程合体模式下，WebUI 与看门狗共享同一进程；若只想调试或停用某项巡检而不断开控制台，请直接切换下方守护开关。</div>}
      </div>
    </SectionCard>
  );
};

const CATEGORY_ORDER: { key: WatchdogGuardCategory; label: string; hint: string }[] = [
  { key: 'proxy', label: '代理与内核自愈', hint: 'sing-box 存活、内部 DNS 与策略组容灾' },
  { key: 'sync', label: '订阅与规则自动维护', hint: '后台静默拉取更新并保留手动修改' },
  { key: 'system', label: '本地 DNS、面板与网关护航', hint: '本地 DNS 应急降级、WebUI 保活与宿主机资源预警' },
];

export const WatchdogGuardsCard: React.FC<{
  items: WatchdogGuardItem[]; daemonRunning: boolean; busy: boolean; savingKey: string | null; cacheSummary: CacheResponse | null;
  onToggleGuard: (id: string, next: boolean) => void; onEnableAll: () => void; onRequestPauseAll: () => void;
  onOpenFailoverParams: () => void; onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}> = ({ items, daemonRunning, busy, savingKey, cacheSummary, onToggleGuard, onEnableAll, onRequestPauseAll, onOpenFailoverParams, onAction }) => {
  const totalCount = items.length, enabledCount = items.filter((it) => it.enabled).length;
  const allOn = totalCount > 0 && enabledCount === totalCount, allOff = totalCount > 0 && enabledCount === 0;
  const cacheEntries = cacheSummary?.entries || [], cacheTotal = cacheEntries.length, cacheReady = cacheEntries.filter((e) => e.state === 'ok' || e.state === 'snapshot').length;

  return (
    <SectionCard title="看门狗守护开关矩阵" subtitle="默认全部开启 · 单项点击即刻热生效，关闭后不影响守护进程与内嵌 WebUI 在线" icon={<ShieldCheck className="w-4 h-4" />}
      badge={<Badge tone={allOn ? 'ok' : allOff ? 'neutral' : 'warn'} dot={enabledCount > 0}>{allOff ? `0/${totalCount} · 静默待命` : `已开启 ${enabledCount}/${totalCount} 项`}</Badge>}
      actions={<div className="flex items-center gap-2">{!allOn && <Button size="xs" variant="primary" disabled={busy || savingKey !== null} loading={savingKey === '__all_on__'} onClick={onEnableAll}>恢复全部开启</Button>}{!allOff && <Button size="xs" variant="ghost" disabled={busy || savingKey !== null} loading={savingKey === '__all_off__'} onClick={onRequestPauseAll}>全部暂停</Button>}</div>}>
      <div className="space-y-4">
        {!daemonRunning && <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4" />}>当前看门狗守护进程（<code className="font-mono">singctl dm</code>）未运行，开关配置已保存，启动守护进程后将自动按此策略生效。</InfoBanner>}
        {CATEGORY_ORDER.map((cat) => {
          const groupItems = items.filter((it) => it.category === cat.key);
          if (!groupItems.length) return null;
          return (
            <div key={cat.key} className="space-y-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2 px-0.5"><span className="text-xs font-semibold text-primary">{cat.label}</span><span className="text-[11px] text-muted">{cat.hint}</span></div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {groupItems.map((item) => {
                  const detailText = `${item.detail || item.description}${item.id === 'ruleset_refresh' && item.enabled && cacheTotal > 0 ? ` · 就绪 ${cacheReady}/${cacheTotal}` : ''}`;
                  return (
                    <div key={item.id} className={`p-3.5 rounded-xl bg-surface2 border border-subtle flex items-center justify-between gap-3 transition-opacity ${item.enabled ? '' : 'opacity-75'}`}>
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5"><span className="text-xs sm:text-sm font-medium text-primary">{item.title}</span>{item.conditional && <Badge tone="accent">主路由托管</Badge>}<Badge tone={item.statusTone}>{item.statusLabel}</Badge></div>
                        <p className="text-[11px] text-secondary leading-relaxed break-words">{detailText}</p>
                      </div>
                      <div className="flex items-center gap-2.5 shrink-0">
                        {item.id === 'failover' && <Button size="xs" variant="ghost" onClick={onOpenFailoverParams} icon={<Settings2 className="w-3 h-3" />}>细调</Button>}
                        {item.id === 'ruleset_refresh' && <Button size="xs" variant="ghost" disabled={busy} onClick={() => onAction('cache-update')} icon={<RefreshCw className="w-3 h-3" />}>更新</Button>}
                        <ToggleSwitch checked={item.enabled} disabled={busy || savingKey !== null} onChange={(next) => onToggleGuard(item.id, next)} label={`${item.title}开关`} />
                        <span className="text-[11px] font-medium text-primary min-w-[2.5rem] text-right">{savingKey === item.id ? '保存…' : item.enabled ? '开启' : '关闭'}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </SectionCard>
  );
};

export interface WatchdogFormState {
  foEnabled: boolean; selectedGroups: string[]; patrolInterval: string; probeTimeoutMs: string;
  confirmRetries: number; autoFailback: boolean; cooldownSec: string; maxFailbackDelayMs: string;
  probeUrlsText: string; wdInterval: string; wdConfirmWait: string; wdMaxRestarts: string;
  wdSubSyncEnabled: boolean; wdSubSyncInterval: string;
}

export const WatchdogFailoverCard: React.FC<{
  form: WatchdogFormState; activeFO: WatchdogActiveFailover[]; patrolling: boolean; savingFO: boolean; dirty: boolean;
  defaultGroupList: string[]; liveSelectors: WatchdogSelectorGroup[]; defaultOpen?: boolean;
  onPatch: (p: Partial<WatchdogFormState>) => void; onToggleFailover: (next: boolean) => void;
  onImmediatePatrol: () => void; onToggleGroupChip: (name: string) => void; onAddCustomGroup: (name: string) => void;
  onClearStaleGroups: () => void; onRestoreDefaultGroups: () => void; onSaveFailover: () => void; onResetAllFailover: () => void;
}> = ({
  form, activeFO, patrolling, savingFO, dirty, defaultGroupList, liveSelectors, defaultOpen,
  onPatch, onToggleFailover, onImmediatePatrol, onToggleGroupChip, onAddCustomGroup,
  onClearStaleGroups, onRestoreDefaultGroups, onSaveFailover, onResetAllFailover,
}) => {
  const [customGroupInput, setCustomGroupInput] = useState(''), [showAdvURLs, setShowAdvURLs] = useState(false);
  const hasLive = liveSelectors.length > 0, liveMap = new Map(liveSelectors.map((g) => [g.name, g]));
  const orderedGroups = hasLive ? Array.from(new Set(liveSelectors.map((g) => g.name).filter(Boolean)))
    : Array.from(new Set([...form.selectedGroups, ...(!form.selectedGroups.length ? defaultGroupList : [])]));
  const staleGroups = hasLive ? form.selectedGroups.filter((n) => !liveMap.has(n)) : [];
  const activeCount = hasLive ? form.selectedGroups.filter((n) => liveMap.has(n)).length : form.selectedGroups.length;

  const submitGroup = () => { const v = customGroupInput.trim(); if (v) { onAddCustomGroup(v); setCustomGroupInput(''); } };
  const numField = (label: string, key: 'patrolInterval' | 'probeTimeoutMs' | 'cooldownSec' | 'maxFailbackDelayMs', def: number, min: number, max: number, disabled = false) => (
    <FormField label={label}>
      <input type="text" inputMode="numeric" disabled={disabled} value={form[key]} placeholder={String(def)}
        onChange={(e) => onPatch({ [key]: sanitizeDigits(e.target.value) })}
        onBlur={() => onPatch({ [key]: String(parseClampedInt(form[key], def, min, max)) })} className={`${FIELD_CLS} font-mono tnum`} />
    </FormField>
  );

  return (
    <SectionCard title="策略组自动故障切换 · 高级参数" icon={<GitBranch className="w-4 h-4" />} collapsible defaultOpen={defaultOpen ?? activeFO.length > 0}
      badge={<Badge tone={!form.foEnabled ? 'neutral' : activeFO.length > 0 ? 'warn' : 'ok'}>{!form.foEnabled ? '已关闭' : activeFO.length > 0 ? `${activeFO.length} 组接管中` : '默认开启'}</Badge>}
      actions={
        <div className="flex items-center gap-3 flex-wrap">
          <label className="inline-flex items-center gap-2 cursor-pointer text-xs font-medium text-primary select-none">
            <input type="checkbox" checked={form.foEnabled} onChange={(e) => onToggleFailover(e.target.checked)} className="w-4 h-4 accent-[var(--accent)]" />
            <span>{form.foEnabled ? '已开启故障切换' : '已关闭故障切换'}</span>
          </label>
          <Button size="xs" loading={patrolling} onClick={onImmediatePatrol} icon={<Zap className="w-3 h-3" />}>立即巡检线路</Button>
        </div>
      }>
      <div className="space-y-4">
        {activeFO.length > 0 && (
          <InfoBanner tone="warn" title={`当前有 ${activeFO.length} 个策略组正由备用健康节点容灾接管：`}>
            {activeFO.map((it) => <div key={it.group} className="font-mono tnum">• <strong>{it.group}</strong>：{it.origin} → {it.current}{it.lastDelayMs ? ` (${it.lastDelayMs}ms)` : ''}{it.since ? ` · ${it.since}` : ''}</div>)}
          </InfoBanner>
        )}
        <div className={form.foEnabled ? 'space-y-4' : 'space-y-4 opacity-50 pointer-events-none'}>
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span className="text-xs font-semibold text-primary">受保护策略组（已启用 {activeCount} 个{staleGroups.length > 0 ? ` · ${staleGroups.length} 个未在 sing-box 中` : ''}）</span>
              <div className="flex items-center gap-1.5">{staleGroups.length > 0 && <Button size="xs" variant="ghost" onClick={onClearStaleGroups}>清理无效分组</Button>}<Button size="xs" variant="ghost" onClick={onRestoreDefaultGroups}>恢复默认分组</Button></div>
            </div>
            <div className="flex flex-wrap gap-2">
              {orderedGroups.map((name) => {
                const sel = form.selectedGroups.includes(name), live = liveMap.get(name);
                return (
                  <button key={name} type="button" onClick={() => onToggleGroupChip(name)}
                    style={sel ? { backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)', color: 'var(--accent)' } : undefined}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition-colors cursor-pointer ${sel ? '' : 'bg-surface2 border-subtle text-secondary hover:text-primary'}`}>
                    <span>{sel ? '✓' : '+'}</span><span>{name}</span>{live?.now && <span className="text-[11px] opacity-75 font-mono">→ {live.now}</span>}{live?.failedOver && <Badge tone="warn">容灾中</Badge>}
                  </button>
                );
              })}
            </div>
            {staleGroups.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-amber-300/90 bg-amber-500/10 border border-amber-500/25 rounded-xl px-3 py-2">
                <span>未在当前 sing-box 中找到的自定义/旧分组（点击移除）：</span>
                {staleGroups.map((name) => <button key={name} type="button" onClick={() => onToggleGroupChip(name)} className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-amber-500/15 border border-amber-500/30 font-mono hover:bg-amber-500/25 cursor-pointer"><span>{name}</span><span>×</span></button>)}
              </div>
            )}
            <div className="flex gap-2 max-w-md">
              <input type="text" value={customGroupInput} onChange={(e) => setCustomGroupInput(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); submitGroup(); } }}
                placeholder="自定义 Selector 组名（如 Streaming / Telegram）" className={`${FIELD_CLS} h-8 flex-1`} />
              <Button size="xs" onClick={submitGroup}>添加分组</Button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
            {numField('巡检间隔（秒，默认 300 / 5 分钟 · 范围 10~3600）', 'patrolInterval', 300, 10, 3600)}
            {numField('单次探测超时（毫秒，默认 5000）', 'probeTimeoutMs', 5000, 500, 15000)}
            <FormField label="切备前复测次数">
              <select value={form.confirmRetries} onChange={(e) => onPatch({ confirmRetries: Number(e.target.value) })} className={SELECT_CLS}>
                <option value={0}>0 次（首次超时立即切换）</option><option value={1}>1 次（间隔 5s 复测确认）</option>
                <option value={2}>2 次（5s → 8s 阶梯复测防抖动，推荐）</option><option value={3}>3 次（高容忍度）</option>
              </select>
            </FormField>
            <FormField label="原节点恢复自动回切">
              <label className="h-9 px-3 rounded-xl bg-surface2 border border-subtle flex items-center gap-2 cursor-pointer text-xs">
                <input type="checkbox" checked={form.autoFailback} onChange={(e) => onPatch({ autoFailback: e.target.checked })} className="accent-[var(--accent)]" />
                <span className="text-primary">{form.autoFailback ? '自动切回稳定主节点' : '保持备用节点'}</span>
              </label>
            </FormField>
            {numField('回切冷却期（秒，默认 180）', 'cooldownSec', 180, 10, 86400, !form.autoFailback)}
            {numField('允许回切最高延迟（ms，默认 600）', 'maxFailbackDelayMs', 600, 100, 5000, !form.autoFailback)}
          </div>

          <div>
            <Button size="xs" variant="ghost" onClick={() => setShowAdvURLs((v) => !v)}>{showAdvURLs ? '收起探测目标 URL ▲' : '自定义探测目标 URL ▼'}</Button>
            {showAdvURLs && <div className="mt-2 space-y-2"><textarea rows={3} value={form.probeUrlsText} onChange={(e) => onPatch({ probeUrlsText: e.target.value })} className={`${TEXTAREA_CLS} font-mono text-xs`} /><Button size="xs" onClick={() => onPatch({ probeUrlsText: DEFAULT_FO_URLS.join('\n') })}>恢复默认探测 URL</Button></div>}
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-2 border-t border-subtle">
            <Button variant="primary" loading={savingFO} onClick={onSaveFailover}>保存故障切换配置</Button>
            <Button disabled={savingFO} onClick={onResetAllFailover} icon={<RotateCcw className="w-3.5 h-3.5" />}>恢复全部默认值</Button>
            {dirty && <Badge tone="warn">有未保存修改</Badge>}
          </div>
        </div>
      </div>
    </SectionCard>
  );
};

export const WatchdogBasicConfigCard: React.FC<{
  form: WatchdogFormState; savingBasic: boolean; onPatch: (p: Partial<WatchdogFormState>) => void; onSaveBasic: () => void;
}> = ({ form, savingBasic, onPatch, onSaveBasic }) => {
  const fields: [string, 'wdInterval' | 'wdConfirmWait' | 'wdMaxRestarts' | 'wdSubSyncInterval', number, number, number][] = [
    ['健康检查间隔（秒，默认 180）', 'wdInterval', 180, 15, 86400],
    ['异常二次确认等待（秒，默认 30）', 'wdConfirmWait', 30, 5, 600],
    ['每小时最大自愈重启次数（默认 3）', 'wdMaxRestarts', 3, 1, 50],
    [`订阅同步间隔（秒，默认 600${!form.wdSubSyncEnabled ? ' · 上方开关已暂停' : ''}）`, 'wdSubSyncInterval', 600, 60, 86400],
  ];
  return (
    <SectionCard title="基础守护与周期参数" icon={<Settings2 className="w-4 h-4" />} collapsible defaultOpen={false}>
      <div className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          {fields.map(([lbl, key, def, min, max]) => (
            <FormField key={key} label={lbl}>
              <input type="text" inputMode="numeric" value={form[key]} placeholder={String(def)}
                onChange={(e) => onPatch({ [key]: sanitizeDigits(e.target.value) })}
                onBlur={() => onPatch({ [key]: String(parseClampedInt(form[key], def, min, max)) })} className={`${FIELD_CLS} font-mono tnum`} />
            </FormField>
          ))}
        </div>
        <Button size="sm" variant="primary" loading={savingBasic} onClick={onSaveBasic}>保存基础守护参数</Button>
      </div>
    </SectionCard>
  );
};

const DANGER_ACTIONS = new Set(['CHECK_FAIL', 'RESTART_FAIL', 'CIRCUIT_BREAK', 'SKIP_RESTART', 'WEBUI_RESTART_BLOCKED', 'WEBUI_CRASH']);
const ACCENT_ACTIONS = new Set(['SUB_SYNC', 'RULESET', 'RULESET_REFRESH']);

export const WatchdogEventsTimelineCard: React.FC<{ events: WatchdogEventItem[]; onOpenEventsLog: () => void }> = ({ events, onOpenEventsLog }) => (
  <SectionCard title="最近看门狗与容灾事件" icon={<Clock className="w-4 h-4" />} actions={<Button size="xs" onClick={onOpenEventsLog}>查看完整日志</Button>}>
    {!events.length ? <div className="py-6 text-center text-xs text-muted">近期运行平稳，暂无故障切备或异常自愈事件</div> : (
      <div className="divide-y divide-[var(--border-subtle)] text-xs">
        {events.map((ev, i) => {
          const tone = ev.action === 'GROUP_FAILOVER' || ev.action === 'WEBUI_RESTART' || !ev.healthy ? (DANGER_ACTIONS.has(ev.action) ? 'danger' : 'warn') : ACCENT_ACTIONS.has(ev.action) ? 'accent' : 'ok';
          return <div key={i} className="flex flex-wrap items-center gap-2.5 py-2.5"><span className="font-mono text-muted tnum shrink-0">{ev.time || '-'}</span><Badge tone={tone}>{ev.action || '事件'}</Badge><span className="text-primary break-words">{ev.summary}</span></div>;
        })}
      </div>
    )}
  </SectionCard>
);
