import React, { useCallback, useEffect, useRef, useState } from 'react';
import { RefreshCw, Zap } from 'lucide-react';
import { Badge, Button, ConfirmDialog, InfoBanner, PageHeader, Skeleton, useToast } from '../../ui';
import { useAsyncAction } from '../../hooks';
import { clientApi } from '../api';
import { CacheResponse, ClientHealthResponse, WatchdogReport } from '../types';
import {
  DEFAULT_FO_GROUPS, DEFAULT_FO_URLS, parseClampedInt, WatchdogBasicConfigCard,
  WatchdogControlBarCard, WatchdogEventsTimelineCard, WatchdogFailoverCard, WatchdogFormState, WatchdogGuardsCard,
} from './watchdog/WatchdogPanels';

const DEFAULT_FORM: WatchdogFormState = {
  foEnabled: true, selectedGroups: DEFAULT_FO_GROUPS, patrolInterval: '300', probeTimeoutMs: '5000',
  confirmRetries: 2, autoFailback: true, cooldownSec: '180', maxFailbackDelayMs: '600',
  probeUrlsText: DEFAULT_FO_URLS.join('\n'), wdInterval: '180', wdConfirmWait: '30', wdMaxRestarts: '3',
  wdSubSyncEnabled: true, wdSubSyncInterval: '600',
};

export const WatchdogPage: React.FC<{
  busy: boolean; onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
  onRefreshStatus: () => void; onOpenEventsLog: () => void;
}> = ({ busy, onAction, onRefreshStatus, onOpenEventsLog }) => {
  const { success, error, toast } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [report, setReport] = useState<WatchdogReport | null>(null), [loading, setLoading] = useState(true);
  const [pauseAllConfirmOpen, setPauseAllConfirmOpen] = useState(false);
  const [healthRes, setHealthRes] = useState<ClientHealthResponse | null>(null), [cacheSummary, setCacheSummary] = useState<CacheResponse | null>(null);
  const [foExpandState, setFoExpandState] = useState({ open: false, key: 0 });
  const failoverSectionRef = useRef<HTMLDivElement | null>(null);
  const [form, setForm] = useState<WatchdogFormState>(DEFAULT_FORM);
  const [dirty, setDirty] = useState(false), dirtyRef = useRef(false);
  const markDirty = useCallback((next: boolean) => { dirtyRef.current = next; setDirty(next); }, []);
  const patchForm = useCallback((p: Partial<WatchdogFormState>) => { setForm((prev) => ({ ...prev, ...p })); markDirty(true); }, [markDirty]);

  const applyReport = useCallback((data: WatchdogReport, preserveForm: boolean) => {
    setReport(data);
    const cfg = data.config, fo = cfg.failover;
    setForm((prev) => !preserveForm || !dirtyRef.current ? {
      foEnabled: fo.enabled !== false, wdSubSyncEnabled: cfg.sub_sync_enabled !== false,
      selectedGroups: fo.groups?.length ? [...fo.groups] : [...DEFAULT_FO_GROUPS],
      patrolInterval: String(fo.patrol_interval || 300), probeTimeoutMs: String(fo.probe_timeout_ms || 5000),
      confirmRetries: fo.confirm_retries ?? 2, autoFailback: fo.auto_failback !== false,
      cooldownSec: String(fo.failback_cooldown || 180), maxFailbackDelayMs: String(fo.max_failback_delay_ms || 600),
      probeUrlsText: (fo.probe_urls?.length ? fo.probe_urls : DEFAULT_FO_URLS).join('\n'),
      wdInterval: String(cfg.interval || 180), wdConfirmWait: String(cfg.confirm_wait || 30),
      wdMaxRestarts: String(cfg.max_restarts || 3), wdSubSyncInterval: String(cfg.sub_sync_interval || 600),
    } : { ...prev, foEnabled: fo.enabled !== false, wdSubSyncEnabled: cfg.sub_sync_enabled !== false });
    if (!preserveForm || !dirtyRef.current) markDirty(false);
  }, [markDirty]);

  const loadWatchdog = useCallback(async (preserveForm = false) => {
    try { applyReport(await clientApi.getWatchdog(), preserveForm); }
    catch (err) { if (!preserveForm) error(err instanceof Error ? err.message : '加载看门狗状态失败'); }
    finally { setLoading(false); }
  }, [applyReport, error]);

  const loadCache = useCallback(() => { clientApi.getCache().then(setCacheSummary).catch(() => {}); }, []);
  useEffect(() => { void loadWatchdog(false); loadCache(); }, [loadWatchdog, loadCache]);
  const prevBusyRef = useRef(busy);
  useEffect(() => { if (prevBusyRef.current && !busy) { loadCache(); void loadWatchdog(true); } prevBusyRef.current = busy; }, [busy, loadCache, loadWatchdog]);

  const handleToggleGuard = async (id: string, next: boolean) => {
    const prevReport = report, itemTitle = report?.guardItems?.find((g) => g.id === id)?.title || id;
    if (report) {
      setReport({
        ...report, config: { ...report.config, guards: { ...(report.config.guards || {}), [id]: next } },
        guardItems: (report.guardItems || []).map((it) => it.id === id ? { ...it, enabled: next, statusLabel: next ? '保存中…' : '已关闭', statusTone: next ? 'ok' : 'neutral' } : it),
      });
    }
    await run(`guard:${id}`, () => clientApi.updateWatchdogConfig({ guards: { [id]: next } }), {
      errorMessage: `切换「${itemTitle}」失败`,
      successMessage: `${next ? '已开启' : '已关闭'}「${itemTitle}」（已热生效）`,
      onSuccess: (res) => { if (res.daemon || res.config) applyReport((res.report || res) as WatchdogReport, true); onRefreshStatus(); },
      onError: () => { if (prevReport) setReport(prevReport); },
    });
  };

  const handleSetAllGuards = (next: boolean) => run(next ? 'guard:__all_on__' : 'guard:__all_off__', () => clientApi.updateWatchdogConfig({ all_guards: next }), {
    errorMessage: '批量操作失败',
    successMessage: next ? '已恢复全部看门狗守护项开启（已热生效）' : '已暂停全部后台看门狗巡检（守护进程与面板保持在线）',
    onSuccess: (res) => { if (res.daemon || res.config) applyReport((res.report || res) as WatchdogReport, true); onRefreshStatus(); setPauseAllConfirmOpen(false); },
    onError: () => setPauseAllConfirmOpen(false),
  });

  const saveFailover = (overridePayload?: Record<string, unknown>) => {
    const pInt = parseClampedInt(form.patrolInterval, 300, 10, 3600), tMs = parseClampedInt(form.probeTimeoutMs, 5000, 500, 15000);
    const cd = parseClampedInt(form.cooldownSec, 180, 10, 86400), maxD = parseClampedInt(form.maxFailbackDelayMs, 600, 100, 5000);
    setForm((p) => ({ ...p, patrolInterval: String(pInt), probeTimeoutMs: String(tMs), cooldownSec: String(cd), maxFailbackDelayMs: String(maxD) }));
    const urls = form.probeUrlsText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    return run('saveFO', () => clientApi.updateWatchdogConfig({
      failover: overridePayload || {
        enabled: form.foEnabled, groups: form.selectedGroups, has_groups: true, patrol_interval: pInt, probe_timeout_ms: tMs,
        confirm_retries: form.confirmRetries, auto_failback: form.autoFailback, failback_cooldown: cd, max_failback_delay_ms: maxD,
        probe_urls: urls, has_probe_urls: true,
      },
    }), {
      errorMessage: '保存失败',
      successMessage: (r) => r.message || '故障切换策略已保存并热生效',
      onSuccess: (res) => { markDirty(false); if (res.daemon || res.config) applyReport((res.report || res) as WatchdogReport, false); onRefreshStatus(); },
    });
  };

  const defaultGroupList = report?.config?.failover?.default_groups?.length ? report.config.failover.default_groups : DEFAULT_FO_GROUPS;

  const saveBasicConfig = () => {
    const wi = parseClampedInt(form.wdInterval, 180, 15, 86400), cw = parseClampedInt(form.wdConfirmWait, 30, 5, 600);
    const mr = parseClampedInt(form.wdMaxRestarts, 3, 1, 50), si = parseClampedInt(form.wdSubSyncInterval, 600, 60, 86400);
    setForm((p) => ({ ...p, wdInterval: String(wi), wdConfirmWait: String(cw), wdMaxRestarts: String(mr), wdSubSyncInterval: String(si) }));
    return run('saveBasic', () => clientApi.updateWatchdogConfig({ interval: wi, confirm_wait: cw, max_restarts: mr, sub_sync_interval: si }), {
      errorMessage: '保存失败',
      successMessage: (r) => r.message || '基础守护参数已保存并热生效',
      onSuccess: (res) => { markDirty(false); if (res.daemon || res.config) applyReport((res.report || res) as WatchdogReport, false); onRefreshStatus(); },
    });
  };

  if (loading && !report) {
    return <div className="space-y-4"><PageHeader title="看门狗与容灾自愈" description="加载守护进程运行快照…" /><div className="grid grid-cols-1 lg:grid-cols-2 gap-4"><Skeleton className="h-52 rounded-2xl" /><Skeleton className="h-52 rounded-2xl" /></div></div>;
  }

  const dm = report?.daemon, rt = report?.runtime, activeFO = rt?.activeFailovers || [];
  const liveSelectors = report?.selectorGroups || [], liveGroupSet = new Set(liveSelectors.map((g) => g.name));
  const savingGuardKey = busyKey?.startsWith('guard:') ? busyKey.slice(6) : null;

  return (
    <div className="space-y-5">
      <PageHeader title="看门狗与容灾自愈" description="全项默认开启保护 · 按需细粒度开关每项巡检与 WebUI 保活"
        badge={<Badge tone={dm?.running ? 'ok' : 'neutral'} dot={dm?.running} pulse={dm?.running}>{dm?.running ? `守护运行中${dm.pid ? ` · PID ${dm.pid}` : ''}` : '守护未运行'}</Badge>}
        actions={<>
          <Button size="sm" loading={isKeyBusy('health')} onClick={() => void run('health', () => clientApi.getHealth(), { silentError: true, onSuccess: setHealthRes, onError: (e) => setHealthRes({ healthy: false, dnsOK: false, details: e instanceof Error ? e.message : '健康检测失败', checkTime: new Date().toLocaleTimeString() }) })} icon={<Zap className="w-3.5 h-3.5" />}>立即健康检测</Button>
          <Button size="sm" onClick={() => void loadWatchdog(false)} icon={<RefreshCw className="w-3.5 h-3.5" />}>刷新</Button>
          <Button size="sm" variant="ghost" onClick={onOpenEventsLog}>完整事件日志</Button>
        </>} />

      {dm?.versionMismatch && (
        <InfoBanner tone="warn" title="检测到看门狗进程仍运行旧版本二进制" actions={<Button size="sm" variant="primary" disabled={busy} onClick={() => onAction('dm-restart')}>立即平滑重启</Button>}>
          平滑重启守护进程即可热加载最新代码与磁盘配置（{dm.daemonVersion ? `v${dm.daemonVersion} → ` : ''}v{String(dm.singctlVersion || '').replace(/^v/, '')}），全程零断网。
        </InfoBanner>
      )}

      {healthRes && <InfoBanner tone={healthRes.healthy ? 'ok' : 'danger'}><span className="font-semibold text-primary">{healthRes.healthy ? '✓ 健康 — ' : '✗ 异常 — '}</span><span>{healthRes.details || healthRes.failedReason}</span><span className="text-[11px] font-mono text-muted ml-2 tnum">({healthRes.checkTime})</span></InfoBanner>}

      <WatchdogControlBarCard report={report} busy={busy} onAction={onAction} />

      <WatchdogGuardsCard items={report?.guardItems || []} daemonRunning={Boolean(dm?.running)} busy={busy} savingKey={savingGuardKey} cacheSummary={cacheSummary}
        onToggleGuard={(id, next) => void handleToggleGuard(id, next)} onEnableAll={() => void handleSetAllGuards(true)} onRequestPauseAll={() => setPauseAllConfirmOpen(true)}
        onOpenFailoverParams={() => { setFoExpandState((p) => ({ open: true, key: p.key + 1 })); window.requestAnimationFrame(() => failoverSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })); }}
        onAction={onAction} />

      <div ref={failoverSectionRef}>
        <WatchdogFailoverCard key={`fo-${foExpandState.key}`} defaultOpen={foExpandState.open || activeFO.length > 0} form={form} activeFO={activeFO}
          patrolling={isKeyBusy('patrol')} savingFO={isKeyBusy('saveFO')} dirty={dirty} defaultGroupList={defaultGroupList} liveSelectors={liveSelectors}
          onPatch={patchForm} onToggleFailover={(n) => void handleToggleGuard('failover', n)}
          onImmediatePatrol={() => void run('patrol', () => clientApi.runWatchdogPatrol(), {
            errorMessage: '线路巡检失败',
            onSuccess: async (res) => {
              if (res.report) applyReport(res.report, true); else await loadWatchdog(true);
              const evs = res.events || [];
              if (evs.length) toast(`线路巡检完成：${evs.map((e) => e.summary).join('；')}`, 'warn', 5500);
              else success(res.message || '线路巡检完成：所有受保护策略组当前节点均健康');
            },
          })}
          onToggleGroupChip={(name) => {
            if (form.selectedGroups.includes(name)) {
              if (form.selectedGroups.length === 1) { toast('至少保留 1 个受保护策略组；如需停用请关闭右上角或守护矩阵开关', 'warn'); return; }
              patchForm({ selectedGroups: form.selectedGroups.filter((g) => g !== name) });
            } else patchForm({ selectedGroups: [...form.selectedGroups, name] });
          }}
          onAddCustomGroup={(val) => {
            if (form.selectedGroups.includes(val)) toast(`分组「${val}」已在受保护列表中`, 'info');
            else { patchForm({ selectedGroups: [...form.selectedGroups, val] }); success(`已添加受保护策略组：${val}`); }
          }}
          onClearStaleGroups={() => patchForm({ selectedGroups: form.selectedGroups.filter((g) => liveGroupSet.has(g)) })}
          onRestoreDefaultGroups={() => patchForm({ selectedGroups: [...defaultGroupList] })}
          onSaveFailover={() => void saveFailover()}
          onResetAllFailover={() => {
            const reset = { foEnabled: true, selectedGroups: [...defaultGroupList], patrolInterval: '300', probeTimeoutMs: '5000', confirmRetries: 2, autoFailback: true, cooldownSec: '180', maxFailbackDelayMs: '600', probeUrlsText: DEFAULT_FO_URLS.join('\n') };
            setForm((p) => ({ ...p, ...reset }));
            void saveFailover({ enabled: true, groups: [...defaultGroupList], has_groups: true, patrol_interval: 300, probe_timeout_ms: 5000, confirm_retries: 2, auto_failback: true, failback_cooldown: 180, max_failback_delay_ms: 600, probe_urls: [...DEFAULT_FO_URLS], has_probe_urls: true });
          }} />
      </div>

      <WatchdogBasicConfigCard form={form} savingBasic={isKeyBusy('saveBasic')} onPatch={patchForm} onSaveBasic={() => void saveBasicConfig()} />
      <WatchdogEventsTimelineCard events={[...(rt?.recentEvents || [])].reverse().slice(0, 15)} onOpenEventsLog={onOpenEventsLog} />

      <ConfirmDialog open={pauseAllConfirmOpen} title="全部暂停看门狗守护？"
        description="将关闭全部后台自动巡检、自愈重启与热同步开关；守护进程与内嵌 WebUI 会继续保持在线不断连，随时可一键恢复。"
        confirmText="确认全部暂停" loading={savingGuardKey === '__all_off__'} onConfirm={() => void handleSetAllGuards(false)} onCancel={() => setPauseAllConfirmOpen(false)} />
    </div>
  );
};
