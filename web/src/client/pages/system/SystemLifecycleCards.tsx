import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Clock, History, Play, Power,
  RefreshCw, RotateCcw, Save, Shield, ShieldAlert, ShieldCheck, Sparkles, Timer,
} from 'lucide-react';
import { Badge, Button, ConfirmDialog, InfoBanner, SectionCard, SELECT_CLS, ToggleSwitch, useToast } from '../../../ui';
import { errorMessage, useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import { useSafeCommitCountdown } from '../../shell/ClientShellViews';
import type {
  AutoUpdateComponentID, ClientAutoStartStatus, ClientAutoUpdateComponentItem,
  ClientAutoUpdateSaveRequest, ClientAutoUpdateStatus, SafeCommitStatusReport, SafeCommitStatusResponse,
} from '../../types';

const formatInitLabel = (st: ClientAutoStartStatus | null) =>
  !st?.supported ? '当前系统无需配置' : !st.enabled ? (st.configEnabled ? '待激活' : '已关闭')
    : st.initSystem === 'procd' ? '已启用 (OpenWrt procd · S99)' : st.initSystem === 'systemd' ? '已启用 (systemd)' : '已启用';

export const AutoStartCard: React.FC<{
  liveAutoStart?: ClientAutoStartStatus | null; busy?: boolean; onRefreshStatus?: () => void | Promise<void>;
}> = ({ liveAutoStart, busy = false, onRefreshStatus }) => {
  const { isKeyBusy, run } = useAsyncAction();
  const [data, setData] = useState<ClientAutoStartStatus | null>(liveAutoStart ?? null);
  const [loading, setLoading] = useState(!liveAutoStart);

  const loadStatus = useCallback(async (silent = false) => {
    await run('load', () => clientApi.getAutoStart(), { silentError: silent, errorMessage: '读取开机自启状态失败', onSuccess: (r) => setData(r) });
    setLoading(false);
  }, [run]);

  useEffect(() => { void loadStatus(Boolean(liveAutoStart)); }, [loadStatus, liveAutoStart]);
  useEffect(() => { if (liveAutoStart) { setData(liveAutoStart); setLoading(false); } }, [liveAutoStart]);

  const effectiveEnabled = data ? data.configEnabled && (!data.supported || data.serviceEnabled) : true;
  const supported = data?.supported ?? true, toggling = isKeyBusy('toggle');

  return (
    <SectionCard title="开机自启动与掉电恢复" icon={<Power className="w-4 h-4" />}
      subtitle="默认开启 · 路由器断电重启后自动恢复 sing-box 透明代理、看门狗与 Web 管理面板"
      badge={<Badge tone={!supported ? 'neutral' : effectiveEnabled ? 'ok' : 'warn'} dot={supported}>{formatInitLabel(data)}</Badge>}
      actions={<Button size="xs" variant="ghost" disabled={loading || toggling} onClick={() => void loadStatus(false)} icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />}>刷新</Button>}>
      <div className="p-3.5 rounded-xl bg-surface2 border border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1.5 text-xs">
          <div className="flex items-center gap-2 font-medium text-primary">
            <ShieldCheck className={`w-4 h-4 ${effectiveEnabled ? 'text-emerald-400' : 'text-amber-400'}`} />
            <span>{data?.lowMemory || data?.mode === 'unified_low_memory' ? '低内存单进程合体恢复模式（sing-box + Netlink 路由/防火墙 + 看门狗内嵌 :8090 WebUI）' : '标准网关恢复模式（sing-box + Netlink 路由/防火墙 + 看门狗 + WebUI :8090）'}</span>
          </div>
          <p className="text-secondary leading-relaxed">{data?.summary || '通电开机等待接口就绪后自动拉起代理内核与看门狗，即使冷重启前曾触发低内存合体也不会丢失 WebUI 入口。'}</p>
          {data?.unitPath && <div className="text-[11px] font-mono text-muted">托管单元：{data.unitPath}{data.initSystem === 'procd' && data.serviceEnabled ? ' → /etc/rc.d/S99singctl-autostart' : ''}</div>}
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <ToggleSwitch checked={effectiveEnabled} disabled={!supported || busy || loading || toggling} label="开机自启动与掉电恢复开关"
            onChange={(next) => void run('toggle', () => clientApi.setAutoStart(next), { successMessage: (r) => r.message || (next ? '已开启开机自启动与掉电恢复' : '已关闭开机自启动'), onSuccess: async (r) => { setData(r.status); await onRefreshStatus?.(); } })} />
          <span className="text-xs font-medium text-primary min-w-[3rem]">{toggling ? '应用中…' : effectiveEnabled ? '已开启' : '已关闭'}</span>
        </div>
      </div>
    </SectionCard>
  );
};

const INTERVAL_OPTIONS = [{ value: 12, label: '每 12 小时' }, { value: 24, label: '每 24 小时 (默认)' }, { value: 72, label: '每 3 天' }, { value: 168, label: '每 7 天' }];
const TOGGLE_KEY: Record<AutoUpdateComponentID, keyof ClientAutoUpdateSaveRequest> = { singctl: 'singctl', singbox: 'singbox', adguard_home: 'adguardHome', tailscale: 'tailscale' };
const STATUS_BADGE: Record<string, { tone: 'ok' | 'warn' | 'danger' | 'neutral'; label: string }> = { updated: { tone: 'ok', label: '已更新' }, up_to_date: { tone: 'ok', label: '已是最新' }, skipped: { tone: 'neutral', label: '已跳过' }, failed: { tone: 'danger', label: '上次失败' } };
const formatVersion = (item: ClientAutoUpdateComponentItem) => !item.installed ? '未安装' : !item.currentVersion?.trim() ? '已安装' : item.currentVersion.trim().startsWith('v') || item.currentVersion.trim() === 'dev' ? item.currentVersion.trim() : `v${item.currentVersion.trim()}`;

export const AutoUpdateCard: React.FC<{ busy?: boolean; daemonRunning?: boolean }> = ({ busy = false, daemonRunning }) => {
  const { busyKey, run } = useAsyncAction();
  const [data, setData] = useState<ClientAutoUpdateStatus | null>(null);
  const loading = busyKey === 'load', mutating = busyKey !== null && busyKey !== 'load';

  const loadStatus = useCallback(() => run('load', () => clientApi.getAutoUpdate(), { errorMessage: '读取组件自动更新状态失败', onSuccess: (r) => setData(r) }), [run]);
  useEffect(() => { void loadStatus(); }, [loadStatus]);

  const components = data?.components ?? [], enabledCount = components.filter((c) => c.enabled).length, intervalValue = data?.intervalHours ?? 24;

  return (
    <SectionCard title="核心组件定时自动更新" icon={<Sparkles className="w-4 h-4" />}
      subtitle="默认全部关闭 · 按需单独开启后由看门狗定期静默检查 GitHub Release，命中新版自动校验并平滑切换"
      badge={<Badge tone={enabledCount > 0 ? 'ok' : 'neutral'} dot={enabledCount > 0}>{enabledCount > 0 ? `已启用 ${enabledCount}/${components.length || 4} 项` : '全部关闭'}</Badge>}
      actions={
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 text-xs text-secondary">
            <Clock className="w-3.5 h-3.5 text-muted hidden sm:block" />
            <select aria-label="组件自动更新检查周期" disabled={busy || loading || mutating} value={INTERVAL_OPTIONS.some((o) => o.value === intervalValue) ? intervalValue : 24}
              onChange={(e) => { const h = Number(e.target.value); void run('interval', () => clientApi.saveAutoUpdate({ intervalHours: h }), { successMessage: (r) => r.message || `已更新定时检查周期为每 ${h} 小时`, onSuccess: (r) => setData(r.status) }); }}
              className={`${SELECT_CLS} h-7 w-auto px-2`}>{INTERVAL_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
          </div>
          <Button size="xs" variant="ghost" disabled={loading || mutating} onClick={() => void loadStatus()} icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />}>刷新</Button>
        </div>
      }>
      <div className="space-y-2.5">
        {loading && !components.length ? <div className="py-6 text-center text-xs text-muted">正在读取组件自动更新配置…</div>
          : components.map((item) => {
            const stBadge = STATUS_BADGE[item.status];
            return (
              <div key={item.id} className="p-3.5 rounded-xl bg-surface2 border border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2"><span className="text-xs sm:text-sm font-medium text-primary">{item.name}</span><Badge tone={item.installed ? 'neutral' : 'warn'}>{formatVersion(item)}</Badge>{stBadge && <Badge tone={stBadge.tone}>{stBadge.label}</Badge>}</div>
                  <p className="text-xs text-secondary leading-relaxed">{item.description}</p>
                  {(item.lastCheckedAt || item.message || item.lastError) && (
                    <div className="text-[11px] font-mono text-muted flex flex-wrap gap-x-3 gap-y-0.5">
                      {item.lastCheckedAt && <span>最近检查：{item.lastCheckedAt}</span>}
                      {item.lastError ? <span className="text-rose-400">错误：{item.lastError}</span> : item.message ? <span>结果：{item.message}</span> : null}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-3 shrink-0 self-end sm:self-center">
                  <ToggleSwitch checked={item.enabled} disabled={busy || loading || mutating} label={`${item.name}自动更新开关`}
                    onChange={(next) => void run(item.id, () => clientApi.saveAutoUpdate({ [TOGGLE_KEY[item.id]]: next }), { successMessage: (r) => r.message || `${next ? '已开启' : '已关闭'} ${item.name} 自动更新`, onSuccess: (r) => setData(r.status) })} />
                  <span className="text-xs font-medium text-primary min-w-[3rem]">{busyKey === item.id ? '保存中…' : item.enabled ? '已开启' : '已关闭'}</span>
                </div>
              </div>
            );
          })}
        {enabledCount > 0 && !(daemonRunning ?? data?.daemonRunning ?? true) && <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4" />}>当前看门狗守护进程（<code className="font-mono">singctl dm</code>）未运行，定时自动更新将在启动看门狗后自动生效。</InfoBanner>}
      </div>
    </SectionCard>
  );
};

const TTL_PRESETS = [120, 180, 300] as const;
const formatUnixTime = (unixSec?: number) => { if (!unixSec || unixSec <= 0) return '—'; try { return new Date(unixSec * 1000).toLocaleString(); } catch { return String(unixSec); } };
const formatTrigger = (t?: string) => (t === 'timeout' ? '倒计时超时自动回滚' : t === 'manual' ? '手动触发回滚' : t || '未知来源');

export const SafeCommitCard: React.FC<{
  liveSafeCommit?: SafeCommitStatusReport | null; busy?: boolean; onRefreshStatus?: () => void | Promise<void>;
}> = ({ liveSafeCommit, busy = false, onRefreshStatus }) => {
  const { error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [data, setData] = useState<SafeCommitStatusResponse | null>(null);
  const [defaultTtlSec, setDefaultTtlSec] = useState(180), [protectTailscaleOom, setProtectTailscaleOom] = useState(true);
  const [armReason, setArmReason] = useState(''), [rollbackOpen, setRollbackOpen] = useState(false), [historyOpen, setHistoryOpen] = useState(false);

  const loadStatus = useCallback(() => run('load', () => clientApi.getSafeCommitStatus(), {
    errorMessage: '读取安全回滚状态失败',
    onSuccess: (res) => {
      setData(res);
      if (res.config) { setDefaultTtlSec(Math.min(600, Math.max(60, res.config.defaultTtlSec || 180))); setProtectTailscaleOom(Boolean(res.config.protectTailscaleOom)); }
    },
  }), [run]);

  useEffect(() => { void loadStatus(); }, [loadStatus]);
  useEffect(() => { if (liveSafeCommit) setData((p) => (p ? { ...p, ...liveSafeCommit } : p)); }, [liveSafeCommit]);

  const loading = isKeyBusy('load'), active = Boolean(data?.active), oom = data?.tailscaleOom, lastRollback = data?.lastRollback;
  const liveRemainingSec = useSafeCommitCountdown(data ?? liveSafeCommit, onRefreshStatus);
  const clampedTtl = Math.min(600, Math.max(60, Math.round(defaultTtlSec)));

  return (
    <>
      <SectionCard title="安全回滚保险丝与 OOM 免疫" icon={<ShieldAlert className="w-4 h-4" />}
        subtitle="远端高危网络/防火墙变更防失联保险丝（/tmp 内存盘快照）与 tailscaled 进程 OOM 免疫保护"
        badge={active ? <Badge tone="warn" dot pulse>倒计时保护中</Badge> : <Badge tone="ok" dot>就绪待命</Badge>}
        actions={<Button size="xs" variant="ghost" disabled={loading} onClick={() => void loadStatus()} icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />}>刷新</Button>}>
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
            <div className="p-3.5 rounded-xl bg-surface2 border border-subtle flex flex-col justify-between gap-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2"><Timer className={`w-4 h-4 ${active ? 'text-amber-400' : 'text-emerald-400'}`} /><span className="text-xs sm:text-sm font-semibold text-primary">Safe Commit 保险丝状态</span></div>
                <Badge tone={active ? 'warn' : 'neutral'} dot={active} pulse={active}>{active ? (liveRemainingSec > 0 ? `剩余 ${liveRemainingSec}s` : '正在自动回滚…') : '未激活'}</Badge>
              </div>
              {active && data?.state ? (
                <div className="space-y-1.5 text-xs">
                  <div className="text-amber-200 font-medium">原因：{data.state.reason || '高危变更保护中'}</div>
                  <div className="text-[11px] font-mono text-muted tnum">TTL {data.state.ttlSec}s · Token {data.state.token.slice(0, 8)}…{data.state.watcherPid ? ` · Watcher PID ${data.state.watcherPid}` : ''}</div>
                  <div className="flex flex-wrap gap-2 pt-1.5">
                    <Button size="xs" variant="primary" loading={isKeyBusy('confirm')} disabled={isKeyBusy('rollback') || busy}
                      onClick={() => void run('confirm', () => clientApi.confirmSafeCommit(data?.state?.token), { successMessage: '已确认保留当前配置，保险丝已解除', onSuccess: async (r) => { setData(r.status); await onRefreshStatus?.(); } })}
                      icon={<CheckCircle2 className="w-3.5 h-3.5" />}>确认保留当前配置</Button>
                    <Button size="xs" variant="danger" loading={isKeyBusy('rollback')} disabled={isKeyBusy('confirm') || busy} onClick={() => setRollbackOpen(true)} icon={<RotateCcw className="w-3.5 h-3.5" />}>立即回滚</Button>
                  </div>
                </div>
              ) : (
                <div className="space-y-2.5">
                  <p className="text-xs text-secondary leading-relaxed">远端修改代理/防火墙/DNS 前可手动上保险，超时未确认将自动回滚至变更前快照。</p>
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input type="text" value={armReason} onChange={(e) => setArmReason(e.target.value)} placeholder="备注原因（可选，如：调试防火墙规则）"
                      className="flex-1 h-8 px-2.5 rounded-lg bg-surface1 border border-subtle text-xs text-primary focus:outline-none focus:border-strong" />
                    <Button size="xs" variant="secondary" loading={isKeyBusy('arm')} disabled={busy || loading}
                      onClick={() => void run('arm', () => clientApi.armSafeCommit({ ttlSec: clampedTtl, reason: armReason.trim() || '手动开启高危调试保护' }), {
                        successMessage: (r) => `安全回滚保险丝已开启（倒计时 ${r.status.state?.ttlSec || defaultTtlSec} 秒）`,
                        onSuccess: async (r) => { setData(r.status); setArmReason(''); await onRefreshStatus?.(); },
                      })} icon={<Play className="w-3 h-3" />}>手动开启一次安全回滚倒计时</Button>
                  </div>
                </div>
              )}
            </div>

            <div className="p-3.5 rounded-xl bg-surface2 border border-subtle flex flex-col justify-between gap-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">{oom?.protected ? <ShieldCheck className="w-4 h-4 text-emerald-400" /> : <Shield className="w-4 h-4 text-slate-400" />}<span className="text-xs sm:text-sm font-semibold text-primary">tailscaled OOM 免疫保护</span></div>
                <Badge tone={oom?.protected ? 'ok' : oom?.found ? 'warn' : 'neutral'} dot={Boolean(oom?.found)}>{oom?.protected ? '已保护' : oom?.found ? '未保护' : '未运行'}</Badge>
              </div>
              <p className="text-xs text-secondary leading-relaxed">
                {oom?.protected ? 'tailscaled 已开启内存防误杀保护，低内存时不会被系统终止。' : oom?.found ? 'tailscaled 当前未开启内存防误杀保护，低内存时可能被系统终止导致远程失联。' : '当前未检测到运行中的 tailscaled 进程。'}
              </p>
              <div>
                <Button size="xs" variant={oom?.protected ? 'secondary' : 'primary'} loading={isKeyBusy('oom')} disabled={busy || loading}
                  onClick={() => void run('oom', () => clientApi.protectTailscaleOOM(), {
                    onSuccess: async (r) => { setData((p) => (p ? { ...p, tailscaleOom: r.tailscaleOom } : p)); if (!r.ok) error(errorMessage(null, r.error || r.tailscaleOom?.message || '未发现运行中的 tailscaled 进程')); await onRefreshStatus?.(); },
                    successMessage: (r) => (r.ok ? '已为 tailscaled 开启 OOM 免疫保护' : ''),
                  })} icon={<ShieldCheck className="w-3.5 h-3.5" />}>立即保护 tailscaled OOM</Button>
              </div>
            </div>
          </div>

          <form onSubmit={(e) => {
            e.preventDefault();
            void run('save', () => clientApi.saveSafeCommitConfig({ defaultTtlSec: clampedTtl, protectTailscaleOom }), {
              successMessage: '安全回滚与 OOM 免疫策略已保存',
              onSuccess: async (r) => { setDefaultTtlSec(r.config.defaultTtlSec); setProtectTailscaleOom(r.config.protectTailscaleOom); setData((p) => (p ? { ...p, config: r.config, tailscaleOom: r.tailscaleOom } : p)); await onRefreshStatus?.(); },
            });
          }} className="p-3.5 rounded-xl bg-surface2 border border-subtle space-y-3">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
              <div className="lg:col-span-7 space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs"><span className="text-secondary font-medium">默认回滚倒计时（60 ~ 600 秒）</span><span className="font-mono font-semibold text-emerald-400 tnum">{defaultTtlSec} 秒 ({(defaultTtlSec / 60).toFixed(defaultTtlSec % 60 === 0 ? 0 : 1)} 分钟)</span></div>
                <div className="flex flex-wrap items-center gap-3">
                  <input type="range" min={60} max={600} step={10} value={defaultTtlSec} onChange={(e) => setDefaultTtlSec(Number(e.target.value))} className="flex-1 min-w-[140px] accent-emerald-500 cursor-pointer" />
                  <div className="inline-flex items-center gap-1">{TTL_PRESETS.map((sec) => <button key={sec} type="button" onClick={() => setDefaultTtlSec(sec)} className={`px-2 py-1 rounded-lg text-[11px] font-mono border transition-colors cursor-pointer ${defaultTtlSec === sec ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 font-semibold' : 'bg-surface1 text-secondary border-subtle hover:text-primary'}`}>{sec}s</button>)}</div>
                </div>
              </div>
              <div className="lg:col-span-5 flex flex-col sm:flex-row lg:flex-col xl:flex-row sm:items-center justify-between gap-3">
                <label className="flex items-start gap-2 text-xs text-secondary cursor-pointer select-none"><input type="checkbox" checked={protectTailscaleOom} onChange={(e) => setProtectTailscaleOom(e.target.checked)} className="mt-0.5 rounded border-subtle bg-surface1 accent-emerald-500" /><span className="leading-snug">守护进程自动维护 tailscaled OOM 免疫</span></label>
                <Button type="submit" size="sm" variant="primary" loading={isKeyBusy('save')} disabled={loading || busy} icon={<Save className="w-3.5 h-3.5" />}>保存策略</Button>
              </div>
            </div>
          </form>

          <div className="rounded-xl bg-surface2 border border-subtle overflow-hidden">
            <button type="button" onClick={() => setHistoryOpen((v) => !v)} aria-expanded={historyOpen} className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs hover:bg-slate-800/30 transition-colors cursor-pointer">
              <div className="flex items-center gap-2 min-w-0">{historyOpen ? <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" /> : <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />}<History className="w-3.5 h-3.5 text-slate-400 shrink-0" /><span className="font-medium text-primary">最近一次回滚记录</span></div>
              {lastRollback ? <div className="flex items-center gap-2 shrink-0"><span className="hidden sm:inline font-mono text-[11px] text-muted tnum">{formatUnixTime(lastRollback.rolledBackAt)}</span><Badge tone={lastRollback.success ? 'ok' : 'danger'}>{lastRollback.success ? '回滚成功' : '回滚异常'}</Badge></div> : <span className="text-[11px] text-muted">暂无记录</span>}
            </button>
            {historyOpen && (
              <div className="px-3.5 pb-3.5 pt-2 border-t border-subtle text-xs space-y-2">
                {lastRollback ? (
                  <>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-secondary"><span>触发方式：{formatTrigger(lastRollback.trigger)}</span><span className="font-mono tnum">时间：{formatUnixTime(lastRollback.rolledBackAt)}</span>{lastRollback.reason && <span>原因：{lastRollback.reason}</span>}</div>
                    {lastRollback.actions?.length ? <ul className="list-disc pl-5 space-y-0.5 font-mono text-[11px] text-slate-300">{lastRollback.actions.map((a, i) => <li key={i}>{a}</li>)}</ul> : null}
                    {lastRollback.error && <div className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/25 text-rose-300 font-mono text-[11px]">错误：{lastRollback.error}</div>}
                  </>
                ) : <p className="text-muted">尚未触发过安全回滚操作。</p>}
              </div>
            )}
          </div>
        </div>
      </SectionCard>

      <ConfirmDialog open={rollbackOpen} title="确认立即回滚网关配置" danger loading={isKeyBusy('rollback')} confirmText="立即回滚"
        description="将立即把配置恢复至开启 Safe Commit 保险丝前的快照并重载服务。确认继续？" onCancel={() => setRollbackOpen(false)}
        onConfirm={() => void run('rollback', () => clientApi.rollbackSafeCommit('manual'), {
          onSuccess: async (r) => { setRollbackOpen(false); setData(r.status); if (!r.record?.success) error(`回滚未完全成功：${r.record?.error || '请查看系统日志'}`); await onRefreshStatus?.(); },
          successMessage: (r) => (r.record?.success ? '网关已立即回滚至安全快照' : ''),
        })} />
    </>
  );
};
