import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity, CheckCircle2, ChevronDown, Copy, Download, FileText, HeartPulse, Loader2,
  Lock, Network, RefreshCw, RotateCcw, RotateCw, ShieldAlert, ShieldCheck, Terminal, Timer, Trash2, Wrench, Zap,
} from 'lucide-react';
import { Button, CommandItem, ConfirmDialog, NavGroupConfig, StatusDot, useToast } from '../../ui';
import { clientApi, CLIENT_AUTH_EVENT } from '../api';
import { getEngineDisplayName, getStatusDNS } from '../pages/adguard/adguardHelpers';
import { ClientStatusResponse, SafeCommitStatusReport } from '../types';

export const CLIENT_TABS = ['dash', 'sb', 'dns', 'audit', 'dm', 'net', 'logs', 'sys'] as const;
export type ClientTab = (typeof CLIENT_TABS)[number];
export const MOBILE_PRIMARY_TABS: readonly ClientTab[] = ['dash', 'sb', 'dns', 'audit'];
export interface TsSwapBannerState { active: boolean; phase: string; message: string; timedOut: boolean; }

export function buildClientNavGroups(status?: ClientStatusResponse | null): NavGroupConfig<ClientTab>[] {
  const isDelegated = status?.gateway?.effectiveWorkMode === 'delegated';
  const delegatedBadge = <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">已托管</span>;
  const dns = getStatusDNS(status);
  const dnsLabel = getEngineDisplayName(dns?.activeEngine, dns?.activeEngineLabel);
  return [
    {
      title: '运行与核心',
      items: [
        { key: 'dash', label: '总览与监控', shortLabel: '总览', desc: '核心服务运行状态与一键运维操作', icon: Activity },
        { key: 'sb', label: 'sing-box', shortLabel: '核心', desc: '智能分流开关、策略组节点选择测速、模式切换与内核控制', icon: Zap, badge: isDelegated ? delegatedBadge : status && status.singbox.installed && !status.singbox.running ? <StatusDot tone="danger" /> : undefined },
        { key: 'dns', label: '防劫持 DNS', shortLabel: 'DNS', icon: ShieldCheck, desc: dns?.installed && dns?.activeEngine ? `当前引擎：${dnsLabel} · 加密防劫持、防误伤暂停与内网重写` : 'SmartDNS / AdGuard Home 加密防劫持、防误伤暂停与内网域名重写', badge: dns && dns.installed && dns.enabled && !dns.dnsHealthy ? <StatusDot tone="danger" /> : undefined },
        { key: 'audit', label: '行为与审计', shortLabel: '审计', desc: '局域网异常流量识别、AI 研判与一键封禁', icon: ShieldAlert, badge: isDelegated ? delegatedBadge : undefined },
        { key: 'dm', label: '看门狗自愈', shortLabel: '看门狗', desc: '自动巡检保活、订阅同步与故障切换配置', icon: HeartPulse, badge: status?.daemon?.staleBinary ? <StatusDot tone="warn" /> : undefined },
      ],
    },
    { title: '代理与网络', items: [{ key: 'net', label: '网络与组网', shortLabel: '组网', desc: '网关模式、异地组网与内网域名及本机网络调优', icon: Network }] },
    {
      title: '运维与日志',
      items: [
        { key: 'logs', label: '系统日志', shortLabel: '日志', desc: '查看守护进程、事件与 Web 审计日志', icon: FileText },
        { key: 'sys', label: '系统维护', shortLabel: '运维', desc: '全局加速、源码编辑、加密备份与自更新', icon: Wrench },
      ],
    },
  ];
}

export function buildClientExtraCommands(requestAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void, onOpenConsole: () => void): CommandItem[] {
  return [
    { id: 'act-sb-restart', label: '重启 sing-box 代理核心', hint: 'singctl', group: '快捷操作', icon: <RotateCw className="w-3.5 h-3.5" />, keywords: 'restart singbox proxy core', onSelect: () => requestAction('sb-restart') },
    { id: 'act-sb-gen', label: '更新订阅并生成最新 sing-box 配置', hint: 'sync', group: '快捷操作', icon: <Download className="w-3.5 h-3.5" />, keywords: 'gen subscribe update config', onSelect: () => requestAction('sb-gen') },
    { id: 'act-dm-restart', label: '重启看门狗守护进程', hint: 'daemon', group: '快捷操作', icon: <HeartPulse className="w-3.5 h-3.5" />, keywords: 'watchdog daemon restart', onSelect: () => requestAction('dm-restart') },
    { id: 'act-dns-restart', label: '重启当前防劫持 DNS 引擎', hint: 'dns', group: '快捷操作', icon: <ShieldCheck className="w-3.5 h-3.5" />, keywords: 'dns smartdns adguard doh restart', onSelect: () => requestAction('dns-restart') },
    { id: 'act-open-console', label: '打开任务执行终端控制台', hint: 'console', group: '快捷操作', icon: <Terminal className="w-3.5 h-3.5" />, keywords: 'terminal console log task', onSelect: onOpenConsole },
  ];
}

export const ClientStatusPill: React.FC<{ status: ClientStatusResponse; onOpenGatewayMode?: () => void }> = ({ status, onOpenGatewayMode }) => {
  const wm = status.gateway?.effectiveWorkMode, isDel = wm === 'delegated', isAudit = wm === 'audit', ok = isDel || status.singbox.running;
  const modeText = isDel ? '主路由 · 旁路由托管' : status.singbox.running ? (isAudit ? '免订阅守护中' : '透明代理中') : isAudit ? '守护已停' : '内核已停';
  return (
    <div className="hidden md:flex items-center gap-2 text-xs font-mono text-slate-400">
      <button type="button" onClick={onOpenGatewayMode} title={isDel && status.gateway?.sideRouterIP ? `已托管至旁路由 ${status.gateway.sideRouterIP}（点击打开网关与旁路由设置）` : '点击打开网关与旁路由设置'}
        className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800/90 border border-slate-800 hover:border-slate-700 transition-colors cursor-pointer">
        <StatusDot tone={ok ? 'ok' : 'danger'} pulse={status.singbox.running} />
        <span className="text-slate-400">网关</span><span className={ok ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'}>{modeText}</span>
      </button>
      <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800">
        <span className="text-slate-400">看门狗</span><span className={status.daemon.running ? 'text-emerald-400 font-semibold' : 'text-slate-300 font-semibold'}>{status.daemon.running ? '守护中' : '未运行'}</span>
      </div>
      {status.host.lanIP && <div className="hidden xl:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800"><span className="text-slate-400">地址</span><span className="text-slate-200 font-semibold">{status.host.lanIP}</span></div>}
    </div>
  );
};

export const ClientTopbarBanners: React.FC<{
  status?: ClientStatusResponse | null; busy: boolean; tsSwapBanner: TsSwapBannerState | null;
  restartingBanner: boolean; restartTimedOut: boolean;
  onRepollTailscale: () => void; onDismissTsBanner: () => void; onReloadPage: () => void; onRestartDaemon: () => void;
}> = ({ status, busy, tsSwapBanner, restartingBanner, restartTimedOut, onRepollTailscale, onDismissTsBanner, onReloadPage, onRestartDaemon }) => (
  <>
    {tsSwapBanner && (
      <div className={`rounded-xl border px-4 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2 ${tsSwapBanner.timedOut ? 'border-amber-500/35 bg-amber-500/10 text-amber-200' : 'border-sky-500/35 bg-sky-500/10 text-sky-200'}`}>
        <div className="flex items-center gap-2"><RefreshCw className={`w-4 h-4 shrink-0 ${tsSwapBanner.timedOut ? '' : 'animate-spin'}`} /><span>{tsSwapBanner.message}</span></div>
        {tsSwapBanner.timedOut && <div className="flex items-center gap-2"><Button size="xs" variant="secondary" onClick={onRepollTailscale}>重新检测</Button><Button size="xs" variant="ghost" onClick={onDismissTsBanner}>关闭</Button></div>}
      </div>
    )}
    {restartingBanner && (
      <div className={`rounded-xl border px-4 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2 ${restartTimedOut ? 'border-amber-500/35 bg-amber-500/10 text-amber-200' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'}`}>
        <div className="flex items-center gap-2"><RefreshCw className={`w-4 h-4 shrink-0 ${restartTimedOut ? '' : 'animate-spin'}`} /><span>{restartTimedOut ? '服务重启等待超时，若新版进程已完成启动，可点击右侧按钮手动重连刷新。' : '程序已完成自我更新并正在平滑重启 Web 服务，恢复后将自动刷新加载最新版本…'}</span></div>
        <Button size="xs" variant="secondary" onClick={onReloadPage}>立即重连 / 刷新页面</Button>
      </div>
    )}
    {status?.daemon?.staleBinary && (
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="text-amber-200">检测到看门狗守护进程仍在运行旧版本二进制 ({status.daemon.daemonVersion || '未知'} → {status.singctlVersion})，建议重启看门狗使其加载新特性。</span>
        <Button size="xs" variant="secondary" loading={busy} onClick={onRestartDaemon}>立即重启看门狗</Button>
      </div>
    )}
  </>
);

const fmtCountdown = (s: number) => `${String(Math.floor(Math.max(0, Math.floor(s)) / 60)).padStart(2, '0')}:${String(Math.max(0, Math.floor(s)) % 60).padStart(2, '0')}`;

const computeClampedRemaining = (localDeadlineMs: number, maxSec: number): number => {
  const diffSec = (localDeadlineMs - Date.now()) / 1000;
  if (diffSec <= 0) return 0;
  return Math.min(maxSec, Math.max(1, Math.round(diffSec)));
};

export function useSafeCommitCountdown(
  safeCommit?: Pick<SafeCommitStatusReport, 'active' | 'remainingSec' | 'state'> | null,
  onExpired?: () => void | Promise<void>,
): number {
  const active = Boolean(safeCommit?.active);
  const token = safeCommit?.state?.token ?? '';
  const deadlineUnix = safeCommit?.state?.deadlineUnix ?? 0;
  const serverRemaining = Math.max(0, Math.floor(safeCommit?.remainingSec ?? 0));
  const ttlSec = Math.max(1, safeCommit?.state?.ttlSec ?? 180);

  const anchorRef = useRef<{ token: string; deadlineUnix: number; lastServerRemaining: number; localDeadlineMs: number } | null>(null);
  const expiredRef = useRef(false);
  const onExpiredRef = useRef(onExpired);
  onExpiredRef.current = onExpired;

  const [remainingSec, setRemainingSec] = useState(() => (active ? Math.min(ttlSec, serverRemaining) : 0));

  useEffect(() => {
    if (!active) {
      anchorRef.current = null;
      expiredRef.current = false;
      setRemainingSec(0);
      return;
    }
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const cur = anchorRef.current;
    if (!cur || cur.token !== token || cur.deadlineUnix !== deadlineUnix) {
      const clocksAgree = deadlineUnix > 0 && Math.abs((deadlineUnix - serverRemaining) - nowSec) <= 30;
      const localDeadlineMs = clocksAgree ? deadlineUnix * 1000 : nowMs + serverRemaining * 1000;
      anchorRef.current = { token, deadlineUnix, lastServerRemaining: serverRemaining, localDeadlineMs };
      expiredRef.current = false;
      setRemainingSec(computeClampedRemaining(localDeadlineMs, ttlSec));
      return;
    }
    if (serverRemaining < cur.lastServerRemaining) {
      cur.lastServerRemaining = serverRemaining;
      cur.localDeadlineMs = Math.min(cur.localDeadlineMs, nowMs + serverRemaining * 1000);
      setRemainingSec((prev) => Math.min(prev, computeClampedRemaining(cur.localDeadlineMs, ttlSec)));
    }
  }, [active, token, deadlineUnix, serverRemaining, ttlSec]);

  useEffect(() => {
    if (!active) return;
    let expireTimer: number | undefined;
    const tick = () => {
      const cur = anchorRef.current;
      if (!cur) return;
      const next = computeClampedRemaining(cur.localDeadlineMs, ttlSec);
      setRemainingSec((prev) => (prev === next ? prev : Math.min(prev, next)));
      if (next === 0 && !expiredRef.current) {
        expiredRef.current = true;
        expireTimer = window.setTimeout(() => void onExpiredRef.current?.(), 1500);
      }
    };
    const timer = window.setInterval(tick, 1000);
    return () => {
      window.clearInterval(timer);
      if (expireTimer !== undefined) window.clearTimeout(expireTimer);
    };
  }, [active, token, deadlineUnix, ttlSec]);

  return active ? remainingSec : 0;
}

export const SafeCommitBanner: React.FC<{ safeCommit?: SafeCommitStatusReport | null; onRefreshStatus: () => void | Promise<void> }> = ({ safeCommit, onRefreshStatus }) => {
  const { success, error } = useToast();
  const [confirming, setConfirming] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackDialogOpen, setRollbackDialogOpen] = useState(false);
  const active = Boolean(safeCommit?.active), ttlSec = Math.max(1, safeCommit?.state?.ttlSec ?? 180);
  const token = safeCommit?.state?.token, reason = safeCommit?.state?.reason;
  const remainingSec = useSafeCommitCountdown(safeCommit, onRefreshStatus);

  if (!active) return null;
  const urgent = remainingSec <= 30, pct = Math.min(100, Math.max(0, Math.round((remainingSec / ttlSec) * 100)));

  const handleConfirm = async () => {
    setConfirming(true);
    try { const r = await clientApi.confirmSafeCommit(token); success(r.confirmed ? '已确认保留当前配置，安全回滚保险丝已解除' : '当前无激活保险丝'); await onRefreshStatus(); }
    catch (err: unknown) { error(`确认保留配置失败：${err instanceof Error ? err.message : '未知错误'}`); }
    finally { setConfirming(false); }
  };
  const handleRollback = async () => {
    setRollingBack(true);
    try {
      const r = await clientApi.rollbackSafeCommit('manual'); setRollbackDialogOpen(false);
      if (r.record?.success) success(`配置已立即回滚至安全快照${r.record.actions?.length ? `（已执行 ${r.record.actions.length} 项恢复动作）` : ''}`, 6000);
      else error(`回滚执行存在异常：${r.record?.error || '请检查系统日志'}`);
      await onRefreshStatus();
    } catch (err: unknown) { error(`立即回滚失败：${err instanceof Error ? err.message : '未知错误'}`); }
    finally { setRollingBack(false); }
  };

  return (
    <>
      <div className="max-w-[1440px] mx-auto px-page-safe pb-2.5 pt-0.5">
        <div role="alert" className={`rounded-2xl border backdrop-blur-xl shadow-xl overflow-hidden animate-sc-in transition-colors ${urgent ? 'border-rose-500/60 bg-gradient-to-r from-rose-950/95 via-orange-950/90 to-amber-950/90 shadow-rose-950/40' : 'border-amber-500/45 bg-gradient-to-r from-amber-950/90 via-orange-950/85 to-slate-900/90 shadow-amber-950/35'}`}>
          <div className="px-3 py-2 sm:px-4 sm:py-2.5 flex flex-col md:flex-row md:items-center justify-between gap-2.5">
            <div className="flex items-start sm:items-center gap-2.5 sm:gap-3 min-w-0">
              <div className={`w-8 h-8 sm:w-9 sm:h-9 rounded-xl flex items-center justify-center shrink-0 border ${urgent ? 'bg-rose-500/20 border-rose-400/40 text-rose-300 animate-pulse' : 'bg-amber-500/20 border-amber-400/35 text-amber-300'}`}><ShieldAlert className="w-4 h-4 sm:w-5 sm:h-5" /></div>
              <div className="min-w-0 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs sm:text-sm font-bold text-amber-100">安全回滚保险丝已激活</span>
                  <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-mono font-bold tnum border ${urgent ? 'bg-rose-500/25 text-rose-200 border-rose-400/50' : 'bg-amber-500/20 text-amber-200 border-amber-400/35'}`}><Timer className="w-3.5 h-3.5" />{remainingSec > 0 ? `剩余 ${fmtCountdown(remainingSec)}` : '正在触发自动回滚…'}</span>
                </div>
                <p className="text-[11px] sm:text-xs text-amber-200/85 truncate" title={reason || '网络/防火墙高危配置保护中'}>{reason ? `改动原因：${reason} · ` : ''}若倒计时归零前未确认，网关将自动恢复变更前快照防止远端失联。</p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0 flex-wrap">
              <Button size="sm" variant="primary" loading={confirming} disabled={rollingBack} onClick={() => void handleConfirm()} icon={<CheckCircle2 className="w-3.5 h-3.5" />}>确认保留当前配置</Button>
              <Button size="sm" variant="danger" loading={rollingBack} disabled={confirming} onClick={() => setRollbackDialogOpen(true)} icon={<RotateCcw className="w-3.5 h-3.5" />}>立即回滚</Button>
            </div>
          </div>
          <div className="h-1 w-full bg-slate-950/70"><div className={`h-full transition-all duration-1000 ease-linear ${urgent ? 'bg-rose-500' : 'bg-amber-400'}`} style={{ width: `${pct}%` }} /></div>
        </div>
      </div>
      <ConfirmDialog open={rollbackDialogOpen} title="确认立即回滚网关配置" danger loading={rollingBack} confirmText="立即回滚"
        description="系统将立即把 singctl.yaml、OpenWrt 网络/VLAN、sing-box 与 DNS 配置恢复到激活保险丝前的快照，并按原基线重载相关服务。确认执行？"
        onConfirm={() => void handleRollback()} onCancel={() => setRollbackDialogOpen(false)} />
    </>
  );
};

export const TaskConsoleDrawer: React.FC<{ open: boolean; running: boolean; title: string; cmd: string; lines: string[]; onClose: () => void; onClear: () => void; onCopy: () => void }> = ({ open, running, title, cmd, lines, onClose, onClear, onCopy }) => {
  const bodyRef = useRef<HTMLDivElement>(null);
  useEffect(() => { if (open && bodyRef.current) bodyRef.current.scrollTop = bodyRef.current.scrollHeight; }, [open, lines.length]);
  if (!open) return null;
  return (
    <div className="fixed bottom-mobile-nav md:bottom-0 left-0 right-0 z-50 px-page-safe pb-3 sm:pb-4 pointer-events-none">
      <div className="max-w-5xl mx-auto pointer-events-auto rounded-2xl border border-strong shadow-2xl overflow-hidden bg-[#070a10] text-slate-200 animate-sc-in">
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-white/10 bg-[#0d121d]">
          <div className="flex items-center gap-2.5 min-w-0">
            {running ? <Loader2 className="w-4 h-4 animate-spin text-emerald-400 shrink-0" /> : <Terminal className="w-4 h-4 text-emerald-400 shrink-0" />}
            <span className="text-xs font-semibold text-white truncate">{title || '任务控制台'}</span>
            {cmd && <span className="hidden sm:inline text-[11px] font-mono text-slate-400 truncate max-w-md">{cmd}</span>}
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <Button size="xs" variant="ghost" onClick={onCopy} icon={<Copy className="w-3 h-3" />}>复制</Button>
            <Button size="xs" variant="ghost" onClick={onClear} icon={<Trash2 className="w-3 h-3" />}>清空</Button>
            <Button size="xs" variant="ghost" onClick={onClose} icon={<ChevronDown className="w-3.5 h-3.5" />}>收起</Button>
          </div>
        </div>
        <div ref={bodyRef} className="h-56 sm:h-64 overflow-y-auto px-4 py-3 font-mono text-[11.5px] leading-relaxed space-y-0.5 select-text">
          {lines.length === 0 ? <div className="text-slate-500">等待任务输出…</div> : lines.map((line, i) => {
            const cls = line.includes('[SUCCESS]') ? 'text-emerald-400' : line.includes('[ERROR]') ? 'text-rose-400' : line.includes('[WARN]') ? 'text-amber-300' : line.includes('[INFO]') ? 'text-sky-300' : 'text-slate-300';
            return <div key={i} className={`whitespace-pre-wrap break-all ${cls}`}>{line}</div>;
          })}
        </div>
      </div>
    </div>
  );
};

export const ClientInlineAuthModal: React.FC<{ suppressPopup: boolean; onVerified: () => Promise<void> }> = ({ suppressPopup, onVerified }) => {
  const { success } = useToast();
  const [open, setOpen] = useState(false), [password, setPassword] = useState(''), [submitting, setSubmitting] = useState(false), [err, setErr] = useState('');
  useEffect(() => {
    const on401 = () => { if (!suppressPopup) setOpen(true); };
    window.addEventListener(CLIENT_AUTH_EVENT, on401);
    return () => window.removeEventListener(CLIENT_AUTH_EVENT, on401);
  }, [suppressPopup]);
  const handleLogin = useCallback(async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password || submitting) return;
    setSubmitting(true); setErr('');
    try { await clientApi.login(password); setOpen(false); setPassword(''); success('验证成功，已恢复会话'); await onVerified(); }
    catch (ex) { setErr((ex as Error).message || '访问口令验证失败'); }
    finally { setSubmitting(false); }
  }, [password, submitting, onVerified, success]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 backdrop-blur-sm p-4">
      <form onSubmit={(e) => void handleLogin(e)} className="w-full max-w-sm rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-400/25 flex items-center justify-center text-cyan-400 shrink-0"><Lock className="w-5 h-5" /></div>
          <div><h3 className="text-base font-semibold text-slate-100">需要验证访问口令</h3><p className="text-xs text-slate-400">会话已过期或服务已启用口令保护</p></div>
        </div>
        {err && <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">{err}</div>}
        <div className="space-y-1.5">
          <label className="block text-xs font-medium text-slate-300">WebUI 访问口令</label>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="请输入访问口令" autoFocus required className="w-full h-10 rounded-xl border border-slate-700 bg-slate-950 px-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none" />
        </div>
        <Button type="submit" variant="primary" loading={submitting} disabled={!password || submitting} className="w-full justify-center">{submitting ? '正在验证...' : '验证并恢复控制台'}</Button>
      </form>
    </div>
  );
};
