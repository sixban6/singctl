import React, { useMemo, useState } from 'react';
import {
  AlertOctagon, AlertTriangle, Check, CheckCircle2, ClipboardList, Clock, Cpu, Dices, Download,
  Eye, EyeOff, Globe, HardDrive, KeyRound, Layers, Lock, Network, RefreshCw, Shield, ShieldAlert,
  ShieldCheck, Unlock, Upload, X, Zap,
} from 'lucide-react';
import { DataColumn, DataTable, FIELD_CLS, useToast } from '../../../ui';
import { copyToClipboard } from '../../../lib/clipboard';
import { api } from '../../api';
import { AuditLogItem, BannedIP, CertHealthItem, FleetHealReport, HealStatusReport, ServerStatusResponse } from '../../types';

function inferAuditCategory(log: AuditLogItem): string {
  if (log.category) return log.category;
  const act = log.action || '';
  if (/登录|密码|凭证|路径/.test(act)) return 'login';
  if (/拉黑|封禁|解封|自愈|抗探测|快照/.test(act)) return 'security';
  if (/舰队|子节点/.test(act)) return 'fleet';
  return act.includes('订阅') ? 'subscription' : 'service';
}

function generateRandomStrongPassword(): string {
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*-_=+'], counts = [3, 5, 4, 4];
  const chars = sets.flatMap((set, i) => { const arr = new Uint32Array(counts[i]); window.crypto.getRandomValues(arr); return Array.from(arr, (v) => set[v % set.length]); });
  const buf = new Uint32Array(chars.length); window.crypto.getRandomValues(buf);
  for (let i = chars.length - 1; i > 0; i--) { const j = buf[i] % (i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return chars.join('');
}

function computePostureBadge(healStatus: HealStatusReport | null): { cls: string; text: string } {
  if (!healStatus) return { cls: 'bg-slate-800 text-slate-300 border-slate-700', text: '正在扫描...' };
  if (healStatus.posture === 'healthy') return { cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', text: healStatus.postureLabel || '三层防线已全面免疫' };
  if (healStatus.posture === 'reboot_required') return { cls: 'bg-sky-500/15 text-sky-200 border-sky-500/30', text: healStatus.postureLabel || '补丁已装·待滚动重启生效' };
  return { cls: 'bg-amber-500/15 text-amber-200 border-amber-500/30', text: healStatus.postureLabel || '发现待修复安全更新' };
}

export const SelfHealingCenterCard: React.FC<{
  healStatus: HealStatusReport | null; loadingHeal: boolean; runningHealScope: 'local' | 'fleet' | null;
  savingPolicy: boolean; syncPolicyToFleet: boolean; setSyncPolicyToFleet: (v: boolean) => void;
  lastFleetHeal: FleetHealReport | null; onClearFleetHeal: () => void; onRunHeal: (scope: 'local' | 'fleet') => void;
  onRescan: () => void; onTogglePolicy: (nextEnabled: boolean, nextAutoReboot: boolean) => void;
}> = ({ healStatus, loadingHeal, runningHealScope, savingPolicy, syncPolicyToFleet, setSyncPolicyToFleet, lastFleetHeal, onClearFleetHeal, onRunHeal, onRescan, onTogglePolicy }) => {
  const postureBadge = computePostureBadge(healStatus);
  const layers = [
    {
      icon: Layers, iconCls: 'text-emerald-400', title: '第一层 · 核心代理栈', badge: healStatus ? (healStatus.core.healthy ? '全部最新 ✓' : `${healStatus.core.pendingCount} 项待升`) : '--',
      badgeOk: !!healStatus?.core?.healthy, foot: <>金丝雀校验 + <code className="text-slate-400">.heal.bak</code> 15s 异常秒级回滚</>,
      body: (
        <div className="space-y-1.5 text-xs font-mono">
          {(healStatus?.core?.components || []).filter((c) => c.installed).map((c) => (
            <div key={c.name} className="flex items-center justify-between gap-2 text-[11px]"><span className="text-slate-400 truncate">{c.displayName}</span><span className={c.hasUpdate ? 'text-amber-300 shrink-0' : 'text-emerald-400 shrink-0'}>{c.hasUpdate ? `v${c.currentVersion} → v${c.latestVersion}` : `v${c.currentVersion} ✓`}</span></div>
          ))}
        </div>
      ),
    },
    {
      icon: HardDrive, iconCls: 'text-sky-400', title: '第二层 · 系统与应用库', badge: healStatus ? (healStatus.os.healthy ? '零高危漏洞 ✓' : '待热修补') : '--',
      badgeOk: !!healStatus?.os?.healthy, foot: <>强制 <code className="text-slate-400">--force-confold</code> 保护 SSH 2222 配置</>,
      body: (
        <div className="space-y-1.5 text-[11px] font-mono">
          <div className="flex items-center justify-between gap-2"><span className="text-slate-400">发行版环境</span><span className="text-slate-200 truncate max-w-[160px]">{healStatus?.os?.distro || '--'}</span></div>
          <div className="flex items-center justify-between gap-2"><span className="text-slate-400">安全仓库补丁</span><span className={healStatus?.os?.securityCount ? 'text-amber-300' : 'text-emerald-400'}>{healStatus ? `${healStatus.os.securityCount} 个待装` : '--'}</span></div>
          <div className="flex items-center justify-between gap-2"><span className="text-slate-400">内存残留旧 .so</span><span className={healStatus?.os?.staleServices?.length ? 'text-amber-300' : 'text-emerald-400'}>{healStatus ? (healStatus.os.staleServices?.length ? healStatus.os.staleServices.join(', ') : '干净无残留 ✓') : '--'}</span></div>
        </div>
      ),
    },
    {
      icon: Cpu, iconCls: 'text-purple-400', title: '第三层 · 内核与滚动重启', badge: healStatus ? (healStatus.kernel.rebootRequired ? '待重启加载' : '无需重启 ✓') : '--',
      badgeOk: !!healStatus?.kernel?.healthy, warnCls: 'bg-sky-500/15 text-sky-300', foot: '舰队每次最多重启 1 台 · 超时自动熔断中止',
      body: (
        <div className="space-y-1.5 text-[11px] font-mono">
          <div className="flex items-center justify-between gap-2"><span className="text-slate-400">当前运行内核</span><span className="text-slate-200 truncate max-w-[165px]">{healStatus?.kernel?.runningKernel || '--'}</span></div>
          <div className="flex items-center justify-between gap-2"><span className="text-slate-400">磁盘最新内核</span><span className="text-slate-300 truncate max-w-[165px]">{healStatus?.kernel?.installedKernel || healStatus?.kernel?.runningKernel || '--'}</span></div>
          {healStatus?.kernel?.rebootReason && <div className="text-sky-300 text-[10px] leading-snug pt-0.5">{healStatus.kernel.rebootReason}</div>}
        </div>
      ),
    },
  ];

  return (
    <div className="p-4 sm:p-6 rounded-2xl glass-card border border-emerald-500/20 space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-emerald-400 text-xs font-semibold uppercase tracking-wider mb-1"><ShieldCheck className="w-4 h-4" /><span>AI 时代主动漏洞防御 · 零常驻内存开销</span></div>
          <div className="flex flex-wrap items-center gap-2.5"><h2 className="text-lg sm:text-xl font-bold text-white tracking-tight">三层自动化安全漏洞自愈中心</h2><span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${postureBadge.cls}`}>{postureBadge.text}</span></div>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">兼顾安全修复速度与业务高可用：核心二进制采用「SHA-256 校验 + 沙盒配置预检 + 异常秒级回滚」，系统补丁严格保留自定义 SSH 2222 配置并热重载残留动态库，多节点内核采用单台串行滚动重启与故障熔断。</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button type="button" onClick={() => onRunHeal('local')} disabled={!!runningHealScope} className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shadow-lg shadow-emerald-500/15 disabled:opacity-50"><Zap className={`w-3.5 h-3.5 ${runningHealScope === 'local' ? 'animate-bounce' : ''}`} /><span>{runningHealScope === 'local' ? '正在本机自愈...' : '立即自愈本机'}</span></button>
          <button type="button" onClick={() => onRunHeal('fleet')} disabled={!!runningHealScope} className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-200 font-semibold text-xs disabled:opacity-50"><Network className={`w-3.5 h-3.5 text-sky-400 ${runningHealScope === 'fleet' ? 'animate-spin' : ''}`} /><span>{runningHealScope === 'fleet' ? '正在全网协同自愈...' : '全舰队协同自愈'}</span></button>
          <button type="button" onClick={onRescan} disabled={loadingHeal || !!runningHealScope} className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${loadingHeal ? 'animate-spin' : ''}`} /><span>重新扫描</span></button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
        {layers.map((l) => {
          const Icon = l.icon;
          return (
            <div key={l.title} className="p-4 rounded-2xl bg-slate-950/70 border border-slate-800/90 space-y-3">
              <div className="flex items-center justify-between"><div className="flex items-center gap-2 text-xs font-semibold text-white"><Icon className={`w-4 h-4 ${l.iconCls}`} /><span>{l.title}</span></div><span className={`text-[11px] font-mono px-2 py-0.5 rounded-md ${l.badgeOk ? 'bg-emerald-500/10 text-emerald-400' : l.warnCls || 'bg-amber-500/15 text-amber-300'}`}>{l.badge}</span></div>
              {l.body}
              <div className="text-[11px] text-slate-500 pt-1 border-t border-slate-800/70">{l.foot}</div>
            </div>
          );
        })}
      </div>

      <div className="p-4 rounded-2xl bg-slate-950/60 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3.5">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-semibold text-white"><Clock className="w-4 h-4 text-emerald-400" /><span>凌晨维护窗口自动巡检与自愈守护 (systemd timer)</span>{healStatus?.timer?.enabled && <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-[10px] font-mono">已启用 · {healStatus.timer.schedule}</span>}</div>
          <p className="text-[11px] text-slate-400">默认每日凌晨 <code className="text-slate-300">04:00</code> 低峰期自动唤醒巡检修复，执行完毕即退出，平时常驻内存为 0MB{healStatus?.timer?.nextRun ? `（下次触发: ${healStatus.timer.nextRun}）` : ''}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer select-none"><input type="checkbox" checked={syncPolicyToFleet} onChange={(e) => setSyncPolicyToFleet(e.target.checked)} className="rounded border-slate-700 bg-slate-900 text-emerald-500" /><span>同步下发至全部子节点</span></label>
          <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer select-none"><input type="checkbox" disabled={savingPolicy} checked={!!healStatus?.policy?.autoReboot} onChange={(e) => onTogglePolicy(healStatus?.policy?.autoHealEnabled ?? true, e.target.checked)} className="rounded border-slate-700 bg-slate-900 text-sky-500" /><span>允许凌晨窗口自动重启新内核</span></label>
          <button type="button" disabled={savingPolicy} onClick={() => onTogglePolicy(!healStatus?.policy?.autoHealEnabled, !!healStatus?.policy?.autoReboot)}
            className={`px-3.5 py-1.5 rounded-xl font-semibold disabled:opacity-50 ${healStatus?.policy?.autoHealEnabled ? 'bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-200' : 'bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/35 text-emerald-200'}`}>
            {savingPolicy ? '正在应用...' : healStatus?.policy?.autoHealEnabled ? '关闭定时自愈' : '开启每日 04:00 自动自愈'}
          </button>
        </div>
      </div>

      {lastFleetHeal && lastFleetHeal.results.length > 0 && (
        <div className="p-3.5 rounded-2xl bg-slate-950/80 border border-sky-500/25 space-y-2 text-xs font-mono">
          <div className="flex items-center justify-between text-sky-300 font-semibold"><span>最近一次舰队协同自愈结果 ({lastFleetHeal.healthyNodes}/{lastFleetHeal.totalNodes} 健康)</span><button type="button" onClick={onClearFleetHeal} className="text-slate-400 hover:text-white"><X className="w-3.5 h-3.5" /></button></div>
          {lastFleetHeal.circuitBreakerHit && <div className="p-2 rounded-lg bg-rose-500/15 border border-rose-500/30 text-rose-200 flex items-center gap-2"><AlertTriangle className="w-4 h-4 shrink-0" /><span>{lastFleetHeal.circuitBreakerNote}</span></div>}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {lastFleetHeal.results.map((r) => <div key={r.id} className="p-2.5 rounded-xl bg-slate-900/80 border border-slate-800 flex items-start gap-2">{r.success ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" /> : <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />}<div className="min-w-0"><div className="font-semibold text-white">{r.name} (#{r.id})</div><div className="text-[11px] text-slate-400 break-words">{r.summary}</div></div></div>)}
          </div>
        </div>
      )}

      {healStatus?.history && healStatus.history.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-semibold text-slate-400">最近自愈记录</div>
          <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
            {healStatus.history.slice(0, 5).map((h, i) => <div key={`${h.timestamp}-${i}`} className="px-3 py-2 rounded-xl bg-slate-950/50 border border-slate-800/70 flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs font-mono"><div className="flex items-center gap-2 min-w-0"><span className={h.success ? 'text-emerald-400' : 'text-amber-400'}>{h.success ? '✓' : '!'}</span><span className="text-slate-200 font-sans truncate">{h.summary}</span></div><div className="text-[11px] text-slate-500 shrink-0">[{h.trigger}] {new Date(h.timestamp).toLocaleString()}</div></div>)}
          </div>
        </div>
      )}
    </div>
  );
};

export const AccessAndCredentialsCards: React.FC<{ status: ServerStatusResponse | null; onRefresh: () => void }> = ({ status, onRefresh }) => {
  const { success, error } = useToast();
  const [currentPassword, setCurrentPassword] = useState(''), [newUsername, setNewUsername] = useState(''), [newPassword, setNewPassword] = useState(''), [confirmPassword, setConfirmPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false), [loadingCreds, setLoadingCreds] = useState(false), [loadingPath, setLoadingPath] = useState(false);

  const rules = [{ label: '长度 ≥ 8 位', ok: newPassword.length >= 8 }, { label: '包含大写字母', ok: /[A-Z]/.test(newPassword) }, { label: '包含小写字母', ok: /[a-z]/.test(newPassword) }, { label: '包含阿拉伯数字', ok: /[0-9]/.test(newPassword) }];
  const isPasswordValid = rules.every((r) => r.ok);

  const handleGenerate = async () => {
    const gen = generateRandomStrongPassword();
    setNewPassword(gen); setConfirmPassword(gen); setShowNewPassword(true);
    try { await copyToClipboard(gen); success('已生成 16 位随机强密码并自动复制到剪贴板，请输入当前密码后保存'); }
    catch { success('已生成 16 位随机强密码并填入输入框，请复制保存'); }
  };

  const handleUpdateCreds = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword) return error('请输入当前管理密码以验证身份');
    if (newUsername.trim().toLowerCase() === 'admin') return error('管理账号禁止使用默认 admin，请指定专属个性化用户名');
    if (!isPasswordValid) return error('新密码必须至少8位且同时包含大写字母、小写字母和数字');
    if (newPassword !== confirmPassword) return error('两次输入的新密码不一致');
    setLoadingCreds(true);
    try {
      const res = await api.updateCredentials({ currentPassword, newUsername: newUsername.trim() || status?.admin?.username || 'singctl', newPassword });
      success(res.message); setCurrentPassword(''); setNewPassword(''); setConfirmPassword(''); onRefresh();
    } catch (err: any) { error(err.message || '更新凭据失败'); } finally { setLoadingCreds(false); }
  };

  const handleRegeneratePath = async () => {
    if (!window.confirm('确定要重新生成随机隐蔽访问路径吗？生成后 Caddy 将立即热重载，您需要使用新链接访问。')) return;
    setLoadingPath(true);
    try { const res = await api.regeneratePath(); success('全新随机隐蔽路径已生成'); setTimeout(() => { window.location.href = res.httpsUrl; }, 1500); }
    catch (err: any) { error(err.message || '重新生成失败'); setLoadingPath(false); }
  };

  return (
    <>
      <div className="p-4 sm:p-6 rounded-2xl glass-card">
        <div className="flex items-center gap-2 text-emerald-400 text-xs font-semibold uppercase tracking-wider mb-2"><Shield className="w-3.5 h-3.5" /><span>无特征隐形反代</span></div>
        <h2 className="text-lg sm:text-xl font-bold text-white tracking-tight">专属随机隐蔽入口路径</h2>
        <p className="text-xs text-slate-400 mt-1 max-w-2xl">绝不包含任何 <code className="text-rose-400 font-mono">admin</code> 等特征词，外部访问根目录及未授权路径一律显示静态伪装站点或 404，对全网爬虫完全隐身</p>
        <div className="mt-4 sm:mt-5 p-4 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="font-mono text-xs min-w-0 w-full"><div className="text-slate-500">当前 HTTPS 专属访问 URL:</div><div className="text-emerald-400 font-semibold mt-1 break-all select-all">{status?.admin?.httpsUrl || '加载中...'}</div><div className="text-slate-500 text-[11px] mt-1">本地映射: 127.0.0.1:{status?.admin?.port || 8092} (公网端口严密关闭)</div></div>
          <button onClick={handleRegeneratePath} disabled={loadingPath} className="w-full sm:w-auto flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/60 text-slate-200 text-xs font-semibold shrink-0 disabled:opacity-50"><Dices className={`w-4 h-4 text-emerald-400 ${loadingPath ? 'animate-spin' : ''}`} /><span>重新生成随机路径</span></button>
        </div>
      </div>

      <div className="p-4 sm:p-6 rounded-2xl glass-card">
        <div className="flex items-center gap-2 text-purple-400 text-xs font-semibold uppercase tracking-wider mb-2"><KeyRound className="w-3.5 h-3.5" /><span>身份与凭据治理</span></div>
        <h3 className="text-lg sm:text-xl font-bold text-white tracking-tight">修改管理员账号与强密码</h3>
        <p className="text-xs text-slate-400 mt-1">禁止使用默认 admin，密码需严格满足至少 8 位并包含大小写字母与数字</p>
        <form onSubmit={handleUpdateCreds} className="mt-5 space-y-4 max-w-xl">
          <div><label className="block text-xs font-medium text-slate-300 mb-1.5">当前管理密码 <span className="text-rose-400">*</span></label><input type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} placeholder="输入当前密码以确认身份" required className={`${FIELD_CLS} py-2.5 px-3.5 font-mono`} /></div>
          <div><label className="block text-xs font-medium text-slate-300 mb-1.5">新管理员用户名 (当前: <span className="text-emerald-400 font-mono">{status?.admin?.username}</span>)</label><input type="text" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="自定义专属账号 (禁止为 admin)" className={`${FIELD_CLS} py-2.5 px-3.5 font-mono`} /></div>
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
              <label className="block text-xs font-medium text-slate-300">新管理密码 <span className="text-rose-400">*</span></label>
              <div className="flex items-center gap-1.5">
                <button type="button" onClick={handleGenerate} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 text-[11px] font-medium"><Dices className="w-3.5 h-3.5" /><span>随机生成强密码</span></button>
                <button type="button" onClick={() => setShowNewPassword((v) => !v)} title={showNewPassword ? '隐藏密码' : '显示明文'} className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 text-[11px]">{showNewPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}<span>{showNewPassword ? '隐藏' : '明文'}</span></button>
                {newPassword && <button type="button" onClick={() => void copyToClipboard(newPassword).then(() => success('新管理密码已复制到剪贴板'), () => error('复制失败，请手动选中复制'))} title="复制新密码" className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 text-[11px]"><Check className="w-3.5 h-3.5" /><span>复制</span></button>}
              </div>
            </div>
            <input type={showNewPassword ? 'text' : 'password'} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="至少 8 位，包含大写、小写、数字（可点击右上角一键生成）" required className={`${FIELD_CLS} py-2.5 px-3.5 font-mono`} />
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mt-2.5 text-[11px] font-mono">{rules.map((r) => <div key={r.label} className={`flex items-center gap-1 ${r.ok ? 'text-emerald-400' : 'text-slate-500'}`}>{r.ok ? <Check className="w-3 h-3" /> : <X className="w-3 h-3" />}<span>{r.label}</span></div>)}</div>
          </div>
          <div><label className="block text-xs font-medium text-slate-300 mb-1.5">确认新管理密码 <span className="text-rose-400">*</span></label><input type={showNewPassword ? 'text' : 'password'} value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} placeholder="再次输入新管理密码" required className={`${FIELD_CLS} py-2.5 px-3.5 font-mono`} /></div>
          <div className="pt-2"><button type="submit" disabled={loadingCreds || !isPasswordValid} className="w-full sm:w-auto flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shadow-lg shadow-emerald-500/20 disabled:opacity-50"><Lock className="w-4 h-4" /><span>{loadingCreds ? '正在保存...' : '立即保存修改凭据'}</span></button></div>
        </form>
      </div>
    </>
  );
};

export const BanListCard: React.FC<{
  bans: BannedIP[]; loadingBans: boolean; unbanningIP: string | null; onRefreshBans: () => void; onUnban: (ip: string) => void;
}> = ({ bans, loadingBans, unbanningIP, onRefreshBans, onUnban }) => {
  const [filter, setFilter] = useState<'all' | 'login_fail' | 'manual_sniff'>('all');
  const loginBanCount = useMemo(() => bans.filter((b) => (b.source || 'login_fail') !== 'manual_sniff').length, [bans]);
  const manualBanCount = useMemo(() => bans.filter((b) => b.source === 'manual_sniff').length, [bans]);
  const filteredBans = useMemo(() => filter === 'all' ? bans : filter === 'manual_sniff' ? bans.filter((b) => b.source === 'manual_sniff') : bans.filter((b) => (b.source || 'login_fail') !== 'manual_sniff'), [bans, filter]);
  const badgeCls = (manual: boolean) => manual ? 'bg-amber-500/15 text-amber-300 border-amber-500/30' : 'bg-rose-500/20 text-rose-300 border-rose-500/30';
  const sourceLabel = (b: BannedIP) => b.sourceLabel || (b.source === 'manual_sniff' ? '嗅探手动封禁' : '密码试错拦截');

  const cols: DataColumn<BannedIP>[] = [
    { key: 'ip', header: '受限源 IP', render: (b) => <div className="flex items-center gap-2 flex-wrap text-white font-semibold"><span className={`w-2 h-2 rounded-full shrink-0 ${b.source === 'manual_sniff' ? 'bg-amber-400' : 'bg-rose-500 animate-pulse'}`} /><span>{b.ip}</span>{(b.flag || b.geo || b.isp) && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-800/90 border border-slate-700/60 text-[10px] text-slate-300 font-sans font-normal">{b.flag && <span>{b.flag}</span>}{b.geo && <span>{b.geo}</span>}{b.isp && <span className="text-slate-500">· {b.isp}</span>}</span>}</div> },
    { key: 'reason', header: '封禁来源与原因', render: (b) => <div className="flex items-center gap-2 flex-wrap font-sans"><span className={`px-2 py-0.5 rounded-md text-[11px] font-semibold border ${badgeCls(b.source === 'manual_sniff')}`}>{sourceLabel(b)}</span><span className="text-slate-400 text-xs">{b.reason || (b.source === 'manual_sniff' ? '嗅探雷达手动拉黑 (nftables + 429)' : '后台登录密码连续输错')}</span></div> },
    { key: 'remain', header: '剩余时长 / 解封时间', render: (b) => <div><div className="text-amber-300 font-medium">{b.remainingText || `约 ${b.remainingMinutes} 分钟`}</div>{b.bannedUntil && <div className="text-[11px] text-slate-500">至 {b.bannedUntil}</div>}</div> },
    { key: 'act', header: '运维操作', align: 'right', render: (b) => <button onClick={() => onUnban(b.ip)} disabled={unbanningIP === b.ip} className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/30 text-emerald-300 text-xs font-sans font-medium disabled:opacity-50">{unbanningIP === b.ip ? '正在解封...' : '全链路解封'}</button> },
  ];

  return (
    <div className="p-4 sm:p-6 rounded-2xl glass-card">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-rose-400 text-xs font-semibold uppercase tracking-wider mb-1"><AlertOctagon className="w-3.5 h-3.5" /><span>智能防御与封禁池明细</span></div>
          <h3 className="text-lg sm:text-xl font-bold text-white tracking-tight flex flex-wrap items-center gap-2">
            <span>安全封禁与防爆破看板</span>
            {bans.length > 0 ? <><span className="px-2.5 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30 text-xs font-semibold">密码试错拦截: {loginBanCount}</span><span className="px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 text-xs font-semibold">嗅探手动拉黑: {manualBanCount}</span></> : <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-xs font-semibold">全绿无拦截</span>}
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">清晰区分「后台输错密码 3 次自动封锁 15 分钟」与「嗅探雷达手动拉黑 7 天」；点击解封将全链路清理内核防火墙与限流表。</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
          {bans.length > 0 && (
            <div className="inline-flex rounded-xl bg-slate-950 border border-slate-800 p-0.5 text-xs">
              {([['all', `全部 (${bans.length})`], ['login_fail', `密码试错 (${loginBanCount})`], ['manual_sniff', `嗅探手动 (${manualBanCount})`]] as const).map(([id, label]) => <button key={id} type="button" onClick={() => setFilter(id)} className={`px-2.5 py-1 rounded-lg transition-colors ${filter === id ? 'bg-slate-800 text-white font-semibold' : 'text-slate-400 hover:text-slate-200'}`}>{label}</button>)}
            </div>
          )}
          <button onClick={onRefreshBans} disabled={loadingBans} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${loadingBans ? 'animate-spin' : ''}`} /><span>刷新列表</span></button>
          {bans.length > 0 && <button onClick={() => onUnban('all')} disabled={unbanningIP === 'all'} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/30 text-xs text-rose-200 font-semibold disabled:opacity-50"><Unlock className="w-3.5 h-3.5" /><span>全链路解封全部</span></button>}
        </div>
      </div>

      <div className="mt-4">
        {filteredBans.length === 0 ? (
          <div className="py-8 text-center rounded-xl bg-slate-950/40 border border-slate-800/80"><ShieldCheck className="w-9 h-9 text-emerald-400 mx-auto mb-2 opacity-80" /><div className="text-sm font-semibold text-slate-200">{bans.length === 0 ? '当前系统安全，无活跃封禁 IP' : '当前筛选分类下暂无记录'}</div><p className="text-xs text-slate-500 mt-1 max-w-md mx-auto px-3">实时守护运行中。无论是后台密码爆破拦截还是嗅探雷达手动拉黑，均在此处透明区分来源并支持全链路解封。</p></div>
        ) : (
          <>
            <div className="md:hidden space-y-2.5">
              {filteredBans.map((b) => (
                <div key={b.ip} className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800 space-y-2 text-xs font-mono">
                  <div className="flex items-center justify-between gap-2"><span className="text-white font-semibold break-all">{b.ip}</span><span className={`px-2 py-0.5 rounded text-[10px] font-sans font-semibold shrink-0 border ${badgeCls(b.source === 'manual_sniff')}`}>{sourceLabel(b)}</span></div>
                  {(b.flag || b.geo || b.isp) && <div className="text-[11px] text-slate-400 font-sans">{b.flag} {b.geo} {b.isp ? `· ${b.isp}` : ''}</div>}
                  {b.reason && <div className="text-[11px] text-slate-400 font-sans">原因: {b.reason}</div>}
                  <div className="flex items-center justify-between pt-1"><span className="text-amber-300 text-[11px]">剩余 {b.remainingText || `约 ${b.remainingMinutes} 分钟`}</span><button onClick={() => onUnban(b.ip)} disabled={unbanningIP === b.ip} className="px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 text-xs font-sans font-medium">{unbanningIP === b.ip ? '解封中...' : '全链路解封'}</button></div>
                </div>
              ))}
            </div>
            <div className="hidden md:block"><DataTable columns={cols} rows={filteredBans} rowKey={(b) => b.ip} compact /></div>
          </>
        )}
      </div>
    </div>
  );
};

export const CertAndBackupGrid: React.FC<{
  certs: CertHealthItem[]; loadingCerts: boolean; onRefreshCerts: () => void; onRefreshParent: () => void; onRefreshAuditLogs: () => void;
}> = ({ certs, loadingCerts, onRefreshCerts, onRefreshParent, onRefreshAuditLogs }) => {
  const { success, error } = useToast();
  const [backupPassphrase, setBackupPassphrase] = useState(''), [exportingBackup, setExportingBackup] = useState(false);
  const [restorePassphrase, setRestorePassphrase] = useState(''), [restoreFileContent, setRestoreFileContent] = useState(''), [restoreFileName, setRestoreFileName] = useState(''), [restoringBackup, setRestoringBackup] = useState(false);

  const handleExport = async () => {
    const pass = backupPassphrase.trim();
    if (pass.length < 8) return error('备份加密口令长度至少需要 8 位字符');
    setExportingBackup(true);
    try {
      const res = await api.exportBackup(pass);
      const url = URL.createObjectURL(new Blob([res.data], { type: 'application/json;charset=utf-8' }));
      const a = Object.assign(document.createElement('a'), { href: url, download: res.filename || 'singctl-master-backup.enc.json' });
      document.body.appendChild(a); a.click(); document.body.removeChild(a); URL.revokeObjectURL(url);
      success(res.message || '加密灾备快照已下载'); setBackupPassphrase(''); onRefreshAuditLogs();
    } catch (err: any) { error(err.message || '导出加密快照失败'); } finally { setExportingBackup(false); }
  };

  const handleRestore = async () => {
    const pass = restorePassphrase.trim();
    if (pass.length < 8 || !restoreFileContent.trim()) return error('请先选择加密快照文件并输入至少 8 位解密口令');
    if (!window.confirm(`确定要使用快照文件「${restoreFileName || '加密快照'}」恢复本机配置、舰队节点与聚合订阅吗？\n\n恢复前系统会自动以 0600 权限备份现有配置文件。`)) return;
    setRestoringBackup(true);
    try {
      const res = await api.restoreBackup(pass, restoreFileContent);
      success(res.message || '灾备快照已成功恢复'); setRestorePassphrase(''); setRestoreFileContent(''); setRestoreFileName('');
      onRefreshParent(); onRefreshAuditLogs();
    } catch (err: any) { error(err.message || '恢复灾备快照失败'); } finally { setRestoringBackup(false); }
  };

  const certBadge = (c: CertHealthItem) => c.status === 'healthy' ? { cls: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25', label: `有效 · 剩余 ${c.daysRemaining} 天` }
    : c.status === 'expiring' ? { cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30', label: `即将到期 · 剩 ${c.daysRemaining} 天` }
    : c.status === 'expired' ? { cls: 'bg-rose-500/20 text-rose-300 border-rose-500/35', label: '已过期' }
    : { cls: 'bg-slate-800 text-slate-400 border-slate-700', label: '未检出本地证书' };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      <div className="p-4 sm:p-6 rounded-2xl glass-card flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 pb-4 border-b border-slate-800">
            <div><div className="flex items-center gap-2 text-cyan-400 text-xs font-semibold uppercase tracking-wider mb-1"><Globe className="w-3.5 h-3.5" /><span>ACME 证书健康与续签预警</span></div><h3 className="text-lg font-bold text-white tracking-tight">TLS 证书到期监控</h3><p className="text-xs text-slate-400 mt-0.5">直读本机 Caddy 证书链与回环握手状态，剩余不足 14 天自动高亮提醒</p></div>
            <button type="button" onClick={onRefreshCerts} disabled={loadingCerts} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 shrink-0 disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${loadingCerts ? 'animate-spin' : ''}`} /><span>立即巡检</span></button>
          </div>
          <div className="mt-4 space-y-2.5">
            {certs.length === 0 ? <div className="p-5 text-center rounded-xl bg-slate-950/40 border border-slate-800/80 text-xs text-slate-400">暂未配置服务端域名或点击右上角「立即巡检」获取实时证书有效期</div> : certs.map((c) => {
              const b = certBadge(c);
              return (
                <div key={c.domain} className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1.5">
                  <div className="flex items-center justify-between gap-2 flex-wrap"><div className="flex items-center gap-2 flex-wrap"><span className="font-mono font-semibold text-xs text-white">{c.domain}</span><span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] text-slate-400">{c.role}</span>{c.pqcReady ? <span title={`${c.tlsVersion || 'TLS 1.3'} 混合后量子密钥交换已就绪`} className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-[10px] font-mono text-cyan-300">PQC · {c.keyExchange || 'ML-KEM'}</span> : c.tlsVersion ? <span title="当前回环 TLS 协商参数" className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-400">{c.tlsVersion}{c.keyExchange ? ` · ${c.keyExchange}` : ''}</span> : null}</div><span className={`px-2 py-0.5 rounded-md border text-[11px] font-mono font-semibold ${b.cls}`}>{b.label}</span></div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400"><span>签发机构: {c.issuer || '-'}</span>{c.notAfter && <span className="font-mono">到期: {c.notAfter}</span>}</div>
                  {c.message && c.status !== 'healthy' && <div className="text-[11px] text-amber-300">{c.message}</div>}
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="p-4 sm:p-6 rounded-2xl glass-card flex flex-col justify-between">
        <div>
          <div className="pb-4 border-b border-slate-800"><div className="flex items-center gap-2 text-emerald-400 text-xs font-semibold uppercase tracking-wider mb-1"><Lock className="w-3.5 h-3.5" /><span>AES-256-GCM 零明文落盘灾备</span></div><h3 className="text-lg font-bold text-white tracking-tight">主控与舰队加密快照备份 / 恢复</h3><p className="text-xs text-slate-400 mt-0.5">一键加密打包主控配置、SubHub 全部订阅源、舰队节点清单与 SSH 管理私钥；换机时上传即可满血迁移</p></div>
          <div className="mt-4 space-y-3">
            <div className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-2.5">
              <div className="text-xs font-semibold text-slate-200">1. 导出加密快照文件 (.enc.json)</div>
              <div className="flex flex-col sm:flex-row gap-2"><input type="password" value={backupPassphrase} onChange={(e) => setBackupPassphrase(e.target.value)} placeholder="设置加密口令 (至少 8 位字符，请牢记)" className={`${FIELD_CLS} flex-1 font-mono`} /><button type="button" onClick={handleExport} disabled={exportingBackup || backupPassphrase.trim().length < 8} className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold shrink-0 disabled:opacity-50"><Download className="w-3.5 h-3.5" /><span>{exportingBackup ? '正在加密导出...' : '加密导出快照'}</span></button></div>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-200">2. 从加密快照恢复迁移</span>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 cursor-pointer"><Upload className="w-3 h-3 text-sky-400" /><span>{restoreFileName ? `已选: ${restoreFileName}` : '选择 .enc.json 文件'}</span><input type="file" accept=".json,application/json" onChange={(e) => { const f = e.target.files?.[0]; if (f) { setRestoreFileName(f.name); void f.text().then(setRestoreFileContent); } }} className="hidden" /></label>
              </div>
              <div className="flex flex-col sm:flex-row gap-2"><input type="password" value={restorePassphrase} onChange={(e) => setRestorePassphrase(e.target.value)} placeholder="输入导出时设置的解密口令" className={`${FIELD_CLS} flex-1 font-mono`} /><button type="button" onClick={handleRestore} disabled={restoringBackup || !restoreFileContent || restorePassphrase.trim().length < 8} className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/35 text-sky-200 text-xs font-semibold shrink-0 disabled:opacity-50"><Upload className="w-3.5 h-3.5" /><span>{restoringBackup ? '正在解密恢复...' : '解密并恢复'}</span></button></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

const CATS = [
  { id: 'all', label: '全部' }, { id: 'login', label: '登录认证' }, { id: 'security', label: '安全封禁' },
  { id: 'fleet', label: '舰队编排' }, { id: 'subscription', label: '订阅管理' }, { id: 'service', label: '服务运维' },
];

export const AuditOperationsCard: React.FC<{ auditLogs: AuditLogItem[]; loadingAudit: boolean; onRefreshAuditLogs: () => void }> = ({ auditLogs, loadingAudit, onRefreshAuditLogs }) => {
  const [catFilter, setCatFilter] = useState('all');
  const filtered = useMemo(() => (catFilter === 'all' ? auditLogs : auditLogs.filter((l) => inferAuditCategory(l) === catFilter)), [auditLogs, catFilter]);

  return (
    <>
      <div className="p-4 sm:p-6 rounded-2xl glass-card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2 text-indigo-400 text-xs font-semibold uppercase tracking-wider mb-1"><ClipboardList className="w-3.5 h-3.5" /><span>操作审计与合规追溯</span></div>
            <h3 className="text-lg sm:text-xl font-bold text-white tracking-tight flex items-center gap-2"><span>最近管理操作</span><span className="px-2.5 py-0.5 rounded-full bg-indigo-500/10 text-indigo-300 border border-indigo-500/20 text-xs font-semibold">{catFilter === 'all' ? `共 ${auditLogs.length} 条记录` : `筛选 ${filtered.length} / ${auditLogs.length} 条`}</span></h3>
            <p className="text-xs text-slate-400 mt-0.5">保留最近 200 条关键管理操作的时间、动作与来源 IP，绝不记录任何明文密码或会话秘钥。</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
            <div className="flex flex-wrap gap-1 bg-slate-950 border border-slate-800 rounded-xl p-0.5 text-xs">{CATS.map((cat) => <button key={cat.id} type="button" onClick={() => setCatFilter(cat.id)} className={`px-2 py-1 rounded-lg transition-colors ${catFilter === cat.id ? 'bg-indigo-500/25 text-indigo-200 font-semibold' : 'text-slate-400 hover:text-slate-200'}`}>{cat.label}</button>)}</div>
            <button onClick={onRefreshAuditLogs} disabled={loadingAudit} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${loadingAudit ? 'animate-spin' : ''}`} /><span>刷新记录</span></button>
          </div>
        </div>
        <div className="mt-4">
          {filtered.length === 0 ? <div className="py-8 text-center rounded-xl bg-slate-950/40 border border-slate-800/80"><ClipboardList className="w-9 h-9 text-slate-600 mx-auto mb-2 opacity-80" /><div className="text-sm font-semibold text-slate-400">暂无匹配的管理操作记录</div></div> : (
            <>
              <div className="md:hidden space-y-2 max-h-80 overflow-y-auto pr-1">
                {filtered.map((log, idx) => <div key={`${log.time}-${idx}`} className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1 text-xs"><div className="font-medium text-slate-100 break-words">{log.action}</div><div className="flex flex-wrap items-center justify-between gap-1 text-[11px] font-mono text-slate-400"><span>{log.time}</span><span className="text-emerald-400">{log.flag ? `${log.flag} ` : ''}{log.ip}</span></div></div>)}
              </div>
              <div className="hidden md:block overflow-x-auto max-h-96 overflow-y-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="sticky top-0 bg-slate-900/90 backdrop-blur-md z-10"><tr className="border-b border-slate-800 text-slate-400"><th className="py-2.5 px-3">操作时间</th><th className="py-2.5 px-3">管理动作</th><th className="py-2.5 px-3 text-right">来源客户端 IP</th></tr></thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {filtered.map((log, idx) => (
                      <tr key={`${log.time}-${idx}`} className="hover:bg-slate-900/40 transition-colors">
                        <td className="py-3 px-3 text-slate-400 whitespace-nowrap">{log.time}</td>
                        <td className="py-3 px-3 text-slate-200"><span className="font-sans font-medium text-slate-200">{log.action}</span></td>
                        <td className="py-3 px-3 text-right whitespace-nowrap"><div className="flex items-center justify-end gap-1.5 flex-wrap"><span className="text-emerald-400 font-semibold">{log.ip}</span>{(log.flag || log.geo || log.isp) && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-800/90 border border-slate-700/60 text-[10px] text-slate-300 font-sans font-normal">{log.flag && <span>{log.flag}</span>}{log.geo && <span>{log.geo}</span>}{log.isp && <span className="text-slate-500">· {log.isp}</span>}</span>}</div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>

      <div className="p-4 sm:p-5 rounded-2xl glass-card flex items-start gap-3.5 border-emerald-500/20 bg-emerald-950/10">
        <div className="p-2.5 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 shrink-0"><ShieldAlert className="w-5 h-5" /></div>
        <div><h4 className="font-semibold text-sm text-white">会话安全策略 (纯会话，无长期免密)</h4><p className="text-xs text-slate-300 mt-1 leading-relaxed">管理面板采用严苛的 <strong>Session Cookie</strong> 认证。无论在手机 Safari 还是桌面浏览器中，关闭标签页或杀掉后台凭据即失效，并具备 <strong>2 小时空闲超时</strong> 自动登出保护。</p></div>
      </div>
    </>
  );
};
