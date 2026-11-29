import React, { useState } from 'react';
import {
  AlertTriangle, CheckCircle2, Copy, Edit3, ExternalLink, Eye, EyeOff, KeyRound,
  Maximize2, Minimize2, Monitor, Plus, Power, RefreshCw, Save, Trash2, User, Wifi, Zap,
} from 'lucide-react';
import { Badge, Button, InfoBanner, SectionCard, useToast } from '../../../ui';
import { useAsyncAction } from '../../../hooks';
import { copyToClipboard } from '../../../lib/clipboard';
import { maskFullIP } from '../../../lib/privacyMask';
import { clientApi } from '../../api';
import { ModemCredentialsSummary, ModemStatusResponse } from '../../types';

const DEFAULT_SUPERADMIN_TEMPLATES = [
  { label: '中国电信', username: 'telecomadmin', password: 'nE7jA%5m' },
  { label: '中国移动', username: 'CMCCAdmin', password: 'aDm8H%MdA' },
  { label: '中国联通', username: 'CUAdmin', password: 'CUAdmin' },
  { label: '华为原厂', username: 'telecomadmin', password: 'admintelecom' },
];

export const ModemCredentialsCard: React.FC<{
  credentials?: ModemCredentialsSummary; busy: boolean; privacyMask?: boolean; canAutoLogin: boolean;
  adminPort?: number; loginBusySlot: 'super' | 'user' | null;
  onCredentialsChange: (next: ModemCredentialsSummary) => void; onOneClickLogin: (slot: 'super' | 'user') => void;
}> = ({ credentials, busy, privacyMask = false, canAutoLogin, adminPort, loginBusySlot, onCredentialsChange, onOneClickLogin }) => {
  const { success, error, toast } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [editingSlot, setEditingSlot] = useState<'super' | 'user' | null>(null);
  const [formUser, setFormUser] = useState('');
  const [formPass, setFormPass] = useState('');
  const [showPass, setShowPass] = useState(false);

  const slots = [
    { key: 'super' as const, title: '超级管理员（超密）', defaultUserHint: '例如 telecomadmin / CMCCAdmin / CUAdmin',
      subtitle: adminPort ? `改桥接 / DMZ / 关闭光猫 DHCP 必用（将优先直连装维口 :${adminPort}）` : '改桥接 / DMZ / 关闭光猫 DHCP 必用，存好防止装维改密后遗忘', icon: <KeyRound className="w-4 h-4 text-amber-400" /> },
    { key: 'user' as const, title: '普通用户（背面贴纸）', defaultUserHint: '例如 useradmin / admin / user',
      subtitle: '日常查光衰、设备状态与重启光猫用', icon: <User className="w-4 h-4 text-sky-400" /> },
  ];

  const openEditor = (slot: 'super' | 'user') => {
    if (privacyMask) return toast('隐私完全遮挡开启期间不允许编辑光猫凭据', 'warn');
    setEditingSlot(slot); setFormUser(credentials?.[slot]?.username || (slot === 'super' ? 'telecomadmin' : 'useradmin'));
    setFormPass(''); setShowPass(false);
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingSlot || privacyMask) return;
    const slot = editingSlot;
    void run('save', () => clientApi.saveModemCredentials({ slot, username: formUser.trim(), password: formPass }), {
      successMessage: (res) => res.message, errorMessage: '保存光猫凭据失败',
      onSuccess: (res) => { onCredentialsChange(res.credentials); setEditingSlot(null); setFormPass(''); },
    });
  };

  const handleCopy = async (slot: 'super' | 'user', field: 'username' | 'password') => {
    if (privacyMask) return toast('隐私遮挡开启期间已禁用复制明文凭据', 'warn');
    await run(`copy:${slot}:${field}`, async () => {
      const cred = await clientApi.useModemCredential({ slot });
      await copyToClipboard(field === 'username' ? cred.username : cred.password);
      success(field === 'username' ? `已复制账号 (${cred.username})` : '已复制登录密码到剪贴板');
    }, { errorMessage: '读取凭据失败' }).catch((err) => error(err instanceof Error ? err.message : '读取凭据失败'));
  };

  return (
    <SectionCard title="光猫凭据保险箱与一键登录" icon={<KeyRound className="w-4 h-4" />}
      subtitle="双槽独立以 0600 权限保存于路由器本机，密码不在列表明文回显；支持内嵌控制台一键填入并提交登录">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {slots.map((s) => {
          const meta = credentials?.[s.key], isEditing = editingSlot === s.key;
          return (
            <div key={s.key} className="rounded-xl border border-subtle bg-surface2/60 p-3.5 flex flex-col justify-between gap-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2 text-xs font-semibold text-primary">{s.icon}<span>{s.title}</span></div>
                  {meta?.saved ? <Badge tone="ok" dot>0600 已保存 · {privacyMask ? '••••••' : maskFullIP(meta.username || '', false)}</Badge> : <Badge tone="neutral">未录入</Badge>}
                </div>
                <p className="text-[11px] text-secondary leading-relaxed">{s.subtitle}</p>
              </div>
              {isEditing ? (
                <form onSubmit={handleSave} className="space-y-2.5 pt-2 border-t border-subtle/60">
                  {s.key === 'super' && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] text-muted">常见运营商初始默认超密（点击速填参考）：</div>
                      <div className="flex flex-wrap gap-1.5">
                        {DEFAULT_SUPERADMIN_TEMPLATES.map((tpl) => (
                          <button key={tpl.label} type="button" onClick={() => { setFormUser(tpl.username); setFormPass(tpl.password); }}
                            className="px-2 py-1 rounded-lg text-[11px] border border-subtle bg-surface3/60 hover:bg-surface3 text-primary transition-colors cursor-pointer">
                            {tpl.label} ({tpl.username})
                          </button>
                        ))}
                      </div>
                      <InfoBanner tone="warn" icon={<AlertTriangle className="w-3.5 h-3.5 text-amber-400" />}>
                        现网光猫超密多由省端 RMS 动态下发；默认模板请勿连续试错超过 2 次以免锁死，推荐向装维索取后存入此处。
                      </InfoBanner>
                    </div>
                  )}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div>
                      <label className="block text-[11px] text-muted mb-1">登录账号</label>
                      <input type="text" required value={formUser} onChange={(e) => setFormUser(e.target.value)} placeholder={s.defaultUserHint} className="sc-input h-8 px-2.5 text-xs font-mono w-full" />
                    </div>
                    <div>
                      <label className="block text-[11px] text-muted mb-1">登录密码{meta?.saved ? '（留空则保留原密码）' : ''}</label>
                      <div className="relative">
                        <input type={showPass ? 'text' : 'password'} required={!meta?.saved} value={formPass} onChange={(e) => setFormPass(e.target.value)}
                          placeholder={meta?.saved ? '留空保持原密码' : '输入光猫密码'} className="sc-input h-8 px-2.5 pr-8 text-xs font-mono w-full" />
                        <button type="button" onClick={() => setShowPass((v) => !v)} title={showPass ? '隐藏密码' : '显示密码'}
                          className="absolute right-2 top-1/2 -translate-y-1/2 text-muted hover:text-primary">
                          {showPass ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 justify-end">
                    <Button size="xs" variant="ghost" onClick={() => setEditingSlot(null)}>取消</Button>
                    <Button size="xs" type="submit" variant="primary" loading={isKeyBusy('save')} icon={<Save className="w-3 h-3" />}>保存至 0600 保险箱</Button>
                  </div>
                </form>
              ) : (
                <div className="flex items-center gap-1.5 flex-wrap pt-1">
                  {meta?.saved ? <>
                    <Button size="xs" variant={s.key === 'super' ? 'primary' : 'secondary'} loading={loginBusySlot === s.key}
                      disabled={busy || privacyMask || !canAutoLogin} icon={s.key === 'super' ? <Zap className="w-3 h-3" /> : <CheckCircle2 className="w-3 h-3" />}
                      onClick={() => onOneClickLogin(s.key)}>{s.key === 'super' ? '超管一键登录' : '普通账号登录'}</Button>
                    <Button size="xs" variant="ghost" loading={isKeyBusy(`copy:${s.key}:username`)} disabled={busy || privacyMask} icon={<Copy className="w-3 h-3" />} onClick={() => void handleCopy(s.key, 'username')}>复制账号</Button>
                    <Button size="xs" variant="ghost" loading={isKeyBusy(`copy:${s.key}:password`)} disabled={busy || privacyMask} icon={<Copy className="w-3 h-3" />} onClick={() => void handleCopy(s.key, 'password')}>复制密码</Button>
                    <Button size="xs" variant="ghost" disabled={busy || privacyMask} icon={<Edit3 className="w-3 h-3" />} onClick={() => openEditor(s.key)}>修改</Button>
                    <Button size="xs" variant="ghost" loading={isKeyBusy(`clear:${s.key}`)} disabled={busy || privacyMask} icon={<Trash2 className="w-3 h-3 text-rose-400" />}
                      onClick={() => !privacyMask && void run(`clear:${s.key}`, () => clientApi.saveModemCredentials({ slot: s.key, clear: true }), {
                        successMessage: (res) => res.message, errorMessage: '清空凭据失败',
                        onSuccess: (res) => { onCredentialsChange(res.credentials); if (editingSlot === s.key) setEditingSlot(null); },
                      })}>清空</Button>
                  </> : (
                    <Button size="xs" variant="secondary" disabled={busy || privacyMask} icon={<Plus className="w-3 h-3" />} onClick={() => openEditor(s.key)}>录入{s.key === 'super' ? '超密' : '普通账号'}</Button>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </SectionCard>
  );
};

export const ModemConsoleCard: React.FC<{
  status?: ModemStatusResponse; busy: boolean; privacyMask: boolean; effectiveModemIP: string;
  consoleRunning: boolean; consoleOpening: boolean; consoleClosing: boolean; iframeSrc: string | null;
  iframeKey: number; fullscreen: boolean; normalPort: number; currentTargetPort: number;
  hasSuperCred: boolean; hasUserCred: boolean; loginBusySlot: 'super' | 'user' | null;
  iframeRef: React.RefObject<HTMLIFrameElement | null>;
  onIframeLoad: () => void; onRefreshFrame: () => void; onToggleFullscreen: () => void;
  onOpenPort: (port: number, newWindow?: boolean) => void;
  onOneClickLogin: (slot: 'super' | 'user') => void; onCloseConsole: () => void;
}> = ({
  status, busy, privacyMask, effectiveModemIP, consoleRunning, consoleOpening, consoleClosing,
  iframeSrc, iframeKey, fullscreen, normalPort, currentTargetPort, hasSuperCred, hasUserCred,
  loginBusySlot, iframeRef, onIframeLoad, onRefreshFrame, onToggleFullscreen, onOpenPort, onOneClickLogin, onCloseConsole,
}) => {
  const adminPort = status?.adminPort;
  return (
    <div className={fullscreen ? 'fixed inset-0 z-50 bg-slate-950/95 backdrop-blur-md p-3 sm:p-5 flex flex-col gap-3' : ''}>
      <SectionCard title="光猫内嵌控制台" icon={<Monitor className="w-4 h-4" />}
        subtitle={consoleRunning ? `已通过端口 :${status?.console?.port || 8091} 反向代理连接至 :${currentTargetPort}（15 分钟无操作自动休眠）` : '按需开启认证隔离隧道，支持普通后台 / 8080 装维超管口切换与一键填充登录（支持 Tailscale 远程访问）'}
        actions={consoleRunning ? (
          <div className="flex items-center gap-1.5 flex-wrap">
            {adminPort && (
              <div className="flex items-center rounded-lg border border-subtle overflow-hidden">
                {[{ port: normalPort, label: `普通 :${normalPort}`, active: currentTargetPort !== adminPort, cls: 'bg-emerald-500/20 text-emerald-300' },
                  { port: adminPort, label: `超管 :${adminPort}`, active: currentTargetPort === adminPort, cls: 'bg-amber-500/20 text-amber-300 border-l border-subtle' }].map((b) => (
                  <button key={b.port} type="button" onClick={() => onOpenPort(b.port, false)}
                    className={`px-2 py-1 text-[11px] font-medium cursor-pointer transition-colors ${b.active ? b.cls : 'text-secondary hover:text-primary'}`}>{b.label}</button>
                ))}
              </div>
            )}
            {hasSuperCred && <Button size="xs" variant="primary" loading={loginBusySlot === 'super'} icon={<Zap className="w-3 h-3" />} onClick={() => onOneClickLogin('super')}>超管一键登录</Button>}
            {hasUserCred && <Button size="xs" variant="secondary" loading={loginBusySlot === 'user'} icon={<User className="w-3 h-3" />} onClick={() => onOneClickLogin('user')}>普通登录</Button>}
            <Button size="xs" variant="ghost" icon={<RefreshCw className="w-3 h-3" />} onClick={onRefreshFrame}>刷新</Button>
            <Button size="xs" variant="ghost" icon={fullscreen ? <Minimize2 className="w-3 h-3" /> : <Maximize2 className="w-3 h-3" />} onClick={onToggleFullscreen}>{fullscreen ? '退出全屏' : '全屏'}</Button>
            <Button size="xs" variant="ghost" icon={<ExternalLink className="w-3 h-3" />} loading={consoleOpening} onClick={() => onOpenPort(currentTargetPort, true)}>新窗口</Button>
            <Button size="xs" variant="secondary" loading={consoleClosing} icon={<Power className="w-3 h-3 text-rose-400" />} onClick={onCloseConsole}>关闭</Button>
          </div>
        ) : undefined}>
        {privacyMask ? (
          <div className="py-10 text-center text-xs text-secondary">隐私完全遮挡已开启，内嵌光猫控制台已自动隐藏。关闭右上角隐私遮挡即可连接登录。</div>
        ) : iframeSrc ? (
          <iframe ref={iframeRef} key={iframeKey} src={iframeSrc} onLoad={onIframeLoad} title="上游光猫内嵌管理台"
            sandbox="allow-same-origin allow-scripts allow-forms allow-popups allow-modals allow-downloads"
            className={`w-full rounded-xl border border-subtle bg-white ${fullscreen ? 'h-[calc(100vh-145px)] min-h-[540px]' : 'h-[72vh] min-h-[620px]'}`} />
        ) : (
          <div className="py-10 px-4 text-center space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center mx-auto"><Wifi className="w-6 h-6 text-emerald-400" /></div>
            <div className="space-y-1 max-w-lg mx-auto">
              <div className="text-sm font-semibold text-primary">
                {effectiveModemIP ? `准备就绪：将代理连接至 ${status?.scheme || 'http'}://${effectiveModemIP}:${normalPort}${adminPort ? `（另探测到装维超管入口 :${adminPort}）` : ''}` : '未自动探测到可达的光猫管理地址'}
              </div>
              <p className="text-xs text-secondary leading-relaxed">已内置防跳框拦截破除、CSRF 来源头重写及一键凭据自动填充；关闭或闲置 15 分钟自动释放端口。</p>
            </div>
            <div className="flex items-center justify-center gap-2 flex-wrap">
              {hasSuperCred && <Button variant="primary" loading={loginBusySlot === 'super'} disabled={busy || !effectiveModemIP} icon={<Zap className="w-4 h-4" />} onClick={() => onOneClickLogin('super')}>超管一键直登{adminPort ? ` (:${adminPort})` : ''}</Button>}
              <Button variant={hasSuperCred ? 'secondary' : 'primary'} loading={consoleOpening} disabled={busy || !effectiveModemIP} icon={<Monitor className="w-4 h-4" />} onClick={() => onOpenPort(normalPort, false)}>打开普通后台 (:{normalPort})</Button>
              {adminPort && <Button variant="secondary" loading={consoleOpening} disabled={busy || !effectiveModemIP} icon={<Zap className="w-4 h-4 text-amber-400" />} onClick={() => onOpenPort(adminPort, false)}>打开超管入口 (:{adminPort})</Button>}
              <Button variant="ghost" loading={consoleOpening} disabled={busy || !effectiveModemIP} icon={<ExternalLink className="w-4 h-4" />} onClick={() => onOpenPort(adminPort || normalPort, true)}>新窗口打开</Button>
            </div>
          </div>
        )}
      </SectionCard>
    </div>
  );
};
