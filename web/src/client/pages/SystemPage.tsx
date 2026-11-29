import React, { useEffect, useRef, useState } from 'react';
import { Bell, Cpu, Download, FileCode, Gauge, Globe, LogOut, RefreshCw, Save, ShieldCheck, Smartphone, Stethoscope, Upload } from 'lucide-react';
import { Badge, Button, ConfirmDialog, CopyButton, FIELD_CLS, FormField, KeyValueGrid, QRCodeBox, SectionCard, SegmentedTabs, SlideDrawer, useToast } from '../../ui';
import { useAsyncAction } from '../../hooks';
import { clientApi } from '../api';
import { ClientStatusResponse } from '../types';
import { DoctorDrawer } from './dash/DoctorDrawer';
import { NotifyConfigCard } from './system/NotifyConfigCard';
import { AutoStartCard, AutoUpdateCard, SafeCommitCard } from './system/SystemLifecycleCards';

export type SysSubTab = 'overview' | 'notify' | 'safety';
const normalizeSysSubTab = (raw?: string): SysSubTab =>
  raw === 'notify' ? 'notify' : raw === 'safety' ? 'safety' : 'overview';

export const SystemPage: React.FC<{
  status: ClientStatusResponse | null; busy: boolean; initialSub?: string; onSubChange?: (sub: SysSubTab) => void;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
  onRefreshStatus?: () => void; onRestored?: () => void;
}> = ({ status, busy, initialSub, onSubChange, onAction, onRefreshStatus, onRestored }) => {
  const { success, error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [sub, setSub] = useState<SysSubTab>(() => normalizeSysSubTab(initialSub));
  const [doctorOpen, setDoctorOpen] = useState(false), [pwaOpen, setPwaOpen] = useState(false), [pwaUrl, setPwaUrl] = useState(''), [logoutOpen, setLogoutOpen] = useState(false);
  const [exportPass, setExportPass] = useState(''), [includeRuleSets, setIncludeRuleSets] = useState(true);
  const [restoreFileName, setRestoreFileName] = useState(''), [restoreData, setRestoreData] = useState(''), [restorePass, setRestorePass] = useState(''), [restoreConfirmOpen, setRestoreConfirmOpen] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [mirrorUrl, setMirrorUrl] = useState(''), [mirrorLoading, setMirrorLoading] = useState(false), [mirrorLoaded, setMirrorLoaded] = useState(false);
  const [rawYamlOpen, setRawYamlOpen] = useState(false), [rawYamlPath, setRawYamlPath] = useState(''), [rawYaml, setRawYaml] = useState('');

  useEffect(() => {
    if (initialSub !== undefined) setSub(normalizeSysSubTab(initialSub));
  }, [initialSub]);

  useEffect(() => {
    if (sub !== 'overview' || mirrorLoaded) return;
    let cancelled = false;
    setMirrorLoading(true);
    clientApi.getConfig().then((res) => {
      if (!cancelled) {
        setMirrorUrl(res.config?.github?.mirror_url || '');
        if (res.path) setRawYamlPath(res.path);
        setMirrorLoaded(true);
      }
    }).catch(() => {}).finally(() => { if (!cancelled) setMirrorLoading(false); });
    return () => { cancelled = true; };
  }, [sub, mirrorLoaded]);

  const openRawYamlDrawer = () => {
    setRawYamlOpen(true);
    void run('loadYaml', () => clientApi.getConfigRaw(), { errorMessage: '读取 singctl.yaml 原文失败', onSuccess: (res) => { setRawYamlPath(res.path || ''); setRawYaml(res.content || ''); } });
  };

  const openPwaDrawer = () => {
    setPwaOpen(true);
    if (!pwaUrl) void run('pwa', () => clientApi.getSessionUrl().then((r) => r.url).catch(() => {
      const token = localStorage.getItem('sc_token'), u = new URL(window.location.origin + window.location.pathname);
      if (token) u.searchParams.set('token', token);
      return u.toString();
    }), { errorMessage: '生成免密地址失败', onSuccess: setPwaUrl });
  };

  const handleExportBackup = (e: React.FormEvent) => {
    e.preventDefault();
    const pass = exportPass.trim();
    if (pass.length < 8) { error('备份加密口令长度至少需要 8 位字符'); return; }
    void run('export', () => clientApi.exportBackup(pass, includeRuleSets), {
      errorMessage: '导出加密备份失败',
      onSuccess: (res) => {
        const url = URL.createObjectURL(new Blob([res.data], { type: 'application/json;charset=utf-8' }));
        const a = Object.assign(document.createElement('a'), { href: url, download: res.filename || 'singctl-client-backup.enc.json' });
        document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
        const s = res.summary;
        const included = [s?.hasSingctlCfg && '主配置', s?.hasGroups && '分组编排', s?.hasAdGuard && 'AdGuard', s?.hasSingBox && 'sing-box', s?.hasSingBoxBase && '三路合并基线', (s?.ruleSetCount ?? 0) > 0 && `${s?.ruleSetCount} 项离线规则集`].filter(Boolean);
        success(`${res.message || '加密备份快照已下载'}${included.length ? `（已打包: ${included.join(' / ')}）` : ''}`, 6000);
        setExportPass('');
      },
    });
  };

  const handleSelectRestoreFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]; e.target.value = '';
    if (!file) return;
    if (file.size > 16 * 1024 * 1024) { error('备份文件过大（不能超过 16 MB）'); return; }
    try { setRestoreFileName(file.name); setRestoreData(await file.text()); }
    catch (err) { error(`读取备份文件失败：${err instanceof Error ? err.message : '未知错误'}`); }
  };

  const h = status?.host, sb = status?.singbox, ts = status?.tailscale;
  const restoring = isKeyBusy('restore'), rawYamlLoading = isKeyBusy('loadYaml'), rawYamlSaving = isKeyBusy('saveYaml');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedTabs<SysSubTab> value={sub} onChange={(k) => { setSub(k); onSubChange?.(k); }} items={[
          { key: 'overview', label: '概览与更新', icon: <Cpu className="w-3.5 h-3.5" /> },
          { key: 'notify', label: '告警与推送', icon: <Bell className="w-3.5 h-3.5" /> },
          { key: 'safety', label: '韧性与备份', icon: <ShieldCheck className="w-3.5 h-3.5" /> },
        ]} />
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={() => setDoctorOpen(true)} icon={<Stethoscope className="w-3.5 h-3.5 text-emerald-400" />}>一键深度体检</Button>
          {status?.authEnabled && <Button size="sm" variant="danger" onClick={() => setLogoutOpen(true)} icon={<LogOut className="w-3.5 h-3.5" />}>退出登录</Button>}
        </div>
      </div>

      {sub === 'overview' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <SectionCard title="组件版本与运行环境" icon={<Cpu className="w-4 h-4" />}>
              <KeyValueGrid cols={1} compact items={[
                { label: 'SingCtl 版本', value: `v${String(status?.singctlVersion || 'dev').replace(/^v/, '')}`, mono: true },
                { label: 'sing-box 内核', value: sb?.installed ? (sb.version ? `v${sb.version}` : '已安装') : '未安装', mono: true },
                { label: 'Tailscale', value: ts?.installed ? (ts.version ? `v${ts.version}` : '已安装') : '未安装', mono: true },
                { label: 'singctl 配置路径', value: status?.config?.path || '-', mono: true },
                { label: 'sing-box 配置路径', value: sb?.configPath || '-', mono: true },
                { label: '运行平台', value: h ? `${h.os}/${h.arch}${h.openwrt ? ' · OpenWrt' : ''}` : '-', mono: true },
              ]} />
            </SectionCard>
            <div className="space-y-4">
              <SectionCard title="软件在线自更新" icon={<RefreshCw className="w-4 h-4" />}>
                <p className="text-xs sm:text-sm text-secondary mb-3">从 GitHub Release 拉取最新二进制并核验 SHA-256，更新完成后自动平滑热重启 WebUI 服务。</p>
                <Button variant="primary" disabled={busy} onClick={() => onAction('update-self')}>检查并更新 singctl</Button>
              </SectionCard>
              <SectionCard title="全链路带宽测速" icon={<Gauge className="w-4 h-4" />}>
                <p className="text-xs sm:text-sm text-secondary mb-3">测试当前网关代理出口上下行实际带宽（耗时约 1 分钟，在实时终端抽屉查看进度）。</p>
                <div className="flex flex-wrap gap-2.5"><Button disabled={busy} onClick={() => onAction('speedtest')}>开始带宽测速</Button><Button variant="secondary" onClick={openPwaDrawer} icon={<Smartphone className="w-3.5 h-3.5" />}>手机主屏幕免密二维码</Button></div>
              </SectionCard>
            </div>
          </div>

          <AutoUpdateCard busy={busy} daemonRunning={status?.daemon?.running} />

          <SectionCard title="全局加速与主配置" icon={<Globe className="w-4 h-4" />} subtitle="GitHub 加速镜像供内核/Tailscale/自更新共用；低频高级字段可直接通过 YAML 源码编辑">
            <form onSubmit={(e) => { e.preventDefault(); void run('mirror', () => clientApi.saveSystemMirror(mirrorUrl.trim()), { errorMessage: '保存镜像地址失败', successMessage: 'GitHub 加速镜像设置已保存', onSuccess: (r) => { setMirrorUrl(r.mirrorUrl || ''); onRestored?.(); } }); }} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
              <FormField label="GitHub 加速镜像 (`github.mirror_url`，留空直连)" className="md:col-span-7"><input type="text" disabled={mirrorLoading} value={mirrorUrl} onChange={(e) => setMirrorUrl(e.target.value)} placeholder="https://gh-proxy.com" className={`${FIELD_CLS} font-mono`} /></FormField>
              <div className="md:col-span-5 flex flex-wrap items-center gap-2"><Button type="submit" size="sm" variant="primary" loading={isKeyBusy('mirror')} disabled={mirrorLoading || busy} icon={<Save className="w-3.5 h-3.5" />}>保存镜像地址</Button><Button type="button" size="sm" variant="secondary" disabled={busy} onClick={openRawYamlDrawer} icon={<FileCode className="w-3.5 h-3.5" />}>编辑 singctl.yaml 源码</Button></div>
            </form>
          </SectionCard>
        </div>
      )}

      {sub === 'notify' && <NotifyConfigCard busy={busy} />}

      {sub === 'safety' && (
        <div className="space-y-4">
          <AutoStartCard liveAutoStart={status?.autoStart} busy={busy} onRefreshStatus={onRefreshStatus ?? onRestored} />
          <SafeCommitCard liveSafeCommit={status?.safeCommit} busy={busy} onRefreshStatus={onRefreshStatus ?? onRestored} />

          <SectionCard title="网关配置加密备份与迁移" icon={<ShieldCheck className="w-4 h-4" />} subtitle="PBKDF2 + AES-256-GCM 内存中强加密 · 一键备份并在刷机/换机后完整恢复" actions={<Badge tone="ok">AES-256-GCM</Badge>}>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <form onSubmit={handleExportBackup} className="p-4 rounded-xl bg-surface2 border border-subtle space-y-3">
                <div className="space-y-1"><div className="text-sm font-medium text-primary">导出加密备份包</div><p className="text-xs text-secondary leading-relaxed">自动打包 <code className="font-mono">singctl.yaml</code>、<code className="font-mono">groups.yaml</code>、<code className="font-mono">AdGuardHome.yaml</code>、<code className="font-mono">config.json</code> 及三路合并基线。</p></div>
                <label className="flex items-start gap-2 text-xs text-secondary cursor-pointer select-none"><input type="checkbox" checked={includeRuleSets} onChange={(e) => setIncludeRuleSets(e.target.checked)} className="mt-0.5 rounded border-subtle bg-surface1 accent-emerald-500" /><span className="leading-relaxed">同时打包离线规则集（<code className="font-mono">.srs</code> + <code className="font-mono">manifest.json</code>，推荐，新机断网也能直接恢复）</span></label>
                <FormField label="设置加密口令（至少 8 位）"><input type="password" autoComplete="new-password" value={exportPass} onChange={(e) => setExportPass(e.target.value)} placeholder="输入高强度加密口令…" className={`${FIELD_CLS} bg-surface1 font-mono`} /></FormField>
                <Button type="submit" size="sm" variant="primary" loading={isKeyBusy('export')} disabled={busy || isKeyBusy('export')} icon={<Download className="w-3.5 h-3.5" />}>导出加密快照 (.enc.json)</Button>
              </form>

              <form onSubmit={(e) => { e.preventDefault(); if (!restoreData.trim()) { error('请先选择要恢复的加密备份快照 (.enc.json)'); return; } if (restorePass.trim().length < 8) { error('解密口令长度至少需要 8 位字符'); return; } setRestoreConfirmOpen(true); }} className="p-4 rounded-xl bg-surface2 border border-subtle space-y-3">
                <div className="space-y-1"><div className="text-sm font-medium text-primary">从加密快照一键还原</div><p className="text-xs text-secondary leading-relaxed">落盘前全量校验 YAML/JSON/规则集归档（上限 16 MB）与 <code className="font-mono">sing-box check</code>，支持跨硬件自适配与失败全事务原子回滚。</p></div>
                <div className="flex flex-wrap items-center gap-2"><input ref={fileInputRef} type="file" accept=".json,.enc.json,application/json" className="hidden" onChange={(e) => void handleSelectRestoreFile(e)} /><Button type="button" size="sm" variant="secondary" disabled={restoring || busy} onClick={() => fileInputRef.current?.click()} icon={<Upload className="w-3.5 h-3.5" />}>选择加密快照文件</Button><span className="text-xs font-mono text-muted truncate max-w-[220px]">{restoreFileName || '尚未选择文件'}</span></div>
                <FormField label="输入解密口令"><input type="password" autoComplete="current-password" value={restorePass} onChange={(e) => setRestorePass(e.target.value)} placeholder="输入导出时设置的口令…" className={`${FIELD_CLS} bg-surface1 font-mono`} /></FormField>
                <Button type="submit" size="sm" loading={restoring} disabled={busy || restoring || !restoreData.trim()} icon={<ShieldCheck className="w-3.5 h-3.5" />}>校验并恢复备份</Button>
              </form>
            </div>
          </SectionCard>
        </div>
      )}

      <SlideDrawer open={pwaOpen} onClose={() => setPwaOpen(false)} title="手机免密主屏幕快捷入口" subtitle="手机浏览器扫描打开并选择「添加到主屏幕」，即可享受 30 天免密直连">
        <div className="flex flex-col items-center text-center space-y-4 py-2">
          {isKeyBusy('pwa') ? <div className="w-44 h-44 rounded-2xl bg-surface2 animate-pulse" /> : pwaUrl ? (
            <><QRCodeBox value={pwaUrl} size={184} /><div className="w-full p-3 rounded-xl bg-surface2 border border-subtle font-mono text-xs text-primary break-all select-all">{pwaUrl}</div><CopyButton text={pwaUrl} label="复制免密访问链接" toastMsg="已复制免密访问链接！用 iPhone Safari 打开「添加到主屏幕」即可免输密码" variant="primary" size="md" /></>
          ) : <p className="text-xs text-muted">未能获取当前局域网免密链接。</p>}
        </div>
      </SlideDrawer>

      <ConfirmDialog open={restoreConfirmOpen} title="确认从加密备份还原网关配置"
        description={`确认使用快照「${restoreFileName || '加密快照'}」恢复 singctl.yaml、groups.yaml 与 AdGuardHome.yaml 并无损热重载生效？覆盖前系统会自动以 0600 权限备份当前本机文件。`}
        confirmText="确认恢复并热应用" loading={restoring} onCancel={() => setRestoreConfirmOpen(false)}
        onConfirm={() => void run('restore', () => clientApi.restoreBackup(restorePass.trim(), restoreData), {
          errorMessage: '恢复备份失败',
          onSuccess: (res) => {
            setRestoreConfirmOpen(false); setRestorePass(''); setRestoreData(''); setRestoreFileName('');
            const parts = [res.message || '网关加密备份快照已恢复并热应用生效'];
            if ((res.ruleSetCount ?? 0) > 0 && !parts[0].includes('离线规则集')) parts.push(`离线规则集: ${res.ruleSetCount} 项`);
            if (res.adaptations?.length) parts.push(`跨机硬件自适配: ${res.adaptations.join('；')}`);
            success(parts.join(' ｜ '), res.adaptations?.length ? 8500 : 5500); onRestored?.();
          },
        })} />

      <ConfirmDialog open={logoutOpen} title="退出当前 WebUI 会话" description="确认清除本地 30 天持久化免密 Cookie 并退出登录？" confirmText="退出登录"
        onConfirm={() => void clientApi.logout().then(() => { localStorage.removeItem('sc_token'); window.location.href = '/'; }, (err: unknown) => error(err instanceof Error ? err.message : '退出失败'))} onCancel={() => setLogoutOpen(false)} />

      <SlideDrawer open={rawYamlOpen} onClose={() => setRawYamlOpen(false)} title="编辑 singctl.yaml 主配置源码"
        subtitle={rawYamlPath ? `${rawYamlPath} · 保留全部人工注释与高级字段，保存前自动校验 YAML 语法并创建备份` : '保留全部人工注释与高级字段'}
        size="xl" headerExtra={<Button size="xs" variant="ghost" onClick={openRawYamlDrawer} disabled={rawYamlLoading || rawYamlSaving} icon={<RefreshCw className={`w-3.5 h-3.5 ${rawYamlLoading ? 'animate-spin' : ''}`} />}>重新加载</Button>}
        footer={<div className="flex items-center justify-end gap-2"><Button variant="secondary" onClick={() => setRawYamlOpen(false)} disabled={rawYamlSaving}>取消</Button><Button variant="primary" loading={rawYamlSaving} disabled={rawYamlLoading} onClick={() => void run('saveYaml', () => clientApi.saveConfigRaw(rawYaml), { errorMessage: '保存 YAML 失败', successMessage: 'YAML 配置已校验并保存（已自动备份原文件）', onSuccess: async () => { try { setMirrorUrl((await clientApi.getConfig()).config?.github?.mirror_url || ''); } catch { /* ignore */ } setRawYamlOpen(false); onRestored?.(); } })} icon={<Save className="w-3.5 h-3.5" />}>校验并保存 YAML</Button></div>}>
        {rawYamlLoading ? <div className="py-12 text-center text-xs text-slate-400">正在读取配置文件…</div>
          : <textarea value={rawYaml} onChange={(e) => setRawYaml(e.target.value)} spellCheck={false} rows={24} className="w-full p-3.5 rounded-xl bg-[var(--console-bg)] text-slate-200 border border-subtle font-mono text-xs leading-relaxed focus:outline-none focus:border-strong" />}
      </SlideDrawer>

      <DoctorDrawer open={doctorOpen} onClose={() => setDoctorOpen(false)} onFixed={onRefreshStatus ?? onRestored} />
    </div>
  );
};
