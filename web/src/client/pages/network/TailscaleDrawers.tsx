import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle, ArrowLeftRight, CheckCircle2, ChevronDown, ChevronUp, Cpu, Download, ExternalLink, HardDrive,
  KeyRound, Play, Power, RefreshCw, RotateCcw, Save, Share2, ShieldCheck, SlidersHorizontal, Terminal, Wrench,
} from 'lucide-react';
import { Badge, Button, InfoBanner, KeyValueGrid, SectionCard, SlideDrawer, ToggleRow, ToggleSwitch, formatBytes } from '../../../ui';
import { maskFullIP, redactInlineSensitive } from '../../../lib/privacyMask';
import { clientApi } from '../../api';
import { ClientTailscaleStatus, TailscaleConfigResponse, TailscaleP2PReport, TailscaleUpgradePreflight } from '../../types';

export const normalizeTSMode = (raw?: string): string =>
  raw === 'client' || raw === 'router' || raw === 'exit' || raw === 'gateway' ? raw : 'router';

export const TailscaleRoleAuthCard: React.FC<{
  ts?: ClientTailscaleStatus; tsCfg?: TailscaleConfigResponse; p2p?: TailscaleP2PReport;
  lanShieldActive?: boolean; openLocalLAN: boolean; acceptRemoteLAN: boolean; advertiseExitNode: boolean;
  liveAcceptRemoteLAN?: boolean; snatSubnetRoutes: boolean; recommendedSnat: boolean;
  busy: boolean; meshLoading: boolean;
  privacyMask: boolean; isAuthOpen: boolean; authKeyInput: string; clearAuthKey: boolean; savingAuthKey: boolean;
  onToggleOpenLocalLAN: (next: boolean) => void; onToggleAcceptRemoteLAN: (next: boolean) => void;
  onToggleAdvertiseExitNode: (next: boolean) => void;
  onSnatSubnetRoutesChange: (enabled: boolean) => void; onResetSnatDefault: () => void;
  onToggleAuthOpen: () => void;
  onAuthKeyInputChange: (val: string) => void; onClearAuthKeyChange: (checked: boolean) => void;
  onSaveAuthKey: (e?: React.FormEvent) => void; onStartWithAutoSave: () => void;
  onRefreshAll: () => void; onOpenUpgrade: () => void; onRequestStop: () => void; onFixTun: () => void;
}> = ({
  ts, tsCfg, p2p, lanShieldActive, openLocalLAN, acceptRemoteLAN, advertiseExitNode, liveAcceptRemoteLAN,
  snatSubnetRoutes, recommendedSnat, busy, meshLoading, privacyMask, isAuthOpen, authKeyInput, clearAuthKey, savingAuthKey,
  onToggleOpenLocalLAN, onToggleAcceptRemoteLAN, onToggleAdvertiseExitNode,
  onSnatSubnetRoutesChange, onResetSnatDefault, onToggleAuthOpen,
  onAuthKeyInputChange, onClearAuthKeyChange, onSaveAuthKey, onStartWithAutoSave,
  onRefreshAll, onOpenUpgrade, onRequestStop, onFixTun,
}) => {
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const derivedMode = openLocalLAN && advertiseExitNode ? 'gateway' : openLocalLAN ? 'router' : advertiseExitNode ? 'exit' : 'client';
  const liveMode = normalizeTSMode(ts?.mode || derivedMode);
  const liveOpenLocal = liveMode === 'router' || liveMode === 'gateway';
  const liveExit = liveMode === 'exit' || liveMode === 'gateway';
  const liveAccept = typeof ts?.acceptRoutes === 'boolean' ? ts.acceptRoutes : Boolean(liveAcceptRemoteLAN ?? acceptRemoteLAN);
  const activeTags = [
    ...(liveOpenLocal ? ['开放内网'] : []),
    ...(liveAccept ? ['访问远端'] : []),
    ...(liveExit ? ['上网出口'] : []),
  ];
  const activeCapabilityLabel = activeTags.length > 0 ? activeTags.join(' · ') : '仅连本机';
  const openPinholes = p2p?.openPinholes ?? 0;
  const snatCustomized = openLocalLAN && snatSubnetRoutes !== recommendedSnat;

  const capabilitySwitches = [
    { key: 'local', title: '开放本机内网', desc: '外部设备可连进我家局域网', checked: openLocalLAN, onChange: onToggleOpenLocalLAN },
    { key: 'remote', title: '访问远端内网', desc: '家里设备可访问别家局域网', checked: acceptRemoteLAN, onChange: onToggleAcceptRemoteLAN },
    { key: 'exit', title: '作为上网出口', desc: '外出设备可借我家宽带上网', checked: advertiseExitNode, onChange: onToggleAdvertiseExitNode },
  ];

  return (
    <>
      <div className="console-card rounded-2xl px-3.5 sm:px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 text-xs">
          <Badge tone={ts?.running ? 'ok' : 'neutral'} dot={Boolean(ts?.running)}>{ts?.running ? `运行中 (${ts.state || 'Running'})` : '服务未启动'}</Badge>
          {ts?.running && <Badge tone="accent">{activeCapabilityLabel}</Badge>}
          {ts?.selfIp && <Badge tone="neutral">{maskFullIP(ts.selfIp, privacyMask)}</Badge>}
          {p2p && <Badge tone={openPinholes > 0 ? 'warn' : 'ok'}>{openPinholes > 0 ? `瞬时放行 ${openPinholes} IP` : '0 暴露 · JIT'}</Badge>}
          {lanShieldActive && <Badge tone="ok">防锁死护盾</Badge>}
          {ts?.installed && ts.userspaceMode && <Badge tone="danger">纯用户态 · 缺 TUN</Badge>}
        </div>
        <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
          {!ts?.running && <Button size="sm" variant="primary" disabled={busy} icon={<Play className="w-3.5 h-3.5" />} onClick={onStartWithAutoSave}>启动 Tailscale</Button>}
          <Button size="sm" variant="ghost" disabled={meshLoading} onClick={onRefreshAll} icon={<RefreshCw className={`w-3.5 h-3.5 ${meshLoading ? 'animate-spin' : ''}`} />}>刷新</Button>
          <Button size="sm" variant="secondary" disabled={busy} icon={<Download className="w-3.5 h-3.5" />} onClick={onOpenUpgrade}>零失联更新</Button>
          {ts?.running && <Button size="sm" variant="danger" disabled={busy} className="ml-auto sm:ml-0" icon={<Power className="w-3.5 h-3.5" />} onClick={onRequestStop}>停止服务</Button>}
        </div>
      </div>

      {ts?.installed && ts.userspaceMode && (
        <InfoBanner tone="danger" icon={<AlertTriangle className="w-4 h-4 text-rose-300" />}
          title={ts.canSwitchToKernel ? '内核 TUN 驱动已就绪，但 Tailscale 仍运行在纯用户态模式' : '缺少内核 TUN 驱动（/dev/net/tun），局域网设备无法透明访问远端内网'}
          actions={<Button size="sm" variant="primary" disabled={busy} icon={<Wrench className="w-3.5 h-3.5" />} onClick={onFixTun}>{ts.canSwitchToKernel ? '一键切换至内核模式' : '一键安装 kmod-tun 并修复'}</Button>}>
          {ts.tunReason || '当前处于 --tun=userspace-networking 模式（无 tailscale0 网卡），仅路由器本机 tailscale ping 可达，手机/电脑无法直连远端局域网。'}
        </InfoBanner>
      )}

      {ts?.needsLogin && ts.authUrl && (
        <InfoBanner tone="accent" title="等待 Tailscale 网页授权登录"
          actions={<a href={ts.authUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[var(--accent)] text-white font-medium"><span>去官网授权登录</span><ExternalLink className="w-3.5 h-3.5" /></a>}>
          点击右侧按钮完成账号登录授权后，组网将立即上线。
        </InfoBanner>
      )}

      <SectionCard
        title="运行角色与认证接入"
        icon={<Share2 className="w-4 h-4" />}
        subtitle="按需开启本机承担的组网功能（全关即仅连本机），并配置授权密钥（auth_key）"
        actions={
          <button
            type="button"
            onClick={() => setAdvancedOpen((v) => !v)}
            aria-expanded={advancedOpen}
            className={`inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
              advancedOpen
                ? 'bg-surface2 border-[var(--accent)]/60 text-primary'
                : 'bg-surface2/70 border-subtle text-secondary hover:text-primary hover:border-strong'
            }`}
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" />
            <span>高级选项</span>
            {snatCustomized && <Badge tone="warn">已自定义</Badge>}
            {advancedOpen ? <ChevronUp className="w-3.5 h-3.5 shrink-0" /> : <ChevronDown className="w-3.5 h-3.5 shrink-0" />}
          </button>
        }
      >
        <div className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 sm:gap-3">
            {capabilitySwitches.map((item) => (
              <div key={item.key} onClick={() => !privacyMask && item.onChange(!item.checked)}
                style={item.checked ? { backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' } : undefined}
                className={`p-3 sm:p-3.5 rounded-xl border text-left transition-all select-none ${privacyMask ? 'cursor-default opacity-80' : 'cursor-pointer active:scale-[0.99]'} ${item.checked ? '' : 'bg-surface2 border-subtle hover:border-strong'}`}>
                <div className="flex items-center justify-between gap-2.5">
                  <span className="text-xs sm:text-sm font-semibold text-primary">{item.title}</span>
                  <span onClick={(e) => e.stopPropagation()}>
                    <ToggleSwitch checked={item.checked} disabled={privacyMask} label={item.title} onChange={item.onChange} />
                  </span>
                </div>
                <div className="text-[11px] text-secondary mt-1.5 leading-snug">{item.desc}</div>
              </div>
            ))}
          </div>
          {advancedOpen && (
            <div className="rounded-xl border border-subtle bg-surface2/70 p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-secondary">
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <ArrowLeftRight className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" />
                  <strong className="text-xs font-semibold text-primary">子网回程 NAT</strong>
                  <Badge tone={snatCustomized ? 'warn' : 'neutral'}>{snatCustomized ? '已自定义' : '自动'}</Badge>
                  <span>· {recommendedSnat ? '旁路由默认开启' : '主路由默认关闭'}</span>
                </span>
                <Button type="button" size="xs" variant="ghost" disabled={privacyMask || !openLocalLAN || !snatCustomized} onClick={onResetSnatDefault} icon={<RotateCcw className="w-3.5 h-3.5" />}>
                  恢复默认
                </Button>
              </div>
              <ToggleRow
                title={<>子网回程 SNAT 伪装（<code className="font-mono text-[11px] text-slate-300">--snat-subnet-routes</code>）</>}
                badge={<Badge tone={!openLocalLAN ? 'neutral' : recommendedSnat ? (snatSubnetRoutes ? 'ok' : 'warn') : 'neutral'}>{!openLocalLAN ? '未开放内网' : recommendedSnat ? '旁路由推荐开启' : '主路由默认关闭'}</Badge>}
                description={!openLocalLAN
                  ? '需先开启上方「开放本机内网」后，子网回程 SNAT 伪装才会生效。'
                  : recommendedSnat
                    ? '自动对经 Tailscale 进入本机子网的流量做 SNAT 伪装，无需在主路由配置回程静态路由，避免外部访问主路由/内网设备时回包丢包。'
                    : '关闭可保留远端真实源 IP（主路由为默认网关无需伪装）；如存在非对称路由可手动开启。'}
                checked={snatSubnetRoutes}
                disabled={privacyMask || !openLocalLAN}
                onChange={onSnatSubnetRoutesChange}
              />
            </div>
          )}
          <div className="rounded-xl border border-subtle bg-surface2/70 overflow-hidden">
            <button type="button" onClick={onToggleAuthOpen} className="w-full min-h-[44px] px-3.5 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-surface2 transition-colors cursor-pointer">
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-primary">
                <KeyRound className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" /><span>Tailscale 授权密钥 (`auth_key`)</span>
                <Badge tone={tsCfg?.authKeySet || ts?.authKeySet ? 'ok' : 'warn'}>{tsCfg?.authKeySet ? (privacyMask ? '••••••••' : tsCfg.authKeyHint || '已配置') : '未配置（可直接网页扫码登录或填入密钥）'}</Badge>
              </div>
              {isAuthOpen ? <ChevronUp className="w-4 h-4 text-secondary shrink-0" /> : <ChevronDown className="w-4 h-4 text-secondary shrink-0" />}
            </button>
            {isAuthOpen && (
              <form onSubmit={onSaveAuthKey} className="px-3.5 pb-3.5 pt-2.5 border-t border-subtle space-y-2.5 text-xs">
                <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                  <input type="password" autoComplete="new-password" disabled={clearAuthKey} value={authKeyInput} onChange={(e) => onAuthKeyInputChange(e.target.value)}
                    placeholder={tsCfg?.authKeySet ? `已配置 (${privacyMask ? '••••••••' : tsCfg.authKeyHint || '********'})，留空不变` : '粘贴 tskey-auth-...（也可留空直接点启动，通过网页链接登录）'}
                    className="flex-1 h-10 sm:h-9 px-3 rounded-xl bg-surface1 border border-subtle text-base sm:text-xs text-primary font-mono focus:outline-none focus:border-strong" />
                  <Button type="submit" size="sm" variant="secondary" loading={savingAuthKey} disabled={busy || privacyMask} icon={<Save className="w-3.5 h-3.5" />}>保存密钥</Button>
                </div>
                {tsCfg?.authKeySet && (
                  <label className="inline-flex items-center gap-2 text-[11px] text-rose-300 cursor-pointer select-none py-1">
                    <input type="checkbox" checked={clearAuthKey} onChange={(e) => onClearAuthKeyChange(e.target.checked)} className="accent-rose-500 w-4 h-4" />
                    <span>清空已保存的 Auth Key</span>
                  </label>
                )}
              </form>
            )}
          </div>
          {!ts?.running && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-subtle text-xs">
              <span className="text-secondary">选好上方功能开关、填写密钥（或网页登录）并勾好下方网段后，点击启动即可一键接入。</span>
              <Button size="sm" variant="primary" disabled={busy} icon={<Play className="w-3.5 h-3.5" />} onClick={onStartWithAutoSave}>按所选配置启动</Button>
            </div>
          )}
        </div>
      </SectionCard>
    </>
  );
};

export const TailscaleAdvancedDrawer: React.FC<{
  p2pReport?: TailscaleP2PReport; privacyMask: boolean; jitWindowSec: number; cooldownSec: number;
  sandboxUjail: boolean; downstreamAssist: boolean;
  onJitWindowChange: (sec: number) => void; onCooldownChange: (sec: number) => void;
  onSandboxUjailChange: (enabled: boolean) => void; onDownstreamAssistChange: (enabled: boolean) => void;
}> = ({ p2pReport, privacyMask, jitWindowSec, cooldownSec, sandboxUjail, downstreamAssist, onJitWindowChange, onCooldownChange, onSandboxUjailChange, onDownstreamAssistChange }) => {
  const [open, setOpen] = useState(false);
  const p2pLiveEnabled = Boolean(p2pReport?.config?.enabled);
  const downstreamV4Warning = p2pReport?.runtime?.downstreamV4Warning || p2pReport?.warnings?.[0] || '';
  const downstreamV4Degraded = Boolean(
    p2pLiveEnabled && !p2pReport?.runtime?.downstreamV4Active && (p2pReport?.runtime?.downstreamV4Reason || downstreamV4Warning),
  );
  const listenPort = p2pReport?.config?.listen_port || 41641;
  return (
    <div className="console-card rounded-2xl overflow-hidden">
      <button type="button" onClick={() => setOpen((v) => !v)} className="w-full min-h-[52px] px-4 py-3 flex items-center justify-between gap-2 text-left hover:bg-surface2/60 transition-colors cursor-pointer">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <ShieldCheck className="w-4 h-4 text-[var(--accent)] shrink-0" />
          <span className="text-xs sm:text-sm font-semibold text-primary">P2P 直连防线 · 零常驻暴露 (JIT)</span>
          <span className="text-[11px] text-secondary hidden lg:inline">闲置与直连期间 UDP :{listenPort} 公网零暴露</span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {downstreamV4Degraded && <Badge tone="warn">下游 IPv4 已降级</Badge>}
          {p2pReport && <Badge tone={p2pReport.openPinholes > 0 ? 'warn' : p2pLiveEnabled ? 'ok' : 'neutral'} dot>{p2pReport.openPinholes > 0 ? `瞬时放行 ${p2pReport.openPinholes} 个 IP` : p2pLiveEnabled ? '0 开放 · 零暴露' : '未开启'}</Badge>}
          <span className="hidden sm:inline-flex"><Badge tone="neutral">{jitWindowSec}s / {cooldownSec}s</Badge></span>
          {open ? <ChevronUp className="w-4 h-4 text-secondary" /> : <ChevronDown className="w-4 h-4 text-secondary" />}
        </div>
      </button>
      {open && (
        <div className="px-3.5 sm:px-4 pb-4 pt-3 border-t border-subtle space-y-4">
          <p className="text-xs text-secondary leading-relaxed">闲置与直连期间 WAN 侧 UDP :{listenPort} 零暴露；仅在授权节点按需直连时瞬时放行 3~10s 并在连上后毫秒级自动关门。</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 sm:gap-3 text-xs">
            <ToggleRow title="启用防线守护" badge={<Badge tone="accent">必选</Badge>} description={p2pReport?.fw4Available ? (p2pReport.runtime?.applyMode === 'nft_direct' ? 'OpenWrt nftables 原子注入就绪' : 'OpenWrt fw4 原生热重载就绪') : '未检测到 inet fw4 表'} checked disabled onChange={() => {}} />
            <ToggleRow title="Layer 2 载荷魔法头过滤" badge={<Badge tone="accent">必选</Badge>} description={`UDP :${listenPort} 仅放行 STUN / DISCO / WireGuard`} checked disabled onChange={() => {}} />
            <ToggleRow title="Layer 3 ujail 沙盒隔离" badge={<Badge tone="neutral">{p2pReport?.ujailAvailable ? '默认开启 · 可取消' : '不可用'}</Badge>} description={p2pReport?.ujailAvailable ? '裁剪 Capabilities 并隔离敏感配置目录' : '当前环境无 /sbin/ujail'} checked={sandboxUjail} disabled={!p2pReport?.ujailAvailable} onChange={onSandboxUjailChange} />
            <ToggleRow
              title="下游设备边界微窗"
              badge={
                downstreamV4Degraded
                  ? <Badge tone="warn">IPv4 已降级 · 仅 IPv6</Badge>
                  : p2pReport?.runtime?.downstreamV4Active
                    ? <Badge tone="ok">{`协助中 · ${jitWindowSec}s`}</Badge>
                    : p2pReport?.runtime?.downstreamV6Active
                      ? <Badge tone="neutral">IPv6 协助就绪</Badge>
                      : <Badge tone="neutral">默认开启 · 可取消</Badge>
              }
              description={
                downstreamV4Degraded
                  ? `本机 tailscaled 正占用 UDP :${listenPort}，IPv4 下游协助已自动禁用（仅保留 IPv6 协助）`
                  : p2pReport?.runtime?.downstreamV4Active
                    ? '本机未跑 Tailscale，正零暴露协助下游路由/NAS 直连'
                    : '协助内网二级路由/NAS 穿透对称 NAT（平时 0 包进内网）'
              }
              checked={downstreamAssist}
              onChange={onDownstreamAssistChange}
            />
          </div>
          {downstreamV4Degraded && downstreamV4Warning && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-300" />} title="下游设备 IPv4 P2P 协助已自动降级">
              {downstreamV4Warning}
            </InfoBanner>
          )}
          <div className="grid grid-cols-2 gap-2.5 sm:gap-3 text-xs">
            {[{ label: 'JIT 瞬时窗口（秒）', min: 3, max: 10, val: jitWindowSec, onChange: onJitWindowChange },
              { label: '失败冷却退避（秒）', min: 30, max: 3600, val: cooldownSec, onChange: onCooldownChange }].map((f) => (
              <div key={f.label} className="p-3 rounded-xl border border-subtle bg-surface2">
                <label className="block font-semibold text-primary mb-1.5">{f.label}</label>
                <input type="number" min={f.min} max={f.max} value={f.val} onChange={(e) => f.onChange(Number(e.target.value))} className="w-full h-10 sm:h-8 px-2.5 rounded-lg border border-subtle bg-surface1 font-mono text-base sm:text-xs text-primary focus:outline-none focus:border-[var(--accent)]" />
              </div>
            ))}
          </div>
          <div className="text-[11px] text-secondary font-mono pt-1 border-t border-subtle/60">
            {p2pReport?.runtime?.lastError ? `最近状态异常: ${redactInlineSensitive(p2pReport.runtime.lastError, privacyMask)}` : p2pReport?.runtime?.updatedAt ? `最近守护收敛: ${p2pReport.runtime.updatedAt}` : '调整上述防线参数后，点击页面保存按钮即刻热下发'}
          </div>
        </div>
      )}
    </div>
  );
};

export const TailscaleUpgradeDrawer: React.FC<{
  open: boolean; busy: boolean; privacyMask: boolean; onClose: () => void; onStartUpgrade: (force: boolean) => void;
}> = ({ open, busy, privacyMask, onClose, onStartUpgrade }) => {
  const [preflight, setPreflight] = useState<TailscaleUpgradePreflight | null>(null);
  const [loading, setLoading] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const [forceReinstall, setForceReinstall] = useState(false);
  const [showLog, setShowLog] = useState(false);

  const load = useCallback(async () => {
    setLoading(true); setErrMsg('');
    try { setPreflight(await clientApi.getTailscaleUpgradePreflight()); }
    catch (err) { setErrMsg((err as Error)?.message || '读取升级体检信息失败'); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { if (open) { setForceReinstall(false); setShowLog(false); void load(); } }, [open, load]);
  useEffect(() => {
    const onDone = () => { if (open) void load(); };
    window.addEventListener('singctl:ts-upgrade-done', onDone);
    return () => window.removeEventListener('singctl:ts-upgrade-done', onDone);
  }, [open, load]);

  return (
    <SlideDrawer open={open} onClose={onClose} size="lg" title="Tailscale 零失联安全升级 · 升级前体检"
      subtitle="Phase 1 零 /tmp 流式落盘与 SHA256/ELF 兼容预检；Phase 2 脱离父进程原子切换 + 25s 健康门禁自动回滚"
      headerExtra={<Button size="xs" variant="ghost" onClick={() => void load()} disabled={loading} icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />}>重新体检</Button>}
      footer={
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-[11px] text-slate-400">{preflight?.supported ? (preflight.viaTailscale ? '经 Tailscale 访问已启用 2s 优雅缓冲与自动重连' : '失败时将在 25s 内自动还原旧版本并重启隧道') : '当前平台不支持在线升级'}</span>
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={onClose}>取消</Button>
            <Button variant="primary" icon={<Download className="w-3.5 h-3.5" />} disabled={busy || loading || !preflight?.supported || (preflight.upToDate && !forceReinstall ? true : !preflight.canForceProceed)}
              onClick={() => { onClose(); onStartUpgrade(forceReinstall); }}>
              {preflight?.upToDate && forceReinstall ? '强制重刷当前版本' : '开始零失联升级'}
            </Button>
          </div>
        </div>
      }>
      {loading && !preflight ? <div className="py-10 text-center text-xs text-slate-400 flex items-center justify-center gap-2"><RefreshCw className="w-4 h-4 animate-spin text-sky-400" />正在直连 GitHub API 获取版本摘要并检测 Flash / 内存环境…</div>
        : errMsg ? <InfoBanner tone="danger" icon={<AlertTriangle className="w-4 h-4" />} title="升级前体检失败">{errMsg}</InfoBanner>
          : preflight ? (!preflight.supported ? <InfoBanner tone="warn" title="当前系统不受支持">{preflight.unsupportedReason || '仅支持 Linux / OpenWrt 设备。'}</InfoBanner> : (
            <div className="space-y-4 text-xs">
              {preflight.viaTailscale && <InfoBanner tone="accent" icon={<ShieldCheck className="w-4 h-4 text-sky-300" />} title="已检测到通过 Tailscale 隧道远程访问控制台">切换过程将在独立会话（setsid）中运行，并在停止旧隧道前预留 2 秒缓冲；期间 WebUI 将自动进入无感重连等待（不弹过期登录框）。</InfoBanner>}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3.5 rounded-xl border border-subtle bg-surface2/70 space-y-2">
                  <div className="flex items-center justify-between gap-2"><span className="font-semibold text-primary">版本与产物元数据</span><Badge tone={preflight.hasOfficialDigest ? 'ok' : 'warn'}>{preflight.hasOfficialDigest ? 'SHA256 官方强校验' : '大小校验'}</Badge></div>
                  <KeyValueGrid compact cols={1} items={[
                    { label: '版本变化', mono: true, value: `${preflight.currentVersion || '未安装'} → ${preflight.latestVersion || '-'}` },
                    { label: '目标架构 / 形态', mono: true, value: `${preflight.arch || '-'} ${preflight.combinedMinimal ? '· 精简合体版' : '· 标准双二进制'}` },
                    { label: '服务管理器', mono: true, value: preflight.initSystem === 'procd' ? 'OpenWrt procd' : preflight.initSystem === 'systemd' ? 'Linux systemd' : preflight.initSystem || '未识别' },
                  ]} />
                </div>
                <div className="p-3.5 rounded-xl border border-subtle bg-surface2/70 space-y-2">
                  <div className="flex items-center justify-between gap-2"><span className="font-semibold text-primary flex items-center gap-1.5"><HardDrive className="w-3.5 h-3.5 text-sky-400" />存储与内存体检</span><Badge tone={preflight.blockedReasons?.length ? 'danger' : 'ok'}>{preflight.blockedReasons?.length ? '门禁拦截' : '空间充裕'}</Badge></div>
                  <KeyValueGrid compact cols={1} items={[
                    { label: 'Flash 剩余空间', mono: true, value: formatBytes(preflight.flashFreeBytes) },
                    { label: '安全切换所需（含回滚）', mono: true, value: formatBytes(preflight.requiredFreeBytes) },
                    { label: <span className="inline-flex items-center gap-1"><Cpu className="w-3 h-3" />可用内存 / Swap</span>, mono: true, value: `${formatBytes(preflight.memAvailableBytes)}${preflight.swapFreeBytes > 0 ? ` / ${formatBytes(preflight.swapFreeBytes)}` : ''}` },
                  ]} />
                  <div className="text-[10.5px] text-emerald-300/90 pt-0.5">✓ 流式直写 Flash · 0 MB /tmp 内存占用</div>
                </div>
              </div>
              {(preflight.blockedReasons?.length ?? 0) > 0 && <InfoBanner tone="danger" icon={<AlertTriangle className="w-4 h-4" />} title="以下安全门禁阻止本次升级："><ul className="list-disc pl-5 space-y-1 text-[11px]">{preflight.blockedReasons?.map((r, i) => <li key={i}>{r}</li>)}</ul></InfoBanner>}
              {(preflight.warnings?.length ?? 0) > 0 && <InfoBanner tone="warn">{preflight.warnings?.map((w, i) => <div key={i}>• {w}</div>)}</InfoBanner>}
              {preflight.upToDate && (
                <div className="p-3.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 space-y-2.5">
                  <div className="flex items-center gap-2 text-emerald-200 font-semibold"><CheckCircle2 className="w-4 h-4 shrink-0" />当前已是最新版本 ({preflight.currentVersion})</div>
                  <label className="flex items-start gap-2 text-[11px] text-slate-200 cursor-pointer select-none">
                    <input type="checkbox" checked={forceReinstall} disabled={!preflight.canForceProceed} onChange={(e) => setForceReinstall(e.target.checked)} className="accent-[var(--accent)] mt-0.5 w-3.5 h-3.5" />
                    <span>强制重刷当前版本（<code className="font-mono">--force</code>）：可用于验证零失联切换流程、切换为精简合体版或修复受损二进制。</span>
                  </label>
                </div>
              )}
              {preflight.activeSwap && preflight.activeSwap.phase !== 'idle' && (
                <div className="p-3.5 rounded-xl border border-subtle bg-surface2/60 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-primary flex items-center gap-1.5"><Terminal className="w-3.5 h-3.5 text-slate-400" />最近一次后台切换记录</span>
                    <Badge tone={preflight.activeSwap.phase === 'succeeded' ? 'ok' : preflight.activeSwap.phase === 'rolled_back' || preflight.activeSwap.phase === 'failed' ? 'warn' : 'accent'}>{preflight.activeSwap.phase}</Badge>
                  </div>
                  {preflight.activeSwap.message && <div className="text-[11px] text-secondary leading-relaxed">{redactInlineSensitive(preflight.activeSwap.message, privacyMask)}</div>}
                  {preflight.activeSwap.error && <div className="text-[11px] text-rose-300 font-mono">{redactInlineSensitive(preflight.activeSwap.error, privacyMask)}</div>}
                  {preflight.activeSwap.logTail && (
                    <div>
                      <button type="button" onClick={() => setShowLog((v) => !v)} className="text-[11px] text-sky-400 hover:text-sky-300 underline cursor-pointer">{showLog ? '收起切换日志' : '展开详细切换日志'}</button>
                      {showLog && <pre className="mt-2 p-2.5 rounded-lg bg-[#070a10] border border-white/10 text-[10.5px] font-mono text-slate-300 max-h-48 overflow-auto whitespace-pre-wrap break-all">{redactInlineSensitive(preflight.activeSwap.logTail, privacyMask)}</pre>}
                    </div>
                  )}
                </div>
              )}
            </div>
          )) : null}
    </SlideDrawer>
  );
};
