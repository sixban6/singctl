import React, { useEffect, useMemo, useState } from 'react';
import { Eye, EyeOff, Flame, GitFork, Globe, Monitor, Network, RefreshCw, Router, Share2, Shield, ShieldAlert, Wifi, X } from 'lucide-react';
import { Badge, Button, CopyButton, SegmentedTabItem, SegmentedTabs, useToast } from '../../ui';
import { BROWSER_DOH_EVENT, getCachedBrowserDoH, runBrowserDoHCheckFlow } from '../components/DNSLeakTestCard';
import { copyPlainText, detectBrowserDoHGuide } from '../lib/leakProbes';
import { PRIVACY_MASK_EVENT, readPrivacyMaskPref, redactInlineSensitive, writePrivacyMaskPref } from '../../lib/privacyMask';
import { BrowserDoHCheckResponse, ClientStatusResponse, SafeCommitStatusReport } from '../types';
import { FirewallPanel } from './firewall/FirewallPanel';
import { GatewayModePage, GatewayModePageProps } from './network/GatewayModePage';
import { ModemPage } from './network/ModemPage';
import { TailscalePage, TailscalePageProps } from './network/TailscalePage';
import { HomeDomainSection } from './network/homedomain/HomeDomainSection';
import { VlanManagerSection } from './network/vlan/VlanManagerSection';
import { WifiOptSection } from './network/wifi/WifiOptSection';

export { GatewayModePage, TailscalePage };
export type { GatewayModePageProps, TailscalePageProps };

export type NetSubTab = 'gw' | 'ts' | 'home' | 'fw' | 'vlan' | 'wifi' | 'modem';
type NetGroup = 'gw' | 'mesh' | 'lan';
type GwView = 'gw' | 'modem';
type MeshView = 'ts' | 'home';
type LanView = 'vlan' | 'wifi' | 'fw';

interface BentoModuleItem<T extends string> {
  key: T;
  label: string;
  icon: React.ReactNode;
  badge?: React.ReactNode;
  summary: string;
}

const groupForSub = (raw?: string): NetGroup =>
  raw === 'ts' || raw === 'home' ? 'mesh' : raw === 'vlan' || raw === 'wifi' || raw === 'fw' ? 'lan' : 'gw';

const formatIPv6Label = (mode?: string): string =>
  mode === 'full' ? 'IPv6 全局' : mode === 'cn_only' ? 'IPv6 仅国内' : 'IPv6 关闭';

function BentoModuleGrid<T extends string>({ items, value, onChange }: {
  items: BentoModuleItem<T>[];
  value: T;
  onChange: (next: T) => void;
}) {
  if (items.length <= 1) return null;
  return (
    <div className={`grid gap-2.5 ${items.length === 2 ? 'grid-cols-2' : 'grid-cols-1 sm:grid-cols-3'}`} role="tablist">
      {items.map((item) => {
        const active = item.key === value;
        return (
          <button key={item.key} type="button" role="tab" aria-selected={active} onClick={() => onChange(item.key)}
            className={`relative overflow-hidden rounded-xl border px-3.5 py-2.5 text-left transition-all cursor-pointer ${
              active
                ? 'bg-gradient-to-br from-emerald-500/[0.09] via-surface1 to-surface1 border-emerald-500/45 shadow-[0_0_0_1px_rgba(16,185,129,0.16)]'
                : 'bg-surface1/70 hover:bg-surface2/75 border-subtle hover:border-slate-700/80'
            }`}>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 border transition-colors ${
                  active ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-surface2 text-secondary border-subtle'
                }`}>
                  {item.icon}
                </span>
                <span className={`text-xs sm:text-[13px] font-semibold truncate ${active ? 'text-primary' : 'text-slate-200'}`}>
                  {item.label}
                </span>
              </div>
              {item.badge !== undefined && <span className="shrink-0">{item.badge}</span>}
            </div>
            <p className="mt-1.5 text-[11px] text-secondary truncate">{item.summary}</p>
            {active && <span className="pointer-events-none absolute inset-x-4 bottom-0 h-[2px] rounded-full bg-emerald-400/80" />}
          </button>
        );
      })}
    </div>
  );
}

export const NetworkHubPage: React.FC<{
  status: ClientStatusResponse | null; busy: boolean; initialSub?: string; onSubChange?: (sub: NetSubTab) => void;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
  onNavigate?: (tab: string, sub?: string) => void; onRefreshStatus?: () => void; onSafeCommitUpdated?: (sc: SafeCommitStatusReport) => void;
}> = ({ status, busy, initialSub, onSubChange, onAction, onNavigate, onRefreshStatus, onSafeCommitUpdated }) => {
  const { success, toast } = useToast();
  const [group, setGroup] = useState<NetGroup>(() => groupForSub(initialSub));
  const [gwView, setGwView] = useState<GwView>(() => (initialSub === 'modem' ? 'modem' : 'gw'));
  const [meshView, setMeshView] = useState<MeshView>(() => (initialSub === 'home' ? 'home' : 'ts'));
  const [lanView, setLanView] = useState<LanView>(() =>
    initialSub === 'wifi' ? 'wifi' : initialSub === 'fw' ? 'fw' : 'vlan');
  const [privacyMask, setPrivacyMask] = useState<boolean>(() => readPrivacyMaskPref());
  const [browserDoH, setBrowserDoH] = useState<BrowserDoHCheckResponse | null>(() => getCachedBrowserDoH());
  const [dohChecking, setDohChecking] = useState(false);
  const [dohDismissed, setDohDismissed] = useState(false);
  const dohGuide = useMemo(() => detectBrowserDoHGuide(), []);

  useEffect(() => {
    if (initialSub === undefined) return;
    const nextGroup = groupForSub(initialSub);
    setGroup(nextGroup);
    if (initialSub === 'gw' || initialSub === 'modem') setGwView(initialSub);
    else if (initialSub === 'ts' || initialSub === 'home') setMeshView(initialSub);
    else if (initialSub === 'vlan' || initialSub === 'wifi' || initialSub === 'fw') setLanView(initialSub);
  }, [initialSub]);

  const caps = status?.host?.capabilities;
  const showFirewall = caps ? caps.firewall : Boolean(status?.firewall?.supported);
  const showVlan = Boolean(caps?.vlan);
  const showWifi = Boolean(caps?.wifi);

  const gwItems = useMemo<BentoModuleItem<GwView>[]>(() => {
    const gw = status?.gateway;
    const gwRoleLabel = gw?.mode === 'side' ? '旁挂路由' : gw?.effectiveWorkMode === 'delegated' ? '托管路由' : '独立主路由';
    return [
      {
        key: 'gw', label: '网关模式', icon: <GitFork className="w-3.5 h-3.5" />,
        badge: gw ? <Badge tone={gw.mode === 'side' ? 'accent' : 'ok'} dot>{gwRoleLabel}</Badge> : undefined,
        summary: gw ? `${gwRoleLabel} · ${formatIPv6Label(gw.ipv6Mode)}` : '路由器角色、IPv6 双栈与硬件加速策略',
      },
      {
        key: 'modem', label: '上游光猫', icon: <Router className="w-3.5 h-3.5" />,
        summary: 'WAN 多跳拓扑与光猫控制台（按需探测）',
      },
    ];
  }, [status?.gateway]);

  const meshItems = useMemo<BentoModuleItem<MeshView>[]>(() => {
    const ts = status?.tailscale;
    const tsBadge = ts ? (
      <Badge tone={ts.running ? 'ok' : ts.installed ? 'warn' : 'neutral'} dot={ts.running} pulse={ts.state === 'Running'}>
        {ts.running ? '在线' : ts.installed ? '已停止' : '未安装'}
      </Badge>
    ) : undefined;
    return [
      {
        key: 'ts', label: 'Tailscale 异地组网', icon: <Share2 className="w-3.5 h-3.5" />,
        badge: tsBadge,
        summary: ts?.installed ? `v${ts.version || '-'} · 点对点直连与子网穿透` : '跨公网点对点直连与子网穿透',
      },
      {
        key: 'home', label: '本地域名 (.home)', icon: <Globe className="w-3.5 h-3.5" />,
        summary: '内网 .home 短域名与 Split-DNS',
      },
    ];
  }, [status?.tailscale]);

  const lanItems = useMemo<BentoModuleItem<LanView>[]>(() => [
    ...(showVlan ? [{
      key: 'vlan' as const, label: '子网隔离 (VLAN)', icon: <Network className="w-3.5 h-3.5" />,
      summary: '家庭访客与 IoT 独立网络分区',
    }] : []),
    ...(showWifi ? [{
      key: 'wifi' as const, label: 'Wi-Fi 调优', icon: <Wifi className="w-3.5 h-3.5" />,
      summary: '无线信道、频宽与漫游性能调优',
    }] : []),
    ...(showFirewall ? [{
      key: 'fw' as const, label: '防火墙加固', icon: <Flame className="w-3.5 h-3.5" />,
      badge: status?.firewall ? (
        <Badge tone={status.firewall.enabled ? 'ok' : 'neutral'} dot={status.firewall.enabled}>
          {status.firewall.enabled ? '已加固' : '未开启'}
        </Badge>
      ) : undefined,
      summary: 'nftables 公网防扫描与端口诱捕',
    }] : []),
  ], [showVlan, showWifi, showFirewall, status?.firewall]);

  const tabItems = useMemo<SegmentedTabItem<NetGroup>[]>(() => [
    { key: 'gw', label: '网关与接入', icon: <GitFork className="w-3.5 h-3.5" /> },
    { key: 'mesh', label: '异地组网与域名', icon: <Share2 className="w-3.5 h-3.5" /> },
    ...(lanItems.length > 0 ? [{ key: 'lan' as const, label: '局域网与安全', icon: <Shield className="w-3.5 h-3.5" /> }] : []),
  ], [lanItems.length]);

  useEffect(() => {
    if (!caps) return;
    if (group === 'lan') {
      if (lanItems.length === 0) {
        setGroup('gw');
        onSubChange?.(gwView);
      } else if (!lanItems.some((item) => item.key === lanView)) {
        const fallback = lanItems[0].key;
        setLanView(fallback);
        onSubChange?.(fallback);
      }
    }
  }, [caps, group, gwView, lanItems, lanView, onSubChange]);

  useEffect(() => {
    const onMask = (ev: Event) => { const d = (ev as CustomEvent<boolean>).detail; setPrivacyMask(typeof d === 'boolean' ? d : readPrivacyMaskPref()); };
    const onDoH = (ev: Event) => { const d = (ev as CustomEvent<BrowserDoHCheckResponse>).detail; if (d) setBrowserDoH(d); };
    window.addEventListener(PRIVACY_MASK_EVENT, onMask); window.addEventListener(BROWSER_DOH_EVENT, onDoH);
    return () => { window.removeEventListener(PRIVACY_MASK_EVENT, onMask); window.removeEventListener(BROWSER_DOH_EVENT, onDoH); };
  }, []);

  useEffect(() => {
    if (getCachedBrowserDoH()) return;
    setDohChecking(true);
    void runBrowserDoHCheckFlow().then((r) => { if (r) setBrowserDoH(r); }).finally(() => setDohChecking(false));
  }, []);

  const effectiveLanView: LanView = lanItems.some((item) => item.key === lanView)
    ? lanView
    : (lanItems[0]?.key ?? 'fw');

  const handleGroupChange = (nextGroup: NetGroup) => {
    setGroup(nextGroup);
    if (nextGroup === 'gw') onSubChange?.(gwView);
    else if (nextGroup === 'mesh') onSubChange?.(meshView);
    else onSubChange?.(effectiveLanView);
  };

  const showDoHAlert = !dohDismissed && (browserDoH?.status === 'detected' || browserDoH?.status === 'suspected');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedTabs<NetGroup> value={group} onChange={handleGroupChange} items={tabItems} />
        <Button size="sm" variant={privacyMask ? 'primary' : 'secondary'} icon={privacyMask ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
          onClick={() => { const n = !privacyMask; setPrivacyMask(n); writePrivacyMaskPref(n); toast(n ? '已开启隐私完全遮挡（适合截图分享）' : '已解除隐私遮挡', 'info'); }}
          title="完全遮挡本页与防泄漏面板中的 IP、IPv6 前缀、地理位置、运营商/ASN 及 Tailscale 节点信息">
          {privacyMask ? '已开启完全遮挡' : '隐私完全遮挡'}
        </Button>
      </div>

      {showDoHAlert && browserDoH && (
        <div className={`rounded-2xl border p-4 flex flex-col lg:flex-row lg:items-start justify-between gap-3 ${browserDoH.status === 'detected' ? 'border-rose-500/45 bg-rose-500/12 text-rose-100' : 'border-amber-500/40 bg-amber-500/12 text-amber-100'}`}>
          <div className="flex items-start gap-3 min-w-0">
            <ShieldAlert className={`w-5 h-5 shrink-0 mt-0.5 ${browserDoH.status === 'detected' ? 'text-rose-400' : 'text-amber-400'}`} />
            <div className="space-y-1.5 text-xs min-w-0">
              <div className="flex flex-wrap items-center gap-2 font-semibold">
                <span>{browserDoH.status === 'detected' ? '检测到当前浏览器开启了自身安全 DNS (DoH)' : '检测到浏览器与网关 DNS 出口分歧'}</span>
                {browserDoH.detectedProvider && <Badge tone={browserDoH.status === 'detected' ? 'danger' : 'warn'}>{browserDoH.detectedProvider}</Badge>}
              </div>
              <p className="leading-relaxed opacity-95">{redactInlineSensitive(browserDoH.summary, privacyMask)}</p>
              <div className="text-[11px] opacity-90 flex flex-wrap items-center gap-2">
                <Monitor className="w-3.5 h-3.5 shrink-0" />
                <span><strong className="text-white">{dohGuide.browserName} 关闭指引：</strong>{dohGuide.steps}（<code className="font-mono text-sky-300">{dohGuide.settingsUrl}</code>）</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <CopyButton variant="primary" text={dohGuide.settingsUrl} label="复制关闭设置地址" copiedLabel="已复制设置地址" toastMsg={`已复制 ${dohGuide.browserName} 安全 DNS 设置页地址`} copyFn={copyPlainText} />
            <Button size="xs" variant="secondary" loading={dohChecking} icon={<RefreshCw className="w-3 h-3" />}
              onClick={() => { setDohChecking(true); setDohDismissed(false); void runBrowserDoHCheckFlow().then((res) => { if (res) { setBrowserDoH(res); if (res.status === 'clean') success('未检测到当前浏览器绕过网关使用安全 DNS'); } }).finally(() => setDohChecking(false)); }}>
              重新检测
            </Button>
            <button type="button" onClick={() => setDohDismissed(true)} title="本次会话暂不提醒" className="p-1.5 rounded-lg hover:bg-white/10 text-secondary hover:text-primary transition-colors cursor-pointer"><X className="w-3.5 h-3.5" /></button>
          </div>
        </div>
      )}

      {group === 'gw' && (
        <div className="space-y-4">
          <BentoModuleGrid<GwView> value={gwView} items={gwItems} onChange={(k) => { setGwView(k); onSubChange?.(k); }} />
          {gwView === 'gw'
            ? <GatewayModePage embedded status={status} busy={busy} privacyMask={privacyMask} onAction={onAction} onNavigate={onNavigate} onSaved={onRefreshStatus} />
            : <ModemPage embedded busy={busy} privacyMask={privacyMask} />}
        </div>
      )}

      {group === 'mesh' && (
        <div className="space-y-4">
          <BentoModuleGrid<MeshView> value={meshView} items={meshItems} onChange={(k) => { setMeshView(k); onSubChange?.(k); }} />
          {meshView === 'ts'
            ? <TailscalePage embedded status={status} busy={busy} privacyMask={privacyMask} onAction={onAction} onRefreshStatus={onRefreshStatus} />
            : <HomeDomainSection busy={busy} privacyMask={privacyMask} onRefreshStatus={onRefreshStatus} />}
        </div>
      )}

      {group === 'lan' && lanItems.length > 0 && (
        <div className="space-y-4">
          <BentoModuleGrid<LanView> value={effectiveLanView} items={lanItems} onChange={(k) => { setLanView(k); onSubChange?.(k); }} />
          {effectiveLanView === 'vlan' && showVlan && (
            <VlanManagerSection busy={busy} privacyMask={privacyMask} safeCommit={status?.safeCommit} onRefreshStatus={onRefreshStatus} onSafeCommitUpdated={onSafeCommitUpdated} />
          )}
          {effectiveLanView === 'wifi' && showWifi && (
            <WifiOptSection busy={busy} privacyMask={privacyMask} onRefreshStatus={onRefreshStatus} onSafeCommitUpdated={onSafeCommitUpdated} />
          )}
          {effectiveLanView === 'fw' && showFirewall && (
            <FirewallPanel embedded={lanItems.length > 1} status={status} busy={busy} privacyMask={privacyMask} onRefreshStatus={onRefreshStatus} />
          )}
        </div>
      )}
    </div>
  );
};
