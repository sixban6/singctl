import React, { useEffect, useMemo, useState } from 'react';
import { Clock, CornerDownRight, Eye, EyeOff, Flame, Gauge, GitFork, Globe, Monitor, Network, RefreshCw, Router, Share2, Shield, ShieldAlert, Wifi, X } from 'lucide-react';
import { Badge, Button, CopyButton, SegmentedTabItem, useToast } from '../../ui';
import { BROWSER_DOH_EVENT, getCachedBrowserDoH, runBrowserDoHCheckFlow } from '../components/DNSLeakTestCard';
import { copyPlainText, detectBrowserDoHGuide } from '../lib/leakProbes';
import { PRIVACY_MASK_EVENT, readPrivacyMaskPref, redactInlineSensitive, writePrivacyMaskPref } from '../../lib/privacyMask';
import { BrowserDoHCheckResponse, ClientStatusResponse, SafeCommitStatusReport } from '../types';
import { FirewallPanel } from './firewall/FirewallPanel';
import { GatewayModePage, GatewayModePageProps } from './network/GatewayModePage';
import { ModemPage } from './network/ModemPage';
import { TailscalePage, TailscalePageProps } from './network/TailscalePage';
import { DomainHttpsHubSection } from './network/lanhttps/DomainHttpsHubSection';
import { NtpManagerSection } from './network/ntp/NtpManagerSection';
import { SqmManagerSection } from './network/sqm/SqmManagerSection';
import { VlanManagerSection } from './network/vlan/VlanManagerSection';
import { WifiOptSection } from './network/wifi/WifiOptSection';

export { GatewayModePage, TailscalePage };
export type { GatewayModePageProps, TailscalePageProps };

export type NetSubTab = 'gw' | 'ts' | 'home' | 'fw' | 'vlan' | 'wifi' | 'ntp' | 'modem' | 'sqm' | 'https';
type NetGroup = 'gw' | 'mesh' | 'lan';
type GwView = 'gw' | 'modem' | 'sqm';
type MeshView = 'ts' | 'home';
type LanView = 'vlan' | 'wifi' | 'fw' | 'ntp';

type SubStatusTone = 'ok' | 'accent' | 'warn' | 'neutral';

interface SubTabItem<T extends string> {
  key: T;
  label: string;
  icon: React.ReactNode;
  status?: { text: string; tone: SubStatusTone; pulse?: boolean };
}

const SUB_STATUS_STYLE: Record<SubStatusTone, { chip: string; dot: string }> = {
  ok: { chip: 'bg-emerald-500/12 text-emerald-300 border-emerald-500/25', dot: 'bg-emerald-400' },
  accent: { chip: 'bg-sky-500/12 text-sky-300 border-sky-500/25', dot: 'bg-sky-400' },
  warn: { chip: 'bg-amber-500/12 text-amber-300 border-amber-500/25', dot: 'bg-amber-400' },
  neutral: { chip: 'bg-slate-800/80 text-slate-400 border-slate-700/70', dot: 'bg-slate-500' },
};

const groupForSub = (raw?: string): NetGroup =>
  raw === 'ts' || raw === 'home' || raw === 'https'
    ? 'mesh'
    : raw === 'vlan' || raw === 'wifi' || raw === 'fw' || raw === 'ntp'
      ? 'lan'
      : 'gw';

function DockedTwoTierTabs<P extends string, S extends string>({
  primaryItems,
  primaryValue,
  onPrimaryChange,
  subItems,
  subValue,
  onSubChange,
}: {
  primaryItems: SegmentedTabItem<P>[];
  primaryValue: P;
  onPrimaryChange: (next: P) => void;
  subItems: SubTabItem<S>[];
  subValue: S;
  onSubChange: (next: S) => void;
}) {
  const showSubRow = subItems.length > 1;
  return (
    <div className="w-full sm:w-auto max-w-full rounded-xl border border-slate-800/80 overflow-hidden bg-slate-950/75 shadow-sm">
      <div className="flex items-center gap-1 p-1 max-w-full overflow-x-auto no-scrollbar" role="tablist" aria-label="网络与组网主分组">
        {primaryItems.map((item) => {
          const active = item.key === primaryValue;
          return (
            <button
              key={item.key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onPrimaryChange(item.key)}
              className={`inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-lg text-xs font-medium border transition-all whitespace-nowrap cursor-pointer shrink-0 ${
                active
                  ? 'bg-emerald-500/12 text-emerald-400 border-emerald-500/35 shadow-sm font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/60 border-transparent'
              }`}>
              {item.icon && <span className="shrink-0 flex items-center">{item.icon}</span>}
              <span>{item.label}</span>
              {item.badge !== undefined && <span className="ml-0.5">{item.badge}</span>}
            </button>
          );
        })}
      </div>

      {showSubRow && (
        <div className="flex items-center gap-1 px-2 py-1.5 border-t border-slate-800/70 bg-slate-900/45 max-w-full overflow-x-auto no-scrollbar" role="tablist" aria-label="子模块切换">
          <span className="inline-flex items-center justify-center text-emerald-500/55 pl-0.5 pr-1 shrink-0" aria-hidden="true">
            <CornerDownRight className="w-3.5 h-3.5" />
          </span>
          {subItems.map((item) => {
            const active = item.key === subValue;
            const toneStyle = item.status ? SUB_STATUS_STYLE[item.status.tone] : null;
            return (
              <button
                key={item.key}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onSubChange(item.key)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium border transition-all whitespace-nowrap cursor-pointer shrink-0 ${
                  active
                    ? 'bg-emerald-500/[0.08] text-emerald-300 border-emerald-500/25 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border-transparent'
                }`}>
                <span className="shrink-0 flex items-center">{item.icon}</span>
                <span>{item.label}</span>
                {item.status && toneStyle && (
                  <span className={`text-[10px] leading-none px-1.5 py-0.5 rounded-full border inline-flex items-center gap-1 ${toneStyle.chip}`}>
                    <span className={`w-1.5 h-1.5 rounded-full ${toneStyle.dot} ${item.status.pulse ? 'animate-pulse' : ''}`} />
                    <span>{item.status.text}</span>
                  </span>
                )}
              </button>
            );
          })}
        </div>
      )}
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
  const [gwView, setGwView] = useState<GwView>(() => (initialSub === 'modem' ? 'modem' : initialSub === 'sqm' ? 'sqm' : 'gw'));
  const [meshView, setMeshView] = useState<MeshView>(() => (initialSub === 'home' || initialSub === 'https' ? 'home' : 'ts'));
  const [lanView, setLanView] = useState<LanView>(() =>
    initialSub === 'wifi' ? 'wifi' : initialSub === 'fw' ? 'fw' : initialSub === 'ntp' ? 'ntp' : 'vlan');
  const [privacyMask, setPrivacyMask] = useState<boolean>(() => readPrivacyMaskPref());
  const [browserDoH, setBrowserDoH] = useState<BrowserDoHCheckResponse | null>(() => getCachedBrowserDoH());
  const [dohChecking, setDohChecking] = useState(false);
  const [dohDismissed, setDohDismissed] = useState(false);
  const dohGuide = useMemo(() => detectBrowserDoHGuide(), []);

  useEffect(() => {
    if (initialSub === undefined) return;
    const nextGroup = groupForSub(initialSub);
    setGroup(nextGroup);
    if (initialSub === 'gw' || initialSub === 'modem' || initialSub === 'sqm') setGwView(initialSub);
    else if (initialSub === 'ts' || initialSub === 'home' || initialSub === 'https') {
      setMeshView(initialSub === 'ts' ? 'ts' : 'home');
      if (initialSub === 'https') onSubChange?.('home');
    } else if (initialSub === 'vlan' || initialSub === 'wifi' || initialSub === 'fw' || initialSub === 'ntp') {
      setLanView(initialSub);
    }
  }, [initialSub, onSubChange]);

  const caps = status?.host?.capabilities;
  const showFirewall = caps ? caps.firewall : Boolean(status?.firewall?.supported);
  const showVlan = Boolean(caps?.vlan);
  const showWifi = Boolean(caps?.wifi);
  const showNtp = Boolean(caps?.ntp);
  const showSqm = caps ? caps.sqm !== false : true;
  const showHttps = caps ? caps.lanHttps !== false : true;

  const gwItems = useMemo<SubTabItem<GwView>[]>(() => {
    const gw = status?.gateway;
    const gwRoleLabel = gw?.mode === 'side' ? '旁挂路由' : gw?.effectiveWorkMode === 'delegated' ? '托管路由' : '独立主路由';
    return [
      {
        key: 'gw', label: '网关模式', icon: <GitFork className="w-3 h-3" />,
        status: gw ? { text: gwRoleLabel, tone: gw.mode === 'side' ? 'accent' : 'ok' } : undefined,
      },
      {
        key: 'modem', label: '上游光猫', icon: <Router className="w-3 h-3" />,
      },
      ...(showSqm ? [{
        key: 'sqm' as const, label: 'SQM 智能流控', icon: <Gauge className="w-3 h-3" />,
        status: status?.sqm ? {
          text: status.sqm.active ? 'CAKE 已开启' : status.sqm.enabled ? '待应用' : '未启用',
          tone: (status.sqm.active ? 'ok' : status.sqm.enabled ? 'warn' : 'neutral') as SubStatusTone,
          pulse: status.sqm.active,
        } : undefined,
      }] : []),
    ];
  }, [status?.gateway, showSqm, status?.sqm]);

  const meshItems = useMemo<SubTabItem<MeshView>[]>(() => {
    const ts = status?.tailscale;
    const lh = showHttps ? status?.lanHttps : undefined;
    return [
      {
        key: 'ts', label: 'Tailscale 异地组网', icon: <Share2 className="w-3 h-3" />,
        status: ts ? {
          text: ts.running ? '在线' : ts.installed ? '已停止' : '未安装',
          tone: ts.running ? 'ok' : ts.installed ? 'warn' : 'neutral',
          pulse: ts.state === 'Running',
        } : undefined,
      },
      {
        key: 'home', label: showHttps ? '内网域名与 HTTPS' : '本地域名 (.home)', icon: <Globe className="w-3 h-3" />,
        status: lh ? {
          text: lh.running ? `HTTPS :${lh.listenPort}` : lh.enabled ? 'HTTPS 待启动' : 'HTTPS 未启用',
          tone: (lh.running ? 'ok' : lh.enabled ? 'warn' : 'neutral') as SubStatusTone,
          pulse: lh.running,
        } : undefined,
      },
    ];
  }, [status?.tailscale, status?.lanHttps, showHttps]);

  const lanItems = useMemo<SubTabItem<LanView>[]>(() => [
    ...(showVlan ? [{
      key: 'vlan' as const, label: '子网隔离 (VLAN)', icon: <Network className="w-3 h-3" />,
    }] : []),
    ...(showWifi ? [{
      key: 'wifi' as const, label: 'Wi-Fi 调优', icon: <Wifi className="w-3 h-3" />,
    }] : []),
    ...(showFirewall ? [{
      key: 'fw' as const, label: '防火墙加固', icon: <Flame className="w-3 h-3" />,
      status: status?.firewall ? {
        text: status.firewall.enabled ? '已加固' : '未开启',
        tone: (status.firewall.enabled ? 'ok' : 'neutral') as SubStatusTone,
      } : undefined,
    }] : []),
    ...(showNtp ? [{
      key: 'ntp' as const, label: '高精度授时 (NTP)', icon: <Clock className="w-3 h-3" />,
      status: status?.ntp ? {
        text: status.ntp.running ? '已启用' : status.ntp.enabled ? '待启动' : '未启用',
        tone: (status.ntp.running ? 'ok' : status.ntp.enabled ? 'warn' : 'neutral') as SubStatusTone,
        pulse: status.ntp.running,
      } : undefined,
    }] : []),
  ], [showVlan, showWifi, showFirewall, showNtp, status?.firewall, status?.ntp]);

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

  type AnySubView = GwView | MeshView | LanView;
  const activeSubItems: SubTabItem<AnySubView>[] =
    group === 'gw' ? gwItems : group === 'mesh' ? meshItems : lanItems;
  const activeSubValue: AnySubView =
    group === 'gw' ? gwView : group === 'mesh' ? meshView : effectiveLanView;
  const handleSubChange = (nextSub: AnySubView) => {
    if (group === 'gw') setGwView(nextSub as GwView);
    else if (group === 'mesh') setMeshView(nextSub as MeshView);
    else setLanView(nextSub as LanView);
    onSubChange?.(nextSub);
  };

  const showDoHAlert = !dohDismissed && (browserDoH?.status === 'detected' || browserDoH?.status === 'suspected');

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <DockedTwoTierTabs<NetGroup, AnySubView>
          primaryItems={tabItems}
          primaryValue={group}
          onPrimaryChange={handleGroupChange}
          subItems={activeSubItems}
          subValue={activeSubValue}
          onSubChange={handleSubChange}
        />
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
        gwView === 'gw'
          ? <GatewayModePage embedded status={status} busy={busy} privacyMask={privacyMask} onAction={onAction} onNavigate={onNavigate} onSaved={onRefreshStatus} />
          : gwView === 'modem'
            ? <ModemPage embedded busy={busy} privacyMask={privacyMask} />
            : <SqmManagerSection busy={busy} onRefreshStatus={onRefreshStatus} />
      )}

      {group === 'mesh' && (
        meshView === 'ts'
          ? <TailscalePage embedded status={status} busy={busy} privacyMask={privacyMask} onAction={onAction} onRefreshStatus={onRefreshStatus} />
          : <DomainHttpsHubSection busy={busy} privacyMask={privacyMask} showHttps={showHttps} onRefreshStatus={onRefreshStatus} />
      )}

      {group === 'lan' && lanItems.length > 0 && (
        <>
          {effectiveLanView === 'vlan' && showVlan && (
            <VlanManagerSection busy={busy} privacyMask={privacyMask} safeCommit={status?.safeCommit} onRefreshStatus={onRefreshStatus} onSafeCommitUpdated={onSafeCommitUpdated} />
          )}
          {effectiveLanView === 'wifi' && showWifi && (
            <WifiOptSection busy={busy} privacyMask={privacyMask} onRefreshStatus={onRefreshStatus} onSafeCommitUpdated={onSafeCommitUpdated} />
          )}
          {effectiveLanView === 'fw' && showFirewall && (
            <FirewallPanel embedded={lanItems.length > 1} status={status} busy={busy} privacyMask={privacyMask} onRefreshStatus={onRefreshStatus} />
          )}
          {effectiveLanView === 'ntp' && showNtp && (
            <NtpManagerSection busy={busy} privacyMask={privacyMask} onRefreshStatus={onRefreshStatus} />
          )}
        </>
      )}
    </div>
  );
};
