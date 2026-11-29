import React, { useEffect, useState } from 'react';
import {
  Activity, Box, CheckCircle2, Dog, Flame, Globe, QrCode, Share2, ShieldCheck, SlidersHorizontal, Stethoscope, XCircle, Zap,
} from 'lucide-react';
import { Badge, BadgeTone, Button, InfoBanner, KeyValueGrid, PageHeader, SectionCard } from '../../ui';
import { useAsyncAction } from '../../hooks';
import { clientApi } from '../api';
import { ClientHealthResponse, ClientStatusResponse, SbProxiesSnapshot } from '../types';
import { TrafficFlowCard } from '../components/TrafficFlowCard';
import { getEngineDisplayName, getStatusDNS } from './adguard/adguardHelpers';
import { DashIOSImportDrawer, DashLoadingState, DelegatedTopologyCard, HostMetricsStrip } from './dash/DashPanels';
import { DoctorDrawer } from './dash/DoctorDrawer';

interface KpiCardSpec {
  key: string; icon: React.ReactNode; iconBg: string; iconColor: string; tone: BadgeTone;
  dot?: boolean; pulse?: boolean; badgeText: string; title: string; subtitle: string; footer: React.ReactNode;
}

const getTailscaleBadge = (ts: ClientStatusResponse['tailscale']): { text: string; tone: 'ok' | 'warn' | 'neutral'; pulse?: boolean } =>
  !ts.installed ? { text: '未安装', tone: 'warn' } : !ts.running ? { text: '未运行', tone: 'neutral' }
    : ts.state === 'Running' ? { text: '已连接', tone: 'ok', pulse: true }
    : ts.state === 'NeedsLogin' || ts.state === 'NeedsMachineAuth' || ts.state === 'Starting' ? { text: '待认证', tone: 'warn' }
    : { text: ts.state || '运行中', tone: 'ok', pulse: true };

export const DashPage: React.FC<{
  status: ClientStatusResponse | null; statusLoading?: boolean; statusError?: string | null; busy: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
  onNavigate: (tab: string, sub?: string) => void; onRefreshStatus?: () => void;
}> = ({ status, statusLoading = false, statusError = null, busy, onAction, onNavigate, onRefreshStatus }) => {
  const { isKeyBusy, run } = useAsyncAction();
  const [health, setHealth] = useState<ClientHealthResponse | null>(null);
  const [doctorOpen, setDoctorOpen] = useState(false);
  const [iosOpen, setIosOpen] = useState(false), [iosUrl, setIosUrl] = useState(''), [iosImportUrl, setIosImportUrl] = useState('');
  const [proxySnap, setProxySnap] = useState<SbProxiesSnapshot | null>(null);

  const sbRunning = !!status?.singbox?.running;
  useEffect(() => {
    if (!sbRunning) { setProxySnap(null); return; }
    let cancelled = false;
    clientApi.getSbProxies().then((r) => { if (!cancelled) setProxySnap(r); }).catch(() => { if (!cancelled) setProxySnap(null); });
    return () => { cancelled = true; };
  }, [sbRunning, status]);

  const runHealthCheck = () => run('health', () => clientApi.getHealth(), {
    silentError: true,
    onSuccess: (res) => setHealth(res),
    onError: (err) => setHealth({ healthy: false, dnsOK: false, details: err instanceof Error ? err.message : '检测失败', checkTime: new Date().toLocaleTimeString() }),
  });

  const openIOSDrawer = () => {
    setIosOpen(true);
    void run('ios', () => clientApi.getIOSUrl(), {
      errorMessage: '获取移动端配置地址失败',
      onSuccess: (res) => { setIosUrl(res.url); setIosImportUrl(res.importUrl || `sing-box://import-remote-profile?url=${encodeURIComponent(res.url)}`); },
    });
  };

  if (!status) return <DashLoadingState loading={statusLoading} error={statusError} onRetry={onRefreshStatus} />;

  const { singbox: sb, daemon: dm, tailscale: ts, firewall: fw, host, config } = status;
  const dns = getStatusDNS(status), dnsInstalled = Boolean(dns?.installed);
  const dnsEngineLabel = getEngineDisplayName(dns?.activeEngine || dns?.recommendedEngine, dns?.activeEngineLabel);
  const subs = config?.subs || [], effectiveWorkMode = status.gateway?.effectiveWorkMode || (subs.length > 0 ? 'proxy' : 'audit');
  const isDelegatedMode = effectiveWorkMode === 'delegated', isAuditMode = effectiveWorkMode === 'audit';
  const dnsFallbackDoH = !dnsInstalled && Boolean(dns?.fallbackDoHActive ?? sb.running);
  const dnsLinked = Boolean(dns?.singboxLinked), dnsHealthy = dnsInstalled ? Boolean(dns?.dnsHealthy) : dnsFallbackDoH;
  const tsBadge = getTailscaleBadge(ts);

  const primaryExitText = isDelegatedMode ? (status.gateway?.sideRouterIP ? `托管路由 → ${status.gateway.sideRouterIP}` : '托管路由（待绑定 IP）')
    : isAuditMode ? (sb.running ? '直连审计中（免订阅）' : '审计内核未启动')
    : !sb.running ? 'sing-box 启动后可用'
    : proxySnap?.primaryNode ? `${proxySnap.primaryGroup || 'Proxy'} → ${proxySnap.primaryNode}${proxySnap.primaryDelay && proxySnap.primaryDelay > 0 ? ` (${proxySnap.primaryDelay}ms)` : ''}`
    : proxySnap?.error ? '节点状态暂不可用' : '读取中…';

  const kpiCards: KpiCardSpec[] = [
    {
      key: 'sb', icon: <Box className="w-4.5 h-4.5" />, iconBg: sb.running ? 'var(--status-ok-soft)' : 'var(--bg-surface-2)', iconColor: sb.running ? 'var(--status-ok)' : 'var(--text-secondary)',
      tone: sb.running ? 'ok' : isDelegatedMode || sb.installed ? 'neutral' : 'warn', dot: sb.running, pulse: sb.running,
      badgeText: sb.running ? (isAuditMode ? '审计运行中' : '运行中') : isDelegatedMode ? '托管省电中' : sb.installed ? '已停止' : '未安装',
      title: 'sing-box 内核', subtitle: `${sb.version ? `v${sb.version}` : '版本未知'} · ${sb.configExists ? '配置就绪' : '未生成配置'}`,
      footer: <>{sb.running ? <><Button size="xs" disabled={busy} onClick={() => onAction('sb-restart')}>重启</Button><Button size="xs" variant="danger" disabled={busy} onClick={() => onAction('sb-stop', {}, '确认停止 sing-box？这会中断当前代理连接。')}>停止</Button></> : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('sb-start')}>启动</Button>}<Button size="xs" variant="ghost" onClick={() => onNavigate('sb')}>管理</Button></>,
    },
    {
      key: 'dns', icon: <ShieldCheck className="w-4.5 h-4.5" />, iconBg: dnsHealthy ? (dnsInstalled ? 'var(--status-ok-soft)' : 'var(--accent-soft)') : 'var(--bg-surface-2)', iconColor: dnsHealthy ? (dnsInstalled ? 'var(--status-ok)' : 'var(--accent)') : 'var(--text-secondary)',
      tone: !dnsInstalled ? (dnsFallbackDoH ? 'accent' : 'neutral') : !dns?.dnsHealthy ? 'danger' : dnsLinked ? 'ok' : 'warn',
      dot: dnsHealthy, pulse: Boolean(dnsInstalled && dns?.dnsHealthy && dnsLinked),
      badgeText: !dnsInstalled ? (dnsFallbackDoH ? '内置 DoH 兜底' : '未安装') : !dns?.dnsHealthy ? '已停止' : dnsLinked ? '防劫持接管' : '待接管',
      title: '防劫持 DNS', subtitle: dnsInstalled ? `${dnsEngineLabel} · ${dns?.dnsAddr || '127.0.0.1:5353'}` : dnsFallbackDoH ? `内置 DoH 兜底 · 可安装 ${dnsEngineLabel}` : '未安装外部引擎 · 可选 SmartDNS / AdGuard',
      footer: <>{!dnsInstalled ? <Button size="xs" variant="primary" onClick={() => onNavigate('dns')}>安装引擎</Button> : dns?.dnsHealthy && dnsLinked ? <Button size="xs" disabled={busy} onClick={() => onAction('dns-restart')}>重启</Button> : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('dns-start')}>接管</Button>}<Button size="xs" variant="ghost" onClick={() => onNavigate('dns')}>管理</Button></>,
    },
    {
      key: 'dm', icon: <Dog className="w-4.5 h-4.5" />, iconBg: dm.running ? 'var(--accent-soft)' : 'var(--bg-surface-2)', iconColor: dm.running ? 'var(--accent)' : 'var(--text-secondary)',
      tone: !dm.running ? 'neutral' : (dm.activeFailoverCount || 0) > 0 || dm.versionMismatch ? 'warn' : 'ok', dot: dm.running,
      badgeText: !dm.running ? '未运行' : (dm.activeFailoverCount || 0) > 0 ? `${dm.activeFailoverCount} 组容灾中` : dm.versionMismatch ? '待重启升级' : '守护中',
      title: '看门狗守护', subtitle: dm.running ? `${typeof dm.totalGuards === 'number' && dm.totalGuards > 0 ? `守护 ${dm.enabledGuards ?? dm.totalGuards}/${dm.totalGuards} 项` : dm.failoverEnabled !== false ? '容灾已开启' : '容灾已关闭'} · 1h 重启 ${dm.restarts}/${dm.maxRestarts}` : '异常或断流时不会自动自愈切换',
      footer: <>{dm.running ? <><Button size="xs" disabled={busy} onClick={() => onAction('dm-restart')}>平滑重启</Button><Button size="xs" variant="danger" disabled={busy} onClick={() => onAction('dm-stop', {}, '确认停止看门狗守护进程？')}>停止</Button></> : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('dm-start')}>启动</Button>}<Button size="xs" variant="ghost" onClick={() => onNavigate('dm')}>策略</Button></>,
    },
    {
      key: 'ts', icon: <Share2 className="w-4.5 h-4.5" />, iconBg: ts.running ? 'var(--accent-soft)' : 'var(--bg-surface-2)', iconColor: ts.running ? 'var(--accent)' : 'var(--text-secondary)',
      tone: tsBadge.tone, dot: true, pulse: tsBadge.pulse, badgeText: tsBadge.text,
      title: 'Tailscale 组网', subtitle: `${ts.version ? `v${ts.version}` : ts.installed ? '已安装' : '未安装'}${ts.mode ? ` · ${ts.mode}` : ''}${ts.authKeySet ? ' · auth_key 就绪' : ''}`,
      footer: <>{ts.installed ? (ts.running ? <Button size="xs" variant="danger" disabled={busy} onClick={() => onAction('ts-stop', {}, '确认停止 Tailscale？若当前通过 Tailscale 远程访问控制台，停止后将立即断连。')}>停止</Button> : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('ts-start')}>启动</Button>) : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('ts-install')}>安装</Button>}<Button size="xs" variant="ghost" onClick={() => onNavigate('net', 'ts')}>配置</Button></>,
    },
    {
      key: 'fw', icon: <Flame className="w-4.5 h-4.5" />, iconBg: fw.enabled ? 'var(--status-ok-soft)' : 'var(--bg-surface-2)', iconColor: fw.enabled ? 'var(--status-ok)' : 'var(--text-secondary)',
      tone: !fw.supported ? 'warn' : fw.enabled ? 'ok' : 'neutral', dot: fw.enabled,
      badgeText: !fw.supported ? '不支持' : fw.enabled ? '已加固' : '未启用',
      title: '防火墙安全加固', subtitle: fw.supported ? 'nftables inet security 表保护' : '仅 Linux / OpenWrt 网关支持',
      footer: fw.supported ? (fw.enabled ? <Button size="xs" variant="danger" disabled={busy} onClick={() => onAction('fw-disable', {}, '确认禁用并移除防火墙加固规则？')}>禁用规则</Button> : <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('fw-enable')}>启用加固</Button>) : <Button size="xs" variant="ghost" onClick={() => onNavigate('fw')}>详情</Button>,
    },
  ];

  return (
    <div className="space-y-5">
      <PageHeader title="系统总览" description={`${host.hostname || 'singctl'} · ${host.os}/${host.arch}${host.openwrt ? ' (OpenWrt)' : ''} · ${host.lanIP || '127.0.0.1'}`}
        badge={
          <button type="button" onClick={() => onNavigate('net', 'gw')} title="点击前往「网关模式」切换工作模式" className="cursor-pointer transition-opacity hover:opacity-85">
            <Badge tone={isDelegatedMode || sb.running ? 'ok' : isAuditMode ? 'warn' : 'danger'} dot pulse={sb.running}>
              {isDelegatedMode ? '网关：旁路由托管' : isAuditMode ? (sb.running ? '网关：审计模式' : '审计内核已停止') : sb.running ? '网关：代理模式' : '代理内核已停止'}
            </Badge>
          </button>
        }
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => setDoctorOpen(true)} icon={<Stethoscope className="w-3.5 h-3.5 text-emerald-400" />}>一键深度体检</Button>
            <Button variant="secondary" size="sm" loading={isKeyBusy('health')} onClick={() => void runHealthCheck()} icon={<Activity className="w-3.5 h-3.5" />}>健康检测</Button>
            <Button variant="primary" size="sm" onClick={openIOSDrawer} icon={<QrCode className="w-3.5 h-3.5" />}>移动端扫描导入</Button>
          </>
        } />

      <HostMetricsStrip telemetry={host.telemetry} />
      <DelegatedTopologyCard status={status} onNavigate={onNavigate} />

      {health && (
        <InfoBanner tone={health.healthy ? 'ok' : 'danger'} icon={health.healthy ? <CheckCircle2 className="w-5 h-5" /> : <XCircle className="w-5 h-5" />}
          title={health.healthy ? '网关连通性与内部 DNS 解析健康' : '检测到网络或 DNS 异常'}>
          <div className="break-words">{health.details || health.failedReason}</div>
          <div className="text-[11px] font-mono text-muted mt-1 tnum">检测时间：{health.checkTime}</div>
        </InfoBanner>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-4">
        {kpiCards.map((c) => (
          <div key={c.key} className="console-card rounded-2xl p-4 flex flex-col justify-between gap-4">
            <div className="flex items-start justify-between gap-2"><div className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0" style={{ backgroundColor: c.iconBg, color: c.iconColor }}>{c.icon}</div><Badge tone={c.tone} dot={c.dot} pulse={c.pulse}>{c.badgeText}</Badge></div>
            <div><div className="text-sm font-semibold text-primary">{c.title}</div><div className="text-xs text-secondary mt-1 tnum truncate" title={c.subtitle}>{c.subtitle}</div></div>
            <div className="flex items-center gap-2 flex-wrap pt-1 border-t border-subtle">{c.footer}</div>
          </div>
        ))}
      </div>

      {!isDelegatedMode && <TrafficFlowCard status={status} proxySnap={proxySnap} health={health} onNavigate={onNavigate} />}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="主机与网关环境" icon={<Globe className="w-4 h-4" />}
          actions={<div className="flex items-center gap-1.5"><Button size="xs" variant="secondary" onClick={() => onNavigate('net', 'gw')}>切换网关模式</Button>{sb.running && !isAuditMode && <Button size="xs" onClick={() => onNavigate('sb', 'nodes')} icon={<SlidersHorizontal className="w-3 h-3" />}>选择节点</Button>}</div>}>
          <KeyValueGrid cols={1} compact items={[
            { label: '主机名称', value: host.hostname || '-', mono: true },
            { label: '网关模式', value: isDelegatedMode ? '托管路由' : isAuditMode ? '审计模式' : '代理模式', mono: true },
            { label: '运行架构', value: `${host.os} / ${host.arch}${host.openwrt ? ' · OpenWrt' : ''}`, mono: true },
            { label: '局域网 IP', value: host.lanIP || '-', mono: true },
            { label: 'SingCtl 版本', value: `v${String(status.singctlVersion || 'dev').replace(/^v/, '')}`, mono: true },
            { label: '当前主出口', value: primaryExitText, mono: true },
          ]} />
        </SectionCard>

        <SectionCard title="订阅配置摘要" icon={<Zap className="w-4 h-4" />} subtitle={config?.path || ''} actions={<Button size="xs" onClick={() => onNavigate('sb', 'subs')}>编辑订阅</Button>}>
          {config?.error ? <div className="text-xs text-red-400 py-4">{config.error}</div>
            : subs.length === 0 ? <div className="py-6 text-center space-y-2"><p className="text-xs text-muted">尚未配置任何机场订阅</p><Button size="xs" variant="primary" onClick={() => onNavigate('sb', 'subs')}>去添加订阅</Button></div>
            : <div className="divide-y divide-[var(--border-subtle)] text-xs sm:text-sm">{subs.map((sub, i) => <div key={i} className="flex items-center justify-between gap-4 py-2.5"><span className="font-medium text-primary truncate">{sub.name || `订阅 ${i + 1}`}</span><span className="font-mono text-secondary truncate">{sub.urlHint || '-'}</span></div>)}</div>}
          <div className="mt-3 pt-3 border-t border-subtle flex items-center justify-between gap-2 flex-wrap"><span className="text-xs text-muted">快速重建分流配置并热加载</span><Button size="xs" variant="secondary" disabled={busy} onClick={() => onAction('sb-gen')}>从订阅重新生成配置</Button></div>
        </SectionCard>
      </div>

      <DashIOSImportDrawer open={iosOpen} loading={isKeyBusy('ios')} iosUrl={iosUrl} iosImportUrl={iosImportUrl} onClose={() => setIosOpen(false)} />
      <DoctorDrawer open={doctorOpen} onClose={() => setDoctorOpen(false)} onFixed={onRefreshStatus} />
    </div>
  );
};
