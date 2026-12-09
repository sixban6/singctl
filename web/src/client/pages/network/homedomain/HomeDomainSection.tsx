import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, BookOpen, CheckCircle2, Copy, ExternalLink, Globe, Laptop,
  Pencil, Plus, Radio, RefreshCw, Router, Share2, ShieldCheck, Sparkles, Terminal, Trash2, XCircle, Zap,
} from 'lucide-react';
import {
  Badge, Button, CardSkeleton, ConfirmDialog, CopyButton, ErrorRetryBanner,
  InfoBanner, SectionCard, SegmentedTabs, SlideDrawer, ToggleRow, useToast,
} from '../../../../ui';
import { useAsyncAction, useCachedQuery } from '../../../../hooks';
import { maskFullIP, maskSensitiveText } from '../../../../lib/privacyMask';
import { clientApi } from '../../../api';
import { copyPlainText } from '../../../lib/leakProbes';
import { HomeDomainDeviceUpsertPayload, HomeDomainDeviceView, HomeDomainOverviewResponse, HomeDomainService, HomeDomainVerifyReport } from '../../../types';
import { DeviceEditDrawer, DeviceEditInitial } from './DeviceEditDrawer';

const HOME_DOMAIN_CACHE_KEY = 'client:homedomain:overview';

const SUFFIX_OPTIONS = [
  { value: 'home', label: '.home（默认推荐 · 最短顺手）' },
  { value: 'home.arpa', label: '.home.arpa（RFC 8375 标准）' },
  { value: 'lan', label: '.lan（传统局域网）' },
];

const SplitDNSGuideDrawer: React.FC<{
  open: boolean; data: HomeDomainOverviewResponse | null; privacyMask: boolean; verifying: boolean;
  verifyReport: HomeDomainVerifyReport | null; onClose: () => void; onRunVerify: () => void;
}> = ({ open, data, privacyMask, verifying, verifyReport, onClose, onRunVerify }) => {
  const guide = data?.splitDnsGuide, nsIP = guide?.nameserverIp || '', suffix = guide?.domain || data?.suffix || 'home';
  return (
    <SlideDrawer open={open} onClose={onClose} size="lg" title="Tailscale Split-DNS 15 秒接入向导"
      subtitle="在 Tailscale 网页后台配置 1 次即可终身有效：后续在 SingCtl 任意增删设备，手机/电脑在外地全部自动生效"
      footer={<div className="flex flex-wrap items-center justify-between gap-2 w-full"><Button size="sm" variant="secondary" loading={verifying} icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={onRunVerify}>立即执行四项端到端自检</Button><Button size="sm" variant="primary" onClick={onClose}>我明白了</Button></div>}>
      <div className="space-y-4 text-xs">
        <InfoBanner tone="ok" icon={<ShieldCheck className="w-4 h-4 text-emerald-400" />} title={`原理简述：为什么外网咖啡馆也能解析 .${suffix}？`}>
          你在外面使用 5G 或咖啡馆 Wi-Fi 时，手机默认向运营商 DNS 查询。设置 Split-DNS 后，Tailscale 只会把 <code className="font-mono text-emerald-300">*.{suffix}</code> 查询通过加密隧道发给家里这台路由器（<code className="font-mono text-emerald-300">{nsIP ? `${maskFullIP(nsIP, privacyMask)}:53` : 'Tailscale IP:53'}</code>），其余所有公网访问保持原样不受影响；SingCtl 内置应答器仅放行 Tailscale 虚拟网段且零公网递归，无任何暴露风险。
        </InfoBanner>
        <div className="rounded-xl border border-subtle bg-surface2/50 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-sm text-primary">一次性配置步骤（约 15 秒）</span>
            <a href={guide?.adminDnsUrl || 'https://login.tailscale.com/admin/dns'} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300 font-medium"><span>打开 Tailscale DNS 后台</span><ExternalLink className="w-3.5 h-3.5" /></a>
          </div>
          <ol className="space-y-2.5 text-secondary list-decimal list-inside leading-relaxed">
            <li>登录 <strong className="text-primary">Tailscale Admin Console → DNS → Nameservers</strong>，点击 <code className="font-mono text-primary">Add nameserver → Custom...</code></li>
            <li>在 <strong className="text-primary">Nameserver</strong> 输入框填入本路由器的 Tailscale 专属 IP：
              <div className="mt-1.5 flex items-center gap-2 pl-4">
                <code className="flex-1 px-3 py-1.5 rounded-lg bg-surface1 border border-subtle font-mono text-sky-300">{nsIP ? maskFullIP(nsIP, privacyMask) : '（未检测到 Tailscale IP，请先启动 Tailscale 组网）'}</code>
                {nsIP && !privacyMask && <CopyButton text={nsIP} label="复制 IP" toastMsg="已复制 Tailscale Nameserver IP" copyFn={copyPlainText} />}
              </div>
            </li>
            <li>打开下方的 <strong className="text-primary">Restrict to domain (Split DNS)</strong> 开关，并在 <strong className="text-primary">Domain</strong> 框填入：
              <div className="mt-1.5 flex items-center gap-2 pl-4">
                <code className="flex-1 px-3 py-1.5 rounded-lg bg-surface1 border border-subtle font-mono text-emerald-300">{suffix}</code>
                <CopyButton text={suffix} label="复制后缀" toastMsg="已复制 Split-DNS 后缀" copyFn={copyPlainText} />
              </div>
            </li>
            <li>点击 <strong className="text-primary">Save</strong> 保存即可！无需保存高权限 API Key、永不过期。</li>
          </ol>
        </div>
        <div className="rounded-xl border border-subtle bg-surface2/40 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="font-semibold text-sm text-primary">四项端到端实测体检</div>
            {verifyReport && <Badge tone={verifyReport.overallOk ? 'ok' : 'warn'}>{verifyReport.overallOk ? '核心链路全部正常' : '发现待处理项'}</Badge>}
          </div>
          {!verifyReport ? <div className="text-muted py-3 text-center">点击左下角「立即执行四项端到端自检」，同步实测本地防劫持 DNS、OpenWrt Rebind 放行、Tailscale :53 应答器与外网可达性</div> : (
            <div className="space-y-2">
              {verifyReport.checks.map((c) => {
                const Icon = c.status === 'pass' ? CheckCircle2 : c.status === 'warn' ? AlertTriangle : XCircle;
                const cls = c.status === 'pass' ? 'text-emerald-400 border-emerald-500/25 bg-emerald-500/10' : c.status === 'warn' ? 'text-amber-300 border-amber-500/25 bg-amber-500/10' : 'text-rose-300 border-rose-500/30 bg-rose-500/10';
                return (
                  <div key={c.id} className={`rounded-xl border p-3 space-y-1 ${cls}`}>
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-semibold flex items-center gap-1.5"><Icon className="w-4 h-4 shrink-0" /><span>{c.title}</span></div>
                      {typeof c.rttMs === 'number' && c.rttMs >= 0 && c.status === 'pass' && <span className="font-mono text-[11px] opacity-85">{c.rttMs} ms</span>}
                    </div>
                    <div className="text-[11px] opacity-90 font-mono break-all">{privacyMask ? c.detail.replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '•••.•••.•••.•••') : c.detail}</div>
                    {c.fixHint && <div className="text-[11px] opacity-85 pt-0.5">建议：{c.fixHint}</div>}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </SlideDrawer>
  );
};

export const HomeDomainSection: React.FC<{
  busy?: boolean;
  privacyMask?: boolean;
  embedded?: boolean;
  syncVersion?: number;
  onRefreshStatus?: () => void;
  onDomainChanged?: () => void;
}> = ({
  busy = false, privacyMask = false, embedded = false, syncVersion = 0, onRefreshStatus, onDomainChanged,
}) => {
  const { success, toast } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const { data, loading, refreshing, error, setData, refetch } = useCachedQuery<HomeDomainOverviewResponse>(
    HOME_DOMAIN_CACHE_KEY,
    () => clientApi.getHomeDomain(),
  );
  const [discoverTab, setDiscoverTab] = useState<'lan' | 'ts'>('lan');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerInit, setDrawerInit] = useState<DeviceEditInitial | null>(null);
  const [guideOpen, setGuideOpen] = useState(false);
  const [verifyReport, setVerifyReport] = useState<HomeDomainVerifyReport | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<HomeDomainDeviceView | null>(null);
  const lastSyncRef = useRef(syncVersion);
  const saving = isKeyBusy('save'), verifying = isKeyBusy('verify');

  useEffect(() => {
    if (syncVersion !== lastSyncRef.current) {
      lastSyncRef.current = syncVersion;
      void refetch(true);
    }
  }, [syncVersion, refetch]);

  const suffix = data?.suffix || 'home';
  const selfAlreadyNamed = useMemo(() => {
    if (!data?.self) return true;
    const selfIPs = new Set([data.self.lanIp, data.self.tailscaleIp].filter(Boolean));
    return data.devices.some((d) => selfIPs.has(d.ip) || d.source === 'self');
  }, [data]);

  const handleSaveSettings = (patch: { enabled?: boolean; suffix?: string; tailscaleDns?: boolean; followDhcp?: boolean }) => {
    if (!data) return;
    void run('save', () => clientApi.saveHomeDomainSettings({
      enabled: patch.enabled ?? data.enabled, suffix: patch.suffix ?? data.suffix,
      tailscaleDns: patch.tailscaleDns ?? data.tailscaleDns, followDhcp: patch.followDhcp ?? data.followDhcp,
    }), {
      successMessage: '本地域名设置已保存并同步生效',
      errorMessage: '保存设置失败',
      onSuccess: (next) => { setData(next); onRefreshStatus?.(); onDomainChanged?.(); },
    });
  };

  const handleUpsertDevice = async (payload: HomeDomainDeviceUpsertPayload) => Boolean(await run('save', () => clientApi.upsertHomeDomainDevice(payload), {
    successMessage: (res) => `已同步 ${payload.alias}.${res.suffix} → ${privacyMask ? '•••' : payload.ip}`,
    errorMessage: '保存设备失败',
    onSuccess: (res) => { setData(res); onRefreshStatus?.(); onDomainChanged?.(); },
  }));

  const handleRunVerify = () => {
    setGuideOpen(true);
    void run('verify', () => clientApi.verifyHomeDomain(), {
      errorMessage: '端到端自检失败',
      onSuccess: (rep) => { setVerifyReport(rep); if (rep.overallOk) success('四项端到端本地域名自检全部通过'); else toast('端到端自检发现待处理项，请查看抽屉详情', 'warn'); },
    });
  };

  const openDrawer = (init: DeviceEditInitial) => { setDrawerInit(init); setDrawerOpen(true); };
  const responderBadge = useMemo(() => {
    if (!data) return <Badge tone="neutral">加载中</Badge>;
    if (!data.enabled) return <Badge tone="neutral">已暂停</Badge>;
    if (!data.tailscaleDns) return <Badge tone="neutral">仅局域网模式</Badge>;
    if (data.responder?.running) return <Badge tone="ok" dot pulse>Split-DNS 运行中 ({maskFullIP(data.responder.listenAddr || '', privacyMask)})</Badge>;
    return data.devices.length === 0 ? <Badge tone="accent">添加首台设备后自动拉起</Badge> : <Badge tone="warn">等待 Tailscale 虚拟网口就绪</Badge>;
  }, [data, privacyMask]);

  const renderServiceButton = (fqdn: string, svc: HomeDomainService, idx: number) => {
    const scheme = (svc.scheme || 'http').toLowerCase();
    if (scheme === 'ssh') {
      const sshCmd = `ssh root@${fqdn}${svc.port && svc.port !== 22 ? ` -p ${svc.port}` : ''}`;
      return (
        <button key={idx} type="button" onClick={() => void copyPlainText(sshCmd).then(() => success('已复制 SSH 命令'), () => toast('复制失败，请手动选中复制', 'warn'))} title={`复制命令：${sshCmd}`}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-surface2 hover:bg-surface3 border border-subtle text-secondary hover:text-primary transition-colors cursor-pointer">
          <Terminal className="w-3 h-3 text-emerald-400" /><span>{svc.label || 'SSH'}</span>
        </button>
      );
    }
    const portSuffix = svc.port && svc.port !== (scheme === 'https' ? 443 : 80) ? `:${svc.port}` : '';
    const href = `${scheme}://${fqdn}${portSuffix}`;
    return <a key={idx} href={href} target="_blank" rel="noreferrer" title={`打开 ${href}`} className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/25 text-sky-300 transition-colors"><span>{svc.label || `${scheme.toUpperCase()}${portSuffix}`}</span><ExternalLink className="w-2.5 h-2.5" /></a>;
  };

  if (loading && !data) {
    return (
      <div className="space-y-4">
        <CardSkeleton rows={3} />
        <CardSkeleton rows={3} />
      </div>
    );
  }

  if (error && !data) {
    return (
      <SectionCard title={embedded ? '局域网域名与设备名册' : '本地域名与跨 Tailscale 命名中心'} icon={<Globe className="w-4 h-4" />}>
        <ErrorRetryBanner error={error} label="加载本地域名配置失败" onRetry={() => void refetch(false)} />
      </SectionCard>
    );
  }

  return (
    <div className="space-y-4">
      <SectionCard
        title={embedded ? '局域网域名与 Split-DNS 设置' : '本地域名与跨 Tailscale 命名中心'}
        icon={<Globe className="w-4 h-4" />}
        subtitle="给家里路由器、NAS 与电脑起个好记的短名字（如 router.home / nas.home），在家与咖啡馆直连告别背 IP"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="xs" variant="secondary" loading={verifying} icon={<Zap className="w-3.5 h-3.5" />} onClick={handleRunVerify}>四项自检</Button>
            <Button size="xs" variant="secondary" icon={<BookOpen className="w-3.5 h-3.5" />} onClick={() => setGuideOpen(true)}>Tailscale 15秒向导</Button>
            <Button size="xs" variant="ghost" loading={refreshing} icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={() => void refetch(false)}>刷新</Button>
          </div>
        }>
        <div className="space-y-4">
          {error && <ErrorRetryBanner error={error} label="刷新本地域名状态失败" onRetry={() => void refetch(false)} />}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge tone={data?.dnsHealthy ? 'ok' : 'warn'} dot>本地引擎：{data?.dnsEngineLabel || '加载中'}</Badge>
            {responderBadge}
            {data?.self?.tailscaleIp && <Badge tone="neutral" className="font-mono">Split-DNS NS: {maskFullIP(data.self.tailscaleIp, privacyMask)}</Badge>}
            {(data?.responder?.queryCount || 0) > 0 && <Badge tone="neutral" className="font-mono">外网已应答 {data?.responder.queryCount} 次</Badge>}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs pt-1">
            <label className="block space-y-1">
              <span className="text-secondary">统一本地域名后缀</span>
              <select value={suffix} disabled={saving || busy || !data} onChange={(e) => handleSaveSettings({ suffix: e.target.value })} className="w-full h-9 px-3 rounded-xl bg-surface1 border border-subtle text-primary font-mono focus:outline-none focus:border-strong">
                {SUFFIX_OPTIONS.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
              </select>
            </label>
            <ToggleRow title="Tailscale Split-DNS 应答器" description="仅监听 Tailscale IP:53，零开放递归" tone="sky" checked={Boolean(data?.tailscaleDns ?? true)} disabled={saving || busy || !data} onChange={(v) => handleSaveSettings({ tailscaleDns: v })} />
            <ToggleRow title="MAC 自动跟随 DHCP 换 IP" description="设备续租换 IP 后自动更新域名解析" tone="sky" checked={Boolean(data?.followDhcp ?? true)} disabled={saving || busy || !data} onChange={(v) => handleSaveSettings({ followDhcp: v })} />
          </div>
          {!selfAlreadyNamed && data?.self && (data.self.lanIp || data.self.tailscaleIp) && (
            <InfoBanner tone="accent" icon={<Router className="w-4 h-4 text-sky-400" />}
              actions={<Button size="xs" variant="primary" icon={<Plus className="w-3 h-3" />} onClick={() => openDrawer({ alias: data.self!.suggestedAlias || 'router', displayName: `主路由 (${data.self!.hostname || '本机'})`, ip: data.self!.lanIp || data.self!.tailscaleIp || '', source: 'self', services: [{ label: 'SingCtl WebUI', scheme: 'http', port: 8090 }, { label: 'SSH', scheme: 'ssh', port: 22 }] })}>一键为本机命名</Button>}>
              建议先把本机路由器命名为 <code className="font-mono text-sky-300 font-semibold">{data.self.suggestedAlias}.{suffix}</code>（{maskFullIP(data.self.lanIp || data.self.tailscaleIp || '', privacyMask)}），以后直接浏览器输入它打开 SingCtl 面板！
            </InfoBanner>
          )}
        </div>
      </SectionCard>

      <SectionCard title={`已命名设备名册 (${data?.devices.length || 0})`} icon={<Radio className="w-4 h-4" />}
        subtitle="所有设备均自动同步至 AdGuard / SmartDNS 重写、sing-box 本地直连与流量审计友好昵称"
        actions={<Button size="xs" variant="primary" icon={<Plus className="w-3.5 h-3.5" />} disabled={saving || busy} onClick={() => openDrawer({ alias: '', ip: '', source: 'manual' })}>手动添加设备</Button>}>
        {!data?.devices.length ? (
          <div className="py-8 text-center text-xs text-muted space-y-2"><div>暂未添加任何命名设备</div><div>点击上方「一键为本机命名」或直接在下方「发现的设备」中点一下「+ 命名」即可 3 秒生效</div></div>
        ) : (
          <div className="divide-y divide-[var(--border-subtle)]">
            {data.devices.map((dev) => {
              const reachOk = dev.reachability.status === 'tailscale' || dev.reachability.status === 'subnet';
              return (
                <div key={dev.alias} className="py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${dev.online ? 'bg-emerald-400' : 'bg-slate-500'}`} title={dev.online ? '在线' : '离线或休眠'} />
                      <span className="font-semibold text-sm text-primary">{dev.displayName || dev.alias}</span>
                      <button type="button" onClick={() => void copyPlainText(dev.fqdn).then(() => success('已复制本地域名'), () => toast('复制失败', 'warn'))} title="点击复制完整域名"
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-sky-500/12 hover:bg-sky-500/20 border border-sky-500/25 font-mono text-xs text-sky-300 cursor-pointer transition-colors">
                        <span>{dev.fqdn}</span><Copy className="w-3 h-3 opacity-80" />
                      </button>
                      {dev.wildcard && <Badge tone="accent" className="font-mono"><Sparkles className="w-2.5 h-2.5 inline mr-0.5" />*.{dev.fqdn}</Badge>}
                      <Badge tone={reachOk ? 'ok' : 'warn'}>{dev.reachability.status === 'lan_only' ? <AlertTriangle className="w-2.5 h-2.5 inline mr-1" /> : <CheckCircle2 className="w-2.5 h-2.5 inline mr-1" />}{dev.reachability.label}</Badge>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-muted">
                      <span>IP: {maskFullIP(dev.ip, privacyMask)}</span>
                      {dev.mac && <span>MAC: {maskSensitiveText(dev.mac, privacyMask, '••:••:••:••:••:••')}</span>}
                      {dev.services?.length ? <span className="inline-flex flex-wrap items-center gap-1.5">{dev.services.map((svc, i) => renderServiceButton(dev.fqdn, svc, i))}</span> : null}
                    </div>
                    {dev.reachability.status === 'lan_only' && dev.reachability.suggestedTailscaleIp && (
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-amber-300/95 pt-0.5">
                        <span>{dev.reachability.hint}</span>
                        <Button size="xs" variant="secondary" disabled={saving || busy} onClick={() => void handleUpsertDevice({ originalAlias: dev.alias, alias: dev.alias, displayName: dev.displayName, ip: dev.reachability.suggestedTailscaleIp || dev.ip, mac: dev.mac, source: 'tailscale', wildcard: dev.wildcard, services: dev.services, note: dev.note })}>
                          一键改用 Tailscale IP ({maskFullIP(dev.reachability.suggestedTailscaleIp, privacyMask)})
                        </Button>
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <Button size="xs" variant="ghost" disabled={saving || busy} icon={<Pencil className="w-3.5 h-3.5" />} onClick={() => openDrawer({ originalAlias: dev.alias, alias: dev.alias, displayName: dev.displayName, ip: dev.ip, mac: dev.mac, source: dev.source, wildcard: dev.wildcard, services: dev.services, note: dev.note })}>编辑</Button>
                    <Button size="xs" variant="ghost" disabled={saving || busy} icon={<Trash2 className="w-3.5 h-3.5 text-rose-400" />} onClick={() => setDeleteTarget(dev)} />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </SectionCard>

      <SectionCard title="发现的未命名设备（点一下直接命名）" icon={<Laptop className="w-4 h-4" />}
        subtitle="自动聚合本机局域网 DHCP/ARP 终端与同组网 Tailscale 节点，免去手动查 IP 与 MAC"
        actions={<SegmentedTabs<'lan' | 'ts'> value={discoverTab} onChange={setDiscoverTab} items={[{ key: 'lan', label: `局域网终端 (${data?.discoveredLan.length || 0})` }, { key: 'ts', label: `Tailscale 节点 (${data?.discoveredTailscale.length || 0})`, icon: <Share2 className="w-3 h-3" /> }]} />}>
        {discoverTab === 'lan' ? (!data?.discoveredLan.length ? <div className="py-6 text-center text-xs text-muted">当前没有待命名的局域网在线设备</div> : (
          <div className="divide-y divide-[var(--border-subtle)] text-xs max-h-80 overflow-y-auto pr-1">
            {data.discoveredLan.map((d) => (
              <div key={`${d.ip}-${d.mac}`} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center gap-2"><span className={`w-2 h-2 rounded-full shrink-0 ${d.online ? 'bg-emerald-400' : 'bg-slate-500'}`} /><span className="font-medium text-primary truncate">{d.hostname || maskFullIP(d.ip, privacyMask)}</span>{d.suggestedAlias && <Badge tone="neutral" className="font-mono">建议: {d.suggestedAlias}.{suffix}</Badge>}</div>
                  <div className="font-mono text-[11px] text-muted">{maskFullIP(d.ip, privacyMask)}{d.mac ? ` · ${maskSensitiveText(d.mac, privacyMask, '••:••:••:••:••:••')}` : ''}{d.interface ? ` · ${d.interface}` : ''}</div>
                </div>
                <Button size="xs" variant="secondary" icon={<Plus className="w-3 h-3" />} onClick={() => openDrawer({ alias: d.suggestedAlias || '', displayName: d.hostname || '', ip: d.ip, mac: d.mac || '', source: 'lan' })}>设昵称</Button>
              </div>
            ))}
          </div>
        )) : !data?.discoveredTailscale.length ? <div className="py-6 text-center text-xs text-muted">未发现其他待命名的 Tailscale 节点（如已全部命名或 Tailscale 未登录）</div> : (
          <div className="divide-y divide-[var(--border-subtle)] text-xs max-h-80 overflow-y-auto pr-1">
            {data.discoveredTailscale.map((p) => (
              <div key={p.tailscaleIp} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2"><span className={`w-2 h-2 rounded-full shrink-0 ${p.online ? 'bg-emerald-400' : 'bg-slate-500'}`} /><span className="font-medium text-primary">{p.hostname}</span>{p.os && <Badge tone="neutral">{p.os}</Badge>}{p.suggestedAlias && <Badge tone="accent" className="font-mono">建议: {p.suggestedAlias}.{suffix}</Badge>}</div>
                  <div className="font-mono text-[11px] text-muted">Tailscale IP: {maskFullIP(p.tailscaleIp, privacyMask)}{p.subnets?.length ? ` · 广播: ${privacyMask ? '•••' : p.subnets.join(', ')}` : ''}</div>
                </div>
                <Button size="xs" variant="secondary" icon={<Plus className="w-3 h-3" />} onClick={() => openDrawer({ alias: p.suggestedAlias || '', displayName: p.hostname, ip: p.tailscaleIp, source: 'tailscale', services: p.os?.toLowerCase() === 'linux' ? [{ label: 'SingCtl WebUI', scheme: 'http', port: 8090 }, { label: 'SSH', scheme: 'ssh', port: 22 }] : [] })}>一键导入</Button>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <DeviceEditDrawer open={drawerOpen} suffix={suffix} saving={saving} initial={drawerInit} onClose={() => setDrawerOpen(false)} onSubmit={handleUpsertDevice} />
      <SplitDNSGuideDrawer open={guideOpen} data={data} privacyMask={privacyMask} verifying={verifying} verifyReport={verifyReport} onClose={() => setGuideOpen(false)} onRunVerify={handleRunVerify} />
      <ConfirmDialog open={Boolean(deleteTarget)} title={`移除本地域名 ${deleteTarget?.fqdn || ''}？`}
        description="移除后将自动清理本地防劫持 DNS 重写与 Tailscale Split-DNS 应答记录，不影响该设备的正常上网。"
        confirmText="确认移除" danger loading={saving} onCancel={() => setDeleteTarget(null)}
        onConfirm={() => { if (!deleteTarget) return; const t = deleteTarget; void run('save', () => clientApi.deleteHomeDomainDevice(t.alias), { successMessage: `已移除 ${t.fqdn}`, errorMessage: '删除设备失败', onSuccess: (next) => { setData(next); setDeleteTarget(null); onRefreshStatus?.(); onDomainChanged?.(); } }); }} />
    </div>
  );
};
