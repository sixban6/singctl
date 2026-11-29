import React, { useMemo, useState } from 'react';
import { Check, Copy, Globe, Monitor, Radar, RefreshCw, Router, Wifi } from 'lucide-react';
import { Badge, Button, DataColumn, DataTable, useToast } from '../../../ui';
import { maskFullIP, redactInlineSensitive } from '../../../lib/privacyMask';
import { copyPlainText, countryFlag, detectBrowserDoHGuide } from '../../lib/leakProbes';
import { BrowserDoHCheckResponse, DNSLeakReport } from '../../types';
import { formatGeoLine, MergedDNSRow, PanoramicAnalysis, PanoramicSuiteState } from './dnsLeakEngine';

const DOH_STATUS_META: Record<string, { tone: 'ok' | 'warn' | 'danger' | 'neutral'; label: string; box: string }> = {
  detected: { tone: 'danger', label: '检测到安全 DNS 绕过', box: 'border-rose-500/40 bg-rose-500/10 text-rose-100' },
  suspected: { tone: 'warn', label: '疑似启用外部安全 DNS', box: 'border-amber-500/35 bg-amber-500/10 text-amber-100' },
  clean: { tone: 'ok', label: '正常 · 走网关统一解析', box: 'border-subtle bg-surface2/55 text-secondary' },
};

export const BrowserDoHCheckBanner: React.FC<{
  browserDoH: BrowserDoHCheckResponse | null; checkingDoH: boolean; running: boolean; hideIP: boolean; onRecheck: () => void;
}> = ({ browserDoH, checkingDoH, running, hideIP, onRecheck }) => {
  const { success, toast } = useToast();
  const [copiedGuideUrl, setCopiedGuideUrl] = useState(false);
  const dohGuide = useMemo(() => detectBrowserDoHGuide(), []);
  const dohRisk = browserDoH?.status === 'detected' || browserDoH?.status === 'suspected';
  const meta = browserDoH ? DOH_STATUS_META[browserDoH.status] : undefined;
  const dohBadgeLabel = !browserDoH ? (checkingDoH ? '检测中…' : '待检测')
    : meta?.label || (browserDoH.status === 'skipped_remote' ? (browserDoH.viaTailscale ? '远程隧道访问已跳过' : '非局域网直连已跳过') : '暂不可用');

  const handleCopyDoHGuideUrl = async () => {
    try { await copyPlainText(dohGuide.settingsUrl); setCopiedGuideUrl(true); success(`已复制 ${dohGuide.browserName} 安全 DNS 设置地址`); window.setTimeout(() => setCopiedGuideUrl(false), 2000); }
    catch { toast('复制失败，请手动复制设置页地址', 'warn'); }
  };

  return (
    <div className={`rounded-xl border px-3.5 py-2.5 text-xs space-y-2 ${meta?.box || 'border-subtle bg-surface2/55 text-secondary'}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Monitor className="w-3.5 h-3.5 text-sky-400 shrink-0" />
          <span className="font-semibold text-primary">浏览器安全 DNS (DoH) 绕过检测</span>
          <Badge tone={meta?.tone || 'neutral'}>{dohBadgeLabel}</Badge>
          {browserDoH?.detectedProvider && dohRisk && <Badge tone="danger">{browserDoH.detectedProvider}</Badge>}
        </div>
        <Button size="xs" variant="ghost" loading={checkingDoH} disabled={running} icon={<RefreshCw className="w-3 h-3" />} onClick={onRecheck}>{browserDoH ? '重新检测 DoH' : '检测浏览器 DoH'}</Button>
      </div>
      {browserDoH && (
        <div className="space-y-1.5 text-[11px] leading-relaxed">
          <div className="text-primary/90">{redactInlineSensitive(browserDoH.summary, hideIP)}</div>
          <div className="flex flex-wrap gap-x-4 gap-y-0.5 text-muted font-mono">
            {browserDoH.clientIp && <span>本机终端: {maskFullIP(browserDoH.clientIp, hideIP)}</span>}
            {browserDoH.gatewayResolver && <span>网关解析: {hideIP ? '•••••••• (已遮挡)' : `${browserDoH.gatewayResolver.isp || '-'} (${browserDoH.gatewayResolver.ip || '-'})`}</span>}
            {browserDoH.browserResolvers && browserDoH.browserResolvers.length > 0 && <span>浏览器解析: {hideIP ? '•••••••• (已遮挡)' : browserDoH.browserResolvers.map((r) => `${r.isp || '-'}${r.dnsIp ? ` (${r.dnsIp})` : ''}`).join(', ')}</span>}
          </div>
          {browserDoH.signals && browserDoH.signals.length > 0 && <ul className="list-disc pl-4 space-y-0.5 text-amber-200/90">{browserDoH.signals.map((sig, i) => <li key={i}>{redactInlineSensitive(sig, hideIP)}</li>)}</ul>}
          {dohRisk && (
            <div className="rounded-lg border border-amber-400/30 bg-slate-950/60 px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="space-y-0.5">
                <div className="font-semibold text-amber-200">建议关闭 {dohGuide.browserName} 的安全 DNS (DoH)</div>
                <div className="text-slate-300">{dohGuide.steps}（设置页：<code className="font-mono text-sky-300">{dohGuide.settingsUrl}</code>）</div>
              </div>
              <Button size="xs" variant="secondary" className="shrink-0" icon={copiedGuideUrl ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />} onClick={() => void handleCopyDoHGuideUrl()}>{copiedGuideUrl ? '已复制地址' : '复制设置地址'}</Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

interface TileCfg { label: string; icon: React.ReactNode; badge: { tone: 'ok' | 'warn' | 'danger' | 'neutral'; text: string }; ipText: string; geoText?: string; ispText?: string; latencyMs?: number; danger?: boolean; }

export const EgressMatrixGrid: React.FC<{ analysis: PanoramicAnalysis; suite: PanoramicSuiteState | null; running: boolean; hideIP: boolean }> = ({ analysis, suite, running, hideIP }) => {
  const { domV4, domV6, ov4, ov4Leaked, ov6Target, ov6Leaked, ipv6Mode, clientIPv6Disabled } = analysis;
  const maskGeo = (ep?: typeof domV4, withFlag = false) => !ep?.reachable ? '' : hideIP ? '地区已遮挡' : `${withFlag ? `${countryFlag(ep.countryCode)} ` : ''}${formatGeoLine(ep)}`;
  const maskIsp = (ep?: typeof domV4) => hideIP ? (ep?.reachable ? '运营商 / ASN 已遮挡' : '') : ep?.asn || ep?.isp || ep?.error || '';
  const tiles: TileCfg[] = [
    { label: '国内直连 IPv4', icon: <Wifi className="w-3.5 h-3.5 text-emerald-400" />, badge: domV4?.reachable ? { tone: 'ok', text: '直连正常' } : { tone: 'warn', text: running ? '探测中' : '未检出' }, ipText: domV4?.reachable ? maskFullIP(domV4.ip, hideIP) : '未获取到', geoText: hideIP ? (domV4?.reachable ? '位置已遮挡' : '') : formatGeoLine(domV4), ispText: hideIP ? (domV4?.reachable ? '运营商 / ASN 已遮挡' : '') : domV4?.isp || domV4?.asn || domV4?.error || '', latencyMs: domV4?.latencyMs },
    { label: '国内直连 IPv6', icon: <Wifi className="w-3.5 h-3.5 text-sky-400" />, badge: ipv6Mode === 'off' ? { tone: 'neutral', text: '策略已关闭' } : domV6?.reachable ? { tone: 'ok', text: '原生双栈生效' } : { tone: 'warn', text: running ? '探测中' : '暂无 IPv6' }, ipText: domV6?.reachable ? maskFullIP(domV6.ip, hideIP) : ipv6Mode === 'off' ? '未启用 (纯 IPv4)' : '未获取到', geoText: hideIP ? (domV6?.reachable ? '位置已遮挡' : '') : formatGeoLine(domV6), ispText: domV6?.reachable ? `${hideIP ? '运营商已遮挡' : domV6.isp || '原生 IPv6'}${suite?.browserDom?.usedIPv6 ? ' · 浏览器优先直连 IPv6 命中' : ''}` : domV6?.error || '', latencyMs: domV6?.latencyMs },
    { label: '海外代理 IPv4', icon: <Globe className="w-3.5 h-3.5 text-indigo-400" />, badge: ov4Leaked ? { tone: 'danger', text: '异常 · 落回国内' } : ov4?.reachable ? { tone: 'ok', text: '代理生效' } : { tone: 'warn', text: running ? '探测中' : '不可达' }, ipText: ov4?.reachable ? maskFullIP(ov4.ip, hideIP) : '未响应', geoText: maskGeo(ov4, true), ispText: maskIsp(ov4), latencyMs: ov4?.latencyMs, danger: ov4Leaked },
    {
      label: '海外代理 IPv6', icon: <Globe className="w-3.5 h-3.5 text-purple-400" />,
      badge: ov6Leaked ? { tone: 'danger', text: '严重泄漏原生 IPv6' } : ipv6Mode === 'full' ? (ov6Target?.reachable ? { tone: 'ok', text: '全双栈出站' } : { tone: 'warn', text: running ? '探测中' : '节点暂不支持 IPv6' }) : !ov6Target?.reachable ? (ipv6Mode === 'cn_only' && clientIPv6Disabled ? { tone: 'warn', text: '本机未启用 IPv6' } : { tone: 'ok', text: '已静音拦截 · 零泄漏' }) : { tone: 'ok', text: '海外代理 IPv6 出站' },
      ipText: ov6Target?.reachable ? maskFullIP(ov6Target.ip, hideIP) : ipv6Mode === 'full' ? '当前节点无 IPv6 出站' : ipv6Mode === 'cn_only' && clientIPv6Disabled ? '仅网关侧已静音拦截' : '已 0ms 拦截 AAAA/HTTPS 及 ::/0',
      geoText: maskGeo(ov6Target, true),
      ispText: ov6Leaked ? '海外探测直接露出家庭宽带 IPv6，请检查 AAAA 屏蔽或透明代理规则' : ov6Target?.reachable ? (hideIP ? '运营商 / ASN 已遮挡' : ov6Target.asn || ov6Target.isp || '') : ipv6Mode === 'full' ? ov6Target?.error || '建议切换为「智能双栈」获得零延迟体验' : ipv6Mode === 'cn_only' && clientIPv6Disabled ? '当前浏览器所在终端未获取到 IPv6（国内 IPv6 未通），无法验证终端双栈回退；请在系统开启 IPv6 后复测' : '海外域名不返回 AAAA/HTTPS 且路由层秒拒 ::/0，浏览器直走代理 IPv4',
      latencyMs: ov6Target?.latencyMs, danger: ov6Leaked,
    },
  ];
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-xs font-semibold text-primary">
        <span className="inline-flex items-center gap-1.5"><Globe className="w-3.5 h-3.5 text-sky-400" />四路出口 IP 与双栈分流全景</span>
        <span className="text-[11px] font-normal text-muted">对比国内直连与海外代理落地真实表现</span>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
        {tiles.map((t) => (
          <div key={t.label} className={`rounded-xl border px-3.5 py-3 space-y-1.5 ${t.danger ? 'border-rose-500/45 bg-rose-500/10' : 'border-subtle bg-surface2/45'}`}>
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-secondary">{t.icon}<span>{t.label}</span></span>
              <div className="flex items-center gap-1.5">{t.latencyMs ? <span className="font-mono tnum text-[10.5px] text-muted">{t.latencyMs}ms</span> : null}<Badge tone={t.badge.tone}>{t.badge.text}</Badge></div>
            </div>
            <div className="font-mono text-sm font-semibold text-primary break-all">{t.ipText}</div>
            {t.geoText && <div className="text-[11px] text-secondary">{t.geoText}</div>}
            {t.ispText && <div className="text-[11px] text-muted truncate" title={hideIP ? undefined : t.ispText}>{t.ispText}</div>}
          </div>
        ))}
      </div>
    </div>
  );
};

export const DNSResolversTable: React.FC<{ rows: MergedDNSRow[]; totalSweepTarget: number; running: boolean; hideIP: boolean }> = ({ rows, totalSweepTarget, running, hideIP }) => {
  const maxHits = Math.max(1, totalSweepTarget);
  const columns: DataColumn<MergedDNSRow>[] = [
    { key: 'ip', header: '出口 DNS IP', className: 'font-mono font-semibold whitespace-nowrap', render: (r) => <>{maskFullIP(r.ip, hideIP)}{r.leaked && r.leakReason && <div className="text-[10.5px] font-sans font-normal text-rose-300 mt-0.5">{redactInlineSensitive(r.leakReason, hideIP)}</div>}</> },
    { key: 'country', header: '国家 / 地区', className: 'whitespace-nowrap text-secondary', render: (r) => hideIP ? '已遮挡' : <><span className="mr-1.5">{countryFlag(r.countryCode)}</span><span>{r.country || r.countryCode || '-'}</span></> },
    { key: 'isp', header: '运营商 / 组织', className: 'text-secondary max-w-[220px] truncate', render: (r) => <span title={hideIP ? undefined : r.isp}>{hideIP ? '已遮挡' : r.isp || '-'}</span> },
    { key: 'ecs', header: 'ECS 子网', className: 'font-mono text-[11px] text-muted whitespace-nowrap', render: (r) => r.ecs ? (hideIP ? '已遮挡' : `${r.ecs}${r.ecsCountryCode ? ` (${r.ecsCountryCode})` : ''}`) : '未携带' },
    { key: 'source', header: '发现视角', className: 'whitespace-nowrap', render: (r) => r.fromBrowser && r.fromGateway ? <Badge tone="accent">双端命中</Badge> : <Badge tone="neutral">{r.fromBrowser ? '浏览器' : '网关'}</Badge> },
    { key: 'hits', header: '命中轮次', className: 'whitespace-nowrap', render: (r) => { const n = r.gwHits + r.brHits; return <div className="flex items-center gap-2"><span className="font-mono tnum text-secondary">{n}</span><div className="w-12 h-1.5 rounded-full bg-slate-800 overflow-hidden"><div className={`h-full ${r.leaked ? 'bg-rose-400' : 'bg-emerald-400'}`} style={{ width: `${Math.max(12, Math.min(100, Math.round((n / maxHits) * 100)))}%` }} /></div></div>; } },
    { key: 'verdict', header: '判定', align: 'right', className: 'whitespace-nowrap', render: (r) => r.leaked ? <Badge tone="danger">存在泄漏</Badge> : <Badge tone="ok">安全</Badge> },
  ];
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-primary">
        <span className="inline-flex items-center gap-1.5"><Radar className="w-3.5 h-3.5 text-emerald-400" />DNS 解析器防缓存多轮扫描列表<Badge tone="neutral">{rows.length} 个唯一解析器</Badge></span>
        <span className="text-[11px] font-normal text-muted">并发请求唯一随机子域，杜绝缓存伪装并揪出多上游混用泄漏</span>
      </div>
      <div className="rounded-xl border border-subtle bg-surface2/45 overflow-hidden">
        <DataTable columns={columns} rows={rows} rowKey={(r) => r.ip} compact rowClassName={(r) => r.leaked ? 'bg-rose-500/10' : ''} emptyText={running ? '正在汇总浏览器与网关出口解析器…' : '暂无捕获到的海外递归 DNS 出口记录'} />
      </div>
    </div>
  );
};

export const WebRTCLeakSection: React.FC<{ analysis: PanoramicAnalysis; running: boolean; hideIP: boolean }> = ({ analysis: { rtc, webrtcStatus, webrtcHeadline }, running, hideIP }) => {
  const chipCls = webrtcStatus === 'leaked' ? 'bg-rose-500/15 border-rose-500/40 text-rose-200' : 'bg-slate-900/60 border-subtle text-secondary';
  const fmtList = (ips: string[]) => ips.length > 0 ? ips.map((ip) => maskFullIP(ip, hideIP)).join(', ') : '无';
  return (
    <div className="rounded-xl border border-subtle bg-surface2/45 px-3.5 py-3 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-primary">
          <Monitor className="w-3.5 h-3.5 text-sky-400" /><span>浏览器 WebRTC 真实 IP 泄漏检测</span>
          {rtc && <Badge tone={webrtcStatus === 'safe' ? 'ok' : webrtcStatus === 'leaked' ? 'danger' : 'warn'}>{webrtcStatus === 'safe' ? '无泄漏' : webrtcStatus === 'leaked' ? '泄漏真实宽带 IP' : '暴露代理公网 IP'}</Badge>}
        </div>
        {rtc && <span className="font-mono tnum text-[10.5px] text-muted">耗时 {rtc.durationMs}ms</span>}
      </div>
      {!rtc ? <div className="text-xs text-muted">{running ? '正在收集 WebRTC ICE / STUN 候选地址…' : '等待探测'}</div> : (
        <div className="space-y-1.5 text-xs">
          <div className="text-secondary">{webrtcHeadline}</div>
          <div className="flex flex-wrap gap-2 text-[11px] font-mono">
            <span className="px-2 py-0.5 rounded bg-slate-900/60 border border-subtle text-muted">mDNS 匿名保护地址: {rtc.mdnsCount} 个</span>
            <span className="px-2 py-0.5 rounded bg-slate-900/60 border border-subtle text-muted">局域网候选: {fmtList(rtc.localIPs)}</span>
            <span className={`px-2 py-0.5 rounded border ${chipCls}`}>反射公网 IPv4: {fmtList(rtc.publicIPv4s)}</span>
            <span className={`px-2 py-0.5 rounded border ${chipCls}`}>反射公网 IPv6: {fmtList(rtc.publicIPv6s)}</span>
          </div>
        </div>
      )}
    </div>
  );
};

export const GatewayChecksSection: React.FC<{ gatewayReport: DNSLeakReport; hideIP: boolean }> = ({ gatewayReport, hideIP }) => !gatewayReport.checks?.length ? null : (
  <div className="space-y-2">
    <div className="flex items-center justify-between text-xs font-semibold text-primary">
      <span className="inline-flex items-center gap-1.5"><Router className="w-3.5 h-3.5 text-amber-400" />网关底层防线审计（:53 劫持 / 防投毒 / AAAA 规则 / RA 基线）</span>
      <span className="font-mono tnum text-[11px] font-normal text-muted">网关侧耗时 {gatewayReport.durationMs}ms</span>
    </div>
    <div className="divide-y divide-[var(--border-subtle)] rounded-xl border border-subtle bg-surface2/45">
      {gatewayReport.checks.map((c) => (
        <div key={c.id} className="px-3.5 py-2.5 space-y-0.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={c.status === 'pass' ? 'ok' : c.status === 'fail' ? 'danger' : 'warn'}>{c.status === 'pass' ? '通过' : c.status === 'fail' ? '泄漏/异常' : '提示'}</Badge>
            <span className="font-semibold text-primary">{c.title}</span>
            {c.latencyMs ? <span className="font-mono tnum text-[10.5px] text-muted">{c.latencyMs}ms</span> : null}
          </div>
          <div className="text-secondary leading-relaxed">{redactInlineSensitive(c.summary, hideIP)}</div>
          {c.detail && <div className="text-[11px] text-muted font-mono break-all">{redactInlineSensitive(c.detail, hideIP)}</div>}
        </div>
      ))}
    </div>
  </div>
);
