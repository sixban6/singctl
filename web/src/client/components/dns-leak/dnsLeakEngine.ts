import { clientApi } from '../../api';
import { BrowserEDNSSample, BrowserWebRTCReport, isLikelyTailscaleHost, runQuickBrowserEDNSProbe, sameIPv6Prefix48 } from '../../lib/leakProbes';
import { BrowserDoHCheckResponse, DNSLeakReport, EgressEndpoint } from '../../types';

export type SweepMode = 'standard' | 'deep';
export interface PanoramicSuiteState {
  mode: SweepMode; checkedAt: string; totalDurationMs: number; gatewayReport: DNSLeakReport | null; gatewayError: string;
  browserSamples: BrowserEDNSSample[]; browserRoundsTarget: number; browserRoundsDone: number;
  browserDom: { endpoint: EgressEndpoint; usedIPv6: boolean } | null;
  browserOv4: EgressEndpoint | null; browserOv6: EgressEndpoint | null; webrtc: BrowserWebRTCReport | null;
}
export interface MergedDNSRow {
  ip: string; country: string; countryCode: string; isp: string; ecs: string; ecsCountryCode: string;
  gwHits: number; brHits: number; fromGateway: boolean; fromBrowser: boolean; leaked: boolean; leakReason: string;
}
export interface PanoramicAnalysis {
  gw: DNSLeakReport | null; ipv6Mode: string; homeIPv4: string; homeIPv6: string; mergedDNSServers: MergedDNSRow[];
  domV4: EgressEndpoint | null; domV6: EgressEndpoint | null; ov4: EgressEndpoint | null; ov4Leaked: boolean;
  ov6Target: EgressEndpoint | null; ov6Leaked: boolean; ov6IsHomeOrCN: boolean; clientIPv6Disabled: boolean;
  rtc: BrowserWebRTCReport | null; webrtcStatus: 'none' | 'safe' | 'warn' | 'leaked'; webrtcHeadline: string;
  verdict: 'safe' | 'warning' | 'leaked'; browserOnlyLeak: boolean;
}

let cachedSuiteState: PanoramicSuiteState | null = null;
export const getCachedSuiteState = () => cachedSuiteState;
export const setCachedSuiteState = (next: PanoramicSuiteState | null) => { cachedSuiteState = next; };

export const BROWSER_DOH_EVENT = 'singctl:browser-doh-updated';
let cachedBrowserDoH: BrowserDoHCheckResponse | null = null;
let browserDoHInFlight: Promise<BrowserDoHCheckResponse | null> | null = null;
export const getCachedBrowserDoH = () => cachedBrowserDoH;

const emitDoH = (res: BrowserDoHCheckResponse) => {
  cachedBrowserDoH = res;
  if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent<BrowserDoHCheckResponse>(BROWSER_DOH_EVENT, { detail: res }));
  return res;
};

export async function runBrowserDoHCheckFlow(existingSamples?: BrowserEDNSSample[], attempted?: number, failed?: number, presetProbeId?: string): Promise<BrowserDoHCheckResponse | null> {
  const hasExplicit = existingSamples !== undefined;
  if (!hasExplicit && browserDoHInFlight) return browserDoHInFlight;
  const task = (async (): Promise<BrowserDoHCheckResponse | null> => {
    try {
      let samples: BrowserEDNSSample[] = existingSamples ?? [], probeAttempted = attempted ?? 0, probeFailed = failed ?? 0, probeId = presetProbeId;
      if (!hasExplicit) {
        if (typeof window !== 'undefined' && isLikelyTailscaleHost(window.location.hostname)) { probeAttempted = 0; probeFailed = 0; }
        else {
          const begin = await clientApi.checkBrowserDoH({ phase: 'begin' }).catch(() => null);
          if (begin?.status === 'skipped_remote') return emitDoH(begin);
          if (begin?.probeId) probeId = begin.probeId;
          const quick = await runQuickBrowserEDNSProbe(3);
          samples = quick.samples; probeAttempted = quick.attempted; probeFailed = quick.failed;
        }
      }
      const compactMap = new Map<string, BrowserEDNSSample>();
      for (const s of samples) if (s.dnsIp && !compactMap.has(s.dnsIp)) compactMap.set(s.dnsIp, { dnsIp: s.dnsIp, country: s.country, countryCode: s.countryCode, isp: s.isp });
      return emitDoH(await clientApi.checkBrowserDoH({ phase: 'finish', probeId, browserSamples: Array.from(compactMap.values()), browserProbeAttempted: probeAttempted, browserProbeFailed: probeFailed }));
    } catch { return null; }
  })();
  if (!hasExplicit) { browserDoHInFlight = task.finally(() => { browserDoHInFlight = null; }); return browserDoHInFlight; }
  return task;
}

export const VERDICT_META: Record<string, { tone: 'ok' | 'warn' | 'danger'; badge: string; headline: string; boxClass: string }> = {
  safe: { tone: 'ok', badge: '零 DNS / WebRTC 泄漏', headline: '浏览器端与网关端多轮防缓存实测均通过，无国内外混淆或真实宽带暴露', boxClass: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' },
  warning: { tone: 'warn', badge: '存在提示项', headline: '核心代理链路无国内 DNS 泄漏，但部分双栈 / WebRTC / 宿主配置项值得留意', boxClass: 'border-amber-500/35 bg-amber-500/10 text-amber-200' },
  leaked: { tone: 'danger', badge: '检测到泄漏风险', headline: '检测到 DNS 解析、IPv6 分流或 WebRTC 存在真实宽带暴露风险，请立即查看下方红标项', boxClass: 'border-rose-500/40 bg-rose-500/10 text-rose-200' },
};

export const formatGeoLine = (ep?: EgressEndpoint | null) => ep ? [ep.country, ep.region, ep.city].filter((p, i, arr) => p && arr.indexOf(p) === i).join(' · ') : '';

export function analyzePanoramicSuite(gw: DNSLeakReport | null, suite: PanoramicSuiteState | null): PanoramicAnalysis {
  const ipv6Mode = gw?.ipv6Mode || 'off';
  const homeIPv4 = gw?.egress?.domesticIpv4?.ip || gw?.homePublicIp || '';
  const homeIPv6 = gw?.egress?.domesticIpv6?.ip || (suite?.browserDom?.usedIPv6 ? suite.browserDom.endpoint.ip : '') || '';
  const rowMap = new Map<string, MergedDNSRow>();
  const getRow = (ip: string) => rowMap.get(ip) ?? rowMap.set(ip, { ip, country: '', countryCode: '', isp: '', ecs: '', ecsCountryCode: '', gwHits: 0, brHits: 0, fromGateway: false, fromBrowser: false, leaked: false, leakReason: '' }).get(ip)!;

  for (const s of gw?.dnsServers || []) {
    const r = getRow(s.ip);
    r.country ||= s.country || ''; r.countryCode ||= s.countryCode || ''; r.isp ||= s.isp || ''; r.ecs ||= s.ecs || ''; r.ecsCountryCode ||= s.ecsCountryCode || '';
    r.gwHits += s.hits || 1; r.fromGateway = true;
    if (s.leaked) { r.leaked = true; r.leakReason = s.leakReason || '网关探测发现国内或本地解析器出口'; }
  }
  for (const s of suite?.browserSamples || []) {
    const r = getRow(s.dnsIp);
    r.country ||= s.country || ''; r.countryCode ||= s.countryCode || ''; r.isp ||= s.isp || ''; r.ecs ||= s.ednsIp || ''; r.ecsCountryCode ||= s.ednsCountryCode || '';
    r.brHits += 1; r.fromBrowser = true;
  }
  for (const r of rowMap.values()) {
    const reasons = r.leakReason ? [r.leakReason] : [];
    if (r.countryCode === 'CN') reasons.push(`解析器位于中国大陆 (${r.isp || 'CN'})`);
    if (homeIPv4 && r.ip === homeIPv4) reasons.push('解析器 IP 与家庭宽带公网 IPv4 一致');
    if (homeIPv6 && (r.ip === homeIPv6 || sameIPv6Prefix48(r.ip, homeIPv6))) reasons.push('解析器 IP 命中家庭原生 IPv6 前缀');
    if (r.ecsCountryCode === 'CN') reasons.push(`ECS 子网 (${r.ecs}) 归属中国大陆`);
    if (reasons.length) { r.leaked = true; r.leakReason = Array.from(new Set(reasons)).join('；'); }
  }

  const mergedDNSServers = Array.from(rowMap.values()).sort((a, b) => a.leaked !== b.leaked ? (a.leaked ? -1 : 1) : (b.gwHits + b.brHits) - (a.gwHits + a.brHits) || a.ip.localeCompare(b.ip));
  const gatewayDNSLeaked = gw?.verdict === 'leaked' || mergedDNSServers.some((r) => r.fromGateway && r.leaked);
  const browserDNSLeaked = mergedDNSServers.some((r) => r.fromBrowser && r.leaked);
  const domV4: EgressEndpoint | null = gw?.egress?.domesticIpv4 || (homeIPv4 ? { ip: homeIPv4, isp: gw?.homeIsp, country: '中国', countryCode: 'CN', reachable: true } : null);
  const domV6: EgressEndpoint | null = gw?.egress?.domesticIpv6?.reachable ? gw.egress.domesticIpv6 : suite?.browserDom?.usedIPv6 && suite.browserDom.endpoint.reachable ? suite.browserDom.endpoint : gw?.egress?.domesticIpv6 || null;
  const ov4 = suite?.browserOv4?.reachable ? suite.browserOv4 : gw?.egress?.overseasIpv4 || suite?.browserOv4 || null;
  const ov4Leaked = Boolean(ov4?.reachable && (ov4.countryCode === 'CN' || (homeIPv4 && ov4.ip === homeIPv4)));
  const ov6Target = suite?.browserOv6?.reachable ? suite.browserOv6 : gw?.egress?.overseasIpv6 || suite?.browserOv6 || null;
  const ov6IsHomeOrCN = Boolean(ov6Target?.reachable && (ov6Target.countryCode === 'CN' || (homeIPv6 && sameIPv6Prefix48(ov6Target.ip, homeIPv6))));
  const ov6Leaked = ipv6Mode !== 'full' && ov6IsHomeOrCN;
  const clientIPv6Disabled = Boolean(ipv6Mode !== 'off' && suite?.browserDom && !(suite.browserDom.usedIPv6 || suite.browserOv6?.reachable) && gw?.egress?.domesticIpv6?.reachable);

  const rtc = suite?.webrtc || null;
  let webrtcStatus: PanoramicAnalysis['webrtcStatus'] = 'none', webrtcHeadline = '';
  if (rtc) {
    if ((homeIPv4 && rtc.publicIPv4s.includes(homeIPv4)) || (homeIPv6 && rtc.publicIPv6s.some((ip) => ip === homeIPv6 || sameIPv6Prefix48(ip, homeIPv6)))) {
      webrtcStatus = 'leaked'; webrtcHeadline = 'WebRTC 穿透代理暴露了真实家庭宽带公网 IP！';
    } else if (rtc.blocked || (!rtc.publicIPv4s.length && !rtc.publicIPv6s.length)) {
      webrtcStatus = 'safe'; webrtcHeadline = rtc.blocked ? '浏览器策略已彻底屏蔽 WebRTC STUN 探测' : '零公网 IP 反射（mDNS 隐私保护或本地屏蔽生效）';
    } else {
      webrtcStatus = 'warn'; webrtcHeadline = 'WebRTC 反射出代理落地公网 IP（未暴露家庭 IP；极客模式可在 Brave 开启“禁用非代理 UDP”）';
    }
  }
  const verdict: PanoramicAnalysis['verdict'] = gatewayDNSLeaked || browserDNSLeaked || ov4Leaked || ov6Leaked || webrtcStatus === 'leaked' ? 'leaked'
    : gw?.verdict === 'warning' || webrtcStatus === 'warn' || (!gw && Boolean(suite?.gatewayError)) ? 'warning' : 'safe';
  return { gw, ipv6Mode, homeIPv4, homeIPv6, mergedDNSServers, domV4, domV6, ov4, ov4Leaked, ov6Target, ov6Leaked, ov6IsHomeOrCN, clientIPv6Disabled, rtc, webrtcStatus, webrtcHeadline, verdict, browserOnlyLeak: !gatewayDNSLeaked && browserDNSLeaked };
}
