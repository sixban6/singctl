import { copyToClipboard } from '../../lib/clipboard';
import { composeAbortSignals } from '../../lib/http';
import { EgressEndpoint } from '../types';

export interface BrowserEDNSSample { dnsIp: string; country: string; countryCode: string; isp: string; ednsIp?: string; ednsCountryCode?: string; }
export interface BrowserWebRTCReport {
  supported: boolean; blocked: boolean; durationMs: number; mdnsCount: number;
  localIPs: string[]; publicIPv4s: string[]; publicIPv6s: string[]; error?: string;
}

const COUNTRY_ISO2: Record<string, string> = {
  china: 'CN', "people's republic of china": 'CN', 'united states': 'US', 'united states of america': 'US', usa: 'US',
  japan: 'JP', 'hong kong': 'HK', taiwan: 'TW', macao: 'MO', macau: 'MO', singapore: 'SG',
  'united kingdom': 'GB', 'great britain': 'GB', germany: 'DE', 'south korea': 'KR', korea: 'KR', 'republic of korea': 'KR',
  netherlands: 'NL', 'the netherlands': 'NL', canada: 'CA', australia: 'AU', france: 'FR',
  russia: 'RU', 'russian federation': 'RU', india: 'IN', switzerland: 'CH', sweden: 'SE', finland: 'FI',
  ireland: 'IE', brazil: 'BR', indonesia: 'ID', malaysia: 'MY', thailand: 'TH', vietnam: 'VN', philippines: 'PH',
  turkey: 'TR', 'türkiye': 'TR', 'united arab emirates': 'AE', italy: 'IT', spain: 'ES', poland: 'PL',
  ukraine: 'UA', norway: 'NO', denmark: 'DK', austria: 'AT', belgium: 'BE', 'new zealand': 'NZ',
  mexico: 'MX', argentina: 'AR', 'south africa': 'ZA', israel: 'IL',
};

export const randomHex32 = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');

export const countryFlag = (code?: string) => {
  const cc = (code || '').trim().toUpperCase();
  return /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(0x1f1e6 - 65 + cc.charCodeAt(0), 0x1f1e6 - 65 + cc.charCodeAt(1)) : '🌐';
};

export function parseEdnsGeo(geo?: string): { country: string; countryCode: string; isp: string } {
  const s = (geo || '').trim();
  if (!s) return { country: '', countryCode: '', isp: '' };
  const idx = s.indexOf(' - ');
  const country = (idx >= 0 ? s.slice(0, idx) : s).trim();
  const isp = (idx >= 0 ? s.slice(idx + 3) : '').trim();
  const countryCode = COUNTRY_ISO2[country.toLowerCase()] || (/^[A-Za-z]{2}$/.test(country) ? country.toUpperCase() : country === '中国' ? 'CN' : '');
  return { country, countryCode, isp };
}

export function expandIPv6Hextets(rawIP?: string): string[] | null {
  if (!rawIP) return null;
  let ip = rawIP.trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (!ip.includes(':')) return null;
  if (ip.includes('.')) {
    const c = ip.lastIndexOf(':');
    const o = ip.slice(c + 1).split('.').map(Number);
    if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    ip = `${ip.slice(0, c)}:${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const dbl = ip.indexOf('::');
  if (dbl >= 0) {
    if (ip.indexOf('::', dbl + 2) >= 0) return null;
    const l = ip.slice(0, dbl).split(':').filter(Boolean);
    const r = ip.slice(dbl + 2).split(':').filter(Boolean);
    const fill = 8 - l.length - r.length;
    return fill < 1 ? null : [...l, ...Array(fill).fill('0'), ...r].map((h) => h.padStart(4, '0').toLowerCase());
  }
  const parts = ip.split(':');
  return parts.length === 8 ? parts.map((h) => h.padStart(4, '0').toLowerCase()) : null;
}

export function sameIPv6Prefix48(a?: string, b?: string): boolean {
  const [ha, hb] = [expandIPv6Hextets(a), expandIPv6Hextets(b)];
  return Boolean(ha && hb && ha[0] === hb[0] && ha[1] === hb[1] && ha[2] === hb[2]);
}

export function maskIP(ip?: string, masked?: boolean): string {
  if (!ip) return '-';
  if (!masked) return ip;
  const c = ip.trim();
  if (c.includes(':')) { const p = c.split(':'); return p.length <= 2 ? '****::****' : `${p.slice(0, 2).join(':')}:****:****`; }
  const o = c.split('.');
  return o.length === 4 ? `${o[0]}.${o[1]}.*.*` : c;
}

async function fetchTimedJson<T>(url: string, timeoutMs: number, parentSignal?: AbortSignal): Promise<{ ok: boolean; data?: T; error?: string; latencyMs: number }> {
  const t0 = performance.now();
  const { signal, cleanup } = composeAbortSignals(parentSignal, timeoutMs);
  try {
    const resp = await fetch(url, { cache: 'no-store', signal });
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    if (!resp.ok) return { ok: false, error: `HTTP ${resp.status}`, latencyMs };
    return { ok: true, data: (await resp.json()) as T, latencyMs };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'unreachable', latencyMs: Math.max(1, Math.round(performance.now() - t0)) };
  } finally { cleanup(); }
}

export async function probeBrowserOverseasIP(family: 'v4' | 'v6', parentSignal?: AbortSignal): Promise<EgressEndpoint> {
  const res = await fetchTimedJson<{ ip?: string; country?: string; country_code?: string; region?: string; city?: string; organization_name?: string; organization?: string; asn?: number }>(
    `https://${family === 'v6' ? 'ipv6' : 'ipv4'}.geojs.io/v1/ip/geo.json`, family === 'v6' ? 3200 : 4500, parentSignal,
  );
  if (!res.ok || !res.data) return { reachable: false, latencyMs: res.latencyMs, error: res.error };
  const g = res.data;
  const ip = (g.ip || '').trim();
  if (!ip) return { reachable: false, latencyMs: res.latencyMs, error: '空响应' };
  const isp = (g.organization_name || g.organization || '').trim();
  return { ip, country: (g.country || '').trim(), countryCode: (g.country_code || '').trim().toUpperCase(), region: (g.region || '').trim(), city: (g.city || '').trim(), isp, asn: g.asn ? `AS${g.asn}${isp ? ` ${isp}` : ''}` : '', latencyMs: res.latencyMs, reachable: true };
}

export async function probeBrowserDomesticIP(parentSignal?: AbortSignal): Promise<{ endpoint: EgressEndpoint; usedIPv6: boolean }> {
  const res = await fetchTimedJson<{ data?: { ip?: string; location?: string[] } }>('https://myip.ipip.net/json', 4000, parentSignal);
  if (!res.ok || !res.data) return { endpoint: { reachable: false, latencyMs: res.latencyMs, error: res.error }, usedIPv6: false };
  const ip = (res.data?.data?.ip || '').trim();
  if (!ip) return { endpoint: { reachable: false, latencyMs: res.latencyMs, error: '返回为空' }, usedIPv6: false };
  const loc = Array.isArray(res.data?.data?.location) ? res.data.data.location : [];
  const country = (loc[0] || '').trim();
  return { usedIPv6: ip.includes(':'), endpoint: { ip, country, countryCode: country === '中国' || country.toLowerCase() === 'china' ? 'CN' : '', region: (loc[1] || '').trim(), city: (loc[2] || '').trim(), isp: (loc[4] || loc[3] || '').trim(), latencyMs: res.latencyMs, reachable: true } };
}

export async function runBrowserEDNSSweep(rounds: number, onProgress: (done: number, total: number, sample: BrowserEDNSSample | null) => void, parentSignal?: AbortSignal): Promise<BrowserEDNSSample[]> {
  const total = Math.max(1, Math.min(200, rounds));
  const samples: BrowserEDNSSample[] = [];
  let completed = 0; let nextIdx = 0;
  const fetchOne = async (): Promise<BrowserEDNSSample | null> => {
    const res = await fetchTimedJson<{ dns?: { ip?: string; geo?: string }; edns?: { ip?: string; geo?: string } }>(`https://${randomHex32()}.edns.ip-api.com/json`, 4500, parentSignal);
    if (!res.ok) return null;
    const dnsIp = (res.data?.dns?.ip || '').trim();
    if (!dnsIp) return null;
    const dGeo = parseEdnsGeo(res.data?.dns?.geo);
    const ednsIp = (res.data?.edns?.ip || '').trim();
    return { dnsIp, country: dGeo.country, countryCode: dGeo.countryCode, isp: dGeo.isp, ednsIp: ednsIp || undefined, ednsCountryCode: (ednsIp ? parseEdnsGeo(res.data?.edns?.geo).countryCode : '') || undefined };
  };
  await Promise.all(Array.from({ length: Math.min(8, total) }, async () => {
    while (nextIdx < total && !parentSignal?.aborted) {
      nextIdx++;
      const s = await fetchOne();
      if (parentSignal?.aborted) break;
      completed++;
      if (s) samples.push(s);
      onProgress(completed, total, s);
    }
  }));
  return samples;
}

function classifyCandidateIP(ip: string): 'mdns' | 'local' | 'v4' | 'v6' {
  const t = ip.trim();
  if (!t || t.endsWith('.local')) return 'mdns';
  if (t.includes(':')) { const l = t.toLowerCase(); return l === '::1' || l.startsWith('fe80:') || l.startsWith('fc') || l.startsWith('fd') ? 'local' : 'v6'; }
  const p = t.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return 'local';
  const [a, b] = p;
  return (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19)) || (a === 100 && b >= 64 && b <= 127)) ? 'local' : 'v4';
}

export async function runBrowserWebRTCProbe(parentSignal?: AbortSignal): Promise<BrowserWebRTCReport> {
  const t0 = performance.now();
  if (typeof window === 'undefined' || typeof RTCPeerConnection === 'undefined') {
    return { supported: false, blocked: true, durationMs: 1, mdnsCount: 0, localIPs: [], publicIPv4s: [], publicIPv6s: [], error: '当前浏览器未开放 WebRTC API' };
  }
  let pc: RTCPeerConnection | null = null;
  const seenMdns = new Set<string>(), localSet = new Set<string>(), v4Set = new Set<string>(), v6Set = new Set<string>();
  try {
    pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }, { urls: 'stun:stun.cloudflare.com:3478' }] });
    pc.createDataChannel('singctl-probe');
    await new Promise<void>((resolve) => {
      if (!pc) return resolve();
      let settled = false;
      const done = () => { if (settled) return; settled = true; window.clearTimeout(timer); parentSignal?.removeEventListener('abort', done); resolve(); };
      const timer = window.setTimeout(done, 2600);
      parentSignal?.addEventListener('abort', done, { once: true });
      pc.onicegatheringstatechange = () => { if (pc?.iceGatheringState === 'complete') done(); };
      pc.onicecandidate = (ev) => {
        const c = ev.candidate;
        if (!c) return done();
        const raw = c.candidate || '';
        const addr = (c as RTCIceCandidate & { address?: string | null }).address || raw.split(' ')[4] || '';
        if (!addr) return;
        if (addr.endsWith('.local')) { seenMdns.add(addr); return; }
        const candType = ((c as RTCIceCandidate & { type?: string | null }).type || raw.match(/\btyp\s+(\S+)/i)?.[1] || '').toLowerCase();
        const k = classifyCandidateIP(addr);
        if (k === 'v4') v4Set.add(addr); else if (k === 'v6') v6Set.add(addr); else if (k === 'local' || candType === 'host') localSet.add(addr);
      };
      void pc.createOffer().then((o) => pc?.setLocalDescription(o)).catch(done);
    });
    const [mdnsCount, localIPs, publicIPv4s, publicIPv6s] = [seenMdns.size, Array.from(localSet), Array.from(v4Set), Array.from(v6Set)];
    return { supported: true, blocked: mdnsCount === 0 && !localIPs.length && !publicIPv4s.length && !publicIPv6s.length, durationMs: Math.max(1, Math.round(performance.now() - t0)), mdnsCount, localIPs, publicIPv4s, publicIPv6s };
  } catch (err) {
    return { supported: true, blocked: true, durationMs: Math.max(1, Math.round(performance.now() - t0)), mdnsCount: 0, localIPs: [], publicIPv4s: [], publicIPv6s: [], error: err instanceof Error ? err.message : 'WebRTC probe blocked' };
  } finally { try { pc?.close(); } catch { /* ignore */ } }
}

export async function runQuickBrowserEDNSProbe(rounds = 2, parentSignal?: AbortSignal) {
  const count = Math.max(1, Math.min(4, rounds));
  const samples = await runBrowserEDNSSweep(count, () => undefined, parentSignal);
  return { samples, attempted: count, failed: Math.max(0, count - samples.length) };
}

export function isLikelyTailscaleHost(hostname?: string): boolean {
  const h = (hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (h.endsWith('.ts.net') || h.startsWith('fd7a:115c:a1e0:')) return true;
  const p = h.split('.').map(Number);
  return p.length === 4 && p.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) && p[0] === 100 && p[1] >= 64 && p[1] <= 127;
}

const DOH_GUIDES: Array<[RegExp, string, string, string]> = [
  [/Edg\//i, 'Microsoft Edge', 'edge://settings/privacy', '复制下方地址到 Edge 地址栏打开 → 在「安全性」中关闭「使用安全的 DNS 指定如何查找网站的网络地址」'],
  [/Firefox\/|FxiOS\//i, 'Firefox', 'about:preferences#privacy', '复制下方地址到 Firefox 地址栏打开 → 滑到底部「基于 HTTPS 的 DNS」，选择「关闭」'],
  [/Chrome\/|CriOS\//i, 'Chrome', 'chrome://settings/security', '复制下方地址到 Chrome 地址栏打开 → 关闭「使用安全 DNS（Use secure DNS）」'],
  [/Safari\//i, 'Safari / macOS · iOS 系统', 'x-apple.systempreferences:com.apple.Network-Settings.extension', '请检查 Apple 设备是否开启了「iCloud 专用代理 / 限制 IP 地址跟踪」，或系统/浏览器安装了第三方加密 DNS 描述文件'],
];

export function detectBrowserDoHGuide(): { browserName: string; settingsUrl: string; steps: string } {
  if (typeof navigator === 'undefined') return { browserName: '当前浏览器', settingsUrl: 'chrome://settings/security', steps: '打开浏览器隐私与安全设置，关闭「使用安全 DNS（DoH）」后重试' };
  const ua = navigator.userAgent || '';
  if (Boolean((navigator as { brave?: unknown }).brave) || /Brave/i.test(ua)) return { browserName: 'Brave', settingsUrl: 'brave://settings/security', steps: '复制下方地址到 Brave 地址栏打开 → 在「安全」设置中关闭「使用安全 DNS（Use secure DNS）」' };
  const hit = DOH_GUIDES.find(([re]) => re.test(ua));
  return hit ? { browserName: hit[1], settingsUrl: hit[2], steps: hit[3] } : { browserName: '当前浏览器', settingsUrl: 'chrome://settings/security', steps: '请在浏览器「隐私与安全 → 安全」设置中关闭「使用安全 DNS（DoH）」，让域名解析交由路由器统一接管' };
}

export const copyPlainText = (text: string) => copyToClipboard(text);
