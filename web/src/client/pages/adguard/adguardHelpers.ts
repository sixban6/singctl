import {
  ClientDNSStatusSummary, ClientStatusResponse, DNSCapabilities, DNSEngineID,
  DNSEngineOption, DNSOverviewSnapshot, DNSUpstreamMode,
} from '../../types';

export const formatNumber = (n: number): string => (Number.isFinite(n) ? n.toLocaleString('zh-CN') : '0');

export function formatDurationSec(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec)), m = Math.floor(s / 60), rem = s % 60;
  if (m >= 60) return `${Math.floor(m / 60)} 小时 ${m % 60} 分 ${rem} 秒`;
  return m > 0 ? `${m} 分 ${rem.toString().padStart(2, '0')} 秒` : `${rem} 秒`;
}

export const getStatusDNS = (status?: ClientStatusResponse | null): ClientDNSStatusSummary | undefined => status?.dns ?? status?.adguard;

export const getEngineDisplayName = (engine?: string, label?: string): string =>
  label?.trim() || (engine === 'smartdns' ? 'SmartDNS' : engine === 'adguard' ? 'AdGuard Home' : '防劫持 DNS');

export const getEngineShortName = (engine?: string): string =>
  engine === 'smartdns' ? 'SmartDNS' : engine === 'adguard' ? 'AdGuard Home' : '加密 DNS';

export const resolveActiveEngine = (snap: DNSOverviewSnapshot | null): DNSEngineID =>
  snap?.activeEngine === 'smartdns' || snap?.activeEngine === 'adguard' ? snap.activeEngine
    : snap?.recommendedEngine === 'smartdns' || snap?.recommendedEngine === 'adguard' ? snap.recommendedEngine : 'smartdns';

export function resolveRecommendedEngine(snap: DNSOverviewSnapshot | null): DNSEngineID {
  if (snap?.recommendedEngine === 'smartdns' || snap?.recommendedEngine === 'adguard') return snap.recommendedEngine;
  return snap?.engines?.find((i) => i.recommended && (i.id === 'smartdns' || i.id === 'adguard'))?.id === 'adguard' ? 'adguard' : 'smartdns';
}

export function resolveEngineOptions(snap: DNSOverviewSnapshot | null): DNSEngineOption[] {
  const fromSnap = (snap?.engines || []).filter((o): o is DNSEngineOption => o.id === 'smartdns' || o.id === 'adguard');
  if (fromSnap.length) return fromSnap;
  const active = resolveActiveEngine(snap), rec = resolveRecommendedEngine(snap);
  return [
    { id: 'smartdns', name: 'SmartDNS', tagline: '轻量极速并发测速 · ~3 MB 闪存 / ~10 MB 内存', installed: active === 'smartdns' && Boolean(snap?.installed), active: active === 'smartdns', recommended: rec === 'smartdns', eligible: snap?.supported !== false, diskHint: '~3 MB', ramHint: '~10 MB' },
    { id: 'adguard', name: 'AdGuard Home', tagline: '全功能可视化与海量规则 · ~80 MB 闪存', installed: active === 'adguard' && Boolean(snap?.installed), active: active === 'adguard', recommended: rec === 'adguard', eligible: snap?.supported !== false && !snap?.lowMemoryBlocked, blockedReason: snap?.lowMemoryBlocked ? snap.lowMemoryWarning : undefined, diskHint: '~80 MB', ramHint: '~100 MB' },
  ];
}

export const resolveDNSCapabilities = (snap: DNSOverviewSnapshot | null): DNSCapabilities => snap?.capabilities ?? {
  hasNativeWebPanel: resolveActiveEngine(snap) !== 'smartdns',
  hasConfigPreview: true, hasQueryStats: true, hasFilterLists: true,
  hasCustomFilterURL: true, hasPauseProtection: true, canClearCache: true, canUninstall: true,
};

export const canMutateEngine = (snap: DNSOverviewSnapshot | null): boolean =>
  Boolean(snap?.installed && (resolveActiveEngine(snap) === 'smartdns' || snap.webHealthy));

export const canClearEngineCache = (snap: DNSOverviewSnapshot | null, caps: DNSCapabilities): boolean =>
  Boolean(snap?.installed && caps.canClearCache && (resolveActiveEngine(snap) === 'adguard' ? snap.webHealthy : snap.dnsHealthy));

export const isDiskOrPlatformBlocked = (reason?: string): boolean =>
  Boolean(reason && /闪存|磁盘|存储|空间不足|空间不够|overlay|disk|flash|storage|不支持|仅支持|非\s*Linux/i.test(reason));

export const isMemoryOnlyBlocked = (opt: DNSEngineOption): boolean =>
  Boolean(!opt.eligible && opt.blockedReason && !isDiskOrPlatformBlocked(opt.blockedReason) && /内存|RAM|OOM|MiB|MB/i.test(opt.blockedReason));

export interface UpstreamModeOption { key: DNSUpstreamMode; label: string; shortDesc: string; }

export const UPSTREAM_MODE_OPTIONS: UpstreamModeOption[] = [
  { key: 'parallel', label: '并行竞速 (推荐)', shortDesc: '同时请求全部上游，每次自动采用最快返回' },
  { key: 'fastest_addr', label: '最快 IP 优选', shortDesc: '并发查询并优选网络延迟最低的目标地址' },
  { key: 'load_balance', label: '负载均衡', shortDesc: '按响应质量在多条加密上游间动态分摊' },
];

export const getUpstreamModeOptions = (engine: DNSEngineID): UpstreamModeOption[] => engine === 'adguard' ? UPSTREAM_MODE_OPTIONS : [
  { key: 'fastest_ip', label: '最快 IP 优选 (推荐)', shortDesc: '并发查询全上游并实测响应延迟，自动返回最快目标 IP' },
  { key: 'parallel', label: '并行竞速', shortDesc: '同时请求全部加密上游，优先采用最快返回的解析结果' },
  { key: 'load_balance', label: '负载均衡', shortDesc: '在多条加密上游间均衡分担解析负载' },
];

export function isPureIPUpstreamAddress(addr: string): boolean {
  try {
    const host = new URL(addr.trim()).hostname;
    return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[[0-9a-fA-F:]+\]$/.test(host) || host.includes(':');
  } catch { return false; }
}

export function normalizeUpstreamMode(engine: DNSEngineID, mode?: DNSUpstreamMode): DNSUpstreamMode {
  if (!mode) return engine === 'adguard' ? 'parallel' : 'fastest_ip';
  if (engine === 'adguard' && mode === 'fastest_ip') return 'fastest_addr';
  return engine === 'smartdns' && mode === 'fastest_addr' ? 'fastest_ip' : mode;
}

export function getUpstreamModeBadgeText(engine: DNSEngineID, mode?: DNSUpstreamMode): string {
  const m = normalizeUpstreamMode(engine, mode);
  if (m === 'fastest_ip' || m === 'fastest_addr') return '当前模式：最快 IP 优选';
  return m === 'load_balance' ? '当前模式：负载均衡' : '当前模式：并行竞速 (谁快用谁)';
}
