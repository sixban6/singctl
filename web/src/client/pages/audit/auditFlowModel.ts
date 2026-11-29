import { AuditAIReview, AuditFlowRecord, AuditReport } from '../../types';
import { applyLiveAIDampingToFlow, getFlowCacheKey, isUserWhitelistedTarget, stateRank, threatRank } from './auditHelpers';

export type AuditSortKey = 'latest' | 'live_total' | 'live_up' | 'live_down' | 'active' | 'risk' | 'total' | 'upload' | 'download' | 'ratio';
export type AuditPresetFilter = 'all' | 'actionable' | 'uploading' | 'direct_ip' | 'pcdn';
export type AuditViewMode = 'list' | 'grouped';
export type AuditRefreshCadence = 2000 | 3000 | 5000 | 0;

export interface AuditSelectedDevice { ip: string; label: string; mac?: string; }
export interface AuditPresetCounts { all: number; actionable: number; uploading: number; direct_ip: number; pcdn: number; }
export interface AuditFlowTelemetry {
  count: number; activeFlowCount: number; activeConnCount: number;
  liveUploadBps: number; liveDownloadBps: number; uploadBytes: number; downloadBytes: number;
  directIpCount: number; whitelistedCount: number;
}
export interface AuditTargetGroup {
  targetKey: string; target: string; sampleFlow: AuditFlowRecord; flows: AuditFlowRecord[];
  deviceCount: number; deviceLabels: string[]; activeConns: number; connCount: number;
  uploadBytes: number; downloadBytes: number; currentUploadBps: number; currentDownloadBps: number;
  maxRiskScore: number; maxThreat: string; maxThreatLabel: string; isDirectIp: boolean;
  appName: string; pcdnKind: string; allWhitelisted: boolean; lastSeenUnix: number; lastSeen: string;
}

export const AUDIT_SORT_OPTIONS: { value: AuditSortKey; label: string }[] = [
  { value: 'active', label: '综合活跃与风险' }, { value: 'latest', label: '最新活跃' },
  { value: 'live_total', label: '实时总速率最快' }, { value: 'live_up', label: '实时上行最快' },
  { value: 'live_down', label: '实时下行最快' }, { value: 'risk', label: '风险评分最高' },
  { value: 'total', label: '累计总流量最多' }, { value: 'upload', label: '累计上传最多' },
  { value: 'download', label: '累计下载最多' }, { value: 'ratio', label: '上/下比最高' },
];

export function formatShortDuration(sec?: number): string {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  if (!Number.isFinite(s) || s <= 0) return '0s';
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 ? `${m}m${String(s % 60).padStart(2, '0')}s` : `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h}h${String(m % 60).padStart(2, '0')}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d}d${String(h % 24).padStart(2, '0')}h` : `${d}d`;
}

export function formatCompactRule(rule?: string): string {
  const raw = String(rule || '').trim();
  if (!raw) return 'default';
  const c = raw.replace(/^rule_set=/i, '集:').replace(/^domain_suffix=/i, '域:').replace(/^domain=/i, '域:').replace(/^ip_cidr=/i, 'IP:').replace(/^protocol=/i, '协议:');
  return c.length > 26 ? `${c.slice(0, 24)}…` : c;
}

export function getFlowSeenTimestamp(f: AuditFlowRecord): number {
  if (f.lastSeenUnix && f.lastSeenUnix > 0) return f.lastSeenUnix;
  if (!f.lastSeen) return 0;
  const ts = Date.parse(f.lastSeen.includes('T') ? f.lastSeen : f.lastSeen.replace(' ', 'T'));
  return Number.isFinite(ts) ? Math.floor(ts / 1000) : 0;
}

export const isActionableFlow = (f: AuditFlowRecord) => f.state !== 'blocked' && f.state !== 'whitelisted' && (f.threat === 'high_risk' || f.threat === 'suspicious' || (f.riskScore || 0) >= 45);
export const isUploadingFlow = (f: AuditFlowRecord) => (f.currentUploadBps || 0) > 0 || ((f.uploadRatio || 0) >= 1.5 && (f.uploadBytes || 0) >= 65536);
export const isPcdnOrClusterFlow = (f: AuditFlowRecord) => Boolean(f.pcdnKind || f.subnetCluster?.suspicious || f.pcdnSwarm?.suspicious);

export function normalizeAuditFlows(report: AuditReport | null, getCachedReview: (f: AuditFlowRecord) => AuditAIReview | null): AuditFlowRecord[] {
  const whitelist = report?.whitelist || [];
  const out: AuditFlowRecord[] = [];
  for (const f of report?.flows || []) {
    if (!f || f.state === 'blocked') continue;
    const damped = applyLiveAIDampingToFlow(f, getCachedReview(f));
    out.push(damped.state !== 'blocked' && isUserWhitelistedTarget(damped.target, whitelist) ? { ...damped, state: 'whitelisted' } : damped);
  }
  return out;
}

export interface AuditFilterOptions {
  searchQuery: string; selectedDevice: AuditSelectedDevice | null; selectedChain: string;
  networkFilter: '' | 'tcp' | 'udp'; onlyActive: boolean; axisFilter: '' | 'security' | 'privacy';
  preset: AuditPresetFilter; hideWhitelisted: boolean; sortBy: AuditSortKey; sortDir: 'asc' | 'desc';
}

function matchesBaseFilters(f: AuditFlowRecord, opts: Omit<AuditFilterOptions, 'preset' | 'sortBy' | 'sortDir'>, matchedDevMACs: Set<string>): boolean {
  if (opts.onlyActive && (f.activeConns || 0) <= 0) return false;
  if (opts.hideWhitelisted && f.state === 'whitelisted') return false;
  if (opts.networkFilter && (f.network || '').toLowerCase() !== opts.networkFilter) return false;
  if (opts.selectedDevice) {
    const ip = opts.selectedDevice.ip.toLowerCase(), mac = (opts.selectedDevice.mac || '').toLowerCase();
    if ((f.deviceIp || '').toLowerCase() !== ip && !(mac && (f.deviceMac || '').toLowerCase() === mac)) return false;
  }
  if (opts.selectedChain) {
    const tc = opts.selectedChain.toLowerCase();
    if ((f.outbound || 'DIRECT').toLowerCase() !== tc && !(f.chains || []).some((c) => c.toLowerCase() === tc)) return false;
  }
  const q = opts.searchQuery.trim().toLowerCase();
  if (q) {
    const macL = (f.deviceMac || '').toLowerCase();
    const fields = [f.target, f.destIp, f.subnetCluster?.cidr, f.destPort ? String(f.destPort) : '', f.deviceIp, f.deviceName, macL, f.outbound, f.rule, f.appName, f.network];
    if (!fields.some((v) => (v || '').toLowerCase().includes(q)) && !(macL && matchedDevMACs.has(macL)) && !(f.chains || []).some((c) => c.toLowerCase().includes(q))) return false;
  }
  if (opts.axisFilter === 'security') return (f.securityScore || 0) >= 15 || f.dominantAxis === 'security' || f.dominantAxis === 'both';
  if (opts.axisFilter === 'privacy') return (f.privacyScore || 0) >= 15 || f.dominantAxis === 'privacy' || f.dominantAxis === 'both';
  return true;
}

export const matchesPresetFilter = (f: AuditFlowRecord, preset: AuditPresetFilter): boolean =>
  preset === 'actionable' ? isActionableFlow(f) : preset === 'uploading' ? isUploadingFlow(f) : preset === 'direct_ip' ? Boolean(f.isDirectIp) : preset === 'pcdn' ? isPcdnOrClusterFlow(f) : true;

export function computeFlowsTelemetry(flows: AuditFlowRecord[]): AuditFlowTelemetry {
  let activeFlowCount = 0, activeConnCount = 0, liveUploadBps = 0, liveDownloadBps = 0, uploadBytes = 0, downloadBytes = 0, directIpCount = 0, whitelistedCount = 0;
  for (const f of flows) {
    const act = Number(f.activeConns || 0);
    if (act > 0) { activeFlowCount++; activeConnCount += act; liveUploadBps += Number(f.currentUploadBps || 0); liveDownloadBps += Number(f.currentDownloadBps || 0); }
    uploadBytes += Number(f.uploadBytes || 0); downloadBytes += Number(f.downloadBytes || 0);
    if (f.isDirectIp) directIpCount++;
    if (f.state === 'whitelisted') whitelistedCount++;
  }
  return { count: flows.length, activeFlowCount, activeConnCount, liveUploadBps, liveDownloadBps, uploadBytes, downloadBytes, directIpCount, whitelistedCount };
}

const compareRisk = (a: AuditFlowRecord, b: AuditFlowRecord) =>
  (stateRank(b.state) - stateRank(a.state)) || (threatRank(b.threat) - threatRank(a.threat)) ||
  ((b.riskScore || 0) - (a.riskScore || 0)) || ((b.activeConns || 0) - (a.activeConns || 0)) || ((b.uploadBytes || 0) - (a.uploadBytes || 0));

export function sortAuditFlows(flows: AuditFlowRecord[], sortBy: AuditSortKey, sortDir: 'asc' | 'desc'): AuditFlowRecord[] {
  const sign = sortDir === 'asc' ? -1 : 1;
  return [...flows].sort((a, b) => {
    const totA = (a.uploadBytes || 0) + (a.downloadBytes || 0), totB = (b.uploadBytes || 0) + (b.downloadBytes || 0);
    switch (sortBy) {
      case 'latest': return (getFlowSeenTimestamp(b) - getFlowSeenTimestamp(a)) * sign || ((b.activeConns || 0) - (a.activeConns || 0)) || getFlowCacheKey(a).localeCompare(getFlowCacheKey(b));
      case 'live_total': return (((b.currentUploadBps || 0) + (b.currentDownloadBps || 0)) - ((a.currentUploadBps || 0) + (a.currentDownloadBps || 0)) || totB - totA) * sign;
      case 'live_up': return (((b.currentUploadBps || 0) - (a.currentUploadBps || 0)) || ((b.uploadBytes || 0) - (a.uploadBytes || 0))) * sign;
      case 'live_down': return (((b.currentDownloadBps || 0) - (a.currentDownloadBps || 0)) || ((b.downloadBytes || 0) - (a.downloadBytes || 0))) * sign;
      case 'total': return (totB - totA) * sign || (b.riskScore || 0) - (a.riskScore || 0);
      case 'upload': return ((b.uploadBytes || 0) - (a.uploadBytes || 0)) * sign || (b.riskScore || 0) - (a.riskScore || 0);
      case 'download': return ((b.downloadBytes || 0) - (a.downloadBytes || 0)) * sign || (b.riskScore || 0) - (a.riskScore || 0);
      case 'ratio': return ((b.uploadRatio || 0) - (a.uploadRatio || 0)) * sign || (b.uploadBytes || 0) - (a.uploadBytes || 0);
      case 'risk': return compareRisk(a, b) * sign;
      default: return (((b.activeConns || 0) > 0 ? 1 : 0) - ((a.activeConns || 0) > 0 ? 1 : 0) || compareRisk(a, b)) * sign;
    }
  });
}

export function filterAndSortAuditFlows(normalizedFlows: AuditFlowRecord[], report: AuditReport | null, opts: AuditFilterOptions) {
  const q = opts.searchQuery.trim().toLowerCase(), matchedDevMACs = new Set<string>();
  if (q) for (const d of report?.devices || []) if (d.deviceMac && d.deviceIp.toLowerCase() === q) matchedDevMACs.add(d.deviceMac.toLowerCase());
  const baseFlows = normalizedFlows.filter((f) => matchesBaseFilters(f, opts, matchedDevMACs));
  const presetCounts: AuditPresetCounts = { all: baseFlows.length, actionable: 0, uploading: 0, direct_ip: 0, pcdn: 0 };
  for (const f of baseFlows) {
    if (isActionableFlow(f)) presetCounts.actionable++;
    if (isUploadingFlow(f)) presetCounts.uploading++;
    if (f.isDirectIp) presetCounts.direct_ip++;
    if (isPcdnOrClusterFlow(f)) presetCounts.pcdn++;
  }
  const afterPreset = opts.preset === 'all' ? baseFlows : baseFlows.filter((f) => matchesPresetFilter(f, opts.preset));
  return { baseFlows, filteredFlows: sortAuditFlows(afterPreset, opts.sortBy, opts.sortDir), presetCounts };
}

export function groupFlowsByTarget(flows: AuditFlowRecord[], sortBy: AuditSortKey, sortDir: 'asc' | 'desc'): AuditTargetGroup[] {
  const map = new Map<string, AuditTargetGroup>();
  for (const f of flows) {
    const key = (f.target || getFlowCacheKey(f)).toLowerCase();
    let g = map.get(key);
    if (!g) {
      g = {
        targetKey: key, target: f.target, sampleFlow: f, flows: [], deviceCount: 0, deviceLabels: [],
        activeConns: 0, connCount: 0, uploadBytes: 0, downloadBytes: 0, currentUploadBps: 0, currentDownloadBps: 0,
        maxRiskScore: f.riskScore || 0, maxThreat: f.threat || 'normal', maxThreatLabel: f.threatLabel || '正常',
        isDirectIp: Boolean(f.isDirectIp), appName: f.appName || '', pcdnKind: f.pcdnKind || '',
        allWhitelisted: f.state === 'whitelisted', lastSeenUnix: getFlowSeenTimestamp(f), lastSeen: f.lastSeen || '',
      };
      map.set(key, g);
    }
    g.flows.push(f);
    g.activeConns += Number(f.activeConns || 0);
    g.connCount += Math.max(Number(f.activeConns || 0), Number(f.connCount || 1));
    g.uploadBytes += Number(f.uploadBytes || 0); g.downloadBytes += Number(f.downloadBytes || 0);
    g.currentUploadBps += Number(f.currentUploadBps || 0); g.currentDownloadBps += Number(f.currentDownloadBps || 0);
    if (f.state !== 'whitelisted') g.allWhitelisted = false;
    if (!g.appName && f.appName) g.appName = f.appName;
    if (!g.pcdnKind && f.pcdnKind) g.pcdnKind = f.pcdnKind;
    const ts = getFlowSeenTimestamp(f);
    if (ts > g.lastSeenUnix) { g.lastSeenUnix = ts; g.lastSeen = f.lastSeen || g.lastSeen; }
    if (threatRank(f.threat) > threatRank(g.maxThreat) || (threatRank(f.threat) === threatRank(g.maxThreat) && (f.riskScore || 0) > g.maxRiskScore)) {
      g.maxRiskScore = f.riskScore || 0; g.maxThreat = f.threat || 'normal'; g.maxThreatLabel = f.threatLabel || '正常'; g.sampleFlow = f;
    }
  }
  const groups = Array.from(map.values());
  for (const g of groups) {
    const devMap = new Map<string, string>();
    for (const f of g.flows) { const id = f.deviceIp || f.deviceMac || 'unknown'; if (!devMap.has(id)) devMap.set(id, f.deviceName || f.deviceIp || '未知设备'); }
    g.deviceCount = devMap.size; g.deviceLabels = Array.from(devMap.values());
  }
  const sign = sortDir === 'asc' ? -1 : 1;
  return groups.sort((a, b) => {
    const riskCmp = (threatRank(b.maxThreat) - threatRank(a.maxThreat)) || (b.maxRiskScore - a.maxRiskScore);
    if (sortBy === 'latest') return (b.lastSeenUnix - a.lastSeenUnix) * sign;
    if (sortBy === 'live_up') return (b.currentUploadBps - a.currentUploadBps || b.uploadBytes - a.uploadBytes) * sign;
    if (sortBy === 'live_down') return (b.currentDownloadBps - a.currentDownloadBps || b.downloadBytes - a.downloadBytes) * sign;
    if (sortBy === 'upload') return (b.uploadBytes - a.uploadBytes) * sign;
    if (sortBy === 'download') return (b.downloadBytes - a.downloadBytes) * sign;
    if (sortBy === 'ratio') return ((b.uploadBytes / Math.max(1, b.downloadBytes)) - (a.uploadBytes / Math.max(1, a.downloadBytes))) * sign;
    if (sortBy === 'risk') return (riskCmp || b.uploadBytes - a.uploadBytes) * sign;
    return (((b.activeConns > 0 ? 1 : 0) - (a.activeConns > 0 ? 1 : 0)) || riskCmp || (b.deviceCount - a.deviceCount) || (b.uploadBytes - a.uploadBytes)) * sign;
  });
}
