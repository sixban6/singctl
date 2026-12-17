export interface ConnectionCapabilities {
  clashApi: boolean;
  ssKill: boolean;
  nftables: boolean;
  fail2ban: boolean;
  remoteRpc: boolean;
  udpKill: boolean;
}

export interface ConnectionKPI {
  proxyActive: number;
  proxyHy2: number;
  proxyReality: number;
  hostExternal: number;
  hostSsh: number;
  hostSynRecv: number;
  suspectPeers: number;
  activeBans: number;
  whitelistCount: number;
  upBps: number;
  downBps: number;
}

export interface ProxyConnectionItem {
  id: string;
  network: string;
  type: string;
  protocol: string;
  inboundType?: string;
  inboundTag?: string;
  user?: string;
  sourceIp: string;
  sourcePort?: string;
  destIp: string;
  destPort: string;
  host: string;
  sniffHost?: string;
  target: string;
  rootDomain: string;
  isIp: boolean;
  chains: string[];
  outbound: string;
  rule?: string;
  rulePayload?: string;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  uploadBps: number;
  downloadBps: number;
  start: string;
  durationSec: number;
}

export interface ProxyConnectionsSnapshot {
  enabled: boolean;
  reachable: boolean;
  sourceMode: 'caddy_l4_loopback' | 'direct' | string;
  totalCount: number;
  upBps: number;
  downBps: number;
  uploadTotal: number;
  downloadTotal: number;
  items: ProxyConnectionItem[];
  message?: string;
}

export interface HostSocketItem {
  proto: 'tcp' | 'udp' | string;
  state: string;
  recvQ: number;
  sendQ: number;
  localIp: string;
  localPort: number;
  peerIp: string;
  peerPort: number;
  process?: string;
  pid?: number;
  service?: string;
}

export interface HostSocketsView {
  items: HostSocketItem[];
  sshPorts: number[];
  truncated?: boolean;
  totalRawSockets: number;
}

export interface UnifiedBanRecord {
  target: string;
  scope: 'dynamic_v4' | 'dynamic_v6' | 'forever' | 'fail2ban' | 'webui_429' | string;
  sources: string[];
  expiresSec?: number;
  builtin?: boolean;
  reason?: string;
  isIp6?: boolean;
}

export interface WhitelistSnapshot {
  builtin: string[];
  custom: string[];
  liveExtra?: string[];
}

export interface GeoInfo {
  ip?: string;
  country?: string;
  countryCode?: string;
  flag?: string;
  geo?: string;
}

export interface ConnectionFleetNodeMeta {
  id: string;
  name: string;
  host: string;
  online: boolean;
  domain?: string;
  fwDrift?: boolean;
}

export interface NodeConnectionsSnapshot {
  node?: string;
  capabilities: ConnectionCapabilities;
  kpi: ConnectionKPI;
  proxy: ProxyConnectionsSnapshot;
  host: HostSocketsView;
  bans: UnifiedBanRecord[];
  whitelist: WhitelistSnapshot;
  fetchedAt: string;
  geoMap?: Record<string, GeoInfo>;
  fleetNodes?: ConnectionFleetNodeMeta[];
}

export interface CloseProxyFilter {
  mode?: 'id' | 'ids' | 'filter' | 'all';
  id?: string;
  ids?: string[];
  target?: string;
  rootDomain?: string;
  outbound?: string;
  protocol?: string;
  user?: string;
  sourceIp?: string;
}

export interface KillHostConnReq {
  node?: string;
  mode: 'socket' | 'peer';
  proto?: string;
  localIp?: string;
  localPort?: number;
  peerIp: string;
  peerPort?: number;
  alsoBan?: { enabled: boolean; ttl: string; reason?: string };
}

export interface BanTargetReq {
  node?: string;
  target: string;
  ttl: string;
  scope?: string;
  killActive?: boolean;
  reason?: string;
}

export interface UnbanTargetReq {
  node?: string;
  target: string;
  scope?: string;
  includeCustomForever?: boolean;
}

export interface ConnOpResponse {
  ok?: boolean;
  message?: string;
  closed?: number;
  failed?: number;
  killedSockets?: number;
  banned?: boolean;
  udpWarning?: string;
  target?: string;
}
