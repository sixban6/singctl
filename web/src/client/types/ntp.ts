export interface ClientNTPQuickStatus {
  supported: boolean;
  enabled: boolean;
  installed: boolean;
  running: boolean;
}

export interface ClientNTPConfig {
  enabled: boolean;
  profile?: 'balanced' | 'strict' | string;
  servers?: string[];
  enableNts?: boolean;
  serveLan?: boolean;
  dhcpOption42?: boolean;
  interceptLan?: boolean;
  minSources?: number;
  maxDelayMs?: number;
  maxDelayRatio?: number;
}

export interface ClientNTPTrackingInfo {
  refId: string;
  refName: string;
  stratum: number;
  systemOffsetMs: number;
  lastOffsetMs: number;
  rmsOffsetMs: number;
  freqPpm: number;
  rootDelayMs: number;
  rootDispersionMs: number;
  leapStatus: string;
  synchronized: boolean;
}

export interface ClientNTPSourceInfo {
  mode: string;
  state: '*' | '+' | '-' | '?' | 'x' | '~' | string;
  stateLabel: string;
  name: string;
  stratum: number;
  pollSec: number;
  reachOctal: string;
  reachPercent: number;
  lastRxSec: number;
  offsetMs: number;
  errorMarginMs: number;
}

export interface ClientNTPClockProbeResult {
  server: string;
  offsetMs: number;
  rttMs: number;
  stratum: number;
  checkedAt: string;
}

export interface ClientNTPStatusReport {
  supported: boolean;
  enabled: boolean;
  installed: boolean;
  running: boolean;
  synchronized: boolean;
  version?: string;
  supportsNts: boolean;
  packageManager?: string;
  serviceName?: string;
  configPath?: string;
  prevService?: string;
  activeSystemClock?: string;
  lanIp?: string;
  hardwareEligible: boolean;
  hardwareWarning?: string;
  config: ClientNTPConfig;
  tracking?: ClientNTPTrackingInfo;
  sources?: ClientNTPSourceInfo[];
  syncedSources: number;
  totalSources: number;
  rejectedSources: number;
  consensusReached: boolean;
  lastProbe?: ClientNTPClockProbeResult;
  warnings?: string[];
}

export interface ClientNTPApplyResponse {
  ok: boolean;
  message: string;
  warnings?: string[];
  status: ClientNTPStatusReport;
}
