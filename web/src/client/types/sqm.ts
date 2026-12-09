export interface ClientSQMConfig {
  enabled: boolean;
  interface?: string;
  uploadKbps?: number;
  downloadKbps?: number;
  qdisc?: string;
  diffserv?: string;
  linkLayer?: string;
  overhead?: number;
  nat?: boolean;
  ackFilter?: boolean;
}

export interface ClientSQMQuickSummary {
  supported: boolean;
  enabled: boolean;
  installed: boolean;
  active: boolean;
  interface?: string;
}

export interface ClientSQMTCQueueStats {
  kind: string;
  handle?: string;
  bytes: number;
  packets: number;
  drops: number;
  overlimits: number;
}

export interface ClientSQMProbePayload {
  wanInterface?: string;
  planUploadMbps?: number;
  planDownloadMbps?: number;
}

export interface ClientSQMBufferbloatReport {
  wanInterface?: string;
  probeValid?: boolean;
  probeTarget?: string;
  downloadSource?: string;
  idleRttMs: number;
  idleLossPct: number;
  downloadRttMs: number;
  downloadDeltaMs: number;
  downloadLossPct: number;
  downloadMbps: number;
  uploadRttMs: number;
  uploadDeltaMs: number;
  uploadLossPct: number;
  uploadMbps: number;
  grade: string;
  shouldEnable: boolean;
  recommendedMode: 'not_needed' | 'upload_only' | 'bidirectional' | 'invalid_probe' | string;
  recommendedUploadKbps: number;
  recommendedDownloadKbps: number;
  reason: string;
  checkedAt: string;
}

export interface ClientSQMStatusReport {
  supported: boolean;
  enabled: boolean;
  installed: boolean;
  cakeModuleReady: boolean;
  active: boolean;
  ingressActive: boolean;
  interface?: string;
  packageManager?: string;
  cpuCount: number;
  hardwareEligible: boolean;
  hardwareWarning?: string;
  config: ClientSQMConfig;
  egressStats?: ClientSQMTCQueueStats;
  ingressStats?: ClientSQMTCQueueStats;
  lastProbe?: ClientSQMBufferbloatReport;
  warnings?: string[];
}

export interface ClientSQMApplyResponse {
  ok: boolean;
  message: string;
  warnings?: string[];
  status: ClientSQMStatusReport;
}
