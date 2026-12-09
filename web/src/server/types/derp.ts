export interface ServerDerpConfig {
  enabled: boolean;
  domain?: string;
  derpPort?: number;
  stunEnabled?: boolean;
  stunPort?: number;
  verifyClients?: boolean;
  useCaddyL4?: boolean;
  regionId?: number;
  regionCode?: string;
  regionName?: string;
}

export interface ServerDerpQuickSummary {
  enabled: boolean;
  running: boolean;
  domain?: string;
  derpPort: number;
  stunPort: number;
  useCaddyL4: boolean;
  verifyClients: boolean;
}

export interface ServerDerpCertSummary {
  valid: boolean;
  subject?: string;
  issuer?: string;
  sans?: string[];
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
}

export interface ServerDerpStatus {
  supported: boolean;
  enabled: boolean;
  running: boolean;
  binaryInstalled: boolean;
  binaryVersion?: string;
  caddyL4Active: boolean;
  certReady: boolean;
  cert?: ServerDerpCertSummary;
  derpPort: number;
  stunPort: number;
  stunEnabled: boolean;
  verifyClients: boolean;
  useCaddyL4: boolean;
  tailscaleDetected: boolean;
  tailscaleSocket?: string;
  domain?: string;
  publicHostname?: string;
  derpMapJson?: string;
  warnings?: string[];
  config: ServerDerpConfig;
}

export interface ServerDerpApplyResponse {
  ok: boolean;
  message: string;
  status: ServerDerpStatus;
}
