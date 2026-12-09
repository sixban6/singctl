export interface ClientLANHTTPSRoute {
  host: string;
  target: string;
  insecureSkipVerify?: boolean;
  enabled?: boolean;
}

export interface ClientLANHTTPSConfig {
  enabled: boolean;
  listenPort?: number;
  certMode?: 'local_ca' | 'acme_cf' | string;
  domain?: string;
  cfDnsKey?: string;
  clearCfDnsKey?: boolean;
  autoHomeDomain?: boolean;
  routes?: ClientLANHTTPSRoute[];
  excludedHosts?: string[];
}

export interface ClientLANHTTPSQuickSummary {
  supported: boolean;
  enabled: boolean;
  running: boolean;
  listenPort: number;
  certMode?: string;
}

export interface ClientLANHTTPSEffectiveRoute {
  host: string;
  target: string;
  insecureSkipVerify?: boolean;
  source: 'auto' | 'home_domain' | 'custom' | string;
}

export interface ClientLANHTTPSCertSummary {
  valid: boolean;
  subject?: string;
  issuer?: string;
  sans?: string[];
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
}

export interface ClientLANHTTPSStatusReport {
  supported: boolean;
  enabled: boolean;
  running: boolean;
  listenPort: number;
  certMode: string;
  listenAddrs?: string[];
  effectiveRoutes?: ClientLANHTTPSEffectiveRoute[];
  excludedHosts?: string[];
  lanIp?: string;
  dnsSynced: boolean;
  dnsEngine?: string;
  dnsWarnings?: string[];
  cert?: ClientLANHTTPSCertSummary;
  hasLocalCa: boolean;
  hasCfDnsKey: boolean;
  config: ClientLANHTTPSConfig;
  warnings?: string[];
}

export interface ClientLANHTTPSApplyResponse {
  ok: boolean;
  message: string;
  status: ClientLANHTTPSStatusReport;
}

export interface ClientLANHTTPSCFZone {
  id: string;
  name: string;
  status: string;
  suggestedSubdomain: string;
}

export interface ClientLANHTTPSCFZonesResponse {
  ok: boolean;
  zones: ClientLANHTTPSCFZone[];
}
