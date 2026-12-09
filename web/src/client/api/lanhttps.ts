import {
  ClientLANHTTPSApplyResponse,
  ClientLANHTTPSCFZonesResponse,
  ClientLANHTTPSConfig,
  ClientLANHTTPSStatusReport,
} from '../types';
import { request, sendJson } from './session';

export const lanHttpsApi = {
  getLANHTTPSStatus: () => request<ClientLANHTTPSStatusReport>('/api/lan-https'),
  saveLANHTTPSConfig: (payload: ClientLANHTTPSConfig) =>
    sendJson<ClientLANHTTPSApplyResponse>('PUT', '/api/lan-https', payload, 180000),
  deleteLANHTTPSRoute: (host: string) =>
    sendJson<ClientLANHTTPSApplyResponse>('DELETE', `/api/lan-https/routes/${encodeURIComponent(host)}`, undefined, 60000),
  restoreLANHTTPSRoutes: (host?: string) =>
    sendJson<ClientLANHTTPSApplyResponse>('POST', '/api/lan-https/routes/restore', host ? { host } : {}, 60000),
  probeLANHTTPSCFZones: (cfDnsKey?: string, prefix?: string, useApex?: boolean) =>
    sendJson<ClientLANHTTPSCFZonesResponse>(
      'POST',
      '/api/lan-https/cf-zones',
      { cfDnsKey, ...(prefix !== undefined ? { prefix } : {}), ...(useApex ? { useApex: true } : {}) },
      20000,
    ),
  renewLANHTTPSCert: () =>
    sendJson<{ ok: boolean; status: ClientLANHTTPSStatusReport }>('POST', '/api/lan-https/renew', {}, 180000),
  getLANHTTPSCACertUrl: () => '/api/lan-https/ca.crt',
  getLANHTTPSAppleProfileUrl: () => '/api/lan-https/ca.mobileconfig',
};
