import {
  AdGuardCredentialsResponse, AdGuardUpstreamServerInfo, BrowserDoHCheckRequest, BrowserDoHCheckResponse,
  DNSBypassGuardSnapshot, DNSBypassGuardUpdateRequest, DNSConfigPreviewResponse, DNSLeakReport,
  DNSOverviewSnapshot, DNSSwitchEngineRequest, DNSSwitchEngineResponse, DNSUpstreamMode, UpstreamProbeReport,
} from '../types';
import { request, sendJson } from './session';

const getDNSOverview = () => request<DNSOverviewSnapshot>('/api/dns/overview');
const getDNSCredentials = () => request<AdGuardCredentialsResponse>('/api/dns/credentials');
const resetDNSCredentials = (username = '') => sendJson<AdGuardCredentialsResponse>('POST', '/api/dns/credentials/reset', { username });
const fetchDNSConfigPreview = () => request<DNSConfigPreviewResponse>('/api/dns/config-preview');
const switchDNSEngine = (payload: DNSSwitchEngineRequest) => sendJson<DNSSwitchEngineResponse>('POST', '/api/dns/engine', payload);
const setDNSProtection = (enabled: boolean, durationMinutes = 0) => sendJson<{ ok: boolean }>('POST', '/api/dns/protection', { enabled, durationMinutes });
const clearDNSCache = () => sendJson<{ ok: boolean }>('POST', '/api/dns/cache/clear', {});
const probeDNSUpstream = () => sendJson<UpstreamProbeReport>('POST', '/api/dns/probe', {});
const saveDNSUpstreams = (payload: { upstreams?: string[]; upstreamMode?: DNSUpstreamMode; resetDefault?: boolean }) =>
  sendJson<{ ok: boolean; upstreams: AdGuardUpstreamServerInfo[]; upstreamMode: DNSUpstreamMode; upstreamModeLabel: string; notes?: string[] }>('POST', '/api/dns/upstreams', payload);
const setDNSWhitelist = (action: 'add' | 'remove', domain: string) => sendJson<{ ok: boolean }>('POST', '/api/dns/whitelist', { action, domain });
const manageDNSRewrite = (action: 'add' | 'delete', domain: string, answer: string) => sendJson<{ ok: boolean }>('POST', '/api/dns/rewrites', { action, domain, answer });
const manageDNSFilter = (payload: { action: 'toggle' | 'add' | 'remove' | 'refresh'; url?: string; name?: string; enabled?: boolean }) => sendJson<{ ok: boolean }>('POST', '/api/dns/filters', payload);
const getDNSBypassGuard = () => request<DNSBypassGuardSnapshot>('/api/dns/bypass-guard');
const saveDNSBypassGuard = (payload: DNSBypassGuardUpdateRequest) => sendJson<{ ok: boolean; bypassGuard: DNSBypassGuardSnapshot }>('POST', '/api/dns/bypass-guard', payload);

export const dnsApi = {
  runDNSLeakTest: (mode: 'standard' | 'deep' = 'standard') => sendJson<DNSLeakReport>('POST', '/api/dns/leak-test', { mode }),
  checkBrowserDoH: (payload: BrowserDoHCheckRequest = {}) => sendJson<BrowserDoHCheckResponse>('POST', '/api/dns/browser-doh', payload),
  getDNSOverview, getDNSCredentials, resetDNSCredentials, fetchDNSConfigPreview, switchDNSEngine, setDNSProtection,
  clearDNSCache, probeDNSUpstream, saveDNSUpstreams, setDNSWhitelist, manageDNSRewrite, manageDNSFilter, getDNSBypassGuard, saveDNSBypassGuard,
  getAdGuardOverview: getDNSOverview, getAdGuardCredentials: getDNSCredentials, resetAdGuardCredentials: resetDNSCredentials,
  setAdGuardProtection: setDNSProtection, clearAdGuardCache: clearDNSCache, probeAdGuardUpstream: probeDNSUpstream,
  saveAdGuardUpstreams: saveDNSUpstreams, setAdGuardWhitelist: setDNSWhitelist, manageAdGuardRewrite: manageDNSRewrite, manageAdGuardFilter: manageDNSFilter,
};
