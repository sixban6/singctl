import {
  ClientGatewayConfigResponse, FirewallApplyPayload, FirewallLogEvent, FirewallOverviewResponse, FlowOffloadApplyResponse,
  GatewayIPv6Mode, GatewayRoleMode, GatewayWorkMode, ModemCredentialsSummary, ModemProxySessionInfo, ModemProxyStatusInfo,
  ModemStatusResponse, TailscaleConfigResponse, TailscaleMeshSaveRequest, TailscaleMeshSaveResponse, TailscaleMeshTopologyResponse,
  TailscaleP2PAssistConfig, TailscaleP2PPokeResult, TailscaleP2PReport, TailscaleUpgradePreflight, TailscaleUpgradeStatusResponse, WatchdogReport,
} from '../types';
import { request, sendJson } from './session';

export const networkApi = {
  getGateway: () => request<ClientGatewayConfigResponse>('/api/gateway'),
  saveGateway: (payload: { mode: GatewayRoleMode; workMode?: GatewayWorkMode; mainRouterIP?: string; sideRouterIP?: string; sideRouterFailover?: boolean; lanIface?: string; ipv6Mode?: GatewayIPv6Mode }) =>
    sendJson<ClientGatewayConfigResponse & { ok: boolean; appliedLive: boolean; message: string }>('PUT', '/api/gateway', payload),
  saveGatewayFlowOffload: (payload: { enabled: boolean }) => sendJson<FlowOffloadApplyResponse>('PUT', '/api/gateway/flow-offload', payload),
  getModemStatus: () => request<ModemStatusResponse>('/api/modem/status'),
  saveModemConfig: (payload: { modemIP: string }) => sendJson<{ ok: boolean; message: string; status: ModemStatusResponse }>('PUT', '/api/modem/config', payload),
  saveModemBridge: (payload: { enabled: boolean; modemIP?: string }) => sendJson<{ ok: boolean; message: string; status: ModemStatusResponse }>('PUT', '/api/modem/bridge', payload),
  openModemConsole: (payload?: { scheme?: string; ip?: string; port?: number }) => sendJson<{ ok: boolean; session: ModemProxySessionInfo; console: ModemProxyStatusInfo }>('POST', '/api/modem/console/open', payload || {}),
  closeModemConsole: () => sendJson<{ ok: boolean; running: boolean; console: ModemProxyStatusInfo }>('POST', '/api/modem/console/close', {}),
  saveModemCredentials: (payload: { slot: 'super' | 'user'; username?: string; password?: string; clear?: boolean }) => sendJson<{ ok: boolean; message: string; credentials: ModemCredentialsSummary }>('PUT', '/api/modem/credentials', payload),
  useModemCredential: (payload: { slot: 'super' | 'user' }) => sendJson<{ ok: boolean; slot: 'super' | 'user'; username: string; password: string }>('POST', '/api/modem/credentials/use', payload),
  getTailscaleConfig: () => request<TailscaleConfigResponse>('/api/tailscale/config'),
  saveTailscaleConfig: (payload: { authKey?: string; clearAuthKey?: boolean; subnets?: string; useBuild?: boolean }) => sendJson<{ ok: boolean } & TailscaleConfigResponse>('PUT', '/api/tailscale/config', payload),
  getTailscaleP2P: () => request<TailscaleP2PReport>('/api/tailscale/p2p'),
  getTailscaleMesh: () => request<TailscaleMeshTopologyResponse>('/api/tailscale/mesh'),
  saveTailscaleMesh: (payload: TailscaleMeshSaveRequest) => sendJson<TailscaleMeshSaveResponse>('PUT', '/api/tailscale/mesh', payload),
  saveTailscaleP2P: (payload: TailscaleP2PAssistConfig) => sendJson<TailscaleP2PReport>('PUT', '/api/tailscale/p2p', payload),
  pokeTailscaleP2P: (payload: { id?: string; name?: string }) => sendJson<TailscaleP2PPokeResult>('POST', '/api/tailscale/p2p/poke', payload),
  getTailscaleUpgradePreflight: () => request<TailscaleUpgradePreflight>('/api/tailscale/upgrade/preflight'),
  getTailscaleUpgradeStatus: (timeoutMs = 3000) => request<TailscaleUpgradeStatusResponse>('/api/tailscale/upgrade/status', { timeoutMs }),
  getFirewallOverview: (params?: { scope?: string; search?: string; sort?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.scope && params.scope !== 'all') qs.set('scope', params.scope);
    if (params?.search) qs.set('search', params.search);
    if (params?.sort) qs.set('sort', params.sort);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.pageSize) qs.set('pageSize', String(params.pageSize));
    const q = qs.toString();
    return request<FirewallOverviewResponse>(`/api/firewall/overview${q ? `?${q}` : ''}`);
  },
  getFirewallLogs: (limit = 50) => request<{ ok: boolean; events: FirewallLogEvent[] }>(`/api/firewall/logs?limit=${limit}`),
  applyFirewall: (payload: FirewallApplyPayload) => sendJson<{ ok: boolean; message: string; overview: FirewallOverviewResponse }>('POST', '/api/firewall/apply', payload),
  disableFirewall: () => sendJson<{ ok: boolean; message: string; overview: FirewallOverviewResponse }>('POST', '/api/firewall/disable', {}),
  banFirewallTarget: (payload: { target: string; scope: 'dynamic' | 'forever'; timeoutDays?: number }) => sendJson<{ ok: boolean; target: string; scope: string; message: string; overview: FirewallOverviewResponse }>('POST', '/api/firewall/ban', payload),
  unbanFirewallTarget: (payload: { target: string; scope?: string }) => sendJson<{ ok: boolean; message: string; overview: FirewallOverviewResponse }>('POST', '/api/firewall/unban', payload),
  clearDynamicFirewallBans: (family: 'all' | 'ipv4' | 'ipv6' = 'all') => sendJson<{ ok: boolean; message: string; overview: FirewallOverviewResponse }>('POST', '/api/firewall/clear-dynamic', { family }),
  manageFirewallWhitelist: (action: 'add' | 'remove', target: string) => sendJson<{ ok: boolean; target: string; whitelist: string[]; message: string; overview: FirewallOverviewResponse }>('POST', '/api/firewall/whitelist', { action, target }),
  getWatchdog: () => request<WatchdogReport>('/api/watchdog'),
  updateWatchdogConfig: (payload: Record<string, unknown>) => sendJson<WatchdogReport & { ok?: boolean; message?: string; report?: WatchdogReport }>('PUT', '/api/watchdog/config', payload),
  runWatchdogPatrol: () => sendJson<{ message?: string; events?: { summary: string }[]; report?: WatchdogReport }>('POST', '/api/watchdog/patrol', {}),
};
