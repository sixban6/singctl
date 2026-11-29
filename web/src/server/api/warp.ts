import { WarpConnectionsResponse, WarpDaemonStatus, WarpDiagnoseResponse, WarpQuickSwitchResponse, WarpRoutingConfig, WarpRoutingStatusResponse, WarpRoutingUpdateResponse } from '../types';
import { LONG_OP_TIMEOUT_MS, MEDIUM_OP_TIMEOUT_MS, request, sendJson } from './http';

const withNodeScope = (opts?: { node?: string; viewNode?: string; syncCluster?: boolean }) => ({
  node: opts?.node || 'local', viewNode: opts?.viewNode || opts?.node || 'local', syncCluster: Boolean(opts?.syncCluster),
});

export const warpApi = {
  getWarpDiagnose: () => request<WarpDiagnoseResponse>('/api/server/warp/diagnose', { timeoutMs: 12000 }),
  getWarpRouting: (refresh = false, node = 'local') =>
    request<WarpRoutingStatusResponse>(`/api/server/warp/routing?node=${encodeURIComponent(node)}${refresh ? '&refresh=1' : ''}`, { timeoutMs: node === 'local' && !refresh ? undefined : MEDIUM_OP_TIMEOUT_MS }),
  updateWarpRouting: (routing: WarpRoutingConfig, opts?: { node?: string; viewNode?: string; syncCluster?: boolean }) =>
    sendJson<WarpRoutingUpdateResponse>('PUT', '/api/server/warp/routing', { ...routing, ...withNodeScope(opts) }, MEDIUM_OP_TIMEOUT_MS),
  quickSwitchWarpTarget: (target: string, outbound: 'WARP' | 'DC', opts?: { node?: string; viewNode?: string; syncCluster?: boolean }) =>
    sendJson<WarpQuickSwitchResponse>('POST', '/api/server/warp/quick-switch', { target, outbound, ...withNodeScope(opts) }, MEDIUM_OP_TIMEOUT_MS),
  getWarpConnections: (query = '', outbound: 'all' | 'DC' | 'WARP' = 'all', node = 'local') =>
    request<WarpConnectionsResponse>(`/api/server/warp/connections?node=${encodeURIComponent(node)}&q=${encodeURIComponent(query)}&outbound=${encodeURIComponent(outbound)}`),
  runWarpAction: (action: 'rekey' | 'ensure' | 'enable_telemetry', node = 'local') =>
    sendJson<{ message: string; warpIp?: string; warpLoc?: string; daemon: WarpDaemonStatus; nodes?: any[]; results?: any[] }>('POST', '/api/server/warp/action', { action, node }, action === 'ensure' || node === 'all' ? LONG_OP_TIMEOUT_MS : MEDIUM_OP_TIMEOUT_MS),
};
