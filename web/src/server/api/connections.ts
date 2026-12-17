import type {
  BanTargetReq,
  CloseProxyFilter,
  ConnOpResponse,
  KillHostConnReq,
  NodeConnectionsSnapshot,
  UnbanTargetReq,
} from '../types';
import { MEDIUM_OP_TIMEOUT_MS, request, sendJson } from './http';

export const connectionsApi = {
  getConnectionsSnapshot: (node = 'local', view = 'all', refresh = false) =>
    request<NodeConnectionsSnapshot>(
      `/api/server/connections/snapshot?node=${encodeURIComponent(node)}&view=${encodeURIComponent(view)}${refresh ? '&refresh=1' : ''}`,
    ),
  closeProxyConnections: (node: string, payload: { id?: string; filter?: CloseProxyFilter }) =>
    sendJson<ConnOpResponse>('POST', '/api/server/connections/proxy/close', { node, ...payload }, MEDIUM_OP_TIMEOUT_MS),
  killHostConnections: (req: KillHostConnReq) =>
    sendJson<ConnOpResponse>('POST', '/api/server/connections/host/kill', req, MEDIUM_OP_TIMEOUT_MS),
  banConnectionTarget: (req: BanTargetReq) =>
    sendJson<ConnOpResponse>('POST', '/api/server/connections/ban', req, MEDIUM_OP_TIMEOUT_MS),
  unbanConnectionTarget: (req: UnbanTargetReq) =>
    sendJson<ConnOpResponse>('POST', '/api/server/connections/unban', req, MEDIUM_OP_TIMEOUT_MS),
  addWhitelistTarget: (target: string, scope: 'local' | 'cluster' = 'local', node = 'local') =>
    sendJson<ConnOpResponse>('POST', `/api/server/connections/whitelist?node=${encodeURIComponent(node)}`, { action: 'add', target, scope }, MEDIUM_OP_TIMEOUT_MS),
  removeWhitelistTarget: (target: string, scope: 'local' | 'cluster' = 'local', node = 'local') =>
    sendJson<ConnOpResponse>('DELETE', `/api/server/connections/whitelist?node=${encodeURIComponent(node)}`, { action: 'remove', target, scope }, MEDIUM_OP_TIMEOUT_MS),
};
