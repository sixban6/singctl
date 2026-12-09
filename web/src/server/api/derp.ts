import { ServerDerpApplyResponse, ServerDerpConfig, ServerDerpStatus } from '../types';
import { LONG_OP_TIMEOUT_MS, request, sendJson } from './http';

export const derpApi = {
  getDerpStatus: () => request<ServerDerpStatus>('/api/server/derp'),
  saveDerpConfig: (payload: ServerDerpConfig) => sendJson<ServerDerpApplyResponse>('PUT', '/api/server/derp', payload, LONG_OP_TIMEOUT_MS),
  renewDerpCert: () => sendJson<ServerDerpStatus>('POST', '/api/server/derp/renew', {}, LONG_OP_TIMEOUT_MS),
};
