import { ClientSQMApplyResponse, ClientSQMBufferbloatReport, ClientSQMConfig, ClientSQMStatusReport } from '../types';
import { request, sendJson } from './session';

export const sqmApi = {
  getSQMStatus: (fresh = false) => request<ClientSQMStatusReport>(fresh ? '/api/sqm/status?fresh=1' : '/api/sqm/status'),
  saveSQMConfig: (payload: ClientSQMConfig) => sendJson<ClientSQMApplyResponse>('PUT', '/api/sqm', payload, 90000),
  probeSQMBufferbloat: (wanInterface = '') =>
    sendJson<{ ok: boolean; report: ClientSQMBufferbloatReport }>('POST', '/api/sqm/probe', { wanInterface }, 45000),
};
