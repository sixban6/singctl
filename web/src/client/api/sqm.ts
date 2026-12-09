import {
  ClientSQMApplyResponse,
  ClientSQMBufferbloatReport,
  ClientSQMConfig,
  ClientSQMProbePayload,
  ClientSQMStatusReport,
} from '../types';
import { request, sendJson } from './session';

export const sqmApi = {
  getSQMStatus: (fresh = false) => request<ClientSQMStatusReport>(fresh ? '/api/sqm/status?fresh=1' : '/api/sqm/status'),
  saveSQMConfig: (payload: ClientSQMConfig) => sendJson<ClientSQMApplyResponse>('PUT', '/api/sqm', payload, 90000),
  probeSQMBufferbloat: (payload: string | ClientSQMProbePayload = '') => {
    const body: ClientSQMProbePayload = typeof payload === 'string' ? { wanInterface: payload } : payload;
    return sendJson<{ ok: boolean; report: ClientSQMBufferbloatReport }>('POST', '/api/sqm/probe', body, 60000);
  },
};
