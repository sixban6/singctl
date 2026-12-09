import { ClientNTPApplyResponse, ClientNTPClockProbeResult, ClientNTPConfig, ClientNTPStatusReport } from '../types';
import { request, sendJson } from './session';

export const ntpApi = {
  getNTPStatus: (fresh = false) => request<ClientNTPStatusReport>(fresh ? '/api/ntp/status?fresh=1' : '/api/ntp/status'),
  saveNTPConfig: (payload: ClientNTPConfig) => sendJson<ClientNTPApplyResponse>('PUT', '/api/ntp/config', payload, 90000),
  forceNTPSync: () => sendJson<{ ok: boolean; message: string; status: ClientNTPStatusReport }>('POST', '/api/ntp/sync', {}),
  probeNTPClock: () => sendJson<{ ok: boolean; probe: ClientNTPClockProbeResult }>('POST', '/api/ntp/probe', {}),
};
