import { CamouflageDefaultsResponse, CamouflageReport, CheckUpdateResponse, ServerSocketTuneApplyResponse, ServerSocketTuneStatus } from '../types';
import { LONG_OP_TIMEOUT_MS, MEDIUM_OP_TIMEOUT_MS, request, sendJson } from './http';

export const servicesApi = {
  serviceAction: (service: string, action: 'start' | 'stop' | 'restart' | 'reload') => sendJson<{ message: string }>('POST', '/api/server/service/action', { service, action }, MEDIUM_OP_TIMEOUT_MS),
  checkServiceUpdate: (service: string) => request<CheckUpdateResponse>(`/api/server/service/check-update?service=${encodeURIComponent(service)}`, { timeoutMs: 25000 }),
  upgradeService: (service: string) => sendJson<{ message: string; willRestartUI?: boolean; results?: any[] }>('POST', '/api/server/service/upgrade', { service }, LONG_OP_TIMEOUT_MS),
  getServiceConfig: (service: string) => request<{ service: string; path: string; content: string }>(`/api/server/service/config?service=${encodeURIComponent(service)}`),
  updateServiceConfig: (service: string, content: string) => sendJson<{ message: string }>('PUT', '/api/server/service/config', { service, content }),
  enableBBR: () => sendJson<{ message: string; bbr: boolean }>('POST', '/api/server/bbr'),
  getSocketTune: () => request<ServerSocketTuneStatus>('/api/server/socket-tune'),
  applySocketTune: (payload: { defaultPreset?: 'auto' | '4m' | '8m'; restartCaddy?: boolean }) => sendJson<ServerSocketTuneApplyResponse>('POST', '/api/server/socket-tune', payload, MEDIUM_OP_TIMEOUT_MS),
  updateSNI: (sni: string) => sendJson<{ message: string; sni: string }>('PUT', '/api/server/sni', { sni }, MEDIUM_OP_TIMEOUT_MS),
  regeneratePath: () => sendJson<{ message: string; path: string; httpsUrl: string }>('POST', '/api/server/path/regenerate', undefined, MEDIUM_OP_TIMEOUT_MS),
  regenerateMaskSite: () => sendJson<{ message: string; meta: any }>('POST', '/api/server/mask-site/regenerate', undefined, MEDIUM_OP_TIMEOUT_MS),
  getCamouflageDefaults: () => request<CamouflageDefaultsResponse>('/api/server/camouflage/defaults'),
  runCamouflageProbe: (input: { ip?: string; domain?: string; sni?: string; ports?: string; timeoutSec?: number }) => sendJson<CamouflageReport>('POST', '/api/server/camouflage/probe', input, MEDIUM_OP_TIMEOUT_MS),
};
