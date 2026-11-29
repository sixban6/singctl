import { HomeDomainDeviceUpsertPayload, HomeDomainOverviewResponse, HomeDomainSettingsPayload, HomeDomainVerifyReport } from '../types';
import { request, sendJson } from './session';

export const homeDomainApi = {
  getHomeDomain: () => request<HomeDomainOverviewResponse>('/api/home-domain', { timeoutMs: 12000 }),
  saveHomeDomainSettings: (payload: HomeDomainSettingsPayload) => sendJson<HomeDomainOverviewResponse>('PUT', '/api/home-domain/settings', payload, 20000),
  upsertHomeDomainDevice: (payload: HomeDomainDeviceUpsertPayload) => sendJson<HomeDomainOverviewResponse>('POST', '/api/home-domain/devices', payload, 20000),
  deleteHomeDomainDevice: (alias: string) => sendJson<HomeDomainOverviewResponse>('DELETE', `/api/home-domain/devices/${encodeURIComponent(alias)}`, undefined, 20000),
  verifyHomeDomain: () => sendJson<HomeDomainVerifyReport>('POST', '/api/home-domain/verify', {}, 15000),
};
