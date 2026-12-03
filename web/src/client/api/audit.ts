import {
  AuditAIConfig, AuditAIModelsResponse, AuditAIReview, AuditAppCatalogMutationResult, AuditAppCatalogUpsertRequest,
  AuditAppCatalogView, AuditBlockBatchItem, AuditBlockBatchResult, AuditDeviceAccessResult, AuditDeviceProfile,
  AuditDeviceProfileAISummary, AuditDeviceProfileRange, AuditFlowRecord, AuditHouseProfileOverview, AuditPersonGroup, AuditReport,
  AuditRouteRuleDeleteRequest, AuditRouteRuleResponse, AuditRouteRuleUpsertRequest,
} from '../types';
import { clientHttp, request, sendJson } from './session';

export const auditApi = {
  getAudit: (qs: URLSearchParams, signal?: AbortSignal) => request<AuditReport>(`/api/audit?${qs.toString()}`, { timeoutMs: 12000, ...(signal ? { signal } : {}) }),
  downloadAuditCSV: (qs: URLSearchParams, signal?: AbortSignal): Promise<string> => clientHttp.requestText(`/api/audit?${qs.toString()}`, signal ? { signal } : {}),
  getAuditAIConfig: () => request<AuditAIConfig>('/api/audit/ai-config'),
  saveAuditAIConfig: (payload: { baseUrl: string; apiKey: string; model: string }) => sendJson<{ ok: boolean; message: string; model: string }>('POST', '/api/audit/ai-config', payload),
  fetchAuditAIModels: (payload: { baseUrl: string; apiKey: string }) => sendJson<AuditAIModelsResponse>('POST', '/api/audit/ai-models', payload),
  reviewAuditBatch: (flows: AuditFlowRecord[], force = false) => sendJson<{ ok: boolean; usedRemote: boolean; results: Record<string, AuditAIReview> }>('POST', '/api/audit/ai-review', { flows, force }),
  blockAuditTarget: (target: string, sourceIp: string, reason: string) => sendJson<{ message?: string }>('POST', '/api/audit/block', { target, sourceIp, reason }),
  blockAuditBatch: (items: AuditBlockBatchItem[]) => sendJson<AuditBlockBatchResult>('POST', '/api/audit/block-batch', { items }),
  unblockAuditTarget: (target: string, sourceIp: string) => sendJson<{ message?: string }>('POST', '/api/audit/unblock', { target, sourceIp }),
  togglePCDNBlock: (enabled: boolean) => sendJson<{ ok?: boolean; pcdnBlockEnabled?: boolean; target?: string; configSaved?: boolean; singboxSynced?: boolean; killedConnections?: number; message?: string }>('POST', '/api/audit/pcdn-block', { enabled }),
  setAuditThrottle: (payload: { target: string; port?: number; rateKbps: number; comment?: string }) => sendJson<{ ok: boolean; action: 'throttled' | 'removed' | string; target: string; port?: number; rateKbps: number; message?: string }>('POST', '/api/audit/throttle', payload),
  whitelistAuditTarget: (action: 'add' | 'remove', target: string) => sendJson<{ ok: boolean; target: string; whitelist: string[]; message: string }>('POST', '/api/audit/whitelist', { action, target }),
  closeAuditConnections: (payload: { all?: boolean; connIds?: string[]; deviceIp?: string; target?: string; matchSuffix?: boolean; network?: string }) => sendJson<{ ok: boolean; closed: number; all: boolean; message: string }>('POST', '/api/audit/close-connections', payload),
  setAuditDeviceAccess: (deviceIp: string, allowOverseas: boolean) => sendJson<AuditDeviceAccessResult>('POST', '/api/audit/device-access', { deviceIp, allowOverseas }),
  upsertAuditRouteRule: (payload: AuditRouteRuleUpsertRequest) => sendJson<AuditRouteRuleResponse>('POST', '/api/audit/route-rule', payload),
  deleteAuditRouteRule: (payload: AuditRouteRuleDeleteRequest) => sendJson<AuditRouteRuleResponse>('DELETE', '/api/audit/route-rule', payload),
  getAuditDeviceProfile: (deviceIp: string, range: AuditDeviceProfileRange = '24h', signal?: AbortSignal) =>
    request<AuditDeviceProfile>(`/api/audit/device-profile?ip=${encodeURIComponent(deviceIp)}&range=${encodeURIComponent(range)}`, { timeoutMs: 8000, ...(signal ? { signal } : {}) }),
  clearAuditDeviceProfile: (deviceIp: string) =>
    sendJson<{ ok: boolean; cleared: boolean; deviceIp: string; message: string }>('DELETE', '/api/audit/device-profile', { deviceIp }),
  summarizeAuditDeviceProfile: (deviceIp: string, range: AuditDeviceProfileRange = '24h', force = false) =>
    sendJson<AuditDeviceProfileAISummary>('POST', '/api/audit/device-profile/ai', { deviceIp, range, force }, 28000),
  getAuditProfileOverview: (range: AuditDeviceProfileRange = '24h', fresh = false, signal?: AbortSignal) =>
    request<AuditHouseProfileOverview>(`/api/audit/profiles/overview?range=${encodeURIComponent(range)}${fresh ? '&fresh=1' : ''}`, { timeoutMs: 10000, ...(signal ? { signal } : {}) }),
  mergeAuditProfiles: (primaryIp: string, aliasIp: string) =>
    sendJson<{ ok: boolean; primaryIp: string; aliasIp: string; message: string }>('POST', '/api/audit/profiles/merge', { primaryIp, aliasIp }),
  splitAuditProfiles: (ipA: string, ipB?: string) =>
    sendJson<{ ok: boolean; message: string }>('POST', '/api/audit/profiles/split', { ipA, ipB }),
  saveAuditProfileMergeConfig: (enabled: boolean, autoThreshold: number, policyFollow?: boolean) =>
    sendJson<{ ok: boolean; enabled: boolean; autoThreshold: number; policyFollow?: boolean; policyThreshold?: number; policySummary?: string; message: string }>(
      'POST',
      '/api/audit/profiles/merge-config',
      { enabled, autoThreshold, ...(policyFollow !== undefined ? { policyFollow } : {}) },
    ),
  upsertAuditPerson: (payload: { id?: string; name: string; deviceIps: string[] }) =>
    sendJson<{ ok: boolean; person: AuditPersonGroup; persons: AuditPersonGroup[]; message: string }>('POST', '/api/audit/profiles/persons', payload),
  linkAuditPersonDevices: (payload: { ipA: string; ipB: string; name?: string }) =>
    sendJson<{ ok: boolean; person: AuditPersonGroup; persons: AuditPersonGroup[]; message: string }>('POST', '/api/audit/profiles/persons/link', payload),
  deleteAuditPerson: (payload: { id?: string; deviceIp?: string; associatedIps?: string[] }) =>
    sendJson<{ ok: boolean; removed?: boolean; persons: AuditPersonGroup[]; message: string }>('DELETE', '/api/audit/profiles/persons', payload),
  getAuditAppCatalog: (signal?: AbortSignal) =>
    request<AuditAppCatalogView>('/api/audit/app-catalog', { timeoutMs: 6000, ...(signal ? { signal } : {}) }),
  upsertAuditAppCatalog: (payload: AuditAppCatalogUpsertRequest) =>
    sendJson<AuditAppCatalogMutationResult>('POST', '/api/audit/app-catalog', payload),
  deleteAuditAppCatalog: (payload: { name: string; suffix?: string }) =>
    sendJson<AuditAppCatalogMutationResult>('DELETE', '/api/audit/app-catalog', payload),
};
