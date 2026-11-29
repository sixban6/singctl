import { SourceUpsertInput, SubscriptionAccessLogItem, SubscriptionPreviewResponse, SubscriptionRiskSummary, SubscriptionSourceItem, SubscriptionsResponse } from '../types';
import { MEDIUM_OP_TIMEOUT_MS, request, sendJson } from './http';

export const subscriptionsApi = {
  getSubscriptions: () => request<SubscriptionsResponse>('/api/server/subscriptions'),
  upsertSubSource: (input: SourceUpsertInput) => sendJson<{ message: string; source: SubscriptionSourceItem }>('POST', '/api/server/subscriptions/sources', input, MEDIUM_OP_TIMEOUT_MS),
  refreshSubSources: (name?: string) => sendJson<{ message: string; warning?: string; sources: SubscriptionSourceItem[] }>('POST', '/api/server/subscriptions/sources/refresh', name ? { name } : {}, MEDIUM_OP_TIMEOUT_MS),
  deleteSubSource: (name: string) => sendJson<{ message: string }>('DELETE', `/api/server/subscriptions/sources?name=${encodeURIComponent(name)}`, { name }),
  rotateSubKey: () => sendJson<{ message: string; substoreKey: string; subscriptionUrl: string }>('POST', '/api/server/subscriptions/rotate-key', {}),
  previewSubscription: (target: string) => request<SubscriptionPreviewResponse>(`/api/server/subscriptions/preview?target=${encodeURIComponent(target)}`),
  getSubscriptionAuditLogs: () => request<{ logs: SubscriptionAccessLogItem[]; riskSummary?: SubscriptionRiskSummary; bannedIps?: string[] }>('/api/server/subscriptions/audit'),
  clearSubscriptionAuditLogs: () => sendJson<{ message: string }>('DELETE', '/api/server/subscriptions/audit', {}),
};
