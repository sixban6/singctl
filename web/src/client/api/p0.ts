import {
  DoctorReport, NotifyConfigDTO, NotifyConfigResponse, NotifyDeliveryResult, NotifyHistoryRecord,
  NotifySecretStatus, OOMShieldStatus, SafeCommitConfig, SafeCommitRollbackRecord, SafeCommitStatusResponse,
} from '../types';
import { request, sendJson } from './session';

export const p0Api = {
  getSafeCommitStatus: () => request<SafeCommitStatusResponse>('/api/safe-commit/status'),
  armSafeCommit: (body: { ttlSec?: number; reason?: string } = {}) => sendJson<{ ok: boolean; status: SafeCommitStatusResponse }>('POST', '/api/safe-commit/arm', body),
  confirmSafeCommit: (token?: string) => sendJson<{ ok: boolean; confirmed: boolean; status: SafeCommitStatusResponse }>('POST', '/api/safe-commit/confirm', token ? { token } : {}),
  rollbackSafeCommit: (trigger?: string) => sendJson<{ ok: boolean; record: SafeCommitRollbackRecord; status: SafeCommitStatusResponse }>('POST', '/api/safe-commit/rollback', trigger ? { trigger } : {}, 30000),
  protectTailscaleOOM: () => sendJson<{ ok: boolean; tailscaleOom: OOMShieldStatus; error?: string }>('POST', '/api/safe-commit/oom-protect', {}),
  saveSafeCommitConfig: (cfg: SafeCommitConfig) => sendJson<{ ok: boolean; config: SafeCommitConfig; tailscaleOom: OOMShieldStatus }>('PUT', '/api/safe-commit/config', cfg),
  getNotifyConfig: () => request<NotifyConfigResponse>('/api/notify/config'),
  saveNotifyConfig: (config: NotifyConfigDTO) => sendJson<{ ok: boolean; config: NotifyConfigDTO; secretStatus: NotifySecretStatus }>('PUT', '/api/notify/config', { config }),
  testNotify: (body: { channel?: string; config?: NotifyConfigDTO } = {}) => sendJson<{ ok: boolean; results: NotifyDeliveryResult[]; recentHistory: NotifyHistoryRecord[] }>('POST', '/api/notify/test', body, 25000),
  runDoctor: () => request<DoctorReport>('/api/doctor/run', { timeoutMs: 30000 }),
  runDoctorFix: (action: string) => sendJson<{ ok: boolean; action: string; message: string }>('POST', '/api/doctor/fix', { action }, 30000),
};
