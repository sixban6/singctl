import { composeAbortSignals } from '../../lib/http';
import { AuditLogItem, BackupExportResponse, BannedIP, CertHealthItem, HealRunResponse, HealStatusReport, SniffSummary } from '../types';
import { ApiError, getBasePath, LONG_OP_TIMEOUT_MS, MEDIUM_OP_TIMEOUT_MS, request, sendJson } from './http';

export const securityApi = {
  login: async (username: string, password: string, signal?: AbortSignal) => {
    const payload = JSON.stringify({ username, password });
    try {
      return await request<{ message: string; username: string }>('/api/server/login', { method: 'POST', body: payload, timeoutMs: 6000, signal });
    } catch (err) {
      if (!signal?.aborted && err instanceof ApiError && (err.status === 408 || err.status === 0)) {
        const warm = composeAbortSignals(signal, 1500);
        await fetch(`${getBasePath()}/?_ping=${Date.now()}`, { method: 'HEAD', cache: 'reload', credentials: 'same-origin', signal: warm.signal }).catch(() => {}).finally(() => warm.cleanup());
        return request<{ message: string; username: string }>(`/api/server/login?_retry=${Date.now()}`, { method: 'POST', body: payload, timeoutMs: 8000, signal });
      }
      throw err;
    }
  },
  logout: () => sendJson<{ message: string }>('POST', '/api/server/logout'),
  updateCredentials: (body: { currentPassword: string; newUsername: string; newPassword: string }) => sendJson<{ message: string; username: string }>('PUT', '/api/server/credentials', body),
  ackInitialPassword: () => sendJson<{ message: string }>('POST', '/api/server/credentials/ack'),
  getBans: () => request<{ bans: BannedIP[]; loginFailCount?: number; manualSniffCount?: number }>('/api/server/bans'),
  getSniffers: (node = 'all', refresh = false) => request<SniffSummary>(`/api/server/security/sniffers?node=${encodeURIComponent(node)}${refresh ? '&refresh=1' : ''}`),
  blockSniffer: (target: string, node = 'all', viewNode = 'all') => sendJson<{ message: string; target: string; appliedNodes?: number; summary: SniffSummary }>('POST', '/api/server/security/block', { target, node, viewNode }, MEDIUM_OP_TIMEOUT_MS),
  getAuditLogs: () => request<{ logs: AuditLogItem[] }>('/api/server/audit-logs'),
  unban: (ip: string, node = 'all', viewNode = 'all') => sendJson<{ message: string; unbanned: string; appliedNodes?: number; summary?: SniffSummary }>('POST', '/api/server/unban', { ip, node, viewNode }, MEDIUM_OP_TIMEOUT_MS),
  getCerts: (refresh = false) => request<{ certs: CertHealthItem[] }>(`/api/server/certs${refresh ? '?refresh=1' : ''}`),
  exportBackup: (passphrase: string) => sendJson<BackupExportResponse>('POST', '/api/server/backup/export', { passphrase }, MEDIUM_OP_TIMEOUT_MS),
  restoreBackup: (passphrase: string, data: string) => sendJson<{ message: string; restoredItems: string[] }>('POST', '/api/server/backup/restore', { passphrase, data }, LONG_OP_TIMEOUT_MS),
  getHealStatus: (refresh = false) => request<HealStatusReport>(`/api/server/heal/status${refresh ? '?refresh=1' : ''}`, { timeoutMs: MEDIUM_OP_TIMEOUT_MS }),
  runHeal: (opts: { scope?: 'local' | 'fleet'; checkOnly?: boolean; allowReboot?: boolean; enableTimers?: boolean; targetIds?: string[] }) => sendJson<HealRunResponse>('POST', '/api/server/heal/run', opts, LONG_OP_TIMEOUT_MS),
  updateHealPolicy: (opts: { autoHealEnabled: boolean; schedule?: string; autoReboot?: boolean; applyToFleet?: boolean }) => sendJson<{ message: string; status: HealStatusReport }>('PUT', '/api/server/heal/policy', opts, MEDIUM_OP_TIMEOUT_MS),
};
