import {
  AuthPasswordUpdateResponse, CacheResponse, ClientAutoStartSaveResponse, ClientAutoStartStatus,
  ClientAutoUpdateSaveRequest, ClientAutoUpdateSaveResponse, ClientAutoUpdateStatus, ClientBackupExportResponse,
  ClientBackupRestoreResponse, ClientConfigDTO, ClientHealthResponse, ClientLogsResponse, ClientStatusResponse,
} from '../types';
import { clearSavedClientToken, request, saveClientToken, sendJson } from './session';

export const systemApi = {
  checkAuth: (timeoutMs = 2500) =>
    request<{ ok: boolean; authRequired: boolean; authenticated: boolean; version?: string }>('/api/auth/check', {
      timeoutMs, skipUnauthorizedHook: true, formatHttpError: (status) => `HTTP ${status}`,
    }),
  login: async (password: string) => {
    const data = await request<{ ok: boolean; token: string }>('/api/auth/login', {
      method: 'POST', body: JSON.stringify({ password }), timeoutMs: 10000, skipUnauthorizedHook: true,
      timeoutMessage: '登录请求超时，请检查网关连接后重试', formatHttpError: (status, jsonError) => jsonError || `验证失败 (HTTP ${status})`,
    });
    if (data?.token) saveClientToken(data.token);
    return data;
  },
  updatePassword: async (payload: { password: string; currentPassword?: string }) => {
    const data = await sendJson<AuthPasswordUpdateResponse>('PUT', '/api/auth/password', payload);
    if (data?.token) saveClientToken(data.token);
    else if (!data?.authRequired) clearSavedClientToken();
    return data;
  },
  getStatus: async (timeoutMs?: number) => {
    const res = await request<ClientStatusResponse>('/api/status', { timeoutMs });
    if (res?.sessionToken) saveClientToken(res.sessionToken);
    return res;
  },
  getHealth: () => request<ClientHealthResponse>('/api/health'),
  getConfig: () => request<{ path: string; config: ClientConfigDTO }>('/api/config'),
  saveConfig: (config: ClientConfigDTO) => sendJson<{ ok: boolean }>('PUT', '/api/config', config),
  getConfigRaw: () => request<{ path: string; content: string }>('/api/config/raw'),
  saveConfigRaw: (content: string) => sendJson<{ ok: boolean }>('PUT', '/api/config/raw', { content }),
  saveSystemMirror: (mirrorUrl: string) => sendJson<{ ok: boolean; mirrorUrl: string }>('PUT', '/api/system/mirror', { mirrorUrl }),
  getAutoStart: () => request<ClientAutoStartStatus>('/api/system/autostart'),
  setAutoStart: (enabled: boolean) => sendJson<ClientAutoStartSaveResponse>('PUT', '/api/system/autostart', { enabled }),
  getAutoUpdate: () => request<ClientAutoUpdateStatus>('/api/system/auto-update'),
  saveAutoUpdate: (payload: ClientAutoUpdateSaveRequest) => sendJson<ClientAutoUpdateSaveResponse>('PUT', '/api/system/auto-update', payload),
  getCache: () => request<CacheResponse>('/api/cache'),
  getLogs: (name: string, tail: number) => request<ClientLogsResponse>(`/api/logs?name=${encodeURIComponent(name)}&tail=${tail}`),
  clearLogs: (name: string) => sendJson<{ ok: boolean; name: string; path: string; message: string }>('POST', '/api/logs/clear', { name }),
  getSessionUrl: () => request<{ url: string; token: string }>('/api/session/url'),
  logout: async () => { const res = await sendJson<{ message: string }>('POST', '/api/logout', {}); clearSavedClientToken(); return res; },
  exportBackup: (passphrase: string, includeRuleSets = true) => sendJson<ClientBackupExportResponse>('POST', '/api/backup/export', { passphrase, includeRuleSets }),
  restoreBackup: (passphrase: string, data: string) => sendJson<ClientBackupRestoreResponse>('POST', '/api/backup/restore', { passphrase, data }),
};
