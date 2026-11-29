import { createHttpClient, HttpRequestOptions } from '../../lib/http';

const CLIENT_TOKEN_KEY = 'sc_token';
export const CLIENT_AUTH_EVENT = 'singctl:unauthorized';

(function initClientSessionAuth() {
  if (typeof window === 'undefined') return;
  try {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('token'), pwd = params.get('password'), bust = params.get('_t');
    if (token) {
      localStorage.setItem(CLIENT_TOKEN_KEY, token);
      document.cookie = `singctl_session=${token}; path=/; max-age=2592000; SameSite=Lax`;
    }
    if (token || pwd || bust) {
      params.delete('token'); params.delete('password'); params.delete('_t');
      const qs = params.toString();
      window.history.replaceState({}, document.title, window.location.pathname + (qs ? `?${qs}` : '') + window.location.hash);
    }
  } catch { /* ignore */ }
})();

export function getSavedClientToken(): string { try { return localStorage.getItem(CLIENT_TOKEN_KEY) || ''; } catch { return ''; } }
export function saveClientToken(token: string) { if (token) try { localStorage.setItem(CLIENT_TOKEN_KEY, token); } catch { /* ignore */ } }
export function clearSavedClientToken() { try { localStorage.removeItem(CLIENT_TOKEN_KEY); sessionStorage.removeItem('sc_client_status_snap_v1'); } catch { /* ignore */ } }
export function notifyUnauthorized() { clearSavedClientToken(); if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent(CLIENT_AUTH_EVENT)); }

const SLOW_PREFIXES = [
  '/api/health', '/api/sb/proxies/delay', '/api/dns/probe', '/api/dns/filters', '/api/dns/upstreams',
  '/api/adguard/probe', '/api/adguard/filters', '/api/audit/ai-', '/api/watchdog/patrol',
  '/api/dns/leak-test', '/api/tailscale/p2p/poke', '/api/tailscale/upgrade/preflight',
];

function defaultTimeoutForPath(path: string): number {
  if (path.startsWith('/api/dns/engine')) return 45000;
  return SLOW_PREFIXES.some((p) => path.startsWith(p)) ? 25000 : 15000;
}

export const clientHttp = createHttpClient({
  getDefaultTimeoutMs: defaultTimeoutForPath,
  prepareHeaders: (headers, method) => {
    headers.set('X-Requested-With', 'SingCtlWebUI');
    const saved = getSavedClientToken();
    if (saved && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${saved}`);
    if (method !== 'GET' && method !== 'HEAD' && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  },
  ensureDefaultWriteBody: true,
  onUnauthorized: notifyUnauthorized,
  unauthorizedMessage: '会话已过期或需要输入访问口令',
  timeoutMessage: '请求网关超时，请稍后重试',
  abortedMessage: '已取消请求',
  formatHttpError: (status, jsonError, rawText) => jsonError || rawText || `HTTP ${status}`,
});

export const request = <T,>(path: string, init: HttpRequestOptions = {}): Promise<T> => clientHttp.requestJSON<T>(path, init);
export const sendJson = <T,>(method: 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown, timeoutMs?: number) =>
  request<T>(path, { method, ...(body !== undefined ? { body: JSON.stringify(body) } : {}), ...(timeoutMs ? { timeoutMs } : {}) });
