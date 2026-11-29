import {
  ClientConfigSubDTO, ClientGroupsGetResponse, ClientGroupsPreviewResponse, ClientGroupsPutResponse,
  ClientRoutingReport, SbConfigResponse, SbProxiesSnapshot, SbProxyMode, SbTrafficSnapshot,
} from '../types';
import { request, sendJson } from './session';

export const singboxApi = {
  saveSbSubs: (payload: { subs: ClientConfigSubDTO[]; hy2: { up: number; down: number } }) => sendJson<{ ok: boolean }>('PUT', '/api/sb/subs', payload),
  getIOSUrl: () => request<{ url: string; importUrl?: string }>('/api/gen/ios/url'),
  getSbConfig: () => request<SbConfigResponse>('/api/sbconfig'),
  saveSbConfig: (content: string) => sendJson<{ ok: boolean; checked: boolean }>('PUT', '/api/sbconfig', { content }),
  setSbConfigPreserve: (preserve: boolean) => sendJson<{ ok: boolean; preserveManualConfig: boolean }>('PUT', '/api/sbconfig/preserve', { preserve }),
  restoreSbConfig: (name: string) => sendJson<{ ok: boolean }>('POST', '/api/sbconfig/restore', { name }),
  getSbProxies: () => request<SbProxiesSnapshot>('/api/sb/proxies'),
  switchSbProxy: (group: string, target: string) => sendJson<{ ok: boolean; group: string; target: string; message: string; snapshot?: SbProxiesSnapshot }>('PUT', '/api/sb/proxies/switch', { group, target }),
  testSbProxyDelay: (payload: { group?: string; node?: string; url?: string; timeoutMs?: number }) =>
    sendJson<{ ok: boolean; url: string; delays: Record<string, number>; testedCount: number; okCount: number; snapshot?: SbProxiesSnapshot }>('POST', '/api/sb/proxies/delay', payload),
  setSbMode: (mode: SbProxyMode) => sendJson<{ ok: boolean; mode: string; message: string; snapshot?: SbProxiesSnapshot }>('PUT', '/api/sb/mode', { mode }),
  getSbTraffic: () => request<SbTrafficSnapshot>('/api/sb/traffic'),
  getTrafficRouting: () => request<ClientRoutingReport>('/api/traffic-routing'),
  updateTrafficRouting: (payload: { reset?: boolean; replace?: boolean; presets?: Record<string, { enabled?: boolean; outbound?: string }> }) =>
    sendJson<{ ok: boolean; applied: boolean; message: string; report: ClientRoutingReport }>('PUT', '/api/traffic-routing', payload),
  getGroups: () => request<ClientGroupsGetResponse>('/api/groups'),
  previewGroups: (content: string) => sendJson<ClientGroupsPreviewResponse>('POST', '/api/groups/preview', { content }),
  saveGroups: (payload: { content?: string; reset?: boolean }) => sendJson<ClientGroupsPutResponse>('PUT', '/api/groups', payload),
};
