import { VlanApplyResponse, VlanOverview, VlanPreviewResult, VlanSaveSegmentRequest, VlanWirelessSecretResponse } from '../types';
import { request, sendJson } from './session';

export const vlanApi = {
  getVlanOverview: () => request<VlanOverview>('/api/vlan/overview', { timeoutMs: 12000 }),
  getVlanWifiSecret: (id: string) => request<VlanWirelessSecretResponse>(`/api/vlan/segment/${encodeURIComponent(id)}/wifi-secret`, { timeoutMs: 8000 }),
  previewVlanSave: (payload: VlanSaveSegmentRequest) => sendJson<VlanPreviewResult>('POST', '/api/vlan/preview', payload, 12000),
  applyVlanSave: (payload: VlanSaveSegmentRequest) => sendJson<VlanApplyResponse>('POST', '/api/vlan/apply', payload, 30000),
  previewVlanDelete: (id: string) => sendJson<VlanPreviewResult>('POST', '/api/vlan/delete/preview', { id }, 12000),
  deleteVlanSegment: (id: string) => sendJson<VlanApplyResponse>('DELETE', `/api/vlan/segment/${encodeURIComponent(id)}`, undefined, 30000),
};
