import { FleetActionResult, FleetBootstrapDefaults, FleetBootstrapInput, FleetBootstrapPlan, FleetListResponse, FleetNode, FleetUpsertInput } from '../types';
import { LONG_OP_TIMEOUT_MS, MEDIUM_OP_TIMEOUT_MS, request, sendJson } from './http';

export const fleetApi = {
  getFleet: () => request<FleetListResponse>('/api/server/fleet'),
  probeFleet: (ids?: string[]) => sendJson<FleetListResponse & { results: any[] }>('POST', '/api/server/fleet/probe', { ids: ids || [] }, MEDIUM_OP_TIMEOUT_MS),
  getFleetDefaults: () => request<FleetBootstrapDefaults>('/api/server/fleet/defaults'),
  previewFleetBootstrap: (input: FleetBootstrapInput) => sendJson<FleetBootstrapPlan>('POST', '/api/server/fleet/preview-bootstrap', input, MEDIUM_OP_TIMEOUT_MS),
  upsertFleetNode: (input: FleetUpsertInput) => sendJson<{ message: string; node: FleetNode; syncResult?: FleetActionResult }>('POST', '/api/server/fleet/nodes', input, LONG_OP_TIMEOUT_MS),
  deleteFleetNode: (id: string, keepDns = false) => sendJson<{ message: string; dnsDeleted?: boolean }>('DELETE', `/api/server/fleet/nodes?id=${encodeURIComponent(id)}&keepDns=${keepDns ? 'true' : 'false'}`, { id, keepDns }, MEDIUM_OP_TIMEOUT_MS),
  runFleetAction: (action: 'sync' | 'probe' | 'doctor' | 'reset' | 'update' | 'fw-sync', ids?: string[]) => sendJson<{ message: string; results: FleetActionResult[] }>('POST', '/api/server/fleet/action', { action, ids: ids || [] }, LONG_OP_TIMEOUT_MS),
  bootstrapFleetNode: (input: FleetBootstrapInput) => sendJson<{ message: string; result: FleetActionResult }>('POST', '/api/server/fleet/bootstrap', input, LONG_OP_TIMEOUT_MS),
};
