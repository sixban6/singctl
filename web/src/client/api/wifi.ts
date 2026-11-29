import { WifiApplyRequest, WifiApplyResponse, WifiChassisApplyRequest, WifiChassisApplyResponse, WifiChassisStatus, WifiOverview, WifiScanResult } from '../types';
import { request, sendJson } from './session';

export const wifiApi = {
  getWifiOverview: (fresh = false) => request<WifiOverview>(fresh ? '/api/wifi/overview?fresh=1' : '/api/wifi/overview', { timeoutMs: 12000 }),
  scanWifiChannels: () => sendJson<WifiScanResult>('POST', '/api/wifi/scan', {}, 20000),
  retestWifiStats: () => sendJson<WifiOverview>('POST', '/api/wifi/retest', {}, 15000),
  applyWifiOptimize: (payload: WifiApplyRequest) => sendJson<WifiApplyResponse>('POST', '/api/wifi/apply', payload, 45000),
  getChassis: () => request<WifiChassisStatus>('/api/chassis', { timeoutMs: 8000 }),
  applyWifiChassis: (payload: WifiChassisApplyRequest) => sendJson<WifiChassisApplyResponse>('POST', '/api/chassis', payload, 15000),
};
