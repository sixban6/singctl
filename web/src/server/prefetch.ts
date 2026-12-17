import { api } from './api';
import { peekCachedQuery, prefetchCachedQuery } from '../hooks';

export const SUBS_CACHE_KEY = 'server:subs:main';
export const SUBS_AUDIT_CACHE_KEY = 'server:subs:audit';
export const HEAL_CACHE_KEY = 'server:sec:heal';
export const BANS_CACHE_KEY = 'server:sec:bans';
export const SNIFF_CACHE_KEY = 'server:sec:sniff:all';
export const WARP_ROUTING_CACHE_KEY = 'server:warp:routing:local';
export const WARP_CONNS_CACHE_KEY = 'server:warp:conns:local';
export const FLEET_CACHE_KEY = 'server:fleet:list';
export const FLEET_DEFAULTS_CACHE_KEY = 'server:fleet:defaults';
export const CONN_CACHE_KEY = 'server:conn:snapshot:local';

const warm = (key: string, fn: () => Promise<unknown>) => {
  if (!peekCachedQuery(key)) void prefetchCachedQuery(key, fn);
};

export const prefetchSubscriptionsTab = () => { void import('./pages/SubscriptionsTab'); warm(SUBS_CACHE_KEY, () => api.getSubscriptions()); warm(SUBS_AUDIT_CACHE_KEY, () => api.getSubscriptionAuditLogs()); };
export const prefetchSecurityTab = () => { void import('./pages/SecurityTab'); warm(HEAL_CACHE_KEY, () => api.getHealStatus(false)); warm(BANS_CACHE_KEY, () => api.getBans()); warm(SNIFF_CACHE_KEY, () => api.getSniffers('all', false)); };
export const prefetchWarpTab = () => { void import('./pages/WarpTab'); warm(WARP_ROUTING_CACHE_KEY, () => api.getWarpRouting(false, 'local')); warm(WARP_CONNS_CACHE_KEY, () => api.getWarpConnections('', 'all', 'local')); };
export const prefetchFleetTab = () => { void import('./pages/FleetTab'); warm(FLEET_CACHE_KEY, () => api.getFleet()); warm(FLEET_DEFAULTS_CACHE_KEY, () => api.getFleetDefaults()); };
export const prefetchConnectionsTab = () => {
  void import('./pages/ConnectionsTab');
  warm(CONN_CACHE_KEY, async () => {
    const snap = await api.getConnectionsSnapshot('local', 'all');
    try { sessionStorage.setItem(CONN_CACHE_KEY, JSON.stringify(snap)); } catch { /* ignore */ }
    return snap;
  });
};
