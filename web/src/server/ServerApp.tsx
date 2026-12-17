import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, RefreshCw, WifiOff } from 'lucide-react';
import { clearCachedQuery, useAsyncAction, useHashRoute, useVisibilityInterval } from '../hooks';
import { CardSkeleton, CopyButton, ErrorBoundary, lazyWithReload, ToastProvider } from '../ui';
import { ApiError, api, setOnUnauthorized } from './api';
import { OverviewTab } from './pages/OverviewTab';
import { CONN_CACHE_KEY, prefetchConnectionsTab, prefetchFleetTab, prefetchSecurityTab, prefetchSubscriptionsTab, prefetchWarpTab } from './prefetch';
import { Header, LoginModal, Navigation } from './shell/ServerShell';
import { SERVER_TAB_KEYS, ServerStatusResponse, TabKey } from './types';

const ServicesTab = lazyWithReload(() => import('./pages/ServicesTab').then((m) => ({ default: m.ServicesTab })), 'server-services');
const ConnectionsTab = lazyWithReload(() => import('./pages/ConnectionsTab').then((m) => ({ default: m.ConnectionsTab })), 'server-connections');
const SubscriptionsTab = lazyWithReload(() => import('./pages/SubscriptionsTab').then((m) => ({ default: m.SubscriptionsTab })), 'server-subscriptions');
const FleetTab = lazyWithReload(() => import('./pages/FleetTab').then((m) => ({ default: m.FleetTab })), 'server-fleet');
const LogsTab = lazyWithReload(() => import('./pages/LogsTab').then((m) => ({ default: m.LogsTab })), 'server-logs');
const DiagnosticsTab = lazyWithReload(() => import('./pages/DiagnosticsTab').then((m) => ({ default: m.DiagnosticsTab })), 'server-diagnostics');
const SecurityTab = lazyWithReload(() => import('./pages/SecurityTab').then((m) => ({ default: m.SecurityTab })), 'server-security');
const CamouflageTab = lazyWithReload(() => import('./pages/CamouflageTab').then((m) => ({ default: m.CamouflageTab })), 'server-camouflage');
const WarpTab = lazyWithReload(() => import('./pages/WarpTab').then((m) => ({ default: m.WarpTab })), 'server-warp');

const KEEP_ALIVE_PREFETCHERS: Partial<Record<TabKey, () => void>> = {
  connections: prefetchConnectionsTab, warp: prefetchWarpTab, subscriptions: prefetchSubscriptionsTab, fleet: prefetchFleetTab, security: prefetchSecurityTab,
};
const HOVER_CHUNK_WARMERS: Partial<Record<TabKey, () => void>> = {
  services: () => { void import('./pages/ServicesTab'); }, logs: () => { void import('./pages/LogsTab'); },
  diagnostics: () => { void import('./pages/DiagnosticsTab'); }, camouflage: () => { void import('./pages/CamouflageTab'); },
};

const DashboardContent: React.FC = () => {
  const { run, isKeyBusy } = useAsyncAction();
  const { tab: currentTab, navigate } = useHashRoute<TabKey>(SERVER_TAB_KEYS, 'overview');
  const setCurrentTab = useCallback((next: TabKey) => navigate(next), [navigate]);
  const [visitedTabs, setVisitedTabs] = useState<Set<TabKey>>(() => new Set([currentTab]));
  const [status, setStatus] = useState<ServerStatusResponse | null>(null);
  const [isCheckingAuth, setIsCheckingAuth] = useState(true);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const isAuthenticatedRef = useRef(false);
  const [initNetError, setInitNetError] = useState<string | null>(null);
  const [logService, setLogService] = useState('singbox');
  const [linkDown, setLinkDown] = useState(false);
  const [lastOk, setLastOk] = useState<Date | null>(null);

  const fetchStatus = useCallback(async (silent = false) => {
    if (!silent && !isAuthenticatedRef.current) setIsCheckingAuth(true);
    try {
      const data = await api.getStatus();
      setStatus(data); isAuthenticatedRef.current = true; setIsAuthenticated(true);
      setInitNetError(null); setLinkDown(false); setLastOk(new Date());
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) { isAuthenticatedRef.current = false; setIsAuthenticated(false); setInitNetError(null); setLinkDown(false); }
      else if (!isAuthenticatedRef.current) setInitNetError(err instanceof Error && err.message ? err.message : '管理通道连接超时');
      else setLinkDown(true);
    } finally { setIsCheckingAuth(false); }
  }, []);

  useEffect(() => { setVisitedTabs((prev) => (prev.has(currentTab) ? prev : new Set(prev).add(currentTab))); }, [currentTab]);
  const handleHoverTab = useCallback((tab: TabKey) => { KEEP_ALIVE_PREFETCHERS[tab]?.(); HOVER_CHUNK_WARMERS[tab]?.(); }, []);

  useEffect(() => {
    setOnUnauthorized(() => { clearCachedQuery('server:'); try { sessionStorage.removeItem(CONN_CACHE_KEY); } catch { /* ignore */ } isAuthenticatedRef.current = false; setIsAuthenticated(false); setInitNetError(null); setIsCheckingAuth(false); });
    void fetchStatus();
  }, [fetchStatus]);

  useEffect(() => {
    if (!isAuthenticated || !status) return;
    const timer = window.setTimeout(() => { (Object.entries(KEEP_ALIVE_PREFETCHERS) as [TabKey, () => void][]).forEach(([k, fn]) => { if (k !== currentTab) fn(); }); }, 600);
    return () => window.clearTimeout(timer);
  }, [isAuthenticated, status, currentTab]);

  useEffect(() => {
    if (isAuthenticated || initNetError === null || isCheckingAuth) return;
    const timer = setTimeout(() => { void fetchStatus(true); }, 4000);
    return () => clearTimeout(timer);
  }, [isAuthenticated, initNetError, isCheckingAuth, fetchStatus]);

  useVisibilityInterval(() => { void fetchStatus(true); }, isAuthenticated ? 12000 : null);

  if (isCheckingAuth) {
    return (
      <div className="min-h-dvh flex flex-col items-center justify-center px-page-safe bg-[#080d1a] text-slate-400 select-none">
        <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 mb-4 animate-pulse glow-green"><Activity className="w-6 h-6" /></div>
        <div className="flex items-center gap-2 text-xs font-mono"><span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" /><span>正在安全验证管理会话...</span></div>
      </div>
    );
  }
  if (!isAuthenticated && initNetError !== null) {
    return (
      <div className="min-h-dvh flex items-center justify-center px-page-safe bg-[#080d1a] text-slate-200">
        <div className="w-full max-w-md p-6 rounded-2xl border border-amber-500/30 bg-slate-900/90 space-y-4 text-center shadow-2xl">
          <div className="w-12 h-12 mx-auto rounded-2xl bg-amber-500/10 border border-amber-500/25 flex items-center justify-center text-amber-400"><WifiOff className="w-6 h-6" /></div>
          <div className="space-y-1.5"><h2 className="text-base font-semibold text-white">管理通道连接超时，正在自动重试...</h2><p className="text-xs font-mono text-slate-400 break-words">{initNetError}</p></div>
          <button type="button" onClick={() => void fetchStatus(false)} className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs"><RefreshCw className="w-3.5 h-3.5" /><span>立即重连</span></button>
        </div>
      </div>
    );
  }
  if (!isAuthenticated) {
    return <div className="min-h-screen flex items-center justify-center bg-[#080d1a]"><LoginModal isOpen onSuccess={() => { isAuthenticatedRef.current = true; setIsAuthenticated(true); setInitNetError(null); void fetchStatus(true); }} /></div>;
  }

  const keepAlivePanels: { key: TabKey; el: React.ReactNode }[] = [
    { key: 'connections', el: <ConnectionsTab active={currentTab === 'connections'} /> },
    { key: 'warp', el: <WarpTab active={currentTab === 'warp'} onRefreshParent={() => fetchStatus(false)} /> },
    { key: 'subscriptions', el: <SubscriptionsTab active={currentTab === 'subscriptions'} /> },
    { key: 'fleet', el: <FleetTab active={currentTab === 'fleet'} /> },
    { key: 'security', el: <SecurityTab active={currentTab === 'security'} status={status} onRefresh={() => fetchStatus(false)} /> },
  ];

  return (
    <div className="min-h-dvh flex flex-col bg-[#080d1a] text-slate-100 animate-fade-in">
      <Header status={status} lastOk={lastOk} linkDown={linkDown}
        onLogout={() => void run('logout', () => api.logout(), { errorMessage: '登出失败', successMessage: '已安全退出', onSuccess: () => { clearCachedQuery('server:'); try { sessionStorage.removeItem(CONN_CACHE_KEY); } catch { /* ignore */ } setVisitedTabs(new Set([currentTab])); setStatus(null); isAuthenticatedRef.current = false; setIsAuthenticated(false); setInitNetError(null); setLinkDown(false); } })} />
      {linkDown && <div className="bg-amber-500/10 border-b border-amber-500/30 text-amber-200 text-xs font-mono px-4 py-2 text-center">连接中断，正在重试{lastOk ? `。上次成功刷新 ${lastOk.toLocaleTimeString()}` : ''}</div>}

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-page-safe py-4 sm:py-6 pb-mobile-nav md:pb-8 space-y-5 sm:space-y-6">
        {status?.initialCredentials?.pending && (
          <div className="p-5 rounded-2xl border border-amber-500/30 bg-amber-500/10 space-y-3">
            <div><h2 className="text-sm font-semibold text-amber-100">请先保存安装时生成的管理密码</h2><p className="text-xs text-amber-200/80 mt-1">确认之后，面板不再显示这组明文。</p></div>
            <div className="font-mono text-xs text-slate-100 space-y-1"><div>账号 {status.initialCredentials.username}</div><div>密码 {status.initialCredentials.password}</div></div>
            <div className="flex flex-wrap gap-2">
              <CopyButton text={status.initialCredentials.password} label="复制密码" toastMsg="密码已复制" className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100" />
              <button type="button" onClick={() => void run('ackPw', () => api.ackInitialPassword(), { errorMessage: '确认失败', successMessage: '已确认保存，面板不再显示密码', onSuccess: () => fetchStatus(true) })} disabled={isKeyBusy('ackPw')} className="px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-500/30 text-xs text-emerald-200 disabled:opacity-50">{isKeyBusy('ackPw') ? '正在确认...' : '我已保存'}</button>
            </div>
          </div>
        )}
        <Navigation currentTab={currentTab} onChangeTab={setCurrentTab} onHoverTab={handleHoverTab} />
        <div className="pt-2">
          <ErrorBoundary resetKey={currentTab} onNavigateHome={() => setCurrentTab('overview')}>
            {currentTab === 'overview' && <OverviewTab status={status} onRefresh={() => fetchStatus(false)} onNavigate={setCurrentTab} />}
            {currentTab === 'services' && <React.Suspense fallback={<CardSkeleton rows={4} />}><ServicesTab status={status} onRefresh={() => fetchStatus(false)} onOpenLogs={(svc) => { setLogService(svc); setCurrentTab('logs'); }} onNavigate={setCurrentTab} /></React.Suspense>}
            {currentTab === 'logs' && <React.Suspense fallback={<CardSkeleton rows={4} />}><LogsTab initialService={logService} /></React.Suspense>}
            {currentTab === 'diagnostics' && <React.Suspense fallback={<CardSkeleton rows={4} />}><DiagnosticsTab status={status} onNavigate={setCurrentTab} /></React.Suspense>}
            {currentTab === 'camouflage' && <React.Suspense fallback={<CardSkeleton rows={4} />}><CamouflageTab status={status} /></React.Suspense>}
            {keepAlivePanels.map((p) => visitedTabs.has(p.key) && <div key={p.key} className={currentTab === p.key ? undefined : 'hidden'}><React.Suspense fallback={<CardSkeleton rows={4} />}>{p.el}</React.Suspense></div>)}
          </ErrorBoundary>
        </div>
      </main>
      <footer className="hidden md:block border-t border-slate-900 py-5 text-center text-xs text-slate-600 font-mono">SingCtl Fleet &amp; Security Self-Healing · 极简零外部依赖 · 单二进制内嵌静态控制台</footer>
    </div>
  );
};

export const ServerApp: React.FC = () => <ToastProvider><DashboardContent /></ToastProvider>;
export default ServerApp;
