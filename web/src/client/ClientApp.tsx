import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ExternalLink, LogOut, RefreshCw, Router, Terminal } from 'lucide-react';
import { AppShell, Button, CardSkeleton, ConfirmDialog, ErrorBoundary, lazyWithReload, ToastProvider, useToast } from '../ui';
import { clearCachedQuery, emitClientInvalidate, peekCachedQuery, prefetchCachedQuery, useCachedQuery, useHashRoute } from '../hooks';
import { clientApi } from './api';
import { ADGUARD_OVERVIEW_CACHE_KEY, AUDIT_DEFAULT_CACHE_KEY, GATEWAY_CACHE_KEY } from './cacheKeys';
import { DashPage } from './pages/DashPage';
import {
  buildClientExtraCommands, buildClientNavGroups, CLIENT_TABS, ClientInlineAuthModal,
  ClientStatusPill, ClientTab, ClientTopbarBanners, MOBILE_PRIMARY_TABS, SafeCommitBanner, TaskConsoleDrawer,
} from './shell/ClientShellViews';
import { useClientActionRunner } from './shell/useClientActionRunner';
import { ClientStatusResponse, SafeCommitStatusReport } from './types';

const SingBoxPage = lazyWithReload(() => import('./pages/SingBoxPage').then((m) => ({ default: m.SingBoxPage })), 'client-singbox');
const AdGuardPage = lazyWithReload(() => import('./pages/AdGuardPage').then((m) => ({ default: m.AdGuardPage })), 'client-adguard');
const AuditPage = lazyWithReload(() => import('./pages/AuditPage').then((m) => ({ default: m.AuditPage })), 'client-audit');
const WatchdogPage = lazyWithReload(() => import('./pages/WatchdogPage').then((m) => ({ default: m.WatchdogPage })), 'client-watchdog');
const NetworkHubPage = lazyWithReload(() => import('./pages/NetworkPage').then((m) => ({ default: m.NetworkHubPage })), 'client-network');
const LogsPage = lazyWithReload(() => import('./pages/LogsPage').then((m) => ({ default: m.LogsPage })), 'client-logs');
const SystemPage = lazyWithReload(() => import('./pages/SystemPage').then((m) => ({ default: m.SystemPage })), 'client-system');

const STATUS_SESSION_CACHE_KEY = 'sc_client_status_snap_v1';
const LEGACY_HASH_MAP: Record<string, [ClientTab, string?]> = { fw: ['net', 'fw'], ts: ['net', 'ts'], agh: ['dns'], panel: ['sb', 'nodes'], config: ['sb', 'subs'] };

function readSessionStatusSnapshot(): ClientStatusResponse | undefined {
  if (typeof window === 'undefined') return undefined;
  try { const p = JSON.parse(window.sessionStorage.getItem(STATUS_SESSION_CACHE_KEY) || 'null') as ClientStatusResponse | null; return p && typeof p === 'object' && p.host ? p : undefined; } catch { return undefined; }
}
function writeSessionStatusSnapshot(status: ClientStatusResponse) {
  if (typeof window === 'undefined') return;
  try { const { sessionToken: _omit, ...safe } = status; window.sessionStorage.setItem(STATUS_SESSION_CACHE_KEY, JSON.stringify(safe)); } catch { /* ignore */ }
}
const prefetchAuditDefault = () => { if (!peekCachedQuery(AUDIT_DEFAULT_CACHE_KEY)) void prefetchCachedQuery(AUDIT_DEFAULT_CACHE_KEY, () => clientApi.getAudit(new URLSearchParams({ sort: 'active', dir: 'desc' }))); };

const ClientShell: React.FC = () => {
  const { error } = useToast();
  const { tab, sub, navigate } = useHashRoute<ClientTab>(CLIENT_TABS, 'dash');
  useEffect(() => {
    const sync = () => { const t = LEGACY_HASH_MAP[(window.location.hash || '').replace(/^#\/?/, '').split('?')[0]]; if (t) navigate(t[0], t[1]); };
    sync(); window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, [navigate]);

  const [safeCommitFastPoll, setSafeCommitFastPoll] = useState(false);
  const initialStatusSnap = useMemo(() => readSessionStatusSnapshot(), []);
  const { data: status, loading: statusLoading, refreshing, error: statusError, setData: setStatus, refetch: refreshStatus } = useCachedQuery<ClientStatusResponse>('client:status', async () => {
    const next = await clientApi.getStatus(); writeSessionStatusSnapshot(next); return next;
  }, { initialData: initialStatusSnap, pollMs: safeCommitFastPoll ? 3000 : 12000 });

  useEffect(() => { setSafeCommitFastPoll(Boolean(status?.safeCommit?.active)); }, [status?.safeCommit?.active]);
  const handleRefreshStatus = useCallback(() => void refreshStatus(true), [refreshStatus]);
  const handleInjectSafeCommit = useCallback((sc: SafeCommitStatusReport) => { setSafeCommitFastPoll(Boolean(sc.active)); setStatus((p) => (p ? { ...p, safeCommit: sc } : p)); void refreshStatus(true); }, [setStatus, refreshStatus]);

  const [visitedTabs, setVisitedTabs] = useState<Set<ClientTab>>(() => new Set([tab]));
  useEffect(() => { setVisitedTabs((p) => (p.has(tab) ? p : new Set(p).add(tab))); }, [tab]);

  const handleHoverTab = useCallback((target: ClientTab) => {
    if (target === 'sb') void import('./pages/SingBoxPage');
    else if (target === 'dns') { void import('./pages/AdGuardPage'); if (!peekCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY)) void prefetchCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY, () => clientApi.getAdGuardOverview()); }
    else if (target === 'audit') { void import('./pages/AuditPage'); prefetchAuditDefault(); }
    else if (target === 'dm') void import('./pages/WatchdogPage');
    else if (target === 'net') { void import('./pages/NetworkPage'); if (!peekCachedQuery(GATEWAY_CACHE_KEY)) void prefetchCachedQuery(GATEWAY_CACHE_KEY, () => clientApi.getGateway()); }
    else if (target === 'logs') void import('./pages/LogsPage');
    else if (target === 'sys') void import('./pages/SystemPage');
  }, []);

  useEffect(() => {
    if (!status) return;
    const timer = window.setTimeout(() => {
      if (tab !== 'dns' && !peekCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY)) void prefetchCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY, () => clientApi.getAdGuardOverview());
      if (tab !== 'audit' && status.singbox?.running && status.gateway?.effectiveWorkMode !== 'delegated') prefetchAuditDefault();
      if (tab !== 'net' && !peekCachedQuery(GATEWAY_CACHE_KEY)) void prefetchCachedQuery(GATEWAY_CACHE_KEY, () => clientApi.getGateway());
    }, 500);
    return () => window.clearTimeout(timer);
  }, [status, tab]);

  const runner = useClientActionRunner(refreshStatus);
  const { busy, drawerOpen, setDrawerOpen, consoleLines, confirmState, setConfirmState, restartingBanner, tsSwapBanner } = runner;

  const handleLogout = useCallback(async () => {
    try { await clientApi.logout(); clearCachedQuery(); try { window.sessionStorage.removeItem(STATUS_SESSION_CACHE_KEY); } catch { /* ignore */ } runner.reloadWithCacheBust(); }
    catch (e) { error((e as Error).message || '退出登录失败'); }
  }, [error, runner]);

  const navGroups = useMemo(() => buildClientNavGroups(status), [status]);
  const extraCommands = useMemo(() => buildClientExtraCommands(runner.requestAction, () => setDrawerOpen(true)), [runner.requestAction, setDrawerOpen]);
  const navigateSafe = useCallback((next: string, nextSub?: string) => {
    const m = LEGACY_HASH_MAP[next]; if (m) navigate(m[0], m[1]); else if (CLIENT_TABS.includes(next as ClientTab)) navigate(next as ClientTab, nextSub);
  }, [navigate]);

  const gw = status?.gateway;
  const peerPanelLink = gw?.mode === 'side' && gw.mainRouterIP ? { label: '主路由面板', title: `前往主路由控制面板 (${gw.mainRouterIP}:8090)`, href: `http://${gw.mainRouterIP}:8090` }
    : gw && gw.mode !== 'side' && gw.sideRouterIP ? { label: '旁路由面板', title: `前往旁路由分流面板 (${gw.sideRouterIP}:8090)`, href: `http://${gw.sideRouterIP}:8090` } : null;

  return (
    <>
      <AppShell brandTitle="网关控制台" brandSubtitle={status?.host?.lanIP ? `${status.host.hostname || 'Router'} · ${status.host.lanIP}` : status?.host?.hostname || 'SingCtl Client Gateway'}
        brandIcon={<Router className="w-4 h-4 sm:w-5 sm:h-5 text-cyan-400" />} brandIconClassName="bg-gradient-to-br from-emerald-500/15 to-cyan-500/15 border border-cyan-400/25 shadow-[0_0_16px_-2px_rgba(34,211,238,0.35)]"
        version={status?.singctlVersion} groups={navGroups} activeTab={tab} onSelectTab={(n) => navigate(n)} onHoverTab={handleHoverTab} mobilePrimaryKeys={MOBILE_PRIMARY_TABS}
        statusPill={status ? <ClientStatusPill status={status} onOpenGatewayMode={() => navigate('net', 'gw')} /> : null}
        topbarActions={
          <div className="flex items-center gap-1.5">
            {peerPanelLink && <a href={peerPanelLink.href} target="_blank" rel="noopener noreferrer" title={peerPanelLink.title} className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyan-500/12 hover:bg-cyan-500/22 border border-cyan-500/30 text-cyan-300 text-xs font-medium transition-colors"><span className="hidden sm:inline">{peerPanelLink.label}</span><ExternalLink className="w-3.5 h-3.5" /></a>}
            {(consoleLines.length > 0 || busy) && <Button size="sm" variant={drawerOpen ? 'primary' : 'secondary'} icon={<Terminal className={`w-3.5 h-3.5 ${busy ? 'animate-pulse text-emerald-400' : ''}`} />} onClick={() => setDrawerOpen((v) => !v)}><span className="hidden sm:inline">{busy ? '任务执行中' : '任务控制台'}</span></Button>}
            <Button size="sm" variant="ghost" title="刷新系统状态" onClick={() => void refreshStatus(false)} icon={<RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-emerald-400' : ''}`} />} />
            {status?.authEnabled && <button type="button" onClick={() => void handleLogout()} title="退出登录" className="flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/20 text-rose-300 text-xs font-medium transition-all cursor-pointer"><LogOut className="w-3.5 h-3.5" /><span className="hidden sm:inline">退出</span></button>}
          </div>
        }
        stickyBanner={<SafeCommitBanner safeCommit={status?.safeCommit} onRefreshStatus={handleRefreshStatus} />}
        banner={<ClientTopbarBanners status={status} busy={busy} tsSwapBanner={tsSwapBanner} restartingBanner={restartingBanner} restartTimedOut={runner.restartTimedOut} onRepollTailscale={() => void runner.pollTailscaleUpgrade(false)} onDismissTsBanner={() => runner.setTsSwapBanner(null)} onReloadPage={runner.reloadWithCacheBust} onRestartDaemon={() => runner.requestAction('dm-restart')} />}
        extraCommandItems={extraCommands}>
        <ErrorBoundary resetKey={`${tab}:${sub || ''}`} onNavigateHome={() => navigate('dash')}>
          {tab === 'dash' && <DashPage status={status ?? null} statusLoading={statusLoading} statusError={statusError} busy={busy} onAction={runner.requestAction} onNavigate={navigateSafe} onRefreshStatus={() => void refreshStatus(false)} />}
          {tab === 'sb' && <React.Suspense fallback={<CardSkeleton rows={4} />}><SingBoxPage status={status ?? null} busy={busy} initialSub={sub} onSubChange={(n) => navigate('sb', n === 'routing' ? undefined : n)} onAction={runner.requestAction} onNavigate={navigateSafe} onRefreshStatus={handleRefreshStatus} /></React.Suspense>}
          {visitedTabs.has('dns') && <div className={tab === 'dns' ? 'block' : 'hidden'} aria-hidden={tab !== 'dns'}><React.Suspense fallback={<CardSkeleton rows={4} />}><AdGuardPage active={tab === 'dns'} status={status ?? null} busy={busy} onAction={runner.requestAction} onRefreshStatus={handleRefreshStatus} /></React.Suspense></div>}
          {visitedTabs.has('audit') && <div className={tab === 'audit' ? 'block' : 'hidden'} aria-hidden={tab !== 'audit'}><React.Suspense fallback={<CardSkeleton rows={4} />}><AuditPage active={tab === 'audit'} status={status ?? null} onRefreshStatus={handleRefreshStatus} /></React.Suspense></div>}
          {tab === 'dm' && <React.Suspense fallback={<CardSkeleton rows={4} />}><WatchdogPage busy={busy} onAction={runner.requestAction} onRefreshStatus={handleRefreshStatus} onOpenEventsLog={() => navigate('logs', 'events')} /></React.Suspense>}
          {tab === 'net' && <React.Suspense fallback={<CardSkeleton rows={4} />}><NetworkHubPage status={status ?? null} busy={busy || Boolean(tsSwapBanner?.active)} initialSub={sub} onSubChange={(n) => navigate('net', n === 'gw' ? undefined : n)} onAction={runner.requestAction} onNavigate={navigateSafe} onRefreshStatus={handleRefreshStatus} onSafeCommitUpdated={handleInjectSafeCommit} /></React.Suspense>}
          {tab === 'logs' && <React.Suspense fallback={<CardSkeleton rows={4} />}><LogsPage initialLogName={sub} /></React.Suspense>}
          {tab === 'sys' && <React.Suspense fallback={<CardSkeleton rows={4} />}><SystemPage status={status ?? null} busy={busy} initialSub={sub} onSubChange={(n) => navigate('sys', n === 'overview' ? undefined : n)} onAction={runner.requestAction} onRefreshStatus={handleRefreshStatus} onRestored={() => { void refreshStatus(true); emitClientInvalidate('all'); }} /></React.Suspense>}
        </ErrorBoundary>
      </AppShell>
      <TaskConsoleDrawer open={drawerOpen} running={busy} title={runner.consoleTitle} cmd={runner.consoleCmd} lines={consoleLines} onClose={() => setDrawerOpen(false)} onClear={() => runner.setConsoleLines([])} onCopy={runner.handleCopyConsole} />
      <ConfirmDialog open={Boolean(confirmState)} title="确认执行高风险操作" description={confirmState?.message || ''} confirmText="确认执行" danger loading={busy} onCancel={() => setConfirmState(null)} onConfirm={() => { if (!confirmState) return; const n = confirmState; setConfirmState(null); void runner.executeAction(n.name, n.params); }} />
      <ClientInlineAuthModal suppressPopup={restartingBanner || Boolean(tsSwapBanner?.active)} onVerified={async () => { await refreshStatus(true); }} />
    </>
  );
};

export const ClientApp: React.FC = () => <ToastProvider><ClientShell /></ToastProvider>;
export default ClientApp;
