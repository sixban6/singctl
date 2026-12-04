import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ArrowRightLeft, Ban, BookOpen, Bot, Download, RefreshCw, ShieldCheck } from 'lucide-react';
import { Badge, Button, ConfirmDialog, PageHeader, SegmentedTabs, useToast } from '../../ui';
import { auditApi, clientApi } from '../api';
import {
  AuditDeviceDriftSuggestion, AuditDeviceProfileRange, AuditDeviceSummary, AuditHouseDeviceProfileCard,
  AuditHouseProfileOverview, ClientStatusResponse, HomeDomainDeviceUpsertPayload,
} from '../types';
import { DeviceEditDrawer, DeviceEditInitial } from './network/homedomain/DeviceEditDrawer';
import { AuditDeviceProfileDrawer } from './audit/AuditDeviceProfileDrawer';
import { AuditDevicesAndBanners } from './audit/AuditDevicesAndBanners';
import { AuditAIConfigDrawer, AuditBlacklistDrawer, AuditCustomRoutesDrawer } from './audit/AuditDrawers';
import { AuditFlowDetailDrawer } from './audit/AuditFlowDetailDrawer';
import { AuditFlowsSection } from './audit/AuditFlowsSection';
import { AuditSelectedDevice } from './audit/auditFlowModel';
import { getFlowCacheKey } from './audit/auditHelpers';
import { AppCatalogModal } from './audit/profile/AppCatalogModal';
import { HouseProfileView } from './audit/profile/HouseProfileView';
import { invalidateDeviceProfileCache, localDateKey } from './audit/profile/profileUtils';
import { useAuditActions, useAuditRouteRules } from './audit/useAuditActions';
import { useAuditAICache, useAuditViewportPrefetch } from './audit/useAuditAIPrefetch';
import { useAuditFlowsController } from './audit/useAuditFlowsController';

type AuditMainView = 'flows' | 'house';

export const AuditPage: React.FC<{ active?: boolean; status?: ClientStatusResponse | null; onRefreshStatus?: () => void }> = ({
  active = true, status,
}) => {
  const { success, error } = useToast();
  const [mainView, setMainView] = useState<AuditMainView>('flows');
  const [blockDrawerOpen, setBlockDrawerOpen] = useState(false);
  const [customRoutesOpen, setCustomRoutesOpen] = useState(false);
  const [aiCfgOpen, setAiCfgOpen] = useState(false);
  const [pcdnBannerDismissed, setPcdnBannerDismissed] = useState(false);
  const [renameDrawerOpen, setRenameDrawerOpen] = useState(false);
  const [renameInit, setRenameInit] = useState<DeviceEditInitial | null>(null);
  const [renameSuffix, setRenameSuffix] = useState('home');
  const [renameSaving, setRenameSaving] = useState(false);
  const [profileDevice, setProfileDevice] = useState<AuditDeviceSummary | null>(null);
  const [profileRefreshSeq, setProfileRefreshSeq] = useState(0);

  const [houseRange, setHouseRange] = useState<AuditDeviceProfileRange>('24h');
  const [houseOverview, setHouseOverview] = useState<AuditHouseProfileOverview | null>(null);
  const [houseLoading, setHouseLoading] = useState(false);
  const [houseError, setHouseError] = useState<string | null>(null);
  const [mergeBusy, setMergeBusy] = useState(false);
  const [personBusy, setPersonBusy] = useState(false);

  const [catalogModalOpen, setCatalogModalOpen] = useState(false);
  const [catalogDomain, setCatalogDomain] = useState('');

  const isAuditOnlyMode = status?.gateway?.effectiveWorkMode === 'audit';
  const isDelegatedMode = status?.gateway?.effectiveWorkMode === 'delegated';

  const { aiEnabled, handleToggleAI, setCachedReview, getCachedReview, flushCachedReviews, pendingTargets: singlePendingTargets, reviewSingleFlow, reviewBatchFlows } = useAuditAICache();
  const ctrl = useAuditFlowsController({
    active: active && mainView === 'flows',
    drawerBlockingRefresh: blockDrawerOpen || customRoutesOpen || aiCfgOpen || renameDrawerOpen || catalogModalOpen || Boolean(profileDevice),
    setCachedReview, getCachedReview, flushCachedReviews,
  });
  const routeCtrl = useAuditRouteRules({ active, isAuditOnlyMode, actionInFlightRef: ctrl.actionInFlightRef, loadAudit: ctrl.loadAudit });
  const actions = useAuditActions({
    report: ctrl.report, searchQuery: ctrl.searchQuery, selectedDevice: ctrl.selectedDevice, onlySuspect: ctrl.preset === 'actionable',
    sortBy: ctrl.sortBy, sortDir: ctrl.sortDir, detailFlowKey: ctrl.detailFlowKey, setDetailFlowKey: ctrl.setDetailFlowKey,
    setPcdnBannerDismissed, actionInFlightRef: ctrl.actionInFlightRef, loadAudit: ctrl.loadAudit,
  });
  const { pendingPrefetchTargets, prefetchStatusText } = useAuditViewportPrefetch({
    active: active && mainView === 'flows', aiEnabled, processedFlows: ctrl.processedFlows, visibleFlowsCount: ctrl.visibleFlows.length,
    lastUpdated: ctrl.lastUpdated, flowScrollRef: ctrl.flowScrollRef, tableContainerRef: ctrl.tableContainerRef,
    getCachedReview, setCachedReview, flushCachedReviews,
  });

  const loadHouseOverview = useCallback(async (rng: AuditDeviceProfileRange, fresh = false) => {
    setHouseLoading(true);
    setHouseError(null);
    try { setHouseOverview(await auditApi.getAuditProfileOverview(rng, fresh)); }
    catch (e) { setHouseError((e as Error)?.message || '加载全屋行为侧写失败'); }
    finally { setHouseLoading(false); }
  }, []);

  useEffect(() => {
    if (active && mainView === 'house') void loadHouseOverview(houseRange, false);
  }, [active, mainView, houseRange, loadHouseOverview]);

  useEffect(() => {
    if (!active || mainView !== 'house') return;
    let lastDay = localDateKey();
    const timer = window.setInterval(() => {
      const curDay = localDateKey();
      if (curDay !== lastDay) {
        lastDay = curDay;
        invalidateDeviceProfileCache();
        void loadHouseOverview(houseRange, true);
      }
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [active, mainView, houseRange, loadHouseOverview]);

  const mergedPendingTargets = useMemo(() => {
    if (!singlePendingTargets.size) return pendingPrefetchTargets;
    if (!pendingPrefetchTargets.size) return singlePendingTargets;
    const merged = new Set(pendingPrefetchTargets);
    singlePendingTargets.forEach((t) => merged.add(t));
    return merged;
  }, [singlePendingTargets, pendingPrefetchTargets]);

  const selectDevice = (dev: AuditSelectedDevice | null) => {
    setMainView('flows');
    ctrl.setSelectedDevice(dev);
    if (dev) ctrl.sectionAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleOpenRenameDevice = async (dev: AuditDeviceSummary) => {
    let existingAlias: string | undefined, existingDisplay = dev.deviceName && dev.deviceName !== dev.deviceIp ? dev.deviceName : '';
    let existingWildcard = false, existingServices = undefined;
    try {
      const hd = await clientApi.getHomeDomain();
      setRenameSuffix(hd.suffix || 'home');
      const macNorm = (dev.deviceMac || '').trim().toLowerCase();
      const matched = hd.devices.find((x) => (macNorm && (x.mac || '').trim().toLowerCase() === macNorm) || x.ip === dev.deviceIp);
      if (matched) { existingAlias = matched.alias; existingDisplay = matched.displayName || existingDisplay; existingWildcard = Boolean(matched.wildcard); existingServices = matched.services; }
    } catch { /* fallback */ }
    const cleanSuggested = (existingAlias || dev.deviceName || '').toLowerCase().replace(/\.[^.]+$/, '').replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
    setRenameInit({ originalAlias: existingAlias, alias: existingAlias || cleanSuggested, displayName: existingDisplay.replace(/\s*\([^)]+\)\s*$/, ''), ip: dev.deviceIp, mac: dev.deviceMac || '', source: 'lan', wildcard: existingWildcard, services: existingServices });
    setRenameDrawerOpen(true);
  };

  const handleSubmitRenameDevice = async (payload: HomeDomainDeviceUpsertPayload): Promise<boolean> => {
    setRenameSaving(true);
    try {
      const res = await clientApi.upsertHomeDomainDevice(payload);
      success(`已绑定 ${payload.alias}.${res.suffix}，审计页设备名将立即更新`);
      invalidateDeviceProfileCache();
      setProfileRefreshSeq((n) => n + 1);
      void ctrl.loadAudit(false);
      if (mainView === 'house') void loadHouseOverview(houseRange, true);
      return true;
    } catch (err) { error((err as Error)?.message || '保存设备昵称失败'); return false; }
    finally { setRenameSaving(false); }
  };

  const openHouseCardProfile = (card: AuditHouseDeviceProfileCard) => {
    const existing = (ctrl.report?.devices || []).find((d) => d.deviceIp === card.deviceIp);
    setProfileDevice(existing || {
      deviceIp: card.deviceIp, deviceName: card.deviceName, deviceMac: card.deviceMac, deviceRole: card.deviceRole,
      flowCount: 0, uploadBytes: card.uploadBytes, downloadBytes: card.downloadBytes, uploadRatio: 0,
      suspiciousCount: card.suspiciousCount, highRiskCount: card.highRiskCount,
      maxRiskScore: card.maxRiskScore, maxSecurityScore: card.maxRiskScore, maxPrivacyScore: 0, allowOverseas: card.allowOverseas,
    });
  };

  const handleCatalogMutated = () => {
    invalidateDeviceProfileCache();
    setProfileRefreshSeq((n) => n + 1);
    void ctrl.loadAudit(false);
    if (mainView === 'house') void loadHouseOverview(houseRange, true);
  };

  const handleMergeDrift = async (sg: AuditDeviceDriftSuggestion) => {
    setMergeBusy(true);
    try {
      const res = await auditApi.mergeAuditProfiles(sg.newIp, sg.oldIp);
      success(res.message || `已合并 ${sg.oldIp} → ${sg.newIp}`);
      handleCatalogMutated();
    } catch (e) { error((e as Error)?.message || '合并设备画像失败'); }
    finally { setMergeBusy(false); }
  };

  const handleDismissDrift = async (sg: AuditDeviceDriftSuggestion) => {
    setMergeBusy(true);
    try {
      const res = await auditApi.splitAuditProfiles(sg.oldIp, sg.newIp);
      success(res.message || '已标记为不同设备');
      handleCatalogMutated();
    } catch (e) { error((e as Error)?.message || '标记失败'); }
    finally { setMergeBusy(false); }
  };

  const handleSplitMergedPeer = async (ipA: string, ipB: string) => {
    setMergeBusy(true);
    try {
      const res = await auditApi.splitAuditProfiles(ipA, ipB);
      success(res.message || '已拆开设备画像');
      handleCatalogMutated();
    } catch (e) { error((e as Error)?.message || '拆分设备失败'); }
    finally { setMergeBusy(false); }
  };

  const handleUpdateMergeConfig = async (enabled: boolean, autoThreshold: number, policyFollow: boolean) => {
    setMergeBusy(true);
    try {
      const res = await auditApi.saveAuditProfileMergeConfig(enabled, autoThreshold, policyFollow);
      success(res.message || '漂移合档策略已更新');
      invalidateDeviceProfileCache();
      setProfileRefreshSeq((n) => n + 1);
      if (mainView === 'house') void loadHouseOverview(houseRange, true);
    } catch (e) { error((e as Error)?.message || '更新合档策略失败'); }
    finally { setMergeBusy(false); }
  };

  const refreshAfterPersonMutation = () => {
    invalidateDeviceProfileCache();
    setProfileRefreshSeq((n) => n + 1);
    if (mainView === 'house' || houseOverview) void loadHouseOverview(houseRange, true);
  };

  const handleUpsertPerson = async (payload: { id?: string; name: string; deviceIps: string[] }): Promise<boolean> => {
    setPersonBusy(true);
    try {
      const res = await auditApi.upsertAuditPerson(payload);
      success(res.message || `已保存成员分组「${res.person?.name || payload.name}」`);
      refreshAfterPersonMutation();
      return true;
    } catch (e) { error((e as Error)?.message || '保存成员分组失败'); return false; }
    finally { setPersonBusy(false); }
  };

  const handleLinkPersonDevices = async (ipA: string, ipB: string, name?: string): Promise<boolean> => {
    setPersonBusy(true);
    try {
      const res = await auditApi.linkAuditPersonDevices({ ipA, ipB, ...(name ? { name } : {}) });
      success(res.message || `已关联为同一成员「${res.person?.name || ''}」`);
      refreshAfterPersonMutation();
      return true;
    } catch (e) { error((e as Error)?.message || '关联同人设备失败'); return false; }
    finally { setPersonBusy(false); }
  };

  const handleUnbindPersonDevice = async (deviceIp: string, associatedIps?: string[]) => {
    setPersonBusy(true);
    try {
      const res = await auditApi.deleteAuditPerson({ deviceIp, ...(associatedIps?.length ? { associatedIps } : {}) });
      success(res.message || '已解除该设备的同人归属');
      refreshAfterPersonMutation();
    } catch (e) { error((e as Error)?.message || '解除归属失败'); }
    finally { setPersonBusy(false); }
  };

  const handleDeletePerson = async (id: string) => {
    setPersonBusy(true);
    try {
      const res = await auditApi.deleteAuditPerson({ id });
      success(res.message || '已解散成员分组');
      refreshAfterPersonMutation();
    } catch (e) { error((e as Error)?.message || '解散成员分组失败'); }
    finally { setPersonBusy(false); }
  };

  const drawerDevicesList = useMemo<AuditDeviceSummary[]>(() => {
    const byIp = new Map<string, AuditDeviceSummary>();
    for (const d of ctrl.report?.devices || []) byIp.set(d.deviceIp.toLowerCase(), d);
    for (const c of houseOverview?.devices || []) {
      const k = c.deviceIp.toLowerCase();
      if (!byIp.has(k)) {
        byIp.set(k, {
          deviceIp: c.deviceIp, deviceName: c.deviceName, deviceMac: c.deviceMac, deviceRole: c.deviceRole,
          flowCount: 0, uploadBytes: c.uploadBytes, downloadBytes: c.downloadBytes, uploadRatio: 0,
          suspiciousCount: c.suspiciousCount, highRiskCount: c.highRiskCount,
          maxRiskScore: c.maxRiskScore, maxSecurityScore: c.maxRiskScore, maxPrivacyScore: 0, allowOverseas: c.allowOverseas,
        });
      }
    }
    return Array.from(byIp.values());
  }, [ctrl.report?.devices, houseOverview?.devices]);

  const blockCount = ctrl.report?.blockedCount ?? ctrl.report?.blockRules?.length ?? 0;
  const whitelist = ctrl.report?.whitelist || [], whitelistCount = ctrl.report?.whitelistCount ?? whitelist.length;
  const pcdnOn = ctrl.report?.pcdnBlockEnabled ?? true, customRoutesCount = routeCtrl.routingReport?.customRules?.length ?? 0;

  return (
    <div className="space-y-5">
      <PageHeader title="设备行为审计与智能封禁"
        description={ctrl.report ? `总流 ${ctrl.report.totalFlows || 0} 条 · 活跃 ${ctrl.totalActiveFlows} 条 · 待关注 ${ctrl.report.suspiciousFlows || 0} 条 · 已封禁 ${blockCount} 条${whitelistCount > 0 ? ` · 已放行 ${whitelistCount} 条` : ''}${ctrl.lastUpdated ? ` · 更新于 ${ctrl.lastUpdated}` : ''}` : '自动识别内网设备的安全异常、行为侧写与隐私追踪，一键在 sing-box 与 AdGuard Home 双端同步阻断'}
        badge={prefetchStatusText ? <Badge tone="accent" dot>AI {prefetchStatusText}</Badge> : null}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedTabs<AuditMainView> value={mainView} onChange={setMainView}
              items={[{ key: 'flows', label: '连接与审计' }, { key: 'house', label: '全屋侧写' }]} />
            <Button size="sm" variant="secondary" icon={<BookOpen className="w-3.5 h-3.5 text-accent" />}
              onClick={() => { setCatalogDomain(''); setCatalogModalOpen(true); }}>应用词典</Button>
            <Button size="sm" variant="secondary" loading={actions.pcdnToggleBusy} icon={pcdnOn ? <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> : <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />}
              className={pcdnOn ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20' : 'border-amber-500/35 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20'}
              title={`内置精校防 PCDN 规则集（${ctrl.report?.pcdnRuleCount || 0} 组调度与拉流域名），点击切换开关`} onClick={() => void actions.handleTogglePCDNBlock(!pcdnOn)}>
              {pcdnOn ? '防 PCDN: 已开启' : '防 PCDN: 已关闭'}
            </Button>
            <Button size="sm" variant="secondary" icon={<Ban className="w-3.5 h-3.5" />} onClick={() => setBlockDrawerOpen(true)}>黑名单 ({blockCount})</Button>
            {!isAuditOnlyMode && customRoutesCount > 0 && <Button size="sm" variant="secondary" icon={<ArrowRightLeft className="w-3.5 h-3.5 text-accent" />} onClick={() => setCustomRoutesOpen(true)}>自定义出口 ({customRoutesCount})</Button>}
            <Button size="sm" variant="secondary" icon={<Bot className="w-3.5 h-3.5" />} onClick={() => setAiCfgOpen(true)}>AI 网关</Button>
            <Button size="sm" variant="secondary" icon={<Download className="w-3.5 h-3.5" />} onClick={() => void actions.handleExportCSV()}>导出 CSV</Button>
            <Button size="sm" variant="primary" icon={<RefreshCw className={`w-3.5 h-3.5 ${ctrl.loading || ctrl.refreshing || houseLoading ? 'animate-spin' : ''}`} />}
              onClick={() => mainView === 'house' ? void loadHouseOverview(houseRange, true) : void ctrl.loadAudit(false)}>刷新</Button>
          </div>
        } />

      {mainView === 'house' ? (
        <HouseProfileView overview={houseOverview} loading={houseLoading} errorMsg={houseError}
          range={houseRange} onRangeChange={setHouseRange} onRefresh={() => void loadHouseOverview(houseRange, true)}
          onOpenDevice={openHouseCardProfile}
          onClassifyDomain={(dom) => { setCatalogDomain(dom); setCatalogModalOpen(true); }}
          onOpenCatalog={() => { setCatalogDomain(''); setCatalogModalOpen(true); }}
          mergeBusy={mergeBusy}
          onMergeDrift={(sg) => void handleMergeDrift(sg)}
          onDismissDrift={(sg) => void handleDismissDrift(sg)}
          onUpdateMergeConfig={(en, th, pf) => void handleUpdateMergeConfig(en, th, pf)}
          personBusy={personBusy}
          onUpsertPerson={handleUpsertPerson}
          onLinkPersonDevices={handleLinkPersonDevices}
          onUnbindPersonDevice={handleUnbindPersonDevice}
          onDeletePerson={handleDeletePerson} />
      ) : (
        <>
          <AuditDevicesAndBanners report={ctrl.report} loading={ctrl.loading} selectedDevice={ctrl.selectedDevice} onSelectDevice={selectDevice}
            onOpenProfile={setProfileDevice} onRenameDevice={(d) => void handleOpenRenameDevice(d)} isAuditOnlyMode={isAuditOnlyMode}
            isDelegatedMode={isDelegatedMode} sideRouterIP={status?.gateway?.sideRouterIP?.trim() || ''}
            busyDeviceIps={actions.busyDeviceIps} onToggleDeviceOverseas={(d, next) => void actions.handleToggleDeviceOverseas(d, next)}
            pcdnToggleBusy={actions.pcdnToggleBusy} pcdnBannerDismissed={pcdnBannerDismissed} onDismissPcdnBanner={() => setPcdnBannerDismissed(true)}
            onEnablePCDNBlock={() => void actions.handleTogglePCDNBlock(true)} />

          <AuditFlowsSection report={ctrl.report} processedFlows={ctrl.processedFlows} visibleFlows={ctrl.visibleFlows} targetGroups={ctrl.targetGroups}
            telemetry={ctrl.telemetry} totalActiveFlows={ctrl.totalActiveFlows} totalAllFlows={ctrl.totalAllFlows} presetCounts={ctrl.presetCounts} loading={ctrl.loading}
            onlyActive={ctrl.onlyActive} onOnlyActiveChange={ctrl.setOnlyActive} viewMode={ctrl.viewMode} onViewModeChange={ctrl.setViewMode}
            preset={ctrl.preset} onPresetChange={ctrl.setPreset} searchQuery={ctrl.searchQuery} onSearchQueryChange={ctrl.setSearchQuery}
            selectedDevice={ctrl.selectedDevice} onSelectDevice={ctrl.setSelectedDevice} selectedChain={ctrl.selectedChain} onSelectChain={ctrl.setSelectedChain}
            networkFilter={ctrl.networkFilter} onNetworkFilterChange={ctrl.setNetworkFilter} axisFilter={ctrl.axisFilter} onAxisFilterChange={ctrl.setAxisFilter}
            hideWhitelisted={ctrl.hideWhitelisted} onHideWhitelistedChange={ctrl.setHideWhitelisted} sortBy={ctrl.sortBy}
            onSortByChange={(k) => { ctrl.setSortBy(k); ctrl.setSortDir('desc'); }} sortDir={ctrl.sortDir}
            onToggleSortDir={() => ctrl.setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'))} onSort={ctrl.handleSort}
            refreshMs={ctrl.refreshMs} onRefreshMsChange={ctrl.setRefreshMs} refreshAutoPausedReason={ctrl.refreshAutoPausedReason}
            aiEnabled={aiEnabled} onToggleAI={handleToggleAI} hasAnyFilter={ctrl.hasAnyFilter} onResetAllFilters={ctrl.handleResetAllFilters}
            isAuditOnlyMode={isAuditOnlyMode} routingReport={routeCtrl.routingReport} filterTransitioning={ctrl.filterTransitioning}
            closingAll={actions.closingAll} batchBusy={actions.batchBusy} busyFlowKeys={actions.busyFlowKeys} pendingTargets={mergedPendingTargets}
            selectedKeys={ctrl.selectedKeys} selectedActiveCount={ctrl.selectedActiveCount} onToggleSelectKey={ctrl.handleToggleSelectKey}
            onToggleSelectAllVisible={ctrl.handleToggleSelectAllVisible} onSelectAllVisible={() => ctrl.setSelectedKeys(new Set(ctrl.visibleFlows.map(getFlowCacheKey)))}
            onClearSelection={() => ctrl.setSelectedKeys(new Set())}
            onBlockBatch={(deviceOnly) => void actions.handleBlockBatch(ctrl.selectedFlows, deviceOnly).then((ok) => { if (ok) ctrl.setSelectedKeys(new Set()); })}
            onWhitelistBatch={() => void actions.handleWhitelistBatch(ctrl.selectedFlows).then((ok) => { if (ok) ctrl.setSelectedKeys(new Set()); })}
            onReviewBatch={() => void reviewBatchFlows(ctrl.selectedFlows, true)}
            onCloseBatchConnections={() => void actions.handleCloseFilteredConnections(ctrl.selectedFlows)}
            onHoverTableChange={ctrl.setHoverPaused} sectionAnchorRef={ctrl.sectionAnchorRef} tableContainerRef={ctrl.tableContainerRef}
            flowScrollRef={ctrl.flowScrollRef} onTableScroll={ctrl.handleFlowTableScroll} onExpandAllVisible={() => ctrl.setVisibleLimit(ctrl.processedFlows.length)}
            onSelectFlowDetail={ctrl.setDetailFlowKey} onOpenDisconnectConfirm={() => actions.setCloseAllConfirmOpen(true)}
            onMarkPointerInteraction={() => { ctrl.pointerDownUntilRef.current = Date.now() + 1200; }} getCachedReview={getCachedReview}
            onReviewSingleFlow={(f, force) => void reviewSingleFlow(f, force)} onCloseFlowConnections={(f) => void actions.handleCloseFlowConnections(f)}
            onWhitelistAction={(act, target) => void actions.handleWhitelist(act, target)} onBlockFlow={(f, deviceOnly) => void actions.handleBlockFlow(f, deviceOnly)}
            onSetThrottle={(f, rate) => void actions.handleSetThrottle(f, rate)} onUpsertRouteRule={(req) => void routeCtrl.handleUpsertRouteRule(req)}
            onDeleteRouteRule={(req) => void routeCtrl.handleDeleteRouteRule(req)} onCopyText={(text, label) => void actions.handleCopyText(text, label)} />
        </>
      )}

      <AuditBlacklistDrawer open={blockDrawerOpen} blockRules={ctrl.report?.blockRules || []} whitelist={whitelist} blockBusy={actions.blockBusy}
        onClose={() => setBlockDrawerOpen(false)} onManualBlock={actions.handleManualBlock} onUnblock={(r) => void actions.handleUnblock(r)} onWhitelist={actions.handleWhitelist} />
      <AuditCustomRoutesDrawer open={customRoutesOpen} routingReport={routeCtrl.routingReport} busy={routeCtrl.routeBusy}
        onClose={() => setCustomRoutesOpen(false)} onChangeOutbound={(req) => void routeCtrl.handleUpsertRouteRule(req)} onDeleteRule={(req) => void routeCtrl.handleDeleteRouteRule(req)} />
      <AuditAIConfigDrawer open={aiCfgOpen} onClose={() => setAiCfgOpen(false)} />
      <DeviceEditDrawer open={renameDrawerOpen} suffix={renameSuffix} saving={renameSaving} initial={renameInit} onClose={() => setRenameDrawerOpen(false)} onSubmit={handleSubmitRenameDevice} />
      <AppCatalogModal open={catalogModalOpen} initialDomain={catalogDomain} onClose={() => setCatalogModalOpen(false)} onUpdated={handleCatalogMutated} />

      <AuditDeviceProfileDrawer device={profileDevice} devicesList={drawerDevicesList} onSelectProfileDevice={setProfileDevice}
        initialRange={mainView === 'house' ? houseRange : undefined}
        onClose={() => setProfileDevice(null)}
        onFilterByDevice={(dev) => { ctrl.setSearchQuery(''); selectDevice(dev); }}
        onFilterByApp={(dev, appName) => { ctrl.setSearchQuery(appName); selectDevice(dev); }}
        onRenameDevice={(d) => void handleOpenRenameDevice(d)} isAuditOnlyMode={isAuditOnlyMode}
        routingReport={routeCtrl.routingReport} onUpsertRouteRule={routeCtrl.handleUpsertRouteRule}
        onBlockBatchItems={(items) => clientApi.blockAuditBatch(items).then((r) => { success(r.message || '已批量生效'); void ctrl.loadAudit(false); return r.ok; }).catch((e) => { error((e as Error)?.message || '封禁失败'); return false; })}
        onThrottleTarget={async (tgt, rate, comment) => {
          try { const res = await clientApi.setAuditThrottle({ target: tgt, rateKbps: rate, comment }); success(res.message || '限速已更新'); }
          catch (e) { error((e as Error)?.message || '限速失败'); }
        }}
        onClassifyDomain={(dom) => { setCatalogDomain(dom); setCatalogModalOpen(true); }}
        onProfileMutated={handleCatalogMutated}
        onSplitMergedPeer={handleSplitMergedPeer}
        personBusy={personBusy}
        onLinkPersonDevices={handleLinkPersonDevices}
        onUnbindPersonDevice={handleUnbindPersonDevice}
        refreshSignal={profileRefreshSeq} />

      <AuditFlowDetailDrawer detailFlow={ctrl.detailFlow} detailIndex={ctrl.detailIndex} totalCount={ctrl.processedFlows.length}
        throttleBusy={actions.throttleBusy} isAuditOnlyMode={isAuditOnlyMode} routeBusy={routeCtrl.routeBusy} routingReport={routeCtrl.routingReport}
        getCachedReview={getCachedReview} onClose={() => ctrl.setDetailFlowKey(null)}
        onNavigatePrev={() => { if (ctrl.detailIndex > 0) ctrl.setDetailFlowKey(getFlowCacheKey(ctrl.processedFlows[ctrl.detailIndex - 1])); }}
        onNavigateNext={() => { if (ctrl.detailIndex >= 0 && ctrl.detailIndex < ctrl.processedFlows.length - 1) ctrl.setDetailFlowKey(getFlowCacheKey(ctrl.processedFlows[ctrl.detailIndex + 1])); }}
        onCopyText={(text, label) => void actions.handleCopyText(text, label)} onReviewSingleFlow={(f, force) => void reviewSingleFlow(f, force)}
        onCloseFlowConnections={(f) => void actions.handleCloseFlowConnections(f)} onCloseSingleSubConn={(id, label) => actions.handleCloseSingleSubConn(id, label)}
        onWhitelistAction={(act, target) => void actions.handleWhitelist(act, target)} onBlockFlow={(f, deviceOnly) => void actions.handleBlockFlow(f, deviceOnly)}
        onSetThrottle={(f, rate) => void actions.handleSetThrottle(f, rate)} onUpsertRouteRule={(req) => void routeCtrl.handleUpsertRouteRule(req)}
        onDeleteRouteRule={(req) => void routeCtrl.handleDeleteRouteRule(req)} onFilterByDevice={(f) => ctrl.setSelectedDevice({ ip: f.deviceIp, label: f.deviceName || f.deviceIp, mac: f.deviceMac })}
        onFilterByChain={ctrl.setSelectedChain} onFilterBySubnet={(cidr) => { ctrl.setSearchQuery(cidr); ctrl.setDetailFlowKey(null); }} onRequestSubnetBlock={actions.setSubnetBlockConfirm} />

      <ConfirmDialog open={actions.closeAllConfirmOpen}
        title={ctrl.hasAnyFilter ? `断开当前命中的 ${ctrl.telemetry.activeFlowCount} 条活跃连接` : '断开全部活跃连接'}
        description={ctrl.hasAnyFilter ? `仅断开当前筛选条件命中的 ${ctrl.telemetry.activeFlowCount} 条活跃流（共 ${ctrl.telemetry.activeConnCount} 条句柄），不影响未命中连接，也不会拉黑任何域名。` : '确认立即断开当前所有活跃连接？正在加载的网页或下载会瞬时重新握手并自动应用最新选路/分组规则，不会拉黑任何域名。'}
        confirmText={ctrl.hasAnyFilter ? '确认断开命中连接' : '确认断开全部'} loading={actions.closingAll}
        onConfirm={() => void (ctrl.hasAnyFilter ? actions.handleCloseFilteredConnections(ctrl.processedFlows) : actions.handleCloseAllConnections())}
        onCancel={() => actions.setCloseAllConfirmOpen(false)} />

      <ConfirmDialog open={Boolean(actions.subnetBlockConfirm)}
        title={actions.subnetBlockConfirm ? `仅针对设备封禁网段 ${actions.subnetBlockConfirm.cidr}` : '确认按设备封禁网段'}
        description={actions.subnetBlockConfirm ? <div className="space-y-2 text-xs leading-relaxed"><p>将向 <span className="font-mono font-semibold text-primary">{actions.subnetBlockConfirm.cidr}</span> 添加路由 <code>reject</code> 规则，且<strong>仅作用于来源设备</strong> <span className="font-semibold text-primary">{actions.subnetBlockConfirm.deviceLabel} ({actions.subnetBlockConfirm.sourceIp})</span>，不会影响局域网内其他设备，并立即断开该设备落入此网段的活跃连接。</p><p className="text-amber-300/90">提示：若目标网段属于云厂商 / CDN 共享 IP 池，可能影响该设备访问同网段下的其他业务；如有误伤，可随时在「规则黑名单」中一键解除。</p></div> : ''}
        confirmText="确认按设备封禁网段" loading={actions.subnetBlocking} onConfirm={() => void actions.handleConfirmSubnetBlock()} onCancel={() => actions.setSubnetBlockConfirm(null)} />
    </div>
  );
};
