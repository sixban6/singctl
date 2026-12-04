import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronLeft, ChevronRight, Download, Filter, HardDrive, Laptop,
  Network, Pencil, RefreshCw, Trash2,
} from 'lucide-react';
import {
  Badge, Button, CardSkeleton, ConfirmDialog, ErrorRetryBanner, InfoBanner,
  SegmentedTabs, SlideDrawer, formatBytes as fmtBytes, useToast,
} from '../../../ui';
import { auditApi } from '../../api';
import {
  AuditBlockBatchItem, AuditDeviceAppStat, AuditDeviceProfile, AuditDeviceProfileAISummary,
  AuditDeviceProfileRange, AuditDeviceProfileSuggestion, AuditDeviceSummary,
  AuditRouteRuleUpsertRequest, ClientRoutingReport,
} from '../../types';
import { AuditSelectedDevice } from './auditFlowModel';
import { formatDeviceRoleLabel, isProtectedBootstrapTarget } from './auditHelpers';
import { ProfileAppGovernanceTab } from './profile/ProfileAppGovernanceTab';
import { ProfileMergedPeersStrip } from './profile/ProfileDriftMergePanel';
import { ProfileOverviewTab } from './profile/ProfileOverviewTab';
import { ProfilePersonStrip } from './profile/ProfilePersonPanel';
import { ProfilePsycheTab } from './profile/ProfilePsycheTab';
import { ProfileShadowTab } from './profile/ProfileShadowTab';
import { ProfileTimelineCharts } from './profile/ProfileTimelineCharts';
import {
  buildProfileMarkdownReport, getCachedDeviceProfile, invalidateDeviceProfileCache, localDateKey, setCachedDeviceProfile,
} from './profile/profileUtils';

type ProfileTabKey = 'overview' | 'psyche' | 'timeline' | 'apps' | 'shadow';

export const AuditDeviceProfileDrawer: React.FC<{
  device: AuditDeviceSummary | null;
  devicesList?: AuditDeviceSummary[];
  initialRange?: AuditDeviceProfileRange;
  onSelectProfileDevice?: (device: AuditDeviceSummary) => void;
  onClose: () => void;
  onFilterByDevice: (device: AuditSelectedDevice) => void;
  onFilterByApp: (device: AuditSelectedDevice, appName: string) => void;
  onRenameDevice?: (device: AuditDeviceSummary) => void;
  isAuditOnlyMode?: boolean;
  routingReport?: ClientRoutingReport | null;
  onUpsertRouteRule?: (req: AuditRouteRuleUpsertRequest) => Promise<void>;
  onBlockBatchItems?: (items: AuditBlockBatchItem[]) => Promise<boolean>;
  onThrottleTarget?: (target: string, rateKbps: number, comment: string) => Promise<void>;
  onClassifyDomain?: (domain: string) => void;
  onProfileMutated?: () => void;
  onSplitMergedPeer?: (ipA: string, ipB: string) => Promise<void>;
  personBusy?: boolean;
  onLinkPersonDevices?: (ipA: string, ipB: string, name?: string) => Promise<boolean>;
  onUnbindPersonDevice?: (deviceIp: string, associatedIps?: string[]) => Promise<void>;
  refreshSignal?: number;
}> = ({
  device, devicesList = [], initialRange, onSelectProfileDevice, onClose, onFilterByDevice, onFilterByApp,
  onRenameDevice, isAuditOnlyMode = false, routingReport = null, onUpsertRouteRule, onBlockBatchItems,
  onThrottleTarget, onClassifyDomain, onProfileMutated, onSplitMergedPeer,
  personBusy = false, onLinkPersonDevices, onUnbindPersonDevice, refreshSignal = 0,
}) => {
  const { success, error, toast } = useToast();
  const [range, setRange] = useState<AuditDeviceProfileRange>(initialRange || '24h');
  const prevOpenRef = useRef(false);
  const isOpen = Boolean(device?.deviceIp);
  const effectiveRange: AuditDeviceProfileRange =
    isOpen && !prevOpenRef.current && initialRange ? initialRange : range;
  const [activeTab, setActiveTab] = useState<ProfileTabKey>('overview');
  const [profile, setProfile] = useState<AuditDeviceProfile | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [aiSummary, setAiSummary] = useState<AuditDeviceProfileAISummary | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [selectedHour, setSelectedHour] = useState<number | null>(null);
  const [expandedAppName, setExpandedAppName] = useState<string | null>(null);
  const [govBusy, setGovBusy] = useState(false);
  const [clearConfirmOpen, setClearConfirmOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  const loadProfile = useCallback(async (ip: string, rng: AuditDeviceProfileRange, signal?: AbortSignal, forceFresh = false) => {
    const cached = !forceFresh ? getCachedDeviceProfile(ip, rng) : null;
    if (cached) setProfile(cached);
    setLoading(true);
    setErrorMsg(null);
    try {
      const fresh = await auditApi.getAuditDeviceProfile(ip, rng, signal);
      setProfile(fresh);
      setCachedDeviceProfile(ip, rng, fresh);
    } catch (err) {
      if ((err as Error)?.name !== 'AbortError') setErrorMsg((err as Error)?.message || '加载设备行为画像失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isOpen && !prevOpenRef.current && initialRange && initialRange !== range) {
      setRange(initialRange);
    }
    prevOpenRef.current = isOpen;
  }, [isOpen, initialRange, range]);

  useEffect(() => {
    if (!device?.deviceIp) {
      setProfile(null); setErrorMsg(null); setAiSummary(null); setAiError(null);
      setSelectedHour(null); setExpandedAppName(null);
      return;
    }
    setAiSummary(null); setAiError(null); setSelectedHour(null); setExpandedAppName(null);
    const ac = new AbortController();
    void loadProfile(device.deviceIp, effectiveRange, ac.signal, refreshSignal > 0);
    return () => ac.abort();
  }, [device?.deviceIp, effectiveRange, refreshSignal, loadProfile]);

  useEffect(() => {
    if (!device?.deviceIp) return;
    let lastDay = localDateKey();
    const timer = window.setInterval(() => {
      const curDay = localDateKey();
      if (curDay !== lastDay) {
        lastDay = curDay;
        invalidateDeviceProfileCache();
        setSelectedHour(null);
        void loadProfile(device.deviceIp, effectiveRange, undefined, true);
      }
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [device?.deviceIp, effectiveRange, loadProfile]);

  const currentIdx = useMemo(() => {
    if (!device?.deviceIp || !devicesList.length) return -1;
    return devicesList.findIndex((d) => d.deviceIp.toLowerCase() === device.deviceIp.toLowerCase());
  }, [device?.deviceIp, devicesList]);

  const prevDevice = currentIdx > 0 ? devicesList[currentIdx - 1] : null;
  const nextDevice = currentIdx >= 0 && currentIdx < devicesList.length - 1 ? devicesList[currentIdx + 1] : null;

  useEffect(() => {
    if (!device) return;
    const onKey = (ev: KeyboardEvent) => {
      const tag = (ev.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (ev.key === 'ArrowLeft' && prevDevice && onSelectProfileDevice) onSelectProfileDevice(prevDevice);
      if (ev.key === 'ArrowRight' && nextDevice && onSelectProfileDevice) onSelectProfileDevice(nextDevice);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [device, prevDevice, nextDevice, onSelectProfileDevice]);

  const selectedPayload: AuditSelectedDevice | null = device ? {
    ip: device.deviceIp, label: profile?.deviceName || device.deviceName || device.deviceIp, mac: profile?.deviceMac || device.deviceMac,
  } : null;

  const triggerAI = async (force = false) => {
    if (!device?.deviceIp) return;
    setAiLoading(true); setAiError(null);
    try { setAiSummary(await auditApi.summarizeAuditDeviceProfile(device.deviceIp, effectiveRange, force)); }
    catch (err) { setAiError((err as Error)?.message || 'AI 侧写请求失败'); }
    finally { setAiLoading(false); }
  };

  const handleExecuteSuggestion = (sg: AuditDeviceProfileSuggestion) => {
    if (sg.action === 'classify_domain' && sg.target && onClassifyDomain) return onClassifyDomain(sg.target);
    if (sg.action === 'inspect_shadow') return setActiveTab('shadow');
    if (sg.action === 'inspect_timeline') return setActiveTab('timeline');
    if (sg.action === 'open_psyche') {
      return setActiveTab('psyche');
    }
    if ((sg.action === 'route_app' || sg.action === 'block_app') && sg.appName) {
      setExpandedAppName(sg.appName);
      setActiveTab('apps');
    }
  };

  const handleRouteApp = async (app: AuditDeviceAppStat, outbound: string, deviceOnly: boolean) => {
    if (!onUpsertRouteRule || !device) return;
    const rawTargets = app.catalogSuffixes?.length ? app.catalogSuffixes.slice(0, 6)
      : (app.targets?.map((t) => t.target) || app.sampleTargets || []).slice(0, 4);
    const targets = rawTargets.filter((t) => t && !isProtectedBootstrapTarget(t));
    if (!targets.length) return toast('未提取到可安全修改出口的域名后缀', 'info');
    setGovBusy(true);
    try {
      for (const tgt of targets) {
        await onUpsertRouteRule({
          target: tgt, matchType: 'domain_suffix', outbound,
          sourceIp: deviceOnly && device.deviceIp !== '127.0.0.1' ? device.deviceIp : undefined,
          note: `画像治理: ${app.appName}`, closeConnections: true,
        });
      }
      void loadProfile(device.deviceIp, effectiveRange, undefined, true);
    } finally { setGovBusy(false); }
  };

  const handleBlockApp = async (app: AuditDeviceAppStat, deviceOnly: boolean) => {
    if (!onBlockBatchItems || !device) return;
    const rawTargets = Array.from(new Set([...(app.catalogSuffixes || []), ...(app.targets?.map((t) => t.target) || []), ...(app.sampleTargets || [])]));
    const items: AuditBlockBatchItem[] = rawTargets
      .filter((t) => t && !isProtectedBootstrapTarget(t))
      .slice(0, 20)
      .map((t) => ({ target: t, sourceIp: deviceOnly && device.deviceIp !== '127.0.0.1' ? device.deviceIp : '', reason: `画像按设备封禁应用: ${app.appName}` }));
    if (!items.length) return toast('无可封禁的非保护域名', 'info');
    setGovBusy(true);
    try {
      if (await onBlockBatchItems(items)) {
        invalidateDeviceProfileCache(device.deviceIp);
        void loadProfile(device.deviceIp, effectiveRange, undefined, true);
        onProfileMutated?.();
      }
    } finally { setGovBusy(false); }
  };

  const handlePinDirectTarget = async (target: string, appName: string) => {
    if (!onUpsertRouteRule || !device) return;
    const clean = target.trim();
    if (!clean || isProtectedBootstrapTarget(clean)) return toast('受保护目标不可修改分流', 'info');
    setGovBusy(true);
    try {
      await onUpsertRouteRule({
        target: clean,
        matchType: 'domain_suffix',
        outbound: 'direct',
        sourceIp: device.deviceIp !== '127.0.0.1' ? device.deviceIp : undefined,
        note: `画像改直连: ${appName || clean}`,
        closeConnections: true,
      });
      invalidateDeviceProfileCache(device.deviceIp);
      void loadProfile(device.deviceIp, effectiveRange, undefined, true);
      onProfileMutated?.();
    } finally { setGovBusy(false); }
  };

  const handleBlockSingleTarget = async (target: string, reason: string) => {
    if (!onBlockBatchItems || !device || isProtectedBootstrapTarget(target)) return toast('受保护目标不可封禁', 'info');
    setGovBusy(true);
    try {
      if (await onBlockBatchItems([{ target, sourceIp: device.deviceIp !== '127.0.0.1' ? device.deviceIp : '', reason }])) {
        invalidateDeviceProfileCache(device.deviceIp);
        void loadProfile(device.deviceIp, effectiveRange, undefined, true);
        onProfileMutated?.();
      }
    } finally { setGovBusy(false); }
  };

  const handleExportMarkdown = () => {
    if (!profile) return;
    const md = buildProfileMarkdownReport(profile, aiSummary);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `singctl-profile-${profile.deviceIp}-${profile.range}.md`;
    a.click();
    URL.revokeObjectURL(url);
    success('已导出 Markdown 行为侧写档案');
  };

  const handleJumpToPeerDevice = (ip: string, fallbackName?: string, fallbackRole?: string) => {
    if (!onSelectProfileDevice) return;
    const hit = devicesList.find((d) => d.deviceIp.toLowerCase() === ip.toLowerCase());
    onSelectProfileDevice(hit || {
      deviceIp: ip, deviceName: fallbackName || ip, deviceRole: fallbackRole || 'lan',
      flowCount: 0, uploadBytes: 0, downloadBytes: 0, uploadRatio: 0,
      suspiciousCount: 0, highRiskCount: 0, maxRiskScore: 0, maxSecurityScore: 0, maxPrivacyScore: 0,
    });
  };

  const handleClearHistory = async () => {
    if (!device?.deviceIp) return;
    setClearing(true);
    try {
      const res = await auditApi.clearAuditDeviceProfile(device.deviceIp);
      invalidateDeviceProfileCache(device.deviceIp);
      setClearConfirmOpen(false);
      success(res.message || '已清除设备画像历史');
      void loadProfile(device.deviceIp, effectiveRange, undefined, true);
      onProfileMutated?.();
    } catch (err) { error((err as Error)?.message || '清除失败'); }
    finally { setClearing(false); }
  };

  return (
    <>
      <SlideDrawer open={Boolean(device)} onClose={onClose} size="lg"
        title={
          <div className="flex items-center gap-1.5 sm:gap-2 min-w-0 flex-wrap">
            <Laptop className="w-4 h-4 text-accent shrink-0" />
            <span className="truncate max-w-[11rem] sm:max-w-none">{profile?.deviceName || device?.deviceName || device?.deviceIp}</span>
            <Badge tone="neutral">{formatDeviceRoleLabel(profile?.deviceRole || device?.deviceRole)}</Badge>
            {profile?.fingerprint?.vendor && (
              <span className="hidden sm:inline-flex">
                <Badge tone="accent">{profile.fingerprint.vendor}{profile.fingerprint.osFamily ? ` · ${profile.fingerprint.osFamily}` : ''}</Badge>
              </span>
            )}
            {onRenameDevice && device && device.deviceIp !== '127.0.0.1' && (
              <button type="button" onClick={() => onRenameDevice(device)} title="修改设备昵称与 .home 域名"
                className="p-1 rounded-md text-muted hover:text-accent hover:bg-surface2 cursor-pointer shrink-0">
                <Pencil className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        }
        subtitle={
          device ? `${(profile?.associatedIps?.length ? profile.associatedIps.join(' / ') : device.deviceIp)}${device.deviceMac ? ` · ${device.deviceMac}` : ''}${profile?.fingerprint?.vendor ? ` · ${profile.fingerprint.vendor}` : ''}${profile?.peakHourLabel ? ` · 高峰 ${profile.peakHourLabel}` : ''}` : undefined
        }
        headerExtra={device ? (
          <div className="flex items-center justify-between sm:justify-end gap-1.5 w-full sm:w-auto min-w-0">
            {devicesList.length > 1 && onSelectProfileDevice && (
              <div className="inline-flex items-center rounded-lg bg-surface2 border border-subtle p-0.5 shrink-0">
                <button type="button" disabled={!prevDevice} onClick={() => prevDevice && onSelectProfileDevice(prevDevice)}
                  title={prevDevice ? `上一台: ${prevDevice.deviceName || prevDevice.deviceIp}` : '已是第一台'}
                  className="p-1 rounded text-secondary hover:text-primary disabled:opacity-35 cursor-pointer disabled:cursor-not-allowed">
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <button type="button" disabled={!nextDevice} onClick={() => nextDevice && onSelectProfileDevice(nextDevice)}
                  title={nextDevice ? `下一台: ${nextDevice.deviceName || nextDevice.deviceIp}` : '已是最后一台'}
                  className="p-1 rounded text-secondary hover:text-primary disabled:opacity-35 cursor-pointer disabled:cursor-not-allowed">
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
            <SegmentedTabs<AuditDeviceProfileRange> value={effectiveRange} onChange={setRange}
              className="flex-1 sm:flex-initial min-w-0"
              items={[
                { key: 'today', label: '今日' },
                { key: 'yesterday', label: '昨日' },
                { key: '24h', label: '24h' },
                { key: '14d', label: '14天' },
              ]} />
            <Button size="xs" variant="secondary" loading={loading} icon={<RefreshCw className="w-3 h-3" />} onClick={() => void loadProfile(device.deviceIp, effectiveRange, undefined, true)} title="刷新设备画像" className="shrink-0">
              <span className="hidden sm:inline">刷新</span>
            </Button>
          </div>
        ) : undefined}
        footer={device && selectedPayload ? (
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 w-full">
            <span className="hidden sm:flex text-[11px] text-muted items-center gap-1.5"
              title={profile?.storage ? `已使用 ${Math.min(100, Math.round((profile.storage.historyBytes / Math.max(1, profile.storage.maxHistoryBytes)) * 100))}% 历史配额，超限时按天自动淘汰` : undefined}>
              <HardDrive className="w-3.5 h-3.5 shrink-0" />
              {profile?.storage ? `${profile.storage.retentionDays}天历史：${profile.storage.historyDays}/${profile.storage.retentionDays}天 · ${fmtBytes(profile.storage.historyBytes)} / ${fmtBytes(profile.storage.maxHistoryBytes)} (${Math.min(100, Math.round((profile.storage.historyBytes / Math.max(1, profile.storage.maxHistoryBytes)) * 100))}%)` : '基于 1 分钟前景位图聚合'}
            </span>
            <div className="grid grid-cols-4 sm:flex sm:items-center gap-1.5 sm:gap-2 w-full sm:w-auto">
              {profile && (
                <Button size="xs" variant="secondary" icon={<Download className="w-3 h-3" />} onClick={handleExportMarkdown} className="justify-center">
                  <span className="sm:hidden">导出</span>
                  <span className="hidden sm:inline">导出档案</span>
                </Button>
              )}
              <Button size="xs" variant="secondary" icon={<Trash2 className="w-3 h-3 text-rose-400" />} onClick={() => setClearConfirmOpen(true)} className="justify-center">
                <span className="sm:hidden">清除</span>
                <span className="hidden sm:inline">清除历史</span>
              </Button>
              <Button size="xs" variant="secondary" icon={<Filter className="w-3 h-3" />} onClick={() => { onFilterByDevice(selectedPayload); onClose(); }} className="justify-center">
                <span className="sm:hidden">明细</span>
                <span className="hidden sm:inline">连接明细</span>
              </Button>
              <Button size="xs" variant="primary" onClick={onClose} className={`justify-center ${profile ? '' : 'col-span-2 sm:col-span-1'}`}>关闭</Button>
            </div>
          </div>
        ) : undefined}>

        {loading && !profile && <CardSkeleton rows={5} />}
        {errorMsg && <ErrorRetryBanner error={errorMsg} label="画像加载失败" onRetry={device ? () => void loadProfile(device.deviceIp, effectiveRange, undefined, true) : undefined} />}

        {profile && (
          <div className="space-y-4">
            {profile.isNatSubRouter && (
              <InfoBanner tone="warn" icon={<Network className="w-4 h-4 text-amber-400" />}>
                <strong>下级路由 NAT 汇聚提示：</strong>该 IP 承载了多台下级终端的 NAT 合并流量，以下侧写反映该子网的整体作息与偏好。
              </InfoBanner>
            )}

            {onSplitMergedPeer && (profile.mergedPeers || []).length > 0 && (
              <ProfileMergedPeersStrip
                primaryIp={profile.deviceIp}
                peers={profile.mergedPeers || []}
                busy={govBusy}
                onSplit={(ipA, ipB) => void onSplitMergedPeer(ipA, ipB)}
              />
            )}

            {onLinkPersonDevices && onUnbindPersonDevice && (
              <ProfilePersonStrip
                profile={profile}
                devicesList={devicesList}
                busy={personBusy || govBusy}
                onJumpToDevice={handleJumpToPeerDevice}
                onLinkDevices={onLinkPersonDevices}
                onUnbindDevice={onUnbindPersonDevice}
              />
            )}

            {/* 页签导航 */}
            <div className="pb-1 border-b border-subtle/60">
              <SegmentedTabs<ProfileTabKey> value={activeTab} onChange={setActiveTab} className="w-full sm:w-auto"
                items={[
                  { key: 'overview', label: '总览侧写' },
                  { key: 'psyche', label: '人物性格' },
                  { key: 'timeline', label: '时间轴' },
                  { key: 'apps', label: `应用 (${(profile.topApps || []).length})` },
                  { key: 'shadow', label: `暗流${((profile.shadow?.highRiskFlows || 0) + (profile.shadow?.suspiciousFlows || 0) + (profile.factualMetrics?.retryStorms?.length || 0)) > 0 ? ' !' : ''}` },
                ]} />
            </div>

            {activeTab === 'overview' && (
              <ProfileOverviewTab profile={profile} aiSummary={aiSummary} aiLoading={aiLoading} aiError={aiError}
                isAuditOnlyMode={isAuditOnlyMode} busy={govBusy}
                onTriggerAI={(f) => void triggerAI(f)} onExecuteSuggestion={handleExecuteSuggestion}
                onOpenPsycheTab={() => setActiveTab('psyche')}
                onPinDirectTarget={onUpsertRouteRule ? (tgt, app) => void handlePinDirectTarget(tgt, app) : undefined}
                onSelectAppName={(name) => { setExpandedAppName(name); setActiveTab('apps'); }} />
            )}

            {activeTab === 'psyche' && (
              <ProfilePsycheTab profile={profile} />
            )}

            {activeTab === 'timeline' && (
              <ProfileTimelineCharts
                range={profile.range} generatedAt={profile.generatedAt}
                hourlyTimeline={profile.hourlyTimeline} sessionsTimeline={profile.sessionsTimeline}
                dailyTrend={profile.dailyTrend} dailyAppBreakdown={profile.dailyAppBreakdown}
                habitTransitions={profile.habitTransitions} peakHourLabel={profile.peakHourLabel}
                selectedHour={selectedHour} onSelectHour={(h) => setSelectedHour(h)}
                onSelectAppName={(name) => { setExpandedAppName(name); setActiveTab('apps'); }}
              />
            )}

            {activeTab === 'apps' && (
              <ProfileAppGovernanceTab
                profile={profile} selectedHour={selectedHour} onClearHourFilter={() => setSelectedHour(null)}
                expandedAppName={expandedAppName} onToggleExpandApp={setExpandedAppName}
                isAuditOnlyMode={isAuditOnlyMode} routingReport={routingReport} busy={govBusy}
                onRouteApp={(app, ob, devOnly) => void handleRouteApp(app, ob, devOnly)}
                onBlockApp={(app, devOnly) => void handleBlockApp(app, devOnly)}
                onThrottleTarget={(tgt, rate, appName) => void onThrottleTarget?.(tgt, rate, `画像限速 (${appName})`)}
                onFilterByApp={(appName) => { if (selectedPayload) { onFilterByApp(selectedPayload, appName); onClose(); } }}
                onClassifyDomain={(dom) => onClassifyDomain?.(dom)}
              />
            )}

            {activeTab === 'shadow' && (
              <ProfileShadowTab
                profile={profile}
                isAuditOnlyMode={isAuditOnlyMode}
                busy={govBusy}
                onBlockTarget={(tgt, reason) => void handleBlockSingleTarget(tgt, reason)}
                onClassifyDomain={(dom) => onClassifyDomain?.(dom)}
                onSelectAppName={(name) => { setExpandedAppName(name); setActiveTab('apps'); }}
                onPinDirectTarget={onUpsertRouteRule ? (tgt, app) => void handlePinDirectTarget(tgt, app) : undefined}
              />
            )}

            <div className="sm:hidden text-[11px] text-muted flex items-center gap-1.5 pt-1 border-t border-subtle/40">
              <HardDrive className="w-3.5 h-3.5 shrink-0" />
              <span>{profile?.storage ? `${profile.storage.retentionDays}天历史：${profile.storage.historyDays}/${profile.storage.retentionDays}天 · ${fmtBytes(profile.storage.historyBytes)} / ${fmtBytes(profile.storage.maxHistoryBytes)} (${Math.min(100, Math.round((profile.storage.historyBytes / Math.max(1, profile.storage.maxHistoryBytes)) * 100))}%)` : '基于 1 分钟前景位图聚合'}</span>
            </div>
          </div>
        )}
      </SlideDrawer>

      <ConfirmDialog open={clearConfirmOpen} title={`清除 ${profile?.deviceName || device?.deviceIp || ''} 的行为画像`}
        description={`将清空该设备在内存中的 24h 活跃位图及过去 ${profile?.storage?.retentionDays || 14} 天的画像历史汇总（不影响现有分流、黑名单规则或实时连接审计）。`}
        confirmText="确认清除" loading={clearing}
        onConfirm={() => void handleClearHistory()} onCancel={() => setClearConfirmOpen(false)} />
    </>
  );
};
