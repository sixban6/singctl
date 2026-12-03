import React, { useMemo, useState } from 'react';
import { ArrowRightLeft, Ban, ChevronDown, ChevronUp, Filter, Gauge, Globe, Search, Tag } from 'lucide-react';
import { Badge, Button, SegmentedTabs, formatBytes as fmtBytes } from '../../../../ui';
import { AuditDeviceAppStat, AuditDeviceProfile, ClientRoutingReport } from '../../../types';
import { CATEGORY_COLORS, fmtLiveBps, formatDwellMinutes } from './profileUtils';

type AppSortMode = 'duration' | 'bytes' | 'sessions';

export const ProfileAppGovernanceTab: React.FC<{
  profile: AuditDeviceProfile;
  selectedHour: number | null;
  onClearHourFilter: () => void;
  expandedAppName: string | null;
  onToggleExpandApp: (appName: string | null) => void;
  isAuditOnlyMode?: boolean;
  routingReport: ClientRoutingReport | null;
  busy?: boolean;
  onRouteApp: (app: AuditDeviceAppStat, outbound: string, deviceOnly: boolean) => void;
  onBlockApp: (app: AuditDeviceAppStat, deviceOnly: boolean) => void;
  onThrottleTarget: (target: string, rateKbps: number, appName: string) => void;
  onFilterByApp: (appName: string) => void;
  onClassifyDomain: (domain: string) => void;
}> = ({
  profile, selectedHour, onClearHourFilter, expandedAppName, onToggleExpandApp,
  isAuditOnlyMode = false, routingReport, busy = false,
  onRouteApp, onBlockApp, onThrottleTarget, onFilterByApp, onClassifyDomain,
}) => {
  const [appSort, setAppSort] = useState<AppSortMode>('duration');
  const [routeTargetOutbound, setRouteTargetOutbound] = useState<string>('');
  const [routeScopeDevice, setRouteScopeDevice] = useState(true);
  const [confirmBlockApp, setConfirmBlockApp] = useState<string | null>(null);

  const hourAppsSet = useMemo(() => {
    if (selectedHour === null) return null;
    const set = new Set<string>();
    for (const b of profile.sessionsTimeline || []) {
      if (b.hour === selectedHour) set.add(b.appName);
    }
    return set;
  }, [profile.sessionsTimeline, selectedHour]);

  const sortedTopApps = useMemo(() => {
    const base = [...(profile.topApps || [])].filter((a) => !hourAppsSet || hourAppsSet.has(a.appName));
    return base.sort((a, b) => {
      if (appSort === 'bytes') return b.downloadBytes + b.uploadBytes - (a.downloadBytes + a.uploadBytes);
      if (appSort === 'sessions') return b.sessions !== a.sessions ? b.sessions - a.sessions : b.foregroundMinutes - a.foregroundMinutes;
      return b.foregroundMinutes !== a.foregroundMinutes ? b.foregroundMinutes - a.foregroundMinutes : b.downloadBytes + b.uploadBytes - (a.downloadBytes + a.uploadBytes);
    });
  }, [profile.topApps, appSort, hourAppsSet]);

  const appMetric = (a: AuditDeviceAppStat) => appSort === 'bytes' ? a.uploadBytes + a.downloadBytes : appSort === 'sessions' ? a.sessions : a.foregroundMinutes;
  const maxAppMetric = useMemo(() => Math.max(1, ...sortedTopApps.map(appMetric)), [sortedTopApps, appSort]);

  const routeOutbounds = useMemo(() => {
    const list = [{ tag: 'direct', label: `直连 (${routingReport?.directTag || '#DC'})` }];
    for (const g of routingReport?.groups || [{ tag: 'Proxy', type: 'selector', count: 0 }, { tag: '#VPS', type: 'selector', count: 0 }, { tag: '#Auto', type: 'urltest', count: 0 }]) {
      list.push({ tag: g.tag, label: g.tag });
    }
    return list;
  }, [routingReport]);

  const effectiveOutbound = routeTargetOutbound || routeOutbounds[1]?.tag || 'Proxy';
  const retentionDays = profile.storage?.retentionDays || 14;
  const sessionsLabel = profile.range === 'yesterday' ? '昨日会话时段：' : '今日会话时段：';

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-primary">常看 App 与一键治理</span>
          {selectedHour !== null && (
            <button type="button" onClick={onClearHourFilter}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-accent/15 border border-accent/35 text-[11px] text-accent cursor-pointer">
              <Filter className="w-3 h-3" />
              {String(selectedHour).padStart(2, '0')}:00 时段 ({sortedTopApps.length}) ×
            </button>
          )}
        </div>
        <SegmentedTabs<AppSortMode> value={appSort} onChange={setAppSort}
          items={[{ key: 'duration', label: '按停留' }, { key: 'bytes', label: '按流量' }, { key: 'sessions', label: '按次数' }]} />
      </div>

      {!sortedTopApps.length ? (
        <p className="text-xs text-muted py-6 text-center rounded-xl bg-surface2/45 border border-subtle">
          {selectedHour !== null ? `在 ${String(selectedHour).padStart(2, '0')}:00 时段暂无明确前台应用` : '暂无明确的前景应用停留记录（多为系统后台或待机状态）'}
        </p>
      ) : (
        <div className="space-y-2">
          {sortedTopApps.map((app, idx) => {
            const isOpen = expandedAppName === app.appName;
            const isUnknownGroup = app.appName === '其他网站 / 服务';
            const canGovern = !isUnknownGroup && ((app.catalogSuffixes?.length || 0) > 0 || (app.targets?.length || 0) > 0 || (app.sampleTargets?.length || 0) > 0);
            const mainTarget = app.targets?.[0]?.target || app.sampleTargets?.[0] || '';
            return (
              <div key={app.appName} className={`rounded-xl border transition-all ${isOpen ? 'bg-surface2/75 border-accent/45' : 'bg-surface1/70 border-subtle/80 hover:border-accent/35'}`}>
                <button type="button" onClick={() => onToggleExpandApp(isOpen ? null : app.appName)}
                  className="w-full text-left p-2.5 cursor-pointer group">
                  <div className="flex items-start sm:items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 sm:gap-2 min-w-0 flex-wrap">
                      <span className="text-[11px] font-mono tnum text-muted shrink-0">#{idx + 1}</span>
                      <span className="text-xs font-semibold text-primary truncate max-w-[10.5rem] sm:max-w-none group-hover:text-accent">{app.appName}</span>
                      <Badge tone="neutral">{app.categoryLabel}</Badge>
                      {app.isFirstSeen && <Badge tone="warn">{retentionDays}日新现</Badge>}
                      {(app.activeConns || 0) > 0 && (
                        <Badge tone="ok">{fmtLiveBps((app.liveDownloadBps || 0) + (app.liveUploadBps || 0))}</Badge>
                      )}
                      {app.peakPeriod && <span className="hidden sm:inline text-[10px] text-muted">{app.peakPeriod}</span>}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="text-xs font-semibold text-accent tnum">{formatDwellMinutes(app.foregroundMinutes)}</span>
                      {isOpen ? <ChevronUp className="w-3.5 h-3.5 text-muted" /> : <ChevronDown className="w-3.5 h-3.5 text-muted" />}
                    </div>
                  </div>
                  <div className="mt-1.5 h-1.5 rounded-full bg-surface2 overflow-hidden">
                    <div className={`h-full rounded-full ${CATEGORY_COLORS[app.category] || 'bg-accent'}`}
                      style={{ width: `${Math.max(6, Math.round((appMetric(app) / maxAppMetric) * 100))}%` }} />
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[10.5px] text-muted font-mono tnum">
                    <span>{app.sessions} 次打开 · 最长 {app.longestSessionMin}m{app.primaryOutbound ? ` · ${app.primaryOutbound}` : ''}</span>
                    <span>↑ {fmtBytes(app.uploadBytes)} / ↓ {fmtBytes(app.downloadBytes)}{app.proxySharePct ? ` · 出海 ${app.proxySharePct}%` : ''}</span>
                  </div>
                </button>

                {isOpen && (
                  <div className="px-3 pb-3 pt-2 border-t border-subtle/60 space-y-3 text-xs">
                    {app.sessionsList && app.sessionsList.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[11px] text-muted">{sessionsLabel}</span>
                        {app.sessionsList.slice(0, 8).map((sl, sIdx) => (
                          <span key={sIdx} className="px-1.5 py-0.5 rounded bg-surface1 border border-subtle/70 font-mono text-[10.5px] text-secondary">{sl}</span>
                        ))}
                      </div>
                    )}

                    {/* 域名明细（对未知网站支持一键归类） */}
                    {app.targets && app.targets.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[11px] font-semibold text-secondary">
                          {isUnknownGroup ? '未归类域名（点击「归类」立即消除黑洞）' : '实测命中域名 Top 明细'}
                        </div>
                        <div className="space-y-1 max-h-48 overflow-y-auto pr-1">
                          {app.targets.map((t) => (
                            <div key={t.target} className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-1.5 sm:gap-2 rounded-lg bg-surface1/75 px-2.5 py-1.5 text-[11px]">
                              <div className="flex items-center gap-1.5 sm:gap-2 min-w-0 flex-1">
                                <span className="font-mono text-primary truncate">{t.target}</span>
                                {t.outbound && <Badge tone="neutral">{t.outbound}</Badge>}
                                {(t.riskScore || 0) >= 35 && <Badge tone="warn">风险 {t.riskScore}</Badge>}
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <span className="font-mono tnum text-muted">{fmtBytes(t.bytes)}</span>
                                {isUnknownGroup && (
                                  <Button size="xs" variant="secondary" icon={<Tag className="w-3 h-3 text-accent" />} onClick={() => onClassifyDomain(t.target)}>
                                    归类
                                  </Button>
                                )}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* 一键治理动作区 */}
                    <div className="rounded-lg bg-surface1/80 border border-subtle/70 p-2.5 space-y-2">
                      {!isAuditOnlyMode && canGovern && (
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[11px] text-secondary flex items-center gap-1"><ArrowRightLeft className="w-3 h-3 text-accent" /> 固定出口：</span>
                          <select value={effectiveOutbound} onChange={(e) => setRouteTargetOutbound(e.target.value)}
                            className="px-2 py-1 rounded-md bg-surface2 border border-subtle text-[11px] text-primary">
                            {routeOutbounds.map((o) => <option key={o.tag} value={o.tag}>{o.label}</option>)}
                          </select>
                          <label className="inline-flex items-center gap-1 text-[11px] text-muted cursor-pointer">
                            <input type="checkbox" checked={routeScopeDevice} onChange={(e) => setRouteScopeDevice(e.target.checked)} className="rounded" />
                            <span>仅此设备</span>
                          </label>
                          <Button size="xs" variant="primary" disabled={busy} icon={<Globe className="w-3 h-3" />}
                            onClick={() => onRouteApp(app, effectiveOutbound, routeScopeDevice)}>
                            应用分流
                          </Button>
                        </div>
                      )}

                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button size="xs" variant="secondary" icon={<Search className="w-3 h-3" />} onClick={() => onFilterByApp(app.appName)}>
                            下钻连接明细
                          </Button>
                          {mainTarget && (
                            <>
                              <Button size="xs" variant="secondary" disabled={busy} icon={<Gauge className="w-3 h-3 text-amber-400" />}
                                onClick={() => onThrottleTarget(mainTarget, 256, app.appName)} title={`将 ${mainTarget} 限速为 256 KB/s`}>
                                限速 256KB/s
                              </Button>
                              <Button size="xs" variant="secondary" disabled={busy}
                                onClick={() => onThrottleTarget(mainTarget, 0, app.appName)} title={`解除 ${mainTarget} 限速`}>
                                解除限速
                              </Button>
                            </>
                          )}
                        </div>
                        {canGovern && (
                          confirmBlockApp === app.appName ? (
                            <div className="flex items-center gap-1.5">
                              <Button size="xs" variant="danger" disabled={busy} onClick={() => { setConfirmBlockApp(null); onBlockApp(app, true); }}>
                                确认仅此设备封禁
                              </Button>
                              <Button size="xs" variant="secondary" onClick={() => setConfirmBlockApp(null)}>取消</Button>
                            </div>
                          ) : (
                            <Button size="xs" variant="danger" disabled={busy} icon={<Ban className="w-3 h-3" />} onClick={() => setConfirmBlockApp(app.appName)}>
                              屏蔽此 App
                            </Button>
                          )
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
