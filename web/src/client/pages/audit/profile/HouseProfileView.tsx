import React, { useEffect, useMemo, useState } from 'react';
import { Activity, Clock, Cpu, Flame, Home, Laptop, Link2, Moon, RefreshCw, Search, ShieldAlert, Tag, UserPlus, Users, X } from 'lucide-react';
import {
  Badge, Button, CardSkeleton, ErrorRetryBanner, FIELD_CLS, InfoBanner, SectionCard, SegmentedTabs, StatTile, formatBytes as fmtBytes,
} from '../../../../ui';
import {
  AuditDeviceDriftSuggestion, AuditDeviceProfileRange, AuditHouseDeviceProfileCard, AuditHouseProfileOverview,
} from '../../../types';
import { ProfileDriftSuggestionsBanner, ProfileMergeModeBar } from './ProfileDriftMergePanel';
import { HousePersonsSection } from './ProfilePersonPanel';
import { CATEGORY_COLORS, fmtLiveBps, formatDwellMinutes, isMultiDayProfileRange, yesterdayDateBadge } from './profileUtils';

type HouseSortMode = 'duration' | 'bytes' | 'gaming' | 'video' | 'risk';

function parseOverviewHour(generatedAt?: string): { hour: number; dateBadge: string } {
  if (generatedAt && generatedAt.length >= 16) {
    const m = /^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):/.exec(generatedAt.trim());
    if (m) {
      const h = Number(m[4]);
      if (Number.isFinite(h) && h >= 0 && h < 24) return { hour: h, dateBadge: `${m[2]}-${m[3]}` };
    }
  }
  const d = new Date();
  return { hour: d.getHours(), dateBadge: `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}` };
}

export const HouseProfileView: React.FC<{
  overview: AuditHouseProfileOverview | null;
  loading: boolean;
  errorMsg: string | null;
  range: AuditDeviceProfileRange;
  onRangeChange: (r: AuditDeviceProfileRange) => void;
  onRefresh: () => void;
  onOpenDevice: (card: AuditHouseDeviceProfileCard) => void;
  onClassifyDomain: (domain: string) => void;
  onOpenCatalog: () => void;
  mergeBusy?: boolean;
  onMergeDrift?: (s: AuditDeviceDriftSuggestion) => void;
  onDismissDrift?: (s: AuditDeviceDriftSuggestion) => void;
  onUpdateMergeConfig?: (enabled: boolean, autoThreshold: number, policyFollow: boolean) => void;
  personBusy?: boolean;
  onUpsertPerson?: (payload: { id?: string; name: string; deviceIps: string[] }) => Promise<boolean>;
  onLinkPersonDevices?: (ipA: string, ipB: string, name?: string) => Promise<boolean>;
  onUnbindPersonDevice?: (deviceIp: string, associatedIps?: string[]) => Promise<void>;
  onDeletePerson?: (id: string) => Promise<void>;
}> = ({
  overview, loading, errorMsg, range, onRangeChange, onRefresh, onOpenDevice, onClassifyDomain, onOpenCatalog,
  mergeBusy, onMergeDrift, onDismissDrift, onUpdateMergeConfig,
  personBusy, onUpsertPerson, onLinkPersonDevices, onUnbindPersonDevice, onDeletePerson,
}) => {
  const [sortBy, setSortBy] = useState<HouseSortMode>('duration');
  const [searchTerm, setSearchTerm] = useState('');
  const [expandedApp, setExpandedApp] = useState<string | null>(null);
  const [clockInfo, setClockInfo] = useState(() => parseOverviewHour(overview?.generatedAt));
  const isMultiDay = isMultiDayProfileRange(range);
  const isYesterday = range === 'yesterday';
  const multiDayLabel = range === '7d' ? '7 天' : range === '30d' ? '30 天' : range === '90d' ? '90 天' : '14 天';
  const yestBadge = useMemo(() => yesterdayDateBadge(overview?.generatedAt), [overview?.generatedAt]);

  useEffect(() => {
    setClockInfo(parseOverviewHour(overview?.generatedAt));
    const t = window.setInterval(() => setClockInfo(parseOverviewHour()), 30_000);
    return () => window.clearInterval(t);
  }, [overview?.generatedAt]);

  const sortedDevices = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    const list = (overview?.devices || []).filter((d) => {
      if (!q) return true;
      const haystack = [
        d.deviceName, d.deviceIp, d.personName, d.vendor, d.codename, d.occupation, d.ageBracket,
        d.personalityType, d.jungArchetype,
        ...(d.topApps || []).map((a) => a.appName),
      ].filter(Boolean).join(' ').toLowerCase();
      return haystack.includes(q);
    });
    return [...list].sort((a, b) => {
      if (sortBy === 'bytes') return (b.uploadBytes + b.downloadBytes) - (a.uploadBytes + a.downloadBytes);
      if (sortBy === 'gaming') return b.gamingMinutes !== a.gamingMinutes ? b.gamingMinutes - a.gamingMinutes : b.foregroundMinutes - a.foregroundMinutes;
      if (sortBy === 'video') return b.videoMinutes !== a.videoMinutes ? b.videoMinutes - a.videoMinutes : b.foregroundMinutes - a.foregroundMinutes;
      if (sortBy === 'risk') return b.maxRiskScore !== a.maxRiskScore ? b.maxRiskScore - a.maxRiskScore : b.highRiskCount - a.highRiskCount;
      return b.onlineNow !== a.onlineNow ? (b.onlineNow ? 1 : -1) : b.foregroundMinutes - a.foregroundMinutes;
    });
  }, [overview?.devices, sortBy, searchTerm]);

  const maxMatrixMin = useMemo(() => {
    let m = 1;
    for (const row of overview?.hourlyMatrix || []) {
      for (const v of row.hours || []) m = Math.max(m, v);
    }
    return m;
  }, [overview?.hourlyMatrix]);

  const findCardByIP = (ip: string) => (overview?.devices || []).find((d) => d.deviceIp === ip);

  const openDeviceByIp = (ip: string, fallbackName?: string, fallbackRole?: string) => {
    const card = findCardByIP(ip);
    if (card) return onOpenDevice(card);
    onOpenDevice({
      deviceIp: ip, deviceName: fallbackName || ip, deviceRole: fallbackRole || 'lan',
      allowOverseas: true, onlineNow: false, foregroundMinutes: 0, baselineAvgMinutes: 0, deltaPct: 0,
      uploadBytes: 0, downloadBytes: 0, proxySharePct: 0, nightMinutes: 0, gamingMinutes: 0, videoMinutes: 0,
      maxRiskScore: 0, highRiskCount: 0, suspiciousCount: 0, topApps: [], hourlySparkline: [], peakHourLabel: '', personaTags: [],
    });
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-surface2/45 border border-subtle px-3 py-2.5">
        <div className="flex items-center gap-2 text-xs">
          <Users className="w-4 h-4 text-accent" />
          <span className="font-semibold text-primary">全屋行为指挥中心</span>
          {overview?.generatedAt && <span className="text-[11px] text-muted hidden sm:inline">更新于 {overview.generatedAt}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
          {onUpdateMergeConfig && (
            <ProfileMergeModeBar mergeConfig={overview?.mergeConfig} busy={mergeBusy} onChange={onUpdateMergeConfig} />
          )}
          <SegmentedTabs<AuditDeviceProfileRange> value={range} onChange={onRangeChange} className="w-full sm:w-auto"
            items={[
              { key: 'today', label: '今日' },
              { key: 'yesterday', label: '昨日' },
              { key: '24h', label: '24h' },
              { key: '14d', label: '14天' },
              { key: '30d', label: '30天' },
              { key: '90d', label: '90天' },
            ]} />
          <Button size="xs" variant="secondary" icon={<Tag className="w-3 h-3 text-accent" />} onClick={onOpenCatalog}>
            词典管理
          </Button>
          <Button size="xs" variant="secondary" loading={loading} icon={<RefreshCw className="w-3 h-3" />} onClick={onRefresh}>
            刷新
          </Button>
        </div>
      </div>

      {errorMsg && <ErrorRetryBanner error={errorMsg} label="全屋侧写加载失败" onRetry={onRefresh} />}
      {loading && !overview && <CardSkeleton rows={5} />}

      {overview && (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <StatTile label="活跃 / 在线终端" value={`${overview.activeDeviceCount} / ${overview.onlineDeviceCount} 台`} sub="实时脉搏感知" />
            <StatTile label="全屋前台总时长" value={formatDwellMinutes(overview.totalForegroundMinutes)} sub="已去噪并合双栈" />
            <StatTile label="全屋累计流量" value={fmtBytes(overview.totalUploadBytes + overview.totalDownloadBytes)} sub={`出海占比 ${Number(overview.proxySharePct || 0).toFixed(0)}%`} />
            <StatTile label="待归类未知域" value={`${overview.unknownDomainCount} 个`} toneClass={overview.unknownDomainCount > 0 ? 'text-amber-300' : 'text-emerald-300'} sub="点击下方立即归类" />
          </div>

          {/* 全屋在/离家状态条（仅便携自然人终端） */}
          {overview.presence && (overview.presence.portableDevices?.length || 0) > 0 && (
            <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
                    <Home className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    {isYesterday ? '昨日在/离家回顾' : '全屋在/离家状态'}
                  </span>
                  <Badge tone="ok">在家 {overview.presence.atHomeCount}</Badge>
                  <Badge tone={overview.presence.awayCount > 0 ? 'warn' : 'neutral'}>外出 {overview.presence.awayCount}</Badge>
                  {overview.presence.sleepingCount > 0 && (
                    <Badge tone="accent">睡眠 {overview.presence.sleepingCount}</Badge>
                  )}
                </div>
                <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
                  {overview.presence.emptyHouseWindow && (
                    <Badge tone="neutral">空屋时段 {overview.presence.emptyHouseWindow}</Badge>
                  )}
                  {overview.presence.allHomeWindow && (
                    <Badge tone="accent">全员在家 {overview.presence.allHomeWindow}</Badge>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(overview.presence.portableDevices || []).map((dev) => {
                  const dotCls = dev.status === 'away'
                    ? 'bg-amber-400'
                    : dev.status === 'sleeping'
                      ? 'bg-violet-400'
                      : 'bg-emerald-400';
                  const statusLabel = dev.status === 'away'
                    ? `外出${dev.leaveHomeTime ? ` ${dev.leaveHomeTime}~` : ''}${dev.awayHours ? ` (${Number(dev.awayHours).toFixed(1)}h)` : ''}`
                    : dev.status === 'returned'
                      ? `已回家${dev.returnHomeTime ? ` ${dev.returnHomeTime}` : ''}`
                      : dev.status === 'sleeping'
                        ? '睡眠中'
                        : '在家';
                  return (
                    <button
                      key={dev.deviceIp}
                      type="button"
                      onClick={() => openDeviceByIp(dev.deviceIp, dev.deviceName, 'mobile')}
                      title={`${dev.deviceName} (${dev.deviceIp}) · 点击查看设备画像`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-surface1/80 hover:bg-surface2 border border-subtle/70 hover:border-accent/50 text-[11px] transition-colors cursor-pointer"
                    >
                      <span className={`w-2 h-2 rounded-full shrink-0 ${dotCls}`} />
                      <span className="font-medium text-primary max-w-[10rem] truncate">{dev.deviceName}</span>
                      <span className={`font-mono tnum ${dev.status === 'away' ? 'text-amber-300' : dev.status === 'sleeping' ? 'text-violet-300' : 'text-secondary'}`}>
                        {statusLabel}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {overview.nightActiveDevices && overview.nightActiveDevices.length > 0 && (
            <InfoBanner tone="warn" icon={<Moon className="w-4 h-4 text-amber-400" />}>
              <strong className="text-primary">凌晨活跃提醒（01:00–05:59）：</strong>
              {overview.nightActiveDevices.join('、')} 在凌晨时段产生主动交互，建议点开设备档案查看具体应用与时间轴。
            </InfoBanner>
          )}

          {onMergeDrift && onDismissDrift && (overview.driftSuggestions || []).length > 0 && (
            <ProfileDriftSuggestionsBanner
              suggestions={overview.driftSuggestions || []}
              busy={mergeBusy}
              onMerge={onMergeDrift}
              onDismiss={onDismissDrift}
            />
          )}

          {onUpsertPerson && onUnbindPersonDevice && onDeletePerson && (
            <HousePersonsSection
              persons={overview.persons || []}
              devices={overview.devices || []}
              busy={personBusy}
              onOpenDeviceByIp={openDeviceByIp}
              onUpsertPerson={onUpsertPerson}
              onUnbindDevice={onUnbindPersonDevice}
              onDeletePerson={onDeletePerson}
            />
          )}

          {/* 设备侧写排行卡 */}
          <SectionCard title="全屋终端侧写排行" subtitle="支持按设备名 / 职业 / MBTI / 原型 / 应用快速筛选 · 点击打开侧写档案" icon={<Laptop className="w-4 h-4" />}
            actions={
              <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
                <div className="relative flex-1 sm:w-48">
                  <Search className="w-3.5 h-3.5 text-muted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input type="text" value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)}
                    placeholder="搜设备/成员/职业/MBTI/应用..."
                    className={`${FIELD_CLS} !py-1 !pl-8 !pr-7 !text-xs !rounded-lg`} />
                  {searchTerm && (
                    <button type="button" onClick={() => setSearchTerm('')} aria-label="清除搜索"
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-muted hover:text-primary cursor-pointer">
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
                <SegmentedTabs<HouseSortMode> value={sortBy} onChange={setSortBy} className="w-full sm:w-auto"
                  items={[
                    { key: 'duration', label: '时长' }, { key: 'bytes', label: '流量' },
                    { key: 'gaming', label: '游戏' }, { key: 'video', label: '影音' }, { key: 'risk', label: '风险' },
                  ]} />
              </div>
            }>
            {!sortedDevices.length ? (
              <p className="text-xs text-muted py-6 text-center">
                {searchTerm.trim() ? `未找到匹配「${searchTerm.trim()}」的终端画像` : '当前周期暂未采集到活跃终端画像'}
              </p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {sortedDevices.map((d) => {
                  const sparkMax = Math.max(1, ...(d.hourlySparkline || [1]));
                  return (
                    <button key={d.deviceIp} type="button" onClick={() => onOpenDevice(d)}
                      className="text-left rounded-xl bg-surface1/75 hover:bg-surface2/90 border border-subtle hover:border-accent/50 p-3 space-y-2 transition-all cursor-pointer group min-w-0 overflow-hidden">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            {d.onlineNow && <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shrink-0" title="此刻在线活跃" />}
                            <span className="text-xs font-semibold text-primary truncate group-hover:text-accent">{d.deviceName}</span>
                            {d.personName && (
                              <Badge tone="accent" className="!bg-violet-500/18 !text-violet-200 !border-violet-400/35" title={`同人多端归属：${d.personName}`}>
                                {d.personName}
                              </Badge>
                            )}
                            {d.vendor && <Badge tone="neutral">{d.vendor}</Badge>}
                            {(d.mergedPeers || []).length > 0 && (
                              <Badge tone="accent" title={`已整合 ${(d.mergedPeers || []).map((p) => p.ip).join(', ')}`}>
                                已合并 {(d.mergedPeers || []).length + 1} IP
                              </Badge>
                            )}
                          </div>
                          <div className="text-[10.5px] font-mono text-muted mt-0.5">
                            {d.deviceIp}{d.codename ? ` · ${d.codename}` : ''}
                          </div>
                          {(d.ageBracket || d.occupation || d.genderLabel || d.personalityType || d.jungArchetype) && (
                            <div className="flex items-center gap-1 flex-wrap mt-1">
                              {d.ageBracket && <Badge tone="accent">{d.ageBracket}</Badge>}
                              {d.genderLabel && d.genderLabel !== '样本不足' && d.genderLabel !== '待判定' && d.genderLabel !== '不适用' && <Badge tone="neutral">{d.genderLabel}</Badge>}
                              {d.occupation && <Badge tone="neutral">{d.occupation}</Badge>}
                              {d.personalityType && <Badge tone="ok">{d.personalityType}</Badge>}
                              {d.jungArchetype && <Badge tone="accent">{d.jungArchetype.split(' (')[0]}</Badge>}
                            </div>
                          )}
                        </div>
                        <div className="text-right shrink-0">
                          <div className="text-xs font-semibold text-accent tnum">{formatDwellMinutes(d.foregroundMinutes)}</div>
                          {d.baselineAvgMinutes > 0 && Math.abs(d.deltaPct) >= 10 && (
                            <span className={`text-[10px] font-mono tnum ${d.deltaPct >= 40 ? 'text-amber-300' : 'text-muted'}`}>
                              {d.deltaPct > 0 ? `+${d.deltaPct.toFixed(0)}%` : `${d.deltaPct.toFixed(0)}%`}
                            </span>
                          )}
                        </div>
                      </div>

                      {d.liveApps && d.liveApps.length > 0 && (
                        <div className="flex items-center gap-1.5 text-[10.5px] text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-md px-2 py-0.5 truncate">
                          <Activity className="w-3 h-3 shrink-0" />
                          <span className="truncate">正在用：{d.liveApps[0].appName} · ↓{fmtLiveBps(d.liveApps[0].downloadBps)}</span>
                        </div>
                      )}

                      {/* Top 3 App 彩条 */}
                      {d.topApps && d.topApps.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
                          {d.topApps.map((a) => (
                            <span key={a.appName} className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-surface2/80 text-secondary">
                              <span className={`w-1.5 h-1.5 rounded-full ${CATEGORY_COLORS[a.category] || 'bg-slate-400'}`} />
                              <span>{a.appName}</span>
                              <span className="font-mono tnum text-muted">{a.foregroundMinutes}m</span>
                            </span>
                          ))}
                        </div>
                      )}

                      {/* 24h 迷你火花条 + 流量/风险摘要 */}
                      <div className="flex items-end justify-between gap-3 pt-1">
                        <div className="flex-1 grid grid-cols-[repeat(24,minmax(0,1fr))] gap-px items-end h-5">
                          {(d.hourlySparkline || []).map((v, hr) => (
                            <div key={hr} className={`w-full rounded-t-[1px] ${v === 0 ? 'bg-surface2/70' : hr >= 1 && hr <= 5 ? 'bg-amber-400/80' : 'bg-sky-400/75'}`}
                              style={{ height: `${v > 0 ? Math.max(20, Math.round((v / sparkMax) * 100)) : 12}%` }} />
                          ))}
                        </div>
                        <div className="text-[10.5px] font-mono tnum text-muted shrink-0 flex items-center gap-2">
                          <span>{fmtBytes(d.uploadBytes + d.downloadBytes)}</span>
                          {d.maxRiskScore >= 35 && (
                            <span className="text-amber-300 flex items-center gap-0.5"><ShieldAlert className="w-3 h-3" />{d.maxRiskScore}</span>
                          )}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </SectionCard>

          {/* 全屋当日 24h 群体作息热力矩阵 */}
          {(overview.hourlyMatrix || []).length > 0 && (
            <SectionCard
              title={isMultiDay
                ? `全屋 ${multiDayLabel}累计分时作息热力矩阵`
                : isYesterday
                  ? `全屋昨日 24h 群体作息热力矩阵（${yestBadge} · 00:00–24:00）`
                  : `全屋今日 24h 群体作息热力矩阵（${clockInfo.dateBadge} · 00:00–24:00）`}
              subtitle={isMultiDay
                ? `${multiDayLabel}各小时累计活跃密度 · 凌晨 01–05 为琥珀警示色 · 点击设备定位档案`
                : isYesterday
                  ? '完整展示昨日 00:00–24:00 各小时活跃密度 · 凌晨 01–05 为琥珀警示色 · 点击设备定位档案'
                  : '严格展示当日 00:00–24:00（跨零点自动重置为全新一天）· 凌晨 01–05 为琥珀警示色'}
              icon={<Clock className="w-4 h-4" />} collapsible defaultOpen>
              <div className="space-y-1.5 overflow-x-auto">
                <div className="min-w-[560px] space-y-1">
                  <div className="flex items-center gap-2 text-[10px] font-mono text-muted">
                    <span className="w-28 shrink-0">设备</span>
                    <div className="flex-1 grid grid-cols-[repeat(24,minmax(0,1fr))] gap-0.5 text-center">
                      {Array.from({ length: 24 }, (_, h) => <span key={h}>{h % 3 === 0 ? String(h).padStart(2, '0') : ''}</span>)}
                    </div>
                  </div>
                  {(overview.hourlyMatrix || []).map((row) => (
                    <div key={row.deviceIp} className="flex items-center gap-2">
                      <button type="button" onClick={() => { const c = findCardByIP(row.deviceIp); if (c) onOpenDevice(c); }}
                        className="w-28 text-left text-[11px] text-secondary hover:text-accent truncate shrink-0 cursor-pointer">
                        {row.deviceName}
                      </button>
                      <div className="flex-1 grid grid-cols-[repeat(24,minmax(0,1fr))] gap-0.5">
                        {(row.hours || []).map((mins, h) => {
                          const isFuture = !isMultiDay && !isYesterday && h > clockInfo.hour && mins <= 0;
                          const alpha = mins <= 0 ? 0 : Math.min(0.95, 0.2 + (mins / maxMatrixMin) * 0.75);
                          const isNight = h >= 1 && h <= 5;
                          const bg = isFuture
                            ? 'rgba(30,41,59,0.22)'
                            : mins <= 0 ? 'rgba(51,65,85,0.28)' : isNight ? `rgba(251,191,36,${alpha.toFixed(2)})` : `rgba(56,189,248,${alpha.toFixed(2)})`;
                          return (
                            <div key={h} title={isFuture ? `${row.deviceName} · ${String(h).padStart(2, '0')}:00 · 今日未到时段` : `${row.deviceName} · ${String(h).padStart(2, '0')}:00 活跃 ${mins} 分钟`}
                              className={`h-4 rounded-[3px] transition-colors ${isFuture ? 'opacity-45' : ''}`} style={{ backgroundColor: bg }} />
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </SectionCard>
          )}

          {/* 跨设备同频关联 & 全屋 Top App 分布 */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <SectionCard title="跨设备同频关联推理" subtitle="基于 24h 作息相似度与共享应用自动发现同人多端" icon={<Link2 className="w-4 h-4" />} collapsible defaultOpen>
              {!(overview.coOccurrences || []).length ? (
                <p className="text-xs text-muted py-4 text-center">暂未发现高度同频的设备配对（需两台设备均有 15 分钟以上样本）</p>
              ) : (
                <div className="space-y-2">
                  {(overview.coOccurrences || []).map((co, i) => (
                    <div key={`${co.deviceAIp}-${co.deviceBIp}-${i}`} className="rounded-lg bg-surface1/75 border border-subtle/70 p-2.5 space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="font-semibold text-primary truncate">{co.deviceAName} ↔ {co.deviceBName}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Badge tone="accent">同频度 {co.similarityPct}%</Badge>
                          {co.confirmedPersonName ? (
                            <Badge tone="ok">已归属 · {co.confirmedPersonName}</Badge>
                          ) : onLinkPersonDevices ? (
                            <Button size="xs" variant="secondary" loading={personBusy}
                              icon={<UserPlus className="w-3 h-3 text-violet-400" />}
                              onClick={() => void onLinkPersonDevices(co.deviceAIp, co.deviceBIp)}>
                              设为同一人
                            </Button>
                          ) : null}
                        </div>
                      </div>
                      <p className="text-[11px] text-secondary">{co.hypothesis}</p>
                      {(co.sharedApps || []).length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {(co.sharedApps || []).slice(0, 5).map((sa) => <Badge key={sa} tone="neutral">{sa}</Badge>)}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </SectionCard>

            <SectionCard title="全屋高频应用与跨设备归属" subtitle="点开查看同一 App 家里哪几台设备在用" icon={<Flame className="w-4 h-4" />} collapsible defaultOpen>
              {!(overview.topApps || []).length ? (
                <p className="text-xs text-muted py-4 text-center">暂无全屋高频应用聚合数据</p>
              ) : (
                <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                  {(overview.topApps || []).map((app) => {
                    const isOpen = expandedApp === app.appName;
                    return (
                      <div key={app.appName} className="rounded-lg bg-surface1/75 border border-subtle/70">
                        <button type="button" onClick={() => setExpandedApp(isOpen ? null : app.appName)}
                          className="w-full px-2.5 py-2 flex items-center justify-between gap-2 text-xs cursor-pointer">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className={`w-2 h-2 rounded-full shrink-0 ${CATEGORY_COLORS[app.category] || 'bg-slate-400'}`} />
                            <span className="font-semibold text-primary truncate">{app.appName}</span>
                            <Badge tone="neutral">{app.deviceCount} 台</Badge>
                          </div>
                          <span className="font-mono tnum text-accent shrink-0">{formatDwellMinutes(app.totalMinutes)} · {fmtBytes(app.totalBytes)}</span>
                        </button>
                        {isOpen && (
                          <div className="px-2.5 pb-2 pt-1 border-t border-subtle/50 space-y-1">
                            {(app.devices || []).map((dev) => (
                              <div key={dev.deviceIp} className="flex items-center justify-between text-[11px] text-secondary">
                                <button type="button" onClick={() => { const c = findCardByIP(dev.deviceIp); if (c) onOpenDevice(c); }}
                                  className="hover:text-accent cursor-pointer truncate">{dev.deviceName}</button>
                                <span className="font-mono tnum text-muted">{formatDwellMinutes(dev.foregroundMinutes)} · {fmtBytes(dev.bytes)}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </SectionCard>
          </div>

          {/* 全屋高频未知域名榜 */}
          {(overview.unknownDomains || []).length > 0 && (
            <SectionCard title="全屋未归类高频域名（待收编词典）" subtitle="点「归类」立即写入自定义词典并实时重算全屋画像" icon={<Cpu className="w-4 h-4" />} collapsible defaultOpen>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {(overview.unknownDomains || []).map((u) => (
                  <div key={u.domain} className="flex items-center justify-between gap-2 rounded-lg bg-surface1/75 border border-subtle/70 px-2.5 py-2 text-xs">
                    <div className="min-w-0">
                      <div className="font-mono text-primary truncate">{u.domain}</div>
                      <div className="text-[10.5px] text-muted truncate">{u.deviceCount} 台设备（主力: {u.primaryDeviceName}）· {fmtBytes(u.totalBytes)}</div>
                    </div>
                    <Button size="xs" variant="secondary" icon={<Tag className="w-3 h-3 text-accent" />} onClick={() => onClassifyDomain(u.domain)}>
                      归类
                    </Button>
                  </div>
                ))}
              </div>
            </SectionCard>
          )}
        </>
      )}
    </div>
  );
};
