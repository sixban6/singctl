import React, { useEffect, useMemo, useState } from 'react';
import { Activity, ArrowRight, Clock, GitBranch, Layers } from 'lucide-react';
import { Badge, formatBytes as fmtBytes } from '../../../../ui';
import {
  AuditDeviceAppStat, AuditDeviceDayStat, AuditDeviceHabitTransition, AuditDeviceHourStat, AuditDeviceSessionBlock,
} from '../../../types';
import { CATEGORY_COLORS, CATEGORY_HEX, formatDwellMinutes, isMultiDayProfileRange, yesterdayDateBadge } from './profileUtils';

function parseClockSnapshot(generatedAt?: string): { minOfDay: number; hour: number; dateBadge: string } {
  if (generatedAt && generatedAt.length >= 16) {
    const m = /^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2})/.exec(generatedAt.trim());
    if (m) {
      const h = Number(m[4]);
      const min = Number(m[5]);
      if (Number.isFinite(h) && Number.isFinite(min) && h >= 0 && h < 24 && min >= 0 && min < 60) {
        return { minOfDay: h * 60 + min, hour: h, dateBadge: `${m[2]}-${m[3]}` };
      }
    }
  }
  const d = new Date();
  return {
    minOfDay: d.getHours() * 60 + d.getMinutes(),
    hour: d.getHours(),
    dateBadge: `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`,
  };
}

export const ProfileTimelineCharts: React.FC<{
  range: string;
  generatedAt?: string;
  hourlyTimeline: AuditDeviceHourStat[];
  sessionsTimeline: AuditDeviceSessionBlock[];
  dailyTrend: AuditDeviceDayStat[];
  dailyAppBreakdown?: Record<string, AuditDeviceAppStat[]>;
  habitTransitions: AuditDeviceHabitTransition[];
  peakHourLabel: string;
  selectedHour: number | null;
  onSelectHour: (hour: number | null) => void;
  onSelectAppName?: (appName: string) => void;
}> = ({
  range, generatedAt, hourlyTimeline, sessionsTimeline, dailyTrend, dailyAppBreakdown,
  habitTransitions, peakHourLabel, selectedHour, onSelectHour, onSelectAppName,
}) => {
  const [hoveredBlock, setHoveredBlock] = useState<AuditDeviceSessionBlock | null>(null);
  const [selectedDay, setSelectedDay] = useState<string | null>(null);
  const [nowClock, setNowClock] = useState(() => parseClockSnapshot(generatedAt));

  useEffect(() => {
    setNowClock(parseClockSnapshot(generatedAt));
    const timer = window.setInterval(() => setNowClock(parseClockSnapshot()), 30_000);
    return () => window.clearInterval(timer);
  }, [generatedAt]);

  useEffect(() => {
    setSelectedDay(null);
  }, [range]);

  const isMultiDay = isMultiDayProfileRange(range);
  const isYesterday = range === 'yesterday';
  const yestBadge = useMemo(() => yesterdayDateBadge(generatedAt), [generatedAt]);
  const multiDaySpanLabel = range === '7d' ? '7 天' : range === '30d' ? '30 天' : range === '90d' ? '90 天' : '14 天';

  const safeHourly = useMemo(() => hourlyTimeline || [], [hourlyTimeline]);
  const safeSessions = useMemo(() => sessionsTimeline || [], [sessionsTimeline]);
  const safeDaily = useMemo(() => dailyTrend || [], [dailyTrend]);
  const safeTransitions = useMemo(() => habitTransitions || [], [habitTransitions]);

  const hourlyMaxMins = useMemo(() => Math.max(1, ...safeHourly.map((h) => h.foregroundMinutes)), [safeHourly]);
  const dailyMaxMins = useMemo(() => Math.max(1, ...safeDaily.map((d) => d.foregroundMinutes)), [safeDaily]);
  const dailyAvgMins = useMemo(() => {
    const activeDays = safeDaily.filter((d) => d.foregroundMinutes > 0);
    if (!activeDays.length) return 0;
    return Math.round(activeDays.reduce((acc, d) => acc + d.foregroundMinutes, 0) / activeDays.length);
  }, [safeDaily]);

  const topLaneApps = useMemo(() => {
    const counts = new Map<string, { dur: number; cat: string }>();
    for (const s of safeSessions) {
      const prev = counts.get(s.appName) || { dur: 0, cat: s.category };
      counts.set(s.appName, { dur: prev.dur + s.durationMin, cat: s.category });
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1].dur - a[1].dur)
      .slice(0, 6)
      .map(([name, meta]) => ({ name, ...meta }));
  }, [safeSessions]);

  const activeDayDetailApps = useMemo(() => {
    if (!selectedDay || !dailyAppBreakdown) return [];
    return dailyAppBreakdown[selectedDay] || [];
  }, [selectedDay, dailyAppBreakdown]);

  const selectedDayStat = useMemo(
    () => (selectedDay ? safeDaily.find((d) => d.date === selectedDay) || null : null),
    [selectedDay, safeDaily],
  );

  const nowLeftPct = Math.max(0, Math.min(100, (nowClock.minOfDay / 1440) * 100));

  return (
    <div className="space-y-4">
      {/* 单日 24h 1分钟级行为甘特泳道（今日跨零点焕新 / 昨日回看） */}
      {!isMultiDay && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-accent" />
                {isYesterday
                  ? '昨日 24 小时行为时间轴（00:00–24:00）'
                  : '今日 24 小时行为时间轴（00:00–24:00 · 跨零点焕新）'}
              </span>
              <Badge tone="neutral">{isYesterday ? `昨日 ${yestBadge}` : `今日 ${nowClock.dateBadge}`}</Badge>
            </div>
            {selectedHour !== null && (
              <button type="button" onClick={() => onSelectHour(null)} className="text-[11px] text-accent hover:underline cursor-pointer">
                已筛选 {String(selectedHour).padStart(2, '0')}:00 时段 · 点此恢复全部
              </button>
            )}
          </div>

          {!safeSessions.length ? (
            <p className="text-xs text-muted py-3 text-center">
              {isYesterday
                ? `昨日（${yestBadge}）1 分钟级实时会话滑窗已归档至 15 分钟历史汇总，可结合下方昨日 24 小时分时柱图回看各时段活跃分布`
                : `今日（${nowClock.dateBadge} 00:00 起）暂无连续前台会话记录，跨过零点已自动开启全新一天时间轴`}
            </p>
          ) : (
            <div className="space-y-1.5">
              {topLaneApps.map((lane) => {
                const blocks = safeSessions.filter((b) => b.appName === lane.name);
                return (
                  <div key={lane.name} className="flex items-center gap-2">
                    <button type="button" onClick={() => onSelectAppName?.(lane.name)}
                      className="w-20 sm:w-28 text-left text-[11px] text-secondary hover:text-accent truncate shrink-0 cursor-pointer" title={lane.name}>
                      {lane.name}
                    </button>
                    <div className="relative flex-1 h-5 rounded-md bg-surface1/80 border border-subtle/60 overflow-hidden">
                      {/* 凌晨 01-05 阴影区 */}
                      <div className="absolute inset-y-0 bg-amber-500/8 border-x border-amber-500/15 pointer-events-none"
                        style={{ left: `${(60 / 1440) * 100}%`, width: `${(300 / 1440) * 100}%` }} />
                      {/* 今日未到时段阴影遮罩 */}
                      {!isYesterday && nowLeftPct < 100 && (
                        <div className="absolute inset-y-0 right-0 bg-slate-950/35 pointer-events-none"
                          style={{ left: `${nowLeftPct}%` }} title="今日未到时段" />
                      )}
                      {/* 当前时刻线 */}
                      {!isYesterday && (
                        <div className="absolute inset-y-0 w-px bg-rose-400/80 pointer-events-none z-10"
                          style={{ left: `${nowLeftPct}%` }} />
                      )}
                      {blocks.map((b, idx) => {
                        const leftPct = Math.max(0, Math.min(99, (b.startMin / 1440) * 100));
                        const widthPct = Math.max(0.8, Math.min(100 - leftPct, (b.durationMin / 1440) * 100));
                        const color = CATEGORY_HEX[b.category] || '#38bdf8';
                        const isSelected = selectedHour === b.hour;
                        return (
                          <button key={`${b.startMin}-${idx}`} type="button"
                            onMouseEnter={() => setHoveredBlock(b)} onClick={() => { setHoveredBlock(b); onSelectHour(selectedHour === b.hour ? null : b.hour); }}
                            className={`absolute top-0.5 bottom-0.5 rounded-sm transition-opacity cursor-pointer ${isSelected ? 'ring-1 ring-white z-20' : 'opacity-85 hover:opacity-100'}`}
                            style={{ left: `${leftPct}%`, width: `${widthPct}%`, backgroundColor: color }}
                            title={`${b.appName} · ${b.startLabel}–${b.endLabel} (${b.durationMin}m)`} />
                        );
                      })}
                    </div>
                  </div>
                );
              })}
              <div className="flex justify-between text-[10px] font-mono tnum text-muted pl-[5.5rem] sm:pl-[7.5rem]">
                {['00:00', '06:00', '12:00', '18:00', '24:00'].map((t) => <span key={t}>{t}</span>)}
              </div>
              {hoveredBlock && (
                <div className="rounded-lg bg-surface1/90 border border-accent/30 px-2.5 py-1.5 text-[11px] flex flex-wrap items-center justify-between gap-2">
                  <span className="text-primary font-medium">
                    <span className="inline-block w-2 h-2 rounded-full mr-1.5" style={{ backgroundColor: CATEGORY_HEX[hoveredBlock.category] || '#38bdf8' }} />
                    {hoveredBlock.appName} <span className="text-muted">({hoveredBlock.categoryLabel})</span>
                  </span>
                  <span className="font-mono tnum text-accent">{hoveredBlock.startLabel} – {hoveredBlock.endLabel} · 停留 {hoveredBlock.durationMin} 分钟</span>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 当日 24 小时分时柱图（未到时段低对比虚化，支持点击选时段） */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-accent" />
            {isMultiDay
              ? `${multiDaySpanLabel}累计分时作息热力`
              : isYesterday
                ? `昨日 24 小时分时活跃分布（${yestBadge} · 00:00–24:00）`
                : `今日 24 小时分时活跃分布（${nowClock.dateBadge} · 00:00–24:00）`}
          </span>
          <div className="flex items-center gap-2 text-[11px] text-muted">
            {peakHourLabel && <span>高峰：{peakHourLabel}</span>}
            {selectedHour !== null && (
              <Badge tone="accent">已选 {String(selectedHour).padStart(2, '0')}:00</Badge>
            )}
          </div>
        </div>
        <div className="grid grid-cols-[repeat(24,minmax(0,1fr))] gap-[2px] sm:gap-1 items-end h-20 pt-1">
          {safeHourly.map((h) => {
            const isFuture = !isMultiDay && !isYesterday && h.hour > nowClock.hour && h.foregroundMinutes === 0;
            const hPct = h.foregroundMinutes > 0 ? Math.max(12, Math.round((h.foregroundMinutes / hourlyMaxMins) * 100)) : 6;
            const active = selectedHour === h.hour;
            const isNight = h.hour >= 1 && h.hour <= 5;
            const hh = String(h.hour).padStart(2, '0');
            return (
              <button key={h.hour} type="button" disabled={isFuture}
                onClick={() => !isFuture && onSelectHour(active ? null : h.hour)}
                title={isFuture
                  ? `${hh}:00 · 今日未到时段`
                  : `${hh}:00 · 前台 ${h.foregroundMinutes} 分钟${h.bytes > 0 ? ` · 流量 ${fmtBytes(h.bytes)}` : ''}`}
                className={`flex flex-col items-center justify-end h-full group rounded-t-sm ${
                  isFuture ? 'opacity-35 cursor-default' : 'cursor-pointer'
                } ${active ? 'ring-1 ring-accent bg-accent/15' : ''}`}>
                <div className={`w-full rounded-t-sm transition-all ${
                  isFuture
                    ? 'bg-surface2/60 border border-dashed border-subtle/50'
                    : h.foregroundMinutes === 0
                      ? 'bg-surface2'
                      : isNight ? 'bg-amber-400/80 group-hover:bg-amber-300' : 'bg-sky-400/75 group-hover:bg-sky-300'
                }`} style={{ height: `${hPct}%` }} />
              </button>
            );
          })}
        </div>
        <div className="flex justify-between text-[10px] font-mono tnum text-muted">
          {['00:00', '06:00', '12:00', '18:00', '23:00'].map((t) => <span key={t}>{t}</span>)}
        </div>
      </div>

      {/* 多日历史趋势（含均值参考线 & 点击单日钻取） */}
      {isMultiDay && safeDaily.length > 0 && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-accent" />
              近 {safeDaily.length} 天日使用趋势（点击日期柱条钻取当日 App）
            </span>
            <span className="text-[11px] text-muted">{safeDaily.length}日活跃均值：{formatDwellMinutes(dailyAvgMins)}/天</span>
          </div>
          <div className={safeDaily.length > 7 ? 'overflow-x-auto -mx-1 px-1 pb-0.5' : ''}>
            <div
              className={`relative grid items-end h-28 pt-3 ${
                safeDaily.length > 45
                  ? 'gap-[2px] min-w-[680px]'
                  : safeDaily.length > 14
                    ? 'gap-[3px] min-w-[540px]'
                    : safeDaily.length > 7
                      ? 'gap-1 sm:gap-1.5 min-w-[460px]'
                      : 'gap-2'
              }`}
              style={{ gridTemplateColumns: `repeat(${safeDaily.length}, minmax(0, 1fr))` }}>
              {dailyAvgMins > 0 && (
                <div className="absolute left-0 right-0 border-t border-dashed border-amber-400/50 pointer-events-none"
                  style={{ bottom: `${Math.min(90, Math.max(14, Math.round((dailyAvgMins / dailyMaxMins) * 78)))}px` }} />
              )}
              {safeDaily.map((d, idx) => {
                const pct = Math.max(6, Math.round((d.foregroundMinutes / dailyMaxMins) * 100));
                const isSel = selectedDay === d.date;
                const isCompact = safeDaily.length > 7;
                const isDense = safeDaily.length > 14;
                const labelStep = safeDaily.length > 45 ? 15 : safeDaily.length > 14 ? 5 : 1;
                const showDateLabel = !isDense || idx === 0 || idx === safeDaily.length - 1 || idx % labelStep === 0;
                return (
                  <button key={d.date} type="button"
                    onClick={() => setSelectedDay(isSel ? null : d.date)}
                    title={`${d.date} · 前台 ${formatDwellMinutes(d.foregroundMinutes)} · 流量 ${fmtBytes(d.uploadBytes + d.downloadBytes)}${d.topApp ? ` · 最常用: ${d.topApp} (${d.topAppMinutes || 0}m)` : ''}`}
                    className={`flex flex-col items-center justify-end h-full gap-1 group cursor-pointer rounded-lg ${isCompact ? 'px-0' : 'px-0.5'} ${isSel ? 'bg-accent/12 ring-1 ring-accent/40' : ''}`}>
                    {!isDense && (
                      <span className={`${isCompact ? 'text-[9px] sm:text-[10px]' : 'text-[10px]'} font-mono tnum text-muted group-hover:text-primary whitespace-nowrap`}>
                        {d.foregroundMinutes > 0 ? `${d.foregroundMinutes}m` : '-'}
                      </span>
                    )}
                    <div className={`w-full ${isDense ? 'max-w-[14px]' : isCompact ? 'max-w-[20px]' : 'max-w-[30px]'} flex-1 flex items-end`}>
                      <div className={`w-full rounded-t-md transition-all ${d.foregroundMinutes > 0 ? (isSel ? 'bg-accent' : 'bg-accent/75 group-hover:bg-accent') : 'bg-surface2'}`}
                        style={{ height: d.foregroundMinutes > 0 ? `${pct}%` : '4px' }} />
                    </div>
                    <span className={`${isCompact ? 'text-[9px] sm:text-[10px]' : 'text-[10px]'} font-mono tnum text-muted whitespace-nowrap h-3.5 leading-3.5`}>
                      {showDateLabel ? d.date.slice(5) : ''}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
          {selectedDay && (
            <div className="rounded-lg bg-surface1/80 border border-subtle p-2.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[11px] flex-wrap">
                <span className="font-semibold text-primary">
                  {selectedDay} 当日应用明细
                  {selectedDayStat && (
                    <span className="font-mono tnum font-normal text-muted ml-2">
                      前台 {formatDwellMinutes(selectedDayStat.foregroundMinutes)} · 流量 {fmtBytes(selectedDayStat.uploadBytes + selectedDayStat.downloadBytes)}
                    </span>
                  )}
                </span>
                <button type="button" onClick={() => setSelectedDay(null)} className="text-muted hover:text-primary cursor-pointer">收起</button>
              </div>
              {!activeDayDetailApps.length ? (
                <p className="text-[11px] text-muted">当日暂无独立应用留存明细</p>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {activeDayDetailApps.map((a) => (
                    <div key={a.appName} className="flex items-center justify-between gap-2 text-[11px] bg-surface2/50 rounded-md px-2 py-1">
                      <span className="flex items-center gap-1.5 truncate text-primary">
                        <span className={`w-2 h-2 rounded-full ${CATEGORY_COLORS[a.category] || 'bg-slate-400'}`} />
                        <span className="truncate">{a.appName}</span>
                      </span>
                      <span className="font-mono tnum text-accent shrink-0">{a.foregroundMinutes}m · {fmtBytes(a.uploadBytes + a.downloadBytes)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Markov App 习惯转移链 */}
      {safeTransitions.length > 0 && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-1">
            <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
              <GitBranch className="w-3.5 h-3.5 text-accent" />
              行为习惯转移链（Markov Habit Loops）
            </span>
            <span className="text-[11px] text-muted">高频“刚用完 A → 紧接着打开 B”</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {safeTransitions.map((t, idx) => (
              <div key={`${t.fromApp}-${t.toApp}-${idx}`} className="rounded-lg bg-surface1/70 border border-subtle/70 px-2.5 py-2 space-y-1">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-1.5 min-w-0 font-medium text-primary">
                    <span className="truncate">{t.fromApp}</span>
                    <ArrowRight className="w-3 h-3 text-accent shrink-0" />
                    <span className="truncate text-accent">{t.toApp}</span>
                  </div>
                  <span className="font-mono tnum text-[11px] text-secondary shrink-0">{t.probabilityPct}% ({t.count}次)</span>
                </div>
                <div className="h-1 rounded-full bg-surface2 overflow-hidden">
                  <div className="h-full bg-accent/80 rounded-full" style={{ width: `${Math.min(100, Math.max(8, t.probabilityPct))}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
