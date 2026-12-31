import React from 'react';
import {
  AlertTriangle, Bot, Brain, Clock, Coffee, Flame, Home, LogOut, Moon, Radio, RefreshCw, Sparkles, Sun, Zap,
} from 'lucide-react';
import { Badge, Button, InfoBanner, StatTile, formatBytes as fmtBytes } from '../../../../ui';
import {
  AuditDeviceProfile, AuditDeviceProfileAISummary, AuditDeviceProfileSuggestion,
} from '../../../types';
import { ProfileDeepPersonaCard } from './ProfileDeepPersonaCard';
import { ProfileFactualMetricsCard } from './ProfileFactualMetricsCard';
import { ProfileRadarChart } from './ProfileRadarChart';
import {
  CATEGORY_COLORS, fmtLiveBps, formatCircadianSleepSpan, formatDwellMinutes, formatLastInteractionLabel, isMultiDayProfileRange,
} from './profileUtils';

export const ProfileOverviewTab: React.FC<{
  profile: AuditDeviceProfile;
  aiSummary: AuditDeviceProfileAISummary | null;
  aiLoading: boolean;
  aiError: string | null;
  isAuditOnlyMode?: boolean;
  busy?: boolean;
  onTriggerAI: (force: boolean) => void;
  onExecuteSuggestion: (s: AuditDeviceProfileSuggestion) => void;
  onOpenPsycheTab?: () => void;
  onPinDirectTarget?: (target: string, appName: string) => void;
  onSelectAppName?: (appName: string) => void;
}> = ({
  profile, aiSummary, aiLoading, aiError, isAuditOnlyMode = false, busy = false,
  onTriggerAI, onExecuteSuggestion, onOpenPsycheTab, onPinDirectTarget, onSelectAppName,
}) => {
  const { circadian, baselineDrift, liveNow } = profile;
  const isMultiDay = isMultiDayProfileRange(profile.range);
  const rangeLabel = profile.range === 'today'
    ? '今日累计'
    : profile.range === 'yesterday'
      ? '昨日全天'
      : profile.range === '90d'
        ? '过去 90 天合计'
        : profile.range === '30d'
          ? '过去 30 天合计'
          : profile.range === '14d'
            ? '过去 14 天合计'
            : profile.range === '7d'
              ? '过去 7 天合计'
              : '过去 24h 去重';
  const baselineLabel = '较14日均';
  const deltaStr = baselineDrift?.trend !== 'insufficient' && baselineDrift?.baselineAvgMinutes > 0
    ? `${baselineLabel} ${baselineDrift.deltaPct >= 0 ? '+' : ''}${baselineDrift.deltaPct.toFixed(0)}%`
    : '已自动剥离底座/心跳';
  const sleepStatus = circadian?.sleepStatus;
  const hasCompletedSleep = sleepStatus === 'completed' || (!sleepStatus && (circadian?.estSleepHours ?? 0) > 0);
  const sleepSpan = hasCompletedSleep ? formatCircadianSleepSpan(circadian, profile.range) : '';
  const hasAvgSleep = (circadian?.avgSleepHours ?? 0) > 0 && (circadian?.sleepSampleNights ?? 0) > 0;
  const bedtimeDisplay = circadian?.sleepTime
    ? `${circadian.bedtimeNextDay && !circadian.sleepTime.startsWith('次日') ? '次日 ' : ''}${circadian.sleepTime}`
    : '—';
  const awayStatus = circadian?.awayStatus;
  const awayHoursVal = circadian?.awayHours ?? 0;
  const awaySampleDays = circadian?.awaySampleDays ?? 0;
  const postMidnightMins = circadian?.postMidnightMinutes ?? circadian?.nightMinutes ?? 0;
  const lateNightStreak = circadian?.lateNightStreakDays ?? 0;
  const stretch = circadian?.longestStretch;
  const hasStretch = Boolean(stretch && stretch.minutes >= 15);
  const lastInteractionText = formatLastInteractionLabel(circadian, profile.generatedAt, profile.range);

  return (
    <div className="space-y-4">
      {/* Live Now 实时脉冲条 */}
      {liveNow && liveNow.length > 0 && (
        <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 animate-pulse" />
              此刻正在用（Live Now）
            </span>
            <span className="text-[11px] text-emerald-200/80">{liveNow.length} 个活跃应用通道</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {liveNow.map((la) => (
              <div key={la.appName} className="rounded-lg bg-slate-900/75 border border-emerald-500/25 px-2.5 py-1.5 text-xs flex items-center gap-2">
                <span className="font-semibold text-primary">{la.appName}</span>
                <Badge tone="neutral">{la.outbound || 'DIRECT'}</Badge>
                <span className="font-mono tnum text-[11px] text-emerald-300">↓{fmtLiveBps(la.downloadBps)} ↑{fmtLiveBps(la.uploadBps)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 核心 4 KPI 瓷砖 */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        <StatTile label="估算前台停留" value={formatDwellMinutes(profile.totalForegroundMinutes)} sub={rangeLabel} />
        <StatTile label="常看应用数" value={`${profile.activeAppCount} 个`} sub={deltaStr} />
        <StatTile label="累计流量" value={fmtBytes((profile.uploadBytes || 0) + (profile.downloadBytes || 0))} sub={`出海代理占 ${Number(profile.proxySharePct || 0).toFixed(0)}%`} />
        <StatTile label="息屏后台静默" value={formatDwellMinutes(profile.totalBackgroundMinutes)} toneClass="text-secondary" sub="推送/底座未计入前台" />
      </div>

      {/* FBI 行为基线偏移告警 */}
      {baselineDrift?.anomalies && baselineDrift.anomalies.length > 0 && (
        <div className="space-y-2">
          {baselineDrift.anomalies.map((an) => (
            <InfoBanner key={an.id} tone={an.severity === 'high' || an.severity === 'warn' ? 'warn' : 'accent'}
              icon={<AlertTriangle className={`w-4 h-4 ${an.severity === 'high' ? 'text-rose-400' : 'text-amber-400'}`} />}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span><strong className="text-primary">{an.title}：</strong>{an.detail}</span>
                {an.metric && <Badge tone={an.severity === 'high' ? 'danger' : an.severity === 'warn' ? 'warn' : 'accent'}>{an.metric}</Badge>}
              </div>
            </InfoBanner>
          ))}
        </div>
      )}

      {/* 人格侧写 */}
      <ProfileDeepPersonaCard
        persona={profile.deepPersona}
        onOpenPsycheTab={onOpenPsycheTab}
        onExecuteSuggestion={onExecuteSuggestion}
      />

      {/* 行为标签条 */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3 flex flex-wrap items-center gap-1.5">
        {(profile.personaTags || []).length ? (profile.personaTags || []).map((tag) => (
          <Badge key={tag.id} tone={tag.tone === 'ok' || tag.tone === 'warn' || tag.tone === 'accent' ? tag.tone : 'neutral'} title={tag.detail}>
            {tag.label}
          </Badge>
        )) : <span className="text-xs text-muted">当前样本较少，暂未形成明显特征标签</span>}
      </div>

      {/* 六维人格雷达 + 作息侧写 */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
              <Brain className="w-3.5 h-3.5 text-accent" />
              六维行为人格模型
            </span>
            {profile.codename && <Badge tone="accent">{profile.codename}</Badge>}
          </div>
          <ProfileRadarChart radar={profile.radar} />
        </div>

        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
              <Sun className="w-3.5 h-3.5 text-amber-400" />
              作息侧写
            </span>
            <Badge tone={circadian?.nightMinutes >= 15 ? 'warn' : 'ok'}>{circadian?.routineLabel || '平稳'}</Badge>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            {/* 1. 起床时间 */}
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted">起床时间</div>
              <div className="font-mono tnum font-semibold text-primary mt-0.5">{circadian?.wakeTime || '—'}</div>
              <div className="text-[11px] text-accent truncate">{circadian?.wakeApp || '暂无样本'}</div>
            </div>

            {/* 2. 入睡时间 */}
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted">入睡时间</div>
              <div className="font-mono tnum font-semibold text-primary mt-0.5">{bedtimeDisplay}</div>
              <div className="text-[11px] text-secondary truncate">{circadian?.bedtimeApp || '暂无样本'}</div>
            </div>

            {/* 3. 离家时间 */}
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted flex items-center gap-1">
                <LogOut className="w-3 h-3 text-sky-400 shrink-0" /> 离家时间
              </div>
              {(awayStatus === 'returned' || awayStatus === 'away') && circadian?.leaveHomeTime ? (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">{circadian.leaveHomeTime}</div>
                  <div className={`text-[10.5px] truncate ${awayStatus === 'away' ? 'text-amber-300' : 'text-secondary'}`}>
                    {awayStatus === 'away'
                      ? `当前外出中${awayHoursVal > 0 ? ` · 已离家 ${Number(awayHoursVal).toFixed(1)}h` : ''}`
                      : isMultiDay && awaySampleDays > 0
                        ? `近 ${awaySampleDays} 天中位${awayHoursVal > 0 ? ` · 日均外出 ${Number(awayHoursVal).toFixed(1)}h` : ''}`
                        : awayHoursVal > 0
                          ? `外出约 ${Number(awayHoursVal).toFixed(1)}h`
                          : '已离开局域网'}
                  </div>
                </>
              ) : awayStatus === 'away' ? (
                <>
                  <div className="font-semibold text-amber-300 mt-0.5">已外出</div>
                  <div className="text-[10.5px] text-amber-200/85 truncate">今晨离线（出门前无流量）</div>
                </>
              ) : awayStatus === 'returned' ? (
                <>
                  <div className="font-semibold text-secondary mt-0.5">今晨外出</div>
                  <div className="text-[10.5px] text-muted truncate">出门前无流量记录</div>
                </>
              ) : awayStatus === 'at_home' ? (
                <>
                  <div className="font-semibold text-emerald-300 mt-0.5">全天在家</div>
                  <div className="text-[10.5px] text-muted truncate">局域网持续在线</div>
                </>
              ) : awayStatus === 'not_applicable' ? (
                <>
                  <div className="font-semibold text-secondary mt-0.5">常驻设备</div>
                  <div className="text-[10.5px] text-muted truncate">固定终端不适用</div>
                </>
              ) : (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">—</div>
                  <div className="text-[10.5px] text-muted truncate">暂无离家记录</div>
                </>
              )}
            </div>

            {/* 4. 回家时间 */}
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted flex items-center gap-1">
                <Home className="w-3 h-3 text-emerald-400 shrink-0" /> 回家时间
              </div>
              {awayStatus === 'returned' && circadian?.returnHomeTime ? (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">{circadian.returnHomeTime}</div>
                  <div className="text-[10.5px] text-accent truncate">
                    {isMultiDay && awaySampleDays > 0 ? `近 ${awaySampleDays} 天中位` : '已返回局域网'}
                  </div>
                </>
              ) : awayStatus === 'away' ? (
                <>
                  <div className="font-semibold text-amber-300 mt-0.5">尚未回家</div>
                  <div className="text-[10.5px] text-amber-200/85 truncate">
                    {awayHoursVal > 0 ? `已离家 ${Number(awayHoursVal).toFixed(1)}h` : '出门前无流量记录'}
                  </div>
                </>
              ) : awayStatus === 'at_home' ? (
                <>
                  <div className="font-semibold text-emerald-300 mt-0.5">全天在家</div>
                  <div className="text-[10.5px] text-muted truncate">未检测到外出</div>
                </>
              ) : awayStatus === 'not_applicable' ? (
                <>
                  <div className="font-semibold text-secondary mt-0.5">常驻设备</div>
                  <div className="text-[10.5px] text-muted truncate">固定终端不适用</div>
                </>
              ) : (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">—</div>
                  <div className="text-[10.5px] text-muted truncate">暂无回家记录</div>
                </>
              )}
            </div>

            {/* 5. 睡眠小时（#3 连续熬夜 & 零点后活跃内联） */}
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2 space-y-0.5"
              title={circadian?.sleepDate ? `睡眠结算日：${circadian.sleepDate}` : undefined}>
              <div className="flex flex-wrap items-center justify-between gap-1 text-[10.5px] text-muted">
                <span className="flex items-center gap-1"><Moon className="w-3 h-3 text-violet-400 shrink-0" /> 睡眠小时</span>
                {lateNightStreak >= 2 && (
                  <Badge tone="warn">连续 {lateNightStreak} 晚熬夜</Badge>
                )}
              </div>
              {hasCompletedSleep && (circadian?.estSleepHours ?? 0) > 0 ? (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">
                    {Number(circadian!.estSleepHours).toFixed(1)} 小时
                  </div>
                  {sleepSpan && (
                    <div className="text-[10.5px] text-accent truncate" title={sleepSpan}>{sleepSpan}</div>
                  )}
                  <div className="text-[10px] text-muted truncate font-mono tnum">
                    {hasAvgSleep
                      ? `均 ${Number(circadian!.avgSleepHours).toFixed(1)}h(${circadian!.sleepSampleNights}晚) · 零点后 ${postMidnightMins}m`
                      : `零点后 ${postMidnightMins}m`}
                  </div>
                </>
              ) : sleepStatus === 'away_before_wake' || (sleepStatus === 'insufficient' && awayStatus === 'away' && Boolean(circadian?.sleepTime)) ? (
                <>
                  <div className="font-semibold text-secondary text-[11.5px] mt-0.5">出门前无用机记录</div>
                  {hasAvgSleep && (
                    <div className="text-[10px] text-secondary truncate font-mono tnum">
                      近 {circadian!.sleepSampleNights} 晚均值 {Number(circadian!.avgSleepHours).toFixed(1)}h
                    </div>
                  )}
                  <div className="text-[10px] text-muted truncate font-mono tnum">零点后 {postMidnightMins}m</div>
                </>
              ) : sleepStatus === 'pending' ? (
                <>
                  <div className="font-semibold text-amber-300 text-[11.5px] mt-0.5">待今晨醒来后统计</div>
                  {hasAvgSleep && (
                    <div className="text-[10px] text-secondary truncate font-mono tnum">
                      近 {circadian!.sleepSampleNights} 晚均值 {Number(circadian!.avgSleepHours).toFixed(1)}h
                    </div>
                  )}
                  <div className="text-[10px] text-muted truncate font-mono tnum">零点后 {postMidnightMins}m</div>
                </>
              ) : sleepStatus === 'not_applicable' ? (
                <>
                  <div className="font-semibold text-secondary text-[11.5px] mt-0.5">非自然人终端</div>
                  <div className="text-[10px] text-muted truncate font-mono tnum">零点后 {postMidnightMins}m</div>
                </>
              ) : (
                <>
                  <div className="font-semibold text-secondary text-[11.5px] mt-0.5">跨夜样本积累中</div>
                  <div className="text-[10px] text-muted truncate font-mono tnum">零点后 {postMidnightMins}m</div>
                </>
              )}
            </div>

            {/* 6. 最长连续刷屏 (#2) */}
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2 space-y-0.5"
              title={hasStretch && stretch?.date ? `记录日期：${stretch.date}` : undefined}>
              <div className="text-[10.5px] text-muted flex items-center gap-1">
                <Flame className="w-3 h-3 text-orange-400 shrink-0" /> 最长连续刷屏
              </div>
              {hasStretch && stretch ? (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">
                    {stretch.minutes >= 60 ? `${(stretch.minutes / 60).toFixed(1)}h` : `${stretch.minutes}m`}
                  </div>
                  <div className="text-[10.5px] text-secondary truncate" title={`${stretch.startTime}–${stretch.endTime}${stretch.topApp ? ` · ${stretch.topApp}` : ''}`}>
                    {stretch.startTime}–{stretch.endTime}{stretch.topApp ? ` · ${stretch.topApp}` : ''}
                  </div>
                  {isMultiDay && stretch.date && (
                    <div className="text-[10px] text-muted truncate font-mono tnum">{stretch.date}</div>
                  )}
                </>
              ) : (
                <>
                  <div className="font-mono tnum font-semibold text-primary mt-0.5">—</div>
                  <div className="text-[10.5px] text-muted truncate">无 ≥15m 连续刷屏</div>
                </>
              )}
            </div>
          </div>

          {lastInteractionText && (
            <div className="rounded-lg bg-sky-500/10 border border-sky-500/25 px-2.5 py-1.5 text-[11px] text-sky-200 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-medium shrink-0">
                <Clock className="w-3.5 h-3.5 text-sky-300 shrink-0" />
                最后一次交互
              </span>
              <span className="font-mono tnum text-primary truncate" title={circadian?.lastInteractionApp ? `${lastInteractionText} · ${circadian.lastInteractionApp}` : lastInteractionText}>
                {lastInteractionText}
                {circadian?.lastInteractionApp ? <span className="font-sans text-sky-200/90"> · {circadian.lastInteractionApp}</span> : null}
              </span>
            </div>
          )}

          {/* #4 午休检测（仅检测到在家午休时显示） */}
          {circadian?.middayRest?.detected && (
            <div className="rounded-lg bg-violet-500/10 border border-violet-500/25 px-2.5 py-1.5 text-[11px] text-violet-200 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-medium">
                <Coffee className="w-3.5 h-3.5 text-violet-300 shrink-0" />
                在家午休
              </span>
              <span className="font-mono tnum text-primary">
                {circadian.middayRest.startTime}–{circadian.middayRest.endTime}
                {circadian.middayRest.minutes ? ` (${circadian.middayRest.minutes}m)` : ''}
              </span>
            </div>
          )}

          {circadian && (circadian.weekdayAvgMin > 0 || circadian.weekendAvgMin > 0) && (
            <div className="rounded-lg bg-surface1/55 px-2.5 py-1.5 text-[11px] text-secondary flex items-center justify-between gap-2">
              <span>工作日均 {circadian.weekdayAvgMin}m vs 周末均 {circadian.weekendAvgMin}m</span>
              {circadian.weekendShiftPct !== 0 && (
                <Badge tone={Math.abs(circadian.weekendShiftPct) >= 40 ? 'accent' : 'neutral'}>
                  周末 {circadian.weekendShiftPct > 0 ? `+${circadian.weekendShiftPct}%` : `${circadian.weekendShiftPct}%`}
                </Badge>
              )}
            </div>
          )}
        </div>
      </div>

      {/* 品类占比条 */}
      {(profile.categories || []).length > 0 && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
          <div className="text-xs font-semibold text-primary">使用品类偏好</div>
          <div className="h-2.5 w-full rounded-full bg-surface2 overflow-hidden flex">
            {(profile.categories || []).map((cat) => (
              <div key={cat.category} title={`${cat.label}: ${cat.sharePct}% (${cat.minutes} 分钟)`}
                className={`${CATEGORY_COLORS[cat.category] || 'bg-slate-400'} h-full transition-all`}
                style={{ width: `${Math.max(2, cat.sharePct)}%` }} />
            ))}
          </div>
          <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px]">
            {(profile.categories || []).map((cat) => (
              <span key={cat.category} className="inline-flex items-center gap-1.5 text-secondary">
                <span className={`w-2 h-2 rounded-full ${CATEGORY_COLORS[cat.category] || 'bg-slate-400'}`} />
                <span>{cat.label}</span>
                <span className="font-mono tnum text-muted">{cat.sharePct}%</span>
              </span>
            ))}
          </div>
        </div>
      )}

      {/* 实测流量与终端体检（#5 上下行比 / #8 出口实测与误走代理 / #10 耗流vs耗时 / #11 生态 / #12 双栈） */}
      <ProfileFactualMetricsCard
        profile={profile}
        isAuditOnlyMode={isAuditOnlyMode}
        busy={busy}
        onPinDirectTarget={onPinDirectTarget}
        onSelectAppName={onSelectAppName}
      />

      {/* 结构化 AI 行为侧写报告 */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <Bot className="w-3.5 h-3.5 text-accent" />
            AI 行为侧写档案与建议
            {aiSummary?.cached && <Badge tone="neutral">10m 缓存</Badge>}
          </span>
          <div className="flex items-center gap-1.5">
            {aiSummary && (
              <Button size="xs" variant="secondary" loading={aiLoading} icon={<RefreshCw className="w-3 h-3" />} onClick={() => onTriggerAI(true)}>
                重算
              </Button>
            )}
            <Button size="xs" variant="primary" loading={aiLoading} icon={<Sparkles className="w-3 h-3" />} onClick={() => onTriggerAI(false)}>
              {aiSummary ? '刷新研判' : '生成 FBI 侧写'}
            </Button>
          </div>
        </div>
        {aiError && <p className="text-xs text-rose-300">{aiError}</p>}
        {aiSummary && (
          <div className="rounded-lg bg-accent/10 border border-accent/25 p-3 space-y-2.5 text-xs">
            <p className="text-primary leading-relaxed font-medium">{aiSummary.summary}</p>
            {aiSummary.highlights && aiSummary.highlights.length > 0 && (
              <div className="space-y-1">
                <div className="text-[11px] font-semibold text-sky-300">关键行为发现</div>
                <ul className="list-disc list-inside space-y-0.5 text-secondary">
                  {aiSummary.highlights.map((h, i) => <li key={i}>{h}</li>)}
                </ul>
              </div>
            )}
            {aiSummary.risks && aiSummary.risks.length > 0 && (
              <div className="space-y-1">
                <div className="text-[11px] font-semibold text-amber-300">偏移与风险提示</div>
                <ul className="list-disc list-inside space-y-0.5 text-amber-200/90">
                  {aiSummary.risks.map((r, i) => <li key={i}>{r}</li>)}
                </ul>
              </div>
            )}
            {aiSummary.suggestions && aiSummary.suggestions.length > 0 && (
              <div className="space-y-1.5 pt-1 border-t border-accent/20">
                <div className="text-[11px] font-semibold text-primary flex items-center gap-1"><Zap className="w-3 h-3 text-accent" /> 可一键执行建议</div>
                <div className="flex flex-wrap gap-2">
                  {aiSummary.suggestions.map((sg) => (
                    <button key={sg.id} type="button" onClick={() => onExecuteSuggestion(sg)} title={sg.detail}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface1/90 hover:bg-surface2 border border-accent/35 text-[11px] font-medium text-primary hover:text-accent transition-colors cursor-pointer">
                      <span>{sg.title}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
            <div className="text-[10px] text-muted">{aiSummary.source} · {aiSummary.generatedAt}</div>
          </div>
        )}
      </div>
    </div>
  );
};
