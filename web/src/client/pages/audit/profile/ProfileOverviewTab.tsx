import React from 'react';
import { AlertTriangle, Bot, Brain, Moon, Radio, RefreshCw, Sparkles, Sun, Zap } from 'lucide-react';
import { Badge, Button, InfoBanner, StatTile, formatBytes as fmtBytes } from '../../../../ui';
import {
  AuditDeviceProfile, AuditDeviceProfileAISummary, AuditDeviceProfileSuggestion,
} from '../../../types';
import { ProfileDeepPersonaCard } from './ProfileDeepPersonaCard';
import type { PsycheSchoolFocus } from './ProfilePsycheTab';
import { ProfileRadarChart } from './ProfileRadarChart';
import { CATEGORY_COLORS, fmtLiveBps, formatDwellMinutes } from './profileUtils';

export const ProfileOverviewTab: React.FC<{
  profile: AuditDeviceProfile;
  aiSummary: AuditDeviceProfileAISummary | null;
  aiLoading: boolean;
  aiError: string | null;
  onTriggerAI: (force: boolean) => void;
  onExecuteSuggestion: (s: AuditDeviceProfileSuggestion) => void;
  onOpenPsycheTab?: (focus?: PsycheSchoolFocus) => void;
  onSelectAppName?: (appName: string) => void;
}> = ({ profile, aiSummary, aiLoading, aiError, onTriggerAI, onExecuteSuggestion, onOpenPsycheTab, onSelectAppName }) => {
  const { circadian, attention, baselineDrift, liveNow } = profile;
  const rangeLabel = profile.range === 'today' ? '今日累计' : profile.range === '7d' ? '过去 7 天合计' : '过去 24h 去重';
  const deltaStr = baselineDrift?.trend !== 'insufficient' && baselineDrift?.baselineAvgMinutes > 0
    ? `较7日均 ${baselineDrift.deltaPct >= 0 ? '+' : ''}${baselineDrift.deltaPct.toFixed(0)}%`
    : '已自动剥离底座/心跳';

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

      {/* 全方位人口学、社会角色与人格侧写档案 */}
      <ProfileDeepPersonaCard
        persona={profile.deepPersona}
        onOpenPsycheTab={onOpenPsycheTab}
        onSelectAppName={onSelectAppName}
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

      {/* 六维人格雷达 + 生物钟与注意力模型 */}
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
              生物钟作息与注意力侧写
            </span>
            <Badge tone={circadian?.nightMinutes >= 15 ? 'warn' : 'ok'}>{circadian?.routineLabel || '平稳'}</Badge>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted">首次亮屏 · 起床触发</div>
              <div className="font-mono tnum font-semibold text-primary mt-0.5">{circadian?.wakeTime || '—'}</div>
              <div className="text-[11px] text-accent truncate">{circadian?.wakeApp || '暂无样本'}</div>
            </div>
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted">末次交互 · 睡前驻留</div>
              <div className="font-mono tnum font-semibold text-primary mt-0.5">{circadian?.sleepTime || '—'}</div>
              <div className="text-[11px] text-secondary truncate">{circadian?.bedtimeApp || '暂无样本'}</div>
            </div>
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted flex items-center gap-1"><Moon className="w-3 h-3" /> 估算睡眠 & 规律度</div>
              <div className="font-mono tnum font-semibold text-primary mt-0.5">
                {circadian?.estSleepHours ? `~${circadian.estSleepHours}h` : '—'} · {circadian?.regularityScore ?? 0}/100
              </div>
              <div className="text-[10.5px] text-muted">凌晨活跃 {circadian?.nightMinutes ?? 0}m</div>
            </div>
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2">
              <div className="text-[10.5px] text-muted">专注度 · 切屏节奏</div>
              <div className="font-mono tnum font-semibold text-primary mt-0.5">{attention?.focusScore ?? 0}/100 · {attention?.styleLabel}</div>
              <div className="text-[10.5px] text-muted">切屏 {attention?.switchingPerHour ?? 0}/h · 短会话 {attention?.shortSessionPct ?? 0}%</div>
            </div>
          </div>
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
