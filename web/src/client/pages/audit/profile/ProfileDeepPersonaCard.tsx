import React, { useMemo } from 'react';
import {
  ArrowRight, Brain, Briefcase, Calendar, CheckCircle2, Fingerprint,
  History, User, Zap,
} from 'lucide-react';
import { copyToClipboard } from '../../../../lib/clipboard';
import { Badge, CopyButton } from '../../../../ui';
import {
  AuditDeepPersonaProfile, AuditDeviceProfileSuggestion,
} from '../../../types';

const QUALITY_META: Record<string, { label: string; tone: 'ok' | 'accent' | 'warn' | 'neutral' }> = {
  high: { label: '高置信深度样本', tone: 'ok' },
  medium: { label: '中置信交叉研判', tone: 'accent' },
  low: { label: '轻度样本参考', tone: 'warn' },
  insufficient: { label: '样本积累中', tone: 'neutral' },
  multi_user: { label: '多端聚合子网', tone: 'warn' },
  non_human: { label: '非自然人终端', tone: 'neutral' },
};

export const ProfileDeepPersonaCard: React.FC<{
  persona?: AuditDeepPersonaProfile;
  onOpenPsycheTab?: () => void;
  onExecuteSuggestion?: (s: AuditDeviceProfileSuggestion) => void;
}> = ({ persona, onOpenPsycheTab, onExecuteSuggestion }) => {
  const isInsufficient = persona?.dataQuality === 'insufficient';
  const genderDisplay = isInsufficient ? '待判定' : (persona?.gender?.label || '待判定');
  const ageDisplay = isInsufficient
    ? '待判定'
    : (persona?.ageBracket?.estimatedAge && persona.ageBracket.estimatedAge > 0
      ? `${persona.ageBracket.estimatedAge} 岁`
      : (persona?.ageBracket?.label || '待判定'));
  const occupationDisplay = isInsufficient ? '待判定' : (persona?.occupation?.label || '待判定');
  const hasAgeRange = !isInsufficient &&
    (persona?.ageBracket?.ageMin ?? 0) > 0 &&
    (persona?.ageBracket?.ageMax ?? 0) > (persona?.ageBracket?.ageMin ?? 0);
  const ageRangeSuffix = hasAgeRange
    ? `（区间 ${persona!.ageBracket!.ageMin}–${persona!.ageBracket!.ageMax} 岁）`
    : '';

  const dossierCopyText = useMemo(() => {
    if (!persona) return '';
    const lines: string[] = [
      '【人格侧写】',
      `综合置信度：${persona.confidenceOverall ?? 0}%${persona.historicalDaysUsed ? `（融合近 ${persona.historicalDaysUsed} 天历史基线）` : ''}`,
      `性别：${genderDisplay} · 年龄：${ageDisplay}${ageRangeSuffix} · 职业：${occupationDisplay}`,
      `人格倾向：${persona.personality?.mbtiTendency || '—'}`,
    ];
    if (persona.keyTakeaways?.length) {
      lines.push('核心速读：', ...persona.keyTakeaways.map((t) => `- ${t}`));
    }
    if (persona.behaviorDossier) lines.push(`综合档案：${persona.behaviorDossier}`);
    return lines.join('\n');
  }, [persona, genderDisplay, ageDisplay, ageRangeSuffix, occupationDisplay]);

  if (!persona) return null;
  const qMeta = QUALITY_META[persona.dataQuality] || QUALITY_META.low;
  const psy = persona.psychodynamics;
  const jung = psy?.jungian;
  const effMins = persona.effectiveMinutes ?? 0;
  const showMaturity = persona.dataQuality === 'insufficient' || persona.dataQuality === 'low';
  const maturityPct = Math.min(100, Math.round((effMins / 30) * 100));

  return (
    <div className="rounded-xl bg-surface2/45 border border-subtle p-3 sm:p-3.5 space-y-3 min-w-0">
      {/* 头部情报徽章条 + 置信度 + 一键复制 */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 flex-wrap">
          <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <Fingerprint className="w-4 h-4 text-accent shrink-0" />
            人格侧写
          </span>
          <Badge tone={qMeta.tone}>{qMeta.label}</Badge>
          {typeof persona.confidenceOverall === 'number' && persona.confidenceOverall > 0 && (
            <Badge tone={persona.confidenceOverall >= 70 ? 'ok' : persona.confidenceOverall >= 45 ? 'accent' : 'neutral'}>
              综合置信 {persona.confidenceOverall}%
            </Badge>
          )}
          {Boolean(persona.historicalDaysUsed && persona.historicalDaysUsed > 0) && (
            <Badge tone="accent" title="已融合过去数日行为历史，跨过零点不降级">
              <span className="inline-flex items-center gap-1"><History className="w-2.5 h-2.5" />融合 {persona.historicalDaysUsed} 天基线</span>
            </Badge>
          )}
        </div>
        <div className="flex items-center gap-1.5 flex-wrap">
          {persona.personality?.mbtiTendency && (
            <Badge tone="accent">{persona.personality.mbtiTendency}</Badge>
          )}
          <CopyButton text={dossierCopyText} label="复制侧写" copiedLabel="已复制" toastMsg="已复制人格侧写摘要" copyFn={copyToClipboard} />
        </div>
      </div>

      {/* 样本成熟度引导条（低样本时明确展示距离高置信还差多少分钟） */}
      {showMaturity && (
        <div className="rounded-lg bg-amber-500/8 border border-amber-500/25 px-3 py-2 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-1 text-[11px]">
            <span className="text-amber-200 font-medium">侧写样本成熟度：{effMins} / 30 分钟</span>
            <span className="text-muted">再积累约 {Math.max(1, 30 - effMins)} 分钟主动交互即可解锁中高置信侧写</span>
          </div>
          <div className="h-1.5 rounded-full bg-surface2 overflow-hidden">
            <div className="h-full rounded-full bg-amber-400 transition-all" style={{ width: `${Math.max(6, maturityPct)}%` }} />
          </div>
        </div>
      )}

      {/* 综合侧写综述 */}
      {persona.behaviorDossier && (
        <div className="rounded-lg bg-accent/10 border border-accent/25 px-3 py-2 text-xs text-primary leading-relaxed">
          {persona.behaviorDossier}
        </div>
      )}

      {/* 核心画像速读 & 场景化智能建议 */}
      {((persona.keyTakeaways && persona.keyTakeaways.length > 0) || (persona.careSuggestions && persona.careSuggestions.length > 0)) && (
        <div className="rounded-lg bg-surface1/80 border border-subtle/60 p-2.5 space-y-2">
          {persona.keyTakeaways && persona.keyTakeaways.length > 0 && (
            <div className="space-y-1">
              <div className="text-[11px] font-semibold text-primary flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                核心画像速读
              </div>
              <ul className="space-y-1 text-[11px] text-secondary leading-relaxed">
                {persona.keyTakeaways.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-accent/80 mt-1.5 shrink-0" />
                    <span className="break-words">{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {persona.careSuggestions && persona.careSuggestions.length > 0 && onExecuteSuggestion && (
            <div className={`space-y-1.5 ${persona.keyTakeaways?.length ? 'pt-2 border-t border-subtle/50' : ''}`}>
              <div className="text-[10.5px] font-semibold text-muted flex items-center gap-1">
                <Zap className="w-3 h-3 text-accent shrink-0" /> 场景化一键直达建议
              </div>
              <div className="flex flex-wrap gap-1.5">
                {persona.careSuggestions.map((sg) => (
                  <button key={sg.id} type="button" onClick={() => onExecuteSuggestion(sg)} title={sg.detail}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                      sg.tone === 'warn'
                        ? 'bg-amber-500/10 hover:bg-amber-500/20 border-amber-500/35 text-amber-200'
                        : sg.tone === 'ok'
                          ? 'bg-emerald-500/10 hover:bg-emerald-500/20 border-emerald-500/35 text-emerald-200'
                          : 'bg-surface2/80 hover:bg-accent/15 border-accent/35 text-primary hover:text-accent'
                    }`}>
                    <span>{sg.title}</span>
                    <ArrowRight className="w-3 h-3 shrink-0 opacity-75" />
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 深层人格性格速览（单流派一句话：荣格认知功能 · MBTI） */}
      {psy && jung && (
        <div className="rounded-lg bg-surface1/80 border border-violet-500/30 p-2.5 sm:p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="text-[11px] font-semibold text-primary flex items-center gap-1.5">
                <Brain className="w-3.5 h-3.5 text-violet-400 shrink-0" />
                深层人格性格速览
              </span>
              <Badge tone="neutral">荣格认知功能 · MBTI</Badge>
            </div>
            {onOpenPsycheTab && (
              <button type="button" onClick={() => onOpenPsycheTab()}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:text-primary transition-colors cursor-pointer">
                <span>查看人物性格详析</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {jung.primaryArchetype && (
              <Badge tone="accent">{jung.primaryArchetype.split(' (')[0]}</Badge>
            )}
            {jung.functionStack && jung.functionStack.length > 0 && (
              <Badge tone="neutral">
                <span className="font-mono">{jung.functionStack.slice(0, 2).join(' → ')}</span>
              </Badge>
            )}
            {persona.personality?.mbtiTendency && (
              <Badge tone="ok">{persona.personality.mbtiTendency}</Badge>
            )}
          </div>
          {psy.synthesisSummary && (
            <p className="text-xs text-primary leading-relaxed">
              {psy.synthesisSummary}
            </p>
          )}
        </div>
      )}

      {/* 基础三项：性别 / 年龄 / 职业（极简三列） */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1 min-w-0">
          <div className="text-[10.5px] text-muted flex items-center gap-1">
            <User className="w-3 h-3 text-sky-400 shrink-0" />
            性别
          </div>
          <div className="text-sm sm:text-[15px] font-semibold text-primary leading-snug break-words">
            {genderDisplay}
          </div>
        </div>

        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1 min-w-0">
          <div className="text-[10.5px] text-muted flex items-center gap-1">
            <Calendar className="w-3 h-3 text-emerald-400 shrink-0" />
            年龄
          </div>
          <div className="text-sm sm:text-[15px] font-semibold text-primary font-mono tnum leading-snug break-words">
            {ageDisplay}
          </div>
          {hasAgeRange && (
            <div className="text-[10.5px] text-muted font-mono tnum">
              区间 {persona!.ageBracket.ageMin}–{persona!.ageBracket.ageMax} 岁
              {persona!.ageBracket.confidence > 0 ? ` · 置信 ${persona!.ageBracket.confidence}%` : ''}
            </div>
          )}
        </div>

        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1 min-w-0">
          <div className="text-[10.5px] text-muted flex items-center gap-1">
            <Briefcase className="w-3 h-3 text-amber-400 shrink-0" />
            职业
          </div>
          <div className="text-sm sm:text-[15px] font-semibold text-primary leading-snug break-words">
            {occupationDisplay}
          </div>
        </div>
      </div>

      {persona.sampleNote && (
        <p className="text-[10px] text-muted pt-1 border-t border-subtle/40 leading-relaxed">{persona.sampleNote}</p>
      )}
    </div>
  );
};
