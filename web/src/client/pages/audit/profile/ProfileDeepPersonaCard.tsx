import React, { useMemo } from 'react';
import {
  ArrowRight, Brain, Briefcase, CheckCircle2, Compass, Fingerprint, Heart,
  History, ShieldCheck, Sparkles, User, Users, Zap,
} from 'lucide-react';
import { copyToClipboard } from '../../../../lib/clipboard';
import { Badge, CopyButton } from '../../../../ui';
import {
  AuditDeepPersonaProfile, AuditDeviceProfileSuggestion, AuditProfileTraitInference,
} from '../../../types';
import type { PsycheSchoolFocus } from './ProfilePsycheTab';

const QUALITY_META: Record<string, { label: string; tone: 'ok' | 'accent' | 'warn' | 'neutral' }> = {
  high: { label: '高置信深度样本', tone: 'ok' },
  medium: { label: '中置信交叉研判', tone: 'accent' },
  low: { label: '轻度样本参考', tone: 'warn' },
  insufficient: { label: '样本积累中', tone: 'neutral' },
  multi_user: { label: '多端聚合子网', tone: 'warn' },
  non_human: { label: '非自然人终端', tone: 'neutral' },
};

const OCEAN_AXES: { key: keyof AuditDeepPersonaProfile['personality']['bigFive']; label: string; bar: string }[] = [
  { key: 'openness', label: '开放性与探索欲 (O)', bar: 'bg-sky-400' },
  { key: 'conscientiousness', label: '尽责与自律度 (C)', bar: 'bg-emerald-400' },
  { key: 'extraversion', label: '社交外向活力 (E)', bar: 'bg-amber-400' },
  { key: 'agreeableness', label: '宜人与共情倾向 (A)', bar: 'bg-pink-400' },
  { key: 'stability', label: '节律与情绪稳定 (S)', bar: 'bg-violet-400' },
];

const isAppEvidenceChip = (ev: string): boolean =>
  Boolean(ev) && !ev.includes('：') && !ev.includes(':') && !ev.includes('(') && !ev.includes('占比') && !ev.includes('作息');

const TraitTile: React.FC<{
  title: string;
  icon: React.ReactNode;
  trait: AuditProfileTraitInference;
  showTopCandidates?: boolean;
  onSelectAppName?: (appName: string) => void;
}> = ({ title, icon, trait, showTopCandidates = true, onSelectAppName }) => (
  <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1.5 min-w-0">
    <div className="flex items-center justify-between gap-2 text-[10.5px] text-muted">
      <span className="flex items-center gap-1">{icon}{title}</span>
      <span className="font-mono tnum text-accent shrink-0">置信 {trait.confidence}%</span>
    </div>
    <div className="text-xs font-semibold text-primary leading-snug break-words">{trait.label}</div>
    {trait.subLabel && <div className="text-[11px] text-secondary leading-snug break-words">{trait.subLabel}</div>}
    {showTopCandidates && trait.candidates && trait.candidates.length > 0 && (
      <div className="space-y-1 pt-1">
        {trait.candidates.slice(0, 3).map((c) => (
          <div key={c.label} className="flex items-center gap-1.5 text-[10px]">
            <span className="text-secondary truncate flex-1" title={c.label}>{c.label}</span>
            <div className="w-14 h-1.5 rounded-full bg-surface2 overflow-hidden shrink-0">
              <div className="h-full rounded-full bg-sky-400/80" style={{ width: `${Math.min(100, Math.max(4, c.probabilityPct))}%` }} />
            </div>
            <span className="font-mono tnum text-muted w-9 text-right">{c.probabilityPct.toFixed(0)}%</span>
          </div>
        ))}
      </div>
    )}
    {trait.evidence && trait.evidence.length > 0 && (
      <div className="flex flex-wrap items-center gap-1 pt-0.5">
        <span className="text-[10px] text-muted">依据:</span>
        {trait.evidence.slice(0, 3).map((ev) => {
          const clickable = Boolean(onSelectAppName) && isAppEvidenceChip(ev);
          return clickable ? (
            <button key={ev} type="button" onClick={() => onSelectAppName?.(ev)}
              title={`点击跳转查看应用「${ev}」明细与治理`}
              className="px-1.5 py-0.5 rounded bg-surface2/80 hover:bg-accent/20 border border-subtle/60 hover:border-accent/40 text-[10px] text-secondary hover:text-accent transition-colors cursor-pointer">
              {ev}
            </button>
          ) : (
            <span key={ev} className="px-1.5 py-0.5 rounded bg-surface2/60 text-[10px] text-muted">{ev}</span>
          );
        })}
      </div>
    )}
  </div>
);

export const ProfileDeepPersonaCard: React.FC<{
  persona?: AuditDeepPersonaProfile;
  onOpenPsycheTab?: (focus?: PsycheSchoolFocus) => void;
  onSelectAppName?: (appName: string) => void;
  onExecuteSuggestion?: (s: AuditDeviceProfileSuggestion) => void;
}> = ({ persona, onOpenPsycheTab, onSelectAppName, onExecuteSuggestion }) => {
  const dossierCopyText = useMemo(() => {
    if (!persona) return '';
    const lines: string[] = [
      '【全方位人口学与人格侧写档案】',
      `综合置信度：${persona.confidenceOverall ?? 0}%${persona.historicalDaysUsed ? `（融合近 ${persona.historicalDaysUsed} 天历史基线）` : ''}`,
      `年龄代际：${persona.ageBracket?.label || '—'} · 职业角色：${persona.occupation?.label || '—'} · 性别倾向：${persona.gender?.label || '—'}`,
      `人格倾向：${persona.personality?.mbtiTendency || '—'} · 家庭角色：${persona.familyRole || '—'} · 消费生态：${persona.socioeconomic?.tier || '—'}`,
    ];
    if (persona.keyTakeaways?.length) {
      lines.push('核心速读：', ...persona.keyTakeaways.map((t) => `- ${t}`));
    }
    if (persona.behaviorDossier) lines.push(`综合档案：${persona.behaviorDossier}`);
    return lines.join('\n');
  }, [persona]);

  if (!persona) return null;
  const qMeta = QUALITY_META[persona.dataQuality] || QUALITY_META.low;
  const ocean = persona.personality?.bigFive;
  const socio = persona.socioeconomic;
  const psy = persona.psychodynamics;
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
            全方位人口学与人格侧写档案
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
          {persona.familyRole && <Badge tone="neutral">{persona.familyRole}</Badge>}
        </div>
        <div className="flex items-center gap-1.5 flex-wrap">
          {persona.personality?.mbtiTendency && (
            <Badge tone="accent">{persona.personality.mbtiTendency}</Badge>
          )}
          <CopyButton text={dossierCopyText} label="复制侧写" copiedLabel="已复制" toastMsg="已复制人口学与人格侧写摘要" copyFn={copyToClipboard} />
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

      {/* 三大顶级深层心理学流派浓缩速览（点击任一流派直接定位深入剖析） */}
      {psy && (
        <div className="rounded-lg bg-surface1/80 border border-violet-500/30 p-2.5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-primary flex items-center gap-1.5">
              <Brain className="w-3.5 h-3.5 text-violet-400 shrink-0" />
              深层人格性格速览（点击卡片直达对应流派）
            </span>
            {onOpenPsycheTab && (
              <button type="button" onClick={() => onOpenPsycheTab('all')}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:text-primary transition-colors cursor-pointer">
                <span>三流派全景剖析</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5 text-[10.5px]">
            <button type="button" onClick={() => onOpenPsycheTab?.('freud')}
              className="text-left rounded-md bg-surface2/70 hover:bg-surface2 border border-subtle/50 hover:border-rose-400/45 px-2 py-1.5 min-w-0 transition-colors cursor-pointer">
              <div className="text-rose-300 font-medium">精神分析 · 动力</div>
              <div className="text-primary font-semibold leading-snug mt-0.5 break-words" title={psy.psychoanalysis.structuralType}>
                {psy.psychoanalysis.structuralType.split('（')[0]}
              </div>
              <div className="text-[10px] text-muted truncate mt-0.5">本我 {psy.psychoanalysis.idDrive} / 自我 {psy.psychoanalysis.egoStrength} / 超我 {psy.psychoanalysis.superegoOrder}</div>
            </button>
            <button type="button" onClick={() => onOpenPsycheTab?.('jung')}
              className="text-left rounded-md bg-surface2/70 hover:bg-surface2 border border-subtle/50 hover:border-violet-400/45 px-2 py-1.5 min-w-0 transition-colors cursor-pointer">
              <div className="text-violet-300 font-medium">荣格 · 原型与功能</div>
              <div className="text-primary font-semibold leading-snug mt-0.5 break-words" title={psy.jungian.primaryArchetype}>
                {psy.jungian.primaryArchetype.split(' (')[0]}
              </div>
              <div className="text-[10px] text-muted truncate font-mono mt-0.5">{(psy.jungian.functionStack || []).join(' → ')}</div>
            </button>
            <button type="button" onClick={() => onOpenPsycheTab?.('adler')}
              className="text-left rounded-md bg-surface2/70 hover:bg-surface2 border border-subtle/50 hover:border-emerald-400/45 px-2 py-1.5 min-w-0 transition-colors cursor-pointer">
              <div className="text-emerald-300 font-medium">阿德勒 · 生活风格</div>
              <div className="text-primary font-semibold leading-snug mt-0.5 break-words" title={psy.adlerian.lifestyleType}>
                {psy.adlerian.lifestyleType.split(' (')[0]}
              </div>
              <div className="text-[10px] text-muted truncate mt-0.5" title={psy.adlerian.teleologyGoal}>{psy.adlerian.teleologyGoal.split('（')[0]}</div>
            </button>
          </div>
        </div>
      )}

      {/* 人口学与社会角色矩阵（双栏自适应 720px 右侧抽屉） */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        <TraitTile title="性别倾向（概率估算）" icon={<User className="w-3 h-3 text-sky-400" />} trait={persona.gender} onSelectAppName={onSelectAppName} />
        <TraitTile title="年龄代际评估" icon={<Users className="w-3 h-3 text-emerald-400" />} trait={persona.ageBracket} onSelectAppName={onSelectAppName} />
        <TraitTile title="职业与社会角色" icon={<Briefcase className="w-3 h-3 text-amber-400" />} trait={persona.occupation} onSelectAppName={onSelectAppName} />

        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1.5 min-w-0">
          <div className="text-[10.5px] text-muted flex items-center gap-1"><Compass className="w-3 h-3 text-violet-400" /> 家庭角色 & 生活阶段</div>
          <div className="text-xs font-semibold text-primary leading-snug break-words">{persona.familyRole || '—'}</div>
          <div className="text-[11px] text-secondary leading-snug break-words">{persona.lifeStage || '—'}</div>
          <div className="pt-1 flex flex-wrap gap-1">
            {socio?.workLifeBalance && <Badge tone="neutral">{socio.workLifeBalance}</Badge>}
          </div>
        </div>

        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2 sm:col-span-2 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-1.5 text-[10.5px] text-muted">
            <span className="flex items-center gap-1"><ShieldCheck className="w-3 h-3 text-emerald-400 shrink-0" /> 数字素养 · 生态消费层级与跨境视野</span>
            <Badge tone="accent">{socio?.tier || '大众主流'}</Badge>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 sm:gap-2.5 text-[11px]">
            {[
              { label: '数字技术深度', val: socio?.techSavviness ?? 0, cls: 'bg-emerald-400' },
              { label: '跨境信息指数', val: socio?.globalIndex ?? 0, cls: 'bg-sky-400' },
              { label: '夜猫作息指数', val: socio?.nightOwlIndex ?? 0, cls: 'bg-amber-400' },
            ].map((m) => (
              <div key={m.label} className="space-y-1">
                <div className="flex items-center justify-between text-secondary">
                  <span>{m.label}</span>
                  <span className="font-mono tnum text-primary font-semibold">{m.val}</span>
                </div>
                <div className="h-1.5 rounded-full bg-surface2 overflow-hidden">
                  <div className={`h-full rounded-full ${m.cls}`} style={{ width: `${Math.min(100, Math.max(4, m.val))}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 大五人格 OCEAN 五维模型 & 兴趣图谱 */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {ocean && (
          <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold text-primary flex items-center gap-1">
                <Sparkles className="w-3.5 h-3.5 text-accent" /> 大五人格模型 (OCEAN)
              </span>
              <span className="text-[10px] text-muted">交互行为映射</span>
            </div>
            <div className="space-y-1.5">
              {OCEAN_AXES.map((ax) => {
                const v = ocean[ax.key] ?? 0;
                return (
                  <div key={ax.key} className="flex items-center gap-2 text-[10.5px] sm:text-[11px]">
                    <span className="w-28 sm:w-32 shrink-0 text-secondary truncate">{ax.label}</span>
                    <div className="flex-1 h-1.5 rounded-full bg-surface2 overflow-hidden">
                      <div className={`h-full rounded-full ${ax.bar}`} style={{ width: `${Math.min(100, Math.max(5, v))}%` }} />
                    </div>
                    <span className="w-7 text-right font-mono tnum text-primary">{v}</span>
                  </div>
                );
              })}
            </div>
            {persona.personality?.summary && (
              <p className="text-[10.5px] text-muted leading-relaxed">{persona.personality.summary}</p>
            )}
          </div>
        )}

        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-primary flex items-center gap-1">
              <Heart className="w-3.5 h-3.5 text-rose-400" /> 高置信兴趣图谱 (Top 6)
            </span>
            <span className="text-[10px] text-muted">点击证据应用查看明细</span>
          </div>
          {persona.interests && persona.interests.length > 0 ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              {persona.interests.map((it) => {
                const apps = (it.evidence || '').split('、').map((s) => s.trim()).filter(Boolean);
                return (
                  <div key={it.topic} className="rounded-md bg-surface2/75 border border-subtle/50 px-2 py-1.5 space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="text-primary font-medium leading-snug break-words">{it.topic}</span>
                      <Badge tone="accent">{it.score}</Badge>
                    </div>
                    {apps.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {apps.map((app) => (
                          onSelectAppName ? (
                            <button key={app} type="button" onClick={() => onSelectAppName(app)}
                              className="px-1.5 py-0.5 rounded bg-surface1/85 hover:bg-accent/20 text-[10px] text-muted hover:text-accent transition-colors cursor-pointer">
                              {app}
                            </button>
                          ) : (
                            <span key={app} className="text-[10px] text-muted">{app}</span>
                          )
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="text-[11px] text-muted py-4 text-center">当前周期暂未形成显性主题偏好</p>
          )}
          <p className="text-[10px] text-muted pt-1 border-t border-subtle/40 leading-relaxed">{persona.sampleNote}</p>
        </div>
      </div>
    </div>
  );
};
