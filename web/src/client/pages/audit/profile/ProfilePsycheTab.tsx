import React, { useMemo, useState } from 'react';
import {
  Brain, Compass, Eye, Flame, Info, Layers, Moon, Scale, Shield, Sparkles, Sun, Target, Users,
} from 'lucide-react';
import { copyToClipboard } from '../../../../lib/clipboard';
import { Badge, CopyButton, SegmentedTabs } from '../../../../ui';
import { AuditDeviceProfile } from '../../../types';

export type PsycheSchoolFocus = 'all' | 'ocean' | 'freud' | 'jung' | 'adler';

const OCEAN_AXES: { key: keyof NonNullable<AuditDeviceProfile['deepPersona']>['personality']['bigFive']; label: string; bar: string }[] = [
  { key: 'openness', label: '开放性与探索欲 (O)', bar: 'bg-sky-400' },
  { key: 'conscientiousness', label: '尽责与自律度 (C)', bar: 'bg-emerald-400' },
  { key: 'extraversion', label: '社交外向活力 (E)', bar: 'bg-amber-400' },
  { key: 'agreeableness', label: '宜人与共情倾向 (A)', bar: 'bg-pink-400' },
  { key: 'stability', label: '节律与情绪稳定 (S)', bar: 'bg-violet-400' },
];

const STACK_ROLES = ['主导 Dominant', '辅助 Auxiliary', '第三 Tertiary', '劣势 Inferior'];

const JUNG_FUNC_GUIDE: Record<string, string> = {
  Ti: 'Ti · 内倾思维：偏好深入原理与底层架构，习惯独立拆解问题、追求逻辑严密与低噪音心流。',
  Te: 'Te · 外倾思维：目标与效率导向，善用协同工具与清晰规则推进现实事务落地。',
  Ni: 'Ni · 内倾直觉：擅长从复杂信息流中抽象收敛规律，偏好长期洞察与深度单一主题沉浸。',
  Ne: 'Ne · 外倾直觉：视野开阔、乐于跨界尝鲜前沿工具与海外资讯，多主题联想活跃。',
  Si: 'Si · 内倾感觉：偏好熟悉可信的应用生态与稳定规律作息，重视日常秩序与经验沉淀。',
  Se: 'Se · 外倾感觉：追求即时感官反馈与临场刺激，对高频视听内容、竞技对抗反应敏捷。',
  Fi: 'Fi · 内倾情感：重视个人审美与内在情绪价值，偏好质感音乐、创意社区与柔和留白。',
  Fe: 'Fe · 外倾情感：注重人际共情与社群互动归属，乐于在亲友与圈层间维系情感联结。',
};

const ScoreBar: React.FC<{ label: string; value: number; barClass: string; sub?: string }> = ({
  label, value, barClass, sub,
}) => (
  <div className="space-y-1 min-w-0">
    <div className="flex items-center justify-between gap-2 text-[11px]">
      <span className="text-secondary truncate">{label}{sub ? <span className="text-muted"> · {sub}</span> : null}</span>
      <span className="font-mono tnum font-semibold text-primary shrink-0">{value}</span>
    </div>
    <div className="h-1.5 rounded-full bg-surface2 overflow-hidden">
      <div className={`h-full rounded-full ${barClass} transition-all`} style={{ width: `${Math.min(100, Math.max(value > 0 ? 5 : 0, value))}%` }} />
    </div>
  </div>
);

export const ProfilePsycheTab: React.FC<{
  profile: AuditDeviceProfile;
  focusSchool?: PsycheSchoolFocus;
  onFocusSchoolChange?: (s: PsycheSchoolFocus) => void;
}> = ({ profile, focusSchool, onFocusSchoolChange }) => {
  const [innerSchool, setInnerSchool] = useState<PsycheSchoolFocus>('all');
  const [selectedFuncCode, setSelectedFuncCode] = useState<string | null>(null);
  const school = focusSchool ?? innerSchool;
  const setSchool = onFocusSchoolChange ?? setInnerSchool;

  const dp = profile.deepPersona;
  const psy = dp?.psychodynamics;
  const ocean = dp?.personality?.bigFive;

  const psycheCopyText = useMemo(() => {
    if (!dp || !psy) return '';
    const { psychoanalysis: f, jungian: j, adlerian: a } = psy;
    return [
      `【${profile.deviceName} · 三流派人格性格侧写报告】`,
      `核心性格底色：${psy.coreTemperament} · MBTI：${dp.personality?.mbtiTendency || '—'} · 综合置信：${dp.confidenceOverall ?? dp.personality?.confidence ?? 0}%`,
      `综述：${psy.synthesisSummary}`,
      `Ⅰ. 精神分析：${f.structuralType}（本我 ${f.idDrive} / 自我 ${f.egoStrength} / 超我 ${f.superegoOrder}）｜防御：${f.defenseMechanism}｜依恋：${f.attachmentStyle}`,
      `Ⅱ. 荣格分析：${j.primaryArchetype}｜态度：${j.attitude}｜功能栈：${(j.functionStack || []).join(' → ')}｜自性化：${j.individuationScore}/100`,
      `Ⅲ. 阿德勒：${a.lifestyleType}｜目的论：${a.teleologyGoal}｜人生课题：工作 ${a.lifeTasks.workTaskPct}% / 社交 ${a.lifeTasks.socialTaskPct}% / 生活 ${a.lifeTasks.lifeTaskPct}%`,
    ].join('\n');
  }, [dp, psy, profile.deviceName]);

  if (!dp || !psy) {
    return (
      <div className="rounded-xl bg-surface2/45 border border-subtle p-6 text-center text-xs text-muted">
        当前设备暂未生成深度人格与性格分析，请刷新画像或积累更多前台交互样本。
      </div>
    );
  }

  const { psychoanalysis: freud, jungian: jung, adlerian: adler } = psy;
  const isNonHuman = dp.dataQuality === 'non_human';
  const activeFuncCode = selectedFuncCode || jung.functionStack?.[0] || '';
  const showOcean = school === 'all' || school === 'ocean';
  const showFreud = school === 'all' || school === 'freud';
  const showJung = school === 'all' || school === 'jung';
  const showAdler = school === 'all' || school === 'adler';

  return (
    <div className="space-y-4">
      {/* 流派聚焦导航条 + 一键复制性格报告 */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-surface2/45 border border-subtle px-3 py-2">
        <SegmentedTabs<PsycheSchoolFocus> value={school} onChange={setSchool} className="w-full sm:w-auto"
          items={[
            { key: 'all', label: '全部流派' },
            { key: 'ocean', label: 'OCEAN & 八维' },
            { key: 'freud', label: '精神分析' },
            { key: 'jung', label: '荣格原型' },
            { key: 'adler', label: '阿德勒' },
          ]} />
        <CopyButton text={psycheCopyText} label="复制性格报告" copiedLabel="已复制" toastMsg="已复制三流派性格侧写报告" copyFn={copyToClipboard} />
      </div>

      {/* 顶部三流派交叉性格定论 */}
      {showOcean && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <Brain className="w-4 h-4 text-accent shrink-0" />
              <span className="text-xs font-semibold text-primary">三大顶级深层心理学 · 人格与性格交叉侧写</span>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              {psy.coreTemperament && <Badge tone={isNonHuman ? 'neutral' : 'accent'}>{psy.coreTemperament}</Badge>}
              {dp.personality?.mbtiTendency && <Badge tone="ok">{dp.personality.mbtiTendency}</Badge>}
            </div>
          </div>

          {psy.synthesisSummary && (
            <div className="rounded-lg bg-accent/10 border border-accent/25 px-3 py-2 text-xs text-primary leading-relaxed">
              {psy.synthesisSummary}
            </div>
          )}

          {/* 大五 OCEAN + 荣格八维认知功能谱双栏 */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {ocean && (
              <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-semibold text-primary flex items-center gap-1">
                    <Sparkles className="w-3.5 h-3.5 text-accent" /> 大五人格特质 (OCEAN)
                  </span>
                  <span className="text-[10px] text-muted">置信 {dp.personality.confidence}%</span>
                </div>
                <div className="space-y-1.5">
                  {OCEAN_AXES.map((ax) => (
                    <ScoreBar key={ax.key} label={ax.label} value={ocean[ax.key] ?? 0} barClass={ax.bar} />
                  ))}
                </div>
                {dp.personality.summary && (
                  <p className="text-[10.5px] text-muted leading-relaxed pt-1 border-t border-subtle/40">{dp.personality.summary}</p>
                )}
              </div>
            )}

            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold text-primary flex items-center gap-1">
                  <Layers className="w-3.5 h-3.5 text-violet-400" /> 荣格八维认知功能能量谱
                </span>
                <span className="text-[10px] text-muted">{jung.attitude}</span>
              </div>
              <div className="grid grid-cols-2 gap-x-3 gap-y-1.5">
                {(jung.functionScores || []).map((fn) => {
                  const isDom = jung.functionStack?.[0] === fn.code;
                  const isAux = jung.functionStack?.[1] === fn.code;
                  const barCls = isDom ? 'bg-violet-400' : isAux ? 'bg-sky-400' : 'bg-slate-400/75';
                  return (
                    <ScoreBar key={fn.code} label={fn.label} value={fn.score} barClass={barCls} />
                  );
                })}
              </div>
              <p className="text-[10px] text-muted pt-1 border-t border-subtle/40">
                紫条为主导功能（Dominant），蓝条为异态互补辅助功能（Auxiliary）。
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Ⅰ. 精神分析学派（弗洛伊德结构模型、防御机制与客体关系） */}
      {showFreud && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <Flame className="w-4 h-4 text-rose-400 shrink-0" />
              <span className="text-xs font-semibold text-primary">Ⅰ. 精神分析学派（弗洛伊德 & 客体关系）</span>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <Badge tone="warn">{freud.structuralType}</Badge>
              <span className="text-[10.5px] font-mono tnum text-muted">置信 {freud.confidence}%</span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 rounded-lg bg-surface1/75 border border-subtle/60 p-2.5">
            <ScoreBar label="本我驱力 (Id)" sub="快乐原则" value={freud.idDrive} barClass="bg-rose-400" />
            <ScoreBar label="自我统合 (Ego)" sub="现实原则" value={freud.egoStrength} barClass="bg-sky-400" />
            <ScoreBar label="超我秩序 (Superego)" sub="自律原则" value={freud.superegoOrder} barClass="bg-emerald-400" />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1">
              <div className="flex items-center justify-between gap-1 text-[10.5px] text-muted">
                <span className="flex items-center gap-1"><Shield className="w-3 h-3 text-emerald-400" /> 主导心理防御 / 调适机制</span>
                {freud.defenseLevel && <Badge tone="neutral">{freud.defenseLevel}</Badge>}
              </div>
              <div className="text-[11.5px] text-primary leading-relaxed">{freud.defenseMechanism}</div>
            </div>

            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1">
              <div className="text-[10.5px] text-muted flex items-center gap-1">
                <Users className="w-3 h-3 text-sky-400" /> 数字客体依恋 & 能量投注场域
              </div>
              <div className="text-[11.5px] text-primary leading-relaxed">{freud.attachmentStyle}</div>
              <div className="text-[10.5px] text-secondary">Libido 主投：{freud.libidoFocus}</div>
            </div>
          </div>

          <p className="text-[11.5px] text-secondary leading-relaxed">{freud.insight}</p>
          {freud.evidence && freud.evidence.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {freud.evidence.map((e) => <Badge key={e} tone="neutral">{e}</Badge>)}
            </div>
          )}
        </div>
      )}

      {/* Ⅱ. 荣格分析心理学（交互式四维功能栈解读、核心原型与面具/阴影补偿） */}
      {showJung && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <Eye className="w-4 h-4 text-violet-400 shrink-0" />
              <span className="text-xs font-semibold text-primary">Ⅱ. 荣格分析心理学（功能栈 · 原型 · 阴影）</span>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <Badge tone="accent">{jung.primaryArchetype}</Badge>
              {jung.secondaryArchetype && <Badge tone="neutral">副原型：{jung.secondaryArchetype.split(' (')[0]}</Badge>}
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            {(jung.functionStack || []).slice(0, 4).map((code, idx) => {
              const isSelected = activeFuncCode === code;
              const hasGuide = Boolean(JUNG_FUNC_GUIDE[code]);
              return (
                <button key={`${code}-${idx}`} type="button" onClick={() => hasGuide && setSelectedFuncCode(code)}
                  className={`rounded-lg border p-2 text-center transition-all ${hasGuide ? 'cursor-pointer' : 'cursor-default'} ${
                    isSelected
                      ? 'ring-1 ring-accent bg-violet-500/20 border-violet-400/50'
                      : idx === 0 ? 'bg-violet-500/15 border-violet-500/35' : idx === 1 ? 'bg-sky-500/10 border-sky-500/30' : 'bg-surface1/75 border-subtle/60 hover:border-strong'
                  }`}>
                  <div className="text-[10px] text-muted">{STACK_ROLES[idx] || `位阶 ${idx + 1}`}</div>
                  <div className="text-sm font-mono font-bold text-primary mt-0.5">{code}</div>
                </button>
              );
            })}
          </div>

          {activeFuncCode && JUNG_FUNC_GUIDE[activeFuncCode] && (
            <div className="rounded-lg bg-violet-500/10 border border-violet-500/25 px-2.5 py-2 text-[11px] text-primary flex items-start gap-1.5 leading-relaxed">
              <Info className="w-3.5 h-3.5 text-violet-300 shrink-0 mt-0.5" />
              <span>{JUNG_FUNC_GUIDE[activeFuncCode]}</span>
            </div>
          )}

          <div className="rounded-lg bg-surface1/75 border border-subtle/60 px-2.5 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className="text-secondary">主导：{jung.dominantFunction} · 辅助：{jung.auxiliaryFunction}</span>
            <span className="font-mono tnum text-accent font-semibold">自性化整合度 {jung.individuationScore}/100</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            <div className="rounded-lg bg-sky-500/10 border border-sky-500/25 p-2.5 space-y-1">
              <div className="text-[10.5px] font-semibold text-sky-300 flex items-center gap-1">
                <Sun className="w-3.5 h-3.5" /> 日间社会面具 (Persona)
              </div>
              <p className="text-[11.5px] text-primary leading-relaxed">{jung.personaMask}</p>
            </div>
            <div className="rounded-lg bg-violet-500/10 border border-violet-500/25 p-2.5 space-y-1">
              <div className="text-[10.5px] font-semibold text-violet-300 flex items-center gap-1">
                <Moon className="w-3.5 h-3.5" /> 潜意识阴影补偿 (Shadow)
              </div>
              <p className="text-[11.5px] text-primary leading-relaxed">{jung.shadowAspect}</p>
            </div>
          </div>

          <p className="text-[11.5px] text-secondary leading-relaxed">{jung.insight}</p>
          {jung.evidence && jung.evidence.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {jung.evidence.map((e) => <Badge key={e} tone="neutral">{e}</Badge>)}
            </div>
          )}
        </div>
      )}

      {/* Ⅲ. 阿德勒个体心理学（目的论、生活风格与三大人生课题） */}
      {showAdler && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <Compass className="w-4 h-4 text-emerald-400 shrink-0" />
              <span className="text-xs font-semibold text-primary">Ⅲ. 阿德勒个体心理学（目的论 & 生活风格）</span>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <Badge tone="ok">{adler.lifestyleType}</Badge>
              <span className="text-[10.5px] font-mono tnum text-muted">置信 {adler.confidence}%</span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/25 p-2.5 space-y-1">
              <div className="text-[10.5px] font-semibold text-emerald-300 flex items-center gap-1">
                <Target className="w-3.5 h-3.5" /> 核心目的论导向 (Teleology)
              </div>
              <p className="text-[11.5px] text-primary leading-relaxed">{adler.teleologyGoal}</p>
            </div>
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-1">
              <div className="text-[10.5px] font-semibold text-amber-300 flex items-center gap-1">
                <Scale className="w-3.5 h-3.5" /> 卓越追求与补偿跃迁路径
              </div>
              <p className="text-[11.5px] text-primary leading-relaxed">{adler.superiorityDrive}</p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 rounded-lg bg-surface1/75 border border-subtle/60 p-2.5">
            <ScoreBar label="共同体感觉" sub="社会兴趣" value={adler.socialInterest} barClass="bg-emerald-400" />
            <ScoreBar label="卓越精进追求" sub="自我超越" value={adler.masteryStriving} barClass="bg-sky-400" />
            <ScoreBar label="课题分离勇气" sub="自主秩序" value={adler.autonomyCourage} barClass="bg-amber-400" />
          </div>

          {adler.lifeTasks && (
            <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold text-primary">阿德勒三大人生课题能量分配</span>
                <span className="text-[10px] text-muted">工作求知 · 社交共同体 · 生活安顿</span>
              </div>
              <div className="h-2.5 w-full rounded-full bg-surface2 overflow-hidden flex">
                <div className="bg-sky-400 h-full" style={{ width: `${adler.lifeTasks.workTaskPct}%` }} title={`工作与求知课题 ${adler.lifeTasks.workTaskPct}%`} />
                <div className="bg-emerald-400 h-full" style={{ width: `${adler.lifeTasks.socialTaskPct}%` }} title={`社交与共同体课题 ${adler.lifeTasks.socialTaskPct}%`} />
                <div className="bg-amber-400 h-full" style={{ width: `${adler.lifeTasks.lifeTaskPct}%` }} title={`居家生活与自我安顿课题 ${adler.lifeTasks.lifeTaskPct}%`} />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tnum">
                <span className="inline-flex items-center gap-1.5 text-secondary"><span className="w-2 h-2 rounded-full bg-sky-400" />工作求知 {adler.lifeTasks.workTaskPct}%</span>
                <span className="inline-flex items-center gap-1.5 text-secondary"><span className="w-2 h-2 rounded-full bg-emerald-400" />社交共同体 {adler.lifeTasks.socialTaskPct}%</span>
                <span className="inline-flex items-center gap-1.5 text-secondary"><span className="w-2 h-2 rounded-full bg-amber-400" />生活安顿 {adler.lifeTasks.lifeTaskPct}%</span>
              </div>
            </div>
          )}

          <p className="text-[11.5px] text-secondary leading-relaxed">{adler.insight}</p>
          {adler.evidence && adler.evidence.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {adler.evidence.map((e) => <Badge key={e} tone="neutral">{e}</Badge>)}
            </div>
          )}
          <p className="text-[10px] text-muted pt-1 border-t border-subtle/40">{dp.sampleNote}</p>
        </div>
      )}
    </div>
  );
};
