import React, { useMemo, useState } from 'react';
import {
  Brain, Eye, Info, Layers, Moon, Sun,
} from 'lucide-react';
import { copyToClipboard } from '../../../../lib/clipboard';
import { Badge, CopyButton } from '../../../../ui';
import { AuditDeviceProfile } from '../../../types';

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
}> = ({ profile }) => {
  const [selectedFuncCode, setSelectedFuncCode] = useState<string | null>(null);

  const dp = profile.deepPersona;
  const psy = dp?.psychodynamics;
  const jung = psy?.jungian;

  const psycheCopyText = useMemo(() => {
    if (!dp || !psy || !jung) return '';
    return [
      `【${profile.deviceName} · 荣格分析心理学人物性格报告】`,
      `MBTI：${dp.personality?.mbtiTendency || '—'} · 核心性格底色：${psy.coreTemperament || '—'} · 综合置信：${dp.confidenceOverall ?? dp.personality?.confidence ?? 0}%`,
      `综述：${psy.synthesisSummary || dp.personality?.summary || '—'}`,
      `核心原型：${jung.primaryArchetype}${jung.secondaryArchetype ? `（副原型：${jung.secondaryArchetype}）` : ''}｜态度：${jung.attitude}`,
      `认知功能栈：${(jung.functionStack || []).join(' → ')}｜自性化整合度：${jung.individuationScore}/100`,
      `日间社会面具：${jung.personaMask}`,
      `潜在补偿倾向：${jung.shadowAspect}`,
    ].join('\n');
  }, [dp, psy, jung, profile.deviceName]);

  if (!dp || !psy || !jung) {
    return (
      <div className="rounded-xl bg-surface2/45 border border-subtle p-6 text-center text-xs text-muted">
        当前设备暂未生成深度人物性格分析，请刷新画像或积累更多前台交互样本。
      </div>
    );
  }

  const isNonHuman = dp.dataQuality === 'non_human';
  const activeFuncCode = selectedFuncCode || jung.functionStack?.[0] || '';

  return (
    <div className="space-y-4">
      {/* 1. 顶部荣格分析心理学 · 人物性格总览卡片 */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <Brain className="w-4 h-4 text-violet-400 shrink-0" />
            <span className="text-xs font-semibold text-primary">荣格分析心理学 · 人物性格剖析</span>
          </div>
          <CopyButton text={psycheCopyText} label="复制性格报告" copiedLabel="已复制" toastMsg="已复制人物性格剖析报告" copyFn={copyToClipboard} />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {dp.personality?.mbtiTendency && <Badge tone="ok">{dp.personality.mbtiTendency}</Badge>}
          {psy.coreTemperament && <Badge tone={isNonHuman ? 'neutral' : 'accent'}>{psy.coreTemperament}</Badge>}
          {jung.primaryArchetype && <Badge tone="accent">{jung.primaryArchetype}</Badge>}
          {jung.secondaryArchetype && (
            <Badge tone="neutral">副原型：{jung.secondaryArchetype.split(' (')[0]}</Badge>
          )}
          <Badge tone="neutral">
            <span className="font-mono tnum">自性化整合度 {jung.individuationScore}/100</span>
          </Badge>
        </div>

        {psy.synthesisSummary && (
          <div className="rounded-lg bg-accent/10 border border-accent/25 px-3 py-2 text-xs text-primary leading-relaxed">
            {psy.synthesisSummary}
          </div>
        )}
      </div>

      {/* 2. 交互式 MBTI 四维功能栈 + 荣格八维认知功能能量谱 */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <Layers className="w-4 h-4 text-violet-400 shrink-0" />
            <span className="text-xs font-semibold text-primary">四维认知功能栈 & 荣格八维认知功能能量谱</span>
          </div>
          <span className="text-[11px] text-muted">{jung.attitude}</span>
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

        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className="font-semibold text-primary">荣格八维认知功能能量谱</span>
            <span className="text-secondary">
              主导：{jung.dominantFunction} · 辅助：{jung.auxiliaryFunction}
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2">
            {(jung.functionScores || []).map((fn) => {
              const isDom = jung.functionStack?.[0] === fn.code;
              const isAux = jung.functionStack?.[1] === fn.code;
              const barCls = isDom ? 'bg-violet-400' : isAux ? 'bg-sky-400' : 'bg-slate-400/75';
              const hasGuide = Boolean(JUNG_FUNC_GUIDE[fn.code]);
              return (
                <div key={fn.code}
                  onClick={() => hasGuide && setSelectedFuncCode(fn.code)}
                  className={hasGuide ? 'cursor-pointer rounded px-1 -mx-1 hover:bg-surface2/50 transition-colors' : undefined}>
                  <ScoreBar label={fn.label} value={fn.score} barClass={barCls} />
                </div>
              );
            })}
          </div>
          <p className="text-[10px] text-muted pt-1 border-t border-subtle/40">
            紫条为主导功能（Dominant），蓝条为异态互补辅助功能（Auxiliary）；点击功能代码或条目可查看对应心理机制解读。
          </p>
        </div>
      </div>

      {/* 3. 日间社会面具 (Persona) & 潜在补偿倾向 (Shadow) + 深度洞察 */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Eye className="w-4 h-4 text-sky-400 shrink-0" />
            <span className="text-xs font-semibold text-primary">社会面具与潜在补偿分析</span>
          </div>
          <span className="text-[10.5px] font-mono tnum text-muted">置信 {jung.confidence}%</span>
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
              <Moon className="w-3.5 h-3.5" /> 潜在补偿倾向 (Shadow)
            </div>
            <p className="text-[11.5px] text-primary leading-relaxed">{jung.shadowAspect}</p>
          </div>
        </div>

        {jung.insight && (
          <p className="text-[11.5px] text-secondary leading-relaxed">{jung.insight}</p>
        )}

        {jung.evidence && jung.evidence.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {jung.evidence.map((e) => <Badge key={e} tone="neutral">{e}</Badge>)}
          </div>
        )}

        <p className="text-[10px] text-muted pt-1 border-t border-subtle/40 leading-relaxed">{dp.sampleNote}</p>
      </div>
    </div>
  );
};
