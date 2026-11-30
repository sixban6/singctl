import { AuditDeviceProfile, AuditDeviceProfileAISummary, AuditDeviceProfileRange } from '../../../types';
import { formatBytes } from '../../../../ui';

export const CATEGORY_COLORS: Record<string, string> = {
  video: 'bg-rose-400',
  social: 'bg-sky-400',
  ai_dev: 'bg-emerald-400',
  shopping: 'bg-amber-400',
  gaming: 'bg-fuchsia-400',
  music: 'bg-cyan-400',
  gaming_music: 'bg-violet-400',
  other: 'bg-slate-400',
  system: 'bg-slate-600',
};

export const CATEGORY_HEX: Record<string, string> = {
  video: '#fb7185',
  social: '#38bdf8',
  ai_dev: '#34d399',
  shopping: '#fbbf24',
  gaming: '#e879f9',
  music: '#22d3ee',
  gaming_music: '#a78bfa',
  other: '#94a3b8',
  system: '#475569',
};

export const CATEGORY_OPTIONS: { value: string; label: string }[] = [
  { value: 'video', label: '视频娱乐' },
  { value: 'social', label: '社交社区' },
  { value: 'ai_dev', label: 'AI 与开发' },
  { value: 'shopping', label: '购物生活' },
  { value: 'gaming', label: '游戏娱乐' },
  { value: 'music', label: '音乐播客' },
  { value: 'other', label: '其他网站' },
  { value: 'system', label: '系统与底座' },
];

export const formatDwellMinutes = (mins: number): string => {
  const safe = Math.max(0, Math.round(mins));
  if (safe < 60) return `${safe} 分钟`;
  const h = Math.floor(safe / 60);
  const m = safe % 60;
  return m === 0 ? `${h} 小时` : `${h} 小时 ${m} 分钟`;
};

export const fmtLiveBps = (bps?: number): string => {
  const v = Number(bps || 0);
  if (!Number.isFinite(v) || v <= 0) return '0 B/s';
  if (v < 1024) return `${Math.round(v)} B/s`;
  if (v < 1048576) return `${(v / 1024).toFixed(1)} KB/s`;
  return `${(v / 1048576).toFixed(2)} MB/s`;
};

const PROFILE_CACHE_TTL_MS = 12_000;
const profileMemCache = new Map<string, { ts: number; data: AuditDeviceProfile }>();

export function localDateKey(d = new Date()): string {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function isSameProfileDay(data: AuditDeviceProfile): boolean {
  const genDate = (data.generatedAt || '').slice(0, 10);
  return !genDate || genDate === localDateKey();
}

export function getCachedDeviceProfile(ip: string, range: AuditDeviceProfileRange): AuditDeviceProfile | null {
  const key = `${ip}|${range}`;
  const hit = profileMemCache.get(key);
  if (hit && Date.now() - hit.ts < PROFILE_CACHE_TTL_MS && isSameProfileDay(hit.data)) return hit.data;
  try {
    const raw = sessionStorage.getItem(`sc_prof_${key}`);
    if (raw) {
      const parsed = JSON.parse(raw) as { ts: number; data: AuditDeviceProfile };
      if (parsed?.data && Date.now() - parsed.ts < 60_000 && isSameProfileDay(parsed.data)) return parsed.data;
    }
  } catch { /* ignore */ }
  return null;
}

export function setCachedDeviceProfile(ip: string, range: AuditDeviceProfileRange, data: AuditDeviceProfile): void {
  const key = `${ip}|${range}`;
  if (profileMemCache.size > 48) profileMemCache.clear();
  profileMemCache.set(key, { ts: Date.now(), data });
  try { sessionStorage.setItem(`sc_prof_${key}`, JSON.stringify({ ts: Date.now(), data })); } catch { /* ignore */ }
}

export function invalidateDeviceProfileCache(ip?: string): void {
  if (!ip) {
    profileMemCache.clear();
    return;
  }
  for (const k of Array.from(profileMemCache.keys())) {
    if (k.startsWith(`${ip}|`)) profileMemCache.delete(k);
  }
  try {
    for (const rng of ['today', '24h', '7d']) sessionStorage.removeItem(`sc_prof_${ip}|${rng}`);
  } catch { /* ignore */ }
}

export function buildProfileMarkdownReport(prof: AuditDeviceProfile, ai?: AuditDeviceProfileAISummary | null): string {
  const rangeName = prof.range === 'today' ? '今日' : prof.range === '7d' ? '近 7 天' : '近 24 小时';
  const lines: string[] = [
    `# SingCtl 设备行为侧写档案 — ${prof.deviceName} (${prof.deviceIp})`,
    '',
    `- **统计周期**：${rangeName}（生成时间：${prof.generatedAt}）`,
    `- **侧写代号**：${prof.codename || '常规终端'}`,
    `- **设备指纹**：${prof.fingerprint?.vendor || '未知厂商'} · ${prof.fingerprint?.osFamily || '未知系统'} · ${prof.fingerprint?.formFactor || prof.deviceRole}${prof.deviceMac ? ` · MAC \`${prof.deviceMac}\`` : ''}`,
    `- **分流分布**：出海代理占比 ${Number(prof.proxySharePct || 0).toFixed(1)}%`,
    `- **核心时长**：前台停留 ${formatDwellMinutes(prof.totalForegroundMinutes)} · 后台静默 ${formatDwellMinutes(prof.totalBackgroundMinutes)} · 累计流量 ↑${formatBytes(prof.uploadBytes)} / ↓${formatBytes(prof.downloadBytes)}`,
    '',
    '## 一、生物钟与注意力特征',
    `- **首次亮屏 / 熄屏**：${prof.circadian?.wakeTime || '—'} (${prof.circadian?.wakeApp || '—'}) → ${prof.circadian?.sleepTime || '—'} (${prof.circadian?.bedtimeApp || '—'})`,
    `- **作息规律度**：${prof.circadian?.regularityScore ?? 0}/100（${prof.circadian?.routineLabel || '—'}）· 凌晨活跃 ${prof.circadian?.nightMinutes ?? 0} 分钟`,
    `- **专注度模型**：${prof.attention?.focusScore ?? 0}/100（${prof.attention?.styleLabel || '—'}，每小时切屏 ${prof.attention?.switchingPerHour ?? 0} 次）`,
  ];
  if (prof.deepPersona) {
    const dp = prof.deepPersona;
    lines.push(
      '',
      '## 全方位人口学与人格侧写',
      `- **综合置信度**：${dp.confidenceOverall ?? 0}%${dp.historicalDaysUsed ? `（已融合近 ${dp.historicalDaysUsed} 天历史基线，等效 ${dp.effectiveMinutes ?? prof.totalForegroundMinutes} 分钟）` : ''}`,
      `- **性别 / 年龄**：${dp.gender?.label || '—'}（置信 ${dp.gender?.confidence ?? 0}%）· ${dp.ageBracket?.label || '—'}（置信 ${dp.ageBracket?.confidence ?? 0}%）`,
      `- **职业 / 家庭**：${dp.occupation?.label || '—'}（置信 ${dp.occupation?.confidence ?? 0}%）· ${dp.familyRole || '—'} · ${dp.lifeStage || '—'}`,
      `- **人格与素养**：${dp.personality?.mbtiTendency || '—'} · ${dp.socioeconomic?.tier || '—'} · 技术深度 ${dp.socioeconomic?.techSavviness ?? 0}/100`,
    );
    if (dp.keyTakeaways?.length) {
      lines.push('- **核心画像速读**：', ...dp.keyTakeaways.map((t) => `  - ${t}`));
    }
    if (dp.interests?.length) {
      lines.push(`- **核心兴趣**：${dp.interests.map((it) => `${it.topic}(${it.score})`).join('、')}`);
    }
    if (dp.behaviorDossier) lines.push(`- **综合结论**：${dp.behaviorDossier}`);
    if (dp.psychodynamics) {
      const psy = dp.psychodynamics;
      lines.push(
        '',
        '### 三大流派深度人格与性格分析（精神分析 · 荣格 · 阿德勒）',
        `- **核心性格底色**：${psy.coreTemperament}`,
        `- **精神分析（弗洛伊德 & 客体关系）**：${psy.psychoanalysis.structuralType}（本我 ${psy.psychoanalysis.idDrive} / 自我 ${psy.psychoanalysis.egoStrength} / 超我 ${psy.psychoanalysis.superegoOrder}）· 防御机制：${psy.psychoanalysis.defenseMechanism} · 依恋模式：${psy.psychoanalysis.attachmentStyle}`,
        `- **荣格分析心理学**：${psy.jungian.primaryArchetype} · ${psy.jungian.attitude} · 认知功能栈 ${(psy.jungian.functionStack || []).join(' → ')}（自性化整合度 ${psy.jungian.individuationScore}/100）· 面具：${psy.jungian.personaMask} · 阴影补偿：${psy.jungian.shadowAspect}`,
        `- **阿德勒个体心理学**：${psy.adlerian.lifestyleType} · 目的论：${psy.adlerian.teleologyGoal} · 共同体感觉 ${psy.adlerian.socialInterest} / 精进追求 ${psy.adlerian.masteryStriving} / 课题勇气 ${psy.adlerian.autonomyCourage} · 三大人生课题（工作 ${psy.adlerian.lifeTasks.workTaskPct}% / 社交 ${psy.adlerian.lifeTasks.socialTaskPct}% / 生活 ${psy.adlerian.lifeTasks.lifeTaskPct}%）`,
      );
      if (psy.synthesisSummary) lines.push(`- **三流派交叉综述**：${psy.synthesisSummary}`);
    }
  }
  if (ai?.summary) {
    lines.push('', '## 二、AI 行为侧写总结', ai.summary);
    if (ai.highlights?.length) lines.push('', '**关键发现**：', ...ai.highlights.map((h) => `- ${h}`));
    if (ai.risks?.length) lines.push('', '**风险提示**：', ...ai.risks.map((r) => `- ${r}`));
  }
  if (prof.habitTransitions?.length) {
    lines.push('', '## 三、高频习惯转移链', ...prof.habitTransitions.map((t) => `- ${t.fromApp} → ${t.toApp}（${t.count} 次 · 转移概率 ${t.probabilityPct}%）`));
  }
  if (prof.topApps?.length) {
    lines.push('', '## 四、核心应用停留排行');
    prof.topApps.slice(0, 15).forEach((a, idx) => {
      lines.push(`${idx + 1}. **${a.appName}** [${a.categoryLabel}] — ${formatDwellMinutes(a.foregroundMinutes)}（${a.sessions} 次，最长 ${a.longestSessionMin}m，↑${formatBytes(a.uploadBytes)} / ↓${formatBytes(a.downloadBytes)}）`);
    });
  }
  if (prof.shadow && (prof.shadow.offScreenUploadBytes > 0 || prof.shadow.highRiskFlows > 0 || prof.shadow.suspiciousFlows > 0)) {
    lines.push('', '## 五、息屏暗流与风险摘要', `- 无人值守外发：↑${formatBytes(prof.shadow.offScreenUploadBytes)} / ↓${formatBytes(prof.shadow.offScreenDownloadBytes)} · 高危流 ${prof.shadow.highRiskFlows} 条 · 可疑流 ${prof.shadow.suspiciousFlows} 条`);
  }
  return lines.join('\n');
}
