import {
  AuditDeviceCircadianProfile, AuditDeviceProfile, AuditDeviceProfileAISummary, AuditDeviceProfileRange, AuditDeviceProfileStorage,
} from '../../../types';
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

export const isMultiDayProfileRange = (range: string): boolean =>
  range === '7d' || range === '14d' || range === '30d' || range === '90d';

export function formatProfileStorageSummary(storage?: AuditDeviceProfileStorage): { text: string; title?: string } {
  if (!storage) return { text: '基于 1 分钟前景位图聚合' };
  const tierLabel = storage.tierMode === 'spacious'
    ? '空间充裕'
    : storage.tierMode === 'standard'
      ? '标准分级'
      : storage.tierMode === 'custom'
        ? '自定义'
        : '纯热存';
  const archiveMax = storage.archiveMaxBytes || 0;
  const archiveBytes = storage.archiveBytes || 0;
  const archiveDays = storage.archiveDays || 0;
  const hotDays = storage.hotDays ?? storage.historyDays;
  if (archiveMax > 0) {
    const totalBytes = storage.historyBytes + archiveBytes;
    const totalMax = storage.maxHistoryBytes + archiveMax;
    const splitHint = archiveDays > 0 ? ` (热${hotDays}+档${archiveDays})` : '';
    return {
      text: `分层历史：${storage.historyDays}/${storage.retentionDays}天${splitHint} · ${formatBytes(totalBytes)} / ${formatBytes(totalMax)}`,
      title: `策略：${tierLabel}（上限 ${storage.retentionDays} 天）｜热存 ${hotDays} 天 (${formatBytes(storage.historyBytes)} / ${formatBytes(storage.maxHistoryBytes)})｜月度压缩归档 ${archiveDays} 天 (${formatBytes(archiveBytes)} / ${formatBytes(archiveMax)})，空间不足时按月自动淘汰`,
    };
  }
  const pct = Math.min(100, Math.round((storage.historyBytes / Math.max(1, storage.maxHistoryBytes)) * 100));
  return {
    text: `${storage.retentionDays}天历史：${storage.historyDays}/${storage.retentionDays}天 · ${formatBytes(storage.historyBytes)} / ${formatBytes(storage.maxHistoryBytes)} (${pct}%)`,
    title: `策略：${tierLabel}（上限 ${storage.retentionDays} 天），已使用 ${pct}% 历史配额，超限时按天自动淘汰`,
  };
}

export function yesterdayDateBadge(generatedAt?: string): string {
  if (generatedAt && generatedAt.length >= 10) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(generatedAt.trim());
    if (m) {
      const dt = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]) - 1);
      return `${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')}`;
    }
  }
  const dt = new Date();
  dt.setDate(dt.getDate() - 1);
  return `${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')}`;
}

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
    try {
      for (let i = sessionStorage.length - 1; i >= 0; i -= 1) {
        const k = sessionStorage.key(i);
        if (k && k.startsWith('sc_prof_')) sessionStorage.removeItem(k);
      }
    } catch { /* ignore */ }
    return;
  }
  for (const k of Array.from(profileMemCache.keys())) {
    if (k.startsWith(`${ip}|`)) profileMemCache.delete(k);
  }
  try {
    for (const rng of ['today', 'yesterday', '24h', '7d', '14d', '30d', '90d']) sessionStorage.removeItem(`sc_prof_${ip}|${rng}`);
  } catch { /* ignore */ }
}

export function formatCircadianSleepSpan(
  circadian: AuditDeviceCircadianProfile | undefined,
  range: AuditDeviceProfileRange,
): string {
  if (!circadian?.sleepTime || !circadian?.wakeTime) return '';
  if (isMultiDayProfileRange(range)) {
    return circadian.bedtimeNextDay
      ? `常规次日 ${circadian.sleepTime} 睡 → ${circadian.wakeTime} 醒`
      : `常规 ${circadian.sleepTime} → ${circadian.wakeTime}`;
  }
  if (range === 'yesterday') {
    return circadian.bedtimeNextDay
      ? `昨日 ${circadian.sleepTime} 睡 → 昨晨 ${circadian.wakeTime} 醒`
      : `前晚 ${circadian.sleepTime} 睡 → 昨晨 ${circadian.wakeTime} 醒`;
  }
  return circadian.bedtimeNextDay
    ? `次日 ${circadian.sleepTime} 睡 → ${circadian.wakeTime} 醒`
    : `昨晚 ${circadian.sleepTime} 睡 → 今晨 ${circadian.wakeTime} 醒`;
}

export function formatLastInteractionLabel(
  circadian: AuditDeviceCircadianProfile | undefined,
  generatedAt: string | undefined,
  range: AuditDeviceProfileRange,
): string {
  const timeStr = circadian?.lastInteractionTime;
  if (!timeStr) return '';
  const todayDate = /^\d{4}-\d{2}-\d{2}/.test(generatedAt || '') ? (generatedAt || '').slice(0, 10) : '';
  let yesterdayDate = '';
  if (todayDate) {
    const [y, m, d] = todayDate.split('-').map(Number);
    if (y && m && d) {
      yesterdayDate = new Date(Date.UTC(y, m - 1, d - 1)).toISOString().slice(0, 10);
    }
  }
  const dateStr = circadian?.lastInteractionDate || '';
  let datePrefix = '';
  if (dateStr && dateStr !== todayDate) {
    datePrefix = dateStr === yesterdayDate ? '昨日 ' : `${dateStr.slice(5)} `;
  }
  let relHint = '';
  const unixSec = circadian?.lastInteractionUnix ?? 0;
  if (!datePrefix && range !== 'yesterday' && unixSec > 0) {
    const diff = Math.floor(Date.now() / 1000) - unixSec;
    if (diff >= 0 && diff < 86400) {
      if (diff < 120) {
        relHint = '（刚刚）';
      } else if (diff < 3600) {
        relHint = `（${Math.floor(diff / 60)} 分钟前）`;
      } else {
        relHint = `（${(diff / 3600).toFixed(1)}h 前）`;
      }
    }
  }
  return `${datePrefix}${timeStr}${relHint}`;
}

export function buildProfileMarkdownReport(prof: AuditDeviceProfile, ai?: AuditDeviceProfileAISummary | null): string {
  const isMultiDay = isMultiDayProfileRange(prof.range);
  const rangeName = prof.range === 'today'
    ? '今日'
    : prof.range === 'yesterday'
      ? '昨日'
      : prof.range === '90d'
        ? '近 90 天'
        : prof.range === '30d'
          ? '近 30 天'
          : prof.range === '14d'
            ? '近 14 天'
            : prof.range === '7d'
              ? '近 7 天'
              : '近 24 小时';
  const circ = prof.circadian;
  const sleepStatus = circ?.sleepStatus;
  const hasCompletedSleep = sleepStatus === 'completed' || (!sleepStatus && (circ?.estSleepHours ?? 0) > 0);
  const sleepSpan = hasCompletedSleep ? formatCircadianSleepSpan(circ, prof.range) : '';
  const hasAvgSleep = (circ?.avgSleepHours ?? 0) > 0 && (circ?.sleepSampleNights ?? 0) > 0;
  let sleepSummary = '跨夜样本积累中';
  const awayStatus = circ?.awayStatus;
  if (hasCompletedSleep && (circ?.estSleepHours ?? 0) > 0) {
    sleepSummary = `${Number(circ!.estSleepHours).toFixed(1)} 小时${sleepSpan ? `（${sleepSpan}）` : ''}${hasAvgSleep ? ` · 近 ${circ!.sleepSampleNights} 晚均值 ${Number(circ!.avgSleepHours).toFixed(1)}h` : ''}`;
  } else if (sleepStatus === 'away_before_wake' || (sleepStatus === 'insufficient' && awayStatus === 'away' && Boolean(circ?.sleepTime))) {
    sleepSummary = `出门前无用机记录${hasAvgSleep ? `（近 ${circ!.sleepSampleNights} 晚均值 ${Number(circ!.avgSleepHours).toFixed(1)}h）` : ''}`;
  } else if (sleepStatus === 'pending') {
    sleepSummary = `待今晨醒来后统计${hasAvgSleep ? `（近 ${circ!.sleepSampleNights} 晚均值 ${Number(circ!.avgSleepHours).toFixed(1)}h）` : ''}`;
  } else if (sleepStatus === 'not_applicable') {
    sleepSummary = '非自然人终端';
  }
  const bedtimeText = circ?.sleepTime
    ? `${circ.bedtimeNextDay && !circ.sleepTime.startsWith('次日') ? '次日 ' : ''}${circ.sleepTime}`
    : '—';
  const awayHoursVal = circ?.awayHours ?? 0;
  let awaySummary = '暂无离家/回家记录';
  if (awayStatus === 'returned' && circ?.leaveHomeTime && circ?.returnHomeTime) {
    const sampleNote = isMultiDay && (circ.awaySampleDays ?? 0) > 0
      ? `（近 ${circ.awaySampleDays} 天中位${awayHoursVal > 0 ? `，日均外出 ${Number(awayHoursVal).toFixed(1)}h` : ''}）`
      : (awayHoursVal > 0 ? `（外出约 ${Number(awayHoursVal).toFixed(1)}h）` : '');
    awaySummary = `离家 ${circ.leaveHomeTime} → 回家 ${circ.returnHomeTime}${sampleNote}`;
  } else if (awayStatus === 'returned' && circ?.returnHomeTime) {
    awaySummary = `今晨外出（出门前无流量）→ 回家 ${circ.returnHomeTime}`;
  } else if (awayStatus === 'away' && circ?.leaveHomeTime) {
    awaySummary = `离家 ${circ.leaveHomeTime} · 尚未回家${awayHoursVal > 0 ? `（已离家 ${Number(awayHoursVal).toFixed(1)}h）` : ''}`;
  } else if (awayStatus === 'away') {
    awaySummary = '已外出 · 今晨离线（出门前无流量）';
  } else if (awayStatus === 'at_home') {
    awaySummary = '全天在家';
  } else if (awayStatus === 'not_applicable') {
    awaySummary = '常驻设备（不适用）';
  }
  const lines: string[] = [
    `# SingCtl 设备行为侧写档案 — ${prof.deviceName} (${prof.deviceIp})`,
    '',
    `- **统计周期**：${rangeName}（生成时间：${prof.generatedAt}）`,
    `- **侧写代号**：${prof.codename || '常规终端'}`,
    `- **设备指纹**：${prof.fingerprint?.vendor || '未知厂商'} · ${prof.fingerprint?.osFamily || '未知系统'} · ${prof.fingerprint?.formFactor || prof.deviceRole}${prof.deviceMac ? ` · MAC \`${prof.deviceMac}\`` : ''}`,
    `- **分流分布**：出海代理占比 ${Number(prof.proxySharePct || 0).toFixed(1)}%`,
    `- **核心时长**：前台停留 ${formatDwellMinutes(prof.totalForegroundMinutes)} · 后台静默 ${formatDwellMinutes(prof.totalBackgroundMinutes)} · 累计流量 ↑${formatBytes(prof.uploadBytes)} / ↓${formatBytes(prof.downloadBytes)}`,
    '',
    '## 一、作息侧写',
    `- **起床时间 / 入睡时间**：${circ?.wakeTime || '—'} (${circ?.wakeApp || '—'}) / ${bedtimeText} (${circ?.bedtimeApp || '—'})`,
    ...(circ?.lastInteractionTime
      ? [`- **最后一次交互**：${formatLastInteractionLabel(circ, prof.generatedAt, prof.range)}${circ.lastInteractionApp ? ` · ${circ.lastInteractionApp}` : ''}`]
      : []),
    `- **离家时间 / 回家时间**：${awaySummary}`,
    `- **睡眠小时**：${sleepSummary}`,
    `- **作息规律度**：${circ?.regularityScore ?? 0}/100（${circ?.routineLabel || '—'}）· 零点后活跃 ${circ?.postMidnightMinutes ?? circ?.nightMinutes ?? 0} 分钟${(circ?.lateNightStreakDays ?? 0) >= 2 ? ` · 连续 ${circ!.lateNightStreakDays} 晚熬夜` : ''}`,
  ];
  if (circ?.longestStretch && circ.longestStretch.minutes >= 15) {
    const st = circ.longestStretch;
    const dur = st.minutes >= 60 ? `${(st.minutes / 60).toFixed(1)} 小时` : `${st.minutes} 分钟`;
    lines.push(`- **最长连续刷屏**：${dur}（${st.startTime}–${st.endTime}${st.topApp ? ` · ${st.topApp}` : ''}${st.date ? ` · ${st.date}` : ''}）`);
  }
  if (circ?.middayRest?.detected) {
    lines.push(`- **在家午休**：${circ.middayRest.startTime}–${circ.middayRest.endTime}${circ.middayRest.minutes ? `（${circ.middayRest.minutes} 分钟）` : ''}`);
  }
  if (prof.factualMetrics) {
    const fm = prof.factualMetrics;
    lines.push('', '## 实测网络与设备事实');
    if (fm.ecosystem) {
      lines.push(`- **系统生态**：${fm.ecosystem}${fm.ecosystemConfidence ? `（置信 ${fm.ecosystemConfidence}%）` : ''}${fm.ecosystemEvidence?.length ? ` · 依据：${fm.ecosystemEvidence.join('、')}` : ''}`);
    }
    if ((fm.ipv4Bytes || 0) + (fm.ipv6Bytes || 0) > 0) {
      lines.push(`- **IPv4 / IPv6 双栈**：IPv6 占比 ${Number(fm.ipv6SharePct || 0).toFixed(1)}%（IPv6 ${formatBytes(fm.ipv6Bytes || 0)} / ${fm.ipv6Conns || 0} 连 · IPv4 ${formatBytes(fm.ipv4Bytes || 0)} / ${fm.ipv4Conns || 0} 连）`);
    }
    lines.push(`- **上下行不对称比**：${Number(fm.uploadDownloadRatio || 0).toFixed(2)}（${fm.uploadRatioStatus === 'abnormal' ? '异常偏高' : fm.uploadRatioStatus === 'elevated' ? '偏高' : '正常'}）`);
    if (fm.outboundBreakdown?.length) {
      lines.push(`- **出口实测占比**：${fm.outboundBreakdown.map((ob) => `${ob.outbound} ${ob.sharePct.toFixed(1)}% (${formatBytes(ob.bytes)})`).join(' · ')}`);
    }
    if (fm.proxyLeakSuspects?.length) {
      lines.push('- **疑似国内流量误走代理**：', ...fm.proxyLeakSuspects.map((s) => `  - \`${s.target}\` [${s.outbound}] ${formatBytes(s.bytes)}${s.appName ? ` (${s.appName})` : ''} — ${s.reason}`));
    }
    if (fm.topBandwidthApps?.length) {
      lines.push('- **耗流 Top 5**：', ...fm.topBandwidthApps.slice(0, 5).map((a, idx) => `  ${idx + 1}. **${a.appName}** — ${formatBytes(a.bytes)}（${Number(a.bytesPerMinMb || 0).toFixed(2)} MB/min，前景 ${a.foregroundMinutes}m）`));
    }
    if (fm.retryStorms?.length) {
      lines.push('- **连接异常重试 / 疑似受阻**：', ...fm.retryStorms.map((r) => `  - \`${r.target}\`${r.appName ? ` (${r.appName})` : ''} [${r.outbound}] — ${r.connCount} 次重试 · ↓${formatBytes(r.downBytes)} · ${r.reason}`));
    }
    if (fm.backgroundWakeups?.length) {
      lines.push('- **高频后台 / 夜间唤醒**：', ...fm.backgroundWakeups.slice(0, 5).map((w) => `  - **${w.appName || '后台服务'}** \`${w.target}\` — ${w.connCount} 次建连 · ${formatBytes(w.bytes)}${w.isNight ? ' [夜间]' : ''}`));
    }
    if (fm.firstSeenDirectIps?.length) {
      lines.push('- **近 14 日首次现身异常直连 IP**：', ...fm.firstSeenDirectIps.map((ip) => `  - \`${ip.target}\` [${ip.outbound}] — ${ip.connCount} 连 · ${formatBytes(ip.bytes)}${ip.riskScore > 0 ? ` · 风险 ${ip.riskScore}` : ''}`));
    }
  }
  if (prof.deepPersona) {
    const dp = prof.deepPersona;
    const isInsufficient = dp.dataQuality === 'insufficient';
    const genderDisplay = isInsufficient ? '待判定' : (dp.gender?.label || '—');
    const ageDisplay = isInsufficient
      ? '待判定'
      : (dp.ageBracket?.estimatedAge && dp.ageBracket.estimatedAge > 0
        ? `${dp.ageBracket.estimatedAge} 岁`
        : (dp.ageBracket?.label || '—'));
    const ageRangeNote = !isInsufficient &&
      (dp.ageBracket?.ageMin ?? 0) > 0 &&
      (dp.ageBracket?.ageMax ?? 0) > (dp.ageBracket?.ageMin ?? 0)
      ? `（估计区间 ${dp.ageBracket.ageMin}–${dp.ageBracket.ageMax} 岁）`
      : '';
    const occDisplay = isInsufficient ? '待判定' : (dp.occupation?.label || '—');
    lines.push(
      '',
      '## 人格侧写',
      `- **综合置信度**：${dp.confidenceOverall ?? 0}%${dp.historicalDaysUsed ? `（已融合近 ${dp.historicalDaysUsed} 天历史基线，等效 ${dp.effectiveMinutes ?? prof.totalForegroundMinutes} 分钟）` : ''}`,
      `- **性别 / 年龄 / 职业**：${genderDisplay} · ${ageDisplay}${ageRangeNote} · ${occDisplay}`,
      `- **人格倾向**：${dp.personality?.mbtiTendency || '—'}`,
    );
    if (dp.keyTakeaways?.length) {
      lines.push('- **核心画像速读**：', ...dp.keyTakeaways.map((t) => `  - ${t}`));
    }
    if (dp.behaviorDossier) lines.push(`- **综合结论**：${dp.behaviorDossier}`);
    if (dp.psychodynamics?.jungian) {
      const psy = dp.psychodynamics;
      const jung = psy.jungian;
      lines.push(
        '',
        '### 荣格分析心理学（MBTI & 八维认知功能）',
        `- **核心性格底色**：${psy.coreTemperament || '—'} · **MBTI**：${dp.personality?.mbtiTendency || '—'}`,
        `- **原型与认知功能栈**：${jung.primaryArchetype}${jung.secondaryArchetype ? `（副原型：${jung.secondaryArchetype}）` : ''} · ${jung.attitude} · ${(jung.functionStack || []).join(' → ')}（自性化整合度 ${jung.individuationScore}/100）`,
        `- **面具与补偿**：日间社会面具：${jung.personaMask} · 潜在补偿倾向：${jung.shadowAspect}`,
      );
      if (psy.synthesisSummary) lines.push(`- **性格综述**：${psy.synthesisSummary}`);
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
