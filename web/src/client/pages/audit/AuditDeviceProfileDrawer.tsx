import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, Bot, Clock, Filter, HardDrive, Laptop, Network, RefreshCw, Sparkles } from 'lucide-react';
import { Badge, Button, CardSkeleton, CollapsibleBox, ErrorRetryBanner, InfoBanner, SegmentedTabs, SlideDrawer, StatTile, formatBytes as fmtBytes } from '../../../ui';
import { auditApi } from '../../api';
import { AuditDeviceAppStat, AuditDeviceProfile, AuditDeviceProfileAISummary, AuditDeviceProfileRange, AuditDeviceSummary } from '../../types';
import { AuditSelectedDevice } from './auditFlowModel';
import { formatDeviceRoleLabel } from './auditHelpers';

type AppSortMode = 'duration' | 'bytes' | 'sessions';
const CATEGORY_COLORS: Record<string, string> = {
  video: 'bg-rose-400', social: 'bg-sky-400', ai_dev: 'bg-emerald-400', shopping: 'bg-amber-400',
  gaming_music: 'bg-violet-400', other: 'bg-slate-400', system: 'bg-slate-600',
};
const formatDwellMinutes = (mins: number) => {
  const safe = Math.max(0, Math.round(mins));
  if (safe < 60) return `${safe} 分钟`;
  const h = Math.floor(safe / 60), m = safe % 60;
  return m === 0 ? `${h} 小时` : `${h} 小时 ${m} 分钟`;
};

export const AuditDeviceProfileDrawer: React.FC<{
  device: AuditDeviceSummary | null; onClose: () => void;
  onFilterByDevice: (device: AuditSelectedDevice) => void; onFilterByApp: (device: AuditSelectedDevice, appName: string) => void;
}> = ({ device, onClose, onFilterByDevice, onFilterByApp }) => {
  const [range, setRange] = useState<AuditDeviceProfileRange>('24h');
  const [profile, setProfile] = useState<AuditDeviceProfile | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [appSort, setAppSort] = useState<AppSortMode>('duration');
  const [aiSummary, setAiSummary] = useState<AuditDeviceProfileAISummary | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const loadProfile = useCallback(async (ip: string, rng: AuditDeviceProfileRange, signal?: AbortSignal) => {
    setLoading(true); setErrorMsg(null);
    try { setProfile(await auditApi.getAuditDeviceProfile(ip, rng, signal)); }
    catch (err) { if ((err as Error)?.name !== 'AbortError') setErrorMsg((err as Error)?.message || '加载设备行为画像失败'); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    if (!device?.deviceIp) { setProfile(null); setErrorMsg(null); setAiSummary(null); setAiError(null); return; }
    setAiSummary(null); setAiError(null);
    const ac = new AbortController();
    void loadProfile(device.deviceIp, range, ac.signal);
    return () => ac.abort();
  }, [device?.deviceIp, range, loadProfile]);

  const sortedTopApps = useMemo(() => [...(profile?.topApps || [])].sort((a, b) => {
    if (appSort === 'bytes') return b.downloadBytes + b.uploadBytes - (a.downloadBytes + a.uploadBytes);
    if (appSort === 'sessions') return b.sessions !== a.sessions ? b.sessions - a.sessions : b.foregroundMinutes - a.foregroundMinutes;
    return b.foregroundMinutes !== a.foregroundMinutes ? b.foregroundMinutes - a.foregroundMinutes : b.downloadBytes + b.uploadBytes - (a.downloadBytes + a.uploadBytes);
  }), [profile?.topApps, appSort]);

  const appMetric = (a: AuditDeviceAppStat) => appSort === 'bytes' ? a.uploadBytes + a.downloadBytes : appSort === 'sessions' ? a.sessions : a.foregroundMinutes;
  const maxAppMetric = useMemo(() => Math.max(1, ...sortedTopApps.map(appMetric)), [sortedTopApps, appSort]);
  const hourlyMaxMins = useMemo(() => Math.max(1, ...(profile?.hourlyTimeline || []).map((h) => h.foregroundMinutes)), [profile?.hourlyTimeline]);
  const dailyMaxMins = useMemo(() => Math.max(1, ...(profile?.dailyTrend || []).map((d) => d.foregroundMinutes)), [profile?.dailyTrend]);
  const selectedPayload: AuditSelectedDevice | null = device ? { ip: device.deviceIp, label: profile?.deviceName || device.deviceName || device.deviceIp, mac: profile?.deviceMac || device.deviceMac } : null;

  return (
    <SlideDrawer open={Boolean(device)} onClose={onClose} size="lg"
      title={<div className="flex items-center gap-2 min-w-0"><Laptop className="w-4 h-4 text-accent shrink-0" /><span className="truncate">{profile?.deviceName || device?.deviceName || device?.deviceIp}</span><Badge tone="neutral">{formatDeviceRoleLabel(profile?.deviceRole || device?.deviceRole)}</Badge></div>}
      subtitle={device ? `${device.deviceIp}${device.deviceMac ? ` · ${device.deviceMac}` : ''}${profile?.peakHourLabel ? ` · 活跃高峰 ${profile.peakHourLabel}` : ''}` : undefined}
      headerExtra={device ? <div className="flex items-center gap-1.5"><SegmentedTabs<AuditDeviceProfileRange> value={range} onChange={setRange} items={[{ key: '24h', label: '近 24h' }, { key: '7d', label: '近 7 天' }]} /><Button size="xs" variant="secondary" loading={loading} icon={<RefreshCw className="w-3 h-3" />} onClick={() => void loadProfile(device.deviceIp, range)} title="刷新设备画像">刷新</Button></div> : undefined}
      footer={device && selectedPayload ? (
        <div className="flex flex-wrap items-center justify-between gap-2 w-full">
          <span className="text-[11px] text-muted flex items-center gap-1.5"><HardDrive className="w-3.5 h-3.5 shrink-0" />{profile?.storage ? `7天历史自动清理：已留存 ${profile.storage.historyDays}/${profile.storage.retentionDays} 天 · 占 ${fmtBytes(profile.storage.historyBytes)} / ${fmtBytes(profile.storage.maxHistoryBytes)}` : '基于 1 分钟前景去噪位图自动聚合，7 天外数据自动淘汰'}</span>
          <div className="flex items-center gap-2"><Button size="xs" variant="secondary" icon={<Filter className="w-3 h-3" />} onClick={() => { onFilterByDevice(selectedPayload); onClose(); }}>仅看此设备连接明细</Button><Button size="xs" variant="primary" onClick={onClose}>关闭</Button></div>
        </div>
      ) : undefined}>
      {loading && !profile && <CardSkeleton rows={4} />}
      {errorMsg && <ErrorRetryBanner error={errorMsg} label="画像加载失败" onRetry={device ? () => void loadProfile(device.deviceIp, range) : undefined} />}
      {profile && (
        <div className="space-y-4">
          {profile.isNatSubRouter && <InfoBanner tone="warn" icon={<Network className="w-4 h-4 text-amber-400" />}><strong>下级路由 NAT 汇聚提示：</strong>该 IP 承载了多台下级终端的 NAT 合并流量，以下画像反映该子网的整体作息与偏好（如需看具体单机，可切换下级路由为 AP 模式或在其本机 WebUI 查看）。</InfoBanner>}

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <StatTile label="估算前台停留" value={formatDwellMinutes(profile.totalForegroundMinutes)} sub={range === '7d' ? '过去 7 天合计' : '过去 24h 去重时长'} />
            <StatTile label="常看应用数" value={`${profile.activeAppCount} 个`} sub="已自动剥离底座/心跳" />
            <StatTile label="累计流量" value={fmtBytes((profile.uploadBytes || 0) + (profile.downloadBytes || 0))} sub={`出海代理占 ${Number(profile.proxySharePct || 0).toFixed(0)}%`} />
            <StatTile label="后台静默活跃" value={formatDwellMinutes(profile.totalBackgroundMinutes)} toneClass="text-secondary" sub="推送/底座未计入前台" />
          </div>

          <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {profile.personaTags.length ? profile.personaTags.map((tag) => <Badge key={tag.id} tone={tag.tone === 'ok' || tag.tone === 'warn' || tag.tone === 'accent' ? tag.tone : 'neutral'} title={tag.detail}>{tag.label}</Badge>) : <span className="text-xs text-muted">当前样本较少，暂未形成明显特征标签</span>}
              </div>
              <Button size="xs" variant="secondary" loading={aiLoading} icon={<Sparkles className="w-3 h-3 text-accent" />}
                onClick={async () => { if (!device?.deviceIp) return; setAiLoading(true); setAiError(null); try { setAiSummary(await auditApi.summarizeAuditDeviceProfile(device.deviceIp, range)); } catch (err) { setAiError((err as Error)?.message || 'AI 总结请求失败'); } finally { setAiLoading(false); } }}>
                AI 一句话总结
              </Button>
            </div>
            {aiError && <p className="text-xs text-rose-300">{aiError}</p>}
            {aiSummary && <div className="rounded-lg bg-accent/10 border border-accent/25 px-3 py-2 text-xs text-primary leading-relaxed flex items-start gap-2"><Bot className="w-4 h-4 text-accent shrink-0 mt-0.5" /><div className="min-w-0 flex-1"><p>{aiSummary.summary}</p><span className="text-[10px] text-muted mt-0.5 block">{aiSummary.source} · {aiSummary.generatedAt}</span></div></div>}
          </div>

          {range === '7d' && profile.dailyTrend.length > 0 && (
            <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
              <div className="flex items-center justify-between"><span className="text-xs font-semibold text-primary flex items-center gap-1.5"><Activity className="w-3.5 h-3.5 text-accent" />近 7 天日使用趋势</span><span className="text-[11px] text-muted">悬停柱条查看当日最常看 App</span></div>
              <div className="grid grid-cols-7 gap-2 items-end h-24 pt-2">
                {profile.dailyTrend.map((d) => {
                  const pct = Math.max(6, Math.round((d.foregroundMinutes / dailyMaxMins) * 100));
                  return (
                    <div key={d.date} title={`${d.date} · 前台 ${formatDwellMinutes(d.foregroundMinutes)} · 流量 ${fmtBytes(d.uploadBytes + d.downloadBytes)}${d.topApp ? ` · 最常用: ${d.topApp} (${d.topAppMinutes || 0}m)` : ''}`} className="flex flex-col items-center justify-end h-full gap-1 group">
                      <span className="text-[10px] font-mono tnum text-muted group-hover:text-primary">{d.foregroundMinutes > 0 ? `${d.foregroundMinutes}m` : '-'}</span>
                      <div className="w-full max-w-[30px] flex-1 flex items-end"><div className={`w-full rounded-t-md transition-all ${d.foregroundMinutes > 0 ? 'bg-accent/75 group-hover:bg-accent' : 'bg-surface2'}`} style={{ height: d.foregroundMinutes > 0 ? `${pct}%` : '4px' }} /></div>
                      <span className="text-[10px] font-mono tnum text-muted">{d.date.slice(5)}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
            <div className="flex items-center justify-between"><span className="text-xs font-semibold text-primary flex items-center gap-1.5"><Clock className="w-3.5 h-3.5 text-accent" />{range === '7d' ? '7 天累计分时作息热力' : '24 小时分时活跃分布'}</span>{profile.peakHourLabel && <span className="text-[11px] text-muted">高峰：{profile.peakHourLabel}</span>}</div>
            <div className="grid grid-cols-[repeat(24,minmax(0,1fr))] gap-1 items-end h-16 pt-1">
              {profile.hourlyTimeline.map((h) => {
                const hPct = h.foregroundMinutes > 0 ? Math.max(12, Math.round((h.foregroundMinutes / hourlyMaxMins) * 100)) : 6;
                return <div key={h.hour} title={`${String(h.hour).padStart(2, '0')}:00 · 前台 ${h.foregroundMinutes} 分钟${h.bytes > 0 ? ` · 流量 ${fmtBytes(h.bytes)}` : ''}`} className="flex flex-col items-center justify-end h-full group"><div className={`w-full rounded-t-sm transition-all ${h.foregroundMinutes === 0 ? 'bg-surface2' : h.hour >= 1 && h.hour <= 5 ? 'bg-amber-400/80 group-hover:bg-amber-300' : 'bg-sky-400/75 group-hover:bg-sky-300'}`} style={{ height: `${hPct}%` }} /></div>;
              })}
            </div>
            <div className="flex justify-between text-[10px] font-mono tnum text-muted">{['00:00', '06:00', '12:00', '18:00', '23:00'].map((t) => <span key={t}>{t}</span>)}</div>
          </div>

          {profile.categories.length > 0 && (
            <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
              <div className="text-xs font-semibold text-primary">使用品类偏好</div>
              <div className="h-2.5 w-full rounded-full bg-surface2 overflow-hidden flex">{profile.categories.map((cat) => <div key={cat.category} title={`${cat.label}: ${cat.sharePct}% (${cat.minutes} 分钟)`} className={`${CATEGORY_COLORS[cat.category] || 'bg-slate-400'} h-full transition-all`} style={{ width: `${Math.max(2, cat.sharePct)}%` }} />)}</div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px]">{profile.categories.map((cat) => <span key={cat.category} className="inline-flex items-center gap-1.5 text-secondary"><span className={`w-2 h-2 rounded-full ${CATEGORY_COLORS[cat.category] || 'bg-slate-400'}`} /><span>{cat.label}</span><span className="font-mono tnum text-muted">{cat.sharePct}%</span></span>)}</div>
            </div>
          )}

          <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div><div className="text-xs font-semibold text-primary">常看 App 与停留时长排行</div><div className="text-[11px] text-muted">点击任意 App 可直接筛选下方「连接明细」，快捷改出口或拉黑</div></div>
              <SegmentedTabs<AppSortMode> value={appSort} onChange={setAppSort} items={[{ key: 'duration', label: '按停留' }, { key: 'bytes', label: '按流量' }, { key: 'sessions', label: '按次数' }]} />
            </div>
            {!sortedTopApps.length ? <p className="text-xs text-muted py-4 text-center">暂无明确的前景应用停留记录（多为系统后台或待机状态）</p> : (
              <div className="space-y-2">
                {sortedTopApps.map((app, idx) => (
                  <button key={app.appName} type="button" onClick={() => { if (selectedPayload) { onFilterByApp(selectedPayload, app.appName); onClose(); } }}
                    className="w-full text-left rounded-xl bg-surface1/70 hover:bg-surface2/90 border border-subtle/80 hover:border-accent/40 p-2.5 transition-all cursor-pointer group">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0"><span className="text-[11px] font-mono tnum text-muted w-5 shrink-0">#{idx + 1}</span><span className="text-xs font-semibold text-primary truncate group-hover:text-accent">{app.appName}</span><Badge tone="neutral">{app.categoryLabel}</Badge>{app.peakPeriod && <span className="hidden sm:inline text-[10px] text-muted">{app.peakPeriod}</span>}</div>
                      <div className="text-xs font-semibold text-accent tnum shrink-0">{formatDwellMinutes(app.foregroundMinutes)}</div>
                    </div>
                    <div className="mt-1.5 h-1.5 rounded-full bg-surface2 overflow-hidden"><div className={`h-full rounded-full ${CATEGORY_COLORS[app.category] || 'bg-accent'}`} style={{ width: `${Math.max(6, Math.round((appMetric(app) / maxAppMetric) * 100))}%` }} /></div>
                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[10.5px] text-muted font-mono tnum"><span>{app.sessions} 次打开 · 最长连续 {app.longestSessionMin}m{app.backgroundMinutes > 0 ? ` · 后台 ${app.backgroundMinutes}m` : ''}</span><span>↑ {fmtBytes(app.uploadBytes)} / ↓ {fmtBytes(app.downloadBytes)}</span></div>
                  </button>
                ))}
              </div>
            )}
          </div>

          {profile.systemApps.length > 0 && (
            <CollapsibleBox title={`系统底座与后台静默服务（${profile.systemApps.length} 项）`} badge={<span className="text-[11px] text-muted">未计入前方 App 停留时长</span>}>
              <div className="space-y-1.5 pt-1">
                {profile.systemApps.map((app) => (
                  <div key={app.appName} className="flex items-center justify-between gap-2 text-[11px] py-1">
                    <div className="flex items-center gap-2 min-w-0"><span className="text-secondary truncate">{app.appName}</span><Badge tone="neutral">{app.categoryLabel}</Badge></div>
                    <span className="font-mono tnum text-muted shrink-0">后台 {app.backgroundMinutes}m · ↑{fmtBytes(app.uploadBytes)} / ↓{fmtBytes(app.downloadBytes)}</span>
                  </div>
                ))}
              </div>
            </CollapsibleBox>
          )}
        </div>
      )}
    </SlideDrawer>
  );
};
