import React, { useState } from 'react';
import {
  AlertTriangle, ArrowUpDown, Cpu, Globe, Route, Smartphone,
} from 'lucide-react';
import { Badge, Button, SegmentedTabs, formatBytes as fmtBytes } from '../../../../ui';
import { AuditDeviceProfile } from '../../../types';
import { CATEGORY_COLORS, formatDwellMinutes } from './profileUtils';

const OUTBOUND_COLORS = [
  'bg-sky-400',
  'bg-violet-400',
  'bg-amber-400',
  'bg-rose-400',
  'bg-cyan-400',
  'bg-fuchsia-400',
];

export const ProfileFactualMetricsCard: React.FC<{
  profile: AuditDeviceProfile;
  isAuditOnlyMode?: boolean;
  busy?: boolean;
  onPinDirectTarget?: (target: string, appName: string) => void;
  onSelectAppName?: (appName: string) => void;
}> = ({ profile, isAuditOnlyMode = false, busy = false, onPinDirectTarget, onSelectAppName }) => {
  const fm = profile.factualMetrics;
  const [rankMode, setRankMode] = useState<'bytes' | 'time'>('bytes');

  if (!fm) return null;

  const totalDualBytes = (fm.ipv4Bytes || 0) + (fm.ipv6Bytes || 0);
  const ipv6Pct = Math.min(100, Math.max(0, Number(fm.ipv6SharePct || 0)));
  const ratioVal = Number(fm.uploadDownloadRatio || 0);
  const ratioTone = fm.uploadRatioStatus === 'abnormal'
    ? 'danger'
    : fm.uploadRatioStatus === 'elevated'
      ? 'warn'
      : 'neutral';
  const ratioLabel = fm.uploadRatioStatus === 'abnormal'
    ? '异常偏高'
    : fm.uploadRatioStatus === 'elevated'
      ? '偏高'
      : '正常';

  const outbounds = fm.outboundBreakdown || [];
  const leakSuspects = fm.proxyLeakSuspects || [];
  const bwApps = fm.topBandwidthApps || [];
  const timeApps = (profile.topApps || []).slice(0, 5);
  const maxBwBytes = Math.max(1, ...bwApps.map((a) => a.bytes || 0));
  const maxTimeMins = Math.max(1, ...timeApps.map((a) => a.foregroundMinutes || 0));

  let proxyColorIdx = 0;
  const outboundColorMap = new Map<string, string>();
  for (const ob of outbounds) {
    if (ob.isDirect) {
      outboundColorMap.set(ob.outbound, 'bg-emerald-400');
    } else {
      outboundColorMap.set(ob.outbound, OUTBOUND_COLORS[proxyColorIdx % OUTBOUND_COLORS.length]);
      proxyColorIdx++;
    }
  }

  return (
    <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-3 min-w-0">
      {/* 顶部事实健康条：#11 生态识别 + #12 IPv4/IPv6 双栈 + #5 上下行比 */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-subtle/50">
        <div className="flex items-center gap-1.5 flex-wrap">
          <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-accent shrink-0" />
            流量与终端实测体检
          </span>
          {fm.ecosystem && (
            <Badge
              tone="accent"
              title={fm.ecosystemEvidence?.length ? `生态依据：${fm.ecosystemEvidence.join(' · ')}` : undefined}
            >
              <span className="inline-flex items-center gap-1">
                <Smartphone className="w-2.5 h-2.5 shrink-0" />
                {fm.ecosystem}
                {typeof fm.ecosystemConfidence === 'number' && fm.ecosystemConfidence > 0 ? ` ${fm.ecosystemConfidence}%` : ''}
              </span>
            </Badge>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          {/* #12 IPv4 / IPv6 双栈迷你进度条 */}
          <div
            className="inline-flex items-center gap-1.5 rounded-md bg-surface1/80 border border-subtle/60 px-2 py-0.5"
            title={`IPv6: ${fmtBytes(fm.ipv6Bytes || 0)} (${fm.ipv6Conns || 0} 连) · IPv4: ${fmtBytes(fm.ipv4Bytes || 0)} (${fm.ipv4Conns || 0} 连)`}
          >
            <Globe className="w-3 h-3 text-cyan-400 shrink-0" />
            <span className="text-muted">IPv6</span>
            <div className="w-12 h-1.5 rounded-full bg-surface2 overflow-hidden shrink-0">
              <div
                className="h-full rounded-full bg-cyan-400 transition-all"
                style={{ width: `${totalDualBytes > 0 ? Math.max(ipv6Pct > 0 ? 6 : 0, ipv6Pct) : 0}%` }}
              />
            </div>
            <span className="font-mono tnum font-semibold text-primary">
              {totalDualBytes > 0 ? `${ipv6Pct.toFixed(0)}%` : '—'}
            </span>
          </div>

          {/* #5 上下行不对称比 */}
          <Badge
            tone={ratioTone}
            title={`累计上行 ${fmtBytes(profile.uploadBytes || 0)} / 下行 ${fmtBytes(profile.downloadBytes || 0)}`}
          >
            <span className="inline-flex items-center gap-1 font-mono tnum">
              <ArrowUpDown className="w-2.5 h-2.5 shrink-0" />
              上/下行 {ratioVal.toFixed(2)}
              {fm.uploadRatioStatus !== 'normal' ? ` · ${ratioLabel}` : ''}
            </span>
          </Badge>
        </div>
      </div>

      {/* 双栏对照：左 #8 出口实测占比与误走代理体检 / 右 #10 耗流 vs 耗时 Top 5 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* 左栏：#8 出口实测占比 & 疑似误走代理体检 */}
        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-primary flex items-center gap-1">
              <Route className="w-3.5 h-3.5 text-sky-400 shrink-0" />
              出口实测占比
            </span>
            <span className="text-[10px] text-muted">
              {outbounds.length > 0 ? `${outbounds.length} 个实测出口` : '暂无出口明细'}
            </span>
          </div>

          {outbounds.length > 0 ? (
            <>
              <div className="h-2 w-full rounded-full bg-surface2 overflow-hidden flex">
                {outbounds.map((ob) => (
                  <div
                    key={ob.outbound}
                    title={`${ob.outbound}: ${fmtBytes(ob.bytes)} (${ob.sharePct.toFixed(1)}%, ${ob.connCount} 连)`}
                    className={`${outboundColorMap.get(ob.outbound) || 'bg-slate-400'} h-full transition-all`}
                    style={{ width: `${Math.max(2, ob.sharePct)}%` }}
                  />
                ))}
              </div>
              <div className="space-y-1">
                {outbounds.slice(0, 6).map((ob) => (
                  <div key={ob.outbound} className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="inline-flex items-center gap-1.5 min-w-0">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${outboundColorMap.get(ob.outbound) || 'bg-slate-400'}`} />
                      <span className="text-secondary truncate font-medium">{ob.outbound}</span>
                      {ob.isDirect && <Badge tone="ok">直连</Badge>}
                    </span>
                    <span className="font-mono tnum text-muted shrink-0">
                      {fmtBytes(ob.bytes)} · <span className="text-primary font-semibold">{ob.sharePct.toFixed(1)}%</span>
                    </span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <p className="text-[11px] text-muted py-3 text-center">当前周期暂无可统计的出口流量明细</p>
          )}

          {leakSuspects.length > 0 && (
            <div className="rounded-md bg-amber-500/10 border border-amber-500/30 p-2 space-y-1.5">
              <div className="text-[10.5px] font-semibold text-amber-300 flex items-center gap-1">
                <AlertTriangle className="w-3 h-3 shrink-0" />
                疑似国内流量误走代理（{leakSuspects.length}）
              </div>
              <div className="space-y-1">
                {leakSuspects.map((item) => (
                  <div
                    key={`${item.target}-${item.outbound}`}
                    className="flex flex-wrap items-center justify-between gap-1.5 text-[10.5px] rounded bg-surface1/80 px-2 py-1"
                    title={item.reason}
                  >
                    <div className="min-w-0 flex items-center gap-1.5 flex-wrap">
                      <span className="font-mono text-primary truncate max-w-[11rem]">{item.target}</span>
                      {item.appName && <Badge tone="neutral">{item.appName}</Badge>}
                      <Badge tone="warn">{item.outbound}</Badge>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="font-mono tnum text-amber-200">{fmtBytes(item.bytes)}</span>
                      {!isAuditOnlyMode && onPinDirectTarget && (
                        <Button
                          size="xs"
                          variant="secondary"
                          disabled={busy}
                          onClick={() => onPinDirectTarget(item.target, item.appName)}
                        >
                          改直连
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* 右栏：#10 耗流 Top 5 vs 耗时 Top 5 双对照 */}
        <div className="rounded-lg bg-surface1/75 border border-subtle/60 p-2.5 space-y-2 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-1.5">
            <span className="text-[11px] font-semibold text-primary">耗流 vs 耗时 Top 5 对照</span>
            <SegmentedTabs<'bytes' | 'time'>
              value={rankMode}
              onChange={setRankMode}
              items={[
                { key: 'bytes', label: '耗流 Top 5' },
                { key: 'time', label: '耗时 Top 5' },
              ]}
            />
          </div>

          {rankMode === 'bytes' ? (
            bwApps.length > 0 ? (
              <div className="space-y-1.5">
                {bwApps.slice(0, 5).map((app, idx) => {
                  const pct = Math.max(6, Math.round(((app.bytes || 0) / maxBwBytes) * 100));
                  return (
                    <div key={app.appName} className="space-y-0.5 text-[11px]">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="text-[10px] font-mono text-muted w-3.5 shrink-0">{idx + 1}.</span>
                          <span className={`w-2 h-2 rounded-full shrink-0 ${CATEGORY_COLORS[app.category] || 'bg-slate-400'}`} />
                          {onSelectAppName ? (
                            <button
                              type="button"
                              onClick={() => onSelectAppName(app.appName)}
                              className="text-primary hover:text-accent font-medium truncate cursor-pointer text-left"
                            >
                              {app.appName}
                            </button>
                          ) : (
                            <span className="text-primary font-medium truncate">{app.appName}</span>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0 font-mono tnum">
                          <span className="text-primary font-semibold">{fmtBytes(app.bytes)}</span>
                          <span className="text-[10px] text-accent">{Number(app.bytesPerMinMb || 0).toFixed(2)} MB/m</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 pl-5">
                        <div className="flex-1 h-1 rounded-full bg-surface2 overflow-hidden">
                          <div className={`h-full rounded-full ${CATEGORY_COLORS[app.category] || 'bg-sky-400'}`} style={{ width: `${pct}%` }} />
                        </div>
                        <span className="text-[10px] text-muted font-mono tnum shrink-0">
                          {app.foregroundMinutes > 0 ? `${app.foregroundMinutes}m` : '后台'}
                          {app.proxySharePct > 0 ? ` · 代理 ${app.proxySharePct.toFixed(0)}%` : ''}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-[11px] text-muted py-4 text-center">暂无耗流应用排行样本</p>
            )
          ) : timeApps.length > 0 ? (
            <div className="space-y-1.5">
              {timeApps.map((app, idx) => {
                const pct = Math.max(6, Math.round(((app.foregroundMinutes || 0) / maxTimeMins) * 100));
                const totalBytes = (app.uploadBytes || 0) + (app.downloadBytes || 0);
                return (
                  <div key={app.appName} className="space-y-0.5 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="text-[10px] font-mono text-muted w-3.5 shrink-0">{idx + 1}.</span>
                        <span className={`w-2 h-2 rounded-full shrink-0 ${CATEGORY_COLORS[app.category] || 'bg-slate-400'}`} />
                        {onSelectAppName ? (
                          <button
                            type="button"
                            onClick={() => onSelectAppName(app.appName)}
                            className="text-primary hover:text-accent font-medium truncate cursor-pointer text-left"
                          >
                            {app.appName}
                          </button>
                        ) : (
                          <span className="text-primary font-medium truncate">{app.appName}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0 font-mono tnum">
                        <span className="text-primary font-semibold">{formatDwellMinutes(app.foregroundMinutes)}</span>
                        {(app.bytesPerMinMb ?? 0) > 0 && (
                          <span className="text-[10px] text-accent">{Number(app.bytesPerMinMb).toFixed(2)} MB/m</span>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 pl-5">
                      <div className="flex-1 h-1 rounded-full bg-surface2 overflow-hidden">
                        <div className={`h-full rounded-full ${CATEGORY_COLORS[app.category] || 'bg-sky-400'}`} style={{ width: `${pct}%` }} />
                      </div>
                      <span className="text-[10px] text-muted font-mono tnum shrink-0">{fmtBytes(totalBytes)}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="text-[11px] text-muted py-4 text-center">暂无前台耗时应用排行样本</p>
          )}
        </div>
      </div>
    </div>
  );
};
