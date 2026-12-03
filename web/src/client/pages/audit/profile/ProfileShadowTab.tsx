import React from 'react';
import { AlertTriangle, EyeOff, Radio, ShieldAlert, Sparkles, Zap } from 'lucide-react';
import { Badge, Button, CollapsibleBox, StatTile, formatBytes as fmtBytes } from '../../../../ui';
import { AuditDeviceProfile } from '../../../types';
import { formatDwellMinutes } from './profileUtils';

const isRawIP = (target: string): boolean =>
  target.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(target);

export const ProfileShadowTab: React.FC<{
  profile: AuditDeviceProfile;
  isAuditOnlyMode?: boolean;
  busy?: boolean;
  onBlockTarget: (target: string, reason: string) => void;
  onClassifyDomain: (domain: string) => void;
  onSelectAppName?: (appName: string) => void;
  onPinDirectTarget?: (target: string, appName: string) => void;
}> = ({
  profile, isAuditOnlyMode = false, busy = false, onBlockTarget, onClassifyDomain,
  onSelectAppName, onPinDirectTarget,
}) => {
  const { shadow, baselineDrift, systemApps, factualMetrics: fm } = profile;
  const retentionDays = profile.storage?.retentionDays || 14;
  const retryStorms = fm?.retryStorms || [];
  const wakeups = fm?.backgroundWakeups || [];
  const firstSeenApps = Array.from(new Set([...(fm?.firstSeenApps || []), ...(baselineDrift?.newApps || [])]));
  const firstSeenDirectIps = fm?.firstSeenDirectIps || [];
  const newDomains = baselineDrift?.newDomains || [];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        <StatTile label="息屏上行外发" value={fmtBytes(shadow?.offScreenUploadBytes || 0)} toneClass={(shadow?.offScreenUploadBytes || 0) >= 10 * 1024 * 1024 ? 'text-amber-300' : 'text-primary'} sub="无人交互时段产生" />
        <StatTile label="息屏下行接收" value={fmtBytes(shadow?.offScreenDownloadBytes || 0)} sub={`后台静默 ${formatDwellMinutes(shadow?.backgroundMinutes || 0)}`} />
        <StatTile label="高危 / 可疑流" value={`${shadow?.highRiskFlows || 0} / ${shadow?.suspiciousFlows || 0}`} toneClass={(shadow?.highRiskFlows || 0) > 0 ? 'text-rose-300' : 'text-primary'} sub={`安:${shadow?.maxSecurityScore || 0} · 隐:${shadow?.maxPrivacyScore || 0}`} />
        <StatTile label="PCDN 特征流" value={`${shadow?.pcdnFlows || 0} 条`} toneClass={(shadow?.pcdnFlows || 0) > 0 ? 'text-amber-300' : 'text-emerald-300'} sub="跨网段裸 IP/CDN" />
      </div>

      {/* #9 连接异常重试 / 疑似受阻告警 */}
      {retryStorms.length > 0 && (
        <div className="rounded-xl bg-rose-500/8 border border-rose-500/30 p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-rose-300 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              连接异常重试 / 疑似受阻告警（{retryStorms.length}）
            </span>
            <span className="text-[10.5px] text-rose-200/80">高频建连但近乎零有效下行</span>
          </div>
          <div className="space-y-1.5">
            {retryStorms.map((item) => {
              const canPinDirect = !isAuditOnlyMode && Boolean(onPinDirectTarget)
                && Boolean(item.outbound) && item.outbound.toUpperCase() !== 'DIRECT'
                && !isRawIP(item.target);
              return (
                <div key={`${item.target}-${item.outbound}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface1/80 border border-rose-500/20 px-3 py-2 text-xs">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-mono text-primary truncate max-w-[16rem]">{item.target}</span>
                      {item.appName && <Badge tone="neutral">{item.appName}</Badge>}
                      {item.outbound && <Badge tone="warn">{item.outbound}</Badge>}
                    </div>
                    <div className="text-[10.5px] text-muted">{item.reason}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono tnum text-[11px] text-rose-300">
                      {item.connCount} 次重试 · ↓{fmtBytes(item.downBytes)}
                    </span>
                    {item.appName && onSelectAppName && (
                      <Button size="xs" variant="secondary" onClick={() => onSelectAppName(item.appName)}>
                        治理/换出口
                      </Button>
                    )}
                    {canPinDirect && (
                      <Button size="xs" variant="secondary" disabled={busy}
                        onClick={() => onPinDirectTarget?.(item.target, item.appName)}>
                        改直连
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* #6 夜间 / 息屏高频唤醒元凶榜 */}
      {wakeups.length > 0 && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              夜间 / 息屏高频唤醒元凶榜
            </span>
            <span className="text-[11px] text-muted">按后台/夜间建连频次排行</span>
          </div>
          <div className="space-y-1.5">
            {wakeups.slice(0, 5).map((w, idx) => (
              <div key={`${w.appName}-${w.target}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface1/75 border border-subtle/60 px-3 py-1.5 text-xs">
                <div className="flex items-center gap-2 min-w-0 flex-wrap">
                  <span className="font-mono text-[10.5px] text-muted w-4 shrink-0">#{idx + 1}</span>
                  {w.appName && onSelectAppName ? (
                    <button type="button" onClick={() => onSelectAppName(w.appName)}
                      className="font-semibold text-primary hover:text-accent cursor-pointer truncate">
                      {w.appName}
                    </button>
                  ) : (
                    <span className="font-semibold text-primary truncate">{w.appName || '后台服务'}</span>
                  )}
                  <span className="font-mono text-[11px] text-muted truncate max-w-[14rem]">{w.target}</span>
                  {w.isNight && <Badge tone="warn">夜间</Badge>}
                </div>
                <div className="flex items-center gap-2 shrink-0 font-mono tnum text-[11px]">
                  <span className="text-amber-300 font-semibold">{w.connCount} 次建连</span>
                  <span className="text-muted">{fmtBytes(w.bytes)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* #7 近 N 日首次现身新应用、异常直连 IP 与新域名 */}
      {(firstSeenApps.length > 0 || firstSeenDirectIps.length > 0 || newDomains.length > 0) && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
          <div className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-amber-400" />
            近 {retentionDays} 日首次现身应用与异常直连 IP（First-Seen）
          </div>
          {firstSeenApps.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted text-[11px]">新现应用：</span>
              {firstSeenApps.map((a) => (
                onSelectAppName ? (
                  <button key={a} type="button" onClick={() => onSelectAppName(a)}
                    title={`点击跳转到应用治理查看「${a}」`}
                    className="inline-flex items-center px-2 py-0.5 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-[11px] font-medium text-amber-200 transition-colors cursor-pointer">
                    {a}
                  </button>
                ) : (
                  <Badge key={a} tone="warn">{a}</Badge>
                )
              ))}
            </div>
          )}
          {firstSeenDirectIps.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] text-muted flex items-center gap-1">
                <Radio className="w-3 h-3 text-rose-400" /> 首次出现的异常直连裸 IP：
              </div>
              {firstSeenDirectIps.map((ip) => (
                <div key={`${ip.target}-${ip.outbound}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface1/75 border border-subtle/70 px-3 py-1.5 text-xs">
                  <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                    <span className="font-mono text-primary truncate">{ip.target}</span>
                    {ip.outbound && <Badge tone="neutral">{ip.outbound}</Badge>}
                    {ip.riskScore > 0 && <Badge tone={ip.riskScore >= 60 ? 'danger' : 'warn'}>{ip.riskScore} 分</Badge>}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono tnum text-[11px] text-muted">{ip.connCount} 连 · {fmtBytes(ip.bytes)}</span>
                    <Button size="xs" variant="danger" disabled={busy}
                      onClick={() => onBlockTarget(ip.target, `近 ${retentionDays} 日首次现身异常直连 IP 按设备封禁`)}>
                      按设备封禁
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
          {newDomains.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted text-[11px]">新现未知域：</span>
              {newDomains.map((d) => (
                <button key={d} type="button" onClick={() => onClassifyDomain(d)}
                  className="px-2 py-0.5 rounded bg-surface1 border border-subtle hover:border-accent/40 font-mono text-[11px] text-secondary hover:text-accent cursor-pointer">
                  {d}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 暗流与高风险目标 */}
      <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-1">
          <span className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <EyeOff className="w-3.5 h-3.5 text-rose-400" />
            息屏暗流与风险连接目标
          </span>
          <span className="text-[11px] text-muted">裸 IP 外连、高隐私上报与后台偷跑</span>
        </div>
        {!shadow?.topShadowTargets?.length ? (
          <p className="text-xs text-muted py-4 text-center">当前未检测到异常息屏暗流或高风险连接目标</p>
        ) : (
          <div className="space-y-1.5">
            {shadow.topShadowTargets.map((t) => (
              <div key={t.target} className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface1/75 border border-subtle/70 px-3 py-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <ShieldAlert className={`w-3.5 h-3.5 shrink-0 ${(t.riskScore || 0) >= 60 ? 'text-rose-400' : 'text-amber-400'}`} />
                  <span className="font-mono text-primary truncate">{t.target}</span>
                  {(t.riskScore || 0) > 0 && <Badge tone={(t.riskScore || 0) >= 60 ? 'danger' : 'warn'}>{t.riskScore} 分</Badge>}
                  {t.outbound && <Badge tone="neutral">{t.outbound}</Badge>}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="font-mono tnum text-[11px] text-muted">↑{fmtBytes(t.uploadBytes || t.bytes)} / ↓{fmtBytes(t.downloadBytes || 0)}</span>
                  <Button size="xs" variant="danger" disabled={busy} onClick={() => onBlockTarget(t.target, '侧写暗流核查按设备封禁')}>按设备封禁</Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 系统底座与后台静默服务 */}
      {systemApps.length > 0 && (
        <CollapsibleBox title={`系统底座与后台静默服务（${systemApps.length} 项）`} badge={<span className="text-[11px] text-muted">未计入前景 App 停留时长</span>}>
          <div className="space-y-1.5 pt-1">
            {systemApps.map((app) => (
              <div key={app.appName} className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-1.5 sm:gap-2 text-[11px] py-1">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-secondary truncate">{app.appName}</span>
                  <Badge tone="neutral">{app.categoryLabel}</Badge>
                </div>
                <span className="font-mono tnum text-muted shrink-0">后台 {app.backgroundMinutes}m · ↑{fmtBytes(app.uploadBytes)} / ↓{fmtBytes(app.downloadBytes)}</span>
              </div>
            ))}
          </div>
        </CollapsibleBox>
      )}
    </div>
  );
};
