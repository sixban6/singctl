import React from 'react';
import { EyeOff, ShieldAlert, Sparkles } from 'lucide-react';
import { Badge, Button, CollapsibleBox, StatTile, formatBytes as fmtBytes } from '../../../../ui';
import { AuditDeviceProfile } from '../../../types';
import { formatDwellMinutes } from './profileUtils';

export const ProfileShadowTab: React.FC<{
  profile: AuditDeviceProfile;
  onBlockTarget: (target: string, reason: string) => void;
  onClassifyDomain: (domain: string) => void;
}> = ({ profile, onBlockTarget, onClassifyDomain }) => {
  const { shadow, baselineDrift, systemApps } = profile;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        <StatTile label="息屏上行外发" value={fmtBytes(shadow?.offScreenUploadBytes || 0)} toneClass={(shadow?.offScreenUploadBytes || 0) >= 10 * 1024 * 1024 ? 'text-amber-300' : 'text-primary'} sub="无人交互时段产生" />
        <StatTile label="息屏下行接收" value={fmtBytes(shadow?.offScreenDownloadBytes || 0)} sub={`后台静默 ${formatDwellMinutes(shadow?.backgroundMinutes || 0)}`} />
        <StatTile label="高危 / 可疑流" value={`${shadow?.highRiskFlows || 0} / ${shadow?.suspiciousFlows || 0}`} toneClass={(shadow?.highRiskFlows || 0) > 0 ? 'text-rose-300' : 'text-primary'} sub={`安:${shadow?.maxSecurityScore || 0} · 隐:${shadow?.maxPrivacyScore || 0}`} />
        <StatTile label="PCDN 特征流" value={`${shadow?.pcdnFlows || 0} 条`} toneClass={(shadow?.pcdnFlows || 0) > 0 ? 'text-amber-300' : 'text-emerald-300'} sub="跨网段裸 IP/CDN" />
      </div>

      {/* 近 7 日首次现身新应用 / 新域名 */}
      {((baselineDrift?.newApps?.length || 0) > 0 || (baselineDrift?.newDomains?.length || 0) > 0) && (
        <div className="rounded-xl bg-surface2/45 border border-subtle p-3 space-y-2">
          <div className="text-xs font-semibold text-primary flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-amber-400" />
            近 7 日首次现身应用与域名（First-Seen Novelty）
          </div>
          {baselineDrift.newApps && baselineDrift.newApps.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted text-[11px]">新现应用：</span>
              {baselineDrift.newApps.map((a) => <Badge key={a} tone="warn">{a}</Badge>)}
            </div>
          )}
          {baselineDrift.newDomains && baselineDrift.newDomains.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted text-[11px]">新现未知域：</span>
              {baselineDrift.newDomains.map((d) => (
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
                  <Button size="xs" variant="danger" onClick={() => onBlockTarget(t.target, '侧写暗流核查按设备封禁')}>按设备封禁</Button>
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
