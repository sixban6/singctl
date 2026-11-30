import React from 'react';
import { GitMerge, ShieldCheck, Sparkles, Unlink2, X } from 'lucide-react';
import { Badge, Button, InfoBanner, SegmentedTabs } from '../../../../ui';
import { AuditDeviceDriftSuggestion, AuditProfileMergeConfig } from '../../../types';

type MergePresetKey = 'off' | '93' | '88' | '82';

function presetFromConfig(cfg?: AuditProfileMergeConfig): MergePresetKey {
  if (!cfg) return '88';
  if (!cfg.enabled) return 'off';
  if (cfg.autoThreshold >= 92) return '93';
  if (cfg.autoThreshold <= 84) return '82';
  return '88';
}

export const ProfileMergeModeBar: React.FC<{
  mergeConfig?: AuditProfileMergeConfig;
  busy?: boolean;
  onChange: (enabled: boolean, autoThreshold: number, policyFollow: boolean) => void;
}> = ({ mergeConfig, busy, onChange }) => {
  const mode = presetFromConfig(mergeConfig);
  const policyFollow = mergeConfig?.policyFollow !== false;
  const policyThreshold = mergeConfig?.policyThreshold || 90;

  const handleSelect = (next: MergePresetKey) => {
    if (busy || next === mode) return;
    if (next === 'off') onChange(false, mergeConfig?.autoThreshold || 88, policyFollow);
    else onChange(true, Number(next), policyFollow);
  };

  const handleTogglePolicyFollow = () => {
    if (busy || mode === 'off') return;
    onChange(true, mergeConfig?.autoThreshold || Number(mode), !policyFollow);
  };

  return (
    <div className="flex flex-wrap items-center gap-1.5" title="针对随机 MAC 导致 IP 漂移的同一物理终端，自动可逆合并画像并在同时在线时自动拆分">
      <GitMerge className="w-3.5 h-3.5 text-accent shrink-0" />
      <span className="text-[11px] text-muted hidden md:inline shrink-0">漂移合档:</span>
      <SegmentedTabs<MergePresetKey>
        value={mode}
        onChange={handleSelect}
        items={[
          { key: 'off', label: '关闭' },
          { key: '93', label: '保守93%' },
          { key: '88', label: '均衡88%' },
          { key: '82', label: '积极82%' },
        ]}
      />
      {mode !== 'off' && (
        <button
          type="button"
          disabled={busy}
          onClick={handleTogglePolicyFollow}
          title={`达到 ≥${policyThreshold}% 置信度或手动确认合并时，自动继承同网段 Tailscale 白/黑名单与禁出海策略；若发生并发冲突自动拆分或手动拆分则自动撤销新增 IP 授权`}
          className={`inline-flex items-center gap-1 px-2 py-1 rounded-lg border text-[11px] transition-colors cursor-pointer disabled:opacity-45 ${
            policyFollow
              ? 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300 hover:bg-emerald-500/20'
              : 'border-subtle bg-surface1/70 text-muted hover:text-primary'
          }`}
        >
          <ShieldCheck className="w-3 h-3 shrink-0" />
          <span>{policyFollow ? '策略跟随: 开' : '策略跟随: 关'}</span>
        </button>
      )}
    </div>
  );
};

export const ProfileDriftSuggestionsBanner: React.FC<{
  suggestions: AuditDeviceDriftSuggestion[];
  busy?: boolean;
  onMerge: (s: AuditDeviceDriftSuggestion) => void;
  onDismiss: (s: AuditDeviceDriftSuggestion) => void;
}> = ({ suggestions, busy, onMerge, onDismiss }) => {
  if (!suggestions.length) return null;

  return (
    <InfoBanner tone="accent" icon={<Sparkles className="w-4 h-4 text-accent" />}>
      <div className="space-y-2 w-full">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-primary">
            检测到 {suggestions.length} 组疑似同设备随机 MAC / IP 漂移（确认后自动继承昵称与历史趋势）
          </span>
        </div>
        <div className="space-y-1.5">
          {suggestions.map((sg) => (
            <div
              key={`${sg.oldIp}-${sg.newIp}`}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface1/80 border border-subtle/80 px-2.5 py-2 text-xs"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-primary truncate">{sg.oldName}</span>
                  <span className="font-mono text-[11px] text-muted">({sg.oldIp})</span>
                  <span className="text-accent">→</span>
                  <span className="font-semibold text-primary truncate">{sg.newName}</span>
                  <span className="font-mono text-[11px] text-muted">({sg.newIp})</span>
                  <Badge tone="accent">匹配度 {sg.confidence}%</Badge>
                </div>
                <div className="flex flex-wrap items-center gap-1 text-[10.5px] text-secondary">
                  {(sg.reasons || []).map((r, i) => (
                    <Badge key={i} tone="neutral">{r}</Badge>
                  ))}
                  {(sg.sharedApps || []).slice(0, 4).map((app) => (
                    <Badge key={app} tone="ok">{app}</Badge>
                  ))}
                  {(sg.sharedRareDomains || []).slice(0, 2).map((dom) => (
                    <Badge key={dom} tone="warn">{dom}</Badge>
                  ))}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <Button size="xs" variant="primary" loading={busy} icon={<GitMerge className="w-3 h-3" />} onClick={() => onMerge(sg)}>
                  确认合并
                </Button>
                <Button size="xs" variant="secondary" loading={busy} icon={<X className="w-3 h-3" />} onClick={() => onDismiss(sg)}>
                  不是同一台
                </Button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </InfoBanner>
  );
};

export const ProfileMergedPeersStrip: React.FC<{
  primaryIp: string;
  peers: Array<{ ip: string; originalName: string; source: string; confidence: number; reasons?: string[]; policyBadges?: string[] }>;
  busy?: boolean;
  onSplit: (ipA: string, ipB: string) => void;
}> = ({ primaryIp, peers, busy, onSplit }) => {
  if (!peers.length) return null;
  return (
    <div className="rounded-xl bg-accent/10 border border-accent/25 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
      <div className="flex flex-wrap items-center gap-1.5 min-w-0">
        <GitMerge className="w-3.5 h-3.5 text-accent shrink-0" />
        <span className="font-semibold text-primary">已整合漂移 IP 轨迹：</span>
        {peers.map((p) => (
          <span key={p.ip} className="inline-flex flex-wrap items-center gap-1.5 bg-surface1/80 border border-subtle rounded-md px-2 py-0.5">
            <span className="font-mono text-secondary">{p.ip}</span>
            {p.originalName && p.originalName !== p.ip && <span className="text-muted">({p.originalName})</span>}
            <Badge tone={p.source === 'auto' ? 'accent' : 'ok'}>
              {p.source === 'auto' ? `自动 ${p.confidence}%` : '手动关联'}
            </Badge>
            {(p.policyBadges || []).map((pb) => (
              <Badge key={pb} tone="ok">{pb}</Badge>
            ))}
            <button
              type="button"
              disabled={busy}
              onClick={() => onSplit(primaryIp, p.ip)}
              title="如果发现其实不是同一台设备，可随时一键拆开并永久避免再次误合并"
              className="inline-flex items-center gap-0.5 text-[11px] text-rose-300 hover:text-rose-200 cursor-pointer disabled:opacity-40"
            >
              <Unlink2 className="w-3 h-3" />
              拆分
            </button>
          </span>
        ))}
      </div>
      <span className="text-[10.5px] text-muted">若旧新 IP 同时活跃将自动秒拆并撤销跟随策略</span>
    </div>
  );
};
