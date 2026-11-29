import React, { useMemo, useState } from 'react';
import {
  AlertTriangle, Bot, CheckCircle2, Film, Globe, PauseCircle, Plus, RefreshCw, RotateCcw,
  Search, Server, Shield, ShieldCheck, Sparkles, Split, Trash2, Users, Wrench, Zap,
} from 'lucide-react';
import { formatBytes, ToggleSwitch } from '../../../ui';
import {
  ActiveDestinationGroup, WarpDaemonStatus, WarpNodeSummary, WarpPresetItem, WarpRoutingConfig, WarpRoutingMode,
} from '../../types';

export const routingCacheKeyForNode = (node: string) => `server:warp:routing:${node || 'local'}`;
export const connsCacheKeyForNode = (node: string) => `server:warp:conns:${node || 'local'}`;
export const DEFAULT_ROUTING: WarpRoutingConfig = { mode: 'split', presets: {}, warpDomains: [], warpCidrs: [], directDomains: [], directCidrs: [] };

export function isLikelyIPOrCIDR(raw: string): boolean {
  const s = raw.trim();
  return Boolean(s && (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s) || (s.includes(':') && !s.includes('://') && !s.startsWith('full:') && !s.startsWith('keyword:'))));
}

export function previewCleanRuleTarget(raw: string): { kind: 'cidr' | 'domain'; value: string } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (isLikelyIPOrCIDR(trimmed)) return { kind: 'cidr', value: trimmed };
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('full:') || lower.startsWith('keyword:')) return { kind: 'domain', value: lower };
  let s = lower.startsWith('domain:') ? lower.slice(7) : lower;
  if (s.includes('://')) { try { s = new URL(s).hostname; } catch { return null; } } else s = s.split(/[/?#]/)[0] || '';
  const atIdx = s.lastIndexOf('@'); if (atIdx >= 0) s = s.slice(atIdx + 1);
  if (s.includes(':') && !s.endsWith(']')) s = s.slice(0, s.lastIndexOf(':'));
  s = s.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
  return s ? { kind: 'domain', value: s } : null;
}

export const ClusterOverviewBar: React.FC<{
  clusterNodes: WarpNodeSummary[]; healthyNodeCount: number; selectedNode: string; syncCluster: boolean;
  setSyncCluster: React.Dispatch<React.SetStateAction<boolean>>; switchingNode: boolean;
  actingNodeKey: string | null; acting: 'rekey' | 'ensure' | 'enable_telemetry' | null;
  onSelectNode: (nodeId: string) => void; onWarpAction: (action: 'rekey' | 'ensure', nodeOverride?: string) => void;
}> = ({ clusterNodes, healthyNodeCount, selectedNode, syncCluster, setSyncCluster, switchingNode, actingNodeKey, acting, onSelectNode, onWarpAction }) => {
  if (clusterNodes.length <= 1) return null;
  return (
    <div className="p-4 rounded-2xl glass-card space-y-3.5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <button type="button" onClick={() => onSelectNode('all')} className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border ${selectedNode === 'all' ? 'bg-amber-500/20 text-amber-200 border-amber-500/40 shadow-sm' : 'bg-slate-950/70 text-slate-300 border-slate-800 hover:border-slate-700'}`}><Globe className="w-3.5 h-3.5 text-amber-400" /><span>全集群总览</span><span className="px-1.5 py-0.5 rounded bg-slate-900/90 text-[10px] font-mono text-amber-300">{healthyNodeCount}/{clusterNodes.length}</span></button>
          {clusterNodes.map((n) => {
            const healthy = Boolean(n.daemon?.tunnelHealthy);
            return (
              <button key={n.id} type="button" onClick={() => onSelectNode(n.id)} className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border ${selectedNode === n.id ? 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40 shadow-sm' : 'bg-slate-950/70 text-slate-300 border-slate-800 hover:border-slate-700'}`}>
                <span className={`w-2 h-2 rounded-full shrink-0 ${healthy ? 'bg-emerald-400' : n.daemon?.installed ? 'bg-amber-400' : 'bg-slate-500'}`} /><span>{n.isLocal ? '🏠 主控本机' : n.name}</span>
                {n.daemon?.warpLoc && <span className="px-1.5 py-0.5 rounded bg-slate-900/90 text-[10px] font-mono text-slate-300">{n.daemon.warpLoc}</span>}
                {n.mode === 'global_warp' && <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-[10px] font-mono text-amber-300">全局</span>}
                {n.mode === 'bypass' && <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-[10px] font-mono text-rose-300">旁路</span>}
              </button>
            );
          })}
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {selectedNode !== 'all' ? (
            <button type="button" role="switch" aria-checked={syncCluster} onClick={() => setSyncCluster((v) => !v)} title="开启后，在当前节点修改分流模式、预设或自定义规则将同步并发下发至全集群所有就绪节点"
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs font-medium border ${syncCluster ? 'bg-amber-500/20 text-amber-200 border-amber-500/45' : 'bg-slate-950/80 text-slate-400 border-slate-800 hover:text-slate-200'}`}>
              <span className={`w-2 h-2 rounded-full ${syncCluster ? 'bg-amber-400 animate-pulse' : 'bg-slate-600'}`} /><span>同步规则至全集群</span>
            </button>
          ) : (
            <button type="button" onClick={() => onWarpAction('rekey', 'all')} disabled={actingNodeKey === 'all:rekey' || acting !== null}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 text-xs font-medium disabled:opacity-45">
              <RotateCcw className={`w-3.5 h-3.5 ${actingNodeKey === 'all:rekey' ? 'animate-spin' : ''}`} /><span>{actingNodeKey === 'all:rekey' ? '全集群换 IP 中...' : '全集群批量换 IP'}</span>
            </button>
          )}
          {switchingNode && <span className="inline-flex items-center gap-1 text-[11px] font-mono text-sky-300"><RefreshCw className="w-3 h-3 animate-spin" />切换中...</span>}
        </div>
      </div>

      {selectedNode === 'all' && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 pt-2 border-t border-slate-800/80">
          {clusterNodes.map((n) => {
            const healthy = Boolean(n.daemon?.tunnelHealthy), busyRekey = actingNodeKey === `${n.id}:rekey`, busyEnsure = actingNodeKey === `${n.id}:ensure`;
            return (
              <div key={`card-${n.id}`} className="p-3.5 rounded-xl bg-slate-950/65 border border-slate-800/90 flex flex-col justify-between gap-2.5">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2"><div className="flex items-center gap-1.5 min-w-0"><Server className="w-3.5 h-3.5 text-slate-400 shrink-0" /><span className="text-xs font-semibold text-white truncate">{n.isLocal ? '主控本机' : n.name}</span></div><span className={`px-1.5 py-0.5 rounded text-[10px] font-mono border shrink-0 ${healthy ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25' : 'bg-rose-500/10 text-rose-300 border-rose-500/25'}`}>{healthy ? 'WARP 就绪' : '未就绪'}</span></div>
                  <div className="text-[11px] font-mono text-slate-300 truncate">出口: {n.daemon?.warpIp ? `${n.daemon.warpIp}${n.daemon.warpLoc ? ` (${n.daemon.warpLoc})` : ''}` : n.daemon?.error || '未安装 / 待探测'}</div>
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-400"><span>策略: {n.mode === 'global_warp' ? '全局 WARP' : n.mode === 'bypass' ? '紧急旁路' : '按需分流'}</span><span>DC {n.dcConnCount} / WARP {n.warpConnCount}</span></div>
                </div>
                <div className="flex items-center justify-between gap-1.5 pt-2 border-t border-slate-800/70">
                  {healthy ? <button type="button" onClick={() => onWarpAction('rekey', n.id)} disabled={busyRekey || actingNodeKey !== null} className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-[11px] text-slate-200 disabled:opacity-45"><RotateCcw className={`w-3 h-3 text-amber-400 ${busyRekey ? 'animate-spin' : ''}`} /><span>{busyRekey ? '换 IP 中...' : '换 IP'}</span></button>
                    : <button type="button" onClick={() => onWarpAction('ensure', n.id)} disabled={busyEnsure || actingNodeKey !== null} className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/35 text-[11px] text-amber-200 disabled:opacity-45"><Wrench className={`w-3 h-3 ${busyEnsure ? 'animate-spin' : ''}`} /><span>{busyEnsure ? '部署中...' : '一键部署 WARP'}</span></button>}
                  <button type="button" onClick={() => onSelectNode(n.id)} className="px-2 py-1 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-slate-800 text-[11px] text-sky-300">单独配置 →</button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

const MODES: { id: WarpRoutingMode; label: string; icon: React.ComponentType<{ className?: string }>; activeCls: string; desc: string }[] = [
  { id: 'split', label: '原生优先 · 按需分流', icon: Split, activeCls: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/35 shadow-sm', desc: '未命中 WARP 规则的流量默认走 VPS 原生直出，兼顾速度与关键服务解锁' },
  { id: 'global_warp', label: '全局 WARP 接管', icon: Shield, activeCls: 'bg-amber-500/20 text-amber-300 border-amber-500/35 shadow-sm', desc: '除右下方「强制直出白名单」外，全站出站流量默认经 WARP 隐匿源站 IP' },
  { id: 'bypass', label: '紧急全直出旁路', icon: PauseCircle, activeCls: 'bg-rose-500/20 text-rose-300 border-rose-500/35 shadow-sm', desc: '紧急旁路中：所有 WARP 分流规则已临时挂起（配置安全保留，可随时一键恢复）' },
];

export const WarpHeroAndPresets: React.FC<{
  daemon?: WarpDaemonStatus; routing: WarpRoutingConfig; presets: WarpPresetItem[]; dcConnCount: number; warpConnCount: number;
  selectedNode: string; hasCluster: boolean; syncCluster: boolean; currentScopeLabel: string; saving: boolean;
  acting: 'rekey' | 'ensure' | 'enable_telemetry' | null;
  onModeChange: (mode: WarpRoutingMode) => void; onTogglePreset: (presetId: string) => void;
  onWarpAction: (action: 'rekey' | 'ensure') => void; onRefreshRouting: () => void;
}> = ({ daemon, routing, presets, dcConnCount, warpConnCount, selectedNode, hasCluster, syncCluster, currentScopeLabel, saving, acting, onModeChange, onTogglePreset, onWarpAction, onRefreshRouting }) => {
  const groupedPresets = useMemo(() => {
    const groups = [
      { key: 'ai', label: 'AI 大模型', icon: <Bot className="w-4 h-4 text-emerald-400" />, items: [] as WarpPresetItem[] },
      { key: 'streaming', label: '流媒体与成人内容', icon: <Film className="w-4 h-4 text-amber-400" />, items: [] as WarpPresetItem[] },
      { key: 'social', label: '社交与防风控', icon: <Users className="w-4 h-4 text-sky-400" />, items: [] as WarpPresetItem[] },
    ];
    for (const p of presets) (groups.find((x) => x.key === p.group) || groups[2]).items.push(p);
    return groups.filter((g) => g.items.length > 0);
  }, [presets]);
  const activeMode = MODES.find((m) => m.id === routing.mode) || MODES[0];

  return (
    <>
      {daemon && !daemon.tunnelHealthy && selectedNode !== 'all' && (
        <div className="p-4 sm:p-5 rounded-2xl border border-amber-500/40 bg-amber-950/25 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3"><div className="p-2 rounded-xl bg-amber-500/15 text-amber-400 border border-amber-500/30 shrink-0"><AlertTriangle className="w-5 h-5" /></div><div><h3 className="text-sm font-bold text-amber-200">[{currentScopeLabel}] WARP 隧道 (127.0.0.1:40000) 当前未就绪</h3><p className="text-xs text-amber-200/80 mt-1">{daemon.error || 'wireproxy 尚未安装或已停止运行'}。为防止流量切换后断网，系统已自动开启防黑洞保护，请先一键部署或拉起 WARP 服务。</p></div></div>
          <button type="button" onClick={() => onWarpAction('ensure')} disabled={acting === 'ensure'} className="flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold text-xs shrink-0 disabled:opacity-50"><Wrench className={`w-3.5 h-3.5 ${acting === 'ensure' ? 'animate-spin' : ''}`} /><span>{acting === 'ensure' ? '正在部署修复...' : '一键部署 / 修复该节点 WARP'}</span></button>
        </div>
      )}

      {daemon?.degradedFallback && (
        <div className="p-4 sm:p-5 rounded-2xl border border-sky-500/40 bg-sky-950/25 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3"><div className="p-2 rounded-xl bg-sky-500/15 text-sky-400 border border-sky-500/30 shrink-0"><ShieldCheck className="w-5 h-5" /></div><div><h3 className="text-sm font-bold text-sky-200 flex items-center gap-2 flex-wrap"><span>自动熔断保护生效中：已临时切回原生直出 (DC)</span>{daemon.lastHealedAt && <span className="px-2 py-0.5 rounded bg-sky-500/10 border border-sky-500/30 text-[10px] font-mono text-sky-300">{daemon.lastHealedAt}</span>}</h3><p className="text-xs text-sky-200/80 mt-1">{daemon.autoHealStatus || 'WARP 出口异常且多节点自动重连未恢复，系统已临时降级至 DC 直出保障 x.com/AI 不断网，原有配置已安全保留，后台探测恢复后将自动回切。'}</p></div></div>
          <button type="button" onClick={() => onWarpAction('rekey')} disabled={acting !== null} className="flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs shrink-0 disabled:opacity-50"><RotateCcw className={`w-3.5 h-3.5 ${acting === 'rekey' ? 'animate-spin' : ''}`} /><span>{acting === 'rekey' ? '正在重试换 IP...' : '立即更换 WARP IP 尝试恢复'}</span></button>
        </div>
      )}

      <div className="p-5 rounded-2xl glass-card space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="p-2 rounded-xl bg-amber-500/10 text-amber-400 border border-amber-500/20"><Split className="w-5 h-5" /></div>
              <div>
                <h2 className="text-lg font-semibold text-white tracking-tight flex items-center gap-2 flex-wrap">
                  <span>WARP 智能分流中心</span>
                  {hasCluster && <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-amber-500/10 text-amber-200 border border-amber-500/30">{selectedNode === 'all' ? '🌐 全集群统一编排' : syncCluster ? `🎯 ${currentScopeLabel} + 全集群同步` : `🖥 当前控制: ${currentScopeLabel}`}</span>}
                  <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono border ${daemon?.tunnelHealthy ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25' : 'bg-rose-500/10 text-rose-300 border-rose-500/25'}`}><span className={`w-1.5 h-1.5 rounded-full ${daemon?.tunnelHealthy ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'}`} />{selectedNode === 'all' ? daemon?.warpIp || '集群探测中' : daemon?.tunnelHealthy ? '127.0.0.1:40000 就绪' : '隧道未连通'}</span>
                  {saving && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono bg-sky-500/10 text-sky-300 border border-sky-500/25"><RefreshCw className="w-3 h-3 animate-spin" />正在热更新...</span>}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">{selectedNode === 'all' || syncCluster ? '当前更改将并发下发至主控与全部就绪子节点，每台节点自动保护各自域名并执行零断流热重载' : '采用 SIGHUP 零断流热重载 + 逐流精准切换，修改域名/预设后毫秒级生效且不影响其它活跃连接'}</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <span className="px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800 text-amber-300 break-all sm:break-normal">WARP 出口: {daemon?.warpIp ? `${daemon.warpIp}${daemon.warpLoc ? ` (${daemon.warpLoc})` : ''}` : '待探测'}</span>
              <span className="px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800 text-sky-300">直出 DC: {dcConnCount} 连</span>
              <span className="px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800 text-amber-300">WARP 分流: {warpConnCount} 连</span>
              <button type="button" onClick={() => onWarpAction('rekey')} disabled={acting !== null || !daemon?.installed} title="重新注册 WireGuard 身份以更换全新 Cloudflare WARP 出口 IP（失败自动回滚）" className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-slate-200 disabled:opacity-40"><RotateCcw className={`w-3 h-3 text-amber-400 ${acting === 'rekey' ? 'animate-spin' : ''}`} /><span>{acting === 'rekey' ? '正在换 IP...' : selectedNode === 'all' ? '全集群换 IP' : '更换 WARP IP'}</span></button>
              <button type="button" onClick={onRefreshRouting} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-slate-300"><RefreshCw className="w-3 h-3" /><span>刷新</span></button>
              {!daemon?.degradedFallback && daemon?.autoHealStatus && <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-[11px]" title={daemon.lastHealedAt ? `时间: ${daemon.lastHealedAt}` : undefined}><ShieldCheck className="w-3 h-3 shrink-0" /><span>{daemon.autoHealStatus}</span></span>}
            </div>
          </div>
          <div className="flex flex-col items-stretch sm:items-end gap-2 shrink-0">
            <div className="inline-flex flex-wrap sm:flex-nowrap p-1 rounded-xl bg-slate-950/90 border border-slate-800 gap-1">
              {MODES.map((m) => { const Icon = m.icon; return <button key={m.id} type="button" onClick={() => onModeChange(m.id)} className={`flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-all ${routing.mode === m.id ? m.activeCls : 'text-slate-400 hover:text-slate-200 border-transparent'}`}><Icon className="w-3.5 h-3.5" /><span>{m.label}</span></button>; })}
            </div>
            <p className="text-[11px] text-slate-400 text-left sm:text-right">{activeMode.desc}</p>
          </div>
        </div>
      </div>

      <div className="space-y-4">
        {groupedPresets.map((group) => (
          <div key={group.key} className="p-5 rounded-2xl glass-card space-y-3.5">
            <div className="flex items-center justify-between pb-2.5 border-b border-slate-800/80"><div className="flex items-center gap-2">{group.icon}<h3 className="text-sm font-semibold text-white">{group.label}</h3><span className="px-2 py-0.5 rounded-md bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-400">{group.items.filter((i) => i.enabled).length} / {group.items.length} 走 WARP</span></div>{routing.mode === 'bypass' && <span className="text-[11px] font-mono text-rose-300">旁路模式生效中</span>}</div>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {group.items.map((preset) => {
                const active = preset.enabled;
                return (
                  <div key={preset.id} className={`p-3.5 rounded-xl border transition-all flex flex-col justify-between gap-3 ${active ? 'bg-amber-500/8 border-amber-500/35 shadow-sm shadow-amber-500/5' : 'bg-slate-950/55 border-slate-800/80 hover:border-slate-700'}`}>
                    <div className="flex items-start justify-between gap-2"><div><div className="flex items-center gap-1.5 flex-wrap"><span className="text-sm font-semibold text-white">{preset.name}</span>{preset.id === 'missav' && <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">6 域全覆盖</span>}</div><p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{preset.description}</p></div><ToggleSwitch checked={active} onChange={() => onTogglePreset(preset.id)} label={preset.name} tone="cyan" /></div>
                    <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-800/60 text-[10px] font-mono"><span className="text-slate-500 truncate" title={preset.domainsSummary}>{preset.domainsSummary}</span><span className={`px-1.5 py-0.5 rounded shrink-0 border ${routing.mode === 'bypass' ? 'bg-slate-900 text-slate-500 border-slate-800' : active ? 'bg-amber-500/15 text-amber-300 border-amber-500/30' : 'bg-sky-500/10 text-sky-300 border-sky-500/25'}`}>{routing.mode === 'bypass' ? '已旁路' : active ? '⚡ WARP' : '原生直出'}</span></div>
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </>
  );
};

export const LiveConnectionsPanel: React.FC<{
  selectedNode: string; clusterNodes: WarpNodeSummary[]; connEnabled: boolean; connMsg: string; connections: ActiveDestinationGroup[];
  connQuery: string; setConnQuery: (q: string) => void; connFilter: 'all' | 'DC' | 'WARP'; setConnFilter: (f: 'all' | 'DC' | 'WARP') => void;
  autoRefreshConn: boolean; setAutoRefreshConn: React.Dispatch<React.SetStateAction<boolean>>; loadingConn: boolean;
  switchingTarget: string | null; routingMode: WarpRoutingMode; enablingTelemetry: boolean;
  onSelectNode: (nodeId: string) => void; onRefreshConnections: () => void; onEnableTelemetry: () => void; onQuickSwitch: (target: string, outbound: 'WARP' | 'DC') => void;
}> = ({ selectedNode, clusterNodes, connEnabled, connMsg, connections, connQuery, setConnQuery, connFilter, setConnFilter, autoRefreshConn, setAutoRefreshConn, loadingConn, switchingTarget, routingMode, enablingTelemetry, onSelectNode, onRefreshConnections, onEnableTelemetry, onQuickSwitch }) => (
  <div className="p-5 rounded-2xl glass-card space-y-4">
    <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
      <div className="flex items-center gap-2.5"><div className="p-1.5 rounded-xl bg-purple-500/10 text-purple-400 border border-purple-500/20"><Globe className="w-4 h-4" /></div><div><h3 className="text-sm font-semibold text-white flex items-center gap-2"><span>实时活跃连接透视与行内秒切</span><span className="px-2 py-0.5 rounded-full bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-400">{connections.length} 个活跃目标</span></h3><p className="text-[11px] text-slate-400">实时追踪当前节点访问的远端站点与出口（不展示客户端源 IP），发现卡顿/弹验证可直接点选切走 WARP</p></div></div>
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative"><Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" /><input type="text" value={connQuery} onChange={(e) => setConnQuery(e.target.value)} placeholder="筛选域名 / IP / 规则..." className="bg-slate-950 border border-slate-800 rounded-xl pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-amber-500/50 w-44 sm:w-56" /></div>
        <div className="inline-flex rounded-xl bg-slate-950 p-0.5 border border-slate-800 text-[11px]">{(['all', 'DC', 'WARP'] as const).map((f) => <button key={f} type="button" onClick={() => setConnFilter(f)} className={`px-2.5 py-1 rounded-lg font-medium ${connFilter === f ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'}`}>{f === 'all' ? '全部' : f === 'DC' ? '直出 DC' : 'WARP'}</button>)}</div>
        <button type="button" onClick={() => setAutoRefreshConn((v) => !v)} className={`px-2.5 py-1.5 rounded-xl border text-[11px] font-mono ${autoRefreshConn ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-slate-900 border-slate-800 text-slate-400'}`}>{autoRefreshConn ? '5s 自动刷新' : '已暂停刷新'}</button>
        <button type="button" onClick={onRefreshConnections} title="立即刷新活跃连接" className="p-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300"><RefreshCw className={`w-3.5 h-3.5 ${loadingConn ? 'animate-spin' : ''}`} /></button>
      </div>
    </div>
    {selectedNode === 'all' ? (
      <div className="p-5 rounded-xl bg-slate-950/60 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"><div className="text-xs text-slate-300">当前处于「全集群总览」视角，活跃连接按单机实时采集。点击任意节点即可实时透视该主机的出站连接并一键秒切：</div><div className="flex flex-wrap items-center gap-1.5 shrink-0">{clusterNodes.map((n) => <button key={`jump-${n.id}`} type="button" onClick={() => onSelectNode(n.id)} className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-xs text-sky-300 font-medium">{n.isLocal ? '主控本机' : n.name} ({n.dcConnCount + n.warpConnCount})</button>)}</div></div>
    ) : !connEnabled ? (
      <div className="p-5 rounded-xl bg-slate-950/60 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"><div className="text-xs text-slate-300">{connMsg || '当前节点 sing-box 尚未开启本地回环遥测接口 (127.0.0.1:9099)，无法透视实时连接。'}</div><button type="button" onClick={onEnableTelemetry} disabled={enablingTelemetry} className="px-3.5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shrink-0 disabled:opacity-50">{enablingTelemetry ? '正在开启...' : '一键开启该节点遥测'}</button></div>
    ) : connections.length === 0 ? <div className="py-8 text-center text-xs font-mono text-slate-500">当前无符合条件的活跃目标连接，客户端发起访问后将实时出现在此处</div> : (
      <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
        {connections.map((item) => {
          const isWarp = item.outbound === 'WARP', showRootBtn = !item.isIP && item.rootDomain && item.rootDomain !== item.target, primaryTarget = showRootBtn ? item.rootDomain : item.target;
          return (
            <div key={`${item.target}-${item.outbound}`} className="px-3.5 py-2.5 rounded-xl bg-slate-950/65 border border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-xs">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2 flex-wrap"><span className="font-mono font-semibold text-slate-100 truncate" title={item.target}>{item.target}</span>{showRootBtn && <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-400">主域 {item.rootDomain}</span>}<span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-purple-300">{item.protocol}</span><span className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${isWarp ? 'bg-amber-500/15 text-amber-300 border-amber-500/30' : 'bg-sky-500/15 text-sky-300 border-sky-500/30'}`}>{isWarp ? 'WARP' : '直出 DC'}</span></div>
                <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400 flex-wrap"><span>{item.connections} 条连接</span><span>累计 {formatBytes(item.totalBytes)}</span>{item.rule && <span className="text-slate-500 truncate">命中: {item.rule}</span>}</div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button type="button" disabled={switchingTarget === primaryTarget || routingMode === 'bypass'} onClick={() => onQuickSwitch(primaryTarget, isWarp ? 'DC' : 'WARP')} className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border disabled:opacity-45 ${isWarp ? 'bg-sky-500/10 hover:bg-sky-500/20 text-sky-300 border-sky-500/30' : 'bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border-amber-500/35'}`}><Zap className={`w-3 h-3 ${switchingTarget === primaryTarget ? 'animate-spin' : ''}`} /><span>{showRootBtn ? (isWarp ? '主域切回直出' : '主域切 WARP') : isWarp ? '切回直出' : '切走 WARP'}</span></button>
                {showRootBtn && <button type="button" disabled={switchingTarget === item.target || routingMode === 'bypass'} onClick={() => onQuickSwitch(`full:${item.target}`, isWarp ? 'DC' : 'WARP')} className="px-2 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-[10px] font-mono text-slate-300 disabled:opacity-45" title={`仅对精确域名 ${item.target} 进行分流`}>仅此子域</button>}
              </div>
            </div>
          );
        })}
      </div>
    )}
  </div>
);

const BucketCard: React.FC<{
  bucket: 'warp' | 'direct'; title: string; subtitle: React.ReactNode; icon: React.ReactNode; placeholder: string; emptyText: string;
  badgeCls: string; inputFocusCls: string; btnCls: string; previewCls: string; domainChipCls: string; cidrChipCls: string;
  removeTitle: string; domains: string[]; cidrs: string[]; onAdd: (raw: string) => void; onRemove: (kind: 'domain' | 'cidr', value: string) => void;
}> = ({ bucket, title, subtitle, icon, placeholder, emptyText, badgeCls, inputFocusCls, btnCls, previewCls, domainChipCls, cidrChipCls, removeTitle, domains, cidrs, onAdd, onRemove }) => {
  const [input, setInput] = useState(''), preview = useMemo(() => previewCleanRuleTarget(input), [input]);
  const submit = () => { if (input.trim()) { onAdd(input); setInput(''); } };
  return (
    <div className="p-5 rounded-2xl glass-card space-y-4">
      <div className="flex items-center justify-between pb-3 border-b border-slate-800/80"><div className="flex items-center gap-2">{icon}<div><h3 className="text-sm font-semibold text-white">{title}</h3><p className="text-[11px] text-slate-400">{subtitle}</p></div></div><span className={`px-2 py-0.5 rounded-md border text-[11px] font-mono ${badgeCls}`}>{domains.length + cidrs.length} 项</span></div>
      <div className="space-y-2">
        <div className="flex gap-2">
          <input type="text" value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); submit(); } }} placeholder={placeholder} className={`flex-1 bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none ${inputFocusCls}`} />
          <button type="button" onClick={submit} disabled={!input.trim()} className={`inline-flex items-center gap-1 px-3.5 py-2 rounded-xl text-slate-950 font-semibold text-xs disabled:opacity-40 shrink-0 ${btnCls}`}><Plus className="w-3.5 h-3.5" /><span>添加</span></button>
        </div>
        {preview && <div className={`text-[11px] font-mono flex items-center gap-1.5 ${previewCls}`}><CheckCircle2 className="w-3 h-3" /><span>将添加{bucket === 'warp' ? (preview.kind === 'cidr' ? ' IP/CIDR 规则' : '域名规则') : (preview.kind === 'cidr' ? ' IP/CIDR 白名单' : '直出域名白名单')}: <strong>{preview.value}</strong></span></div>}
      </div>
      <div className="flex flex-wrap gap-1.5 min-h-[44px] items-start">
        {domains.map((d) => <span key={`${bucket}-d-${d}`} className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono ${domainChipCls}`}><span>{d}</span><button type="button" onClick={() => onRemove('domain', d)} className="opacity-70 hover:text-rose-300" title={removeTitle}><Trash2 className="w-3 h-3" /></button></span>)}
        {cidrs.map((c) => <span key={`${bucket}-c-${c}`} className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono ${cidrChipCls}`}><span>CIDR {c}</span><button type="button" onClick={() => onRemove('cidr', c)} className="opacity-70 hover:text-rose-300" title={removeTitle}><Trash2 className="w-3 h-3" /></button></span>)}
        {domains.length + cidrs.length === 0 && <span className="text-xs font-mono text-slate-500">{emptyText}</span>}
      </div>
    </div>
  );
};

export const CustomRulesBuckets: React.FC<{
  routing: WarpRoutingConfig; onAddRules: (bucket: 'warp' | 'direct', rawText: string) => void; onRemoveRule: (bucket: 'warp' | 'direct', kind: 'domain' | 'cidr', value: string) => void;
}> = ({ routing, onAddRules, onRemoveRule }) => (
  <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
    <BucketCard bucket="warp" title="强制走 WARP 名单" icon={<Sparkles className="w-4 h-4 text-amber-400" />}
      subtitle={<>支持直接粘贴完整网址（自动提取域名）、<code className="text-amber-300">full:</code>、<code className="text-amber-300">keyword:</code> 或 IP/CIDR</>}
      placeholder="例如: missav.ws 或粘贴 https://missav.ws/dm13/... 或 198.51.100.0/24" emptyText="暂无自定义 WARP 规则"
      badgeCls="bg-amber-500/10 border-amber-500/25 text-amber-300" inputFocusCls="focus:border-amber-500/60" btnCls="bg-amber-500 hover:bg-amber-400" previewCls="text-amber-300/90"
      domainChipCls="bg-amber-500/10 border-amber-500/30 text-amber-200" cidrChipCls="bg-orange-500/10 border-orange-500/30 text-orange-200"
      removeTitle="移除规则" domains={routing.warpDomains || []} cidrs={routing.warpCidrs || []} onAdd={(raw) => onAddRules('warp', raw)} onRemove={(k, v) => onRemoveRule('warp', k, v)} />
    <BucketCard bucket="direct" title="强制原生直出白名单 (最高优先级)" icon={<ShieldCheck className="w-4 h-4 text-sky-400" />}
      subtitle="优先于全局 WARP 与预设规则执行，适合国内直连服务、银行或内部接口放行原生出口"
      placeholder="例如: direct.example.com 或 203.0.113.0/24" emptyText="暂无强制直出白名单"
      badgeCls="bg-sky-500/10 border-sky-500/25 text-sky-300" inputFocusCls="focus:border-sky-500/60" btnCls="bg-sky-500 hover:bg-sky-400" previewCls="text-sky-300/90"
      domainChipCls="bg-sky-500/10 border-sky-500/30 text-sky-200" cidrChipCls="bg-cyan-500/10 border-cyan-500/30 text-cyan-200"
      removeTitle="移除白名单" domains={routing.directDomains || []} cidrs={routing.directCidrs || []} onAdd={(raw) => onAddRules('direct', raw)} onRemove={(k, v) => onRemoveRule('direct', k, v)} />
  </div>
);
