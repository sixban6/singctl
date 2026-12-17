import React from 'react';
import {
  Activity, Ban, Globe, Pause, Play, RefreshCw, ShieldAlert, ShieldCheck, Users, Wifi,
} from 'lucide-react';
import { SegmentedTabs } from '../../../ui';
import type { ConnectionFleetNodeMeta, ConnectionKPI, NodeConnectionsSnapshot } from '../../types';

export type ConnViewTab = 'proxy' | 'host' | 'bans';

const fmtRate = (bps: number): string => {
  const bits = Math.max(0, bps) * 8;
  if (bits >= 1_000_000_000) return `${(bits / 1_000_000_000).toFixed(2)} Gbps`;
  if (bits >= 1_000_000) return `${(bits / 1_000_000).toFixed(2)} Mbps`;
  if (bits >= 1_000) return `${(bits / 1_000).toFixed(1)} Kbps`;
  return `${Math.round(bits)} bps`;
};

export const ConnectionsHeaderAndKpi: React.FC<{
  selectedNode: string;
  onSelectNode: (nodeId: string) => void;
  fleetNodes: ConnectionFleetNodeMeta[];
  view: ConnViewTab;
  onChangeView: (view: ConnViewTab) => void;
  paused: boolean;
  autoFrozen: boolean;
  streamLive: boolean;
  refreshing: boolean;
  onTogglePause: () => void;
  onManualRefresh: () => void;
  snapshot: NodeConnectionsSnapshot | null;
}> = ({
  selectedNode, onSelectNode, fleetNodes, view, onChangeView,
  paused, autoFrozen, streamLive, refreshing, onTogglePause, onManualRefresh, snapshot,
}) => {
  const kpi: ConnectionKPI = snapshot?.kpi || {
    proxyActive: 0, proxyHy2: 0, proxyReality: 0,
    hostExternal: 0, hostSsh: 0, hostSynRecv: 0,
    suspectPeers: 0, activeBans: 0, whitelistCount: 0,
    upBps: 0, downBps: 0,
  };

  return (
    <div className="space-y-4">
      <div className="p-4 sm:p-5 rounded-2xl glass-card flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base sm:text-lg font-semibold text-white flex items-center gap-2">
              <Activity className="w-5 h-5 text-emerald-400" />
              <span>服务端实时连接与封禁管控</span>
            </h2>
            <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-mono border ${
              paused || autoFrozen
                ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                : streamLive
                  ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25'
                  : 'bg-sky-500/10 text-sky-300 border-sky-500/25'
            }`}>
              <span className={`w-1.5 h-1.5 rounded-full ${paused || autoFrozen ? 'bg-amber-400' : 'bg-emerald-400 animate-pulse'}`} />
              {paused ? '已手动暂停' : autoFrozen ? '交互冻结' : streamLive ? 'LIVE SSE' : 'POLL 3s'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button type="button" onClick={() => onSelectNode('local')}
              className={`px-2.5 py-1 rounded-lg text-xs font-mono border transition-colors ${
                selectedNode === 'local'
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35 font-semibold'
                  : 'bg-slate-900/70 text-slate-400 border-slate-800 hover:text-white'
              }`}>
              主控本机 (local)
            </button>
            {fleetNodes.map((n) => (
              <button key={n.id} type="button" onClick={() => onSelectNode(n.id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-mono border transition-colors ${
                  selectedNode === n.id
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35 font-semibold'
                    : 'bg-slate-900/70 text-slate-400 border-slate-800 hover:text-white'
                }`}>
                <span className={`w-1.5 h-1.5 rounded-full ${n.online ? 'bg-emerald-400' : 'bg-slate-500'}`} />
                <span>{n.name || n.id}</span>
                {n.fwDrift && <span className="text-amber-400" title="防火墙模板漂移">!</span>}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button type="button" onClick={onTogglePause}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border text-xs font-medium transition-colors ${
              paused
                ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-700/70 text-slate-300'
            }`}>
            {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            <span>{paused ? '恢复实时' : '暂停刷新'}</span>
          </button>
          <button type="button" onClick={onManualRefresh} disabled={refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-xs font-medium text-slate-200 disabled:opacity-50">
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-emerald-400' : ''}`} />
            <span>立即刷新</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="p-3.5 rounded-2xl glass-card">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>代理活跃隧道</span>
            <Wifi className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="text-xl font-bold font-mono text-white mt-1">{kpi.proxyActive}</div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">
            HY2 {kpi.proxyHy2} · Reality {kpi.proxyReality} · ↓{fmtRate(kpi.downBps)}
          </div>
        </div>

        <div className="p-3.5 rounded-2xl glass-card">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>宿主机外网会话</span>
            <Globe className="w-3.5 h-3.5 text-sky-400" />
          </div>
          <div className="text-xl font-bold font-mono text-sky-300 mt-1">{kpi.hostExternal}</div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">
            SSH {kpi.hostSsh} · SYN-RECV {kpi.hostSynRecv}
          </div>
        </div>

        <div className="p-3.5 rounded-2xl glass-card">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>可疑扫描 / 爆破源</span>
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
          </div>
          <div className={`text-xl font-bold font-mono mt-1 ${kpi.suspectPeers > 0 ? 'text-amber-300' : 'text-emerald-400'}`}>
            {kpi.suspectPeers}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">
            {kpi.hostSynRecv > 0 ? '含半开 SYN-RECV 探测' : '实时监测 SSH/诱捕端口'}
          </div>
        </div>

        <div className="p-3.5 rounded-2xl glass-card">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>全链路封禁 / 白名单</span>
            <Ban className="w-3.5 h-3.5 text-rose-400" />
          </div>
          <div className="text-xl font-bold font-mono text-rose-300 mt-1">
            {kpi.activeBans} <span className="text-xs text-slate-500 font-normal">/ WL {kpi.whitelistCount}</span>
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">
            nftables · fail2ban · WebUI 429
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedTabs<ConnViewTab>
          value={view}
          onChange={onChangeView}
          items={[
            { key: 'proxy', label: '代理隧道连接', icon: <Wifi className="w-3.5 h-3.5" />, badge: <span className="text-[10px] font-mono opacity-80">({kpi.proxyActive})</span> },
            { key: 'host', label: '宿主机外网会话', icon: <Users className="w-3.5 h-3.5" />, badge: <span className="text-[10px] font-mono opacity-80">({kpi.hostExternal})</span> },
            { key: 'bans', label: '封禁与白名单', icon: <ShieldCheck className="w-3.5 h-3.5" />, badge: <span className="text-[10px] font-mono opacity-80">({kpi.activeBans})</span> },
          ]}
        />
        {snapshot?.fetchedAt && (
          <span className="text-[11px] font-mono text-slate-500">
            快照时间: {snapshot.fetchedAt.replace('T', ' ').slice(0, 19)}
          </span>
        )}
      </div>
    </div>
  );
};
