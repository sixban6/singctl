import React, { useMemo, useState } from 'react';
import { Ban, CheckCircle2, Search, ShieldAlert, Zap } from 'lucide-react';
import type { GeoInfo, HostSocketItem, HostSocketsView } from '../../types';

type HostQuickFilter = 'all' | 'ssh' | 'syn' | 'suspect' | 'ingress';

const SERVICE_LABEL: Record<string, { label: string; cls: string }> = {
  ssh: { label: 'SSH 管理', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' },
  hy2: { label: 'Hysteria2', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' },
  vless: { label: 'VLESS', cls: 'bg-purple-500/15 text-purple-300 border-purple-500/30' },
  caddy: { label: 'Caddy HTTPS', cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30' },
  derp: { label: 'Tailscale DERP', cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30' },
  honeypot: { label: '高危诱捕', cls: 'bg-rose-500/20 text-rose-300 border-rose-500/35' },
};

export const HostConnectionsView: React.FC<{
  host: HostSocketsView;
  geoMap: Record<string, GeoInfo>;
  busyKey: string | null;
  onHoverRow: (hovering: boolean) => void;
  onInspect: (sock: HostSocketItem) => void;
  onKillSocket: (sock: HostSocketItem) => void;
  onOpenBanModal: (sock: HostSocketItem) => void;
  onWhitelistPeer: (peerIp: string) => void;
}> = ({
  host, geoMap, busyKey, onHoverRow, onInspect, onKillSocket, onOpenBanModal, onWhitelistPeer,
}) => {
  const [quick, setQuick] = useState<HostQuickFilter>('all');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (host?.items || []).filter((s) => {
      const svc = (s.service || '').toLowerCase();
      const st = (s.state || '').toUpperCase();
      if (quick === 'ssh' && svc !== 'ssh') return false;
      if (quick === 'syn' && st !== 'SYN-RECV') return false;
      if (quick === 'suspect' && st !== 'SYN-RECV' && svc !== 'honeypot' && svc !== 'ssh') return false;
      if (quick === 'ingress' && !['hy2', 'vless', 'caddy', 'derp'].includes(svc)) return false;
      if (!q) return true;
      return (
        s.peerIp.toLowerCase().includes(q) ||
        String(s.localPort).includes(q) ||
        (s.process || '').toLowerCase().includes(q) ||
        svc.includes(q)
      );
    });
  }, [host?.items, quick, search]);

  const filterChips: { k: HostQuickFilter; label: string }[] = [
    { k: 'all', label: '全部外网连接' },
    { k: 'ssh', label: `SSH (${(host?.sshPorts || [22]).join(',')})` },
    { k: 'syn', label: '半开 SYN-RECV' },
    { k: 'suspect', label: '高危/可疑源' },
    { k: 'ingress', label: '代理入口' },
  ];

  return (
    <div className="space-y-3">
      <div className="p-3.5 rounded-2xl glass-card flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {filterChips.map((c) => (
            <button key={c.k} type="button" onClick={() => setQuick(c.k)}
              className={`px-2.5 py-1 rounded-lg text-xs border transition-colors ${
                quick === c.k
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35 font-semibold'
                  : 'bg-slate-950/60 text-slate-400 border-slate-800 hover:text-white'
              }`}>
              {c.label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          {host?.truncated && (
            <span className="text-[11px] font-mono text-amber-300">
              已截断显示前 {host.items.length} / {host.totalRawSockets} 条
            </span>
          )}
          <div className="relative min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
            <input value={search} onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索对端 IP / 端口 / 进程..."
              className="w-full bg-slate-950/80 border border-slate-800 rounded-xl pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500 font-mono" />
          </div>
        </div>
      </div>

      <div className="rounded-2xl glass-card overflow-x-auto"
        onMouseEnter={() => onHoverRow(true)}
        onMouseLeave={() => onHoverRow(false)}>
        {!filtered.length ? (
          <div className="p-8 text-center text-xs text-slate-500 font-mono">当前筛选下无活跃外网 Socket</div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800/80 text-[11px] text-slate-400 font-mono bg-slate-950/40">
                <th className="py-2.5 px-3">对端 IP · 归属地</th>
                <th className="py-2.5 px-3">服务</th>
                <th className="py-2.5 px-3">本机端口</th>
                <th className="py-2.5 px-3">状态</th>
                <th className="py-2.5 px-3">进程 / PID</th>
                <th className="py-2.5 px-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {filtered.map((s, idx) => {
                const geo = geoMap[s.peerIp];
                const svcMeta = SERVICE_LABEL[(s.service || '').toLowerCase()];
                const isSyn = s.state.toUpperCase() === 'SYN-RECV';
                const rowKey = `${s.proto}-${s.localPort}-${s.peerIp}-${s.peerPort}-${idx}`;
                return (
                  <tr key={rowKey} className="hover:bg-slate-900/60 transition-colors cursor-pointer" onClick={() => onInspect(s)}>
                    <td className="py-2.5 px-3">
                      <div className="text-slate-100 font-semibold flex items-center gap-1.5">
                        {geo?.flag && <span>{geo.flag}</span>}
                        <span>{s.peerIp}</span>
                        <span className="text-slate-500 font-normal">:{s.peerPort}</span>
                        {isSyn && <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />}
                      </div>
                      <div className="text-[10px] text-slate-500 font-sans">{geo?.geo || geo?.country || '公网对端'}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      {svcMeta ? (
                        <span className={`px-2 py-0.5 rounded text-[10px] border font-sans ${svcMeta.cls}`}>{svcMeta.label}</span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] border bg-slate-900 border-slate-800 text-slate-400">{s.service || 'other'}</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{s.proto.toUpperCase()} :{s.localPort}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] border ${
                        isSyn ? 'bg-rose-500/20 text-rose-300 border-rose-500/35 font-semibold' : 'bg-slate-900 text-slate-300 border-slate-800'
                      }`}>{s.state}</span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400">{s.process || '--'}{s.pid ? ` (${s.pid})` : ''}</td>
                    <td className="py-2.5 px-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-1.5 font-sans">
                        <button type="button" onClick={() => onKillSocket(s)}
                          disabled={busyKey === `kill:${s.peerIp}`}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 disabled:opacity-50">
                          <Zap className="w-3 h-3 text-amber-400" />
                          <span>踢断</span>
                        </button>
                        <button type="button" onClick={() => onOpenBanModal(s)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-[11px] text-rose-200">
                          <Ban className="w-3 h-3" />
                          <span>拉黑并踢断</span>
                        </button>
                        <button type="button" onClick={() => onWhitelistPeer(s.peerIp)}
                          title="加入白名单并永久放行"
                          className="p-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/25 text-emerald-300">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
