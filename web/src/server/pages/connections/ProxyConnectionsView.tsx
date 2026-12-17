import React, { useMemo, useState } from 'react';
import { ArrowRight, Info, Search, Split, Trash2, XCircle } from 'lucide-react';
import { InfoBanner, formatBytes } from '../../../ui';
import type { CloseProxyFilter, ProxyConnectionItem, ProxyConnectionsSnapshot } from '../../types';

export const ProxyConnectionsView: React.FC<{
  proxy: ProxyConnectionsSnapshot;
  busyKey: string | null;
  onHoverRow: (hovering: boolean) => void;
  onSelectionChange: (count: number) => void;
  onInspect: (item: ProxyConnectionItem) => void;
  onCloseProxy: (payload: { id?: string; filter?: CloseProxyFilter }) => void;
  onQuickWarpSwitch: (domain: string, currentOutbound: string) => void;
  onSwitchToHost: () => void;
}> = ({
  proxy, busyKey, onHoverRow, onSelectionChange, onInspect,
  onCloseProxy, onQuickWarpSwitch, onSwitchToHost,
}) => {
  const [search, setSearch] = useState('');
  const [outbound, setOutbound] = useState('all');
  const [protocol, setProtocol] = useState('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());

  const items = proxy?.items || [];
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((it) => {
      if (outbound !== 'all' && it.outbound.toUpperCase() !== outbound) return false;
      if (protocol !== 'all' && it.protocol.toUpperCase() !== protocol) return false;
      if (!q) return true;
      return (
        it.host.toLowerCase().includes(q) ||
        it.target.toLowerCase().includes(q) ||
        it.destIp.toLowerCase().includes(q) ||
        it.sourceIp.toLowerCase().includes(q) ||
        (it.rule || '').toLowerCase().includes(q)
      );
    });
  }, [items, search, outbound, protocol]);

  const toggleId = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      onSelectionChange(next.size);
      return next;
    });
  };

  const clearSel = () => {
    setSelectedIds(new Set());
    onSelectionChange(0);
  };

  if (!proxy?.enabled) {
    return (
      <InfoBanner tone="warn" title="Clash API 本地遥测尚未开启">
        开启服务端 <code className="font-mono">127.0.0.1:9099</code> 遥测后可查看并踢断单条代理隧道（不影响现有节点与客户端配置）。可在「总览与监控」中一键无损开启。
      </InfoBanner>
    );
  }

  return (
    <div className="space-y-3">
      {proxy.sourceMode === 'caddy_l4_loopback' && (
        <InfoBanner
          tone="accent"
          icon={<Info className="w-4 h-4 text-cyan-400" />}
          actions={
            <button type="button" onClick={onSwitchToHost}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/35 text-xs text-cyan-200">
              <span>查看真实客户 IP (宿主机外网会话)</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          }
        >
          当前节点经由 Caddy L4 零侵入转发，Clash 内部入站源 IP 显示为 <code className="font-mono">127.0.0.1</code>，真实外部客户端/扫描器 IP 请在「宿主机外网会话」查看。
        </InfoBanner>
      )}

      <div className="p-3.5 rounded-2xl glass-card flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[220px]">
          <div className="relative flex-1 min-w-[180px] max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
            <input value={search} onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索目标域名 / IP / 分流规则..."
              className="w-full bg-slate-950/80 border border-slate-800 rounded-xl pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500 font-mono" />
          </div>
          <select value={outbound} onChange={(e) => setOutbound(e.target.value)}
            className="bg-slate-950/80 border border-slate-800 rounded-xl px-2.5 py-1.5 text-xs text-slate-200">
            <option value="all">全部出口</option>
            <option value="DIRECT">DIRECT 直出</option>
            <option value="WARP">WARP 隧道</option>
          </select>
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)}
            className="bg-slate-950/80 border border-slate-800 rounded-xl px-2.5 py-1.5 text-xs text-slate-200">
            <option value="all">全部协议</option>
            <option value="HYSTERIA2">HYSTERIA2</option>
            <option value="VLESS">VLESS / Reality</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedIds.size > 0 && (
            <button type="button"
              disabled={busyKey === 'close-batch'}
              onClick={() => {
                const ids = Array.from(selectedIds);
                onCloseProxy({ filter: { mode: 'ids', ids } });
                clearSel();
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-xs font-semibold text-rose-200 disabled:opacity-50">
              <XCircle className="w-3.5 h-3.5" />
              <span>断开选中 ({selectedIds.size})</span>
            </button>
          )}
          <button type="button"
            disabled={!items.length || busyKey === 'close-all'}
            onClick={() => {
              if (window.confirm(`确定要清空当前全部 ${items.length} 条代理活跃连接吗？`)) {
                onCloseProxy({ filter: { mode: 'all' } });
                clearSel();
              }
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-rose-950/40 border border-slate-800 hover:border-rose-500/30 text-xs text-slate-300 hover:text-rose-200 disabled:opacity-40">
            <Trash2 className="w-3.5 h-3.5" />
            <span>清空全部隧道</span>
          </button>
        </div>
      </div>

      <div className="rounded-2xl glass-card overflow-x-auto"
        onMouseEnter={() => onHoverRow(true)}
        onMouseLeave={() => onHoverRow(false)}>
        {!filtered.length ? (
          <div className="p-8 text-center text-xs text-slate-500 font-mono">
            {proxy.message || '当前过滤条件下无活跃代理隧道'}
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800/80 text-[11px] text-slate-400 font-mono bg-slate-950/40">
                <th className="py-2.5 px-3 w-8" />
                <th className="py-2.5 px-3">目标域名 / IP</th>
                <th className="py-2.5 px-3">入站协议</th>
                <th className="py-2.5 px-3">出口</th>
                <th className="py-2.5 px-3">规则</th>
                <th className="py-2.5 px-3">流量 / 时长</th>
                <th className="py-2.5 px-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {filtered.map((it) => {
                const isWarp = it.outbound.toUpperCase() === 'WARP';
                const checked = selectedIds.has(it.id);
                return (
                  <tr key={it.id} className="hover:bg-slate-900/60 transition-colors cursor-pointer" onClick={() => onInspect(it)}>
                    <td className="py-2.5 px-3" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={checked} onChange={() => toggleId(it.id)}
                        className="rounded border-slate-700 bg-slate-950 text-emerald-500" />
                    </td>
                    <td className="py-2.5 px-3 max-w-[260px]">
                      <div className="text-slate-100 font-semibold truncate">{it.host || it.target}:{it.destPort}</div>
                      <div className="text-[10px] text-slate-500 truncate">{it.network.toUpperCase()} · {it.destIp}</div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{it.protocol || it.inboundTag || '--'}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] border ${
                        isWarp ? 'bg-amber-500/15 text-amber-300 border-amber-500/30' : 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                      }`}>{it.outbound || 'DIRECT'}</span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400 max-w-[140px] truncate">{it.rule || '--'}</td>
                    <td className="py-2.5 px-3 text-slate-300">
                      <div>↑{formatBytes(it.uploadBytes)} ↓{formatBytes(it.downloadBytes)}</div>
                      <div className="text-[10px] text-slate-500">{it.durationSec}s</div>
                    </td>
                    <td className="py-2.5 px-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-1.5">
                        {it.rootDomain && !it.isIp && (
                          <button type="button" onClick={() => onQuickWarpSwitch(it.rootDomain, it.outbound)}
                            title={isWarp ? '切回直出' : '切走 WARP'}
                            className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-amber-300">
                            <Split className="w-3.5 h-3.5" />
                          </button>
                        )}
                        <button type="button" onClick={() => onCloseProxy({ id: it.id })}
                          disabled={busyKey === `close:${it.id}`}
                          className="px-2 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/25 text-[11px] font-sans text-rose-300">
                          断开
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
