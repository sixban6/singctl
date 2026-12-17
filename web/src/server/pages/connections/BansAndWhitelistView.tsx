import React, { useState } from 'react';
import { Ban, Plus, ShieldCheck, Trash2, Unlock } from 'lucide-react';
import type { GeoInfo, UnifiedBanRecord, WhitelistSnapshot } from '../../types';

const SCOPE_BADGE: Record<string, string> = {
  dynamic_v4: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  dynamic_v6: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  forever: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  fail2ban: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  webui_429: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
};

const fmtTTL = (sec?: number, builtin?: boolean): string => {
  if (builtin || !sec) return '永久生效';
  if (sec >= 86400) return `剩 ${Math.ceil(sec / 86400)} 天`;
  if (sec >= 3600) return `剩 ${Math.ceil(sec / 3600)} 小时`;
  return `剩 ${Math.max(1, Math.ceil(sec / 60))} 分钟`;
};

export const BansAndWhitelistView: React.FC<{
  bans: UnifiedBanRecord[];
  whitelist: WhitelistSnapshot;
  geoMap: Record<string, GeoInfo>;
  busyKey: string | null;
  onManualBan: (target: string, ttl: string, scope: 'local' | 'cluster') => void;
  onUnban: (target: string, scope: string, clusterWide: boolean) => void;
  onClearDynamicBans: () => void;
  onAddWhitelist: (target: string, clusterWide: boolean) => void;
  onRemoveWhitelist: (target: string, clusterWide: boolean) => void;
}> = ({
  bans, whitelist, geoMap, busyKey, onManualBan, onUnban, onClearDynamicBans, onAddWhitelist, onRemoveWhitelist,
}) => {
  const [banInput, setBanInput] = useState('');
  const [banTTL, setBanTTL] = useState('7d');
  const [banScope, setBanScope] = useState<'local' | 'cluster'>('local');
  const [wlInput, setWlInput] = useState('');
  const [wlCluster, setWlCluster] = useState(false);

  return (
    <div className="space-y-5">
      <div className="p-4 sm:p-5 rounded-2xl glass-card space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Ban className="w-4 h-4 text-rose-400" />
              <span>全链路活跃封禁账本 ({bans.length})</span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">统一聚合 nftables 动态/永久黑名单、fail2ban 监狱与面板 429 限流拦截</p>
          </div>
          <button type="button" onClick={onClearDynamicBans} disabled={busyKey === 'unban:all'}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-xs text-amber-200 disabled:opacity-50">
            <Trash2 className="w-3.5 h-3.5" />
            <span>清空动态封禁 (保留内置恶意段)</span>
          </button>
        </div>

        <form onSubmit={(e) => {
          e.preventDefault();
          if (banInput.trim()) { onManualBan(banInput.trim(), banTTL, banScope); setBanInput(''); }
        }} className="flex flex-wrap items-center gap-2 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
          <input value={banInput} onChange={(e) => setBanInput(e.target.value)}
            placeholder="输入要手动封禁的 IP 或 CIDR (如 203.0.113.0/24)..."
            className="flex-1 min-w-[210px] bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500" />
          <select value={banTTL} onChange={(e) => setBanTTL(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-xl px-2.5 py-1.5 text-xs text-slate-200">
            <option value="1h">1 小时</option>
            <option value="24h">24 小时</option>
            <option value="7d">7 天</option>
            <option value="30d">30 天</option>
            <option value="forever">永久持久化</option>
          </select>
          <select value={banScope} onChange={(e) => setBanScope(e.target.value as 'local' | 'cluster')}
            className="bg-slate-950 border border-slate-800 rounded-xl px-2.5 py-1.5 text-xs text-slate-200">
            <option value="local">仅当前节点</option>
            <option value="cluster">全舰队同步</option>
          </select>
          <button type="submit" disabled={!banInput.trim() || busyKey === 'ban:manual'}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500 hover:bg-rose-600 text-slate-950 font-semibold text-xs disabled:opacity-40">
            <Plus className="w-3.5 h-3.5" />
            <span>立即封禁</span>
          </button>
        </form>

        <div className="overflow-x-auto">
          {!bans.length ? (
            <div className="p-6 text-center text-xs text-slate-500 font-mono">当前无活跃封禁记录</div>
          ) : (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 text-[11px] text-slate-400 font-mono">
                  <th className="py-2 px-3">目标 IP / 网段</th>
                  <th className="py-2 px-3">拦截来源</th>
                  <th className="py-2 px-3">有效期</th>
                  <th className="py-2 px-3">说明</th>
                  <th className="py-2 px-3 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {bans.map((b) => {
                  const geo = geoMap[b.target];
                  return (
                    <tr key={`${b.target}-${b.scope}`} className="hover:bg-slate-900/50">
                      <td className="py-2 px-3 text-slate-100 font-semibold">
                        <div className="flex items-center gap-1.5">
                          {geo?.flag && <span>{geo.flag}</span>}
                          <span>{b.target}</span>
                          {b.builtin && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-slate-400 font-sans">内置</span>}
                        </div>
                      </td>
                      <td className="py-2 px-3">
                        <div className="flex flex-wrap gap-1">
                          {(b.sources || [b.scope]).map((src) => (
                            <span key={src} className={`px-2 py-0.5 rounded text-[10px] border ${SCOPE_BADGE[b.scope] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>{src}</span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2 px-3 text-slate-300 font-sans">{fmtTTL(b.expiresSec, b.builtin)}</td>
                      <td className="py-2 px-3 text-slate-400 font-sans max-w-[200px] truncate">{b.reason || geo?.geo || '--'}</td>
                      <td className="py-2 px-3 text-right font-sans">
                        <button type="button" onClick={() => onUnban(b.target, b.scope, false)}
                          disabled={busyKey === `unban:${b.target}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/25 text-[11px] text-emerald-300 disabled:opacity-50">
                          <Unlock className="w-3 h-3" />
                          <span>解封</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="p-4 sm:p-5 rounded-2xl glass-card space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>防火墙防自锁白名单</span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">同时同步至 nftables <code className="font-mono">@whitelist</code> 与 fail2ban <code className="font-mono">ignoreip</code>，避免管理员误封</p>
          </div>
        </div>

        <form onSubmit={(e) => {
          e.preventDefault();
          if (wlInput.trim()) { onAddWhitelist(wlInput.trim(), wlCluster); setWlInput(''); }
        }} className="flex flex-wrap items-center gap-2">
          <input value={wlInput} onChange={(e) => setWlInput(e.target.value)}
            placeholder="输入放行 IP 或 CIDR (如 198.51.100.10 或 198.51.100.0/24)..."
            className="flex-1 min-w-[220px] bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500" />
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 px-2">
            <input type="checkbox" checked={wlCluster} onChange={(e) => setWlCluster(e.target.checked)} className="rounded border-slate-700 bg-slate-950" />
            <span>同步全舰队</span>
          </label>
          <button type="submit" disabled={!wlInput.trim()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs disabled:opacity-40">
            <Plus className="w-3.5 h-3.5" />
            <span>添加白名单</span>
          </button>
        </form>

        <div className="space-y-2.5 text-xs">
          <div>
            <div className="text-[11px] text-slate-500 mb-1.5">系统内置私网安全白名单 (只读)</div>
            <div className="flex flex-wrap gap-1.5 font-mono">
              {(whitelist?.builtin || []).map((w) => (
                <span key={w} className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-400">{w}</span>
              ))}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-400 mb-1.5">自定义放行条目 ({(whitelist?.custom || []).length})</div>
            {!(whitelist?.custom || []).length ? (
              <div className="text-xs text-slate-500 font-mono">暂无自定义白名单条目</div>
            ) : (
              <div className="flex flex-wrap gap-2 font-mono">
                {whitelist.custom.map((w) => (
                  <span key={w} className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-emerald-200">
                    <span>{w}</span>
                    <button type="button" onClick={() => onRemoveWhitelist(w, false)} title="移除"
                      className="text-slate-400 hover:text-rose-300">
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
