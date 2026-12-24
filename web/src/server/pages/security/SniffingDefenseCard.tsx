import React, { useMemo, useState } from 'react';
import { Ban, RefreshCw, Search, Server, ShieldAlert, ShieldCheck } from 'lucide-react';
import { DataColumn, DataTable, FIELD_CLS, SELECT_CLS } from '../../../ui';
import { SniffSummary } from '../../types';

interface NodeRef { id: string; name: string; host?: string }
type IPItem = NonNullable<SniffSummary['topIPs']>[number];
type SubnetItem = NonNullable<SniffSummary['topSubnets']>[number];

const NodeChips: React.FC<{ nodes?: NodeRef[] }> = ({ nodes }) => (
  <div className="flex flex-wrap gap-1 font-sans">
    {(nodes?.length ? nodes : [{ id: 'local', name: '本机网关' }]).map((n) => <span key={n.id} className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30 text-[10px] font-medium whitespace-nowrap">{n.name}</span>)}
  </div>
);

const THREAT_BADGE_MAP: Record<string, { label: string; cls: string }> = {
  slow_scan: { label: '慢速扫描 slow_scan', cls: 'bg-orange-500/20 text-orange-300 border-orange-500/30' },
  cross_node_slow_scan: { label: '跨节点慢扫 cross_node_slow_scan', cls: 'bg-rose-500/25 text-rose-200 border-rose-500/40' },
  daily_ssh_cap: { label: '单日上限 daily_ssh_cap', cls: 'bg-fuchsia-500/20 text-fuchsia-300 border-fuchsia-500/35' },
};

const ThreatBadges: React.FC<{ primary?: string; types?: string[]; distinctInvalidUsers?: number }> = ({ primary, types, distinctInvalidUsers }) => {
  const uniq = Array.from(new Set([...(types || []), ...(primary ? [primary] : [])])).filter(Boolean);
  if (!uniq.length && !distinctInvalidUsers) return null;
  return (
    <>
      {uniq.map((t) => {
        const meta = THREAT_BADGE_MAP[t] || { label: t, cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30' };
        return <span key={t} className={`px-2 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${meta.cls}`}>{meta.label}</span>;
      })}
      {Boolean(distinctInvalidUsers && distinctInvalidUsers > 0) && (
        <span className="px-1.5 py-0.5 rounded bg-slate-800/90 text-amber-200 border border-amber-500/30 text-[10px] font-mono whitespace-nowrap">不同账号 {distinctInvalidUsers} 个</span>
      )}
    </>
  );
};

const Pager: React.FC<{ total: number; unit: string; page: number; totalPages: number; pageSize: number; onPage: (p: number) => void }> = ({ total, unit, page, totalPages, pageSize, onPage }) => (
  <div className="mt-3 pt-3 border-t border-slate-800/80 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-400">
    <div>共筛选出 <span className="text-white font-mono font-semibold">{total}</span> {unit}{pageSize > 0 && `（当前第 ${page} / ${totalPages} 页）`}</div>
    {pageSize > 0 && totalPages > 1 && (
      <div className="flex items-center gap-1.5">
        {[{ label: '上一页', next: Math.max(1, page - 1), disabled: page <= 1 }, { label: '下一页', next: Math.min(totalPages, page + 1), disabled: page >= totalPages }].map((b) => (
          <button key={b.label} type="button" disabled={b.disabled} onClick={() => onPage(b.next)} className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 disabled:opacity-40">{b.label}</button>
        ))}
      </div>
    )}
  </div>
);

function sortByTimeAndCount<T extends { firstSeen?: string; lastSeen?: string }>(list: T[], sortBy: 'hits' | 'lastSeen' | 'firstSeen', fallbackCmp: (a: T, b: T) => number): T[] {
  return [...list].sort((a, b) => {
    if (sortBy === 'lastSeen') { const c = (b.lastSeen || '').localeCompare(a.lastSeen || ''); if (c !== 0) return c; }
    else if (sortBy === 'firstSeen') { const c = (b.firstSeen || '').localeCompare(a.firstSeen || ''); if (c !== 0) return c; }
    const fb = fallbackCmp(a, b);
    return fb !== 0 ? fb : (b.lastSeen || '').localeCompare(a.lastSeen || '');
  });
}

export const SniffingDefenseCard: React.FC<{
  sniffSummary: SniffSummary | null; loadingSniff: boolean; selectedSniffNode: string; syncBlockCluster: boolean;
  setSyncBlockCluster: (v: boolean) => void; blockingTarget: string | null; unbanningIP: string | null;
  onSelectSniffNode: (nodeId: string) => void; onRefreshSniffers: () => void;
  onBlockSniffer: (target: string, onClearInput?: () => void) => void; onUnban: (ipOrCidr: string) => void;
}> = ({ sniffSummary, loadingSniff, selectedSniffNode, syncBlockCluster, setSyncBlockCluster, blockingTarget, unbanningIP, onSelectSniffNode, onRefreshSniffers, onBlockSniffer, onUnban }) => {
  const [sniffTab, setSniffTab] = useState<'ip' | 'subnet' | 'country'>('ip'), [sniffSearch, setSniffSearch] = useState('');
  const [sniffStatusFilter, setSniffStatusFilter] = useState<'all' | 'banned' | 'masqueraded' | 'observing'>('all');
  const [sniffSortBy, setSniffSortBy] = useState<'hits' | 'lastSeen' | 'firstSeen'>('lastSeen');
  const [sniffPageSize, setSniffPageSize] = useState(20), [sniffPage, setSniffPage] = useState(1), [manualBlockInput, setManualBlockInput] = useState('');

  const sniffNodeOptions = sniffSummary?.nodes?.length ? sniffSummary.nodes : [
    { id: 'all', name: '全集群汇总', online: true, totalSniffIPs: sniffSummary?.totalSniffIPs || 0, totalSubnets: sniffSummary?.totalSubnets || 0, totalBanned: sniffSummary?.totalBannedIPs || 0 },
    { id: 'local', name: '本机网关', online: true, totalSniffIPs: sniffSummary?.totalSniffIPs || 0, totalSubnets: sniffSummary?.totalSubnets || 0, totalBanned: sniffSummary?.totalBannedIPs || 0 },
  ];

  const q = sniffSearch.trim().toLowerCase();
  const filteredSniffIPs = useMemo(() => sortByTimeAndCount((sniffSummary?.topIPs || []).filter((item) => {
    if (sniffStatusFilter !== 'all' && item.status !== sniffStatusFilter) return false;
    if (!q) return true;
    const nodeNames = (item.nodes || []).map((n) => `${n.name} ${n.id} ${n.host || ''}`).join(' ');
    const threatText = `${item.threatType || ''} ${(item.threatTypes || []).join(' ')}`;
    return `${item.ip} ${item.subnet} ${item.vector} ${item.scannerTag || ''} ${threatText} ${item.country || ''} ${item.geo || ''} ${item.isp || ''} ${nodeNames}`.toLowerCase().includes(q);
  }), sniffSortBy, (a, b) => b.hits - a.hits), [sniffSummary?.topIPs, q, sniffStatusFilter, sniffSortBy]);

  const filteredSniffSubnets = useMemo(() => sortByTimeAndCount((sniffSummary?.topSubnets || []).filter((sub) => {
    if (sniffStatusFilter === 'banned' && sub.status !== 'banned') return false;
    if (sniffStatusFilter === 'masqueraded' && sub.status === 'banned') return false;
    if (!q) return true;
    const nodeNames = (sub.nodes || []).map((n) => `${n.name} ${n.id}`).join(' ');
    return `${sub.cidr} ${sub.country || ''} ${sub.isp || ''} ${sub.scannerTag || ''} ${(sub.sampleIPs || []).join(' ')} ${nodeNames}`.toLowerCase().includes(q);
  }), sniffSortBy, (a, b) => b.uniqueIPs - a.uniqueIPs || b.totalHits - a.totalHits), [sniffSummary?.topSubnets, q, sniffStatusFilter, sniffSortBy]);

  const slicePage = <T,>(arr: T[]) => {
    const totalPages = sniffPageSize > 0 ? Math.max(1, Math.ceil(arr.length / sniffPageSize)) : 1, safePage = Math.min(sniffPage, totalPages);
    return { totalPages, safePage, rows: sniffPageSize > 0 ? arr.slice((safePage - 1) * sniffPageSize, safePage * sniffPageSize) : arr };
  };
  const ipPage = slicePage(filteredSniffIPs), subnetPage = slicePage(filteredSniffSubnets);

  const ipCols: DataColumn<IPItem>[] = [
    { key: 'ip', header: '活跃嗅探源 IP', render: (i) => <div className="flex items-center gap-2 flex-wrap text-white font-semibold"><span>{i.ip}</span>{(i.flag || i.geo || i.isp) && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-800/90 border border-slate-700/60 text-[10px] text-slate-300 font-sans font-normal">{i.flag && <span>{i.flag}</span>}{i.geo && <span>{i.geo}</span>}{i.isp && <span className="text-slate-400">· {i.isp}</span>}</span>}</div> },
    { key: 'nodes', header: '受探主机', render: (i) => <NodeChips nodes={i.nodes} /> },
    { key: 'subnet', header: '所属 /24 网段', className: 'text-amber-300 whitespace-nowrap', render: (i) => i.subnet },
    { key: 'vector', header: '探测特征与指纹', render: (i) => <div className="flex items-center gap-1.5 flex-wrap font-sans">{i.scannerTag && <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[10px] font-semibold">{i.scannerTag}</span>}<ThreatBadges primary={i.threatType} types={i.threatTypes} distinctInvalidUsers={i.distinctInvalidUsers} /><span className="text-slate-300">{i.vector}</span></div> },
    { key: 'hits', header: '命中数', className: 'text-slate-200 whitespace-nowrap', render: (i) => `${i.hits} 次` },
    { key: 'firstSeen', header: '开始时间 (首次)', className: 'text-slate-400 whitespace-nowrap', render: (i) => i.firstSeen || i.lastSeen || '--' },
    { key: 'lastSeen', header: '最近时间 (最后)', className: 'text-emerald-300 whitespace-nowrap', render: (i) => i.lastSeen || '--' },
    { key: 'status', header: '当前状态', className: 'whitespace-nowrap', render: (i) => i.status === 'banned' ? <span className="px-2 py-0.5 rounded-md bg-rose-500/20 text-rose-300 border border-rose-500/30 text-[11px]">已拉黑拦截</span> : i.status === 'masqueraded' ? <span className="px-2 py-0.5 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/25 text-[11px]">已回落伪装</span> : <span className="px-2 py-0.5 rounded-md bg-slate-800 text-slate-300 border border-slate-700 text-[11px]">观察中</span> },
    { key: 'act', header: '主动防御操作', align: 'right', className: 'whitespace-nowrap', render: (i) => (
      <div className="inline-flex items-center justify-end gap-1.5 flex-wrap font-sans">
        {i.status === 'banned' ? <button type="button" onClick={() => onUnban(i.ip)} disabled={unbanningIP === i.ip} className="px-2.5 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/30 text-emerald-300 text-[11px] font-medium disabled:opacity-50">{unbanningIP === i.ip ? '解封中...' : '解除封禁'}</button>
          : <button type="button" onClick={() => onBlockSniffer(i.ip)} disabled={blockingTarget === i.ip} className="px-2.5 py-1 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/30 text-rose-300 text-[11px] font-medium disabled:opacity-50">{blockingTarget === i.ip ? '拉黑中...' : '一键拉黑 IP'}</button>}
        {i.subnet && <button type="button" onClick={() => onBlockSniffer(i.subnet)} disabled={blockingTarget === i.subnet} className="px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-300 text-[11px] font-medium disabled:opacity-50">{blockingTarget === i.subnet ? '封网段中...' : '一键拉黑 /24 段'}</button>}
      </div>
    )},
  ];

  const subnetCols: DataColumn<SubnetItem>[] = [
    { key: 'cidr', header: '活跃嗅探 IP 段 (/24)', className: 'text-amber-300 font-semibold whitespace-nowrap', render: (s) => s.cidr },
    { key: 'nodes', header: '受探主机', render: (s) => <NodeChips nodes={s.nodes} /> },
    { key: 'uniqueIPs', header: '段内独立 IP 数', className: 'text-white whitespace-nowrap', render: (s) => `${s.uniqueIPs} 个 IP` },
    { key: 'totalHits', header: '累计探测次数', className: 'text-slate-300 whitespace-nowrap', render: (s) => `${s.totalHits} 次` },
    { key: 'geo', header: '归属国家与组织指纹', render: (s) => <div className="flex items-center gap-1.5 flex-wrap font-sans">{s.flag && <span>{s.flag}</span>}{s.country && <span className="text-slate-200">{s.country}</span>}{s.scannerTag && <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[10px] font-semibold">{s.scannerTag}</span>}{s.isp && <span className="text-slate-400 text-[11px]">· {s.isp}</span>}</div> },
    { key: 'firstSeen', header: '开始时间 (首次)', className: 'text-slate-400 whitespace-nowrap', render: (s) => s.firstSeen || s.lastSeen || '--' },
    { key: 'lastSeen', header: '最近时间 (最后)', className: 'text-emerald-300 whitespace-nowrap', render: (s) => s.lastSeen || '--' },
    { key: 'status', header: '状态', className: 'whitespace-nowrap', render: (s) => s.status === 'banned' ? <span className="px-2 py-0.5 rounded-md bg-rose-500/20 text-rose-300 border border-rose-500/30 text-[11px]">全段已封禁</span> : s.status === 'partial' ? <span className="px-2 py-0.5 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/25 text-[11px]">部分已封 ({s.bannedCount}/{s.uniqueIPs})</span> : <span className="px-2 py-0.5 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/25 text-[11px]">活跃扫描段</span> },
    { key: 'act', header: '网段级封禁操作', align: 'right', className: 'whitespace-nowrap font-sans', render: (s) => s.status === 'banned' ? <button type="button" onClick={() => onUnban(s.cidr)} disabled={unbanningIP === s.cidr} className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/30 text-emerald-300 text-xs font-medium disabled:opacity-50">{unbanningIP === s.cidr ? '正在解封网段...' : '解除网段封禁'}</button> : <button type="button" onClick={() => onBlockSniffer(s.cidr)} disabled={blockingTarget === s.cidr} className="px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/30 text-rose-300 text-xs font-medium disabled:opacity-50">{blockingTarget === s.cidr ? '正在封禁网段...' : `一键拉黑 ${s.cidr}`}</button> },
  ];

  return (
    <div className="p-4 sm:p-6 rounded-2xl glass-card">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-amber-400 text-xs font-semibold uppercase tracking-wider mb-1"><ShieldAlert className="w-3.5 h-3.5" /><span>集群主动探测与嗅探态势感知</span></div>
          <h3 className="text-lg sm:text-xl font-bold text-white tracking-tight flex flex-wrap items-center gap-2"><span>集群活跃嗅探追踪与网段防御</span><span className="px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 text-xs font-semibold font-mono">{sniffSummary?.totalSniffIPs || 0} 嗅探 IP · {sniffSummary?.totalSubnets || 0} 个 /24 段 · {sniffSummary?.totalCountries || 0} 个国家</span>{sniffSummary?.dailySshCap ? <span className="px-2 py-0.5 rounded-full bg-slate-800/90 text-slate-300 border border-slate-700 text-[11px] font-mono font-normal">SSH 慢扫: {sniffSummary.slowScanMode === 'auto_ban' ? '自动封禁' : '仅告警'} · 上限 {sniffSummary.dailySshCap}/天</span> : null}</h3>
          <p className="text-xs text-slate-400 mt-0.5">支持按全集群或单台主机分视角查看全部嗅探源、首次开始时间与最近活跃时间；自动剔除合法代理客户端，支持一键拉黑单点 IP 或整个 <code className="text-amber-300 font-mono">/24</code> 扫描段。</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start lg:self-auto">
          <div className="inline-flex rounded-xl bg-slate-950/80 p-1 border border-slate-800 text-xs">
            {([{ id: 'ip', label: `活跃嗅探 IP (${sniffSummary?.topIPs?.length || 0})`, activeCls: 'bg-rose-500/20 text-rose-300 border border-rose-500/30' }, { id: 'subnet', label: `活跃嗅探 IP段 (${sniffSummary?.topSubnets?.length || 0})`, activeCls: 'bg-amber-500/20 text-amber-300 border border-amber-500/30' }, { id: 'country', label: `活跃嗅探国 (${sniffSummary?.topCountries?.length || 0})`, activeCls: 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/30' }] as const).map((t) => (
              <button key={t.id} type="button" onClick={() => { setSniffTab(t.id); if (t.id !== 'country') setSniffPage(1); }} className={`px-3 py-1 rounded-lg font-medium transition-all ${sniffTab === t.id ? t.activeCls : 'text-slate-400 hover:text-slate-200'}`}>{t.label}</button>
            ))}
          </div>
          <button type="button" onClick={onRefreshSniffers} disabled={loadingSniff} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${loadingSniff ? 'animate-spin' : ''}`} /><span>刷新态势</span></button>
        </div>
      </div>

      {sniffSummary?.threats && sniffSummary.threats.length > 0 && (
        <div className="mt-4 p-3 rounded-xl bg-rose-950/25 border border-rose-500/30 space-y-2">
          <div className="flex items-center justify-between gap-2 text-xs font-semibold text-rose-200">
            <span className="flex items-center gap-1.5"><ShieldAlert className="w-3.5 h-3.5 text-rose-400" />SSH 慢速扫描与单日上限告警（{sniffSummary.threats.length} 个源 IP）</span>
            <span className="text-[11px] font-mono text-rose-300/80">{sniffSummary.slowScanMode === 'auto_ban' ? '自动封禁模式' : 'observe 仅告警模式'}</span>
          </div>
          <div className="flex flex-col gap-1.5">
            {sniffSummary.threats.slice(0, 8).map((th) => (
              <div key={th.ip} className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono font-semibold text-white">{th.ip}</span>
                  <ThreatBadges primary={th.threatType} types={th.threatTypes} distinctInvalidUsers={th.distinctInvalidUsers} />
                  <span className="text-[11px] text-slate-400 font-mono">{th.events24h} 次/24h · {th.nodeCount} 节点</span>
                </div>
                <button type="button" onClick={() => onBlockSniffer(th.ip)} disabled={blockingTarget === th.ip} className="px-2 py-0.5 rounded bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/30 text-rose-200 text-[11px] font-medium disabled:opacity-50">{blockingTarget === th.ip ? '封禁中...' : `拉黑 (${th.recommendedBanTtl || '7d'})`}</button>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-2 bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-400 px-2 shrink-0"><Server className="w-3.5 h-3.5 text-emerald-400" /><span>查看主机视角:</span></div>
        <div className="flex flex-wrap items-center gap-1.5">
          {sniffNodeOptions.map((node) => (
            <button key={node.id} type="button" onClick={() => { setSniffPage(1); onSelectSniffNode(node.id); }} className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${selectedSniffNode === node.id ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-sm' : 'bg-slate-900/90 hover:bg-slate-800 text-slate-300 border border-slate-800'}`}>
              <span className={`w-1.5 h-1.5 rounded-full ${node.online !== false ? 'bg-emerald-400' : 'bg-slate-500'}`} /><span>{node.name}</span><span className="px-1.5 rounded bg-slate-950/70 text-[10px] font-mono text-slate-300">{node.totalSniffIPs} IP</span>
            </button>
          ))}
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 xl:grid-cols-12 gap-2.5">
        <div className="xl:col-span-6 flex flex-col sm:flex-row items-stretch sm:items-center gap-2 bg-slate-950/50 p-2.5 rounded-xl border border-slate-800/80">
          <input type="text" value={manualBlockInput} onChange={(e) => setManualBlockInput(e.target.value)} placeholder="输入异常嗅探 IP 或 /24 网段 (如 198.51.100.42 或 198.51.100.0/24)" className={`${FIELD_CLS} flex-1 font-mono`} />
          <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer select-none px-1 shrink-0"><input type="checkbox" checked={syncBlockCluster} onChange={(e) => setSyncBlockCluster(e.target.checked)} className="rounded border-slate-700 bg-slate-900 text-rose-500" /><span>全集群同步拉黑</span></label>
          <button type="button" onClick={() => onBlockSniffer(manualBlockInput, () => setManualBlockInput(''))} disabled={!manualBlockInput.trim() || blockingTarget !== null} className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/30 text-rose-200 text-xs font-semibold disabled:opacity-50 shrink-0"><Ban className="w-3.5 h-3.5" /><span>{blockingTarget === manualBlockInput.trim() ? '正在拉黑...' : '一键拉黑'}</span></button>
        </div>
        <div className="xl:col-span-6 flex flex-wrap items-center gap-2 bg-slate-950/50 p-2.5 rounded-xl border border-slate-800/80">
          <div className="relative flex-1 min-w-[160px]"><Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" /><input type="text" value={sniffSearch} onChange={(e) => { setSniffSearch(e.target.value); setSniffPage(1); }} placeholder="筛选 IP / 网段 / 国家 / 指纹 / 主机..." className={`${FIELD_CLS} pl-8 font-mono`} /></div>
          <select value={sniffStatusFilter} onChange={(e) => { setSniffStatusFilter(e.target.value as any); setSniffPage(1); }} className={SELECT_CLS}><option value="all">全部状态</option><option value="banned">已拉黑拦截</option><option value="masqueraded">已回落伪装</option><option value="observing">观察中</option></select>
          <select value={sniffSortBy} onChange={(e) => { setSniffSortBy(e.target.value as any); setSniffPage(1); }} className={SELECT_CLS}><option value="lastSeen">按最近时间排序</option><option value="firstSeen">按开始时间排序</option><option value="hits">按命中次数排序</option></select>
          <select value={sniffPageSize} onChange={(e) => { setSniffPageSize(Number(e.target.value)); setSniffPage(1); }} className={SELECT_CLS}><option value={20}>每页 20 条</option><option value={50}>每页 50 条</option><option value={100}>每页 100 条</option><option value={0}>显示全部</option></select>
        </div>
      </div>

      <div className="mt-4">
        {sniffTab === 'ip' && (filteredSniffIPs.length === 0 ? (
          <div className="py-8 text-center rounded-xl bg-slate-950/40 border border-slate-800/80"><ShieldCheck className="w-9 h-9 text-emerald-400 mx-auto mb-2 opacity-80" /><div className="text-sm font-semibold text-slate-200">{sniffSearch || sniffStatusFilter !== 'all' ? '未找到匹配筛选条件的嗅探 IP' : '当前视角未捕获到外部活跃嗅探 IP'}</div><p className="text-xs text-slate-500 mt-1 max-w-md mx-auto px-3">当外部扫描器试探高危端口、回落伪装站或爆破密码时，将在此处实时汇总每个 IP 的开始时间、最近时间与受探主机。</p></div>
        ) : <><DataTable columns={ipCols} rows={ipPage.rows} rowKey={(i) => i.ip} compact /><Pager total={filteredSniffIPs.length} unit="个嗅探 IP" page={ipPage.safePage} totalPages={ipPage.totalPages} pageSize={sniffPageSize} onPage={setSniffPage} /></>)}

        {sniffTab === 'subnet' && (filteredSniffSubnets.length === 0 ? <div className="py-8 text-center rounded-xl bg-slate-950/40 border border-slate-800/80 text-xs text-slate-400">当前视角暂无活跃 /24 嗅探网段记录</div>
          : <><DataTable columns={subnetCols} rows={subnetPage.rows} rowKey={(s) => s.cidr} compact /><Pager total={filteredSniffSubnets.length} unit="个 /24 嗅探网段" page={subnetPage.safePage} totalPages={subnetPage.totalPages} pageSize={sniffPageSize} onPage={setSniffPage} /></>)}

        {sniffTab === 'country' && (!sniffSummary?.topCountries?.length ? <div className="py-8 text-center rounded-xl bg-slate-950/40 border border-slate-800/80 text-xs text-slate-400">当前暂无活跃嗅探国统计数据</div> : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {sniffSummary.topCountries.map((c) => (
              <div key={c.countryCode} className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between"><span className="text-sm font-semibold text-white">{c.flag ? `${c.flag} ` : ''}{c.country}</span><span className="text-xs font-mono text-indigo-300 font-bold">{c.ratioPercent}%</span></div>
                <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden"><div className="bg-indigo-500 h-full rounded-full" style={{ width: `${Math.min(100, Math.max(5, c.ratioPercent))}%` }} /></div>
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400"><span>独立 IP: {c.uniqueIPs}</span><span>涉及 /24 段: {c.uniqueSubnets}</span><span>命中: {c.totalHits}</span></div>
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
};
