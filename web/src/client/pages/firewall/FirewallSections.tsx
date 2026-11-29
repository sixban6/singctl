import React, { useMemo, useState } from 'react';
import {
  AlertTriangle, Ban, CheckCircle2, Flame, Lock, Plus, RefreshCw, RotateCcw, Search,
  ShieldAlert, ShieldCheck, Trash2, Unlock,
} from 'lucide-react';
import {
  Badge, Button, CopyButton, DataColumn, DataTable, FIELD_CLS, FormField, InfoBanner,
  OptionCardGrid, SectionCard, SegmentedTabs, SELECT_CLS, SlideDrawer, StatTile, formatBytes,
} from '../../../ui';
import { maskFullIP } from '../../../lib/privacyMask';
import { copyPlainText } from '../../lib/leakProbes';
import { FirewallBanItem, FirewallLogEvent, FirewallOverviewResponse } from '../../types';

export type BanScopeFilter = 'all' | 'dynamic_v4' | 'dynamic_v6' | 'forever';
export type RuleTabKey = 'bans' | 'whitelist' | 'ports';
export const DEFAULT_FALLBACK_PORTS = [20, 21, 22, 23, 25, 110, 465, 587, 993, 995, 1433, 1434, 1521, 3306, 3389, 6379];

const fmtNum = (n?: number) => Number(n || 0).toLocaleString('en-US');
const maskDisplayIP = (raw: string, privacyMask: boolean) => (!privacyMask || !raw ? raw : maskFullIP(raw));
const formatRemainingTTL = (sec?: number) => {
  const s = Number(sec || 0);
  if (s <= 0) return '永久';
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d}天${h}小时` : h > 0 ? `${h}小时${m}分` : `${Math.max(1, m)}分钟`;
};

const MODES: { key: 'standard' | 'minimal'; title: string; desc: string }[] = [
  { key: 'standard', title: '🛡️ 标准公网护盾（推荐）', desc: '永久威胁段拦截 + 高危管理端口诱捕（命中自动关 7 天）+ Ping 限频 + 白名单放行。' },
  { key: 'minimal', title: '🧱 极简黑名单模式', desc: '零端口诱捕，仅保留恶意网段 / 手动黑名单拦截与白名单放行，适合公网暴露非常规多端口场景。' },
];

export const FirewallOverviewSection: React.FC<{
  overview: FirewallOverviewResponse | null; supported: boolean; kernelActive: boolean; autostartEnabled: boolean;
  drifted: boolean; acting: boolean; isDisabledAll: boolean; privacyMask: boolean; modeInput: 'standard' | 'minimal';
  onSelectMode: (mode: 'standard' | 'minimal') => void; onApplyAndReload: () => void;
  onOpenDisableConfirm: () => void; onJumpToTab: (tab: RuleTabKey, scope?: BanScopeFilter) => void;
}> = ({ overview, supported, kernelActive, autostartEnabled, drifted, acting, isDisabledAll, privacyMask, modeInput, onSelectMode, onApplyAndReload, onOpenDisableConfirm, onJumpToTab }) => {
  const stats = overview?.stats, preflight = overview?.preflight;
  const trapPackets = (stats?.honeypotTcpV4?.packets || 0) + (stats?.honeypotUdpV4?.packets || 0) + (stats?.honeypotTcpV6?.packets || 0) + (stats?.honeypotUdpV6?.packets || 0);
  const dynamicPackets = (stats?.dynamicV4Blocked?.packets || 0) + (stats?.dynamicV6Blocked?.packets || 0);

  return (
    <>
      {drifted && (
        <InfoBanner tone="warn" icon={<AlertTriangle className="w-5 h-5" />}
          actions={<Button size="sm" variant="primary" disabled={isDisabledAll} onClick={onApplyAndReload}>{kernelActive ? '补齐自启保护' : '一键恢复内核表'}</Button>}>
          <strong className="text-primary">{kernelActive ? '检测到内核规则存活但缺少开机自启：' : '检测到自启脚本存在但内核安全表未加载：'}</strong>
          {kernelActive ? '路由器重启后防火墙加固可能不会自动恢复，建议点击右侧重新下发以注册自启。' : '当前网关处于无公网防火墙保护状态，可能因开机早期内核模块未就绪或规则被冲刷导致。'}
        </InfoBanner>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <StatTile label="累计拦截攻击包" icon={<ShieldAlert className="w-3.5 h-3.5 text-rose-400" />} value={kernelActive ? `${fmtNum(stats?.totalBlockedPackets)} 次` : '未加载'}
          sub={kernelActive ? `${formatBytes(stats?.totalBlockedBytes || 0)} · 永久 ${fmtNum(stats?.foreverBlocked?.packets)} / 动态 ${fmtNum(dynamicPackets)} / 诱捕 ${fmtNum(trapPackets)}` : '启用后将实时统计全网公网扫描拦截战果'} />
        <StatTile label="动态关押扫描器" icon={<Flame className="w-3.5 h-3.5 text-amber-400" />} value={kernelActive ? `${stats?.dynamicV4Count || 0} / ${stats?.dynamicV6Count || 0}` : '0 / 0'}
          sub={`IPv4 / IPv6 活跃封禁 · 命中诱捕自动关 ${overview?.config?.banTimeoutDays || 7} 天`} onClick={() => onJumpToTab('bans', 'dynamic_v4')} />
        <StatTile label="永久威胁黑段" icon={<Ban className="w-3.5 h-3.5 text-rose-400" />} value={kernelActive ? `${stats?.foreverCount || 0} 条` : '19 条预设'}
          sub="内置恶意扫描段 + 自定义永久封禁网段" onClick={() => onJumpToTab('bans', 'forever')} />
        <StatTile label="防自锁免检护栏" icon={<Lock className="w-3.5 h-3.5 text-emerald-400" />} value={`SSH ${preflight?.detectedSSHPorts?.length ? `:${preflight.detectedSSHPorts.join(',')}` : '已保护'}`}
          sub={`自动放行私网 · Tailscale · 白名单 ${kernelActive ? stats?.whitelistCount || 4 : 4} 项`} onClick={() => onJumpToTab('whitelist')} />
      </div>

      <SectionCard title="安全策略与防自锁预检" subtitle="每次启用或热重载均自动迁移保留现有 7 天动态黑名单与自定义白名单"
        icon={<ShieldCheck className="w-4 h-4 text-emerald-400" />} collapsible={kernelActive} defaultOpen={!kernelActive || drifted}>
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
            <InfoBanner tone="ok" icon={<CheckCircle2 className="w-4 h-4" />}><span className="font-semibold text-primary">SSH 端口自动豁免：</span>已探测活跃 SSH 端口 <code className="font-mono text-emerald-300">{preflight?.detectedSSHPorts?.join(', ') || '22'}</code>，不会纳入高危诱捕池。</InfoBanner>
            <InfoBanner tone="ok" icon={<CheckCircle2 className="w-4 h-4" />}><span className="font-semibold text-primary">内网与隧道全放行：</span>自动放行 <code className="font-mono">lo</code> / <code className="font-mono">tailscale0</code> / <code className="font-mono">100.64.0.0/10</code> 及 RFC1918 私网{preflight?.callerIp ? `（当前来源 ${maskDisplayIP(preflight.callerIp, privacyMask)}）` : ''}。</InfoBanner>
          </div>
          <OptionCardGrid options={MODES.map((m) => ({ key: m.key, title: m.title, desc: m.desc }))} selectedKey={modeInput} cols={2} onSelect={onSelectMode} />
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <Button variant="primary" disabled={isDisabledAll} loading={acting} onClick={onApplyAndReload}>{kernelActive ? '热重载并保留现有黑名单' : '启用防火墙加固'}</Button>
              {(kernelActive || autostartEnabled) && <Button variant="danger" disabled={isDisabledAll} onClick={onOpenDisableConfirm}>禁用并移除规则</Button>}
            </div>
            {!supported && <span className="text-xs text-muted">提示：nftables 护盾仅适用于 Linux / OpenWrt 网关。</span>}
          </div>
        </div>
      </SectionCard>
    </>
  );
};

export const FirewallGovernanceTabs: React.FC<{
  overview: FirewallOverviewResponse | null; loading: boolean; acting: boolean; busy: boolean; supported: boolean; kernelActive: boolean;
  isDisabledAll: boolean; privacyMask: boolean; activeTab: RuleTabKey; onActiveTabChange: (tab: RuleTabKey) => void;
  scopeFilter: BanScopeFilter; onScopeFilterChange: (scope: BanScopeFilter) => void; searchInput: string; onSearchInputChange: (v: string) => void;
  searchApplied: string; sortBy: 'expires' | 'target' | 'scope'; onSortByChange: (sort: 'expires' | 'target' | 'scope') => void;
  onPageChange: (nextPage: number) => void; modeInput: 'standard' | 'minimal'; timeoutDaysInput: number; onTimeoutDaysChange: (days: number) => void;
  pingLimitInput: number; onPingLimitChange: (rate: number) => void; selectedPorts: number[]; onResetDefaultPorts: () => void;
  onTogglePort: (port: number) => void; onAddCustomPort: (rawPort: string) => boolean;
  onManualBan: (target: string, scope: 'dynamic' | 'forever') => Promise<boolean>; onUnban: (item: FirewallBanItem) => void;
  onOpenClearDynamicConfirm: () => void; onWhitelistAction: (action: 'add' | 'remove', targetRaw: string) => Promise<boolean>; onSaveAndReload: () => void;
}> = ({
  overview, loading, acting, busy, supported, kernelActive, isDisabledAll, privacyMask, activeTab, onActiveTabChange,
  scopeFilter, onScopeFilterChange, searchInput, onSearchInputChange, searchApplied, sortBy, onSortByChange, onPageChange,
  modeInput, timeoutDaysInput, onTimeoutDaysChange, pingLimitInput, onPingLimitChange, selectedPorts, onResetDefaultPorts,
  onTogglePort, onAddCustomPort, onManualBan, onUnban, onOpenClearDynamicConfirm, onWhitelistAction, onSaveAndReload,
}) => {
  const [addBanOpen, setAddBanOpen] = useState(false), [banTargetInput, setBanTargetInput] = useState(''), [banScopeInput, setBanScopeInput] = useState<'dynamic' | 'forever'>('dynamic');
  const [whitelistInput, setWhitelistInput] = useState(''), [customPortInput, setCustomPortInput] = useState('');
  const stats = overview?.stats, preflight = overview?.preflight, totalDynamicCount = (stats?.dynamicV4Count || 0) + (stats?.dynamicV6Count || 0);
  const portLabelsMap = useMemo(() => new Map((overview?.portCatalog || []).map((e) => [e.port, e.label])), [overview?.portCatalog]);
  const allCatalogPorts = useMemo(() => {
    const s = new Set<number>([...(overview?.portCatalog || []).map((e) => e.port), ...selectedPorts, ...(preflight?.detectedSSHPorts || [])]);
    if (!s.size) DEFAULT_FALLBACK_PORTS.forEach((p) => s.add(p));
    return Array.from(s).sort((a, b) => a - b);
  }, [overview?.portCatalog, selectedPorts, preflight?.detectedSSHPorts]);
  const totalPages = Math.max(1, Math.ceil((overview?.bans?.total || 0) / (overview?.bans?.pageSize || 25)));
  const callerAlreadyWhitelisted = useMemo(() => {
    const cip = preflight?.callerIp;
    if (!cip || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1\d\d)|127\.|::1$|fc|fd|fe80:)/i.test(cip)) return true;
    return (overview?.whitelist?.custom || []).includes(cip) || (overview?.whitelist?.liveExtra || []).includes(cip);
  }, [preflight?.callerIp, overview?.whitelist]);

  const banColumns: DataColumn<FirewallBanItem>[] = [
    { key: 'target', header: '封禁 IP / 网段', render: (item) => <div className="flex items-center gap-2"><span className="font-mono text-xs font-semibold text-primary">{maskDisplayIP(item.target, privacyMask)}</span>{item.builtin && <Badge tone="neutral">内置威胁库</Badge>}</div> },
    { key: 'scope', header: '拦截集合', render: (item) => <Badge tone={item.scope === 'forever' ? 'danger' : item.scope === 'dynamic_v6' ? 'warn' : 'accent'}>{item.scope === 'forever' ? '永久威胁段' : item.scope === 'dynamic_v6' ? '动态 IPv6' : '动态 IPv4'}</Badge> },
    { key: 'expires', header: '剩余解封时间', align: 'right', render: (item) => <span className="font-mono tnum text-xs text-secondary whitespace-nowrap">{item.scope === 'forever' ? '永久有效' : formatRemainingTTL(item.expiresSec)}</span> },
    { key: 'actions', header: '操作', align: 'right', render: (item) => item.builtin ? <span className="text-[11px] text-muted">系统威胁库</span> : <Button size="xs" variant="ghost" disabled={acting || busy} icon={<Unlock className="w-3 h-3" />} onClick={() => onUnban(item)}>解封</Button> },
  ];

  return (
    <SectionCard title="规则与名单治理" subtitle="支持动态黑名单检索解封、自定义信任白名单与高危诱捕端口精细配置" icon={<Flame className="w-4 h-4" />}
      actions={
        <SegmentedTabs<RuleTabKey> value={activeTab} onChange={onActiveTabChange} items={[
          { key: 'bans', label: '封禁名单', badge: <Badge tone="neutral">{totalDynamicCount + (stats?.foreverCount || 0)}</Badge> },
          { key: 'whitelist', label: '信任白名单', badge: <Badge tone="neutral">{overview?.whitelist?.custom?.length || 0}</Badge> },
          { key: 'ports', label: '诱捕端口与参数', badge: <Badge tone={modeInput === 'minimal' ? 'warn' : 'neutral'}>{modeInput === 'minimal' ? '极简' : selectedPorts.length}</Badge> },
        ]} />
      }>
      {activeTab === 'bans' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {([['all', '全部'], ['dynamic_v4', `7天动态 IPv4 (${stats?.dynamicV4Count || 0})`], ['dynamic_v6', `7天动态 IPv6 (${stats?.dynamicV6Count || 0})`], ['forever', `永久威胁段 (${stats?.foreverCount || 0})`]] as [BanScopeFilter, string][]).map(([key, label]) => (
                <button key={key} type="button" onClick={() => onScopeFilterChange(key)} className={`px-2.5 py-1 rounded-lg text-xs border transition-colors cursor-pointer ${scopeFilter === key ? 'bg-accent/15 border-accent/40 text-accent font-semibold' : 'bg-surface2/60 border-subtle text-secondary hover:text-primary'}`}>{label}</button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="xs" variant="secondary" disabled={!supported} icon={<Plus className="w-3.5 h-3.5" />} onClick={() => setAddBanOpen((v) => !v)}>手动封禁 IP/CIDR</Button>
              {totalDynamicCount > 0 && <Button size="xs" variant="secondary" className="border-rose-500/35 text-rose-300 hover:bg-rose-500/15" disabled={isDisabledAll} icon={<Trash2 className="w-3.5 h-3.5" />} onClick={onOpenClearDynamicConfirm}>清空动态黑名单</Button>}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative flex-1 min-w-[200px]"><Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" /><input type="text" value={searchInput} onChange={(e) => onSearchInputChange(e.target.value)} placeholder="搜索 IP 或网段前缀（如 198.51.100 或 2001:db8:）…" className={`${FIELD_CLS} pl-8 font-mono`} /></div>
            <select value={sortBy} onChange={(e) => onSortByChange(e.target.value as 'expires' | 'target' | 'scope')} className={`${SELECT_CLS} w-auto`}>
              <option value="expires">最近触发优先 (TTL 最长)</option><option value="target">按 IP / 网段排序</option><option value="scope">按拦截集合分组</option>
            </select>
          </div>
          {addBanOpen && (
            <div className="rounded-xl border border-accent/35 bg-surface2/80 p-3.5 flex flex-wrap items-end gap-2.5">
              <FormField label="待封禁公网 IP 或 CIDR 网段（严禁私网/当前访问 IP）" className="flex-1 min-w-[200px]"><input type="text" value={banTargetInput} onChange={(e) => setBanTargetInput(e.target.value)} placeholder="如 198.51.100.42 或 203.0.113.0/24" className={`${FIELD_CLS} bg-surface1 font-mono`} /></FormField>
              <FormField label="封禁周期"><select value={banScopeInput} onChange={(e) => setBanScopeInput(e.target.value as 'dynamic' | 'forever')} className={`${SELECT_CLS} bg-surface1`}><option value="dynamic">{timeoutDaysInput} 天动态黑名单（单 IP）</option><option value="forever">永久威胁段（IPv4/CIDR 落盘）</option></select></FormField>
              <Button size="sm" variant="danger" disabled={acting} onClick={async () => { if (await onManualBan(banTargetInput, banScopeInput)) { setBanTargetInput(''); setAddBanOpen(false); } }}>立即封禁</Button>
            </div>
          )}
          <DataTable columns={banColumns} rows={overview?.bans?.items || []} rowKey={(item) => `${item.scope}|${item.target}`} loading={loading} compact
            emptyText={kernelActive ? (searchApplied ? '没有匹配的封禁 IP 或网段' : '当前该分类暂无封禁记录') : '防火墙尚未在内核启用（点击上方「启用防火墙加固」即可开启）'}
            footerSlot={(overview?.bans?.total || 0) > 0 ? (
              <div className="border-t border-subtle bg-surface2/40 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                <span>共 {fmtNum(overview?.bans?.total)} 条记录 · 第 {overview?.bans?.page || 1} / {totalPages} 页</span>
                <div className="flex items-center gap-1.5">
                  <Button size="xs" variant="secondary" disabled={loading || (overview?.bans?.page || 1) <= 1} onClick={() => onPageChange(Math.max(1, (overview?.bans?.page || 1) - 1))}>上一页</Button>
                  <Button size="xs" variant="secondary" disabled={loading || (overview?.bans?.page || 1) >= totalPages} onClick={() => onPageChange(Math.min(totalPages, (overview?.bans?.page || 1) + 1))}>下一页</Button>
                </div>
              </div>
            ) : undefined} />
        </div>
      )}

      {activeTab === 'whitelist' && (
        <div className="space-y-4">
          <div className="space-y-2">
            <div className="text-xs font-semibold text-primary flex items-center gap-1.5"><Lock className="w-3.5 h-3.5 text-emerald-400" /><span>系统内置防锁死网段（只读豁免，任何操作均不会误封）</span></div>
            <div className="flex flex-wrap gap-2">{(overview?.whitelist?.builtin || []).map((cidr) => <span key={cidr} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-emerald-500/25 bg-emerald-500/10 font-mono text-xs text-emerald-300"><Lock className="w-3 h-3" />{cidr}</span>)}</div>
          </div>
          <div className="space-y-2.5 pt-2 border-t border-subtle">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-primary">用户自定义信任白名单（持久化至 singctl.yaml）</span>
              {preflight?.callerIp && !callerAlreadyWhitelisted && <Button size="xs" variant="secondary" disabled={acting} icon={<Plus className="w-3 h-3" />} onClick={() => void onWhitelistAction('add', preflight.callerIp!)}>一键加入当前来源 {maskDisplayIP(preflight.callerIp, privacyMask)}</Button>}
            </div>
            <div className="flex flex-wrap gap-2">
              {!(overview?.whitelist?.custom || []).length ? <span className="text-xs text-muted">暂无自定义白名单条目。</span>
                : (overview?.whitelist?.custom || []).map((entry) => <span key={entry} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-subtle bg-surface2 font-mono text-xs text-primary">{maskDisplayIP(entry, privacyMask)}<button type="button" disabled={acting} onClick={() => void onWhitelistAction('remove', entry)} title="移出白名单" className="text-muted hover:text-rose-400 cursor-pointer">×</button></span>)}
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <input type="text" value={whitelistInput} onChange={(e) => setWhitelistInput(e.target.value)} placeholder="输入信任 IP 或 CIDR 网段（如 198.51.100.10 或 2001:db8::/48）" className={`${FIELD_CLS} flex-1 min-w-[220px] font-mono`} />
              <Button size="sm" variant="primary" disabled={acting} icon={<Plus className="w-3.5 h-3.5" />} onClick={async () => { if (await onWhitelistAction('add', whitelistInput)) setWhitelistInput(''); }}>加入白名单</Button>
            </div>
          </div>
          {(overview?.whitelist?.liveExtra || []).length > 0 && (
            <div className="rounded-xl border border-subtle bg-surface2/50 p-3 space-y-2">
              <div className="text-[11px] text-muted">以下条目当前存在于内核运行态 <code className="font-mono">whitelist_ip</code> 中（非本面板配置写入，可点击「固化」存入配置或移出）：</div>
              <div className="flex flex-wrap gap-2">
                {(overview?.whitelist?.liveExtra || []).map((entry) => (
                  <span key={entry} className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg border border-amber-500/25 bg-amber-500/10 font-mono text-xs text-amber-200">
                    <span>{maskDisplayIP(entry, privacyMask)}</span>
                    <button type="button" disabled={acting} onClick={() => void onWhitelistAction('add', entry)} className="text-[11px] text-emerald-300 hover:underline cursor-pointer">固化</button>
                    <button type="button" disabled={acting} onClick={() => void onWhitelistAction('remove', entry)} className="text-[11px] text-rose-300 hover:underline cursor-pointer">移出</button>
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'ports' && (
        <div className="space-y-4">
          {modeInput === 'minimal' && <InfoBanner tone="warn">当前选择了「极简黑名单模式」：下方高危端口诱捕仅暂存配置，需切换回「标准公网护盾」后才会写入内核诱捕。</InfoBanner>}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-primary">高危管理端口诱捕池（公网主动探测这些端口将被自动关入动态黑名单）</span>
              <button type="button" onClick={onResetDefaultPorts} className="inline-flex items-center gap-1 text-[11px] text-accent hover:underline cursor-pointer"><RotateCcw className="w-3 h-3" />恢复默认端口集</button>
            </div>
            <div className="flex flex-wrap gap-2">
              {allCatalogPorts.map((port) => {
                const isSSH = preflight?.detectedSSHPorts?.includes(port), isExempt = preflight?.exemptServicePorts?.includes(port);
                const active = selectedPorts.includes(port) && !isSSH && !isExempt, label = portLabelsMap.get(port);
                return (
                  <button key={port} type="button" disabled={Boolean(isSSH || isExempt)} onClick={() => onTogglePort(port)}
                    title={isSSH ? '本机活跃 SSH 端口，已强制锁定豁免防止锁死' : isExempt ? '核心网关服务端口，禁止诱捕' : '点击切换是否纳入公网诱捕'}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs transition-all ${isSSH ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300 cursor-not-allowed' : active ? 'border-accent/50 bg-accent/15 text-primary font-semibold cursor-pointer' : 'border-subtle bg-surface2/50 text-muted hover:text-secondary cursor-pointer'}`}>
                    {isSSH && <Lock className="w-3 h-3 text-emerald-400" />}<span className="font-mono">{port}</span>{label && <span className="text-[10.5px] opacity-80">{label}</span>}{isSSH && <span className="text-[10px] text-emerald-300">(SSH豁免)</span>}
                  </button>
                );
              })}
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <input type="number" min={1} max={65535} value={customPortInput} onChange={(e) => setCustomPortInput(e.target.value)} placeholder="自定义端口 (如 5900 VNC)" className={`${FIELD_CLS} w-48 font-mono`} />
              <Button size="xs" variant="secondary" icon={<Plus className="w-3 h-3" />} onClick={() => { if (onAddCustomPort(customPortInput)) setCustomPortInput(''); }}>添加诱捕端口</Button>
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-subtle">
            <FormField label="动态黑名单封禁周期"><select value={timeoutDaysInput} onChange={(e) => onTimeoutDaysChange(Number(e.target.value))} className={SELECT_CLS}>{[1, 3, 7, 14, 30].map((d) => <option key={d} value={d}>{d} 天 {d === 7 ? '(默认推荐)' : ''}</option>)}</select></FormField>
            <FormField label="ICMP Ping 每秒允许上限"><select value={pingLimitInput} onChange={(e) => onPingLimitChange(Number(e.target.value))} className={SELECT_CLS}>{[5, 10, 20, 50].map((r) => <option key={r} value={r}>{r} 次/秒 {r === 10 ? '(默认推荐)' : ''}</option>)}</select></FormField>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <span className="text-[11px] text-muted">保存并热重载时会自动迁移当前动态黑名单与计数器结构，不影响正常隧道连接。</span>
            <Button size="sm" variant="primary" disabled={isDisabledAll} loading={acting} onClick={onSaveAndReload}>保存并热重载规则</Button>
          </div>
        </div>
      )}
    </SectionCard>
  );
};

export const FirewallLogsDrawer: React.FC<{
  open: boolean; logs: FirewallLogEvent[]; logsLoading: boolean; privacyMask: boolean; onClose: () => void; onReload: () => void;
}> = ({ open, logs, logsLoading, privacyMask, onClose, onReload }) => (
  <SlideDrawer open={open} onClose={onClose} size="md" title="实时防火墙拦截日志 ([NFT])" subtitle="已自动剥离本机公网入口 IP（DST），仅展示攻击来源、入站接口与目标端口"
    footer={<div className="flex items-center justify-between gap-2"><span className="text-[11px] text-muted">最近最多展示 50 条内核拦截记录</span><Button size="sm" variant="secondary" loading={logsLoading} icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={onReload}>刷新日志</Button></div>}>
    {logsLoading ? <div className="py-12 text-center text-xs text-muted">正在读取内核日志…</div>
      : !logs.length ? <div className="py-12 text-center text-xs text-muted">近期系统日志缓冲区暂无 <code className="font-mono">[NFT]</code> 拦截事件。</div>
      : (
        <div className="space-y-2">
          {logs.map((ev, idx) => (
            <div key={`${ev.time}-${ev.srcIp}-${idx}`} className="rounded-xl border border-subtle bg-surface2/60 p-3 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2"><Badge tone={ev.category.includes('永久') ? 'danger' : ev.category.includes('诱捕') ? 'warn' : 'accent'}>{ev.category}</Badge><span className="font-mono font-semibold text-primary">{maskDisplayIP(ev.srcIp, privacyMask)}</span></div>
                <span className="font-mono text-[10.5px] text-muted">{ev.time || '—'}</span>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-secondary">{ev.iface && <span>接口: {ev.iface}</span>}{ev.proto && <span>协议: {ev.proto}</span>}{ev.dstPort ? <span>探测端口: :{ev.dstPort}</span> : null}</div>
            </div>
          ))}
        </div>
      )}
  </SlideDrawer>
);

const TABLES_INFO = [
  ['inet fw4', 'OpenWrt 基础区域转发与 LAN/WAN 路由控制；', 'text-primary'],
  ['inet sing-box', '透明代理分流（TProxy 劫持）；', 'text-primary'],
  ['inet singctl_audit_throttle', '特定 IoT/流目标的不断网速率封顶；', 'text-primary'],
  ['inet security', '本页面托管的公网入口防扫描护盾，停用时整表销毁，不影响上述任何业务表。', 'text-emerald-300'],
];

export const FirewallRulesDrawer: React.FC<{ open: boolean; overview: FirewallOverviewResponse | null; onClose: () => void }> = ({ open, overview, onClose }) => (
  <SlideDrawer open={open} onClose={onClose} size="lg" title="内核 nftables 规则透视 (table inet security)" subtitle="长动态集合已自动折叠摘要，避免浏览器渲染卡顿"
    footer={<div className="flex items-center justify-between gap-2"><span className="text-[11px] text-muted">共存内核表：{overview?.preflight?.coexistingTables?.join(' · ') || 'inet security'}</span><CopyButton text={overview?.compactRuleText || ''} label="复制规则骨架" copiedLabel="已复制" toastMsg="已复制规则骨架文本" copyFn={copyPlainText} variant="secondary" size="sm" /></div>}>
    <div className="space-y-4">
      <div className="rounded-xl border border-subtle bg-surface2/60 p-3.5 text-xs text-secondary leading-relaxed space-y-1.5">
        <div className="font-semibold text-primary">多表隔离协作架构（零冲突、卸载零残留）</div>
        {TABLES_INFO.map(([name, desc, cls]) => <p key={name}>• <code className={`font-mono ${cls}`}>{name}</code>：{desc}</p>)}
      </div>
      <pre className="p-3.5 rounded-xl bg-[#070a10] border border-subtle text-[11px] font-mono text-slate-300 overflow-x-auto max-h-[55vh] whitespace-pre-wrap break-all leading-relaxed">{overview?.compactRuleText || '当前内核未加载 table inet security'}</pre>
    </div>
  </SlideDrawer>
);
