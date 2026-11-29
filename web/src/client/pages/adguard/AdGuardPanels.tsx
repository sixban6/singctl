import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle, BarChart3, Check, CheckCircle2, ChevronDown, ChevronUp, Globe, Layers,
  Plus, RefreshCw, RotateCcw, Save, Server, Shield, ShieldAlert, ShieldBan, ShieldCheck, Trash2, TrendingUp, Trophy, Zap,
} from 'lucide-react';
import { Badge, Button, FIELD_CLS, InfoBanner, SectionCard, StatTile, useToast } from '../../../ui';
import { errorMessage, useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import {
  DNSBypassGuardSnapshot, DNSCapabilities, DNSDomainStat, DNSOverviewSnapshot,
  DNSUpstreamMode, DNSUpstreamProbeItem, UpstreamProbeReport,
} from '../../types';
import {
  formatNumber, getUpstreamModeBadgeText, getUpstreamModeOptions, isPureIPUpstreamAddress,
  normalizeUpstreamMode, resolveActiveEngine,
} from './adguardHelpers';

export const DNSStatsCard: React.FC<{
  snap: DNSOverviewSnapshot | null; probe: UpstreamProbeReport | null; probing: boolean;
  mutating: boolean; canMutate: boolean; onWhitelist: (action: 'add' | 'remove', domain: string) => Promise<boolean>;
}> = ({ snap, probe, probing, mutating, canMutate, onWhitelist }) => {
  const activeEngine = resolveActiveEngine(snap), stats = snap?.stats;
  const sourceLabel = snap?.statsSourceLabel || (activeEngine === 'adguard' ? 'AdGuard Home 逐包 DNS 统计' : 'SmartDNS 内存盘逐包审计');
  const sourceBadge = snap?.statsSource === 'adguard_api' ? 'AdGuard API' : snap?.statsSource === 'smartdns_audit' ? '内存盘审计' : activeEngine === 'adguard' ? 'AdGuard API' : '内存盘审计';
  const topQueried: DNSDomainStat[] = stats?.topQueriedDomains || [], topBlocked: DNSDomainStat[] = stats?.topBlockedDomains || [];
  const maxQ = useMemo(() => topQueried.reduce((a, i) => Math.max(a, i.count), 1), [topQueried]);
  const maxB = useMemo(() => topBlocked.reduce((a, i) => Math.max(a, i.count), 1), [topBlocked]);
  const wlSet = useMemo(() => new Set((snap?.whitelistedDomains || []).map((d) => d.toLowerCase())), [snap?.whitelistedDomains]);
  const probeVal = probing ? '并发测速中…' : probe?.fastestLatencyMs ? `${probe.fastestLatencyMs} ms` : probe?.healthy ? `${probe.latencyMs} ms` : '--';

  const renderRank = (items: DNSDomainStat[], max: number, color: string, isBlocked: boolean) => (
    <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
      {items.map((item, idx) => (
        <div key={`${item.domain}-${idx}`} className="space-y-1">
          <div className="flex items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 min-w-0 flex-1">
              <span className="w-5 text-[11px] font-mono text-muted tnum shrink-0">#{idx + 1}</span>
              <span className="font-mono text-primary truncate" title={item.domain}>{item.domain}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span className="font-mono text-[11px] text-secondary tnum">{formatNumber(item.count)} 次</span>
              {isBlocked && (wlSet.has(item.domain.toLowerCase()) ? <Badge tone="ok">已放行</Badge>
                : <Button size="xs" variant="ghost" disabled={mutating || !canMutate} onClick={() => void onWhitelist('add', item.domain)}>放行</Button>)}
            </div>
          </div>
          <div className="h-1.5 rounded-full bg-surface1 overflow-hidden">
            <div className="h-full rounded-full transition-all" style={{ width: `${Math.max(4, Math.round((item.count / max) * 100))}%`, backgroundColor: color, opacity: 0.75 }} />
          </div>
        </div>
      ))}
    </div>
  );

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <StatTile label="24h DNS 查询总量" value={formatNumber(stats?.numDnsQueries || 0)} sub={snap?.singboxLinked ? 'sing-box dns_local 实时接管中' : '等待内核接管'} />
        <StatTile label="已拦截广告与追踪" value={formatNumber(stats?.numBlockedFiltering || 0)} toneClass="text-emerald-400"
          sub={`拦截占比 ${stats?.blockedPercent ?? 0}%${(snap?.totalRulesCount || 0) > 0 ? ` · 生效规则 ${formatNumber(snap?.totalRulesCount || 0)} 条` : ''}`} />
        <StatTile label="平均解析耗时" value={`${stats?.avgProcessingMs ?? 0} ms`} sub="含本地缓存与并发竞速加速" />
        <StatTile label="加密上游竞速实测" value={probeVal}
          sub={probe?.fastestName ? `最快：${probe.fastestName}` : probe?.healthy ? `${probe.domain} → ${probe.resolved}` : probe?.error || '点击「实测上游」对比各节点速度'} />
      </div>
      <SectionCard title="24h 域名统计与拦截排行" icon={<BarChart3 className="w-4 h-4" />} subtitle={`统计来源：${sourceLabel}（内存环形窗口，零闪存损耗）`} actions={<Badge tone="accent">{sourceBadge}</Badge>}>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-xl border border-subtle bg-surface2/50 p-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-primary"><TrendingUp className="w-3.5 h-3.5 text-sky-400" /><span>Top 查询域名排行</span></div>
              <span className="text-[11px] text-muted tnum">{topQueried.length > 0 ? `前 ${topQueried.length} 项` : '实时采集'}</span>
            </div>
            {topQueried.length ? renderRank(topQueried, maxQ, 'var(--accent)', false) : <div className="py-8 text-center text-xs text-muted">暂无 24h 域名查询统计，设备产生解析流量后自动汇聚展示</div>}
          </div>
          <div className="rounded-xl border border-subtle bg-surface2/50 p-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-primary"><ShieldBan className="w-3.5 h-3.5 text-emerald-400" /><span>Top 拦截域名排行</span></div>
              <span className="text-[11px] text-muted">误拦可一键放行至白名单</span>
            </div>
            {topBlocked.length ? renderRank(topBlocked, maxB, 'var(--status-ok)', true) : <div className="py-8 text-center text-xs text-muted">暂无 24h 被拦截域名记录</div>}
          </div>
        </div>
      </SectionCard>
    </div>
  );
};

const latencyBadgeCls = (p: DNSUpstreamProbeItem) => p.fastest ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35 font-semibold'
  : p.latencyMs <= 60 ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
  : p.latencyMs <= 150 ? 'bg-sky-500/10 text-sky-300 border-sky-500/20' : 'bg-amber-500/10 text-amber-300 border-amber-500/20';

export const AdGuardUpstreamsCard: React.FC<{
  snap: DNSOverviewSnapshot | null; probe: UpstreamProbeReport | null; probing: boolean; savingUpstreams: boolean;
  mutating: boolean; canMutate: boolean; onRunProbe: () => void;
  onUpdateUpstreams: (nextList: string[], nextMode?: DNSUpstreamMode, resetDefault?: boolean) => Promise<boolean>;
  onTogglePreset: (presetAddr: string) => void; onRemoveUpstream: (addr: string) => void;
}> = ({ snap, probe, probing, savingUpstreams, mutating, canMutate, onRunProbe, onUpdateUpstreams, onTogglePreset, onRemoveUpstream }) => {
  const [upstreamInput, setUpstreamInput] = useState('');
  const activeEngine = resolveActiveEngine(snap), modeOptions = useMemo(() => getUpstreamModeOptions(activeEngine), [activeEngine]);
  const currentMode = normalizeUpstreamMode(activeEngine, snap?.upstreamMode);
  const probeItemMap = useMemo(() => new Map((probe?.upstreams || []).map((i) => [i.address.toLowerCase(), i])), [probe?.upstreams]);
  const activeUpstreamSet = useMemo(() => new Set((snap?.upstreams || []).map((u) => u.address.toLowerCase())), [snap?.upstreams]);
  const { pureIPCount, hasDomainUpstream } = useMemo(() => {
    let pureCount = 0, hasDomain = false;
    for (const u of snap?.upstreams || []) { if (isPureIPUpstreamAddress(u.address)) pureCount++; else hasDomain = true; }
    return { pureIPCount: pureCount, hasDomainUpstream: hasDomain };
  }, [snap?.upstreams]);

  return (
    <SectionCard title="加密上游 DNS 服务器与竞速策略" icon={<Server className="w-4 h-4" />}
      subtitle="支持纯 IP 与域名型加密 DoH / DoT / DoQ 上游（至少保留 1 条纯 IP 兜底），规避 53 端口劫持与透明代理冷启动回环"
      actions={<div className="flex flex-wrap items-center gap-2"><Button size="xs" variant="secondary" loading={probing} disabled={!snap?.dnsHealthy} onClick={onRunProbe} icon={<Zap className="w-3 h-3" />}>实测上游速度</Button><Button size="xs" variant="ghost" disabled={savingUpstreams || mutating || !canMutate} onClick={() => void onUpdateUpstreams([], undefined, true)} icon={<RotateCcw className="w-3 h-3" />}>恢复默认上游</Button></div>}>
      <div className="space-y-4">
        <div className="rounded-xl border border-subtle bg-surface2/70 px-3.5 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge tone="ok">{getUpstreamModeBadgeText(activeEngine, snap?.upstreamMode)}</Badge>
              {probe?.fastestUpstream && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-medium"><Trophy className="w-3 h-3 text-emerald-400" />最快响应：{probe.fastestName} ({probe.fastestLatencyMs}ms)</span>}
              {probe?.healthy && <span className="text-[11px] font-mono text-muted">本地引擎端到端：{probe.domain} → {probe.resolved} ({probe.latencyMs}ms)</span>}
            </div>
            <p className="text-[11px] text-secondary">{snap?.upstreamModeLabel || modeOptions.find((m) => m.key === currentMode)?.shortDesc || '并行竞速（同时请求全部加密上游，每次自动采用最快返回的结果）'}</p>
          </div>
          <div role="group" aria-label="上游查询调度策略" className="inline-flex items-center p-0.5 rounded-xl bg-surface1 border border-subtle shrink-0 self-start lg:self-center">
            {modeOptions.map((m) => {
              const active = currentMode === m.key;
              return <button key={m.key} type="button" disabled={savingUpstreams || mutating || !canMutate} title={m.shortDesc}
                onClick={() => { if (!active && snap) void onUpdateUpstreams((snap.upstreams || []).map((u) => u.address), m.key); }}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-colors cursor-pointer disabled:opacity-50 ${active ? 'bg-[var(--accent)] text-white shadow-sm' : 'text-secondary hover:text-primary'}`}>{m.label}</button>;
            })}
          </div>
        </div>

        <div className="divide-y divide-[var(--border-subtle)] rounded-xl border border-subtle bg-surface1 overflow-hidden">
          {(snap?.upstreams || []).map((up) => {
            const pItem = probeItemMap.get(up.address.toLowerCase()), isLastPure = hasDomainUpstream && pureIPCount <= 1 && isPureIPUpstreamAddress(up.address);
            const canRemove = (snap?.upstreams?.length || 0) > 1 && !isLastPure;
            const unprobed = Boolean(pItem && !pItem.healthy && (up.protocol === 'DoQ' || up.protocol === 'DoH3' || pItem.error?.includes('暂不支持直接探测')));
            return (
              <div key={up.address} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3.5 py-2.5 hover:bg-surface2/40 transition-colors">
                <div className="min-w-0 flex flex-wrap items-center gap-2">
                  <Badge tone={up.protocol === 'Gateway' ? 'ok' : up.protocol === 'DoH' || up.protocol === 'DoH3' ? 'accent' : 'neutral'}>{up.protocol}</Badge>
                  <span className="font-mono text-xs sm:text-sm font-semibold text-primary break-all">{up.address}</span>
                  <span className="text-xs text-secondary">{up.name}</span>
                  {isLastPure && <Badge tone="ok">兜底纯 IP</Badge>}
                </div>
                <div className="flex items-center justify-between sm:justify-end gap-2 shrink-0">
                  {probing ? <span className="text-[11px] font-mono text-muted">测速中…</span>
                    : pItem ? pItem.healthy ? (
                      <div className="flex items-center gap-1.5">
                        {pItem.resolved && <span className="hidden md:inline text-[11px] font-mono text-muted">→ {pItem.resolved}</span>}
                        <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-mono tnum border ${latencyBadgeCls(pItem)}`}>{pItem.fastest && <Trophy className="w-3 h-3 text-emerald-400" />}<span>{pItem.latencyMs} ms</span>{pItem.fastest && <span className="font-sans text-[11px]">最快</span>}</span>
                      </div>
                    ) : unprobed ? <Badge tone="neutral">SmartDNS 托管</Badge> : <Badge tone="danger">{pItem.error || '不可达'}</Badge>
                    : <span className="text-[11px] text-muted">待测速</span>}
                  <Button size="xs" variant="ghost" disabled={savingUpstreams || !canMutate || !canRemove}
                    title={isLastPure ? '存在域名上游时需保留至少 1 条纯 IP 兜底防冷启动死锁' : canRemove ? '移除该上游' : '至少需保留 1 条加密上游'}
                    onClick={() => onRemoveUpstream(up.address)} icon={<Trash2 className="w-3.5 h-3.5" />} />
                </div>
              </div>
            );
          })}
        </div>

        <div className="space-y-2.5 pt-1">
          <div className="text-[11px] text-muted">精选国内纯 IP 加密上游预设（已验证 IP 证书并豁免防火墙，点击即可启用或移除）：</div>
          <div className="flex flex-wrap gap-1.5">
            {(snap?.upstreamPresets || []).map((preset) => {
              const active = activeUpstreamSet.has(preset.address.toLowerCase());
              return (
                <button key={preset.address} type="button" disabled={savingUpstreams || !canMutate} onClick={() => onTogglePreset(preset.address)} title={preset.address}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs transition-colors border cursor-pointer disabled:opacity-50 ${active ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35 font-medium' : 'bg-surface2 text-secondary hover:text-primary border-subtle'}`}>
                  {active ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Plus className="w-3.5 h-3.5 opacity-70" />}<span>{preset.name}</span>
                </button>
              );
            })}
          </div>
          <form onSubmit={async (e) => { e.preventDefault(); const raw = upstreamInput.trim(); if (raw && snap && await onUpdateUpstreams([...(snap.upstreams || []).map((u) => u.address), raw])) setUpstreamInput(''); }} className="flex flex-col sm:flex-row gap-2 pt-1">
            <input type="text" value={upstreamInput} onChange={(e) => setUpstreamInput(e.target.value)} placeholder="手动添加加密上游，如 https://223.5.5.5/dns-query 或 tls://dot.onedns.net" className={`${FIELD_CLS} flex-1 font-mono`} />
            <Button type="submit" size="sm" variant="secondary" loading={savingUpstreams} disabled={!upstreamInput.trim() || !canMutate} icon={<Plus className="w-3.5 h-3.5" />}>验证并添加上游</Button>
          </form>
        </div>
      </div>
    </SectionCard>
  );
};

export const AdGuardRulesAndRewritesSection: React.FC<{
  snap: DNSOverviewSnapshot | null; capabilities: DNSCapabilities; canMutate: boolean; mutating: boolean;
  onWhitelist: (action: 'add' | 'remove', domain: string) => Promise<boolean>;
  onAddRewrite: (domain: string, answer: string) => Promise<boolean>; onDeleteRewrite: (domain: string, answer: string) => void;
  onFilterToggle: (url: string, name: string, enabled: boolean) => void;
  onAddCustomFilter: (name: string, url: string) => Promise<boolean>; onRemoveCustomFilter: (url: string, name: string) => void;
  onRefreshFilters: () => void;
}> = ({ snap, capabilities, canMutate, mutating, onWhitelist, onAddRewrite, onDeleteRewrite, onFilterToggle, onAddCustomFilter, onRemoveCustomFilter, onRefreshFilters }) => {
  const [wlInput, setWlInput] = useState(''), [rwDomain, setRwDomain] = useState(''), [rwAnswer, setRwAnswer] = useState('');
  const [showCustom, setShowCustom] = useState(false), [cfName, setCfName] = useState(''), [cfUrl, setCfUrl] = useState('');
  const activeEngine = resolveActiveEngine(snap);
  const presetUrlSet = useMemo(() => new Set((snap?.presets || []).map((p) => p.url)), [snap?.presets]);
  const extraFilters = useMemo(() => (snap?.filters || []).filter((f) => !presetUrlSet.has(f.url)), [snap?.filters, presetUrlSet]);
  const managedSet = useMemo(() => new Set((snap?.managedRewriteDomains || []).map((d) => d.trim().toLowerCase().replace(/^\.+|\.+$/g, ''))), [snap?.managedRewriteDomains]);

  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="高优白名单与自动豁免保护" icon={<CheckCircle2 className="w-4 h-4" />} subtitle="手动放行被误拦的业务域名，切换 SmartDNS / AdGuard Home 时自动同步迁移">
          <div className="space-y-4">
            <form onSubmit={async (e) => { e.preventDefault(); if (await onWhitelist('add', wlInput)) setWlInput(''); }} className="flex items-center gap-2">
              <input type="text" value={wlInput} onChange={(e) => setWlInput(e.target.value)} placeholder="手动输入需放行的域名（如 api.example.com）" className={`${FIELD_CLS} flex-1 font-mono`} />
              <Button type="submit" size="sm" variant="secondary" disabled={mutating || !canMutate || !wlInput.trim()} icon={<Plus className="w-3.5 h-3.5" />}>放行</Button>
            </form>
            {snap?.whitelistedDomains?.length ? (
              <div className="space-y-1.5">
                <div className="text-[11px] text-muted">当前手动放行白名单（点击 × 恢复规则过滤）：</div>
                <div className="flex flex-wrap gap-1.5">
                  {snap.whitelistedDomains.map((d) => (
                    <button key={d} type="button" disabled={mutating || !canMutate} onClick={() => void onWhitelist('remove', d)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-mono bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/25 text-emerald-400 transition-colors cursor-pointer disabled:opacity-50">
                      <span>{d}</span><span className="opacity-75">×</span>
                    </button>
                  ))}
                </div>
              </div>
            ) : <div className="py-4 text-center text-xs text-muted">暂无手动白名单；可在上方「24h 拦截排行」中一键放行，或在此直接录入域名</div>}
            {snap?.autoWhitelistedSubs?.length ? (
              <div className="pt-3 border-t border-subtle space-y-1.5">
                <div className="flex items-center gap-1.5 text-[11px] text-muted"><ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /><span>已自动保护订阅节点域名（防止规则误伤导致订阅失联）：</span></div>
                <div className="flex flex-wrap gap-1.5">{snap.autoWhitelistedSubs.map((d) => <Badge key={d} tone="neutral" className="font-mono">{d}</Badge>)}</div>
              </div>
            ) : null}
          </div>
        </SectionCard>

        <SectionCard title="局域网自定义域名映射 (DNS Rewrites)" icon={<Globe className="w-4 h-4" />} subtitle="为家庭 NAS、路由器或自建服务绑定好记的内网域名（支持 *.lan 通配符）">
          <div className="space-y-4">
            <form onSubmit={async (e) => { e.preventDefault(); if (await onAddRewrite(rwDomain, rwAnswer)) { setRwDomain(''); setRwAnswer(''); } }} className="grid grid-cols-1 sm:grid-cols-12 gap-2">
              <input type="text" value={rwDomain} onChange={(e) => setRwDomain(e.target.value)} placeholder="域名 (如 nas.example.com)" className={`${FIELD_CLS} sm:col-span-5 font-mono`} />
              <input type="text" value={rwAnswer} onChange={(e) => setRwAnswer(e.target.value)} placeholder="目标 IP (如 192.168.1.10)" className={`${FIELD_CLS} sm:col-span-5 font-mono`} />
              <div className="sm:col-span-2"><Button type="submit" size="sm" variant="primary" className="w-full h-9" disabled={mutating || !canMutate}>添加</Button></div>
            </form>
            {!snap?.rewrites?.length ? <div className="py-6 text-center text-xs text-muted">暂未配置自定义域名映射（例如可将 nas.example.com 指向 192.168.1.10）</div> : (
              <div className="divide-y divide-[var(--border-subtle)] text-xs sm:text-sm max-h-72 overflow-y-auto pr-1">
                {snap.rewrites.map((rw, idx) => {
                  const isManaged = managedSet.has(rw.domain.trim().toLowerCase().replace(/^\.+|\.+$/g, ''));
                  return (
                    <div key={`${rw.domain}-${rw.answer}-${idx}`} className="flex items-center justify-between gap-3 py-2">
                      <div className="min-w-0 flex-1 flex items-center gap-2 font-mono"><span className="text-primary font-medium truncate">{rw.domain}</span>{isManaged && <Badge tone="accent" className="shrink-0 font-sans">设备托管</Badge>}<span className="text-muted">→</span><span className="text-secondary truncate">{rw.answer}</span></div>
                      <Button size="xs" variant="ghost" disabled={mutating || !canMutate || isManaged} title={isManaged ? '由「网络中心 → 本地域名」自动托管，请前往该页面编辑或删除' : '删除此重写记录'}
                        onClick={() => onDeleteRewrite(rw.domain, rw.answer)} icon={<Trash2 className="w-3.5 h-3.5" />} />
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </SectionCard>
      </div>

      {capabilities.hasFilterLists && (
        <SectionCard title="去广告与隐私过滤规则库" icon={<Layers className="w-4 h-4" />}
          subtitle={activeEngine === 'smartdns' ? '可选叠加 SmartDNS 轻量过滤规则集（默认关闭以保持极低内存占用，按需开启）' : '默认仅开启官方低误杀基础规则；可按需一键叠加中文增强与轻量规则'}
          actions={capabilities.hasCustomFilterURL ? <div className="flex items-center gap-2"><Button size="xs" variant="ghost" onClick={() => setShowCustom((v) => !v)} icon={<Plus className="w-3.5 h-3.5" />}>自定义订阅</Button><Button size="xs" variant="secondary" disabled={mutating || !canMutate} onClick={onRefreshFilters} icon={<RefreshCw className="w-3.5 h-3.5" />}>更新规则库</Button></div> : undefined}>
          <div className="space-y-4">
            {snap?.isOpenWrt && (snap.totalRulesCount || 0) > 150000 && <InfoBanner tone="warn">软路由内存提示：当前启用规则总数已超过 {formatNumber(snap.totalRulesCount)} 条，小内存 OpenWrt 设备建议保持在 15 万条以内以兼顾流畅度。</InfoBanner>}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {(snap?.presets || []).map((preset) => (
                <div key={preset.id || preset.url} className="p-3.5 rounded-xl border bg-surface2 border-subtle flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap"><span className="text-xs sm:text-sm font-semibold text-primary">{preset.name}</span>{preset.recommended && <Badge tone="accent">推荐</Badge>}{preset.enabled && preset.rulesCount > 0 && <span className="text-[11px] font-mono text-muted tnum">{formatNumber(preset.rulesCount)} 条</span>}</div>
                    <p className="text-[11px] sm:text-xs text-secondary leading-relaxed">{preset.desc}</p>
                  </div>
                  <Button size="xs" variant={preset.enabled ? 'primary' : 'secondary'} disabled={mutating || !canMutate} onClick={() => onFilterToggle(preset.url || preset.id, preset.name, !preset.enabled)}>{preset.enabled ? '已启用' : '启用'}</Button>
                </div>
              ))}
            </div>
            {capabilities.hasCustomFilterURL && showCustom && (
              <form onSubmit={async (e) => { e.preventDefault(); if (await onAddCustomFilter(cfName, cfUrl)) { setCfName(''); setCfUrl(''); setShowCustom(false); } }} className="p-3.5 rounded-xl bg-surface2 border border-subtle grid grid-cols-1 sm:grid-cols-12 gap-2">
                <input type="text" value={cfName} onChange={(e) => setCfName(e.target.value)} placeholder="规则名称（选填）" className={`${FIELD_CLS} sm:col-span-4`} />
                <input type="url" value={cfUrl} onChange={(e) => setCfUrl(e.target.value)} placeholder="https://example.com/filter.txt" className={`${FIELD_CLS} sm:col-span-6 font-mono`} />
                <div className="sm:col-span-2"><Button type="submit" size="sm" variant="primary" className="w-full h-9" disabled={mutating || !canMutate}>添加订阅</Button></div>
              </form>
            )}
            {capabilities.hasCustomFilterURL && extraFilters.length > 0 && (
              <div className="divide-y divide-[var(--border-subtle)] text-xs sm:text-sm pt-1">
                {extraFilters.map((f) => (
                  <div key={f.url} className="flex items-center justify-between gap-3 py-2">
                    <div className="min-w-0 flex-1"><div className="font-medium text-primary truncate">{f.name}</div><div className="text-[11px] font-mono text-muted truncate">{f.url}{f.rulesCount > 0 ? ` · ${formatNumber(f.rulesCount)} 条` : ''}</div></div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <Button size="xs" variant={f.enabled ? 'primary' : 'secondary'} disabled={mutating || !canMutate} onClick={() => onFilterToggle(f.url, f.name, !f.enabled)}>{f.enabled ? '已启用' : '已停用'}</Button>
                      <Button size="xs" variant="ghost" disabled={mutating || !canMutate} onClick={() => onRemoveCustomFilter(f.url, f.name)} icon={<Trash2 className="w-3.5 h-3.5" />} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </SectionCard>
      )}
    </>
  );
};

const RISK_META: Record<string, { label: string; tone: 'ok' | 'warn' | 'danger' }> = { low: { label: '极低误伤', tone: 'ok' }, medium: { label: '低～中风险', tone: 'warn' }, high: { label: '高风险', tone: 'danger' } };

export const DNSBypassGuardCard: React.FC<{ active?: boolean }> = ({ active = true }) => {
  const { error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [snap, setSnap] = useState<DNSBypassGuardSnapshot | null>(null), [loading, setLoading] = useState(true), [expanded, setExpanded] = useState(false);
  const [enabled, setEnabled] = useState(true), [layers, setLayers] = useState<Record<string, boolean>>({}), [appGroups, setAppGroups] = useState<Record<string, boolean>>({});
  const [exemptText, setExemptText] = useState(''), [dirty, setDirty] = useState(false);

  const hydrate = useCallback((d: DNSBypassGuardSnapshot) => {
    setSnap(d); setEnabled(d.enabled);
    setLayers(Object.fromEntries((d.layers || []).map((l) => [l.id, l.enabled])));
    setAppGroups(Object.fromEntries((d.appGroups || []).map((g) => [g.id, g.enabled])));
    setExemptText((d.exemptSourceIps || []).join(', ')); setDirty(false);
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try { hydrate(await clientApi.getDNSBypassGuard()); }
    catch (e) { error(errorMessage(e, '读取防绕过分层策略失败')); }
    finally { setLoading(false); }
  }, [error, hydrate]);

  useEffect(() => { if (active) void load(); }, [active, load]);
  const activeLayerCount = (snap?.layers || []).filter((l) => layers[l.id] ?? l.enabled).length;

  return (
    <SectionCard title="防 DNS 绕过分层策略 (L0~L4)" icon={<Shield className="w-4 h-4" />}
      subtitle="按协议与误伤风险精细分层：通过毫秒级 TCP RST 逼退设备 DoT/DoH 与国内 App HTTPDNS 回落至网关 :53 统一审计与去广告"
      actions={<div className="flex flex-wrap items-center gap-2"><Badge tone={enabled ? 'ok' : 'neutral'} dot={enabled}>{enabled ? `已启用 ${activeLayerCount}/4 层 · ${snap?.activeRuleCount ?? 0} 条规则` : '已暂停拦截'}</Badge><Button size="xs" variant="ghost" onClick={() => setExpanded((v) => !v)} icon={expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}>{expanded ? '收起策略' : '展开配置'}</Button></div>}>
      {loading && !snap ? <div className="text-xs text-muted py-2">正在读取分层防绕过策略…</div> : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-subtle bg-surface2/60 px-3.5 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-secondary"><Badge tone="ok">L0 底座常开</Badge><span>全屋 LAN TCP/UDP 53 端口强制透明劫持已由 sing-box 接管</span></div>
            <label className="inline-flex items-center gap-2 cursor-pointer select-none"><input type="checkbox" checked={enabled} onChange={() => { setEnabled((v) => !v); setDirty(true); }} className="accent-cyan-400 w-4 h-4 cursor-pointer" /><span className="font-medium text-primary">启用防 DNS 绕过拦截（默认开启 L1~L3，L4 按需开启）</span></label>
          </div>
          {expanded && snap && (
            <div className="space-y-4 animate-sc-in">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {snap.layers.map((layer) => {
                  const on = Boolean(layers[layer.id]), risk = RISK_META[layer.risk] || RISK_META.low;
                  const toggleLayer = () => { if (enabled) { setLayers((p) => ({ ...p, [layer.id]: !p[layer.id] })); setDirty(true); } };
                  return (
                    <div key={layer.id} onClick={toggleLayer} className={`rounded-xl border p-3.5 transition-colors flex flex-col justify-between gap-2 ${!enabled ? 'opacity-55 border-subtle bg-surface2/40 cursor-not-allowed' : on ? 'border-cyan-500/40 bg-cyan-500/5 cursor-pointer' : 'border-subtle bg-surface2/50 hover:border-strong cursor-pointer'}`}>
                      <div className="flex items-start justify-between gap-2">
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-[11px] font-mono font-semibold px-1.5 py-0.5 rounded bg-surface1 border border-subtle text-cyan-300">{layer.level}</span>
                            <span className="text-xs sm:text-sm font-semibold text-primary">{layer.name}</span>
                            <Badge tone={risk.tone}>{risk.label}</Badge>
                            {!layer.defaultEnabled && <Badge tone="neutral">默认关闭 · 按需开启</Badge>}
                          </div>
                          <p className="text-[11px] text-secondary leading-relaxed">{layer.desc}</p>
                        </div>
                        <input type="checkbox" checked={on} disabled={!enabled} onChange={toggleLayer} onClick={(e) => e.stopPropagation()} className="accent-cyan-400 w-4 h-4 mt-0.5 shrink-0 cursor-pointer" />
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-muted">
                        <span>端口: {layer.ports.join('/')}</span>{layer.ipCount > 0 && <span>IP/网段: {layer.ipCount}</span>}{layer.domainCount > 0 && <span>域名: {layer.domainCount}</span>}
                      </div>
                    </div>
                  );
                })}
              </div>
              {enabled && layers.app_httpdns && (
                <div className="rounded-xl border border-subtle bg-surface2/40 p-3.5 space-y-2.5">
                  <div className="flex items-center justify-between gap-2"><span className="text-xs font-semibold text-primary">L4 大厂 App 自建 HTTPDNS 细粒度开关</span><span className="text-[11px] text-muted">点击标签单独开启或关闭</span></div>
                  <div className="flex flex-wrap gap-2">
                    {snap.appGroups.map((grp) => {
                      const on = Boolean(appGroups[grp.id]), isHigh = grp.risk === 'high', targets = [...grp.domains, ...(grp.ips || [])];
                      return (
                        <button key={grp.id} type="button" title={`${grp.desc} (${targets.join(', ')})`} onClick={() => { setAppGroups((p) => ({ ...p, [grp.id]: !p[grp.id] })); setDirty(true); }}
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs border transition-colors cursor-pointer ${on ? (isHigh ? 'bg-rose-500/15 text-rose-300 border-rose-500/40 font-medium' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35 font-medium') : 'bg-surface1 text-secondary border-subtle hover:text-primary'}`}>
                          {isHigh && <ShieldAlert className="w-3.5 h-3.5" />}<span>{grp.name}</span><span className="text-[10px] opacity-70 font-mono">{targets.length}</span>
                        </button>
                      );
                    })}
                  </div>
                  {Boolean(enabled && layers.app_httpdns && appGroups.wechat) && <InfoBanner tone="danger" icon={<AlertTriangle className="w-3.5 h-3.5" />}>已勾选高风险「微信专有调度」：保存后将拦截 dns.weixin.qq.com / dns.weixin.qq.com.cn / aedns.weixin.qq.com，若出现微信搜一搜表情加载慢或裂图，取消勾选保存即可秒级恢复。</InfoBanner>}
                </div>
              )}
              <div className="rounded-xl border border-subtle bg-surface2/40 p-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2"><label htmlFor="bypass-exempt-ips" className="text-xs font-semibold text-primary">横向逃生舱：免拦源设备 IP / 网段（可选）</label><span className="text-[11px] text-muted">多个用逗号或空格分隔（如强锁私人 DNS 的手机或特殊下级路由）</span></div>
                <input id="bypass-exempt-ips" type="text" value={exemptText} onChange={(e) => { setExemptText(e.target.value); setDirty(true); }} placeholder="例如：192.168.1.50, 192.168.1.2/32" className={`${FIELD_CLS} bg-surface1 font-mono`} />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <span className="text-[11px] text-muted">注：在下方「放行白名单」中添加的域名会自动豁免上述拦截，且所有修改均零断网热生效。</span>
                <Button size="sm" variant="primary" loading={isKeyBusy('save')} disabled={isKeyBusy('save') || !dirty}
                  onClick={() => void run('save', () => clientApi.saveDNSBypassGuard({ enabled, layers, appGroups, exemptSourceIps: exemptText.split(/[\s,，;]+/).map((s) => s.trim()).filter(Boolean) }), {
                    successMessage: '已保存分层防 DNS 绕过策略并热重载 sing-box（零断网生效）', onSuccess: (res) => { if (res.bypassGuard) hydrate(res.bypassGuard); },
                  })} icon={<Save className="w-3.5 h-3.5" />}>保存并热生效</Button>
              </div>
            </div>
          )}
        </div>
      )}
    </SectionCard>
  );
};
