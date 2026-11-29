import React from 'react';
import {
  Ban, Check, Copy, Download, Edit3, FileCode2, Globe, Info, KeyRound, Layers, Plus, QrCode,
  RefreshCw, Server, ShieldAlert, ShieldCheck, Sparkles, Trash2, X,
} from 'lucide-react';
import { ActionModal, DataColumn, DataTable, FIELD_CLS, QRCodeBox, SELECT_CLS, TEXTAREA_CLS } from '../../../ui';
import {
  SourceUpsertInput, SubscriptionAccessLogItem, SubscriptionPreviewResponse,
  SubscriptionRiskSummary, SubscriptionSourceItem, SubscriptionsResponse,
} from '../../types';

export interface CachedSubAudit { logs: SubscriptionAccessLogItem[]; riskSummary?: SubscriptionRiskSummary; bannedIps?: string[]; }

const PREVIEW_TARGETS = [
  { key: 'ClashMeta', label: 'Clash.Meta / Mihomo' }, { key: 'Sing-Box', label: 'Sing-box v1.14' },
  { key: 'Shadowrocket', label: 'Base64 通用订阅' }, { key: 'Surge', label: 'Surge' },
  { key: 'Loon', label: 'Loon' }, { key: 'plain', label: '明文 URI 列表' },
];

const formatEffectiveUA = (ua?: string) => {
  if (!ua) return '';
  const l = ua.toLowerCase();
  if (l.includes('v2rayng')) return 'v2rayNG';
  if (l.includes('shadowrocket')) return 'Shadowrocket';
  if (l.includes('clash') || l.includes('mihomo')) return 'Clash.Meta';
  if (l.includes('sing-box') || l.includes('sfa/') || l.includes('sfi/')) return 'Sing-box';
  return ua.length > 20 ? `${ua.slice(0, 20)}...` : ua;
};

export const UnifiedSubscriptionCard: React.FC<{
  data: SubscriptionsResponse | null; totalNodes: number; copiedKey: string | null; rotatingKey: boolean; loading: boolean;
  onCopyText: (text: string, key: string) => void; onShowQRCode: (url: string) => void;
  onFetchPreview: (target: string) => void; onRotateKey: () => void; onReload: () => void;
}> = ({ data, totalNodes, copiedKey, rotatingKey, loading, onCopyText, onShowQRCode, onFetchPreview, onRotateKey, onReload }) => (
  <div className="p-6 rounded-2xl glass-card relative overflow-hidden">
    <div className="absolute top-0 right-0 w-64 h-64 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />
    <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
      <div className="flex items-center gap-2 text-emerald-400 text-xs font-semibold uppercase tracking-wider"><Sparkles className="w-3.5 h-3.5" /><span>Go 原生聚合分发中枢 (SubHub · 零容器依赖)</span></div>
      <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">已聚合 {totalNodes} 个可用节点</span>
    </div>
    <h2 className="text-xl font-bold text-white tracking-tight">统一全平台订阅链接</h2>
    <p className="text-xs text-slate-400 mt-1 max-w-2xl">由 SingCtl 内置 Go 引擎实时聚合本机 Reality / Hysteria2 节点与自定义外部订阅源，支持根据客户端类型自动下发对应格式配置</p>
    <div className="mt-5 p-3 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 font-mono text-xs text-slate-300">
      <span className="truncate select-all">{data?.subscriptionUrl || '订阅地址生成中...'}</span>
      <div className="flex flex-wrap items-center gap-2 shrink-0">
        <button onClick={() => onCopyText(data?.subscriptionUrl || '', 'sub-url')} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs">{copiedKey === 'sub-url' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}<span>{copiedKey === 'sub-url' ? '已复制' : '复制订阅'}</span></button>
        <button onClick={() => onShowQRCode(data?.subscriptionUrl || '')} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs"><QrCode className="w-3.5 h-3.5" /><span>二维码</span></button>
        <button onClick={() => onFetchPreview('ClashMeta')} title="在线预览 Clash.Meta、Sing-box、Surge、Loon 等目标转换结果" className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/30 text-purple-200 text-xs font-semibold"><FileCode2 className="w-3.5 h-3.5 text-purple-400" /><span>预览转换配置</span></button>
        <button onClick={onRotateKey} disabled={rotatingKey} title="重置随机订阅路径密钥，使泄露的旧订阅链接立即失效" className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 text-xs font-medium disabled:opacity-50"><KeyRound className={`w-3.5 h-3.5 ${rotatingKey ? 'animate-spin' : ''}`} /><span>轮换密钥</span></button>
        <button onClick={onReload} title="刷新订阅状态" className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white"><RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /></button>
      </div>
    </div>
    <div className="mt-3.5 flex items-center gap-2 text-xs text-slate-400 bg-emerald-950/20 border border-emerald-500/20 rounded-xl px-3.5 py-2">
      <Info className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
      <span>支持通过 URL 参数强制指定输出格式：<code className="text-emerald-300">?target=ClashMeta</code>、<code className="text-emerald-300">?target=Sing-Box</code>、<code className="text-emerald-300">?target=Surge</code>、<code className="text-emerald-300">?target=Loon</code> 或按客户端 User-Agent 自动识别。</span>
    </div>
  </div>
);

export const ClientImportsAndDirectLinks: React.FC<{
  data: SubscriptionsResponse | null; copiedKey: string | null; onCopyText: (text: string, key: string) => void; onShowQRCode: (url: string) => void;
}> = ({ data, copiedKey, onCopyText, onShowQRCode }) => {
  const clients = [
    { name: 'Shadowrocket', desc: 'iOS 跨协议网络客户端', icon: '🚀', scheme: data?.importLinks?.shadowrocket },
    { name: 'Clash Verge / Mihomo', desc: '跨平台 Clash.Meta 内核客户端', icon: '⚡', scheme: data?.importLinks?.clash },
    { name: 'Sing-box 官方客户端', desc: 'iOS SFI / Android SFA / 桌面端 v1.14', icon: '📦', scheme: data?.importLinks?.singbox },
    { name: 'Surge', desc: '高级网络分析与托管配置客户端', icon: '🌊', scheme: data?.importLinks?.surge },
    { name: 'Loon', desc: '支持 VLESS Reality 与 Hysteria2', icon: '🎈', scheme: data?.importLinks?.loon },
  ];
  const directNodes = [
    { key: 'hy2', label: '[Hysteria 2]', cls: 'text-emerald-400', link: data?.nodes?.hy2?.link },
    { key: 'vless', label: '[VLESS Reality]', cls: 'text-purple-400', link: data?.nodes?.vless?.link },
  ].filter((x): x is { key: string; label: string; cls: string; link: string } => Boolean(x.link));

  return (
    <>
      <div>
        <h3 className="text-sm font-semibold text-slate-300 uppercase tracking-wider mb-3 px-1">客户端一键导入 (DeepLink 唤醒)</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {clients.map((c) => (
            <div key={c.name} className="p-4 rounded-2xl glass-card glass-card-hover flex flex-col justify-between">
              <div className="flex items-center gap-2.5"><span className="text-2xl">{c.icon}</span><div><h4 className="font-semibold text-sm text-white">{c.name}</h4><p className="text-[11px] text-slate-400">{c.desc}</p></div></div>
              <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between">
                <a href={c.scheme} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 border border-emerald-500/20 text-xs font-semibold"><Download className="w-3.5 h-3.5" /><span>一键导入配置</span></a>
                <button onClick={() => onShowQRCode(c.scheme || '')} title="查看导入二维码" className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800"><QrCode className="w-4 h-4" /></button>
              </div>
            </div>
          ))}
        </div>
      </div>
      <div className="p-5 rounded-2xl glass-card space-y-4">
        <h3 className="text-sm font-semibold text-white">本机单节点直连链接 (URI)</h3>
        <div className="space-y-3">
          {directNodes.map((n) => (
            <div key={n.key} className="p-3 rounded-xl bg-slate-950/60 border border-slate-800 flex items-center justify-between gap-3 text-xs font-mono">
              <div className="truncate text-slate-300"><span className={`${n.cls} font-semibold mr-2`}>{n.label}</span>{n.link}</div>
              <button onClick={() => onCopyText(n.link, n.key)} className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 shrink-0 text-xs flex items-center gap-1">{copiedKey === n.key ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}<span>复制</span></button>
            </div>
          ))}
        </div>
      </div>
    </>
  );
};

export const SourcesPoolCard: React.FC<{
  sources: SubscriptionSourceItem[]; refreshingSource: string | null; onRefreshSources: (targetName?: string) => void;
  onAddSource: () => void; onEditSource: (item: SubscriptionSourceItem) => void;
  onToggleSourceEnabled: (item: SubscriptionSourceItem) => void; onDeleteSource: (item: SubscriptionSourceItem) => void;
}> = ({ sources, refreshingSource, onRefreshSources, onAddSource, onEditSource, onToggleSourceEnabled, onDeleteSource }) => (
  <div className="p-5 rounded-2xl glass-card space-y-4">
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
      <div><h3 className="text-sm font-semibold text-white flex items-center gap-2"><Layers className="w-4 h-4 text-emerald-400" /><span>多源聚合节点池 (Aggregated Sources)</span></h3><p className="text-xs text-slate-400 mt-0.5">除本机自动同步节点外，可添加其他自建 VPS 节点链接或第三方远程订阅链接统一合并下发</p></div>
      <div className="flex flex-wrap items-center gap-2 shrink-0">
        {sources.some((s) => s.source === 'remote') && <button type="button" onClick={() => onRefreshSources()} disabled={refreshingSource !== null} title="使用自适应客户端 UA 重新拉取并解析全部外部订阅" className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-blue-500/10 hover:bg-blue-500/20 border border-blue-500/30 text-blue-300 text-xs font-semibold disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${refreshingSource === '__all__' ? 'animate-spin' : ''}`} /><span>刷新远程源</span></button>}
        <button onClick={onAddSource} className="flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 text-xs font-semibold"><Plus className="w-3.5 h-3.5" /><span>添加节点源 / 外部订阅</span></button>
      </div>
    </div>
    {sources.length === 0 ? <div className="p-6 text-center text-xs text-slate-500 bg-slate-950/40 rounded-xl border border-slate-800/70">当前暂无订阅源记录，点击右上角「添加节点源」或执行 <code className="text-slate-300">singctl sr sync</code> 同步本机节点</div> : (
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {sources.map((item) => (
          <div key={item.name} className={`p-4 rounded-xl border transition-all flex flex-col justify-between gap-3 ${item.enabled ? 'bg-slate-950/60 border-slate-800' : 'bg-slate-950/30 border-slate-800/50 opacity-65'}`}>
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-semibold text-sm text-white truncate">{item.displayName}</span>
                  {item.autoManaged ? <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">本机自动同步</span>
                    : item.name.startsWith('fleet_') ? <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono bg-cyan-500/10 text-cyan-300 border border-cyan-500/25"><Server className="w-2.5 h-2.5" />舰队自动同步</span>
                    : item.source === 'remote' ? <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono bg-blue-500/10 text-blue-400 border border-blue-500/20"><Globe className="w-2.5 h-2.5" />远程订阅</span>
                    : <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono bg-purple-500/10 text-purple-300 border border-purple-500/20"><Server className="w-2.5 h-2.5" />自定义节点</span>}
                  <span className={`px-2 py-0.5 rounded-md text-[10px] font-mono ${item.nodeCount > 0 ? 'bg-slate-800 text-slate-200' : 'bg-amber-500/15 text-amber-300 border border-amber-500/25'}`}>{item.nodeCount} 节点</span>
                  {item.source === 'remote' && item.effectiveUa && <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-800" title={`协商客户端 UA: ${item.effectiveUa}${item.usedProxy ? ` (${item.usedProxy})` : ''}`}>{formatEffectiveUA(item.effectiveUa)}{item.usedProxy === 'warp' ? ' · WARP' : ''}</span>}
                </div>
                <p className="text-[11px] text-slate-500 font-mono mt-1 truncate">{item.source === 'remote' ? item.url : item.remark || `标识: ${item.name}`}</p>
                {item.source === 'remote' && item.lastError && <p className="text-[11px] text-amber-300/90 font-mono mt-1.5 px-2 py-1 rounded-lg bg-amber-500/10 border border-amber-500/20 break-all">拉取提示: {item.lastError}</p>}
              </div>
              <button type="button" onClick={() => onToggleSourceEnabled(item)} className={`px-2.5 py-1 rounded-lg text-[11px] font-mono border shrink-0 ${item.enabled ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/20' : 'bg-slate-900 text-slate-400 border-slate-700 hover:text-white'}`}>{item.enabled ? '已启用' : '已停用'}</button>
            </div>
            <div className="pt-2.5 border-t border-slate-800/70 flex items-center justify-between gap-2 text-xs">
              <span className="text-[11px] text-slate-500 font-mono truncate">{item.source === 'remote' && item.lastFetchedAt ? `更新于 ${new Date(item.lastFetchedAt).toLocaleTimeString()}` : item.name}</span>
              <div className="flex items-center gap-1.5 shrink-0">
                {item.source === 'remote' && <button type="button" onClick={() => onRefreshSources(item.name)} disabled={refreshingSource !== null} title="立即重新拉取此远程订阅" className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-500/10 hover:bg-blue-500/20 border border-blue-500/25 text-blue-300 disabled:opacity-50"><RefreshCw className={`w-3 h-3 ${refreshingSource === item.name ? 'animate-spin' : ''}`} /><span>刷新</span></button>}
                <button type="button" onClick={() => onEditSource(item)} className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white"><Edit3 className="w-3 h-3" /><span>编辑</span></button>
                {!item.autoManaged && <button type="button" onClick={() => onDeleteSource(item)} className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/20 text-rose-300"><Trash2 className="w-3 h-3" /><span>移除</span></button>}
              </div>
            </div>
          </div>
        ))}
      </div>
    )}
  </div>
);

const fmtTime = (ts: string) => { const d = new Date(ts); return Number.isNaN(d.getTime()) ? ts : d.toLocaleString(); };

export const AccessAuditCard: React.FC<{
  auditLogs: SubscriptionAccessLogItem[]; riskSummary: SubscriptionRiskSummary | null; bannedIps: Set<string>;
  blockingIP: string | null; loadingAudit: boolean; clearingAudit: boolean; rotatingKey: boolean;
  onRefreshAudit: () => void; onClearAudit: () => void; onRotateKey: () => void; onBlockIP: (ip: string) => void;
}> = ({ auditLogs, riskSummary, bannedIps, blockingIP, loadingAudit, clearingAudit, rotatingKey, onRefreshAudit, onClearAudit, onRotateKey, onBlockIP }) => {
  const rows = auditLogs.slice(0, 25);
  const statusPill = (denied: boolean) => denied ? <span className="px-2 py-0.5 rounded-md text-[10px] bg-rose-500/15 text-rose-300 border border-rose-500/30">密钥拦截</span> : <span className="px-2 py-0.5 rounded-md text-[10px] bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">正常下发</span>;
  const cols: DataColumn<SubscriptionAccessLogItem>[] = [
    { key: 'time', header: '拉取时间', className: 'text-slate-400 whitespace-nowrap', render: (l) => fmtTime(l.timestamp) },
    { key: 'app', header: '客户端软件', className: 'whitespace-nowrap', render: (l) => <span className="px-2 py-0.5 rounded-md bg-slate-900 border border-slate-700/80 text-slate-200 text-[11px]" title={l.userAgent || ''}>{l.clientApp || 'Unknown'}</span> },
    { key: 'ip', header: '来源 IP / 地区', className: 'whitespace-nowrap text-slate-200', render: (l) => <><span className="mr-1.5">{l.flag || '🌐'}</span><span>{l.ip || '-'}</span>{l.geo && <span className="text-slate-500 ml-1.5">({l.geo})</span>}</> },
    { key: 'target', header: '转换目标', className: 'whitespace-nowrap text-slate-300', render: (l) => <><span>{l.target}</span>{l.status !== 'denied' && l.nodeCount > 0 && <span className="text-slate-500 ml-1.5">· {l.nodeCount} 节点</span>}</> },
    { key: 'act', header: '状态', align: 'right', className: 'whitespace-nowrap', render: (l) => (
      <div className="inline-flex items-center justify-end gap-1.5">
        {statusPill(l.status === 'denied')}
        {l.ip && (bannedIps.has(l.ip) ? <span className="px-2 py-0.5 rounded-md text-[10px] bg-slate-800 text-slate-400 border border-slate-700 font-sans">已拉黑</span>
          : <button type="button" onClick={() => onBlockIP(l.ip)} disabled={blockingIP === l.ip} title="将该 IP 加入全集群防火墙黑名单" className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 font-sans disabled:opacity-50"><Ban className="w-2.5 h-2.5" /><span>{blockingIP === l.ip ? '拉黑中...' : '拉黑 IP'}</span></button>)}
      </div>
    )},
  ];

  return (
    <div className="p-5 rounded-2xl glass-card space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2"><ShieldCheck className="w-4 h-4 text-emerald-400" /><span>订阅拉取防盗刷审计 (Access Audit)</span>{auditLogs.some((i) => i.status === 'denied') && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-rose-500/15 text-rose-300 border border-rose-500/30"><ShieldAlert className="w-3 h-3" />检测到异常探测</span>}</h3>
          <p className="text-xs text-slate-400 mt-0.5">自动记录每次客户端订阅拉取与错误密钥试探（保留最近 100 条）。如发现陌生海外 IP 盗刷，点击顶部「轮换密钥」即可一键熔断旧链接</p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button type="button" onClick={onRefreshAudit} disabled={loadingAudit} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-xs text-slate-200"><RefreshCw className={`w-3.5 h-3.5 ${loadingAudit ? 'animate-spin' : ''}`} /><span>刷新审计</span></button>
          {auditLogs.length > 0 && <button type="button" onClick={onClearAudit} disabled={clearingAudit} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/25 text-xs text-rose-300 disabled:opacity-50"><Trash2 className="w-3.5 h-3.5" /><span>清空记录</span></button>}
        </div>
      </div>

      {riskSummary && riskSummary.level !== 'safe' && (
        <div className={`p-3.5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${riskSummary.level === 'high' ? 'bg-rose-500/10 border-rose-500/35 text-rose-200' : 'bg-amber-500/10 border-amber-500/30 text-amber-200'}`}>
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-bold"><ShieldAlert className="w-4 h-4 shrink-0" /><span>{riskSummary.level === 'high' ? '高危防盗刷告警：检测到疑似订阅泄露或爬虫批量拉取' : '订阅访问风险提示：检测到多地域或非标客户端拉取'}</span><span className="px-2 py-0.5 rounded-full bg-slate-950/60 text-[10px] font-mono">24h 独立 IP: {riskSummary.uniqueIps24h} · 国家/地区: {riskSummary.uniqueCountries24h}</span></div>
            <ul className="text-[11px] opacity-90 list-disc list-inside space-y-0.5">{riskSummary.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          </div>
          <button type="button" onClick={onRotateKey} disabled={rotatingKey} className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-500 hover:bg-rose-600 text-white text-xs font-bold shrink-0 disabled:opacity-50"><KeyRound className="w-3.5 h-3.5" /><span>{rotatingKey ? '正在轮换...' : '立即轮换密钥熔断'}</span></button>
        </div>
      )}

      {!auditLogs.length ? <div className="p-6 text-center text-xs text-slate-500 bg-slate-950/40 rounded-xl border border-slate-800/70 font-mono">暂无客户端订阅拉取记录。当手机或桌面客户端更新订阅时，此处将实时记录设备软件类型与来源地区</div> : (
        <>
          <div className="md:hidden space-y-2">
            {rows.map((log, idx) => (
              <div key={`m-${log.timestamp}-${idx}`} className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1.5 text-xs font-mono">
                <div className="flex items-center justify-between gap-2"><span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700/80 text-slate-200 text-[11px] truncate">{log.clientApp || 'Unknown'} · {log.target}</span>{statusPill(log.status === 'denied')}</div>
                <div className="flex flex-wrap items-center justify-between gap-1 text-[11px] text-slate-400">
                  <span>{log.flag || '🌐'} {log.ip || '-'} {log.geo ? `(${log.geo})` : ''}</span>
                  <div className="flex items-center gap-2"><span>{fmtTime(log.timestamp)}</span>{log.ip && (bannedIps.has(log.ip) ? <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[10px] font-sans">已拉黑</span> : <button type="button" onClick={() => onBlockIP(log.ip)} disabled={blockingIP === log.ip} className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 text-[10px] font-sans">{blockingIP === log.ip ? '拉黑中...' : '拉黑'}</button>)}</div>
                </div>
              </div>
            ))}
          </div>
          <div className="hidden md:block"><DataTable columns={cols} rows={rows} rowKey={(l, idx) => `${l.timestamp}-${idx}`} compact /></div>
        </>
      )}
    </div>
  );
};

export const SourceUpsertModal: React.FC<{
  editingSource: SourceUpsertInput; setEditingSource: (v: SourceUpsertInput | null) => void; isAutoManagedEdit: boolean; savingSource: boolean; onSave: (e: React.FormEvent) => void;
}> = ({ editingSource, setEditingSource, isAutoManagedEdit, savingSource, onSave }) => {
  const upd = (p: Partial<SourceUpsertInput>) => setEditingSource({ ...editingSource, ...p });
  return (
    <ActionModal open onClose={() => setEditingSource(null)} maxWidthClass="max-w-xl" onSubmit={onSave}
      title={editingSource.name ? '编辑聚合节点源' : '添加节点源 / 外部订阅'} subtitle="保存后无需重启容器，SubHub 将立即合并进全平台订阅链接"
      footer={<><button type="button" onClick={() => setEditingSource(null)} className="px-4 py-2 rounded-xl text-xs text-slate-400 hover:text-white hover:bg-slate-800">取消</button><button type="submit" disabled={savingSource} className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs disabled:opacity-50">{savingSource && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}<span>{savingSource ? '正在校验并保存...' : '保存节点源'}</span></button></>}>
      {!isAutoManagedEdit && (
        <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-slate-950 border border-slate-800 text-xs">
          {([['local', '粘贴节点链接 (Local URIs)', 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30'], ['remote', '远程外部订阅 (HTTP/HTTPS)', 'bg-blue-500/20 text-blue-300 border-blue-500/30']] as const).map(([src, label, activeCls]) => (
            <button key={src} type="button" onClick={() => upd({ source: src })} className={`py-2 rounded-lg font-semibold ${editingSource.source === src ? `${activeCls} border` : 'text-slate-400 hover:text-white'}`}>{label}</button>
          ))}
        </div>
      )}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div><label className="block text-xs text-slate-400 mb-1">显示名称 *</label><input type="text" required value={editingSource.displayName} onChange={(e) => upd({ displayName: e.target.value })} placeholder="例如: 日本备用 VPS / 主力机场" className={FIELD_CLS} /></div>
        <div><label className="block text-xs text-slate-400 mb-1">备注说明 (可选)</label><input type="text" value={editingSource.remark || ''} onChange={(e) => upd({ remark: e.target.value })} placeholder="例如: 东京 CN2 GIA" className={FIELD_CLS} /></div>
      </div>
      {editingSource.source === 'remote' ? (
        <div className="space-y-3.5">
          <div><label className="block text-xs text-slate-400 mb-1">远程订阅 URL *</label><input type="url" required value={editingSource.url || ''} onChange={(e) => upd({ url: e.target.value })} placeholder="https://example.com/api/v1/client/subscribe?token=..." className={`${FIELD_CLS} font-mono text-emerald-300 focus:border-blue-500`} /><p className="text-[11px] text-slate-500 mt-1.5">全格式支持 Base64 URI、Clash YAML 与 Sing-box JSON，内置反爬 UA 自动协商与 10 分钟容灾缓存。</p></div>
          <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-3">
            <div className="text-[11px] font-semibold text-slate-300">反爬伪装与拉取通道策略 (Anti-WAF Options)</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div><label className="block text-[11px] text-slate-400 mb-1">客户端 User-Agent 伪装</label><select value={editingSource.userAgent || 'auto'} onChange={(e) => upd({ userAgent: e.target.value })} className={`${SELECT_CLS} w-full py-2`}><option value="auto">智能自适应协商 (推荐)</option><option value="v2rayng">v2rayNG (轻量 Base64 URI)</option><option value="shadowrocket">Shadowrocket (iOS CFNetwork)</option><option value="clashmeta">Clash.Meta / Mihomo (YAML)</option><option value="singbox">Sing-box SFA (JSON)</option></select></div>
              <div><label className="block text-[11px] text-slate-400 mb-1">拉取出口通道</label><select value={editingSource.proxyMode || 'auto'} onChange={(e) => upd({ proxyMode: e.target.value })} className={`${SELECT_CLS} w-full py-2`}><option value="auto">智能容灾 (直连优先 · 失败转 WARP)</option><option value="direct">强制本机直连 (Direct)</option><option value="warp">强制走 WARP SOCKS5 (127.0.0.1:40000)</option></select></div>
            </div>
          </div>
        </div>
      ) : (
        <div><label className="block text-xs text-slate-400 mb-1">节点分享链接 (每行一条 URI，或粘贴 Base64 / Clash YAML / Sing-box JSON) *</label><textarea rows={6} required value={editingSource.content || ''} onChange={(e) => upd({ content: e.target.value })} placeholder={'vless://uuid@host:443?security=reality&sni=...#Node-1\nhysteria2://pass@host:443/?sni=...#Node-2'} className={`${TEXTAREA_CLS} font-mono text-emerald-300`} /></div>
      )}
    </ActionModal>
  );
};

export const ConversionPreviewModal: React.FC<{
  previewTarget: string; previewData: SubscriptionPreviewResponse | null; loadingPreview: boolean; copiedKey: string | null;
  onSelectTarget: (target: string) => void; onCopyContent: () => void; onDownload: () => void; onClose: () => void;
}> = ({ previewTarget, previewData, loadingPreview, copiedKey, onSelectTarget, onCopyContent, onDownload, onClose }) => (
  <ActionModal open onClose={onClose} maxWidthClass="max-w-4xl" icon={<FileCode2 className="w-4 h-4 text-purple-400" />}
    title={<span className="flex items-center gap-2"><span>多客户端订阅实时转换预览</span>{previewData && <span className="px-2 py-0.5 rounded-md text-[11px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">{previewData.nodeCount} 个节点</span>}</span>}
    subtitle={<span className="font-mono">{previewData?.filename || '选择目标格式查看 SubHub 实时渲染结果'}</span>}>
    <div className="px-0 pb-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-1.5">{PREVIEW_TARGETS.map((t) => <button key={t.key} onClick={() => onSelectTarget(t.key)} className={`px-3 py-1.5 rounded-xl text-xs font-mono ${previewTarget === t.key ? 'bg-purple-500/20 text-purple-200 border border-purple-500/40 font-semibold' : 'bg-slate-950 text-slate-400 hover:text-white border border-slate-800'}`}>{t.label}</button>)}</div>
      {previewData && <div className="flex items-center gap-2"><button onClick={onCopyContent} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs">{copiedKey === 'preview-copy' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}<span>复制内容</span></button><button onClick={onDownload} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 text-xs font-semibold"><Download className="w-3.5 h-3.5" /><span>下载文件</span></button></div>}
    </div>
    <div className="p-4 rounded-xl bg-[#060913] font-mono text-xs text-slate-300 max-h-[55vh] overflow-y-auto">
      {loadingPreview ? <div className="py-12 text-center text-slate-400"><RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-purple-400" /><span>正在实时生成 {previewTarget} 配置...</span></div> : <pre className="whitespace-pre-wrap break-all leading-relaxed">{previewData?.content || ''}</pre>}
    </div>
  </ActionModal>
);

export const QRCodeModal: React.FC<{ url: string; onClose: () => void }> = ({ url, onClose }) => (
  <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
    <div className="bg-slate-900 border border-slate-800 rounded-3xl p-6 max-w-sm w-full flex flex-col items-center text-center shadow-2xl relative">
      <button onClick={onClose} className="absolute top-4 right-4 p-1.5 rounded-xl hover:bg-slate-800 text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
      <h4 className="text-base font-bold text-white mt-1">手机扫码快速导入</h4><p className="text-xs text-slate-400 mt-1">使用 Shadowrocket 或支持二维码的客户端扫码</p>
      <QRCodeBox value={url} size={236} className="mt-5" /><p className="text-[11px] font-mono text-slate-400 mt-4 break-all max-w-xs line-clamp-2">{url}</p>
    </div>
  </div>
);
