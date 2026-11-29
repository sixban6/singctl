import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle, Check, CheckCircle2, ChevronDown, Download, ExternalLink, Eye, EyeOff,
  FileCode2, Gauge, HardDrive, Loader2, MemoryStick, Power, RefreshCw, RotateCw, ShieldCheck, Sparkles, Trash2,
} from 'lucide-react';
import { Badge, BadgeTone, Button, CopyButton, InfoBanner, PageHeader, SectionCard, SlideDrawer, StatusDot } from '../../../ui';
import {
  AdGuardCredentialsResponse, DNSCapabilities, DNSConfigPreviewResponse,
  DNSEngineID, DNSEngineOption, DNSEnginePreference, DNSOverviewSnapshot,
} from '../../types';
import { getEngineDisplayName, isMemoryOnlyBlocked, resolveActiveEngine, resolveEngineOptions, resolveRecommendedEngine } from './adguardHelpers';

export interface DNSEngineDropdownProps {
  snap: DNSOverviewSnapshot | null; busy: boolean; mutating: boolean; switchingEngine: DNSEnginePreference | null;
  onSwitchEngine: (engine: DNSEnginePreference, forceLowMemory?: boolean) => Promise<boolean>;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}

const getEngineIcon = (id: DNSEngineID) => id === 'smartdns' ? <Gauge className="w-3.5 h-3.5" /> : <ShieldCheck className="w-3.5 h-3.5" />;
const getSummaryLine = (o: DNSEngineOption) => o.id === 'smartdns'
  ? `轻量极速并发测速 · ${o.diskHint || '~3 MB'} 闪存 / ${o.ramHint || '~10 MB'} 内存`
  : `全功能可视化与海量规则 · ${o.diskHint || '~80 MB'} 闪存${o.ramHint ? ` / ${o.ramHint} 内存` : ''}`;

export const DNSEngineDropdown: React.FC<DNSEngineDropdownProps> = ({ snap, busy, mutating, switchingEngine, onSwitchEngine, onAction }) => {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null), triggerRef = useRef<HTMLButtonElement>(null);
  const activeEngine = resolveActiveEngine(snap), recommendedEngine = resolveRecommendedEngine(snap);
  const configuredEngine: DNSEnginePreference = snap?.configuredEngine === 'smartdns' || snap?.configuredEngine === 'adguard' ? snap.configuredEngine : 'auto';
  const engines = resolveEngineOptions(snap), activeLabel = getEngineDisplayName(activeEngine, snap?.activeEngineLabel);
  const isSwitching = switchingEngine !== null, anyDisabled = busy || mutating || isSwitching;

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (!containerRef.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); triggerRef.current?.focus(); } };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey); };
  }, [open]);

  const statusTone: BadgeTone = !snap ? 'neutral' : !snap.installed ? 'accent' : snap.dnsHealthy && snap.singboxLinked ? 'ok' : snap.dnsHealthy ? 'warn' : 'danger';
  const confirmForce = (engine: DNSEnginePreference, opt: DNSEngineOption) => onAction(
    'dns-switch', { engine, forceLowMemory: true },
    `当前设备可用内存偏低（${opt.blockedReason || '触发低内存保护'}），强行运行 ${opt.name} 可能导致路由器 OOM 死机断网。确定要忽略低内存保护并强制切换吗？`,
  );
  const recOpt = engines.find((e) => e.id === recommendedEngine);
  const autoHardBlocked = Boolean(recOpt && !recOpt.eligible && !isMemoryOnlyBlocked(recOpt));

  return (
    <div ref={containerRef} className="relative inline-block text-left">
      <button ref={triggerRef} type="button" disabled={!snap || anyDisabled} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((v) => !v)}
        style={{ backgroundColor: 'var(--bg-surface-1)', borderColor: open ? 'var(--border-strong)' : 'var(--border-subtle)' }}
        className="h-8 px-3 rounded-xl border text-xs font-medium text-primary inline-flex items-center gap-2 transition-all duration-150 hover:bg-surfaceHover disabled:opacity-50 disabled:pointer-events-none select-none cursor-pointer shadow-sm">
        <StatusDot tone={statusTone} pulse={Boolean(snap?.installed && snap?.dnsHealthy && snap?.singboxLinked)} />
        <span className="text-secondary flex items-center shrink-0">{isSwitching ? <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" /> : getEngineIcon(activeEngine)}</span>
        <span className="font-semibold tracking-tight whitespace-nowrap">{isSwitching ? '切换中…' : activeLabel}</span>
        {configuredEngine === 'auto' && !isSwitching && <span className="px-1.5 py-0.5 rounded-md text-[10px] font-medium leading-none whitespace-nowrap" style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}>自动</span>}
        <ChevronDown className={`w-3.5 h-3.5 text-muted transition-transform duration-150 shrink-0 ${open ? 'rotate-180 text-primary' : ''}`} />
      </button>

      {open && (
        <div role="menu" aria-label="切换防劫持 DNS 引擎" style={{ backgroundColor: 'var(--bg-surface-1)', borderColor: 'var(--border-subtle)' }}
          className="absolute left-0 sm:left-auto sm:right-0 mt-2 w-[min(calc(100vw-2rem),23rem)] rounded-2xl border shadow-2xl shadow-black/50 p-1.5 z-50 animate-sc-in">
          <div className="flex items-center justify-between px-2.5 py-1.5 text-[11px] text-muted border-b border-subtle mb-1"><span>防劫持 DNS 引擎</span><span className="font-mono">零断网原子切换</span></div>
          <div className="space-y-1">
            <button type="button" role="menuitem" disabled={anyDisabled || autoHardBlocked} onClick={() => {
              setOpen(false);
              if (anyDisabled || (configuredEngine === 'auto' && recOpt?.installed)) return;
              if (recOpt && !recOpt.eligible) { if (isMemoryOnlyBlocked(recOpt)) confirmForce('auto', recOpt); return; }
              if (recOpt?.installed) void onSwitchEngine('auto', false);
              else onAction('dns-switch', { engine: 'auto' });
            }} className={`w-full text-left px-2.5 py-2 rounded-xl border transition-colors flex items-start gap-2.5 ${
              configuredEngine === 'auto' ? 'bg-surface2 border-strong' : autoHardBlocked ? 'opacity-50 cursor-not-allowed border-transparent' : 'border-transparent hover:bg-surfaceHover cursor-pointer'
            }`}>
              <div className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 mt-0.5" style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}><Sparkles className="w-3.5 h-3.5" /></div>
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-primary truncate">自动选择 (推荐: {getEngineDisplayName(recommendedEngine)})</span>
                  {configuredEngine === 'auto' && <Check className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--status-ok)' }} />}
                </div>
                <p className="text-[11px] text-secondary leading-snug break-words">{snap?.recommendedReason || `根据本机闪存与可用内存自动评估，当前优先推荐 ${getEngineDisplayName(recommendedEngine)}`}</p>
              </div>
            </button>

            <div className="border-t border-subtle my-1" />

            {engines.map((opt) => {
              const isActive = opt.active || opt.id === activeEngine, isPinned = configuredEngine === opt.id;
              const memOnly = !opt.eligible && isMemoryOnlyBlocked(opt), hardBlocked = !opt.eligible && !memOnly;
              return (
                <button key={opt.id} type="button" role="menuitem" disabled={anyDisabled || hardBlocked} onClick={() => {
                  if (anyDisabled) return;
                  if (!opt.eligible) { if (memOnly) { setOpen(false); confirmForce(opt.id, opt); } return; }
                  setOpen(false);
                  if (opt.installed) { if (!(isPinned && isActive)) void onSwitchEngine(opt.id, false); } else onAction('dns-switch', { engine: opt.id });
                }} className={`w-full text-left px-2.5 py-2 rounded-xl border transition-colors flex items-start gap-2.5 ${
                  isPinned ? 'bg-surface2 border-strong' : hardBlocked ? 'opacity-55 cursor-not-allowed border-transparent bg-surface1' : 'border-transparent hover:bg-surfaceHover cursor-pointer'
                }`}>
                  <div className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 mt-0.5" style={{
                    backgroundColor: isActive && opt.installed ? 'var(--status-ok-soft)' : opt.recommended ? 'var(--accent-soft)' : 'var(--bg-surface-2)',
                    color: isActive && opt.installed ? 'var(--status-ok)' : opt.recommended ? 'var(--accent)' : 'var(--text-secondary)',
                  }}>{getEngineIcon(opt.id)}</div>
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                        <span className="text-xs font-semibold text-primary">{opt.name}</span>
                        {isActive && opt.installed && <Badge tone="ok">当前</Badge>}
                        {opt.recommended && <Badge tone="accent">推荐</Badge>}
                        {opt.installed && !isActive && <Badge tone="neutral">已安装</Badge>}
                        {!opt.installed && opt.eligible && <Badge tone="neutral">未安装</Badge>}
                      </div>
                      <div className="shrink-0 flex items-center">
                        {isPinned && opt.installed ? <Check className="w-3.5 h-3.5" style={{ color: 'var(--status-ok)' }} />
                          : hardBlocked ? <span className="text-[10px] text-muted">硬件受限</span>
                          : memOnly ? <span className="text-[10px] font-medium" style={{ color: 'var(--status-warn)' }}>强制安装</span>
                          : !opt.installed ? <span className="inline-flex items-center gap-1 text-[10px] font-medium text-secondary"><Download className="w-3 h-3" />安装</span> : null}
                      </div>
                    </div>
                    <p className="text-[11px] text-secondary leading-snug">{getSummaryLine(opt)}</p>
                    {!opt.eligible && opt.blockedReason && (
                      <div className="rounded-lg px-2 py-1 border text-[10.5px] leading-snug flex items-start gap-1.5" style={{
                        borderColor: hardBlocked ? 'var(--status-danger)' : 'var(--status-warn)',
                        backgroundColor: hardBlocked ? 'var(--status-danger-soft)' : 'var(--status-warn-soft)',
                      }}>
                        <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" style={{ color: hardBlocked ? 'var(--status-danger)' : 'var(--status-warn)' }} />
                        <span className="text-primary break-words">{opt.blockedReason}</span>
                      </div>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};

const FEATURES = [
  { title: '纯 IP 加密 DoH / DoT 防运营商抢答', desc: '接管 sing-box 国内分流与代理节点引导解析，并发查询阿里/腾讯纯 IP 加密上游，杜绝 UDP 53 污染。' },
  { title: 'SmartDNS / AdGuard Home 双引擎自由切换', desc: '中小闪存与轻量软路由优选 SmartDNS，大内存高配设备可选 AdGuard Home，随时通过顶部下拉菜单零断网切换。' },
  { title: '控制台一体化管理', desc: '直接在当前页面一键临时暂停去广告、实测加密上游、放行误拦域名、配置内网 NAS 域名映射。' },
  { title: '软路由闪存保护 + 永不断网兜底', desc: 'OpenWrt 全程零查询日志落盘保护闪存；停用、卸载或异常时底层 sing-box 自动回退内置加密 DoH 兜底。' },
];

export const AdGuardUninstalledView: React.FC<{
  snap: DNSOverviewSnapshot; busy: boolean; mutating: boolean; switchingEngine: DNSEnginePreference | null; headerBadge: React.ReactNode;
  onSwitchEngine: (engine: DNSEnginePreference, forceLowMemory?: boolean) => Promise<boolean>;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}> = ({ snap, busy, mutating, switchingEngine, headerBadge, onSwitchEngine, onAction }) => {
  const activeEngine = resolveActiveEngine(snap), engineLabel = getEngineDisplayName(activeEngine, snap.activeEngineLabel);
  const engines = resolveEngineOptions(snap), selectedOpt = engines.find((e) => e.id === activeEngine) || engines[0];
  const altOpt = engines.find((e) => e.id !== activeEngine && e.eligible);
  const memOnlyBlocked = Boolean(selectedOpt && !selectedOpt.eligible && isMemoryOnlyBlocked(selectedOpt));
  const hardBlocked = Boolean(!snap.supported || (selectedOpt && !selectedOpt.eligible && !memOnlyBlocked));
  const blockedReason = selectedOpt && !selectedOpt.eligible ? selectedOpt.blockedReason : undefined;

  return (
    <div className="space-y-5">
      <PageHeader title="防劫持 DNS" description={`当前已选 ${engineLabel}（尚未安装）· 支持 SmartDNS 与 AdGuard Home 双引擎切换`} badge={headerBadge}
        actions={<DNSEngineDropdown snap={snap} busy={busy} mutating={mutating} switchingEngine={switchingEngine} onSwitchEngine={onSwitchEngine} onAction={onAction} />} />

      {snap.fallbackDoHActive !== false && (
        <InfoBanner tone="ok" icon={<CheckCircle2 className="w-5 h-5" />} title="底层 sing-box 正在使用纯 IP 加密 DoH 应急防劫持兜底，安装期间全屋零断网">
          当前尚未安装本地独立防劫持 DNS 引擎，网关已自动通过内置加密 DoH 阻断运营商明文 DNS 抢答；完成下方引擎安装并验活后，将两阶段原子平滑接管。
        </InfoBanner>
      )}

      <SectionCard title={`部署防劫持 DNS 引擎 · ${engineLabel}`} icon={activeEngine === 'smartdns' ? <Gauge className="w-4 h-4" /> : <ShieldCheck className="w-4 h-4" />}
        subtitle={snap.recommendedReason || '安装与切换全程免向导自动配置，验活本地加密解析就绪后再热切 sing-box，确保零断网'}
        actions={<div className="flex flex-wrap items-center gap-1.5">{selectedOpt?.recommended && <Badge tone="accent"><Sparkles className="w-2.5 h-2.5" />硬件推荐</Badge>}<Badge tone={hardBlocked ? 'danger' : memOnlyBlocked ? 'warn' : 'ok'}>{hardBlocked ? '硬件门槛受限' : memOnlyBlocked ? '低内存保护' : '硬件适配通过'}</Badge></div>}>
        <div className="space-y-5">
          {selectedOpt && (
            <div className="rounded-xl p-3.5 bg-surface2 border border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap"><span className="text-sm font-semibold text-primary">{selectedOpt.name}</span><Badge tone="neutral">未安装</Badge></div>
                <p className="text-xs text-secondary leading-relaxed">{selectedOpt.tagline}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0 text-[11px] font-mono text-muted tnum">
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface1 border border-subtle"><HardDrive className="w-3 h-3" />闪存 {selectedOpt.diskHint}</span>
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface1 border border-subtle"><MemoryStick className="w-3 h-3" />内存 {selectedOpt.ramHint}</span>
              </div>
            </div>
          )}

          {(hardBlocked || memOnlyBlocked) && blockedReason && (
            <InfoBanner tone={hardBlocked ? 'danger' : 'warn'} icon={<AlertTriangle className="w-4 h-4" />} title={hardBlocked ? `${engineLabel} 当前硬件条件不满足` : `${engineLabel} 已触发小内存防 OOM 保护`}>
              <div className="break-words">{blockedReason}</div>
              {altOpt && <div className="text-[11px] sm:text-xs mt-1">建议直接改选轻量化 <strong className="text-primary">{altOpt.name}</strong>（闪存 {altOpt.diskHint} / 内存 {altOpt.ramHint}），或通过右上角引擎下拉菜单切换安装。</div>}
            </InfoBanner>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {FEATURES.map((item) => (
              <div key={item.title} className="p-3.5 rounded-xl bg-surface2 border border-subtle space-y-1">
                <div className="text-xs sm:text-sm font-semibold text-primary">{item.title}</div>
                <div className="text-[11px] sm:text-xs text-secondary leading-relaxed">{item.desc}</div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-subtle">
            {!snap.supported ? (
              <><Button variant="secondary" disabled icon={<Download className="w-4 h-4" />}>当前平台暂不支持本地引擎</Button><span className="text-xs text-muted">请在 Linux / OpenWrt 网关设备上部署 SmartDNS 或 AdGuard Home。</span></>
            ) : hardBlocked ? (
              altOpt ? <Button variant="primary" disabled={busy} icon={<Download className="w-4 h-4" />} onClick={() => onAction('dns-switch', { engine: altOpt.id })}>改选并一键安装 {altOpt.name}</Button>
                : <Button variant="secondary" disabled>硬件门槛不满足 · 保持内置 DoH 兜底</Button>
            ) : memOnlyBlocked ? (
              <>
                {altOpt && <Button variant="primary" disabled={busy} icon={<Download className="w-4 h-4" />} onClick={() => onAction('dns-switch', { engine: altOpt.id })}>改选并安装推荐引擎 ({altOpt.name})</Button>}
                <Button variant="ghost" disabled={busy} onClick={() => onAction('dns-switch', { engine: activeEngine, forceLowMemory: true }, `当前设备可用内存偏低（${blockedReason || '触发低内存保护'}），强行运行 ${engineLabel} 可能导致路由器 OOM 死机断网。确定要忽略低内存保护并强制安装吗？`)}>已知晓 OOM 风险，仍强制安装 {engineLabel}</Button>
              </>
            ) : (
              <><Button variant="primary" disabled={busy} icon={<Download className="w-4 h-4" />} onClick={() => onAction('dns-switch', { engine: activeEngine })}>一键安装并接管 {engineLabel}</Button><span className="text-xs text-muted">也可点击右上角引擎下拉菜单改选另一个引擎安装</span></>
            )}
          </div>
        </div>
      </SectionCard>
    </div>
  );
};

export const AdGuardLifecycleSection: React.FC<{
  snap: DNSOverviewSnapshot | null; capabilities: DNSCapabilities; busy: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}> = ({ snap, capabilities, busy, onAction }) => {
  const activeEngine = resolveActiveEngine(snap), engineLabel = getEngineDisplayName(activeEngine, snap?.activeEngineLabel);
  return (
    <SectionCard title={`服务生命周期与安全切换 · ${engineLabel}`}
      subtitle={`停用或卸载 ${engineLabel} 时会自动先将 sing-box dns_local 平滑回退至运营商/基础公网 DNS 兜底，确保全屋网关零断网`}>
      <div className="flex flex-wrap items-center gap-2.5">
        {snap?.dnsHealthy ? (
          <>
            <Button size="sm" variant="secondary" disabled={busy} icon={<RotateCw className="w-3.5 h-3.5" />} onClick={() => onAction('dns-restart')}>重启服务</Button>
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => onAction('dns-stop', {}, `确认停用本地 ${engineLabel} 接管？系统将自动先把 sing-box 切回运营商/基础公网 DNS 兜底，不会中断当前网络。`)}>安全停用接管</Button>
          </>
        ) : <Button size="sm" variant="primary" disabled={busy} icon={<Power className="w-3.5 h-3.5" />} onClick={() => onAction('dns-start')}>启动并接管 DNS</Button>}
        <Button size="sm" variant="secondary" disabled={busy} icon={<Download className="w-3.5 h-3.5" />}
          onClick={() => onAction('dns-install', { engine: activeEngine }, `确认重新安装 / 刷新 ${engineLabel}？期间将保持安全公网 DNS 兜底不断网，既有配置自动保留。`)}>重装引擎</Button>
        {activeEngine === 'adguard' && <Button size="sm" variant="secondary" disabled={busy} icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={() => onAction('dns-update')}>更新核心版本</Button>}
        {capabilities.canUninstall && (
          <Button size="sm" variant="danger" disabled={busy} icon={<Trash2 className="w-3.5 h-3.5" />}
            onClick={() => onAction('dns-uninstall', { engine: activeEngine, purge: false }, `确认卸载 ${engineLabel}？（将自动先把 sing-box 切回运营商/基础公网 DNS 兜底保证不断网，并保留自定义配置文件以备重装恢复）`)}>安全卸载</Button>
        )}
      </div>
    </SectionCard>
  );
};

export const AdGuardCredentialsDrawer: React.FC<{
  open: boolean; snap: DNSOverviewSnapshot | null; capabilities: DNSCapabilities;
  credData: AdGuardCredentialsResponse | null; credLoading: boolean; resettingPwd: boolean;
  configPreview: DNSConfigPreviewResponse | null; configPreviewLoading: boolean; configPreviewError: string | null;
  onClose: () => void; onResetPassword: () => Promise<boolean>; onRefreshConfigPreview: () => Promise<void>;
}> = ({ open, snap, capabilities, credData, credLoading, resettingPwd, configPreview, configPreviewLoading, configPreviewError, onClose, onResetPassword, onRefreshConfigPreview }) => {
  const [showPwd, setShowPwd] = useState(false);
  const engineLabel = getEngineDisplayName(resolveActiveEngine(snap), snap?.activeEngineLabel);
  const webUrl = credData?.webUrl || snap?.webUrl || '', username = credData?.username || snap?.username || 'root';

  return (
    <SlideDrawer open={open} onClose={onClose} size="lg"
      title={capabilities.hasNativeWebPanel ? `原生 ${engineLabel} 面板与配置` : `${engineLabel} 生效配置与诊断`}
      subtitle={capabilities.hasNativeWebPanel ? '局域网管理凭据与实时生效配置摘要（仅绑定私网/回环，绝不暴露公网）' : '查看当前防劫持 DNS 引擎实时生效的配置内容、落盘路径与运行摘要'}>
      <div className="space-y-5 py-1 text-xs sm:text-sm">
        {capabilities.hasNativeWebPanel && (
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2"><span className="text-xs font-semibold text-primary">原生 Web 管理面板与凭据</span><Badge tone="neutral">仅限局域网访问</Badge></div>
            {credLoading ? <div className="py-6 text-center text-muted">正在读取管理凭据…</div> : (
              <>
                <div className="p-3.5 rounded-xl bg-surface2 border border-subtle space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-secondary">局域网访问地址</span>
                    <div className="flex items-center gap-1.5">
                      <CopyButton text={webUrl} label="复制" toastMsg="已复制面板地址" />
                      {webUrl && <a href={webUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-semibold bg-[var(--accent)] text-white"><span>打开面板</span><ExternalLink className="w-3 h-3" /></a>}
                    </div>
                  </div>
                  <div className="font-mono text-primary break-all">{webUrl || '-'}</div>
                </div>
                <div className="p-3.5 rounded-xl bg-surface2 border border-subtle space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-secondary">管理员账号</span>
                    <div className="flex items-center gap-2"><span className="font-mono font-semibold text-primary">{username}</span><CopyButton text={username} label="" toastMsg="已复制管理员账号" /></div>
                  </div>
                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-subtle">
                    <span className="text-secondary">管理员密码</span>
                    {credData?.password ? (
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-primary">{showPwd ? credData.password : '••••••••••••••••'}</span>
                        <Button size="xs" variant="ghost" onClick={() => setShowPwd((v) => !v)} icon={showPwd ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />} />
                        <CopyButton text={credData.password} label="复制密码" toastMsg="已复制管理员密码" variant="secondary" />
                      </div>
                    ) : <span className="text-muted text-xs">密码已哈希落盘，点击下方可一键重置</span>}
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-muted">重置不会影响已添加的去广告规则库与内网重写映射</span>
                  <Button size="sm" variant="secondary" loading={resettingPwd} onClick={async () => { if (await onResetPassword()) setShowPwd(true); }}>生成新随机密码</Button>
                </div>
              </>
            )}
          </div>
        )}

        {capabilities.hasConfigPreview && (
          <div className="space-y-3 pt-1">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-primary"><FileCode2 className="w-4 h-4 text-sky-400" /><span>{configPreview?.title || `${engineLabel} 实时生效配置`}</span></div>
              <div className="flex items-center gap-1.5">
                <Button size="xs" variant="ghost" loading={configPreviewLoading} onClick={() => void onRefreshConfigPreview()} icon={<RefreshCw className="w-3 h-3" />}>刷新</Button>
                <CopyButton text={configPreview?.content || ''} label="复制配置" toastMsg="已复制实时生效配置" variant="secondary" />
              </div>
            </div>
            {configPreviewLoading && !configPreview ? <div className="py-8 text-center text-muted">正在读取实时生效配置预览…</div>
              : configPreviewError ? <InfoBanner tone="danger" actions={<Button size="xs" variant="secondary" onClick={() => void onRefreshConfigPreview()}>重新读取</Button>}>读取配置预览失败：{configPreviewError}</InfoBanner>
              : configPreview ? (
                <div className="space-y-2.5">
                  {configPreview.runtimeSummary && <div className="p-3 rounded-xl bg-surface2 border border-subtle text-xs text-secondary leading-relaxed"><div className="text-[11px] font-semibold text-primary mb-1">运行摘要</div><div>{configPreview.runtimeSummary}</div></div>}
                  {configPreview.path && <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-surface2 border border-subtle text-xs"><span className="font-mono text-secondary truncate" title={configPreview.path}>{configPreview.path}</span><CopyButton text={configPreview.path} label="复制路径" toastMsg="已复制配置文件路径" /></div>}
                  <pre className="p-3.5 rounded-xl bg-slate-950/90 border border-slate-800 text-[11px] sm:text-xs font-mono text-slate-200 overflow-x-auto max-h-[52vh] overflow-y-auto whitespace-pre leading-relaxed">{configPreview.content || '# 当前配置内容为空'}</pre>
                </div>
              ) : <div className="py-6 text-center text-muted">暂无可预览的生效配置</div>}
          </div>
        )}
      </div>
    </SlideDrawer>
  );
};
