import React, { useMemo } from 'react';
import { AlertTriangle, FileCode2, KeyRound, PauseCircle, PlayCircle, Power, RefreshCw, ShieldCheck, Zap } from 'lucide-react';
import { Badge, Button, InfoBanner, PageHeader, SectionCard } from '../../ui';
import { DNSLeakTestCard } from '../components/DNSLeakTestCard';
import { ClientStatusResponse } from '../types';
import {
  canClearEngineCache, canMutateEngine, formatDurationSec, getEngineDisplayName,
  getEngineShortName, resolveActiveEngine, resolveDNSCapabilities, resolveEngineOptions,
} from './adguard/adguardHelpers';
import { AdGuardRulesAndRewritesSection, AdGuardUpstreamsCard, DNSBypassGuardCard, DNSStatsCard } from './adguard/AdGuardPanels';
import { AdGuardCredentialsDrawer, AdGuardLifecycleSection, AdGuardUninstalledView, DNSEngineDropdown } from './adguard/AdGuardViews';
import { useAdGuardController } from './adguard/useAdGuardController';

export interface AdGuardPageProps {
  active?: boolean; status: ClientStatusResponse | null; busy: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void; onRefreshStatus: () => void;
}

export const AdGuardPage: React.FC<AdGuardPageProps> = ({ active = true, status, busy, onAction, onRefreshStatus }) => {
  const c = useAdGuardController(active, status, onRefreshStatus);
  const { snap } = c;
  const activeEngine = resolveActiveEngine(snap), engineLabel = getEngineDisplayName(activeEngine, snap?.activeEngineLabel), engineShort = getEngineShortName(activeEngine);
  const selectedEngineOpt = useMemo(() => resolveEngineOptions(snap).find((o) => o.id === activeEngine), [snap, activeEngine]);
  const capabilities = useMemo(() => resolveDNSCapabilities(snap), [snap]);
  const canMutate = useMemo(() => canMutateEngine(snap), [snap]), canClearCache = useMemo(() => canClearEngineCache(snap, capabilities), [snap, capabilities]);

  const headerBadge = useMemo(() => {
    if (!snap) return <Badge tone="neutral">加载中</Badge>;
    if (!snap.supported) return <Badge tone="warn">当前平台不支持本地引擎</Badge>;
    if (!snap.installed) {
      if (selectedEngineOpt && !selectedEngineOpt.eligible) return <Badge tone="warn">低内存保护 · 内置 DoH 兜底</Badge>;
      return snap.fallbackDoHActive !== false ? <Badge tone="accent" dot>内置 DoH 兜底 · 未安装 {engineShort}</Badge> : <Badge tone="neutral">未安装 {engineShort}</Badge>;
    }
    if (!snap.dnsHealthy) return <Badge tone="danger">{snap.fallbackDoHActive ? `${engineShort} 未运行 · DoH 兜底` : `${engineShort} 未运行`}</Badge>;
    if (!snap.singboxLinked) return <Badge tone="warn" dot>{engineShort} 运行中 · 待接管</Badge>;
    return snap.protectionEnabled ? <Badge tone="ok" dot pulse>防劫持接管中 · {engineShort} ({snap.dnsAddr})</Badge> : <Badge tone="warn" dot>防劫持在线 · 暂停去广告中</Badge>;
  }, [snap, engineShort, selectedEngineOpt]);

  const headerDesc = snap ? [engineLabel, snap.version, `监听 ${snap.dnsAddr || '127.0.0.1:5353'}`, snap.isOpenWrt ? 'OpenWrt 闪存保护已开启' : ''].filter(Boolean).join(' · ')
    : '正在读取防劫持 DNS 引擎与解析遥测…';

  if (c.loading && !snap) return <div className="space-y-5"><PageHeader title="防劫持 DNS" description="正在读取防劫持 DNS 引擎与解析遥测…" /></div>;
  if (snap && !snap.installed) {
    return <AdGuardUninstalledView snap={snap} busy={busy} mutating={c.mutating} switchingEngine={c.switchingEngine} headerBadge={headerBadge} onSwitchEngine={c.handleSwitchEngine} onAction={onAction} />;
  }

  return (
    <div className="space-y-5">
      <PageHeader title="防劫持 DNS" description={headerDesc} badge={headerBadge} actions={
        <>
          <DNSEngineDropdown snap={snap} busy={busy} mutating={c.mutating} switchingEngine={c.switchingEngine} onSwitchEngine={c.handleSwitchEngine} onAction={onAction} />
          <Button size="sm" variant="secondary" loading={c.probing} disabled={!snap?.dnsHealthy} onClick={() => void c.runProbe(false)} icon={<Zap className="w-3.5 h-3.5" />}>实测上游</Button>
          {capabilities.canClearCache && <Button size="sm" variant="secondary" disabled={c.mutating || !canClearCache} onClick={() => void c.handleClearCache()} icon={<RefreshCw className="w-3.5 h-3.5" />}>清 DNS 缓存</Button>}
          {(capabilities.hasNativeWebPanel || capabilities.hasConfigPreview) && (
            <Button size="sm" variant="primary" onClick={() => void c.openCredentialsDrawer()} icon={capabilities.hasNativeWebPanel ? <KeyRound className="w-3.5 h-3.5" /> : <FileCode2 className="w-3.5 h-3.5" />}>
              {capabilities.hasNativeWebPanel ? '原生面板与凭据' : '生效配置与诊断'}
            </Button>
          )}
        </>
      } />

      {snap && capabilities.hasPauseProtection && snap.dnsHealthy && !snap.protectionEnabled && (
        <InfoBanner tone="warn" icon={<PauseCircle className="w-5 h-5" />}
          title={`去广告规则过滤已临时暂停${c.pauseRemainSec > 0 ? `（剩余 ${formatDurationSec(c.pauseRemainSec)} 自动恢复）` : ''}`}
          actions={<Button size="sm" variant="primary" disabled={c.mutating || !canMutate} icon={<PlayCircle className="w-3.5 h-3.5" />} onClick={() => void c.handleProtection(true, 0)}>立即恢复拦截</Button>}>
          {engineLabel} 纯 IP 加密防劫持 DoH 解析仍在正常运行中，全屋网络不受任何影响。
        </InfoBanner>
      )}

      {snap && (!snap.dnsHealthy || !snap.singboxLinked) && (
        <InfoBanner tone="warn" icon={<AlertTriangle className="w-5 h-5" />}
          title={!snap.dnsHealthy ? `${engineLabel} 当前处于停止状态` : `${engineLabel} 已运行，但当前 sing-box 尚未将 dns_local 切换至本地接管`}
          actions={<Button size="sm" variant="primary" disabled={busy} icon={<Power className="w-3.5 h-3.5" />} onClick={() => onAction('dns-start')}>启动并接管 DNS</Button>}>
          点击右侧按钮即可在确认本地加密解析就绪后，平滑热重载 sing-box 完成零断网接管。
        </InfoBanner>
      )}

      {capabilities.hasQueryStats && <DNSStatsCard snap={snap} probe={c.probe} probing={c.probing} mutating={c.mutating} canMutate={canMutate} onWhitelist={c.handleWhitelist} />}

      {Boolean(snap?.dnsHealthy && capabilities.hasPauseProtection) && snap && (
        <SectionCard title="防误伤快捷控制" icon={<ShieldCheck className="w-4 h-4" />} subtitle="遇到小程序、电商活动或视频激励加载异常时可一键临时放行广告拦截（不断网），到点自动恢复">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {snap.protectionEnabled ? [{ min: 5, label: '暂停过滤 5 分钟', icon: <PauseCircle className="w-3.5 h-3.5" /> }, { min: 30, label: '暂停 30 分钟' }, { min: 60, label: '暂停 1 小时' }].map((p) => (
                <Button key={p.min} size="sm" variant="secondary" disabled={c.mutating || !canMutate} icon={p.icon} onClick={() => void c.handleProtection(false, p.min)}>{p.label}</Button>
              )) : <Button size="sm" variant="primary" disabled={c.mutating || !canMutate} icon={<PlayCircle className="w-3.5 h-3.5" />} onClick={() => void c.handleProtection(true, 0)}>立即恢复去广告保护</Button>}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-secondary">
              {(snap.autoWhitelistedSubs?.length || 0) > 0 && <Badge tone="ok">已自动保护 {snap.autoWhitelistedSubs.length} 个订阅域名</Badge>}
              {(snap.auditManagedCount || 0) > 0 && <Badge tone="accent">行为审计联动阻断 {snap.auditManagedCount} 条</Badge>}
            </div>
          </div>
        </SectionCard>
      )}

      <AdGuardUpstreamsCard snap={snap} probe={c.probe} probing={c.probing} savingUpstreams={c.savingUpstreams} mutating={c.mutating}
        canMutate={canMutate} onRunProbe={() => void c.runProbe(false)} onUpdateUpstreams={c.handleUpdateUpstreams}
        onTogglePreset={c.handleToggleUpstreamPreset} onRemoveUpstream={c.handleRemoveUpstream} />

      <DNSBypassGuardCard active={active} />
      <DNSLeakTestCard />

      <AdGuardRulesAndRewritesSection snap={snap} capabilities={capabilities} canMutate={canMutate} mutating={c.mutating}
        onWhitelist={c.handleWhitelist} onAddRewrite={c.handleAddRewrite} onDeleteRewrite={(d, a) => void c.handleDeleteRewrite(d, a)}
        onFilterToggle={(u, n, en) => void c.handleFilterToggle(u, n, en)} onAddCustomFilter={c.handleAddCustomFilter}
        onRemoveCustomFilter={(u, n) => void c.handleRemoveCustomFilter(u, n)} onRefreshFilters={() => void c.handleRefreshFilters()} />

      <AdGuardLifecycleSection snap={snap} capabilities={capabilities} busy={busy} onAction={onAction} />

      <AdGuardCredentialsDrawer open={c.credOpen} snap={snap} capabilities={capabilities} credData={c.credData} credLoading={c.credLoading}
        resettingPwd={c.resettingPwd} configPreview={c.configPreview} configPreviewLoading={c.configPreviewLoading} configPreviewError={c.configPreviewError}
        onClose={() => c.setCredOpen(false)} onResetPassword={c.handleResetPassword} onRefreshConfigPreview={c.loadConfigPreview} />
    </div>
  );
};
