import React, { useState, useEffect, useCallback } from 'react';
import { FileCode2, RefreshCw, Terminal } from 'lucide-react';
import { Badge, Button, ConfirmDialog, PageHeader, useToast } from '../../../ui';
import { useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import { ClientStatusResponse, FirewallBanItem, FirewallLogEvent, FirewallOverviewResponse } from '../../types';
import {
  BanScopeFilter, DEFAULT_FALLBACK_PORTS, FirewallGovernanceTabs, FirewallLogsDrawer,
  FirewallOverviewSection, FirewallRulesDrawer, RuleTabKey,
} from './FirewallSections';

export const FirewallPanel: React.FC<{
  status: ClientStatusResponse | null; busy: boolean; privacyMask?: boolean; embedded?: boolean; onRefreshStatus?: () => void;
}> = ({ status, busy, privacyMask = false, embedded = false, onRefreshStatus }) => {
  const { toast, error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [overview, setOverview] = useState<FirewallOverviewResponse | null>(null), [loading, setLoading] = useState(true);
  const [scopeFilter, setScopeFilter] = useState<BanScopeFilter>('all'), [searchInput, setSearchInput] = useState(''), [searchApplied, setSearchApplied] = useState('');
  const [sortBy, setSortBy] = useState<'expires' | 'target' | 'scope'>('expires'), [page, setPage] = useState(1), [activeTab, setActiveTab] = useState<RuleTabKey>('bans');
  const [modeInput, setModeInput] = useState<'standard' | 'minimal'>('standard'), [timeoutDaysInput, setTimeoutDaysInput] = useState(7);
  const [pingLimitInput, setPingLimitInput] = useState(10), [selectedPorts, setSelectedPorts] = useState<number[]>(DEFAULT_FALLBACK_PORTS);
  const [configDirty, setConfigDirty] = useState(false), [clearDynConfirmOpen, setClearDynConfirmOpen] = useState(false), [disableConfirmOpen, setDisableConfirmOpen] = useState(false);
  const [logsDrawerOpen, setLogsDrawerOpen] = useState(false), [logs, setLogs] = useState<FirewallLogEvent[]>([]), [rulesDrawerOpen, setRulesDrawerOpen] = useState(false);

  const syncConfigInputs = useCallback((ov: FirewallOverviewResponse) => {
    if (!ov?.config) return;
    setModeInput(ov.config.mode === 'minimal' ? 'minimal' : 'standard');
    setTimeoutDaysInput(ov.config.banTimeoutDays || 7);
    setPingLimitInput(ov.config.pingLimitPerSec || 10);
    setSelectedPorts(ov.config.protectedPorts?.length ? [...ov.config.protectedPorts] : [...DEFAULT_FALLBACK_PORTS]);
    setConfigDirty(false);
  }, []);

  const loadOverview = useCallback(async (opts?: { forceSyncConfig?: boolean; targetPage?: number }) => {
    setLoading((prev) => prev || overview === null);
    try {
      const res = await clientApi.getFirewallOverview({ scope: scopeFilter, search: searchApplied, sort: sortBy, page: opts?.targetPage ?? page, pageSize: 25 });
      setOverview(res);
      if (opts?.forceSyncConfig || !configDirty) syncConfigInputs(res);
    } catch (e) { error((e as Error).message || '读取防火墙状态失败'); }
    finally { setLoading(false); }
  }, [scopeFilter, searchApplied, sortBy, page, configDirty, syncConfigInputs, error, overview]);

  useEffect(() => { void loadOverview(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [scopeFilter, searchApplied, sortBy, page]);
  useEffect(() => {
    const t = window.setTimeout(() => { const next = searchInput.trim(); if (next !== searchApplied) { setPage(1); setSearchApplied(next); } }, 280);
    return () => window.clearTimeout(t);
  }, [searchInput, searchApplied]);

  const loadLogs = useCallback(() => run('logs', () => clientApi.getFirewallLogs(50), {
    errorMessage: '读取防火墙日志失败', onSuccess: (r) => setLogs(r.events || []),
  }), [run]);

  const st = overview?.status ?? status?.firewall, stats = overview?.stats, preflight = overview?.preflight;
  const supported = Boolean(st?.supported), kernelActive = Boolean(st?.kernelActive), autostartEnabled = Boolean(st?.autostartEnabled), drifted = Boolean(st?.drifted);
  const acting = isKeyBusy('act'), totalDynamicCount = (stats?.dynamicV4Count || 0) + (stats?.dynamicV6Count || 0), isDisabledAll = acting || busy || !supported;

  const runAct = async <T extends { overview?: FirewallOverviewResponse; message?: string }>(
    fn: () => Promise<T>, okMsg: (r: T) => string, errMsg: string, opts?: { syncConfig?: boolean; refreshPage1?: boolean; onDone?: () => void },
  ) => (await run('act', fn, {
    errorMessage: errMsg,
    successMessage: okMsg,
    onSuccess: async (res) => {
      opts?.onDone?.();
      if (res.overview) { setOverview(res.overview); if (opts?.syncConfig) syncConfigInputs(res.overview); }
      else { if (opts?.refreshPage1) setPage(1); await loadOverview({ forceSyncConfig: opts?.syncConfig, targetPage: opts?.refreshPage1 ? 1 : undefined }); }
      if (opts?.syncConfig) onRefreshStatus?.();
    },
  })) !== undefined;

  const applyConfigAndReload = (overrideMode?: 'standard' | 'minimal') => runAct(
    () => clientApi.applyFirewall({ mode: overrideMode ?? modeInput, banTimeoutDays: timeoutDaysInput, pingLimitPerSec: pingLimitInput, protectedPorts: selectedPorts }),
    (r) => r.message || '防火墙规则已生效', '应用防火墙规则失败', { syncConfig: true },
  );

  const handleManualBan = async (rawTarget: string, scope: 'dynamic' | 'forever') => {
    const t = rawTarget.trim();
    if (!t) { toast('请输入要封禁的公网 IP 或 CIDR 网段', 'info'); return false; }
    return runAct(() => clientApi.banFirewallTarget({ target: t, scope, timeoutDays: timeoutDaysInput }), (r) => r.message || `已封禁 ${r.target}`, '封禁失败', { refreshPage1: true });
  };

  const handleWhitelistAction = async (action: 'add' | 'remove', targetRaw: string) => {
    const t = targetRaw.trim();
    if (!t) { toast('请输入白名单 IP 或 CIDR 网段', 'info'); return false; }
    return runAct(() => clientApi.manageFirewallWhitelist(action, t), (r) => r.message || '白名单已更新', '白名单更新失败');
  };

  const togglePort = (port: number) => {
    if (preflight?.detectedSSHPorts?.includes(port) || preflight?.exemptServicePorts?.includes(port)) return;
    setConfigDirty(true);
    setSelectedPorts((p) => (p.includes(port) ? p.filter((x) => x !== port) : [...p, port].sort((a, b) => a - b)));
  };

  const handleAddCustomPort = (rawPort: string): boolean => {
    const p = Number(rawPort.trim());
    if (!Number.isInteger(p) || p < 1 || p > 65535) { toast('请输入合法端口号 (1~65535)', 'info'); return false; }
    if (preflight?.detectedSSHPorts?.includes(p)) { error(`安全拦截: 端口 ${p} 是当前 SSH 管理端口，禁止加入诱捕`); return false; }
    if (preflight?.exemptServicePorts?.includes(p)) { error(`安全拦截: 端口 ${p} 属于核心服务豁免端口，禁止加入诱捕`); return false; }
    setConfigDirty(true); setSelectedPorts((prev) => (prev.includes(p) ? prev : [...prev, p].sort((a, b) => a - b)));
    return true;
  };

  const statusBadge = !supported ? <Badge tone="warn">当前系统不支持</Badge>
    : drifted ? <Badge tone="warn" dot>规则异常 ({kernelActive ? '未设自启' : '内核未加载'})</Badge>
    : kernelActive ? <Badge tone="ok" dot>运行中 · {overview?.status?.mode === 'minimal' ? '极简黑名单' : '标准护盾'}</Badge> : <Badge tone="neutral">未启用</Badge>;

  const firewallActions = (
    <div className="flex flex-wrap items-center gap-2">
      <Button size="sm" variant="secondary" disabled={loading} icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />} onClick={() => void loadOverview()}>刷新</Button>
      {supported && <><Button size="sm" variant="secondary" icon={<Terminal className="w-3.5 h-3.5" />} onClick={() => { setLogsDrawerOpen(true); void loadLogs(); }}>拦截日志</Button>{kernelActive && <Button size="sm" variant="secondary" icon={<FileCode2 className="w-3.5 h-3.5" />} onClick={() => setRulesDrawerOpen(true)}>规则透视</Button>}</>}
    </div>
  );

  return (
    <div className="space-y-5">
      {embedded ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">{statusBadge}</div>
          {firewallActions}
        </div>
      ) : (
        <PageHeader title="防火墙加固" description="基于内核 nftables inet security 表的公网入口防扫描、高危端口诱捕与防自锁管理" badge={statusBadge} actions={firewallActions} />
      )}

      <FirewallOverviewSection overview={overview} supported={supported} kernelActive={kernelActive} autostartEnabled={autostartEnabled}
        drifted={drifted} acting={acting} isDisabledAll={isDisabledAll} privacyMask={privacyMask} modeInput={modeInput}
        onSelectMode={(m) => { setModeInput(m); setConfigDirty(true); }} onApplyAndReload={() => void applyConfigAndReload()}
        onOpenDisableConfirm={() => setDisableConfirmOpen(true)} onJumpToTab={(tab, scope) => { setActiveTab(tab); if (scope) { setScopeFilter(scope); setPage(1); } }} />

      <FirewallGovernanceTabs overview={overview} loading={loading} acting={acting} busy={busy} supported={supported} kernelActive={kernelActive}
        isDisabledAll={isDisabledAll} privacyMask={privacyMask} activeTab={activeTab} onActiveTabChange={setActiveTab} scopeFilter={scopeFilter}
        onScopeFilterChange={(s) => { setScopeFilter(s); setPage(1); }} searchInput={searchInput} onSearchInputChange={setSearchInput}
        searchApplied={searchApplied} sortBy={sortBy} onSortByChange={(s) => { setSortBy(s); setPage(1); }} onPageChange={setPage}
        modeInput={modeInput} timeoutDaysInput={timeoutDaysInput} onTimeoutDaysChange={(d) => { setTimeoutDaysInput(d); setConfigDirty(true); }}
        pingLimitInput={pingLimitInput} onPingLimitChange={(r) => { setPingLimitInput(r); setConfigDirty(true); }} selectedPorts={selectedPorts}
        onResetDefaultPorts={() => { setSelectedPorts([...DEFAULT_FALLBACK_PORTS]); setConfigDirty(true); }} onTogglePort={togglePort}
        onAddCustomPort={handleAddCustomPort} onManualBan={handleManualBan}
        onUnban={(item: FirewallBanItem) => void runAct(() => clientApi.unbanFirewallTarget({ target: item.target, scope: item.scope }), (r) => r.message || `已解封 ${item.target}`, '解封失败')}
        onOpenClearDynamicConfirm={() => setClearDynConfirmOpen(true)} onWhitelistAction={handleWhitelistAction} onSaveAndReload={() => void applyConfigAndReload()} />

      <FirewallLogsDrawer open={logsDrawerOpen} logs={logs} logsLoading={isKeyBusy('logs')} privacyMask={privacyMask} onClose={() => setLogsDrawerOpen(false)} onReload={() => void loadLogs()} />
      <FirewallRulesDrawer open={rulesDrawerOpen} overview={overview} onClose={() => setRulesDrawerOpen(false)} />

      <ConfirmDialog open={disableConfirmOpen} danger title="禁用并移除防火墙加固规则？"
        description="将彻底删除内核 inet security 表及开机自启脚本，当前动态黑名单中的扫描器也将一并清空（您写入 singctl.yaml 的自定义白名单配置会安全保留）。"
        confirmText="确认禁用移除" loading={acting} onCancel={() => setDisableConfirmOpen(false)}
        onConfirm={() => void runAct(() => clientApi.disableFirewall(), (r) => r.message || '已禁用防火墙加固', '停用防火墙失败', { syncConfig: true, onDone: () => setDisableConfirmOpen(false) })} />

      <ConfirmDialog open={clearDynConfirmOpen} danger title="清空 7 天动态黑名单？"
        description={`将立即释放动态黑名单中的 ${totalDynamicCount} 个临时封禁 IP（永久威胁段与累计拦截计数器仍会保留）。`}
        confirmText="确认清空" loading={acting} onCancel={() => setClearDynConfirmOpen(false)}
        onConfirm={() => void runAct(() => clientApi.clearDynamicFirewallBans('all'), (r) => r.message || '已清空动态黑名单', '清空失败', { refreshPage1: true, onDone: () => setClearDynConfirmOpen(false) })} />
    </div>
  );
};
