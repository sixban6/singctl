import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Cpu, FileCode, Layers, Link2, SlidersHorizontal } from 'lucide-react';
import { Badge, ConfirmDialog, InfoBanner, PageHeader, SegmentedTabs, useToast } from '../../ui';
import { useAsyncAction, useVisibilityInterval } from '../../hooks';
import { clientApi } from '../api';
import {
  AuditRouteRuleDeleteRequest, AuditRouteRuleUpsertRequest, ClientRoutingPresetState, ClientRoutingReport,
  ClientStatusResponse, SbConfigResponse, SbProxiesSnapshot, SbProxyMode, SbTrafficSnapshot,
} from '../types';
import { GroupsOrchestratorPanel } from './groups/GroupsOrchestratorPanel';
import { ProxyNodesPanel } from './singbox/ProxyNodesPanel';
import { SingBoxConfigEditorSection, SingBoxControlBar, SmartRoutingSection, SubscriptionsPanel } from './singbox/SingBoxSections';

type SbSubTab = 'routing' | 'nodes' | 'groups' | 'subs' | 'editor';
const VALID_SUBS: SbSubTab[] = ['routing', 'nodes', 'groups', 'subs', 'editor'];
const normalizeSbSubTab = (raw?: string): SbSubTab => (VALID_SUBS.includes(raw as SbSubTab) ? (raw as SbSubTab) : 'routing');

export const SingBoxPage: React.FC<{
  status: ClientStatusResponse | null; busy: boolean; initialSub?: string; onSubChange?: (sub: string) => void;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
  onNavigate: (tab: string, sub?: string) => void; onRefreshStatus?: () => void;
}> = ({ status, busy, initialSub, onSubChange, onAction, onNavigate, onRefreshStatus }) => {
  const { success, error, warn, toast } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [sub, setSub] = useState<SbSubTab>(() => normalizeSbSubTab(initialSub));
  useEffect(() => { if (initialSub !== undefined) setSub(normalizeSbSubTab(initialSub)); }, [initialSub]);
  const selectSubTab = (next: SbSubTab) => { setSub(next); onSubChange?.(next); };

  const [routing, setRouting] = useState<ClientRoutingReport | null>(null), [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [proxiesSnap, setProxiesSnap] = useState<SbProxiesSnapshot | null>(null), [traffic, setTraffic] = useState<SbTrafficSnapshot | null>(null);
  const [focusGroup, setFocusGroup] = useState<string | null>(null), [sbCfg, setSbCfg] = useState<SbConfigResponse | null>(null);
  const [jsonText, setJsonText] = useState(''), [selectedBackup, setSelectedBackup] = useState('');
  const [preserveManual, setPreserveManual] = useState(true), [restoreConfirmOpen, setRestoreConfirmOpen] = useState(false);

  const sb = status?.singbox, sbRunning = Boolean(sb?.running), isDelegated = status?.gateway?.effectiveWorkMode === 'delegated';

  const loadRouting = useCallback((silent = false) => run('routing', () => clientApi.getTrafficRouting(), {
    silentError: silent, errorMessage: '加载智能分流配置失败', onSuccess: setRouting,
  }), [run]);

  const loadProxies = useCallback(() => run('proxies', () => clientApi.getSbProxies(), {
    silentError: true, onSuccess: setProxiesSnap,
  }), [run]);

  const loadTraffic = useCallback(() => { clientApi.getSbTraffic().then(setTraffic).catch(() => {}); }, []);

  const loadSbConfig = useCallback(() => run('loadCfg', () => clientApi.getSbConfig(), {
    errorMessage: '加载 config.json 失败',
    onSuccess: (d) => { setSbCfg(d); setJsonText(d.content || ''); setPreserveManual(d.preserveManualConfig !== false); if (!d.checkable) warn('未检测到 sing-box 可执行文件，保存时将仅执行 JSON 语法校验'); },
  }), [run, warn]);

  useEffect(() => { void loadRouting(false); }, [loadRouting]);
  useEffect(() => {
    if (sbRunning) { void loadProxies(); void loadTraffic(); }
    else { setProxiesSnap(null); setTraffic(null); }
  }, [sbRunning, loadProxies, loadTraffic]);

  useVisibilityInterval(() => loadTraffic(), sbRunning && sub !== 'editor' ? 3000 : null);

  const prevBusyRef = useRef(busy);
  useEffect(() => {
    if (prevBusyRef.current && !busy) { void loadRouting(true); if (sbRunning) void loadProxies(); if (sub === 'editor') void loadSbConfig(); }
    prevBusyRef.current = busy;
  }, [busy, sub, sbRunning, loadRouting, loadProxies, loadSbConfig]);

  useEffect(() => { if (sub === 'editor' && !sbCfg) void loadSbConfig(); }, [sub, sbCfg, loadSbConfig]);

  const syncAfterRoutingChange = (nextRep?: ClientRoutingReport) => {
    if (nextRep) setRouting(nextRep);
    if (sbRunning) void loadProxies();
    if (sub === 'editor' || sbCfg) void loadSbConfig();
  };

  const handleModeSwitch = (nextMode: SbProxyMode) => {
    if (!sbRunning || isKeyBusy('mode') || proxiesSnap?.mode === nextMode) return;
    const prevSnap = proxiesSnap;
    if (proxiesSnap) setProxiesSnap({ ...proxiesSnap, mode: nextMode });
    void run('mode', () => clientApi.setSbMode(nextMode), {
      errorMessage: '切换模式失败',
      onSuccess: (res) => {
        if (res.snapshot) setProxiesSnap(res.snapshot); else void loadProxies();
        if (nextMode === 'global') toast('已切换为「全局代理」模式，可在下方「节点选择」控制 GLOBAL 出口', 'info');
        else success(res.message || `已切换为 ${nextMode}`);
      },
      onError: () => { if (prevSnap) setProxiesSnap(prevSnap); },
    });
  };

  const handleUpdatePreset = (item: ClientRoutingPresetState, nextEnabled: boolean, nextOutbound?: string, toastLabel?: string) => {
    if (busyKey?.startsWith('preset:') || isKeyBusy('reset')) return;
    const prevReport = routing, chosenGroup = nextOutbound || item.selectedGroup || item.defaultOutbound;
    if (routing) {
      const nextItems = routing.items.map((it) => it.id === item.id ? { ...it, enabled: nextEnabled, selectedGroup: chosenGroup, effectiveDest: nextEnabled ? chosenGroup : routing.directTag || '#DC' } : it);
      setRouting({ ...routing, items: nextItems, enabledCount: nextItems.filter((it) => it.enabled).length });
    }
    void run(`preset:${item.id}`, () => clientApi.updateTrafficRouting({ presets: { [item.id]: { enabled: nextEnabled, ...(nextOutbound ? { outbound: nextOutbound } : {}) } } }), {
      errorMessage: '切换失败',
      onSuccess: (res) => {
        syncAfterRoutingChange(res.report);
        success(toastLabel || (nextEnabled ? `已开启「${item.name}」分流 → ${chosenGroup}（${res.applied ? '已热生效' : '已保存'}）` : `已关闭「${item.name}」代理分流 → 直连 ${routing?.directTag || '#DC'}（${res.applied ? '已热生效' : '已保存'}）`));
      },
      onError: () => { if (prevReport) setRouting(prevReport); },
    });
  };

  const runCustomRule = <T extends { report?: ClientRoutingReport; message?: string }>(fn: () => Promise<T>, okMsg: string, errPrefix: string) =>
    run('customRule', fn, { errorMessage: errPrefix, onSuccess: (res) => { syncAfterRoutingChange(res.report); success(res.message || okMsg); } });

  const handleTogglePreserve = (nextVal: boolean) => {
    if (isKeyBusy('preserve')) return;
    const prevVal = preserveManual;
    setPreserveManual(nextVal);
    void run('preserve', () => clientApi.setSbConfigPreserve(nextVal), {
      errorMessage: '切换失败',
      onSuccess: (r) => {
        const eff = r.preserveManualConfig !== false;
        setPreserveManual(eff);
        success(eff ? '已开启「保留手动修改」：定时刷新订阅或升级版本时将自动保留 config.json 手改内容' : '已关闭「保留手动修改」：下次刷新或生成配置时将按最新订阅与默认模板全新覆盖');
      },
      onError: () => setPreserveManual(prevVal),
    });
  };

  const reloadAllCfg = async () => { await loadSbConfig(); void loadRouting(true); if (sbRunning) void loadProxies(); };
  const savingId = busyKey?.startsWith('preset:') ? busyKey.slice(7) : null;
  const aiDefaultDest = routing?.categories.find((c) => c.id === 'ai')?.defaultDest || '#VPS';
  const commonDefaultDest = routing?.categories.find((c) => c.id === 'streaming')?.defaultDest || 'Proxy';
  const directLabel = routing?.directTag || '#DC';

  return (
    <div className="space-y-4">
      <PageHeader title="sing-box" description={sb?.configPath || '/etc/sing-box/config.json'}
        badge={<Badge tone={sbRunning ? 'ok' : isDelegated || sb?.installed ? 'neutral' : 'warn'} dot={sbRunning} pulse={sbRunning}>{sbRunning ? `运行中 · v${sb?.version || '-'}` : isDelegated ? '托管省电中' : sb?.installed ? '已停止' : '未安装'}</Badge>}
        actions={
          <SegmentedTabs<SbSubTab> value={sub} onChange={selectSubTab} items={[
            { key: 'routing', label: '智能分流', icon: <SlidersHorizontal className="w-3.5 h-3.5" /> },
            { key: 'nodes', label: '节点选择', icon: <Cpu className="w-3.5 h-3.5" /> },
            { key: 'groups', label: '分组编排', icon: <Layers className="w-3.5 h-3.5" /> },
            { key: 'subs', label: '订阅源', icon: <Link2 className="w-3.5 h-3.5" /> },
            { key: 'editor', label: 'config.json', icon: <FileCode className="w-3.5 h-3.5" /> },
          ]} />
        } />

      {isDelegated && (
        <InfoBanner tone="accent" actions={
          <div className="flex items-center gap-2">
            {status?.gateway?.sideRouterIP && <a href={`http://${status.gateway.sideRouterIP}:8090`} target="_blank" rel="noopener noreferrer" className="px-2.5 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-medium">前往旁路由分流面板 ↗</a>}
            <button type="button" onClick={() => onNavigate('net', 'gw')} className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer">管理网关与旁路由</button>
          </div>
        }>当前主路由已绑定旁路由托管，本机 sing-box 自动省内存停用，全部透明分流由旁路由处理。</InfoBanner>
      )}

      <SingBoxControlBar sb={sb} sbRunning={sbRunning} busy={busy} traffic={traffic} currentMode={proxiesSnap?.mode || 'rule'}
        switchingMode={isKeyBusy('mode')} hideRoutingModeSwitch={status?.gateway?.effectiveWorkMode === 'audit' || isDelegated}
        onAction={onAction} onNavigate={onNavigate} onModeSwitch={handleModeSwitch} />

      {sub === 'routing' && (
        <SmartRoutingSection routing={routing} routingLoading={isKeyBusy('routing')} sbRunning={sbRunning} proxiesSnap={proxiesSnap}
          savingId={savingId} resetting={isKeyBusy('reset')} customRuleBusy={isKeyBusy('customRule')} onReload={() => void loadRouting(false)}
          onOpenResetConfirm={() => setResetConfirmOpen(true)} onUpdatePreset={handleUpdatePreset}
          onUpsertCustomRule={(req: AuditRouteRuleUpsertRequest) => void runCustomRule(() => clientApi.upsertAuditRouteRule(req), '已更新自定义出口规则', '更新自定义出口规则失败')}
          onDeleteCustomRule={(req: AuditRouteRuleDeleteRequest) => void runCustomRule(() => clientApi.deleteAuditRouteRule(req), `已移除 ${req.target} 自定义出口规则`, '移除自定义出口规则失败')}
          onJumpToGroup={(tag) => { setFocusGroup(tag); selectSubTab('nodes'); }} />
      )}

      {sub === 'nodes' && (
        <ProxyNodesPanel running={sbRunning} busy={busy} snapshot={proxiesSnap} loading={isKeyBusy('proxies')} focusGroup={focusGroup}
          onClearFocusGroup={() => setFocusGroup(null)} onRefresh={async () => { await loadProxies(); }} onSnapshotChange={setProxiesSnap} onStartCore={() => onAction('sb-start')} />
      )}

      {sub === 'groups' && (
        <GroupsOrchestratorPanel busy={busy}
          onApplied={(nextRouting) => { if (nextRouting) setRouting(nextRouting); else void loadRouting(true); if (sbRunning) void loadProxies(); setSbCfg(null); }}
          onJumpToRouting={() => selectSubTab('routing')} onJumpToGroup={(g) => { setFocusGroup(g); selectSubTab('nodes'); }} />
      )}

      {sub === 'subs' && <SubscriptionsPanel busy={busy} onAction={onAction} onSaved={() => { setSbCfg(null); onRefreshStatus?.(); }} />}

      {sub === 'editor' && (
        <SingBoxConfigEditorSection sbCfg={sbCfg} jsonText={jsonText} onJsonTextChange={setJsonText} selectedBackup={selectedBackup}
          onSelectedBackupChange={setSelectedBackup} savingCfg={isKeyBusy('saveCfg')} preserveManual={preserveManual} togglingPreserve={isKeyBusy('preserve')}
          onTogglePreserve={handleTogglePreserve} onReload={() => void loadSbConfig()}
          onFormatJson={() => { try { setJsonText(JSON.stringify(JSON.parse(jsonText), null, 2)); success('JSON 已格式化'); } catch (e) { error(`JSON 解析失败：${e instanceof Error ? e.message : '语法错误'}`); } }}
          onSaveConfig={() => void run('saveCfg', () => clientApi.saveSbConfig(jsonText), { errorMessage: '保存失败', successMessage: (r) => (r.checked ? 'sing-box check 语义校验通过，配置已保存' : 'JSON 已保存'), onSuccess: reloadAllCfg })}
          onOpenRestoreConfirm={() => setRestoreConfirmOpen(true)} />
      )}

      <ConfirmDialog open={restoreConfirmOpen} title="恢复配置备份" description={`确认使用备份 "${selectedBackup}" 覆盖当前 sing-box config.json？当前配置会先自动另存为新备份。`}
        confirmText="确认恢复" loading={isKeyBusy('saveCfg')} onCancel={() => setRestoreConfirmOpen(false)}
        onConfirm={() => selectedBackup && void run('saveCfg', () => clientApi.restoreSbConfig(selectedBackup), { errorMessage: '恢复失败', successMessage: '已恢复所选配置备份', onSuccess: async () => { setRestoreConfirmOpen(false); await reloadAllCfg(); } })} />

      <ConfirmDialog open={resetConfirmOpen} title="恢复默认分流策略"
        description={`确认将全部 ${routing?.totalCount || 25} 项分流开关恢复为系统推荐默认？（AI 大模型默认走 ${aiDefaultDest}，流媒体/游戏/社交默认走 ${commonDefaultDest} 或 #Auto，Apple 与 Microsoft 默认直连 ${directLabel}）`}
        confirmText="确认恢复默认" loading={isKeyBusy('reset')} onCancel={() => setResetConfirmOpen(false)}
        onConfirm={() => void run('reset', () => clientApi.updateTrafficRouting({ reset: true }), { errorMessage: '恢复默认失败', onSuccess: (res) => { syncAfterRoutingChange(res.report); setResetConfirmOpen(false); success(res.message || '已恢复默认推荐分流策略'); } })} />
    </div>
  );
};
