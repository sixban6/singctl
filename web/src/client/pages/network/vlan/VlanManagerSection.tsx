import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Cable, Cpu, Globe, Home, Info, Lock, Network, Plus, RefreshCw, Shield, Sliders, Users, Wifi } from 'lucide-react';
import { Badge, Button, CardSkeleton, ConfirmDialog, CopyButton, SectionCard, useToast } from '../../../../ui';
import { useAsyncAction, useCachedQuery } from '../../../../hooks';
import { clientApi } from '../../../api';
import { VLAN_OVERVIEW_CACHE_KEY } from '../../../cacheKeys';
import { copyPlainText } from '../../../lib/leakProbes';
import { SafeCommitStatusReport, VlanApplyResponse, VlanOverview, VlanPresetTemplate, VlanPreviewResult, VlanSaveSegmentRequest, VlanSegment } from '../../../types';
import { AppliedWifiCredential, PortSwitchBar, VlanSegmentCard, VlanWifiCredentialBanner } from './VlanCards';
import { VlanSegmentDrawer } from './VlanSegmentDrawer';
import { buildDraftFromPreset, buildDraftFromSegment, getSegmentTheme, isPrivateIPv4, maskVlanText } from './vlanHelpers';

const PRO_MODE_KEY = 'singctl:vlan:proMode';
const presetIcon = (id: string) =>
  id === 'iot' ? <Home className="w-4 h-4 text-amber-400" /> : id === 'guest' ? <Users className="w-4 h-4 text-violet-400" /> : id === 'wifi' ? <Wifi className="w-4 h-4 text-sky-400" /> : <Cable className="w-4 h-4 text-cyan-400" />;

export const VlanManagerSection: React.FC<{
  busy?: boolean; privacyMask?: boolean; safeCommit?: SafeCommitStatusReport | null;
  onRefreshStatus?: () => void; onSafeCommitUpdated?: (sc: SafeCommitStatusReport) => void;
}> = ({ busy = false, privacyMask = false, safeCommit, onRefreshStatus, onSafeCommitUpdated }) => {
  const { success, error, toast } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const { data: overview, loading, refreshing, setData: setOverview, refetch } = useCachedQuery<VlanOverview>(
    VLAN_OVERVIEW_CACHE_KEY, () => clientApi.getVlanOverview(),
  );
  const [proMode, setProMode] = useState(() => { try { return window.localStorage.getItem(PRO_MODE_KEY) === '1'; } catch { return false; } });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerIsEdit, setDrawerIsEdit] = useState(false);
  const [drawerIsCallerMgmt, setDrawerIsCallerMgmt] = useState(false);
  const [drawerDraft, setDrawerDraft] = useState<VlanSaveSegmentRequest | null>(null);
  const [appliedWifiCred, setAppliedWifiCred] = useState<AppliedWifiCredential | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<VlanSegment | null>(null);
  const [deletePreview, setDeletePreview] = useState<VlanPreviewResult | null>(null);
  const [revealingSegId, setRevealingSegId] = useState<string | null>(null);
  const lastRollbackAtRef = useRef<number | undefined>(safeCommit?.lastRollback?.rolledBackAt);

  useEffect(() => {
    const nextAt = safeCommit?.lastRollback?.rolledBackAt;
    if (nextAt && nextAt !== lastRollbackAtRef.current) setAppliedWifiCred(null);
    lastRollbackAtRef.current = nextAt;
  }, [safeCommit?.lastRollback?.rolledBackAt]);

  useEffect(() => {
    if (!appliedWifiCred) return;
    const t = window.setTimeout(() => setAppliedWifiCred(null), 10 * 60 * 1000);
    return () => window.clearTimeout(t);
  }, [appliedWifiCred]);

  const handleRefresh = useCallback(async () => {
    try { await refetch(false); } catch (e: unknown) { error(e instanceof Error ? e.message : '读取路由器 VLAN 拓扑失败'); }
  }, [refetch, error]);

  const openFromPreset = (preset: VlanPresetTemplate) => { setDrawerDraft(buildDraftFromPreset(preset)); setDrawerIsEdit(false); setDrawerIsCallerMgmt(false); setDrawerOpen(true); };
  const openEditSegment = (seg: VlanSegment) => {
    if (!overview) return;
    if (seg.isPrimaryLan) return toast('默认主管理网 (lan) 作为全局兜底入口已受保护，无需修改', 'info');
    setDrawerDraft(buildDraftFromSegment(seg, overview)); setDrawerIsEdit(true); setDrawerIsCallerMgmt(seg.isCallerMgmt); setDrawerOpen(true);
  };

  const handleOpenDelete = async (seg: VlanSegment) => {
    setDeleteTarget(seg); setDeletePreview(null);
    try { setDeletePreview(await clientApi.previewVlanDelete(seg.id)); }
    catch (e: unknown) { setDeletePreview({ valid: false, errors: [e instanceof Error ? e.message : '生成删除预览失败'] }); }
  };

  const handleApplied = (res: VlanApplyResponse, newCredential?: AppliedWifiCredential | null) => {
    setDrawerOpen(false);
    if (res.safeCommit) onSafeCommitUpdated?.(res.safeCommit);
    if (newCredential) setAppliedWifiCred(newCredential);
    if (res.overview) setOverview(res.overview); else void refetch(false);
    onRefreshStatus?.();
  };

  const handleRevealWifiSecret = async (seg: VlanSegment) => {
    setRevealingSegId(seg.id);
    try {
      const res = await clientApi.getVlanWifiSecret(seg.id);
      if (!res.passwordConfigured || !res.password) return toast(`分段「${seg.displayName || seg.id}」当前未配置 Wi-Fi 密码`, 'info');
      setAppliedWifiCred({ segmentName: seg.displayName || seg.id, ssid: res.ssid || seg.wireless?.ssid || seg.id, password: res.password, createdAt: Date.now() });
      success(`已读取「${seg.displayName || seg.id}」的 Wi-Fi 密码`);
    } catch (e: unknown) { error(e instanceof Error ? e.message : '读取 Wi-Fi 密码失败'); }
    finally { setRevealingSegId(null); }
  };

  const totalOnline = useMemo(() => (overview?.segments ?? []).reduce((acc, s) => acc + (s.onlineClients || 0), 0), [overview]);
  const upstreamRouteBatch = useMemo(() => {
    if (!overview?.wanIp || !isPrivateIPv4(overview.wanIp)) return '';
    return (overview.segments ?? []).filter((s) => s.cidr && s.cidr !== overview.wanSubnet).map((s) => `ip route replace ${s.cidr} via ${overview.wanIp}`).join('\n');
  }, [overview]);

  if (loading && !overview) return <div className="space-y-4"><CardSkeleton rows={3} /><CardSkeleton rows={4} /></div>;
  if (!overview) {
    return (
      <SectionCard title="子网隔离与无线分段" icon={<Network className="w-4 h-4" />} actions={<Button size="sm" variant="secondary" icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={() => void handleRefresh()}>重试加载</Button>}>
        <p className="text-xs text-slate-400">暂未获取到当前设备网络拓扑，请点击重试。</p>
      </SectionCard>
    );
  }
  if (!overview.supported) {
    const isSingleNIC = overview.driverLabel === '单网口旁路由';
    return (
      <SectionCard title="子网隔离与无线分段 (VLAN)" subtitle={isSingleNIC ? '当前设备拓扑识别结果' : 'OpenWrt 本机原生网络分段自动化'} icon={<Network className="w-4 h-4" />} badge={<Badge tone="neutral">{isSingleNIC ? '单网口旁路由' : '当前设备未启用'}</Badge>}>
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 flex items-start gap-3">
          <Info className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" />
          <div className="space-y-1 text-xs text-slate-300"><div className="font-semibold text-white">{isSingleNIC ? '单网口旁路由无需在本机划分 VLAN 子网' : '该功能仅在 OpenWrt / ImmortalWrt 路由器上自动激活'}</div><p className="text-slate-400 leading-relaxed">{overview.unsupportedReason || '未检测到 OpenWrt UCI 环境，因此已自动隐藏物理交换机分段配置。'}</p></div>
        </div>
      </SectionCard>
    );
  }

  const safeSegments = overview.segments ?? [], safePorts = overview.ports ?? [], safePresets = overview.presets ?? [];

  return (
    <div className="space-y-5">
      <VlanWifiCredentialBanner credential={appliedWifiCred} privacyMask={privacyMask} onDismiss={() => setAppliedWifiCred(null)} />
      <SectionCard title="家庭网络分区与隔离"
        subtitle={proMode ? `${overview.boardModel || 'OpenWrt 路由器'} · ${overview.driverLabel} · 在线终端 ${totalOnline} 台` : `${overview.boardModel || 'OpenWrt 路由器'} · 当前共有 ${safeSegments.length} 个网络分段，${totalOnline} 台在线设备`}
        icon={<Network className="w-4 h-4" />} badge={<Badge tone="ok" dot>{proMode ? (overview.driver || '').toUpperCase() || 'OPENWRT' : '已开启防断联保护'}</Badge>}
        actions={<>
          <Button size="sm" variant={proMode ? 'primary' : 'secondary'} icon={<Sliders className="w-3.5 h-3.5" />} title="切换小白简明模式与网络工程师专家模式"
            onClick={() => { const n = !proMode; setProMode(n); try { window.localStorage.setItem(PRO_MODE_KEY, n ? '1' : '0'); } catch {} toast(n ? '已切换至专家模式（展示 VLAN ID / Trunk / UCI 预览）' : '已切换至小白简明模式', 'info'); }}>
            {proMode ? '专家模式' : '简明模式'}
          </Button>
          <Button size="sm" variant="secondary" loading={refreshing} disabled={busy} icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={() => void handleRefresh()}>刷新</Button>
          {safePresets.length > 0 && <Button size="sm" variant="primary" disabled={busy} icon={<Plus className="w-3.5 h-3.5" />} onClick={() => openFromPreset(safePresets[0])}>新建隔离网</Button>}
        </>}>
        <div className="space-y-4">
          {proMode && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-300">
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1"><Cpu className="w-3.5 h-3.5 text-emerald-400" />驱动：{overview.driverLabel}</span>
              {overview.wanIp && <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1 font-mono">WAN: {overview.wanDevice} ({maskVlanText(overview.wanIp, privacyMask)})</span>}
              {overview.callerIp && <span className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-amber-200 font-mono"><Lock className="w-3 h-3" />管理会话: {maskVlanText(overview.callerIp, privacyMask)} ({overview.callerSegmentId || 'lan'})</span>}
            </div>
          )}
          <PortSwitchBar ports={safePorts} segments={safeSegments} mode="overview" proMode={proMode}
            onSelectOverviewSegment={(segId) => { const t = safeSegments.find((s) => s.id === segId); if (t) openEditSegment(t); }} />
        </div>
      </SectionCard>

      {safePresets.length > 0 && (
        <SectionCard title="一键添加隔离网络" subtitle="不懂 VLAN 也没关系——直接按用途选择，系统自动分配不冲突的网段与隔离防火墙" icon={<Shield className="w-4 h-4" />}>
          <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-3">
            {safePresets.map((preset) => (
              <button key={preset.id} type="button" disabled={busy} onClick={() => openFromPreset(preset)}
                className={`group rounded-2xl border border-slate-800/90 bg-slate-900/55 ${getSegmentTheme(preset.suggestedId, preset.id).hoverBorder} hover:bg-slate-900/90 p-3.5 text-left transition-all flex flex-col justify-between gap-3 cursor-pointer`}>
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2"><div className="w-8 h-8 rounded-xl bg-slate-950/90 border border-slate-800 flex items-center justify-center">{presetIcon(preset.id)}</div><Badge tone={preset.defaultProxyMode === 'direct' ? 'warn' : 'accent'}>{preset.defaultProxyMode === 'direct' ? '纯直连绕过代理' : '跟随透明代理'}</Badge></div>
                  <div><div className="text-sm font-semibold text-white group-hover:text-emerald-300 transition-colors">{preset.title}</div><p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{preset.tagline}</p></div>
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-slate-800/70 text-[11px]">
                  <span className="font-mono text-slate-400">{proMode ? `VLAN ${preset.suggestedVlanId} · ${maskVlanText(preset.suggestedIpAddr, privacyMask)}` : `推荐网段 ${maskVlanText(preset.suggestedIpAddr.replace(/\.1$/, '.x'), privacyMask)}`}</span>
                  <span className="text-emerald-400 font-medium inline-flex items-center gap-0.5"><Plus className="w-3 h-3" />配置</span>
                </div>
              </button>
            ))}
          </div>
        </SectionCard>
      )}

      <SectionCard title="当前网络分段总览" subtitle="每个分段拥有独立网段、DHCP 与安全隔离策略，支持单独决定是否经过透明代理" icon={<Globe className="w-4 h-4" />} badge={<Badge tone="neutral">{safeSegments.length} 个分段</Badge>}>
        <div className="grid md:grid-cols-2 gap-3.5">
          {safeSegments.map((seg) => <VlanSegmentCard key={seg.id} seg={seg} sideRouterIp={overview.sideRouterIp} proMode={proMode} privacyMask={privacyMask} busy={busy} revealingSegId={revealingSegId} onEdit={openEditSegment} onDelete={(t) => void handleOpenDelete(t)} onRevealWifiSecret={(t) => void handleRevealWifiSecret(t)} />)}
        </div>
      </SectionCard>

      {upstreamRouteBatch && (
        <SectionCard title="上级主软路由互访提示（二级路由场景）"
          subtitle={`检测到本机 WAN 位于上级私网 (${maskVlanText(overview.wanSubnet || '', privacyMask)})，若需主路由主动访问下方隔离网（如 Home Assistant 控设备），请在主路由添加静态路由`}
          icon={<Info className="w-4 h-4" />} collapsible defaultOpen={proMode}
          actions={<CopyButton text={upstreamRouteBatch} label="一键复制路由命令" copiedLabel="已复制全部命令" toastMsg="已复制全部子网的上级回程静态路由命令" copyFn={copyPlainText} />}>
          <pre className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 text-xs font-mono text-sky-300 overflow-x-auto leading-relaxed">{maskVlanText(upstreamRouteBatch, privacyMask)}</pre>
        </SectionCard>
      )}

      <VlanSegmentDrawer open={drawerOpen} isEdit={drawerIsEdit} isCallerMgmt={drawerIsCallerMgmt} proMode={proMode} privacyMask={privacyMask} overview={overview} initialDraft={drawerDraft} onClose={() => setDrawerOpen(false)} onApplied={handleApplied} onSafeCommitUpdated={onSafeCommitUpdated} />

      <ConfirmDialog open={Boolean(deleteTarget)} title={`确认移除隔离网「${deleteTarget?.displayName || deleteTarget?.id || ''}」？`}
        description={deletePreview?.errors?.length ? deletePreview.errors.join('；') : deletePreview?.plainSummary?.length ? `${deletePreview.plainSummary.join('；')}。系统将自动激活 180 秒安全回滚保险丝以防意外断联。` : '将清理该子网的接口、DHCP、防火墙隔离规则并安全解绑无线网络，同时启动 180 秒自动回滚保护。'}
        confirmText="安全删除（带回滚保护）" danger loading={isKeyBusy('delete')} onCancel={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (!deleteTarget) return;
          const t = deleteTarget;
          void run('delete', () => clientApi.deleteVlanSegment(t.id), {
            errorMessage: '删除子网失败',
            onSuccess: async (res) => {
              setDeleteTarget(null);
              if (res.safeCommit) onSafeCommitUpdated?.(res.safeCommit);
              if (res.overview) setOverview(res.overview); else await refetch(false);
              onRefreshStatus?.();
              success(`已移除子网「${t.displayName}」，防失联保险丝已启动 (${res.safeCommitTtlSec || 180}s)`, 6000);
            },
          });
        }} />
    </div>
  );
};
