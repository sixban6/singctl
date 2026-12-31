import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Download, Info, KeyRound, Lock, RotateCcw, Save, Share2 } from 'lucide-react';
import { Badge, Button, ConfirmDialog, InfoBanner, PageHeader, SectionCard, useToast } from '../../../ui';
import { useAsyncAction, useCachedQuery } from '../../../hooks';
import { clientApi } from '../../api';
import { TAILSCALE_MESH_CACHE_KEY } from '../../cacheKeys';
import { maskFullIP } from '../../../lib/privacyMask';
import {
  ClientStatusResponse, TailscaleLocalSubnetRuleDTO, TailscaleMeshTopologyResponse,
  TailscaleP2PPeerConfig, TailscaleP2PPeerView, TailscaleSubnetScope,
} from '../../types';
import { TailscaleAdvancedDrawer, TailscaleRoleAuthCard, TailscaleUpgradeDrawer, normalizeTSMode } from './TailscaleDrawers';
import { LocalSubnetDraft, PeerPolicyDraft, TailscaleMeshPanel, meshPeerKey } from './TailscaleMeshPanel';

export interface TailscalePageProps {
  status: ClientStatusResponse | null; busy: boolean; privacyMask?: boolean; embedded?: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void; onRefreshStatus?: () => void;
}

function buildDraftFromMesh(mesh: TailscaleMeshTopologyResponse) {
  const subnetDrafts: Record<string, LocalSubnetDraft> = {}, custom: string[] = [];
  for (const n of mesh.localNetworks || []) {
    subnetDrafts[n.cidr] = { cidr: n.cidr, selected: Boolean(n.selected), scope: (n.scope as TailscaleSubnetScope) || 'all', devices: new Set(n.selectedDevices || []) };
    if (n.kind === 'custom') custom.push(n.cidr);
  }
  const peers: Record<string, PeerPolicyDraft> = {};
  for (const p of mesh.gatewayPeers || []) {
    const k = meshPeerKey(p);
    const isBidir = p.effectiveAccessMode === 'bidirectional' || p.effectiveAccessMode === 'bidirectional_timed' || p.accessMode === 'bidirectional';
    peers[k] = { id: p.id || '', name: p.shortName || p.name || p.hostName || k, tailscaleIP: p.tailscaleIPs?.[0] || '', jitEnabled: p.configured ? Boolean(p.jitEnabled) : true, accessMode: isBidir ? 'bidirectional' : 'outbound_only', allowedLanTargetsText: (p.allowedLanTargets || []).join(', ') };
  }
  const p2pCfg = mesh.p2p?.config;
  const gwMode = (mesh.gatewayMode || mesh.gatewayRole || '').toLowerCase();
  const recommendedSnat = typeof mesh.recommendedSnat === 'boolean' ? mesh.recommendedSnat : gwMode === 'side';
  const snatSubnetRoutes = typeof mesh.snatSubnetRoutes === 'boolean'
    ? mesh.snatSubnetRoutes
    : typeof mesh.snatSubnetRoutesConfigured === 'boolean'
      ? mesh.snatSubnetRoutesConfigured
      : recommendedSnat;
  const rawMode = normalizeTSMode(mesh.roleMode || mesh.tailscaleStatus?.mode || (mesh.tailscaleStatus?.running ? 'client' : 'router'));
  const acceptRemoteLAN = typeof mesh.acceptRoutes === 'boolean'
    ? mesh.acceptRoutes
    : typeof mesh.acceptRoutesConfigured === 'boolean'
      ? mesh.acceptRoutesConfigured
      : typeof mesh.tailscaleStatus?.acceptRoutes === 'boolean'
        ? mesh.tailscaleStatus.acceptRoutes
        : false;
  return {
    openLocalLAN: rawMode === 'router' || rawMode === 'gateway',
    advertiseExitNode: rawMode === 'exit' || rawMode === 'gateway',
    acceptRemoteLAN,
    subnetDrafts, custom, peers, snatSubnetRoutes,
    jitWindowSec: p2pCfg?.jit_window_sec && p2pCfg.jit_window_sec > 0 ? p2pCfg.jit_window_sec : 5,
    cooldownSec: p2pCfg?.cooldown_sec && p2pCfg.cooldown_sec > 0 ? p2pCfg.cooldown_sec : 300,
    sandboxUjail: mesh.p2p?.ujailAvailable ? (p2pCfg?.sandbox_ujail === undefined ? true : Boolean(p2pCfg.sandbox_ujail)) : false,
    downstreamAssist: p2pCfg?.downstream_assist === undefined ? true : Boolean(p2pCfg.downstream_assist),
  };
}

export const TailscalePage: React.FC<TailscalePageProps> = ({ status, busy, privacyMask = false, embedded = false, onAction, onRefreshStatus }) => {
  const { error, toast } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const { data: mesh, loading: meshLoading, setData: setMeshData, refetch: refetchMesh } = useCachedQuery<TailscaleMeshTopologyResponse>(
    TAILSCALE_MESH_CACHE_KEY, () => clientApi.getTailscaleMesh(),
  );
  const ts = mesh?.tailscaleStatus || status?.tailscale, tsCfg = mesh?.config;
  const gatewayRole = (mesh?.gatewayMode || mesh?.gatewayRole || status?.gateway?.mode || 'main').toLowerCase();
  const recommendedSnat = typeof mesh?.recommendedSnat === 'boolean' ? mesh.recommendedSnat : gatewayRole === 'side';
  const initMode = normalizeTSMode(mesh?.roleMode || ts?.mode || 'router');
  const dirtyRef = useRef(false);
  const [hasDraftChanges, setHasDraftChanges] = useState(false);
  const [pokingKey, setPokingKey] = useState('');
  const [openLocalLAN, setOpenLocalLAN] = useState<boolean>(() => initMode === 'router' || initMode === 'gateway');
  const [advertiseExitNode, setAdvertiseExitNode] = useState<boolean>(() => initMode === 'exit' || initMode === 'gateway');
  const [acceptRemoteLAN, setAcceptRemoteLAN] = useState<boolean>(() => (typeof mesh?.acceptRoutes === 'boolean' ? mesh.acceptRoutes : Boolean(ts?.acceptRoutes)));
  const [subnetDrafts, setSubnetDrafts] = useState<Record<string, LocalSubnetDraft>>({});
  const [customSubnets, setCustomSubnets] = useState<string[]>([]);
  const [peerDrafts, setPeerDrafts] = useState<Record<string, PeerPolicyDraft>>({});
  const [snatSubnetRoutes, setSnatSubnetRoutes] = useState<boolean>(() => (typeof mesh?.snatSubnetRoutes === 'boolean' ? mesh.snatSubnetRoutes : recommendedSnat));
  const [snatTouched, setSnatTouched] = useState(false);
  const [acceptTouched, setAcceptTouched] = useState(false);
  const [jitWindowSec, setJitWindowSec] = useState(5);
  const [cooldownSec, setCooldownSec] = useState(300);
  const [sandboxUjail, setSandboxUjail] = useState(false);
  const [downstreamAssist, setDownstreamAssist] = useState(true);
  const [authExpanded, setAuthExpanded] = useState<boolean | null>(null);
  const [authKeyInput, setAuthKeyInput] = useState('');
  const [clearAuthKey, setClearAuthKey] = useState(false);
  const [stopConfirmOpen, setStopConfirmOpen] = useState(false);
  const [upgradeDrawerOpen, setUpgradeDrawerOpen] = useState(false);
  const [newWebPassword, setNewWebPassword] = useState('');

  const mode = openLocalLAN && advertiseExitNode ? 'gateway'
    : openLocalLAN ? 'router'
    : advertiseExitNode ? 'exit'
    : 'client';

  const applyMeshHydration = useCallback((m: TailscaleMeshTopologyResponse) => {
    const d = buildDraftFromMesh(m);
    setOpenLocalLAN(d.openLocalLAN); setAdvertiseExitNode(d.advertiseExitNode); setAcceptRemoteLAN(d.acceptRemoteLAN);
    setSubnetDrafts(d.subnetDrafts); setCustomSubnets(d.custom); setPeerDrafts(d.peers);
    setSnatSubnetRoutes(d.snatSubnetRoutes);
    setSnatTouched(false); setAcceptTouched(false);
    setJitWindowSec(d.jitWindowSec); setCooldownSec(d.cooldownSec); setSandboxUjail(d.sandboxUjail); setDownstreamAssist(d.downstreamAssist);
    dirtyRef.current = false; setHasDraftChanges(false);
  }, []);

  useEffect(() => { if (mesh && !dirtyRef.current) applyMeshHydration(mesh); }, [mesh, applyMeshHydration]);
  const markDirty = () => { dirtyRef.current = true; setHasDraftChanges(true); };

  const handleRefreshAll = async () => {
    dirtyRef.current = false;
    try { const fresh = await refetchMesh(false); if (fresh) applyMeshHydration(fresh); onRefreshStatus?.(); }
    catch (err) { error((err as Error)?.message || '刷新组网拓扑失败'); }
  };

  const mutateSubnet = (cidr: string, fn: (cur: LocalSubnetDraft) => LocalSubnetDraft) => {
    markDirty(); setSubnetDrafts((p) => ({ ...p, [cidr]: fn(p[cidr] || { cidr, selected: true, scope: 'all', devices: new Set<string>() }) }));
  };

  const collectSavePayload = () => {
    const orderedSubnets: string[] = [], localRules: TailscaleLocalSubnetRuleDTO[] = [];
    if (openLocalLAN) {
      const seen = new Set<string>();
      for (const cidr of [...(mesh?.localNetworks || []).map((n) => n.cidr), ...customSubnets]) {
        if (seen.has(cidr) || !subnetDrafts[cidr]?.selected) continue;
        seen.add(cidr); orderedSubnets.push(cidr);
        localRules.push({ cidr, scope: subnetDrafts[cidr].scope, devices: Array.from(subnetDrafts[cidr].devices) });
      }
    }
    const peersPayload: TailscaleP2PPeerConfig[] = Object.values(peerDrafts).map((d) => ({
      id: d.id || undefined, name: d.name, tailscale_ip: d.tailscaleIP || undefined, jit_enabled: d.jitEnabled,
      access_mode: d.accessMode, allowed_lan_targets: d.allowedLanTargetsText.split(/[,，\n]+/).map((s) => s.trim()).filter(Boolean),
    }));
    const includeSnat = snatTouched || mesh?.snatSubnetRoutesConfigured != null;
    const includeAccept = acceptTouched || mesh?.acceptRoutesConfigured != null || (!openLocalLAN && !advertiseExitNode && !acceptRemoteLAN);
    return {
      mode, subnets: orderedSubnets, local_rules: localRules, peers: peersPayload,
      ...(includeSnat ? { snat_subnet_routes: snatSubnetRoutes } : {}),
      ...(includeAccept ? { accept_routes: acceptRemoteLAN } : {}),
      jit_window_sec: Math.min(10, Math.max(3, Number(jitWindowSec) || 5)),
      cooldown_sec: Math.min(3600, Math.max(30, Number(cooldownSec) || 300)),
      sandbox_ujail: Boolean(mesh?.p2p?.ujailAvailable && sandboxUjail), downstream_assist: downstreamAssist,
    };
  };

  const handleSaveAuthKey = (e?: React.FormEvent) => {
    e?.preventDefault();
    if (privacyMask) return;
    const payload = collectSavePayload();
    void run('saveAuth', () => clientApi.saveTailscaleConfig({ authKey: authKeyInput.trim(), clearAuthKey, subnets: payload.subnets.join(',') }), {
      successMessage: 'Tailscale 授权密钥已安全保存（0600 权限）', errorMessage: '保存授权密钥失败',
      onSuccess: async () => { setAuthKeyInput(''); setClearAuthKey(false); await handleRefreshAll(); },
    });
  };

  const handleStartWithAutoSave = async () => {
    const startAcceptRoutes = acceptTouched || mesh?.acceptRoutesConfigured != null || (!openLocalLAN && !advertiseExitNode && !acceptRemoteLAN)
      ? acceptRemoteLAN
      : true;
    if (privacyMask) return onAction('ts-start', { mode, acceptRoutes: startAcceptRoutes });
    try {
      const payload = collectSavePayload();
      if (authKeyInput.trim() || clearAuthKey) {
        await clientApi.saveTailscaleConfig({ authKey: authKeyInput.trim(), clearAuthKey, subnets: payload.subnets.join(',') });
        setAuthKeyInput(''); setClearAuthKey(false);
      }
      if (hasDraftChanges || hasUnconfiguredGatewayPeers || authKeyInput.trim()) await clientApi.saveTailscaleMesh(payload);
    } catch (err) { return error((err as Error)?.message || '启动前保存配置失败'); }
    onAction('ts-start', { mode, acceptRoutes: startAcceptRoutes });
  };

  const handlePokePeer = async (peer: TailscaleP2PPeerView) => {
    const k = meshPeerKey(peer);
    setPokingKey(k);
    try { const res = await clientApi.pokeTailscaleP2P({ id: peer.id, name: peer.name }); toast(res.message || '打洞探测完成', res.direct ? 'success' : 'warn'); await handleRefreshAll(); }
    catch (err) { error((err as Error)?.message || '瞬时打洞探测失败'); }
    finally { setPokingKey(''); }
  };

  const isAuthOpen = authExpanded ?? (!tsCfg?.authKeySet || !ts?.running || Boolean(ts?.needsLogin));
  const hasAnyBidirectionalPeer = useMemo(() => Object.values(peerDrafts).some((d) => d.accessMode === 'bidirectional'), [peerDrafts]);
  const hasUnconfiguredGatewayPeers = useMemo(() => (mesh?.gatewayPeers || []).some((p) => !p.configured), [mesh?.gatewayPeers]);
  const savingMesh = isKeyBusy('saveMesh');

  return (
    <div className="space-y-4">
      {!embedded && (
        <PageHeader title="Tailscale 异地组网"
          description={!ts ? '正在读取 Tailscale 状态…' : !ts.installed ? '尚未安装 Tailscale 二进制' : `v${ts.version || '-'}${ts.selfIp ? ` · ${maskFullIP(ts.selfIp, privacyMask)}` : ''}`}
          badge={<Badge tone={!ts?.installed ? 'warn' : ts.state === 'Running' ? 'ok' : ts.running ? 'warn' : 'neutral'} dot={Boolean(ts?.running)} pulse={ts?.state === 'Running'}>{!ts?.installed ? '未安装' : ts.state === 'Running' ? '组网已连接' : ts.running ? ts.state : '未运行'}</Badge>} />
      )}

      {ts && !ts.installed ? (
        <SectionCard title="安装并启用 Tailscale 组网" icon={<Share2 className="w-4 h-4" />} subtitle="一键拉取架构适配安装包（含官方 SHA256 强校验），先填好授权密钥启动即连">
          <div className="space-y-4">
            <form onSubmit={handleSaveAuthKey} className="flex flex-col sm:flex-row sm:items-center gap-2 text-xs">
              <div className="flex items-center gap-2 flex-1">
                <KeyRound className="w-4 h-4 text-[var(--accent)] shrink-0" />
                <input type="password" value={authKeyInput} onChange={(e) => setAuthKeyInput(e.target.value)} placeholder={tsCfg?.authKeySet ? '已保存 Auth Key（留空不变）' : '可选：粘贴 tskey-auth-...'}
                  className="flex-1 h-10 sm:h-9 px-3 rounded-xl bg-surface1 border border-subtle text-base sm:text-xs text-primary font-mono" />
              </div>
              <Button type="submit" size="sm" variant="secondary" loading={isKeyBusy('saveAuth')}>保存密钥</Button>
            </form>
            <Button variant="primary" disabled={busy} onClick={() => onAction('ts-install')} icon={<Download className="w-4 h-4" />}>一键安装 Tailscale</Button>
          </div>
        </SectionCard>
      ) : (
        <>
          <TailscaleRoleAuthCard ts={ts} tsCfg={tsCfg} p2p={mesh?.p2p} lanShieldActive={mesh?.lanShieldActive}
            openLocalLAN={openLocalLAN} acceptRemoteLAN={acceptRemoteLAN} advertiseExitNode={advertiseExitNode}
            liveAcceptRemoteLAN={typeof mesh?.acceptRoutes === 'boolean' ? mesh.acceptRoutes : acceptRemoteLAN}
            snatSubnetRoutes={snatSubnetRoutes} recommendedSnat={recommendedSnat}
            busy={busy} meshLoading={meshLoading}
            privacyMask={privacyMask} isAuthOpen={isAuthOpen} authKeyInput={authKeyInput} clearAuthKey={clearAuthKey} savingAuthKey={isKeyBusy('saveAuth')}
            onToggleOpenLocalLAN={(next) => {
              markDirty(); setOpenLocalLAN(next);
              if (next) {
                setSubnetDrafts((prev) => {
                  if (Object.values(prev).some((s) => s.selected)) return prev;
                  const first = mesh?.localNetworks?.[0]?.cidr || customSubnets[0];
                  return first ? { ...prev, [first]: { ...(prev[first] || { cidr: first, scope: 'all' as TailscaleSubnetScope, devices: new Set<string>() }), selected: true } } : prev;
                });
              }
            }}
            onToggleAcceptRemoteLAN={(next) => { markDirty(); setAcceptRemoteLAN(next); setAcceptTouched(true); }}
            onToggleAdvertiseExitNode={(next) => { markDirty(); setAdvertiseExitNode(next); }}
            onSnatSubnetRoutesChange={(enabled) => { markDirty(); setSnatTouched(true); setSnatSubnetRoutes(enabled); }}
            onResetSnatDefault={() => { markDirty(); setSnatSubnetRoutes(recommendedSnat); setSnatTouched(mesh?.snatSubnetRoutesConfigured != null); }}
            onToggleAuthOpen={() => setAuthExpanded(!isAuthOpen)} onAuthKeyInputChange={setAuthKeyInput}
            onClearAuthKeyChange={(c) => { setClearAuthKey(c); if (c) setAuthKeyInput(''); }}
            onSaveAuthKey={handleSaveAuthKey} onStartWithAutoSave={() => void handleStartWithAutoSave()}
            onRefreshAll={() => void handleRefreshAll()} onOpenUpgrade={() => setUpgradeDrawerOpen(true)}
            onRequestStop={() => setStopConfirmOpen(true)} onFixTun={() => onAction('ts-fix-tun')} />

          {mesh?.p2p?.config?.enabled && !mesh.p2p.daemonRunning && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-300" />} title="看门狗守护进程（singctl dm）未运行">
              {mesh.p2p.webuiFallbackActive
                ? '当前由独立 WebUI 暂代每 3 秒 P2P 自动打洞兜底巡检，建议在「守护与看门狗」或终端重启 singctl dm 以恢复完整守护。'
                : '当前缺少持续 3 秒巡检循环，建议启动 singctl dm 以确保持续的零暴露自动打洞能力。'}
            </InfoBanner>
          )}

          {mesh?.p2p?.config?.enabled && !mesh.p2p.runtime?.downstreamV4Active && mesh.p2p.runtime?.downstreamV4Warning && (mesh.localNetworks || []).some((n) => n.kind === 'downstream_subnet') && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-300" />} title="检测到下游子网，但 IPv4 P2P 下游协助已自动降级">
              {mesh.p2p.runtime.downstreamV4Warning}
            </InfoBanner>
          )}

          {gatewayRole === 'side' && (
            <InfoBanner tone={openLocalLAN ? (snatSubnetRoutes ? 'accent' : 'warn') : 'accent'} icon={<Info className="w-4 h-4 text-sky-300" />} title="旁路由模式">
              {openLocalLAN
                ? (snatSubnetRoutes
                  ? '已自动开启旁路由回程兼容与防锁死护盾，无需在主路由配置静态路由。'
                  : '已在高级选项中关闭旁路由回程 SNAT；若远端访问内网丢包可随时恢复默认。')
                : '主路由开启即可覆盖全屋；若改由本机开放内网，开启「开放本机内网」将自动开启回程兼容。'}
            </InfoBanner>
          )}

          {openLocalLAN && hasAnyBidirectionalPeer && mesh && !mesh.webPasswordConfigured && (
            <form onSubmit={(e) => {
              e.preventDefault();
              if (newWebPassword.length < 6) return error('WebUI 访问口令至少需要 6 位字符');
              void run('saveWebPwd', () => clientApi.updatePassword({ password: newWebPassword }), {
                successMessage: '已开启 WebUI 口令保护（已自动维持 30 天免重登）', errorMessage: '开启 WebUI 口令失败',
                onSuccess: async () => { setNewWebPassword(''); await handleRefreshAll(); },
              });
            }} className="p-3.5 rounded-2xl border border-amber-500/35 bg-amber-500/10 text-xs text-amber-100 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
                <div><div className="font-semibold text-white">安全提醒：建议为 WebUI 启用访问口令</div><div className="text-amber-200/90 mt-0.5 leading-relaxed">已开启远端「允许互访」，设置 6 位以上口令可避免对端设备免密误改路由器配置。</div></div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input type="password" autoComplete="new-password" value={newWebPassword} onChange={(e) => setNewWebPassword(e.target.value)} placeholder="输入 6 位以上口令" className="flex-1 sm:w-48 h-10 sm:h-8 px-3 rounded-lg bg-surface1 border border-amber-400/40 text-base sm:text-xs text-primary" />
                <Button type="submit" size="sm" variant="primary" loading={isKeyBusy('saveWebPwd')} icon={<Lock className="w-3.5 h-3.5" />}>启用口令</Button>
              </div>
            </form>
          )}

          <TailscaleMeshPanel openLocalLAN={openLocalLAN} acceptRemoteLAN={acceptRemoteLAN}
            snatSubnetRoutes={snatSubnetRoutes} recommendedSnat={recommendedSnat}
            localNetworks={mesh?.localNetworks || []} customSubnets={customSubnets} subnetDrafts={subnetDrafts}
            gatewayPeers={mesh?.gatewayPeers || []} personalDevices={mesh?.personalDevices || []} peerDrafts={peerDrafts}
            tsStatus={ts} p2pLiveEnabled={Boolean(mesh?.p2p?.config?.enabled)} pokingKey={pokingKey} privacyMask={privacyMask}
            onToggleSubnet={(cidr) => {
              if (!openLocalLAN) return;
              markDirty();
              const cur = subnetDrafts[cidr] || { cidr, selected: false, scope: 'all' as TailscaleSubnetScope, devices: new Set<string>() };
              setSubnetDrafts({ ...subnetDrafts, [cidr]: { ...cur, selected: !cur.selected } });
            }}
            onAddCustomSubnet={(cidr) => {
              if (!openLocalLAN) return;
              markDirty(); setCustomSubnets((p) => (p.includes(cidr) ? p : [...p, cidr]));
              setSubnetDrafts((p) => ({ ...p, [cidr]: { cidr, selected: true, scope: 'all', devices: new Set<string>() } }));
            }}
            onRemoveCustomSubnet={(cidr) => { markDirty(); setCustomSubnets((p) => p.filter((c) => c !== cidr)); setSubnetDrafts((p) => { const c = { ...p }; delete c[cidr]; return c; }); }}
            onChangeScope={(cidr, scope) => mutateSubnet(cidr, (c) => ({ ...c, scope }))}
            onToggleDevice={(cidr, ip) => mutateSubnet(cidr, (c) => { const s = new Set(c.devices); if (s.has(ip)) s.delete(ip); else s.add(ip); return { ...c, devices: s }; })}
            onAddManualDevice={(cidr, ip) => mutateSubnet(cidr, (c) => { const s = new Set(c.devices); s.add(ip); return { ...c, devices: s }; })}
            onUpdatePeerPolicy={(k, patch) => { markDirty(); setPeerDrafts((p) => (p[k] ? { ...p, [k]: { ...p[k], ...patch } } : p)); }}
            onPokePeer={(p) => void handlePokePeer(p)} />

          <TailscaleAdvancedDrawer p2pReport={mesh?.p2p} privacyMask={privacyMask}
            jitWindowSec={jitWindowSec} cooldownSec={cooldownSec} sandboxUjail={sandboxUjail} downstreamAssist={downstreamAssist}
            onJitWindowChange={(v) => { markDirty(); setJitWindowSec(v); }} onCooldownChange={(v) => { markDirty(); setCooldownSec(v); }}
            onSandboxUjailChange={(v) => { markDirty(); setSandboxUjail(v); }} onDownstreamAssistChange={(v) => { markDirty(); setDownstreamAssist(v); }} />

          <div className={`console-card rounded-2xl px-3.5 sm:px-4 py-3 flex flex-wrap items-center justify-between gap-2.5 transition-all ${hasDraftChanges || hasUnconfiguredGatewayPeers ? 'sticky bottom-[calc(4.5rem+env(safe-area-inset-bottom,0px))] md:bottom-4 z-30 shadow-2xl border-[var(--accent)]/70 backdrop-blur-xl' : ''}`}>
            <div className="text-xs text-secondary flex flex-wrap items-center gap-2 min-w-0">
              {hasDraftChanges ? <Badge tone="warn" dot>有未生效的组网修改</Badge> : hasUnconfiguredGatewayPeers ? <Badge tone="warn" dot>发现新网关节点待纳入 P2P 防线</Badge> : <Badge tone="ok" dot>配置与实时防线已同步</Badge>}
              <span className="hidden sm:inline">{hasUnconfiguredGatewayPeers && !hasDraftChanges ? '点击右侧「保存并立即生效」即可将新发现的远端网关写入 P2P 自动打洞防线。' : '保存将同步写入 0600 配置、更新进出双向设备防火墙并无断流生效。'}</span>
            </div>
            <div className="flex items-center gap-2 w-full sm:w-auto justify-end">
              {hasDraftChanges && mesh && <Button type="button" size="sm" variant="ghost" disabled={savingMesh} onClick={() => applyMeshHydration(mesh)} icon={<RotateCcw className="w-3.5 h-3.5" />}>撤销</Button>}
              <Button type="button" size="sm" variant="primary" loading={savingMesh} disabled={savingMesh || privacyMask} title={privacyMask ? '请先关闭隐私遮挡再保存修改' : undefined}
                onClick={() => !privacyMask && void run('saveMesh', () => clientApi.saveTailscaleMesh(collectSavePayload()), {
                  successMessage: (res) => res.message || '组网角色、设备范围与防线策略已保存并生效', errorMessage: '保存组网配置失败',
                  onSuccess: (res) => { if (res.mesh) { setMeshData(res.mesh); applyMeshHydration(res.mesh); } onRefreshStatus?.(); },
                })} icon={<Save className="w-3.5 h-3.5" />}>
                {savingMesh ? '正在生效…' : '保存并立即生效'}
              </Button>
            </div>
          </div>
        </>
      )}

      <ConfirmDialog open={stopConfirmOpen} title="确认停止 Tailscale 服务"
        description="确认执行 tailscale down 并停止守护进程？若当前正通过 Tailscale 隧道远程管理路由器，停止后将立即断开连接。"
        confirmText="确认停止服务" onConfirm={() => { setStopConfirmOpen(false); onAction('ts-stop'); }} onCancel={() => setStopConfirmOpen(false)} />
      <TailscaleUpgradeDrawer open={upgradeDrawerOpen} busy={busy} privacyMask={privacyMask} onClose={() => setUpgradeDrawerOpen(false)} onStartUpgrade={(force) => onAction('ts-update', { force })} />
    </div>
  );
};
