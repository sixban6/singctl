import React, { useState } from 'react';
import {
  ChevronDown, ChevronUp, ExternalLink, Home, Laptop, Network, Plus, Router, ShieldAlert, SlidersHorizontal, Wifi, X, Zap,
} from 'lucide-react';
import { Badge, Button, CopyButton, InfoBanner } from '../../../ui';
import { copyToClipboard } from '../../../lib/clipboard';
import { maskFullIP } from '../../../lib/privacyMask';
import {
  ClientTailscaleStatus, TailscaleLocalDeviceDTO, TailscaleLocalNetworkDTO, TailscaleP2PPeerView, TailscaleSubnetScope,
} from '../../types';

export interface LocalSubnetDraft { cidr: string; selected: boolean; scope: TailscaleSubnetScope; devices: Set<string>; }
export interface PeerPolicyDraft { id: string; name: string; tailscaleIP: string; jitEnabled: boolean; accessMode: 'bidirectional' | 'outbound_only'; allowedLanTargetsText: string; }
export const meshPeerKey = (p: TailscaleP2PPeerView): string => p.id || p.tailscaleIPs?.[0] || p.name || p.shortName;

const SCOPE_OPTIONS: { value: TailscaleSubnetScope; label: string }[] = [
  { value: 'all', label: '全部设备' }, { value: 'allowlist', label: '仅指定设备' }, { value: 'denylist', label: '排除个别设备' },
];
const KIND_META: Record<string, { label: string; tone: 'accent' | 'ok' | 'neutral' }> = {
  primary_lan: { label: '主网直连', tone: 'accent' }, vlan: { label: 'VLAN 分段', tone: 'ok' }, downstream_subnet: { label: '下级路由子网', tone: 'neutral' },
};

const TailscaleCloudAclAlert: React.FC<{ blockedCidrs: string[]; privacyMask: boolean }> = ({ blockedCidrs, privacyMask }) => {
  if (!blockedCidrs.length) return null;
  const rawSnippet = blockedCidrs.map((c) => `"${c}:*"`).join(',\n');
  const displaySnippet = privacyMask ? blockedCidrs.map(() => '"•••.•••.•••.•••/••:*"').join(',\n') : rawSnippet;
  return (
    <div role="alert" className="p-3 rounded-xl border border-rose-500/40 bg-rose-500/10 text-[11px] text-rose-100 space-y-2 leading-relaxed">
      <div className="flex items-start gap-2">
        <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
        <div className="min-w-0 space-y-1">
          <div className="font-semibold text-rose-200">云端 ACL 未放行已启用网段（远端访问将被拦截）</div>
          <p className="text-rose-200/85">
            以下网段已通告并获批（<span className="font-mono text-rose-100">{blockedCidrs.map((c) => maskFullIP(c, privacyMask)).join('、')}</span>），但 Tailscale 云端 Access Controls (ACL) 策略的 <code className="px-1 py-0.5 rounded bg-black/30 font-mono text-[10.5px]">dst</code> 中未包含它们，远端设备访问将被 tailscaled 直接丢弃 (no rules matched)。
          </p>
        </div>
      </div>
      <div className="pl-6 space-y-1.5">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="text-[10.5px] text-rose-200/80">可复制下方规则添加到 ACL 策略的 <code className="font-mono text-rose-100">dst</code> 数组：</span>
          <CopyButton text={rawSnippet} label="一键复制" toastMsg="已复制 ACL dst 放行片段" disabled={privacyMask} copyFn={copyToClipboard} />
        </div>
        <pre className="p-2 rounded-lg bg-black/35 border border-rose-500/25 font-mono text-[11px] text-rose-100 overflow-x-auto select-all">{displaySnippet}</pre>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px] text-rose-200/80">
          <span>前往 Tailscale Admin → Access Controls 加入对应规则的 dst 列表并 Save，随后点击本页「刷新」即可消除告警。</span>
          <a href="https://login.tailscale.com/admin/acls" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-rose-200 hover:text-white underline underline-offset-2 font-medium">
            <span>打开 Access Controls</span><ExternalLink className="w-3 h-3" />
          </a>
        </div>
      </div>
    </div>
  );
};

export const TailscaleMeshPanel: React.FC<{
  openLocalLAN: boolean; acceptRemoteLAN: boolean; snatSubnetRoutes: boolean; recommendedSnat: boolean;
  localNetworks: TailscaleLocalNetworkDTO[]; customSubnets: string[];
  subnetDrafts: Record<string, LocalSubnetDraft>; gatewayPeers: TailscaleP2PPeerView[];
  personalDevices: TailscaleP2PPeerView[]; peerDrafts: Record<string, PeerPolicyDraft>;
  tsStatus?: ClientTailscaleStatus; p2pLiveEnabled: boolean; pokingKey: string; privacyMask: boolean;
  onToggleSubnet: (cidr: string) => void; onAddCustomSubnet: (cidr: string) => void;
  onRemoveCustomSubnet: (cidr: string) => void; onChangeScope: (cidr: string, scope: TailscaleSubnetScope) => void;
  onToggleDevice: (cidr: string, deviceIP: string) => void; onAddManualDevice: (cidr: string, deviceIP: string) => void;
  onUpdatePeerPolicy: (peerKey: string, patch: Partial<PeerPolicyDraft>) => void; onPokePeer: (peer: TailscaleP2PPeerView) => void;
}> = ({
  openLocalLAN, acceptRemoteLAN, snatSubnetRoutes, recommendedSnat,
  localNetworks, customSubnets, subnetDrafts, gatewayPeers, personalDevices, peerDrafts,
  tsStatus, p2pLiveEnabled, pokingKey, privacyMask,
  onToggleSubnet, onAddCustomSubnet, onRemoveCustomSubnet,
  onChangeScope, onToggleDevice, onAddManualDevice, onUpdatePeerPolicy, onPokePeer,
}) => {
  const [newSubnetInput, setNewSubnetInput] = useState('');
  const [subnetInputErr, setSubnetInputErr] = useState('');
  const [manualDevInputs, setManualDevInputs] = useState<Record<string, string>>({});
  const [manualDevErrs, setManualDevErrs] = useState<Record<string, string>>({});
  const [expandedAllList, setExpandedAllList] = useState<Record<string, boolean>>({});
  const [personalExpanded, setPersonalExpanded] = useState(false);
  const [expandedExceptions, setExpandedExceptions] = useState<Record<string, boolean>>({});

  const isSubnetRole = openLocalLAN;
  const knownCIDRs = new Set(localNetworks.map((n) => n.cidr));
  const mergedNetworks: TailscaleLocalNetworkDTO[] = [
    ...localNetworks,
    ...customSubnets.filter((c) => !knownCIDRs.has(c)).map((c) => ({ cidr: c, kind: 'custom', label: '手动添加网段', selected: Boolean(subnetDrafts[c]?.selected) })),
  ];
  const selectedCount = mergedNetworks.filter((n) => subnetDrafts[n.cidr]?.selected).length;
  const aclBlockedCidrs = isSubnetRole && tsStatus?.running
    ? mergedNetworks.filter((n) => subnetDrafts[n.cidr]?.selected && n.approved && n.aclStatus === 'blocked').map((n) => n.cidr) : [];

  const handleAddSubnet = () => {
    if (!openLocalLAN) return;
    const val = newSubnetInput.trim();
    if (!val) return;
    if (!/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(val)) return setSubnetInputErr('请输入标准 IPv4 网段，例如 192.168.50.0/24');
    setSubnetInputErr(''); onAddCustomSubnet(val); setNewSubnetInput('');
  };

  const handleAddDevice = (cidr: string) => {
    if (!openLocalLAN) return;
    const raw = (manualDevInputs[cidr] || '').trim();
    if (!raw) return;
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(raw)) return setManualDevErrs((p) => ({ ...p, [cidr]: '请输入合法 IPv4 地址' }));
    setManualDevErrs((p) => ({ ...p, [cidr]: '' })); onAddManualDevice(cidr, raw); setManualDevInputs((p) => ({ ...p, [cidr]: '' }));
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5 sm:gap-4 items-stretch">
      <div className="console-card rounded-2xl p-3.5 sm:p-4 flex flex-col justify-between gap-3">
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs sm:text-sm font-semibold text-primary"><Network className="w-4 h-4 text-[var(--accent)] shrink-0" /><span>本机开放范围</span></div>
              <p className="text-[11px] text-secondary mt-1 leading-relaxed">勾选允许参与组网的网段，可进一步展开精确允许或排除单台设备（进出双向生效）。</p>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-1.5 shrink-0">
              {openLocalLAN && recommendedSnat && snatSubnetRoutes && (
                <Badge tone="ok" title="已自动对经 Tailscale 进入本机子网的流量做 SNAT 伪装，无需在主路由配置回程静态路由">旁路由自动回程</Badge>
              )}
              <Badge tone={openLocalLAN ? 'accent' : 'neutral'}>{openLocalLAN ? `${selectedCount} 个已选` : '未开启'}</Badge>
            </div>
          </div>
          {!openLocalLAN && (
            <InfoBanner tone="accent">开启上方「开放本机内网」后，可勾选开放的本地网段与设备权限。</InfoBanner>
          )}
          <TailscaleCloudAclAlert blockedCidrs={aclBlockedCidrs} privacyMask={privacyMask} />

          <div aria-disabled={!openLocalLAN} className={`space-y-2.5 transition-opacity ${!openLocalLAN ? 'opacity-55 pointer-events-none select-none' : ''}`}>
            {!mergedNetworks.length ? (
              <div className="p-3 rounded-xl bg-surface2 border border-subtle text-xs text-secondary">暂未探测到本机内网子网，可在下方手动添加 CIDR。</div>
            ) : mergedNetworks.map((net) => {
              const draft = subnetDrafts[net.cidr] || { cidr: net.cidr, selected: net.selected, scope: (net.scope as TailscaleSubnetScope) || 'all', devices: new Set(net.selectedDevices || []) };
              const activeInNet = draft.selected && isSubnetRole;
              const kindMeta = KIND_META[net.kind] || { label: '自定义网段', tone: 'neutral' as const };
              const knownIPs = new Set((net.devices || []).map((d) => d.ip));
              const extraDevices: TailscaleLocalDeviceDTO[] = Array.from(draft.devices).filter((ip) => !knownIPs.has(ip)).map((ip) => ({ ip, name: '手动添加设备', online: false, staticLease: true }));
              const allDevices = [...(net.devices || []), ...extraDevices];
              const showDevices = activeInNet && (draft.scope !== 'all' || Boolean(expandedAllList[net.cidr]));
              return (
                <div key={net.cidr} style={activeInNet ? { backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' } : undefined}
                  className={`p-3 rounded-xl border transition-all space-y-2.5 ${activeInNet ? '' : 'bg-surface2/80 border-subtle'}`}>
                  <div onClick={() => openLocalLAN && !privacyMask && onToggleSubnet(net.cidr)} className={`flex items-start justify-between gap-2.5 ${!openLocalLAN || privacyMask ? 'cursor-default' : 'cursor-pointer active:scale-[0.995]'}`}>
                    <div className="flex items-start gap-2.5 min-w-0">
                      <input type="checkbox" checked={openLocalLAN && draft.selected} disabled={!openLocalLAN || privacyMask} onChange={() => openLocalLAN && onToggleSubnet(net.cidr)} onClick={(e) => e.stopPropagation()} aria-label={`选择网段 ${net.label} ${net.cidr}`} className="accent-[var(--accent)] w-4 h-4 mt-0.5 shrink-0" />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-semibold text-primary">{net.label}</span>
                          <Badge tone={kindMeta.tone}>{kindMeta.label}</Badge>
                          {tsStatus?.running && activeInNet && (net.approved ? (net.aclStatus === 'blocked' ? <Badge tone="danger">云端 ACL 未放行</Badge> : net.aclStatus === 'partial' ? <Badge tone="warn">云端 ACL 部分放行</Badge> : <Badge tone="ok">已生效</Badge>) : net.selected ? <Badge tone="warn">待后台批准</Badge> : null)}
                          {net.ssid && <span className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded bg-surface1 border border-subtle text-secondary"><Wifi className="w-2.5 h-2.5" />{net.ssid}</span>}
                        </div>
                        <div className="text-[11px] font-mono text-secondary mt-1 flex flex-wrap items-center gap-x-2 break-all">
                          <span className="text-primary font-medium">{maskFullIP(net.cidr, privacyMask)}</span>
                          {net.interface && <span>({net.interface})</span>}
                          {net.viaGateway && <span className="text-sky-300/90">经 {maskFullIP(net.viaGateway, privacyMask)}</span>}
                        </div>
                      </div>
                    </div>
                    {net.kind === 'custom' && openLocalLAN && !privacyMask && <button type="button" onClick={(e) => { e.stopPropagation(); onRemoveCustomSubnet(net.cidr); }} title="移除自定义网段" className="text-secondary hover:text-rose-400 p-1 rounded cursor-pointer shrink-0"><X className="w-4 h-4" /></button>}
                  </div>
                  {tsStatus?.running && activeInNet && (
                    net.approved && net.aclStatus === 'blocked' ? <div className="text-[10.5px] text-rose-300/95 pl-6 leading-relaxed">已获批通告，但云端 ACL 未放行该网段，远端设备访问将被 tailscaled 丢弃 (no rules matched)。</div>
                      : net.approved && net.aclStatus === 'partial' ? <div className="text-[10.5px] text-amber-300/95 pl-6 leading-relaxed">云端 ACL 仅放行部分地址/端口{!privacyMask && net.aclMatchedRanges?.length ? `（${net.aclMatchedRanges.join('、')}）` : ''}，其余访问将被拦截。</div>
                        : !net.approved && net.selected ? <div className="text-[10.5px] text-amber-300/90 pl-6 leading-relaxed">{net.aclStatus === 'blocked' ? '首次通告需在 Tailscale 网页后台 Edit route settings 批准，并在 Access Controls (ACL) 中放行该网段后生效。' : '首次通告需在 Tailscale 网页后台 Edit route settings 批准后生效。'}</div> : null
                  )}
                  {activeInNet && (
                    <div className="pl-0 sm:pl-6 space-y-2 pt-1 border-t border-subtle/60">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="grid grid-cols-3 gap-1.5 w-full sm:w-auto flex-1">
                          {SCOPE_OPTIONS.map((opt) => (
                            <button key={opt.value} type="button" onClick={() => onChangeScope(net.cidr, opt.value)}
                              className={`h-8 sm:h-7 px-2 rounded-lg text-[11px] font-medium border transition-colors cursor-pointer ${draft.scope === opt.value ? (opt.value === 'denylist' ? 'bg-rose-500/20 border-rose-400/60 text-rose-200' : 'bg-[var(--accent)]/20 border-[var(--accent)] text-primary') : 'bg-surface1/80 border-subtle text-secondary hover:text-primary'}`}>{opt.label}</button>
                          ))}
                        </div>
                        {draft.scope === 'all' && allDevices.length > 0 && (
                          <button type="button" onClick={() => setExpandedAllList((p) => ({ ...p, [net.cidr]: !p[net.cidr] }))} className="inline-flex items-center gap-1 text-[11px] text-secondary hover:text-primary py-1 cursor-pointer shrink-0">
                            <span>查看设备 ({allDevices.length})</span>{expandedAllList[net.cidr] ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                          </button>
                        )}
                      </div>
                      {showDevices && (
                        <div className="p-2.5 rounded-xl bg-surface1/85 border border-subtle space-y-2">
                          <div className="text-[10.5px] text-secondary leading-relaxed">
                            {draft.scope === 'allowlist' ? `仅下列勾选设备可双向访问组网（已选 ${draft.devices.size} 台），同网段其余设备双向隔离：` : draft.scope === 'denylist' ? `下列勾选设备将被双向禁止接入组网（已排除 ${draft.devices.size} 台），其余设备正常互通：` : '当前为「全部设备」开放。切换为「仅指定设备」或「排除个别设备」即可勾选管控单台机器：'}
                          </div>
                          <div className="space-y-1 max-h-56 overflow-y-auto pr-0.5">
                            {!allDevices.length ? <div className="text-[11px] text-secondary py-1">暂未发现活跃设备，可在下方手动填写本网段内 IP。</div>
                              : allDevices.map((dev) => {
                                const isChecked = draft.scope === 'all' ? true : draft.devices.has(dev.ip);
                                return (
                                  <div key={dev.ip} onClick={() => draft.scope !== 'all' && !privacyMask && onToggleDevice(net.cidr, dev.ip)}
                                    className={`min-h-[40px] px-2.5 py-1.5 rounded-lg border flex items-center justify-between gap-2 transition-colors ${draft.scope === 'all' ? 'border-subtle/50 bg-surface2/40 opacity-85' : privacyMask ? 'border-subtle bg-surface2/60 cursor-default' : isChecked ? (draft.scope === 'denylist' ? 'border-rose-400/50 bg-rose-500/10 cursor-pointer' : 'border-[var(--accent)]/60 bg-[var(--accent-soft)] cursor-pointer') : 'border-subtle/70 bg-surface2/60 hover:border-strong cursor-pointer'}`}>
                                    <div className="flex items-center gap-2 min-w-0">
                                      <input type="checkbox" checked={isChecked} disabled={draft.scope === 'all' || privacyMask} onChange={() => draft.scope !== 'all' && onToggleDevice(net.cidr, dev.ip)} onClick={(e) => e.stopPropagation()} className={`w-4 h-4 shrink-0 ${draft.scope === 'denylist' ? 'accent-rose-500' : 'accent-[var(--accent)]'}`} />
                                      <span className={`w-2 h-2 rounded-full shrink-0 ${dev.online ? 'bg-emerald-400' : 'bg-slate-500'}`} />
                                      {dev.isDownstream ? <Router className="w-3.5 h-3.5 text-sky-400 shrink-0" /> : <Laptop className="w-3.5 h-3.5 text-secondary shrink-0" />}
                                      <div className="min-w-0">
                                        <div className="flex flex-wrap items-center gap-1.5">
                                          <span className="text-xs font-medium text-primary truncate">{privacyMask ? '内网设备' : dev.name}</span>
                                          {dev.isDownstream && <Badge tone="neutral">下级路由</Badge>}
                                          {!dev.staticLease && !dev.isDownstream && <span className="text-[10px] px-1 py-0.5 rounded bg-amber-500/15 text-amber-300">动态IP</span>}
                                        </div>
                                        <div className="text-[11px] font-mono text-secondary">{maskFullIP(dev.ip, privacyMask)}</div>
                                      </div>
                                    </div>
                                  </div>
                                );
                              })}
                          </div>
                          {draft.scope !== 'all' && (
                            <div className="pt-1 space-y-1">
                              <div className="flex items-center gap-1.5">
                                <input type={privacyMask ? 'password' : 'text'} readOnly={privacyMask} value={manualDevInputs[net.cidr] || ''}
                                  onChange={(e) => { const v = e.target.value; setManualDevInputs((p) => ({ ...p, [net.cidr]: v })); setManualDevErrs((p) => ({ ...p, [net.cidr]: '' })); }}
                                  onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleAddDevice(net.cidr); } }}
                                  placeholder={privacyMask ? '••••••••' : '手动补充该网段内设备 IP...'} className="flex-1 h-10 sm:h-8 px-2.5 rounded-lg bg-surface2 border border-subtle text-base sm:text-xs font-mono text-primary focus:outline-none focus:border-strong" />
                                <Button type="button" size="xs" variant="secondary" disabled={privacyMask || !(manualDevInputs[net.cidr] || '').trim()} onClick={() => handleAddDevice(net.cidr)} icon={<Plus className="w-3.5 h-3.5" />}>添加</Button>
                              </div>
                              {manualDevErrs[net.cidr] && <div className="text-[11px] text-rose-400">{manualDevErrs[net.cidr]}</div>}
                            </div>
                          )}
                        </div>
                      )}
                      {net.kind === 'downstream_subnet' && <div className="text-[10.5px] text-secondary leading-relaxed">注：下级子网允许远端反向连入；若下级路由开启了 WAN NAT，其出站组网权限将跟随上级直连路由网段中该路由器节点（{maskFullIP(net.viaGateway, privacyMask)}）的权限。</div>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
        <div aria-disabled={!openLocalLAN} className={`pt-2 border-t border-subtle space-y-1.5 transition-opacity ${!openLocalLAN ? 'opacity-55 pointer-events-none select-none' : ''}`}>
          <div className="flex items-center gap-2">
            <input type={privacyMask ? 'password' : 'text'} disabled={!openLocalLAN} readOnly={privacyMask} value={newSubnetInput} onChange={(e) => { setNewSubnetInput(e.target.value); setSubnetInputErr(''); }}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleAddSubnet(); } }}
              placeholder={privacyMask ? '••••••••' : '手动补充其他内网网段，如 192.168.50.0/24'} className="flex-1 h-10 sm:h-8 px-2.5 rounded-lg bg-surface1 border border-subtle text-base sm:text-xs font-mono text-primary focus:outline-none focus:border-strong disabled:cursor-not-allowed" />
            <Button type="button" size="xs" variant="secondary" disabled={!openLocalLAN || privacyMask || !newSubnetInput.trim()} onClick={handleAddSubnet} icon={<Plus className="w-3.5 h-3.5" />}>添加网段</Button>
          </div>
          {subnetInputErr && <div className="text-[11px] text-rose-400">{subnetInputErr}</div>}
        </div>
      </div>

      <div className="console-card rounded-2xl p-3.5 sm:p-4 flex flex-col justify-between gap-3">
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs sm:text-sm font-semibold text-primary"><Home className="w-4 h-4 text-[var(--accent)] shrink-0" /><span>远端组网节点</span></div>
              <p className="text-[11px] text-secondary mt-1 leading-relaxed">
                {openLocalLAN ? '查看远端路由器连接状态、一键测直连，并按需控制 P2P 自动打洞与入站访问权限。' : '查看远端路由器在线与直连状态，可随时一键测直连或开关后台 P2P 自动打洞。'}
              </p>
            </div>
            <Badge tone="neutral" className="shrink-0">{gatewayPeers.length} 个网关</Badge>
          </div>
          <div className="space-y-2.5">
            {!gatewayPeers.length ? (
              <div className="p-3.5 rounded-xl bg-surface2 border border-subtle text-xs text-secondary leading-relaxed">暂未发现其他携带内网子网路由的路由器节点。当另一台路由器上线并通告子网后，将自动出现在这里。</div>
            ) : gatewayPeers.map((peer, idx) => {
              const key = meshPeerKey(peer);
              const draft = peerDrafts[key] || { id: peer.id, name: peer.shortName || peer.name || key, tailscaleIP: peer.tailscaleIPs?.[0] || '', jitEnabled: true, accessMode: peer.effectiveAccessMode === 'bidirectional' || peer.effectiveAccessMode === 'bidirectional_timed' ? 'bidirectional' : 'outbound_only', allowedLanTargetsText: (peer.allowedLanTargets || []).join(', ') };
              const isBidir = draft.accessMode === 'bidirectional', isDirect = Boolean(peer.curAddr), excOpen = expandedExceptions[key] ?? Boolean(draft.allowedLanTargetsText.trim());
              return (
                <div key={key} className="p-3 sm:p-3.5 rounded-xl border border-subtle bg-surface2/80 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs sm:text-sm font-semibold text-primary truncate">{privacyMask ? `远端网关 #${idx + 1}` : peer.shortName || peer.name || peer.hostName || key}</span>
                        <Badge tone={peer.online ? 'ok' : 'neutral'} dot>{peer.online ? '在线' : '离线'}</Badge>
                        {peer.online && <Badge tone={isDirect ? 'ok' : 'warn'}>{isDirect ? 'P2P 直连' : `中继${!privacyMask && peer.relay ? ` (${peer.relay})` : ''}`}</Badge>}
                        {!peer.configured && <Badge tone="warn" title="该远端网关尚未写入 p2p_assist.peers，点击页面底部「保存并立即生效」即可纳入后台 3 秒自动打洞防线">待保存纳管</Badge>}
                      </div>
                      <div className="text-[11px] font-mono text-secondary flex flex-wrap items-center gap-x-2.5 gap-y-1 break-all">
                        <span>{maskFullIP(peer.tailscaleIPs?.[0], privacyMask)}</span>
                        {peer.primaryRoutes?.length ? (
                          <span className="inline-flex flex-wrap items-center gap-1.5 text-primary">
                            <span>对端网段: {privacyMask ? '••••••••' : peer.primaryRoutes.join(', ')}</span>
                            {!acceptRemoteLAN && (
                              <span className="text-[10px] font-sans px-1.5 py-0.5 rounded bg-surface1 border border-subtle text-secondary">本机未接入</span>
                            )}
                          </span>
                        ) : null}
                      </div>
                    </div>
                    <Button type="button" size="xs" variant="ghost" disabled={!p2pLiveEnabled || !peer.online || pokingKey === key} onClick={() => onPokePeer(peer)} title="触发 DISCO 瞬时打洞探测并升级 P2P 直连" className="shrink-0" icon={<Zap className="w-3.5 h-3.5" />}>
                      {pokingKey === key ? '打洞中…' : '测直连'}
                    </Button>
                  </div>
                  <div className="pt-2 border-t border-subtle/60 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-3 min-w-0">
                        <label
                          className={`inline-flex items-center gap-1.5 text-[11px] select-none ${privacyMask ? 'cursor-default opacity-80' : 'cursor-pointer'}`}
                          title="开启后由后台看门狗在活跃流量走中继时自动执行瞬时打洞（p2p_assist.peers[].jit_enabled）"
                        >
                          <input
                            type="checkbox"
                            checked={draft.jitEnabled}
                            disabled={privacyMask}
                            onChange={() => !privacyMask && onUpdatePeerPolicy(key, { jitEnabled: !draft.jitEnabled })}
                            className="accent-[var(--accent)] w-3.5 h-3.5 shrink-0"
                          />
                          <span className={draft.jitEnabled ? 'text-primary font-medium' : 'text-secondary'}>P2P 自动打洞</span>
                        </label>
                        {openLocalLAN && (
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="text-[11px] text-secondary shrink-0">入站权限</span>
                            <div className="inline-flex items-center p-0.5 rounded-lg bg-surface1 border border-subtle">
                              <button
                                type="button"
                                disabled={privacyMask}
                                title="允许该远端节点下的设备访问本机已开放内网"
                                onClick={() => !privacyMask && onUpdatePeerPolicy(key, { accessMode: 'bidirectional' })}
                                style={isBidir ? { backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' } : undefined}
                                className={`h-7 px-2.5 rounded-md text-[11px] font-medium border transition-colors ${privacyMask ? 'cursor-default' : 'cursor-pointer'} ${isBidir ? 'text-primary' : 'border-transparent text-secondary hover:text-primary'}`}
                              >
                                允许互访
                              </button>
                              <button
                                type="button"
                                disabled={privacyMask}
                                title="禁止该远端节点反向访问本机内网"
                                onClick={() => !privacyMask && onUpdatePeerPolicy(key, { accessMode: 'outbound_only' })}
                                style={!isBidir ? { backgroundColor: 'rgba(14,165,233,0.14)', borderColor: 'rgba(56,189,248,0.65)' } : undefined}
                                className={`h-7 px-2.5 rounded-md text-[11px] font-medium border transition-colors ${privacyMask ? 'cursor-default' : 'cursor-pointer'} ${!isBidir ? 'text-sky-200' : 'border-transparent text-secondary hover:text-primary'}`}
                              >
                                仅限单向
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                      {openLocalLAN && isBidir && (
                        <button
                          type="button"
                          onClick={() => setExpandedExceptions((p) => ({ ...p, [key]: !excOpen }))}
                          className="inline-flex items-center gap-1 text-[11px] text-secondary hover:text-primary py-1 cursor-pointer shrink-0"
                        >
                          <SlidersHorizontal className="w-3 h-3" />
                          <span>{excOpen ? '收起例外' : draft.allowedLanTargetsText.trim() ? '端口例外 · 已设' : '端口例外'}</span>
                        </button>
                      )}
                    </div>
                    {openLocalLAN && isBidir && excOpen && (
                      <input
                        type={privacyMask ? 'password' : 'text'}
                        readOnly={privacyMask}
                        value={draft.allowedLanTargetsText}
                        onChange={(e) => onUpdatePeerPolicy(key, { allowedLanTargetsText: e.target.value })}
                        placeholder={privacyMask ? '••••••••' : '留空跟随左侧范围；也可限定 tcp/192.168.1.10:8090'}
                        className="w-full h-10 sm:h-8 px-2.5 rounded-lg bg-surface1 border border-subtle text-base sm:text-xs font-mono text-primary focus:outline-none focus:border-strong"
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
        <div className="rounded-xl border border-subtle bg-surface2/50 overflow-hidden">
          <button type="button" onClick={() => setPersonalExpanded((v) => !v)} className="w-full min-h-[44px] px-3 py-2 flex items-center justify-between gap-2 text-left hover:bg-surface2 transition-colors cursor-pointer">
            <div className="flex flex-wrap items-center gap-2 text-xs text-primary min-w-0">
              <Laptop className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" />
              <span className="font-medium">📱 个人随身设备（{personalDevices.length} 台）</span>
              {openLocalLAN ? <Badge tone="ok">可访问已开放内网</Badge> : <Badge tone="neutral">仅访问路由器本机</Badge>}
            </div>
            {personalExpanded ? <ChevronUp className="w-4 h-4 text-secondary shrink-0" /> : <ChevronDown className="w-4 h-4 text-secondary shrink-0" />}
          </button>
          {personalExpanded && (
            <div className="px-3 pb-2.5 pt-2 border-t border-subtle space-y-1.5 text-[11px]">
              {!personalDevices.length ? (
                <div className="text-secondary">
                  {openLocalLAN
                    ? '暂无仅作为随身终端在线的个人设备（手机/电脑登录同账号后自动直通左侧已允许的设备与路由器后台）。'
                    : '暂无仅作为随身终端在线的个人设备（手机/电脑登录同账号后可访问路由器本机后台与 SSH）。'}
                </div>
              ) : personalDevices.map((dev, i) => (
                  <div key={meshPeerKey(dev)} className="flex flex-wrap items-center justify-between gap-2 py-1 border-b border-subtle/50 last:border-b-0">
                    <div className="flex items-center gap-1.5 min-w-0"><span className={`w-2 h-2 rounded-full ${dev.online ? 'bg-emerald-400' : 'bg-slate-500'}`} /><span className="font-medium text-primary truncate">{privacyMask ? `个人设备 #${i + 1}` : dev.shortName || dev.name || dev.hostName}</span><span className="font-mono text-secondary">{maskFullIP(dev.tailscaleIPs?.[0], privacyMask)}</span></div>
                    <Badge tone="neutral">{dev.online ? (dev.curAddr ? 'P2P 直连' : '在线 · 直通') : '离线 · 直通'}</Badge>
                  </div>
                ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
