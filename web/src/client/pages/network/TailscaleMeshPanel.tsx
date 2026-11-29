import React, { useState } from 'react';
import {
  ChevronDown, ChevronUp, ExternalLink, Home, Laptop, Network, Plus, Router, Shield, ShieldAlert, SlidersHorizontal, Wifi, X, Zap,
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
  mode: string; localNetworks: TailscaleLocalNetworkDTO[]; customSubnets: string[];
  subnetDrafts: Record<string, LocalSubnetDraft>; gatewayPeers: TailscaleP2PPeerView[];
  personalDevices: TailscaleP2PPeerView[]; peerDrafts: Record<string, PeerPolicyDraft>;
  tsStatus?: ClientTailscaleStatus; p2pLiveEnabled: boolean; pokingKey: string; privacyMask: boolean;
  onToggleSubnet: (cidr: string) => void; onAddCustomSubnet: (cidr: string) => void;
  onRemoveCustomSubnet: (cidr: string) => void; onChangeScope: (cidr: string, scope: TailscaleSubnetScope) => void;
  onToggleDevice: (cidr: string, deviceIP: string) => void; onAddManualDevice: (cidr: string, deviceIP: string) => void;
  onUpdatePeerPolicy: (peerKey: string, patch: Partial<PeerPolicyDraft>) => void; onPokePeer: (peer: TailscaleP2PPeerView) => void;
}> = ({
  mode, localNetworks, customSubnets, subnetDrafts, gatewayPeers, personalDevices, peerDrafts,
  tsStatus, p2pLiveEnabled, pokingKey, privacyMask, onToggleSubnet, onAddCustomSubnet, onRemoveCustomSubnet,
  onChangeScope, onToggleDevice, onAddManualDevice, onUpdatePeerPolicy, onPokePeer,
}) => {
  const [newSubnetInput, setNewSubnetInput] = useState('');
  const [subnetInputErr, setSubnetInputErr] = useState('');
  const [manualDevInputs, setManualDevInputs] = useState<Record<string, string>>({});
  const [manualDevErrs, setManualDevErrs] = useState<Record<string, string>>({});
  const [expandedAllList, setExpandedAllList] = useState<Record<string, boolean>>({});
  const [personalExpanded, setPersonalExpanded] = useState(false);
  const [expandedExceptions, setExpandedExceptions] = useState<Record<string, boolean>>({});

  const isSubnetRole = mode === 'router' || mode === 'gateway';
  const knownCIDRs = new Set(localNetworks.map((n) => n.cidr));
  const mergedNetworks: TailscaleLocalNetworkDTO[] = [
    ...localNetworks,
    ...customSubnets.filter((c) => !knownCIDRs.has(c)).map((c) => ({ cidr: c, kind: 'custom', label: '手动添加网段', selected: Boolean(subnetDrafts[c]?.selected) })),
  ];
  const selectedCount = mergedNetworks.filter((n) => subnetDrafts[n.cidr]?.selected).length;
  const aclBlockedCidrs = isSubnetRole && tsStatus?.running
    ? mergedNetworks.filter((n) => subnetDrafts[n.cidr]?.selected && n.approved && n.aclStatus === 'blocked').map((n) => n.cidr) : [];

  const handleAddSubnet = () => {
    const val = newSubnetInput.trim();
    if (!val) return;
    if (!/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(val)) return setSubnetInputErr('请输入标准 IPv4 网段，例如 192.168.50.0/24');
    setSubnetInputErr(''); onAddCustomSubnet(val); setNewSubnetInput('');
  };

  const handleAddDevice = (cidr: string) => {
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
            <Badge tone={isSubnetRole ? 'accent' : 'neutral'} className="shrink-0">{isSubnetRole ? `${selectedCount} 个已选` : '未广播内网'}</Badge>
          </div>
          {!isSubnetRole && <InfoBanner tone="accent">当前角色为「{mode === 'exit' ? '出口节点' : '默认客户端'}」，不广播本机网段；勾选下方任意网段将自动切换为「{mode === 'exit' ? '全能网关' : '子网路由器'}」。</InfoBanner>}
          <TailscaleCloudAclAlert blockedCidrs={aclBlockedCidrs} privacyMask={privacyMask} />

          <div className="space-y-2.5">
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
                  <div onClick={() => !privacyMask && onToggleSubnet(net.cidr)} className={`flex items-start justify-between gap-2.5 ${privacyMask ? 'cursor-default' : 'cursor-pointer active:scale-[0.995]'}`}>
                    <div className="flex items-start gap-2.5 min-w-0">
                      <input type="checkbox" checked={draft.selected} disabled={privacyMask} onChange={() => onToggleSubnet(net.cidr)} onClick={(e) => e.stopPropagation()} aria-label={`选择网段 ${net.label} ${net.cidr}`} className="accent-[var(--accent)] w-4 h-4 mt-0.5 shrink-0" />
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
                    {net.kind === 'custom' && !privacyMask && <button type="button" onClick={(e) => { e.stopPropagation(); onRemoveCustomSubnet(net.cidr); }} title="移除自定义网段" className="text-secondary hover:text-rose-400 p-1 rounded cursor-pointer shrink-0"><X className="w-4 h-4" /></button>}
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
        <div className="pt-2 border-t border-subtle space-y-1.5">
          <div className="flex items-center gap-2">
            <input type={privacyMask ? 'password' : 'text'} readOnly={privacyMask} value={newSubnetInput} onChange={(e) => { setNewSubnetInput(e.target.value); setSubnetInputErr(''); }}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleAddSubnet(); } }}
              placeholder={privacyMask ? '••••••••' : '手动补充其他内网网段，如 192.168.50.0/24'} className="flex-1 h-10 sm:h-8 px-2.5 rounded-lg bg-surface1 border border-subtle text-base sm:text-xs font-mono text-primary focus:outline-none focus:border-strong" />
            <Button type="button" size="xs" variant="secondary" disabled={privacyMask || !newSubnetInput.trim()} onClick={handleAddSubnet} icon={<Plus className="w-3.5 h-3.5" />}>添加网段</Button>
          </div>
          {subnetInputErr && <div className="text-[11px] text-rose-400">{subnetInputErr}</div>}
        </div>
      </div>

      <div className="console-card rounded-2xl p-3.5 sm:p-4 flex flex-col justify-between gap-3">
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs sm:text-sm font-semibold text-primary"><Home className="w-4 h-4 text-[var(--accent)] shrink-0" /><span>远端组网节点</span></div>
              <p className="text-[11px] text-secondary mt-1 leading-relaxed">设置异地路由器的访问关系；自己的手机、电脑等随身设备默认直通左侧已允许设备。</p>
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
                <div key={key} className="p-3 sm:p-3.5 rounded-xl border border-subtle bg-surface2/80 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs sm:text-sm font-semibold text-primary truncate">{privacyMask ? `远端网关 #${idx + 1}` : peer.shortName || peer.name || peer.hostName || key}</span>
                        <Badge tone={peer.online ? 'ok' : 'neutral'} dot>{peer.online ? '在线' : '离线'}</Badge>
                        {peer.online && <Badge tone={isDirect ? 'ok' : 'warn'}>{isDirect ? 'P2P 直连' : `中继${!privacyMask && peer.relay ? ` (${peer.relay})` : ''}`}</Badge>}
                      </div>
                      <div className="text-[11px] font-mono text-secondary flex flex-wrap items-center gap-x-2.5 break-all">
                        <span>{maskFullIP(peer.tailscaleIPs?.[0], privacyMask)}</span>
                        {peer.primaryRoutes?.length ? <span className="text-primary">对端网段: {privacyMask ? '••••••••' : peer.primaryRoutes.join(', ')}</span> : null}
                      </div>
                    </div>
                    <Button type="button" size="xs" variant="ghost" disabled={!p2pLiveEnabled || !peer.online || pokingKey === key} onClick={() => onPokePeer(peer)} title="触发 DISCO 瞬时打洞探测并升级 P2P 直连" className="shrink-0" icon={<Zap className="w-3.5 h-3.5" />}>
                      {pokingKey === key ? '打洞中…' : '测直连'}
                    </Button>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {[{ mode: 'bidirectional' as const, active: isBidir, style: { backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' }, icon: <Home className="w-3.5 h-3.5 text-emerald-400 shrink-0" />, title: '互通', tag: '· 家庭网络', desc: '两地设备双向直通' },
                      { mode: 'outbound_only' as const, active: !isBidir, style: { backgroundColor: 'rgba(14,165,233,0.12)', borderColor: 'rgb(56,189,248)' }, icon: <Shield className="w-3.5 h-3.5 text-sky-400 shrink-0" />, title: '单向', tag: '· 公共网络', desc: '只允许本机连过去' }].map((opt) => (
                      <button key={opt.mode} type="button" onClick={() => onUpdatePeerPolicy(key, { accessMode: opt.mode })} style={opt.active ? opt.style : undefined}
                        className={`min-h-[58px] p-2.5 rounded-xl border text-left transition-all cursor-pointer active:scale-[0.99] ${opt.active ? '' : 'bg-surface1/60 border-subtle hover:border-strong'}`}>
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-primary">{opt.icon}<span>{opt.title}</span><span className="text-[10px] font-normal text-secondary">{opt.tag}</span></div>
                        <div className="text-[10.5px] text-secondary mt-1 leading-snug">{opt.desc}</div>
                      </button>
                    ))}
                  </div>
                  {isBidir && (
                    <div className="pt-0.5">
                      <button type="button" onClick={() => setExpandedExceptions((p) => ({ ...p, [key]: !excOpen }))} className="inline-flex items-center gap-1 text-[11px] text-secondary hover:text-primary py-1 cursor-pointer">
                        <SlidersHorizontal className="w-3 h-3" /><span>{excOpen ? '收起端口级精确例外' : '例外：仅向该对端开放指定端口/IP（可选）'}</span>
                      </button>
                      {excOpen && <input type={privacyMask ? 'password' : 'text'} readOnly={privacyMask} value={draft.allowedLanTargetsText} onChange={(e) => onUpdatePeerPolicy(key, { allowedLanTargetsText: e.target.value })} placeholder={privacyMask ? '••••••••' : '留空跟随左侧范围；也可限定 tcp/192.168.31.10:8090'} className="mt-1.5 w-full h-10 sm:h-8 px-2.5 rounded-lg bg-surface1 border border-subtle text-base sm:text-xs font-mono text-primary focus:outline-none focus:border-strong" />}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
        <div className="rounded-xl border border-subtle bg-surface2/50 overflow-hidden">
          <button type="button" onClick={() => setPersonalExpanded((v) => !v)} className="w-full min-h-[44px] px-3 py-2 flex items-center justify-between gap-2 text-left hover:bg-surface2 transition-colors cursor-pointer">
            <div className="flex flex-wrap items-center gap-2 text-xs text-primary min-w-0"><Laptop className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" /><span className="font-medium">📱 个人随身设备（{personalDevices.length} 台）</span><Badge tone="ok">默认直通已允许设备</Badge></div>
            {personalExpanded ? <ChevronUp className="w-4 h-4 text-secondary shrink-0" /> : <ChevronDown className="w-4 h-4 text-secondary shrink-0" />}
          </button>
          {personalExpanded && (
            <div className="px-3 pb-2.5 pt-2 border-t border-subtle space-y-1.5 text-[11px]">
              {!personalDevices.length ? <div className="text-secondary">暂无仅作为随身终端在线的个人设备（手机/电脑登录同账号后自动直通左侧已允许的设备与路由器后台）。</div>
                : personalDevices.map((dev, i) => (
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
