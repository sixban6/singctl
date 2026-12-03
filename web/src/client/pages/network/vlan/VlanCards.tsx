import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, Cable, Check, CheckCircle2, Copy, Dices, Eye, EyeOff, Globe, KeyRound, Lock,
  Server, Settings2, Share2, Shield, ShieldCheck, Terminal, Trash2, Wifi, X, Zap,
} from 'lucide-react';
import { Badge, Button, CopyButton, ToggleRow, useToast } from '../../../../ui';
import { copyPlainText } from '../../../lib/leakProbes';
import {
  VlanPortInfo, VlanPortMode, VlanPreviewResult, VlanRadioInfo, VlanSaveSegmentRequest,
  VlanSecurityPolicy, VlanSegment, VlanWirelessSpec,
} from '../../../types';
import { formatSpeedMbps, generateReadableWifiPassword, getSegmentTheme, maskVlanText, parseDnsInput } from './vlanHelpers';

export interface AppliedWifiCredential { segmentName: string; ssid: string; password: string; createdAt: number; }

export const PortSwitchBar: React.FC<{
  ports: VlanPortInfo[]; segments: VlanSegment[]; mode: 'overview' | 'select'; proMode?: boolean;
  selectedPorts?: Record<string, VlanPortMode | string>; editingSegmentId?: string;
  onSelectOverviewSegment?: (segmentId: string) => void; onChangePortMode?: (portName: string, nextMode: VlanPortMode) => void;
}> = ({ ports = [], segments = [], mode, proMode = false, selectedPorts = {}, editingSegmentId, onSelectOverviewSegment, onChangePortMode }) => {
  const segById = useMemo(() => new Map(segments.map((s) => [s.id, s])), [segments]);
  if (!ports.length) return <div className="rounded-xl border border-slate-800 bg-slate-950/50 px-4 py-3 text-xs text-slate-400">当前设备未探测到独立物理交换机网口。</div>;

  const handlePortClick = (p: VlanPortInfo) => {
    if (p.isWan) return;
    if (mode === 'overview') return void (p.untaggedSegmentId && onSelectOverviewSegment?.(p.untaggedSegmentId));
    if (!onChangePortMode || (p.isMgmt && !proMode)) return;
    const cur = (selectedPorts[p.name] as VlanPortMode | undefined) || 'off';
    if (!proMode) return onChangePortMode(p.name, cur === 'access' ? 'off' : 'access');
    if (p.isMgmt) return onChangePortMode(p.name, cur === 'trunk' ? 'off' : 'trunk');
    onChangePortMode(p.name, cur === 'off' ? 'access' : cur === 'access' ? 'trunk' : 'off');
  };

  return (
    <div className="rounded-2xl border border-slate-800/90 bg-slate-950/75 p-3 sm:p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-medium text-slate-300"><Cable className="w-3.5 h-3.5 text-emerald-400" /><span>{mode === 'overview' ? '路由器背面物理网口状态' : '点击下方物理网口分配归属'}</span></div>
        <span className="text-[11px] text-slate-400">{mode === 'overview' ? '点选任意 LAN 口可直达对应网段设置' : proMode ? '专家模式：点击循环切换 未分配 / 接入口 (Access) / 透传口 (Trunk)' : '点选网口后，插上网线即自动进入当前隔离网'}</span>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-2.5">
        {ports.map((p) => {
          const ownerSeg = p.untaggedSegmentId ? segById.get(p.untaggedSegmentId) : undefined;
          const ownerTheme = getSegmentTheme(ownerSeg?.id, ownerSeg?.preset);
          const curSel = (selectedPorts[p.name] as VlanPortMode | undefined) || 'off';
          const isLocked = mode === 'select' && (p.isWan || (p.isMgmt && !proMode));
          const isAssigned = mode === 'select' && (curSel === 'access' || curSel === 'trunk');
          const ownedByOther = mode === 'select' && Boolean(p.untaggedSegmentId) && p.untaggedSegmentId !== 'lan' && p.untaggedSegmentId !== editingSegmentId;
          const cardStyle = p.isWan ? 'border-slate-700/80 bg-slate-900/40 opacity-85 cursor-not-allowed'
            : mode === 'select' ? (curSel === 'access' ? 'border-emerald-400/70 bg-emerald-500/15 shadow-sm shadow-emerald-500/15' : curSel === 'trunk' ? 'border-sky-400/70 bg-sky-500/15 shadow-sm shadow-sky-500/15' : isLocked ? 'border-amber-500/35 bg-amber-500/8 opacity-85 cursor-not-allowed' : 'border-slate-800 bg-slate-900/70 hover:border-emerald-500/45 cursor-pointer')
              : ownerSeg ? `${ownerTheme.border} ${ownerTheme.bg} hover:brightness-110 cursor-pointer` : 'border-slate-800 bg-slate-900/70 hover:border-slate-700';
          return (
            <button key={p.name} type="button" disabled={p.isWan || isLocked} onClick={() => handlePortClick(p)} className={`group relative flex flex-col items-start justify-between rounded-xl border p-2.5 text-left transition-all ${cardStyle}`}>
              <div className="w-full flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5 min-w-0"><span className={`inline-block w-2 h-2 rounded-full shrink-0 ${p.linkUp ? 'bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.8)]' : 'bg-slate-600'}`} title={p.linkUp ? '网线已连接' : '未插网线'} /><span className="text-xs font-bold text-white tracking-wide truncate">{p.label}</span></div>
                {(p.isWan || p.isMgmt) && <Lock className="w-3 h-3 text-amber-300 shrink-0" />}
              </div>
              <div className="w-full my-2 h-6 rounded-md border border-slate-700/80 bg-slate-950/90 flex items-center justify-between px-2">
                <div className="flex items-center gap-0.5">{[0, 1, 2, 3].map((pin) => <span key={pin} className={`w-0.5 h-2.5 rounded-full ${p.linkUp ? 'bg-amber-400/80' : 'bg-slate-700'}`} />)}</div>
                <span className="text-[10px] font-mono text-slate-400">{p.linkUp ? formatSpeedMbps(p.speedMbps) || 'UP' : '未插线'}</span>
              </div>
              <div className="w-full space-y-1">
                {p.isWan ? <span className="inline-flex items-center gap-1 text-[10px] font-medium text-slate-300"><ShieldCheck className="w-3 h-3 text-sky-400" />上级宽带口 · 锁定</span>
                  : mode === 'select' ? (isAssigned ? <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${curSel === 'trunk' ? 'bg-sky-500/20 border-sky-400/50 text-sky-200' : 'bg-emerald-500/20 border-emerald-400/50 text-emerald-200'}`}>{curSel === 'trunk' ? '透传口 (Trunk)' : proMode ? '接入口 (Access)' : '已划入此网'}</span>
                    : p.isMgmt ? <span className="text-[10px] font-medium text-amber-300">当前管理口 · 防断联</span>
                      : <span className="text-[10px] text-slate-400 truncate block">{ownedByOther ? `当前属: ${ownerSeg?.displayName || p.untaggedSegmentId}` : '点击划入此网'}</span>)
                    : <div className="flex flex-col gap-0.5"><span className={`text-[11px] font-medium truncate ${ownerSeg ? ownerTheme.text : 'text-slate-400'}`}>{ownerSeg ? ownerSeg.displayName : '未分配'}</span><div className="flex items-center gap-1 flex-wrap">{p.isMgmt && <span className="text-[10px] text-amber-300 font-medium">管理口🔒</span>}{proMode && p.taggedSegmentIds?.length ? <span className="text-[10px] font-mono text-sky-300">+Trunk({p.taggedSegmentIds.join(',')})</span> : null}</div></div>}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};

export const VlanSegmentCard: React.FC<{
  seg: VlanSegment; sideRouterIp?: string; proMode: boolean; privacyMask: boolean; busy: boolean; revealingSegId: string | null;
  onEdit: (seg: VlanSegment) => void; onDelete: (seg: VlanSegment) => void; onRevealWifiSecret: (seg: VlanSegment) => void;
}> = ({ seg, sideRouterIp = '', proMode, privacyMask, busy, revealingSegId, onEdit, onDelete, onRevealWifiSecret }) => {
  const theme = getSegmentTheme(seg.id, seg.preset), assignedPorts = Object.entries(seg.ports ?? {});
  return (
    <div className={`relative rounded-2xl border ${theme.border} bg-slate-900/60 overflow-hidden flex flex-col justify-between`}>
      <div className={`h-1 w-full ${theme.bar} opacity-80`} />
      <div className="p-4 space-y-3">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap"><span className={`w-2 h-2 rounded-full ${theme.dot} shrink-0`} /><h3 className="text-sm font-bold text-white truncate">{seg.displayName}</h3>{seg.isCallerMgmt && <Badge tone="warn"><Lock className="w-2.5 h-2.5" />当前管理会话</Badge>}</div>
            <div className="flex items-center gap-2 mt-1 text-[11px] font-mono text-slate-400 flex-wrap"><span>{maskVlanText(seg.cidr || seg.ipAddr, privacyMask)}</span>{proMode && seg.vlanId > 0 && <span>· VLAN {seg.vlanId}</span>}{proMode && seg.device && <span>· {seg.device}</span>}</div>
          </div>
          <Badge tone={seg.onlineClients > 0 ? 'ok' : 'neutral'}>{seg.onlineClients} 台在线</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {seg.proxyMode === 'side_router' ? <Badge tone="accent"><Share2 className="w-3 h-3 text-cyan-300" />旁路由分流{sideRouterIp ? ` · ${maskVlanText(sideRouterIp, privacyMask)}` : ''}</Badge>
            : seg.proxyMode === 'direct' ? <Badge tone="warn"><Zap className="w-3 h-3" />纯直连 · 绕过代理</Badge> : <Badge tone="accent"><Globe className="w-3 h-3" />跟随网关转发</Badge>}
          {seg.wireless?.enabled && seg.wireless.ssid && <Badge tone="neutral"><Wifi className="w-3 h-3 text-sky-400" />{maskVlanText(seg.wireless.ssid, privacyMask)}{seg.wireless.band === '5g' ? ' (5G)' : seg.wireless.band === '2g' ? ' (2.4G)' : ''}{seg.wireless.isolate ? ' · 隔离' : ''}</Badge>}
          {seg.dhcpDns?.length ? <Badge tone="accent">DNS: {maskVlanText(seg.dhcpDns.join(', '), privacyMask)}</Badge> : null}
          {assignedPorts.map(([pName, pMode]) => <span key={pName} className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono border border-slate-700/80 bg-slate-950/70 text-slate-300"><Cable className="w-2.5 h-2.5 text-slate-400" />{pName.toUpperCase()}{proMode && pMode === 'trunk' ? ' (Trunk)' : ''}</span>)}
        </div>
        {seg.relations?.length ? <div className="flex flex-wrap items-center gap-1.5 pt-1">{seg.relations.map((rel, idx) => <Badge key={idx} tone={rel.tone}>{rel.text}</Badge>)}</div> : null}
        {proMode && (
          <div className="pt-2 border-t border-slate-800/70 text-[11px] font-mono text-slate-400 flex flex-wrap gap-x-3 gap-y-1">
            <span>DHCP: .{seg.dhcpStart}~.{seg.dhcpStart + seg.dhcpLimit} ({seg.leaseTime})</span><span>IPv6: {seg.ipv6Mode || 'off'}</span>
            {seg.policy.trustedSourceIps?.length ? <span>放行主控: {maskVlanText(seg.policy.trustedSourceIps.join(', '), privacyMask)}</span> : null}
          </div>
        )}
      </div>
      <div className="px-4 py-2.5 border-t border-slate-800/70 bg-slate-950/40 flex items-center justify-between gap-2">
        <span className="text-[11px] text-slate-400">{seg.isPrimaryLan ? '默认兜底主网（不可删除）' : seg.managedBySingCtl ? '由 SingCtl 托管' : '现网识别（支持接管编辑）'}</span>
        <div className="flex items-center gap-1.5">
          {seg.isPrimaryLan && seg.wireless?.passwordConfigured && <Button size="xs" variant="secondary" disabled={busy} loading={revealingSegId === seg.id} icon={<KeyRound className="w-3 h-3" />} onClick={() => onRevealWifiSecret(seg)}>查看 Wi-Fi 密码</Button>}
          {!seg.isPrimaryLan && <Button size="xs" variant="secondary" disabled={busy} icon={<Settings2 className="w-3 h-3" />} onClick={() => onEdit(seg)}>配置</Button>}
          {!seg.isPrimaryLan && !seg.isCallerMgmt && <Button size="xs" variant="danger" disabled={busy} icon={<Trash2 className="w-3 h-3" />} onClick={() => onDelete(seg)}>删除</Button>}
        </div>
      </div>
    </div>
  );
};

const POLICY_TOGGLES: Array<{ key: keyof VlanSecurityPolicy; title: string; description: string }> = [
  { key: 'allowWan', title: '允许访问外网 (Internet)', description: '关闭后该网段将成为纯离线内网（适合防摄像头偷传云端）' },
  { key: 'blockRouterMgmt', title: '禁止访问路由器管理后台（推荐隔离网开启）', description: '拦截该网段访问路由器的网页后台、SSH 与 SingCtl 面板，防止设备被入侵后提权' },
  { key: 'blockUpstreamLan', title: '禁止访问家里主网、其他私网与 Tailscale 组网', description: '彻底拦截该网段探测上级主网（电脑 / NAS）、其他内网私网与 Tailscale 异地组网，仅保留正常上网能力' },
  { key: 'allowFromMainLan', title: '允许主网设备单向控制此网', description: '允许主网手机/电脑主动访问此网段设备（例如从主力网控制扫地机），但反向被禁止' },
  { key: 'allowMdns', title: '支持跨网设备发现 (AirPlay / 米家 / mDNS)', description: '放行局域网 UDP 5353 组播发现，方便手机自动找到智能设备' },
];

export const VlanDnsAndPolicyCard: React.FC<{
  resetKey: string; draft: VlanSaveSegmentRequest; sideRouterIp?: string; privacyMask: boolean; onChangeDraft: (next: VlanSaveSegmentRequest) => void;
}> = ({ resetKey, draft, sideRouterIp = '', privacyMask, onChangeDraft }) => {
  const savedDns = draft.dhcpDns ?? [];
  const [customDnsMode, setCustomDnsMode] = useState(savedDns.length > 0);
  const [dnsText, setDnsText] = useState(savedDns.join(', '));
  useEffect(() => { const init = draft.dhcpDns ?? []; setCustomDnsMode(init.length > 0); setDnsText(init.join(', ')); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [resetKey]);
  const setPolicy = (patch: Partial<VlanSecurityPolicy>) => onChangeDraft({ ...draft, policy: { ...draft.policy, ...patch } });
  const applyDnsPreset = (val: string) => { setCustomDnsMode(true); setDnsText(val); onChangeDraft({ ...draft, dhcpDns: parseDnsInput(val) }); };

  const proxyModes = [
    { key: 'follow', active: draft.proxyMode !== 'direct' && draft.proxyMode !== 'side_router', disabled: false, activeCls: 'border-emerald-500/65 bg-emerald-500/12', icon: <Globe className="w-3.5 h-3.5 text-emerald-400" />, title: '跟随本机网关', desc: '遵循主路由当前运行模式转发或审计。' },
    { key: 'side_router', active: draft.proxyMode === 'side_router', disabled: !sideRouterIp && draft.proxyMode !== 'side_router', activeCls: 'border-cyan-500/70 bg-cyan-500/15', icon: <Share2 className="w-3.5 h-3.5 text-cyan-400" />, title: '交由旁路由分流', desc: sideRouterIp ? `策略路由直转 ${maskVlanText(sideRouterIp, privacyMask)} 科学分流，并保持主网严格隔离。` : '需先在「网关模式」填写旁路由 IP。' },
    { key: 'direct', active: draft.proxyMode === 'direct', disabled: false, activeCls: 'border-amber-500/65 bg-amber-500/12', icon: <Zap className="w-3.5 h-3.5 text-amber-400" />, title: '纯直连 · 绕过代理', desc: '彻底不走代理与旁路由，直出 WAN，适合智能家居与访客。' },
  ] as const;

  return (
    <div className="rounded-2xl border border-slate-800/90 bg-slate-900/60 p-4 space-y-4">
      <h4 className="text-xs font-semibold text-white">3. 上网方式、DNS 下发与安全隔离</h4>
      <div className="space-y-1.5">
        <div className="text-[11px] text-slate-400">分流与透明代理联动策略</div>
        <div className="grid sm:grid-cols-3 gap-2.5">
          {proxyModes.map((m) => (
            <button key={m.key} type="button" disabled={m.disabled} onClick={() => onChangeDraft({ ...draft, proxyMode: m.key })}
              className={`rounded-xl border p-3 text-left transition-all ${m.disabled ? 'border-slate-800/70 bg-slate-950/40 opacity-55 cursor-not-allowed' : m.active ? `${m.activeCls} cursor-pointer` : 'border-slate-800 bg-slate-950/60 hover:border-slate-700 cursor-pointer'}`}>
              <div className="flex items-center gap-2 text-xs font-semibold text-white">{m.icon}{m.title}</div>
              <p className="text-[11px] text-slate-400 mt-1">{m.desc}</p>
            </button>
          ))}
        </div>
      </div>
      <div className="rounded-xl border border-slate-800/80 bg-slate-950/50 p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2"><div className="flex items-center gap-2"><Server className="w-3.5 h-3.5 text-sky-400 shrink-0" /><span className="text-xs font-medium text-white">Wi-Fi / 子网下发 DNS 服务器</span></div><span className="text-[11px] text-slate-400">DHCP Option 6 唯一指定</span></div>
        <div className="grid sm:grid-cols-2 gap-2">
          <button type="button" onClick={() => { setCustomDnsMode(false); setDnsText(''); onChangeDraft({ ...draft, dhcpDns: [] }); }} className={`rounded-xl border px-3 py-2 text-left text-xs transition-all cursor-pointer ${!customDnsMode ? 'border-emerald-500/65 bg-emerald-500/12 text-white' : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:border-slate-700 hover:text-slate-200'}`}>
            <div className="font-semibold">{draft.proxyMode === 'side_router' && sideRouterIp ? '自动下发旁路由 DNS（推荐协同）' : '跟随本子网网关（默认推荐）'}</div>
            <div className="text-[11px] opacity-80 mt-0.5">{draft.proxyMode === 'side_router' && sideRouterIp ? `保存时自动下发旁路由 ${maskVlanText(sideRouterIp, privacyMask)} 并放行 53 端口` : `下发 ${maskVlanText(draft.ipAddr || '子网网关', privacyMask)}，由本机就近解析`}</div>
          </button>
          <button type="button" onClick={() => setCustomDnsMode(true)} className={`rounded-xl border px-3 py-2 text-left text-xs transition-all cursor-pointer ${customDnsMode ? 'border-sky-500/65 bg-sky-500/12 text-white' : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:border-slate-700 hover:text-slate-200'}`}>
            <div className="font-semibold">自定义指定 DNS IP</div><div className="text-[11px] opacity-80 mt-0.5">独立指定旁路由 AdGuard Home 或公共 DNS</div>
          </button>
        </div>
        {customDnsMode && (
          <div className="space-y-2 pt-1">
            <input type="text" value={dnsText} onChange={(e) => { setDnsText(e.target.value); onChangeDraft({ ...draft, dhcpDns: parseDnsInput(e.target.value) }); }} placeholder="例如：192.168.1.2 或 223.5.5.5, 119.29.29.29（最多 4 个 IPv4）" className="w-full rounded-xl border border-slate-700/90 bg-slate-900/90 px-3 py-2 text-xs font-mono text-white focus:border-sky-500/70 focus:outline-none" />
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-slate-400">快捷填入：</span>
              {[['阿里 + 腾讯公共 DNS', '223.5.5.5, 119.29.29.29'], ['仅阿里 DNS (223.5.5.5)', '223.5.5.5']].map(([lbl, val]) => <button key={val} type="button" onClick={() => applyDnsPreset(val)} className="px-2 py-0.5 rounded-lg border border-slate-700 bg-slate-900 text-slate-300 hover:border-sky-500/50 hover:text-white transition-colors cursor-pointer">{lbl}</button>)}
            </div>
            <p className="text-[11px] text-sky-300/85 leading-relaxed">保存时会自动同步放行该子网去往指定 DNS 的跨网 53 端口，并豁免本机 dns_redirect / 透明代理 DNS 截胡，确保连上此 Wi-Fi 的设备 100% 唯一命中你指定的 DNS。</p>
          </div>
        )}
      </div>
      <div className="space-y-2">{POLICY_TOGGLES.map((t) => <ToggleRow key={t.key} title={t.title} description={t.description} checked={Boolean(draft.policy[t.key])} onChange={(v) => setPolicy({ [t.key]: v })} />)}</div>
    </div>
  );
};

export const VlanPreviewSummaryCard: React.FC<{ proMode: boolean; privacyMask: boolean; preview: VlanPreviewResult | null; previewLoading: boolean }> = ({
  proMode, privacyMask, preview, previewLoading,
}) => (
  <div className="rounded-2xl border border-slate-800/90 bg-slate-950/70 p-4 space-y-3">
    <div className="flex items-center justify-between gap-2">
      <div className="flex items-center gap-2 text-xs font-semibold text-white"><Shield className="w-3.5 h-3.5 text-emerald-400" />生效前变更核对</div>
      {previewLoading ? <Badge tone="neutral">实时校验中…</Badge> : preview?.valid ? <Badge tone="ok" dot>校验通过 · 可安全应用</Badge> : <Badge tone="danger" dot>存在冲突待修正</Badge>}
    </div>
    {preview?.errors?.length ? <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 space-y-1 text-xs text-rose-200">{preview.errors.map((m, i) => <div key={i} className="flex items-start gap-2"><AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" /><span>{maskVlanText(m, privacyMask)}</span></div>)}</div> : null}
    {preview?.warnings?.length ? <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 space-y-1 text-xs text-amber-200">{preview.warnings.map((m, i) => <div key={i} className="flex items-start gap-2"><AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" /><span>{maskVlanText(m, privacyMask)}</span></div>)}</div> : null}
    {preview?.plainSummary?.length ? <ul className="space-y-1.5 text-xs text-slate-200">{preview.plainSummary.map((l, i) => <li key={i} className="flex items-start gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" /><span>{maskVlanText(l, privacyMask)}</span></li>)}</ul> : null}
    {preview?.upstreamRouteHint && (
      <div className="rounded-xl border border-sky-500/30 bg-sky-500/8 p-3 space-y-1.5">
        <div className="flex items-center justify-between gap-2 text-[11px] text-sky-200">
          <span>若上级还有主软路由，需在其上添加回程静态路由：</span>
          <CopyButton text={preview.upstreamRouteHint} label="复制命令" toastMsg="已复制上级主路由回程路由命令" copyFn={copyPlainText} />
        </div>
        <code className="block text-[11px] font-mono text-sky-300 break-all">{maskVlanText(preview.upstreamRouteHint, privacyMask)}</code>
      </div>
    )}
    {proMode && preview?.uciCommands?.length ? (
      <details className="rounded-xl border border-slate-800 bg-slate-950/90 p-3">
        <summary className="text-[11px] font-mono text-slate-300 cursor-pointer flex items-center gap-1.5"><Terminal className="w-3.5 h-3.5 text-emerald-400" />查看底层 UCI 批量指令 ({preview.uciCommands.length} 条)</summary>
        <pre className="mt-2 max-h-48 overflow-auto text-[11px] font-mono text-emerald-300/90 leading-relaxed whitespace-pre-wrap break-all">{maskVlanText(preview.uciCommands.join('\n'), privacyMask)}</pre>
      </details>
    ) : null}
  </div>
);

const INPUT_CLS = 'w-full rounded-xl border border-slate-700/90 bg-slate-900/90 px-3 py-2 text-xs text-white focus:border-emerald-500/70 focus:outline-none';

export const VlanWirelessCard: React.FC<{
  hasRadios: boolean; isEdit: boolean; proMode: boolean; radios: VlanRadioInfo[]; wifi: VlanWirelessSpec;
  originalPassword?: string; loadingSecret?: boolean; onChange: (next: VlanWirelessSpec) => void;
}> = ({ hasRadios, isEdit, proMode, radios, wifi, originalPassword = '', loadingSecret = false, onChange }) => {
  const { success } = useToast();
  const [showPass, setShowPass] = useState(false);
  const [copiedMode, setCopiedMode] = useState<'none' | 'random' | 'copy'>('none');
  const copyTimerRef = useRef<number | null>(null);
  useEffect(() => () => { if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current); }, []);
  const flash = (mode: 'random' | 'copy') => {
    setCopiedMode(mode);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => { setCopiedMode('none'); copyTimerRef.current = null; }, 2000);
  };
  const highlightRandom = !isEdit && !wifi.password;
  const showReconnectWarn = isEdit && Boolean(wifi.passwordConfigured) && Boolean(wifi.password) && wifi.password !== originalPassword;

  return (
    <div className="rounded-xl border border-slate-800/80 bg-slate-950/50 p-3.5 space-y-3">
      <ToggleRow icon={<Wifi className="w-4 h-4 text-sky-400" />} title="开启专属 Wi-Fi"
        description={hasRadios ? '为该隔离网独立广播一个无线名称' : '当前设备未检测到无线网卡，仅支持有线网口分配'}
        checked={Boolean(wifi.enabled) && hasRadios} disabled={!hasRadios}
        onChange={(v) => onChange({ ...wifi, enabled: v, radio: wifi.radio || radios[0]?.name })} className="!p-0 !bg-transparent !border-0" />
      {hasRadios && wifi.enabled && (
        <div className="pt-2 border-t border-slate-800/70 space-y-3">
          <div className="grid sm:grid-cols-2 gap-3">
            <label className="space-y-1"><span className="text-[11px] text-slate-400">Wi-Fi 名称 (SSID)</span><input type="text" value={wifi.ssid || ''} onChange={(e) => onChange({ ...wifi, ssid: e.target.value })} placeholder="例如：Home-IoT" className={INPUT_CLS} /></label>
            <div className="space-y-1">
              <span className="block text-[11px] text-slate-400">连接密码{wifi.passwordConfigured ? (loadingSecret ? '（正在读取现网密码…）' : originalPassword ? '（已回显当前密码，可点右侧眼睛查看或复制，未修改不重连 Wi-Fi）' : '（留空保持原密码不变）') : '（至少 8 位）'}</span>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1 min-w-0">
                  <input type={showPass ? 'text' : 'password'} value={wifi.password || ''} onChange={(e) => onChange({ ...wifi, password: e.target.value })} placeholder={wifi.passwordConfigured ? (loadingSecret ? '正在读取当前密码…' : '已设置密码，留空不修改') : '输入或点右侧随机生成'} className={`${INPUT_CLS} pr-8 font-mono`} />
                  <button type="button" onClick={() => setShowPass((v) => !v)} aria-label="显示或隐藏密码" title={showPass ? '隐藏密码' : '显示明文'} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer">{showPass ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}</button>
                </div>
                <button type="button" onClick={() => { const pwd = generateReadableWifiPassword(); onChange({ ...wifi, password: pwd }); setShowPass(true); void copyPlainText(pwd).then(() => { flash('random'); success('已生成高强度随机 Wi-Fi 密码并复制到剪贴板'); }).catch(() => success('已生成高强度随机 Wi-Fi 密码')); }}
                  title="一键生成无混淆易读随机密码并复制（xxxx-xxxx-xxxx）"
                  className={`inline-flex items-center gap-1 px-2.5 py-2 rounded-xl border text-xs font-medium shrink-0 transition-colors cursor-pointer ${copiedMode === 'random' ? 'border-emerald-500/70 bg-emerald-500/20 text-emerald-200' : highlightRandom ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25' : 'border-slate-700/90 bg-slate-900/90 text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300'}`}>
                  {copiedMode === 'random' ? <><Check className="w-3.5 h-3.5 text-emerald-300" /><span>已复制</span></> : <><Dices className="w-3.5 h-3.5 text-emerald-400" /><span>随机</span></>}
                </button>
                <button type="button" disabled={!wifi.password} onClick={() => wifi.password && void copyPlainText(wifi.password).then(() => { flash('copy'); success('已复制 Wi-Fi 密码'); }).catch(() => {})} title="复制当前密码" aria-label="复制当前密码"
                  className="inline-flex items-center justify-center p-2 rounded-xl border border-slate-700/90 bg-slate-900/90 text-slate-300 hover:border-slate-600 hover:text-white disabled:opacity-35 disabled:cursor-not-allowed transition-colors cursor-pointer shrink-0">
                  {copiedMode === 'copy' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
              {highlightRandom && <p className="text-[11px] text-emerald-300/85">点「随机」一键生成高强度易读密码（不含 0/O/1/l 易混淆字符，自动复制）</p>}
              {showReconnectWarn && <div className="flex items-start gap-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200"><AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" /><span>修改密码后，原先连在该 Wi-Fi 下的设备需使用新密码重新连接</span></div>}
            </div>
          </div>
          <div className="grid sm:grid-cols-2 gap-3">
            <label className="space-y-1"><span className="text-[11px] text-slate-400">无线频段</span><select value={wifi.radio || radios[0]?.name || ''} onChange={(e) => onChange({ ...wifi, radio: e.target.value })} className={INPUT_CLS}>{radios.map((r) => <option key={r.name} value={r.name}>{r.bandLabel}{r.band === '2g' ? '（推荐老设备/智能家居）' : '（高速低延迟）'}{proMode ? ` · ${r.name}` : ''}</option>)}</select></label>
            <label className="space-y-1"><span className="text-[11px] text-slate-400">加密兼容模式</span><select value={wifi.encryption || 'psk2'} onChange={(e) => onChange({ ...wifi, encryption: e.target.value })} className={INPUT_CLS}><option value="psk2">老设备高兼容模式 (WPA2 · 适合智能家居)</option><option value="sae-mixed">高速安全模式 (WPA2/WPA3 混合)</option></select></label>
          </div>
          <ToggleRow title="同网段无线设备互不可见（防横向传染）" description="开启后，连上同一个 Wi-Fi 的扫地机/访客手机彼此无法互相扫描或通信" checked={Boolean(wifi.isolate)} onChange={(v) => onChange({ ...wifi, isolate: v })} />
        </div>
      )}
    </div>
  );
};

export const VlanWifiCredentialBanner: React.FC<{ credential: AppliedWifiCredential | null; privacyMask: boolean; onDismiss: () => void }> = ({
  credential, privacyMask, onDismiss,
}) => {
  if (!credential) return null;
  return (
    <div className="rounded-2xl border border-emerald-500/40 bg-gradient-to-r from-emerald-950/75 via-slate-900/90 to-sky-950/65 p-4 shadow-lg flex flex-col sm:flex-row sm:items-center justify-between gap-3">
      <div className="flex items-start gap-3 min-w-0">
        <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0"><KeyRound className="w-4 h-4 text-emerald-400" /></div>
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2"><span className="text-xs sm:text-sm font-semibold text-white">Wi-Fi 凭据速记卡 · {credential.segmentName}</span><Badge tone="ok">仅内存临时展示</Badge></div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono">
            <span className="text-slate-300">SSID: <strong className="text-sky-300">{maskVlanText(credential.ssid, privacyMask)}</strong></span>
            <span className="text-slate-300">密码: <strong className="text-emerald-300">{privacyMask ? '••••••••••••' : credential.password}</strong></span>
          </div>
          <p className="text-[11px] text-slate-400">该密码绝不落盘到浏览器缓存，刷新页面、10 分钟后或触发安全回滚时将自动销毁，请及时保存给配网设备。</p>
        </div>
      </div>
      <div className="flex items-center gap-2 shrink-0 flex-wrap">
        <CopyButton variant="primary" text={credential.password} label="复制密码" copiedLabel="已复制密码" toastMsg="已复制新 Wi-Fi 密码" copyFn={copyPlainText} />
        <CopyButton variant="secondary" text={`Wi-Fi 名称 (SSID): ${credential.ssid}\n连接密码: ${credential.password}`} label="复制 SSID + 密码" copiedLabel="已复制全部" toastMsg="已复制 Wi-Fi 名称与密码" copyFn={copyPlainText} />
        <button type="button" onClick={onDismiss} aria-label="关闭速记卡" title="关闭速记卡" className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/10 transition-colors cursor-pointer"><X className="w-3.5 h-3.5" /></button>
      </div>
    </div>
  );
};
