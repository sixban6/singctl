import React, { useState } from 'react';
import { Activity, AlertTriangle, Cpu, ExternalLink, Network, ShieldCheck, Smartphone, Zap } from 'lucide-react';
import {
  Badge, Button, ConfirmDialog, CopyButton, InfoBanner, OptionCardGrid, SaveFooterBar, SectionCard, ToggleRow,
} from '../../../ui';
import { maskFullIP, redactInlineSensitive } from '../../../lib/privacyMask';
import { copyPlainText } from '../../lib/leakProbes';
import { FlowOffloadStatusInfo, GatewayIPv6Mode, GatewayRoleMode, IPv6StatusInfo, SideRouterStatusInfo } from '../../types';

export const SideRouterDelegationCard: React.FC<{
  ipInput: string; savedSideRouterIP?: string; failover: boolean; hasChanges: boolean;
  isSelfLoop?: boolean; lanIP?: string; sideRouterStatus?: SideRouterStatusInfo | null; privacyMask?: boolean;
  onChangeIP: (val: string) => void; onChangeFailover: (checked: boolean) => void; onGoVlan?: () => void;
}> = ({ ipInput, savedSideRouterIP = '', failover, hasChanges, isSelfLoop = false, lanIP, sideRouterStatus, privacyMask = false, onChangeIP, onChangeFailover, onGoVlan }) => {
  const savedTrimmed = savedSideRouterIP.trim();
  return (
    <div className="rounded-xl bg-surface2/80 border border-subtle p-3.5 sm:p-4 space-y-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs sm:text-sm font-semibold text-primary">旁挂分流节点配置</span>
          {sideRouterStatus?.configured ? (
            <Badge tone={sideRouterStatus.online ? 'ok' : 'warn'} dot pulse={sideRouterStatus.online}>
              {sideRouterStatus.online ? `旁挂节点在线${sideRouterStatus.latencyMs ? ` · ${sideRouterStatus.latencyMs}ms` : ''}` : '旁挂节点暂不可达'}
            </Badge>
          ) : <Badge tone="neutral">待绑定旁挂节点</Badge>}
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {Boolean(savedTrimmed) && !privacyMask && (
            <a href={`http://${savedTrimmed}:8090`} target="_blank" rel="noopener noreferrer"
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-medium transition-colors">
              <span>打开旁挂分流面板</span><ExternalLink className="w-3 h-3" />
            </a>
          )}
          {onGoVlan && <Button size="xs" variant="secondary" icon={<Network className="w-3.5 h-3.5" />} onClick={onGoVlan}>按 Wi-Fi / VLAN 分配分流</Button>}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="rounded-xl bg-surface1/70 border border-subtle p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="side-router-ip-input" className="block text-xs font-semibold text-primary">旁挂路由局域网 IPv4 地址</label>
            {hasChanges ? <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35">待保存</span>
              : savedTrimmed ? <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/35">✓ 当前生效</span> : null}
          </div>
          <input id="side-router-ip-input" type={privacyMask ? 'password' : 'text'} readOnly={privacyMask} value={ipInput}
            onChange={(e) => onChangeIP(e.target.value)} placeholder={privacyMask ? '••••••••' : '例如 192.168.55.88（填写旁挂节点 IP）'}
            className="sc-input w-full h-10 sm:h-9 px-3 text-base sm:text-xs font-mono" />
          {isSelfLoop
            ? <p className="text-xs text-rose-400">旁挂路由 IP 不能等于本机地址 ({maskFullIP(lanIP, privacyMask)})！</p>
            : <p className="text-[11px] text-secondary leading-relaxed">保存后本机将自动停用 sing-box 释放内存，把需分流流量转交该旁挂节点；切回「独立路由」即恢复本机运行。</p>}
        </div>

        <div className="rounded-xl bg-surface1/70 border border-subtle p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-xs font-semibold text-primary flex items-center gap-1.5"><Activity className="w-3.5 h-3.5 text-emerald-400" />主旁连通性与 DHCP 状态</span>
            {sideRouterStatus?.configured && (
              <div className="flex items-center gap-1.5 text-[10px]">
                <Badge tone={sideRouterStatus.dnsReady ? 'ok' : 'neutral'}>DNS :53 {sideRouterStatus.dnsReady ? '✓' : '×'}</Badge>
                <Badge tone={sideRouterStatus.webuiReady ? 'ok' : 'neutral'}>面板 :8090 {sideRouterStatus.webuiReady ? '✓' : '×'}</Badge>
              </div>
            )}
          </div>
          <div className="text-xs text-secondary leading-relaxed">
            {sideRouterStatus?.lanDhcpHint
              ? <span>{sideRouterStatus.lanDhcpHint}（旁挂节点：<code className="font-mono text-primary">{maskFullIP(sideRouterStatus.ip, privacyMask)}</code>）</span>
              : <span>填写旁挂节点 IP 并保存后，系统将自动探测其 :53 / :8090 在线状态与主网 DHCP 接管模式。</span>}
          </div>
        </div>
      </div>

      <ToggleRow icon={<ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />}
        title="旁挂节点离线自动回退直连（防断网救生艇）"
        description="看门狗每 15 秒探测存活性：若旁挂节点重启或断线，自动暂挂策略路由让终端瞬间恢复主网直连上网；恢复后自动无感切回。"
        checked={failover} disabled={privacyMask} onChange={onChangeFailover} />
    </div>
  );
};

const SECONDARY_ROUTER_IPV6_CMD = `cp -a /etc/config/dhcp /etc/config/dhcp.bak && chmod 600 /etc/config/dhcp.bak && \\
uci set dhcp.@dnsmasq[0].dnsforwardmax=1024 && \\
for s in $(uci show dhcp | sed -n 's/^dhcp\\.\\([^.=]*\\)=dhcp$/\\1/p'); do
  [ "$s" = "wan" ] || [ "$s" = "wan6" ] && continue
  uci set "dhcp.$s.ra_dns=0"
  uci set "dhcp.$s.dns_service=0"
done && \\
uci commit dhcp && /etc/init.d/odhcpd reload && /etc/init.d/dnsmasq reload`;

const V6_LABELS: Record<string, string> = { cn_only: '智能双栈', full: '全量双栈', off: '纯 IPv4' };
const V6_OPTIONS: Array<{ key: GatewayIPv6Mode; title: string; tag: string; desc: string; sideDisabled?: boolean }> = [
  { key: 'off', title: '关闭 (仅 IPv4)', tag: '默认兼容', desc: '屏蔽并还原 AAAA 解析（ipv4_only），最稳妥但局域网设备不使用宽带 IPv6。' },
  { key: 'cn_only', title: '智能双栈 (国内 IPv6 + 海外 IPv4)', tag: '黄金推荐', desc: '国内直连与 PT 原生 IPv6+IPv4；海外域名 0ms 静音海外 AAAA/HTTPS、拦截 DoT/国内 DoH 与代理侧 ::/0，彻底免去节点无 IPv6 导致的卡顿/弹盾与泄漏。', sideDisabled: true },
  { key: 'full', title: '全量双栈 (国内外全部 IPv6)', tag: '节点需双栈', desc: '国内外域名均保留 A+AAAA 双栈解析。仅建议在自建/机场主力节点全部具备优质 IPv6 出站时启用。', sideDisabled: true },
];

export const GatewayIPv6Section: React.FC<{
  mode: GatewayRoleMode | null; v6Status?: IPv6StatusInfo; effectiveDisplayIPv6Mode: GatewayIPv6Mode | null;
  savedIPv6Mode?: GatewayIPv6Mode | null; ipv6Saving: boolean; busy: boolean; isSelfLoop: boolean; privacyMask: boolean;
  onSelectIPv6Mode: (next: GatewayIPv6Mode) => void; onResetIPv6?: () => void; onSaveIPv6: () => void;
}> = ({ mode, v6Status, effectiveDisplayIPv6Mode, savedIPv6Mode = null, ipv6Saving, busy, isSelfLoop, privacyMask, onSelectIPv6Mode, onResetIPv6, onSaveIPv6 }) => {
  const effectiveSavedV6: GatewayIPv6Mode | null = mode === 'side' ? 'off' : savedIPv6Mode ?? null;
  const hasChanges = Boolean(mode !== 'side' && effectiveDisplayIPv6Mode && effectiveSavedV6 && effectiveDisplayIPv6Mode !== effectiveSavedV6);
  const wanPublic = Boolean(v6Status?.wanHasGua || v6Status?.pdPrefix);
  const lanInherited = Boolean(v6Status?.lanGua || v6Status?.lanPrefixes?.length);
  const publicAvail = mode === 'side' ? Boolean(v6Status?.hasPublicIpv6 || wanPublic || lanInherited) : wanPublic;

  return (
    <SectionCard title="IPv6 智能双栈分流 (自动探测与配置)" icon={<Network className="w-4 h-4" />}
      subtitle="主路由开启时自动探测 WAN 前缀，一键托管 OpenWrt RA/DHCPv6、dnsmasq 放行与本地防 DNS 泄漏策略"
      actions={
        <Badge tone={effectiveDisplayIPv6Mode === 'cn_only' ? 'ok' : effectiveDisplayIPv6Mode === 'full' ? 'accent' : 'neutral'}>
          {effectiveDisplayIPv6Mode === null ? '读取策略中…' : effectiveDisplayIPv6Mode === 'cn_only' ? '当前：智能双栈 (推荐)' : `当前：${V6_LABELS[effectiveDisplayIPv6Mode] || '纯 IPv4'}`}
        </Badge>
      }>
      <div className="space-y-4">
        {v6Status && (
          <div className="rounded-xl border border-subtle bg-surface2/60 px-3.5 py-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <div className="flex items-center gap-1.5">
              <span className="text-muted">{mode === 'side' ? 'IPv6 接入:' : 'WAN IPv6:'}</span>
              <Badge tone={publicAvail ? 'ok' : 'warn'}>
                {publicAvail ? (v6Status.pdPrefix ? `已获公网 + PD ${maskFullIP(v6Status.pdPrefix, privacyMask)}` : mode === 'side' && !wanPublic && lanInherited ? '已获公网 IPv6 (继承上级路由)' : '已获公网地址') : '未检测到公网 IPv6'}
              </Badge>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-muted">LAN 前缀与 RA:</span>
              <span className="font-mono text-primary">{v6Status.lanPrefixes?.length ? (privacyMask ? '•••••••• (已遮挡)' : v6Status.lanPrefixes.join(', ')) : '未分配'}</span>
              {v6Status.isOpenWrt && <span className="text-[11px] text-secondary">(RA={v6Status.lanRaMode || 'off'}, DHCPv6={v6Status.lanDhcpv6Mode || 'off'})</span>}
            </div>
            {v6Status.isOpenWrt && <>
              <div className="flex items-center gap-1.5"><span className="text-muted">dnsmasq AAAA:</span><span className="font-mono text-primary">{v6Status.dnsmasqFilterAaaa === '1' ? '过滤关闭' : '正常解析'}</span></div>
              <div className="flex items-center gap-1.5"><span className="text-muted">IPv6 DNS 通告:</span><Badge tone={v6Status.raDnsAnnounce ? 'warn' : 'ok'}>{v6Status.raDnsAnnounce ? '仍在通告' : '已关闭(仅 IPv4 DNS)'}</Badge></div>
              <div className="flex items-center gap-1.5"><span className="text-muted">并发上限:</span><span className="font-mono text-primary">{v6Status.dnsmasqForwardMax || '默认(150)'}</span></div>
            </>}
          </div>
        )}

        {v6Status?.warnings?.length ? (
          <InfoBanner tone="warn" icon={<AlertTriangle className="w-3.5 h-3.5 text-amber-400" />}>
            {v6Status.warnings.map((w, i) => <div key={i}>{redactInlineSensitive(w, privacyMask)}</div>)}
          </InfoBanner>
        ) : null}

        <OptionCardGrid cols={3} selectedKey={effectiveDisplayIPv6Mode} savedKey={effectiveSavedV6} onSelect={onSelectIPv6Mode}
          options={V6_OPTIONS.map((o) => ({ ...o, disabled: Boolean(o.sideDisabled && mode === 'side') }))} />

        {mode !== 'side' && effectiveDisplayIPv6Mode && effectiveDisplayIPv6Mode !== 'off' && (
          <div className="rounded-xl border border-sky-500/35 bg-sky-500/10 px-3.5 py-3 space-y-2 text-xs text-sky-100">
            <div className="flex items-center gap-2 font-semibold text-sky-200"><Smartphone className="w-4 h-4 text-sky-400 shrink-0" /><span>开启 IPv6 必看：如何彻底关闭手机端 5G 蜂窝兜底泄漏</span></div>
            <p className="text-[11px] text-sky-100/90 leading-relaxed">当路由器对海外 AAAA/HTTPS 做静音（或遭遇高并发 DNS 探测）时，手机若开启 Wi-Fi/蜂窝智能切网且同时开着 5G 数据，系统会误判 Wi-Fi 无 IPv6 而直接经 5G 基站发出运营商 IPv6 DNS 查询，绕过家用路由器：</p>
            <ul className="space-y-1 text-[11px] text-sky-100/90 list-disc pl-4 leading-relaxed">
              <li><strong className="text-white">iPhone (iOS)</strong>：设置 → 无线局域网 (WLAN) 关闭 <strong className="text-white">「连接助理」</strong>（或蜂窝网络 → 无线局域网助理）。</li>
              <li><strong className="text-white">华为 / 鸿蒙</strong>：关闭 WLAN → 更多设置 → WLAN+ / 双通道加速。</li>
              <li><strong className="text-white">小米 / OPPO / vivo / 三星</strong>：关闭 WLAN 助理 → 自动切换移动数据 / 双通道加速。</li>
              <li><strong className="text-white">多级路由 &amp; 生效步骤</strong>：二级路由请同步调整 dnsforwardmax=1024 与 ra_dns=0 / dns_service=0；保存后<strong className="text-white">重连一次 Wi-Fi</strong> 复测。</li>
            </ul>
            <div className="rounded-lg border border-sky-400/20 bg-slate-950/75 p-2.5 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-sky-200/95">二级 OpenWrt / ImmortalWrt 无线路由一键加固命令（SSH 登录二级路由后直接粘贴执行）</span>
                <CopyButton text={SECONDARY_ROUTER_IPV6_CMD} label="复制命令" toastMsg="已复制二级路由一键加固命令" copyFn={copyPlainText} />
              </div>
              <pre className="overflow-x-auto text-[11px] font-mono text-sky-100/95 leading-relaxed select-all whitespace-pre">{SECONDARY_ROUTER_IPV6_CMD}</pre>
            </div>
          </div>
        )}

        <SaveFooterBar hasChanges={hasChanges} saving={ipv6Saving}
          disabled={busy || !mode || effectiveDisplayIPv6Mode === null || isSelfLoop || privacyMask}
          title={privacyMask ? '隐私完全遮挡开启期间已锁定修改' : undefined}
          statusNode={mode === 'side' ? '当前选择旁挂路由：本机可通过 LAN 口继承上级路由 IPv6；IPv6 透明代理自动保持关闭，避免主路由 RA 绕过造成泄漏。'
            : hasChanges ? '已选择新的 IPv6 策略，点击右侧按钮并按 OpenWrt/sing-box 自动热重载。' : '当前 IPv6 策略已同步至 OpenWrt RA/DHCPv6、dnsmasq 与 sing-box。'}
          saveLabel={ipv6Saving ? '正在配置 IPv6…' : mode === 'side' ? '旁挂路由已锁定纯 IPv4' : effectiveDisplayIPv6Mode === null ? '读取策略中…' : hasChanges ? `切换并配置为「${V6_LABELS[effectiveDisplayIPv6Mode] || '纯 IPv4'}」` : `当前已生效：${V6_LABELS[effectiveDisplayIPv6Mode] || '纯 IPv4'}`}
          onReset={onResetIPv6} onSave={onSaveIPv6} />
      </div>
    </SectionCard>
  );
};

const OFFLOAD_OPTIONS = [
  { key: false, title: '关闭流量卸载（纯净分流模式）', tag: '分流推荐', desc: '确保所有新连接完整经过透明代理、策略路由表与旁路由跨网段分流，彻底消除规则绕行、断流及回程丢包；再次开启可在线热恢复。' },
  { key: true, title: '开启流量卸载（NAT 加速模式）', tag: '纯直连适用', desc: '恢复并启用本机软/硬件 NAT 快速转发以降低高带宽 CPU 占用（支持新建连接在线热恢复，无需重启路由）；仅推荐无透明分流的纯直连路由。' },
];

export const GatewayFlowOffloadSection: React.FC<{
  flowStatus?: FlowOffloadStatusInfo; hasConflictRisk: boolean; saving: boolean; busy: boolean;
  privacyMask: boolean; rebootNotice?: string | null; onApply: (enable: boolean) => Promise<boolean>;
}> = ({ flowStatus, hasConflictRisk, saving, busy, privacyMask, rebootNotice, onApply }) => {
  const [pendingToggle, setPendingToggle] = useState<boolean | null>(null);
  const [confirmEnableOpen, setConfirmEnableOpen] = useState(false);

  if (flowStatus && !flowStatus.supported && !flowStatus.enabled) {
    return (
      <SectionCard title="软硬件流量卸载控制" icon={<Zap className="w-4 h-4" />}
        subtitle="控制系统级 NAT 快速转发（Flow Offloading / HNAT / SFE），避免流量绕过透明代理与分流链路"
        actions={<Badge tone="ok" dot>当前生效：原生纯净转发</Badge>}>
        <div className="flex items-center gap-2 text-xs text-secondary">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>当前宿主机未启用 OpenWrt / 固件流量卸载，连接转发路径纯净，无需额外操作。</span>
        </div>
      </SectionCard>
    );
  }

  const savedEnabled = flowStatus ? flowStatus.enabled : null;
  const effectiveSelected = pendingToggle !== null ? pendingToggle : savedEnabled;
  const hasChanges = pendingToggle !== null && savedEnabled !== null && pendingToggle !== savedEnabled;
  const executeApply = async (enable: boolean) => { if (await onApply(enable)) setPendingToggle(null); };
  const handleClickSave = () => {
    if (!hasChanges || effectiveSelected === null || privacyMask) return;
    if (effectiveSelected && hasConflictRisk) return setConfirmEnableOpen(true);
    void executeApply(effectiveSelected);
  };

  const hwBadge = !flowStatus ? '' : flowStatus.hnatActive ? 'MediaTek HNAT 运行中' : flowStatus.sfeActive ? 'SFE 快捷转发运行中'
    : flowStatus.turboaccFastpath && flowStatus.turboaccFastpath !== 'none' && flowStatus.turboaccFastpath !== '0' ? `${flowStatus.turboaccFastpath} 配置开启` : '已停用（保留原参数记忆）';
  const engineKind = flowStatus?.hnatSupported || flowStatus?.hnatActive ? 'TurboACC 与 MediaTek HNAT'
    : flowStatus?.sfeActive || flowStatus?.turboaccFastpath === 'fast_classifier' || flowStatus?.turboaccFastpath === 'shortcut_fe_cm' ? 'TurboACC 与 SFE 快捷转发' : '固件网络加速';

  return (
    <>
      <SectionCard title="软硬件流量卸载控制" icon={<Zap className="w-4 h-4" />}
        subtitle={`统一管理 OpenWrt 防火墙软/硬件卸载、${engineKind}；支持在线热关闭与 1:1 热恢复，无需重启路由器`}
        actions={
          <Badge tone={!flowStatus ? 'neutral' : !savedEnabled ? 'ok' : hasConflictRisk ? 'warn' : 'accent'} dot={Boolean(flowStatus)}>
            {!flowStatus ? '读取加速状态中…' : !savedEnabled ? '当前生效：已关闭（转发路径纯净）' : hasConflictRisk ? '当前生效：已开启（存在绕行风险）' : '当前生效：已开启加速'}
          </Badge>
        }>
        <div className="space-y-4">
          {flowStatus && savedEnabled && hasConflictRisk && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />}>
              检测到当前设备运行在透明代理、行为审计或旁路由协同分流模式，但系统仍开启着 <strong className="text-amber-100">{flowStatus.activeEngines?.length ? flowStatus.activeEngines.join(' / ') : '软硬件流量卸载'}</strong>。建议下方切换为「关闭流量卸载」并保存生效，以防部分连接绕过规则或异常断流。
            </InfoBanner>
          )}
          {rebootNotice && <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />}>{rebootNotice}</InfoBanner>}

          {flowStatus && (
            <div className="rounded-xl border border-subtle bg-surface2/60 px-3.5 py-2.5 space-y-2 text-xs">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                <div className="flex items-center gap-1.5"><span className="text-muted">UCI 软件卸载:</span><Badge tone={flowStatus.uciSoftware ? 'warn' : 'ok'}>{flowStatus.uciSoftware ? '已开启' : '已关闭'}</Badge></div>
                <div className="flex items-center gap-1.5"><span className="text-muted">UCI 硬件卸载:</span><Badge tone={flowStatus.uciHardware ? 'warn' : 'ok'}>{flowStatus.uciHardware ? '已开启' : '已关闭'}</Badge></div>
                {(flowStatus.turboaccPresent || flowStatus.hnatSupported || flowStatus.hnatActive || flowStatus.sfeActive) && (
                  <div className="flex items-center gap-1.5"><span className="text-muted">固件硬件加速:</span><Badge tone={flowStatus.hnatActive || flowStatus.sfeActive ? 'warn' : 'ok'}>{hwBadge}</Badge></div>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-secondary">
                <Cpu className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>关闭时仅摘除数据包绕行加速钩子，不触碰无线驱动；{flowStatus.preservedFeatures?.length ? `自动保留已启用的 ${flowStatus.preservedFeatures.join('、')}。` : '如原配置包含 TCP BBR / FullCone NAT 将自动保留。'}</span>
              </div>
            </div>
          )}

          <OptionCardGrid cols={2} options={OFFLOAD_OPTIONS} selectedKey={effectiveSelected} savedKey={savedEnabled} disabled={saving}
            onSelect={(k) => savedEnabled !== null && setPendingToggle(k === savedEnabled ? null : k)} />

          <SaveFooterBar hasChanges={hasChanges} saving={saving} disabled={busy || savedEnabled === null || privacyMask}
            title={privacyMask ? '隐私完全遮挡开启期间已锁定修改，避免误改网络配置' : undefined}
            statusNode={hasChanges ? (effectiveSelected ? '即将恢复并开启流量卸载（热重载防火墙后对新连接立即生效，老长连接重连后进入加速）。' : '即将在线热关闭软/硬件流量卸载，原加速配置将保存 0600 快照以便随时恢复。') : '支持随时在线热切换且无需重启路由器，不会修改 singctl 旁路与 DNS 防环规则。'}
            saveLabel={saving ? '正在应用流量卸载策略…' : savedEnabled === null ? '读取状态中…' : hasChanges ? (effectiveSelected ? '开启流量卸载并立即生效' : '关闭流量卸载并立即生效') : (savedEnabled ? '当前已生效：已开启流量卸载' : '当前已生效：已关闭流量卸载')}
            onReset={() => setPendingToggle(null)} onSave={handleClickSave} />
        </div>
      </SectionCard>

      <ConfirmDialog open={confirmEnableOpen} title="确认重新开启软硬件流量卸载？"
        description={<div className="space-y-2 text-xs leading-relaxed"><p>当前路由器处于透明代理、审计或旁路由分流场景。</p><p className="text-amber-300">开启流表/硬件卸载后，部分已建立的连接可能直接走硬件快转从而绕过分流与审计；新建连接立即热生效，如需纯净分流可随时再次一键关闭（无需重启）。</p></div>}
        confirmText="确认开启流量卸载" cancelText="取消" danger loading={saving}
        onConfirm={() => { setConfirmEnableOpen(false); void executeApply(true); }} onCancel={() => setConfirmEnableOpen(false)} />
    </>
  );
};
