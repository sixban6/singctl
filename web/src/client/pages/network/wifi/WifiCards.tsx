import React, { useState } from 'react';
import { ChevronDown, ChevronUp, Laptop, Layers, Radar, Radio, Shield, Signal, Sliders, Sparkles, Wifi, WifiOff } from 'lucide-react';
import { Badge, Button, DataColumn, DataTable, SectionCard } from '../../../../ui';
import { maskFullIP, maskSensitiveText } from '../../../../lib/privacyMask';
import { WifiChannelStat, WifiClientInfo, WifiRadioInfo, WifiRadioPatch, WifiSSIDInfo, WifiScanResult } from '../../../types';

const CHANNELS_2G = ['auto', '1', '6', '11', '2', '3', '4', '5', '7', '8', '9', '10', '12', '13'];
const CHANNELS_5G = ['auto', '36', '40', '44', '48', '149', '153', '157', '161', '165', '52', '56', '60', '64'];
const MINI_SEL_CLS = 'w-full rounded-lg bg-slate-900/90 border border-white/15 px-2.5 py-1.5 text-xs text-primary font-mono';

export const WifiRadioCards: React.FC<{
  radios: WifiRadioInfo[]; ssids: WifiSSIDInfo[]; statsScope?: string; busy: boolean;
  recommended2gCh?: number; recommended5gCh?: number;
  onDualBandMerge: (sourceSection: string, ssid: string) => void; onTuneRadio: (patch: WifiRadioPatch) => void;
}> = ({ radios, ssids, statsScope, busy, recommended2gCh, recommended5gCh, onDualBandMerge, onTuneRadio }) => {
  const [expandedDev, setExpandedDev] = useState<string | null>(null);
  const [drafts, setDrafts] = useState<Record<string, WifiRadioPatch>>({});

  const openEditor = (r: WifiRadioInfo) => {
    if (expandedDev === r.device) return setExpandedDev(null);
    const devSSIDs = ssids.filter((s) => s.device === r.device && !s.isolate);
    setDrafts((p) => ({
      ...p,
      [r.device]: { device: r.device, disabled: r.disabled, channel: r.channel || 'auto', htmode: r.htmode || (r.band === '5g' ? 'HE80' : 'HE20'), txPowerPct: r.txPowerPct || 100, ieee80211k: devSSIDs.some((s) => s.ieee80211k) },
    }));
    setExpandedDev(r.device);
  };
  const updateDraft = (dev: string, patch: Partial<WifiRadioPatch>) =>
    setDrafts((p) => ({ ...p, [dev]: { ...(p[dev] || { device: dev }), ...patch } }));

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {radios.map((r) => {
        const is5G = r.band === '5g', devSSIDs = ssids.filter((s) => s.device === r.device);
        const recCh = is5G ? recommended5gCh : recommended2gCh, isEditing = expandedDev === r.device, draft = drafts[r.device];
        const chOptions = is5G ? CHANNELS_5G : CHANNELS_2G;
        const modeOptions = r.supportedModes?.length ? r.supportedModes : is5G ? ['HE20', 'HE40', 'HE80', 'HE160'] : ['HE20', 'HE40'];
        return (
          <SectionCard key={r.device}
            title={<span className="flex items-center gap-2">{r.disabled ? <WifiOff className="w-4 h-4 text-rose-400" /> : <Wifi className={`w-4 h-4 ${is5G ? 'text-sky-400' : 'text-emerald-400'}`} />}<span>{is5G ? '5 GHz 高速频段' : '2.4 GHz 覆盖频段'}</span><Badge tone={r.disabled ? 'danger' : is5G ? 'accent' : 'ok'}>{r.disabled ? '已关闭' : r.htmode}</Badge></span>}
            subtitle={`${r.device}${r.hardware ? ` · ${r.hardware}` : ''} · 驱动 ${r.driver}`}
            actions={<Button size="xs" variant="secondary" disabled={busy} icon={isEditing ? <ChevronUp className="w-3.5 h-3.5" /> : <Sliders className="w-3.5 h-3.5" />} onClick={() => openEditor(r)}>{isEditing ? '收起微调' : '高级微调'}</Button>}>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs mb-4">
              <div className="rounded-xl bg-white/[0.03] border border-white/10 p-2.5"><div className="text-secondary text-[11px]">当前信道</div><div className="mt-1 font-mono font-semibold text-primary flex items-center gap-1.5 flex-wrap"><span>{r.disabled ? '-' : r.currentChannel || r.channel}</span>{r.overlappingChannel && <Badge tone="danger">重叠</Badge>}{r.dfsChannel && <Badge tone="warn">DFS</Badge>}{!r.disabled && !r.overlappingChannel && !r.dfsChannel && <Badge tone="ok">正交</Badge>}</div></div>
              <div className="rounded-xl bg-white/[0.03] border border-white/10 p-2.5"><div className="text-secondary text-[11px]">理论速率</div><div className="mt-1 font-mono font-semibold text-primary">{r.disabled || !r.bitRateMbps ? '-' : `${Math.round(r.bitRateMbps)} Mbps`}</div></div>
              <div className="rounded-xl bg-white/[0.03] border border-white/10 p-2.5"><div className="text-secondary text-[11px]">发射功率</div><div className="mt-1 font-mono font-semibold text-primary">{r.disabled ? '-' : r.txPowerDbm ? `${r.txPowerDbm} dBm` : `${r.txPowerPct}%`}</div></div>
              <div className="rounded-xl bg-white/[0.03] border border-white/10 p-2.5" title={`收包 ${r.rxPackets.toLocaleString()} / 发包 ${(r.txPackets ?? 0).toLocaleString()}；真实丢包 ${(r.rxDropped ?? 0) + (r.txDropped ?? 0)}；空口 PHY 错帧 ${r.rxErrors.toLocaleString()} (${r.rxErrorRatePct.toFixed(1)}%)`}>
                <div className="text-secondary text-[11px]">在线 / {statsScope && statsScope !== 'boot' ? '实测丢包' : '丢包率'}</div>
                <div className="mt-1 font-mono font-semibold flex items-center gap-1.5 flex-wrap"><span className="text-primary">{r.clientCount} 台</span><span className={(r.packetLossRatePct ?? 0) >= 1 ? 'text-amber-300' : 'text-emerald-300'}>{(r.packetLossRatePct ?? 0).toFixed(2)}%</span></div>
                <div className="text-[10px] font-mono text-secondary mt-0.5">空口错帧 {r.rxErrorRatePct.toFixed(1)}%</div>
              </div>
            </div>
            <div className="space-y-2">
              <div className="text-[11px] uppercase tracking-wider text-secondary flex items-center gap-1.5"><Radio className="w-3 h-3" /><span>挂载热点 ({devSSIDs.length})</span></div>
              {!devSSIDs.length ? <div className="text-xs text-secondary py-2">该射频下暂无 AP 热点。</div> : devSSIDs.map((s) => (
                <div key={s.section} className="rounded-xl border border-white/10 bg-white/[0.02] px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5 text-xs font-medium text-primary">
                      <span>{s.ssid || s.section}</span>
                      {s.disabled ? <Badge tone="neutral">已禁用</Badge> : s.dualBandPaired ? <Badge tone="ok">双频合一</Badge> : null}
                      {s.isolate && <Badge tone="neutral">隔离</Badge>}
                      {s.ieee80211k && <Badge tone="accent">802.11k</Badge>}
                    </div>
                    <div className="text-[11px] text-secondary font-mono flex flex-wrap items-center gap-2">
                      <span>接口: {s.ifname || '-'}</span><span>网桥: {s.bridge || s.network}</span>
                      <span className="inline-flex items-center gap-1"><Shield className="w-3 h-3" />{s.encryption || 'none'}</span><span>在线: {s.clientCount}</span>
                    </div>
                  </div>
                  {s.canUpgradeDualBand && <Button size="xs" variant="primary" disabled={busy} icon={<Layers className="w-3 h-3" />} onClick={() => onDualBandMerge(s.section, s.ssid)}>一键升级双频合一</Button>}
                </div>
              ))}
            </div>
            {isEditing && draft && (
              <div className="mt-4 pt-4 border-t border-white/10 space-y-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-primary flex items-center gap-1.5"><Sparkles className="w-3.5 h-3.5 text-sky-400" />射频参数微调（修改将触发防失联自动回滚保护）</span>
                  {recCh ? <button type="button" onClick={() => updateDraft(r.device, { channel: String(recCh), htmode: is5G ? 'HE80' : 'HE20', disabled: false })} className="text-[11px] text-sky-300 hover:text-sky-200 underline cursor-pointer">填入推荐信道 {recCh}</button> : null}
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                  <label className="space-y-1"><span className="text-secondary text-[11px]">射频状态</span><select value={draft.disabled ? '1' : '0'} onChange={(e) => updateDraft(r.device, { disabled: e.target.value === '1' })} className={MINI_SEL_CLS}><option value="0">开启</option><option value="1">关闭</option></select></label>
                  <label className="space-y-1"><span className="text-secondary text-[11px]">无线信道</span><select value={draft.channel || 'auto'} onChange={(e) => updateDraft(r.device, { channel: e.target.value })} className={MINI_SEL_CLS}>{chOptions.map((c) => { const n = Number(c); const sfx = c === 'auto' ? ' (自动)' : recCh && n === recCh ? ' ★推荐' : is5G && n >= 52 && n <= 144 ? ' (DFS)' : !is5G && (n === 1 || n === 6 || n === 11) ? ' (正交)' : ''; return <option key={c} value={c}>{c}{sfx}</option>; })}</select></label>
                  <label className="space-y-1"><span className="text-secondary text-[11px]">频道频宽</span><select value={draft.htmode || 'HE20'} onChange={(e) => updateDraft(r.device, { htmode: e.target.value })} className={MINI_SEL_CLS}>{modeOptions.map((m) => <option key={m} value={m}>{m}</option>)}</select></label>
                  <label className="space-y-1"><span className="text-secondary text-[11px]">发射功率</span><select value={String(draft.txPowerPct || 100)} onChange={(e) => updateDraft(r.device, { txPowerPct: Number(e.target.value) })} className={MINI_SEL_CLS}>{[100, 80, 60, 40, 25].map((p) => <option key={p} value={p}>{p}%</option>)}</select></label>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <label className="inline-flex items-center gap-2 text-xs text-secondary cursor-pointer"><input type="checkbox" checked={Boolean(draft.ieee80211k)} onChange={(e) => updateDraft(r.device, { ieee80211k: e.target.checked })} className="rounded border-white/20 bg-slate-900 text-sky-500" /><span>启用 802.11k 邻居报告（加速手机切 5G）</span></label>
                  <div className="flex items-center gap-2"><Button size="xs" variant="secondary" onClick={() => setExpandedDev(null)}>取消</Button><Button size="xs" variant="primary" disabled={busy} icon={<ChevronDown className="w-3 h-3 -rotate-90" />} onClick={() => onTuneRadio(draft)}>预览并安全应用</Button></div>
                </div>
              </div>
            )}
          </SectionCard>
        );
      })}
    </div>
  );
};

const ChannelBars: React.FC<{ title: string; items: WifiChannelStat[] }> = ({ title, items }) => {
  const maxScore = Math.max(25, ...items.map((x) => x.score));
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-xs"><span className="font-medium text-primary">{title}</span><span className="text-[11px] text-secondary">柱越低越干净 · 已脱敏仅统计拥堵度</span></div>
      <div className="grid grid-cols-6 sm:grid-cols-13 gap-1.5 items-end pt-3 pb-1 px-2 rounded-xl bg-white/[0.02] border border-white/10 min-h-[126px]">
        {items.map((c) => {
          const pct = Math.max(8, Math.min(100, Math.round((c.score / maxScore) * 100)));
          const barColor = c.recommended ? 'bg-emerald-400/90' : c.level === 'busy' ? 'bg-rose-400/80' : c.level === 'moderate' ? 'bg-amber-400/80' : 'bg-sky-400/75';
          return (
            <div key={`${c.band}-${c.channel}`} title={`信道 ${c.channel}: ${c.apCount} 个邻居 AP${c.strongestDbm ? `，最强 ${c.strongestDbm} dBm` : ''}${c.dfs ? ' (DFS 雷达信道)' : ''}`} className="flex flex-col items-center gap-1">
              <div className="text-[10px] font-mono text-secondary h-3.5 leading-none">{c.apCount > 0 ? c.apCount : ''}</div>
              <div className="w-full h-16 flex items-end justify-center"><div className={`w-full max-w-[20px] rounded-t-md transition-all ${barColor} ${c.current ? 'ring-2 ring-white/80' : ''}`} style={{ height: `${pct}%` }} /></div>
              <div className={`text-[10px] font-mono leading-none ${c.recommended ? 'text-emerald-300 font-bold' : c.current ? 'text-white font-semibold' : c.nonOverlapping ? 'text-primary' : 'text-secondary/70'}`}>{c.channel}</div>
              <div className="h-3 text-[9px] leading-none">{c.recommended ? <span className="text-emerald-300">推荐</span> : c.current ? <span className="text-sky-300">当前</span> : c.dfs ? <span className="text-amber-400/80">DFS</span> : null}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const WifiChannelChart: React.FC<{
  scan: WifiScanResult | null; scanning: boolean; busy: boolean; onScan: () => void; onApplyRecommended: (ch2g?: number, ch5g?: number) => void;
}> = ({ scan, scanning, busy, onScan, onApplyRecommended }) => (
  <SectionCard
    title={<span className="flex items-center gap-2"><Radar className="w-4 h-4 text-sky-400" /><span>周边信道干扰分析</span>{scan?.recommended2gChannel ? <Badge tone="ok">2.4G 推荐信道 {scan.recommended2gChannel}</Badge> : null}{scan?.recommended5gChannel ? <Badge tone="accent">5G 推荐信道 {scan.recommended5gChannel}</Badge> : null}</span>}
    subtitle="按需触发扫描（绝不在页面加载时自动扫描导致 Wi-Fi 瞬断），严格脱敏不显示邻居热点名与 MAC"
    actions={
      <div className="flex flex-wrap items-center gap-2">
        <Button size="xs" variant="secondary" loading={scanning} disabled={busy} icon={<Radar className="w-3.5 h-3.5" />} onClick={onScan}>{scan ? '重新扫描' : '扫描周边信道'}</Button>
        {scan && (scan.recommended2gChannel || scan.recommended5gChannel) && <Button size="xs" variant="primary" disabled={busy || scanning} icon={<Sparkles className="w-3.5 h-3.5" />} onClick={() => onApplyRecommended(scan.recommended2gChannel, scan.recommended5gChannel)}>一键应用推荐信道</Button>}
      </div>
    }>
    {!scan ? (
      <div className="rounded-xl border border-dashed border-white/15 bg-white/[0.02] p-5 text-center space-y-2">
        <div className="text-xs text-primary font-medium">尚未执行周边信道干扰扫描</div>
        <p className="text-[11px] text-secondary max-w-xl mx-auto">点击右上角「扫描周边信道」约 2 秒即可分析周边 2.4G（1–13）与 5G 信道拥堵度，自动推荐底噪最低的非重叠与非 DFS 信道。</p>
      </div>
    ) : (
      <div className="space-y-4">
        {(scan.channels2g?.length ?? 0) > 0 && <ChannelBars title="2.4 GHz 频段（仅 1 / 6 / 11 正交无重叠）" items={scan.channels2g} />}
        {(scan.channels5g?.length ?? 0) > 0 && <ChannelBars title="5 GHz 频段（优先非 DFS 高功率信道）" items={scan.channels5g} />}
        {scan.warnings?.length ? <div className="text-[11px] text-amber-300/90 space-y-0.5">{scan.warnings.map((w, i) => <div key={i}>• {w}</div>)}</div> : null}
      </div>
    )}
  </SectionCard>
);

export const WifiClientsAndChassis: React.FC<{ clients: WifiClientInfo[]; privacyMask: boolean }> = ({ clients: rawClients, privacyMask }) => {
  const clients = rawClients ?? [], sorted = [...clients].sort((a, b) => (a.band !== b.band ? (a.band === '5g' ? -1 : 1) : b.signalDbm - a.signalDbm));
  const count5g = clients.filter((c) => c.band === '5g').length;
  const columns: DataColumn<WifiClientInfo>[] = [
    { key: 'dev', header: '设备 / IP', render: (c) => <><div className="font-medium text-primary">{privacyMask ? '已遮挡设备' : c.hostname || c.mac}</div><div className="text-[11px] font-mono text-secondary">{maskFullIP(c.ip, privacyMask)} · {maskSensitiveText(c.mac, privacyMask, '••:••:••:••:••:••')}</div></> },
    { key: 'ssid', header: '热点 / 频段', render: (c) => <><div className="flex items-center gap-1.5"><Badge tone={c.band === '5g' ? 'accent' : 'neutral'}>{c.band === '5g' ? '5G' : '2.4G'}</Badge><span className="text-primary">{c.ssid}</span></div><div className="text-[11px] text-secondary font-mono">{c.ifname}{c.bandwidthMhz ? ` · ${c.bandwidthMhz}MHz` : ''}</div></> },
    { key: 'sig', header: '信号强度', className: 'font-mono', render: (c) => <span className={`inline-flex items-center gap-1 ${c.signalDbm >= -68 ? 'text-emerald-300' : c.signalDbm >= -80 ? 'text-sky-300' : 'text-amber-300'}`}><Signal className="w-3.5 h-3.5" />{c.signalDbm} dBm</span> },
    { key: 'rate', header: '协商速率 (RX / TX)', className: 'font-mono text-primary', render: (c) => `${Math.round(c.rxMbps)} / ${Math.round(c.txMbps)} Mbps` },
    { key: 'status', header: '状态', render: (c) => (c.weakSignal ? <Badge tone="warn">弱信号/低速</Badge> : <Badge tone="ok">良好</Badge>) },
  ];
  return (
    <SectionCard title={<span className="flex items-center gap-2"><Laptop className="w-4 h-4 text-emerald-400" /><span>在线无线终端 ({clients.length})</span><Badge tone="accent">5G: {count5g}</Badge><Badge tone="neutral">2.4G: {clients.length - count5g}</Badge></span>}
      subtitle="实时查看各终端所在频段、信号强度与协商速率，快速识别拖慢整网的弱信号低速设备">
      <DataTable columns={columns} rows={sorted} rowKey={(c) => `${c.ifname}-${c.mac}`} compact emptyText="当前暂无在线无线客户端。" />
    </SectionCard>
  );
};
