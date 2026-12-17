import React from 'react';
import { Ban, CheckCircle2, Split, XCircle, Zap } from 'lucide-react';
import { KeyValueGrid, SlideDrawer, formatBytes } from '../../../ui';
import type { GeoInfo, HostSocketItem, ProxyConnectionItem } from '../../types';

export type InspectedConnection =
  | { kind: 'proxy'; item: ProxyConnectionItem }
  | { kind: 'host'; item: HostSocketItem }
  | null;

export const ConnectionDetailDrawer: React.FC<{
  target: InspectedConnection;
  geoMap: Record<string, GeoInfo>;
  onClose: () => void;
  onCloseProxy: (id: string) => void;
  onQuickWarpSwitch: (domain: string, outbound: string) => void;
  onKillSocket: (sock: HostSocketItem) => void;
  onBanSocket: (sock: HostSocketItem) => void;
  onWhitelistPeer: (ip: string) => void;
}> = ({
  target, geoMap, onClose, onCloseProxy, onQuickWarpSwitch, onKillSocket, onBanSocket, onWhitelistPeer,
}) => {
  if (!target) return null;

  if (target.kind === 'proxy') {
    const p = target.item;
    const isWarp = p.outbound.toUpperCase() === 'WARP';
    return (
      <SlideDrawer
        open
        onClose={onClose}
        title={p.host || p.target || p.destIp}
        subtitle={`代理隧道 ID: ${p.id}`}
        footer={
          <div className="flex flex-wrap items-center justify-end gap-2">
            {p.rootDomain && !p.isIp && (
              <button type="button" onClick={() => { onQuickWarpSwitch(p.rootDomain, p.outbound); onClose(); }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-amber-500/15 border border-amber-500/30 text-xs text-amber-200">
                <Split className="w-3.5 h-3.5" />
                <span>{isWarp ? '切回直出' : '切走 WARP'}</span>
              </button>
            )}
            <button type="button" onClick={() => { onCloseProxy(p.id); onClose(); }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-500 hover:bg-rose-600 text-slate-950 font-semibold text-xs">
              <XCircle className="w-3.5 h-3.5" />
              <span>断开该代理连接</span>
            </button>
          </div>
        }
      >
        <KeyValueGrid
          items={[
            { label: '目标域名 / 地址', value: `${p.host || p.target}:${p.destPort}` },
            { label: '目标解析 IP', value: `${p.destIp}:${p.destPort}` },
            { label: '协议 / 网络', value: `${p.protocol || p.inboundTag || '--'} (${p.network.toUpperCase()})` },
            { label: '当前出站', value: p.outbound || 'DIRECT' },
            { label: '命中规则', value: `${p.rule || '--'} ${p.rulePayload ? `(${p.rulePayload})` : ''}` },
            { label: '链路链条', value: (p.chains || []).join(' → ') || '--' },
            { label: '来源入站地址', value: `${p.sourceIp}${p.sourcePort ? `:${p.sourcePort}` : ''}` },
            { label: '累计流量', value: `↑ ${formatBytes(p.uploadBytes)} / ↓ ${formatBytes(p.downloadBytes)}` },
            { label: '持续时间', value: `${p.durationSec} 秒 (开始于 ${p.start})` },
          ]}
        />
      </SlideDrawer>
    );
  }

  const s = target.item;
  const geo = geoMap[s.peerIp];
  return (
    <SlideDrawer
      open
      onClose={onClose}
      title={`${geo?.flag ? `${geo.flag} ` : ''}${s.peerIp}:${s.peerPort}`}
      subtitle={`宿主机 ${s.proto.toUpperCase()} 会话 · ${s.state}`}
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <button type="button" onClick={() => { onWhitelistPeer(s.peerIp); onClose(); }}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-200">
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>加入白名单</span>
          </button>
          <button type="button" onClick={() => { onKillSocket(s); onClose(); }}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-100">
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            <span>仅踢断会话</span>
          </button>
          <button type="button" onClick={() => { onBanSocket(s); onClose(); }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-500 hover:bg-rose-600 text-slate-950 font-semibold text-xs">
            <Ban className="w-3.5 h-3.5" />
            <span>拉黑并踢断</span>
          </button>
        </div>
      }
    >
      <KeyValueGrid
        items={[
          { label: '对端地址', value: `${s.peerIp}:${s.peerPort}` },
          { label: 'GeoIP 归属地', value: geo?.geo || geo?.country || '未知' },
          { label: '本机监听地址', value: `${s.localIp}:${s.localPort}` },
          { label: '协议 / 状态', value: `${s.proto.toUpperCase()} · ${s.state}` },
          { label: '关联服务分类', value: s.service || 'other' },
          { label: '本地进程', value: `${s.process || '--'}${s.pid ? ` (PID ${s.pid})` : ''}` },
          { label: 'Recv-Q / Send-Q', value: `${s.recvQ} / ${s.sendQ}` },
        ]}
      />
    </SlideDrawer>
  );
};
