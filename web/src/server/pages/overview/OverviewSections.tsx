import React, { useState } from 'react';
import {
  Activity, AlertTriangle, ArrowDown, ArrowRight, ArrowUp, CheckCircle2, Clock, Cpu,
  Globe, HardDrive, MemoryStick, RefreshCw, ShieldAlert, Split, Stethoscope, XCircle, Zap,
} from 'lucide-react';
import { ActionModal, formatBytes } from '../../../ui';
import { CertHealthItem, DoctorReport, ServerStatusResponse, TabKey, TelemetrySnapshot } from '../../types';

export const DoctorReportModal: React.FC<{ doctorReport: DoctorReport; onClose: () => void }> = ({ doctorReport, onClose }) => {
  const tier = doctorReport.score >= 90
    ? { badge: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30', box: 'bg-emerald-950/30 border-emerald-500/30 text-emerald-200' }
    : doctorReport.score >= 60 ? { badge: 'bg-amber-500/20 text-amber-300 border-amber-500/30', box: 'bg-amber-950/30 border-amber-500/30 text-amber-200' }
    : { badge: 'bg-rose-500/20 text-rose-300 border-rose-500/30', box: 'bg-rose-950/30 border-rose-500/30 text-rose-200' };

  return (
    <ActionModal open onClose={onClose} maxWidthClass="max-w-2xl" icon={<Stethoscope className="w-5 h-5 text-purple-400" />}
      title={<span className="flex items-center gap-2"><span>全链路健康体检报告</span><span className={`text-xs px-2.5 py-0.5 rounded-full font-mono font-semibold border ${tier.badge}`}>综合评分: {doctorReport.score} / 100</span></span>}
      subtitle={`体检时间: ${doctorReport.checkedAt}`}
      footer={<div className="w-full flex items-center justify-between"><span className="text-xs text-slate-500">支持在终端执行: <code className="text-purple-300 font-mono">singctl sr doctor</code></span><button onClick={onClose} className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white">关闭体检报告</button></div>}>
      <div className={`p-3.5 rounded-xl border text-xs leading-relaxed ${tier.box}`}>{doctorReport.summary}</div>
      <div className="space-y-2">
        {doctorReport.items.map((item, idx) => {
          const stCls = item.status === 'ok' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : item.status === 'warn' ? 'bg-amber-500/10 text-amber-400 border-amber-500/20' : 'bg-rose-500/10 text-rose-400 border-rose-500/20';
          return (
            <div key={idx} className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 flex items-start justify-between gap-3 text-xs">
              <div className="flex-1">
                <div className="flex items-center gap-2 font-medium text-slate-200">
                  {item.status === 'ok' ? <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" /> : item.status === 'warn' ? <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" /> : <XCircle className="w-4 h-4 text-rose-400 shrink-0" />}
                  <span className="font-semibold text-white">{item.name}</span>
                </div>
                <p className="text-slate-300 font-mono mt-1 text-[11px] pl-6">{item.summary}</p>
                {item.detail && <p className="text-slate-500 text-[11px] mt-0.5 pl-6">{item.detail}</p>}
              </div>
              <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded-md border shrink-0 ${stCls}`}>{item.status === 'ok' ? '正常' : item.status === 'warn' ? '建议优化' : '异常'}</span>
            </div>
          );
        })}
      </div>
    </ActionModal>
  );
};

export const FirewallDriftStrip: React.FC<{ status: ServerStatusResponse | null; onNavigate: (tab: TabKey) => void }> = ({ status, onNavigate }) => {
  const fw = status?.firewall;
  if (!fw || !fw.supported) return null;
  const unhealthy = fw.drifted || fw.unitFailed || !fw.ruleFileExists || fw.templateDrifted;
  if (!unhealthy) return null;
  return (
    <div className="p-4 rounded-2xl border border-amber-500/35 bg-amber-500/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
      <div className="flex items-start gap-2.5 text-xs">
        <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <div>
          <div className="font-semibold text-amber-200">检测到本机防火墙防护漂移或规则缺席</div>
          <div className="text-[11px] text-amber-200/80 font-mono mt-0.5">
            {!fw.ruleFileExists ? '规则文件丢失 · ' : ''}
            {fw.unitFailed ? `服务状态 ${fw.unitState || 'failed'} · ` : ''}
            {fw.templateDrifted ? `模板 v${fw.templateVersion || 0} (期望 v${fw.expectedTemplateVersion || 2}) · ` : ''}
            建议运行 singctl fw reconcile 或前往安全自愈执行热修复
          </div>
        </div>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        <button type="button" onClick={() => onNavigate('security')} className="px-3 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold text-xs">前往安全自愈</button>
        <button type="button" onClick={() => onNavigate('connections')} className="px-3 py-1.5 rounded-xl bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:text-white">封禁管理</button>
      </div>
    </div>
  );
};

export const CertHealthStrip: React.FC<{ certs?: CertHealthItem[]; onNavigate: (tab: TabKey) => void }> = ({ certs, onNavigate }) => !certs?.length ? null : (
  <div className="p-4 rounded-2xl glass-card border border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
    <div className="flex items-center gap-2.5"><div className="p-2 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shrink-0"><Globe className="w-4 h-4" /></div><div><div className="text-xs font-semibold text-white">ACME TLS 证书健康度</div><div className="text-[11px] text-slate-400">自动巡检节点与订阅域名证书到期时间</div></div></div>
    <div className="flex flex-wrap items-center gap-2">
      {certs.map((cert) => {
        const cls = cert.status === 'healthy' ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25' : cert.status === 'expiring' ? 'bg-amber-500/15 text-amber-300 border-amber-500/30 animate-pulse' : cert.status === 'expired' ? 'bg-rose-500/20 text-rose-300 border-rose-500/35 animate-pulse' : 'bg-slate-800/80 text-slate-400 border-slate-700';
        const txt = cert.status === 'healthy' ? `剩余 ${cert.daysRemaining} 天` : cert.status === 'expiring' ? `即将到期 (${cert.daysRemaining} 天)` : cert.status === 'expired' ? '已过期' : '待签发/外部反代';
        const pqcHint = cert.pqcReady ? ` · ${cert.tlsVersion || 'TLS 1.3'} ${cert.keyExchange || 'PQC'}` : '';
        return <button key={cert.domain} type="button" onClick={() => onNavigate('security')} title={`${cert.message || ''}${pqcHint}`} className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-xl border text-xs font-mono ${cls}`}><span className="font-semibold">{cert.domain}</span><span className="opacity-80">· {txt}</span>{cert.pqcReady && <span className="px-1.5 py-0.2 rounded bg-cyan-500/15 border border-cyan-400/30 text-[10px] text-cyan-200">PQC</span>}</button>;
      })}
    </div>
  </div>
);

export const CoreServicesSummaryGrid: React.FC<{
  status: ServerStatusResponse | null; loadingAction: string | null; onQuickRestart: (service: string) => void; onNavigate: (tab: TabKey) => void;
}> = ({ status, loadingAction, onQuickRestart, onNavigate }) => {
  const services = [
    { key: 'singbox', name: 'sing-box 核心', desc: 'Reality & Hysteria2 代理中继', detail: status?.services?.singbox, ports: '52021, 8443' },
    { key: 'caddy', name: 'Caddy 网关', desc: '自动申请 TLS 证书与隐蔽路径反代', detail: status?.services?.caddy, ports: '80, 443' },
    { key: 'subhub', name: 'SubHub 订阅中枢', desc: 'Go 原生多协议节点转换与聚合分发', detail: status?.services?.subhub, ports: '3001' },
    { key: 'warp', name: 'Cloudflare WARP', desc: '解锁海外流媒体与落地原生分流', detail: status?.services?.warp, ports: 'SOCKS5: 40000' },
  ];
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
      {services.map((s) => {
        const running = !!s.detail?.running;
        return (
          <div key={s.key} className="p-4 rounded-2xl glass-card glass-card-hover flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-white">{s.name}</span>
                <div className={`flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium border ${running ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-rose-500/10 text-rose-400 border-rose-500/20'}`}>{running ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}<span>{running ? '运行中' : '已停止'}</span></div>
              </div>
              <p className="text-xs text-slate-400 mt-1">{s.desc}</p>
              <div className="mt-3 text-xs font-mono text-slate-300 space-y-1 bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60">
                <div className="flex justify-between"><span className="text-slate-500">端口</span><span>{s.ports}</span></div>
                {s.detail?.pid && <div className="flex justify-between"><span className="text-slate-500">PID</span><span>{s.detail.pid}</span></div>}
                {s.detail?.uptime && <div className="flex justify-between"><span className="text-slate-500">在线时长</span><span>{s.detail.uptime}</span></div>}
              </div>
            </div>
            <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between">
              <button onClick={() => onNavigate('services')} className="text-xs text-slate-400 hover:text-emerald-400 flex items-center gap-1 font-medium"><span>详细管控</span><ArrowRight className="w-3 h-3" /></button>
              <button onClick={() => onQuickRestart(s.key)} disabled={loadingAction === s.key} title="快速重启此服务" className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white border border-slate-700/60 disabled:opacity-50"><RefreshCw className={`w-3.5 h-3.5 ${loadingAction === s.key ? 'animate-spin text-emerald-400' : ''}`} /></button>
            </div>
          </div>
        );
      })}
    </div>
  );
};

export const HardwareMetricsGrid: React.FC<{ status: ServerStatusResponse | null }> = ({ status }) => {
  const sys = status?.system, memPct = parseFloat(sys?.memUsagePercent?.replace('%', '') || '0'), diskPct = parseFloat(sys?.diskPercent?.replace('%', '') || '0');
  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div className="p-5 rounded-2xl glass-card">
        <div className="flex items-center gap-2.5 text-slate-300 mb-3"><div className="p-2 rounded-xl bg-blue-500/10 text-blue-400 border border-blue-500/20"><Cpu className="w-4 h-4" /></div><div><h3 className="text-xs font-medium text-slate-400">系统 CPU 负载 (LoadAvg)</h3><p className="text-base font-bold text-white font-mono mt-0.5">{sys?.loadAvg || '0.00, 0.00, 0.00'}</p></div></div>
        <div className="grid grid-cols-3 gap-2 mt-4 text-center">
          {[['1 分钟', sys?.load1], ['5 分钟', sys?.load5], ['15 分钟', sys?.load15]].map(([label, val]) => <div key={label} className="bg-slate-900/60 p-2 rounded-xl border border-slate-800"><div className="text-[10px] text-slate-400">{label}</div><div className="text-xs font-mono font-semibold text-slate-200 mt-0.5">{val || '0.00'}</div></div>)}
        </div>
      </div>
      <div className="p-5 rounded-2xl glass-card">
        <div className="flex items-center gap-2.5 text-slate-300 mb-3"><div className="p-2 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"><MemoryStick className="w-4 h-4" /></div><div className="flex-1"><div className="flex items-center justify-between"><h3 className="text-xs font-medium text-slate-400">物理内存占用</h3><span className="text-xs font-bold text-emerald-400 font-mono">{sys?.memUsagePercent || '0%'}</span></div><p className="text-base font-bold text-white font-mono mt-0.5">{sys?.memUsedMB || 0} MB / {sys?.memTotalMB || 0} MB</p></div></div>
        <div className="w-full bg-slate-900 h-2.5 rounded-full overflow-hidden mt-4 border border-slate-800"><div className="bg-emerald-500 h-full rounded-full transition-all duration-500" style={{ width: `${Math.min(memPct, 100)}%` }} /></div>
      </div>
      <div className="p-5 rounded-2xl glass-card">
        <div className="flex items-center gap-2.5 text-slate-300 mb-3"><div className="p-2 rounded-xl bg-purple-500/10 text-purple-400 border border-purple-500/20"><HardDrive className="w-4 h-4" /></div><div className="flex-1"><div className="flex items-center justify-between"><h3 className="text-xs font-medium text-slate-400">根系统盘容量</h3><span className="text-xs font-bold text-purple-400 font-mono">{sys?.diskPercent || '0%'}</span></div><p className="text-base font-bold text-white font-mono mt-0.5">{sys?.diskUsed || '0G'} / {sys?.diskTotal || '0G'}</p></div></div>
        <div className="w-full bg-slate-900 h-2.5 rounded-full overflow-hidden mt-4 border border-slate-800"><div className="bg-purple-500 h-full rounded-full transition-all duration-500" style={{ width: `${Math.min(diskPct, 100)}%` }} /></div>
        <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs font-mono text-slate-400"><div className="flex items-center gap-1.5"><Clock className="w-3.5 h-3.5 text-slate-500" /><span>系统运行</span></div><span className="text-slate-200">{sys?.uptime || '正常'}</span></div>
      </div>
    </div>
  );
};

const formatRate = (bps: number) => {
  const bits = Math.max(0, bps) * 8;
  return bits >= 1_000_000_000 ? `${(bits / 1_000_000_000).toFixed(2)} Gbps` : bits >= 1_000_000 ? `${(bits / 1_000_000).toFixed(2)} Mbps` : bits >= 1_000 ? `${(bits / 1_000).toFixed(1)} Kbps` : `${Math.round(bits)} bps`;
};

const pctPair = (ab: number, bb: number, ac: number, bc: number) => {
  const bt = ab + bb, ct = ac + bc, a = bt > 0 ? Math.round((ab / bt) * 100) : ct > 0 ? Math.round((ac / ct) * 100) : 0;
  return [a, bt > 0 || ct > 0 ? 100 - a : 0] as const;
};

const SplitRatioBar: React.FC<{
  icon: React.ReactNode; title: string; summary: string; leftPct: number; rightPct: number;
  leftBarCls: string; rightBarCls: string; leftText: string; rightText: string; leftTextCls: string; rightTextCls: string; divider?: boolean;
}> = ({ icon, title, summary, leftPct, rightPct, leftBarCls, rightBarCls, leftText, rightText, leftTextCls, rightTextCls, divider }) => (
  <div className={divider ? 'pt-3 border-t border-slate-800/70' : ''}>
    <div className="flex items-center justify-between text-xs mb-1.5"><span className="text-slate-300 font-medium flex items-center gap-1.5">{icon}{title}</span><span className="text-[11px] font-mono text-slate-400">{summary}</span></div>
    <div className="w-full h-2.5 bg-slate-900 rounded-full overflow-hidden flex border border-slate-800"><div className={`${leftBarCls} h-full transition-all duration-300`} style={{ width: `${leftPct}%` }} /><div className={`${rightBarCls} h-full transition-all duration-300`} style={{ width: `${rightPct}%` }} /></div>
    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 mt-1.5"><span className={leftTextCls}>{leftText}</span><span className={rightTextCls}>{rightText}</span></div>
  </div>
);

export const TelemetryCockpit: React.FC<{
  telemetry: TelemetrySnapshot | null; telemetryStreamLive: boolean; enablingTelemetry: boolean;
  switchingDomain: string | null; onEnableTelemetry: () => void;
  onQuickSwitchDomain: (domain: string, currentOutbound: string) => void; onNavigate: (tab: TabKey) => void;
}> = ({ telemetry, telemetryStreamLive, enablingTelemetry, switchingDomain, onEnableTelemetry, onQuickSwitchDomain, onNavigate }) => {
  const [sniffTab, setSniffTab] = useState<'ip' | 'subnet' | 'country'>('ip');
  if (!telemetry) return null;

  if (!telemetry.enabled) {
    return (
      <div className="p-5 rounded-2xl glass-card border border-emerald-500/25 bg-gradient-to-r from-emerald-950/20 via-slate-900/60 to-slate-900/60 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="space-y-1"><div className="flex items-center gap-2 text-emerald-400 text-xs font-semibold"><Activity className="w-4 h-4" /><span>实时流量与双出口分流驾驶舱</span></div><p className="text-xs text-slate-300">当前旧版配置尚未注入本地回环遥测接口（<code className="text-emerald-300 font-mono">127.0.0.1:9099</code>，仅本机鉴权访问，零公网暴露）。开启过程<strong>不会更改任何现有节点 UUID、密码或订阅链接</strong>。</p></div>
        <button onClick={onEnableTelemetry} disabled={enablingTelemetry} className="flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shrink-0 disabled:opacity-50"><Zap className={`w-3.5 h-3.5 ${enablingTelemetry ? 'animate-spin' : ''}`} /><span>{enablingTelemetry ? '正在无损注入配置...' : '一键无损开启实时遥测'}</span></button>
      </div>
    );
  }

  const rawHistory = telemetry.history?.length ? telemetry.history : [];
  const chartPoints = rawHistory.length >= 2 ? rawHistory : rawHistory.length === 1 ? [rawHistory[0], rawHistory[0]] : [{ time: '', upBps: 0, downBps: 0 }, { time: '', upBps: 0, downBps: 0 }];
  const peakBps = Math.max(12_500, ...chartPoints.map((p) => Math.max(p.upBps, p.downBps))), svgW = 320, svgH = 88;
  const toXY = (idx: number, bps: number) => ({ x: Number(((idx / (chartPoints.length - 1)) * svgW).toFixed(1)), y: Number((svgH - 6 - Math.min(1, Math.max(0, bps / peakBps)) * (svgH - 14)).toFixed(1)) });
  const downCoords = chartPoints.map((p, i) => toXY(i, p.downBps)), upCoords = chartPoints.map((p, i) => toXY(i, p.upBps));
  const lineStr = (pts: { x: number; y: number }[]) => pts.map((c) => `${c.x},${c.y}`).join(' ');
  const areaStr = (pts: { x: number; y: number }[]) => `M 0,${svgH - 6} L ${pts.map((c) => `${c.x},${c.y}`).join(' L ')} L ${svgW},${svgH - 6} Z`;
  const [hy2Ratio, realityRatio] = pctPair(telemetry.protocols?.hy2Bytes || 0, telemetry.protocols?.realityBytes || 0, telemetry.protocols?.hy2Connections || 0, telemetry.protocols?.realityConnections || 0);
  const [directRatio, warpRatio] = pctPair(telemetry.outbounds?.directBytes || 0, telemetry.outbounds?.warpBytes || 0, telemetry.outbounds?.directConnections || 0, telemetry.outbounds?.warpConnections || 0);

  return (
    <div className="p-5 rounded-2xl glass-card space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"><Activity className="w-4 h-4" /></div>
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2"><span>实时流量与双出口分流驾驶舱</span><span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono border ${telemetry.reachable ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25' : 'bg-amber-500/10 text-amber-300 border-amber-500/25'}`}><span className={`w-1.5 h-1.5 rounded-full ${telemetry.reachable ? 'bg-emerald-400 animate-ping' : 'bg-amber-400'}`} />{telemetry.reachable ? (telemetryStreamLive ? 'LIVE SSE' : 'POLLING') : 'WAITING'}</span></h3>
            <p className="text-[11px] text-slate-400">终端同等视图可运行 <code className="text-emerald-300 font-mono">singctl sr top</code></p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <button type="button" onClick={() => onNavigate('connections')} className="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 font-sans font-medium flex items-center gap-1"><span>管理连接 ({telemetry.activeConnections})</span><ArrowRight className="w-3 h-3" /></button>
          <span className="px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800 text-sky-300">↑ 累计 {formatBytes(telemetry.uploadTotal)}</span>
          <span className="px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800 text-emerald-300">↓ 累计 {formatBytes(telemetry.downloadTotal)}</span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="p-4 rounded-xl bg-slate-950/50 border border-slate-800/80 flex flex-col justify-between">
          <div className="grid grid-cols-2 gap-3 mb-3">
            <div><div className="flex items-center gap-1 text-[11px] text-slate-400"><ArrowDown className="w-3 h-3 text-emerald-400" /><span>实时下行速率</span></div><div className="text-lg font-bold font-mono text-emerald-400 mt-0.5">{formatRate(telemetry.downBps)}</div></div>
            <div><div className="flex items-center gap-1 text-[11px] text-slate-400"><ArrowUp className="w-3 h-3 text-sky-400" /><span>实时上行速率</span></div><div className="text-lg font-bold font-mono text-sky-400 mt-0.5">{formatRate(telemetry.upBps)}</div></div>
          </div>
          <div className="relative rounded-lg bg-slate-950/90 border border-slate-900 px-2 pt-2 pb-1 overflow-hidden">
            <svg viewBox={`0 0 ${svgW} ${svgH}`} className="w-full h-20 overflow-visible">
              <defs><linearGradient id="downGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#10b981" stopOpacity="0.36" /><stop offset="100%" stopColor="#10b981" stopOpacity="0" /></linearGradient><linearGradient id="upGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#38bdf8" stopOpacity="0.28" /><stop offset="100%" stopColor="#38bdf8" stopOpacity="0" /></linearGradient></defs>
              <path d={areaStr(downCoords)} fill="url(#downGrad)" /><path d={areaStr(upCoords)} fill="url(#upGrad)" />
              <polyline fill="none" stroke="#10b981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" points={lineStr(downCoords)} />
              <polyline fill="none" stroke="#38bdf8" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" points={lineStr(upCoords)} />
            </svg>
            <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mt-0.5"><span>近 {rawHistory.length || 1} 次采样波形</span><span>峰值刻度 {formatRate(peakBps)}</span></div>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-950/50 border border-slate-800/80 flex flex-col justify-between space-y-4">
          <SplitRatioBar icon={<Zap className="w-3.5 h-3.5 text-emerald-400" />} title="入站协议负载" summary={`HY2 ${hy2Ratio}% · Reality ${realityRatio}%`} leftPct={hy2Ratio} rightPct={realityRatio} leftBarCls="bg-emerald-500" rightBarCls="bg-purple-500" leftText={`HY2: ${telemetry.protocols.hy2Connections} 连 (${formatBytes(telemetry.protocols.hy2Bytes)})`} rightText={`Reality: ${telemetry.protocols.realityConnections} 连 (${formatBytes(telemetry.protocols.realityBytes)})`} leftTextCls="text-emerald-300" rightTextCls="text-purple-300" />
          <SplitRatioBar divider icon={<Split className="w-3.5 h-3.5 text-sky-400" />} title="双出口智能分流" summary={`直出 ${directRatio}% · WARP ${warpRatio}%`} leftPct={directRatio} rightPct={warpRatio} leftBarCls="bg-sky-500" rightBarCls="bg-amber-500" leftText={`原生直出: ${telemetry.outbounds.directConnections} 连 (${formatBytes(telemetry.outbounds.directBytes)})`} rightText={`WARP: ${telemetry.outbounds.warpConnections} 连 (${formatBytes(telemetry.outbounds.warpBytes)})`} leftTextCls="text-sky-300" rightTextCls="text-amber-300" />
        </div>

        <div className="p-4 rounded-xl bg-slate-950/50 border border-slate-800/80 flex flex-col">
          <div className="flex items-center justify-between text-xs mb-2"><span className="text-slate-300 font-medium flex items-center gap-1.5"><Globe className="w-3.5 h-3.5 text-purple-400" />活跃目标域名分流追踪 (Top {telemetry.topDomains?.length || 0})</span><button type="button" onClick={() => onNavigate('warp')} className="text-[11px] font-medium text-amber-400 hover:text-amber-300 flex items-center gap-1"><span>WARP 分流中心</span><ArrowRight className="w-3 h-3" /></button></div>
          {!telemetry.topDomains?.length ? <div className="flex-1 flex items-center justify-center text-center text-xs text-slate-500 py-6 font-mono">当前暂无活跃代理会话，客户端发起流量后将实时呈现分流去向</div> : (
            <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
              {telemetry.topDomains.map((d) => {
                const isWarp = d.outbound === 'WARP';
                return (
                  <div key={d.domain} className="px-2.5 py-1.5 rounded-lg bg-slate-900/70 border border-slate-800/70 flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-slate-200 truncate" title={d.domain}>{d.domain}</span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] border ${isWarp ? 'bg-amber-500/15 text-amber-300 border-amber-500/25' : 'bg-sky-500/15 text-sky-300 border-sky-500/25'}`}>{isWarp ? 'WARP' : '直出'}</span>
                      <span className="text-slate-400">{formatBytes(d.bytes)}</span>
                      {d.domain !== 'unknown' && <button type="button" disabled={switchingDomain === d.domain} onClick={() => onQuickSwitchDomain(d.domain, d.outbound)} title={isWarp ? `将 ${d.domain} 切回原生直出` : `将 ${d.domain} 一键切走 WARP`} className={`px-1.5 py-0.5 rounded text-[10px] font-sans font-medium border disabled:opacity-45 ${isWarp ? 'bg-sky-500/10 hover:bg-sky-500/20 text-sky-300 border-sky-500/30' : 'bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border-amber-500/30'}`}>{switchingDomain === d.domain ? '切换中' : isWarp ? '↩ 切直出' : '⚡ 切 WARP'}</button>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <div className="mt-4 p-4 rounded-xl bg-slate-950/50 border border-slate-800/80">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 mb-3">
          <div className="flex flex-wrap items-center gap-2"><span className="text-xs font-medium text-slate-200 flex items-center gap-1.5"><ShieldAlert className="w-3.5 h-3.5 text-rose-400" />集群活跃嗅探与探测追踪</span><span className="px-2 py-0.5 rounded-md bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-400">已排除合法代理用户 · 嗅探源 {telemetry.sniffing?.totalSniffIPs || 0} IP / {telemetry.sniffing?.totalSubnets || 0} 网段 / {telemetry.sniffing?.totalCountries || 0} 国</span></div>
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="inline-flex rounded-lg bg-slate-900/90 p-0.5 border border-slate-800 text-[11px]">
              {([['ip', `活跃嗅探 IP (${telemetry.sniffing?.topIPs?.length || 0})`, 'bg-rose-500/20 text-rose-300 border-rose-500/30'], ['subnet', `活跃嗅探 IP段 (${telemetry.sniffing?.topSubnets?.length || 0})`, 'bg-amber-500/20 text-amber-300 border-amber-500/30'], ['country', `活跃嗅探国 (${telemetry.sniffing?.topCountries?.length || 0})`, 'bg-indigo-500/20 text-indigo-300 border-indigo-500/30']] as const).map(([id, label, cls]) => (
                <button key={id} type="button" onClick={() => setSniffTab(id)} className={`px-2.5 py-1 rounded-md font-medium ${sniffTab === id ? `${cls} border` : 'text-slate-400 hover:text-slate-200'}`}>{label}</button>
              ))}
            </div>
            <button type="button" onClick={() => onNavigate('security')} className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] text-emerald-400 flex items-center gap-1"><span>分主机查看全部与拉黑</span><ArrowRight className="w-3 h-3" /></button>
          </div>
        </div>

        {sniffTab === 'ip' && (!telemetry.sniffing?.topIPs?.length ? <div className="text-center text-xs text-slate-500 py-4 font-mono">当前暂无外部异常嗅探 IP，防火墙与伪装层静默守护中</div> : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2">
            {telemetry.sniffing.topIPs.slice(0, 12).map((item) => (
              <div key={item.ip} className="px-3 py-2 rounded-lg bg-slate-900/70 border border-slate-800/80 flex flex-col justify-between gap-1 text-[11px] font-mono">
                <div className="flex items-center justify-between gap-1.5"><span className="text-slate-100 font-semibold truncate" title={item.ip}>{item.flag ? `${item.flag} ` : ''}{item.ip}</span><span className={`px-1.5 py-0.5 rounded text-[10px] shrink-0 border ${item.status === 'banned' ? 'bg-rose-500/20 text-rose-300 border-rose-500/30' : 'bg-amber-500/15 text-amber-300 border-amber-500/25'}`}>{item.status === 'banned' ? '已封禁' : '已伪装回落'}</span></div>
                <div className="flex items-center justify-between gap-1 text-[10px] text-slate-400 font-sans"><span className="truncate" title={item.vector}>{item.scannerTag ? `[${item.scannerTag}] ` : ''}{item.vector}</span><span className="font-mono text-slate-300 shrink-0">{item.hits} 次</span></div>
                <div className="flex items-center justify-between gap-1 text-[10px] text-slate-500 pt-0.5 border-t border-slate-800/60"><span className="truncate" title={`开始: ${item.firstSeen || item.lastSeen}`}>始: {(item.firstSeen || item.lastSeen || '').slice(5)}</span><span className="text-emerald-400/90 truncate" title={`最近: ${item.lastSeen}`}>近: {(item.lastSeen || '').slice(5)}</span></div>
              </div>
            ))}
          </div>
        ))}

        {sniffTab === 'subnet' && (!telemetry.sniffing?.topSubnets?.length ? <div className="text-center text-xs text-slate-500 py-4 font-mono">当前暂无聚集性 /24 嗅探网段</div> : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2">
            {telemetry.sniffing.topSubnets.slice(0, 12).map((sub) => (
              <div key={sub.cidr} className="px-3 py-2 rounded-lg bg-slate-900/70 border border-slate-800/80 flex flex-col justify-between gap-1 text-[11px] font-mono">
                <div className="flex items-center justify-between gap-1.5"><span className="text-amber-300 font-semibold truncate" title={sub.cidr}>{sub.flag ? `${sub.flag} ` : ''}{sub.cidr}</span><span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-200 text-[10px] shrink-0">{sub.uniqueIPs} 个 IP</span></div>
                <div className="flex items-center justify-between gap-1 text-[10px] text-slate-400 font-sans"><span className="truncate">{sub.scannerTag || sub.country || sub.isp || '外部探测网段'}</span><span className="font-mono text-slate-300 shrink-0">累计 {sub.totalHits} 次</span></div>
                {(sub.firstSeen || sub.lastSeen) && <div className="flex items-center justify-between gap-1 text-[10px] text-slate-500 pt-0.5 border-t border-slate-800/60"><span className="truncate">始: {(sub.firstSeen || sub.lastSeen || '').slice(5)}</span><span className="text-emerald-400/90 truncate">近: {(sub.lastSeen || '').slice(5)}</span></div>}
              </div>
            ))}
          </div>
        ))}

        {sniffTab === 'country' && (!telemetry.sniffing?.topCountries?.length ? <div className="text-center text-xs text-slate-500 py-4 font-mono">当前暂无外部嗅探国家分布数据</div> : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2">
            {telemetry.sniffing.topCountries.map((c) => (
              <div key={c.countryCode} className="px-3 py-2 rounded-lg bg-slate-900/70 border border-slate-800/80 flex flex-col justify-between gap-1.5 text-[11px]">
                <div className="flex items-center justify-between gap-1.5"><span className="text-slate-100 font-medium truncate">{c.flag ? `${c.flag} ` : ''}{c.country}</span><span className="font-mono text-indigo-300 font-semibold shrink-0">{c.ratioPercent}%</span></div>
                <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden"><div className="bg-indigo-500 h-full rounded-full" style={{ width: `${Math.min(100, Math.max(4, c.ratioPercent))}%` }} /></div>
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-400"><span>{c.uniqueIPs} 独立 IP ({c.uniqueSubnets} 段)</span><span>{c.totalHits} 次试探</span></div>
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
};
