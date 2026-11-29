import React, { useState } from 'react';
import { AlertTriangle, ArrowRight, Clock, Cpu, ExternalLink, HardDrive, Network, RefreshCw, Router, Server, Share2 } from 'lucide-react';
import { Badge, Button, CardSkeleton, CopyButton, PageHeader, QRCodeBox, SectionCard, SegmentedTabs, SlideDrawer } from '../../../ui';
import { ClientStatusResponse, HostTelemetry } from '../../types';

export const DashIOSImportDrawer: React.FC<{
  open: boolean; loading: boolean; iosUrl: string; iosImportUrl: string; onClose: () => void;
}> = ({ open, loading, iosUrl, iosImportUrl, onClose }) => {
  const [qrMode, setQrMode] = useState<'import' | 'raw'>('import');
  return (
    <SlideDrawer open={open} onClose={onClose} title="移动端 · Sing-Box 扫描导入"
      subtitle="同一局域网下使用手机相机或 iOS / Android Sing-Box 客户端扫描即可同步完整分流配置">
      <div className="flex flex-col items-center text-center space-y-4 py-2">
        {loading ? <div className="w-44 h-44 rounded-2xl bg-surface2 animate-pulse" /> : iosUrl ? (
          <>
            <SegmentedTabs<'import' | 'raw'> value={qrMode} onChange={setQrMode} items={[{ key: 'import', label: '客户端一键扫描导入' }, { key: 'raw', label: '纯配置链接' }]} />
            <QRCodeBox value={qrMode === 'import' ? iosImportUrl : iosUrl} size={184} />
            <div className="w-full p-3 rounded-xl bg-surface2 border border-subtle font-mono text-xs text-primary break-all select-all">{iosUrl}</div>
            <div className="flex flex-wrap items-center justify-center gap-2">
              <a href={iosImportUrl} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 shadow-sm transition-colors">
                <ExternalLink className="w-3.5 h-3.5" />一键打开 Sing-Box 导入
              </a>
              <CopyButton text={iosUrl} label="复制配置链接" toastMsg="已复制移动端配置同步地址" variant="primary" size="md" />
              <Button variant="secondary" onClick={() => window.open(iosUrl, '_blank', 'noopener')}>直接下载 JSON</Button>
            </div>
          </>
        ) : <p className="text-xs text-muted">未能生成链接，请确认已配置订阅且处于局域网中。</p>}
      </div>
    </SlideDrawer>
  );
};

export const DashLoadingState: React.FC<{ loading: boolean; error: string | null; onRetry?: () => void }> = ({ loading, error, onRetry }) => (
  <div className="space-y-5">
    <PageHeader title="系统总览" description={error ? '网关状态接口暂时不可达' : '正在同步网关实时状态…'}
      actions={onRetry && <Button size="sm" variant={error ? 'primary' : 'secondary'} loading={loading} onClick={onRetry} icon={<RefreshCw className="w-3.5 h-3.5" />}>{error ? '立即重试' : '刷新'}</Button>} />
    {error ? (
      <SectionCard title="连接状态异常" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />}>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <p className="text-secondary leading-relaxed">未能读取网关状态（<span className="font-mono text-rose-300">{error}</span>）。若路由器刚完成重启或切换网络，请点击右侧按钮重新连接。</p>
          {onRetry && <Button size="sm" variant="primary" loading={loading} onClick={onRetry} icon={<RefreshCw className="w-3.5 h-3.5" />} className="shrink-0">立即重试</Button>}
        </div>
      </SectionCard>
    ) : <CardSkeleton rows={4} />}
  </div>
);

export const DelegatedTopologyCard: React.FC<{ status: ClientStatusResponse; onNavigate: (tab: string, sub?: string) => void }> = ({ status, onNavigate }) => {
  const gw = status.gateway;
  if (!gw || gw.effectiveWorkMode !== 'delegated') return null;
  const sideIP = (gw.sideRouterIP || '').trim(), mainIP = status.host?.lanIP || '主路由';
  return (
    <SectionCard title="主旁协同托管总览（纯网关直通）" icon={<Share2 className="w-4 h-4" />}
      subtitle="主路由仅承担 WAN 拨号、交换端口、Wi-Fi 与 VLAN 隔离，不运行本地代理内核"
      badge={<Badge tone="ok" dot>主路由零负担直通</Badge>}
      actions={
        <div className="flex items-center gap-2 flex-wrap">
          {status.host?.capabilities?.vlan !== false && <Button size="xs" variant="secondary" icon={<Network className="w-3.5 h-3.5" />} onClick={() => onNavigate('net', 'vlan')}>管理子网 / Wi-Fi 分流</Button>}
          {sideIP && <a href={`http://${sideIP}:8090`} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-medium transition-colors"><span>旁路由分流面板</span><ExternalLink className="w-3 h-3" /></a>}
        </div>
      }>
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <div className="flex-1 rounded-xl border border-subtle bg-surface2 p-3 flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-emerald-500/12 border border-emerald-500/30 flex items-center justify-center shrink-0"><Router className="w-4 h-4 text-emerald-400" /></div>
          <div className="min-w-0">
            <div className="text-xs font-semibold text-primary">本机（主路由纯直通）</div>
            <div className="text-[11px] font-mono text-secondary truncate">{mainIP} · 硬件/内核直转 · sing-box 已省内存停用</div>
          </div>
        </div>
        <ArrowRight className="w-4 h-4 text-cyan-400 shrink-0 self-center rotate-90 sm:rotate-0" />
        <div className="flex-1 rounded-xl border border-cyan-500/30 bg-cyan-500/8 p-3 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-primary">旁路由分流与审计中心</div>
            <div className="text-[11px] font-mono text-cyan-300 truncate">{sideIP ? `${sideIP} · 负责科学分流 / AdGuard / 审计` : '尚未绑定旁路由 IP（点右上角配置）'}</div>
          </div>
          <Button size="xs" variant="ghost" onClick={() => onNavigate('net', 'gw')}>协同设置</Button>
        </div>
      </div>
    </SectionCard>
  );
};

function formatUptime(sec: number): string {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s <= 0) return '—';
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60), rem = s % 60;
  if (d > 0) return `${d}天 ${String(h).padStart(2, '0')}小时`;
  if (h > 0) return `${h}小时 ${String(m).padStart(2, '0')}分`;
  return m > 0 ? `${m}分 ${String(rem).padStart(2, '0')}秒` : `${rem}秒`;
}

function formatBinaryBytes(bytes?: number): string {
  const val = Math.max(0, Number(bytes) || 0), K = 1024, M = K * K, G = M * K, T = G * K;
  if (val >= T) return `${(val / T).toFixed(2)} TiB`;
  if (val >= G) return `${(val / G).toFixed(2)} GiB`;
  if (val >= M) return `${(val / M).toFixed(val >= 100 * M ? 0 : 1)} MiB`;
  return val >= K ? `${(val / K).toFixed(0)} KiB` : `${Math.round(val)} B`;
}

const usageColor = (pct: number, warnAt: number, dangerAt: number) =>
  pct >= dangerAt ? { bar: 'bg-rose-500', text: 'text-rose-400' } : pct >= warnAt ? { bar: 'bg-amber-400', text: 'text-amber-300' } : { bar: 'bg-emerald-500', text: 'text-emerald-400' };

const ProgressBar: React.FC<{ pct: number; barClass: string }> = ({ pct, barClass }) => (
  <div className="w-full h-1.5 rounded-full bg-slate-900/90 border border-slate-800/80 overflow-hidden">
    <div className={`h-full rounded-full transition-all duration-300 ${barClass}`} style={{ width: `${pct > 0 ? Math.max(2, pct) : 0}%` }} />
  </div>
);

export const HostMetricsStrip: React.FC<{ telemetry?: HostTelemetry | null }> = ({ telemetry }) => {
  if (!telemetry) return null;
  const cores = Math.max(0, Number(telemetry.cpuCores) || 0), load = Array.isArray(telemetry.loadAvg) ? telemetry.loadAvg : [0, 0, 0];
  const loadStr = `${(load[0] ?? 0).toFixed(2)} / ${(load[1] ?? 0).toFixed(2)} / ${(load[2] ?? 0).toFixed(2)}`;
  const highLoad = cores > 0 && (load[0] ?? 0) >= cores * 1.5;
  const cpuPct = Math.min(100, Math.max(0, Number(telemetry.cpuPercent) || 0)), cpuTone = usageColor(cpuPct, 65, 85);
  const mem = telemetry.mem, memPct = Math.min(100, Math.max(0, Number(mem?.usedPercent) || 0)), memTone = usageColor(memPct, 70, 85);
  const disk = telemetry.disk, diskPct = Math.min(100, Math.max(0, Number(disk?.usedPercent) || 0)), diskTone = usageColor(diskPct, 70, 85);
  const diskLabel = disk?.label || (telemetry.isOpenWrt ? 'Flash (/overlay)' : '磁盘 (/)');
  const tmpDisk = telemetry.tmpDisk && telemetry.tmpDisk.totalBytes > 0 ? telemetry.tmpDisk : null;

  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
      <div className="console-card rounded-2xl px-3.5 py-3 flex flex-col justify-between gap-2 min-w-0">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0"><span className="w-6 h-6 rounded-lg bg-sky-500/10 border border-sky-500/20 text-sky-400 flex items-center justify-center shrink-0"><Clock className="w-3.5 h-3.5" /></span><span className="text-[11px] font-medium text-secondary truncate">运行时间 & 负载</span></div>
          {cores > 0 && <Badge tone={highLoad ? 'warn' : 'neutral'} className="shrink-0 !px-1.5 !py-0 !text-[10px]">{cores}核</Badge>}
        </div>
        <div className="text-sm sm:text-base font-bold text-primary font-mono tnum truncate">{formatUptime(telemetry.uptimeSec)}</div>
        <div className="text-[11px] font-mono text-muted tnum truncate" title={`1m / 5m / 15m 平均负载: ${loadStr}`}>Load <span className={highLoad ? 'text-amber-300' : 'text-secondary'}>{loadStr}</span></div>
      </div>

      <div className="console-card rounded-2xl px-3.5 py-3 flex flex-col justify-between gap-2 min-w-0">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0"><span className="w-6 h-6 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 flex items-center justify-center shrink-0"><Cpu className="w-3.5 h-3.5" /></span><span className="text-[11px] font-medium text-secondary truncate">CPU 占用率</span></div>
          <span className={`text-xs font-mono font-semibold tnum shrink-0 ${telemetry.cpuReady ? cpuTone.text : 'text-muted'}`}>{telemetry.cpuReady ? `${cpuPct.toFixed(1)}%` : '采样中…'}</span>
        </div>
        <div className="space-y-1.5">
          {telemetry.cpuReady ? <ProgressBar pct={cpuPct} barClass={cpuTone.bar} /> : <div className="w-full h-1.5 rounded-full bg-slate-900/90 border border-slate-800/80 overflow-hidden"><div className="h-full w-1/3 rounded-full bg-slate-700 animate-pulse" /></div>}
          <div className="text-[11px] text-muted truncate tnum">{telemetry.cpuReady ? `${cores > 0 ? `${cores} 核` : 'CPU'} · ${telemetry.isOpenWrt ? 'OpenWrt 网关' : 'Linux 主机'}` : '正在建立首轮采样基线'}</div>
        </div>
      </div>

      <div className="console-card rounded-2xl px-3.5 py-3 flex flex-col justify-between gap-2 min-w-0">
        <div className="flex items-center justify-between gap-1.5">
          <div className="flex items-center gap-1.5 min-w-0"><span className="w-6 h-6 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 flex items-center justify-center shrink-0"><Server className="w-3.5 h-3.5" /></span><span className="text-[11px] font-medium text-secondary truncate">内存使用</span>{mem?.lowMemory && <Badge tone="warn" className="shrink-0 !px-1.5 !py-0 !text-[10px]">轻量</Badge>}</div>
          <span className={`text-xs font-mono font-semibold tnum shrink-0 ${memTone.text}`}>{mem && mem.totalBytes > 0 ? `${memPct}%` : '—'}</span>
        </div>
        <div className="space-y-1.5">
          <div className="text-xs sm:text-sm font-semibold font-mono text-primary tnum truncate">{mem && mem.totalBytes > 0 ? `${formatBinaryBytes(mem.usedBytes)} / ${formatBinaryBytes(mem.totalBytes)}` : '暂不可用'}</div>
          <ProgressBar pct={mem && mem.totalBytes > 0 ? memPct : 0} barClass={memTone.bar} />
          <div className="text-[11px] font-mono text-muted tnum truncate">{mem && mem.totalBytes > 0 ? (mem.swapTotalBytes > 0 ? `可用 ${formatBinaryBytes(mem.availBytes)} · Swap ${formatBinaryBytes(mem.swapUsedBytes)}` : `可用 ${formatBinaryBytes(mem.availBytes)}`) : '等待内存遥测'}</div>
        </div>
      </div>

      <div className="console-card rounded-2xl px-3.5 py-3 flex flex-col justify-between gap-2 min-w-0">
        <div className="flex items-center justify-between gap-1.5">
          <div className="flex items-center gap-1.5 min-w-0"><span className="w-6 h-6 rounded-lg bg-violet-500/10 border border-violet-500/20 text-violet-400 flex items-center justify-center shrink-0"><HardDrive className="w-3.5 h-3.5" /></span><span className="text-[11px] font-medium text-secondary truncate" title={disk?.mountPath || diskLabel}>{diskLabel}</span></div>
          <span className={`text-xs font-mono font-semibold tnum shrink-0 ${diskTone.text}`}>{disk && disk.totalBytes > 0 ? `${diskPct}%` : '—'}</span>
        </div>
        <div className="space-y-1.5">
          <div className="text-xs sm:text-sm font-semibold font-mono text-primary tnum truncate">{disk && disk.totalBytes > 0 ? `${formatBinaryBytes(disk.usedBytes)} / ${formatBinaryBytes(disk.totalBytes)}` : '暂不可用'}</div>
          <ProgressBar pct={disk && disk.totalBytes > 0 ? diskPct : 0} barClass={diskTone.bar} />
          <div className="text-[11px] font-mono text-muted tnum truncate" title={tmpDisk ? `${disk?.mountPath || '/'} 剩余 ${formatBinaryBytes(disk?.availBytes)} · /tmp 剩余 ${formatBinaryBytes(tmpDisk.availBytes)}` : undefined}>
            {disk && disk.totalBytes > 0 ? (tmpDisk ? `剩 ${formatBinaryBytes(disk.availBytes)} · /tmp ${formatBinaryBytes(tmpDisk.availBytes)}` : `剩余可用 ${formatBinaryBytes(disk.availBytes)}`) : '等待磁盘遥测'}
          </div>
        </div>
      </div>
    </div>
  );
};
