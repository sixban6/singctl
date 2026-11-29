import React, { useEffect, useState } from 'react';
import {
  ArrowUpCircle, CheckCircle2, Edit3, FileText, Gauge, Globe, Play, RefreshCw, RotateCw,
  Save, ShieldCheck, Sparkles, Split, Square, XCircle, Zap,
} from 'lucide-react';
import { ActionModal, formatSocketBytes } from '../../../ui';
import { ServerSocketTuneStatus, ServerStatusResponse, TabKey } from '../../types';

export interface ServiceUpdateState { checked: boolean; hasUpdate: boolean; latestVersion: string; message?: string; }
export type UpdateStateMap = Record<string, ServiceUpdateState>;

const GRADIENTS = {
  emerald: 'from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 shadow-emerald-500/20',
  blue: 'from-blue-500 to-indigo-600 hover:from-blue-400 hover:to-indigo-500 shadow-blue-500/20',
  purple: 'from-purple-500 to-pink-600 hover:from-purple-400 hover:to-pink-500 shadow-purple-500/20',
  amber: 'from-amber-500 to-orange-600 hover:from-amber-400 hover:to-orange-500 shadow-amber-500/20',
};
const BORDERS = {
  emerald: 'bg-emerald-500/10 hover:bg-emerald-500/20 border-emerald-500/30 text-emerald-300',
  blue: 'bg-blue-500/10 hover:bg-blue-500/20 border-blue-500/30 text-blue-300',
  purple: 'bg-purple-500/10 hover:bg-purple-500/20 border-purple-500/30 text-purple-300',
  amber: 'bg-amber-500/10 hover:bg-amber-500/20 border-amber-500/30 text-amber-300',
};

export const UpgradeActionButton: React.FC<{
  service: string; color: 'emerald' | 'blue' | 'purple' | 'amber'; updateStates: UpdateStateMap;
  loading: string | null; onCheckUpdate: (service: string) => void; onExecuteUpgrade: (service: string) => void;
}> = ({ service, color, updateStates, loading, onCheckUpdate, onExecuteUpgrade }) => {
  const info = updateStates[service], isChecking = loading === `${service}-check`, isUpgrading = loading === `${service}-upgrade`;
  if (info?.hasUpdate) {
    return (
      <button onClick={() => onExecuteUpgrade(service)} disabled={isUpgrading} title={`检测到远端新版本 (v${info.latestVersion})，点击立即下载并平滑重启`}
        className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-gradient-to-r ${GRADIENTS[color]} text-white shadow-lg text-xs font-bold`}>
        <ArrowUpCircle className={`w-3.5 h-3.5 ${isUpgrading ? 'animate-spin' : ''}`} /><span>{isUpgrading ? '正在平滑升级...' : `立即升级至 v${info.latestVersion}`}</span>
      </button>
    );
  }
  if (info?.checked && !info.hasUpdate) {
    return (
      <button onClick={() => onCheckUpdate(service)} disabled={isChecking} title="当前核心已是最新稳定版本 (点击可重新探查)"
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-xs font-semibold text-emerald-400">
        <CheckCircle2 className={`w-3.5 h-3.5 ${isChecking ? 'animate-spin' : 'text-emerald-400'}`} /><span>{isChecking ? '探查中...' : '已是最新'}</span>
      </button>
    );
  }
  return (
    <button onClick={() => onCheckUpdate(service)} disabled={isChecking} title="在线检查远端版本更新" className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold ${BORDERS[color]}`}>
      <RefreshCw className={`w-3.5 h-3.5 ${isChecking ? 'animate-spin' : ''}`} /><span>{isChecking ? '检查中...' : '检查更新'}</span>
    </button>
  );
};

const BTN_CLS = 'flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/60 text-xs font-medium text-slate-200 transition-colors';

export const CoreServiceGrid: React.FC<{
  status: ServerStatusResponse | null; loading: string | null; updateStates: UpdateStateMap;
  onCheckUpdate: (service: string) => void; onExecuteUpgrade: (service: string) => void;
  onServiceAction: (service: string, action: 'start' | 'stop' | 'restart' | 'reload') => void;
  onOpenLogs: (service: string) => void; onViewConfig: (service: string) => void;
  onRegenerateMaskSite: () => void; onNavigate?: (tab: TabKey) => void;
}> = ({ status, loading, updateStates, onCheckUpdate, onExecuteUpgrade, onServiceAction, onOpenLogs, onViewConfig, onRegenerateMaskSite, onNavigate }) => {
  const { singbox, caddy, subhub, warp } = status?.services || {};
  const cards: {
    id: 'singbox' | 'caddy' | 'subhub' | 'warp'; upgradeService: string; abbr: string; color: 'emerald' | 'blue' | 'purple' | 'amber';
    abbrCls: string; verCls: string; title: string; subtitle: string; svc?: { running?: boolean; version?: string; uptime?: string; pid?: number | string };
    metrics: { label: string; value: React.ReactNode; valueCls?: string }[]; actions: React.ReactNode;
  }[] = [
    {
      id: 'singbox', upgradeService: 'singbox', abbr: 'SB', color: 'emerald', abbrCls: 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400', verCls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
      title: 'sing-box 代理核心', subtitle: 'VLESS Reality & Shadowsocks 协议承载', svc: singbox,
      metrics: [
        { label: '当前版本', value: singbox?.version || '检测中...', valueCls: 'text-emerald-400 font-semibold' }, { label: '持续运行', value: singbox?.uptime || '-' },
        { label: '监听端口', value: '8443 (Reality) / 2080 (SS)' }, { label: 'SNI 伪装', value: status?.config?.sni || 'swdist.apple.com' },
        { label: '主进程 PID', value: singbox?.pid || '-' }, { label: '进程守护', value: 'systemd (sing-box)' },
      ],
      actions: (
        <>
          <button onClick={() => onServiceAction('singbox', 'restart')} disabled={loading === 'singbox-restart'} className={BTN_CLS}><RotateCw className={`w-3.5 h-3.5 ${loading === 'singbox-restart' ? 'animate-spin text-emerald-400' : ''}`} /><span>重启</span></button>
          <button onClick={() => onServiceAction('singbox', singbox?.running ? 'stop' : 'start')} disabled={loading === 'singbox-start' || loading === 'singbox-stop'} className={BTN_CLS}>{singbox?.running ? <Square className="w-3.5 h-3.5 text-rose-400" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}<span>{singbox?.running ? '停止' : '启动'}</span></button>
          <button onClick={() => onOpenLogs('singbox')} className={BTN_CLS}><FileText className="w-3.5 h-3.5 text-blue-400" /><span>实时日志</span></button>
          <button onClick={() => onViewConfig('singbox')} className={BTN_CLS}><Edit3 className="w-3.5 h-3.5 text-purple-400" /><span>配置编辑</span></button>
        </>
      ),
    },
    {
      id: 'caddy', upgradeService: 'caddy', abbr: 'CA', color: 'blue', abbrCls: 'bg-blue-500/10 border-blue-500/20 text-blue-400', verCls: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
      title: 'Caddy 网关', subtitle: 'Cloudflare DNS 自动化 TLS 与隐蔽路径反代', svc: caddy,
      metrics: [
        { label: '当前版本', value: caddy?.version || '检测中...', valueCls: 'text-blue-400 font-semibold' }, { label: '持续运行', value: caddy?.uptime || '-' },
        { label: '主绑定域名', value: status?.config?.nodeDomain || '-' }, { label: 'Sub-Store 域名', value: status?.config?.substoreDomain || '-' },
        { label: '主进程 PID', value: caddy?.pid || '-' }, { label: '扩展模块', value: 'CF DNS + Layer4' },
      ],
      actions: (
        <>
          <button onClick={() => onServiceAction('caddy', 'reload')} disabled={loading === 'caddy-reload'} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-xs font-semibold text-emerald-300"><RotateCw className={`w-3.5 h-3.5 ${loading === 'caddy-reload' ? 'animate-spin' : ''}`} /><span>热重载 (Reload)</span></button>
          <button onClick={() => onServiceAction('caddy', 'restart')} disabled={loading === 'caddy-restart'} className={BTN_CLS}><RotateCw className="w-3.5 h-3.5" /><span>重启</span></button>
          <button onClick={() => onOpenLogs('caddy')} className={BTN_CLS}><FileText className="w-3.5 h-3.5 text-blue-400" /><span>实时日志</span></button>
          <button onClick={() => onViewConfig('caddy')} className={BTN_CLS}><Edit3 className="w-3.5 h-3.5 text-purple-400" /><span>Caddyfile 编辑</span></button>
          <button onClick={onRegenerateMaskSite} disabled={loading === 'caddy-mask'} title="随机生成全新主题、作者和文章的高熵伪装博客，防御空间测绘与流量指纹" className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-500/10 hover:bg-indigo-500/20 border border-indigo-500/30 text-xs font-semibold text-indigo-300"><Sparkles className={`w-3.5 h-3.5 ${loading === 'caddy-mask' ? 'animate-spin' : ''}`} /><span>换一批伪装站</span></button>
          {status?.config?.nodeDomain && <a href={`https://${status.config.nodeDomain}`} target="_blank" rel="noreferrer" title="在浏览器中直接打开当前 443 伪装回落网站" className={`${BTN_CLS} text-slate-300`}><Globe className="w-3.5 h-3.5 text-cyan-400" /><span>访问回落页</span></a>}
        </>
      ),
    },
    {
      id: 'subhub', upgradeService: 'singctl', abbr: 'SH', color: 'purple', abbrCls: 'bg-purple-500/10 border-purple-500/20 text-purple-400', verCls: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
      title: 'SubHub 订阅中枢', subtitle: 'Go 原生内置多协议聚合与配置转换引擎', svc: subhub,
      metrics: [
        { label: '当前版本', value: subhub?.version || '检测中...', valueCls: 'text-purple-400 font-semibold' }, { label: '持续运行', value: subhub?.uptime || '-' },
        { label: '内网监听', value: '127.0.0.1:3001' }, { label: '主进程 PID', value: subhub?.pid || '-' },
        { label: '进程守护', value: 'systemd (singctl-sub)' }, { label: '运行架构', value: 'Go 原生零容器依赖', valueCls: 'text-emerald-400' },
      ],
      actions: (
        <>
          <button onClick={() => onServiceAction('subhub', 'restart')} disabled={loading === 'subhub-restart'} className={BTN_CLS}><RotateCw className={`w-3.5 h-3.5 ${loading === 'subhub-restart' ? 'animate-spin' : ''}`} /><span>重启服务</span></button>
          <button onClick={() => onServiceAction('subhub', subhub?.running ? 'stop' : 'start')} disabled={loading === 'subhub-start' || loading === 'subhub-stop'} className={BTN_CLS}>{subhub?.running ? <Square className="w-3.5 h-3.5 text-rose-400" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}<span>{subhub?.running ? '停止' : '启动'}</span></button>
          <button onClick={() => onOpenLogs('subhub')} className={BTN_CLS}><FileText className="w-3.5 h-3.5 text-blue-400" /><span>实时日志</span></button>
        </>
      ),
    },
    {
      id: 'warp', upgradeService: 'warp', abbr: 'WP', color: 'amber', abbrCls: 'bg-amber-500/10 border-amber-500/20 text-amber-400', verCls: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
      title: 'Cloudflare WARP 出口', subtitle: 'wireproxy 专属出口 SOCKS5 代理', svc: warp,
      metrics: [
        { label: '当前版本', value: warp?.version || '检测中...', valueCls: 'text-amber-400 font-semibold' }, { label: 'SOCKS5 代理', value: '127.0.0.1:40000' },
        { label: '主进程 PID', value: warp?.pid || '-' }, { label: '进程守护', value: 'systemd (singctl-warp)' },
      ],
      actions: (
        <>
          <button onClick={() => onServiceAction('warp', 'restart')} disabled={loading === 'warp-restart'} className={BTN_CLS}><RotateCw className={`w-3.5 h-3.5 ${loading === 'warp-restart' ? 'animate-spin' : ''}`} /><span>重启 WARP</span></button>
          <button onClick={() => onOpenLogs('warp')} className={BTN_CLS}><FileText className="w-3.5 h-3.5 text-blue-400" /><span>实时日志</span></button>
          {onNavigate && <button type="button" onClick={() => onNavigate('warp')} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-xs font-semibold text-amber-300 ml-auto"><Split className="w-3.5 h-3.5" /><span>配置分流规则 →</span></button>}
        </>
      ),
    },
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      {cards.map((c) => {
        const upd = c.id !== 'subhub' ? updateStates[c.id] : undefined;
        return (
          <div key={c.id} className="p-5 rounded-2xl glass-card flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <div className="flex items-center gap-2.5"><div className={`w-8 h-8 rounded-xl border flex items-center justify-center font-bold font-mono text-sm ${c.abbrCls}`}>{c.abbr}</div><div><h3 className="font-semibold text-white text-base">{c.title}</h3><p className="text-xs text-slate-400">{c.subtitle}</p></div></div>
                <div className="flex items-center gap-2">
                  {c.svc?.version && <span className={`px-2 py-0.5 rounded-md border text-xs font-mono font-medium ${c.verCls}`}>{c.svc.version}</span>}
                  {upd?.hasUpdate && <span className="px-2 py-0.5 rounded-md bg-amber-500/20 text-amber-300 border border-amber-500/30 text-xs font-mono font-medium animate-pulse">新版 v{upd.latestVersion}</span>}
                  <div className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium border ${c.svc?.running ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-rose-500/10 text-rose-400 border-rose-500/20'}`}>{c.svc?.running ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}<span>{c.svc?.running ? 'active (运行中)' : 'inactive'}</span></div>
                </div>
              </div>
              <div className="mt-4 grid grid-cols-2 gap-2 text-xs font-mono">
                {c.metrics.map((m) => <div key={m.label} className="p-2.5 rounded-xl bg-slate-900/60 border border-slate-800"><div className="text-slate-500">{m.label}</div><div className={`mt-0.5 truncate ${m.valueCls || 'text-slate-200'}`}>{m.value}</div></div>)}
              </div>
            </div>
            <div className="mt-5 pt-4 border-t border-slate-800 flex flex-wrap gap-2"><UpgradeActionButton service={c.upgradeService} color={c.color} updateStates={updateStates} loading={loading} onCheckUpdate={onCheckUpdate} onExecuteUpgrade={onExecuteUpgrade} />{c.actions}</div>
          </div>
        );
      })}
    </div>
  );
};

const PRESET_BYTES: Record<'4m' | '8m', number> = { '4m': 4 * 1024 * 1024, '8m': 8 * 1024 * 1024 };
const inferPreset = (st?: ServerSocketTuneStatus): '4m' | '8m' => !st || st.rmemDefault >= PRESET_BYTES['8m'] ? '8m' : st.rmemDefault === PRESET_BYTES['4m'] ? '4m' : st.recommendedRmemDefault <= PRESET_BYTES['4m'] ? '4m' : '8m';

export const KernelAndSniGrid: React.FC<{
  status: ServerStatusResponse | null; enablingBBR: boolean; onEnableBBR: () => void;
  applyingSockTune: boolean; onApplySocketTune: (defaultPreset: 'auto' | '4m' | '8m') => void;
  editingSNI: boolean; setEditingSNI: (v: boolean) => void; sniInput: string;
  setSniInput: (v: string) => void; updatingSNI: boolean; onSaveSNI: () => void;
}> = ({ status, enablingBBR, onEnableBBR, applyingSockTune, onApplySocketTune, editingSNI, setEditingSNI, sniInput, setSniInput, updatingSNI, onSaveSNI }) => {
  const st = status?.system?.socketTune;
  const [selectedPreset, setSelectedPreset] = useState<'4m' | '8m'>(() => inferPreset(st));
  useEffect(() => { setSelectedPreset(inferPreset(st)); }, [st?.rmemDefault, st?.recommendedRmemDefault]);
  const targetDefaultBytes = PRESET_BYTES[selectedPreset], presetChanged = Boolean(st?.supported && st.rmemDefault !== targetDefaultBytes), allReady = Boolean(st?.optimal && !presetChanged);

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
      {st?.supported ? (
        <div className="p-5 rounded-2xl glass-card flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2.5"><div className="p-2 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"><Gauge className="w-5 h-5" /></div><div><h3 className="font-semibold text-white text-base">内核网络加速 · BBR & QUIC 缓冲</h3><p className="text-xs text-slate-400">TCP BBR 拥塞控制与 Caddy L4 UDP 默认缓冲调优 ({st.totalMemMb || '-'} MB RAM)</p></div></div>
              <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium border shrink-0 ${st.optimal ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : st.defaultBottleneck ? 'bg-rose-500/10 text-rose-400 border-rose-500/25' : 'bg-amber-500/10 text-amber-400 border-amber-500/20'}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${st.optimal ? 'bg-emerald-400' : st.defaultBottleneck ? 'bg-rose-400' : 'bg-amber-400'}`} /><span>{st.optimal ? '全项已优化' : st.defaultBottleneck ? 'UDP 缓冲瓶颈' : '可优化'}</span>
              </span>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2.5 text-xs font-mono">
              {[
                { label: 'TCP 拥塞 / 队列', cls: st.bbrEnabled && st.qdiscOptimal ? 'text-emerald-400' : 'text-amber-400', val: `${st.tcpCongestion || '-'} + ${st.defaultQdisc || '-'}` },
                { label: '缓冲上限 (max)', cls: st.maxBufferOptimal ? 'text-emerald-400' : 'text-amber-400', val: <>{formatSocketBytes(st.rmemMax)}{!st.maxBufferOptimal && <span className="text-slate-400 font-normal"> → {formatSocketBytes(st.recommendedRmemMax)}</span>}</> },
                { label: '默认缓冲 (Caddy L4 UDP)', cls: st.defaultBottleneck ? 'text-rose-400' : 'text-emerald-400', val: <>{formatSocketBytes(st.rmemDefault)}{st.defaultBottleneck && <span className="text-slate-400 font-normal"> → {formatSocketBytes(targetDefaultBytes)}</span>}</> },
                { label: 'UDP RcvbufErrors', cls: st.udpRcvbufErrors > 0 ? 'text-amber-400' : 'text-emerald-400', val: st.udpRcvbufErrors.toLocaleString() },
              ].map((m) => <div key={m.label} className="rounded-xl bg-slate-950/60 border border-slate-800/80 px-3 py-2"><div className="text-[11px] text-slate-500">{m.label}</div><div className={`mt-0.5 font-semibold ${m.cls}`}>{m.val}</div></div>)}
            </div>
            {st.defaultBottleneck && <p className="mt-2.5 text-[11px] text-rose-300/90 leading-relaxed bg-rose-500/10 border border-rose-500/20 rounded-xl px-3 py-2">Caddy 以非特权用户反代 UDP 443 时会继承内核默认缓冲（当前仅 {formatSocketBytes(st.rmemDefault)}），突发大流量极易溢出丢包；提升至 4–8 MB 并平滑重载 Caddy 可显著降低丢包并提速。</p>}
            <div className="mt-3 flex items-center justify-between gap-2 flex-wrap">
              <span className="text-[11px] text-slate-400">Caddy UDP 默认缓冲档位:</span>
              <div className="flex items-center gap-1.5">
                {(['4m', '8m'] as const).map((preset) => <button key={preset} type="button" disabled={applyingSockTune} onClick={() => setSelectedPreset(preset)} className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-medium border ${selectedPreset === preset ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40' : 'bg-slate-900/70 text-slate-400 border-slate-800 hover:text-white hover:border-slate-700'}`}>{preset === '4m' ? '4 MB (省内存)' : '8 MB (高吞吐推荐)'}</button>)}
              </div>
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between gap-3">
            <span className="text-[11px] text-slate-500">{allReady ? st.summary : '应用后将在 1 秒内平滑重载 Caddy 使新 UDP 默认缓冲生效'}</span>
            <button type="button" onClick={() => onApplySocketTune(selectedPreset)} disabled={applyingSockTune || allReady} className={`shrink-0 flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold ${allReady ? 'bg-slate-800/60 text-emerald-400 border border-emerald-500/20 cursor-default' : 'bg-emerald-500 hover:bg-emerald-600 text-slate-950 shadow-md shadow-emerald-500/20'}`}>
              {applyingSockTune ? <><RefreshCw className="w-3.5 h-3.5 animate-spin" /><span>正在优化并重载...</span></> : allReady ? <><CheckCircle2 className="w-3.5 h-3.5" /><span>全项已优化</span></> : <><Zap className="w-3.5 h-3.5" /><span>{st.optimal && presetChanged ? `切换至 ${selectedPreset.toUpperCase()} 并重载 Caddy` : '一键优化并重载 Caddy'}</span></>}
            </button>
          </div>
        </div>
      ) : (
        <div className="p-5 rounded-2xl glass-card flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2.5"><div className="p-2 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"><ShieldCheck className="w-5 h-5" /></div><div><h3 className="font-semibold text-white text-base">Google BBR 拥塞控制</h3><p className="text-xs text-slate-400">内核层 TCP 加速与抗丢包算法</p></div></div>
              <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium border ${status?.system?.bbr ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-amber-500/10 text-amber-400 border-amber-500/20'}`}><span className={`w-1.5 h-1.5 rounded-full ${status?.system?.bbr ? 'bg-emerald-400' : 'bg-amber-400'}`} /><span>{status?.system?.bbr ? 'BBR 已开启' : '未开启'}</span></span>
            </div>
            <p className="text-xs text-slate-400 mt-3 leading-relaxed">{status?.system?.bbr ? '内核已启用 Google BBR 拥塞控制算法，大幅优化跨国高延迟与弱网长距离丢包，跑满服务器峰值带宽。' : '检测到内核尚未启用 BBR 算法，建议一键开启以大幅提升海外连接速度与抗丢包能力。'}</p>
          </div>
          <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between">
            <span className="text-xs text-slate-500 font-mono">状态: {status?.system?.bbr ? '运行中 (fq + bbr)' : '默认算法 (cubic)'}</span>
            <button onClick={onEnableBBR} disabled={enablingBBR || status?.system?.bbr} className={`flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold ${status?.system?.bbr ? 'bg-slate-800/60 text-emerald-400 border border-emerald-500/20 cursor-default' : 'bg-emerald-500 hover:bg-emerald-600 text-slate-950 shadow-md shadow-emerald-500/20'}`}>
              {enablingBBR ? <><RefreshCw className="w-3.5 h-3.5 animate-spin" /><span>正在配置 BBR...</span></> : status?.system?.bbr ? <><CheckCircle2 className="w-3.5 h-3.5" /><span>BBR 加速已就绪</span></> : <><Zap className="w-3.5 h-3.5" /><span>一键开启 BBR</span></>}
            </button>
          </div>
        </div>
      )}

      <div className="p-5 rounded-2xl glass-card flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2.5"><div className="p-2 rounded-xl bg-purple-500/10 text-purple-400 border border-purple-500/20"><Zap className="w-5 h-5" /></div><div><h3 className="font-semibold text-white text-base">Reality 目标伪装与探测防御</h3><p className="text-xs text-slate-400">TLS 握手伪装域名 (SNI)</p></div></div>
            <span className="px-2.5 py-1 rounded-full text-xs font-mono font-medium bg-purple-500/10 text-purple-400 border border-purple-500/20">TLS 1.3 拟态</span>
          </div>
          <p className="text-xs text-slate-400 mt-3 leading-relaxed">伪装 TLS 握手域名，使 TLS 握手特征与官方分发站点的正常访问保持高度一致。</p>
          {editingSNI ? (
            <div className="mt-3 space-y-2">
              <input type="text" value={sniInput} onChange={(e) => setSniInput(e.target.value)} placeholder="例如: swdist.apple.com" className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs font-mono text-emerald-400 focus:outline-none focus:border-purple-500" />
              <div className="flex flex-wrap gap-1.5">{['swdist.apple.com', 'gateway.icloud.com', 'itunes.apple.com'].map((s) => <button key={s} type="button" onClick={() => setSniInput(s)} className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700">{s}</button>)}</div>
            </div>
          ) : (
            <div className="mt-3 text-xs font-mono text-slate-300 bg-slate-950/60 px-3 py-2 rounded-xl border border-slate-800"><span className="text-slate-500">当前伪装域名: </span><span className="text-emerald-400 font-semibold">{status?.config?.sni || 'swdist.apple.com'}</span></div>
          )}
        </div>
        <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between">
          <span className="text-[11px] text-slate-500">修改后将自动重载网关、节点核心并同步更新订阅</span>
          {editingSNI ? (
            <div className="flex items-center gap-2"><button onClick={() => setEditingSNI(false)} className="px-3 py-1.5 rounded-xl text-xs text-slate-400 hover:text-white hover:bg-slate-800">取消</button><button onClick={onSaveSNI} disabled={updatingSNI || !sniInput.trim()} className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-purple-500 hover:bg-purple-600 text-white font-semibold text-xs shadow-md shadow-purple-500/20 disabled:opacity-50">{updatingSNI && <RefreshCw className="w-3 h-3 animate-spin" />}<span>保存并应用</span></button></div>
          ) : <button onClick={() => { setSniInput(status?.config?.sni || 'swdist.apple.com'); setEditingSNI(true); }} className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium text-xs">修改伪装域名</button>}
        </div>
      </div>
    </div>
  );
};

export const ConfigEditorModal: React.FC<{
  viewingConfig: { service: string; path: string; content: string }; editedConfig: string;
  setEditedConfig: (v: string) => void; savingConfig: boolean; onClose: () => void; onSave: () => void;
}> = ({ viewingConfig, editedConfig, setEditedConfig, savingConfig, onClose, onSave }) => (
  <ActionModal open onClose={onClose} maxWidthClass="max-w-4xl" icon={<Edit3 className="w-4 h-4 text-emerald-400" />}
    title={<span className="flex items-center gap-2"><span>在线配置编辑</span><span className="text-xs px-2 py-0.5 rounded-md bg-slate-800 text-slate-400 font-mono">{viewingConfig.service}</span></span>}
    subtitle={<span className="font-mono">{viewingConfig.path}</span>}
    footer={<div className="w-full flex items-center justify-between"><span className="text-xs text-slate-500 font-mono">{editedConfig.split('\n').length} 行 · {new Blob([editedConfig]).size} 字节</span><div className="flex items-center gap-2.5"><button onClick={onClose} className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium">取消</button><button onClick={onSave} disabled={savingConfig} className="flex items-center gap-1.5 px-5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-semibold shadow-lg shadow-emerald-500/20 disabled:opacity-50"><Save className={`w-3.5 h-3.5 ${savingConfig ? 'animate-spin' : ''}`} /><span>{savingConfig ? '正在校验并重载...' : '保存并重载服务'}</span></button></div></div>}>
    <p className="text-[11px] text-slate-500 font-mono">💡 保存时将自动进行语法校验并重载服务；原配置会自动备份为 .bak 文件</p>
    <textarea value={editedConfig} onChange={(e) => setEditedConfig(e.target.value)} spellCheck={false} rows={20} className="w-full bg-slate-950 border border-slate-800/80 rounded-2xl p-4 font-mono text-xs text-emerald-300/90 leading-relaxed focus:outline-none focus:border-emerald-500/50 resize-none selection:bg-emerald-500/30" />
  </ActionModal>
);

export const ClientSyncNoticeModal: React.FC<{ onClose: () => void }> = ({ onClose }) => (
  <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fade-in">
    <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl p-6 text-center space-y-4">
      <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 flex items-center justify-center mx-auto"><CheckCircle2 className="w-6 h-6" /></div>
      <div>
        <h4 className="text-base font-bold text-white">服务端核心配置已生效</h4>
        <p className="text-xs text-slate-300 mt-2 leading-relaxed">Reality 伪装 SNI / 核心服务配置已在 VPS 完成热重载并同步至 Sub-Store。</p>
        <div className="mt-3 p-3 rounded-xl bg-slate-950 border border-slate-800 text-left text-xs text-amber-300 flex items-start gap-2"><span className="text-base leading-none">📱</span><span><strong>重要提醒</strong>：请在您的手机/电脑客户端（如 Shadowrocket、Clash Verge、Sing-box 等）中点击<strong>【更新订阅】</strong>，以拉取最新节点连接参数！</span></div>
      </div>
      <button onClick={onClose} className="w-full py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shadow-lg shadow-emerald-500/20">我知道了，已了解</button>
    </div>
  </div>
);
