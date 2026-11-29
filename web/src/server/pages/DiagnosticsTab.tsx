import React, { useState } from 'react';
import { Activity, AlertTriangle, ArrowUpDown, Bot, CheckCircle2, ChevronDown, ChevronUp, Globe, PlaySquare, RefreshCw, Search, Shield, Sparkles, Split, Tv } from 'lucide-react';
import { ExitProfile, MediaUnlockReport, ReturnSummary, ServerStatusResponse, TabKey, WarpDiagnoseResponse } from '../types';
import { api } from '../api';
import { useAsyncAction } from '../../hooks';
import { useToast } from '../../ui';

const formatRTT = (ns?: number) => (!ns || ns <= 0 ? '-' : `${(ns / 1_000_000).toFixed(1)} ms`);

const ExitProfileCard: React.FC<{ profile: ExitProfile; isWarp: boolean }> = ({ profile, isWarp }) => {
  const checks = [
    { icon: Bot, iconCls: 'text-emerald-400', title: 'ChatGPT / OpenAI', res: profile.openai, ok: `解锁 ${profile.openai.region ? `[${profile.openai.region}]` : ''}`, fail: '受限', failCls: 'text-rose-400' },
    { icon: Tv, iconCls: 'text-rose-400', title: 'Netflix (奈飞)', res: profile.netflix, ok: '完整解锁', partial: '自制剧', fail: '未解锁', failCls: 'text-rose-400' },
    { icon: PlaySquare, iconCls: 'text-red-400', title: 'YouTube Premium', res: profile.youtube, ok: '原生支持', fail: '受限', failCls: 'text-rose-400' },
    { icon: Globe, iconCls: 'text-blue-400', title: 'Disney+', res: profile.disney, ok: '支持访问', fail: '受阻', failCls: 'text-rose-400' },
    { icon: Search, iconCls: 'text-amber-400', title: 'Google 搜索', res: profile.google, ok: '无验证码', fail: '需验证码', failCls: 'text-amber-400' },
  ];
  return (
    <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-3">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2.5 border-b border-slate-800/80">
        <div className="flex items-center gap-2">
          <div className={`p-1.5 rounded-lg border ${isWarp ? 'bg-amber-500/10 text-amber-400 border-amber-500/20' : 'bg-blue-500/10 text-blue-400 border-blue-500/20'}`}>{isWarp ? <Shield className="w-4 h-4" /> : <Globe className="w-4 h-4" />}</div>
          <div><span className="font-bold text-white text-xs sm:text-sm">{profile.name}</span>{profile.exitIP && <span className="ml-2 font-mono text-[11px] text-slate-400">IP: <span className="text-slate-200">{profile.exitIP}</span> {profile.exitLoc ? `(${profile.exitLoc})` : ''}</span>}</div>
        </div>
        <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${profile.available ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-slate-800 text-slate-400 border-slate-700'}`}>{profile.available ? '在线就绪' : '未启用 / 未启动'}</span>
      </div>
      {!profile.available ? <div className="py-3 text-center text-xs text-slate-400 font-mono">{profile.errorReason || '该出口未启动或端口未监听'}</div> : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {checks.map((c) => {
            const Icon = c.icon, statusText = c.res.status === 'unlocked' ? c.ok : c.res.status === 'partially_unlocked' && c.partial ? c.partial : c.fail;
            const statusCls = c.res.status === 'unlocked' ? 'text-emerald-400' : c.res.status === 'partially_unlocked' && c.partial ? 'text-amber-400' : c.failCls;
            return (
              <div key={c.title} className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800/80 flex items-start gap-2">
                <Icon className={`w-4 h-4 mt-0.5 shrink-0 ${c.iconCls}`} />
                <div className="flex-1 min-w-0"><div className="flex items-center justify-between"><span className="font-semibold text-xs text-white">{c.title}</span><span className={`text-[10px] font-semibold font-mono ${statusCls}`}>{statusText}</span></div><p className="text-[11px] text-slate-400 truncate mt-0.5">{c.res.details || '-'}</p></div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

export const DiagnosticsTab: React.FC<{ status: ServerStatusResponse | null; onNavigate?: (tab: TabKey) => void }> = ({ onNavigate }) => {
  const { success, error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [warpData, setWarpData] = useState<WarpDiagnoseResponse | null>(null), [returnSummary, setReturnSummary] = useState<ReturnSummary | null>(null);
  const [showHops, setShowHops] = useState<Record<number, boolean>>({}), [unlockData, setUnlockData] = useState<MediaUnlockReport | null>(null);
  const testingReturn = isKeyBusy('ret'), testingWarp = isKeyBusy('warp'), testingUnlock = isKeyBusy('unlock');

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-2xl glass-card">
        <div className="flex items-center gap-2 text-emerald-400 text-xs font-semibold uppercase tracking-wider mb-2"><ArrowUpDown className="w-3.5 h-3.5" /><span>三网回程质量诊断</span></div>
        <h2 className="text-xl font-bold text-white tracking-tight">三网回程线路探测</h2>
        <p className="text-xs text-slate-400 mt-1 max-w-2xl">并发向中国电信 (163/CN2)、中国联通 (4837/9929)、中国移动 (CMI/CMIN2) 国内核心节点发起轻量路由追踪与 Ping 丢包探测</p>
        <div className="mt-5">
          <button onClick={() => void run('ret', () => api.getNetReturn(), { errorMessage: '回程测试失败', successMessage: '三网回程测试完成', onSuccess: setReturnSummary })} disabled={testingReturn}
            className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shadow-lg shadow-emerald-500/20 disabled:opacity-50">
            <RefreshCw className={`w-4 h-4 ${testingReturn ? 'animate-spin' : ''}`} /><span>{testingReturn ? '正在探测三网骨干节点线路...' : '开始三网回程测试'}</span>
          </button>
        </div>
        {returnSummary && (
          <div className="mt-6 space-y-4 animate-fade-in">
            <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono"><span className="text-slate-400">探测源 IP:</span><span className="text-slate-200 font-semibold">{returnSummary.server_ip || returnSummary.serverIp || '本机公网'}</span></div>
              <div className="text-xs font-semibold text-emerald-400 font-mono bg-emerald-500/10 px-3 py-1 rounded-lg border border-emerald-500/20">{returnSummary.summary}</div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {returnSummary.results.map((r, i) => {
                const loss = r.loss_rate ?? r.lossRate ?? 0, hops = r.key_hops || r.keyHops;
                return (
                  <div key={i} className="p-4 rounded-xl bg-slate-950/60 border border-slate-800/80 flex flex-col justify-between">
                    <div>
                      <div className="flex items-center justify-between mb-2"><span className="text-xs font-bold text-white">{r.name}</span><span className="text-[10px] px-2 py-0.5 rounded-md bg-slate-900 text-slate-300 font-mono border border-slate-800">{r.city}</span></div>
                      <div className="space-y-1.5 text-xs font-mono mt-3">
                        <div className="flex justify-between"><span className="text-slate-500">骨干识别</span><span className="text-emerald-400 font-semibold">{r.route_name || r.routeName || '普通回程'}</span></div>
                        <div className="flex justify-between"><span className="text-slate-500">平均延迟</span><span className="text-slate-200">{formatRTT(r.avg_rtt ?? r.avgRtt)}</span></div>
                        <div className="flex justify-between"><span className="text-slate-500">丢包率</span><span className={loss > 5 ? 'text-rose-400 font-bold' : 'text-slate-300'}>{loss.toFixed(1)}%</span></div>
                      </div>
                    </div>
                    {hops && hops.length > 0 && (
                      <div className="mt-3 pt-2.5 border-t border-slate-800/60">
                        <button onClick={() => setShowHops((p) => ({ ...p, [i]: !p[i] }))} className="text-[11px] text-slate-400 hover:text-white flex items-center gap-1 font-mono"><span>沿途跳点 ({hops.length})</span>{showHops[i] ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}</button>
                        {showHops[i] && <div className="mt-2 text-[10px] font-mono text-slate-400 space-y-1 bg-slate-900/60 p-2 rounded-lg">{hops.map((h, k) => <div key={k} className="truncate">• {h}</div>)}</div>}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      <div className="p-6 rounded-2xl glass-card">
        <div className="flex items-center gap-2 text-blue-400 text-xs font-semibold uppercase tracking-wider mb-2"><Activity className="w-3.5 h-3.5" /><span>WARP 出口实测</span></div>
        <h3 className="text-xl font-bold text-white tracking-tight">Cloudflare WARP 出口探测</h3>
        <p className="text-xs text-slate-400 mt-1 max-w-2xl">模拟流量经由本地 wireproxy SOCKS5 代理出海，检测落地的 Anycast IPv4/IPv6 与流媒体解锁定位</p>
        <div className="mt-5">
          <button onClick={() => void run('warp', () => api.getWarpDiagnose(), { errorMessage: '探测失败', onSuccess: (res) => { setWarpData(res); if (res.connected) success('WARP 出口探测成功'); else error('WARP 出口未连接或未响应'); } })} disabled={testingWarp}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/60 text-slate-200 text-xs font-semibold disabled:opacity-50">
            <RefreshCw className={`w-3.5 h-3.5 ${testingWarp ? 'animate-spin text-blue-400' : ''}`} /><span>{testingWarp ? '正在测试出口...' : '探测 WARP 落地 IP'}</span>
          </button>
        </div>
        {warpData && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-5 animate-fade-in">
            <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800"><span className="text-xs text-slate-400">WARP 状态</span><div className="flex items-center gap-2 mt-2">{warpData.connected ? <><CheckCircle2 className="w-4 h-4 text-emerald-400" /><span className="text-sm font-bold text-emerald-400 font-mono">已连通 (ON)</span></> : <><AlertTriangle className="w-4 h-4 text-rose-400" /><span className="text-sm font-bold text-rose-400 font-mono">未连通</span></>}</div></div>
            {[['出口公网 IP', warpData.ip || '未知', 'text-xs sm:text-sm text-white break-all', warpData.ip || ''], ['出口地理位置', warpData.loc ? `${warpData.loc} (区域代码)` : '未知', 'text-sm text-white', undefined], ['Trace 延时', warpData.latencyMs ? `${warpData.latencyMs} ms` : '-', 'text-sm text-emerald-400', undefined]].map(([label, val, cls, title]) => (
              <div key={String(label)} className="p-4 rounded-xl bg-slate-950/70 border border-slate-800"><span className="text-xs text-slate-400">{label}</span><div className={`font-bold font-mono mt-2 ${cls}`} title={title ? String(title) : undefined}>{val}</div></div>
            ))}
          </div>
        )}
      </div>

      <div className="p-6 rounded-2xl glass-card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2 text-purple-400 text-xs font-semibold uppercase tracking-wider mb-1"><Sparkles className="w-3.5 h-3.5" /><span>原生流媒体与 AI 出口解锁能力</span></div>
            <h3 className="text-xl font-bold text-white tracking-tight">海外流媒体与 AI 关键服务解锁画像</h3>
            <p className="text-xs text-slate-400 mt-0.5">实测当前落地出口对 ChatGPT / OpenAI、Netflix、YouTube Premium、Disney+ 以及 Google 搜索风控状态</p>
          </div>
          <button onClick={() => void run('unlock', () => api.getMediaUnlock(), { errorMessage: '解锁探测失败', successMessage: '全球边缘多点出口画像与服务连通性探测完成', onSuccess: setUnlockData })} disabled={testingUnlock}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/30 text-purple-200 text-xs font-semibold self-start sm:self-auto disabled:opacity-50">
            <RefreshCw className={`w-3.5 h-3.5 ${testingUnlock ? 'animate-spin' : ''}`} /><span>{testingUnlock ? '正在深度探测海外服务...' : '开始解锁测试'}</span>
          </button>
        </div>
        {unlockData ? (
          <div className="mt-5 space-y-4 animate-fade-in">
            <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center justify-between gap-2">
              <span>探测时间: {unlockData.testedAt}</span>
              <div className="flex items-center gap-3"><span className="text-purple-300">双出口链路对比 (VPS 原生 vs WARP 分流)</span>{onNavigate && <button type="button" onClick={() => onNavigate('warp')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-300 font-sans font-semibold"><Split className="w-3 h-3" /><span>前往 WARP 分流中心 →</span></button>}</div>
            </div>
            <ExitProfileCard profile={unlockData.direct} isWarp={false} />
            <ExitProfileCard profile={unlockData.warp} isWarp />
          </div>
        ) : (
          <div className="mt-5 p-6 rounded-xl bg-slate-950/40 border border-slate-800/80 text-center">
            <Sparkles className="w-8 h-8 text-purple-400 mx-auto mb-2 opacity-70" /><div className="text-sm font-semibold text-slate-300">尚未执行流媒体与 AI 出口解锁诊断</div>
            <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">点击上方【开始解锁测试】按钮，后台将并发测试【VPS 原生出口】与【WARP 分流出口】对 ChatGPT、Netflix、Disney+ 等主流海外平台的访问与抗风控能力。</p>
          </div>
        )}
      </div>
    </div>
  );
};
