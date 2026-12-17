import React, { useRef, useState } from 'react';
import {
  Activity, AlertCircle, ArrowRight, Check, Globe, LayoutDashboard, Link2,
  Lock, LogOut, MoreHorizontal, Network, Radar, Radio, Server, Shield, ShieldCheck, Split, Terminal, User, X,
} from 'lucide-react';
import { api } from '../api';
import { SERVER_TAB_KEYS, ServerStatusResponse, TabKey } from '../types';

export { SERVER_TAB_KEYS };
export type { TabKey };

export const Header: React.FC<{ status: ServerStatusResponse | null; onLogout: () => void; lastOk?: Date | null; linkDown?: boolean }> = ({ status, onLogout, lastOk, linkDown }) => {
  const nodeDomain = status?.config?.nodeDomain || status?.config?.substoreDomain || 'Node Fleet';
  const username = status?.admin?.username || 'singctl';
  const memPercent = status?.system?.memUsagePercent || '0%';
  const loadAvg = status?.system?.loadAvg ? status.system.loadAvg.split(',')[0] : '0.00';
  const ver = status?.version || '1.0.0';
  return (
    <header className="sticky top-0 z-40 w-full border-b border-slate-800/80 bg-slate-950/80 backdrop-blur-xl pt-safe">
      <div className="max-w-[1440px] mx-auto px-page-safe h-14 sm:h-16 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          <div className="w-8 h-8 sm:w-9 sm:h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0 glow-green"><Activity className="w-4 h-4 sm:w-5 sm:h-5 text-emerald-400" /></div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 sm:gap-2">
              <span className="font-bold text-sm sm:text-base tracking-tight text-white whitespace-nowrap shrink-0">服务端控制台</span>
              <span title={`v${ver}`} className="text-[10px] sm:text-xs px-1.5 sm:px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-mono font-medium max-w-[96px] sm:max-w-none truncate">
                <span className="sm:hidden">v{ver.replace(/\+.*$/, '')}</span><span className="hidden sm:inline">v{ver}</span>
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-mono truncate max-w-[140px] sm:max-w-xs">{nodeDomain}</p>
          </div>
        </div>
        <div className="flex items-center gap-2 sm:gap-3 shrink-0">
          <div className="hidden md:flex items-center gap-2 text-xs font-mono text-slate-400">
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800"><span className="text-slate-400">负载</span><span className="text-slate-200 font-semibold">{loadAvg}</span></div>
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800"><span className="text-slate-400">内存</span><span className="text-slate-200 font-semibold">{memPercent}</span></div>
            <div className="hidden xl:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800"><span className="text-slate-400">{linkDown ? '上次刷新' : '刷新'}</span><span className="text-slate-200 font-semibold">{lastOk ? lastOk.toLocaleTimeString() : '--'}</span></div>
            {status?.system?.bbr && <div className="flex items-center gap-1 px-2 py-1 rounded-lg bg-emerald-950/40 border border-emerald-500/20 text-emerald-400 font-medium"><ShieldCheck className="w-3.5 h-3.5" /><span>BBR</span></div>}
          </div>
          <div className="flex md:hidden items-center gap-1 px-2 py-1 rounded-lg bg-slate-900/90 border border-slate-800 text-[10px] font-mono text-slate-300"><span>{memPercent}</span></div>
          <div className="flex items-center gap-1.5 sm:gap-2 pl-2 border-l border-slate-800">
            <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300"><User className="w-3.5 h-3.5 text-emerald-400" /><span className="font-semibold">{username}</span></div>
            <button onClick={onLogout} title="退出登录 (关闭浏览器亦自动登出)" className="flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/20 text-rose-300 text-xs font-medium"><LogOut className="w-3.5 h-3.5" /><span className="hidden sm:inline">退出</span></button>
          </div>
        </div>
      </div>
    </header>
  );
};

export const LoginModal: React.FC<{ isOpen: boolean; onSuccess: (username: string) => void }> = ({ isOpen, onSuccess }) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const abortRef = useRef<AbortController | null>(null);
  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErrorMsg('');
    try { onSuccess((await api.login(username.trim(), password, ctrl.signal)).username); }
    catch (err: unknown) { if (!ctrl.signal.aborted) setErrorMsg(err instanceof Error && err.message ? err.message : '用户名或密码错误'); }
    finally { if (abortRef.current === ctrl) { abortRef.current = null; setLoading(false); } }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center modal-safe bg-slate-950/85 backdrop-blur-xl">
      <div className="bg-slate-900/90 border border-slate-800 rounded-3xl p-7 max-w-sm w-full shadow-2xl relative overflow-hidden">
        <div className="absolute top-0 right-0 w-32 h-32 bg-emerald-500/10 rounded-full blur-2xl pointer-events-none" />
        <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 mb-4 glow-green"><Activity className="w-6 h-6" /></div>
        <h3 className="text-xl font-bold text-white tracking-tight">管理后台身份验证</h3>
        <p className="text-xs text-slate-400 mt-1">请输入管理员账号和强密码以解锁控制面板</p>
        {errorMsg && <div className="mt-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs flex items-center gap-2"><AlertCircle className="w-4 h-4 shrink-0" /><span>{errorMsg}</span></div>}
        <form onSubmit={handleSubmit} className="mt-5 space-y-3.5">
          {([
            { label: '管理员账号', icon: User, type: 'text', value: username, set: setUsername, placeholder: '请输入用户名', autoFocus: true },
            { label: '管理密码', icon: Lock, type: 'password', value: password, set: setPassword, placeholder: '请输入密码', autoFocus: false },
          ] as const).map((f) => (
            <div key={f.label}>
              <label className="block text-xs font-medium text-slate-300 mb-1">{f.label}</label>
              <div className="relative">
                <f.icon className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
                <input type={f.type} value={f.value} onChange={(e) => f.set(e.target.value)} placeholder={f.placeholder} required autoFocus={f.autoFocus} className="w-full bg-slate-950/80 border border-slate-800 rounded-xl pl-10 pr-3.5 py-2.5 text-xs text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500 font-mono" />
              </div>
            </div>
          ))}
          <div className="pt-2 space-y-2">
            <button type="submit" disabled={loading} className="w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-semibold text-xs shadow-lg shadow-emerald-500/20 disabled:opacity-50"><span>{loading ? '正在验证...' : '登录管理后台'}</span><ArrowRight className="w-4 h-4" /></button>
            {loading && <button type="button" onClick={() => { abortRef.current?.abort(); abortRef.current = null; setLoading(false); setErrorMsg('已取消当前请求，请重新点击登录'); }} className="w-full py-1.5 rounded-lg text-[11px] font-mono text-slate-400 hover:text-slate-200">长时间无响应？点击中断并重试</button>}
          </div>
        </form>
        <p className="text-[11px] text-slate-500 text-center mt-5">🔒 纯会话保护 · 浏览器关闭自动退出</p>
      </div>
    </div>
  );
};

const TABS: { key: TabKey; label: string; shortLabel: string; icon: React.ComponentType<{ className?: string }>; desc: string }[] = [
  { key: 'overview', label: '总览与监控', shortLabel: '总览', icon: LayoutDashboard, desc: '实时流量遥测、健康评分与解锁看板' },
  { key: 'connections', label: '连接与封禁管控', shortLabel: '连接', icon: Radio, desc: '代理隧道、宿主机外网会话实时透视与一键踢断封禁' },
  { key: 'services', label: '核心服务管控', shortLabel: '服务', icon: Server, desc: '四核守护进程生命周期与配置在线编辑' },
  { key: 'warp', label: 'WARP 智能分流', shortLabel: 'WARP 分流', icon: Split, desc: 'MissAV / AI / 流媒体秒切 WARP 与实时连接调度' },
  { key: 'subscriptions', label: '节点与订阅分发', shortLabel: '订阅', icon: Link2, desc: '全平台订阅链接、防盗刷审计与二维码' },
  { key: 'fleet', label: '全球节点舰队', shortLabel: '舰队', icon: Network, desc: '新机零配置开荒、全网体检与凭据换血' },
  { key: 'security', label: '安全与自愈中心', shortLabel: '安全自愈', icon: Shield, desc: '三层漏洞自动热修复、隐蔽入口与防爆破' },
  { key: 'camouflage', label: '伪装与抗探测评估', shortLabel: '伪装评估', icon: Radar, desc: '五维黑盒协议特征审讯、源站比对与双栈证书核验' },
  { key: 'diagnostics', label: '回程链路探测', shortLabel: '回程', icon: Globe, desc: '三网回程路由追踪 (CN2 GIA / 9929 / CMI)' },
  { key: 'logs', label: '终端实时日志', shortLabel: '日志', icon: Terminal, desc: 'SSE 零轮询彩色实时服务日志流' },
];

export const Navigation: React.FC<{ currentTab: TabKey; onChangeTab: (tab: TabKey) => void; onHoverTab?: (tab: TabKey) => void }> = ({ currentTab, onChangeTab, onHoverTab }) => {
  const [moreOpen, setMoreOpen] = useState(false);
  const primaryMobileTabs = TABS.slice(0, 4);
  const overflowMobileTabs = TABS.slice(4);
  const activeOverflowTab = overflowMobileTabs.find((t) => t.key === currentTab);
  return (
    <>
      <nav className="hidden md:flex items-center gap-1.5 lg:gap-2 border-b border-slate-800/80 overflow-x-auto py-2 no-scrollbar">
        {TABS.map((tab) => {
          const active = currentTab === tab.key;
          return (
            <button key={tab.key} onMouseEnter={() => onHoverTab?.(tab.key)} onTouchStart={() => onHoverTab?.(tab.key)} onClick={() => onChangeTab(tab.key)} className={`flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs lg:text-sm font-medium whitespace-nowrap transition-all duration-150 ${active ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 shadow-sm' : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/60 border border-transparent'}`}>
              <tab.icon className={`w-4 h-4 ${active ? 'text-emerald-400' : 'text-slate-400'}`} /><span>{tab.label}</span>
            </button>
          );
        })}
      </nav>
      {activeOverflowTab && (
        <div className="md:hidden flex items-center justify-between px-3.5 py-2 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-300">
          <div className="flex items-center gap-2 font-medium"><activeOverflowTab.icon className="w-4 h-4 text-emerald-400" /><span>当前视图：{activeOverflowTab.label}</span></div>
          <button type="button" onClick={() => setMoreOpen(true)} className="text-[11px] font-mono text-slate-300 underline">切换功能</button>
        </div>
      )}
      <nav aria-label="移动端主导航" className="md:hidden fixed bottom-0 left-0 right-0 z-40 border-t border-slate-800/90 bg-slate-950/90 backdrop-blur-2xl pb-safe pl-safe pr-safe">
        <div className="grid grid-cols-5 h-16 px-2">
          {primaryMobileTabs.map((tab) => {
            const active = currentTab === tab.key;
            return (
              <button key={tab.key} type="button" onTouchStart={() => onHoverTab?.(tab.key)} onClick={() => { setMoreOpen(false); onChangeTab(tab.key); }} className={`flex flex-col items-center justify-center gap-1 rounded-xl ${active ? 'text-emerald-400' : 'text-slate-400 active:text-slate-200'}`}>
                <div className={`px-3 py-1 rounded-full ${active ? 'bg-emerald-500/15' : 'bg-transparent'}`}><tab.icon className="w-4 h-4" /></div>
                <span className="text-[11px] font-medium leading-none">{tab.shortLabel}</span>
              </button>
            );
          })}
          <button type="button" onClick={() => setMoreOpen((v) => !v)} className={`flex flex-col items-center justify-center gap-1 rounded-xl ${activeOverflowTab || moreOpen ? 'text-emerald-400' : 'text-slate-400 active:text-slate-200'}`}>
            <div className={`px-3 py-1 rounded-full ${activeOverflowTab || moreOpen ? 'bg-emerald-500/15' : 'bg-transparent'}`}><MoreHorizontal className="w-4 h-4" /></div>
            <span className="text-[11px] font-medium leading-none">{activeOverflowTab ? activeOverflowTab.shortLabel : '更多'}</span>
          </button>
        </div>
      </nav>
      {moreOpen && (
        <div className="md:hidden fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-end" onClick={() => setMoreOpen(false)}>
          <div className="w-full bg-slate-900 border-t border-slate-800 rounded-t-3xl sheet-safe space-y-3 shadow-2xl max-h-[calc(82dvh-env(safe-area-inset-top,0px))] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
            <div className="w-10 h-1 rounded-full bg-slate-700 mx-auto mb-1" />
            <div className="flex items-center justify-between"><span className="text-sm font-bold text-white">更多运维与安全中枢</span><button type="button" onClick={() => setMoreOpen(false)} className="p-1.5 rounded-xl text-slate-400 hover:text-white bg-slate-800/70"><X className="w-4 h-4" /></button></div>
            <div className="space-y-2 pt-1 pb-3">
              {overflowMobileTabs.map((tab) => {
                const active = currentTab === tab.key;
                return (
                  <button key={tab.key} type="button" onMouseEnter={() => onHoverTab?.(tab.key)} onTouchStart={() => onHoverTab?.(tab.key)} onClick={() => { onChangeTab(tab.key); setMoreOpen(false); }} className={`w-full flex items-center justify-between p-3.5 rounded-2xl border text-left ${active ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-300' : 'bg-slate-950/70 border-slate-800 text-slate-200 active:bg-slate-800'}`}>
                    <div className="flex items-center gap-3">
                      <div className={`w-9 h-9 rounded-xl flex items-center justify-center ${active ? 'bg-emerald-500/20 text-emerald-400' : 'bg-slate-900 text-slate-400'}`}><tab.icon className="w-4 h-4" /></div>
                      <div><div className="text-sm font-semibold">{tab.label}</div><div className="text-[11px] text-slate-400 mt-0.5">{tab.desc}</div></div>
                    </div>
                    {active && <Check className="w-4 h-4 text-emerald-400 shrink-0" />}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </>
  );
};
