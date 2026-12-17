import React from 'react';
import {
  ArrowUpCircle, CheckCircle2, ChevronDown, ChevronUp, Clock, Edit3, Globe, Network, Plus,
  RefreshCw, Rocket, RotateCcw, Search, Server, ShieldAlert, ShieldCheck, Sparkles, Stethoscope, Terminal, Trash2, X, XCircle, Zap,
} from 'lucide-react';
import { ActionModal, FIELD_CLS, TEXTAREA_CLS } from '../../../ui';
import { FleetActionResult, FleetAuthType, FleetBootstrapDefaults, FleetBootstrapInput, FleetBootstrapPlan, FleetNode, FleetSummary } from '../../types';

export type ModalMode = 'existing' | 'bootstrap';
export const DEFAULT_SUMMARY: FleetSummary = { total: 0, online: 0, totalSyncedEndpoints: 0, avgDoctorScore: 0 };
export const FLEET_PROBE_COOLDOWN_MS = 45_000;
export interface CachedFleetList { nodes: FleetNode[]; summary: FleetSummary; }

const AUTH_LABELS: Record<FleetAuthType, string> = { inline_key: '托管私钥 (0600)', key_file: '主控免密密钥', ssh_alias: 'SSH Config 别名', password: 'SSH 密码认证' };
export const createInitialFleetForm = (mode: ModalMode = 'bootstrap', defaultTargetSshPort = 2222): FleetBootstrapInput => ({
  id: '', name: '', host: '', port: mode === 'bootstrap' ? 22 : 2222, user: 'root', authType: mode === 'bootstrap' ? 'password' : 'inline_key',
  sshAlias: '', keyPath: '~/.ssh/id_ed25519', privateKey: '', password: '', autoSync: true, nodeDomain: '', substoreDomain: '', cfDnsKey: '',
  nodeTag: '', sni: '', hardenSsh: true, targetSshPort: defaultTargetSshPort, extraAuthorizedKeys: '',
});

export type FleetActionKind = 'sync' | 'probe' | 'doctor' | 'reset' | 'update' | 'fw-sync';

export const FleetToolbarAndDrawer: React.FC<{
  summary: FleetSummary; hasNodes: boolean; runningKey: string | null; actionResults: FleetActionResult[] | null;
  actionBannerTitle: string; onClearResults: () => void; onOpenAddModal: (mode: ModalMode) => void;
  onFleetHeal: () => void; onRunAction: (action: FleetActionKind, ids?: string[], label?: string) => void;
}> = ({ summary, hasNodes, runningKey, actionResults, actionBannerTitle, onClearResults, onOpenAddModal, onFleetHeal, onRunAction }) => {
  const kpis = [
    { label: '纳管子节点总数', val: summary.total, cls: 'text-white', sub: '无 Agent 原生 SSH 编排' },
    { label: '在线健康节点', val: <>{summary.online} <span className="text-sm text-slate-500">/ {summary.total}</span></>, cls: 'text-emerald-400', sub: 'HTTPS :443 零日志自动巡检' },
    { label: '全网平均健康分', val: summary.avgDoctorScore > 0 ? `${summary.avgDoctorScore} / 100` : '--', cls: 'text-purple-300', sub: '并发全链路 Doctor 评分' },
    { label: '已自动汇入 SubHub', val: summary.totalSyncedEndpoints, cls: 'text-sky-300', sub: '一条订阅链接统管全球' },
  ];
  const batchActions: { key: FleetActionKind; label: string; report: string; icon: React.ComponentType<{ className?: string }>; cls: string; iconCls: string; spin?: boolean }[] = [
    { key: 'probe', label: '秒级探活', report: '全网 HTTPS :443 毫秒级探活报告', icon: Zap, cls: 'bg-sky-500/15 hover:bg-sky-500/25 border-sky-500/30 text-sky-200 font-medium', iconCls: 'text-sky-400' },
    { key: 'sync', label: '同步订阅', report: '全网节点同步报告', icon: RefreshCw, cls: 'bg-slate-900 hover:bg-slate-800 border-slate-700/70 text-slate-200', iconCls: 'text-emerald-400', spin: true },
    { key: 'fw-sync', label: '同步防火墙', report: '全网防火墙模板与 Fail2ban 对齐报告', icon: ShieldCheck, cls: 'bg-teal-500/15 hover:bg-teal-500/25 border-teal-500/30 text-teal-200 font-medium', iconCls: 'text-teal-400', spin: false },
    { key: 'doctor', label: '全网体检', report: '全网并发体检报告', icon: Stethoscope, cls: 'bg-purple-500/15 hover:bg-purple-500/25 border-purple-500/30 text-purple-200 font-medium', iconCls: '', spin: true },
    { key: 'reset', label: '全网换血', report: '全网凭据换血与自动同步报告', icon: RotateCcw, cls: 'bg-amber-500/10 hover:bg-amber-500/20 border-amber-500/30 text-amber-200 font-medium', iconCls: '', spin: true },
    { key: 'update', label: '升级版本', report: '全网 SingCtl 升级报告', icon: ArrowUpCircle, cls: 'bg-slate-900 hover:bg-slate-800 border-slate-700/70 text-slate-300', iconCls: 'text-sky-400', spin: true },
  ];

  return (
    <>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        {kpis.map((k) => <div key={k.label} className="p-3.5 sm:p-4 rounded-2xl glass-card"><div className="text-xs text-slate-400">{k.label}</div><div className={`text-xl sm:text-2xl font-bold font-mono mt-1 ${k.cls}`}>{k.val}</div><div className="text-[11px] text-slate-500 mt-1 font-mono truncate">{k.sub}</div></div>)}
      </div>

      <div className="p-4 sm:p-5 rounded-2xl glass-card flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div><h2 className="text-base sm:text-lg font-semibold text-white tracking-tight flex items-center gap-2"><Network className="w-5 h-5 text-emerald-400 shrink-0" /><span>全球多节点舰队中枢</span></h2><p className="text-xs text-slate-400 mt-0.5 leading-relaxed">新购裸机只需输入 IP 与初始密码，自动复用主控配置创建灰云 DNS、完成 22→2222 免密加固并汇入总订阅</p></div>
        <div className="flex flex-wrap items-center gap-2">
          <button onClick={() => onOpenAddModal('bootstrap')} className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-500 hover:bg-sky-600 text-slate-950 font-semibold text-xs shadow-lg shadow-sky-500/15"><Rocket className="w-3.5 h-3.5" /><span>新机零配置开荒</span></button>
          <button onClick={() => onOpenAddModal('existing')} className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 font-semibold text-xs"><Plus className="w-3.5 h-3.5" /><span>纳管已有节点</span></button>
          {hasNodes && (
            <>
              <button onClick={onFleetHeal} disabled={!!runningKey} className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-xs text-emerald-200 font-semibold disabled:opacity-50"><ShieldAlert className={`w-3.5 h-3.5 text-emerald-400 ${runningKey === 'heal:all' ? 'animate-pulse' : ''}`} /><span>{runningKey === 'heal:all' ? '正在全网自愈...' : '全网安全自愈'}</span></button>
              {batchActions.map((b) => {
                const Icon = b.icon, active = runningKey === `${b.key}:all`;
                return <button key={b.key} onClick={() => onRunAction(b.key, undefined, b.report)} disabled={!!runningKey} className={`flex items-center gap-1.5 px-3 py-2 rounded-xl border text-xs transition-colors disabled:opacity-50 ${b.cls}`}><Icon className={`w-3.5 h-3.5 ${active ? (b.spin ? `animate-spin ${b.iconCls}` : `${b.iconCls} animate-pulse`) : b.key === 'probe' ? b.iconCls : ''}`} /><span>{b.label}</span></button>;
              })}
            </>
          )}
        </div>
      </div>

      {actionResults && actionResults.length > 0 && (
        <div className="p-4 sm:p-5 rounded-2xl glass-card border border-emerald-500/25 space-y-3">
          <div className="flex items-center justify-between gap-2"><div className="flex items-center gap-2 text-xs font-semibold text-white min-w-0"><Terminal className="w-4 h-4 text-emerald-400 shrink-0" /><span className="truncate">{actionBannerTitle || '舰队指令执行结果'}</span></div><button onClick={onClearResults} className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"><X className="w-4 h-4" /></button></div>
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
            {actionResults.map((r) => (
              <div key={r.id} className={`p-3 rounded-xl border text-xs font-mono ${r.success ? 'bg-emerald-950/20 border-emerald-500/25 text-slate-200' : 'bg-rose-950/20 border-rose-500/30 text-rose-200'}`}>
                <div className="flex flex-wrap items-center justify-between gap-2"><div className="flex items-center gap-2 font-semibold">{r.success ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" /> : <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />}<span>{r.name} ({r.id})</span>{r.latencyMs > 0 && <span className="text-slate-400 font-normal">· SSH {r.latencyMs}ms</span>}</div>{typeof r.doctorScore === 'number' && r.doctorScore > 0 && <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-200 text-[11px]">健康分 {r.doctorScore}/100</span>}</div>
                <p className="mt-1 text-[11px] text-slate-300 break-words">{r.message}</p>
                {r.output && <pre className="mt-2 p-2.5 rounded-lg bg-slate-950/80 border border-slate-800/80 text-[11px] text-slate-400 whitespace-pre-wrap break-all max-h-40 overflow-y-auto">{r.output}</pre>}
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  );
};

const NODE_ACTIONS: { key: FleetActionKind; label: string; titlePrefix: string; icon: React.ComponentType<{ className?: string }>; cls: string }[] = [
  { key: 'sync', label: '同步', titlePrefix: '同步节点', icon: RefreshCw, cls: 'bg-emerald-500/10 hover:bg-emerald-500/20 border-emerald-500/25 text-emerald-300' },
  { key: 'fw-sync', label: '护盾', titlePrefix: '对齐防火墙与 Fail2ban', icon: ShieldCheck, cls: 'bg-teal-500/10 hover:bg-teal-500/20 border-teal-500/25 text-teal-200' },
  { key: 'doctor', label: '体检', titlePrefix: '健康体检', icon: Stethoscope, cls: 'bg-purple-500/10 hover:bg-purple-500/20 border-purple-500/25 text-purple-200' },
  { key: 'reset', label: '换血', titlePrefix: '凭据换血', icon: RotateCcw, cls: 'bg-amber-500/10 hover:bg-amber-500/20 border-amber-500/25 text-amber-200' },
  { key: 'update', label: '升级', titlePrefix: '升级 SingCtl', icon: ArrowUpCircle, cls: 'bg-slate-900 hover:bg-slate-800 border-slate-800 text-slate-300' },
];

export const FleetNodesGrid: React.FC<{
  nodes: FleetNode[]; runningKey: string | null; onOpenAddModal: (mode: ModalMode) => void;
  onOpenEditModal: (n: FleetNode) => void; onDeleteNode: (n: FleetNode) => void;
  onRunAction: (action: FleetActionKind, ids?: string[], label?: string) => void;
}> = ({ nodes, runningKey, onOpenAddModal, onOpenEditModal, onDeleteNode, onRunAction }) => !nodes.length ? (
  <div className="p-8 sm:p-10 rounded-2xl glass-card text-center space-y-4">
    <div className="w-12 h-12 rounded-2xl bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400 mx-auto"><Server className="w-6 h-6" /></div>
    <div className="max-w-lg mx-auto space-y-1.5"><h3 className="text-base font-semibold text-white">尚未纳管任何远程子节点</h3><p className="text-xs text-slate-400 leading-relaxed">新买任何空白 Linux VPS，只需填入 <strong>IP 地址</strong> 和 <strong>初始 root 密码</strong>，主控将自动按归属地命名、自动在 Cloudflare 创建灰云解析、切换 SSH 2222 免密并装好四核服务汇入总订阅。</p></div>
    <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
      <button onClick={() => onOpenAddModal('bootstrap')} className="flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-sky-500 hover:bg-sky-600 text-slate-950 font-semibold text-xs"><Rocket className="w-4 h-4" /><span>新机零配置 60s 开荒纳管</span></button>
      <button onClick={() => onOpenAddModal('existing')} className="flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 font-semibold text-xs"><Plus className="w-4 h-4" /><span>纳管已有 SingCtl 节点</span></button>
    </div>
    <p className="text-[11px] text-slate-500 font-mono break-all">SSH 命令行同样支持零参数向导: <code className="text-emerald-300">singctl fl new</code></p>
  </div>
) : (
  <div className="grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-3 gap-4">
    {nodes.map((n) => (
      <div key={n.id} className="p-4 sm:p-5 rounded-2xl glass-card flex flex-col justify-between gap-4">
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap"><span className="text-base font-bold text-white">{n.name}</span><span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-slate-800 text-emerald-300">#{n.id}</span><span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-slate-900 border border-slate-700/80 text-slate-400">{AUTH_LABELS[n.authType] || n.authType}</span>{(n.firewallDrifted || n.firewallTemplateVersion) && <span className={`px-2 py-0.5 rounded-md text-[10px] font-mono border ${n.firewallDrifted ? 'bg-amber-500/15 border-amber-500/30 text-amber-300' : 'bg-teal-500/10 border-teal-500/25 text-teal-300'}`}>{n.firewallDrifted ? `FW 漂移 v${n.firewallTemplateVersion || 0}` : `FW v${n.firewallTemplateVersion}`}</span>}</div>
              <div className="text-xs font-mono text-slate-400 mt-1 break-all">{n.authType === 'ssh_alias' ? `SSH Alias: ${n.sshAlias || n.host}` : `${n.user}@${n.host}:${n.port || 22}`}</div>
              {n.domain && (
                <div className="inline-flex items-center gap-1.5 mt-1.5 px-2 py-0.5 rounded-md bg-sky-500/10 border border-sky-500/20 text-[11px] font-mono text-sky-300 break-all">
                  <Globe className="w-3 h-3 shrink-0" /><span>{n.domain}</span>{n.dnsAutoManaged && <span className="text-[10px] text-sky-400/80">· 自动灰云</span>}
                  {typeof n.certDaysLeft === 'number' && n.certDaysLeft > 0 && <span className={`text-[10px] ${n.certDaysLeft <= 7 ? 'text-amber-300 font-semibold' : 'text-emerald-300/80'}`}>· 证书{n.certDaysLeft}天</span>}
                </div>
              )}
            </div>
            <div className="flex flex-col sm:flex-row items-end sm:items-center gap-1.5 shrink-0">
              {n.doctorScore > 0 && <span className={`px-2 py-0.5 rounded-full text-[11px] font-mono border ${n.doctorScore >= 90 ? 'bg-purple-500/15 text-purple-200 border-purple-500/30' : 'bg-amber-500/15 text-amber-200 border-amber-500/30'}`}>{n.doctorScore}分</span>}
              <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${n.online ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25' : 'bg-slate-800/80 text-slate-400 border-slate-700'}`}>{n.online ? <><CheckCircle2 className="w-3 h-3" /><span>在线 {n.latencyMs > 0 ? `${n.latencyMs}ms` : ''}</span></> : <><Clock className="w-3 h-3" /><span>待同步</span></>}</span>
            </div>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 text-xs font-mono">
            <div><div className="text-[10px] text-slate-500">已同步节点</div><div className="text-emerald-300 font-semibold mt-0.5 truncate">{n.syncedNodes} 个</div></div>
            <div><div className="text-[10px] text-slate-500">版本</div><div className="text-slate-200 mt-0.5 truncate">{n.singctlVersion || '--'}</div></div>
            <div><div className="text-[10px] text-slate-500">CPU / 内存</div><div className="text-slate-200 mt-0.5 truncate">{n.cpuLoad ? n.cpuLoad.split(' ')[0] : '--'} / {n.memPercent > 0 ? `${n.memPercent.toFixed(0)}%` : '--'}</div></div>
            <div><div className="text-[10px] text-slate-500">BBR 加速</div><div className={n.bbrEnabled ? 'text-emerald-400 mt-0.5' : 'text-slate-400 mt-0.5'}>{n.bbrEnabled ? '已开启' : '--'}</div></div>
          </div>
          {n.lastError && <div className="px-3 py-2 rounded-xl bg-rose-950/30 border border-rose-500/30 text-[11px] font-mono text-rose-300 break-words">上次异常: {n.lastError}</div>}
        </div>
        <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            {NODE_ACTIONS.map((a) => {
              const Icon = a.icon;
              return <button key={a.key} onClick={() => onRunAction(a.key, [n.id], `${a.titlePrefix} · ${n.name}`)} disabled={!!runningKey} className={`flex items-center gap-1 px-2.5 py-1.5 rounded-lg border transition-colors disabled:opacity-50 ${a.cls}`}><Icon className={`w-3 h-3 ${runningKey === `${a.key}:${n.id}` ? 'animate-spin' : ''}`} /><span>{a.label}</span></button>;
            })}
          </div>
          <div className="flex items-center gap-1.5">
            <button onClick={() => onOpenEditModal(n)} title="编辑连接信息" className="p-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-white"><Edit3 className="w-3.5 h-3.5" /></button>
            <button onClick={() => onDeleteNode(n)} title="从舰队及订阅池移除" className="p-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/20 text-rose-300"><Trash2 className="w-3.5 h-3.5" /></button>
          </div>
        </div>
      </div>
    ))}
  </div>
);

const AUTH_MODES: { k: FleetAuthType; label: string }[] = [
  { k: 'inline_key', label: '粘贴 SSH 私钥' }, { k: 'key_file', label: '主控密钥路径' },
  { k: 'ssh_alias', label: 'SSH Config 别名' }, { k: 'password', label: 'SSH 密码' },
];

export const FleetUpsertModal: React.FC<{
  modalMode: ModalMode; setModalMode: (m: ModalMode) => void; isEditingExisting: boolean; submitting: boolean;
  form: FleetBootstrapInput; setForm: React.Dispatch<React.SetStateAction<FleetBootstrapInput>>; defaults: FleetBootstrapDefaults | null;
  previewPlan: FleetBootstrapPlan | null; setPreviewPlan: (p: FleetBootstrapPlan | null) => void; previewLoading: boolean;
  showAdvancedBootstrap: boolean; setShowAdvancedBootstrap: React.Dispatch<React.SetStateAction<boolean>>;
  onPreviewBootstrap: () => void; onSubmit: (e: React.FormEvent) => void; onClose: () => void;
}> = ({ modalMode, setModalMode, isEditingExisting, submitting, form, setForm, defaults, previewPlan, setPreviewPlan, previewLoading, showAdvancedBootstrap, setShowAdvancedBootstrap, onPreviewBootstrap, onSubmit, onClose }) => {
  const upd = (patch: Partial<FleetBootstrapInput>) => setForm((p) => ({ ...p, ...patch }));
  const inputCls = `${FIELD_CLS} font-mono py-2.5`;

  return (
    <ActionModal open onClose={onClose} maxWidthClass="max-w-2xl" onSubmit={onSubmit}
      icon={modalMode === 'bootstrap' ? <Rocket className="w-4 h-4 text-sky-400" /> : <ShieldCheck className="w-4 h-4 text-emerald-400" />}
      title={modalMode === 'bootstrap' ? '新购裸机智能零配置开荒纳管' : isEditingExisting ? `编辑舰队子节点 #${form.id}` : '纳管已有 SingCtl 子节点'}
      subtitle={<>凭据以 0600 权限保存在主控 <code className="text-slate-300">/etc/singctl/</code>，加固后自动擦除初始明文密码</>}
      footer={<><button type="button" onClick={onClose} disabled={submitting} className="px-4 py-2 rounded-xl text-xs text-slate-400 hover:text-white hover:bg-slate-800">取消</button><button type="submit" disabled={submitting} className={`flex items-center gap-1.5 px-4 py-2.5 rounded-xl font-semibold text-xs text-slate-950 disabled:opacity-50 ${modalMode === 'bootstrap' ? 'bg-sky-500 hover:bg-sky-600' : 'bg-emerald-500 hover:bg-emerald-600'}`}>{submitting && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}<span>{submitting ? (modalMode === 'bootstrap' ? '正在全自动加固与部署 (约40-90秒)...' : '正在连接并保存...') : modalMode === 'bootstrap' ? '一键开荒并汇入总订阅' : '保存子节点'}</span></button></>}>
      {!isEditingExisting && (
        <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-slate-950 border border-slate-800 text-xs">
          <button type="button" onClick={() => { setModalMode('bootstrap'); setPreviewPlan(null); upd({ port: 22, authType: 'password' }); }} className={`py-2 rounded-lg font-semibold ${modalMode === 'bootstrap' ? 'bg-sky-500/20 text-sky-200 border border-sky-500/30' : 'text-slate-400 hover:text-white'}`}>新机 60s 零配置开荒</button>
          <button type="button" onClick={() => { setModalMode('existing'); setForm((p) => ({ ...p, port: p.port === 22 ? 2222 : p.port, authType: p.authType === 'password' && !p.password ? 'inline_key' : p.authType })); }} className={`py-2 rounded-lg font-semibold ${modalMode === 'existing' ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' : 'text-slate-400 hover:text-white'}`}>纳管已安装节点</button>
        </div>
      )}

      {modalMode === 'bootstrap' ? (
        <>
          <div className="p-3.5 rounded-2xl bg-emerald-500/10 border border-emerald-500/25 space-y-1.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300"><Sparkles className="w-3.5 h-3.5 text-emerald-400 shrink-0" /><span>已自动继承本机主控配置（只需填新机 IP 与初始密码）</span></div>
            <p className="text-[11px] text-slate-300 leading-relaxed font-mono">
              • 节点代号与中文名：按新机 IP 归属地自动分配（同地区多台自动递增如 sg2）<br />
              • 节点域名与解析：{defaults?.hasMasterCfToken ? `自动在 *.cdn.${defaults.suggestedRootZone || '主控根域名'} 下创建灰云仅 DNS 解析` : '主控未检出 CF Token，请在下方高级选项填入'}<br />
              • 安全与协议参数：SSH 22→{form.targetSshPort || 2222} 免密禁密码 · SNI={defaults?.defaultSni || 'swdist.apple.com'} · HY2={defaults?.hy2Up || 50}/{defaults?.hy2Down || 300}M
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div><label className="block text-xs font-medium text-slate-300 mb-1.5">1. 新服务器公网 IP 地址 <span className="text-rose-400">*</span></label><input type="text" required={form.authType !== 'ssh_alias'} value={form.host} onChange={(e) => { upd({ host: e.target.value }); setPreviewPlan(null); }} placeholder="例如: 203.0.113.10" className={inputCls} /></div>
            {form.authType === 'password' ? <div><label className="block text-xs font-medium text-slate-300 mb-1.5">2. root 初始 SSH 密码 <span className="text-rose-400">*</span></label><input type="password" required value={form.password || ''} onChange={(e) => upd({ password: e.target.value })} placeholder="粘贴云厂商初始 root 密码" className={inputCls} /></div>
              : <div><label className="block text-xs font-medium text-slate-300 mb-1.5">2. SSH 私钥路径 / 凭据</label><input type="text" value={form.keyPath || ''} onChange={(e) => upd({ keyPath: e.target.value })} placeholder="~/.ssh/id_ed25519" className={inputCls} /></div>}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button type="button" onClick={onPreviewBootstrap} disabled={previewLoading || !form.host.trim()} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs text-sky-300 disabled:opacity-50"><Search className={`w-3.5 h-3.5 ${previewLoading ? 'animate-spin' : ''}`} /><span>{previewLoading ? '正在探测 IP 归属地与根域名...' : '预览将自动分配的代号与域名'}</span></button>
            <button type="button" onClick={() => setShowAdvancedBootstrap((v) => !v)} className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"><span>高级自定义选项（可选）</span>{showAdvancedBootstrap ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}</button>
          </div>
          {previewPlan && (
            <div className="p-3.5 rounded-2xl bg-sky-950/25 border border-sky-500/30 text-xs font-mono space-y-1 text-slate-200">
              <div>• 自动识别代号与名称 : <span className="text-emerald-300 font-semibold">{previewPlan.id} ({previewPlan.name})</span></div>
              <div>• 自动绑定灰云域名   : <span className="text-sky-300 font-semibold">{previewPlan.domain || '需手动指定'}</span></div>
              <div>• 安全基线与伪装参数 : SSH {form.port || 22}→{previewPlan.targetSshPort} · SNI={previewPlan.sni}</div>
            </div>
          )}
          {showAdvancedBootstrap && (
            <div className="p-4 rounded-2xl bg-slate-950/80 border border-slate-800 space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div><label className="block text-xs text-slate-400 mb-1">自定义代号 ID (留空按归属地自动分配)</label><input type="text" value={form.id || ''} onChange={(e) => upd({ id: e.target.value })} placeholder="例如: jp1 或 sg2" className={`${FIELD_CLS} font-mono`} /></div>
                <div><label className="block text-xs text-slate-400 mb-1">自定义显示名称 (留空自动生成中文名)</label><input type="text" value={form.name || ''} onChange={(e) => upd({ name: e.target.value })} placeholder="例如: 日本·东京" className={FIELD_CLS} /></div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div><label className="block text-xs text-slate-400 mb-1">自定义绑定域名 (留空自动分配并创建 DNS)</label><input type="text" value={form.nodeDomain || ''} onChange={(e) => upd({ nodeDomain: e.target.value })} placeholder={defaults?.suggestedRootZone ? `留空自动分配 <id>.${defaults.suggestedRootZone}` : 'jp1.example.com'} className={`${FIELD_CLS} font-mono`} /></div>
                <div><label className="block text-xs text-slate-400 mb-1">Cloudflare Token {defaults?.hasMasterCfToken ? '(留空复用主控)' : '*'}</label><input type="password" required={!defaults?.hasMasterCfToken} value={form.cfDnsKey || ''} onChange={(e) => upd({ cfDnsKey: e.target.value })} placeholder={defaults?.hasMasterCfToken ? '已默认继承主控 cf_dns_key' : '输入 Cloudflare DNS Token'} className={`${FIELD_CLS} font-mono`} /></div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div><label className="block text-xs text-slate-400 mb-1">初始 SSH 端口</label><input type="number" value={form.port || 22} onChange={(e) => upd({ port: Number(e.target.value) || 22 })} className={`${FIELD_CLS} font-mono`} /></div>
                <div><label className="block text-xs text-slate-400 mb-1">加固收敛端口</label><input type="number" value={form.targetSshPort || 2222} onChange={(e) => upd({ targetSshPort: Number(e.target.value) || 2222 })} className={`${FIELD_CLS} font-mono`} /></div>
                <div><label className="block text-xs text-slate-400 mb-1">伪装 SNI</label><input type="text" value={form.sni || ''} onChange={(e) => upd({ sni: e.target.value })} placeholder={defaults?.defaultSni || 'swdist.apple.com'} className={`${FIELD_CLS} font-mono`} /></div>
              </div>
              <label className="flex items-center gap-2 text-xs text-emerald-300 cursor-pointer select-none"><input type="checkbox" checked={form.hardenSsh !== false} onChange={(e) => upd({ hardenSsh: e.target.checked })} className="rounded border-slate-700 bg-slate-900 text-emerald-500" /><span>自动注入主控免密公钥、验证切换 SSH 端口并禁用密码登录</span></label>
            </div>
          )}
        </>
      ) : (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div><label className="block text-xs text-slate-400 mb-1">节点代号 ID (英文/数字，唯一) *</label><input type="text" required disabled={isEditingExisting} value={form.id || ''} onChange={(e) => upd({ id: e.target.value })} placeholder="例如: jp 或 us-lax" className={`${FIELD_CLS} font-mono disabled:opacity-60`} /></div>
            <div><label className="block text-xs text-slate-400 mb-1">节点显示名称 *</label><input type="text" required value={form.name || ''} onChange={(e) => upd({ name: e.target.value })} placeholder="例如: 日本东京" className={FIELD_CLS} /></div>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">SSH 认证方式</label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">{AUTH_MODES.map((opt) => <button key={opt.k} type="button" onClick={() => upd({ authType: opt.k })} className={`py-2 px-2 rounded-xl border font-medium ${form.authType === opt.k ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'}`}>{opt.label}</button>)}</div>
          </div>
          {form.authType === 'ssh_alias' ? <div><label className="block text-xs text-slate-400 mb-1">主控 ~/.ssh/config 主机别名 *</label><input type="text" required value={form.sshAlias || ''} onChange={(e) => upd({ sshAlias: e.target.value, host: e.target.value })} placeholder="例如: tokyo-vps" className={`${FIELD_CLS} font-mono`} /></div> : (
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <div className="sm:col-span-2"><label className="block text-xs text-slate-400 mb-1">服务器公网 IP 或域名 *</label><input type="text" required value={form.host} onChange={(e) => upd({ host: e.target.value })} placeholder="203.0.113.10" className={`${FIELD_CLS} font-mono`} /></div>
              <div><label className="block text-xs text-slate-400 mb-1">SSH 端口</label><input type="number" value={form.port || 2222} onChange={(e) => upd({ port: Number(e.target.value) || 2222 })} className={`${FIELD_CLS} font-mono`} /></div>
              <div><label className="block text-xs text-slate-400 mb-1">SSH 用户</label><input type="text" value={form.user || 'root'} onChange={(e) => upd({ user: e.target.value })} className={`${FIELD_CLS} font-mono`} /></div>
            </div>
          )}
          {form.authType === 'inline_key' && <div><label className="block text-xs text-slate-400 mb-1">SSH 私钥内容 (PEM) {isEditingExisting ? '（留空则保留原托管私钥）' : '*'}</label><textarea rows={4} required={!isEditingExisting} value={form.privateKey || ''} onChange={(e) => upd({ privateKey: e.target.value })} placeholder={'-----BEGIN OPENSSH PRIVATE KEY-----\n...'} className={`${TEXTAREA_CLS} font-mono text-emerald-300`} /></div>}
          {form.authType === 'password' && <div><label className="block text-xs text-slate-400 mb-1">SSH 登录密码 {isEditingExisting ? '（留空则保留原密码）' : '*'}</label><input type="password" required={!isEditingExisting} value={form.password || ''} onChange={(e) => upd({ password: e.target.value })} placeholder="输入目标服务器 SSH 密码" className={`${FIELD_CLS} font-mono`} /></div>}
          {form.authType === 'key_file' && <div><label className="block text-xs text-slate-400 mb-1">主控服务器上的私钥路径 *</label><input type="text" required value={form.keyPath || ''} onChange={(e) => upd({ keyPath: e.target.value })} placeholder="/etc/singctl/fleet_keys/master_ed25519" className={`${FIELD_CLS} font-mono`} /></div>}
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none pt-1"><input type="checkbox" checked={!!form.autoSync} onChange={(e) => upd({ autoSync: e.target.checked })} className="rounded border-slate-700 bg-slate-950 text-emerald-500" /><span>保存后立即通过 SSH 提取该节点 HY2 / Reality 链接并汇入本机总订阅</span></label>
        </>
      )}
    </ActionModal>
  );
};
