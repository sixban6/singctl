import React, { useCallback, useEffect, useState } from 'react';
import { Check, Download, Pause, Play, RefreshCw, Terminal, Trash2 } from 'lucide-react';
import { api } from '../api';
import { useAsyncAction, useVisibilityInterval } from '../../hooks';
import { useToast } from '../../ui';
import { copyToClipboard } from '../../lib/clipboard';

const SERVICES = [
  { key: 'singbox', label: 'sing-box' }, { key: 'caddy', label: 'Caddy' },
  { key: 'subhub', label: 'SubHub 订阅' }, { key: 'warp', label: 'WARP' }, { key: 'system', label: '系统日志' },
];

export const LogsTab: React.FC<{ initialService?: string }> = ({ initialService = 'singbox' }) => {
  const { success, error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [service, setService] = useState(initialService), [lines, setLines] = useState(100), [logs, setLogs] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(false), [copied, setCopied] = useState(false);

  const fetchLogs = useCallback((silent = false) => run(silent ? 'poll' : 'load', () => api.getServiceLogs(service, lines), {
    silentError: silent, errorMessage: '获取日志失败', onSuccess: (r) => setLogs(r.logs || '暂无日志输出'),
  }), [service, lines, run]);

  useEffect(() => { void fetchLogs(); }, [fetchLogs]);
  useVisibilityInterval(() => { void fetchLogs(true); }, autoRefresh ? 3000 : null);

  const handleCopy = () => void copyToClipboard(logs).then(() => { setCopied(true); success('日志内容已复制'); setTimeout(() => setCopied(false), 2000); }, () => error('复制失败，请手动选中复制'));
  const handleDownload = () => {
    const url = URL.createObjectURL(new Blob([logs], { type: 'text/plain;charset=utf-8' }));
    Object.assign(document.createElement('a'), { href: url, download: `${service}-logs-${new Date().toISOString().slice(0, 19)}.log` }).click();
    URL.revokeObjectURL(url); success('日志文件已下载');
  };

  const loading = isKeyBusy('load'), displayLogs = logs ? logs.split('\n').filter((l, idx, arr) => !(idx === arr.length - 1 && l === '')).reverse().join('\n') : '';

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-2xl glass-card">
        <div className="flex items-center gap-1.5 overflow-x-auto w-full sm:w-auto">
          {SERVICES.map((s) => (
            <button key={s.key} onClick={() => setService(s.key)} className={`px-3 py-1.5 rounded-xl text-xs font-medium font-mono whitespace-nowrap ${service === s.key ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30' : 'bg-slate-900/60 text-slate-400 hover:text-white border border-slate-800'}`}>{s.label}</button>
          ))}
        </div>
        <div className="flex items-center gap-2 w-full sm:w-auto justify-end text-xs">
          <select value={lines} onChange={(e) => setLines(Number(e.target.value))} className="bg-slate-900 border border-slate-800 rounded-xl px-2.5 py-1.5 text-slate-300 font-mono text-xs focus:outline-none focus:border-emerald-500">
            {[50, 100, 200, 500].map((n) => <option key={n} value={n}>最新 {n} 行</option>)}
          </select>
          <button onClick={() => setAutoRefresh(!autoRefresh)} className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl border ${autoRefresh ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400' : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'}`}>
            {autoRefresh ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}<span>{autoRefresh ? '暂停刷新' : '自动刷新'}</span>
          </button>
          <button onClick={() => void fetchLogs()} disabled={loading} title="手动刷新" className="p-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white disabled:opacity-50"><RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-emerald-400' : ''}`} /></button>
          <button onClick={handleCopy} title="复制全部日志" className="p-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white">{copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Terminal className="w-4 h-4" />}</button>
          <button onClick={handleDownload} title="下载日志文件" className="p-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white"><Download className="w-4 h-4" /></button>
          <button onClick={() => setLogs('')} title="清空当前视图" className="p-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white"><Trash2 className="w-4 h-4" /></button>
        </div>
      </div>

      <div className="rounded-2xl border border-slate-800/90 bg-[#060913] shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-2.5 bg-slate-950 border-b border-slate-800/70 text-xs font-mono text-slate-400">
          <div className="flex items-center gap-2"><span className="w-2.5 h-2.5 rounded-full bg-rose-500/80" /><span className="w-2.5 h-2.5 rounded-full bg-amber-500/80" /><span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80" /><span className="ml-2 text-slate-300 font-medium">实时运行日志流 · {service}</span></div>
          <span className="text-[11px] text-slate-500">{autoRefresh ? '实时监听中 (每 3s · 最新在前)' : '静态快照 · 最新在前'}</span>
        </div>
        <div className="p-4 overflow-x-auto max-h-[600px] overflow-y-auto font-mono text-xs text-slate-300 leading-relaxed space-y-1">
          {displayLogs ? <pre className="whitespace-pre-wrap break-all">{displayLogs}</pre> : <div className="text-slate-600 italic py-8 text-center">暂无日志内容</div>}
        </div>
      </div>
    </div>
  );
};
