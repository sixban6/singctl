import React, { useEffect, useState } from 'react';
import { Copy, RefreshCw, Server, ShieldCheck, Share2, Zap } from 'lucide-react';
import { api } from '../../api';
import { useAsyncAction } from '../../../hooks';
import { ServerDerpApplyResponse, ServerDerpConfig, ServerDerpStatus } from '../../types';
import { useToast } from '../../../ui';

export const DerpSection: React.FC<{ onRefresh?: () => void }> = ({ onRefresh }) => {
  const { success, toast } = useToast();
  const { isKeyBusy, isBusy, run } = useAsyncAction();
  const [status, setStatus] = useState<ServerDerpStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState('');

  const [domain, setDomain] = useState('');
  const [derpPort, setDerpPort] = useState('3443');
  const [stunEnabled, setStunEnabled] = useState(true);
  const [stunPort, setStunPort] = useState('3478');
  const [verifyClients, setVerifyClients] = useState(true);
  const [useCaddyL4, setUseCaddyL4] = useState(true);
  const [regionId, setRegionId] = useState('901');
  const [regionCode, setRegionCode] = useState('custom');
  const [regionName, setRegionName] = useState('SingCtl Custom DERP');

  const hydrate = (st: ServerDerpStatus) => {
    const c = st.config || ({} as ServerDerpConfig);
    setDomain(c.domain || st.domain || '');
    setDerpPort(String(c.derpPort || st.derpPort || 3443));
    setStunEnabled(c.stunEnabled !== false);
    setStunPort(String(c.stunPort || st.stunPort || 3478));
    setVerifyClients(c.verifyClients !== false);
    setUseCaddyL4(c.useCaddyL4 !== false);
    setRegionId(String(c.regionId || 901));
    setRegionCode(c.regionCode || 'custom');
    setRegionName(c.regionName || 'SingCtl Custom DERP');
  };

  const fetchStatus = async () => {
    setLoading(true);
    setLoadErr('');
    try {
      const res = await api.getDerpStatus();
      setStatus(res);
      hydrate(res);
    } catch (e: any) {
      setLoadErr(e?.message || '获取 Tailscale DERP 状态失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { void fetchStatus(); }, []);

  const applyDerp = (nextEnabled: boolean, key: 'toggle' | 'save') => {
    const payload: ServerDerpConfig = {
      enabled: nextEnabled,
      domain: domain.trim(),
      derpPort: Number.parseInt(derpPort, 10) || 3443,
      stunEnabled,
      stunPort: Number.parseInt(stunPort, 10) || 3478,
      verifyClients,
      useCaddyL4,
      regionId: Number.parseInt(regionId, 10) || 901,
      regionCode: regionCode.trim() || 'custom',
      regionName: regionName.trim() || 'SingCtl Custom DERP',
    };
    if (nextEnabled && useCaddyL4 && !payload.domain) {
      toast('开启 Caddy L4 复用 443 时必须填写独立 DERP 子域名', 'error');
      return;
    }
    void run(key, () => api.saveDerpConfig(payload), {
      errorMessage: nextEnabled ? '部署或开启 Tailscale DERP 失败' : '关闭 Tailscale DERP 失败',
      onSuccess: (res: ServerDerpApplyResponse) => {
        if (res.status) {
          setStatus(res.status);
          hydrate(res.status);
        }
        onRefresh?.();
        success(res.message || (nextEnabled ? 'DERP 中继已启动' : 'DERP 中继已停用'));
      },
    });
  };

  if (loading && !status) {
    return <div className="p-5 rounded-2xl glass-card animate-pulse text-xs text-slate-400">正在探测 Tailscale DERP 中继状态…</div>;
  }
  if (loadErr && !status) {
    return (
      <div className="p-5 rounded-2xl glass-card flex items-center justify-between gap-3">
        <span className="text-xs text-rose-300">DERP 中继状态加载失败：{loadErr}</span>
        <button onClick={() => void fetchStatus()} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white">重试</button>
      </div>
    );
  }
  if (!status) return null;

  return (
    <div className="p-5 rounded-2xl glass-card space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-white flex items-center gap-2 flex-wrap">
            <Share2 className="w-4 h-4 text-sky-400" />
            <span>Tailscale 私有 DERP 中继节点</span>
            <span className={`px-2 py-0.5 rounded-full text-[11px] border ${status.running ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-slate-800 text-slate-400 border-slate-700'}`}>
              {status.running ? `运行中 (${status.useCaddyL4 ? 'Caddy L4 :443 透传' : `:${status.derpPort}`})` : '默认关闭'}
            </span>
            {status.binaryInstalled && <span className="px-2 py-0.5 rounded-md bg-sky-500/10 text-sky-300 border border-sky-500/20 text-[11px] font-mono">derper {status.binaryVersion || 'ready'}</span>}
          </h3>
          <p className="text-xs text-slate-400 mt-1">默认关闭 · 开启时自动拉取编译并按需通过 Caddy L4 复用 443 端口提供私有低延迟打洞中继与防盗连认证</p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button onClick={() => void fetchStatus()} disabled={isBusy} className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/60 text-xs text-slate-200 flex items-center gap-1.5">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /><span>刷新</span>
          </button>
          <button
            onClick={() => applyDerp(!status.enabled, 'toggle')}
            disabled={isBusy}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${status.enabled ? 'bg-rose-500/15 border-rose-500/30 text-rose-300 hover:bg-rose-500/25' : 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/25'}`}
          >
            {isKeyBusy('toggle') ? '处理中…' : status.enabled ? '停用 DERP 中继' : '一键开启 DERP'}
          </button>
        </div>
      </div>

      {status.warnings && status.warnings.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">{status.warnings.join('；')}</div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
        <label className="space-y-1">
          <span className="text-slate-300 font-medium">独立 DERP 域名 (SNI)</span>
          <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="derp.example.com" className="w-full px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-700/70 text-white" />
        </label>
        <label className="space-y-1">
          <span className="text-slate-300 font-medium">内部监听端口</span>
          <input type="number" value={derpPort} onChange={(e) => setDerpPort(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-700/70 text-white" />
        </label>
        <label className="space-y-1">
          <span className="text-slate-300 font-medium">STUN UDP 端口</span>
          <input type="number" value={stunPort} onChange={(e) => setStunPort(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-700/70 text-white" />
        </label>
        <label className="space-y-1">
          <span className="text-slate-300 font-medium">Region ID / Code</span>
          <div className="flex gap-2">
            <input type="number" value={regionId} onChange={(e) => setRegionId(e.target.value)} className="w-20 px-2.5 py-2 rounded-lg bg-slate-950/70 border border-slate-700/70 text-white" />
            <input value={regionCode} onChange={(e) => setRegionCode(e.target.value)} className="flex-1 min-w-0 px-2.5 py-2 rounded-lg bg-slate-950/70 border border-slate-700/70 text-white" />
          </div>
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
        <label className="inline-flex items-center gap-2 cursor-pointer"><input type="checkbox" checked={useCaddyL4} onChange={(e) => setUseCaddyL4(e.target.checked)} /><span>Caddy Layer4 :443 SNI 原生 TLS 透传</span></label>
        <label className="inline-flex items-center gap-2 cursor-pointer"><input type="checkbox" checked={stunEnabled} onChange={(e) => setStunEnabled(e.target.checked)} /><span>启用 STUN UDP 打洞辅助</span></label>
        <label className="inline-flex items-center gap-2 cursor-pointer"><input type="checkbox" checked={verifyClients} onChange={(e) => setVerifyClients(e.target.checked)} /><span>--verify-clients 防白嫖校验 {status.tailscaleDetected ? '✅ 已检测到本机 tailscaled.sock' : '⚠ 未检测到 tailscaled'}</span></label>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800/70 text-xs">
        <div className="text-slate-400 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <span>{status.certReady && status.cert ? `TLS 证书有效（剩余 ${status.cert.daysRemaining} 天）` : '开启时自动复用 Caddy 证书或走 Cloudflare DNS-01 签发'}</span>
        </div>
        <div className="flex items-center gap-2">
          {status.enabled && (
            <button onClick={() => void run('renew', () => api.renewDerpCert(), { errorMessage: '续签 DERP 证书失败', onSuccess: (st) => { setStatus(st); success('DERP 证书已续签并重载'); } })}
              disabled={isBusy} className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 flex items-center gap-1.5">
              <RefreshCw className={`w-3.5 h-3.5 ${isKeyBusy('renew') ? 'animate-spin' : ''}`} /><span>续签证书</span>
            </button>
          )}
          <button onClick={() => applyDerp(true, 'save')} disabled={isBusy}
            className="px-3.5 py-1.5 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/40 text-sky-200 font-semibold flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5" /><span>{isKeyBusy('save') ? '保存应用中…' : status.enabled ? '保存并应用 DERP' : '保存并启用 DERP'}</span>
          </button>
        </div>
      </div>

      {status.derpMapJson && (
        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-300 font-semibold flex items-center gap-1.5"><Server className="w-3.5 h-3.5 text-emerald-400" />Tailscale ACL derpMap 配置片段</span>
            <button onClick={() => { void navigator.clipboard?.writeText(status.derpMapJson || ''); success('已复制 derpMap JSON 到剪贴板'); }}
              className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1">
              <Copy className="w-3 h-3" /><span>复制 ACL JSON</span>
            </button>
          </div>
          <pre className="text-[11px] font-mono text-emerald-300/90 overflow-x-auto leading-relaxed">{status.derpMapJson}</pre>
        </div>
      )}
    </div>
  );
};
