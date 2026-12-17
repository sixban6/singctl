import React, { useEffect, useState } from 'react';
import { RefreshCw, Stethoscope } from 'lucide-react';
import { DoctorReport, ServerStatusResponse, TabKey, TelemetrySnapshot } from '../types';
import { api, getBasePath } from '../api';
import { useAsyncAction } from '../../hooks';
import { useToast } from '../../ui';
import { CertHealthStrip, CoreServicesSummaryGrid, DoctorReportModal, FirewallDriftStrip, HardwareMetricsGrid, TelemetryCockpit } from './overview/OverviewSections';

export const OverviewTab: React.FC<{ status: ServerStatusResponse | null; onRefresh: () => void; onNavigate: (tab: TabKey) => void }> = ({ status, onRefresh, onNavigate }) => {
  const { success, error } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [doctorReport, setDoctorReport] = useState<DoctorReport | null>(null), [showDoctorModal, setShowDoctorModal] = useState(false);
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot | null>(null), [telemetryStreamLive, setTelemetryStreamLive] = useState(false);
  const isTelemetryEnabled = Boolean(telemetry?.enabled);

  useEffect(() => {
    let cancelled = false;
    api.getTelemetrySnapshot().then((s) => { if (!cancelled) setTelemetry(s); }).catch(() => {});
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!isTelemetryEnabled) return;
    let cancelled = false, es: EventSource | null = null, fallbackTimer: ReturnType<typeof setInterval> | null = null;
    const stopConnections = (markOffline: boolean) => {
      es?.close(); es = null;
      if (fallbackTimer) { clearInterval(fallbackTimer); fallbackTimer = null; }
      if (markOffline && !cancelled) setTelemetryStreamLive(false);
    };
    const fetchOnce = () => api.getTelemetrySnapshot().then((s) => { if (!cancelled) setTelemetry(s); }).catch(() => {});
    const startFallback = () => {
      if (fallbackTimer || cancelled || document.visibilityState !== 'visible') return;
      void fetchOnce();
      fallbackTimer = setInterval(() => { if (document.visibilityState === 'visible') void fetchOnce(); }, 2500);
    };
    const startStream = () => {
      stopConnections(false);
      if (cancelled || document.visibilityState !== 'visible') return;
      try {
        es = new EventSource(`${getBasePath()}/api/server/telemetry/stream`, { withCredentials: true });
        es.onopen = () => { if (!cancelled) setTelemetryStreamLive(true); };
        es.onmessage = (ev) => { if (!cancelled) try { setTelemetry(JSON.parse(ev.data) as TelemetrySnapshot); setTelemetryStreamLive(true); } catch { /* ignore */ } };
        es.onerror = () => { if (!cancelled) { stopConnections(true); startFallback(); } };
      } catch { startFallback(); }
    };
    const onVis = () => (document.visibilityState === 'visible' ? startStream() : stopConnections(true));
    startStream();
    document.addEventListener('visibilitychange', onVis);
    return () => { cancelled = true; document.removeEventListener('visibilitychange', onVis); stopConnections(false); };
  }, [isTelemetryEnabled]);

  const runningDoctor = isKeyBusy('doctor'), switchingDomain = busyKey?.startsWith('sw:') ? busyKey.slice(3) : null;
  const loadingAction = busyKey?.startsWith('svc:') ? busyKey.slice(4) : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-5 rounded-2xl glass-card">
        <div>
          <h2 className="text-lg font-semibold text-white tracking-tight flex items-center gap-2"><span>节点集群总览与健康状态</span><span className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" /></h2>
          <p className="text-xs text-slate-400 mt-0.5">监控守护四大核心组件，支持实时流量分流观测、独立运维控制与资源指标</p>
        </div>
        <div className="flex items-center gap-2.5 w-full sm:w-auto">
          <button onClick={() => void run('doctor', () => api.getDoctorReport(), { errorMessage: '体检执行失败', onSuccess: (res) => { setDoctorReport(res); setShowDoctorModal(true); if (res.score >= 90) success(`健康体检完成！健康评分: ${res.score}/100`); else error(`健康体检完成，评分 ${res.score}/100，存在需关注项`); } })} disabled={runningDoctor}
            className="flex-1 sm:flex-initial flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/30 text-xs font-semibold text-purple-200 disabled:opacity-50 shadow-lg shadow-purple-500/10">
            <Stethoscope className={`w-3.5 h-3.5 ${runningDoctor ? 'animate-spin' : ''}`} /><span>{runningDoctor ? '体检诊断中...' : '全链路体检'}</span>
          </button>
          <button onClick={onRefresh} className="flex-1 sm:flex-initial flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/60 text-xs font-medium text-slate-200"><RefreshCw className="w-3.5 h-3.5" /><span>刷新</span></button>
          <button onClick={() => { if (window.confirm('确定要一键重启所有核心服务吗 (Caddy, sing-box, SubHub, WARP)？')) void run('svc:all', () => api.serviceAction('all', 'restart'), { errorMessage: '操作失败', successMessage: '全部核心服务已发送重启指令', onSuccess: () => { setTimeout(onRefresh, 1500); } }); }} disabled={loadingAction === 'all'}
            className="flex-1 sm:flex-initial flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs font-semibold disabled:opacity-50">
            <RefreshCw className={`w-3.5 h-3.5 ${loadingAction === 'all' ? 'animate-spin' : ''}`} /><span>一键重启全服务</span>
          </button>
        </div>
      </div>

      <FirewallDriftStrip status={status} onNavigate={onNavigate} />
      <CertHealthStrip certs={status?.certs} onNavigate={onNavigate} />
      <TelemetryCockpit telemetry={telemetry} telemetryStreamLive={telemetryStreamLive} enablingTelemetry={isKeyBusy('telemetry')} switchingDomain={switchingDomain}
        onEnableTelemetry={() => void run('telemetry', () => api.enableTelemetry(), { errorMessage: '开启实时流量遥测失败', successMessage: (r) => r.message || '实时遥测已开启', onSuccess: (r) => setTelemetry(r.snapshot) })}
        onQuickSwitchDomain={(domain, currentOutbound) => {
          if (domain && domain !== 'unknown') void run(`sw:${domain}`, () => api.quickSwitchWarpTarget(domain, currentOutbound === 'WARP' ? 'DC' : 'WARP'), {
            errorMessage: '切换目标出口失败', successMessage: (r) => r.message, onSuccess: async () => { const snap = await api.getTelemetrySnapshot().catch(() => null); if (snap) setTelemetry(snap); },
          });
        }} onNavigate={onNavigate} />
      <CoreServicesSummaryGrid status={status} loadingAction={loadingAction}
        onQuickRestart={(service) => void run(`svc:${service}`, () => api.serviceAction(service, 'restart'), { errorMessage: '重启失败', successMessage: `服务 ${service} 重启成功`, onSuccess: () => { setTimeout(onRefresh, 1000); } })}
        onNavigate={onNavigate} />
      <HardwareMetricsGrid status={status} />
      {showDoctorModal && doctorReport && <DoctorReportModal doctorReport={doctorReport} onClose={() => setShowDoctorModal(false)} />}
    </div>
  );
};
