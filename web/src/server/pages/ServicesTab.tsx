import React, { useState } from 'react';
import { ServerStatusResponse, TabKey } from '../types';
import { api } from '../api';
import { useAsyncAction } from '../../hooks';
import { DerpSection } from './services/DerpSection';
import { ClientSyncNoticeModal, ConfigEditorModal, CoreServiceGrid, KernelAndSniGrid, UpdateStateMap, UpgradeActionButton } from './services/ServiceSections';

export const ServicesTab: React.FC<{ status: ServerStatusResponse | null; onRefresh: () => void; onOpenLogs: (service: string) => void; onNavigate?: (tab: TabKey) => void }> = ({ status, onRefresh, onOpenLogs, onNavigate }) => {
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [viewingConfig, setViewingConfig] = useState<{ service: string; path: string; content: string } | null>(null);
  const [editedConfig, setEditedConfig] = useState('');
  const [editingSNI, setEditingSNI] = useState(false), [sniInput, setSniInput] = useState(''), [showSyncNotice, setShowSyncNotice] = useState(false);
  const [updateStates, setUpdateStates] = useState<UpdateStateMap>({});

  const handleCheckUpdate = (service: string) => void run(`${service}-check`, () => api.checkServiceUpdate(service), {
    errorMessage: `${service} 检查更新失败`,
    successMessage: (res) => res.hasUpdate ? `发现新版本 (v${res.latestVersion})，可点击升级按钮` : (res.message || `${service} 已是最新稳定版本，无需更新`),
    onSuccess: (res) => setUpdateStates((p) => ({ ...p, [service]: { checked: true, hasUpdate: res.hasUpdate, latestVersion: res.latestVersion, message: res.message } })),
  });

  const handleExecuteUpgrade = (service: string) => void run(`${service}-upgrade`, () => api.upgradeService(service), {
    errorMessage: `${service} 升级失败`,
    successMessage: (res) => res.message || `${service} 平滑升级成功`,
    onSuccess: (res) => {
      setUpdateStates((p) => { const n = { ...p }; delete n[service]; return n; });
      setTimeout(onRefresh, res.willRestartUI ? 2800 : 1500);
    },
  });

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-2xl glass-card flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white tracking-tight flex items-center gap-2 flex-wrap">
            <span>四核服务运维控制台</span>
            {status?.version && <span className="px-2 py-0.5 rounded-md bg-purple-500/15 text-purple-300 border border-purple-500/30 text-xs font-mono">SingCtl {status.version.startsWith('v') ? status.version : `v${status.version}`}</span>}
          </h2>
          <p className="text-xs text-slate-400 mt-1">支持对 SingCtl 主程序与四大核心服务进行版本巡检、平滑热升级、实时日志调取以及配置预检编辑</p>
        </div>
        <div className="flex items-center gap-2 shrink-0"><UpgradeActionButton service="singctl" color="purple" updateStates={updateStates} loading={busyKey} onCheckUpdate={handleCheckUpdate} onExecuteUpgrade={handleExecuteUpgrade} /></div>
      </div>

      <CoreServiceGrid status={status} loading={busyKey} updateStates={updateStates} onCheckUpdate={handleCheckUpdate} onExecuteUpgrade={handleExecuteUpgrade}
        onServiceAction={(svc, act) => void run(`${svc}-${act}`, () => api.serviceAction(svc, act), { errorMessage: '操作执行失败', successMessage: (r) => r.message, onSuccess: () => { setTimeout(onRefresh, 1000); } })}
        onOpenLogs={onOpenLogs}
        onViewConfig={(svc) => void run(`view-${svc}`, () => api.getServiceConfig(svc), { errorMessage: '无法获取配置文件', onSuccess: (res) => { setViewingConfig(res); setEditedConfig(res.content); } })}
        onRegenerateMaskSite={() => void run('caddy-mask', () => api.regenerateMaskSite(), { errorMessage: '重新生成伪装站失败', successMessage: (r) => r.message })}
        onNavigate={onNavigate} />

      <KernelAndSniGrid status={status}
        enablingBBR={isKeyBusy('bbr')} onEnableBBR={() => void run('bbr', () => api.enableBBR(), { errorMessage: '启用 BBR 失败', successMessage: (r) => r.message, onSuccess: () => { setTimeout(onRefresh, 1000); } })}
        applyingSockTune={isKeyBusy('sock')} onApplySocketTune={(defaultPreset) => void run('sock', () => api.applySocketTune({ defaultPreset, restartCaddy: true }), { errorMessage: '应用 QUIC/UDP 缓冲优化失败', successMessage: (r) => `${r.message || 'Socket 缓冲优化已应用'}${r.warnings?.length ? `（提示：${r.warnings.join('；')}）` : ''}`, onSuccess: (r) => { setTimeout(onRefresh, r.asyncCaddyRestart ? 2800 : 800); } })}
        editingSNI={editingSNI} setEditingSNI={setEditingSNI} sniInput={sniInput} setSniInput={setSniInput}
        updatingSNI={isKeyBusy('sni')} onSaveSNI={() => { if (sniInput.trim()) void run('sni', () => api.updateSNI(sniInput.trim()), { errorMessage: '更新 SNI 失败', successMessage: (r) => r.message, onSuccess: () => { setEditingSNI(false); setShowSyncNotice(true); setTimeout(onRefresh, 1500); } }); }} />

      <DerpSection onRefresh={onRefresh} />

      {viewingConfig && (
        <ConfigEditorModal viewingConfig={viewingConfig} editedConfig={editedConfig} setEditedConfig={setEditedConfig} savingConfig={isKeyBusy('saveCfg')}
          onClose={() => setViewingConfig(null)} onSave={() => void run('saveCfg', () => api.updateServiceConfig(viewingConfig.service, editedConfig), { errorMessage: '保存配置失败', successMessage: (r) => r.message, onSuccess: () => { setViewingConfig(null); setShowSyncNotice(true); setTimeout(onRefresh, 1200); } })} />
      )}
      {showSyncNotice && <ClientSyncNoticeModal onClose={() => setShowSyncNotice(false)} />}
    </div>
  );
};
