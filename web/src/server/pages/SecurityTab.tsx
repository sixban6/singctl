import React, { useEffect, useState } from 'react';
import { AuditLogItem, BannedIP, CertHealthItem, FleetHealReport, HealStatusReport, ServerStatusResponse, SniffSummary } from '../types';
import { api } from '../api';
import { BANS_CACHE_KEY, HEAL_CACHE_KEY, SNIFF_CACHE_KEY } from '../prefetch';
import { peekCachedQuery, useAsyncAction, writeCachedQuery } from '../../hooks';
import { useToast } from '../../ui';
import { AccessAndCredentialsCards, AuditOperationsCard, BanListCard, CertAndBackupGrid, SelfHealingCenterCard } from './security/SecuritySections';
import { SniffingDefenseCard } from './security/SniffingDefenseCard';

export const SecurityTab: React.FC<{ active?: boolean; status: ServerStatusResponse | null; onRefresh: () => void }> = ({ active = true, status, onRefresh }) => {
  const { error } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [healStatus, setHealStatus] = useState<HealStatusReport | null>(() => peekCachedQuery<HealStatusReport>(HEAL_CACHE_KEY) ?? null);
  const [loadingHeal, setLoadingHeal] = useState(() => !peekCachedQuery(HEAL_CACHE_KEY));
  const [syncPolicyToFleet, setSyncPolicyToFleet] = useState(true), [lastFleetHeal, setLastFleetHeal] = useState<FleetHealReport | null>(null);
  const [bans, setBans] = useState<BannedIP[]>(() => peekCachedQuery<{ bans: BannedIP[] }>(BANS_CACHE_KEY)?.bans || []);
  const [certs, setCerts] = useState<CertHealthItem[]>(status?.certs || []);
  const [sniffSummary, setSniffSummary] = useState<SniffSummary | null>(() => peekCachedQuery<SniffSummary>(SNIFF_CACHE_KEY) ?? null);
  const [selectedSniffNode, setSelectedSniffNode] = useState('all'), [syncBlockCluster, setSyncBlockCluster] = useState(true);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>(status?.auditLogs || []);

  const fetchHealStatus = (silent = false, force = false) => {
    if (!silent && !peekCachedQuery(HEAL_CACHE_KEY)) setLoadingHeal(true);
    return api.getHealStatus(force).then((rep) => { setHealStatus(rep); writeCachedQuery(HEAL_CACHE_KEY, rep); }).catch(() => {}).finally(() => setLoadingHeal(false));
  };
  const fetchBans = (silent?: boolean | React.SyntheticEvent) => run(silent === true ? 'bansS' : 'bans', () => api.getBans(), {
    silentError: true, onSuccess: (res) => { setBans(res.bans || []); writeCachedQuery(BANS_CACHE_KEY, res); },
  });
  const fetchSniffers = (nodeScope = selectedSniffNode, force = false, silent = false) => run(silent ? 'sniffS' : 'sniff', () => api.getSniffers(nodeScope, force), {
    silentError: true, onSuccess: (res) => { setSniffSummary(res); if (nodeScope === 'all') writeCachedQuery(SNIFF_CACHE_KEY, res); },
  });
  const fetchAuditLogs = (silent?: boolean | React.SyntheticEvent) => run(silent === true ? 'auditS' : 'audit', () => api.getAuditLogs(), {
    silentError: true, onSuccess: (res) => setAuditLogs(res.logs || []),
  });

  useEffect(() => {
    if (!active) return;
    void fetchHealStatus(Boolean(peekCachedQuery(HEAL_CACHE_KEY)));
    void fetchBans(Boolean(peekCachedQuery(BANS_CACHE_KEY)));
    void fetchSniffers(selectedSniffNode, false, Boolean(sniffSummary));
    if (!status?.auditLogs?.length) void fetchAuditLogs(true);
  }, [active]);

  useEffect(() => { if (status?.auditLogs) setAuditLogs(status.auditLogs); }, [status?.auditLogs]);
  useEffect(() => { if (status?.certs) setCerts(status.certs); }, [status?.certs]);

  const handleUnban = (ip: string) => {
    if (ip === 'all' && !window.confirm('确定要全链路解封所有当前拦截 IP 及手动封禁网段吗？')) return;
    void run(`unban:${ip}`, () => api.unban(ip, syncBlockCluster ? 'all' : selectedSniffNode, selectedSniffNode), {
      errorMessage: '解封失败', successMessage: (r) => r.message || `已成功解除 ${ip} 的封锁`,
      onSuccess: async (res) => { if (res.summary) setSniffSummary(res.summary); else await fetchSniffers(selectedSniffNode, false, true); await fetchBans(true); await fetchAuditLogs(true); },
    });
  };

  const handleBlockSniffer = (target: string, onClearInput?: () => void) => {
    const trimmed = target.trim();
    if (!trimmed) { error('请输入要封禁的 IP 地址或 /24 网段'); return; }
    void run(`block:${trimmed}`, () => api.blockSniffer(trimmed, syncBlockCluster ? 'all' : selectedSniffNode, selectedSniffNode), {
      errorMessage: '封禁失败', successMessage: (r) => r.message || `已封禁 ${trimmed}`,
      onSuccess: async (res) => { setSniffSummary(res.summary); onClearInput?.(); await fetchBans(true); await fetchAuditLogs(true); },
    });
  };

  const runningHealScope = isKeyBusy('heal:local') ? 'local' : isKeyBusy('heal:fleet') ? 'fleet' : null;
  const unbanningIP = busyKey?.startsWith('unban:') ? busyKey.slice(6) : null;
  const blockingTarget = busyKey?.startsWith('block:') ? busyKey.slice(6) : null;

  return (
    <div className="space-y-5 sm:space-y-6">
      <SelfHealingCenterCard healStatus={healStatus} loadingHeal={loadingHeal} runningHealScope={runningHealScope} savingPolicy={isKeyBusy('policy')}
        syncPolicyToFleet={syncPolicyToFleet} setSyncPolicyToFleet={setSyncPolicyToFleet} lastFleetHeal={lastFleetHeal} onClearFleetHeal={() => setLastFleetHeal(null)}
        onRunHeal={(scope) => {
          if (scope === 'fleet' && !window.confirm('确定对全舰队与本机执行「三层自动化安全自愈」吗？\n\n• 核心组件与系统安全补丁将在后台并发无感热修复（失败秒级回滚）\n• 需加载新内核的子节点将按【单台串行滚动重启 + 异常熔断】方式执行，保障全网永不断流。')) return;
          void run(`heal:${scope}`, () => api.runHeal({ scope, allowReboot: scope === 'fleet' }), {
            errorMessage: '执行安全自愈失败', successMessage: (r) => r.message,
            onSuccess: async (res) => { setHealStatus(res.status); if (res.fleetReport) setLastFleetHeal(res.fleetReport); onRefresh(); await fetchAuditLogs(true); },
          });
        }}
        onRescan={() => void fetchHealStatus(false, true)}
        onTogglePolicy={(nextEnabled, nextAutoReboot) => void run('policy', () => api.updateHealPolicy({ autoHealEnabled: nextEnabled, schedule: healStatus?.policy?.schedule || '*-*-* 04:00:00', autoReboot: nextAutoReboot, applyToFleet: syncPolicyToFleet }), {
          errorMessage: '保存自动自愈策略失败', successMessage: (r) => r.message, onSuccess: async (res) => { setHealStatus(res.status); await fetchAuditLogs(true); },
        })} />
      <AccessAndCredentialsCards status={status} onRefresh={onRefresh} />
      <SniffingDefenseCard sniffSummary={sniffSummary} loadingSniff={isKeyBusy('sniff')} selectedSniffNode={selectedSniffNode} syncBlockCluster={syncBlockCluster} setSyncBlockCluster={setSyncBlockCluster}
        blockingTarget={blockingTarget} unbanningIP={unbanningIP}
        onSelectSniffNode={(id) => { setSelectedSniffNode(id); void fetchSniffers(id, false, false); }}
        onRefreshSniffers={() => void fetchSniffers(selectedSniffNode, true, false)}
        onBlockSniffer={handleBlockSniffer} onUnban={handleUnban} />
      <BanListCard bans={bans} loadingBans={isKeyBusy('bans')} unbanningIP={unbanningIP} onRefreshBans={() => void fetchBans()} onUnban={handleUnban} />
      <CertAndBackupGrid certs={certs} loadingCerts={isKeyBusy('certs')} onRefreshCerts={() => void run('certs', () => api.getCerts(true), { errorMessage: '读取证书状态失败', onSuccess: (r) => setCerts(r.certs || []) })} onRefreshParent={onRefresh} onRefreshAuditLogs={() => void fetchAuditLogs()} />
      <AuditOperationsCard auditLogs={auditLogs} loadingAudit={isKeyBusy('audit')} onRefreshAuditLogs={() => void fetchAuditLogs()} />
    </div>
  );
};
