import React, { useEffect, useState } from 'react';
import {
  SourceUpsertInput, SubscriptionAccessLogItem, SubscriptionPreviewResponse,
  SubscriptionRiskSummary, SubscriptionSourceItem, SubscriptionsResponse,
} from '../types';
import { api } from '../api';
import { SUBS_AUDIT_CACHE_KEY, SUBS_CACHE_KEY } from '../prefetch';
import { peekCachedQuery, useAsyncAction, writeCachedQuery } from '../../hooks';
import { useToast } from '../../ui';
import { copyToClipboard } from '../../lib/clipboard';
import {
  AccessAuditCard, CachedSubAudit, ClientImportsAndDirectLinks, ConversionPreviewModal,
  QRCodeModal, SourceUpsertModal, SourcesPoolCard, UnifiedSubscriptionCard,
} from './subscriptions/SubscriptionSections';

export const SubscriptionsTab: React.FC<{ active?: boolean }> = ({ active = true }) => {
  const { success, error } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const cachedAudit = peekCachedQuery<CachedSubAudit>(SUBS_AUDIT_CACHE_KEY);
  const [data, setData] = useState<SubscriptionsResponse | null>(() => peekCachedQuery<SubscriptionsResponse>(SUBS_CACHE_KEY) ?? null);
  const [loading, setLoading] = useState(() => !peekCachedQuery(SUBS_CACHE_KEY));
  const [copiedKey, setCopiedKey] = useState<string | null>(null), [qrModalURL, setQrModalURL] = useState<string | null>(null);
  const [editingSource, setEditingSource] = useState<SourceUpsertInput | null>(null), [isAutoManagedEdit, setIsAutoManagedEdit] = useState(false);
  const [showPreviewModal, setShowPreviewModal] = useState(false), [previewTarget, setPreviewTarget] = useState('ClashMeta'), [previewData, setPreviewData] = useState<SubscriptionPreviewResponse | null>(null);
  const [auditLogs, setAuditLogs] = useState<SubscriptionAccessLogItem[]>(() => cachedAudit?.logs || []);
  const [riskSummary, setRiskSummary] = useState<SubscriptionRiskSummary | null>(() => cachedAudit?.riskSummary || null);
  const [bannedIps, setBannedIps] = useState<Set<string>>(() => new Set(cachedAudit?.bannedIps || []));

  const loadData = (silent?: boolean | React.SyntheticEvent) => {
    const isSilent = silent === true;
    if (!isSilent && !data) setLoading(true);
    return run('load', () => api.getSubscriptions(), {
      silentError: isSilent, errorMessage: '获取订阅信息失败',
      onSuccess: (res) => { setData(res); writeCachedQuery(SUBS_CACHE_KEY, res); },
    }).finally(() => setLoading(false));
  };

  const loadAuditLogs = (silent?: boolean | React.SyntheticEvent) => run(silent === true ? 'auditSilent' : 'audit', () => api.getSubscriptionAuditLogs(), {
    silentError: true,
    onSuccess: (res) => { setAuditLogs(res.logs || []); setRiskSummary(res.riskSummary || null); setBannedIps(new Set(res.bannedIps || [])); writeCachedQuery(SUBS_AUDIT_CACHE_KEY, res); },
  });

  useEffect(() => {
    if (!active) return;
    void loadData(Boolean(peekCachedQuery(SUBS_CACHE_KEY)));
    void loadAuditLogs(Boolean(peekCachedQuery(SUBS_AUDIT_CACHE_KEY)));
  }, [active]);

  const copyText = (text: string, key: string) => void copyToClipboard(text).then(() => { setCopiedKey(key); success('已复制到剪贴板'); setTimeout(() => setCopiedKey(null), 2000); }, () => error('复制失败，请手动复制'));

  const handleSaveSource = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingSource) return;
    void run('saveSrc', () => api.upsertSubSource(editingSource), {
      errorMessage: '保存订阅源失败', successMessage: (r) => r.message || '订阅源已保存',
      onSuccess: async () => { setEditingSource(null); await loadData(); },
    });
  };

  const handleRefreshSources = (targetName?: string) => void run(`refresh:${targetName || '__all__'}`, () => api.refreshSubSources(targetName), {
    errorMessage: '刷新远程订阅源失败', successMessage: (r) => r.message || '远程订阅源已刷新',
    onSuccess: (res) => { if (res.sources) setData((p) => (p ? { ...p, sources: res.sources } : p)); },
    onError: () => { void loadData(true); },
  });

  const handleRotateKey = () => {
    if (window.confirm('确定要轮换订阅访问密钥吗？\n\n轮换后，旧订阅链接将立即失效，所有手机/电脑客户端需重新复制或扫码导入新订阅地址。')) {
      void run('rotate', () => api.rotateSubKey(), { errorMessage: '轮换订阅密钥失败', successMessage: (r) => r.message || '订阅密钥已轮换', onSuccess: () => loadData() });
    }
  };

  const fetchPreview = (target: string) => {
    setPreviewTarget(target); setShowPreviewModal(true);
    void run('preview', () => api.previewSubscription(target), { errorMessage: '生成预览失败', onSuccess: setPreviewData });
  };

  const handleDownloadPreview = () => {
    if (!previewData) return;
    const url = URL.createObjectURL(new Blob([previewData.content], { type: previewData.contentType || 'text/plain;charset=utf-8' }));
    Object.assign(document.createElement('a'), { href: url, download: previewData.filename || `subhub-${previewData.target}.txt` }).click();
    URL.revokeObjectURL(url); success(`已下载 ${previewData.filename}`);
  };

  if (loading && !data) {
    return <div className="p-12 text-center text-slate-400 glass-card rounded-2xl"><div className="animate-spin w-6 h-6 border-2 border-emerald-500 border-t-transparent rounded-full mx-auto mb-3" /><span>正在读取节点与订阅配置...</span></div>;
  }

  const sources = data?.sources || [], totalNodes = sources.reduce((acc, s) => (s.enabled ? acc + (s.nodeCount || 0) : acc), 0);
  const refreshingSource = busyKey?.startsWith('refresh:') ? busyKey.slice(8) : null;
  const blockingIP = busyKey?.startsWith('block:') ? busyKey.slice(6) : null;

  return (
    <div className="space-y-6">
      <UnifiedSubscriptionCard data={data} totalNodes={totalNodes} copiedKey={copiedKey} rotatingKey={isKeyBusy('rotate')} loading={loading} onCopyText={copyText} onShowQRCode={setQrModalURL} onFetchPreview={fetchPreview} onRotateKey={handleRotateKey} onReload={() => void loadData()} />
      <SourcesPoolCard sources={sources} refreshingSource={refreshingSource} onRefreshSources={handleRefreshSources}
        onAddSource={() => { setIsAutoManagedEdit(false); setEditingSource({ displayName: '', source: 'local', url: '', content: '', remark: '', userAgent: 'auto', proxyMode: 'auto', enabled: true }); }}
        onEditSource={(i) => { setIsAutoManagedEdit(i.autoManaged); setEditingSource({ name: i.name, displayName: i.displayName, source: i.source, url: i.url, content: i.content, remark: i.remark, userAgent: i.userAgent || 'auto', proxyMode: i.proxyMode || 'auto', enabled: i.enabled }); }}
        onToggleSourceEnabled={(item: SubscriptionSourceItem) => void run('toggleSrc', () => api.upsertSubSource({ name: item.name, displayName: item.displayName, source: item.source, url: item.url, content: item.content, remark: item.remark, enabled: !item.enabled }), { errorMessage: '更新状态失败', successMessage: item.enabled ? `已停用订阅源「${item.displayName}」` : `已启用订阅源「${item.displayName}」`, onSuccess: () => loadData() })}
        onDeleteSource={(item: SubscriptionSourceItem) => { if (window.confirm(`确定要从聚合节点池中移除「${item.displayName}」吗？`)) void run('delSrc', () => api.deleteSubSource(item.name), { errorMessage: '删除订阅源失败', successMessage: (r) => r.message || '已删除订阅源', onSuccess: () => loadData() }); }} />
      <ClientImportsAndDirectLinks data={data} copiedKey={copiedKey} onCopyText={copyText} onShowQRCode={setQrModalURL} />
      <AccessAuditCard auditLogs={auditLogs} riskSummary={riskSummary} bannedIps={bannedIps} blockingIP={blockingIP} loadingAudit={isKeyBusy('audit')} clearingAudit={isKeyBusy('clearAudit')} rotatingKey={isKeyBusy('rotate')}
        onRefreshAudit={() => void loadAuditLogs()}
        onClearAudit={() => { if (window.confirm('确定要清空近期订阅拉取与拦截记录吗？')) void run('clearAudit', () => api.clearSubscriptionAuditLogs(), { errorMessage: '清空审计记录失败', successMessage: (r) => r.message || '订阅审计记录已清空', onSuccess: () => { setAuditLogs([]); setRiskSummary(null); } }); }}
        onRotateKey={handleRotateKey}
        onBlockIP={(ip) => { const t = ip.trim(); if (t && t !== '-') void run(`block:${t}`, () => api.blockSniffer(t, 'all', 'all'), { errorMessage: '拉黑 IP 失败', successMessage: (r) => r.message || `已全集群拉黑异常订阅拉取 IP: ${t}`, onSuccess: () => setBannedIps((p) => new Set([...p, t])) }); }} />
      {editingSource && <SourceUpsertModal editingSource={editingSource} setEditingSource={setEditingSource} isAutoManagedEdit={isAutoManagedEdit} savingSource={isKeyBusy('saveSrc')} onSave={handleSaveSource} />}
      {showPreviewModal && <ConversionPreviewModal previewTarget={previewTarget} previewData={previewData} loadingPreview={isKeyBusy('preview')} copiedKey={copiedKey} onSelectTarget={fetchPreview} onCopyContent={() => previewData && copyText(previewData.content, 'preview-copy')} onDownload={handleDownloadPreview} onClose={() => setShowPreviewModal(false)} />}
      {qrModalURL && <QRCodeModal url={qrModalURL} onClose={() => setQrModalURL(null)} />}
    </div>
  );
};
