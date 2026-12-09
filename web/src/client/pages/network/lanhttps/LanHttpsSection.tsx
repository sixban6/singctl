import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Download, Lock, RefreshCw, Shield, Smartphone } from 'lucide-react';
import {
  Badge,
  Button,
  CardSkeleton,
  CollapsibleBox,
  ConfirmDialog,
  ErrorRetryBanner,
  InfoBanner,
  SectionCard,
  ToggleRow,
  useToast,
} from '../../../../ui';
import { useAsyncAction, useCachedQuery } from '../../../../hooks';
import { maskFullIP, redactInlineSensitive } from '../../../../lib/privacyMask';
import { clientApi } from '../../../api';
import { LAN_HTTPS_STATUS_CACHE_KEY } from '../../../cacheKeys';
import {
  ClientLANHTTPSApplyResponse,
  ClientLANHTTPSConfig,
  ClientLANHTTPSEffectiveRoute,
  ClientLANHTTPSRoute,
  ClientLANHTTPSStatusReport,
} from '../../../types';
import { AddProxyRouteModal } from './AddProxyRouteModal';
import { formatDnsEngineLabel, maskRouteHost } from './lanHttpsHelpers';
import { LanHttpsRoutesPanel } from './LanHttpsRoutesPanel';
import { LanHttpsSettingsBlock } from './LanHttpsSettingsBlock';

export const LanHttpsSection: React.FC<{
  busy?: boolean;
  privacyMask?: boolean;
  syncVersion?: number;
  onRefreshStatus?: () => void;
  onHttpsChanged?: () => void;
}> = ({ busy = false, privacyMask = false, syncVersion = 0, onRefreshStatus, onHttpsChanged }) => {
  const { success, toast } = useToast();
  const { isKeyBusy, isBusy, run } = useAsyncAction();
  const { data: status, loading, refreshing, error, setData, refetch } = useCachedQuery<ClientLANHTTPSStatusReport>(
    LAN_HTTPS_STATUS_CACHE_KEY,
    () => clientApi.getLANHTTPSStatus(),
  );

  const [certMode, setCertMode] = useState<'local_ca' | 'acme_cf'>('local_ca');
  const [listenPort, setListenPort] = useState('443');
  const [domain, setDomain] = useState('');
  const [cfDnsKey, setCfDnsKey] = useState('');
  const [clearCfKey, setClearCfKey] = useState(false);
  const [autoHomeDomain, setAutoHomeDomain] = useState(true);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<ClientLANHTTPSEffectiveRoute | null>(null);
  const [deletingHost, setDeletingHost] = useState<string | null>(null);
  const lastSyncRef = useRef(syncVersion);

  const hydrateForm = (cfg?: ClientLANHTTPSConfig) => {
    setCertMode(cfg?.certMode === 'acme_cf' ? 'acme_cf' : 'local_ca');
    setListenPort(String(cfg?.listenPort || 443));
    setDomain(cfg?.domain || '');
    setCfDnsKey('');
    setClearCfKey(false);
    setAutoHomeDomain(cfg?.autoHomeDomain !== false);
  };

  useEffect(() => {
    if (status?.config) hydrateForm(status.config);
  }, [status]);

  useEffect(() => {
    if (syncVersion !== lastSyncRef.current) {
      lastSyncRef.current = syncVersion;
      void refetch(true);
    }
  }, [syncVersion, refetch]);

  const savedCfg = status?.config;
  const savedCertMode: 'local_ca' | 'acme_cf' = savedCfg?.certMode === 'acme_cf' ? 'acme_cf' : 'local_ca';
  const parsedPort = Number.parseInt(listenPort, 10) || 443;

  const hasChanges = useMemo(() => {
    if (!savedCfg) return false;
    return (
      certMode !== savedCertMode ||
      parsedPort !== (savedCfg.listenPort || 443) ||
      domain.trim() !== (savedCfg.domain || '') ||
      cfDnsKey.trim() !== '' ||
      clearCfKey ||
      autoHomeDomain !== (savedCfg.autoHomeDomain !== false)
    );
  }, [savedCfg, savedCertMode, certMode, parsedPort, domain, cfDnsKey, clearCfKey, autoHomeDomain]);

  const toggling = isKeyBusy('toggle');
  const saving = isKeyBusy('save');
  const renewing = isKeyBusy('renew');
  const adding = isKeyBusy('add-route');
  const restoring = isKeyBusy('restore');
  const allBusy = busy || isBusy;

  const applyConfig = (nextEnabled: boolean, actionKey: 'toggle' | 'save') => {
    if (nextEnabled && certMode === 'acme_cf') {
      if (!domain.trim()) {
        toast('Cloudflare 通配符模式必须填写内网基础域名（如 lan.example.com）', 'error');
        return;
      }
      if (!cfDnsKey.trim() && (!status?.hasCfDnsKey || clearCfKey)) {
        toast('请填写 Cloudflare DNS API Token 以签发通配符证书', 'error');
        return;
      }
    }
    const payload: ClientLANHTTPSConfig = nextEnabled
      ? {
          enabled: true,
          listenPort: parsedPort,
          certMode,
          domain: domain.trim(),
          cfDnsKey: cfDnsKey.trim(),
          clearCfDnsKey: clearCfKey,
          autoHomeDomain,
          routes: savedCfg?.routes ?? [],
        }
      : { enabled: false };

    void run(actionKey, () => clientApi.saveLANHTTPSConfig(payload), {
      errorMessage: nextEnabled ? '启用或应用纯内网 HTTPS 失败' : '关闭纯内网 HTTPS 失败',
      onSuccess: (res: ClientLANHTTPSApplyResponse) => {
        if (res.status) setData(res.status);
        setCfDnsKey('');
        setClearCfKey(false);
        onRefreshStatus?.();
        onHttpsChanged?.();
        success(res.message || (nextEnabled ? '纯内网 HTTPS 反代已开启并同步本地 DNS' : '纯内网 HTTPS 已关闭并清理私网监听'));
      },
    });
  };

  const handleAddCustomRoute = async (route: ClientLANHTTPSRoute): Promise<boolean> => {
    const current = (savedCfg?.routes || []).filter((r) => r.host.trim().toLowerCase() !== route.host.toLowerCase());
    const nextRoutes = [...current, route];
    const payload: ClientLANHTTPSConfig = {
      enabled: Boolean(status?.enabled),
      listenPort: savedCfg?.listenPort || status?.listenPort || 443,
      certMode: savedCfg?.certMode || status?.certMode || 'local_ca',
      domain: savedCfg?.domain || '',
      autoHomeDomain: savedCfg?.autoHomeDomain !== false,
      routes: nextRoutes,
    };
    const res = await run('add-route', () => clientApi.saveLANHTTPSConfig(payload), {
      errorMessage: '添加自定义反代失败',
      onSuccess: (r: ClientLANHTTPSApplyResponse) => {
        if (r.status) setData(r.status);
        onRefreshStatus?.();
        onHttpsChanged?.();
        success(r.message || `已添加反代入口 https://${maskRouteHost(route.host, privacyMask)}`);
      },
    });
    return Boolean(res);
  };

  const handleConfirmDeleteRoute = () => {
    if (!deleteTarget) return;
    const host = deleteTarget.host;
    setDeletingHost(host);
    void run('delete-route', () => clientApi.deleteLANHTTPSRoute(host), {
      errorMessage: `移除入口 ${host} 失败`,
      onSuccess: (res: ClientLANHTTPSApplyResponse) => {
        if (res.status) setData(res.status);
        setDeleteTarget(null);
        onRefreshStatus?.();
        onHttpsChanged?.();
        success(res.message || `已移除 HTTPS 入口 ${maskRouteHost(host, privacyMask)}`);
      },
      onError: () => setDeleteTarget(null),
    }).finally(() => setDeletingHost(null));
  };

  const handleRestoreRoutes = (host?: string) => {
    void run('restore', () => clientApi.restoreLANHTTPSRoutes(host), {
      errorMessage: '恢复已隐藏入口失败',
      onSuccess: (res: ClientLANHTTPSApplyResponse) => {
        if (res.status) setData(res.status);
        onRefreshStatus?.();
        onHttpsChanged?.();
        success(res.message || (host ? `已恢复 ${maskRouteHost(host, privacyMask)}` : '已恢复全部隐藏的内置入口'));
      },
    });
  };

  if (loading && !status) {
    return (
      <div className="space-y-4">
        <CardSkeleton rows={4} />
      </div>
    );
  }

  if (error && !status) {
    return (
      <SectionCard title="纯内网 HTTPS 入口与反代" icon={<Lock className="w-4 h-4 text-emerald-400" />}>
        <ErrorRetryBanner error={error} label="加载纯内网 HTTPS 状态失败" onRetry={() => void refetch(false)} />
      </SectionCard>
    );
  }

  if (!status) return null;

  const cert = status.cert;
  const effRoutes = status.effectiveRoutes ?? [];
  const excludedHosts = status.excludedHosts ?? status.config?.excludedHosts ?? [];
  const dnsEngineLabel = formatDnsEngineLabel(status.dnsEngine);
  const combinedWarnings = [...(status.warnings || []), ...(status.dnsWarnings || [])];

  const healthBadge = status.running ? (
    <Badge tone="ok" dot pulse>
      运行中 :{status.listenPort}
    </Badge>
  ) : status.enabled ? (
    <Badge tone="warn">已启用 · 未监听</Badge>
  ) : (
    <Badge tone="neutral">未启用</Badge>
  );

  const dnsBadge = status.enabled ? (
    status.dnsSynced ? (
      <Badge tone="ok" dot>
        DNS 已同步{dnsEngineLabel ? ` (${dnsEngineLabel})` : ''}
      </Badge>
    ) : (
      <Badge tone="warn">
        DNS 待同步{dnsEngineLabel ? ` (${dnsEngineLabel})` : ''}
      </Badge>
    )
  ) : null;

  const certBadge = cert?.valid ? (
    <Badge tone={cert.daysRemaining <= 14 ? 'warn' : 'ok'}>
      证书有效 · 剩余 {cert.daysRemaining} 天
    </Badge>
  ) : null;

  return (
    <div className="space-y-4">
      <SectionCard
        title="纯内网 HTTPS 入口与反代 (Zero-WAN TLS 1.3)"
        icon={<Lock className="w-4 h-4 text-emerald-400" />}
        subtitle="强制仅绑定私网 / 回环 / Tailscale 地址，自动联动本地 DNS 解析并覆盖全部内网服务"
        actions={
          <div className="flex items-center gap-2 flex-wrap">
            {healthBadge}
            {dnsBadge}
            {certBadge}
            <Button
              size="xs"
              variant="ghost"
              loading={refreshing}
              disabled={allBusy}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={() => void refetch(false)}
            >
              刷新
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          {error && <ErrorRetryBanner error={error} label="刷新 HTTPS 状态失败" onRetry={() => void refetch(false)} />}

          {combinedWarnings.length > 0 && (
            <InfoBanner tone="warn" title="运行与 DNS 同步告警">
              {combinedWarnings.map((w) => redactInlineSensitive(w, privacyMask)).join('；')}
            </InfoBanner>
          )}

          <ToggleRow
            icon={<Shield className="w-4 h-4 text-emerald-400" />}
            title="启用纯内网 HTTPS 反向代理"
            badge={
              <Badge tone="neutral">
                {status.certMode === 'acme_cf' ? 'Cloudflare 真证书' : '内置 Root CA'}
              </Badge>
            }
            description={
              status.running
                ? `私网监听：${(status.listenAddrs || []).map((a) => maskFullIP(a, privacyMask)).join(', ')}${status.lanIp ? ` · DNS 解析至 ${maskFullIP(status.lanIp, privacyMask)}` : ''}`
                : '开启后自动签发 TLS 1.3 证书并同步本地 DNS，免输端口号安全直连路由面板、LuCI、AdGuard 与 NAS。'
            }
            checked={status.enabled}
            disabled={allBusy}
            tone="emerald"
            extra={
              toggling ? (
                <span className="text-[11px] text-emerald-400">
                  正在{status.enabled ? '关闭监听与清理 DNS' : '签发证书并同步 DNS'}…
                </span>
              ) : undefined
            }
            onChange={(next) => applyConfig(next, 'toggle')}
          />

          {(status.hasLocalCa || status.enabled || cert?.valid) && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-secondary">
              <div>
                {cert?.valid ? (
                  <span>
                    TLS 证书正常 · 剩余 <strong className="text-emerald-300 font-mono">{cert.daysRemaining} 天</strong>
                    {cert.sans?.length ? ` · 已覆盖 ${cert.sans.length} 个域名/IP` : ''}
                  </span>
                ) : (
                  <span>开启后将自动签发证书并安全落盘至 0600 隔离目录</span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {status.hasLocalCa && (
                  <>
                    <a
                      href={clientApi.getLANHTTPSAppleProfileUrl()}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-sky-500/30 bg-sky-500/10 hover:bg-sky-500/20 text-xs text-sky-300 transition-colors"
                    >
                      <Smartphone className="w-3.5 h-3.5" />
                      <span>Apple 描述文件 (.mobileconfig)</span>
                    </a>
                    <a
                      href={clientApi.getLANHTTPSCACertUrl()}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-subtle bg-surface2/70 hover:bg-surface2 text-xs text-primary transition-colors"
                    >
                      <Download className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Root CA (.crt)</span>
                    </a>
                  </>
                )}
                {status.enabled && (
                  <Button
                    size="xs"
                    variant="secondary"
                    loading={renewing}
                    disabled={allBusy}
                    icon={<RefreshCw className="w-3 h-3" />}
                    onClick={() =>
                      void run('renew', () => clientApi.renewLANHTTPSCert(), {
                        errorMessage: '证书续签失败',
                        onSuccess: (res) => {
                          if (res.status) setData(res.status);
                          success('内网 HTTPS 证书已续签');
                        },
                      })
                    }
                  >
                    立即续签证书
                  </Button>
                )}
              </div>
            </div>
          )}

          {status.hasLocalCa && status.certMode !== 'acme_cf' && (
            <CollapsibleBox
              title="内置 Root CA 信任指引（2 步全设备绿锁，使用 Cloudflare 真证书可免此步）"
              defaultOpen={false}
            >
              <div className="text-[11px] text-secondary space-y-1.5 leading-relaxed">
                <p>
                  <strong className="text-primary">iPhone / iPad：</strong>
                  点击上方下载 <code className="font-mono text-sky-300">.mobileconfig</code> 并安装，再于「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。
                </p>
                <p>
                  <strong className="text-primary">macOS：</strong>
                  macOS 导入后若浏览器仍提示不安全，请在「钥匙串访问 → 登录」双击 <code className="font-mono text-sky-300">SingCtl LAN Root CA</code> → 展开「信任」→ 将「安全套接字层 (SSL)」改为「始终信任」并重开浏览器。
                </p>
                <p>
                  <strong className="text-primary">Windows / Android / Linux：</strong>
                  下载 <code className="font-mono text-emerald-300">.crt</code> 导入系统「受信任的根证书颁发机构」，重启浏览器后全部 <code className="font-mono">.home</code> 地址无警告绿锁。
                </p>
              </div>
            </CollapsibleBox>
          )}

          <LanHttpsRoutesPanel
            routes={effRoutes}
            excludedHosts={excludedHosts}
            enabled={status.enabled}
            running={status.running}
            lanIp={status.lanIp}
            listenPort={status.listenPort || parsedPort}
            privacyMask={privacyMask}
            disabled={allBusy}
            deletingHost={deletingHost}
            restoring={restoring}
            onOpenAddModal={() => setAddModalOpen(true)}
            onRequestDelete={setDeleteTarget}
            onRestoreAll={() => handleRestoreRoutes()}
            onRestoreOne={(host) => handleRestoreRoutes(host)}
          />

          <LanHttpsSettingsBlock
            enabled={status.enabled}
            certMode={certMode}
            savedCertMode={savedCertMode}
            listenPort={listenPort}
            domain={domain}
            savedDomain={savedCfg?.domain || ''}
            cfDnsKey={cfDnsKey}
            clearCfKey={clearCfKey}
            hasCfDnsKey={status.hasCfDnsKey}
            autoHomeDomain={autoHomeDomain}
            hasChanges={hasChanges}
            saving={saving}
            disabled={allBusy}
            privacyMask={privacyMask}
            onCertModeChange={setCertMode}
            onListenPortChange={setListenPort}
            onDomainChange={setDomain}
            onCfDnsKeyChange={setCfDnsKey}
            onClearCfKeyChange={setClearCfKey}
            onAutoHomeDomainChange={setAutoHomeDomain}
            onReset={() => hydrateForm(savedCfg)}
            onSave={() => applyConfig(true, 'save')}
          />
        </div>
      </SectionCard>

      <AddProxyRouteModal
        open={addModalOpen}
        listenPort={status.listenPort || parsedPort}
        defaultDomain={savedCfg?.domain || domain}
        certMode={certMode}
        saving={adding}
        onClose={() => setAddModalOpen(false)}
        onSubmit={handleAddCustomRoute}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`移除 HTTPS 入口 ${deleteTarget ? maskRouteHost(deleteTarget.host, privacyMask) : ''}？`}
        description={
          deleteTarget?.source === 'custom'
            ? '移除后将删除此自定义反代规则、更新 TLS 证书并同步清理对应本地 DNS 重写。'
            : '移除后将隐藏该内置/设备 HTTPS 反代入口并同步更新本地 DNS；随时可点击「恢复已隐藏的内置入口」一键找回。'
        }
        confirmText="确认移除"
        danger
        loading={Boolean(deletingHost)}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDeleteRoute}
      />
    </div>
  );
};
