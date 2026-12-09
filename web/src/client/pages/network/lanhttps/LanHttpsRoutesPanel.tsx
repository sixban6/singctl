import React from 'react';
import { ExternalLink, Globe, Info, Lock, Plus, RotateCcw, Trash2 } from 'lucide-react';
import { Badge, Button, CopyButton } from '../../../../ui';
import { copyPlainText } from '../../../lib/leakProbes';
import { ClientLANHTTPSEffectiveRoute } from '../../../types';
import {
  buildHttpsUrl,
  buildMaskedHttpsLabel,
  maskRouteHost,
  maskTargetUrl,
  routeSourceMeta,
} from './lanHttpsHelpers';

export interface LanHttpsRoutesPanelProps {
  routes: ClientLANHTTPSEffectiveRoute[];
  excludedHosts: string[];
  enabled: boolean;
  running: boolean;
  lanIp?: string;
  listenPort: number;
  privacyMask: boolean;
  disabled: boolean;
  deletingHost: string | null;
  restoring: boolean;
  onOpenAddModal: () => void;
  onRequestDelete: (route: ClientLANHTTPSEffectiveRoute) => void;
  onRestoreAll: () => void;
  onRestoreOne: (host: string) => void;
}

export const LanHttpsRoutesPanel: React.FC<LanHttpsRoutesPanelProps> = ({
  routes,
  excludedHosts,
  enabled,
  running,
  lanIp,
  listenPort,
  privacyMask,
  disabled,
  deletingHost,
  restoring,
  onOpenAddModal,
  onRequestDelete,
  onRestoreAll,
  onRestoreOne,
}) => {
  const cleanLanIp = (lanIp || '').trim();
  const directIpUrl = cleanLanIp ? buildHttpsUrl(cleanLanIp, listenPort) : '';
  const directIpLabel = cleanLanIp ? buildMaskedHttpsLabel(cleanLanIp, listenPort, privacyMask) : '';
  return (
    <div className="space-y-2.5 pt-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs sm:text-sm font-semibold text-primary">已生效 HTTPS 入口总表</span>
          <Badge tone="neutral">{routes.length} 条</Badge>
          {!enabled && <Badge tone="neutral">开启后生效</Badge>}
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {excludedHosts.length > 0 && (
            <Button
              size="xs"
              variant="secondary"
              loading={restoring}
              disabled={disabled}
              icon={<RotateCcw className="w-3 h-3" />}
              title={`已隐藏：${excludedHosts.map((h) => maskRouteHost(h, privacyMask)).join(', ')}`}
              onClick={onRestoreAll}
            >
              恢复已隐藏的内置入口 ({excludedHosts.length})
            </Button>
          )}
          <Button
            size="xs"
            variant="primary"
            disabled={disabled}
            icon={<Plus className="w-3.5 h-3.5" />}
            onClick={onOpenAddModal}
          >
            新增自定义反代
          </Button>
        </div>
      </div>

      {routes.length === 0 ? (
        <div className="rounded-xl border border-dashed border-subtle bg-surface2/25 px-4 py-6 text-center text-xs text-muted space-y-2">
          <div className="flex justify-center text-slate-500">
            <Globe className="w-5 h-5" />
          </div>
          <div>当前没有生效的 HTTPS 反代入口</div>
          <div className="flex items-center justify-center gap-2 flex-wrap pt-1">
            {excludedHosts.length > 0 && (
              <Button
                size="xs"
                variant="secondary"
                loading={restoring}
                disabled={disabled}
                icon={<RotateCcw className="w-3 h-3" />}
                onClick={onRestoreAll}
              >
                恢复内置入口 ({excludedHosts.length})
              </Button>
            )}
            <Button size="xs" variant="primary" disabled={disabled} icon={<Plus className="w-3 h-3" />} onClick={onOpenAddModal}>
              新增自定义反代
            </Button>
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-subtle bg-surface2/30 divide-y divide-[var(--border-subtle)] overflow-hidden">
          {routes.map((rt) => {
            const fullUrl = buildHttpsUrl(rt.host, listenPort);
            const maskedLabel = buildMaskedHttpsLabel(rt.host, listenPort, privacyMask);
            const isWildcard = rt.host.trim().startsWith('*.');
            const src = routeSourceMeta(rt.source);
            const isDeleting = deletingHost === rt.host;

            return (
              <div
                key={rt.host}
                className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-surface2/45 transition-colors"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    {isWildcard ? (
                      <span className="inline-flex items-center gap-1.5 font-mono text-xs sm:text-[13px] font-medium text-emerald-300">
                        <Lock className="w-3 h-3 shrink-0 text-emerald-400/80" />
                        <span className="truncate">{maskedLabel}</span>
                      </span>
                    ) : (
                      <a
                        href={fullUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        title={enabled ? `在新标签页打开 ${maskedLabel}` : `开启 HTTPS 后可访问 ${maskedLabel}`}
                        className={`inline-flex items-center gap-1.5 font-mono text-xs sm:text-[13px] font-medium transition-colors ${
                          enabled
                            ? 'text-emerald-300 hover:text-emerald-200 hover:underline'
                            : 'text-slate-300 hover:text-emerald-300'
                        }`}
                      >
                        <Lock className="w-3 h-3 shrink-0 text-emerald-400/80" />
                        <span className="break-all">{maskedLabel}</span>
                        <ExternalLink className="w-3 h-3 shrink-0 opacity-70" />
                      </a>
                    )}
                    <Badge tone={src.tone}>{src.label}</Badge>
                    {rt.insecureSkipVerify && <Badge tone="neutral">忽略上游证书</Badge>}
                  </div>
                  <div className="text-[11px] font-mono text-muted truncate">
                    → {maskTargetUrl(rt.target, privacyMask)}
                  </div>
                </div>

                <div className="flex items-center gap-1 shrink-0 self-end sm:self-center">
                  {!isWildcard && (
                    <CopyButton
                      size="xs"
                      variant="ghost"
                      text={fullUrl}
                      label="复制"
                      copiedLabel="已复制"
                      toastMsg={`已复制 ${maskedLabel}`}
                      copyFn={copyPlainText}
                    />
                  )}
                  <Button
                    size="xs"
                    variant="ghost"
                    loading={isDeleting}
                    disabled={disabled}
                    title={`移除入口 ${maskRouteHost(rt.host, privacyMask)}`}
                    aria-label={`删除 ${rt.host}`}
                    icon={<Trash2 className="w-3.5 h-3.5 text-rose-400" />}
                    onClick={() => onRequestDelete(rt)}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}

      {running && cleanLanIp && (
        <div className="rounded-xl border border-sky-500/20 bg-sky-500/[0.05] px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px]">
          <div className="flex items-start sm:items-center gap-2 min-w-0 text-secondary leading-relaxed">
            <Info className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5 sm:mt-0" />
            <span className="min-w-0">
              <strong className="text-primary">IP 直连备用入口：</strong>
              <a
                href={directIpUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-mono text-sky-300 hover:text-sky-200 hover:underline mx-1"
              >
                <span>{directIpLabel}</span>
                <ExternalLink className="w-3 h-3 shrink-0" />
              </a>
              <span className="text-slate-400">
                · 若设备位于下级路由后导致 <code className="font-mono">.home</code> DNS 被拦截，可直接用此 IP 入口、改用 Cloudflare 真域名，或在下级路由转发 <code className="font-mono">.home</code>。
              </span>
            </span>
          </div>
          <CopyButton
            size="xs"
            variant="ghost"
            text={directIpUrl}
            label="复制 IP 入口"
            copiedLabel="已复制"
            toastMsg={`已复制 ${directIpLabel}`}
            copyFn={copyPlainText}
            className="shrink-0 self-end sm:self-center"
          />
        </div>
      )}

      {excludedHosts.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 px-1 text-[11px] text-muted">
          <span>已隐藏入口（点击单个恢复）：</span>
          {excludedHosts.map((host) => (
            <button
              key={host}
              type="button"
              disabled={disabled}
              onClick={() => onRestoreOne(host)}
              title={`点击恢复 ${maskRouteHost(host, privacyMask)}`}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md font-mono bg-surface2/70 hover:bg-emerald-500/15 border border-subtle hover:border-emerald-500/35 text-secondary hover:text-emerald-300 transition-colors cursor-pointer disabled:opacity-50"
            >
              <RotateCcw className="w-2.5 h-2.5" />
              <span>{maskRouteHost(host, privacyMask)}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
};
