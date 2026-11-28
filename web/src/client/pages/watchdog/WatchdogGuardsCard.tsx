import React from 'react';
import { AlertTriangle, RefreshCw, Settings2, ShieldCheck } from 'lucide-react';
import { Badge, Button, SectionCard } from '../../../ui';
import { CacheResponse, WatchdogGuardCategory, WatchdogGuardItem } from '../../types';

export interface WatchdogGuardsCardProps {
  items: WatchdogGuardItem[];
  daemonRunning: boolean;
  busy: boolean;
  savingKey: string | null;
  cacheSummary: CacheResponse | null;
  onToggleGuard: (id: string, next: boolean) => void;
  onEnableAll: () => void;
  onRequestPauseAll: () => void;
  onOpenFailoverParams: () => void;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}

const CATEGORY_ORDER: { key: WatchdogGuardCategory; label: string; hint: string }[] = [
  { key: 'proxy', label: '代理与内核自愈', hint: 'sing-box 存活、内部 DNS 与策略组容灾' },
  { key: 'sync', label: '订阅与规则自动维护', hint: '后台静默拉取更新并保留手动修改' },
  { key: 'system', label: '本地 DNS、面板与网关护航', hint: '本地 DNS 应急降级、WebUI 保活与宿主机资源预警' },
];

export const WatchdogGuardsCard: React.FC<WatchdogGuardsCardProps> = ({
  items,
  daemonRunning,
  busy,
  savingKey,
  cacheSummary,
  onToggleGuard,
  onEnableAll,
  onRequestPauseAll,
  onOpenFailoverParams,
  onAction,
}) => {
  const totalCount = items.length;
  const enabledCount = items.filter((it) => it.enabled).length;
  const allOn = totalCount > 0 && enabledCount === totalCount;
  const allOff = totalCount > 0 && enabledCount === 0;

  const badgeTone = allOn ? 'ok' : allOff ? 'neutral' : 'warn';
  const badgeText = allOff
    ? `0/${totalCount} · 静默待命`
    : `已开启 ${enabledCount}/${totalCount} 项`;

  const cacheEntries = cacheSummary?.entries || [];
  const cacheTotal = cacheEntries.length;
  const cacheReady = cacheEntries.filter((e) => e.state === 'ok' || e.state === 'snapshot').length;

  return (
    <SectionCard
      title="看门狗守护开关矩阵"
      subtitle="默认全部开启 · 单项点击即刻热生效，关闭后不影响守护进程与内嵌 WebUI 在线"
      icon={<ShieldCheck className="w-4 h-4" />}
      badge={
        <Badge tone={badgeTone} dot={enabledCount > 0}>
          {badgeText}
        </Badge>
      }
      actions={
        <div className="flex items-center gap-2">
          {!allOn && (
            <Button
              size="xs"
              variant="primary"
              disabled={busy || savingKey !== null}
              loading={savingKey === '__all_on__'}
              onClick={onEnableAll}
            >
              恢复全部开启
            </Button>
          )}
          {!allOff && (
            <Button
              size="xs"
              variant="ghost"
              disabled={busy || savingKey !== null}
              loading={savingKey === '__all_off__'}
              onClick={onRequestPauseAll}
            >
              全部暂停
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-4">
        {!daemonRunning && (
          <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-start gap-2.5 text-xs text-amber-300">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              当前看门狗守护进程（<code className="font-mono">singctl dm</code>）未运行，开关配置已保存，启动守护进程后将自动按此策略生效。
            </span>
          </div>
        )}

        {CATEGORY_ORDER.map((cat) => {
          const groupItems = items.filter((it) => it.category === cat.key);
          if (groupItems.length === 0) return null;

          return (
            <div key={cat.key} className="space-y-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2 px-0.5">
                <span className="text-xs font-semibold text-primary">{cat.label}</span>
                <span className="text-[11px] text-muted">{cat.hint}</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {groupItems.map((item) => {
                  const isSaving = savingKey === item.id;
                  let detailText = item.detail || item.description;
                  if (item.id === 'ruleset_refresh' && item.enabled && cacheTotal > 0) {
                    detailText = `${detailText} · 就绪 ${cacheReady}/${cacheTotal}`;
                  }

                  return (
                    <div
                      key={item.id}
                      className={`p-3.5 rounded-xl bg-surface2 border border-subtle flex items-center justify-between gap-3 transition-opacity ${
                        item.enabled ? '' : 'opacity-75'
                      }`}
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs sm:text-sm font-medium text-primary">
                            {item.title}
                          </span>
                          {item.conditional && <Badge tone="accent">主路由托管</Badge>}
                          <Badge tone={item.statusTone}>{item.statusLabel}</Badge>
                        </div>
                        <p className="text-[11px] text-secondary leading-relaxed break-words">
                          {detailText}
                        </p>
                      </div>

                      <div className="flex items-center gap-2.5 shrink-0">
                        {item.id === 'failover' && (
                          <Button
                            size="xs"
                            variant="ghost"
                            onClick={onOpenFailoverParams}
                            icon={<Settings2 className="w-3 h-3" />}
                          >
                            细调
                          </Button>
                        )}
                        {item.id === 'ruleset_refresh' && (
                          <Button
                            size="xs"
                            variant="ghost"
                            disabled={busy}
                            onClick={() => onAction('cache-update')}
                            icon={<RefreshCw className="w-3 h-3" />}
                          >
                            更新
                          </Button>
                        )}
                        <button
                          type="button"
                          role="switch"
                          aria-checked={item.enabled}
                          aria-label={`${item.title}开关`}
                          disabled={busy || savingKey !== null}
                          onClick={() => onToggleGuard(item.id, !item.enabled)}
                          className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none disabled:opacity-50 disabled:cursor-not-allowed ${
                            item.enabled ? 'bg-emerald-500' : 'bg-slate-600'
                          }`}
                        >
                          <span
                            className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition duration-200 ease-in-out ${
                              item.enabled ? 'translate-x-5' : 'translate-x-0'
                            }`}
                          />
                        </button>
                        <span className="text-[11px] font-medium text-primary min-w-[2.5rem] text-right">
                          {isSaving ? '保存…' : item.enabled ? '开启' : '关闭'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </SectionCard>
  );
};
