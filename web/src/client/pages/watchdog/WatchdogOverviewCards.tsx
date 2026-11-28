import React from 'react';
import { Clock, Dog } from 'lucide-react';
import { Badge, Button, SectionCard } from '../../../ui';
import { WatchdogEventItem, WatchdogReport } from '../../types';
import { fmtKB } from './watchdogHelpers';

export interface WatchdogControlBarCardProps {
  report: WatchdogReport | null;
  busy: boolean;
  onAction: (name: string, params?: Record<string, unknown>, confirmMsg?: string) => void;
}

export const WatchdogControlBarCard: React.FC<WatchdogControlBarCardProps> = ({
  report,
  busy,
  onAction,
}) => {
  const dm = report?.daemon;
  const rt = report?.runtime;
  const webui = report?.webui;

  return (
    <SectionCard
      title="守护进程控制台"
      icon={<Dog className="w-4 h-4" />}
      badge={
        dm?.webEmbedded || webui?.embedded ? (
          <Badge tone="accent">低内存合体模式</Badge>
        ) : undefined
      }
      actions={
        <div className="flex items-center gap-2">
          {dm?.running ? (
            <>
              <Button size="xs" disabled={busy} onClick={() => onAction('dm-restart')}>
                平滑重启
              </Button>
              <Button
                size="xs"
                variant="danger"
                disabled={busy}
                onClick={() =>
                  onAction(
                    'dm-stop',
                    {},
                    dm?.webEmbedded || webui?.embedded
                      ? '当前处于单进程合体模式，停止看门狗将同步关闭内嵌 WebUI。若只需暂停自动守护，建议关闭下方开关即可。确定停止？'
                      : '确认停止看门狗守护进程？',
                  )
                }
              >
                停止
              </Button>
            </>
          ) : (
            <Button size="xs" variant="primary" disabled={busy} onClick={() => onAction('dm-start')}>
              启动守护
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="p-3 rounded-xl bg-surface2 border border-subtle space-y-1">
            <div className="text-secondary">进程状态</div>
            <div className="font-mono text-primary font-semibold tnum truncate">
              {dm?.running
                ? `运行中 · PID ${dm.pid || '-'}${dm.daemonVersion ? ` (v${dm.daemonVersion.replace(/^v/, '')})` : ''}`
                : '未运行'}
            </div>
          </div>

          <div className="p-3 rounded-xl bg-surface2 border border-subtle space-y-1">
            <div className="text-secondary">上次健康巡检</div>
            <div className="font-mono text-primary font-semibold tnum truncate" title={rt?.lastHealthDetail}>
              {rt?.lastHealthAt
                ? `${rt.lastHealthOK ? '✓ 正常' : '✗ 异常'}${rt.lastHealthDelayMs ? ` (${rt.lastHealthDelayMs}ms)` : ''} · ${rt.lastHealthAt}`
                : '等待首轮巡检'}
            </div>
          </div>

          <div className="p-3 rounded-xl bg-surface2 border border-subtle space-y-1">
            <div className="text-secondary">熔断与重启统计</div>
            <div className="font-mono text-primary font-semibold tnum">
              1h: {dm?.restarts || 0}/{dm?.maxRestarts || 3} · 累计: {dm?.totalRestarts || 0} 次
            </div>
          </div>

          <div className="p-3 rounded-xl bg-surface2 border border-subtle space-y-1">
            <div className="text-secondary">守护日志占用</div>
            <div className="font-mono text-primary font-semibold tnum truncate" title={dm?.logPath}>
              {fmtKB(dm?.logSizeBytes || 0)} / {fmtKB(dm?.logMaxBytes || 524288)}
            </div>
          </div>
        </div>

        {(dm?.webEmbedded || webui?.embedded) && (
          <div className="text-[11px] text-secondary px-1">
            提示：单进程合体模式下，WebUI 与看门狗共享同一进程；若只想调试或停用某项巡检而不断开控制台，请直接切换下方守护开关。
          </div>
        )}
      </div>
    </SectionCard>
  );
};

export const WatchdogEventsTimelineCard: React.FC<{
  events: WatchdogEventItem[];
  onOpenEventsLog: () => void;
}> = ({ events, onOpenEventsLog }) => (
  <SectionCard
    title="最近看门狗与容灾事件"
    icon={<Clock className="w-4 h-4" />}
    actions={
      <Button size="xs" onClick={onOpenEventsLog}>
        查看完整日志
      </Button>
    }
  >
    {events.length === 0 ? (
      <div className="py-6 text-center text-xs text-muted">近期运行平稳，暂无故障切备或异常自愈事件</div>
    ) : (
      <div className="divide-y divide-[var(--border-subtle)] text-xs">
        {events.map((ev, i) => {
          const tone =
            ev.action === 'GROUP_FAILOVER' || ev.action === 'WEBUI_RESTART' || !ev.healthy
              ? ev.action === 'CHECK_FAIL' ||
                ev.action === 'RESTART_FAIL' ||
                ev.action === 'CIRCUIT_BREAK' ||
                ev.action === 'SKIP_RESTART' ||
                ev.action === 'WEBUI_RESTART_BLOCKED' ||
                ev.action === 'WEBUI_CRASH'
                ? 'danger'
                : 'warn'
              : ev.action === 'SUB_SYNC' || ev.action === 'RULESET' || ev.action === 'RULESET_REFRESH'
                ? 'accent'
                : 'ok';
          return (
            <div key={i} className="flex flex-wrap items-center gap-2.5 py-2.5">
              <span className="font-mono text-muted tnum shrink-0">{ev.time || '-'}</span>
              <Badge tone={tone}>{ev.action || '事件'}</Badge>
              <span className="text-primary break-words">{ev.summary}</span>
            </div>
          );
        })}
      </div>
    )}
  </SectionCard>
);
