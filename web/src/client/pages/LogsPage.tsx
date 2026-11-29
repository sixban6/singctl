import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Terminal, RefreshCw, Trash2 } from 'lucide-react';
import { Badge, Button, ConfirmDialog, PageHeader, SectionCard, SegmentedTabs, SELECT_CLS } from '../../ui';
import { useAsyncAction, useVisibilityInterval } from '../../hooks';
import { clientApi } from '../api';
import { ClientLogsResponse } from '../types';

type LogKind = 'events' | 'daemon' | 'webui';

export const LogsPage: React.FC<{ initialLogName?: string }> = ({ initialLogName }) => {
  const { isKeyBusy, run } = useAsyncAction();
  const [name, setName] = useState<LogKind>(initialLogName === 'events' || initialLogName === 'webui' ? initialLogName : 'daemon');
  const [tail, setTail] = useState(300);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [logData, setLogData] = useState<ClientLogsResponse | null>(null);
  const [clearConfirmOpen, setClearConfirmOpen] = useState(false);
  const viewRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    if (initialLogName === 'events' || initialLogName === 'daemon' || initialLogName === 'webui') setName(initialLogName);
  }, [initialLogName]);

  const fetchLogs = useCallback(async (silent = false) => {
    await run('load', () => clientApi.getLogs(name, tail), {
      silentError: silent,
      errorMessage: '加载日志失败',
      onSuccess: (next) => setLogData(next),
    });
  }, [name, tail, run]);

  useEffect(() => { void fetchLogs(false); }, [fetchLogs]);
  useVisibilityInterval(() => { void fetchLogs(true); }, autoRefresh ? 5000 : null);
  useEffect(() => { if (viewRef.current) viewRef.current.scrollTop = 0; }, [name]);

  const loading = isKeyBusy('load'), clearing = isKeyBusy('clear');

  return (
    <div className="space-y-4">
      <PageHeader title="运行日志" description={logData?.path ? `文件位置：${logData.path}` : '查看守护进程、容灾关键事件与 WebUI 运行日志'}
        badge={autoRefresh ? <Badge tone="ok" dot pulse>5s 自动刷新</Badge> : undefined}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select value={tail} onChange={(e) => setTail(Number(e.target.value))} className={`${SELECT_CLS} h-8 w-auto`}>
              {[100, 300, 1000].map((n) => <option key={n} value={n}>最近 {n} 行</option>)}
            </select>
            <Button size="sm" onClick={() => setAutoRefresh((v) => !v)}>{autoRefresh ? '暂停自动刷新' : '开启自动刷新'}</Button>
            <Button size="sm" variant="danger" disabled={clearing || loading} onClick={() => setClearConfirmOpen(true)} icon={<Trash2 className="w-3.5 h-3.5" />}>清空</Button>
            <Button size="sm" variant="primary" loading={loading} onClick={() => void fetchLogs(false)} icon={<RefreshCw className="w-3.5 h-3.5" />}>刷新</Button>
          </div>
        } />

      <SegmentedTabs<LogKind> value={name} onChange={setName} items={[
        { key: 'daemon', label: '守护进程完整日志' },
        { key: 'events', label: '看门狗与容灾关键事件' },
        { key: 'webui', label: 'WebUI 运行日志' },
      ]} />

      <SectionCard noPadding title={<span className="inline-flex items-center gap-2"><Terminal className="w-4 h-4" />终端日志输出</span>}
        actions={<span className="text-[11px] text-secondary">最新日志置顶</span>}>
        <pre ref={viewRef} className="h-[calc(100vh-17rem)] min-h-[380px] overflow-y-auto p-4 bg-[var(--console-bg)] font-mono text-[11.5px] leading-relaxed select-text">
          {(logData?.content || '').split('\n').map((line, i) => {
            const cls = line.includes('[ERROR]') ? 'text-rose-400' : line.includes('[WARN]') ? 'text-amber-300'
              : line.includes('[SUCCESS]') || line.includes('GROUP_FAILBACK') ? 'text-emerald-400'
              : line.includes('GROUP_FAILOVER') || line.includes('[INFO]') ? 'text-sky-300' : 'text-slate-300';
            return <div key={i} className={`whitespace-pre-wrap break-all ${cls}`}>{line || ' '}</div>;
          })}
        </pre>
      </SectionCard>

      <ConfirmDialog open={clearConfirmOpen} danger title="确认清空当前运行日志？" confirmText="确认清空" loading={clearing}
        description={name === 'events'
          ? '看门狗与容灾事件筛选自守护进程日志文件；确认后将就地清空该守护进程日志文件内容（不影响后台服务继续写入）。'
          : `确认就地清空 ${name === 'webui' ? 'WebUI 运行日志' : '守护进程完整日志'}？此操作不可撤销（不影响后台服务继续写入）。`}
        onCancel={() => setClearConfirmOpen(false)}
        onConfirm={() => void run('clear', () => clientApi.clearLogs(name), {
          successMessage: '运行日志已清空',
          errorMessage: '清空日志失败',
          onSuccess: async () => { setClearConfirmOpen(false); await fetchLogs(false); if (viewRef.current) viewRef.current.scrollTop = 0; },
        })} />
    </div>
  );
};
