import React, { useEffect, useState } from 'react';
import { Ban } from 'lucide-react';
import { ActionModal, FIELD_CLS } from '../../../ui';

export interface BanPromptTarget {
  target: string;
  proto?: string;
  service?: string;
  isSocket?: boolean;
}

export const BanActionPopover: React.FC<{
  prompt: BanPromptTarget | null;
  submitting: boolean;
  onClose: () => void;
  onConfirm: (opts: { target: string; ttl: string; scope: 'local' | 'cluster'; killActive: boolean; reason: string; proto?: string }) => void;
}> = ({ prompt, submitting, onClose, onConfirm }) => {
  const [ttl, setTtl] = useState('7d');
  const [scope, setScope] = useState<'local' | 'cluster'>('local');
  const [killActive, setKillActive] = useState(true);
  const [reason, setReason] = useState('');

  useEffect(() => {
    if (prompt) {
      setTtl('7d');
      setScope('local');
      setKillActive(true);
      setReason(prompt.service ? `${prompt.service} 异常连接处置` : '控制台手动拉黑');
    }
  }, [prompt]);

  if (!prompt) return null;

  return (
    <ActionModal
      open
      onClose={onClose}
      icon={<Ban className="w-4 h-4 text-rose-400" />}
      title={`封禁并处置目标 ${prompt.target}`}
      subtitle="按 Ban-FIRST → ss -K 顺序生效，内置管理员防锁死守卫"
      onSubmit={(e) => {
        e.preventDefault();
        onConfirm({ target: prompt.target, ttl, scope, killActive, reason: reason.trim(), proto: prompt.proto });
      }}
      footer={
        <>
          <button type="button" onClick={onClose} disabled={submitting}
            className="px-4 py-2 rounded-xl text-xs text-slate-400 hover:text-white hover:bg-slate-800">取消</button>
          <button type="submit" disabled={submitting}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-500 hover:bg-rose-600 text-slate-950 font-semibold text-xs disabled:opacity-50">
            <Ban className="w-3.5 h-3.5" />
            <span>{submitting ? '正在执行...' : '确认拉黑并立即生效'}</span>
          </button>
        </>
      }
    >
      <div className="space-y-3 text-xs">
        <div>
          <label className="block text-slate-300 font-medium mb-1">封禁有效时长</label>
          <div className="grid grid-cols-5 gap-1.5">
            {([['1h', '1 小时'], ['24h', '24 小时'], ['7d', '7 天'], ['30d', '30 天'], ['forever', '永久']] as const).map(([v, label]) => (
              <button key={v} type="button" onClick={() => setTtl(v)}
                className={`py-1.5 rounded-xl border text-xs font-medium ${
                  ttl === v
                    ? 'bg-rose-500/20 text-rose-200 border-rose-500/40 font-semibold'
                    : 'bg-slate-950/70 text-slate-400 border-slate-800 hover:text-white'
                }`}>
                {label}
              </button>
            ))}
          </div>
        </div>

        <div>
          <label className="block text-slate-300 font-medium mb-1">生效范围</label>
          <div className="grid grid-cols-2 gap-2">
            {([['local', '仅当前选中节点'], ['cluster', '主控 + 全舰队所有节点']] as const).map(([v, label]) => (
              <button key={v} type="button" onClick={() => setScope(v)}
                className={`py-2 px-3 rounded-xl border text-xs ${
                  scope === v
                    ? 'bg-emerald-500/15 text-emerald-200 border-emerald-500/35 font-semibold'
                    : 'bg-slate-950/70 text-slate-400 border-slate-800 hover:text-white'
                }`}>
                {label}
              </button>
            ))}
          </div>
        </div>

        <label className="flex items-center gap-2 p-2.5 rounded-xl bg-slate-950/60 border border-slate-800/80 cursor-pointer">
          <input type="checkbox" checked={killActive} onChange={(e) => setKillActive(e.target.checked)}
            className="rounded border-slate-700 bg-slate-950 text-emerald-500" />
          <span className="text-slate-200">封禁后立即强杀该 IP 当前活跃 Socket (ss -K)</span>
        </label>

        <div>
          <label className="block text-slate-300 font-medium mb-1">封禁原因备注 (记入审计日志)</label>
          <input value={reason} onChange={(e) => setReason(e.target.value)}
            className={`${FIELD_CLS} font-mono`} placeholder="如: SSH 慢速扫描 / 异常嗅探" />
        </div>
      </div>
    </ActionModal>
  );
};
