import React, { useCallback, useEffect, useState } from 'react';
import { Bell, CheckCircle2, ChevronDown, ChevronRight, History, MessageSquare, RefreshCw, Save, Send, Smartphone, Webhook, XCircle } from 'lucide-react';
import { Badge, BadgeTone, Button, FIELD_CLS, FormField, SectionCard, SegmentedTabs, StatusDot, useToast } from '../../../ui';
import { useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import { NotifyChannelsConfig, NotifyConfigDTO, NotifyDeliveryResult, NotifyEventsConfig, NotifyHistoryRecord, NotifySecretStatus } from '../../types';

type NotifyChannelKey = keyof NotifyChannelsConfig;
interface FieldDef { field: string; label: string; placeholder: string; secretKey?: keyof NotifySecretStatus; full?: boolean; }

const DEFAULT_SECRET_STATUS: NotifySecretStatus = {
  telegramBotToken: false, barkDeviceKey: false, feishuWebhookUrl: false, feishuSecret: false, wecomWebhookUrl: false, webhookHeaderValue: false,
};

const CHANNEL_SPECS: Record<NotifyChannelKey, { title: string; label: string; icon: React.ReactNode; fields: FieldDef[] }> = {
  telegram: { title: 'Telegram Bot', label: 'Telegram', icon: <Send className="w-3.5 h-3.5" />, fields: [
    { field: 'botToken', label: 'Bot Token', secretKey: 'telegramBotToken', placeholder: '123456:your_bot_token' },
    { field: 'chatId', label: 'Chat ID', placeholder: '-1001234567890 或个人数字 Chat ID' },
    { field: 'apiBaseUrl', label: 'API 反代地址（可选，留空默认官方）', placeholder: 'https://api.telegram.org', full: true },
  ] },
  bark: { title: 'Bark (iOS)', label: 'Bark', icon: <Smartphone className="w-3.5 h-3.5" />, fields: [
    { field: 'deviceKey', label: 'Device Key', secretKey: 'barkDeviceKey', placeholder: 'your_bark_device_key' },
    { field: 'group', label: '消息分组（Group）', placeholder: 'SingCtl' },
    { field: 'serverUrl', label: 'Bark 服务器地址（可选）', placeholder: 'https://api.day.app', full: true },
  ] },
  feishu: { title: '飞书自定义机器人', label: '飞书', icon: <MessageSquare className="w-3.5 h-3.5" />, fields: [
    { field: 'webhookUrl', label: 'Webhook URL', secretKey: 'feishuWebhookUrl', placeholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/your_hook_id', full: true },
    { field: 'secret', label: '签名校验密钥（可选）', secretKey: 'feishuSecret', placeholder: 'your_feishu_sign_secret', full: true },
  ] },
  wecom: { title: '企业微信群机器人', label: '企业微信', icon: <Bell className="w-3.5 h-3.5" />, fields: [
    { field: 'webhookUrl', label: 'Webhook URL', secretKey: 'wecomWebhookUrl', placeholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=your_wecom_key', full: true },
  ] },
  webhook: { title: '通用 JSON Webhook', label: '通用 Webhook', icon: <Webhook className="w-3.5 h-3.5" />, fields: [
    { field: 'url', label: 'Webhook URL', placeholder: 'https://hooks.example.com/singctl', full: true },
    { field: 'headerName', label: '自定义请求头名称（可选）', placeholder: 'Authorization' },
    { field: 'headerValue', label: '自定义请求头值（可选）', secretKey: 'webhookHeaderValue', placeholder: 'Bearer your_webhook_token' },
  ] },
};

const createDefaultNotifyConfig = (): NotifyConfigDTO => ({
  enabled: false, cooldownMinutes: 15, dailyLimit: 50, quietHours: '',
  events: { watchdogHeal: true, safeCommitRollback: true, resourceGuard: true, auditHighRisk: true, newDevice: true, subOrNodeFail: true, serverQuotaOrBan: true },
  channels: {
    telegram: { enabled: false, botToken: '', chatId: '', apiBaseUrl: '' }, bark: { enabled: false, serverUrl: 'https://api.day.app', deviceKey: '', group: 'SingCtl' },
    feishu: { enabled: false, webhookUrl: '', secret: '' }, wecom: { enabled: false, webhookUrl: '' }, webhook: { enabled: false, url: '', headerName: '', headerValue: '' },
  },
});

function normalizeNotifyConfig(raw?: Partial<NotifyConfigDTO> | null): NotifyConfigDTO {
  const def = createDefaultNotifyConfig();
  if (!raw) return def;
  return {
    enabled: Boolean(raw.enabled), cooldownMinutes: raw.cooldownMinutes ?? def.cooldownMinutes, dailyLimit: raw.dailyLimit ?? def.dailyLimit, quietHours: raw.quietHours ?? '',
    events: { ...def.events, ...(raw.events || {}) },
    channels: {
      telegram: { ...def.channels.telegram, ...(raw.channels?.telegram || {}) }, bark: { ...def.channels.bark, ...(raw.channels?.bark || {}) },
      feishu: { ...def.channels.feishu, ...(raw.channels?.feishu || {}) }, wecom: { ...def.channels.wecom, ...(raw.channels?.wecom || {}) },
      webhook: { ...def.channels.webhook, ...(raw.channels?.webhook || {}) },
    },
  };
}

const CLIENT_EVENT_ITEMS: { key: keyof Omit<NotifyEventsConfig, 'serverQuotaOrBan'>; title: string; desc: string }[] = [
  { key: 'watchdogHeal', title: '看门狗自愈与恢复', desc: 'sing-box 异常拉起或恢复健康' },
  { key: 'safeCommitRollback', title: '安全保险丝自动回滚', desc: '远端配置超时触发回滚保护' },
  { key: 'resourceGuard', title: '内存/闪存资源告警', desc: '低内存或 /overlay 空间紧张' },
  { key: 'auditHighRisk', title: '审计高危行为命中', desc: '异常流量识别或自动封禁事件' },
  { key: 'newDevice', title: '新设备首次接入', desc: '局域网发现未知 MAC 终端' },
  { key: 'subOrNodeFail', title: '订阅/节点切换异常', desc: '订阅拉取失败或节点容灾异常' },
];
const SEVERITY_TONE: Record<string, BadgeTone> = { critical: 'danger', warn: 'warn' };

export const NotifyConfigCard: React.FC<{ busy?: boolean }> = ({ busy = false }) => {
  const { success, error } = useToast();
  const { busyKey, isKeyBusy, run } = useAsyncAction();
  const [config, setConfig] = useState<NotifyConfigDTO>(() => createDefaultNotifyConfig());
  const [secretStatus, setSecretStatus] = useState<NotifySecretStatus>(DEFAULT_SECRET_STATUS);
  const [history, setHistory] = useState<NotifyHistoryRecord[]>([]), [activeChannel, setActiveChannel] = useState<NotifyChannelKey>('telegram');
  const [lastTestResults, setLastTestResults] = useState<NotifyDeliveryResult[]>([]), [historyOpen, setHistoryOpen] = useState(false);

  const loadConfig = useCallback(() => run('load', () => clientApi.getNotifyConfig(), {
    errorMessage: '读取主动推送配置失败',
    onSuccess: (res) => {
      setConfig(normalizeNotifyConfig(res.config));
      setSecretStatus({ ...DEFAULT_SECRET_STATUS, ...(res.secretStatus || {}) });
      setHistory(Array.isArray(res.recentHistory) ? res.recentHistory : []);
    },
  }), [run]);
  useEffect(() => { void loadConfig(); }, [loadConfig]);

  const loading = isKeyBusy('load'), saving = isKeyBusy('save'), testingTarget = busyKey?.startsWith('test:') ? busyKey.slice(5) : null;
  const spec = CHANNEL_SPECS[activeChannel], ch = config.channels[activeChannel] as unknown as Record<string, string | boolean>;
  const setChField = (k: string, v: string | boolean) => setConfig((p) => ({ ...p, channels: { ...p.channels, [activeChannel]: { ...p.channels[activeChannel], [k]: v } } }));

  const handleTest = (channel?: NotifyChannelKey) => {
    setLastTestResults([]);
    return run(`test:${channel || 'all'}`, () => clientApi.testNotify({ channel, config }), {
      errorMessage: '测试推送请求失败',
      onSuccess: (res) => {
        const results = Array.isArray(res.results) ? res.results : [];
        setLastTestResults(results);
        if (Array.isArray(res.recentHistory)) setHistory(res.recentHistory);
        if (res.ok) success(channel ? `渠道 ${channel} 测试消息发送成功` : `测试推送完成：${results.filter((r) => r.ok).length}/${results.length} 个渠道送达成功`);
        else { const firstErr = results.find((r) => !r.ok)?.error; error(firstErr ? `测试推送失败：${firstErr}` : '未命中可用推送渠道或发送失败'); }
      },
    });
  };

  const enabledChannelCount = Object.values(config.channels).filter((c) => c.enabled).length;
  const tabItems = (Object.keys(CHANNEL_SPECS) as NotifyChannelKey[]).map((key) => ({
    key, label: CHANNEL_SPECS[key].label, icon: CHANNEL_SPECS[key].icon,
    badge: config.channels[key].enabled ? <StatusDot tone="ok" /> : undefined,
  }));

  return (
    <SectionCard title="多渠道主动消息推送与防刷屏" icon={<Bell className="w-4 h-4" />}
      subtitle="支持 Telegram / Bark / 飞书 / 企业微信 / 通用 Webhook，内置事件冷却、每日限额与夜间静默"
      badge={config.enabled ? <Badge tone="ok" dot>已开启 · {enabledChannelCount} 渠道</Badge> : <Badge tone="neutral">未启用</Badge>}
      actions={<Button size="xs" variant="ghost" disabled={loading} onClick={() => void loadConfig()} icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />}>刷新</Button>}>
      <form onSubmit={(e) => {
        e.preventDefault();
        void run('save', () => clientApi.saveNotifyConfig({
          ...config, cooldownMinutes: Math.min(1440, Math.max(1, Math.round(Number(config.cooldownMinutes) || 15))),
          dailyLimit: Math.min(1000, Math.max(1, Math.round(Number(config.dailyLimit) || 50))), quietHours: config.quietHours.trim(),
        }), {
          errorMessage: '保存推送配置失败', successMessage: '主动消息推送配置已保存并热生效',
          onSuccess: (res) => { setConfig(normalizeNotifyConfig(res.config)); setSecretStatus({ ...DEFAULT_SECRET_STATUS, ...(res.secretStatus || {}) }); },
        });
      }} className="space-y-4">
        <div className="p-3.5 rounded-xl bg-surface2 border border-subtle space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-subtle">
            <label className="inline-flex items-center gap-2 text-xs sm:text-sm font-medium text-primary cursor-pointer select-none">
              <input type="checkbox" checked={config.enabled} disabled={loading || busy} onChange={(e) => setConfig((p) => ({ ...p, enabled: e.target.checked }))} className="rounded border-subtle bg-surface1 accent-emerald-500" />
              <span>启用全局主动推送告警</span>
            </label>
            <span className="text-[11px] text-muted">敏感凭据已做脱敏隔离，留空或保持掩码即保留已保存密钥</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <FormField label="冷却时间（分钟，1~1440）"><input type="number" min={1} max={1440} disabled={loading || busy} value={config.cooldownMinutes} onChange={(e) => setConfig((p) => ({ ...p, cooldownMinutes: Number(e.target.value) || 15 }))} className={`${FIELD_CLS} bg-surface1 font-mono tnum`} /></FormField>
            <FormField label="每日上限（条，1~1000）"><input type="number" min={1} max={1000} disabled={loading || busy} value={config.dailyLimit} onChange={(e) => setConfig((p) => ({ ...p, dailyLimit: Number(e.target.value) || 50 }))} className={`${FIELD_CLS} bg-surface1 font-mono tnum`} /></FormField>
            <FormField label="静默时段（如 23:00-07:30）"><input type="text" disabled={loading || busy} value={config.quietHours} onChange={(e) => setConfig((p) => ({ ...p, quietHours: e.target.value }))} placeholder="23:00-07:30（留空不静默）" className={`${FIELD_CLS} bg-surface1 font-mono`} /></FormField>
          </div>
        </div>

        <div className="space-y-2">
          <div className="text-xs font-medium text-secondary">触发告警事件类型</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {CLIENT_EVENT_ITEMS.map((ev) => {
              const checked = Boolean(config.events[ev.key]);
              return (
                <label key={ev.key} className={`p-2.5 rounded-xl border transition-colors flex items-start gap-2.5 cursor-pointer select-none ${checked ? 'bg-emerald-500/5 border-emerald-500/25' : 'bg-surface2 border-subtle hover:border-slate-700'}`}>
                  <input type="checkbox" checked={checked} disabled={loading || busy} onChange={(e) => setConfig((p) => ({ ...p, events: { ...p.events, [ev.key]: e.target.checked } }))} className="mt-0.5 rounded border-subtle bg-surface1 accent-emerald-500 shrink-0" />
                  <div className="min-w-0"><div className="text-xs font-medium text-primary truncate">{ev.title}</div><div className="text-[11px] text-muted truncate mt-0.5">{ev.desc}</div></div>
                </label>
              );
            })}
          </div>
        </div>

        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-medium text-secondary">推送渠道配置（5 渠道零外部依赖）</div>
            <SegmentedTabs<NotifyChannelKey> items={tabItems} value={activeChannel} onChange={setActiveChannel} />
          </div>
          <div className="p-3.5 rounded-xl bg-surface2 border border-subtle space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-subtle">
              <label className="inline-flex items-center gap-2 text-xs font-medium text-primary cursor-pointer select-none">
                <input type="checkbox" checked={Boolean(ch.enabled)} disabled={loading || busy} onChange={(e) => setChField('enabled', e.target.checked)} className="rounded border-subtle bg-surface1 accent-emerald-500" />
                <span>启用 {spec.title} 推送</span>
                {Boolean(ch.enabled) && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />}
              </label>
              <Button size="xs" variant="secondary" loading={testingTarget === activeChannel} disabled={loading || busy || (Boolean(testingTarget) && testingTarget !== activeChannel)} onClick={() => void handleTest(activeChannel)} icon={<Send className="w-3 h-3" />}>测试当前渠道</Button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {spec.fields.map((f) => {
                const configured = f.secretKey ? secretStatus[f.secretKey] : false, isSecret = Boolean(f.secretKey && f.field !== 'webhookUrl');
                return (
                  <label key={f.field} className={`block space-y-1 ${f.full ? 'md:col-span-2' : ''}`}>
                    <span className="flex items-center justify-between gap-2 text-secondary"><span>{f.label}</span>{configured && <Badge tone="ok" className="!px-1.5 !py-0 !text-[10px]">已配置</Badge>}</span>
                    <input type={isSecret ? 'password' : 'text'} autoComplete="off" disabled={loading || busy} value={String(ch[f.field] || '')} onChange={(e) => setChField(f.field, e.target.value)}
                      placeholder={configured ? '已配置（留空或保持掩码不修改）' : f.placeholder} className={`${FIELD_CLS} bg-surface1 font-mono`} />
                  </label>
                );
              })}
            </div>
          </div>
        </div>

        {lastTestResults.length > 0 && (
          <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5 text-xs">
            <div className="text-[11px] font-semibold text-slate-300">本次测试投递结果</div>
            <div className="space-y-1">
              {lastTestResults.map((item, idx) => (
                <div key={`${item.channel}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                  <div className="flex items-center gap-1.5 min-w-0">{item.ok ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" /> : <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />}<span className="text-primary font-semibold">{item.channel}</span>{item.error && <span className="text-rose-300 break-all">· {item.error}</span>}</div>
                  <span className="text-muted tnum shrink-0">{item.latencyMs}ms</span>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" variant="primary" loading={saving} disabled={loading || busy} icon={<Save className="w-3.5 h-3.5" />}>保存推送配置</Button>
            <Button type="button" size="sm" variant="secondary" loading={testingTarget === 'all'} disabled={loading || busy || (Boolean(testingTarget) && testingTarget !== 'all')} onClick={() => void handleTest()} icon={<Send className="w-3.5 h-3.5" />}>测试全部已启用渠道</Button>
          </div>
          <span className="text-[11px] text-muted">测试支持直接预览当前表单，无需先保存</span>
        </div>

        <div className="rounded-xl bg-surface2 border border-subtle overflow-hidden">
          <button type="button" onClick={() => setHistoryOpen((v) => !v)} aria-expanded={historyOpen} className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs hover:bg-slate-800/30 transition-colors cursor-pointer">
            <div className="flex items-center gap-2">{historyOpen ? <ChevronDown className="w-3.5 h-3.5 text-slate-400" /> : <ChevronRight className="w-3.5 h-3.5 text-slate-400" />}<History className="w-3.5 h-3.5 text-slate-400" /><span className="font-medium text-primary">近期推送历史（最多 50 条）</span></div>
            <Badge tone="neutral">{history.length} 条</Badge>
          </button>
          {historyOpen && (
            <div className="border-t border-subtle max-h-72 overflow-y-auto divide-y divide-[var(--border-subtle)] text-xs">
              {!history.length ? <div className="px-3.5 py-5 text-center text-muted">暂无推送历史记录</div> : history.slice(0, 50).map((rec, idx) => (
                <div key={`${rec.time}-${idx}`} className="px-3.5 py-2.5 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 min-w-0">{rec.success ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" /> : <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />}<span className="font-medium text-primary truncate">{rec.title}</span><Badge tone={SEVERITY_TONE[rec.severity] || 'accent'} className="!text-[10px]">{rec.severity}</Badge></div>
                    <span className="font-mono text-[11px] text-muted tnum shrink-0">{rec.time}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pl-5 text-[11px] font-mono text-secondary"><span>事件：{rec.eventType}</span><span>· 渠道：{rec.channels?.length ? rec.channels.join(', ') : '-'}</span>{rec.error && <span className="text-rose-300 break-all">· {rec.error}</span>}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </form>
    </SectionCard>
  );
};
