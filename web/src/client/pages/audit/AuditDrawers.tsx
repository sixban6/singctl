import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowRightLeft, Laptop, Plus, RefreshCw, RotateCw, ShieldCheck, Trash2, X } from 'lucide-react';
import { Badge, Button, FIELD_CLS, FormField, InfoBanner, SELECT_CLS, SlideDrawer, useToast } from '../../../ui';
import { useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import {
  AuditAIConfig, AuditBlockRule, AuditRouteRuleDeleteRequest, AuditRouteRuleUpsertRequest, ClientRoutingReport,
} from '../../types';
import { PRESET_RULESETS } from './auditHelpers';

export const AuditAIConfigDrawer: React.FC<{ open: boolean; onClose: () => void }> = ({ open, onClose }) => {
  const { success, error } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [aiConfig, setAiConfig] = useState<AuditAIConfig>({ baseUrl: '', apiKey: '', model: 'antigravity/gemini-3.8-flash' });
  const [aiModels, setAiModels] = useState<string[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [modelsHint, setModelsHint] = useState('');
  const [manualModel, setManualModel] = useState(false);
  const lastSigRef = useRef('');

  const fetchAIModels = useCallback(async (baseUrl: string, apiKey: string, silent = false) => {
    const cleanBase = (baseUrl || '').trim(), cleanKey = (apiKey || '').trim();
    lastSigRef.current = `${cleanBase}|${cleanKey}`;
    setLoadingModels(true);
    try {
      const res = await clientApi.fetchAuditAIModels({ baseUrl: cleanBase, apiKey: cleanKey });
      if (res.ok && res.models?.length) {
        setAiModels(res.models); setModelsHint(''); setManualModel(false);
        setAiConfig((p) => (p.model?.trim() ? p : { ...p, model: res.models[0] }));
        if (!silent) success(`已从网关拉取 ${res.models.length} 个可用模型`);
      } else {
        setAiModels([]); setManualModel(true); setModelsHint(res.error || '网关未返回模型列表');
        if (!silent) error(`${res.error || '未能拉取到模型列表'}，请手动填写模型名称`);
      }
    } catch (e) {
      const msg = (e as Error).message || '连接网关失败';
      setAiModels([]); setManualModel(true); setModelsHint(msg);
      if (!silent) error(`拉取模型失败（${msg}），请手动填写`);
    } finally { setLoadingModels(false); }
  }, [success, error]);

  useEffect(() => {
    if (!open) return;
    clientApi.getAuditAIConfig().then((cfg) => {
      const next: AuditAIConfig = { baseUrl: cfg.baseUrl || '', apiKey: cfg.apiKey || '', model: cfg.model || 'antigravity/gemini-3.8-flash', suggestedLanUrl: cfg.suggestedLanUrl };
      setAiConfig(next); void fetchAIModels(next.baseUrl, next.apiKey, true);
    }).catch((e) => error((e as Error).message || '读取 AI 网关配置失败'));
  }, [open, error, fetchAIModels]);

  const blurRefetch = () => {
    const sig = `${aiConfig.baseUrl.trim()}|${aiConfig.apiKey.trim()}`;
    if (sig !== lastSigRef.current) void fetchAIModels(aiConfig.baseUrl, aiConfig.apiKey, true);
  };

  return (
    <SlideDrawer open={open} onClose={onClose} size="md" title="AI 审计网关配置" subtitle="支持本地 Magpie 反代网关或任意 OpenAI Compatible 接口"
      footer={<div className="flex justify-end gap-2"><Button variant="secondary" onClick={onClose}>取消</Button><Button variant="primary" loading={isKeyBusy('save')} onClick={() => void run('save', () => clientApi.saveAuditAIConfig({ baseUrl: aiConfig.baseUrl.trim(), apiKey: aiConfig.apiKey.trim(), model: aiConfig.model.trim() || 'antigravity/gemini-3.8-flash' }), { successMessage: (r) => r.message || 'AI 网关配置已保存', onSuccess: onClose })}>保存配置</Button></div>}>
      <div className="space-y-4">
        {aiConfig.suggestedLanUrl && (
          <InfoBanner tone="ok" actions={<Button size="xs" variant="secondary" onClick={() => { const u = aiConfig.suggestedLanUrl || aiConfig.baseUrl; setAiConfig((p) => ({ ...p, baseUrl: u })); void fetchAIModels(u, aiConfig.apiKey, false); }}>一键填入并拉取模型</Button>}>
            检测到局域网 Magpie 候选地址：<span className="font-mono text-primary ml-1">{aiConfig.suggestedLanUrl}</span>
          </InfoBanner>
        )}
        <FormField label="网关请求地址 (BaseURL)"><input type="text" value={aiConfig.baseUrl} onChange={(e) => setAiConfig({ ...aiConfig, baseUrl: e.target.value })} onBlur={blurRefetch} placeholder="http://127.0.0.1:3425/v1 (留空自动探测 :3425)" className={`${FIELD_CLS} font-mono`} /></FormField>
        <FormField label="网关密钥 (API Key)"><input type="password" autoComplete="new-password" value={aiConfig.apiKey} onChange={(e) => setAiConfig({ ...aiConfig, apiKey: e.target.value })} onBlur={blurRefetch} placeholder="sk-magpie-key-... (同机 127.0.0.1 可留空)" className={`${FIELD_CLS} font-mono`} /></FormField>
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <label className="block text-xs font-semibold text-secondary">访问模型 (Model)</label>
            <div className="flex items-center gap-1.5">
              {aiModels.length > 0 && <button type="button" onClick={() => setManualModel((v) => !v)} className="text-[11px] text-emerald-400 hover:text-emerald-300 underline cursor-pointer">{manualModel ? `切换下拉选择 (${aiModels.length})` : '手动输入'}</button>}
              <Button size="xs" variant="ghost" loading={loadingModels} icon={<RefreshCw className="w-3 h-3" />} onClick={() => void fetchAIModels(aiConfig.baseUrl, aiConfig.apiKey, false)}>拉取模型</Button>
            </div>
          </div>
          {aiModels.length > 0 && !manualModel ? (
            <select aria-label="选择访问模型" value={aiConfig.model} onChange={(e) => e.target.value === '__manual__' ? setManualModel(true) : setAiConfig({ ...aiConfig, model: e.target.value })} className={`${SELECT_CLS} font-mono`}>
              {aiConfig.model && !aiModels.includes(aiConfig.model) && <option value={aiConfig.model}>{aiConfig.model} (当前已配置)</option>}
              {aiModels.map((m) => <option key={m} value={m}>{m}</option>)}
              <option value="__manual__">✍️ 手动填写其他模型名称…</option>
            </select>
          ) : (
            <input type="text" value={aiConfig.model} onChange={(e) => setAiConfig({ ...aiConfig, model: e.target.value })} placeholder="antigravity/gemini-3.8-flash" className={`${FIELD_CLS} font-mono`} />
          )}
          {loadingModels ? <div className="text-[11px] text-muted">正在从网关拉取可用模型列表…</div>
            : aiModels.length > 0 && !manualModel ? <div className="text-[11px] text-emerald-400">已自动从网关拉取 {aiModels.length} 个可用模型，可直接下拉选择或切换手动输入。</div>
              : modelsHint ? <div className="text-[11px] text-muted">未能自动拉取模型列表（{modelsHint}），可直接手动填写模型名称。</div> : null}
        </div>
        <p className="text-xs text-muted leading-relaxed">默认使用 <code className="text-primary">antigravity/gemini-3.8-flash</code>。若留空 BaseURL，系统将按「配置网关 → 127.0.0.1:3425 → 当前电脑局域网 IP:3425 → 离线专家库」顺序自动探测。</p>
      </div>
    </SlideDrawer>
  );
};

export const AuditBlacklistDrawer: React.FC<{
  open: boolean; blockRules: AuditBlockRule[]; whitelist: string[]; blockBusy: boolean; onClose: () => void;
  onManualBlock: (target: string, sourceDevice: string, reason?: string) => Promise<boolean>;
  onUnblock: (rule: AuditBlockRule) => void; onWhitelist: (action: 'add' | 'remove', target: string) => Promise<boolean>;
}> = ({ open, blockRules, whitelist, blockBusy, onClose, onManualBlock, onUnblock, onWhitelist }) => {
  const [presetUrl, setPresetUrl] = useState('');
  const [presetReason, setPresetReason] = useState('');
  const [manualTarget, setManualTarget] = useState('');
  const [manualDevice, setManualDevice] = useState('');

  return (
    <SlideDrawer open={open} onClose={onClose} size="lg" title="黑名单、规则集与白名单管理" subtitle="支持单条域名 / IP / CIDR 与 sing-box .srs / .json 远程规则集整包挂载阻断">
      <div className="space-y-5">
        <div className="rounded-xl border border-subtle bg-surface2/60 p-4 space-y-3">
          <div className="text-xs font-semibold text-primary">添加封禁规则或规则集</div>
          <select value={presetUrl} onChange={(e) => { const u = e.target.value; setPresetUrl(u); setManualTarget(u); setPresetReason(PRESET_RULESETS.find((p) => p.url === u)?.reason || ''); }} className={SELECT_CLS}>
            <option value="">常用 GitHub 规则集快捷导入…</option>
            {PRESET_RULESETS.map((p) => <option key={p.url} value={p.url}>{p.label}</option>)}
          </select>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input type="text" value={manualTarget} onChange={(e) => setManualTarget(e.target.value)} placeholder="域名 / IP / .srs 或 .json URL…" className={`${FIELD_CLS} sm:col-span-2 font-mono`} />
            <input type="text" value={manualDevice} onChange={(e) => setManualDevice(e.target.value)} placeholder="限定设备 IP (可留空=全局)" className={`${FIELD_CLS} font-mono`} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="danger" loading={blockBusy} icon={<Plus className="w-3.5 h-3.5" />}
              onClick={async () => { if (await onManualBlock(manualTarget, manualDevice, presetReason || undefined)) { setManualTarget(''); setManualDevice(''); setPresetUrl(''); setPresetReason(''); } }}>导入 / 拉黑</Button>
            <Button size="sm" variant="secondary" icon={<ShieldCheck className="w-3.5 h-3.5" />}
              onClick={async () => { if (await onWhitelist('add', manualTarget)) setManualTarget(''); }}>加入信任白名单</Button>
          </div>
        </div>

        <div className="space-y-2.5">
          <div className="text-xs font-semibold text-primary">当前生效黑名单 ({blockRules.length})</div>
          {!blockRules.length ? <div className="py-6 text-center text-xs text-muted border border-subtle rounded-xl">当前暂无封禁规则</div> : (
            <div className="divide-y divide-subtle border border-subtle rounded-xl overflow-hidden">
              {blockRules.map((r, idx) => {
                const isRS = String(r.target || '').toLowerCase().startsWith('ruleset:'), rsTag = isRS ? String(r.target).slice(8) : r.target;
                return (
                  <div key={`${r.target}-${r.source_ip || 'global'}-${idx}`} className="p-3 bg-surface1 flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-xs font-semibold text-primary break-all">{isRS ? `规则集: ${rsTag}` : rsTag}</span>
                        {isRS && <Badge tone="accent">{r.rule_count ? `含 ${r.rule_count} 条` : '原生 .srs'}</Badge>}
                        <Badge tone="neutral">{r.source_ip || '全局'}</Badge>
                      </div>
                      {r.reason && <div className="text-[11px] text-secondary">{r.reason}</div>}
                      {isRS && r.ruleset_url && <div className="font-mono text-[10.5px] text-muted truncate max-w-md" title={r.ruleset_url}>{r.ruleset_url}</div>}
                      {isRS && r.preview && <div className="font-mono text-[10.5px] text-muted truncate max-w-md" title={r.preview}>摘要: {r.preview}</div>}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {isRS && r.ruleset_url && <Button size="xs" variant="secondary" title="重新拉取远程规则集" icon={<RotateCw className="w-3 h-3" />} onClick={() => void onManualBlock(r.ruleset_url!, r.source_ip || '', r.reason || '刷新规则集')}>更新</Button>}
                      <Button size="xs" variant="ghost" className="text-rose-400" icon={<Trash2 className="w-3 h-3" />} onClick={() => onUnblock(r)}>解封</Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="space-y-2">
          <div className="text-xs font-semibold text-primary">已配置放行白名单 ({whitelist.length})</div>
          {!whitelist.length ? <div className="text-xs text-muted">暂无手动白名单条目</div> : (
            <div className="flex flex-wrap gap-1.5">
              {whitelist.map((w) => (
                <span key={w} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
                  <span>{w}</span>
                  <button type="button" onClick={() => void onWhitelist('remove', w)} className="hover:text-rose-400 cursor-pointer" title="移出白名单"><X className="w-3 h-3" /></button>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </SlideDrawer>
  );
};

const MATCH_LABEL: Record<string, string> = { domain: '精确域名', ip_cidr: 'IP / CIDR' };

export const AuditCustomRoutesDrawer: React.FC<{
  open: boolean; routingReport: ClientRoutingReport | null; busy: boolean; onClose: () => void;
  onChangeOutbound: (req: AuditRouteRuleUpsertRequest) => void; onDeleteRule: (req: AuditRouteRuleDeleteRequest) => void;
}> = ({ open, routingReport, busy, onClose, onChangeOutbound, onDeleteRule }) => {
  const rules = routingReport?.customRules || [], groups = routingReport?.groups || [], directTag = routingReport?.directTag || '#DC';
  return (
    <SlideDrawer open={open} onClose={onClose} size="md"
      title={<div className="flex items-center gap-2"><ArrowRightLeft className="w-4 h-4 text-accent" /><span>自定义定向出口规则 ({rules.length})</span></div>}
      subtitle="审计页一键固定出口的规则列表 · 支持实时改组或移除并同步 DNS/Route">
      {!rules.length ? <div className="py-12 px-4 text-center text-xs text-muted leading-relaxed">暂无自定义定向出口规则。在连接明细中点击「改出口」即可直接为指定域名或设备固定出站节点组，修改后自动热重载并断开旧连接。</div> : (
        <div className="space-y-2.5">
          {rules.map((r) => (
            <div key={`${r.matchType || 'domain_suffix'}|${r.target}|${r.sourceIp || ''}`} className="rounded-xl border border-subtle bg-surface2/60 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="min-w-0 space-y-1">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="font-mono text-xs font-semibold text-primary break-all">{r.target}</span>
                  <Badge tone="neutral">{MATCH_LABEL[r.matchType || ''] || '主域名后缀'}</Badge>
                  {r.sourceIp && <Badge tone="accent"><span className="inline-flex items-center gap-1 font-mono"><Laptop className="w-2.5 h-2.5" />{r.sourceIp}</span></Badge>}
                </div>
                {r.createdAt && <div className="text-[10.5px] font-mono text-muted">添加于 {r.createdAt.replace('T', ' ').replace('Z', ' UTC')}</div>}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <select aria-label={`修改 ${r.target} 出口`} disabled={busy} value={r.outbound}
                  onChange={(e) => { const n = e.target.value; if (n && n !== r.outbound) onChangeOutbound({ target: r.target, matchType: r.matchType, outbound: n, sourceIp: r.sourceIp, closeConnections: true }); }}
                  className="sc-input h-8 px-2 text-xs font-mono min-w-[110px]">
                  <option value="direct">直连 ({directTag})</option>
                  {groups.map((g) => <option key={g.tag} value={g.tag}>{g.tag}</option>)}
                </select>
                <Button size="xs" variant="ghost" disabled={busy} icon={<Trash2 className="w-3.5 h-3.5 text-rose-400" />}
                  onClick={() => onDeleteRule({ target: r.target, matchType: r.matchType, sourceIp: r.sourceIp, closeConnections: true })} title="移除该固定出口规则并恢复默认分流">删除</Button>
              </div>
            </div>
          ))}
        </div>
      )}
    </SlideDrawer>
  );
};
