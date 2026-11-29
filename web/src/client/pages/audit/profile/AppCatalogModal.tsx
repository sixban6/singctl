import React, { useCallback, useEffect, useState } from 'react';
import { BookOpen, Plus, RefreshCw, Tag, Trash2 } from 'lucide-react';
import { Badge, Button, CardSkeleton, ErrorRetryBanner, FIELD_CLS, FormField, InfoBanner, SELECT_CLS, SlideDrawer, useToast } from '../../../../ui';
import { auditApi } from '../../../api';
import { AuditAppCatalogView } from '../../../types';
import { CATEGORY_OPTIONS } from './profileUtils';

export const AppCatalogModal: React.FC<{
  open: boolean;
  initialDomain?: string;
  onClose: () => void;
  onUpdated: () => void;
}> = ({ open, initialDomain = '', onClose, onUpdated }) => {
  const { success, error } = useToast();
  const [view, setView] = useState<AuditAppCatalogView | null>(null);
  const [loading, setLoading] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [appName, setAppName] = useState('');
  const [category, setCategory] = useState('ai_dev');
  const [suffixInput, setSuffixInput] = useState('');
  const [isInfra, setIsInfra] = useState(false);

  const loadCatalog = useCallback(async () => {
    setLoading(true);
    setErrMsg(null);
    try {
      setView(await auditApi.getAuditAppCatalog());
    } catch (e) {
      setErrMsg((e as Error)?.message || '加载应用词典失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    void loadCatalog();
    if (initialDomain) {
      const clean = initialDomain.trim().toLowerCase().replace(/\.$/, '');
      const parts = clean.split('.');
      const suggested = parts.length >= 2 ? parts.slice(-2).join('.') : clean;
      setSuffixInput(suggested);
      setAppName('');
    } else {
      setSuffixInput('');
    }
  }, [open, initialDomain, loadCatalog]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const suffixes = suffixInput.split(/[,\s\n]+/).map((s) => s.trim()).filter(Boolean);
    if (!appName.trim()) return error('请输入或选择目标应用名称');
    if (!suffixes.length) return error('请至少填写一个域名后缀');
    setSaving(true);
    try {
      const res = await auditApi.upsertAuditAppCatalog({ name: appName.trim(), category, infra: isInfra, suffixes });
      setView(res.view);
      setSuffixInput('');
      success(res.message || '词典已更新并热生效');
      onUpdated();
    } catch (err) {
      error((err as Error)?.message || '保存自定义词典失败');
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async (name: string, suffix?: string) => {
    setSaving(true);
    try {
      const res = await auditApi.deleteAuditAppCatalog({ name, ...(suffix ? { suffix } : {}) });
      setView(res.view);
      success(res.message || '已移除自定义词典条目');
      onUpdated();
    } catch (err) {
      error((err as Error)?.message || '删除词典条目失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <SlideDrawer open={open} onClose={onClose} size="lg"
      title={<div className="flex items-center gap-2"><BookOpen className="w-4 h-4 text-accent" /><span>应用识别词典与域名归类</span></div>}
      subtitle={view ? `共 ${view.appCount} 个应用 · ${view.suffixCount} 条域名后缀 · 写入 ${view.overridePath || '/etc/singctl/app-catalog.yaml'}（即时热生效）` : '将未归类域名一键归类至指定 App，实时重构设备与全屋行为画像'}
      headerExtra={<Button size="xs" variant="secondary" loading={loading} icon={<RefreshCw className="w-3 h-3" />} onClick={() => void loadCatalog()}>刷新</Button>}
      footer={<Button size="xs" variant="primary" onClick={onClose}>完成</Button>}>

      {loading && !view && <CardSkeleton rows={3} />}
      {errMsg && <ErrorRetryBanner error={errMsg} label="词典加载失败" onRetry={() => void loadCatalog()} />}

      <form onSubmit={(e) => void handleSave(e)} className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-3">
        <div className="text-xs font-semibold text-primary flex items-center gap-1.5">
          <Plus className="w-3.5 h-3.5 text-accent" />
          新增或追加域名归类
        </div>
        {initialDomain && (
          <InfoBanner tone="accent" icon={<Tag className="w-4 h-4 text-accent" />}>
            正在归类未知域名 <code className="font-mono font-semibold text-primary">{initialDomain}</code>（已自动提取根后缀，可按需修改）。
          </InfoBanner>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <FormField label="应用名称" required hint="可填写新应用名，或直接从内置词典中选择同名合并">
            <input type="text" list="sc-builtin-apps-list" value={appName} onChange={(e) => setAppName(e.target.value)}
              placeholder="例如：公司内网 / 自建网盘 / YouTube" className={FIELD_CLS} />
            <datalist id="sc-builtin-apps-list">
              {(view?.builtinApps || []).map((n) => <option key={n} value={n} />)}
            </datalist>
          </FormField>
          <FormField label="所属品类" required>
            <select value={category} onChange={(e) => { setCategory(e.target.value); if (e.target.value === 'system') setIsInfra(true); }} className={SELECT_CLS}>
              {CATEGORY_OPTIONS.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
            </select>
          </FormField>
        </div>
        <FormField label="域名后缀（多个可用逗号或空格分隔）" required hint="自动匹配其全部子域名，受防断网基础设施保护的引导域名禁止覆盖">
          <input type="text" value={suffixInput} onChange={(e) => setSuffixInput(e.target.value)}
            placeholder="例如：mycloud.example.com, static.example.com" className={`${FIELD_CLS} font-mono`} />
        </FormField>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="inline-flex items-center gap-2 text-xs text-secondary cursor-pointer">
            <input type="checkbox" checked={isInfra} onChange={(e) => setIsInfra(e.target.checked)} className="rounded" />
            <span>标记为系统底座 / 后台服务（不计入前台停留时长）</span>
          </label>
          <Button type="submit" size="sm" variant="primary" loading={saving} icon={<Tag className="w-3.5 h-3.5" />}>
            保存并热重载画像
          </Button>
        </div>
      </form>

      <div className="rounded-xl bg-surface2/45 border border-subtle p-3.5 space-y-2.5">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-primary">本地自定义词典覆盖条目（{view?.customItems?.length || 0} 项）</span>
          {view?.hasOverride && <Badge tone="ok">已启用本地覆写</Badge>}
        </div>
        {!view?.customItems?.length ? (
          <p className="text-xs text-muted py-4 text-center">当前尚未添加本地自定义覆盖规则，所有识别均使用内置基线词典。</p>
        ) : (
          <div className="space-y-2">
            {view.customItems.map((item) => (
              <div key={item.name} className="rounded-lg bg-surface1/80 border border-subtle/80 p-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-primary">{item.name}</span>
                    {item.category && <Badge tone="neutral">{item.category}</Badge>}
                    {item.infra && <Badge tone="warn">底座</Badge>}
                  </div>
                  <Button size="xs" variant="danger" disabled={saving} icon={<Trash2 className="w-3 h-3" />} onClick={() => void handleRemove(item.name)}>
                    删除整项
                  </Button>
                </div>
                {item.suffixes && item.suffixes.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {item.suffixes.map((sfx) => (
                      <span key={sfx} className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface2 border border-subtle font-mono text-[11px] text-secondary">
                        <span>{sfx}</span>
                        <button type="button" disabled={saving} onClick={() => void handleRemove(item.name, sfx)}
                          className="text-muted hover:text-rose-300 cursor-pointer" title="移除此后缀">×</button>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </SlideDrawer>
  );
};
