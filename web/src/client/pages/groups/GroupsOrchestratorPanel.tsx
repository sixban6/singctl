import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Layers, RefreshCw, RotateCcw, Save } from 'lucide-react';
import { Badge, Button, ConfirmDialog, SectionCard, useToast } from '../../../ui';
import { useAsyncAction } from '../../../hooks';
import { clientApi } from '../../api';
import { ClientRoutingReport, GroupMacroInfo, GroupsPreviewReport, GroupTemplateSnippet } from '../../types';
import { GroupsLivePreviewPane, GroupsYamlEditorPane, hasCustomDraftContent } from './GroupsPanes';

export const GroupsOrchestratorPanel: React.FC<{
  busy: boolean; onApplied: (nextRouting?: ClientRoutingReport) => void;
  onJumpToRouting: () => void; onJumpToGroup: (groupName: string) => void;
}> = ({ busy, onApplied, onJumpToRouting, onJumpToGroup }) => {
  const { toast } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false), [pendingTemplate, setPendingTemplate] = useState<GroupTemplateSnippet | null>(null);
  const [filePath, setFilePath] = useState('/etc/singctl/groups.yaml'), [fileExists, setFileExists] = useState(false), [hasLiveConfig, setHasLiveConfig] = useState(false);
  const [savedContent, setSavedContent] = useState(''), [yamlText, setYamlText] = useState('');
  const [macros, setMacros] = useState<GroupMacroInfo[]>([]), [templates, setTemplates] = useState<GroupTemplateSnippet[]>([]);
  const [preview, setPreview] = useState<GroupsPreviewReport | null>(null), [previewError, setPreviewError] = useState('');
  const [previewing, setPreviewing] = useState(false), [templateSelectVal, setTemplateSelectVal] = useState('');
  const previewSeqRef = useRef(0), initialLoadedRef = useRef(false);

  const loadInitial = useCallback(() => run('load', () => clientApi.getGroups(), {
    errorMessage: '加载分组编排失败',
    onSuccess: (res) => {
      setFilePath(res.path || '/etc/singctl/groups.yaml'); setFileExists(Boolean(res.exists)); setHasLiveConfig(Boolean(res.hasLiveConfig));
      setSavedContent(res.content || ''); setYamlText(res.content || ''); setMacros(res.macros || []); setTemplates(res.templates || []);
      setPreview(res.preview || null); setPreviewError(res.parseError || '');
    },
  }), [run]);

  useEffect(() => { void loadInitial(); }, [loadInitial]);

  const runLivePreview = useCallback(async (content: string) => {
    const seq = ++previewSeqRef.current;
    setPreviewing(true);
    try {
      const res = await clientApi.previewGroups(content);
      if (seq !== previewSeqRef.current) return;
      if (!res.ok) setPreviewError(res.error || 'YAML 校验未通过');
      else { setPreviewError(''); if (res.preview) setPreview(res.preview); if (res.hasLiveConfig !== undefined) setHasLiveConfig(res.hasLiveConfig); }
    } catch (err) { if (seq === previewSeqRef.current) setPreviewError(err instanceof Error ? err.message : '预览请求失败'); }
    finally { if (seq === previewSeqRef.current) setPreviewing(false); }
  }, []);

  const loading = isKeyBusy('load'), saving = isKeyBusy('save'), resetting = isKeyBusy('reset');
  useEffect(() => {
    if (loading) return;
    if (!initialLoadedRef.current) { initialLoadedRef.current = true; return; }
    const timer = window.setTimeout(() => void runLivePreview(yamlText), 240);
    return () => window.clearTimeout(timer);
  }, [yamlText, loading, runLivePreview]);

  const isDirty = yamlText !== savedContent;
  const applyTemplate = (tpl: GroupTemplateSnippet) => { setYamlText(tpl.content); setPendingTemplate(null); setTemplateSelectVal(''); toast(`已套用示例「${tpl.name}」，右侧已实时更新节点命中预览`, 'info'); };

  const commitGroups = (reset: boolean) => run(reset ? 'reset' : 'save', () => clientApi.saveGroups(reset ? { reset: true } : { content: yamlText }), {
    errorMessage: `${reset ? '恢复默认' : '保存'}失败`,
    successMessage: (r) => r.message || (reset ? '已恢复默认内置策略组' : '分组配置已保存并热重载生效'),
    onSuccess: (res) => {
      if (reset) setResetConfirmOpen(false);
      setFileExists(reset ? false : res.exists); setSavedContent(res.content); setYamlText(res.content);
      if (res.preview) setPreview(res.preview);
      setPreviewError(''); onApplied(res.routingReport);
    },
  });

  const customGroupCount = useMemo(() => (preview?.groups || []).filter((g) => g.customized || !g.builtin).length, [preview]);

  return (
    <div className="space-y-4">
      <SectionCard title="声明式分组编排 (groups.yaml)" icon={<Layers className="w-4 h-4" />} subtitle={`${filePath} · 约定优于配置 · 零节点隐私可跨设备复用`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={fileExists ? 'ok' : 'neutral'}>{fileExists ? `已启用 (${customGroupCount} 项定制)` : '未创建 (当前为默认内置组)'}</Badge>
            {isDirty && <Badge tone="warn">有未保存修改</Badge>}
            <Button size="xs" disabled={loading || saving || busy} onClick={() => void loadInitial()} icon={<RefreshCw className="w-3 h-3" />}>重新加载</Button>
            {fileExists && <Button size="xs" variant="secondary" disabled={loading || saving || resetting || busy} onClick={() => setResetConfirmOpen(true)} icon={<RotateCcw className="w-3 h-3" />}>恢复内置默认</Button>}
            <Button size="xs" variant="primary" loading={saving} disabled={loading || Boolean(previewError) || busy} onClick={() => void commitGroups(false)} icon={<Save className="w-3 h-3" />}>保存并热应用</Button>
          </div>
        }>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <GroupsYamlEditorPane loading={loading} saving={saving} previewing={previewing} previewError={previewError}
            yamlText={yamlText} onYamlTextChange={setYamlText} macros={macros} templates={templates} templateSelectVal={templateSelectVal}
            onSelectTemplate={(id) => { setTemplateSelectVal(''); const tpl = templates.find((t) => t.id === id); if (tpl) { if (isDirty || hasCustomDraftContent(yamlText)) setPendingTemplate(tpl); else applyTemplate(tpl); } }}
            onSaveShortcut={() => void commitGroups(false)} />
          <GroupsLivePreviewPane preview={preview} hasLiveConfig={hasLiveConfig} isDirty={isDirty} onJumpToGroup={onJumpToGroup} onJumpToRouting={onJumpToRouting} />
        </div>
      </SectionCard>

      <ConfirmDialog open={Boolean(pendingTemplate)} title="使用示例模板覆盖当前内容" confirmText="确认覆盖"
        description={pendingTemplate ? `确认用示例模板「${pendingTemplate.name}」替换当前编辑器内容？你当前编写的规则将先被替换，未点保存前暂不影响网关运行。` : ''}
        onConfirm={() => pendingTemplate && applyTemplate(pendingTemplate)} onCancel={() => setPendingTemplate(null)} />

      <ConfirmDialog open={resetConfirmOpen} title="恢复默认内置策略组" confirmText="确认恢复默认" loading={resetting}
        description="确认移除自定义 groups.yaml 配置并恢复为系统内置默认分组（Proxy / AI / #VPS / #Auto / #Nodes）？曾绑定到自定义分组的分流项也将安全回退默认推荐组。"
        onConfirm={() => void commitGroups(true)} onCancel={() => setResetConfirmOpen(false)} />
    </div>
  );
};
