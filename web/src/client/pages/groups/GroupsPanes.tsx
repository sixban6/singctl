import React, { useCallback, useMemo, useRef, useState } from 'react';
import { AlertTriangle, ArrowRight, CheckCircle2, ChevronDown, ChevronUp, Download, Plus, ShieldCheck, Sparkles, Upload } from 'lucide-react';
import { Badge, Button, InfoBanner, useToast } from '../../../ui';
import { copyToClipboard } from '../../../lib/clipboard';
import { GroupMacroInfo, GroupsPreviewReport, GroupTemplateSnippet } from '../../types';

const parseYAMLErrorLine = (errMsg: string): number | null => {
  const m = errMsg ? /\bline\s+(\d+)\b/i.exec(errMsg) : null;
  const n = m ? Number(m[1]) : 0;
  return Number.isFinite(n) && n > 0 ? n : null;
};

function computeNextGroupName(yamlText: string): string {
  if (!yamlText.includes('"#New"') && !yamlText.includes(" '#New'") && !/name:\s*#New\b/.test(yamlText)) return '#New';
  for (let i = 2; i < 100; i++) { const c = `#New${i}`; if (!yamlText.includes(c)) return c; }
  return `#New${Date.now() % 1000}`;
}

function appendGroupSnippetToYAML(text: string): { next: string; groupName: string; focusLine: number } {
  const groupName = computeNextGroupName(text);
  const snippetLines = [`  - name: "${groupName}"`, '    type: urltest', '    match: ["@hk"]', '    exclude: ["@high_rate"]'], snippet = snippetLines.join('\n');
  const lines = text.split('\n');
  const emptyIdx = lines.findIndex((ln) => /^groups:\s*\[\]\s*(#.*)?$/.test(ln));
  if (emptyIdx >= 0) { lines.splice(emptyIdx, 1, 'groups:', ...snippetLines); return { next: lines.join('\n'), groupName, focusLine: emptyIdx + 2 }; }
  const hdrIdx = lines.findIndex((ln) => /^groups:\s*(#.*)?$/.test(ln));
  if (hdrIdx >= 0) {
    let insAfter = hdrIdx;
    for (let i = hdrIdx + 1; i < lines.length; i++) {
      if (/^[a-zA-Z_][a-zA-Z0-9_-]*\s*:/.test(lines[i])) break;
      if (/^\s+\S/.test(lines[i])) insAfter = i;
    }
    const toInsert = insAfter > hdrIdx ? ['', ...snippetLines] : snippetLines;
    lines.splice(insAfter + 1, 0, ...toInsert);
    return { next: lines.join('\n'), groupName, focusLine: insAfter + 1 + (insAfter > hdrIdx ? 2 : 1) };
  }
  const trimmed = text.replace(/\s+$/, ''), prefix = trimmed ? `${trimmed}\n\ngroups:\n` : 'version: 1\nmode: merge\n\ngroups:\n';
  return { next: `${prefix}${snippet}\n`, groupName, focusLine: prefix.split('\n').length };
}

export function hasCustomDraftContent(yamlText: string): boolean {
  const activeLines = yamlText.split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'));
  if (activeLines.length <= 3 && activeLines.some((l) => /^groups:\s*\[\]/.test(l))) return false;
  return activeLines.length > 0;
}

export const GroupsYamlEditorPane: React.FC<{
  loading: boolean; saving: boolean; previewing: boolean; previewError: string; yamlText: string;
  onYamlTextChange: (next: string) => void; macros: GroupMacroInfo[]; templates: GroupTemplateSnippet[];
  templateSelectVal: string; onSelectTemplate: (tplId: string) => void; onSaveShortcut: () => void;
}> = ({ loading, saving, previewing, previewError, yamlText, onYamlTextChange, macros, templates, templateSelectVal, onSelectTemplate, onSaveShortcut }) => {
  const { error, toast } = useToast();
  const textareaRef = useRef<HTMLTextAreaElement | null>(null), gutterRef = useRef<HTMLDivElement | null>(null), importInputRef = useRef<HTMLInputElement | null>(null);
  const lineCount = useMemo(() => Math.max(1, yamlText.split('\n').length), [yamlText]);
  const errorLine = useMemo(() => parseYAMLErrorLine(previewError), [previewError]);

  const jumpToLine = useCallback((lineNum: number, nextContent?: string, selectQuotes = false) => {
    const el = textareaRef.current;
    if (!el || lineNum < 1) return;
    const lines = (nextContent ?? yamlText).split('\n'), idx = Math.min(lineNum - 1, Math.max(0, lines.length - 1));
    const offset = lines.slice(0, idx).reduce((acc, l) => acc + l.length + 1, 0);
    el.focus();
    const qs = selectQuotes ? lines[idx].indexOf('"') : -1, qe = selectQuotes ? lines[idx].lastIndexOf('"') : -1;
    el.setSelectionRange(qs >= 0 && qe > qs ? offset + qs + 1 : offset, qs >= 0 && qe > qs ? offset + qe : offset + lines[idx].length);
    const top = Math.max(0, idx * 20 - el.clientHeight / 3);
    el.scrollTop = top;
    if (gutterRef.current) gutterRef.current.scrollTop = top;
  }, [yamlText]);

  const handleInsertMacro = (macroId: string) => {
    const el = textareaRef.current;
    if (!el) { void copyToClipboard(`"${macroId}"`).then(() => toast(`已复制语义宏 "${macroId}"`, 'info'), () => error('复制失败，请手动复制')); return; }
    const s = el.selectionStart ?? yamlText.length, e = el.selectionEnd ?? yamlText.length, bc = s > 0 ? yamlText[s - 1] : '';
    const token = bc === '"' || bc === "'" ? macroId : `"${macroId}"`;
    onYamlTextChange(yamlText.slice(0, s) + token + yamlText.slice(e));
    window.requestAnimationFrame(() => { el.focus(); el.setSelectionRange(s + token.length, s + token.length); });
  };

  const handleAppendGroup = () => {
    const { next, groupName, focusLine } = appendGroupSnippetToYAML(yamlText);
    onYamlTextChange(next);
    toast(`已追加新分组骨架 "${groupName}"，请按需修改名称与匹配规则`, 'info');
    window.requestAnimationFrame(() => jumpToLine(focusLine, next, true));
  };

  const handleExportYAML = () => {
    try {
      const url = URL.createObjectURL(new Blob([yamlText], { type: 'text/yaml;charset=utf-8' }));
      const a = Object.assign(document.createElement('a'), { href: url, download: 'groups.yaml' });
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
      toast('已导出 groups.yaml（零节点隐私，可直接用于其他设备）', 'info');
    } catch (err) { error(`导出失败：${err instanceof Error ? err.message : '未知错误'}`); }
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]; e.target.value = '';
    if (!file) return;
    if (file.size > 512 * 1024) { error('文件过大：groups.yaml 不能超过 512 KB'); return; }
    try { onYamlTextChange(await file.text()); toast(`已导入 ${file.name}，右侧已实时预览；确认无误后请点击「保存并热应用」`, 'info'); }
    catch (err) { error(`读取文件失败：${err instanceof Error ? err.message : '未知错误'}`); }
  };

  const handleEditorKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    const el = e.currentTarget, start = el.selectionStart, end = el.selectionEnd;
    if (e.key === 'Tab') {
      e.preventDefault();
      if (e.shiftKey) {
        const ls = yamlText.lastIndexOf('\n', start - 1) + 1, lp = yamlText.slice(ls, ls + 2), rm = lp === '  ' ? 2 : lp.startsWith(' ') ? 1 : 0;
        if (rm > 0) {
          onYamlTextChange(yamlText.slice(0, ls) + yamlText.slice(ls + rm));
          window.requestAnimationFrame(() => { const ns = Math.max(ls, start - rm); el.setSelectionRange(ns, Math.max(ns, end - rm)); });
        }
      } else {
        onYamlTextChange(yamlText.slice(0, start) + '  ' + yamlText.slice(end));
        window.requestAnimationFrame(() => el.setSelectionRange(start + 2, start + 2));
      }
      return;
    }
    if (e.key === 'Enter' && start === end) {
      e.preventDefault();
      const lineBefore = yamlText.slice(yamlText.lastIndexOf('\n', start - 1) + 1, start);
      let indent = (/^(\s*)/.exec(lineBefore)?.[1]) || '';
      const trimmed = lineBefore.trim();
      if (trimmed.endsWith(':') || /^-\s+[^#\s][^:]*:/.test(trimmed)) indent += '  ';
      const ins = `\n${indent}`;
      onYamlTextChange(yamlText.slice(0, start) + ins + yamlText.slice(end));
      window.requestAnimationFrame(() => el.setSelectionRange(start + ins.length, start + ins.length));
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') { e.preventDefault(); if (!saving && !previewError) onSaveShortcut(); }
  };

  return (
    <div className="lg:col-span-6 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Button size="xs" variant="secondary" disabled={loading} onClick={handleAppendGroup} icon={<Plus className="w-3 h-3" />}>新分组</Button>
          {templates.length > 0 && (
            <select aria-label="套用示例模板" value={templateSelectVal} onChange={(e) => onSelectTemplate(e.target.value)} className="h-7 px-2 rounded-lg bg-surface2 border border-subtle text-xs text-primary focus:outline-none focus:border-strong cursor-pointer">
              <option value="">套用示例 ▾</option>{templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          )}
          <input ref={importInputRef} type="file" accept=".yaml,.yml,text/yaml,text/plain" className="hidden" onChange={(e) => void handleImportFile(e)} />
          <Button size="xs" disabled={loading} onClick={() => importInputRef.current?.click()} icon={<Upload className="w-3 h-3" />} title="从本地导入 groups.yaml">导入</Button>
          <Button size="xs" disabled={loading || !yamlText.trim()} onClick={handleExportYAML} icon={<Download className="w-3 h-3" />} title="导出当前 groups.yaml 文件">导出</Button>
        </div>
        <span className="text-[11px] text-muted">{previewing ? '实时校验中…' : previewError ? '待修正' : 'Ctrl/Cmd+S 保存'}</span>
      </div>

      {macros.length > 0 && (
        <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-surface2/80 border border-subtle overflow-x-auto">
          <span className="inline-flex items-center gap-1 text-[11px] text-muted shrink-0"><Sparkles className="w-3 h-3 text-[var(--accent)]" />宏:</span>
          {macros.map((m) => (
            <button key={m.id} type="button" title={m.description} onClick={() => handleInsertMacro(m.id)} className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-surface1 hover:bg-[var(--accent)]/15 border border-subtle text-[11px] font-mono text-secondary hover:text-primary shrink-0 transition-colors">
              <span className="text-[var(--accent)] font-semibold">{m.id}</span><span className="font-sans text-muted">{m.label}</span>
            </button>
          ))}
        </div>
      )}

      <div className="flex rounded-xl bg-[var(--console-bg)] border border-subtle focus-within:border-strong overflow-hidden">
        <div ref={gutterRef} aria-hidden="true" className="w-10 shrink-0 py-3 pr-2 bg-black/20 border-r border-white/10 font-mono text-xs leading-[20px] text-right text-slate-500 select-none overflow-hidden h-[464px]">
          {Array.from({ length: lineCount }, (_, idx) => {
            const lineNo = idx + 1, isErr = errorLine === lineNo;
            return <div key={lineNo} onClick={isErr ? () => jumpToLine(lineNo) : undefined} title={isErr ? '点击定位到错误行' : undefined} className={`px-1 ${isErr ? 'bg-rose-500/30 text-rose-200 font-semibold cursor-pointer rounded-l' : ''}`}>{lineNo}</div>;
          })}
        </div>
        <textarea ref={textareaRef} value={yamlText} onChange={(e) => onYamlTextChange(e.target.value)}
          onScroll={() => { if (gutterRef.current && textareaRef.current) gutterRef.current.scrollTop = textareaRef.current.scrollTop; }}
          onKeyDown={handleEditorKeyDown} spellCheck={false} wrap="off" placeholder="在此编写 groups.yaml 分组规则…"
          className="flex-1 h-[464px] py-3 px-3 bg-transparent text-slate-200 font-mono text-xs leading-[20px] whitespace-pre overflow-auto focus:outline-none resize-none" />
      </div>

      {previewError && (
        <button type="button" onClick={errorLine ? () => jumpToLine(errorLine) : undefined}
          className={`w-full text-left flex items-start gap-2 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 ${errorLine ? 'hover:bg-rose-500/15 cursor-pointer' : 'cursor-default'}`}>
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
          <div className="space-y-0.5 break-all"><div className="font-medium text-rose-200">规则校验提示{errorLine ? `（第 ${errorLine} 行 · 点击定位）` : ''}</div><div>{previewError}</div></div>
        </button>
      )}
      <p className="text-[11px] text-muted leading-relaxed">防断网保障：匹配 0 节点自动兜底至 <code className="font-mono">#Auto</code> / <code className="font-mono">#DC</code>；<code className="font-mono">replace</code> 模式下默认兜底优先匹配 <code className="font-mono">Proxy</code> 否则取第 1 个组，海外 DNS 优先匹配 <code className="font-mono">#VPS</code> 否则跟随默认兜底组。</p>
    </div>
  );
};

export const GroupsLivePreviewPane: React.FC<{
  preview: GroupsPreviewReport | null; hasLiveConfig: boolean; isDirty: boolean; onJumpToGroup: (groupName: string) => void; onJumpToRouting: () => void;
}> = ({ preview, hasLiveConfig, isDirty, onJumpToGroup, onJumpToRouting }) => {
  const [showLeafPool, setShowLeafPool] = useState(false);
  const groupNameSet = useMemo(() => new Set(['#DC', ...(preview?.groups || []).map((g) => g.name)]), [preview]);

  return (
    <div className="lg:col-span-6 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
        <div className="flex items-center gap-2 text-xs">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /><span className="font-medium text-secondary">实时节点命中预览</span>
          {preview && <span className="text-muted">模式 <code className="font-mono text-primary">{preview.mode}</code> · <strong className="text-primary">{preview.groups?.length || 0}</strong> 组</span>}
        </div>
        {preview && preview.totalLeafNodes > 0 && (
          <button type="button" onClick={() => setShowLeafPool((v) => !v)} className="inline-flex items-center gap-1 text-xs text-[var(--accent)] hover:underline">
            底层节点池 ({preview.totalLeafNodes}){showLeafPool ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
        )}
      </div>

      {hasLiveConfig && preview && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-1.5 rounded-xl bg-surface2 border border-subtle text-[11px] text-secondary">
          <span>未匹配规则默认兜底：<code className="font-mono font-semibold text-primary">{preview.defaultOutbound || 'Proxy'}</code></span>
          <span>海外 DNS (<code className="font-mono">dns_proxy</code>) 出口：<code className="font-mono font-semibold text-primary">{preview.dnsDetour || '#VPS'}</code></span>
        </div>
      )}

      {showLeafPool && preview?.leafNodes?.length ? (
        <div className="p-3 rounded-xl bg-surface2 border border-subtle space-y-2 max-h-44 overflow-y-auto">
          <div className="text-[11px] text-muted flex flex-wrap items-center justify-between gap-1">
            <span>当前订阅解析出的全部真实节点（可用于核对关键字 / 协议 / 订阅名）：</span>
            {preview.subNames?.length ? <span>订阅源：<code className="font-mono text-primary">{preview.subNames.join(', ')}</code></span> : null}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {preview.leafNodes.map((n) => (
              <span key={n.tag} className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-surface1 border border-subtle text-[11px] font-mono text-primary">
                <span>{n.tag}</span><span className="text-[10px] text-muted uppercase">{n.type}</span>{n.subs?.length ? <span className="text-[10px] text-[var(--accent)]">@{n.subs.join('/')}</span> : null}
              </span>
            ))}
          </div>
        </div>
      ) : null}

      {preview?.warnings?.length ? <InfoBanner tone="warn" icon={<AlertTriangle className="w-3.5 h-3.5" />}>{preview.warnings.map((w, idx) => <div key={idx}>{w}</div>)}</InfoBanner> : null}

      {!hasLiveConfig ? (
        <div className="p-6 rounded-xl bg-surface2 border border-subtle text-center text-xs text-muted">
          当前尚未生成本地 <code className="font-mono">config.json</code>。你仍可先编写并保存 <code className="font-mono">groups.yaml</code>，下次启动或更新配置时将自动生效。
        </div>
      ) : (
        <div className="space-y-2 max-h-[464px] overflow-y-auto pr-0.5">
          {(preview?.groups || []).map((g) => (
            <div key={g.name} className={`p-3 rounded-xl border transition-colors ${g.customized || !g.builtin ? 'bg-surface2/90 border-[var(--accent)]/35' : 'bg-surface2/50 border-subtle'}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-sm font-semibold text-primary">{g.name}</span>
                  <Badge tone={g.type === 'urltest' ? 'accent' : 'neutral'}>{g.type === 'urltest' ? '自动测速 urltest' : '手动选择 selector'}</Badge>
                  <Badge tone={!g.builtin ? 'ok' : g.customized ? 'accent' : 'neutral'}>{!g.builtin ? '新增分组' : g.customized ? '内置·已定制' : '内置'}</Badge>
                  {g.failover && <Badge tone="ok"><ShieldCheck className="w-3 h-3 inline mr-0.5" />看门狗容灾</Badge>}
                  {g.fallbackUsed && <Badge tone="warn">0节点兜底 → {g.fallbackTag}</Badge>}
                </div>
                <div className="flex items-center gap-2 text-[11px]">
                  <span className="text-muted font-mono">{g.totalCount} 项</span>
                  {!isDirty && (
                    <>
                      <button type="button" onClick={() => onJumpToGroup(g.name)} className="inline-flex items-center gap-0.5 text-secondary hover:text-primary" title="跳转至节点选择查看该策略组">选节点<ArrowRight className="w-3 h-3" /></button>
                      <button type="button" onClick={onJumpToRouting} className="inline-flex items-center gap-0.5 text-[var(--accent)] hover:underline" title="前往智能分流开关中心将业务流量绑定到此分组">绑分流<ArrowRight className="w-3 h-3" /></button>
                    </>
                  )}
                </div>
              </div>
              {(g.attachedTo?.length || g.default) && (
                <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] text-muted">
                  {g.attachedTo?.length ? <span>挂载至：<code className="font-mono text-secondary">{g.attachedTo.join(', ')}</code></span> : null}
                  {g.default && <span>默认首选：<code className="font-mono text-secondary">{g.default}</code></span>}
                </div>
              )}
              <div className="mt-2 flex flex-wrap gap-1.5">
                {g.members.slice(0, 28).map((m) => <span key={m} className={`px-2 py-0.5 rounded-md text-[11px] font-mono border ${groupNameSet.has(m) ? 'bg-[var(--accent)]/10 border-[var(--accent)]/30 text-[var(--accent)]' : 'bg-surface1 border-subtle text-secondary'}`}>{m}</span>)}
                {g.members.length > 28 && <span className="px-2 py-0.5 rounded-md text-[11px] text-muted bg-surface1 border border-subtle">+{g.members.length - 28} 更多…</span>}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
