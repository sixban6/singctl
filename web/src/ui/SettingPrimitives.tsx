import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, CheckCircle2, ChevronDown, ChevronRight, Copy, RefreshCw, RotateCcw, Save, X } from 'lucide-react';
import { BadgeTone } from './Badge';
import { Button, ButtonSize, ButtonVariant } from './Button';
import { useToast } from './Toast';

export const FIELD_CLS =
  'w-full bg-slate-950/80 border border-slate-800 rounded-xl px-3 py-2 text-xs sm:text-sm text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500/60 transition-colors';
export const SELECT_CLS = `${FIELD_CLS} cursor-pointer`;
export const TEXTAREA_CLS = `${FIELD_CLS} font-mono leading-relaxed`;

const SWITCH_TONE = { emerald: 'bg-emerald-500', cyan: 'bg-cyan-500', sky: 'bg-sky-500' } as const;
export interface ToggleSwitchProps {
  checked: boolean; onChange: (next: boolean) => void; disabled?: boolean; label?: string; tone?: keyof typeof SWITCH_TONE;
}

export const ToggleSwitch: React.FC<ToggleSwitchProps> = ({ checked, onChange, disabled = false, label, tone = 'emerald' }) => (
  <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)}
    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${checked ? `${SWITCH_TONE[tone]} border-transparent` : 'bg-slate-800 border-slate-700'}`}>
    <span className={`inline-block h-4 w-4 rounded-full bg-white shadow transition-transform ${checked ? 'translate-x-6' : 'translate-x-1'}`} />
  </button>
);

export interface ToggleRowProps {
  title: React.ReactNode; description?: React.ReactNode; badge?: React.ReactNode; icon?: React.ReactNode;
  checked: boolean; onChange: (next: boolean) => void; disabled?: boolean; tone?: keyof typeof SWITCH_TONE; extra?: React.ReactNode; className?: string;
}

export const ToggleRow: React.FC<ToggleRowProps> = ({
  title, description, badge, icon, checked, onChange, disabled, tone = 'emerald', extra, className = '',
}) => (
  <div className={`flex items-center justify-between gap-3 rounded-xl bg-slate-950/60 border border-slate-800/80 px-3.5 py-3 ${className}`}>
    <div className="flex items-start gap-2.5 min-w-0">
      {icon && <span className="mt-0.5 text-slate-400 shrink-0">{icon}</span>}
      <div className="min-w-0">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs sm:text-sm font-medium text-slate-100">{title}</span>
          {badge}
        </div>
        {description && <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{description}</p>}
      </div>
    </div>
    <div className="flex items-center gap-2.5 shrink-0">{extra}<ToggleSwitch checked={checked} onChange={onChange} disabled={disabled} tone={tone} /></div>
  </div>
);

export interface FormFieldProps {
  label: React.ReactNode; hint?: React.ReactNode; error?: React.ReactNode; required?: boolean; className?: string; children: React.ReactNode;
}

export const FormField: React.FC<FormFieldProps> = ({ label, hint, error, required, className = '', children }) => (
  <div className={`space-y-1.5 ${className}`}>
    <label className="block text-xs font-medium text-slate-300">{label}{required && <span className="text-rose-400 ml-0.5">*</span>}</label>
    {children}
    {error ? <p className="text-[11px] text-rose-400">{error}</p> : hint ? <p className="text-[11px] text-slate-500 leading-relaxed">{hint}</p> : null}
  </div>
);

export interface FieldSpec {
  key: string;
  label: React.ReactNode;
  hint?: React.ReactNode;
  error?: React.ReactNode;
  required?: boolean;
  full?: boolean;
  className?: string;
  type?: 'text' | 'number' | 'password' | 'select' | 'textarea' | 'custom';
  value?: string | number;
  onChange?: (val: string) => void;
  options?: Array<{ value: string; label: string }>;
  placeholder?: string;
  disabled?: boolean;
  readOnly?: boolean;
  mono?: boolean;
  rows?: number;
  min?: number;
  max?: number;
  autoComplete?: string;
  inputClassName?: string;
  render?: () => React.ReactNode;
}

const GRID_COLS: Record<1 | 2 | 3 | 4, string> = {
  1: 'grid-cols-1', 2: 'grid-cols-1 sm:grid-cols-2', 3: 'grid-cols-1 sm:grid-cols-3', 4: 'grid-cols-2 sm:grid-cols-4',
};

export const FieldGrid: React.FC<{ fields: FieldSpec[]; cols?: 1 | 2 | 3; className?: string }> = ({ fields, cols = 2, className = '' }) => (
  <div className={`grid ${GRID_COLS[cols]} gap-3 ${className}`}>
    {fields.map((f) => {
      const cls = `${f.type === 'select' ? SELECT_CLS : f.type === 'textarea' ? TEXTAREA_CLS : FIELD_CLS} ${f.mono ? 'font-mono' : ''} ${f.inputClassName || ''}`;
      return (
        <FormField key={f.key} label={f.label} hint={f.hint} error={f.error} required={f.required} className={`${f.full ? 'sm:col-span-full' : ''} ${f.className || ''}`}>
          {f.render ? f.render()
            : f.type === 'select' ? (
              <select value={f.value ?? ''} disabled={f.disabled} onChange={(e) => f.onChange?.(e.target.value)} className={cls}>
                {(f.options || []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            ) : f.type === 'textarea' ? (
              <textarea value={f.value ?? ''} rows={f.rows ?? 3} disabled={f.disabled} readOnly={f.readOnly} placeholder={f.placeholder}
                onChange={(e) => f.onChange?.(e.target.value)} className={cls} />
            ) : (
              <input type={f.type || 'text'} value={f.value ?? ''} min={f.min} max={f.max} disabled={f.disabled} readOnly={f.readOnly}
                autoComplete={f.autoComplete} placeholder={f.placeholder} onChange={(e) => f.onChange?.(e.target.value)} className={cls} />
            )}
        </FormField>
      );
    })}
  </div>
);

export interface KeyValueItem { label: React.ReactNode; value: React.ReactNode; mono?: boolean; full?: boolean; className?: string; }

export const KeyValueGrid: React.FC<{ items: KeyValueItem[]; cols?: 1 | 2 | 3 | 4; compact?: boolean; className?: string }> = ({
  items, cols = 2, compact = false, className = '',
}) => (
  <div className={`grid ${GRID_COLS[cols]} gap-2.5 ${className}`}>
    {items.map((item, idx) => (
      <div key={idx} className={`rounded-xl bg-slate-950/60 border border-slate-800/80 ${compact ? 'px-3 py-2' : 'px-3.5 py-2.5'} ${item.full ? 'sm:col-span-full' : ''} ${item.className || ''}`}>
        <div className="text-[11px] text-slate-400">{item.label}</div>
        <div className={`mt-0.5 text-xs sm:text-sm text-slate-100 break-all ${item.mono ? 'font-mono tnum' : ''}`}>{item.value}</div>
      </div>
    ))}
  </div>
);

const BANNER_TONES: Record<BadgeTone, string> = {
  ok: 'bg-emerald-500/10 border-emerald-500/25 text-emerald-200',
  warn: 'bg-amber-500/10 border-amber-500/25 text-amber-200',
  danger: 'bg-rose-500/10 border-rose-500/25 text-rose-200',
  accent: 'bg-cyan-500/10 border-cyan-500/25 text-cyan-200',
  neutral: 'bg-slate-900/70 border-slate-800 text-slate-300',
};

export const InfoBanner: React.FC<{
  tone?: BadgeTone; icon?: React.ReactNode; title?: React.ReactNode; actions?: React.ReactNode; className?: string; children: React.ReactNode;
}> = ({ tone = 'neutral', icon, title, actions, className = '', children }) => (
  <div className={`rounded-xl border px-3.5 py-3 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 ${BANNER_TONES[tone]} ${className}`}>
    <div className="flex items-start gap-2.5 min-w-0">
      {icon && <span className="shrink-0 mt-0.5">{icon}</span>}
      <div className="min-w-0 space-y-0.5">{title && <div className="font-semibold">{title}</div>}<div className="leading-relaxed opacity-90">{children}</div></div>
    </div>
    {actions && <div className="flex items-center gap-2 shrink-0 flex-wrap">{actions}</div>}
  </div>
);

export const ErrorRetryBanner: React.FC<{ error: string; onRetry?: () => void; label?: string; className?: string }> = ({
  error, onRetry, label = '加载失败', className = '',
}) => (
  <InfoBanner tone="danger" className={className}
    actions={onRetry && <Button size="xs" variant="secondary" icon={<RefreshCw className="w-3 h-3" />} onClick={onRetry}>立即重试</Button>}>
    {label}：{error}
  </InfoBanner>
);

export const StatTile: React.FC<{
  label: React.ReactNode; value: React.ReactNode; sub?: React.ReactNode; icon?: React.ReactNode; toneClass?: string; onClick?: () => void; className?: string;
}> = ({ label, value, sub, icon, toneClass = 'text-white', onClick, className = '' }) => {
  const Tag = onClick ? 'button' : 'div';
  return (
    <Tag {...(onClick ? { type: 'button' as const, onClick } : {})}
      className={`text-left rounded-xl bg-slate-950/60 border border-slate-800/80 px-3.5 py-2.5 ${onClick ? 'hover:border-emerald-500/35 hover:bg-slate-900/70 transition-colors cursor-pointer' : ''} ${className}`}>
      <div className="flex items-center justify-between gap-1.5 text-[11px] text-slate-400"><span className="truncate">{label}</span>{icon}</div>
      <div className={`mt-1 text-base sm:text-lg font-bold tnum truncate ${toneClass}`}>{value}</div>
      {sub && <div className="mt-0.5 text-[11px] text-slate-500 truncate">{sub}</div>}
    </Tag>
  );
};

export interface OptionCardItem<T extends string | boolean> {
  key: T; title: React.ReactNode; tag?: React.ReactNode; desc?: React.ReactNode; footer?: React.ReactNode; icon?: React.ReactNode; disabled?: boolean;
}

export function OptionCardGrid<T extends string | boolean>({
  options, selectedKey, savedKey = null, disabled = false, cols = 3, onSelect, className = '',
}: {
  options: OptionCardItem<T>[]; selectedKey: T | null; savedKey?: T | null; disabled?: boolean;
  cols?: 2 | 3 | 4; onSelect: (key: T) => void; className?: string;
}) {
  const colCls = cols === 2 ? 'grid-cols-1 md:grid-cols-2' : cols === 4 ? 'grid-cols-2 lg:grid-cols-4' : 'grid-cols-1 md:grid-cols-3';
  return (
    <div className={`grid ${colCls} gap-3 ${className}`}>
      {options.map((opt) => {
        const isDisabled = disabled || Boolean(opt.disabled) || selectedKey === null;
        const selected = selectedKey !== null && selectedKey === opt.key;
        const isSaved = savedKey !== null && savedKey === opt.key;
        return (
          <button key={String(opt.key)} type="button" disabled={isDisabled} onClick={() => onSelect(opt.key)}
            style={selected ? { backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' } : undefined}
            className={`p-3.5 rounded-xl border text-left transition-all flex flex-col justify-between gap-2 ${
              isDisabled ? 'opacity-45 cursor-not-allowed bg-surface2 border-subtle' : selected ? 'cursor-pointer' : 'bg-surface2 border-subtle hover:border-strong cursor-pointer'
            }`}>
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                  {opt.icon}
                  <span className="text-xs sm:text-sm font-semibold text-primary">{opt.title}</span>
                  {isSaved && (
                    <span className={`text-[10px] px-1.5 py-0.5 rounded border ${selected ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35' : 'bg-emerald-500/10 text-emerald-400/80 border-emerald-500/25'}`}>
                      {selected ? '✓ 当前生效' : '当前生效'}
                    </span>
                  )}
                  {selected && !isSaved && savedKey !== null && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35">待保存</span>
                  )}
                </div>
                {opt.tag && <span className="text-[10px] px-1.5 py-0.5 rounded bg-surface1 text-secondary border border-subtle shrink-0">{opt.tag}</span>}
              </div>
              {opt.desc && <p className="text-[11px] sm:text-xs text-secondary mt-1.5 leading-relaxed">{opt.desc}</p>}
            </div>
            {opt.footer && <div className="text-[11px] font-mono text-secondary/90 px-2 py-1 rounded-lg bg-surface1/70 border border-subtle/60 truncate">{opt.footer}</div>}
          </button>
        );
      })}
    </div>
  );
}

export const SaveFooterBar: React.FC<{
  statusNode: React.ReactNode; hasChanges: boolean; saving?: boolean; disabled?: boolean; title?: string;
  saveLabel: string; resetLabel?: string; onReset?: () => void; onSave: () => void;
}> = ({ statusNode, hasChanges, saving = false, disabled = false, title, saveLabel, resetLabel = '撤销更改', onReset, onSave }) => (
  <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-subtle">
    <div className="text-[11px] text-muted">{statusNode}</div>
    <div className="flex items-center gap-2 flex-wrap">
      {hasChanges && !saving && onReset && (
        <Button variant="ghost" size="sm" disabled={disabled} icon={<RotateCcw className="w-3.5 h-3.5" />} onClick={onReset}>{resetLabel}</Button>
      )}
      <Button variant={hasChanges ? 'primary' : 'secondary'} loading={saving} disabled={disabled || !hasChanges} title={title}
        icon={hasChanges ? <Save className="w-3.5 h-3.5" /> : <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />} onClick={onSave}>
        {saveLabel}
      </Button>
    </div>
  </div>
);

export const CollapsibleBox: React.FC<{
  title: React.ReactNode; badge?: React.ReactNode; defaultOpen?: boolean; open?: boolean; onToggle?: () => void;
  className?: string; children: React.ReactNode;
}> = ({ title, badge, defaultOpen = false, open: controlledOpen, onToggle, className = '', children }) => {
  const [innerOpen, setInnerOpen] = useState(defaultOpen);
  const open = controlledOpen ?? innerOpen;
  const toggle = onToggle ?? (() => setInnerOpen((v) => !v));
  return (
    <div className={`rounded-xl border border-subtle bg-surface2/50 overflow-hidden ${className}`}>
      <button type="button" onClick={toggle}
        className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left text-xs font-medium text-primary hover:bg-surface2 transition-colors cursor-pointer">
        <div className="flex items-center gap-2 flex-wrap min-w-0">{title}{badge}</div>
        {open ? <ChevronDown className="w-4 h-4 text-secondary shrink-0" /> : <ChevronRight className="w-4 h-4 text-secondary shrink-0" />}
      </button>
      {open && <div className="px-3.5 pb-3.5 pt-2 border-t border-subtle/70">{children}</div>}
    </div>
  );
};

export const CopyButton: React.FC<{
  text: string; label?: string; copiedLabel?: string; toastMsg?: string; size?: ButtonSize; variant?: ButtonVariant;
  disabled?: boolean; copyFn?: (t: string) => Promise<void>; className?: string;
}> = ({ text, label = '复制', copiedLabel = '已复制', toastMsg = '已复制到剪贴板', size = 'xs', variant = 'secondary', disabled, copyFn, className }) => {
  const { success, error } = useToast();
  const [copied, setCopied] = useState(false);
  const handleCopy = async () => {
    try {
      if (copyFn) await copyFn(text);
      else await navigator.clipboard.writeText(text);
      setCopied(true);
      success(toastMsg);
      window.setTimeout(() => setCopied(false), 2000);
    } catch { error('复制失败，请手动选中复制'); }
  };
  return (
    <Button type="button" size={size} variant={variant} disabled={disabled || !text} className={className}
      icon={copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />} onClick={() => void handleCopy()}>
      {copied ? copiedLabel : label}
    </Button>
  );
};

export interface ActionModalProps {
  open: boolean; onClose: () => void; title: React.ReactNode; subtitle?: React.ReactNode;
  icon?: React.ReactNode; maxWidthClass?: string; footer?: React.ReactNode; onSubmit?: (e: React.FormEvent) => void; children: React.ReactNode;
}

export const ActionModal: React.FC<ActionModalProps> = ({
  open, onClose, title, subtitle, icon, maxWidthClass = 'max-w-lg', footer, onSubmit, children,
}) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  const Wrapper = onSubmit ? 'form' : 'div';
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-end sm:items-center justify-center modal-safe bg-slate-950/80 backdrop-blur-md animate-sc-in"
      onClick={onClose} role="dialog" aria-modal="true">
      <Wrapper {...(onSubmit ? { onSubmit } : {})} onClick={(e: React.MouseEvent) => e.stopPropagation()}
        className={`w-full ${maxWidthClass} max-h-[92dvh] bg-slate-900 border border-slate-800 rounded-t-3xl sm:rounded-2xl shadow-2xl flex flex-col overflow-hidden`}>
        <div className="flex items-start justify-between gap-3 px-5 py-4 border-b border-slate-800/80 shrink-0">
          <div className="flex items-start gap-2.5 min-w-0">
            {icon && <span className="mt-0.5 shrink-0">{icon}</span>}
            <div className="min-w-0"><h3 className="text-sm sm:text-base font-semibold text-white">{title}</h3>{subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}</div>
          </div>
          <button type="button" onClick={onClose} aria-label="关闭弹窗" className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/70 transition-colors shrink-0">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto space-y-4 flex-1 min-h-0">{children}</div>
        {footer && <div className="px-5 py-3.5 border-t border-slate-800/80 bg-slate-950/70 flex items-center justify-end gap-2.5 shrink-0">{footer}</div>}
      </Wrapper>
    </div>,
    document.body,
  );
};
