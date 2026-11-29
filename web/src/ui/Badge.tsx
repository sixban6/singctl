import React from 'react';

export type BadgeTone = 'ok' | 'warn' | 'danger' | 'accent' | 'neutral';
export interface BadgeProps { tone?: BadgeTone; dot?: boolean; pulse?: boolean; children: React.ReactNode; className?: string; title?: string; }

const toneStyle = (color: string, soft: string): React.CSSProperties => ({
  backgroundColor: soft, color, borderColor: `color-mix(in srgb, ${color} 25%, transparent)`,
});

const TONE_STYLES: Record<BadgeTone, React.CSSProperties> = {
  ok: toneStyle('var(--status-ok)', 'var(--status-ok-soft)'),
  warn: toneStyle('var(--status-warn)', 'var(--status-warn-soft)'),
  danger: toneStyle('var(--status-danger)', 'var(--status-danger-soft)'),
  accent: toneStyle('var(--accent)', 'var(--accent-soft)'),
  neutral: { backgroundColor: 'var(--bg-surface-2)', color: 'var(--text-secondary)', borderColor: 'var(--border-subtle)' },
};

const DOT_COLORS: Record<BadgeTone, string> = {
  ok: 'var(--status-ok)', warn: 'var(--status-warn)', danger: 'var(--status-danger)', accent: 'var(--accent)', neutral: 'var(--text-muted)',
};

export const StatusDot: React.FC<{ tone?: BadgeTone; pulse?: boolean; className?: string }> = ({ tone = 'neutral', pulse = false, className = '' }) => (
  <span className={`relative inline-flex h-2 w-2 shrink-0 ${className}`}>
    {pulse && <span className="animate-ping absolute inline-flex h-full w-full rounded-full opacity-60" style={{ backgroundColor: DOT_COLORS[tone] }} />}
    <span className="relative inline-flex rounded-full h-2 w-2" style={{ backgroundColor: DOT_COLORS[tone] }} />
  </span>
);

export const Badge: React.FC<BadgeProps> = ({ tone = 'neutral', dot = false, pulse = false, children, className = '', title }) => (
  <span title={title} style={TONE_STYLES[tone]}
    className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium border whitespace-nowrap tnum ${className}`}>
    {dot && <StatusDot tone={tone} pulse={pulse} />}
    {children}
  </span>
);
