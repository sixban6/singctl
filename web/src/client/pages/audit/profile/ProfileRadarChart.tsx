import React, { useMemo } from 'react';
import { AuditDeviceRadarScores } from '../../../types';

const AXES: { key: keyof AuditDeviceRadarScores; label: string }[] = [
  { key: 'focus', label: '专注力' },
  { key: 'techAi', label: '极客研发' },
  { key: 'global', label: '出海探索' },
  { key: 'social', label: '社交粘性' },
  { key: 'media', label: '影音娱乐' },
  { key: 'discipline', label: '作息自律' },
];

export const ProfileRadarChart: React.FC<{ radar: AuditDeviceRadarScores }> = ({ radar }) => {
  const cx = 110;
  const cy = 98;
  const maxR = 64;

  const { rings, dataPolygon, points } = useMemo(() => {
    const angleFor = (idx: number) => -Math.PI / 2 + (idx * 2 * Math.PI) / AXES.length;
    const ringsOut = [0.33, 0.66, 1].map((scale) =>
      AXES.map((_, i) => {
        const a = angleFor(i);
        return `${(cx + Math.cos(a) * maxR * scale).toFixed(1)},${(cy + Math.sin(a) * maxR * scale).toFixed(1)}`;
      }).join(' '),
    );
    const pts = AXES.map((ax, i) => {
      const val = Math.max(0, Math.min(100, Number(radar?.[ax.key] || 0)));
      const r = (val / 100) * maxR;
      const a = angleFor(i);
      return {
        key: ax.key,
        label: ax.label,
        val,
        x: cx + Math.cos(a) * r,
        y: cy + Math.sin(a) * r,
        lx: cx + Math.cos(a) * (maxR + 18),
        ly: cy + Math.sin(a) * (maxR + 16),
        ax: cx + Math.cos(a) * maxR,
        ay: cy + Math.sin(a) * maxR,
      };
    });
    return {
      rings: ringsOut,
      dataPolygon: pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' '),
      points: pts,
    };
  }, [radar]);

  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 220 196" className="w-full max-w-[230px] h-auto select-none">
        {rings.map((pts, i) => (
          <polygon key={i} points={pts} fill="none" stroke="rgba(148,163,184,0.18)" strokeWidth="1" />
        ))}
        {points.map((p) => (
          <line key={p.key} x1={cx} y1={cy} x2={p.ax} y2={p.ay} stroke="rgba(148,163,184,0.16)" strokeWidth="1" />
        ))}
        <polygon points={dataPolygon} fill="rgba(56,189,248,0.22)" stroke="#38bdf8" strokeWidth="1.8" strokeLinejoin="round" />
        {points.map((p) => (
          <g key={p.key}>
            <circle cx={p.x} cy={p.y} r="3" fill="#38bdf8" stroke="#0f172a" strokeWidth="1">
              <title>{`${p.label}: ${p.val}/100`}</title>
            </circle>
            <text x={p.lx} y={p.ly} textAnchor="middle" dominantBaseline="central" className="fill-slate-300 text-[9px] font-medium">
              {p.label}
            </text>
          </g>
        ))}
      </svg>
      <div className="grid grid-cols-3 gap-x-3 gap-y-1 w-full text-[10.5px] pt-1">
        {points.map((p) => (
          <div key={p.key} className="flex items-center justify-between gap-1 text-muted">
            <span>{p.label}</span>
            <span className="font-mono tnum text-primary font-semibold">{p.val}</span>
          </div>
        ))}
      </div>
    </div>
  );
};
