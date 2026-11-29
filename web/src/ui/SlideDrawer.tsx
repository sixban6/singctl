import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

export type DrawerSize = 'md' | 'lg' | 'xl';
const SIZE_MAX_WIDTH: Record<DrawerSize, string> = { md: 'max-w-[520px]', lg: 'max-w-[700px]', xl: 'max-w-[900px]' };

export interface SlideDrawerProps {
  open: boolean; onClose: () => void; title: React.ReactNode; subtitle?: React.ReactNode;
  size?: DrawerSize; headerExtra?: React.ReactNode; footer?: React.ReactNode; children: React.ReactNode;
}

export const SlideDrawer: React.FC<SlideDrawerProps> = ({ open, onClose, title, subtitle, size = 'md', headerExtra, footer, children }) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => { window.removeEventListener('keydown', onKey); document.body.style.overflow = prev; };
  }, [open, onClose]);

  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/75 backdrop-blur-sm animate-sc-in" onClick={onClose} role="dialog" aria-modal="true">
      <div className={`w-full max-w-full ${SIZE_MAX_WIDTH[size]} h-[100dvh] max-h-[100dvh] overflow-hidden bg-slate-900/95 backdrop-blur-xl sm:border-l border-slate-800 shadow-2xl flex flex-col`} onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header-safe border-b border-slate-800/80 shrink-0">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <div className="text-base font-semibold text-white min-w-0">{title}</div>
              {subtitle && <p className="text-xs text-slate-400 mt-0.5 break-all line-clamp-2 sm:line-clamp-none">{subtitle}</p>}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {headerExtra && <div className="hidden sm:flex items-center gap-2">{headerExtra}</div>}
              <button type="button" onClick={onClose} className="p-2 -mr-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/70 transition-colors cursor-pointer" aria-label="关闭抽屉"><X className="w-4 h-4" /></button>
            </div>
          </div>
          {headerExtra && <div className="sm:hidden mt-2.5 w-full min-w-0">{headerExtra}</div>}
        </div>
        <div className={`flex-1 min-h-0 overflow-y-auto overflow-x-hidden overscroll-contain drawer-body-safe space-y-4 ${footer ? '' : 'drawer-body-safe-end'}`}>{children}</div>
        {footer && <div className="drawer-footer-safe border-t border-slate-800/80 bg-slate-950/80 flex items-center justify-end gap-2.5 shrink-0"><div className="w-full min-w-0">{footer}</div></div>}
      </div>
    </div>,
    document.body,
  );
};
