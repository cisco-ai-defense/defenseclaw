'use client';

import type { ReactNode } from 'react';

// The one tooltip every visual uses (design system 6, "Tooltip"): a raised
// surface, a 1px rule and the pop shadow, positioned inside a relatively
// positioned container. The same content shows on hover and on keyboard
// focus, and it is never the only way to read something: the drawing and
// its text version say it too.
export interface VizTooltipProps {
  open: boolean;
  // Anchor box, relative to the container (px).
  anchor: { left: number; top: number; width: number; height: number } | null;
  containerWidth: number;
  kicker?: string;
  title: string;
  children?: ReactNode;
  id?: string;
}

export function VizTooltip({ open, anchor, containerWidth, kicker, title, children, id }: VizTooltipProps) {
  if (!open || !anchor) return null;
  const width = Math.min(300, Math.max(200, containerWidth - 24));
  const centerX = anchor.left + anchor.width / 2;
  const left = Math.max(8, Math.min(centerX - width / 2, containerWidth - width - 8));
  // Above the node when there is room, otherwise below it.
  const above = anchor.top > 150;
  const style = above
    ? { left, width, top: anchor.top - 10, transform: 'translateY(-100%)' }
    : { left, width, top: anchor.top + anchor.height + 10 };
  return (
    <div id={id} role="tooltip" className="viz-tooltip" data-side={above ? 'top' : 'bottom'} style={style}>
      {kicker && <p className="viz-tooltip-kicker">{kicker}</p>}
      <p className="viz-tooltip-title">{title}</p>
      {children}
    </div>
  );
}
