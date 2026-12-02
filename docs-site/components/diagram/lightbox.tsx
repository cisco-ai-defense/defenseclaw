'use client';

import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { VizTooltip } from '../visual/tooltip';
import type { GraphNodeInfo, ZoomHandle } from '../visual/interactions';

interface DiagramLightboxProps {
  caption?: string;
  // Natural pixel size of the underlying SVG.
  naturalWidth: number;
  naturalHeight: number;
  // The diagram's `aria-label` text. Reused as the modal heading.
  ariaLabel: string;
  // The SSR-rendered SVG. Rendered once for the inline figure and again
  // inside the modal when it is open.
  children: ReactNode;
  // Marks the figure with `data-oversize="true"` so the build-time width
  // gate (scripts/check-diagram-widths.ts) skips its >1168px check.
  oversize?: boolean;
  // Phone behaviour below 640px: 'stack' swaps the drawing for
  // `mobileFallback` inline, 'scroll' pans the drawing sideways under a
  // hint, 'scale' shrinks it. The expanded view always shows the drawing.
  mobile?: 'stack' | 'scale' | 'scroll';
  // Inline-only phone render (Flow list, Sequence timeline, or the
  // portrait drawing of an architecture diagram).
  mobileFallback?: ReactNode;
  // The key under the drawing, server-rendered.
  legend?: ReactNode;
  // A text version of the drawing (a <details> outline), after the caption.
  textAlternative?: ReactNode;
  // Controls that act on the inline drawing (a scene's step bar),
  // rendered right under it.
  controls?: ReactNode;
  className?: string;
}

interface TipState {
  where: 'inline' | 'modal';
  info: GraphNodeInfo;
  anchor: { left: number; top: number; width: number; height: number };
  containerWidth: number;
}

function tipState(where: TipState['where'], info: GraphNodeInfo | null, container: HTMLElement | null): TipState | null {
  if (!info || !container) return null;
  const c = container.getBoundingClientRect();
  const r = info.rect;
  return {
    where,
    info,
    anchor: { left: r.left - c.left, top: r.top - c.top, width: r.width, height: r.height },
    containerWidth: c.width,
  };
}

type Interactions = typeof import('../visual/interactions');

// A caption is plain text, so a browser may break a flag such as
// --no-promote at its hyphens. Keep each flag on one line.
function keepFlagsWhole(caption: string): ReactNode {
  const parts = caption.split(/(--[a-z0-9][a-z0-9-]*)/g);
  if (parts.length === 1) return caption;
  return parts.map((part, i) =>
    i % 2 === 1 ? (
      <span key={i} className="diagram-nowrap">
        {part}
      </span>
    ) : (
      part
    ),
  );
}

// Client wrapper around every diagram. The server renders the finished
// drawing; this adds behaviour only, so nothing shifts and a reader
// without JavaScript still gets the whole picture.
//
//  - Entrance: `data-animate="entered"` once, when the figure first comes
//    into view (CSS keyframes are scoped to it); edges then draw in with
//    d3. A figure already on screen at load is not animated.
//  - `data-inview` follows visibility and `data-motion="on"` is set only
//    when the reader allows motion, so the live path flows only in view.
//  - d3 (components/visual/interactions) loads when the figure is near the
//    viewport: hover or focus a node to light its paths and see its role;
//    arrow keys move between nodes; Enter or a click opens the drawing
//    full size, with pan and zoom.
export function DiagramLightbox({
  caption,
  naturalWidth,
  naturalHeight,
  ariaLabel,
  children,
  oversize,
  mobile = 'scale',
  mobileFallback,
  legend,
  textAlternative,
  controls,
  className,
}: DiagramLightboxProps) {
  const mobileMode = mobile === 'stack' && !mobileFallback ? 'scale' : mobile;
  const [open, setOpen] = useState(false);
  const [hydrated, setHydrated] = useState(false);
  const [motionOk, setMotionOk] = useState(false);
  const [tip, setTip] = useState<TipState | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const surfaceRef = useRef<HTMLDivElement | null>(null);
  const figureRef = useRef<HTMLElement | null>(null);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const modalSurfaceRef = useRef<HTMLDivElement | null>(null);
  const zoomRef = useRef<ZoomHandle | null>(null);
  const libRef = useRef<Interactions | null>(null);
  const titleId = useId();
  const captionId = useId();
  const tipId = useId();

  useEffect(() => {
    setHydrated(true);
  }, []);

  const handleClose = useCallback(() => {
    setOpen(false);
    setTip(null);
    requestAnimationFrame(() => {
      triggerRef.current?.focus();
    });
  }, []);

  // Reduced motion is read live: turning it on mid-visit stops the flow.
  useEffect(() => {
    const el = figureRef.current;
    if (!el) return;
    const query = window.matchMedia('(prefers-reduced-motion: reduce)');
    const apply = () => {
      const ok = !query.matches;
      setMotionOk(ok);
      if (ok) el.dataset.motion = 'on';
      else delete el.dataset.motion;
    };
    apply();
    query.addEventListener('change', apply);
    return () => query.removeEventListener('change', apply);
  }, []);

  // Entrance once; visibility for as long as the figure is mounted; d3
  // behaviour when the figure comes within 300px of the viewport.
  useEffect(() => {
    const el = figureRef.current;
    const canvas = canvasRef.current;
    if (!el || !canvas) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const box = el.getBoundingClientRect();
    const visibleAtLoad = box.top < window.innerHeight && box.bottom > 0;
    if (reduce || visibleAtLoad) el.dataset.animate = 'static';
    let cleanups: (() => void)[] = [];
    let cancelled = false;
    let drew = false;

    const graphs = () => Array.from(canvas.querySelectorAll<SVGSVGElement>('svg[data-viz-graph]'));
    // Packets on a Flow or Sequence are SVG animations: they run only in
    // view and stop while the pointer or focus is on the drawing. A scene
    // (components/scene) runs its own controls.
    let visible = false;
    let held = false;
    const sync = () =>
      graphs()
        .filter((svg) => !svg.hasAttribute('data-scene'))
        .forEach((svg) => (visible && !held ? svg.unpauseAnimations() : svg.pauseAnimations()));
    const setFlowing = (on: boolean) => {
      visible = on;
      sync();
    };
    const hold = () => {
      held = true;
      sync();
    };
    const release = () => {
      held = false;
      sync();
    };
    canvas.addEventListener('pointerenter', hold);
    canvas.addEventListener('pointerleave', release);
    canvas.addEventListener('focusin', hold);
    canvas.addEventListener('focusout', release);
    sync();

    const enhance = (lib: Interactions) => {
      cleanups = graphs().map((svg) =>
        lib.enhanceGraph(svg, {
          onNode: (info) => setTip(tipState('inline', info, figureRef.current)),
          onActivate: () => setOpen(true),
        }),
      );
    };

    const near = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        near.disconnect();
        import('../visual/interactions').then((lib) => {
          if (cancelled) return;
          libRef.current = lib;
          enhance(lib);
          if (el.dataset.animate === 'entered' && !drew && !reduce) {
            drew = true;
            graphs().forEach((svg) => lib.drawIn(svg));
          }
        });
      },
      { rootMargin: '300px 0px 300px 0px' },
    );
    near.observe(el);

    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            if (el.dataset.animate !== 'static' && el.dataset.animate !== 'entered') {
              el.dataset.animate = 'entered';
              if (libRef.current && !drew && !reduce) {
                drew = true;
                graphs().forEach((svg) => libRef.current?.drawIn(svg));
              }
            }
            el.dataset.inview = 'true';
            setFlowing(true);
          } else {
            el.dataset.inview = 'false';
            setFlowing(false);
          }
        }
      },
      { rootMargin: '0px 0px -10% 0px', threshold: 0.15 },
    );
    io.observe(el);
    return () => {
      cancelled = true;
      near.disconnect();
      io.disconnect();
      canvas.removeEventListener('pointerenter', hold);
      canvas.removeEventListener('pointerleave', release);
      canvas.removeEventListener('focusin', hold);
      canvas.removeEventListener('focusout', release);
      cleanups.forEach((fn) => fn());
    };
  }, []);

  // Esc closes the modal; focus returns to the trigger.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleClose();
      }
      if (e.key === '+' || e.key === '=') zoomRef.current?.zoomBy(1.4);
      if (e.key === '-') zoomRef.current?.zoomBy(1 / 1.4);
      if (e.key === '0') zoomRef.current?.reset();
    };
    document.addEventListener('keydown', onKey);
    const t = setTimeout(() => {
      closeRef.current?.focus();
    }, 0);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      clearTimeout(t);
      document.body.style.overflow = previousOverflow;
    };
  }, [handleClose, open]);

  // Pan, zoom and highlight in the expanded view.
  useEffect(() => {
    if (!open) return;
    let cleanup: (() => void) | undefined;
    let cancelled = false;
    import('../visual/interactions').then((lib) => {
      const svg = modalSurfaceRef.current?.querySelector<SVGSVGElement>('svg[data-viz-graph]');
      if (cancelled || !svg) return;
      zoomRef.current = lib.attachZoom(svg, { min: 0.6, max: 5 });
      const off = lib.enhanceGraph(svg, { onNode: (info) => setTip(tipState('modal', info, modalSurfaceRef.current)) });
      cleanup = () => {
        off();
        zoomRef.current?.destroy();
        zoomRef.current = null;
      };
    });
    return () => {
      cancelled = true;
      cleanup?.();
    };
  }, [open]);

  const handleSurfaceClick = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      if (e.target === surfaceRef.current) handleClose();
    },
    [handleClose],
  );

  // A click on the drawing opens it full size (not on the phone list).
  const handleCanvasClick = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    const target = e.target as Element;
    if (!target.closest('svg[data-viz-graph]')) return;
    if (window.getSelection()?.toString()) return;
    setOpen(true);
  }, []);

  const tipFor = (where: TipState['where']) => {
    if (!tip || tip.where !== where) return null;
    const outgoing = tip.info.outgoing.slice(0, 4);
    const incoming = tip.info.incoming.slice(0, 3);
    return (
      <VizTooltip
        id={tipId}
        open
        anchor={tip.anchor}
        containerWidth={tip.containerWidth}
        kicker={tip.info.kindLabel}
        title={tip.info.title}
      >
        {tip.info.detail && <p className="viz-tooltip-detail">{tip.info.detail}</p>}
        {tip.info.note && <p className="viz-tooltip-note">{tip.info.note}</p>}
        {(outgoing.length > 0 || incoming.length > 0) && (
          <ul className="viz-tooltip-links">
            {incoming.map((l, i) => (
              <li key={`i${i}`}>
                <span aria-hidden>←</span> {l.from}
                {l.label ? <span className="viz-tooltip-verb"> · {l.label}</span> : null}
              </li>
            ))}
            {outgoing.map((l, i) => (
              <li key={`o${i}`}>
                <span aria-hidden>→</span> {l.to}
                {l.label ? <span className="viz-tooltip-verb"> · {l.label}</span> : null}
              </li>
            ))}
          </ul>
        )}
      </VizTooltip>
    );
  };

  return (
    <figure
      ref={figureRef}
      className={`diagram-figure my-8 not-prose relative group${className ? ` ${className}` : ''}`}
      data-oversize={oversize ? 'true' : undefined}
      data-natural-width={naturalWidth}
      data-natural-height={naturalHeight}
      data-mobile={mobileMode}
    >
      {mobileMode === 'scroll' && (
        <p className="diagram-scroll-hint" aria-hidden>
          Scroll sideways to see the whole diagram, or open it full size.
        </p>
      )}
      <div ref={canvasRef} className="diagram-canvas overflow-x-auto" data-mobile={mobileMode} onClick={handleCanvasClick}>
        {children}
        {mobileMode === 'stack' && mobileFallback}
      </div>

      {controls}

      {hydrated && (
        <button
          ref={triggerRef}
          type="button"
          onClick={() => setOpen(true)}
          aria-label={`Open at full size: ${ariaLabel}`}
          className="diagram-expand absolute right-3 top-3 inline-flex items-center justify-center p-2 transition focus:outline-2 focus:outline-(--brand-cisco) sm:opacity-0 sm:focus:opacity-100 sm:group-hover:opacity-100"
        >
          <svg aria-hidden width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M15 3h6v6" />
            <path d="M9 21H3v-6" />
            <path d="m21 3-7 7" />
            <path d="m3 21 7-7" />
          </svg>
        </button>
      )}

      {tipFor('inline')}

      {legend}

      {caption && (
        <figcaption id={captionId} className="diagram-caption">
          {keepFlagsWhole(caption)}
        </figcaption>
      )}

      {textAlternative}

      {open && (
        <div
          ref={surfaceRef}
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          aria-describedby={caption ? captionId : undefined}
          onClick={handleSurfaceClick}
          className="fixed inset-0 z-50 flex items-stretch justify-stretch bg-black/75 p-4 sm:p-8"
        >
          <div
            data-animate="entered"
            data-inview="true"
            data-motion={motionOk ? 'on' : undefined}
            className="diagram-modal-panel relative flex h-full w-full flex-col border bg-fd-background shadow-2xl"
          >
            <div className="flex items-center justify-between gap-4 border-b border-fd-border px-4 py-3">
              <h2 id={titleId} className="truncate text-sm font-semibold text-fd-foreground">
                {ariaLabel}
              </h2>
              <div className="flex shrink-0 items-center gap-1.5">
                <button type="button" className="diagram-zoom-btn" aria-label="Zoom in" onClick={() => zoomRef.current?.zoomBy(1.4)}>
                  +
                </button>
                <button type="button" className="diagram-zoom-btn" aria-label="Zoom out" onClick={() => zoomRef.current?.zoomBy(1 / 1.4)}>
                  −
                </button>
                <button type="button" className="diagram-zoom-btn" aria-label="Fit to the window" onClick={() => zoomRef.current?.reset()}>
                  Fit
                </button>
                <button
                  ref={closeRef}
                  type="button"
                  onClick={handleClose}
                  aria-label="Close diagram"
                  className="inline-flex shrink-0 items-center gap-1.5 border border-fd-border bg-fd-card px-2.5 py-1 text-xs font-medium text-fd-muted-foreground transition hover:border-(--brand-cisco) hover:text-fd-foreground"
                >
                  <span>Close</span>
                  <kbd className="border border-fd-border bg-fd-background px-1 font-mono text-[10px]">Esc</kbd>
                </button>
              </div>
            </div>
            <div ref={modalSurfaceRef} className="diagram-modal-surface relative min-h-0 flex-1 overflow-hidden p-3 sm:p-5">
              {children}
              {tipFor('modal')}
              <p className="diagram-zoom-hint">Scroll or pinch to zoom, drag to pan, double-click to fit.</p>
            </div>
            {caption && (
              <p className="border-t border-fd-border px-4 py-3 text-center text-xs text-fd-muted-foreground">{keepFlagsWhole(caption)}</p>
            )}
          </div>
        </div>
      )}
    </figure>
  );
}
