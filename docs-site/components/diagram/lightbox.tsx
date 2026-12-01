'use client';

import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react';

interface DiagramLightboxProps {
  caption?: string;
  // Natural pixel size of the underlying SVG. Used to layer a CSS rule
  // that scales the SVG down to fit narrow viewports while keeping crisp
  // rendering on wide ones — no JS, no hydration shift.
  naturalWidth: number;
  naturalHeight: number;
  // The diagram's `aria-label` text. Reused as the modal heading so
  // assistive tech announces the same context.
  ariaLabel: string;
  // The SSR-rendered SVG. Rendered once for the inline figure and again
  // inside the modal scroll surface when the modal is open.
  children: ReactNode;
  // Marks the figure with `data-oversize="true"` so the build-time width
  // gate (scripts/check-diagram-widths.ts) skips its >1168px check for
  // this diagram. Use only when no smaller layout works.
  oversize?: boolean;
  // Phone behaviour below 640px (see FlowMobile in flow.tsx): 'stack'
  // swaps the drawing for `mobileFallback` inline, 'scroll' pans the
  // drawing sideways under a hint, 'scale' shrinks it. The expanded view
  // always shows the drawing.
  mobile?: 'stack' | 'scale' | 'scroll';
  // Inline-only phone render (Flow list view, Sequence timeline, or the
  // portrait drawing of an architecture diagram). Never copied into the
  // expanded view.
  mobileFallback?: ReactNode;
  // The key under the drawing, server-rendered.
  legend?: ReactNode;
  // A text version of the drawing (a <details> list), shown after the
  // caption for readers who cannot see the drawing.
  textAlternative?: ReactNode;
  // Extra class on the figure, e.g. for an architecture diagram.
  className?: string;
}

// Thin, portal-free client wrapper around the SVG diagrams.
//
//  - Inline render: server-side, scales-to-width via the SVG's own
//    viewBox + max-width constraints. The figure itself does no scaling.
//
//  - Motion: `data-animate="entered"` is set once, the first time the
//    figure scrolls into view (entrance keyframes are scoped to it).
//    `data-inview` then follows visibility, and `data-motion="on"` is set
//    only when the reader has not asked for reduced motion, so the one
//    live path in a diagram flows only while it can be seen. Without JS,
//    or under reduced motion, every diagram is a still drawing.
//
//  - Expand button: rendered client-side after hydration. The modal
//    shows the same SVG at its natural size in an `overflow: auto`
//    surface. Esc closes; focus returns to the trigger.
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
  className,
}: DiagramLightboxProps) {
  const mobileMode = mobile === 'stack' && !mobileFallback ? 'scale' : mobile;
  const [open, setOpen] = useState(false);
  const [hydrated, setHydrated] = useState(false);
  const [motionOk, setMotionOk] = useState(false);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const surfaceRef = useRef<HTMLDivElement | null>(null);
  const figureRef = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const captionId = useId();

  useEffect(() => {
    setHydrated(true);
  }, []);

  const handleClose = useCallback(() => {
    setOpen(false);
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

  // Entrance once; visibility for as long as the figure is mounted.
  useEffect(() => {
    const el = figureRef.current;
    if (!el) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      el.dataset.animate = 'entered';
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            el.dataset.animate = 'entered';
            el.dataset.inview = 'true';
          } else {
            el.dataset.inview = 'false';
          }
        }
      },
      { rootMargin: '0px 0px -10% 0px', threshold: 0.15 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  // Esc-to-close + restore focus to the trigger when the modal closes.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleClose();
      }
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

  const handleSurfaceClick = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      if (e.target === surfaceRef.current) {
        handleClose();
      }
    },
    [handleClose],
  );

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
      <div className="diagram-canvas overflow-x-auto" data-mobile={mobileMode}>
        {children}
        {mobileMode === 'stack' && mobileFallback}
      </div>

      {hydrated && (
        <button
          ref={triggerRef}
          type="button"
          onClick={() => setOpen(true)}
          aria-label={`Open at full size: ${ariaLabel}`}
          className="diagram-expand absolute right-3 top-3 inline-flex items-center justify-center p-2 transition focus:outline-2 focus:outline-(--brand-cisco) sm:opacity-0 sm:focus:opacity-100 sm:group-hover:opacity-100"
        >
          <svg
            aria-hidden
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M15 3h6v6" />
            <path d="M9 21H3v-6" />
            <path d="m21 3-7 7" />
            <path d="m3 21 7-7" />
          </svg>
        </button>
      )}

      {legend}

      {caption && (
        <figcaption id={captionId} className="diagram-caption">
          {caption}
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
            <div
              className="diagram-modal-surface flex-1 overflow-auto p-4 sm:p-6"
              style={
                {
                  ['--diagram-w' as string]: `${naturalWidth}px`,
                  ['--diagram-h' as string]: `${naturalHeight}px`,
                } as React.CSSProperties
              }
            >
              <div className="mx-auto [&>svg]:w-(--diagram-w)! [&>svg]:h-(--diagram-h)! [&>svg]:max-w-none!">
                {children}
              </div>
            </div>
            {caption && (
              <p className="border-t border-fd-border px-4 py-3 text-center text-xs text-fd-muted-foreground">
                {caption}
              </p>
            )}
          </div>
        </div>
      )}
    </figure>
  );
}
