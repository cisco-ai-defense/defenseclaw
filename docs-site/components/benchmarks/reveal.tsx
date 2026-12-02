'use client';

import { useEffect, useRef, type ComponentProps } from 'react';

/**
 * A <figure> whose chart marks enter once, when it first scrolls into view.
 *
 * The server renders the final state (data-animate="static"), so the chart
 * reads correctly without JavaScript and in screenshots. After hydration a
 * figure that is still below the fold switches to "pending" (marks hidden)
 * and to "entered" when 15% of it is visible (the shared first-view rule); the keyframes in
 * benchmarks.module.css run on "entered" only. A figure already on screen,
 * and every figure under reduced motion, stays static.
 */
export function RevealFigure(props: ComponentProps<'figure'>) {
  const ref = useRef<HTMLElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const box = el.getBoundingClientRect();
    if (box.top < window.innerHeight && box.bottom > 0) return;
    el.dataset.animate = 'pending';
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          el.dataset.animate = 'entered';
          io.disconnect();
        }
      },
      { threshold: 0.15 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  return <figure ref={ref} data-animate="static" {...props} />;
}
