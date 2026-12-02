'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import s from './scene.module.css';
import type { SceneStep } from './types';

// The bar under a scene: play or pause, and the story's steps. The server
// renders the steps as a list, so the story reads without script and
// under reduced motion. With motion allowed, the current step follows the
// packets; selecting a step stops the scene on it.
//
// The packets are SVG animations, so pausing is the document timeline's
// own pauseAnimations(). The scene runs only while it is in view, the
// reader has not paused it, and no pointer or keyboard focus is on it.

function svgsOf(root: HTMLElement | null): SVGSVGElement[] {
  const figure = root?.closest('figure');
  if (!figure) return [];
  return Array.from(figure.querySelectorAll<SVGSVGElement>('svg[data-scene]'));
}

function visibleSvg(svgs: SVGSVGElement[]): SVGSVGElement | undefined {
  return svgs.find((svg) => svg.getBoundingClientRect().width > 0) ?? svgs[0];
}

export function SceneControls({ id, loop, steps, stacked = false }: { id: string; loop: number; steps: SceneStep[]; stacked?: boolean }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [motion, setMotion] = useState(false);
  const [paused, setPaused] = useState(false);
  const [held, setHeld] = useState(false);
  const [inView, setInView] = useState(false);
  // The current step, and how far into it the scene was when it began
  // (so the step's meter starts at the right place).
  const [phase, setPhase] = useState({ index: 0, offset: 0, n: 0 });
  const last = useRef(-1);
  const started = useRef(false);
  const current = phase.index;

  useEffect(() => {
    const query = window.matchMedia('(prefers-reduced-motion: reduce)');
    const apply = () => setMotion(!query.matches);
    apply();
    query.addEventListener('change', apply);
    return () => query.removeEventListener('change', apply);
  }, []);

  // In view, and hover or focus on the drawing.
  useEffect(() => {
    const figure = ref.current?.closest('figure');
    if (!figure) return;
    const canvas = figure.querySelector<HTMLElement>('.diagram-canvas');
    const io = new IntersectionObserver((entries) => setInView(entries.some((e) => e.isIntersecting)), { threshold: 0.2 });
    io.observe(figure);
    const hold = () => setHeld(true);
    const release = () => setHeld(false);
    const focusOut = (e: FocusEvent) => {
      if (!canvas?.contains(e.relatedTarget as Node | null)) setHeld(false);
    };
    canvas?.addEventListener('pointerenter', hold);
    canvas?.addEventListener('pointerleave', release);
    canvas?.addEventListener('focusin', hold);
    canvas?.addEventListener('focusout', focusOut);
    return () => {
      io.disconnect();
      canvas?.removeEventListener('pointerenter', hold);
      canvas?.removeEventListener('pointerleave', release);
      canvas?.removeEventListener('focusin', hold);
      canvas?.removeEventListener('focusout', focusOut);
    };
  }, []);

  const running = motion && inView && !paused && !held;

  useEffect(() => {
    const svgs = svgsOf(ref.current);
    if (running && !started.current) {
      // The first time the scene is seen, the story starts at step one.
      started.current = true;
      svgs.forEach((svg) => svg.setCurrentTime(0));
    }
    svgs.forEach((svg) => (running ? svg.unpauseAnimations() : svg.pauseAnimations()));
  }, [running]);

  // Follow the packets.
  useEffect(() => {
    if (!motion) return;
    const tick = () => {
      const svg = visibleSvg(svgsOf(ref.current));
      if (!svg) return;
      const t = svg.getCurrentTime() % loop;
      let index = 0;
      steps.forEach((step, i) => {
        if (t >= step.at) index = i;
      });
      if (index !== last.current) {
        last.current = index;
        setPhase((p) => ({ index, offset: Math.max(0, t - steps[index].at), n: p.n + 1 }));
      }
    };
    tick();
    const timer = window.setInterval(tick, 200);
    return () => window.clearInterval(timer);
  }, [motion, loop, steps]);

  const select = useCallback(
    (i: number) => {
      const step = steps[i];
      const frame = step.frame ?? step.at + 1;
      last.current = i;
      setPhase((p) => ({ index: i, offset: frame - step.at, n: p.n + 1 }));
      if (!motion) return;
      svgsOf(ref.current).forEach((svg) => {
        const base = Math.floor(svg.getCurrentTime() / loop) * loop;
        svg.setCurrentTime(base + frame);
        svg.pauseAnimations();
      });
      started.current = true;
      setPaused(true);
    },
    [motion, loop, steps],
  );

  const step = steps[current];
  const span = (i: number) => (i + 1 < steps.length ? steps[i + 1].at : loop) - steps[i].at;

  return (
    <div ref={ref} className={s.bar} data-motion={motion ? 'on' : 'off'} data-running={running ? 'true' : 'false'} data-stacked={stacked ? 'true' : undefined}>
      {motion && (
        <button
          type="button"
          className={s.play}
          aria-pressed={paused}
          aria-controls={`${id}-steps`}
          onClick={() => setPaused((p) => !p)}
        >
          {paused ? (
            <svg aria-hidden width="12" height="12" viewBox="0 0 12 12">
              <path d="M3 1.8v8.4L10.2 6z" fill="currentColor" />
            </svg>
          ) : (
            <svg aria-hidden width="12" height="12" viewBox="0 0 12 12">
              <rect x="2.2" y="1.8" width="2.6" height="8.4" rx="0.6" fill="currentColor" />
              <rect x="7.2" y="1.8" width="2.6" height="8.4" rx="0.6" fill="currentColor" />
            </svg>
          )}
          {paused ? 'Play' : 'Pause'}
        </button>
      )}
      <ol id={`${id}-steps`} className={s.steps} aria-label="Steps">
        {steps.map((st, i) => (
          <li key={i} className={s.stepItem}>
            <button
              type="button"
              className={s.step}
              aria-current={i === current ? 'step' : undefined}
              onClick={() => select(i)}
            >
              <span className={s.stepMeter} aria-hidden>
                {i === current && motion && (
                  <span
                    key={phase.n}
                    className={s.stepFill}
                    style={{
                      animationDuration: `${span(i)}s`,
                      animationDelay: `${-phase.offset}s`,
                      animationPlayState: running ? 'running' : 'paused',
                    }}
                  />
                )}
              </span>
              <span className={s.stepNum}>{i + 1}</span>
              <span className={s.stepTitle}>{st.title}</span>
            </button>
          </li>
        ))}
      </ol>
      <p className={s.now}>
        <span className={s.nowTitle}>
          {current + 1}. {step.title}.{' '}
        </span>
        {step.detail}
      </p>
    </div>
  );
}
