'use client';

// Shared parts of the engine figures, built on the site's shared visual
// module (components/visual): the diagram figure frame, outcome chips,
// glyphs and the key row come from there; this file adds the header with a
// one-line takeaway, a segmented control, step controls with play and
// pause, severity and rule tags, and two small hooks. A change of the
// shared design lands in components/visual, not here.

import { useCallback, useEffect, useId, useRef, useState, type ReactNode, type RefObject } from 'react';
import { ChevronLeft, ChevronRight, Pause, Play, RotateCcw } from 'lucide-react';
import { DiagramLegend, Glyph, OutcomeChip, type LegendItem } from '@/components/visual';
import { ACTION_WORD, sevRank, type Action, type Severity } from './model';
import styles from './kit.module.css';

export { styles as kit };
export type { LegendItem };

export function cx(...names: Array<string | false | null | undefined>): string {
  return names.filter(Boolean).join(' ');
}

/** True when the reader asked for reduced motion. False during SSR. */
export function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const query = window.matchMedia('(prefers-reduced-motion: reduce)');
    const update = () => setReduced(query.matches);
    update();
    query.addEventListener('change', update);
    return () => query.removeEventListener('change', update);
  }, []);
  return reduced;
}

/** True while the element is near or on screen. */
export function useInView<T extends Element>(ref: RefObject<T | null>, rootMargin = '80px'): boolean {
  const [inView, setInView] = useState(false);
  useEffect(() => {
    const element = ref.current;
    if (!element || typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) setInView(entry.isIntersecting);
      },
      { rootMargin },
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref, rootMargin]);
  return inView;
}

/** The element's content width, measured after mount (fallback before). */
export function useWidth<T extends HTMLElement>(ref: RefObject<T | null>, fallback: number): number {
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const element = ref.current;
    if (!element || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const next = Math.round(entry.contentRect.width);
        if (next > 0) setWidth(next);
      }
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref]);
  return width;
}

export interface Stepper {
  index: number;
  count: number;
  playing: boolean;
  go: (index: number) => void;
  next: () => void;
  prev: () => void;
  restart: () => void;
  toggle: () => void;
  pause: () => void;
}

/**
 * Step state. Play stays off until the reader presses it, moves one step
 * per interval, stops at the last step, and pauses while the figure is off
 * screen. Under reduced motion it still steps, without animation.
 */
export function useStepper(count: number, active: boolean, intervalMs = 1800, initial = 0): Stepper {
  const [index, setIndex] = useState(initial);
  const [playing, setPlaying] = useState(false);
  const last = Math.max(count - 1, 0);
  const safe = Math.min(Math.max(index, 0), last);

  // Playing pauses while the figure is off screen and ends at the last
  // step; the state changes happen in the timer and the handlers, never in
  // the effect body.
  const running = playing && active && safe < last;
  useEffect(() => {
    if (!running) return;
    const timer = window.setTimeout(() => {
      setIndex((value) => Math.min(value + 1, last));
      if (safe + 1 >= last) setPlaying(false);
    }, intervalMs);
    return () => window.clearTimeout(timer);
  }, [running, safe, last, intervalMs]);

  const go = useCallback((value: number) => setIndex(Math.min(Math.max(value, 0), last)), [last]);
  const next = useCallback(() => setIndex((value) => Math.min(value + 1, last)), [last]);
  const prev = useCallback(() => setIndex((value) => Math.max(value - 1, 0)), []);
  const restart = useCallback(() => {
    setPlaying(false);
    setIndex(0);
  }, []);
  const toggle = useCallback(() => {
    if (running) {
      setPlaying(false);
      return;
    }
    if (safe >= last) setIndex(0);
    setPlaying(true);
  }, [running, safe, last]);
  const pause = useCallback(() => setPlaying(false), []);

  return { index: safe, count, playing: running, go, next, prev, restart, toggle, pause };
}

export function StepControls({ stepper, label }: { stepper: Stepper; label: string }) {
  const { index, count, playing } = stepper;
  const atEnd = index >= count - 1;
  return (
    <div className={styles.steps} role="group" aria-label={label}>
      <button
        type="button"
        className={styles.stepButton}
        onClick={() => {
          stepper.pause();
          stepper.prev();
        }}
        disabled={index === 0}
        aria-label="Previous step"
      >
        <ChevronLeft size={16} aria-hidden="true" />
      </button>
      <button
        type="button"
        className={styles.stepButton}
        data-primary="true"
        onClick={stepper.toggle}
        aria-label={playing ? 'Pause' : atEnd ? 'Play again from the first step' : 'Play the steps'}
      >
        {playing ? <Pause size={15} aria-hidden="true" /> : <Play size={15} aria-hidden="true" />}
        <span aria-hidden="true">{playing ? 'Pause' : 'Play'}</span>
      </button>
      <button
        type="button"
        className={styles.stepButton}
        onClick={() => {
          stepper.pause();
          stepper.next();
        }}
        disabled={atEnd}
        aria-label="Next step"
      >
        <ChevronRight size={16} aria-hidden="true" />
      </button>
      <button
        type="button"
        className={styles.stepButton}
        onClick={stepper.restart}
        disabled={index === 0 && !playing}
        aria-label="Back to the first step"
      >
        <RotateCcw size={14} aria-hidden="true" />
      </button>
      <span className={styles.stepCount}>
        Step {index + 1} of {count}
      </span>
    </div>
  );
}

export interface SegOption<T extends string> {
  value: T;
  label: ReactNode;
  /** Spoken name when the visible label is short. */
  ariaLabel?: string;
  mono?: boolean;
  disabled?: boolean;
}

export function Segmented<T extends string>({ label, configKey, options, value, onChange, wide }: {
  label: string;
  configKey?: string;
  options: readonly SegOption<T>[];
  value: T;
  onChange: (value: T) => void;
  /** Takes the full row in the two-column phone layout. */
  wide?: boolean;
}) {
  const id = useId();
  return (
    <div className={cx(styles.seg, wide && styles.segWide)}>
      <span className={styles.segLabel} id={id}>
        <span>{label}</span>
        {configKey ? <span className={styles.segKey}>{configKey}</span> : null}
      </span>
      <div className={styles.segGroup} role="group" aria-labelledby={id}>
        {options.map((option) => (
          <button
            key={option.value}
            type="button"
            className={cx(styles.segButton, option.mono && styles.segMono)}
            aria-pressed={option.value === value}
            aria-label={option.ariaLabel}
            disabled={option.disabled}
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

const ACTION_TONE = { allow: 'allow', alert: 'alert', confirm: 'ask', block: 'block' } as const;

/** An outcome chip: the shared chip for allow, alert, ask and block; log has its own. */
export function Outcome({ action, word }: { action: Action; word?: string }) {
  if (action === 'log') {
    return (
      <span className={styles.logChip}>
        <Glyph name="scrollText" size={12} strokeWidth={2.4} />
        <span>{word ?? 'log'}</span>
      </span>
    );
  }
  return <OutcomeChip outcome={{ word: word ?? ACTION_WORD[action].toLowerCase(), tone: ACTION_TONE[action] }} />;
}

/** Severity as four bars and the word. */
export function SeverityTag({ severity }: { severity: Severity }) {
  const rank = sevRank(severity);
  return (
    <span className={styles.sev}>
      <svg className={styles.sevBars} width="15" height="10" viewBox="0 0 15 10" aria-hidden="true" focusable="false">
        {[0, 1, 2, 3].map((bar) => (
          <rect key={bar} x={bar * 4} y={7 - bar * 2} width="3" height={3 + bar * 2} rx="0.5" data-on={bar <= rank ? 'true' : 'false'} />
        ))}
      </svg>
      <span>{severity}</span>
    </span>
  );
}

export function RuleTag({ id, family }: { id: string; family?: string }) {
  return (
    <span className={styles.rule}>
      <span className={styles.ruleId}>{id}</span>
      {family ? <span className={styles.ruleFamily}>{family}</span> : null}
    </span>
  );
}

export function KeyChip({ children }: { children: ReactNode }) {
  return <code className={styles.keyChip}>{children}</code>;
}

/**
 * The figure frame: the shared diagram figure with a header (title and a
 * one-line takeaway), optional controls, the drawing, the key, a live note
 * of what changed, the caption and a text version.
 */
export function EngineFigure({
  title,
  takeaway,
  controls,
  children,
  legend,
  live,
  caption,
  text,
  textLabel = 'Text version of this figure',
  figureRef,
  className,
}: {
  title: string;
  takeaway?: ReactNode;
  controls?: ReactNode;
  children: ReactNode;
  legend?: LegendItem[];
  live?: ReactNode;
  caption: ReactNode;
  text?: ReactNode;
  textLabel?: string;
  figureRef?: RefObject<HTMLElement | null>;
  className?: string;
}) {
  const titleId = useId();
  return (
    <figure
      ref={figureRef as RefObject<HTMLElement>}
      className={cx('diagram-figure not-prose', styles.figure, className)}
      aria-labelledby={titleId}
    >
      <div className={styles.head}>
        <div>
          <p className={styles.title} id={titleId}>{title}</p>
          {takeaway ? <p className={styles.sub}>{takeaway}</p> : null}
        </div>
      </div>
      {controls ? <div className={styles.controls}>{controls}</div> : null}
      <div className="diagram-canvas">{children}</div>
      {legend && legend.length > 0 ? <DiagramLegend items={legend} /> : null}
      {live ? (
        <p className={styles.live} aria-live="polite">
          {live}
        </p>
      ) : null}
      <figcaption className="diagram-caption">{caption}</figcaption>
      {text ? (
        <details className="diagram-text">
          <summary>{textLabel}</summary>
          {text}
        </details>
      ) : null}
    </figure>
  );
}

/** An element ref and whether it is near the viewport. */
export function useFigureView<T extends HTMLElement>() {
  const ref = useRef<T | null>(null);
  const inView = useInView(ref, '120px');
  return { ref, inView };
}
