'use client';

import dynamic from 'next/dynamic';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { METRICS, METRIC_NAME, type Metric } from './quadrant-data';
import styles from './benchmarks.module.css';

// The plot (d3 scales, labels, tooltips) is its own chunk, fetched when the
// figure comes within a screen of the viewport. The well keeps its size from
// CSS, so nothing moves when the plot arrives.
const QuadrantPlot = dynamic(() => import('./quadrant-plot'), { ssr: false });

interface Props {
  id: string;
  variant: 'full' | 'teaser';
  title: string;
  sub: ReactNode;
  summary: string;
  legend: ReactNode;
  caption: ReactNode;
  numbers: ReactNode;
}

export function QuadrantFigure({ id, variant, title, sub, summary, legend, caption, numbers }: Props) {
  const [metric, setMetric] = useState<Metric>('f1');
  const [near, setNear] = useState(false);
  const [seen, setSeen] = useState(false);
  const wellRef = useRef<HTMLDivElement>(null);

  // Two observers: fetch the plot a screen early, play its entrance only once
  // 15% of the well is on screen (the shared first-view rule).
  useEffect(() => {
    const el = wellRef.current;
    if (!el) return;
    const early = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setNear(true);
          early.disconnect();
        }
      },
      { rootMargin: '320px 0px' },
    );
    const view = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setSeen(true);
          view.disconnect();
        }
      },
      { threshold: 0.15 },
    );
    early.observe(el);
    view.observe(el);
    return () => {
      early.disconnect();
      view.disconnect();
    };
  }, []);

  const titleId = `${id}-title`;
  const hidden = metric !== 'f1';

  return (
    <figure className={`${styles.figure} not-prose`} aria-labelledby={titleId} id={id} data-variant={variant}>
      <div className={styles.head}>
        <div>
          <p className={styles.title} id={titleId}>{title}</p>
          <p className={styles.sub}>{sub}</p>
        </div>
        {variant === 'full' ? (
          <div className={styles.toggle} role="group" aria-label="Score shown on the vertical axis">
            {METRICS.map((m) => (
              <button
                key={m.id}
                type="button"
                aria-pressed={metric === m.id}
                onClick={() => setMetric(m.id)}
              >
                {m.label}
              </button>
            ))}
          </div>
        ) : null}
      </div>
      <div
        ref={wellRef}
        className={variant === 'teaser' ? `${styles.well} ${styles.quadWell} ${styles.quadWellTeaser}` : `${styles.well} ${styles.quadWell}`}
      >
        {near ? <QuadrantPlot metric={metric} titleId={titleId} summary={summary} play={seen} /> : null}
      </div>
      <div className={styles.foot}>
        {variant === 'full' ? (
          <p className={styles.liveNote} aria-live="polite">
            {hidden
              ? `Showing ${METRIC_NAME[metric]}. The other tools publish F1 and the benign-alert rate only, so they are hidden in this view.`
              : 'Showing F1 with 95% intervals. Use the buttons to switch to recall or precision.'}
          </p>
        ) : null}
        {legend}
        <figcaption className={styles.caption}>{caption}</figcaption>
      </div>
      {numbers}
    </figure>
  );
}
