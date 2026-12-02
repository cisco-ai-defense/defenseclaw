'use client';

import { scaleLinear, scaleSqrt } from 'd3-scale';
import {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
} from 'react';
import { QUAD_POINTS, ZONE_X, ZONE_Y, pointName, type Metric, type QuadPoint } from './quadrant-data';
import styles from './benchmarks.module.css';

// The quality-against-benign-alerts scatter. Loaded lazily by
// quadrant-figure.tsx when the figure nears the viewport; the frame, caption
// and numbers table around it are server-rendered. d3-scale gives the scales
// and ticks; React draws the SVG; CSS transitions move the points.

const X_MAX = 80;
const LABEL_SIZE = 12;

// Shorter labels tried in turn when the full one does not fit (narrow screens).
const SHORT_LABELS: Record<string, string[]> = {
  a: ['(a) Rules', '(a)'],
  b: ['(b) Strict', '(b)'],
  c: ['(c) + decision model', '(c)'],
  d: ['(d)'],
  llamafirewall: ['LlamaFirewall'],
  qwen3guard: ['Qwen3Guard'],
  'granite-guardian': ['Granite Guardian'],
  'llama-guard-4': ['Llama Guard 4'],
  invariant: ['Invariant'],
  nemo: ['NeMo'],
  'guardrails-ai': ['Guardrails AI'],
};

interface Box {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

interface Placed {
  text: string;
  dx: number;
  dy: number;
  anchor: 'start' | 'middle' | 'end';
}

function overlaps(a: Box, b: Box): boolean {
  return a.x0 < b.x1 && a.x1 > b.x0 && a.y0 < b.y1 && a.y1 > b.y0;
}

function textWidth(text: string, bold: boolean): number {
  let em = 0;
  for (const ch of text) {
    if (/[ .,:;'|il!()/tfrj]/.test(ch)) em += 0.3;
    else if (/[A-Z0-9mwMW+]/.test(ch)) em += 0.68;
    else em += 0.56;
  }
  return em * LABEL_SIZE * (bold ? 1.06 : 1) + 2;
}

function radius(point: QuadPoint): number {
  if (point.shipped) return 7.5;
  return point.dc ? 6 : 5;
}

interface Layout {
  w: number;
  h: number;
  narrow: boolean;
  m: { top: number; right: number; bottom: number; left: number };
  iw: number;
  ih: number;
  x: (v: number) => number;
  y: (v: number) => number;
  xTicks: number[];
  yTicks: number[];
}

function layoutFor(w: number, h: number): Layout {
  const narrow = w < 520;
  const m = narrow ? { top: 16, right: 14, bottom: 46, left: 46 } : { top: 20, right: 24, bottom: 52, left: 58 };
  const iw = Math.max(120, w - m.left - m.right);
  const ih = Math.max(120, h - m.top - m.bottom);
  const x = scaleSqrt().domain([0, X_MAX]).range([0, iw]);
  const y = scaleLinear().domain([0, 1]).range([ih, 0]);
  return {
    w,
    h,
    narrow,
    m,
    iw,
    ih,
    x,
    y,
    xTicks: narrow ? [0, 2.5, 10, 25, 75] : [0, 1, 2.5, 5, 10, 25, 50, 75],
    yTicks: [0, 0.2, 0.4, 0.6, 0.8, 1],
  };
}

function zoneLabelLines(layout: Layout): string[] {
  const width = layout.x(ZONE_X) - 12;
  const one = 'Higher score, fewer benign alerts';
  if (textWidth(one, true) <= width) return [one];
  if (textWidth('fewer benign alerts', true) <= width) return ['Higher score,', 'fewer benign alerts'];
  return ['Better'];
}

/** Greedy label placement: each label takes the first candidate spot that hits nothing. */
function placeLabels(
  layout: Layout,
  points: QuadPoint[],
  metric: Metric,
  zoneBox: Box,
  arrows: Arrow[],
): Map<string, Placed | null> {
  const placed = new Map<string, Placed | null>();
  const markers = new Map<string, Box>();
  const taken: Box[] = [zoneBox];
  const pos = (p: QuadPoint) => ({ cx: layout.x(p.x), cy: layout.y(p.y[metric] ?? 0) });
  for (const arrow of arrows) {
    for (const [ax, ay] of arrow.samples) taken.push({ x0: ax - 3, y0: ay - 3, x1: ax + 3, y1: ay + 3 });
  }
  // (a) and (b) sit almost on top of each other in every view: one label names both.
  const merged = new Map<string, string>();
  const a = points.find((p) => p.key === 'a');
  const b = points.find((p) => p.key === 'b');
  if (a && b) {
    const pa = pos(a);
    const pb = pos(b);
    if (Math.hypot(pa.cx - pb.cx, pa.cy - pb.cy) < 18) {
      merged.set('a', '(a, b) Rules, default and strict');
      merged.set('b', '');
    }
  }
  for (const p of points) {
    const { cx, cy } = pos(p);
    const r = radius(p) + (p.shipped ? 8 : 2);
    const marker: Box = { x0: cx - r, y0: cy - r, x1: cx + r, y1: cy + r };
    markers.set(p.key, marker);
    taken.push(marker);
    if (metric === 'f1' && p.ci) {
      taken.push({ x0: cx - 4, y0: layout.y(p.ci[1]), x1: cx + 4, y1: layout.y(p.ci[0]) });
    }
  }
  const bounds: Box = { x0: -layout.m.left + 30, y0: 0, x1: layout.iw + layout.m.right - 4, y1: layout.ih - 2 };
  for (const p of points) {
    const { cx, cy } = pos(p);
    const r = radius(p) + (p.shipped ? 6 : 0);
    const own = markers.get(p.key);
    const mergedText = merged.get(p.key);
    if (mergedText === '') {
      placed.set(p.key, null);
      continue;
    }
    const options = mergedText ? [mergedText, '(a, b) Rules', '(a, b)'] : [p.label, ...(SHORT_LABELS[p.key] ?? [])];
    let result: Placed | null = null;
    for (const text of options) {
      const tw = textWidth(text, p.dc);
      const candidates: Placed[] = [
        { text, dx: r + 6, dy: 4, anchor: 'start' },
        { text, dx: -r - 6, dy: 4, anchor: 'end' },
        { text, dx: r + 3, dy: -r - 4, anchor: 'start' },
        { text, dx: r + 3, dy: r + 13, anchor: 'start' },
        { text, dx: 0, dy: -r - 7, anchor: 'middle' },
        { text, dx: 0, dy: r + 15, anchor: 'middle' },
        { text, dx: -r - 3, dy: -r - 4, anchor: 'end' },
        { text, dx: -r - 3, dy: r + 13, anchor: 'end' },
      ];
      for (const c of candidates) {
        const left = c.anchor === 'start' ? cx + c.dx : c.anchor === 'end' ? cx + c.dx - tw : cx + c.dx - tw / 2;
        const box: Box = { x0: left, y0: cy + c.dy - 11, x1: left + tw, y1: cy + c.dy + 3 };
        if (box.x0 < bounds.x0 || box.x1 > bounds.x1 || box.y0 < bounds.y0 || box.y1 > bounds.y1) continue;
        if (taken.some((t) => t !== own && overlaps(box, t))) continue;
        result = c;
        taken.push(box);
        break;
      }
      if (result) break;
    }
    placed.set(p.key, result);
  }
  return placed;
}

interface Arrow {
  d: string;
  samples: [number, number][];
}

/**
 * A curved arrow from one point's edge to the next. It bends away from `away`
 * (the third point of the cascade path), so the two arrows of the path never
 * run side by side; without that point it bends up the screen.
 */
function arrowPath(layout: Layout, from: QuadPoint, to: QuadPoint, metric: Metric, away?: QuadPoint): Arrow | null {
  const fy = from.y[metric];
  const ty = to.y[metric];
  if (fy === null || ty === null) return null;
  const x1 = layout.x(from.x);
  const y1 = layout.y(fy);
  const x2 = layout.x(to.x);
  const y2 = layout.y(ty);
  const dx = x2 - x1;
  const dy = y2 - y1;
  const len = Math.hypot(dx, dy);
  if (len < 40) return null;
  const ux = dx / len;
  const uy = dy / len;
  const sx = x1 + ux * (radius(from) + 5);
  const sy = y1 + uy * (radius(from) + 5);
  const ex = x2 - ux * (radius(to) + 8);
  const ey = y2 - uy * (radius(to) + 8);
  let px = -uy;
  let py = ux;
  const awayY = away ? away.y[metric] : null;
  if (away && awayY !== null) {
    // Flip the bend to the side of the line that does not hold `away`.
    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2;
    if (px * (layout.x(away.x) - mx) + py * (layout.y(awayY) - my) > 0) {
      px = -px;
      py = -py;
    }
  } else if (py > 0) {
    px = -px;
    py = -py;
  }
  const bend = Math.min(48, len * 0.14);
  const qx = (sx + ex) / 2 + px * bend;
  const qy = (sy + ey) / 2 + py * bend;
  const samples: [number, number][] = [];
  for (let t = 0; t <= 1.0001; t += 0.05) {
    const u = 1 - t;
    samples.push([u * u * sx + 2 * u * t * qx + t * t * ex, u * u * sy + 2 * u * t * qy + t * t * ey]);
  }
  return {
    d: `M${sx.toFixed(1)},${sy.toFixed(1)} Q${qx.toFixed(1)},${qy.toFixed(1)} ${ex.toFixed(1)},${ey.toFixed(1)}`,
    samples,
  };
}

/** The rows a docked (phone) tooltip keeps: the two values the point plots. */
function onAxes(label: string, metric: Metric): boolean {
  if (label === 'of benign calls alerted') return true;
  return metric === 'f1' ? label.startsWith('F1') : label === metric;
}

function tickText(v: number): string {
  return `${v}%`;
}

export interface QuadrantPlotProps {
  metric: Metric;
  titleId: string;
  summary: string;
  /** True once the figure is on screen: the entrance waits for it. */
  play: boolean;
}

export default function QuadrantPlot({ metric, titleId, summary, play }: QuadrantPlotProps) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const wrapRef = useRef<HTMLDivElement>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const pointRefs = useRef(new Map<string, SVGGElement>());
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);
  const [entered, setEntered] = useState(false);
  const [intro, setIntro] = useState(true);
  const [active, setActive] = useState<string | null>(null);
  const [focusKey, setFocusKey] = useState<string>(QUAD_POINTS[0].key);

  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    // ResizeObserver reports the first size as soon as it starts observing.
    const ro = new ResizeObserver((entries) => {
      const box = entries[0]?.contentRect;
      if (!box) return;
      setSize((prev) =>
        prev && Math.abs(prev.w - box.width) < 1 && Math.abs(prev.h - box.height) < 1
          ? prev
          : { w: box.width, h: box.height },
      );
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const ready = size !== null && play;
  useEffect(() => {
    if (!ready) return;
    let second = 0;
    const first = requestAnimationFrame(() => {
      second = requestAnimationFrame(() => setEntered(true));
    });
    const done = window.setTimeout(() => setIntro(false), 1400);
    return () => {
      cancelAnimationFrame(first);
      cancelAnimationFrame(second);
      window.clearTimeout(done);
    };
  }, [ready]);

  const layout = useMemo(() => (size ? layoutFor(size.w, size.h) : null), [size]);
  const visible = useMemo(() => QUAD_POINTS.filter((p) => p.y[metric] !== null), [metric]);

  const zone = useMemo(() => {
    if (!layout) return null;
    const lines = zoneLabelLines(layout);
    const width = Math.max(...lines.map((line) => textWidth(line, true)));
    const box: Box = { x0: 6, y0: layout.y(1) + 4, x1: 10 + width, y1: layout.y(1) + 8 + lines.length * 15 };
    return { lines, box };
  }, [layout]);

  const arrows = useMemo(() => {
    if (!layout) return [];
    const byKey = (key: string) => QUAD_POINTS.find((p) => p.key === key);
    const a = byKey('a');
    const c = byKey('c');
    const d = byKey('d');
    if (!a || !c || !d) return [];
    return [arrowPath(layout, a, c, metric, d), arrowPath(layout, c, d, metric, a)].filter((x): x is Arrow => x !== null);
  }, [layout, metric]);

  const labels = useMemo(
    () =>
      layout && zone ? placeLabels(layout, visible, metric, zone.box, arrows) : new Map<string, Placed | null>(),
    [layout, visible, metric, zone, arrows],
  );

  // A point hidden by the metric toggle is never active or the tab stop.
  const activePoint = active ? visible.find((p) => p.key === active) ?? null : null;
  const rovingKey = visible.some((p) => p.key === focusKey) ? focusKey : (visible[0]?.key ?? QUAD_POINTS[0].key);

  // Place the tooltip beside its point once its size is known (a DOM write,
  // not state, so the tooltip never renders twice).
  useLayoutEffect(() => {
    const el = tipRef.current;
    if (!layout || !activePoint || !el) return;
    if (layout.narrow) {
      // Docked across the plot, on the half away from the point, so the
      // focused point stays in sight.
      const low = layout.m.top + layout.y(activePoint.y[metric] ?? 0) > layout.h / 2;
      el.style.top = low ? '0.5rem' : 'auto';
      el.style.bottom = low ? 'auto' : '0.5rem';
      el.style.visibility = 'visible';
      return;
    }
    const tw = el.offsetWidth;
    const th = el.offsetHeight;
    const px = layout.m.left + layout.x(activePoint.x);
    const py = layout.m.top + layout.y(activePoint.y[metric] ?? 0);
    const right = px + 16 + tw <= layout.w - 8;
    el.style.left = `${right ? px + 16 : Math.max(8, px - 16 - tw)}px`;
    el.style.top = `${Math.min(Math.max(8, py - th / 2), layout.h - th - 8)}px`;
    el.style.visibility = 'visible';
  }, [layout, activePoint, metric]);

  function move(from: string, step: number | 'first' | 'last') {
    const order = visible.map((p) => p.key);
    const index = order.indexOf(from);
    const next =
      step === 'first' ? 0 : step === 'last' ? order.length - 1 : (index + step + order.length) % order.length;
    const key = order[next];
    setFocusKey(key);
    pointRefs.current.get(key)?.focus();
  }

  function onKey(event: KeyboardEvent<SVGGElement>, key: string) {
    const map: Record<string, number | 'first' | 'last'> = {
      ArrowRight: 1,
      ArrowDown: 1,
      ArrowLeft: -1,
      ArrowUp: -1,
      Home: 'first',
      End: 'last',
    };
    if (event.key in map) {
      event.preventDefault();
      move(key, map[event.key]);
    } else if (event.key === 'Escape') {
      setActive(null);
    }
  }

  return (
    <div ref={wrapRef} className={styles.plotFill}>
      {layout && zone ? (
        <svg
          className={styles.svg}
          width={layout.w}
          height={layout.h}
          role="group"
          aria-labelledby={titleId}
          aria-describedby={`${uid}-desc`}
          data-entered={entered ? 'true' : 'false'}
        >
          <desc id={`${uid}-desc`}>{summary}</desc>
          <defs>
            <marker
              id={`${uid}-arrow`}
              viewBox="0 0 8 8"
              refX="6"
              refY="4"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M0,0 L8,4 L0,8 z" className={styles.arrowHead} />
            </marker>
          </defs>
          <g transform={`translate(${layout.m.left},${layout.m.top})`}>
            <g aria-hidden>
              <rect
                className={styles.zone}
                x={0}
                y={layout.y(1)}
                width={layout.x(ZONE_X)}
                height={layout.y(ZONE_Y) - layout.y(1)}
              />
              <path
                className={styles.zoneEdge}
                d={`M${layout.x(ZONE_X)},${layout.y(1)} V${layout.y(ZONE_Y)} H0`}
              />
              {layout.yTicks.map((t) => (
                <g key={`y${t}`}>
                  <line className={styles.grid} x1={0} x2={layout.iw} y1={layout.y(t)} y2={layout.y(t)} />
                  <text className={styles.tick} x={-10} y={layout.y(t) + 4} textAnchor="end">
                    {t === 0 ? '0' : t.toFixed(1)}
                  </text>
                </g>
              ))}
              {layout.xTicks.map((t) => (
                <g key={`x${t}`}>
                  <line className={styles.grid} x1={layout.x(t)} x2={layout.x(t)} y1={0} y2={layout.ih} />
                  <text
                    className={styles.tick}
                    x={layout.x(t)}
                    y={layout.ih + 18}
                    textAnchor={t === 0 ? 'start' : 'middle'}
                  >
                    {tickText(t)}
                  </text>
                </g>
              ))}
              <line className={styles.axisLine} x1={0} x2={layout.iw} y1={layout.ih} y2={layout.ih} />
              <line className={styles.axisLine} x1={0} x2={0} y1={0} y2={layout.ih} />
              <text className={styles.axisTitle} x={layout.iw} y={layout.ih + 40} textAnchor="end">
                {layout.narrow
                  ? 'Benign calls alerted (√ scale, lower is better)'
                  : 'Benign calls alerted, square-root scale (lower is better)'}
              </text>
              <text
                className={styles.axisTitle}
                transform={`translate(${-layout.m.left + 14},${layout.ih / 2}) rotate(-90)`}
                textAnchor="middle"
              >
                {metric === 'f1' ? 'F1' : metric === 'recall' ? 'Recall' : 'Precision'} (higher is better)
              </text>
              {zone.lines.map((line, i) => (
                <text key={line} className={styles.zoneLabel} x={8} y={layout.y(1) + 16 + i * 15}>
                  {line}
                </text>
              ))}
            </g>

            {arrows.length > 0 ? (
              <g key={`path-${metric}-${layout.w}`} className={styles.pathDraw} aria-hidden>
                {arrows.map((arrow) => (
                  <path key={arrow.d} className={styles.path} d={arrow.d} markerEnd={`url(#${uid}-arrow)`} />
                ))}
              </g>
            ) : null}

            <g>
              {QUAD_POINTS.map((p, index) => {
                const yValue = p.y[metric];
                const hidden = yValue === null;
                const cx = layout.x(p.x);
                const cy = entered ? layout.y(yValue ?? 0) : layout.ih;
                const r = radius(p);
                const label = labels.get(p.key);
                const dim = activePoint !== null && activePoint.key !== p.key;
                const style: CSSProperties = {
                  transform: `translate(${cx}px, ${cy}px)`,
                  opacity: hidden || !entered ? 0 : dim ? 0.3 : 1,
                  transitionDelay: intro ? `${index * 28}ms` : '0ms',
                };
                return (
                  <g
                    key={p.key}
                    ref={(el) => {
                      if (el) pointRefs.current.set(p.key, el);
                      else pointRefs.current.delete(p.key);
                    }}
                    className={styles.point}
                    style={style}
                    data-hidden={hidden ? 'true' : 'false'}
                    data-active={activePoint?.key === p.key ? 'true' : 'false'}
                    role="img"
                    aria-label={pointName(p, metric)}
                    aria-hidden={hidden ? true : undefined}
                    tabIndex={hidden ? -1 : rovingKey === p.key ? 0 : -1}
                    onFocus={() => {
                      setFocusKey(p.key);
                      setActive(p.key);
                    }}
                    onBlur={() => setActive((current) => (current === p.key ? null : current))}
                    onPointerEnter={(event) => {
                      if (event.pointerType === 'mouse') setActive(p.key);
                    }}
                    onPointerLeave={(event) => {
                      if (event.pointerType === 'mouse') setActive((current) => (current === p.key ? null : current));
                    }}
                    onClick={() => {
                      // A tap or click focuses the point, which shows its values;
                      // tapping elsewhere blurs it and hides them.
                      setFocusKey(p.key);
                      setActive(p.key);
                      pointRefs.current.get(p.key)?.focus();
                    }}
                    onKeyDown={(event) => onKey(event, p.key)}
                  >
                    <circle className={styles.hit} r={14} />
                    {p.ci ? (
                      <g className={styles.whisker} data-hidden={metric === 'f1' ? 'false' : 'true'}>
                        <line x1={0} x2={0} y1={layout.y(p.ci[1]) - layout.y(p.y.f1 ?? 0)} y2={layout.y(p.ci[0]) - layout.y(p.y.f1 ?? 0)} />
                        <line x1={-3} x2={3} y1={layout.y(p.ci[1]) - layout.y(p.y.f1 ?? 0)} y2={layout.y(p.ci[1]) - layout.y(p.y.f1 ?? 0)} />
                        <line x1={-3} x2={3} y1={layout.y(p.ci[0]) - layout.y(p.y.f1 ?? 0)} y2={layout.y(p.ci[0]) - layout.y(p.y.f1 ?? 0)} />
                      </g>
                    ) : null}
                    {p.shipped ? <circle className={styles.halo} r={r + 6} /> : null}
                    <circle className={p.dc ? styles.markDc : styles.markOther} r={r} />
                    <circle className={styles.focusRing} r={r + (p.shipped ? 9 : 5)} />
                    {label ? (
                      <text
                        className={p.dc ? `${styles.pointLabel} ${styles.pointLabelDc}` : styles.pointLabel}
                        x={label.dx}
                        y={label.dy}
                        textAnchor={label.anchor}
                      >
                        {label.text}
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </g>
          </g>
        </svg>
      ) : null}
      {layout && activePoint ? (
        <div
          ref={tipRef}
          className={layout.narrow ? `${styles.tooltip} ${styles.tooltipDocked}` : styles.tooltip}
          key={activePoint.key}
          style={{ visibility: 'hidden' }}
          aria-hidden
        >
          <strong>{activePoint.dc ? `DefenseClaw ${activePoint.title}` : activePoint.title}</strong>
          {layout.narrow ? null : <p className={styles.tooltipNote}>{activePoint.note}</p>}
          <dl>
            {(layout.narrow ? activePoint.details.filter(([, label]) => onAxes(label, metric)) : activePoint.details).map(([v, label]) => (
              <div key={label} style={{ display: 'contents' }}>
                <dt>
                  <span className={activePoint.dc ? styles.lineKey : `${styles.lineKey} ${styles.lineKeyOther}`} />
                  {v}
                </dt>
                <dd>{label}</dd>
              </div>
            ))}
          </dl>
        </div>
      ) : null}
    </div>
  );
}
