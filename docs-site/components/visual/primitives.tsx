import * as React from 'react';
import { GLYPHS, type GlyphName } from './glyphs';
import {
  CYLINDER_RY,
  EDGE_STYLE,
  OUTCOME_CHIP_H,
  OUTCOME_STYLE,
  ROLE_STYLE,
  STACK_OFFSET,
  lozengePoint,
  type EdgePaint,
  type EdgeStyle,
  type Outcome,
  type VisualRole,
} from './tokens';
import { arrowHeadPath, edgePath, orthogonalRoute, type Point } from './geometry';

// Server-safe SVG primitives shared by every visual: the role glyph, an
// outcome chip, node silhouettes and edges. Plain SVG painted with the
// --diagram-* tokens; no hooks, so they render on the server.

// A glyph from glyphs.ts as an inline SVG. Inside a foreignObject it is an
// ordinary inline <svg>; inside an SVG pass x and y to place it.
export function Glyph({
  name,
  size = 16,
  strokeWidth = 2,
  x,
  y,
  className,
  style,
}: {
  name: GlyphName;
  size?: number;
  strokeWidth?: number;
  x?: number;
  y?: number;
  className?: string;
  style?: React.CSSProperties;
}) {
  const nodes = GLYPHS[name] ?? GLYPHS.panel;
  return (
    <svg
      x={x}
      y={y}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      className={className}
      style={style}
    >
      {nodes.map(([tag, attrs], i) => React.createElement(tag, { key: i, ...attrs }))}
    </svg>
  );
}

// One outcome chip: icon and word in the outcome color on its tint.
export function OutcomeChip({ outcome }: { outcome: Outcome }) {
  const style = OUTCOME_STYLE[outcome.tone];
  return (
    <span
      className="diagram-outcome"
      data-tone={outcome.tone}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '4px',
        height: `${OUTCOME_CHIP_H}px`,
        padding: '0 8px',
        boxSizing: 'border-box',
        borderRadius: '2px',
        border: `1px solid color-mix(in oklab, ${style.color} 45%, transparent)`,
        background: style.fill,
        color: style.color,
        fontSize: '11.5px',
        fontWeight: 650,
        lineHeight: 1,
        whiteSpace: 'nowrap',
      }}
    >
      <Glyph name={style.glyph} size={12} strokeWidth={2.4} />
      <span style={{ color: 'var(--diagram-text)' }}>{outcome.word}</span>
    </span>
  );
}

// Wrapper for the HTML <div> that lives inside a foreignObject. We emit
// `xmlns="http://www.w3.org/1999/xhtml"` so the SVG remains valid in any
// context where it might be served as a standalone asset, but TypeScript's
// HTMLDivElement type doesn't carry the xmlns attribute. The cast contains
// the untyped attribute so callers can stay strongly typed.
const ForeignDiv = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(function ForeignDiv(props, ref) {
  const extraProps = { xmlns: 'http://www.w3.org/1999/xhtml' } as Record<string, string>;
  return <div ref={ref} {...extraProps} {...props} />;
});

export { ForeignDiv };

// ---------------------------------------------------------------------------
// Node silhouettes and edges, shared by <Flow>, <Sequence> and the
// hand-drawn architecture diagrams. Everything here is plain SVG painted
// with the --diagram-* tokens, so it follows the site theme and needs no
// client JavaScript.

export interface NodeColors {
  fill: string;
  stroke: string;
  strokeWidth: number;
  dash?: string;
}

export function nodeColors(kind: VisualRole, emphasis?: boolean): NodeColors {
  const style = ROLE_STYLE[kind];
  if (emphasis || kind === 'gateway') {
    return {
      fill: 'var(--diagram-node-emphasis-bg)',
      stroke: 'var(--diagram-accent-blue)',
      strokeWidth: 1.5,
    };
  }
  if (kind === 'external') {
    return {
      fill: 'none',
      stroke: 'color-mix(in oklab, var(--diagram-zone-external) 72%, var(--diagram-border))',
      strokeWidth: 1.3,
      dash: '2 3',
    };
  }
  // A quiet raised card: the glyph tile in the label carries the role, so
  // the card itself is surface and hairline.
  return {
    fill: 'var(--surface-raised, var(--diagram-node-bg))',
    stroke: `color-mix(in oklab, ${style.accent} 26%, var(--diagram-node-border))`,
    strokeWidth: 1,
  };
}

// Card corners: softer than chips, so a node reads as an object.
const CARD_RADIUS = 10;

// Draws one node's silhouette in the box (x, y, width, height). The first
// element is always a <rect> with exactly the card's bounds: the zone
// geometry test and the phone list read the card from it.
export function NodeShape({
  x,
  y,
  width,
  height,
  kind,
  emphasis,
}: {
  x: number;
  y: number;
  width: number;
  height: number;
  kind: VisualRole;
  emphasis?: boolean;
}) {
  const shape = ROLE_STYLE[kind].shape;
  const c = nodeColors(kind, emphasis);
  const base = { fill: c.fill, stroke: c.stroke, strokeWidth: c.strokeWidth, strokeDasharray: c.dash };

  if (shape === 'lozenge') {
    const p = lozengePoint(height);
    const midY = y + height / 2;
    const outline = `M ${x + p} ${y} H ${x + width - p} L ${x + width} ${midY} L ${x + width - p} ${y + height} H ${x + p} L ${x} ${midY} Z`;
    return (
      <>
        <rect className="fd-node-box" x={x} y={y} width={width} height={height} style={{ fill: 'none', stroke: 'none' }} />
        <path d={outline} style={{ ...base, strokeLinejoin: 'round' }} />
      </>
    );
  }

  if (shape === 'cylinder') {
    const ry = CYLINDER_RY;
    const rx = width / 2;
    const body = `M ${x} ${y + ry} A ${rx} ${ry} 0 0 1 ${x + width} ${y + ry} V ${y + height - ry} A ${rx} ${ry} 0 0 1 ${x} ${y + height - ry} Z`;
    const lid = `M ${x} ${y + ry} A ${rx} ${ry} 0 0 0 ${x + width} ${y + ry}`;
    return (
      <>
        <rect className="fd-node-box" x={x} y={y} width={width} height={height} style={{ fill: 'none', stroke: 'none' }} />
        <path d={body} style={base} />
        <path d={lid} style={{ fill: 'none', stroke: `color-mix(in oklab, ${ROLE_STYLE[kind].accent} 70%, var(--diagram-node-border))`, strokeWidth: 1.5 }} />
      </>
    );
  }

  const card = (
    <rect className="fd-node-box" x={x} y={y} width={width} height={height} rx={CARD_RADIUS} ry={CARD_RADIUS} style={base} />
  );
  const halo =
    emphasis || kind === 'gateway' ? (
      <rect
        className="fd-node-halo"
        x={x - 4}
        y={y - 4}
        width={width + 8}
        height={height + 8}
        rx={CARD_RADIUS + 4}
        style={{ fill: 'none', stroke: 'color-mix(in oklab, var(--diagram-accent-blue) 22%, transparent)', strokeWidth: 1 }}
      />
    ) : null;

  if (shape === 'stack') {
    const o = STACK_OFFSET + 1;
    // A second sheet behind the card, for one layer of a cascade. The
    // bounds rect still comes first (see above), then the sheet, then the
    // visible card.
    return (
      <>
        <rect className="fd-node-box" x={x} y={y} width={width} height={height} style={{ fill: 'none', stroke: 'none' }} />
        <rect
          x={x + o}
          y={y + o}
          width={width}
          height={height}
          rx={CARD_RADIUS}
          style={{ fill: `color-mix(in oklab, ${ROLE_STYLE[kind].accent} var(--diagram-tint-strong), var(--diagram-node-bg))`, stroke: c.stroke, strokeWidth: 1 }}
        />
        {card}
      </>
    );
  }

  return (
    <>
      {card}
      {halo}
    </>
  );
}

// ---------------------------------------------------------------------------
// Edges

export function edgePaint(style: EdgeStyle): EdgePaint {
  return EDGE_STYLE[style] ?? EDGE_STYLE.solid;
}

const ARROW_LEN = 7;
const ARROW_HALF = 3.6;
const STOP_R = 6.5;

function unit(a: Point, b: Point): Point {
  const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  return { x: (b.x - a.x) / len, y: (b.y - a.y) / len };
}

function arrowHead(tip: Point, dir: Point): string {
  return arrowHeadPath(tip, dir, ARROW_LEN, ARROW_HALF);
}

function octagon(c: Point, r: number): string {
  const pts: string[] = [];
  for (let i = 0; i < 8; i++) {
    const angle = Math.PI / 8 + (i * Math.PI) / 4;
    pts.push(`${(c.x + r * Math.cos(angle)).toFixed(2)} ${(c.y + r * Math.sin(angle)).toFixed(2)}`);
  }
  return `M ${pts.join(' L ')} Z`;
}

// Pull the end of a route back by `by` px along its last segment, when the
// segment is long enough, so the line stops under the arrowhead.
function trimEnd(route: Point[], by: number): Point[] {
  if (route.length < 2) return route;
  const last = route[route.length - 1];
  const prev = route[route.length - 2];
  const len = Math.hypot(last.x - prev.x, last.y - prev.y);
  if (len <= by + 1) return route;
  const d = unit(prev, last);
  return [...route.slice(0, -1), { x: last.x - d.x * by, y: last.y - d.y * by }];
}

function trimStart(route: Point[], by: number): Point[] {
  if (route.length < 2) return route;
  return trimEnd([...route].reverse(), by).reverse();
}

export interface EdgeLineProps {
  points: Point[];
  style?: EdgeStyle;
  // Arrowheads. The end gets one unless `arrowEnd` is false; `block`
  // ends in a stop mark instead.
  arrowStart?: boolean;
  arrowEnd?: boolean;
  // Hook point: a dot at the start in this color (design system 9.1:
  // the edge where the hook fires).
  startDot?: string;
  // Run the flowing dash on this edge (the live path) while in view.
  flow?: boolean;
  className?: string;
  animationDelay?: string;
  radius?: number;
  // Extra attributes on the edge group, e.g. the data-edge / data-from /
  // data-to contract the d3 enhancer reads.
  attrs?: Record<string, string | number | undefined>;
  // A dot that travels the edge in its direction, once per loop: it sets
  // off `begin` seconds into a loop of `loop` seconds and takes `dur`.
  // SVG animation, hidden under reduced motion (global.css .fd-packet).
  packet?: { begin: number; dur: number; loop: number; color: string };
}

const fix = (v: number) => Number(Math.max(0, Math.min(1, v)).toFixed(4));

export function EdgePacket({ d, packet }: { d: string; packet: NonNullable<EdgeLineProps['packet']> }) {
  const { begin, dur, loop, color } = packet;
  const a = begin / loop;
  const b = (begin + dur) / loop;
  const fade = 0.16 / loop;
  const times = [0, a, a + fade, b - fade, b, 1].map(fix);
  for (let i = 1; i < times.length; i++) times[i] = Math.max(times[i], times[i - 1]);
  return (
    <g className="fd-packet" aria-hidden="true" opacity={0}>
      <animateMotion
        path={d}
        dur={`${loop}s`}
        repeatCount="indefinite"
        calcMode="spline"
        keyPoints="0;0;1;1"
        keyTimes={`0;${fix(a)};${fix(b)};1`}
        keySplines="0 0 1 1;0.45 0 0.25 1;0 0 1 1"
      />
      <animate attributeName="opacity" values="0;0;1;1;0;0" keyTimes={times.join(';')} dur={`${loop}s`} repeatCount="indefinite" />
      <circle r={7} style={{ fill: color, opacity: 0.18 }} />
      <circle r={3.4} style={{ fill: color }} />
    </g>
  );
}

export function EdgeLine({
  points,
  style = 'solid',
  arrowStart,
  arrowEnd = true,
  startDot,
  flow,
  className = 'fd-flow-edge',
  animationDelay,
  radius = 12,
  attrs,
  packet,
}: EdgeLineProps) {
  if (points.length < 2) return null;
  const paint = edgePaint(style);
  const route = orthogonalRoute(points);
  if (route.length < 2) return null;
  const tip = route[route.length - 1];
  const endDir = unit(route[route.length - 2], tip);
  const origin = route[0];
  const startDir = unit(route[1], origin);
  const isBlock = style === 'block';
  let drawn = route;
  if (arrowEnd) drawn = trimEnd(drawn, isBlock ? STOP_R * 2 - 1 : ARROW_LEN - 1.5);
  if (arrowStart) drawn = trimStart(drawn, ARROW_LEN - 1.5);
  const d = edgePath(drawn, radius);
  const stopCenter = { x: tip.x - endDir.x * STOP_R, y: tip.y - endDir.y * STOP_R };
  return (
    <g className={className} data-edge-style={style} {...attrs} style={animationDelay ? { animationDelay } : undefined}>
      <path
        d={d}
        style={{
          fill: 'none',
          stroke: paint.stroke,
          strokeWidth: paint.width,
          strokeLinecap: paint.cap,
          strokeLinejoin: 'round',
          strokeDasharray: paint.dash,
        }}
      />
      {flow && <path className="fd-live-flow" d={d} />}
      {packet && <EdgePacket d={d} packet={packet} />}
      {arrowEnd && !isBlock && <path d={arrowHead(tip, endDir)} style={{ fill: paint.stroke, stroke: paint.stroke, strokeWidth: 0.8, strokeLinejoin: 'round' }} />}
      {arrowEnd && isBlock && (
        <g aria-hidden="true">
          <path d={octagon(stopCenter, STOP_R)} style={{ fill: 'var(--diagram-outcome-block)', stroke: 'var(--diagram-canvas)', strokeWidth: 1.2 }} />
          <path
            d={`M ${stopCenter.x - 2.4} ${stopCenter.y - 2.4} L ${stopCenter.x + 2.4} ${stopCenter.y + 2.4} M ${stopCenter.x + 2.4} ${stopCenter.y - 2.4} L ${stopCenter.x - 2.4} ${stopCenter.y + 2.4}`}
            style={{ stroke: 'var(--diagram-on-strong)', strokeWidth: 1.6, strokeLinecap: 'round' }}
          />
        </g>
      )}
      {arrowStart && <path d={arrowHead(origin, startDir)} style={{ fill: paint.stroke, stroke: paint.stroke, strokeWidth: 0.8, strokeLinejoin: 'round' }} />}
      {startDot && !arrowStart && (
        <circle cx={origin.x} cy={origin.y} r={3.4} style={{ fill: startDot, stroke: 'var(--diagram-canvas)', strokeWidth: 1.6 }} />
      )}
    </g>
  );
}
