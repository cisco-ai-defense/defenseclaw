import * as React from 'react';
import {
  CYLINDER_RY,
  KIND_TO_STYLE,
  NODE_RADIUS,
  STACK_OFFSET,
  STRIPE_WIDTH,
  lozengePoint,
  orthogonalRoute,
  smoothPath,
  type DiagramKind,
  type EdgeVariant,
  type Point,
} from './shared';

// Node silhouettes and edges, shared by <Flow>, <Sequence> and the
// hand-drawn architecture diagrams. Everything here is plain SVG painted
// with the --diagram-* tokens, so it follows the site theme and needs no
// client JavaScript.

export interface NodeColors {
  fill: string;
  stroke: string;
  strokeWidth: number;
  rail?: string;
  dash?: string;
}

export function nodeColors(kind: DiagramKind, emphasis?: boolean): NodeColors {
  const style = KIND_TO_STYLE[kind];
  if (emphasis || kind === 'gateway') {
    return {
      fill: 'var(--diagram-node-emphasis-bg)',
      stroke: 'var(--diagram-accent-blue)',
      strokeWidth: 1.5,
      rail: 'var(--diagram-accent-blue)',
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
  return {
    fill: `color-mix(in oklab, ${style.accent} var(--diagram-tint), var(--diagram-node-bg))`,
    stroke: `color-mix(in oklab, ${style.accent} 32%, var(--diagram-node-border))`,
    strokeWidth: 1,
    rail: style.accent,
  };
}

// The rail hugging a card's rounded left edge.
function railPath(x: number, y: number, h: number): string {
  const r = NODE_RADIUS;
  const w = STRIPE_WIDTH;
  return `M ${x + w} ${y} H ${x + r} A ${r} ${r} 0 0 0 ${x} ${y + r} V ${y + h - r} A ${r} ${r} 0 0 0 ${x + r} ${y + h} H ${x + w} Z`;
}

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
  kind: DiagramKind;
  emphasis?: boolean;
}) {
  const shape = KIND_TO_STYLE[kind].shape;
  const c = nodeColors(kind, emphasis);
  const r = NODE_RADIUS;
  const base = { fill: c.fill, stroke: c.stroke, strokeWidth: c.strokeWidth, strokeDasharray: c.dash };

  if (shape === 'lozenge') {
    const p = lozengePoint(height);
    const midY = y + height / 2;
    const outline = `M ${x + p} ${y} H ${x + width - p} L ${x + width} ${midY} L ${x + width - p} ${y + height} H ${x + p} L ${x} ${midY} Z`;
    return (
      <>
        <rect className="fd-node-box" x={x} y={y} width={width} height={height} style={{ fill: 'none', stroke: 'none' }} />
        <path d={outline} style={{ ...base, strokeLinejoin: 'round' }} />
        {c.rail && (
          <path
            d={`M ${x + p + 1.5} ${y + 1} L ${x + 1.4} ${midY} L ${x + p + 1.5} ${y + height - 1}`}
            style={{ fill: 'none', stroke: c.rail, strokeWidth: 2.6, strokeLinecap: 'round', strokeLinejoin: 'round' }}
          />
        )}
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
        <path d={lid} style={{ fill: 'none', stroke: c.rail ?? c.stroke, strokeWidth: 1.6 }} />
      </>
    );
  }

  const card = (
    <rect className="fd-node-box" x={x} y={y} width={width} height={height} rx={r} ry={r} style={base} />
  );

  if (shape === 'stack') {
    const o = STACK_OFFSET;
    // Only the part of the second sheet that shows past the front card.
    const sheet = `M ${x + width} ${y + o} H ${x + width + o} V ${y + height + o} H ${x + o} V ${y + height} H ${x + width} Z`;
    const edge = `M ${x + width} ${y + o} H ${x + width + o} V ${y + height + o} H ${x + o} V ${y + height}`;
    return (
      <>
        {card}
        <path d={sheet} style={{ fill: `color-mix(in oklab, ${KIND_TO_STYLE[kind].accent} var(--diagram-tint-strong), var(--diagram-node-bg))`, stroke: 'none' }} />
        <path d={edge} style={{ fill: 'none', stroke: c.stroke, strokeWidth: 1, strokeLinejoin: 'round' }} />
        {c.rail && <path d={railPath(x, y, height)} style={{ fill: c.rail }} />}
      </>
    );
  }

  return (
    <>
      {card}
      {c.rail && shape === 'card' && <path d={railPath(x, y, height)} style={{ fill: c.rail }} />}
    </>
  );
}

// ---------------------------------------------------------------------------
// Edges

export type EdgeStyle = EdgeVariant | 'live';

export interface EdgePaint {
  stroke: string;
  width: number;
  dash?: string;
  cap: 'round' | 'butt';
}

export function edgePaint(style: EdgeStyle): EdgePaint {
  switch (style) {
    case 'live':
      return { stroke: 'var(--diagram-accent-blue)', width: 2, cap: 'round' };
    case 'block':
      return { stroke: 'var(--diagram-outcome-block)', width: 2, cap: 'round' };
    case 'dashed':
      return { stroke: 'var(--diagram-edge)', width: 1.5, dash: '5 4', cap: 'butt' };
    case 'dotted':
      return { stroke: 'var(--diagram-edge)', width: 1.6, dash: '0.1 4', cap: 'round' };
    default:
      return { stroke: 'var(--diagram-edge)', width: 1.5, cap: 'round' };
  }
}

const ARROW_LEN = 7;
const ARROW_HALF = 3.6;
const STOP_R = 6.5;

function unit(a: Point, b: Point): Point {
  const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  return { x: (b.x - a.x) / len, y: (b.y - a.y) / len };
}

function arrowHead(tip: Point, dir: Point): string {
  const base = { x: tip.x - dir.x * ARROW_LEN, y: tip.y - dir.y * ARROW_LEN };
  const perp = { x: -dir.y, y: dir.x };
  const a = { x: base.x + perp.x * ARROW_HALF, y: base.y + perp.y * ARROW_HALF };
  const b = { x: base.x - perp.x * ARROW_HALF, y: base.y - perp.y * ARROW_HALF };
  return `M ${tip.x} ${tip.y} L ${a.x} ${a.y} L ${b.x} ${b.y} Z`;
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
  radius,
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
  const d = smoothPath(drawn, radius);
  const stopCenter = { x: tip.x - endDir.x * STOP_R, y: tip.y - endDir.y * STOP_R };
  return (
    <g className={className} data-edge-style={style} style={animationDelay ? { animationDelay } : undefined}>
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
