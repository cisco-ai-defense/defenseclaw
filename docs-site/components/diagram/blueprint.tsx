import * as React from 'react';
import { connectorIconDefinitions } from '@/data/connector-icons';
import { DiagramLightbox } from './lightbox';
import { BlueprintSteps, type BpWalk } from './blueprint-steps';
import { FlowOutline, FlowStack, type OutlineZone, type ResolvedEdge, type ResolvedNode } from './flow';
import { DiagramLegend, type LegendItem } from '../visual/legend';
import { EdgeLine, NodeShape } from '../visual/primitives';
import type { EdgeStyle } from '../visual/tokens';
import {
  ROLE_STYLE,
  ForeignDiv,
  Glyph,
  NodeLabel,
  OutcomeChip,
  ZONE_TONE_STYLE,
  estimateTextWidth,
  orthogonalRoute,
  routeLength,
  smoothPath,
  zoneStroke,
  type DiagramKind,
  type GlyphName,
  type Outcome,
  type Point,
  type ZoneTone,
} from './shared';

// Hand-placed architecture diagrams. <Flow> lays a graph out with dagre;
// a blueprint is drawn on purpose, with lanes, frames and side notes in
// fixed places, in the same vocabulary (shapes.tsx). Each diagram ships
// two drawings: a landscape one for the article column and the expanded
// view, and a portrait one that replaces it below 640px, so phone text
// stays at full size instead of shrinking (the pattern Linear uses).
//
// Motion: packets are short dashes on a copy of the live route
// (pathLength 1), moved with stroke-dashoffset, and nodes light up as a
// packet passes them. Both are CSS only, run only while the figure is in
// view, and never under reduced motion; the still drawing carries the
// whole meaning.

export type BpPoint = readonly [number, number];

export interface BpNode {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  kind: DiagramKind;
  title?: string;
  // Muted lines under the title, separated by \n.
  detail?: string;
  tag?: string;
  icon?: GlyphName;
  emphasis?: boolean;
  outcomes?: Outcome[];
  // A short pill on the right of the card ("Optional", "Always on").
  pill?: string;
  pillTone?: 'muted' | 'accent';
  // A step number in front of the title.
  step?: string;
  // Custom HTML body, drawn with the card's padding.
  content?: React.ReactNode;
  // Seconds into the packet loop at which this node lights up.
  pulse?: number;
  // The node's role in a sentence or two: its tooltip and text version.
  note?: string;
}

export interface BpZone {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  // A trust tone, the gateway frame, or a plain group.
  tone: ZoneTone | 'gateway' | 'plain';
  label: string;
  // Muted text after the label in the header.
  sublabel?: string;
  icon?: GlyphName;
  // 'tab' straddles the top border (trust zones); 'inside' is a header
  // row inside the frame.
  header?: 'tab' | 'inside';
}

export interface BpEdge {
  // Node ids at either end: hovering a node lights its edges.
  from?: string;
  to?: string;
  points: BpPoint[];
  style?: EdgeStyle;
  arrowStart?: boolean;
  arrowEnd?: boolean;
  // A hook point: a connector-colored dot where the edge starts.
  startDot?: boolean;
  label?: string;
  labelAt?: BpPoint;
  labelAnchor?: 'middle' | 'start' | 'end';
  // Fill behind the label when it sits on a tinted frame.
  labelOn?: 'canvas' | 'gateway' | ZoneTone;
  flow?: boolean;
}

export interface BpText {
  x: number;
  y: number;
  text: string;
  anchor?: 'start' | 'middle' | 'end';
  size?: number;
  weight?: number;
  tone?: 'muted' | 'text' | 'accent';
  caps?: boolean;
}

export interface BpBrand {
  // Connector id from data/connector-icons.ts.
  id: string;
  x: number;
  y: number;
  size?: number;
  label?: string;
  // Width of the label column after the mark.
  labelWidth?: number;
}

export interface BpPacket {
  route: BpPoint[];
  // Seconds into the loop at which this packet sets off.
  start?: number;
  shape?: 'dot' | 'square' | 'bar';
  tone?: 'accent' | 'evidence' | 'runtime' | 'operator' | 'policy';
  size?: number;
}

export interface BpLayout {
  width: number;
  height: number;
  zones?: BpZone[];
  edges: BpEdge[];
  nodes: BpNode[];
  texts?: BpText[];
  brands?: BpBrand[];
  packets?: BpPacket[];
  // One loop of every packet and pulse, in seconds.
  loop?: number;
  // Packet speed in px per second (default 210).
  speed?: number;
  // Node ids in the order the phone list and the text version read them,
  // when grouping by frame would put them out of order. Nodes left out
  // follow, top to bottom.
  order?: string[];
}

const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? '';

const PACKET_TONE: Record<NonNullable<BpPacket['tone']>, string> = {
  accent: 'var(--diagram-accent-blue)',
  evidence: 'var(--diagram-role-evidence)',
  runtime: 'var(--diagram-role-runtime)',
  operator: 'var(--diagram-role-operator)',
  policy: 'var(--diagram-role-policy)',
};

function zonePaint(tone: BpZone['tone']): { fill: string; stroke: string; dash?: string; accent: string; label?: string; glyph?: GlyphName } {
  if (tone === 'gateway') {
    return {
      fill: 'var(--diagram-gateway-frame-bg)',
      stroke: 'color-mix(in oklab, var(--diagram-accent-blue) 55%, var(--diagram-border))',
      accent: 'var(--diagram-accent-blue)',
      glyph: 'shieldCheck',
    };
  }
  if (tone === 'plain') {
    return { fill: 'var(--diagram-lane-bg)', stroke: 'var(--diagram-border)', accent: 'var(--diagram-muted)' };
  }
  const style = ZONE_TONE_STYLE[tone];
  return { fill: style.fill, stroke: zoneStroke(tone), dash: style.dash, accent: style.accent, label: style.label, glyph: style.glyph };
}

function labelFill(on: BpEdge['labelOn']): string {
  if (!on || on === 'canvas') return 'var(--diagram-canvas)';
  if (on === 'gateway') return 'var(--diagram-gateway-frame-bg)';
  return ZONE_TONE_STYLE[on].fill;
}

const pts = (route: BpPoint[]): Point[] => route.map(([x, y]) => ({ x, y }));

// Where along a route (0 to 1) the point nearest `p` lies, measured on
// the right-angle route the packet follows.
export function routeFraction(route: BpPoint[], p: BpPoint): number {
  const r = orthogonalRoute(pts(route));
  const total = routeLength(r) || 1;
  let walked = 0;
  let best = { d: Infinity, at: 0 };
  for (let i = 1; i < r.length; i++) {
    const a = r[i - 1];
    const b = r[i];
    const len = Math.hypot(b.x - a.x, b.y - a.y);
    const t = len === 0 ? 0 : Math.max(0, Math.min(1, ((p[0] - a.x) * (b.x - a.x) + (p[1] - a.y) * (b.y - a.y)) / (len * len)));
    const q = { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
    const d = Math.hypot(p[0] - q.x, p[1] - q.y);
    if (d < best.d) best = { d, at: (walked + len * t) / total };
    walked += len;
  }
  return best.at;
}

export const DEFAULT_PACKET_SPEED = 210;

// Seconds a packet needs for its whole route at `speed` px/s.
export function travelTime(route: BpPoint[], speed = DEFAULT_PACKET_SPEED): number {
  return routeLength(orthogonalRoute(pts(route))) / speed;
}

// Seconds into the loop at which a packet that sets off at `start` reaches
// the point of its route nearest `p`. Use it to time a node's pulse.
export function arrivalTime(route: BpPoint[], p: BpPoint, start = 0, speed = DEFAULT_PACKET_SPEED): number {
  return Math.round((start + routeFraction(route, p) * travelTime(route, speed)) * 100) / 100;
}

function Pill({ text, x, y, tone = 'muted' }: { text: string; x: number; y: number; tone?: 'muted' | 'accent' }) {
  const w = Math.ceil(estimateTextWidth(text, 10.5) * 1.06 + 16);
  return (
    <foreignObject x={x - w} y={y - 10} width={w} height={20} className="bp-pill">
      <ForeignDiv
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          boxSizing: 'border-box',
          border: `1px solid ${tone === 'accent' ? 'color-mix(in oklab, var(--diagram-accent-blue) 50%, transparent)' : 'var(--diagram-border)'}`,
          borderRadius: '2px',
          background: 'var(--diagram-canvas)',
          color: tone === 'accent' ? 'var(--diagram-accent-blue-text)' : 'var(--diagram-muted)',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          fontSize: '10.5px',
          fontWeight: 650,
          lineHeight: 1,
          whiteSpace: 'nowrap',
        }}
      >
        {text}
      </ForeignDiv>
    </foreignObject>
  );
}

export function pillWidth(text: string): number {
  return Math.ceil(estimateTextWidth(text, 10.5) * 1.06 + 16);
}

function BpNodeView({ node, index }: { node: BpNode; index: number }) {
  const pillW = node.pill ? pillWidth(node.pill) + 10 : 0;
  const lines = [node.title ?? '', ...(node.detail ? node.detail.split('\n') : [])];
  return (
    <g
      className="bp-node bp-enter"
      data-kind={node.kind}
      data-node-id={node.id}
      data-title={node.title ?? node.id}
      data-detail={node.detail ? node.detail.replace(/\n/g, ' ') : undefined}
      data-kind-label={ROLE_STYLE[node.kind].label}
      data-note={node.note}
      data-rank={index}
      style={{ animationDelay: `${Math.min(index, 14) * 35}ms` }}
    >
      <NodeShape x={node.x} y={node.y} width={node.w} height={node.h} kind={node.kind} emphasis={node.emphasis} />
      {node.pulse !== undefined && (
        <rect
          className="bp-pulse"
          x={node.x - 2}
          y={node.y - 2}
          width={node.w + 4}
          height={node.h + 4}
          rx={4}
          style={{ animationDelay: `${node.pulse}s` }}
        />
      )}
      <g transform={`translate(${node.x}, ${node.y})`}>
        {node.content ? (
          <foreignObject x={0} y={0} width={node.w - pillW} height={node.h}>
            <ForeignDiv className="bp-content" style={{ width: '100%', height: '100%', boxSizing: 'border-box' }}>
              {node.content}
            </ForeignDiv>
          </foreignObject>
        ) : (
          <NodeLabel
            width={node.w - pillW}
            height={node.h}
            lines={lines}
            kind={node.kind}
            emphasis={node.emphasis}
            tag={node.tag}
            glyph={node.icon}
            outcomes={node.outcomes}
            step={node.step}
          />
        )}
      </g>
      {node.pill && <Pill text={node.pill} tone={node.pillTone} x={node.x + node.w - 10} y={node.y + node.h / 2} />}
    </g>
  );
}

function BpZoneFrame({ zone }: { zone: BpZone }) {
  const paint = zonePaint(zone.tone);
  return (
    <rect
      className="bp-zone"
      data-zone={zone.id}
      x={zone.x}
      y={zone.y}
      width={zone.w}
      height={zone.h}
      rx={4}
      style={{ fill: paint.fill, stroke: paint.stroke, strokeWidth: zone.tone === 'gateway' ? 1.5 : 1.25, strokeDasharray: paint.dash }}
    />
  );
}

function BpZoneHeader({ zone }: { zone: BpZone }) {
  const paint = zonePaint(zone.tone);
  const glyph = zone.icon ?? paint.glyph;
  const toneWord = paint.label;
  if (zone.header === 'inside') {
    return (
      <foreignObject x={zone.x + 12} y={zone.y + 8} width={zone.w - 24} height={26} className="bp-zone-header">
        <ForeignDiv
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '7px',
            height: '100%',
            fontFamily: 'var(--font-sans), system-ui, sans-serif',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
          }}
        >
          {glyph && (
            <span style={{ display: 'inline-flex', color: paint.accent }}>
              <Glyph name={glyph} size={15} strokeWidth={2} />
            </span>
          )}
          {toneWord && <span style={{ color: paint.accent, fontSize: '10.5px', fontWeight: 700 }}>{toneWord}</span>}
          <span style={{ color: 'var(--diagram-text)', fontSize: '12.5px', fontWeight: 680, letterSpacing: '-0.01em' }}>{zone.label}</span>
          {zone.sublabel && (
            <span style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', color: 'var(--diagram-muted)', fontSize: '11.5px', fontWeight: 500 }}>
              {zone.sublabel}
            </span>
          )}
        </ForeignDiv>
      </foreignObject>
    );
  }
  const text = `${toneWord ?? ''} ${zone.label}`;
  const w = Math.min(zone.w - 24, Math.ceil(estimateTextWidth(text, 11.5) + (glyph ? 18 : 0) + 22));
  return (
    <foreignObject x={zone.x + 12} y={zone.y - 11} width={w} height={22} className="bp-zone-header">
      <ForeignDiv
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          gap: '6px',
          padding: '0 7px',
          boxSizing: 'border-box',
          border: `1.25px solid ${paint.stroke}`,
          borderRadius: '2px',
          background: 'var(--diagram-canvas)',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          lineHeight: 1,
        }}
      >
        {glyph && (
          <span style={{ display: 'inline-flex', color: paint.accent }}>
            <Glyph name={glyph} size={12} strokeWidth={2.2} />
          </span>
        )}
        {toneWord && <span style={{ color: paint.accent, fontSize: '10.5px', fontWeight: 700 }}>{toneWord}</span>}
        <span style={{ color: 'var(--diagram-text)', fontSize: '11.5px', fontWeight: 600 }}>{zone.label}</span>
      </ForeignDiv>
    </foreignObject>
  );
}

function BpEdgeLabel({ edge }: { edge: BpEdge }) {
  if (!edge.label) return null;
  const route = orthogonalRoute(pts(edge.points));
  let at = edge.labelAt;
  if (!at) {
    // Middle of the longest segment.
    let best = { len: -1, x: 0, y: 0 };
    for (let i = 1; i < route.length; i++) {
      const len = Math.hypot(route[i].x - route[i - 1].x, route[i].y - route[i - 1].y);
      if (len > best.len) best = { len, x: (route[i].x + route[i - 1].x) / 2, y: (route[i].y + route[i - 1].y) / 2 };
    }
    at = [best.x, best.y];
  }
  const w = Math.ceil(estimateTextWidth(edge.label, 11.5) * 1.03 + 14);
  const anchor = edge.labelAnchor ?? 'middle';
  const x = anchor === 'middle' ? at[0] - w / 2 : anchor === 'end' ? at[0] - w : at[0];
  const live = edge.style === 'live';
  return (
    <foreignObject
      className="bp-edge-label bp-enter"
      data-edge-label=""
      data-from={edge.from}
      data-to={edge.to}
      x={x}
      y={at[1] - 10}
      width={w}
      height={20}
    >
      <ForeignDiv
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: anchor === 'middle' ? 'center' : anchor === 'end' ? 'flex-end' : 'flex-start',
          padding: '0 6px',
          boxSizing: 'border-box',
          background: labelFill(edge.labelOn),
          borderRadius: '2px',
          color: live ? 'var(--diagram-accent-blue-text)' : 'var(--diagram-edge-label)',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          fontSize: '11.5px',
          fontWeight: live ? 640 : 560,
          lineHeight: 1,
          whiteSpace: 'nowrap',
        }}
      >
        {edge.label}
      </ForeignDiv>
    </foreignObject>
  );
}

function BpBrandMark({ brand }: { brand: BpBrand }) {
  const def = connectorIconDefinitions[brand.id];
  const size = brand.size ?? 18;
  return (
    <g className="bp-brand-item bp-enter">
      <rect
        x={brand.x}
        y={brand.y}
        width={size + 10}
        height={size + 10}
        rx={3}
        style={{ fill: 'var(--diagram-brand-tile)', stroke: 'var(--diagram-border)', strokeWidth: 1 }}
      />
      {def ? (
        <image
          className="bp-brand"
          data-monochrome={def.monochrome ? 'true' : undefined}
          href={`${basePath}/connector-icons/${def.target}`}
          x={brand.x + 5}
          y={brand.y + 5}
          width={size}
          height={size}
        />
      ) : (
        <text
          x={brand.x + (size + 10) / 2}
          y={brand.y + (size + 10) / 2 + 3.5}
          textAnchor="middle"
          style={{ fill: 'var(--diagram-text)', fontSize: 9.5, fontWeight: 800, fontFamily: 'var(--font-mono), ui-monospace, monospace' }}
        >
          {(brand.label ?? brand.id).slice(0, 2).toUpperCase()}
        </text>
      )}
      {brand.label && (
        <text
          x={brand.x + size + 16}
          y={brand.y + (size + 10) / 2 + 4}
          style={{ fill: 'var(--diagram-text)', fontSize: 11.5, fontWeight: 560, fontFamily: 'var(--font-sans), system-ui, sans-serif' }}
        >
          {brand.label}
        </text>
      )}
    </g>
  );
}

function BpTextView({ t }: { t: BpText }) {
  const color = t.tone === 'accent' ? 'var(--diagram-accent-blue-text)' : t.tone === 'text' ? 'var(--diagram-text)' : 'var(--diagram-muted)';
  return (
    <text
      className="bp-text bp-enter"
      x={t.x}
      y={t.y}
      textAnchor={t.anchor ?? 'start'}
      style={{
        fill: color,
        fontFamily: 'var(--font-sans), system-ui, sans-serif',
        fontSize: t.size ?? 11.5,
        fontWeight: t.weight ?? 600,
        letterSpacing: t.caps ? '0.08em' : undefined,
        textTransform: t.caps ? 'uppercase' : undefined,
      }}
    >
      {t.text}
    </text>
  );
}

function BpPacketView({ packet, name }: { packet: BpPacket; name: string }) {
  const d = smoothPath(pts(packet.route));
  const size = packet.size ?? (packet.shape === 'bar' ? 4 : 7);
  const shape = packet.shape ?? 'dot';
  return (
    <path
      className={`bp-packet ${name}`}
      data-shape={shape}
      d={d}
      pathLength={1}
      style={{
        fill: 'none',
        stroke: PACKET_TONE[packet.tone ?? 'accent'],
        strokeWidth: size,
        strokeLinecap: shape === 'square' ? 'square' : 'round',
        strokeDasharray: shape === 'bar' ? '0.012 1.008' : '0 1.02',
      }}
    />
  );
}

// One keyframes block per packet: hidden until it sets off, moving at the
// layout's speed, gone when it arrives. All packets and pulses share the
// layout's loop, so they stay in step.
function packetCss(id: string, layout: BpLayout): string {
  const loop = layout.loop ?? 8;
  const speed = layout.speed ?? DEFAULT_PACKET_SPEED;
  const pct = (t: number) => `${Math.max(0, Math.min(100, (t / loop) * 100)).toFixed(2)}%`;
  const rules: string[] = [];
  (layout.packets ?? []).forEach((packet, i) => {
    const start = packet.start ?? 0;
    const end = Math.min(loop * 0.98, start + travelTime(packet.route, speed));
    const name = `bp-${id}-p${i}`;
    rules.push(
      `@keyframes ${name}{0%{stroke-dashoffset:1.02;opacity:0}${pct(start)}{stroke-dashoffset:1.02;opacity:0}${pct(start + 0.06)}{opacity:1}${pct(end)}{stroke-dashoffset:0.02;opacity:1}${pct(Math.min(loop, end + 0.25))}{stroke-dashoffset:0.02;opacity:0}100%{stroke-dashoffset:0.02;opacity:0}}`,
      `[data-motion='on'][data-inview='true'] .${name}{animation:${name} ${loop}s linear infinite}`,
    );
  });
  return rules.length > 0 ? `@media (prefers-reduced-motion: no-preference){${rules.join('')}}` : '';
}

function BlueprintSvg({ id, layout, ariaLabel, className }: { id: string; layout: BpLayout; ariaLabel: string; className: string }) {
  const loop = layout.loop ?? 8;
  const css = packetCss(id, layout);
  return (
    <svg
      className={`bp-svg ${className}`}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      role="img"
      aria-label={ariaLabel}
      data-viz-graph=""
      preserveAspectRatio="xMidYMid meet"
      style={{ display: 'block', margin: '0 auto', width: '100%', height: 'auto', maxWidth: layout.width, ['--bp-loop' as string]: `${loop}s` }}
    >
      {css && <style>{css}</style>}
      <g className="viz-zoom-layer">
      <g className="bp-zones">
        {(layout.zones ?? []).map((zone) => (
          <BpZoneFrame key={zone.id} zone={zone} />
        ))}
      </g>
      <g className="bp-edges">
        {layout.edges.map((edge, i) => (
          <EdgeLine
            key={i}
            className="bp-edge bp-enter"
            points={pts(edge.points)}
            style={edge.style ?? 'solid'}
            arrowStart={edge.arrowStart}
            arrowEnd={edge.arrowEnd ?? true}
            startDot={edge.startDot ? 'var(--diagram-role-connector)' : undefined}
            flow={edge.flow ?? edge.style === 'live'}
            attrs={{ 'data-edge': '', 'data-from': edge.from, 'data-to': edge.to, 'data-rank': i, 'data-label': edge.label }}
          />
        ))}
      </g>
      <g className="bp-packets" aria-hidden="true">
        {(layout.packets ?? []).map((packet, i) => (
          <BpPacketView key={i} packet={packet} name={`bp-${id}-p${i}`} />
        ))}
      </g>
      <g className="bp-zone-headers">
        {(layout.zones ?? []).map((zone) => (
          <BpZoneHeader key={zone.id} zone={zone} />
        ))}
      </g>
      <g className="bp-nodes">
        {layout.nodes.map((node, i) => (
          <BpNodeView key={node.id} node={node} index={i} />
        ))}
      </g>
      <g className="bp-labels">
        {layout.edges.map((edge, i) => (
          <BpEdgeLabel key={i} edge={edge} />
        ))}
      </g>
      {(layout.brands ?? []).map((brand) => (
        <BpBrandMark key={`${brand.id}-${brand.x}-${brand.y}`} brand={brand} />
      ))}
      {(layout.texts ?? []).map((t, i) => (
        <BpTextView key={i} t={t} />
      ))}
      </g>
    </svg>
  );
}

export type { BpStep, BpWalk } from './blueprint-steps';

// The nodes, edges and frames of a layout in the shapes the phone list and
// the text version take, so both always say what the drawing shows: a
// node belongs to the smallest frame its center sits in.
function outlineOf(layout: BpLayout): { nodes: ResolvedNode[]; edges: ResolvedEdge[]; zones: OutlineZone[] } {
  const frames = (layout.zones ?? []).map((z) => ({ z, area: z.w * z.h }));
  const zoneOf = (n: BpNode) => {
    const cx = n.x + n.w / 2;
    const cy = n.y + n.h / 2;
    const hits = frames.filter(({ z }) => cx >= z.x && cx <= z.x + z.w && cy >= z.y && cy <= z.y + z.h);
    hits.sort((a, b) => a.area - b.area);
    return hits[0]?.z.id;
  };
  const rank = (id: string) => {
    const i = layout.order?.indexOf(id) ?? -1;
    return i < 0 ? Number.MAX_SAFE_INTEGER : i;
  };
  const listed = layout.order ? [...layout.nodes].sort((a, b) => rank(a.id) - rank(b.id) || a.y - b.y || a.x - b.x) : layout.nodes;
  const nodes: ResolvedNode[] = listed.map((n) => ({
    id: n.id,
    kind: n.kind,
    emphasis: Boolean(n.emphasis) || n.kind === 'gateway',
    lines: [n.title ?? n.id, ...(n.detail ? n.detail.split('\n') : [])],
    tag: n.tag,
    glyph: n.icon,
    outcomes: n.outcomes,
    note: n.note,
    zone: zoneOf(n),
    width: n.w,
    height: n.h,
    x: n.x + n.w / 2,
    y: n.y + n.h / 2,
  }));
  const seen = new Set<string>();
  const edges: ResolvedEdge[] = [];
  for (const e of layout.edges) {
    if (!e.from || !e.to) continue;
    const key = `${e.from}>${e.to}>${e.label ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const variant =
      e.arrowStart && (e.arrowEnd ?? true)
        ? 'bidirectional'
        : e.style === 'dashed' || e.style === 'dotted' || e.style === 'block'
          ? e.style
          : 'solid';
    edges.push({ from: e.from, to: e.to, label: e.label, variant, emphasis: e.style === 'live', points: [] });
  }
  const zones: OutlineZone[] = (layout.zones ?? [])
    .map((z) => ({
      id: z.id,
      label: z.sublabel ? `${z.label} (${z.sublabel})` : z.label,
      tone: z.tone === 'gateway' || z.tone === 'plain' ? undefined : z.tone,
      members: nodes.filter((n) => n.zone === z.id).map((n) => n.id),
    }))
    .filter((z) => z.members.length > 0);
  return { nodes, edges, zones };
}

export interface BlueprintProps {
  // Short stable id, unique on the page (names the packet keyframes).
  id: string;
  // Accessible name of the drawing, and the expanded view's title.
  title: string;
  caption?: string;
  wide: BpLayout;
  // A portrait drawing for phones. Without one, phones get the list view
  // built from the same nodes and edges.
  narrow?: BpLayout;
  legend?: LegendItem[];
  // Requests a reader can step through (lights each step's path).
  walks?: BpWalk[];
  walkLabel?: string;
  // Extra text after the generated text version (rarely needed).
  textExtra?: React.ReactNode;
}

function WalkText({ walks }: { walks: BpWalk[] }) {
  return (
    <>
      {walks.map((w) => (
        <div key={w.label} className="diagram-text-group">
          <p className="diagram-text-zone">{w.label}, step by step</p>
          <ol>
            {w.steps.map((s, i) => (
              <li key={i}>
                <strong>{s.title}</strong>: {s.text}
              </li>
            ))}
          </ol>
        </div>
      ))}
    </>
  );
}

export function Blueprint({ id, title, caption, wide, narrow, legend, walks, walkLabel, textExtra }: BlueprintProps) {
  const outline = outlineOf(wide);
  const hasWalks = Boolean(walks && walks.length > 0);
  return (
    <DiagramLightbox
      caption={caption}
      naturalWidth={wide.width}
      naturalHeight={wide.height}
      ariaLabel={title}
      mobile="stack"
      className="diagram-blueprint"
      mobileFallback={
        narrow ? (
          <div className="diagram-portrait">
            <BlueprintSvg id={`${id}n`} layout={narrow} ariaLabel={title} className="bp-portrait" />
          </div>
        ) : (
          <FlowStack nodes={outline.nodes} edges={outline.edges} zones={outline.zones} direction="TB" numbered={false} ordered={Boolean(wide.order)} ariaLabel={title} />
        )
      }
      controls={hasWalks ? <BlueprintSteps walks={walks!} label={walkLabel} /> : undefined}
      legend={legend && legend.length > 0 ? <DiagramLegend items={legend} /> : undefined}
      textAlternative={
        <FlowOutline nodes={outline.nodes} edges={outline.edges} zones={outline.zones} direction="TB" numbered={false} ordered={Boolean(wide.order)}>
          {hasWalks && <WalkText walks={walks!} />}
          {textExtra}
        </FlowOutline>
      }
    >
      <BlueprintSvg id={`${id}w`} layout={wide} ariaLabel={title} className="bp-landscape" />
    </DiagramLightbox>
  );
}

// Several views of one subject, one idea each ("How it runs", "Credentials",
// "Files and records"), behind tabs. The tabs are radio buttons, so they work
// before any script loads and with the keyboard (arrow keys); every view is
// in the page, so search and print see all of them.
export interface BlueprintView extends Omit<BlueprintProps, 'id'> {
  // Tab label.
  label: string;
}

export function BlueprintViews({ id, views, label = 'View' }: { id: string; views: BlueprintView[]; label?: string }) {
  const name = `bpv-${id}`;
  return (
    <div className="bp-views" data-count={views.length}>
      {views.map((v, i) => (
        <input key={v.label} type="radio" name={name} id={`${name}-${i}`} defaultChecked={i === 0} className="bp-views-radio" />
      ))}
      <div className="bp-views-tabs" role="presentation">
        <span className="bp-views-label">{label}</span>
        {views.map((v, i) => (
          <label key={v.label} htmlFor={`${name}-${i}`} className="bp-views-tab">
            {v.label}
          </label>
        ))}
      </div>
      <div className="bp-views-panels">
        {views.map((v, i) => (
          <div key={v.label} className="bp-view">
            <Blueprint id={`${id}${i}`} {...v} />
          </div>
        ))}
      </div>
    </div>
  );
}

// Small HTML helpers for custom node bodies.
export function BpRows({ rows }: { rows: { outcome?: Outcome; text: React.ReactNode }[] }) {
  return (
    <span style={{ display: 'flex', flexDirection: 'column', gap: '6px', marginTop: '6px' }}>
      {rows.map((row, i) => (
        <span key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '7px', fontSize: '12px', lineHeight: 1.35, color: 'var(--diagram-muted)' }}>
          {row.outcome && (
            <span style={{ flex: '0 0 auto' }}>
              <OutcomeChip outcome={row.outcome} />
            </span>
          )}
          <span style={{ paddingTop: row.outcome ? '3px' : 0 }}>{row.text}</span>
        </span>
      ))}
    </span>
  );
}

// A card body that lists several agents with their brand marks, for a node
// that stands for a group ("Actors": Claude Code, Codex, ...). Use it as a
// node's `content`; the node keeps its title for tooltips and the text
// version.
export function BpAgentList({ title, agents, footnote }: { title: string; agents: { id: string; label: string }[]; footnote?: string }) {
  return (
    <span style={{ display: 'flex', flexDirection: 'column', gap: '6px', padding: '10px 12px 10px 15px', fontFamily: 'var(--font-sans), system-ui, sans-serif' }}>
      <span style={{ color: 'var(--diagram-text)', fontSize: '13.5px', fontWeight: 650, letterSpacing: '-0.01em', lineHeight: 1.25 }}>{title}</span>
      <span style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
        {agents.map((a) => {
          const def = connectorIconDefinitions[a.id];
          return (
            <span key={a.id} style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--diagram-text)', fontSize: '12.5px', fontWeight: 560 }}>
              <span
                aria-hidden
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  width: '22px',
                  height: '22px',
                  flex: '0 0 auto',
                  borderRadius: '3px',
                  border: '1px solid var(--diagram-border)',
                  background: 'var(--diagram-brand-tile)',
                }}
              >
                {def ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img
                    className="bp-brand"
                    data-monochrome={def.monochrome ? 'true' : undefined}
                    src={`${basePath}/connector-icons/${def.target}`}
                    alt=""
                    width={15}
                    height={15}
                    style={{ display: 'block' }}
                  />
                ) : null}
              </span>
              {a.label}
            </span>
          );
        })}
      </span>
      {footnote && <span style={{ color: 'var(--diagram-muted)', fontSize: '12px', lineHeight: 1.35 }}>{footnote}</span>}
    </span>
  );
}
