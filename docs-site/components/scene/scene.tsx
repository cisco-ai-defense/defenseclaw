import * as React from 'react';
import { curveBumpX, curveBumpY, curveLinear, curveNatural, line } from 'd3-shape';
import { connectorIconDefinitions } from '@/data/connector-icons';
import { DiagramLightbox } from '../diagram/lightbox';
import { FlowOutline, FlowStack, type OutlineZone, type ResolvedEdge, type ResolvedNode } from '../diagram/flow';
import { DiagramLegend, type LegendItem } from '../visual/legend';
import { Glyph } from '../visual/primitives';
import { OUTCOME_STYLE, ROLE_STYLE, ZONE_TONE_STYLE, zoneStroke, type EdgeVariant } from '../visual/tokens';
import { arrowHeadPath, estimateTextWidth } from '../visual/geometry';
import { SceneControls } from './controls';
import s from './scene.module.css';
import type {
  PacketTone,
  SceneLayout,
  SceneNode,
  ScenePacket,
  ScenePath,
  ScenePoint,
  SceneRegion,
  SceneStep,
} from './types';

export type * from './types';

// Scenes (DESIGN.md section 9): a diagram drawn as places, glyph-led nodes
// and curved paths, with the data that moves along them. The server
// renders the whole drawing. Packets move with SVG animation (SMIL), so
// they need no script; the control bar (controls.tsx) pauses them, steps
// through the story, and stops them out of view. Under reduced motion
// nothing moves: every packet with a `rest` point is drawn there instead,
// and the drawing carries the whole meaning.

const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? '';
const SANS = 'var(--font-sans), ui-sans-serif, system-ui, sans-serif';
const MONO = 'var(--font-mono), ui-monospace, monospace';
const SPEED = 170;

export function toneColor(tone: PacketTone): string {
  if (tone === 'allow' || tone === 'alert' || tone === 'block') return OUTCOME_STYLE[tone].color;
  if (tone === 'accent' || tone === 'gateway') return 'var(--diagram-accent-blue)';
  return ROLE_STYLE[tone].accent;
}

const roleColor = (node: SceneNode) =>
  node.tone ? OUTCOME_STYLE[node.tone].color : node.role === 'gateway' ? 'var(--diagram-accent-blue)' : ROLE_STYLE[node.role].accent;
const mix = (color: string, pct: number, base = 'var(--diagram-canvas)') => `color-mix(in oklab, ${color} ${pct}%, ${base})`;

// ---------- geometry ----------

const CURVES = { bumpX: curveBumpX, bumpY: curveBumpY, natural: curveNatural, linear: curveLinear } as const;

function curveOf(path: ScenePath) {
  if (path.curve) return path.curve;
  const [a, b] = [path.points[0], path.points[path.points.length - 1]];
  return Math.abs(b[0] - a[0]) >= Math.abs(b[1] - a[1]) ? 'bumpX' : 'bumpY';
}

function pathD(points: readonly ScenePoint[], curve: keyof typeof CURVES): string {
  return line<ScenePoint>()
    .x((p) => p[0])
    .y((p) => p[1])
    .curve(CURVES[curve])(points as ScenePoint[]) ?? '';
}

function polyLength(points: readonly ScenePoint[]): number {
  let total = 0;
  for (let i = 1; i < points.length; i++) total += Math.hypot(points[i][0] - points[i - 1][0], points[i][1] - points[i - 1][1]);
  return total;
}

function endDirection(points: readonly ScenePoint[], curve: keyof typeof CURVES): { x: number; y: number } {
  const a = points[points.length - 2];
  const b = points[points.length - 1];
  if (curve === 'bumpX') return { x: Math.sign(b[0] - a[0]) || 1, y: 0 };
  if (curve === 'bumpY') return { x: 0, y: Math.sign(b[1] - a[1]) || 1 };
  const len = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
  return { x: (b[0] - a[0]) / len, y: (b[1] - a[1]) / len };
}

const ARROW = 7;

// The stroke stops at the arrowhead's base, so the line never shows
// through its point.
function strokePoints(points: readonly ScenePoint[], dir: { x: number; y: number }, arrow: boolean): ScenePoint[] {
  if (!arrow) return [...points];
  const out = [...points];
  const [x, y] = out[out.length - 1];
  out[out.length - 1] = [x - dir.x * (ARROW - 1), y - dir.y * (ARROW - 1)];
  return out;
}

function inside(region: SceneRegion, p: ScenePoint): boolean {
  return p[0] >= region.x && p[0] <= region.x + region.w && p[1] >= region.y && p[1] <= region.y + region.h;
}

// The fill a label sits on, so its halo matches the ground under it.
function groundAt(layout: SceneLayout, p: ScenePoint): string {
  const places = (layout.regions ?? []).filter((r) => (r.kind ?? 'place') === 'place' && inside(r, p)).sort((a, b) => a.w * a.h - b.w * b.h);
  const place = places[0];
  if (!place) return 'var(--diagram-canvas)';
  return place.tone && place.tone !== 'accent' ? ZONE_TONE_STYLE[place.tone].fill : 'var(--sc-place)';
}

// ---------- marks ----------

interface MarkBox {
  hw: number;
  hh: number;
}

function markBox(node: SceneNode): MarkBox {
  const form = node.form ?? 'badge';
  if (form === 'hub') {
    const d = node.size ?? 60;
    return { hw: d / 2 + 9, hh: d / 2 + 9 };
  }
  if (form === 'store') return { hw: 21, hh: 24 };
  if (form === 'file') return { hw: 17, hh: 21 };
  if (form === 'gate') {
    const size = node.size ?? 40;
    return { hw: size / 2 + 2, hh: size / 2 + 2 };
  }
  const size = node.size ?? (form === 'endpoint' ? 30 : 38);
  return { hw: size / 2, hh: size / 2 };
}

function Mark({ node }: { node: SceneNode }) {
  const form = node.form ?? 'badge';
  const color = roleColor(node);
  const glyph = node.glyph ?? ROLE_STYLE[node.role].glyph;
  const { x, y } = node;
  if (form === 'hub') {
    const d = node.size ?? 60;
    const r = d / 2;
    return (
      <g className={s.mark}>
        <circle cx={x} cy={y} r={r + 9} className={s.hubHalo} />
        <circle cx={x} cy={y} r={r} className={s.hubCore} />
        <circle cx={x} cy={y} r={r - 5} className={s.hubInner} />
        <Glyph name={glyph} size={Math.round(d * 0.42)} strokeWidth={1.75} x={x - Math.round(d * 0.21)} y={y - Math.round(d * 0.21)} style={{ color }} />
      </g>
    );
  }
  if (form === 'store') {
    const w = 42;
    const h = 46;
    const rx = w / 2;
    const ry = 6;
    const top = y - h / 2 + ry;
    const bottom = y + h / 2 - ry;
    const left = x - rx;
    const right = x + rx;
    const band = (yy: number) => `M ${left} ${yy} A ${rx} ${ry} 0 0 0 ${right} ${yy}`;
    return (
      <g className={s.mark} style={{ ['--sc-role' as string]: color }}>
        <path
          className={s.storeBody}
          d={`M ${left} ${top} L ${left} ${bottom} A ${rx} ${ry} 0 0 0 ${right} ${bottom} L ${right} ${top}`}
        />
        <path className={s.storeBand} d={band(top + (bottom - top) / 3)} />
        <path className={s.storeBand} d={band(top + ((bottom - top) * 2) / 3)} />
        <ellipse className={s.storeLid} cx={x} cy={top} rx={rx} ry={ry} />
      </g>
    );
  }
  if (form === 'file') {
    const w = 34;
    const h = 42;
    const fold = 10;
    const l = x - w / 2;
    const t = y - h / 2;
    return (
      <g className={s.mark} style={{ ['--sc-role' as string]: color }}>
        <path className={s.fileBody} d={`M ${l} ${t + 3} Q ${l} ${t} ${l + 3} ${t} L ${l + w - fold} ${t} L ${l + w} ${t + fold} L ${l + w} ${t + h - 3} Q ${l + w} ${t + h} ${l + w - 3} ${t + h} L ${l + 3} ${t + h} Q ${l} ${t + h} ${l} ${t + h - 3} Z`} />
        <path className={s.fileFold} d={`M ${l + w - fold} ${t} L ${l + w - fold} ${t + fold} L ${l + w} ${t + fold}`} />
        <path className={s.fileLines} d={`M ${l + 7} ${t + 17} h 12 M ${l + 11} ${t + 23} h 13 M ${l + 11} ${t + 29} h 9 M ${l + 7} ${t + 35} h 15`} />
      </g>
    );
  }
  if (form === 'gate') {
    const size = node.size ?? 40;
    const h = size / 2 + 2;
    const gs = Math.round(size * 0.42);
    return (
      <g className={s.mark} style={{ ['--sc-role' as string]: color }}>
        <path className={s.tile} strokeLinejoin="round" d={`M ${x} ${y - h} L ${x + h} ${y} L ${x} ${y + h} L ${x - h} ${y} Z`} />
        <Glyph name={glyph} size={gs} strokeWidth={2} x={x - gs / 2} y={y - gs / 2} style={{ color }} />
      </g>
    );
  }
  const size = node.size ?? (form === 'endpoint' ? 30 : 38);
  const round = form === 'person' || form === 'endpoint';
  const g = Math.round(size * (form === 'endpoint' ? 0.5 : 0.47));
  return (
    <g className={s.mark} style={{ ['--sc-role' as string]: color }}>
      {round ? (
        <circle cx={x} cy={y} r={size / 2} className={form === 'endpoint' ? s.endpoint : s.tile} />
      ) : (
        <rect x={x - size / 2} y={y - size / 2} width={size} height={size} rx={size * 0.28} className={s.tile} />
      )}
      <Glyph name={glyph} size={g} strokeWidth={1.9} x={x - g / 2} y={y - g / 2} style={{ color }} />
    </g>
  );
}

function FocusRing({ node }: { node: SceneNode }) {
  const { hw, hh } = markBox(node);
  const round = node.form === 'hub' || node.form === 'person' || node.form === 'endpoint' || node.form === 'gate';
  return round ? (
    <circle className={s.focusRing} cx={node.x} cy={node.y} r={hw + 5} />
  ) : (
    <rect className={s.focusRing} x={node.x - hw - 5} y={node.y - hh - 5} width={hw * 2 + 10} height={hh * 2 + 10} rx={12} />
  );
}

const TITLE = 13.5;
const DETAIL = 12;
const LINE = 15.5;

function NodeLabel({ node }: { node: SceneNode }) {
  const at = node.labelAt ?? 'below';
  const { hw, hh } = markBox(node);
  const details = node.detail ? node.detail.split('\n') : [];
  const n = 1 + details.length;
  const block = TITLE + (n - 1) * LINE;
  let x = node.x;
  let y0 = node.y;
  let anchor: 'start' | 'middle' | 'end' = 'middle';
  if (at === 'right' || at === 'left') {
    anchor = at === 'right' ? 'start' : 'end';
    x = at === 'right' ? node.x + hw + 12 : node.x - hw - 12;
    y0 = node.y - block / 2 + TITLE * 0.78;
  } else if (at === 'below') {
    y0 = node.y + hh + 10 + TITLE * 0.8;
  } else {
    y0 = node.y - hh - 10 - (n - 1) * LINE - 3;
  }
  const brands = node.brands ?? [];
  const brandY = y0 + (n - 1) * LINE + 9;
  const outcomes = node.outcomes ?? [];
  const chipW = (word: string) => Math.ceil(estimateTextWidth(word, 11) + 30);
  const chipsW = outcomes.reduce((sum, o) => sum + chipW(o.word) + 5, -5);
  const chipY = y0 + (n - 1) * LINE + 9;
  // Chip positions, wrapped after `outcomesPerRow`.
  const per = node.outcomesPerRow ?? Math.max(1, outcomes.length);
  const chips: { o: (typeof outcomes)[number]; cx: number; cy: number; w: number }[] = [];
  {
    let cx = anchor === 'start' ? x : anchor === 'end' ? x - chipsW : x - chipsW / 2;
    outcomes.forEach((o, i) => {
      if (i > 0 && i % per === 0 && anchor === 'start') cx = x;
      const w = chipW(o.word);
      chips.push({ o, cx, cy: chipY + Math.floor(i / per) * 25, w });
      cx += w + 5;
    });
  }
  const brandStep = 22;
  const brandX0 = anchor === 'start' ? x : anchor === 'end' ? x - brands.length * brandStep + 4 : x - (brands.length * brandStep - 4) / 2;
  return (
    <g className={s.label}>
      <text x={x} y={y0} textAnchor={anchor} className={s.title} style={{ fontFamily: node.mono ? MONO : SANS, fontSize: node.mono ? TITLE - 1 : TITLE }}>
        {node.title}
      </text>
      {details.map((d, i) => (
        <text key={i} x={x} y={y0 + (i + 1) * LINE} textAnchor={anchor} className={s.detail} style={{ fontFamily: SANS, fontSize: DETAIL }}>
          {d}
        </text>
      ))}
      {chips.map(({ o, cx, cy, w }) => {
        const style = OUTCOME_STYLE[o.tone];
        return (
          <g key={o.word}>
            <rect x={cx} y={cy} width={w} height={20} rx={10} style={{ fill: mix(style.color, 10, 'var(--surface-raised, var(--diagram-canvas))'), stroke: mix(style.color, 55, 'var(--diagram-border)') }} className={s.outcome} />
            <Glyph name={style.glyph} size={11} strokeWidth={2.4} x={cx + 8} y={cy + 4.5} style={{ color: style.color }} />
            <text x={cx + 23} y={cy + 14} className={s.outcomeText} style={{ fill: style.color, fontFamily: SANS }}>
              {o.word}
            </text>
          </g>
        );
      })}
      {brands.map((id, i) => {
        const def = connectorIconDefinitions[id];
        if (!def) return null;
        return (
          <g key={id}>
            <rect x={brandX0 + i * brandStep} y={brandY} width={18} height={18} rx={4} className={s.brandTile} />
            <image
              className="bp-brand"
              data-monochrome={def.monochrome ? 'true' : undefined}
              href={`${basePath}/connector-icons/${def.target}`}
              x={brandX0 + i * brandStep + 3}
              y={brandY + 3}
              width={12}
              height={12}
            />
          </g>
        );
      })}
    </g>
  );
}

function NodeView({ node, index, pulses, loop }: { node: SceneNode; index: number; pulses: { at: number; tone?: PacketTone }[]; loop: number }) {
  const { hw, hh } = markBox(node);
  const round = node.form === 'hub' || node.form === 'person' || node.form === 'endpoint' || node.form === 'gate';
  return (
    <g
      className={s.node}
      data-node-id={node.id}
      data-title={node.title}
      data-detail={node.detail ? node.detail.replace(/\n/g, ', ') : undefined}
      data-kind={node.role}
      data-kind-label={ROLE_STYLE[node.role].label}
      data-note={node.note}
      data-rank={index}
    >
      {pulses.map((p, i) => {
        const a = clamp01(p.at / loop);
        const b = clamp01((p.at + 0.18) / loop);
        const c = clamp01((p.at + 1.1) / loop);
        const color = p.tone ? toneColor(p.tone) : roleColor(node);
        const common = { className: s.pulse, style: { stroke: color }, opacity: 0 };
        const anims = (
          <>
            <animate attributeName="opacity" values="0;0;0.75;0;0" keyTimes={`0;${a};${b};${c};1`} dur={`${loop}s`} repeatCount="indefinite" />
            <animate attributeName="stroke-width" values="1.5;1.5;3.5;1;1" keyTimes={`0;${a};${b};${c};1`} dur={`${loop}s`} repeatCount="indefinite" />
          </>
        );
        return round ? (
          <circle key={i} cx={node.x} cy={node.y} r={hw + 3} {...common}>
            {anims}
          </circle>
        ) : (
          <rect key={i} x={node.x - hw - 3} y={node.y - hh - 3} width={hw * 2 + 6} height={hh * 2 + 6} rx={13} {...common}>
            {anims}
          </rect>
        );
      })}
      <Mark node={node} />
      {!node.hideLabel && <NodeLabel node={node} />}
      <FocusRing node={node} />
    </g>
  );
}

function RegionView({ region, layout }: { region: SceneRegion; layout: SceneLayout }) {
  const kind = region.kind ?? 'place';
  const tone = region.tone;
  const accent = tone === 'accent' ? 'var(--diagram-accent-blue)' : tone ? ZONE_TONE_STYLE[tone].accent : 'var(--diagram-muted)';
  const stroke =
    tone === 'accent'
      ? mix('var(--diagram-accent-blue)', 55, 'var(--diagram-border)')
      : tone
        ? zoneStroke(tone)
        : kind === 'place'
          ? 'var(--diagram-border)'
          : 'var(--diagram-border-strong)';
  const r = region.r ?? (kind === 'boundary' ? 16 : 22);
  const at = region.labelAt ?? (kind === 'place' ? 'corner' : 'top');
  const glyph = region.glyph;
  const labelW = estimateTextWidth(region.label, 12) + (glyph ? 20 : 0);
  const subW = region.sublabel ? estimateTextWidth(region.sublabel, 11.5) * 0.93 + 8 : 0;
  const total = labelW + subW;
  let lx = region.x + 18;
  let ly = region.y + 26;
  if (at === 'top' || at === 'bottom') {
    lx = region.x + region.w / 2 - total / 2;
    ly = at === 'top' ? region.y + 4 : region.y + region.h + 4;
  }
  const ground = at === 'corner' ? undefined : groundAt(layout, [region.x + region.w / 2, at === 'top' ? region.y - 4 : region.y + region.h + 4]);
  return (
    <g className={s.region} data-region={region.id} data-kind={kind}>
      <rect
        x={region.x}
        y={region.y}
        width={region.w}
        height={region.h}
        rx={r}
        className={kind === 'place' ? s.place : kind === 'boundary' ? s.boundary : s.beyond}
        style={{
          stroke,
          fill: kind === 'place' && tone && tone !== 'accent' ? ZONE_TONE_STYLE[tone].fill : undefined,
          strokeDasharray: kind === 'place' && tone && tone !== 'accent' ? ZONE_TONE_STYLE[tone].dash : undefined,
        }}
      />
      {region.label && ground && <rect x={lx - 8} y={ly - 13} width={total + 16} height={18} rx={9} style={{ fill: ground }} />}
      {glyph && <Glyph name={glyph} size={14} strokeWidth={2} x={lx} y={ly - 11} style={{ color: accent }} />}
      {region.label && (
      <text x={lx + (glyph ? 20 : 0)} y={ly} className={s.regionLabel} style={{ fontFamily: SANS, fill: tone === 'accent' ? 'var(--diagram-accent-blue-text)' : undefined }}>
        {region.label}
      </text>
      )}
      {region.tone && region.tone !== 'accent' && kind === 'place' && (
        <text
          x={region.x + region.w - 16}
          y={at === 'corner' && labelW + subW + estimateTextWidth(ZONE_TONE_STYLE[region.tone].label, 11) + 44 > region.w ? ly + 16 : ly}
          textAnchor="end" className={s.regionTone} style={{ fontFamily: SANS, fill: ZONE_TONE_STYLE[region.tone].accent }}>
          {ZONE_TONE_STYLE[region.tone].label}
        </text>
      )}
      {region.sublabel && (
        <text x={lx + labelW + 8} y={ly} className={s.regionSub} style={{ fontFamily: SANS }}>
          {region.sublabel}
        </text>
      )}
    </g>
  );
}

function pathPaint(style: ScenePath['style']): { className: string; dash?: string; color: string } {
  switch (style) {
    case 'live':
      return { className: s.live, color: 'var(--diagram-accent-blue)' };
    case 'reply':
      return { className: s.reply, dash: '4 4', color: 'var(--diagram-edge)' };
    case 'setup':
      return { className: s.setup, dash: '0.1 4.5', color: 'var(--diagram-edge)' };
    case 'block':
      return { className: s.block, color: 'var(--diagram-outcome-block)' };
    default:
      return { className: s.call, color: 'var(--diagram-edge)' };
  }
}

function PathView({ path, index }: { path: ScenePath; index: number }) {
  const curve = curveOf(path);
  const arrow = path.arrow ?? true;
  const dir = endDirection(path.points, curve);
  const d = pathD(strokePoints(path.points, dir, arrow), curve);
  const paint = pathPaint(path.style);
  const [tx, ty] = path.points[path.points.length - 1];
  return (
    <g className={s.path} data-edge="" data-from={path.from} data-to={path.to} data-rank={index} data-label={path.label}>
      <path d={d} className={paint.className} style={{ strokeDasharray: paint.dash }} />
      {path.style === 'live' && <path d={d} className={s.track} />}
      {arrow && <path d={arrowHeadPath({ x: tx, y: ty }, dir, ARROW, 3.6)} className={s.head} style={{ fill: paint.color }} />}
    </g>
  );
}

function PathLabel({ path, layout, index }: { path: ScenePath; layout: SceneLayout; index: number }) {
  if (!path.label) return null;
  let at = path.labelAt;
  if (!at) {
    const a = path.points[0];
    const b = path.points[path.points.length - 1];
    at = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2 - 8];
  }
  return (
    <text
      x={at[0]}
      y={at[1]}
      textAnchor={path.labelAnchor ?? 'middle'}
      className={`${s.pathLabel}${path.style === 'live' ? ` ${s.pathLabelLive}` : ''}`}
      data-edge-label=""
      data-from={path.from}
      data-to={path.to}
      data-rank={index}
      style={{ fontFamily: SANS, stroke: groundAt(layout, at) }}
    >
      {path.label}
    </text>
  );
}

// ---------- packets ----------

const clamp01 = (v: number) => Math.max(0, Math.min(1, v));
const fmt = (v: number) => Number(clamp01(v).toFixed(4));

function chipWidth(p: ScenePacket): number {
  const text = p.text ?? '';
  if (p.kind === 'verdict') return Math.ceil(estimateTextWidth(text, 11.5) + 36);
  const w = p.mono ? text.length * 11 * 0.6 : estimateTextWidth(text, 11);
  return Math.ceil(w + 30);
}

function PacketBody({ packet }: { packet: ScenePacket }) {
  const kind = packet.kind ?? 'chip';
  const tone = packet.tone ?? 'accent';
  const color = toneColor(tone);
  if (kind === 'token') {
    const outcome = tone === 'allow' || tone === 'alert' || tone === 'block' ? OUTCOME_STYLE[tone] : OUTCOME_STYLE.allow;
    return (
      <g>
        <circle r={11} className={s.chipBox} style={{ fill: mix(outcome.color, 14, 'var(--surface-raised, var(--diagram-canvas))'), stroke: outcome.color }} />
        <Glyph name={outcome.glyph} size={13} strokeWidth={2.4} x={-6.5} y={-6.5} style={{ color: outcome.color }} />
      </g>
    );
  }
  if (kind === 'dot') {
    return (
      <g>
        <circle r={9} style={{ fill: color, opacity: 0.18 }} />
        <circle r={4.5} style={{ fill: color }} />
      </g>
    );
  }
  const w = chipWidth(packet);
  if (kind === 'verdict') {
    const outcome = tone === 'allow' || tone === 'alert' || tone === 'block' ? OUTCOME_STYLE[tone] : OUTCOME_STYLE.allow;
    return (
      <g>
        <rect x={-w / 2} y={-12} width={w} height={24} rx={12} style={{ fill: mix(outcome.color, 12, 'var(--surface-raised, var(--diagram-canvas))'), stroke: outcome.color }} className={s.chipBox} />
        <Glyph name={outcome.glyph} size={13} strokeWidth={2.3} x={-w / 2 + 9} y={-6.5} style={{ color: outcome.color }} />
        <text x={-w / 2 + 27} y={4} className={s.verdictText} style={{ fill: outcome.color, fontFamily: SANS }}>
          {packet.text}
        </text>
      </g>
    );
  }
  return (
    <g>
      <rect x={-w / 2} y={-12} width={w} height={24} rx={12} className={s.chipBox} style={{ stroke: mix(color, 70, 'var(--diagram-border)') }} />
      <circle cx={-w / 2 + 12} cy={0} r={3.2} style={{ fill: color }} />
      <text x={-w / 2 + 21} y={4} className={s.chipText} style={{ fontFamily: packet.mono ? MONO : SANS, fontSize: 11 }}>
        {packet.text}
      </text>
    </g>
  );
}

function PacketView({ packet, layout, loop, index }: { packet: ScenePacket; layout: SceneLayout; loop: number; index: number }) {
  const path = packet.path ? layout.paths.find((p) => p.id === packet.path) : undefined;
  if (packet.path && !path) return null;
  const points = path ? (packet.reverse ? [...path.points].reverse() : path.points) : [];
  const d = path ? pathD(points, curveOf(path)) : '';
  const dur = packet.dur ?? (path ? Math.max(0.6, (polyLength(points) * 1.06) / SPEED) : 2);
  const hold = path ? (packet.hold ?? 0.3) : 0;
  const a = packet.start / loop;
  const b = (packet.start + dur) / loop;
  const fadeIn = (path ? 0.18 : 0.3) / loop;
  const fadeOut = 0.3 / loop;
  const motionTimes = `0;${fmt(a)};${fmt(b)};1`;
  // A chip starts clear of the node it leaves and stops clear of the
  // arrowhead it rides toward.
  const kind = packet.kind ?? 'chip';
  const len = path ? polyLength(points) : 1;
  const horizontal = path ? Math.abs(points[points.length - 1][0] - points[0][0]) >= Math.abs(points[points.length - 1][1] - points[0][1]) : true;
  const half = kind === 'chip' || kind === 'verdict' ? (horizontal ? chipWidth(packet) / 2 + 8 : 20) : kind === 'token' ? 14 : 4;
  const k0 = path ? Math.min(0.4, half / len) : 0;
  const k1 = path ? Math.max(0.6, 1 - (half + 4) / len) : 1;
  const [p0, p1] = packet.span ?? [k0, k1];
  const keyPoints = `${fmt(p0)};${fmt(p0)};${fmt(p1)};${fmt(p1)}`;
  const opacityTimes = [0, a, a + fadeIn, b + hold / loop, b + hold / loop + fadeOut, 1].map(fmt);
  // keyTimes must not decrease.
  for (let i = 1; i < opacityTimes.length; i++) opacityTimes[i] = Math.max(opacityTimes[i], opacityTimes[i - 1]);
  const at = packet.at ?? [0, 0];
  return (
    <>
      {packet.rest && (
        <g className={s.rest} transform={`translate(${packet.rest[0]} ${packet.rest[1]})`} data-packet={index}>
          <PacketBody packet={packet} />
        </g>
      )}
      <g className={s.moving} opacity={0} data-packet={index} transform={path ? undefined : `translate(${at[0]} ${at[1]})`}>
        {path && (
          <animateMotion
            path={d}
            dur={`${loop}s`}
            repeatCount="indefinite"
            calcMode="spline"
            keyPoints={keyPoints}
            keyTimes={motionTimes}
            keySplines="0 0 1 1;0.45 0 0.25 1;0 0 1 1"
          />
        )}
        <animate attributeName="opacity" values="0;0;1;1;0;0" keyTimes={opacityTimes.join(';')} dur={`${loop}s`} repeatCount="indefinite" />
        <PacketBody packet={packet} />
      </g>
    </>
  );
}

// ---------- the drawing ----------

export function SceneSvg({ layout, loop, title, className }: { layout: SceneLayout; loop: number; title: string; className?: string }) {
  const pulsesFor = (id: string) => (layout.pulses ?? []).filter((p) => p.node === id);
  // Chips ride above the nodes; records and events (dots) slip under them,
  // so a record looks as if it lands in its store.
  const packets = (layout.packets ?? []).map((p, i) => ({ p, i }));
  const under = packets.filter(({ p }) => p.kind === 'dot');
  const over = packets.filter(({ p }) => p.kind !== 'dot');
  return (
    <svg
      className={`${s.svg}${className ? ` ${className}` : ''}`}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      role="img"
      aria-label={title}
      data-viz-graph=""
      data-scene=""
      preserveAspectRatio="xMidYMid meet"
      style={{ display: 'block', margin: '0 auto', width: '100%', height: 'auto', maxWidth: layout.width }}
    >
      <g className="viz-zoom-layer">
        <g>{(layout.regions ?? []).map((r) => <RegionView key={r.id} region={r} layout={layout} />)}</g>
        <g>{layout.paths.map((p, i) => <PathView key={p.id} path={p} index={i} />)}</g>
        <g aria-hidden="true">{under.map(({ p, i }) => <PacketView key={i} packet={p} layout={layout} loop={loop} index={i} />)}</g>
        <g>{layout.nodes.map((n, i) => <NodeView key={n.id} node={n} index={i} pulses={pulsesFor(n.id)} loop={loop} />)}</g>
        <g>{layout.paths.map((p, i) => <PathLabel key={p.id} path={p} layout={layout} index={i} />)}</g>
        {(layout.texts ?? []).map((t, i) => (
          <text
            key={i}
            x={t.x}
            y={t.y}
            textAnchor={t.anchor ?? 'start'}
            className={s.note}
            style={{
              fontFamily: SANS,
              fontSize: t.size ?? 11.5,
              fill: t.tone === 'accent' ? 'var(--diagram-accent-blue-text)' : t.tone === 'text' ? 'var(--diagram-text)' : 'var(--diagram-muted)',
            }}
          >
            {t.text}
          </text>
        ))}
        <g aria-hidden="true">{over.map(({ p, i }) => <PacketView key={i} packet={p} layout={layout} loop={loop} index={i} />)}</g>
      </g>
    </svg>
  );
}

// ---------- the figure ----------

function outlineOf(layout: SceneLayout): { nodes: ResolvedNode[]; edges: ResolvedEdge[]; zones: OutlineZone[] } {
  const places = (layout.regions ?? []).filter((r) => (r.kind ?? 'place') !== 'boundary');
  const zoneOf = (n: SceneNode) => {
    const hits = places.filter((r) => inside(r, [n.x, n.y])).sort((a, b) => a.w * a.h - b.w * b.h);
    return hits[0]?.id;
  };
  const rank = (id: string) => {
    const i = layout.order?.indexOf(id) ?? -1;
    return i < 0 ? Number.MAX_SAFE_INTEGER : i;
  };
  const listed = layout.order ? [...layout.nodes].sort((a, b) => rank(a.id) - rank(b.id)) : layout.nodes;
  const nodes: ResolvedNode[] = listed.map((n) => ({
    id: n.id,
    kind: n.role,
    emphasis: n.role === 'gateway',
    lines: [n.title, ...(n.detail ? n.detail.split('\n') : [])],
    glyph: n.glyph,
    note: n.note,
    zone: zoneOf(n),
    width: 0,
    height: 0,
    x: n.x,
    y: n.y,
  }));
  const variantOf = (p: ScenePath): EdgeVariant => (p.style === 'reply' ? 'dashed' : p.style === 'setup' ? 'dotted' : p.style === 'block' ? 'block' : 'solid');
  const edges: ResolvedEdge[] = layout.paths
    .filter((p) => p.from && p.to)
    .map((p) => ({ from: p.from!, to: p.to!, label: p.label, variant: variantOf(p), emphasis: p.style === 'live', points: [] }));
  const zones: OutlineZone[] = places
    .map((r) => ({
      id: r.id,
      label: r.sublabel ? `${r.label} (${r.sublabel})` : r.label,
      tone: r.tone && r.tone !== 'accent' ? r.tone : undefined,
      members: nodes.filter((n) => n.zone === r.id).map((n) => n.id),
    }))
    .filter((z) => z.members.length > 0);
  return { nodes, edges, zones };
}

export interface SceneProps {
  // Short id, unique on the page.
  id: string;
  // Accessible name of the drawing and the expanded view's title.
  title: string;
  caption?: string;
  wide: SceneLayout;
  // The portrait composition for phones (below 640 px). Without one,
  // phones get the stacked list of the same nodes and paths, grouped by
  // place (for maps with many trust zones).
  narrow?: SceneLayout;
  // Seconds in one loop of the story; both compositions share it.
  loop: number;
  steps: SceneStep[];
  legend?: LegendItem[];
  // Extra text after the generated text version.
  textExtra?: React.ReactNode;
}

function StepText({ steps }: { steps: SceneStep[] }) {
  return (
    <div className="diagram-text-group">
      <p className="diagram-text-zone">What moves, in order</p>
      <ol>
        {steps.map((step, i) => (
          <li key={i}>
            <strong>{step.title}</strong>: {step.detail}
          </li>
        ))}
      </ol>
    </div>
  );
}

export function Scene({ id, title, caption, wide, narrow, loop, steps, legend, textExtra }: SceneProps) {
  const outline = outlineOf(wide);
  return (
    <DiagramLightbox
      caption={caption}
      naturalWidth={wide.width}
      naturalHeight={wide.height}
      ariaLabel={title}
      mobile="stack"
      className={`diagram-scene ${s.figure}`}
      mobileFallback={
        narrow ? (
          <div className="diagram-portrait">
            <SceneSvg layout={narrow} loop={loop} title={title} />
          </div>
        ) : (
          <FlowStack nodes={outline.nodes} edges={outline.edges} zones={outline.zones} direction="TB" numbered={false} ordered={Boolean(wide.order)} ariaLabel={title} />
        )
      }
      controls={<SceneControls id={id} loop={loop} steps={steps} stacked={!narrow} />}
      legend={legend && legend.length > 0 ? <DiagramLegend items={legend} /> : undefined}
      textAlternative={
        <FlowOutline nodes={outline.nodes} edges={outline.edges} zones={outline.zones} direction="TB" numbered={false} ordered={Boolean(wide.order)}>
          <StepText steps={steps} />
          {textExtra}
        </FlowOutline>
      }
    >
      <SceneSvg layout={wide} loop={loop} title={title} />
    </DiagramLightbox>
  );
}

// Several scenes of one subject, one idea each, behind tabs. The tabs are
// radio buttons (the blueprint views' markup and styles), so they work
// before any script loads and with the arrow keys; every view is in the
// page, so search and print see all of them. A hidden view is out of
// view, so its scene does not run.
export interface SceneView extends Omit<SceneProps, 'id'> {
  label: string;
}

export function SceneViews({ id, views, label = 'View' }: { id: string; views: SceneView[]; label?: string }) {
  const name = `scv-${id}`;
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
            <Scene id={`${id}${i}`} {...v} />
          </div>
        ))}
      </div>
    </div>
  );
}
