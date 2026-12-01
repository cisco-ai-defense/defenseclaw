import * as React from 'react';
import { GLYPHS, type GlyphName } from './glyphs';

export type { GlyphName } from './glyphs';

// Shared types, layout heuristics and node rendering for the docs-site
// diagram primitives. <Flow>, <Sequence> and the hand-drawn architecture
// diagrams (blueprint.tsx) import from this module so every diagram on
// the site speaks one visual vocabulary: each role has its own shape,
// glyph and tint (the design system, section 9), every "Audit DB" looks
// like every other "Audit DB", and every gateway is the emphasised card.

export type DiagramKind =
  | 'agent'
  | 'connector'
  | 'gateway'
  | 'policy'
  | 'datastore'
  | 'operator'
  | 'decision'
  | 'generic'
  // A third-party service or the network: a dotted outline with no fill.
  // A `generic` node inside an `external` zone draws the same way.
  | 'external';

// solid: a call or a write. dashed: a reply, an event stream or
// telemetry. dotted: set up once, or only when a feature is on.
// bidirectional: a real two-way contract. block: the call is refused
// here (red, ending in a stop mark instead of an arrowhead).
export type EdgeVariant = 'solid' | 'dashed' | 'bidirectional' | 'dotted' | 'block';

export type MessageKind = 'sync' | 'return' | 'async';

// The silhouette of a node. Each role keeps a card's text box, so labels
// wrap the same way whatever the shape:
//  - card: square card with the role rail on its left edge.
//  - stack: a card with a second sheet behind it, for one layer of a
//    cascade or a set of rules.
//  - lozenge: pointed ends, for a decision.
//  - cylinder: a lid on top, for a data store.
//  - cloud: a dotted outline with no fill, for an external service.
export type NodeShapeName = 'card' | 'stack' | 'lozenge' | 'cylinder' | 'cloud';

export interface KindStyle {
  // Role color: the rail, the glyph, and a few percent of the fill.
  accent: string;
  // Role name, printed by <Flow kindLabels> and in the legend.
  label: string;
  shape: NodeShapeName;
  glyph: GlyphName;
}

export const KIND_TO_STYLE: Record<DiagramKind, KindStyle> = {
  agent:     { accent: 'var(--diagram-role-runtime)',   label: 'Agent',            shape: 'card',     glyph: 'bot' },
  connector: { accent: 'var(--diagram-role-connector)', label: 'Connector',        shape: 'card',     glyph: 'plug' },
  gateway:   { accent: 'var(--diagram-role-control)',   label: 'Gateway',          shape: 'card',     glyph: 'shieldCheck' },
  policy:    { accent: 'var(--diagram-role-policy)',    label: 'Policy layer',     shape: 'stack',    glyph: 'layers' },
  datastore: { accent: 'var(--diagram-role-evidence)',  label: 'Data store',       shape: 'cylinder', glyph: 'database' },
  operator:  { accent: 'var(--diagram-role-operator)',  label: 'Operator',         shape: 'card',     glyph: 'user' },
  decision:  { accent: 'var(--diagram-role-decision)',  label: 'Decision',         shape: 'lozenge',  glyph: 'gitBranch' },
  generic:   { accent: 'var(--diagram-role-system)',    label: 'Component',        shape: 'card',     glyph: 'panel' },
  external:  { accent: 'var(--diagram-zone-external)',  label: 'External service', shape: 'cloud',    glyph: 'cloud' },
};

export function isDiagramKind(value: unknown): value is DiagramKind {
  return typeof value === 'string' && Object.hasOwn(KIND_TO_STYLE, value);
}

// A policy node names the layer it is; give the common layers their own
// glyph (design system 9.1: rules, decision model, judge). A node's own
// `icon` always wins, and anything unmatched keeps the kind's glyph.
const POLICY_GLYPHS: [RegExp, GlyphName][] = [
  [/\bjudge\b/i, 'scale'],
  [/\b(system one|decision model)\b/i, 'cpu'],
  [/\b(config\.yaml|config|machine policy)\b/i, 'fileCog'],
  [/\b(rego|cel)\b/i, 'fileCode'],
  [/\b(rules?|rule pack|patterns?)\b/i, 'listChecks'],
];

export function glyphFor(kind: DiagramKind, title: string, override?: GlyphName): GlyphName {
  if (override && Object.hasOwn(GLYPHS, override)) return override;
  if (kind === 'policy') {
    for (const [pattern, glyph] of POLICY_GLYPHS) if (pattern.test(title)) return glyph;
  }
  return KIND_TO_STYLE[kind].glyph;
}

// Trust-zone tones for <Zone> inside <Flow>. A zone's meaning is carried by
// the tone name printed on its badge (with a glyph); the tint and border
// only reinforce it. Zones outside the trust boundary (untrusted, external)
// also get a broken border, so the boundary still reads in grayscale.
export type ZoneTone =
  | 'trusted'
  | 'privileged'
  | 'restricted'
  | 'protected'
  | 'untrusted'
  | 'external';

export interface ZoneToneStyle {
  // Tone color: badge tag text, and mixed into the zone border.
  accent: string;
  // Faint zone fill.
  fill: string;
  label: string;
  glyph: GlyphName;
  dash?: string;
}

export const ZONE_TONE_STYLE: Record<ZoneTone, ZoneToneStyle> = {
  trusted:    { accent: 'var(--diagram-zone-trusted)',    fill: 'var(--diagram-zone-trusted-bg)',    label: 'Trusted',    glyph: 'shieldCheck' },
  privileged: { accent: 'var(--diagram-zone-privileged)', fill: 'var(--diagram-zone-privileged-bg)', label: 'Privileged', glyph: 'keyRound' },
  restricted: { accent: 'var(--diagram-zone-restricted)', fill: 'var(--diagram-zone-restricted-bg)', label: 'Restricted', glyph: 'lock' },
  protected:  { accent: 'var(--diagram-zone-protected)',  fill: 'var(--diagram-zone-protected-bg)',  label: 'Protected',  glyph: 'fileLock' },
  untrusted:  { accent: 'var(--diagram-zone-untrusted)',  fill: 'var(--diagram-zone-untrusted-bg)',  label: 'Untrusted',  glyph: 'shieldAlert', dash: '6 4' },
  external:   { accent: 'var(--diagram-zone-external)',   fill: 'var(--diagram-zone-external-bg)',   label: 'External',   glyph: 'globe', dash: '2 3' },
};

// Strong enough to read as a boundary (about 3:1 against the canvas in
// both themes), still quieter than the cards inside it.
export function zoneStroke(tone: ZoneTone): string {
  return `color-mix(in oklab, ${ZONE_TONE_STYLE[tone].accent} 62%, var(--diagram-border))`;
}

// Outcome chips. A node whose text is only verdict words ("allow · alert ·
// confirm · block", "Clean, warning, allowed or rejected") draws them as
// chips: an icon and the word, in the outcome's color. Color is never the
// only cue: the word and the icon carry it too.
export type OutcomeTone = 'allow' | 'alert' | 'ask' | 'block';

export interface Outcome {
  word: string;
  tone: OutcomeTone;
}

export const OUTCOME_STYLE: Record<OutcomeTone, { color: string; fill: string; glyph: GlyphName; label: string }> = {
  allow: { color: 'var(--diagram-outcome-allow)', fill: 'var(--diagram-outcome-allow-bg)', glyph: 'check', label: 'Allowed' },
  alert: { color: 'var(--diagram-outcome-alert)', fill: 'var(--diagram-outcome-alert-bg)', glyph: 'triangleAlert', label: 'Alert' },
  ask:   { color: 'var(--diagram-outcome-ask)',   fill: 'var(--diagram-outcome-ask-bg)',   glyph: 'hand', label: 'Asks a person' },
  block: { color: 'var(--diagram-outcome-block)', fill: 'var(--diagram-outcome-block-bg)', glyph: 'octagonX', label: 'Blocked' },
};

// Outcome names only. Verb forms ("allows or blocks") describe what a
// component does and stay ordinary text.
const OUTCOME_WORDS: Record<string, OutcomeTone> = {
  allow: 'allow', allowed: 'allow', clean: 'allow',
  alert: 'alert', warn: 'alert', warning: 'alert',
  ask: 'ask', confirm: 'ask',
  block: 'block', blocked: 'block', deny: 'block', denied: 'block',
  reject: 'block', rejected: 'block', quarantine: 'block', quarantined: 'block',
};

export function outcomeTone(word: string): OutcomeTone | undefined {
  return OUTCOME_WORDS[word.trim().toLowerCase()];
}

// Two or more verdict words and nothing else, separated by "·", ",", "/",
// "or" or "and". Anything else (a verb, "no scan") is ordinary text.
export function parseOutcomes(text: string): Outcome[] | null {
  const tokens = text
    .replace(/\s+(?:or|and)\s+/gi, '|')
    .replace(/[·,/]/g, '|')
    .split('|')
    .map((token) => token.trim())
    .filter(Boolean);
  if (tokens.length < 2) return null;
  const out: Outcome[] = [];
  for (const token of tokens) {
    const tone = outcomeTone(token);
    if (!tone) return null;
    out.push({ word: token.toLowerCase(), tone });
  }
  return out;
}

// Estimation constants, calibrated to the docs-site Inter stack at 14px
// semibold. We can't measure text on the server, so every dimension below
// is conservative: text never gets clipped, but diagrams stay tight enough
// not to feel airy.
export const CHAR_WIDTH = 7.2;
export const LINE_HEIGHT = 17;
export const NODE_PAD_X = 14;
export const NODE_PAD_Y = 11;
// Horizontal room for the 16px role glyph in front of the title, plus an
// 8px gap. The glyph is the non-color role cue.
export const NODE_ICON_SPACE = 24;
export const NODE_MIN_W = 168;
export const NODE_MAX_W = 288;
// Compact mode trims the upper bound only — narrow nodes still fit.
export const NODE_MAX_W_COMPACT = 256;
export const NODE_MIN_W_DENSE = 148;
export const NODE_MAX_W_DENSE = 184;
export const NODE_MIN_H = 52;
// Height of the optional tag line (Node `tag`, or the role label when a
// Flow opts into `kindLabels`).
export const NODE_TAG_H = 16;
export const STRIPE_WIDTH = 3;
export const NODE_RADIUS = 3;
// The second sheet of a stack sits this far right and down.
export const STACK_OFFSET = 3;
// Lid height of a cylinder (the ellipse's vertical radius).
export const CYLINDER_RY = 5;
// Outcome chips: 11.5px semibold word, 12px icon, 22px tall.
export const OUTCOME_CHIP_H = 22;
export const OUTCOME_CHIP_GAP = 5;

// Article column targets used by the build-time width gate
// (scripts/check-diagram-widths.ts) and the runtime fit modes. Kept here
// so the engine, the gate, and the authoring guide all read from the same
// number. 840px is the diagram canvas width inside the docs article at the
// required 1536px desktop QA viewport.
export const ARTICLE_WIDTH_TARGET = 840;
// Above this, the build-time gate fails the build unless the diagram opts
// in via `oversize`.
export const ARTICLE_WIDTH_HARD_LIMIT = 1168;

// Extra room a shape needs around the card's text box.
export interface ShapeInsets {
  left: number;
  right: number;
  top: number;
  bottom: number;
}

export function lozengePoint(height: number): number {
  return Math.min(12, Math.round(height / 4.4));
}

export function shapeInsets(shape: NodeShapeName, height = NODE_MIN_H): ShapeInsets {
  if (shape === 'lozenge') {
    const p = lozengePoint(height);
    return { left: p - 2, right: p - 4, top: 0, bottom: 0 };
  }
  if (shape === 'cylinder') return { left: 0, right: 0, top: CYLINDER_RY * 2 - 2, bottom: 2 };
  return { left: 0, right: 0, top: 0, bottom: 0 };
}

// Walks any React.ReactNode and produces the flat list of visual "lines" —
// split by `\n` in strings and by `<br/>` elements. Used both to estimate
// label dimensions and to render the line-by-line HTML inside the
// foreignObject.
export function flattenToLines(node: React.ReactNode): string[] {
  const lines: string[] = [''];
  const walk = (n: React.ReactNode): void => {
    if (n == null || typeof n === 'boolean') return;
    if (typeof n === 'string' || typeof n === 'number') {
      const text = String(n);
      const parts = text.split('\n');
      for (let i = 0; i < parts.length; i++) {
        if (i > 0) lines.push('');
        lines[lines.length - 1] += parts[i];
      }
      return;
    }
    if (Array.isArray(n)) {
      n.forEach(walk);
      return;
    }
    if (React.isValidElement(n)) {
      const type = n.type as unknown;
      if (type === 'br' || (typeof type === 'string' && type.toLowerCase() === 'br')) {
        lines.push('');
        return;
      }
      const props = n.props as { children?: React.ReactNode } | null;
      if (props && props.children !== undefined) walk(props.children);
    }
  };
  walk(node);
  const trimmed = lines.map((l) => l.trim());
  while (trimmed.length > 1 && trimmed[0] === '') trimmed.shift();
  while (trimmed.length > 1 && trimmed[trimmed.length - 1] === '') trimmed.pop();
  return trimmed.length === 0 ? [''] : trimmed;
}

// Estimate the rendered width of one line of semibold Inter (the docs-site
// sans) at `fontSize` px. Most letters are ~0.645em, capitals, digits, m
// and w ~0.725em, and spaces, punctuation and thin letters ~0.29em.
// Callers add their own padding plus a few px of safety, because the fit
// can be ~6px short.
const NARROW_CHARS = new Set([' ', '.', ',', ':', ';', '·', "'", '|', 'i', 'l', 'j', 'I', '!', '(', ')', '/', 't', 'f', 'r']);
const WIDE_CHARS = /[A-Z0-9@#%&mwMW_]/;
export function estimateTextWidth(text: string, fontSize: number): number {
  let em = 0;
  for (const ch of text) {
    if (NARROW_CHARS.has(ch)) em += 0.29;
    else if (WIDE_CHARS.test(ch)) em += 0.725;
    else em += 0.645;
  }
  return em * fontSize;
}

export function outcomeChipWidth(word: string): number {
  // 8px pad, 12px icon, 4px gap, the word (11.5px semibold, 4% safety), 8px pad.
  return Math.ceil(estimateTextWidth(word, 11.5) * 1.04 + 32);
}

// Rows of chips that fit `innerWidth`, and their total height.
export function layoutOutcomeChips(outcomes: Outcome[], innerWidth: number): { rows: number; widest: number } {
  let rows = 1;
  let rowWidth = 0;
  let widest = 0;
  for (const outcome of outcomes) {
    const w = outcomeChipWidth(outcome.word);
    const next = rowWidth === 0 ? w : rowWidth + OUTCOME_CHIP_GAP + w;
    if (next > innerWidth && rowWidth > 0) {
      rows += 1;
      widest = Math.max(widest, rowWidth);
      rowWidth = w;
    } else {
      rowWidth = next;
    }
  }
  widest = Math.max(widest, rowWidth);
  return { rows, widest };
}

// What a node's text says: a title and detail lines, any of which may be a
// row of outcome chips. When every line together is verdict words, the
// node is a verdict and draws chips only.
export interface NodeContent {
  title: string;
  details: { text: string; outcomes?: Outcome[] }[];
  // Set when the whole node is a verdict row.
  outcomes?: Outcome[];
}

export function nodeContent(lines: string[], explicit?: Outcome[]): NodeContent {
  const [title = '', ...rest] = lines;
  if (explicit && explicit.length > 0) {
    return { title, details: rest.map((text) => ({ text })), outcomes: explicit };
  }
  const whole = parseOutcomes(lines.join(' '));
  if (whole) return { title, details: [], outcomes: whole };
  return {
    title,
    details: rest.map((text) => {
      const outcomes = parseOutcomes(text);
      return outcomes ? { text, outcomes } : { text };
    }),
  };
}

// Estimate width/height for a label. The diagram engine consumes this to
// lay out nodes; the actual render uses foreignObject + flexbox so CSS
// handles the final wrapping inside the box we reserved here.
export function measureLabel(
  lines: string[],
  opts: {
    kind?: DiagramKind;
    compact?: boolean;
    dense?: boolean;
    tag?: string;
    emphasis?: boolean;
    outcomes?: Outcome[];
  } = {},
): { width: number; height: number; lines: string[] } {
  const kind = opts.kind ?? 'generic';
  const shape = KIND_TO_STYLE[kind].shape;
  const content = nodeContent(lines, opts.outcomes);
  // Title: 14px semibold (14.5px when emphasized); details: 12px at a
  // lighter weight, ~4% narrower than semibold.
  const titleWidth = (l: string) => estimateTextWidth(l || ' ', opts.emphasis ? 14.5 : 14);
  const detailWidth = (l: string) => estimateTextWidth(l || ' ', 12) * 0.96;
  const chipsOnly = Boolean(content.outcomes) && !opts.outcomes;
  const widthsPx: number[] = [];
  if (!chipsOnly) widthsPx.push(titleWidth(content.title) + NODE_ICON_SPACE);
  for (const detail of content.details) {
    widthsPx.push(
      detail.outcomes
        ? detail.outcomes.reduce((sum, o, i) => sum + outcomeChipWidth(o.word) + (i > 0 ? OUTCOME_CHIP_GAP : 0), 0) + NODE_ICON_SPACE
        : detailWidth(detail.text) + NODE_ICON_SPACE,
    );
  }
  if (content.outcomes) {
    widthsPx.push(
      content.outcomes.reduce((sum, o, i) => sum + outcomeChipWidth(o.word) + (i > 0 ? OUTCOME_CHIP_GAP : 0), 0) +
        (chipsOnly ? 0 : NODE_ICON_SPACE),
    );
  }
  if (opts.tag) widthsPx.push(estimateTextWidth(opts.tag, 11) + NODE_ICON_SPACE);
  const insets = shapeInsets(shape);
  // +6px safety, as for every estimateTextWidth caller.
  const chrome = NODE_PAD_X * 2 + 2 + insets.left + insets.right;
  const naturalWidth = Math.max(...widthsPx) + chrome + 6;
  const lowerBound = opts.dense ? NODE_MIN_W_DENSE : NODE_MIN_W;
  const upperBound = opts.dense ? NODE_MAX_W_DENSE : opts.compact ? NODE_MAX_W_COMPACT : NODE_MAX_W;
  const width = Math.min(Math.max(lowerBound, naturalWidth), upperBound);
  const innerWidth = width - chrome;
  const textInner = innerWidth - NODE_ICON_SPACE;
  // Word wrapping wastes up to a word per line; budget 8% for it.
  const wrap = (w: number) => Math.max(1, Math.ceil((w * 1.08) / Math.max(40, textInner)));
  let textLines = 0;
  let chipHeight = 0;
  if (!chipsOnly) textLines += wrap(titleWidth(content.title));
  for (const detail of content.details) {
    if (detail.outcomes) {
      chipHeight += layoutOutcomeChips(detail.outcomes, textInner).rows * (OUTCOME_CHIP_H + OUTCOME_CHIP_GAP);
    } else {
      textLines += wrap(detailWidth(detail.text));
    }
  }
  if (content.outcomes) {
    const rows = layoutOutcomeChips(content.outcomes, chipsOnly ? innerWidth : textInner).rows;
    chipHeight += rows * OUTCOME_CHIP_H + (rows - 1) * OUTCOME_CHIP_GAP + (chipsOnly ? 0 : OUTCOME_CHIP_GAP);
  }
  const detailGap = content.details.length > 0 ? 3 : 0;
  const height = Math.max(
    NODE_MIN_H + insets.top + insets.bottom,
    textLines * LINE_HEIGHT + chipHeight + NODE_PAD_Y * 2 + detailGap + (opts.tag ? NODE_TAG_H : 0) + insets.top + insets.bottom,
  );
  return { width, height, lines };
}

// Shared paint servers. Arrowheads are drawn as shapes (see shapes.tsx),
// so a diagram needs no markers; the block is kept for older callers that
// reference the namespaced ids.
export function DiagramDefs({ id }: { id: string }) {
  return (
    <defs>
      <marker id={`${id}-arrow`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path d="M 1 1 L 9 5 L 1 9 z" style={{ fill: 'var(--diagram-edge)' }} />
      </marker>
      <marker id={`${id}-arrow-emphasis`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path d="M 1 1 L 9 5 L 1 9 z" style={{ fill: 'var(--diagram-accent-blue)' }} />
      </marker>
    </defs>
  );
}

export interface Point {
  x: number;
  y: number;
}

// Enterprise architecture diagrams use orthogonal routing. Dagre gives us
// collision-aware intermediate points; preserve that route, convert
// diagonal segments into compact doglegs, then round only the corners.
export function smoothPath(points: Point[], radius = 6): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;

  const deduped = orthogonalRoute(points);
  if (deduped.length < 2) return `M ${deduped[0].x} ${deduped[0].y}`;

  const commands = [`M ${deduped[0].x} ${deduped[0].y}`];
  for (let index = 1; index < deduped.length - 1; index++) {
    const previous = deduped[index - 1];
    const corner = deduped[index];
    const next = deduped[index + 1];
    const incoming = Math.hypot(corner.x - previous.x, corner.y - previous.y);
    const outgoing = Math.hypot(next.x - corner.x, next.y - corner.y);
    const r = Math.min(radius, incoming / 2, outgoing / 2);
    const entry = {
      x: corner.x + ((previous.x - corner.x) / incoming) * r,
      y: corner.y + ((previous.y - corner.y) / incoming) * r,
    };
    const exit = {
      x: corner.x + ((next.x - corner.x) / outgoing) * r,
      y: corner.y + ((next.y - corner.y) / outgoing) * r,
    };
    commands.push(`L ${round(entry.x)} ${round(entry.y)}`, `Q ${corner.x} ${corner.y} ${round(exit.x)} ${round(exit.y)}`);
  }
  const last = deduped[deduped.length - 1];
  commands.push(`L ${last.x} ${last.y}`);
  return commands.join(' ');
}

function round(n: number): number {
  return Math.round(n * 100) / 100;
}

// The right-angle route smoothPath draws, before corner rounding: diagonal
// segments become doglegs and zero-length steps are dropped. Expects at
// least one point.
export function orthogonalRoute(points: Point[]): Point[] {
  const orthogonal: Point[] = [points[0]];
  for (let index = 1; index < points.length; index++) {
    const previous = points[index - 1];
    const current = points[index];
    const dx = current.x - previous.x;
    const dy = current.y - previous.y;

    if (Math.abs(dx) >= 0.5 && Math.abs(dy) >= 0.5 && Math.abs(dx) >= Math.abs(dy)) {
      const midX = (previous.x + current.x) / 2;
      orthogonal.push({ x: midX, y: previous.y }, { x: midX, y: current.y });
    } else if (Math.abs(dx) >= 0.5 && Math.abs(dy) >= 0.5) {
      const midY = (previous.y + current.y) / 2;
      orthogonal.push({ x: previous.x, y: midY }, { x: current.x, y: midY });
    }
    orthogonal.push(current);
  }

  return orthogonal.filter((point, index) => {
    if (index === 0) return true;
    const previous = orthogonal[index - 1];
    return Math.abs(point.x - previous.x) >= 0.5 || Math.abs(point.y - previous.y) >= 0.5;
  });
}

// Sum of segment lengths of a polyline.
export function routeLength(points: Point[]): number {
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    total += Math.hypot(points[i].x - points[i - 1].x, points[i].y - points[i - 1].y);
  }
  return total;
}

// A short, deterministic-ish id we use to namespace SVG ids per diagram
// instance. Crypto.randomUUID isn't available during SSG without
// polyfills, and we only need uniqueness within the rendered HTML chunk.
let counter = 0;
export function nextDiagramId(prefix: string): string {
  counter = (counter + 1) % 1_000_000;
  return `${prefix}-${counter.toString(36)}`;
}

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

// Kept for callers that still ask for a role icon by kind.
export function DiagramKindIcon({ kind, size = 16 }: { kind: DiagramKind; size?: number }) {
  return <Glyph name={KIND_TO_STYLE[kind].glyph} size={size} />;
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

// A node's label, rendered inside a foreignObject so CSS handles wrapping.
// The card reads top to bottom: an optional tag (only when it carries
// meaning, e.g. the identity a component runs as), the title with the role
// glyph in front of it, then muted detail lines or outcome chips.
export function NodeLabel({
  width,
  height,
  lines,
  kind,
  emphasis,
  tag,
  glyph,
  outcomes,
  step,
}: {
  width: number;
  height: number;
  lines: string[];
  kind: DiagramKind;
  emphasis?: boolean;
  tag?: string;
  glyph?: GlyphName;
  outcomes?: Outcome[];
  // A step number printed in front of the title.
  step?: string;
}) {
  const kindStyle = KIND_TO_STYLE[kind];
  const insets = shapeInsets(kindStyle.shape, height);
  const content = nodeContent(lines, outcomes);
  const chipsOnly = Boolean(content.outcomes) && !outcomes;
  const glyphName = glyphFor(kind, content.title, glyph);
  const glyphColor = emphasis || kind === 'gateway' ? 'var(--diagram-accent-blue)' : kindStyle.accent;
  const chipRow = (items: Outcome[], opts: { center?: boolean; marginTop?: number; indent?: boolean } = {}) => (
    <span
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        gap: `${OUTCOME_CHIP_GAP}px`,
        marginTop: opts.marginTop ? `${opts.marginTop}px` : 0,
        paddingLeft: opts.indent ? `${NODE_ICON_SPACE}px` : 0,
        justifyContent: opts.center ? 'center' : 'flex-start',
      }}
    >
      {items.map((outcome, i) => (
        <OutcomeChip key={i} outcome={outcome} />
      ))}
    </span>
  );
  return (
    <foreignObject x={0} y={0} width={width} height={height}>
      <ForeignDiv
        className="diagram-node-label"
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'stretch',
          justifyContent: 'center',
          padding: `${NODE_PAD_Y + insets.top}px ${NODE_PAD_X + insets.right}px ${NODE_PAD_Y + insets.bottom}px ${NODE_PAD_X + 2 + insets.left}px`,
          boxSizing: 'border-box',
          textAlign: 'left',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          color: 'var(--diagram-text)',
        }}
      >
        {tag && (
          <span
            style={{
              display: 'block',
              marginBottom: '3px',
              paddingLeft: chipsOnly ? 0 : `${NODE_ICON_SPACE}px`,
              color: 'var(--diagram-muted)',
              fontSize: '11px',
              fontWeight: 600,
              lineHeight: '13px',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
          >
            {tag}
          </span>
        )}
        {chipsOnly && content.outcomes ? (
          chipRow(content.outcomes, { center: true })
        ) : (
          <>
            <span style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', minWidth: 0 }}>
              <span
                aria-hidden
                style={{
                  display: 'inline-flex',
                  flex: '0 0 auto',
                  width: '16px',
                  height: '17px',
                  alignItems: 'center',
                  color: glyphColor,
                }}
              >
                <Glyph name={glyphName} size={16} strokeWidth={1.9} />
              </span>
              <span
                style={{
                  minWidth: 0,
                  flex: '1 1 auto',
                  fontSize: emphasis ? '14.5px' : '14px',
                  fontWeight: emphasis ? 650 : 600,
                  letterSpacing: '-0.01em',
                  lineHeight: 1.22,
                  overflowWrap: 'anywhere',
                }}
              >
                {step && (
                  <span
                    style={{
                      marginRight: '6px',
                      color: 'var(--diagram-row-number)',
                      fontWeight: 700,
                      fontVariantNumeric: 'tabular-nums',
                    }}
                  >
                    {step}
                  </span>
                )}
                {content.title || '\u00A0'}
              </span>
            </span>
            {content.details.length > 0 && (
              <span
                style={{
                  display: 'block',
                  marginTop: '3px',
                  paddingLeft: `${NODE_ICON_SPACE}px`,
                  color: 'var(--diagram-muted)',
                  fontSize: '12px',
                  fontWeight: 450,
                  lineHeight: 1.35,
                }}
              >
                {content.details.map((detail, index) =>
                  detail.outcomes ? (
                    <span key={index} style={{ display: 'block' }}>
                      {chipRow(detail.outcomes, { marginTop: 2 })}
                    </span>
                  ) : (
                    <span key={index} style={{ display: 'block', overflowWrap: 'anywhere' }}>
                      {detail.text || '\u00A0'}
                    </span>
                  ),
                )}
              </span>
            )}
            {content.outcomes && chipRow(content.outcomes, { marginTop: OUTCOME_CHIP_GAP, indent: true })}
          </>
        )}
      </ForeignDiv>
    </foreignObject>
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
