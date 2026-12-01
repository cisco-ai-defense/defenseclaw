// Shared visual tokens for every diagram, chart and engine visual on the
// docs site (audit/DESIGN-SYSTEM.md, sections 2, 7 and 9). Pure data and
// small helpers: safe on the server and the client. Colors are CSS
// variables from app/global.css, so everything follows the theme.
import { GLYPHS, type GlyphName } from './glyphs';

export type { GlyphName } from './glyphs';

export type VisualRole =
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

export interface RoleStyle {
  // Role color: the rail, the glyph, and a few percent of the fill.
  accent: string;
  // Role name, printed by <Flow kindLabels> and in the legend.
  label: string;
  shape: NodeShapeName;
  glyph: GlyphName;
}

export const ROLE_STYLE: Record<VisualRole, RoleStyle> = {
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

export function isVisualRole(value: unknown): value is VisualRole {
  return typeof value === 'string' && Object.hasOwn(ROLE_STYLE, value);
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

export function glyphFor(kind: VisualRole, title: string, override?: GlyphName): GlyphName {
  if (override && Object.hasOwn(GLYPHS, override)) return override;
  if (kind === 'policy') {
    for (const [pattern, glyph] of POLICY_GLYPHS) if (pattern.test(title)) return glyph;
  }
  return ROLE_STYLE[kind].glyph;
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


// Shape constants shared by every node renderer.
export const STRIPE_WIDTH = 3;
export const NODE_RADIUS = 3;
// The second sheet of a stack sits this far right and down.
export const STACK_OFFSET = 3;
// Lid height of a cylinder (the ellipse's vertical radius).
export const CYLINDER_RY = 5;
// Outcome chips: 11.5px semibold word, 12px icon, 22px tall.
export const OUTCOME_CHIP_H = 22;
export const OUTCOME_CHIP_GAP = 5;

export function lozengePoint(height: number): number {
  return Math.min(12, Math.round(height / 4.4));
}

// Edge styles. The meaning column is what the legend prints.
export type EdgeStyle = 'solid' | 'dashed' | 'dotted' | 'live' | 'block' | 'bidirectional';

export interface EdgePaint {
  stroke: string;
  width: number;
  dash?: string;
  cap: 'round' | 'butt';
  meaning: string;
}

export const EDGE_STYLE: Record<EdgeStyle, EdgePaint> = {
  solid:         { stroke: 'var(--diagram-edge)', width: 1.5, cap: 'round', meaning: 'call or write' },
  bidirectional: { stroke: 'var(--diagram-edge)', width: 1.5, cap: 'round', meaning: 'two-way' },
  dashed:        { stroke: 'var(--diagram-edge)', width: 1.5, dash: '5 4', cap: 'butt', meaning: 'reply, event or telemetry' },
  dotted:        { stroke: 'var(--diagram-edge)', width: 1.6, dash: '0.1 4', cap: 'round', meaning: 'set up once, or optional' },
  live:          { stroke: 'var(--diagram-accent-blue)', width: 2, cap: 'round', meaning: 'the path this figure is about' },
  block:         { stroke: 'var(--diagram-outcome-block)', width: 2, cap: 'round', meaning: 'refused here' },
};

// Motion timings (ms) and easings; global.css mirrors them as --motion-*
// and --ease-*. Motion explains a change; under reduced motion nothing
// moves.
export const MOTION = {
  fast: 120,
  base: 200,
  data: 480,
  enter: 640,
  stagger: 28,
  maxSteps: 12,
  flowDash: '4 12',
  flowPeriodMs: 1400,
  easeOut: 'cubic-bezier(0.2, 0.6, 0.2, 1)',
  easeInOut: 'cubic-bezier(0.4, 0, 0.2, 1)',
} as const;

// Surfaces from the design system, with diagram fallbacks so a visual
// still renders before the surface tokens land.
export const SURFACE = {
  raised: 'var(--surface-raised, var(--diagram-canvas))',
  sunken: 'var(--surface-sunken, var(--diagram-lane-bg))',
  rule: 'var(--diagram-border)',
  shadowPop: 'var(--shadow-pop, 0 12px 32px -16px rgb(10 13 16 / 0.28))',
  ink: 'var(--diagram-text)',
  muted: 'var(--diagram-muted)',
  accent: 'var(--diagram-accent-blue)',
} as const;

// Old names, kept for the diagram engine.
export type DiagramKind = VisualRole;
export const KIND_TO_STYLE = ROLE_STYLE;
export const isDiagramKind = isVisualRole;
export type KindStyle = RoleStyle;
