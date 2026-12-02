import * as React from 'react';
import dagre from '@dagrejs/dagre';
import type { Graph, GraphLabel, NodeLabel as DagreNodeLabel, EdgeLabel } from '@dagrejs/dagre';
import {
  type DiagramKind,
  type EdgeVariant,
  type GlyphName,
  type Outcome,
  type Point,
  type ZoneTone,
  ARTICLE_WIDTH_TARGET,
  KIND_TO_STYLE,
  ZONE_TONE_STYLE,
  Glyph,
  estimateTextWidth,
  glyphFor,
  NodeLabel,
  ForeignDiv,
  flattenToLines,
  measureLabel,
  nodeContent,
  OutcomeChip,
  orthogonalRoute,
  outcomeTone,
  parseOutcomes,
  zoneStroke,
} from './shared';
import { EdgeLine, NodeShape } from '../visual/primitives';
import type { EdgeStyle } from '../visual/tokens';
import { DiagramLegend, autoLegend } from '../visual/legend';
import { DiagramLightbox } from './lightbox';

// Marker symbols. <Node>, <Edge> and <Zone> are pure data carriers —
// they return null but are tagged via a non-enumerable property so
// <Flow> can identify them inside React.Children without relying on
// component-name strings (which break under prod minification).
const NODE_MARKER = Symbol.for('defenseclaw.diagram.Node');
const EDGE_MARKER = Symbol.for('defenseclaw.diagram.Edge');
const ZONE_MARKER = Symbol.for('defenseclaw.diagram.Zone');
const EDGE_LABEL_MIN_WIDTH = 40;
const EDGE_LABEL_MAX_WIDTH = 240;
// Edge labels are 11.5px semibold; the chip pads 6px a side, plus 6px
// of safety for the estimate.
const EDGE_LABEL_FONT = 11.5;
const EDGE_LABEL_PADDING = 18;

function measureEdgeLabel(label?: string): number {
  if (!label) return 0;
  return Math.ceil(
    Math.min(
      EDGE_LABEL_MAX_WIDTH,
      Math.max(EDGE_LABEL_MIN_WIDTH, estimateTextWidth(label, EDGE_LABEL_FONT) + EDGE_LABEL_PADDING),
    ),
  );
}

// Zone geometry. Each zone is a dagre compound cluster, which reserves
// a region only its members (and their edges) may occupy: ranksep/2
// beyond the members along the rank axis, (nodesep + edgesep)/2 across
// it. The frame is drawn from the member slots plus the padding below,
// which always fits inside that region. The frame is not drawn on the
// cluster bounds themselves: those sit exactly on the border ranks
// where edges dogleg (a frame there would run along edge segments),
// they stretch around edge dummies, and dagre takes them from the last
// rank's border nodes only.
const ZONE_PAD_SIDE = 16;
// Half the badge (it straddles the top border) plus clearance above
// the first member.
const ZONE_PAD_TOP = 24;
const ZONE_PAD_BOTTOM = 16;
// Compact TB spacing for zoned flows. Every zone spends its padding on
// both sides, so siblings sit closer (nodesep 38 -> 30, edgesep
// 24 -> 16) to keep a three-zone rank near the article column; that
// still reserves (30 + 16) / 2 = 23px beside members, 7px beyond the
// frame. ranksep grows (54 -> 64) so ranksep/2 clears ZONE_PAD_TOP by
// 8px and an edge dogleg on a cluster's border rank never lands on
// the frame line. LR keeps its spacing, which already clears the pads.
const ZONE_TB_NODESEP = 30;
const ZONE_TB_EDGESEP = 16;
const ZONE_TB_RANKSEP = 64;
const ZONE_RADIUS = 14;
// The zone header is a tab on the top border: the trust level's glyph and
// name in the tone color, then the zone label. Half of it sits above the
// border, so ZONE_PAD_TOP (24) still clears it by 13px.
const ZONE_BADGE_HEIGHT = 22;
const ZONE_BADGE_INSET = 12;
const ZONE_BADGE_PAD_X = 8;
const ZONE_BADGE_GAP = 7;
// 12px glyph plus a 4px gap in front of the trust level.
const ZONE_BADGE_GLYPH = 16;
// Flows wider than this become a stacked list on phones (see
// FlowProps.mobile). At 390px the canvas is about 340px wide, so a
// 460px drawing would already shrink to ~74% and its 14px titles to
// ~10px.
const MOBILE_STACK_MIN_WIDTH = 460;
// Layouts per Flow, at most: the first, plus re-layouts after widening
// member slots for badges. One re-layout is normally enough.
const ZONE_LAYOUT_PASSES = 3;

function measureZoneBadge(label: string, tone: ZoneTone): number {
  // Trust level 10.5px bold (~5% wider than semibold), label 11.5px
  // semibold, plus 4px of safety.
  return Math.ceil(
    ZONE_BADGE_PAD_X * 2 +
      ZONE_BADGE_GLYPH +
      estimateTextWidth(ZONE_TONE_STYLE[tone].label, 10.5) * 1.05 +
      ZONE_BADGE_GAP +
      estimateTextWidth(label, 11.5) +
      4,
  );
}

export interface NodeProps {
  id: string;
  kind?: DiagramKind;
  emphasis?: boolean;
  // Id of the <Zone> this node sits in. Only needed when the node is
  // not nested inside its <Zone>; nesting wins if both are given.
  zone?: string;
  // Short tag printed above the title, e.g. the identity a component
  // runs as ("root", "user"). Only use it when it carries meaning;
  // the role glyph already tells readers what kind of thing it is.
  tag?: string;
  // Glyph in front of the title, when the kind's glyph is not the best
  // cue (a name from components/visual/glyphs.ts, e.g. "globe").
  icon?: GlyphName;
  // Outcome chips under the title: "allow · alert · block" or a list of
  // words. A node whose whole text is verdict words gets chips anyway.
  outcomes?: string | string[];
  // One or two sentences on the node's role, shown in its tooltip when a
  // reader hovers or focuses it, and in the text outline.
  note?: string;
  children?: React.ReactNode;
}

export interface EdgeProps {
  from: string;
  to: string;
  label?: string;
  // solid (default) call · dashed reply or event · dotted set-up or
  // optional · bidirectional · block (refused here).
  variant?: EdgeVariant;
  // The path the diagram is about: blue, and while the figure is in view
  // a dash flows along it (never under reduced motion).
  emphasis?: boolean;
}

export interface ZoneProps {
  id: string;
  // Printed on the zone badge, e.g. "Z1 · Privileged services".
  label: string;
  // Printed on the badge next to the label and drives the tint.
  tone: ZoneTone;
  // <Node> (and optionally <Edge>) children. A zone may instead be
  // declared empty and populated with <Node zone="id">.
  children?: React.ReactNode;
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function Node(_props: NodeProps): React.ReactElement | null {
  return null;
}
(Node as unknown as { __diagramKind: symbol }).__diagramKind = NODE_MARKER;

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function Edge(_props: EdgeProps): React.ReactElement | null {
  return null;
}
(Edge as unknown as { __diagramKind: symbol }).__diagramKind = EDGE_MARKER;

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function Zone(_props: ZoneProps): React.ReactElement | null {
  return null;
}
(Zone as unknown as { __diagramKind: symbol }).__diagramKind = ZONE_MARKER;

type ZoneSpec = Omit<ZoneProps, 'children'>;

export interface ResolvedZone {
  id: string;
  label: string;
  tone: ZoneTone;
  members: string[];
  badgeWidth: number;
}

// A group in the phone list or the text version: a trust zone, or a plain
// group with no tone (a scene's untoned place).
export type OutlineZone = Omit<ResolvedZone, 'tone' | 'badgeWidth'> & { tone?: ZoneTone };

interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface PlacedZone extends ResolvedZone, Rect {
  // Left edge of the badge; it straddles the zone's top border.
  badgeX: number;
}

export interface ResolvedNode {
  id: string;
  // The kind it draws as: a generic node in an external zone is drawn as
  // an external service.
  kind: DiagramKind;
  emphasis: boolean;
  lines: string[];
  tag?: string;
  glyph?: GlyphName;
  outcomes?: Outcome[];
  note?: string;
  zone?: string;
  width: number;
  height: number;
  // Set by dagre after layout — center coordinates of the node.
  x: number;
  y: number;
}

export interface ResolvedEdge {
  from: string;
  to: string;
  label?: string;
  variant: EdgeVariant;
  emphasis: boolean;
  points: { x: number; y: number }[];
  labelPoint?: { x: number; y: number };
}

// Three rendering strategies for the underlying SVG:
//
//  - 'native': SVG sized at natural pixels via `width`/`height`
//    attributes; the parent figure scrolls horizontally on narrow
//    viewports. Useful when the author needs guaranteed crisp text
//    and is happy to scroll.
//  - 'scale': SVG keeps its `viewBox` but renders with
//    `width: 100%; height: auto; max-width: ${natural}px`. Scales
//    down uniformly when the container is narrower than the
//    natural width; never upscales beyond natural.
//  - 'auto' (default): same as 'scale' for the inline render. The
//    lightbox affordance gives readers a 1:1 native view via the
//    expand button when the inline scale gets too small.
export type DiagramFit = 'native' | 'scale' | 'auto';

// How a Flow behaves below 640px:
//
//  - 'stack': the drawing is replaced by a vertical list, grouped by
//    zone, where each card lists its outgoing arrows ("reads → Config").
//    The expand button still opens the drawing.
//  - 'scale': the drawing shrinks to the column width.
//  - 'scroll': the drawing keeps up to 620px and pans sideways, with a
//    "scroll sideways" hint.
//  - 'auto' (default): 'stack' when the drawing is wider than 460px,
//    otherwise 'scale'.
export type FlowMobile = 'auto' | 'stack' | 'scale' | 'scroll';

interface FlowProps {
  direction?: 'LR' | 'TB';
  caption?: string;
  // Controls how the SVG sizes inside the figure container. Default
  // 'auto' is the right choice for almost every page in the docs;
  // reach for 'native' only when readability of every label at full
  // pixel size matters more than fitting the column.
  fit?: DiagramFit;
  // Tighten dagre spacing (`ranksep` 78→54, `nodesep` 56→38) and
  // shrink the per-node max-width upper bound. Cuts ~15-20% off the
  // natural width on most graphs with negligible legibility cost.
  compact?: boolean;
  // Marks this diagram as one we know is wider than the article
  // column and we accept the trade-off (the lightbox affordance is
  // the readable path). Without this, the build-time width gate
  // (scripts/check-diagram-widths.ts) fails the build at
  // ARTICLE_WIDTH_HARD_LIMIT.
  oversize?: boolean;
  // Print each node's role ("Policy", "Control plane") as a tag above
  // its title. Off by default: the role glyph carries the role, and a
  // tag on every card is noise. A node's own `tag` always wins.
  kindLabels?: boolean;
  // Phone behaviour; see FlowMobile.
  mobile?: FlowMobile;
  // The key under the drawing (roles and fixed edge styles). Shown when
  // the diagram has three or more roles or a styled edge; false hides it.
  legend?: boolean;
  // Let the dash flow along `emphasis` edges while the figure is in view.
  // Never runs under reduced motion; false keeps the path static.
  animate?: boolean;
  children?: React.ReactNode;
}

function explicitOutcomes(value: string | string[] | undefined): Outcome[] | undefined {
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    const out: Outcome[] = [];
    for (const word of value) {
      const tone = outcomeTone(word);
      if (tone) out.push({ word: word.toLowerCase(), tone });
      else console.warn(`[diagram] outcome "${word}" is not a verdict word; dropping it.`);
    }
    return out.length > 0 ? out : undefined;
  }
  const parsed = parseOutcomes(value) ?? (outcomeTone(value) ? [{ word: value.toLowerCase(), tone: outcomeTone(value)! }] : null);
  if (!parsed) console.warn(`[diagram] outcomes="${value}" has a word that is not a verdict; dropping them.`);
  return parsed ?? undefined;
}

// How an Edge draws: the live path wins over its variant.
// Data moving along the edges (DESIGN.md 9.2): one dot per edge, in
// reading order, on the live path when the diagram has one, else on every
// call. Dots set off one after another, so a loop reads as the story of
// one request. Reply, set-up and block edges carry none.
type PacketPlan = { begin: number; dur: number; loop: number; color: string };

function packetPlan(edges: ResolvedEdge[], styles: EdgeStyle[], rankById: Map<string, number>): Map<number, PacketPlan> {
  const live = styles.some((s) => s === 'live');
  const picked = edges
    .map((e, i) => ({ e, i, style: styles[i] }))
    .filter(({ style }) => (live ? style === 'live' : style === 'solid'))
    .sort((a, b) => (rankById.get(a.e.from) ?? 0) - (rankById.get(b.e.from) ?? 0) || a.i - b.i)
    .slice(0, 12);
  const out = new Map<number, PacketPlan>();
  if (picked.length === 0) return out;
  const DUR = 1.1;
  const STEP = 0.75;
  const loop = Math.max(4, (picked.length - 1) * STEP + DUR + 1.6);
  const color = live ? 'var(--diagram-accent-blue)' : 'var(--diagram-role-runtime)';
  picked.forEach(({ i }, n) => out.set(i, { begin: n * STEP + 0.3, dur: DUR, loop, color }));
  return out;
}

function edgeStyleOf(edge: { variant: EdgeVariant; emphasis: boolean }): EdgeStyle {
  if (edge.emphasis) return 'live';
  if (edge.variant === 'bidirectional') return 'solid';
  return edge.variant;
}

// Read all <Node>/<Edge>/<Zone> children, ignore stray whitespace/p-tags
// from the MDX renderer, and bucket them by marker. Nodes nested in a
// <Zone> are tagged with that zone's id.
function partitionChildren(children: React.ReactNode): {
  nodes: NodeProps[];
  edges: EdgeProps[];
  zones: ZoneSpec[];
} {
  const nodes: NodeProps[] = [];
  const edges: EdgeProps[] = [];
  const zones: ZoneSpec[] = [];
  const walk = (list: React.ReactNode, zoneId?: string) => {
    React.Children.forEach(list, (child) => {
      if (!React.isValidElement(child)) return;
      const marker = (child.type as unknown as { __diagramKind?: symbol }).__diagramKind;
      if (marker === NODE_MARKER) {
        const props = child.props as NodeProps;
        if (zoneId === undefined) {
          nodes.push(props);
          return;
        }
        if (props.zone !== undefined && props.zone !== zoneId) {
          console.warn(
            `[diagram] <Node id="${props.id}" zone="${props.zone}"> is nested in <Zone id="${zoneId}">; using "${zoneId}".`,
          );
        }
        nodes.push({ ...props, zone: zoneId });
      } else if (marker === EDGE_MARKER) {
        edges.push(child.props as EdgeProps);
      } else if (marker === ZONE_MARKER) {
        const { children: zoneChildren, ...spec } = child.props as ZoneProps;
        if (zoneId !== undefined) {
          // Zones do not nest; the inner one is drawn as a sibling.
          console.warn(
            `[diagram] <Zone id="${spec.id}"> is nested in <Zone id="${zoneId}">; zones do not nest, drawing it as a sibling.`,
          );
        }
        zones.push(spec);
        walk(zoneChildren, spec.id);
      }
      // Anything else (whitespace, accidental <p>) is silently dropped —
      // authors get a clean error from the missing-id check below if a
      // typo turns into a no-op.
    });
  };
  walk(children);
  return { nodes, edges, zones };
}

// Match nodes to zones, drop zones nobody sits in (dagre would lay an
// empty cluster out as a stray point), and flag authoring mistakes
// without failing the page.
function resolveZones(specs: ZoneSpec[], nodes: NodeProps[]): ResolvedZone[] {
  const byId = new Map<string, ResolvedZone>();
  for (const spec of specs) {
    if (byId.has(spec.id)) {
      console.warn(`[diagram] duplicate <Zone id="${spec.id}">; keeping the first.`);
      continue;
    }
    let tone = spec.tone;
    if (!Object.hasOwn(ZONE_TONE_STYLE, tone)) {
      // Assume the least trust rather than guess a friendlier tone.
      console.warn(`[diagram] <Zone id="${spec.id}"> has unknown tone "${String(tone)}"; using "external".`);
      tone = 'external';
    }
    const label = spec.label ?? spec.id;
    byId.set(spec.id, {
      id: spec.id,
      label,
      tone,
      members: [],
      badgeWidth: measureZoneBadge(label, tone),
    });
  }
  for (const node of nodes) {
    if (node.zone === undefined) continue;
    const zone = byId.get(node.zone);
    if (!zone) {
      console.warn(`[diagram] <Node id="${node.id}"> references unknown zone "${node.zone}".`);
      continue;
    }
    if (!zone.members.includes(node.id)) zone.members.push(node.id);
  }
  const zones: ResolvedZone[] = [];
  for (const zone of byId.values()) {
    if (zone.members.length === 0) {
      console.warn(`[diagram] <Zone id="${zone.id}"> has no nodes; skipping it.`);
      continue;
    }
    zones.push(zone);
  }
  return zones;
}

// Dagre node id for a zone's cluster. The NUL prefix keeps it from
// colliding with any author-chosen node id.
function zoneClusterId(id: string): string {
  return `\u0000zone:${id}`;
}

export function Flow({
  direction = 'LR',
  caption,
  fit = 'auto',
  compact,
  oversize = false,
  kindLabels = false,
  mobile = 'auto',
  legend,
  animate = true,
  children,
}: FlowProps) {
  const { nodes: nodeProps, edges: edgeProps, zones: zoneSpecs } = partitionChildren(children);
  const zones = resolveZones(zoneSpecs, nodeProps);
  // Every zone-specific branch below keys off this, so a Flow without
  // (populated) zones takes exactly the pre-zone code path.
  const hasZones = zones.length > 0;
  const zoneToneById = new Map(zones.map((zone) => [zone.id, zone.tone]));
  // A generic node in an external zone is an external service.
  const drawKindOf = (p: NodeProps): DiagramKind => {
    const kind: DiagramKind = p.kind && Object.hasOwn(KIND_TO_STYLE, p.kind) ? p.kind : 'generic';
    if (kind === 'generic' && p.zone !== undefined && zoneToneById.get(p.zone) === 'external') return 'external';
    return kind;
  };

  if (nodeProps.length === 0) {
    return (
      <FlowContainer caption={caption}>
        <p style={{ color: 'var(--color-fd-muted-foreground)', fontSize: 14 }}>
          (Empty Flow — add at least one Node.)
        </p>
      </FlowContainer>
    );
  }

  // A short, unbranched process is more legible as a horizontal operating
  // rail than as a narrow vertical ladder. Preserve explicit topology, but
  // promote a TB chain when its measured width still fits the article.
  const isLinear = isLinearChain(nodeProps, edgeProps);
  const compactNodeWidth = nodeProps.reduce((sum, node) => {
    const kind = drawKindOf(node);
    const measured = measureLabel(flattenToLines(node.children), {
      kind,
      compact: true,
      tag: node.tag ?? (kindLabels ? KIND_TO_STYLE[kind].label : undefined),
      outcomes: explicitOutcomes(node.outcomes),
    });
    return sum + measured.width;
  }, 0);
  const compactTransitionWidth = edgeProps.reduce((sum, edge) => {
    const labelWidth = measureEdgeLabel(edge.label);
    return sum + Math.max(54, labelWidth);
  }, 0);
  const compactCandidateWidth = compactNodeWidth + compactTransitionWidth + 56;
  // Zoned flows keep the author's direction and topology-sized cards:
  // the zone frames are the organizing structure, so the chain
  // promotions and the dense geometry (whose 11px side gap cannot fit
  // a zone border) do not apply.
  const autoLinearHorizontal =
    !hasZones &&
    direction === 'TB' &&
    compact !== false &&
    isLinear &&
    nodeProps.length <= 5 &&
    compactCandidateWidth <= ARTICLE_WIDTH_TARGET;
  const layoutDirection: 'LR' | 'TB' = autoLinearHorizontal ? 'LR' : direction;
  const compactMode = compact ?? (layoutDirection === 'TB' || autoLinearHorizontal);
  const processRail = !hasZones && direction === 'TB' && isLinear && !autoLinearHorizontal;
  const denseMode =
    !hasZones && layoutDirection === 'TB' && !processRail && nodeProps.length >= 10;

  // Resolve node labels and dimensions. We do this once before the
  // dagre layout so the engine has correct widths to work with.
  // Gateway nodes are always emphasized — every diagram in the docs
  // points at `defenseclaw-gateway` as the system-under-design.
  const resolved: ResolvedNode[] = nodeProps.map((p) => {
    const kind = drawKindOf(p);
    const emphasis = Boolean(p.emphasis) || kind === 'gateway';
    const lines = flattenToLines(p.children);
    const tag = p.tag ?? (kindLabels ? KIND_TO_STYLE[kind].label : undefined);
    const outcomes = explicitOutcomes(p.outcomes);
    const measured = measureLabel(lines, {
      kind,
      compact: compactMode,
      dense: denseMode,
      tag,
      emphasis,
      outcomes,
    });
    return {
      id: p.id,
      kind,
      emphasis,
      lines: measured.lines,
      tag,
      glyph: p.icon,
      outcomes,
      note: p.note,
      zone: p.zone,
      // A vertical process should read like an intentional operating
      // procedure, not a skinny stack of unrelated cards. Give each step a
      // consistent rail width while leaving branched architecture diagrams
      // topology-sized.
      width: processRail ? Math.max(420, measured.width) : measured.width,
      height: measured.height,
      x: 0,
      y: 0,
    };
  });

  const idToNode = new Map(resolved.map((n) => [n.id, n]));

  const zonedTB = hasZones && layoutDirection === 'TB';
  const marginX = denseMode ? 16 : compactMode ? 26 : 28;
  const marginY = denseMode ? 16 : 28;

  // Build the dagre graph. Spacing is tuned a touch wider than the
  // dagre defaults so labels don't crowd their neighbors at docs
  // widths. `compact` halves the breathing room — useful when the
  // graph is structurally fine but bumping up against the column.
  //
  // Zones become dagre compound clusters. `extraWidth` widens a
  // node's layout slot (not its card) so a zone can fit its badge.
  const runLayout = (extraWidth?: Map<string, number>) => {
    const g = hasZones
      ? new dagre.graphlib.Graph<GraphLabel, DagreNodeLabel, EdgeLabel>({ compound: true })
      : new dagre.graphlib.Graph<GraphLabel, DagreNodeLabel, EdgeLabel>();
    g.setGraph({
      rankdir: layoutDirection,
      nodesep: denseMode ? 10 : compactMode ? (zonedTB ? ZONE_TB_NODESEP : 38) : 56,
      ranksep: denseMode ? 50 : compactMode ? (zonedTB ? ZONE_TB_RANKSEP : 54) : 78,
      edgesep: denseMode ? 12 : zonedTB ? ZONE_TB_EDGESEP : 24,
      marginx: marginX,
      marginy: marginY,
    });
    g.setDefaultEdgeLabel(() => ({}));

    for (const n of resolved) {
      g.setNode(n.id, { width: n.width + (extraWidth?.get(n.id) ?? 0), height: n.height });
    }
    for (const zone of zones) {
      g.setNode(zoneClusterId(zone.id), { width: 0, height: 0 });
      for (const member of zone.members) g.setParent(member, zoneClusterId(zone.id));
    }
    for (const e of edgeProps) {
      if (!idToNode.has(e.from) || !idToNode.has(e.to)) {
        // Skip edges with broken refs. We don't want to crash the page;
        // an authoring typo should produce a visible-but-recoverable
        // diagram.
        continue;
      }
      g.setEdge(e.from, e.to, {
        // Edge labels need a hint to dagre about their footprint so the
        // layout makes room for them.
        labelpos: 'c',
        width: measureEdgeLabel(e.label),
        height: e.label ? 22 : 0,
      });
    }

    dagre.layout(g);
    return g;
  };

  let g = runLayout();

  // A zone must be wide enough for its badge. When one is not, widen
  // its widest member's slot until that slot alone spans the badge,
  // which guarantees the fit on the next layout however dagre places
  // the other members. The card keeps its measured size, centered in
  // the wider slot. Re-check every zone after each layout: moving one
  // zone can narrow another whose width came from offset members.
  const extraWidth = new Map<string, number>();
  if (hasZones) {
    for (let pass = 1; pass < ZONE_LAYOUT_PASSES; pass++) {
      let grew = false;
      for (const zone of zones) {
        const needed = zone.badgeWidth + ZONE_BADGE_INSET * 2;
        if (zoneBounds(g, zone, idToNode, extraWidth).width >= needed) continue;
        const widest = zone.members.reduce((best, memberId) =>
          (idToNode.get(memberId)?.width ?? 0) > (idToNode.get(best)?.width ?? 0) ? memberId : best,
        );
        const extra = Math.ceil(needed - ZONE_PAD_SIDE * 2 - (idToNode.get(widest)?.width ?? 0));
        if (extra > (extraWidth.get(widest) ?? 0)) {
          extraWidth.set(widest, extra);
          grew = true;
        }
      }
      if (!grew) break;
      g = runLayout(extraWidth);
    }
  }

  for (const n of resolved) {
    const laid = g.node(n.id);
    if (laid) {
      n.x = laid.x ?? 0;
      n.y = laid.y ?? 0;
    }
  }

  const resolvedEdges: ResolvedEdge[] = edgeProps
    .filter((e) => idToNode.has(e.from) && idToNode.has(e.to))
    .map((e) => {
      const dEdge = g.edge(e.from, e.to) as EdgeLabel | undefined;
      const points = (dEdge?.points ?? []) as { x: number; y: number }[];
      return {
        from: e.from,
        to: e.to,
        label: e.label,
        variant: e.variant ?? 'solid',
        emphasis: Boolean(e.emphasis),
        points,
        labelPoint:
          typeof dEdge?.x === 'number' && typeof dEdge?.y === 'number'
            ? { x: dEdge.x, y: dEdge.y }
            : undefined,
      };
    });

  const graphLabel = g.graph();
  let contentWidth = graphLabel.width ?? 0;
  let contentHeight = graphLabel.height ?? 0;

  // Every edge meets its cards at a right angle, on the visible card
  // (not a zone's widened layout slot).
  squarePorts(resolvedEdges, idToNode, layoutDirection);

  let placedZones: PlacedZone[] = [];
  if (hasZones) {
    placedZones = placeZoneBadges(
      zones.map((zone) => ({ ...zone, ...zoneBounds(g, zone, idToNode, extraWidth) })),
      resolvedEdges,
    );
    routeAroundBadges(placedZones, resolvedEdges, idToNode);
    clearZoneBorders(placedZones, resolvedEdges, resolved);
    // Frames sit inside their clusters, which dagre already counted in
    // the graph size; take the max anyway so the width gate and the
    // lightbox can never see a frame poke out of the viewBox.
    contentWidth = Math.max(contentWidth, ...placedZones.map((z) => z.x + z.width + marginX));
    contentHeight = Math.max(contentHeight, ...placedZones.map((z) => z.y + z.height + marginY));
  }

  const width = Math.ceil(contentWidth) + 16;
  const height = Math.ceil(contentHeight) + 16;

  // Rank each node along the layout's primary axis so the entrance
  // animation lights up nodes in reading order (LR → left-to-right
  // columns, TB → top-to-bottom rows). Edges inherit their source
  // node's rank + a half-step so each edge starts as soon as its
  // source has landed.
  const rankAxis = (n: ResolvedNode) => (layoutDirection === 'LR' ? n.x : n.y);
  const nodesByRank = [...resolved].sort((a, b) => rankAxis(a) - rankAxis(b));
  const rankById = new Map<string, number>();
  nodesByRank.forEach((n, i) => rankById.set(n.id, i));

  const ariaLabel = caption ?? 'Flow diagram';

  // Fit mode controls how the SVG sizes within its container.
  // `native` keeps natural pixels (parent figure scrolls); `scale`
  // and `auto` use the viewBox with a max-width cap so the SVG
  // shrinks to fit narrow viewports without ever upscaling past its
  // natural size.
  const sizeStyle: React.CSSProperties =
    fit === 'native'
      ? {
          display: 'block',
          margin: '0 auto',
          maxWidth: 'none',
          width,
          height,
        }
      : {
          display: 'block',
          margin: '0 auto',
          width: '100%',
          height: 'auto',
          maxWidth: width,
          // On phones, wide flows retain enough width for labels to stay
          // legible and pan inside the diagram frame. Narrow vertical flows
          // keep their natural width and are not artificially enlarged.
          ['--diagram-mobile-width' as string]: `${Math.min(width, 620)}px`,
        };

  const svgAttrs =
    fit === 'native'
      ? { width, height }
      : ({} as { width?: number; height?: number });

  const edgeStyles = resolvedEdges.map(edgeStyleOf);
  const hasLive = edgeStyles.includes('live');
  const packets = animate ? packetPlan(resolvedEdges, edgeStyles, rankById) : new Map<number, PacketPlan>();
  const legendItems = legend === false ? [] : autoLegend(resolved.map((n) => n.kind), edgeStyles);

  const svg = (
    <svg
      className="fd-flow-svg"
      data-layout={layoutDirection.toLowerCase()}
      data-process-rail={processRail ? 'true' : undefined}
      data-live={hasLive && animate ? 'true' : undefined}
      data-viz-graph=""
      viewBox={`0 0 ${width} ${height}`}
      {...svgAttrs}
      style={sizeStyle}
      role="img"
      aria-label={ariaLabel}
      preserveAspectRatio="xMidYMid meet"
    >
      <g className="viz-zoom-layer">
      {/* Zone frames sit underneath everything else. */}
      {placedZones.length > 0 && (
        <g className="fd-flow-zones">
          {placedZones.map((zone) => (
            <FlowZone key={zone.id} zone={zone} />
          ))}
        </g>
      )}

      {/* Edges first so they sit underneath the node panels. */}
      {resolvedEdges.map((edge, i) => (
        <FlowEdge
          key={`e-${i}`}
          edge={edge}
          sourceKind={idToNode.get(edge.from)?.kind ?? 'generic'}
          animate={animate}
          fromRank={rankById.get(edge.from) ?? 0}
          labelBackground={labelBackground(edge, placedZones)}
          packet={packets.get(i)}
        />
      ))}

      {/* Zone badges go over the edges, like edge label chips, so an
          edge entering a zone never strikes through its name. Padding
          keeps them clear of every node. */}
      {placedZones.length > 0 && (
        <g className="fd-flow-zone-badges">
          {placedZones.map((zone) => (
            <FlowZoneBadge key={zone.id} zone={zone} />
          ))}
        </g>
      )}

      {resolved.map((node) => (
        <FlowNode
          key={node.id}
          node={node}
          rank={rankById.get(node.id) ?? 0}
          processStep={processRail ? (rankById.get(node.id) ?? 0) + 1 : undefined}
        />
      ))}
      </g>
    </svg>
  );

  const mobileMode: Exclude<FlowMobile, 'auto'> =
    mobile === 'auto' ? (width > MOBILE_STACK_MIN_WIDTH ? 'stack' : 'scale') : mobile;

  return (
    <DiagramLightbox
      caption={caption}
      naturalWidth={width}
      naturalHeight={height}
      ariaLabel={ariaLabel}
      oversize={oversize}
      mobile={mobileMode}
      legend={legendItems.length > 0 ? <DiagramLegend items={legendItems} /> : undefined}
      textAlternative={<FlowOutline nodes={resolved} edges={resolvedEdges} zones={zones} direction={layoutDirection} numbered={processRail} />}
      mobileFallback={
        mobileMode === 'stack' ? (
          <FlowStack
            nodes={resolved}
            edges={resolvedEdges}
            zones={zones}
            direction={layoutDirection}
            numbered={processRail}
            ariaLabel={ariaLabel}
          />
        ) : undefined
      }
    >
      {svg}
    </DiagramLightbox>
  );
}

// The fill behind an edge label: the zone it sits in, else the canvas,
// so the label reads as cut out of the line rather than a white box
// floating on a tinted zone.
function labelBackground(edge: ResolvedEdge, zones: PlacedZone[]): string {
  if (!edge.label || zones.length === 0) return 'var(--diagram-canvas)';
  const first = edge.points[0];
  const last = edge.points[edge.points.length - 1];
  const point = edge.labelPoint ?? (first && last ? { x: (first.x + last.x) / 2, y: (first.y + last.y) / 2 } : undefined);
  if (!point) return 'var(--diagram-canvas)';
  const zone = zones.find(
    (z) => point.x >= z.x && point.x <= z.x + z.width && point.y >= z.y && point.y <= z.y + z.height,
  );
  return zone ? ZONE_TONE_STYLE[zone.tone].fill : 'var(--diagram-canvas)';
}

// Short name of a zone for the phone list: "Z1" from "Z1 · Services",
// else the whole label.
function zoneShortName(label: string): string {
  const head = label.split(' · ')[0]?.trim();
  return head && /^Z\d+$/i.test(head) ? head : label;
}

// The groups the phone list and the text version walk. By default: the
// zones in declaration order, then the nodes outside every zone, each in
// reading order. With `ordered` (a scene's `order`), the nodes stay in
// the order given, and a new group starts wherever the zone changes.
function outlineGroups(
  nodes: ResolvedNode[],
  zones: OutlineZone[],
  direction: 'LR' | 'TB',
  ordered?: boolean,
): { zone?: OutlineZone; nodes: ResolvedNode[] }[] {
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const zoneOf = (n: ResolvedNode) => (n.zone ? zoneById.get(n.zone) : undefined);
  if (ordered) {
    const groups: { zone?: OutlineZone; nodes: ResolvedNode[] }[] = [];
    for (const node of nodes) {
      const last = groups[groups.length - 1];
      if (last && last.zone === zoneOf(node)) last.nodes.push(node);
      else groups.push({ zone: zoneOf(node), nodes: [node] });
    }
    return groups;
  }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const readingOrder = (a: ResolvedNode, b: ResolvedNode) =>
    direction === 'LR' ? a.x - b.x || a.y - b.y : a.y - b.y || a.x - b.x;
  const groups: { zone?: OutlineZone; nodes: ResolvedNode[] }[] = zones.map((zone) => ({
    zone,
    nodes: zone.members
      .map((m) => byId.get(m))
      .filter((n): n is ResolvedNode => Boolean(n))
      .sort(readingOrder),
  }));
  const loose = nodes.filter((n) => !zoneOf(n)).sort(readingOrder);
  if (loose.length > 0) groups.push({ nodes: loose });
  return groups;
}

function StackChips({ items }: { items: Outcome[] }) {
  return (
    <span className="diagram-stack-outcomes">
      {items.map((outcome, i) => (
        <OutcomeChip key={i} outcome={outcome} />
      ))}
    </span>
  );
}

// Phone render of a Flow: the same nodes and edges as a vertical list,
// grouped by zone in declaration order. Each card names its outgoing
// arrows, so the relationships survive without the drawing.
// The phone list of a drawing (also used by scenes without a portrait).
export function FlowStack({
  nodes,
  edges,
  zones,
  direction,
  numbered,
  ordered,
  ariaLabel,
}: {
  nodes: ResolvedNode[];
  edges: ResolvedEdge[];
  zones: OutlineZone[];
  direction: 'LR' | 'TB';
  numbered: boolean;
  // Keep the nodes in the given order (see outlineGroups).
  ordered?: boolean;
  ariaLabel: string;
}) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const groups = outlineGroups(nodes, zones, direction, ordered);

  const title = (n: ResolvedNode | undefined) => n?.lines[0] || n?.id || '';
  const stepById = new Map(groups.flatMap((g) => g.nodes).map((n, i) => [n.id, i + 1]));
  return (
    <div className="diagram-stack" aria-label={`${ariaLabel} (list view)`}>
      <p className="diagram-stack-hint">
        List view for small screens. Use the expand button to open the drawing.
      </p>
      {groups.map((group, gi) => {
        const tone = group.zone?.tone ? ZONE_TONE_STYLE[group.zone.tone] : undefined;
        return (
          <section
            key={group.zone?.id ?? `loose-${gi}`}
            className="diagram-stack-group"
            data-zone-tone={group.zone?.tone}
            style={
              tone
                ? ({ ['--zone-accent' as string]: tone.accent, ['--zone-fill' as string]: tone.fill } as React.CSSProperties)
                : undefined
            }
          >
            {group.zone && (
              <p className="diagram-stack-zone">
                {tone && <span className="diagram-stack-tone">{tone.label}</span>}
                <span>{group.zone.label}</span>
              </p>
            )}
            <ol className="diagram-stack-nodes">
              {group.nodes.map((node) => {
                const out = edges.filter((e) => e.from === node.id);
                const inBidi = edges.filter((e) => e.to === node.id && e.variant === 'bidirectional');
                const content = nodeContent(node.lines, node.outcomes);
                const chipsOnly = Boolean(content.outcomes) && !node.outcomes;
                return (
                  <li
                    key={node.id}
                    className="diagram-stack-node"
                    data-list-node={node.id}
                    data-kind={node.kind}
                    data-emphasis={node.emphasis ? 'true' : undefined}
                    style={{ ['--node-accent' as string]: KIND_TO_STYLE[node.kind].accent } as React.CSSProperties}
                  >
                    {node.tag && <span className="diagram-stack-tag">{node.tag}</span>}
                    <span className="diagram-stack-title">
                      <span className="diagram-stack-glyph" aria-hidden="true">
                        <Glyph name={glyphFor(node.kind, title(node), node.glyph)} size={15} strokeWidth={2} />
                      </span>
                      {numbered && <span className="diagram-stack-step">{stepById.get(node.id)}.</span>}
                      {chipsOnly && content.outcomes ? <StackChips items={content.outcomes} /> : title(node)}
                    </span>
                    {content.details.map((line, i) =>
                      line.outcomes ? (
                        <StackChips key={i} items={line.outcomes} />
                      ) : (
                        <span key={i} className="diagram-stack-detail">{line.text}</span>
                      ),
                    )}
                    {!chipsOnly && content.outcomes && <StackChips items={content.outcomes} />}
                    {(out.length > 0 || inBidi.length > 0) && (
                      <ul className="diagram-stack-edges">
                        {[...out.map((e) => ({ e, other: e.to })), ...inBidi.map((e) => ({ e, other: e.from }))].map(
                          ({ e, other }, i) => {
                            const target = byId.get(other);
                            const targetZone = target?.zone ? zoneById.get(target.zone) : undefined;
                            const crosses = Boolean(targetZone) && target?.zone !== node.zone;
                            return (
                              <li key={i}>
                                {e.label && <span className="diagram-stack-verb">{e.label}</span>}
                                <span aria-hidden className="diagram-stack-arrow">
                                  {e.variant === 'bidirectional' ? '↔' : '→'}
                                </span>
                                <span className="diagram-stack-target">{title(target)}</span>
                                {crosses && targetZone && (
                                  <span className="diagram-stack-crossing">
                                    {zoneShortName(targetZone.label)}
                                  </span>
                                )}
                              </li>
                            );
                          },
                        )}
                      </ul>
                    )}
                  </li>
                );
              })}
            </ol>
          </section>
        );
      })}
    </div>
  );
}

// The text version of a Flow, for readers who cannot see the drawing:
// the same nodes and arrows as an outline, grouped by zone in declaration
// order, in reading order. Collapsed under the caption.
export function FlowOutline({
  nodes,
  edges,
  zones,
  direction,
  numbered,
  ordered,
  children,
}: {
  nodes: ResolvedNode[];
  edges: ResolvedEdge[];
  zones: OutlineZone[];
  direction: 'LR' | 'TB';
  numbered: boolean;
  // Keep the nodes in the given order (see outlineGroups).
  ordered?: boolean;
  // More text after the outline (a scene's steps).
  children?: React.ReactNode;
}) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const groups = outlineGroups(nodes, zones, direction, ordered);
  const title = (n: ResolvedNode | undefined) => n?.lines[0] || n?.id || '';
  const List = numbered ? 'ol' : 'ul';
  const items = (group: { nodes: ResolvedNode[] }) => (
    <List>
      {group.nodes.map((node) => {
        const out = edges.filter((e) => e.from === node.id);
        const details = node.lines.slice(1).filter(Boolean);
        if (node.outcomes && node.outcomes.length > 0) details.push(node.outcomes.map((o) => o.word).join(', '));
        return (
          <li key={node.id}>
            <strong>{title(node)}</strong>
            {details.length > 0 && <span>: {details.join(', ')}</span>}
            <span className="diagram-text-role"> ({KIND_TO_STYLE[node.kind].label.toLowerCase()})</span>
            {node.note && <span>. {node.note}</span>}
            {out.length > 0 && (
              <ul>
                {out.map((e, i) => {
                  const target = byId.get(e.to);
                  const targetZone = target?.zone ? zoneById.get(target.zone) : undefined;
                  const crosses = Boolean(targetZone) && target?.zone !== node.zone;
                  return (
                    <li key={i}>
                      {e.label ? `${e.label} ` : ''}
                      <span aria-hidden>{e.variant === 'bidirectional' ? '↔' : '→'}</span>
                      <span className="sr-only">{e.variant === 'bidirectional' ? ' both ways with ' : ' to '}</span> {title(target)}
                      {crosses && targetZone ? ` (${targetZone.label})` : ''}
                    </li>
                  );
                })}
              </ul>
            )}
          </li>
        );
      })}
    </List>
  );
  return (
    <details className="diagram-text">
      <summary>Text version of this diagram</summary>
      {groups.length === 1 && !groups[0].zone
        ? items(groups[0])
        : groups.map((group, gi) => (
            <div key={group.zone?.id ?? `loose-${gi}`} className="diagram-text-group">
              {group.zone && (
                <p className="diagram-text-zone">
                  {group.zone.tone ? `${ZONE_TONE_STYLE[group.zone.tone].label}: ` : ''}
                  {group.zone.label}
                </p>
              )}
              {items(group)}
            </div>
          ))}
      {children}
    </details>
  );
}

// Zone frame: the member layout slots (a card plus any badge-driven
// widening) padded by ZONE_PAD_*. See the note on ZONE_PAD_SIDE for
// why this, and not dagre's cluster bounds, is what gets drawn.
function zoneBounds(
  g: Graph<GraphLabel, DagreNodeLabel, EdgeLabel>,
  zone: ResolvedZone,
  idToNode: Map<string, ResolvedNode>,
  extraWidth: Map<string, number>,
): Rect {
  let left = Infinity;
  let top = Infinity;
  let right = -Infinity;
  let bottom = -Infinity;
  for (const memberId of zone.members) {
    const laid = g.node(memberId);
    const card = idToNode.get(memberId);
    if (!laid || !card) continue;
    const x = laid.x ?? 0;
    const y = laid.y ?? 0;
    const halfW = (card.width + (extraWidth.get(memberId) ?? 0)) / 2;
    left = Math.min(left, x - halfW - ZONE_PAD_SIDE);
    right = Math.max(right, x + halfW + ZONE_PAD_SIDE);
    top = Math.min(top, y - card.height / 2 - ZONE_PAD_TOP);
    bottom = Math.max(bottom, y + card.height / 2 + ZONE_PAD_BOTTOM);
  }
  return { x: left, y: top, width: right - left, height: bottom - top };
}

// Dagre ends an edge where the line toward the card's center meets its
// border, often near a corner; the right-angle route then runs along that
// border and the arrowhead lies sideways. Square every end instead: the
// edge meets the card at a right angle, on the side it comes from, ends
// that share a side are spread apart, and the turn next to the card sits
// in the gap past the card's whole rank. Edges that leave (or reach) one
// side and turn the same way turn at nested distances, so they never run
// on top of each other or cross there.
function squarePorts(edges: ResolvedEdge[], nodeById: Map<string, ResolvedNode>, direction: 'LR' | 'TB'): void {
  type Side = 'top' | 'bottom' | 'left' | 'right';
  interface Port {
    node: ResolvedNode;
    side: Side;
    // Where on the side the edge meets the card.
    at: number;
    // The next point along the route, away from the card.
    toward: Point;
    out: boolean;
    depth: number;
  }
  const all = [...nodeById.values()];
  const vertical = (side: Side) => side === 'top' || side === 'bottom';
  const outward = (side: Side) => (side === 'bottom' || side === 'right' ? 1 : -1);
  const border = (n: ResolvedNode, side: Side) =>
    side === 'top' ? n.y - n.height / 2 : side === 'bottom' ? n.y + n.height / 2 : side === 'left' ? n.x - n.width / 2 : n.x + n.width / 2;
  const sideToward = (n: ResolvedNode, p: Point): Side => {
    if (direction === 'TB') {
      if (p.y < border(n, 'top')) return 'top';
      if (p.y > border(n, 'bottom')) return 'bottom';
      return p.x < n.x ? 'left' : 'right';
    }
    if (p.x < border(n, 'left')) return 'left';
    if (p.x > border(n, 'right')) return 'right';
    return p.y < n.y ? 'top' : 'bottom';
  };
  const range = (n: ResolvedNode, side: Side): [number, number] =>
    vertical(side) ? [n.x - n.width / 2 + 16, n.x + n.width / 2 - 16] : [n.y - n.height / 2 + 10, n.y + n.height / 2 - 10];
  const along = (p: Point, side: Side) => (vertical(side) ? p.x : p.y);
  const across = (p: Point, side: Side) => (vertical(side) ? p.y : p.x);
  // The far border of the card's rank on a side that faces the next
  // rank: cards in one rank share a center, not a size.
  const rankBorder = (n: ResolvedNode, side: Side) => {
    let edge = border(n, side);
    if (vertical(side) !== (direction === 'TB')) return edge;
    for (const m of all) {
      if (Math.abs(direction === 'TB' ? m.y - n.y : m.x - n.x) >= 1) continue;
      edge = outward(side) > 0 ? Math.max(edge, border(m, side)) : Math.min(edge, border(m, side));
    }
    return edge;
  };
  // An end meets the card where the route already runs when it can (a
  // straight line); when the route has to turn anyway, it meets the card
  // well inside the corner.
  const portFor = (node: ResolvedNode, toward: Point, out: boolean): Port => {
    const side = sideToward(node, toward);
    const [lo, hi] = range(node, side);
    const want = along(toward, side);
    const inset = Math.min(vertical(side) ? 24 : 8, (hi - lo) / 4);
    const at = want < lo ? lo + inset : want > hi ? hi - inset : want;
    return { node, side, at, toward, out, depth: 0 };
  };

  const routes: { edge: ResolvedEdge; start: Port; end: Port; inner: Point[] }[] = [];
  for (const edge of edges) {
    const source = nodeById.get(edge.from);
    const target = nodeById.get(edge.to);
    if (!source || !target || edge.from === edge.to || edge.points.length < 2) continue;
    const inner = edge.points.slice(1, -1);
    const start = portFor(source, inner[0] ?? { x: target.x, y: target.y }, true);
    const end = portFor(target, inner[inner.length - 1] ?? { x: source.x, y: source.y }, false);
    routes.push({ edge, start, end, inner });
  }

  const groups = new Map<string, Port[]>();
  for (const { start, end } of routes) {
    for (const port of [start, end]) {
      const key = `${port.node.id}:${port.side}`;
      groups.set(key, [...(groups.get(key) ?? []), port]);
    }
  }
  for (const list of groups.values()) {
    // Spread the ends that share a side, keeping their order.
    list.sort((a, b) => a.at - b.at);
    if (list.some((port, i) => i > 0 && port.at - list[i - 1].at < 14)) {
      const [lo, hi] = range(list[0].node, list[0].side);
      const gap = Math.min(28, (hi - lo) / Math.max(1, list.length - 1));
      const half = (gap * (list.length - 1)) / 2;
      const mean = list.reduce((sum, port) => sum + port.at, 0) / list.length;
      const center = Math.min(hi - half, Math.max(lo + half, mean));
      list.forEach((port, i) => (port.at = center - half + i * gap));
    }
    // Nest the turns. An edge that leaves toward higher coordinates turns
    // farther out the lower its port; one that arrives from lower
    // coordinates turns farther out the higher its port; and the mirror.
    for (const out of [true, false]) {
      for (const way of [1, -1]) {
        const turning = list.filter((port) => port.out === out && Math.sign(Math.round(along(port.toward, port.side) - port.at)) === way * (out ? 1 : -1));
        const outerFirst = out === (way > 0) ? turning : [...turning].reverse();
        outerFirst.forEach((port, i) => (port.depth = outerFirst.length - 1 - i));
      }
    }
  }

  const place = (port: Port): Point =>
    vertical(port.side) ? { x: port.at, y: border(port.node, port.side) } : { x: border(port.node, port.side), y: port.at };
  // The corners between a port and the next point of its route.
  const turn = (port: Port, from: Point): Point[] => {
    const to = port.toward;
    if (Math.abs(along(to, port.side) - along(from, port.side)) < 0.5) return [];
    const edge = rankBorder(port.node, port.side);
    const gap = (across(to, port.side) - edge) * outward(port.side);
    const at = gap > 4 ? edge + outward(port.side) * Math.min(14 + 7 * port.depth, gap * 0.7) : (across(from, port.side) + across(to, port.side)) / 2;
    const corners = vertical(port.side)
      ? [{ x: from.x, y: at }, { x: to.x, y: at }]
      : [{ x: at, y: from.y }, { x: at, y: to.y }];
    return port.out ? corners : corners.reverse();
  };

  for (const { edge, start, end, inner } of routes) {
    const s0 = place(start);
    const e0 = place(end);
    let mid: Point[];
    if (inner.length > 0) {
      mid = [...turn(start, s0), ...inner, ...turn(end, e0)];
    } else if (vertical(start.side) && vertical(end.side)) {
      const y = (s0.y + e0.y) / 2;
      mid = Math.abs(s0.x - e0.x) < 0.5 ? [] : [{ x: s0.x, y }, { x: e0.x, y }];
    } else if (!vertical(start.side) && !vertical(end.side)) {
      const x = (s0.x + e0.x) / 2;
      mid = Math.abs(s0.y - e0.y) < 0.5 ? [] : [{ x, y: s0.y }, { x, y: e0.y }];
    } else {
      mid = [vertical(start.side) ? { x: s0.x, y: e0.y } : { x: e0.x, y: s0.y }];
    }
    edge.points = [s0, ...mid, e0];
  }
}

// Pick where each badge sits along its zone's top border: left-aligned
// unless another spot crosses fewer edges or edge label chips. When every
// spot is crossed, routeAroundBadges moves those edges to the zone's side.
function placeZoneBadges(
  zones: (ResolvedZone & Rect)[],
  edges: ResolvedEdge[],
): PlacedZone[] {
  const chips: Rect[] = edges
    .filter((edge) => edge.label && edge.labelPoint)
    .map((edge) => {
      const w = measureEdgeLabel(edge.label);
      return { x: edge.labelPoint!.x - w / 2, y: edge.labelPoint!.y - 10, width: w, height: 20 };
    });
  const routes = edges
    .filter((edge) => edge.points.length >= 2)
    .map((edge) => orthogonalRoute(edge.points));
  const overlaps = (a: Rect, b: Rect) =>
    a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;

  return zones.map((zone) => {
    const badgeW = Math.min(zone.badgeWidth, zone.width - ZONE_BADGE_INSET * 2);
    const minX = zone.x + ZONE_BADGE_INSET;
    const maxX = zone.x + zone.width - ZONE_BADGE_INSET - badgeW;
    const bandTop = zone.y - ZONE_BADGE_HEIGHT / 2;
    const bandBottom = zone.y + ZONE_BADGE_HEIGHT / 2;

    // x positions where a drawn (right-angle) edge segment passes
    // through the badge band.
    const crossings: number[] = [];
    for (const route of routes) {
      for (let i = 1; i < route.length; i++) {
        const a = route[i - 1];
        const b = route[i];
        if (Math.max(a.y, b.y) < bandTop || Math.min(a.y, b.y) > bandBottom) continue;
        if (Math.abs(a.x - b.x) < 0.5) crossings.push(a.x);
        else crossings.push(a.x, b.x, (a.x + b.x) / 2);
      }
    }

    const candidates = [minX, maxX];
    for (const cx of crossings) candidates.push(cx + 8, cx - 8 - badgeW);
    let bestX = minX;
    let bestScore = Infinity;
    for (const raw of candidates) {
      const x = Math.min(maxX, Math.max(minX, raw));
      const band = { x, y: bandTop, width: badgeW, height: ZONE_BADGE_HEIGHT };
      const crossed = crossings.filter((cx) => cx > x - 2 && cx < x + badgeW + 2).length;
      const chipHits = chips.filter((chip) => overlaps(chip, band)).length;
      // A covered edge label is worse than an edge passing underneath.
      const score = chipHits * 100 + crossed;
      if (score < bestScore || (score === bestScore && x < bestX)) {
        bestScore = score;
        bestX = x;
      }
    }
    return { ...zone, badgeWidth: badgeW, badgeX: bestX };
  });
}

// A label that sits across a zone's border or badge reads as part of the
// frame. Slide it along its own route to the nearest spot that is clear
// of every frame line, badge, card and other label.
function clearZoneBorders(zones: PlacedZone[], edges: ResolvedEdge[], nodes: ResolvedNode[]): void {
  const overlaps = (a: Rect, b: Rect) =>
    a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
  const box = (edge: ResolvedEdge, at: Point): Rect => {
    const w = measureEdgeLabel(edge.label);
    return { x: at.x - w / 2, y: at.y - 10, width: w, height: 20 };
  };
  const lines: Rect[] = zones.flatMap((z) => [
    { x: z.x - 3, y: z.y, width: 6, height: z.height },
    { x: z.x + z.width - 3, y: z.y, width: 6, height: z.height },
    { x: z.x, y: z.y - 3, width: z.width, height: 6 },
    { x: z.x, y: z.y + z.height - 3, width: z.width, height: 6 },
    { x: z.badgeX - 3, y: z.y - ZONE_BADGE_HEIGHT / 2 - 3, width: z.badgeWidth + 6, height: ZONE_BADGE_HEIGHT + 6 },
  ]);
  const cards: Rect[] = nodes.map((n) => ({ x: n.x - n.width / 2 - 4, y: n.y - n.height / 2 - 4, width: n.width + 8, height: n.height + 8 }));
  const labelled = edges.filter((edge) => edge.label && edge.labelPoint && edge.points.length >= 2);
  for (const edge of labelled) {
    if (!lines.some((line) => overlaps(box(edge, edge.labelPoint!), line))) continue;
    const route = orthogonalRoute(edge.points);
    const steps: { at: Point; d: number }[] = [];
    let d = 0;
    let here = 0;
    let best = Infinity;
    for (let i = 1; i < route.length; i++) {
      const a = route[i - 1];
      const b = route[i];
      const len = Math.hypot(b.x - a.x, b.y - a.y);
      for (let t = 0; t <= len; t += 4) {
        const at = { x: a.x + ((b.x - a.x) * t) / len, y: a.y + ((b.y - a.y) * t) / len };
        steps.push({ at, d: d + t });
        const off = Math.hypot(at.x - edge.labelPoint!.x, at.y - edge.labelPoint!.y);
        if (off < best) {
          best = off;
          here = d + t;
        }
      }
      d += len;
    }
    const others = labelled.filter((other) => other !== edge).map((other) => box(other, other.labelPoint!));
    const spot = steps
      .filter((step) => step.d >= 18 && step.d <= d - 18)
      .sort((a, b) => Math.abs(a.d - here) - Math.abs(b.d - here))
      .find((step) => {
        const b = box(edge, step.at);
        return ![...lines, ...cards, ...others].some((r) => overlaps(b, r));
      });
    if (spot) edge.labelPoint = spot.at;
  }
}

// An edge that enters a zone through its badge vanishes under it and ends
// on a corner of the card. When the badge covers the way in from above,
// bring the edge down beside the zone instead, and in through the zone's
// side at the middle of the card.
function routeAroundBadges(zones: PlacedZone[], edges: ResolvedEdge[], nodeById: Map<string, ResolvedNode>): void {
  type Box = { x1: number; y1: number; x2: number; y2: number };
  const hits = (a: Point, b: Point, box: Box) =>
    Math.max(a.x, b.x) >= box.x1 && Math.min(a.x, b.x) <= box.x2 && Math.max(a.y, b.y) >= box.y1 && Math.min(a.y, b.y) <= box.y2;
  const taken = new Map<string, number>();
  for (const zone of zones) {
    const badge: Box = {
      x1: zone.badgeX - 2,
      x2: zone.badgeX + zone.badgeWidth + 2,
      y1: zone.y - ZONE_BADGE_HEIGHT / 2 - 2,
      // Past the badge's bottom too: a line that turns just under it
      // reads as running into it.
      y2: zone.y + ZONE_BADGE_HEIGHT / 2 + 8,
    };
    for (const edge of edges) {
      const target = nodeById.get(edge.to);
      if (!target || target.zone !== zone.id || edge.points.length < 2) continue;
      if (nodeById.get(edge.from)?.zone === zone.id) continue;
      const route = orthogonalRoute(edge.points);
      if (!route.some((p, i) => i > 0 && hits(route[i - 1], p, badge))) continue;
      // The last corner of the route above the badge.
      let j = route.length - 1;
      while (j > 0 && route[j].y > badge.y1 - 6) j--;
      const from = route[j];
      if (from.y > badge.y1 - 6) continue;
      const left = zone.x - 12;
      const right = zone.x + zone.width + 12;
      const goRight = Math.abs(from.x - right) <= Math.abs(from.x - left);
      const key = `${edge.to}:${goRight ? 'r' : 'l'}`;
      const k = taken.get(key) ?? 0;
      taken.set(key, k + 1);
      const y = target.y + (k % 2 === 0 ? -1 : 1) * Math.ceil(k / 2) * 14;
      const cardSide = goRight ? target.x + target.width / 2 : target.x - target.width / 2;
      const outside = goRight ? from.x >= right : from.x <= left;
      const jogY = Math.max(from.y, badge.y1 - 8);
      const sideX = goRight ? right + 10 * k : left - 10 * k;
      const tail: Point[] = outside
        ? [{ x: from.x, y }, { x: cardSide, y }]
        : [
            { x: from.x, y: jogY },
            { x: sideX, y: jogY },
            { x: sideX, y },
            { x: cardSide, y },
          ];
      edge.points = [...route.slice(0, j + 1), ...tail];
      if (edge.labelPoint && edge.labelPoint.y > from.y) {
        edge.labelPoint = { x: outside ? from.x : sideX, y: (jogY + y) / 2 };
      }
    }
  }
}

function isLinearChain(nodes: NodeProps[], edges: EdgeProps[]): boolean {
  if (nodes.length < 2 || edges.length !== nodes.length - 1) return false;
  const ids = new Set(nodes.map((node) => node.id));
  if (ids.size !== nodes.length) return false;
  const incoming = new Map(nodes.map((node) => [node.id, 0]));
  const outgoing = new Map(nodes.map((node) => [node.id, 0]));
  const nextById = new Map<string, string>();
  for (const edge of edges) {
    if (!ids.has(edge.from) || !ids.has(edge.to)) return false;
    incoming.set(edge.to, (incoming.get(edge.to) ?? 0) + 1);
    outgoing.set(edge.from, (outgoing.get(edge.from) ?? 0) + 1);
    if (nextById.has(edge.from)) return false;
    nextById.set(edge.from, edge.to);
  }
  let starts = 0;
  let ends = 0;
  let startId: string | undefined;
  for (const id of ids) {
    const inCount = incoming.get(id) ?? 0;
    const outCount = outgoing.get(id) ?? 0;
    if (inCount === 0 && outCount === 1) {
      starts += 1;
      startId = id;
    }
    else if (inCount === 1 && outCount === 0) ends += 1;
    else if (inCount !== 1 || outCount !== 1) return false;
  }
  if (starts !== 1 || ends !== 1 || !startId) return false;

  const visited = new Set<string>();
  let cursor: string | undefined = startId;
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    cursor = nextById.get(cursor);
  }
  return cursor === undefined && visited.size === ids.size;
}

function FlowContainer({
  caption,
  children,
}: {
  caption?: string;
  children: React.ReactNode;
}) {
  return (
    <figure className="diagram-figure my-8 not-prose">
      <div className="diagram-canvas overflow-x-auto">
        {children}
      </div>
      {caption && (
        <figcaption className="diagram-caption">
          {caption}
        </figcaption>
      )}
    </figure>
  );
}

function FlowNode({
  node,
  rank,
  processStep,
}: {
  node: ResolvedNode;
  // Layout-axis rank (left-to-right or top-to-bottom column index).
  // Used to stagger the entrance animation in reading order; the
  // class is gated on the parent figure's `data-animate="entered"`,
  // so the SSR render paints the final state until JS hydrates.
  rank: number;
  processStep?: number;
}) {
  const x = node.x - node.width / 2;
  const y = node.y - node.height / 2;
  const nodeAnimDelay = `${Math.min(rank, 12) * 40}ms`;

  return (
    <g
      className="fd-flow-node"
      data-kind={node.kind}
      data-node-id={node.id}
      data-title={node.lines[0] || node.id}
      data-detail={node.lines.slice(1).join(' ') || undefined}
      data-kind-label={KIND_TO_STYLE[node.kind].label}
      data-note={node.note}
      data-rank={rank}
      style={{ animationDelay: nodeAnimDelay }}
    >
      <NodeShape x={x} y={y} width={node.width} height={node.height} kind={node.kind} emphasis={node.emphasis} />

      <g transform={`translate(${x}, ${y})`}>
        <NodeLabel
          width={node.width}
          height={node.height}
          lines={node.lines}
          kind={node.kind}
          emphasis={node.emphasis}
          tag={node.tag}
          glyph={node.glyph}
          outcomes={node.outcomes}
        />
      </g>

      {processStep !== undefined && (
        <text
          x={x + node.width - 14}
          y={y + 20}
          textAnchor="end"
          aria-hidden="true"
          style={{
            fill: 'var(--diagram-row-number)',
            fontFamily: 'var(--font-sans), system-ui, sans-serif',
            fontSize: 11,
            fontWeight: 650,
            fontVariantNumeric: 'tabular-nums',
          }}
        >
          {String(processStep).padStart(2, '0')}
        </text>
      )}
    </g>
  );
}

function FlowZone({ zone }: { zone: PlacedZone }) {
  const tone = ZONE_TONE_STYLE[zone.tone];
  return (
    <rect
      className="fd-flow-zone"
      data-zone={zone.id}
      data-zone-tone={zone.tone}
      x={zone.x}
      y={zone.y}
      width={zone.width}
      height={zone.height}
      rx={ZONE_RADIUS}
      ry={ZONE_RADIUS}
      style={{
        fill: tone.fill,
        stroke: zoneStroke(zone.tone),
        strokeWidth: 1.25,
        strokeDasharray: tone.dash,
      }}
    />
  );
}

// The zone's header tab, straddling its top border: the trust level's
// glyph and name in the tone color (it carries the zone's meaning, so it
// is spelled out rather than left to the tint), then the zone label.
function FlowZoneBadge({ zone }: { zone: PlacedZone }) {
  const tone = ZONE_TONE_STYLE[zone.tone];
  return (
    <foreignObject
      className="fd-flow-zone-badge"
      data-zone={zone.id}
      x={zone.badgeX}
      y={zone.y - ZONE_BADGE_HEIGHT / 2}
      width={zone.badgeWidth}
      height={ZONE_BADGE_HEIGHT}
    >
      <ForeignDiv
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          gap: `${ZONE_BADGE_GAP}px`,
          padding: `0 ${ZONE_BADGE_PAD_X - 1}px`,
          boxSizing: 'border-box',
          border: `1.25px solid ${zoneStroke(zone.tone)}`,
          borderRadius: '999px',
          background: 'var(--diagram-canvas)',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          lineHeight: 1,
        }}
      >
        <span
          style={{
            flex: '0 0 auto',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '4px',
            color: tone.accent,
            fontSize: '10.5px',
            fontWeight: 700,
          }}
        >
          <Glyph name={tone.glyph} size={12} strokeWidth={2.2} />
          {tone.label}
        </span>
        <span
          style={{
            minWidth: 0,
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            // The zone row sets lineHeight 1; with overflow hidden that
            // cuts descenders, so the label gets a full line box.
            lineHeight: 1.3,
            color: 'var(--diagram-text)',
            fontSize: '11.5px',
            fontWeight: 600,
            letterSpacing: '-0.005em',
          }}
        >
          {zone.label}
        </span>
      </ForeignDiv>
    </foreignObject>
  );
}

function FlowEdge({
  edge,
  sourceKind,
  animate,
  fromRank,
  labelBackground,
  packet,
}: {
  edge: ResolvedEdge;
  // The kind of the node the edge leaves: a connector marks its hook
  // point with a dot where the edge starts.
  sourceKind: DiagramKind;
  animate: boolean;
  // Fill behind the label: the zone it sits in, or the canvas.
  labelBackground: string;
  // Source-node rank. The edge fades in a half-step after its source
  // node so the line reads as leaving an already-visible node.
  fromRank: number;
  packet?: PacketPlan;
}) {
  if (edge.points.length < 2) return null;
  const style = edgeStyleOf(edge);
  const firstPoint = edge.points[0];
  const lastPoint = edge.points[edge.points.length - 1];
  const mid = edge.labelPoint ?? {
    x: (firstPoint.x + lastPoint.x) / 2,
    y: (firstPoint.y + lastPoint.y) / 2,
  };
  const edgeDelayMs = (Math.min(fromRank, 12) + 0.5) * 40;
  const portDot =
    sourceKind === 'connector' && edge.variant !== 'bidirectional' ? 'var(--diagram-role-connector)' : undefined;

  return (
    <g>
      <EdgeLine
        points={edge.points}
        style={style}
        arrowStart={edge.variant === 'bidirectional'}
        startDot={portDot}
        flow={style === 'live' && animate && !packet}
        packet={packet}
        animationDelay={`${edgeDelayMs}ms`}
        attrs={{ 'data-edge': '', 'data-from': edge.from, 'data-to': edge.to, 'data-rank': fromRank, 'data-label': edge.label }}
      />
      {edge.label && (
        <EdgeLabelChip
          x={mid.x}
          y={mid.y}
          label={edge.label}
          background={labelBackground}
          emphasis={style === 'live'}
          animationDelay={`${edgeDelayMs + 200}ms`}
          attrs={{ 'data-edge-label': '', 'data-from': edge.from, 'data-to': edge.to, 'data-rank': fromRank }}
        />
      )}
    </g>
  );
}

// Edge labels read as cut out of their line: sans text on the fill
// behind it (zone or canvas), so the line stops short of the words
// instead of running under floating mono text.
function EdgeLabelChip({
  x,
  y,
  label,
  background,
  emphasis,
  animationDelay,
  attrs,
}: {
  x: number;
  y: number;
  label: string;
  background: string;
  emphasis?: boolean;
  animationDelay?: string;
  attrs?: Record<string, string | number | undefined>;
}) {
  const chipW = measureEdgeLabel(label);
  const chipH = 20;
  return (
    <foreignObject
      className="fd-flow-edge-label"
      {...attrs}
      x={x - chipW / 2}
      y={y - chipH / 2}
      width={chipW}
      height={chipH}
      style={animationDelay ? { animationDelay } : undefined}
    >
      <ForeignDiv
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '0 6px',
          boxSizing: 'border-box',
          fontFamily: 'var(--font-sans), system-ui, sans-serif',
          fontSize: '11.5px',
          fontWeight: emphasis ? 640 : 560,
          lineHeight: 1,
          color: emphasis ? 'var(--diagram-accent-blue-text)' : 'var(--diagram-edge-label)',
          background,
          borderRadius: '4px',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
        }}
      >
        {label}
      </ForeignDiv>
    </foreignObject>
  );
}
