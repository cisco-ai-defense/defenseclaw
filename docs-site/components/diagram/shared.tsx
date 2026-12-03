import * as React from 'react';
import {
  CYLINDER_RY,
  OUTCOME_CHIP_GAP,
  OUTCOME_CHIP_H,
  ROLE_STYLE,
  glyphFor,
  lozengePoint,
  parseOutcomes,
  type GlyphName,
  type NodeShapeName,
  type Outcome,
  type VisualRole,
} from '../visual/tokens';
import { estimateTextWidth } from '../visual/geometry';
import { ForeignDiv, Glyph, OutcomeChip } from '../visual/primitives';

// The diagram engine's own layout helpers: label measurement, the node
// label, and ids. Tokens, glyphs, shapes and geometry live in the shared
// visual module (components/visual) and are re-exported here so older
// imports keep working.
export * from '../visual/tokens';
export * from '../visual/geometry';
export { ForeignDiv, Glyph, OutcomeChip } from '../visual/primitives';

type DiagramKind = VisualRole;
const KIND_TO_STYLE = ROLE_STYLE;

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
export const NODE_ICON_SPACE = 30;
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
  // A line that fits stays one line (the width above was sized for it).
  // Word wrapping wastes up to a word per line; budget 8% for it.
  const wrap = (w: number) => (w * 1.02 <= textInner ? 1 : Math.max(1, Math.ceil((w * 1.08) / Math.max(40, textInner))));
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

// A short, deterministic-ish id we use to namespace SVG ids per diagram
// instance. Crypto.randomUUID isn't available during SSG without
// polyfills, and we only need uniqueness within the rendered HTML chunk.
let counter = 0;
export function nextDiagramId(prefix: string): string {
  counter = (counter + 1) % 1_000_000;
  return `${prefix}-${counter.toString(36)}`;
}

// Kept for callers that still ask for a role icon by kind.
export function DiagramKindIcon({ kind, size = 16 }: { kind: DiagramKind; size?: number }) {
  return <Glyph name={KIND_TO_STYLE[kind].glyph} size={size} />;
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
              marginBottom: '2px',
              paddingLeft: chipsOnly ? 0 : `${NODE_ICON_SPACE}px`,
              color: 'var(--diagram-muted)',
              fontSize: '11px',
              fontWeight: 600,
              // The tag keeps its full NODE_TAG_H (14 + 2). Overflow is
              // hidden for the ellipsis, which lets a flex item shrink
              // below its content; in a full node the column shrank the
              // tag and cut the descenders of g, p and y.
              lineHeight: '14px',
              flexShrink: 0,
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
            <span style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', minWidth: 0, paddingTop: '1px' }}>
              <span
                aria-hidden
                className="diagram-node-glyph"
                style={{
                  display: 'inline-flex',
                  flex: '0 0 auto',
                  width: '22px',
                  height: '22px',
                  marginTop: '-2px',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxSizing: 'border-box',
                  borderRadius: '7px',
                  border: `1px solid color-mix(in oklab, ${glyphColor} 42%, var(--diagram-border))`,
                  background: `color-mix(in oklab, ${glyphColor} 12%, var(--surface-raised, var(--diagram-node-bg)))`,
                  color: glyphColor,
                }}
              >
                <Glyph name={glyphName} size={13} strokeWidth={2} />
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

