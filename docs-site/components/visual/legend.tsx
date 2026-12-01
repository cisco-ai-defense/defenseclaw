import { Glyph, edgePaint } from './primitives';
import { ROLE_STYLE as KIND_TO_STYLE, OUTCOME_STYLE, type VisualRole as DiagramKind, type GlyphName, type OutcomeTone, type EdgeStyle } from './tokens';

// The key under a diagram: the roles it draws (glyph in the role color and
// the role's name) and the edge styles whose meaning is fixed site-wide.
// Server-rendered HTML; it is part of the figure, not of the drawing, so
// it also shows next to the phone list.

export type LegendItem =
  | { type: 'kind'; kind: DiagramKind; label?: string }
  | { type: 'edge'; style: EdgeStyle; label: string }
  | { type: 'outcome'; tone: OutcomeTone; label?: string }
  | { type: 'glyph'; glyph: GlyphName; color: string; label: string };

// Edge styles the legend may explain. Dashed edges are left out on
// purpose: older diagrams use them for replies, fallbacks and optional
// paths alike, so a single meaning would be wrong somewhere.
export const EDGE_LEGEND_LABEL: Partial<Record<EdgeStyle, string>> = {
  live: 'the path this diagram follows',
  block: 'refused here',
  dotted: 'set up once, or optional',
};

function EdgeSwatch({ style }: { style: EdgeStyle }) {
  const paint = edgePaint(style);
  return (
    <svg width="26" height="10" viewBox="0 0 26 10" aria-hidden="true" focusable="false">
      <path
        d="M 1 5 H 18"
        style={{ fill: 'none', stroke: paint.stroke, strokeWidth: paint.width, strokeDasharray: paint.dash, strokeLinecap: paint.cap }}
      />
      {style === 'block' ? (
        <circle cx="21" cy="5" r="4" style={{ fill: 'var(--diagram-outcome-block)' }} />
      ) : (
        <path d="M 25 5 L 18 1.6 L 18 8.4 Z" style={{ fill: paint.stroke }} />
      )}
    </svg>
  );
}

export function DiagramLegend({ items, label = 'Key' }: { items: LegendItem[]; label?: string }) {
  if (items.length === 0) return null;
  return (
    <div className="diagram-legend" role="list" aria-label="Diagram key">
      <span className="diagram-legend-title" aria-hidden="true">
        {label}
      </span>
      {items.map((item, i) => {
        if (item.type === 'kind') {
          const style = KIND_TO_STYLE[item.kind];
          return (
            <span key={i} role="listitem" className="diagram-legend-item" data-kind={item.kind}>
              <span className="diagram-legend-glyph" style={{ color: item.kind === 'gateway' ? 'var(--diagram-accent-blue)' : style.accent }}>
                <Glyph name={style.glyph} size={14} strokeWidth={2} />
              </span>
              {item.label ?? style.label}
            </span>
          );
        }
        if (item.type === 'outcome') {
          const style = OUTCOME_STYLE[item.tone];
          return (
            <span key={i} role="listitem" className="diagram-legend-item">
              <span className="diagram-legend-glyph" style={{ color: style.color }}>
                <Glyph name={style.glyph} size={14} strokeWidth={2.2} />
              </span>
              {item.label ?? style.label}
            </span>
          );
        }
        if (item.type === 'glyph') {
          return (
            <span key={i} role="listitem" className="diagram-legend-item">
              <span className="diagram-legend-glyph" style={{ color: item.color }}>
                <Glyph name={item.glyph} size={14} strokeWidth={2} />
              </span>
              {item.label}
            </span>
          );
        }
        return (
          <span key={i} role="listitem" className="diagram-legend-item">
            <EdgeSwatch style={item.style} />
            {item.label}
          </span>
        );
      })}
    </div>
  );
}

// Legend for a diagram that draws these kinds and edge styles: roles only
// when there are at least three distinct ones (fewer read on their own),
// plus every edge style with a fixed meaning.
export function autoLegend(kinds: DiagramKind[], edgeStyles: EdgeStyle[]): LegendItem[] {
  const order: DiagramKind[] = ['operator', 'agent', 'connector', 'gateway', 'policy', 'decision', 'datastore', 'generic', 'external'];
  const present = order.filter((kind) => kinds.includes(kind));
  const named = present.filter((kind) => kind !== 'generic');
  const items: LegendItem[] = named.length >= 3 ? named.map((kind) => ({ type: 'kind', kind }) as LegendItem) : [];
  const edgeOrder: EdgeStyle[] = ['live', 'dotted', 'block'];
  for (const style of edgeOrder) {
    const label = EDGE_LEGEND_LABEL[style];
    if (label && edgeStyles.includes(style)) items.push({ type: 'edge', style, label });
  }
  return items;
}

