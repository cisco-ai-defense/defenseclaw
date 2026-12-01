// Shared visual primitives for diagrams, charts and engine visuals.
// Server-safe entry point; see audit/VISUAL-PRIMITIVES.md for the API and
// components/visual/client.ts for the client-only part (tooltip, d3
// interactions).
export * from './tokens';
export * from './geometry';
export { GLYPHS } from './glyphs';
export {
  EdgeLine,
  ForeignDiv,
  Glyph,
  NodeShape,
  OutcomeChip,
  edgePaint,
  nodeColors,
  type EdgeLineProps,
  type NodeColors,
} from './primitives';
export { DiagramLegend as Legend, DiagramLegend, autoLegend, EDGE_LEGEND_LABEL, type LegendItem } from './legend';
