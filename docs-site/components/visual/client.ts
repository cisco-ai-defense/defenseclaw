// Client-only entry point of the shared visual module (see
// components/diagram/AUTHORING.md). The tooltip is a client component; the d3
// behaviours are loaded on demand so a page pays for d3 only when a visual
// comes near the viewport:
//
//   const { enhanceGraph, drawIn, attachZoom } = await loadInteractions();
export { VizTooltip, type VizTooltipProps } from './tooltip';
export type { GraphNodeInfo, EnhanceOptions, ZoomHandle } from './interactions';

export function loadInteractions() {
  return import('./interactions');
}
