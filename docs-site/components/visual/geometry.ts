// Geometry for edges and labels, shared by every visual. Edge paths are
// built with d3-shape: a line through a right-angle route, with a curve
// that rounds each corner (curveOrthoRounded). Pure functions; safe on the
// server and the client.
import { line, type CurveFactory } from 'd3-shape';

export interface Point {
  x: number;
  y: number;
}

// A d3-shape curve: straight segments through the points, each corner
// rounded with a quadratic of up to `radius` px (never more than half of
// either segment). Fed a right-angle route, it draws the rounded
// orthogonal edges every diagram uses.
function round(n: number): number {
  return Math.round(n * 100) / 100;
}

export function curveOrthoRounded(radius = 6): CurveFactory {
  return (context) => {
    let points: Point[] = [];
    return {
      areaStart() {},
      areaEnd() {},
      lineStart() {
        points = [];
      },
      point(x: number, y: number) {
        points.push({ x: +x, y: +y });
      },
      lineEnd() {
        if (points.length === 0) return;
        context.moveTo(round(points[0].x), round(points[0].y));
        for (let i = 1; i < points.length - 1; i++) {
          const previous = points[i - 1];
          const corner = points[i];
          const next = points[i + 1];
          const incoming = Math.hypot(corner.x - previous.x, corner.y - previous.y);
          const outgoing = Math.hypot(next.x - corner.x, next.y - corner.y);
          const r = Math.min(radius, incoming / 2, outgoing / 2);
          if (incoming === 0 || outgoing === 0 || r <= 0) {
            context.lineTo(corner.x, corner.y);
            continue;
          }
          context.lineTo(
            round(corner.x + ((previous.x - corner.x) / incoming) * r),
            round(corner.y + ((previous.y - corner.y) / incoming) * r),
          );
          context.quadraticCurveTo(
            round(corner.x),
            round(corner.y),
            round(corner.x + ((next.x - corner.x) / outgoing) * r),
            round(corner.y + ((next.y - corner.y) / outgoing) * r),
          );
        }
        const last = points[points.length - 1];
        if (points.length > 1) context.lineTo(round(last.x), round(last.y));
      },
    };
  };
}

// SVG path data for an edge: the right-angle route through `points`
// (diagonals become doglegs), corners rounded, built with d3-shape.
export function edgePath(points: Point[], radius = 6): string {
  if (points.length === 0) return '';
  const route = orthogonalRoute(points);
  if (route.length === 1) return `M ${route[0].x} ${route[0].y}`;
  return (
    line<Point>()
      .x((p) => p.x)
      .y((p) => p.y)
      .curve(curveOrthoRounded(radius))(route) ?? ''
  );
}

// The engine's older name for edgePath.
export const smoothPath = edgePath;


// The right-angle route edgePath draws, before corner rounding: diagonal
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


// A closed arrowhead at `tip`, pointing along the unit vector `dir`.
export function arrowHeadPath(tip: Point, dir: Point, length = 7, halfWidth = 3.6): string {
  const base = { x: tip.x - dir.x * length, y: tip.y - dir.y * length };
  const perp = { x: -dir.y, y: dir.x };
  return `M ${tip.x} ${tip.y} L ${base.x + perp.x * halfWidth} ${base.y + perp.y * halfWidth} L ${base.x - perp.x * halfWidth} ${base.y - perp.y * halfWidth} Z`;
}
