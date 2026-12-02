// Client-only d3 behaviour for every graph-shaped visual (Flow, Sequence,
// architecture scenes, engine visuals). Import it lazily from a client
// component (`await import('@/components/visual/interactions')`) so pages
// without a visual never load d3. The server renders the final drawing;
// this only adds behaviour, so there is no layout shift.
//
// Markup contract (components/diagram/AUTHORING.md, "Markup contract"):
//   <svg data-viz-graph>
//     <g data-node-id data-title data-kind data-kind-label data-rank data-note? data-detail?>
//     <g data-edge data-from data-to data-rank>           (an edge; its first <path> is the stroke)
//     <foreignObject data-edge-label data-from data-to>    (its label)
//     <g data-lifeline="id">                                (Sequence lifelines follow their node)
import { select, type Selection } from 'd3-selection';
import 'd3-transition';
import { easeCubicOut } from 'd3-ease';
import { zoom, zoomIdentity, type ZoomBehavior } from 'd3-zoom';
import { MOTION } from './tokens';

export interface GraphNodeInfo {
  id: string;
  title: string;
  kindLabel: string;
  detail?: string;
  note?: string;
  incoming: { from: string; label?: string }[];
  outgoing: { to: string; label?: string }[];
  // Node box in client coordinates.
  rect: DOMRect;
  // How the node got focus: hover follows the pointer, focus stays.
  via: 'hover' | 'focus';
}

export interface EnhanceOptions {
  onNode?: (info: GraphNodeInfo | null) => void;
  // Enter or Space on a node.
  onActivate?: (id: string) => void;
}

type AnySel = Selection<Element, unknown, null, undefined>;

function titleOf(el: Element | undefined | null): string {
  return (el as HTMLElement | SVGElement | null)?.getAttribute('data-title') ?? '';
}

// Hover or focus a node: its edges and neighbours stay, the rest dims.
// Arrow keys move between nodes (roving tabindex); Home and End jump; Esc
// clears. Returns a cleanup function.
export function enhanceGraph(svg: SVGSVGElement, opts: EnhanceOptions = {}): () => void {
  const root = select(svg);
  const nodeEls = Array.from(svg.querySelectorAll<SVGGElement>('[data-node-id]'));
  if (nodeEls.length === 0) return () => {};
  const edgeEls = Array.from(svg.querySelectorAll<SVGElement>('[data-edge]'));
  const labelEls = Array.from(svg.querySelectorAll<SVGElement>('[data-edge-label]'));
  const lifelineEls = Array.from(svg.querySelectorAll<SVGElement>('[data-lifeline]'));
  const dimmable = [...nodeEls, ...edgeEls, ...labelEls, ...lifelineEls];
  const byId = new Map(nodeEls.map((el) => [el.dataset.nodeId ?? '', el]));

  const edgesOf = (id: string) =>
    edgeEls.filter((e) => e.getAttribute('data-from') === id || e.getAttribute('data-to') === id);

  svg.setAttribute('data-enhanced', 'true');
  // The drawing is now a set of focusable parts, so it is a group, not an
  // image; each node names itself.
  if (svg.getAttribute('role') === 'img') {
    svg.setAttribute('role', 'group');
    svg.setAttribute('aria-roledescription', 'diagram');
  }
  nodeEls.forEach((el, i) => {
    el.setAttribute('tabindex', i === 0 ? '0' : '-1');
    el.setAttribute('role', 'img');
    const id = el.dataset.nodeId ?? '';
    const out = edgesOf(id)
      .filter((e) => e.getAttribute('data-from') === id)
      .map((e) => {
        const label = e.getAttribute('data-label');
        const to = titleOf(byId.get(e.getAttribute('data-to') ?? ''));
        return label ? `${label} to ${to}` : `to ${to}`;
      });
    const parts = [
      el.dataset.title,
      el.dataset.detail,
      el.dataset.kindLabel,
      el.dataset.note,
      out.length > 0 ? `Arrows: ${out.join('; ')}` : undefined,
    ].filter(Boolean);
    el.setAttribute('aria-label', parts.join('. '));
  });

  let focusedId: string | null = null;

  const clear = () => {
    dimmable.forEach((el) => el.classList.remove('is-hot', 'is-dim'));
    svg.removeAttribute('data-highlight');
  };

  const highlight = (id: string) => {
    const hotEdges = new Set(edgesOf(id));
    const hotNodes = new Set<string>([id]);
    hotEdges.forEach((e) => {
      hotNodes.add(e.getAttribute('data-from') ?? '');
      hotNodes.add(e.getAttribute('data-to') ?? '');
    });
    svg.setAttribute('data-highlight', id);
    nodeEls.forEach((el) => {
      const hot = hotNodes.has(el.dataset.nodeId ?? '');
      el.classList.toggle('is-hot', hot);
      el.classList.toggle('is-dim', !hot);
    });
    edgeEls.forEach((el) => {
      const hot = hotEdges.has(el);
      el.classList.toggle('is-hot', hot);
      el.classList.toggle('is-dim', !hot);
    });
    labelEls.forEach((el) => {
      const from = el.getAttribute('data-from');
      const to = el.getAttribute('data-to');
      const hot = from === id || to === id;
      el.classList.toggle('is-hot', hot);
      el.classList.toggle('is-dim', !hot);
    });
    lifelineEls.forEach((el) => {
      const hot = hotNodes.has(el.getAttribute('data-lifeline') ?? '');
      el.classList.toggle('is-hot', hot);
      el.classList.toggle('is-dim', !hot);
    });
  };

  const info = (el: SVGGElement, via: GraphNodeInfo['via']): GraphNodeInfo => {
    const id = el.dataset.nodeId ?? '';
    const edges = edgesOf(id);
    return {
      id,
      title: el.dataset.title ?? id,
      kindLabel: el.dataset.kindLabel ?? '',
      detail: el.dataset.detail || undefined,
      note: el.dataset.note || undefined,
      incoming: edges
        .filter((e) => e.getAttribute('data-to') === id)
        .map((e) => ({ from: titleOf(byId.get(e.getAttribute('data-from') ?? '')), label: e.getAttribute('data-label') ?? undefined })),
      outgoing: edges
        .filter((e) => e.getAttribute('data-from') === id)
        .map((e) => ({ to: titleOf(byId.get(e.getAttribute('data-to') ?? '')), label: e.getAttribute('data-label') ?? undefined })),
      rect: el.getBoundingClientRect(),
      via,
    };
  };

  const show = (el: SVGGElement, via: GraphNodeInfo['via']) => {
    highlight(el.dataset.nodeId ?? '');
    opts.onNode?.(info(el, via));
  };

  const hide = () => {
    if (focusedId) {
      const el = byId.get(focusedId);
      if (el) {
        show(el, 'focus');
        return;
      }
    }
    clear();
    opts.onNode?.(null);
  };

  const centers = () =>
    nodeEls.map((el) => {
      const r = el.getBoundingClientRect();
      return { el, x: r.left + r.width / 2, y: r.top + r.height / 2 };
    });

  const move = (from: SVGGElement, key: string) => {
    const all = centers();
    const here = all.find((c) => c.el === from);
    if (!here) return;
    if (key === 'Home') return all[0]?.el;
    if (key === 'End') return all[all.length - 1]?.el;
    const dir =
      key === 'ArrowRight' ? { x: 1, y: 0 } : key === 'ArrowLeft' ? { x: -1, y: 0 } : key === 'ArrowDown' ? { x: 0, y: 1 } : { x: 0, y: -1 };
    let best: { el: SVGGElement; score: number } | null = null;
    for (const c of all) {
      if (c.el === from) continue;
      const dx = c.x - here.x;
      const dy = c.y - here.y;
      const along = dx * dir.x + dy * dir.y;
      if (along <= 1) continue;
      const across = Math.abs(dx * dir.y - dy * dir.x);
      const score = along + across * 2.2;
      if (!best || score < best.score) best = { el: c.el, score };
    }
    return best?.el;
  };

  const nodes = root.selectAll<SVGGElement, unknown>('[data-node-id]');
  nodes
    .on('pointerenter.viz', function () {
      show(this, 'hover');
    })
    .on('pointerleave.viz', () => hide())
    .on('focus.viz', function () {
      focusedId = this.dataset.nodeId ?? null;
      nodeEls.forEach((el) => el.setAttribute('tabindex', el === this ? '0' : '-1'));
      show(this, 'focus');
    })
    .on('blur.viz', function () {
      if (focusedId === this.dataset.nodeId) focusedId = null;
      // Focus moving to another node re-highlights it on its focus event.
      requestAnimationFrame(() => {
        if (!svg.contains(document.activeElement)) hide();
      });
    })
    .on('keydown.viz', function (event: KeyboardEvent) {
      if (['ArrowRight', 'ArrowLeft', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) {
        const next = move(this, event.key);
        event.preventDefault();
        if (next) (next as unknown as HTMLElement).focus();
        return;
      }
      if (event.key === 'Escape') {
        focusedId = null;
        (this as unknown as HTMLElement).blur();
        clear();
        opts.onNode?.(null);
        return;
      }
      if ((event.key === 'Enter' || event.key === ' ') && opts.onActivate) {
        event.preventDefault();
        opts.onActivate(this.dataset.nodeId ?? '');
      }
    });

  return () => {
    (nodes as unknown as AnySel).on('.viz', null);
    clear();
  };
}

// First view only: edges draw from their source to their target in rank
// order, then their arrowheads and labels appear. Solid edges draw; dashed
// and dotted ones fade, since a dash pattern cannot also draw in.
export function drawIn(svg: SVGSVGElement): void {
  const edges = Array.from(svg.querySelectorAll<SVGGElement>('[data-edge]'));
  const step = MOTION.stagger * 1.6;
  edges.forEach((edge) => {
    const rank = Math.min(Number(edge.getAttribute('data-rank') ?? 0), MOTION.maxSteps);
    const delay = rank * step;
    const stroke = edge.querySelector<SVGPathElement>('path');
    // Packets keep their own (animated) opacity.
    const rest = Array.from(edge.children).filter((c) => c !== stroke && !c.classList.contains('fd-live-flow') && !c.classList.contains('fd-packet'));
    if (!stroke) return;
    const dashed = Boolean(stroke.style.strokeDasharray) && stroke.style.strokeDasharray !== 'none';
    if (dashed) {
      select(edge).style('opacity', '0').transition().delay(delay).duration(MOTION.data).ease(easeCubicOut).style('opacity', '1');
      return;
    }
    const length = stroke.getTotalLength();
    if (!Number.isFinite(length) || length <= 0) return;
    rest.forEach((el) => ((el as SVGElement).style.opacity = '0'));
    select(stroke)
      .style('stroke-dasharray', `${length} ${length}`)
      .style('stroke-dashoffset', `${length}`)
      .transition()
      .delay(delay)
      .duration(Math.min(900, MOTION.data + length * 0.6))
      .ease(easeCubicOut)
      .style('stroke-dashoffset', '0')
      .on('end interrupt', () => {
        stroke.style.strokeDasharray = '';
        stroke.style.strokeDashoffset = '';
        rest.forEach((el) => {
          select(el).transition().duration(MOTION.base).style('opacity', '1');
        });
      });
  });
  const labels = Array.from(svg.querySelectorAll<SVGElement>('[data-edge-label]'));
  labels.forEach((label) => {
    const rank = Math.min(Number(label.getAttribute('data-rank') ?? 0), MOTION.maxSteps);
    select(label)
      .style('opacity', '0')
      .transition()
      .delay(rank * step + MOTION.data * 0.7)
      .duration(MOTION.base)
      .style('opacity', '1');
  });
}

export interface ZoomHandle {
  reset(): void;
  zoomBy(k: number): void;
  destroy(): void;
}

// Pan and zoom for the expanded view: wheel or pinch to zoom, drag to
// pan, double-click or reset() to fit. The drawing's content must sit in
// a single `.viz-zoom-layer` group.
export function attachZoom(svg: SVGSVGElement, { min = 0.5, max = 4 }: { min?: number; max?: number } = {}): ZoomHandle {
  const layer = svg.querySelector<SVGGElement>('.viz-zoom-layer');
  if (!layer) return { reset() {}, zoomBy() {}, destroy() {} };
  const root = select(svg);
  const behavior: ZoomBehavior<SVGSVGElement, unknown> = zoom<SVGSVGElement, unknown>()
    .scaleExtent([min, max])
    .on('zoom', (event) => {
      layer.setAttribute('transform', event.transform.toString());
    });
  root.call(behavior).on('dblclick.zoom', null);
  root.on('dblclick.vizreset', () => root.transition().duration(MOTION.base).call(behavior.transform, zoomIdentity));
  return {
    reset: () => root.transition().duration(MOTION.base).call(behavior.transform, zoomIdentity),
    zoomBy: (k: number) => root.transition().duration(MOTION.base).call(behavior.scaleBy, k),
    destroy: () => {
      root.on('.zoom', null).on('dblclick.vizreset', null);
      layer.removeAttribute('transform');
    },
  };
}
