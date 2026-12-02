'use client';

import { useEffect, useRef, useState, type KeyboardEvent } from 'react';

// A step-through for an architecture blueprint: pick a request ("A web
// request"), then step along its path. Each step lights its nodes and
// edges on every drawing of the figure (landscape, portrait, phone list)
// and dims the rest; the step's text is announced. The drawing itself
// never changes, so nothing is lost without JavaScript: the same steps
// are listed in the text version.
export interface BpStep {
  // A short name for the step ("The egress proxy decides").
  title: string;
  // One or two plain sentences.
  text: string;
  // Node ids lit in this step.
  nodes: string[];
  // Edges lit, as [from, to]. Default: every edge between two lit nodes.
  edges?: [string, string][];
}

export interface BpWalk {
  // The request, as a button label ("A tool call").
  label: string;
  steps: BpStep[];
}

function apply(root: Element | null, step: BpStep | undefined) {
  const figure = root?.closest('figure');
  if (!figure) return;
  const canvas = figure.querySelector('.diagram-canvas');
  if (!canvas) return;
  const nodes = new Set(step?.nodes ?? []);
  const pairs = step?.edges ? new Set(step.edges.map(([a, b]) => `${a}>${b}`)) : null;
  const edgeHot = (el: Element) => {
    const from = el.getAttribute('data-from') ?? '';
    const to = el.getAttribute('data-to') ?? '';
    return pairs ? pairs.has(`${from}>${to}`) : nodes.has(from) && nodes.has(to);
  };
  canvas.querySelectorAll<SVGSVGElement>('svg[data-viz-graph]').forEach((svg) => {
    if (step) svg.setAttribute('data-tour', 'on');
    else svg.removeAttribute('data-tour');
    svg.querySelectorAll('[data-node-id]').forEach((el) => {
      el.classList.toggle('tour-hot', Boolean(step) && nodes.has(el.getAttribute('data-node-id') ?? ''));
    });
    svg.querySelectorAll('[data-edge], [data-edge-label]').forEach((el) => {
      el.classList.toggle('tour-hot', Boolean(step) && edgeHot(el));
    });
  });
  canvas.querySelectorAll('.diagram-stack').forEach((list) => {
    if (step) list.setAttribute('data-tour', 'on');
    else list.removeAttribute('data-tour');
    list.querySelectorAll('[data-list-node]').forEach((el) => {
      el.classList.toggle('tour-hot', Boolean(step) && nodes.has(el.getAttribute('data-list-node') ?? ''));
    });
  });
}

export function BlueprintSteps({ walks, label = 'Walk through' }: { walks: BpWalk[]; label?: string }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [walk, setWalk] = useState(-1);
  const [step, setStep] = useState(0);
  const current = walk >= 0 ? walks[walk] : undefined;
  const count = current?.steps.length ?? 0;
  const shown = current?.steps[Math.min(step, Math.max(0, count - 1))];

  useEffect(() => {
    apply(ref.current, shown);
  }, [shown]);

  useEffect(() => {
    const el = ref.current;
    return () => apply(el, undefined);
  }, []);

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (!current) return;
    if (e.key === 'ArrowRight' && step < count - 1) {
      e.preventDefault();
      setStep(step + 1);
    } else if (e.key === 'ArrowLeft' && step > 0) {
      e.preventDefault();
      setStep(step - 1);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      setWalk(-1);
    }
  };

  return (
    <div ref={ref} className="bp-steps" data-active={current ? 'true' : undefined} onKeyDown={onKey}>
      <div className="bp-steps-bar" role="group" aria-label={label}>
        <span className="bp-steps-label">{label}</span>
        {walks.map((w, i) => (
          <button
            key={w.label}
            type="button"
            className="bp-steps-walk"
            aria-pressed={walk === i}
            onClick={() => {
              setWalk(walk === i ? -1 : i);
              setStep(0);
            }}
          >
            {w.label}
          </button>
        ))}
        {current && (
          <button type="button" className="bp-steps-reset" onClick={() => setWalk(-1)}>
            Show everything
          </button>
        )}
      </div>
      {current && shown && (
        <div className="bp-steps-panel">
          <button
            type="button"
            className="bp-steps-nav"
            aria-label="Previous step"
            disabled={step === 0}
            onClick={() => setStep(step - 1)}
          >
            <span aria-hidden>‹</span>
          </button>
          <div className="bp-steps-body" aria-live="polite">
            <p className="bp-steps-count">
              Step {step + 1} of {count}
            </p>
            <p className="bp-steps-title">{shown.title}</p>
            <p className="bp-steps-text">{shown.text}</p>
          </div>
          <button
            type="button"
            className="bp-steps-nav"
            aria-label="Next step"
            disabled={step >= count - 1}
            onClick={() => setStep(step + 1)}
          >
            <span aria-hidden>›</span>
          </button>
        </div>
      )}
    </div>
  );
}
