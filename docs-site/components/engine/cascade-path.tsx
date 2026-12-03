'use client';

// The cascade, step by step, for configure-cascade ("The order of a
// decision"). Rows are the five actions, columns the cascade's steps; the
// action of one call is drawn as a step line (d3-scale for positions, the
// shared d3-shape edge path for the line). The Rego step shows its limits as
// a band, the floors step shows the floor that raised the action.

import { useMemo, useRef, useState } from 'react';
import { scalePoint } from 'd3-scale';
import { Glyph, edgePath } from '@/components/visual';
import { EngineFigure, KeyChip, Outcome, Segmented, StepControls, kit, useFigureView, useStepper, useWidth, type LegendItem } from './kit';
import { ACTIONS, type Action } from './model';
import {
  CASCADE_CASES,
  CASCADE_STAGES,
  STAGE_TITLE,
  type CascadeCase,
  type CascadeSettings,
  type CascadeStep,
  type CriticalFloor,
} from './cascade-model';
import cp from './cascade-path.module.css';

const H = 256;
const TOP = 26;
const BOTTOM = 206;
const LEFT = 68;

const SHORT: Record<CascadeCase['id'], string> = {
  notebook: 'Ask to alert',
  secrets: 'Secret at MEDIUM',
  unknown: 'Unread input',
  critical: 'Proven CRITICAL',
  error: 'Policy fails',
};

export function CascadePath() {
  const [caseId, setCaseId] = useState<CascadeCase['id']>('notebook');
  const [s, setS] = useState<CascadeSettings>({ mode: 'action', criticalFloor: 'alert' });
  const c = CASCADE_CASES.find((x) => x.id === caseId) ?? CASCADE_CASES[0];
  const steps = useMemo(() => c.build(s), [c, s]);
  const { ref: figureRef, inView } = useFigureView<HTMLElement>();
  const stepper = useStepper(CASCADE_STAGES.length, inView, 1700, CASCADE_STAGES.length - 1);
  const wellRef = useRef<HTMLDivElement | null>(null);
  const width = Math.max(320, useWidth(wellRef, 700));
  const at = stepper.index;
  const current = steps[at];

  const x = scalePoint<string>().domain([...CASCADE_STAGES]).range([LEFT + 34, width - 34]);
  const y = scalePoint<Action>().domain([...ACTIONS]).range([BOTTOM, TOP]);
  const xs = (stage: string) => x(stage) ?? 0;
  const ya = (action: Action) => y(action) ?? 0;

  const shown = steps.slice(0, at + 1);
  const points = shown.map((st) => ({ x: xs(st.stage), y: ya(st.action) }));
  // A step line: the action holds until the next step, which moves it. The
  // corner sits on the next step's column, so the line never passes through
  // an action the call did not have.
  const route = points.flatMap((p, i) => (i > 0 && p.y !== points[i - 1].y ? [{ x: p.x, y: points[i - 1].y }, p] : [p]));
  const line = route.length > 1 ? edgePath(route, 6) : '';
  const rego = steps.find((st) => st.stage === 'rego');
  const floors = steps.find((st) => st.stage === 'floors');
  const regoShown = at >= CASCADE_STAGES.indexOf('rego');
  const floorShown = at >= CASCADE_STAGES.indexOf('floors');
  const narrow = width < 520;

  const legend: LegendItem[] = [
    { type: 'edge', style: 'live', label: 'the action of this call' },
    { type: 'glyph', glyph: 'circleDashed', color: 'var(--diagram-border-strong)', label: 'a step that is off' },
    { type: 'glyph', glyph: 'funnel', color: 'var(--diagram-accent-blue)', label: 'Rego limits' },
    { type: 'glyph', glyph: 'brickWall', color: 'var(--diagram-role-evidence)', label: 'floor' },
  ];

  const final = steps[steps.length - 1];
  const live = (
    <span className={kit.liveOutcome}>
      <span className={kit.srOnly}>
        Step {at + 1} of {CASCADE_STAGES.length}, {STAGE_TITLE[current.stage]}: {current.action}. {current.note}
      </span>
      <b>Final action</b>
      <Outcome action={final.action} />
      <span>{final.note}</span>
    </span>
  );

  return (
    <EngineFigure
      figureRef={figureRef}
      title="How one call’s action moves through the cascade"
      takeaway="System One and the judge can only raise the rules’ verdict. A Rego policy can move it within your limits, and the floors then put back what must hold."
      controls={
        <>
          <div className={kit.controlsRow}>
            <Segmented
              label="Case"
              options={CASCADE_CASES.map((x) => ({ value: x.id, label: SHORT[x.id], ariaLabel: x.label }))}
              value={caseId}
              onChange={(v) => {
                setCaseId(v);
                stepper.go(CASCADE_STAGES.length - 1);
              }}
              wide
            />
          </div>
          <div className={kit.controlsRow}>
            <Segmented
              label="Mode"
              configKey="guardrail.mode"
              options={[{ value: 'action', label: 'action' }, { value: 'observe', label: 'observe' }]}
              value={s.mode}
              onChange={(v) => setS((p) => ({ ...p, mode: v }))}
            />
            {caseId === 'critical' ? (
              <Segmented
                label="CRITICAL floor"
                configKey="cascade.admin.critical_floor"
                options={(['log', 'alert', 'confirm', 'block'] as CriticalFloor[]).map((v) => ({ value: v, label: v }))}
                value={s.criticalFloor}
                onChange={(v) => setS((p) => ({ ...p, criticalFloor: v }))}
              />
            ) : null}
          </div>
        </>
      }
      legend={legend}
      live={live}
      caption={
        <>
          Five situations from this page. Each row is an action, from allow up to block; the line is the action of one
          call after each step. Without a policy module nothing is evaluated at the Rego step, and an empty{' '}
          <code>guardrail.cascade</code> decides exactly as the rule pack does. Replay a real decision with{' '}
          <code>defenseclaw guardrail cascade explain --last 1</code>.
        </>
      }
      text={<CascadeOutline c={c} steps={steps} />}
    >
      <div className={cp.bar}>
        <p className={cp.barTitle}>
          {at + 1}. {STAGE_TITLE[current.stage]} <span>· {current.ran ? current.action : `off, stays ${current.action}`}</span>
        </p>
        <StepControls stepper={stepper} label="Steps of the cascade" />
      </div>
      <ul className={cp.setup}>
        <li>
          <b>Setup.</b> {c.setup}
        </li>
        <li>
          <b>Call.</b> {c.call}
        </li>
      </ul>

      <div ref={wellRef}>
        <svg
          className={cp.chart}
          viewBox={`0 0 ${width} ${H}`}
          width={width}
          height={H}
          style={{ height: H }}
          preserveAspectRatio="xMinYMid meet"
          role="img"
          aria-label={`The action after each step: ${steps.map((st) => `${STAGE_TITLE[st.stage]} ${st.ran ? st.action : `off (${st.action})`}`).join(', ')}.`}
        >
          {ACTIONS.map((a) => (
            <g key={a}>
              <line className={cp.grid} x1={LEFT} x2={width - 8} y1={ya(a)} y2={ya(a)} />
              <text className={cp.actionLabel} x={LEFT - 8} y={ya(a)}>
                {a === 'confirm' ? 'ask' : a}
              </text>
            </g>
          ))}
          {CASCADE_STAGES.map((stage, i) => (
            <g key={stage}>
              <line className={cp.column} x1={xs(stage)} x2={xs(stage)} y1={TOP - 12} y2={BOTTOM + 8} />
              <text className={cp.stageLabel} x={xs(stage)} y={BOTTOM + 30} data-future={i > at ? 'true' : undefined}>
                {narrow ? `${i + 1}` : STAGE_TITLE[stage]}
              </text>
              {narrow ? (
                <text className={cp.stageLabel} x={xs(stage)} y={BOTTOM + 44} data-future={i > at ? 'true' : undefined} style={{ fontSize: 10, fontWeight: 500 }}>
                  {STAGE_TITLE[stage].split(' ')[0]}
                </text>
              ) : null}
            </g>
          ))}

          {rego?.band && regoShown ? (
            <g>
              <rect
                className={cp.band}
                x={xs('rego') - 24}
                y={ya(rego.band[1]) - 10}
                width={48}
                height={ya(rego.band[0]) - ya(rego.band[1]) + 20}
                rx={3}
              />
              <g className={cp.bandMark}>
                <Glyph name="funnel" size={12} strokeWidth={2.2} x={xs('rego') - (narrow ? 6 : 24)} y={ya(rego.band[1]) - 25} />
              </g>
              {narrow ? null : (
                <text className={cp.bandLabel} x={xs('rego') - 8} y={ya(rego.band[1]) - 15}>
                  limits
                </text>
              )}
            </g>
          ) : null}

          {floors?.floor && floorShown ? (
            <g>
              <line className={cp.floorRail} x1={xs('floors') - 22} x2={xs('floors') + 22} y1={ya(floors.floor.level)} y2={ya(floors.floor.level)} />
              <g className={cp.floorMark}>
                <Glyph
                  name="brickWall"
                  size={12}
                  strokeWidth={2.2}
                  x={xs('floors') - (narrow ? 6 : floors.floor.name.length * 3.1 + 10)}
                  y={ya(floors.floor.level) - 23}
                />
              </g>
              {narrow ? null : (
                <text className={cp.floorLabel} x={xs('floors') + 8} y={ya(floors.floor.level) - 13}>
                  {floors.floor.name}
                </text>
              )}
            </g>
          ) : null}

          {line ? <path className={cp.path} d={line} /> : null}

          {shown.map((st, i) => (
            <g key={st.stage}>
              {i === at ? <circle className={cp.currentRing} cx={xs(st.stage)} cy={ya(st.action)} r={11} /> : null}
              <circle className={cp.dot} cx={xs(st.stage)} cy={ya(st.action)} r={6} data-ran={st.ran ? 'true' : 'false'} />
            </g>
          ))}
        </svg>
      </div>

      <ol className={cp.ledger} aria-label="What each step did">
        {steps.map((st, i) => (
          <li
            key={st.stage}
            className={cp.ledgerRow}
            data-future={i > at ? 'true' : undefined}
            data-current={i === at ? 'true' : undefined}
          >
            <span className={cp.ledgerNum}>{i + 1}</span>
            <span className={cp.ledgerStage}>{STAGE_TITLE[st.stage]}</span>
            <span>{st.ran ? <Outcome action={st.action} /> : <span className={cp.skippedWord}>off</span>}</span>
            <span className={cp.ledgerNote}>
              <span>{st.note}</span>
              {st.tag ? <KeyChip>{st.tag}</KeyChip> : null}
            </span>
          </li>
        ))}
      </ol>
    </EngineFigure>
  );
}

function CascadeOutline({ c, steps }: { c: CascadeCase; steps: CascadeStep[] }) {
  return (
    <>
      <p>
        {c.label}. {c.setup} {c.call}
      </p>
      <ol>
        {steps.map((st) => (
          <li key={st.stage}>
            <strong>{STAGE_TITLE[st.stage]}</strong>: {st.ran ? st.action : `off, the action stays ${st.action}`}. {st.note}
            {st.tag ? ` Audit tag ${st.tag}.` : ''}
          </li>
        ))}
      </ol>
    </>
  );
}

export default CascadePath;
