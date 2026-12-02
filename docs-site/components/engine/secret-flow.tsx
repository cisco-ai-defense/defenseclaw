'use client';

// Secret flow tracking over one session, for secret-flow-tracking ("A
// worked example"). A d3 point scale places the session's calls; lanes show
// what the lane keeps (labeled files, value hashes), each send it checks and
// the audit rows it writes. Preview: it records and changes no decision.

import { useMemo, useRef, useState } from 'react';
import { scalePoint } from 'd3-scale';
import { linkHorizontal } from 'd3-shape';
import { EngineFigure, Outcome, Segmented, StepControls, kit, useFigureView, useStepper, useWidth, type LegendItem } from './kit';
import { DEFAULT_FLOW, FLOW_CASES, auditDetails, runFlow, type FlowCase, type FlowSettings, type FlowStep } from './flow-model';
import sf from './secret-flow.module.css';

const H = 268;
const LEFT = 92;
const ROW = { calls: 34, labels: 128, values: 160, sends: 196, audit: 240 } as const;
const RECORD_TEXT = 'secret-flow:shadow · INFO';
const RECORD_W = Math.ceil(RECORD_TEXT.length * 6.3 + 16);

const thread = linkHorizontal<{ source: [number, number]; target: [number, number] }, [number, number]>()
  .source((d) => d.source)
  .target((d) => d.target);

function splitTitle(title: string, max: number): string[] {
  if (title.length <= max) return [title];
  const words = title.split(' ');
  const lines: string[] = [''];
  for (const w of words) {
    const cur = lines[lines.length - 1];
    if ((cur + ' ' + w).trim().length > max && cur) lines.push(w);
    else lines[lines.length - 1] = (cur + ' ' + w).trim();
  }
  return lines.slice(0, 2);
}

export function SecretFlowTimeline() {
  const [caseId, setCaseId] = useState<FlowCase['id']>('copy');
  const [s, setS] = useState<FlowSettings>(DEFAULT_FLOW);
  const c = FLOW_CASES.find((x) => x.id === caseId) ?? FLOW_CASES[0];
  const steps = useMemo(() => runFlow(c, s), [c, s]);
  const { ref: figureRef, inView } = useFigureView<HTMLElement>();
  const stepper = useStepper(c.events.length, inView, 2000, c.events.length - 1);
  const wellRef = useRef<HTMLDivElement | null>(null);
  const width = Math.max(300, useWidth(wellRef, 700));
  const set = <K extends keyof FlowSettings>(key: K, value: FlowSettings[K]) => setS((p) => ({ ...p, [key]: value }));

  const x = scalePoint<string>()
    .domain(c.events.map((e) => e.id))
    .range([LEFT + 40, width - 40]);
  const at = stepper.index;
  const step = steps[at];
  const event = c.events[at];
  const labelFrom = steps.findIndex((st) => st.labels.length > 0);
  const valueFrom = steps.findIndex((st) => st.values > 0);
  const sendIndex = c.events.findIndex((e) => e.kind === 'send');
  const sendStep = steps[sendIndex];
  const titleMax = Math.max(12, Math.floor((width - LEFT - 40) / c.events.length / 6.6));
  const lastX = width - 8;
  const narrow = width < 560;

  const legend: LegendItem[] = [
    { type: 'glyph', glyph: 'terminal', color: 'var(--diagram-role-runtime)', label: 'Tool call' },
    { type: 'glyph', glyph: 'fileLock', color: 'var(--diagram-role-policy)', label: 'Labeled file' },
    { type: 'glyph', glyph: 'keyRound', color: 'var(--diagram-role-evidence)', label: 'Value hash' },
    { type: 'glyph', glyph: 'send', color: 'var(--diagram-outcome-alert)', label: 'Send that carries the secret' },
    { type: 'glyph', glyph: 'scrollText', color: 'var(--diagram-role-evidence)', label: 'Audit row' },
  ];

  const hitSoFar = sendStep?.hit && at >= sendIndex;
  const live = (
    <span className={kit.liveOutcome}>
      <span className={kit.srOnly}>
        Call {at + 1} of {c.events.length}: {event.title}. {step.lane}
      </span>
      <b>Decision</b>
      <Outcome action="allow" word="unchanged" />
      <span>
        {s.lane === 'off'
          ? 'The lane is off, so nothing is tracked.'
          : hitSoFar
            ? c.id === 'copy'
              ? `The upload runs. The hit is recorded with would=${sendStep.hit?.would}.`
              : `The request keeps the rules’ verdict. The hit is recorded with would=${sendStep.hit?.would}.`
            : 'Every call keeps the rules’ verdict; the lane only records.'}
      </span>
    </span>
  );

  return (
    <EngineFigure
      figureRef={figureRef}
      title="A secret across one session"
      takeaway="Secret flow tracking links a secret read in one call to a later send, and records the hit. It changes no decision yet."
      controls={
        <>
          <div className={kit.controlsRow}>
            <Segmented
              label="Case"
              options={FLOW_CASES.map((x) => ({ value: x.id, label: x.label }))}
              value={caseId}
              onChange={(v) => {
                setCaseId(v);
                stepper.go(2);
              }}
              wide
            />
          </div>
          <div className={kit.controlsRow}>
            <Segmented
              label="Lane"
              configKey="cascade.lanes.secret_flow"
              options={[{ value: 'shadow', label: 'shadow' }, { value: 'off', label: 'off' }]}
              value={s.lane}
              onChange={(v) => set('lane', v)}
              wide
            />
            <Segmented
              label="Destination"
              options={[
                { value: 'external', label: 'external host' },
                { value: 'allowlisted', label: 'allowlisted', ariaLabel: 'on destination_allowlist' },
              ]}
              value={s.destination}
              onChange={(v) => set('destination', v)}
              wide
            />
            <Segmented
              label="Rule pack"
              configKey="secret_flow.sink_action"
              options={[{ value: 'default', label: 'default' }, { value: 'strict', label: 'strict' }]}
              value={s.pack}
              onChange={(v) => set('pack', v)}
              wide
            />
            {caseId === 'value' ? (
              <Segmented
                label="Value in the send"
                options={[
                  { value: 'plain', label: 'as is' },
                  { value: 'base64', label: 'base64' },
                  { value: 'gzip', label: 'gzip' },
                ]}
                value={s.form}
                onChange={(v) => set('form', v)}
                wide
              />
            ) : null}
          </div>
        </>
      }
      legend={legend}
      live={live}
      caption={
        <>
          The page’s worked example and two variants, as Claude Code Bash calls in one session. Labels and hashes stay for
          the session, within its caps (512 labeled paths, 256 value hashes). A send to localhost, your own git remote or a
          host on <code>destination_allowlist</code> does not count. In shadow mode every call runs as the rules decided.
        </>
      }
      text={<FlowOutline c={c} steps={steps} s={s} />}
    >
      <p className={sf.preview}>
        Preview <span>· records only, changes no decision</span>
      </p>
      <div className={sf.bar}>
        <p className={sf.barTitle}>
          Call {at + 1} of {c.events.length} <span>· {event.title}</span>
        </p>
        <StepControls stepper={stepper} label="Calls of the session" />
      </div>

      <div ref={wellRef}>
        <svg
          className={sf.timeline}
          viewBox={`0 0 ${width} ${H}`}
          width={width}
          height={H}
          style={{ height: H }}
          preserveAspectRatio="xMinYMid meet"
          role="img"
          aria-label={`Session timeline: ${c.events.map((e, i) => `call ${i + 1}, ${e.title}: ${steps[i].hit ? 'a hit is recorded' : steps[i].miss ? `no hit (${steps[i].miss})` : 'no hit'}`).join('; ')}.`}
        >
          {(['labels', 'values', 'sends', 'audit'] as const).map((row) => (
            <g key={row}>
              <line className={sf.laneRule} x1={LEFT - 8} x2={lastX} y1={ROW[row]} y2={ROW[row]} />
              <text className={sf.laneLabel} x={0} y={ROW[row] + 4}>
                {row === 'labels' ? 'Labeled files' : row === 'values' ? 'Value hashes' : row === 'sends' ? 'Sends checked' : 'Audit log'}
              </text>
            </g>
          ))}
          <line className={sf.axis} x1={LEFT - 8} x2={lastX} y1={ROW.calls} y2={ROW.calls} />
          <text className={sf.laneLabel} x={0} y={ROW.calls + 4}>
            Tool calls
          </text>

          {labelFrom >= 0 ? (
            <g className={sf.stateBar} style={{ opacity: at >= labelFrom ? 1 : 0 }}>
              <rect className={sf.labelBar} x={x(c.events[labelFrom].id)} y={ROW.labels - 9} width={lastX - (x(c.events[labelFrom].id) ?? 0)} height={18} rx={2} />
              <text className={sf.barText} x={(x(c.events[labelFrom].id) ?? 0) + 8} y={ROW.labels + 4}>
                {narrow ? steps[labelFrom].labels[0] : `${steps[labelFrom].labels[0]} · credentials`}
              </text>
            </g>
          ) : null}

          {valueFrom >= 0 ? (
            <g className={sf.stateBar} style={{ opacity: at >= valueFrom ? 1 : 0 }}>
              <rect className={sf.valueBar} x={x(c.events[valueFrom].id)} y={ROW.values - 9} width={lastX - (x(c.events[valueFrom].id) ?? 0)} height={18} rx={2} />
              <text className={sf.barText} x={(x(c.events[valueFrom].id) ?? 0) + 8} y={ROW.values + 4}>
                {narrow ? '1 keyed hash' : '1 keyed hash · the value is never stored'}
              </text>
            </g>
          ) : null}

          {sendIndex >= 0 && s.lane !== 'off' && at >= sendIndex ? (
            (() => {
              const from = labelFrom >= 0 ? labelFrom : valueFrom >= 0 ? valueFrom : -1;
              if (from < 0) return null;
              const fx = x(c.events[from].id) ?? 0;
              const fy = labelFrom >= 0 ? ROW.labels : ROW.values;
              const tx = x(c.events[sendIndex].id) ?? 0;
              const d = thread({ source: [fx + 6, fy + 9], target: [tx - 9, ROW.sends] }) ?? '';
              return <path className={sf.thread} d={d} data-hit={sendStep?.hit ? 'true' : 'false'} />;
            })()
          ) : null}

          {c.events.map((e, i) => {
            const ex = x(e.id) ?? 0;
            const lines = splitTitle(e.title, titleMax);
            const st = steps[i];
            return (
              <g key={e.id} className={sf.event} data-current={i === at ? 'true' : undefined} data-future={i > at ? 'true' : undefined}>
                <circle className={sf.eventDot} cx={ex} cy={ROW.calls} r={11} />
                <text className={sf.eventNumber} x={ex} y={ROW.calls + 0.5}>
                  {i + 1}
                </text>
                <text className={sf.eventHook} x={ex} y={ROW.calls + 26}>
                  {e.hook}
                </text>
                {lines.map((line, li) => (
                  <text key={li} className={sf.eventTitle} x={ex} y={ROW.calls + 41 + li * 14}>
                    {line}
                  </text>
                ))}
                {e.kind === 'send' && s.lane !== 'off' ? (
                  <g style={{ opacity: i <= at ? 1 : 0.35 }}>
                    <path
                      className={sf.sink}
                      d={`M ${ex} ${ROW.sends - 8} L ${ex + 8} ${ROW.sends} L ${ex} ${ROW.sends + 8} L ${ex - 8} ${ROW.sends} Z`}
                      data-hit={st.hit ? 'true' : 'false'}
                    />
                    <text
                      className={sf.sinkText}
                      x={ex + 13 + 160 > width ? ex + 10 : ex + 13}
                      y={ex + 13 + 160 > width ? ROW.sends + 22 : ROW.sends + 4}
                      textAnchor={ex + 13 + 160 > width ? 'end' : 'start'}
                    >
                      {st.hit ? 'hit: flow.secret_egress' : `no hit · ${st.miss ?? ''}`}
                    </text>
                  </g>
                ) : null}
                {st.hit && i <= at ? (
                  <g>
                    <rect className={sf.record} x={Math.min(ex - 9, width - RECORD_W - 2)} y={ROW.audit - 9} width={RECORD_W} height={18} rx={2} />
                    <text className={sf.recordText} x={Math.min(ex - 9, width - RECORD_W - 2) + 8} y={ROW.audit + 4}>
                      {RECORD_TEXT}
                    </text>
                  </g>
                ) : null}
              </g>
            );
          })}
        </svg>
      </div>

      <ol className={sf.events} aria-label="Calls">
        {c.events.map((e, i) => (
          <li key={e.id}>
            <button
              type="button"
              className={sf.eventButton}
              aria-current={i === at ? 'step' : undefined}
              onClick={() => {
                stepper.pause();
                stepper.go(i);
              }}
            >
              {i + 1}. {e.title}
            </button>
          </li>
        ))}
      </ol>

      <EventDetail c={c} index={at} step={step} s={s} />
    </EngineFigure>
  );
}

function EventDetail({ c, index, step, s }: { c: FlowCase; index: number; step: FlowStep; s: FlowSettings }) {
  const event = c.events[index];
  return (
    <section className={sf.detail} aria-label={`Call ${index + 1}: ${event.title}`}>
      <div className={sf.detailHead}>
        <b>
          {index + 1}. {event.title}
        </b>
        <span>{event.hook}</span>
      </div>
      {event.command ? <pre className={sf.command}>{event.command}</pre> : <p>{event.described}</p>}
      <p>{step.lane}</p>
      {c.id === 'value' && event.kind !== 'read' ? (
        <p className={sf.muted}>The lane changes no decision: the call keeps the rules’ verdict.</p>
      ) : (
        <div className={sf.row}>
          <Outcome action="allow" word="runs" />
          <span className={sf.muted}>The rules find nothing in this call, so it runs. The lane changes no decision.</span>
        </div>
      )}
      {step.hit ? (
        <>
          <p className={sf.muted}>The audit row, with no path and no value:</p>
          <p className={sf.audit}>{auditDetails(step.hit)}</p>
          <p className={sf.muted}>
            would={step.hit.would}: the {s.pack} pack’s <code>sink_action</code>, what the hit would do once the lane can
            enforce. {s.pack === 'default' ? 'The default pack only alerts; block is refused.' : 'Strict takes alert or block.'}
          </p>
        </>
      ) : null}
      <div className={sf.state}>
        <span>
          Labeled paths <b>{step.labels.length}</b> of 512
        </span>
        <span>
          Value hashes <b>{step.values}</b> of 256
        </span>
        <span>
          Lane <b>{s.lane}</b>
        </span>
      </div>
    </section>
  );
}

function FlowOutline({ c, steps, s }: { c: FlowCase; steps: FlowStep[]; s: FlowSettings }) {
  return (
    <>
      <p>
        Case: {c.label}. Lane {s.lane}, destination {s.destination === 'external' ? 'an external host' : 'on destination_allowlist'}, {s.pack} pack
        {c.id === 'value' ? `, value sent ${s.form === 'plain' ? 'as is' : s.form}` : ''}.
      </p>
      <ol>
        {c.events.map((e, i) => (
          <li key={e.id}>
            <strong>{e.title}</strong> ({e.hook}
            {e.command ? `, ${e.command}` : ''}): {steps[i].lane}
            {steps[i].hit ? ` Audit row: ${auditDetails(steps[i].hit!)}.` : ''}
          </li>
        ))}
      </ol>
      <p>Every call runs as the rules decided; the lane records and changes no decision.</p>
    </>
  );
}

export default SecretFlowTimeline;
