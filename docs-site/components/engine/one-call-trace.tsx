'use client';

// "One tool call, end to end" for the guardrail index ("The path of one
// call"): a documented call moves from Claude Code through the hook, the
// gateway's layers and the cascade to the answer, with the settings that
// change it. React renders the SVG; d3-scale places the stages and the
// shared d3 layer (components/visual) adds hover, focus and arrow keys.

import Link from 'next/link';
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { scalePoint } from 'd3-scale';
import { EdgeLine, Glyph, NodeShape, ROLE_STYLE, type EdgeStyle, type GlyphName, type VisualRole } from '@/components/visual';
import { loadInteractions } from '@/components/visual/client';
import {
  EngineFigure,
  KeyChip,
  Outcome,
  RuleTag,
  Segmented,
  SeverityTag,
  StepControls,
  kit,
  useFigureView,
  usePrefersReducedMotion,
  useStepper,
  type LegendItem,
} from './kit';
import { PACK_POSTURE, SEVERITIES, effectiveAlertAt, levelAction, sevRank, type Action, type Severity } from './model';
import {
  DEFAULT_SETTINGS,
  STAGE_IDS,
  TRACE_EXAMPLES,
  agentMessage,
  runTrace,
  type StageId,
  type TraceExample,
  type TraceResult,
  type TraceSettings,
} from './trace-model';
import t from './one-call-trace.module.css';

interface StageMeta {
  title: string;
  kind: VisualRole;
  glyph: GlyphName;
  href?: string;
  linkText?: string;
  reads: string[];
}

const STAGES: Record<StageId, StageMeta> = {
  agent: { title: 'Claude Code', kind: 'agent', glyph: 'bot', reads: [] },
  hook: {
    title: 'PreToolUse hook',
    kind: 'connector',
    glyph: 'plug',
    href: '/docs/guardrail/setup#hook-fail-mode',
    linkText: 'Hook fail mode',
    reads: ['guardrail.hook_fail_mode'],
  },
  gateway: {
    title: 'DefenseClaw gateway',
    kind: 'gateway',
    glyph: 'shieldCheck',
    href: '/docs/guardrail/setup',
    linkText: 'Set up and modes',
    reads: ['guardrail.rule_pack', 'guardrail.mode'],
  },
  facts: {
    title: 'Parse into facts',
    kind: 'policy',
    glyph: 'split',
    href: '/docs/guardrail/deterministic-rules#how-a-command-is-read',
    linkText: 'How a command is read',
    reads: [],
  },
  rules: {
    title: 'Rules',
    kind: 'policy',
    glyph: 'listChecks',
    href: '/docs/guardrail/deterministic-rules',
    linkText: 'Deterministic rules',
    reads: ['guardrail.rule_pack', 'guardrail.rules'],
  },
  model: {
    title: 'Decision model',
    kind: 'policy',
    glyph: 'cpu',
    href: '/docs/guardrail/decision-model',
    linkText: 'Decision model',
    reads: ['decision_model.hook_connectors'],
  },
  judge: {
    title: 'LLM judge',
    kind: 'policy',
    glyph: 'scale',
    href: '/docs/guardrail/llm-judge',
    linkText: 'LLM judge',
    reads: ['guardrail.judge', 'guardrail.detection_strategy'],
  },
  levels: {
    title: 'Levels and approval',
    kind: 'decision',
    glyph: 'gitBranch',
    href: '/docs/guardrail/thresholds',
    linkText: 'Block and alert levels',
    reads: ['guardrail.block_at', 'guardrail.alert_at', 'guardrail.hilt'],
  },
  cascade: {
    title: 'Cascade limits',
    kind: 'decision',
    glyph: 'layers',
    href: '/docs/guardrail/configure-cascade',
    linkText: 'Cascade and Rego',
    reads: ['guardrail.cascade'],
  },
  mode: {
    title: 'Mode',
    kind: 'decision',
    glyph: 'eye',
    href: '/docs/guardrail/setup#modes',
    linkText: 'Modes',
    reads: ['guardrail.mode'],
  },
  verdict: { title: 'Answer to Claude Code', kind: 'agent', glyph: 'bot', reads: [] },
};

// Spine geometry (SVG user units; the SVG scales down to its column).
const W = 300;
const NODE_X = 34;
const NODE_W = 236;
const NODE_H = 42;
const FRAME_X = 24;
const FRAME_W = 256;
const BYPASS_X = 292;
const PACKET_X = 12;
const INNER: StageId[] = ['facts', 'rules', 'model', 'judge', 'levels', 'cascade', 'mode'];

interface Layout {
  y: Record<StageId, number>;
  frameTop: number;
  frameBottom: number;
  height: number;
}

function layout(): Layout {
  const y = {} as Record<StageId, number>;
  y.agent = 6;
  y.hook = y.agent + NODE_H + 22;
  const frameTop = y.hook + NODE_H + 18;
  y.gateway = frameTop + 22;
  const innerTop = y.gateway + NODE_H + 18;
  const step = NODE_H + 16;
  const inner = scalePoint<StageId>().domain(INNER).range([innerTop, innerTop + step * (INNER.length - 1)]);
  for (const id of INNER) y[id] = inner(id) ?? innerTop;
  const frameBottom = y.mode + NODE_H + 14;
  y.verdict = frameBottom + 24;
  return { y, frameTop, frameBottom, height: y.verdict + NODE_H + 8 };
}

const LAYOUT = layout();
const cxOf = NODE_X + NODE_W / 2;

function fitLine(text: string, max = 34): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

const ACTION_SENTENCE: Record<Action, string> = {
  allow: 'The call runs.',
  log: 'The call runs, with a record.',
  alert: 'The call runs, and DefenseClaw raises an alert.',
  confirm: 'Claude Code asks you before the call runs.',
  block: 'The call is blocked.',
};

function outcomeSentence(example: TraceExample, s: TraceSettings, r: TraceResult): string {
  if (s.gateway === 'down') {
    return r.failMode === 'open'
      ? 'No gateway answered and the fail mode is open: the call runs, with a warning and a record.'
      : 'No gateway answered and the fail mode is closed: the call is blocked.';
  }
  if (s.gateway === 'error') return 'The gateway answered with an error: the call is blocked in every fail mode.';
  if (s.mode === 'observe') {
    if (r.levelsAction === 'allow') return 'Observe mode, and nothing to record: the call runs.';
    return r.levelsAction === 'block'
      ? 'Observe mode: the call runs, and the alert row reads would block (observe mode).'
      : 'Observe mode: the call runs, and the finding is recorded as an alert.';
  }
  return ACTION_SENTENCE[r.finalAction];
}

export function OneCallTrace() {
  const [exampleId, setExampleId] = useState<TraceExample['id']>('webhook');
  const [s, setS] = useState<TraceSettings>(DEFAULT_SETTINGS);
  const example = TRACE_EXAMPLES.find((e) => e.id === exampleId) ?? TRACE_EXAMPLES[0];
  const result = useMemo(() => runTrace(example, s), [example, s]);
  const { ref: figureRef, inView } = useFigureView<HTMLElement>();
  const reduced = usePrefersReducedMotion();
  const stepper = useStepper(STAGE_IDS.length, inView, 1900);
  const current = STAGE_IDS[stepper.index];
  const svgRef = useRef<SVGSVGElement | null>(null);
  const set = <K extends keyof TraceSettings>(key: K, value: TraceSettings[K]) => setS((prev) => ({ ...prev, [key]: value }));

  // The live path flows only in view and only when motion is allowed
  // (the same contract as the diagram figures).
  useEffect(() => {
    const el = figureRef.current;
    if (!el) return;
    el.dataset.inview = inView ? 'true' : 'false';
    if (!reduced) el.dataset.motion = 'on';
    else delete el.dataset.motion;
  }, [figureRef, inView, reduced]);

  // Hover and focus highlighting and arrow-key movement: the shared d3
  // layer, loaded only when the figure is near the viewport.
  const { go } = stepper;
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg || !inView) return;
    let cleanup: (() => void) | undefined;
    let cancelled = false;
    loadInteractions().then(({ enhanceGraph }) => {
      if (cancelled || !svgRef.current) return;
      cleanup = enhanceGraph(svgRef.current, {
        onActivate: (id) => {
          const index = STAGE_IDS.indexOf(id as StageId);
          if (index >= 0) go(index);
        },
      });
    });
    return () => {
      cancelled = true;
      cleanup?.();
    };
  }, [inView, result, stepper.index, go]);

  const bypass = s.gateway !== 'answers';
  const blockedOutcome = result.finalAction === 'block';

  const edgeStyle = (from: StageId, to: StageId): EdgeStyle => {
    const toIndex = STAGE_IDS.indexOf(to);
    const status = result.stages[to].status;
    if (status === 'bypassed' || result.stages[from].status === 'bypassed') return 'dotted';
    if (toIndex <= stepper.index) {
      if (to === 'verdict' && blockedOutcome) return 'block';
      return 'live';
    }
    return status === 'skipped' ? 'dotted' : 'solid';
  };

  const edges: Array<[StageId, StageId]> = [];
  for (let i = 0; i < STAGE_IDS.length - 1; i++) edges.push([STAGE_IDS[i], STAGE_IDS[i + 1]]);

  const packetStage: StageId = bypass && STAGE_IDS.indexOf(current) > 1 && current !== 'verdict' ? 'hook' : current;
  const packetY = LAYOUT.y[packetStage] + NODE_H / 2;
  const packetTone = current === 'verdict' && blockedOutcome ? 'block' : 'live';

  const legend: LegendItem[] = [
    { type: 'kind', kind: 'connector', label: 'Hook' },
    { type: 'kind', kind: 'gateway' },
    { type: 'kind', kind: 'policy', label: 'Detection layer' },
    { type: 'kind', kind: 'decision' },
    { type: 'edge', style: 'live', label: 'the path the call has taken' },
    { type: 'edge', style: 'dotted', label: 'a step that does not run' },
    { type: 'edge', style: 'block', label: 'refused here' },
  ];

  const outcome = outcomeSentence(example, s, result);
  const live = (
    <span className={kit.liveOutcome}>
      <span className={kit.srOnly}>
        Step {stepper.index + 1} of {STAGE_IDS.length}, {STAGES[current].title}: {result.stages[current].line}.
      </span>
      <b>With these settings</b>
      <Outcome action={result.finalAction} />
      <span>{outcome}</span>
    </span>
  );

  const controls = (
    <>
      <div className={kit.controlsRow}>
        <Segmented
          label="Call"
          options={TRACE_EXAMPLES.map((e) => ({ value: e.id, label: e.label }))}
          value={exampleId}
          onChange={setExampleId}
          wide
        />
      </div>
      <div className={kit.controlsRow}>
        <Segmented
          label="Rule pack"
          configKey="guardrail.rule_pack"
          options={[{ value: 'default', label: 'default' }, { value: 'strict', label: 'strict' }]}
          value={s.pack}
          onChange={(v) => set('pack', v)}
        />
        <Segmented
          label="Mode"
          configKey="guardrail.mode"
          options={[{ value: 'observe', label: 'observe' }, { value: 'action', label: 'action' }]}
          value={s.mode}
          onChange={(v) => set('mode', v)}
        />
        <Segmented
          label="Human approval"
          configKey="guardrail.hilt"
          options={[{ value: 'off', label: 'off' }, { value: 'on', label: 'at HIGH', ariaLabel: 'on, from HIGH' }]}
          value={s.hitl ? 'on' : 'off'}
          onChange={(v) => set('hitl', v === 'on')}
        />
        <Segmented
          label="LLM judge"
          configKey="guardrail.judge"
          options={[{ value: 'off', label: 'off' }, { value: 'on', label: 'on' }]}
          value={s.judge ? 'on' : 'off'}
          onChange={(v) => set('judge', v === 'on')}
        />
      </div>
      <div className={kit.controlsRow}>
        <Segmented
          label="Gateway"
          options={[
            { value: 'answers', label: 'answers' },
            { value: 'down', label: 'not running' },
            { value: 'error', label: 'error answer' },
          ]}
          value={s.gateway}
          onChange={(v) => set('gateway', v)}
          wide
        />
        <Segmented
          label="Hook fail mode"
          configKey="guardrail.hook_fail_mode"
          options={[
            { value: 'pack', label: 'not set', ariaLabel: 'not set: the rule pack decides' },
            { value: 'open', label: 'open' },
            { value: 'closed', label: 'closed' },
          ]}
          value={s.failMode}
          onChange={(v) => set('failMode', v)}
          wide
        />
        {s.judge ? (
          <Segmented
            label="Suppose the judge answers"
            options={[
              { value: 'none', label: 'no finding' },
              { value: 'critical', label: 'CRITICAL', mono: true, ariaLabel: 'a CRITICAL finding' },
              { value: 'late', label: 'too late', ariaLabel: 'no answer in time' },
            ]}
            value={s.judgeAnswer}
            onChange={(v) => set('judgeAnswer', v)}
            wide
          />
        ) : null}
      </div>
    </>
  );

  return (
    <EngineFigure
      figureRef={figureRef}
      title="One tool call, end to end"
      takeaway="Pick a call and the settings, then step through what DefenseClaw does with it before the tool runs."
      controls={controls}
      legend={legend}
      live={live}
      caption={
        <>
          A Claude Code tool call on a per-user install. The rules always run; the decision model and the LLM judge run
          only when you turn them on, and can only add to what the rules found. What the judge answers is your choice
          here; every other step follows the page linked from it. Admission, the check of a skill, MCP server or plugin
          at install time, is a separate gate and not on this path.
        </>
      }
      text={<TraceOutline example={example} s={s} result={result} />}
    >
      <div className={t.bar}>
        <p className={t.barTitle}>
          {stepper.index + 1}. {STAGES[current].title} <span>· {result.stages[current].line}</span>
        </p>
        <StepControls stepper={stepper} label="Steps of the call" />
      </div>

      <ol className={t.strip} aria-label="Steps">
        {STAGE_IDS.map((id, index) => (
          <li key={id}>
            <button
              type="button"
              className={t.stripButton}
              data-status={result.stages[id].status}
              data-passed={index < stepper.index ? 'true' : undefined}
              aria-current={index === stepper.index ? 'step' : undefined}
              aria-label={`Step ${index + 1}: ${STAGES[id].title}, ${result.stages[id].line}`}
              onClick={() => {
                stepper.pause();
                stepper.go(index);
              }}
            >
              {index + 1}
            </button>
          </li>
        ))}
      </ol>

      <div className={t.layout}>
        <div className={t.spineWrap}>
          <svg
            ref={svgRef}
            className={t.spine}
            viewBox={`0 0 ${W} ${LAYOUT.height}`}
            width={W}
            height={LAYOUT.height}
            role="img"
            aria-label={`The call's path: ${STAGE_IDS.map((id) => `${STAGES[id].title}, ${result.stages[id].line}`).join('; ')}.`}
            data-viz-graph=""
          >
            <rect
              x={FRAME_X}
              y={LAYOUT.frameTop}
              width={FRAME_W}
              height={LAYOUT.frameBottom - LAYOUT.frameTop}
              rx={3}
              style={{
                fill: 'var(--diagram-gateway-frame-bg, var(--diagram-node-emphasis-bg))',
                stroke: 'color-mix(in oklab, var(--diagram-accent-blue) 38%, var(--diagram-border))',
                strokeWidth: 1,
                opacity: bypass ? 0.55 : 1,
              }}
            />
            <text className={t.frameLabel} x={FRAME_X + 10} y={LAYOUT.frameTop + 14}>
              Inside the gateway
            </text>

            {edges.map(([from, to], i) => {
              if (from === 'hook' && bypass) return null;
              const style = edgeStyle(from, to);
              const y1 = LAYOUT.y[from] + NODE_H;
              const y2 = LAYOUT.y[to];
              return (
                <EdgeLine
                  key={`${from}-${to}`}
                  points={[{ x: cxOf, y: y1 }, { x: cxOf, y: y2 }]}
                  style={style}
                  flow={style === 'live'}
                  startDot={from === 'hook' && !bypass ? 'var(--diagram-role-connector)' : undefined}
                  attrs={{ 'data-edge': '', 'data-from': from, 'data-to': to, 'data-rank': i }}
                />
              );
            })}

            {bypass ? (
              <EdgeLine
                points={[
                  { x: NODE_X + NODE_W, y: LAYOUT.y.hook + NODE_H / 2 },
                  { x: BYPASS_X, y: LAYOUT.y.hook + NODE_H / 2 },
                  { x: BYPASS_X, y: LAYOUT.y.verdict + NODE_H / 2 },
                  { x: NODE_X + NODE_W, y: LAYOUT.y.verdict + NODE_H / 2 },
                ]}
                style={stepper.index >= STAGE_IDS.indexOf('verdict') ? (blockedOutcome ? 'block' : 'live') : 'dashed'}
                flow={stepper.index >= STAGE_IDS.indexOf('verdict') && !blockedOutcome}
                startDot="var(--diagram-role-connector)"
                attrs={{ 'data-edge': '', 'data-from': 'hook', 'data-to': 'verdict', 'data-label': 'the hook decides' }}
              />
            ) : null}

            {STAGE_IDS.map((id, index) => {
              const meta = STAGES[id];
              const y = LAYOUT.y[id];
              const status = result.stages[id].status;
              const isCurrent = index === stepper.index;
              return (
                <g
                  key={id}
                  className={t.node}
                  data-node-id={id}
                  data-title={`Step ${index + 1}: ${meta.title}`}
                  data-detail={result.stages[id].line}
                  data-kind={meta.kind}
                  data-kind-label={ROLE_STYLE[meta.kind].label}
                  data-rank={index}
                  data-status={status}
                  data-current={isCurrent ? 'true' : undefined}
                  onClick={() => {
                    stepper.pause();
                    stepper.go(index);
                  }}
                >
                  {isCurrent ? (
                    <rect className={t.ring} x={NODE_X - 4.5} y={y - 4.5} width={NODE_W + 9} height={NODE_H + 9} rx={5} />
                  ) : null}
                  <g className={t.nodeBody}>
                    <NodeShape x={NODE_X} y={y} width={NODE_W} height={NODE_H} kind={meta.kind} />
                    <g style={{ color: meta.kind === 'gateway' ? 'var(--diagram-accent-blue)' : ROLE_STYLE[meta.kind].accent }}>
                      <Glyph name={meta.glyph} size={15} x={NODE_X + (meta.kind === 'decision' ? 14 : 11)} y={y + (NODE_H - 15) / 2} />
                    </g>
                    <text className={t.nodeTitle} x={NODE_X + 34} y={y + 17}>
                      {meta.title}
                    </text>
                    <text className={t.nodeLine} x={NODE_X + 34} y={y + 32}>
                      {fitLine(result.stages[id].line)}
                    </text>
                  </g>
                </g>
              );
            })}

            <g className={t.packet} data-tone={packetTone} style={{ transform: `translate(${PACKET_X}px, ${packetY}px)` }} aria-hidden="true">
              <circle className={t.packetHalo} r={9} />
              <circle className={t.packetDot} r={5} />
            </g>
          </svg>
        </div>

        <StageInspector id={current} index={stepper.index} example={example} s={s} result={result} />
      </div>
    </EngineFigure>
  );
}

function Reads({ meta }: { meta: StageMeta }) {
  if (meta.reads.length === 0 && !meta.href) return null;
  return (
    <div className={t.reads}>
      {meta.reads.length > 0 ? <span>Reads</span> : null}
      {meta.reads.map((key) => (
        <KeyChip key={key}>{key}</KeyChip>
      ))}
      {meta.href ? <Link href={meta.href}>{meta.linkText}</Link> : null}
    </div>
  );
}

function StageInspector({ id, index, example, s, result }: {
  id: StageId;
  index: number;
  example: TraceExample;
  s: TraceSettings;
  result: TraceResult;
}) {
  const meta = STAGES[id];
  return (
    <section className={t.inspector} aria-label={`Step ${index + 1}: ${meta.title}`}>
      <div className={t.inspectorHead}>
        <span className={t.inspectorGlyph} style={{ color: meta.kind === 'gateway' ? 'var(--diagram-accent-blue)' : ROLE_STYLE[meta.kind].accent }}>
          <Glyph name={meta.glyph} size={18} />
        </span>
        <div>
          <p className={t.inspectorKicker}>
            Step {index + 1} of {STAGE_IDS.length} · {ROLE_STYLE[meta.kind].label}
          </p>
          <p className={t.inspectorTitle}>{meta.title}</p>
        </div>
      </div>
      <div className={t.inspectorBody}>
        <StageBody id={id} example={example} s={s} result={result} />
        <Reads meta={meta} />
      </div>
    </section>
  );
}

function Skipped({ children }: { children: ReactNode }) {
  return (
    <div className={t.status}>
      <span className={t.illustrative}>Does not run</span>
      <span className={t.muted}>{children}</span>
    </div>
  );
}

function StageBody({ id, example, s, result }: { id: StageId; example: TraceExample; s: TraceSettings; result: TraceResult }) {
  const posture = PACK_POSTURE[s.pack];
  const f = example.finding;
  if (result.stages[id].status === 'bypassed') {
    return (
      <Skipped>
        {s.gateway === 'down'
          ? 'No gateway took the call, so no layer of the gateway ran. The hook answered on its own.'
          : 'The gateway answered with an error, so the hook did not use any of its layers.'}
      </Skipped>
    );
  }
  switch (id) {
    case 'agent':
      return (
        <>
          <p>Claude Code wants to run this Bash tool call:</p>
          <pre className={t.command}>{example.command}</pre>
          <p>Before the tool runs, its PreToolUse hook sends the call to DefenseClaw. Nothing has run yet.</p>
        </>
      );
    case 'hook':
      if (s.gateway === 'down') {
        return (
          <>
            <p>
              The hook sends the call to the gateway on this computer, but no gateway is running. The hook fail mode
              decides: <KeyChip>{result.failMode}</KeyChip>
              {result.failModeFromPack ? ` (none saved, so the ${s.pack} pack decides)` : ' (saved)'}.
            </p>
            <div className={t.status}>
              <Outcome action={result.failMode === 'open' ? 'allow' : 'block'} />
              <span>{result.failMode === 'open' ? 'The call runs, with a warning and a record.' : 'The call is blocked.'}</span>
            </div>
          </>
        );
      }
      if (s.gateway === 'error') {
        return (
          <>
            <p>
              The gateway answers with an error, or with an answer DefenseClaw cannot use. That blocks in every fail
              mode, outside the Secure Client integration. The fail mode covers only a gateway that is not running.
            </p>
            <div className={t.status}>
              <Outcome action="block" />
              <span>The call is blocked.</span>
            </div>
          </>
        );
      }
      return (
        <>
          <p>
            The hook sends the call to the gateway on this computer and waits for its answer. The hook only carries the
            question and the answer; the gateway decides.
          </p>
          <p className={t.muted}>
            If no gateway were running, the hook fail mode would decide ({result.failMode}
            {result.failModeFromPack ? `, from the ${s.pack} pack` : ''}). Try it with the Gateway setting.
          </p>
        </>
      );
    case 'gateway':
      return (
        <>
          <p>
            The gateway runs the layers below in a fixed order. The rules always run. The decision model and the LLM judge
            run only when you turn them on, and each layer can only add to what earlier layers found.
          </p>
          <p>
            This call is judged with the <KeyChip>{s.pack}</KeyChip> rule pack in <KeyChip>{s.mode}</KeyChip> mode.
          </p>
        </>
      );
    case 'facts':
      return (
        <>
          <p>Nothing runs. A shell parser reads the command into typed facts, the same ones custom CEL rules read:</p>
          <ul className={t.factList}>
            {example.facts.map((row, i) => (
              <li key={i} className={t.factRow}>
                <code>f.{row.list}</code>
                <span className={t.factFields}>
                  {row.fields.map(([name, value]) => (
                    <span key={name}>
                      <b>{name}</b> {value}
                    </span>
                  ))}
                </span>
              </li>
            ))}
          </ul>
          <p className={t.muted}>
            The parse is complete, so the input was read in full. No DNS lookup is made: a host name keeps the scope UNKNOWN.
          </p>
        </>
      );
    case 'rules':
      if (!f) {
        return (
          <>
            <div className={t.status}>
              <Outcome action="allow" word="no finding" />
              <span>No rule of the {s.pack} pack matches these facts.</span>
            </div>
            <p className={t.muted}>Listing a folder reads nothing a rule protects.</p>
          </>
        );
      }
      return (
        <>
          <div className={t.finding}>
            <div className={t.findingTop}>
              <RuleTag id={f.ruleId} family={f.family} />
              <SeverityTag severity={f.severity} />
            </div>
            <span className={t.muted}>{f.title}</span>
          </div>
          <p>{f.how}</p>
          <p className={t.muted}>The rule is the same in the default, strict and permissive packs.</p>
        </>
      );
    case 'model':
      return (
        <>
          <Skipped>Off by default.</Skipped>
          <p>
            With the decision model on for a connector, a small model answers allow, confirm or block for each tool call,
            within its own time limit. It adds findings on top of the rules and never lowers what the rules found.
          </p>
        </>
      );
    case 'judge':
      if (!result.judge.asked) {
        return (
          <>
            <Skipped>{result.judge.reason}</Skipped>
            <p>
              The judge is a second opinion from a language model. It can only add a finding with a severity; it never
              lowers the rules’ verdict.
            </p>
          </>
        );
      }
      return (
        <>
          <p>
            The rules left this call open, so the judge is asked. It reads the call, your latest prompt, the last seven
            tool calls, what the parser proves the call does, and the rules that sent it here. A Claude Code tool-call
            hook holds the call at most 3.4 seconds for the model layers.
          </p>
          <div className={t.status}>
            <span className={t.illustrative}>Your choice</span>
            <span>{result.judge.reason}</span>
          </div>
        </>
      );
    case 'levels': {
      const hitlMin: Severity | null = s.hitl ? 'HIGH' : null;
      const alertAt = effectiveAlertAt(posture.blockAt, posture.alertAt);
      return (
        <>
          <p>
            The {s.pack} pack blocks at <KeyChip>{posture.blockAt}</KeyChip> and alerts from <KeyChip>{posture.alertAt}</KeyChip>
            {s.hitl ? (
              <>
                . Human approval asks from <KeyChip>HIGH</KeyChip>, below the block level
              </>
            ) : null}
            . In action mode, each severity gets:
          </p>
          <ul className={t.ladder} aria-label="Action per severity">
            {[...SEVERITIES].reverse().map((sev) => {
              const action = levelAction({ severity: sev, blockAt: posture.blockAt, alertAt, hitlMin });
              const here = result.severity === sev;
              const marks: string[] = [];
              if (sev === posture.blockAt) marks.push('block_at');
              if (sev === alertAt) marks.push('alert_at');
              if (s.hitl && sev === hitlMin && sevRank(posture.blockAt) > sevRank(sev)) marks.push('hilt');
              return (
                <li key={sev} className={t.ladderRow} data-here={here ? 'true' : undefined}>
                  <SeverityTag severity={sev} />
                  <span className={t.status}>
                    <Outcome action={action} />
                    {here ? <span>this call</span> : null}
                  </span>
                  <span className={t.ladderMark}>{marks.join(' · ')}</span>
                </li>
              );
            })}
          </ul>
          {result.severity ? (
            <p>
              This call: <b>{result.severity}</b>
              {result.judge.added ? ' (raised by the judge)' : ''}, so{' '}
              {result.levelsAction === 'confirm' ? 'ask' : result.levelsAction} in action mode.
            </p>
          ) : (
            <p>No finding, so nothing to map: allow.</p>
          )}
          {result.hitlBlockedFirst ? (
            <p className={t.muted}>
              Human approval at HIGH cannot ask here: block_at MEDIUM blocks those findings first, and{' '}
              <code>defenseclaw doctor</code> warns about it.
            </p>
          ) : null}
        </>
      );
    }
    case 'cascade':
      return (
        <>
          <p>The cascade applies its limits. For this call, none changes the action:</p>
          <ul className={t.checks}>
            <li>
              <span><Glyph name="check" size={14} /></span>
              <span>The input was read in full, so the unknown tier does not apply.</span>
            </li>
            <li>
              <span><Glyph name="check" size={14} /></span>
              <span>No Rego policy is set, so nothing is evaluated.</span>
            </li>
            <li>
              <span><Glyph name="check" size={14} /></span>
              <span>
                {result.criticalFloor === 'holds'
                  ? 'A proven CRITICAL finding never ends below the CRITICAL floor (alert by default). It is already at block.'
                  : 'No proven CRITICAL finding, so the CRITICAL floor has nothing to hold.'}
              </span>
            </li>
          </ul>
        </>
      );
    case 'mode':
      if (s.mode === 'observe') {
        return (
          <>
            <p>Observe mode records findings and enforces none: nothing is blocked and nothing asks you.</p>
            <div className={t.status}>
              <Outcome action="allow" />
              <span>
                {result.alertDecision
                  ? `The call runs. Alert row: ${result.alertDecision}.`
                  : result.recorded
                    ? 'The call runs. The finding is recorded as an alert.'
                    : 'The call runs. There is no finding to record.'}
              </span>
            </div>
          </>
        );
      }
      return (
        <>
          <p>Action mode enforces what the levels decided.</p>
          <div className={t.status}>
            <Outcome action={result.finalAction} />
            <span>{ACTION_SENTENCE[result.finalAction]}</span>
          </div>
        </>
      );
    case 'verdict': {
      const message = agentMessage(example, result);
      return (
        <>
          <div className={t.answer}>
            <div className={t.status}>
              <Outcome action={result.finalAction} />
              <span>{outcomeSentence(example, s, result)}</span>
            </div>
            {message ? <p className={t.quote}>{message}</p> : null}
            {result.finalAction === 'block' && !message && s.gateway === 'answers' ? (
              <p className={t.muted}>The reason names the judge verdict instead of a rule.</p>
            ) : null}
          </div>
          {result.finalAction === 'confirm' ? (
            <p className={t.muted}>
              Claude Code shows its approval prompt in Manual permission mode. In any other permission mode it cannot show
              the prompt, so DefenseClaw blocks the call and the reason says to switch to Manual mode (Shift+Tab).
            </p>
          ) : null}
          {result.alertDecision ? (
            <p>
              <code>defenseclaw alerts</code> shows the row with Decision <KeyChip>{result.alertDecision}</KeyChip>.
            </p>
          ) : null}
        </>
      );
    }
    default:
      return null;
  }
}

function TraceOutline({ example, s, result }: { example: TraceExample; s: TraceSettings; result: TraceResult }) {
  return (
    <>
      <p>
        Call: <code>{example.command}</code>. Settings: {s.pack} pack, {s.mode} mode, human approval {s.hitl ? 'on at HIGH' : 'off'}, LLM judge{' '}
        {s.judge ? `on (supposed answer: ${s.judgeAnswer === 'none' ? 'no finding' : s.judgeAnswer === 'critical' ? 'a CRITICAL finding' : 'no answer in time'})` : 'off'}, gateway{' '}
        {s.gateway === 'answers' ? 'answers' : s.gateway === 'down' ? 'not running' : 'answers with an error'}, hook fail mode {result.failMode}.
      </p>
      <ol>
        {STAGE_IDS.map((id) => (
          <li key={id}>
            <strong>{STAGES[id].title}</strong>: {result.stages[id].status === 'bypassed' ? 'not reached' : result.stages[id].line}.
          </li>
        ))}
      </ol>
      <p>Outcome: {outcomeSentence(example, s, result)}</p>
    </>
  );
}

export default OneCallTrace;
