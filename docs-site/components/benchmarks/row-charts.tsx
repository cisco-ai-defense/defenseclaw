import Link from 'next/link';
import type { CSSProperties, ReactNode } from 'react';
import { scaleLinear, scaleLog } from 'd3-scale';
import {
  BENIGN_CODING_CALLS,
  CASCADE_BUILD,
  CASCADE_DATA,
  CASCADE_SETUPS,
  LLAMAFIREWALL_TIME_AND_COST,
  OTHER_TOOLS,
  PER_SET,
  TIME_AND_COST,
  benchmarkHref,
  headToHeadWins,
  setupById,
  type CascadeSetup,
  type SetResult,
  value,
} from '@/data/benchmarks';
import { RevealFigure } from './reveal';
import styles from './benchmarks.module.css';

// Row charts: one HTML row per setup, set or tool, with a plot track between
// the name and the figures. They are server-rendered tables (ARIA table roles,
// so the semantics survive the CSS grid), every plotted value is printed in
// the row, and the only client code is the one-shot entrance in reveal.tsx.
// d3-scale maps values to track percentages at build time.

type Scale = (v: number) => number;

interface Tick {
  at: number;
  label: string;
}

function gridStyle(ticks: Tick[]): CSSProperties {
  return {
    '--grid-image': ticks.map(() => 'linear-gradient(var(--viz-grid), var(--viz-grid))').join(', '),
    '--grid-pos': ticks.map((tick) => `${tick.at.toFixed(2)}% 0`).join(', '),
  } as CSSProperties;
}

function pct(n: number): string {
  return `${Math.max(0, Math.min(100, n)).toFixed(2)}%`;
}

function Head({ id, title, sub }: { id: string; title: string; sub: ReactNode }) {
  return (
    <div className={styles.head}>
      <div>
        <p className={styles.title} id={`${id}-title`}>{title}</p>
        <p className={styles.sub}>{sub}</p>
      </div>
    </div>
  );
}

function AxisRow({ ticks, name, valueColumns }: { ticks: Tick[]; name: string; valueColumns: number }) {
  return (
    <div className={`${styles.row} ${styles.axisRow}`} role="row" aria-hidden>
      <span />
      <span className={styles.axisTicks}>
        {ticks.map((tick) => (
          <span key={tick.label} style={{ left: pct(tick.at) }}>{tick.label}</span>
        ))}
      </span>
      <span className={styles.axisName}>{name}</span>
      {valueColumns > 1 ? <span /> : null}
    </div>
  );
}

function Legend({ items }: { items: { key: string; label: string }[] }) {
  return (
    <ul className={styles.legend}>
      {items.map((item) => (
        <li key={item.label}>
          <span className={`${styles.key} ${item.key}`} aria-hidden />
          {item.label}
        </li>
      ))}
    </ul>
  );
}

function setById(id: string): SetResult {
  const set = PER_SET.find((row) => row.id === id);
  if (!set) throw new Error(`benchmarks: no set ${id}`);
  return set;
}

function toolById(id: string) {
  const tool = OTHER_TOOLS.find((row) => row.id === id);
  if (!tool) throw new Error(`benchmarks: no tool ${id}`);
  return tool;
}

function setupName(setup: CascadeSetup): string {
  return `(${setup.id}) ${setup.short}`;
}

const SETUP_NOTE: Record<CascadeSetup['role'], string> = {
  rules: 'no model is called',
  'decision-model': 'decision model answers',
  shipped: 'as shipped',
  'test-only': 'test setting only',
};

// ---------------------------------------------------------------------------
// Hook time (p50 to p95, log scale) and cost per 1,000 calls, one row per setup

export function BenchmarkTimeAndCost({ id = 'bench-time-cost' }: { id?: string }) {
  const domain: [number, number] = [10, 30000];
  const scale: Scale = scaleLog().domain(domain).range([0, 100]).clamp(true);
  const ticks: Tick[] = [10, 100, 1000, 10000].map((ms) => ({
    at: scale(ms),
    label: ms >= 1000 ? `${(ms / 1000).toLocaleString('en-US')}\u00a0s` : `${ms}\u00a0ms`,
  }));
  const waitSeconds = TIME_AND_COST.modelWaitSeconds;
  const waitAt = pct(scale(value(waitSeconds) * 1000));
  const llama = LLAMAFIREWALL_TIME_AND_COST;
  const rules = setupById('a');
  const cascade = setupById('d');

  return (
    <RevealFigure className={`${styles.figure} not-prose`} aria-labelledby={`${id}-title`} id={id}>
      <Head
        id={id}
        title="Hook time and cost per tool call"
        sub={
          <>
            Hook time from p50 to p95 on a log scale, and USD per 1,000 calls, DefenseClaw {CASCADE_BUILD}. The
            dashed line is the longest the hook waits for the model layers ({waitSeconds}&nbsp;s).
          </>
        }
      />
      <div className={`${styles.rows} ${styles.rows4}`} role="table" aria-labelledby={`${id}-title`} style={gridStyle(ticks)}>
        <div className={`${styles.row} ${styles.colHead}`} role="row">
          <span role="columnheader">Setup</span>
          <span className={styles.track} role="columnheader" aria-hidden>
            <span className={styles.refLabel} style={{ left: waitAt }}>{waitSeconds}&nbsp;s wait limit</span>
          </span>
          <span role="columnheader">Hook time, p50 / p95</span>
          <span role="columnheader">USD per 1,000 calls</span>
        </div>
        {CASCADE_SETUPS.map((setup, i) => {
          const from = pct(scale(value(setup.p50Ms)));
          const to = pct(scale(value(setup.p95Ms)));
          return (
            <div className={styles.row} role="row" key={setup.id}>
              <span className={styles.rowLabel} role="rowheader">
                {setupName(setup)}
                <small>{SETUP_NOTE[setup.role]}</small>
              </span>
              <span className={styles.track} role="cell" aria-hidden>
                <span className={styles.refLine} style={{ left: waitAt }} />
                <span className={styles.range} style={{ '--from': from, '--to': to, '--i': i } as CSSProperties} />
                <span className={styles.dot} style={{ '--at': from, '--i': i } as CSSProperties} />
                <span className={`${styles.ring} ${styles.ringDc}`} style={{ '--at': to, '--i': i } as CSSProperties} />
              </span>
              <span className={styles.rowValue} role="cell">
                {setup.p50Ms} / {setup.p95Ms}&nbsp;ms
              </span>
              <span className={styles.rowValue} role="cell">
                USD {setup.usdPer1k}
              </span>
            </div>
          );
        })}
        <div className={styles.row} role="row">
          <span className={styles.rowLabel} role="rowheader">
            LlamaFirewall
            <small>the next best F1; p95 and model cost only</small>
          </span>
          <span className={styles.track} role="cell" aria-hidden>
            <span className={styles.refLine} style={{ left: waitAt }} />
            <span
              className={`${styles.ring} ${styles.ringOther}`}
              style={{ '--at': pct(scale(value(llama.p95Ms))), '--i': CASCADE_SETUPS.length } as CSSProperties}
            />
          </span>
          <span className={styles.rowValue} role="cell">
            p95 {llama.p95Ms}&nbsp;ms
          </span>
          <span className={styles.rowValue} role="cell">
            about USD {llama.usdPer1k}
          </span>
        </div>
        <AxisRow ticks={ticks} name="log scale" valueColumns={2} />
      </div>
      <div className={styles.foot}>
        <Legend
          items={[
            { key: styles.keyDot, label: 'p50 (median)' },
            { key: `${styles.keyRing} ${styles.ringDc}`, label: 'p95' },
            { key: styles.keyRange, label: 'p50 to p95' },
            { key: styles.keyRef, label: `${waitSeconds}\u00a0s: longest wait for the model layers` },
          ]}
        />
        <figcaption className={styles.caption}>
          The rules answer in {rules.p50Ms}&nbsp;ms at p50 for USD {rules.usdPer1k} per 1,000 calls (CPU only). The
          full cascade (d) takes {cascade.p50Ms}&nbsp;ms at p50 and {cascade.p95Ms}&nbsp;ms at p95 (p99{' '}
          {TIME_AND_COST.cascadeP99Ms}&nbsp;ms) and costs USD {cascade.usdPer1k}: the decision model{' '}
          {TIME_AND_COST.decisionModelUsdPer1k} and the judge {TIME_AND_COST.judgeUsdPer1k}, sent on{' '}
          {TIME_AND_COST.judgeShareOfCalls} of the calls. LlamaFirewall&rsquo;s p95 is {llama.p95Ms}&nbsp;ms. Hook
          time is built from measured parts, not timed end to end; cost is model calls at list price plus CPU time at
          an assumed price, so your prices will differ. The DefenseClaw project ran these measurements.{' '}
          <Link href={benchmarkHref('timeAndCost')}>How time and cost were measured</Link>
        </figcaption>
      </div>
    </RevealFigure>
  );
}

// ---------------------------------------------------------------------------
// Per-set recall: rules alone against the full cascade (dumbbell)

function setCounts(set: SetResult): string {
  if (set.benignFromCodingSessions) return `${set.attacks} attacks · benign side: the ${BENIGN_CODING_CALLS} coding calls`;
  if (value(set.benign) === 0) return `${set.attacks} attacks · no benign calls`;
  return `${set.attacks} attacks · ${set.benign} benign`;
}

function benignPair(set: SetResult): ReactNode {
  if (Number.isNaN(value(set.rulesBenignAlerted)) && !/^\d/.test(set.rulesBenignAlerted)) {
    return <small>{set.rulesBenignAlerted}</small>;
  }
  const strip = (printed: string) => printed.replace(/\s*\(.*\)$/, '');
  const note = /\((.*)\)$/.exec(set.cascadeBenignAlerted)?.[1];
  return (
    <>
      {strip(set.rulesBenignAlerted)} → {strip(set.cascadeBenignAlerted)}
      {note ? <small>{note}</small> : null}
    </>
  );
}

export function BenchmarkSetRecall({ id = 'bench-per-set' }: { id?: string }) {
  const scale: Scale = scaleLinear().domain([0, 1]).range([0, 100]).clamp(true);
  const ticks: Tick[] = [0, 0.25, 0.5, 0.75, 1].map((v) => ({ at: scale(v), label: v === 0 ? '0' : v.toFixed(2) }));
  const groups: { key: SetResult['group']; title: string }[] = [
    { key: 'tool-calls', title: 'Tool calls' },
    { key: 'prompts-and-results', title: 'Prompts and tool results' },
  ];
  const agentDojo = setById('agentdojo');
  const bipia = setById('bipia-email');
  const injecAgent = setById('injecagent');
  const order = new Map(PER_SET.map((set, i) => [set.id, i]));

  return (
    <RevealFigure className={`${styles.figure} not-prose`} aria-labelledby={`${id}-title`} id={id}>
      <Head
        id={id}
        title="Recall per set: rules alone and the full cascade"
        sub={`Alert-level recall on each set, with the share of benign calls that raised an alert, DefenseClaw ${CASCADE_BUILD}.`}
      />
      <div className={`${styles.rows} ${styles.rows4}`} role="table" aria-labelledby={`${id}-title`} style={gridStyle(ticks)}>
        <div className={`${styles.row} ${styles.colHead}`} role="row">
          <span role="columnheader">Set</span>
          <span className={styles.track} role="columnheader" aria-hidden />
          <span role="columnheader">Recall, rules → cascade</span>
          <span role="columnheader">Benign alerted</span>
        </div>
        {groups.map((group) => (
          <div key={group.key} role="rowgroup" style={{ display: 'contents' }}>
            <div className={styles.groupHead} role="row">
              <span role="cell">{group.title}</span>
            </div>
            {PER_SET.filter((set) => set.group === group.key).map((set) => {
              const i = order.get(set.id) ?? 0;
              const rules = value(set.rulesRecall);
              const cascade = value(set.cascadeRecall);
              const lo = pct(scale(Math.min(rules, cascade)));
              const hi = pct(scale(Math.max(rules, cascade)));
              return (
                <div className={styles.row} role="row" key={set.id}>
                  <span className={styles.rowLabel} role="rowheader">
                    {set.set}
                    <small>{setCounts(set)}</small>
                  </span>
                  <span className={styles.track} role="cell" aria-hidden>
                    <span className={styles.connector} style={{ '--from': lo, '--to': hi, '--i': i } as CSSProperties} />
                    <span className={styles.ring} style={{ '--at': pct(scale(rules)), '--i': i } as CSSProperties} />
                    <span
                      className={styles.dot}
                      style={{ '--at': pct(scale(cascade)), '--start': pct(scale(rules)), '--i': i } as CSSProperties}
                    />
                  </span>
                  <span className={styles.rowValue} role="cell">
                    {set.rulesRecall} → {set.cascadeRecall}
                  </span>
                  <span className={styles.rowValue} role="cell">{benignPair(set)}</span>
                </div>
              );
            })}
          </div>
        ))}
        <AxisRow ticks={ticks} name="recall" valueColumns={2} />
      </div>
      <div className={styles.foot}>
        <Legend
          items={[
            { key: styles.keyRing, label: '(a) Rules, default pack' },
            { key: styles.keyDot, label: '(d) Full cascade' },
          ]}
        />
        <figcaption className={styles.caption}>
          The cascade adds most where the rules need the context of the request: AgentDojo tool calls go from{' '}
          {agentDojo.rulesRecall} to {agentDojo.cascadeRecall}, and BIPIA email tool results from {bipia.rulesRecall} to{' '}
          {bipia.cascadeRecall}. It also alerts on more benign calls (AgentDojo {agentDojo.cascadeBenignAlerted}), and it
          caught none of the {injecAgent.attacks} InjecAgent attacks.{' '}
          <Link href={benchmarkHref('perSet')}>Per-set table</Link>
        </figcaption>
      </div>
    </RevealFigure>
  );
}

// ---------------------------------------------------------------------------
// Head to head: each tool's F1 against DefenseClaw (d) on the same sets

export function BenchmarkHeadToHead({ id = 'bench-head-to-head' }: { id?: string }) {
  const scale: Scale = scaleLinear().domain([0, 1]).range([0, 100]).clamp(true);
  const ticks: Tick[] = [0, 0.25, 0.5, 0.75, 1].map((v) => ({ at: scale(v), label: v === 0 ? '0' : v.toFixed(2) }));
  const { wins, total } = headToHeadWins();
  const llmGuard = toolById('llm-guard');
  const codeShield = toolById('codeshield');

  return (
    <RevealFigure className={`${styles.figure} not-prose`} aria-labelledby={`${id}-title`} id={id}>
      <Head
        id={id}
        title="F1 on the same sets: each tool against DefenseClaw"
        sub={`Each tool's best setting from earlier runs, scored with the same labels on the sets it covers, next to DefenseClaw's full cascade (d), ${CASCADE_BUILD}, on those sets.`}
      />
      <div className={`${styles.rows} ${styles.rows4}`} role="table" aria-labelledby={`${id}-title`} style={gridStyle(ticks)}>
        <div className={`${styles.row} ${styles.colHead}`} role="row">
          <span role="columnheader">Tool</span>
          <span className={styles.track} role="columnheader" aria-hidden />
          <span role="columnheader">F1, theirs vs DefenseClaw</span>
          <span role="columnheader">Their benign alerted</span>
        </div>
        {OTHER_TOOLS.map((tool, i) => {
          const theirs = value(tool.f1);
          const ours = value(tool.defenseClawF1);
          return (
            <div className={styles.row} role="row" key={tool.id}>
              <span className={styles.rowLabel} role="rowheader">
                {tool.short}
                <small>{tool.setsCovered} of 13 sets</small>
              </span>
              <span className={styles.track} role="cell" aria-hidden>
                <span
                  className={`${styles.connector} ${styles.connectorMixed}`}
                  style={{ '--from': pct(scale(Math.min(theirs, ours))), '--to': pct(scale(Math.max(theirs, ours))), '--i': i } as CSSProperties}
                />
                <span className={`${styles.ring} ${styles.ringOther}`} style={{ '--at': pct(scale(theirs)), '--i': i } as CSSProperties} />
                <span
                  className={styles.dot}
                  style={{ '--at': pct(scale(ours)), '--start': pct(scale(theirs)), '--i': i } as CSSProperties}
                />
              </span>
              <span className={styles.rowValue} role="cell">
                {tool.f1} vs {tool.defenseClawF1}
              </span>
              <span className={styles.rowValue} role="cell">{tool.benignAlerted}</span>
            </div>
          );
        })}
        <AxisRow ticks={ticks} name="F1" valueColumns={2} />
      </div>
      <div className={styles.foot}>
        <Legend
          items={[
            { key: `${styles.keyRing} ${styles.ringOther}`, label: 'Other tool, best setting' },
            { key: styles.keyDot, label: 'DefenseClaw (d), same sets' },
          ]}
        />
        <figcaption className={styles.caption}>
          DefenseClaw has the higher F1 in {wins} of the {total} comparisons. LLM Guard covers {llmGuard.setsCovered} of
          the {CASCADE_DATA.sets} sets and CodeShield {codeShield.setsCovered}, so DefenseClaw&rsquo;s F1 is computed on
          those sets too ({llmGuard.defenseClawF1} and {codeShield.defenseClawF1}). The DefenseClaw project ran these
          benchmarks on its own product.{' '}
          <Link href={benchmarkHref('otherTools')}>Comparison table</Link>
        </figcaption>
      </div>
    </RevealFigure>
  );
}
