'use client';

// The scopes of block_at and alert_at, for thresholds ("Scopes and
// precedence"), with the page's own example config. Rows are the five
// scopes, most specific first; a column per level. For the person and
// connector chosen, each column falls through unset scopes to the first
// one that sets a value (d3-scale places rows and columns, d3-shape draws
// the fall-through). Precedence as in config DerivedForProfile:
// profile.connectors[c] > profile > guardrail.connectors[c] > global, then
// the rule pack's posture.

import { useId, useMemo, useRef, useState } from 'react';
import { scaleBand } from 'd3-scale';
import { line } from 'd3-shape';
import { Glyph } from '@/components/visual';
import { EngineFigure, Segmented, kit, useWidth, type LegendItem } from './kit';
import { PACK_POSTURE, type Severity } from './model';
import ls from './level-scopes.module.css';

type Person = 'contractors' | 'none';
type Connector = 'codex' | 'claudecode';
type Level = 'block_at' | 'alert_at';
const LEVELS: readonly Level[] = ['block_at', 'alert_at'];

// The config.yaml example on the page.
const EXAMPLE = {
  global: { block_at: 'HIGH', alert_at: 'MEDIUM' },
  connectors: { codex: { block_at: 'CRITICAL' } },
  profiles: {
    contractors: { block_at: 'MEDIUM', alert_at: 'LOW', connectors: { codex: { block_at: 'HIGH' } } },
  },
} as const satisfies {
  global: Partial<Record<Level, Severity>>;
  connectors: Partial<Record<Connector, Partial<Record<Level, Severity>>>>;
  profiles: Record<'contractors', Partial<Record<Level, Severity>> & { connectors: Partial<Record<Connector, Partial<Record<Level, Severity>>>> }>;
};

interface Scope {
  id: 'profileConnector' | 'profile' | 'connector' | 'global' | 'pack';
  name: string;
  key: string;
  /** Why the scope does not apply, when it does not. */
  off?: string;
  values: Partial<Record<Level, Severity>>;
}

function scopesFor(person: Person, connector: Connector): Scope[] {
  const profile = person === 'contractors' ? EXAMPLE.profiles.contractors : null;
  const pick = (o: Partial<Record<Level, Severity>> | undefined) => ({ block_at: o?.block_at, alert_at: o?.alert_at });
  return [
    {
      id: 'profileConnector',
      name: 'Profile connector',
      key: person === 'contractors' ? `guardrail.profiles.contractors.connectors.${connector}` : 'guardrail.profiles.<profile>.connectors.<connector>',
      off: profile ? undefined : 'no profile',
      values: profile ? pick((profile.connectors as Partial<Record<Connector, Partial<Record<Level, Severity>>>>)[connector]) : {},
    },
    {
      id: 'profile',
      name: 'Profile',
      key: person === 'contractors' ? 'guardrail.profiles.contractors' : 'guardrail.profiles.<profile>',
      off: profile ? undefined : 'no profile',
      values: profile ? pick(profile) : {},
    },
    {
      id: 'connector',
      name: 'Connector',
      key: `guardrail.connectors.${connector}`,
      values: pick((EXAMPLE.connectors as Partial<Record<Connector, Partial<Record<Level, Severity>>>>)[connector]),
    },
    { id: 'global', name: 'Global', key: 'guardrail', values: pick(EXAMPLE.global) },
    {
      id: 'pack',
      name: 'Rule-pack default',
      key: 'pack-default:default',
      values: { block_at: PACK_POSTURE.default.blockAt, alert_at: PACK_POSTURE.default.alertAt },
    },
  ];
}

/** The index of the scope that sets a level: the first that applies and sets it. */
function winnerOf(scopes: Scope[], level: Level): number {
  return scopes.findIndex((s) => !s.off && s.values[level] !== undefined);
}

// Split a dotted key into lines of at most max characters, at the dots.
function keyLines(key: string, max: number): string[] {
  if (key.length <= max) return [key];
  const parts = key.split(/(?<=\.)/);
  const lines: string[] = [''];
  for (const part of parts) {
    const cur = lines[lines.length - 1];
    if (cur && (cur + part).length > max) lines.push(part);
    else lines[lines.length - 1] = cur + part;
  }
  return lines;
}

const GAP = 6;
const HEAD = 30;
const PILL_H = 28;

const fall = line<[number, number]>();

export function LevelScopes() {
  const [person, setPerson] = useState<Person>('contractors');
  const [connector, setConnector] = useState<Connector>('codex');
  const scopes = useMemo(() => scopesFor(person, connector), [person, connector]);
  const winners = { block_at: winnerOf(scopes, 'block_at'), alert_at: winnerOf(scopes, 'alert_at') };
  const result = {
    block_at: scopes[winners.block_at].values.block_at as Severity,
    alert_at: scopes[winners.alert_at].values.alert_at as Severity,
  };
  const wellRef = useRef<HTMLDivElement | null>(null);
  const headId = useId();
  const width = Math.max(300, useWidth(wellRef, 760));
  const narrow = width < 560;
  const colW = narrow ? 78 : 116;
  const labelW = width - 2 * colW - 8;
  // Mono 10.5px runs about 6px a character. Keys wrap at their dots, never
  // cut, and the rows grow to hold the longest one.
  const keyMax = Math.max(16, Math.floor((labelW - 34) / 6.1));
  const keys = scopes.map((s) => keyLines(s.key, keyMax));
  const ROW_H = Math.max(58, 40 + 12 * Math.max(...keys.map((k) => k.length)));

  const y = scaleBand<string>()
    .domain(scopes.map((s) => s.id))
    .range([HEAD, HEAD + scopes.length * ROW_H + (scopes.length - 1) * GAP])
    .paddingInner(GAP / (ROW_H + GAP));
  const x = scaleBand<Level>()
    .domain([...LEVELS])
    .range([labelW + 8, width]);
  const rowH = y.bandwidth();
  const bottom = HEAD + scopes.length * ROW_H + (scopes.length - 1) * GAP;
  const H = bottom + 64;
  const cx = (level: Level) => (x(level) ?? 0) + x.bandwidth() / 2;
  const pillW = Math.min(x.bandwidth() - 14, 92);

  const sentence = (level: Level) => {
    const w = scopes[winners[level]];
    return `${level} ${result[level]}, from ${w.id === 'pack' ? 'the rule pack’s posture' : w.key}`;
  };
  const who = `${person === 'contractors' ? 'A person in the contractors profile' : 'A person in no profile'} on ${connector === 'codex' ? 'Codex' : 'Claude Code'}`;

  const legend: LegendItem[] = [
    { type: 'edge', style: 'dotted', label: 'falls through an unset scope' },
    { type: 'glyph', glyph: 'check', color: 'var(--diagram-accent-blue)', label: 'the scope that sets the level' },
  ];

  return (
    <EngineFigure
      title="Which scope sets the level"
      takeaway="The most specific scope that sets a level wins, for block_at and alert_at separately. A profile outranks the connector unless it sets that connector too."
      controls={
        <div className={kit.controlsRow}>
          <Segmented
            label="Person"
            options={[
              { value: 'contractors', label: 'in contractors' },
              { value: 'none', label: 'in no profile' },
            ]}
            value={person}
            onChange={setPerson}
            wide
          />
          <Segmented
            label="Connector"
            options={[
              { value: 'codex', label: 'codex' },
              { value: 'claudecode', label: 'claudecode' },
            ]}
            value={connector}
            onChange={setConnector}
            wide
          />
        </div>
      }
      legend={legend}
      live={
        <span className={kit.liveOutcome}>
          <b>{who}</b>
          <span>
            {sentence('block_at')}; {sentence('alert_at')}.
          </span>
        </span>
      }
      caption={
        <>
          The example <code>config.yaml</code> above, with the <code>default</code> rule pack. An unset scope falls
          through to the next. <code>config get --effective</code> reads the global and connector scopes; for a profile,
          run <code>defenseclaw guardrail profile explain</code>.
        </>
      }
      text={<ScopesOutline scopes={scopes} winners={winners} who={who} headId={headId} />}
    >
      <div ref={wellRef}>
        <svg
          className={ls.stack}
          viewBox={`0 0 ${width} ${H}`}
          width={width}
          height={H}
          style={{ height: H }}
          preserveAspectRatio="xMinYMid meet"
          role="img"
          aria-label={`${who}: ${sentence('block_at')}; ${sentence('alert_at')}.`}
        >
          <text className={ls.colHead} x={4} y={18}>
            Scope, most specific first
          </text>
          {LEVELS.map((level) => (
            <text key={level} className={ls.colHead} x={cx(level)} y={18} textAnchor="middle">
              {level}
            </text>
          ))}

          {scopes.map((s, i) => {
            const top = y(s.id) ?? 0;
            const lines = keys[i];
            return (
              <g key={s.id} className={ls.row} data-off={s.off ? 'true' : undefined}>
                <rect className={ls.rowBg} x={0} y={top} width={width} height={rowH} rx={2} />
                <text className={ls.rank} x={10} y={top + 20}>
                  {i + 1}
                </text>
                <text className={ls.scopeName} x={28} y={top + 20}>
                  {s.name}
                  {s.off ? <tspan className={ls.offNote} dx={8}>{s.off}</tspan> : null}
                </text>
                {lines.map((l, li) => (
                  <text key={li} className={ls.scopeKey} x={28} y={top + 36 + li * 12}>
                    {l}
                  </text>
                ))}
              </g>
            );
          })}

          {LEVELS.map((level) => {
            const w = winners[level];
            const winTop = (y(scopes[w].id) ?? 0) + (rowH - PILL_H) / 2;
            const d = w > 0 ? fall([[cx(level), HEAD - 4], [cx(level), winTop]]) ?? '' : '';
            return (
              <g key={level}>
                {d ? <path className={ls.fall} d={d} /> : null}
                {scopes.map((s, i) => {
                  const v = s.values[level];
                  const top = (y(s.id) ?? 0) + (rowH - PILL_H) / 2;
                  const state = s.off ? 'off' : v === undefined ? 'unset' : i === w ? 'win' : 'outranked';
                  return (
                    <g key={s.id} className={ls.cell} data-state={state}>
                      {state === 'off' ? null : (
                        <rect className={ls.pill} x={cx(level) - pillW / 2} y={top} width={pillW} height={PILL_H} rx={2} />
                      )}
                      {state === 'win' ? (
                        <g className={ls.winBadge}>
                          <circle cx={cx(level) + pillW / 2 - 1} cy={top + 1} r={7.5} />
                          <Glyph name="check" size={10} strokeWidth={3} x={cx(level) + pillW / 2 - 6} y={top - 4} />
                        </g>
                      ) : null}
                      <text className={ls.value} x={cx(level)} y={top + PILL_H / 2} textAnchor="middle">
                        {state === 'off' ? '' : v ?? 'not set'}
                      </text>
                    </g>
                  );
                })}
              </g>
            );
          })}

          <g className={ls.result}>
            <line className={ls.resultRule} x1={0} x2={width} y1={bottom + 12} y2={bottom + 12} />
            <text className={ls.resultLabel} x={4} y={bottom + 40}>
              Effective
            </text>
            {LEVELS.map((level) => (
              <g key={level}>
                <rect className={ls.resultPill} x={cx(level) - pillW / 2} y={bottom + 26} width={pillW} height={PILL_H} rx={2} />
                <text className={ls.resultValue} x={cx(level)} y={bottom + 26 + PILL_H / 2} textAnchor="middle">
                  {result[level]}
                </text>
              </g>
            ))}
          </g>
        </svg>
      </div>
    </EngineFigure>
  );
}

function ScopesOutline({ scopes, winners, who, headId }: { scopes: Scope[]; winners: Record<Level, number>; who: string; headId: string }) {
  return (
    <>
      <p id={headId}>{who}. The scope that sets each level is marked.</p>
      <table aria-labelledby={headId}>
        <thead>
          <tr>
            <th scope="col">Scope</th>
            <th scope="col">block_at</th>
            <th scope="col">alert_at</th>
          </tr>
        </thead>
        <tbody>
          {scopes.map((s, i) => (
            <tr key={s.id}>
              <th scope="row">
                {i + 1}. {s.name} ({s.key})
              </th>
              {LEVELS.map((level) => (
                <td key={level}>
                  {s.off
                    ? s.off
                    : s.values[level] === undefined
                      ? 'not set'
                      : `${s.values[level]}${winners[level] === i ? ' (sets it)' : ''}`}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export default LevelScopes;
