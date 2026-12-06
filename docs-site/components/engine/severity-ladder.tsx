'use client';

// The severity ladder for thresholds ("What the two levels do"): the four
// severities as rungs, the action each gets, and the block_at, alert_at and
// human-approval markers, which move when a level changes. d3-scale places
// the rungs; the effective values carry their source as
// `defenseclaw config get --effective` prints it.

import Link from 'next/link';
import { useId, useMemo, useRef, useState } from 'react';
import { scaleBand } from 'd3-scale';
import { Glyph, OUTCOME_STYLE, type GlyphName } from '@/components/visual';
import { EngineFigure, Segmented, kit, useWidth, type LegendItem } from './kit';
import {
  PACK_POSTURE,
  SEVERITIES,
  effectiveAlertAt,
  levelAction,
  observeAction,
  sevRank,
  type Action,
  type Mode,
  type Pack,
  type Severity,
} from './model';
import sl from './severity-ladder.module.css';

type LevelSetting = 'inherit' | Severity;

interface LadderState {
  pack: Pack;
  blockAt: LevelSetting;
  alertAt: LevelSetting;
  hitl: boolean;
  hitlMin: Severity;
  mode: Mode;
  alertOnly: boolean;
}

// The page's example: block_at HIGH, alert_at MEDIUM (from the default pack).
const INITIAL: LadderState = {
  pack: 'default',
  blockAt: 'HIGH',
  alertAt: 'inherit',
  hitl: false,
  hitlMin: 'HIGH',
  mode: 'action',
  alertOnly: false,
};

const RUNG_H = 50;
const GAP = 8;
const TOP = 10;
const LABEL_W = 104;
const ORDER = [...SEVERITIES].reverse();
const SHORT: Record<Severity, string> = { CRITICAL: 'CRIT', HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW' };

const ZONE: Record<'block' | 'confirm' | 'alert' | 'allow', { word: string; glyph: GlyphName }> = {
  block: { word: 'Blocked', glyph: OUTCOME_STYLE.block.glyph },
  confirm: { word: 'Asks you', glyph: OUTCOME_STYLE.ask.glyph },
  alert: { word: 'Alert', glyph: OUTCOME_STYLE.alert.glyph },
  allow: { word: 'Allowed', glyph: OUTCOME_STYLE.allow.glyph },
};

type ZoneAction = keyof typeof ZONE;

function zoneOf(action: Action): ZoneAction {
  return action === 'log' ? 'allow' : action;
}

export function SeverityLadder() {
  const [st, setSt] = useState<LadderState>(INITIAL);
  const set = <K extends keyof LadderState>(key: K, value: LadderState[K]) => setSt((p) => ({ ...p, [key]: value }));
  const wellRef = useRef<HTMLDivElement | null>(null);
  const headId = useId();
  const width = Math.max(300, useWidth(wellRef, 520));
  const posture = PACK_POSTURE[st.pack];
  const blockAt: Severity = st.blockAt === 'inherit' ? posture.blockAt : st.blockAt;
  const alertRaw: Severity = st.alertAt === 'inherit' ? posture.alertAt : st.alertAt;
  const alertAt = effectiveAlertAt(blockAt, alertRaw);
  const clamped = alertAt !== alertRaw;
  const hitlMin = st.hitl ? st.hitlMin : null;
  // guardrail_profile_warnings: approval cannot fire when block_at is at or
  // below its minimum.
  const hitlInert = st.hitl && sevRank(blockAt) <= sevRank(st.hitlMin);

  const rows = useMemo(
    () =>
      ORDER.map((severity) => {
        const actionMode = levelAction({ severity, blockAt, alertAt: alertRaw, hitlMin, alertOnly: st.alertOnly });
        const shown = st.mode === 'observe' ? observeAction(actionMode) : actionMode;
        let note = '';
        if (st.mode === 'observe' && actionMode === 'block') note = 'would block in action mode';
        else if (st.mode === 'observe' && actionMode === 'confirm') note = 'observe mode never asks';
        else if (st.alertOnly && sevRank(severity) >= sevRank(blockAt)) note = 'alert-only rule';
        return { severity, actionMode, shown, note };
      }),
    [blockAt, alertRaw, hitlMin, st.alertOnly, st.mode],
  );

  // The range makes the band step exactly RUNG_H + GAP.
  const y = scaleBand<Severity>()
    .domain(ORDER)
    .range([TOP, TOP + ORDER.length * RUNG_H + (ORDER.length - 1) * GAP])
    .paddingInner(GAP / (RUNG_H + GAP));
  const rungH = y.bandwidth();
  const H = TOP + ORDER.length * RUNG_H + (ORDER.length - 1) * GAP + 16;
  const twoLine = width < 440;
  const zoneX = LABEL_W;
  const zoneW = width - zoneX - 2;
  // A marker sits on the lower edge of its rung: that severity and every
  // one above it are in.
  const boundary = (sev: Severity) => (y(sev) ?? 0) + rungH + GAP / 2;

  const markers: Array<{ kind: 'block' | 'alert' | 'hilt'; sev: Severity; text: string }> = [
    { kind: 'block', sev: blockAt, text: 'block_at' },
    { kind: 'alert', sev: alertAt, text: clamped ? 'alert_at (clamped)' : 'alert_at' },
  ];
  if (hitlMin && !hitlInert && st.mode === 'action' && !st.alertOnly) markers.push({ kind: 'hilt', sev: hitlMin, text: 'hilt.min_severity' });
  const pillW = (text: string) => text.length * 6.9 + 14;
  // Pills that share a boundary sit side by side, block_at rightmost; the
  // block_at line is drawn last, so where lines coincide it shows on top.
  const placed = markers
    .map((m, i) => {
      let right = width - 4;
      for (let j = 0; j < i; j++) if (markers[j].sev === m.sev) right -= pillW(markers[j].text) + 6;
      return { ...m, right };
    })
    .reverse();

  const summary = rows
    .map((r) => `${r.severity} ${r.shown === 'confirm' ? 'asks' : r.shown === 'block' ? 'blocks' : r.shown === 'alert' ? 'alerts' : 'is allowed'}`)
    .join(', ');

  const legend: LegendItem[] = [
    { type: 'outcome', tone: 'block', label: 'blocked' },
    { type: 'outcome', tone: 'ask', label: 'asks you' },
    { type: 'outcome', tone: 'alert', label: 'alert' },
    { type: 'outcome', tone: 'allow', label: 'allowed' },
  ];

  const levelOptions = (current: Severity) => [
    { value: 'inherit' as const, label: 'inherit', ariaLabel: `inherit, the pack's ${current}` },
    ...ORDER.map((s) => ({ value: s, label: SHORT[s], mono: true, ariaLabel: s })),
  ];

  return (
    <EngineFigure
      title="Which severities block, alert or ask"
      takeaway="block_at is the lowest severity that blocks, alert_at the lowest that alerts. Human approval asks below the block level."
      controls={
        <>
          <div className={kit.controlsRow}>
            <Segmented
              label="Rule pack"
              configKey="guardrail.rule_pack"
              options={(['default', 'strict', 'permissive'] as Pack[]).map((p) => ({ value: p, label: p }))}
              value={st.pack}
              onChange={(v) => set('pack', v)}
              wide
            />
            <Segmented
              label="Mode"
              configKey="guardrail.mode"
              options={[{ value: 'action', label: 'action' }, { value: 'observe', label: 'observe' }]}
              value={st.mode}
              onChange={(v) => set('mode', v)}
            />
            <Segmented
              label="Finding"
              options={[
                { value: 'eligible', label: 'can block' },
                { value: 'alertOnly', label: 'alert-only rule' },
              ]}
              value={st.alertOnly ? 'alertOnly' : 'eligible'}
              onChange={(v) => set('alertOnly', v === 'alertOnly')}
              wide
            />
          </div>
          <div className={kit.controlsRow}>
            <Segmented label="block_at" configKey="guardrail.block_at" options={levelOptions(posture.blockAt)} value={st.blockAt} onChange={(v) => set('blockAt', v)} wide />
            <Segmented label="alert_at" configKey="guardrail.alert_at" options={levelOptions(posture.alertAt)} value={st.alertAt} onChange={(v) => set('alertAt', v)} wide />
            <Segmented
              label="Human approval"
              configKey="guardrail.hilt.enabled"
              options={[{ value: 'off', label: 'off' }, { value: 'on', label: 'on' }]}
              value={st.hitl ? 'on' : 'off'}
              onChange={(v) => set('hitl', v === 'on')}
            />
            {st.hitl ? (
              <Segmented
                label="Asks from"
                configKey="guardrail.hilt.min_severity"
                options={ORDER.map((s) => ({ value: s, label: SHORT[s], mono: true, ariaLabel: s }))}
                value={st.hitlMin}
                onChange={(v) => set('hitlMin', v)}
                wide
              />
            ) : null}
          </div>
        </>
      }
      legend={legend}
      live={
        <span className={kit.liveOutcome}>
          <b>{st.mode === 'observe' ? 'Observe mode' : 'Action mode'}</b>
          <span>{summary}.</span>
        </span>
      }
      caption={
        <>
          The levels apply to rule and judge findings on every guardrail surface; later steps of the cascade can still
          change the final action. A scope with no level of its own takes its rule pack’s posture. Only eligible findings
          block: a regex match on a tool call is detection only, and an alert-only rule stays an alert.
        </>
      }
      text={<LadderOutline rows={rows} blockAt={blockAt} alertAt={alertAt} st={st} />}
    >
      <div className={sl.layout}>
        <div ref={wellRef}>
          <svg
            className={sl.ladder}
            viewBox={`0 0 ${width} ${H}`}
            width={width}
            height={H}
            style={{ height: H }}
            preserveAspectRatio="xMinYMid meet"
            role="img"
            aria-label={`${st.mode === 'observe' ? 'Observe mode' : 'Action mode'}: ${summary}.`}
          >
            {rows.map((r) => {
              const top = y(r.severity) ?? 0;
              const zone = zoneOf(r.shown);
              const glyphX = zoneX + 12;
              return (
                <g key={r.severity}>
                  <g transform={`translate(0, ${top + rungH / 2 - 5})`} aria-hidden="true">
                    {[0, 1, 2, 3].map((bar) => (
                      <rect
                        key={bar}
                        x={bar * 5}
                        y={8 - bar * 2.6}
                        width={3.5}
                        height={3 + bar * 2.6}
                        rx={0.6}
                        style={{ fill: bar <= sevRank(r.severity) ? 'var(--diagram-text)' : 'var(--diagram-row-rule)' }}
                      />
                    ))}
                  </g>
                  <text className={sl.rungLabel} x={26} y={top + rungH / 2}>
                    {r.severity}
                  </text>
                  <rect className={sl.zone} data-action={zone} x={zoneX} y={top} width={zoneW} height={rungH} rx={2} />
                  <g className={sl.zoneGlyph} data-action={zone}>
                    <Glyph name={ZONE[zone].glyph} size={15} strokeWidth={2.3} x={glyphX} y={top + rungH / 2 - 7.5} />
                  </g>
                  {r.note && twoLine ? (
                    <>
                      <text className={sl.zoneWord} x={glyphX + 22} y={top + rungH / 2 - 8}>
                        {ZONE[zone].word}
                      </text>
                      <text className={sl.zoneNote} x={glyphX + 22} y={top + rungH / 2 + 9}>
                        {r.note}
                      </text>
                    </>
                  ) : (
                    <text className={sl.zoneWord} x={glyphX + 22} y={top + rungH / 2}>
                      {ZONE[zone].word}
                      {r.note ? (
                        <tspan className={sl.zoneNote} dx={8}>
                          {r.note}
                        </tspan>
                      ) : null}
                    </text>
                  )}
                </g>
              );
            })}
            {placed.map((m) => {
              const w = pillW(m.text);
              return (
                <g key={m.kind} className={sl.marker} data-kind={m.kind} style={{ transform: `translateY(${boundary(m.sev)}px)` }}>
                  <line className={sl.markerLine} x1={LABEL_W - 8} x2={m.right} y1={0} y2={0} />
                  <rect className={sl.markerPill} x={m.right - w} y={-9} width={w} height={18} rx={9} />
                  <text className={sl.markerText} x={m.right - w / 2} y={0.5} textAnchor="middle">
                    {m.text}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className={sl.side}>
          <div className={sl.effective}>
            <p className={sl.effectiveHead} id={headId}>
              Effective values
            </p>
            <dl aria-labelledby={headId}>
            <div>
              <dt>guardrail.block_at</dt>
              <dd>
                {blockAt}
                <span>(source: {st.blockAt === 'inherit' ? `pack-default:${st.pack}` : 'config:guardrail.block_at'})</span>
              </dd>
            </div>
            <div>
              <dt>guardrail.alert_at</dt>
              <dd>
                {alertAt}
                <span>
                  (source: {st.alertAt === 'inherit' ? `pack-default:${st.pack}` : 'config:guardrail.alert_at'}
                  {clamped ? ' (clamped to block_at)' : ''})
                </span>
              </dd>
            </div>
            <div>
              <dt>guardrail.hilt</dt>
              <dd>{st.hitl ? `enabled: true, min_severity: ${st.hitlMin}` : 'enabled: false'}</dd>
            </div>
            </dl>
          </div>
          {hitlInert ? (
            <p className={sl.warn}>
              <code>defenseclaw doctor</code> warns:{' '}
              <code>
                human approval at {st.hitlMin} cannot ask: block_at {blockAt} blocks those findings first; lower
                hilt.min_severity or raise block_at
              </code>
            </p>
          ) : null}
          {st.alertOnly ? (
            <p className={sl.note}>
              An alert-only rule, such as <code>impact.sql_destructive_mutation</code>, stays an alert at every block_at
              and never asks.
            </p>
          ) : null}
          {st.mode === 'observe' ? (
            <p className={sl.note}>
              Observe mode logs findings at the alert level or above as alerts: nothing is blocked and nothing asks. One
              rule is the exception (<Link href="/docs/guardrail/setup#modes">Set up and modes</Link>).
            </p>
          ) : null}
        </div>
      </div>
    </EngineFigure>
  );
}

function LadderOutline({ rows, blockAt, alertAt, st }: {
  rows: Array<{ severity: Severity; actionMode: Action; shown: Action; note: string }>;
  blockAt: Severity;
  alertAt: Severity;
  st: LadderState;
}) {
  const word = (a: Action) => (a === 'confirm' ? 'Asks you' : a === 'block' ? 'Blocked' : a === 'alert' ? 'Alert' : 'Allowed');
  return (
    <>
      <p>
        {st.pack} pack, block_at {blockAt}, alert_at {alertAt}, human approval {st.hitl ? `on from ${st.hitlMin}` : 'off'},{' '}
        {st.alertOnly ? 'an alert-only rule' : 'a finding that can block'}.
      </p>
      <table>
        <thead>
          <tr>
            <th scope="col">Finding severity</th>
            <th scope="col">Action mode</th>
            <th scope="col">Observe mode</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.severity}>
              <th scope="row">{r.severity}</th>
              <td>{word(r.actionMode)}</td>
              <td>{word(observeAction(r.actionMode))}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export default SeverityLadder;
