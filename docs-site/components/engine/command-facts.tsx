'use client';

// "How a tool call becomes facts" for deterministic-rules ("How a command
// is read"). The page's five steps are five bands: the command's words, the
// effects the parser lists, the typed facts, the rules that pick a
// candidate, and the proof that decides whether a finding may block. Hover
// or focus any item to light its chain; d3-shape draws the ribbons between
// the measured HTML items, so the bands wrap on a phone.

import Link from 'next/link';
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { linkVertical } from 'd3-shape';
import { EngineFigure, Outcome, RuleTag, Segmented, SeverityTag, cx, kit, useWidth, type LegendItem } from './kit';
import { DISSECTIONS, type Dissection } from './facts-model';
import f from './command-facts.module.css';

interface Link {
  from: string;
  to: string;
}

function linksOf(d: Dissection): Link[] {
  const links: Link[] = [];
  for (const e of d.effects) for (const from of e.from) links.push({ from, to: e.id });
  for (const fact of d.facts) for (const from of fact.from) links.push({ from, to: fact.id });
  for (const m of d.matches) {
    for (const from of m.from) links.push({ from, to: m.id });
    links.push({ from: m.id, to: 'proof' });
  }
  return links;
}

/** The item, everything it came from and everything that came from it. */
function chainOf(id: string, links: Link[]): Set<string> {
  const chain = new Set<string>([id]);
  const walk = (start: string, dir: 'up' | 'down') => {
    const queue = [start];
    while (queue.length) {
      const at = queue.shift() as string;
      for (const link of links) {
        const next = dir === 'down' ? (link.from === at ? link.to : null) : link.to === at ? link.from : null;
        if (next && !chain.has(next)) {
          chain.add(next);
          queue.push(next);
        }
      }
    }
  };
  walk(id, 'down');
  walk(id, 'up');
  return chain;
}

const ROLE_WORD: Record<string, string> = {
  program: 'program',
  flag: 'option',
  arg: 'word',
  path: 'path',
  url: 'URL',
  operator: 'redirect',
  dynamic: 'set at run time',
};

const PROOF_TITLE = {
  enforce: { action: 'block' as const, word: 'can block', text: 'Proven' },
  detect: { action: 'alert' as const, word: 'alert only', text: 'Detection only' },
  none: { action: 'allow' as const, word: 'no finding', text: 'Nothing to prove' },
};

const link = linkVertical<{ source: [number, number]; target: [number, number] }, [number, number]>()
  .source((d) => d.source)
  .target((d) => d.target);

export function CommandFacts() {
  const [id, setId] = useState(DISSECTIONS[0].id);
  const d = DISSECTIONS.find((x) => x.id === id) ?? DISSECTIONS[0];
  const links = useMemo(() => linksOf(d), [d]);
  const [hot, setHot] = useState<string | null>(null);
  const chain = useMemo(() => (hot ? chainOf(hot, links) : null), [hot, links]);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const width = useWidth(stageRef, 640);
  const [paths, setPaths] = useState<Array<Link & { d: string }>>([]);

  // Ribbons from the measured items: bottom center of the source to the top
  // center of the target. Measured after layout, so nothing shifts.
  useEffect(() => {
    const stage = stageRef.current;
    if (!stage) return;
    const box = stage.getBoundingClientRect();
    const rectOf = (key: string) => stage.querySelector<HTMLElement>(`[data-k="${key}"]`)?.getBoundingClientRect();
    const next: Array<Link & { d: string }> = [];
    for (const l of links) {
      const a = rectOf(l.from);
      const b = rectOf(l.to);
      if (!a || !b) continue;
      const source: [number, number] = [a.left - box.left + a.width / 2, a.bottom - box.top];
      const target: [number, number] = [b.left - box.left + b.width / 2, b.top - box.top];
      next.push({ ...l, d: link({ source, target }) ?? '' });
    }
    setPaths(next);
  }, [links, width, id]);

  const itemProps = useCallback(
    (key: string) => ({
      'data-k': key,
      'data-hot': chain ? (chain.has(key) ? 'true' : undefined) : undefined,
      'data-dim': chain ? (chain.has(key) ? undefined : 'true') : undefined,
      onPointerEnter: () => setHot(key),
      onPointerLeave: () => setHot(null),
      onFocus: () => setHot(key),
      onBlur: () => setHot(null),
    }),
    [chain],
  );

  const proof = PROOF_TITLE[d.proof.kind];
  const legend: LegendItem[] = [
    { type: 'glyph', glyph: 'terminal', color: 'var(--diagram-role-runtime)', label: 'Program' },
    { type: 'glyph', glyph: 'listChecks', color: 'var(--diagram-role-policy)', label: 'Facts and rules' },
    { type: 'outcome', tone: 'block', label: 'can block' },
    { type: 'outcome', tone: 'alert', label: 'alert only' },
    { type: 'outcome', tone: 'allow', label: 'no finding' },
  ];

  return (
    <EngineFigure
      title="How a tool call becomes facts"
      takeaway="The words of a command are not the decision. DefenseClaw reads what the command does, and only a proven effect can block."
      controls={
        <div className={kit.controlsRow}>
          <Segmented
            label="Command"
            options={DISSECTIONS.map((x) => ({ value: x.id, label: x.label }))}
            value={id}
            onChange={(v) => {
              setHot(null);
              setId(v);
            }}
            wide
          />
        </div>
      }
      legend={legend}
      live={
        <span className={kit.liveOutcome}>
          <b>In action mode</b>
          <span>default</span>
          <Outcome action={d.proof.packs.default} />
          <span>strict</span>
          <Outcome action={d.proof.packs.strict} />
          <span>permissive</span>
          <Outcome action={d.proof.packs.permissive} />
        </span>
      }
      caption={
        <>
          What the engine reads from each command, as a Claude Code Bash call. Field names are those of the{' '}
          <Link href="/docs/guardrail/cel#facts-reference">facts</Link> a CEL rule reads. Hover or focus a word, a fact or a rule to follow its
          chain. In observe mode none of these calls is blocked.
        </>
      }
      text={<FactsOutline d={d} />}
    >
      <div ref={stageRef} className={f.stage}>
        <svg className={f.ribbons} aria-hidden="true" focusable="false">
          {paths.map((p) => {
            const isHot = chain ? chain.has(p.from) && chain.has(p.to) : false;
            return (
              <path
                key={`${p.from}-${p.to}`}
                className={f.ribbon}
                d={p.d}
                data-hot={isHot ? 'true' : undefined}
                data-dim={chain && !isHot ? 'true' : undefined}
              />
            );
          })}
        </svg>

        <Band
          number={1}
          name="Parse"
          hint="A shell parser reads the command. Nothing runs."
          extra={
            <span className={f.parseChip}>
              status <b>{d.parse.status}</b> · {d.parse.dialect}
            </span>
          }
        >
          {d.tokens.map((tok) => (
            <button key={tok.id} type="button" className={cx(f.item, f.token)} data-role={tok.role} {...itemProps(tok.id)}>
              {breakable(tok.text)}
              <span className={f.tokenRole}>{ROLE_WORD[tok.role]}</span>
            </button>
          ))}
        </Band>

        <Band number={2} name="Effects" hint="What the command does, each target known or not.">
          {d.effects.map((e) => (
            <button key={e.id} type="button" className={cx(f.item, f.effect)} data-known={e.known ? 'true' : 'false'} {...itemProps(e.id)}>
              <span>{e.text}</span>
              <span className={f.effectTag}>{e.known ? 'known' : 'unknown'}</span>
            </button>
          ))}
        </Band>

        <Band number={3} name="Facts" hint="Typed facts, joined by command ID.">
          {d.facts.map((fact) => (
            <button key={fact.id} type="button" className={cx(f.item, f.fact)} {...itemProps(fact.id)}>
              <span className={f.factLabel}>{fact.label}</span>
              <dl className={f.factFields}>
                {fact.fields.map(([name, value]) => (
                  <div key={name}>
                    <dt>{name}</dt>
                    <dd>{breakable(value)}</dd>
                  </div>
                ))}
              </dl>
            </button>
          ))}
        </Band>

        <Band number={4} name="Match" hint="A rule's regex or CEL picks a candidate.">
          {d.matches.length > 0 ? (
            d.matches.map((m) => (
              <button key={m.id} type="button" className={cx(f.item, f.match)} {...itemProps(m.id)}>
                <span className={f.matchTop}>
                  <RuleTag id={m.ruleId} family={m.family} />
                  <SeverityTag severity={m.severity} />
                </span>
                <span className={f.matchHow}>{m.how}</span>
              </button>
            ))
          ) : (
            <p className={f.note}>{d.note}</p>
          )}
          {d.matches.length > 0 && d.note ? <p className={f.note}>{d.note}</p> : null}
        </Band>

        <Band number={5} name="Prove" hint="A check in code must accept the same rule on the same effect.">
          <div className={cx(f.item, f.proof)} data-kind={d.proof.kind} {...itemProps('proof')} tabIndex={0} role="group" aria-label={`${proof.text}: ${d.proof.text}`}>
            <span className={f.proofTop}>
              <Outcome action={proof.action} word={proof.word} />
              <span>{proof.text}</span>
            </span>
            <p className={f.proofText}>{d.proof.text}</p>
          </div>
        </Band>
      </div>
    </EngineFigure>
  );
}

// Break long paths and URLs after a slash, dot, comma or underscore
// rather than inside a word.
function breakable(text: string): ReactNode {
  const parts = text.split(/(?<=[/_.,])/);
  if (parts.length < 2) return text;
  return parts.map((part, i) => (
    <Fragment key={i}>
      {i > 0 ? <wbr /> : null}
      {part}
    </Fragment>
  ));
}

function Band({ number, name, hint, extra, children }: { number: number; name: string; hint: string; extra?: ReactNode; children: ReactNode }) {
  return (
    <div className={f.band}>
      <div className={f.bandLabel}>
        <span className={f.bandNumber}>Step {number}</span>
        <span className={f.bandName}>{name}</span>
        <span className={f.bandHint}>{hint}</span>
        {extra}
      </div>
      <div className={f.items}>{children}</div>
    </div>
  );
}

function FactsOutline({ d }: { d: Dissection }) {
  return (
    <>
      <p>
        Command: <code>{d.command}</code>. Parse: {d.parse.status}, {d.parse.dialect}
        {d.parse.issues ? ` (${d.parse.issues.join(', ')})` : ''}.
      </p>
      <ol>
        <li>Words: {d.tokens.map((t) => `${t.text} (${ROLE_WORD[t.role]})`).join(', ')}.</li>
        <li>Effects: {d.effects.map((e) => `${e.text}${e.known ? '' : ' (unknown)'}`).join('; ')}.</li>
        <li>
          Facts:{' '}
          {d.facts.map((fact) => `${fact.label}: ${fact.fields.map(([n, v]) => `${n} ${v}`).join(', ')}`).join('; ')}.
        </li>
        <li>
          Match:{' '}
          {d.matches.length > 0
            ? d.matches.map((m) => `${m.ruleId} (${m.family}, ${m.severity}) ${m.how}`).join('; ')
            : 'no rule.'}
          {d.note ? ` ${d.note}` : ''}
        </li>
        <li>
          Prove: {PROOF_TITLE[d.proof.kind].text}. {d.proof.text} In action mode: default {d.proof.packs.default}, strict{' '}
          {d.proof.packs.strict}, permissive {d.proof.packs.permissive}.
        </li>
      </ol>
    </>
  );
}

export default CommandFacts;
