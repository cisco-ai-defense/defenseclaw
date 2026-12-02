import Link from 'next/link';
import {
  CASCADE_BUILD,
  CASCADE_DATA,
  CASCADE_SETUPS,
  OTHER_TOOLS,
  benchmarkHref,
  setupById,
} from '@/data/benchmarks';
import { LEFT_OFF, ZONE_X, ZONE_Y } from './quadrant-data';
import { QuadrantFigure } from './quadrant-figure';
import styles from './benchmarks.module.css';

function Numbers() {
  return (
    <details className={styles.numbers}>
      <summary>Show the numbers</summary>
      <div className={styles.numbersBody}>
        <table>
          <caption className="sr-only">DefenseClaw setups, pooled result</caption>
          <thead>
            <tr>
              <th scope="col">DefenseClaw setup</th>
              <th scope="col">F1 [95% interval]</th>
              <th scope="col">Precision</th>
              <th scope="col">Recall</th>
              <th scope="col">Benign calls alerted</th>
            </tr>
          </thead>
          <tbody>
            {CASCADE_SETUPS.map((s) => (
              <tr key={s.id}>
                <th scope="row">{s.setup}</th>
                <td>{s.f1} [{s.f1Low}, {s.f1High}]</td>
                <td>{s.precision}</td>
                <td>{s.recall}</td>
                <td>{s.benignAlerted}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <table style={{ marginTop: '1rem' }}>
          <caption className="sr-only">Other tools, best setting</caption>
          <thead>
            <tr>
              <th scope="col">Other tool</th>
              <th scope="col">Sets covered</th>
              <th scope="col">F1</th>
              <th scope="col">Benign calls alerted</th>
              <th scope="col">DefenseClaw (d) F1, same sets</th>
            </tr>
          </thead>
          <tbody>
            {OTHER_TOOLS.map((t) => (
              <tr key={t.id}>
                <th scope="row">{t.tool}</th>
                <td>{t.setsCovered}</td>
                <td>{t.f1}</td>
                <td>{t.benignAlerted}</td>
                <td>{t.defenseClawF1}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}

function Legend() {
  return (
    <ul className={styles.legend}>
      <li>
        <span className={`${styles.key} ${styles.keyDot}`} aria-hidden />
        DefenseClaw setup
      </li>
      <li>
        <span className={`${styles.key} ${styles.keyRing} ${styles.ringOther}`} aria-hidden />
        Other tool, best setting
      </li>
      <li>
        <span className={`${styles.key} ${styles.keyWhisker}`} aria-hidden />
        95% interval (F1)
      </li>
      <li>
        <span className={`${styles.key} ${styles.keyArrow}`} aria-hidden />
        Adding the decision model, then the judge
      </li>
      <li>
        <span className={`${styles.key} ${styles.keyZone}`} aria-hidden />
        Score of {ZONE_Y} or more with {ZONE_X}% or fewer benign calls alerted
      </li>
    </ul>
  );
}

/**
 * Detection quality against the benign-alert rate: DefenseClaw's cascade
 * setups next to the other guardrails scored on the same thirteen sets.
 * `full` (benchmarks page) has the F1 / recall / precision toggle;
 * `teaser` (landing page, comparison page) shows F1 only.
 */
export function BenchmarkQuadrant({ variant = 'full', id }: { variant?: 'full' | 'teaser'; id?: string }) {
  const rules = setupById('a');
  const cascade = setupById('d');
  const decision = setupById('c');
  const best = OTHER_TOOLS.find((t) => t.id === 'llamafirewall');
  const figureId = id ?? (variant === 'teaser' ? 'bench-quadrant-teaser' : 'bench-quadrant');
  const summary =
    `Scatter of F1 against the share of benign calls alerted. DefenseClaw's full cascade (d) has F1 ${cascade.f1} ` +
    `with ${cascade.benignAlerted} of benign calls alerted; the rules alone (a) have F1 ${rules.f1} with ` +
    `${rules.benignAlerted}; the rules with the decision model (c) have F1 ${decision.f1} with ${decision.benignAlerted}. ` +
    `The next best other tool, ${best?.short ?? 'LlamaFirewall'}, has F1 ${best?.f1 ?? ''} with ${best?.benignAlerted ?? ''}.`;

  return (
    <QuadrantFigure
      id={figureId}
      variant={variant}
      title="Detection quality against benign alerts"
      sub={
        <>
          Pooled over {CASCADE_DATA.sets} third-party tool-call sets ({CASCADE_DATA.attackCases} attacks,{' '}
          {CASCADE_DATA.benignCases} benign calls), alert level, DefenseClaw {CASCADE_BUILD}. Up and to the left is
          better.
        </>
      }
      summary={summary}
      legend={<Legend />}
      caption={
        variant === 'teaser' ? (
          <>
            The full cascade (d) has the highest F1, {cascade.f1}, with {cascade.benignAlerted} of benign calls alerted;
            the rules alone (a) alert on {rules.benignAlerted}. {LEFT_OFF.map((t) => t.short).join(' and ')} were scored
            on fewer sets, so they are on the benchmarks page, not here. The DefenseClaw project ran these benchmarks on
            its own product. <Link href={benchmarkHref('pooled')}>See the method and every number</Link>
          </>
        ) : (
        <>
          The full cascade (d) has the highest F1, {cascade.f1}, with {cascade.benignAlerted} of benign calls alerted. The
          rules alone alert on {rules.benignAlerted} and catch about a fifth of the attacks; the decision model on its own
          (c) lifts recall but alerts on {decision.benignAlerted}, and the judge brings that back down. Setup (e), the
          8-second test wait, lands on (d). {LEFT_OFF.map((t) => t.short).join(' and ')} were scored on fewer sets, so they
          are in the head-to-head chart, not here. The DefenseClaw project ran these benchmarks on its own product.{' '}
          <Link href={benchmarkHref('pooled')}>Pooled result table</Link>
        </>
        )
      }
      numbers={<Numbers />}
    />
  );
}
