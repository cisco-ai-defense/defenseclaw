import Link from 'next/link';
import {
  CASCADE_BUILD,
  CASCADE_DATA,
  benchmarkHref,
  fullCoverageWins,
  setupById,
} from '@/data/benchmarks';
import styles from './benchmarks.module.css';

interface Stat {
  value: string;
  /** A small unit before the value (USD) or after it (ms). */
  prefix?: string;
  unit?: string;
  label: string;
  detail: string;
  href: string;
}

function docsStats(): Stat[] {
  const rules = setupById('a');
  const cascade = setupById('d');
  return [
    {
      value: cascade.f1,
      label: 'F1, full cascade (d)',
      detail: `95% interval ${cascade.f1Low} to ${cascade.f1High}`,
      href: benchmarkHref('pooled'),
    },
    {
      value: cascade.benignAlerted,
      label: 'of benign calls alerted, full cascade',
      detail: `${rules.benignAlerted} with the rules alone`,
      href: benchmarkHref('pooled'),
    },
    {
      value: rules.precision,
      label: 'precision of the rules alone',
      detail: 'what a new install runs; no model is called',
      href: benchmarkHref('pooled'),
    },
    {
      value: rules.p50Ms,
      unit: 'ms',
      label: 'p50 hook time, rules alone',
      detail: `${cascade.p50Ms} ms with the full cascade`,
      href: benchmarkHref('timeAndCost'),
    },
    {
      value: cascade.usdPer1k,
      prefix: 'USD',
      label: 'per 1,000 calls, full cascade',
      detail: `USD ${rules.usdPer1k} with the rules alone`,
      href: benchmarkHref('timeAndCost'),
    },
  ];
}

function homeStats(): Stat[] {
  const rules = setupById('a');
  const cascade = setupById('d');
  const { wins, total } = fullCoverageWins();
  // Each stat names its setup, and the detail line gives the other setup's
  // figure, so the rules-only speed is never read as the cascade's.
  return [
    {
      value: cascade.f1,
      label: 'F1, full cascade',
      detail: `95% interval ${cascade.f1Low} to ${cascade.f1High}`,
      href: benchmarkHref('pooled'),
    },
    {
      value: cascade.benignAlerted,
      label: 'of benign calls alerted, full cascade',
      detail: `${rules.benignAlerted} with the rules alone`,
      href: benchmarkHref('pooled'),
    },
    {
      value: rules.p50Ms,
      unit: 'ms',
      label: 'p50 hook time, rules alone',
      detail: `${cascade.p50Ms} ms with the full cascade`,
      href: benchmarkHref('timeAndCost'),
    },
    {
      value: `${wins} of ${total}`,
      label: `tools scored on all ${CASCADE_DATA.sets} sets with a lower F1`,
      detail: 'than the full cascade; tools scored on fewer sets are on the benchmarks page',
      href: benchmarkHref('otherTools'),
    },
  ];
}

/**
 * Headline benchmark numbers, each linking to the section of the benchmarks
 * page that published it. `docs` sits on the benchmarks page itself; `home`
 * is the landing page's proof strip (four numbers, no run dates).
 */
export function BenchmarkStats({ variant = 'docs', className }: { variant?: 'docs' | 'home'; className?: string }) {
  const stats = variant === 'home' ? homeStats() : docsStats();
  return (
    <section
      className={className ? `${styles.stats} ${className}` : styles.stats}
      aria-label="Benchmark headline numbers"
      data-variant={variant}
    >
      <ul className={styles.statList}>
        {stats.map((stat) => (
          <li key={stat.label}>
            <Link href={stat.href} className={styles.stat}>
              <span className={styles.statValue}>
                {stat.prefix ? <small className={styles.statPrefix}>{stat.prefix}</small> : null}
                {stat.value}
                {stat.unit ? <small>{stat.unit}</small> : null}
              </span>
              <span className={styles.statLabel}>{stat.label}</span>
              <span className={styles.statDetail}>{stat.detail}</span>
            </Link>
          </li>
        ))}
      </ul>
      <p className={styles.statFoot}>
        DefenseClaw {CASCADE_BUILD}, pooled over {CASCADE_DATA.sets} third-party tool-call sets:{' '}
        {CASCADE_DATA.attackCases} attacks and {CASCADE_DATA.benignCases} benign calls, alert level.{' '}
        <Link href={benchmarkHref('cascade')}>How it was measured</Link>
      </p>
    </section>
  );
}
