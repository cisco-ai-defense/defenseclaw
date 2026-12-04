import Link from 'next/link';
import { ArrowRight, Building2 } from 'lucide-react';
import { SoftwareApplicationSchema } from '@/components/structured-data';
import { DefenseClawDemo } from '@/components/feature-demo';
import { FirstBlockRunbook } from '@/components/install/first-block-runbook';
import { ConnectorBrand } from '@/components/connector-brand';
import { BenchmarkQuadrant, BenchmarkStats } from '@/components/benchmarks';
import { ConnectorLegend, ConnectorMatrix, connectorSummary } from '@/components/home/connector-matrix';
import { EnterpriseBand } from '@/components/home/enterprise-band';
import { AgentCallFlow } from '@/components/diagram/architecture/agent-call';
import { FeatureMap } from '@/components/home/feature-map';
import { AGENT_COUNT, HOME_TILES, agentSummary } from '@/components/home/home-data';
import { BENCHMARK_PAGE, CASCADE_DATA, benchmarkHref } from '@/data/benchmarks';
import styles from '@/components/home/home.module.css';

const STORIES = [
  { href: '/docs/stories/observe-claude-code', title: 'Stop Claude Code from running a destructive command', body: 'Prove the action never reaches the disk.' },
  { href: '/docs/stories/prompt-injection-codex', title: 'Catch a prompt injection on Codex', body: 'Combine deterministic rules with an optional judge.' },
  { href: '/docs/guardrail/human-approval', title: 'Approve risky tool calls before they fire', body: 'Pause HIGH findings and return the operator’s decision.' },
  { href: '/docs/observability/local-observability', title: 'Run observability on your own computer', body: 'Follow one event through metrics, logs, traces, and audit.' },
];

export default function HomePage() {
  const { everywhere, total } = connectorSummary();
  return (
    <div className="editorial-home flex flex-1 flex-col">
      <SoftwareApplicationSchema />

      <section className={styles.hero} aria-labelledby="hero-heading">
        <div className={`editorial-shell ${styles.heroGrid}`}>
          <div className={styles.heroCopy}>
            <Link className={styles.enterpriseHook} href="/docs/enterprise/get-started">
              <Building2 aria-hidden />
              <span>
                <strong>Enterprise?</strong>{' '}
                <span className={styles.enterpriseHookText}>Roll out with Intune. Recipes for other MDMs are Preview</span>
              </span>
            </Link>
            <h1 id="hero-heading" className={styles.heroTitle}>Guardrails for every AI coding agent.</h1>
            <p className={styles.heroLede}>
              Open source from Cisco AI Defense. Scan skills and MCP servers, block risky tool calls and keep an
              audit trail for {agentSummary()}, on macOS, Linux and Windows.
            </p>
            <ul className={styles.heroAgents} aria-label="Supported agents">
              {HOME_TILES.map((tile) => (
                <li key={tile.id}>
                  <Link href={`/docs/connectors/${tile.id}`} title={tile.label}>
                    <ConnectorBrand id={tile.id} size="sm" />
                    <span className={styles.srOnly}>{tile.label}</span>
                  </Link>
                </li>
              ))}
            </ul>
            <FirstBlockRunbook className={styles.heroRunbook} />
            <p className={styles.heroAfter}>
              OS requirements, the macOS menu-bar app and the one-step install-and-setup command are in the{' '}
              <Link href="/docs/get-started/quickstart#install">Quickstart</Link>.
            </p>
          </div>
          <div className={styles.heroDemo}>
            <DefenseClawDemo scenario="first-block-trace" />
          </div>
        </div>
      </section>

      <section className={styles.section} id="how-it-works" aria-labelledby="how-heading">
        <div className="editorial-shell">
          <SectionIntro title="What happens to one agent call" id="how-heading">
            Every prompt and tool call stops at DefenseClaw on your computer before it runs. Rules decide
            first, an optional LLM judge reviews what they leave open, and every answer is recorded. Each step in
            detail: <Link className={styles.textLink} href="/docs/guardrail">How the guardrail works</Link>.
          </SectionIntro>
          <div className={styles.howScene}>
            <AgentCallFlow />
          </div>
        </div>
      </section>

      <section className={styles.proof} aria-labelledby="proof-heading">
        <div className={`editorial-shell ${styles.proofGrid}`}>
          <div className={styles.proofIntro}>
            <h2 id="proof-heading">Measured on real data</h2>
            <p>
              Rules first, then an optional decision model and LLM judge. Each number links to the section that
              published it, with the method and the commands to rerun it.
            </p>
            <Link className={styles.textLink} href={BENCHMARK_PAGE}>
              Guardrail benchmarks <ArrowRight aria-hidden className={styles.inlineArrow} />
            </Link>
          </div>
          <BenchmarkStats variant="home" />
        </div>
      </section>

      <section className={styles.section} id="agents" aria-labelledby="agents-heading">
        <div className="editorial-shell">
          <SectionIntro title={`${AGENT_COUNT} agents, one policy`} id="agents-heading">
            Each agent gets the strongest control it exposes: native hooks or a plugin. OpenClaw and ZeptoClaw
            send model calls through the guardrail proxy; see <Link className={styles.textLink} href="/docs/connectors">Connectors</Link>.{' '}
            {everywhere} of the {total} are supported on all three operating systems.
          </SectionIntro>
          <ConnectorMatrix />
          <div className={styles.agentsFoot}>
            <ConnectorLegend />
            <div className={styles.footLinks}>
              <Link className={styles.textLink} href="/docs/support-matrix">Support matrix, including enterprise</Link>
              <Link className={styles.textLink} href="/docs/connectors/capability-matrix">What each connector can block</Link>
            </div>
          </div>
        </div>
      </section>

      <section className={styles.section} aria-labelledby="features-heading">
        <div className="editorial-shell">
          <SectionIntro title="Before, during and after every tool call" id="features-heading">
            Discovery, admission checks, runtime decisions and the evidence trail share one policy and one audit log.
          </SectionIntro>
          <FeatureMap />
        </div>
      </section>

      <section className={`${styles.band} dark`} aria-labelledby="compare-heading">
        <div className={`editorial-shell ${styles.bandGrid}`}>
          <div className={styles.bandCopy}>
            <h2 id="compare-heading">How the cascade compares</h2>
            <p>
              F1 against the share of benign calls that raised an alert, pooled over the same{' '}
              {CASCADE_DATA.sets} public tool-call sets for every tool shown. Up and to the left is better.
            </p>
            <p>
              The rules alone are the most precise layer. The decision model and the LLM judge add the coverage that
              needs the context of the request.
            </p>
            <div className={styles.bandLinks}>
              <Link className="editorial-button editorial-button-primary" href={benchmarkHref('cascade')}>
                Benchmarks and method
              </Link>
              <Link className="editorial-button" href="/docs/guardrail/compare">
                Compare guardrails
              </Link>
            </div>
          </div>
          <BenchmarkQuadrant variant="teaser" />
        </div>
      </section>

      <EnterpriseBand />

      <section className={styles.section} aria-labelledby="stories-heading">
        <div className={`editorial-shell ${styles.storiesGrid}`}>
          <SectionIntro title="See the decision in context" id="stories-heading" stacked>
            Walkthroughs that connect configuration to the interception point, the outcome and the audit evidence.
          </SectionIntro>
          <ul className={styles.stories}>
            {STORIES.map((story) => (
              <li key={story.href}>
                <Link href={story.href}>
                  <strong>{story.title}</strong>
                  <span>{story.body}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className={styles.closing} aria-labelledby="closing-heading">
        <div className={`editorial-shell ${styles.closingGrid}`}>
          <div>
            <h2 id="closing-heading">Put a guardrail around your first agent.</h2>
            <p>No LLM key is required for deterministic runtime rules or static scanner checks.</p>
          </div>
          <div className="editorial-actions">
            <Link className="editorial-button editorial-button-primary" href="/docs/get-started/quickstart">
              Open the Quickstart
            </Link>
            <Link className="editorial-button" href="/docs">Read the docs</Link>
          </div>
        </div>
      </section>
    </div>
  );
}

function SectionIntro({ title, id, stacked, children }: { title: string; id: string; stacked?: boolean; children: React.ReactNode }) {
  return (
    <div className={stacked ? `${styles.intro} ${styles.introStacked}` : styles.intro}>
      <h2 id={id}>{title}</h2>
      <p>{children}</p>
    </div>
  );
}
