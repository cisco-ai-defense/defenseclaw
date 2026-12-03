import Link from 'next/link';
import type { ComponentType, SVGProps } from 'react';
import { Activity, Box, Building2, Radar, ScanSearch, ShieldCheck } from 'lucide-react';
import styles from './home.module.css';

// The landing page's map of the main capabilities, placed on the path of a
// tool call: what runs before an agent starts, on every call, after it, and
// across a fleet. A capability is marked Preview when the support matrix
// lists it as preview on every OS it runs on (sandboxes, the macOS app).

interface Capability {
  title: string;
  body: string;
  href: string;
  icon: ComponentType<SVGProps<SVGSVGElement>>;
  /** What it covers, as short chips at the foot of the tile. */
  tags: string[];
  preview?: boolean;
}

interface Stage {
  id: string;
  label: string;
  items: Capability[];
}

const STAGES: Stage[] = [
  {
    id: 'before',
    label: 'Before an agent runs',
    items: [
      {
        title: 'AI discovery',
        body: 'Find the agents, local models, MCP servers and skills on a machine, and see which ones ran.',
        href: '/docs/ai-discovery',
        icon: Radar,
        tags: ['Agents', 'Local models', 'MCP servers', 'Skills'],
      },
      {
        title: 'Skill and MCP scanning',
        body: 'Check skills, MCP servers and plugins before an agent can load them.',
        href: '/docs/scanning',
        icon: ScanSearch,
        tags: ['Skills', 'MCP servers', 'Plugins'],
      },
    ],
  },
  {
    id: 'during',
    label: 'On every tool call',
    items: [
      {
        title: 'Guardrail',
        body: 'Rules first, then an optional decision model and LLM judge. Start in observe, switch to action and block risky calls before they run.',
        href: '/docs/guardrail',
        icon: ShieldCheck,
        tags: ['Rules', 'Decision model', 'LLM judge'],
      },
      {
        title: 'OpenShell sandboxes',
        body: 'Run a coding agent in an NVIDIA OpenShell sandbox on Linux or an Apple-silicon Mac, with every tool call judged.',
        href: '/docs/sandboxes',
        icon: Box,
        tags: ['Linux', 'Apple-silicon macOS'],
        preview: true,
      },
    ],
  },
  {
    id: 'after',
    label: 'After the call',
    items: [
      {
        title: 'Observability and audit',
        body: 'Send every decision over OTLP to Grafana, to Splunk HEC or to a webhook, and keep a local audit log. Galileo export is Preview.',
        href: '/docs/observability',
        icon: Activity,
        tags: ['OTLP', 'Grafana', 'Splunk', 'Webhooks', 'Audit log'],
      },
    ],
  },
  {
    id: 'fleet',
    label: 'Across a fleet',
    items: [
      {
        title: 'Enterprise managed mode',
        body: 'Admin-owned services and policy, hooks at machine level, rolled out with Intune. The Jamf, Iru (formerly Kandji), Workspace ONE, ConfigMgr and Linux recipes are Preview.',
        href: '/docs/enterprise',
        icon: Building2,
        tags: ['Intune', 'Machine policy', 'Other MDMs: Preview'],
      },
    ],
  },
];

const ALSO = [
  { text: 'Human approval', href: '/docs/guardrail/human-approval' },
  { text: 'Policy creator', href: '/docs/guardrail/creator' },
  { text: 'Terminal UI', href: '/docs/tui' },
  { text: 'macOS menu-bar app', href: '/docs/macos-app', preview: true },
];

export function FeatureMap() {
  return (
    <div className={styles.map}>
      <ol className={styles.mapStages}>
        {STAGES.map((stage, index) => (
          <li key={stage.id} className={styles.mapStage} data-stage={stage.id}>
            <p className={styles.mapStageLabel}>
              <span className={styles.mapStep} aria-hidden>{index + 1}</span>
              {stage.label}
            </p>
            <ul className={styles.mapItems}>
              {stage.items.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.title}>
                    <Link href={item.href} className={styles.mapItem}>
                      <Icon aria-hidden className={styles.mapIcon} />
                      <strong className={styles.mapTitle}>
                        {item.title}
                        {item.preview ? <span className={styles.preview}>Preview</span> : null}
                      </strong>
                      <span className={styles.mapBody}>{item.body}</span>
                      <span className={styles.mapTags}>
                        {item.tags.map((tag) => (
                          <span key={tag}>{tag}</span>
                        ))}
                      </span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </li>
        ))}
      </ol>
      <p className={styles.mapAlso}>
        <span>Also:</span>
        {ALSO.map((link) => (
          <Link key={link.href} href={link.href} className={styles.textLink}>
            {link.text}
            {link.preview ? <span className={styles.preview}>Preview</span> : null}
          </Link>
        ))}
      </p>
    </div>
  );
}
