import { Blueprint, type BpLayout } from '../blueprint';

// The three parts of DefenseClaw and the one config file, for
// get-started/what-is-defenseclaw: the CLI (cli/defenseclaw) writes
// ~/.defenseclaw/config.yaml and starts the gateway (cmd/defenseclaw,
// internal/gateway); a connector per agent sends prompts and tool calls to
// the gateway on loopback; the gateway records to the local audit database
// and exports to the destinations you set.

const C = [24, 306, 588];
const W = 228;
const R1 = 40;
const R2 = 152;
const R3 = 288;

function layout(): BpLayout {
  return {
    width: 840,
    height: 370,
    loop: 7,
    nodes: [
      {
        id: 'you',
        x: C[0],
        y: R1,
        w: W,
        h: 58,
        kind: 'operator',
        title: 'You',
        detail: 'set it up and review it',
      },
      {
        id: 'cli',
        x: C[1],
        y: R1,
        w: W,
        h: 58,
        kind: 'operator',
        icon: 'terminal',
        title: 'defenseclaw CLI and TUI',
        detail: 'set up, show what happened',
        note: 'The CLI sets everything up and shows you what happened; defenseclaw tui is its terminal UI.',
      },
      {
        id: 'config',
        x: C[2],
        y: R1,
        w: W,
        h: 58,
        kind: 'datastore',
        icon: 'fileCog',
        title: 'config.yaml',
        detail: 'every decision you make',
        note: 'One file, ~/.defenseclaw/config.yaml. The running gateway applies policy changes without a restart; a few startup settings, such as the listener and storage, wait for one.',
      },
      {
        id: 'agent',
        x: C[0],
        y: R2,
        w: W,
        h: 74,
        kind: 'agent',
        title: 'Your AI agent',
        detail: 'Claude Code, Codex,\nCopilot CLI, ...',
      },
      {
        id: 'connector',
        x: C[1],
        y: R2,
        w: W,
        h: 74,
        kind: 'connector',
        title: 'Connector',
        detail: 'hooks or a plugin, or a\nguardrail proxy for models',
        note: "One per agent: the hooks or plugin that send the agent's prompts and tool calls to the gateway. Some connectors send model traffic through the gateway's guardrail proxy instead.",
      },
      {
        id: 'gateway',
        x: C[2],
        y: R2,
        w: W,
        h: 74,
        kind: 'gateway',
        title: 'defenseclaw-gateway',
        detail: 'decides and records\non loopback, port 18970',
        note: 'A background process that answers allow, alert, ask or block, and records every decision. It listens on loopback only, port 18970 by default.',
      },
      {
        id: 'audit',
        x: C[1],
        y: R3,
        w: W,
        h: 58,
        kind: 'datastore',
        title: 'Audit log',
        detail: 'a local SQLite database',
      },
      {
        id: 'sinks',
        x: C[2],
        y: R3,
        w: W,
        h: 58,
        kind: 'external',
        title: 'Your destinations',
        detail: 'OTLP, Splunk, webhooks',
        note: 'Each destination gets its own redacted copy of the records it selects.',
      },
    ],
    edges: [
      { from: 'you', to: 'cli', points: [[C[0] + W, 69], [C[1], 69]], label: 'runs', labelAt: [279, 69] },
      { from: 'cli', to: 'config', points: [[C[1] + W, 69], [C[2], 69]], label: 'writes', labelAt: [561, 69] },
      { from: 'config', to: 'gateway', points: [[702, R1 + 58], [702, R2]], label: 'read by', labelAt: [702, 125] },
      { from: 'cli', to: 'gateway', points: [[420, R1 + 58], [420, 125], [640, 125], [640, R2]], label: 'starts', labelAt: [530, 125], style: 'dotted' },
      { from: 'agent', to: 'connector', points: [[C[0] + W, 189], [C[1], 189]], label: 'runs', labelAt: [279, 189] },
      { from: 'connector', to: 'gateway', points: [[C[1] + W, 189], [C[2], 189]], label: 'asks', labelAt: [561, 189], style: 'live' },
      { from: 'gateway', to: 'audit', points: [[640, R2 + 74], [640, 257], [420, 257], [420, R3]], label: 'records', labelAt: [530, 257] },
      { from: 'gateway', to: 'sinks', points: [[760, R2 + 74], [760, R3]], label: 'exports', labelAt: [760, 257], style: 'dashed' },
    ],
    packets: [
      { route: [[C[0] + W, 189], [C[1], 189]], start: 0.3 },
      { route: [[C[1] + W, 189], [C[2], 189]], start: 0.7 },
      { route: [[640, R2 + 74], [640, 257], [420, 257], [420, R3]], start: 1.6, tone: 'evidence' },
      { route: [[760, R2 + 74], [760, R3]], start: 1.6, tone: 'evidence' },
    ],
  };
}

export function SystemMap({ caption }: { caption?: string }) {
  return (
    <Blueprint
      id="systemmap"
      title="Where DefenseClaw sits"
      caption={
        caption ??
        'You run the CLI, which writes config.yaml and starts the gateway. The agent reaches the gateway through its connector. The gateway answers allow or block, writes the audit log and exports to your destinations.'
      }
      wide={layout()}
    />
  );
}
