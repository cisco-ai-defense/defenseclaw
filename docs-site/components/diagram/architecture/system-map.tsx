import { Scene, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep } from '../../scene/scene';

// The parts of DefenseClaw and one tool call through them, for
// get-started/what-is-defenseclaw. Sources: the CLI (cli/defenseclaw)
// writes ~/.defenseclaw/config.yaml and starts the gateway
// (cmd/defenseclaw, internal/gateway); the gateway's API listens on
// loopback, port 18970 by default (internal/config/defaults.go); a
// connector per agent sends its tool calls there (/api/v1/inspect/tool);
// the gateway records every decision in the local audit database
// (audit.db, SQLite) and exports redacted copies to the destinations you
// set. The call and the rule are the guardrail page's own example
// (components/engine/trace-model.ts: cat ~/.ssh/id_rsa, PATH-SSH-KEY,
// CRITICAL); the block holds in action mode, and the story says so.

const LOOP = 13;

const STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'The agent asks',
    detail: 'Claude Code wants to run Bash: cat ~/.ssh/id_rsa. Its connector, a hook, catches the call before it runs.',
    frame: 0.9,
  },
  {
    at: 1.2,
    title: 'The connector asks the gateway',
    detail: 'The hook sends the call to the gateway on loopback, port 18970, and waits for the answer.',
    frame: 1.75,
  },
  {
    at: 2.4,
    title: 'The gateway decides',
    detail: 'The rule PATH-SSH-KEY finds a CRITICAL read of a private key. In action mode the answer is block; observe mode records the finding and lets the call run.',
    frame: 3.6,
  },
  {
    at: 4.6,
    title: 'Every decision is recorded',
    detail: 'The gateway writes the decision to the audit log, a local SQLite database, and sends redacted copies to the destinations you set.',
    frame: 5.5,
  },
  {
    at: 7.2,
    title: 'A safe call runs',
    detail: 'ls -la only lists a folder. The gateway answers allow, and records that too.',
    frame: 9.9,
  },
];

const NOTES = {
  you: 'You install and set up DefenseClaw, then read what it decided.',
  cli: 'The defenseclaw command sets everything up and shows you what happened; defenseclaw tui is its terminal UI.',
  config:
    'One file, ~/.defenseclaw/config.yaml. The running gateway applies policy changes without a restart; a few startup settings, such as the listener and storage, wait for one.',
  agent: 'The coding agent you already use. DefenseClaw does not change how you work with it.',
  connector:
    "One per agent: the hooks or plugin that send the agent's prompts and tool calls to the gateway. Some connectors send model traffic through the gateway's guardrail proxy instead.",
  gateway:
    'A background process that answers allow, alert, ask or block, and records every decision. It listens on loopback only, port 18970 by default.',
  audit: 'Every decision, on this computer: a local SQLite database that the CLI, the terminal UI and the alerts commands read.',
  sinks: 'Each destination gets its own redacted copy of the records it selects.',
};

// Packets and pulses, shared by both compositions. Times are seconds into
// the loop; the step list above narrates them.
function story(p: { callAt: [number, number]; sinks: string[] }): { packets: ScenePacket[]; pulses: ScenePulse[] } {
  const packets: ScenePacket[] = [
    // 1-3: a call that reads a private key.
    { at: p.callAt, start: 0.15, dur: 3.9, kind: 'chip', tone: 'agent', mono: true, text: 'Bash  cat ~/.ssh/id_rsa', rest: p.callAt },
    { path: 'a2c', start: 0.5, dur: 0.7, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'c2g', start: 1.2, dur: 1.0, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'c2g', reverse: true, start: 2.9, dur: 0.9, kind: 'token', tone: 'block', hold: 0, rest: undefined },
    { at: p.callAt, start: 4.1, dur: 2.7, kind: 'verdict', tone: 'block', text: 'block  PATH-SSH-KEY' },
    // 4: the record and its copies.
    { path: 'records', start: 4.7, dur: 1.0, kind: 'dot', tone: 'datastore', hold: 0 },
    ...p.sinks.map((id, i) => ({ path: id, start: 5.0 + i * 0.12, dur: 1.15, kind: 'dot' as const, tone: 'datastore' as const, hold: 0 })),
    // 5: a call that only lists a folder.
    { at: p.callAt, start: 7.3, dur: 2.4, kind: 'chip', tone: 'agent', mono: true, text: 'Bash  ls -la' },
    { path: 'a2c', start: 7.6, dur: 0.7, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'c2g', start: 8.3, dur: 1.0, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'c2g', reverse: true, start: 9.5, dur: 0.9, kind: 'token', tone: 'allow', hold: 0 },
    { at: p.callAt, start: 10.7, dur: 1.8, kind: 'verdict', tone: 'allow', text: 'allow' },
    { path: 'records', start: 9.7, dur: 1.0, kind: 'dot', tone: 'datastore', hold: 0 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'connector', at: 1.2 },
    { node: 'gateway', at: 2.2, tone: 'block' },
    { node: 'connector', at: 3.8, tone: 'block' },
    { node: 'agent', at: 4.2, tone: 'block' },
    { node: 'audit', at: 5.7 },
    ...p.sinks.map((id, i) => ({ node: id.replace('x-', ''), at: 6.15 + i * 0.12 })),
    { node: 'connector', at: 8.3 },
    { node: 'gateway', at: 9.3, tone: 'allow' as const },
    { node: 'connector', at: 10.4, tone: 'allow' as const },
    { node: 'agent', at: 10.8, tone: 'allow' as const },
    { node: 'audit', at: 10.7 },
  ];
  return { packets, pulses };
}

function wide(): SceneLayout {
  const { packets, pulses } = story({ callAt: [276, 204], sinks: ['x-otlp', 'x-splunk', 'x-webhook'] });
  // The block's still state: the call, and the answer on its way back.
  packets[3] = { ...packets[3], rest: [416, 250] };
  packets[5] = { ...packets[5], rest: [366, 326] };
  return {
    width: 840,
    height: 462,
    regions: [
      { id: 'computer', x: 128, y: 24, w: 524, h: 420, label: 'Your computer', glyph: 'laptop' },
      { id: 'loopback', kind: 'boundary', tone: 'accent', x: 384, y: 184, w: 192, h: 170, r: 46, label: 'loopback, port 18970', labelAt: 'bottom' },
      { id: 'beyond', kind: 'beyond', x: 694, y: 152, w: 142, h: 200, r: 18, label: 'Your destinations', labelAt: 'top' },
    ],
    nodes: [
      { id: 'you', x: 60, y: 78, role: 'operator', form: 'person', size: 36, title: 'You', detail: 'set it up, review it', note: NOTES.you },
      { id: 'cli', x: 196, y: 78, role: 'operator', glyph: 'terminal', labelAt: 'right', title: 'CLI and TUI', detail: 'set up, see what happened', note: NOTES.cli },
      { id: 'config', x: 522, y: 78, role: 'policy', form: 'file', labelAt: 'right', mono: true, title: 'config.yaml', detail: '~/.defenseclaw', note: NOTES.config },
      { id: 'agent', x: 204, y: 250, role: 'agent', size: 40, title: 'Your AI agent', detail: 'Claude Code, Codex, …', note: NOTES.agent },
      { id: 'connector', x: 330, y: 250, role: 'connector', size: 32, title: 'Connector', detail: 'hooks or a plugin', note: NOTES.connector },
      { id: 'gateway', x: 480, y: 250, role: 'gateway', form: 'hub', size: 60, title: 'defenseclaw-gateway', detail: 'decides and records', note: NOTES.gateway },
      { id: 'audit', x: 262, y: 396, role: 'datastore', form: 'store', labelAt: 'right', title: 'Audit log', detail: 'a local SQLite database', note: NOTES.audit },
      { id: 'otlp', x: 732, y: 204, role: 'external', form: 'endpoint', glyph: 'activity', labelAt: 'right', title: 'OTLP', note: NOTES.sinks },
      { id: 'splunk', x: 732, y: 252, role: 'external', form: 'endpoint', glyph: 'server', labelAt: 'right', title: 'Splunk', note: NOTES.sinks },
      { id: 'webhook', x: 732, y: 300, role: 'external', form: 'endpoint', glyph: 'webhook', labelAt: 'right', title: 'Webhooks', note: NOTES.sinks },
    ],
    paths: [
      { id: 'runs', from: 'you', to: 'cli', points: [[80, 78], [176, 78]], label: 'runs', labelAt: [104, 68] },
      { id: 'writes', from: 'cli', to: 'config', points: [[384, 78], [503, 78]], label: 'writes', labelAt: [444, 68] },
      { id: 'starts', from: 'cli', to: 'gateway', style: 'setup', curve: 'natural', points: [[212, 98], [330, 142], [452, 226]], label: 'starts', labelAt: [372, 150], labelAnchor: 'start' },
      { id: 'readby', from: 'config', to: 'gateway', style: 'setup', curve: 'bumpY', points: [[522, 102], [506, 220]], label: 'read by', labelAt: [522, 160], labelAnchor: 'start' },
      { id: 'a2c', from: 'agent', to: 'connector', style: 'live', points: [[226, 250], [312, 250]], label: 'runs', labelAt: [268, 241] },
      { id: 'c2g', from: 'connector', to: 'gateway', style: 'live', points: [[348, 250], [439, 250]], label: 'asks', labelAt: [380, 241] },
      { id: 'records', from: 'gateway', to: 'audit', curve: 'natural', points: [[446, 268], [392, 306], [282, 374]], label: 'records', labelAt: [344, 366] },
      { id: 'x-otlp', from: 'gateway', to: 'otlp', style: 'reply', curve: 'bumpX', points: [[521, 250], [715, 204]] },
      { id: 'x-splunk', from: 'gateway', to: 'splunk', style: 'reply', curve: 'bumpX', points: [[521, 250], [715, 252]], label: 'exports', labelAt: [640, 198] },
      { id: 'x-webhook', from: 'gateway', to: 'webhook', style: 'reply', curve: 'bumpX', points: [[521, 250], [715, 300]] },
    ],
    packets,
    pulses,
    order: ['you', 'cli', 'config', 'agent', 'connector', 'gateway', 'audit', 'otlp', 'splunk', 'webhook'],
  };
}

function narrow(): SceneLayout {
  const { packets, pulses } = story({ callAt: [196, 380], sinks: ['x-sinks'] });
  packets[3] = { ...packets[3], rest: [104, 500] };
  packets[5] = { ...packets[5], rest: [74, 640] };
  return {
    width: 350,
    height: 896,
    regions: [
      { id: 'computer', x: 6, y: 84, w: 338, h: 712, label: 'Your computer', glyph: 'laptop', labelAt: 'top' },
      { id: 'loopback', kind: 'boundary', tone: 'accent', x: 82, y: 504, w: 186, h: 158, r: 46, label: 'loopback, port 18970', labelAt: 'bottom' },
    ],
    nodes: [
      { id: 'you', x: 34, y: 36, role: 'operator', form: 'person', size: 32, labelAt: 'right', title: 'You', detail: 'set it up, review it', note: NOTES.you },
      { id: 'cli', x: 46, y: 132, role: 'operator', glyph: 'terminal', size: 36, labelAt: 'right', title: 'CLI and TUI', detail: 'set up, see what happened', note: NOTES.cli },
      { id: 'config', x: 46, y: 226, role: 'policy', form: 'file', labelAt: 'right', mono: true, title: 'config.yaml', detail: '~/.defenseclaw', note: NOTES.config },
      { id: 'agent', x: 46, y: 330, role: 'agent', size: 38, labelAt: 'right', title: 'Your AI agent', detail: 'Claude Code, Codex, …', note: NOTES.agent },
      { id: 'connector', x: 46, y: 432, role: 'connector', size: 32, labelAt: 'right', title: 'Connector', detail: 'hooks or a plugin', note: NOTES.connector },
      { id: 'gateway', x: 175, y: 560, role: 'gateway', form: 'hub', size: 54, title: 'defenseclaw-gateway', detail: 'decides and records', note: NOTES.gateway },
      { id: 'audit', x: 52, y: 736, role: 'datastore', form: 'store', labelAt: 'right', title: 'Audit log', detail: 'a local SQLite database', note: NOTES.audit },
      { id: 'sinks', x: 175, y: 852, role: 'external', form: 'endpoint', glyph: 'send', labelAt: 'right', title: 'Your destinations', detail: 'OTLP, Splunk, webhooks', note: NOTES.sinks },
    ],
    paths: [
      { id: 'runs', from: 'you', to: 'cli', curve: 'bumpY', points: [[34, 54], [46, 113]], label: 'runs', labelAt: [52, 76], labelAnchor: 'start' },
      { id: 'writes', from: 'cli', to: 'config', curve: 'bumpY', points: [[46, 151], [46, 203]], label: 'writes', labelAt: [54, 182], labelAnchor: 'start' },
      // Set-up lines run down the right edge, clear of the agent.
      { id: 'starts', from: 'cli', to: 'gateway', style: 'setup', curve: 'natural', points: [[234, 132], [322, 200], [322, 470], [212, 546]], label: 'starts', labelAt: [252, 182], labelAnchor: 'start' },
      { id: 'readby', from: 'config', to: 'gateway', style: 'setup', curve: 'natural', points: [[178, 228], [290, 262], [290, 452], [186, 522]], label: 'read by', labelAt: [252, 292], labelAnchor: 'end' },
      { id: 'a2c', from: 'agent', to: 'connector', style: 'live', curve: 'bumpY', points: [[46, 351], [46, 414]], label: 'runs', labelAt: [54, 400], labelAnchor: 'start' },
      { id: 'c2g', from: 'connector', to: 'gateway', style: 'live', curve: 'natural', points: [[46, 450], [70, 512], [146, 540]], label: 'asks', labelAt: [80, 500], labelAnchor: 'start' },
      { id: 'records', from: 'gateway', to: 'audit', curve: 'natural', points: [[140, 572], [74, 630], [54, 708]], label: 'records', labelAt: [14, 652], labelAnchor: 'start' },
      { id: 'x-sinks', from: 'gateway', to: 'sinks', style: 'reply', curve: 'natural', points: [[208, 574], [302, 684], [276, 776], [190, 838]], label: 'exports', labelAt: [306, 742], labelAnchor: 'end' },
    ],
    packets,
    pulses,
    order: ['you', 'cli', 'config', 'agent', 'connector', 'gateway', 'audit', 'sinks'],
  };
}

export function SystemMap({ caption }: { caption?: string }) {
  return (
    <Scene
      id="systemmap"
      title="Where DefenseClaw sits"
      caption={
        caption ??
        'You run the CLI, which writes config.yaml and starts the gateway. The agent reaches the gateway through its connector. The gateway answers allow or block, writes the audit log and exports to your destinations.'
      }
      wide={wide()}
      narrow={narrow()}
      loop={LOOP}
      steps={STEPS}
    />
  );
}
