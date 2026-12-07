import { Scene, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep } from '../../scene/scene';

// What DefenseClaw does to one agent action, for the landing page. Sources:
// each connector's hook sends the agent's prompts and tool calls to the
// gateway before they run (internal/gateway: /api/v1/claude-code/hook,
// /api/v1/codex/hook and the other connector routes); the gateway's API
// listens on loopback, port 18970 by default (internal/config/defaults.go);
// the rules always run, and the optional LLM judge reviews only what they
// leave open under the default detection_strategy regex_judge, never a call
// the rules already blocked (internal/gateway/inspect.go); the answer is
// allow, alert or block (guardrail/index); every decision goes to the local
// audit log (audit.db, SQLite) and a copy to each destination you set
// (internal/observability: OTLP, Splunk HEC). The blocked call and its rule
// are the hero demo's (data/feature-demos.ts first-block-trace:
// PATH-AWS-CREDS, CRITICAL, blocked in action mode); the story says so.

const LOOP = 13;

const STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'The agent acts',
    detail: 'Claude Code wants to run Bash: cat ~/.aws/credentials. Codex, Cursor and the other agents send their prompts and tool calls the same way.',
    frame: 0.9,
  },
  {
    at: 1.1,
    title: 'The hook asks DefenseClaw',
    detail: "Before the tool runs, the connector's hook sends the call to DefenseClaw on this computer and waits for the answer.",
    frame: 1.7,
  },
  {
    at: 2.0,
    title: 'The rules check it',
    detail: 'The rules run on every call, with no model. PATH-AWS-CREDS matches a read of the AWS credentials file, a CRITICAL finding.',
    frame: 2.5,
  },
  {
    at: 3.3,
    title: 'Blocked before it runs',
    detail: 'In action mode the answer is block, and the hook denies the call. Observe mode records the finding and lets the call run.',
    frame: 4.9,
  },
  {
    at: 5.0,
    title: 'Every decision is recorded',
    detail: 'DefenseClaw writes the decision to the local audit log, a SQLite database, and sends a copy to each destination you set, such as OTLP or Splunk.',
    frame: 5.8,
  },
  {
    at: 7.0,
    title: 'What the rules leave open',
    detail: 'npm test matches no rule. With the optional LLM judge on, the judge reviews it, finds nothing, and the answer is allow. With the judge off, the rules decide alone.',
    frame: 10.1,
  },
];

const NOTES = {
  agent: 'The coding agent you already use: Claude Code, Codex, Cursor, Copilot CLI and the others. DefenseClaw does not change how you work with it.',
  hook: "The connector's hooks or plugin. They send each prompt and tool call to DefenseClaw before it runs, and apply the answer.",
  gateway:
    'A background process on your computer that answers allow, alert or block, and records every decision. It listens on loopback only, port 18970 by default.',
  rules: 'Local rules for commands, sensitive paths, secrets, prompt injection and exfiltration. They run on every call and need no model or network.',
  judge: 'Off by default. When you turn it on, a model reviews what the rules leave open. It can add a finding, never lower what the rules found.',
  audit: 'Every decision, on this computer: a local SQLite database that the CLI and the terminal UI read.',
  sinks: 'Each destination gets its own copy of the records it selects. With no destination, nothing leaves the computer.',
};

const OUTCOMES = [
  { word: 'allow', tone: 'allow' as const },
  { word: 'alert', tone: 'alert' as const },
  { word: 'block', tone: 'block' as const },
];

const BLOCK_CALL = 'Bash  cat ~/.aws/credentials';
const BLOCK_VERDICT = 'block  PATH-AWS-CREDS';

// Packets and pulses, shared by both compositions. Times are seconds into
// the loop; the step list above narrates them.
function story(p: { callAt: [number, number]; sinks: string[] }): { packets: ScenePacket[]; pulses: ScenePulse[] } {
  const packets: ScenePacket[] = [
    // 1-4: a call that reads the AWS credentials file.
    { at: p.callAt, start: 0.15, dur: 3.2, kind: 'chip', tone: 'agent', mono: true, text: BLOCK_CALL },
    { path: 'a2h', start: 0.5, dur: 0.6, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'ask', start: 1.1, dur: 0.9, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'checks', start: 2.05, dur: 0.55, kind: 'dot', tone: 'policy', hold: 0 },
    { path: 'checks', reverse: true, start: 2.7, dur: 0.5, kind: 'token', tone: 'block', hold: 0 },
    { path: 'answer', start: 3.3, dur: 0.8, kind: 'token', tone: 'block', hold: 0 },
    { at: p.callAt, start: 4.2, dur: 2.6, kind: 'verdict', tone: 'block', text: BLOCK_VERDICT },
    // 5: the record and its copies.
    { path: 'records', start: 5.0, dur: 0.9, kind: 'dot', tone: 'datastore', hold: 0 },
    ...p.sinks.map((id, i) => ({ path: id, start: 5.2 + i * 0.15, dur: 1.0, kind: 'dot' as const, tone: 'datastore' as const, hold: 0 })),
    // 6: a call the rules leave open.
    { at: p.callAt, start: 7.1, dur: 2.6, kind: 'chip', tone: 'agent', mono: true, text: 'Bash  npm test' },
    { path: 'a2h', start: 7.4, dur: 0.6, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'ask', start: 8.0, dur: 0.9, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'checks', start: 8.95, dur: 0.55, kind: 'dot', tone: 'policy', hold: 0 },
    { path: 'open', start: 9.55, dur: 0.6, kind: 'dot', tone: 'policy', hold: 0 },
    { path: 'open', reverse: true, start: 10.25, dur: 0.45, kind: 'token', tone: 'allow', hold: 0 },
    { path: 'checks', reverse: true, start: 10.7, dur: 0.45, kind: 'token', tone: 'allow', hold: 0 },
    { path: 'answer', start: 11.2, dur: 0.7, kind: 'token', tone: 'allow', hold: 0 },
    { at: p.callAt, start: 11.95, dur: 0.9, kind: 'verdict', tone: 'allow', text: 'allow' },
    { path: 'records', start: 11.3, dur: 0.9, kind: 'dot', tone: 'datastore', hold: 0 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'hook', at: 1.1 },
    { node: 'gateway', at: 2.0 },
    { node: 'rules', at: 2.6, tone: 'block' },
    { node: 'gateway', at: 3.2, tone: 'block' },
    { node: 'hook', at: 4.1, tone: 'block' },
    { node: 'agent', at: 4.2, tone: 'block' },
    { node: 'audit', at: 5.9 },
    ...p.sinks.map((id, i) => ({ node: id.replace('x-', ''), at: 6.2 + i * 0.15 })),
    { node: 'hook', at: 8.0 },
    { node: 'gateway', at: 8.9 },
    { node: 'rules', at: 9.5 },
    { node: 'judge', at: 10.15, tone: 'allow' as const },
    { node: 'gateway', at: 11.15, tone: 'allow' as const },
    { node: 'hook', at: 11.9, tone: 'allow' as const },
    { node: 'agent', at: 11.95, tone: 'allow' as const },
    { node: 'audit', at: 12.2 },
  ];
  return { packets, pulses };
}

// The still drawing (reduced motion, print): the blocked call, its verdict
// under it, and the answer on its way back.
function still(packets: ScenePacket[], call: [number, number], verdict: [number, number], token: [number, number]): ScenePacket[] {
  const out = [...packets];
  out[0] = { ...out[0], rest: call };
  out[5] = { ...out[5], rest: token };
  out[6] = { ...out[6], rest: verdict };
  return out;
}

function wide(): SceneLayout {
  const story1 = story({ callAt: [150, 170], sinks: ['x-otlp', 'x-splunk'] });
  return {
    width: 840,
    height: 430,
    regions: [
      { id: 'computer', x: 8, y: 12, w: 660, h: 406, label: 'Your computer', glyph: 'laptop' },
      { id: 'loopback', kind: 'boundary', tone: 'accent', x: 318, y: 178, w: 212, h: 184, r: 46, label: 'loopback, port 18970', labelAt: 'bottom' },
      { id: 'beyond', kind: 'beyond', x: 692, y: 150, w: 142, h: 180, r: 18, label: 'Your destinations', labelAt: 'top' },
    ],
    nodes: [
      { id: 'agent', x: 82, y: 232, role: 'agent', size: 40, title: 'Your AI agent', detail: 'Claude Code,\nCodex, Cursor, …', brands: ['claudecode', 'codex', 'cursor'], note: NOTES.agent },
      { id: 'hook', x: 220, y: 232, role: 'connector', size: 34, title: 'Hook', detail: 'in the connector', note: NOTES.hook },
      { id: 'gateway', x: 424, y: 232, role: 'gateway', form: 'hub', size: 56, title: 'DefenseClaw', detail: 'decides and records', outcomes: OUTCOMES, note: NOTES.gateway },
      { id: 'rules', x: 352, y: 100, role: 'policy', glyph: 'listChecks', labelAt: 'left', title: 'Rules', detail: 'every call, no model', note: NOTES.rules },
      { id: 'judge', x: 500, y: 100, role: 'policy', glyph: 'scale', labelAt: 'right', title: 'LLM judge', detail: 'optional: what the\nrules leave open', note: NOTES.judge },
      { id: 'audit', x: 232, y: 376, role: 'datastore', form: 'store', labelAt: 'right', title: 'Audit log', detail: 'local SQLite', note: NOTES.audit },
      { id: 'otlp', x: 724, y: 206, role: 'external', form: 'endpoint', glyph: 'activity', labelAt: 'right', title: 'OTLP', note: NOTES.sinks },
      { id: 'splunk', x: 724, y: 276, role: 'external', form: 'endpoint', glyph: 'server', labelAt: 'right', title: 'Splunk', note: NOTES.sinks },
    ],
    paths: [
      { id: 'a2h', from: 'agent', to: 'hook', style: 'live', points: [[104, 232], [201, 232]], label: 'runs', labelAt: [152, 222] },
      { id: 'ask', from: 'hook', to: 'gateway', style: 'live', points: [[239, 225], [384, 225]], label: 'asks', labelAt: [300, 214] },
      { id: 'answer', from: 'gateway', to: 'hook', style: 'reply', points: [[384, 239], [239, 239]], label: 'answers', labelAt: [300, 262] },
      { id: 'checks', from: 'gateway', to: 'rules', curve: 'bumpY', points: [[410, 196], [360, 121]], label: 'checks', labelAt: [398, 150], labelAnchor: 'start' },
      { id: 'open', from: 'rules', to: 'judge', style: 'setup', points: [[373, 100], [479, 100]], label: 'left open', labelAt: [426, 90] },
      { id: 'records', from: 'gateway', to: 'audit', curve: 'natural', points: [[396, 260], [330, 322], [256, 368]], label: 'records', labelAt: [286, 324], labelAnchor: 'end' },
      { id: 'x-otlp', from: 'gateway', to: 'otlp', style: 'reply', curve: 'bumpX', points: [[463, 232], [707, 206]] },
      { id: 'x-splunk', from: 'gateway', to: 'splunk', style: 'reply', curve: 'bumpX', points: [[463, 232], [707, 276]], label: 'exports', labelAt: [612, 226] },
    ],
    packets: still(story1.packets, [150, 146], [150, 176], [330, 239]),
    pulses: story1.pulses,
    order: ['agent', 'hook', 'gateway', 'rules', 'judge', 'audit', 'otlp', 'splunk'],
  };
}

function narrow(): SceneLayout {
  const story1 = story({ callAt: [175, 150], sinks: ['x-sinks'] });
  const X = 60;
  return {
    width: 350,
    height: 900,
    regions: [{ id: 'computer', x: 6, y: 10, w: 338, h: 790, label: 'Your computer', glyph: 'laptop' }],
    nodes: [
      { id: 'agent', x: X, y: 74, role: 'agent', size: 38, labelAt: 'right', title: 'Your AI agent', detail: 'Claude Code, Codex, Cursor, …', brands: ['claudecode', 'codex', 'cursor'], note: NOTES.agent },
      { id: 'hook', x: X, y: 236, role: 'connector', size: 34, labelAt: 'right', title: 'Hook', detail: 'in the connector', note: NOTES.hook },
      { id: 'gateway', x: X, y: 380, role: 'gateway', form: 'hub', size: 48, labelAt: 'right', title: 'DefenseClaw', detail: 'on loopback, port 18970', outcomes: OUTCOMES, note: NOTES.gateway },
      { id: 'rules', x: X, y: 506, role: 'policy', glyph: 'listChecks', size: 36, labelAt: 'right', title: 'Rules', detail: 'every call, no model', note: NOTES.rules },
      { id: 'judge', x: X, y: 616, role: 'policy', glyph: 'scale', size: 36, labelAt: 'right', title: 'LLM judge', detail: 'optional: what the\nrules leave open', note: NOTES.judge },
      { id: 'audit', x: X, y: 734, role: 'datastore', form: 'store', labelAt: 'right', title: 'Audit log', detail: 'local SQLite', note: NOTES.audit },
      { id: 'sinks', x: X, y: 856, role: 'external', form: 'endpoint', glyph: 'send', labelAt: 'right', title: 'Your destinations', detail: 'OTLP, Splunk', note: NOTES.sinks },
    ],
    paths: [
      { id: 'a2h', from: 'agent', to: 'hook', style: 'live', curve: 'bumpY', points: [[X, 95], [X, 217]], label: 'runs', labelAt: [X - 8, 196], labelAnchor: 'end' },
      { id: 'ask', from: 'hook', to: 'gateway', style: 'live', curve: 'bumpY', points: [[X - 8, 255], [X - 8, 345]], label: 'asks', labelAt: [X - 14, 316], labelAnchor: 'end' },
      { id: 'answer', from: 'gateway', to: 'hook', style: 'reply', curve: 'bumpY', points: [[X + 8, 345], [X + 8, 255]], label: 'answers', labelAt: [X + 16, 316], labelAnchor: 'start' },
      { id: 'checks', from: 'gateway', to: 'rules', curve: 'bumpY', points: [[X, 414], [X, 487]], label: 'checks', labelAt: [X + 10, 456], labelAnchor: 'start' },
      { id: 'open', from: 'rules', to: 'judge', style: 'setup', curve: 'bumpY', points: [[X, 525], [X, 597]], label: 'left open', labelAt: [X + 10, 566], labelAnchor: 'start' },
      { id: 'records', from: 'gateway', to: 'audit', curve: 'natural', points: [[X - 26, 396], [20, 470], [20, 690], [X - 24, 724]] },
      { id: 'x-sinks', from: 'gateway', to: 'sinks', style: 'reply', curve: 'natural', points: [[X - 18, 408], [30, 480], [30, 800], [X - 13, 844]], label: 'exports', labelAt: [38, 820], labelAnchor: 'start' },
    ],
    packets: still(story1.packets, [175, 140], [175, 172], [X + 8, 282]),
    pulses: story1.pulses,
    order: ['agent', 'hook', 'gateway', 'rules', 'judge', 'audit', 'sinks'],
  };
}

export function AgentCallFlow({ caption }: { caption?: string }) {
  return (
    <Scene
      id="agentcall"
      title="What DefenseClaw does with one agent call"
      caption={
        caption ??
        "The agent's hook asks DefenseClaw on your computer before a tool runs. The rules decide first, and the optional LLM judge reviews what they leave open. DefenseClaw answers allow, alert or block, writes the audit log and sends a copy to your destinations."
      }
      wide={wide()}
      narrow={narrow()}
      loop={LOOP}
      steps={STEPS}
    />
  );
}
