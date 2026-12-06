import { Scene, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep } from '../../scene/scene';

// The ACP guard between an editor and its agent, for acp-guard. Sources:
// cmd/defenseclaw-acp and internal/acp (the guard runs in place of the
// agent entry, starts the agent and checks each frame in both directions);
// the gateway's ACP routes (internal/gateway/api.go /api/v1/acp/evaluate,
// on loopback, requests encrypted and verdicts authenticated); the
// acp-guard reference ("What is guarded": session/prompt is checked as a
// prompt, terminal/create as the shell command it runs; a block refuses
// the frame and the editor shows the reason). The command is the
// guardrail page's own example (cat ~/.ssh/id_rsa, PATH-SSH-KEY).

const LOOP = 12.4;

const STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'The editor sends a prompt',
    detail: 'Zed sends session/prompt to the agent entry it started. That entry runs the guard, which starts the agent itself.',
    frame: 1.1,
  },
  {
    at: 1.9,
    title: 'The guard asks the gateway',
    detail: 'The guard sends the message to the gateway on loopback, encrypted. The gateway checks it with rules, scanners and the optional judge.',
    frame: 2.6,
  },
  {
    at: 3.6,
    title: 'Clean, so it goes on',
    detail: 'The verdict comes back authenticated, and the guard forwards the prompt to the agent.',
    frame: 4.9,
  },
  {
    at: 6.2,
    title: 'The agent asks for a terminal',
    detail: 'Kiro asks the editor to run cat ~/.ssh/id_rsa with terminal/create. The guard judges it as that shell command, with the same rules as the hooks.',
    frame: 7.1,
  },
  {
    at: 8.9,
    title: 'Refused',
    detail: 'In action mode the frame is refused and the editor shows the reason. In observe mode the finding is recorded and the frame goes on.',
    frame: 10.4,
  },
];

const NOTES = {
  editor: 'An editor that speaks the Agent Client Protocol. Zed is supported; JetBrains is Preview.',
  guard: 'Runs in place of the agent entry. It starts the agent itself and checks each message in both directions.',
  agent: 'The coding agent, in its own ACP mode. Kiro with Zed is supported; other agents are Preview.',
  gateway: 'The local DefenseClaw gateway. It answers only on a loopback address; requests are encrypted and verdicts authenticated.',
  policy: 'The rule packs, scanners and optional LLM judge for this editor and agent pair, set through its profile.',
  audit: 'Every verdict goes to the local SQLite audit log, and to OTLP when you enable it.',
};

function story(): { packets: ScenePacket[]; pulses: ScenePulse[] } {
  const packets: ScenePacket[] = [
    { path: 'e2g', start: 0.2, dur: 1.6, kind: 'chip', tone: 'operator', mono: true, text: 'session/prompt', hold: 0.05 },
    { path: 'ask', start: 2.0, dur: 0.8, kind: 'dot', tone: 'connector', hold: 0 },
    { path: 'eval', start: 2.85, dur: 0.6, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'ask', reverse: true, start: 3.65, dur: 0.75, kind: 'token', tone: 'allow', hold: 0.05 },
    { path: 'g2a', start: 4.45, dur: 1.6, kind: 'chip', tone: 'operator', mono: true, text: 'session/prompt', hold: 0.05 },
    { path: 'a2g', start: 6.3, dur: 1.6, kind: 'chip', tone: 'agent', mono: true, text: 'terminal/create', hold: 0.05 },
    { path: 'ask', start: 7.95, dur: 0.8, kind: 'dot', tone: 'connector', hold: 0 },
    { path: 'records', start: 9.0, dur: 0.7, kind: 'dot', tone: 'datastore', hold: 0 },
    { path: 'ask', reverse: true, start: 8.95, dur: 0.75, kind: 'token', tone: 'block', hold: 0.05 },
    { path: 'g2e', start: 9.8, dur: 1.4, kind: 'verdict', tone: 'block', text: 'block', hold: 0.7 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'guard', at: 1.8 },
    { node: 'gateway', at: 2.8 },
    { node: 'policy', at: 3.45 },
    { node: 'agent', at: 6.05 },
    { node: 'guard', at: 7.9 },
    { node: 'gateway', at: 8.75, tone: 'block' },
    { node: 'audit', at: 9.7 },
    { node: 'editor', at: 11.2, tone: 'block' },
  ];
  return { packets, pulses };
}

function wide(): SceneLayout {
  const { packets, pulses } = story();
  // Still drawing: the refused terminal request on its way, and the block.
  packets[5] = { ...packets[5], rest: [600, 157] };
  packets[9] = { ...packets[9], rest: [246, 157] };
  packets[0] = { ...packets[0], rest: [246, 143] };
  return {
    width: 840,
    height: 420,
    regions: [{ id: 'loopback', kind: 'boundary', tone: 'accent', x: 334, y: 246, w: 172, h: 146, r: 44, label: 'loopback', labelAt: 'bottom' }],
    nodes: [
      { id: 'editor', x: 96, y: 150, role: 'operator', glyph: 'fileCode', size: 40, title: 'Editor', detail: 'Zed or JetBrains', note: NOTES.editor },
      { id: 'guard', x: 420, y: 150, role: 'connector', glyph: 'scanSearch', size: 46, labelAt: 'above', title: 'ACP guard', detail: 'defenseclaw-acp', note: NOTES.guard },
      { id: 'agent', x: 744, y: 150, role: 'agent', size: 40, title: 'ACP agent', detail: 'Kiro, Cursor, …', brands: ['kiro', 'cursor'], note: NOTES.agent },
      { id: 'gateway', x: 420, y: 300, role: 'gateway', form: 'hub', size: 52, title: 'Gateway', detail: 'checks each message', note: NOTES.gateway },
      { id: 'policy', x: 214, y: 300, role: 'policy', glyph: 'layers', title: 'Policy', detail: 'rules, scanners, judge', note: NOTES.policy },
      { id: 'audit', x: 626, y: 300, role: 'datastore', form: 'store', title: 'Audit and telemetry', detail: 'SQLite, OTLP if enabled', note: NOTES.audit },
    ],
    paths: [
      { id: 'e2g', from: 'editor', to: 'guard', style: 'live', points: [[118, 143], [395, 143]], label: 'ACP over stdio', labelAt: [256, 131] },
      { id: 'g2a', from: 'guard', to: 'agent', style: 'live', points: [[445, 143], [722, 143]], label: 'checked messages', labelAt: [584, 131] },
      { id: 'a2g', from: 'agent', to: 'guard', points: [[722, 157], [445, 157]] },
      { id: 'g2e', from: 'guard', to: 'editor', points: [[395, 157], [118, 157]] },
      { id: 'direct', from: 'editor', to: 'agent', style: 'setup', curve: 'natural', points: [[110, 130], [420, 34], [730, 130]], label: 'direct entry, unguarded', labelAt: [420, 58] },
      { id: 'ask', from: 'guard', to: 'gateway', curve: 'bumpY', points: [[420, 175], [420, 264]], label: 'asks, encrypted', labelAt: [432, 214], labelAnchor: 'start' },
      { id: 'eval', from: 'gateway', to: 'policy', points: [[385, 300], [236, 300]], label: 'evaluates', labelAt: [300, 290] },
      { id: 'records', from: 'gateway', to: 'audit', points: [[455, 300], [602, 300]], label: 'records', labelAt: [540, 290] },
    ],
    packets,
    pulses,
    order: ['editor', 'guard', 'agent', 'gateway', 'policy', 'audit'],
  };
}

function narrow(): SceneLayout {
  const { packets, pulses } = story();
  packets[5] = { ...packets[5], rest: [128, 380] };
  packets[9] = { ...packets[9], rest: [128, 150] };
  packets[0] = { ...packets[0], rest: [112, 120] };
  const X = 120;
  return {
    width: 350,
    height: 730,
    regions: [{ id: 'loopback', kind: 'boundary', tone: 'accent', x: 240, y: 352, w: 80, h: 80, r: 40, label: '' }],
    nodes: [
      { id: 'editor', x: X, y: 44, role: 'operator', glyph: 'fileCode', size: 38, labelAt: 'right', title: 'Editor', detail: 'Zed or JetBrains', note: NOTES.editor },
      { id: 'guard', x: X, y: 262, role: 'connector', glyph: 'scanSearch', size: 44, labelAt: 'right', title: 'ACP guard', detail: 'defenseclaw-acp', note: NOTES.guard },
      { id: 'agent', x: X, y: 500, role: 'agent', size: 38, labelAt: 'right', title: 'ACP agent', detail: 'Kiro, Cursor, …', brands: ['kiro', 'cursor'], note: NOTES.agent },
      { id: 'gateway', x: 280, y: 392, role: 'gateway', form: 'hub', size: 44, labelAt: 'above', title: 'Gateway', detail: 'on loopback,\nchecks each message', note: NOTES.gateway },
      { id: 'policy', x: 280, y: 604, role: 'policy', glyph: 'layers', size: 34, labelAt: 'left', title: 'Policy', detail: 'rules, scanners, judge', note: NOTES.policy },
      { id: 'audit', x: 296, y: 686, role: 'datastore', form: 'store', labelAt: 'left', title: 'Audit and telemetry', detail: 'SQLite, OTLP if enabled', note: NOTES.audit },
    ],
    paths: [
      { id: 'e2g', from: 'editor', to: 'guard', style: 'live', curve: 'bumpY', points: [[X - 8, 65], [X - 8, 238]], label: 'ACP over stdio', labelAt: [X + 10, 150], labelAnchor: 'start' },
      { id: 'g2a', from: 'guard', to: 'agent', style: 'live', curve: 'bumpY', points: [[X - 8, 286], [X - 8, 479]], label: 'checked messages', labelAt: [X + 10, 440], labelAnchor: 'start' },
      { id: 'a2g', from: 'agent', to: 'guard', curve: 'bumpY', points: [[X + 8, 479], [X + 8, 286]] },
      { id: 'g2e', from: 'guard', to: 'editor', curve: 'bumpY', points: [[X + 8, 238], [X + 8, 65]] },
      { id: 'direct', from: 'editor', to: 'agent', style: 'setup', curve: 'natural', points: [[100, 50], [24, 270], [100, 494]] },
      { id: 'ask', from: 'guard', to: 'gateway', curve: 'natural', points: [[144, 274], [196, 350], [247, 390]], label: 'asks, encrypted', labelAt: [186, 297], labelAnchor: 'start' },
      { id: 'eval', from: 'gateway', to: 'policy', curve: 'bumpY', points: [[280, 425], [280, 585]], label: 'evaluates', labelAt: [288, 500], labelAnchor: 'start' },
      { id: 'records', from: 'gateway', to: 'audit', curve: 'natural', points: [[302, 414], [344, 556], [318, 664]] },
    ],
    packets,
    pulses,
    texts: [
      { x: 36, y: 380, text: 'direct entry,' },
      { x: 36, y: 395, text: 'unguarded' },
    ],
    order: ['editor', 'guard', 'agent', 'gateway', 'policy', 'audit'],
  };
}

export function AcpGuardFlow({ caption }: { caption?: string }) {
  return (
    <Scene
      id="acpguard"
      title="How the ACP guard checks an editor's agent"
      caption={
        caption ??
        'The editor starts defenseclaw-acp instead of the agent, and the guard starts the agent. The guard asks the local gateway for a verdict on each message before it forwards it. An agent entry that the editor launches directly does not pass through the guard.'
      }
      wide={wide()}
      narrow={narrow()}
      loop={LOOP}
      steps={STEPS}
    />
  );
}
