import { Scene, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep } from '../../scene/scene';
import { ZONE_TONE_STYLE } from '../../visual/tokens';

// What runs on a managed endpoint in the standalone profile, in the trust
// zones of docs/ENTERPRISE-THREAT-MODEL.md and enterprise/threat-model:
// the lifecycle (Z0) installs the services (Z1) and writes the
// administrator-owned files (Z3); the guardian writes each user's hooks as
// that user, and machine policy registers them for the agents that read
// it (Z4); the hook checks the listener before it sends a byte and the
// gateway (Z2) checks the caller, reads its config read-only, asks the
// sensor helper fixed questions and is the only part that calls outside
// services (Z5). Every path that crosses a zone border is one of the
// threat model's boundaries, and no path passes through a zone it does
// not start or end in. Phones get the stacked list, grouped by zone.

const LOOP = 12;

const STEPS: SceneStep[] = [
  { at: 0, title: 'The lifecycle installs it', detail: 'Your MDM or an administrator runs the lifecycle as root or SYSTEM. It installs the four services and writes the config, policy, secrets and agent machine policy, which only administrators can change.', frame: 1.0 },
  { at: 1.9, title: 'The enumerator finds the users', detail: 'Every five minutes it lists the users, applies the enrollment settings and publishes the list the guardian works from.', frame: 2.4 },
  { at: 3.1, title: 'Every user gets the hooks', detail: "Claude Code, Codex, Cursor, GitHub Copilot and OpenCode load DefenseClaw's hooks from machine policy. For the other agents the guardian writes them into each user's agent config, as that user, and puts them back every minute.", frame: 3.9 },
  { at: 5.2, title: 'The agent runs the hook', detail: 'On each hooked tool call the agent, running as the user, runs defenseclaw-hook.', frame: 5.6 },
  { at: 6.2, title: 'Each end checks the other', detail: 'The hook sends nothing until the operating system shows the listener is the real gateway. The gateway learns who is calling from the operating system or from a credential bound to that user.', frame: 6.8 },
  { at: 7.7, title: 'The gateway decides', detail: 'It reads the administrator-owned config and policy, which it cannot change, asks the sensor helper or an outside service when it needs to, and answers allow or block.', frame: 8.6 },
];

const NOTES = {
  lc: 'Your MDM, the package or an administrator runs the lifecycle (ensure) as root or SYSTEM. It installs the four services, sets who may change what, and writes the administrator-owned files.',
  grd: "Every minute it writes DefenseClaw's hooks into each enrolled user's agent config and repairs them, as that user: through a worker that runs as the user on Linux and macOS, with the user's token on Windows. It also keeps the authorization ledger the gateway checks callers against.",
  enm: 'Lists the users, applies the enrollment settings and publishes the target manifest: the users and agents the guardian manages.',
  sns: 'Answers a fixed set of AI discovery questions for the gateway. The gateway cannot name a path, process or command for it to read.',
  hk: 'An administrator-owned program the agent runs, as the user, for each hook event. It sends nothing until the operating system shows the listener is the real gateway, then returns its decision.',
  files: 'Only administrators can change them; users can read the policy, never the secrets. Machine policy makes Claude Code, Codex, Cursor, GitHub Copilot and OpenCode load the hooks for every user.',
  gw: 'Learns who is calling from the operating system or from a credential bound to that user, and answers allow or block. It can read its config, policy and secrets but not change them, and writes only its own runtime state and logs.',
  ext: 'Cisco AI Defense when an administrator stores an API key, the LLM judge, and your telemetry destinations. Only the gateway calls them, outbound over TLS.',
};

const zoneGlyph = (tone: keyof typeof ZONE_TONE_STYLE) => ZONE_TONE_STYLE[tone].glyph;

function wide(): SceneLayout {
  const packets: ScenePacket[] = [
    { path: 'installs', start: 0.3, dur: 1.0, kind: 'dot', tone: 'operator', hold: 0 },
    { path: 'writes', start: 0.45, dur: 1.0, kind: 'dot', tone: 'operator', hold: 0 },
    { path: 'users', start: 2.0, dur: 0.7, kind: 'dot', tone: 'generic', hold: 0 },
    { path: 'adds', start: 3.2, dur: 0.7, kind: 'dot', tone: 'generic', hold: 0 },
    { path: 'loads', start: 3.3, dur: 1.0, kind: 'dot', tone: 'policy', hold: 0 },
    { path: 'runs', start: 5.3, dur: 0.6, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'asks', start: 6.3, dur: 0.9, kind: 'dot', tone: 'connector', hold: 0, rest: [366, 400] },
    { path: 'readonly', start: 7.8, dur: 1.1, kind: 'dot', tone: 'policy', hold: 0 },
    { path: 'fixed', start: 8.2, dur: 1.0, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'tls', start: 8.3, dur: 0.9, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'asks', reverse: true, start: 9.6, dur: 0.9, kind: 'token', tone: 'allow', hold: 0.3 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'grd', at: 1.3 },
    { node: 'files', at: 1.45 },
    { node: 'grd', at: 2.7 },
    { node: 'ag', at: 4.3 },
    { node: 'hk', at: 5.9 },
    { node: 'gw', at: 7.2 },
    { node: 'sns', at: 9.2 },
    { node: 'ext', at: 9.2 },
    { node: 'hk', at: 10.5, tone: 'allow' },
  ];
  return {
    width: 840,
    height: 600,
    regions: [
      { id: 'z0', x: 8, y: 14, w: 824, h: 96, tone: 'trusted', glyph: zoneGlyph('trusted'), label: 'Z0 Admin and OS' },
      { id: 'z1', x: 8, y: 138, w: 236, h: 446, tone: 'privileged', glyph: zoneGlyph('privileged'), label: 'Z1 Services' },
      { id: 'z4', x: 264, y: 138, w: 290, h: 252, tone: 'untrusted', glyph: zoneGlyph('untrusted'), label: 'Z4 User session' },
      { id: 'z3', x: 574, y: 138, w: 258, h: 156, tone: 'protected', glyph: zoneGlyph('protected'), label: 'Z3 Admin-owned files' },
      { id: 'z2', x: 264, y: 418, w: 290, h: 166, tone: 'restricted', glyph: zoneGlyph('restricted'), label: 'Z2 Gateway' },
      { id: 'z5', x: 574, y: 418, w: 258, h: 166, tone: 'external', glyph: zoneGlyph('external'), label: 'Z5 Cloud' },
    ],
    nodes: [
      { id: 'lc', x: 310, y: 66, role: 'operator', glyph: 'userCog', labelAt: 'right', title: 'MDM or admin', detail: 'runs the lifecycle', note: NOTES.lc },
      { id: 'grd', x: 52, y: 212, role: 'generic', glyph: 'refreshCw', size: 36, labelAt: 'right', title: 'Guardian', detail: 'puts hooks back every\nminute, as the user', note: NOTES.grd },
      { id: 'enm', x: 52, y: 340, role: 'generic', glyph: 'users', size: 36, labelAt: 'right', title: 'Enumerator', detail: 'finds the users\nevery five minutes', note: NOTES.enm },
      { id: 'sns', x: 52, y: 470, role: 'generic', glyph: 'radar', size: 36, labelAt: 'right', title: 'Sensor helper', detail: 'fixed questions only', note: NOTES.sns },
      { id: 'ag', x: 340, y: 232, role: 'agent', size: 36, labelAt: 'right', title: 'AI agent', detail: 'runs as the user' },
      { id: 'hk', x: 340, y: 334, role: 'connector', size: 34, labelAt: 'right', title: 'defenseclaw-hook', detail: 'checks it reaches the\nreal gateway', note: NOTES.hk },
      { id: 'files', x: 640, y: 232, role: 'policy', form: 'file', labelAt: 'right', title: 'Admin-owned files', detail: 'config, policy, secrets,\nagent machine policy', note: NOTES.files },
      { id: 'gw', x: 420, y: 494, role: 'gateway', form: 'hub', size: 46, title: 'Gateway', detail: 'checks the caller and\ndecides each call', note: NOTES.gw },
      { id: 'ext', x: 620, y: 500, role: 'external', form: 'endpoint', glyph: 'cloud', size: 34, labelAt: 'right', title: 'Outside services', detail: 'Cisco AI Defense, the\nLLM judge, telemetry', note: NOTES.ext },
    ],
    paths: [
      { id: 'installs', from: 'lc', to: 'grd', curve: 'natural', points: [[290, 72], [204, 104], [66, 194]], label: 'installs', labelAt: [246, 124] },
      { id: 'writes', from: 'lc', to: 'files', curve: 'natural', points: [[452, 74], [566, 124], [600, 182], [632, 210]], label: 'writes', labelAt: [520, 104] },
      { id: 'users', from: 'enm', to: 'grd', curve: 'bumpY', points: [[52, 321], [52, 233]], label: 'users', labelAt: [60, 282], labelAnchor: 'start' },
      { id: 'adds', from: 'grd', to: 'ag', curve: 'bumpX', points: [[222, 212], [320, 228]], label: 'adds hooks', labelAt: [272, 200] },
      { id: 'loads', from: 'files', to: 'ag', curve: 'natural', points: [[622, 226], [500, 194], [356, 214]], label: 'loads hooks', labelAt: [512, 222] },
      { id: 'runs', from: 'ag', to: 'hk', style: 'live', curve: 'bumpY', points: [[340, 251], [340, 316]], label: 'runs', labelAt: [348, 288], labelAnchor: 'start' },
      { id: 'asks', from: 'hk', to: 'gw', style: 'live', curve: 'bumpY', points: [[342, 352], [400, 466]], label: 'asks', labelAt: [380, 404], labelAnchor: 'start' },
      { id: 'readonly', from: 'files', to: 'gw', curve: 'natural', points: [[640, 255], [566, 330], [562, 410], [446, 474]], label: 'read-only', labelAt: [572, 356], labelAnchor: 'start' },
      { id: 'fixed', from: 'gw', to: 'sns', curve: 'natural', points: [[388, 502], [220, 546], [62, 490]], label: 'fixed questions', labelAt: [190, 566] },
      { id: 'tls', from: 'gw', to: 'ext', style: 'reply', curve: 'bumpX', points: [[453, 496], [602, 500]], label: 'TLS', labelAt: [530, 488] },
    ],
    packets,
    pulses,
    order: ['lc', 'grd', 'enm', 'sns', 'ag', 'hk', 'files', 'gw', 'ext'],
  };
}

export function EnterpriseDeployment({ caption }: { caption?: string }) {
  return (
    <Scene
      id="enterprise"
      title="What runs on a managed endpoint"
      caption={
        caption ??
        'Standalone profile, every OS. An arrow that crosses a zone border is a trust boundary. On Windows the guardian, not the lifecycle, writes the machine policy for every agent except Codex.'
      }
      wide={wide()}
      loop={LOOP}
      steps={STEPS}
    />
  );
}
