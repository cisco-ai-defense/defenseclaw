import { Blueprint, arrivalTime, type BpLayout, type BpPoint, type BpWalk } from '../blueprint';

// What runs on a managed endpoint in the standalone profile, in the trust
// zones of docs/ENTERPRISE-THREAT-MODEL.md and enterprise/threat-model:
// the lifecycle (Z0) installs the services (Z1) and writes the
// administrator-owned files (Z3); the guardian writes each user's hooks as
// that user, and machine policy registers them for the agents that read
// it (Z4); the hook checks the listener before it sends a byte and the
// gateway (Z2) checks the caller, reads its config read-only, asks the
// sensor helper fixed questions and is the only part that calls outside
// services (Z5). Every arrow that crosses a zone border is one of the
// threat model's boundaries, and no arrow passes through a zone it does
// not start or end in.

const HOOK_TO_GATEWAY: BpPoint[] = [
  [500, 372],
  [500, 440],
];
const AGENT_TO_HOOK: BpPoint[] = [
  [406, 254],
  [406, 298],
];
const PACKET_START = 0.3;
const HOOK_START = arrivalTime(AGENT_TO_HOOK, AGENT_TO_HOOK[1], PACKET_START) + 0.12;

function layout(): BpLayout {
  return {
    width: 840,
    height: 544,
    loop: 7,
    zones: [
      { id: 'z0', x: 6, y: 24, w: 828, h: 84, tone: 'trusted', label: 'Z0 · Admin and OS' },
      { id: 'z1', x: 6, y: 152, w: 252, h: 368, tone: 'privileged', label: 'Z1 · Services' },
      { id: 'z2', x: 276, y: 424, w: 324, h: 104, tone: 'restricted', label: 'Z2 · Gateway' },
      { id: 'z3', x: 566, y: 152, w: 268, h: 134, tone: 'protected', label: 'Z3 · Admin-owned files' },
      { id: 'z4', x: 276, y: 152, w: 272, h: 234, tone: 'untrusted', label: 'Z4 · User session' },
      { id: 'z5', x: 618, y: 424, w: 216, h: 104, tone: 'external', label: 'Z5 · Cloud' },
    ],
    nodes: [
      {
        id: 'lc',
        x: 320,
        y: 38,
        w: 200,
        h: 58,
        kind: 'operator',
        title: 'MDM or admin',
        detail: 'runs the lifecycle',
        note: 'Your MDM, the package or an administrator runs the lifecycle (ensure) as root or SYSTEM. It installs the four services, sets who may change what, and writes the administrator-owned files.',
      },
      {
        id: 'grd',
        x: 18,
        y: 188,
        w: 212,
        h: 74,
        kind: 'generic',
        title: 'Guardian',
        detail: 'puts hooks back every\nminute, as the user',
        note: "Every minute it writes DefenseClaw's hooks into each enrolled user's agent config and repairs them, as that user: through a worker that runs as the user on Linux and macOS, with the user's token on Windows. It also keeps the authorization ledger the gateway checks callers against.",
      },
      {
        id: 'enm',
        x: 18,
        y: 318,
        w: 212,
        h: 74,
        kind: 'generic',
        title: 'Enumerator',
        detail: 'finds the users\nevery five minutes',
        note: 'Lists the users, applies the enrollment settings and publishes the target manifest: the users and agents the guardian manages.',
      },
      {
        id: 'sns',
        x: 18,
        y: 448,
        w: 190,
        h: 58,
        kind: 'generic',
        title: 'Sensor helper',
        detail: 'fixed questions only',
        note: 'Answers a fixed set of AI discovery questions for the gateway. The gateway cannot name a path, process or command for it to read.',
      },
      {
        id: 'ag',
        x: 326,
        y: 196,
        w: 160,
        h: 58,
        kind: 'agent',
        title: 'AI agent',
        detail: 'runs as the user',
      },
      {
        id: 'hk',
        x: 326,
        y: 298,
        w: 200,
        h: 74,
        kind: 'connector',
        title: 'defenseclaw-hook',
        detail: 'checks it reaches the\nreal gateway',
        pulse: HOOK_START - 0.1,
        note: 'An administrator-owned program the agent runs, as the user, for each hook event. It sends nothing until the operating system shows the listener is the real gateway, then returns its decision.',
      },
      {
        id: 'files',
        x: 600,
        y: 188,
        w: 222,
        h: 74,
        kind: 'policy',
        title: 'Admin-owned files',
        detail: 'config, policy, secrets,\nagent machine policy',
        note: 'Only administrators can change them; users can read the policy, never the secrets. Machine policy makes Claude Code, Codex, Cursor, GitHub Copilot and OpenCode load the hooks for every user.',
      },
      {
        id: 'gw',
        x: 330,
        y: 440,
        w: 250,
        h: 74,
        kind: 'gateway',
        title: 'Gateway',
        detail: 'checks the caller and\ndecides each call',
        pulse: arrivalTime(HOOK_TO_GATEWAY, HOOK_TO_GATEWAY[1], HOOK_START),
        note: 'Learns who is calling from the operating system or from a credential bound to that user, and answers allow or block. It can read its config, policy and secrets but not change them, and writes only its own runtime state and logs.',
      },
      {
        id: 'ext',
        x: 634,
        y: 440,
        w: 188,
        h: 74,
        kind: 'external',
        title: 'Outside services',
        detail: 'Cisco AI Defense, the\nLLM judge, telemetry',
        note: 'Cisco AI Defense when an administrator stores an API key, the LLM judge, and your telemetry destinations. Only the gateway calls them, outbound over TLS.',
      },
    ],
    edges: [
      { from: 'lc', to: 'grd', points: [[320, 67], [218, 67], [218, 188]], label: 'installs', labelAt: [218, 128] },
      { from: 'lc', to: 'files', points: [[520, 67], [557, 67], [557, 204], [600, 204]], label: 'writes', labelAt: [557, 128] },
      { from: 'enm', to: 'grd', points: [[124, 318], [124, 262]], label: 'users', labelAt: [124, 290] },
      { from: 'grd', to: 'ag', points: [[230, 225], [326, 225]], label: 'adds hooks', labelAt: [278, 225] },
      { from: 'files', to: 'ag', points: [[600, 238], [486, 238]], label: 'loads hooks', labelAt: [543, 238] },
      { from: 'ag', to: 'hk', points: [...AGENT_TO_HOOK], label: 'runs', labelAt: [406, 276] },
      { from: 'hk', to: 'gw', points: [...HOOK_TO_GATEWAY], label: 'asks', labelAt: [500, 404], style: 'live' },
      { from: 'files', to: 'gw', points: [[700, 262], [700, 402], [560, 402], [560, 440]], label: 'read-only', labelAt: [700, 334] },
      { from: 'gw', to: 'sns', points: [[330, 477], [208, 477]], label: 'fixed questions', labelAt: [269, 477] },
      { from: 'gw', to: 'ext', points: [[580, 477], [634, 477]], label: 'TLS', labelAt: [607, 477], style: 'dashed' },
    ],
    packets: [
      { route: [...AGENT_TO_HOOK], start: PACKET_START },
      { route: [...HOOK_TO_GATEWAY], start: HOOK_START },
    ],
  };
}

const WALKS: BpWalk[] = [
  {
    label: 'Install and repair',
    steps: [
      {
        title: 'The lifecycle installs it',
        text: 'Your MDM or an administrator runs the lifecycle as root or SYSTEM. It installs the four services and writes the config, policy, secrets and agent machine policy, which only administrators can change.',
        nodes: ['lc', 'grd', 'files'],
        edges: [
          ['lc', 'grd'],
          ['lc', 'files'],
        ],
      },
      {
        title: 'The enumerator finds the users',
        text: 'Every five minutes it lists the users, applies the enrollment settings and publishes the list the guardian works from.',
        nodes: ['enm', 'grd'],
        edges: [['enm', 'grd']],
      },
      {
        title: 'Every user gets the hooks',
        text: "Claude Code, Codex, Cursor, GitHub Copilot and OpenCode load DefenseClaw's hooks from machine policy. For the other agents the guardian writes them into each user's agent config, as that user, and puts them back every minute.",
        nodes: ['files', 'grd', 'ag'],
        edges: [
          ['files', 'ag'],
          ['grd', 'ag'],
        ],
      },
    ],
  },
  {
    label: 'A tool call',
    steps: [
      {
        title: 'The agent runs the hook',
        text: 'On each hooked tool call the agent, running as the user, runs defenseclaw-hook.',
        nodes: ['ag', 'hk'],
        edges: [['ag', 'hk']],
      },
      {
        title: 'Each end checks the other',
        text: 'The hook sends nothing until the operating system shows the listener is the real gateway. The gateway learns who is calling from the operating system or from a credential bound to that user.',
        nodes: ['hk', 'gw'],
        edges: [['hk', 'gw']],
      },
      {
        title: 'The gateway decides',
        text: 'It reads the administrator-owned config and policy, which it cannot change, asks the sensor helper or an outside service when it needs to, and answers allow or block.',
        nodes: ['gw', 'files', 'sns', 'ext'],
        edges: [
          ['files', 'gw'],
          ['gw', 'sns'],
          ['gw', 'ext'],
        ],
      },
    ],
  },
];

export function EnterpriseDeployment({ caption }: { caption?: string }) {
  return (
    <Blueprint
      id="enterprise"
      title="What runs on a managed endpoint"
      caption={
        caption ??
        'Standalone profile, every OS. An arrow that crosses a zone border is a trust boundary. On Windows the guardian, not the lifecycle, writes the machine policy for every agent except Codex.'
      }
      wide={layout()}
      walks={WALKS}
    />
  );
}
