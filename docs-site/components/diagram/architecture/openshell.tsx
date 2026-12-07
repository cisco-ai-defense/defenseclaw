import { Scene, SceneViews, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep, type SceneView } from '../../scene/scene';
import { ZONE_TONE_STYLE } from '../../visual/tokens';

// OpenShell sandboxes, drawn from internal/openshell (manager, profiles,
// egress, workspace, driver.go), internal/config/openshell.go (the hook
// ingress is the API port + 1, the egress proxy + 2), internal/vault and
// the sandboxes pages. Three places: the sandbox, your computer, the
// internet. The wall on the sandbox's right edge is OpenShell's
// supervisor: every way out crosses it.

type Platform = 'any' | 'linux' | 'macos';

const SUPERVISOR_NOTE = 'OpenShell builds the room: the workload runs as your uid with no capabilities, held in by Landlock and seccomp, with no network of its own. Every way out passes the supervisor, which also puts real credentials in place of placeholders, only where they may go.';

const DRIVER_TEXT: Record<Platform, string> = {
  any: 'a Docker container or a MicroVM',
  linux: 'a Docker container, or a MicroVM',
  macos: 'Docker Desktop, or a MicroVM',
};

const GATEWAY_DETAIL: Record<Platform, string> = {
  any: 'starts each sandbox\nwith its network rules',
  linux: 'openshell-gateway, a\nsystemd user service',
  macos: 'the nvidia/openshell\nHomebrew service',
};

const P = 276; // where paths leave the sandbox's labels
const WALL = { x: 298, w: 18 };
const PC = 400; // the computer's node column
const NET = 676; // the internet's node column

function places(top: number, height: number, sublabel?: string): SceneLayout['regions'] {
  return [
    { id: 'z-sandbox', x: 10, y: top, w: 296, h: height, tone: 'untrusted', glyph: ZONE_TONE_STYLE.untrusted.glyph, label: 'Sandbox', sublabel },
    { id: 'z-computer', x: 332, y: top, w: 282, h: height, tone: 'trusted', glyph: ZONE_TONE_STYLE.trusted.glyph, label: 'Your computer' },
    { id: 'z-internet', x: 636, y: top, w: 196, h: height, tone: 'external', glyph: ZONE_TONE_STYLE.external.glyph, label: 'Internet' },
    { id: 'wall', kind: 'boundary', x: WALL.x, y: top + 44, w: WALL.w, h: height - 62, r: 9, label: '' },
  ];
}

function supervisor(y: number) {
  return { id: 'sup', x: WALL.x + WALL.w / 2, y, role: 'generic' as const, glyph: 'brickWall' as const, size: 26, title: 'OpenShell supervisor', detail: 'the only way out', note: SUPERVISOR_NOTE, hideLabel: true };
}

// ---------- How it runs ----------

const RUN_STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'The hook asks DefenseClaw',
    detail: "Before each tool call the agent runs DefenseClaw's hook inside the sandbox. It sends the call through the supervisor to the hook ingress on your computer, at host.openshell.internal (port 18971 by default).",
    frame: 1.3,
  },
  {
    at: 2.0,
    title: 'The same checks as outside',
    detail: 'The gateway applies the same rule packs, guardrails and judge as for an agent on your machine. The tool runs only if it allows it; blocks and asks appear in the activity feed.',
    frame: 2.7,
  },
  {
    at: 3.8,
    title: 'Web goes through the proxy',
    detail: "HTTPS_PROXY and HTTP_PROXY point every program at DefenseClaw's egress proxy (port 18972 by default). The first check that matches in this sandbox's policy decides.",
    frame: 4.5,
  },
  {
    at: 5.2,
    title: 'Allowed or refused',
    detail: 'An allowed site is reached and logged with its bytes and duration. A refused one gets a 403 whose body tells the agent why.',
    frame: 6.0,
  },
  {
    at: 7.2,
    title: 'Model calls go straight out',
    detail: "OpenShell opens the model provider's hosts to the harness's own program only; model calls do not pass DefenseClaw's egress proxy. The supervisor puts the real key in on the way.",
    frame: 8.2,
  },
  {
    at: 9.6,
    title: 'Anything else is refused',
    detail: "A program that ignores the proxy settings is refused by OpenShell, which files a connection request. DefenseClaw decides most requests itself and asks you about the rest, as the pack's approvals mode says: auto, triage or manual.",
    frame: 10.8,
  },
];

function runLayout(platform: Platform): SceneLayout {
  const top = 30;
  const height = 410;
  const packets: ScenePacket[] = [
    { path: 'a2h', start: 0.2, dur: 0.5, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'tool', start: 0.8, dur: 1.0, kind: 'dot', tone: 'connector', hold: 0, rest: [380, 236] },
    { path: 'tool', reverse: true, start: 2.3, dur: 0.9, kind: 'token', tone: 'allow', hold: 0.2 },
    { path: 'web', start: 3.9, dur: 1.0, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'allowed', start: 5.3, dur: 0.8, kind: 'dot', tone: 'allow', hold: 0 },
    { path: 'refused', start: 5.55, dur: 0.8, kind: 'token', tone: 'block', hold: 0.3, rest: [604, 274] },
    { path: 'model', start: 7.3, dur: 1.5, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'request', start: 10.2, dur: 0.9, kind: 'dot', tone: 'generic', hold: 0 },
    { path: 'pack', start: 10.9, dur: 0.5, kind: 'dot', tone: 'policy', hold: 0 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'hooks', at: 0.7 },
    { node: 'sup', at: 1.1 },
    { node: 'dcgw', at: 1.8 },
    { node: 'hooks', at: 3.2, tone: 'allow' },
    { node: 'sup', at: 4.15 },
    { node: 'dcgw', at: 4.9 },
    { node: 'sites', at: 6.1, tone: 'allow' },
    { node: 'blocked', at: 6.35, tone: 'block' },
    { node: 'sup', at: 7.55 },
    { node: 'model', at: 8.8 },
    { node: 'sup', at: 9.8, tone: 'block' },
    { node: 'dcgw', at: 11.1 },
  ];
  return {
    width: 840,
    height: 476,
    regions: places(top, height),
    nodes: [
      { id: 'agent', x: 50, y: 112, role: 'agent', size: 38, labelAt: 'right', title: 'Coding agent', detail: 'skip-permissions mode,\nand the programs it runs', note: 'Claude Code, Codex, Copilot CLI, OpenCode, Kiro CLI, Hermes Agent or Antigravity, working without stopping to ask. It sees only the project inside this sandbox.' },
      { id: 'hooks', x: 50, y: 214, role: 'connector', size: 34, labelAt: 'right', title: 'DefenseClaw hook', detail: 'asks before each tool call', note: 'The agent runs it inside the sandbox on every hook event. It sends the call to DefenseClaw on your computer and holds no policy of its own.' },
      { id: 'work', x: 50, y: 340, role: 'datastore', glyph: 'folder', size: 36, labelAt: 'right', title: 'Your project, inside', detail: 'Docker: mounted live\nMicroVM: a copy', note: 'With the Docker driver your folder is mounted live at /work/<folder>, secret files read as empty and .git/hooks and .git/config are read-only. A MicroVM mounts no host folders, so it (and any --copy run) works on a copy at /sandbox/work/<folder>.' },
      supervisor(300),
      { id: 'dcgw', x: 480, y: 250, role: 'gateway', form: 'hub', size: 54, labelAt: 'above', title: 'DefenseClaw gateway', detail: 'hook ingress :18971\negress proxy :18972', note: 'The sandbox reaches it only at host.openshell.internal, on the hook ingress (API port + 1) and the egress proxy (API port + 2); the API port itself is never reachable. On a managed computer a per-user sandbox daemon holds these ports and relays every call to the managed gateway.' },
      { id: 'pack', x: PC, y: 340, role: 'policy', size: 34, labelAt: 'right', title: 'Sandbox policy', detail: 'open, balanced or strict', note: "Each sandbox's own policy: its pack, your openshell settings, the run's options, the repository's policy (which can only tighten it) and your organization's limits." },
      { id: 'osgw', x: PC, y: 404, role: 'generic', glyph: 'server', size: 34, labelAt: 'right', title: 'OpenShell gateway', detail: GATEWAY_DETAIL[platform], note: 'Creates each sandbox from its harness image, with the network rules and credentials DefenseClaw asks for. Setup installs OpenShell and builds the images.' },
      { id: 'model', x: NET, y: 100, role: 'external', form: 'endpoint', glyph: 'brain', size: 32, labelAt: 'right', title: 'Model provider', detail: 'gets the real key', note: "OpenShell opens the model provider's hosts to the harness's own program only, around DefenseClaw's egress proxy, and adds the real key on the way." },
      { id: 'sites', x: NET, y: 196, role: 'external', form: 'endpoint', glyph: 'globe', size: 32, labelAt: 'right', title: 'Allowed sites', outcomes: [{ word: 'allow', tone: 'allow' }], note: 'Every site the web traffic reaches is decided and logged by the egress proxy.' },
      { id: 'blocked', x: NET, y: 290, role: 'external', form: 'endpoint', glyph: 'ban', size: 32, labelAt: 'right', title: 'Refused sites', outcomes: [{ word: 'block', tone: 'block' }], note: 'This machine, private networks, the blocklist feed (paste sites, file drops, tunnels) and your block lists. The agent gets a 403 that says why; you can unblock most of them.' },
    ],
    paths: [
      { id: 'a2h', from: 'agent', to: 'hooks', style: 'live', curve: 'bumpY', points: [[50, 133], [50, 195]] },
      { id: 'model', from: 'agent', to: 'model', curve: 'bumpX', points: [[P, 100], [658, 100]], label: 'model calls, direct', labelAt: [480, 90] },
      { id: 'web', from: 'agent', to: 'dcgw', curve: 'bumpX', points: [[P, 124], [445, 244]], label: 'web', labelAt: [340, 160] },
      { id: 'tool', from: 'hooks', to: 'dcgw', style: 'live', curve: 'bumpX', points: [[P, 214], [444, 256]], label: 'tool call', labelAt: [348, 252] },
      { id: 'request', from: 'sup', to: 'dcgw', style: 'reply', curve: 'bumpX', points: [[322, 300], [452, 272]], label: 'request', labelAt: [370, 304] },
      { id: 'allowed', from: 'dcgw', to: 'sites', curve: 'bumpX', points: [[517, 244], [658, 196]] },
      { id: 'refused', from: 'dcgw', to: 'blocked', style: 'block', curve: 'bumpX', points: [[516, 258], [658, 290]] },
      { id: 'pack', from: 'pack', to: 'dcgw', style: 'reply', curve: 'bumpY', points: [[PC + 10, 323], [462, 284]] },
      { id: 'starts', from: 'osgw', to: 'sup', style: 'setup', curve: 'natural', points: [[PC - 19, 404], [344, 392], [312, 316]], label: 'starts it', labelAt: [352, 420] },
    ],
    texts: [
      { x: 30, y: 78, text: DRIVER_TEXT[platform] },
      { x: WALL.x + WALL.w / 2, y: 464, text: 'OpenShell supervisor: the only way out', anchor: 'middle', tone: 'text', size: 12 },
    ],
    packets,
    pulses,
    order: ['agent', 'hooks', 'work', 'sup', 'dcgw', 'pack', 'osgw', 'model', 'sites', 'blocked'],
  };
}

// ---------- Credentials ----------

const CRED_STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'Bound to one host',
    detail: 'defenseclaw sandbox vault add NAME --host HOST stores the value in your vault, typed with echo off. The host is the only place it is ever sent.',
    frame: 0.6,
  },
  {
    at: 1.4,
    title: 'Given to the sandbox at start',
    detail: 'sandbox run --vault NAME gives the value to OpenShell for this sandbox. A sandbox keeps the secrets it was created with.',
    frame: 2.4,
  },
  {
    at: 3.6,
    title: 'The agent holds a placeholder',
    detail: 'Inside, $NAME is a placeholder. The agent uses it as usual, in a header.',
    frame: 4.0,
  },
  {
    at: 4.6,
    title: 'Swapped only on its host',
    detail: 'OpenShell puts the real value in on the way to the bound host. Sent anywhere else, the placeholder is a meaningless string.',
    frame: 5.6,
  },
  {
    at: 8.4,
    title: 'A key in a prompt is moved aside',
    detail: "A key of a well-known shape in a prompt, a tool call, a tool's output or the agent's reply is moved into your vault before DefenseClaw checks, records or forwards the call. No sandbox gets it until you run sandbox vault confirm.",
    frame: 9.4,
  },
];

function credentialLayout(): SceneLayout {
  const top = 30;
  const height = 412;
  const packets: ScenePacket[] = [
    { path: 'v2o', start: 1.5, dur: 0.6, kind: 'dot', tone: 'datastore', hold: 0 },
    { path: 'start', start: 2.2, dur: 0.8, kind: 'dot', tone: 'datastore', hold: 0 },
    { at: [150, 296], start: 3.6, dur: 3.4, kind: 'chip', tone: 'agent', mono: true, text: '$STRIPE_API_KEY', rest: [150, 296] },
    // The placeholder reaches the wall, and the real value leaves it.
    { path: 'secret', start: 4.7, dur: 0.5, kind: 'dot', tone: 'agent', hold: 0, span: [0.02, 0.06] },
    { path: 'secret', start: 5.25, dur: 1.2, kind: 'dot', tone: 'allow', hold: 0, span: [0.1, 0.97] },
    { path: 'other', start: 5.0, dur: 1.6, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'keyseen', start: 8.5, dur: 0.9, kind: 'dot', tone: 'connector', hold: 0 },
    { path: 'd2v', start: 9.5, dur: 0.5, kind: 'dot', tone: 'datastore', hold: 0 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'vault', at: 0.3 },
    { node: 'osgw', at: 2.1 },
    { node: 'sup', at: 3.0 },
    { node: 'agent', at: 3.7 },
    { node: 'sup', at: 5.2, tone: 'allow' },
    { node: 'secret', at: 6.45, tone: 'allow' },
    { node: 'other', at: 6.6 },
    { node: 'dcgw', at: 9.4 },
    { node: 'vault', at: 10.0 },
  ];
  return {
    width: 840,
    height: 476,
    regions: places(top, height),
    nodes: [
      { id: 'hooks', x: 50, y: 100, role: 'connector', size: 34, labelAt: 'right', title: 'DefenseClaw hook', detail: 'sees each prompt and tool call', note: "Every hook call (your prompt, a tool call, a tool's output, the agent's reply) passes DefenseClaw before it is checked, recorded or forwarded." },
      { id: 'agent', x: 50, y: 352, role: 'agent', size: 38, labelAt: 'right', title: 'Coding agent', detail: '$STRIPE_API_KEY: a placeholder\nthe model key: a placeholder\nyour vault: not there\nsecret files: hidden', note: 'Inside the sandbox the agent uses $NAME as usual, in a header, but it never holds the value. Sent anywhere but its host, a placeholder is a meaningless string.' },
      supervisor(236),
      { id: 'dcgw', x: PC, y: 100, role: 'gateway', form: 'hub', size: 44, labelAt: 'right', title: 'DefenseClaw gateway', detail: 'moves a key it sees aside', note: 'A key of a well-known shape (Anthropic, OpenAI, GitHub, Slack, Stripe, Google) in any hook call is moved into your vault and removed from the call first. On a managed computer the managed gateway never receives a value.' },
      { id: 'vault', x: PC, y: 176, role: 'datastore', glyph: 'keyRound', size: 34, labelAt: 'right', title: 'Your vault', detail: 'sealed by your keychain', note: 'One file readable by your account only (mode 0600). When the macOS Keychain or the Secret Service is usable, every value is encrypted to a key kept there. It is never mounted into a sandbox.' },
      { id: 'osgw', x: PC, y: 248, role: 'generic', glyph: 'server', size: 34, labelAt: 'right', title: 'OpenShell gateway', detail: 'holds the real values', note: "When a sandbox starts it gets that sandbox's credentials: the model key you chose and each --vault secret, each bound to its host." },
      { id: 'secret', x: NET, y: 300, role: 'external', form: 'endpoint', glyph: 'lock', size: 30, labelAt: 'right', title: "The secret's host", detail: 'api.stripe.com, say', note: 'The one host a vault secret is bound to. Any program in the sandbox can use the secret against it; nothing else gets the value.' },
      { id: 'model', x: NET, y: 350, role: 'external', form: 'endpoint', glyph: 'brain', size: 30, labelAt: 'right', title: 'Model provider', detail: 'for the harness only', note: "The model key is opened only on the provider's endpoints and only to the harness's own program." },
      { id: 'other', x: NET, y: 400, role: 'external', form: 'endpoint', glyph: 'globe', size: 30, labelAt: 'right', title: 'Any other host', detail: 'gets a placeholder', note: 'A placeholder sent anywhere else is just a string.' },
    ],
    paths: [
      { id: 'runs', from: 'agent', to: 'hooks', curve: 'bumpY', points: [[50, 331], [50, 119]], label: 'runs', labelAt: [58, 226], labelAnchor: 'start' },
      { id: 'keyseen', from: 'hooks', to: 'dcgw', style: 'live', curve: 'bumpX', points: [[P, 100], [369, 100]], label: 'key seen', labelAt: [336, 90] },
      { id: 'd2v', from: 'dcgw', to: 'vault', curve: 'bumpY', points: [[PC, 132], [PC, 157]] },
      { id: 'v2o', from: 'vault', to: 'osgw', curve: 'bumpY', points: [[PC, 195], [PC, 229]] },
      { id: 'start', from: 'osgw', to: 'sup', style: 'setup', curve: 'bumpX', points: [[PC - 19, 248], [322, 238]], label: 'at start', labelAt: [352, 270] },
      { id: 'secret', from: 'agent', to: 'secret', style: 'live', curve: 'bumpX', points: [[P, 316], [659, 300]], label: 'value swapped in', labelAt: [480, 300] },
      { id: 'model', from: 'agent', to: 'model', curve: 'bumpX', points: [[P, 352], [659, 350]], label: 'real key added', labelAt: [480, 342] },
      { id: 'other', from: 'agent', to: 'other', style: 'reply', curve: 'bumpX', points: [[P, 388], [659, 400]], label: 'placeholder only', labelAt: [480, 386] },
    ],
    texts: [{ x: WALL.x + WALL.w / 2, y: 464, text: 'OpenShell supervisor: swaps a placeholder only where it may go', anchor: 'middle', tone: 'text', size: 12 }],
    packets,
    pulses,
    order: ['hooks', 'agent', 'sup', 'dcgw', 'vault', 'osgw', 'secret', 'model', 'other'],
  };
}

// ---------- Your files ----------

const FILE_STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'Docker mounts it live',
    detail: 'A pre-session snapshot for undo, then your folder is mounted live at /work/<folder>. Secret files read as empty; .git/hooks and .git/config are read-only.',
    frame: 0.9,
  },
  {
    at: 1.8,
    title: 'Keep or undo',
    detail: 'The review flags files that can run code. Keep the changes, undo everything, or show the diff; sandbox undo works later too.',
    frame: 2.6,
  },
  {
    at: 3.6,
    title: 'A MicroVM works on a copy',
    detail: 'A shallow git clone plus your working tree, with secret files held back. Nothing reaches your folder until you bring it back.',
    frame: 4.5,
  },
  {
    at: 5.4,
    title: 'Pull, review, then choose',
    detail: 'The work comes back as git objects and the changed files are scanned first: apply (3-way), a branch, a patch file, or skip and pull later.',
    frame: 6.3,
  },
  {
    at: 7.2,
    title: 'Both are recorded',
    detail: 'Every snapshot, mask, upload, review, pull and undo goes to the audit log and your telemetry.',
    frame: 7.9,
  },
];

function filesLayout(): SceneLayout {
  const M = 64; // mount lane column
  const C = 474; // copy lane column
  const rows = [96, 190, 284, 378];
  const lane = (side: 'm' | 'c') => (side === 'm' ? M : C);
  const seg = (side: 'm' | 'c', i: number) => ({
    id: `${side}${i}`,
    from: `${side}-${['folder', 'in', 'work', 'end'][i]}`,
    to: `${side}-${['folder', 'in', 'work', 'end'][i + 1]}`,
    style: 'live' as const,
    curve: 'bumpY' as const,
    points: [
      [lane(side), rows[i] + 20],
      [lane(side), rows[i + 1] - 20],
    ] as [number, number][],
  });
  const walk = (side: 'm' | 'c', t: number): ScenePacket[] => [0, 1, 2].map((i) => ({ path: `${side}${i}`, start: t + i * 0.6, dur: 0.5, kind: 'dot' as const, tone: 'datastore' as const, hold: 0 }));
  return {
    width: 840,
    height: 540,
    regions: [
      { id: 'z-mount', x: 12, y: 30, w: 400, h: 400, label: 'Docker driver: mounted live', glyph: 'folder' },
      { id: 'z-copy', x: 428, y: 30, w: 400, h: 400, label: 'A MicroVM, or --copy: a copy', glyph: 'copy' },
    ],
    nodes: [
      { id: 'm-folder', x: M, y: rows[0], role: 'datastore', glyph: 'folder', size: 36, labelAt: 'right', mono: false, title: 'Your project folder', detail: '~/code/myapp' },
      { id: 'm-in', x: M, y: rows[1], role: 'generic', glyph: 'history', size: 36, labelAt: 'right', title: 'Snapshot, then mount', detail: 'a pre-session snapshot for undo,\nthen live at /work/<folder>', note: 'In a git project the snapshot covers the working tree, HEAD, branch and staging area. Files git ignores are not in it.' },
      { id: 'm-work', x: M, y: rows[2], role: 'agent', size: 36, labelAt: 'right', title: 'The agent works in place', detail: 'secret files read as empty;\n.git/hooks and .git/config read-only' },
      { id: 'm-end', x: M, y: rows[3], role: 'decision', form: 'gate', glyph: 'gitBranch', size: 36, labelAt: 'right', title: 'Keep or undo', detail: 'the review flags files that can run\ncode; undo restores the snapshot', note: 'Keep changes? [Y] keep, [u] undo everything, [d] show diff. sandbox undo works later too.' },
      { id: 'c-folder', x: C, y: rows[0], role: 'datastore', glyph: 'folder', size: 36, labelAt: 'right', title: 'Your project folder', detail: '~/code/myapp' },
      { id: 'c-in', x: C, y: rows[1], role: 'generic', glyph: 'copy', size: 36, labelAt: 'right', title: 'Copied in', detail: 'a shallow git clone plus your\nworking tree; secret files held back', note: 'Up to openshell.workdir.max_upload_mb. A MicroVM mounts no host folders, so every MicroVM run works on a copy.' },
      { id: 'c-work', x: C, y: rows[2], role: 'agent', size: 36, labelAt: 'right', title: 'The agent works on the copy', detail: 'nothing reaches your folder\nuntil you bring it back' },
      { id: 'c-end', x: C, y: rows[3], role: 'decision', form: 'gate', glyph: 'gitBranch', size: 36, labelAt: 'right', title: 'Pull, review, then choose', detail: 'apply (3-way), a branch, a patch\nfile, or skip and pull later', note: 'The work comes back as git objects and the changed files are scanned first. sandbox undo reverts the last pull --apply.' },
      { id: 'rec', x: 400, y: 486, role: 'datastore', form: 'store', labelAt: 'right', title: 'Recorded', detail: 'every snapshot, mask, upload, review, pull and undo:\nin the audit log and your telemetry', note: 'Workspace records (log.sandbox.workspace) count files and lines and list up to 64 project-relative paths. A record that flags files able to run code is always kept in local SQLite.' },
    ],
    paths: [
      seg('m', 0),
      seg('m', 1),
      seg('m', 2),
      seg('c', 0),
      seg('c', 1),
      seg('c', 2),
      { id: 'm-rec', from: 'm-end', to: 'rec', style: 'reply', curve: 'natural', points: [[M, rows[3] + 22], [150, 470], [377, 484]] },
      { id: 'c-rec', from: 'c-end', to: 'rec', style: 'reply', curve: 'natural', points: [[C, rows[3] + 22], [440, 446], [412, 461]] },
    ],
    packets: [
      ...walk('m', 0.2),
      { path: 'm-rec', start: 2.4, dur: 0.9, kind: 'dot', tone: 'datastore', hold: 0 },
      ...walk('c', 3.7),
      { path: 'c-rec', start: 7.3, dur: 0.6, kind: 'dot', tone: 'datastore', hold: 0 },
    ],
    pulses: [
      { node: 'm-in', at: 0.7 },
      { node: 'm-end', at: 1.9 },
      { node: 'c-in', at: 4.2 },
      { node: 'c-end', at: 5.4 },
      { node: 'rec', at: 3.3 },
      { node: 'rec', at: 7.9 },
    ],
  };
}

const RUN_CAPTION: Record<Platform, string> = {
  any: "How a sandbox runs. Its only way out is OpenShell's supervisor: tool calls go to DefenseClaw's hook ingress and web traffic to its egress proxy, while model calls go straight to the provider with the real key added by OpenShell. DefenseClaw's API port is never reachable from a sandbox.",
  linux:
    "A Linux sandbox. By default it is a Docker container with your folder mounted live; with KVM it can be a MicroVM that works on a copy. Tool calls and web traffic go through DefenseClaw; model calls go straight to the provider, opened by OpenShell for the harness's own program.",
  macos:
    "A Mac sandbox. By default it runs on Docker Desktop with your folder mounted live; a MicroVM, if you choose one, works on a copy you pull back. Tool calls and web traffic go through DefenseClaw; model calls go straight to the provider, opened by OpenShell for the harness's own program.",
};

const RUN_TITLE: Record<Platform, string> = {
  any: 'How an OpenShell sandbox runs',
  linux: 'An OpenShell sandbox on Linux',
  macos: 'An OpenShell sandbox on a Mac',
};

function runView(platform: Platform, caption?: string): SceneView {
  return {
    label: 'How it runs',
    title: RUN_TITLE[platform],
    caption: caption ?? RUN_CAPTION[platform],
    wide: runLayout(platform),
    loop: 12.4,
    steps: RUN_STEPS,
  };
}

// One platform's view, for the Linux and macOS set-up pages.
export function OpenShellSandbox({ platform = 'any', caption }: { platform?: Platform; caption?: string }) {
  const v = runView(platform, caption);
  return <Scene id={`osb-${platform}`} {...v} />;
}

// The whole picture, for the sandboxes overview: how it runs, where the
// credentials live, and how your project gets in and out.
export function OpenShellDeepDive() {
  const views: SceneView[] = [
    runView('any'),
    {
      label: 'Credentials',
      title: 'Where sandbox credentials live',
      caption: 'Where credentials live. Real values stay outside the sandbox: the agent holds placeholders, and OpenShell swaps one for its value only on the way to where it may go. A key that shows up in a hook call is moved into your vault before anything else sees it.',
      wide: credentialLayout(),
      loop: 11,
      steps: CRED_STEPS,
    },
    {
      label: 'Your files',
      title: 'How your project gets in and out',
      caption: 'How your project gets in and back out. The driver decides: Docker mounts your folder live and you keep or undo the changes; a MicroVM, or any --copy run, works on a copy you pull back. Both are recorded.',
      wide: filesLayout(),
      loop: 9,
      steps: FILE_STEPS,
    },
  ];
  return <SceneViews id="openshell" views={views} label="View" />;
}
