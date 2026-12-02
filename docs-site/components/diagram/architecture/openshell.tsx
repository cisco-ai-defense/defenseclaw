import { Blueprint, BlueprintViews, type BlueprintView, type BpLayout, type BpWalk } from '../blueprint';

// OpenShell sandboxes, drawn from internal/openshell (manager, profiles,
// egress, workspace, driver.go), internal/config/openshell.go (the hook
// ingress is the API port + 1, the egress proxy + 2), internal/vault and
// the sandboxes pages. Three columns: the sandbox, your computer, the
// internet. The thin band on the sandbox's right edge is OpenShell's
// supervisor: every way out crosses it.

type Platform = 'any' | 'linux' | 'macos';

const COLS = {
  sandbox: { x: 12, w: 296 },
  computer: { x: 332, w: 280 },
  internet: { x: 636, w: 192 },
};
const NODE = {
  sandbox: { x: 28, w: 248 },
  computer: { x: 384, w: 212 },
  internet: { x: 644, w: 176 },
};
const SANDBOX_RIGHT = NODE.sandbox.x + NODE.sandbox.w; // 276
const BAND = { x: 300, w: 16 };
const BAND_RIGHT = BAND.x + BAND.w; // 316
const PC_LEFT = NODE.computer.x; // 384
const PC_RIGHT = NODE.computer.x + NODE.computer.w; // 596
const NET_LEFT = NODE.internet.x; // 644

function frames(top: number, height: number, sandboxLabel = 'Sandbox'): BpLayout['zones'] {
  return [
    { id: 'z-sandbox', x: COLS.sandbox.x, y: top, w: COLS.sandbox.w, h: height, tone: 'untrusted', label: sandboxLabel },
    { id: 'z-computer', x: COLS.computer.x, y: top, w: COLS.computer.w, h: height, tone: 'trusted', label: 'Your computer' },
    { id: 'z-internet', x: COLS.internet.x, y: top, w: COLS.internet.w, h: height, tone: 'external', label: 'Internet' },
  ];
}

const SUPERVISOR_NOTE =
  'OpenShell builds the room: the workload runs as your uid with no capabilities, held in by Landlock and seccomp, with no network of its own. Every way out passes the supervisor, which also puts real credentials in place of placeholders, only where they may go.';

function band(top: number, bottom: number) {
  return {
    id: 'sup',
    x: BAND.x,
    y: top,
    w: BAND.w,
    h: bottom - top,
    kind: 'generic' as const,
    title: 'OpenShell supervisor',
    detail: 'the only way out',
    note: SUPERVISOR_NOTE,
    content: <span />,
  };
}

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

// View 1: how it runs, and every way out.
function runLayout(platform: Platform): BpLayout {
  const top = 46;
  const height = 388;
  return {
    width: 840,
    height: 470,
    loop: 9,
    zones: frames(top, height),
    texts: [
      { x: NODE.sandbox.x, y: 78, text: DRIVER_TEXT[platform], size: 11.5, weight: 560 },
      { x: BAND.x + BAND.w / 2, y: 456, text: 'OpenShell supervisor: the only way out', anchor: 'middle', size: 11.5, weight: 650, tone: 'text' },
    ],
    nodes: [
      {
        id: 'agent',
        x: NODE.sandbox.x,
        y: 90,
        w: NODE.sandbox.w,
        h: 74,
        kind: 'agent',
        title: 'Coding agent',
        detail: 'skip-permissions mode,\nand the programs it runs',
        note: 'Claude Code, Codex, Copilot CLI, OpenCode, Kiro CLI, Hermes Agent or Antigravity, working without stopping to ask. It sees only the project inside this sandbox.',
      },
      {
        id: 'hooks',
        x: NODE.sandbox.x,
        y: 192,
        w: NODE.sandbox.w,
        h: 56,
        kind: 'connector',
        title: 'DefenseClaw hook',
        detail: 'asks before each tool call',
        note: 'The agent runs it inside the sandbox on every hook event. It sends the call to DefenseClaw on your computer and holds no policy of its own.',
      },
      {
        id: 'work',
        x: NODE.sandbox.x,
        y: 300,
        w: NODE.sandbox.w,
        h: 74,
        kind: 'datastore',
        icon: 'folder',
        title: 'Your project, inside',
        detail: 'Docker: mounted live\nMicroVM: a copy',
        note: 'With the Docker driver your folder is mounted live at /work/<folder>, secret files read as empty and .git/hooks and .git/config are read-only. A MicroVM mounts no host folders, so it (and any --copy run) works on a copy at /sandbox/work/<folder>.',
      },
      band(70, 420),
      {
        id: 'dcgw',
        x: PC_LEFT,
        y: 124,
        w: NODE.computer.w,
        h: 150,
        kind: 'gateway',
        title: 'DefenseClaw gateway',
        detail: 'hook ingress :18971\negress proxy :18972\nthe same checks as\noutside the sandbox',
        note: 'The sandbox reaches it only at host.openshell.internal, on the hook ingress (API port + 1) and the egress proxy (API port + 2); the API port itself is never reachable. On a managed computer a per-user sandbox daemon holds these ports and relays every call to the managed gateway.',
      },
      {
        id: 'pack',
        x: PC_LEFT,
        y: 294,
        w: NODE.computer.w,
        h: 56,
        kind: 'policy',
        title: 'Sandbox policy',
        detail: 'open, balanced or strict',
        note: "Each sandbox's own policy: its pack, your openshell settings, the run's options, the repository's policy (which can only tighten it) and your organization's limits.",
      },
      {
        id: 'osgw',
        x: PC_LEFT,
        y: 364,
        w: NODE.computer.w,
        h: 58,
        kind: 'generic',
        icon: 'server',
        title: 'OpenShell gateway',
        detail: GATEWAY_DETAIL[platform],
        note: 'Creates each sandbox from its harness image, with the network rules and credentials DefenseClaw asks for. Setup installs OpenShell and builds the images.',
      },
      {
        id: 'model',
        x: NET_LEFT,
        y: 72,
        w: NODE.internet.w,
        h: 56,
        kind: 'external',
        title: 'Model provider',
        detail: 'gets the real key',
        note: "OpenShell opens the model provider's hosts to the harness's own program only, around DefenseClaw's egress proxy, and adds the real key on the way.",
      },
      {
        id: 'sites',
        x: NET_LEFT,
        y: 150,
        w: NODE.internet.w,
        h: 66,
        kind: 'external',
        title: 'Allowed sites',
        outcomes: [{ word: 'allow', tone: 'allow' }],
        note: 'Every site the web traffic reaches is decided and logged by the egress proxy.',
      },
      {
        id: 'blocked',
        x: NET_LEFT,
        y: 230,
        w: NODE.internet.w,
        h: 66,
        kind: 'external',
        title: 'Refused sites',
        outcomes: [{ word: 'block', tone: 'block' }],
        note: 'This machine, private networks, the blocklist feed (paste sites, file drops, tunnels) and your block lists. The agent gets a 403 that says why; you can unblock most of them.',
      },
    ],
    edges: [
      { from: 'agent', to: 'hooks', points: [[152, 164], [152, 192]] },
      { from: 'agent', to: 'model', points: [[SANDBOX_RIGHT, 100], [NET_LEFT, 100]], label: 'model calls, direct', labelAt: [492, 100], labelOn: 'trusted' },
      { from: 'agent', to: 'dcgw', points: [[SANDBOX_RIGHT, 146], [PC_LEFT, 146]], label: 'web', labelAt: [350, 146] },
      { from: 'hooks', to: 'dcgw', points: [[SANDBOX_RIGHT, 216], [PC_LEFT, 216]], label: 'tool call', labelAt: [350, 216] },
      { from: 'sup', to: 'dcgw', points: [[BAND_RIGHT, 252], [PC_LEFT, 252]], label: 'request', labelAt: [350, 252], style: 'dashed' },
      { from: 'dcgw', to: 'sites', points: [[PC_RIGHT, 183], [NET_LEFT, 183]] },
      { from: 'dcgw', to: 'blocked', points: [[PC_RIGHT, 262], [NET_LEFT, 262]], style: 'block' },
      { from: 'pack', to: 'dcgw', points: [[490, 294], [490, 274]], style: 'dashed' },
      { from: 'osgw', to: 'sup', points: [[PC_LEFT, 393], [BAND_RIGHT, 393]], label: 'starts it', labelAt: [350, 393], style: 'dotted' },
    ],
    packets: [
      { route: [[SANDBOX_RIGHT, 216], [PC_LEFT, 216]], start: 0.3 },
      { route: [[SANDBOX_RIGHT, 146], [PC_LEFT, 146]], start: 2.6 },
      { route: [[PC_RIGHT, 183], [NET_LEFT, 183]], start: 3.4 },
      { route: [[SANDBOX_RIGHT, 100], [NET_LEFT, 100]], start: 5.4, tone: 'runtime' },
    ],
  };
}

const RUN_WALKS: BpWalk[] = [
  {
    label: 'A tool call',
    steps: [
      {
        title: 'The hook runs first',
        text: "Before each tool call the agent runs DefenseClaw's hook, inside the sandbox.",
        nodes: ['agent', 'hooks'],
        edges: [['agent', 'hooks']],
      },
      {
        title: 'It asks DefenseClaw',
        text: 'The hook sends the call through the supervisor to the hook ingress on your computer, at host.openshell.internal (port 18971 by default).',
        nodes: ['hooks', 'sup', 'dcgw'],
        edges: [['hooks', 'dcgw']],
      },
      {
        title: 'The same checks as outside',
        text: 'The gateway applies the same rule packs, guardrails and judge as for an agent on your machine. The tool runs only if it allows it; blocks and asks appear in the activity feed.',
        nodes: ['dcgw'],
      },
    ],
  },
  {
    label: 'A web request',
    steps: [
      {
        title: 'Through the egress proxy',
        text: "HTTPS_PROXY and HTTP_PROXY point every program at DefenseClaw's egress proxy (port 18972 by default).",
        nodes: ['agent', 'sup', 'dcgw'],
        edges: [['agent', 'dcgw']],
      },
      {
        title: "Decided by this sandbox's policy",
        text: "The first check that matches decides: safety checks, your organization's lists, your block list, your unblocks and allow list, the blocklist feed, then the network profile.",
        nodes: ['dcgw', 'pack'],
        edges: [['pack', 'dcgw']],
      },
      {
        title: 'Allowed or refused',
        text: 'An allowed site is reached and logged with its bytes and duration. A refused one gets a 403 whose body tells the agent why.',
        nodes: ['dcgw', 'sites', 'blocked'],
        edges: [['dcgw', 'sites'], ['dcgw', 'blocked']],
      },
    ],
  },
  {
    label: 'A model call',
    steps: [
      {
        title: 'Straight to the provider',
        text: "OpenShell opens the model provider's hosts to the harness's own program only. Model calls do not pass DefenseClaw's egress proxy.",
        nodes: ['agent', 'sup', 'model'],
        edges: [['agent', 'model']],
      },
      {
        title: 'The real key is added outside',
        text: 'The agent holds a placeholder. The supervisor puts the real key in on the way to the provider, and refuses any request whose body carries a placeholder.',
        nodes: ['sup', 'model'],
        edges: [['agent', 'model']],
      },
    ],
  },
  {
    label: 'Anything else',
    steps: [
      {
        title: 'Refused by OpenShell',
        text: 'A program that ignores the proxy settings is refused by OpenShell, which files a connection request.',
        nodes: ['agent', 'sup'],
      },
      {
        title: 'DefenseClaw decides, or asks you',
        text: "DefenseClaw decides most requests itself and asks you about the rest, as the pack's approvals mode says: auto, triage or manual.",
        nodes: ['sup', 'dcgw', 'pack'],
        edges: [['sup', 'dcgw'], ['pack', 'dcgw']],
      },
    ],
  },
];

// View 2: where credentials live, and what the agent can see.
function credentialLayout(): BpLayout {
  const top = 46;
  const height = 410;
  return {
    width: 840,
    height: 500,
    loop: 9,
    zones: frames(top, height),
    texts: [{ x: BAND.x + BAND.w / 2, y: 478, text: 'OpenShell supervisor: swaps a placeholder only where it may go', anchor: 'middle', size: 11.5, weight: 650, tone: 'text' }],
    nodes: [
      {
        id: 'hooks',
        x: NODE.sandbox.x,
        y: 74,
        w: NODE.sandbox.w,
        h: 56,
        kind: 'connector',
        title: 'DefenseClaw hook',
        detail: 'sees each prompt and tool call',
        note: "Every hook call (your prompt, a tool call, a tool's output, the agent's reply) passes DefenseClaw before it is checked, recorded or forwarded.",
      },
      {
        id: 'agent',
        x: NODE.sandbox.x,
        y: 270,
        w: NODE.sandbox.w,
        h: 170,
        kind: 'agent',
        title: 'Coding agent',
        detail: '$STRIPE_API_KEY: a placeholder\nthe model key: a placeholder\nyour vault: not there\nsecret files: hidden',
        note: 'Inside the sandbox the agent uses $NAME as usual, in a header, but it never holds the value. Sent anywhere but its host, a placeholder is a meaningless string.',
      },
      band(64, 452),
      {
        id: 'dcgw',
        x: PC_LEFT,
        y: 70,
        w: NODE.computer.w,
        h: 58,
        kind: 'gateway',
        title: 'DefenseClaw gateway',
        detail: 'moves a key it sees aside',
        note: 'A key of a well-known shape (Anthropic, OpenAI, GitHub, Slack, Stripe, Google) in any hook call is moved into your vault and removed from the call first. On a managed computer the managed gateway never receives a value.',
      },
      {
        id: 'vault',
        x: PC_LEFT,
        y: 148,
        w: NODE.computer.w,
        h: 58,
        kind: 'datastore',
        icon: 'keyRound',
        title: 'Your vault',
        detail: 'sealed by your keychain',
        note: 'One file readable by your account only (mode 0600). When the macOS Keychain or the Secret Service is usable, every value is encrypted to a key kept there. It is never mounted into a sandbox.',
      },
      {
        id: 'osgw',
        x: PC_LEFT,
        y: 226,
        w: NODE.computer.w,
        h: 58,
        kind: 'generic',
        icon: 'server',
        title: 'OpenShell gateway',
        detail: 'holds the real values',
        note: "When a sandbox starts it gets that sandbox's credentials: the model key you chose and each --vault secret, each bound to its host.",
      },
      {
        id: 'secret',
        x: NET_LEFT,
        y: 284,
        w: NODE.internet.w,
        h: 52,
        kind: 'external',
        title: "The secret's host",
        detail: 'api.stripe.com, say',
        note: 'The one host a vault secret is bound to. Any program in the sandbox can use the secret against it; nothing else gets the value.',
      },
      {
        id: 'model',
        x: NET_LEFT,
        y: 340,
        w: NODE.internet.w,
        h: 52,
        kind: 'external',
        title: 'Model provider',
        detail: 'for the harness only',
        note: "The model key is opened only on the provider's endpoints and only to the harness's own program.",
      },
      {
        id: 'other',
        x: NET_LEFT,
        y: 396,
        w: NODE.internet.w,
        h: 52,
        kind: 'external',
        title: 'Any other host',
        detail: 'gets a placeholder',
        note: 'A placeholder sent anywhere else is just a string.',
      },
    ],
    edges: [
      { from: 'agent', to: 'hooks', points: [[152, 270], [152, 130]], label: 'runs', labelAt: [152, 200] },
      { from: 'hooks', to: 'dcgw', points: [[SANDBOX_RIGHT, 100], [PC_LEFT, 100]], label: 'key seen', labelAt: [350, 100] },
      { from: 'dcgw', to: 'vault', points: [[490, 128], [490, 148]] },
      { from: 'vault', to: 'osgw', points: [[490, 206], [490, 226]] },
      { from: 'osgw', to: 'sup', points: [[PC_LEFT, 255], [BAND_RIGHT, 255]], label: 'at start', labelAt: [350, 255], style: 'dotted' },
      { from: 'agent', to: 'secret', points: [[SANDBOX_RIGHT, 310], [NET_LEFT, 310]], label: 'value swapped in', labelAt: [492, 310], labelOn: 'trusted' },
      { from: 'agent', to: 'model', points: [[SANDBOX_RIGHT, 366], [NET_LEFT, 366]], label: 'real key added', labelAt: [492, 366], labelOn: 'trusted' },
      { from: 'agent', to: 'other', points: [[SANDBOX_RIGHT, 422], [NET_LEFT, 422]], label: 'placeholder only', labelAt: [492, 422], labelOn: 'trusted', style: 'dashed' },
    ],
    packets: [
      { route: [[SANDBOX_RIGHT, 310], [NET_LEFT, 310]], start: 0.4, tone: 'runtime' },
      { route: [[SANDBOX_RIGHT, 366], [NET_LEFT, 366]], start: 3.4, tone: 'runtime' },
      { route: [[SANDBOX_RIGHT, 100], [PC_LEFT, 100]], start: 6.2 },
    ],
  };
}

const CREDENTIAL_WALKS: BpWalk[] = [
  {
    label: 'Use a vault secret',
    steps: [
      {
        title: 'You add it, bound to one host',
        text: 'defenseclaw sandbox vault add NAME --host HOST stores the value in your vault, typed with echo off. The host is the only place it is ever sent.',
        nodes: ['vault'],
      },
      {
        title: 'The sandbox gets it when it starts',
        text: 'sandbox run --vault NAME gives the value to OpenShell for this sandbox. A sandbox keeps the secrets it was created with.',
        nodes: ['vault', 'osgw', 'sup'],
        edges: [['vault', 'osgw'], ['osgw', 'sup']],
      },
      {
        title: 'The agent holds a placeholder',
        text: 'Inside, $NAME is a placeholder. The agent uses it as usual, in a header.',
        nodes: ['agent'],
      },
      {
        title: 'Swapped only on its host',
        text: 'OpenShell puts the real value in on the way to the bound host. Sent anywhere else, the placeholder is a meaningless string.',
        nodes: ['agent', 'sup', 'secret', 'other'],
        edges: [['agent', 'secret'], ['agent', 'other']],
      },
    ],
  },
  {
    label: 'A key in a prompt',
    steps: [
      {
        title: 'A key shows up in a hook call',
        text: "A prompt, a tool call, a tool's output or the agent's reply holds a key of a well-known shape.",
        nodes: ['agent', 'hooks'],
        edges: [['agent', 'hooks']],
      },
      {
        title: 'DefenseClaw moves it into your vault',
        text: 'The value is removed from the call before DefenseClaw checks, records or forwards it. A stopped prompt leaves it unconfirmed; a key the model saw is marked exposed: rotate.',
        nodes: ['hooks', 'dcgw', 'vault'],
        edges: [['hooks', 'dcgw'], ['dcgw', 'vault']],
      },
      {
        title: 'Nothing uses it until you say so',
        text: 'No sandbox gets a captured secret until you run sandbox vault confirm, or, for an exposed one, rotate it with its issuer and run sandbox vault replace.',
        nodes: ['vault'],
      },
    ],
  },
];

// View 3: the project in and out, by driver.
function filesLayout(): BpLayout {
  const lane = (side: 'mount' | 'copy') => (side === 'mount' ? 32 : 446);
  const w = 362;
  const node = (id: string, side: 'mount' | 'copy', y: number, h: number, title: string, detail: string, kind: 'datastore' | 'generic' | 'agent' | 'decision' | 'operator', icon?: 'folder' | 'copy' | 'history' | 'undo2', note?: string) => ({
    id,
    x: lane(side),
    y,
    w,
    h,
    kind,
    icon,
    title,
    detail,
    note,
  });
  const cx = (side: 'mount' | 'copy') => lane(side) + w / 2;
  return {
    width: 840,
    height: 548,
    zones: [
      { id: 'z-mount', x: 12, y: 40, w: 402, h: 420, tone: 'plain', label: 'Docker driver: mounted live' },
      { id: 'z-copy', x: 426, y: 40, w: 402, h: 420, tone: 'plain', label: 'A MicroVM, or --copy: a copy' },
    ],
    nodes: [
      node('m-folder', 'mount', 70, 56, 'Your project folder', '~/code/myapp', 'datastore', 'folder'),
      node('m-in', 'mount', 154, 74, 'Snapshot, then mount', 'a pre-session snapshot for undo,\nthen live at /work/<folder>', 'generic', 'history', 'In a git project the snapshot covers the working tree, HEAD, branch and staging area. Files git ignores are not in it.'),
      node('m-work', 'mount', 256, 74, 'The agent works in place', 'secret files read as empty;\n.git/hooks and .git/config read-only', 'agent'),
      node('m-end', 'mount', 358, 74, 'Keep or undo', 'the review flags files that can run\ncode; undo restores the snapshot', 'decision', undefined, 'Keep changes? [Y] keep, [u] undo everything, [d] show diff. sandbox undo works later too.'),
      node('c-folder', 'copy', 70, 56, 'Your project folder', '~/code/myapp', 'datastore', 'folder'),
      node('c-in', 'copy', 154, 74, 'Copied in', 'a shallow git clone plus your\nworking tree; secret files held back', 'generic', 'copy', 'Up to openshell.workdir.max_upload_mb. A MicroVM mounts no host folders, so every MicroVM run works on a copy.'),
      node('c-work', 'copy', 256, 74, 'The agent works on the copy', 'nothing reaches your folder\nuntil you bring it back', 'agent'),
      node('c-end', 'copy', 358, 74, 'Pull, review, then choose', 'apply (3-way), a branch, a patch\nfile, or skip and pull later', 'decision', undefined, 'The work comes back as git objects and the changed files are scanned first. sandbox undo reverts the last pull --apply.'),
      {
        id: 'rec',
        x: 32,
        y: 478,
        w: 776,
        h: 56,
        kind: 'datastore',
        icon: 'scrollText',
        title: 'Recorded',
        detail: 'every snapshot, mask, upload, review, pull and undo: in the audit log and your telemetry',
        note: 'Workspace records (log.sandbox.workspace) count files and lines and list up to 64 project-relative paths. A record that flags files able to run code is always kept in local SQLite.',
      },
    ],
    edges: [
      { from: 'm-folder', to: 'm-in', points: [[cx('mount'), 126], [cx('mount'), 154]] },
      { from: 'm-in', to: 'm-work', points: [[cx('mount'), 228], [cx('mount'), 256]] },
      { from: 'm-work', to: 'm-end', points: [[cx('mount'), 330], [cx('mount'), 358]] },
      { from: 'c-folder', to: 'c-in', points: [[cx('copy'), 126], [cx('copy'), 154]] },
      { from: 'c-in', to: 'c-work', points: [[cx('copy'), 228], [cx('copy'), 256]] },
      { from: 'c-work', to: 'c-end', points: [[cx('copy'), 330], [cx('copy'), 358]] },
      { from: 'm-end', to: 'rec', points: [[cx('mount'), 432], [cx('mount'), 478]], style: 'dashed' },
      { from: 'c-end', to: 'rec', points: [[cx('copy'), 432], [cx('copy'), 478]], style: 'dashed' },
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

function runView(platform: Platform, caption?: string): BlueprintView {
  return {
    label: 'How it runs',
    title: RUN_TITLE[platform],
    caption: caption ?? RUN_CAPTION[platform],
    wide: runLayout(platform),
    walks: RUN_WALKS,
  };
}

// One platform's view, for the Linux and macOS set-up pages.
export function OpenShellSandbox({ platform = 'any', caption }: { platform?: Platform; caption?: string }) {
  const v = runView(platform, caption);
  return <Blueprint id={`osb-${platform}`} {...v} />;
}

// The whole picture, for the sandboxes overview: how it runs, where the
// credentials live, and how your project gets in and out.
export function OpenShellDeepDive() {
  const views: BlueprintView[] = [
    runView('any'),
    {
      label: 'Credentials',
      title: 'Where sandbox credentials live',
      caption:
        'Where credentials live. Real values stay outside the sandbox: the agent holds placeholders, and OpenShell swaps one for its value only on the way to where it may go. A key that shows up in a hook call is moved into your vault before anything else sees it.',
      wide: credentialLayout(),
      walks: CREDENTIAL_WALKS,
    },
    {
      label: 'Your files',
      title: 'How your project gets in and out',
      caption:
        'How your project gets in and back out. The driver decides: Docker mounts your folder live and you keep or undo the changes; a MicroVM, or any --copy run, works on a copy you pull back. Both are recorded.',
      wide: filesLayout(),
    },
  ];
  return <BlueprintViews id="openshell" views={views} label="View" />;
}
