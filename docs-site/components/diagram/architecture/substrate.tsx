import { BlueprintViews, BpAgentList, type BlueprintView, type BpLayout, type BpWalk } from '../blueprint';

// Agent Substrate with DefenseClaw, drawn from deploy/helm/defenseclaw-substrate
// (the defenseclaw-actor and defenseclaw-admin Services, the leader with its
// store volume, the callout, the controller), internal/substrate (controller,
// identity, kit, secretbind) and the substrate pages. Three columns: Agent
// Substrate, DefenseClaw's namespace, and outside the cluster.

const S = { x: 28, w: 236 };
const D = { x: 344, w: 220 };
const O = { x: 616, w: 196 };
const S_RIGHT = S.x + S.w; // 264
const D_RIGHT = D.x + D.w; // 564
const S_MID = S.x + S.w / 2; // 146
const D_MID = D.x + D.w / 2; // 454

function clusterLayout(): BpLayout {
  return {
    width: 840,
    height: 592,
    loop: 9,
    zones: [
      { id: 'z-ate', x: 12, y: 40, w: 268, h: 506, tone: 'privileged', label: 'Agent Substrate' },
      { id: 'z-dc', x: 312, y: 40, w: 264, h: 506, tone: 'restricted', label: 'DefenseClaw' },
      { id: 'z-out', x: 600, y: 40, w: 228, h: 506, tone: 'external', label: 'Outside the cluster' },
    ],
    texts: [
      { x: S.x, y: 68, text: 'namespace ate-system', size: 11, weight: 560 },
      { x: D.x, y: 68, text: 'namespace defenseclaw-system', size: 11, weight: 560 },
    ],
    nodes: [
      {
        id: 'router',
        x: S.x,
        y: 80,
        w: S.w,
        h: 52,
        kind: 'generic',
        icon: 'route',
        title: 'Router',
        detail: 'carries the terminal',
        note: "Substrate's router. The gateway reaches an actor's terminal relay through it with its own in-cluster identity; your laptop never dials it.",
      },
      {
        id: 'actors',
        x: S.x,
        y: 150,
        w: S.w,
        h: 176,
        kind: 'agent',
        title: 'Actors',
        note: 'Each agent runs in an actor: a gVisor or microVM sandbox with the DefenseClaw kit (a small hook binary, a terminal relay and the agent\'s hook settings). An actor holds no keys, no secrets and no policy, and has no network of its own.',
        content: (
          <BpAgentList
            title="Actors"
            agents={[
              { id: 'claudecode', label: 'Claude Code' },
              { id: 'codex', label: 'Codex' },
              { id: 'copilot', label: 'Copilot CLI' },
            ]}
            footnote="each in its own sandbox; no keys, no network"
          />
        ),
      },
      {
        id: 'egress',
        x: S.x,
        y: 346,
        w: S.w,
        h: 184,
        kind: 'generic',
        icon: 'network',
        title: 'Egress gateway',
        detail: "default deny\nadds the actor's signed token\nswaps secret placeholders,\non bound hosts only",
        note: "Substrate's own egress gateway, the only way out of an actor. An actor without an allow list gets no DNS and no connections. It refuses WebSockets, proxy tunnels, raw TCP and UDP other than DNS.",
      },
      {
        id: 'admin',
        x: D.x,
        y: 80,
        w: D.w,
        h: 120,
        kind: 'gateway',
        title: 'Gateway, admin listener',
        detail: 'starts agents, attaches\nyour terminal, approvals\nnever in an allow list',
        note: 'The Service defenseclaw-admin: the launcher and the fleet view. Its NetworkPolicy admits only its own namespace and the sources you name, and it is never in an actor\'s allow list, so an actor cannot reach it.',
      },
      {
        id: 'leader',
        x: D.x,
        y: 218,
        w: D.w,
        h: 56,
        kind: 'datastore',
        title: 'Gateway leader',
        detail: 'chains, intent, asks',
        note: 'One replica holds a lease and the store volume, for the state that must survive across stateless calls: tool-chain windows, user intent, asks and registrations.',
      },
      {
        id: 'actorL',
        x: D.x,
        y: 296,
        w: D.w,
        h: 74,
        kind: 'gateway',
        title: 'Gateway, actor listener',
        detail: 'hooks, model proxy, asks\nthe only one agents reach',
        note: 'The Service defenseclaw-actor, plain HTTP on port 80 inside the cluster, admitted only from the egress gateway. It believes only the token Substrate adds and runs the same checks as a hook on a laptop. A Deployment with at least two replicas.',
      },
      {
        id: 'callout',
        x: D.x,
        y: 390,
        w: D.w,
        h: 56,
        kind: 'policy',
        title: 'Egress callout',
        detail: 'checks other requests',
        note: 'Plugged into the egress gateway. It sees each web request (method, address, headers, and for MCP calls the body up to 1 MiB) and can refuse it: block lists, data in URLs and headers, hosts that need an ask, and any request that leaves after a secret read.',
      },
      {
        id: 'controller',
        x: D.x,
        y: 466,
        w: D.w,
        h: 56,
        kind: 'operator',
        title: 'Controller',
        detail: 'writes each allow list',
        note: "Watches agents through Substrate's API and writes each one's network allow list (an EgressPolicy) from its DefenseClaw profile, before the agent first runs. It also checks templates and handles suspend, resume, fork, idle and drift.",
      },
      {
        id: 'laptop',
        x: O.x,
        y: 80,
        w: O.w,
        h: 74,
        kind: 'operator',
        icon: 'laptop',
        title: 'Your laptop or CI',
        detail: 'defenseclaw substrate\nrun, connect, pull',
        note: 'The launcher. It signs in with OIDC (Keycloak, Active Directory and others) or your Kubernetes identity, and talks only to the admin listener, over HTTPS.',
      },
      {
        id: 'providers',
        x: O.x,
        y: 300,
        w: O.w,
        h: 56,
        kind: 'external',
        title: 'Model providers',
        detail: 'only through the proxy',
        note: "Never in an actor's allow list. The proxy adds the real key, which lives only in the cluster, forwards the request, checks the reply, and records usage and cost against the verified actor and person.",
      },
      {
        id: 'hosts',
        x: O.x,
        y: 466,
        w: O.w,
        h: 56,
        kind: 'external',
        title: 'Allowed hosts',
        detail: 'git, packages, APIs',
        note: "Hosts in the agent's allow list, on Substrate's inspected rule so the callout sees each request. A host an administrator marks pass-through is not inspected and never carries a secret.",
      },
    ],
    edges: [
      { from: 'laptop', to: 'admin', points: [[O.x, 104], [D_RIGHT, 104]], label: 'OIDC', labelAt: [590, 104] },
      { from: 'admin', to: 'router', points: [[D.x, 106], [S_RIGHT, 106]], label: 'attach', labelAt: [304, 106] },
      { from: 'admin', to: 'actors', points: [[D.x, 176], [S_RIGHT, 176]], label: 'creates', labelAt: [304, 176] },
      { from: 'router', to: 'actors', points: [[S_MID, 132], [S_MID, 150]] },
      { from: 'actors', to: 'egress', points: [[S_MID, 326], [S_MID, 346]] },
      { from: 'egress', to: 'actorL', points: [[S_RIGHT, 360], [D.x, 360]], label: 'with token', labelAt: [304, 360], style: 'live' },
      { from: 'egress', to: 'callout', points: [[S_RIGHT, 418], [D.x, 418]], label: 'may it go?', labelAt: [304, 418] },
      { from: 'controller', to: 'egress', points: [[D.x, 494], [S_RIGHT, 494]], label: 'allow list', labelAt: [304, 494], style: 'dotted' },
      { from: 'actorL', to: 'leader', points: [[D_MID, 296], [D_MID, 274]] },
      { from: 'actorL', to: 'providers', points: [[D_RIGHT, 328], [O.x, 328]] },
      { from: 'egress', to: 'hosts', points: [[S_MID, 530], [S_MID, 566], [714, 566], [714, 522]], label: 'if allowed', labelAt: [430, 566] },
    ],
    packets: [
      { route: [[S_MID, 326], [S_MID, 346]], start: 0.2 },
      { route: [[S_RIGHT, 360], [D.x, 360]], start: 0.5 },
      { route: [[D_RIGHT, 328], [O.x, 328]], start: 1.3, tone: 'runtime' },
      { route: [[S_RIGHT, 418], [D.x, 418]], start: 3.6, tone: 'policy' },
      { route: [[S_MID, 530], [S_MID, 566], [714, 566], [714, 522]], start: 4.3 },
    ],
  };
}

const CLUSTER_WALKS: BpWalk[] = [
  {
    label: 'Start an agent',
    steps: [
      {
        title: 'You run the launcher',
        text: 'defenseclaw substrate run claude signs in with OIDC or your Kubernetes identity and calls the admin listener over HTTPS.',
        nodes: ['laptop', 'admin'],
        edges: [['laptop', 'admin']],
      },
      {
        title: 'The gateway creates the actor',
        text: 'It registers the actor with you as its person, before it answers, and creates it in Substrate with the agent and the DefenseClaw kit.',
        nodes: ['admin', 'actors'],
        edges: [['admin', 'actors']],
      },
      {
        title: 'The controller writes its allow list',
        text: "Before the agent first runs, the controller turns its DefenseClaw profile into Substrate's network allow list. Without one, an actor reaches nothing.",
        nodes: ['controller', 'egress'],
        edges: [['controller', 'egress']],
      },
      {
        title: 'Your terminal attaches',
        text: "The launcher attaches through the admin listener, which proxies to the kit's terminal relay through Substrate's router. Leaving does not stop the agent.",
        nodes: ['laptop', 'admin', 'router', 'actors'],
        edges: [['laptop', 'admin'], ['admin', 'router'], ['router', 'actors']],
      },
    ],
  },
  {
    label: 'A tool call',
    steps: [
      {
        title: 'The hook asks, through egress',
        text: "Before running a command, the agent's hook calls DefenseClaw with a placeholder identity. Like every request, it leaves through the egress gateway.",
        nodes: ['actors', 'egress'],
        edges: [['actors', 'egress']],
      },
      {
        title: 'Egress adds a signed token',
        text: 'The egress gateway replaces the placeholder with a short-lived token that names the actor, and sends the call on to the actor listener.',
        nodes: ['egress', 'actorL'],
        edges: [['egress', 'actorL']],
      },
      {
        title: 'DefenseClaw checks it',
        text: 'The token must be unexpired, for the right audience, from a key the cluster published, and name a live actor; anything else gets a 401. Then the same checks run as on a laptop, with stateful steps on the leader.',
        nodes: ['actorL', 'leader'],
        edges: [['actorL', 'leader']],
      },
      {
        title: 'The verdict goes back',
        text: "Allow, block or ask returns the same way. If DefenseClaw can't be reached, the hook retries once and then follows the fail mode.",
        nodes: ['actorL', 'egress', 'actors'],
        edges: [['egress', 'actorL'], ['actors', 'egress']],
      },
    ],
  },
  {
    label: 'A model call',
    steps: [
      {
        title: 'The model address is the proxy',
        text: "The agent's model address points at DefenseClaw's guardrail proxy through the same Service. The provider's own address is never in its allow list.",
        nodes: ['actors', 'egress', 'actorL'],
        edges: [['actors', 'egress'], ['egress', 'actorL']],
      },
      {
        title: 'Checked, with the real key',
        text: 'The proxy works out the caller from the signed token, applies routing and the guardrails, adds the real key, forwards the request and checks the reply.',
        nodes: ['actorL', 'providers'],
        edges: [['actorL', 'providers']],
      },
    ],
  },
  {
    label: 'A web request',
    steps: [
      {
        title: 'Egress asks the callout',
        text: 'Every other request goes to the egress gateway, which asks the DefenseClaw callout whether it may go out.',
        nodes: ['actors', 'egress', 'callout'],
        edges: [['actors', 'egress'], ['egress', 'callout']],
      },
      {
        title: 'The callout decides',
        text: 'It checks block lists, secrets in URLs and headers and hosts that need an ask, and refuses a request that leaves after a secret read.',
        nodes: ['callout'],
      },
      {
        title: 'Out, if allowed',
        text: "An allowed request goes on to its host. A host outside the agent's allow list is refused by Substrate itself.",
        nodes: ['egress', 'hosts'],
        edges: [['egress', 'hosts']],
      },
    ],
  },
];

function credentialLayout(): BpLayout {
  const L = { x: 28, w: 256 };
  const M = { x: 340, w: 220 };
  const R = { x: 616, w: 196 };
  const M_MID = M.x + M.w / 2; // 450
  return {
    width: 840,
    height: 508,
    loop: 8,
    zones: [
      { id: 'z-store', x: 12, y: 40, w: 288, h: 456, tone: 'plain', label: 'Where values are stored' },
      { id: 'z-put', x: 324, y: 40, w: 252, h: 456, tone: 'plain', label: 'What puts them in a request' },
      { id: 'z-go', x: 600, y: 40, w: 228, h: 456, tone: 'plain', label: 'Where they go' },
    ],
    nodes: [
      {
        id: 'person',
        x: L.x,
        y: 70,
        w: L.w,
        h: 56,
        kind: 'datastore',
        icon: 'keyRound',
        title: 'Your own secrets',
        detail: 'a Kubernetes Secret key each',
        note: 'defenseclaw substrate secrets set stores your value in a Kubernetes Secret key named from your OIDC subject, bound only to your own actors.',
      },
      {
        id: 'provs',
        x: L.x,
        y: 160,
        w: L.w,
        h: 110,
        kind: 'datastore',
        title: 'Credential providers',
        detail: "ate-secret:// references to\nKubernetes, Vault, AWS or GCP",
        note: "A secret's source is always an ate-secret:// reference, never a value. Substrate's credential providers read it when a request needs it, so rotation needs no restart.",
      },
      {
        id: 'llm',
        x: L.x,
        y: 330,
        w: L.w,
        h: 74,
        kind: 'datastore',
        icon: 'keyRound',
        title: 'defenseclaw-llm Secret',
        detail: 'one model key per provider,\nin the DefenseClaw namespace',
        note: "Keys for anthropic, openai, bedrock and gemini, or Substrate's credential provider instead.",
      },
      {
        id: 'own',
        x: L.x,
        y: 424,
        w: L.w,
        h: 56,
        kind: 'datastore',
        icon: 'lock',
        title: "DefenseClaw's own Secrets",
        detail: 'admin RBAC only; never leave',
        note: 'The defenseclaw-system Secrets hold DefenseClaw\'s own credentials. Nothing puts them into an actor\'s requests.',
      },
      {
        id: 'actor',
        x: M.x,
        y: 70,
        w: M.w,
        h: 56,
        kind: 'agent',
        title: 'Actor',
        detail: 'holds placeholders only',
        note: "No API key in its environment, its files or its snapshots: the agent sends a placeholder (such as DC_SECRET_GITHUB). Only a profile's actor_secrets, off by default, gives a program a short-lived value, marked as exposed.",
      },
      {
        id: 'egress',
        x: M.x,
        y: 160,
        w: M.w,
        h: 110,
        kind: 'generic',
        icon: 'network',
        title: 'Egress gateway',
        detail: 'swaps a placeholder for\nits value, on bound hosts,\non inspected rules only',
        note: "Substrate's egress gateway. The controller writes each binding into the agent's allow list; a host that is not inspected, a model provider or a host that echoes requests never gets a secret.",
      },
      {
        id: 'proxy',
        x: M.x,
        y: 330,
        w: M.w,
        h: 74,
        kind: 'gateway',
        title: 'Guardrail proxy',
        detail: "adds the real model key\nin DefenseClaw's gateway",
        note: 'The model proxy on the actor listener. The actor has placeholders only, and the provider hosts are never in its allow list.',
      },
      {
        id: 'bound',
        x: R.x,
        y: 160,
        w: R.w,
        h: 56,
        kind: 'external',
        title: 'Bound hosts',
        detail: 'git, registries, APIs, MCP',
        note: 'Each secret is bound to the hosts listed for it, and to the profiles (or the person) it is for.',
      },
      {
        id: 'other',
        x: R.x,
        y: 228,
        w: R.w,
        h: 56,
        kind: 'external',
        title: 'Any other host',
        detail: 'gets the placeholder',
        note: 'If the agent is tricked into sending the placeholder somewhere else, nothing real leaves.',
      },
      {
        id: 'model',
        x: R.x,
        y: 340,
        w: R.w,
        h: 56,
        kind: 'external',
        title: 'Model providers',
        detail: 'only through the proxy',
      },
    ],
    edges: [
      { from: 'person', to: 'provs', points: [[156, 126], [156, 160]] },
      { from: 'provs', to: 'egress', points: [[L.x + L.w, 214], [M.x, 214]] },
      { from: 'actor', to: 'egress', points: [[M_MID, 126], [M_MID, 160]], label: 'every request', labelAt: [M_MID, 143] },
      { from: 'egress', to: 'bound', points: [[M.x + M.w, 188], [R.x, 188]], style: 'live' },
      { from: 'egress', to: 'other', points: [[M.x + M.w, 252], [R.x, 252]], style: 'dashed' },
      { from: 'egress', to: 'proxy', points: [[M_MID, 270], [M_MID, 330]], label: 'model calls', labelAt: [M_MID, 300] },
      { from: 'llm', to: 'proxy', points: [[L.x + L.w, 367], [M.x, 367]] },
      { from: 'proxy', to: 'model', points: [[M.x + M.w, 367], [R.x, 367]], style: 'live' },
    ],
    packets: [
      { route: [[M_MID, 126], [M_MID, 160]], start: 0.2 },
      { route: [[M.x + M.w, 188], [R.x, 188]], start: 0.6, tone: 'runtime' },
      { route: [[M_MID, 270], [M_MID, 330]], start: 3.6 },
      { route: [[M.x + M.w, 367], [R.x, 367]], start: 4.1, tone: 'runtime' },
    ],
  };
}

const CREDENTIAL_WALKS: BpWalk[] = [
  {
    label: 'A git push',
    steps: [
      {
        title: 'The agent sends a placeholder',
        text: "The kit's git credential helper answers with the secret's placeholder. The actor never holds the token.",
        nodes: ['actor', 'egress'],
        edges: [['actor', 'egress']],
      },
      {
        title: 'Egress puts the value in',
        text: 'On a host the secret is bound to, the egress gateway reads the value from its credential provider and swaps it in.',
        nodes: ['provs', 'egress', 'person'],
        edges: [['provs', 'egress'], ['person', 'provs']],
      },
      {
        title: 'Only the bound host gets it',
        text: 'github.com gets the real token. Any other host gets the placeholder, which is worth nothing.',
        nodes: ['egress', 'bound', 'other'],
        edges: [['egress', 'bound'], ['egress', 'other']],
      },
    ],
  },
  {
    label: 'A model call',
    steps: [
      {
        title: 'To the proxy, not the provider',
        text: "The agent's model address is DefenseClaw's guardrail proxy, reached through the egress gateway.",
        nodes: ['actor', 'egress', 'proxy'],
        edges: [['actor', 'egress'], ['egress', 'proxy']],
      },
      {
        title: 'The proxy adds the key',
        text: 'It reads the provider key from the defenseclaw-llm Secret and forwards the checked request.',
        nodes: ['llm', 'proxy', 'model'],
        edges: [['llm', 'proxy'], ['proxy', 'model']],
      },
    ],
  },
];

// The whole picture for substrate/how-it-works, and where credentials live.
export function SubstrateMap() {
  const views: BlueprintView[] = [
    {
      label: 'The cluster',
      title: 'Agent Substrate with DefenseClaw',
      caption:
        "Agent Substrate with DefenseClaw. Every request an actor makes leaves through Substrate's egress gateway: hooks and model calls go to DefenseClaw's actor listener with a signed token, and every other request is checked by the DefenseClaw callout first. The controller writes each agent's allow list before it first runs. Events go to OTLP, Splunk and Grafana, tagged with the agent, the actor UID and the person.",
      wide: clusterLayout(),
      walks: CLUSTER_WALKS,
    },
    {
      label: 'Credentials',
      title: 'Where Substrate credentials live',
      caption:
        "Where credentials are stored and where they are put into requests. An actor holds placeholders only. DefenseClaw's guardrail proxy adds the model keys; Substrate's egress gateway swaps every other credential in, only on the hosts it is bound to.",
      wide: credentialLayout(),
      walks: CREDENTIAL_WALKS,
    },
  ];
  return <BlueprintViews id="substrate" views={views} label="View" />;
}
