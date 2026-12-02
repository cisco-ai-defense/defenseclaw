import { SceneViews, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep, type SceneView } from '../../scene/scene';
import { ZONE_TONE_STYLE } from '../../visual/tokens';

// Agent Substrate with DefenseClaw, drawn from deploy/helm/defenseclaw-substrate
// (the defenseclaw-actor and defenseclaw-admin Services, the leader with its
// store volume, the callout, the controller), internal/substrate (controller,
// identity, kit, secretbind) and the substrate pages. Three places: Agent
// Substrate, DefenseClaw's namespace, and outside the cluster.

const S = 250; // Agent Substrate column (labels to the left)
const D = 450; // DefenseClaw column
const O = 664; // outside column

// ---------- The cluster ----------

const CLUSTER_STEPS: SceneStep[] = [
  { at: 0, title: 'You run the launcher', detail: 'defenseclaw substrate run claude signs in with OIDC or your Kubernetes identity and calls the admin listener over HTTPS.', frame: 0.7 },
  { at: 1.0, title: 'The gateway creates the actor', detail: 'It registers the actor with you as its person, before it answers, and creates it in Substrate with the agent and the DefenseClaw kit.', frame: 1.6 },
  { at: 2.1, title: 'The controller writes its allow list', detail: "Before the agent first runs, the controller turns its DefenseClaw profile into Substrate's network allow list. Without one, an actor reaches nothing.", frame: 2.7 },
  { at: 3.3, title: 'The hook asks, through egress', detail: 'Before running a command, the agent\'s hook calls DefenseClaw. Egress replaces its placeholder identity with a short-lived signed token that names the actor and sends the call to the actor listener.', frame: 4.6 },
  { at: 5.6, title: 'The verdict goes back', detail: "Allow, block or ask returns the same way. If DefenseClaw can't be reached, the hook retries once and then follows the fail mode.", frame: 6.3 },
  { at: 7.5, title: 'Model calls go through the proxy', detail: 'The agent\'s model address is DefenseClaw\'s guardrail proxy, through the same Service. The proxy works out the caller from the signed token, applies the guardrails, adds the real key and checks the reply.', frame: 9.3 },
  { at: 10.0, title: 'Other requests ask the callout', detail: 'Every other request goes to the egress gateway, which asks the DefenseClaw callout whether it may go out. An allowed request goes on to its host; a host outside the allow list is refused by Substrate itself.', frame: 11.8 },
];

function clusterLayout(): SceneLayout {
  const packets: ScenePacket[] = [
    { path: 'oidc', start: 0.2, dur: 0.8, kind: 'dot', tone: 'operator', hold: 0 },
    { path: 'creates', start: 1.1, dur: 0.8, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'allowlist', start: 2.2, dur: 0.8, kind: 'dot', tone: 'operator', hold: 0 },
    { path: 'a2e', start: 3.4, dur: 0.7, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'token', start: 4.2, dur: 0.9, kind: 'dot', tone: 'accent', hold: 0, rest: [340, 350] },
    { path: 'state', start: 5.15, dur: 0.35, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'token', reverse: true, start: 5.7, dur: 0.8, kind: 'token', tone: 'allow', hold: 0 },
    { path: 'a2e', reverse: true, start: 6.55, dur: 0.7, kind: 'token', tone: 'allow', hold: 0.2 },
    { path: 'a2e', start: 7.6, dur: 0.6, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'token', start: 8.25, dur: 0.8, kind: 'dot', tone: 'accent', hold: 0 },
    { path: 'provider', start: 9.1, dur: 0.8, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'mayitgo', start: 10.1, dur: 0.7, kind: 'dot', tone: 'generic', hold: 0 },
    { path: 'mayitgo', reverse: true, start: 10.85, dur: 0.6, kind: 'token', tone: 'allow', hold: 0 },
    { path: 'out', start: 11.5, dur: 1.2, kind: 'dot', tone: 'agent', hold: 0 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'admin', at: 1.0 },
    { node: 'actors', at: 1.9 },
    { node: 'egress', at: 3.0 },
    { node: 'egress', at: 4.1 },
    { node: 'actorL', at: 5.1 },
    { node: 'actors', at: 7.25, tone: 'allow' },
    { node: 'providers', at: 9.9 },
    { node: 'callout', at: 10.8 },
    { node: 'hosts', at: 12.7 },
  ];
  return {
    width: 840,
    height: 610,
    regions: [
      { id: 'z-ate', x: 10, y: 24, w: 282, h: 540, tone: 'privileged', glyph: ZONE_TONE_STYLE.privileged.glyph, label: 'Agent Substrate' },
      { id: 'z-dc', x: 312, y: 24, w: 292, h: 540, tone: 'restricted', glyph: ZONE_TONE_STYLE.restricted.glyph, label: 'DefenseClaw' },
      { id: 'z-out', x: 624, y: 24, w: 208, h: 540, tone: 'external', glyph: ZONE_TONE_STYLE.external.glyph, label: 'Outside the cluster' },
    ],
    texts: [
      { x: 28, y: 70, text: 'namespace ate-system' },
      { x: 330, y: 70, text: 'namespace defenseclaw-system' },
    ],
    nodes: [
      { id: 'router', x: S, y: 110, role: 'generic', glyph: 'route', size: 34, labelAt: 'left', title: 'Router', detail: 'carries the terminal', note: "Substrate's router. The gateway reaches an actor's terminal relay through it with its own in-cluster identity; your laptop never dials it." },
      { id: 'actors', x: S, y: 222, role: 'agent', size: 40, labelAt: 'left', title: 'Actors', detail: 'each in its own sandbox;\nno keys, no network', brands: ['claudecode', 'codex', 'copilot'], note: 'Each agent runs in an actor: a gVisor or microVM sandbox with the DefenseClaw kit (a small hook binary, a terminal relay and the agent\'s hook settings). An actor holds no keys, no secrets and no policy, and has no network of its own.' },
      { id: 'egress', x: S, y: 400, role: 'generic', glyph: 'network', size: 40, labelAt: 'left', title: 'Egress gateway', detail: "default deny\nadds the actor's signed token\nswaps secret placeholders,\non bound hosts only", note: "Substrate's own egress gateway, the only way out of an actor. An actor without an allow list gets no DNS and no connections. It refuses WebSockets, proxy tunnels, raw TCP and UDP other than DNS." },
      { id: 'admin', x: D, y: 112, role: 'gateway', form: 'hub', size: 40, title: 'Gateway, admin listener', detail: 'starts agents, attaches\nyour terminal, approvals;\nnever in an allow list', note: 'The Service defenseclaw-admin: the launcher and the fleet view. Its NetworkPolicy admits only its own namespace and the sources you name, and it is never in an actor\'s allow list, so an actor cannot reach it.' },
      { id: 'leader', x: D, y: 262, role: 'datastore', form: 'store', labelAt: 'right', title: 'Gateway leader', detail: 'chains, intent, asks', note: 'One replica holds a lease and the store volume, for the state that must survive across stateless calls: tool-chain windows, user intent, asks and registrations.' },
      { id: 'actorL', x: D, y: 352, role: 'gateway', form: 'hub', size: 40, title: 'Gateway, actor listener', detail: 'hooks, model proxy, asks;\nthe only one agents reach', note: 'The Service defenseclaw-actor, plain HTTP on port 80 inside the cluster, admitted only from the egress gateway. It believes only the token Substrate adds and runs the same checks as a hook on a laptop. A Deployment with at least two replicas.' },
      { id: 'callout', x: D, y: 462, role: 'policy', glyph: 'funnel', size: 34, labelAt: 'right', title: 'Egress callout', detail: 'checks other requests', note: 'Plugged into the egress gateway. It sees each web request (method, address, headers, and for MCP calls the body up to 1 MiB) and can refuse it: block lists, data in URLs and headers, hosts that need an ask, and any request that leaves after a secret read.' },
      { id: 'controller', x: D, y: 530, role: 'operator', glyph: 'cog', size: 34, labelAt: 'right', title: 'Controller', detail: 'writes each allow list', note: "Watches agents through Substrate's API and writes each one's network allow list (an EgressPolicy) from its DefenseClaw profile, before the agent first runs. It also checks templates and handles suspend, resume, fork, idle and drift." },
      { id: 'laptop', x: O, y: 112, role: 'operator', glyph: 'laptop', size: 34, labelAt: 'right', title: 'Your laptop or CI', detail: 'defenseclaw substrate\nrun, connect, pull', note: 'The launcher. It signs in with OIDC (Keycloak, Active Directory and others) or your Kubernetes identity, and talks only to the admin listener, over HTTPS.' },
      { id: 'providers', x: O, y: 352, role: 'external', form: 'endpoint', glyph: 'brain', size: 32, labelAt: 'right', title: 'Model providers', detail: 'only through the proxy', note: "Never in an actor's allow list. The proxy adds the real key, which lives only in the cluster, forwards the request, checks the reply, and records usage and cost against the verified actor and person." },
      { id: 'hosts', x: O, y: 492, role: 'external', form: 'endpoint', glyph: 'globe', size: 32, labelAt: 'right', title: 'Allowed hosts', detail: 'git, packages, APIs', note: "Hosts in the agent's allow list, on Substrate's inspected rule so the callout sees each request. A host an administrator marks pass-through is not inspected and never carries a secret." },
    ],
    paths: [
      { id: 'oidc', from: 'laptop', to: 'admin', curve: 'bumpX', points: [[O - 19, 112], [480, 112]], label: 'OIDC', labelAt: [568, 102] },
      { id: 'attach', from: 'admin', to: 'router', curve: 'bumpX', points: [[420, 106], [269, 110]], label: 'attach', labelAt: [350, 98] },
      { id: 'creates', from: 'admin', to: 'actors', curve: 'bumpX', points: [[422, 124], [272, 218]], label: 'creates', labelAt: [326, 238] },
      { id: 'r2a', from: 'router', to: 'actors', curve: 'bumpY', points: [[S, 128], [S, 200]] },
      { id: 'a2e', from: 'actors', to: 'egress', style: 'live', curve: 'bumpY', points: [[S, 244], [S, 378]] },
      { id: 'token', from: 'egress', to: 'actorL', style: 'live', curve: 'bumpX', points: [[272, 392], [420, 354]], label: 'with token', labelAt: [334, 336] },
      { id: 'state', from: 'actorL', to: 'leader', curve: 'bumpY', points: [[D, 322], [D, 288]] },
      { id: 'provider', from: 'actorL', to: 'providers', style: 'live', curve: 'bumpX', points: [[480, 352], [O - 18, 352]] },
      { id: 'mayitgo', from: 'egress', to: 'callout', curve: 'bumpX', points: [[272, 410], [431, 460]], label: 'may it go?', labelAt: [342, 452] },
      { id: 'allowlist', from: 'controller', to: 'egress', style: 'setup', curve: 'bumpX', points: [[431, 530], [270, 418]], label: 'allow list', labelAt: [334, 520] },
      { id: 'out', from: 'egress', to: 'hosts', curve: 'natural', points: [[S, 422], [272, 584], [560, 586], [O - 16, 500]], label: 'if allowed', labelAt: [452, 600] },
    ],
    packets,
    pulses,
    order: ['router', 'actors', 'egress', 'admin', 'leader', 'actorL', 'callout', 'controller', 'laptop', 'providers', 'hosts'],
  };
}

// ---------- Credentials ----------

const CRED_STEPS: SceneStep[] = [
  { at: 0, title: 'The agent sends a placeholder', detail: "The kit's git credential helper answers with the secret's placeholder. The actor never holds the token.", frame: 0.6 },
  { at: 1.2, title: 'Egress puts the value in', detail: 'On a host the secret is bound to, the egress gateway reads the value from its credential provider and swaps it in.', frame: 1.9 },
  { at: 2.6, title: 'Only the bound host gets it', detail: 'github.com gets the real token. Any other host gets the placeholder, which is worth nothing.', frame: 3.4 },
  { at: 4.6, title: 'Model calls go to the proxy', detail: "The agent's model address is DefenseClaw's guardrail proxy, reached through the egress gateway.", frame: 5.2 },
  { at: 5.9, title: 'The proxy adds the key', detail: 'It reads the provider key from the defenseclaw-llm Secret and forwards the checked request.', frame: 6.6 },
];

function credentialLayout(): SceneLayout {
  const L = 262;
  const M = 430;
  const R = 680;
  return {
    width: 840,
    height: 520,
    regions: [
      { id: 'z-store', x: 10, y: 24, w: 290, h: 474, label: 'Where values are stored', glyph: 'database' },
      { id: 'z-put', x: 320, y: 24, w: 284, h: 474, label: 'What puts them in a request', glyph: 'network' },
      { id: 'z-go', kind: 'beyond', x: 624, y: 24, w: 208, h: 474, r: 18, label: 'Where they go', labelAt: 'top' },
    ],
    nodes: [
      { id: 'person', x: L, y: 96, role: 'datastore', glyph: 'keyRound', size: 34, labelAt: 'left', title: 'Your own secrets', detail: 'a Kubernetes Secret key each', note: 'defenseclaw substrate secrets set stores your value in a Kubernetes Secret key named from your OIDC subject, bound only to your own actors.' },
      { id: 'provs', x: L, y: 210, role: 'datastore', form: 'store', labelAt: 'left', title: 'Credential providers', detail: 'ate-secret:// references to\nKubernetes, Vault, AWS or GCP', note: "A secret's source is always an ate-secret:// reference, never a value. Substrate's credential providers read it when a request needs it, so rotation needs no restart." },
      { id: 'llm', x: L, y: 360, role: 'datastore', glyph: 'keyRound', size: 34, labelAt: 'left', title: 'defenseclaw-llm Secret', detail: 'one model key per provider,\nin the DefenseClaw namespace', note: "Keys for anthropic, openai, bedrock and gemini, or Substrate's credential provider instead." },
      { id: 'own', x: L, y: 456, role: 'datastore', glyph: 'lock', size: 34, labelAt: 'left', title: "DefenseClaw's own Secrets", detail: 'admin RBAC only; never leave', note: 'The defenseclaw-system Secrets hold DefenseClaw\'s own credentials. Nothing puts them into an actor\'s requests.' },
      { id: 'actor', x: M, y: 96, role: 'agent', size: 38, labelAt: 'right', title: 'Actor', detail: 'holds placeholders only', note: "No API key in its environment, its files or its snapshots: the agent sends a placeholder (such as DC_SECRET_GITHUB). Only a profile's actor_secrets, off by default, gives a program a short-lived value, marked as exposed." },
      { id: 'egress', x: M, y: 222, role: 'generic', glyph: 'network', size: 40, labelAt: 'right', title: 'Egress gateway', detail: 'swaps a placeholder for\nits value, on bound hosts,\non inspected rules only', note: "Substrate's egress gateway. The controller writes each binding into the agent's allow list; a host that is not inspected, a model provider or a host that echoes requests never gets a secret." },
      { id: 'proxy', x: M, y: 360, role: 'gateway', form: 'hub', size: 40, labelAt: 'right', title: 'Guardrail proxy', detail: "adds the real model key\nin DefenseClaw's gateway", note: 'The model proxy on the actor listener. The actor has placeholders only, and the provider hosts are never in its allow list.' },
      { id: 'bound', x: R, y: 150, role: 'external', form: 'endpoint', glyph: 'lock', size: 30, labelAt: 'right', title: 'Bound hosts', detail: 'git, registries,\nAPIs, MCP', note: 'Each secret is bound to the hosts listed for it, and to the profiles (or the person) it is for.' },
      { id: 'other', x: R, y: 286, role: 'external', form: 'endpoint', glyph: 'globe', size: 30, labelAt: 'right', title: 'Any other host', detail: 'gets the placeholder', note: 'If the agent is tricked into sending the placeholder somewhere else, nothing real leaves.' },
      { id: 'model', x: R, y: 412, role: 'external', form: 'endpoint', glyph: 'brain', size: 30, labelAt: 'right', title: 'Model providers', detail: 'only through the proxy' },
    ],
    paths: [
      { id: 'p2v', from: 'person', to: 'provs', curve: 'bumpY', points: [[L, 115], [L, 184]] },
      { id: 'v2e', from: 'provs', to: 'egress', curve: 'bumpX', points: [[L + 22, 214], [M - 22, 222]] },
      { id: 'a2e', from: 'actor', to: 'egress', style: 'live', curve: 'bumpY', points: [[M, 117], [M, 200]], label: 'every request', labelAt: [M - 10, 160], labelAnchor: 'end' },
      { id: 'bound', from: 'egress', to: 'bound', style: 'live', curve: 'natural', points: [[M + 16, 204], [520, 160], [R - 17, 150]] },
      { id: 'other', from: 'egress', to: 'other', style: 'reply', curve: 'natural', points: [[M + 16, 240], [520, 282], [R - 17, 286]] },
      { id: 'e2p', from: 'egress', to: 'proxy', curve: 'bumpY', points: [[M, 244], [M, 329]], label: 'model calls', labelAt: [M - 10, 290], labelAnchor: 'end' },
      { id: 'k2p', from: 'llm', to: 'proxy', curve: 'bumpX', points: [[L + 19, 360], [M - 31, 360]] },
      { id: 'model', from: 'proxy', to: 'model', style: 'live', curve: 'natural', points: [[M + 22, 380], [540, 410], [R - 17, 412]] },
    ],
    packets: [
      { at: [536, 70], start: 0.1, dur: 2.0, kind: 'chip', tone: 'agent', mono: true, text: 'DC_SECRET_GITHUB', rest: [536, 70] },
      { path: 'a2e', start: 0.3, dur: 0.8, kind: 'dot', tone: 'agent', hold: 0 },
      { path: 'v2e', start: 1.3, dur: 0.8, kind: 'dot', tone: 'datastore', hold: 0 },
      { path: 'bound', start: 2.7, dur: 1.1, kind: 'dot', tone: 'allow', hold: 0 },
      { path: 'other', start: 2.9, dur: 1.1, kind: 'dot', tone: 'agent', hold: 0 },
      { path: 'a2e', start: 4.6, dur: 0.7, kind: 'dot', tone: 'agent', hold: 0 },
      { path: 'e2p', start: 5.3, dur: 0.7, kind: 'dot', tone: 'agent', hold: 0 },
      { path: 'k2p', start: 6.0, dur: 0.7, kind: 'dot', tone: 'datastore', hold: 0 },
      { path: 'model', start: 6.75, dur: 1.0, kind: 'dot', tone: 'gateway', hold: 0 },
    ],
    pulses: [
      { node: 'egress', at: 1.1 },
      { node: 'egress', at: 2.1, tone: 'allow' },
      { node: 'bound', at: 3.8, tone: 'allow' },
      { node: 'other', at: 4.0 },
      { node: 'proxy', at: 6.0 },
      { node: 'proxy', at: 6.7, tone: 'allow' },
      { node: 'model', at: 7.75 },
    ],
    order: ['person', 'provs', 'llm', 'own', 'actor', 'egress', 'proxy', 'bound', 'other', 'model'],
  };
}

// The whole picture for substrate/how-it-works, and where credentials live.
export function SubstrateMap() {
  const views: SceneView[] = [
    {
      label: 'The cluster',
      title: 'Agent Substrate with DefenseClaw',
      caption: "Agent Substrate with DefenseClaw. Every request an actor makes leaves through Substrate's egress gateway: hooks and model calls go to DefenseClaw's actor listener with a signed token, and every other request is checked by the DefenseClaw callout first. The controller writes each agent's allow list before it first runs. Events go to OTLP, Splunk and Grafana, tagged with the agent, the actor UID and the person.",
      wide: clusterLayout(),
      loop: 13.4,
      steps: CLUSTER_STEPS,
    },
    {
      label: 'Credentials',
      title: 'Where Substrate credentials live',
      caption: "Where credentials are stored and where they are put into requests. An actor holds placeholders only. DefenseClaw's guardrail proxy adds the model keys; Substrate's egress gateway swaps every other credential in, only on the hosts it is bound to.",
      wide: credentialLayout(),
      loop: 8.6,
      steps: CRED_STEPS,
    },
  ];
  return <SceneViews id="substrate" views={views} label="View" />;
}
