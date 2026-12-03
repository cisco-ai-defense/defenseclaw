import { Scene, type SceneLayout, type ScenePacket, type ScenePulse, type SceneStep } from '../../scene/scene';

// Where one event goes, from internal/observability: collection decides per
// bucket and signal whether a record is built (router.Admission: ordinary,
// the content-free mandatory floor, or dropped); the record is built once;
// local history (pipeline/local_logs.go, SQLite, 7 days by default) keeps
// every collected log and the floor; each destination route gets its own
// copy, with its own selection, redaction, queue and retries (delivery/).
// Traces and metrics exist only at destinations.

const LOOP = 11;

const STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'An event happens',
    detail: "A hook, a guardrail check, a scan, a policy change, a health check or an agent's own OpenTelemetry export produces an event.",
    frame: 0.7,
  },
  {
    at: 1.2,
    title: 'Collection decides',
    detail: 'Every record belongs to one of 14 buckets, and each bucket and signal can be turned off. Collection runs before routing.',
    frame: 1.5,
  },
  {
    at: 1.9,
    title: 'One record',
    detail: 'The event becomes one record, built once. Local history and every destination start from it.',
    frame: 2.4,
  },
  {
    at: 2.8,
    title: 'Local history keeps it',
    detail: 'A SQLite database keeps every collected log for 7 days by default. Traces and metrics are not kept locally.',
    frame: 3.3,
  },
  {
    at: 3.9,
    title: 'A copy for each destination',
    detail: 'Each destination gets its own copy, with its own buckets, redaction, queue and retries. A slow destination holds up neither agents nor the others.',
    frame: 4.6,
  },
  {
    at: 6.6,
    title: 'When a bucket is off',
    detail: 'The event is not collected, and no destination can bring it back. Local history still keeps a content-free floor record.',
    frame: 8.4,
  },
];

const NOTES = {
  src: "Agent hooks, the gateway's own checks, scans, policy changes and health, and the records an agent's own OpenTelemetry exporter sends to the gateway.",
  collect:
    'Every record belongs to one of 14 buckets. You can turn off collection per bucket and signal. It runs before routing, so no destination can bring those records back.',
  record: 'Built once. Local history and every destination start from the same record.',
  local:
    'A SQLite database in the DefenseClaw data directory, 7 days by default. It cannot be turned off or filtered. Traces and metrics are not kept locally.',
  otlp: 'With no send or routes it gets every bucket and every signal its kind supports, unredacted until you choose a redaction profile. It has its own queue and retries.',
  splunk: 'A second destination is a second copy, not a failover. Its kind takes logs only.',
};

function story(): { packets: ScenePacket[]; pulses: ScenePulse[] } {
  const packets: ScenePacket[] = [
    { path: 'in', start: 0.2, dur: 1.0, kind: 'dot', tone: 'agent', hold: 0 },
    { path: 'build', start: 1.45, dur: 0.75, kind: 'dot', tone: 'gateway', hold: 0 },
    { path: 'tolocal', start: 2.8, dur: 0.95, kind: 'dot', tone: 'datastore', hold: 0 },
    { path: 'tootlp', start: 3.9, dur: 1.0, kind: 'dot', tone: 'datastore', hold: 0 },
    { path: 'tosplunk', start: 4.05, dur: 1.0, kind: 'dot', tone: 'datastore', hold: 0 },
    // A second event, in a bucket that is off.
    { path: 'in', start: 6.7, dur: 1.0, kind: 'dot', tone: 'agent', hold: 0.35 },
    { path: 'floor', start: 7.9, dur: 1.3, kind: 'dot', tone: 'generic', hold: 0 },
  ];
  const pulses: ScenePulse[] = [
    { node: 'collect', at: 1.2 },
    { node: 'record', at: 2.2 },
    { node: 'local', at: 3.75 },
    { node: 'otlp', at: 4.9 },
    { node: 'splunk', at: 5.05 },
    { node: 'collect', at: 7.7, tone: 'alert' },
    { node: 'local', at: 9.2, tone: 'generic' },
  ];
  return { packets, pulses };
}

function wide(): SceneLayout {
  const { packets, pulses } = story();
  packets[1] = { ...packets[1], rest: [356, 214] };
  packets[3] = { ...packets[3], rest: [576, 228] };
  return {
    width: 840,
    height: 380,
    regions: [
      { id: 'gw', x: 168, y: 116, w: 388, h: 210, label: 'In the gateway', glyph: 'shieldCheck', tone: 'accent' },
      { id: 'dest', kind: 'beyond', x: 618, y: 172, w: 216, h: 196, r: 18, label: 'A copy for each destination', labelAt: 'top' },
    ],
    nodes: [
      { id: 'src', x: 70, y: 214, role: 'agent', glyph: 'activity', title: 'Event sources', detail: 'hooks, guardrail, scans,\npolicy, health,\nagent OTLP', note: NOTES.src },
      { id: 'collect', x: 262, y: 214, role: 'gateway', glyph: 'funnel', size: 42, title: 'Collection', detail: '14 buckets, each\nsignal on or off', note: NOTES.collect },
      { id: 'record', x: 452, y: 214, role: 'generic', glyph: 'fileText', title: 'One record', detail: 'built once', note: NOTES.record },
      { id: 'local', x: 668, y: 76, role: 'datastore', form: 'store', labelAt: 'right', title: 'Local history', detail: 'SQLite, every log,\nkept 7 days', note: NOTES.local },
      { id: 'otlp', x: 660, y: 238, role: 'external', form: 'endpoint', glyph: 'network', size: 32, labelAt: 'right', title: 'OTLP collector', detail: 'logs, traces, metrics', note: NOTES.otlp },
      { id: 'splunk', x: 660, y: 318, role: 'external', form: 'endpoint', glyph: 'server', size: 32, labelAt: 'right', title: 'Splunk HEC', detail: 'logs only', note: NOTES.splunk },
    ],
    paths: [
      { id: 'in', from: 'src', to: 'collect', style: 'live', points: [[92, 214], [239, 214]] },
      { id: 'build', from: 'collect', to: 'record', style: 'live', points: [[285, 214], [431, 214]] },
      { id: 'tolocal', from: 'record', to: 'local', curve: 'bumpX', points: [[473, 214], [645, 82]], label: 'logs', labelAt: [592, 130] },
      { id: 'tootlp', from: 'record', to: 'otlp', style: 'reply', curve: 'bumpX', points: [[473, 214], [642, 238]] },
      { id: 'tosplunk', from: 'record', to: 'splunk', style: 'reply', curve: 'bumpX', points: [[473, 214], [642, 318]] },
      { id: 'floor', from: 'collect', to: 'local', style: 'setup', curve: 'natural', points: [[280, 198], [352, 90], [645, 64]], label: 'content-free floor', labelAt: [480, 62] },
    ],
    packets,
    pulses,
    order: ['src', 'collect', 'record', 'local', 'otlp', 'splunk'],
  };
}

function narrow(): SceneLayout {
  const { packets, pulses } = story();
  packets[1] = { ...packets[1], rest: [175, 230] };
  packets[3] = { ...packets[3], rest: [196, 494] };
  const X = 175;
  return {
    width: 350,
    height: 700,
    regions: [
      { id: 'gw', x: 8, y: 108, w: 334, h: 236, label: 'In the gateway', glyph: 'shieldCheck', tone: 'accent' },
      { id: 'dest', kind: 'beyond', x: 8, y: 536, w: 334, h: 156, r: 18, label: 'A copy for each destination', labelAt: 'top' },
    ],
    nodes: [
      { id: 'src', x: X, y: 44, role: 'agent', glyph: 'activity', size: 36, labelAt: 'right', title: 'Event sources', detail: 'hooks, guardrail, scans,\npolicy, health, agent OTLP', note: NOTES.src },
      { id: 'collect', x: X, y: 172, role: 'gateway', glyph: 'funnel', size: 40, labelAt: 'right', title: 'Collection', detail: '14 buckets,\neach signal on or off', note: NOTES.collect },
      { id: 'record', x: X, y: 290, role: 'generic', glyph: 'fileText', size: 36, labelAt: 'right', title: 'One record', detail: 'built once', note: NOTES.record },
      { id: 'local', x: 60, y: 436, role: 'datastore', form: 'store', labelAt: 'right', title: 'Local history', detail: 'SQLite, every log,\nkept 7 days', note: NOTES.local },
      { id: 'otlp', x: 100, y: 590, role: 'external', form: 'endpoint', glyph: 'network', size: 32, title: 'OTLP collector', detail: 'logs, traces, metrics', note: NOTES.otlp },
      { id: 'splunk', x: 262, y: 590, role: 'external', form: 'endpoint', glyph: 'server', size: 32, title: 'Splunk HEC', detail: 'logs only', note: NOTES.splunk },
    ],
    paths: [
      { id: 'in', from: 'src', to: 'collect', style: 'live', points: [[X, 63], [X, 151]] },
      { id: 'build', from: 'collect', to: 'record', style: 'live', points: [[X, 193], [X, 271]] },
      { id: 'tolocal', from: 'record', to: 'local', curve: 'natural', points: [[160, 306], [90, 360], [62, 410]], label: 'logs', labelAt: [92, 344], labelAnchor: 'end' },
      { id: 'tootlp', from: 'record', to: 'otlp', style: 'reply', curve: 'natural', points: [[178, 310], [216, 440], [108, 572]] },
      { id: 'tosplunk', from: 'record', to: 'splunk', style: 'reply', curve: 'natural', points: [[190, 308], [276, 450], [262, 572]] },
      { id: 'floor', from: 'collect', to: 'local', style: 'setup', curve: 'natural', points: [[155, 172], [28, 250], [40, 412]], label: 'content-free floor', labelAt: [46, 236], labelAnchor: 'start' },
    ],
    packets,
    pulses,
    order: ['src', 'collect', 'record', 'local', 'otlp', 'splunk'],
  };
}

export function ObservabilityFlow({ caption }: { caption?: string }) {
  return (
    <Scene
      id="observability"
      title="Where one event goes"
      caption={
        caption ??
        'Each event becomes one record. Local history keeps every collected log, and a content-free floor even when collection is off; traces and metrics go only to destinations. Each destination gets its own copy, with its own buckets, redaction, queue and retries. With no destination, nothing leaves the computer.'
      }
      wide={wide()}
      narrow={narrow()}
      loop={LOOP}
      steps={STEPS}
    />
  );
}
