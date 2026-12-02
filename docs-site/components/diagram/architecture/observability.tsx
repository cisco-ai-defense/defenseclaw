import { Blueprint, arrivalTime, type BpLayout, type BpPoint } from '../blueprint';

// Where one event goes, from internal/observability: collection decides per
// bucket and signal whether a record is built (router.Admission: ordinary,
// the content-free mandatory floor, or dropped); the record is built once;
// local history (pipeline/local_logs.go, SQLite, 7 days by default) keeps
// every collected log and the floor; each destination route gets its own
// copy, with its own selection, redaction, queue and retries (delivery/).
// Traces and metrics exist only at destinations.

const MID_Y = 186;
const INBOUND: BpPoint[] = [
  [196, MID_Y],
  [548, MID_Y],
];
const TO_LOCAL: BpPoint[] = [
  [548, MID_Y],
  [588, MID_Y],
  [588, 63],
  [612, 63],
];
const TO_OTLP: BpPoint[] = [
  [548, MID_Y],
  [588, MID_Y],
  [588, 205],
  [616, 205],
];
const TO_SPLUNK: BpPoint[] = [
  [548, MID_Y],
  [588, MID_Y],
  [588, 303],
  [616, 303],
];
const START = 0.3;
const AT_RECORD = arrivalTime(INBOUND, [414, MID_Y], START);
const OUT_START = arrivalTime(INBOUND, INBOUND[1], START);

function layout(): BpLayout {
  return {
    width: 840,
    height: 372,
    loop: 6,
    // Grouping by frame would list the sources last.
    order: ['src', 'collect', 'record', 'local', 'otlp', 'splunk'],
    zones: [
      { id: 'z-gw', x: 202, y: 104, w: 364, h: 164, tone: 'gateway', label: 'In the gateway' },
      { id: 'z-dest', x: 600, y: 140, w: 234, h: 216, tone: 'plain', label: 'A copy for each destination' },
    ],
    nodes: [
      {
        id: 'src',
        x: 12,
        y: 140,
        w: 184,
        h: 92,
        kind: 'agent',
        title: 'Event sources',
        detail: "hooks, guardrail,\nscans, policy, health,\nagents' own OTLP",
        note: "Agent hooks, the gateway's own checks, scans, policy changes and health, and the records an agent's own OpenTelemetry exporter sends to the gateway.",
      },
      {
        id: 'collect',
        x: 222,
        y: 149,
        w: 170,
        h: 74,
        kind: 'gateway',
        title: 'Collection',
        detail: '14 buckets; each\nsignal on or off',
        pulse: arrivalTime(INBOUND, [222, MID_Y], START),
        note: 'Every record belongs to one of 14 buckets. You can turn off collection per bucket and signal. It runs before routing, so no destination can bring those records back.',
      },
      {
        id: 'record',
        x: 414,
        y: 157,
        w: 134,
        h: 58,
        kind: 'generic',
        title: 'One record',
        detail: 'per event',
        pulse: AT_RECORD,
        note: 'Built once. Local history and every destination start from the same record.',
      },
      {
        id: 'local',
        x: 612,
        y: 26,
        w: 216,
        h: 74,
        kind: 'datastore',
        title: 'Local history',
        detail: 'SQLite: every collected\nlog, kept 7 days',
        pulse: arrivalTime(TO_LOCAL, TO_LOCAL[3], OUT_START),
        note: 'A SQLite database in the DefenseClaw data directory, 7 days by default. It cannot be turned off or filtered. Traces and metrics are not kept locally.',
      },
      {
        id: 'otlp',
        x: 616,
        y: 176,
        w: 204,
        h: 58,
        kind: 'external',
        title: 'OTLP collector',
        detail: 'logs, traces, metrics',
        pulse: arrivalTime(TO_OTLP, TO_OTLP[3], OUT_START),
        note: 'With no send or routes it gets every bucket and every signal its kind supports, unredacted until you choose a redaction profile. It has its own queue and retries, so a slow or failing destination holds up neither agents nor the others.',
      },
      {
        id: 'splunk',
        x: 616,
        y: 274,
        w: 204,
        h: 58,
        kind: 'external',
        title: 'Splunk HEC',
        detail: 'logs only',
        pulse: arrivalTime(TO_SPLUNK, TO_SPLUNK[3], OUT_START),
        note: 'A second destination is a second copy, not a failover. Its kind takes logs only.',
      },
    ],
    edges: [
      { from: 'src', to: 'collect', points: [[196, MID_Y], [222, MID_Y]] },
      { from: 'collect', to: 'record', points: [[392, MID_Y], [414, MID_Y]] },
      { from: 'record', to: 'local', points: [...TO_LOCAL], label: 'logs', labelAt: [588, 128] },
      { from: 'record', to: 'otlp', points: [...TO_OTLP] },
      { from: 'record', to: 'splunk', points: [...TO_SPLUNK] },
      {
        from: 'collect',
        to: 'local',
        points: [
          [372, 149],
          [372, 44],
          [612, 44],
        ],
        label: 'content-free floor',
        labelAt: [480, 44],
        style: 'dotted',
      },
    ],
    packets: [
      { route: [...INBOUND], start: START },
      { route: [...TO_LOCAL], start: OUT_START, tone: 'evidence' },
      { route: [...TO_OTLP], start: OUT_START, tone: 'evidence' },
      { route: [...TO_SPLUNK], start: OUT_START, tone: 'evidence' },
    ],
  };
}

export function ObservabilityFlow({ caption }: { caption?: string }) {
  return (
    <Blueprint
      id="observability"
      title="Where one event goes"
      caption={
        caption ??
        'Each event becomes one record. Local history keeps every collected log, and a content-free floor even when collection is off; traces and metrics go only to destinations. Each destination gets its own copy, with its own buckets, redaction, queue and retries. With no destination, nothing leaves the computer.'
      }
      wide={layout()}
    />
  );
}
