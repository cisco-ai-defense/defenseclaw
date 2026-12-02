import { Scene, type SceneLayout, type SceneNode, type ScenePacket, type ScenePath, type ScenePulse, type SceneStep } from '../../scene/scene';

// The admission check for one skill, MCP server or plugin, in the order
// policies/rego/admission.rego (and its Go twin, internal/policy/fallback.go)
// decides it: the block list, the allow list, the first-party list (only
// while allow_list_bypass_scan is on), scan_on_install when there is no scan
// result yet, then the scan: a scanner failure is rejected, no findings is
// clean, and findings go to the severity action (a scanner override, then
// admission.<type>.actions, else block). The checks run down the spine;
// what each one decides is on the right.

const LOOP = 14;

const STEPS: SceneStep[] = [
  {
    at: 0,
    title: 'An asset appears',
    detail: 'A skill, MCP server or plugin appears in a watched folder, or an agent adds it. The check runs again every 60 minutes and when the asset or the scanner settings change.',
    frame: 0.6,
  },
  {
    at: 0.9,
    title: 'On a block list',
    detail: 'A deny rule in asset_policy matches it by name and type, so it is blocked without a scan. A deny rule beats an allow rule.',
    frame: 1.6,
  },
  {
    at: 3.0,
    title: 'No list decides',
    detail: 'Not on a block or allow list, not first party, and scan_on_install is on, so the asset waits for its scan.',
    frame: 4.4,
  },
  {
    at: 5.4,
    title: 'The scan result decides',
    detail: 'No findings is clean. With findings, the severity action for that type answers: allowed, warning or rejected. A warning admits it and queues it for review.',
    frame: 6.6,
  },
  {
    at: 9.2,
    title: 'A failed scan is rejected',
    detail: 'A scan that errors or cannot run counts as rejected: admission fails closed.',
    frame: 11.7,
  },
];

const NOTES = {
  asset:
    'The install watcher checks an asset when it appears in a watched folder or an agent adds it, again every 60 minutes, and when the asset or the scanner settings change. The CLI runs the same check on demand.',
  deny: 'Matched by name and type, and by source path when the rule names one. A deny rule beats an allow rule for the same asset.',
  allow: 'An allow rule skips the scan.',
  first: "The admission first-party list, matched by name and a folder in the asset's path. With allow_list_bypass_scan off, a first-party asset is scanned like any other.",
  soi: 'With scan_on_install off, an asset that has no scan result yet is allowed without one. With it on, the asset waits for its scan.',
  scan: 'Reports the findings and the highest severity. Both scanners use the LLM judge when a model and key are set.',
  result:
    "The severity action is the scanner's override for that severity, else admission.skill, .mcp or .plugin, and a severity with no action blocks. Rejected quarantines a skill or plugin and refuses an MCP server's tool calls; warning admits it and queues it for review.",
  rejected: 'A scan that errors or cannot run counts as rejected: admission fails closed.',
};

const OUTCOMES: SceneNode['outcomes'] = [
  { word: 'clean', tone: 'allow' },
  { word: 'allowed', tone: 'allow' },
  { word: 'warning', tone: 'alert' },
  { word: 'rejected', tone: 'block' },
];

// The spine: one check under the next. `rows` are the centers.
function spine(X: number, rows: number[], labelAt: SceneNode['labelAt'], phone: boolean): { nodes: SceneNode[]; paths: ScenePath[] } {
  const [r0, r1, r2, r3, r4, r5, r6] = rows;
  const yes = (word: string) => (phone ? `\n${word}` : '');
  const nodes: SceneNode[] = [
    { id: 'asset', x: X, y: r0, role: 'agent', glyph: 'package', size: 38, labelAt, title: 'A skill, MCP server or plugin', detail: 'appears or changes', note: NOTES.asset },
    { id: 'deny', x: X, y: r1, role: 'decision', form: 'gate', glyph: 'ban', labelAt, title: '1. On a block list?', detail: `your asset_policy deny rules${yes('yes: blocked, no scan')}`, note: NOTES.deny },
    { id: 'allow', x: X, y: r2, role: 'decision', form: 'gate', glyph: 'listChecks', labelAt, title: '2. On an allow list?', detail: `your asset_policy allow rules${yes('yes: allowed, no scan')}`, note: NOTES.allow },
    { id: 'first', x: X, y: r3, role: 'decision', form: 'gate', glyph: 'packageCheck', labelAt, title: '3. First party?', detail: `only while allow_list_bypass_scan is on${yes('yes: allowed, no scan')}`, note: NOTES.first },
    { id: 'soi', x: X, y: r4, role: 'decision', form: 'gate', glyph: 'timer', labelAt, title: '4. Scan on install?', detail: `with no scan result yet${yes('off: allowed, no scan')}`, note: NOTES.soi },
    { id: 'scan', x: X, y: r5, role: 'policy', glyph: 'scanSearch', size: 40, labelAt, title: 'Scan', detail: `the skill, MCP or plugin scanner${yes('fails: rejected')}`, note: NOTES.scan },
    { id: 'result', x: X, y: r6, role: 'decision', form: 'gate', glyph: 'gitBranch', size: 44, labelAt, title: 'The scan result decides', detail: 'no findings is clean; with findings,\nthe severity action for that type', outcomes: OUTCOMES, outcomesPerRow: phone ? 2 : undefined, note: NOTES.result },
  ];
  const gap = (id: string) => (id === 'asset' ? 19 : id === 'scan' ? 20 : id === 'result' ? 24 : 22);
  const seg = (id: string, from: string, to: string, a: number, b: number, label?: string): ScenePath => ({
    id,
    from,
    to,
    style: 'live',
    points: [
      [X, a + gap(from) + 2],
      [X, b - gap(to) - 2],
    ],
    label,
    labelAt: label ? [X + 10, (a + b) / 2 + 4] : undefined,
    labelAnchor: 'start',
  });
  const paths: ScenePath[] = [
    seg('s0', 'asset', 'deny', r0, r1),
    seg('s1', 'deny', 'allow', r1, r2, 'no'),
    seg('s2', 'allow', 'first', r2, r3, 'no'),
    seg('s3', 'first', 'soi', r3, r4, 'no'),
    seg('s4', 'soi', 'scan', r4, r5, 'on'),
    seg('s5', 'scan', 'result', r5, r6, 'a result'),
  ];
  return { nodes, paths };
}

// One asset down the spine from `from` to `to` (segment indexes), from `t`.
function walk(t: number, from: number, to: number, each: number): ScenePacket[] {
  const out: ScenePacket[] = [];
  for (let i = from; i <= to; i++) out.push({ path: `s${i}`, start: t + (i - from) * (each + 0.04), dur: each, kind: 'dot', tone: 'agent', hold: 0 });
  return out;
}

function wide(): SceneLayout {
  const X = 360;
  const rows = [50, 136, 216, 296, 376, 462, 560];
  const { nodes, paths } = spine(X, rows, 'left', false);
  const OUT = 620;
  nodes.push(
    { id: 'blocked', x: OUT, y: rows[1], role: 'generic', tone: 'block', glyph: 'octagonX', size: 34, labelAt: 'right', title: 'Blocked', detail: 'no scan' },
    { id: 'allowed', x: OUT, y: rows[3], role: 'generic', tone: 'allow', glyph: 'check', size: 34, labelAt: 'right', title: 'Allowed', detail: 'no scan' },
    { id: 'rejected', x: OUT, y: rows[5], role: 'generic', tone: 'block', glyph: 'octagonX', size: 34, labelAt: 'right', title: 'Rejected', detail: 'the scanner failed', note: NOTES.rejected },
  );
  const L = OUT - 19;
  paths.push(
    { id: 'x-deny', from: 'deny', to: 'blocked', style: 'block', points: [[X + 24, rows[1]], [L, rows[1]]], label: 'yes', labelAt: [492, rows[1] - 9] },
    { id: 'x-allow', from: 'allow', to: 'allowed', curve: 'bumpX', points: [[X + 24, rows[2]], [L, rows[3] - 6]], label: 'yes', labelAt: [440, rows[2] - 9] },
    { id: 'x-first', from: 'first', to: 'allowed', points: [[X + 24, rows[3]], [L, rows[3]]], label: 'yes', labelAt: [440, rows[3] - 9] },
    { id: 'x-soi', from: 'soi', to: 'allowed', curve: 'bumpX', points: [[X + 24, rows[4]], [L, rows[3] + 6]], label: 'off', labelAt: [430, rows[4] + 18] },
    { id: 'x-scan', from: 'scan', to: 'rejected', style: 'reply', points: [[X + 22, rows[5]], [L, rows[5]]], label: 'fails', labelAt: [492, rows[5] - 9] },
  );
  const packets: ScenePacket[] = [
    ...walk(0.3, 0, 0, 0.5),
    { path: 'x-deny', start: 1.0, dur: 0.9, kind: 'token', tone: 'block', hold: 0.4 },
    ...walk(3.0, 0, 4, 0.38),
    ...walk(5.4, 5, 5, 0.5),
    { at: [494, rows[6]], start: 6.0, dur: 2.6, kind: 'verdict', tone: 'alert', text: 'warning', rest: [494, rows[6]] },
    ...walk(9.2, 0, 4, 0.3),
    { path: 'x-scan', start: 11.1, dur: 0.9, kind: 'token', tone: 'block', hold: 0.4, rest: [500, rows[5]] },
  ];
  const pulses: ScenePulse[] = [
    { node: 'deny', at: 0.85, tone: 'block' },
    { node: 'blocked', at: 1.9, tone: 'block' },
    { node: 'scan', at: 4.95 },
    { node: 'result', at: 5.9, tone: 'alert' },
    { node: 'scan', at: 10.75, tone: 'block' },
    { node: 'rejected', at: 12.0, tone: 'block' },
  ];
  return { width: 840, height: 640, nodes, paths, packets, pulses };
}

function narrow(): SceneLayout {
  const X = 40;
  const rows = [36, 140, 248, 356, 464, 572, 690];
  const { nodes, paths } = spine(X, rows, 'right', true);
  const R = 304;
  const packets: ScenePacket[] = [
    ...walk(0.3, 0, 0, 0.5),
    { at: [R, rows[1] - 12], start: 1.0, dur: 1.6, kind: 'verdict', tone: 'block', text: 'blocked' },
    ...walk(3.0, 0, 4, 0.38),
    ...walk(5.4, 5, 5, 0.5),
    { at: [262, rows[5] + 62], start: 6.0, dur: 2.6, kind: 'verdict', tone: 'alert', text: 'warning' },
    ...walk(9.2, 0, 4, 0.3),
    { at: [R, rows[5] - 12], start: 11.1, dur: 1.6, kind: 'verdict', tone: 'block', text: 'rejected' },
  ];
  const pulses: ScenePulse[] = [
    { node: 'deny', at: 0.85, tone: 'block' },
    { node: 'scan', at: 4.95 },
    { node: 'result', at: 5.9, tone: 'alert' },
    { node: 'scan', at: 10.75, tone: 'block' },
  ];
  return { width: 350, height: 780, nodes, paths, packets, pulses };
}

export function AdmissionFlow({ caption }: { caption?: string }) {
  return (
    <Scene
      id="admission"
      title="How one asset is admitted"
      caption={
        caption ??
        'The admission check for one asset, from policies/rego/admission.rego. The checks run in order and the first one that decides wins, so a block rule beats an allow rule. A scanner that fails counts as rejected.'
      }
      wide={wide()}
      narrow={narrow()}
      loop={LOOP}
      steps={STEPS}
    />
  );
}
