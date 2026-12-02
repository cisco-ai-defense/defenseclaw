import { Blueprint, type BpEdge, type BpLayout, type BpNode, type BpPoint } from '../blueprint';

// The admission check for one skill, MCP server or plugin, in the order
// policies/rego/admission.rego (and its Go twin, internal/policy/fallback.go)
// decides it: the block list, the allow list, the first-party list (only
// while allow_list_bypass_scan is on), scan_on_install when there is no scan
// result yet, then the scan: a scanner failure is rejected, no findings is
// clean, and findings go to the severity action (a scanner override, then
// admission.<type>.actions, else block). The checks run down the left; what
// each one decides is on the right.

const PATH = { x: 40, w: 360 };
const OUT = { x: 500, w: 260 };
const MID = PATH.x + PATH.w / 2; // 220
const ROW_H = 58;
const rowY = (i: number) => 30 + i * 80;
const rowMid = (i: number) => rowY(i) + ROW_H / 2;

function check(i: number, node: Omit<BpNode, 'x' | 'y' | 'w' | 'h'>): BpNode {
  return { x: PATH.x, y: rowY(i), w: PATH.w, h: ROW_H, ...node };
}

function down(from: string, to: string, i: number, label?: string): BpEdge {
  const points: BpPoint[] = [
    [MID, rowY(i) + ROW_H],
    [MID, rowY(i + 1)],
  ];
  return { from, to, points, label, labelAt: label ? [MID, rowY(i) + ROW_H + 11] : undefined };
}

function exit(from: string, to: string, i: number, label: string, style?: BpEdge['style']): BpEdge {
  return {
    from,
    to,
    points: [
      [PATH.x + PATH.w, rowMid(i)],
      [OUT.x, rowMid(i)],
    ],
    label,
    labelAt: [(PATH.x + PATH.w + OUT.x) / 2, rowMid(i)],
    style,
  };
}

function layout(): BpLayout {
  const nodes: BpNode[] = [
    check(0, {
      id: 'asset',
      kind: 'agent',
      title: 'A skill, MCP server or plugin',
      detail: 'appears or changes',
      note: 'The install watcher checks an asset when it appears in a watched folder or an agent adds it, again every 60 minutes, and when the asset or the scanner settings change. The CLI runs the same check on demand.',
    }),
    check(1, {
      id: 'deny',
      kind: 'decision',
      title: '1. On a block list?',
      detail: 'your asset_policy deny rules',
      note: 'Matched by name and type, and by source path when the rule names one. A deny rule beats an allow rule for the same asset.',
    }),
    check(2, {
      id: 'allow',
      kind: 'decision',
      title: '2. On an allow list?',
      detail: 'your asset_policy allow rules',
      note: 'An allow rule skips the scan.',
    }),
    check(3, {
      id: 'first',
      kind: 'decision',
      title: '3. First party?',
      detail: 'only while allow_list_bypass_scan is on',
      note: "The admission first-party list, matched by name and a folder in the asset's path. With allow_list_bypass_scan off, a first-party asset is scanned like any other.",
    }),
    check(4, {
      id: 'soi',
      kind: 'decision',
      title: '4. Scan on install?',
      detail: 'with no scan result yet',
      note: 'With scan_on_install off, an asset that has no scan result yet is allowed without one. With it on, the asset waits for its scan.',
    }),
    check(5, {
      id: 'scan',
      kind: 'policy',
      title: 'Scan',
      detail: 'the skill, MCP or plugin scanner',
      note: 'Reports the findings and the highest severity. Both scanners use the LLM judge when a model and key are set.',
    }),
    {
      id: 'result',
      x: PATH.x,
      y: rowY(6),
      w: 480,
      h: 96,
      kind: 'decision',
      title: 'The scan result decides',
      detail: 'no findings is clean; with findings,\nthe severity action for that type',
      outcomes: [
        { word: 'clean', tone: 'allow' },
        { word: 'allowed', tone: 'allow' },
        { word: 'warning', tone: 'alert' },
        { word: 'rejected', tone: 'block' },
      ],
      note: "The severity action is the scanner's override for that severity, else admission.skill, .mcp or .plugin, and a severity with no action blocks. Rejected quarantines a skill or plugin and refuses an MCP server's tool calls; warning admits it and queues it for review.",
    },
    { id: 'blocked', x: OUT.x, y: rowY(1), w: OUT.w, h: ROW_H, kind: 'generic', icon: 'octagonX', title: 'Blocked', detail: 'no scan' },
    {
      id: 'allowed',
      x: OUT.x,
      y: rowY(2),
      w: OUT.w,
      h: rowY(4) + ROW_H - rowY(2),
      kind: 'generic',
      icon: 'check',
      title: 'Allowed',
      detail: 'no scan',
    },
    {
      id: 'rejected',
      x: OUT.x,
      y: rowY(5),
      w: OUT.w,
      h: ROW_H,
      kind: 'generic',
      icon: 'octagonX',
      title: 'Rejected',
      detail: 'the scanner failed',
      note: 'A scan that errors or cannot run counts as rejected: admission fails closed.',
    },
  ];
  const edges: BpEdge[] = [
    down('asset', 'deny', 0),
    down('deny', 'allow', 1, 'no'),
    down('allow', 'first', 2, 'no'),
    down('first', 'soi', 3, 'no'),
    down('soi', 'scan', 4, 'on'),
    down('scan', 'result', 5, 'a result'),
    exit('deny', 'blocked', 1, 'yes'),
    exit('allow', 'allowed', 2, 'yes'),
    exit('first', 'allowed', 3, 'yes'),
    exit('soi', 'allowed', 4, 'off'),
    exit('scan', 'rejected', 5, 'fails', 'dashed'),
  ];
  return {
    width: 800,
    height: rowY(6) + 96 + 24,
    nodes,
    edges,
  };
}

export function AdmissionFlow({ caption }: { caption?: string }) {
  return (
    <Blueprint
      id="admission"
      title="How one asset is admitted"
      caption={
        caption ??
        'The admission check for one asset, from policies/rego/admission.rego. The checks run in order and the first one that decides wins, so a block rule beats an allow rule. A scanner that fails counts as rejected.'
      }
      wide={layout()}
    />
  );
}
