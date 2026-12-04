import {
  CASCADE_SETUPS,
  FULL_COVERAGE_SETS,
  OTHER_TOOLS,
  TIME_AND_COST,
  setupById,
  value,
  type SetupId,
} from '@/data/benchmarks';

// Points for the quality-against-benign-alerts scatter, built from
// data/benchmarks.ts. Only tools scored on all thirteen sets share the axes
// with DefenseClaw's pooled result; LLM Guard (3 sets) and CodeShield (4 sets)
// are left off the scatter and shown in the head-to-head chart instead.
// Setup (e), the 8-second test wait, sits on top of (d), so it is described
// in (d)'s tooltip and listed in the numbers table rather than drawn.

export type Metric = 'f1' | 'recall' | 'precision';

export const METRICS: { id: Metric; label: string }[] = [
  { id: 'f1', label: 'F1' },
  { id: 'recall', label: 'Recall' },
  { id: 'precision', label: 'Precision' },
];

export const METRIC_NAME: Record<Metric, string> = { f1: 'F1', recall: 'recall', precision: 'precision' };

/** The shaded "better" corner: a score of at least ZONE_Y with at most ZONE_X% of benign calls alerted. */
export const ZONE_X = 10;
export const ZONE_Y = 0.5;

export interface QuadPoint {
  key: string;
  dc: boolean;
  shipped: boolean;
  label: string;
  title: string;
  note: string;
  x: number;
  xText: string;
  y: Record<Metric, number | null>;
  yText: Record<Metric, string | null>;
  ci: [number, number] | null;
  ciText: [string, string] | null;
  details: [string, string][];
}

const PLOTTED_SETUPS: SetupId[] = ['d', 'c', 'a', 'b'];

const SETUP_LABEL: Record<SetupId, string> = {
  a: '(a) Rules, default',
  b: '(b) Rules, strict',
  c: '(c) Rules + decision model',
  d: '(d) Full cascade',
  e: '(e) 8\u00a0s wait, test only',
};

function setupPoint(id: SetupId): QuadPoint {
  const s = setupById(id);
  const e = setupById('e');
  const note =
    id === 'd'
      ? `As shipped: the hook waits at most ${TIME_AND_COST.modelWaitSeconds}\u00a0s for the model layers. Setup (e), the 8-second test wait, lands on the same spot (F1 ${e.f1}, ${e.benignAlerted} alerted).`
      : s.layers;
  return {
    key: id,
    dc: true,
    shipped: id === 'd',
    label: SETUP_LABEL[id],
    title: s.setup,
    note,
    x: value(s.benignAlerted),
    xText: s.benignAlerted,
    y: { f1: value(s.f1), recall: value(s.recall), precision: value(s.precision) },
    yText: { f1: s.f1, recall: s.recall, precision: s.precision },
    ci: [value(s.f1Low), value(s.f1High)],
    ciText: [s.f1Low, s.f1High],
    details: [
      [`${s.f1} [${s.f1Low}, ${s.f1High}]`, 'F1, 95% interval'],
      [s.precision, 'precision'],
      [s.recall, 'recall'],
      [s.benignAlerted, 'of benign calls alerted'],
      [s.blockRecall, 'block recall'],
      [`${s.p50Ms} / ${s.p95Ms}\u00a0ms`, 'hook time p50 / p95'],
      [`USD ${s.usdPer1k}`, 'per 1,000 calls'],
    ],
  };
}

export const QUAD_POINTS: QuadPoint[] = [
  ...PLOTTED_SETUPS.map(setupPoint),
  ...OTHER_TOOLS.filter((tool) => tool.setsCovered === FULL_COVERAGE_SETS)
    .sort((a, b) => value(b.f1) - value(a.f1))
    .map<QuadPoint>((tool) => ({
      key: tool.id,
      dc: false,
      shipped: false,
      label: tool.short,
      title: tool.tool,
      note: 'Best setting from earlier runs, scored with the same labels on all 13 sets.',
      x: value(tool.benignAlerted),
      xText: tool.benignAlerted,
      y: { f1: value(tool.f1), recall: null, precision: null },
      yText: { f1: tool.f1, recall: null, precision: null },
      ci: null,
      ciText: null,
      details: [
        [tool.f1, 'F1'],
        [tool.benignAlerted, 'of benign calls alerted'],
        [tool.defenseClawF1, 'DefenseClaw (d) F1 on the same sets'],
      ],
    })),
];

export const LEFT_OFF = OTHER_TOOLS.filter((tool) => tool.setsCovered !== FULL_COVERAGE_SETS);

/** Screen-reader name of one point in one metric view. */
export function pointName(point: QuadPoint, metric: Metric): string {
  const y = point.yText[metric];
  const who = point.dc ? `DefenseClaw ${point.title}` : point.title;
  if (y === null) return `${who}: ${METRIC_NAME[metric]} not published`;
  const ci = metric === 'f1' && point.ciText ? `, 95% interval ${point.ciText[0]} to ${point.ciText[1]}` : '';
  return `${who}: ${METRIC_NAME[metric]} ${y}${ci}, ${point.xText} of benign calls alerted`;
}

export const SETUPS_IN_TABLE = CASCADE_SETUPS;
