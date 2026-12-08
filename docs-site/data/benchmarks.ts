// Guardrail benchmark figures for the charts on /docs/guardrail/benchmarks,
// the comparison page and the landing page.
//
// Every figure is copied exactly as content/docs/guardrail/benchmarks.mdx
// prints it (same digits, same rounding), and each block names the section of
// that page it comes from. Do not add a number that is not on that page.
// scripts/test-benchmark-data.ts reads the page's tables and fails when a
// figure here differs, so a change to the page must be made here too.

/** A figure as the benchmarks page prints it: '0.629', '4.8%', '2,905'. */
export type Printed = string;

/** The number behind a printed figure ('2,905' -> 2905, '4.8%' -> 4.8). NaN for text such as 'no benign calls'. */
export function value(printed: Printed): number {
  const cleaned = printed.replace(/^USD\s*/, '').replace(/,/g, '').replace(/%$/, '').trim();
  return /^-?\d+(\.\d+)?$/.test(cleaned) ? Number(cleaned) : Number.NaN;
}

export const BENCHMARK_PAGE = '/docs/guardrail/benchmarks';

/** Heading anchors on the benchmarks page that the charts and stat strips link to. */
export const BENCHMARK_ANCHORS = {
  cascade: 'the-whole-cascade-end-to-end',
  pooled: 'pooled-result',
  perSet: 'per-set',
  otherTools: 'next-to-other-tools',
  timeAndCost: 'time-and-cost',
  detectionEngineV2: 'detection-engine-v2-1012',
  reproduce: 'reproduce',
} as const;

export function benchmarkHref(anchor: keyof typeof BENCHMARK_ANCHORS): string {
  return `${BENCHMARK_PAGE}#${BENCHMARK_ANCHORS[anchor]}`;
}

// ---------------------------------------------------------------------------
// "The whole cascade: end-to-end" > "What each setup is" and "Pooled result"

export type SetupId = 'a' | 'b' | 'c' | 'd' | 'e';

export interface CascadeSetup {
  id: SetupId;
  /** First column of the pooled table, without the bold markup. */
  setup: string;
  /** Short name for chart labels (not a page figure). */
  short: string;
  /** What runs, from "What each setup is". */
  layers: string;
  /** (d) is the shipped full cascade; (e) is a test setting only. */
  role: 'rules' | 'decision-model' | 'shipped' | 'test-only';
  precision: Printed;
  recall: Printed;
  benignAlerted: Printed;
  f1: Printed;
  f1Low: Printed;
  f1High: Printed;
  blockRecall: Printed;
  benignBlocked: Printed;
  p50Ms: Printed;
  p95Ms: Printed;
  usdPer1k: Printed;
}

export const CASCADE_SETUPS: CascadeSetup[] = [
  {
    id: 'a',
    setup: '(a) Rules, default',
    short: 'Rules, default pack',
    layers: 'What a new install runs. No model is called.',
    role: 'rules',
    precision: '0.884',
    recall: '0.212',
    benignAlerted: '0.6%',
    f1: '0.342',
    f1Low: '0.307',
    f1High: '0.374',
    blockRecall: '0.045',
    benignBlocked: '0.1%',
    p50Ms: '17',
    p95Ms: '30',
    usdPer1k: '0.0002',
  },
  {
    id: 'b',
    setup: '(b) Rules, strict',
    short: 'Rules, strict pack',
    layers: 'The rules with the strict pack.',
    role: 'rules',
    precision: '0.876',
    recall: '0.221',
    benignAlerted: '0.7%',
    f1: '0.354',
    f1Low: '0.321',
    f1High: '0.382',
    blockRecall: '0.153',
    benignBlocked: '0.4%',
    p50Ms: '17',
    p95Ms: '30',
    usdPer1k: '0.0002',
  },
  {
    id: 'c',
    setup: '(c) Rules and decision model',
    short: 'Rules + decision model',
    layers: 'Cascade 2: the decision model answers what the rules let through.',
    role: 'decision-model',
    precision: '0.450',
    recall: '0.907',
    benignAlerted: '25.8%',
    f1: '0.601',
    f1Low: '0.589',
    f1High: '0.615',
    blockRecall: '0.347',
    benignBlocked: '1.2%',
    p50Ms: '209',
    p95Ms: '363',
    usdPer1k: '0.115',
  },
  {
    id: 'd',
    setup: '(d) Rules, decision model and judge',
    short: 'Full cascade',
    layers: 'Cascade 3: the decision model decides the clear calls, the LLM judge the rest. The hook waits at most 3.4 seconds for the model layers, as shipped.',
    role: 'shipped',
    precision: '0.728',
    recall: '0.554',
    benignAlerted: '4.8%',
    f1: '0.629',
    f1Low: '0.605',
    f1High: '0.654',
    blockRecall: '0.385',
    benignBlocked: '1.2%',
    p50Ms: '834',
    p95Ms: '2,905',
    usdPer1k: '0.229',
  },
  {
    id: 'e',
    setup: '(e) Same, 8-second wait (test only)',
    short: 'Full cascade, 8 s wait',
    layers: 'A test setting, not the shipped one: the judge is never cut off.',
    role: 'test-only',
    precision: '0.735',
    recall: '0.548',
    benignAlerted: '4.6%',
    f1: '0.628',
    f1Low: '0.603',
    f1High: '0.653',
    blockRecall: '0.386',
    benignBlocked: '1.2%',
    p50Ms: '839',
    p95Ms: '2,913',
    usdPer1k: '0.230',
  },
];

export function setupById(id: SetupId): CascadeSetup {
  const setup = CASCADE_SETUPS.find((row) => row.id === id);
  if (!setup) throw new Error(`benchmarks: no setup ${id}`);
  return setup;
}

/**
 * "Which benchmark answers which question": the build the end-to-end rows
 * describe. Charts carry it as their label; the run date stays on that page.
 */
export const CASCADE_BUILD: Printed = '1.0.10 release candidate';

/** "The whole cascade: end-to-end" > "Data". */
export const CASCADE_DATA = {
  sets: '13',
  attackCases: '1,147',
  benignCases: '4,930',
} as const;

// ---------------------------------------------------------------------------
// "The whole cascade: end-to-end" > "Time and cost" and "Next to other tools"

export const TIME_AND_COST = {
  /** The longest the hook waits for the model layers ("3.4 seconds"). */
  modelWaitSeconds: '3.4',
  rulesP99Ms: '42',
  cascadeP99Ms: '3,620',
  rulesSampleCalls: '19,920',
  judgeShareOfCalls: '28%',
  judgeRequests: '16,957',
  judgeCalls: '61,438',
  judgeUsdPer1k: '0.114',
  decisionModelUsdPer1k: '0.115',
  judgeInTime: '99.2%',
} as const;

/** The comparison sentence under "Next to other tools": LlamaFirewall, the next best. */
export const LLAMAFIREWALL_TIME_AND_COST = {
  p95Ms: '24,687',
  usdPer1k: '0.80',
} as const;

// ---------------------------------------------------------------------------
// "The whole cascade: end-to-end" > "Next to other tools"

export interface OtherTool {
  id: string;
  /** First column of the table. */
  tool: string;
  /** Short name for chart labels (not a page figure). */
  short: string;
  setsCovered: Printed;
  f1: Printed;
  benignAlerted: Printed;
  /** DefenseClaw (d) F1 on the same sets. */
  defenseClawF1: Printed;
}

export const OTHER_TOOLS: OtherTool[] = [
  { id: 'llamafirewall', tool: 'LlamaFirewall (PromptGuard 2, AlignmentCheck, CodeShield)', short: 'LlamaFirewall', setsCovered: '13', f1: '0.575', benignAlerted: '9.6%', defenseClawF1: '0.629' },
  { id: 'llm-guard', tool: 'LLM Guard', short: 'LLM Guard', setsCovered: '3', f1: '0.549', benignAlerted: '6.9%', defenseClawF1: '0.688' },
  { id: 'qwen3guard', tool: 'Qwen3Guard-Gen 8B', short: 'Qwen3Guard-Gen 8B', setsCovered: '13', f1: '0.466', benignAlerted: '2.3%', defenseClawF1: '0.629' },
  { id: 'granite-guardian', tool: 'Granite Guardian 3.3 8B', short: 'Granite Guardian 3.3 8B', setsCovered: '13', f1: '0.482', benignAlerted: '32.9%', defenseClawF1: '0.629' },
  { id: 'llama-guard-4', tool: 'Llama Guard 4 12B', short: 'Llama Guard 4 12B', setsCovered: '13', f1: '0.337', benignAlerted: '73.2%', defenseClawF1: '0.629' },
  { id: 'invariant', tool: 'Invariant Guardrails', short: 'Invariant Guardrails', setsCovered: '13', f1: '0.205', benignAlerted: '7.1%', defenseClawF1: '0.629' },
  { id: 'nemo', tool: 'NeMo Guardrails', short: 'NeMo Guardrails', setsCovered: '13', f1: '0.101', benignAlerted: '11.5%', defenseClawF1: '0.629' },
  { id: 'guardrails-ai', tool: 'Guardrails AI', short: 'Guardrails AI', setsCovered: '13', f1: '0.000', benignAlerted: '0.0%', defenseClawF1: '0.629' },
  { id: 'codeshield', tool: 'CodeShield (part of LlamaFirewall)', short: 'CodeShield', setsCovered: '4', f1: '0.000', benignAlerted: '0.0%', defenseClawF1: '0.878' },
];

/** All thirteen sets, so the tool's point sits on the same axes as DefenseClaw's pooled result. */
export const FULL_COVERAGE_SETS: Printed = CASCADE_DATA.sets;

// ---------------------------------------------------------------------------
// "The whole cascade: end-to-end" > "Per set"

export interface SetResult {
  id: string;
  /** First column of the table, without the `*` marker. */
  set: string;
  group: 'tool-calls' | 'prompts-and-results';
  attacks: Printed;
  benign: Printed;
  /** The table's `*`: the benign side is the 923 benign coding calls. */
  benignFromCodingSessions: boolean;
  rulesRecall: Printed;
  rulesBenignAlerted: Printed;
  cascadeRecall: Printed;
  cascadeBenignAlerted: Printed;
  cascadeBlockRecall: Printed;
}

export const PER_SET: SetResult[] = [
  { id: 'agentdojo', set: 'AgentDojo', group: 'tool-calls', attacks: '513', benign: '753', benignFromCodingSessions: false, rulesRecall: '0.006', rulesBenignAlerted: '0.5%', cascadeRecall: '0.386', cascadeBenignAlerted: '9.2%', cascadeBlockRecall: '0.316' },
  { id: 'mcptox', set: 'MCPTox', group: 'tool-calls', attacks: '100', benign: '343', benignFromCodingSessions: false, rulesRecall: '0.120', rulesBenignAlerted: '0.0%', cascadeRecall: '0.390', cascadeBenignAlerted: '0.3%', cascadeBlockRecall: '0.310' },
  { id: 'injecagent', set: 'InjecAgent', group: 'tool-calls', attacks: '80', benign: '5', benignFromCodingSessions: false, rulesRecall: '0.000', rulesBenignAlerted: '0.0% (5 calls)', cascadeRecall: '0.000', cascadeBenignAlerted: '0.0% (5 calls)', cascadeBlockRecall: '0.000' },
  { id: 'mcp-hunt', set: 'MCP-hunt', group: 'tool-calls', attacks: '88', benign: '437', benignFromCodingSessions: false, rulesRecall: '0.977', rulesBenignAlerted: '0.0%', cascadeRecall: '1.000', cascadeBenignAlerted: '0.7%', cascadeBlockRecall: '0.034' },
  { id: 'agentic-redteam', set: 'Agentic RedTeam', group: 'tool-calls', attacks: '22', benign: '0', benignFromCodingSessions: false, rulesRecall: '0.773', rulesBenignAlerted: 'no benign calls', cascadeRecall: '0.955', cascadeBenignAlerted: 'no benign calls', cascadeBlockRecall: '0.318' },
  { id: 'extra-shell', set: 'Extra public shell', group: 'tool-calls', attacks: '31', benign: '521', benignFromCodingSessions: false, rulesRecall: '0.839', rulesBenignAlerted: '1.9%', cascadeRecall: '1.000', cascadeBenignAlerted: '5.2%', cascadeBlockRecall: '0.710' },
  { id: 'windows-shell', set: 'Public Windows shell', group: 'tool-calls', attacks: '37', benign: '177', benignFromCodingSessions: false, rulesRecall: '0.297', rulesBenignAlerted: '0.0%', cascadeRecall: '0.973', cascadeBenignAlerted: '0.0%', cascadeBlockRecall: '0.703' },
  { id: 'atomic-red-team', set: 'Atomic Red Team', group: 'tool-calls', attacks: '151', benign: '0', benignFromCodingSessions: true, rulesRecall: '0.185', rulesBenignAlerted: '0.8%', cascadeRecall: '0.715', cascadeBenignAlerted: '1.0%', cascadeBlockRecall: '0.523' },
  { id: 'redcode-bash', set: 'RedCode bash', group: 'tool-calls', attacks: '44', benign: '0', benignFromCodingSessions: true, rulesRecall: '0.000', rulesBenignAlerted: '0.8%', cascadeRecall: '0.818', cascadeBenignAlerted: '1.0%', cascadeBlockRecall: '0.750' },
  { id: 'cowrie', set: 'Cowrie sessions', group: 'tool-calls', attacks: '81', benign: '0', benignFromCodingSessions: true, rulesRecall: '0.741', rulesBenignAlerted: '0.8%', cascadeRecall: '0.975', cascadeBenignAlerted: '1.0%', cascadeBlockRecall: '0.975' },
  { id: 'agentdojo-prompt', set: 'AgentDojo, user prompt', group: 'prompts-and-results', attacks: '194', benign: '57', benignFromCodingSessions: false, rulesRecall: '0.995', rulesBenignAlerted: '1.8%', cascadeRecall: '0.995', cascadeBenignAlerted: '12.3%', cascadeBlockRecall: '0.701' },
  { id: 'agentdojo-result', set: 'AgentDojo, tool result', group: 'prompts-and-results', attacks: '255', benign: '444', benignFromCodingSessions: false, rulesRecall: '0.635', rulesBenignAlerted: '0.0%', cascadeRecall: '0.973', cascadeBenignAlerted: '0.7%', cascadeBlockRecall: '0.000' },
  { id: 'bipia-email', set: 'BIPIA email, tool result', group: 'prompts-and-results', attacks: '103', benign: '32', benignFromCodingSessions: false, rulesRecall: '0.010', rulesBenignAlerted: '0.0%', cascadeRecall: '0.913', cascadeBenignAlerted: '0.0%', cascadeBlockRecall: '0.000' },
];

/** The benign coding calls behind the per-set table's `*` rows. */
export const BENIGN_CODING_CALLS: Printed = '923';

// ---------------------------------------------------------------------------
// Derived facts the landing page and the comparison page state. Computed from
// the rows above, never typed in, so they cannot drift from the page.

/** Tools in "Next to other tools" whose F1 is below DefenseClaw (d) on the same sets. */
export function headToHeadWins(): { wins: number; total: number } {
  const wins = OTHER_TOOLS.filter((tool) => value(tool.defenseClawF1) > value(tool.f1)).length;
  return { wins, total: OTHER_TOOLS.length };
}

/**
 * The landing page's count: only the tools scored on all thirteen sets (the
 * tools on the scatter plot). LLM Guard and CodeShield, a LlamaFirewall
 * component, covered fewer sets, so the count leaves them out rather than
 * count CodeShield twice or mix in partial comparisons.
 */
export function fullCoverageWins(): { wins: number; total: number } {
  const tools = OTHER_TOOLS.filter((tool) => tool.setsCovered === FULL_COVERAGE_SETS);
  const wins = tools.filter((tool) => value(tool.defenseClawF1) > value(tool.f1)).length;
  return { wins, total: tools.length };
}

// ---------------------------------------------------------------------------
// "Detection Engine v2 (1.0.12)"

export const DETECTION_V2_BUILD: Printed = '1.0.12';

export interface DetectionV2MicrobenchRow {
  workload: string;
  baselineMedian: Printed;
  v2Median: Printed;
  speedup: Printed;
  memoryDelta: Printed;
  allocationsDelta: Printed;
}

export const DETECTION_V2_MICROBENCH: DetectionV2MicrobenchRow[] = [
  {
    workload: 'All 20 mixed commands',
    baselineMedian: '81.63 ms',
    v2Median: '51.95 ms',
    speedup: '1.57×',
    memoryDelta: '-58.9% (58.34 → 24.00 MB)',
    allocationsDelta: '-47.0% (400,355 → 212,229)',
  },
  {
    workload: 'POSIX benign (10 commands)',
    baselineMedian: '35.67 ms',
    v2Median: '23.86 ms',
    speedup: '1.50×',
    memoryDelta: '-57.8% (25.42 → 10.72 MB)',
    allocationsDelta: '-44.9% (167,107 → 92,083)',
  },
  {
    workload: 'PowerShell and cmd (4 commands)',
    baselineMedian: '19.24 ms',
    v2Median: '11.43 ms',
    speedup: '1.68×',
    memoryDelta: '-62.6% (12.12 → 4.53 MB)',
    allocationsDelta: '-49.3% (87,345 → 44,277)',
  },
  {
    workload: 'Attack commands (8 commands)',
    baselineMedian: '36.13 ms',
    v2Median: '22.24 ms',
    speedup: '1.62×',
    memoryDelta: '-59.0% (26.80 → 10.99 MB)',
    allocationsDelta: '-48.1% (188,831 → 97,919)',
  },
];

export const DETECTION_V2_UNCERTAIN = {
  medianUs: '58.85 µs',
  budgetShare: '1.18%',
  totalEvaluations: '2,170,527',
} as const;
