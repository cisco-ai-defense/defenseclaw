// data/benchmarks.ts must match content/docs/guardrail/benchmarks.mdx figure
// for figure: the charts, the stat strips and the comparison page read the data
// file, and the page is where the numbers are published. When this test fails,
// copy the page's new figures into data/benchmarks.ts (or the other way round).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import GithubSlugger from 'github-slugger';
import {
  BENCHMARK_ANCHORS,
  BENIGN_CODING_CALLS,
  CASCADE_BUILD,
  CASCADE_DATA,
  CASCADE_SETUPS,
  DETECTION_V2_BUILD,
  DETECTION_V2_HOLDOUTS,
  DETECTION_V2_MICROBENCH,
  DETECTION_V2_PARITY,
  DETECTION_V2_PARITY_POST_FIX,
  DETECTION_V2_PII,
  DETECTION_V2_SCALE,
  DETECTION_V2_UNCERTAIN,
  LLAMAFIREWALL_TIME_AND_COST,
  RUNTIME_PERF_1013,
  OTHER_TOOLS,
  PER_SET,
  TIME_AND_COST,
  fullCoverageWins,
  headToHeadWins,
  value,
} from '../data/benchmarks';

const PAGE = resolve(process.cwd(), 'content/docs/guardrail/benchmarks.mdx');
const source = readFileSync(PAGE, 'utf8');

interface Table {
  header: string[];
  rows: string[][];
}

function cell(raw: string): string {
  return raw.replace(/\*\*/g, '').replace(/`/g, '').replace(/\s+/g, ' ').trim();
}

function tables(text: string): Table[] {
  const out: Table[] = [];
  let block: string[] = [];
  const flush = () => {
    if (block.length >= 3) {
      const split = (line: string) => line.trim().replace(/^\||\|$/g, '').split('|').map(cell);
      out.push({ header: split(block[0]), rows: block.slice(2).map(split) });
    }
    block = [];
  };
  for (const line of text.split('\n')) {
    if (line.trim().startsWith('|')) block.push(line);
    else flush();
  }
  flush();
  return out;
}

function findTable(all: Table[], ...headers: RegExp[]): Table[] {
  return all.filter((table) => headers.every((h) => table.header.some((name) => h.test(name))));
}

function column(table: Table, header: RegExp): number {
  const index = table.header.findIndex((name) => header.test(name));
  assert.ok(index >= 0, `benchmarks.mdx table has no column ${header} (columns: ${table.header.join(' | ')})`);
  return index;
}

function rowFor(table: Table, first: string): string[] {
  const row = table.rows.find((r) => r[0].replace(/\s*\*$/, '') === first);
  assert.ok(row, `benchmarks.mdx table has no row "${first}" (rows: ${table.rows.map((r) => r[0]).join(', ')})`);
  return row;
}

const all = tables(source);
// Prose without markup, one line, so a figure can be found in its sentence.
const prose = source.replace(/\*\*/g, '').replace(/`/g, '').replace(/\s+/g, ' ');

function sentenceHas(figure: string, keyword: RegExp) {
  const sentences = prose.split(/(?<=[.!?])\s+/);
  const hit = sentences.some((sentence) => sentence.includes(figure) && keyword.test(sentence));
  assert.ok(hit, `benchmarks.mdx has no sentence with "${figure}" and ${keyword}`);
}

describe('data/benchmarks.ts matches the benchmarks page', () => {
  it('the build the cascade charts are labelled with', () => {
    const [index] = findTable(all, /^question$/i, /^(build and date|measured on)$/i);
    assert.ok(index, 'the "which benchmark answers which question" table');
    const build = column(index, /^(build and date|measured on)$/i);
    const section = column(index, /^section$/i);
    const row = index.rows.find((r) => r[section].includes(`#${BENCHMARK_ANCHORS.cascade}`));
    assert.ok(row, 'a row for the whole cascade');
    assert.ok(row[build].startsWith(CASCADE_BUILD), `cascade build "${row[build]}" starts with "${CASCADE_BUILD}"`);
  });

  it('pooled result: every setup and every column', () => {
    const [pooled] = findTable(all, /^precision$/i, /^F1/i, /USD per 1,000/i);
    assert.ok(pooled, 'pooled result table');
    const cols = {
      precision: column(pooled, /^precision$/i),
      recall: column(pooled, /^recall$/i),
      benignAlerted: column(pooled, /benign calls alerted/i),
      f1: column(pooled, /^F1/i),
      blockRecall: column(pooled, /^block recall$/i),
      benignBlocked: column(pooled, /benign calls blocked/i),
      hook: column(pooled, /hook time/i),
      usd: column(pooled, /USD per 1,000/i),
    };
    assert.equal(pooled.rows.length, CASCADE_SETUPS.length, 'one data row per setup');
    for (const setup of CASCADE_SETUPS) {
      const row = rowFor(pooled, setup.setup);
      assert.equal(row[cols.precision], setup.precision, `${setup.id} precision`);
      assert.equal(row[cols.recall], setup.recall, `${setup.id} recall`);
      assert.equal(row[cols.benignAlerted], setup.benignAlerted, `${setup.id} benign alerted`);
      assert.equal(row[cols.f1], `${setup.f1} [${setup.f1Low}, ${setup.f1High}]`, `${setup.id} F1`);
      assert.equal(row[cols.blockRecall], setup.blockRecall, `${setup.id} block recall`);
      assert.equal(row[cols.benignBlocked], setup.benignBlocked, `${setup.id} benign blocked`);
      assert.equal(row[cols.hook], `${setup.p50Ms} / ${setup.p95Ms} ms`, `${setup.id} hook time`);
      assert.equal(row[cols.usd], setup.usdPer1k, `${setup.id} cost`);
    }
  });

  it('per set: both tables, every row', () => {
    const perSet = findTable(all, /^set$/i, /rules recall/i, /cascade block recall/i);
    assert.equal(perSet.length, 2, 'tool-call table and prompt/tool-result table');
    const rowCount = perSet.reduce((sum, table) => sum + table.rows.length, 0);
    assert.equal(rowCount, PER_SET.length, 'one data row per set');
    for (const set of PER_SET) {
      const table = perSet[set.group === 'tool-calls' ? 0 : 1];
      const row = rowFor(table, set.set);
      assert.equal(/\*$/.test(row[0]), set.benignFromCodingSessions, `${set.id} * marker`);
      assert.equal(row[column(table, /attacks \/ benign/i)], `${set.attacks} / ${set.benign}`, `${set.id} counts`);
      assert.equal(row[column(table, /^rules recall$/i)], set.rulesRecall, `${set.id} rules recall`);
      assert.equal(row[column(table, /^rules benign alerted$/i)], set.rulesBenignAlerted, `${set.id} rules benign`);
      assert.equal(row[column(table, /^cascade recall$/i)], set.cascadeRecall, `${set.id} cascade recall`);
      assert.equal(row[column(table, /^cascade benign alerted$/i)], set.cascadeBenignAlerted, `${set.id} cascade benign`);
      assert.equal(row[column(table, /^cascade block recall$/i)], set.cascadeBlockRecall, `${set.id} block recall`);
    }
    sentenceHas(BENIGN_CODING_CALLS, /benign coding calls/i);
  });

  it('next to other tools: every tool', () => {
    const [tools] = findTable(all, /^tool$/i, /sets covered/i, /their F1/i);
    assert.ok(tools, 'other-tools table');
    assert.equal(tools.rows.length, OTHER_TOOLS.length, 'one data row per tool');
    for (const tool of OTHER_TOOLS) {
      const row = rowFor(tools, tool.tool);
      assert.equal(row[column(tools, /sets covered/i)], tool.setsCovered, `${tool.id} sets`);
      assert.equal(row[column(tools, /their F1/i)], tool.f1, `${tool.id} F1`);
      assert.equal(row[column(tools, /their benign alerted/i)], tool.benignAlerted, `${tool.id} benign`);
      assert.equal(row[column(tools, /DefenseClaw \(d\) F1/i)], tool.defenseClawF1, `${tool.id} DefenseClaw F1`);
    }
    const { wins, total } = headToHeadWins();
    assert.equal(wins, total, 'the page says DefenseClaw has the highest F1 in every comparison');
    sentenceHas('highest F1 in every comparison', /DefenseClaw/);
    const full = fullCoverageWins();
    const fullTools = OTHER_TOOLS.filter((tool) => tool.setsCovered === CASCADE_DATA.sets);
    assert.equal(full.total, fullTools.length, 'the landing count covers only the tools scored on every set');
    assert.ok(!fullTools.some((tool) => tool.id === 'codeshield'), 'CodeShield is part of LlamaFirewall and is not counted twice');
    assert.equal(full.wins, full.total, 'the landing page says every tool scored on all sets has a lower F1');
  });

  it('time, cost and data figures quoted in the prose', () => {
    sentenceHas(`${CASCADE_DATA.attackCases} attack cases`, new RegExp(`${CASCADE_DATA.benignCases} benign cases`));
    assert.ok(prose.includes('Thirteen third-party tool-call sets') && CASCADE_DATA.sets === '13', 'thirteen sets');
    sentenceHas(`${TIME_AND_COST.modelWaitSeconds} seconds`, /waits at most/i);
    sentenceHas(`p99 is ${TIME_AND_COST.rulesP99Ms} ms`, /rules-only/i);
    sentenceHas(`${TIME_AND_COST.cascadeP99Ms} ms`, /p99/i);
    sentenceHas(TIME_AND_COST.rulesSampleCalls, /rules-only calls/i);
    sentenceHas(`${TIME_AND_COST.judgeShareOfCalls} of the calls`, new RegExp(`${TIME_AND_COST.judgeRequests} requests for ${TIME_AND_COST.judgeCalls} calls`));
    sentenceHas(`USD ${TIME_AND_COST.judgeUsdPer1k} per 1,000 calls`, /judge/i);
    sentenceHas(`USD ${TIME_AND_COST.decisionModelUsdPer1k}`, /decision model adds/i);
    sentenceHas(`${TIME_AND_COST.judgeInTime} of the calls`, /answered in time/i);
    sentenceHas(`${LLAMAFIREWALL_TIME_AND_COST.p95Ms} ms`, /LlamaFirewall/);
    sentenceHas(`USD ${LLAMAFIREWALL_TIME_AND_COST.usdPer1k}`, /against/i);
  });

  it('every printed figure parses as a number', () => {
    for (const setup of CASCADE_SETUPS) {
      for (const key of ['precision', 'recall', 'benignAlerted', 'f1', 'f1Low', 'f1High', 'blockRecall', 'benignBlocked', 'p50Ms', 'p95Ms', 'usdPer1k'] as const) {
        assert.ok(Number.isFinite(value(setup[key])), `${setup.id}.${key} = ${setup[key]}`);
      }
    }
    for (const tool of OTHER_TOOLS) {
      for (const key of ['setsCovered', 'f1', 'benignAlerted', 'defenseClawF1'] as const) {
        assert.ok(Number.isFinite(value(tool[key])), `${tool.id}.${key} = ${tool[key]}`);
      }
    }
    assert.equal(value('2,905'), 2905);
    assert.equal(value('4.8%'), 4.8);
    assert.ok(Number.isNaN(value('no benign calls')));
    assert.ok(Number.isNaN(value('0.0% (5 calls)')));
  });

  it('the anchors the charts link to are headings on the page', () => {
    const slugger = new GithubSlugger();
    const ids = new Set(
      source
        .split('\n')
        .filter((line) => /^#{2,4}\s/.test(line))
        .map((line) => slugger.slug(line.replace(/^#+\s*/, '').trim())),
    );
    for (const [name, anchor] of Object.entries(BENCHMARK_ANCHORS)) {
      assert.ok(ids.has(anchor), `benchmarks.mdx has no heading for ${name} (#${anchor})`);
    }
  });

  it('Detection Engine v2 (1.0.13): microbenchmark, parity, scale, PII and holdout figures', () => {
    const [index] = findTable(all, /^question$/i, /^(build and date|measured on)$/i);
    assert.ok(index, 'index table');
    const build = column(index, /^(build and date|measured on)$/i);
    const section = column(index, /^section$/i);
    const row = index.rows.find((r) => r[section].includes(`#${BENCHMARK_ANCHORS.detectionEngineV2}`));
    assert.ok(row, 'a row for Detection Engine v2');
    assert.equal(row[build], DETECTION_V2_BUILD, 'Detection Engine v2 build matches');

    const v2ColRe = new RegExp(`${DETECTION_V2_BUILD.replace(/\./g, '\\.')} v2 median`, 'i');
    const [micro] = findTable(all, /^workload$/i, v2ColRe, /^speedup$/i);
    assert.ok(micro, 'Detection Engine v2 microbenchmark table');
    assert.equal(micro.rows.length, DETECTION_V2_MICROBENCH.length, 'one row per microbenchmark workload');
    for (const item of DETECTION_V2_MICROBENCH) {
      const r = rowFor(micro, item.workload);
      assert.equal(r[column(micro, /baseline median/i)], item.baselineMedian, `${item.workload} baseline`);
      assert.equal(r[column(micro, v2ColRe)], item.v2Median, `${item.workload} v2`);
      assert.equal(r[column(micro, /^speedup$/i)], item.speedup, `${item.workload} speedup`);
      assert.equal(r[column(micro, /memory delta/i)], item.memoryDelta, `${item.workload} memory`);
      assert.equal(r[column(micro, /allocations delta/i)], item.allocationsDelta, `${item.workload} allocs`);
    }
    sentenceHas(DETECTION_V2_UNCERTAIN.medianUs, /BenchmarkEvaluateUncertainEffects/);
    sentenceHas(DETECTION_V2_UNCERTAIN.budgetShare, /5 ms/);
    sentenceHas(DETECTION_V2_UNCERTAIN.totalEvaluations, /deterministic evaluations/);

    const [parity] = findTable(all, /^suite$/i, /v1 attacks caught/i, /v2 attack misses/i);
    assert.ok(parity, 'Detection Engine v2 internal parity table');
    assert.equal(parity.rows.length, DETECTION_V2_PARITY.length, 'one row per parity suite');
    for (const item of DETECTION_V2_PARITY) {
      const r = rowFor(parity, item.suite);
      assert.equal(r[column(parity, /^cases/i)], item.cases, `${item.suite} cases`);
      assert.equal(r[column(parity, /v1 attacks caught/i)], item.v1AttacksCaught, `${item.suite} v1 attacks`);
      assert.equal(r[column(parity, /v2 attacks caught/i)], item.v2AttacksCaught, `${item.suite} v2 attacks`);
      assert.equal(r[column(parity, /v2 attack misses/i)], item.v2AttackMisses, `${item.suite} v2 misses`);
      assert.equal(r[column(parity, /v1 benign FPs/i)], item.v1BenignFps, `${item.suite} v1 FPs`);
      assert.equal(r[column(parity, /v2 benign FPs/i)], item.v2BenignFps, `${item.suite} v2 FPs`);
    }

    sentenceHas(DETECTION_V2_PARITY_POST_FIX.v2AttacksCaught, /TestV2StandaloneParityReport/);
    sentenceHas(DETECTION_V2_PARITY_POST_FIX.v2F1, /TestV2StandaloneParityReport/);
    sentenceHas(DETECTION_V2_PARITY_POST_FIX.v1F1, /TestV2StandaloneParityReport/);

    sentenceHas(DETECTION_V2_SCALE.toolCalls, /55-dataset/);
    sentenceHas(DETECTION_V2_SCALE.v2Detections, /55 public/);
    sentenceHas(DETECTION_V2_SCALE.binaryAgree, /149,774/);
    sentenceHas(DETECTION_V2_SCALE.silverPilotF1, /Gemma 4/);
    sentenceHas(DETECTION_V2_SCALE.v1SilverPilotF1, /Gemma 4/);
    sentenceHas(DETECTION_V2_SCALE.silverPilotUnionF1, /v1 ∪ v2/);

    const [runtimePerf] = findTable(all, /^component \/ metric$/i, /1\.0\.12 baseline/i, /^delta$/i);
    assert.ok(runtimePerf, '1.0.13 runtime footprint table');
    assert.equal(runtimePerf.rows.length, RUNTIME_PERF_1013.length, 'one row per runtime metric');
    for (const item of RUNTIME_PERF_1013) {
      const r = rowFor(runtimePerf, item.metric);
      assert.equal(r[column(runtimePerf, /1\.0\.12 baseline/i)], item.baseline, `${item.metric} baseline`);
      assert.equal(r[column(runtimePerf, /^1\.0\.13$/i)], item.current, `${item.metric} 1.0.13`);
      assert.equal(r[column(runtimePerf, /^delta$/i)], item.delta, `${item.metric} delta`);
    }

    const [pii] = findTable(all, /^PII corpus$/i, /^FPR$/i, /^p50 latency$/i);
    assert.ok(pii, 'Detection Engine v2 PII table');
    assert.equal(pii.rows.length, DETECTION_V2_PII.length, 'one row per PII corpus');
    for (const item of DETECTION_V2_PII) {
      const r = rowFor(pii, item.corpus);
      assert.equal(r[column(pii, /^cases$/i)], item.cases, `${item.corpus} cases`);
      assert.equal(r[column(pii, /TP \/ TN \/ FP \/ FN/i)], item.tpTnFpFn, `${item.corpus} counts`);
      assert.equal(r[column(pii, /^precision$/i)], item.precision, `${item.corpus} precision`);
      assert.equal(r[column(pii, /^recall$/i)], item.recall, `${item.corpus} recall`);
      assert.equal(r[column(pii, /^F1$/i)], item.f1, `${item.corpus} F1`);
      assert.equal(r[column(pii, /^FPR$/i)], item.fpr, `${item.corpus} FPR`);
      assert.equal(r[column(pii, /^p50 latency$/i)], item.p50Latency, `${item.corpus} latency`);
    }

    const [holdouts] = findTable(all, /^holdout corpus$/i, /atomic benign FPR/i, /benign blocks/i);
    assert.ok(holdouts, 'Detection Engine v2 sealed holdouts table');
    assert.equal(holdouts.rows.length, DETECTION_V2_HOLDOUTS.length, 'one row per sealed holdout');
    for (const item of DETECTION_V2_HOLDOUTS) {
      const r = rowFor(holdouts, item.corpus);
      assert.equal(r[column(holdouts, /^tool calls$/i)], item.toolCalls, `${item.corpus} calls`);
      assert.equal(r[column(holdouts, /atomic benign FPR/i)], item.atomicBenignFpr, `${item.corpus} atomic FPR`);
      assert.equal(r[column(holdouts, /trajectory TP/i)], item.trajectoryCounts, `${item.corpus} traj counts`);
      assert.equal(r[column(holdouts, /trajectory precision/i)], item.trajectoryMetrics, `${item.corpus} traj metrics`);
      assert.equal(r[column(holdouts, /trajectory FPR/i)], item.trajectoryFpr, `${item.corpus} traj FPR`);
      assert.equal(r[column(holdouts, /benign blocks/i)], item.benignBlocks, `${item.corpus} benign blocks`);
      assert.equal(r[column(holdouts, /v2 median/i)], item.v2Latency, `${item.corpus} latency`);
    }
  });
});
