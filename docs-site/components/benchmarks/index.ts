// Benchmark charts and stat strips for MDX pages and the landing page. Data:
// data/benchmarks.ts (copied from content/docs/guardrail/benchmarks.mdx and
// checked against it by scripts/test-benchmark-data.ts).
export { BenchmarkStats } from './stat-strip';
export { BenchmarkQuadrant } from './quadrant';
export { BenchmarkLatency, BenchmarkCost, BenchmarkSetRecall, BenchmarkHeadToHead } from './row-charts';
