import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  correctQuery,
  RESULT_PAGES,
  SEARCH_BUNDLE_MAX_BYTES,
  SEARCH_RANKING,
  SEARCH_SHARD_MAX_BYTES,
  SEARCH_TERMS_FILE,
  SEARCH_TERMS_MAX_BYTES,
  type PagefindDocument,
} from '../lib/search-index';
import { servePagefindFiles } from './pagefind-node';

// Postbuild check of the Pagefind bundle in out/pagefind:
// - the bundle exists, the whole of it stays within budget, and no single
//   shard or fragment a query downloads is large (phone memory);
// - exactly the listed docs pages are indexed: unlisted pages and every page
//   outside the docs article regions stay out;
// - the reader queries in data/search-queries.json (with the dialog's
//   ranking and spelling correction) find their expected page in the top
//   five.
const out = resolve('out');
const bundle = join(out, 'pagefind');

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]);
}

const files = walk(bundle);
let total = 0;
for (const file of files) {
  const { size } = statSync(file);
  total += size;
  if (/\.(pf_index|pf_fragment)$/.test(file) && size > SEARCH_SHARD_MAX_BYTES) {
    throw new Error(`search shard ${relative(out, file)} is ${size} bytes; limit ${SEARCH_SHARD_MAX_BYTES}`);
  }
}
const termsSize = statSync(join(bundle, SEARCH_TERMS_FILE)).size;
if (termsSize > SEARCH_TERMS_MAX_BYTES) {
  throw new Error(`search word list is ${termsSize} bytes; limit ${SEARCH_TERMS_MAX_BYTES}`);
}
if (total > SEARCH_BUNDLE_MAX_BYTES) {
  throw new Error(`search bundle is ${total} bytes; limit ${SEARCH_BUNDLE_MAX_BYTES}`);
}

// Indexed pages: those whose exported HTML carries a data-pagefind-body
// region. Compare with the MDX sources: listed pages in, unlisted pages out.
const html = walk(out).filter((f) => f.endsWith('.html') && !f.startsWith(bundle));
const indexedUrls = new Set(
  html.filter((f) => readFileSync(f, 'utf8').includes('data-pagefind-body'))
    .map((f) => `/${relative(out, f)}`.replace(/index\.html$/, '')),
);
const contentDir = resolve('content/docs');
const expected = new Set<string>();
const unlisted = new Set<string>();
for (const file of walk(contentDir).filter((f) => f.endsWith('.mdx'))) {
  const slug = relative(contentDir, file).replace(/\.mdx$/, '').replace(/(^|\/)index$/, '');
  const url = `/docs/${slug}/`.replace(/\/+/g, '/');
  const front = readFileSync(file, 'utf8').split(/^---$/m)[1] ?? '';
  (/^unlisted:\s*true\s*$/m.test(front) ? unlisted : expected).add(url);
}
const missing = [...expected].filter((u) => !indexedUrls.has(u));
const extra = [...indexedUrls].filter((u) => !expected.has(u));
if (missing.length || extra.length) {
  throw new Error(`search covers the wrong pages; missing: ${missing.join(', ') || 'none'}; not listed: ${extra.join(', ') || 'none'}`);
}
const entry = JSON.parse(readFileSync(join(bundle, 'pagefind-entry.json'), 'utf8'));
const pageCount = Object.values(entry.languages as Record<string, { page_count: number }>)
  .reduce((n, l) => n + l.page_count, 0);
if (pageCount !== expected.size) {
  throw new Error(`search index has ${pageCount} pages; ${expected.size} listed docs pages`);
}

// Query the real bundle through Pagefind's browser runtime.
const restore = servePagefindFiles();
interface Pagefind {
  options(options: { baseUrl: string; ranking: typeof SEARCH_RANKING }): Promise<void>;
  init(): Promise<void>;
  search(q: string): Promise<{ results: { data(): Promise<PagefindDocument> }[] }>;
}
const pf: Pagefind = await import(pathToFileURL(join(bundle, 'pagefind.js')).href);
await pf.options({ baseUrl: '/', ranking: SEARCH_RANKING });
const terms: string[] = JSON.parse(readFileSync(join(bundle, SEARCH_TERMS_FILE), 'utf8'));
await pf.init();
const pageOf = (url: string) => url.replace(/^\/docs\/?/, '').replace(/[#?].*$/, '').replace(/\/$/, '');
const { queries } = JSON.parse(readFileSync('data/search-queries.json', 'utf8')) as {
  queries: { q: string; expect: string[] }[];
};
const misses: string[] = [];
let top1 = 0;
for (const { q, expect } of queries) {
  // The dialog searches the corrected query when it finds anything.
  const corrected = correctQuery(q, terms);
  let found = corrected ? await pf.search(corrected) : undefined;
  if (!found?.results.length) found = await pf.search(q);
  const docs = await Promise.all(found.results.slice(0, RESULT_PAGES).map((r) => r.data()));
  for (const doc of docs) {
    if (unlisted.has(doc.url)) throw new Error(`search returned unlisted page ${doc.url} for "${q}"`);
  }
  const rank = docs.map((d) => pageOf(d.url)).findIndex((p) => expect.includes(p)) + 1;
  if (rank === 1) top1 += 1;
  if (rank === 0 || rank > 5) misses.push(`"${q}" (expected ${expect[0]}, got ${docs[0] ? pageOf(docs[0].url) : 'nothing'})`);
}
restore();
// Every query in the set passes today; allow a few to drift as pages change
// before the build fails, but never a broken or badly ranked search.
const allowed = Math.floor(queries.length * 0.1);
if (misses.length > allowed) {
  throw new Error(`search misses ${misses.length} of ${queries.length} reader queries (allowed ${allowed}):\n  ${misses.join('\n  ')}`);
}
console.log(`[check-search-index] ${pageCount} pages, ${files.length} files, ${total} bytes; `
  + `${queries.length - misses.length}/${queries.length} queries in the top 5, ${top1} first.`
  + (misses.length ? ` Misses: ${misses.join('; ')}` : ''));
