import type { SortedResult } from 'fumadocs-core/search';

// Site search is a Pagefind index built from the exported HTML after
// `next build` (scripts/build-search-index.ts). The browser downloads a
// small entry file and WebAssembly runtime when search opens, then only the
// index shards and page fragments a query needs, so the first result does
// not wait for a whole-site download.

// Attributes for the indexed regions of a docs page. Pagefind indexes only
// elements marked data-pagefind-body, and the build adds only pages that
// have one, so a page that gets none of these (unlisted pages, legacy
// redirects, the home page) and the site chrome around the article stay out
// of search. The h1 and the description outrank body text; the section and
// the page's frontmatter keywords become searchable metadata.
export function searchRegions(listed: boolean, section?: string, keywords: readonly string[] = []) {
  if (!listed) return { title: {}, description: {}, body: {} };
  // One metadata entry per element: Pagefind reads `name:value` and keeps
  // the rest of the attribute as the value.
  const clean = (value: string) => value.replace(/\s+/g, ' ').trim();
  return {
    title: {
      'data-pagefind-body': '',
      'data-pagefind-weight': '10',
      ...(section ? { 'data-pagefind-meta': `section:${clean(section)}` } : {}),
    },
    description: { 'data-pagefind-body': '', 'data-pagefind-weight': '3' },
    body: {
      'data-pagefind-body': '',
      ...(keywords.length ? { 'data-pagefind-meta': `keywords:${keywords.map(clean).join(' / ')}` } : {}),
    },
  };
}

// Pagefind's result fragment, the part of it this site reads.
export interface PagefindLocation {
  weight: number;
  balanced_score: number;
  location: number;
}
export interface PagefindSubResult {
  title: string;
  url: string;
  excerpt: string;
  weighted_locations?: PagefindLocation[];
}
export interface PagefindDocument {
  url: string;
  excerpt: string;
  meta: { title?: string; section?: string; keywords?: string };
  sub_results?: PagefindSubResult[];
}

// The dialog renders result text as Markdown (with <mark> for the matched
// words). Pagefind excerpts are HTML-escaped text with <mark> around
// matches, so escape Markdown punctuation and keep only those tags.
export function excerptMarkdown(html: string): string {
  return html
    .split(/(<\/?mark>)/)
    .map((part) => (part === '<mark>' || part === '</mark>'
      ? part
      : part.replace(/[\\`*_{}[\]()#+\-.!|~>]/g, '\\$&')))
    .join('');
}

function subScore(sub: PagefindSubResult): number {
  return (sub.weighted_locations ?? []).reduce((sum, l) => sum + l.balanced_score, 0);
}

// Map Pagefind documents (already in rank order) to the dialog's rows: the
// page, the best matching passage, then up to `headings` matching sections,
// each linking to its heading anchor.
export function toSortedResults(docs: readonly PagefindDocument[], headings = 3): SortedResult[] {
  const out: SortedResult[] = [];
  for (const doc of docs) {
    const title = doc.meta.title ?? doc.url;
    const pageUrl = doc.url;
    out.push({
      id: pageUrl,
      type: 'page',
      url: pageUrl,
      content: excerptMarkdown(title),
      breadcrumbs: doc.meta.section ? [doc.meta.section] : undefined,
    });
    const subs = [...(doc.sub_results ?? [])].sort((a, b) => subScore(b) - subScore(a));
    const best = subs[0];
    if (doc.excerpt) {
      out.push({
        id: `${pageUrl}::text`,
        type: 'text',
        url: best?.url ?? pageUrl,
        content: excerptMarkdown(doc.excerpt),
      });
    }
    let shown = 0;
    for (const sub of subs) {
      if (shown >= headings) break;
      if (!sub.url.includes('#') || sub.title === title) continue;
      out.push({ id: sub.url, type: 'heading', url: sub.url, content: excerptMarkdown(sub.title) });
      shown += 1;
    }
  }
  return out;
}

// Pagefind matches word prefixes and stems but not misspellings, so the
// build also writes the index's own words (most frequent first) to
// SEARCH_TERMS_FILE, and the dialog corrects a query word that no indexed
// word starts with to the nearest indexed word.
export const SEARCH_TERMS_FILE = 'search-terms.json';

// Restricted Damerau-Levenshtein distance (a swap of two neighbours counts
// once), giving up early once it exceeds `max`.
export function editDistance(a: string, b: string, max: number): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2: number[] = [];
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    const cur = [i];
    let best = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let d = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d = Math.min(d, prev2[j - 2] + 1);
      cur.push(d);
      best = Math.min(best, d);
    }
    if (best > max) return max + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[b.length];
}

// The query with each misspelled word replaced, or undefined when nothing
// changes. A word is left alone when it is short, is not plain letters
// (CLI flags, env var names, paths), or is the start of an indexed word
// (the reader may still be typing). `terms` is ordered most frequent first,
// so a tie goes to the more common word.
export function correctQuery(query: string, terms: readonly string[]): string | undefined {
  let changed = false;
  const words = query.split(/(\s+)/).map((word) => {
    const lower = word.toLowerCase();
    if (lower.length < 4 || !/^[a-z]+$/.test(lower)) return word;
    if (terms.some((t) => t.startsWith(lower))) return word;
    const max = lower.length >= 7 ? 2 : 1;
    let best: string | undefined;
    let bestDistance = max + 1;
    for (const term of terms) {
      const d = editDistance(lower, term, Math.min(max, bestDistance - 1));
      if (d < bestDistance) {
        best = term;
        bestDistance = d;
        if (d === 1) break;
      }
    }
    if (!best) return word;
    changed = true;
    return best;
  });
  return changed ? words.join('') : undefined;
}

// Budgets for the built bundle (scripts/check-search-index.ts). A
// query loads the entry, the runtime, a few index shards and up to
// `RESULT_PAGES` fragments, never the whole bundle; these limits keep each
// of those small on a phone and keep the bundle from growing unnoticed.
export const RESULT_PAGES = 8;
export const SEARCH_SHARD_MAX_BYTES = 512 * 1024;
export const SEARCH_TERMS_MAX_BYTES = 512 * 1024;
export const SEARCH_BUNDLE_MAX_BYTES = 32 * 1024 * 1024;

// Pagefind ranking, tuned on data/search-queries.json: where a word appears
// (title, frontmatter keywords, headings, description) decides the order,
// not how often it repeats in the body, and long reference pages are barely
// pushed down for their length.
export const SEARCH_RANKING = {
  termFrequency: 0,
  pageLength: 0.1,
  termSaturation: 1.4,
  metaWeights: { title: 10, keywords: 5 },
};
