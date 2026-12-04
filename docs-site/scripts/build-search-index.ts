import { close, createIndex } from 'pagefind';
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { SEARCH_TERMS_FILE } from '../lib/search-index';

// Build the Pagefind search bundle into out/pagefind from the exported HTML.
// Only pages with data-pagefind-body regions (listed docs pages, see
// lib/search-index.ts) are added, and only those regions are indexed. Runs
// in postbuild, so CI and every deploy build it.
const site = resolve('out');
const output = join(site, 'pagefind');

function htmlFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return path === output ? [] : htmlFiles(path);
    return e.name.endsWith('.html') ? [path] : [];
  });
}

rmSync(output, { recursive: true, force: true });
const { index, errors } = await createIndex({ forceLanguage: 'en' });
if (!index || errors.length) throw new Error(`pagefind: ${errors.join('; ')}`);
let pages = 0;
for (const file of htmlFiles(site)) {
  const content = readFileSync(file, 'utf8');
  if (!content.includes('data-pagefind-body')) continue;
  const url = `/${relative(site, file)}`.replace(/index\.html$/, '');
  const added = await index.addHTMLFile({ url, content });
  if (added.errors.length) throw new Error(`pagefind ${url}: ${added.errors.join('; ')}`);
  pages += 1;
}
const written = await index.writeFiles({ outputPath: output });
if (written.errors.length) throw new Error(`pagefind: ${written.errors.join('; ')}`);
await close();
// The dialog (components/search.tsx) uses only the runtime API; drop the
// prebuilt Pagefind UI bundles so the site does not ship unused scripts.
for (const name of readdirSync(output)) {
  if (/^pagefind-(component-ui|modular-ui|ui|highlight)\./.test(name)) rmSync(join(output, name));
}

// The words of the index, most frequent first, for the dialog's spelling
// correction. Read from the written fragments so the list is exactly the
// indexed text (titles, keywords and article bodies of listed pages).
const counts = new Map<string, number>();
const SIGNATURE = 'pagefind_dcd';
for (const name of readdirSync(join(output, 'fragment'))) {
  const raw = gunzipSync(readFileSync(join(output, 'fragment', name)));
  if (raw.subarray(0, SIGNATURE.length).toString() !== SIGNATURE) throw new Error(`pagefind fragment ${name}: no signature`);
  const data = JSON.parse(raw.subarray(SIGNATURE.length).toString('utf8'));
  for (const fragment of 'content' in data ? [data] : Object.values(data) as { content: string; meta?: Record<string, string> }[]) {
    const text = [fragment.content, fragment.meta?.title, fragment.meta?.keywords].join(' ').toLowerCase();
    for (const word of text.match(/[a-z]{3,}/g) ?? []) counts.set(word, (counts.get(word) ?? 0) + 1);
  }
}
const terms = [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([word]) => word);
writeFileSync(join(output, SEARCH_TERMS_FILE), JSON.stringify(terms));
console.log(`[build-search-index] ${pages} pages and ${terms.length} words indexed into out/pagefind.`);
