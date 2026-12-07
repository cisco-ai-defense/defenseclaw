// Postbuild check of every link on the exported landing page: the hero, the
// sections, the top navigation and the footer. scripts/validate-links.ts only
// reads MDX, so links written in TSX (app/(home), components/home,
// lib/layout-options.tsx, components/footer.tsx) are checked here, against the
// static export itself.
//
// An internal link fails when its page is not in out/ or its #fragment is not
// an id on that page. A link to a legacy "this page moved" stub is reported
// as a warning: it works, but the link should point at the new page.
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

const OUT = resolve(process.cwd(), 'out');
const BASE = (process.env.NEXT_PUBLIC_BASE_PATH ?? '/defenseclaw').replace(/\/+$/, '');

function decode(value: string): string {
  return value.replace(/&amp;/g, '&').replace(/&#x27;/g, "'").replace(/&quot;/g, '"');
}

function hrefs(html: string): string[] {
  const out = new Set<string>();
  for (const match of html.matchAll(/<a\b[^>]*?\bhref="([^"]+)"/gi)) out.add(decode(match[1]));
  return [...out];
}

function targetFile(pathname: string): string | null {
  const relative = pathname.startsWith(`${BASE}/`) ? pathname.slice(BASE.length) : pathname === BASE ? '/' : null;
  if (relative === null) return null;
  const clean = relative.replace(/^\/+|\/+$/g, '');
  const candidates = clean === '' ? ['index.html'] : [`${clean}/index.html`, clean, `${clean}.html`];
  for (const candidate of candidates) {
    const full = resolve(OUT, candidate);
    if (existsSync(full) && !full.endsWith('/')) return full;
  }
  return null;
}

async function run() {
  const home = await readFile(resolve(OUT, 'index.html'), 'utf8');
  const errors: string[] = [];
  const warnings: string[] = [];
  const cache = new Map<string, string>();
  let internal = 0;
  let external = 0;

  for (const href of hrefs(home)) {
    if (/^(https?:|mailto:)/.test(href)) {
      external += 1;
      continue;
    }
    if (href.startsWith('#')) {
      if (!home.includes(`id="${href.slice(1)}"`)) errors.push(`${href}: no such id on the landing page`);
      internal += 1;
      continue;
    }
    internal += 1;
    const [path, fragment] = href.split('#');
    const file = targetFile(path);
    if (!file) {
      errors.push(`${href}: no exported page for ${path}`);
      continue;
    }
    let html = cache.get(file);
    if (html === undefined) {
      html = await readFile(file, 'utf8');
      cache.set(file, html);
    }
    if (/<title>This page moved/i.test(html)) warnings.push(`${href}: points at a moved page; link the new page instead`);
    if (fragment && !html.includes(`id="${fragment}"`)) errors.push(`${href}: no #${fragment} on ${path}`);
  }

  for (const warning of warnings) console.warn(`[validate-home-links] warning: ${warning}`);
  if (errors.length > 0) {
    for (const error of errors) console.error(`[validate-home-links] ${error}`);
    process.exit(1);
  }
  console.log(`[validate-home-links] ${internal} internal and ${external} external links on the landing page resolve.`);
}

void run();
