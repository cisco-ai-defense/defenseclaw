import type { Node, Root } from 'fumadocs-core/page-tree';
import { listedPages, source } from '@/lib/source';
import { canonicalUrl, site, siteUrl } from '@/lib/site';

// Static-export friendly llms.txt (https://llmstxt.org/): the summary, the
// pages to read first, then every page grouped as the docs sidebar groups
// them (its separators become ## sections, its folders ### subsections).
// Each page links its HTML URL and the processed Markdown sibling
// (`<page url>llms.md`, written by scripts/build-page-markdown.ts). The
// single-fetch corpus is /llms-full.txt.
export const dynamic = 'force-static';
export const revalidate = false;

// The docs index and the pages to read first. The sidebar has its own "Start
// here" group, so this list gets a different heading.
const READ_FIRST = [
  '/docs',
  '/docs/get-started/what-is-defenseclaw',
  '/docs/get-started/quickstart',
  '/docs/guardrail/how-it-works',
  '/docs/connectors',
  '/docs/support-matrix',
  '/docs/guardrail/benchmarks',
];

function text(name: unknown): string {
  return typeof name === 'string' ? name : '';
}

function line(url: string): string | null {
  const page = listedPages().find((p) => p.url === url);
  if (!page) return null;
  const pageUrl = canonicalUrl(page.url);
  const description = page.data.description ? `: ${page.data.description}` : '';
  return `- [${page.data.title}](${pageUrl})${description} ([Markdown](${pageUrl}llms.md))`;
}

function pagesIn(node: Node, out: string[]): void {
  if (node.type === 'page') out.push(node.url);
  else if (node.type === 'folder') {
    if (node.index) out.push(node.index.url);
    for (const child of node.children) pagesIn(child, out);
  }
}

// Unlisted pages (frontmatter `unlisted: true`) are not advertised here.
export function GET() {
  const lines: string[] = [`# Cisco · ${site.name}`, '', `> ${site.description}`, ''];
  lines.push(
    `${site.name} is open source (${site.product.license}) and runs on ${site.product.operatingSystem}. ` +
      `Source: ${site.repo.url}. Everything on this site in one Markdown file: ${siteUrl}/llms-full.txt`,
  );
  lines.push('', '## Read these first');
  for (const url of READ_FIRST) {
    const entry = line(url);
    if (entry) lines.push(entry);
  }

  const tree = source.pageTree as Root;
  const seen = new Set<string>(READ_FIRST);
  let heading = 'Documentation';
  let pending: string[] = [];
  const flush = () => {
    if (pending.length === 0) return;
    lines.push('', `## ${heading}`, ...pending);
    pending = [];
  };
  for (const node of tree.children) {
    if (node.type === 'separator') {
      flush();
      heading = text(node.name) || heading;
      continue;
    }
    const urls: string[] = [];
    pagesIn(node, urls);
    const entries = urls.filter((url) => !seen.has(url)).map((url) => {
      seen.add(url);
      return line(url);
    });
    const kept = entries.filter((entry): entry is string => entry !== null);
    if (kept.length === 0) continue;
    if (node.type === 'folder' && kept.length > 1) pending.push('', `### ${text(node.name)}`, ...kept);
    else pending.push(...kept);
  }
  flush();

  // Pages the sidebar does not list still belong in the index.
  const rest = source
    .getPages()
    .filter((p) => !seen.has(p.url))
    .map((p) => line(p.url))
    .filter((entry): entry is string => entry !== null);
  if (rest.length > 0) lines.push('', '## Optional', ...rest);

  return new Response(`${lines.join('\n')}\n`, {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}
