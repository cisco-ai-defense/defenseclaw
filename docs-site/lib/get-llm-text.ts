import { source } from '@/lib/source';
import { canonicalUrl } from '@/lib/site';

// Single helper used by every LLM-facing surface — `/docs/<slug>.md`,
// `/llms-full.txt`, and any AI integration we layer on top later.
// Centralising the formatting means LLM output stays consistent: an
// agent fetching one page sees the same shape as a corpus dump.
//
// Reads `page.data.getText('processed')`, which is the post-rehype/
// remark Markdown produced by Fumadocs MDX once
// `postprocess.includeProcessedMarkdown` is enabled in
// `source.config.ts`. That output drops MDX components in favour of
// plain Markdown, so `<Card>`, `<Flow>`, and friends become readable
// prose / code fences instead of raw JSX literals.
export async function getLLMText(
  page: (typeof source)['$inferPage'],
): Promise<string> {
  const processed = await page.data.getText('processed');
  const url = canonicalUrl(page.url);
  const title = page.data.title;
  const description = page.data.description;
  const header = description
    ? `# ${title}\n\nURL: ${url}\n\n> ${description}\n`
    : `# ${title}\n\nURL: ${url}\n`;
  return `${header}\n${compactTables(processed)}`;
}

// remark pads every GFM table cell to its column's width, which made about
// a third of llms-full.txt spaces. Collapse runs of spaces in table rows and
// shorten separator rows; code fences are left exactly as written.
export function compactTables(markdown: string): string {
  let fence: string | null = null;
  return markdown
    .split('\n')
    .map((line) => {
      const opener = /^\s*(`{3,}|~{3,})/.exec(line);
      if (opener) {
        if (fence === null) fence = opener[1][0];
        else if (opener[1][0] === fence) fence = null;
        return line;
      }
      if (fence !== null || !/^\s*\|.*\|\s*$/.test(line)) return line;
      if (/^\s*\|[\s:|-]+\|\s*$/.test(line)) {
        return line.replace(/(:?)-{3,}(:?)/g, '$1---$2').replace(/ {2,}/g, ' ');
      }
      return line.replace(/(\S) {2,}/g, '$1 ').replace(/\| {2,}/g, '| ');
    })
    .join('\n');
}
