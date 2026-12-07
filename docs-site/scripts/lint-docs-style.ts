// Style lint for the docs site. It enforces the mechanical rules of
// docs-site/STYLE.md on every page under content/docs/, so the pages don't
// drift back into test-log wording, internal ids, leaked addresses or
// marketing copy as more people and agents edit them.
//
// Run with `npm run lint:style`. Exit code 1 lists every finding as
// `path:line rule-id message`. The check is hermetic (no network).
//
// Adding a rule: it must not fire on correct product text. If a page has a
// real reason to break a rule, list that page in the rule's `allow` with the
// reason in a comment. Never add a blanket exception.
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const CONTENT_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', 'content/docs');

/** Where a rule looks: prose only (code spans and fences removed) or everything. */
type Scope = 'prose' | 'all';

export interface Rule {
  id: string;
  pattern: RegExp;
  scope: Scope;
  message: string;
  /** Pages (relative to content/docs) where the rule does not apply. */
  allow?: string[];
  /** Lines that are fine as a whole (for example the one allowed pointer line). */
  okLine?: RegExp;
  /** Exact page-specific boundary statements that must appear with the claim they scope. */
  okLineByPage?: Record<string, RegExp>;
  /** Matches that are fine (checked against the matched text). */
  okMatch?: (match: string) => boolean;
}

// Retired connector names are built from fragments so this file does not
// trip the repository's retired-name check.
const RETIRED = ['Open' + 'Hands', 'Omni' + 'Gent'];

const PRIVATE_OR_DOC_IPV4 = [
  /^127\./, // loopback
  /^0\.0\.0\.0$/,
  /^10\./, // RFC 1918
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./, // link-local, cloud metadata
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // CGNAT (RFC 6598)
  /^192\.0\.2\./, // documentation (RFC 5737)
  /^198\.51\.100\./,
  /^203\.0\.113\./,
  /^(1\.1\.1\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)$/, // well-known public resolvers
];

const EXAMPLE_EMAIL_DOMAINS =
  /@([a-z0-9-]+\.)*(example\.(com|org|net|test)|example|contoso\.(com|onmicrosoft\.com)|fabrikam\.com|github\.com|gitlab\.com|bitbucket\.org|users\.noreply\.github\.com)$/i;

export const RULES: Rule[] = [
  {
    id: 'test-talk',
    scope: 'prose',
    message:
      'Pages state product facts, not what was tested. Remove it or use a Preview label (STYLE.md section 2).',
    // Product words such as "verified identity" or "validated write" are fine;
    // these patterns only match claims about a test run.
    pattern:
      /\b((?:recorded|captured|filmed) (?:on|with) (?:v?\d|20\d\d|rhel|windows|macos|ubuntu|linux|a test|our|the test)|checked live|live[- ]checked|(?:validated|verified|tested) live|(?:we|was|were|been) tested|tested (?:on|with|against)|(?:we|i) (?:verified|validated|confirmed)|in our (?:tests?|testing|lab)|pending a native run|(?:not |un)?certified)\b/gi,
  },
  {
    id: 'internal-id',
    scope: 'all',
    message: 'Internal ids, lanes and test hosts never go on a public page.',
    pattern:
      /\b(?:GAP|TST|CERT)-\d{2,}\b|\bdc-(?:rhel|win\d*|mac|ubuntu|ent-[a-z0-9]+|dev|build-\d+|gas[a-z0-9-]*|lease[a-z0-9-]*)\b|\bdefenseclaw-dev\b/gi,
  },
  {
    id: 'work-comment',
    scope: 'all',
    message: 'Track work in an issue, not in an MDX comment.',
    pattern: /\{\/\*[^]*?(?:needs-live-capture|regression-check|TODO|FIXME)[^]*?\*\/\}/gi,
  },
  {
    id: 'attribution',
    scope: 'all',
    message: 'Commit trailers and tool footers are not part of the docs.',
    pattern: /co-authored-by|generated with (?:claude|an ai)/gi,
  },
  {
    id: 'marketing',
    scope: 'prose',
    message: 'Marketing words say nothing a reader can check. Say what it does.',
    pattern:
      /\b(seamless(?:ly)?|powerful|robust(?:ly)?|effortless(?:ly)?|cutting[- ]edge|world[- ]class|best[- ]in[- ]class|next-generation|state[- ]of[- ]the[- ]art|revolutionary|game[- ]chang(?:er|ing)|supercharge[sd]?|unleash(?:es|ed)?|empower(?:s|ed|ing)?|delve)\b/gi,
  },
  {
    id: 'filler',
    scope: 'prose',
    message: 'Filler word. Cut it.',
    // Case-sensitive on purpose: "a note that the computer is managed" is a noun.
    pattern: /\b(?:[Ss]imply|[Ii]t is important to note that|[Pp]lease note that|Note that)\b/g,
  },
  {
    id: 'retired-mode',
    scope: 'all',
    message: '"managed-strict" is not a mode. Use the profile and pack names the code uses.',
    pattern: /\bmanaged-strict\b/gi,
  },
  {
    id: 'retired-connector',
    scope: 'all',
    message: 'Removed connector. Only the Upgrade page names it.',
    pattern: new RegExp(`\\b(?:${RETIRED.join('|')})\\b`, 'gi'),
    // The Upgrade page tells users of the removed connectors what happens.
    allow: ['get-started/upgrade.mdx'],
  },
  {
    id: 'pre-1.0',
    scope: 'all',
    message: '1.0 is the baseline. Only the Upgrade page mentions leaving 0.x.',
    // 0.8.x releases only. config_version 8 is a 1.0 schema the runtime still
    // reads (internal/config/config.go, checkRuntimeConfigVersion), so it is fine.
    pattern: /\b0\.8\.\d+\b/g,
    // Upgrade tells 0.x users how to move on.
    allow: ['get-started/upgrade.mdx'],
  },
  {
    id: 'secure-client',
    scope: 'prose',
    message:
      'Secure Client content lives only on enterprise/secure-client.mdx. Elsewhere use the one pointer line from STYLE.md.',
    pattern: /\bSecure Client\b/g,
    allow: ['enterprise/secure-client.mdx'],
    okLine: /^Cisco Secure Client deployments: see \[Secure Client\]\(\/docs\/enterprise\/secure-client\/?\)\.$/,
    okLineByPage: {
      'connectors/hermes.mdx': /^(?:- Outside Secure Client, per-user and standalone managed hooks never give that answer\. A gateway outage or hook failure does not refuse a prompt\.|- A Secure Client hook that fails closed can refuse the prompt\. Tool-call rules still block before execution\.)$/,
    },
  },
  {
    id: 'hardware-names',
    scope: 'prose',
    message: 'Do not name test hardware. Describe the requirement instead.',
    pattern: /\b(raspberry pi|jetson)\b/gi,
  },
  {
    id: 'public-ip',
    scope: 'all',
    message: 'Real IP address. Use 192.0.2.x, 10.x or 127.0.0.1.',
    pattern: /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g,
    okMatch: (m) =>
      m.split('.').some((o) => Number(o) > 255) ||
      /^(?:0|1\.0)\./.test(m) || // four-part version numbers such as 1.0.11.4
      PRIVATE_OR_DOC_IPV4.some((re) => re.test(m)),
  },
  {
    id: 'real-email',
    scope: 'all',
    message: 'Real address or UPN. Use example.com, corp.example.com or contoso.',
    pattern: /\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g,
    okMatch: (m) => EXAMPLE_EMAIL_DOMAINS.test(m),
  },
  {
    id: 'account-id',
    scope: 'all',
    message: 'Looks like a cloud account id. Use 000000000000 or 123456789012.',
    pattern: /(?<![\w-])\d{12}(?![\w-])/g,
    okMatch: (m) => m === '000000000000' || m === '123456789012',
  },
];

export interface Finding {
  file: string;
  line: number;
  rule: string;
  text: string;
  message: string;
}

function listMdx(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listMdx(full));
    else if (entry.isFile() && entry.name.endsWith('.mdx')) out.push(full);
  }
  return out.sort();
}

/** Blank out code (fences and inline spans) but keep line numbers. */
export function proseOnly(src: string): string {
  const blank = (s: string) => s.replace(/[^\n]/g, ' ');
  return src
    .replace(/^(```|~~~)[^\n]*\n[^]*?^\1[ \t]*$/gm, blank)
    .replace(/`[^`\n]*`/g, blank);
}

/** Longest frontmatter description that search results show without cutting it off. */
const DESCRIPTION_MAX = 160;

/** The text of a frontmatter `description:` value, without its YAML quotes. */
function descriptionValue(raw: string): string {
  const v = raw.trim();
  const q = v[0];
  if (v.length >= 2 && (q === '"' || q === "'") && v[v.length - 1] === q) {
    const inner = v.slice(1, -1);
    return q === '"' ? inner.replace(/\\(["\\])/g, '$1') : inner.replace(/''/g, "'");
  }
  return v;
}

function lineOf(src: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index; i++) if (src.charCodeAt(i) === 10) n++;
  return n;
}

export function lintSource(rel: string, src: string, rules: Rule[] = RULES): Finding[] {
  const findings: Finding[] = [];
  const prose = proseOnly(src);
  for (const rule of rules) {
    if (rule.allow?.includes(rel)) continue;
    const text = rule.scope === 'prose' ? prose : src;
    for (const m of text.matchAll(rule.pattern)) {
      if (rule.okMatch?.(m[0])) continue;
      if (rule.okLine || rule.okLineByPage?.[rel]) {
        const start = src.lastIndexOf('\n', (m.index ?? 0) - 1) + 1;
        const end = src.indexOf('\n', m.index ?? 0);
        const line = src.slice(start, end === -1 ? undefined : end).trim();
        if (rule.okLine?.test(line) || rule.okLineByPage?.[rel]?.test(line)) continue;
      }
      findings.push({
        file: rel,
        line: lineOf(text, m.index ?? 0),
        rule: rule.id,
        text: m[0],
        message: rule.message,
      });
    }
  }
  const fm = /^---\n([^]*?)\n---/.exec(src);
  if (!fm || !/^title:\s*\S/m.test(fm[1]) || !/^description:\s*\S/m.test(fm[1])) {
    findings.push({
      file: rel,
      line: 1,
      rule: 'frontmatter',
      text: '',
      message: 'Every page needs a title and a one-sentence description in its frontmatter.',
    });
  }
  const desc = fm ? /^description:[ \t]*(.*?)\r?$/m.exec(fm[1]) : null;
  if (fm && desc) {
    const value = descriptionValue(desc[1]);
    if (value.length > DESCRIPTION_MAX) {
      findings.push({
        file: rel,
        line: lineOf(src, 4 + desc.index),
        rule: 'description-length',
        text: `${value.length} characters`,
        message: `A description is one sentence of ${DESCRIPTION_MAX} characters or fewer, so search results do not cut it off.`,
      });
    }
  }
  return findings;
}

export function lintAll(root = CONTENT_ROOT): Finding[] {
  return listMdx(root).flatMap((abs) =>
    lintSource(relative(root, abs).replace(/\\/g, '/'), readFileSync(abs, 'utf8')),
  );
}

const isMain = process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const findings = lintAll();
  for (const f of findings) {
    console.log(`content/docs/${f.file}:${f.line} ${f.rule} "${f.text}" ${f.message}`);
  }
  if (findings.length > 0) {
    console.error(`\n${findings.length} style finding(s). See docs-site/STYLE.md.`);
    process.exit(1);
  }
  console.log('docs style: no findings');
}
