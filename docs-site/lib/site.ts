// Centralised site identity. Every metadata, OG, JSON-LD, and footer
// surface reads from this module so a future rebrand only needs to
// touch a single file.
export const site = {
  name: 'DefenseClaw',
  // The tagline is the home page title after the name ("DefenseClaw — ...")
  // and the fallback line on social cards; keep it under about 45 characters.
  tagline: 'Open-source guardrails for AI coding agents',
  // Default meta description (pages without their own) and the llms.txt
  // summary; keep it under about 155 characters so search results show it whole.
  description:
    'Open-source guardrails for AI coding agents. Block risky tool calls, scan skills and MCP servers, ' +
    'and audit Claude Code, Codex, Cursor and more.',
  organization: {
    name: 'Cisco Systems, Inc.',
    legalName: 'Cisco Systems, Inc.',
    // Anchors the parent-org link in the footer + JSON-LD. Points
    // at the public Cisco AI Security project hub rather than a
    // sub-brand surface so the lockup reads as "Cisco · DefenseClaw".
    url: 'https://cisco-ai-defense.github.io/',
    logo: '/images/cisco-logo.png',
    sameAs: [
      'https://github.com/cisco-ai-defense/defenseclaw',
      'https://discord.com/invite/nKWtDcXxtx',
      'https://cisco-ai-defense.github.io/',
    ],
  },
  repo: {
    owner: 'cisco-ai-defense',
    name: 'defenseclaw',
    url: 'https://github.com/cisco-ai-defense/defenseclaw',
    discord: 'https://discord.com/invite/nKWtDcXxtx',
  },
  product: {
    name: 'DefenseClaw',
    license: 'Apache-2.0',
    licenseUrl: 'https://opensource.org/licenses/Apache-2.0',
    operatingSystem: 'Windows, macOS, Linux',
    applicationCategory: 'SecurityApplication',
  },
} as const;

// SITE_URL is also re-exposed via NEXT_PUBLIC_SITE_URL in
// next.config.mjs so client components can compose absolute URLs
// (canonical, OG, JSON-LD) without leaking deploy-target details
// into the source tree.
export const siteUrl =
  process.env.NEXT_PUBLIC_SITE_URL ??
  process.env.SITE_URL ??
  'https://cisco-ai-defense.github.io/defenseclaw';

// GitHub Pages serves this static export with `trailingSlash: true`, so the
// slash form is the only URL that returns 200 without a redirect. Keep that
// canonical convention in one place for sitemaps, metadata, JSON-LD, and
// machine-readable documentation indexes.
export function canonicalUrl(pathname = '/'): string {
  const root = siteUrl.replace(/\/+$/, '');
  const path = pathname.replace(/^\/+|\/+$/g, '');
  return path.length === 0 ? `${root}/` : `${root}/${path}/`;
}

// basePath without the trailing slash. Used by sitemap + canonical
// URL composition. Handles both '' (custom domain at root) and a
// project-pages subpath like '/defenseclaw'.
export const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? '';

export const defaultKeywords = [
  'Cisco',
  'DefenseClaw',
  'AI agent guardrails',
  'AI agent security',
  'AI coding agent security',
  'AI coding agent guardrail',
  'Claude Code security',
  'MCP security scanner',
  'prompt injection detection',
  'prompt injection',
  'OpenClaw',
  'Claude Code',
  'Codex',
  'Cursor',
  'Devin',
  'GitHub Copilot CLI',
  'MCP scanner',
  'AI policy',
  'AI audit',
  'OTLP',
  'Splunk',
  'human in the loop',
  'HITL',
];
