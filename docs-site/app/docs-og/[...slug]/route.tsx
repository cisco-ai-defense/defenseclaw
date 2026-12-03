import { ImageResponse } from 'next/og';
import { existsSync, readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { listedPages, source } from '@/lib/source';
import { site } from '@/lib/site';
import { BENCHMARK_PAGE, CASCADE_BUILD, CASCADE_DATA, setupById, fullCoverageWins } from '@/data/benchmarks';

// Cisco-branded OpenGraph card, 1200x630, one PNG for the home page and one
// for every docs page (`generateStaticParams`), prerendered for the static
// export. Inter comes from @fontsource/inter as static WOFF files, because
// the renderer (satori) reads neither WOFF2 nor variable fonts; without them
// every weight fell back to one regular face.

export const dynamic = 'force-static';
export const contentType = 'image/png';
export const size = { width: 1200, height: 630 };

const INK = '#e6edf2';
const MUTED = '#a7b4be';
const BLUE = '#5fc4e8';
const RULE = 'rgba(167,180,190,0.22)';

function font(weight: number): Buffer {
  return readFileSync(resolve(process.cwd(), `node_modules/@fontsource/inter/files/inter-latin-${weight}-normal.woff`));
}

const FONTS = [400, 600, 700].map((weight) => ({
  name: 'Inter',
  data: font(weight),
  weight: weight as 400 | 600 | 700,
  style: 'normal' as const,
}));

async function loadCiscoLogo(): Promise<string> {
  const bytes = await readFile(resolve(process.cwd(), 'public/images/cisco-logo.png'));
  return `data:image/png;base64,${bytes.toString('base64')}`;
}

/** The sidebar title of a docs folder (its meta.json `title`), else the slug in words. */
function sectionTitle(segment: string): string {
  const meta = resolve(process.cwd(), 'content/docs', segment, 'meta.json');
  if (existsSync(meta)) {
    try {
      const title = JSON.parse(readFileSync(meta, 'utf8')).title;
      if (typeof title === 'string' && title.length > 0) return title;
    } catch {
      // fall through to the slug
    }
  }
  const words = segment.replace(/-/g, ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

interface Stat {
  value: string;
  label: string;
}

/** Benchmark figures for the cards of the pages that publish or quote them. */
function statsFor(url: string | null): Stat[] | null {
  // Benchmark numbers appear on the benchmarks page and the landing page only.
  if (url !== null && url !== BENCHMARK_PAGE) return null;
  const cascade = setupById('d');
  const rules = setupById('a');
  const { wins, total } = fullCoverageWins();
  return [
    { value: cascade.f1, label: 'F1, full cascade' },
    { value: cascade.benignAlerted, label: 'benign alerted, cascade' },
    { value: `${rules.p50Ms} ms`, label: 'p50, rules alone' },
    { value: `${wins} of ${total}`, label: `tools on all ${CASCADE_DATA.sets} sets, lower F1` },
  ];
}

export async function generateStaticParams() {
  // Unlisted pages (frontmatter `unlisted: true`) get no card of their own.
  const pages = listedPages();
  // The route is app/docs-og/[...slug]/route.tsx; the `.png` suffix is part
  // of the last slug segment (`/docs-og/docs/foo/bar.png`).
  return [
    { slug: ['index.png'] },
    ...pages.map((p) => {
      const segments = p.url.split('/').filter(Boolean);
      const last = segments[segments.length - 1];
      return { slug: [...segments.slice(0, -1), `${last}.png`] };
    }),
  ];
}

export async function GET(_request: Request, { params }: { params: Promise<{ slug: string[] }> }) {
  const { slug } = await params;
  const isHome = slug.length === 1 && slug[0] === 'index.png';
  const cleaned = [...slug];
  const last = cleaned.pop() ?? 'index.png';
  cleaned.push(last.replace(/\.png$/, ''));
  const docsSlug = isHome ? [] : cleaned[0] === 'docs' ? cleaned.slice(1) : cleaned;
  const page = isHome ? undefined : source.getPage(docsSlug.length > 0 ? docsSlug : undefined);

  const title = isHome ? 'Guardrails for every AI coding agent' : (page?.data.title ?? site.name);
  const description = isHome
    ? 'Block risky tool calls, scan skills and MCP servers, and keep an audit trail for Claude Code, Codex, Cursor and more.'
    : (page?.data.description ?? site.tagline);
  const section = isHome ? 'Open source from Cisco AI Defense' : docsSlug.length > 1 ? sectionTitle(docsSlug[0]) : 'Documentation';
  const stats = statsFor(isHome ? null : (page?.url ?? '').replace(/\/$/, ''));
  const titleSize = title.length <= 30 ? (stats ? 68 : 76) : title.length <= 52 ? (stats ? 56 : 62) : 52;
  const blurb = description.length > 150 ? `${description.slice(0, 147).replace(/\s+\S*$/, '')}…` : description;
  const ciscoLogo = await loadCiscoLogo();

  return new ImageResponse(
    (
      <div
        style={{
          height: '100%',
          width: '100%',
          display: 'flex',
          flexDirection: 'column',
          background: 'linear-gradient(160deg, #0b1117 0%, #0d1a24 62%, #08283a 100%)',
          color: INK,
          padding: '56px 64px 48px',
          fontFamily: 'Inter',
          borderTop: `8px solid ${BLUE}`,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
            {/* eslint-disable-next-line @next/next/no-img-element -- next/og's satori needs a plain <img> */}
            <img src={ciscoLogo} alt="Cisco" width={56} height={56} style={{ borderRadius: 6 }} />
            <div style={{ display: 'flex', flexDirection: 'column', lineHeight: 1.05 }}>
              <span style={{ fontSize: 26, fontWeight: 700, letterSpacing: -0.6 }}>Cisco</span>
              <span style={{ fontSize: 26, fontWeight: 700, letterSpacing: -0.6, color: BLUE }}>{site.name}</span>
            </div>
          </div>
          <div
            style={{
              display: 'flex',
              padding: '8px 16px',
              border: `1px solid ${RULE}`,
              color: MUTED,
              fontSize: 20,
              fontWeight: 600,
            }}
          >
            {section}
          </div>
        </div>

        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div style={{ display: 'flex', width: 72, height: 4, background: BLUE, marginBottom: 28 }} />
          <span
            style={{
              fontSize: titleSize,
              fontWeight: 700,
              lineHeight: 1.04,
              letterSpacing: titleSize > 60 ? -2.4 : -1.6,
              maxWidth: 1040,
            }}
          >
            {title}
          </span>
          <span style={{ marginTop: 22, fontSize: 26, lineHeight: 1.42, color: MUTED, maxWidth: 1000 }}>{blurb}</span>
          {stats ? (
            <div style={{ display: 'flex', gap: 16, marginTop: 30 }}>
              {stats.map((stat) => (
                <div
                  key={stat.label}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    padding: '12px 18px',
                    border: `1px solid ${RULE}`,
                    background: 'rgba(95,196,232,0.06)',
                    minWidth: 214,
                  }}
                >
                  <span style={{ fontSize: 34, fontWeight: 700, letterSpacing: -1, color: INK }}>{stat.value}</span>
                  <span style={{ fontSize: 18, color: MUTED, marginTop: 2 }}>{stat.label}</span>
                </div>
              ))}
            </div>
          ) : null}
          {stats ? (
            <span style={{ marginTop: 12, fontSize: 18, color: MUTED }}>
              {`DefenseClaw ${CASCADE_BUILD}, ${CASCADE_DATA.sets} third-party tool-call sets`}
            </span>
          ) : null}
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: 19,
            color: MUTED,
            borderTop: `1px solid ${RULE}`,
            paddingTop: 22,
          }}
        >
          <span>github.com/{site.repo.owner}/{site.repo.name}</span>
          <span>Open source · {site.product.license}</span>
        </div>
      </div>
    ),
    { ...size, fonts: FONTS },
  );
}
