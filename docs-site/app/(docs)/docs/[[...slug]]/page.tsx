import { isListed, source } from '@/lib/source';
import { searchRegions } from '@/lib/search-index';
import { canonicalUrl, site, siteUrl, defaultKeywords } from '@/lib/site';
import { DocsPage, DocsBody, DocsTitle, DocsDescription } from 'fumadocs-ui/page';
import { notFound } from 'next/navigation';
import type { Metadata } from 'next';
import { mdxComponents } from '@/components/mdx-components';
import { BenchmarkDatasetSchema, BreadcrumbSchema, TechArticleSchema } from '@/components/structured-data';
import { ConnectorBrand } from '@/components/connector-brand';
import matrix from '@/data/capability-matrix.json';
import { legacyRedirectFor, legacyRedirects } from '@/lib/redirects';
import { LegacyRedirect } from '@/components/legacy-redirect';
import { BENCHMARK_PAGE } from '@/data/benchmarks';

const connectorIds = new Set(matrix.connectors.map((connector) => connector.id));

// A title two pages share (for example "Policies" for policies/ and
// edge-connector/policies) gets its section in the <title> and on social
// cards, so search results can tell the pages apart. A section's own index
// page keeps its plain title.
const titleCounts = new Map<string, number>();
for (const p of source.getPages()) titleCounts.set(p.data.title, (titleCounts.get(p.data.title) ?? 0) + 1);

function sectionOf(slug: string[] | undefined): string | undefined {
  if (!slug || slug.length < 2) return undefined;
  return source.getPage([slug[0]])?.data.title;
}

function metaTitle(title: string, slug: string[] | undefined): string {
  const section = sectionOf(slug);
  return (titleCounts.get(title) ?? 0) > 1 && section ? `${title} (${section})` : title;
}

function ogImagePath(url: string): string {
  return `/docs-og${url.endsWith('/') ? url.slice(0, -1) : url}.png`;
}

interface PageParams {
  params: Promise<{ slug?: string[] }>;
}

export default async function Page({ params }: PageParams) {
  const slug = (await params).slug;
  const moved = legacyRedirectFor(slug);
  if (moved) return <LegacyRedirect to={moved} />;
  const page = source.getPage(slug);
  if (!page) notFound();

  const MDX = page.data.body;
  const url = canonicalUrl(page.url);

  // Breadcrumb segments are derived from the page tree, not the URL,
  // so dynamic intermediate folders (e.g. "stories") still surface
  // their human-friendly title rather than the slug.
  const crumbs = buildBreadcrumbs(slug ?? []);
  const connectorId =
    slug?.length === 2 && slug[0] === 'connectors' && connectorIds.has(slug[1])
      ? slug[1]
      : null;

  // Default to wide-article (`full: true`) for every docs page. Most of
  // our pages contain at least one wide artifact — capability matrix,
  // CLI flag tables, Flow diagrams — and the narrower 900px column
  // forces horizontal scrolling on 1920px+ monitors. Authors who want
  // the narrower prose-only column for a long-form story page can
  // still opt out explicitly by adding `full: false` to that page's
  // frontmatter.
  const fullWidth = page.data.full ?? true;

  // Pagefind indexes only these regions, and only on listed pages: an
  // unlisted page, a legacy redirect and the site chrome (nav, sidebar,
  // table of contents, footer) never reach the search index.
  const section = sectionOf(slug);
  const indexed = searchRegions(isListed(page), section, page.data.keywords);

  return (
    <DocsPage
      toc={page.data.toc}
      full={fullWidth}
      tableOfContent={{
        enabled: page.data.toc.length > 0,
        style: 'clerk',
        // A labelled landmark, so the rail's links are not loose content
        // outside every landmark (axe region).
        container: { role: 'complementary', 'aria-label': 'On this page' },
      }}
      role="main"
    >
      <BreadcrumbSchema crumbs={crumbs} />
      <TechArticleSchema
        title={page.data.title}
        description={page.data.description ?? site.description}
        url={url}
        image={`${siteUrl}${ogImagePath(page.url)}`}
        section={section}
        dateModified={page.data.updatedAt}
      />
      {page.url === BENCHMARK_PAGE ? <BenchmarkDatasetSchema url={url} /> : null}
      <DocsTitle {...indexed.title}>
        {connectorId ? (
          <span className="docs-title-with-brand">
            <ConnectorBrand id={connectorId} />
            <span>{page.data.title}</span>
          </span>
        ) : page.data.title}
      </DocsTitle>
      {page.data.description ? (
        <DocsDescription {...indexed.description}>{page.data.description}</DocsDescription>
      ) : null}
      <DocsBody {...indexed.body}>
        <MDX components={mdxComponents} />
      </DocsBody>
    </DocsPage>
  );
}

export async function generateStaticParams() {
  return [
    ...source.generateParams(),
    ...Object.keys(legacyRedirects).map((key) => ({ slug: key.split('/') })),
  ];
}

export async function generateMetadata({ params }: PageParams): Promise<Metadata> {
  const slug = (await params).slug;
  const moved = legacyRedirectFor(slug);
  if (moved) {
    return {
      title: 'This page moved',
      robots: { index: false, follow: true },
      alternates: { canonical: canonicalUrl(moved) },
    };
  }
  const page = source.getPage(slug);
  if (!page) return {};

  const canonical = canonicalUrl(page.url);
  // An unlisted page has no card of its own (app/docs-og skips it).
  const ogPath = page.data.unlisted ? '/docs-og/index.png' : ogImagePath(page.url);
  const title = metaTitle(page.data.title, slug);
  // The <title> template adds the product name; social cards need it too.
  const socialTitle = `${title} · ${site.name}`;

  // Per-page canonical URL keeps the indexed surface stable across
  // basePath swaps (project pages → custom domain). The OG image
  // route (see app/docs-og/[...slug]) renders one PNG per docs page
  // at build time so the social card always reflects the current
  // headline.
  return {
    title,
    description: page.data.description ?? site.description,
    keywords: page.data.keywords ?? defaultKeywords,
    alternates: { canonical },
    // An unlisted page is reachable by URL only: keep crawlers from listing it.
    ...(page.data.unlisted ? { robots: { index: false, follow: true } } : {}),
    authors: page.data.authors ?? [{ name: 'Cisco', url: site.organization.url }],
    openGraph: {
      type: 'article',
      title: socialTitle,
      description: page.data.description ?? site.description,
      url: canonical,
      siteName: `Cisco · ${site.name}`,
      images: [
        {
          url: ogPath,
          width: 1200,
          height: 630,
          alt: title,
        },
      ],
      locale: 'en_US',
    },
    twitter: {
      card: 'summary_large_image',
      title: socialTitle,
      description: page.data.description ?? site.description,
      images: [ogPath],
    },
  };
}

function buildBreadcrumbs(slug: string[]): { name: string; url: string }[] {
  const out: { name: string; url: string }[] = [
    { name: site.name, url: '/' },
    { name: 'Docs', url: '/docs' },
  ];
  let acc = '/docs';
  for (const seg of slug) {
    acc += `/${seg}`;
    const page = source.getPage(acc.replace(/^\/docs\/?/, '').split('/').filter(Boolean));
    // Folder labels can exist in Fumadocs meta without a corresponding
    // landing page. Do not advertise those 404 routes in breadcrumb JSON-LD.
    if (!page) continue;
    out.push({
      name: page.data.title,
      url: acc,
    });
  }
  return out;
}
