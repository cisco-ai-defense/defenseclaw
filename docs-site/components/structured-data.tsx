import { canonicalUrl, site, siteUrl } from '@/lib/site';

// Centralised JSON-LD emitter. Each helper returns a `<script>` tag
// with `application/ld+json`, so they can be composed at any layer
// (root layout, docs page, individual MDX page) without leaking the
// underlying schema.org shape into surrounding markup. We
// deliberately avoid `next/script` because static export needs the
// payload inlined into the HTML — search engines should not have to
// wait for client-side hydration to discover entities.

interface JsonLdProps {
  data: Record<string, unknown> | Record<string, unknown>[];
}

function JsonLd({ data }: JsonLdProps) {
  // The payload is built locally from typed inputs; `<` is escaped so no
  // string in it can close the script element.
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, '\\u003c') }}
    />
  );
}

export function OrganizationSchema() {
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'Organization',
        name: site.organization.name,
        legalName: site.organization.legalName,
        url: site.organization.url,
        logo: `${siteUrl}${site.organization.logo}`,
        sameAs: site.organization.sameAs,
      }}
    />
  );
}

export function WebSiteSchema() {
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'WebSite',
        name: `Cisco · ${site.name}`,
        alternateName: site.name,
        url: canonicalUrl(),
        description: site.description,
        inLanguage: 'en',
        publisher: { '@type': 'Organization', name: site.organization.name, url: site.organization.url },
      }}
    />
  );
}

export function SoftwareSourceCodeSchema() {
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'SoftwareSourceCode',
        name: site.name,
        codeRepository: site.repo.url,
        programmingLanguage: ['Python', 'Go', 'TypeScript'],
        license: site.product.licenseUrl,
        author: {
          '@type': 'Organization',
          name: site.organization.name,
          url: site.organization.url,
        },
      }}
    />
  );
}

export function BreadcrumbSchema({ crumbs }: { crumbs: { name: string; url: string }[] }) {
  if (crumbs.length === 0) return null;
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'BreadcrumbList',
        itemListElement: crumbs.map((c, i) => ({
          '@type': 'ListItem',
          position: i + 1,
          name: c.name,
          item: canonicalUrl(c.url),
        })),
      }}
    />
  );
}

export function TechArticleSchema({
  title,
  description,
  url,
  image,
  section,
  dateModified,
}: {
  title: string;
  description: string;
  url: string;
  image?: string;
  section?: string;
  dateModified?: string;
}) {
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: title,
        description,
        url,
        inLanguage: 'en',
        ...(image ? { image } : {}),
        ...(section ? { articleSection: section } : {}),
        isPartOf: { '@type': 'WebSite', name: `Cisco · ${site.name}`, url: canonicalUrl() },
        mainEntityOfPage: { '@type': 'WebPage', '@id': url },
        author: { '@type': 'Organization', name: site.organization.name, url: site.organization.url },
        publisher: {
          '@type': 'Organization',
          name: site.organization.name,
          logo: { '@type': 'ImageObject', url: `${siteUrl}${site.organization.logo}` },
        },
        // Article dates are optional. A shared placeholder date is less useful
        // than omitting the property; publish a modified date only when the
        // page has explicit provenance in frontmatter.
        ...(dateModified ? { dateModified } : {}),
      }}
    />
  );
}

export function FAQPageSchema({
  questions,
}: {
  questions: { question: string; answer: string }[];
}) {
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'FAQPage',
        mainEntity: questions.map((q) => ({
          '@type': 'Question',
          name: q.question,
          acceptedAnswer: { '@type': 'Answer', text: q.answer },
        })),
      }}
    />
  );
}

export function SoftwareApplicationSchema() {
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'SoftwareApplication',
        name: site.product.name,
        description: site.description,
        applicationCategory: site.product.applicationCategory,
        applicationSubCategory: 'AI agent guardrail',
        operatingSystem: site.product.operatingSystem,
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        isAccessibleForFree: true,
        url: canonicalUrl(),
        image: `${siteUrl}/docs-og/index.png`,
        downloadUrl: `${site.repo.url}/releases/latest`,
        installUrl: canonicalUrl('/docs/get-started/quickstart'),
        softwareHelp: { '@type': 'CreativeWork', url: canonicalUrl('/docs') },
        featureList: [
          'Block risky AI agent tool calls before they run',
          'Scan skills, MCP servers and plugins',
          'Find agents, local models, MCP servers and skills on a machine',
          'Audit log and OpenTelemetry export',
          'Enterprise managed mode with MDM rollout',
        ],
        sameAs: [site.repo.url],
        publisher: { '@type': 'Organization', name: site.organization.name },
        license: site.product.licenseUrl,
      }}
    />
  );
}

/** schema.org Dataset for the published guardrail benchmark results (the benchmarks page). */
export function BenchmarkDatasetSchema({ url }: { url: string }) {
  const results = `${site.repo.url}/blob/main/benchmarks/results`;
  return (
    <JsonLd
      data={{
        '@context': 'https://schema.org',
        '@type': 'Dataset',
        name: 'DefenseClaw guardrail benchmark results',
        description:
          'Precision, recall, F1 with 95% intervals, benign-alert rate, block recall, hook latency and cost per ' +
          '1,000 calls for the DefenseClaw guardrail cascade, with per-set recall and other guardrails scored ' +
          'with the same labels on public tool-call, prompt and tool-result sets.',
        url,
        isAccessibleForFree: true,
        license: site.product.licenseUrl,
        creator: { '@type': 'Organization', name: site.organization.name, url: site.organization.url },
        variableMeasured: [
          'precision',
          'recall',
          'F1',
          'benign calls alerted',
          'block recall',
          'hook time p50 and p95',
          'USD per 1,000 calls',
        ],
        measurementTechnique: 'Replay of labelled tool calls, prompts and tool results through the DefenseClaw hook code',
        distribution: [
          {
            '@type': 'DataDownload',
            encodingFormat: 'application/json',
            contentUrl: `${results}/s7-e2e-1.0.10.json`,
          },
          {
            '@type': 'DataDownload',
            encodingFormat: 'application/json',
            contentUrl: `${results}/public-scorecard-v1.json`,
          },
        ],
      }}
    />
  );
}
