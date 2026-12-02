# DefenseClaw documentation site

Cisco · DefenseClaw narrative documentation, built with [Fumadocs](https://www.fumadocs.dev) on top of Next.js. Statically exported and deployed to GitHub Pages on every push to `main`.

## Local development

```bash
cd docs-site
npm ci
npm run dev      # http://localhost:3000/defenseclaw/
```

The dev server picks the `BASE_PATH` env var as the basePath; if unset, it defaults to `/defenseclaw` to mirror the GitHub Pages deployment. Run with `BASE_PATH=` to develop with no basePath:

```bash
BASE_PATH= npm run dev
```

## Build

```bash
BASE_PATH=/defenseclaw npm run build       # static export to ./out
npx serve out                              # smoke-test the export
```

The build pre-renders every docs page, every dynamic OG image, the sitemap, robots.txt, the `llms.txt` + `llms-full.txt` corpora, and a per-page `llms.md` Markdown sibling next to every `index.html` (emitted by the `postbuild` script). `postbuild` also builds the Pagefind search bundle in `out/pagefind`.

## Quality gates

```bash
npm run test:docs-style          # STYLE.md rules (lint-docs-style.ts) and their unit tests
npm run validate-links          # internal MDX links and anchors
npm run validate-snippets       # bash syntax in docs/ and site shell fences
npm run test:policy-creator      # policy-creator unit tests
npm run test:feature-demos       # feature-demo data/component tests
npm run test:search              # lazy startup, prefix results, index budget
npm run test:benchmark-data      # chart data matches the benchmarks page tables
npm run build                    # static export plus postbuild checks
```

`validate-links` walks every `.mdx` under `content/docs/`, builds a slug catalog, and validates every `<a href>` plus `<Card href>` reference against it. Internal-only — never hits the network — so it's safe to run in pre-merge CI.

`check-diagram-widths` runs automatically as part of `postbuild` after `npm run build`. It walks every static HTML page under `out/`, extracts every `<Flow>` / `<Sequence>` natural width from the lightbox `data-natural-width` attribute, and:

- Warns above the **840px** ideal article-canvas width.
- **Fails** above **1168px** unless the diagram opted in via `<Flow oversize />` / `<Sequence oversize />`.

Authoring contract for new diagrams lives in [`components/diagram/AUTHORING.md`](components/diagram/AUTHORING.md).

`validate-home-links` also runs in `postbuild`: every link on the built landing page (`out/index.html`), including `#fragment` targets, must resolve to a page in `out/`, and links that land on a "This page moved" stub are reported.

## Search

Search is a [Pagefind](https://pagefind.app) bundle built from the exported
HTML in `postbuild` (`scripts/build-search-index.ts`) into `out/pagefind`. Only
listed docs pages are indexed, and only their title, description, keywords
and article body (`searchRegions` in `lib/search-index.ts`): unlisted pages,
legacy redirects, the home page and the site chrome stay out. Nothing loads
until the dialog opens (`search.preload: false` in
`components/root-provider.tsx`); then the browser fetches about 220 KB (the
entry file, the WebAssembly runtime and the word list used for spelling
correction), and each query fetches only the index shards and result
fragments it needs, usually under 125 KB. Title and keyword matches rank
above body text (`SEARCH_RANKING`).

`postbuild` then runs `scripts/check-search-index.ts`, which fails the build if
the bundle is missing or over budget, if a shard is over 512 KB, if the indexed
pages differ from the listed pages, or if more than a tenth of the reader
queries in `data/search-queries.json` miss their expected page in the top five.
Add a query there when readers report a search that fails. Search tests
(`npm run test:search`) build a small bundle from fixture pages and run before
the static export.

## Authoring

Read [`STYLE.md`](STYLE.md) before you write or review a page. It is the
contract for voice, page shapes, status labels, what never goes on a public
page, and when a diagram or chart earns its place. `npm run lint:style` prints
every finding with its file and line.

- All MDX lives under `content/docs/`. Add a page by dropping an MDX file and listing it in the local `meta.json`.
- Frontmatter contract is defined in `source.config.ts` — extends Fumadocs' built-in schema with optional `keywords`, `updatedAt`, and `authors` arrays.
- The MDX components registry lives in `components/mdx-components.tsx`. Anything you reference unqualified in MDX (`<Tabs>`, `<Steps>`, `<Flow>`, `<Sequence>`, `<CapabilityMatrix>`, ...) must be exported from there.

## Support matrix data

Every "what works where" table on the site renders from one typed file, `data/support-matrix.ts`:

- the connector-by-OS table on `/docs/support-matrix/`, the "Platform support" section of the connectors index, and the one-line `<ConnectorSupport id="...">` strip on each connector page;
- the feature-by-edition table (`/docs/support-matrix/#features`);
- the enterprise route table (`/docs/support-matrix/#enterprise`).

The renderers live in `components/support-matrix/`. Edit the data file, never the tables in MDX.

Where the values come from:

| Field | Source |
| --- | --- |
| OS allowed at all | `internal/gateway/connector/platform_support.go` |
| Minimum agent version | `cli/defenseclaw/inventory/hook_contracts.json` (`agent_version`), plus `internal/enterprisehooks/agent_floor_standalone.go` for floors that are not gated per user |
| Block, native ask, fail closed | imported from `data/capability-matrix.json` (do not edit that file for the matrix; Go tests read it) |
| Enterprise route | `RouteFor` in `internal/enterprisepolicy/types.go` |
| Status | the release certification results |

Status rules: a cell is `supported` only when the code allows it **and** a live certification test of that edition, OS and surface passed. If the code allows it but nothing was verified live, it is `preview`. If the code refuses it, it is `unsupported`. If the edition doesn't include the feature, it is `not-offered`. Never mark a cell `supported` by hand without a passing live test.

Regenerating before a release:

1. Run the maintainers' matrix generator against the current certification results. It is kept outside this repository with the rest of the certification tooling. Its preview mode prints the changes, and its write mode rewrites the `BEGIN GENERATED` block in `data/support-matrix.ts` in place.
2. The generator also sets `asOf` to the date of the snapshot, which the table footers print. Don't edit the generated block by hand.
3. Run `npm run build` and look over `/docs/support-matrix/`. The diff in `support-matrix.ts` should only touch statuses and `asOf`, unless a connector or platform was added in code.

OpenClaw, ZeptoClaw (proxy mode) and the Copilot VS Code extension are left out of these tables on purpose. Their own pages are unchanged.

## Benchmark data and charts

The charts and headline numbers on `/docs/guardrail/benchmarks/` and the landing page, and the numbers on their social cards, render from one typed file, `data/benchmarks.ts`. Its values are strings copied as the benchmarks page prints them, so a chart can never show a figure the page does not. Other docs pages link to the benchmarks page instead of repeating its numbers.

- `npm run test:benchmark-data` (also in `postbuild`) reads the tables and sentences of `content/docs/guardrail/benchmarks.mdx` and fails when a value in the data file differs, or when a section anchor the charts link to is gone.
- When the benchmark numbers change, edit the MDX tables first, then the data file, then run the test.
- The renderers live in `components/benchmarks/`. Every chart keeps the table it summarizes on the page and has a caption and a "Show the numbers" or table text alternative.

## SEO assets

| File | Purpose |
| --- | --- |
| `app/sitemap.ts` | XML sitemap. Driven by Fumadocs `source.getPages()`. |
| `app/robots.ts` | robots.txt. Allows every major AI ingestion bot. |
| `app/llms.txt/route.ts` | Index of the docs corpus per [llmstxt.org](https://llmstxt.org). Advertises both human URLs and per-page `llms.md` URLs. |
| `app/llms-full.txt/route.ts` | Full processed-Markdown corpus (one-fetch ingestion). Uses Fumadocs's `getText('processed')` via `lib/get-llm-text.ts`. |
| `scripts/build-page-markdown.ts` | Postbuild step that drops a per-page `llms.md` next to each page's `index.html`. Loader-free — walks `content/docs/` directly. |
| `scripts/build-search-index.ts` | Postbuild step that builds the Pagefind search bundle in `out/pagefind` from the listed docs pages. The dialog at `components/search.tsx` loads it on first open. |
| `app/icon.svg` | Cisco-blue bridge mark used for favicons + browser tab icon. |
| `app/docs-og/[...slug]/route.tsx` | Per-page OG images, 1200x630 PNG, pre-rendered at build time. |
| `components/structured-data.tsx` | JSON-LD: Organization, WebSite, BreadcrumbList, TechArticle, SoftwareSourceCode, SoftwareApplication, and a Dataset on the benchmarks page. Add FAQPage only to a page with a real question-and-answer section. |

## Deployment

The [`.github/workflows/docs-site.yml`](../.github/workflows/docs-site.yml) workflow builds with `BASE_PATH=/defenseclaw` and deploys via `actions/deploy-pages` on every push to `main`. Custom domain? Set `BASE_PATH=` and update `SITE_URL` in the workflow.

## Documentation ownership

End-user installation, setup, workflows, capabilities, and product reference are
canonical under `content/docs/` and published at
[`https://cisco-ai-defense.github.io/defenseclaw/docs/`](https://cisco-ai-defense.github.io/defenseclaw/docs/).
Repository Markdown is reserved for contributor workflows, implementation and
architecture details, design/history, test fixtures, and package-local context.
It should link to the canonical site page instead of repeating user-facing
instructions. When product behavior changes, update the relevant MDX in the
same change.
