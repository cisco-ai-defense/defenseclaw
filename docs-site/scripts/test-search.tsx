import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, describe, it } from 'node:test';
import { renderToStaticMarkup, renderToString } from 'react-dom/server';
import { close, createIndex } from 'pagefind';
import { SearchProvider } from 'fumadocs-ui/contexts/search';
import ClientRootProvider, { searchProviderOptions } from '../components/root-provider';
import {
  correctQuery,
  editDistance,
  excerptMarkdown,
  SEARCH_RANKING,
  searchRegions,
  toSortedResults,
  type PagefindDocument,
} from '../lib/search-index';
import { servePagefindFiles } from './pagefind-node';

describe('search startup', () => {
  it('renders the real root provider without mounting the client-only search dialog', () => {
    const html = renderToString(
      <ClientRootProvider><main>Documentation remains available</main></ClientRootProvider>,
    );
    assert.match(html, /Documentation remains available/);
    let mounts = 0;
    function ProbeDialog() {
      mounts += 1;
      return null;
    }
    // Exercise the real Fumadocs provider with our production options. A
    // closed dialog must never mount and load the search bundle.
    renderToString(
      <SearchProvider {...searchProviderOptions} SearchDialog={ProbeDialog}>
        <main>Documentation</main>
      </SearchProvider>,
    );
    assert.equal(mounts, 0, 'Closed search must not initialize its client');
  });
});

describe('indexed page regions', () => {
  it('marks the title, description and body of a listed page, with its section and keywords', () => {
    const r = searchRegions(true, 'Reference', ['fail open, closed', 'gateway:  outage']);
    assert.deepEqual(r.title, {
      'data-pagefind-body': '',
      'data-pagefind-weight': '10',
      'data-pagefind-meta': 'section:Reference',
    });
    assert.equal(r.description['data-pagefind-weight'], '3');
    assert.deepEqual(r.body, {
      'data-pagefind-body': '',
      'data-pagefind-meta': 'keywords:fail open, closed / gateway: outage',
    });
    assert.equal('data-pagefind-meta' in searchRegions(true).title, false);
    assert.deepEqual(searchRegions(true).body, { 'data-pagefind-body': '' });
  });

  it('marks nothing on an unlisted page, so Pagefind skips it', () => {
    assert.deepEqual(searchRegions(false, 'Enterprise'), { title: {}, description: {}, body: {} });
  });
});

describe('result rows', () => {
  const doc: PagefindDocument = {
    url: '/docs/reference/fail-modes/',
    excerpt: 'what <mark>fail</mark>-open does: *not* [a link]',
    meta: { title: 'Fail modes', section: 'Reference' },
    sub_results: [
      { title: 'Fail modes', url: '/docs/reference/fail-modes/', excerpt: 'top', weighted_locations: [{ weight: 7, balanced_score: 90, location: 0 }] },
      { title: 'Per-user installs', url: '/docs/reference/fail-modes/#per-user-installs', excerpt: 'a', weighted_locations: [{ weight: 1, balanced_score: 10, location: 9 }] },
      { title: 'Managed hosts', url: '/docs/reference/fail-modes/#managed-hosts', excerpt: 'b', weighted_locations: [{ weight: 6, balanced_score: 50, location: 20 }] },
      { title: 'Gateway outage', url: '/docs/reference/fail-modes/#gateway-outage', excerpt: 'c', weighted_locations: [] },
    ],
  };

  it('escapes Markdown in excerpts and keeps only the match marks', () => {
    assert.equal(excerptMarkdown('<mark>fail</mark>-open *x* [y](z)'), '<mark>fail</mark>\\-open \\*x\\* \\[y\\]\\(z\\)');
  });

  it('lists the page with its section, its best passage, then matching headings with anchors', () => {
    const rows = toSortedResults([doc], 2);
    assert.deepEqual(rows.map((r) => [r.type, r.url]), [
      ['page', '/docs/reference/fail-modes/'],
      ['text', '/docs/reference/fail-modes/'],
      ['heading', '/docs/reference/fail-modes/#managed-hosts'],
      ['heading', '/docs/reference/fail-modes/#per-user-installs'],
    ]);
    assert.deepEqual(rows[0].breadcrumbs, ['Reference']);
    assert.equal(rows[0].content, 'Fail modes');
    assert.match(rows[1].content, /<mark>fail<\/mark>\\-open/);
    assert.equal(new Set(rows.map((r) => r.id)).size, rows.length, 'row ids are unique');
  });
});

describe('spelling correction', () => {
  const terms = ['guardrail', 'sandbox', 'splunk', 'grafana', 'install', 'claude', 'guard', 'sandboxes'];

  it('counts a swap of neighbours as one edit and gives up past the limit', () => {
    assert.equal(editDistance('guardrial', 'guardrail', 2), 1);
    assert.equal(editDistance('grafna', 'grafana', 1), 1);
    assert.equal(editDistance('kitten', 'sitting', 1), 2);
  });

  it('replaces misspelled words with the nearest indexed word', () => {
    assert.equal(correctQuery('guardrial', terms), 'guardrail');
    assert.equal(correctQuery('Sandbx  splunck', terms), 'sandbox  splunk');
    assert.equal(correctQuery('grafna', terms), 'grafana');
  });

  it('leaves known words, word starts, short words and CLI strings alone', () => {
    assert.equal(correctQuery('guardrail sandbox', terms), undefined);
    assert.equal(correctQuery('instal', terms), undefined, 'a reader still typing install');
    assert.equal(correctQuery('claud', terms), undefined);
    assert.equal(correctQuery('hec', terms), undefined);
    assert.equal(correctQuery('DEFENSECLAW_HOME --fail-mode', terms), undefined);
    assert.equal(correctQuery('zzzzzzzz', terms), undefined, 'no near word: search as typed');
  });
});

describe('Pagefind bundle', () => {
  let dir = '';
  let pf: { options(o: { baseUrl: string; ranking: typeof SEARCH_RANKING }): Promise<void>; init(): Promise<void>; search(q: string): Promise<{ results: { data(): Promise<PagefindDocument> }[] }> };
  let restore = () => {};

  function page(title: string, description: string, body: string, listed = true, keywords: string[] = []) {
    const r = searchRegions(listed, 'Guides', keywords);
    return `<!doctype html><html lang="en"><body>${renderToStaticMarkup(
      <>
        <nav>Sidebar: fail modes, quickstart, sandbox</nav>
        <main>
          <h1 {...r.title}>{title}</h1>
          <p {...r.description}>{description}</p>
          <div {...r.body} dangerouslySetInnerHTML={{ __html: body }} />
        </main>
      </>,
    )}</body></html>`;
  }

  before(async () => {
    dir = mkdtempSync(join(tmpdir(), 'search-test-'));
    const { index } = await createIndex({ forceLanguage: 'en' });
    assert.ok(index);
    const pages: [string, string][] = [
      ['/docs/reference/fail-modes/', page('Fail modes', 'What happens when the gateway is down.',
        '<h2 id="per-user-installs">Per-user installs</h2><p>Choose open or closed.</p>', true, ['gateway downtime'])],
      ['/docs/guides/long/', page('Long guide', 'Many topics.',
        `<p>${'Unrelated prose about policies and agents. '.repeat(40)}</p><h2 id="outages">Outages</h2><p>See fail modes for outages and downtime. Downtime, downtime.</p>`)],
      ['/docs/enterprise/hidden/', page('Fail modes for a hidden product', 'Hidden.', '<p>fail modes</p>', false)],
      ['/', '<!doctype html><html lang="en"><body><h1>Home</h1><p>fail modes</p></body></html>'],
    ];
    for (const [url, content] of pages) {
      const added = await index.addHTMLFile({ url, content });
      assert.deepEqual(added.errors, []);
    }
    await index.writeFiles({ outputPath: dir });
    await close();
    restore = servePagefindFiles();
    pf = await import(pathToFileURL(join(dir, 'pagefind.js')).href);
    await pf.options({ baseUrl: '/', ranking: SEARCH_RANKING });
    await pf.init();
  });

  after(() => {
    restore();
    rmSync(dir, { recursive: true, force: true });
  });

  it('indexes only marked regions of listed pages and ranks a title match first', async () => {
    const found = await pf.search('fail modes');
    const docs = await Promise.all(found.results.map((r) => r.data()));
    assert.deepEqual(docs.map((d) => d.url), ['/docs/reference/fail-modes/', '/docs/guides/long/']);
    assert.equal(docs[0].meta.title, 'Fail modes');
    assert.equal(docs[0].meta.section, 'Guides');
    assert.equal(docs[0].meta.keywords, 'gateway downtime');
    const none = await pf.search('sidebar');
    assert.equal(none.results.length, 0, 'site chrome outside the article is not indexed');
  });

  it('ranks a frontmatter keyword match above repeated body text', async () => {
    const found = await pf.search('downtime');
    const docs = await Promise.all(found.results.map((r) => r.data()));
    assert.equal(docs[0]?.url, '/docs/reference/fail-modes/');
  });

  it('links matching sections to their heading anchors', async () => {
    const found = await pf.search('outages');
    const rows = toSortedResults(await Promise.all(found.results.map((r) => r.data())));
    assert.ok(rows.some((r) => r.type === 'heading' && r.url === '/docs/guides/long/#outages'));
  });
});
