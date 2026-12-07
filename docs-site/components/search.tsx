'use client';

import {
  SearchDialog,
  SearchDialogClose,
  SearchDialogContent,
  SearchDialogHeader,
  SearchDialogIcon,
  SearchDialogInput,
  SearchDialogList,
  SearchDialogOverlay,
  type SharedProps,
} from 'fumadocs-ui/components/dialog/search';
import { useEffect } from 'react';
import { useDocsSearch } from 'fumadocs-core/search/client';
import type { SortedResult } from 'fumadocs-core/search';
import {
  correctQuery,
  RESULT_PAGES,
  SEARCH_RANKING,
  SEARCH_TERMS_FILE,
  toSortedResults,
  type PagefindDocument,
} from '@/lib/search-index';

// Search dialog over the Pagefind bundle that postbuild writes to
// out/pagefind (scripts/build-search-index.ts). Nothing loads until the
// dialog opens; then the browser fetches Pagefind's small entry file,
// runtime and word list, and each query fetches only the index shards and
// result fragments it needs. The bundle URL carries the basePath (project
// pages: /defenseclaw; custom domain or local dev: '').
const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? '';
const bundle = `${basePath}/pagefind`;

interface Pagefind {
  options(options: { baseUrl: string; ranking: typeof SEARCH_RANKING }): Promise<void>;
  init(): Promise<void>;
  search(query: string): Promise<{ results: { data(): Promise<PagefindDocument> }[] } | null>;
}

interface Loaded {
  pagefind: Pagefind;
  terms: string[];
}

let loading: Promise<Loaded> | undefined;

function load(): Promise<Loaded> {
  loading ??= Promise.all([
    import(/* webpackIgnore: true */ /* turbopackIgnore: true */ `${bundle}/pagefind.js`)
      .then(async (pagefind: Pagefind) => {
        // Result URLs stay site-relative ('/docs/...'): the Next router
        // adds the basePath when the dialog navigates.
        await pagefind.options({ baseUrl: '/', ranking: SEARCH_RANKING });
        await pagefind.init();
        return pagefind;
      }),
    // Spelling correction is a nicety: search works without the word list.
    fetch(`${bundle}/${SEARCH_TERMS_FILE}`)
      .then((res) => (res.ok ? res.json() as Promise<string[]> : []))
      .catch(() => []),
  ]).then(([pagefind, terms]) => ({ pagefind, terms }));
  // A failed load (for example under `next dev`, which has no bundle) is
  // retried on the next query instead of caching the failure.
  loading.catch(() => {
    loading = undefined;
  });
  return loading;
}

// Results carry the corrected query when a misspelling was replaced, so the
// dialog can say what it searched for.
type Results = SortedResult[] & { searchedFor?: string };

async function find(pagefind: Pagefind, query: string): Promise<SortedResult[]> {
  const found = await pagefind.search(query);
  if (!found) return [];
  return toSortedResults(await Promise.all(found.results.slice(0, RESULT_PAGES).map((r) => r.data())));
}

const client = {
  async search(query: string): Promise<Results> {
    if (!query.trim()) return [];
    const { pagefind, terms } = await load();
    const corrected = correctQuery(query, terms);
    if (corrected) {
      const rows: Results = await find(pagefind, corrected);
      if (rows.length > 0) {
        rows.searchedFor = corrected;
        return rows;
      }
    }
    return find(pagefind, query);
  },
};

export default function DefenseClawSearchDialog(props: SharedProps) {
  const { search, setSearch, query } = useDocsSearch({ client });
  // This component mounts when the dialog first opens: start loading the
  // bundle while the reader types instead of after the first keystroke.
  useEffect(() => {
    load().catch(() => {});
  }, []);
  const items = query.data !== 'empty' ? (query.data as Results | undefined) : undefined;

  return (
    <SearchDialog
      search={search}
      onSearchChange={setSearch}
      isLoading={query.isLoading}
      {...props}
    >
      <SearchDialogOverlay />
      <SearchDialogContent>
        <SearchDialogHeader>
          <SearchDialogIcon />
          <SearchDialogInput />
          <SearchDialogClose />
        </SearchDialogHeader>
        {items?.searchedFor ? (
          <p className="border-b px-3 py-2 text-sm text-fd-muted-foreground" aria-live="polite">
            Showing results for <span className="font-medium text-fd-foreground">{items.searchedFor}</span>
          </p>
        ) : null}
        <SearchDialogList items={items ?? null} />
      </SearchDialogContent>
    </SearchDialog>
  );
}
