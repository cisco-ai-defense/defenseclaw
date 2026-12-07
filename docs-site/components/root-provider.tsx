'use client';

import { RootProvider } from 'fumadocs-ui/provider/next';
import type { ReactNode } from 'react';
import dynamic from 'next/dynamic';
import { MotionConfig } from 'motion/react';
import { SiteScrollProgress } from '@/components/site-scroll-progress';

// Client wrapper around Fumadocs's RootProvider so we can hand it the
// custom (Pagefind-backed) SearchDialog component reference. Server
// layouts can't pass component types across the server/client
// boundary, so the wrapper imports the dialog itself and threads it
// in via `search.SearchDialog`.
//
// The dialog is client-only (`ssr: false`) and provider preloading is off,
// so the search bundle loads on first interaction only: `ssr: false` alone
// does not defer browser initialization.
const SearchDialog = dynamic(() => import('./search'), { ssr: false });

export const searchProviderOptions = { preload: false };

export default function ClientRootProvider({
  children,
}: {
  children: ReactNode;
}) {
  return (
    <MotionConfig reducedMotion="user">
      <RootProvider
        theme={{
          defaultTheme: 'light',
          enableSystem: true,
        }}
        search={{
          ...searchProviderOptions,
          SearchDialog,
        }}
      >
        <SiteScrollProgress>{children}</SiteScrollProgress>
      </RootProvider>
    </MotionConfig>
  );
}
