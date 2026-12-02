import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// Let Pagefind's browser runtime (pagefind.js) run under Node for tests and
// build checks: it fetches its own files relative to its file:// URL, which
// Node's fetch does not serve. Returns a function that restores fetch.
export function servePagefindFiles(): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === 'string' || input instanceof URL ? String(input) : input.url;
    if (!url.startsWith('file:')) return original(input);
    return new Response(readFileSync(fileURLToPath(url)), {
      headers: url.endsWith('.pagefind') ? { 'content-type': 'application/wasm' } : {},
    });
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}
