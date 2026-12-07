import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { lintAll, lintSource, proseOnly } from './lint-docs-style';

const FM = '---\ntitle: T\ndescription: D.\n---\n';
const rules = (rel: string, body: string) => lintSource(rel, FM + body).map((f) => f.rule);

describe('docs style lint rules', () => {
  it('flags test-log wording and leaves product terms alone', () => {
    assert.deepEqual(rules('a.mdx', 'Recorded on 2026-11-02.\n'), ['test-talk']);
    assert.deepEqual(rules('a.mdx', 'The origin recorded on the computer that ran it.\n'), []);
    assert.deepEqual(rules('a.mdx', 'This was tested on RHEL 9.\n'), ['test-talk']);
    assert.deepEqual(rules('a.mdx', 'Okta is certified.\n'), ['test-talk']);
    assert.deepEqual(
      rules('a.mdx', 'The user is verified on Linux. Every change is validated. It runs as an untested newer version. The next generation applies.\n'),
      [],
    );
  });

  it('ignores code fences and inline code for prose rules', () => {
    assert.deepEqual(rules('a.mdx', '```text\nfail mode for Secure Client: open\n```\n'), []);
    assert.deepEqual(rules('a.mdx', 'The CLI prints `Secure Client` here.\n'), []);
    assert.deepEqual(rules('a.mdx', 'Under Secure Client the gateway opens.\n'), ['secure-client']);
    assert.deepEqual(rules('enterprise/secure-client.mdx', 'Under Secure Client the gateway opens.\n'), []);
    assert.deepEqual(
      rules('reference/fail-modes.mdx', 'Cisco Secure Client deployments: see [Secure Client](/docs/enterprise/secure-client).\n'),
      [],
    );
    const hermesBoundary = '- Outside Secure Client, per-user and standalone managed hooks never give that answer. A gateway outage or hook failure does not refuse a prompt.\n';
    const hermesFailure = '- A Secure Client hook that fails closed can refuse the prompt. Tool-call rules still block before execution.\n';
    assert.deepEqual(rules('connectors/hermes.mdx', hermesBoundary + hermesFailure), []);
    assert.deepEqual(rules('connectors/other.mdx', hermesBoundary), ['secure-client']);
    assert.deepEqual(rules('connectors/hermes.mdx', '- A Secure Client hook always refuses the prompt.\n'), ['secure-client']);
  });

  it('keeps line numbers when it blanks code', () => {
    const src = 'a\n```\nb\nc\n```\nd `e` f\n';
    assert.equal(proseOnly(src).split('\n').length, src.split('\n').length);
  });

  it('flags internal ids and test hosts everywhere', () => {
    assert.deepEqual(rules('a.mdx', 'Fixed in GAP-1234.\n'), ['internal-id']);
    assert.deepEqual(rules('a.mdx', '```\nssh dc-rhel\n```\n'), ['internal-id']);
  });

  it('allows private, loopback and documentation addresses only', () => {
    assert.deepEqual(rules('a.mdx', 'Listen on 127.0.0.1, 10.0.0.5, 192.0.2.10, 169.254.169.254 or 1.1.1.1.\n'), []);
    assert.deepEqual(rules('a.mdx', 'Connect to 54.12.3.4.\n'), ['public-ip']);
    assert.deepEqual(rules('a.mdx', 'Version 1.0.11.4 and 300.1.1.1 are not addresses.\n'), []);
  });

  it('allows example identities only', () => {
    assert.deepEqual(rules('a.mdx', 'Sign in as gail@corp.example.com or a@contoso.onmicrosoft.com.\n'), []);
    assert.deepEqual(rules('a.mdx', 'Clone git@github.com:org/repo.\n'), []);
    assert.deepEqual(rules('a.mdx', 'Install opencode-ai@1.18 or openclaw@2026.8.35.\n'), []);
    assert.deepEqual(rules('a.mdx', 'Ask someone@cisco.com.\n'), ['real-email']);
    assert.deepEqual(rules('a.mdx', 'Account 000000000000 is fine; 412345678901 is not.\n'), ['account-id']);
  });

  it('keeps retired names and pre-1.0 text to the Upgrade page', () => {
    const retired = 'Open' + 'Hands';
    assert.deepEqual(rules('connectors/index.mdx', `${retired} is gone.\n`), ['retired-connector']);
    assert.deepEqual(rules('get-started/upgrade.mdx', `${retired} is gone. From 0.8.10, upgrade.\n`), []);
    assert.deepEqual(rules('a.mdx', 'Upgrade from 0.8.10 first.\n'), ['pre-1.0']);
    assert.deepEqual(rules('enterprise/secure-client.mdx', 'Secure Client reads `config_version: 8`.\nconfig_version: 8\n'), []);
    assert.deepEqual(rules('a.mdx', 'Use managed-strict.\n'), ['retired-mode']);
  });

  it('flags marketing, filler and attribution', () => {
    assert.deepEqual(rules('a.mdx', 'A seamless, powerful guardrail.\n'), ['marketing', 'marketing']);
    assert.deepEqual(rules('a.mdx', 'Simply run it. Note that it stops.\n'), ['filler', 'filler']);
    assert.deepEqual(rules('a.mdx', 'It prints a note that the computer is managed.\n'), []);
    assert.deepEqual(rules('a.mdx', 'Co-Authored-By: someone\n'), ['attribution']);
  });

  it('needs a title and a description', () => {
    assert.deepEqual(
      lintSource('a.mdx', '---\ntitle: T\n---\nBody.\n').map((f) => f.rule),
      ['frontmatter'],
    );
  });

  it('flags a description over 160 characters and accepts one at the limit', () => {
    const page = (description: string) => `---\ntitle: T\ndescription: ${description}\n---\nBody.\n`;
    const ok = 'a'.repeat(160);
    assert.deepEqual(lintSource('a.mdx', page(ok)).map((f) => f.rule), []);
    assert.deepEqual(lintSource('a.mdx', page(`"${ok}"`)).map((f) => f.rule), []);
    assert.deepEqual(lintSource('a.mdx', page(ok + 'a')).map((f) => f.rule), ['description-length']);
    assert.deepEqual(lintSource('a.mdx', page(`"${ok}a"`)).map((f) => f.rule), ['description-length']);
    assert.equal(lintSource('a.mdx', page(ok + 'a'))[0].line, 3);
  });
});

describe('docs site pages', () => {
  it('have no style findings (run `npm run lint:style` for details)', () => {
    const findings = lintAll();
    assert.deepEqual(
      findings.map((f) => `${f.file}:${f.line} ${f.rule} "${f.text}"`),
      [],
    );
  });
});
