import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it, test } from 'node:test';
import contracts from '../../cli/defenseclaw/inventory/hook_contracts.json' with { type: 'json' };
import { connectorById, STATUS_LABEL, supportMatrix, withUnlistedPreview } from '../data/support-matrix';
import { HOME_CONNECTORS, HOME_TILES, AGENT_COUNT } from '../components/home/home-data';

describe('support matrix statuses kept outside the generated block', () => {
  it('turns not-offered cells into preview for an unlisted route', () => {
    assert.deepEqual(
      withUnlistedPreview({ linux: 'not-offered', macos: 'supported', windows: 'unsupported' }, true),
      { linux: 'preview', macos: 'supported', windows: 'unsupported' },
    );
  });

  it('leaves statuses alone without an entry', () => {
    const statuses = { linux: 'not-offered', macos: 'not-offered', windows: 'not-offered' } as const;
    assert.deepEqual(withUnlistedPreview({ ...statuses }, undefined), statuses);
  });

  it('shows managed ACP as offered on every OS', () => {
    const acp = supportMatrix.features.find((feature) => feature.id === 'acp');
    assert.ok(acp, 'acp feature row');
    for (const status of Object.values(acp.enterprise)) assert.notEqual(status, 'not-offered');
  });
});

describe('support matrix labels and owner rulings', () => {
  it('prints only the four status labels', () => {
    assert.deepEqual(Object.values(STATUS_LABEL), ['Supported', 'Preview', 'Unsupported', 'Not offered']);
  });

  // Owner rulings on the 1.0.11 live checks: Galileo is Preview; Splunk HEC and
  // webhooks are Supported in both editions; the Splunk local and Observability
  // Cloud routes are Preview per user and Not offered on managed computers.
  for (const [id, oss, enterprise] of [
    ['galileo', 'preview', 'preview'],
    ['splunk', 'supported', 'supported'],
    ['splunk-preview', 'preview', 'not-offered'],
    ['webhooks', 'supported', 'supported'],
  ] as const) {
    it(`labels ${id} ${oss} per user and ${enterprise} on managed computers`, () => {
      const row = supportMatrix.features.find((feature) => feature.id === id);
      assert.ok(row, `${id} feature row`);
      for (const status of Object.values(row.oss)) assert.equal(status, oss, `${id} oss`);
      for (const status of Object.values(row.enterprise)) assert.equal(status, enterprise, `${id} enterprise`);
    });
  }

  // Owner ruling on the 1.0.11 live checks: Kiro on managed macOS is Supported;
  // Kiro on managed Linux and Cursor on managed macOS stay Preview.
  it('labels Kiro supported on managed macOS and keeps the untested managed cells preview', () => {
    const kiro = connectorById('kiro');
    const cursor = connectorById('cursor');
    assert.ok(kiro && cursor);
    assert.equal(kiro.enterprise.macos.status, 'supported');
    assert.equal(kiro.enterprise.linux.status, 'preview');
    assert.equal(kiro.enterprise.windows.status, 'supported');
    assert.equal(cursor.enterprise.macos.status, 'preview');
  });
});

test('Kiro support matrix gives the hook floors and uncovered upgrade state', () => {
  const kiro = connectorById('kiro');
  assert.ok(kiro);

  const { cli_hook_floor: cliFloor, ide_global_hooks_floor: ideFloor } = contracts.connectors.kiro;
  assert.equal(kiro.minVersion, `kiro-cli ${cliFloor}; Kiro IDE ${ideFloor}`);
  assert.match(kiro.versionNote ?? '', /managed status.*uncovered and verify fails/i);
  assert.match(kiro.versionNote ?? '', /earlier managed CLI enrollments keep their interactive hooks/i);
});

test('OpenCode V2 live certification reaches every displayed platform (GAP-0552)', () => {
  const opencode = connectorById('opencode');
  assert.ok(opencode);
  assert.equal(opencode.minVersion, '2.0.0');
  const home = HOME_CONNECTORS.find((connector) => connector.id === 'opencode');
  assert.ok(home);
  for (const os of ['linux', 'macos', 'windows'] as const) {
    assert.equal(opencode.oss[os].status, 'supported');
    assert.equal(opencode.oss[os].observability, 'supported');
    assert.equal(opencode.enterprise[os].status, 'supported');
    assert.equal(home.os[os], 'supported');
  }
  assert.match(opencode.versionNote ?? '', /2\.0\.0 up to 2\.3\.0.*newer than the contract/);
  const connectorPage = readFileSync(new URL('../content/docs/connectors/opencode.mdx', import.meta.url), 'utf8');
  const compatibilityPage = readFileSync(new URL('../content/docs/connectors/compatibility.mdx', import.meta.url), 'utf8');
  assert.match(connectorPage, /\| macOS and Linux \| \*\*Supported\*\*/);
  assert.match(connectorPage, /\| Native Windows x64 \| \*\*Supported\*\*/);
  const opencodeContract = compatibilityPage.split('| <ConnectorLabel id="opencode" /> |')[1]?.split('\n')[0];
  assert.ok(opencodeContract, 'OpenCode contract row');
  assert.doesNotMatch(opencodeContract, /preview/i);
});

test('certified Claude Code cells remain supported (GAP-0552 benign twin)', () => {
  const claudecode = connectorById('claudecode');
  assert.ok(claudecode);
  for (const os of ['linux', 'macos', 'windows'] as const) {
    assert.equal(claudecode.oss[os].status, 'supported');
    assert.equal(claudecode.enterprise[os].status, 'supported');
  }
});

test('Kiro IDE floor and unknown Kiro versions read the same on every page', () => {
  const kiro = connectorById('kiro');
  assert.ok(kiro);
  const connectorPage = readFileSync(new URL('../content/docs/connectors/kiro.mdx', import.meta.url), 'utf8');
  const contractsPage = readFileSync(new URL('../content/docs/connectors/compatibility.mdx', import.meta.url), 'utf8');

  for (const source of [kiro.versionNote ?? '', connectorPage, contractsPage]) {
    assert.match(source, /refuse[^.]*older IDE/i);
    assert.match(source, /unknown\s+and\s+not\s+protected/i);
    assert.doesNotMatch(source, /per-user setup (still )?accepts an older IDE|older IDE in every profile/i);
  }
});

test('Claude Cowork support matrix labels every route on every OS', () => {
  const page = readFileSync(new URL('../content/docs/support-matrix.mdx', import.meta.url), 'utf8');
  const section = page.split('\n## Claude Cowork\n')[1]?.split('\n## ')[0];
  assert.ok(section, 'Claude Cowork section');
  assert.match(section, /^\| Route \| Linux \| macOS \| Windows \|$/m);
  assert.match(section, /^\| Per user \(open source\)[^|]*\| Preview \| Supported \| Supported \|$/m);
  assert.match(section, /^\| Managed computer \(enterprise standalone\)[^|]*\| Preview \| Supported \| Supported \|$/m);
  assert.match(section, /Cowork on Linux is \*\*Preview\*\*/);
});

test('Landing connector grid has a Claude Cowork tile with the support matrix labels', () => {
  const page = readFileSync(new URL('../content/docs/support-matrix.mdx', import.meta.url), 'utf8');
  const section = page.split('\n## Claude Cowork\n')[1]?.split('\n## ')[0] ?? '';
  const cells = (row: RegExp) => section.match(row)?.[1].split('|').map((cell) => cell.trim().toLowerCase());
  const perUser = cells(/^\| Per user \(open source\)[^|]*\|([^\n]*)\|$/m);
  assert.deepEqual(perUser, ['preview', 'supported', 'supported']);
  const cowork = HOME_TILES.find((tile) => tile.id === 'cowork');
  assert.ok(cowork, 'Claude Cowork tile');
  assert.equal(cowork.label, 'Claude Cowork');
  assert.deepEqual([cowork.os.linux, cowork.os.macos, cowork.os.windows], perUser);
  assert.equal(AGENT_COUNT, HOME_CONNECTORS.length + 1);
  assert.equal(AGENT_COUNT, 11);
});
