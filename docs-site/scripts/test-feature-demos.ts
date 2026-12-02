import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import yaml from 'js-yaml';
import matrix from '../data/capability-matrix.json' with { type: 'json' };
import { featureDemos } from '../data/feature-demos';
import {
  createInitialPlayerState,
  playerReducer,
} from '../components/feature-demo/reducer';
import { scenarioConnectorMappings } from '../components/feature-demo/types';
import type { ScenarioStep } from '../components/feature-demo/types';
import {
  buildCommand,
  DEFAULT_STATE,
  shellQuote,
} from '../components/command-generator';

const connectorIds = new Set(matrix.connectors.map((connector) => connector.id));
const cursorStory = readFileSync(
  new URL('../content/docs/stories/cursor-secret-exfil.mdx', import.meta.url),
  'utf8',
);
const approvedFixtureHosts = new Set([
  'collector.example.invalid',
  'provider.example.invalid',
  'registry.example.invalid',
]);

function buildRemoteCommand(ciscoApiKeyEnv: string, shell: 'bash' | 'powershell') {
  return buildCommand(
    {
      ...DEFAULT_STATE,
      scannerMode: 'remote',
      ciscoEndpoint: 'https://aidefense.example.com',
      ciscoApiKeyEnv,
    },
    shell,
  );
}

describe('command generator shell safety', () => {
  it('quotes every operator-provided PowerShell value literally', () => {
    assert.equal(shellQuote('@args', 'powershell'), "'@args'");
    assert.equal(shellQuote("O'Brien", 'powershell'), "'O''Brien'");
    assert.equal(shellQuote('$env:PATH', 'powershell'), "'$env:PATH'");
    assert.equal(shellQuote('first; Get-ChildItem', 'powershell'), "'first; Get-ChildItem'");
  });

  it('classifies native Windows support for every active connector', () => {
    const statuses = new Map(
      matrix.connectors.map((connector) => [connector.id, connector.windowsSupport]),
    );
    assert.equal(statuses.size, matrix.connectors.length);
    assert.equal(statuses.get('openclaw'), 'supported'); // native hook mode on OpenClaw 2026.8.35+ (oc/integ, Go Windows roster)
    assert.equal(statuses.get('zeptoclaw'), 'unsupported');
    assert.equal(statuses.get('opencode'), 'supported');
    for (const status of statuses.values()) {
      assert.match(status, /^(supported|preview|degraded|unsupported)$/);
    }
  });

  it('keeps OpenCode V2 setup available on native Windows without a preview notice', () => {
    const result = buildCommand({ ...DEFAULT_STATE, connector: 'opencode' }, 'powershell');
    assert.ok(result.lines.includes("--connector 'opencode'"));
    assert.doesNotMatch(result.warnings.join(' '), /OpenCode.*native Windows preview|unsupported on native Windows/);
  });

  it('keeps the certified Claude Code setup available on native Windows (GAP-0552 benign twin)', () => {
    const result = buildCommand({ ...DEFAULT_STATE, connector: 'claudecode' }, 'powershell');
    assert.ok(result.lines.includes("--connector 'claudecode'"));
    assert.doesNotMatch(result.warnings.join(' '), /native Windows preview|unsupported on native Windows/);
  });

  it('keeps global teardown available for unsupported Windows connectors', () => {
    const result = buildCommand(
      {
        ...DEFAULT_STATE,
        connector: 'openclaw',
        disableGuardrail: true,
      },
      'powershell',
    );
    assert.deepStrictEqual(result.lines, [
      'defenseclaw setup guardrail',
      '--disable',
    ]);
    assert.match(result.warnings.join(' '), /turns the guardrail off globally/i);
    assert.doesNotMatch(result.warnings.join(' '), /unsupported on native Windows/i);
  });

  it('omits placeholder assignments that can hide the CLI from Bash or zsh', () => {
    for (const name of ['PATH', 'path']) {
      const result = buildRemoteCommand(name, 'bash');
      assert.deepStrictEqual(result.preExports, [
        "export CISCO_AI_DEFENSE_API_KEY='<your-cisco-ai-defense-api-key>'",
      ]);
      assert.match(result.warnings.join(' '), /controls executable lookup in Bash\/zsh/i);
      assert.match(result.warnings.join(' '), /falling back.*CISCO_AI_DEFENSE_API_KEY/i);
      assert.ok(!result.lines.some((line) => line.startsWith('--cisco-api-key-env')));
    }

    for (const name of ['Path', 'PATHEXT', 'PATH_API_KEY']) {
      const valid = buildRemoteCommand(name, 'bash');
      assert.deepStrictEqual(valid.preExports, [
        `export ${name}='<your-cisco-ai-defense-api-key>'`,
      ]);
    }

    const invalid = buildRemoteCommand('BAD-NAME', 'bash');
    assert.deepStrictEqual(invalid.preExports, [
      "export CISCO_AI_DEFENSE_API_KEY='<your-cisco-ai-defense-api-key>'",
    ]);
    assert.match(invalid.warnings.join(' '), /is not portable/i);
    assert.doesNotMatch(invalid.warnings.join(' '), /controls executable lookup/i);
    assert.ok(!invalid.lines.some((line) => line.startsWith('--cisco-api-key-env')));
  });

  it('omits case-insensitive Windows command-search placeholder assignments', () => {
    for (const name of ['PATH', 'Path', 'path', 'pAtH', 'PATHEXT', 'PathExt', 'pathext']) {
      const result = buildRemoteCommand(name, 'powershell');
      assert.deepStrictEqual(result.preExports, [
        "$env:CISCO_AI_DEFENSE_API_KEY = '<your-cisco-ai-defense-api-key>'",
      ]);
      assert.match(result.warnings.join(' '), /controls executable lookup in PowerShell/i);
      assert.match(result.warnings.join(' '), /falling back.*CISCO_AI_DEFENSE_API_KEY/i);
      assert.ok(!result.lines.some((line) => line.startsWith('--cisco-api-key-env')));
    }

    for (const name of ['MY_PATH_TOKEN', 'PATH_API_KEY']) {
      const valid = buildRemoteCommand(name, 'powershell');
      assert.deepStrictEqual(valid.preExports, [
        `$env:${name} = '<your-cisco-ai-defense-api-key>'`,
      ]);
    }
  });

  it('falls back from command-search names for the judge API key', () => {
    for (const [shell, name, expectedAssignment] of [
      ['bash', 'PATH', "export DEFENSECLAW_LLM_KEY='<your-llm-api-key>'"],
      ['powershell', 'Path', "$env:DEFENSECLAW_LLM_KEY = '<your-llm-api-key>'"],
    ] as const) {
      const result = buildCommand(
        {
          ...DEFAULT_STATE,
          detectionStrategy: 'regex_judge',
          judgeApiKeyEnv: name,
        },
        shell,
      );
      assert.deepStrictEqual(result.preExports, [expectedAssignment]);
      assert.ok(!result.lines.some((line) => line.startsWith('--judge-api-key-env')));
      assert.match(result.warnings.join(' '), /falling back.*DEFENSECLAW_LLM_KEY/i);
    }
  });
});

function allStepSets(scenario: (typeof featureDemos)[number]): ScenarioStep[][] {
  return [scenario.steps, ...(scenario.variants?.map((variant) => variant.steps) ?? [])];
}

describe('feature demo catalog', () => {
  it('uses unique scenario ids and complete boundaries', () => {
    const ids = featureDemos.map((scenario) => scenario.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const scenario of featureDemos) {
      assert.ok(scenario.boundaries.did.length > 0, `${scenario.id} needs did boundaries`);
      assert.ok(scenario.boundaries.didNot.length > 0, `${scenario.id} needs did-not boundaries`);
      assert.match(scenario.syntheticDataNotice, /guided example/i);
      assert.doesNotMatch(scenario.syntheticDataNotice, /\blive\b/i);
    }
  });

  it('resolves every tab, evidence, outcome, and highlighted line reference', () => {
    for (const scenario of featureDemos) {
      const tabs = new Map(scenario.tabs.map((tab) => [tab.id, tab]));
      const evidenceIds = new Set(scenario.evidence.map((item) => item.id));
      const outcomeIds = new Set(scenario.outcomes.map((item) => item.id));
      assert.equal(tabs.size, scenario.tabs.length, `${scenario.id} has duplicate tab ids`);
      assert.equal(evidenceIds.size, scenario.evidence.length, `${scenario.id} has duplicate evidence ids`);
      assert.equal(outcomeIds.size, scenario.outcomes.length, `${scenario.id} has duplicate outcome ids`);

      for (const steps of allStepSets(scenario)) {
        assert.ok(steps.length > 0, `${scenario.id} has an empty step set`);
        for (const current of steps) {
          assert.ok(tabs.has(current.activeTab), `${scenario.id}/${current.id} has an unknown active tab`);
          current.evidenceIds.forEach((id) => assert.ok(evidenceIds.has(id), `${scenario.id}/${current.id} references unknown evidence ${id}`));
          if (current.outcomeId) assert.ok(outcomeIds.has(current.outcomeId), `${scenario.id}/${current.id} references unknown outcome ${current.outcomeId}`);
          for (const range of current.highlightedLines ?? []) {
            const tab = tabs.get(range.tabId);
            assert.ok(tab, `${scenario.id}/${current.id} highlights an unknown tab`);
            const lines = tab!.source.split('\n').length;
            assert.ok(range.start >= 1 && range.end >= range.start && range.end <= lines, `${scenario.id}/${current.id} has invalid ${range.start}-${range.end} range for ${range.tabId} (${lines} lines)`);
          }
        }
      }
    }
  });

  it('references only connectors in the capability matrix', () => {
    for (const scenario of featureDemos) {
      scenario.connectorIds.forEach((id) => assert.ok(connectorIds.has(id), `${scenario.id} references unknown connector ${id}`));
    }
  });

  it('keeps connector and severity outcomes consistent', () => {
    const cursor = matrix.connectors.find((connector) => connector.id === 'cursor');
    const claude = matrix.connectors.find((connector) => connector.id === 'claudecode');
    const codex = matrix.connectors.find((connector) => connector.id === 'codex');
    assert.equal(cursor?.hooks.canBlock, true);
    assert.equal(cursor?.hooks.supportsFailClosed, true);
    assert.equal(claude?.hooks.canBlock, true);
    assert.equal(claude?.hooks.canAskNative, true);
    assert.equal(codex?.hooks.canAskNative, false);

    const cursorScenario = featureDemos.find((scenario) => scenario.id === 'runtime-secret-exfiltration');
    assert.equal(cursorScenario?.outcomes.at(-1)?.kind, 'block');
    assert.match(JSON.stringify(cursorScenario), /native deny/i);
    assert.equal(cursorScenario?.syntheticDataNotice, 'Guided example · Synthetic event data');
    assert.match(cursorScenario?.boundaries.didNot.join(' ') ?? '', /conflict detection|human approval/i);
    assert.doesNotMatch(JSON.stringify(cursorScenario), /certif|official.client|live.evidence/i);

    for (const scenario of featureDemos) {
      const evidence = new Map(scenario.evidence.map((item) => [item.id, item]));
      const outcomes = new Map(scenario.outcomes.map((item) => [item.id, item]));
      for (const steps of allStepSets(scenario)) {
        for (const current of steps) {
          if (!current.outcomeId) continue;
          const hasCriticalEvidence = current.evidenceIds.some((id) => {
            const item = evidence.get(id);
            assert.ok(item, `${scenario.id}/${current.id} references unknown evidence ${id}`);
            return /critical/i.test(`${item.value} ${item.detail}`);
          });
          if (hasCriticalEvidence) assert.notEqual(outcomes.get(current.outcomeId)?.kind, 'pause', `${scenario.id} pauses a CRITICAL finding`);
        }
      }
    }
  });

  it('models Codex as a non-resumable review-only alert', () => {
    const scenario = featureDemos.find((entry) => entry.id === 'hitl-native-approval');
    const variant = scenario!.variants!.find((entry) => entry.id === 'codex');
    const finalStep = variant!.steps.at(-1)!;
    const outcome = scenario!.outcomes.find((entry) => entry.id === finalStep.outcomeId)!;
    const codexSurface = JSON.stringify({ variant, outcome, evidence: scenario!.evidence });

    assert.equal(outcome.kind, 'review');
    assert.match(codexSurface, /alert\/systemMessage/i);
    assert.match(codexSurface, /raw_action=confirm/i);
    assert.match(codexSurface, /cannot resume|non-resumable/i);
    assert.doesNotMatch(codexSurface, /Prompt through DefenseClaw TUI/i);
  });

  it('shows a v9 config.yaml sample in the MCP demo', () => {
    const demo = featureDemos.find((scenario) => scenario.id === 'mcp-shadow-capability');
    const source = demo!.tabs.find((tab) => tab.id === 'mcp-actions')!.source;
    const config = yaml.load(source) as Record<string, unknown>;
    assert.equal(config.config_version, 9);
    assert.equal('scanner' in config, false);
    assert.deepEqual((config.scanners as { mcp_scanner: { scan_prompts: boolean; scan_resources: boolean } }).mcp_scanner,
      { scan_prompts: true, scan_resources: true });
  });

  it('shows a v9 config.yaml sample in the skill demo', () => {
    const demo = featureDemos.find((scenario) => scenario.id === 'skill-quarantine');
    const source = demo!.tabs.find((tab) => tab.id === 'skill-actions')!.source;
    const config = yaml.load(source) as Record<string, unknown>;
    assert.equal(config.config_version, 9);
  });

  it('identifies the enforcement write counter as config generation', () => {
    const page = readFileSync(new URL('../content/docs/reference/gateway-api.mdx', import.meta.url), 'utf8');
    assert.match(page, /returns the new config writer generation/);
    assert.match(page, /`\/health.policy.generation`/);
    assert.doesNotMatch(page, /returns the new policy generation/);
  });

  it('preserves admission workflow boundaries', () => {
    const skill = featureDemos.find((scenario) => scenario.id === 'skill-quarantine');
    const skillIds = skill!.steps.map((current) => current.id);
    // The watcher scans in place and quarantines on the verdict (internal/watcher/watcher.go).
    assert.ok(skillIds.indexOf('skill-scan') < skillIds.indexOf('skill-quarantine'));

    const mcp = featureDemos.find((scenario) => scenario.id === 'mcp-shadow-capability');
    assert.match(mcp!.tabs.map((tab) => tab.source).join('\n'), /local_stdio|stdio/);
    assert.ok(mcp!.boundaries.didNot.some((item) => /remote URL/i.test(item)));

    const registry = featureDemos.find((scenario) => scenario.id === 'registry-promote-require');
    // Registry sources have no sync field: sync is on demand because there is no poller,
    // and registry_required lives under asset_policy.<type> (cli/defenseclaw/config.py).
    const registrySource = registry!.tabs.map((tab) => tab.source).join('\n');
    assert.doesNotMatch(registrySource, /^sync:|allow_private_network/m);
    assert.match(registrySource, /asset_policy:\n  skill:\n    registry_required: true/);
    assert.match(registry!.summary + registry!.syntheticDataNotice, /on-demand|on demand/i);
  });

  it('keeps fixtures synthetic and free of credential-shaped values', () => {
    const credentialShape = /\b(?:sk|token|secret|password|bearer)(?:[-_][a-z0-9]{12,}|(?:[-_][a-z0-9]{4,}){2,})\b/i;
    for (const scenario of featureDemos) {
      for (const tab of scenario.tabs) {
        assert.doesNotMatch(tab.source, credentialShape, `${scenario.id}/${tab.id} contains a credential-shaped value`);
        for (const match of tab.source.matchAll(/https?:\/\/([^/\s"']+)/g)) {
          assert.ok(approvedFixtureHosts.has(match[1]), `${scenario.id}/${tab.id} uses unapproved fixture host ${match[1]}`);
        }
      }
    }
  });

  it('keeps the Cursor walkthrough safe and does not claim live validation evidence', () => {
    assert.match(cursorStory, /title="Safe by design"/);
    assert.match(cursorStory, /placeholder text/);
    assert.match(cursorStory, /\.invalid/);
    assert.doesNotMatch(cursorStory, /verified live|certified|validated evidence/i);
    assert.match(cursorStory, /permission: \"deny\"/);
    assert.match(cursorStory, /cannot safely detect an actual higher-priority conflict/);
    assert.match(cursorStory, /Cursor has no native ask/);
    assert.doesNotMatch(cursorStory, /Keep the user hook advisory|would-block|allow \+ advisory evidence/);
  });

  it('describes the shipped curl upload rules in each pack', () => {
    const packs = ['default', 'permissive', 'strict'] as const;
    for (const pack of packs) {
      const file = readFileSync(
        new URL(`../../policies/guardrail/${pack}/rules/commands.yaml`, import.meta.url),
        'utf8',
      );
      const rules = (yaml.load(file) as {
        rules: { id: string; expression?: string; severity?: string; tags?: string[] }[];
      }).rules;
      const curl = rules.find((rule) => rule.id === 'CMD-CURL-UPLOAD');
      const credential = rules.find((rule) => rule.id === 'exfil.credential_file_external_upload');
      assert.ok(curl && credential, `${pack} must contain both rule definitions`);
      assert.match(credential.expression ?? '', /OPERATION_KIND_UPLOAD/);
      assert.equal(credential.severity, 'HIGH');
      assert.ok(!credential.tags?.includes('detection-only'));
      if (pack === 'strict') {
        assert.match(curl.expression ?? '', /OPERATION_KIND_UPLOAD/);
      } else {
        assert.equal(curl.expression?.trim(), 'false');
      }
    }
    assert.match(cursorStory, /`default` and `permissive`[^\n]*`exfil\.credential_file_external_upload`/);
    assert.match(cursorStory, /`strict`[^\n]*`CMD-CURL-UPLOAD`/);
  });

  it('shows a prompt-free Cursor setup command and real CLI output', () => {
    assert.match(cursorStory, /defenseclaw setup cursor --yes --mode action --rule-pack default --no-human-approval --restart/);
    assert.match(cursorStory, /✓ cursor rule pack: default \(per-connector override\)/);
    assert.match(cursorStory, /✓ cursor mode=action/);
    assert.match(cursorStory, /✓ cursor gateway outage=open \(failClosed=true\)/);
    assert.doesNotMatch(cursorStory, /cursor hook failures=/);
    assert.match(cursorStory, /ℹ Cursor runs all matching hooks/);
  });
});

describe('scenario player reducer', () => {
  it('starts server-rendered at the complete state and autoplays from step one', () => {
    const initial = createInitialPlayerState(4);
    assert.deepStrictEqual(initial, { stepIndex: 4, isPlaying: false, completed: true, selectedVariant: undefined });
    const playing = playerReducer(initial, { type: 'AUTOPLAY_START' });
    assert.equal(playing.stepIndex, 0);
    assert.equal(playing.isPlaying, true);
  });

  it('pauses on manual tab and variant selection', () => {
    const playing = { stepIndex: 1, isPlaying: true, completed: false };
    const tabbed = playerReducer(playing, { type: 'SELECT_TAB', tabId: 'policy' });
    assert.equal(tabbed.isPlaying, false);
    assert.equal(tabbed.manualTabId, 'policy');
    const variant = playerReducer(playing, { type: 'SELECT_VARIANT', variantId: 'deny', lastStep: 2 });
    assert.equal(variant.stepIndex, 2);
    assert.equal(variant.completed, true);
  });

  it('navigates, pauses, restarts, and completes deterministically', () => {
    const initial = createInitialPlayerState(3);
    const playing = playerReducer(initial, { type: 'PLAY', lastStep: 3 });
    assert.deepStrictEqual(playing, {
      stepIndex: 0,
      isPlaying: true,
      completed: false,
      selectedVariant: undefined,
      manualTabId: undefined,
    });

    const advanced = playerReducer(playing, { type: 'AUTOPLAY_NEXT', stepIndex: 1, lastStep: 3 });
    assert.equal(advanced.stepIndex, 1);
    assert.equal(advanced.isPlaying, true);
    const paused = playerReducer(advanced, { type: 'PAUSE' });
    assert.equal(paused.isPlaying, false);
    const next = playerReducer(paused, { type: 'NEXT', lastStep: 3 });
    assert.equal(next.stepIndex, 2);
    assert.equal(next.completed, false);
    const previous = playerReducer(next, { type: 'PREVIOUS' });
    assert.equal(previous.stepIndex, 1);
    const restarted = playerReducer(previous, { type: 'RESTART', play: true });
    assert.equal(restarted.stepIndex, 0);
    assert.equal(restarted.isPlaying, true);
    const complete = playerReducer(restarted, { type: 'SHOW_FINAL', lastStep: 3 });
    assert.equal(complete.stepIndex, 3);
    assert.equal(complete.completed, true);
    assert.equal(complete.isPlaying, false);
  });
});

describe('scenario connector mappings', () => {
  it('renders one connector per highlighted range when evidence outnumbers highlights', () => {
    assert.deepStrictEqual(
      scenarioConnectorMappings(['success'], ['danger', 'success']),
      [{ highlightIndex: 0, evidenceIndex: 1 }],
    );
  });

  it('selects the tone-matched evidence for each highlighted range', () => {
    assert.deepStrictEqual(
      scenarioConnectorMappings(['warning', 'danger'], ['warning', 'info', 'danger']),
      [
        { highlightIndex: 0, evidenceIndex: 0 },
        { highlightIndex: 1, evidenceIndex: 2 },
      ],
    );
  });
});
