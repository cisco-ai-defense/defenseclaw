'use client';

import { useMemo, useState } from 'react';
import matrix from '@/data/capability-matrix.json';
import { basePath } from '@/lib/site';

// Interactive, non-interactive `defenseclaw setup guardrail` command
// builder. Every knob the operator can pass on the CLI is exposed as
// a form control here. The generated `defenseclaw setup guardrail
// --non-interactive ...` is rendered live below the form with a copy
// button and a notes panel that surfaces validation warnings (e.g.
// remote scanner requires Cisco endpoint, HITL in observe mode is a
// no-op, and connectors without native ask use an immediate fallback).
//
// The component reads the capability matrix shipped at
// `data/capability-matrix.json` for connector metadata so this stays
// in lockstep with the rest of the docs site. Update the JSON; this
// updates with it.

type ConnectorRow = {
  id: string;
  label: string;
  windowsSupport: 'supported' | 'preview' | 'degraded' | 'unsupported';
  windowsNote: string;
  family: 'proxy' | 'hooks';
  toolInspection: string;
  subprocessPolicy: string;
  hooks: {
    canBlock: boolean;
    canAskNative: boolean;
    askEvents: string[];
    blockEvents: string[];
    supportsFailClosed: boolean;
    scope: 'user' | 'workspace';
  };
  hilt: string;
  notes?: string;
};

const CONNECTORS = (matrix as { connectors: ConnectorRow[] }).connectors;

type Mode = 'observe' | 'action';
type ScannerMode = 'local' | 'remote' | 'both';
type DetectionStrategy = 'regex_only' | 'regex_judge' | 'judge_first';
type RulePack = 'default' | 'strict' | 'permissive';
type HitlSeverity = 'high' | 'medium' | 'low' | 'critical';
type ShellFlavor = 'bash' | 'powershell';
// Advanced judge-provider knobs. Empty string = "omit the flag" for the
// select-backed fields; the tri-state covers --inherit-llm/--no-inherit-llm.
type LlmRole = '' | 'judge_only' | 'judge_and_agent';
type InheritFrom = '' | 'guardrail' | 'scanners.skill' | 'scanners.mcp' | 'scanners.plugin';
type InheritLlm = 'unset' | 'yes' | 'no';
type BedrockAuthMode = '' | 'api_key' | 'iam_credentials' | 'profile' | 'instance_role';
type VertexAuthMode = '' | 'service_account' | 'adc' | 'workload_identity';
type AzureAuthMode = '' | 'api_key' | 'managed_identity';

interface GeneratorState {
  connector: string;
  mode: Mode;
  scannerMode: ScannerMode;
  ciscoEndpoint: string;
  ciscoApiKeyEnv: string;
  ciscoTimeoutMs: string;
  rulePack: RulePack;
  detectionStrategy: DetectionStrategy;
  judgeModel: string;
  judgeApiBase: string;
  judgeApiKeyEnv: string;
  // Advanced judge LLM provider + auth (only meaningful when a judge runs).
  judgeProvider: string;
  judgeRegion: string;
  judgeInstanceName: string;
  llmRole: LlmRole;
  inheritFrom: InheritFrom;
  inheritLlm: InheritLlm;
  judgeBedrockRegion: string;
  judgeBedrockAuthMode: BedrockAuthMode;
  judgeBedrockAccessKeyEnv: string;
  judgeBedrockSecretKeyEnv: string;
  judgeBedrockSessionTokenEnv: string;
  judgeBedrockProfileName: string;
  judgeBedrockInferenceProfile: string;
  judgeBedrockDeployments: string; // one `alias=model-id` per line
  judgeVertexProjectId: string;
  judgeVertexRegion: string;
  judgeVertexAuthMode: VertexAuthMode;
  judgeVertexServiceAccountJsonEnv: string;
  judgeAzureEndpoint: string;
  judgeAzureApiVersion: string;
  judgeAzureAuthMode: AzureAuthMode;
  judgeAzureDeployments: string; // one `model=deployment` per line
  judgeTlsCaCertFile: string;
  judgeInsecureSkipVerify: boolean;
  humanApproval: boolean;
  hiltMinSeverity: HitlSeverity;
  port: string;
  blockMessage: string;
  workspaceDir: string;
  disableGuardrail: boolean;
  restart: boolean;
  showAdvanced: boolean;
  showJudgeProvider: boolean;
}

export const DEFAULT_STATE: GeneratorState = {
  connector: 'claudecode',
  mode: 'observe',
  scannerMode: 'local',
  ciscoEndpoint: '',
  ciscoApiKeyEnv: 'CISCO_AI_DEFENSE_API_KEY',
  ciscoTimeoutMs: '',
  rulePack: 'default',
  detectionStrategy: 'regex_only',
  judgeModel: 'anthropic/claude-sonnet-4-20250514',
  judgeApiBase: '',
  judgeApiKeyEnv: 'DEFENSECLAW_LLM_KEY',
  judgeProvider: '',
  judgeRegion: '',
  judgeInstanceName: '',
  llmRole: '',
  inheritFrom: '',
  inheritLlm: 'unset',
  judgeBedrockRegion: '',
  judgeBedrockAuthMode: '',
  judgeBedrockAccessKeyEnv: '',
  judgeBedrockSecretKeyEnv: '',
  judgeBedrockSessionTokenEnv: '',
  judgeBedrockProfileName: '',
  judgeBedrockInferenceProfile: '',
  judgeBedrockDeployments: '',
  judgeVertexProjectId: '',
  judgeVertexRegion: '',
  judgeVertexAuthMode: '',
  judgeVertexServiceAccountJsonEnv: '',
  judgeAzureEndpoint: '',
  judgeAzureApiVersion: '',
  judgeAzureAuthMode: '',
  judgeAzureDeployments: '',
  judgeTlsCaCertFile: '',
  judgeInsecureSkipVerify: false,
  humanApproval: false,
  hiltMinSeverity: 'high',
  port: '',
  blockMessage: '',
  workspaceDir: '',
  disableGuardrail: false,
  restart: true,
  showAdvanced: false,
  showJudgeProvider: false,
};

// Provider classification helpers. The CLI accepts free-text providers but
// only Bedrock / Vertex / Azure have typed-auth flag families; we normalise
// here so the UI and the command builder agree on which auth block applies.
function normProvider(p: string): string {
  return p.trim().toLowerCase();
}
function isBedrockProvider(p: string): boolean {
  return normProvider(p) === 'bedrock';
}
function isVertexProvider(p: string): boolean {
  const n = normProvider(p);
  return n === 'vertex_ai' || n === 'vertex' || n === 'gemini';
}
function isAzureProvider(p: string): boolean {
  const n = normProvider(p);
  return n === 'azure' || n === 'azure_openai';
}

// Split a textarea value (repeatable flag) into trimmed, non-empty lines.
function splitLines(value: string): string[] {
  return value
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

// Quote a value for safe inclusion as a single shell argument. Single
// quotes are bulletproof in POSIX shells; the only character that
// can't appear inside them is `'` itself, which we escape via the
// `'\''` close-reopen idiom. We deliberately do NOT skip quoting when
// the value "looks safe" — keeping every operator-supplied value
// quoted means there is no path where injected metacharacters survive
// the rendered command. The output is for display + copy-paste only;
// the generator never executes any shell.
export function shellQuote(value: string, shell: ShellFlavor): string {
  if (value === '') return "''";
  // PowerShell has additional bare-word expression forms, including @name
  // splatting and $name expansion. Always single-quote operator-provided
  // values so they remain one literal native-command argument.
  if (shell === 'powershell') {
    return "'" + value.replace(/'/g, "''") + "'";
  }
  // Conservative allow-list: bare tokens only when the value is
  // strictly alphanumeric plus a handful of always-safe punctuation
  // (model slugs, env-var names, hostnames, integer ports). Everything
  // else gets the single-quote treatment.
  if (/^[A-Za-z0-9_./:@\-]+$/.test(value)) return value;
  return "'" + value.replace(/'/g, "'\\''") + "'";
}

function environmentAssignment(
  name: string,
  placeholder: string,
  shell: ShellFlavor,
): string {
  const value = shellQuote(placeholder, shell);
  return shell === 'powershell'
    ? `$env:${name} = ${value}`
    : `export ${name}=${value}`;
}

function appendEnvironmentPlaceholder(
  preExports: string[],
  warnings: string[],
  name: string,
  placeholder: string,
  shell: ShellFlavor,
): boolean {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    warnings.push(
      `Environment variable name ${JSON.stringify(name)} is not portable. Use letters, digits, and underscores, starting with a letter or underscore. The placeholder assignment and matching environment-name flag were omitted.`,
    );
    return false;
  }
  const controlsCommandLookup = shell === 'powershell'
    ? /^(?:path|pathext)$/i.test(name)
    : name === 'PATH' || name === 'path';
  if (controlsCommandLookup) {
    warnings.push(
      `Environment variable name ${JSON.stringify(name)} controls executable lookup in ${shell === 'powershell' ? 'PowerShell' : 'Bash/zsh'}. The placeholder assignment and matching environment-name flag were omitted so the defenseclaw command remains resolvable.`,
    );
    return false;
  }
  preExports.push(environmentAssignment(name, placeholder, shell));
  return true;
}

// Emit the advanced judge-provider + provider-typed auth flags. Only the
// auth block matching the selected provider is emitted so the generated
// command never mixes Bedrock + Vertex + Azure families. Called only when a
// judge actually runs (detection strategy != regex_only). We expose the
// canonical provider-typed auth-mode flags (--judge-bedrock-auth-mode etc.)
// rather than the generic --judge-auth-mode alias, which the CLI just maps
// onto these; emitting both would let an operator build a self-conflicting
// command.
function appendJudgeProviderFlags(
  s: GeneratorState,
  shell: ShellFlavor,
  lines: string[],
  preExports: string[],
  warnings: string[],
): void {
  const quote = (value: string) => shellQuote(value, shell);
  if (s.judgeProvider.trim()) {
    lines.push(`--judge-provider ${quote(s.judgeProvider.trim())}`);
  }
  if (s.judgeRegion.trim()) {
    lines.push(`--judge-region ${quote(s.judgeRegion.trim())}`);
  }
  if (s.judgeInstanceName.trim()) {
    lines.push(`--judge-instance-name ${quote(s.judgeInstanceName.trim())}`);
  }
  if (s.llmRole) {
    lines.push(`--llm-role ${s.llmRole}`);
  }
  if (s.inheritFrom) {
    lines.push(`--inherit-from ${quote(s.inheritFrom)}`);
  }
  if (s.inheritLlm === 'yes') {
    lines.push('--inherit-llm');
  } else if (s.inheritLlm === 'no') {
    lines.push('--no-inherit-llm');
  }

  const bedrock = isBedrockProvider(s.judgeProvider);
  const vertex = isVertexProvider(s.judgeProvider);
  const azure = isAzureProvider(s.judgeProvider);

  if (bedrock) {
    if (s.judgeBedrockRegion.trim()) {
      lines.push(`--judge-bedrock-region ${quote(s.judgeBedrockRegion.trim())}`);
    }
    if (s.judgeBedrockAuthMode) {
      lines.push(`--judge-bedrock-auth-mode ${s.judgeBedrockAuthMode}`);
    }
    if (s.judgeBedrockAccessKeyEnv.trim()) {
      const name = s.judgeBedrockAccessKeyEnv.trim();
      if (appendEnvironmentPlaceholder(preExports, warnings, name, '<aws-access-key-id>', shell)) {
        lines.push(`--judge-bedrock-access-key-env ${quote(name)}`);
      }
    }
    if (s.judgeBedrockSecretKeyEnv.trim()) {
      const name = s.judgeBedrockSecretKeyEnv.trim();
      if (appendEnvironmentPlaceholder(preExports, warnings, name, '<aws-secret-access-key>', shell)) {
        lines.push(`--judge-bedrock-secret-key-env ${quote(name)}`);
      }
    }
    if (s.judgeBedrockSessionTokenEnv.trim()) {
      const name = s.judgeBedrockSessionTokenEnv.trim();
      if (appendEnvironmentPlaceholder(preExports, warnings, name, '<aws-session-token>', shell)) {
        lines.push(`--judge-bedrock-session-token-env ${quote(name)}`);
      }
    }
    if (s.judgeBedrockProfileName.trim()) {
      lines.push(`--judge-bedrock-profile-name ${quote(s.judgeBedrockProfileName.trim())}`);
    }
    if (s.judgeBedrockInferenceProfile.trim()) {
      lines.push(`--judge-bedrock-inference-profile ${quote(s.judgeBedrockInferenceProfile.trim())}`);
    }
    for (const alias of splitLines(s.judgeBedrockDeployments)) {
      lines.push(`--judge-bedrock-deployment ${quote(alias)}`);
    }
  } else if (vertex) {
    if (s.judgeVertexProjectId.trim()) {
      lines.push(`--judge-vertex-project-id ${quote(s.judgeVertexProjectId.trim())}`);
    }
    if (s.judgeVertexRegion.trim()) {
      lines.push(`--judge-vertex-region ${quote(s.judgeVertexRegion.trim())}`);
    }
    if (s.judgeVertexAuthMode) {
      lines.push(`--judge-vertex-auth-mode ${s.judgeVertexAuthMode}`);
    }
    if (s.judgeVertexServiceAccountJsonEnv.trim()) {
      const name = s.judgeVertexServiceAccountJsonEnv.trim();
      if (appendEnvironmentPlaceholder(
        preExports,
        warnings,
        name,
        '<path-to-service-account-json>',
        shell,
      )) {
        lines.push(`--judge-vertex-service-account-json-env ${quote(name)}`);
      }
    }
  } else if (azure) {
    if (s.judgeAzureEndpoint.trim()) {
      lines.push(`--judge-azure-endpoint ${quote(s.judgeAzureEndpoint.trim())}`);
    }
    if (s.judgeAzureApiVersion.trim()) {
      lines.push(`--judge-azure-api-version ${quote(s.judgeAzureApiVersion.trim())}`);
    }
    if (s.judgeAzureAuthMode) {
      lines.push(`--judge-azure-auth-mode ${s.judgeAzureAuthMode}`);
    }
    for (const alias of splitLines(s.judgeAzureDeployments)) {
      lines.push(`--judge-azure-deployment-alias ${quote(alias)}`);
    }
  }

  // Provider-agnostic judge TLS knobs.
  if (s.judgeTlsCaCertFile.trim()) {
    lines.push(`--judge-tls-ca-cert-file ${quote(s.judgeTlsCaCertFile.trim())}`);
  }
  if (s.judgeInsecureSkipVerify) {
    lines.push('--judge-insecure-skip-verify');
    warnings.push(
      'TLS verification is disabled for the judge endpoint (--judge-insecure-skip-verify). Lab use only — never point this at a production judge reached over an untrusted network.',
    );
  }
}

export function buildCommand(
  s: GeneratorState,
  shell: ShellFlavor,
): { lines: string[]; preExports: string[]; warnings: string[] } {
  const connectorRow = CONNECTORS.find((c) => c.id === s.connector);
  const quote = (value: string) => shellQuote(value, shell);

  // Teardown short-circuit. `--disable` calls _disable_guardrail and
  // returns *before* the CLI applies --connector or any other flag, so the
  // generated command collapses to the bare disable verb. We deliberately
  // do NOT emit --connector here: it parses fine but is ignored in this
  // path, and printing it would falsely imply a connector-scoped teardown.
  // The warning points operators at the genuinely scoped command instead.
  if (s.disableGuardrail) {
    const scoped = connectorRow
      ? ` For a connector-scoped teardown, use 'defenseclaw guardrail disable --connector ${connectorRow.id}' instead.`
      : '';
    return {
      lines: ['defenseclaw setup guardrail', '--disable'],
      preExports: [],
      warnings: [
        `Teardown mode: --disable turns the guardrail off globally and restores direct LLM access. The CLI returns before reading any other flag, so every other knob on this page — including --connector — is ignored.${scoped}`,
      ],
    };
  }

  if (shell === 'powershell' && connectorRow?.windowsSupport === 'unsupported') {
    return {
      lines: [`# ${connectorRow.label} setup is unsupported on native Windows.`],
      preExports: [],
      warnings: [
        `${connectorRow.label} cannot be configured by this native Windows command. ${connectorRow.windowsNote} Choose a supported connector or switch to Bash / zsh on macOS or Linux.`,
      ],
    };
  }

  const lines: string[] = ['defenseclaw setup guardrail', '--non-interactive'];
  const preExports: string[] = [];
  const warnings: string[] = [];

  if (shell === 'powershell' && connectorRow?.windowsSupport === 'preview') {
    warnings.push(`${connectorRow.label} is a native Windows preview. ${connectorRow.windowsNote}`);
  }

  if (shell === 'powershell' && connectorRow?.windowsSupport === 'degraded') {
    warnings.push(
      `${connectorRow.label} has degraded native Windows support. ${connectorRow.windowsNote} Review the connector guide before running this command.`,
    );
  }

  if (connectorRow) {
    lines.push(`--connector ${quote(connectorRow.id)}`);
  }

  lines.push(`--mode ${s.mode}`);

  // Scanner backend.
  lines.push(`--scanner-mode ${s.scannerMode}`);
  if (s.scannerMode === 'remote' || s.scannerMode === 'both') {
    if (s.ciscoEndpoint.trim()) {
      lines.push(`--cisco-endpoint ${quote(s.ciscoEndpoint.trim())}`);
    } else {
      warnings.push(
        shell === 'powershell'
          ? 'Remote scanner is enabled but no Cisco endpoint is set. The CLI will reject the run unless an endpoint is already in $env:USERPROFILE\\.defenseclaw\\config.yaml.'
          : 'Remote scanner is enabled but no Cisco endpoint is set. The CLI will reject the run unless an endpoint is already in ~/.defenseclaw/config.yaml.',
      );
    }
    if (s.ciscoTimeoutMs.trim()) {
      const n = Number(s.ciscoTimeoutMs.trim());
      if (Number.isFinite(n) && n > 0) {
        lines.push(`--cisco-timeout-ms ${n}`);
      }
    }
    const requestedApiKeyEnv = s.ciscoApiKeyEnv.trim();
    const apiKeyEnv = requestedApiKeyEnv || 'CISCO_AI_DEFENSE_API_KEY';
    if (appendEnvironmentPlaceholder(preExports, warnings, apiKeyEnv, '<your-cisco-ai-defense-api-key>', shell)) {
      if (requestedApiKeyEnv && requestedApiKeyEnv !== 'CISCO_AI_DEFENSE_API_KEY') {
        lines.push(`--cisco-api-key-env ${quote(requestedApiKeyEnv)}`);
      }
    } else if (apiKeyEnv !== 'CISCO_AI_DEFENSE_API_KEY') {
      appendEnvironmentPlaceholder(
        preExports,
        warnings,
        'CISCO_AI_DEFENSE_API_KEY',
        '<your-cisco-ai-defense-api-key>',
        shell,
      );
      warnings.push('Falling back to the default CISCO_AI_DEFENSE_API_KEY credential variable.');
    }
  }

  // The rule pack applies in both modes: setup guardrail writes
  // guardrail.rule_pack whatever the mode, and observe mode logs the
  // findings of that pack.
  lines.push(`--rule-pack ${s.rulePack}`);

  // Action-mode-only enforcement knobs.
  if (s.mode === 'action') {
    if (s.blockMessage.trim()) {
      lines.push(`--block-message ${quote(s.blockMessage)}`);
    }
    if (s.humanApproval) {
      lines.push('--human-approval');
      lines.push(`--hilt-min-severity ${s.hiltMinSeverity}`);
    } else {
      lines.push('--no-human-approval');
    }
  } else {
    // Observe mode silently ignores HITL / block-message
    // server-side. Warn here so the operator notices.
    if (s.humanApproval) {
      warnings.push(
        'Human approval (HITL) only fires in action mode. Observe mode logs without blocking, so there is nothing to pause on. The --human-approval flag was omitted.',
      );
    }
    if (s.blockMessage.trim()) {
      warnings.push(
        'Custom block message only applies in action mode. Observe never blocks. The --block-message flag was omitted.',
      );
    }
  }

  // Detection strategy + judge knobs.
  lines.push(`--detection-strategy ${s.detectionStrategy}`);
  if (s.detectionStrategy !== 'regex_only') {
    if (s.judgeModel.trim()) {
      lines.push(`--judge-model ${quote(s.judgeModel.trim())}`);
    } else {
      warnings.push(
        `Detection strategy ${s.detectionStrategy} requires --judge-model. Pick a judge model below or the CLI will fall back to regex_only.`,
      );
    }
    if (s.judgeApiBase.trim()) {
      lines.push(`--judge-api-base ${quote(s.judgeApiBase.trim())}`);
    }
    const requestedApiKeyEnv = s.judgeApiKeyEnv.trim();
    const apiKeyEnv = requestedApiKeyEnv || 'DEFENSECLAW_LLM_KEY';
    if (appendEnvironmentPlaceholder(preExports, warnings, apiKeyEnv, '<your-llm-api-key>', shell)) {
      if (requestedApiKeyEnv) {
        lines.push(`--judge-api-key-env ${quote(requestedApiKeyEnv)}`);
      }
    } else if (apiKeyEnv !== 'DEFENSECLAW_LLM_KEY') {
      appendEnvironmentPlaceholder(
        preExports,
        warnings,
        'DEFENSECLAW_LLM_KEY',
        '<your-llm-api-key>',
        shell,
      );
      warnings.push('Falling back to the default DEFENSECLAW_LLM_KEY credential variable.');
    }

    // Advanced judge provider + provider-typed auth.
    appendJudgeProviderFlags(s, shell, lines, preExports, warnings);
  }

  // Advanced knobs.
  if (s.port.trim()) {
    const n = Number(s.port.trim());
    if (Number.isFinite(n) && n > 0 && n <= 65535) {
      lines.push(`--port ${n}`);
    } else {
      warnings.push(`Port ${s.port} is not a valid TCP port. Flag omitted.`);
    }
  }

  if (s.workspaceDir.trim()) {
    lines.push(`--workspace ${quote(s.workspaceDir.trim())}`);
  }

  if (!s.restart) lines.push('--no-restart');

  // Connector-specific HITL notes.
  if (s.mode === 'action' && s.humanApproval && connectorRow) {
    if (!connectorRow.hooks.canAskNative) {
      warnings.push(
        `${connectorRow.label} has no native ask surface. Confirm verdicts use the connector's immediate fallback; 'defenseclaw tui' can review raw_action in audit but cannot approve or resume the call.`,
      );
    } else if (connectorRow.hooks.askEvents.length > 0) {
      warnings.push(
        `${connectorRow.label} surfaces HITL prompts natively on: ${connectorRow.hooks.askEvents.join(', ')}.`,
      );
    }
  }

  if (s.mode === 'action' && connectorRow && !connectorRow.hooks.supportsFailClosed) {
    if (['hermes', 'copilot', 'antigravity'].includes(connectorRow.id)) {
      warnings.push(
        `${connectorRow.label}'s DefenseClaw hook follows the configured fail mode: closed (the default) blocks gateway outages and unusable replies on supported pre-action events. The agent can still run a call if the hook times out or cannot start.`,
      );
    } else {
      warnings.push(
        `${connectorRow.label} does not guarantee fail-closed enforcement on every failure. Check its connector reference before relying on outage blocking.`,
      );
    }
  }

  return { lines, preExports, warnings };
}

function renderShellScript(
  shell: ShellFlavor,
  preExports: string[],
  lines: string[],
): string {
  const out: string[] = [];
  for (const e of preExports) {
    out.push(e);
  }
  if (preExports.length > 0) out.push('');
  const continuation = shell === 'powershell' ? ' `' : ' \\';
  // Join the verb + flags as one logical command using the selected shell's
  // continuation character so the rendered output remains copy-pasteable.
  for (let i = 0; i < lines.length; i += 1) {
    const isLast = i === lines.length - 1;
    const indent = i === 0 ? '' : '  ';
    out.push(`${indent}${lines[i]}${isLast ? '' : continuation}`);
  }
  return out.join('\n');
}

export function CommandGenerator() {
  const [state, setState] = useState<GeneratorState>(DEFAULT_STATE);
  const [shell, setShell] = useState<ShellFlavor>('bash');
  const [copied, setCopied] = useState(false);

  const built = useMemo(() => buildCommand(state, shell), [state, shell]);
  const script = useMemo(
    () => renderShellScript(shell, built.preExports, built.lines),
    [built, shell],
  );

  const update = <K extends keyof GeneratorState>(key: K, value: GeneratorState[K]) => {
    setState((prev) => ({ ...prev, [key]: value }));
    setCopied(false);
  };

  const onCopy = async () => {
    if (typeof navigator === 'undefined' || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(script);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard can be blocked by the embedding context (e.g.
      // sandboxed iframe). Fail silent — the user can still select +
      // copy the rendered <pre> manually.
    }
  };

  const onReset = () => {
    setState(DEFAULT_STATE);
    setShell('bash');
    setCopied(false);
  };

  const selected = CONNECTORS.find((c) => c.id === state.connector);
  const unsupportedOnSelectedShell =
    !state.disableGuardrail &&
    shell === 'powershell' &&
    selected?.windowsSupport === 'unsupported';

  return (
    <div className="command-generator not-prose my-6 grid gap-6 border border-fd-border bg-fd-card/60 p-5 lg:grid-cols-[1.1fr_1fr]">
      <div className="grid gap-6">
        <Section title="Output shell" subtitle="Choose the syntax for the host where you will run the command.">
          <SegmentedControl<ShellFlavor>
            name="output-shell"
            options={[
              { value: 'bash', label: 'Bash / zsh', hint: 'macOS + Linux' },
              { value: 'powershell', label: 'PowerShell', hint: 'Windows' },
            ]}
            value={shell}
            onChange={(value) => {
              setShell(value);
              setCopied(false);
            }}
          />
        </Section>

        <Section title="Connector" subtitle="Pick the agent framework.">
          <div className="grid gap-2 sm:grid-cols-2">
            {CONNECTORS.map((c) => (
              <ConnectorOption
                key={c.id}
                row={c}
                selected={state.connector === c.id}
                onSelect={() => update('connector', c.id)}
                disabled={shell === 'powershell' && c.windowsSupport === 'unsupported'}
                showWindowsSupport={shell === 'powershell'}
              />
            ))}
          </div>
        </Section>

        <Section
          title="Mode"
          subtitle="observe logs without blocking. action enforces on configured severities."
        >
          <SegmentedControl<Mode>
            name="mode"
            options={[
              { value: 'observe', label: 'observe', hint: 'log only' },
              { value: 'action', label: 'action', hint: 'block on findings' },
            ]}
            value={state.mode}
            onChange={(v) => update('mode', v)}
          />
        </Section>

        <Section title="Scanner backend" subtitle="local is zero-key bundled regex. remote calls Cisco AI Defense. both runs the union.">
          <SegmentedControl<ScannerMode>
            name="scanner-mode"
            options={[
              { value: 'local', label: 'local' },
              { value: 'remote', label: 'remote' },
              { value: 'both', label: 'both' },
            ]}
            value={state.scannerMode}
            onChange={(v) => update('scannerMode', v)}
          />
          {(state.scannerMode === 'remote' || state.scannerMode === 'both') && (
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field
                label="Cisco endpoint"
                placeholder="https://aidefense.example.com"
                value={state.ciscoEndpoint}
                onChange={(v) => update('ciscoEndpoint', v)}
              />
              <Field
                label="API key env var"
                placeholder="CISCO_AI_DEFENSE_API_KEY"
                value={state.ciscoApiKeyEnv}
                onChange={(v) => update('ciscoApiKeyEnv', v)}
              />
              <Field
                label="Timeout (ms)"
                placeholder="5000"
                inputMode="numeric"
                value={state.ciscoTimeoutMs}
                onChange={(v) => update('ciscoTimeoutMs', v)}
              />
            </div>
          )}
        </Section>

        <Section
          title="Detection strategy"
          subtitle="regex_only is the zero-key default. The judge variants need an LLM key."
        >
          <SegmentedControl<DetectionStrategy>
            name="detection-strategy"
            options={[
              { value: 'regex_only', label: 'regex_only' },
              { value: 'regex_judge', label: 'regex_judge' },
              { value: 'judge_first', label: 'judge_first' },
            ]}
            value={state.detectionStrategy}
            onChange={(v) => update('detectionStrategy', v)}
          />
          {state.detectionStrategy !== 'regex_only' && (
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field
                label="Judge model"
                placeholder="anthropic/claude-sonnet-4-20250514"
                value={state.judgeModel}
                onChange={(v) => update('judgeModel', v)}
              />
              <Field
                label="API key env var"
                placeholder="DEFENSECLAW_LLM_KEY"
                value={state.judgeApiKeyEnv}
                onChange={(v) => update('judgeApiKeyEnv', v)}
              />
              <Field
                label="API base (optional)"
                placeholder="https://bifrost.example.com"
                value={state.judgeApiBase}
                onChange={(v) => update('judgeApiBase', v)}
              />
            </div>
          )}
        </Section>

        {state.detectionStrategy !== 'regex_only' && (
          <Section
            title="Judge LLM provider & auth"
            subtitle="Point the judge at a managed provider (Bedrock / Vertex / Azure) or reuse a sibling LLM block. Leave blank to use a plain API-key provider via the env var above."
          >
            <button
              type="button"
              onClick={() => update('showJudgeProvider', !state.showJudgeProvider)}
              className="text-sm font-medium text-[var(--brand-cisco-strong)] hover:underline"
              aria-expanded={state.showJudgeProvider}
            >
              {state.showJudgeProvider ? 'Hide' : 'Show'} provider & auth options
            </button>
            {state.showJudgeProvider && (
              <div className="mt-3 grid gap-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field
                    label="Judge provider"
                    placeholder="anthropic / bedrock / vertex_ai / azure"
                    value={state.judgeProvider}
                    onChange={(v) => update('judgeProvider', v)}
                  />
                  <Field
                    label="Region"
                    placeholder="us-east-1"
                    value={state.judgeRegion}
                    onChange={(v) => update('judgeRegion', v)}
                  />
                  <Field
                    label="Instance name (custom provider)"
                    placeholder="my-bifrost-instance"
                    value={state.judgeInstanceName}
                    onChange={(v) => update('judgeInstanceName', v)}
                  />
                  <Select<LlmRole>
                    label="LLM role (--llm-role)"
                    value={state.llmRole}
                    onChange={(v) => update('llmRole', v)}
                    options={[
                      { value: '', label: '(connector default)' },
                      { value: 'judge_only', label: 'judge_only' },
                      { value: 'judge_and_agent', label: 'judge_and_agent' },
                    ]}
                  />
                  <Select<InheritFrom>
                    label="Inherit LLM from (--inherit-from)"
                    value={state.inheritFrom}
                    onChange={(v) => update('inheritFrom', v)}
                    options={[
                      { value: '', label: '(none)' },
                      { value: 'guardrail', label: 'guardrail' },
                      { value: 'scanners.skill', label: 'scanners.skill' },
                      { value: 'scanners.mcp', label: 'scanners.mcp' },
                      { value: 'scanners.plugin', label: 'scanners.plugin' },
                    ]}
                  />
                  <Select<InheritLlm>
                    label="Inherit agent LLM (shortcut)"
                    value={state.inheritLlm}
                    onChange={(v) => update('inheritLlm', v)}
                    options={[
                      { value: 'unset', label: '(leave unset)' },
                      { value: 'yes', label: '--inherit-llm' },
                      { value: 'no', label: '--no-inherit-llm' },
                    ]}
                  />
                </div>

                {isBedrockProvider(state.judgeProvider) && (
                  <div className="grid gap-3 rounded-lg border border-fd-border bg-fd-background/60 p-3 sm:grid-cols-2">
                    <p className="text-xs font-semibold text-fd-foreground sm:col-span-2">
                      AWS Bedrock judge auth
                    </p>
                    <Field
                      label="Bedrock region"
                      placeholder="us-east-1"
                      value={state.judgeBedrockRegion}
                      onChange={(v) => update('judgeBedrockRegion', v)}
                    />
                    <Select<BedrockAuthMode>
                      label="Auth mode"
                      value={state.judgeBedrockAuthMode}
                      onChange={(v) => update('judgeBedrockAuthMode', v)}
                      options={[
                        { value: '', label: '(default)' },
                        { value: 'api_key', label: 'api_key' },
                        { value: 'iam_credentials', label: 'iam_credentials' },
                        { value: 'profile', label: 'profile' },
                        { value: 'instance_role', label: 'instance_role' },
                      ]}
                    />
                    <Field
                      label="Access key env"
                      placeholder="AWS_ACCESS_KEY_ID"
                      value={state.judgeBedrockAccessKeyEnv}
                      onChange={(v) => update('judgeBedrockAccessKeyEnv', v)}
                    />
                    <Field
                      label="Secret key env"
                      placeholder="AWS_SECRET_ACCESS_KEY"
                      value={state.judgeBedrockSecretKeyEnv}
                      onChange={(v) => update('judgeBedrockSecretKeyEnv', v)}
                    />
                    <Field
                      label="Session token env"
                      placeholder="AWS_SESSION_TOKEN"
                      value={state.judgeBedrockSessionTokenEnv}
                      onChange={(v) => update('judgeBedrockSessionTokenEnv', v)}
                    />
                    <Field
                      label="Profile name"
                      placeholder="(when auth mode = profile)"
                      value={state.judgeBedrockProfileName}
                      onChange={(v) => update('judgeBedrockProfileName', v)}
                    />
                    <Field
                      label="Inference profile"
                      placeholder="us."
                      value={state.judgeBedrockInferenceProfile}
                      onChange={(v) => update('judgeBedrockInferenceProfile', v)}
                    />
                    <TextArea
                      label="Deployments — one alias=model-id per line"
                      placeholder={'sonnet=anthropic.claude-3-5-sonnet-20241022-v2:0'}
                      value={state.judgeBedrockDeployments}
                      onChange={(v) => update('judgeBedrockDeployments', v)}
                      className="sm:col-span-2"
                    />
                  </div>
                )}

                {isVertexProvider(state.judgeProvider) && (
                  <div className="grid gap-3 rounded-lg border border-fd-border bg-fd-background/60 p-3 sm:grid-cols-2">
                    <p className="text-xs font-semibold text-fd-foreground sm:col-span-2">
                      GCP Vertex AI judge auth
                    </p>
                    <Field
                      label="Project ID"
                      placeholder="my-gcp-project"
                      value={state.judgeVertexProjectId}
                      onChange={(v) => update('judgeVertexProjectId', v)}
                    />
                    <Field
                      label="Region"
                      placeholder="us-central1"
                      value={state.judgeVertexRegion}
                      onChange={(v) => update('judgeVertexRegion', v)}
                    />
                    <Select<VertexAuthMode>
                      label="Auth mode"
                      value={state.judgeVertexAuthMode}
                      onChange={(v) => update('judgeVertexAuthMode', v)}
                      options={[
                        { value: '', label: '(default)' },
                        { value: 'service_account', label: 'service_account' },
                        { value: 'adc', label: 'adc' },
                        { value: 'workload_identity', label: 'workload_identity' },
                      ]}
                    />
                    <Field
                      label="Service-account JSON env"
                      placeholder="GOOGLE_APPLICATION_CREDENTIALS"
                      value={state.judgeVertexServiceAccountJsonEnv}
                      onChange={(v) => update('judgeVertexServiceAccountJsonEnv', v)}
                    />
                  </div>
                )}

                {isAzureProvider(state.judgeProvider) && (
                  <div className="grid gap-3 rounded-lg border border-fd-border bg-fd-background/60 p-3 sm:grid-cols-2">
                    <p className="text-xs font-semibold text-fd-foreground sm:col-span-2">
                      Azure OpenAI judge auth
                    </p>
                    <Field
                      label="Endpoint"
                      placeholder="https://name.openai.azure.com"
                      value={state.judgeAzureEndpoint}
                      onChange={(v) => update('judgeAzureEndpoint', v)}
                    />
                    <Field
                      label="API version"
                      placeholder="2024-10-21"
                      value={state.judgeAzureApiVersion}
                      onChange={(v) => update('judgeAzureApiVersion', v)}
                    />
                    <Select<AzureAuthMode>
                      label="Auth mode"
                      value={state.judgeAzureAuthMode}
                      onChange={(v) => update('judgeAzureAuthMode', v)}
                      options={[
                        { value: '', label: '(default)' },
                        { value: 'api_key', label: 'api_key' },
                        { value: 'managed_identity', label: 'managed_identity' },
                      ]}
                    />
                    <TextArea
                      label="Deployments — one model=deployment per line"
                      placeholder={'gpt-4o=my-gpt4o-deployment'}
                      value={state.judgeAzureDeployments}
                      onChange={(v) => update('judgeAzureDeployments', v)}
                      className="sm:col-span-2"
                    />
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field
                    label="Judge TLS CA cert file"
                    placeholder="/path/to/ca-bundle.pem"
                    value={state.judgeTlsCaCertFile}
                    onChange={(v) => update('judgeTlsCaCertFile', v)}
                  />
                  <Toggle
                    label="Skip judge TLS verify (lab only)"
                    checked={state.judgeInsecureSkipVerify}
                    onChange={(v) => update('judgeInsecureSkipVerify', v)}
                  />
                </div>
              </div>
            )}
          </Section>
        )}

        <Section
          title="Rule pack"
          subtitle={
            state.mode === 'action'
              ? 'Bundled rule-pack profile under ~/.defenseclaw/policies/guardrail/. In action mode it decides what blocks and what alerts.'
              : 'Bundled rule-pack profile under ~/.defenseclaw/policies/guardrail/. In observe mode it decides what gets logged.'
          }
        >
          <SegmentedControl<RulePack>
            name="rule-pack"
            options={[
              { value: 'default', label: 'default' },
              { value: 'strict', label: 'strict' },
              { value: 'permissive', label: 'permissive' },
            ]}
            value={state.rulePack}
            onChange={(v) => update('rulePack', v)}
          />
        </Section>

        <Section
          title="Human-in-the-Loop (HITL)"
          subtitle={
            state.mode === 'action'
              ? selected?.hooks.canAskNative
                ? `${selected.label} supports native ask on the events shown below. Eligible findings can pause inside the agent UI.`
                : selected
                  ? `${selected.label} has no native ask surface — confirm uses a non-pausing connector fallback.`
                  : 'Pause risky tool calls and ask for operator approval before they run.'
              : 'HITL only fires in action mode. Switch above to enable.'
          }
        >
          <div className="flex flex-wrap items-center gap-3">
            <Toggle
              label="Enable human approval"
              checked={state.humanApproval}
              onChange={(v) => update('humanApproval', v)}
              disabled={state.mode !== 'action'}
            />
            <SeverityPicker
              value={state.hiltMinSeverity}
              onChange={(v) => update('hiltMinSeverity', v)}
              disabled={state.mode !== 'action' || !state.humanApproval}
            />
          </div>
          {selected && (
            <p className="mt-3 text-xs text-fd-muted-foreground">
              <span className="font-medium text-fd-foreground">{selected.label} HITL:</span>{' '}
              {selected.hilt}
            </p>
          )}
        </Section>

        <Section
          title="Advanced"
          subtitle="Knobs most operators leave untouched."
        >
          <button
            type="button"
            onClick={() => update('showAdvanced', !state.showAdvanced)}
            className="text-sm font-medium text-[var(--brand-cisco-strong)] hover:underline"
            aria-expanded={state.showAdvanced}
          >
            {state.showAdvanced ? 'Hide' : 'Show'} advanced options
          </button>
          {state.showAdvanced && (
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field
                label="Gateway port"
                placeholder="4000"
                inputMode="numeric"
                value={state.port}
                onChange={(v) => update('port', v)}
              />
              <Field
                label="Custom block message"
                placeholder="(action mode only)"
                value={state.blockMessage}
                onChange={(v) => update('blockMessage', v)}
                disabled={state.mode !== 'action'}
              />
              <Field
                label="Workspace dir (--workspace)"
                placeholder="(global user config)"
                value={state.workspaceDir}
                onChange={(v) => update('workspaceDir', v)}
              />
              <div className="rounded-lg border border-fd-border bg-fd-background/60 p-3 text-xs text-fd-muted-foreground sm:col-span-2">
                <p>
                  Redaction has a separate v8 policy editor. Run{' '}
                  <code>defenseclaw setup redaction</code> for its guided flow. Its
                  scripted bucket, profile, destination, and route commands own{' '}
                  <code>observability.destinations[].routes[].selector.buckets</code>{' '}
                  and <code>observability.redaction_profiles</code>. Independently
                  validate, inspect, plan, and restart with:
                </p>
                <pre className="mt-2 overflow-x-auto whitespace-pre-wrap font-mono text-[11px] leading-5 text-fd-foreground">
                  {`defenseclaw config validate
defenseclaw config show --effective --section observability
defenseclaw observability plan
defenseclaw-gateway restart`}
                </pre>
              </div>
              <Toggle
                label="Restart gateway after setup"
                checked={state.restart}
                onChange={(v) => update('restart', v)}
              />
              <Toggle
                label="Disable guardrail (teardown)"
                checked={state.disableGuardrail}
                onChange={(v) => update('disableGuardrail', v)}
              />
            </div>
          )}
        </Section>
      </div>

      <div className="grid gap-4">
        <div className="rounded-xl border border-fd-border bg-fd-card">
          <div className="flex items-center justify-between border-b border-fd-border px-4 py-2">
            <div className="text-xs font-medium text-fd-muted-foreground">
              defenseclaw setup guardrail —{' '}
              <span className="text-fd-foreground">
                {selected?.label ?? state.connector}
              </span>{' '}
              <span className="text-fd-muted-foreground">/ {state.mode}</span>
              <span className="text-fd-muted-foreground">
                {' '}/ {shell === 'powershell' ? 'PowerShell' : 'Bash / zsh'}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onReset}
                className="rounded-md px-2 py-1 text-xs font-medium text-fd-muted-foreground hover:bg-fd-muted hover:text-fd-foreground"
              >
                Reset
              </button>
              <button
                type="button"
                onClick={onCopy}
                disabled={unsupportedOnSelectedShell}
                className="rounded-md bg-[var(--brand-cisco)]/15 px-2 py-1 text-xs font-medium text-[var(--brand-cisco-strong)] hover:bg-[var(--brand-cisco)]/25"
                aria-live="polite"
              >
                {unsupportedOnSelectedShell ? 'Unavailable' : copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
          <pre
            className="m-0 overflow-x-auto whitespace-pre p-4 font-mono text-[12.5px] leading-6 text-fd-foreground"
            tabIndex={0}
            aria-label={`Generated ${shell === 'powershell' ? 'PowerShell' : 'Bash'} setup command`}
          >
            {script}
          </pre>
        </div>

        <div className="rounded-xl border border-fd-border bg-fd-card p-4">
          <h4 className="mb-2 text-sm font-semibold text-fd-foreground">
            Notes & validation
          </h4>
          {built.warnings.length === 0 ? (
            <p className="text-sm text-fd-muted-foreground">
              No warnings. The command above should run cleanly with the
              connector and flags selected.
            </p>
          ) : (
            <ul className="space-y-2 text-sm">
              {built.warnings.map((w, i) => (
                <li
                  key={i}
                  className="flex gap-2 rounded-md border border-[var(--brand-warn)]/40 bg-[var(--brand-warn)]/10 px-3 py-2 text-fd-foreground"
                >
                  <span aria-hidden className="text-[var(--brand-warn)]">
                    ⚠
                  </span>
                  <span>{w}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {selected && (
          <div className="rounded-xl border border-fd-border bg-fd-card p-4">
            <h4 className="mb-2 text-sm font-semibold text-fd-foreground">
              {selected.label} capabilities
            </h4>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
              <Capability label="Family">{selected.family}</Capability>
              <Capability label="Scope">{selected.hooks.scope}</Capability>
              <Capability label="Tool inspection">{selected.toolInspection}</Capability>
              <Capability label="Subprocess policy">{selected.subprocessPolicy}</Capability>
              <Capability label="Native ask">
                {selected.hooks.canAskNative ? 'yes' : 'no — immediate fallback'}
              </Capability>
              <Capability label="Fail-closed">
                {selected.hooks.supportsFailClosed ? 'supported' : 'not supported'}
              </Capability>
            </dl>
            <p className="mt-3 text-xs text-fd-muted-foreground">
              See{' '}
              <a
                href={`${basePath}/docs/connectors/${selected.id}/`}
                className="text-[var(--brand-cisco-strong)] underline decoration-current/50 underline-offset-2 hover:decoration-current"
              >
                /docs/connectors/{selected.id}
              </a>{' '}
              for the full per-connector guide.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}

function Section({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-xl border border-fd-border bg-fd-card p-4">
      <h3 className="text-sm font-semibold text-fd-foreground">{title}</h3>
      {subtitle && (
        <p className="mt-1 text-xs leading-relaxed text-fd-muted-foreground">
          {subtitle}
        </p>
      )}
      <div className="mt-3">{children}</div>
    </section>
  );
}

function ConnectorOption({
  row,
  selected,
  onSelect,
  disabled,
  showWindowsSupport,
}: {
  row: ConnectorRow;
  selected: boolean;
  onSelect: () => void;
  disabled: boolean;
  showWindowsSupport: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      disabled={disabled}
      title={showWindowsSupport ? row.windowsNote : undefined}
      className={[
        'flex flex-col items-start gap-1 rounded-lg border px-3 py-2 text-left transition-colors',
        disabled ? 'cursor-not-allowed opacity-50' : '',
        selected
          ? 'border-[var(--brand-cisco)] bg-[var(--brand-cisco)]/10'
          : 'border-fd-border bg-fd-card hover:border-[var(--brand-cisco)]/40 hover:bg-fd-muted/40',
      ].join(' ')}
    >
      <div className="flex w-full items-center justify-between gap-2">
        <span className="text-sm font-medium text-fd-foreground">{row.label}</span>
        <span
          className={
            row.family === 'proxy'
              ? 'rounded-full bg-[var(--brand-cisco)]/15 px-2 py-0.5 text-[10px] font-medium text-[var(--brand-cisco-strong)]'
              : 'rounded-full bg-fd-muted px-2 py-0.5 text-[10px] font-medium text-fd-muted-foreground'
          }
        >
          {row.family}
        </span>
      </div>
      <span className="text-[11px] text-fd-muted-foreground">
        {row.hooks.canAskNative ? 'native ask' : 'non-pausing fallback'}
        {' · '}
        {row.hooks.supportsFailClosed ? 'fail-closed ok' : 'no full fail-closed guarantee'}
      </span>
      {showWindowsSupport && (
        <span className="text-[11px] text-fd-muted-foreground">
          Windows: {row.windowsSupport}
        </span>
      )}
    </button>
  );
}

function SegmentedControl<T extends string>({
  name,
  options,
  value,
  onChange,
  disabled,
}: {
  name: string;
  options: Array<{ value: T; label: string; hint?: string }>;
  value: T;
  onChange: (v: T) => void;
  disabled?: boolean;
}) {
  return (
    <div
      role="radiogroup"
      aria-label={name}
      className={[
        'inline-flex flex-wrap rounded-lg border border-fd-border bg-fd-background p-1',
        disabled ? 'opacity-50' : '',
      ].join(' ')}
    >
      {options.map((opt) => {
        const isActive = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={isActive}
            disabled={disabled}
            onClick={() => onChange(opt.value)}
            className={[
              'rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              isActive
                ? 'border border-[var(--brand-cisco)] bg-[var(--brand-cisco)]/15 text-[var(--brand-cisco-strong)]'
                : 'border border-transparent text-fd-muted-foreground hover:text-fd-foreground',
              disabled ? 'cursor-not-allowed' : '',
            ].join(' ')}
          >
            {opt.label}
            {opt.hint && (
              <span className="ml-1 text-[10px] text-fd-muted-foreground">
                {opt.hint}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

function Toggle({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <label
      className={[
        'inline-flex items-center gap-2 text-sm',
        disabled ? 'cursor-not-allowed opacity-60' : 'cursor-pointer',
      ].join(' ')}
    >
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="size-4 rounded border-fd-border text-[var(--brand-cisco)] focus:ring-[var(--brand-cisco)]"
      />
      <span className="text-fd-foreground">{label}</span>
    </label>
  );
}

function SeverityPicker({
  value,
  onChange,
  disabled,
}: {
  value: HitlSeverity;
  onChange: (v: HitlSeverity) => void;
  disabled?: boolean;
}) {
  const opts: Array<{ value: HitlSeverity; label: string }> = [
    { value: 'critical', label: 'critical' },
    { value: 'high', label: 'high' },
    { value: 'medium', label: 'medium' },
    { value: 'low', label: 'low' },
  ];
  return (
    <label
      className={[
        'inline-flex items-center gap-2 text-sm',
        disabled ? 'opacity-60' : '',
      ].join(' ')}
    >
      <span className="text-xs text-fd-muted-foreground">Min severity</span>
      <select
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value as HitlSeverity)}
        className="rounded-md border border-fd-border bg-fd-background px-2 py-1 text-xs text-fd-foreground"
      >
        {opts.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function Field({
  label,
  value,
  onChange,
  placeholder,
  inputMode,
  disabled,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  inputMode?: 'text' | 'numeric' | 'email' | 'url';
  disabled?: boolean;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-xs font-medium text-fd-muted-foreground">{label}</span>
      <input
        type="text"
        value={value}
        disabled={disabled}
        placeholder={placeholder}
        inputMode={inputMode}
        onChange={(e) => onChange(e.target.value)}
        className={[
          'rounded-md border border-fd-border bg-fd-background px-2 py-1.5 text-xs text-fd-foreground placeholder:text-fd-muted-foreground',
          'focus:border-[var(--brand-cisco)] focus:outline-none focus:ring-1 focus:ring-[var(--brand-cisco)]',
          disabled ? 'cursor-not-allowed opacity-60' : '',
        ].join(' ')}
      />
    </label>
  );
}

function Select<T extends string>({
  label,
  value,
  onChange,
  options,
  disabled,
}: {
  label: string;
  value: T;
  onChange: (v: T) => void;
  options: Array<{ value: T; label: string }>;
  disabled?: boolean;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-xs font-medium text-fd-muted-foreground">{label}</span>
      <select
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value as T)}
        className={[
          'rounded-md border border-fd-border bg-fd-background px-2 py-1.5 text-xs text-fd-foreground',
          'focus:border-[var(--brand-cisco)] focus:outline-none focus:ring-1 focus:ring-[var(--brand-cisco)]',
          disabled ? 'cursor-not-allowed opacity-60' : '',
        ].join(' ')}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function TextArea({
  label,
  value,
  onChange,
  placeholder,
  className,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  className?: string;
}) {
  return (
    <label className={['flex flex-col gap-1', className ?? ''].join(' ')}>
      <span className="text-xs font-medium text-fd-muted-foreground">{label}</span>
      <textarea
        value={value}
        placeholder={placeholder}
        spellCheck={false}
        rows={3}
        onChange={(e) => onChange(e.target.value)}
        className={[
          'rounded-md border border-fd-border bg-fd-background px-2 py-1.5 font-mono text-xs text-fd-foreground placeholder:text-fd-muted-foreground',
          'focus:border-[var(--brand-cisco)] focus:outline-none focus:ring-1 focus:ring-[var(--brand-cisco)]',
        ].join(' ')}
      />
    </label>
  );
}

function Capability({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-fd-muted-foreground">{label}</dt>
      <dd className="font-mono text-fd-foreground">{children}</dd>
    </>
  );
}
