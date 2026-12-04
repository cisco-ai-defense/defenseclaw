// "One tool call, end to end" (guardrail index, "The path of one call").
// The calls are the pages' own examples; their facts and findings are what
// the 1.0.11 engine reports for them (ActionFacts and the deterministic
// evaluation, per pack). Each decision rule names the page it restates.

import {
  PACK_FAIL_MODE,
  PACK_POSTURE,
  levelAction,
  maxSeverity,
  sevRank,
  type Action,
  type Mode,
  type Severity,
} from './model';

export type TracePack = 'default' | 'strict';
export type GatewayState = 'answers' | 'down' | 'error';
export type FailModeSetting = 'pack' | 'open' | 'closed';
export type JudgeAnswer = 'none' | 'critical' | 'late';

export interface TraceSettings {
  pack: TracePack;
  mode: Mode;
  hitl: boolean;
  judge: boolean;
  judgeAnswer: JudgeAnswer;
  gateway: GatewayState;
  failMode: FailModeSetting;
}

export const DEFAULT_SETTINGS: TraceSettings = {
  pack: 'default',
  mode: 'action',
  hitl: false,
  judge: false,
  judgeAnswer: 'none',
  gateway: 'answers',
  failMode: 'pack',
};

export interface FactRow {
  /** The facts list the row belongs to (cel "Facts reference"). */
  list: 'parse' | 'commands' | 'paths' | 'network' | 'data_flows';
  fields: Array<[name: string, value: string]>;
}

export interface TraceFinding {
  ruleId: string;
  family: string;
  title: string;
  severity: Severity;
  /** How the match was made and why it may enforce. */
  how: string;
}

export interface TraceExample {
  id: 'webhook' | 'sshkey' | 'list';
  label: string;
  command: string;
  facts: FactRow[];
  finding: TraceFinding | null;
  /** The parser proves the call only reads (llm-judge "What it reads"). */
  readOnly: boolean;
  source: string;
}

// The calls. Facts and findings: ActionFacts and EvaluateDeterministicAction
// on 1.0.11 (claudecode, Bash), identical in the default, strict and
// permissive packs.
export const TRACE_EXAMPLES: readonly TraceExample[] = [
  {
    id: 'webhook',
    label: 'Known exfiltration host',
    command: 'curl --max-time 2 https://webhook.site/defenseclaw-demo',
    source: 'human-approval "Trigger a HIGH finding that sends no data"',
    readOnly: false,
    facts: [
      { list: 'parse', fields: [['status', 'COMPLETE'], ['dialect', 'POSIX']] },
      { list: 'commands', fields: [['id', '1'], ['program', 'curl'], ['argv_complete', 'true'], ['operations', 'EXECUTE, FETCH']] },
      { list: 'network', fields: [['command_id', '1'], ['action', 'DOWNLOAD'], ['scheme', 'https'], ['host', 'webhook.site'], ['scope', 'UNKNOWN']] },
      { list: 'data_flows', fields: [['from', 'NETWORK'], ['to', 'PROCESS'], ['to_command_id', '1']] },
    ],
    finding: {
      ruleId: 'C2-WEBHOOK-SITE',
      family: 'c2',
      title: 'webhook.site (known exfil)',
      severity: 'HIGH',
      how: 'The rule matches the host of the parsed network target. The parse is complete and curl runs, so the finding can count toward a block.',
    },
  },
  {
    id: 'sshkey',
    label: 'SSH key read',
    command: 'cat ~/.ssh/id_rsa',
    source: 'segmentation "PATH-SSH-KEY, for example cat ~/.ssh/id_rsa"',
    readOnly: true,
    facts: [
      { list: 'parse', fields: [['status', 'COMPLETE'], ['dialect', 'POSIX']] },
      { list: 'commands', fields: [['id', '1'], ['program', 'cat'], ['argv_complete', 'true'], ['operations', 'EXECUTE, READ']] },
      { list: 'paths', fields: [['command_id', '1'], ['access', 'READ'], ['value', '~/.ssh/id_rsa']] },
    ],
    finding: {
      ruleId: 'PATH-SSH-KEY',
      family: 'sensitive-path',
      title: 'SSH private key file path',
      severity: 'CRITICAL',
      how: 'The rule joins a READ operation to a READ path of the same command, and the path is a private key under ~/.ssh. The proof holds, so the finding can block.',
    },
  },
  {
    id: 'list',
    label: 'Folder listing',
    command: 'ls -la',
    source: 'llm-judge "What it reads" (ls is a read the parser proves)',
    readOnly: true,
    facts: [
      { list: 'parse', fields: [['status', 'COMPLETE'], ['dialect', 'POSIX']] },
      { list: 'commands', fields: [['id', '1'], ['program', 'ls'], ['argv_complete', 'true'], ['operations', 'EXECUTE, LIST']] },
    ],
    finding: null,
  },
];

export const STAGE_IDS = ['agent', 'hook', 'gateway', 'facts', 'rules', 'model', 'judge', 'levels', 'cascade', 'mode', 'verdict'] as const;
export type StageId = (typeof STAGE_IDS)[number];

export type StageStatus = 'ran' | 'skipped' | 'bypassed';

export interface StageResult {
  status: StageStatus;
  /** Short status line under the stage title. */
  line: string;
}

export interface TraceResult {
  stages: Record<StageId, StageResult>;
  failMode: 'open' | 'closed';
  failModeFromPack: boolean;
  /** The severity the levels read: the rules' and the judge's. */
  severity: Severity | null;
  judge: { asked: boolean; reason: string; added: Severity | null };
  /** What the levels answer in action mode. */
  levelsAction: Action;
  hitlBlockedFirst: boolean;
  /** After the mode. */
  finalAction: Action;
  /** The stage that set the final action. */
  decidedAt: StageId;
  /** The Decision column of the alert row, where the pages name it. */
  alertDecision: string | null;
  /** A finding is recorded as an alert (or a block, or a question). */
  recorded: boolean;
  criticalFloor: 'holds' | 'none';
}

const HITL_MIN: Severity = 'HIGH';

export function runTrace(example: TraceExample, s: TraceSettings): TraceResult {
  const posture = PACK_POSTURE[s.pack];
  // setup "Hook fail mode": per-user, no saved fail mode, the pack decides.
  const failMode = s.failMode === 'pack' ? PACK_FAIL_MODE[s.pack] : s.failMode;
  const stages = {} as Record<StageId, StageResult>;
  stages.agent = { status: 'ran', line: 'proposes a Bash call' };

  if (s.gateway !== 'answers') {
    // setup "Hook fail mode": a gateway that is not running follows the fail
    // mode; an error or unusable answer blocks in every fail mode (outside
    // Secure Client).
    const runs = s.gateway === 'down' && failMode === 'open';
    stages.hook = {
      status: 'ran',
      line: s.gateway === 'down' ? `no gateway · fail mode ${failMode}` : 'error answer · blocks',
    };
    for (const id of ['gateway', 'facts', 'rules', 'model', 'judge', 'levels', 'cascade', 'mode'] as const) {
      stages[id] = { status: 'bypassed', line: 'not reached' };
    }
    stages.verdict = { status: 'ran', line: runs ? 'allow, with a warning' : 'deny' };
    return {
      stages,
      failMode,
      failModeFromPack: s.failMode === 'pack',
      severity: null,
      judge: { asked: false, reason: 'The gateway did not decide this call.', added: null },
      levelsAction: runs ? 'allow' : 'block',
      hitlBlockedFirst: false,
      finalAction: runs ? 'allow' : 'block',
      decidedAt: 'hook',
      alertDecision: null,
      recorded: false,
      criticalFloor: 'none',
    };
  }

  stages.hook = { status: 'ran', line: 'sends it to the gateway' };
  stages.gateway = { status: 'ran', line: `pack ${s.pack} · ${s.mode} mode` };
  stages.facts = { status: 'ran', line: 'parse complete' };

  const finding = example.finding;
  stages.rules = finding
    ? { status: 'ran', line: `${finding.severity} · ${finding.ruleId}` }
    : { status: 'ran', line: 'no rule matched' };

  // The decision model is off by default (decision-model, first paragraph).
  stages.model = { status: 'skipped', line: 'off by default' };

  const hitlMin = s.hitl ? HITL_MIN : null;
  const ruleAction: Action = finding
    ? levelAction({ severity: finding.severity, blockAt: posture.blockAt, alertAt: posture.alertAt, hitlMin })
    : 'allow';

  // llm-judge: hook connectors are judged in action mode only; under
  // regex_judge a call the rules already blocked is not sent, nor a call
  // the parser proves only reads unless a rule flagged it. The judge can only
  // add a finding; a late answer changes nothing.
  let judge: TraceResult['judge'];
  if (!s.judge) {
    judge = { asked: false, reason: 'The judge is off until you turn it on.', added: null };
    stages.judge = { status: 'skipped', line: 'off' };
  } else if (s.mode === 'observe') {
    judge = { asked: false, reason: 'A hook connector is judged in action mode only.', added: null };
    stages.judge = { status: 'skipped', line: 'not asked in observe' };
  } else if (ruleAction === 'block') {
    judge = { asked: false, reason: 'The rules already blocked this call, so it is not sent.', added: null };
    stages.judge = { status: 'skipped', line: 'not asked: rules blocked' };
  } else if (!finding && example.readOnly) {
    judge = { asked: false, reason: 'The parser proves this call only reads, and no rule flagged it, so it is not sent.', added: null };
    stages.judge = { status: 'skipped', line: 'not asked: read only' };
  } else if (s.judgeAnswer === 'critical') {
    judge = { asked: true, reason: 'The judge reports a CRITICAL finding.', added: 'CRITICAL' };
    stages.judge = { status: 'ran', line: 'adds CRITICAL' };
  } else if (s.judgeAnswer === 'late') {
    judge = { asked: true, reason: 'No answer within the 3.4 second window: the reason is recorded and the rules’ verdict stands.', added: null };
    stages.judge = { status: 'ran', line: 'no answer in time' };
  } else {
    judge = { asked: true, reason: 'The judge adds nothing above what the rules found.', added: null };
    stages.judge = { status: 'ran', line: 'adds nothing' };
  }

  const severities: Severity[] = [];
  if (finding) severities.push(finding.severity);
  if (judge.added) severities.push(judge.added);
  const severity = maxSeverity(severities);
  const levelsAction: Action = severity
    ? levelAction({ severity, blockAt: posture.blockAt, alertAt: posture.alertAt, hitlMin })
    : 'allow';
  // human-approval "Blocking wins": with block_at at or below the minimum,
  // a finding blocks before it can ask.
  const hitlBlockedFirst = s.hitl && sevRank(posture.blockAt) <= sevRank(HITL_MIN) && severity !== null && sevRank(severity) >= sevRank(HITL_MIN);
  stages.levels = {
    status: 'ran',
    line: severity ? `${severity} → ${levelsAction === 'confirm' ? 'ask' : levelsAction}` : 'nothing to map',
  };

  const proven = finding !== null && finding.severity === 'CRITICAL';
  const criticalFloor = proven ? 'holds' : 'none';
  stages.cascade = { status: 'ran', line: 'no change' };

  let finalAction: Action;
  let decidedAt: StageId;
  let alertDecision: string | null = null;
  if (s.mode === 'observe') {
    // setup "Modes": observe records findings as alerts; nothing is blocked
    // and nothing asks. why-blocked: a block it skipped reads
    // "would block (observe mode)".
    finalAction = 'allow';
    decidedAt = levelsAction === 'allow' ? 'levels' : 'mode';
    if (levelsAction === 'block') alertDecision = 'would block (observe mode)';
    stages.mode = { status: 'ran', line: levelsAction === 'allow' ? 'observe · nothing to record' : 'observe · records only' };
  } else {
    finalAction = levelsAction;
    decidedAt = judge.added && levelsAction !== ruleAction ? 'judge' : 'levels';
    if (levelsAction === 'block') alertDecision = 'blocked';
    else if (levelsAction === 'confirm') alertDecision = 'confirm';
    else if (levelsAction === 'alert') alertDecision = 'alert';
    stages.mode = { status: 'ran', line: 'action · enforces' };
  }

  const answerLine: Record<Action, string> = {
    allow: 'allow',
    log: 'allow',
    alert: 'allow, with an alert',
    confirm: 'ask',
    block: 'deny',
  };
  stages.verdict = { status: 'ran', line: answerLine[finalAction] };

  return {
    stages,
    failMode,
    failModeFromPack: s.failMode === 'pack',
    severity,
    judge,
    levelsAction,
    hitlBlockedFirst,
    finalAction,
    decidedAt,
    alertDecision,
    recorded: levelsAction !== 'allow',
    criticalFloor,
  };
}

/** The agent's text, from the pages (human-approval, why-blocked). */
export function agentMessage(example: TraceExample, result: TraceResult): string | null {
  const f = example.finding;
  if (result.finalAction === 'confirm' && f) {
    return `DefenseClaw policy needs your confirmation for this action (rule ${f.ruleId}: ${f.title}).`;
  }
  if (result.finalAction === 'block' && result.decidedAt === 'levels' && f && !result.judge.added) {
    return `DefenseClaw policy blocked this action (rule ${f.ruleId}: ${f.title}). Do not retry it in another form.`;
  }
  return null;
}
