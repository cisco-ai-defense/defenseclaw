// Shared vocabulary of the engine figures. Every rule here restates a sentence
// of a guardrail page; the page and section are named next to it. Change the
// page and this file together.

export const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type Severity = (typeof SEVERITIES)[number];

// configure-cascade "The Rego policy": allow, log, alert, confirm, block.
export const ACTIONS = ['allow', 'log', 'alert', 'confirm', 'block'] as const;
export type Action = (typeof ACTIONS)[number];

export type Pack = 'default' | 'strict' | 'permissive';
export type Mode = 'observe' | 'action';

export const sevRank = (severity: Severity): number => SEVERITIES.indexOf(severity);
export const actionRank = (action: Action): number => ACTIONS.indexOf(action);

export function strongerAction(a: Action, b: Action): Action {
  return actionRank(a) >= actionRank(b) ? a : b;
}

export function maxSeverity(list: readonly Severity[]): Severity | null {
  let best: Severity | null = null;
  for (const severity of list) {
    if (best === null || sevRank(severity) > sevRank(best)) best = severity;
  }
  return best;
}

// thresholds "Rule-pack default (posture)".
export const PACK_POSTURE: Record<Pack, { blockAt: Severity; alertAt: Severity }> = {
  default: { blockAt: 'CRITICAL', alertAt: 'MEDIUM' },
  strict: { blockAt: 'MEDIUM', alertAt: 'LOW' },
  permissive: { blockAt: 'CRITICAL', alertAt: 'HIGH' },
};

// setup "Hook fail mode": per-user installs with no saved fail mode take the
// pack's: default and permissive are open, strict is closed.
export const PACK_FAIL_MODE: Record<Pack, 'open' | 'closed'> = {
  default: 'open',
  strict: 'closed',
  permissive: 'open',
};

// thresholds "What the two levels do": anything that blocks also alerts; an
// alert_at above block_at alerts from the block level instead.
export function effectiveAlertAt(blockAt: Severity, alertAt: Severity): Severity {
  return sevRank(alertAt) > sevRank(blockAt) ? blockAt : alertAt;
}

export interface LevelInput {
  severity: Severity;
  blockAt: Severity;
  alertAt: Severity;
  /** guardrail.hilt.min_severity when human approval is on, else null. */
  hitlMin: Severity | null;
  /** An alert-only rule, or a match that is detection only. */
  alertOnly?: boolean;
}

// The action mode answer for one finding (thresholds, human-approval "When it
// asks"): at or above block_at blocks; with approval on, at or above the
// minimum but below block_at asks; at or above alert_at alerts; else allow.
// An alert-only rule never asks and never blocks: it raises at most alert.
export function levelAction(input: LevelInput): Action {
  const rank = sevRank(input.severity);
  const alertAt = effectiveAlertAt(input.blockAt, input.alertAt);
  let action: Action = 'allow';
  if (rank >= sevRank(input.blockAt)) action = 'block';
  else if (input.hitlMin !== null && rank >= sevRank(input.hitlMin)) action = 'confirm';
  else if (rank >= sevRank(alertAt)) action = 'alert';
  if (input.alertOnly && (action === 'block' || action === 'confirm')) action = 'alert';
  return action;
}

// setup "Modes", thresholds: observe mode records findings at the alert
// level or above as alerts and enforces none; nothing is blocked or asked.
export function observeAction(actionModeAnswer: Action): Action {
  return actionModeAnswer === 'allow' || actionModeAnswer === 'log' ? actionModeAnswer : 'alert';
}

export const ACTION_WORD: Record<Action, string> = {
  allow: 'Allow',
  log: 'Log',
  alert: 'Alert',
  confirm: 'Ask',
  block: 'Block',
};

export const SEVERITY_WORD: Record<Severity, string> = {
  LOW: 'Low',
  MEDIUM: 'Medium',
  HIGH: 'High',
  CRITICAL: 'Critical',
};
