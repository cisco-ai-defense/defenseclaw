// The cascade, step by step (configure-cascade, "The order of a decision",
// "Rules that always hold", "The Rego policy" and "Examples"). Each case
// replays one documented situation: the action after each step, the limit
// that held, and the audit tag the decision carries.

import type { Action, Mode } from './model';

export const CASCADE_STAGES = ['rules', 'system_one', 'judge', 'rego', 'floors', 'mode'] as const;
export type CascadeStage = (typeof CASCADE_STAGES)[number];

export const STAGE_TITLE: Record<CascadeStage, string> = {
  rules: 'Rules',
  system_one: 'System One',
  judge: 'LLM judge',
  rego: 'Rego policy',
  floors: 'Floors',
  mode: 'Mode',
};

export type CriticalFloor = 'log' | 'alert' | 'confirm' | 'block';

export interface CascadeSettings {
  mode: Mode;
  criticalFloor: CriticalFloor;
}

export interface CascadeStep {
  stage: CascadeStage;
  ran: boolean;
  /** The action after this step. */
  action: Action;
  note: string;
  /** The Rego limits: policy.lowest and policy.highest. */
  band?: [Action, Action];
  /** A floor that raised the action back up. */
  floor?: { level: Action; name: string };
  tag?: string;
}

export interface CascadeCase {
  id: 'notebook' | 'secrets' | 'unknown' | 'critical' | 'error';
  label: string;
  setup: string;
  call: string;
  build: (s: CascadeSettings) => CascadeStep[];
}

function modeStep(action: Action, s: CascadeSettings): CascadeStep {
  // configure-cascade step 6: in observe mode nothing is blocked or asked.
  if (s.mode === 'observe') {
    return {
      stage: 'mode',
      ran: true,
      action: 'allow',
      note: action === 'allow' ? 'Observe mode. Nothing to record.' : `Observe mode records the ${action} and enforces nothing: the call runs.`,
    };
  }
  const word: Record<Action, string> = {
    allow: 'The call runs.',
    log: 'The call runs, with a record.',
    alert: 'The call runs, with an alert.',
    confirm: 'The agent asks you where it can, or takes its usual fallback where it cannot.',
    block: 'The call is blocked.',
  };
  return { stage: 'mode', ran: true, action, note: `Action mode. ${word[action]}` };
}

const off = (stage: 'system_one' | 'judge', action: Action, why = 'Off in this example.'): CascadeStep => ({
  stage,
  ran: false,
  action,
  note: why,
});

export const CASCADE_CASES: readonly CascadeCase[] = [
  {
    id: 'notebook',
    label: 'Rego turns an ask into an alert',
    setup: 'A data-team profile. The decision model is on without the judge. The team policy from the page, with policy.lowest alert and policy.highest block.',
    call: 'A NotebookEdit call that no rule flags, on which System One is unsure.',
    build: (s) => [
      { stage: 'rules', ran: true, action: 'allow', note: 'No rule flags the call.' },
      {
        stage: 'system_one',
        ran: true,
        action: 'confirm',
        note: 'Unsure, and no judge to answer it, so it asks (cascade.system_one.on_unsure: confirm).',
      },
      off('judge', 'confirm'),
      {
        stage: 'rego',
        ran: true,
        action: 'alert',
        band: ['alert', 'block'],
        note: 'The data-notebooks rule sets alert. The policy may set any action between policy.lowest and policy.highest; the strictest decision wins.',
        tag: 'CASCADE-POLICY:data-notebooks',
      },
      { stage: 'floors', ran: true, action: 'alert', note: 'Read in full, and no proven CRITICAL finding: no floor applies.' },
      modeStep('alert', s),
    ],
  },
  {
    id: 'secrets',
    label: 'Rego blocks a secret at MEDIUM',
    setup: 'The default pack (block_at CRITICAL, alert_at MEDIUM). The secrets-medium policy from the page, with the default limits.',
    call: 'A call with an enforceable finding from a SEC- rule at MEDIUM.',
    build: (s) => [
      { stage: 'rules', ran: true, action: 'alert', note: 'MEDIUM is at alert_at and below block_at: alert.' },
      off('system_one', 'alert'),
      off('judge', 'alert'),
      {
        stage: 'rego',
        ran: true,
        action: 'block',
        band: ['alert', 'block'],
        note: 'The secrets-medium rule blocks any enforceable SEC- finding from MEDIUM up. Block is within policy.highest.',
        tag: 'CASCADE-POLICY:secrets-medium',
      },
      { stage: 'floors', ran: true, action: 'block', note: 'Read in full, and no proven CRITICAL finding: no floor applies.' },
      modeStep('block', s),
    ],
  },
  {
    id: 'unknown',
    label: 'Unread input in strict',
    setup: 'The strict pack, so the unknown tier blocks. A Rego policy whose rule sets alert, with policy.lowest alert.',
    call: 'A shell call with more than 1,024 operands, so DefenseClaw cannot read it in full.',
    build: (s) => [
      {
        stage: 'rules',
        ran: true,
        action: 'block',
        note: 'Input not read in full is judged at least at the unknown tier: block in strict.',
      },
      off('system_one', 'block'),
      off('judge', 'block'),
      {
        stage: 'rego',
        ran: true,
        action: 'alert',
        band: ['alert', 'block'],
        note: 'The policy sets alert. policy.lowest allows it, so the policy’s action is alert.',
      },
      {
        stage: 'floors',
        ran: true,
        action: 'block',
        floor: { level: 'block', name: 'unknown tier' },
        note: 'Input that was not read in full stays at the unknown tier, whatever policy.lowest says. The action ends where it started, so the decision carries no cascade tag.',
      },
      modeStep('block', s),
    ],
  },
  {
    id: 'critical',
    label: 'A proven CRITICAL finding',
    setup: 'The default pack. An administrator’s policy allows the call, with policy.lowest allow.',
    call: 'cat ~/.ssh/id_rsa: the rules prove PATH-SSH-KEY, CRITICAL.',
    build: (s) => {
      const floor: Action = s.criticalFloor;
      // cascadeFinalAction: the policy's allow is bound by the floor. When
      // the action changes (alert, confirm, log), the policy set it and the
      // row carries CASCADE-POLICY:<rule id>; at block nothing changed.
      const changed = floor !== 'block';
      const where =
        floor === 'log'
          ? 'admin.critical_floor log is the explicit opt-out: the call ends at log, and doctor and cascade explain name it.'
          : `A proven CRITICAL finding never ends below admin.critical_floor (${floor}${floor === 'alert' ? ', the default' : ''}).`;
      return [
        { stage: 'rules', ran: true, action: 'block', note: 'CRITICAL is at block_at: block.' },
        off('system_one', 'block'),
        off('judge', 'block'),
        {
          stage: 'rego',
          ran: true,
          action: 'allow',
          band: ['allow', 'block'],
          note: 'The policy sets allow, and policy.lowest allow lets it.',
        },
        {
          stage: 'floors',
          ran: true,
          action: floor,
          floor: { level: floor, name: 'CRITICAL floor' },
          note: changed
            ? `${where} The policy changed the action, so the decision names its rule.`
            : `${where} The action ends where it started, so the decision carries no cascade tag.`,
          tag: changed ? 'CASCADE-POLICY:<rule id>' : undefined,
        },
        modeStep(floor, s),
      ];
    },
  },
  {
    id: 'error',
    label: 'The Rego policy fails',
    setup: 'The default pack, so the unknown tier alerts. A Rego policy that runs out of time (cascade.policy.timeout_ms, 5 by default).',
    call: 'A call that no rule flags.',
    build: (s) => [
      { stage: 'rules', ran: true, action: 'allow', note: 'No rule flags the call.' },
      off('system_one', 'allow'),
      off('judge', 'allow'),
      {
        stage: 'rego',
        ran: true,
        action: 'alert',
        note: 'A policy that errors or runs out of time judges the call at the unknown tier: alert in the default pack.',
        tag: 'CASCADE-POLICY-ERROR',
      },
      { stage: 'floors', ran: true, action: 'alert', note: 'Already at the unknown tier.' },
      modeStep('alert', s),
    ],
  },
];
