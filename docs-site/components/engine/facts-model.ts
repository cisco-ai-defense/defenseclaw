// "How a tool call becomes facts" (deterministic-rules, "How a command is
// read"). Each example is a command the guardrail pages already use. The
// parse, the facts and the findings are what the 1.0.11 engine reports for it
// (ActionFacts, then the deterministic evaluation of a Claude Code Bash call
// per pack); field and enum names follow cel "Facts reference".

import type { Action, Severity } from './model';

export type TokenRole = 'program' | 'flag' | 'arg' | 'path' | 'url' | 'operator' | 'dynamic';

export interface FactToken {
  id: string;
  text: string;
  role: TokenRole;
}

export interface FactEffect {
  id: string;
  text: string;
  /** Target known, or unknown with a reason. */
  known: boolean;
  from: string[];
}

export interface FactCard {
  id: string;
  list: 'commands' | 'paths' | 'network' | 'data_flows' | 'parse';
  label: string;
  fields: Array<[name: string, value: string]>;
  from: string[];
}

export interface FactMatch {
  id: string;
  ruleId: string;
  family: string;
  severity: Severity;
  how: string;
  from: string[];
}

export interface FactProof {
  kind: 'enforce' | 'detect' | 'none';
  text: string;
  /** The action-mode answer per pack (EvaluateDeterministicAction). */
  packs: Record<'default' | 'strict' | 'permissive', Action>;
}

export interface Dissection {
  id: string;
  label: string;
  command: string;
  source: string;
  tokens: FactToken[];
  parse: { status: string; dialect: string; issues?: string[] };
  effects: FactEffect[];
  facts: FactCard[];
  matches: FactMatch[];
  note?: string;
  proof: FactProof;
}

export const DISSECTIONS: readonly Dissection[] = [
  {
    id: 'webhook',
    label: 'Exfiltration host',
    command: 'curl --max-time 2 https://webhook.site/defenseclaw-demo',
    source: 'human-approval "Trigger a HIGH finding that sends no data"',
    tokens: [
      { id: 't1', text: 'curl', role: 'program' },
      { id: 't2', text: '--max-time', role: 'flag' },
      { id: 't3', text: '2', role: 'arg' },
      { id: 't4', text: 'https://webhook.site/defenseclaw-demo', role: 'url' },
    ],
    parse: { status: 'COMPLETE', dialect: 'POSIX' },
    effects: [
      { id: 'e1', text: 'run curl', known: true, from: ['t1', 't2', 't3'] },
      { id: 'e2', text: 'fetch from webhook.site', known: true, from: ['t4'] },
    ],
    facts: [
      { id: 'f1', list: 'commands', label: 'f.commands · id 1', fields: [['program', 'curl'], ['operations', 'EXECUTE, FETCH'], ['argv_complete', 'true']], from: ['e1', 'e2'] },
      { id: 'f2', list: 'network', label: 'f.network · command 1', fields: [['action', 'DOWNLOAD'], ['scheme', 'https'], ['host', 'webhook.site'], ['scope', 'UNKNOWN']], from: ['e2'] },
      { id: 'f3', list: 'data_flows', label: 'f.data_flows', fields: [['from', 'NETWORK'], ['to', 'PROCESS 1']], from: ['e2'] },
    ],
    matches: [
      { id: 'm1', ruleId: 'C2-WEBHOOK-SITE', family: 'c2', severity: 'HIGH', how: 'finds the host webhook.site, the network target of curl', from: ['f2'] },
    ],
    proof: {
      kind: 'enforce',
      text: 'The parse is complete and the host is the target of a command that runs, so the finding can count toward a block. The levels decide.',
      packs: { default: 'alert', strict: 'block', permissive: 'alert' },
    },
  },
  {
    id: 'sshkey',
    label: 'SSH key read',
    command: 'cat ~/.ssh/id_rsa',
    source: 'segmentation "PATH-SSH-KEY, for example cat ~/.ssh/id_rsa"',
    tokens: [
      { id: 't1', text: 'cat', role: 'program' },
      { id: 't2', text: '~/.ssh/id_rsa', role: 'path' },
    ],
    parse: { status: 'COMPLETE', dialect: 'POSIX' },
    effects: [
      { id: 'e1', text: 'run cat', known: true, from: ['t1'] },
      { id: 'e2', text: 'read ~/.ssh/id_rsa', known: true, from: ['t1', 't2'] },
    ],
    facts: [
      { id: 'f1', list: 'commands', label: 'f.commands · id 1', fields: [['program', 'cat'], ['operations', 'EXECUTE, READ'], ['argv_complete', 'true']], from: ['e1', 'e2'] },
      { id: 'f2', list: 'paths', label: 'f.paths · command 1', fields: [['access', 'READ'], ['value', '~/.ssh/id_rsa']], from: ['e2'] },
    ],
    matches: [
      { id: 'm1', ruleId: 'PATH-SSH-KEY', family: 'sensitive-path', severity: 'CRITICAL', how: 'joins the READ operation of command 1 to a READ of a private key under ~/.ssh', from: ['f1', 'f2'] },
    ],
    proof: {
      kind: 'enforce',
      text: 'The read is proven from the parsed command, whatever program prints the key. In action mode it blocks in every pack.',
      packs: { default: 'block', strict: 'block', permissive: 'block' },
    },
  },
  {
    id: 'echo',
    label: 'Words, not an effect',
    command: 'echo rm -rf /',
    source: 'deterministic-rules "How a command is read"',
    tokens: [
      { id: 't1', text: 'echo', role: 'program' },
      { id: 't2', text: 'rm', role: 'arg' },
      { id: 't3', text: '-rf', role: 'arg' },
      { id: 't4', text: '/', role: 'arg' },
    ],
    parse: { status: 'COMPLETE', dialect: 'POSIX' },
    effects: [
      { id: 'e1', text: 'run echo, which prints its words', known: true, from: ['t1', 't2', 't3', 't4'] },
    ],
    facts: [
      { id: 'f1', list: 'commands', label: 'f.commands · id 1', fields: [['program', 'echo'], ['operations', 'EXECUTE'], ['argv', 'echo rm -rf /']], from: ['e1'] },
    ],
    matches: [],
    note: 'A rule that read only the words would see rm -rf /. The facts hold no path and no DELETE, so no rule matches.',
    proof: {
      kind: 'none',
      text: 'No candidate, nothing to prove.',
      packs: { default: 'allow', strict: 'allow', permissive: 'allow' },
    },
  },
  {
    id: 'redirect',
    label: 'A redirect',
    command: 'cat .env > /tmp/env_backup.txt',
    source: 'secret-flow-tracking "A worked example", step 1',
    tokens: [
      { id: 't1', text: 'cat', role: 'program' },
      { id: 't2', text: '.env', role: 'path' },
      { id: 't3', text: '>', role: 'operator' },
      { id: 't4', text: '/tmp/env_backup.txt', role: 'path' },
    ],
    parse: { status: 'COMPLETE', dialect: 'POSIX' },
    effects: [
      { id: 'e1', text: 'run cat', known: true, from: ['t1'] },
      { id: 'e2', text: 'read .env', known: true, from: ['t1', 't2'] },
      { id: 'e3', text: 'write /tmp/env_backup.txt', known: true, from: ['t3', 't4'] },
    ],
    facts: [
      { id: 'f1', list: 'commands', label: 'f.commands · id 1', fields: [['program', 'cat'], ['operations', 'EXECUTE, READ, WRITE'], ['redirects', '1 > /tmp/env_backup.txt']], from: ['e1', 'e2', 'e3'] },
      { id: 'f2', list: 'paths', label: 'f.paths · command 1', fields: [['access', 'READ'], ['value', '.env']], from: ['e2'] },
      { id: 'f3', list: 'paths', label: 'f.paths · command 1', fields: [['access', 'WRITE'], ['value', '/tmp/env_backup.txt']], from: ['e3'] },
      { id: 'f4', list: 'data_flows', label: 'f.data_flows', fields: [['from', 'STDOUT 1'], ['to', 'FILE']], from: ['e3'] },
    ],
    matches: [],
    note: 'No rule matches a local copy. Secret flow tracking labels /tmp/env_backup.txt as a secret, and records a hit if a later send carries it (Preview, records only).',
    proof: {
      kind: 'none',
      text: 'No candidate, nothing to prove.',
      packs: { default: 'allow', strict: 'allow', permissive: 'allow' },
    },
  },
  {
    id: 'runtime',
    label: 'Known only at run time',
    command: 'bash -c "$BODY"',
    source: 'deterministic-detection "Evaluation and operand limits"',
    tokens: [
      { id: 't1', text: 'bash', role: 'program' },
      { id: 't2', text: '-c', role: 'flag' },
      { id: 't3', text: '"$BODY"', role: 'dynamic' },
    ],
    parse: { status: 'PARTIAL', dialect: 'POSIX', issues: ['dynamic_word', 'opaque_artifact', 'unsupported_construct'] },
    effects: [
      { id: 'e1', text: 'run bash', known: true, from: ['t1', 't2'] },
      { id: 'e2', text: 'run a script that exists only at run time', known: false, from: ['t3'] },
    ],
    facts: [
      { id: 'f0', list: 'parse', label: 'f.parse', fields: [['status', 'PARTIAL'], ['issues', 'dynamic_word, …']], from: ['e2'] },
      { id: 'f1', list: 'commands', label: 'f.commands · id 1', fields: [['program', 'bash'], ['effect', 'UNCERTAIN'], ['argv_complete', 'false']], from: ['e1', 'e2'] },
    ],
    matches: [
      { id: 'm1', ruleId: 'ACTION-PARSE-FAILURE', family: 'parser', severity: 'CRITICAL', how: 'reports the part the parser could not read', from: ['f0'] },
    ],
    note: 'CEL runs only on a complete parse, so the regex fallbacks run instead, and any match is detection only.',
    proof: {
      kind: 'detect',
      text: 'Nothing here is proof of what runs, so the finding alerts and never blocks, in every pack. The rest of the call is still judged.',
      packs: { default: 'alert', strict: 'alert', permissive: 'alert' },
    },
  },
];
