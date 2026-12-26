// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
)

// HookAuditEnvelopeSchema identifies the audit-envelope shape. Bumped
// only when the wire-format breaks compatibility; sinks check this
// before parsing.
const HookAuditEnvelopeSchema = "defenseclaw.hook.v1"

// HookAuditEnvelope is the structured JSON shape emitted from the
// unified hook collector for every accepted hook invocation. Sinks
// can rely on the field names being stable across releases inside a
// single Schema value; new fields are added as omitempty so older
// consumers ignore them.
//
// Why a typed shape instead of free-form details strings?
//
//   - The legacy "action=… raw_action=… severity=…" line was a Go
//     fmt.Sprintf — every new field meant grepping every call site,
//     and operators ran `jq`-flavoured regexes on a non-JSON value.
//   - codeguard-0-logging requires structured fields with explicit
//     redaction filters; this envelope is the structured form.
//   - The unified hook collector routes codex + claudecode through
//     the same handleAgentHook code path. Without a typed envelope
//     every connector-specific dispatch would re-invent the details
//     string and silently drift.
//
// Audit rows now carry this envelope directly on audit.Event.Structured
// and persist it as audit_events.structured_json. The legacy `details`
// column still carries BOTH the JSON envelope (under the literal key
// `details_json=`) AND the historical "action=… raw_action=…
// severity=…" tail, so operators with existing grep recipes are not
// regressed while new tooling can read structured_json. See
// logConnectorHookAuditEnvelope in hook_telemetry.go.
//
// All string fields are run through stripLogInjectionRunes before
// serialization — CR/LF/ANSI escape sequences are stripped so a
// hostile prompt can't fake new audit rows by embedding "\n" in a
// reason. Required by codeguard-0-logging.
type HookAuditEnvelope struct {
	Schema      string            `json:"schema"`
	Timestamp   string            `json:"timestamp"`
	Connector   string            `json:"connector"`
	Event       string            `json:"event"`
	Result      string            `json:"result"`
	Action      string            `json:"action,omitempty"`
	RawAction   string            `json:"raw_action,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	Mode        string            `json:"mode,omitempty"`
	Reason      string            `json:"reason,omitempty"`
	WouldBlock  bool              `json:"would_block"`
	ElapsedMs   int64             `json:"elapsed_ms,omitempty"`
	BodyBytes   int64             `json:"body_bytes,omitempty"`
	RawOrigin   string            `json:"raw_origin,omitempty"`
	RawEventIDs []string          `json:"raw_event_ids,omitempty"`
	SteeringIDs []string          `json:"steering_ids,omitempty"`
	RawPayload  string            `json:"raw_payload,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`

	// EvaluationID + RuleIDs are the unified-pipeline correlation
	// keys this hook emission was attributed to. The hook
	// evaluator stamps them on agentHookResponse via
	// emitHookRuleFindings; finalizeAgentHookAnswer copies them onto the
	// envelope so audit sinks see the same join key SIEM
	// dashboards pivot on (matches ScanPayload.evaluation_id /
	// ScanFindingPayload.evaluation_id / VerdictPayload.
	// evaluation_id). Both are omitempty: hooks that fire on a
	// clean evaluation (no rules matched) carry neither.
	EvaluationID string   `json:"evaluation_id,omitempty"`
	RuleIDs      []string `json:"rule_ids,omitempty"`
	RuleNames    []string `json:"rule_names,omitempty"`

	// Multi-connector identity fields. logConnectorHookAuditEnvelope
	// mirrors these onto the audit.Event columns of the same name
	// (SQLite migration 16) AND they ride inside this structured JSON
	// (audit_events.structured_json + the gateway structured-log
	// envelope), so all three sinks carry the same values — the DN2
	// parity contract. Connector is the existing field above.
	//   - StepIdx: 1-indexed per-turn counter within a session.
	//   - Enforced: true when the decision was an enforced block.
	//   - RulePackDir: effective rule-pack dir the verdict used. It is a
	//     filesystem path, so it travels in its own path-class field (the
	//     audit column and the v8 record body), never inside the free-form
	//     envelope text: a home directory with an SSSD fully qualified name
	//     holds the user principal, and a redaction profile can only hash or
	//     remove a path it can see as a path (GAP-0131).
	StepIdx     int    `json:"step_idx,omitempty"`
	Enforced    bool   `json:"enforced,omitempty"`
	RulePackDir string `json:"-"`
	// WorkspaceHostPaths are the folders a Claude Cowork session connected
	// (hookexec.CoworkContext). Like RulePackDir they are filesystem paths,
	// so they travel in their own path-class field, never in the envelope
	// text.
	WorkspaceHostPaths []string `json:"-"`
	// SecureClientRulePackDir is RulePackDir inside the envelope text, where
	// the Secure Client profile keeps it as on main (issue #1092).
	SecureClientRulePackDir string `json:"rule_pack_dir,omitempty"`

	// Agent lifecycle correlation is copied from the same phase snapshot used
	// by native lifecycle/tool/hook-decision events. These additive fields let
	// the durable audit row identify the transition that produced the decision.
	AgentPhase         string `json:"agent_phase,omitempty"`
	AgentPreviousPhase string `json:"agent_previous_phase,omitempty"`
	AgentSequence      int64  `json:"agent_sequence,omitempty"`
	AgentLifecycleID   string `json:"agent_lifecycle_id,omitempty"`
	AgentExecutionID   string `json:"agent_execution_id,omitempty"`
	AgentOperationID   string `json:"agent_operation_id,omitempty"`

	// Caller identity, under the keys the hook_decision rows use, so an
	// administrator who filters the audit by user also finds the connector
	// hook rows (accepted and rejected) of that user's calls. See
	// auditCallerIdentity; logConnectorHookAuditEnvelope fills them from the
	// request context when the caller leaves them empty.
	UserID     string `json:"user.id,omitempty"`
	UserIDKind string `json:"defenseclaw.user.id_kind,omitempty"`
	UserName   string `json:"defenseclaw.user.name,omitempty"`
	// Resolved policy identity matches the hook_decision generated record.
	ProfileName         string `json:"defenseclaw.guardrail.profile.name,omitempty"`
	ProfileDigest       string `json:"defenseclaw.guardrail.profile.digest,omitempty"`
	ProfileMatch        string `json:"defenseclaw.guardrail.profile.match,omitempty"`
	ProfileMatchedGroup string `json:"defenseclaw.guardrail.profile.matched_group,omitempty"`
	PolicyID            string `json:"defenseclaw.policy.id,omitempty"`
	PolicyDigest        string `json:"defenseclaw.policy.effective.digest,omitempty"`
	PolicyGeneration    int64  `json:"defenseclaw.policy.generation,omitempty"`

	// AuditActionOverride steers the audit row action (not the envelope
	// JSON): the Secure Client synthetic Codex notify path writes its row
	// under ActionConnectorHookSynthetic (issue #1092).
	AuditActionOverride string `json:"-"`

	occurrenceID string
	// configGeneration and configHash, when set, are the configuration
	// the audit row names in place of the current one (a journaled call,
	// pendingHookProvenance).
	configGeneration uint64
	configHash       string
}

// renderHookAuditEnvelope serializes the envelope as a compact JSON
// document with the schema/timestamp filled in. Returns an empty
// string only when the envelope is completely empty (defensive
// fallback for the malformed path — sinks treat empty details as a
// no-op).
//
// All string fields are sanitized in place before encoding; the
// caller receives a JSON value that has no CR/LF/control runes in
// any field. Map values flow through the same sanitizer. Booleans
// and integers are not touched.
func sanitizeHookAuditEnvelope(env HookAuditEnvelope) HookAuditEnvelope {
	if env.Schema == "" {
		env.Schema = HookAuditEnvelopeSchema
	}
	if env.Timestamp == "" {
		env.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	env.Connector = stripLogInjectionRunes(env.Connector)
	env.Event = stripLogInjectionRunes(env.Event)
	env.Result = stripLogInjectionRunes(env.Result)
	env.Action = stripLogInjectionRunes(env.Action)
	env.RawAction = stripLogInjectionRunes(env.RawAction)
	env.Severity = stripLogInjectionRunes(env.Severity)
	env.Mode = stripLogInjectionRunes(env.Mode)
	// Preserve source content for the immutable v8 runtime. Only structural
	// log-injection controls are removed here; each destination applies its own
	// configured redaction profile after routing.
	env.Reason = sanitizeEnvelopeFreeForm(env.Reason)
	env.SecureClientRulePackDir = stripLogInjectionRunes(env.SecureClientRulePackDir)
	if phase, ok := gatewaylog.NormalizeAgentPhase(env.AgentPhase); ok {
		env.AgentPhase = phase
	} else {
		env.AgentPhase = stripLogInjectionRunes(env.AgentPhase)
	}
	if previous, ok := gatewaylog.NormalizeAgentPhase(env.AgentPreviousPhase); ok {
		env.AgentPreviousPhase = previous
	} else {
		env.AgentPreviousPhase = ""
	}
	env.AgentLifecycleID = stripLogInjectionRunes(env.AgentLifecycleID)
	env.AgentExecutionID = stripLogInjectionRunes(env.AgentExecutionID)
	env.AgentOperationID = stripLogInjectionRunes(env.AgentOperationID)
	env.RawOrigin = stripLogInjectionRunes(env.RawOrigin)
	env.UserID = stripLogInjectionRunes(env.UserID)
	env.UserIDKind = stripLogInjectionRunes(env.UserIDKind)
	env.UserName = stripLogInjectionRunes(env.UserName)
	env.ProfileName = stripLogInjectionRunes(env.ProfileName)
	env.ProfileDigest = stripLogInjectionRunes(env.ProfileDigest)
	env.ProfileMatch = stripLogInjectionRunes(env.ProfileMatch)
	env.ProfileMatchedGroup = stripLogInjectionRunes(env.ProfileMatchedGroup)
	env.PolicyID = stripLogInjectionRunes(env.PolicyID)
	env.PolicyDigest = stripLogInjectionRunes(env.PolicyDigest)
	for i, id := range env.RawEventIDs {
		if clean := stripLogInjectionRunes(id); clean != id {
			env.RawEventIDs[i] = clean
		}
	}
	for i, id := range env.SteeringIDs {
		if clean := stripLogInjectionRunes(id); clean != id {
			env.SteeringIDs[i] = clean
		}
	}
	env.RawPayload = sanitizeEnvelopeFreeForm(env.RawPayload)
	if env.Extra != nil {
		needsCopy := false
		for k, v := range env.Extra {
			ck := stripLogInjectionRunes(k)
			if ck == "" || ck != k || sanitizeEnvelopeFreeForm(v) != v {
				needsCopy = true
				break
			}
		}
		if needsCopy {
			clean := make(map[string]string, len(env.Extra))
			for k, v := range env.Extra {
				cleanKey := stripLogInjectionRunes(k)
				if cleanKey == "" {
					continue
				}
				clean[cleanKey] = sanitizeEnvelopeFreeForm(v)
			}
			env.Extra = clean
		}
	}
	return env
}

func marshalSanitizedHookAuditEnvelope(env HookAuditEnvelope) string {
	b, err := json.Marshal(env)
	if err != nil {
		// JSON marshaling of a string/bool/int map cannot fail in
		// practice; emit a quoted fallback rather than panicking so
		// the audit row still lands.
		return fmt.Sprintf(`{"schema":%q,"connector":%q,"event":%q,"result":"encode_error"}`,
			HookAuditEnvelopeSchema, env.Connector, env.Event)
	}
	return string(b)
}

func stringSliceToAny(values []string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

// hookAuditEnvelopeStructuredMap builds the exact map[string]any shape
// equivalent to json.Unmarshal of a marshaled sanitized HookAuditEnvelope,
// avoiding a redundant JSON parse on every hook call.
func hookAuditEnvelopeStructuredMap(env HookAuditEnvelope) map[string]any {
	m := make(map[string]any, 20)
	m["schema"] = env.Schema
	m["timestamp"] = env.Timestamp
	m["connector"] = env.Connector
	m["event"] = env.Event
	m["result"] = env.Result
	if env.Action != "" {
		m["action"] = env.Action
	}
	if env.RawAction != "" {
		m["raw_action"] = env.RawAction
	}
	if env.Severity != "" {
		m["severity"] = env.Severity
	}
	if env.Mode != "" {
		m["mode"] = env.Mode
	}
	if env.Reason != "" {
		m["reason"] = env.Reason
	}
	m["would_block"] = env.WouldBlock
	if env.ElapsedMs != 0 {
		m["elapsed_ms"] = float64(env.ElapsedMs)
	}
	if env.BodyBytes != 0 {
		m["body_bytes"] = float64(env.BodyBytes)
	}
	if env.RawOrigin != "" {
		m["raw_origin"] = env.RawOrigin
	}
	if len(env.RawEventIDs) > 0 {
		m["raw_event_ids"] = stringSliceToAny(env.RawEventIDs)
	}
	if len(env.SteeringIDs) > 0 {
		m["steering_ids"] = stringSliceToAny(env.SteeringIDs)
	}
	if env.RawPayload != "" {
		m["raw_payload"] = env.RawPayload
	}
	if len(env.Extra) > 0 {
		extra := make(map[string]any, len(env.Extra))
		for k, v := range env.Extra {
			extra[k] = v
		}
		m["extra"] = extra
	}
	if env.EvaluationID != "" {
		m["evaluation_id"] = env.EvaluationID
	}
	if len(env.RuleIDs) > 0 {
		m["rule_ids"] = stringSliceToAny(env.RuleIDs)
	}
	if len(env.RuleNames) > 0 {
		m["rule_names"] = stringSliceToAny(env.RuleNames)
	}
	if env.StepIdx != 0 {
		m["step_idx"] = float64(env.StepIdx)
	}
	if env.Enforced {
		m["enforced"] = true
	}
	if env.SecureClientRulePackDir != "" {
		m["rule_pack_dir"] = env.SecureClientRulePackDir
	}
	if env.AgentPhase != "" {
		m["agent_phase"] = env.AgentPhase
	}
	if env.AgentPreviousPhase != "" {
		m["agent_previous_phase"] = env.AgentPreviousPhase
	}
	if env.AgentSequence != 0 {
		m["agent_sequence"] = float64(env.AgentSequence)
	}
	if env.AgentLifecycleID != "" {
		m["agent_lifecycle_id"] = env.AgentLifecycleID
	}
	if env.AgentExecutionID != "" {
		m["agent_execution_id"] = env.AgentExecutionID
	}
	if env.AgentOperationID != "" {
		m["agent_operation_id"] = env.AgentOperationID
	}
	if env.UserID != "" {
		m["user.id"] = env.UserID
	}
	if env.UserIDKind != "" {
		m["defenseclaw.user.id_kind"] = env.UserIDKind
	}
	if env.UserName != "" {
		m["defenseclaw.user.name"] = env.UserName
	}
	if env.ProfileName != "" {
		m["defenseclaw.guardrail.profile.name"] = env.ProfileName
	}
	if env.ProfileDigest != "" {
		m["defenseclaw.guardrail.profile.digest"] = env.ProfileDigest
	}
	if env.ProfileMatch != "" {
		m["defenseclaw.guardrail.profile.match"] = env.ProfileMatch
	}
	if env.ProfileMatchedGroup != "" {
		m["defenseclaw.guardrail.profile.matched_group"] = env.ProfileMatchedGroup
	}
	if env.PolicyID != "" {
		m["defenseclaw.policy.id"] = env.PolicyID
	}
	if env.PolicyDigest != "" {
		m["defenseclaw.policy.effective.digest"] = env.PolicyDigest
	}
	if env.PolicyGeneration != 0 {
		m["defenseclaw.policy.generation"] = float64(env.PolicyGeneration)
	}
	return m
}

func renderHookAuditEnvelope(env HookAuditEnvelope) string {
	return marshalSanitizedHookAuditEnvelope(sanitizeHookAuditEnvelope(env))
}

func renderHookAuditEnvelopePayload(env HookAuditEnvelope) (string, map[string]any) {
	sanitized := sanitizeHookAuditEnvelope(env)
	rendered := marshalSanitizedHookAuditEnvelope(sanitized)
	if rendered == "" {
		return "", nil
	}
	return rendered, hookAuditEnvelopeStructuredMap(sanitized)
}

func renderHookAuditEnvelopeParts(env HookAuditEnvelope) (string, map[string]any, string) {
	sanitized := sanitizeHookAuditEnvelope(env)
	rendered := marshalSanitizedHookAuditEnvelope(sanitized)
	legacy := renderHookAuditLegacyDetails(sanitized)
	if rendered == "" {
		return "", nil, legacy
	}
	return rendered, hookAuditEnvelopeStructuredMap(sanitized), legacy
}

// sanitizeEnvelopeFreeForm removes terminal/log injection controls without
// applying content redaction ahead of v8 routing.
func sanitizeEnvelopeFreeForm(s string) string {
	if s == "" {
		return s
	}
	return stripLogInjectionRunes(s)
}

// stripLogInjectionRunes removes characters an attacker could use to
// forge fake log lines or smuggle ANSI escape sequences into operator
// terminals. Specifically:
//
//   - 0x00-0x08, 0x0B, 0x0C, 0x0E-0x1F, 0x7F: ASCII control runes.
//   - 0x0A, 0x0D: CR and LF — the classic log-injection vectors.
//   - 0x1B: ESC, the prefix for ANSI escape sequences.
//
// 0x09 (TAB) and printable space are preserved so JSON readability
// isn't degraded for legitimate values. The replacement char is
// 0x20 (single space) so adjacent valid runes stay separated.
func stripLogInjectionRunes(s string) string {
	if s == "" {
		return s
	}
	dirty := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7F {
			dirty = i
			break
		}
	}
	if dirty < 0 {
		return s
	}
	out := make([]byte, len(s))
	copy(out, s[:dirty])
	for i := dirty; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7F {
			out[i] = ' '
		} else {
			out[i] = c
		}
	}
	return string(out)
}

// renderHookAuditLegacyDetails preserves the historical key=value
// formatter used by codex/claudecode/agent_hook today, so the audit
// row remains greppable for operators while the new JSON envelope
// rolls out. Callers pass the SAME HookAuditEnvelope they would
// hand to renderHookAuditEnvelope; this helper renders the legacy
// shape from it.
//
// Field ordering matches the existing call sites in agent_hook.go,
// codex_hook.go, and claude_code_hook.go so tests that snapshot the
// audit line keep passing under the flag-off path.
func renderHookAuditLegacyDetails(env HookAuditEnvelope) string {
	var b strings.Builder
	writeKV := func(key, value string) {
		if value == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(stripLogInjectionRunes(value))
	}
	writeKV("result", env.Result)
	writeKV("action", env.Action)
	writeKV("raw_action", env.RawAction)
	writeKV("severity", env.Severity)
	writeKV("mode", env.Mode)
	writeKV("reason", env.Reason)
	if env.WouldBlock {
		writeKV("would_block", "true")
	} else {
		writeKV("would_block", "false")
	}
	if env.ElapsedMs > 0 {
		writeKV("elapsed_ms", strconv.FormatInt(env.ElapsedMs, 10))
	}
	if env.BodyBytes > 0 {
		writeKV("body_bytes", strconv.FormatInt(env.BodyBytes, 10))
	}
	if env.RawOrigin != "" {
		writeKV("raw_origin", env.RawOrigin)
	}
	if len(env.RawEventIDs) > 0 {
		writeKV("raw_event_ids", strings.Join(env.RawEventIDs, ","))
	}
	if len(env.SteeringIDs) > 0 {
		writeKV("steering_ids", strings.Join(env.SteeringIDs, ","))
	}
	if env.RawPayload != "" {
		writeKV("raw_payload", strconv.Quote(env.RawPayload))
	}
	// Extra keys are emitted in sorted order so snapshot tests and
	// log greps stay deterministic across runs. Go's map-iteration
	// order is intentionally randomized; the audit row should not
	// inherit that randomness.
	if len(env.Extra) > 0 {
		keys := make([]string, 0, len(env.Extra))
		for k := range env.Extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeKV(stripLogInjectionRunes(k), env.Extra[k])
		}
	}
	return b.String()
}
