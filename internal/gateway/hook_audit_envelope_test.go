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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// TestRenderHookAuditEnvelope_RoundTrip locks the v1 schema field
// names and types. Adding a new field is an additive change (older
// consumers ignore it); renaming or retyping requires a Schema bump,
// which this test makes loud.
func TestRenderHookAuditEnvelope_RoundTrip(t *testing.T) {
	env := HookAuditEnvelope{
		Connector:   "codex",
		Event:       "PreToolUse",
		Result:      "ok",
		Action:      "block",
		RawAction:   "block",
		Severity:    "HIGH",
		Mode:        "action",
		Reason:      "tool not allowed",
		WouldBlock:  true,
		ElapsedMs:   123,
		BodyBytes:   456,
		RawOrigin:   "hook",
		RawEventIDs: []string{"raw-abc", "raw-def"},
	}
	out := renderHookAuditEnvelope(env)

	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode envelope: %v\nraw=%s", err, out)
	}
	for _, want := range []string{
		"schema", "timestamp", "connector", "event", "result", "action",
		"raw_action", "severity", "mode", "reason", "would_block",
		"elapsed_ms", "body_bytes", "raw_origin", "raw_event_ids",
	} {
		if _, ok := decoded[want]; !ok {
			t.Errorf("envelope missing required field %q", want)
		}
	}
	if got := decoded["schema"]; got != HookAuditEnvelopeSchema {
		t.Errorf("schema = %v, want %q", got, HookAuditEnvelopeSchema)
	}
	if got := decoded["would_block"]; got != true {
		t.Errorf("would_block = %v, want true", got)
	}
}

// Source envelopes preserve content until routing so each destination can
// apply its configured redaction profile. The default profile is none.
func TestRenderHookAuditEnvelope_PreservesSourceReasonForRouting(t *testing.T) {
	env := HookAuditEnvelope{
		Connector: "codex",
		Event:     "PreToolUse",
		Reason:    "blocked: contact admin@example.com, see ticket TKT-1234; key=AKIAABCDEFGHIJKLMNOP",
	}
	rendered := renderHookAuditEnvelope(env)
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(rendered), &decoded); err != nil {
		t.Fatalf("envelope JSON not parseable after source sanitization: %v\nraw=%s", err, rendered)
	}
	reasonOut, _ := decoded["reason"].(string)
	for _, source := range []string{
		"admin@example.com",
		"AKIAABCDEFGHIJKLMNOP",
	} {
		if !strings.Contains(reasonOut, source) {
			t.Errorf("source reason lost schema-eligible content %q\n  got=%q", source, reasonOut)
		}
	}
}

func TestRenderHookAuditEnvelope_PreservesSourceExtraForRouting(t *testing.T) {
	env := HookAuditEnvelope{
		Connector: "codex",
		Event:     "PreToolUse",
		Extra: map[string]string{
			"operator_note": "user admin@example.com, token AKIAABCDEFGHIJKLMNOP",
		},
	}
	rendered := renderHookAuditEnvelope(env)
	var decoded struct {
		Extra map[string]string `json:"extra"`
	}
	if err := json.Unmarshal([]byte(rendered), &decoded); err != nil {
		t.Fatalf("envelope JSON not parseable after Extra pre-redaction: %v\nraw=%s", err, rendered)
	}
	got := decoded.Extra["operator_note"]
	for _, source := range []string{"admin@example.com", "AKIAABCDEFGHIJKLMNOP"} {
		if !strings.Contains(got, source) {
			t.Errorf("source extra lost schema-eligible content %q\n  got=%q", source, got)
		}
	}
}

// TestRenderHookAuditEnvelope_LogInjection covers the codeguard-0-logging
// requirement: a hostile prompt that smuggles CR/LF/ANSI escapes into
// any string field must not be able to forge an extra log line or
// corrupt the operator's terminal.
func TestRenderHookAuditEnvelope_LogInjection(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"CR", "evil\rconnector=other"},
		{"LF", "evil\nconnector=other"},
		{"CRLF", "evil\r\nconnector=other"},
		{"ANSI", "evil\x1b[31mred"},
		{"NUL", "evil\x00before"},
		{"BEL", "evil\x07"},
		{"DEL", "evil\x7fbefore"},
		// 0x0B (vertical tab) — bypass attempts also flagged.
		{"VTAB", "evil\x0bnext"},
		// 0x0C (form feed).
		{"FF", "evil\x0cnext"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			env := HookAuditEnvelope{
				Connector:   tc.in,
				Event:       tc.in,
				Reason:      tc.in,
				Action:      tc.in,
				RawEventIDs: []string{tc.in},
				Extra:       map[string]string{tc.in: tc.in},
			}
			rendered := renderHookAuditEnvelope(env)
			// Renderer must not leak the raw control rune at all
			// — every dangerous rune is replaced with a space.
			for _, bad := range []string{"\r", "\n", "\x1b", "\x00", "\x07", "\x7f", "\x0b", "\x0c"} {
				if strings.Contains(rendered, bad) {
					t.Errorf("envelope leaked control rune %q in %s mode\nrendered=%q", bad, tc.name, rendered)
				}
			}
			// Must still be parseable JSON.
			var decoded map[string]interface{}
			if err := json.Unmarshal([]byte(rendered), &decoded); err != nil {
				t.Errorf("envelope parse failed after sanitization: %v\nraw=%s", err, rendered)
			}
		})
	}
}

// TestRenderHookAuditLegacyDetails_FormatStable freezes the legacy
// key=value ordering. logConnectorHookAuditEnvelope always emits
// both the JSON envelope AND this legacy tail in the audit row, so
// any reordering here would break operator log greps without
// warning.
func TestRenderHookAuditLegacyDetails_FormatStable(t *testing.T) {
	env := HookAuditEnvelope{
		Result:     "ok",
		Action:     "block",
		RawAction:  "block",
		Severity:   "HIGH",
		Mode:       "action",
		WouldBlock: true,
		ElapsedMs:  42,
		RawOrigin:  "hook",
	}
	got := renderHookAuditLegacyDetails(env)
	want := "result=ok action=block raw_action=block severity=HIGH mode=action would_block=true elapsed_ms=42 raw_origin=hook"
	if got != want {
		t.Errorf("legacy details mismatch:\n  got = %q\n  want = %q", got, want)
	}
}

func TestLogConnectorHookAuditEnvelope_PersistsStructuredPayload(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	api := &APIServer{store: store, logger: logger}
	api.logConnectorHookAuditEnvelope(context.Background(), HookAuditEnvelope{
		Connector:  "codex",
		Event:      "PreToolUse",
		Result:     "ok",
		Action:     "block",
		RawAction:  "block",
		Severity:   "HIGH",
		Mode:       "action",
		Reason:     "matched admin@example.com",
		WouldBlock: true,
		ElapsedMs:  42,
		// An SSSD fully qualified home directory holds the user principal.
		RulePackDir: "/home/alice@corp.example/.defenseclaw/policies/guardrail/default",
	})

	events, err := store.ListEvents(10)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 event, got %d", len(events))
	}
	got := events[0]
	if got.Action != string(audit.ActionConnectorHook) {
		t.Fatalf("Action = %q, want %q", got.Action, audit.ActionConnectorHook)
	}
	if !strings.Contains(got.Details, "details_json=") {
		t.Fatalf("details missing details_json payload: %q", got.Details)
	}
	if !strings.Contains(got.Details, "result=ok action=block raw_action=block") {
		t.Fatalf("details missing legacy hook tail: %q", got.Details)
	}
	if got.Structured["schema"] != HookAuditEnvelopeSchema {
		t.Fatalf("structured schema = %#v, want %q", got.Structured["schema"], HookAuditEnvelopeSchema)
	}
	if got.Structured["connector"] != "codex" || got.Structured["event"] != "PreToolUse" {
		t.Fatalf("structured hook identity did not round-trip: %#v", got.Structured)
	}
	if got.Structured["would_block"] != true {
		t.Fatalf("structured would_block = %#v, want true", got.Structured["would_block"])
	}
	if got.Structured["reason"] != "matched admin@example.com" {
		t.Fatalf("default-none route changed source reason: %#v", got.Structured["reason"])
	}
	// The directory is a path: it has its own column and path-class field, and
	// is not repeated in the free-form text a redaction profile cannot see into.
	if !strings.HasSuffix(got.RulePackDir, "/policies/guardrail/default") {
		t.Fatalf("rule_pack_dir column = %q", got.RulePackDir)
	}
	if _, repeated := got.Structured["rule_pack_dir"]; repeated || strings.Contains(got.Details, "alice@corp.example") {
		t.Fatalf("rule-pack directory repeated in the envelope text: %#v / %q", got.Structured, got.Details)
	}
}

func TestConnectorHookAuditCarriesResolvedPolicyIdentity(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	api := &APIServer{store: store, logger: logger}
	ctx := withPinnedGeneration(context.Background(), &Generation{
		N: 7, Config: &config.Config{}, Digest: "sha256-policy",
	})
	if err := api.logConnectorHookAuditEnvelope(ctx, HookAuditEnvelope{
		Connector: "codex", Event: "PreToolUse", Result: "ok",
		ProfileName: "contractor", ProfileMatch: "group", ProfileMatchedGroup: "contractors",
	}); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListEvents(10)
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	got := events[0]
	if got.PolicyID != "sha256-policy" || got.Structured["defenseclaw.policy.id"] != "sha256-policy" ||
		got.Structured["defenseclaw.guardrail.profile.name"] != "contractor" ||
		got.Structured["defenseclaw.guardrail.profile.matched_group"] != "contractors" ||
		got.Structured["defenseclaw.policy.effective.digest"] != "sha256-policy" ||
		got.Structured["defenseclaw.policy.generation"] != float64(7) {
		t.Fatalf("policy identity not persisted: column=%q structured=%v", got.PolicyID, got.Structured)
	}
}

func TestConnectorHookAuditPolicyIDIgnoresCallerHeader(t *testing.T) {
	for _, tc := range []struct {
		name, header, digest, want string
	}{
		{name: "header-free", digest: "sha256:trusted-policy", want: "sha256:trusted-policy"},
		{name: "spoofed-header", header: "caller-policy", digest: "sha256:trusted-policy", want: "sha256:trusted-policy"},
		{name: "no-generation", header: "caller-policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, logger := testStoreAndLogger(t)
			api := &APIServer{store: store, logger: logger}
			var auditErr error
			handler := CorrelationMiddleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				auditErr = api.logConnectorHookAuditEnvelope(r.Context(), HookAuditEnvelope{
					Connector: "codex", Event: "PreToolUse", Result: "ok",
				})
			}))
			req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", nil)
			if tc.header != "" {
				req.Header.Set(PolicyIDHeader, tc.header)
			}
			if tc.digest != "" {
				req = req.WithContext(withPinnedGeneration(req.Context(), &Generation{
					N: 7, Config: &config.Config{}, Digest: tc.digest,
				}))
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if auditErr != nil {
				t.Fatal(auditErr)
			}
			events, err := store.ListEvents(1)
			if err != nil || len(events) != 1 {
				t.Fatalf("events=%d err=%v", len(events), err)
			}
			if got := events[0].PolicyID; got != tc.want {
				t.Fatalf("policy_id=%q, want trusted %q", got, tc.want)
			}
			if got, exists := events[0].Structured["defenseclaw.policy.id"]; exists != (tc.want != "") ||
				(tc.want != "" && got != tc.want) {
				t.Fatalf("structured policy id=%v exists=%t, want %q", got, exists, tc.want)
			}
		})
	}
}

// The Secure Client profile keeps the rule-pack directory inside the hook
// envelope, as on main (issue #1092); other profiles carry it only in its own
// path-class field (GAP-0131).
func TestLogConnectorHookAuditEnvelopeSecureClientKeepsRulePackDir(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{DeploymentMode: managed.DeploymentModeManagedEnterprise}
	cfg.Enterprise.Profile = managed.ProfileSecureClient
	api := &APIServer{store: store, logger: logger, scannerCfg: cfg}
	dir := "/opt/cisco/secureclient/defenseclaw/runtime/policies/guardrail/default"
	if err := api.logConnectorHookAuditEnvelope(context.Background(), HookAuditEnvelope{
		Connector: "codex", Event: "PreToolUse", Action: "allow", RulePackDir: dir,
	}); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListEvents(10)
	if err != nil || len(events) != 1 {
		t.Fatalf("ListEvents = %d, %v", len(events), err)
	}
	if got := events[0]; got.Structured["rule_pack_dir"] != dir || got.RulePackDir != dir {
		t.Fatalf("Secure Client rule_pack_dir: structured %#v, column %q", got.Structured["rule_pack_dir"], got.RulePackDir)
	}
}

func TestRenderHookAuditEnvelopeNormalizesOptionalPreviousPhase(t *testing.T) {
	_, structured := renderHookAuditEnvelopePayload(HookAuditEnvelope{
		Connector:          "codex",
		Event:              "PreToolUse",
		Result:             "ok",
		AgentPhase:         " ToOl ",
		AgentPreviousPhase: "future-phase",
		AgentSequence:      1,
		AgentLifecycleID:   "lifecycle-0123456789abcdef",
		AgentExecutionID:   "execution-0123456789abcdef",
		AgentOperationID:   "operation-1",
	})
	if structured["agent_phase"] != "tool" {
		t.Fatalf("agent_phase=%#v want tool", structured["agent_phase"])
	}
	if _, exists := structured["agent_previous_phase"]; exists {
		t.Fatalf("unsupported optional previous phase was retained: %#v", structured)
	}
}

// TestRenderHookAuditLegacyDetails_LogInjection asserts the legacy
// formatter strips control runes per codeguard-0-logging.
func TestRenderHookAuditLegacyDetails_LogInjection(t *testing.T) {
	env := HookAuditEnvelope{
		Action: "block\nconnector=other action=allow",
		Reason: "evil\r\nfake_row=1",
	}
	got := renderHookAuditLegacyDetails(env)
	for _, bad := range []string{"\r", "\n"} {
		if strings.Contains(got, bad) {
			t.Errorf("legacy details leaked %q; got=%q", bad, got)
		}
	}
}

// TestRenderHookAuditLegacyDetails_ExtraKeysSortedDeterministically
// is the L3 regression test: Go's map iteration is intentionally
// randomized, so a naive `for k, v := range env.Extra` writes
// different output orderings across runs — breaking snapshot tests
// and confusing operators who grep for stable log lines. The
// formatter must sort Extra keys before emitting.
func TestRenderHookAuditLegacyDetails_ExtraKeysSortedDeterministically(t *testing.T) {
	env := HookAuditEnvelope{
		Action: "block",
		Extra: map[string]string{
			"zeta":    "1",
			"alpha":   "2",
			"middle":  "3",
			"omega":   "4",
			"bravo":   "5",
			"yankee":  "6",
			"charlie": "7",
		},
	}
	// 10 renders must produce byte-identical output. With un-sorted
	// iteration this would fail intermittently across Go runtimes.
	first := renderHookAuditLegacyDetails(env)
	for i := 0; i < 9; i++ {
		next := renderHookAuditLegacyDetails(env)
		if next != first {
			t.Fatalf("legacy details non-deterministic across runs:\n  first=%q\n  next =%q", first, next)
		}
	}

	// Verify sorted ascending: alpha < bravo < charlie < middle < omega < yankee < zeta.
	wantOrder := []string{"alpha=2", "bravo=5", "charlie=7", "middle=3", "omega=4", "yankee=6", "zeta=1"}
	pos := 0
	for _, want := range wantOrder {
		idx := strings.Index(first[pos:], want)
		if idx < 0 {
			t.Fatalf("legacy details missing %q (or out of order):\n  got=%q", want, first)
		}
		pos += idx + len(want)
	}
}

func TestHookAuditEnvelopeStructuredMapMatchesJSON(t *testing.T) {
	cases := []struct {
		name string
		env  HookAuditEnvelope
	}{
		{
			name: "minimal",
			env:  HookAuditEnvelope{Connector: "claudecode", Event: "PreToolUse", Result: "ok"},
		},
		{
			name: "full",
			env: HookAuditEnvelope{
				Schema:                  HookAuditEnvelopeSchema,
				Timestamp:               "2026-12-10T10:00:00Z",
				Connector:               "codex",
				Event:                   "PreToolUse",
				Result:                  "ok",
				Action:                  "block",
				RawAction:               "block",
				Severity:                "HIGH",
				Mode:                    "action",
				Reason:                  "matched\nrule",
				WouldBlock:              true,
				ElapsedMs:               42,
				BodyBytes:               512,
				RawOrigin:               "hook",
				RawEventIDs:             []string{"ev-1", "ev-2\r"},
				RawPayload:              "payload\x1b[31m",
				Extra:                   map[string]string{"k1": "v1", "k2\n": "v2\r", "": "dropped"},
				EvaluationID:            "eval-1",
				RuleIDs:                 []string{"RULE-1", "RULE-2"},
				RuleNames:               []string{"Rule One"},
				StepIdx:                 3,
				Enforced:                true,
				RulePackDir:             "/ignored/path",
				SecureClientRulePackDir: "/opt/sc/pack",
				AgentPhase:              "tool",
				AgentPreviousPhase:      "prompt",
				AgentSequence:           9,
				AgentLifecycleID:        "life-1",
				AgentExecutionID:        "exec-1",
				AgentOperationID:        "op-1",
				UserID:                  "uid-1",
				UserIDKind:              "unix",
				UserName:                "alice",
				ProfileName:             "eng",
				ProfileDigest:           "sha256:abc",
				ProfileMatch:            "group",
				ProfileMatchedGroup:     "devs",
				PolicyID:                "pol-1",
				PolicyDigest:            "sha256:def",
				PolicyGeneration:        12,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered, got := renderHookAuditEnvelopePayload(tc.env)
			var want map[string]any
			if err := json.Unmarshal([]byte(rendered), &want); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("structured map mismatch:\n got  = %#v\n want = %#v", got, want)
			}
		})
	}
}

func TestStripLogInjectionRunesCleanZeroAllocs(t *testing.T) {
	clean := "normal-connector-value\twith-tab and spaces 123"
	if got := stripLogInjectionRunes(clean); got != clean {
		t.Fatalf("got %q, want %q", got, clean)
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = stripLogInjectionRunes(clean)
	})
	if allocs != 0 {
		t.Fatalf("clean stripLogInjectionRunes allocated %.1f times, want 0", allocs)
	}
}

func BenchmarkRenderHookAuditEnvelopePayload(b *testing.B) {
	env := HookAuditEnvelope{
		Schema:           HookAuditEnvelopeSchema,
		Timestamp:        "2026-12-10T10:00:00Z",
		Connector:        "claudecode",
		Event:            "PreToolUse",
		Result:           "ok",
		Action:           "allow",
		RawAction:        "allow",
		Severity:         "INFO",
		Mode:             "action",
		ElapsedMs:        12,
		BodyBytes:        256,
		StepIdx:          1,
		AgentPhase:       "tool",
		AgentSequence:    2,
		AgentLifecycleID: "life-0123456789abcdef",
		AgentExecutionID: "exec-0123456789abcdef",
		AgentOperationID: "toolu_000001",
		UserID:           "1000",
		UserIDKind:       "uid",
		UserName:         "ubuntu",
		PolicyID:         "sha256:0123456789abcdef",
		PolicyDigest:     "sha256:0123456789abcdef",
		PolicyGeneration: 3,
		Extra:            map[string]string{"tool": "Bash", "session": "sess-1"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = renderHookAuditEnvelopeParts(env)
	}
}
