// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func TestSecureClientHookQuarantine(t *testing.T) {
	installCorrelationHMACForTest(t)
	mockWindows := true
	previous := windowsHookHost
	windowsHookHost = func() bool { return mockWindows }
	t.Cleanup(func() { windowsHookHost = previous })

	registry := connector.NewRegistry()
	registry.RegisterBuiltin(connector.NewClaudeCodeConnector())
	registry.RegisterBuiltin(connector.NewCodexConnector())

	for _, test := range []struct {
		name       string
		connector  string
		token      string
		event      string
		session    string
		target     string
		alternate  string
		wantStatus int
		wantLookup bool
		wantBlock  bool
	}{
		{"Claude prompt session one", "claudecode", "claude-hook-token", "UserPromptSubmit", "one", "claudecode", "", 200, true, true},
		{"Claude prompt session two", "claudecode", "claude-hook-token", "UserPromptSubmit", "two", "claudecode", "", 200, true, true},
		{"Claude tool", "claudecode", "claude-hook-token", "PreToolUse", "three", "claudecode", "", 200, true, true},
		{"Codex continues while Claude quarantined", "codex", "codex-hook-token", "UserPromptSubmit", "four", "claudecode", "", 200, true, false},
		{"Codex prompt session one", "codex", "codex-hook-token", "UserPromptSubmit", "one", "codex", "", 200, true, true},
		{"Codex prompt session two", "codex", "codex-hook-token", "UserPromptSubmit", "two", "codex", "", 200, true, true},
		{"Codex tool", "codex", "codex-hook-token", "PreToolUse", "five", "codex", "", 200, true, true},
		{"Claude continues while Codex quarantined", "claudecode", "claude-hook-token", "UserPromptSubmit", "six", "codex", "", 200, true, false},
		{"Codex released", "codex", "codex-hook-token", "UserPromptSubmit", "seven", "", "", 200, true, false},
		{"No verified projection", "codex", "codex-hook-token", "UserPromptSubmit", "thirteen", "unavailable", "", 200, true, false},
		{"Claude stop", "claudecode", "claude-hook-token", "Stop", "eight", "claudecode", "", 200, false, false},
		{"Codex stop", "codex", "codex-hook-token", "Stop", "nine", "codex", "", 200, false, false},
		{"Master token", "claudecode", "master-token", "UserPromptSubmit", "ten", "claudecode", "", 200, false, false},
		{"Wrong connector token", "codex", "claude-hook-token", "UserPromptSubmit", "eleven", "codex", "", 401, false, false},
		{"Claude conflicting prompt event", "claudecode", "claude-hook-token", "UserPromptSubmit", "twelve", "claudecode", "Stop", 200, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			inspector := &stubAIDInspector{verdict: &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}}
			api := managedHookServer(inspector)
			api.scannerCfg.Enterprise.Profile = managed.ProfileSecureClient
			api.scannerCfg.Gateway.Token = "master-token"
			api.scannerCfg.Guardrail.Mode = "observe"
			api.scannerCfg.ClaudeCode.Enabled = true
			api.scannerCfg.Codex.Enabled = true
			api.SetConnectorRegistry(registry)
			api.SetHookAPITokens(map[string]string{"claudecode": "claude-hook-token", "codex": "codex-hook-token"})
			var lookups atomic.Int64
			api.secureClientQuarantineProjection = func() (agentquarantine.HookProjection, bool) {
				lookups.Add(1)
				return agentquarantine.HookProjection{
					Version: 1, ClaudeCode: test.target == "claudecode", Codex: test.target == "codex",
				}, test.target != "unavailable"
			}
			mux := http.NewServeMux()
			api.registerConnectorHookRoutes(mux, api.tokenAuth)
			payload := map[string]any{
				"hook_event_name": test.event, "session_id": test.session,
				"prompt": "Make a bookmark.",
			}
			if test.event == "PreToolUse" {
				payload["tool_name"] = "Bash"
				if test.connector == "codex" {
					payload["tool_name"] = "shell"
				}
				payload["tool_input"] = map[string]any{"command": "echo hi"}
				payload["tool_use_id"] = "test-call"
			}
			if test.alternate != "" {
				payload["event"] = test.alternate
			}
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			path, outputKey := "/api/v1/claude-code/hook", "claude_code_output"
			if test.connector == "codex" {
				path, outputKey = "/api/v1/codex/hook", "codex_output"
			}
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			req.RemoteAddr = "127.0.0.1:41213"
			req.Header.Set("Authorization", "Bearer "+test.token)
			if test.connector == "codex" {
				req.Header.Set("X-DefenseClaw-Hook-Event", test.event)
				req.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if reads := lookups.Load(); w.Code != test.wantStatus || (reads != 0) != test.wantLookup {
				t.Fatalf("status=%d projection reads=%d body=%s", w.Code, reads, w.Body)
			}
			if marked := w.Header().Get(agentquarantine.CheckedHeader) == "1"; marked != (test.wantLookup && test.target != "unavailable") {
				t.Fatalf("projection verification header = %q for status %d", w.Header().Get(agentquarantine.CheckedHeader), w.Code)
			}
			var response struct {
				Action string `json:"action"`
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if !test.wantBlock {
				if response.Action == "block" || response.Reason == agentquarantine.Message {
					t.Fatalf("unexpected block: %s", w.Body)
				}
				if test.wantLookup && (response.Action != "allow" || inspector.calls == 0) {
					t.Fatalf("unquarantined hook did not follow normal AID check: calls=%d body=%s", inspector.calls, w.Body)
				}
				return
			}
			if response.Action != "block" || response.Reason != agentquarantine.Message || inspector.calls != 0 {
				t.Fatalf("block bypassed native decision or reached AID: calls=%d body=%s", inspector.calls, w.Body)
			}
			var wire map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &wire); err != nil {
				t.Fatal(err)
			}
			var native struct {
				Decision           string `json:"decision"`
				Reason             string `json:"reason"`
				HookSpecificOutput struct {
					Event    string `json:"hookEventName"`
					Decision string `json:"permissionDecision"`
					Reason   string `json:"permissionDecisionReason"`
				} `json:"hookSpecificOutput"`
			}
			if err := json.Unmarshal(wire[outputKey], &native); err != nil {
				t.Fatalf("missing native %s output: %s (%v)", outputKey, w.Body, err)
			}
			if test.event == "PreToolUse" {
				output := native.HookSpecificOutput
				if output.Event != test.event || output.Decision != "deny" || output.Reason != agentquarantine.Message {
					t.Fatalf("missing native tool denial: %s", w.Body)
				}
			} else if native.Decision != "block" || native.Reason != agentquarantine.Message {
				t.Fatalf("missing native prompt denial: %s", w.Body)
			}
		})
	}

	req := agentHookRequest{
		ConnectorName: "claudecode", HookEventName: "UserPromptSubmit",
		Payload: map[string]any{"hook_event_name": "UserPromptSubmit"},
	}
	scoped := withAuthenticatedHookConnector(context.Background(), req.ConnectorName)
	refusal := http.Header{}
	refusal.Set(hookexec.HookRefusalHeader, hookexec.HookRefusalPayloadTooLarge)
	api := managedHookServer(nil)
	for _, test := range []struct {
		name, profile string
		ctx           context.Context
		windows       bool
	}{
		{"standalone ignores the projection", managed.ProfileStandalone, scoped, true},
		{"other hosts ignore the projection", managed.ProfileSecureClient, scoped, false},
		{"sandbox binding retains its own scope", managed.ProfileSecureClient, sandboxauth.WithRequest(scoped, sandboxauth.Binding{Connector: "claudecode"}, nil), true},
		{"launcher refusal reports are not decisions", managed.ProfileSecureClient, withHookSideRefusal(scoped, refusal), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			api.scannerCfg.Enterprise.Profile = test.profile
			mockWindows = test.windows
			if api.secureClientHookQuarantineEligible(test.ctx, req, []byte(`{"hook_event_name":"UserPromptSubmit"}`)) {
				t.Fatal("out-of-scope call was eligible for quarantine")
			}
		})
	}
}
