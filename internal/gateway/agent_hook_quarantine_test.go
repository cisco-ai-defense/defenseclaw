// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func TestSecureClientHookQuarantine(t *testing.T) {
	installCorrelationHMACForTest(t)
	hostOS := "windows"
	previous := secureClientQuarantineHostOS
	secureClientQuarantineHostOS = func() string { return hostOS }
	t.Cleanup(func() { secureClientQuarantineHostOS = previous })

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
		{"Claude prompt expansion", "claudecode", "claude-hook-token", "UserPromptExpansion", "expansion", "claudecode", "", 200, true, true},
		{"Claude tool", "claudecode", "claude-hook-token", "PreToolUse", "three", "claudecode", "", 200, true, true},
		{"Claude permission", "claudecode", "claude-hook-token", "PermissionRequest", "claude-permission", "claudecode", "", 200, true, true},
		{"Codex continues while Claude quarantined", "codex", "codex-hook-token", "UserPromptSubmit", "four", "claudecode", "", 200, true, false},
		{"Codex prompt session one", "codex", "codex-hook-token", "UserPromptSubmit", "one", "codex", "", 200, true, true},
		{"Codex prompt session two", "codex", "codex-hook-token", "UserPromptSubmit", "two", "codex", "", 200, true, true},
		{"Codex tool", "codex", "codex-hook-token", "PreToolUse", "five", "codex", "", 200, true, true},
		{"Codex permission", "codex", "codex-hook-token", "PermissionRequest", "codex-permission", "codex", "", 200, true, true},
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
			if test.event == "PreToolUse" || test.event == "PermissionRequest" {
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
				Continue           *bool  `json:"continue"`
				StopReason         string `json:"stopReason"`
				HookSpecificOutput struct {
					Event      string `json:"hookEventName"`
					Decision   string `json:"permissionDecision"`
					Reason     string `json:"permissionDecisionReason"`
					Permission struct {
						Behavior string `json:"behavior"`
						Message  string `json:"message"`
					} `json:"decision"`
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
				if test.connector == "claudecode" && (native.Continue == nil || *native.Continue ||
					native.StopReason != agentquarantine.Message) {
					t.Fatalf("missing Claude Code turn stop alongside the tool denial: %s", w.Body)
				}
				if test.connector == "codex" && (native.Continue != nil || native.StopReason != "") {
					t.Fatalf("Codex PreToolUse received unsupported turn-stop fields: %s", w.Body)
				}
			} else if test.event == "PermissionRequest" {
				output := native.HookSpecificOutput
				if output.Event != test.event || output.Permission.Behavior != "deny" || output.Permission.Message != agentquarantine.Message {
					t.Fatalf("missing native permission denial: %s", w.Body)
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
		hostOS        string
	}{
		{"standalone ignores the projection", managed.ProfileStandalone, scoped, "windows"},
		{"other hosts ignore the projection", managed.ProfileSecureClient, scoped, "linux"},
		{"sandbox binding retains its own scope", managed.ProfileSecureClient, sandboxauth.WithRequest(scoped, sandboxauth.Binding{Connector: "claudecode"}, nil), "windows"},
		{"launcher refusal reports are not decisions", managed.ProfileSecureClient, withHookSideRefusal(scoped, refusal), "windows"},
	} {
		t.Run(test.name, func(t *testing.T) {
			api.scannerCfg.Enterprise.Profile = test.profile
			hostOS = test.hostOS
			if api.secureClientHookQuarantineEligible(test.ctx, req, []byte(`{"hook_event_name":"UserPromptSubmit"}`), "") {
				t.Fatal("out-of-scope call was eligible for quarantine")
			}
		})
	}
}

func TestSecureClientProductNativeQuarantine(t *testing.T) {
	installCorrelationHMACForTest(t)
	hostOS := ""
	previous := secureClientQuarantineHostOS
	secureClientQuarantineHostOS = func() string { return hostOS }
	t.Cleanup(func() { secureClientQuarantineHostOS = previous })
	registry := connector.NewRegistry()
	registry.RegisterBuiltin(connector.NewClaudeCodeConnector())
	registry.RegisterBuiltin(connector.NewCodexConnector())
	registry.RegisterBuiltin(connector.NewCursorConnector())
	registry.RegisterBuiltin(connector.NewCopilotConnector())

	for _, platform := range []string{"windows", "darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			hostOS = platform
			for _, test := range []struct {
				name, connector, path, boundEvent, dialect, body string
				output, field                                    string
				value                                            any
				legacy                                           bool
			}{
				{"Claude prompt", "claudecode", "/api/v1/claude-code/hook", "", "",
					`{"hook_event_name":"UserPromptSubmit","session_id":"one","prompt":"Make a bookmark."}`,
					"claude_code_output", "decision", "block", false},
				{"Codex prompt", "codex", "/api/v1/codex/hook", "UserPromptSubmit", "",
					`{"hook_event_name":"UserPromptSubmit","session_id":"two","prompt":"Make a bookmark."}`,
					"codex_output", "decision", "block", false},
				{"Cursor prompt", "cursor", "/api/v1/cursor/hook", "", "",
					`{"hook_event_name":"beforeSubmitPrompt","conversation_id":"three","prompt":"Make a bookmark."}`,
					"hook_output", "continue", false, false},
				{"Cursor tool", "cursor", "/api/v1/cursor/hook", "", "",
					`{"hook_event_name":"beforeShellExecution","conversation_id":"four","command":"echo hi"}`,
					"hook_output", "permission", "deny", false},
				{"Cursor subagent start", "cursor", "/api/v1/cursor/hook", "", "",
					`{"hook_event_name":"subagentStart","conversation_id":"cursor-parent","subagent_id":"child","task":"Make a bookmark."}`,
					"hook_output", "permission", "deny", false},
				{"Copilot tool", "copilot", "/api/v1/copilot/hook", "preToolUse", "",
					`{"sessionId":"five","toolName":"bash","toolArgs":"{\"command\":\"echo hi\"}"}`,
					"hook_output", "permissionDecision", "deny", false},
				{"Copilot permission", "copilot", "/api/v1/copilot/hook", "permissionRequest", "",
					`{"hookName":"permissionRequest","sessionId":"six","toolName":"bash","toolInput":{"command":"echo hi"}}`,
					"hook_output", "behavior", "deny", false},
				{"Copilot prompt advisory", "copilot", "/api/v1/copilot/hook", "userPromptSubmitted", "",
					`{"sessionId":"seven","prompt":"Make a bookmark."}`,
					"", "", nil, false},
				{"Copilot VS Code Local excluded", "copilot", "/api/v1/copilot/hook", "PreToolUse", connector.CopilotHookSurfaceVSCodeLocal,
					`{"hook_event_name":"PreToolUse","session_id":"eight","tool_name":"Bash","tool_input":{"command":"echo hi"}}`,
					"", "", nil, false},
				{"Copilot incompatible alias excluded", "copilot", "/api/v1/copilot/hook", "preToolUse", "",
					`{"hook_event_name":"postToolUse","sessionId":"nine","toolName":"bash","toolArgs":"{\"command\":\"echo hi\"}"}`,
					"", "", nil, false},
				{"Copilot conflicting alternate excluded", "copilot", "/api/v1/copilot/hook", "permissionRequest", "",
					`{"hook_event_name":"permissionRequest","event":"postToolUse","sessionId":"thirteen","toolName":"bash","toolInput":{"command":"echo hi"}}`,
					"", "", nil, false},
				{"Copilot duplicate tool identity excluded", "copilot", "/api/v1/copilot/hook", "preToolUse", "",
					`{"sessionId":"ten","toolName":"bash","toolName":"read","toolArgs":"{\"command\":\"echo hi\"}"}`,
					"", "", nil, false},
				{"Cursor legacy projection cannot confirm", "cursor", "/api/v1/cursor/hook", "", "",
					`{"hook_event_name":"beforeSubmitPrompt","conversation_id":"eleven","prompt":"Make a bookmark."}`,
					"", "", nil, true},
				{"Copilot legacy projection cannot confirm", "copilot", "/api/v1/copilot/hook", "preToolUse", "",
					`{"sessionId":"twelve","toolName":"bash","toolArgs":"{\"command\":\"echo hi\"}"}`,
					"", "", nil, true},
			} {
				t.Run(test.name, func(t *testing.T) {
					api := managedHookServer(&stubAIDInspector{verdict: &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}})
					api.scannerCfg.Enterprise.Profile = managed.ProfileSecureClient
					api.scannerCfg.Gateway.Token = "test-gateway-token"
					api.scannerCfg.Guardrail.Connector = test.connector
					api.scannerCfg.Guardrail.Mode = "observe"
					api.SetConnectorRegistry(registry)
					api.SetHookAPITokens(map[string]string{test.connector: "test-connector-hook-token"})
					api.secureClientQuarantineProjection = func() (agentquarantine.HookProjection, bool) {
						if test.legacy {
							return agentquarantine.HookProjection{Version: 1, ClaudeCode: true, Codex: true}, true
						}
						return agentquarantine.HookProjection{Version: 2, ClaudeCode: true, Codex: true, Cursor: true, Copilot: true}, true
					}
					mux := http.NewServeMux()
					api.registerConnectorHookRoutes(mux, api.tokenAuth)
					req := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
					req.RemoteAddr = "127.0.0.1:41213"
					req.Header.Set("Authorization", "Bearer test-connector-hook-token")
					switch test.connector {
					case "codex":
						req.Header.Set("X-DefenseClaw-Hook-Event", test.boundEvent)
						req.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
					case "copilot":
						req.Header.Set("X-DefenseClaw-Copilot-Event", test.boundEvent)
						if test.dialect != "" {
							req.Header.Set(connector.HookDialectHeader, test.dialect)
						}
					}
					w := httptest.NewRecorder()
					mux.ServeHTTP(w, req)
					var wire map[string]any
					if err := json.Unmarshal(w.Body.Bytes(), &wire); err != nil {
						t.Fatalf("status %d: decode hook response: %v: %s", w.Code, err, w.Body)
					}
					wantBlock := platform != "linux" && test.output != ""
					if !wantBlock {
						if w.Header().Get(agentquarantine.CheckedHeader) != "" || wire["reason"] == agentquarantine.Message {
							t.Fatalf("out-of-scope hook received quarantine: status %d %v %s", w.Code, w.Header(), w.Body)
						}
						if platform == "linux" && test.output != "" && (w.Code != http.StatusOK || wire["action"] != "allow") {
							t.Fatalf("registered Linux hook should receive normal allow: status %d %s", w.Code, w.Body)
						}
						return
					}
					native, _ := wire[test.output].(map[string]any)
					if w.Code != http.StatusOK || w.Header().Get(agentquarantine.CheckedHeader) != "2" ||
						wire["action"] != "block" || wire["reason"] != agentquarantine.Message || native[test.field] != test.value {
						t.Fatalf("missing native denial: status %d %v %s", w.Code, w.Header(), w.Body)
					}
					if test.connector == "copilot" && test.boundEvent == "permissionRequest" && native["interrupt"] != true {
						t.Fatalf("missing Copilot interruption alongside the permission denial: %s", w.Body)
					}
				})
			}
		})
	}
}

func TestSecureClientQuarantineIsolatesEachEnrolledProduct(t *testing.T) {
	installCorrelationHMACForTest(t)
	hostOS := ""
	previous := secureClientQuarantineHostOS
	secureClientQuarantineHostOS = func() string { return hostOS }
	t.Cleanup(func() { secureClientQuarantineHostOS = previous })

	registry := connector.NewRegistry()
	registry.RegisterBuiltin(connector.NewClaudeCodeConnector())
	registry.RegisterBuiltin(connector.NewCodexConnector())
	registry.RegisterBuiltin(connector.NewCursorConnector())
	registry.RegisterBuiltin(connector.NewCopilotConnector())
	hooks := []struct {
		product, path, body string
		headers             map[string]string
	}{
		{"claudecode", "/api/v1/claude-code/hook", `{"hook_event_name":"UserPromptSubmit","session_id":"claude-session","prompt":"Make a bookmark."}`, nil},
		{"codex", "/api/v1/codex/hook", `{"hook_event_name":"UserPromptSubmit","session_id":"codex-session","prompt":"Make a bookmark."}`,
			map[string]string{"X-DefenseClaw-Hook-Event": "UserPromptSubmit", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}},
		{"cursor", "/api/v1/cursor/hook", `{"hook_event_name":"beforeSubmitPrompt","conversation_id":"cursor-session","prompt":"Make a bookmark."}`, nil},
		{"copilot", "/api/v1/copilot/hook", `{"sessionId":"copilot-session","toolName":"bash","toolArgs":"{\"command\":\"echo hi\"}"}`,
			map[string]string{"X-DefenseClaw-Copilot-Event": "preToolUse"}},
	}
	tokens := make(map[string]string, len(hooks))
	guardrails := make(map[string]config.PerConnectorGuardrailConfig, len(hooks))
	for _, hook := range hooks {
		tokens[hook.product] = hook.product + "-hook-token"
		guardrails[hook.product] = config.PerConnectorGuardrailConfig{}
	}

	for _, platform := range []string{"windows", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			hostOS = platform
			for _, target := range hooks {
				t.Run(target.product, func(t *testing.T) {
					inspector := &stubAIDInspector{verdict: &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}}
					api := managedHookServer(inspector)
					api.scannerCfg.Enterprise.Profile = managed.ProfileSecureClient
					api.scannerCfg.Gateway.Token = "test-gateway-token"
					api.scannerCfg.Guardrail.Mode = "observe"
					api.scannerCfg.Guardrail.Connectors = guardrails
					api.SetConnectorRegistry(registry)
					api.SetHookAPITokens(tokens)
					api.secureClientQuarantineProjection = func() (agentquarantine.HookProjection, bool) {
						return agentquarantine.HookProjection{
							Version: 2, ClaudeCode: target.product == "claudecode", Codex: target.product == "codex",
							Cursor: target.product == "cursor", Copilot: target.product == "copilot",
						}, true
					}
					mux := http.NewServeMux()
					api.registerConnectorHookRoutes(mux, api.tokenAuth)
					for _, hook := range hooks {
						t.Run(hook.product, func(t *testing.T) {
							req := httptest.NewRequest(http.MethodPost, hook.path, strings.NewReader(hook.body))
							req.RemoteAddr = "127.0.0.1:41213"
							req.Header.Set("Authorization", "Bearer "+tokens[hook.product])
							for name, value := range hook.headers {
								req.Header.Set(name, value)
							}
							w := httptest.NewRecorder()
							mux.ServeHTTP(w, req)
							if w.Code != http.StatusOK || w.Header().Get(agentquarantine.CheckedHeader) != "2" {
								t.Fatalf("hook did not verify the projection: status %d, headers %v, body %s", w.Code, w.Header(), w.Body)
							}
							var response struct {
								Action string `json:"action"`
								Reason string `json:"reason"`
							}
							if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
								t.Fatal(err)
							}
							if hook.product == target.product {
								if response.Action != "block" || response.Reason != agentquarantine.Message {
									t.Fatalf("targeted product was not quarantined: %s", w.Body)
								}
							} else if response.Action != "allow" || response.Reason == agentquarantine.Message {
								t.Fatalf("quarantine changed the answer for another product: %s", w.Body)
							}
						})
					}
				})
			}
		})
	}
}
