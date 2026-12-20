// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

func TestAgentQuarantineUsesGatewayBeforeLocalFallback(t *testing.T) {
	for _, target := range []string{"claudecode", "codex"} {
		for _, connector := range []string{"claudecode", "codex"} {
			for _, event := range []string{"UserPromptSubmit", "PreToolUse"} {
				t.Run(target+"/"+connector+"/"+event, func(t *testing.T) {
					configure := func(o *Options) {
						o.Event = event
						o.HookContractID = "codex-hooks-v4"
						o.ManagedEnterprise = true
						o.SecureClient = true
						token := "authenticated-token"
						o.AuthenticatedManagedToken = &token
						o.Stdin = strings.NewReader(`{"hook_event_name":"` + event + `","agent_id":"forged","session_id":"test"}`)
						o.AgentQuarantined = func(registeredConnector, boundEvent string) (int, bool) {
							if registeredConnector != connector || boundEvent != event {
								t.Fatalf("quarantine looked up %q/%q", registeredConnector, boundEvent)
							}
							return 1, registeredConnector == target
						}
					}
					healthy := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
						header := make(http.Header)
						header.Set(agentquarantine.CheckedHeader, "1")
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     header,
							Body:       io.NopCloser(strings.NewReader(`{"action":"allow"}`)),
							Request:    req,
						}, nil
					}}
					result := run(t, connector, healthy, configure)
					if healthy.requests != 1 || result.code != 0 || strings.Contains(result.stdout, agentquarantine.Message) {
						t.Fatalf("healthy gateway made %d requests, exit %d, output %q", healthy.requests, result.code, result.stdout)
					}

					legacy := ok(`{"action":"allow"}`)
					result = run(t, connector, legacy, configure)
					if legacy.requests != 1 || strings.Contains(result.stdout, agentquarantine.Message) != (connector == target) {
						t.Fatalf("previous gateway did not preserve the known quarantine: %q", result.stdout)
					}

					rt := &stubRT{err: errors.New("gateway unavailable")}
					result = run(t, connector, rt, configure)
					if connector != target {
						if rt.requests != 1 || strings.Contains(result.stdout, agentquarantine.Message) {
							t.Fatalf("untargeted hook made %d gateway requests, output %q", rt.requests, result.stdout)
						}
						return
					}
					wantDecision := `"decision":"block"`
					if event == "PreToolUse" {
						wantDecision = `"permissionDecision":"deny"`
					}
					if rt.requests != 1 || result.code != 0 || !strings.Contains(result.stdout, wantDecision) ||
						!strings.Contains(result.stdout, agentquarantine.Message) {
						t.Fatalf("quarantined hook made %d gateway requests, exit %d, output %q", rt.requests, result.code, result.stdout)
					}
				})
			}
		}
	}
}

func TestAgentQuarantineSkipsLifecycleAndOtherDeploymentModes(t *testing.T) {
	sp, _ := specFor("codex")
	check := func(connector, event string) (int, bool) {
		t.Fatalf("unexpected quarantine check for %s/%s", connector, event)
		return 1, true
	}
	for _, opts := range []Options{
		{AgentQuarantined: check, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, ManagedStandalone: true, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, ExplainUnenrolledAccount: true, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, SecureClient: true, Event: "Stop"},
		{ManagedEnterprise: true, SecureClient: true, Event: "PreToolUse"},
	} {
		if agentQuarantineVersion(opts, sp) != 0 {
			t.Fatal("quarantine denied an ineligible event or deployment mode")
		}
	}
}

func TestAgentQuarantineDoesNotFailOpenAtAnswerDeadline(t *testing.T) {
	spec, _ := specFor("codex")
	answer := renderNoAnswer(Options{
		ManagedEnterprise:         true,
		SecureClient:              true,
		Event:                     "PreToolUse",
		quarantineFallbackVersion: 1,
	}, spec, "open")
	if !answer.blocked || !strings.Contains(string(answer.out), agentquarantine.Message) ||
		!strings.Contains(string(answer.out), `"permissionDecision":"deny"`) {
		t.Fatalf("deadline fallback was not a native quarantine denial: %q", answer.out)
	}
}

func TestAgentQuarantineRequiresMatchingProjectionVersion(t *testing.T) {
	for _, test := range []struct {
		name, marker, action string
		localVersion         int
		wantBlocked          bool
	}{
		{"v2 clears v2", "2", "allow", 2, false},
		{"v1 clears v1", "1", "allow", 1, false},
		{"v1 keeps v2 blocked", "1", "allow", 2, true},
		{"v2 keeps v1 blocked", "2", "allow", 1, true},
		{"missing marker keeps quarantine", "", "allow", 2, true},
		{"old Copilot block without a native denial keeps quarantine", "1", "block", 2, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				if test.marker != "" {
					header.Set(agentquarantine.CheckedHeader, test.marker)
				}
				return &http.Response{
					StatusCode: http.StatusOK, Header: header,
					Body: io.NopCloser(strings.NewReader(`{"action":"` + test.action + `"}`)), Request: req,
				}, nil
			}}
			result := run(t, "copilot", rt, func(opts *Options) {
				opts.Event, opts.ManagedEnterprise, opts.SecureClient = "preToolUse", true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(`{"sessionId":"session","toolName":"shell","toolArgs":{"command":"echo hi"}}`)
				opts.AgentQuarantined = func(_, _ string) (int, bool) { return test.localVersion, true }
			})
			if blocked := strings.Contains(result.stdout, agentquarantine.Message); result.code != 0 || blocked != test.wantBlocked ||
				blocked != strings.Contains(result.stdout, `"permissionDecision":"deny"`) {
				t.Fatalf("exit=%d, stdout=%q, stderr=%q", result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestAgentQuarantineUsesCursorAndCopilotNativeDecisions(t *testing.T) {
	const oldCopilotTool = `{"sessionId":"session","timestamp":1,"cwd":"/work","toolName":"shell","toolArgs":{"command":"echo hi"}}`
	for _, test := range []struct {
		name, connector, event, payload, wantEvent, wantOutput string
	}{
		{
			name: "Cursor prompt", connector: "cursor", payload: `{"hook_event_name":"beforeSubmitPrompt"}`,
			wantEvent: "beforeSubmitPrompt", wantOutput: `{"continue":false,"user_message":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Cursor tool", connector: "cursor", payload: `{"hook_event_name":"preToolUse"}`,
			wantEvent: "preToolUse", wantOutput: `{"permission":"deny","user_message":"AI Defense quarantined this agent.","agent_message":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Cursor tab file read", connector: "cursor", payload: `{"hook_event_name":"beforeTabFileRead"}`,
			wantEvent: "beforeTabFileRead", wantOutput: `{"permission":"deny"}`,
		},
		{
			name: "Cursor conflicting event", connector: "cursor",
			payload: `{"hook_event_name":"preToolUse","event":"PreToolUse"}`,
		},
		{
			name: "Cursor repeated event", connector: "cursor",
			payload: `{"hook_event_name":"preToolUse","hook_event_name":"preToolUse"}`,
		},
		{
			name: "Copilot CLI tool", connector: "copilot", event: "preToolUse", payload: oldCopilotTool,
			wantEvent: "preToolUse", wantOutput: `{"permissionDecision":"deny","permissionDecisionReason":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Copilot CLI permission", connector: "copilot", event: "permissionRequest", payload: oldCopilotTool,
			wantEvent: "permissionRequest", wantOutput: `{"behavior":"deny","interrupt":true,"message":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Copilot CLI prompt replacement is not a hard block", connector: "copilot",
			event: "userPromptTransformed", payload: `{"sessionId":"session","timestamp":1,"cwd":"/work","prompt":"Say hi"}`,
		},
		{
			name: "Copilot cannot choose the bound event from stdin", connector: "copilot",
			payload: `{"hook_event_name":"preToolUse"}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			lookups := 0
			configure := func(opts *Options) {
				opts.Event = test.event
				opts.ManagedEnterprise, opts.SecureClient = true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(test.payload)
				opts.AgentQuarantined = func(connector, event string) (int, bool) {
					lookups++
					if connector != test.connector || event != test.wantEvent {
						t.Fatalf("quarantine looked up %q/%q; want %q/%q", connector, event, test.connector, test.wantEvent)
					}
					return 2, true
				}
			}
			rt := &stubRT{err: errors.New("gateway unavailable")}
			result := run(t, test.connector, rt, configure)
			if test.wantOutput == "" {
				if lookups != 0 || strings.Contains(result.stdout, agentquarantine.Message) ||
					strings.Contains(result.stdout, `"deny"`) || strings.Contains(result.stdout, `"continue":false`) {
					t.Fatalf("ineligible event read quarantine or produced a denial: %d reads, output %q", lookups, result.stdout)
				}
				return
			}
			if rt.requests != 1 || lookups != 1 || result.code != 0 || strings.TrimSpace(result.stdout) != test.wantOutput {
				t.Fatalf("requests=%d projection reads=%d exit=%d, stdout=%q, stderr=%q", rt.requests, lookups, result.code, result.stdout, result.stderr)
			}
		})
	}
}
