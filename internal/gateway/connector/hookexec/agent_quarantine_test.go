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
						o.AgentQuarantined = func(registeredConnector, boundEvent string) bool {
							if registeredConnector != connector || boundEvent != event {
								t.Fatalf("quarantine looked up %q/%q", registeredConnector, boundEvent)
							}
							return registeredConnector == target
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
	check := func(connector, event string) bool {
		t.Fatalf("unexpected quarantine check for %s/%s", connector, event)
		return true
	}
	for _, opts := range []Options{
		{AgentQuarantined: check, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, ManagedStandalone: true, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, ExplainUnenrolledAccount: true, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, SecureClient: true, Event: "Stop"},
		{ManagedEnterprise: true, SecureClient: true, Event: "PreToolUse"},
	} {
		if agentIsQuarantined(opts, sp) {
			t.Fatal("quarantine denied an ineligible event or deployment mode")
		}
	}
}

func TestAgentQuarantineDoesNotFailOpenAtAnswerDeadline(t *testing.T) {
	spec, _ := specFor("codex")
	answer := renderNoAnswer(Options{
		ManagedEnterprise:  true,
		SecureClient:       true,
		Event:              "PreToolUse",
		quarantineFallback: true,
	}, spec, "open")
	if !answer.blocked || !strings.Contains(string(answer.out), agentquarantine.Message) ||
		!strings.Contains(string(answer.out), `"permissionDecision":"deny"`) {
		t.Fatalf("deadline fallback was not a native quarantine denial: %q", answer.out)
	}
}
