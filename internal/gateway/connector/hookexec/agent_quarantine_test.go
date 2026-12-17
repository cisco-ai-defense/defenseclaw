// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"strings"
	"testing"
)

func TestAgentQuarantineDeniesOnlyTheRegisteredTargetBeforeGateway(t *testing.T) {
	for _, target := range []string{"claudecode", "codex"} {
		for _, connector := range []string{"claudecode", "codex"} {
			for _, event := range []string{"UserPromptSubmit", "PreToolUse"} {
				t.Run(target+"/"+connector+"/"+event, func(t *testing.T) {
					rt := ok(`{"action":"allow"}`)
					result := run(t, connector, rt, func(o *Options) {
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
					})
					if connector != target {
						if rt.requests != 1 || strings.Contains(result.stdout, agentQuarantineMessage) {
							t.Fatalf("untargeted hook made %d gateway requests, output %q", rt.requests, result.stdout)
						}
						return
					}
					wantDecision := `"decision":"block"`
					if event == "PreToolUse" {
						wantDecision = `"permissionDecision":"deny"`
					}
					if rt.requests != 0 || result.code != 0 || !strings.Contains(result.stdout, wantDecision) ||
						!strings.Contains(result.stdout, agentQuarantineMessage) {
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
		if _, denied := denyQuarantinedAgent(opts, sp); denied {
			t.Fatal("quarantine denied an ineligible event or deployment mode")
		}
	}
}
