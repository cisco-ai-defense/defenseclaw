// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

func TestAgentQuarantineBeforeOversizedFallback(t *testing.T) {
	const codexContract = "codex-hooks-v4"
	for _, tc := range []struct {
		name, connector, boundEvent, contract, fields, want string
	}{
		{"Codex tool from protected event", "codex", "PreToolUse", codexContract, "", `"permissionDecision":"deny"`},
		{"Codex prompt from protected event", "codex", "UserPromptSubmit", codexContract, `"hook_event_name":"Stop",`, `"decision":"block"`},
		{"Codex unknown contract", "codex", "PreToolUse", "unrecognized", `"hook_event_name":"PreToolUse",`, ""},
		{"Codex lifecycle binding", "codex", "Stop", codexContract, `"hook_event_name":"PreToolUse",`, ""},
		{"Claude unbound tool", "claudecode", "", "", `"hook_event_name":"PreToolUse",`, `"permissionDecision":"deny"`},
		{"Claude unbound prompt", "claudecode", "", "", `"hook_event_name":"UserPromptSubmit",`, `"decision":"block"`},
		{"Claude bound prompt", "claudecode", "UserPromptSubmit", "", "", `"decision":"block"`},
		{"Cursor import with a bound Claude event", "claudecode", "PreToolUse", "", `"hook_event_name":"PreToolUse","cursor_version":"3.10.17",`, ""},
		{"Cursor import without a bound Claude event", "claudecode", "", "", `"hook_event_name":"PreToolUse","cursor_version":"3.10.17",`, ""},
		{"Claude missing event", "claudecode", "", "", "", ""},
		{"Claude lifecycle event", "claudecode", "", "", `"hook_event_name":"Stop",`, ""},
		{"Claude duplicate event", "claudecode", "", "", `"hook_event_name":"Stop","hook_event_name":"PreToolUse",`, ""},
		{"Claude conflicting event aliases", "claudecode", "", "", `"hook_event_name":"PreToolUse","event":"Stop",`, ""},
		{"Claude malformed event", "claudecode", "", "", `"hook_event_name":123,"event":"PreToolUse",`, ""},
		{"Cursor prompt from canonical event", "cursor", "", "", `"hook_event_name":"beforeSubmitPrompt",`, `"continue":false`},
		{"Cursor tool from canonical event", "cursor", "", "", `"hook_event_name":"preToolUse",`, `"permission":"deny"`},
		{"Cursor conflicting event casing", "cursor", "", "", `"hook_event_name":"beforeSubmitPrompt","event":"BeforeSubmitPrompt",`, ""},
		{"Copilot from protected tool event", "copilot", "preToolUse", "", "", `"permissionDecision":"deny"`},
		{"Copilot from protected permission event", "copilot", "permissionRequest", "", "", `"behavior":"deny"`},
		{"Copilot cannot choose an event from its body", "copilot", "", "", `"hook_event_name":"preToolUse",`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := ok(`{"action":"allow"}`)
			result := run(t, tc.connector, rt, func(o *Options) {
				o.Event = tc.boundEvent
				o.HookContractID = tc.contract
				o.ManagedEnterprise = true
				o.SecureClient = true
				o.MaxBody = 128
				token := "authenticated-token"
				o.AuthenticatedManagedToken = &token
				o.Stdin = strings.NewReader(`{` + tc.fields + `"tool_input":"` + strings.Repeat("x", 256) + `"}`)
				o.AgentQuarantined = func(_, _ string) (int, bool) { return 2, true }
			})
			if result.code != 0 || rt.requests != 0 {
				t.Fatalf("exit = %d, gateway requests = %d", result.code, rt.requests)
			}
			gotQuarantine := strings.Contains(result.stdout, agentquarantine.Message)
			if tc.want == "" {
				if gotQuarantine {
					t.Fatalf("ordinary fallback was replaced: %q", result.stdout)
				}
			} else if !gotQuarantine || !strings.Contains(result.stdout, tc.want) {
				t.Fatalf("expected native quarantine %q, got %q", tc.want, result.stdout)
			}
		})
	}
}
