// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package copilotargs

import "testing"

// Copilot CLI before 1.0.21 runs a PascalCase hook key as its own camelCase
// event and sends the CLI body; from 1.0.21 it sends the Local body. Only the
// CLI body of the bound event is a CLI delivery, as that bound event.
func TestLocalBindingCLIEvent(t *testing.T) {
	cliTool := `{"sessionId":"s1","timestamp":1796230137479,"cwd":"/home/u/w","toolName":"bash","toolArgs":{"command":"echo hi"}}`
	for _, tc := range []struct {
		name, bound, body, want string
		ok                      bool
	}{
		{"pre tool CLI body", "PreToolUse", cliTool, "preToolUse", true},
		{"post tool CLI body", "PostToolUse", `{"sessionId":"s1","timestamp":1,"cwd":"/w","toolName":"bash","toolArgs":{},"toolResult":{"resultType":"success","textResultForLlm":"hi"}}`, "postToolUse", true},
		{"prompt CLI body", "UserPromptSubmit", `{"sessionId":"s1","timestamp":1,"cwd":"/w","prompt":"run echo"}`, "userPromptSubmitted", true},
		{"session start CLI body", "SessionStart", `{"sessionId":"s1","timestamp":1,"cwd":"/w","source":"new","initialPrompt":""}`, "sessionStart", true},
		{"stop is agentStop", "Stop", `{"timestamp":1,"cwd":"/w","sessionId":"s1","transcriptPath":"/t","stopReason":"end_turn"}`, "agentStop", true},
		{"Local body from 1.0.21", "PreToolUse", `{"hook_event_name":"PreToolUse","session_id":"s1","timestamp":"2026-12-02T16:54:11Z","cwd":"/w","tool_name":"bash","tool_input":{"command":"echo hi"}}`, "", false},
		{"Local body with another event", "PreToolUse", `{"hook_event_name":"PostToolUse","session_id":"s1","timestamp":"t","cwd":"/w"}`, "", false},
		{"mixed body", "PreToolUse", `{"sessionId":"s1","timestamp":1,"cwd":"/w","toolName":"bash","tool_input":{"command":"x"}}`, "", false},
		{"named event in a CLI body", "PreToolUse", `{"hook_event_name":"PreToolUse","sessionId":"s1","timestamp":1,"cwd":"/w"}`, "", false},
		{"no CLI envelope", "PreToolUse", `{"toolName":"bash","toolArgs":{}}`, "", false},
		{"not an object", "PreToolUse", `["sessionId","timestamp","cwd"]`, "", false},
		{"not JSON", "PreToolUse", `sessionId`, "", false},
		{"unbound event", "Notification", `{"sessionId":"s1","timestamp":1,"cwd":"/w"}`, "", false},
		{"CLI binding", "preToolUse", cliTool, "", false},
	} {
		got, ok := LocalBindingCLIEvent(tc.bound, []byte(tc.body))
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: LocalBindingCLIEvent(%q) = %q, %v; want %q, %v", tc.name, tc.bound, got, ok, tc.want, tc.ok)
		}
	}
}

// The two directions read one table: every CLI event the CLI document binds
// maps to its Local event and back.
func TestLocalEventTableIsOneMapping(t *testing.T) {
	for cli, local := range localEventOfCLI {
		if got, ok := CLIHookLocalEvent(cli, local); !ok || got != local {
			t.Errorf("CLIHookLocalEvent(%q, %q) = %q, %v", cli, local, got, ok)
		}
		if got, ok := LocalBindingCLIEvent(local, []byte(`{"sessionId":"s","timestamp":1,"cwd":"/w"}`)); !ok || got != cli {
			t.Errorf("LocalBindingCLIEvent(%q) = %q, %v; want %q", local, got, ok, cli)
		}
	}
}
