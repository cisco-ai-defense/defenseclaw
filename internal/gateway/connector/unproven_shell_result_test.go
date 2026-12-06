// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import "testing"

// rel-1-0-6:GAP-0581: only a Codex shell result, whose outcome the contract
// never proves, is an unproven shell run. A proven Codex result (apply_patch,
// an MCP result), a Codex tool that is no shell, a proposal and every other
// connector are not.
func TestUnprovenShellResultIsOnlyACodexShellResult(t *testing.T) {
	codexResult := func(tool string, response interface{}) map[string]interface{} {
		return map[string]interface{}{
			"tool_name":     tool,
			"tool_input":    map[string]interface{}{"command": "make"},
			"tool_response": response,
		}
	}
	cases := []struct {
		name, connector, event string
		payload                map[string]interface{}
		want                   bool
	}{
		{"codex Bash result", "codex", "PostToolUse", codexResult("Bash", "ok\n"), true},
		{"codex Bash result with a structured response", "codex", "PostToolUse",
			codexResult("Bash", map[string]interface{}{"status": "success"}), true},
		{"codex exec_command result", "codex", "PostToolUse", codexResult("exec_command", "ok\n"), true},
		{"codex Bash proposal", "codex", "PreToolUse", codexResult("Bash", nil), false},
		{"codex apply_patch result is proven", "codex", "PostToolUse", codexResult("apply_patch", "Done"), false},
		{"codex MCP result is proven", "codex", "PostToolUse",
			codexResult("mcp__fs__read", map[string]interface{}{"content": []interface{}{}}), false},
		{"codex tool that is no shell", "codex", "PostToolUse", codexResult("web_search", "ok"), false},
		{"codex result with no tool name", "codex", "PostToolUse", map[string]interface{}{}, false},
		{"claude code Bash result is proven by its event", "claudecode", "PostToolUse",
			codexResult("Bash", map[string]interface{}{"status": "success"}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			contract := ResolveHookContract(tc.connector, "").Contract.ToolCallLifecycle
			if got := contract.UnprovenShellResult(tc.connector, tc.event, tc.payload); got != tc.want {
				t.Fatalf("UnprovenShellResult=%v want %v", got, tc.want)
			}
		})
	}
}
