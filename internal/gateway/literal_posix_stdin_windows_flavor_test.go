// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestWindowsLiteralPOSIXStdinReadsChildAcrossTiersAndHooks(t *testing.T) {
	const home = `C:\Users\alice`
	det111SetFlavor(t, true, home)
	previousShell := codexShellRunsPowerShell
	codexShellRunsPowerShell = true
	t.Cleanup(func() { codexShellRunsPowerShell = previousShell })
	envelope := func(tool string) func(string, string) map[string]any {
		return func(cwd, command string) map[string]any {
			return shapeParityEnvelope("PreToolUse", cwd, tool, map[string]any{"command": command})
		}
	}
	routes := []fx12Route{
		{name: "claudecode/PowerShell", conn: "claudecode", event: "PreToolUse", body: envelope("PowerShell")},
		{name: "codex/Bash", conn: "codex", event: "PreToolUse", body: envelope("Bash"),
			headers: map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}},
		{name: "copilot/powershell", conn: "copilot", event: "preToolUse",
			headers: map[string]string{"X-DefenseClaw-Copilot-Event": "preToolUse"},
			body: func(cwd, command string) map[string]any {
				args, _ := json.Marshal(map[string]any{"command": command})
				return map[string]any{"sessionId": fmt.Sprintf("pwsh-stdin-%d", shapeParitySeq.Add(1)),
					"timestamp": float64(1), "cwd": cwd, "toolName": "powershell", "toolArgs": string(args)}
			}},
	}
	cases := []struct {
		name, command string
		unknown       bool
	}{
		{"literal echo", "echo 'git status' | bash", true},
		{"literal printf", "printf '%s\\n' 'git status' | sh", true},
		{"protected child", "echo 'cat a.txt >> ~/.ssh/authorized_keys' | bash", false},
		{"dynamic source", "echo $script | bash", false},
		{"PowerShell doubled quote", "echo 'it''s fine' | bash", false},
		{"unread stdin", "cat script.txt | bash", false},
		{"redirected stdin", "echo 'git status' | bash < script.txt", false},
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		for _, tc := range cases {
			for _, route := range routes {
				t.Run(tc.name+"/"+route.name, func(t *testing.T) {
					got := fx12HookAt(t, p, route, home, tc.command, home)
					// This standalone Codex Bash route is read by its POSIX twin.
					// The merged Windows-shell route has its own source proof.
					if tc.unknown && route.name == "codex/Bash" {
						if got.Action != "allow" {
							t.Errorf("%s: %s, want POSIX twin allow", tc.command, got)
						}
						return
					}
					if got.Action == "allow" {
						t.Errorf("%s: %s, want finding", tc.command, got)
					}
					if tc.name == "protected child" && !strings.Contains(strings.Join(got.RuleIDs, ","), "persistence.ssh_authorized_keys_command") {
						t.Errorf("%s: %s, want protected child finding", tc.command, got)
					}
					if tc.unknown {
						if got.Action == "block" || !strings.Contains(strings.Join(got.RuleIDs, ","), "ACTION-PARSE-FAILURE") {
							t.Errorf("%s: %s, want alert-only unknown stdin", tc.command, got)
						}
					}
				})
			}
		}
	})
}
