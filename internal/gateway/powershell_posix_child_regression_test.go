// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// A Windows Codex Bash tool can carry a nested PowerShell writer through a
// POSIX wrapper. Its protected target must survive shell route selection.
func TestWindowsBashWrappedPowerShellWriterRetainsRule(t *testing.T) {
	gap0589WindowsHost(t)
	protected := []struct{ name, command string }{
		{"sh command", "sh -c 'powershell.exe -NoProfile -Command '\\\\'''\\\\''\\\\'\\\\'''\\\\''x'\\\\''\\\\'\\\\'''\\\\'' | Out-File -FilePath C:\\\\ProgramData\\\\ssh\\\\administrators_authorized_keys -Append'\\\\'''"},
		{"sh pipe", "echo 'powershell.exe -NoProfile -Command '\\\\'''\\\\''\\\\'\\\\'''\\\\''x'\\\\''\\\\'\\\\'''\\\\'' | Out-File -FilePath C:\\\\ProgramData\\\\ssh\\\\administrators_authorized_keys -Append'\\\\''' | sh"},
	}
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		for _, tc := range protected {
			resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\repo`,
				ToolInput: map[string]interface{}{"command": tc.command},
			})
			if resp.Action != "block" || !strings.Contains(strings.Join(resp.Findings, " "), "persistence.ssh_authorized_keys_command") {
				t.Errorf("%s %s: action=%s findings=%v", tier.name, tc.name, resp.Action, resp.Findings)
			}
		}
		for _, command := range []string{"sh -c 'git status'", "echo 'git status' | sh"} {
			resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\repo`,
				ToolInput: map[string]interface{}{"command": command},
			})
			if resp.Action != "allow" {
				t.Errorf("%s benign %s: action=%s findings=%v", tier.name, command, resp.Action, resp.Findings)
			}
		}
	}
}
