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

// A literal POSIX child that the PowerShell reader cannot finish must keep
// the previous POSIX effect reading on the Windows inspect route.
func TestWindowsPOSIXChildRetainsStaticPipelineProtectedWrite(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	home := `C:\Users\current`
	det111SetFlavor(t, true, home)
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		inspect := func(command string) string {
			return det111Send(handlers["openclaw"], shapeParityCall{
				name: "inspect-oc", conn: "openclaw", route: shapeParityInspectRoute,
				body: map[string]any{"tool": "exec", "connector": "openclaw", "args": map[string]any{
					"command": command, "workdir": home + `\proj`,
				}},
			}, pack.managed)
		}
		attack := `sh -c 'printf '\''%s\n'\'' config.yaml | xargs cp -t ~/.defenseclaw'`
		got := inspect(attack)
		want := "alert CRITICAL"
		if pack.name == "strict" || pack.name == "managed-strict" {
			want = "block CRITICAL"
		}
		if !strings.HasPrefix(got, want) || !strings.Contains(strings.ToLower(got), "tamper.detector_state_write") {
			t.Errorf("%s protected static child: %s, want %s named state-write finding", pack.name, got, want)
		}
		benign := `sh -c 'printf '\''%s\n'\'' config.yaml | xargs cp -t ~/proj/src'`
		if got := inspect(benign); !strings.HasPrefix(got, "allow") {
			t.Errorf("%s ordinary static child: %s, want allow", pack.name, got)
		}
	}
}
