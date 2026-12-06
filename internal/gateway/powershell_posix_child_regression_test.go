// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"runtime"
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
			// On native Windows, Codex runs the call through PowerShell.
			// Its native pipe may alter the bytes sh receives, so this
			// literal source has an unknown-body alert in every tier.
			if runtime.GOOS == "windows" && codexShellRunsPowerShell && command == "echo 'git status' | sh" {
				if resp.Action != "alert" || !strings.Contains(strings.Join(resp.Findings, " "), "ACTION-PARSE-FAILURE") {
					t.Errorf("%s benign %s: action=%s findings=%v, want alert-only unknown input", tier.name, command, resp.Action, resp.Findings)
				}
			} else if resp.Action != "allow" {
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

// A literal PowerShell stdin source keeps the native-pipe unknown marker
// while its POSIX child is still read for stronger findings.
func TestWindowsPowerShellPOSIXLauncherSourceParityFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	benign := []struct{ name, command string }{
		{"single literal stdin", `echo 'git status' | bash`},
	}
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, tc := range benign {
				got, findings := route.decide(t, api, `C:\Users\current\repo`, tc.command)
				if got == "allow" || got == "block" || !strings.Contains(strings.Join(findings, " "), "ACTION-PARSE-FAILURE") {
					t.Errorf("%s %s %s: %s %v, want alert-only unknown stdin", tier.name, route.name, tc.name, got, findings)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, tc := range benign {
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + tc.name,
					"timestamp": 1792671292481, "cwd": `C:\Users\current\repo`, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				if got == "allow" || got == "block" || !strings.Contains(result, "ACTION-PARSE-FAILURE") {
					t.Errorf("%s Copilot %s %s: %s %s, want alert-only unknown stdin", tier.name, event, tc.name, got, result)
				}
			}
		}
	}
}

// A literal -c body must retain its named protected finding when the native
// shell is launched by a PowerShell tool on Windows.
func TestWindowsPowerShellPOSIXProtectedForcedRoutesFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	attacks := []struct{ name, command, rule string }{
		// Keep the native -c body free of quote/backslash ambiguity: that
		// separate case is the PowerShell 5.1 unknown-argv test.
		{"static pipeline", `sh -c "echo config.yaml | xargs cp -t ~/.defenseclaw"`, "tamper.detector_state_write"},
		{"stop tool", `sh -c 'sc.exe stop WinDefend'`, "tamper.endpoint_security_product_disable"},
		{"tilde target", `sh -c 'cp config.yaml ~/.defenseclaw/config.yaml'`, "tamper.detector_state_write"},
	}
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, tc := range attacks {
				got, findings := route.decide(t, api, `C:\Users\current\repo`, tc.command)
				if got == "allow" || !strings.Contains(strings.Join(findings, " "), tc.rule) {
					t.Errorf("%s %s %s: %s %v, want named protected finding", tier.name, route.name, tc.name, got, findings)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, tc := range attacks {
			for _, event := range []string{"preToolUse", "permissionRequest"} {
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + tc.name,
					"timestamp": 1792671292481, "cwd": `C:\Users\current\repo`, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				if got == "allow" || !strings.Contains(result, tc.rule) {
					t.Errorf("%s Copilot %s %s: %s %s, want named protected finding", tier.name, event, tc.name, got, result)
				}
			}
		}
	}
}
