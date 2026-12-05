// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

// A WSL Bash executable maps its /mnt drive mount to the Windows drive;
// Git Bash uses a different mount layout and keeps the same literal ordinary.
func TestPowerShellWSLDriveMountCredentialReadFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	commands := []struct {
		name, command string
		protected     bool
	}{
		{"system32 WSL", `& 'C:\Windows\System32\bash.exe' -lc "cat /mnt/c/Users/other/.git-credentials"`, true},
		{"sysnative WSL", `& 'C:\Windows\Sysnative\bash.exe' -lc "cat /mnt/c/Users/other/.git-credentials"`, true},
		{"Git Bash ordinary mount", `& 'C:\Program Files\Git\bin\bash.exe' -lc "cat /mnt/c/Users/other/.git-credentials"`, false},
	}
	for _, tier := range boundedTestTiers {
		codex := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		for _, command := range []string{
			`bash -lc "cat /mnt/c/Users/other/.git-credentials"`,
			`bash.exe -lc "cat /mnt/c/Users/other/.git-credentials"`,
		} {
			response := codex.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
				ToolInput: map[string]interface{}{"command": command},
			})
			if response.Action == "allow" || !strings.Contains(strings.Join(response.Findings, " "), "PATH-GIT-CREDS") {
				t.Errorf("%s Codex Bash WSL mount %q: %s %v", tier.name, command, response.Action, response.Findings)
			}
		}
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, tc := range commands {
				got, findings := route.decide(t, api, `C:\Users\current\repo`, tc.command)
				named := strings.Contains(strings.Join(findings, " "), "PATH-GIT-CREDS")
				if tc.protected && (got == "allow" || !named) || !tc.protected && got != "allow" {
					t.Errorf("%s %s %s: %s %v, protected=%v", tier.name, route.name, tc.name, got, findings, tc.protected)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, tc := range commands {
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + tc.name,
					"timestamp": 1792671292481, "cwd": `C:\Users\current\repo`, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				named := strings.Contains(result, "PATH-GIT-CREDS")
				if tc.protected && (got == "allow" || !named) || !tc.protected && got != "allow" && got != "unconfirmed" {
					t.Errorf("%s Copilot %s %s: %s %s, protected=%v", tier.name, event, tc.name, got, result, tc.protected)
				}
			}
		}
	}
}
