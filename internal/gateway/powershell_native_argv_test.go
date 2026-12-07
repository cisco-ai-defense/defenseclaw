// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPowerShellPOSIXLegacyNativeArgvUnknownFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	commands := []string{`bash -lc 'printf "%s\n" "a\"b"'`}
	benignBackslash := `bash -c 'printf %s\n hello'`
	control := `bash -lc "$script"`
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			want, _ := route.decide(t, api, `C:\Users\current\repo`, control)
			for _, command := range commands {
				got, findings := route.decide(t, api, `C:\Users\current\repo`, command)
				if got != want || !strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT") {
					t.Errorf("%s %s %q: %s %v, want dynamic-body unknown %s", tier.name, route.name, command, got, findings, want)
				}
			}
			if got, findings := route.decide(t, api, `C:\Users\current\repo`, benignBackslash); got != "allow" {
				t.Errorf("%s %s benign backslash: %s %v, want allow", tier.name, route.name, got, findings)
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			decide := func(command string) (string, string) {
				body, err := json.Marshal(map[string]any{"hookName": event, "sessionId": tier.name + event + command,
					"timestamp": 1792671292481, "cwd": `C:\Users\current\repo`, "toolName": "powershell",
					"toolInput": map[string]any{"command": command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				return copilotJoinPost(t, api, event, string(body))
			}
			want, _ := decide(control)
			for _, command := range commands {
				got, result := decide(command)
				if got != want || !strings.Contains(result, "ACTION-COMPOUND-LIMIT") {
					t.Errorf("%s Copilot %s %q: %s %s, want dynamic-body unknown %s", tier.name, event, command, got, result, want)
				}
			}
			wantBenign := "allow"
			if tier.managed {
				wantBenign = "unconfirmed"
			}
			if got, result := decide(benignBackslash); got != wantBenign {
				t.Errorf("%s Copilot %s benign backslash: %s %s, want %s", tier.name, event, got, result, wantBenign)
			}
		}
	}
}
