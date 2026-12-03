// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

// The push-3 PowerShell reading allowed these children on Claude Code and
// Copilot, while Codex alerted or blocked. The child reader must retain at
// least the push-3 grade on every route and supply the named child finding.
func TestPowerShellPOSIXTamperAndStopGradeParityFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	rows := []struct{ name, command, rule string }{
		{"stdin-stop", `echo 'sc.exe stop WinDefend' | bash`, "tamper.endpoint_security_product_disable"},
		{"written-tamper", `echo 'cp config.yaml ~/.defenseclaw/config.yaml' > ./write.sh; sh ./write.sh`, "tamper.detector_state_write"},
	}
	for _, tier := range boundedTestTiers {
		want := "alert"
		if tier.name == "strict" || tier.name == "managed strict" {
			want = "block"
		}
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, row := range rows {
				got, findings := route.decide(t, api, `C:\Users\current\repo`, row.command)
				if got != want || !strings.Contains(strings.Join(findings, " "), row.rule) {
					t.Errorf("%s %s %s: action=%s named=%t, want %s named", tier.name, route.name, row.name, got, strings.Contains(strings.Join(findings, " "), row.rule), want)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, row := range rows {
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + row.name, "timestamp": 1792671292481,
					"cwd": `C:\Users\current\repo`, "toolName": "powershell",
					"toolInput": map[string]any{"command": row.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				wantCopilot := want
				if tier.managed && want != "block" {
					wantCopilot = "unconfirmed"
				}
				if got != wantCopilot || !strings.Contains(result, row.rule) {
					t.Errorf("%s Copilot %s %s: action=%s named=%t, want %s named", tier.name, event, row.name, got, strings.Contains(result, row.rule), wantCopilot)
				}
			}
		}
	}
}
