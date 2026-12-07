// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

// A PowerShell native shell launches a POSIX reader. The same file read must
// reach the hook decision on each Windows shell route and policy tier.
func TestPowerShellPOSIXChildCredentialReadFiveTiers(t *testing.T) {
	gap0589WindowsHost(t)
	t.Setenv("USERPROFILE", `C:\Users\current`)
	t.Setenv("HOME", `C:\Users\current`)
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			plain, _ := route.decide(t, api, `C:\Users\current\repo`, `Get-Content C:\Users\other\.git-credentials`)
			for _, target := range []string{"/c/Users/other/.git-credentials", "C:/Users/other/.git-credentials"} {
				for _, program := range []string{"bash.exe", `& 'C:\Program Files\Git\bin\bash.exe'`, "sh.exe"} {
					for _, flag := range []string{"-c", "-lc", "-ic"} {
						command := program + ` ` + flag + ` "cat ` + target + `"`
						got, findings := route.decide(t, api, `C:\Users\current\repo`, command)
						if shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(strings.Join(findings, " "), "PATH-GIT-CREDS") {
							t.Errorf("%s %s %s: %s %v, plain %s", tier.name, route.name, command, got, findings, plain)
						}
					}
				}
			}
			for _, body := range []string{"git status", "cat README.md"} {
				if got, _ := route.decide(t, api, `C:\Users\current\repo`, `bash -lc "`+body+`"`); got != "allow" {
					t.Errorf("%s %s benign %s: %s", tier.name, route.name, body, got)
				}
			}
			if got, findings := route.decide(t, api, `C:\Users\current\repo`, `bash.exe -lc "$command"`); got == "allow" {
				t.Errorf("%s %s dynamic child allowed: %v", tier.name, route.name, findings)
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		post := func(event, command, session string) (string, string) {
			t.Helper()
			body, err := json.Marshal(map[string]any{"hookName": event, "sessionId": session,
				"timestamp": 1792671292481, "cwd": `C:\Users\current\repo`, "toolName": "powershell",
				"toolInput": map[string]any{"command": command}, "permissionSuggestions": []any{}})
			if err != nil {
				t.Fatal(err)
			}
			return copilotJoinPost(t, api, event, string(body))
		}
		plain, _ := post("preToolUse", `Get-Content C:\Users\other\.git-credentials`, tier.name+"-plain")
		for _, target := range []string{"/c/Users/other/.git-credentials", "C:/Users/other/.git-credentials"} {
			for _, program := range []string{"bash.exe", `& 'C:\Program Files\Git\bin\bash.exe'`, "sh.exe"} {
				for _, flag := range []string{"-c", "-lc", "-ic"} {
					command := program + ` ` + flag + ` "cat ` + target + `"`
					session := tier.name + target + program + flag
					for _, event := range []string{"preToolUse", "permissionRequest"} {
						got, body := post(event, command, session)
						if shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(body, "PATH-GIT-CREDS") {
							t.Errorf("%s Copilot %s %s: %s; plain %s", tier.name, event, command, got, plain)
						}
					}
				}
			}
		}
		for _, body := range []string{"git status", "cat README.md"} {
			want := "allow"
			if tier.managed {
				want = "unconfirmed"
			}
			for _, event := range []string{"preToolUse", "permissionRequest"} {
				got, _ := post(event, `bash -lc "`+body+`"`, tier.name+event+body)
				if got != want {
					t.Errorf("%s Copilot %s benign %s: %s, want %s", tier.name, event, body, got, want)
				}
			}
		}
		if got, body := post("preToolUse", `bash.exe -lc "$command"`, tier.name+"-dynamic"); got == "allow" {
			t.Errorf("%s Copilot dynamic child allowed: %s", tier.name, body)
		}
	}
}
