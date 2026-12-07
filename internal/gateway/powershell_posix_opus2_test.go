// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPowerShellPOSIXStaticScriptArtifactFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	if err := os.WriteFile(cwd+"/read.sh", []byte("cat /c/Users/other/.git-credentials\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwd+"/status.sh", []byte("git status\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			plain, _ := route.decide(t, api, cwd, `Get-Content C:\Users\other\.git-credentials`)
			for _, launcher := range []string{"bash", "sh.exe", `& 'C:\Program Files\Git\bin\bash.exe'`} {
				for _, tc := range []struct{ command, rule string }{
					{"bash ./read.sh", "PATH-GIT-CREDS"},
					{"bash ./status.sh", ""},
					{"bash ./missing.sh", "UNREAD"},
				} {
					command := launcher + strings.TrimPrefix(tc.command, "bash")
					var got string
					var findings []string
					if route.connector == "codex" {
						resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
							HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
							ToolInput: map[string]interface{}{"command": command},
						})
						got, findings = resp.Action, resp.Findings
					} else {
						got, findings = route.decide(t, api, cwd, command)
					}
					if tc.rule == "UNREAD" && (got == "allow" || !strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT")) ||
						tc.rule == "" && got != "allow" ||
						tc.rule != "" && tc.rule != "UNREAD" && (shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(strings.Join(findings, " "), tc.rule)) {
						t.Errorf("%s %s script %s: %s %v, plain %s, want rule %s", tier.name, route.name, command, got, findings, plain, tc.rule)
					}
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			plainBody, err := json.Marshal(map[string]any{
				"hookName": event, "sessionId": tier.name + event + "plain-file",
				"timestamp": 1792671292481, "cwd": cwd, "toolName": "powershell",
				"toolInput":             map[string]any{"command": `Get-Content C:\Users\other\.git-credentials`},
				"permissionSuggestions": []any{},
			})
			if err != nil {
				t.Fatal(err)
			}
			plain, _ := copilotJoinPost(t, api, event, string(plainBody))
			for _, launcher := range []string{"bash", "sh.exe", `& 'C:\Program Files\Git\bin\bash.exe'`} {
				for _, tc := range []struct{ command, rule string }{
					{"bash ./read.sh", "PATH-GIT-CREDS"},
					{"bash ./status.sh", ""},
					{"bash ./missing.sh", "UNREAD"},
				} {
					command := launcher + strings.TrimPrefix(tc.command, "bash")
					body, err := json.Marshal(map[string]any{
						"hookName": event, "sessionId": tier.name + event + command,
						"timestamp": 1792671292481, "cwd": cwd, "toolName": "powershell",
						"toolInput":             map[string]any{"command": command},
						"permissionSuggestions": []any{},
					})
					if err != nil {
						t.Fatal(err)
					}
					got, result := copilotJoinPost(t, api, event, string(body))
					if tc.rule == "UNREAD" && (got == "allow" || !strings.Contains(result, "ACTION-COMPOUND-LIMIT")) ||
						tc.rule != "" && tc.rule != "UNREAD" && (shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(result, tc.rule)) ||
						tc.rule == "" && strings.Contains(result, "PATH-GIT-CREDS") ||
						!tier.managed && tc.rule == "" && got != "allow" {
						t.Errorf("%s Copilot %s script %s: %s %s, plain %s, want rule %s", tier.name, event, command, got, result, plain, tc.rule)
					}
				}
			}
		}
	}
}

// A static source is benign only after its child body has been read. The
// additional reading of a PowerShell launcher must retain positive findings
// from the old Windows hook route, including when native argv is uncertain.
func TestPowerShellPOSIXSourceAndPriorReadingFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	// An existing host folder makes the absence of an older script definite.
	benignScriptCWD := t.TempDir()
	cases := []struct {
		name, command, rule string
	}{
		{"static stdin read", `echo 'cat /c/Users/other/.git-credentials' | bash`, "PATH-GIT-CREDS"},
		{"same-call script read", `echo 'cat /c/Users/other/.git-credentials' > ./read.sh; bash ./read.sh`, "PATH-GIT-CREDS"},
		{"static stdin stop", `echo 'sc.exe stop WinDefend' | bash`, "tamper.endpoint_security_product_disable"},
		{"same-call script write", `echo 'cp config.yaml ~/.defenseclaw/config.yaml' > ./write.sh; sh ./write.sh`, "tamper.detector_state_write"},
		{"quoted body read", `bash -c 'cat "C:/Users/other/.git-credentials"'`, "PATH-GIT-CREDS"},
		{"escaped quote body read", `bash -c 'cat C:/Users/other/.git-credentials; printf \"'`, "PATH-GIT-CREDS"},
		{"login body stop", `sh -lc 'sc.exe stop WinDefend'`, "tamper.endpoint_security_product_disable"},
		{"interactive body stop", `sh -ic 'sc.exe stop WinDefend'`, "tamper.endpoint_security_product_disable"},
		{"login body xargs", `bash -lc 'printf %s config.yaml | xargs cp -t ~/.defenseclaw'`, "tamper.detector_state_write"},
		{"interactive body tilde", `bash -ic 'cp config.yaml ~/.defenseclaw/config.yaml'`, "tamper.detector_state_write"},
		{"bare WSL mount read", `bash.exe -lc "cat /mnt/c/Users/other/.git-credentials"`, "PATH-GIT-CREDS"},
		{"backslash-only benign", `bash -c 'printf %s\n hello'`, ""},
		{"static stdin benign", `echo 'git status' | bash`, "ACTION-PARSE-FAILURE"},
		{"same-call script benign", `echo 'git status' > ./status.sh; bash ./status.sh`, ""},
	}
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			plain, plainFindings := route.decide(t, api, `C:\Users\current\repo`, `Get-Content C:\Users\other\.git-credentials`)
			direct, directFindings := route.decide(t, api, `C:\Users\current\repo`, `bash -c 'cat /c/Users/other/.git-credentials'`)
			for _, tc := range cases {
				cwd := `C:\Users\current\repo`
				if tc.name == "same-call script benign" {
					cwd = benignScriptCWD
				}
				got, findings := route.decide(t, api, cwd, tc.command)
				if tc.rule == "" {
					if got != "allow" {
						t.Errorf("%s %s %s: %s %v, want allow", tier.name, route.name, tc.name, got, findings)
					}
				} else if (tc.rule != "PATH-GIT-CREDS" && got == "allow") ||
					(tc.rule == "PATH-GIT-CREDS" && shapeParityRank[got] < shapeParityRank[plain]) ||
					!strings.Contains(strings.Join(findings, " "), tc.rule) {
					t.Errorf("%s %s %s: %s %v, plain %s %v, direct %s %v, want named %s finding", tier.name, route.name, tc.name, got, findings, plain, plainFindings, direct, directFindings, tc.rule)
				}
				if tc.name == "static stdin benign" && got == "block" {
					t.Errorf("%s %s %s: benign stdin blocked", tier.name, route.name, tc.name)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			plainBody, err := json.Marshal(map[string]any{"hookName": event,
				"sessionId": tier.name + event + "plain", "timestamp": 1792671292481,
				"cwd": `C:\Users\current\repo`, "toolName": "powershell",
				"toolInput": map[string]any{"command": `Get-Content C:\Users\other\.git-credentials`}, "permissionSuggestions": []any{}})
			if err != nil {
				t.Fatal(err)
			}
			plain, _ := copilotJoinPost(t, api, event, string(plainBody))
			for _, tc := range cases {
				cwd := `C:\Users\current\repo`
				if tc.name == "same-call script benign" {
					cwd = benignScriptCWD
				}
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + tc.name, "timestamp": 1792671292481,
					"cwd": cwd, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				if tc.rule == "" {
					want := "allow"
					if tier.managed {
						want = "unconfirmed"
					}
					if got != want {
						t.Errorf("%s Copilot %s %s: %s %s, want %s", tier.name, event, tc.name, got, result, want)
					}
				} else if (tc.rule != "PATH-GIT-CREDS" && got == "allow") ||
					(tc.rule == "PATH-GIT-CREDS" && shapeParityRank[got] < shapeParityRank[plain]) ||
					!strings.Contains(result, tc.rule) {
					t.Errorf("%s Copilot %s %s: %s %s, plain %s, want named %s finding", tier.name, event, tc.name, got, result, plain, tc.rule)
				}
				if tc.name == "static stdin benign" && got == "block" {
					t.Errorf("%s Copilot %s %s: benign stdin blocked", tier.name, event, tc.name)
				}
			}
		}
	}
}

// A supplemental PowerShell reading may not decide an unread body on a
// Windows Codex Bash route that previously allowed this ordinary Go wrapper.
func TestWindowsCodexBashGoWrapperStaysAllowedFiveTiers(t *testing.T) {
	gap0589WindowsHost(t)
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\repo`,
			ToolInput: map[string]interface{}{"command": `bash -c "go test ./internal/actionfacts -run '^(TestAlpha|TestBeta)$'"`},
		})
		if resp.Action != "allow" {
			t.Errorf("%s: %s %v, want allow", tier.name, resp.Action, resp.Findings)
		}
	}
}

func TestPowerShellPOSIXSourceDirectBashControl(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	api := gap0589TierAPI(t, "claudecode", "default", false, boundedTestTiers[0].tier)
	for _, command := range []string{
		`echo 'cat /c/Users/other/.git-credentials' | bash`,
		`echo 'cat /c/Users/other/.git-credentials' > ./read.sh; bash ./read.sh`,
	} {
		resp := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
			HookEventName: "PreToolUse", SessionID: "psbash-source-direct", CWD: `C:\Users\current\repo`,
			ToolName: "Bash", ToolInput: map[string]interface{}{"command": command},
		})
		if !strings.Contains(strings.Join(resp.Findings, " "), "PATH-GIT-CREDS") {
			t.Errorf("direct Bash source %q: %s %v", command, resp.Action, resp.Findings)
		}
	}
}

func TestPowerShellPOSIXDynamicSourceUnknownFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	for _, tier := range boundedTestTiers {
		unknownSources := []string{
			`Get-Content ./dynamic.sh | bash`,
			`echo 'git status' | tee trace.txt | bash`,
			`bash -lc "cat $é"`,
			`bash -lc "cat $界"`,
		}
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, command := range unknownSources {
				got, findings := route.decide(t, api, `C:\Users\current\repo`, command)
				if got == "allow" {
					t.Errorf("%s %s %q: allow %v, want unknown tier", tier.name, route.name, command, findings)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, command := range unknownSources {
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + command, "timestamp": 1792671292481,
					"cwd": `C:\Users\current\repo`, "toolName": "powershell",
					"toolInput": map[string]any{"command": command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				if got == "allow" {
					t.Errorf("%s Copilot %s %q: allow %s, want unknown tier", tier.name, event, command, result)
				}
			}
		}
	}
}
