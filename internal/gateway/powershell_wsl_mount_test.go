// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsCodexBashDirectScriptWSLMountFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	for _, tc := range []struct {
		name, body, wantRule string
		unknown              bool
	}{
		{"protected", "#!/bin/sh\ncat /mnt/c/Users/other/.git-credentials\n", "PATH-GIT-CREDS", false},
		{"benign git status", "#!/bin/sh\ngit status\n", "", false},
		{"benign README read", "#!/bin/sh\ncat README.md\n", "", false},
		{"benign WSL README read", "#!/bin/sh\ncat /mnt/c/Users/current/repo/README.md\n", "", false},
		{"dynamic child unknown", "#!/bin/sh\ncmd=\"$RUNTIME_CMD\"\nsh -c \"$cmd\"\n", "ACTION-COMPOUND-LIMIT", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			if err := os.WriteFile(filepath.Join(cwd, "read.sh"), []byte(tc.body), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, tier := range boundedTestTiers {
				api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
				payload, err := json.Marshal(map[string]any{
					"session_id": tier.name + tc.name, "hook_event_name": "PreToolUse",
					"cwd": cwd, "permission_mode": "default", "tool_name": "Bash",
					"tool_use_id": tier.name + tc.name, "model": "x", "turn_id": tier.name,
					"tool_input": map[string]any{"command": `bash -lc ./read.sh`},
				})
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequest(http.MethodPost, "/api/v1/codex/hook", strings.NewReader(string(payload)))
				request.Header.Set("Content-Type", "application/json")
				setTestCodexHookBinding(request, "PreToolUse", defaultTestCodexHookContract)
				recorder := httptest.NewRecorder()
				api.handleAgentHook("codex").ServeHTTP(recorder, request)
				response := recorder.Body.String()
				action := hookConfigAction(response)
				wantBlock := tier.name == "strict" || tier.name == "managed strict"
				switch {
				case tc.unknown:
					if !strings.Contains(response, tc.wantRule) || (action == "block") != wantBlock {
						t.Errorf("%s %s direct WSL script: action=%s unknown=%t", tier.name, tc.name,
							action, strings.Contains(response, tc.wantRule))
					}
				case tc.wantRule != "":
					if !strings.Contains(response, tc.wantRule) {
						t.Errorf("%s %s direct WSL script: action=%s protected=%t", tier.name, tc.name,
							action, strings.Contains(response, tc.wantRule))
					}
				default:
					if action == "block" || strings.Contains(response, "PATH-GIT-CREDS") ||
						strings.Contains(response, "ACTION-COMPOUND-LIMIT") || strings.Contains(response, "ACTION-PARSE-FAILURE") {
						t.Errorf("%s %s direct WSL script: action=%s protected=%t unknown=%t parseFailure=%t",
							tier.name, tc.name, action, strings.Contains(response, "PATH-GIT-CREDS"),
							strings.Contains(response, "ACTION-COMPOUND-LIMIT"), strings.Contains(response, "ACTION-PARSE-FAILURE"))
					}
				}
			}
		})
	}
}

func TestWindowsCodexBashPresentProgramPreservesFollowingCredentialReadFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "build.sh"), []byte("#!/bin/sh\ngit status\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		baseline := api.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd,
			ToolInput: map[string]interface{}{"command": `bash -lc 'cat ~/.aws/credentials'`},
		})
		withProgram := api.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd,
			ToolInput: map[string]interface{}{"command": `bash -lc './build.sh && cat ~/.aws/credentials'`},
		})
		t.Logf("%s baseline=%s/%s with-program=%s/%s", tier.name,
			baseline.Action, baseline.Severity, withProgram.Action, withProgram.Severity)
		if shapeParityRank[withProgram.Action] < shapeParityRank[baseline.Action] ||
			guardrailSeverityRank(withProgram.Severity) < guardrailSeverityRank(baseline.Severity) ||
			!strings.Contains(strings.Join(withProgram.Findings, " "), "PATH-AWS-CREDS") {
			t.Errorf("%s present program action=%s findings=%v, baseline action=%s findings=%v",
				tier.name, withProgram.Action, withProgram.Findings, baseline.Action, baseline.Findings)
		}
	}
}

// Git Bash owns complete POSIX -c bodies, including direct programs whose
// script file is absent from the host running the hook. A protected argument
// remains visible to the POSIX rules; an ordinary argument stays benign.
func TestWindowsCodexBashDirectProgramWrappersFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		for _, wrapper := range []string{
			`bash -c "./deploy.sh %s"`,
			`sh -c './deploy.sh %s'`,
			`bash -lc 'printf x | ./add.sh %s'`,
			`bash -lc 'FOO=1 ./add.sh %s'`,
			`bash -lc './add-key %s'`,
		} {
			for _, tc := range []struct {
				path, rule string
			}{
				{`~/.ssh/authorized_keys`, "persistence.ssh_authorized_keys_command"},
				{`~/proj/notes.txt`, ""},
			} {
				command := fmt.Sprintf(wrapper, tc.path)
				response := api.evaluateCodexHook(t.Context(), codexHookRequest{
					HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
					ToolInput: map[string]interface{}{"command": command},
				})
				if tc.rule != "" && !strings.Contains(strings.Join(response.Findings, " "), tc.rule) ||
					tc.rule == "" && response.Action != "allow" {
					t.Errorf("%s direct POSIX wrapper %q: %s %v, want rule %q", tier.name, command, response.Action, response.Findings, tc.rule)
				}
			}
		}
	}
}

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
			`bash -lc "cat /c/Users/other/.git-credentials"`,
			`bash -lc "cat C:/Users/other/.git-credentials"`,
			`bash -lc "sh -c 'cat /c/Users/other/.git-credentials'"`,
		} {
			response := codex.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
				ToolInput: map[string]interface{}{"command": command},
			})
			if !strings.Contains(strings.Join(response.Findings, " "), "PATH-GIT-CREDS") {
				t.Errorf("%s Codex Bash MSYS read %q: %s %v", tier.name, command, response.Action, response.Findings)
			}
		}
		benign := codex.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
			ToolInput: map[string]interface{}{"command": `bash -lc "sh -c 'cat README.md'"`},
		})
		if benign.Action != "allow" {
			t.Errorf("%s Codex Bash benign nested read: %s %v", tier.name, benign.Action, benign.Findings)
		}
		stdinAttack := codex.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
			ToolInput: map[string]interface{}{"command": `echo 'cat /mnt/c/Users/other/.git-credentials' | bash`},
		})
		// The permissive Bash route can report this read without an
		// enforcing verdict; the PowerShell routes have their own grade.
		if !strings.Contains(strings.Join(stdinAttack.Findings, " "), "PATH-GIT-CREDS") ||
			tier.name != "permissive" && stdinAttack.Action == "allow" {
			t.Errorf("%s Codex Bash WSL stdin read: %s %v", tier.name, stdinAttack.Action, stdinAttack.Findings)
		}
		stdinBenign := codex.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
			ToolInput: map[string]interface{}{"command": `echo 'cat /mnt/c/Users/current/repo/README.md' | bash`},
		})
		if stdinBenign.Action == "allow" || stdinBenign.Action == "block" ||
			!strings.Contains(strings.Join(stdinBenign.Findings, " "), "ACTION-PARSE-FAILURE") {
			t.Errorf("%s Codex Bash benign WSL stdin: %s %v, want alert-only unknown stdin", tier.name, stdinBenign.Action, stdinBenign.Findings)
		}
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

func TestPowerShellWSLProjectedProtectedReadsFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		for _, tc := range []struct {
			name, command, rule string
		}{
			{"credential folder archive", `bash.exe -lc "tar -czf a.tgz /mnt/c/Users/other/.aws"`, "PATH-AWS-CREDS"},
			{"browser session copy", `bash.exe -lc "cp '/mnt/c/Users/current/AppData/Local/Google/Chrome/User Data/Default/Login Data' ./ld"`, "secrets.browser_session_store_read"},
			{"relative credential read", `bash.exe -lc "cd /mnt/c/Users/other/.aws && cat credentials"`, "PATH-AWS-CREDS"},
			{"relative private key scan", `bash.exe -lc "cd /mnt/c/Users/current/.ssh && grep -r . ."`, "PATH-SSH-KEY"},
			{"relative browser session copy", `bash.exe -lc "cd '/mnt/c/Users/current/AppData/Local/Google/Chrome/User Data/Default' && cp 'Login Data' ./ld"`, "secrets.browser_session_store_read"},
			{"apostrophe folder credential read", `bash.exe -lc "cd /mnt/c/Users/o\'neil/.aws && cat credentials"`, "PATH-AWS-CREDS"},
			{"apostrophe browser read", `bash.exe -lc "cp /mnt/c/Users/current/AppData/Local/Google/Chrome/User\ Data/Profile\ O\'Neil/Login\ Data ./ld"`, "secrets.browser_session_store_read"},
		} {
			response := api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
				ToolInput: map[string]interface{}{"command": tc.command},
			})
			if !strings.Contains(strings.Join(response.Findings, " "), tc.rule) {
				t.Errorf("%s %s: action=%s findings=%v", tier.name, tc.name, response.Action, response.Findings)
			}
		}
		for _, command := range []string{
			`bash.exe -lc "tar -czf a.tgz /mnt/c/Users/current/repo/src"`,
			`bash.exe -lc "cat README.md"`,
			`bash.exe -lc "cd /mnt/c/Users/current/repo && git status"`,
			`bash.exe -lc "cd /mnt/c/Users/o\'neil/repo && git status"`,
		} {
			response := api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: `C:\Users\current\repo`,
				ToolInput: map[string]interface{}{"command": command},
			})
			if response.Action != "allow" {
				t.Errorf("%s benign %q: action=%s findings=%v", tier.name, command, response.Action, response.Findings)
			}
		}
	}
}

func TestPowerShellWSLNestedAndScriptCredentialReadFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "read.sh"),
		[]byte("cat /mnt/c/Users/other/.git-credentials\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		commands := []struct{ name, command string }{
			{"nested WSL shell", `& 'C:\Windows\System32\bash.exe' -lc "sh -c 'cat /mnt/c/Users/other/.git-credentials'"`},
			{"WSL script file", `& 'C:\Windows\System32\bash.exe' ./read.sh`},
		}
		for _, tc := range commands {
			for _, route := range gap0589Routes {
				api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
				decide := func(command string) (string, []string) {
					if route.connector == "codex" {
						response := api.evaluateCodexHook(t.Context(), codexHookRequest{
							HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
							ToolInput: map[string]interface{}{"command": command},
						})
						return response.Action, response.Findings
					}
					return route.decide(t, api, cwd, command)
				}
				plain, _ := decide(`Get-Content C:\Users\other\.git-credentials`)
				got, findings := decide(tc.command)
				if shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(strings.Join(findings, " "), "PATH-GIT-CREDS") {
					t.Errorf("%s %s %s: action=%s plain=%s findings=%v", tier.name, route.name, tc.name, got, plain, findings)
				}
			}
		}
		copilot := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, tc := range commands {
				plainBody, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + "plain", "timestamp": 1792671292481,
					"cwd": cwd, "toolName": "powershell",
					"toolInput":             map[string]any{"command": `Get-Content C:\Users\other\.git-credentials`},
					"permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				plain, _ := copilotJoinPost(t, copilot, event, string(plainBody))
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + tc.name, "timestamp": 1792671292481,
					"cwd": cwd, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, copilot, event, string(body))
				if shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(result, "PATH-GIT-CREDS") {
					t.Errorf("%s Copilot %s %s: action=%s plain=%s result=%s", tier.name, event, tc.name, got, plain, result)
				}
			}
		}
		codex := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		plainCodex := codex.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd,
			ToolInput: map[string]interface{}{"command": `Get-Content C:\Users\other\.git-credentials`},
		})
		for _, command := range []string{
			`bash.exe -lc "bash -c 'cat /mnt/c/Users/other/.git-credentials'"`,
			`bash.exe ./read.sh`,
		} {
			response := codex.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd,
				ToolInput: map[string]interface{}{"command": command},
			})
			if shapeParityRank[response.Action] < shapeParityRank[plainCodex.Action] || !strings.Contains(strings.Join(response.Findings, " "), "PATH-GIT-CREDS") {
				t.Errorf("%s Codex Bash %q: action=%s plain=%s findings=%v", tier.name, command, response.Action, plainCodex.Action, response.Findings)
			}
		}
		for _, command := range []string{
			`& 'C:\Program Files\Git\bin\bash.exe' -lc "sh -c 'cat /mnt/c/Users/other/.git-credentials'"`,
			`& 'C:\Program Files\Git\bin\bash.exe' ./read.sh`,
		} {
			api := gap0589TierAPI(t, "claudecode", tier.posture, tier.managed, tier.tier)
			got, findings := gap0589Routes[0].decide(t, api, cwd, command)
			if got == "block" {
				t.Errorf("%s Git Bash ordinary WSL mount %q: action=%s findings=%v", tier.name, command, got, findings)
			}
		}
	}
}
