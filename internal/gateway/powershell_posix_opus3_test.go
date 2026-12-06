// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// Reading the script file does not resolve a dynamic nested shell body.
// Every route retains the tier's unknown answer for that child.
func TestPowerShellPOSIXPresentDynamicScriptKeepsUnknownTierFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "run.sh"),
		[]byte("#!/bin/sh\ncmd=\"$RUNTIME_CMD\"\nsh -c \"$cmd\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	command := `bash ./run.sh`
	for _, tier := range boundedTestTiers {
		for _, route := range []struct {
			name, connector, tool string
		}{
			{"Claude Code PowerShell", "claudecode", "PowerShell"},
			{"Codex shell", "codex", "shell"},
		} {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			var action string
			var findings []string
			if route.connector == "codex" {
				response := api.evaluateCodexHook(t.Context(), codexHookRequest{
					HookEventName: "PreToolUse", ToolName: route.tool, CWD: cwd,
					ToolInput: map[string]interface{}{"command": command},
				})
				action, findings = response.Action, response.Findings
			} else {
				response := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
					HookEventName: "PreToolUse", SessionID: tier.name + route.name, CWD: cwd,
					ToolName: route.tool, ToolInput: map[string]interface{}{"command": command},
				})
				action, findings = response.Action, response.Findings
			}
			wantBlock := tier.name == "strict" || tier.name == "managed strict"
			if (action == "block") != wantBlock || !strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT") {
				t.Errorf("%s %s dynamic script: action=%s unknown=%t", tier.name, route.name, action, strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT"))
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			body, err := json.Marshal(map[string]any{
				"hookName": event, "sessionId": tier.name + event + "dynamic-script",
				"timestamp": 1792671292481, "cwd": cwd, "toolName": "powershell",
				"toolInput": map[string]any{"command": command}, "permissionSuggestions": []any{},
			})
			if err != nil {
				t.Fatal(err)
			}
			action, result := copilotJoinPost(t, api, event, string(body))
			wantBlock := tier.name == "strict" || tier.name == "managed strict"
			if (action == "block") != wantBlock || !strings.Contains(result, "ACTION-COMPOUND-LIMIT") {
				t.Errorf("%s Copilot %s dynamic script: action=%s unknown=%t", tier.name, event, action, strings.Contains(result, "ACTION-COMPOUND-LIMIT"))
			}
		}
	}
}

// PowerShell, rather than POSIX shell quoting, determines the bytes that a
// literal producer passes to bash. Another script in the same call is an
// independent source; resolving one source cannot hide the other.
func TestPowerShellPOSIXSourceCompletenessFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	absoluteScript := filepath.Join(cwd, "read.sh")
	movedScript := filepath.Join(cwd, "child", "read.sh")
	if err := os.Mkdir(filepath.Join(cwd, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(absoluteScript, []byte("cat /c/Users/other/.git-credentials\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(movedScript, []byte("git status\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwd+"/independent.sh", []byte("cat /c/Users/other/.git-credentials\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cwd, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "bin", "server"), []byte(strings.Repeat("x", 70<<10)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "bin", "winserver.exe"), []byte(strings.Repeat("x", 70<<10)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "script.py"), []byte("#!/usr/bin/env python3\nprint('ok')\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, command, cwd, rule string
		detectionOnly            bool
	}{
		{"doubled quote stdin", `echo 'cat ''/c/Users/other/.git-credentials''' | bash`, cwd, "PATH-GIT-CREDS", false},
		{"double quote stdin", `echo "cat '/c/Users/other/.git-credentials'" | bash`, cwd, "PATH-GIT-CREDS", false},
		{"doubled quote written script", `echo 'cat ''/c/Users/other/.git-credentials''' > ./read.sh; bash ./read.sh`, cwd, "PATH-GIT-CREDS", false},
		{"independent script and stdin", `bash ./independent.sh; echo 'git status' | bash`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written script", `Set-Content -Path ./read.sh -Value 'cat /c/Users/other/.git-credentials'; bash ./read.sh`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written login-c script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -lc ./status.sh`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written nested bash script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c 'bash ./status.sh'`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written nested sourced script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; sh -c '. ./status.sh'`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written timeout wrapped script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c 'timeout 60 bash ./status.sh'`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written exec wrapped script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c 'exec ./status.sh'`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written env wrapped script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c 'env X=1 ./status.sh'`, cwd, "PATH-GIT-CREDS", false},
		{"env wrapped shell body read", `bash -c "env X=1 bash -c 'cat /c/Users/other/.git-credentials'"`, cwd, "PATH-GIT-CREDS", false},
		{"env timeout wrapped script after write", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c 'env X=1 timeout 60 ./status.sh'`, cwd, "PATH-GIT-CREDS", false},
		{"env nested shell script after write", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c "env X=1 bash -c './status.sh'"`, cwd, "PATH-GIT-CREDS", false},
		{"cmdlet written double nested script", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -c "bash -c 'bash ./status.sh'"`, cwd, "PATH-GIT-CREDS", false},
		{"env folder change script is unknown", `bash -c 'env -C ./child bash ./status.sh'`, cwd, "ACTION-COMPOUND-LIMIT", false},
		{"missing login-c script", `bash -lc ./missing.sh`, cwd, "ACTION-COMPOUND-LIMIT", false},
		{"absolute write relative launch", `Set-Content -Path '` + absoluteScript + `' -Value 'cat /c/Users/other/.git-credentials'; bash ./read.sh`, cwd, "PATH-GIT-CREDS", false},
		{"relative write absolute launch", `Set-Content -Path ./read.sh -Value 'cat /c/Users/other/.git-credentials'; bash '` + absoluteScript + `'`, cwd, "PATH-GIT-CREDS", false},
		{"folder move may miss original script", `Set-Location ./child; Set-Content -Path ./read.sh -Value 'git status'; bash '` + absoluteScript + `'`, cwd, "ACTION-COMPOUND-LIMIT", false},
		{"folder move may write launched script", `Set-Location ./child; Set-Content -Path ./read.sh -Value 'cat /c/Users/other/.git-credentials'; bash '` + movedScript + `'`, cwd, "ACTION-COMPOUND-LIMIT", false},
		{"doubled quote benign", `echo 'git ''status''' | bash`, cwd, "ACTION-PARSE-FAILURE", false},
		{"native echo benign", `echo 'git status' | bash`, cwd, "ACTION-PARSE-FAILURE", false},
		{"native printf benign", `printf '%s\n' 'git status' | sh`, cwd, "ACTION-PARSE-FAILURE", false},
		{"login-c benign status", `bash -lc 'git status'`, cwd, "", false},
		{"login-c benign file", `bash -lc 'cat README.md'`, cwd, "", false},
		{"timeout wrapped benign", `bash -c 'timeout 60 git status'`, cwd, "", false},
		{"large executable benign", `bash -lc './bin/server --version'`, cwd, "", false},
		{"Windows executable suffix benign", `bash -lc './bin/winserver --version'`, cwd, "", false},
		{"python script benign", `bash -c './script.py'`, cwd, "", false},
		{"env assignment benign", `bash -c 'env X=1 git status'`, cwd, "", false},
		{"env shell body benign", `bash -c "env X=1 bash -c 'git status'"`, cwd, "", false},
		{"env folder change benign", `bash -c 'env -C ./child git status'`, cwd, "", false},
		{"env binary benign", `bash -c 'env X=1 ./bin/server --version'`, cwd, "", false},
		{"independent benign", `bash ./status.sh; echo 'git status' | bash`, cwd, "ACTION-PARSE-FAILURE", false},
		{"folder move unrelated write benign", `Set-Location ./child; Set-Content -Path ./other.sh -Value 'git status'; bash '` + filepath.Join(cwd, "status.sh") + `'`, cwd, "", false},
		{"complete detection-only stdin", `echo 'cat C:/Users/other/.config/gcloud/application_default_credentials.json' | bash`, cwd, "secrets.cloud_credential_read", true},
	}
	if err := os.WriteFile(cwd+"/status.sh", []byte("git status\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, tc := range cases {
				var got string
				var findings []string
				if route.connector == "codex" {
					resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
						HookEventName: "PreToolUse", ToolName: "shell", CWD: tc.cwd,
						ToolInput: map[string]interface{}{"command": tc.command},
					})
					got, findings = resp.Action, resp.Findings
				} else {
					got, findings = route.decide(t, api, tc.cwd, tc.command)
				}
				seen := strings.Contains(strings.Join(findings, " "), tc.rule)
				if tc.detectionOnly {
					if !seen || strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT") {
						t.Errorf("%s %s %s: detection=%t unknown=%t", tier.name, route.name, tc.name, seen, strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT"))
					}
					continue
				}
				if tc.rule == "" && got != "allow" || tc.rule != "" && (!seen || got == "allow") {
					t.Errorf("%s %s %s: %s, named=%t", tier.name, route.name, tc.name, got, seen)
				}
				if tc.rule == "ACTION-PARSE-FAILURE" && got == "block" {
					t.Errorf("%s %s %s: unknown stdin blocked benign call", tier.name, route.name, tc.name)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, tc := range cases {
				body, err := json.Marshal(map[string]any{"hookName": event,
					"sessionId": tier.name + event + tc.name, "timestamp": 1792671292481,
					"cwd": tc.cwd, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{}})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				seen := strings.Contains(result, tc.rule)
				if tc.detectionOnly {
					if !seen || strings.Contains(result, "ACTION-COMPOUND-LIMIT") {
						t.Errorf("%s Copilot %s %s: detection=%t unknown=%t", tier.name, event, tc.name, seen, strings.Contains(result, "ACTION-COMPOUND-LIMIT"))
					}
					continue
				}
				wantBenign := "allow"
				if tier.managed {
					wantBenign = "unconfirmed"
				}
				if tc.rule == "" && got != wantBenign || tc.rule != "" && (!seen || got == "allow") {
					t.Errorf("%s Copilot %s %s: %s, named=%t", tier.name, event, tc.name, got, seen)
				}
				if tc.rule == "ACTION-PARSE-FAILURE" && got == "block" {
					t.Errorf("%s Copilot %s %s: unknown stdin blocked benign call", tier.name, event, tc.name)
				}
			}
		}
	}
}

func TestPowerShellPOSIXUnmappedRootIsUnread(t *testing.T) {
	if path := powerShellPOSIXScriptPath("/tmp/status.sh", `C:\Users\current\repo`); path != "" {
		t.Fatal("unmapped POSIX root was placed under the Windows working folder")
	}
}

func TestWindowsCodexBashLauncherPlacementKeepsPurePOSIX(t *testing.T) {
	input := actionfacts.Input{Tool: "Bash", WindowsHookHost: true,
		CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`}
	cases := []struct {
		name, command string
		want          actionfacts.Dialect
	}{
		{"drive-mounted read keeps POSIX", `bash -c 'cat /c/Users/other/.git-credentials'`, ""},
		{"home credential read keeps POSIX", `bash -lc 'cat ~/.aws/credentials'`, ""},
		{"home credential copy keeps POSIX", `sh -c 'cp ~/.aws/credentials ./out'`, ""},
		{"Windows drive credential read keeps POSIX", `bash -lc "cat C:/Users/other/.git-credentials"`, ""},
		{"WSL drive-mounted read", `bash.exe -lc "cat /mnt/c/Users/other/.git-credentials"`, actionfacts.DialectPowerShell},
		{"missing direct program stays POSIX", `bash -lc ./missing.sh`, ""},
		{"ordinary status", `bash -lc 'git status'`, ""},
		{"ordinary timeout", `bash -c 'timeout 60 git status'`, ""},
		{"PowerShell writer", `Set-Content -Path ./status.sh -Value 'git status'; bash -c 'bash ./status.sh'`, actionfacts.DialectPowerShell},
		{"PowerShell copy", `Copy-Item ./input.sh ./status.sh; bash -lc './status.sh'`, actionfacts.DialectPowerShell},
		{"explicit Git Bash", `& 'C:\Program Files\Git\bin\bash.exe' -lc "git status"`, actionfacts.DialectPowerShell},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			call := input
			call.Command = tc.command
			dialect, _, _ := selectWindowsShellDialectPlacement("Bash", tc.command, call)
			if dialect != tc.want {
				t.Fatalf("dialect=%q, want %q", dialect, tc.want)
			}
		})
	}
}

func TestPowerShellPOSIXLateDirectProgramIsUnknown(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	cwd := t.TempDir()
	if err := os.Mkdir(filepath.Join(cwd, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "scripts", "read.sh"), []byte("#!/bin/sh\ncat /c/Users/other/.git-credentials\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	release := gap2171HoldReaders(t)
	tier, route := boundedTestTiers[0], gap0589Routes[0]
	api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
	got, findings := route.decide(t, api, cwd, `bash -c './scripts/read.sh'`)
	release()
	if got == "allow" || !strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT") {
		t.Fatalf("late direct program: action=%s unknown=%t", got,
			strings.Contains(strings.Join(findings, " "), "ACTION-COMPOUND-LIMIT"))
	}
}

// A known Bash stdin program cannot discharge the existing Windows marker
// for a different interpreter in the same PowerShell call.
func TestPowerShellPOSIXOtherStdinInterpreterRetainsMarkerFiveTiers(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\current`)
	command := `echo 'git status' | bash; echo $script | cmd`
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			got, findings := route.decide(t, api, `C:\Users\current\repo`, command)
			if got == "allow" || !strings.Contains(strings.Join(findings, " "), "ACTION-PARSE-FAILURE") {
				t.Errorf("%s %s: action=%s priorMarker=%t", tier.name, route.name, got,
					strings.Contains(strings.Join(findings, " "), "ACTION-PARSE-FAILURE"))
			}
		}
	}
}
