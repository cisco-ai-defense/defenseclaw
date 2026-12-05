// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPowerShellPOSIXConditionalScriptWriteFiveTiers(t *testing.T) {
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
	if err := os.Mkdir(cwd+"/scripts", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwd+"/scripts/run.sh", []byte("git status\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwd+"/tools/ci", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwd+"/tools/ci/run.sh", []byte("git status\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, command, rule string
	}{
		{"preview existing read", `Set-Content -Path ./read.sh -Value 'git status' -WhatIf; bash ./read.sh`, "PATH-GIT-CREDS"},
		{"no clobber existing read", `Out-File -FilePath ./read.sh -InputObject 'git status' -NoClobber; bash ./read.sh`, "PATH-GIT-CREDS"},
		{"append existing read", `Out-File -FilePath ./read.sh -InputObject 'git status' -Append; bash ./read.sh`, "UNREAD"},
		{"append no clobber existing read", `Out-File -FilePath ./read.sh -InputObject 'git status' -Append -NoClobber; bash ./read.sh`, "UNREAD"},
		{"confirmation existing read", `Set-Content -Path ./read.sh -Value 'git status' -Confirm; bash ./read.sh`, "UNREAD"},
		{"ordinary write may fail before Git Bash launch", `Set-Content -Path ./read.sh -Value 'git status'; & 'C:\Program Files\Git\bin\bash.exe' ./read.sh`, "PATH-GIT-CREDS"},
		{"ordinary write benign script twin", `Set-Content -Path ./status.sh -Value 'git status'; & 'C:\Program Files\Git\bin\bash.exe' ./status.sh`, ""},
		{"ordinary write with stderr discard may fail", `Set-Content -Path ./read.sh -Value 'git status'; bash ./read.sh 2>$null`, "PATH-GIT-CREDS"},
		{"redirect write with stderr discard may fail", `echo 'git status' > ./read.sh; bash ./read.sh 2>$null`, "PATH-GIT-CREDS"},
		{"stderr discard benign script twin", `Set-Content -Path ./status.sh -Value 'git status'; bash ./status.sh 2>$null`, ""},
		{"stderr discard newly written script", `Set-Content -Path ./new.sh -Value 'git status'; bash ./new.sh 2>$null`, ""},
		{"earlier POSIX child replaces script", `bash -c 'cp C:/tmp/next.sh status.sh'; bash ./status.sh`, "UNREAD"},
		{"earlier POSIX child benign twin", `bash -c 'git status'; bash ./status.sh`, ""},
		{"earlier POSIX child and later write", `bash -c 'cp C:/tmp/next.sh new.sh'; Set-Content ./new.sh 'git status'; bash ./new.sh`, "UNREAD"},
		{"earlier POSIX child changes its folder", `bash -c 'cd scripts && cp next.sh run.sh'; bash scripts/run.sh`, "UNREAD"},
		{"earlier POSIX child uses MSYS folder", `bash -c 'cd /c/work/proj/scripts && cp next.sh run.sh'; bash C:/work/proj/scripts/run.sh`, "UNREAD"},
		{"earlier POSIX child writes different basename", `bash -c 'cd scripts && cp next.sh other.sh'; bash ./status.sh`, ""},
		{"copy script into current folder", `Copy-Item C:\tools\status.sh .; bash ./status.sh`, "UNREAD"},
		{"move script into current folder", `Move-Item C:\tools\status.sh .\; bash ./status.sh`, "UNREAD"},
		{"nested copy script into current folder", `bash -c 'cp /c/tools/status.sh .'; bash ./status.sh`, "UNREAD"},
		{"copy different explicit file twin", `Copy-Item ./input.sh ./other.sh; bash ./status.sh`, ""},
		{"wildcard content target may replace script", `Set-Content -Path ./status.s? -Value 'git status'; bash ./status.sh`, "UNREAD"},
		{"copy into bare script folder", `Copy-Item C:\tools\run.sh scripts; bash scripts/run.sh`, "UNREAD"},
		{"copy item alias into script folder", `cpi C:\tools\run.sh scripts; bash scripts/run.sh`, "UNREAD"},
		{"move item alias into script folder", `mi C:\tools\run.sh scripts; bash scripts/run.sh`, "UNREAD"},
		{"copy item alias different source twin", `cpi C:\tools\other.sh scripts; bash scripts/run.sh`, ""},
		{"move into bare script folder", `Move-Item C:\tools\run.sh scripts; bash scripts/run.sh`, "UNREAD"},
		{"nested copy into bare script folder", `bash -c 'cp /c/tools/run.sh scripts'; bash scripts/run.sh`, "UNREAD"},
		{"bare script folder different source twin", `Copy-Item C:\tools\other.sh scripts; bash scripts/run.sh`, ""},
		{"renamed script folder", `Rename-Item scripts scripts.old; Rename-Item scripts.new scripts; bash scripts/run.sh`, "UNREAD"},
		{"removed and replaced script folder", `Remove-Item scripts -Recurse -Force; Move-Item scripts.new scripts; bash scripts/run.sh`, "UNREAD"},
		{"remove item alias script folder", `ri scripts -Recurse -Force; bash scripts/run.sh`, "UNREAD"},
		{"delete alias script folder", `del scripts -Recurse -Force; bash scripts/run.sh`, "UNREAD"},
		{"erase alias script folder", `erase scripts -Recurse -Force; bash scripts/run.sh`, "UNREAD"},
		{"nested replacement of script folder", `bash -c 'rm -rf scripts && mv scripts.new scripts'; bash scripts/run.sh`, "UNREAD"},
		{"wildcard source into script folder", `Copy-Item C:\tools\*.sh scripts; bash scripts/run.sh`, "UNREAD"},
		{"wildcard source different basename twin", `Copy-Item C:\tools\other* scripts; bash scripts/run.sh`, ""},
		{"recursive folder copy above script", `Copy-Item -Recurse -Force C:\stage\ci tools; bash tools/ci/run.sh`, "UNREAD"},
		{"recursive copy item alias above script", `cpi -Recurse -Force C:\stage\ci tools; bash tools/ci/run.sh`, "UNREAD"},
		{"reversed named copy alias", `cp -Destination tools -Path C:\stage\ci -Recurse; bash tools/ci/run.sh`, "UNREAD"},
		{"reversed named copy twin", `cp -Destination tools -Path C:\stage\other -Recurse; bash tools/ci/run.sh`, ""},
		{"nested recursive folder copy above script", `bash -c 'cp -r /c/stage/ci tools'; bash tools/ci/run.sh`, "UNREAD"},
		{"nested recursive folder content copy", `bash -c 'cp -r /c/stage/ci/. tools/ci'; bash tools/ci/run.sh`, "UNREAD"},
		{"nested recursive no-target-directory copy", `bash -c 'cp -rT /c/stage/ci tools/ci'; bash tools/ci/run.sh`, "UNREAD"},
		{"nested recursive target-directory cluster", `bash -c 'cp -rt tools /c/stage/ci'; bash tools/ci/run.sh`, "UNREAD"},
		{"nested recursive folder content twin", `bash -c 'cp -r /c/stage/ci/. tools/other'; bash tools/ci/run.sh`, ""},
		{"nested no-target-directory twin", `bash -c 'cp -rT /c/stage/ci tools/other'; bash tools/ci/run.sh`, ""},
		{"nested target-directory cluster twin", `bash -c 'cp -rt other /c/stage/ci'; bash tools/ci/run.sh`, ""},
		{"PowerShell archive extraction into script folder", `Expand-Archive -Path C:\stage\ci.zip -DestinationPath tools\ci -Force; bash tools/ci/run.sh`, "UNREAD"},
		{"PowerShell archive extraction twin", `Expand-Archive -Path C:\stage\ci.zip -DestinationPath other -Force; bash tools/ci/run.sh`, ""},
		{"nested tar extraction into script folder", `bash -c 'tar -xf /c/stage/ci.tar -C tools/ci'; bash tools/ci/run.sh`, "UNREAD"},
		{"nested undashed tar extraction into script folder", `bash -c 'tar xzf /c/stage/ci.tgz -C tools/ci'; bash tools/ci/run.sh`, "UNREAD"},
		{"top-level undashed tar extraction into script folder", `tar xf C:\stage\ci.tar -C tools\ci; bash tools/ci/run.sh`, "UNREAD"},
		{"nested tar extraction twin", `bash -c 'tar -xf /c/stage/ci.tar -C other'; bash tools/ci/run.sh`, ""},
		{"nested undashed tar extraction twin", `bash -c 'tar xzf /c/stage/ci.tgz -C other'; bash tools/ci/run.sh`, ""},
		{"nested unzip extraction into script folder", `bash -c 'unzip -o /c/stage/ci.zip -d tools/ci'; bash tools/ci/run.sh`, "UNREAD"},
		{"nested unzip extraction twin", `bash -c 'unzip -o /c/stage/ci.zip -d other'; bash tools/ci/run.sh`, ""},
		{"robocopy into script folder", `robocopy C:\stage\ci tools\ci /E; bash tools/ci/run.sh`, "UNREAD"},
		{"xcopy into script folder", `xcopy C:\stage\ci tools\ci /E; bash tools/ci/run.sh`, "UNREAD"},
		{"recursive copy of different folder twin", `Copy-Item -Recurse -Force C:\stage\other tools; bash tools/ci/run.sh`, ""},
		{"robocopy unrelated folder twin", `robocopy C:\stage\ci other /E; bash tools/ci/run.sh`, ""},
		{"nested clustered recursive copy", `bash -c 'cp -rf /c/stage/ci tools'; bash tools/ci/run.sh`, "UNREAD"},
		{"named destination before recursive source", `Copy-Item -Destination tools -Path C:\stage\ci -Recurse; bash tools/ci/run.sh`, "UNREAD"},
		{"abbreviated recursive copy", `Copy-Item C:\stage\ci tools -Rec; bash tools/ci/run.sh`, "UNREAD"},
		{"xcopy switches before operands", `xcopy /E /I /Y C:\stage\ci tools\ci; bash tools/ci/run.sh`, "UNREAD"},
		{"robocopy into current folder", `robocopy C:\stage\repo . /E; bash tools/ci/run.sh`, "UNREAD"},
		{"abbreviated recursive other folder twin", `Copy-Item C:\stage\other tools -Rec; bash tools/ci/run.sh`, ""},
		{"preview benign twin", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials' -WhatIf; bash ./status.sh`, ""},
		{"no clobber benign twin", `Out-File -FilePath ./status.sh -InputObject 'cat /c/Users/other/.git-credentials' -NoClobber; bash ./status.sh`, ""},
	}
	cases = append(cases,
		struct{ name, command, rule string }{"absolute script folder destination", `Copy-Item C:\tools\run.sh ` + cwd + `/scripts; bash scripts/run.sh`, "UNREAD"},
		struct{ name, command, rule string }{"absolute launched script after folder copy", `Copy-Item C:\tools\run.sh scripts; bash ` + cwd + `/scripts/run.sh`, "UNREAD"},
		struct{ name, command, rule string }{"absolute script folder different source twin", `Copy-Item C:\tools\other.sh ` + cwd + `/scripts; bash scripts/run.sh`, ""},
	)
	for _, tier := range boundedTestTiers {
		for _, route := range gap0589Routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			plain, _ := route.decide(t, api, cwd, `Get-Content C:\Users\other\.git-credentials`)
			for _, tc := range cases {
				var got string
				var findings []string
				if route.connector == "codex" {
					response := api.evaluateCodexHook(t.Context(), codexHookRequest{
						HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
						ToolInput: map[string]interface{}{"command": tc.command},
					})
					got, findings = response.Action, response.Findings
				} else {
					got, findings = route.decide(t, api, cwd, tc.command)
				}
				joined := strings.Join(findings, " ")
				if tc.rule == "UNREAD" && (got == "allow" || !strings.Contains(joined, "ACTION-COMPOUND-LIMIT") && !strings.Contains(joined, "PATH-GIT-CREDS")) ||
					tc.rule != "" && tc.rule != "UNREAD" && (shapeParityRank[got] < shapeParityRank[plain] || !strings.Contains(joined, tc.rule)) ||
					tc.rule == "" && (got != "allow" || strings.Contains(joined, "PATH-GIT-CREDS")) {
					t.Errorf("%s %s %s: action=%s findings=%s, plain=%s", tier.name, route.name, tc.name, got, joined, plain)
				}
			}
		}
		api := gap0589TierAPI(t, "copilot", tier.posture, tier.managed, tier.tier)
		for _, event := range []string{"preToolUse", "permissionRequest"} {
			for _, tc := range cases {
				body, err := json.Marshal(map[string]any{
					"hookName": event, "sessionId": tier.name + event + tc.name,
					"timestamp": 1792671292481, "cwd": cwd, "toolName": "powershell",
					"toolInput": map[string]any{"command": tc.command}, "permissionSuggestions": []any{},
				})
				if err != nil {
					t.Fatal(err)
				}
				got, result := copilotJoinPost(t, api, event, string(body))
				if tc.rule == "UNREAD" && (got == "allow" || !strings.Contains(result, "ACTION-COMPOUND-LIMIT") && !strings.Contains(result, "PATH-GIT-CREDS")) ||
					tc.rule != "" && tc.rule != "UNREAD" && (got == "allow" || !strings.Contains(result, tc.rule)) ||
					tc.rule == "" && (got != "allow" && got != "unconfirmed" || strings.Contains(result, "PATH-GIT-CREDS")) {
					t.Errorf("%s Copilot %s %s: action=%s result=%s", tier.name, event, tc.name, got, result)
				}
			}
		}
		codex := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		plainCodex := codex.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd,
			ToolInput: map[string]interface{}{"command": `Get-Content C:\Users\other\.git-credentials`},
		})
		for _, tc := range []struct{ name, command, rule string }{
			{"Git Bash protected read", `bash -lc "cat /c/Users/other/.git-credentials"`, "PATH-GIT-CREDS"},
			{"Git Bash prior alias copy", `cpi C:\tools\run.sh scripts; bash scripts/run.sh`, "ACTION-COMPOUND-LIMIT"},
			{"Git Bash nested script after PowerShell write", `Set-Content -Path ./status.sh -Value 'cat /c/Users/other/.git-credentials'; bash -lc ./status.sh`, "PATH-GIT-CREDS"},
			{"Git Bash missing nested script", `bash -lc ./missing.sh`, "ACTION-COMPOUND-LIMIT"},
			{"Git Bash benign status", `bash -lc "git status"`, ""},
			{"Git Bash benign file", `bash -lc "cat README.md"`, ""},
		} {
			response := codex.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd,
				ToolInput: map[string]interface{}{"command": tc.command},
			})
			joined := strings.Join(response.Findings, " ")
			// The Bash route keeps its POSIX MEDIUM finding; the shipped
			// permissive pack allows MEDIUM while the PowerShell routes retain
			// their separate credential-file action grade.
			if tc.rule == "PATH-GIT-CREDS" && (!strings.Contains(joined, tc.rule) ||
				tier.name != "permissive" && shapeParityRank[response.Action] < shapeParityRank[plainCodex.Action]) ||
				tc.rule != "" && tc.rule != "PATH-GIT-CREDS" && (response.Action == "allow" || !strings.Contains(joined, tc.rule)) ||
				tc.rule == "" && (response.Action != "allow" || strings.Contains(joined, "PATH-GIT-CREDS")) {
				t.Errorf("%s Codex Bash %s: action=%s findings=%s", tier.name, tc.name, response.Action, joined)
			}
		}
	}
}
