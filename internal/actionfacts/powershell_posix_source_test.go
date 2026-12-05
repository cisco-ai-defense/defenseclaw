// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

func TestPowerShellPOSIXSourcesUsePowerShellValues(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, command string
		bodies        []string
		paths         int
		unread        int
	}{
		{"single quoted stdin", `echo 'cat ''safe.txt''' | bash`, []string{"cat 'safe.txt'"}, 0, 0},
		{"double quoted stdin", `echo "cat 'safe.txt'" | bash`, []string{"cat 'safe.txt'"}, 0, 0},
		{"echo written script", `echo 'cat ''safe.txt''' > ./read.sh; bash ./read.sh`, []string{"cat 'safe.txt'"}, 1, 0},
		{"cmdlet written script", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash ./read.sh`, []string{"cat safe.txt"}, 1, 0},
		{"independent script and stdin", `bash ./read.sh; echo 'git status' | bash`, []string{"git status"}, 1, 0},
		{"dynamic stdin", `Get-Content ./dynamic.sh | bash`, nil, 0, 1},
		{"login command", `bash -lc "git status"`, nil, 0, 0},
		{"timeout wrapped script after write", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash -c 'timeout 60 bash ./read.sh'`, []string{"cat safe.txt"}, 1, 0},
		{"exec wrapped script after write", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash -c 'exec ./read.sh'`, []string{"cat safe.txt"}, 1, 0},
		{"env wrapped script after write", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash -c 'env X=1 ./read.sh'`, []string{"cat safe.txt"}, 1, 0},
		{"env timeout wrapped script after write", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash -c 'env X=1 timeout 60 ./read.sh'`, []string{"cat safe.txt"}, 1, 0},
		{"env nested shell script after write", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash -c "env X=1 bash -c './read.sh'"`, []string{"./read.sh", "cat safe.txt"}, 1, 0},
		{"env wrapped shell body", `bash -c "env X=1 bash -c 'cat safe.txt'"`, []string{"cat safe.txt"}, 0, 0},
		{"env wrapped benign shell body", `bash -c "env X=1 bash -c 'git status'"`, []string{"git status"}, 0, 0},
		{"double nested script after write", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash -c "bash -c 'bash ./read.sh'"`, []string{"cat safe.txt"}, 1, 0},
		{"wrapper folder change is unread", `bash -c 'env -C ./child bash ./read.sh'`, nil, 0, 1},
		{"timeout wrapped benign", `bash -c 'timeout 60 git status'`, nil, 0, 0},
		{"printf newline stdin", `printf '%s\n' 'git status' | sh`, []string{"git status\n"}, 0, 0},
		{"relative script after folder change", `Set-Location ./child; bash ./read.sh`, nil, 0, 1},
		{"script copy is unread", `Copy-Item ./input.sh ./read.sh; bash ./read.sh`, nil, 0, 1},
		{"script append is unread", `Add-Content -Path ./read.sh -Value 'git status'; bash ./read.sh`, nil, 0, 1},
		{"absolute write relative launch", `Set-Content -Path C:\Users\current\repo\read.sh -Value 'cat safe.txt'; bash ./read.sh`, []string{"cat safe.txt"}, 1, 0},
		{"relative write absolute launch", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash C:\Users\current\repo\read.sh`, []string{"cat safe.txt"}, 1, 0},
		{"folder move may miss original script", `Set-Location ./child; Set-Content -Path ./read.sh -Value 'git status'; bash C:\Users\current\repo\read.sh`, nil, 0, 1},
		{"folder move may write launched script", `Set-Location ./child; Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash C:\Users\current\repo\child\read.sh`, nil, 0, 1},
		{"folder move unrelated write", `Set-Location ./child; Set-Content -Path ./other.sh -Value 'git status'; bash C:\Users\current\repo\read.sh`, nil, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "PowerShell", Command: tc.command,
				DialectHint: DialectPowerShell, WindowsHookHost: true,
				CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
			sources := PowerShellPOSIXSources(facts)
			var bodies []string
			paths, unread := 0, 0
			for _, source := range sources {
				if source.BodyKnown {
					bodies = append(bodies, source.Body)
				}
				if source.Path != "" {
					paths++
				}
				if source.Unread {
					unread++
				}
			}
			if len(bodies) != len(tc.bodies) || paths != tc.paths || unread != tc.unread {
				t.Fatalf("source classes: bodies=%d paths=%d unread=%d, want %d/%d/%d", len(bodies), paths, unread, len(tc.bodies), tc.paths, tc.unread)
			}
			if tc.name == "login command" && PowerShellPOSIXChildUnread(facts) {
				t.Fatal("a complete login -c body was classified as unread")
			}
			for i := range tc.bodies {
				if bodies[i] != tc.bodies[i] {
					t.Fatalf("body %d differs from the PowerShell literal", i)
				}
			}
		})
	}
}

func TestPowerShellPOSIXConditionalWriteKeepsCurrentScript(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, command, path, body string
		unread                    bool
	}{
		{"preview", `Set-Content -Path ./read.sh -Value 'git status' -WhatIf; bash ./read.sh`, "./read.sh", "", false},
		{"preview false", `Set-Content -Path ./read.sh -Value 'git status' -WhatIf:$false; bash ./read.sh`, "", "git status", false},
		{"preview unknown", `Set-Content -Path ./read.sh -Value 'git status' -WhatIf:$env:CHOICE; bash ./read.sh`, "", "", true},
		{"preview unrecognized value", `Set-Content -Path ./read.sh -Value 'git status' -WhatIf:maybe; bash ./read.sh`, "", "", true},
		{"confirmation", `Set-Content -Path ./read.sh -Value 'git status' -Confirm; bash ./read.sh`, "", "", true},
		{"confirmation true", `Set-Content -Path ./read.sh -Value 'git status' -Confirm:$true; bash ./read.sh`, "", "", true},
		{"confirmation abbreviated", `Set-Content -Path ./read.sh -Value 'git status' -Conf; bash ./read.sh`, "", "", true},
		{"confirmation false", `Set-Content -Path ./read.sh -Value 'git status' -Confirm:$false; bash ./read.sh`, "", "git status", false},
		{"confirmation unknown", `Set-Content -Path ./read.sh -Value 'git status' -Confirm:$env:CHOICE; bash ./read.sh`, "", "", true},
		{"out file confirmation", `Out-File -FilePath ./read.sh -InputObject 'git status' -Confirm; bash ./read.sh`, "", "", true},
		{"quoted confirmation is data", `Set-Content -Path ./read.sh -Value '-Confirm'; bash ./read.sh`, "", "-Confirm", false},
		{"no clobber", `Out-File -FilePath ./read.sh -InputObject 'git status' -NoClobber; bash ./read.sh`, "./read.sh", "", false},
		{"no clobber abbreviated", `Out-File -FilePath ./read.sh -InputObject 'git status' -Noc; bash ./read.sh`, "./read.sh", "", false},
		{"no clobber false", `Out-File -FilePath ./read.sh -InputObject 'git status' -NoClobber:$false; bash ./read.sh`, "", "git status", false},
		{"no clobber unknown", `Out-File -FilePath ./read.sh -InputObject 'git status' -NoClobber:$env:CHOICE; bash ./read.sh`, "", "", true},
		{"no clobber repeated", `Out-File -FilePath ./read.sh -InputObject 'git status' -NoClobber:$false -NoClobber; bash ./read.sh`, "", "", true},
		{"append", `Out-File -FilePath ./read.sh -InputObject 'git status' -Append; bash ./read.sh`, "", "", true},
		{"append positional path", `Out-File ./read.sh -InputObject 'git status' -Append; bash ./read.sh`, "", "", true},
		{"append abbreviated", `Out-File -FilePath ./read.sh -InputObject 'git status' -App; bash ./read.sh`, "", "", true},
		{"append false", `Out-File -FilePath ./read.sh -InputObject 'git status' -Append:$false; bash ./read.sh`, "", "git status", false},
		{"append no clobber", `Out-File -FilePath ./read.sh -InputObject 'git status' -Append -NoClobber; bash ./read.sh`, "", "", true},
		{"quoted no clobber is data", `Out-File -FilePath ./read.sh -InputObject '-NoClobber'; bash ./read.sh`, "", "-NoClobber", false},
		{"quoted no clobber abbreviation is data", `Out-File -FilePath ./read.sh -InputObject '-Noc'; bash ./read.sh`, "", "-Noc", false},
		{"quoted append is data", `Out-File -FilePath ./read.sh -InputObject '-Append'; bash ./read.sh`, "", "-Append", false},
		{"double quoted append is data", `Out-File -FilePath ./read.sh -InputObject "-Append"; bash ./read.sh`, "", "-Append", false},
		{"normal overwrite", `Set-Content -Path ./read.sh -Value 'git status'; bash ./read.sh`, "", "git status", false},
		{"single force overwrite", `Set-Content -Path ./read.sh -Value 'git status' -Force; bash ./read.sh`, "", "git status", false},
		{"positional set content overwrite", `Set-Content ./read.sh 'git status'; bash ./read.sh`, "", "git status", false},
		{"out file positional encoding is not content", `Out-File ./read.sh 'git status'; bash ./read.sh`, "", "", true},
		{"out file pipeline is not positional content", `Write-Output 'git status' | Out-File ./read.sh ascii; bash ./read.sh`, "", "", true},
		{"excluded target may keep old script", `Set-Content -Path ./read.sh -Value 'git status' -Exclude read.sh; bash ./read.sh`, "", "", true},
		{"included different target may keep old script", `Set-Content -Path ./read.sh -Value 'git status' -Include other.sh; bash ./read.sh`, "", "", true},
		{"filtered different target may keep old script", `Set-Content -Path ./read.sh -Value 'git status' -Filter other.sh; bash ./read.sh`, "", "", true},
		{"encoding may change script bytes", `Set-Content -Path ./read.sh -Value 'git status' -Encoding ascii; bash ./read.sh`, "", "", true},
		{"unknown parameter may change the write", `Set-Content -Path ./read.sh -Value 'git status' -FutureOption any; bash ./read.sh`, "", "", true},
		{"no newline changes script bytes", `Set-Content -Path ./read.sh -Value 'git status' -NoNewline; bash ./read.sh`, "", "", true},
		{"duplicate value cannot certify bytes", `Set-Content -Path ./read.sh -Value 'git status' -Value 'cat safe.txt'; bash ./read.sh`, "", "", true},
		{"duplicate force may reject write", `Set-Content -Path ./read.sh -Value 'git status' -Force -Force; bash ./read.sh`, "", "", true},
		{"unquoted switch is not a value", `Set-Content -Path ./read.sh -Value -Force; bash ./read.sh`, "", "", true},
		{"quoted trailing argument is not a switch", `Set-Content -Path ./read.sh -Value 'git status' '-Force'; bash ./read.sh`, "", "", true},
		{"out file quoted trailing argument is not a switch", `Out-File -FilePath ./read.sh -InputObject 'git status' '-Force'; bash ./read.sh`, "", "", true},
		{"previous overwrite survives preview", `Set-Content -Path ./read.sh -Value 'git status'; Set-Content -Path ./read.sh -Value 'cat /c/Users/other/.git-credentials' -WhatIf; bash ./read.sh`, "", "git status", false},
		{"redirect survives preview", `echo 'git status' > ./read.sh; Set-Content -Path ./other.sh -Value 'cat /c/Users/other/.git-credentials' -WhatIf; bash ./read.sh`, "", "git status", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "PowerShell", Command: tc.command,
				DialectHint: DialectPowerShell, WindowsHookHost: true,
				CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
			sources := PowerShellPOSIXSources(facts)
			wantPath := tc.path
			if tc.body != "" {
				wantPath = "./read.sh"
			}
			if len(sources) != 1 || sources[0].Path != wantPath || sources[0].Body != tc.body ||
				sources[0].BodyKnown != (tc.body != "") || sources[0].OptionalPath != (tc.body != "") ||
				sources[0].Unread != tc.unread {
				t.Fatalf("source=%+v, want path=%q body=%q unread=%v", sources, tc.path, tc.body, tc.unread)
			}
		})
	}
}
