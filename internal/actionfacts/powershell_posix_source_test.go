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
		{"echo written script", `echo 'cat ''safe.txt''' > ./read.sh; bash ./read.sh`, []string{"cat 'safe.txt'"}, 0, 0},
		{"cmdlet written script", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash ./read.sh`, []string{"cat safe.txt"}, 0, 0},
		{"independent script and stdin", `bash ./read.sh; echo 'git status' | bash`, []string{"git status"}, 1, 0},
		{"dynamic stdin", `Get-Content ./dynamic.sh | bash`, nil, 0, 1},
		{"login command", `bash -lc "git status"`, nil, 0, 0},
		{"printf newline stdin", `printf '%s\n' 'git status' | sh`, []string{"git status\n"}, 0, 0},
		{"relative script after folder change", `Set-Location ./child; bash ./read.sh`, nil, 0, 1},
		{"script copy is unread", `Copy-Item ./input.sh ./read.sh; bash ./read.sh`, nil, 0, 1},
		{"script append is unread", `Add-Content -Path ./read.sh -Value 'git status'; bash ./read.sh`, nil, 0, 1},
		{"absolute write relative launch", `Set-Content -Path C:\Users\current\repo\read.sh -Value 'cat safe.txt'; bash ./read.sh`, []string{"cat safe.txt"}, 0, 0},
		{"relative write absolute launch", `Set-Content -Path ./read.sh -Value 'cat safe.txt'; bash C:\Users\current\repo\read.sh`, []string{"cat safe.txt"}, 0, 0},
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
