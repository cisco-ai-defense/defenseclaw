// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"
)

func TestPowerShellPOSIXChildCredentialRead(t *testing.T) {
	t.Parallel()
	for _, control := range []Input{
		{Tool: "PowerShell", Command: `Get-Content C:\Users\other\.git-credentials`, DialectHint: DialectPowerShell},
		{Tool: "Bash", Command: `bash -c "cat /c/Users/other/.git-credentials"`, DialectHint: DialectPOSIX},
	} {
		control.CWD = `C:\Users\current\repo`
		control.ActiveHome = `C:\Users\current`
		control.WindowsHookHost = true
		if facts := Analyze(control); !gap0341ReadsCredentialFile(facts) {
			t.Errorf("plain control %q lacked a credential read", control.Command)
		}
	}
	for _, executable := range []string{"bash.exe", "sh.exe", `& 'C:\Program Files\Git\bin\bash.exe'`} {
		for _, flag := range []string{"-c", "-lc", "-ic"} {
			for _, target := range []string{"/c/Users/other/.git-credentials", "C:/Users/other/.git-credentials"} {
				command := executable + ` ` + flag + ` "cat ` + target + `"`
				t.Run(strings.ReplaceAll(command, "/", "_"), func(t *testing.T) {
					facts := Analyze(Input{Tool: "PowerShell", Command: command, DialectHint: DialectPowerShell,
						CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`, WindowsHookHost: true})
					if !gap0341ReadsCredentialFile(facts) {
						t.Fatalf("missing nested read: parse=%+v commands=%+v paths=%+v", facts.Parse, facts.Commands, facts.Paths)
					}
				})
			}
		}
	}
	for _, body := range []string{"git status", "cat README.md"} {
		facts := Analyze(Input{Tool: "PowerShell", Command: `bash -lc "` + body + `"`, DialectHint: DialectPowerShell,
			CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`, WindowsHookHost: true})
		if gap0341ReadsCredentialFile(facts) {
			t.Fatalf("benign child gained credential read: %s", body)
		}
	}
}
