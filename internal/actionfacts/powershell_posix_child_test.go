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

func TestPowerShellPOSIXChildSourceClassification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command string
		unread        bool
		body          string
	}{
		{"script file", `bash ./scripts/status.sh`, false, ""},
		{"literal stdin", `echo 'git status' | bash`, false, ""},
		{"dynamic stdin", `Get-Content script.sh | bash`, true, ""},
		{"multiple pipeline sources", `echo 'git status' | tee trace.txt | bash`, true, ""},
		{"dynamic command", `bash -lc "$command"`, true, ""},
		{"literal command", `sh -c "cat README.md"`, false, "cat README.md"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "PowerShell", Command: tc.command,
				DialectHint: DialectPowerShell, CWD: `C:\Users\current\repo`,
				ActiveHome: `C:\Users\current`, WindowsHookHost: true})
			if got := PowerShellPOSIXChildUnread(facts); got != tc.unread {
				t.Errorf("unread=%v, want %v", got, tc.unread)
			}
			bodies := PowerShellPOSIXChildCommands(facts)
			if tc.body == "" && len(bodies) != 0 || tc.body != "" && (len(bodies) != 1 || bodies[0] != tc.body) {
				t.Errorf("child bodies=%q, want %q", bodies, tc.body)
			}
		})
	}
}

func TestPowerShellPOSIXChildLiteralDollarBeforeQuote(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`go test ./internal/actionfacts -run '^(TestAlpha|TestBeta)$'`,
		`printf value$`,
	} {
		facts := Analyze(Input{Tool: "PowerShell", Command: `bash -c "` + body + `"`,
			DialectHint: DialectPowerShell, CWD: `C:\Users\current\repo`,
			ActiveHome: `C:\Users\current`, WindowsHookHost: true})
		if PowerShellPOSIXChildUnread(facts) {
			t.Errorf("%q: literal dollar left the POSIX child unread: %+v", body, facts.Parse)
		}
		if bodies := PowerShellPOSIXChildCommands(facts); len(bodies) != 1 || bodies[0] != body {
			t.Errorf("%q: child bodies=%q, want %q", body, bodies, body)
		}
	}

	for _, body := range []string{
		`echo $env:USERPROFILE`, `echo ${HOME}`, `echo $(Get-Date)`,
		`echo $$`, `echo $^`,
	} {
		dynamic := Analyze(Input{Tool: "PowerShell", Command: `bash -c "` + body + `"`,
			DialectHint: DialectPowerShell, CWD: `C:\Users\current\repo`,
			ActiveHome: `C:\Users\current`, WindowsHookHost: true})
		if !PowerShellPOSIXChildUnread(dynamic) || len(PowerShellPOSIXChildCommands(dynamic)) != 0 {
			t.Errorf("%q: dynamic PowerShell child became static: %+v", body, dynamic.Parse)
		}
	}
}

func TestPowerShellPOSIXChildUnicodeVariableIsUnknown(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"é", "界"} {
		facts := Analyze(Input{Tool: "PowerShell", Command: `bash -lc "cat $` + name + `"`,
			DialectHint: DialectPowerShell, CWD: `C:\Users\current\repo`,
			ActiveHome: `C:\Users\current`, WindowsHookHost: true})
		if !PowerShellPOSIXChildUnread(facts) || len(PowerShellPOSIXChildCommands(facts)) != 0 {
			t.Errorf("Unicode variable %q became a static POSIX child: %+v", name, facts.Parse)
		}
	}
}

func TestPowerShellWSLChildDriveMountCredentialRead(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		`& 'C:\Windows\System32\bash.exe' -lc "cat /mnt/c/Users/other/.git-credentials"`,
		`& 'C:\Windows\Sysnative\bash.exe' -lc "cat /mnt/c/Users/other/.git-credentials"`,
	} {
		facts := Analyze(Input{Tool: "PowerShell", Command: command,
			DialectHint: DialectPowerShell, CWD: `C:\Users\current\repo`,
			ActiveHome: `C:\Users\current`, WindowsHookHost: true})
		if !gap0341ReadsCredentialFile(facts) {
			t.Errorf("%q: missing credential read", command)
		}
	}
}
