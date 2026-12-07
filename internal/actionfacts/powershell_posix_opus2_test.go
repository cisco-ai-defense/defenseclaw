// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"
)

// Startup files and PowerShell 5.1 argv conversion can add unknown work, but
// they cannot erase a protected action proved by the literal child body.
func TestPowerShellPOSIXChildPositiveReadingBesideUnknown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command, body string
		unknown             bool
		credential          bool
	}{
		{"login shell", `bash -lc "cat /c/Users/other/.git-credentials"`, `cat /c/Users/other/.git-credentials`, false, true},
		{"interactive shell", `sh -ic 'cat C:/Users/other/.git-credentials'`, `cat C:/Users/other/.git-credentials`, false, true},
		{"quoted native body", `bash -c 'cat "C:/Users/other/.git-credentials"'`, `cat "C:/Users/other/.git-credentials"`, true, true},
		{"benign backslash only", `bash -c 'printf %s\n hello'`, `printf %s\n hello`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "PowerShell", Command: tc.command,
				DialectHint: DialectPowerShell, WindowsHookHost: true,
				CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
			bodies := PowerShellPOSIXChildCommands(facts)
			if len(bodies) != 1 || bodies[0] != tc.body {
				t.Errorf("bodies=%q, want one %q", bodies, tc.body)
			}
			if got := PowerShellPOSIXChildUnread(facts); got != tc.unknown {
				t.Errorf("unknown=%v, want %v", got, tc.unknown)
			}
			if got := gap0341ReadsCredentialFile(facts); got != tc.credential {
				t.Errorf("credential read=%v, want %v", got, tc.credential)
			}
		})
	}
}

// A bare bash.exe can be either Git Bash or the Windows WSL launcher; a
// positive drive-mount finding from the WSL reading must be retained.
func TestPowerShellBareBashWSLDriveMountPositiveReading(t *testing.T) {
	t.Parallel()
	facts := Analyze(Input{Tool: "PowerShell",
		Command:     `bash.exe -lc "cat /mnt/c/Users/other/.git-credentials"`,
		DialectHint: DialectPowerShell, WindowsHookHost: true,
		CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
	if !gap0341ReadsCredentialFile(facts) {
		t.Errorf("bare bash.exe lost WSL drive-mount credential read: %+v", facts.Paths)
	}
}

func TestPowerShellPOSIXStaticSourceHasLauncherAndReading(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		`echo 'cat /c/Users/other/.git-credentials' | bash`,
		`echo 'cat /c/Users/other/.git-credentials' > ./read.sh; bash ./read.sh`,
	} {
		facts := Analyze(Input{Tool: "PowerShell", Command: command,
			DialectHint: DialectPowerShell, WindowsHookHost: true,
			CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
		if !HasPowerShellPOSIXLauncher(facts) {
			t.Errorf("%q: missing launcher", command)
		}
		twin, ok, _, _, _, _ := RunTimeShellTwinReading(command)
		if !ok || twin == command {
			t.Errorf("%q: source reader returned twin=%q, ok=%v", command, twin, ok)
		}
		children := PowerShellPOSIXChildCommands(Analyze(Input{Tool: "PowerShell", Command: twin,
			DialectHint: DialectPowerShell, WindowsHookHost: true,
			CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`}))
		if len(children) != 1 || strings.TrimSpace(children[0]) != `cat /c/Users/other/.git-credentials` {
			t.Errorf("%q: rewritten children=%q", command, children)
		}
	}
}
