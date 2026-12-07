// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

func TestPowerShellPOSIXChildLegacyNativeArgvAmbiguity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command string
		unknown bool
	}{
		{`bash -lc 'printf "%s\n" "a\"b"'`, true},
		{`bash -c 'printf %s\n hello'`, false},
		{`bash -lc "git status"`, false},
		{`bash -lc "cat README.md"`, false},
		{`bash -lc "cat /c/Users/other/.git-credentials"`, false},
	} {
		facts := Analyze(Input{Tool: "PowerShell", Command: tc.command,
			DialectHint: DialectPowerShell, WindowsHookHost: true,
			CWD: `C:\Users\current\repo`, ActiveHome: `C:\Users\current`})
		if got := PowerShellPOSIXChildUnread(facts); got != tc.unknown {
			t.Errorf("%q: unknown=%v, want %v", tc.command, got, tc.unknown)
		}
	}
}
