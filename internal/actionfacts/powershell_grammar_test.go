// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

// TestPowerShellGrammarOnly: text is PowerShell code by its grammar when the
// PowerShell parser reads it with no error and the POSIX grammar refuses it,
// or when a top-level statement assigns a PowerShell variable; any other text
// is left to the dialect inference (rel-1-0-10:GAP-2411, GAP-2394).
func TestPowerShellGrammarOnly(t *testing.T) {
	for _, test := range []struct {
		command string
		want    bool
	}{
		{"(Get-Date).ToString('o')\nWrite-Output done", true},
		{"[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12\nGet-Date", true},
		{"$x = 1; Get-Date 2>$null", true},
		{"$r = Get-Process; $r | Select-Object -First 3 2>$null", true},
		{"$x += 2", true},
		// POSIX text, and text both grammars read with no PowerShell-only statement.
		{"ls -la\ngit status", false},
		{"x=1; echo $x 2>/dev/null", false},
		{"echo $x = 1", false},
		{"Get-ChildItem -Recurse src", false},
		{"git log --oneline | head -5", false},
		// An assignment inside a script block or a subexpression is not a
		// statement of the script itself.
		{"Get-Item x | ForEach-Object { $y = 1 }", false},
		// Text neither grammar reads.
		{"echo ((", false},
		{"", false},
	} {
		if got := PowerShellGrammarOnly(test.command); got != test.want {
			t.Errorf("PowerShellGrammarOnly(%q) = %v, want %v", test.command, got, test.want)
		}
	}
}
