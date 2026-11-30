// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
	"time"
)

// TestStripPowerShellBlockComments: a <# ... #> block comment ends at its #>,
// so the statement after it on the same line stays for the Windows command
// recognizers; a line comment still ends at the line end (CHK-FX12-PWSH).
func TestStripPowerShellBlockComments(t *testing.T) {
	for _, c := range []struct{ in, keep, drop string }{
		{"<# n #>; Remove-Item -Recurse -Force build", "Remove-Item -Recurse -Force build", "<#"},
		{"Get-Date <# a\nb #> ; Get-Location", "Get-Location", "b #>"},
		{"Get-Date # note\nGet-Location", "Get-Location", "note"},
		{"Get-Date '<# not a comment #>'", "'<# not a comment #>'", ""},
		{"<# unclosed; Get-Location", "Get-Location", ""},
	} {
		got := stripPowerShellComments(c.in, windowsDialectPowerShell)
		if !strings.Contains(got, c.keep) || c.drop != "" && strings.Contains(got, c.drop) {
			t.Errorf("stripPowerShellComments(%q) = %q, want %q kept and %q dropped", c.in, got, c.keep, c.drop)
		}
	}
	// Linear in the text: a megabyte of closed and of unclosed block
	// comments (CHK-FX12-PWSH r2).
	for _, in := range []string{strings.Repeat("<##>", 1<<18), strings.Repeat("<#", 1<<19)} {
		start := time.Now()
		stripPowerShellComments(in, windowsDialectPowerShell)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("stripPowerShellComments of %d bytes took %s", len(in), elapsed)
		}
	}
}
