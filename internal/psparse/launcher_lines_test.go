// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package psparse

import "testing"

// TestLauncherScriptOverSeveralLines: a quoted -Command word with a line break
// is the script the host runs, read as its own source (nativeWord,
// rel-1-0-10:GAP-2398). A backtick, another control rune or a wildcard in the
// word keeps it opaque, as on one line.
func TestLauncherScriptOverSeveralLines(t *testing.T) {
	for _, c := range []struct {
		name, source, text string
		static             bool
	}{
		{"double quotes", "powershell -NoProfile -Command \"Get-Date\nGet-Location\"", "Get-Date\nGet-Location", true},
		{"single quotes", "pwsh -NoProfile -Command 'Get-Date\r\nGet-Location'", "Get-Date\r\nGet-Location", true},
		{"one line", "powershell -NoProfile -Command \"Get-Date; Get-Location\"", "Get-Date; Get-Location", true},
		{"backtick", "powershell -Command \"Get-Date\nGet-`Location\"", "", false},
		{"tab", "powershell -Command \"Get-Date\n\tGet-Location\"", "", false},
		{"wildcard", "powershell -Command \"Get-Date\nGet-ChildItem *\"", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			script, _ := Parse(c.source, Options{Dialect: DialectUnknown})
			nested := ExtractNestedScripts(script)
			if len(nested) != 1 {
				t.Fatalf("%d nested scripts, want 1", len(nested))
			}
			if nested[0].Static != c.static || nested[0].Text != c.text {
				t.Fatalf("static=%v text=%q, want static=%v text=%q (reason %s)",
					nested[0].Static, nested[0].Text, c.static, c.text, nested[0].Reason)
			}
		})
	}
}

// TestLauncherMultiLineLegacyTrailingBackslashStaysOpaque pins that a multiline
// -Command body with whitespace ending in a trailing backslash stays opaque
// under legacy/unknown PowerShell dialects (Windows PowerShell 5.1 quoting).
func TestLauncherMultiLineLegacyTrailingBackslashStaysOpaque(t *testing.T) {
	src := "powershell -NoProfile -Command \"Get-Date\nWrite-Output foo \\\""
	for _, dialect := range []Dialect{DialectUnknown, DialectWindowsPS51} {
		script, _ := Parse(src, Options{Dialect: dialect})
		nested := ExtractNestedScripts(script)
		if len(nested) != 1 || nested[0].Static || nested[0].Reason != ReasonLegacyQuoting {
			t.Fatalf("%v: got %+v, want opaque ReasonLegacyQuoting", dialect, nested)
		}
	}
}
