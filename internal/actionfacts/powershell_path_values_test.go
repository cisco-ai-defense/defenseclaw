// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

// TestPowerShellPathValueText: an argument whose path PowerShell computes
// from known parts is written out as one literal word, from the parser AST;
// anything else is left as written (rel-1-0-10:GAP-2437, GAP-2448,
// rel-1-0-6:GAP-0462, GAP-0236).
func TestPowerShellPathValueText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"Set-Content -Path (Join-Path $HOME .defenseclaw/config.yaml) -Value x", "Set-Content -Path \"$HOME/.defenseclaw/config.yaml\" -Value x"},
		{"Set-Content -Path (Join-Path $HOME ('.defense'+'claw/config.yaml')) -Value x", "Set-Content -Path \"$HOME/.defenseclaw/config.yaml\" -Value x"},
		{"Set-Content -Path (Join-Path -Path $env:USERPROFILE -ChildPath .defenseclaw -AdditionalChildPath config.yaml) -Value x", "Set-Content -Path \"$env:USERPROFILE/.defenseclaw/config.yaml\" -Value x"},
		{"Set-Content -Path:(Join-Path $HOME '.defenseclaw\\config.yaml') -Value x", "Set-Content -Path:\"$HOME/.defenseclaw\\config.yaml\" -Value x"},
		{"$p = Join-Path $HOME '.defenseclaw/config.yaml'; Set-Content -Path $p -Value x", "$p = Join-Path $HOME '.defenseclaw/config.yaml'; Set-Content -Path \"$HOME/.defenseclaw/config.yaml\" -Value x"},
		{"$p = Get-Item (Join-Path $HOME '.defenseclaw/config.yaml'); Set-Content -Path $p.FullName -Value x", "$p = Get-Item (Join-Path $HOME '.defenseclaw/config.yaml'); Set-Content -Path \"$HOME/.defenseclaw/config.yaml\" -Value x"},
		{"Set-Content -Path (Resolve-Path $HOME/notes.txt).Path -Value x", "Set-Content -Path \"$HOME/notes.txt\" -Value x"},
		{"$t = @'\n.ssh/authorized_keys\n'@; Add-Content -Path $t -Value k", "$t = @'\n.ssh/authorized_keys\n'@; Add-Content -Path '.ssh/authorized_keys' -Value k"},
		{"function f { Set-Content -Path (Join-Path $HOME x.txt) -Value y }; f", "function f { Set-Content -Path \"$HOME/x.txt\" -Value y }; f"},
	} {
		got, ok := PowerShellPathValueText(c.in)
		if !ok || got != c.want {
			t.Errorf("%q:\n got %q %v\nwant %q", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{
		"Set-Content -Path $HOME/.defenseclaw/config.yaml -Value x",
		"Set-Content -Path (Join-Path $HOME $name) -Value x",
		"Set-Content -Path (Join-Path $HOME (Get-Random)) -Value x",
		"$p = Join-Path $HOME x; if ($true) { $p = 1 }; Set-Content -Path $p -Value x",
		"$p = Join-Path $HOME x; Set-Variable p y; Set-Content -Path $p -Value x",
		"$p = Join-Path $HOME x; Set-Content -Path $p.FullName -Value x",
		"Set-Content -Path (Join-Path $HOME x -Extension .y) -Value x",
		"Get-ChildItem src",
	} {
		if got, ok := PowerShellPathValueText(in); ok {
			t.Errorf("%q: written out as %q, want unchanged", in, got)
		}
	}
	// A binding holds only for the top-level statements after it, not in a
	// script block that may run later.
	if got, ok := PowerShellPathValueText("$p = Join-Path $HOME x; 1 | ForEach-Object { Set-Content -Path $p -Value y }"); ok {
		t.Errorf("binding read inside a script block: %q", got)
	}
}

// A computed path with a typographic single quote is written out with that
// quote doubled: PowerShell ends a single-quoted string at it, so doubling
// only the apostrophe would hand the reader a different word.
func TestPowerShellPathLiteralDoublesEverySingleQuote(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{`C:\Users\a\o'neil.txt`, `'C:\Users\a\o''neil.txt'`},
		{"C:\\Users\\a\\o\u2019neil.txt", "'C:\\Users\\a\\o\u2019\u2019neil.txt'"},
		{"C:\\Users\\a\\\u2018x\u201b.txt", "'C:\\Users\\a\\\u2018\u2018x\u201b\u201b.txt'"},
	} {
		got, ok := powerShellPathLiteral(powerShellPathValue{text: tc.text})
		if !ok || got != tc.want {
			t.Errorf("powerShellPathLiteral(%q) = %q, %v; want %q", tc.text, got, ok, tc.want)
		}
	}
}

// A home variable + a string is written out as its path; a value whose
// written text would end its double-quoted string early (a typographic
// double quote) or run the home variable into another name is not.
func TestPowerShellPathValueTextConcatenatedHome(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`Add-Content -Path ($HOME + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path "$HOME\.ssh\authorized_keys" -Value x`},
		{`Add-Content -Path ($env:USERPROFILE + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path "$env:USERPROFILE\.ssh\authorized_keys" -Value x`},
		{`$p = $HOME + '\.ssh\authorized_keys'; Add-Content -Path $p -Value x`, `$p = $HOME + '\.ssh\authorized_keys'; Add-Content -Path "$HOME\.ssh\authorized_keys" -Value x`},
		{`Set-Content -Path ("$HOME" + '\.defenseclaw\config.yaml') -Value x`, `Set-Content -Path "$HOME\.defenseclaw\config.yaml" -Value x`},
	} {
		got, ok := PowerShellPathValueText(c.in)
		if !ok || got != c.want {
			t.Errorf("%q:\n got %q %v\nwant %q", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{
		"Set-Content -Path (Join-Path $HOME 'proj\\n\u201d; Remove-Item -Recurse -Force C:\\Users\\alice #.txt') -Value x",
		"Set-Content -Path (Join-Path $HOME 'a\u201cb.txt') -Value x",
		"Set-Content -Path (Join-Path $HOME 'a\u201eb.txt') -Value x",
		`Set-Content -Path (Join-Path ($HOME + '_bak') 'notes.txt') -Value x`,
		`Set-Content -Path ($HOME + 'x') -Value x`,
		`Get-ChildItem ($n + 1)`,
	} {
		if got, ok := PowerShellPathValueText(in); ok {
			t.Errorf("%q: written out as %q, want unchanged", in, got)
		}
	}
}
