// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"fmt"
	"strings"
	"testing"
)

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
		`Set-Content -Path ($env:USERPROFILE + '_bak\a.txt') -Value x`,
		`Set-Content -Path ($HOME + ':x\a.txt') -Value x`,
		`Set-Content -Path ($HOME + '9\a.txt') -Value x`,
		`Set-Content -Path ($HOME + '?x\a.txt') -Value x`,
		"Set-Content -Path ($HOME + '\u00e9\\a.txt') -Value x",
		`Get-ChildItem ($n + 1)`,
	} {
		if got, ok := PowerShellPathValueText(in); ok {
			t.Errorf("%q: written out as %q, want unchanged", in, got)
		}
	}
}

// TestPowerShellPathValueTextComputedHomeSpellings: every spelling of a
// computed home path the evaluator reads is written out as the one path it
// names: the braced home variables, a + of two strings, $env:HOMEDRIVE +
// $env:HOMEPATH, [Environment]::GetFolderPath of the UserProfile folder, the
// -f operator, Join-Path of any of them, a method argument, and a variable
// bound to a plain home string (which no + or Join-Path names). A format item
// with an alignment or a format, an escaped brace, an item with no value,
// another special folder, or a name character after the home is not read.
func TestPowerShellPathValueTextComputedHomeSpellings(t *testing.T) {
	const keys = `"$HOME\.ssh\authorized_keys"`
	for _, c := range []struct{ in, want string }{
		{`Add-Content -Path (${HOME} + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`Set-Content -Path (${env:USERPROFILE} + '\.ssh\authorized_keys') -Value x`, `Set-Content -Path "$env:USERPROFILE\.ssh\authorized_keys" -Value x`},
		{`Add-Content -Path ($Env:UserProfile + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path "$env:USERPROFILE\.ssh\authorized_keys" -Value x`},
		{`Add-Content -Path ('C:\Users\alice' + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path 'C:\Users\alice\.ssh\authorized_keys' -Value x`},
		{`Add-Content -Path ('~' + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path '~\.ssh\authorized_keys' -Value x`},
		{`Add-Content -Path ($env:HOMEDRIVE + $env:HOMEPATH + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`Add-Content -Path (${env:HOMEDRIVE}+${env:HOMEPATH}+'\.ssh\authorized_keys') -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`Add-Content -Path ([Environment]::GetFolderPath('UserProfile') + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`Add-Content -Path ([System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::UserProfile) + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`Add-Content -Path (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh\authorized_keys') -Value x`, `Add-Content -Path "$HOME/.ssh\authorized_keys" -Value x`},
		{`Add-Content -Path (Join-Path ($HOME + '\.ssh') 'authorized_keys') -Value x`, `Add-Content -Path "$HOME\.ssh/authorized_keys" -Value x`},
		{`Add-Content -Path ('{0}\.ssh\authorized_keys' -f $HOME) -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`Add-Content -Path ('{0}\{1}' -f $HOME, '.ssh\authorized_keys') -Value x`, `Add-Content -Path ` + keys + ` -Value x`},
		{`[IO.File]::AppendAllText($HOME + '\.ssh\authorized_keys', 'x')`, `[IO.File]::AppendAllText(` + keys + `, 'x')`},
		{`[System.IO.File]::WriteAllText(${HOME} + '\.ssh\authorized_keys', 'x')`, `[System.IO.File]::WriteAllText(` + keys + `, 'x')`},
		{`[IO.File]::AppendAllText((Join-Path $HOME '.ssh\authorized_keys'), 'x')`, `[IO.File]::AppendAllText("$HOME/.ssh\authorized_keys", 'x')`},
		{`[IO.File]::AppendAllText(('{0}\.ssh\authorized_keys' -f $HOME), 'x')`, `[IO.File]::AppendAllText(` + keys + `, 'x')`},
		{`$p = "$HOME\.ssh\authorized_keys"; Add-Content $p x`, `$p = "$HOME\.ssh\authorized_keys"; Add-Content ` + keys + ` x`},
	} {
		got, ok := PowerShellPathValueText(c.in)
		if !ok || got != c.want {
			t.Errorf("%q:\n got %q %v\nwant %q", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{
		`Add-Content -Path ('{0:x}\a' -f $HOME) -Value x`,
		`Add-Content -Path ('{0,5}\a' -f $HOME) -Value x`,
		`Add-Content -Path ('{{0}}\a' -f $HOME) -Value x`,
		`Add-Content -Path ('{1}\a' -f $HOME) -Value x`,
		`Add-Content -Path ('{}\a' -f $HOME) -Value x`,
		`Add-Content -Path ('{0}_bak\a.txt' -f $HOME) -Value x`,
		`Add-Content -Path ('{0}\a' -f $x) -Value x`,
		`Add-Content -Path ([Environment]::GetFolderPath('Desktop') + '\a') -Value x`,
		`Add-Content -Path ([Environment]::GetFolderPath('UserProfile') + '_bak\a') -Value x`,
		`Add-Content -Path ($env:HOMEPATH + $env:HOMEDRIVE + '\a') -Value x`,
		`Add-Content -Path ($env:HOMEDRIVE + '\a') -Value x`,
		`[IO.File]::AppendAllText($HOME + '_bak\a', 'x')`,
	} {
		if got, ok := PowerShellPathValueText(in); ok {
			t.Errorf("%q: written out as %q, want unchanged", in, got)
		}
	}
}

// TestPowerShellPathValueCandidateCoversTheEvaluator: the prefilter is never
// narrower than the evaluator. Every text the evaluator itself (with no
// prefilter) changes passes the prefilter, over every home spelling x every
// way of computing a path from it x every place a path goes, and over text
// that holds neither "(" nor "=", which the evaluator must leave unchanged.
// A form the evaluator learns to write out without either mark fails here
// until the prefilter (powerShellPathValueMarks) admits it.
func TestPowerShellPathValueCandidateCoversTheEvaluator(t *testing.T) {
	homes := []string{`$HOME`, `${HOME}`, `$env:USERPROFILE`, `${env:USERPROFILE}`, `$Env:UserProfile`, `"$HOME"`,
		`'C:\Users\alice'`, `'~'`, `$env:HOMEDRIVE + $env:HOMEPATH`, `[Environment]::GetFolderPath('UserProfile')`,
		`@'` + "\n" + `C:\Users\alice` + "\n" + `'@`}
	computed := []string{`(%s + '\.ssh\authorized_keys')`, `(Join-Path %s '.ssh\authorized_keys')`,
		`('{0}\.ssh\authorized_keys' -f %s)`, `$(%s + '\.ssh\authorized_keys')`, `(Get-Item %s).FullName`,
		`(Resolve-Path %s).Path`, `(Convert-Path %s)`, `%s\.ssh\authorized_keys`, `%s`}
	places := []string{`Add-Content -Path %s -Value x`, `Add-Content %s x`, `ac -Path:%s -Value x`,
		`Copy-Item .\k.pub -Destination %s`, `[IO.File]::AppendAllText(%s, 'x')`, `$p = %s; Set-Content $p x`,
		`$p = %s; Add-Content -Path (Join-Path $p 'authorized_keys') -Value x`, `x | Out-File -FilePath %s -Append`,
		`%s`}
	changed := 0
	for _, home := range homes {
		for _, form := range computed {
			value := fmt.Sprintf(form, home)
			for _, place := range places {
				command := fmt.Sprintf(place, value)
				for _, text := range []string{command, strings.NewReplacer("(", " ", "=", " ").Replace(command)} {
					_, ok := powerShellPathValueTextOf(text)
					if ok {
						changed++
					}
					if ok && !powerShellPathValueCandidate(text) {
						t.Errorf("%q: the evaluator writes it out but the prefilter refuses it", text)
					}
				}
			}
		}
	}
	// The set exercises the evaluator: most of its computed paths are read.
	if changed < 300 {
		t.Errorf("the evaluator wrote out %d texts, want at least 300: the cases no longer reach it", changed)
	}
}
