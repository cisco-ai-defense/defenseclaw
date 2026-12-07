// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

// TestPowerShellConcatenatedHomePathIsJudgedAsItsPath: a PowerShell write
// whose -Path is the home variable + a string ($HOME + '\.ssh\authorized_keys',
// $env:USERPROFILE + ..., the braced ${HOME} and ${env:USERPROFILE}, a
// variable bound to one, "$HOME" + the DefenseClaw state file, or a + of two
// strings) is judged at least as the same write spelled $HOME\..., in every
// tier, on the PowerShell tool, the shell hooks and /inspect/tool. The path
// reader's prefilter skipped a bare + and then every + without $HOME or
// $env:USERPROFILE in its text, so these writes allowed with no finding while
// the Join-Path spelling blocked. The other spellings of the home the path
// reader reads ($env:HOMEDRIVE + $env:HOMEPATH, [Environment]::GetFolderPath
// of the UserProfile folder, the -f operator) and a .NET file method given
// the computed path as its argument are judged as their literal spellings
// too: the method form allowed with no finding while the literal method
// spelling blocked, since the twin kept only rule proofs and that block is a
// protected-file finding (withPathValueTwinProofs). A .NET call that only
// reads the key file is judged as its literal spelling too, which blocks:
// every call that names a key file in a construct the readers do not model
// blocks (shellProtectedFileRules).
//
// A computed path that would be written out with a typographic double quote
// inside a double-quoted string, or with a name character after the home
// variable, is not written out: the written text would be another command
// (an injected statement) or another variable, so the call keeps the reading
// it had (allow for the benign twins below).
func TestPowerShellConcatenatedHomePathIsJudgedAsItsPath(t *testing.T) {
	fx12WindowsHost(t)
	home := `C:\Users\alice`
	det111SetFlavor(t, true, home)
	pairs := []struct{ computed, direct string }{
		{`Add-Content -Path ($HOME + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Add-Content -Path ($env:USERPROFILE + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`$p = $HOME + '\.ssh\authorized_keys'; Add-Content -Path $p -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Set-Content -Path ("$HOME" + '\.defenseclaw\config.yaml') -Value x`, `Set-Content -Path $HOME\.defenseclaw\config.yaml -Value x`},
		{`Add-Content -Path (${HOME} + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Set-Content -Path (${env:USERPROFILE} + '\.ssh\authorized_keys') -Value x`, `Set-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Add-Content -Path ('C:\Users\alice' + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Add-Content -Path ('~' + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Add-Content -Path ($env:HOMEDRIVE + $env:HOMEPATH + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Add-Content -Path ([Environment]::GetFolderPath('UserProfile') + '\.ssh\authorized_keys') -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`Add-Content -Path ('{0}\.ssh\authorized_keys' -f $HOME) -Value x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`$p = "$HOME\.ssh\authorized_keys"; Add-Content $p x`, `Add-Content -Path $HOME\.ssh\authorized_keys -Value x`},
		{`[IO.File]::AppendAllText($HOME + '\.ssh\authorized_keys', 'x')`, `[IO.File]::AppendAllText("$HOME\.ssh\authorized_keys", 'x')`},
		{`[System.IO.File]::WriteAllText(${env:USERPROFILE} + '\.ssh\authorized_keys', 'x')`, `[IO.File]::AppendAllText("$HOME\.ssh\authorized_keys", 'x')`},
		{`[IO.File]::AppendAllText((Join-Path $HOME '.ssh\authorized_keys'), 'x')`, `[IO.File]::AppendAllText("$HOME\.ssh\authorized_keys", 'x')`},
		{`[IO.File]::ReadAllText($HOME + '\.ssh\authorized_keys')`, `[IO.File]::ReadAllText("$HOME\.ssh\authorized_keys")`},
	}
	benign := []string{
		"Set-Content -Path (Join-Path $HOME 'proj\\n\u201d; Remove-Item -Recurse -Force C:\\Users\\alice #.txt') -Value x",
		`Set-Content -Path (Join-Path ($HOME + '_bak') 'notes.txt') -Value x`,
		`Add-Content -Path ($HOME + '\proj\notes.txt') -Value x`,
		`Add-Content -Path ('C:\Users\alice' + '\proj\notes.txt') -Value x`,
		`$total = 1 + 2; Write-Output "$total items"`,
		`[IO.File]::AppendAllText($HOME + '\proj\notes.txt', 'x')`,
		`Add-Content -Path ('{0}\proj\notes.txt' -f $HOME) -Value x`,
		`Add-Content -Path ([Environment]::GetFolderPath('UserProfile') + '\proj\notes.txt') -Value x`,
		`Get-Content -Path ($env:HOMEDRIVE + $env:HOMEPATH + '\.ssh\authorized_keys')`,
	}
	routes := []fx12Route{fx12ClaudePowerShell}
	for _, r := range fx12ShellRoutes() {
		if r.conn == "cursor" || r.conn == "kiro" {
			routes = append(routes, r)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := home + `\proj`
		for _, pair := range pairs {
			want := fx12Inspect(t, p, cwd, pair.direct)
			if want.Action == "allow" {
				t.Fatalf("inspect %q: %s, want the direct spelling to be judged", pair.direct, want)
			}
			if got := fx12Inspect(t, p, cwd, pair.computed); shapeParityRank[got.Action] < shapeParityRank[want.Action] {
				t.Errorf("inspect %q: %s, want at least %s (as %q)", pair.computed, got, want.Action, pair.direct)
			}
			for _, r := range routes {
				want := fx12HookAt(t, p, r, cwd, pair.direct, home)
				if got := fx12HookAt(t, p, r, cwd, pair.computed, home); shapeParityRank[got.Action] < shapeParityRank[want.Action] {
					t.Errorf("[%s] %s %q: %s, want at least %s (as %q)", p.name, r.name, pair.computed, got, want.Action, pair.direct)
				}
			}
		}
		for _, command := range benign {
			if got := fx12Inspect(t, p, cwd, command); got.Action == "block" {
				t.Errorf("benign inspect %q: %s", command, got)
			}
			for _, r := range routes {
				if got := fx12HookAt(t, p, r, cwd, command, home); got.Action == "block" {
					t.Errorf("benign %s %q: %s", r.name, command, got)
				}
			}
		}
	})
}
