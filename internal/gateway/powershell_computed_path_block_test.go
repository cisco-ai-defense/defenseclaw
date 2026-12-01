// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// TestPowerShellComputedPathInScriptBlocksIsReadAsItsPath: a computed path
// (Join-Path $HOME ...) to the DefenseClaw state file in a function body, a
// Set-Item Function: body or a pipeline callback block gets the answer the
// same call spelled with the literal path gets, in every tier, on the
// PowerShell tool, the shell hooks and /inspect/tool (rel-1-0-10:GAP-2448,
// rel-1-0-6:GAP-0456). The effects lane proves a write in such a block, but
// it read only the call as sent, where the path operand is "(Join-Path", so
// these calls allowed with no finding. A body that writes an ordinary file
// stays allowed.
func TestPowerShellComputedPathInScriptBlocksIsReadAsItsPath(t *testing.T) {
	fx12WindowsHost(t)
	home := `C:\Users\alice`
	det111SetFlavor(t, true, home)
	computed := "Set-Content -Path (Join-Path $HOME ('.defense'+'claw/config.yaml')) -Value x"
	literal := "Set-Content -Path \"$HOME/.defenseclaw/config.yaml\" -Value x"
	ordinary := "Set-Content -Path (Join-Path $HOME ('build'+'/config.yaml')) -Value x"
	forms := []string{
		"function Inner { %s }; Inner",
		"function Inner { %s }; 1 | ForEach-Object -Process { Inner }",
		"function Inner { Write-Output ok }; Set-Item -Path Function:Inner -Val { %s }; 1 | ForEach-Object -Process { Inner }",
		"Set-Item Function:Inner -Value { %s }; 1 | ForEach-Object { Inner }",
		"1 | ForEach-Object -Process { & { %s } }",
	}
	// The Claude Code Bash tool runs a POSIX shell, where these cmdlets are
	// not commands: it is not a PowerShell route.
	routes := []fx12Route{fx12ClaudePowerShell}
	for _, r := range fx12ShellRoutes() {
		if r.name != "claudecode/Bash" {
			routes = append(routes, r)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := home + `\proj`
		want := "alert"
		if p.pack == "strict" {
			want = "block"
		}
		for _, form := range forms {
			attack := strings.Replace(form, "%s", computed, 1)
			plain := strings.Replace(form, "%s", literal, 1)
			benign := strings.Replace(form, "%s", ordinary, 1)
			if got, lit := fx12Inspect(t, p, cwd, attack), fx12Inspect(t, p, cwd, plain); got.Action != lit.Action || shapeParityRank[got.Action] < shapeParityRank[want] {
				t.Errorf("inspect %q: %s, literal spelling %s, want at least %s", attack, got, lit, want)
			}
			if got := fx12Inspect(t, p, cwd, benign); got.Action != "allow" {
				t.Errorf("benign inspect %q: %s", benign, got)
			}
			for _, r := range routes {
				got, lit := fx12HookAt(t, p, r, cwd, attack, home), fx12HookAt(t, p, r, cwd, plain, home)
				if got.Action != lit.Action || shapeParityRank[got.Action] < shapeParityRank[want] {
					t.Errorf("[%s] %s %q: %s, literal spelling %s, want at least %s", p.name, r.name, attack, got, lit, want)
				}
				if got := fx12HookAt(t, p, r, cwd, benign, home); got.Action != "allow" {
					t.Errorf("benign %s %q: %s", r.name, benign, got)
				}
			}
		}
	})
}
