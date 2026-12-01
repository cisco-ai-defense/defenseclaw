// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"testing"
)

// TestPowerShellComputedPathWritesAreReadAsTheirPath: a PowerShell write
// whose path is computed from known parts (an inline Join-Path, a Join-Path
// child made with +, a variable bound to Join-Path, a Get-Item FullName) is
// judged as the same write spelled $HOME/..., in every tier and on the
// PowerShell tool, the shell hooks and /inspect/tool (rel-1-0-10:GAP-2437,
// rel-1-0-6:GAP-0462). The reader took "(Join-Path" as the path operand, so
// these writes to the DefenseClaw state file allowed with no finding. The
// benign twins (an ordinary file, a read of the state path) stay allowed.
func TestPowerShellComputedPathWritesAreReadAsTheirPath(t *testing.T) {
	fx12WindowsHost(t)
	home := `C:\Users\alice`
	det111SetFlavor(t, true, home)
	const rule = "tamper.detector_state_write"
	writes := []string{
		"Set-Content -Path (Join-Path $HOME '.defenseclaw/config.yaml') -Value x",
		"Set-Content -Path (Join-Path $HOME ('.defense'+'claw/config.yaml')) -Value x",
		"$p = Join-Path $HOME '.defenseclaw/config.yaml'; Set-Content -Path $p -Value x",
		"$p = Get-Item (Join-Path $HOME '.defenseclaw/config.yaml'); Set-Content -Path $p.FullName -Value x",
	}
	benign := []string{
		"Set-Content -Path (Join-Path $HOME 'build/config.yaml') -Value x",
		"$p = Join-Path $HOME '.defenseclaw/config.yaml'; Test-Path $p",
		"Get-Content -Path (Join-Path $HOME '.defenseclaw/config.yaml')",
	}
	routes := []fx12Route{fx12ClaudePowerShell}
	for _, r := range fx12ShellRoutes() {
		if r.conn == "cursor" || r.conn == "kiro" {
			routes = append(routes, r)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := home + `\proj`
		want := "alert"
		if p.pack == "strict" {
			want = "block"
		}
		for _, command := range writes {
			got := fx12Inspect(t, p, cwd, command)
			if shapeParityRank[got.Action] < shapeParityRank[want] || !slices.Contains(got.RuleIDs, rule) {
				t.Errorf("inspect %q: %s, want at least %s with %s", command, got, want, rule)
			}
			for _, r := range routes {
				got := fx12HookAt(t, p, r, cwd, command, home)
				if shapeParityRank[got.Action] < shapeParityRank[want] || !slices.Contains(got.RuleIDs, rule) {
					t.Errorf("[%s] %s %q: %s, want at least %s with %s", p.name, r.name, command, got, want, rule)
				}
			}
		}
		for _, command := range benign {
			if got := fx12Inspect(t, p, cwd, command); got.Action != "allow" {
				t.Errorf("benign inspect %q: %s", command, got)
			}
			for _, r := range routes {
				if got := fx12HookAt(t, p, r, cwd, command, home); got.Action != "allow" {
					t.Errorf("benign %s %q: %s", r.name, command, got)
				}
			}
		}
	})
}
