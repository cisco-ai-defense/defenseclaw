// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

// TestGAP2394UnplacedCallKeepsUnknownWriteTargets: the GAP-2394 change lets a
// call placed in PowerShell drop the POSIX readers' unknown write target. A
// call placed in no dialect may run in a POSIX shell however PowerShell-like
// its text looks, so a write to a target known only at run time, after a cd
// the gateway cannot follow, stays a possible keys-file write there, on a
// POSIX host and on a Windows host's Git Bash alike (CHK-FX12-PWSH).
func TestGAP2394UnplacedCallKeepsUnknownWriteTargets(t *testing.T) {
	key := "ssh-ed25519 " + "AAAA x"
	commands := []string{
		`echo "$env:x"; cd "$(cat .d)"; printf '` + key + `\n' >> "$(cat .f)"`,
		`ipconfig; cd "$(cat .d)"; echo k >> "$(cat .f)"; Get-Date`,
	}
	routes := fx12ShellRoutes()[1:3] // cursor, devin
	for _, host := range []struct {
		name    string
		windows bool
	}{{"posix-host", false}, {"windows-host", true}} {
		t.Run(host.name, func(t *testing.T) {
			if host.windows {
				fx12WindowsHost(t)
			}
			shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
				if p.pack == "permissive" {
					return
				}
				cwd := t.TempDir()
				want := "alert"
				if p.pack == "strict" || p.managed {
					want = "block"
				}
				for _, command := range commands {
					for _, r := range routes {
						if got := fx12Hook(t, p, r, cwd, command); shapeParityRank[got.Action] < shapeParityRank[want] {
							t.Errorf("%q via %s: %s, want at least %s", command, r.name, got, want)
						}
					}
				}
			})
		})
	}
}
