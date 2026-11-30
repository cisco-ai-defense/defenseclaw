// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

// rel-1-0-10:GAP-2368 (checker round 2): with no row, a cmdlet fed by a pipe
// showed what it was piped (an unknown program prints its input), so a read
// upstream reached the call's output. The display, selection, job and
// listing rows added for GAP-2368 must keep that: a read piped into them is
// still shown. Same form as TestSecretFlowPowerShellCatIsARead.
func TestGAP2368PipedReadIsShownThroughTheNewCmdletRows(t *testing.T) {
	for _, stage := range []string{
		`Out-String`, `Format-List *`, `Format-Table`, `Format-Wide`, `Select-Object -First 1`, `Sort-Object`,
		`Group-Object`, `Measure-Object`, `Get-ChildItem`, `Get-Process`, `Stop-Job`,
	} {
		command := `cat .env | ` + stage
		r := Extract(Call{Surface: SurfaceShell, Command: command}, winPS)
		var read, shown bool
		for _, e := range r.Effects {
			if e.Kind == KindRead && contains(e.Target.Spelling, ".env") {
				read, shown = true, shown || e.Shown
			}
		}
		if !read || !shown {
			t.Errorf("%s: read=%t shown=%t, want a shown read: %s", command, read, shown, fmtRes(r))
		}
	}
}
