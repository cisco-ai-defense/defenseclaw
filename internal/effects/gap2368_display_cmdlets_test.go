// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

// rel-1-0-10:GAP-2368: the display, selection and job cmdlets take property
// names, patterns and names, never a path: the table reads them with known
// roles and no path effect. curl --noproxy takes a host list.
func TestGAP2368DisplayCmdletsHaveNoPathOperands(t *testing.T) {
	for _, command := range []string{
		`Get-Process | Format-List *`, `Get-Date | Select-Object -Property *`, `Get-ChildItem | Format-Table * -AutoSize`,
		`Stop-Job -Name *`, `Get-Job | Remove-Job -Force`, `Get-Process | Measure-Object`, `curl.exe --noproxy "*" https://example.com/`,
	} {
		r := Extract(Call{Surface: SurfaceShell, Command: command}, Options{Flavor: FlavorWindows, Dialect: DialectPowerShell, Home: `C:\Users\u`, CWD: `C:\Users\u`, Drive: "C", CaseInsensitive: true})
		if len(r.Unknowns) > 0 {
			t.Errorf("%s: unknowns %v", command, r.Unknowns)
		}
		for _, e := range r.Effects {
			if e.RoleState != RoleStateKnown || len(e.Reasons) > 0 || e.Target.Type == TargetPath || e.Target.Glob != "" {
				t.Errorf("%s: effect %+v, want known roles and no path", command, e)
			}
		}
	}
}
