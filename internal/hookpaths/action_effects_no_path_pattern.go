// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// actionEffectsNoPathPattern reports a PowerShell call on a Windows home
// whose reading by the program table is complete (no structure unknown,
// every effect of a known kind and role with no reason) and holds no path
// pattern: no effect has a glob or an unplaced target. Its glob words are
// then not path operands of any program it runs: Format-List *,
// Select-Object -Property *, Stop-Job -Name *, curl --noproxy "*". The text
// match of such a word against the home's SSH folder made every one of them
// an authorized-keys block when the agent ran in the profile folder
// (rel-1-0-10:GAP-2368). A program the table does not read, a pattern
// operand (Remove-Item *, Copy-Item k *), a script block or a variable keep
// the reading as before.
func actionEffectsNoPathPattern(command, cwd, home string) bool {
	if command == "" || len(command) > MaxPayloadBytes {
		return false
	}
	options := effects.Options{
		Flavor: effects.FlavorWindows, Dialect: effects.DialectPowerShell, Home: home, CWD: cwd, CaseInsensitive: true,
	}
	if len(cwd) >= 2 && cwd[1] == ':' {
		options.Drive = strings.ToUpper(cwd[:1])
	}
	r := effects.Extract(effects.Call{Surface: effects.SurfaceShell, Command: command}, options)
	if len(r.Unknowns) > 0 || len(r.Effects) == 0 {
		return false
	}
	for _, effect := range r.Effects {
		if effect.Kind == effects.KindOpaque || effect.RoleState != effects.RoleStateKnown || len(effect.Reasons) > 0 ||
			effect.Target.Glob != "" || effect.Target.Type == effects.TargetPath && effect.TargetState != effects.TargetStateKnown {
			return false
		}
	}
	return true
}
