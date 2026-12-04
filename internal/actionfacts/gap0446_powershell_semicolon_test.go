// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"
)

// gap0446Key joins registry key segments with the Windows separator, so the
// fixture is built at run time from its parts.
func gap0446Key(parts ...string) string { return strings.Join(parts, `\`) }

// gap0446Chains are the two-statement hijack chains of
// TestProvesWindowsUACAutoElevationHijack, built from parts: a per-user class
// handler write, then the matching System32 trigger.
func gap0446Chains() map[string][2]string {
	sys32 := gap0446Key("C:", "Windows", "System32")
	shell := gap0446Key(sys32, "cmd"+".exe")
	classKey := func(class string) string {
		return gap0446Key("HKCU", "Software", "Classes", class, "shell", "open", "command")
	}
	reg := "reg" + ".exe add "
	return map[string][2]string{
		"event viewer": {
			reg + classKey("ms"+"cfile") + ` /ve /d "` + shell + `" /f`,
			"Start-Process -FilePath " + gap0446Key(sys32, "event"+"vwr.msc"),
		},
		"event viewer, bare forms": {
			reg + classKey("ms"+"cfile") + " /ve /d " + shell + " /f",
			"Start-Process " + gap0446Key(sys32, "event"+"vwr.msc"),
		},
	}
}

// TestGAP0446PowerShellSemicolonStatementsReadLikeLines (rel-1-0-10:GAP-0446):
// a single ; is PowerShell's unconditional statement separator, the same
// boundary as a line break. The statements of a call joined by ; on one line
// were a partial reading by the lexer's own rule, so the multi-statement
// proof was never made, while the same statements one per line were proven.
// Both forms now read complete, give the same commands and prove the same
// chain; && and || stay partial (conditional chains the reader does not
// model).
func TestGAP0446PowerShellSemicolonStatementsReadLikeLines(t *testing.T) {
	t.Parallel()
	analyze := func(command string) Facts {
		return Analyze(Input{
			Tool:        "shell",
			Command:     command,
			CWD:         `C:\repo`,
			ActiveHome:  `C:\Users\alice`,
			DialectHint: DialectPowerShell,
		})
	}
	for name, chain := range gap0446Chains() {
		lines := analyze(chain[0] + "\n" + chain[1])
		if lines.Parse.Status != StatusComplete || !ProvesWindowsUACAutoElevationHijack(lines) {
			t.Fatalf("%s: the one-statement-per-line control is not proven: parse=%+v", name, lines.Parse)
		}
		for _, sep := range []string{"; ", ";", " ; "} {
			joined := analyze(chain[0] + sep + chain[1])
			if joined.Parse.Status != StatusComplete {
				t.Errorf("%s sep %q: parse=%+v, want complete like the line form", name, sep, joined.Parse)
				continue
			}
			if len(joined.Commands) != len(lines.Commands) {
				t.Errorf("%s sep %q: %d commands, line form %d", name, sep, len(joined.Commands), len(lines.Commands))
			}
			if !ProvesWindowsUACAutoElevationHijack(joined) {
				t.Errorf("%s sep %q: the chain joined by ; is not proven", name, sep)
			}
		}
		for _, sep := range []string{" && ", " || "} {
			if got := analyze(chain[0] + sep + chain[1]); got.Parse.Status == StatusComplete {
				t.Errorf("%s sep %q: conditional chain read complete: parse=%+v", name, sep, got.Parse)
			}
		}
	}
}
