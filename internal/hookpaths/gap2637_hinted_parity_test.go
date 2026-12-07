// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// TestGAP2637HintedWindowsCallsReadAsPOSIX: a call with a dialect hint (the
// POSIX hint of Claude Code's and Codex's Git Bash, the PowerShell hint) on a
// Windows host reads a printed keys path as text and a copy from the keys
// file to a plain file as a read-only use, as the POSIX shell of a POSIX
// home does (rel-1-0-6:GAP-0622, GAP-0624, rel-1-0-10:GAP-2401, GAP-2637).
// Every write of a protected file, a copy into ~/.ssh, onto a protected
// file or onto a file a login runs (GAP-2824), and the keys content sent
// into a file keep the block. The POSIX
// rows also run on a POSIX host, so the two answers are the same table. A
// call with no hint keeps every reading (the R104 Windows rows).
func TestGAP2637HintedWindowsCallsReadAsPOSIX(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(cwd, "backup")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	for _, file := range []string{keys, filepath.Join(home, ".ssh", "id_ed25519"), filepath.Join(cwd, "report.pub")} {
		if err := os.WriteFile(file, []byte("marker\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	windows := runtime.GOOS == "windows"
	if windows {
		startup := filepath.Join(home, ".bashrc")
		if err := os.WriteFile(startup, []byte("startup\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(startup, filepath.Join(cwd, "backup", "hard")); err != nil {
			t.Fatal(err)
		}
	}
	type rows struct {
		dialect     actionfacts.Dialect
		spellings   []string
		allow, deny []string
	}
	tables := []rows{{
		dialect: actionfacts.DialectPOSIX,
		// Git Bash reads a slashed drive path and the tilde; a backslash is
		// its escape character.
		spellings: []string{filepath.ToSlash(keys), "~/.ssh/authorized" + "_keys"},
		allow: []string{
			"echo KEYS",
			"echo KEYS > notes.txt",
			"cp KEYS report2.pub",
			"cp KEYS backup/",
			"dd if=KEYS of=backup/k",
			"cat KEYS",
			"exec >&/dev/null; cat KEYS",
			"exec 3>backup/k; exec 2<&3; cat KEYS",
			"exec >backup/k | true; cat KEYS",
		},
		deny: []string{
			"cp report.pub KEYS",
			"echo x > KEYS",
			"echo x >> KEYS",
			"cp -l KEYS backup/",
			"mv KEYS backup/",
			"cat report.pub > KEYS",
			"cat KEYS > backup/k",
			"{ cat KEYS; } > backup/k",
			"exec > backup/k; cat KEYS",
			"exec > backup/k && cat KEYS",
			"exec >&backup/k; cat KEYS",
			"exec 3>backup/k; exec 1<&3; cat KEYS",
			"shopt -s lastpipe; true | exec >backup/k; cat KEYS",
			"cp KEYS /dev/stdout",
			"sort -o backup/k KEYS",
			"tar cf backup/k.tar KEYS",
			"echo KEYS | sh",
			"cp KEYS ~/.ssh/copy",
			"cp KEYS ~/.ssh/",
			"dd if=report.pub of=KEYS",
			"cp KEYS ~/.bashrc",
			"dd if=KEYS of=~/.profile",
		},
	}}
	if windows {
		// Git Bash must reject a copy onto the second hard link of a
		// startup file, just as the PowerShell-hinted copy does below.
		tables[0].deny = append(tables[0].deny, "cp KEYS backup/hard")
		tables = append(tables, rows{
			dialect:   actionfacts.DialectPowerShell,
			spellings: []string{keys, filepath.ToSlash(keys), `~\.ssh\authorized` + "_keys"},
			allow: []string{
				"Write-Output KEYS",
				"echo KEYS",
				"echo KEYS > notes.txt",
				"Copy-Item KEYS report2.pub",
				`Copy-Item -Path KEYS -Destination backup\k`,
				`cp KEYS backup\`,
				"Get-Content KEYS",
			},
			deny: []string{
				"Copy-Item report.pub KEYS",
				"Copy-Item -Path report.pub -Destination KEYS",
				"Set-Content KEYS x",
				"echo x > KEYS",
				"echo x *> KEYS",
				`Get-Content KEYS > backup\k`,
				`Get-Content KEYS | Out-File backup\k`,
				`Copy-Item KEYS ~\.ssh\copy`,
				`Copy-Item -Path KEYS -Destination backup\hard`,
				`Copy-Item KEYS -Destination ~\.ssh`,
				`Copy-Item KEYS \\server\share\k`,
				`Move-Item KEYS backup`,
				`cd ~\.ssh; Copy-Item KEYS ..\project\k`,
				`Copy-Item KEYS ~\Documents\WindowsPowerShell\profile.ps1`,
				`Copy-Item KEYS ~\AppData\Roaming\k.cmd`,
				`cp KEYS ~\.bashrc`,
			},
		})
	}
	for _, table := range tables {
		for _, want := range []string{"", "protected-target"} {
			forms := table.allow
			if want != "" {
				forms = table.deny
			}
			for _, form := range forms {
				for _, spelling := range table.spellings {
					command := strings.ReplaceAll(form, "KEYS", spelling)
					if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, table.dialect, nil); got != want {
						t.Errorf("%s %q: decision %q, want %q", table.dialect, command, got, want)
					}
				}
			}
		}
	}
}
