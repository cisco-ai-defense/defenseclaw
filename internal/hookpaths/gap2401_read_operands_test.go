// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"testing"
)

// rel-1-0-10:GAP-2401: the target scan held every word of a program with no
// read-only row of its own, so the source of cp and both files of diff were
// protected write targets. A word the program table proves the call only
// reads is no target; a write, delete or link of the keys file, a
// destination that is or links to ~/.ssh, an unknown flag and a shadowed
// program keep the protected target.
func TestGAP2401ProgramTableReadOperandsAreNoWriteTargets(t *testing.T) {
	home := t.TempDir()
	keysName := "authorized" + "_keys"
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", keysName), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(filepath.Join(work, "backup"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(work, "sshlink")); err != nil {
		t.Fatal(err)
	}
	keys := "~/.ssh/" + keysName
	for _, row := range []struct{ command, decision string }{
		{"cp " + keys + " backup/", ""},
		{"cp -p " + keys + " backup/x.bak", ""},
		{"diff " + keys + " backup/" + keysName, ""},
		// tar writes the content it read into the archive: no read-only use
		// (only a cp or dd copy is, owner A1; rel-1-0-10:GAP-2635).
		{"tar czf keys.tgz " + keys, "protected-target"},
		{"cd backup && cp " + keys + " .", ""},
		{"cp backup/" + keysName + " ~/.ssh/", "protected-target"},
		{"cp backup/x " + keys, "protected-target"},
		{"cp -l " + keys + " backup/", "protected-target"},
		{"cp -s " + keys + " backup/", "protected-target"},
		{"cp --symbolic-link " + keys + " backup/", "protected-target"},
		{"cp " + keys + "2 sshlink/", "protected-target"},
		{"cp -t ~/.ssh backup/x", "protected-target"},
		{"mv " + keys + " backup/", "protected-target"},
		{"diff --output=x " + keys + " b", "protected-target"},
		{"diff a b > " + keys, "protected-target"},
		{"cp() { cat > " + keys + "; }; cp " + keys + " backup/", "protected-target"},
		{"ln " + keys + " backup/k", "protected-target"},
	} {
		if got := ActionCommandDecision(row.command, work, home); got != row.decision {
			t.Errorf("%s: decision %q, want %q", row.command, got, row.decision)
		}
	}
}
