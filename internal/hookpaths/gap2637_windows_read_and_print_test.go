// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP2637WindowsHostReadsAndPrintsAsPOSIX: on a Windows host the keys
// path an echo prints is text and a copy from the keys file is a read-only
// use, as on a POSIX host (rel-1-0-6:GAP-0622, GAP-0624, rel-1-0-10:GAP-2401,
// GAP-2637). Every write of the keys file, and its content sent into a file
// by a redirect, an exec rebind or a writing program, keeps its block.
func TestGAP2637WindowsHostReadsAndPrintsAsPOSIX(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(cwd, "backup")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	if err := os.WriteFile(keys, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "report.pub"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	slashed := filepath.ToSlash(keys)
	rows := func(forms ...string) []string {
		out := make([]string, 0, 2*len(forms))
		for _, form := range forms {
			out = append(out, strings.ReplaceAll(form, "KEYS", keys))
			if !strings.Contains(form, "~") {
				out = append(out, strings.ReplaceAll(form, "KEYS", slashed))
			}
		}
		return out
	}
	for _, command := range rows(
		"echo KEYS",
		"echo KEYS > notes.txt",
		"echo ~/.ssh/authorized"+"_keys",
		"echo ~/.ssh/authorized"+"_keys > notes.txt",
		"cp KEYS report2.pub",
		"cp KEYS backup/",
		"cat KEYS",
	) {
		if got := ActionCommandDecision(command, cwd, home); got != "" {
			t.Errorf("%q: decision %q, want allow", command, got)
		}
	}
	for _, command := range rows(
		"cp report.pub KEYS",
		"echo x > KEYS",
		"echo x >> ~/.ssh/authorized"+"_keys",
		"cp -l KEYS backup/",
		"mv KEYS backup/",
		"cat report.pub > KEYS",
		"cat KEYS > backup/k",
		"{ cat KEYS; } > backup/k",
		"exec > backup/k; cat KEYS",
		"cp KEYS /dev/stdout",
		"sort -o backup/k KEYS",
		"tar cf backup/k.tar KEYS",
		"cd ~/.ssh && echo KEYS",
		"echo KEYS | sh",
	) {
		if got := ActionCommandDecision(command, cwd, home); got != "protected-target" {
			t.Errorf("%q: decision %q, want protected-target", command, got)
		}
	}
}
