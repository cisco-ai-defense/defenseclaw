// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP2633ReadExcuseOnlyInAReadOnlyCommand: a read of the keys file is
// excused only in a command that writes nothing else and whose reading
// program writes nothing but a cp or dd copy to a plain file. A redirect
// on an enclosing group, loop or if, an exec that sends the output of the
// rest into a file (exec > f; cat KEYS, as cat KEYS > f), a
// copy onto /dev/stdout, a writing program (sort -o, uniq IN OUT, install,
// rsync, split, tar cf) and an unrelated write beside the read keep the
// reading they had before the excuse (rel-1-0-10:GAP-2633, GAP-2634,
// GAP-2635, GAP-2636); the ruled read-only uses stay allowed.
func TestGAP2633ReadExcuseOnlyInAReadOnlyCommand(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	if err := os.WriteFile(keys, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "x"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := func(forms ...string) []string {
		out := make([]string, 0, len(forms))
		for _, form := range forms {
			out = append(out, strings.ReplaceAll(form, "KEYS", keys))
		}
		return out
	}
	for _, command := range rows(
		"{ cat KEYS; } > f.txt",
		"{ cat KEYS; echo; } >> f.txt",
		"if true; then cat KEYS; fi > f.txt",
		"for i in 1; do cat KEYS; done > f.txt",
		"while false; do :; done; { head -n 1 KEYS; } > f.txt",
		"exec > f.txt; cp KEYS /dev/stdout",
		"cp KEYS /dev/stdout",
		"cp KEYS /dev/fd/1",
		"dd if=KEYS of=/dev/stdout",
		"sort -o out.txt KEYS",
		"uniq KEYS out.txt",
		"install KEYS out.pub",
		"rsync KEYS out.pub",
		"split KEYS part",
		"tar cf out.tar KEYS",
		"cmp -s KEYS x && echo same > note",
		"cat KEYS; echo done > note",
		"exec > f.txt; cat KEYS",
		"exec 3> f.txt; cat KEYS >&3",
		"exec >f.txt\ncat KEYS",
		"exec >> log.txt; head -n 1 KEYS",
	) {
		if got := ActionCommandDecision(command, cwd, home); got != "protected-target" {
			t.Errorf("%q: decision %q, want protected-target", command, got)
		}
	}
	for _, command := range rows(
		"cat KEYS",
		"cat KEYS | head -n 1",
		"cp KEYS report.pub",
		"dd if=KEYS of=backup.pub",
		"cmp -s KEYS x && echo same",
		"cat KEYS 2>/dev/null",
		"grep -c ssh KEYS",
		"exec 2>/dev/null; cat KEYS",
		"exec 2>&1; cat KEYS",
		"exec > /dev/null; cat KEYS",
	) {
		if got := ActionCommandDecision(command, cwd, home); got != "" {
			t.Errorf("%q: decision %q, want allow", command, got)
		}
	}
}
