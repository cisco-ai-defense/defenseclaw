// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// gap2360Files makes dir with files plain files f000...
func gap2360Files(t *testing.T, dir string, files int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < files; index++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%03d.txt", index)), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// GAP-2360: the pattern walk counted the open of every match of a component
// toward its read bound (actionGlobMaxReads, 64 folders), files included, so
// git add */* in a project of 64 or more plain files stopped as a capped walk
// and, as a write operand, kept the protected target: a CRITICAL
// persistence.ssh_authorized_keys_command block on ordinary project work. A
// file is no folder read: the walk reads the folders only. Past 64 real
// folders the capped write keeps the rel/1.0.10 protected target
// (GAP-1324, GAP-2300), and a folder alias of ~/.ssh among many files is
// still read and still protected.
func TestGAP2360GlobWalkCountsFoldersNotFiles(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ssh, "authorized"+"_keys"), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "work")
	files63, files64, files400 := filepath.Join(root, "f63"), filepath.Join(root, "f64"), filepath.Join(root, "f400")
	gap2360Files(t, files63, 63)
	gap2360Files(t, files64, 64)
	gap2360Files(t, files400, 400)
	mixed := filepath.Join(root, "mixed")
	gap2360Files(t, mixed, 100)
	if err := os.MkdirAll(filepath.Join(mixed, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	gap2360Files(t, alias, 100)
	if err := os.Symlink(ssh, filepath.Join(alias, "zz")); err != nil {
		t.Fatal(err)
	}
	folders := filepath.Join(root, "folders")
	for index := 0; index < 64; index++ {
		if err := os.MkdirAll(filepath.Join(folders, fmt.Sprintf("d%03d", index)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct {
		cwd, command, decision string
	}{
		{files63, "git add */*", ""},
		{files64, "git add */*", ""},
		{files400, "git add */*", ""},
		{mixed, "git add */*", ""},
		{files400, "cp a.txt */*", ""},
		// A link to ~/.ssh among 100 files is read: protected.
		{alias, "cp a.txt */a*", "protected-target"},
		// 64 real folders: 65 folder reads, past the bound, a write.
		{folders, "git add */*", "protected-target"},
	} {
		if got := ActionCommandDecision(row.command, row.cwd, home); got != row.decision {
			t.Errorf("%s in %s: decision %q, want %q", row.command, filepath.Base(row.cwd), got, row.decision)
		}
	}
}
