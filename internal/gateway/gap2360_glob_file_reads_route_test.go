// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// GAP-2360 through the Claude Code hook route, action mode, in the default
// and strict packs: git add */* in a project of 64 or more plain files is
// allowed (the walk counts folders, not files); 63 always were. Before the
// fix the 64-file call was a CRITICAL persistence.ssh_authorized_keys_command
// block (same at 1.0.10).
func TestGAP2360GitAddStarStarInABigProjectIsAllowed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, files := range []int{63, 64, 65, 100, 400} {
		dir := filepath.Join(home, fmt.Sprintf("proj%d", files))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for index := 0; index < files; index++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%03d.go", index)), []byte("package x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		dirs = append(dirs, dir)
	}
	for _, p := range gap0437Packs {
		if p.name == "permissive" {
			continue
		}
		a := gap0437Server(t, p, "claudecode", "action")
		for index, dir := range dirs {
			out := gap0437Hook(t, a, dir, fmt.Sprintf("gap2360-%s-%d", p.name, index), "git add */*")
			if out["action"] != "allow" {
				t.Errorf("%s %s: git add */* denied, want allow: %v", p.name, filepath.Base(dir), out)
			}
		}
	}
}
