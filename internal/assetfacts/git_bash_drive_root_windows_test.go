// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package assetfacts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Git Bash spells the drive root //c, which is also how it hands cmd its
// switch (cmd //c dir). It is read as the drive root, as //c/x is the drive
// path, not as a share of a machine named c: such a server holds no file, so
// it cannot lead into a skill folder, and asking for it made every cmd //c call
// unproven (rel-1-0-10:GAP-2356). A server that is not a drive letter, and a
// path on a share, stay shares.
func TestGitBashDriveRootIsNotAShare(t *testing.T) {
	for in, want := range map[string]string{
		"//c": "C:/", "//C": "C:/", "//c/": "C:/", "//c/x": "C:/x", "/c": "C:/",
		"//ab": "//ab", "//1": "//1", "//nohost/share": "//nohost/share", "//ab/x": "//ab/x",
	} {
		if got := msysDriveSpelling(in); got != want {
			t.Errorf("msysDriveSpelling(%q) = %q, want %q", in, got, want)
		}
	}
	home, _, _ := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	var asked []string
	previous := ShareGate
	ShareGate = func(path string) bool {
		if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
			asked = append(asked, path)
			return false
		}
		return true
	}
	t.Cleanup(func() { ShareGate = previous })
	for _, value := range []any{
		`cmd //c hostname`,
		`cmd //C dir`,
		`cmd //d //s //v:on //c hostname`,
		`ls //c`,
		[]any{"cmd", "//c", "hostname"},
	} {
		asked = nil
		SkillFolderRefs("Bash", map[string]any{"command": value}, home, proj)
		if len(asked) != 0 {
			t.Errorf("%v asked shares %q, want none", value, asked)
		}
	}
	for _, value := range []any{`ls //nohost/share`, `cmd //c dir //nohost/share`} {
		asked = nil
		SkillFolderRefs("Bash", map[string]any{"command": value}, home, proj)
		if len(asked) == 0 {
			t.Errorf("%v asked no share, want the share asked", value)
		}
	}
}
