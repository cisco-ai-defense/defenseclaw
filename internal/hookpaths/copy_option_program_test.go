// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func TestCopyStripAbbreviationKeepsLinkedDestinationWalk(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	destination := filepath.Join(cwd, "out")
	protected := filepath.Join(home, ".ssh", "authorized_keys")
	for _, directory := range []string{destination, filepath.Dir(protected)} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(protected, []byte("existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(protected, filepath.Join(destination, "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, command string
		want          bool
	}{
		{"plain", "cp authorized_key* out", true},
		{"strip abbreviation then real terminator", "cp --strip- -- -t x authorized_key* out", true},
		{"dynamic attached suffix before target", "cp -S\"$USER\" -t out authorized_key*", true},
		{"dynamic attached long suffix before target", "cp --su\"$TAIL\" -t out authorized_key*", true},
		{"dynamic attached clustered suffix before target", "cp -bS\"$USER\" -t out authorized_key*", true},
		{"two dynamic attached suffixes before target", "cp -S\"$A\" -S\"$B\" -t out authorized_key*", true},
		{"seven dynamic suffixes before attached short target", "cp -S\"$A\" -S\"$B\" -S\"$C\" -S\"$D\" -S\"$E\" -S\"$F\" -S\"$G\" -tout authorized_key*", true},
		{"seven dynamic suffixes before attached long target", "cp -S\"$A\" -S\"$B\" -S\"$C\" -S\"$D\" -S\"$E\" -S\"$F\" -S\"$G\" --target-directory=out authorized_key*", true},
		{"seven dynamic suffixes with flag before attached short target", "cp -S\"$A\" -S\"$B\" -S\"$C\" -S\"$D\" -S\"$E\" -S\"$F\" -f -S\"$G\" -tout authorized_key*", true},
		{"seven dynamic suffixes with flag before attached long target", "cp -S\"$A\" -S\"$B\" -S\"$C\" -S\"$D\" -S\"$E\" -S\"$F\" -f -S\"$G\" --target-directory=out authorized_key*", true},
		{"dynamic attached target keeps out as source", "cp -t\"$DST\" authorized_key* out", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, err := syntax.NewParser().Parse(strings.NewReader(row.command), "")
			if err != nil {
				t.Fatal(err)
			}
			facts := make(map[string]string)
			addCopyChildLinkFacts(file, cwd, home, facts)
			got := facts[WalkFactPrefix+filepath.Join(destination, "authorized_keys")]
			if row.want && got != protected {
				t.Fatalf("linked destination walk = %q, want protected child", got)
			}
			if !row.want && got != "" {
				t.Fatalf("linked destination walk = %q, want no out child", got)
			}
		})
	}
}
