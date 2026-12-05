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
	for _, row := range []struct{ name, command string }{
		{"plain", "cp authorized_key* out"},
		{"strip abbreviation then real terminator", "cp --strip- -- -t x authorized_key* out"},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, err := syntax.NewParser().Parse(strings.NewReader(row.command), "")
			if err != nil {
				t.Fatal(err)
			}
			facts := make(map[string]string)
			addCopyChildLinkFacts(file, cwd, home, facts)
			if got := facts[WalkFactPrefix+filepath.Join(destination, "authorized_keys")]; got != protected {
				t.Fatalf("linked destination walk = %q, want protected child", got)
			}
		})
	}
}
