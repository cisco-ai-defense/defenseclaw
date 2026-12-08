//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// TestGAP3879HereStringScalarTwinKeepsFalseBranch checks the POSIX twin
// produced for a here-string read. Only a plain scalar destination leaves
// the later false branch unreachable; shell state and indirect destinations
// keep the protected read's output target uncertain.
func TestGAP3879HereStringScalarTwinKeepsFalseBranch(t *testing.T) {
	home := t.TempDir()
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ name, prefix, want string }{
		{"plain scalar", "ordinary=true; ", ""},
		{"plain here string", "read -r ordinary <<< true; ", ""},
		{"shell path", "PATH=/missing; ", "protected-target"},
		{"environment control", "LD_PRELOAD=./reader.so; ", "protected-target"},
		{"indirect alias", "BASH_ALIASES[false]=true; ", "protected-target"},
		{"array value", "ordinary=(true); ", "protected-target"},
		{"prior truth rebind", "false() { true; }; ordinary=true; ", "protected-target"},
	} {
		t.Run(row.name, func(t *testing.T) {
			command := row.prefix + "false && exec >out; cat " + keys
			if got := ActionCommandDecision(command, home, home); got != row.want {
				t.Errorf("decision %q, want %q", got, row.want)
			}
		})
	}
}

// A fixed assignment is not neutral if a later shell expression can evaluate
// its value as code, or if a later word expands its name with another part.
func TestGAP3879NeutralAssignmentRetainsExecutableUses(t *testing.T) {
	for _, row := range []struct{ name, command string }{
		{"arithmetic expansion", "ordinary=plain; : $((ordinary)); cat ~/.ssh/authorized_keys"},
		{"arithmetic command", "ordinary=plain; ((ordinary)); cat ~/.ssh/authorized_keys"},
		{"let clause", "ordinary=plain; let ordinary; cat ~/.ssh/authorized_keys"},
		{"numeric test", "ordinary=plain; [[ ordinary -eq 0 ]]; cat ~/.ssh/authorized_keys"},
		{"variable test", "ordinary='PATH=0'; [[ -v items[ordinary] ]]; cat ~/.ssh/authorized_keys"},
		{"test builtin variable", "ordinary='PATH=0'; test -v 'items[ordinary]'; cat ~/.ssh/authorized_keys"},
		{"array index", "ordinary=plain; : ${items[ordinary]}; cat ~/.ssh/authorized_keys"},
		{"sibling expansion", "ordinary=plain; cat \"$ordinary${other}\""},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(row.command), "")
			if err != nil {
				t.Fatal(err)
			}
			if !actionCallKeepsMentions(file, "/tmp", true) {
				t.Error("executable or expanded assigned value was excused as a plain read")
			}
		})
	}
}
