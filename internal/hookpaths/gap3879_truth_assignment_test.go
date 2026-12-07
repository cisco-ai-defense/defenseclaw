// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"testing"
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
