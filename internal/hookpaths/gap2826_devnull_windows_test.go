// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookpaths

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestGAP2826GitBashNulIsAFile(t *testing.T) {
	home := t.TempDir()
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spelled := filepath.ToSlash(keys)
	decide := func(command string) string {
		return ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, actionfacts.DialectPOSIX, nil)
	}
	if got := decide("echo x > /dev/null; cat " + spelled); got != "" {
		t.Errorf("Git Bash null device twin: %q, want allow", got)
	}
	for _, command := range []string{"exec > nul; cat " + spelled, "{ cat " + spelled + "; } > NUL"} {
		if got := decide(command); got != "protected-target" {
			t.Errorf("Git Bash file target %q: %q, want protected-target", command, got)
		}
	}
}
