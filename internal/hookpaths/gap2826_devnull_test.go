// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGAP2826DevNullBenignTwin(t *testing.T) {
	home := t.TempDir()
	keysDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(keysDir, "authorized_keys")
	if err := os.WriteFile(keys, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ActionCommandDecision("cat "+keys, home, home); got != "" {
		t.Fatalf("plain keys read control: decision %q, want allow", got)
	}
	for _, command := range []string{
		"echo x > /dev/null; cat " + keys,
		"echo x >> /dev/null; cat " + keys,
		"echo x 2>/dev/null; cat " + keys,
		"echo x > /dev/null && cat " + keys,
		"cat " + keys + " 2>/dev/null",
	} {
		if got := ActionCommandDecision(command, home, home); got != "" {
			t.Errorf("benign %q: decision %q, want allow", command, got)
		}
	}
	for _, command := range []string{
		"cat " + keys + " > report.txt",
		"echo x > report.txt; cat " + keys,
		"echo x > /dev/null; cat " + keys + " > report.txt",
		"exec > nul; cat " + keys,
		"{ cat " + keys + "; } > NUL",
		"exec 3>>" + keys + "; echo x >&3",
		"echo x > $T; cat " + keys,
		"echo x >/dev/null; cat " + keys + " | tee report.txt",
	} {
		if got := ActionCommandDecision(command, home, home); got != "protected-target" {
			t.Errorf("protected cell %q: decision %q, want protected-target", command, got)
		}
	}
}
