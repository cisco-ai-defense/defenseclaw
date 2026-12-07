// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestKitgenRefusesBeforeWriting runs on every platform: flag parsing and
// the refusals that come before any image file is written.
func TestKitgenRefusesBeforeWriting(t *testing.T) {
	keys := keyFlag{}
	if err := keys.Set("k1=" + filepath.Join("keys", "k1.pem")); err != nil || keys["k1"] != filepath.Join("keys", "k1.pem") {
		t.Fatalf("Set kid=path: %v %v", err, keys)
	}
	for _, bad := range []string{"k1", "=file", "k1="} {
		if err := keys.Set(bad); err == nil {
			t.Fatalf("Set(%q) was accepted", bad)
		}
	}
	existing := t.TempDir()
	for _, row := range []struct{ name, out, want string }{
		{"claudecode", "", "--out is required"},
		{"claudecode", existing, "exists"},
		{"no-such-connector", filepath.Join(existing, "new"), "unknown connector"},
	} {
		err := run(row.name, row.out, 1000, 1000, "https://gateway.example", "closed", "", "", "0.0.0", "", nil, "", "")
		if err == nil || !strings.Contains(err.Error(), row.want) {
			t.Fatalf("run(%q, %q) = %v, want %q", row.name, row.out, err, row.want)
		}
	}
}
