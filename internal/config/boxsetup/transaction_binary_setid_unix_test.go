// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package boxsetup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The manifest mode keeps the setuid and setgid bits Go holds outside
// Perm(), so Apply refuses a staged Box binary that carries one.
func TestBoxSetupRefusesASetuidStagedBinary(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may keep set-id bits a test cannot drop")
	}
	if got := manifestMode(0o755 | os.ModeSetuid | os.ModeSetgid | os.ModeSticky); got != 0o7755 {
		t.Fatalf("manifestMode = %o, want 7755", got)
	}
	if got := manifestMode(0o755); got != 0o755 {
		t.Fatalf("manifestMode = %o, want 755", got)
	}
	in := setupInput(t, false)
	staged := filepath.Join(in.StageDir, "box")
	if err := os.Chmod(staged, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(staged)
	if err != nil || info.Mode()&os.ModeSetuid == 0 {
		t.Skipf("this filesystem does not keep setuid on a test file: %v", err)
	}
	entries, err := binarySetEntries(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if entry.Name == "box" {
			found = entry.Mode&0o4000 != 0
		}
	}
	if !found {
		t.Fatalf("manifest entry for the setuid binary lost the bit: %+v", entries)
	}
	err = Apply(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "no longer matches its release pin") {
		t.Fatalf("setuid staged binary: Apply err = %v, want the release pin refusal", err)
	}
}
