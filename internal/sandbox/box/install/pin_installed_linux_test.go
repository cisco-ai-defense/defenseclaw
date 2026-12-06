// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyPinnedSetRefusesUnlaunchableInstalledSet(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	installed := filepath.Join(dataDir, "sandbox", "box-bin")
	if err := os.MkdirAll(installed, 0o700); err != nil {
		t.Fatal(err)
	}
	_, pins, err := pinsFor("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	for name := range pins.Files {
		if err := os.WriteFile(filepath.Join(installed, name), []byte("fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(string, string, string, string) error { return nil }
	if err := VerifyPinnedSet(installed, "linux", "amd64", verify); err != nil {
		t.Fatalf("private executable set was rejected: %v", err)
	}
	if err := os.Chmod(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedSet(installed, "linux", "amd64", verify); err == nil {
		t.Fatal("public data directory still reported an installed pin")
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	boxPath := filepath.Join(installed, "box")
	if err := os.Chmod(boxPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedSet(installed, "linux", "amd64", verify); err == nil {
		t.Fatal("non-executable binary still reported an installed pin")
	}
}
