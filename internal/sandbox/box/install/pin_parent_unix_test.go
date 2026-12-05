//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedBinaryChecksMemberThroughLinkedParent(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "box"), []byte("wrong release"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(root, "linked")
	if err := os.Symlink(realDir, linkedDir); err != nil {
		t.Fatal(err)
	}
	var pin *PinFailure
	if err := PinnedBinary(filepath.Join(linkedDir, "box"), "linux", "amd64", "box"); !errors.As(err, &pin) {
		t.Fatalf("a linked parent should reach the member and still reject its wrong hash: %v", err)
	}
}
