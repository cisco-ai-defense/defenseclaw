// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLinkTextNonDirectoryWritePathFollowsLinkBeforeParentStep(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link and parent step")
	}
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	deep := filepath.Join(outside, "deep")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(deep, link); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(outside, ".claude")
	if err := os.WriteFile(parent, []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	operand := link + "/../.claude/settings.json"
	want := filepath.Join(parent, "settings.json")
	if target, blocker, ok := LinkTextNonDirectoryWritePath(operand); !ok || target != want || blocker != parent {
		t.Fatalf("file parent: target=%q blocker=%q ok=%t, want %q and %q", target, blocker, ok, want, parent)
	}
	if target, reached := LinkTextWriteTarget(operand); reached {
		t.Fatalf("ordinary write target unexpectedly reached %q", target)
	}
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := LinkTextNonDirectoryWritePath(operand); ok {
		t.Fatal("missing parent was called non-directory")
	}
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := LinkTextNonDirectoryWritePath(operand); ok {
		t.Fatal("directory parent was called non-directory")
	}
}
