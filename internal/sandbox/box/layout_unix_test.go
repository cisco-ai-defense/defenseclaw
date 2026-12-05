//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoxLayoutKeepsAgentAndPrivateStateOutsideTrustedView(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	id := "bx-000000000001"
	layout, err := r.prepareLayout(id)
	if err != nil {
		t.Fatal(err)
	}
	if layout.Root != filepath.Join(store.dataDir, "sandbox", "box", id) ||
		layout.View != filepath.Join(layout.Root, "view") ||
		layout.Private != filepath.Join(layout.Root, "private") ||
		layout.AgentHome != filepath.Join(layout.Root, "agent", "home") {
		t.Fatalf("Box layout crossed its sibling boundary: %+v", layout)
	}
	for _, path := range []string{layout.Root, layout.View, layout.AgentHome, layout.AgentBin,
		layout.HookFailures, layout.Private, layout.Telemetry} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("private Box directory %s = %v, %v", filepath.Base(path), info, err)
		}
	}
	if _, err := r.prepareLayout(id); err == nil {
		t.Fatal("a second create reused an existing Box layout")
	}
}

func TestBoxLayoutRefusesLinkedOrPublicRoot(t *testing.T) {
	for _, damage := range []string{"linked", "public"} {
		t.Run(damage, func(t *testing.T) {
			store := testRecordStore(t)
			root := filepath.Join(store.dataDir, "sandbox", "box")
			if damage == "linked" {
				target := filepath.Join(store.dataDir, "other")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, root); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Chmod(filepath.Dir(root), 0o777); err != nil {
				t.Fatal(err)
			}
			r, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.prepareLayout("bx-000000000001"); err == nil {
				t.Fatal("unsafe Box root accepted")
			}
			if _, err := os.Lstat(filepath.Join(root, "bx-000000000001")); !os.IsNotExist(err) {
				t.Fatalf("unsafe Box root got a sandbox: %v", err)
			}
		})
	}
}
