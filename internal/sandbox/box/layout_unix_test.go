//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
)

func TestBoxLayoutKeepsAgentAndPrivateStateOutsideTrustedView(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	id := "bx-000000000001"
	if _, err := r.prepareLayout(id); err == nil {
		t.Fatal("unreserved Box id got a layout")
	}
	if _, err := r.reserveCreatingRecord(testRecord("alpha", id)); err != nil {
		t.Fatal(err)
	}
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
			r, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.reserveCreatingRecord(testRecord("alpha", "bx-000000000001")); err != nil {
				t.Fatal(err)
			}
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
			if _, err := r.prepareLayout("bx-000000000001"); err == nil {
				t.Fatal("unsafe Box root accepted")
			}
			if _, err := os.Lstat(filepath.Join(root, "bx-000000000001")); !os.IsNotExist(err) {
				t.Fatalf("unsafe Box root got a sandbox: %v", err)
			}
		})
	}
}

func TestBoxRenderedFilesStayPrivateAndRefuseLinkedReplacement(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	id := "bx-000000000001"
	if err := r.writeRendered(id, compile.Rendered{TOML: "[box]\n", Policy: "permit true\n"}); err == nil {
		t.Fatal("unreserved Box id got rendered inputs")
	}
	if _, err := r.reserveCreatingRecord(testRecord("alpha", id)); err != nil {
		t.Fatal(err)
	}
	layout, err := r.prepareLayout(id)
	if err != nil {
		t.Fatal(err)
	}
	first := compile.Rendered{TOML: "[box]\n", Policy: "permit true\n"}
	if err := r.writeRendered(id, first); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(layout.Private, "policy.dw")
	config := filepath.Join(layout.Private, "box.toml")
	for _, path := range []string{policy, config} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("rendered file %s is not private: %v, %v", filepath.Base(path), info, err)
		}
	}
	r.records["alpha"].Phase = "stopped"
	if err := r.writeRendered(id, compile.Rendered{TOML: "changed", Policy: "changed"}); err == nil {
		t.Fatal("a stopped Box accepted a partial policy replacement")
	}
	r.records["alpha"].Phase = "creating"
	outside := filepath.Join(store.dataDir, "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, config); err != nil {
		t.Fatal(err)
	}
	if err := r.writeRendered(id, compile.Rendered{TOML: "changed", Policy: "changed"}); err == nil {
		t.Fatal("linked Box config was accepted")
	}
	if got, err := os.ReadFile(policy); err != nil || string(got) != first.Policy {
		t.Fatalf("linked refusal changed policy: %v", err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "untouched" {
		t.Fatalf("linked refusal changed outside file: %v", err)
	}
}
