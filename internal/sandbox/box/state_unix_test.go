// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoxDowngradeStateResolvesLinkedAncestor(t *testing.T) {
	store := testRecordStore(t)
	alias := filepath.Join(t.TempDir(), "linked-parent")
	if err := os.Symlink(filepath.Dir(store.dataDir), alias); err != nil {
		t.Fatal(err)
	}
	aliasData := filepath.Join(alias, filepath.Base(store.dataDir))
	if names, unknown := DowngradeState(aliasData, ""); len(names) != 0 || unknown {
		t.Fatalf("empty data under linked ancestor = %v, %v", names, unknown)
	}
	rec := testRecord("alpha", "bx-000000000001")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	if names, unknown := DowngradeState(aliasData, ""); len(names) != 1 || names[0] != "alpha" || unknown {
		t.Fatalf("record under linked ancestor = %v, %v", names, unknown)
	}
}

func TestBoxNoSandboxStateRefusesLinkedRoot(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "sandbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "custom-box")
	if err := os.Symlink(dataDir, root); err != nil {
		t.Fatal(err)
	}
	if NoSandboxState(dataDir, root) {
		t.Fatal("linked Box root was treated as empty")
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(t.TempDir(), "linked-parent")
	if err := os.Symlink(dataDir, parent); err != nil {
		t.Fatal(err)
	}
	if NoSandboxState(dataDir, filepath.Join(parent, "missing-box")) {
		t.Fatal("linked Box root ancestor was treated as empty")
	}
}

func TestBoxNoSandboxStateRefusesPublicRootWithPrivateTwin(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "sandbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "custom-box")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if !NoSandboxState(dataDir, root) {
		t.Fatal("private empty Box root was not accepted")
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
	if NoSandboxState(dataDir, root) {
		t.Fatal("public empty Box root was treated as proof of no state")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	recordDir := newRecordStore(dataDir).dir
	if err := os.Mkdir(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(recordDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(recordDir, 0o700) })
	if NoSandboxState(dataDir, root) {
		t.Fatal("public empty Box records directory was treated as proof of no state")
	}
}
