// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoxRecordStoreRefusesLinkedDirectoryAndRecord(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	path, err := s.path("beta")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s.dir, "alpha.json"), path); err != nil {
		t.Fatal(err)
	}
	loaded := s.loadAll()
	if loaded.unavailable || !loaded.failedNames["beta"] || len(loaded.records) != 1 {
		t.Fatalf("linked record did not hold just its name: %+v", loaded)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(s.dir, s.dir+"-real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.dir+"-real", s.dir); err != nil {
		t.Fatal(err)
	}
	loaded = s.loadAll()
	if !loaded.unavailable || len(loaded.records) != 0 {
		t.Fatalf("linked records directory did not hold every name: %+v", loaded)
	}
}

func TestBoxRecordStoreRefusesSaveIntoPublicDirectory(t *testing.T) {
	s := testRecordStore(t)
	if err := os.Mkdir(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.dir, 0o700) })
	path, err := s.path("beta")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.save(testRecord("beta", "bx-000000000002")); err == nil {
		t.Fatal("save accepted a public records directory")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("save wrote a record into a public directory: %v", err)
	}
}

func TestBoxRecordStoreUnavailableWhenDirectoryIsNotPrivate(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.dir, 0o700) })
	loaded := s.loadAll()
	if !loaded.unavailable || len(loaded.records) != 0 {
		t.Fatalf("unsafe records directory did not hold all names: %+v", loaded)
	}
}
