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
