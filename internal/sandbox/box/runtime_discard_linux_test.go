//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
)

func TestBoxDiscardUnstartedCreationKeepsNameHeldUntilIndexRemoved(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000025")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if r.Holds(rec.Name) != backend.Held {
		t.Fatal("prepared creation did not hold its name")
	}
	if err := r.discardUnstarted(rec.Name); err != nil {
		t.Fatal(err)
	}
	if r.Holds(rec.Name) != backend.NotHeld {
		t.Fatal("discarded creation still held its name")
	}
	for _, path := range []string{filepath.Join(r.boxRoot, rec.ID), filepath.Join(store.dir, rec.Name+".json")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("discard left Box state: %v", err)
		}
	}
	restarted, err := New(Options{DataDir: store.dataDir})
	if err != nil || restarted.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("discarded name revived after restart: %v", err)
	}
}

func TestBoxDiscardUnstartedRefusesAClaimedScope(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000026")
	rec.ScopeNonce = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.records[rec.Name] = rec
	if err := r.discardUnstarted(rec.Name); err == nil || r.Holds(rec.Name) != backend.Held {
		t.Fatal("a Box that may have entered a scope was discarded")
	}
}
