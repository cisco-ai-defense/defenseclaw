// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxCreateReservationIsDurableBeforeLaunch(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000001")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil || reserved == nil || r.Holds(rec.Name) != backend.Held {
		t.Fatalf("creation name was not reserved: %v", err)
	}
	reserved.Name = "mutated-view"
	if r.Holds(rec.Name) != backend.Held || r.Holds("mutated-view") != backend.NotHeld {
		t.Fatal("returned creation view mutated the live name hold")
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ID != rec.ID ||
		loaded.records[0].Phase != "creating" {
		t.Fatalf("creation intent was not durable: %+v", loaded)
	}
	if _, err := r.reserveCreatingRecord(rec); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("duplicate Box name = %v", err)
	}
	other := testRecord("beta", rec.ID)
	if _, err := r.reserveCreatingRecord(other); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("duplicate Box id = %v", err)
	}
	if _, err := os.Stat(filepath.Join(store.dir, "beta.json")); !os.IsNotExist(err) {
		t.Fatalf("duplicate id published another record: %v", err)
	}
	if err := os.Mkdir(r.boxRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.boxRoot, "bx-000000000004"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(testRecord("orphan", "bx-000000000004")); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("orphan Box layout id was reused: %v", err)
	}
	r.failed["damaged"] = true
	if _, err := r.reserveCreatingRecord(testRecord("gamma", "bx-000000000003")); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("unreadable Box record allowed a new id: %v", err)
	}
}

func TestBoxCreateReservationQuarantinesUnknownSave(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(testRecord("alpha", "bx-000000000001")); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) ||
		r.Holds("alpha") != backend.Unavailable || r.Holds("other") != backend.Unavailable {
		t.Fatalf("failed publication freed a name: %v", err)
	}
	if _, err := r.prepareLayout("bx-000000000001"); err == nil {
		t.Fatal("a record whose durable save failed got a layout")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, "bx-000000000001")); !os.IsNotExist(err) {
		t.Fatalf("failed reservation wrote a layout: %v", err)
	}
}
