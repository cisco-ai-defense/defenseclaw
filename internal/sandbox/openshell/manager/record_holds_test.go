// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package manager

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestOpenShellMalformedRecordHoldsNameUntilRemoved(t *testing.T) {
	e := newEnv(t, nil)
	store := newRecordStore(e.dataDir)
	if err := os.MkdirAll(store.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, err := store.path("repairbox")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := e.newManager()
	if got := m.Holds("repairbox"); got != backend.Held {
		t.Fatalf("malformed record hold = %v, want Held", got)
	}
	if _, err := m.reserve("repairbox", "", ""); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("create over unreadable record = %v, want conflict", err)
	}
	if got := m.Holds("freebox"); got != backend.NotHeld {
		t.Fatalf("unrelated name hold = %v, want NotHeld", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := m.RefreshHold("repairbox"); got != backend.NotHeld {
		t.Fatalf("removed malformed record hold = %v, want NotHeld", got)
	}
}

func TestOpenShellRepairedRecordInstallsBeforeHoldClears(t *testing.T) {
	e := newEnv(t, nil)
	store := newRecordStore(e.dataDir)
	if err := os.MkdirAll(store.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, err := store.path("repairbox")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := e.newManager()
	if got := m.Holds("repairbox"); got != backend.Held {
		t.Fatalf("malformed record hold = %v", got)
	}
	kept := &record{Name: "repairbox", ID: "sandbox-id", Owner: e.owner,
		Unblocks: []string{"example.org"}, Approved: []string{"example.com"}}
	if err := store.save(kept); err != nil {
		t.Fatal(err)
	}
	if got := m.RefreshHold("repairbox"); got != backend.Held {
		t.Fatalf("repaired record hold = %v", got)
	}
	if b := m.boxes["repairbox"]; b == nil || b.rec.ID != kept.ID ||
		!slices.Equal(b.rec.Approved, kept.Approved) || !slices.Equal(b.rec.Unblocks, kept.Unblocks) {
		t.Fatalf("repaired record was not installed with its decisions: %+v", b)
	}
	if len(m.approved.List()) != 1 || len(m.unblocks.List()) != 1 {
		t.Fatalf("repaired record omitted saved egress state: approved=%v unblocks=%v", m.approved.List(), m.unblocks.List())
	}
	// A second refresh cannot replace the live record with an edited file.
	if err := os.WriteFile(path, []byte(`{"name":"repairbox","id":"different"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m.installLoadedRecords(store.loadAllDetailed())
	if got := m.Holds("repairbox"); got != backend.Held || m.boxes["repairbox"].rec.ID != kept.ID {
		t.Fatalf("refresh replaced a loaded record: hold=%v record=%+v", got, m.boxes["repairbox"])
	}
}

func TestOpenShellUnreadableRecordsDirectoryHoldsEveryName(t *testing.T) {
	e := newEnv(t, nil)
	dir := filepath.Join(e.dataDir, "sandboxes", recordDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	m := e.newManager()
	if got := m.Holds("anybox"); got != backend.Unavailable {
		t.Fatalf("unreadable records directory hold = %v, want Unavailable", got)
	}
	if _, err := m.reserve("anybox", "", ""); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("create with unreadable records directory = %v, want unavailable", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := m.RefreshHold("anybox"); got != backend.NotHeld {
		t.Fatalf("restored records directory hold = %v, want NotHeld", got)
	}
}

func TestOpenShellDirectoryAtRecordPathHoldsItsName(t *testing.T) {
	e := newEnv(t, nil)
	store := newRecordStore(e.dataDir)
	if err := os.MkdirAll(store.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, err := store.path("reservedbox")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	m := e.newManager()
	if got := m.Holds("reservedbox"); got != backend.Held {
		t.Fatalf("directory record hold = %v, want Held", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := m.RefreshHold("reservedbox"); got != backend.NotHeld {
		t.Fatalf("removed directory record hold = %v, want NotHeld", got)
	}
}
