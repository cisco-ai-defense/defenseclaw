// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestLedgerRoundTripAndEmptyRemovesFile(t *testing.T) {
	l := Ledger{Path: filepath.Join(t.TempDir(), "contained.json")}
	in := []ContainedEntry{
		{PID: 12, StartIdentity: "120", UID: u32(1001), Connector: "claudecode", Depth: 2, FrozenAt: "x"},
		{PID: 10, StartIdentity: "100", UID: u32(1001), Connector: "claudecode", Depth: 0, FrozenAt: "x"},
		{PID: 1, StartIdentity: "1", UID: u32(0), Connector: "claudecode"}, // never a valid record
	}
	if err := l.Save(in); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(l.Path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("ledger mode %v err %v", info.Mode(), err)
		}
	}
	out, err := l.Load()
	if err != nil || len(out) != 2 || out[0].PID != 10 {
		t.Fatalf("load %+v %v", out, err)
	}
	if err := l.Save(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an empty ledger leaves no file")
	}
}

func TestLedgerRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"schema":"emergency-stop-contained-v1","entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l := Ledger{Path: filepath.Join(dir, "contained.json")}
	if err := os.Symlink(target, l.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Load(); err == nil {
		t.Fatal("a symlinked ledger must be refused and moved aside")
	}
}

func TestLedgerCapRefusesFreezesItCannotRecord(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100))
	e := newEngine(t, h, &fakeClock{now: testNow})
	full := make([]ContainedEntry, 0, MaxContainedEntries)
	for i := 0; i < MaxContainedEntries; i++ {
		full = append(full, ContainedEntry{PID: 100000 + i, StartIdentity: strconv.Itoa(i + 1), UID: u32(1001), Connector: "claudecode", DirectiveID: "es-contain-all"})
	}
	if err := e.Ledger.Save(full); err != nil {
		t.Fatal(err)
	}
	e.MaxSignals = 1 // keep the resume pass of the synthetic entries out of the way
	rep, _ := e.Sweep(context.Background(), containAll())
	if len(h.opsOf("freeze")) != 0 || !rep.Capped {
		t.Fatalf("a full ledger must refuse new freezes: ops %v report %+v", h.ops, rep)
	}
}

func TestLedgerPublishRunsBeforeRenameAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "emergency-contained.json")
	published := ""
	l := Ledger{
		Path: path,
		Publish: func(tmpPath string) error {
			if tmpPath == path {
				t.Fatalf("Publish must receive staged temp file, got destination %s", tmpPath)
			}
			published = tmpPath
			return nil
		},
	}
	entry := ContainedEntry{
		PID:           4242,
		StartIdentity: "100",
		UID:           u32(1001),
		Connector:     "claudecode",
		DirectiveID:   "es-pub",
		Epoch:         1,
	}
	if err := l.Save([]ContainedEntry{entry}); err != nil {
		t.Fatalf("Save with Publish: %v", err)
	}
	if published == "" {
		t.Fatal("Publish hook was not called")
	}
	if _, err := os.Stat(published); !os.IsNotExist(err) {
		t.Fatalf("staged temp file %s should be renamed away", published)
	}
	got, err := l.Load()
	if err != nil || len(got) != 1 || got[0].PID != 4242 {
		t.Fatalf("Load after Publish = %+v, %v", got, err)
	}

	// Failing Publish must leave existing ledger untouched.
	lFail := Ledger{
		Path:    path,
		Publish: func(string) error { return os.ErrPermission },
	}
	if err := lFail.Save([]ContainedEntry{{PID: 9999, StartIdentity: "200", UID: u32(1001), Connector: "codex"}}); err == nil {
		t.Fatal("expected Save error when Publish fails")
	}
	got, err = l.Load()
	if err != nil || len(got) != 1 || got[0].PID != 4242 {
		t.Fatalf("existing ledger modified after Publish failure: %+v, %v", got, err)
	}
}
