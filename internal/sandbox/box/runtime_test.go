// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxRuntimeRepairsAConservativeNameHold(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	r.Phase = "stopped"
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(r.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(path, []byte("{broken")); err != nil {
		t.Fatal(err)
	}
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.Holds(r.Name); got != backend.Held {
		t.Fatalf("malformed Box record hold = %v", got)
	}
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	if got := rt.RefreshHold(r.Name); got != backend.Held || rt.records[r.Name] == nil || rt.records[r.Name].ID != r.ID {
		t.Fatalf("repaired record was not installed before hold cleared: hold=%v record=%+v", got, rt.records[r.Name])
	}
	if got := rt.Holds("other"); got != backend.NotHeld {
		t.Fatalf("unrelated name is held: %v", got)
	}
}

func TestBoxRuntimeRequiresCleanAbsoluteDataDirectory(t *testing.T) {
	for _, path := range []string{"relative-data", t.TempDir() + string(filepath.Separator) + "child" + string(filepath.Separator) + ".."} {
		if rt, err := New(Options{DataDir: path}); err == nil || rt != nil {
			t.Fatalf("runtime accepted unsafe data directory %q: runtime=%+v err=%v", path, rt, err)
		}
	}
	s := testRecordStore(t)
	if rt, err := New(Options{DataDir: s.dataDir}); err != nil || rt == nil {
		t.Fatalf("runtime refused a clean absolute private data directory: runtime=%+v err=%v", rt, err)
	}
}

func TestBoxRuntimeReleasesRemovedMalformedName(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(r.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(path, []byte("{broken")); err != nil {
		t.Fatal(err)
	}
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := rt.RefreshHold(r.Name); got != backend.NotHeld {
		t.Fatalf("removed malformed record still held: %v", got)
	}
}

func TestBoxRuntimeRefusesBadProject(t *testing.T) {
	s := testRecordStore(t)
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateName(sandboxapi.CreateRequest{Project: "relative"}); err == nil {
		t.Fatal("relative project was accepted")
	}
	if got, err := rt.CreateName(sandboxapi.CreateRequest{Name: " named "}); err != nil || got != "named" {
		t.Fatalf("explicit name = %q, %v", got, err)
	}
}

func TestBoxRuntimeRunEndsOnContextAndCannotStartTwice(t *testing.T) {
	s := testRecordStore(t)
	rt, err := New(Options{DataDir: s.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := rt.Run(context.Background()); err == nil {
		t.Fatal("second Box runtime Run started")
	}
	project := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if name, err := rt.CreateName(sandboxapi.CreateRequest{Project: project}); err != nil || name == "" {
		t.Fatalf("unnamed create name = %q, %v", name, err)
	}
}

func TestBoxRuntimeShutdownHoldSurvivesRefresh(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runtime.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := runtime.RefreshHold("another-name"); got != backend.Unavailable {
		t.Fatalf("RefreshHold reopened a closed Box runtime: %v", got)
	}
}

func TestBoxRuntimeShutdownHoldsNameWhileReloadBusy(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	runtime.reloadMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	got := backend.NotHeld
	for time.Now().Before(deadline) {
		got = runtime.Holds("another-name")
		if got == backend.Unavailable {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	runtime.reloadMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got != backend.Unavailable {
		t.Fatalf("cancellation left Box names routable while reload was busy: %v", got)
	}
}
