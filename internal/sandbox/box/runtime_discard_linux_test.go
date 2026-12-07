//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxDiscardRefusesAStoppedIdentityInRestartIntent(t *testing.T) {
	cfg := config.DefaultConfig()
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(), LLM: freshStartCredential()}
	r, rec, store := stoppedFromPreparedCreate(t, cfg, req)
	if _, err := r.reserveRestartRecord(rec, rec.RepoPolicyDigest); err != nil {
		t.Fatal(err)
	}
	r.finishActiveCreate(rec.Name, rec.ID)
	if err := r.discardUnstarted(rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("restart intent was discarded: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || !loaded.records[0].Restarting {
		t.Fatalf("restart intent lost the prior identity: records=%+v errors=%v", loaded.records, loaded.errs)
	}
	if info, err := os.Lstat(filepath.Join(r.boxRoot, rec.ID, "agent", "home")); err != nil || !info.IsDir() {
		t.Fatalf("discard removed the prior home: %v", err)
	}
}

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
	if err := r.writeRendered(rec.ID, compile.Rendered{TOML: "name = 'box'\n", Policy: "permit fs:read;\n"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.renderedHashes[rec.ID]; !ok {
		t.Fatal("prepared Box inputs lost their in-memory identity")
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
	if _, ok := r.renderedHashes[rec.ID]; ok {
		t.Fatal("discarded creation retained its rendered policy hash")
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

func TestBoxCannotDiscardAnInProgressPreparedCreate(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000027")
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	go func() {
		_, err := r.createPrepared(context.Background(), rec,
			func(context.Context, boxLayout) (compile.Rendered, error) {
				close(entered)
				<-release
				return compile.Rendered{}, errors.New("test render refusal")
			}, map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}, nil)
		done <- err
	}()
	<-entered
	if err := r.discardUnstarted(rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) ||
		r.Holds(rec.Name) != backend.Held {
		t.Fatalf("in-progress Box creation was discarded: %v", err)
	}
	close(release)
	released = true
	if err := <-done; err == nil {
		t.Fatal("the test render refusal was lost")
	}
	if err := r.discardUnstarted(rec.Name); err != nil || r.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("completed failed creation could not be discarded: %v", err)
	}
}

func TestBoxDiscardRetriesAfterRecordRemovalSyncFailure(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000030")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	path, err := store.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	// The first deletion removed the file, then its directory sync failed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.unavailable = true
	r.mu.Unlock()
	if got := r.RefreshHold(rec.Name); got != backend.Held {
		t.Fatalf("uncertain deletion released the name before retry: %v", got)
	}
	if err := r.discardUnstarted(rec.Name); err != nil {
		t.Fatalf("safe deletion retry failed with absent record file: %v", err)
	}
	if got := r.Holds(rec.Name); got != backend.NotHeld {
		t.Fatalf("durably discarded name remains held: %v", got)
	}
}

func TestBoxScopeLaunchNeverRecreatesAnAbsentRecord(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	rec := testRecord("alpha", "bx-000000000028")
	err = r.beginScopeLaunch(context.Background(), rec, func(context.Context, string, string) (string, error) {
		called = true
		return "0123456789abcdef0123456789abcdef", nil
	})
	if err == nil || called || r.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("absent Box record entered a scope: called=%t err=%v", called, err)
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
