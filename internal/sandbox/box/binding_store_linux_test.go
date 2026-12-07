//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

type pausedBoxMint struct {
	*sandboxauth.FileStore
	minted  chan struct{}
	release chan struct{}
}

func (p *pausedBoxMint) Mint(spec sandboxauth.Spec) (sandboxauth.Binding, string, error) {
	binding, token, err := p.FileStore.Mint(spec)
	if err == nil {
		close(p.minted)
		<-p.release
	}
	return binding, token, err
}

func testBoxBindingStore(t *testing.T, dataDir string) *sandboxauth.FileStore {
	t.Helper()
	store, err := sandboxauth.OpenFileStore(sandboxauth.DefaultStorePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testBoxBindingSpec(rec *record) sandboxauth.Spec {
	return sandboxauth.Spec{Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirMount,
		Mounts: []sandboxauth.Mount{{SandboxPath: "/home/project", HostPath: rec.Project}}}}
}

func TestBoxBindingMintAndDeleteUseExactOwnedIdentity(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000101")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	binding, token, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec))
	if err != nil || token == "" || binding.SandboxID != "box:"+rec.ID {
		t.Fatalf("Box binding mint failed: %v", err)
	}
	if got := r.BindingHold(binding); got != backend.Held {
		t.Fatalf("fresh Box binding hold = %v", got)
	}
	if got := r.BindingHold(sandboxauth.Binding{ID: "other", SandboxID: binding.SandboxID, SandboxName: rec.Name}); got != backend.Unavailable {
		t.Fatalf("mismatched binding hold = %v", got)
	}
	if err := r.discardUnstarted(rec.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := bindings.Get(binding.ID); !errors.Is(err, sandboxauth.ErrNotFound) {
		t.Fatalf("deleted Box binding still exists: %v", err)
	}
	if got := r.Holds(rec.Name); got != backend.NotHeld {
		t.Fatalf("deleted Box name hold = %v", got)
	}
}

func TestBoxBindingMintPreservesForeignSameName(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	rec := testRecord("alpha", "bx-000000000101")
	foreign, _, err := bindings.Mint(sandboxauth.Spec{SandboxName: rec.Name, Connector: "codex",
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec)); err == nil {
		t.Fatal("Box replaced a foreign same-name binding")
	}
	if got, err := bindings.Get(foreign.ID); err != nil || got.ID != foreign.ID {
		t.Fatalf("foreign binding was changed: %v", err)
	}
}

func TestBoxBindingIndexHoldsAfterMintRecordPublicationFails(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000101")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	r.store.afterSave = func(saved *record) error {
		if saved.BindingID != "" {
			return errors.New("injected post-publication interruption")
		}
		return nil
	}
	if _, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec)); err == nil {
		t.Fatal("post-publication interruption was accepted")
	}
	path, err := records.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := bindings.Lookup(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.BindingHold(binding); got != backend.Held {
		t.Fatalf("index-only minted binding hold = %v", got)
	}
}

func TestBoxBindingSweepRevokesOnlyIndexedOrphan(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("orphan", "bx-000000000101")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	owned, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec))
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := bindings.Mint(sandboxauth.Spec{SandboxName: "foreign", SandboxID: "other-backend",
		Connector: "codex", Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}})
	if err != nil {
		t.Fatal(err)
	}
	unindexed, _, err := bindings.Mint(sandboxauth.Spec{SandboxName: "unindexed", SandboxID: "box:bx-000000000102",
		Connector: "codex", Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}})
	if err != nil {
		t.Fatal(err)
	}
	path, err := records.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.SweepOrphanBindings(); err != nil {
		t.Fatal(err)
	}
	if _, err := bindings.Get(owned.ID); !errors.Is(err, sandboxauth.ErrNotFound) {
		t.Fatalf("indexed orphan survived sweep: %v", err)
	}
	for _, kept := range []sandboxauth.Binding{foreign, unindexed} {
		if got, err := bindings.Get(kept.ID); err != nil || got.ID != kept.ID {
			t.Fatalf("unowned binding was removed: %v", err)
		}
	}
	if got := restarted.Holds(rec.Name); got != backend.Held {
		t.Fatalf("orphan layout lost its conservative name hold: %v", got)
	}
}

func TestBoxBindingSweepDefersAnInFlightMint(t *testing.T) {
	records := testRecordStore(t)
	store := &pausedBoxMint{FileStore: testBoxBindingStore(t, records.dataDir),
		minted: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(store.release) })
	r, err := New(Options{DataDir: records.dataDir, Bindings: store})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000101")
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec))
		done <- err
	}()
	select {
	case <-store.minted:
	case err := <-done:
		t.Fatalf("Box mint did not enter the publication window: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Box mint did not reach the publication window")
	}
	if err := r.SweepOrphanBindings(); err == nil {
		t.Fatal("orphan sweep ran during a live Box mint")
	}
	binding, err := store.Lookup(rec.Name)
	if err != nil {
		t.Fatalf("the live mint was revoked: %v", err)
	}
	release.Do(func() { close(store.release) })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.finishActiveCreate(rec.Name, rec.ID)
	if err := r.SweepOrphanBindings(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(binding.ID); err != nil {
		t.Fatalf("the recorded live binding was revoked: %v", err)
	}
}

func TestBoxBindingDeleteReadsCurrentTableBeforeRemovingIndex(t *testing.T) {
	records := testRecordStore(t)
	path := sandboxauth.DefaultStorePath(records.dataDir)
	stale, err := sandboxauth.OpenFileStore(path, sandboxauth.WithRefreshInterval(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: records.dataDir, Bindings: stale})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000101")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	fresh := testBoxBindingStore(t, records.dataDir)
	spec := testBoxBindingSpec(rec)
	spec.SandboxID, spec.SandboxName, spec.Connector = "box:"+rec.ID, rec.Name, rec.Harness
	binding, _, err := fresh.Mint(spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := stale.List(); len(got) != 0 {
		t.Fatalf("test precondition: stale binding snapshot has %d rows", len(got))
	}
	if err := r.discardUnstarted(rec.Name); err != nil {
		t.Fatal(err)
	}
	check := testBoxBindingStore(t, records.dataDir)
	if _, err := check.Get(binding.ID); !errors.Is(err, sandboxauth.ErrNotFound) {
		t.Fatalf("Box layout was deleted while its unseen ingress binding stayed live: %v", err)
	}
}
