//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

type pausedBoxMint struct {
	*sandboxauth.FileStore
	minted  chan struct{}
	release chan struct{}
}

type competingBoxMint struct {
	*sandboxauth.FileStore
	first bool
}

type refusingBoxRevoke struct{ *sandboxauth.FileStore }

func (*refusingBoxRevoke) RevokeMatching(string, string, string) (bool, error) {
	return false, errors.New("injected binding table failure")
}

func (c *competingBoxMint) Mint(spec sandboxauth.Spec) (sandboxauth.Binding, string, error) {
	if !c.first {
		c.first = true
		if _, _, err := c.FileStore.Mint(spec); err != nil {
			return sandboxauth.Binding{}, "", err
		}
		return sandboxauth.Binding{}, "", sandboxauth.ErrExists
	}
	return c.FileStore.Mint(spec)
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

func TestBoxIngressUsesResolvedHostIdentity(t *testing.T) {
	rec := testRecord("alpha", "bx-000000000101")
	host, err := manager.ResolveHostUser(nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := boxIngressSpec(rec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if spec.HostUser.UID != strconv.Itoa(host.UID) || spec.HostUser.Name != host.Name {
		t.Fatal("Box ingress identity differs from the sandbox host account")
	}
}

func TestBoxBindingMintAndDeleteUseExactOwnedIdentity(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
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
	r.finishActiveCreate(rec.Name, rec.ID)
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
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec)); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || err.Error() !=
		"a sandbox binding for alpha exists that Strands Box did not create; choose another name, or delete the OpenShell sandbox alpha first" {
		t.Fatalf("foreign binding refusal = %v", err)
	}
	if got, err := bindings.Get(foreign.ID); err != nil || got.ID != foreign.ID {
		t.Fatalf("foreign binding was changed: %v", err)
	}
	if got := r.Holds(rec.Name); got != backend.NotHeld {
		t.Fatalf("foreign refusal retained a Box name hold: %v", got)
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
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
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
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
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
	r.finishActiveCreate(rec.Name, rec.ID)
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

func TestBoxBindingMintRequiresAnActiveCreate(t *testing.T) {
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
	if _, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec)); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("mint without an active create = %v", err)
	}
	if got := bindings.List(); len(got) != 0 {
		t.Fatalf("mint without an active create published %d bindings", len(got))
	}
}

func TestBoxBindingMintReplacesOnlyItsIndexedCompetingIdentity(t *testing.T) {
	records := testRecordStore(t)
	store := &competingBoxMint{FileStore: testBoxBindingStore(t, records.dataDir)}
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
	binding, token, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec))
	if err != nil || token == "" || binding.SandboxID != "box:"+rec.ID {
		t.Fatalf("indexed competing mint could not recover: %v", err)
	}
	if listed := store.List(); len(listed) != 1 || listed[0].ID != binding.ID {
		t.Fatalf("competing Box binding was not replaced exactly: %+v", listed)
	}
}

func TestBoxDeleteReleasesAnIndexedOrphanOnlyAfterScopeAbsence(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("orphan", "bx-000000000101")
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	binding, _, err := r.mintBoxBinding(rec, testBoxBindingSpec(rec))
	if err != nil {
		t.Fatal(err)
	}
	r.finishActiveCreate(rec.Name, rec.ID)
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
	restarted.scopeAbsence = func(context.Context, string) error { return errors.New("scope still exists") }
	if _, err := restarted.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("unproven orphan scope was deleted: %v", err)
	}
	if _, err := bindings.Get(binding.ID); !errors.Is(err, sandboxauth.ErrNotFound) {
		t.Fatalf("orphan ingress binding stayed live after refusal: %v", err)
	}
	if got := restarted.Holds(rec.Name); got != backend.Held {
		t.Fatalf("unproven orphan lost its name hold: %v", got)
	}
	restarted.scopeAbsence = func(context.Context, string) error { return nil }
	if response, err := restarted.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); err != nil || response == nil || !response.Deleted {
		t.Fatalf("proven absent orphan could not be deleted: %v", err)
	}
	if got := restarted.Holds(rec.Name); got != backend.NotHeld {
		t.Fatalf("resolved orphan still holds its name: %v", got)
	}
	if _, err := os.Lstat(filepath.Join(restarted.boxRoot, rec.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolved orphan layout remains: %v", err)
	}
}

func TestBoxBindingSweepHandlesMintBeforeRecordIDSave(t *testing.T) {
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
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	spec := testBoxBindingSpec(rec)
	spec.SandboxID, spec.SandboxName, spec.Connector = "box:"+rec.ID, rec.Name, rec.Harness
	binding, _, err := bindings.Mint(spec)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	if loaded := restarted.records[rec.Name]; loaded == nil || loaded.BindingID != "" {
		t.Fatal("crash window did not retain its creating record without a binding ID")
	}
	if got := restarted.BindingHold(binding); got != backend.Held {
		t.Fatalf("pre-sweep crash-window hold = %v", got)
	}
	if err := restarted.SweepOrphanBindings(); err != nil {
		t.Fatal(err)
	}
	if _, err := bindings.Get(binding.ID); !errors.Is(err, sandboxauth.ErrNotFound) {
		t.Fatalf("mint-before-save binding survived sweep: %v", err)
	}
}

func TestBoxBindingSweepDefersDamagedInventoryAndMismatchedIndex(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("indexed", "bx-000000000101")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	spec := testBoxBindingSpec(rec)
	spec.SandboxID, spec.SandboxName, spec.Connector = "box:"+rec.ID, "different", rec.Harness
	mismatched, _, err := bindings.Mint(spec)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.failed["bad-record"] = true
	r.mu.Unlock()
	if err := r.SweepOrphanBindings(); err == nil {
		t.Fatal("sweep accepted a damaged record inventory")
	}
	r.mu.Lock()
	delete(r.failed, "bad-record")
	r.unavailable = true
	r.mu.Unlock()
	if err := r.SweepOrphanBindings(); err == nil {
		t.Fatal("sweep accepted an unavailable runtime")
	}
	r.mu.Lock()
	r.unavailable = false
	r.mu.Unlock()
	if err := r.SweepOrphanBindings(); err != nil {
		t.Fatal(err)
	}
	if _, err := bindings.Get(mismatched.ID); err != nil {
		t.Fatalf("index-mismatched Box namespace binding was revoked: %v", err)
	}
}

func TestBoxRestartCrashAfterBindingSaveClearsStaleOwner(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000103")
	rec.Restarting = true
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	binding, _, err := bindings.Mint(sandboxauth.Spec{SandboxID: "box:" + rec.ID, SandboxName: rec.Name,
		Connector: rec.Harness, Workdir: testBoxBindingSpec(rec).Workdir})
	if err != nil {
		t.Fatal(err)
	}
	rec.BindingID = binding.ID
	if err := records.save(rec); err != nil {
		t.Fatal(err)
	}
	r.finishActiveCreate(rec.Name, rec.ID)
	restarted, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	loaded := records.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].BindingID != "" || restarted.Holds(rec.Name) != backend.Held {
		t.Fatalf("recovered restart kept stale binding state: %+v", loaded.records)
	}
	if listed := bindings.List(); len(listed) != 0 {
		t.Fatal("recovered stopped Box retained an ingress binding")
	}
}

func TestBoxRestartCrashAfterMintBeforeRecordSaveRevokesOwner(t *testing.T) {
	records := testRecordStore(t)
	bindings := testBoxBindingStore(t, records.dataDir)
	r, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000104")
	rec.Restarting = true
	if err := r.beginActiveCreate(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.prepareLayout(rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bindings.Mint(sandboxauth.Spec{SandboxID: "box:" + rec.ID, SandboxName: rec.Name,
		Connector: rec.Harness, Workdir: testBoxBindingSpec(rec).Workdir}); err != nil {
		t.Fatal(err)
	}
	r.finishActiveCreate(rec.Name, rec.ID)
	restarted, err := New(Options{DataDir: records.dataDir, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	loaded := records.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].BindingID != "" || restarted.Holds(rec.Name) != backend.Held {
		t.Fatal("recovered restart changed the Box owner")
	}
	if listed := bindings.List(); len(listed) != 0 {
		t.Fatal("recovered stopped Box retained an orphan ingress binding")
	}
}

func TestBoxBindingSweepFailureKeepsTheRuntimeUnavailable(t *testing.T) {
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
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	spec := testBoxBindingSpec(rec)
	spec.SandboxID, spec.SandboxName, spec.Connector = "box:"+rec.ID, rec.Name, rec.Harness
	binding, _, err := bindings.Mint(spec)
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
	restarted, err := New(Options{DataDir: records.dataDir, Bindings: &refusingBoxRevoke{bindings}})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.SweepOrphanBindings(); err == nil {
		t.Fatal("orphan sweep accepted a failed atomic revoke")
	}
	if got := restarted.Holds("unrelated"); got != backend.Unavailable {
		t.Fatalf("failed sweep reopened Box admission: %v", got)
	}
	if _, err := bindings.Get(binding.ID); err != nil {
		t.Fatalf("failed revoke changed the owned binding: %v", err)
	}
}
