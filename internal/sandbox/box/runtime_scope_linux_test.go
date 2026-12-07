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
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxRuntimeDoesNotServeRecoveredReadyRecordBeforeScopeReconciliation(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000001")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.records[rec.Name] == nil || runtime.records[rec.Name].Phase != "error" {
		t.Fatalf("recovered ready Box was served before scope reconciliation: record=%+v", runtime.records[rec.Name])
	}
	if !runtime.unavailable {
		loaded := store.loadAll()
		if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "error" {
			t.Fatalf("reconciled record was not durably demoted: %+v", loaded)
		}
	}
}

func TestBoxRefreshPublishesProvenStoppedReadyScopeAfterFailedStop(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000037")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.Options = &boxCreateOptions{}
	rec.RepoPolicyDigest = sandboxapi.NoRepoPolicy
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[rec.Name] = rec
	r.mu.Unlock()
	stops := 0
	r.scopeStopper = func(context.Context, string, string, string) error {
		stops++
		if stops == 1 {
			return errors.New("fixture first stop failed")
		}
		return nil
	}
	if _, err := r.Stop(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("first stop did not fail closed: %v", err)
	}
	if hold := r.RefreshHold(rec.Name); hold != backend.Held {
		t.Fatalf("reconciled name was not held: %v", hold)
	}
	view, err := r.Get(context.Background(), rec.Name)
	loaded := store.loadAll()
	phase := ""
	if view != nil {
		phase = view.Phase
	}
	if stops != 2 || err != nil || phase != "stopped" || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "stopped" || loaded.records[0].ScopeNonce != "" {
		t.Fatalf("failed stop recovery diverged: stops=%d phase=%q err=%v records=%+v loadErrors=%v",
			stops, phase, err, loaded.records, loaded.errs)
	}
}

func TestBoxRefreshRetriesLiveMemoryIdentityAfterStoppedSaveLands(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000040")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.Options = &boxCreateOptions{}
	rec.RepoPolicyDigest = sandboxapi.NoRepoPolicy
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[rec.Name] = rec
	r.mu.Unlock()
	stops := 0
	r.scopeStopper = func(_ context.Context, id, nonce, invocation string) error {
		stops++
		if id != rec.ID || nonce != rec.ScopeNonce || invocation != rec.ScopeInvocation {
			t.Fatal("recovery stopped a different scope identity")
		}
		return nil
	}
	failedAfterWrite := false
	r.store.afterSave = func(saved *record) error {
		if !failedAfterWrite && saved.Phase == "stopped" {
			failedAfterWrite = true
			return errors.New("fixture save reported failure after publication")
		}
		return nil
	}
	if _, err := r.Stop(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || !failedAfterWrite {
		t.Fatalf("post-publication save error did not fail closed: failed=%t err=%v", failedAfterWrite, err)
	}
	if got := r.RefreshHold(rec.Name); got != backend.Held {
		t.Fatalf("recovered name is not held: %v", got)
	}
	view, err := r.Get(context.Background(), rec.Name)
	if stops != 2 || err != nil || view == nil || view.Phase != "stopped" {
		t.Fatalf("post-save recovery did not publish stopped: stops=%d view=%+v err=%v", stops, view, err)
	}
	if got := r.RefreshHold("another"); got != backend.NotHeld {
		t.Fatalf("post-save recovery left the backend unavailable: %v", got)
	}
}

func TestBoxRefreshProvesStoppedReadyWithoutRestartProvenance(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000043")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[rec.Name] = rec
	r.mu.Unlock()
	stops := 0
	r.scopeStopper = func(context.Context, string, string, string) error { stops++; return nil }
	failedAfterWrite := false
	r.store.afterSave = func(saved *record) error {
		if !failedAfterWrite && saved.Phase == "stopped" {
			failedAfterWrite = true
			return errors.New("fixture stopped save reported failure after publication")
		}
		return nil
	}
	if _, err := r.Stop(context.Background(), rec.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || !failedAfterWrite {
		t.Fatalf("post-publication save error did not fail closed: failed=%t err=%v", failedAfterWrite, err)
	}
	if got := r.RefreshHold(rec.Name); got != backend.Held {
		t.Fatalf("proven stop did not restore service: %v", got)
	}
	view, err := r.Get(context.Background(), rec.Name)
	if err != nil || view == nil || view.Phase != "stopped" || stops != 2 {
		t.Fatalf("proven stop did not publish stopped: stops=%d view=%+v err=%v", stops, view, err)
	}
	if _, err := r.Start(context.Background(), rec.Name, sandboxapi.StartRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("start without creation provenance was not refused: %v", err)
	}
}

func TestBoxRefreshKeepsLiveMemoryIdentityWhenDifferentDiskStopFails(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("alpha", "bx-000000000041")
	live.Phase = "ready"
	live.StartedAt = time.Now().UTC()
	live.ScopeNonce = "fedcba9876543210fedcba9876543210"
	live.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	disk := *live
	disk.Phase = "error"
	disk.ScopeNonce = "11111111111111111111111111111111"
	disk.ScopeInvocation = "22222222222222222222222222222222"
	if err := store.save(&disk); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[live.Name] = live
	r.unavailable = true
	r.mu.Unlock()
	r.scopeStopper = func(context.Context, string, string, string) error {
		return errors.New("fixture stop failed")
	}
	if got := r.RefreshHold(live.Name); got != backend.Unavailable {
		t.Fatalf("failed stop did not hold every name: %v", got)
	}
	r.mu.Lock()
	kept := r.records[live.Name]
	r.mu.Unlock()
	if kept == nil || kept.ScopeNonce != live.ScopeNonce || kept.ScopeInvocation != live.ScopeInvocation {
		t.Fatalf("failed stop lost the known live identity: %+v", kept)
	}
}

func TestBoxRefreshStopsBothKnownScopeIdentitiesBeforePublishing(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("alpha", "bx-000000000045")
	live.Phase = "ready"
	live.StartedAt = time.Now().UTC()
	live.ScopeNonce = "fedcba9876543210fedcba9876543210"
	live.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	disk := *live
	disk.Phase = "error"
	disk.ScopeNonce = "11111111111111111111111111111111"
	disk.ScopeInvocation = "22222222222222222222222222222222"
	if err := store.save(&disk); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[live.Name] = live
	r.unavailable = true
	r.mu.Unlock()
	var stopped []string
	r.scopeStopper = func(_ context.Context, id, nonce, invocation string) error {
		if id != live.ID || invocation == "" {
			t.Fatal("recovery tried to stop an unrecognized scope")
		}
		stopped = append(stopped, nonce)
		return nil
	}
	if got := r.RefreshHold(live.Name); got != backend.Held {
		t.Fatalf("both proven stops did not restore the name hold: %v", got)
	}
	if len(stopped) != 2 || stopped[0] != disk.ScopeNonce || stopped[1] != live.ScopeNonce {
		t.Fatalf("reload did not stop both distinct identities: %v", stopped)
	}
	view, err := r.Get(context.Background(), live.Name)
	if err != nil || view == nil || view.Phase != "error" || r.Holds("another") != backend.NotHeld {
		t.Fatalf("both proven stops did not publish an available error record: view=%+v err=%v", view, err)
	}
}

func TestBoxScopeLaunchConcurrentReaders(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000038")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	starterEntered := make(chan struct{})
	releaseStarter := make(chan struct{})
	launchDone := make(chan error, 1)
	go func() {
		launchDone <- r.beginScopeLaunch(context.Background(), reserved, func(context.Context, string, string) (string, error) {
			close(starterEntered)
			<-releaseStarter
			return "0123456789abcdef0123456789abcdef", nil
		})
	}()
	select {
	case <-starterEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("scope starter was not entered")
	}
	readerStarted := make(chan struct{})
	readerDone := make(chan error, 1)
	go func() {
		for i := 0; i < 100000; i++ {
			if _, err := r.Get(context.Background(), rec.Name); err != nil {
				readerDone <- err
				return
			}
			if i == 0 {
				close(readerStarted)
			}
		}
		readerDone <- nil
	}()
	<-readerStarted
	close(releaseStarter)
	if err := <-launchDone; err != nil {
		t.Fatal(err)
	}
	if err := <-readerDone; err != nil {
		t.Fatal(err)
	}
}

func TestBoxRuntimeStopsRecoveredScopeBeforeDurableDemotion(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000002")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stopped := false
	runtime, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
			if id != rec.ID {
				t.Fatalf("scope stop got id %q, want %q", id, rec.ID)
			}
			if invocation != rec.ScopeInvocation {
				t.Fatalf("scope stop got wrong invocation")
			}
			if nonce != rec.ScopeNonce {
				t.Fatal("scope stop got wrong prelaunch nonce")
			}
			loaded := store.loadAll()
			if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" {
				t.Fatalf("record changed before scope stop: %+v", loaded)
			}
			stopped = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !stopped || runtime.unavailable || runtime.records[rec.Name].Phase != "error" {
		t.Fatalf("scope stop=%t unavailable=%t record=%+v", stopped, runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "error" {
		t.Fatalf("scope stop did not durably demote record: %+v", loaded)
	}
}

func TestBoxRuntimeRetainsNamesWhenRecoveredScopeCannotStop(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000003")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error {
			return errors.New("unverifiable scope")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !runtime.unavailable || runtime.records[rec.Name].Phase != "error" ||
		runtime.Holds(rec.Name) != backend.Unavailable || runtime.Holds("other") != backend.Unavailable {
		t.Fatalf("scope stop failure did not fail closed: unavailable=%t record=%+v", runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" {
		t.Fatalf("failed scope stop altered the durable ready record: %+v", loaded)
	}
}

func TestBoxRuntimeRefreshHoldReconcilesBeforePublishingRepairedReadyRecord(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000004")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	path, err := store.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(path, []byte("{broken")); err != nil {
		t.Fatal(err)
	}
	var runtime *Runtime
	stopped := false
	runtime, err = New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
			if id != rec.ID || nonce != rec.ScopeNonce || invocation != rec.ScopeInvocation {
				t.Fatal("repaired scope identity changed")
			}
			if runtime.records[rec.Name] != nil {
				t.Fatal("ready record published before scope stop")
			}
			stopped = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	if hold := runtime.RefreshHold(rec.Name); hold != backend.Held {
		t.Fatalf("repaired name hold = %v", hold)
	}
	if !stopped || runtime.records[rec.Name] == nil || runtime.records[rec.Name].Phase != "error" {
		t.Fatalf("repaired ready record escaped scope reconciliation: stopped=%t record=%+v", stopped, runtime.records[rec.Name])
	}
}

func TestBoxRuntimeErrorPhaseScopeRemainsUnavailableUntilVerifiedStopped(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000005")
	rec.Phase = "error"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	allowStop := false
	stops := 0
	runtime, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
			if id != rec.ID || nonce != rec.ScopeNonce || invocation != rec.ScopeInvocation {
				t.Fatal("error-phase scope identity changed")
			}
			stops++
			if !allowStop {
				return errors.New("scope still running")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stops != 1 || runtime.Holds("other") != backend.Unavailable ||
		runtime.records[rec.Name].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("live error-phase scope did not hold every name: stops=%d unavailable=%t record=%+v", stops, runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("uncertain stop cleared durable invocation: %+v", loaded)
	}
	allowStop = true
	runtime.mu.Lock()
	runtime.recoveryRetryAt = time.Time{}
	runtime.mu.Unlock()
	if got := runtime.RefreshHold("other"); got != backend.NotHeld || stops != 2 ||
		(runtime.records[rec.Name].ScopeInvocation != "" || runtime.records[rec.Name].ScopeNonce != "") {
		t.Fatalf("verified stop did not clear hold and invocation: hold=%v stops=%d record=%+v", got, stops, runtime.records[rec.Name])
	}
	loaded = store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeInvocation != "" || loaded.records[0].ScopeNonce != "" {
		t.Fatalf("verified stop did not clear durable invocation: %+v", loaded)
	}
}

func TestBoxRuntimeCreatingScopeUsesPrelaunchNonceBeforeInvocationIsSaved(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000006")
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stopped := false
	runtime, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
			if id != rec.ID || nonce != rec.ScopeNonce || invocation != "" {
				t.Fatal("creating scope lost its prelaunch identity")
			}
			stopped = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !stopped || !runtime.unavailable || runtime.records[rec.Name].Phase != "creating" ||
		runtime.records[rec.Name].ScopeNonce != rec.ScopeNonce {
		t.Fatalf("ambiguous creating scope was released: stopped=%t unavailable=%t record=%+v", stopped, runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != rec.ScopeNonce {
		t.Fatalf("ambiguous prelaunch nonce was cleared: %+v", loaded)
	}
}

func TestBoxRuntimeRunStopsScopeBeforeReturning(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000008")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.records[rec.Name] = rec
	runtime.mu.Unlock()
	runtime.secretMu.Lock()
	runtime.secrets[rec.ID] = activeSecretSession{id: rec.ID, name: rec.Name}
	runtime.secretMu.Unlock()
	stopped := false
	runtime.scopeStopper = func(_ context.Context, id, nonce, invocation string) error {
		if id != rec.ID || nonce != rec.ScopeNonce || invocation != rec.ScopeInvocation {
			return errors.New("shutdown lost Box scope identity")
		}
		runtime.secretMu.Lock()
		_, stillActive := runtime.secrets[rec.ID]
		runtime.secretMu.Unlock()
		if stillActive {
			return errors.New("shutdown stopped cgroup before revoking helper capability")
		}
		stopped = true
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !stopped || !runtime.unavailable || runtime.records[rec.Name].Phase != "stopped" ||
		runtime.records[rec.Name].ScopeNonce != "" || runtime.records[rec.Name].ScopeInvocation != "" {
		t.Fatalf("Run returned before scope stop: stopped=%t unavailable=%t record=%+v", stopped, runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("shutdown did not durably clear Box scope: %+v", loaded)
	}
}

func TestBoxRuntimeRunRetainsScopeIdentityWhenStopFails(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000009")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.records[rec.Name] = rec
	runtime.mu.Unlock()
	runtime.scopeStopper = func(context.Context, string, string, string) error {
		return errors.New("cgroup still active")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	cancel()
	if err := <-done; err == nil {
		t.Fatal("Run reported a clean shutdown while Box scope remained live")
	}
	if !runtime.unavailable || runtime.records[rec.Name].Phase != "error" ||
		runtime.records[rec.Name].ScopeNonce != rec.ScopeNonce || runtime.records[rec.Name].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("uncertain shutdown dropped Box scope identity: unavailable=%t record=%+v", runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" ||
		loaded.records[0].ScopeNonce != rec.ScopeNonce || loaded.records[0].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("uncertain shutdown altered durable Box scope identity: %+v", loaded)
	}
}

func TestBoxRuntimeRunRetainsScopeIdentityWhenRecordSaveFails(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-00000000000a")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.records[rec.Name] = rec
	runtime.mu.Unlock()
	stopped := false
	runtime.scopeStopper = func(context.Context, string, string, string) error {
		stopped = true
		return nil
	}
	blocked := filepath.Join(t.TempDir(), "record-parent-is-a-file")
	if err := os.WriteFile(blocked, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime.store.dir = blocked
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	cancel()
	if err := <-done; err == nil {
		t.Fatal("Run reported a durable stop when the record could not be saved")
	}
	if !stopped || !runtime.unavailable || runtime.records[rec.Name].Phase != "error" ||
		runtime.records[rec.Name].ScopeNonce != rec.ScopeNonce || runtime.records[rec.Name].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("failed record save dropped Box scope identity: stopped=%t unavailable=%t record=%+v", stopped, runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" ||
		loaded.records[0].ScopeNonce != rec.ScopeNonce || loaded.records[0].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("failed record save altered durable Box scope identity: %+v", loaded)
	}
}

func TestBoxRuntimeRunHoldsNamesWhileScopeStopIsPending(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-00000000000b")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.records[rec.Name] = rec
	runtime.mu.Unlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	runtime.scopeStopper = func(context.Context, string, string, string) error {
		close(entered)
		<-release
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	cancel()
	select {
	case <-entered:
	case <-done:
		close(release)
		t.Fatal("Run returned before entering scope stop")
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Run did not enter scope stop")
	}
	got := runtime.Holds("another-name")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got != backend.Unavailable {
		t.Fatalf("new names were routable while Box scope stop was pending: %v", got)
	}
}

func TestBoxRuntimeRecoveryRetainsScopeIdentityWhenRecordSaveFails(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-00000000000c")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stopped := false
	runtime, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error {
			stopped = true
			if err := os.Rename(store.dir, store.dir+".saved"); err != nil {
				return err
			}
			return os.WriteFile(store.dir, []byte("block"), 0o600)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := runtime.records[rec.Name]
	if !stopped || !runtime.unavailable || got == nil || got.Phase != "error" ||
		got.ScopeNonce != rec.ScopeNonce || got.ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("failed recovery save dropped Box scope identity: stopped=%t unavailable=%t record=%+v", stopped, runtime.unavailable, got)
	}
	saved := store
	saved.dir += ".saved"
	loaded := saved.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" ||
		loaded.records[0].ScopeNonce != rec.ScopeNonce || loaded.records[0].ScopeInvocation != rec.ScopeInvocation {
		t.Fatalf("failed recovery save altered original record: %+v", loaded)
	}
}

func TestBoxRuntimeRunRefusesCleanShutdownForUnidentifiedScopes(t *testing.T) {
	for _, damage := range []string{"malformed-record", "unavailable-directory"} {
		t.Run(damage, func(t *testing.T) {
			store := testRecordStore(t)
			switch damage {
			case "malformed-record":
				rec := testRecord("alpha", "bx-00000000000d")
				if err := store.save(rec); err != nil {
					t.Fatal(err)
				}
				path, err := store.path(rec.Name)
				if err != nil {
					t.Fatal(err)
				}
				if err := safefile.WritePrivate(path, []byte("{malformed}")); err != nil {
					t.Fatal(err)
				}
			case "unavailable-directory":
				if err := os.Mkdir(store.dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			runtime, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := runtime.Run(ctx); err == nil {
				t.Fatal("Run reported clean shutdown with an unidentifiable Box scope")
			}
			if got := runtime.Holds("another-name"); got != backend.Unavailable {
				t.Fatalf("damaged Box records allowed another backend to take a name after shutdown: %v", got)
			}
		})
	}
}

type boxScopeLaunchIntent interface {
	beginScopeLaunch(context.Context, *record, func(context.Context, string, string) (string, error)) error
}

func TestBoxRuntimeLaunchSavesNonceBeforeStarter(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	launcher, ok := any(runtime).(boxScopeLaunchIntent)
	if !ok {
		t.Fatal("Box runtime has no prelaunch nonce persistence path")
	}
	rec := testRecord("alpha", "bx-00000000000e")
	// Create may already hold a preparing record before Start enters the
	// launch transaction; the same record must be accepted once.
	runtime.records[rec.Name] = rec
	started := false
	invocation := "0123456789abcdef0123456789abcdef"
	start := func(_ context.Context, id, nonce string) (string, error) {
		started = true
		if id != rec.ID || !validScopeInvocation(nonce) {
			return "", errors.New("starter received an invalid Box scope identity")
		}
		loaded := store.loadAll()
		if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "creating" ||
			loaded.records[0].ScopeNonce != nonce || loaded.records[0].ScopeInvocation != "" {
			return "", errors.New("starter ran before nonce intent was durably saved")
		}
		return invocation, nil
	}
	if err := launcher.beginScopeLaunch(context.Background(), rec, start); err != nil {
		t.Fatal(err)
	}
	loaded := store.loadAll()
	if !started || loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" ||
		loaded.records[0].ScopeNonce == "" || loaded.records[0].ScopeInvocation != invocation {
		t.Fatalf("Box scope launch was not durably bound before ready: started=%t load=%+v", started, loaded)
	}
}

func TestBoxRuntimeLaunchSaveFailureNeverStartsScope(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	launcher, ok := any(runtime).(boxScopeLaunchIntent)
	if !ok {
		t.Fatal("Box runtime has no prelaunch nonce persistence path")
	}
	blocked := filepath.Join(t.TempDir(), "record-parent-is-a-file")
	if err := os.WriteFile(blocked, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime.store.dir = blocked
	started := false
	rec := testRecord("alpha", "bx-00000000000f")
	// The public Create path reserves the name before the launch step. Keep
	// the record in memory here while forcing its persistence to fail.
	runtime.records[rec.Name] = rec
	err = launcher.beginScopeLaunch(context.Background(), rec,
		func(context.Context, string, string) (string, error) {
			started = true
			return "0123456789abcdef0123456789abcdef", nil
		})
	if err == nil || started {
		t.Fatalf("Box starter ran without a durable nonce intent: started=%t err=%v", started, err)
	}
}

func TestBoxRuntimeLaunchInvalidInvocationStopsNonceBoundScope(t *testing.T) {
	store := testRecordStore(t)
	stopped := false
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
		if id != "bx-000000000010" || !validScopeInvocation(nonce) || invocation != "" {
			t.Fatal("scope stop did not use the saved prelaunch identity")
		}
		stopped = true
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000010")
	reserved, err := runtime.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = reserved
	err = runtime.beginScopeLaunch(context.Background(), rec, func(_ context.Context, id, nonce string) (string, error) {
		loaded := store.loadAll()
		if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != nonce || id != rec.ID {
			t.Fatal("starter ran without its saved nonce")
		}
		return "invalid-invocation", nil
	})
	loaded := store.loadAll()
	if err == nil || !stopped || !runtime.unavailable || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "uncertain" || loaded.records[0].ScopeNonce == "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("ambiguous launch lost its nonce before delayed scope creation was excluded: stop=%t err=%v load=%+v", stopped, err, loaded)
	}
	if got := runtime.RefreshHold("another-name"); got != backend.Unavailable {
		t.Fatalf("ambiguous launch reopened admission after refresh: %v", got)
	}
	recovered, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		return nil // An absent unit still cannot exclude delayed creation.
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := recovered.RefreshHold("another-name"); got != backend.Unavailable {
		t.Fatalf("restart reopened an ambiguous Box launch: %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := recovered.Run(ctx); err == nil {
		t.Fatal("shutdown reported an ambiguous Box launch as clean")
	}
	loaded = store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "uncertain" ||
		loaded.records[0].ScopeNonce == "" {
		t.Fatalf("restart/shutdown lost the ambiguous launch identity: %+v", loaded)
	}
}

func TestBoxRuntimeLaunchNeverStartedClearsNonceWithoutQuarantine(t *testing.T) {
	store := testRecordStore(t)
	stops := 0
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		stops++
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000096")
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	err = r.beginScopeLaunch(t.Context(), reserved, func(context.Context, string, string) (string, error) {
		return "", errBoxScopeNeverStarted
	})
	if !errors.Is(err, errBoxScopeNeverStarted) || r.unavailable || r.uncertainLaunch || stops != 0 {
		t.Fatalf("prestart failure quarantined a never-launched scope: err=%v unavailable=%t uncertain=%t stops=%d",
			err, r.unavailable, r.uncertainLaunch, stops)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("never-launched scope kept a durable identity: %+v", loaded)
	}
	if err := r.discardUnstarted(rec.Name); err != nil || r.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("never-launched create could not be discarded: err=%v hold=%v", err, r.Holds(rec.Name))
	}
}

func TestBoxRuntimeLaunchStopFailureKeepsNonceAndAllNamesUnavailable(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		return errors.New("scope remains")
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000011")
	reserved, err := runtime.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = reserved
	err = runtime.beginScopeLaunch(context.Background(), rec, func(context.Context, string, string) (string, error) {
		return "", errors.New("starter failed after scope entry")
	})
	loaded := store.loadAll()
	if err == nil || !runtime.unavailable || runtime.Holds("another-name") != backend.Unavailable ||
		loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce == "" ||
		runtime.records[rec.Name].ScopeNonce != loaded.records[0].ScopeNonce {
		t.Fatalf("uncertain scope stop lost its recovery identity: err=%v load=%+v", err, loaded)
	}
}

func TestBoxRuntimeLaunchClosingAfterScopeEntryStopsBeforeReady(t *testing.T) {
	store := testRecordStore(t)
	stopped := false
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, _, nonce, invocation string) error {
		if !validScopeInvocation(nonce) || !validScopeInvocation(invocation) {
			t.Fatal("closing stop lost its scope identity")
		}
		stopped = true
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000012")
	reserved, err := runtime.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = reserved
	err = runtime.beginScopeLaunch(context.Background(), rec, func(context.Context, string, string) (string, error) {
		runtime.mu.Lock()
		runtime.closing = true
		runtime.mu.Unlock()
		return "0123456789abcdef0123456789abcdef", nil
	})
	loaded := store.loadAll()
	if err == nil || !stopped || loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase == "ready" ||
		runtime.Holds("another-name") != backend.Unavailable {
		t.Fatalf("closing Box launch was published ready: stop=%t err=%v load=%+v", stopped, err, loaded)
	}
}

func TestBoxRuntimeLaunchIngressLossAfterScopeEntryStopsBeforeReady(t *testing.T) {
	store := testRecordStore(t)
	stopped := false
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, _, nonce, invocation string) error {
		if !validScopeInvocation(nonce) || !validScopeInvocation(invocation) {
			t.Fatal("ingress-loss stop lost its scope identity")
		}
		stopped = true
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000096")
	reserved, err := runtime.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	err = runtime.beginScopeLaunch(context.Background(), reserved, func(context.Context, string, string) (string, error) {
		runtime.mu.Lock()
		runtime.ingressLost = true
		runtime.mu.Unlock()
		return "0123456789abcdef0123456789abcdef", nil
	})
	loaded := store.loadAll()
	if err == nil || !stopped || loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase == "ready" ||
		runtime.Holds("another-name") != backend.NotHeld {
		t.Fatalf("ingress-loss launch was published ready: stop=%t err=%v load=%+v", stopped, err, loaded)
	}
}

func TestBoxIngressLossLatchRefusesRecoveredListenerReservations(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.ingressLost = true
	runtime.mu.Unlock()
	if runtime.ingressLive() {
		t.Fatal("recovered listener reopened a latched Box ingress")
	}
	if _, err := runtime.reserveCreatingRecord(testRecord("new", "bx-000000000097")); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("latched Box accepted a create reservation: %v", err)
	}
	if err := runtime.beginActiveCreate(testRecord("other", "bx-000000000098")); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("latched Box accepted an active create: %v", err)
	}
	prior := testRecord("stopped", "bx-000000000099")
	prior.Phase = "stopped"
	runtime.mu.Lock()
	runtime.records[prior.Name] = prior
	runtime.mu.Unlock()
	if _, err := runtime.reserveRestartRecord(prior, sandboxapi.NoRepoPolicy); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("latched Box accepted a restart reservation: %v", err)
	}
}

type blockingNonceReader struct {
	entered chan struct{}
	release chan struct{}
}

func (r *blockingNonceReader) Read(p []byte) (int, error) {
	close(r.entered)
	<-r.release
	for i := range p {
		p[i] = byte(i + 1)
	}
	return len(p), nil
}

func TestBoxScopeLaunchKeepsReservedNameWhileNonceReadBlocks(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	reader := &blockingNonceReader{entered: make(chan struct{}), release: make(chan struct{})}
	runtime.randomSource = reader
	defer func() {
		select {
		case <-reader.release:
		default:
			close(reader.release)
		}
	}()
	done := make(chan error, 1)
	rec := testRecord("alpha", "bx-000000000014")
	reserved, err := runtime.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = reserved
	go func() {
		done <- runtime.beginScopeLaunch(context.Background(), rec,
			func(context.Context, string, string) (string, error) {
				return "0123456789abcdef0123456789abcdef", nil
			})
	}()
	select {
	case <-reader.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("launch did not reach nonce generation")
	}
	if got := runtime.Holds("alpha"); got != backend.Held {
		t.Fatalf("in-flight Box create did not hold its name: %v", got)
	}
	if err := runtime.beginActiveCreate(testRecord("alpha", "bx-000000000015")); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("a second create reused the reserved Box name during nonce generation: %v", err)
	}
	close(reader.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
