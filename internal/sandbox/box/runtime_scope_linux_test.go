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
	if !stopped || runtime.unavailable || runtime.records[rec.Name].Phase != "error" ||
		runtime.records[rec.Name].ScopeNonce != "" {
		t.Fatalf("creating scope was not reconciled: stopped=%t unavailable=%t record=%+v", stopped, runtime.unavailable, runtime.records[rec.Name])
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != "" {
		t.Fatalf("prelaunch nonce was not durably cleared after stop: %+v", loaded)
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
