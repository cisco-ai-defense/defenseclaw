//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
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
