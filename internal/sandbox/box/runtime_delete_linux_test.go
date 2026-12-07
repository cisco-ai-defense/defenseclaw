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

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxDeleteRemovesOnlyStoppedOwnedRecord(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000031")
	rec.Phase = "stopped"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	ownedLayout := filepath.Join(r.boxRoot, rec.ID, "private")
	otherLayout := filepath.Join(r.boxRoot, "bx-000000000099", "private")
	for _, dir := range []string{ownedLayout, otherLayout} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ownedLayout, "record.txt"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	deletable, ok := any(r).(interface {
		Delete(context.Context, string, sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error)
	})
	if !ok {
		t.Fatal("Box runtime does not expose the shared delete operation")
	}
	if _, err := deletable.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{KeepSnapshot: true}); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) || r.Holds(rec.Name) != backend.Held {
		t.Fatalf("unsupported retained snapshot changed Box state: %v", err)
	}
	response, err := deletable.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{})
	if err != nil || response == nil || !response.Deleted || response.Name != rec.Name {
		t.Fatalf("stopped Box deletion failed: response=%+v err=%v", response, err)
	}
	if r.Holds(rec.Name) != backend.NotHeld {
		t.Fatal("deleted Box name remains held")
	}
	if _, err := os.Lstat(filepath.Join(store.dir, rec.Name+".json")); !os.IsNotExist(err) {
		t.Fatalf("deleted Box record remained on disk: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(ownedLayout)); !os.IsNotExist(err) {
		t.Fatalf("deleted Box layout remained on disk: %v", err)
	}
	if _, err := os.Lstat(otherLayout); err != nil {
		t.Fatalf("another Box layout was removed: %v", err)
	}
	reloaded, err := New(Options{DataDir: store.dataDir})
	if err != nil || reloaded.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("deleted Box name revived after reload: %v", err)
	}
}

func TestBoxDeleteReleasesProvenStoppedRecoveryRecord(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000033")
	rec.Phase = "error"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); err != nil ||
		got == nil || !got.Deleted || r.Holds(rec.Name) != backend.NotHeld {
		t.Fatalf("proven-stopped recovery record stayed held: response=%+v err=%v", got, err)
	}
}

func TestBoxDeleteStopsOwnedReadyScopeBeforeRemovingState(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "removed", true: "retained"}[fail], func(t *testing.T) {
			store := testRecordStore(t)
			rec := testRecord("alpha", "bx-000000000034")
			rec.Phase = "ready"
			rec.StartedAt = time.Now().UTC()
			rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
			rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
			stops := 0
			r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
				stops++
				if id != rec.ID || nonce != rec.ScopeNonce || invocation != rec.ScopeInvocation {
					t.Fatal("Delete stopped a foreign scope")
				}
				if fail {
					return errors.New("fixture stop refusal")
				}
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.save(rec); err != nil {
				t.Fatal(err)
			}
			r.mu.Lock()
			r.records[rec.Name] = rec
			r.mu.Unlock()
			layout := filepath.Join(r.boxRoot, rec.ID)
			if err := os.MkdirAll(layout, 0o700); err != nil {
				t.Fatal(err)
			}
			got, err := r.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{})
			if stops != 1 {
				t.Fatalf("owned scope stop calls = %d, want 1", stops)
			}
			if fail {
				if err == nil || got != nil || r.Holds(rec.Name) == backend.NotHeld {
					t.Fatalf("failed stop released state: response=%+v err=%v", got, err)
				}
				if _, err := os.Lstat(layout); err != nil {
					t.Fatalf("failed stop removed layout: %v", err)
				}
				loaded := store.loadAll()
				if loaded.unavailable || len(loaded.records) != 1 ||
					loaded.records[0].ScopeNonce != rec.ScopeNonce ||
					loaded.records[0].ScopeInvocation != rec.ScopeInvocation {
					t.Fatal("failed scope stop lost its durable identity")
				}
			} else if err != nil || got == nil || !got.Deleted || r.Holds(rec.Name) != backend.NotHeld {
				t.Fatalf("verified stop did not delete: response=%+v err=%v", got, err)
			} else {
				if _, err := os.Lstat(layout); !os.IsNotExist(err) {
					t.Fatalf("deleted layout remained: %v", err)
				}
				loaded := store.loadAll()
				if loaded.unavailable || len(loaded.records) != 0 {
					t.Fatal("deleted Box record remained durable")
				}
			}
		})
	}
}

func TestBoxDeleteRefusesWhileCreateStillPublishes(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000035")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	stops := 0
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		stops++
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[rec.Name] = rec
	r.activeCreates[rec.Name] = rec.ID
	r.mu.Unlock()
	if _, err := r.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || stops != 0 ||
		r.Holds(rec.Name) != backend.Held {
		t.Fatalf("Delete changed an in-flight create: stop_calls=%d err=%v", stops, err)
	}
}

func TestBoxDeleteRetainsUnprovenScopeIdentity(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000032")
	rec.Phase = "uncertain"
	rec.ScopeNonce = "00000000000000000000000000000001"
	stops := 0
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
		stops++
		if id != rec.ID || nonce != rec.ScopeNonce || invocation != "" {
			t.Fatal("Delete tried to stop a different scope")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[rec.Name] = rec
	r.unavailable = true
	r.mu.Unlock()
	if _, err := r.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); err == nil ||
		stops != 0 || r.Holds(rec.Name) != backend.Unavailable {
		t.Fatalf("unproven Box scope identity was released: %v", err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != rec.ScopeNonce {
		t.Fatal("ambiguous Box scope identity was not durably retained")
	}
}

func TestBoxDeleteRecoveredUncertainScopeRefusesBeforeAnotherStop(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000036")
	rec.Phase = "uncertain"
	rec.ScopeNonce = "00000000000000000000000000000001"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	stops := 0
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
		stops++
		if id != rec.ID || nonce != rec.ScopeNonce || invocation != "" {
			t.Fatal("recovery tried to stop another scope")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if stops != 1 || r.Holds(rec.Name) != backend.Unavailable {
		t.Fatal("recovered uncertain scope was not quarantined")
	}
	if _, err := r.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || stops != 1 {
		t.Fatalf("Delete retried an ambiguous scope: stops=%d err=%v", stops, err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != rec.ScopeNonce {
		t.Fatal("Delete released a recovered ambiguous scope")
	}
}
