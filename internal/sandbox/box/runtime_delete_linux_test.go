//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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

func TestBoxDeleteRetainsUnprovenScopeIdentity(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000032")
	rec.Phase = "stopped"
	rec.ScopeNonce = "00000000000000000000000000000001"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	deletable, ok := any(r).(interface {
		Delete(context.Context, string, sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error)
	})
	if !ok {
		t.Fatal("Box runtime does not expose the shared delete operation")
	}
	if _, err := deletable.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); err == nil ||
		r.Holds(rec.Name) == backend.NotHeld {
		t.Fatalf("unproven Box scope identity was released: %v", err)
	}
}
