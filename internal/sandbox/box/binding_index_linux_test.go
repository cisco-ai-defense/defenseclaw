//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func TestBoxBindingIndexKeepsAnUnrecordedMintOwned(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	const id = "bx-000000000101"
	rec := testRecord("orphan-mint", id)
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	layout, err := r.prepareLayout(id)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte(`{"version":1,"sandbox_id":"box:` + id + `","name":"orphan-mint"}` + "\n")
	if err := safefile.WritePrivate(filepath.Join(layout.Private, "binding"), marker); err != nil {
		t.Fatal(err)
	}
	path, err := store.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	binding := sandboxauth.Binding{ID: "sb_0123456789abcdef0123456789abcdef", SandboxID: "box:" + id, SandboxName: rec.Name}
	if got := restarted.BindingHold(binding); got != backend.Held {
		t.Fatalf("crash-window Box binding hold = %v, want held", got)
	}
	if got := restarted.Holds(rec.Name); got != backend.Held {
		t.Fatalf("crash-window Box name hold = %v, want held", got)
	}
	if got := restarted.BindingHold(sandboxauth.Binding{ID: "foreign", SandboxID: "openshell-id", SandboxName: rec.Name}); got != backend.NotHeld {
		t.Fatalf("foreign binding hold = %v, want not held", got)
	}
}

func TestBoxBindingIndexRejectsMalformedMarker(t *testing.T) {
	for _, marker := range []string{
		`{"version":1,"sandbox_id":"box:bx-000000000101","name":"orphan-mint","name":"other"}`,
		`{"version":1,"sandbox_id":"box:bx-000000000102","name":"orphan-mint"}`,
	} {
		t.Run(marker, func(t *testing.T) {
			store := testRecordStore(t)
			r, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			rec := testRecord("orphan-mint", "bx-000000000101")
			if _, err := r.reserveCreatingRecord(rec); err != nil {
				t.Fatal(err)
			}
			layout, err := r.prepareLayout(rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := safefile.WritePrivate(filepath.Join(layout.Private, "binding"), []byte(marker)); err != nil {
				t.Fatal(err)
			}
			restarted, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			if got := restarted.Holds("unrelated"); got != backend.Unavailable {
				t.Fatalf("malformed index hold = %v, want unavailable", got)
			}
		})
	}
}

func TestBoxBindingIndexPublicationNeedsMatchingRecord(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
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
	if err := r.publishBindingIndex("other", rec.ID); err == nil {
		t.Fatal("published a marker for a different name")
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err == nil {
		t.Fatal("replaced a published marker")
	}
	if got := r.BindingHold(sandboxauth.Binding{ID: "minted", SandboxID: "box:" + rec.ID, SandboxName: rec.Name}); got != backend.Held {
		t.Fatalf("published marker hold = %v, want held", got)
	}
}

func TestBoxBindingIndexHoldsNameAgainstSecondCreate(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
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
	path, err := store.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	second := testRecord(rec.Name, "bx-000000000102")
	if _, err := restarted.reserveCreatingRecord(second); err == nil {
		t.Fatal("second Box create reused an index-held name")
	}
}

func TestBoxDeleteReportsAnIndexedOrphanInsteadOfNotFound(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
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
	path, err := store.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Delete(context.Background(), rec.Name, sandboxapi.DeleteRequest{}); sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("indexed orphan was reported as missing: %v", err)
	}
}

func TestBoxBindingIndexRefusesUnsafeMarkerObjects(t *testing.T) {
	for _, kind := range []string{"symlink", "broad-mode", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			store := testRecordStore(t)
			r, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			rec := testRecord("alpha", "bx-000000000101")
			if _, err := r.reserveCreatingRecord(rec); err != nil {
				t.Fatal(err)
			}
			layout, err := r.prepareLayout(rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(layout.Private, "binding")
			if err := safefile.WritePrivate(path, []byte(`{"version":1,"sandbox_id":"box:bx-000000000101","name":"alpha"}`)); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("other", path); err != nil {
					t.Fatal(err)
				}
			case "broad-mode":
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := safefile.WritePrivate(path, []byte(strings.Repeat("x", 1025))); err != nil {
					t.Fatal(err)
				}
			}
			restarted, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			if got := restarted.Holds("unrelated"); got != backend.Unavailable {
				t.Fatalf("unsafe marker %s reopened Box admission: %v", kind, got)
			}
		})
	}
}

func TestBoxBindingIndexRefusesRecordIdentityMismatch(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000101")
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	layout, err := r.prepareLayout(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(filepath.Join(layout.Private, "binding"),
		[]byte(`{"version":1,"sandbox_id":"box:bx-000000000101","name":"other"}`)); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.Holds("unrelated"); got != backend.Unavailable {
		t.Fatalf("record/index mismatch reopened Box admission: %v", got)
	}
}

func TestBoxBindingIndexRefusesNonDirectoryIDAndDuplicateName(t *testing.T) {
	t.Run("id-file", func(t *testing.T) {
		store := testRecordStore(t)
		r, err := New(Options{DataDir: store.dataDir})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(r.boxRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.boxRoot, "bx-000000000101"), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		restarted, err := New(Options{DataDir: store.dataDir})
		if err != nil {
			t.Fatal(err)
		}
		if got := restarted.Holds("unrelated"); got != backend.Unavailable {
			t.Fatalf("file posing as an indexed ID reopened Box: %v", got)
		}
	})
	t.Run("duplicate-name", func(t *testing.T) {
		store := testRecordStore(t)
		r, err := New(Options{DataDir: store.dataDir})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"bx-000000000101", "bx-000000000102"} {
			rec := testRecord("alpha", id)
			if id == "bx-000000000102" {
				rec.Name = "beta"
			}
			if _, err := r.reserveCreatingRecord(rec); err != nil {
				t.Fatal(err)
			}
			layout, err := r.prepareLayout(id)
			if err != nil {
				t.Fatal(err)
			}
			marker := []byte(`{"version":1,"sandbox_id":"box:` + id + `","name":"alpha"}`)
			if err := safefile.WritePrivate(filepath.Join(layout.Private, "binding"), marker); err != nil {
				t.Fatal(err)
			}
		}
		restarted, err := New(Options{DataDir: store.dataDir})
		if err != nil {
			t.Fatal(err)
		}
		if got := restarted.Holds("unrelated"); got != backend.Unavailable {
			t.Fatalf("duplicate indexed name reopened Box: %v", got)
		}
	})
}
