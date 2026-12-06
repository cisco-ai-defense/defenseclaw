// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestBoxDowngradeStateNamesRecordsAndHoldsUnknownRoots(t *testing.T) {
	store := testRecordStore(t)
	if names, unknown := DowngradeState(store.dataDir, ""); len(names) != 0 || unknown {
		t.Fatalf("empty state = %v, %v", names, unknown)
	}
	rec := testRecord("alpha", "bx-000000000001")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(store.dataDir, "sandbox", "box")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, rec.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	if names, unknown := DowngradeState(store.dataDir, ""); !reflect.DeepEqual(names, []string{"alpha"}) || unknown {
		t.Fatalf("recorded state = %v, %v", names, unknown)
	}
	if err := os.Mkdir(filepath.Join(root, "bx-000000000002"), 0o700); err != nil {
		t.Fatal(err)
	}
	if names, unknown := DowngradeState(store.dataDir, ""); !reflect.DeepEqual(names, []string{"alpha"}) || !unknown {
		t.Fatalf("orphaned state = %v, %v", names, unknown)
	}
	if err := os.WriteFile(filepath.Join(store.dir, "broken.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if names, unknown := DowngradeState(store.dataDir, ""); !reflect.DeepEqual(names, []string{"alpha", "broken"}) || !unknown {
		t.Fatalf("malformed state = %v, %v", names, unknown)
	}
}

func TestBoxDowngradeStateChecksDefaultAndCustomRoots(t *testing.T) {
	store := testRecordStore(t)
	custom := filepath.Join(t.TempDir(), "custom-box")
	if names, unknown := DowngradeState(store.dataDir, custom); len(names) != 0 || unknown {
		t.Fatalf("empty custom state = %v, %v", names, unknown)
	}
	defaultRoot := filepath.Join(store.dataDir, "sandbox", "box")
	if err := os.Mkdir(defaultRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectDirectory(defaultRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(defaultRoot, "bx-000000000004"), 0o700); err != nil {
		t.Fatal(err)
	}
	if names, unknown := DowngradeState(store.dataDir, custom); len(names) != 0 || !unknown {
		t.Fatalf("orphan in default root behind custom root = %v, %v", names, unknown)
	}
}

func TestBoxDowngradeStateHoldsUnrecognizedRecordEntry(t *testing.T) {
	store := testRecordStore(t)
	if err := os.Mkdir(store.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectDirectory(store.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.dir, "unfinished"), []byte("pending"), 0o600); err != nil {
		t.Fatal(err)
	}
	if names, unknown := DowngradeState(store.dataDir, ""); len(names) != 0 || !unknown {
		t.Fatalf("unrecognized entry = %v, %v", names, unknown)
	}
}

func TestBoxNoSandboxStateCountsDefaultAndCustomRoots(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectDirectory(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "sandbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectDirectory(filepath.Join(dataDir, "sandbox")); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(t.TempDir(), "custom-box")
	for _, root := range []string{"", custom} {
		t.Run(root, func(t *testing.T) {
			if !NoSandboxState(dataDir, root) {
				t.Fatal("missing Box state was counted as present")
			}
			actual := root
			if actual == "" {
				actual = filepath.Join(dataDir, "sandbox", "box")
			}
			if err := os.Mkdir(actual, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := safefile.ProtectDirectory(actual); err != nil {
				t.Fatal(err)
			}
			if !NoSandboxState(dataDir, root) {
				t.Fatal("empty Box root was counted as state")
			}
			idDir := filepath.Join(actual, "bx-000000000001")
			if err := os.Mkdir(idDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if NoSandboxState(dataDir, root) {
				t.Fatal("incomplete Box sandbox was ignored")
			}
			if err := os.Remove(idDir); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(actual); err != nil {
				t.Fatal(err)
			}
		})
	}
	s := newRecordStore(dataDir)
	if err := os.Mkdir(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectDirectory(s.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "alpha.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if NoSandboxState(dataDir, "") || NoSandboxState(dataDir, custom) {
		t.Fatal("Box name index was ignored")
	}
}

func TestBoxNoSandboxStateRequiresCleanAbsoluteRoots(t *testing.T) {
	dataDir := t.TempDir()
	if !NoSandboxState(dataDir, "") {
		t.Fatal("clean absolute path with no Box state was refused")
	}
	for _, tc := range []struct {
		name, dataDir, boxRoot string
	}{
		{"relative-data", "relative-data", ""},
		{"unclean-data", dataDir + string(filepath.Separator) + "child" + string(filepath.Separator) + "..", ""},
		{"relative-custom-root", dataDir, "relative-box"},
		{"unclean-custom-root", dataDir, dataDir + string(filepath.Separator) + "child" + string(filepath.Separator) + ".."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if NoSandboxState(tc.dataDir, tc.boxRoot) {
				t.Fatal("unsafe Box state path certified absence")
			}
		})
	}
}
