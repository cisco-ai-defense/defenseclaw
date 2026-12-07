// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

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
