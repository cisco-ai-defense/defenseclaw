// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoxNoSandboxStateCountsDefaultAndCustomRoots(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "sandbox"), 0o700); err != nil {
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
	if err := os.WriteFile(filepath.Join(s.dir, "alpha.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if NoSandboxState(dataDir, "") || NoSandboxState(dataDir, custom) {
		t.Fatal("Box name index was ignored")
	}
}
