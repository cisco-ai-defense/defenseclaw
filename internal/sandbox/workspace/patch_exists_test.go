// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package workspace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestExistingPatchFileCanBeRetriedWithTheNextName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "copy.patch")
	if err := os.WriteFile(path, []byte("previous export"), 0600); err != nil {
		t.Fatal(err)
	}
	exists, err := checkPatchPath(path, false)
	if !exists || !errors.Is(err, fs.ErrExist) {
		t.Fatalf("existing patch: exists=%v err=%v; free-name writer must be able to retry", exists, err)
	}
}
