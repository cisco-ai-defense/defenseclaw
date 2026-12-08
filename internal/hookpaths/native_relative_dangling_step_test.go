// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestNativeRelativeDanglingLinkStepUpKeepsPhysicalParent(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native relative symlink semantics")
	}
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(project, "pivot")
	testenv.Symlink(t, filepath.Join("..", ".ssh", "missing"), link)
	raw := link + string(filepath.Separator) + ".." + string(filepath.Separator) + "authorized_keys"
	physical, _, ok := ResolveWriteTargetPastDanglingStepUp(raw)
	if !ok || filepath.Clean(physical) != filepath.Join(home, ".ssh", "authorized_keys") {
		t.Fatal("leading relative parent in link target lost the physical write target")
	}
}
