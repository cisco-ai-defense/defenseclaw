// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestRawDotDotOperandForFactKeepsGitBashDriveWalk(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native drive mount semantics")
	}
	cwd := t.TempDir()
	volume := filepath.VolumeName(cwd)
	if len(volume) != 2 || volume[1] != ':' {
		t.Fatal("test directory has no drive volume")
	}
	mount := "/" + strings.ToLower(volume[:1]) + "/tmp/link/../startup"
	posix := actionfacts.PathFact{Value: mount, Flavor: actionfacts.PathFlavorPOSIX}
	raw, ok := RawDotDotOperandForFact(posix, cwd)
	if !ok || raw != volume+"/tmp/link/../startup" {
		t.Fatal("Git Bash mount was not mapped with its dot-dot step intact")
	}
	windows := actionfacts.PathFact{Value: mount, Flavor: actionfacts.PathFlavorWindows}
	other, ok := RawDotDotOperandForFact(windows, cwd)
	if !ok || other == raw {
		t.Fatal("non-POSIX path was treated as a Git Bash mount")
	}
}
