// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fsres

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func TestWindowsLocalSymlinkToRemoteShareGatedBeforeOpen(t *testing.T) {
	oldLocal, oldProbe := shareOfThisMachineFn, probeShareFn
	t.Cleanup(func() {
		shareOfThisMachineFn, probeShareFn = oldLocal, oldProbe
		resetShareProbes()
	})
	resetShareProbes()

	var probed atomic.Int32
	shareOfThisMachineFn = func(string) bool { return false }
	probeShareFn = func(string) { probed.Add(1) }

	dir := t.TempDir()
	link := filepath.Join(dir, "remote-link")
	if err := os.Symlink(`\\198.51.100.1\share\secret`, link); err != nil {
		t.Skipf("symlink creation requires privilege or developer mode: %v", err)
	}

	got := NewOS("").Resolve(link, effects.FlavorWindows)
	if got.Link != effects.LinkUnresolved || !got.Unanswered {
		t.Fatalf("Resolve(local symlink to remote UNC) = %+v, want unresolved+unanswered", got)
	}
	if probed.Load() != 0 {
		t.Fatalf("remote share was probed %d times, want 0", probed.Load())
	}
}
