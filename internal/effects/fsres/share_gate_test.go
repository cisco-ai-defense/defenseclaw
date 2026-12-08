// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package fsres

import (
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func resetShareProbes() {
	shareProbes.mu.Lock()
	shareProbes.probes = nil
	shareProbes.mu.Unlock()
}

func TestWindowsShareRootAndLocalMachineDetection(t *testing.T) {
	cases := []struct {
		path       string
		wantRoot   string
		wantServer string
		local      bool
	}{
		{`\\evil.example\share\file.txt`, `\\evil.example\share`, `evil.example`, false},
		{`//evil.example/share/file.txt`, `//evil.example/share`, `evil.example`, false},
		{`\\evil.example@SSL\DavWWWRoot\x`, `\\evil.example@SSL\DavWWWRoot`, `evil.example@SSL`, false},
		{`\\?\UNC\evil.example\share\x`, `\\?\UNC\evil.example\share`, `evil.example`, false},
		{`\\.\UNC\evil.example\share\x`, `\\.\UNC\evil.example\share`, `evil.example`, false},
		{`\??\UNC\evil.example\share\x`, `\??\UNC\evil.example\share`, `evil.example`, false},
		{`\\?\Global\UNC\evil.example\share\x`, `\\?\Global\UNC\evil.example\share`, `evil.example`, false},
		{`\\?\GLOBALROOT\Device\Mup\evil.example\share\x`, `\\?\GLOBALROOT\Device\Mup\evil.example\share`, `evil.example`, false},
		{`\\?\GLOBALROOT\Device\LanmanRedirector\;Z:0000000000012345\evil.example\share\x`, `\\?\GLOBALROOT\Device\LanmanRedirector\;Z:0000000000012345\evil.example\share`, `evil.example`, false},
		{`\\localhost\c$\Users\alice`, `\\localhost\c$`, `localhost`, true},
		{`\\127.0.0.1\share\x`, `\\127.0.0.1\share`, `127.0.0.1`, true},
		{`\\--1.ipv6-literal.net\share\x`, `\\--1.ipv6-literal.net\share`, `--1.ipv6-literal.net`, true},
		{`C:\Users\alice\.ssh\authorized_keys`, ``, ``, false},
		{`\\?\C:\Users\alice`, ``, ``, false},
		{`\\.\pipe\defenseclaw`, ``, ``, false},
	}
	for _, tc := range cases {
		root, server := windowsShareRoot(tc.path)
		if root != tc.wantRoot || server != tc.wantServer {
			t.Errorf("windowsShareRoot(%q) = (%q, %q), want (%q, %q)", tc.path, root, server, tc.wantRoot, tc.wantServer)
			continue
		}
		if root != "" {
			if got := shareOfThisMachine(root); got != tc.local {
				t.Errorf("shareOfThisMachine(%q) = %v, want %v", root, got, tc.local)
			}
		}
	}
}

func TestShareGateRefusesRemoteShareWithoutProbing(t *testing.T) {
	oldRoot, oldLocal, oldProbe := shareRootOf, shareOfThisMachineFn, probeShareFn
	t.Cleanup(func() {
		shareRootOf, shareOfThisMachineFn, probeShareFn = oldRoot, oldLocal, oldProbe
		resetShareProbes()
	})
	resetShareProbes()

	var probed atomic.Int32
	testPath, testFlavor := "/remote/share/file", effects.FlavorPOSIX
	if runtime.GOOS == "windows" {
		testPath, testFlavor = `\\remote.example\share\file`, effects.FlavorWindows
	}
	shareRootOf = func(p string) string {
		if p == testPath {
			return `\\remote.example\share`
		}
		return ""
	}
	shareOfThisMachineFn = func(root string) bool { return false }
	probeShareFn = func(string) { probed.Add(1) }

	if _, err := Lstat(testPath); !errors.Is(err, ErrShareUnanswered) {
		t.Fatalf("Lstat remote share err = %v, want ErrShareUnanswered", err)
	}
	if probed.Load() != 0 {
		t.Fatalf("remote share was probed %d times, want 0", probed.Load())
	}

	got := NewOS("").Resolve(testPath, testFlavor)
	if got.Link != effects.LinkUnresolved || !got.Unanswered {
		t.Fatalf("Resolve remote share = %+v, want unresolved+unanswered", got)
	}
}

func TestShareGateTimesOutHangingLocalShareWithoutBlocking(t *testing.T) {
	oldRoot, oldLocal, oldProbe, oldWait := shareRootOf, shareOfThisMachineFn, probeShareFn, shareAnswerWait
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		shareRootOf, shareOfThisMachineFn, probeShareFn, shareAnswerWait = oldRoot, oldLocal, oldProbe, oldWait
		resetShareProbes()
	})
	resetShareProbes()

	shareAnswerWait = 25 * time.Millisecond
	testPath, testFlavor := "/localshare/file", effects.FlavorPOSIX
	if runtime.GOOS == "windows" {
		testPath, testFlavor = `\\localhost\hanging\file`, effects.FlavorWindows
	}
	shareRootOf = func(p string) string {
		if p == testPath {
			return `\\localhost\hanging`
		}
		return ""
	}
	shareOfThisMachineFn = func(string) bool { return true }
	probeShareFn = func(string) { <-release }

	start := time.Now()
	got := NewOS("").Resolve(testPath, testFlavor)
	elapsed := time.Since(start)
	if got.Link != effects.LinkUnresolved || !got.Unanswered {
		t.Fatalf("Resolve hanging share = %+v, want unresolved+unanswered", got)
	}
	if elapsed > time.Second {
		t.Fatalf("hanging share blocked for %v, want bounded near %v", elapsed, shareAnswerWait)
	}
}
