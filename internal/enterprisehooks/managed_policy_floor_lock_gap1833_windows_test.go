//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// GAP-1833: the fourth guardian-pass user of the Claude Code managed policy
// lock, the version floor reconcile (enterprisepolicy
// PublishWindowsClaudeVersionFloor), timed through the real lock: the hold
// from the acquire through the floor body. The other three users are timed in
// TestGAP1833UnchangedPassesHoldTheClaudePolicyLockUnderTheSmokeBar.
const gap1833FloorRealLockBar = 10 * time.Millisecond

// gap1833FloorRealLockSmokeBar is the live smoke bar for one hold of a pass
// that writes the floor, judged by testenv.HoldsUnderBar (GAP-2201): a pass
// whose snapshot goes stale reads everything again under the lock, about
// 230 ms of retries on the absent managed-settings.json, and a scanner on the
// just-written file adds a write retry, so one hold of twenty can be slow on a
// shared box while the median stays near 12 ms.
//
// The bar is for the lock-held work the product controls. A pass that
// writes the floor also makes two flushed atomic writes under the lock (the
// drop-in and its ownership record), and on a shared Windows runner whose
// disk is busy (or whose virus scanner opens each new file) those alone can
// take hundreds of milliseconds while the CPU reads idle, so
// testenv.HostSlowdown does not see them. Each run therefore takes off every
// hold the median cost of the same two writes, measured on the same volume
// between its passes (gap1833FloorWriteCost): the 200 ms bar then still
// catches a pass that reads again under the lock, retries, or does any other
// work there, while a slow disk no longer fails every pass.
const gap1833FloorRealLockSmokeBar = 200 * time.Millisecond

// gap1833FloorWriteCost times the two flushed atomic writes a pass that
// writes the floor makes under the lock, in dir, outside any lock: a file of
// data written, flushed and closed beside its target, then renamed into
// place, twice. Each target is new, so no scanner holding the last one can
// fail the rename.
func gap1833FloorWriteCost(t *testing.T, dir string, sample int, data []byte) time.Duration {
	t.Helper()
	start := time.Now()
	for _, name := range []string{"floor", "record"} {
		target := filepath.Join(dir, fmt.Sprintf("%s-%d.json", name, sample))
		tmp := target + ".tmp"
		file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(data); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		var renameErr error
		for attempt := 0; attempt < 5; attempt++ {
			if renameErr = os.Rename(tmp, target); renameErr == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if renameErr != nil {
			t.Fatal(renameErr)
		}
	}
	return time.Since(start)
}

func TestGAP1833VersionFloorPassHoldsTheRealClaudePolicyLockUnderTheBar(t *testing.T) {
	programFiles, holds := enterprisehooks.GAP1833RealLockFixtureForTest(t)
	root := t.TempDir()
	opts := enterprisepolicy.Options{
		GOOS:                "windows",
		HookBinary:          `C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-hook.exe`,
		WindowsProgramFiles: programFiles,
		WindowsProgramData:  filepath.Join(root, "ProgramData"),
		StateDir:            filepath.Join(root, "state", "machine-policy"),
		// The test tree sits in the test account's profile, which the
		// machine policy trust rules refuse; the real lock still runs its own
		// trust checks on its lock file.
		SkipTrustChecks: true,
	}
	connectors := []string{"claudecode"}
	if state, err := enterprisepolicy.PublishWindowsClaudeVersionFloor(opts, connectors); err != nil || !state.Changed {
		t.Fatalf("first pass must write the floor: changed=%v %v", state.Changed, err)
	}
	floor, err := enterprisepolicy.ClaudeVersionFloorPath(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(floor); err != nil {
		t.Fatalf("floor drop-in: %v", err)
	}
	holds()
	const passes = 20
	run := func(name string, before func(), wantChanged bool) []time.Duration {
		t.Helper()
		for i := 0; i < passes; i++ {
			if before != nil {
				before()
			}
			state, err := enterprisepolicy.PublishWindowsClaudeVersionFloor(opts, connectors)
			if err != nil {
				t.Fatal(err)
			}
			if state.Changed != wantChanged {
				t.Fatalf("%s pass %d changed=%v, want %v", name, i, state.Changed, wantChanged)
			}
		}
		got := holds()
		// A pass that takes no lock proves nothing; one whose sources
		// changed after its unlocked read takes it again.
		if len(got) < passes {
			t.Fatalf("%s took the real Claude policy lock %d times in %d passes, want at least one each", name, len(got), passes)
		}
		t.Logf("GAP1833 %-32s real lock-held p50 %8s max %8s (n=%d)", name, got[len(got)/2], got[len(got)-1], len(got))
		return got
	}
	unchanged := run("version floor unchanged", nil, false)
	if worst := unchanged[len(unchanged)-1]; worst >= gap1833FloorRealLockBar {
		t.Errorf("the version floor reconcile held the real Claude managed policy lock %s on an unchanged pass, at or above the %s bar", worst, gap1833FloorRealLockBar)
	}
	floorData, err := os.ReadFile(floor)
	if err != nil {
		t.Fatal(err)
	}
	costDir := filepath.Join(root, "write-cost")
	if err := os.MkdirAll(costDir, 0o700); err != nil {
		t.Fatal(err)
	}
	samples := 0
	written, ok, report := testenv.HoldsUnderBar(gap1833FloorRealLockSmokeBar, func() []time.Duration {
		var costs []time.Duration
		holds := run("version floor written", func() {
			if err := os.Remove(floor); err != nil {
				t.Fatal(err)
			}
			samples++
			costs = append(costs, gap1833FloorWriteCost(t, costDir, samples, floorData))
		}, true)
		sort.Slice(costs, func(i, j int) bool { return costs[i] < costs[j] })
		cost := costs[len(costs)/2]
		t.Logf("GAP1833 %-32s two flushed writes outside the lock p50 %8s max %8s (n=%d), taken off each hold", "floor write cost", cost, costs[len(costs)-1], len(costs))
		for i := range holds {
			holds[i] = max(0, holds[i]-cost)
		}
		return holds
	})
	t.Logf("GAP1833 version floor written less the host's write cost, against the %s smoke bar:\n%s", gap1833FloorRealLockSmokeBar, report)
	if !ok {
		t.Errorf("the version floor reconcile held the real Claude managed policy lock %s at worst writing the floor, beyond the cost of its two writes on this host, over the %s smoke bar:\n%s", written[len(written)-1], gap1833FloorRealLockSmokeBar, report)
	}
}
