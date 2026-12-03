// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !race

package kit

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestGAP2766KitSearchReadCostIsBounded bounds the actor hook's facts cost
// of a recursive search of a large folder by the hook facts headroom of the
// 1.0.10 actor baseline (0.12 x about 115 ms, substrate-1 GAP-1153): the
// search-read resolve walked grep -r /usr or rg --hidden / to the walk's
// bounds, 20 to 40 ms, in every such call (rel-1-0-10:GAP-2766). Past its
// deadline it sends no search reads, as a 1.0.11 kit.
func TestGAP2766KitSearchReadCostIsBounded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const headroom = 13800 * time.Microsecond
	for _, command := range []string{"grep -r -c M /usr", "rg --hidden -c M /", "grep -r -c M /", "cd / && rg -uu -c M"} {
		payload := gap1153Bash(t, command, "/tmp")
		CollectFacts("claudecode", "PreToolUse", payload, 1<<20)
		least := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			CollectFacts("claudecode", "PreToolUse", payload, 1<<20)
			least = min(least, time.Since(start))
		}
		t.Logf("%s: kit facts %v, headroom %v", command, least, headroom)
		if least > headroom {
			t.Errorf("%s: kit facts cost %v exceeds the hook facts headroom %v", command, least, headroom)
		}
	}
	// The deadline leaves the headroom room for the parse it cannot cut.
	if searchReadsWithin > 10*time.Millisecond {
		t.Errorf("searchReadsWithin %v: past 10 ms the parse after it leaves the headroom", searchReadsWithin)
	}
}

// A search-read resolve whose deadline passes stops its walk at once: it
// costs a small part of the whole walk of the same folder, not the walk
// (rel-1-0-10:GAP-2766).
func TestGAP2766KitSearchReadsStopAtTheDeadline(t *testing.T) {
	root := t.TempDir()
	for i := range 800 {
		dir := filepath.Join(root, "d"+strconv.Itoa(i/40), "e"+strconv.Itoa(i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	command := "grep -r -c M " + root
	least := func(deadline func() time.Time) time.Duration {
		best := time.Duration(1 << 62)
		for range 5 {
			start := time.Now()
			searchReadsOf(command, root, root, deadline())
			best = min(best, time.Since(start))
		}
		return best
	}
	whole := least(func() time.Time { return time.Now().Add(time.Minute) })
	passed := least(func() time.Time { return time.Now().Add(200 * time.Microsecond) })
	t.Logf("whole walk %v, deadline 0.2 ms %v", whole, passed)
	if passed*4 > whole {
		t.Errorf("a resolve with a 0.2 ms deadline cost %v, the whole walk %v: the walk was not cut", passed, whole)
	}
}
