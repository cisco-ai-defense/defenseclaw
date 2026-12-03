// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !race

package kit

import (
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
}
