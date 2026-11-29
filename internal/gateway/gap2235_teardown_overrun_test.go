// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !race

package gateway

import (
	"strings"
	"testing"
)

// rel-1-0-10 GAP-2235: the teardown assertion of the open-loop tests (the
// ingress still served requests openLoopTeardownDeadline after the stream
// ended) was a t.Errorf that ignored the box probe, so a box the probes called
// short of CPU or disk flush turned an INCONCLUSIVE skip into a FAIL (Go
// reports FAIL ahead of SKIP): 49 of 256 runs at the base under 56 CPU hogs.
// The overrun is now folded into the attempt's outcome and read with the same
// probes as the timing verdicts.
func TestGAP2235TeardownOverrunIsReadWithTheBoxProbes(t *testing.T) {
	const overran = "the ingress still served requests 20s after the stream ended (probes)"
	quiet := openLoopProbe{share: 1.0, pressure: 0, load: 0, sync: 0}
	busy := quiet
	busy.pressure = openLoopProbeMaxPressure
	for _, tc := range []struct {
		name     string
		in       openLoopOutcome
		overran  string
		wantKind string
		want     []string
	}{
		{"no overrun keeps ok", openLoopOutcome{"ok", "fine", false}, "", "ok", []string{"fine"}},
		{"no overrun keeps a skip", openLoopOutcome{"skip", "short", true}, "", "skip", []string{"short"}},
		{"no overrun keeps a retry", openLoopOutcome{"retry", "slow", false}, "", "retry", []string{"slow"}},
		{"overrun on a short box is a skip naming the numbers", openLoopOutcome{"ok", "fine", openLoopProbes{busy}.starved()}, overran, "skip", []string{"INCONCLUSIVE", "GAP-2235", overran, "fine"}},
		{"overrun on a short box over a skip stays a skip", openLoopOutcome{"skip", "short", true}, overran, "skip", []string{"INCONCLUSIVE", overran, "short"}},
		{"overrun on a quiet box fails", openLoopOutcome{"ok", "fine", openLoopProbes{quiet}.starved()}, overran, "fail", []string{"FAIL, not a skip", overran}},
		{"overrun on a quiet box is not retried", openLoopOutcome{"retry", "slow", false}, overran, "fail", []string{overran, "slow"}},
		{"a failure keeps its kind even on a short box", openLoopOutcome{"fail", "refused", true}, overran, "fail", []string{overran, "refused"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in.withTeardownOverrun(tc.overran)
			if got.kind != tc.wantKind {
				t.Fatalf("kind = %q, want %q (%s)", got.kind, tc.wantKind, got.msg)
			}
			for _, part := range tc.want {
				if !strings.Contains(got.msg, part) {
					t.Errorf("message %q does not name %q", got.msg, part)
				}
			}
		})
	}
	if !(openLoopProbes{busy}).starved() || (openLoopProbes{quiet}).starved() {
		t.Fatal("the busy and quiet readings of this test are not what they claim")
	}
}
