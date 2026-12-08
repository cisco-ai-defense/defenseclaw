// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package workcount

import "testing"

// The counters build on every platform; the native Windows gate runs this
// so a Windows hook call can be bounded by the same counts.
func TestWorkcountCountsOnlyLargeStepsSinceASnapshot(t *testing.T) {
	snap := Take()
	before := Read(TextLower)
	AddLarge(TextLower, Large-1)
	if got := snap.Since(TextLower); got != 0 {
		t.Fatalf("a text below Large was counted: %d", got)
	}
	AddLarge(TextLower, Large)
	Add(HookCall)
	if got := snap.Since(TextLower); got != 1 {
		t.Fatalf("TextLower since snapshot = %d, want 1", got)
	}
	if got := Read(TextLower) - before; got != 1 {
		t.Fatalf("Read(TextLower) moved by %d, want 1", got)
	}
	if got := snap.Since(HookCall); got != 1 {
		t.Fatalf("HookCall since snapshot = %d, want 1", got)
	}
	if got := snap.Since(LargeParse); got != 0 {
		t.Fatalf("an uncounted kind moved: %d", got)
	}
}
