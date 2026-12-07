// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package policy

import "testing"

// TestProfileParseAndEgressModeOnEveryPlatform runs on Windows too, where
// the golden render tests in policy_test.go are off.
func TestProfileParseAndEgressModeOnEveryPlatform(t *testing.T) {
	for in, want := range map[string]struct {
		profile Profile
		egress  EgressMode
	}{
		"":         {ProfileOpen, EgressAllowByDefault},
		" Open ":   {ProfileOpen, EgressAllowByDefault},
		"BALANCED": {ProfileBalanced, EgressAllowlist},
		"strict":   {ProfileStrict, EgressOff},
	} {
		got, err := ParseProfile(in)
		if err != nil || got != want.profile || EgressModeFor(got) != want.egress {
			t.Fatalf("ParseProfile(%q) = %q, %v; egress %q, want %q %q", in, got, err, EgressModeFor(got), want.profile, want.egress)
		}
	}
	if _, err := ParseProfile("yolo"); err == nil {
		t.Fatal("an unknown profile was accepted")
	}
}
