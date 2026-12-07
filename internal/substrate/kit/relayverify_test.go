// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package kit

import "testing"

// TestRelayVerifyURLOnEveryPlatform is a platform-neutral kit test; the
// other kit tests are Linux-only.
func TestRelayVerifyURLOnEveryPlatform(t *testing.T) {
	for _, in := range []string{"https://gw.example", " https://gw.example/ ", "https://gw.example//"} {
		if got := RelayVerifyURL(in); got != "https://gw.example"+RelayVerifyPath {
			t.Fatalf("RelayVerifyURL(%q) = %q", in, got)
		}
	}
	if HarnessRelease("no-such-connector") != "" {
		t.Fatal("an unknown connector has a harness release")
	}
}
