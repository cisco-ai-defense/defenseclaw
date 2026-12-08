// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kit

import "testing"

// TestRelayVerifyURLJoinsTheVerifyPath checks the relay verify URL a kit
// builds from a gateway base. Like every kit test it is Linux-only: the
// actor kit runs in Linux actor images.
func TestRelayVerifyURLJoinsTheVerifyPath(t *testing.T) {
	for _, in := range []string{"https://gw.example", " https://gw.example/ ", "https://gw.example//"} {
		if got := RelayVerifyURL(in); got != "https://gw.example"+RelayVerifyPath {
			t.Fatalf("RelayVerifyURL(%q) = %q", in, got)
		}
	}
	if HarnessRelease("no-such-connector") != "" {
		t.Fatal("an unknown connector has a harness release")
	}
}
