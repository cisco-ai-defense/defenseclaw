// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookcli

import (
	"errors"
	"testing"
)

// stubPreRunStandalone makes this host a macOS host with (standalone) or
// without the standalone runtime descriptor.
func stubPreRunStandalone(t *testing.T, standalone bool) {
	t.Helper()
	goos, present := standaloneHookGOOS, standaloneDescriptorPresent
	standaloneHookGOOS = "darwin"
	standaloneDescriptorPresent = func() bool { return standalone }
	t.Cleanup(func() { standaloneHookGOOS, standaloneDescriptorPresent = goos, present })
}

// A Unix standalone Kiro hook (its runtime descriptor exists) on a Secure
// Client host keeps its blocking 2 for a pre-run failure, as before.
func TestUnixStandaloneKiroPreRunFailureOnSecureClientHostBlocks(t *testing.T) {
	previous := SecureClientHost
	SecureClientHost = func() bool { return true }
	t.Cleanup(func() { SecureClientHost = previous })
	stubPreRunStandalone(t, true)
	failure := HookFailureContext{Connector: "kiro", managed: true}
	if code, answered := answerHookFailureClosed(failure, errors.New("unknown flag: --bogus")); !answered || code != 2 {
		t.Fatalf("standalone Kiro pre-run failure = (%d, %v), want (2, true)", code, answered)
	}
}
