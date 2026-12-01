// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"errors"
	"testing"
)

// A Secure Client hook never fails closed: a managed hook on a Secure Client
// host that fails before hookexec runs (an unknown flag, a malformed value)
// keeps Cobra's status, which every connector, Kiro included, runs the call
// on. Kiro's blocking 2 was the only exception.
func TestSecureClientPreRunFailureNeverBlocks(t *testing.T) {
	previous := SecureClientHost
	SecureClientHost = func() bool { return true }
	t.Cleanup(func() { SecureClientHost = previous })
	stubPreRunStandalone(t, false)
	for _, name := range []string{"kiro", "codex", "claudecode", "cursor", "copilot"} {
		failure := HookFailureContext{Connector: name, managed: true}
		if code, answered := answerHookFailureClosed(failure, errors.New("unknown flag: --bogus")); answered {
			t.Errorf("%s: Secure Client pre-run failure answered %d, want Cobra's status", name, code)
		}
	}
}
