// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookcli

import "testing"

// stubPreRunStandalone: the test binary is never the Windows standalone
// binary (implicitEnterpriseManagedHook), so only the Secure Client case runs.
func stubPreRunStandalone(t *testing.T, standalone bool) {
	t.Helper()
	if standalone {
		t.Skip("the test binary is not the Windows standalone binary")
	}
}
