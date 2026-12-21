// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookexec

import "github.com/defenseclaw/defenseclaw/internal/managed"

// managedEmergencyLatchPath returns the standalone Windows public outage latch
// path under HookRuntimeDir (a variable for tests).
var managedEmergencyLatchPath = func() string {
	layout, err := managed.StandaloneWindowsLayout()
	if err != nil {
		return ""
	}
	return layout.EmergencyStopLatchPath
}

var managedEmergencyLatchTrustCheck = func(path string) error {
	return managed.ValidateTrustedFilePath(path, "emergency-stop latch")
}
