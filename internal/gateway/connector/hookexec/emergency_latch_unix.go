// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookexec

import (
	"runtime"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// managedEmergencyLatchPath returns the standalone Unix public outage latch
// path (a variable for tests).
var managedEmergencyLatchPath = func() string {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return ""
	}
	return layout.EmergencyStopLatchPath
}

var managedEmergencyLatchTrustCheck func(path string) error
