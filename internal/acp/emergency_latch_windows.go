// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package acp

import (
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

var acpManagedEmergencyLatchPath = func() string {
	layout, err := managed.StandaloneWindowsLayout()
	if err != nil {
		return ""
	}
	return layout.EmergencyStopLatchPath
}

func acpEmergencyLatchHeld(opts ProxyOptions) bool {
	if secureClientHost() {
		return false
	}
	conn := ""
	if agent, err := LookupAgent(opts.AgentID); err == nil {
		conn = agent.ConnectorID
	}
	if !opts.Managed {
		// A per-user install's latch lives in this account's own data
		// directory: no ownership rule, but never a symlink, a FIFO or an
		// unparsable file (each fails closed).
		path := acpOSSEmergencyLatchPath()
		if path == "" {
			return false
		}
		return latch.Held(path, conn, time.Now(), latch.Options{})
	}
	path := acpManagedEmergencyLatchPath()
	if path == "" {
		return false
	}
	return latch.Held(path, conn, time.Now(), latch.Options{
		TrustCheck: func(p string) error { return managed.ValidateTrustedFilePath(p, "emergency-stop latch") },
	})
}
