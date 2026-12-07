// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"testing"
	"time"
)

// GAP-4216: the detached group pass an explain starts must be over when the
// test that made it ends, because the next test replaces the package seams
// it reads. The directory health read is slowed here so a pass that outlives
// its test is still reading managedHookPeerHomes when the seam is replaced.
func TestProfileExplainGroupPassDoesNotOutliveItsTest(t *testing.T) {
	previousHealth, previousHomes := directoryCacheHealth, managedHookPeerHomes
	t.Cleanup(func() { directoryCacheHealth, managedHookPeerHomes = previousHealth, previousHomes })
	directoryCacheHealth = func() identityCacheHealth {
		time.Sleep(25 * time.Millisecond)
		return peerDirectoryCache().health()
	}
	t.Run("explain", TestProfileExplainOfA103AgentIdentityDecidesAsTheHook)
	// What the next test does with the seam; a late pass reading it is a race.
	managedHookPeerHomes = &managedHookPeerHomeCache{}
}
