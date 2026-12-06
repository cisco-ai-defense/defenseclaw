// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"testing"
	"time"
)

// ProcessCPU is the user and system CPU time this process has used so far,
// on every thread. A cost check that compares two readings of it is not
// moved by load on the host: the time the process waited for a CPU is not in
// it, while the wall time of a reading grows with that wait, and more in a
// long reading than in a short one. Time spent asleep or waiting for I/O is
// not in it either, so a check of that needs a wall-clock bound of its own.
// The reading is in steps of the host's clock tick on Windows (about
// 16 ms), so read it around enough work.
func ProcessCPU(t testing.TB) time.Duration {
	t.Helper()
	used, err := processCPU()
	if err != nil {
		t.Fatalf("process CPU time: %v", err)
	}
	return used
}
