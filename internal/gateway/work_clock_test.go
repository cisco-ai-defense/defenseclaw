// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "time"

// startWorkClock starts a clock that measures the work the test process does,
// not the time a loaded box takes to give it the CPU: the CPU time the process
// uses, or the wall clock where that cannot be read (Windows). The returned
// function reports the time since the start. A test whose bound guards a
// regression that costs CPU (a brace expansion of seconds, rel-1-0-2 GAP-0568)
// uses it so that a stalled runner or a busy box does not read as a slow
// product (rel-1-0-10 GAP-2258). The calls it times run one after the other
// on the test goroutine; a test that measures a call another goroutine or
// process also works for should use the wall clock.
func startWorkClock() func() time.Duration {
	if before, ok := workProcessCPU(); ok {
		return func() time.Duration {
			after, _ := workProcessCPU()
			return after - before
		}
	}
	start := time.Now()
	return func() time.Duration { return time.Since(start) }
}
