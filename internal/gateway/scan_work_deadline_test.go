// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"
)

// workScanHangFactor and workScanHangCap bound how long past its budget a scan
// that uses no CPU time (one that waits on a lock, a pipe or a file) may run
// under workScanDeadline before it is ended anyway: 4 budgets, at most 10 s.
// A scan on the 200 ms inspect deadline of a plain build ends at the latest at
// 1 s on the wall clock, so a product change that makes the scan wait without
// working still fails these tests at 1 s; the starved runner this deadline is
// for kept one call waiting 208 ms, well inside it. A test that raises the
// budget to 30 s or a minute ends a hung scan 10 s after it, on its own row,
// not on the shard's -timeout.
const (
	workScanHangFactor = 4
	workScanHangCap    = 10 * time.Second
)

// workScanDeadline is the scan deadline of the inspect routes as the tests of
// gap0437Server use it (APIServer.inspectScanDeadline, rel-1-0-10:GAP-2365).
// The budget is the production one (inspectScanBudget: inspectScanTimeout,
// scaled under -race only), and the deadline still reports start+budget to
// the scan (ctx.Deadline, which the judge lane reads). It ends the scan once
// that budget has passed on the wall clock and this process has used at
// least the budget in CPU time since the scan started: a scan whose own work
// takes longer than the budget still answers 504, as in production, while a
// scan that a starved runner did not schedule (a hosted Windows runner: 87 ms
// for one call, then 208 ms for the next of the same cost) is not ended by
// the time it waited. The CPU time is the whole process's, so other work of
// the process only ends a scan sooner, never later than its own work would.
// A scan that uses no CPU time is ended min(workScanHangFactor budgets,
// workScanHangCap) after the budget.
func workScanDeadline(parent context.Context, budget time.Duration) (context.Context, context.CancelFunc) {
	return workScanDeadlineWithin(parent, budget, min(workScanHangFactor*budget, workScanHangCap), processCPUTimeErr)
}

// workScanDeadlineWithin is workScanDeadline with the hang bound and the CPU
// clock as parameters (its own test fakes the clock).
func workScanDeadlineWithin(parent context.Context, budget, hang time.Duration, cpuTime func() (time.Duration, error)) (context.Context, context.CancelFunc) {
	start := time.Now()
	cpuStart, cpuErr := cpuTime()
	ctx := &workDeadlineContext{parent: parent, deadline: start.Add(budget), done: make(chan struct{})}
	stop := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		tick := time.NewTicker(max(budget/20, time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-parent.Done():
				ctx.end(parent.Err())
				return
			case now := <-tick.C:
				wall := now.Sub(start)
				if wall < budget {
					continue
				}
				cpu, err := cpuTime()
				// Without a CPU reading the deadline is the production
				// wall-clock one.
				if cpuErr != nil || err != nil || cpu-cpuStart >= budget || wall >= budget+hang {
					ctx.end(context.DeadlineExceeded)
					return
				}
			}
		}
	}()
	return ctx, func() {
		stopOnce.Do(func() { close(stop) })
		ctx.end(context.Canceled)
	}
}

// workDeadlineContext is the context workScanDeadline returns. Its Done
// channel is its own, so a context derived from it is ended with its Err
// (context.DeadlineExceeded), as one derived from context.WithTimeout is.
type workDeadlineContext struct {
	parent   context.Context
	deadline time.Time
	done     chan struct{}
	mu       sync.Mutex
	err      error
	ended    time.Time // when end first ran, so a test that looks late still sees when the scan ended
}

func (c *workDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c *workDeadlineContext) Done() <-chan struct{}       { return c.done }
func (c *workDeadlineContext) Value(key any) any           { return c.parent.Value(key) }

func (c *workDeadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *workDeadlineContext) end(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
		c.ended = time.Now()
		close(c.done)
	}
}

// endedAt is when the context ended; zero while it has not.
func (c *workDeadlineContext) endedAt() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ended
}

// processCPUTime is the CPU time this process has used (user plus system),
// or zero when it cannot be read.
func processCPUTime() time.Duration {
	cpu, err := processCPUTimeErr()
	if err != nil {
		fmt.Fprintf(os.Stderr, "process CPU time: %v\n", err)
		return 0
	}
	return cpu
}
