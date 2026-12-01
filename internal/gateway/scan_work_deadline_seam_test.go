// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// fakeCPUClock is a CPU-time reading the test moves by hand.
type fakeCPUClock struct{ used atomic.Int64 }

func (c *fakeCPUClock) read() (time.Duration, error) { return time.Duration(c.used.Load()), nil }

// The test deadline of the inspect routes (rel-1-0-10:GAP-2365) ends a scan
// whose work used the budget, never before the budget has passed on the
// wall clock, and reports the production deadline to the scan.
func TestWorkScanDeadlineEndsAScanWhoseWorkUsedTheBudget(t *testing.T) {
	const budget = 40 * time.Millisecond
	clock := &fakeCPUClock{}
	clock.used.Store(int64(time.Hour)) // a CPU start reading the test then passes
	start := time.Now()
	ctx, cancel := workScanDeadlineWithin(context.Background(), budget, time.Hour, clock.read)
	defer cancel()
	derived, cancelDerived := context.WithCancel(ctx)
	defer cancelDerived()
	if deadline, ok := ctx.Deadline(); !ok || deadline.Before(start) || deadline.After(start.Add(budget+time.Second)) {
		t.Fatalf("Deadline() = %v, %v; want the start plus the %s budget", deadline, ok, budget)
	}
	clock.used.Add(int64(budget))
	select {
	case <-ctx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("a scan whose work used the budget was not ended")
	}
	if elapsed := time.Since(start); elapsed < budget {
		t.Fatalf("ended after %s, before the %s budget passed on the wall clock", elapsed, budget)
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("Err() = %v, want context.DeadlineExceeded", ctx.Err())
	}
	select {
	case <-derived.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("a context derived from the deadline was not ended")
	}
	if !errors.Is(derived.Err(), context.DeadlineExceeded) {
		t.Fatalf("derived Err() = %v, want context.DeadlineExceeded", derived.Err())
	}
}

// A scan that used no CPU time is not ended by the time it waited past the
// budget, only by the hang bound. The test reads when the scan ended, not
// when it saw the end: a test goroutine scheduled after the hang bound sees
// a scan that ended on time, which is a pass (the "late" case).
func TestWorkScanDeadlineWaitsOnAScanThatDidNoWork(t *testing.T) {
	const budget, hang = 20 * time.Millisecond, 300 * time.Millisecond
	for _, tc := range []struct {
		name string
		late time.Duration
	}{{"on time", 0}, {"late", budget + hang + 100*time.Millisecond}} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeCPUClock{}
			start := time.Now()
			ctx, cancel := workScanDeadlineWithin(context.Background(), budget, hang, clock.read)
			defer cancel()
			time.Sleep(tc.late)
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
				t.Fatal("a scan with no work was never ended")
			}
			if ended := ctx.(*workDeadlineContext).endedAt().Sub(start); ended < budget+hang {
				t.Fatalf("ended after %s, before the %s hang bound", ended, budget+hang)
			}
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("Err() = %v, want context.DeadlineExceeded", ctx.Err())
			}
		})
	}
}

// Without a CPU reading the deadline is the production wall-clock one; the
// cancel function and the parent end it as context.WithTimeout's do.
func TestWorkScanDeadlineFallsBackAndCancels(t *testing.T) {
	const budget = 20 * time.Millisecond
	broken := func() (time.Duration, error) { return 0, errors.New("no CPU clock") }
	start := time.Now()
	ctx, cancel := workScanDeadlineWithin(context.Background(), budget, time.Hour, broken)
	select {
	case <-ctx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("without a CPU reading the budget did not end the scan")
	}
	if elapsed := time.Since(start); elapsed < budget || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("ended after %s with %v, want context.DeadlineExceeded after %s", elapsed, ctx.Err(), budget)
	}
	cancel()

	ctx, cancel = workScanDeadlineWithin(context.Background(), time.Hour, time.Hour, (&fakeCPUClock{}).read)
	cancel()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("Err() after cancel = %v, want context.Canceled", ctx.Err())
	}
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, cancel = workScanDeadlineWithin(parent, time.Hour, time.Hour, (&fakeCPUClock{}).read)
	defer cancel()
	cancelParent()
	select {
	case <-ctx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("a cancelled parent did not end the scan")
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("Err() after the parent's cancel = %v, want context.Canceled", ctx.Err())
	}
}
