// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

type guardianFixture struct {
	g      *Guardian
	h      *fakeHost
	clock  *fakeClock
	snap   *emergencystop.Snapshot
	posted []EnforcementReport
	down   bool
	log    strings.Builder
}

func newGuardianFixture(t *testing.T, procs ...Proc) *guardianFixture {
	t.Helper()
	f := &guardianFixture{h: newFakeHost(procs...), clock: &fakeClock{now: testNow}}
	e := newEngine(t, f.h, f.clock)
	dir := filepath.Dir(e.Ledger.Path)
	f.g = NewGuardian(GuardianConfig{
		Engine: e,
		Load:   func() *emergencystop.Snapshot { return f.snap },
		Post: func(_ context.Context, r EnforcementReport) error {
			if f.down {
				return errors.New("gateway down")
			}
			f.posted = append(f.posted, r)
			return nil
		},
		Queue:     Queue{Path: filepath.Join(dir, "emergency-enforcement-queue.json")},
		StateDir:  filepath.Join(dir, "emergency-stop"),
		Log:       &f.log,
		LogPrefix: "[hook-guardian]",
		Now:       f.clock.Now,
	})
	t.Cleanup(f.g.Stop)
	return f
}

func TestGuardianDisengagedArmsNothing(t *testing.T) {
	f := newGuardianFixture(t, claudeTree()...)
	f.g.Start()
	if f.g.SweepC() != nil || f.g.ExpiryC() != nil || f.g.Armed() {
		t.Fatal("a disengaged guardian must hold no timer (nil channels)")
	}
	// deny/halt stops never reach the process layer.
	f.snap = snapOf(1, directive("es-deny", emergencystop.ModeDeny, allScope()))
	f.g.Kick()
	if f.g.Armed() {
		t.Fatal("a deny-only stop must not arm the process layer")
	}
	var nilGuard *Guardian
	nilGuard.Kick()
	nilGuard.OnSweep(context.Background())
	if nilGuard.SweepC() != nil || nilGuard.ExpiryC() != nil {
		t.Fatal("a nil guardian is inert")
	}
}

func TestGuardianBackoffAndRelease(t *testing.T) {
	f := newGuardianFixture(t, claudeTree()...)
	f.snap = containAll()
	f.g.Start()
	if f.g.SweepC() == nil {
		t.Fatal("an engaged contain stop must arm a sweep")
	}
	f.g.OnSweep(context.Background())
	if f.g.backoff != BackoffMin {
		t.Fatalf("activity resets backoff to %v, got %v", BackoffMin, f.g.backoff)
	}
	if len(f.posted) == 0 || f.posted[0].Outcome != OutcomeFrozen {
		t.Fatalf("posted %+v", f.posted)
	}
	var steps []time.Duration
	for range 4 {
		f.g.OnSweep(context.Background())
		steps = append(steps, f.g.backoff)
	}
	want := []time.Duration{4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second}
	for i := range want {
		if steps[i] != want[i] {
			t.Fatalf("quiet backoff %v, want %v", steps, want)
		}
	}
	if f.g.ExpiryC() != nil {
		t.Fatal("a persistent stop arms no expiry timer")
	}

	// Release: the next sweep resumes bottom-up and the guardian disarms.
	f.snap = nil
	f.g.Kick()
	if f.g.SweepC() == nil {
		t.Fatal("recorded identities to resume must arm a sweep after release")
	}
	f.g.OnSweep(context.Background())
	if got := joinOps(f.h.opsOf("resume")); got != "12,11,10" {
		t.Fatalf("resume %s", got)
	}
	if f.g.Armed() {
		t.Fatal("after a full release the guardian must hold no timer")
	}
}

func TestGuardianArmsTTLWakeup(t *testing.T) {
	f := newGuardianFixture(t, claudeTree()...)
	ttl := directive("es-ttl", emergencystop.ModeContain, allScope())
	ttl.ExpiresAtUnix = testNow.Add(time.Hour).Unix()
	f.snap = snapOf(3, ttl)
	f.g.Start()
	f.g.OnSweep(context.Background())
	if f.g.ExpiryC() == nil || !f.g.expiryAt.Equal(time.Unix(ttl.ExpiresAtUnix, 0)) {
		t.Fatalf("expiry not armed at min(expires_at): %v", f.g.expiryAt)
	}
	f.clock.advance(time.Hour + 2*time.Second)
	f.g.OnExpiry(context.Background())
	if got := joinOps(f.h.opsOf("resume")); got != "12,11,10" {
		t.Fatalf("an expired stop must resume on the TTL wake-up: %s", got)
	}
	if f.g.Armed() {
		t.Fatal("expired and resumed: nothing left armed")
	}
}

func TestGuardianQueuesWhileGatewayDownAndFlushes(t *testing.T) {
	f := newGuardianFixture(t, claudeTree()...)
	f.down = true
	f.snap = containAll()
	f.g.Start()
	f.g.OnSweep(context.Background())
	if f.g.cfg.Queue.Len() == 0 {
		t.Fatal("rows must be queued while the gateway is down")
	}
	f.down = false
	f.h.add(claude(40, 2, 400))
	f.g.OnSweep(context.Background())
	if f.g.cfg.Queue.Len() != 0 || len(f.posted) < 2 || f.posted[0].Count != 3 {
		t.Fatalf("queue must flush in order on recovery: posted %+v", f.posted)
	}
	if !strings.Contains(f.log.String(), "[hook-guardian] emergency-stop process:") {
		t.Fatalf("log %q", f.log.String())
	}
}

func TestGuardianInvalidStoreDisarms(t *testing.T) {
	f := newGuardianFixture(t, claudeTree()...)
	f.snap = containAll()
	f.g.Start()
	f.g.OnSweep(context.Background())
	f.snap = emergencystop.InvalidSnapshot(9, "tampered")
	f.g.Kick()
	if f.g.Armed() {
		t.Fatal("an invalid store keeps processes frozen and waits for a state change")
	}
}

func TestGuardianStormBacksOff(t *testing.T) {
	f := newGuardianFixture(t)
	f.snap = terminateAll()
	f.g.Start()
	for i := 0; i < 6; i++ {
		f.h.add(claude(100+i, 2, 100+i))
		f.g.OnSweep(context.Background())
		f.clock.advance(5 * time.Second)
	}
	if f.g.backoff != BackoffMax {
		t.Fatalf("respawn storm backoff %v, want %v", f.g.backoff, BackoffMax)
	}
}

func TestGuardianOwnsStateDirEvents(t *testing.T) {
	f := newGuardianFixture(t)
	dir := f.g.cfg.StateDir
	if !f.g.Owns(filepath.Join(dir, "state.json")) || f.g.Owns(filepath.Join(filepath.Dir(dir), "other.json")) {
		t.Fatal("Owns must match only the state directory")
	}
	if f.g.WatchDir() != filepath.Dir(dir) {
		t.Fatalf("before the first engage the nearest existing parent is watched, got %q", f.g.WatchDir())
	}
}
