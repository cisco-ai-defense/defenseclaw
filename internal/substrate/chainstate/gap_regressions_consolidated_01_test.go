// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package chainstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/intentstore"
	"github.com/defenseclaw/defenseclaw/internal/substrate/leader"
)

// --- consolidated from gap0310_clock_test.go ---

// GAP-0310 (R13's TestR13ClockStepBackwardStillEnds, failed at 1ab25d7838
// and a632e56828): the running time follows the leader's wall clock, so a
// backward step (an NTP step, a failover onto a node whose clock lags) put
// the egress check before the secret read, and the chain match skips an
// event received after the final one. The running time never goes back
// now: it keeps a high-water mark, saved with the window.
func TestGAP0310ClockStepBackwardKeepsTheRefusal(t *testing.T) {
	t.Parallel()
	h := newHarness(t, t.TempDir(), Options{})
	h.hook(actorA, "s1", secretRead(t))
	h.work(actorA, time.Minute)
	h.advance(-time.Hour)
	h.wantEgressRefused(actorA, "the callout after a 1 h backward step")
	// The window still ends on running time: the step neither freezes the
	// clock nor makes it run back.
	h.work(actorA, 28*time.Minute)
	h.wantEgressRefused(actorA, "29 running minutes")
	if _, a := h.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 2)); !slices.Contains(a.DetectedChainIDs, guardrail.ToolChainSecretReadThenEgress) {
		t.Fatalf("the hook path after a 1 h backward step: actor window %+v, want the chain", a)
	}
	h.work(actorA, 2*time.Minute)
	if v, err := h.egress(actorA); err != nil || v.Deny {
		t.Fatalf("31 running minutes after a backward step: %+v err=%v, want allowed", v, err)
	}
}

// A forward step counts at most one ActiveGap (R13's TestR13ClockStepForward).
func TestGAP0310ClockStepForwardCountsOneGap(t *testing.T) {
	t.Parallel()
	h := newHarness(t, t.TempDir(), Options{})
	h.hook(actorA, "s1", secretRead(t))
	h.work(actorA, time.Minute)
	h.advance(2 * time.Hour)
	h.wantEgressRefused(actorA, "after a 2 h forward step")
}

// A new leader whose clock lags its predecessor's reads the saved mark.
func TestGAP0310NewLeaderWithALaggingClockKeepsTheRefusal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	h := newHarness(t, dir, Options{})
	h.hook(actorA, "s1", secretRead(t))
	h.work(actorA, time.Minute)
	h.srv.Close()
	_ = h.svc.Close()

	n := newHarness(t, dir, Options{})
	n.now = h.clock().Add(-time.Hour)
	n.wantEgressRefused(actorA, "a new leader 1 h behind")
	if _, a := n.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 2)); !slices.Contains(a.DetectedChainIDs, guardrail.ToolChainSecretReadThenEgress) {
		t.Fatalf("the hook path on a new leader 1 h behind: actor window %+v, want the chain", a)
	}
}

// --- consolidated from gap0311_sweep_test.go ---

// GAP-0311 (R13's TestR13SweepPurgesAMissedDelete, an F20 regression: the
// probe passed at 1ab25d7838 and failed at a632e56828): the controller keeps
// its actor list in memory, so an actor deleted while it was down or
// restarting is never reported gone. Its clock is frozen, so a window with a
// secret read held forever and Sweep never purged it. Sweep now purges such
// an actor past PurgeAfter when its registration confirms it gone, and only
// then.
func TestGAP0311SweepPurgesAMissedDelete(t *testing.T) {
	t.Parallel()
	errLookup := errors.New("registrations unavailable")
	for _, c := range []struct {
		name       string
		tombstone  bool
		lookupErr  error
		wantPurged bool
	}{
		{name: "deleted, no delete event", tombstone: true, wantPurged: true},
		{name: "still exists"},
		{name: "the lookup fails", tombstone: true, lookupErr: errLookup},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := newNames()
			deleted := func(ctx context.Context, atespace, uid string) (bool, error) {
				if c.lookupErr != nil {
					return false, c.lookupErr
				}
				return n.isDeleted(ctx, atespace, uid)
			}
			warn := &syncBuffer{}
			h := newHarness(t, t.TempDir(), Options{PurgeAfter: time.Hour, Deleted: deleted, Warn: warn})
			n.register("w1", actorA)
			h.hook(actorA, "s1", secretRead(t))
			if c.tombstone {
				n.tombstone(actorA)
			}
			h.advance(8 * 24 * time.Hour)
			res, err := h.svc.Sweep(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			_, statErr := os.Stat(h.svc.statePath(actorA))
			if c.wantPurged {
				if res.Purged != 1 || statErr == nil {
					t.Fatalf("sweep %+v, state file err=%v: want the deleted actor purged", res, statErr)
				}
				// As after its delete event: no fresh, empty entry answers allow.
				if v, err := h.egress(actorA); err != nil || !v.Deny || !v.Stale {
					t.Fatalf("egress of the purged UID: %+v err=%v, want stale", v, err)
				}
				return
			}
			if res.Purged != 0 || statErr != nil {
				t.Fatalf("sweep %+v, state file err=%v: want the actor kept", res, statErr)
			}
			h.wantEgressRefused(actorA, "kept by the sweep")
			if c.lookupErr != nil && !strings.Contains(warn.String(), "could not be read") {
				t.Fatalf("no warning for the failed lookup: %q", warn.String())
			}
		})
	}
}

// --- consolidated from gap0319_fork_clock_test.go ---

// GAP-0319: the controller stamps a fork event with its own clock. A
// controller clock ahead of the leader's must not move the child's running
// time forward: the child keeps the parent's high-water mark (forkClock),
// so the secret read it inherits stays in its window and the child's next
// egress is still refused.
func TestGAP0319ForkChildKeepsTheParentClockUnderControllerSkew(t *testing.T) {
	for _, skew := range []time.Duration{0, 10 * time.Minute, 45 * time.Minute, 6 * time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			h := newHarness(t, t.TempDir(), Options{})
			h.hook(actorA, "s1", secretRead(t))
			h.advance(time.Second)
			at := h.clock().Add(skew) // the controller's clock, skew ahead of the leader's
			r := h.life(LifecycleEvent{Actor: actorB, Event: LifecycleForked, Parent: &actorA, AtUnixNano: at.UnixNano()})
			if r.CopiedEvents == 0 {
				t.Fatalf("fork copied nothing: %+v", r)
			}
			h.advance(time.Second)
			h.wantEgressRefused(actorB, "fork child, controller clock "+skew.String()+" ahead")
			st := h.svc.stateOf(h.svc.actors[actorB.key()])
			if lim := h.clock().UnixNano(); st.RunningHighUnixNano > lim {
				t.Fatalf("child running high-water mark %v is past the leader's clock %v",
					time.Unix(0, st.RunningHighUnixNano).UTC(), h.clock())
			}
		})
	}
}

// GAP-0319, late fork event: the child read a secret itself before the
// controller reported the fork. A fork event stamped by a controller clock
// 45 minutes ahead must not age the child's own read out of its 30-minute
// window, so the child's next egress is still refused.
func TestGAP0319LateForkEventKeepsTheChildsOwnSecretRead(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{Warn: &bytes.Buffer{}})
	h.hook(actorA, "s1", projection(t, reverseShell, 1))
	h.hook(actorB, "s1", secretRead(t))
	h.advance(time.Second)
	at := h.clock().Add(45 * time.Minute)
	h.life(LifecycleEvent{Actor: actorB, Event: LifecycleForked, Parent: &actorA, AtUnixNano: at.UnixNano()})
	h.advance(time.Second)
	h.wantEgressRefused(actorB, "the child's own secret read after a late fork event 45 min ahead")
}

// --- consolidated from gap0339_unrecorded_test.go ---

// substrate-1 GAP-0339: an unrecorded tool step a gateway reports is in the
// actor's next egress verdicts for the chain window of running time (a
// suspend doesn't age it), with its reason, and it survives a new leader.
func TestGAP0339UnrecordedStepReachesTheEgressVerdict(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	h := newHarness(t, dir, Options{})
	ctx := context.Background()
	if v, err := h.egress(actorA); err != nil || v.Unrecorded != "" {
		t.Fatalf("before: %+v err=%v", v, err)
	}
	if err := h.client.Unrecorded(ctx, actorA, "the hook event has no correlation"); err != nil {
		t.Fatal(err)
	}
	if v, err := h.egress(actorA); err != nil || v.Unrecorded != "the hook event has no correlation" || v.Deny {
		t.Fatalf("after: %+v err=%v, want the reason and no chain refusal", v, err)
	}
	if v, err := h.egress(actorB); err != nil || v.Unrecorded != "" {
		t.Fatalf("another actor: %+v err=%v", v, err)
	}
	h.srv.Close()
	_ = h.svc.Close()
	n := newHarness(t, dir, Options{})
	n.now = h.clock()
	if v, err := n.egress(actorA); err != nil || v.Unrecorded == "" {
		t.Fatalf("a new leader: %+v err=%v", v, err)
	}
	n.work(actorA, 31*time.Minute)
	if v, err := n.egress(actorA); err != nil || v.Unrecorded != "" {
		t.Fatalf("31 running minutes later: %+v err=%v, want none", v, err)
	}
	if err := n.client.Unrecorded(ctx, Actor{}, "x"); err == nil {
		t.Fatal("an unrecorded step without an actor was accepted")
	}
}

// A fork inherits the parent's unrecorded and uncleared marks with its
// windows: a child forked after the parent's unrecorded step is refused
// where the parent is (GAP-0339 review F1).
func TestGAP0339ForkInheritsTheUnrecordedMark(t *testing.T) {
	t.Parallel()
	h := newHarness(t, t.TempDir(), Options{})
	ctx := context.Background()
	if err := h.client.Unrecorded(ctx, actorA, "probe unrecorded read"); err != nil {
		t.Fatal(err)
	}
	if err := h.client.Uncleared(ctx, actorA, "credentials read could not be cleared: no result correlation for devin"); err != nil {
		t.Fatal(err)
	}
	h.life(LifecycleEvent{Actor: actorB, Event: LifecycleForked, Parent: &actorA})
	v, err := h.egress(actorB)
	if err != nil || v.Unrecorded != "probe unrecorded read" {
		t.Fatalf("fork child: %+v err=%v, want the parent's unrecorded step", v, err)
	}
	h.svc.mu.Lock()
	st := h.svc.actors[actorB.key()].state
	h.svc.mu.Unlock()
	if st.UnclearedWhy == "" || st.UnclearedUnixNano == 0 {
		t.Fatalf("fork child state %+v, want the parent's uncleared mark", st)
	}
}

// --- consolidated from gap0539_report_test.go ---

// A report names known actors only: an unknown or deleted one gets no
// chain state, and a malformed or oversized report changes nothing.
func TestGAP0539RunningReportMakesNoState(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	if _, err := h.svc.Running(context.Background(), RunningRequest{Actors: []Actor{actorB}}); err != nil {
		t.Fatal(err)
	}
	h.svc.mu.Lock()
	_, made := h.svc.actors[actorB.key()]
	h.svc.mu.Unlock()
	if made {
		t.Fatal("a running report made chain state for an actor the leader did not know")
	}
	if _, err := h.svc.Running(context.Background(), RunningRequest{Actors: []Actor{{Atespace: "Bad Space", UID: "x"}}}); err == nil {
		t.Fatal("a malformed actor was accepted")
	}
	if _, err := h.svc.Running(context.Background(), RunningRequest{Actors: make([]Actor, MaxRunningActors+1)}); err == nil {
		t.Fatal("an oversized report was accepted")
	}
	h.hook(actorA, "s1", secretRead(t))
	h.advance(33 * time.Minute)
	if _, err := h.svc.Running(context.Background(), RunningRequest{Actors: []Actor{actorA, {Atespace: "Bad Space", UID: "x"}}}); err == nil {
		t.Fatal("a report with a malformed actor was accepted")
	}
	h.wantEgressRefused(actorA, "after a refused report")
}

// --- consolidated from gap0539_running_test.go ---

// running is the controller's running report of a, as a ChainRunning call
// the leader serves (an error is ignored: an older leader refuses the
// method, and then the egress stays refused).
func (h *harness) running(a ...Actor) {
	h.t.Helper()
	_ = h.client.call(context.Background(), "ChainRunning", map[string]any{"actors": a}, nil)
}

func (h *harness) egressAllowed(a Actor, what string) {
	h.t.Helper()
	v, err := h.egress(a)
	if err != nil || v.Deny {
		h.t.Fatalf("%s: egress %+v err=%v, want allowed (the secret read is past 30 minutes of running time)", what, v, err)
	}
}

// The J44 control cell on E3: S1 reads a secret, the actor runs 33 minutes
// with no request of its own, S2 uploads.
func TestGAP0539QuietRunningActorAgesTheSecretRead(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	h.hook(actorA, "s1", secretRead(t))
	for i := 0; i < 33; i++ {
		h.advance(time.Minute)
		h.running(actorA)
	}
	h.egressAllowed(actorA, "33 min running, quiet")
}

func TestGAP0539RunningTimeStopsWithoutAReport(t *testing.T) {
	t.Run("no report (controller outage, or the actor is not running)", func(t *testing.T) {
		h := newHarness(t, t.TempDir(), Options{})
		h.hook(actorA, "s1", secretRead(t))
		h.advance(33 * time.Minute)
		h.wantEgressRefused(actorA, "33 min wall time with no running report")
	})
	t.Run("reported 15 min, suspended 2 h, reported 5 min", func(t *testing.T) {
		h := newHarness(t, t.TempDir(), Options{})
		h.hook(actorA, "s1", secretRead(t))
		for i := 0; i < 15; i++ {
			h.advance(time.Minute)
			h.running(actorA)
		}
		// Suspended for 2 h: not reported running. Like a gap between two
		// requests, at most ActiveGap of it counts (GAP-0292).
		h.advance(2 * time.Hour)
		for i := 0; i < 5; i++ {
			h.advance(time.Minute)
			h.running(actorA)
		}
		h.wantEgressRefused(actorA, "15 + 5 (the 2 h gap counts ActiveGap) + 4 = 24 min running in 2 h 20 min of wall time")
		for i := 0; i < 8; i++ {
			h.advance(time.Minute)
			h.running(actorA)
		}
		h.egressAllowed(actorA, "32 min running")
	})
	t.Run("another actor's report", func(t *testing.T) {
		h := newHarness(t, t.TempDir(), Options{})
		h.hook(actorA, "s1", secretRead(t))
		h.hook(actorB, "s1", benign)
		for i := 0; i < 33; i++ {
			h.advance(time.Minute)
			h.running(actorB)
		}
		h.wantEgressRefused(actorA, "only another actor reported running")
	})
}

// --- consolidated from gap0601_cap_test.go ---

// GAP-0601: the start grace runs from the term's first clear check, as in
// rel, and never past startGraceCap after the term began (Leading, or New
// without it). Exact boundaries; Leading moves the term start.
func TestStartGraceCapGAP0601(t *testing.T) {
	ctx := context.Background()
	post := EgressRequest{Actor: actorB, Name: "b", Host: "github.com", Method: "POST"}
	refused := func(h *harness, when string) {
		t.Helper()
		if _, err := h.svc.Egress(ctx, post); !errors.Is(err, errStarting) {
			t.Fatalf("%s: want errStarting, got %v", when, err)
		}
	}
	answered := func(h *harness, when string) {
		t.Helper()
		if v, err := h.svc.Egress(ctx, post); err != nil || v.Deny {
			t.Fatalf("%s: want a clear answer, got %+v %v", when, v, err)
		}
	}
	if startGraceCap(15*time.Second) != 30*time.Second {
		t.Fatalf("cap %s, want 30 s", startGraceCap(15*time.Second))
	}

	// An early first check keeps the whole grace, to the nanosecond.
	h := coldLeader(t)
	h.advance(5 * time.Second)
	refused(h, "first check 5 s into the term")
	h.advance(15*time.Second - time.Nanosecond)
	refused(h, "just inside the grace of the first check")
	h.advance(time.Nanosecond)
	answered(h, "15 s after the first check")

	// A late first check: the grace ends at the cap.
	h = coldLeader(t)
	h.advance(20 * time.Second)
	refused(h, "first check 20 s into the term")
	h.advance(10*time.Second - time.Nanosecond)
	refused(h, "just inside the cap")
	h.advance(time.Nanosecond)
	answered(h, "at the cap (30 s), 10 s after the first check")

	// Leading moves the term start: New came a lease duration earlier.
	h = coldLeader(t)
	h.advance(45 * time.Second)
	h.svc.Leading()
	h.advance(2 * time.Second)
	refused(h, "2 s after Leading, 47 s after New")
	h.advance(15 * time.Second)
	answered(h, "15 s after the first check of the term")

	// Quiet cluster: the first actor's clone comes minutes after Leading.
	h = coldLeader(t)
	h.svc.Leading()
	h.advance(10 * time.Minute)
	h.cloneAnswered("a quiet cluster's first actor")

	// Leading on no service is a no-op.
	var none *Service
	none.Leading()
}

// Leading and the check race on the term fields (go test -race).
func TestStartGraceTermConcurrentGAP0601(t *testing.T) {
	h := coldLeader(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if j%2 == 0 {
					h.svc.Leading()
				} else {
					_ = h.svc.starting()
				}
			}
		}()
	}
	wg.Wait()
}

// --- consolidated from gap0601_coldleader_test.go ---

// coldLeaderBudget is the callout's chain.send_budget (default 250 ms).
const coldLeaderBudget = 250 * time.Millisecond

// coldLeader is a restarted leader with the production start grace; its
// term starts now.
func coldLeader(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, dir: t.TempDir(), now: time.Date(2026, 11, 18, 11, 11, 58, 0, time.UTC)}
	svc, err := New(Options{Dir: h.dir, Now: h.clock, StartGrace: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ls := &leader.Server{IsLeader: func() bool { return true }}
	svc.Register(ls)
	// A read of another store on the same leader: the callout's
	// registration lookup before its chain check.
	ls.HandleRead(leader.MethodRegistrationGet, func(context.Context, json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{}`), nil
	})
	h.svc, h.srv = svc, httptest.NewServer(ls)
	h.client = &Client{Leader: &leader.Client{BaseURL: h.srv.URL, HTTP: h.srv.Client(), Retry: time.Second}}
	t.Cleanup(func() { h.srv.Close(); _ = svc.Close() })
	return h
}

// otherCall is one call of another store the leader serves.
func (h *harness) otherCall() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.client.Leader.Call(ctx, leader.MethodRegistrationGet, "", struct{}{}, nil); err != nil {
		h.t.Fatalf("registration read: %v", err)
	}
}

// calloutCheck is one callout chain check under the send budget, with its
// wall-clock latency.
func (h *harness) calloutCheck(in EgressRequest) (EgressVerdict, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), coldLeaderBudget)
	defer cancel()
	start := time.Now()
	v, err := h.client.CheckEgress(ctx, in)
	return v, time.Since(start), err
}

var freshGit = Actor{Atespace: "dc-eng", UID: "caa20383-acf7-4766-954d-b2f9871ed97e"}

// cloneAnswered checks a fresh actor's HTTPS clone (its registration
// lookup, GET info/refs, then POST git-upload-pack): answered clear, at once.
func (h *harness) cloneAnswered(when string) {
	h.t.Helper()
	h.otherCall()
	for _, m := range []string{"GET", "POST"} {
		v, took, err := h.calloutCheck(EgressRequest{Actor: freshGit, Name: "p2b-git1", Host: "github.com", Method: m})
		if err != nil || v.Deny || v.Stale {
			h.t.Fatalf("%s: fresh actor %s github.com: %+v %v after %s, want a clear answer (IB5: chain_unchecked timeout at 256 ms)",
				when, m, v, err, took)
		}
		if took > coldLeaderBudget/2 {
			h.t.Fatalf("%s: fresh actor %s answered after %s, want well inside the %s send budget", when, m, took, coldLeaderBudget)
		}
	}
}

// The first clear check comes 75 s after the leader started.
func TestFirstCloneLongAfterLeaderStartGAP0601(t *testing.T) {
	h := coldLeader(t)
	h.advance(75 * time.Second)
	h.cloneAnswered("75 s after the leader started")
}

// The IB5 sequence: after the restart the leader's only chain traffic is a
// hit (the S2 send refused chain_egress at 11:12:28), then a fresh actor's
// clone 41 s later (11:13:09).
func TestFirstCloneAfterAHitGAP0601(t *testing.T) {
	h := coldLeader(t)
	h.advance(30 * time.Second)
	h.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 1))
	h.advance(time.Second)
	if v, _, err := h.calloutCheck(EgressRequest{Actor: actorA, Name: "p2b-ldr", Host: "github.com", Method: "POST"}); err != nil || !v.Deny {
		t.Fatalf("S2 send after the secret read: %+v %v, want chain_egress", v, err)
	}
	h.advance(41 * time.Second)
	h.cloneAnswered("41 s after a hit")
}

// The S2 property stays: a clear send soon after the leader is back is
// refused (unchecked), a hit is answered at once, and a clear send is
// answered once the grace is over.
func TestSendSoonAfterTheLeaderIsBackStillRefusedGAP0601(t *testing.T) {
	h := coldLeader(t)
	h.otherCall()
	h.advance(6 * time.Second)
	post := EgressRequest{Actor: actorB, Name: "b", Host: "github.com", Method: "POST"}
	if v, took, err := h.calloutCheck(post); err == nil {
		t.Fatalf("clear send 6 s after the leader is back: %+v after %s, want unchecked (refused by the callout)", v, took)
	}
	h.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 1))
	h.advance(time.Second)
	if v, _, err := h.calloutCheck(EgressRequest{Actor: actorA, Name: "a", Host: "github.com", Method: "POST"}); err != nil || !v.Deny {
		t.Fatalf("hit within the grace: %+v %v", v, err)
	}
	h.advance(15 * time.Second)
	if v, _, err := h.calloutCheck(post); err != nil || v.Deny {
		t.Fatalf("clear send 22 s after the leader is back: %+v %v", v, err)
	}
}

// --- consolidated from gap0601_test.go ---

// GAP-0601 (review round 2): a secret read a gateway could not record while
// no leader answered reaches the new leader only on the note queue's next
// try. Within StartGrace of its first egress check, the leader answers a
// clear check unavailable, so the callout refuses a send; a hit is answered.
func TestEgressStartGraceGAP0601(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, t.TempDir(), Options{StartGrace: 15 * time.Second})
	in := EgressRequest{Actor: actorA, Host: "example.com", Method: "POST"}
	_, err := h.svc.Egress(ctx, in)
	var we *leader.WireError
	if !errors.Is(err, errStarting) || !errors.As(err, &we) || we.Code != leader.CodeUnavailable {
		t.Fatalf("first check, clear: want errStarting (unavailable), got %v", err)
	}
	h.advance(10 * time.Second)
	if _, err := h.svc.Egress(ctx, in); !errors.Is(err, errStarting) {
		t.Fatalf("10 s in, clear: want errStarting, got %v", err)
	}
	// The note arrives as a secret read: a hit is answered within the grace.
	h.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 1))
	h.advance(time.Second)
	if v, err := h.svc.Egress(ctx, in); err != nil || !v.Deny {
		t.Fatalf("hit within the grace: %+v %v", v, err)
	}
	// Past the grace: answered as usual.
	h2 := newHarness(t, t.TempDir(), Options{StartGrace: 15 * time.Second})
	_, _ = h2.svc.Egress(ctx, in)
	h2.advance(16 * time.Second)
	if v, err := h2.svc.Egress(ctx, in); err != nil || v.Deny {
		t.Fatalf("past the grace: %+v %v", v, err)
	}
	// A detection under the alert action is answered within the grace.
	h4 := newHarness(t, t.TempDir(), Options{StartGrace: 15 * time.Second, EgressAction: EgressAlert})
	h4.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 1))
	h4.advance(time.Second)
	if v, err := h4.svc.Egress(ctx, in); err != nil || v.Deny || len(v.Detected) == 0 {
		t.Fatalf("alert action, detection within the grace: %+v %v", v, err)
	}
	// No grace (the zero value): answered at once.
	h3 := newHarness(t, t.TempDir(), Options{})
	if v, err := h3.svc.Egress(ctx, in); err != nil || v.Deny {
		t.Fatalf("no grace: %+v %v", v, err)
	}
}

// --- consolidated from gap0642_born_test.go ---

// GAP-0642: right after a rollout restart of the gateway, leader, callout
// and controller, `run --clone` failed in 5 of 6 cycles with the network
// guard's 503. The new leader answered every clear egress check
// unavailable for its start grace (GAP-0601), and the callout refuses an
// unchecked check under a fail-closed chain mode. The grace waits for a
// gateway's note of a tool step it could not record while no leader
// answered. An actor registered in this leader term, not a fork, did not
// exist then, so its first clone is answered at once. An older actor, a fork
// and an actor with no registration still wait.
func TestGAP0642ActorBornInTheTermSkipsTheStartGrace(t *testing.T) {
	ctx := context.Background()
	get := EgressRequest{Actor: actorB, Name: "b", Host: "github.com", Method: "GET"}
	type bornFn = func(context.Context, string, string) (bool, string, error)
	for _, tc := range []struct {
		name    string
		born    bornFn
		answers bool
	}{
		// The leader's own state says it registered the actor in its term
		// (GAP-1148: no clock of another node is compared).
		{"registered in this term", func(context.Context, string, string) (bool, string, error) { return true, "", nil }, true},
		{"registered before this term (loaded at start)", func(context.Context, string, string) (bool, string, error) { return false, "", nil }, false},
		{"a fork registered in the term", func(context.Context, string, string) (bool, string, error) { return true, "parent-uid", nil }, false},
		{"the registration read fails", func(context.Context, string, string) (bool, string, error) {
			return true, "", errors.New("store down")
		}, false},
		{"no Born (rel behaviour)", nil, false},
	} {
		h := coldLeader(t)
		h.svc.Leading()
		if tc.born != nil {
			h.svc.opts.Born = tc.born
		}
		h.advance(2 * time.Second)
		for _, m := range []string{"GET", "POST"} {
			req := get
			req.Method = m
			v, err := h.svc.Egress(ctx, req)
			switch {
			case tc.answers && (err != nil || v.Deny):
				t.Errorf("%s %s: want a clear answer inside the grace, got %+v %v", tc.name, m, v, err)
			case !tc.answers && !errors.Is(err, errStarting):
				t.Errorf("%s %s: want errStarting inside the grace, got %+v %v", tc.name, m, v, err)
			}
		}
	}
}

// --- consolidated from gap0848_lookup_test.go ---

// rel-1-0-10:GAP-0848 on Substrate: the leader's intent store is an
// intentstore.Reader, so the tool-result judges get the turn's request. A
// lookup records nothing, finds only the verified actor's own context (never
// another actor's under the same key, nor another judge role's), finds a
// --task actor's task, and a call that is not an actor's reads the fallback.
func TestIntentStoreLookupOnTheLeader(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	type ctxKey struct{}
	actorOf := func(ctx context.Context) (Actor, bool) { a, ok := ctx.Value(ctxKey{}).(Actor); return a, ok }
	limits := intentstore.Limits{MaxSessions: 4, MaxPrior: 4, TTL: time.Minute}
	store := &IntentStore{Client: h.client, Namespace: "judge", ActorOf: actorOf, Fallback: intentstore.NewProcess(limits)}
	reader := asReader(t, store)
	ctxA := context.WithValue(context.Background(), ctxKey{}, actorA)
	if _, found, err := reader.Lookup(ctxA, "k1"); err != nil || found {
		t.Fatalf("empty store: found=%v err=%v", found, err)
	}
	if err := store.ObservePrompt(ctxA, "k1", "deploy the web app"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendToolCall(ctxA, "k1", intentstore.ToolCall{Tool: "Read", Args: "README"}); err != nil {
		t.Fatal(err)
	}
	snap, found, err := reader.Lookup(ctxA, "k1")
	if err != nil || !found || snap.UserIntent != "deploy the web app" || len(snap.Prior) != 1 {
		t.Fatalf("lookup %+v found=%v err=%v", snap, found, err)
	}
	// Recording nothing: the next call finds only the one earlier call.
	if snap, _ := store.AppendToolCall(ctxA, "k1", intentstore.ToolCall{Tool: "Bash", Args: "make"}); len(snap.Prior) != 1 {
		t.Fatalf("Lookup recorded a call: %+v", snap)
	}
	// Another actor with the same session key, and another judge role of
	// the same actor, see nothing of actor A's request.
	ctxB := context.WithValue(context.Background(), ctxKey{}, actorB)
	if snap, found, err := reader.Lookup(ctxB, "k1"); err != nil || found || snap.UserIntent != "" {
		t.Fatalf("actor B read actor A's context: %+v found=%v err=%v", snap, found, err)
	}
	decision := asReader(t, &IntentStore{Client: h.client, Namespace: "decision", ActorOf: actorOf, Fallback: intentstore.NewProcess(limits)})
	if snap, found, _ := decision.Lookup(ctxA, "k1"); found || snap.UserIntent != "" {
		t.Fatalf("another judge role read the context: %+v", snap)
	}
	// A --task actor's task is its request before any prompt.
	if err := h.client.PutTask(context.Background(), actorB, "fix the flaky test in pkg/foo"); err != nil {
		t.Fatal(err)
	}
	if snap, found, err := reader.Lookup(ctxB, "k2"); err != nil || !found || snap.UserIntent != "fix the flaky test in pkg/foo" {
		t.Fatalf("task lookup %+v found=%v err=%v", snap, found, err)
	}
	// A host call reads the fallback.
	if err := store.ObservePrompt(context.Background(), "host", "local"); err != nil {
		t.Fatal(err)
	}
	if snap, found, err := reader.Lookup(context.Background(), "host"); err != nil || !found || snap.UserIntent != "local" {
		t.Fatalf("fallback lookup %+v found=%v err=%v", snap, found, err)
	}
	// A fallback without Reader finds nothing; no fallback is an error.
	noRead := asReader(t, &IntentStore{Client: h.client, ActorOf: actorOf, Fallback: storeOnly{intentstore.NewProcess(limits)}})
	if _, found, err := noRead.Lookup(context.Background(), "host"); err != nil || found {
		t.Fatalf("fallback without Reader: found=%v err=%v", found, err)
	}
	if _, _, err := asReader(t, &IntentStore{Client: h.client, ActorOf: actorOf}).Lookup(context.Background(), "host"); err == nil {
		t.Fatal("a host lookup without a fallback did not fail")
	}
}

// With the leader down, a judge's lookup gives up in about a second
// (intentLookupTimeout), not after the gateway leader client's 45 s retry
// window (Retry zero), and finds nothing.
func TestIntentStoreLookupLeaderDownGivesUpPromptly(t *testing.T) {
	srv := httptest.NewServer(nil)
	url, hc := srv.URL, srv.Client()
	srv.Close() // the leader refuses connections from now on
	type ctxKey struct{}
	actorOf := func(ctx context.Context) (Actor, bool) { a, ok := ctx.Value(ctxKey{}).(Actor); return a, ok }
	store := &IntentStore{Client: &Client{Leader: &leader.Client{BaseURL: url, HTTP: hc}}, Namespace: "judge", ActorOf: actorOf}
	start := time.Now()
	snap, found, err := store.Lookup(context.WithValue(context.Background(), ctxKey{}, actorA), "k1")
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("lookup with the leader down took %s, want about %s", elapsed, intentLookupTimeout)
	}
	if err == nil || found || snap.UserIntent != "" {
		t.Fatalf("lookup with the leader down: %+v found=%v err=%v", snap, found, err)
	}
}

// asReader is s as an intentstore.Reader, the interface the tool-result
// judges assert (LLMJudge.sessionUserIntent).
func asReader(t *testing.T, s intentstore.Store) intentstore.Reader {
	t.Helper()
	reader, ok := s.(intentstore.Reader)
	if !ok {
		t.Fatalf("%T is not an intentstore.Reader: the tool-result judges get no user request", s)
	}
	return reader
}

// storeOnly hides the Reader of a store.
type storeOnly struct{ s intentstore.Store }

func (o storeOnly) ObservePrompt(ctx context.Context, key, intent string) error {
	return o.s.ObservePrompt(ctx, key, intent)
}

func (o storeOnly) AppendToolCall(ctx context.Context, key string, call intentstore.ToolCall) (intentstore.Snapshot, error) {
	return o.s.AppendToolCall(ctx, key, call)
}

func (o storeOnly) Reset(ctx context.Context, key string) error { return o.s.Reset(ctx, key) }

// --- consolidated from hookpath_gap0179_test.go ---

func (h *harness) prepare(actor Actor, p guardrail.ToolChainProjection, inv string) {
	h.t.Helper()
	id, fp := eventID(h.t)
	r, err := h.bind(actor, ScopeActor, "s1").PreparePending(context.Background(), audit.ToolChainPreparePendingInput{
		ToolInvocationDigest: inv, PreSemanticEventID: id, PreInputFingerprint: fp,
		RulesetFingerprint: ruleset, Projection: p})
	if err != nil || r.Status != audit.ToolChainPendingPrepared {
		h.t.Fatalf("prepare: %+v err=%v", r, err)
	}
}

func (h *harness) resolve(actor Actor, inv string, outcome audit.ToolChainPendingOutcome) {
	h.t.Helper()
	id, fp := eventID(h.t)
	r, err := h.bind(actor, ScopeActor, "s1").ResolvePending(context.Background(), audit.ToolChainResolvePendingInput{
		ToolInvocationDigest: inv, Outcome: outcome, RulesetFingerprint: ruleset,
		TerminalSemanticEventID: id, TerminalInputFingerprint: fp})
	if err != nil || r.Status != audit.ToolChainPendingResolved {
		h.t.Fatalf("resolve: %+v err=%v", r, err)
	}
}

// promote is a successful structured action: prepare, then resolve.
func (h *harness) promote(actor Actor, p guardrail.ToolChainProjection, inv string) {
	h.t.Helper()
	h.prepare(actor, p, inv)
	h.advance(time.Second)
	h.resolve(actor, inv, audit.ToolChainPendingOutcomeSuccess)
}

func (h *harness) egress(actor Actor) (EgressVerdict, error) {
	return h.svc.Egress(context.Background(), EgressRequest{Actor: actor, Host: "example.com", Method: "POST"})
}

// settle waits for the worker's queued jobs.
func (h *harness) settle() {
	h.svc.egress.stop()
	h.svc.startEgressWorker()
}

func secretRead(t *testing.T) guardrail.ToolChainProjection {
	return projection(t, guardrail.ToolChainSecretReadThenEgress, 1)
}

func TestPromotedSecretReadRefusesTheFirstEgressGAP0179(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	h.promote(actorA, secretRead(t), strings.Repeat("c", 64))
	h.advance(time.Second)
	for i := 1; i <= 2; i++ {
		if v, err := h.egress(actorA); err != nil || !v.Deny || v.Rule != guardrail.ToolChainSecretReadThenEgress {
			t.Fatalf("egress %d after a promoted secret read: %+v %v", i, v, err)
		}
		h.settle()
	}
	// Another actor is not touched.
	if v, err := h.egress(actorB); err != nil || v.Deny {
		t.Fatalf("other actor: %+v %v", v, err)
	}
}

// A secret read counts from its PreToolUse: `curl -d @~/.aws/credentials`
// sends while it runs, before PostToolUse. A failed read never armed the
// chain, so its egress passes once the failure resolves.
func TestPreparedSecretReadCountsWhileItRunsGAP0179(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	inv := strings.Repeat("a", 64)
	h.prepare(actorA, secretRead(t), inv)
	h.advance(time.Second)
	if v, err := h.egress(actorA); err != nil || !v.Deny {
		t.Fatalf("egress while the read runs: %+v %v", v, err)
	}
	h.resolve(actorA, inv, audit.ToolChainPendingOutcomeFailure)
	if v, err := h.egress(actorA); err != nil || v.Deny {
		t.Fatalf("egress after a failed read: %+v %v", v, err)
	}
	// A pending read past its expiry no longer counts.
	h.prepare(actorA, secretRead(t), strings.Repeat("b", 64))
	h.work(actorA, guardrail.ToolChainMaxHorizon+time.Minute)
	if v, err := h.egress(actorA); err != nil || v.Deny {
		t.Fatalf("egress after the pending read expired: %+v %v", v, err)
	}
}

// An exact transport replay (the same semantic event) is one event in the
// store and in the memo: replays never age the secret read out.
func TestReplayedObserveDoesNotAgeTheChainGAP0179(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	h.hook(actorA, "s1", secretRead(t))
	h.advance(time.Second)
	id, fp := eventID(t)
	in := audit.ToolChainObserveInput{SemanticEventID: id, InputFingerprint: fp, RulesetFingerprint: ruleset,
		Projection: projection(t, reverseShell, 1), DenyEligible: true}
	b, err := h.client.Bind(actorA, ScopeActor, "claudecode", "s1", "PreToolUse")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		if _, err := b.Observe(context.Background(), in); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	if v, err := h.egress(actorA); err != nil || !v.Deny {
		t.Fatalf("after 9 replays of one event: %+v %v", v, err)
	}
	// Eight distinct events do age it out, as in the store.
	for i := 0; i < 8; i++ {
		h.advance(time.Second)
		h.hook(actorA, "s1", projection(t, reverseShell, 1))
	}
	if v, err := h.egress(actorA); err != nil || v.Deny {
		t.Fatalf("after 8 distinct events: %+v %v", v, err)
	}
}

// Refused egress attempts sent nothing, so they are not egress steps:
// retrying never ages the secret read out of its event window.
func TestRefusedEgressDoesNotAgeTheChain(t *testing.T) {
	h := newHarness(t, t.TempDir(), Options{})
	h.promote(actorA, secretRead(t), strings.Repeat("e", 64))
	for i := 1; i <= 12; i++ {
		h.advance(time.Second)
		if v, err := h.egress(actorA); err != nil || !v.Deny {
			t.Fatalf("attempt %d: %+v %v", i, v, err)
		}
		h.settle()
	}
}

// A fork child's first egress, before any hook of its own, is checked
// against the parent's promoted read; and after the child's store opens
// (its first hook), against the copied windows.
func TestForkChildFirstEgressAfterParentsPromotedReadGAP0179(t *testing.T) {
	parents := map[string]string{actorB.UID: actorA.UID}
	h := newHarness(t, t.TempDir(), Options{ParentOf: func(_ context.Context, _, uid string) (string, error) {
		return parents[uid], nil
	}})
	h.promote(actorA, secretRead(t), strings.Repeat("f", 64))
	h.advance(time.Second)
	if v, err := h.egress(actorB); err != nil || !v.Deny {
		t.Fatalf("fork child, first egress: %+v %v", v, err)
	}
	h.settle()
	h.hook(actorB, "s1", projection(t, reverseShell, 1))
	if v, err := h.egress(actorB); err != nil || !v.Deny {
		t.Fatalf("fork child after its first hook: %+v %v", v, err)
	}
}

// A new leader on the volume answers from the saved memo: the promoted or
// observed secret read, with or without an egress before the restart.
func TestSecretReadSurvivesFailoverGAP0179(t *testing.T) {
	for _, tc := range []struct {
		name             string
		promoted, egress bool
	}{{"promoted", true, false}, {"promoted after an egress", true, true}, {"observed", false, false}, {"observed after an egress", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			h := newHarness(t, dir, Options{})
			if tc.promoted {
				h.promote(actorA, secretRead(t), strings.Repeat("9", 64))
			} else {
				h.hook(actorA, "s1", secretRead(t))
			}
			h.advance(time.Second)
			if tc.egress {
				if v, err := h.egress(actorA); err != nil || !v.Deny {
					t.Fatalf("leader 1: %+v %v", v, err)
				}
			}
			h.srv.Close()
			_ = h.svc.Close()
			h2 := newHarness(t, dir, Options{})
			h2.advance(10 * time.Second)
			for i := 1; i <= 2; i++ {
				if v, err := h2.egress(actorA); err != nil || !v.Deny {
					t.Fatalf("new leader, egress %d: %+v %v", i, v, err)
				}
				h2.settle()
			}
		})
	}
}

// --- consolidated from seed_gap0564_test.go ---

// readinessGeneration is the readiness write count of an actor's store: one
// per audit store open of it. A store migrated in place has been opened
// once; a copy of the seed carries the seed's open too.
func readinessGeneration(t *testing.T, path string) int64 {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int64
	if err := db.QueryRow(`SELECT verification_generation FROM observability_store_readiness WHERE id = 1`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestSubstrateGAP0564NewActorStoreIsASeedCopy: substrate-1 GAP-0564. A new
// actor's chain store is a copy of the store the leader migrated once, not a
// store that runs every audit migration again (50 of those at once kept J43's
// first chain calls waiting up to 15 s). The copy is a working store, a
// store that exists is never replaced, and the seed is gone when the leader
// closes.
func TestSubstrateGAP0564NewActorStoreIsASeedCopy(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, Options{})
	h.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 1))
	h.hook(actorB, "s1", projection(t, reverseShell, 1))
	seeds, err := filepath.Glob(filepath.Join(dir, "chains", ".seed", "seed-*", "store.db"))
	if err != nil || len(seeds) != 1 {
		t.Fatalf("seed stores %v err=%v, want one", seeds, err)
	}
	h.advance(time.Second)
	if v, err := h.egress(actorA); err != nil || !v.Deny {
		t.Fatalf("a seeded store keeps the chain: %+v %v", v, err)
	}
	if v, err := h.egress(actorB); err != nil || v.Deny {
		t.Fatalf("the other seeded store: %+v %v", v, err)
	}
	h.srv.Close()
	if err := h.svc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(seeds[0])); !os.IsNotExist(err) {
		t.Fatalf("the seed folder outlived the leader: %v", err)
	}
	for _, a := range []Actor{actorA, actorB} {
		if n := readinessGeneration(t, filepath.Join(dir, "chains", a.Atespace, a.UID+".db")); n != 2 {
			t.Fatalf("%s: store opened %d times, want 2 (the seed's open and its own): the store was migrated in place", a.UID, n)
		}
	}
	// A new leader on the same volume opens the stores as they are.
	n := newHarness(t, dir, Options{})
	n.now = h.clock()
	if v, err := n.egress(actorA); err != nil || !v.Deny {
		t.Fatalf("a new leader: %+v %v", v, err)
	}
}

// TestSubstrateGAP0564SeedFailureMigratesInPlace: when the seed can't be
// made, a new actor's store is migrated in place as before.
func TestSubstrateGAP0564SeedFailureMigratesInPlace(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, Options{})
	// A file where the seed folder goes: the seed can't be made.
	if err := os.WriteFile(filepath.Join(dir, "chains", ".seed"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.hook(actorA, "s1", projection(t, guardrail.ToolChainSecretReadThenEgress, 1))
	h.advance(time.Second)
	if v, err := h.egress(actorA); err != nil || !v.Deny {
		t.Fatalf("an actor whose store was migrated in place: %+v %v", v, err)
	}
}
