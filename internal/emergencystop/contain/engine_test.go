// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

func claudeTree() []Proc {
	return []Proc{
		claude(10, 2, 100),
		proc(11, 10, "bash", "/bin/bash", "bash -c build", 110),
		proc(12, 11, "make", "/usr/bin/make", "make", 120),
	}
}

func joinOps(ops []string) string { return strings.Join(ops, ",") }

func TestContainFreezesTopDownAndResumesBottomUp(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)

	rep, err := e.Sweep(context.Background(), containAll())
	if err != nil {
		t.Fatal(err)
	}
	if got := joinOps(h.opsOf("freeze")); got != "10,11,12" {
		t.Fatalf("freeze order %s, want parents before children 10,11,12", got)
	}
	if rep.Totals().Frozen != 3 || rep.Contained != 3 || rep.Rounds != 2 {
		t.Fatalf("report %+v", rep)
	}
	entries, err := e.Ledger.Load()
	if err != nil || len(entries) != 3 {
		t.Fatalf("ledger %v %v", entries, err)
	}
	for _, en := range entries {
		if en.DirectiveID != "es-contain-all" || en.Epoch != 7 || en.Connector != "claudecode" || en.FrozenAt == "" {
			t.Fatalf("entry %+v", en)
		}
	}

	// A second sweep finds nothing new: no new freeze, SIGSTOP re-asserted.
	h.ops = nil
	rep, _ = e.Sweep(context.Background(), containAll())
	if rep.Totals().Frozen != 0 || rep.Reasserted != 3 || rep.Activity() {
		t.Fatalf("steady sweep %+v", rep)
	}

	// Release: resume children before parents and clear the ledger.
	h.ops = nil
	rep, _ = e.Sweep(context.Background(), nil)
	if got := joinOps(h.opsOf("resume")); got != "12,11,10" {
		t.Fatalf("resume order %s, want bottom-up 12,11,10", got)
	}
	if rep.Totals().Resumed != 3 || rep.Contained != 0 {
		t.Fatalf("release report %+v", rep)
	}
	if _, err := os.Stat(e.Ledger.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ledger should be removed after full release: %v", err)
	}
}

func TestResumeNeverSignalsAReusedPID(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)
	if _, err := e.Sweep(context.Background(), containAll()); err != nil {
		t.Fatal(err)
	}
	// PID 11 exits and is recycled by an unrelated process; PID 12 exits.
	h.add(proc(11, 1, "postgres", "/usr/bin/postgres", "postgres", 999))
	h.mu.Lock()
	delete(h.procs, 12)
	h.mu.Unlock()
	h.ops = nil

	rep, _ := e.Sweep(context.Background(), nil)
	if got := joinOps(h.opsOf("resume")); got != "10" {
		t.Fatalf("resumed %s; only the still-verified pid 10 may be resumed", got)
	}
	if rep.Totals().Stale != 2 || rep.Contained != 0 {
		t.Fatalf("report %+v", rep)
	}
}

func TestFreezeSweepCatchesForkRace(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100))
	h.onList = func(h *fakeHost, call int) {
		if call == 2 { // the root forked while being stopped
			h.add(proc(11, 10, "node", "/usr/bin/node", "node worker.js", 110))
		}
	}
	e := newEngine(t, h, &fakeClock{now: testNow})
	rep, _ := e.Sweep(context.Background(), containAll())
	if got := joinOps(h.opsOf("freeze")); got != "10,11" {
		t.Fatalf("freeze %s", got)
	}
	if rep.Rounds != 3 {
		t.Fatalf("rounds %d, want 3 (freeze, catch child, agree)", rep.Rounds)
	}
}

func TestFreezeRoundsAreBounded(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100))
	next := 11
	h.onList = func(h *fakeHost, call int) { // a fork bomb: a new child on every listing
		h.add(proc(next, 10, "sh", "/bin/sh", "sh", 100+next))
		next++
	}
	e := newEngine(t, h, &fakeClock{now: testNow})
	rep, _ := e.Sweep(context.Background(), containAll())
	if rep.Rounds != MaxFreezeRounds {
		t.Fatalf("rounds %d, want cap %d", rep.Rounds, MaxFreezeRounds)
	}
}

func TestSignalCapPerSweep(t *testing.T) {
	var procs []Proc
	for i := 0; i < 300; i++ {
		procs = append(procs, claude(1000+i, 2, 100+i))
	}
	h := newFakeHost(procs...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	rep, _ := e.Sweep(context.Background(), containAll())
	if n := len(h.opsOf("freeze")); n != MaxSignalsPerSweep {
		t.Fatalf("signals %d, want cap %d", n, MaxSignalsPerSweep)
	}
	if !rep.Capped || rep.Signals != MaxSignalsPerSweep || rep.Contained != MaxSignalsPerSweep {
		t.Fatalf("report %+v", rep)
	}
	found := false
	for _, row := range rep.Rows() {
		if row.Outcome == OutcomeCapped {
			found = true
		}
	}
	if !found {
		t.Fatal("capped sweep must report a capped row")
	}
	// The next sweep finishes the remaining 44.
	h.ops = nil
	rep, _ = e.Sweep(context.Background(), containAll())
	if rep.Totals().Frozen != 44 || rep.Contained != 300 {
		t.Fatalf("second sweep %+v", rep)
	}
}

func terminateAll() *emergencystop.Snapshot {
	return snapOf(9, directive("es-term", emergencystop.ModeTerminate, allScope()))
}

func TestTerminateGraceThenFreezeAndKill(t *testing.T) {
	polite := claude(10, 2, 100)
	stubborn := proc(20, 2, "codex", "/usr/local/bin/codex", "codex", 200)
	child := proc(21, 20, "bash", "/bin/bash", "bash", 210)
	h := newFakeHost(polite, stubborn, child)
	h.exitOnTerm[10] = true
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)
	e.TerminateGrace = 3 * time.Second

	rep, err := e.Sweep(context.Background(), terminateAll())
	if err != nil {
		t.Fatal(err)
	}
	if got := joinOps(h.opsOf("terminate")); got != "10,20" {
		t.Fatalf("SIGTERM %s, want the roots only", got)
	}
	if elapsed := clock.Now().Sub(testNow); elapsed < 3*time.Second || elapsed > 4*time.Second {
		t.Fatalf("grace waited %v, want ~3s", elapsed)
	}
	if got := joinOps(h.opsOf("freeze")); got != "20,21" {
		t.Fatalf("freeze-sweep %s, want survivors top-down", got)
	}
	if got := joinOps(h.opsOf("kill")); got != "20,21" {
		t.Fatalf("kill %s", got)
	}
	tot := rep.Totals()
	if tot.Terminated != 1 || tot.Killed != 2 || rep.Contained != 0 {
		t.Fatalf("report %+v totals %+v", rep, tot)
	}
}

func TestTerminateGraceEndsEarlyWhenRootsExit(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100))
	h.exitOnTerm[10] = true
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)
	e.TerminateGrace = 30 * time.Second
	rep, _ := e.Sweep(context.Background(), terminateAll())
	if clock.Now().Sub(testNow) > time.Second {
		t.Fatalf("grace should end once every root exited, waited %v", clock.Now().Sub(testNow))
	}
	if rep.Totals().Terminated != 1 || len(h.opsOf("kill")) != 0 {
		t.Fatalf("report %+v kills %v", rep, h.opsOf("kill"))
	}
}

func TestTerminateWithoutSIGTERMSkipsGrace(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	h.termUnsupported, h.nonIdempotent = true, true // Windows
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)
	rep, _ := e.Sweep(context.Background(), terminateAll())
	if clock.Now() != testNow {
		t.Fatalf("no SIGTERM was delivered, so no grace: waited %v", clock.Now().Sub(testNow))
	}
	if got := joinOps(h.opsOf("kill")); got != "10,11,12" || rep.Totals().Killed != 3 {
		t.Fatalf("kill %s report %+v", got, rep)
	}
}

func TestTerminateKillsTreesAnEarlierContainFroze(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	if _, err := e.Sweep(context.Background(), containAll()); err != nil {
		t.Fatal(err)
	}
	h.ops = nil
	both := snapOf(8,
		directive("es-contain-all", emergencystop.ModeContain, allScope()),
		directive("es-term", emergencystop.ModeTerminate, allScope()))
	rep, _ := e.Sweep(context.Background(), both)
	if len(h.opsOf("terminate")) != 0 {
		t.Fatalf("a frozen root cannot act on SIGTERM; got %v", h.opsOf("terminate"))
	}
	if got := joinOps(h.opsOf("kill")); got != "10,11,12" || rep.Contained != 0 {
		t.Fatalf("kill %s contained %d", got, rep.Contained)
	}
}

func TestFailedKillStaysRecordedForResume(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100))
	h.failOps["kill:10"] = errors.New("EPERM")
	e := newEngine(t, h, &fakeClock{now: testNow})
	rep, _ := e.Sweep(context.Background(), terminateAll())
	if rep.Contained != 1 || rep.Totals().Failed != 1 {
		t.Fatalf("report %+v", rep)
	}
	h.ops = nil
	_, _ = e.Sweep(context.Background(), nil)
	if got := joinOps(h.opsOf("resume")); got != "10" {
		t.Fatalf("a frozen process whose kill failed must be resumed on release, got %q", got)
	}
}

func TestRespawnStormKeepsKillingAndCoalesces(t *testing.T) {
	h := newFakeHost()
	next := 100
	respawn := func() {
		h.add(claude(next, 2, next))
		next++
	}
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)
	var rep Report
	storms := 0
	for i := 0; i < 7; i++ {
		respawn()
		rep, _ = e.Sweep(context.Background(), terminateAll())
		if rep.Totals().Killed != 1 {
			t.Fatalf("sweep %d killed %d; enforcement never stops during a storm", i, rep.Totals().Killed)
		}
		for _, row := range rep.Rows() {
			if row.Outcome == OutcomeRespawnStorm {
				storms++
			}
		}
		clock.advance(10 * time.Second)
	}
	if !rep.Storm {
		t.Fatal("7 respawn kills of one (connector, owner) within 5 minutes must be a respawn storm")
	}
	if storms != 1 {
		t.Fatalf("respawn_storm rows %d within one minute, want 1 (coalesced)", storms)
	}
	clock.advance(StormWindow)
	if e.Storms.Active(clock.Now()) {
		t.Fatal("storm must clear after the window")
	}
}

func TestOneSweepOfManySessionsIsNotAStorm(t *testing.T) {
	var procs []Proc
	for i := 0; i < 8; i++ {
		procs = append(procs, claude(100+i, 2, 100+i))
	}
	h := newFakeHost(procs...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	rep, _ := e.Sweep(context.Background(), terminateAll())
	if rep.Storm {
		t.Fatal("eight concurrent sessions killed in one sweep are not a respawn storm")
	}
}

func TestInvalidStoreNeverResumes(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	if _, err := e.Sweep(context.Background(), containAll()); err != nil {
		t.Fatal(err)
	}
	h.ops = nil
	rep, _ := e.Sweep(context.Background(), emergencystop.InvalidSnapshot(8, "corrupt"))
	if len(h.ops) != 0 || rep.Contained != 3 || rep.Unavailable != UnavailableStateInvalid {
		t.Fatalf("invalid store must fail closed: ops %v report %+v", h.ops, rep)
	}
}

func TestLayerOffResumesAndSignalsNothingNew(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	if _, err := e.Sweep(context.Background(), containAll()); err != nil {
		t.Fatal(err)
	}
	h.add(claude(30, 2, 300))
	h.ops = nil
	e.Disabled = UnavailableLayerOff
	rep, _ := e.Sweep(context.Background(), containAll())
	if len(h.opsOf("freeze")) != 0 || rep.Totals().Resumed != 3 || rep.Unavailable != UnavailableLayerOff {
		t.Fatalf("ops %v report %+v", h.ops, rep)
	}
}

func TestExpiryResumes(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	clock := &fakeClock{now: testNow}
	e := newEngine(t, h, clock)
	ttl := directive("es-ttl", emergencystop.ModeContain, allScope())
	ttl.ExpiresAtUnix = testNow.Add(time.Hour).Unix()
	snap := snapOf(4, ttl)
	if _, err := e.Sweep(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Hour + time.Second)
	h.ops = nil
	rep, _ := e.Sweep(context.Background(), snap)
	if got := joinOps(h.opsOf("resume")); got != "12,11,10" || rep.Contained != 0 {
		t.Fatalf("expired stop must resume bottom-up: %s %+v", got, rep)
	}
}

func TestPartialReleaseKeepsOtherDirectivesFrozen(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100), proc(20, 2, "codex", "/usr/local/bin/codex", "codex", 200))
	e := newEngine(t, h, &fakeClock{now: testNow})
	snap := snapOf(5,
		directive("es-claude", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"claudecode"}}),
		directive("es-codex", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"codex"}}))
	if _, err := e.Sweep(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	h.ops = nil
	remaining := snapOf(6, directive("es-codex", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"codex"}}))
	rep, _ := e.Sweep(context.Background(), remaining)
	if got := joinOps(h.opsOf("resume")); got != "10" || rep.Contained != 1 {
		t.Fatalf("resume %s contained %d", got, rep.Contained)
	}
}

func TestUserScopedFreezeStaysCoveredByDirectiveID(t *testing.T) {
	h := newFakeHost(claude(10, 2, 100))
	e := newEngine(t, h, &fakeClock{now: testNow})
	snap := snapOf(5, directive("es-alice", emergencystop.ModeContain,
		emergencystop.Scope{Users: []emergencystop.UserSelector{{Name: "alice"}}}))
	if _, err := e.Sweep(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	h.ops = nil
	rep, _ := e.Sweep(context.Background(), snap)
	if len(h.opsOf("resume")) != 0 || rep.Contained != 1 {
		t.Fatalf("a name-scoped stop must not resume while engaged: %v", h.ops)
	}
}

func TestSweepsAreSerialized(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	unlock, err := acquireLock(context.Background(), e.Ledger.Path+".lock", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	e.LockTimeout = 50 * time.Millisecond
	if _, err := e.Sweep(context.Background(), containAll()); !errors.Is(err, ErrBusy) {
		t.Fatalf("err %v, want ErrBusy", err)
	}
	if len(h.ops) != 0 {
		t.Fatal("a busy sweep must not signal")
	}
}

func TestCorruptLedgerIsMovedAside(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	if err := os.WriteFile(e.Ledger.Path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ := e.Sweep(context.Background(), containAll())
	if len(rep.Warnings) == 0 || rep.Contained != 3 {
		t.Fatalf("report %+v", rep)
	}
	matches, _ := os.ReadDir(strings.TrimSuffix(e.Ledger.Path, "/contained.json"))
	aside := false
	for _, m := range matches {
		if strings.HasPrefix(m.Name(), "contained.json.corrupt-") {
			aside = true
		}
	}
	if !aside {
		t.Fatal("corrupt ledger must be kept aside as evidence")
	}
}

func TestReportRowsAreZeroPII(t *testing.T) {
	h := newFakeHost(claudeTree()...)
	e := newEngine(t, h, &fakeClock{now: testNow})
	rep, _ := e.Sweep(context.Background(), containAll())
	rows := rep.Rows()
	if len(rows) != 1 || rows[0].Outcome != OutcomeFrozen || rows[0].Count != 3 || rows[0].Connector != "claudecode" ||
		rows[0].Layer != emergencystop.LayerProcess || rows[0].Epoch != 7 || rows[0].DirectiveID != "es-contain-all" {
		t.Fatalf("rows %+v", rows)
	}
	for _, r := range rows {
		if strings.Contains(r.Summary, "alice") || strings.Contains(r.Summary, strconv.Itoa(1001)) {
			t.Fatalf("summary leaks an account: %q", r.Summary)
		}
	}
}
