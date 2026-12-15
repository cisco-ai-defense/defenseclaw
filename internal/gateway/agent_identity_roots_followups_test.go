// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
)

func openRootsTestStore(t *testing.T) *inventory.InventoryStore {
	t.Helper()
	store, err := inventory.NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func claimedRootRow(t *testing.T, store *inventory.InventoryStore, agentID, hint string) (inventory.AgentIdentityRecord, []inventory.AgentIdentityRecord) {
	t.Helper()
	rows, _, err := store.ListAgentIdentities(context.Background(), inventory.AgentIdentityFilter{AgentIDs: []string{agentID}})
	if err != nil {
		t.Fatal(err)
	}
	key := agentidentity.NormalizeInstallFP(hint)
	for _, row := range rows {
		if row.RowKey().ClaimedRootKey == key {
			return row, rows
		}
	}
	return inventory.AgentIdentityRecord{}, rows
}

func newSteppedRecorder(start time.Time) (*agentIdentityRecorder, func(time.Duration)) {
	cur := start.UTC()
	r := newAgentIdentityRecorder()
	r.nowFn = func() time.Time { return cur }
	return r, func(d time.Duration) { cur = cur.Add(d) }
}

// r113:GAP-0003: after a gateway restart, a resumed session's hooks that name
// no config root stay on the claimed root inventory.db counted it on, and
// proxy traffic adds no default root to an agent that ran only claimed roots.
func TestAgentIdentityClaimedRootSurvivesGatewayRestart(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f1", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	claimed := facts
	claimed.InstallHint = "/home/a/codex-work"
	before := newAgentIdentityRecorder()
	before.observe(claimed, "s-work", true)
	if err := before.flush(ctx, store); err != nil {
		t.Fatal(err)
	}

	// The restarted gateway: a new recorder whose flusher starts on the store.
	after := newAgentIdentityRecorder()
	token := after.setStoreSource(func() *inventory.InventoryStore { return store }, func() string { return "" }, nil)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		after.runFlusher(runCtx, time.Hour, token)
	}()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for after.sessionClaimedRoot(facts.ID, "s-work", "") != claimed.InstallHint {
		if time.Now().After(deadline) {
			t.Fatal("after a restart the gateway does not know the claimed root of session s-work")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The session registry is empty after a restart, so the resumed session
	// is new to it.
	after.observe(after.withSessionRoot(facts, "s-work", ""), "s-work", true)
	after.observeTraffic(facts)
	if err := after.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	row, rows := claimedRootRow(t, store, facts.ID, claimed.InstallHint)
	if len(rows) != 1 || row.SessionsSeen != 1 {
		t.Fatalf("after a restart: rows %+v; want only the claimed root, still at 1 session", rows)
	}
}

// r113:GAP-0004: a claimed root the store evicted past
// inventory.MaxClaimedRootsPerAgent counts the session that brings it back,
// though the recorder had counted that session on it before.
func TestAgentIdentityEvictedClaimedRootCountsTheSessionThatBringsItBack(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f2", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	rootOf := func(i int) agentIdentityFacts {
		f := facts
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	r.observe(rootOf(0), "s-old", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	advance(time.Second)
	for i := 1; i <= inventory.MaxClaimedRootsPerAgent; i++ {
		r.observe(rootOf(i), fmt.Sprintf("s-%02d", i), true)
	}
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	if row, rows := claimedRootRow(t, store, facts.ID, rootOf(0).InstallHint); row.AgentID != "" || len(rows) == 0 || rows[0].DroppedRoots != 1 {
		t.Fatalf("root 00 not evicted as the oldest: %+v", rows)
	}
	advance(time.Second)
	r.observe(rootOf(0), "s-old", false)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	if row, rows := claimedRootRow(t, store, facts.ID, rootOf(0).InstallHint); row.SessionsSeen != 1 || row.LastSessionID != "s-old" {
		t.Fatalf("the root s-old brought back has %d sessions (last %q), want 1 (s-old): %+v", row.SessionsSeen, row.LastSessionID, rows)
	}
}

// A session that hooks while the write that evicts its root runs is counted
// on the row its hook made for the root; one that did not hook is not.
func TestAgentIdentityEvictedClaimedRootCountsAHookDuringTheWrite(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f3", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	rootOf := func(i int) agentIdentityFacts {
		f := facts
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC))
	r.observe(rootOf(0), "s-old", true)
	r.observe(rootOf(0), "s-quiet", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	advance(time.Second)
	for i := 1; i <= inventory.MaxClaimedRootsPerAgent; i++ {
		r.observe(rootOf(i), "", false)
	}
	batch, excluded, subagents, dropped, _ := r.take()
	// Advance the explicit clock so the during-write hook is strictly newer
	// than the batch roots without relying on wall-clock sleeps (M-TST-3).
	advance(time.Second)
	r.observe(rootOf(0), "s-old", false) // while the write runs
	evicted, err := store.UpsertAgentIdentityBatch(ctx, batch, excluded, subagents, dropped)
	if err != nil {
		t.Fatal(err)
	}
	want := inventory.AgentIdentityKey{AgentID: facts.ID, ClaimedRootKey: agentidentity.NormalizeInstallFP(rootOf(0).InstallHint)}
	if len(evicted) != 1 || evicted[0] != want {
		t.Fatalf("evicted %+v, want [%+v]", evicted, want)
	}
	r.endWrite(evicted)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	if row, rows := claimedRootRow(t, store, facts.ID, rootOf(0).InstallHint); row.SessionsSeen != 1 || row.LastSessionID != "s-old" {
		t.Fatalf("recreated root: %d sessions (last %q), want 1 (s-old): %+v", row.SessionsSeen, row.LastSessionID, rows)
	}
	if _, counted := r.rootSessions[facts.ID+"\x00"+want.ClaimedRootKey+"\x00s-quiet"]; counted {
		t.Fatal("a session of the evicted root that did not hook is still remembered as counted on it")
	}
}

// The restore at start keeps a root a hook named since the start, gives a
// session its newest stored root, fills only the room sessionRoots has, and
// creates no inventory.db.
func TestAgentIdentityWarmSessionRootsBounds(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f4", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	hinted := func(hint string) agentIdentityFacts {
		f := facts
		f.InstallHint = hint
		return f
	}
	w, advance := newSteppedRecorder(time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC))
	w.observe(hinted("/home/a/codex-a"), "s-1", true)
	w.observe(hinted("/home/a/codex-a"), "s-2", true)
	w.observe(facts, "s-default", true)
	if err := w.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	advance(time.Second)
	w.observe(hinted("/home/a/codex-b"), "s-2", false) // s-2 moved to codex-b last
	if err := w.flush(ctx, store); err != nil {
		t.Fatal(err)
	}

	r := newAgentIdentityRecorder()
	r.observe(hinted("/home/a/codex-live"), "s-1", true) // hooked before the restore ran
	r.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	if !r.warmSessionRoots(ctx) {
		t.Fatal("restore not done with a readable store")
	}
	for session, want := range map[string]string{"s-1": "/home/a/codex-live", "s-2": "/home/a/codex-b", "s-default": ""} {
		if got := r.sessionClaimedRoot(facts.ID, session, ""); got != want {
			t.Fatalf("session %s on root %q, want %q", session, got, want)
		}
	}
	if r.rootPresence[facts.ID] != rootPresenceDefault|rootPresenceClaimed {
		t.Fatalf("root presence %b, want default and claimed", r.rootPresence[facts.ID])
	}
	if len(r.sessionRootOrder) != len(r.sessionRoots) || r.sessionRootOrder[len(r.sessionRootOrder)-1] != subSessionKey(facts.ID, "s-1") {
		t.Fatalf("order %q: restored sessions must come before the live one", r.sessionRootOrder)
	}

	full := newAgentIdentityRecorder()
	for i := 0; i < agentIdentityRecorderMaxPending; i++ {
		full.rememberSessionRootLocked(facts.ID, fmt.Sprintf("live-%d", i), "/home/a/codex-live")
	}
	full.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	if !full.warmSessionRoots(ctx) || len(full.sessionRoots) != agentIdentityRecorderMaxPending || full.sessionClaimedRoot(facts.ID, "s-2", "") != "" {
		t.Fatalf("a full map took restored sessions: %d", len(full.sessionRoots))
	}

	dir := t.TempDir()
	none := newAgentIdentityRecorder()
	none.setStoreSource(func() *inventory.InventoryStore { return nil }, func() string { return dir }, nil)
	if !none.warmSessionRoots(ctx) {
		t.Fatal("no inventory.db: nothing to restore, but the restore is not done")
	}
	if _, err := os.Stat(filepath.Join(dir, "inventory.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the restore created inventory.db: %v", err)
	}
	unset := newAgentIdentityRecorder()
	if unset.warmSessionRoots(ctx) {
		t.Fatal("no store configured yet, but the restore reports done")
	}
}

// Review of #1557: a session that went from root A to B and back to A is
// restored on A after a restart, its newest root.
func TestAgentIdentityRestartRestoresTheNewestRootOfAMovedSession(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f5", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	a, b := facts, facts
	a.InstallHint, b.InstallHint = "/home/a/codex-a", "/home/a/codex-b"
	r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC))
	for i, f := range []agentIdentityFacts{a, b, a} {
		r.observe(f, "s-1", i == 0)
		if err := r.flush(ctx, store); err != nil {
			t.Fatal(err)
		}
		advance(time.Second)
	}
	if row, rows := claimedRootRow(t, store, facts.ID, a.InstallHint); row.SessionsSeen != 1 {
		t.Fatalf("root A counted s-1 %d times: %+v", row.SessionsSeen, rows)
	}
	after := newAgentIdentityRecorder()
	after.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	if !after.warmSessionRoots(ctx) {
		t.Fatal("restore not done")
	}
	if got := after.sessionClaimedRoot(facts.ID, "s-1", ""); got != a.InstallHint {
		t.Fatalf("after a restart s-1 is on %q, want its newest root %q", got, a.InstallHint)
	}
}

// Review of #1557: the restore runs before the API serves hooks, but if a
// rootless hook still counted a restored session on the default row first,
// the restore takes that count back; and it restores the agent's root
// presence even when a live hook already named the session's root.
func TestAgentIdentityWarmRepairsEarlyRootlessHookAndPresence(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f6", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	claimed := facts
	claimed.InstallHint = "/home/a/codex-work"
	w := newAgentIdentityRecorder()
	w.observe(claimed, "s-work", true)
	w.observe(facts, "s-default", true)
	if err := w.flush(ctx, store); err != nil {
		t.Fatal(err)
	}

	early := newAgentIdentityRecorder()
	early.observe(facts, "s-work", true) // rootless, before the restore
	early.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	if !early.warmSessionRoots(ctx) {
		t.Fatal("restore not done")
	}
	pending, _, _ := early.snapshot()
	if def := pending[inventory.AgentIdentityKey{AgentID: facts.ID}]; def.SessionsSeen != 0 || def.HasSession("s-work") {
		t.Fatalf("the default row keeps the claimed root's session after the restore: %+v", def)
	}
	if !early.warmSessionRoots(ctx) || len(early.sessionRootOrder) != 1 {
		t.Fatalf("a second restore ran again: %q", early.sessionRootOrder)
	}

	live := newAgentIdentityRecorder()
	live.observe(claimed, "s-work", false)
	live.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	live.warmSessionRoots(ctx)
	if live.rootPresence[facts.ID] != rootPresenceDefault|rootPresenceClaimed {
		t.Fatalf("presence %b after the restore, want the stored default root too", live.rootPresence[facts.ID])
	}
}

// Review of #1557: a session held during an evicting write that turns out to
// be a sub-agent's is not counted on the recreated root.
func TestAgentIdentityEvictedRootDoesNotRecountAHeldChildSession(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f7", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	rootOf := func(i int) agentIdentityFacts {
		f := facts
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC))
	r.observe(rootOf(0), "s-child", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	advance(time.Second)
	for i := 1; i <= inventory.MaxClaimedRootsPerAgent; i++ {
		r.observe(rootOf(i), "", false)
	}
	batch, excluded, subagents, dropped, _ := r.take()
	r.observe(rootOf(0), "s-child", false)
	r.markSubagentSession(facts.ID, "s-child")
	evicted, err := store.UpsertAgentIdentityBatch(ctx, batch, excluded, subagents, dropped)
	if err != nil || len(evicted) != 1 {
		t.Fatalf("evicted %+v, %v", evicted, err)
	}
	r.endWrite(evicted)
	pending, _, _ := r.snapshot()
	if row := pending[evicted[0]]; row.SessionsSeen != 0 || row.LastSessionID != "" {
		t.Fatalf("a child session was counted on the recreated root: %+v", row)
	}
}

// Review of #1557: another session hooking an older root in the same flush
// window (or during a failed-write recovery / eviction write) must not advance
// a moved session's sighting time on that older root.
func TestAgentIdentityOtherSessionOnOldRootDoesNotInvertRestoredRoot(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f8", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	a, b := facts, facts
	a.InstallHint, b.InstallHint = "/home/a/codex-a", "/home/a/codex-b"

	r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC))

	// Flush 1: s-move is counted on both A and B.
	r.observe(a, "s-move", true)
	advance(time.Second)
	r.observe(b, "s-move", false)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}

	// Case 1 (same flush window): s-move returns to A, moves to B, then
	// s-other hooks A later in the same window.
	advance(time.Second)
	r.observe(a, "s-move", false)
	advance(time.Second)
	r.observe(b, "s-move", false)
	advance(time.Second)
	r.observe(a, "s-other", true)

	// Case 2 (newly counted session in same window): s-new starts on A,
	// moves to B, then s-other-2 hooks A later in the same window.
	advance(time.Second)
	r.observe(a, "s-new", true)
	advance(time.Second)
	r.observe(b, "s-new", false)
	advance(time.Second)
	r.observe(a, "s-other-2", true)

	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	assertRestored := func(label, session, wantRoot string) {
		t.Helper()
		after := newAgentIdentityRecorder()
		after.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
		if !after.warmSessionRoots(ctx) {
			t.Fatalf("%s: restore not done", label)
		}
		if got := after.sessionClaimedRoot(facts.ID, session, ""); got != wantRoot {
			t.Fatalf("%s: session %s restored on %q, want %q", label, session, got, wantRoot)
		}
	}
	assertRestored("same-window moved session", "s-move", b.InstallHint)
	assertRestored("same-window new session", "s-new", b.InstallHint)

	// Case 3 (failed-write merge / restore): s-move goes A -> B, batch is
	// taken, s-other-3 hooks A at a later time while the write fails, restore
	// merges old A into newer pending A, then flush succeeds.
	advance(time.Second)
	r.observe(a, "s-move", false)
	advance(time.Second)
	r.observe(b, "s-move", false)
	batch, excluded, subagents, dropped, overflow := r.take()
	advance(time.Second)
	r.observe(a, "s-other-3", true)
	r.endWrite(nil)
	r.restore(batch, excluded, subagents, dropped, overflow)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	assertRestored("failed-write restore merge", "s-move", b.InstallHint)

	// Case 4 (same-window round-trip A -> B -> A, then unrelated hook on B):
	// A's sighting time for s-move must advance past B's, and s-other-4 on B
	// must not pull s-move back to B.
	advance(time.Second)
	r.observe(a, "s-move", false)
	advance(time.Second)
	r.observe(b, "s-move", false)
	advance(time.Second)
	r.observe(a, "s-move", false)
	advance(time.Second)
	r.observe(b, "s-other-4", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	assertRestored("same-window A->B->A with noise on B", "s-move", a.InstallHint)
}

// Review of #1557: a session held during an evicting write preserves its own
// sighting timestamp on the recreated root even when another session later
// hooks that recreated root before endWrite runs.
func TestAgentIdentityHeldEvictedSessionKeepsOwnSightingTime(t *testing.T) {
	ctx := context.Background()
	store := openRootsTestStore(t)
	facts := agentIdentityFacts{ID: "agt-00000000000000f9", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	rootOf := func(i int) agentIdentityFacts {
		f := facts
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC))
	r.observe(rootOf(0), "s-held", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	advance(time.Second)
	for i := 1; i <= inventory.MaxClaimedRootsPerAgent; i++ {
		r.observe(rootOf(i), fmt.Sprintf("s-%02d", i), true)
	}
	batch, excluded, subagents, dropped, _ := r.take()
	// During the write that evicts root 0: s-held hooks root 0, then moves to
	// root 1, then an unrelated session hooks root 0 later.
	advance(time.Second)
	r.observe(rootOf(0), "s-held", false)
	advance(time.Second)
	r.observe(rootOf(1), "s-held", false)
	advance(time.Second)
	r.observe(rootOf(0), "s-later", true)

	evicted, err := store.UpsertAgentIdentityBatch(ctx, batch, excluded, subagents, dropped)
	if err != nil || len(evicted) != 1 {
		t.Fatalf("evicted %+v, %v", evicted, err)
	}
	r.endWrite(evicted)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	after := newAgentIdentityRecorder()
	after.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	if !after.warmSessionRoots(ctx) {
		t.Fatal("restore not done")
	}
	if got := after.sessionClaimedRoot(facts.ID, "s-held", ""); got != rootOf(1).InstallHint {
		t.Fatalf("s-held restored on %q, want %q", got, rootOf(1).InstallHint)
	}
}

// Review of #1561: re-hooking an older session before its batch flushes
// advances its last_seen without changing its first_seen, so later excluding
// a newer child session restores the newest actual chat rather than the old one.
func TestAgentIdentityRehookedOldSessionPreservesCreationOrderOnChildExclusion(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		hint string
	}{
		{"default root", ""},
		{"claimed root", "/home/a/codex-work"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openRootsTestStore(t)
			facts := agentIdentityFacts{
				ID: "agt-00000000000000fa", UserID: "1001", Connector: "codex",
				InstallFP: "/home/a/.codex", InstallHint: tc.hint, MachineHash: "m",
			}
			r, advance := newSteppedRecorder(time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC))
			r.observe(facts, "s-old", true)
			advance(time.Second)
			r.observe(facts, "s-new", true)
			advance(time.Second)
			r.observe(facts, "s-child", true)
			advance(time.Second)
			// Re-hook s-old before the batch flushes.
			r.observe(facts, "s-old", false)
			if err := r.flush(ctx, store); err != nil {
				t.Fatal(err)
			}

			// Late child link identifies s-child as a sub-agent.
			r.markSubagentSession(facts.ID, "s-child")
			if err := r.flush(ctx, store); err != nil {
				t.Fatal(err)
			}
			row, rows := claimedRootRow(t, store, facts.ID, tc.hint)
			if row.SessionsSeen != 2 || row.LastSessionID != "s-new" {
				t.Fatalf("after excluding s-child: sessions=%d last=%q (want 2, s-new): %+v", row.SessionsSeen, row.LastSessionID, rows)
			}
		})
	}
}
