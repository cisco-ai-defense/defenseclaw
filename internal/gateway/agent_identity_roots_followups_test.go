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
	r := newAgentIdentityRecorder()
	r.observe(rootOf(0), "s-old", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	for i := 1; i <= inventory.MaxClaimedRootsPerAgent; i++ {
		r.observe(rootOf(i), fmt.Sprintf("s-%02d", i), true)
	}
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	if row, rows := claimedRootRow(t, store, facts.ID, rootOf(0).InstallHint); row.AgentID != "" || len(rows) == 0 || rows[0].DroppedRoots != 1 {
		t.Fatalf("root 00 not evicted as the oldest: %+v", rows)
	}
	time.Sleep(2 * time.Millisecond)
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
	r := newAgentIdentityRecorder()
	r.observe(rootOf(0), "s-old", true)
	r.observe(rootOf(0), "s-quiet", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	for i := 1; i <= inventory.MaxClaimedRootsPerAgent; i++ {
		r.observe(rootOf(i), "", false)
	}
	batch, excluded, subagents, dropped, _ := r.take()
	// A coarse clock (Windows) must not give the hook the batch roots' time:
	// on a tie the store evicts the lowest root key, root 00.
	time.Sleep(2 * time.Millisecond)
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
	w := newAgentIdentityRecorder()
	w.observe(hinted("/home/a/codex-a"), "s-1", true)
	w.observe(hinted("/home/a/codex-a"), "s-2", true)
	w.observe(facts, "s-default", true)
	if err := w.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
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
	r := newAgentIdentityRecorder()
	for i, f := range []agentIdentityFacts{a, b, a} {
		r.observe(f, "s-1", i == 0)
		if err := r.flush(ctx, store); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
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
	r := newAgentIdentityRecorder()
	r.observe(rootOf(0), "s-child", true)
	if err := r.flush(ctx, store); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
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
