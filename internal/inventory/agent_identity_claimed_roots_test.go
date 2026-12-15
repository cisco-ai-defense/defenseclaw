// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentIdentitiesClaimedRootsAcrossTheV10Upgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.db")
	st, err := NewInventoryStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Roll the DB back to v9 with a pre-existing default-root row.
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS agent_identity_claimed_roots`,
		`DROP TABLE IF EXISTS agent_identity_root_sessions`,
		`DROP TABLE IF EXISTS agent_identity_root_subagents`,
		`DROP TABLE IF EXISTS agent_identity_dropped_roots`,
		`DELETE FROM schema_version WHERE version >= 10`,
		`INSERT INTO agent_identities (agent_id, user_id, user_name, connector, install_fp, machine_hash, first_seen, last_seen, last_session_id, sessions_seen, subagents_seen)
			VALUES ('agt-00000000000000a1', '1001', 'alice', 'codex', '/home/alice/.codex', 'm', '2026-10-01T00:00:00.000000000Z', '2026-10-01T00:00:00.000000000Z', 's0', 3, 1)`,
	} {
		if _, err := st.db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	_ = st.Close()

	st, err = NewInventoryStore(path)
	if err != nil {
		t.Fatalf("upgrade v9 store to v10: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if v, _ := st.SchemaVersion(); v != len(inventoryMigrations) {
		t.Fatalf("schema version = %d, want %d", v, len(inventoryMigrations))
	}

	rows, total, err := st.ListAgentIdentities(ctx, AgentIdentityFilter{})
	if err != nil || total != 1 || len(rows) != 1 || rows[0].InstallHint != "" || rows[0].SessionsSeen != 3 || rows[0].DroppedRoots != 0 {
		t.Fatalf("v9 row after upgrade = %+v (total=%d, err=%v)", rows, total, err)
	}

	// Now add a claimed-root row under the same agt- ID.
	t1 := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	alt := AgentIdentityRecord{
		AgentID:       "agt-00000000000000a1",
		UserID:        "1001",
		UserName:      "alice",
		Connector:     "codex",
		InstallFP:     "/home/alice/.codex",
		InstallHint:   "/home/alice/codex-work",
		MachineHash:   "m",
		FirstSeen:     t1,
		LastSeen:      t1,
		LastSessionID: "s-work-1",
		SessionsSeen:  1,
		SessionIDs:    []string{"s-work-1"},
	}
	sub := AgentIdentitySubagent{
		AgentID:        alt.AgentID,
		ClaimedRootKey: alt.RowKey().ClaimedRootKey,
		InstanceID:     "ais-00000000000000e1",
		FirstSeen:      t1,
		LastSeen:       t1,
	}
	if _, err := st.UpsertAgentIdentityBatch(ctx, []AgentIdentityRecord{alt}, nil, []AgentIdentitySubagent{sub}, nil); err != nil {
		t.Fatal(err)
	}
	rows, total, err = st.ListAgentIdentities(ctx, AgentIdentityFilter{})
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("after claimed root: rows=%+v total=%d err=%v", rows, total, err)
	}
	// Newest first: claimed root first, v9 default row second.
	if rows[0].AgentID != "agt-00000000000000a1" || rows[0].InstallHint != "/home/alice/codex-work" ||
		rows[0].SessionsSeen != 1 || rows[0].SubagentsSeen != 1 || rows[0].LastSubagentID != "ais-00000000000000e1" {
		t.Fatalf("claimed root row = %+v", rows[0])
	}
	if rows[1].AgentID != "agt-00000000000000a1" || rows[1].InstallHint != "" ||
		rows[1].SessionsSeen != 3 || rows[1].SubagentsSeen != 1 {
		t.Fatalf("default root row = %+v", rows[1])
	}
}

func TestAgentIdentitiesClaimedRootCapEvictsOldestAndCountsDrops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.db")
	st, err := NewInventoryStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()

	const agentID = "agt-00000000000000c8"
	t0 := time.Date(2026, 10, 5, 10, 0, 0, 0, time.UTC)

	// Default root is older than every claimed root and must NEVER be evicted.
	def := AgentIdentityRecord{
		AgentID: agentID, UserID: "1001", UserName: "alice", Connector: "codex",
		InstallFP: "/home/alice/.codex", MachineHash: "m",
		FirstSeen: t0.Add(-time.Hour), LastSeen: t0.Add(-time.Hour),
		LastSessionID: "s-def", SessionsSeen: 1, SessionIDs: []string{"s-def"},
	}
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{def}); err != nil {
		t.Fatal(err)
	}

	// Write 6 claimed roots in batch 1, then 4 more in batch 2 -> 10 total, 2 oldest evicted.
	makeRoot := func(i int) AgentIdentityRecord {
		ts := t0.Add(time.Duration(i) * time.Minute)
		return AgentIdentityRecord{
			AgentID: agentID, UserID: "1001", UserName: "alice", Connector: "codex",
			InstallFP: "/home/alice/.codex", InstallHint: fmt.Sprintf("/home/alice/codex-%02d", i),
			MachineHash: "m", FirstSeen: ts, LastSeen: ts,
			LastSessionID: fmt.Sprintf("s-%02d", i), SessionsSeen: 1, SessionIDs: []string{fmt.Sprintf("s-%02d", i)},
		}
	}
	var batch1, batch2 []AgentIdentityRecord
	for i := 1; i <= 6; i++ {
		batch1 = append(batch1, makeRoot(i))
	}
	for i := 7; i <= 10; i++ {
		batch2 = append(batch2, makeRoot(i))
	}
	if err := st.UpsertAgentIdentities(ctx, batch1); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgentIdentities(ctx, batch2); err != nil {
		t.Fatal(err)
	}

	rows, total, err := st.ListAgentIdentities(ctx, AgentIdentityFilter{})
	if err != nil {
		t.Fatal(err)
	}
	// 1 default + 8 newest claimed roots = 9 rows total.
	if total != 9 || len(rows) != 9 {
		t.Fatalf("total=%d len=%d, want 9 (1 default + 8 claimed)", total, len(rows))
	}
	haveDefault := false
	seenHints := map[string]bool{}
	for _, r := range rows {
		if r.DroppedRoots != 2 {
			t.Fatalf("row %q dropped_roots = %d, want 2", r.InstallHint, r.DroppedRoots)
		}
		if r.InstallHint == "" {
			haveDefault = true
		} else {
			seenHints[r.InstallHint] = true
		}
	}
	if !haveDefault {
		t.Fatal("default root row was evicted by claimed roots")
	}
	if seenHints["/home/alice/codex-01"] || seenHints["/home/alice/codex-02"] {
		t.Fatalf("oldest roots were not evicted: %v", seenHints)
	}
	for i := 3; i <= 10; i++ {
		want := fmt.Sprintf("/home/alice/codex-%02d", i)
		if !seenHints[want] {
			t.Fatalf("expected newest root %q to remain; got %v", want, seenHints)
		}
	}
}

func TestAgentIdentitiesClaimedRootWindowsBackslashesAndChildExclusion(t *testing.T) {
	st, err := NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()

	t0 := time.Date(2026, 10, 6, 10, 0, 0, 0, time.UTC)
	const agentID = "agt-00000000000000w1"
	r1 := AgentIdentityRecord{
		AgentID: agentID, UserID: "S-1-5-21-1-2-3-1001", UserName: "alice", Connector: "codex",
		InstallFP: `C:\Users\Alice\.codex`, InstallHint: `C:\Users\Alice\codex-work`,
		MachineHash: "m", FirstSeen: t0, LastSeen: t0,
		LastSessionID: "sess-parent", SessionsSeen: 1, SessionIDs: []string{"sess-parent"},
	}
	// Second batch with mixed case & trailing backslash normalizes to the same key.
	r2 := r1
	r2.InstallHint = `c:\users\alice\codex-work\`
	r2.LastSeen = t0.Add(time.Minute)
	r2.LastSessionID = "sess-child"
	r2.SessionIDs = []string{"sess-child"}
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{r1}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{r2}); err != nil {
		t.Fatal(err)
	}
	// Late child-session exclusion must decrement sessions_seen on the claimed-root row.
	if _, err := st.UpsertAgentIdentityBatch(ctx, nil, []AgentIdentitySession{{AgentID: agentID, SessionID: "sess-child"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	rows, total, err := st.ListAgentIdentities(ctx, AgentIdentityFilter{})
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("rows=%+v total=%d err=%v, want 1 deduplicated Windows claimed-root row", rows, total, err)
	}
	if rows[0].SessionsSeen != 1 || rows[0].LastSessionID != "sess-parent" {
		t.Fatalf("after child exclusion: sessions_seen=%d last_session_id=%q", rows[0].SessionsSeen, rows[0].LastSessionID)
	}
	if rows[0].InstallHint != `c:\users\alice\codex-work\` && rows[0].InstallHint != `C:\Users\Alice\codex-work` {
		t.Fatalf("windows backslashes lost: %q", rows[0].InstallHint)
	}
}

// Review of #1555: a batch can hold the default and a claimed root of one
// agent_id. A claimed root of another account (same name, uid and home, so the
// same agt-, GAP-0947) still restarts the agent's rows.
func TestAgentIdentitiesClaimedRootOfAnotherAccountRestartsInOneBatch(t *testing.T) {
	st, err := NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	t0 := time.Date(2026, 10, 7, 10, 0, 0, 0, time.UTC)
	a := AgentIdentityRecord{
		AgentID: "agt-00000000000000e9", UserID: "1001", UserName: "alice", Connector: "codex",
		InstallFP: "/home/alice/.codex", MachineHash: "m", FirstSeen: t0, LastSeen: t0, UserIncarnation: "account-a",
		LastSessionID: "s-a", SessionsSeen: 1, SessionIDs: []string{"s-a"},
	}
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{a}); err != nil {
		t.Fatal(err)
	}
	b := a
	b.UserIncarnation, b.InstallHint = "account-b", "/home/alice/codex-work"
	b.FirstSeen, b.LastSeen = t0.Add(time.Minute), t0.Add(time.Minute)
	b.LastSessionID, b.SessionIDs = "s-b", []string{"s-b"}
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{a, b}); err != nil {
		t.Fatal(err)
	}
	rows, total, err := st.ListAgentIdentities(ctx, AgentIdentityFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || rows[0].UserIncarnation != "account-b" || rows[0].InstallHint != b.InstallHint || rows[0].SessionsSeen != 1 {
		t.Fatalf("rows %+v; want only account-b's claimed root, restarted", rows)
	}
}

// Review of #1555: the rows of one agt- are one person's, so a new UPN
// reaches the default-root row too when only a claimed root hooks.
func TestAgentIdentitiesUPNReachesEveryRootOfTheAgent(t *testing.T) {
	st, err := NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	t0 := time.Date(2026, 10, 8, 10, 0, 0, 0, time.UTC)
	def := AgentIdentityRecord{
		AgentID: "agt-00000000000000ea", UserID: "1001", UserName: "alice", Connector: "codex",
		InstallFP: "/home/alice/.codex", MachineHash: "m", FirstSeen: t0, LastSeen: t0, UPN: "alice@old.example",
	}
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{def}); err != nil {
		t.Fatal(err)
	}
	claimed := def
	claimed.InstallHint, claimed.UPN = "/home/alice/codex-work", "alice@new.example"
	claimed.FirstSeen, claimed.LastSeen = t0.Add(time.Hour), t0.Add(time.Hour)
	if err := st.UpsertAgentIdentities(ctx, []AgentIdentityRecord{claimed}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := st.ListAgentIdentities(ctx, AgentIdentityFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].UPN != "alice@new.example" || rows[1].UPN != "alice@new.example" {
		t.Fatalf("rows %+v; want the new UPN on both roots", rows)
	}
}
