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

// The upsert returns the claimed roots it evicted, and
// RecentAgentIdentityRootSessions lists the stored root sessions newest
// first, with their root and whether the agent has a default-root row.
func TestAgentIdentityEvictedRootsAndRecentRootSessions(t *testing.T) {
	st, err := NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	row := func(agentID, hint, session string, at time.Time) AgentIdentityRecord {
		return AgentIdentityRecord{AgentID: agentID, UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex",
			InstallHint: hint, MachineHash: "m", FirstSeen: at, LastSeen: at, LastSessionID: session,
			SessionsSeen: 1, SessionIDs: []string{session}}
	}
	const a, b = "agt-00000000000000c1", "agt-00000000000000c2"
	batch := []AgentIdentityRecord{row(b, "", "s-b-default", t0), row(b, "/home/b/codex-work", "s-b", t0.Add(time.Minute))}
	for i := 0; i <= MaxClaimedRootsPerAgent; i++ {
		batch = append(batch, row(a, fmt.Sprintf("/home/a/codex-%02d", i), fmt.Sprintf("s-%02d", i), t0.Add(time.Duration(i)*time.Second)))
	}
	evicted, err := st.UpsertAgentIdentityBatch(ctx, batch, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := (AgentIdentityKey{AgentID: a, ClaimedRootKey: "/home/a/codex-00"}); len(evicted) != 1 || evicted[0] != want {
		t.Fatalf("evicted %+v, want [%+v]", evicted, want)
	}
	if again, err := st.UpsertAgentIdentityBatch(ctx, []AgentIdentityRecord{row(a, "/home/a/codex-08", "s-08", t0.Add(time.Hour))}, nil, nil, nil); err != nil || len(again) != 0 {
		t.Fatalf("an upsert that evicts nothing returned %+v, %v", again, err)
	}

	got, err := st.RecentAgentIdentityRootSessions(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	want := []AgentIdentityRootSession{
		{AgentID: a, ClaimedRootKey: "/home/a/codex-08", InstallHint: "/home/a/codex-08", SessionID: "s-08"},
		{AgentID: b, ClaimedRootKey: "/home/b/codex-work", InstallHint: "/home/b/codex-work", SessionID: "s-b", DefaultRoot: true},
		{AgentID: a, ClaimedRootKey: "/home/a/codex-07", InstallHint: "/home/a/codex-07", SessionID: "s-07"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("recent root sessions\n got %+v\nwant %+v", got, want)
	}
	if all, err := st.RecentAgentIdentityRootSessions(ctx, 100); err != nil || len(all) != MaxClaimedRootsPerAgent+1 {
		t.Fatalf("all root sessions: %d, %v; want the %d retained", len(all), err, MaxClaimedRootsPerAgent+1)
	}
	if none, err := st.RecentAgentIdentityRootSessions(ctx, 0); err != nil || none != nil {
		t.Fatalf("limit 0: %+v, %v", none, err)
	}
}

// Review of #1557: each session sighting keeps its own timestamp rather than
// inheriting the root row's LastSeen, so another session advancing the row in
// the same batch cannot reorder a moved session's newest root.
func TestAgentIdentityRootSessionsPersistPerSessionSightingTime(t *testing.T) {
	st, err := NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	const agentID = "agt-00000000000000c9"
	const rootA, rootB = "/home/a/codex-a", "/home/a/codex-b"

	base := func(hint string, first, last time.Time) AgentIdentityRecord {
		return AgentIdentityRecord{
			AgentID: agentID, UserID: "1001", Connector: "codex",
			InstallFP: "/home/a/.codex", InstallHint: hint, MachineHash: "m",
			FirstSeen: first, LastSeen: last,
		}
	}

	// Flush 1: s-move is counted on both roots (A at t0, B at t0+1s).
	a1 := base(rootA, t0, t0)
	a1.NoteSessionAt("s-move", t0)
	b1 := base(rootB, t0.Add(time.Second), t0.Add(time.Second))
	b1.NoteSessionAt("s-move", t0.Add(time.Second))
	if _, err := st.UpsertAgentIdentityBatch(ctx, []AgentIdentityRecord{a1, b1}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	// Flush 2: in one batch, s-move returns to A at t0+2s, moves to B at t0+3s,
	// and an unrelated session s-other hooks A at t0+4s (advancing A.LastSeen).
	// Also test newly counted s-new: A at t0+5s, B at t0+6s, s-other-2 on A at t0+7s.
	a2 := base(rootA, t0.Add(2*time.Second), t0.Add(7*time.Second))
	a2.NoteRootSessionSightingAt("s-move", t0.Add(2*time.Second))
	a2.NoteSessionAt("s-other", t0.Add(4*time.Second))
	a2.NoteSessionAt("s-new", t0.Add(5*time.Second))
	a2.NoteSessionAt("s-other-2", t0.Add(7*time.Second))
	a2.LastSessionID = "s-other-2"

	b2 := base(rootB, t0.Add(3*time.Second), t0.Add(6*time.Second))
	b2.NoteRootSessionSightingAt("s-move", t0.Add(3*time.Second))
	b2.NoteSessionAt("s-new", t0.Add(6*time.Second))
	b2.LastSessionID = "s-new"

	if _, err := st.UpsertAgentIdentityBatch(ctx, []AgentIdentityRecord{a2, b2}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	got, err := st.RecentAgentIdentityRootSessions(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	newestRoot := map[string]string{}
	for _, row := range got {
		if _, seen := newestRoot[row.SessionID]; !seen {
			newestRoot[row.SessionID] = row.ClaimedRootKey
		}
	}
	if newestRoot["s-move"] != rootB {
		t.Fatalf("s-move newest root = %q, want %q (all: %+v)", newestRoot["s-move"], rootB, got)
	}
	if newestRoot["s-new"] != rootB {
		t.Fatalf("s-new newest root = %q, want %q (all: %+v)", newestRoot["s-new"], rootB, got)
	}
	if newestRoot["s-other-2"] != rootA {
		t.Fatalf("s-other-2 newest root = %q, want %q (all: %+v)", newestRoot["s-other-2"], rootA, got)
	}

	// ForgetSession clears RootSessionSightings and SessionSeenAt too.
	rec := base(rootA, t0, t0.Add(time.Minute))
	rec.NoteRootSessionSightingAt("s-drop", t0.Add(time.Second))
	rec.ForgetSession("s-drop")
	if len(rec.RootSessionSightings) != 0 || len(rec.SessionSeenAt) != 0 {
		t.Fatalf("ForgetSession left sighting state: sightings=%v seenAt=%v", rec.RootSessionSightings, rec.SessionSeenAt)
	}
}
