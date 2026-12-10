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
