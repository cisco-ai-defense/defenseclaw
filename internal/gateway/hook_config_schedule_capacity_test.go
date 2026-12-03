// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestHookParentScheduleCapacityKeepsUncertaintyInTheScheduledSession(t *testing.T) {
	home := t.TempDir()
	knownParent := filepath.Join(home, "known")
	m := hookParentScheduleMemo{sessions: make(map[effectAliasKey]*hookParentScheduleSession)}
	base := time.Now().Add(-time.Minute)
	for i := 0; i < hookParentScheduleSessionLimit; i++ {
		key := effectAliasKey{connector: "claudecode", session: fmt.Sprintf("known-%d", i), home: home}
		m.sessions[key] = &hookParentScheduleSession{
			paths: map[string]struct{}{knownParent: {}}, at: base.Add(time.Duration(i) * time.Nanosecond),
		}
	}
	request := func(session string) trustedActionRequest {
		return trustedActionRequest{
			Connector: "claudecode", sessionID: session,
			Input: actionfacts.Input{Tool: "Bash", Command: "at -f /tmp/scheduled-job 12:00", CWD: home, ActiveHome: home},
		}
	}
	dropped := request("scheduled-after-capacity")
	m.remember(dropped)
	for i := 0; i < 256; i++ {
		m.remember(request(fmt.Sprintf("later-scheduled-%d", i)))
	}
	if got := len(m.sessions); got != hookParentScheduleSessionLimit {
		t.Fatalf("exact session count = %d, want %d", got, hookParentScheduleSessionLimit)
	}
	if !m.mayCreate(dropped, filepath.Join(home, "missing-parent")) {
		t.Error("scheduled session lost its missing-parent veto at capacity")
	}
	for _, i := range []int{0, 127, 255} {
		if !m.mayCreate(request(fmt.Sprintf("later-scheduled-%d", i)), filepath.Join(home, "missing-parent")) {
			t.Errorf("later scheduled session %d lost its missing-parent veto", i)
		}
	}
	if m.mayCreate(request("fresh-unrelated"), filepath.Join(home, "missing-parent")) {
		t.Error("unrelated session inherited another session's capacity uncertainty")
	}
	otherHome := request("scheduled-after-capacity")
	otherHome.Input.ActiveHome = filepath.Join(home, "other-home")
	if m.mayCreate(otherHome, filepath.Join(home, "missing-parent")) {
		t.Error("same session under another home inherited capacity uncertainty")
	}
	otherConnector := request("scheduled-after-capacity")
	otherConnector.Connector = "codex"
	if m.mayCreate(otherConnector, filepath.Join(home, "missing-parent")) {
		t.Error("another connector inherited capacity uncertainty")
	}
	if !m.mayCreate(request("known-1023"), knownParent) {
		t.Error("existing exact session lost its scheduled parent")
	}
	if m.mayCreate(request("known-1023"), filepath.Join(home, "other-parent")) {
		t.Error("existing exact session lost its path scope at capacity")
	}
	if !m.mayCreate(request("known-0"), filepath.Join(home, "other-parent")) {
		t.Error("evicted scheduled session lost its missing-parent veto")
	}
}

func TestHookParentScheduleAgedEntryKeepsTheDelayedParentVeto(t *testing.T) {
	home := t.TempDir()
	key := effectAliasKey{connector: "claudecode", session: "aged-session", home: home}
	m := hookParentScheduleMemo{sessions: map[effectAliasKey]*hookParentScheduleSession{
		key: {paths: map[string]struct{}{filepath.Join(home, "old-parent"): {}}, at: time.Now().Add(-hookParentScheduleExactTTL - time.Minute)},
	}}
	request := trustedActionRequest{Connector: key.connector, sessionID: key.session,
		Input: actionfacts.Input{Tool: "Bash", CWD: home, ActiveHome: home}}
	if !m.mayCreate(request, filepath.Join(home, "another-parent")) {
		t.Error("aged scheduled session lost its delayed-parent veto")
	}
	if len(m.sessions) != 0 {
		t.Error("aged exact entry was not retired")
	}
	request.sessionID = "unrelated-session"
	if m.mayCreate(request, filepath.Join(home, "another-parent")) {
		t.Error("unrelated session inherited an aged session's uncertainty")
	}
	request.sessionID = key.session
	newParent := filepath.Join(home, "new-parent")
	request.Input.Command = "sleep 1; mkdir -p " + filepath.ToSlash(newParent)
	if _, unknown, scheduled := hookParentScheduledPaths(request.Input.Command, home, home); !scheduled || unknown {
		t.Fatalf("precise new schedule classified scheduled=%t unknown=%t", scheduled, unknown)
	}
	m.remember(request)
	if !m.mayCreate(request, filepath.Join(home, "old-parent")) {
		t.Error("returning session narrowed its older delayed-parent uncertainty")
	}
}
