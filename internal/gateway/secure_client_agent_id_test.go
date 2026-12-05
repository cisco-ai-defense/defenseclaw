// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

const testAgentIDSID = "S-1-5-21-1004336348-1177238915-682003330-1001"

// withSecureClientAgentIDs turns user attribution on, replaces the
// derivation and the clock, and signals each finished fill on the returned
// channel.
func withSecureClientAgentIDs(t *testing.T, derive func(connector, userID string) string) (<-chan struct{}, *time.Time) {
	t.Helper()
	prevFlag := secureClientUserAttribution.Load()
	prevDerive, prevNow, prevFilled := secureClientAgentIDDerive, secureClientAgentIDNow, secureClientAgentIDFilled
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	filled := make(chan struct{}, 16)
	setSecureClientUserAttribution(true)
	secureClientAgentIDDerive = derive
	secureClientAgentIDNow = func() time.Time { return now }
	secureClientAgentIDFilled = func() { filled <- struct{}{} }
	resetSecureClientAgentIDs()
	t.Cleanup(func() {
		setSecureClientUserAttribution(prevFlag)
		secureClientAgentIDDerive, secureClientAgentIDNow, secureClientAgentIDFilled = prevDerive, prevNow, prevFilled
		resetSecureClientAgentIDs()
	})
	return filled, &now
}

func waitAgentIDFill(t *testing.T, filled <-chan struct{}) {
	t.Helper()
	select {
	case <-filled:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent ID fill did not finish")
	}
}

func TestSecureClientAgentIDIsOffOutsideSecureClient(t *testing.T) {
	var calls atomic.Int32
	withSecureClientAgentIDs(t, func(string, string) string { calls.Add(1); return "agt-0123456789abcdef" })
	setSecureClientUserAttribution(false)
	if id := secureClientAgentID("claudecode", testAgentIDSID); id != "" {
		t.Fatalf("id=%q outside Secure Client", id)
	}
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("derived %d times while off", calls.Load())
	}
}

func TestSecureClientAgentIDFillsInTheBackground(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	filled, _ := withSecureClientAgentIDs(t, func(connector, userID string) string {
		calls.Add(1)
		<-release
		if connector != "claudecode" || userID != testAgentIDSID {
			return ""
		}
		return "agt-0123456789abcdef"
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if id := secureClientAgentID(" ClaudeCode ", "s-1-5-21-1004336348-1177238915-682003330-1001"); id != "" {
				t.Errorf("first request got %q before the fill finished", id)
			}
		}()
	}
	wg.Wait()
	close(release)
	waitAgentIDFill(t, filled)
	if got := secureClientAgentID("claudecode", testAgentIDSID); got != "agt-0123456789abcdef" {
		t.Fatalf("id after the fill=%q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("derived %d times, want once for one connector and user", calls.Load())
	}
}

func TestSecureClientAgentIDServesStaleWhileRefreshing(t *testing.T) {
	next := "agt-0000000000000001"
	var mu sync.Mutex
	filled, now := withSecureClientAgentIDs(t, func(string, string) string {
		mu.Lock()
		defer mu.Unlock()
		return next
	})
	secureClientAgentID("codex", testAgentIDSID)
	waitAgentIDFill(t, filled)
	mu.Lock()
	next = "agt-0000000000000002"
	mu.Unlock()
	*now = now.Add(secureClientAgentIDTTL + time.Second)
	if got := secureClientAgentID("codex", testAgentIDSID); got != "agt-0000000000000001" {
		t.Fatalf("expired entry served %q, want the stale ID while it is derived again", got)
	}
	waitAgentIDFill(t, filled)
	if got := secureClientAgentID("codex", testAgentIDSID); got != "agt-0000000000000002" {
		t.Fatalf("refreshed id=%q", got)
	}
}

func TestSecureClientAgentIDResetDiscardsAnEarlierFill(t *testing.T) {
	release := make(chan struct{})
	filled, _ := withSecureClientAgentIDs(t, func(string, string) string { <-release; return "agt-0123456789abcdef" })
	secureClientAgentID("cursor", testAgentIDSID)
	resetSecureClientAgentIDs()
	close(release)
	waitAgentIDFill(t, filled)
	secureClientAgentIDs.mu.RLock()
	_, kept := secureClientAgentIDs.entries["cursor\x00"+testAgentIDSID]
	secureClientAgentIDs.mu.RUnlock()
	if kept {
		t.Fatal("a fill started before the reset was kept")
	}
}

func TestSecureClientAgentIDPanicLeavesNoID(t *testing.T) {
	filled, _ := withSecureClientAgentIDs(t, func(string, string) string { panic("boom") })
	secureClientAgentID("copilot", testAgentIDSID)
	waitAgentIDFill(t, filled)
	if got := secureClientAgentID("copilot", testAgentIDSID); got != "" {
		t.Fatalf("id after a panicking derivation=%q", got)
	}
}

// The Secure Client attribution derives an install's ID exactly as the OSS
// and standalone inventory does, and the inventory keeps sending none under
// Secure Client.
func TestSecureClientAgentIDMatchesTheInventoryDerivation(t *testing.T) {
	agentIdentityTestSetup(t)
	home := t.TempDir()
	restoreName, restoreAccount, restoreHome := userScopedIdentityName, agentIdentityAccountName, userScopedIdentityHome
	t.Cleanup(func() {
		userScopedIdentityName, agentIdentityAccountName, userScopedIdentityHome = restoreName, restoreAccount, restoreHome
	})
	userScopedIdentityName = func(id string) string { return map[string]string{"2301": "alice"}[id] }
	agentIdentityAccountName = userScopedIdentityName
	userScopedIdentityHome = func(string) string { return home }

	withManagedEnterprise(t, false)
	want := inventoryAgentIdentityID("claudecode", "2301", "alice")
	if !agentIdentityIDPattern.MatchString(want) {
		t.Fatalf("inventory id=%q", want)
	}
	if got := installAgentIdentityID("claudecode", "2301", ""); got != want {
		t.Fatalf("install id=%q, inventory id=%q", got, want)
	}
	withManagedEnterprise(t, true)
	if got := inventoryAgentIdentityID("claudecode", "2301", "alice"); got != "" {
		t.Fatalf("Secure Client inventory id=%q, want main's none", got)
	}
}

func TestDefenseClawInspectCarriesTheAgentBlock(t *testing.T) {
	filled, _ := withSecureClientAgentIDs(t, func(connector, userID string) string {
		if connector == "claudecode" && userID == testAgentIDSID {
			return "agt-0123456789abcdef"
		}
		return ""
	})
	user := secureClientUser{ID: testAgentIDSID, IDKind: useridentity.KindWindowsSID, Assurance: useridentity.AssuranceVerified}
	base := context.WithValue(context.Background(), secureClientUserContextKey{}, user)
	hook := withAuthenticatedHookConnector(base, "claudecode")
	endpoint := "https://aid.example.test/agent-block"

	payload := map[string]interface{}{}
	if !attachDefenseClawInspectUser(hook, payload, endpoint) {
		t.Fatal("user block not attached")
	}
	if _, ok := payload["dc_metadata"].(map[string]interface{})["agent"]; ok {
		t.Fatal("agent block sent before its ID was derived")
	}
	waitAgentIDFill(t, filled)

	payload = map[string]interface{}{}
	attachDefenseClawInspectUser(hook, payload, endpoint)
	dc := payload["dc_metadata"].(map[string]interface{})
	agent, ok := dc["agent"].(map[string]interface{})
	if !ok || agent["id"] != "agt-0123456789abcdef" || agent["connector"] != "claudecode" || agent["id_assurance"] != "verified" {
		t.Fatalf("dc_metadata=%#v", dc)
	}
	if _, ok := dc["user"]; !ok {
		t.Fatalf("user block missing beside the agent: %#v", dc)
	}

	// No authenticated connector, or two that disagree: no agent.
	for name, ctx := range map[string]context.Context{
		"no connector":          base,
		"conflicting connector": withAuthenticatedInspectConnector(hook, "codex"),
	} {
		payload = map[string]interface{}{}
		attachDefenseClawInspectUser(ctx, payload, endpoint)
		if _, ok := payload["dc_metadata"].(map[string]interface{})["agent"]; ok {
			t.Fatalf("%s: agent block sent: %#v", name, payload)
		}
	}

	// The validation fallback removes the agent with the user.
	payload = map[string]interface{}{"messages": []interface{}{}}
	attachDefenseClawInspectUser(hook, payload, endpoint)
	retried := false
	defenseClawInspectUserFallback(true, payload, &retried)()
	if _, ok := payload["dc_metadata"]; ok || !retried {
		t.Fatalf("fallback left %#v", payload)
	}
}
