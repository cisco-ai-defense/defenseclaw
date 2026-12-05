// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"reflect"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// secureClientRecordContext is a Secure Client hook request of the Claude
// Code connector whose install ID has been derived.
func secureClientRecordContext(t *testing.T) context.Context {
	t.Helper()
	withManagedEnterprise(t, true)
	filled, _ := withSecureClientAgentIDs(t, func(connector, userID string) string {
		if connector == "claudecode" && userID == testAgentIDSID {
			return "agt-0123456789abcdef"
		}
		return ""
	})
	secureClientAgentID("claudecode", testAgentIDSID)
	waitAgentIDFill(t, filled)
	user := secureClientUser{ID: testAgentIDSID, IDKind: useridentity.KindWindowsSID, Assurance: useridentity.AssuranceVerified}
	return withAuthenticatedHookConnector(context.WithValue(context.Background(), secureClientUserContextKey{}, user), "claudecode")
}

func TestSecureClientRecordsCarryTheAgentInstallID(t *testing.T) {
	ctx := secureClientRecordContext(t)
	if got, ok := agentIdentityV8FromContext(ctx).Get(); !ok || got != "agt-0123456789abcdef" {
		t.Fatalf("hook decision identity=%+v", got)
	}
	if got := agentIdentityIDForRecord(ctx, AgentIdentity{}); got != "agt-0123456789abcdef" {
		t.Fatalf("traffic record identity=%q", got)
	}
	if got := (llmEventMeta{SecureClientAgentID: "agt-0123456789abcdef"}).recordAgentIdentityID(); got != "agt-0123456789abcdef" {
		t.Fatalf("meta record identity=%q", got)
	}
	// The hook path's own identity, when there is one, wins.
	if got := (llmEventMeta{AgentIdentityID: "agt-ffffffffffffffff", SecureClientAgentID: "agt-0123456789abcdef"}).recordAgentIdentityID(); got != "agt-ffffffffffffffff" {
		t.Fatalf("meta record identity=%q", got)
	}
	// No authenticated connector (the LLM proxy) and no Secure Client user: none.
	user, _ := secureClientUserFromContext(ctx)
	if got := agentIdentityV8FromContext(context.WithValue(context.Background(), secureClientUserContextKey{}, user)); got.IsPresent() {
		t.Fatalf("record without a connector carries %+v", got)
	}
	if got := agentIdentityV8FromContext(withAuthenticatedHookConnector(context.Background(), "claudecode")); got.IsPresent() {
		t.Fatalf("record without a user carries %+v", got)
	}
}

// The install ID reaches the records only: the hook's lineage (root agent,
// agent ids, scoped by AgentIdentityID) stays main's under Secure Client.
func TestSecureClientAgentInstallIDLeavesLineageUnchanged(t *testing.T) {
	ctx := secureClientRecordContext(t)
	payload := map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": "s-1"}
	with := hookLLMEventMeta(ctx, "claudecode", "s-1", "t-1", "", "claudecode", "", "", "", payload)
	resetSecureClientAgentIDs()
	without := hookLLMEventMeta(ctx, "claudecode", "s-1", "t-1", "", "claudecode", "", "", "", payload)
	if with.SecureClientAgentID != "agt-0123456789abcdef" || without.SecureClientAgentID != "" {
		t.Fatalf("install ids with=%q without=%q", with.SecureClientAgentID, without.SecureClientAgentID)
	}
	if with.AgentIdentityID != "" {
		t.Fatalf("Secure Client lineage identity=%q, want main's none", with.AgentIdentityID)
	}
	with.SecureClientAgentID = ""
	if !reflect.DeepEqual(with, without) {
		t.Fatalf("the install ID changed more than the record field:\nwith=%+v\nwithout=%+v", with, without)
	}
}

func TestOSSRecordsIgnoreTheSecureClientInstallID(t *testing.T) {
	withManagedEnterprise(t, false)
	withSecureClientAgentIDs(t, func(string, string) string { return "agt-0123456789abcdef" })
	setSecureClientUserAttribution(false)
	user := secureClientUser{ID: testAgentIDSID, IDKind: useridentity.KindWindowsSID, Assurance: useridentity.AssuranceVerified}
	ctx := withAuthenticatedHookConnector(context.WithValue(context.Background(), secureClientUserContextKey{}, user), "claudecode")
	if got := secureClientAgentIDFromContext(ctx); got != "" {
		t.Fatalf("OSS install id=%q", got)
	}
}
