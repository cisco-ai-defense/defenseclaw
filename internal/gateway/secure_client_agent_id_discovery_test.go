// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"sync/atomic"
	"testing"
)

const testAgentIDOtherSID = "S-1-5-21-1004336348-1177238915-682003330-1002"

func TestDiscoveryAgentIdentityIDUnderSecureClient(t *testing.T) {
	withManagedEnterprise(t, true)
	var calls atomic.Int32
	withSecureClientAgentIDs(t, func(connector, userID string) string {
		calls.Add(1)
		if connector == "claudecode" && userID == testAgentIDSID {
			return "agt-0123456789abcdef"
		}
		return ""
	})
	if got := discoveryAgentIdentityID("ClaudeCode", testAgentIDSID, "alice"); got != "agt-0123456789abcdef" {
		t.Fatalf("discovery id=%q", got)
	}
	// Derived at once off the request path, and cached for the install's
	// next request, which then needs no fill.
	if got := secureClientAgentID("claudecode", testAgentIDSID); got != "agt-0123456789abcdef" {
		t.Fatalf("request id after discovery=%q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("derived %d times", calls.Load())
	}
	if got := discoveryAgentIdentityID("claudecode", "", "alice"); got != "" {
		t.Fatalf("record without a user id=%q", got)
	}
}

func TestDiscoveryAgentIdentityIDKeepsOSSInventory(t *testing.T) {
	withManagedEnterprise(t, false)
	withSecureClientAgentIDs(t, func(string, string) string { return "agt-0123456789abcdef" })
	if got, want := discoveryAgentIdentityID("claudecode", "2301", "alice"), inventoryAgentIdentityID("claudecode", "2301", "alice"); got != want {
		t.Fatalf("OSS discovery id=%q, inventory id=%q", got, want)
	}
}

func TestManagedInventoryDigestFollowsTheAgentIDOnlyUnderSecureClient(t *testing.T) {
	next := "agt-0000000000000001"
	withSecureClientAgentIDs(t, func(string, string) string { return next })
	components := []endpointInventoryComponent{{
		id: "endpoint-skill-1", componentType: "skill", itemName: "notes", agentConnector: "claudecode", userID: testAgentIDSID,
	}}
	digest := func() string {
		resetSecureClientAgentIDs()
		return managedInventoryComponentsDigest("k", components)
	}

	withManagedEnterprise(t, false)
	oss := digest()
	next = "agt-0000000000000002"
	if digest() != oss {
		t.Fatal("OSS digest moved with the Secure Client install ID")
	}

	withManagedEnterprise(t, true)
	first := digest()
	if first == oss {
		t.Fatal("Secure Client digest does not cover the install ID, so an upgrade never republishes")
	}
	next = "agt-0000000000000003"
	if digest() == first {
		t.Fatal("Secure Client digest did not move with the install ID")
	}
}

func observedRow(connector, user, server string) endpointInventoryComponent {
	return endpointInventoryComponent{
		componentType: "mcp_tool", mcpToolSource: "observed", itemName: "search",
		agentConnector: connector, userID: user, mcpRuntimeServerName: server,
	}
}

func configuredServer(id, connector, user, name string) endpointInventoryComponent {
	return endpointInventoryComponent{
		id: id, componentType: "mcp_server", agentConnector: connector, userID: user,
		itemName: name, mcpRuntimeServerName: name,
	}
}

func TestBindObservedMCPToolParents(t *testing.T) {
	withManagedEnterprise(t, true)
	servers := []endpointInventoryComponent{
		configuredServer("alice-github", "claudecode", testAgentIDSID, "github"),
		configuredServer("bob-github", "claudecode", testAgentIDOtherSID, "github"),
		configuredServer("alice-notes", "codex", testAgentIDSID, "acme-notes"),
		configuredServer("alice-a", "codex", testAgentIDSID, "dup.server"),
		configuredServer("alice-b", "codex", testAgentIDSID, "dup-server"),
	}
	rows := []endpointInventoryComponent{
		observedRow("claudecode", testAgentIDSID, "github"),
		observedRow("claudecode", testAgentIDOtherSID, "github"),
		observedRow("codex", testAgentIDSID, "acme_notes"),
		observedRow("codex", testAgentIDSID, "dup_server"),
		observedRow("codex", testAgentIDSID, "unknown"),
		observedRow("claudecode", "", "github"),
		observedRow("cursor", testAgentIDSID, "github"),
	}
	got := bindObservedMCPToolParents(rows, servers)
	want := []string{"alice-github", "bob-github", "alice-notes", "", "", "", ""}
	for index := range want {
		if got[index].mcpToolParentID != want[index] {
			t.Errorf("row %d (%s/%s/%s) parent=%q want %q", index, rows[index].agentConnector, rows[index].userID,
				rows[index].mcpRuntimeServerName, got[index].mcpToolParentID, want[index])
		}
		if rows[index].mcpToolParentID != "" {
			t.Fatalf("input row %d was modified", index)
		}
	}
}

func TestBindObservedMCPToolParentsKeepsMainOutsideSecureClient(t *testing.T) {
	withManagedEnterprise(t, false)
	rows := []endpointInventoryComponent{observedRow("claudecode", testAgentIDSID, "github")}
	got := bindObservedMCPToolParents(rows, []endpointInventoryComponent{configuredServer("s", "claudecode", testAgentIDSID, "github")})
	if got[0].mcpToolParentID != "" {
		t.Fatalf("OSS observed row got parent %q", got[0].mcpToolParentID)
	}
}
