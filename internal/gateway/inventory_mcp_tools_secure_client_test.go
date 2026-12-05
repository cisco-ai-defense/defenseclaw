// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

const (
	testMCPAliceSID = "S-1-5-21-1004336348-1177238915-682003330-1001"
	testMCPBobSID   = "S-1-5-21-1004336348-1177238915-682003330-1002"
)

func withSecureClientUserFlag(t *testing.T, on bool) {
	t.Helper()
	previous := secureClientUserAttribution.Load()
	setSecureClientUserAttribution(on)
	t.Cleanup(func() { setSecureClientUserAttribution(previous) })
}

func cursorMCPHook(payload map[string]interface{}) agentHookRequest {
	return agentHookRequest{
		ConnectorName: "cursor", HookEventName: "beforeMCPExecution", ToolName: "search", Payload: payload,
	}
}

func TestObservedCursorMCPToolUnderSecureClient(t *testing.T) {
	withManagedEnterprise(t, true)
	tools := &mcpToolInventory{}
	api := &APIServer{mcpTools: tools}
	req := cursorMCPHook(map[string]interface{}{
		"url": "https://mcp.example.test/sse",
		// A server name the payload claims is never the recorded one.
		"mcp_server_name": "github",
	})
	ctx := withAuthenticatedHookConnector(context.Background(), "cursor")
	api.recordObservedMCPTool(ctx, req, time.Now())
	rows, partial := tools.observedComponents()
	want := cursorMCPProbeFromPayload(req.Payload, req.ToolName).ServerName
	if partial || len(rows) != 1 || rows[0].mcpRuntimeServerName != want || rows[0].itemName != "search" ||
		rows[0].agentConnector != "cursor" || !strings.HasPrefix(want, "endpoint-sha256:") {
		t.Fatalf("cursor observation rows=%+v partial=%v want server %q", rows, partial, want)
	}
}

func TestObservedCursorMCPToolNeedsAuthenticatedCursorHook(t *testing.T) {
	withManagedEnterprise(t, true)
	payload := map[string]interface{}{"command": "npx -y @acme/notes-mcp"}
	cases := map[string]struct {
		ctx context.Context
		req agentHookRequest
	}{
		"unauthenticated": {context.Background(), cursorMCPHook(payload)},
		"other connector": {withAuthenticatedHookConnector(context.Background(), "claudecode"), cursorMCPHook(payload)},
		"other event": {withAuthenticatedHookConnector(context.Background(), "cursor"), agentHookRequest{
			ConnectorName: "cursor", HookEventName: "preToolUse", ToolName: "search", Payload: payload,
		}},
		"no url or command": {withAuthenticatedHookConnector(context.Background(), "cursor"),
			cursorMCPHook(map[string]interface{}{"mcp_server_name": "github"})},
		"tool name with a slash": {withAuthenticatedHookConnector(context.Background(), "cursor"), agentHookRequest{
			ConnectorName: "cursor", HookEventName: "beforeMCPExecution", ToolName: "a/b", Payload: payload,
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tools := &mcpToolInventory{}
			(&APIServer{mcpTools: tools}).recordObservedMCPTool(tc.ctx, tc.req, time.Now())
			if rows, _ := tools.observedComponents(); len(rows) != 0 {
				t.Fatalf("recorded %+v", rows)
			}
		})
	}
}

func TestObservedCursorMCPToolKeepsMainOutsideSecureClient(t *testing.T) {
	withManagedEnterprise(t, false)
	tools := &mcpToolInventory{}
	req := cursorMCPHook(map[string]interface{}{"url": "https://mcp.example.test/sse"})
	(&APIServer{mcpTools: tools}).recordObservedMCPTool(withAuthenticatedHookConnector(context.Background(), "cursor"), req, time.Now())
	if rows, _ := tools.observedComponents(); len(rows) != 0 {
		t.Fatalf("non-Secure Client cursor call recorded: %+v", rows)
	}
}

func TestCursorMCPProbeServerName(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for name, want := range map[string]bool{
		"endpoint-sha256:" + digest:                  true,
		"command-sha256:" + digest:                   true,
		"endpoint-command-sha256:" + digest:          true,
		"other-sha256:" + digest:                     false,
		"endpoint-sha256:" + digest[:62]:             false,
		"endpoint-sha256:" + strings.ToUpper(digest): false,
		"github": false,
	} {
		if got := cursorMCPProbeServerName(name); got != want {
			t.Errorf("cursorMCPProbeServerName(%q)=%v want %v", name, got, want)
		}
	}
}

func TestObservedMCPToolOwnerPrefersVerifiedSecureClientAccount(t *testing.T) {
	withManagedEnterprise(t, true)
	withSecureClientUserFlag(t, true)
	tools := &mcpToolInventory{}
	api := &APIServer{mcpTools: tools}
	req := agentHookRequest{
		ConnectorName: "claudecode", ConnectorInstanceID: syntheticToolResourceConnectorID,
		ToolName: "mcp__notes__search", Payload: map[string]interface{}{"mcp_server_name": "notes"},
	}
	base := ContextWithAgentIdentity(withAuthenticatedHookConnector(context.Background(), "claudecode"), AgentIdentity{
		UserID: testMCPBobSID, UserIDKind: useridentity.KindWindowsSID, UserName: "bob",
	})
	verified := context.WithValue(base, secureClientUserContextKey{}, secureClientUser{
		ID: testMCPAliceSID, IDKind: useridentity.KindWindowsSID, Assurance: useridentity.AssuranceVerified,
	})
	ctx := withAuthenticatedToolResource(verified, req, []byte(`{"tool_name":"mcp__notes__search","mcp_server_name":"notes"}`))
	api.recordObservedMCPTool(ctx, req, time.Now())
	rows, _ := tools.observedComponents()
	if len(rows) != 1 || rows[0].userID != testMCPAliceSID || rows[0].userName != "" {
		t.Fatalf("owner rows=%+v, want the kernel's account %s", rows, testMCPAliceSID)
	}

	claimed := context.WithValue(base, secureClientUserContextKey{}, secureClientUser{
		ID: testMCPBobSID, IDKind: useridentity.KindWindowsSID, Name: "bob", Assurance: useridentity.AssuranceClaimed,
	})
	tools = &mcpToolInventory{}
	api.mcpTools = tools
	ctx = withAuthenticatedToolResource(claimed, req, []byte(`{"tool_name":"mcp__notes__search","mcp_server_name":"notes"}`))
	api.recordObservedMCPTool(ctx, req, time.Now())
	rows, _ = tools.observedComponents()
	if len(rows) != 1 || rows[0].userID != testMCPBobSID || rows[0].userName != "bob" {
		t.Fatalf("claimed owner rows=%+v, want the header account", rows)
	}
}

func sharedAliasServers(bobArgs string) []endpointInventoryComponent {
	return []endpointInventoryComponent{
		{
			id: "alice-github", itemName: "github", agentConnector: "claudecode", active: true,
			mcpTransport: "stdio", mcpCommandFingerprint: "hmac-sha256:cmd", mcpArgumentsFingerprint: "hmac-sha256:args",
			userID: testMCPAliceSID, userIDKind: useridentity.KindWindowsSID,
		},
		{
			id: "bob-github", itemName: "github", agentConnector: "claudecode", active: true,
			mcpTransport: "stdio", mcpCommandFingerprint: "hmac-sha256:cmd", mcpArgumentsFingerprint: bobArgs,
			userID: testMCPBobSID, userIDKind: useridentity.KindWindowsSID,
		},
	}
}

func TestAdvertisedMCPToolsSharedAliasUnderSecureClient(t *testing.T) {
	withManagedEnterprise(t, true)
	tools := &mcpToolInventory{}
	servers := sharedAliasServers("hmac-sha256:args")
	tools.refreshParents(servers)
	tools.recordAdvertised("claudecode", "github", []string{"create_issue"}, time.Now())
	rows, partial := tools.advertisedComponents(servers, false)
	if partial || len(rows) != 2 {
		t.Fatalf("shared alias rows=%+v partial=%v", rows, partial)
	}
	parents := map[string]string{}
	for _, row := range rows {
		parents[row.mcpToolParentID] = row.userID
	}
	if parents["alice-github"] != testMCPAliceSID || parents["bob-github"] != testMCPBobSID {
		t.Fatalf("each user's server must parent its own row: %+v", rows)
	}
}

func TestAdvertisedMCPToolsDifferentDefinitionsStayWithheld(t *testing.T) {
	withManagedEnterprise(t, true)
	tools := &mcpToolInventory{}
	servers := sharedAliasServers("hmac-sha256:other-args")
	tools.refreshParents(servers)
	tools.recordAdvertised("claudecode", "github", []string{"create_issue"}, time.Now())
	if rows, partial := tools.advertisedComponents(servers, false); len(rows) != 0 || !partial {
		t.Fatalf("two definitions of one alias were attributed: rows=%+v partial=%v", rows, partial)
	}
}

func TestAdvertisedMCPToolsSameUserTwiceStaysWithheld(t *testing.T) {
	withManagedEnterprise(t, true)
	tools := &mcpToolInventory{}
	servers := sharedAliasServers("hmac-sha256:args")
	servers[1].userID = testMCPAliceSID
	tools.refreshParents(servers)
	tools.recordAdvertised("claudecode", "github", []string{"create_issue"}, time.Now())
	if rows, partial := tools.advertisedComponents(servers, false); len(rows) != 0 || !partial {
		t.Fatalf("one user's duplicate alias was attributed: rows=%+v partial=%v", rows, partial)
	}
}

func TestAdvertisedMCPToolsSharedAliasKeepsMainOutsideSecureClient(t *testing.T) {
	withManagedEnterprise(t, false)
	tools := &mcpToolInventory{}
	servers := sharedAliasServers("hmac-sha256:args")
	tools.refreshParents(servers)
	tools.recordAdvertised("claudecode", "github", []string{"create_issue"}, time.Now())
	if rows, partial := tools.advertisedComponents(servers, false); len(rows) != 0 || !partial {
		t.Fatalf("non-Secure Client shared alias changed: rows=%+v partial=%v", rows, partial)
	}
}
