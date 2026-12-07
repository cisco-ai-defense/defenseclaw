// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package mcpasuser

import (
	"strings"
	"testing"
)

// Cursor is published for inventory and status only: it keeps its record
// folder and status code, but no server of it is admitted or started as its
// user. The connectors published for admission are unchanged.
func TestCursorIsPublishedForInventoryOnly(t *testing.T) {
	cursor, ok := LookupPublished("cursor")
	if !ok || !cursor.InventoryOnly || cursor.SpoolDir != "cursor-mcp" || cursor.Unreadable != "cursor_mcp_unreadable" {
		t.Fatalf("cursor = %+v, %v; want an inventory-only publication", cursor, ok)
	}
	if PublishedConnector("cursor") {
		t.Fatal("Cursor servers are published for admission")
	}
	request := Request{Version: ProtocolVersion, GatewayService: "DefenseClawGateway", SID: "S-1-5-21-1-1001",
		Connector: "cursor", Name: "atlassian", Digest: strings.Repeat("0", 64)}
	if err := request.Validate(); err == nil {
		t.Fatal("a relay request may start a Cursor server as its user")
	}
	for _, name := range []string{"claudecode", "kiro", "codex"} {
		published, ok := LookupPublished(name)
		if !ok || published.InventoryOnly || !PublishedConnector(name) {
			t.Fatalf("%s = %+v, %v; want it published for admission", name, published, ok)
		}
		request.Connector = name
		if err := request.Validate(); err != nil {
			t.Fatalf("%s relay request: %v", name, err)
		}
	}
}
