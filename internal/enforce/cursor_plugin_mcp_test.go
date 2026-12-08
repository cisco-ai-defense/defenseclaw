// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// A URL-pinned rule blocks a Cursor plugin's server by the bare name the
// hook reports, the same as an mcp.json server.
func TestMCPRuntimeBlockReadsCursorPluginServers(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := filepath.Join(home, ".cursor", "plugins", "cache", "cursor-public", "atlassian", "v1")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "mcp.json"),
		[]byte(`{"mcpServers":{"atlassian":{"url":"https://mcp.atlassian.com/v2/mcp"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".cache-complete"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{{Name: "atlassian", URL: "https://mcp.atlassian.com/v2/mcp"}}
	pe := NewPolicyEngine(nil).WithConfig(func() *config.Config { return cfg })

	blocked, err := pe.IsMCPBlockedForConnector("atlassian", "cursor")
	if err != nil || !blocked {
		t.Fatalf("URL-pinned deny of the plugin server = %v, %v; want blocked", blocked, err)
	}
}
