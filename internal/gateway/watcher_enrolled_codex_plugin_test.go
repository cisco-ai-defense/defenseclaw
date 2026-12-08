// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// An enrolled home the gateway reads itself, whose enabled Codex plugin
// cannot be read, is handled as a partial spool record is on Windows: the
// servers that were read are still admitted, the user's Codex calls are not
// refused, and inventory marks Codex incomplete rather than taking the
// plugin's servers for removed.
func TestEnrolledCodexPluginReadErrorLeavesTheUserPartial(t *testing.T) {
	restore := validateManagedGuardianAuthorization
	validateManagedGuardianAuthorization = func(string, string) error { return nil }
	t.Cleanup(func() { validateManagedGuardianAuthorization = restore })
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "service"))
	homes := map[string]string{"alice": filepath.Join(root, "alice"), "bob": filepath.Join(root, "bob")}
	sids := map[string]string{"alice": "S-1-5-21-1-1001", "bob": "S-1-5-21-1-1002"}
	dataDir := filepath.Join(root, "data")
	var targets []map[string]any
	for user, home := range homes {
		targets = append(targets, map[string]any{"user": user, "user_home": home, "sid": sids[user], "connector": "codex", "ok": true})
	}
	raw, err := json.Marshal(map[string]any{
		"version": 1, "updated_at": time.Now().UTC().Format(time.RFC3339), "ok": true,
		"target_count": len(targets), "success_count": len(targets), "failure_count": 0, "protected_targets": targets,
	})
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := filepath.Join(managed.HookGuardianAuthorizationDir(dataDir), "codex-mcp")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed.HookGuardianAuthorizationPath(dataDir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for user, home := range homes {
		record, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sids[user], nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(spoolDir, sids[user]+".json"), record, 0o600); err != nil {
			t.Fatal(err)
		}
		cache := filepath.Join(home, ".codex", "plugins", "cache", "market")
		if err := os.MkdirAll(cache, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(`[mcp_servers.keep]
command = "npx"
args = ["-y", "keep-server"]

[plugins."tools@market"]
enabled = true
`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// alice's plugin folder is a link, which is refused; bob has no plugin
	// folder at all, which enables nothing.
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(homes["alice"], ".codex", "plugins", "cache", "market", "tools")); err != nil {
		t.Fatal(err)
	}

	set := resolveEnrolledWatchSet(&config.Config{DataDir: dataDir}, connector.NewDefaultRegistry(),
		config.GatewayWatcherConfig{Enabled: true}, filepath.Join(root, "service"))
	if len(set.mcpUnreadable) != 0 {
		t.Fatalf("unreadable %+v, want no user's Codex calls refused for a plugin read error", set.mcpUnreadable)
	}
	servers, _ := set.live.list()
	kept := map[string]bool{}
	for _, server := range servers {
		if server.Connector == "codex" && server.Name == "keep" {
			kept[server.Home] = true
		}
	}
	if !kept[homes["alice"]] || !kept[homes["bob"]] {
		t.Fatalf("servers %+v, want each user's readable server still admitted", servers)
	}

	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "codex", description: "test"}); err != nil {
		t.Fatal(err)
	}
	for user, wantIncomplete := range map[string]bool{"alice": true, "bob": false} {
		cfg := &config.Config{DataDir: dataDir, AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{homes[user]}}}
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(cfg, registry, runtime.GOOS, func(string) error { return nil })
		if _, incomplete := status.incompleteConnectors["codex"]; incomplete != wantIncomplete {
			t.Fatalf("%s: inventory status %+v, want codex incomplete=%v", user, status, wantIncomplete)
		}
		if len(rows) != 1 || rows[0].itemName != "keep" {
			t.Fatalf("%s: inventory rows %+v, want the readable server", user, rows)
		}
	}
}
