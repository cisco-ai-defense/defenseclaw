// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// writeClaudePluginNamingMissingFile installs, below home, a Claude Code
// plugin whose manifest names a server file that does not exist, beside the
// account's own .claude.json server.
func writeClaudePluginNamingMissingFile(t *testing.T, home string) {
	t.Helper()
	claudeDir := filepath.Join(home, ".claude")
	install := filepath.Join(claudeDir, "plugins", "cache", "usm", "usm-kit", "1.0.0")
	writeCursorInventoryFile(t, filepath.Join(install, ".claude-plugin", "plugin.json"), `{"name":"usm-kit","mcpServers":"./servers.json"}`)
	writeCursorInventoryFile(t, filepath.Join(claudeDir, "plugins", "installed_plugins.json"),
		`{"version":2,"plugins":{"usm-kit@usm":[{"installPath":`+jsonQuote(install)+`}]}}`)
	writeCursorInventoryFile(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"acme.notes":{"command":"notes"}}}`)
}

// A plugin server file the manifest names but that is missing leaves the
// Claude Code collection incomplete in the daemon-home pass and in a
// configured home, with the readable servers kept: the plugin error is not
// an absent source.
func TestClaudePluginMissingNamedFileLeavesTheCollectionIncomplete(t *testing.T) {
	emptyDaemonHome(t)
	home := t.TempDir()
	writeClaudePluginNamingMissingFile(t, home)
	rows, status := pluginMCPInventoryRows(t, home, "claudecode")
	if _, incomplete := status.incompleteConnectors["claudecode"]; !status.partial || !incomplete || len(rows["claudecode/acme.notes"]) != 1 {
		t.Fatalf("configured home: rows = %+v status = %+v, want the readable server and an incomplete collection", rows, status)
	}

	daemonHome := t.TempDir()
	t.Setenv("HOME", daemonHome)
	t.Setenv("USERPROFILE", daemonHome)
	writeClaudePluginNamingMissingFile(t, daemonHome)
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "claudecode", description: "test"}); err != nil {
		t.Fatal(err)
	}
	daemonRows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(&config.Config{}, registry, "darwin", func(string) error { return nil })
	kept := false
	for _, row := range daemonRows {
		kept = kept || row.itemName == "acme.notes"
	}
	if _, incomplete := status.incompleteConnectors["claudecode"]; !incomplete || !kept {
		t.Fatalf("daemon home: rows = %+v status = %+v, want the readable server and an incomplete collection", daemonRows, status)
	}
}

// The enumerator writes the incomplete note before a partial record and
// removes it only after a full one: a note removed while the gateway reads
// the record still marks the collection incomplete, since the record read
// may be the partial one.
func TestManagedWindowsInventoryChecksTheIncompleteNoteAroundTheRecord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "codex", description: "test"}); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	const sid = "S-1-5-21-1-2-3-1001"
	raw, err := json.Marshal(managedGuardianAuthorization{
		Version: 1, UpdatedAt: time.Now().UTC().Format(time.RFC3339), OK: true, TargetCount: 1, SuccessCount: 1,
		ProtectedTargets: []managedGuardianAuthorizationTarget{{User: "alice", UserHome: home, SID: sid, Connector: "codex", OK: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := enterprisehooks.MCPSpoolDir(managed.HookGuardianAuthorizationDir(dataDir), "codex")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed.HookGuardianAuthorizationPath(dataDir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	record, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sid, []config.MCPServerEntry{{Name: "sam-codex-smoke", Command: "python3", SourceScope: "user"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+".json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	note, err := enterprisehooks.MarshalMCPSpoolIncomplete(sid, "alice", home, os.ErrPermission)
	if err != nil {
		t.Fatal(err)
	}
	notePath := filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolIncompleteSuffix)
	if err := os.WriteFile(notePath, note, 0o600); err != nil {
		t.Fatal(err)
	}
	previousTrust := validateManagedGuardianAuthorization
	t.Cleanup(func() { validateManagedGuardianAuthorization = previousTrust })
	validateManagedGuardianAuthorization = func(path, _ string) error {
		if strings.HasSuffix(path, sid+".json") {
			if err := os.Remove(notePath); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		return nil
	}
	windowsConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileSecureClient},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{home}},
	}
	rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", func(string) error { return nil })
	if _, incomplete := status.incompleteConnectors["codex"]; !incomplete || len(rows) != 1 {
		t.Fatalf("rows = %+v status = %+v, want the published row and an incomplete Codex collection", rows, status)
	}
	if _, err := os.Stat(notePath); !os.IsNotExist(err) {
		t.Fatalf("the note was not removed during the record read: %v", err)
	}
}
