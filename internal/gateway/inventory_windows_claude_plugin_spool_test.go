// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// A Secure Client Windows gateway projects the Claude Code plugin servers
// the enumerator published beside the .claude.json ones, each under the
// runtime name Claude Code's tool names carry (plugin_<plugin>_<server>), so
// an observed tool attaches, and a disabled plugin's server stays marked
// disabled. The incomplete note keeps the rows and marks Claude Code
// incomplete.
func TestManagedWindowsInventoryProjectsClaudePluginServersFromTheSpool(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "claudecode", description: "test"}); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	const sid = "S-1-5-21-1-2-3-1001"
	raw, err := json.Marshal(managedGuardianAuthorization{
		Version: 1, UpdatedAt: time.Now().UTC().Format(time.RFC3339), OK: true, TargetCount: 1, SuccessCount: 1,
		ProtectedTargets: []managedGuardianAuthorizationTarget{{User: "alice", UserHome: home, SID: sid, Connector: "claudecode", OK: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := enterprisehooks.MCPSpoolDir(managed.HookGuardianAuthorizationDir(dataDir), "claudecode")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed.HookGuardianAuthorizationPath(dataDir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	record, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sid, []config.MCPServerEntry{
		{Name: "user-srv", Command: "u", Connector: "claudecode"},
		{Name: "plugin:usm-kit:kit-time", Command: `C:\Users\alice\.claude\plugins\cache\usm\usm-kit\1.0.0\bin\time.exe`, SourceScope: "plugin"},
		{Name: "plugin:off-kit:notes", URL: "https://notes.example/mcp", SourceScope: "plugin", Disabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+".json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	previousTrust := validateManagedGuardianAuthorization
	t.Cleanup(func() { validateManagedGuardianAuthorization = previousTrust })
	validateManagedGuardianAuthorization = func(string, string) error { return nil }
	windowsConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileSecureClient},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{home}},
	}
	guard := func(path string) error {
		t.Errorf("the managed Windows inventory checked the profile path %s", path)
		return errors.New("profile")
	}
	check := func(stage string, wantIncomplete bool) {
		t.Helper()
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard)
		_, incomplete := status.incompleteConnectors["claudecode"]
		if status.partial != wantIncomplete || incomplete != wantIncomplete {
			t.Fatalf("%s: status %+v, want incomplete %v", stage, status, wantIncomplete)
		}
		byName := map[string]endpointInventoryComponent{}
		for _, row := range rows {
			if row.componentType != "mcp_server" || row.agentConnector != "claudecode" {
				t.Fatalf("%s: row %+v", stage, row)
			}
			byName[row.itemName] = row
		}
		if len(byName) != 3 {
			t.Fatalf("%s: rows %v, want the three published servers", stage, byName)
		}
		for name, want := range map[string]struct {
			runtime, scope string
			disabled       bool
		}{
			"plugin:usm-kit:kit-time": {"plugin_usm-kit_kit-time", "plugin", false},
			"plugin:off-kit:notes":    {"plugin_off-kit_notes", "plugin", true},
		} {
			row, ok := byName[name]
			if !ok || row.mcpRuntimeServerName != want.runtime || row.mcpSourceScope != want.scope ||
				row.mcpDisabled == nil || *row.mcpDisabled != want.disabled {
				t.Fatalf("%s: %s = %+v, want runtime %q scope %q disabled %v", stage, name, row, want.runtime, want.scope, want.disabled)
			}
		}
	}
	check("spool without a note", false)

	note, err := enterprisehooks.MarshalMCPSpoolIncomplete(sid, "alice", home, errors.New("CLAUDE_CONFIG_DIR moves the account's Claude Code plugins"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolIncompleteSuffix), note, 0o600); err != nil {
		t.Fatal(err)
	}
	check("incomplete note", true)
}
