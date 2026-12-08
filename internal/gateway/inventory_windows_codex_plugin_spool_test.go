// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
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

// A managed Windows gateway projects the Codex plugin servers the enumerator
// published with the account's config.toml servers, each under the runtime
// name Codex reports its tools with, so an observed tool attaches. It reads
// nothing in the profile: a server only the profile holds never appears. The
// incomplete note keeps the published rows and marks Codex incomplete, as an
// untrusted note does; a spool an older enumerator wrote has no note and is
// complete.
func TestManagedWindowsInventoryProjectsCodexPluginServersFromTheSpool(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	t.Setenv("HOME", home)
	profileConfig := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(profileConfig), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profileConfig, []byte("[plugins.\"decoy@m\"]\nenabled = true\n[mcp_servers.profile-only]\ncommand = 'node'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	record, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sid, []config.MCPServerEntry{
		{Name: "sam-codex-smoke", Command: "python3", Source: `C:\Users\alice\.codex\config.toml`, SourceScope: "user"},
		{Name: "cua_repl", Command: "node_repl", Source: `C:\Users\alice\.codex\plugins\cache\m\p\1\.mcp.json`, SourceScope: "plugin"},
		{Name: "acme-notes", Command: "notes", SourceScope: "plugin"},
		{Name: "codex_app", Command: "launch", SourceScope: "plugin", Disabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+".json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	previousTrust := validateManagedGuardianAuthorization
	t.Cleanup(func() { validateManagedGuardianAuthorization = previousTrust })
	untrustedNote := false
	validateManagedGuardianAuthorization = func(path, _ string) error {
		if untrustedNote && strings.HasSuffix(path, enterprisehooks.MCPSpoolIncompleteSuffix) {
			return errors.New("not written by the guardian")
		}
		return nil
	}
	windowsConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileSecureClient},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{home}},
	}
	guard := func(path string) error {
		t.Errorf("the managed Windows inventory checked the profile path %s", path)
		return errors.New("profile")
	}
	project := func(stage string, wantIncomplete bool) {
		t.Helper()
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard)
		_, codexIncomplete := status.incompleteConnectors["codex"]
		if status.partial != wantIncomplete || codexIncomplete != wantIncomplete {
			t.Fatalf("%s: status %+v, want incomplete %v", stage, status, wantIncomplete)
		}
		byName := map[string]endpointInventoryComponent{}
		for _, row := range rows {
			if row.componentType != "mcp_server" || row.agentConnector != "codex" {
				t.Fatalf("%s: row %+v", stage, row)
			}
			byName[row.itemName] = row
		}
		if len(rows) != 4 {
			t.Fatalf("%s: rows %v, want the four published servers and nothing from the profile", stage, byName)
		}
		for name, want := range map[string]struct {
			runtime, scope string
			disabled       bool
		}{
			"sam-codex-smoke": {"sam_codex_smoke", "user", false},
			"cua_repl":        {"cua_repl", "plugin", false},
			"acme-notes":      {"acme_notes", "plugin", false},
			"codex_app":       {"codex_app", "plugin", true},
		} {
			row, ok := byName[name]
			if !ok || row.mcpRuntimeServerName != want.runtime || row.mcpSourceScope != want.scope ||
				row.mcpDisabled == nil || *row.mcpDisabled != want.disabled {
				t.Fatalf("%s: %s = %+v, want runtime %q scope %q disabled %v", stage, name, row, want.runtime, want.scope, want.disabled)
			}
		}
	}

	project("spool without a note", false)

	note, err := enterprisehooks.MarshalMCPSpoolIncomplete(sid, "alice", home, errors.New("Codex plugin folder is a link"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolIncompleteSuffix), note, 0o600); err != nil {
		t.Fatal(err)
	}
	project("incomplete note", true)

	untrustedNote = true
	project("untrusted note", true)
}

// Two publishes between the gateway's note checks (a partial record with its
// note, then a full record and the note removed) do not pass the partial
// record off as whole: no note is seen on either side, but the record read
// again has changed. Nor does a third publish that repeats the partial
// record's bytes before that read: it is another publication. The spool has
// no generation sidecar, as an older enumerator left it, so the record
// files are compared.
func TestManagedWindowsInventorySpoolPartialThenFullPublishIsIncomplete(t *testing.T) {
	home := t.TempDir()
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
	recordPath := filepath.Join(spoolDir, sid+".json")
	notePath := filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolIncompleteSuffix)
	// Each publish renames a new file over the record, as the enumerator
	// does. Every published file keeps a link in history, so the file system
	// cannot hand a later publish the identity of an earlier one.
	history := t.TempDir()
	published := 0
	publish := func(names ...string) {
		t.Helper()
		var servers []config.MCPServerEntry
		for _, name := range names {
			servers = append(servers, config.MCPServerEntry{Name: name, Command: "node", SourceScope: "plugin"})
		}
		data, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sid, servers)
		if err != nil {
			t.Fatal(err)
		}
		published++
		kept := filepath.Join(history, fmt.Sprintf("%d.json", published))
		if err := os.WriteFile(kept, data, 0o600); err != nil {
			t.Fatal(err)
		}
		tmp := recordPath + ".tmp"
		if err := os.Link(kept, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, recordPath); err != nil {
			t.Fatal(err)
		}
	}
	writeNote := func() {
		t.Helper()
		note, err := enterprisehooks.MarshalMCPSpoolIncomplete(sid, "alice", home, errors.New("Codex plugin folder is a link"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(notePath, note, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	publish("notes", "time")

	previousTrust, previousIncomplete := validateManagedGuardianAuthorization, enrolledSpoolMCPIncomplete
	t.Cleanup(func() {
		validateManagedGuardianAuthorization, enrolledSpoolMCPIncomplete = previousTrust, previousIncomplete
	})
	interleave, republish := false, false
	recordReads, noteChecks := 0, 0
	validateManagedGuardianAuthorization = func(path, _ string) error {
		if path == recordPath {
			recordReads++
			if interleave && (recordReads == 1 || republish && recordReads == 2) {
				// The enumerator publishes a partial record, note first.
				writeNote()
				publish("notes")
			}
		}
		return nil
	}
	enrolledSpoolMCPIncomplete = func(dir, sid string) bool {
		noteChecks++
		if interleave && noteChecks == 2 {
			// It then publishes a full record and removes the note.
			publish("notes", "time")
			if err := os.Remove(notePath); err != nil {
				t.Fatal(err)
			}
		}
		return previousIncomplete(dir, sid)
	}
	windowsConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileSecureClient},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{home}},
	}
	guard := func(string) error { return errors.New("profile") }

	if _, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard); status.partial {
		t.Fatalf("a steady full record: status %+v, want complete", status)
	}

	for _, again := range []bool{false, true} {
		publish("notes", "time")
		if err := os.Remove(notePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		interleave, republish, recordReads, noteChecks = true, again, 0, 0
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard)
		interleave = false
		if _, incomplete := status.incompleteConnectors["codex"]; !incomplete || noteChecks != 2 || recordReads != 2 {
			t.Fatalf("partial then full publish (partial again %v): status %+v (note checks %d, record reads %d), want codex incomplete",
				again, status, noteChecks, recordReads)
		}
		if len(rows) != 1 || rows[0].itemName != "notes" {
			t.Fatalf("partial again %v: rows %+v, want the partial record's one server", again, rows)
		}
	}
}

// With a generation sidecar, a partial record published again between the
// gateway's reads is caught even when the system hands it the same file, the
// same modification time and the same bytes as the partial record the
// gateway read: the generation read after the second note check has moved
// on. A sidecar that disappears between the reads counts as incomplete too.
func TestManagedWindowsInventorySpoolGenerationCatchesARepublishedRecord(t *testing.T) {
	home := t.TempDir()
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
	recordPath := filepath.Join(spoolDir, sid+".json")
	notePath := filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolIncompleteSuffix)
	generationPath := filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolGenerationSuffix)
	// Every record is written in place with one modification time: the
	// file ID, the time and, for a repeated record, the bytes all match.
	stamp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	generation := uint64(0)
	publish := func(names ...string) {
		t.Helper()
		generation++
		sidecar, err := enterprisehooks.MarshalMCPSpoolGeneration(sid, generation)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(generationPath, sidecar, 0o600); err != nil {
			t.Fatal(err)
		}
		var servers []config.MCPServerEntry
		for _, name := range names {
			servers = append(servers, config.MCPServerEntry{Name: name, Command: "node", SourceScope: "plugin"})
		}
		data, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sid, servers)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recordPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(recordPath, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	writeNote := func() {
		t.Helper()
		note, err := enterprisehooks.MarshalMCPSpoolIncomplete(sid, "alice", home, errors.New("Codex plugin folder is a link"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(notePath, note, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeNote := func() {
		t.Helper()
		if err := os.Remove(notePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	publish("notes", "time")

	previousTrust, previousIncomplete := validateManagedGuardianAuthorization, enrolledSpoolMCPIncomplete
	t.Cleanup(func() {
		validateManagedGuardianAuthorization, enrolledSpoolMCPIncomplete = previousTrust, previousIncomplete
	})
	var lastGenerationRead, afterNoteChecks func()
	recordReads, noteChecks, generationReads := 0, 0, 0
	validateManagedGuardianAuthorization = func(path, _ string) error {
		switch path {
		case recordPath:
			recordReads++
			if lastGenerationRead != nil && recordReads == 1 {
				writeNote()
				publish("notes")
			}
		case generationPath:
			generationReads++
			if lastGenerationRead != nil && generationReads == 2 {
				lastGenerationRead()
			}
		}
		return nil
	}
	enrolledSpoolMCPIncomplete = func(dir, sid string) bool {
		noteChecks++
		if lastGenerationRead != nil && noteChecks == 2 {
			publish("notes", "time")
			removeNote()
			if afterNoteChecks != nil {
				afterNoteChecks()
			}
		}
		return previousIncomplete(dir, sid)
	}
	windowsConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileSecureClient},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{home}},
	}
	guard := func(string) error { return errors.New("profile") }

	if _, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard); status.partial || generationReads != 2 {
		t.Fatalf("a steady full record: status %+v (generation reads %d), want complete", status, generationReads)
	}

	for _, tc := range []struct {
		name            string
		last            func()
		afterNoteChecks func()
		generationReads int
	}{
		// The enumerator publishes the partial record again, note first.
		{"partial again", func() {
			writeNote()
			publish("notes")
		}, nil, 2},
		// The sidecar goes after the second read finds it, so its open fails.
		{"generation removed", func() {
			publish("notes")
			if err := os.Remove(generationPath); err != nil {
				t.Fatal(err)
			}
		}, nil, 2},
		// The sidecar is gone before the second read, which finds none.
		{"generation absent", func() {}, func() {
			if err := os.Remove(generationPath); err != nil {
				t.Fatal(err)
			}
		}, 1},
	} {
		publish("notes", "time")
		removeNote()
		lastGenerationRead, afterNoteChecks, recordReads, noteChecks, generationReads = tc.last, tc.afterNoteChecks, 0, 0, 0
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard)
		lastGenerationRead, afterNoteChecks = nil, nil
		if _, incomplete := status.incompleteConnectors["codex"]; !incomplete || recordReads != 1 || generationReads != tc.generationReads {
			t.Errorf("%s: status %+v (record reads %d, generation reads %d), want codex incomplete from one record read",
				tc.name, status, recordReads, generationReads)
		}
		if len(rows) != 1 || rows[0].itemName != "notes" {
			t.Errorf("%s: rows %+v, want the partial record's one server", tc.name, rows)
		}
	}
}
