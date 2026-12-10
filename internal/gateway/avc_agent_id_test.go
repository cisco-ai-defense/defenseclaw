// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
)

const testAvcAgentCMID = "c7a1e4f2-3b9d-4e8a-bf15-6d2c0a9e7b34"

// avcAgentToken signs claims as a PASETO v2.public token.
func avcAgentToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	return "v2.public." + base64.RawURLEncoding.EncodeToString(append(payload, ed25519.Sign(key, payload)...))
}

// withAvcAgentGate turns the AI Defense 2.0 gate on (or off) for one
// test, with a fresh registry, device ID and state file, and restores the
// package state afterward.
func withAvcAgentGate(t *testing.T, on bool) string {
	t.Helper()
	dataDir := t.TempDir()
	reset := func() {
		avcAgentSaves.Wait()
		avcAgentOn.Store(false)
		avcAgents.Replace(nil)
		avcAgentCMID = avcagentid.CMIDCache{}
		avcAgentStateMu.Lock()
		avcAgentStatePath, avcAgentKnownInstalls = "", nil
		avcAgentsScanned.Store(false)
		avcAgentStateMu.Unlock()
		avcAgentGOOS = "darwin"
	}
	reset()
	t.Cleanup(func() {
		reset()
		avcAgentGOOS = defaultAvcAgentGOOS
	})
	cfg := &config.Config{DeploymentMode: "managed_enterprise", DataDir: dataDir}
	if on {
		cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	}
	setAvcAgentPosture(cfg)
	if avcAgentActive() != on {
		t.Fatalf("gate = %v, want %v", avcAgentActive(), on)
	}
	return dataDir
}

var defaultAvcAgentGOOS = avcAgentGOOS

func registerTestInstalls(t *testing.T, installs ...inventory.AgentInstall) {
	t.Helper()
	observeAvcAgentToken(avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID}))
	refreshAvcAgents(&inventory.AIDiscoveryReport{AgentInstalls: installs, AgentInstallsCollected: true})
}

func hookHeader(executable string) http.Header {
	header := http.Header{}
	if executable != "" {
		header.Set(hookexec.AgentExecutableHeader, executable)
	}
	return header
}

func TestAvcAgentIsOffOutsideAIDefense2(t *testing.T) {
	for name, cfg := range map[string]*config.Config{
		"OSS":                    {},
		"Secure Client with 1.0": {DeploymentMode: "managed_enterprise"},
		"standalone with gen 2 set": func() *config.Config {
			c := &config.Config{DeploymentMode: "managed_enterprise"}
			c.Enterprise.Profile = "standalone"
			c.CiscoAIDefense.SetAIDefenseGeneration("2")
			return c
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			withAvcAgentGate(t, false)
			setAvcAgentPosture(cfg)
			if avcAgentActive() {
				t.Fatal("gate on")
			}
			registerTestInstalls(t, inventory.AgentInstall{Connector: "claudecode", Path: "/opt/homebrew/bin/claude"})
			if got := avcAgents.Installs(); len(got) != 0 {
				t.Fatalf("installs registered off the gate: %v", got)
			}
			if got := avcAgentCMID.CMID(); got != "" {
				t.Fatalf("device ID read off the gate: %q", got)
			}
			ctx := withAvcAgent(context.Background(), "claudecode", hookHeader("/opt/homebrew/bin/claude"))
			if ctx != context.Background() {
				t.Fatal("hook context changed off the gate")
			}
			if block := avcAgentInspectBlock(ctx); block != nil {
				t.Fatalf("inspect block off the gate: %v", block)
			}
			payload := map[string]interface{}{"messages": []interface{}{}}
			if attachDefenseClawInspectUser(ctx, payload, "https://example.invalid") || len(payload) != 1 {
				t.Fatalf("inspection payload changed off the gate: %v", payload)
			}
			var input observability.LogGuardrailEvaluationCompletedInput
			avcAgentFieldsFor(ctx).applyTo(&input)
			if !reflect.DeepEqual(input, observability.LogGuardrailEvaluationCompletedInput{}) {
				t.Fatal("record changed off the gate")
			}
			rows := []endpointInventoryComponent{{id: "x", componentType: "skill", agentConnector: "claudecode"}}
			if got := stampAvcAgentIDs(rows); got[0].avcAgentIDs != nil {
				t.Fatal("component stamped off the gate")
			}
			stamped := rows[0]
			stamped.avcAgentIDs = []string{"urn:x"}
			if managedInventoryComponentsDigest("k", rows) != managedInventoryComponentsDigest("k", []endpointInventoryComponent{stamped}) {
				t.Fatal("digest reads AVC agent ID fields off the gate")
			}
			if got := cursorMCPRuntimeFingerprint("cursor", config.MCPServerEntry{URL: "https://mcp.example.com"}); got != "" {
				t.Fatalf("runtime fingerprint off the gate: %q", got)
			}
			if _, err := os.Stat(filepath.Join(cfg.DataDir, avcAgentStateFile)); cfg.DataDir != "" && !os.IsNotExist(err) {
				t.Fatalf("state file written off the gate: %v", err)
			}
		})
	}
}

func TestAvcAgentResolvesHookCallsToDiscoveredInstalls(t *testing.T) {
	withAvcAgentGate(t, true)
	registerTestInstalls(t,
		inventory.AgentInstall{Connector: "claudecode", Path: "/opt/homebrew/bin/claude", Target: "/opt/homebrew/Caskroom/claude-code/2.0.1/claude", Vendor: "Anthropic"},
		inventory.AgentInstall{Connector: "cursor", Kind: "application", Path: "/Applications/Cursor.app"},
		inventory.AgentInstall{Connector: "openhands", Path: "/usr/local/bin/openhands"},
	)
	homebrew := "urn:cisco:avc:v1:cmid:" + testAvcAgentCMID + ":agent_class_id:claude-code:install_location:%2Fopt%2Fhomebrew%2Fbin%2Fclaude"
	if got := avcAgents.IDs("claudecode"); len(got) != 1 || got[0] != homebrew {
		t.Fatalf("claudecode installs = %v", got)
	}
	if got := avcAgents.IDs("openhands"); len(got) != 0 {
		t.Fatalf("an unknown class got an install: %v", got)
	}

	ctx := withAvcAgent(context.Background(), "claudecode", hookHeader("/opt/homebrew/Caskroom/claude-code/2.0.1/claude"))
	block := avcAgentInspectBlock(ctx)
	want := map[string]interface{}{
		"agent_id": homebrew, "agent_class_id": "urn:cisco:avc:agent-class:claude-code",
		"agent_type": "cli", "agent_id_resolution": "resolved",
	}
	if !reflect.DeepEqual(block, want) {
		t.Fatalf("inspect block = %v, want %v", block, want)
	}
	// dc_metadata.agent goes without a user block and is dropped with it.
	payload := map[string]interface{}{"messages": []interface{}{}}
	sent := attachDefenseClawInspectUser(ctx, payload, "https://avc-agent-id.example.invalid")
	dc, _ := payload["dc_metadata"].(map[string]interface{})
	if !sent || !reflect.DeepEqual(dc["agent"], want) || payload["metadata"] != nil {
		t.Fatalf("payload = %v, sent %v", payload, sent)
	}
	retried := false
	defenseClawInspectUserFallback(sent, payload, &retried)()
	if _, ok := payload["dc_metadata"]; ok || !retried {
		t.Fatalf("fallback kept dc_metadata: %v", payload)
	}

	var input observability.LogGuardrailEvaluationCompletedInput
	avcAgentFieldsFor(ctx).applyTo(&input)
	if id, _ := input.DefenseClawAgentAvcAgentID.Get(); id != homebrew {
		t.Fatalf("record AVC agent ID = %q", id)
	}
	if resolution, _ := input.DefenseClawAgentAvcResolution.Get(); resolution != "resolved" {
		t.Fatalf("record resolution = %q", resolution)
	}

	// A claim of an install discovery did not find never resolves.
	ctx = withAvcAgent(context.Background(), "claudecode", hookHeader("/tmp/evil/claude"))
	if block := avcAgentInspectBlock(ctx); block["agent_id"] != nil || block["agent_id_resolution"] != "unresolved" ||
		block["agent_class_id"] != "urn:cisco:avc:agent-class:claude-code" {
		t.Fatalf("undiscovered claim block = %v", block)
	}
	// Before discovery found the connector: unresolved, class only.
	ctx = withAvcAgent(context.Background(), "codex", nil)
	if block := avcAgentInspectBlock(ctx); block["agent_id"] != nil || block["agent_id_resolution"] != "unresolved" {
		t.Fatalf("pre-discovery block = %v", block)
	}
	// Scan and finding rows name the same install.
	ctx = withAvcAgent(context.Background(), "cursor", hookHeader("/Applications/Cursor.app/Contents/MacOS/Cursor"))
	correlation := ScanCorrelationFromContext(ctx)
	if !strings.Contains(correlation.AvcAgentID, "Cursor.app") || correlation.AvcAgentResolution != "resolved" {
		t.Fatalf("scan correlation = %+v", correlation)
	}
}

func TestAvcAgentAmbiguousWithSeveralInstalls(t *testing.T) {
	withAvcAgentGate(t, true)
	registerTestInstalls(t,
		inventory.AgentInstall{Connector: "claudecode", Path: "/opt/homebrew/bin/claude"},
		inventory.AgentInstall{Connector: "claudecode", Path: "/Users/alice/.local/share/claude/versions/2.0.1"},
	)
	if got := avcAgentInspectBlock(withAvcAgent(context.Background(), "claudecode", nil)); got["agent_id_resolution"] != "ambiguous" || got["agent_id"] != nil {
		t.Fatalf("no claim = %v", got)
	}
	got := avcAgentInspectBlock(withAvcAgent(context.Background(), "claudecode", hookHeader("/Users/alice/.local/share/claude/versions/2.0.2")))
	if got["agent_id_resolution"] != "resolved" || !strings.HasSuffix(got["agent_id"].(string), "%2FUsers%2Falice%2F.local%2Fshare%2Fclaude") {
		t.Fatalf("version-managed claim = %v", got)
	}
}

func TestAvcAgentWithoutDeviceIDResolvesNothing(t *testing.T) {
	withAvcAgentGate(t, true)
	refreshAvcAgents(&inventory.AIDiscoveryReport{
		AgentInstalls:          []inventory.AgentInstall{{Connector: "claudecode", Path: "/opt/homebrew/bin/claude"}},
		AgentInstallsCollected: true,
	})
	if got := avcAgents.Installs(); len(got) != 0 {
		t.Fatalf("installs without a device ID: %v", got)
	}
	if got := avcAgentInspectBlock(withAvcAgent(context.Background(), "claudecode", nil)); got["agent_id_resolution"] != "unresolved" {
		t.Fatalf("block = %v", got)
	}
}

func TestAvcAgentDeviceIDSurvivesARestart(t *testing.T) {
	dataDir := withAvcAgentGate(t, true)
	observeAvcAgentToken(avcAgentToken(t, map[string]any{"ucid": "Dev-42"}))
	path := filepath.Join(dataDir, avcAgentStateFile)
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(raw), `"cmid":"Dev-42"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state file = %s, %v", raw, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A new process, offline: the kept device ID names installs.
	avcAgentSaves.Wait()
	avcAgentCMID = avcagentid.CMIDCache{}
	avcAgentStateMu.Lock()
	avcAgentStatePath = ""
	avcAgentStateMu.Unlock()
	cfg := &config.Config{DeploymentMode: "managed_enterprise", DataDir: dataDir}
	cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	setAvcAgentPosture(cfg)
	// The device ID keeps its case, as the visibility agent embeds it.
	if got := avcAgentCMID.CMID(); got != "Dev-42" {
		t.Fatalf("device ID after restart = %q", got)
	}
}

func TestAgentInstallRecordsAndComponentAvcAgentIDs(t *testing.T) {
	dataDir := withAvcAgentGate(t, true)
	registerTestInstalls(t,
		inventory.AgentInstall{Connector: "cursor", Kind: "application", Path: "/Applications/Cursor.app", Display: "/Applications/Cursor.app", Vendor: "Anysphere"},
		inventory.AgentInstall{Connector: "claudecode", Path: "/Users/alice/.local/share/claude/versions/2.0.1", Display: "~/.local/share/claude/versions/2.0.1"},
	)
	users := avcAgentUsersOf([]endpointInventoryComponent{
		{agentConnector: "cursor", userID: "501", userIDKind: "posix_uid"},
		{agentConnector: "cursor", userID: "502"},
		{agentConnector: "codex", userID: "503"},
	})
	now := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	rows, ok := agentInstallComponents(users, now)
	if !ok || len(rows) != 2 {
		t.Fatalf("install rows = %d", len(rows))
	}
	var cursor, claude endpointInventoryComponent
	for _, row := range rows {
		if row.agentConnector == "cursor" {
			cursor = row
		} else {
			claude = row
		}
	}
	if cursor.componentType != "agent_install" || cursor.agentInstallType != "app" || cursor.agentInstallLocation != "/Applications/Cursor.app" ||
		cursor.agentClassID != "urn:cisco:avc:agent-class:cursor" || cursor.vendor != "Anysphere" ||
		!reflect.DeepEqual(cursor.avcAgentUsers, []string{"posix_uid:501", "posix_uid:502"}) ||
		cursor.agentInstallFirstSeen != "2026-12-01T09:30:00Z" {
		t.Fatalf("cursor install row = %+v", cursor)
	}
	if claude.agentInstallLocation != "/Users/alice/.local/share/claude" || claude.agentInstallDisplayLocation != "~/.local/share/claude" {
		t.Fatalf("claude install row = %+v", claude)
	}
	// The first-seen time is kept across cycles.
	if again, _ := agentInstallComponents(users, now.Add(time.Hour)); again[0].agentInstallFirstSeen != "2026-12-01T09:30:00Z" {
		t.Fatalf("first seen moved: %q", again[0].agentInstallFirstSeen)
	}
	if raw, err := os.ReadFile(filepath.Join(dataDir, avcAgentStateFile)); err != nil || !strings.Contains(string(raw), cursor.avcAgentID) {
		t.Fatalf("state file = %s, %v", raw, err)
	}
	if eligible := managedInventorySnapshotEligible(endpointAgentInstallSource, config.ObservabilityV8ManagedAgentInventoryAction, rows); !eligible {
		t.Fatal("install snapshot not eligible for the managed route")
	}

	var input observability.LogAIComponentObservedInput
	applyAvcAgentComponentFields(&input, cursor)
	if id, _ := input.DefenseClawAgentAvcAgentID.Get(); id != cursor.avcAgentID {
		t.Fatalf("install record AVC agent ID = %q", id)
	}
	if location, _ := input.DefenseClawAgentInstallLocation.Get(); location != "/Applications/Cursor.app" {
		t.Fatalf("install record location = %q", location)
	}

	components := stampAvcAgentIDs([]endpointInventoryComponent{
		{id: "s", componentType: "skill", agentConnector: "cursor"},
		{id: "m", componentType: "mcp_server", agentConnector: "codex"},
	})
	if !reflect.DeepEqual(components[0].avcAgentIDs, []string{cursor.avcAgentID}) || components[1].avcAgentIDs != nil {
		t.Fatalf("stamped = %+v", components)
	}
	before := managedInventoryComponentsDigest("k", []endpointInventoryComponent{{id: "s", componentType: "skill", agentConnector: "cursor"}})
	if before == managedInventoryComponentsDigest("k", components[:1]) {
		t.Fatal("the digest does not cover the AVC agent IDs under 2.0")
	}
}

func TestCursorObservedMCPToolBindsByRuntimeFingerprint(t *testing.T) {
	withAvcAgentGate(t, true)
	server := config.MCPServerEntry{Name: "notes", Command: "npx", Args: []string{"-y", "notes-mcp"}}
	fingerprint := cursorMCPRuntimeFingerprint("cursor", server)
	probe := cursorMCPProbeFromPayload(map[string]interface{}{"command": "npx -y notes-mcp"}, "search")
	if fingerprint == "" || fingerprint != probe.ServerName {
		t.Fatalf("fingerprint %q, probe %q", fingerprint, probe.ServerName)
	}
	servers := []endpointInventoryComponent{
		{id: "srv-alice", componentType: "mcp_server", agentConnector: "cursor", userID: "501", mcpRuntimeServerName: "notes", mcpRuntimeFingerprint: fingerprint},
		{id: "srv-bob", componentType: "mcp_server", agentConnector: "cursor", userID: "502", mcpRuntimeServerName: "notes", mcpRuntimeFingerprint: fingerprint},
		{id: "srv-codex-1", componentType: "mcp_server", agentConnector: "codex", userID: "501", mcpRuntimeServerName: "dup"},
		{id: "srv-codex-2", componentType: "mcp_server", agentConnector: "codex", userID: "501", mcpRuntimeServerName: "dup"},
	}
	rows := bindObservedMCPToolParents([]endpointInventoryComponent{
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "cursor", userID: "501", mcpRuntimeServerName: probe.ServerName},
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "cursor", userID: "502", mcpRuntimeServerName: "notes"},
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "codex", userID: "501", mcpRuntimeServerName: "dup"},
	}, servers)
	if rows[0].mcpToolParentID != "srv-alice" || rows[1].mcpToolParentID != "srv-bob" || rows[2].mcpToolParentID != "" {
		t.Fatalf("parents = %q %q %q", rows[0].mcpToolParentID, rows[1].mcpToolParentID, rows[2].mcpToolParentID)
	}
	avcAgentOn.Store(false)
	if got := bindObservedMCPToolParents(rows[:1:1], servers); &got[0] != &rows[0] {
		t.Fatal("rows rebound off the gate")
	}
}

// An install a later full scan does not find, or whose ID changed with a
// new class or location rule, is reported removed once under its old ID,
// as the endpoint visibility agent reports it, and forgotten after the
// retention; one found again is current again.
func TestAgentInstallRemovalsAreReportedUnderTheOldID(t *testing.T) {
	dataDir := withAvcAgentGate(t, true)
	cursorApp := inventory.AgentInstall{Connector: "cursor", Kind: "application", Path: "/Applications/Cursor.app", Display: "/Applications/Cursor.app", Vendor: "Anysphere"}
	claude := inventory.AgentInstall{Connector: "claudecode", Path: "/opt/homebrew/bin/claude", Display: "/opt/homebrew/bin/claude"}
	registerTestInstalls(t, cursorApp, claude)
	now := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	first, ok := agentInstallComponents(nil, now)
	if !ok || len(first) != 2 {
		t.Fatalf("first scan rows = %d, %v", len(first), ok)
	}
	var claudeID string
	for _, row := range first {
		if row.agentConnector == "claudecode" {
			claudeID = row.avcAgentID
		}
	}

	// Claude Code is uninstalled.
	registerTestInstalls(t, cursorApp)
	later := now.Add(time.Hour)
	rows, _ := agentInstallComponents(nil, later)
	removed := removedInstallRows(rows)
	if len(rows) != 2 || len(removed) != 1 {
		t.Fatalf("rows after removal = %+v", rows)
	}
	gone := removed[0]
	if gone.avcAgentID != claudeID || gone.agentClassID != "urn:cisco:avc:agent-class:claude-code" ||
		gone.agentInstallLocation != "/opt/homebrew/bin/claude" || gone.agentInstallType != "cli" ||
		gone.agentConnector != "claudecode" || gone.active || gone.agentInstallFirstSeen != "2026-12-01T09:30:00Z" ||
		len(gone.avcAgentUsers) != 0 {
		t.Fatalf("removal row = %+v", gone)
	}
	var input observability.LogAIComponentObservedInput
	applyAvcAgentComponentFields(&input, gone)
	if id, _ := input.DefenseClawAgentAvcAgentID.Get(); id != claudeID {
		t.Fatalf("removal record ID = %q", id)
	}
	if eligible := managedInventorySnapshotEligible(endpointAgentInstallSource, config.ObservabilityV8ManagedAgentInventoryAction, rows); !eligible {
		t.Fatal("snapshot with a removal not eligible for the managed route")
	}
	// The removal survives a restart.
	avcAgentSaves.Wait()
	if raw, err := os.ReadFile(filepath.Join(dataDir, avcAgentStateFile)); err != nil || !strings.Contains(string(raw), `"removed_at":"2026-12-01T10:30:00Z"`) {
		t.Fatalf("state file = %s, %v", raw, err)
	}
	// It stays in every snapshot until the retention ends, so the snapshot
	// is unchanged and is not sent again.
	if again, _ := agentInstallComponents(nil, later.Add(time.Hour)); !reflect.DeepEqual(again, rows) {
		t.Fatalf("snapshot changed while the removal is kept: %+v", again)
	}
	if expired, _ := agentInstallComponents(nil, later.Add(avcAgentRemovedRetention)); len(expired) != 1 || len(removedInstallRows(expired)) != 0 {
		t.Fatalf("rows after the retention = %+v", expired)
	}

	// Reinstalled: current again under the same ID.
	registerTestInstalls(t, cursorApp, claude)
	registerTestInstalls(t, cursorApp)
	agentInstallComponents(nil, later)
	registerTestInstalls(t, cursorApp, claude)
	back, _ := agentInstallComponents(nil, later.Add(2*time.Hour))
	if len(back) != 2 || len(removedInstallRows(back)) != 0 {
		t.Fatalf("rows after reinstall = %+v", back)
	}
}

// A changed ID for the same install (here Claude.app, which an earlier
// class table named claude-code) removes the old ID and adds the new one.
func TestAgentInstallIDChangeRemovesTheOldID(t *testing.T) {
	withAvcAgentGate(t, true)
	oldID, ok := avcagentid.ID(testAvcAgentCMID, "claude-code", "/Applications/Claude.app")
	if !ok {
		t.Fatal("no old ID")
	}
	avcAgentStateMu.Lock()
	avcAgentKnownInstalls = map[string]avcAgentKnown{oldID: {
		FirstSeen: "2026-11-01T00:00:00Z", Connector: "claudecode", Type: "app", DisplayLocation: "/Applications/Claude.app",
	}}
	avcAgentStateMu.Unlock()
	registerTestInstalls(t, inventory.AgentInstall{Connector: "claudecode", Kind: "application", Path: "/Applications/Claude.app"})
	rows, _ := agentInstallComponents(nil, time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC))
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	removed := removedInstallRows(rows)
	if len(removed) != 1 || removed[0].avcAgentID != oldID {
		t.Fatalf("removed = %+v", removed)
	}
	for _, row := range rows {
		if row.active && row.agentClassID != "urn:cisco:avc:agent-class:claude-desktop" {
			t.Fatalf("current row class = %q", row.agentClassID)
		}
	}
}

// Before a full scan registered installs under a known device ID, the
// registry says nothing about removals: no install rows are sent and no
// known install is marked removed.
func TestAgentInstallsWaitForAFullScan(t *testing.T) {
	withAvcAgentGate(t, true)
	oldID, _ := avcagentid.ID(testAvcAgentCMID, "cursor", "/Applications/Cursor.app")
	avcAgentStateMu.Lock()
	avcAgentKnownInstalls = map[string]avcAgentKnown{oldID: {FirstSeen: "2026-11-01T00:00:00Z", Connector: "cursor", Type: "app"}}
	avcAgentStateMu.Unlock()
	if rows, ok := agentInstallComponents(nil, time.Now()); ok || rows != nil {
		t.Fatalf("rows before a scan = %+v, %v", rows, ok)
	}
	// A scan without a device ID registers nothing and is no full picture.
	refreshAvcAgents(&inventory.AIDiscoveryReport{AgentInstalls: []inventory.AgentInstall{{Connector: "cursor", Path: "/Applications/Cursor.app"}}, AgentInstallsCollected: true})
	if _, ok := agentInstallComponents(nil, time.Now()); ok {
		t.Fatal("rows after a scan without a device ID")
	}
	avcAgentStateMu.Lock()
	defer avcAgentStateMu.Unlock()
	if avcAgentKnownInstalls[oldID].RemovedAt != "" {
		t.Fatal("known install marked removed before a full scan")
	}
}

func removedInstallRows(rows []endpointInventoryComponent) []endpointInventoryComponent {
	var removed []endpointInventoryComponent
	for _, row := range rows {
		if row.agentInstalled != nil && !*row.agentInstalled {
			removed = append(removed, row)
		}
	}
	return removed
}
