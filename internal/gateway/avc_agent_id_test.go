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
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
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
		clearAvcAgentDiscovery()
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

func registerTestInstalls(t *testing.T, installs ...inventory.AgentInstall) uint64 {
	t.Helper()
	observeAvcAgentToken(avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID}))
	return refreshAvcAgents(agentInstallTestReport(time.Now(), "current", installs...))
}

func agentInstallTestReport(at time.Time, scanID string, installs ...inventory.AgentInstall) *inventory.AIDiscoveryReport {
	return &inventory.AIDiscoveryReport{
		Summary:                inventory.AIDiscoverySummary{ScanID: scanID, ScannedAt: at},
		AgentInstallsCollected: true,
		AgentInstalls:          installs,
	}
}

func hookHeader(executable string) http.Header {
	header := http.Header{}
	if executable != "" {
		header.Set("X-DefenseClaw-Agent-Executable", executable)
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
			cfg.DataDir = withAvcAgentGate(t, false)
			setAvcAgentPosture(cfg)
			observeAvcAgentToken(avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID}))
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
			if got := stampAvcAgentIDs(rows); got[0].avcAgentID != "" {
				t.Fatal("component stamped off the gate")
			}
			stamped := rows[0]
			stamped.avcAgentID = "urn:x"
			if managedInventoryComponentsDigest("k", rows) != managedInventoryComponentsDigest("k", []endpointInventoryComponent{stamped}) {
				t.Fatal("digest reads AVC agent ID fields off the gate")
			}
			if got := cursorMCPRuntimeFingerprint("cursor", config.MCPServerEntry{URL: "https://mcp.example.com"}); got != "" {
				t.Fatalf("runtime fingerprint off the gate: %q", got)
			}
			if _, err := os.Stat(filepath.Join(cfg.DataDir, avcAgentStateFile)); !os.IsNotExist(err) {
				t.Fatalf("state file written off the gate: %v", err)
			}
		})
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
		{id: "srv-unknown", componentType: "mcp_server", agentConnector: "cursor", mcpRuntimeServerName: "notes"},
	}
	rows := bindObservedMCPToolParents([]endpointInventoryComponent{
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "cursor", userID: "501", mcpRuntimeServerName: probe.ServerName, observedMCPOwnerVerified: true},
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "cursor", userID: "502", mcpRuntimeServerName: "notes", observedMCPOwnerVerified: true},
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "codex", userID: "501", mcpRuntimeServerName: "dup", observedMCPOwnerVerified: true},
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "cursor", mcpRuntimeServerName: "notes"},
		{componentType: "mcp_tool", mcpToolSource: "observed", agentConnector: "cursor", userID: "501", mcpRuntimeServerName: probe.ServerName},
	}, servers, map[string]struct{}{"srv-alice": {}, "srv-codex-1": {}, "srv-unknown": {}})
	for i, want := range []string{"srv-alice", "", "", "", ""} {
		if rows[i].mcpToolParentID != want {
			t.Errorf("row %d parent = %q, want %q", i, rows[i].mcpToolParentID, want)
		}
	}
	avcAgentOn.Store(false)
	if got := bindObservedMCPToolParents(rows[:1:1], servers, nil); &got[0] != &rows[0] {
		t.Fatal("rows rebound off the gate")
	}
}

func TestProductSurfaceGroupsInstallsAndCorrelatesHooks(t *testing.T) {
	withAvcAgentGate(t, true)
	revision := registerTestInstalls(t,
		inventory.AgentInstall{Connector: "codex", Kind: "application", Path: "/Applications/Codex.app", Version: "1.1"},
		inventory.AgentInstall{Connector: "codex", Kind: "binary", Path: "/Users/élise/.local/bin/codex", Version: "2.3"},
		inventory.AgentInstall{Connector: "claudecode", Kind: "binary", Path: "/bin/claude"},
		inventory.AgentInstall{Connector: "claudecode", Kind: "application", Path: "/Applications/Claude.app"},
		inventory.AgentInstall{Connector: "copilot", Kind: "editor_extension", Path: "/Users/élise/.vscode/extensions/github.copilot"},
		inventory.AgentInstall{Connector: "zeptoclaw", Kind: "binary", Path: "/bin/zeptoclaw"},
	)
	rows, ok := agentInstallComponents(nil, revision)
	if !ok || len(rows) != 4 {
		t.Fatalf("product records = %d, complete = %t", len(rows), ok)
	}
	byConnector := make(map[string]endpointInventoryComponent)
	for _, row := range rows {
		byConnector[row.agentConnector] = row
	}
	codex := byConnector["codex"]
	want := "urn:cisco:defenseclaw:v1:cmid:" + testAvcAgentCMID + ":product:openai.codex"
	if codex.avcAgentID != want || len(codex.productInstallations) != 2 {
		t.Fatalf("Codex product inventory = %#v", codex)
	}
	if codex.productInstallations[1].Location != "/Users/élise/.local/bin/codex" || codex.productInstallations[1].Version != "2.3" {
		t.Fatalf("CLI evidence = %#v", codex.productInstallations[1])
	}
	var record observability.LogAIComponentObservedInput
	applyAvcAgentComponentFields(&record, codex)
	items, present := record.DefenseClawAgentInstallations.Get()
	if !present || len(items.Items) != 2 || items.Items[1].Location != codex.productInstallations[1].Location {
		t.Fatal("product record must carry both distinct installations")
	}

	ctx := withAvcAgent(context.Background(), "codex", hookHeader("/unrelated/executable"))
	if block := avcAgentInspectBlock(ctx); block["agent_id"] != want || block["product_key"] != "openai.codex" {
		t.Fatalf("product attribution = %#v", block)
	}
	desktop := byConnector["claudedesktop"]
	if desktop.agentClassID != "anthropic.claude-desktop" || len(desktop.productInstallations) != 1 ||
		desktop.productInstallations[0].Location != "/Applications/Claude.app" ||
		len(byConnector["claudecode"].productInstallations) != 1 {
		t.Fatalf("Desktop and CLI must be distinct surfaces: %#v", byConnector)
	}
	if got := resolveProductSurface("cowork").ID; got != byConnector["claudecode"].avcAgentID {
		t.Fatalf("Cowork identity = %q", got)
	}
	copilotID := "urn:cisco:defenseclaw:v1:cmid:" + testAvcAgentCMID + ":product:github.copilot"
	if got := byConnector["copilot"].avcAgentID; got != copilotID {
		t.Fatalf("GitHub Copilot inventory surface = %q, want %q", got, copilotID)
	}
	if got := resolveProductSurface("copilot").ID; got != copilotID {
		t.Fatalf("GitHub Copilot hook surface = %q, want %q", got, copilotID)
	}
	rows = stampAvcAgentIDs([]endpointInventoryComponent{{componentType: "coding_agent", agentConnector: "codex"}})
	if rows[0].avcAgentID != want {
		t.Fatalf("compatibility link = %q", rows[0].avcAgentID)
	}
}

func TestProductSurfaceDeletionRequiresCompleteSnapshot(t *testing.T) {
	withAvcAgentGate(t, true)
	observeAvcAgentToken(avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID}))
	item := inventory.AgentInstall{Connector: "codex", Kind: "binary", Path: "/opt/bin/codex"}
	at := time.Now().UTC()
	initialReport := agentInstallTestReport(at, "initial", item)
	revision := refreshAvcAgents(initialReport)
	initial, ok := agentInstallComponents(nil, revision)
	if !ok || len(initial) != 1 {
		t.Fatalf("initial product snapshot = %#v", initial)
	}

	partial := agentInstallTestReport(at.Add(time.Minute), "partial")
	partial.Summary.Result = aiDiscoveryResultPartial
	if got := refreshAvcAgents(partial); got != 0 {
		t.Fatalf("a partial scan registered revision %d", got)
	}
	stillActive, _ := agentInstallComponents(nil, revision)
	if len(stillActive) != 1 || stillActive[0].agentSurfaceDeletedAt != "" {
		t.Fatal("a partial scan retired the product")
	}

	removedReport := agentInstallTestReport(at.Add(time.Hour), "removed")
	removedRevision := refreshAvcAgents(removedReport)
	if _, ok := agentInstallComponents(nil, revision); ok {
		t.Fatal("an older callback can still commit after a newer report registers")
	}
	removed, _ := agentInstallComponents(nil, removedRevision)
	if len(removed) != 1 || removed[0].agentSurfaceDeletedAt != at.Add(time.Hour).Format(time.RFC3339) ||
		removed[0].avcAgentID != initial[0].avcAgentID || len(removed[0].productInstallations) != 0 {
		t.Fatal("missing last install did not produce a product tombstone")
	}
	if got := refreshAvcAgents(initialReport); got != 0 || resolveProductSurface("codex").Resolution == avcagentid.Resolved {
		t.Fatal("an older complete report revived a removed product")
	}
	retry := refreshAvcAgents(removedReport)
	if replay, ok := agentInstallComponents(nil, retry); !ok || !reflect.DeepEqual(replay, removed) {
		t.Fatal("an unchanged scan must still be able to retry publishing its tombstone")
	}
}

func TestProductSurfaceOversizedEvidenceDoesNotRetainExpiredTombstone(t *testing.T) {
	withAvcAgentGate(t, true)
	at := time.Now().UTC().Truncate(time.Second)
	removed := avcagentid.Install{ID: "urn:cisco:defenseclaw:v1:cmid:" + testAvcAgentCMID + ":product:openai.codex", Connector: "codex"}
	active := avcagentid.Install{ID: "urn:cisco:defenseclaw:v1:cmid:" + testAvcAgentCMID + ":product:github.copilot", Connector: "copilot"}
	avcAgentInstallStateFor([]avcagentid.Install{removed, active}, at)
	removedAt := at.Add(time.Hour)
	previous, _ := avcAgentInstallStateFor([]avcagentid.Install{active}, removedAt)
	removed.ProductInstallations = make([]avcagentid.ProductInstallation, 65)
	active.ProductInstallations = make([]avcagentid.ProductInstallation, 65)
	oversized := []avcagentid.Install{removed, active}
	expiry := removedAt.Add(avcAgentRemovedRetention)

	before, _ := avcAgentInstallStateFor(oversized, expiry.Add(-time.Second))
	if !reflect.DeepEqual(before, previous) || before[removed.ID].RemovedAt != removedAt.Format(time.RFC3339) {
		t.Fatalf("oversized evidence disturbed the retained lifecycle state: %#v", before)
	}
	after, _ := avcAgentInstallStateFor(oversized, expiry)
	if _, exists := after[removed.ID]; exists {
		t.Fatal("oversized evidence kept an expired tombstone")
	}
	if len(after) != 1 || after[active.ID] != previous[active.ID] {
		t.Fatalf("oversized evidence disturbed the last valid active state: %#v", after)
	}
}

func TestProductSurfaceTimestampComesFromItsOwnReport(t *testing.T) {
	withAvcAgentGate(t, true)
	observeAvcAgentToken(avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID}))
	at := time.Now().UTC().Truncate(time.Second)
	older := refreshAvcAgents(agentInstallTestReport(at, "empty"))
	newer := refreshAvcAgents(agentInstallTestReport(at.Add(time.Second), "found",
		inventory.AgentInstall{Connector: "codex", Kind: "binary", Path: "/bin/codex"}))
	if _, ok := agentInstallComponents(nil, older); ok {
		t.Fatal("superseded callback obtained the newer registry")
	}
	rows, ok := agentInstallComponents(nil, newer)
	want := at.Add(time.Second).Format(time.RFC3339)
	if !ok || len(rows) != 1 || rows[0].agentInstallFirstSeen != want || rows[0].agentSurfaceLastSeen != want {
		t.Fatalf("new observation timestamps = %#v, want %s", rows, want)
	}
}

func TestAIDefense2ObservedMCPToolRequiresVerifiedOwner(t *testing.T) {
	withAvcAgentGate(t, true)
	previous := secureClientUserAttribution.Load()
	setSecureClientUserAttribution(true)
	t.Cleanup(func() { setSecureClientUserAttribution(previous) })
	user := secureClientUser{ID: "501", IDKind: useridentity.KindPOSIXUID, Assurance: useridentity.AssuranceClaimed}
	ctx := context.WithValue(context.Background(), secureClientUserContextKey{}, user)
	if owner := observedMCPToolOwner(ctx, nil); owner.ID != "" || owner.observedOwnerVerified {
		t.Fatalf("claimed owner reached inventory: %+v", owner)
	}
	user.Assurance = useridentity.AssuranceVerified
	ctx = context.WithValue(ctx, secureClientUserContextKey{}, user)
	if owner := observedMCPToolOwner(ctx, nil); owner.ID != user.ID || !owner.observedOwnerVerified {
		t.Fatalf("verified owner = %+v", owner)
	}
}

func TestProductSurfaceResolvesWhenCMIDArrivesAfterDiscovery(t *testing.T) {
	withAvcAgentGate(t, true)
	revision := refreshAvcAgents(agentInstallTestReport(time.Now(), "initial",
		inventory.AgentInstall{Connector: "codex", Kind: "binary", Path: "/bin/codex"}))
	if got := resolveProductSurface("codex"); got.Resolution != avcagentid.Unresolved {
		t.Fatalf("identity before CMID: %+v", got)
	}
	published := make(chan []endpointInventoryComponent, 1)
	if !deferAgentSurfacePublication(revision, func() {
		rows, _ := agentInstallComponents(nil, revision)
		published <- rows
	}) {
		t.Fatal("inventory should wait for the CMID")
	}
	observeAvcAgentToken(avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID}))
	want := avcagentid.ProductSurfaceID(testAvcAgentCMID, "codex")
	if got := resolveProductSurface("codex"); got.ID != want {
		t.Fatalf("identity after CMID: %+v", got)
	}
	select {
	case rows := <-published:
		if len(rows) != 1 || rows[0].avcAgentID != want {
			t.Fatalf("deferred publication did not use the current product surface: %+v", rows)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CMID arrival did not retry inventory publication")
	}
}

func TestAgentSurfaceInventoryBounds(t *testing.T) {
	rows := make([]avcagentid.ProductInstallation, 64)
	for i := range rows {
		rows[i].Location = "/usr/local/bin/codex"
	}
	if !agentSurfaceInstallationsFit(rows) || agentSurfaceInstallationsFit(append(rows, rows[0])) {
		t.Fatal("installation evidence must fit the managed ingestion limit")
	}
	for i := range rows {
		rows[i] = avcagentid.ProductInstallation{Location: "/example/" + strings.Repeat("\\", 600), Version: "1.2", FormFactor: "CLI"}
	}
	if agentSurfaceInstallationsFit(rows) {
		t.Fatal("encoded JSON can exceed the byte budget even when all individual paths fit")
	}
	rows[0].Location = "/example/\xff/codex"
	if agentSurfaceInstallationsFit(rows) {
		t.Fatal("invalid UTF-8 location cannot be published as complete evidence")
	}
}

func TestAgentSurfacePendingDecisionKeepsOriginalAttribution(t *testing.T) {
	withAvcAgentGate(t, true)
	surface := avcagentid.ProductSurfaceID(testAvcAgentCMID, "codex")
	pending := pendingHookProvenance{AgentSurfaceID: surface, AgentResolution: string(avcagentid.Resolved)}
	got := pending.decisionMeta(llmEventMeta{}).AvcAgent
	if id, _ := got.ID.Get(); id != surface {
		t.Fatalf("recovered product surface = %q, want %q", id, surface)
	}
	avcAgentOn.Store(false)
	if pending.decisionMeta(llmEventMeta{}).AvcAgent.ID.IsPresent() {
		t.Fatal("recovered product identity escaped the generation gate")
	}
}

func TestProductSurfaceInstallationEvidence(t *testing.T) {
	input := []inventory.AgentInstall{
		{Connector: "codex", Kind: "application", Path: "/Applications/Codex.app", Version: "1.2.3"},
		{Connector: "codex", Kind: "binary", Path: "/Users/élise/.local//bin/codex", Version: "2.3.4"},
		{Connector: "codex", Kind: "editor_extension", Path: "/Users/élise/.vscode/extensions/openai.chatgpt-3.0", Version: "3.0"},
		{Connector: "codex", Kind: "package_manifest", Path: "/Users/élise/packages/Codex/package.json"},
	}

	surfaces := productInventorySurfaces("deviceA", append(input,
		inventory.AgentInstall{Connector: "cursor", Kind: "editor_extension", Path: "/Users/élise/.cursor/extensions/anysphere.cursorpyright-1.2.3"},
	))
	if len(surfaces) != 1 || len(surfaces[0].Installations) != len(input) {
		t.Fatalf("expected one product surface with four distinct installations, got %#v", surfaces)
	}
	byLocation := make(map[string]avcagentid.ProductInstallation, len(input))
	for _, installation := range surfaces[0].Installations {
		byLocation[installation.Location] = installation
	}
	for i, formFactor := range []string{"APP", "CLI", "IDE_EXTENSION", "PACKAGE"} {
		want := input[i]
		got, ok := byLocation[want.Path]
		if !ok || got.FormFactor != formFactor || got.Version != want.Version {
			t.Fatalf("installation at %q = %#v, want %s with version %q", want.Path, got, formFactor, want.Version)
		}
	}
}

func TestCursorInventoryFingerprintPreservesArgumentBoundaries(t *testing.T) {
	withAvcAgentGate(t, true)
	server := config.MCPServerEntry{Command: "node", Args: []string{"my server.js"}}
	want := cursorMCPRuntimeFingerprint("cursor", server)
	argv, ok := cursorMCPInventoryArgv(`node "my server.js"`, "darwin")
	if !ok || want == "" || cursorMCPInventoryFingerprint("", argv) != want {
		t.Fatalf("literal hook command does not match the configured server: %q, %v", argv, ok)
	}
	if want == cursorMCPInventoryFingerprint("", []string{"node", "my", "server.js"}) {
		t.Fatal("different argument boundaries use the same fingerprint")
	}
	if _, ok := cursorMCPInventoryArgv(`node script | other`, "darwin"); ok {
		t.Fatal("compound command was treated as literal argv")
	}
}

func TestCursorInventoryWindowsFingerprintMatchesConfiguredArgv(t *testing.T) {
	withAvcAgentGate(t, true)
	avcAgentGOOS = "windows"
	ctx := withAuthenticatedHookConnector(t.Context(), "cursor")
	for _, test := range []struct {
		command, arg, line string
	}{
		{"node", "server.js", "node server.js"},
		{`C:\Tools\node.exe`, "server.js", `C:\Tools\node.exe server.js`},
		{`C:\Program Files\Node\node.exe`, `C:\Program Files\Server\server.js`, `"C:\Program Files\Node\node.exe" "C:\Program Files\Server\server.js"`},
		{`\\server\share\node.exe`, "server.js", `\\server\share\node.exe server.js`},
	} {
		t.Run(test.command, func(t *testing.T) {
			entry := config.MCPServerEntry{Command: test.command, Args: []string{test.arg}}
			want := cursorMCPRuntimeFingerprint("cursor", entry)
			_, got, _, ok := observedMCPToolResource(ctx, agentHookRequest{
				ConnectorName: "cursor", HookEventName: "beforeMCPExecution", ToolName: "search",
				Payload: map[string]interface{}{"command": test.line},
			})
			if !ok || want == "" || got != want {
				t.Fatalf("Windows launch fingerprint = %q, accepted = %t, want %q", got, ok, want)
			}
		})
	}
	for _, line := range []string{`node "server.js`, `node server.js | other`, `%NODE_PATH%\node.exe server.js`} {
		if _, ok := cursorMCPInventoryArgv(line, "windows"); ok {
			t.Errorf("ambiguous launch string %q was accepted", line)
		}
	}
}
