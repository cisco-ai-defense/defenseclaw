// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
	"mvdan.cc/sh/v3/syntax"
)

// Products are prepared from unattended managed discovery. Product identity
// is independent of the locations contained in the installation array.
const endpointAgentInstallSource = "endpoint_agent_surface_inventory"

var avcAgentDiscovery struct {
	sync.Mutex
	complete       bool
	installs       []inventory.AgentInstall
	observedAt     time.Time
	scanID         string
	cmid           string
	revision       uint64
	publishPending func()
}

func clearAvcAgentDiscovery() {
	avcAgentDiscovery.Lock()
	defer avcAgentDiscovery.Unlock()
	avcAgentDiscovery.complete, avcAgentDiscovery.installs = false, nil
	avcAgentDiscovery.observedAt, avcAgentDiscovery.scanID, avcAgentDiscovery.cmid = time.Time{}, "", ""
	avcAgentDiscovery.revision++
	avcAgentDiscovery.publishPending = nil
	avcAgents.Replace(nil)
	avcAgentsScanned.Store(false)
}

// refreshAvcAgentDiscoveryLocked reuses the last complete discovery when the
// credential provider learns the device identity after the initial scan.
func refreshAvcAgentDiscoveryLocked() {
	if !avcAgentActive() || !avcAgentDiscovery.complete {
		return
	}
	cmid := avcAgentCMID.CMID()
	avcAgents.Replace(avcAgentInstallsFrom(avcAgentGOOS, cmid, avcAgentDiscovery.installs))
	avcAgentDiscovery.cmid = cmid
	avcAgentsScanned.Store(cmid != "")
}

func avcAgentInstallsFrom(_ string, cmid string, found []inventory.AgentInstall) []avcagentid.Install {
	surfaces := productInventorySurfaces(cmid, found)
	current := make([]avcagentid.Install, 0, len(surfaces))
	for _, surface := range surfaces {
		current = append(current, avcagentid.Install{
			Connector: surface.Connector, ID: surface.ID, ClassID: surface.ProductKey,
			Publisher: surface.Vendor, ProductInstallations: surface.Installations,
		})
	}
	return current
}

// refreshAvcAgents registers a complete report and returns its revision.
// Replaying the same report can retry publication without advancing discovery.
func refreshAvcAgents(report *inventory.AIDiscoveryReport) (revision uint64) {
	if !avcAgentActive() || report == nil || !report.AgentInstallsCollected ||
		report.Summary.Errors != 0 || report.Summary.Result == aiDiscoveryResultPartial {
		return 0
	}
	defer func() {
		if r := recover(); r != nil {
			revision = 0
			secureClientUserWarnf("agent installs not registered after a panic: %v", r)
		}
	}()
	avcAgentDiscovery.Lock()
	defer avcAgentDiscovery.Unlock()
	if !avcAgentActive() {
		return 0
	}
	at, scanID := report.Summary.ScannedAt, report.Summary.ScanID
	if at.IsZero() {
		return 0
	}
	if avcAgentDiscovery.complete {
		switch {
		case at.Before(avcAgentDiscovery.observedAt):
			return 0
		case at.Equal(avcAgentDiscovery.observedAt):
			if scanID == avcAgentDiscovery.scanID {
				return avcAgentDiscovery.revision
			}
			return 0
		}
	}
	avcAgentDiscovery.complete = true
	avcAgentDiscovery.observedAt, avcAgentDiscovery.scanID = at, scanID
	avcAgentDiscovery.installs = slices.Clone(report.AgentInstalls)
	avcAgentDiscovery.revision++
	avcAgentDiscovery.publishPending = nil
	refreshAvcAgentDiscoveryLocked()
	return avcAgentDiscovery.revision
}

// deferAgentSurfacePublication stores a retry for the latest complete scan
// when it finishes before the first device credential arrives.
func deferAgentSurfacePublication(revision uint64, publish func()) bool {
	avcAgentDiscovery.Lock()
	defer avcAgentDiscovery.Unlock()
	if !avcAgentActive() || revision != avcAgentDiscovery.revision {
		return true
	}
	if avcAgentsScanned.Load() {
		return false
	}
	avcAgentDiscovery.publishPending = publish
	return true
}

// A complete product row must fit the same installation limits as the
// telemetry encoder and AI Defense ingest. An unrepresentable location
// makes that product's snapshot incomplete.
func agentSurfaceInstallationsFit(installations []avcagentid.ProductInstallation) bool {
	if len(installations) > 64 {
		return false
	}
	type entry struct {
		Location   string `json:"location"`
		Version    string `json:"version,omitempty"`
		FormFactor string `json:"form_factor,omitempty"`
	}
	items := make([]entry, 0, len(installations))
	for _, item := range installations {
		if len(item.Location) > 4096 || !utf8.ValidString(item.Location) || strings.ContainsRune(item.Location, 0) {
			return false
		}
		items = append(items, entry{item.Location, agentSurfaceInstallationVersion(item.Version), item.FormFactor})
	}
	encoded, err := json.Marshal(items)
	// Matches defenseclaw.agent.installations in the telemetry registry.
	return err == nil && len(encoded) <= 65536
}

func agentSurfaceInstallationVersion(version string) string {
	if len(version) > 256 || !utf8.ValidString(version) || strings.ContainsRune(version, 0) {
		return ""
	}
	return strings.TrimSpace(version)
}

// stampAvcAgentIDs sets defenseclaw.agent.avc.agent_ids on every row of a
// connector with discovered installs that does not name its install yet.
func stampAvcAgentIDs(rows []endpointInventoryComponent) []endpointInventoryComponent {
	if !avcAgentActive() || len(rows) == 0 {
		return rows
	}
	out := make([]endpointInventoryComponent, len(rows))
	copy(out, rows)
	for i := range out {
		if out[i].componentType == "agent_surface" || out[i].agentConnector == "" {
			continue
		}
		result := resolveProductSurface(out[i].agentConnector)
		if result.Resolution == avcagentid.Resolved {
			out[i].avcAgentID = result.ID
		}
	}
	return out
}

// avcAgentUsersOf collects, per connector, the accounts that own a
// user-scoped row ("<id kind>:<id>").
func avcAgentUsersOf(collections ...[]endpointInventoryComponent) map[string]map[string]struct{} {
	users := map[string]map[string]struct{}{}
	for _, rows := range collections {
		for _, row := range rows {
			connector := canonicalConnectorRulePackKey(row.agentConnector)
			kind := row.userIDKind
			if kind == "" {
				kind = useridentity.KindForID(row.userID)
			}
			if connector == "" || row.userID == "" || kind == "" {
				continue
			}
			if users[connector] == nil {
				users[connector] = map[string]struct{}{}
			}
			users[connector][kind+":"+row.userID] = struct{}{}
		}
	}
	return users
}

// maxAvcAgentUsers bounds defenseclaw.agent.install.users.
const maxAvcAgentUsers = 32

// Serialize publication of product surfaces so a delayed older callback
// cannot emit after a newer observation. This lock is only on the AID 2.0
// inventory path and is independent of the hot-path registry.
var agentSurfacePublishMu sync.Mutex

// agentInstallComponents computes lifecycle changes and rows using only the
// still-current revision, its timestamp, and its product registry.
func agentInstallComponents(users map[string]map[string]struct{}, revision uint64) ([]endpointInventoryComponent, bool) {
	avcAgentDiscovery.Lock()
	if revision == 0 || revision != avcAgentDiscovery.revision || !avcAgentActive() || !avcAgentsScanned.Load() {
		avcAgentDiscovery.Unlock()
		return nil, false
	}
	installs := avcAgents.Installs()
	known, changed := avcAgentInstallStateFor(installs, avcAgentDiscovery.observedAt)
	cmid := avcAgentDiscovery.cmid
	avcAgentDiscovery.Unlock()
	if changed {
		saveAvcAgentState()
	}
	rows := make([]endpointInventoryComponent, 0, len(known))
	for _, install := range installs {
		var linked []string
		for user := range users[install.Connector] {
			linked = append(linked, user)
		}
		sort.Strings(linked)
		if len(linked) > maxAvcAgentUsers {
			linked = linked[:maxAvcAgentUsers]
		}
		installed := true
		rows = append(rows, endpointInventoryComponent{
			id:                          endpointInventoryComponentID("agent-surface", install.ID),
			componentType:               "agent_surface",
			signal:                      "agent_surface_inventory",
			product:                     install.Connector,
			vendor:                      install.Publisher,
			active:                      true,
			itemName:                    install.Connector,
			agentConnector:              install.Connector,
			agentInstalled:              &installed,
			agentVersion:                install.Version,
			avcAgentID:                  install.ID,
			agentClassID:                install.ClassID,
			agentInstallLocation:        install.Location,
			agentInstallDisplayLocation: install.DisplayLocation,
			agentInstallType:            string(install.Type),
			agentInstallFirstSeen:       known[install.ID].FirstSeen,
			agentSurfaceLastSeen:        known[install.ID].LastSeen,
			productInstallations:        install.ProductInstallations,
			avcAgentUsers:               linked,
		})
	}
	for id, entry := range known {
		if entry.RemovedAt == "" || entry.Connector == "" {
			continue
		}
		// An ID of another device ID (the device was re-registered) is
		// refused by AI Defense; its stale install ages out there.
		idCMID, productKey, ok := avcagentid.ParseProductSurfaceID(id)
		if !ok || idCMID != cmid {
			continue
		}
		installed := false
		rows = append(rows, endpointInventoryComponent{
			id:                          endpointInventoryComponentID("agent-surface", id),
			componentType:               "agent_surface",
			signal:                      "agent_surface_inventory",
			product:                     entry.Connector,
			vendor:                      entry.Publisher,
			itemName:                    entry.Connector,
			agentConnector:              entry.Connector,
			agentInstalled:              &installed,
			avcAgentID:                  id,
			agentClassID:                productKey,
			agentSurfaceDeletedAt:       entry.RemovedAt,
			agentSurfaceLastSeen:        entry.LastSeen,
			agentInstallDisplayLocation: entry.DisplayLocation,
			agentInstallType:            entry.Type,
			agentInstallFirstSeen:       entry.FirstSeen,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].id < rows[j].id })
	avcAgentDiscovery.Lock()
	current := avcAgentActive() && revision == avcAgentDiscovery.revision && cmid == avcAgentDiscovery.cmid
	avcAgentDiscovery.Unlock()
	if !current {
		return nil, false
	}
	return rows, true
}

// cursorMCPRuntimeFingerprint is the name the gateway gives a configured
// Cursor MCP server when a beforeMCPExecution call carries only its URL or
// command (cursorMCPProbeFromPayload): the same framing of the server's URL
// and command line, so an observed call binds to its configured server.
// "" for a server with neither.
func cursorMCPRuntimeFingerprint(connectorName string, server config.MCPServerEntry) string {
	if !avcAgentActive() || canonicalConnectorRulePackKey(connectorName) != "cursor" {
		return ""
	}
	var argv []string
	if server.Command != "" {
		argv = append([]string{server.Command}, server.Args...)
	}
	return cursorMCPInventoryFingerprint(strings.TrimSpace(server.URL), argv)
}

// cursorMCPInventoryFingerprint keeps the existing digest for simple
// commands and uses an argv array when joining would erase boundaries.
func cursorMCPInventoryFingerprint(url string, argv []string) string {
	if url == "" && len(argv) == 0 {
		return ""
	}
	kind := "endpoint"
	if url == "" {
		kind = "command"
	} else if len(argv) != 0 {
		kind = "endpoint-command"
	}
	material := struct {
		URL     string   `json:"url"`
		Command string   `json:"command"`
		Argv    []string `json:"argv,omitempty"`
	}{URL: url, Command: strings.Join(argv, " ")}
	for _, arg := range argv {
		if arg == "" || len(strings.Fields(arg)) != 1 || strings.TrimSpace(arg) != arg {
			material.Command, material.Argv = "", argv
			break
		}
	}
	encoded, _ := json.Marshal(material)
	return fmt.Sprintf("%s-sha256:%x", kind, sha256.Sum256(encoded))
}

// cursorMCPInventoryArgv reads literal arguments using the local host's
// launch syntax. It never expands variables or evaluates the command.
func cursorMCPInventoryArgv(line, goos string) ([]string, bool) {
	if strings.ContainsAny(line, "\x00\r\n$`") {
		return nil, false
	}
	if goos == "windows" {
		return cursorMCPWindowsInventoryArgv(line)
	}
	if strings.ContainsRune(line, '\\') {
		return nil, false
	}
	var argv []string
	for word, err := range syntax.NewParser().WordsSeq(strings.NewReader(line)) {
		if err != nil {
			return nil, false
		}
		var text strings.Builder
		for _, part := range word.Parts {
			switch part := part.(type) {
			case *syntax.Lit:
				if strings.ContainsAny(part.Value, "*?[]~{}#") {
					return nil, false
				}
				text.WriteString(part.Value)
			case *syntax.SglQuoted:
				text.WriteString(part.Value)
			case *syntax.DblQuoted:
				for _, quoted := range part.Parts {
					literal, ok := quoted.(*syntax.Lit)
					if !ok {
						return nil, false
					}
					text.WriteString(literal.Value)
				}
			default:
				return nil, false
			}
		}
		argv = append(argv, text.String())
	}
	return argv, line == "" || len(argv) != 0 && argv[0] != ""
}

// Cursor's Windows hook reports the native process launch string. Use the
// Windows argv rules, including literal backslashes in drive and UNC paths.
// Leave ambiguous shell syntax and unterminated quotes parentless.
func cursorMCPWindowsInventoryArgv(line string) ([]string, bool) {
	if strings.ContainsAny(line, "|&<>;^%!'") {
		return nil, false
	}
	quoted, escaped := false, false
	for _, char := range line {
		if char == '\\' {
			escaped = !escaped
			continue
		}
		if char == '"' && !escaped {
			quoted = !quoted
		}
		escaped = false
	}
	if quoted {
		return nil, false
	}
	argv := effects.WindowsCommandLineArgv(line)
	return argv, line == "" || len(argv) != 0 && argv[0] != ""
}

// applyAvcAgentComponentFields sets the AVC agent ID fields of a row on its
// ai_component.observed record. A row without them, which is every row off
// the AI Defense 2.0 gate, leaves the record as it was.
func applyAvcAgentComponentFields(input *observability.LogAIComponentObservedInput, component endpointInventoryComponent) {
	if input == nil || !avcAgentActive() {
		return
	}
	if avcagentid.IsProductSurfaceID(component.avcAgentID) {
		input.DefenseClawAgentSurfaceID = observability.Present(component.avcAgentID)
	}
	if component.componentType == "agent_surface" {
		// The managed inventory action is reserved to AI Defense. AVC
		// matching needs the verbatim path in this installation array.
		items := make([]observability.TelemetryStructuredDefenseClawAgentInstallation, 0, len(component.productInstallations))
		for _, installation := range component.productInstallations {
			items = append(items, observability.TelemetryStructuredDefenseClawAgentInstallation{
				Location: installation.Location, Version: aiDiscoveryV8OptionalText(agentSurfaceInstallationVersion(installation.Version)),
				FormFactor: aiDiscoveryV8OptionalText(installation.FormFactor),
			})
		}
		input.DefenseClawAgentInstallations = observability.Present(observability.TelemetryStructuredDefenseClawAgentInstallations{Items: items})
		input.DefenseClawAgentSurfaceSnapshotComplete = observability.Present(true)
		input.DefenseClawAgentSurfaceDiscoveredAt = aiDiscoveryV8OptionalText(component.agentInstallFirstSeen)
		input.DefenseClawAgentSurfaceLastSeenAt = aiDiscoveryV8OptionalText(component.agentSurfaceLastSeen)
		input.DefenseClawAgentSurfaceDeletedAt = aiDiscoveryV8OptionalText(component.agentSurfaceDeletedAt)
	}
	if len(component.avcAgentUsers) > 0 {
		input.DefenseClawAgentInstallUsers = observability.Present(component.avcAgentUsers)
	}
	if component.mcpRuntimeFingerprint != "" {
		input.DefenseClawInventoryMcpRuntimeFingerprint = observability.Present(component.mcpRuntimeFingerprint)
	}
}

// avcAgentDigestFields are a row's AVC agent ID fields in the managed
// publish digest, so a collection whose installs change is published
// again. Off the AI Defense 2.0 gate there are none, and every digest stays
// what it was.
func avcAgentDigestFields(component endpointInventoryComponent) []string {
	if !avcAgentActive() {
		return nil
	}
	installations, _ := json.Marshal(component.productInstallations)
	return []string{
		component.avcAgentID, string(installations), component.agentSurfaceDeletedAt,
		strings.Join(component.avcAgentUsers, ","), component.mcpRuntimeFingerprint,
	}
}
