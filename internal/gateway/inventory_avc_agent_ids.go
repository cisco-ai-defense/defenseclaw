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
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// Products are prepared from unattended managed discovery. Product identity
// is independent of the locations contained in the installation array.
const endpointAgentInstallSource = "endpoint_agent_surface_inventory"

var avcAgentDiscovery struct {
	sync.Mutex
	complete bool
	installs []inventory.AgentInstall
}

func clearAvcAgentDiscovery() {
	avcAgentDiscovery.Lock()
	defer avcAgentDiscovery.Unlock()
	avcAgentDiscovery.complete, avcAgentDiscovery.installs = false, nil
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

// refreshAvcAgents registers the installs of a full scan's report. A
// report that did not list installs (a process tick, or the gate was off
// when it ran) keeps the registered ones.
func refreshAvcAgents(report *inventory.AIDiscoveryReport) {
	if !avcAgentActive() || report == nil || !report.AgentInstallsCollected || report.Summary.Errors != 0 || report.Summary.Result == aiDiscoveryResultPartial {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			secureClientUserWarnf("agent installs not registered after a panic: %v", r)
		}
	}()
	avcAgentDiscovery.Lock()
	defer avcAgentDiscovery.Unlock()
	if avcAgentActive() {
		avcAgentDiscovery.complete = true
		avcAgentDiscovery.installs = slices.Clone(report.AgentInstalls)
		refreshAvcAgentDiscoveryLocked()
	}
}

// A complete product row must fit the same installation limits as the
// telemetry encoder and AI Defense ingest. An unrepresentable location
// makes that product's snapshot incomplete.
func agentSurfaceInstallationsFit(installations []avcagentid.ProductInstallation) bool {
	if len(installations) > 64 {
		return false
	}
	for _, item := range installations {
		if len(item.Location) > 4096 || !utf8.ValidString(item.Location) || strings.ContainsRune(item.Location, 0) {
			return false
		}
	}
	return true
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

// agentInstallComponents is one agent_install row per registered install,
// with the accounts whose components link to it and the time it was first
// discovered, plus one removal row (defenseclaw.agent.discovery.installed
// false) per install of this device that an earlier scan reported and the
// latest full scan did not find. That is how the endpoint visibility agent
// reports an install that went away or whose ID changed (a new class or
// location rule): the old ID is removed and the new one installed. It
// reports false, and no rows, until a full scan registered installs under a
// known device ID in this process.
func agentInstallComponents(users map[string]map[string]struct{}, now time.Time) ([]endpointInventoryComponent, bool) {
	if !avcAgentsScanned.Load() {
		return nil, false
	}
	installs := avcAgents.Installs()
	known := avcAgentInstallStateFor(installs, now)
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
	cmid := avcAgentCMID.CMID()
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
	url := strings.TrimSpace(server.URL)
	commandLine := strings.TrimSpace(strings.Join(append([]string{server.Command}, server.Args...), " "))
	if url == "" && commandLine == "" {
		return ""
	}
	kind := "endpoint"
	if url == "" {
		kind = "command"
	} else if commandLine != "" {
		kind = "endpoint-command"
	}
	material, err := json.Marshal(struct {
		URL     string `json:"url"`
		Command string `json:"command"`
	}{URL: url, Command: commandLine})
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s-sha256:%x", kind, sha256.Sum256(material))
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
		items := make([]observability.TelemetryStructuredDefenseClawAgentInstallation, 0, len(component.productInstallations))
		for _, installation := range component.productInstallations {
			version := installation.Version
			if len(version) > 256 || !utf8.ValidString(version) || strings.ContainsRune(version, 0) {
				version = ""
			}
			items = append(items, observability.TelemetryStructuredDefenseClawAgentInstallation{
				Location: installation.Location, Version: aiDiscoveryV8OptionalText(version),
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
