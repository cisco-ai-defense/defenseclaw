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
	"time"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// The discovery side of agent AVC agent IDs (avc_agent_id.go), under the AI
// Defense 2.0 contracts only.
//
// Each full managed scan lists the agent installs it found with their
// literal paths (inventory.AgentInstall). The inventory cycle derives each
// install's AVC agent ID, registers the installs for runtime resolution, and
// publishes one agent_install record per install. Every skill, plugin, MCP
// server and MCP tool record then names the installs of its connector in
// defenseclaw.agent.avc.agent_ids. Off the gate none of this runs and every
// record keeps its bytes.

// endpointAgentInstallSource is the collection of agent_install records.
const endpointAgentInstallSource = "endpoint_agent_install_inventory"

// avcAgentInstallsFrom derives the installs of a scan's install list on
// the device cmid. An install of a connector with no known class, or one
// whose location yields no valid AVC agent ID, is left out.
func avcAgentInstallsFrom(goos, cmid string, found []inventory.AgentInstall) []avcagentid.Install {
	byID := map[string]*avcagentid.Install{}
	var order []string
	for _, item := range found {
		connector := canonicalConnectorRulePackKey(item.Connector)
		location, typ, ok := avcagentid.Location(goos, item.Path)
		if !ok {
			continue
		}
		slug := avcagentid.InstallClassSlug(connector, location, typ)
		if slug == "" {
			continue
		}
		id, ok := avcagentid.ID(cmid, slug, location)
		if !ok {
			continue
		}
		install := byID[id]
		if install == nil {
			install = &avcagentid.Install{
				Connector: connector, ID: id, ClassID: avcagentid.ClassID(slug), Location: location,
				DisplayLocation: avcAgentDisplayLocation(item, location), Type: typ, Publisher: item.Vendor,
				MatchLocations: []string{location},
			}
			byID[id] = install
			order = append(order, id)
		}
		if item.Target != "" {
			if target, _, ok := avcagentid.Location(goos, item.Target); ok && !slices.Contains(install.MatchLocations, target) {
				install.MatchLocations = append(install.MatchLocations, target)
			}
		}
	}
	out := make([]avcagentid.Install, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out
}

// avcAgentDisplayLocation is the privacy-reduced form of location: the
// scan's "~/rel" display of the found path, cut to the location when the
// location is a folder above it.
func avcAgentDisplayLocation(item inventory.AgentInstall, location string) string {
	display := item.Display
	if display == "" {
		return ""
	}
	if location == item.Path {
		return display
	}
	if rest, ok := strings.CutPrefix(item.Path, location); ok && strings.HasSuffix(display, rest) {
		return strings.TrimSuffix(display, rest)
	}
	return ""
}

// refreshAvcAgents registers the installs of a full scan's report. A
// report that did not list installs (a process tick, or the gate was off
// when it ran) keeps the registered ones.
func refreshAvcAgents(report *inventory.AIDiscoveryReport) {
	if !avcAgentActive() || report == nil || !report.AgentInstallsCollected {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			secureClientUserWarnf("agent installs not registered after a panic: %v", r)
		}
	}()
	cmid := avcAgentCMID.CMID()
	avcAgents.Replace(avcAgentInstallsFrom(avcAgentGOOS, cmid, report.AgentInstalls))
	// Without a device ID no install gets an ID, so the empty registry says
	// nothing about which installs are gone.
	avcAgentsScanned.Store(cmid != "")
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
		if out[i].componentType == "agent_install" || len(out[i].avcAgentIDs) > 0 || out[i].agentConnector == "" {
			continue
		}
		out[i].avcAgentIDs = avcAgents.IDs(canonicalConnectorRulePackKey(out[i].agentConnector))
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
			id:                          endpointInventoryComponentID("agent-install", install.ID),
			componentType:               "agent_install",
			signal:                      "agent_install_inventory",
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
		idCMID, slug, location, ok := avcagentid.Parse(id)
		if !ok || idCMID != cmid {
			continue
		}
		installed := false
		rows = append(rows, endpointInventoryComponent{
			id:                          endpointInventoryComponentID("agent-install", id),
			componentType:               "agent_install",
			signal:                      "agent_install_inventory",
			product:                     entry.Connector,
			vendor:                      entry.Publisher,
			itemName:                    entry.Connector,
			agentConnector:              entry.Connector,
			agentInstalled:              &installed,
			avcAgentID:                  id,
			agentClassID:                avcagentid.ClassID(slug),
			agentInstallLocation:        location,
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
	if input == nil {
		return
	}
	if ids := validAvcAgentIDs(component.avcAgentIDs); len(ids) > 0 {
		input.DefenseClawAgentAvcAgentIds = observability.Present(ids)
	}
	if avcagentid.ValidID(component.avcAgentID) {
		input.DefenseClawAgentAvcAgentID = observability.Present(component.avcAgentID)
	}
	if component.agentClassID != "" {
		input.DefenseClawAgentClassID = observability.Present(component.agentClassID)
	}
	if component.agentInstallLocation != "" {
		input.DefenseClawAgentInstallLocation = observability.Present(component.agentInstallLocation)
	}
	if component.agentInstallDisplayLocation != "" {
		input.DefenseClawAgentInstallDisplayLocation = observability.Present(component.agentInstallDisplayLocation)
	}
	if component.agentInstallType != "" {
		input.DefenseClawAgentInstallType = observability.Present(component.agentInstallType)
	}
	if component.agentInstallFirstSeen != "" {
		input.DefenseClawAgentInstallFirstSeen = observability.Present(component.agentInstallFirstSeen)
	}
	if len(component.avcAgentUsers) > 0 {
		input.DefenseClawAgentInstallUsers = observability.Present(component.avcAgentUsers)
	}
	if component.mcpRuntimeFingerprint != "" {
		input.DefenseClawInventoryMcpRuntimeFingerprint = observability.Present(component.mcpRuntimeFingerprint)
	}
}

// maxAvcAgentIDsPerComponent is the registry's item limit of
// defenseclaw.agent.avc.agent_ids.
const maxAvcAgentIDsPerComponent = 16

func validAvcAgentIDs(ids []string) []string {
	var out []string
	for _, id := range ids {
		if avcagentid.ValidID(id) && len(out) < maxAvcAgentIDsPerComponent {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// avcAgentDigestFields are a row's AVC agent ID fields in the managed
// publish digest, so a collection whose installs change is published
// again. Off the AI Defense 2.0 gate there are none, and every digest stays
// what it was.
func avcAgentDigestFields(component endpointInventoryComponent) []string {
	if !avcAgentActive() {
		return nil
	}
	return []string{
		strings.Join(component.avcAgentIDs, ","), component.avcAgentID, component.agentClassID,
		component.agentInstallLocation, component.agentInstallDisplayLocation, component.agentInstallType,
		component.agentInstallFirstSeen, strings.Join(component.avcAgentUsers, ","), component.mcpRuntimeFingerprint,
	}
}
