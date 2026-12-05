// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
)

// Under the Secure Client integration every request DefenseClaw sends to AI
// Defense about an agent names that agent's install: one connector, for one
// user, on one device. The ID is the agent identity OSS and standalone already
// derive (installAgentIdentityID: agt- and 16 hex digits of the machine, the
// user, the connector and the connector's default config root), so AI Defense
// can join the skills and MCP servers discovered for an install to the
// inspections and events of the same install.
//
// It is attribution only. The Secure Client hook answer, lineage, agent
// instances and guardrail profile selection keep main's behaviour; nothing
// here can refuse, delay or change a hook decision.
//
// Deriving an ID can read the host account database (a uid's account name)
// or the profile list (a SID's home), so it never runs on a request: a
// request reads the cache, and a miss is filled in the background and
// served from the next request on. Until then the field is left out; a
// provisional or different ID is never sent.

const (
	// secureClientAgentIDTTL bounds how long a derived ID is served before it
	// is derived again, so an account change is picked up without a restart.
	// The stale ID is served while the new one is derived.
	secureClientAgentIDTTL = 10 * time.Minute
	// secureClientAgentIDMax bounds the cache: one entry per connector and
	// user of the device.
	secureClientAgentIDMax = 256
)

type secureClientAgentIDEntry struct {
	id string
	at time.Time
}

var secureClientAgentIDs struct {
	mu      sync.RWMutex
	entries map[string]secureClientAgentIDEntry
	pending map[string]struct{}
	// generation discards a fill that started before a reset.
	generation uint64
}

// secureClientAgentIDDerive and secureClientAgentIDNow are replaceable in tests.
var (
	secureClientAgentIDDerive = func(connector, userID string) string {
		return installAgentIdentityID(connector, userID, "")
	}
	secureClientAgentIDNow = time.Now
	// secureClientAgentIDFilled, when a test sets it, runs after a fill.
	secureClientAgentIDFilled func()
)

// resetSecureClientAgentIDs drops every cached ID. Called with each config
// the gateway resolves connector roots with (setAgentIdentityConfig).
func resetSecureClientAgentIDs() {
	secureClientAgentIDs.mu.Lock()
	defer secureClientAgentIDs.mu.Unlock()
	secureClientAgentIDs.entries = nil
	secureClientAgentIDs.pending = nil
	secureClientAgentIDs.generation++
}

// secureClientAgentID is the agent ID of the install of connector that the
// user (SID or uid) owns, under the Secure Client integration. "" outside it,
// for an unknown connector or user, and until the background fill of a first
// request has finished.
func secureClientAgentID(connector, userID string) string {
	if !secureClientUserAttribution.Load() {
		return ""
	}
	connector = strings.ToLower(strings.TrimSpace(connector))
	userID = agentidentity.NormalizeUserID(userID)
	if connector == "" || userID == "" {
		return ""
	}
	key := connector + "\x00" + userID
	secureClientAgentIDs.mu.RLock()
	entry, ok := secureClientAgentIDs.entries[key]
	secureClientAgentIDs.mu.RUnlock()
	if ok && secureClientAgentIDNow().Sub(entry.at) < secureClientAgentIDTTL {
		return entry.id
	}
	scheduleSecureClientAgentID(key, connector, userID)
	return entry.id
}

func scheduleSecureClientAgentID(key, connector, userID string) {
	secureClientAgentIDs.mu.Lock()
	if _, running := secureClientAgentIDs.pending[key]; running {
		secureClientAgentIDs.mu.Unlock()
		return
	}
	if secureClientAgentIDs.pending == nil {
		secureClientAgentIDs.pending = make(map[string]struct{})
	}
	if len(secureClientAgentIDs.pending) >= secureClientAgentIDMax {
		secureClientAgentIDs.mu.Unlock()
		return
	}
	secureClientAgentIDs.pending[key] = struct{}{}
	generation := secureClientAgentIDs.generation
	secureClientAgentIDs.mu.Unlock()

	go func() {
		id := ""
		defer func() {
			if r := recover(); r != nil {
				id = ""
				secureClientUserWarnf("agent ID not derived after a panic: %v", r)
			}
			secureClientAgentIDs.mu.Lock()
			if secureClientAgentIDs.generation == generation {
				delete(secureClientAgentIDs.pending, key)
				if secureClientAgentIDs.entries == nil {
					secureClientAgentIDs.entries = make(map[string]secureClientAgentIDEntry)
				}
				if _, known := secureClientAgentIDs.entries[key]; !known &&
					len(secureClientAgentIDs.entries) >= secureClientAgentIDMax {
					// More connector and user pairs than a device has: start
					// over rather than grow. Each is filled again on its next
					// request.
					secureClientAgentIDs.entries = make(map[string]secureClientAgentIDEntry)
				}
				secureClientAgentIDs.entries[key] = secureClientAgentIDEntry{id: id, at: secureClientAgentIDNow()}
			}
			secureClientAgentIDs.mu.Unlock()
			if filled := secureClientAgentIDFilled; filled != nil {
				filled()
			}
		}()
		id = secureClientAgentIDDerive(connector, userID)
	}()
}

// managedInspectConnector is the connector gateway authentication or a typed
// hook adapter established for the request, or "" when there is none or the
// hook and inspect contexts name different ones. A connector a request body
// asserts never counts.
func managedInspectConnector(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	hookConnector := authenticatedHookConnector(ctx)
	inspectConnector := authenticatedInspectConnector(ctx)
	if hookConnector != "" && inspectConnector != "" && hookConnector != inspectConnector {
		return ""
	}
	if hookConnector != "" {
		return hookConnector
	}
	return inspectConnector
}

// secureClientAgentBlock is the dc_metadata.agent block of a defense_claw
// inspection for user: the install's agent ID, its connector, and how far
// the ID is proven, which is how far the user is (the machine and the
// connector are always the gateway's own). nil when no ID is known yet. A
// panic leaves the request without the block, never without its user.
func secureClientAgentBlock(ctx context.Context, user secureClientUser) (block map[string]interface{}) {
	defer func() {
		if r := recover(); r != nil {
			block = nil
			secureClientUserWarnf("inspection sent without its agent after a panic: %v", r)
		}
	}()
	connector := managedInspectConnector(ctx)
	id := secureClientAgentID(connector, user.ID)
	if id == "" {
		return nil
	}
	return map[string]interface{}{
		"id":           id,
		"connector":    connector,
		"id_assurance": string(user.Assurance),
	}
}

// secureClientAgentIDFromContext is the agent install ID of the request on
// ctx under the Secure Client integration: its Secure Client user and its
// authenticated connector. "" without either, and outside the integration.
func secureClientAgentIDFromContext(ctx context.Context) string {
	user, ok := secureClientUserFromContext(ctx)
	if !ok {
		return ""
	}
	return secureClientAgentID(managedInspectConnector(ctx), user.ID)
}

// agentIdentityIDForRecord is the defenseclaw.agent.identity.id of a record
// of traffic outside the hook path: agentIdentityIDForTraffic, else the
// Secure Client install ID. Joins and lineage keep calling
// agentIdentityIDForTraffic, so nothing but the record field changes.
func agentIdentityIDForRecord(ctx context.Context, identity AgentIdentity) string {
	return firstNonEmpty(agentIdentityIDForTraffic(ctx, identity), secureClientAgentIDFromContext(ctx))
}

// discoveryAgentIdentityID is the defenseclaw.agent.identity.id of an
// inventory record of the install of connector that userID owns. OSS and
// standalone keep inventoryAgentIdentityID. Under the Secure Client
// integration it is the install ID the same install's inspections and events
// carry (secureClientAgentID). The inventory cycle runs off the request
// path, so a miss is derived here at once, which also serves the install's
// next request.
func discoveryAgentIdentityID(connector, userID, userName string) string {
	if !ManagedEnterpriseActive() {
		return inventoryAgentIdentityID(connector, userID, userName)
	}
	return secureClientAgentIDDerived(connector, userID)
}

// secureClientAgentIDDerived derives and caches the install ID of connector
// and userID now, for callers off the request path.
func secureClientAgentIDDerived(connector, userID string) (id string) {
	if !secureClientUserAttribution.Load() {
		return ""
	}
	connector = strings.ToLower(strings.TrimSpace(connector))
	userID = agentidentity.NormalizeUserID(userID)
	if connector == "" || userID == "" {
		return ""
	}
	key := connector + "\x00" + userID
	secureClientAgentIDs.mu.RLock()
	generation := secureClientAgentIDs.generation
	entry, cached := secureClientAgentIDs.entries[key]
	secureClientAgentIDs.mu.RUnlock()
	if cached && secureClientAgentIDNow().Sub(entry.at) < secureClientAgentIDTTL {
		return entry.id
	}
	defer func() {
		if r := recover(); r != nil {
			id = ""
			secureClientUserWarnf("agent ID not derived after a panic: %v", r)
		}
	}()
	id = secureClientAgentIDDerive(connector, userID)
	secureClientAgentIDs.mu.Lock()
	defer secureClientAgentIDs.mu.Unlock()
	if secureClientAgentIDs.generation != generation {
		return id
	}
	if secureClientAgentIDs.entries == nil {
		secureClientAgentIDs.entries = make(map[string]secureClientAgentIDEntry)
	}
	if _, known := secureClientAgentIDs.entries[key]; !known && len(secureClientAgentIDs.entries) >= secureClientAgentIDMax {
		secureClientAgentIDs.entries = make(map[string]secureClientAgentIDEntry)
	}
	secureClientAgentIDs.entries[key] = secureClientAgentIDEntry{id: id, at: secureClientAgentIDNow()}
	return id
}
