// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

const (
	maxMCPToolObservations = maxManagedMCPInventory
	maxMCPObservedGroups   = maxManagedMCPInventory
	// The 256-name bound is per configured server. A collection can contain
	// one bounded set for each of the 256 managed MCP parents.
	maxMCPToolCollection = maxManagedMCPInventory * maxMCPToolObservations
)

type mcpToolObservation struct {
	name string
	at   time.Time
}

type pendingMCPObservedTool struct {
	groupID    string
	connector  string
	server     string
	tool       string
	userID     string
	userIDKind string
	userName   string
	firstAt    time.Time
	lastAt     time.Time
	version    uint64
}

type mcpObservedToolStore interface {
	UpsertMCPObservedToolIf(context.Context, audit.MCPObservedTool, func() bool) error
	ListMCPObservedTools(context.Context) ([]audit.MCPObservedTool, error)
	ReplaceMCPAdvertisedToolsIf(context.Context, audit.MCPAdvertisedToolSnapshot, func() bool) error
	ListMCPAdvertisedToolSnapshots(context.Context) ([]audit.MCPAdvertisedToolSnapshot, error)
	DeleteMCPAdvertisedToolsForParents(context.Context, []string) error
}

// mcpToolInventory retains only tool names from completed scanner listings and
// authenticated hook calls. Observed calls are projected into the audit store
// so they survive a restart. It never retains arguments, descriptions, schemas,
// results, or the scanner's target URL.
type mcpToolInventory struct {
	reconcileMu        sync.Mutex
	mu                 sync.Mutex
	metric             func(context.Context, string, string, string)
	store              mcpObservedToolStore
	advertised         map[string][]mcpToolObservation
	advertisedListedAt map[string]time.Time
	observed           map[string]map[string]time.Time
	// observedAvcAgentIDs holds, per observation key, the AI Defense 2.0
	// AVC agent IDs the calls resolved to (in memory only; empty off that
	// gate).
	observedAvcAgentIDs         map[string]map[string]struct{}
	observedOwners              map[string]llmEventUser
	partial                     map[string]bool
	advertisedVersion           map[string]uint64
	pendingAdvertised           map[string]uint64
	pendingObserved             map[string]map[string]pendingMCPObservedTool
	observedVersion             uint64
	observedPartial             map[string]bool
	parents                     map[string]string
	blockedAdvertised           map[string]bool
	restoredAdvertised          map[string]map[string]audit.MCPAdvertisedToolSnapshot
	pendingRemoval              map[string]struct{}
	observedRestoreIncomplete   bool
	observedCollectionPartial   bool
	advertisedRestoreIncomplete bool
	// parentSince is when each alias's current parent became current, and
	// listingSourceSince when the watcher whose MCP admission scans supply
	// the listings started (zero while none runs). Together they bound how
	// long a parent with no listing yet keeps its advertised collection
	// partial (rel-1-0-10:GAP-1857).
	parentSince        map[string]time.Time
	listingSourceSince time.Time
	// sharedParents holds, per alias, the configured servers that share one
	// alias and one definition (sharedMCPToolParents); the alias's parent is
	// then the group's canonical server.
	sharedParents map[string]sharedMCPToolParent
	now           func() time.Time
}

// sharedMCPToolParent is a group of configured servers, of different users,
// that one listing describes.
type sharedMCPToolParent struct {
	canonical string
	members   map[string]struct{}
}

func (g sharedMCPToolParent) has(id string) bool {
	_, ok := g.members[id]
	return ok
}

// sharedMCPToolParents finds, under the AI Defense 2.0 contracts, the
// aliases whose configured servers collide only because several users of
// one device configured the same server: every server of the alias is
// owned by a different user and all have the same definition (transport,
// command and argument fingerprints, URL). The watcher's admission scan
// lists a server per connector and alias, so such a listing describes each
// user's server alike, and is no reason to withhold it from all of them.
// Any other collision (one user listing an alias twice, or two definitions)
// stays withheld. Every other deployment, Secure Client with AI Defense 1.0
// included, keeps withholding every colliding alias.
func sharedMCPToolParents(servers []endpointInventoryComponent, counts map[string]int) map[string]sharedMCPToolParent {
	if !avcAgentActive() {
		return nil
	}
	type candidate struct {
		definition string
		users      map[string]struct{}
		group      sharedMCPToolParent
		broken     bool
	}
	candidates := make(map[string]*candidate)
	for _, server := range servers {
		key := mcpToolServerKey(server.agentConnector, server.itemName)
		if counts[key] < 2 {
			continue
		}
		c := candidates[key]
		if c == nil {
			c = &candidate{users: map[string]struct{}{}, group: sharedMCPToolParent{members: map[string]struct{}{}}}
			candidates[key] = c
		}
		definition := mcpToolServerDefinition(server)
		_, sameUser := c.users[server.userID]
		if c.broken || definition == "" || server.userID == "" || sameUser ||
			(c.definition != "" && c.definition != definition) {
			c.broken = true
			continue
		}
		c.definition = definition
		c.users[server.userID] = struct{}{}
		c.group.members[server.id] = struct{}{}
		if c.group.canonical == "" || server.id < c.group.canonical {
			c.group.canonical = server.id
		}
	}
	shared := make(map[string]sharedMCPToolParent)
	for key, c := range candidates {
		if !c.broken && len(c.group.members) == counts[key] {
			shared[key] = c.group
		}
	}
	return shared
}

// mcpToolServerDefinition is what makes two configured servers one server
// to a listing, or "" when the row says too little to tell.
func mcpToolServerDefinition(server endpointInventoryComponent) string {
	if server.mcpCommandFingerprint == "" && server.mcpServerURL == "" {
		return ""
	}
	return strings.Join([]string{
		server.mcpTransport, server.mcpCommandFingerprint, server.mcpArgumentsFingerprint, server.mcpServerURL,
	}, "\x00")
}

// mcpToolFirstListingWindow is how long a current parent with no listing
// keeps the advertised collection partial while a listing source runs: the
// watcher's MCP discovery poll plus one admission scan, with room for the
// startup rescan. After it the collection is sent as complete, as before, so
// a server that is never scanned (admitted without a scan, or an unchanged
// baseline with no kept listing) cannot keep a Secure Client endpoint from
// stamping its daily bundle.
const mcpToolFirstListingWindow = 15 * time.Minute

func (m *mcpToolInventory) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// setListingSource records whether the watcher that lists MCP tools runs.
func (m *mcpToolInventory) setListingSource(running bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listingSourceSince = time.Time{}
	if running {
		m.listingSourceSince = m.clock()
	}
}

// firstListingDueLocked reports a current parent with no recorded listing
// whose first listing a running source may still deliver: its advertised
// collection is not complete yet (rel-1-0-10:GAP-1857). With no listing
// source (gateway.watcher.enabled off) nothing will list it, and it is sent
// as before: no advertised tools in a complete collection (a documented
// limit).
func (m *mcpToolInventory) firstListingDueLocked(key string) bool {
	if m.listingSourceSince.IsZero() || !m.advertisedListedAt[key].IsZero() || m.advertised[key] != nil {
		return false
	}
	since := m.listingSourceSince
	if current := m.parentSince[key]; current.After(since) {
		since = current
	}
	return m.clock().Sub(since) < mcpToolFirstListingWindow
}

// refreshParents invalidates evidence when an alias starts naming a different
// configured server. It also withholds evidence for ambiguous aliases.
func (m *mcpToolInventory) refreshParents(servers []endpointInventoryComponent) []string {
	return m.refreshCompleteParents(servers, nil)
}

// refreshCompleteParents applies authoritative results connector by connector.
// An unrelated malformed connector configuration must not prevent a complete
// connector from accepting authenticated tool calls. Incomplete connectors
// retain their last complete parents and evidence, but cannot add new parents;
// this avoids attributing a call while an unreadable profile may hide a
// colliding alias.
func (m *mcpToolInventory) refreshCompleteParents(servers []endpointInventoryComponent, incompleteConnectors map[string]struct{}) []string {
	if m == nil {
		return nil
	}
	counts := make(map[string]int, len(servers))
	next := make(map[string]string, len(servers))
	for _, server := range servers {
		key := mcpToolServerKey(server.agentConnector, server.itemName)
		counts[key]++
		next[key] = server.id
	}
	shared := sharedMCPToolParents(servers, counts)
	for key, count := range counts {
		if count != 1 {
			delete(next, key)
			if group, ok := shared[key]; ok {
				next[key] = group.canonical
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blockedAdvertised == nil {
		m.blockedAdvertised = make(map[string]bool)
	}
	m.sharedParents = shared
	// Advertised tools/list data remains tied to a configured server. An
	// incomplete read may retain that last-known parent, but a visible collision
	// prevents a new listing from being attributed to either server.
	for key := range m.blockedAdvertised {
		connector, _, _ := strings.Cut(key, "\x00")
		if _, incomplete := incompleteConnectors[connector]; !incomplete {
			delete(m.blockedAdvertised, key)
		}
	}
	for key, count := range counts {
		if _, ok := shared[key]; ok {
			continue
		}
		if count != 1 {
			m.blockedAdvertised[key] = true
			// Retain the last complete identity and evidence while refusing new
			// listings. A later unique read either confirms it or
			// retires it through the ordinary parent-change path.
			if old := m.parents[key]; old != "" {
				next[key] = old
			}
		}
	}
	if m.pendingRemoval == nil {
		m.pendingRemoval = make(map[string]struct{})
	}
	// A parent whose durable cleanup has not completed cannot become current
	// again yet. Otherwise a later cleanup retry could delete a listing accepted
	// after the parent reappeared.
	for key, parentID := range next {
		if _, pending := m.pendingRemoval[parentID]; pending {
			delete(next, key)
		}
	}
	for key, old := range m.parents {
		connector, _, _ := strings.Cut(key, "\x00")
		if _, incomplete := incompleteConnectors[connector]; incomplete {
			continue
		}
		if next[key] != old {
			if old != "" && m.store != nil {
				m.pendingRemoval[old] = struct{}{}
			}
			delete(m.advertised, key)
			delete(m.advertisedListedAt, key)
			delete(m.advertisedVersion, key)
			delete(m.pendingAdvertised, key)
			delete(m.partial, key)
		}
	}
	// A listing can complete before the first parent refresh. If an
	// authoritative connector read then says that alias is absent, discard the
	// unbound listing so it cannot attach to a different server that later reuses
	// the same connector and alias.
	for key := range m.pendingAdvertised {
		connector, _, _ := strings.Cut(key, "\x00")
		if _, incomplete := incompleteConnectors[connector]; incomplete {
			continue
		}
		if m.parents[key] == "" && next[key] == "" {
			delete(m.advertised, key)
			delete(m.advertisedListedAt, key)
			delete(m.advertisedVersion, key)
			delete(m.pendingAdvertised, key)
			delete(m.partial, key)
		}
	}
	for key := range next {
		connector, _, _ := strings.Cut(key, "\x00")
		if _, incomplete := incompleteConnectors[connector]; incomplete {
			delete(next, key)
		}
	}
	for key, old := range m.parents {
		connector, _, _ := strings.Cut(key, "\x00")
		if _, incomplete := incompleteConnectors[connector]; incomplete {
			next[key] = old
		}
	}
	if m.parentSince == nil {
		m.parentSince = make(map[string]time.Time)
	}
	now := m.clock()
	for key, parentID := range next {
		if m.parents[key] != parentID {
			m.parentSince[key] = now
		}
	}
	for key := range m.parentSince {
		if next[key] == "" {
			delete(m.parentSince, key)
		}
	}
	m.parents = next
	for key, parents := range m.restoredAdvertised {
		connector, _, _ := strings.Cut(key, "\x00")
		if _, incomplete := incompleteConnectors[connector]; incomplete {
			continue
		}
		if _, ok := shared[key]; counts[key] > 1 && !ok {
			continue
		}
		current := m.parents[key]
		for parentID, snapshot := range parents {
			if current == "" || parentID != current {
				m.pendingRemoval[parentID] = struct{}{}
				continue
			}
			// A scanner listing received after restore began is newer live
			// evidence. Do not replace it with the durable startup snapshot.
			if m.advertisedVersion[key] != 0 {
				continue
			}
			items := make([]mcpToolObservation, 0, len(snapshot.ToolNames))
			for _, name := range snapshot.ToolNames {
				items = append(items, mcpToolObservation{name: name, at: snapshot.ListedAt.UTC()})
			}
			if m.advertised == nil {
				m.advertised = make(map[string][]mcpToolObservation)
			}
			if m.partial == nil {
				m.partial = make(map[string]bool)
			}
			m.advertised[key] = items
			if m.advertisedListedAt == nil {
				m.advertisedListedAt = make(map[string]time.Time)
			}
			m.advertisedListedAt[key] = snapshot.ListedAt.UTC()
			m.partial[key] = snapshot.Partial
		}
		delete(m.restoredAdvertised, key)
	}
	removed := make([]string, 0, len(m.pendingRemoval))
	for parentID := range m.pendingRemoval {
		removed = append(removed, parentID)
	}
	sort.Strings(removed)
	return removed
}

func (m *mcpToolInventory) acknowledgeRemovedParents(parentIDs []string) {
	if m == nil || len(parentIDs) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, parentID := range parentIDs {
		delete(m.pendingRemoval, parentID)
	}
}

func (m *mcpToolInventory) recordMetric(ctx context.Context, stage, outcome, reason string) {
	if m != nil && m.metric != nil {
		m.metric(ctx, stage, outcome, reason)
	}
}

// recordObservedMCPToolIfInventoryOn records an authenticated MCP tool call
// while the gateway sends the endpoint inventory (endpointInventoryOn).
func (a *APIServer) recordObservedMCPToolIfInventoryOn(ctx context.Context, req agentHookRequest) {
	if req.SuppressCorrelationEmit && !req.CorrelationUnavailable || !endpointInventoryOn(a.liveConfig()) {
		return
	}
	a.recordObservedMCPTool(ctx, req, time.Now())
}

func (a *APIServer) recordObservedMCPTool(ctx context.Context, req agentHookRequest, at time.Time) {
	if a == nil || ctx == nil {
		return
	}
	connectorName, server, tool, valid := observedMCPToolResource(ctx, req)
	if valid {
		user := observedMCPToolOwner(ctx, req.Payload)
		if result, ok := avcAgentForRequest(ctx); ok && result.Resolution == avcagentid.Resolved {
			a.mcpTools.noteObservedAvcAgentID(connectorName, server, user, result.ID)
		}
		if a.mcpTools.store != nil {
			pending, recorded, queued, collectionOverflow := a.mcpTools.recordObservedAndBeginWrite(connectorName, server, tool, at, user)
			if collectionOverflow {
				err := a.mcpTools.store.UpsertMCPObservedToolIf(ctx, audit.MCPObservedTool{
					ObservationGroupID: pending.groupID,
					Connector:          pending.connector,
					ServerName:         pending.server,
					ToolName:           pending.tool,
					UserID:             pending.userID,
					UserIDKind:         pending.userIDKind,
					UserName:           pending.userName,
					FirstObservedAt:    pending.firstAt,
					LastObservedAt:     pending.lastAt,
				}, nil)
				if err != nil {
					a.mcpTools.recordMetric(ctx, "observe", "error", "write_error")
					return
				}
			}
			if !recorded {
				a.mcpTools.recordMetric(ctx, "observe", "partial", "incomplete")
				return
			}
			if !queued {
				a.mcpTools.recordMetric(ctx, "observe", "partial", "incomplete")
				return
			}
			var attempted atomic.Bool
			writeCtx, report := audit.WithCallWriteReport(ctx, a.store, func(err error) {
				a.mcpTools.settleObservedWrite(pending, err, attempted.Load())
			})
			err := a.mcpTools.store.UpsertMCPObservedToolIf(writeCtx, audit.MCPObservedTool{
				ObservationGroupID: pending.groupID,
				Connector:          pending.connector,
				ServerName:         pending.server,
				ToolName:           pending.tool,
				UserID:             pending.userID,
				UserIDKind:         pending.userIDKind,
				UserName:           pending.userName,
				FirstObservedAt:    pending.firstAt,
				LastObservedAt:     pending.lastAt,
			}, func() bool {
				current := a.mcpTools.observedWriteIsCurrent(pending)
				attempted.Store(current)
				return current
			})
			if report == nil || !report.Deferred() {
				a.mcpTools.settleObservedWrite(pending, err, attempted.Load())
			}
		} else if _, recorded := a.mcpTools.recordObserved(connectorName, server, tool, at, user); !recorded {
			a.mcpTools.recordMetric(ctx, "observe", "partial", "incomplete")
		}
	}
}

// observedMCPToolResource names the connector, MCP server and tool of an
// authenticated hook's MCP tool call. A call whose tool name names its
// server (mcp__<server>__<tool>) needs the trusted projection the hook
// boundary attached for the exact native tool name.
//
// Cursor's beforeMCPExecution names no server: it carries the URL or
// command of the server it calls, which the gateway reduces to the
// endpoint-sha256 / command-sha256 name cursorMCPProbeFromPayload derives.
// That name is not an exact tool resource component (it holds a colon), so
// under the AI Defense 2.0 contracts a Cursor call is recorded with that
// derived name instead, recomputed here from the payload's URL or command
// rather than read from any server name the payload carries; the configured
// Cursor server carries the same name as its runtime fingerprint
// (cursorMCPRuntimeFingerprint). Every other deployment records no such
// call.
func observedMCPToolResource(ctx context.Context, req agentHookRequest) (connectorName, server, tool string, ok bool) {
	connectorName = canonicalConnectorRulePackKey(req.ConnectorName)
	if projection, found := ctx.Value(trustedToolResourceContextKey{}).(trustedToolResourceProjection); found {
		if projection.connector != connectorName || projection.nativeTool != req.ToolName {
			return "", "", "", false
		}
		server, tool, ok = exactMCPToolResource(req.ToolName, payloadString(req.Payload, "mcp_server_name"))
		return projection.connector, server, tool, ok
	}
	if !avcAgentActive() || connectorName != "cursor" || authenticatedHookConnector(ctx) != connectorName ||
		canonicalEvent(req.HookEventName) != "beforemcpexecution" {
		return "", "", "", false
	}
	probe := cursorMCPProbeFromPayload(req.Payload, req.ToolName)
	if !probe.Matched || !cursorMCPProbeServerName(probe.ServerName) || !exactToolResourceComponent(probe.ToolName) {
		return "", "", "", false
	}
	return connectorName, probe.ServerName, probe.ToolName, true
}

// cursorMCPProbeServerName reports the exact form cursorMCPProbeFromPayload
// gives a server: its kind, "-sha256:" and 64 lowercase hex digits.
func cursorMCPProbeServerName(name string) bool {
	kind, digest, found := strings.Cut(name, "-sha256:")
	if !found || len(digest) != 64 {
		return false
	}
	switch kind {
	case "endpoint", "command", "endpoint-command":
	default:
		return false
	}
	for index := 0; index < len(digest); index++ {
		if c := digest[index]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// observedMCPToolOwner is the account an observed MCP tool call is recorded
// for. Under the AI Defense 2.0 contracts the account the kernel named as
// the hook's caller wins over the hook's own header, which may name another
// one. Otherwise the hook header's account; a payload-only
// identity is not sufficient for a multi-user inventory join, so the
// connector and runtime server are kept without it rather than attributed
// to a claimed account.
func observedMCPToolOwner(ctx context.Context, payload map[string]interface{}) llmEventUser {
	if user, ok := secureClientUserFromContext(ctx); ok && avcAgentActive() && user.Assurance == useridentity.AssuranceVerified {
		return llmEventUser{ID: user.ID, IDKind: user.IDKind, Name: user.Name}
	}
	user := resolveHookUser(ctx, payload)
	if user.IDKind == "" {
		return llmEventUser{}
	}
	return user
}

func (m *mcpToolInventory) beginObservedWrite(connector, server, tool string, at time.Time, owners ...llmEventUser) (pendingMCPObservedTool, bool) {
	if m == nil {
		return pendingMCPObservedTool{}, false
	}
	user := firstObservedOwner(owners)
	key := mcpObservedToolKey(connector, user.ID, server)
	m.mu.Lock()
	defer m.mu.Unlock()
	pending, queued, _ := m.beginObservedWriteLocked(key, connector, server, tool, user, at)
	return pending, queued
}

func (m *mcpToolInventory) beginObservedWriteLocked(key, connector, server, tool string, user llmEventUser, at time.Time) (pendingMCPObservedTool, bool, bool) {
	pending := pendingMCPObservedTool{
		groupID:   endpointInventoryComponentID("mcp-observation", key),
		connector: connector, server: server, tool: tool,
		userID: user.ID, userIDKind: user.IDKind, userName: user.Name,
		firstAt: at.UTC(), lastAt: at.UTC(),
	}
	if !m.admitObservedGroupLocked(key) {
		return pending, false, true
	}
	if m.pendingObserved == nil {
		m.pendingObserved = make(map[string]map[string]pendingMCPObservedTool)
	}
	if m.pendingObserved[key] == nil {
		m.pendingObserved[key] = make(map[string]pendingMCPObservedTool)
	}
	if _, exists := m.pendingObserved[key][tool]; !exists && len(m.pendingObserved[key]) >= maxMCPToolObservations {
		if m.observedPartial == nil {
			m.observedPartial = make(map[string]bool)
		}
		m.observedPartial[key] = true
		return pendingMCPObservedTool{}, false, false
	}
	firstAt, lastAt := at.UTC(), at.UTC()
	if current, exists := m.pendingObserved[key][tool]; exists {
		if current.firstAt.Before(firstAt) {
			firstAt = current.firstAt
		}
		if current.lastAt.After(lastAt) {
			lastAt = current.lastAt
		}
	}
	m.observedVersion++
	pending.firstAt, pending.lastAt, pending.version = firstAt, lastAt, m.observedVersion
	m.pendingObserved[key][tool] = pending
	return pending, true, false
}

func (m *mcpToolInventory) admitObservedGroupLocked(key string) bool {
	if _, exists := m.observed[key]; exists {
		return true
	}
	if _, exists := m.pendingObserved[key]; exists {
		return true
	}
	groups := len(m.observed)
	for pendingKey := range m.pendingObserved {
		if _, exists := m.observed[pendingKey]; !exists {
			groups++
		}
	}
	if groups >= maxMCPObservedGroups {
		m.observedCollectionPartial = true
		return false
	}
	return true
}

func (m *mcpToolInventory) observedWriteIsCurrent(pending pendingMCPObservedTool) bool {
	if m == nil || pending.version == 0 {
		return false
	}
	key := mcpObservedToolKey(pending.connector, pending.userID, pending.server)
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.pendingObserved[key][pending.tool]
	return ok && current.version == pending.version
}

func (m *mcpToolInventory) settleObservedWrite(pending pendingMCPObservedTool, err error, attempted bool) {
	if m == nil || pending.version == 0 || err != nil {
		return
	}
	key := mcpObservedToolKey(pending.connector, pending.userID, pending.server)
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.pendingObserved[key][pending.tool]
	if !ok || current.version != pending.version {
		return
	}
	if !attempted {
		return
	}
	delete(m.pendingObserved[key], pending.tool)
	if len(m.pendingObserved[key]) == 0 {
		delete(m.pendingObserved, key)
	}
}

func (m *mcpToolInventory) flushPendingObserved(ctx context.Context) error {
	if m == nil || m.store == nil {
		return nil
	}
	m.mu.Lock()
	writes := make([]pendingMCPObservedTool, 0)
	for _, tools := range m.pendingObserved {
		for _, pending := range tools {
			writes = append(writes, pending)
		}
	}
	m.mu.Unlock()
	sort.Slice(writes, func(i, j int) bool {
		if writes[i].groupID != writes[j].groupID {
			return writes[i].groupID < writes[j].groupID
		}
		return writes[i].tool < writes[j].tool
	})
	var firstErr error
	for _, pending := range writes {
		var attempted atomic.Bool
		err := m.store.UpsertMCPObservedToolIf(ctx, audit.MCPObservedTool{
			ObservationGroupID: pending.groupID,
			Connector:          pending.connector,
			ServerName:         pending.server,
			ToolName:           pending.tool,
			UserID:             pending.userID,
			UserIDKind:         pending.userIDKind,
			UserName:           pending.userName,
			FirstObservedAt:    pending.firstAt,
			LastObservedAt:     pending.lastAt,
		}, func() bool {
			current := m.observedWriteIsCurrent(pending)
			attempted.Store(current)
			return current
		})
		m.settleObservedWrite(pending, err, attempted.Load())
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func mcpToolServerKey(connector, server string) string {
	return strings.ToLower(strings.TrimSpace(connector)) + "\x00" + strings.TrimSpace(server)
}

func mcpObservedToolKey(connector, userID, server string) string {
	return strings.ToLower(strings.TrimSpace(connector)) + "\x00" +
		strings.TrimSpace(userID) + "\x00" + strings.TrimSpace(server)
}

func (m *mcpToolInventory) recordAdvertised(connector, server string, names []string, at time.Time, upstreamPartial ...bool) {
	m.recordAdvertisedContext(context.Background(), connector, server, names, at, upstreamPartial...)
}

func (m *mcpToolInventory) recordAdvertisedContext(ctx context.Context, connector, server string, names []string, at time.Time, upstreamPartial ...bool) {
	if m == nil || connector == "" || server == "" {
		return
	}
	key := mcpToolServerKey(connector, server)
	seen := make(map[string]struct{}, len(names))
	items := make([]mcpToolObservation, 0, min(len(names), 256))
	for _, raw := range names {
		name := inventorySafeItemName(raw, 256)
		if name == "" || name != raw {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		items = append(items, mcpToolObservation{name: name, at: at.UTC()})
		if len(items) == 256 {
			break
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })
	m.mu.Lock()
	if m.blockedAdvertised[key] {
		m.mu.Unlock()
		m.recordMetric(ctx, "list", "partial", "incomplete")
		return
	}
	parentID := m.parents[key]
	if m.advertised == nil {
		m.advertised = make(map[string][]mcpToolObservation)
	}
	if m.partial == nil {
		m.partial = make(map[string]bool)
	}
	if m.advertisedListedAt == nil {
		m.advertisedListedAt = make(map[string]time.Time)
	}
	if m.advertisedVersion == nil {
		m.advertisedVersion = make(map[string]uint64)
	}
	m.advertisedVersion[key]++
	// An authoritative empty tools/list clears the previous advertised set.
	m.advertised[key] = items
	m.advertisedListedAt[key] = at.UTC()
	m.partial[key] = len(names) > len(items) || len(upstreamPartial) > 0 && upstreamPartial[0]
	partial := m.partial[key]
	version := m.advertisedVersion[key]
	if m.pendingAdvertised == nil {
		m.pendingAdvertised = make(map[string]uint64)
	}
	// Track every listing until this exact version is durable. This covers both
	// the pre-parent path and a failed write for an already-known parent.
	m.pendingAdvertised[key] = version
	toolNames := make([]string, 0, len(items))
	for _, item := range items {
		toolNames = append(toolNames, item.name)
	}
	snapshot := audit.MCPAdvertisedToolSnapshot{
		ParentComponentID: parentID, Connector: connector, ServerName: server,
		ToolNames: toolNames, ListedAt: at.UTC(), Partial: partial,
	}
	m.mu.Unlock()
	if m.store != nil && parentID != "" {
		_ = m.persistAdvertisedSnapshot(ctx, key, version, snapshot)
	}
}

func (m *mcpToolInventory) advertisedWriteIsCurrent(key, parentID string, version uint64) bool {
	if m == nil || parentID == "" || version == 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.parents[key] == parentID && m.advertisedVersion[key] == version &&
		m.pendingAdvertised[key] == version
}

func (m *mcpToolInventory) persistAdvertisedSnapshot(ctx context.Context, key string, version uint64, snapshot audit.MCPAdvertisedToolSnapshot) error {
	var attempted atomic.Bool
	err := m.store.ReplaceMCPAdvertisedToolsIf(ctx, snapshot, func() bool {
		current := m.advertisedWriteIsCurrent(key, snapshot.ParentComponentID, version)
		attempted.Store(current)
		return current
	})
	if err != nil || !attempted.Load() {
		return err
	}
	m.mu.Lock()
	if m.pendingAdvertised[key] == version && m.advertisedVersion[key] == version &&
		m.parents[key] == snapshot.ParentComponentID {
		delete(m.pendingAdvertised, key)
	}
	m.mu.Unlock()
	return nil
}

// flushPendingAdvertised durably writes listings that completed before their
// configured parent was established. A version check prevents an older flush
// from clearing a newer listing that arrived while the store write ran.
func (m *mcpToolInventory) flushPendingAdvertised(ctx context.Context) error {
	if m == nil || m.store == nil {
		return nil
	}
	type pendingWrite struct {
		key      string
		version  uint64
		snapshot audit.MCPAdvertisedToolSnapshot
	}
	m.mu.Lock()
	writes := make([]pendingWrite, 0, len(m.pendingAdvertised))
	for key, version := range m.pendingAdvertised {
		parentID := m.parents[key]
		if parentID == "" {
			continue
		}
		connector, server, _ := strings.Cut(key, "\x00")
		items := m.advertised[key]
		names := make([]string, 0, len(items))
		for _, item := range items {
			names = append(names, item.name)
		}
		writes = append(writes, pendingWrite{key: key, version: version, snapshot: audit.MCPAdvertisedToolSnapshot{
			ParentComponentID: parentID, Connector: connector, ServerName: server,
			ToolNames: names, ListedAt: m.advertisedListedAt[key], Partial: m.partial[key],
		}})
	}
	m.mu.Unlock()
	for _, write := range writes {
		if err := m.persistAdvertisedSnapshot(ctx, write.key, write.version, write.snapshot); err != nil {
			return err
		}
	}
	return nil
}

func (m *mcpToolInventory) recordListingFailure(connector, server string) {
	m.recordListingFailureContext(context.Background(), connector, server)
}

func (m *mcpToolInventory) recordListingFailureContext(ctx context.Context, connector, server string) {
	if m == nil || connector == "" || server == "" {
		return
	}
	key := mcpToolServerKey(connector, server)
	m.mu.Lock()
	if m.blockedAdvertised[key] {
		m.mu.Unlock()
		m.recordMetric(ctx, "list", "partial", "incomplete")
		return
	}
	if m.partial == nil {
		m.partial = make(map[string]bool)
	}
	if m.advertisedVersion == nil {
		m.advertisedVersion = make(map[string]uint64)
	}
	if m.pendingAdvertised == nil {
		m.pendingAdvertised = make(map[string]uint64)
	}
	m.advertisedVersion[key]++
	version := m.advertisedVersion[key]
	m.pendingAdvertised[key] = version
	m.partial[key] = true
	parentID := m.parents[key]
	items := append([]mcpToolObservation(nil), m.advertised[key]...)
	names := make([]string, 0, len(items))
	listedAt := m.advertisedListedAt[key]
	if listedAt.IsZero() {
		listedAt = time.Now().UTC()
		if m.advertisedListedAt == nil {
			m.advertisedListedAt = make(map[string]time.Time)
		}
		m.advertisedListedAt[key] = listedAt
	}
	for _, item := range items {
		names = append(names, item.name)
	}
	snapshot := audit.MCPAdvertisedToolSnapshot{
		ParentComponentID: parentID, Connector: connector, ServerName: server,
		ToolNames: names, ListedAt: listedAt, Partial: true,
	}
	m.mu.Unlock()
	if m.store != nil && parentID != "" {
		_ = m.persistAdvertisedSnapshot(ctx, key, version, snapshot)
	}
}

func (m *mcpToolInventory) recordObserved(connector, server, rawName string, at time.Time, owners ...llmEventUser) (string, bool) {
	if m == nil || connector == "" || server == "" {
		return "", false
	}
	name := inventorySafeItemName(rawName, 256)
	if name == "" || name != rawName {
		return "", false
	}
	user := firstObservedOwner(owners)
	key := mcpObservedToolKey(connector, user.ID, server)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.admitObservedGroupLocked(key) {
		return key, false
	}
	m.rememberObservedOwnerLocked(key, user)
	return m.recordObservedLocked(key, name, at)
}

func (m *mcpToolInventory) recordObservedAndBeginWrite(connector, server, rawName string, at time.Time, owners ...llmEventUser) (pendingMCPObservedTool, bool, bool, bool) {
	if m == nil || connector == "" || server == "" {
		return pendingMCPObservedTool{}, false, false, false
	}
	name := inventorySafeItemName(rawName, 256)
	if name == "" || name != rawName {
		return pendingMCPObservedTool{}, false, false, false
	}
	user := firstObservedOwner(owners)
	key := mcpObservedToolKey(connector, user.ID, server)
	m.mu.Lock()
	defer m.mu.Unlock()
	pending, queued, collectionOverflow := m.beginObservedWriteLocked(key, connector, server, name, user, at)
	if !queued {
		return pending, true, false, collectionOverflow
	}
	m.rememberObservedOwnerLocked(key, user)
	_, recorded := m.recordObservedLocked(key, name, at)
	return pending, recorded, true, false
}

// maxObservedAvcAgentIDs bounds the AVC agent IDs kept per observation key.
const maxObservedAvcAgentIDs = 16

// noteObservedAvcAgentID records the install an observed call resolved to.
func (m *mcpToolInventory) noteObservedAvcAgentID(connector, server string, user llmEventUser, id string) {
	if m == nil || connector == "" || server == "" || !avcagentid.ValidID(id) {
		return
	}
	key := mcpObservedToolKey(connector, user.ID, server)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.observedAvcAgentIDs == nil {
		m.observedAvcAgentIDs = make(map[string]map[string]struct{})
	}
	ids := m.observedAvcAgentIDs[key]
	if ids == nil {
		ids = make(map[string]struct{})
		m.observedAvcAgentIDs[key] = ids
	}
	if len(ids) < maxObservedAvcAgentIDs {
		ids[id] = struct{}{}
	}
}

func firstObservedOwner(owners []llmEventUser) llmEventUser {
	if len(owners) == 0 {
		return llmEventUser{}
	}
	return owners[0]
}

func (m *mcpToolInventory) rememberObservedOwnerLocked(key string, user llmEventUser) {
	if m.observedOwners == nil {
		m.observedOwners = make(map[string]llmEventUser)
	}
	m.observedOwners[key] = user
}

func (m *mcpToolInventory) recordObservedLocked(key, name string, at time.Time) (string, bool) {
	if m.observed == nil {
		m.observed = make(map[string]map[string]time.Time)
	}
	if m.observed[key] == nil {
		m.observed[key] = make(map[string]time.Time)
	}
	if _, exists := m.observed[key][name]; !exists && len(m.observed[key]) >= 256 {
		if m.observedPartial == nil {
			m.observedPartial = make(map[string]bool)
		}
		m.observedPartial[key] = true
		return key, true
	}
	observedAt := at.UTC()
	if current := m.observed[key][name]; current.IsZero() || observedAt.After(current) {
		m.observed[key][name] = observedAt
	}
	return key, true
}

func (m *mcpToolInventory) restoreObserved(tools []audit.MCPObservedTool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.observedRestoreIncomplete = false
	for _, tool := range tools {
		if tool.CollectionOverflowed {
			m.observedCollectionPartial = true
		}
		name := inventorySafeItemName(tool.ToolName, 256)
		if name == "" || name != tool.ToolName || tool.ObservationGroupID == "" {
			continue
		}
		key := mcpObservedToolKey(tool.Connector, tool.UserID, tool.ServerName)
		if !m.admitObservedGroupLocked(key) {
			continue
		}
		m.rememberObservedOwnerLocked(key, llmEventUser{ID: tool.UserID, IDKind: tool.UserIDKind, Name: tool.UserName})
		m.restoreToolLocked(key, tool)
	}
}

func (m *mcpToolInventory) restoreAdvertised(snapshots []audit.MCPAdvertisedToolSnapshot) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.advertisedRestoreIncomplete = false
	m.restoredAdvertised = make(map[string]map[string]audit.MCPAdvertisedToolSnapshot)
	for _, snapshot := range snapshots {
		key := mcpToolServerKey(snapshot.Connector, snapshot.ServerName)
		if m.restoredAdvertised[key] == nil {
			m.restoredAdvertised[key] = make(map[string]audit.MCPAdvertisedToolSnapshot)
		}
		m.restoredAdvertised[key][snapshot.ParentComponentID] = snapshot
	}
}

func (m *mcpToolInventory) restoreToolLocked(key string, tool audit.MCPObservedTool) {
	if m.observed == nil {
		m.observed = make(map[string]map[string]time.Time)
	}
	if m.observed[key] == nil {
		m.observed[key] = make(map[string]time.Time)
	}
	if tool.Overflowed {
		if m.observedPartial == nil {
			m.observedPartial = make(map[string]bool)
		}
		m.observedPartial[key] = true
	}
	if _, exists := m.observed[key][tool.ToolName]; !exists && len(m.observed[key]) >= maxMCPToolObservations {
		if m.observedPartial == nil {
			m.observedPartial = make(map[string]bool)
		}
		m.observedPartial[key] = true
		return
	}
	restoredAt := tool.LastObservedAt.UTC()
	if current := m.observed[key][tool.ToolName]; current.IsZero() || restoredAt.After(current) {
		m.observed[key][tool.ToolName] = restoredAt
	}
}

// attachStore makes store the durable state of the tool inventory, in every
// product. The gateway reads it now when it sends the endpoint inventory (a
// Secure Client endpoint, or ai_discovery on; ManagedEnterpriseActive is not
// set yet here); otherwise the first inventory cycle reads it
// (retryRestoreFromStore), so an install with the inventory off reads nothing.
func (m *mcpToolInventory) attachStore(ctx context.Context, cfg *config.Config, store mcpObservedToolStore) error {
	if m == nil || store == nil || cfg == nil {
		return nil
	}
	m.store = store
	if managed.IsManagedEnterprise(cfg.DeploymentMode) && cfg.ManagedAIDOnly() || cfg.AIDiscovery.Enabled {
		return m.restoreFromStore(ctx)
	}
	m.mu.Lock()
	m.observedRestoreIncomplete, m.advertisedRestoreIncomplete = true, true
	m.mu.Unlock()
	return nil
}

func (m *mcpToolInventory) restoreFromStore(ctx context.Context) error {
	if m == nil || m.store == nil {
		return nil
	}
	tools, err := m.store.ListMCPObservedTools(ctx)
	if err != nil {
		m.mu.Lock()
		m.observedRestoreIncomplete = true
		// The advertised read is ordered after the observed read. If the first
		// read fails, neither durable projection is authoritative yet.
		m.advertisedRestoreIncomplete = true
		m.mu.Unlock()
		return err
	}
	m.restoreObserved(tools)
	advertised, err := m.store.ListMCPAdvertisedToolSnapshots(ctx)
	if err != nil {
		m.mu.Lock()
		m.advertisedRestoreIncomplete = true
		m.mu.Unlock()
		return err
	}
	m.restoreAdvertised(advertised)
	return nil
}

func (m *mcpToolInventory) retryRestoreFromStore(ctx context.Context) {
	if m == nil || m.store == nil {
		return
	}
	m.mu.Lock()
	retry := m.observedRestoreIncomplete || m.advertisedRestoreIncomplete
	m.mu.Unlock()
	if retry {
		_ = m.restoreFromStore(ctx)
	}
}

// observedIncomplete reports whether durable runtime observations are still
// being restored or written. Config discovery health is deliberately absent:
// observed calls form an independent inventory snapshot.
func (m *mcpToolInventory) observedIncomplete() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.observedRestoreIncomplete {
		return true
	}
	for key := range m.observed {
		if len(m.pendingObserved[key]) > 0 {
			return true
		}
	}
	return false
}

// advertisedComponents projects tools/list evidence beside the configured
// server that produced it. This relation is intrinsic to the listing and is
// deliberately separate from runtime observations.
func (m *mcpToolInventory) advertisedComponents(servers []endpointInventoryComponent, remote bool) ([]endpointInventoryComponent, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	counts := make(map[string]int, len(servers))
	for _, server := range servers {
		counts[mcpToolServerKey(server.agentConnector, server.itemName)]++
	}
	rows := make([]endpointInventoryComponent, 0)
	partial := m.advertisedRestoreIncomplete
	for _, server := range servers {
		if server.mcpIsRemote != remote {
			continue
		}
		if remote && server.mcpServerURL == "" {
			partial = true
			continue
		}
		key := mcpToolServerKey(server.agentConnector, server.itemName)
		group, sharedKey := m.sharedParents[key]
		if counts[key] != 1 && (!sharedKey || !group.has(server.id)) {
			partial = true
			continue
		}
		if parent := m.parents[key]; parent != server.id && (!sharedKey || parent != group.canonical || !group.has(server.id)) {
			if len(m.advertised[key]) > 0 || m.partial[key] {
				partial = true
			}
			continue
		}
		if m.store != nil && m.pendingAdvertised[key] != 0 {
			partial = true
		}
		// A parent that has never been scanned contributes no advertised rows,
		// and is partial while its first listing is due. A recorded listing
		// failure is partial, while an authoritative empty listing is
		// represented by an empty advertised slice.
		partial = partial || m.partial[key] || m.firstListingDueLocked(key)
		runtimeName := server.mcpRuntimeServerName
		if runtimeName == "" {
			runtimeName = server.itemName
		}
		add := func(name string, at time.Time) {
			if len(rows) >= maxMCPToolCollection {
				partial = true
				return
			}
			rows = append(rows, endpointInventoryComponent{
				id:            endpointInventoryComponentID("mcp-tool", server.id+"\x00advertised\x00"+name),
				componentType: "mcp_tool", signal: "advertised_mcp_tool", product: name,
				active: server.active, itemName: name, agentConnector: server.agentConnector,
				mcpRuntimeServerName: runtimeName,
				mcpToolParentID:      server.id, mcpToolSource: "advertised",
				mcpToolObservedAt: at.UTC().Format(time.RFC3339Nano),
				userID:            server.userID, userIDKind: server.userIDKind,
				userName: server.userName, userEmail: server.userEmail,
			})
		}
		for _, item := range m.advertised[key] {
			add(item.name, item.at)
		}
	}
	return rows, partial
}

// observedComponents projects authenticated runtime calls without consulting
// configured MCP servers. The cloud joins these rows to server inventory by
// device, agent, and runtime server name.
func (m *mcpToolInventory) observedComponents() ([]endpointInventoryComponent, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.observed))
	for key := range m.observed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	rows := make([]endpointInventoryComponent, 0)
	partial := m.observedRestoreIncomplete || m.observedCollectionPartial
	for _, key := range keys {
		parts := strings.SplitN(key, "\x00", 3)
		if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
			partial = true
			continue
		}
		connectorName, serverName := parts[0], parts[2]
		owner := m.observedOwners[key]
		partial = partial || m.observedPartial[key] || len(m.pendingObserved[key]) > 0
		names := make([]string, 0, len(m.observed[key]))
		for name := range m.observed[key] {
			names = append(names, name)
		}
		sort.Strings(names)
		var avcAgentIDList []string
		for id := range m.observedAvcAgentIDs[key] {
			avcAgentIDList = append(avcAgentIDList, id)
		}
		sort.Strings(avcAgentIDList)
		for _, name := range names {
			if len(rows) >= maxMCPToolCollection {
				partial = true
				break
			}
			rows = append(rows, endpointInventoryComponent{
				id:            endpointInventoryComponentID("mcp-tool", key+"\x00observed\x00"+name),
				componentType: "mcp_tool", signal: "observed_mcp_tool", product: name,
				active: true, itemName: name, agentConnector: connectorName,
				mcpRuntimeServerName: serverName, mcpToolSource: "observed",
				mcpToolObservedAt: m.observed[key][name].UTC().Format(time.RFC3339Nano),
				userID:            owner.ID, userIDKind: owner.IDKind, userName: owner.Name,
				avcAgentIDs: avcAgentIDList,
			})
		}
	}
	return rows, partial
}

// bindObservedMCPToolParents names, under the AI Defense 2.0 contracts, the
// configured server each observed tool row belongs to: among the servers of
// the row's connector and user, the only one whose runtime server name, or
// for Cursor whose runtime fingerprint, is the server name the call
// carried. A row that matches no server or several keeps no parent; AI
// Defense can still join it by runtime server name. Every other deployment
// keeps parentless observed rows.
func bindObservedMCPToolParents(rows, servers []endpointInventoryComponent) []endpointInventoryComponent {
	if !avcAgentActive() || len(rows) == 0 || len(servers) == 0 {
		return rows
	}
	type ownerKey struct{ connector, user string }
	byOwner := make(map[ownerKey][]endpointInventoryComponent)
	for _, server := range servers {
		if server.componentType != "mcp_server" || server.id == "" {
			continue
		}
		key := ownerKey{canonicalConnectorRulePackKey(server.agentConnector), server.userID}
		byOwner[key] = append(byOwner[key], server)
	}
	out := make([]endpointInventoryComponent, len(rows))
	copy(out, rows)
	for index, row := range out {
		if row.mcpToolSource != "observed" || row.mcpToolParentID != "" || row.mcpRuntimeServerName == "" {
			continue
		}
		found := ""
		for _, server := range byOwner[ownerKey{canonicalConnectorRulePackKey(row.agentConnector), row.userID}] {
			if server.mcpRuntimeServerName != row.mcpRuntimeServerName && server.mcpRuntimeFingerprint != row.mcpRuntimeServerName {
				continue
			}
			if found != "" && found != server.id {
				found = ""
				break
			}
			found = server.id
		}
		out[index].mcpToolParentID = found
	}
	return out
}
