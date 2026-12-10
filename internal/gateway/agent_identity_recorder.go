// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// agentIdentityFlushInterval is how often observed agent identities are
// written to inventory.db. The hook path only updates memory.
const agentIdentityFlushInterval = 30 * time.Second

// agentIdentityRecorderMaxPending bounds the identities buffered between
// flushes. One identity is one install of one connector for one user, so a
// busy host stays far below it; past it new identities wait for the next
// window.
const agentIdentityRecorderMaxPending = 4096

// agentIdentityRecorderMaxRootsPerAgent bounds the claimed roots of one
// agent_id buffered in a flush window. It is twice the stored bound, so the
// store, not arrival order, picks the newest inventory.MaxClaimedRootsPerAgent
// roots of a window and counts the ones it drops; only a root past it in the
// same window is left out (and counted in droppedRoots).
const agentIdentityRecorderMaxRootsPerAgent = 2 * inventory.MaxClaimedRootsPerAgent

const (
	rootPresenceDefault uint8 = 1 << iota
	rootPresenceClaimed
)

// agentIdentityRecorder buffers agent identities seen on the hook path and
// upserts them in one batch per flush.
type agentIdentityRecorder struct {
	flushMu sync.Mutex // serialize API, ticker and final writes
	mu      sync.Mutex
	pending map[inventory.AgentIdentityKey]*inventory.AgentIdentityRecord
	// pendingRoots indexes the buffered claimed-root rows per agent_id, so the
	// per-agent buffer bound is one map length on the hook path.
	pendingRoots map[string]map[string]*inventory.AgentIdentityRecord
	// droppedRoots counts, per agent_id, the claimed roots this window that
	// came past agentIdentityRecorderMaxRootsPerAgent buffered roots and were
	// not recorded; overflowRoots dedupes them (agent_id NUL claimed_root_key), so
	// a root that hooks again in the window counts once. The store counts the
	// roots it evicts itself.
	droppedRoots  map[string]int64
	overflowRoots map[string]struct{}
	// rootPresence remembers, across flushes, whether each agent_id hooked
	// with the default root (rootPresenceDefault) or a claimed root
	// (rootPresenceClaimed), so LLM-proxy traffic adds no default-root row
	// to an agent seen only under claimed roots after its rows are written.
	// The oldest agent_id is forgotten past agentIdentityRecorderMaxPending.
	rootPresence      map[string]uint8
	rootPresenceOrder []string
	// rootSessions are the (agent_id, claimed root key, session_id) triples a
	// buffered row counted, kept across flushes so a session that hooks again
	// in a later window is not counted twice (the store dedupes it per row,
	// but the API adds the buffered count to the stored one). The oldest is
	// forgotten past agentIdentityRecorderMaxPending, and then counts again.
	rootSessions     map[string]struct{}
	rootSessionOrder []string
	// writing is true while flush writes a taken batch. heldRootSessions are
	// the rootSessions a hook named meanwhile that were not counted again:
	// if the write evicts their root, they count on the row the hook made
	// for it (endWrite).
	writing          bool
	heldRootSessions map[string]time.Time
	// nowFn returns the current UTC time; nil uses time.Now().UTC(). Tests
	// override it for deterministic sighting order without sleeping (M-TST-3).
	nowFn func() time.Time
	// lastRecordedAt keeps sequential record() sightings strictly ordered on
	// coarse clocks (such as Windows) when nowFn is nil.
	lastRecordedAt time.Time
	// rootsWarmed is true once warmSessionRoots read the stored session
	// roots; it runs once per process.
	rootsWarmed bool
	// sessionRoots remembers the claimed config root observed for each
	// (agent_id, session_id) so a sub-agent or follow-up hook that omits
	// codex_home/transcript_path inherits its session's or parent session's root.
	sessionRoots     map[string]string
	sessionRootOrder []string
	// subSessions are the sessions known to be a sub-agent's, per agent
	// identity: a Codex 0.160 thread a spawn call started, or any session that
	// names a parent session. They are not chats of the agent, so they are
	// neither counted nor its last session. Past the bound the oldest are
	// dropped, and one of them that hooks again counts as a session.
	subSessions     map[string]struct{}
	subSessionOrder []string
	// exclusions are late child links awaiting the next inventory write.
	// They must survive a failed write and are removed only after commit.
	// Each one is a sub-session still in subSessions: one dropped past that
	// bound loses its exclusion too, so a write that keeps failing cannot
	// grow them past agentIdentityRecorderMaxPending (GAP-1128).
	exclusions map[string]inventory.AgentIdentitySession
	// subagents are the sub-agent instances (ais-) seen since the last
	// write, per (agent_id, claimed_root_key, instance_id). Past
	// agentIdentityRecorderMaxPending new ones wait for the next window.
	subagents map[string]inventory.AgentIdentitySubagent
	// upns is the newest UPN sighting applied per agent identity, by its
	// read number (agentIdentityFacts.UPNRead). It outlives flushes, so a
	// hook that read the UPN before another never writes its older UPN,
	// before or after the newer one is written. Past
	// agentIdentityRecorderMaxPending identities the oldest sighting is
	// dropped and upnFloor raised to its read: a sighting of an identity
	// not tracked that was read no later than upnFloor may be older than a
	// dropped one, so the row lists no UPN until a newer read.
	upns     map[string]agentIdentityUPN
	upnFloor uint64

	// persistErr is why the last write to inventory.db failed, "" after
	// one succeeded: the ledger then runs from memory, and its counts and
	// first-seen times reset at the next restart (GAP-0393).
	persistMu    sync.Mutex
	persistErr   string
	persistSince time.Time

	storeMu         sync.Mutex
	storeGeneration uint64
	storeSource     func() *inventory.InventoryStore
	dataDir         func() string
	retentionDays   func() int
	ownStore        *inventory.InventoryStore
	// ownSweep prunes the ledger in the store the recorder opened itself;
	// discovery's own sweep prunes the store discovery opened.
	ownSweep inventory.AgentLedgerSweeper
}

func newAgentIdentityRecorder() *agentIdentityRecorder {
	return &agentIdentityRecorder{
		pending: make(map[inventory.AgentIdentityKey]*inventory.AgentIdentityRecord),
	}
}

// nowLocked returns the UTC timestamp for a sighting under r.mu. When tests
// inject nowFn, its value is returned verbatim; otherwise ties on coarse
// clocks advance by 1ns so same-window sightings preserve call order.
func (r *agentIdentityRecorder) nowLocked() time.Time {
	if r.nowFn != nil {
		now := r.nowFn().UTC()
		r.lastRecordedAt = now
		return now
	}
	now := time.Now().UTC()
	if !now.After(r.lastRecordedAt) {
		now = r.lastRecordedAt.Add(time.Nanosecond)
	}
	r.lastRecordedAt = now
	return now
}

var sharedAgentIdentities = newAgentIdentityRecorder()

// observe records one hook of an agent identity under its (agt-, claimed root)
// row. newSession is true when the hook started a session the registry had not
// seen.
func (r *agentIdentityRecorder) observe(facts agentIdentityFacts, sessionID string, newSession bool) {
	r.record(facts, sessionID, newSession, true)
}

// record buffers one sighting. hook is false for LLM-proxy traffic, which
// does not say which root the agent runs, so it marks no root presence.
func (r *agentIdentityRecorder) record(facts agentIdentityFacts, sessionID string, newSession, hook bool) {
	if r == nil || facts.ID == "" {
		return
	}
	rootKey := agentidentity.NormalizeInstallFP(facts.InstallHint)
	key := inventory.AgentIdentityKey{AgentID: facts.ID, ClaimedRootKey: rootKey}
	sessionID = strings.TrimSpace(sessionID)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowLocked()
	if r.pending == nil {
		r.pending = make(map[inventory.AgentIdentityKey]*inventory.AgentIdentityRecord)
	}
	movedRoot := false
	if sessionID != "" && facts.InstallHint != "" {
		if prev := r.sessionRoots[subSessionKey(facts.ID, sessionID)]; prev != "" && prev != facts.InstallHint {
			movedRoot = agentidentity.NormalizeInstallFP(prev) != rootKey
		}
		r.rememberSessionRootLocked(facts.ID, sessionID, facts.InstallHint)
	}
	rec, ok := r.pending[key]
	if !ok {
		if rootKey != "" && len(r.pendingRoots[facts.ID]) >= agentIdentityRecorderMaxRootsPerAgent {
			// The agent picks its roots: one past the buffer bound is not
			// buffered, so it can neither push out another root's sessions
			// nor fill the pending map for other users.
			r.noteOverflowRootLocked(facts.ID, rootKey)
			return
		}
		if len(r.pending) >= agentIdentityRecorderMaxPending {
			return
		}
		rec = &inventory.AgentIdentityRecord{
			AgentID: facts.ID, ClaimedRootKey: rootKey, InstallHint: facts.InstallHint,
			UserID: facts.UserID, Connector: facts.Connector,
			InstallFP: facts.InstallFP, MachineHash: facts.MachineHash, FirstSeen: now,
		}
		r.pending[key] = rec
		if rootKey != "" {
			r.indexPendingRootLocked(facts.ID, rootKey, rec)
		}
	} else if facts.InstallHint != "" {
		rec.InstallHint = facts.InstallHint
	}
	if rec.LastSeen.IsZero() || now.After(rec.LastSeen) {
		rec.LastSeen = now
	}
	if hook {
		r.noteRootPresenceLocked(facts.ID, rootKey != "")
	}
	if facts.UserName != "" {
		rec.UserName = facts.UserName
	}
	if facts.UserDomain != "" {
		rec.UserDomain = facts.UserDomain
	}
	if facts.UserIncarnation != "" {
		rec.UserIncarnation = facts.UserIncarnation
	}
	r.applyUPNLocked(rec, facts)
	if _, sub := r.subSessions[subSessionKey(facts.ID, sessionID)]; sub {
		sessionID = ""
	}
	rootSession := ""
	if rootKey != "" && sessionID != "" {
		rootSession = facts.ID + "\x00" + rootKey + "\x00" + sessionID
	}
	_, countedOnRoot := r.rootSessions[rootSession]
	if newSession && sessionID != "" {
		// The last session is the newest one counted, not the one that
		// hooked last: the previous chat can hook once more after a new one
		// started, as Codex's does after /new (GAP-0395).
		rec.NoteSessionAt(sessionID, now)
		rec.LastSessionID = sessionID
		r.noteRootSessionLocked(rootSession)
	} else if rootSession != "" && !countedOnRoot && rec.NoteNamedSessionAt(sessionID, now) {
		// The registry mints a session once per agt-, not per root: a claimed
		// root first named by a later hook of a session counts the session
		// too, once per root. Its id is named, so the store counts it once.
		rec.LastSessionID = sessionID
		r.noteRootSessionLocked(rootSession)
	} else if countedOnRoot && r.writing {
		if _, held := r.heldRootSessions[rootSession]; held || len(r.heldRootSessions) < agentIdentityRecorderMaxPending {
			if r.heldRootSessions == nil {
				r.heldRootSessions = make(map[string]time.Time)
			}
			r.heldRootSessions[rootSession] = now
		}
	}
	if movedRoot && countedOnRoot {
		// The session came back to a root that counted it: the store moves
		// the root session's last_seen to this sighting's time, so a restart
		// restores this root even if another session later hooks the row.
		rec.NoteRootSessionSightingAt(sessionID, now)
	} else if sessionID != "" {
		rec.TouchSessionSeenAt(sessionID, now)
	}
	if rootKey != "" && sessionID != "" {
		// A session first counted under the default root before a hook named
		// its root is that root's, not the default root's.
		if def, ok := r.pending[inventory.AgentIdentityKey{AgentID: facts.ID}]; ok && def.HasSession(sessionID) {
			def.ForgetSession(sessionID)
		}
	}
}

func (r *agentIdentityRecorder) indexPendingRootLocked(agentID, rootKey string, rec *inventory.AgentIdentityRecord) {
	if r.pendingRoots == nil {
		r.pendingRoots = make(map[string]map[string]*inventory.AgentIdentityRecord)
	}
	roots := r.pendingRoots[agentID]
	if roots == nil {
		roots = make(map[string]*inventory.AgentIdentityRecord)
		r.pendingRoots[agentID] = roots
	}
	roots[rootKey] = rec
}

// noteOverflowRootLocked counts rootKey of agentID once per window as a
// claimed root left out past agentIdentityRecorderMaxRootsPerAgent.
func (r *agentIdentityRecorder) noteOverflowRootLocked(agentID, rootKey string) {
	key := agentID + "\x00" + rootKey
	if _, counted := r.overflowRoots[key]; counted {
		return
	}
	if len(r.overflowRoots) >= agentIdentityRecorderMaxPending {
		return
	}
	if r.overflowRoots == nil {
		r.overflowRoots = make(map[string]struct{})
	}
	r.overflowRoots[key] = struct{}{}
	r.noteDroppedRootLocked(agentID, 1)
}

// forgetOverflowRootLocked takes back the overflow count of rootKey when a
// failed write puts the root back in the buffer: a hook of it during the write
// came past the bound of the in-flight window, but the root is recorded now.
func (r *agentIdentityRecorder) forgetOverflowRootLocked(agentID, rootKey string) {
	key := agentID + "\x00" + rootKey
	if _, counted := r.overflowRoots[key]; !counted {
		return
	}
	delete(r.overflowRoots, key)
	if n := r.droppedRoots[agentID]; n > 1 {
		r.droppedRoots[agentID] = n - 1
	} else {
		delete(r.droppedRoots, agentID)
	}
}

func (r *agentIdentityRecorder) noteDroppedRootLocked(agentID string, delta int64) {
	if agentID == "" || delta <= 0 {
		return
	}
	if r.droppedRoots == nil {
		r.droppedRoots = make(map[string]int64)
	}
	if _, exists := r.droppedRoots[agentID]; !exists && len(r.droppedRoots) >= agentIdentityRecorderMaxPending {
		return
	}
	r.droppedRoots[agentID] += delta
}

func (r *agentIdentityRecorder) noteRootSessionLocked(key string) {
	if key == "" {
		return
	}
	if r.rootSessions == nil {
		r.rootSessions = make(map[string]struct{})
	}
	if _, known := r.rootSessions[key]; known {
		return
	}
	for len(r.rootSessionOrder) >= agentIdentityRecorderMaxPending {
		delete(r.rootSessions, r.rootSessionOrder[0])
		r.rootSessionOrder = r.rootSessionOrder[1:]
	}
	r.rootSessionOrder = append(r.rootSessionOrder, key)
	r.rootSessions[key] = struct{}{}
}

func (r *agentIdentityRecorder) noteRootPresenceLocked(agentID string, claimed bool) {
	bit := rootPresenceDefault
	if claimed {
		bit = rootPresenceClaimed
	}
	if r.rootPresence == nil {
		r.rootPresence = make(map[string]uint8)
	}
	seen, known := r.rootPresence[agentID]
	if !known {
		for len(r.rootPresenceOrder) >= agentIdentityRecorderMaxPending {
			delete(r.rootPresence, r.rootPresenceOrder[0])
			r.rootPresenceOrder = r.rootPresenceOrder[1:]
		}
		r.rootPresenceOrder = append(r.rootPresenceOrder, agentID)
	}
	r.rootPresence[agentID] = seen | bit
}

func (r *agentIdentityRecorder) rememberSessionRootLocked(agentID, sessionID, hint string) {
	if agentID == "" || sessionID == "" || hint == "" {
		return
	}
	key := subSessionKey(agentID, sessionID)
	if r.sessionRoots == nil {
		r.sessionRoots = make(map[string]string)
	}
	if _, known := r.sessionRoots[key]; !known {
		for len(r.sessionRootOrder) >= agentIdentityRecorderMaxPending {
			delete(r.sessionRoots, r.sessionRootOrder[0])
			r.sessionRootOrder = r.sessionRootOrder[1:]
		}
		r.sessionRootOrder = append(r.sessionRootOrder, key)
	}
	r.sessionRoots[key] = hint
}

// withSessionRoot gives facts that name no config root the claimed root that
// sessionID, or else parentSessionID, of the same agent reported. Sandbox and
// trusted-connector roots never take one.
func (r *agentIdentityRecorder) withSessionRoot(facts agentIdentityFacts, sessionID, parentSessionID string) agentIdentityFacts {
	if facts.ID == "" || facts.InstallHint != "" || !installRootTakesClaims(facts.InstallFP) {
		return facts
	}
	if hint := r.sessionClaimedRoot(facts.ID, sessionID, parentSessionID); hint != "" {
		facts.InstallHint = hint
	}
	return facts
}

// observeTraffic records LLM-proxy traffic, which names neither a session the
// ledger counts nor a config root. With no claimed root it refreshes the
// default-root row, but does not start one for an agent whose hooks named
// only claimed roots, in this window or an earlier one: the hooks of a user
// who runs only another CODEX_HOME record that root, and the proxy must not
// add a default root never run.
func (r *agentIdentityRecorder) observeTraffic(facts agentIdentityFacts) {
	if r == nil || facts.ID == "" {
		return
	}
	if facts.InstallHint == "" {
		r.mu.Lock()
		onlyClaimed := r.rootPresence[facts.ID] == rootPresenceClaimed
		r.mu.Unlock()
		if onlyClaimed {
			return
		}
	}
	r.record(facts, "", false, false)
}

// sessionClaimedRoot returns the claimed root remembered for sessionID, or
// falling back to parentSessionID, under agentID.
func (r *agentIdentityRecorder) sessionClaimedRoot(agentID, sessionID, parentSessionID string) string {
	if r == nil || agentID == "" {
		return ""
	}
	sessionID = strings.TrimSpace(sessionID)
	parentSessionID = strings.TrimSpace(parentSessionID)
	if sessionID == "" && parentSessionID == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if sessionID != "" {
		if hint := r.sessionRoots[subSessionKey(agentID, sessionID)]; hint != "" {
			return hint
		}
	}
	if parentSessionID != "" {
		if hint := r.sessionRoots[subSessionKey(agentID, parentSessionID)]; hint != "" {
			return hint
		}
	}
	return ""
}

// inheritSessionRoot copies the parent session's claimed root to childSessionID
// so child-session hooks that omit codex_home/transcript_path stay attached to
// their parent's claimed root.
func (r *agentIdentityRecorder) inheritSessionRoot(agentID, parentSessionID, childSessionID string) {
	parentSessionID = strings.TrimSpace(parentSessionID)
	childSessionID = strings.TrimSpace(childSessionID)
	if r == nil || agentID == "" || parentSessionID == "" || childSessionID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if hint := r.sessionRoots[subSessionKey(agentID, parentSessionID)]; hint != "" {
		if _, exists := r.sessionRoots[subSessionKey(agentID, childSessionID)]; !exists {
			r.rememberSessionRootLocked(agentID, childSessionID, hint)
		}
	}
}

// agentIdentityUPN is one UPN sighting of an agent identity.
type agentIdentityUPN struct {
	read        uint64
	upn         string
	unavailable bool
}

// applyUPNLocked sets rec's UPN to the newest sighting: facts's, unless a
// hook that read the UPN later was applied first. A sighting that may be
// older than a dropped one sets no UPN (upnFloor).
func (r *agentIdentityRecorder) applyUPNLocked(rec *inventory.AgentIdentityRecord, facts agentIdentityFacts) {
	sighting := agentIdentityUPN{read: facts.UPNRead, upn: facts.UserUPN, unavailable: facts.UPNUnavailable}
	newest, tracked := r.upns[facts.ID]
	switch {
	case tracked && newest.read > sighting.read:
		sighting = newest
	case !tracked && r.upnFloor > 0 && sighting.read <= r.upnFloor:
		sighting = agentIdentityUPN{unavailable: true}
	default:
		if r.upns == nil {
			r.upns = make(map[string]agentIdentityUPN)
		}
		if !tracked && len(r.upns) >= agentIdentityRecorderMaxPending {
			oldestID, oldest := "", uint64(0)
			for id, s := range r.upns {
				if oldestID == "" || s.read < oldest {
					oldestID, oldest = id, s.read
				}
			}
			delete(r.upns, oldestID)
			r.upnFloor = max(r.upnFloor, oldest)
		}
		r.upns[facts.ID] = sighting
	}
	rec.UPN, rec.UPNUnavailable = sighting.upn, sighting.unavailable
}

func subSessionKey(agentID, sessionID string) string { return agentID + "\x00" + sessionID }

func subagentRootPrefix(agentID, claimedRootKey string) string {
	return agentID + "\x00" + claimedRootKey + "\x00"
}

func subagentEntryKey(agentID, claimedRootKey, instanceID string) string {
	return subagentRootPrefix(agentID, claimedRootKey) + instanceID
}

// observeSubagent records the sub-agent instance (ais-) a hook of
// (agentID, claimedRootKey) in sessionID ran as.
func (r *agentIdentityRecorder) observeSubagent(agentID, claimedRootKey, sessionID, subagentInstance, sessionInstance string) {
	if r == nil || agentID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	instance := subagentInstance
	if _, child := r.subSessions[subSessionKey(agentID, strings.TrimSpace(sessionID))]; instance == "" && child {
		instance = sessionInstance
	}
	if instance == "" {
		return
	}
	seen := time.Now().UTC()
	r.noteSubagentLocked(inventory.AgentIdentitySubagent{
		AgentID: agentID, ClaimedRootKey: claimedRootKey, InstanceID: instance, FirstSeen: seen, LastSeen: seen,
	})
}

func (r *agentIdentityRecorder) noteSubagentLocked(sub inventory.AgentIdentitySubagent) {
	key := subagentEntryKey(sub.AgentID, sub.ClaimedRootKey, sub.InstanceID)
	if known, ok := r.subagents[key]; ok {
		if sub.FirstSeen.Before(known.FirstSeen) {
			known.FirstSeen = sub.FirstSeen
		}
		if sub.LastSeen.After(known.LastSeen) {
			known.LastSeen = sub.LastSeen
		}
		r.subagents[key] = known
		return
	}
	if len(r.subagents) >= agentIdentityRecorderMaxPending {
		return
	}
	if r.subagents == nil {
		r.subagents = make(map[string]inventory.AgentIdentitySubagent)
	}
	r.subagents[key] = sub
}

// markSubagentSession records that sessionID belongs to a sub-agent of
// agentID, which may have counted it already: the link to the parent can be
// learned after the session's first hook (GAP-0226).
func (r *agentIdentityRecorder) markSubagentSession(agentID, sessionID string) {
	sessionID = strings.TrimSpace(sessionID)
	if r == nil || agentID == "" || sessionID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := subSessionKey(agentID, sessionID)
	if _, known := r.subSessions[key]; !known {
		if r.subSessions == nil {
			r.subSessions = make(map[string]struct{})
		}
		for len(r.subSessionOrder) >= agentIdentityRecorderMaxPending {
			delete(r.subSessions, r.subSessionOrder[0])
			delete(r.exclusions, r.subSessionOrder[0])
			r.subSessionOrder = r.subSessionOrder[1:]
		}
		r.subSessions[key] = struct{}{}
		r.subSessionOrder = append(r.subSessionOrder, key)
		if r.exclusions == nil {
			r.exclusions = make(map[string]inventory.AgentIdentitySession)
		}
		r.exclusions[key] = inventory.AgentIdentitySession{AgentID: agentID, SessionID: sessionID}
	}
	if rec, ok := r.pending[inventory.AgentIdentityKey{AgentID: agentID}]; ok {
		rec.ForgetSession(sessionID)
	}
	for _, rec := range r.pendingRoots[agentID] {
		rec.ForgetSession(sessionID)
	}
}

// take removes and returns the buffered sightings, child exclusions,
// sub-agent sightings, dropped-root counts and the overflow roots they count.
func (r *agentIdentityRecorder) take() ([]inventory.AgentIdentityRecord, []inventory.AgentIdentitySession, []inventory.AgentIdentitySubagent, map[string]int64, map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	batch := make([]inventory.AgentIdentityRecord, 0, len(r.pending))
	for _, rec := range r.pending {
		batch = append(batch, *rec)
	}
	excluded := make([]inventory.AgentIdentitySession, 0, len(r.exclusions))
	for _, child := range r.exclusions {
		excluded = append(excluded, child)
	}
	subagents := make([]inventory.AgentIdentitySubagent, 0, len(r.subagents))
	for _, sub := range r.subagents {
		subagents = append(subagents, sub)
	}
	dropped, overflow := r.droppedRoots, r.overflowRoots
	r.pending = make(map[inventory.AgentIdentityKey]*inventory.AgentIdentityRecord)
	r.pendingRoots = nil
	r.exclusions = nil
	r.subagents = nil
	r.droppedRoots = nil
	r.overflowRoots = nil
	r.writing = true
	return batch, excluded, subagents, dropped, overflow
}

// endWrite ends the write of a taken batch. evicted are the claimed roots
// the store evicted in it, with the sessions it counted on them: a session
// rootSessions remembers on one of them counts again when it brings the
// root back, and one that hooked during the write counts on the row that
// hook made for the root.
func (r *agentIdentityRecorder) endWrite(evicted []inventory.AgentIdentityKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	held := r.heldRootSessions
	r.writing, r.heldRootSessions = false, nil
	if len(evicted) == 0 || len(r.rootSessions) == 0 {
		return
	}
	kept := r.rootSessionOrder[:0]
	var recount []string
	for _, key := range r.rootSessionOrder {
		row, sessionID, gone := evictedRootSession(evicted, key)
		if !gone {
			kept = append(kept, key)
			continue
		}
		delete(r.rootSessions, key)
		heldAt, hooked := held[key]
		if !hooked {
			continue
		}
		if _, child := r.subSessions[subSessionKey(row.AgentID, sessionID)]; child {
			continue
		}
		if rec := r.pending[row]; rec != nil && rec.NoteNamedSessionAt(sessionID, heldAt) {
			if rec.LastSessionID == "" {
				rec.LastSessionID = sessionID
			}
			recount = append(recount, key)
		}
	}
	clear(r.rootSessionOrder[len(kept):])
	r.rootSessionOrder = kept
	for _, key := range recount {
		r.noteRootSessionLocked(key)
	}
}

// evictedRootSession reports whether the rootSessions key (agent_id NUL
// claimed root key NUL session_id) is a session of one of the evicted rows,
// and which row and session.
func evictedRootSession(evicted []inventory.AgentIdentityKey, key string) (inventory.AgentIdentityKey, string, bool) {
	for _, row := range evicted {
		prefix := row.AgentID + "\x00" + row.ClaimedRootKey + "\x00"
		if sessionID, ok := strings.CutPrefix(key, prefix); ok {
			return row, sessionID, true
		}
	}
	return inventory.AgentIdentityKey{}, "", false
}

// restore puts back a failed write, merging it with hooks and child links
// buffered while the write was in flight.
func (r *agentIdentityRecorder) restore(
	batch []inventory.AgentIdentityRecord,
	excluded []inventory.AgentIdentitySession,
	subagents []inventory.AgentIdentitySubagent,
	dropped map[string]int64,
	overflow map[string]struct{},
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		r.pending = make(map[inventory.AgentIdentityKey]*inventory.AgentIdentityRecord)
	}
	// An overflow root the failed window counted is counted once: not again
	// if it overflowed again during the write, and not at all if it was
	// buffered since (the store then keeps or evicts it and counts that).
	dropped = maps.Clone(dropped)
	if dropped == nil {
		dropped = make(map[string]int64)
	}
	for key := range overflow {
		agentID, rootKey, _ := strings.Cut(key, "\x00")
		_, recounted := r.overflowRoots[key]
		_, buffered := r.pendingRoots[agentID][rootKey]
		if recounted || buffered {
			dropped[agentID] = max(dropped[agentID]-1, 0)
			continue
		}
		if len(r.overflowRoots) < agentIdentityRecorderMaxPending {
			if r.overflowRoots == nil {
				r.overflowRoots = make(map[string]struct{})
			}
			r.overflowRoots[key] = struct{}{}
		}
	}
	for agentID, count := range dropped {
		r.noteDroppedRootLocked(agentID, count)
	}
	for _, sub := range subagents {
		r.noteSubagentLocked(sub)
	}
	if r.exclusions == nil {
		r.exclusions = make(map[string]inventory.AgentIdentitySession)
	}
	for _, child := range excluded {
		key := subSessionKey(child.AgentID, child.SessionID)
		if _, sub := r.subSessions[key]; sub {
			r.exclusions[key] = child
		}
	}
	for i := range batch {
		old := batch[i]
		for _, sessionID := range append([]string(nil), old.SessionIDs...) {
			if _, child := r.subSessions[subSessionKey(old.AgentID, sessionID)]; child {
				old.ForgetSession(sessionID)
			}
		}
		for _, sessionID := range append([]string(nil), old.RootSessionSightings...) {
			if _, child := r.subSessions[subSessionKey(old.AgentID, sessionID)]; child {
				old.ForgetSession(sessionID)
			}
		}
		rowKey := old.RowKey()
		old.ClaimedRootKey = rowKey.ClaimedRootKey
		cur, ok := r.pending[rowKey]
		if !ok {
			// A failed write comes back whole, even past the per-agent bound:
			// the store keeps the newest roots and counts the ones it drops.
			if len(r.pending) >= agentIdentityRecorderMaxPending {
				continue
			}
			copied := old
			copied.SessionIDs = slices.Clone(old.SessionIDs)
			copied.RootSessionSightings = slices.Clone(old.RootSessionSightings)
			copied.SessionFirstSeenAt = maps.Clone(old.SessionFirstSeenAt)
			copied.SessionSeenAt = maps.Clone(old.SessionSeenAt)
			r.pending[rowKey] = &copied
			if rowKey.ClaimedRootKey != "" {
				r.indexPendingRootLocked(old.AgentID, rowKey.ClaimedRootKey, &copied)
				r.forgetOverflowRootLocked(old.AgentID, rowKey.ClaimedRootKey)
			}
			continue
		}
		if old.FirstSeen.Before(cur.FirstSeen) {
			cur.FirstSeen = old.FirstSeen
		}
		if old.LastSeen.After(cur.LastSeen) {
			cur.LastSeen = old.LastSeen
		}
		for _, sessionID := range old.SessionIDs {
			cur.NoteSessionTimes(sessionID, old.SessionFirstSeenTime(sessionID), old.SessionSeenTime(sessionID))
		}
		for _, sessionID := range old.RootSessionSightings {
			cur.NoteRootSessionSightingAt(sessionID, old.SessionSeenTime(sessionID))
		}
		cur.SessionsSeen += max(old.SessionsSeen-int64(len(old.SessionIDs)), 0)
		if cur.UserName == "" {
			cur.UserName = old.UserName
		}
		if cur.InstallHint == "" {
			cur.InstallHint = old.InstallHint
		}
		if cur.LastSessionID == "" {
			cur.LastSessionID = old.LastSessionID
		}
	}
}

// snapshot copies buffered rows, dropped-root counts and distinct sub-agent
// sightings for the API.
func (r *agentIdentityRecorder) snapshot() (
	map[inventory.AgentIdentityKey]inventory.AgentIdentityRecord,
	map[string]int64,
	[]inventory.AgentIdentitySubagent,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pending := make(map[inventory.AgentIdentityKey]inventory.AgentIdentityRecord, len(r.pending))
	for key, rec := range r.pending {
		copied := *rec
		copied.ClaimedRootKey = key.ClaimedRootKey
		copied.SessionIDs = slices.Clone(rec.SessionIDs)
		copied.RootSessionSightings = slices.Clone(rec.RootSessionSightings)
		copied.SessionFirstSeenAt = maps.Clone(rec.SessionFirstSeenAt)
		copied.SessionSeenAt = maps.Clone(rec.SessionSeenAt)
		pending[key] = copied
	}
	newest := map[inventory.AgentIdentityKey]time.Time{}
	subagents := make([]inventory.AgentIdentitySubagent, 0, len(r.subagents))
	for _, sub := range r.subagents {
		subagents = append(subagents, sub)
		rowKey := sub.RowKey()
		rec, ok := pending[rowKey]
		if !ok {
			continue
		}
		rec.SubagentsSeen++
		if sub.FirstSeen.After(newest[rowKey]) {
			newest[rowKey] = sub.FirstSeen
			rec.LastSubagentID = sub.InstanceID
		}
		pending[rowKey] = rec
	}
	dropped := make(map[string]int64, len(r.droppedRoots))
	for id, count := range r.droppedRoots {
		dropped[id] = count
	}
	return pending, dropped, subagents
}

// flush writes the buffered batch to store.
func (r *agentIdentityRecorder) flush(ctx context.Context, store *inventory.InventoryStore) error {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	if store == nil {
		return nil
	}
	batch, excluded, subagents, dropped, overflow := r.take()
	if len(batch) == 0 && len(excluded) == 0 && len(subagents) == 0 && len(dropped) == 0 {
		r.endWrite(nil)
		return nil
	}
	evicted, err := store.UpsertAgentIdentityBatch(ctx, batch, excluded, subagents, dropped)
	if err != nil {
		r.restore(batch, excluded, subagents, dropped, overflow)
		r.endWrite(nil)
		r.notePersist(err)
		return err
	}
	r.endWrite(evicted)
	r.notePersist(nil)
	return nil
}

// flushFinal opens its own handle so AI Discovery may close its inventory
// store first during shutdown without losing the recorder's last batch.
func (r *agentIdentityRecorder) flushFinal(ctx context.Context) error {
	if r.pendingCount() == 0 {
		return nil
	}
	r.storeMu.Lock()
	dataDir := r.dataDir
	r.storeMu.Unlock()
	if dataDir != nil {
		if dir := strings.TrimSpace(dataDir()); dir != "" {
			store, err := inventory.NewInventoryStoreForProfile(filepath.Join(dir, "inventory.db"), ManagedEnterpriseActive())
			if err != nil {
				r.notePersist(err)
				return err
			}
			defer store.Close()
			return r.flush(ctx, store)
		}
	}
	return r.flush(ctx, r.store())
}

// notePersist records whether the last write of the ledger succeeded.
func (r *agentIdentityRecorder) notePersist(err error) {
	r.persistMu.Lock()
	defer r.persistMu.Unlock()
	switch {
	case err == nil:
		r.persistErr, r.persistSince = "", time.Time{}
	case r.persistErr == "":
		r.persistErr, r.persistSince = err.Error(), time.Now().UTC()
	default:
		r.persistErr = err.Error()
	}
}

// persistFailure is why agent identities are not being saved, and since
// when, or "" while they are.
func (r *agentIdentityRecorder) persistFailure() (string, time.Time) {
	if r == nil {
		return "", time.Time{}
	}
	r.persistMu.Lock()
	defer r.persistMu.Unlock()
	return r.persistErr, r.persistSince
}

// agentIdentityLedgerHealth is the /health entry of a ledger that is not
// being saved, or nil while it is. Secure Client records no identities.
func agentIdentityLedgerHealth() map[string]any {
	reason, since := sharedAgentIdentities.persistFailure()
	if reason == "" || ManagedEnterpriseActive() {
		return nil
	}
	return map[string]any{"persisted": false, "error": reason, "since": since.Format(time.RFC3339)}
}

// setStoreSource wires where flushes go: source returns AI discovery's
// inventory store when it runs, and dataDir locates inventory.db for the
// store the recorder opens itself when discovery is off. retentionDays is
// the window that store's ledger keeps. The returned token unwires it again.
func (r *agentIdentityRecorder) setStoreSource(source func() *inventory.InventoryStore, dataDir func() string,
	retentionDays func() int) uint64 {
	r.storeMu.Lock()
	defer r.storeMu.Unlock()
	r.storeGeneration++
	r.storeSource, r.dataDir, r.retentionDays = source, dataDir, retentionDays
	return r.storeGeneration
}

// clearStoreSource unwires the source set under token, unless a newer one
// replaced it, and closes the store the recorder opened itself.
func (r *agentIdentityRecorder) clearStoreSource(token uint64) {
	r.storeMu.Lock()
	defer r.storeMu.Unlock()
	if r.storeGeneration != token {
		return
	}
	r.storeSource, r.dataDir, r.retentionDays = nil, nil, nil
	if r.ownStore != nil {
		_ = r.ownStore.Close()
		r.ownStore = nil
	}
}

// store returns the inventory store agent identities are written to and
// read from, or nil when none can be opened.
func (r *agentIdentityRecorder) store() *inventory.InventoryStore {
	r.storeMu.Lock()
	defer r.storeMu.Unlock()
	if r.storeSource != nil {
		if store := r.storeSource(); store != nil {
			return store
		}
	}
	if r.ownStore != nil {
		return r.ownStore
	}
	dir := ""
	if r.dataDir != nil {
		dir = strings.TrimSpace(r.dataDir())
	}
	if dir == "" {
		return nil
	}
	store, err := inventory.NewInventoryStoreForProfile(filepath.Join(dir, "inventory.db"), ManagedEnterpriseActive())
	if err != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] agent identities not persisted: %v\n", err)
		if r.pendingCount() > 0 {
			r.notePersist(err)
		}
		return nil
	}
	r.ownStore = store
	return store
}

// runFlusher upserts buffered agent identities every interval
// and once more on shutdown. Under the Secure Client integration nothing is
// buffered, so it never writes.
func (r *agentIdentityRecorder) runFlusher(ctx context.Context, interval time.Duration, token uint64) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer r.clearStoreSource(token)
	warmed := ManagedEnterpriseActive() || r.warmSessionRoots(ctx)
	flush := func(ctx context.Context) {
		if ManagedEnterpriseActive() || r.pendingCount() == 0 {
			return
		}
		if err := r.flush(ctx, r.store()); err != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] agent identity flush failed: %v\n", err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if !ManagedEnterpriseActive() {
				if err := r.flushFinal(final); err != nil {
					fmt.Fprintf(os.Stderr, "[sidecar] agent identity final flush failed: %v\n", err)
				}
			}
			cancel()
			return
		case <-ticker.C:
			if !warmed {
				warmed = ManagedEnterpriseActive() || r.warmSessionRoots(ctx)
			}
			flush(ctx)
			if !ManagedEnterpriseActive() {
				r.sweepOwnStore(ctx)
			}
		}
	}
}

// warmSessionRoots loads, once per process, the claimed roots of the sessions
// inventory.db counted most recently (as many as sessionRoots has room for),
// and marks their agents' root presence: after a gateway restart a resumed
// session's hooks that name no config root then stay on its claimed root, and
// LLM-proxy traffic adds no default root to an agent that ran only claimed
// roots, with no store read on the hook path. A root a hook named since the
// start is newer and kept. It reports false while no store can be read yet,
// so the flusher tries again; an inventory.db that does not exist is not
// created for it.
func (r *agentIdentityRecorder) warmSessionRoots(ctx context.Context) bool {
	r.mu.Lock()
	warmed := r.rootsWarmed
	r.mu.Unlock()
	if warmed {
		return true
	}
	r.storeMu.Lock()
	source, dataDir := r.storeSource, r.dataDir
	r.storeMu.Unlock()
	var store *inventory.InventoryStore
	if source != nil {
		store = source()
	}
	if store == nil {
		dir := ""
		if dataDir != nil {
			dir = strings.TrimSpace(dataDir())
		}
		if dir == "" {
			return false
		}
		if _, err := os.Stat(filepath.Join(dir, "inventory.db")); errors.Is(err, os.ErrNotExist) {
			return true
		}
		if store = r.store(); store == nil {
			return false
		}
	}
	sessions, err := store.RecentAgentIdentityRootSessions(ctx, agentIdentityRecorderMaxPending)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] agent identity session roots not restored: %v\n", err)
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rootsWarmed {
		return true
	}
	r.rootsWarmed = true
	if r.sessionRoots == nil {
		r.sessionRoots = make(map[string]string)
	}
	// The newest stored root of a session wins, and the oldest sessions go
	// first in the order, so they are forgotten first.
	room := max(agentIdentityRecorderMaxPending-len(r.sessionRoots), 0)
	order := make([]string, 0, min(len(sessions), room))
	for _, rs := range sessions {
		if rs.InstallHint == "" || rs.SessionID == "" {
			continue
		}
		// Presence is the agent's, whatever a live hook named since.
		r.noteRootPresenceLocked(rs.AgentID, true)
		if rs.DefaultRoot {
			r.noteRootPresenceLocked(rs.AgentID, false)
		}
		key := subSessionKey(rs.AgentID, rs.SessionID)
		if _, known := r.sessionRoots[key]; known || len(order) >= room {
			continue
		}
		r.sessionRoots[key] = rs.InstallHint
		order = append(order, key)
		// A hook that named no root before this read counted the session on
		// the default row; it is the stored claimed root's, which counted it.
		if def := r.pending[inventory.AgentIdentityKey{AgentID: rs.AgentID}]; def != nil && def.HasSession(rs.SessionID) {
			def.ForgetSession(rs.SessionID)
		}
	}
	slices.Reverse(order)
	r.sessionRootOrder = append(order, r.sessionRootOrder...)
	return true
}

// sweepOwnStore prunes agent identities and sessions past the retention
// window from the inventory.db the recorder opens while AI discovery is
// off, which no discovery sweep reaches (GAP-0289). A store discovery owns
// is left to discovery's sweep, and an inventory.db that does not exist is
// not created for it.
func (r *agentIdentityRecorder) sweepOwnStore(ctx context.Context) {
	r.storeMu.Lock()
	source, dataDir, days, own := r.storeSource, r.dataDir, r.retentionDays, r.ownStore
	r.storeMu.Unlock()
	if days == nil || (source != nil && source() != nil) {
		return
	}
	if own == nil {
		dir := ""
		if dataDir != nil {
			dir = strings.TrimSpace(dataDir())
		}
		if dir == "" {
			return
		}
		if _, err := os.Stat(filepath.Join(dir, "inventory.db")); err != nil {
			return
		}
		if own = r.store(); own == nil {
			return
		}
	}
	r.ownSweep.SweepIfDue(ctx, own, days())
}

func (r *agentIdentityRecorder) pendingCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending) + len(r.exclusions) + len(r.subagents) + len(r.droppedRoots)
}

// agentIdentityRow is one row of GET /api/v1/agents/identities.
type agentIdentityRow struct {
	inventory.AgentIdentityRecord
	// Retired marks the identity of an account that no longer holds its
	// uid or SID: the account was renamed, or removed and the uid handed to
	// another account, which has agent identities of its own (GAP-0947),
	// or removed and its uid or SID left to no account on a managed host
	// (GAP-1222). The row keeps the name it was recorded with.
	Retired bool `json:"retired,omitempty"`
}

// agentIdentitiesPageLimit is the default and largest page of GET
// /api/v1/agents/identities.
const agentIdentitiesPageLimit = 1000

// handleAgentIdentities serves GET
// /api/v1/agents/identities?user=&connector=&limit=&cursor=: the stored agent
// identities, most recently seen first, a page at a time. It writes the ones
// buffered since the last flush first, so a new agent shows at once and the
// store, which knows which sessions it has counted, counts each once; rows
// that could not be written are merged in. total counts every matching row;
// next_cursor is the cursor of the next page, empty on the last one.
func (a *APIServer) handleAgentIdentities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if ManagedEnterpriseActive() {
		a.writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "identities": []agentIdentityRow{}})
		return
	}
	q := r.URL.Query()
	limit := agentIdentitiesPageLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive integer"})
			return
		}
		limit = min(n, agentIdentitiesPageLimit)
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("cursor")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid cursor"})
			return
		}
		// Past every row anyway; the bound keeps offset+limit from overflowing.
		offset = min(n, 1<<30)
	}
	user := strings.TrimSpace(q.Get("user"))
	proof := q.Get("holder_proof")
	ids := adminViewAccountIDs(user)
	domains := adminViewAccountDomains(ids)
	incarnation, holderChanged := adminViewAccountProvenance(ids, proof)
	if len(ids) == 0 {
		holders := adminViewBareAccountIDs(user)
		if len(holders) == 0 {
			holders = adminViewProvenAccountIDs(user, proof)
		}
		if len(holders) > 0 {
			ids = holders
			incarnation, holderChanged = adminViewBareHolderProvenance(holders, proof)
		}
	}
	filter := inventory.AgentIdentityFilter{
		User:            user,
		UserIDs:         ids,
		UserDomains:     domains,
		UserIncarnation: incarnation,
		HolderChanged:   holderChanged,
		RemovedAccount:  adminViewRemovedAccount(user),
		Connector:       strings.ToLower(strings.TrimSpace(q.Get("connector"))),
	}
	// Write the buffered rows first, so one count of sessions serves the
	// listing. A failed write leaves them buffered and merged below.
	if store := sharedAgentIdentities.store(); store != nil {
		if err := sharedAgentIdentities.flush(r.Context(), store); err != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] agent identity flush failed: %v\n", err)
		}
	}
	// Keep a successful ticker flush from moving the buffered sightings into
	// the store between this snapshot and the reconciliation below.
	sharedAgentIdentities.flushMu.Lock()
	pending, droppedRoots, bufferedSubagents := sharedAgentIdentities.snapshot()
	var stored []inventory.AgentIdentityRecord
	start, total, persisted := 0, 0, false
	if store := sharedAgentIdentities.store(); store != nil {
		var err error
		var overlays map[inventory.AgentIdentityKey]inventory.AgentIdentitySubagentOverlay
		if overlays, err = store.ReconcileAgentIdentitySubagents(r.Context(), bufferedSubagents); err != nil {
			sharedAgentIdentities.flushMu.Unlock()
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "agent identities unavailable"})
			return
		}
		for key, overlay := range overlays {
			if rec, ok := pending[key]; ok {
				rec.SubagentsSeen = overlay.NewCount
				rec.LastSubagentID = overlay.LastSubagentID
				pending[key] = rec
			}
		}
		if stored, start, total, err = storedAgentIdentityWindow(r.Context(), store, filter, offset, limit, pending); err != nil {
			sharedAgentIdentities.flushMu.Unlock()
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "agent identities unavailable"})
			return
		}
		persisted = true
	} else {
		for _, rec := range pending {
			if agentIdentityMatches(rec, filter) {
				total++
			}
		}
	}
	// rows begins at merged row start.
	rows, evicted := mergeAgentIdentityRows(stored, pending, droppedRoots, filter)
	// A claimed root merged past inventory.MaxClaimedRootsPerAgent was counted
	// in total but is not listed; the next flush evicts it from the store too.
	total = max(total-evicted, 0)
	sharedAgentIdentities.flushMu.Unlock()
	from := offset - start
	page := rows[min(from, len(rows)):min(from+limit, len(rows))]
	next := ""
	if offset+limit < total {
		next = strconv.Itoa(offset + limit)
	}
	nameAgentIdentityRows(page)
	body := map[string]any{
		"enabled": true, "persisted": persisted, "identities": page, "total": total, "next_cursor": next,
	}
	if reason, _ := sharedAgentIdentities.persistFailure(); reason != "" {
		body["persisted"], body["persist_error"] = false, reason
	}
	a.writeJSON(w, http.StatusOK, body)
}

// storedAgentIdentityWindow reads the stored rows that merged rows offset
// to offset+limit come from, the merged row the first of them is, and how
// many rows match after the merge. With nothing buffered the store pages.
// A buffered sighting only moves an identity up, so otherwise those are the
// first offset+limit stored rows plus the stored rows of the buffered
// identities further down.
func storedAgentIdentityWindow(
	ctx context.Context,
	store *inventory.InventoryStore,
	filter inventory.AgentIdentityFilter,
	offset, limit int,
	pending map[inventory.AgentIdentityKey]inventory.AgentIdentityRecord,
) ([]inventory.AgentIdentityRecord, int, int, error) {
	buffered := false
	for _, rec := range pending {
		buffered = buffered || agentIdentityMatches(rec, filter)
	}
	window := filter
	if !buffered {
		window.Offset, window.Limit = offset, limit
		stored, total, err := store.ListAgentIdentities(ctx, window)
		return stored, offset, total, err
	}
	window.Limit = offset + limit
	stored, total, err := store.ListAgentIdentities(ctx, window)
	if err != nil {
		return nil, 0, 0, err
	}
	inWindow := make(map[inventory.AgentIdentityKey]bool, len(stored))
	for _, rec := range stored {
		inWindow[rec.RowKey()] = true
	}
	var below []string
	seenBelow := make(map[string]bool)
	var pendingOutside []inventory.AgentIdentityKey
	for key, rec := range pending {
		if !inWindow[key] && agentIdentityMatches(rec, filter) {
			pendingOutside = append(pendingOutside, key)
			if !seenBelow[key.AgentID] {
				seenBelow[key.AgentID] = true
				below = append(below, key.AgentID)
			}
		}
	}
	if len(below) == 0 {
		return stored, 0, total, nil
	}
	further, _, err := store.ListAgentIdentities(ctx, inventory.AgentIdentityFilter{AgentIDs: below})
	if err != nil {
		return nil, 0, 0, err
	}
	furtherMatched := make(map[inventory.AgentIdentityKey]bool, len(further))
	for _, rec := range further {
		if agentIdentityMatches(rec, filter) {
			furtherMatched[rec.RowKey()] = true
		}
	}
	// A buffered (agent_id, claimed_root_key) adds to total unless its stored
	// row already matched.
	for _, key := range pendingOutside {
		if !furtherMatched[key] {
			total++
		}
	}
	// Another root of a buffered agent can be a row the filter rejects (an
	// earlier account's, GAP-0947): only matching rows are merged.
	for _, rec := range further {
		if furtherMatched[rec.RowKey()] {
			stored = append(stored, rec)
		}
	}
	return stored, 0, total, nil
}

// mergeAgentIdentityRows overlays the rows still buffered on the stored ones
// (all of them when there is no store, the unwritten ones after a failed
// flush), most recently seen first, keeping the newest
// inventory.MaxClaimedRootsPerAgent claimed roots per agent_id as the next
// flush will. It also returns how many merged rows it left out for that bound.
func mergeAgentIdentityRows(
	stored []inventory.AgentIdentityRecord,
	pending map[inventory.AgentIdentityKey]inventory.AgentIdentityRecord,
	droppedRoots map[string]int64,
	filter inventory.AgentIdentityFilter,
) ([]agentIdentityRow, int) {
	byKey := make(map[inventory.AgentIdentityKey]*inventory.AgentIdentityRecord, len(stored)+len(pending))
	order := make([]inventory.AgentIdentityKey, 0, len(stored)+len(pending))
	for i := range stored {
		rec := stored[i]
		key := rec.RowKey()
		rec.ClaimedRootKey = key.ClaimedRootKey
		if _, dup := byKey[key]; dup {
			continue
		}
		byKey[key] = &rec
		order = append(order, key)
	}
	for key, buffered := range pending {
		if !agentIdentityMatches(buffered, filter) {
			continue
		}
		rec, ok := byKey[key]
		if !ok {
			copied := buffered
			copied.ClaimedRootKey = key.ClaimedRootKey
			byKey[key] = &copied
			order = append(order, key)
			continue
		}
		rec.SessionsSeen += buffered.SessionsSeen
		if buffered.LastSeen.After(rec.LastSeen) {
			rec.LastSeen = buffered.LastSeen
			if buffered.LastSessionID != "" {
				rec.LastSessionID = buffered.LastSessionID
			}
		}
		if buffered.FirstSeen.Before(rec.FirstSeen) {
			rec.FirstSeen = buffered.FirstSeen
		}
		if buffered.UserName != "" {
			rec.UserName = buffered.UserName
		}
		if buffered.InstallHint != "" {
			rec.InstallHint = buffered.InstallHint
		}
		if buffered.UserDomain != "" {
			rec.UserDomain = buffered.UserDomain
		}
		if buffered.UserIncarnation != "" {
			rec.UserIncarnation = buffered.UserIncarnation
		}
		rec.UPN = buffered.UPN
		rec.UPNUnavailable = buffered.UPNUnavailable
		rec.SubagentsSeen += buffered.SubagentsSeen
		if buffered.LastSubagentID != "" {
			rec.LastSubagentID = buffered.LastSubagentID
		}
	}
	// Enforce MaxClaimedRootsPerAgent per agent_id across stored + buffered rows.
	claimedByAgent := make(map[string][]inventory.AgentIdentityKey)
	extraDrops := make(map[string]int64)
	for _, key := range order {
		if key.ClaimedRootKey != "" {
			claimedByAgent[key.AgentID] = append(claimedByAgent[key.AgentID], key)
		}
	}
	evictedKeys := make(map[inventory.AgentIdentityKey]bool)
	for agentID, keys := range claimedByAgent {
		if len(keys) <= inventory.MaxClaimedRootsPerAgent {
			continue
		}
		sort.SliceStable(keys, func(i, j int) bool {
			a, b := byKey[keys[i]], byKey[keys[j]]
			if !a.LastSeen.Equal(b.LastSeen) {
				return a.LastSeen.After(b.LastSeen)
			}
			return keys[i].ClaimedRootKey > keys[j].ClaimedRootKey
		})
		for _, droppedKey := range keys[inventory.MaxClaimedRootsPerAgent:] {
			evictedKeys[droppedKey] = true
			extraDrops[agentID]++
		}
	}
	// dropped_roots is the agent's, not the row's: the persisted count (on
	// stored rows only) plus this window's, the same on every row.
	persistedDrops := make(map[string]int64)
	for _, key := range order {
		persistedDrops[key.AgentID] = max(persistedDrops[key.AgentID], byKey[key].DroppedRoots)
	}
	rows := make([]agentIdentityRow, 0, len(order)-len(evictedKeys))
	for _, key := range order {
		if evictedKeys[key] {
			continue
		}
		rec := *byKey[key]
		rec.DroppedRoots = persistedDrops[key.AgentID] + droppedRoots[key.AgentID] + extraDrops[key.AgentID]
		rows = append(rows, agentIdentityRow{AgentIdentityRecord: rec})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].LastSeen.Equal(rows[j].LastSeen) {
			return rows[i].LastSeen.After(rows[j].LastSeen)
		}
		if rows[i].AgentID != rows[j].AgentID {
			return rows[i].AgentID < rows[j].AgentID
		}
		return rows[i].ClaimedRootKey < rows[j].ClaimedRootKey
	})
	return rows, len(evictedKeys)
}

// nameAgentIdentityRows names each row's account as the host names its uid
// or SID now, the way a new hook call would record it, so a row an older
// build stored with another spelling (a bare SSSD name, DOMAIN\user) reads
// like the rest (GAP-0103). A row whose account no longer resolves keeps its
// name, and is retired when the account was removed (GAP-1222); so does a row
// of an account whose uid another account holds now, which is retired instead
// of being listed under that account (GAP-0947), also when that account has
// the same bare name in another domain (agentIdentityRecordedInAnotherDomain).
func nameAgentIdentityRows(rows []agentIdentityRow) {
	name := hostAccountNamer()
	for i := range rows {
		holder := name(rows[i].UserID)
		switch {
		case holder == "":
			rows[i].Retired = agentIdentityAccountRemoved(rows[i].UserID)
		case agentIdentityHeldByAnother(rows[i].AgentIdentityRecord, holder),
			agentIdentityRecordedInAnotherDomain(rows[i].AgentIdentityRecord):
			rows[i].Retired = true
		default:
			rows[i].UserName = holder
		}
	}
}

// agentIdentityAccountRemoved reports whether the account of id, a uid or
// SID no account holds now, was removed: the guardian of the managed host
// keeps no identity record for it. The guardian drops an account's record
// once the account has left the enrollment, a directory account's only after
// a pass in which the directory answered (GAP-1113, GAP-1103), and keeps the
// records of enrolled accounts while the directory is away, so an outage
// retires no one. A gateway without a guardian retires none: a per-user
// gateway lists its own account.
func agentIdentityAccountRemoved(id string) bool {
	dir := currentIdentitySpoolDir()
	if dir == "" || useridentity.KindForID(id) == "" {
		return false
	}
	_, err := enterprisehooks.ReadIdentitySpoolRecord(dir, id, validateManagedGuardianAuthorization)
	return errors.Is(err, os.ErrNotExist)
}

// agentIdentityHeldByAnother reports whether rec was derived for another
// account than holder, the account that holds its uid now: holder's account
// (its name and incarnation) does not derive its ID, and the name it was
// recorded with is another account's or missing, or the ID is the one the
// first account the gateway saw hold the uid derived, while another account
// of the same name holds it now. A SID is never handed on.
func agentIdentityHeldByAnother(rec inventory.AgentIdentityRecord, holder string) bool {
	if agentidentity.IsSID(agentidentity.NormalizeUserID(rec.UserID)) {
		return false
	}
	inputs := agentidentity.Inputs{MachineHash: rec.MachineHash, UserID: rec.UserID, Account: holder, Connector: rec.Connector,
		InstallFP: rec.InstallFP, Incarnation: agentIdentityIncarnation(rec.UserID)}
	if agentidentity.AgentID(inputs) == rec.AgentID {
		return false
	}
	if inputs.Incarnation != "" {
		inputs.Incarnation = ""
		if agentidentity.AgentID(inputs) == rec.AgentID {
			return true
		}
	}
	return rec.UserName == "" || agentidentity.UIDReassigned(rec.UserID, rec.UserName, holder)
}

// agentIdentityRecordedInAnotherDomain reports whether rec was recorded for
// another account than the one that holds its uid now: one of another
// account token, or, where a side names none, of other domains than the
// account whose facts the gateway holds for the uid. One bare name in two
// domains derives one agent ID, so the row CORP\alice's agent left read as
// OTHER\alice's once OTHER\alice held the uid (review of GAP-1263). Domains
// alone may overlap (UPNs under one suffix), so the token decides where both
// sides name one. A side that names neither proves nothing.
func agentIdentityRecordedInAnotherDomain(rec inventory.AgentIdentityRecord) bool {
	if recorded := strings.TrimSpace(rec.UserIncarnation); recorded != "" {
		if current := agentIdentityAccountToken(rec.UserID); current != "" {
			return current != recorded
		}
	}
	recorded := strings.Fields(rec.UserDomain)
	current := strings.Fields(agentIdentityAccountDomains(rec.UserID))
	if len(recorded) == 0 || len(current) == 0 {
		return false
	}
	return !slices.ContainsFunc(recorded, func(domain string) bool { return slices.Contains(current, domain) })
}

// hostAccountNamer names accounts by uid or SID as the host's account
// database does (an SSSD account keeps its qualified name), looking each id
// up once. The admin views that list accounts (agent identities, IDE
// plugins) name a user the same way (GAP-0278).
func hostAccountNamer() func(id string) string {
	names := map[string]string{}
	return func(id string) string {
		if id == "" {
			return ""
		}
		name, ok := names[id]
		if !ok {
			name = sanitizeLLMEventUser(userScopedIdentityName(id))
			names[id] = name
		}
		return name
	}
}

// adminViewAccountIDs resolves the --user filter of the agent identity and
// IDE plugin views. A qualified name (DOMAIN\name, .\name, user@domain)
// names the account the OS resolves it to, as profile-explain resolves it,
// so the views select that account by its uid or SID, not every account that
// shares its bare name: the domain and the local twin of one name, or the
// SSSD account whose rows carry the bare name (GAP-0366, GAP-1080). A bare
// name, an id, or a name that resolves to no account gives none.
var adminViewAccountIDs = func(user string) []string {
	if !useridentity.QualifiedAccountName(user) {
		return nil
	}
	id, _, err := profileExplainAccount(strings.TrimSpace(user))
	if err != nil || id == "" {
		return nil
	}
	return []string{id}
}

// adminViewBareAccountIDs is the uid a bare --user name of the agent
// identity view names now, as profile-explain resolves it, or the uid the
// filter is while an account holds it (a uid filter selects that uid's rows,
// so the rows another holder of it left are kept out the same way,
// GAP-1876; a uid nobody holds now lists every holder's rows, as before,
// GAP-1949), or none (a qualified name, a SID, a name no account or more
// than one account holds). A bare name still selects the rows recorded with that name for
// every account of it; the uid only keeps the rows another holder of that
// uid left from being listed as the account's own
// (useridentity.AccountFilter.MatchesIn): a local account deleted and
// created again under the same name, uid and home showed the agent
// identities of the account before it (T8r, GAP-0422). Tests replace it.
var adminViewBareAccountIDs = func(user string) []string {
	user = strings.TrimSpace(user)
	if useridentity.KindForID(user) == useridentity.KindPOSIXUID {
		if strings.TrimSpace(userScopedIdentityName(user)) == "" {
			return nil
		}
		return []string{user}
	}
	if user == "" || useridentity.QualifiedAccountName(user) || useridentity.KindForID(user) != "" {
		return nil
	}
	id, _, err := profileExplainAccount(user)
	if err != nil || useridentity.KindForID(id) != useridentity.KindPOSIXUID {
		return nil
	}
	return []string{id}
}

// adminViewProvenAccountIDs is the uid of root's holder_proof
// (<uid>:<home proof>) for a bare --user name the gateway could not resolve
// itself (adminViewBareAccountIDs gave none), when the gateway names that
// uid by the same name. The service cannot read every source the bare-name
// lookup needs (sssd.conf is root's, so whether a directory account shares
// the name is unknown and the name is refused, GAP-1131), which left the
// first view after a local account was deleted and created again under the
// same name and uid with no uid to keep the earlier holder's rows out
// (FC-BLK-167-ER, GAP-1876). The uid only hides rows shown to be another
// holder's (useridentity.AccountFilter.recordedForAnother); it selects none.
func adminViewProvenAccountIDs(user, proof string) []string {
	user = strings.TrimSpace(user)
	uid, _, ok := strings.Cut(strings.TrimSpace(proof), ":")
	if !ok || user == "" || useridentity.QualifiedAccountName(user) || useridentity.KindForID(user) != "" ||
		useridentity.KindForID(uid) != useridentity.KindPOSIXUID {
		return nil
	}
	name := strings.TrimSpace(userScopedIdentityName(uid))
	if bare, _ := useridentity.SplitQualifiedName(name); name == "" || !useridentity.EqualFold(name, user) && !useridentity.EqualFold(bare, user) {
		return nil
	}
	return []string{uid}
}

// adminViewProvenHolder is the account token of the uid id as proof, the
// view's holder_proof (<uid>:<home proof>, from the administrator's root
// CLI), shows it, and whether the hooks recorded another one last
// (agentIdentityAdminHolderToken). false when proof names another uid or
// tells nothing.
func adminViewProvenHolder(id, proof string) (string, bool) {
	uid, token, ok := strings.Cut(strings.TrimSpace(proof), ":")
	if !ok || uid != id || useridentity.KindForID(id) != useridentity.KindPOSIXUID {
		return "", false
	}
	return agentIdentityAdminHolderToken(id, token)
}

// adminViewBareHolderProvenance is adminViewAccountProvenance for the uid a
// bare name names now (adminViewBareAccountIDs). A bare name selects rows by
// the name they were recorded with, so it hides only the rows of the uid
// that are shown to be another holder's: another token, or none after
// another account is known to have held the uid. While the token cannot be
// told (a directory outage), the last one stands, so an outage hides none
// of the account's own rows.
func adminViewBareHolderProvenance(ids []string, proof string) (string, bool) {
	if len(ids) != 1 {
		return "", false
	}
	_ = agentIdentityIncarnation(ids[0])
	if token, differs := adminViewProvenHolder(ids[0], proof); differs {
		return token, true
	}
	current := agentIdentityVerifiedAccountToken(ids[0])
	last, changed := agentIdentityHolderHistory(ids[0])
	switch {
	case current == "":
		return last, changed
	case last != "" && last != current:
		return current, true
	}
	return current, changed
}

// adminViewAccountProvenance is the account token of the account ids name
// (the uid a qualified filter resolves to) and whether another account is
// known to have held that uid (agentIdentityHolderHistory), for
// AgentIdentityFilter.UserIncarnation and HolderChanged. proof is the
// view's holder_proof (adminViewProvenHolder): an account deleted and
// created again since the hooks last saw it is told from the one before it
// at once.
func adminViewAccountProvenance(ids []string, proof string) (string, bool) {
	if len(ids) != 1 {
		return "", false
	}
	// The first inventory request after a uid handoff may precede any new
	// agent hook. Refresh the holder before reading its history; rowToken
	// alone resolves the new token without recording the handoff.
	_ = agentIdentityIncarnation(ids[0])
	if token, differs := adminViewProvenHolder(ids[0], proof); differs {
		return token, true
	}
	current := agentIdentityVerifiedAccountToken(ids[0])
	last, changed := agentIdentityHolderHistory(ids[0])
	if useridentity.KindForID(ids[0]) == useridentity.KindPOSIXUID && (current == "" || last != current) {
		// A qualified filter cannot prove ownership of any row of an
		// unresolved uid, or of a holder change that did not persist in
		// history (for example, when its bounded cache is full).
		return "", true
	}
	return current, changed
}

// adminViewAccountDomains is the useridentity.AccountDomains of the
// accounts ids name (adminViewAccountIDs), from the facts the gateway
// cached for them.
func adminViewAccountDomains(ids []string) string {
	var domains []string
	for _, id := range ids {
		if own := agentIdentityAccountDomains(id); own != "" {
			domains = append(domains, own)
		}
	}
	return strings.Join(domains, " ")
}

// adminViewRemovedAccount is the RemovedAccount of an agent identity
// listing for user: a deleted account's rows keep its last name and its uid
// or SID, so its qualified name still lists the ones recorded with the bare
// name (GAP-1221). An id is a removed account's when no account holds it now
// and the domain user names could have held it (adminViewDomainCouldHold).
// A bare name or an id needs none.
func adminViewRemovedAccount(user string) func(id string) bool {
	if !useridentity.QualifiedAccountName(user) {
		return nil
	}
	name := hostAccountNamer()
	return func(id string) bool {
		return useridentity.KindForID(id) != "" && name(id) == "" && adminViewDomainCouldHold(user, id)
	}
}

// adminViewKnownDomain reports whether the gateway knows id, an account no
// account holds now, as an account of domain, the domain of a qualified
// --user filter: the facts its hooks cached for it name that domain (its
// DNS domain, NetBIOS domain, realm, or the suffix of its UPN or principal),
// or a domain it was otherwise seen in does (extra: the domain of the name a
// uid last resolved to, the domain the LSA names for a SID). Two deleted accounts of one bare name
// in two domains are then told apart by their own domain; one the gateway
// knows no domain for is not listed by a qualified name, only by its bare
// name or its id (GAP-1183, GAP-1263).
func adminViewKnownDomain(domain, id string, extra ...string) bool {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return false
	}
	matches := func(candidate string) bool {
		candidate = strings.TrimSpace(candidate)
		return candidate != "" && useridentity.EqualFold(candidate, domain)
	}
	for _, candidate := range extra {
		if matches(candidate) {
			return true
		}
	}
	key := strings.TrimSpace(id)
	if useridentity.KindForID(key) == useridentity.KindWindowsSID {
		key = strings.ToUpper(key)
	}
	facts, _, ok := peerDirectoryCache().peek(key)
	if !ok {
		return false
	}
	_, upnDomain := useridentity.SplitQualifiedName(facts.UPN)
	_, principalDomain := useridentity.SplitQualifiedName(facts.Principal)
	for _, candidate := range []string{facts.Domain, facts.AccountDomain, facts.Realm, upnDomain, principalDomain} {
		if matches(candidate) {
			return true
		}
	}
	return false
}

func agentIdentityMatches(rec inventory.AgentIdentityRecord, filter inventory.AgentIdentityFilter) bool {
	if filter.User != "" && !filter.Account().MatchesIn(rec.UserID, rec.UserName, rec.UserDomain, rec.UserIncarnation) {
		return false
	}
	return filter.Connector == "" || rec.Connector == filter.Connector
}
