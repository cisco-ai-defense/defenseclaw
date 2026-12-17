// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// MaxClaimedRootsPerAgent bounds how many distinct agent-claimed non-default
// config roots (such as CODEX_HOME or CLAUDE_CONFIG_DIR) are retained per
// verified agent_id. Because the value is agent-controlled, older roots past
// this cap are evicted by oldest last_seen and counted in dropped_roots. The
// default root row is never evicted by claimed roots.
const MaxClaimedRootsPerAgent = 8

// agentIdentitiesDDL is the agent_identities schema of inventory.db (v4..v10).
// Every statement is IF NOT EXISTS, so whichever migration or ensure path runs
// first wins and the other is a no-op.
var agentIdentitiesDDL = []string{
	`CREATE TABLE IF NOT EXISTS agent_identities (agent_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_name TEXT, connector TEXT NOT NULL, install_fp TEXT, machine_hash TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_session_id TEXT, sessions_seen INTEGER NOT NULL DEFAULT 0, user_domain TEXT, user_incarnation TEXT, user_upn TEXT, subagents_seen INTEGER NOT NULL DEFAULT 0, last_subagent_id TEXT)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identities_last_seen ON agent_identities(last_seen DESC, agent_id)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identities_connector ON agent_identities(connector)`,
	// The sessions an agent identity has counted: the count is of distinct
	// session ids, so a session resumed after a gateway restart, which the
	// in-memory session registry sees as new, is not counted again.
	`CREATE TABLE IF NOT EXISTS agent_identity_sessions (agent_id TEXT NOT NULL, session_id TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (agent_id, session_id)) WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_sessions_first_seen ON agent_identity_sessions(first_seen)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_sessions_last_seen ON agent_identity_sessions(last_seen)`,
	// The sub-agent instances (ais-) an agent identity has counted, so one
	// that hooks again after a gateway restart is not counted twice.
	`CREATE TABLE IF NOT EXISTS agent_identity_subagents (agent_id TEXT NOT NULL, instance_id TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (agent_id, instance_id)) WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_subagents_first_seen ON agent_identity_subagents(agent_id, first_seen DESC, instance_id DESC)`,
	// The records a prune keeps aside for the gateway's 1.0.3 assignment
	// bridge (retireLegacyAgentIdentities); never listed.
	`CREATE TABLE IF NOT EXISTS agent_identities_retired (agent_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_name TEXT, connector TEXT NOT NULL, install_fp TEXT, machine_hash TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_session_id TEXT, sessions_seen INTEGER NOT NULL DEFAULT 0)`,
	// v10: per-claimed-root rows, sessions, sub-agents and dropped-root counts.
	`CREATE TABLE IF NOT EXISTS agent_identity_claimed_roots (agent_id TEXT NOT NULL, claimed_root_key TEXT NOT NULL, install_hint TEXT NOT NULL, user_id TEXT NOT NULL, user_name TEXT, connector TEXT NOT NULL, install_fp TEXT, machine_hash TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_session_id TEXT, sessions_seen INTEGER NOT NULL DEFAULT 0, user_domain TEXT, user_incarnation TEXT, user_upn TEXT, subagents_seen INTEGER NOT NULL DEFAULT 0, last_subagent_id TEXT, PRIMARY KEY (agent_id, claimed_root_key))`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_claimed_roots_last_seen ON agent_identity_claimed_roots(last_seen DESC, agent_id, claimed_root_key)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_claimed_roots_connector ON agent_identity_claimed_roots(connector)`,
	`CREATE TABLE IF NOT EXISTS agent_identity_root_sessions (agent_id TEXT NOT NULL, claimed_root_key TEXT NOT NULL, session_id TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (agent_id, claimed_root_key, session_id)) WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_root_sessions_first_seen ON agent_identity_root_sessions(first_seen)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_root_sessions_last_seen ON agent_identity_root_sessions(last_seen)`,
	`CREATE TABLE IF NOT EXISTS agent_identity_root_subagents (agent_id TEXT NOT NULL, claimed_root_key TEXT NOT NULL, instance_id TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (agent_id, claimed_root_key, instance_id)) WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS idx_agent_identity_root_subagents_first_seen ON agent_identity_root_subagents(agent_id, claimed_root_key, first_seen DESC, instance_id DESC)`,
	`CREATE TABLE IF NOT EXISTS agent_identity_dropped_roots (agent_id TEXT PRIMARY KEY, dropped_roots INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID`,
}

// agentIdentityColumns are the stored columns of agent_identities and
// agent_identities_retired, in their order.
const agentIdentityColumns = `agent_id, user_id, user_name, connector, install_fp, machine_hash, first_seen, last_seen, last_session_id, sessions_seen`

// agentIdentityTimeLayout is fixed-width UTC so the stored strings order the
// same way the times do, which the upsert's min/max rely on.
const agentIdentityTimeLayout = "2006-01-02T15:04:05.000000000Z"

// AgentIdentityKey uniquely identifies one listed agent identity row: the
// verified agt- ID plus the normalized claimed config root ("" for the default
// root).
type AgentIdentityKey struct {
	AgentID        string
	ClaimedRootKey string
}

// AgentIdentityRecord is one listed row of the agent identities ledger: one
// (agt-, claimed root) pair for one harness install of one user on one machine.
type AgentIdentityRecord struct {
	AgentID string `json:"agent_id"`
	// ClaimedRootKey is the normalized form of InstallHint
	// (agentidentity.NormalizeInstallFP), empty for the verified default root.
	ClaimedRootKey string `json:"-"`
	UserID         string `json:"user_id"`
	UserName       string `json:"user_name,omitempty"`
	// UserDomain is the useridentity.AccountDomains of the account the
	// agent ran as when it was last seen: the domains a qualified --user
	// filter must name to select the row by its uid (inventory.db v7).
	UserDomain string `json:"-"`
	// UserIncarnation is the account token of that account (its account
	// incarnation or listed record, inventory.db v8): where both sides name
	// one, it tells two accounts of one uid apart where their domains may
	// overlap. "" for a row written before, or while none was known.
	UserIncarnation string `json:"-"`
	// UPN is the userPrincipalName in the directory facts cached when the
	// agent was last seen (inventory.db v9). An unavailable lookup stores
	// NULL; a verified absence stores an empty string. Neither is listed.
	UPN string `json:"upn,omitempty"`
	// UPNUnavailable distinguishes an unavailable lookup from a verified
	// absence while keeping the API's optional upn field unchanged.
	UPNUnavailable bool      `json:"-"`
	Connector      string    `json:"connector"`
	InstallFP      string    `json:"install_fp,omitempty"`
	InstallHint    string    `json:"install_hint,omitempty"`
	MachineHash    string    `json:"machine_hash"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	LastSessionID  string    `json:"last_session_id,omitempty"`
	// SessionsSeen is the session count. In an UpsertAgentIdentities batch
	// it is the number of sessions this process first saw since the previous
	// flush.
	SessionsSeen int64 `json:"sessions_seen"`
	// SessionIDs is, in a batch, the ids of those sessions (up to
	// agentIdentityBatchSessionCap). The session registry lives in memory,
	// so a session resumed after a gateway restart is new to it; the upsert
	// counts only ids the store has not retained for this agent.
	SessionIDs []string `json:"-"`
	// RootSessionSightings is, in a batch of a claimed root, the ids of
	// sessions it counted before that came back to it from another root
	// (up to agentIdentityBatchSessionCap). The upsert moves their
	// root-session last_seen, so a restart restores a session's newest root.
	RootSessionSightings []string `json:"-"`
	// SessionFirstSeenAt records, in a batch, the earliest sighting timestamp
	// of each newly counted session in SessionIDs, kept separate from
	// SessionSeenAt so re-hooking an older session before flush does not alter
	// session creation order (used when late sub-agent exclusion picks the
	// replacement last_session_id).
	SessionFirstSeenAt map[string]time.Time `json:"-"`
	// SessionSeenAt records, in a batch, the latest sighting timestamp of each
	// named session in SessionIDs or RootSessionSightings. Persisting each
	// session's own timestamp prevents unrelated sessions that advance the
	// root row's LastSeen in the same flush window from rewriting this
	// session's stored last_seen.
	SessionSeenAt map[string]time.Time `json:"-"`
	// SubagentsSeen counts the sub-agent instances (ais-) the agent ran, in
	// its own sessions or in child sessions, and LastSubagentID is the
	// newest of them (inventory.db v9). They are not counted as sessions.
	SubagentsSeen  int64  `json:"subagents_seen"`
	LastSubagentID string `json:"last_subagent_id,omitempty"`
	// DroppedRoots counts distinct claimed config roots evicted past
	// MaxClaimedRootsPerAgent for this AgentID.
	DroppedRoots int64 `json:"dropped_roots,omitempty"`
}

// RowKey returns the canonical (AgentID, ClaimedRootKey) identity of r.
func (r AgentIdentityRecord) RowKey() AgentIdentityKey {
	key := r.ClaimedRootKey
	if key == "" && r.InstallHint != "" {
		key = agentidentity.NormalizeInstallFP(r.InstallHint)
	}
	return AgentIdentityKey{AgentID: r.AgentID, ClaimedRootKey: key}
}

// AgentIdentitySubagent is the first and last sightings of a sub-agent
// instance in a batch. FirstSeen orders distinct instances; LastSeen records
// their latest activity. Both remain stored while their agent identity exists.
type AgentIdentitySubagent struct {
	AgentID        string
	ClaimedRootKey string
	InstanceID     string
	FirstSeen      time.Time
	LastSeen       time.Time
}

// RowKey returns the (AgentID, ClaimedRootKey) row this sub-agent belongs to.
func (s AgentIdentitySubagent) RowKey() AgentIdentityKey {
	return AgentIdentityKey{AgentID: s.AgentID, ClaimedRootKey: s.ClaimedRootKey}
}

// agentIdentityBatchSessionCap bounds the session ids a batch names. A
// session past it is counted without its id.
const agentIdentityBatchSessionCap = 1024

func (r *AgentIdentityRecord) noteSessionFirstSeenAt(id string, at time.Time) {
	if id == "" || at.IsZero() {
		return
	}
	at = at.UTC()
	if r.SessionFirstSeenAt == nil {
		r.SessionFirstSeenAt = make(map[string]time.Time)
	}
	if prev := r.SessionFirstSeenAt[id]; prev.IsZero() || at.Before(prev) {
		r.SessionFirstSeenAt[id] = at
	}
}

func (r *AgentIdentityRecord) noteSessionSeenAt(id string, at time.Time) {
	if id == "" || at.IsZero() {
		return
	}
	at = at.UTC()
	if r.SessionSeenAt == nil {
		r.SessionSeenAt = make(map[string]time.Time)
	}
	if prev := r.SessionSeenAt[id]; prev.IsZero() || at.After(prev) {
		r.SessionSeenAt[id] = at
	}
}

// SessionFirstSeenTime returns the earliest sighting timestamp recorded for id
// in r, falling back to SessionSeenTime (and then r.LastSeen).
func (r AgentIdentityRecord) SessionFirstSeenTime(id string) time.Time {
	if t := r.SessionFirstSeenAt[id]; !t.IsZero() {
		return t
	}
	return r.SessionSeenTime(id)
}

// SessionSeenTime returns the per-session latest sighting timestamp recorded
// for id in r, falling back to r.LastSeen when callers populated SessionIDs or
// RootSessionSightings directly without per-session timestamps.
func (r AgentIdentityRecord) SessionSeenTime(id string) time.Time {
	if t := r.SessionSeenAt[id]; !t.IsZero() {
		return t
	}
	return r.LastSeen
}

// TouchSessionSeenAt advances the recorded sighting time of id if id is
// already named in SessionIDs or RootSessionSightings for this batch.
func (r *AgentIdentityRecord) TouchSessionSeenAt(id string, at time.Time) {
	if id == "" || at.IsZero() {
		return
	}
	if slices.Contains(r.SessionIDs, id) || slices.Contains(r.RootSessionSightings, id) {
		r.noteSessionSeenAt(id, at)
	}
}

// NoteSession counts a session this process saw for the first time, once per
// id within a batch.
func (r *AgentIdentityRecord) NoteSession(id string) {
	r.NoteSessionAt(id, time.Time{})
}

// NoteSessionAt counts a session like NoteSession and records at as both its
// initial and latest sighting time when id is named in this batch.
func (r *AgentIdentityRecord) NoteSessionAt(id string, at time.Time) {
	r.NoteSessionTimes(id, at, at)
}

// NoteSessionTimes counts a session like NoteSession and merges its earliest
// (firstAt) and latest (lastAt) sighting times when id is named in this batch.
// If id is already named in SessionIDs, its timestamps merge without counting
// it again.
func (r *AgentIdentityRecord) NoteSessionTimes(id string, firstAt, lastAt time.Time) {
	if id == "" {
		return
	}
	if slices.Contains(r.SessionIDs, id) {
		r.noteSessionFirstSeenAt(id, firstAt)
		r.noteSessionSeenAt(id, lastAt)
		return
	}
	if len(r.SessionIDs) < agentIdentityBatchSessionCap {
		r.SessionIDs = append(r.SessionIDs, id)
		if i := slices.Index(r.RootSessionSightings, id); i >= 0 {
			r.RootSessionSightings = slices.Delete(r.RootSessionSightings, i, i+1)
		}
		r.noteSessionFirstSeenAt(id, firstAt)
		r.noteSessionSeenAt(id, lastAt)
	}
	r.SessionsSeen++
}

// NoteNamedSession counts id once in this batch when the batch can still name
// it (so the store dedupes it per row) and reports whether it did; a session
// it cannot name is left uncounted rather than counted on every hook.
func (r *AgentIdentityRecord) NoteNamedSession(id string) bool {
	return r.NoteNamedSessionAt(id, time.Time{})
}

// NoteNamedSessionAt is NoteNamedSession with an explicit sighting timestamp.
func (r *AgentIdentityRecord) NoteNamedSessionAt(id string, at time.Time) bool {
	if id == "" || len(r.SessionIDs) >= agentIdentityBatchSessionCap || slices.Contains(r.SessionIDs, id) {
		return false
	}
	r.NoteSessionAt(id, at)
	return true
}

// NoteRootSessionSighting names id, a session this claimed root counted in an
// earlier batch, as seen on the root again after another root (once per
// batch, and not when the batch counts it).
func (r *AgentIdentityRecord) NoteRootSessionSighting(id string) {
	r.NoteRootSessionSightingAt(id, time.Time{})
}

// NoteRootSessionSightingAt records a sighting of id on this claimed root at
// time at. When id is already named in SessionIDs or RootSessionSightings, its
// recorded sighting time advances to at so a later return in the same flush
// window wins over intermediate roots.
func (r *AgentIdentityRecord) NoteRootSessionSightingAt(id string, at time.Time) {
	if id == "" {
		return
	}
	if slices.Contains(r.SessionIDs, id) || slices.Contains(r.RootSessionSightings, id) {
		r.noteSessionSeenAt(id, at)
		return
	}
	if len(r.RootSessionSightings) >= agentIdentityBatchSessionCap {
		return
	}
	r.RootSessionSightings = append(r.RootSessionSightings, id)
	r.noteSessionSeenAt(id, at)
}

// HasSession reports whether this batch names id among its counted sessions.
func (r *AgentIdentityRecord) HasSession(id string) bool {
	return id != "" && slices.Contains(r.SessionIDs, id)
}

// ForgetSession takes back a session NoteSession counted in this batch: it
// turned out to be a sub-agent's, not a chat of the agent. The last session
// is then the newest one the batch still counts.
func (r *AgentIdentityRecord) ForgetSession(id string) {
	if i := slices.Index(r.SessionIDs, id); i >= 0 {
		r.SessionIDs = slices.Delete(r.SessionIDs, i, i+1)
		r.SessionsSeen = max(r.SessionsSeen-1, 0)
	}
	if i := slices.Index(r.RootSessionSightings, id); i >= 0 {
		r.RootSessionSightings = slices.Delete(r.RootSessionSightings, i, i+1)
	}
	delete(r.SessionFirstSeenAt, id)
	delete(r.SessionSeenAt, id)
	if r.LastSessionID == id {
		r.LastSessionID = ""
		if n := len(r.SessionIDs); n > 0 {
			r.LastSessionID = r.SessionIDs[n-1]
		}
	}
}

// AgentIdentityFilter narrows ListAgentIdentities. Empty fields match
// everything.
type AgentIdentityFilter struct {
	// User matches the user id exactly or the user name case-insensitively;
	// a bare name selects every domain's account of that name, a qualified
	// one only rows of exactly that domain or of UserIDs
	// (useridentity.AccountFilter).
	User string
	// UserIDs are the ids of the account the OS resolves a qualified User
	// to, so a row recorded with the bare name matches it by id.
	UserIDs []string
	// UserDomains is the useridentity.AccountDomains of the account UserIDs
	// name, so a row recorded for it matches by id whatever spelling of its
	// domain User has.
	UserDomains string
	// UserIncarnation is the account token of the account UserIDs name, and
	// HolderChanged reports that another account is known to have held its
	// uid, so a row that names no token is not taken for the current account.
	UserIncarnation string
	HolderChanged   bool
	// RemovedAccount reports that a row's id is an account no account holds
	// now, so a qualified User filter still lists a deleted account's bare-name
	// rows (GAP-1221).
	RemovedAccount func(id string) bool
	Connector      string
	// AgentIDs restricts the listing to rows with one of these agent IDs.
	AgentIDs []string
	// Retired also lists the records a prune kept aside for the gateway's
	// 1.0.3 assignment bridge (retireLegacyAgentIdentities). Only the bridge
	// sets it.
	Retired bool
	// Offset skips that many matching rows; Limit caps the rows returned
	// after them (0 or less: no cap). The total counts every match.
	Offset int
	Limit  int
}

// Account is the compiled user filter (useridentity.AccountFilter). Its
// MatchesIn takes a row's UserDomain.
func (f AgentIdentityFilter) Account() useridentity.AccountFilter {
	return useridentity.NewAccountFilter(f.User, f.UserIDs...).WithAccountDomains(f.UserDomains).
		WithAccountIncarnation(f.UserIncarnation, f.HolderChanged).WithRemovedAccounts(f.RemovedAccount)
}

func ensureAgentIdentitiesTable(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}) error {
	for _, stmt := range agentIdentitiesDDL {
		if _, err := exec.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// restartAnotherAccountsAgentIdentity drops the stored rows of rec's agent ID,
// and the sessions/sub-agents it counted, when the stored rows were recorded
// for another account than rec: one of another account token, or, where a side
// names none, of other domains.
func restartAnotherAccountsAgentIdentity(ctx context.Context, tx *sql.Tx, rec AgentIdentityRecord) error {
	domains := strings.Fields(strings.ToLower(rec.UserDomain))
	incarnation := strings.TrimSpace(rec.UserIncarnation)
	if len(domains) == 0 && incarnation == "" {
		return nil
	}
	var stored, storedIncarnation string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(user_domain, ''), COALESCE(user_incarnation, '') FROM agent_identities WHERE agent_id = ?`,
		rec.AgentID).Scan(&stored, &storedIncarnation)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(user_domain, ''), COALESCE(user_incarnation, '') FROM agent_identity_claimed_roots WHERE agent_id = ? ORDER BY last_seen DESC LIMIT 1`,
			rec.AgentID).Scan(&stored, &storedIncarnation)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	previous := strings.Fields(strings.ToLower(stored))
	switch {
	case incarnation != "" && storedIncarnation != "":
		if incarnation == storedIncarnation {
			return nil
		}
	case len(domains) == 0 || len(previous) == 0 ||
		slices.ContainsFunc(previous, func(domain string) bool { return slices.Contains(domains, domain) }):
		return nil
	}
	for _, table := range []string{
		"agent_identity_sessions",
		"agent_identity_subagents",
		"agent_identity_root_sessions",
		"agent_identity_root_subagents",
		"agent_identity_claimed_roots",
		"agent_identity_dropped_roots",
		"agent_identities",
	} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE agent_id = ?`, rec.AgentID); err != nil {
			return err
		}
	}
	return nil
}

// AgentIdentitySession identifies a counted session that later proved to
// belong to a child agent.
type AgentIdentitySession struct {
	AgentID   string
	SessionID string
}

// UpsertAgentIdentities writes one batch in a single transaction.
func (s *InventoryStore) UpsertAgentIdentities(ctx context.Context, batch []AgentIdentityRecord) error {
	_, err := s.UpsertAgentIdentityBatch(ctx, batch, nil, nil, nil)
	return err
}

// UpsertAgentIdentityBatch writes sightings, late child-session
// exclusions, sub-agent sightings and buffered dropped-root counts atomically.
// A known (agent_id, claimed_root_key) keeps its first_seen, moves last_seen
// forward, and counts each named session and each sub-agent instance only once.
// Claimed roots per agent_id are bounded to MaxClaimedRootsPerAgent (oldest
// last_seen evicted, incrementing dropped_roots); the rows it evicted are
// returned, so the caller can forget the sessions it counted on them.
func (s *InventoryStore) UpsertAgentIdentityBatch(
	ctx context.Context,
	batch []AgentIdentityRecord,
	excluded []AgentIdentitySession,
	subagents []AgentIdentitySubagent,
	droppedRoots map[string]int64,
) ([]AgentIdentityKey, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("inventory store: not open")
	}
	if len(batch) == 0 && len(excluded) == 0 && len(subagents) == 0 && len(droppedRoots) == 0 || s.legacySchema {
		return nil, nil
	}
	var evictedRows []AgentIdentityKey
	err := s.runInTx(ctx, "agent_identities.upsert", func(tx *sql.Tx) error {
		evictedRows = evictedRows[:0] // a busy retry runs the transaction again
		if err := ensureAgentIdentitiesTable(ctx, tx); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO agent_identities
			(agent_id, user_id, user_name, connector, install_fp, machine_hash, first_seen, last_seen, last_session_id, sessions_seen, user_domain, user_incarnation, user_upn)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(agent_id) DO UPDATE SET
				user_name = COALESCE(NULLIF(excluded.user_name, ''), agent_identities.user_name),
				user_upn = excluded.user_upn,
				user_domain = COALESCE(NULLIF(excluded.user_domain, ''), agent_identities.user_domain),
				user_incarnation = COALESCE(NULLIF(excluded.user_incarnation, ''), agent_identities.user_incarnation),
				first_seen = min(agent_identities.first_seen, excluded.first_seen),
				last_seen = max(agent_identities.last_seen, excluded.last_seen),
				last_session_id = CASE
					WHEN excluded.last_session_id <> '' AND excluded.last_seen >= agent_identities.last_seen
					THEN excluded.last_session_id ELSE agent_identities.last_session_id END,
				sessions_seen = agent_identities.sessions_seen + excluded.sessions_seen`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		rootStmt, err := tx.PrepareContext(ctx, `INSERT INTO agent_identity_claimed_roots
			(agent_id, claimed_root_key, install_hint, user_id, user_name, connector, install_fp, machine_hash, first_seen, last_seen, last_session_id, sessions_seen, user_domain, user_incarnation, user_upn)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(agent_id, claimed_root_key) DO UPDATE SET
				install_hint = COALESCE(NULLIF(excluded.install_hint, ''), agent_identity_claimed_roots.install_hint),
				user_name = COALESCE(NULLIF(excluded.user_name, ''), agent_identity_claimed_roots.user_name),
				user_upn = excluded.user_upn,
				user_domain = COALESCE(NULLIF(excluded.user_domain, ''), agent_identity_claimed_roots.user_domain),
				user_incarnation = COALESCE(NULLIF(excluded.user_incarnation, ''), agent_identity_claimed_roots.user_incarnation),
				first_seen = min(agent_identity_claimed_roots.first_seen, excluded.first_seen),
				last_seen = max(agent_identity_claimed_roots.last_seen, excluded.last_seen),
				last_session_id = CASE
					WHEN excluded.last_session_id <> '' AND excluded.last_seen >= agent_identity_claimed_roots.last_seen
					THEN excluded.last_session_id ELSE agent_identity_claimed_roots.last_session_id END,
				sessions_seen = agent_identity_claimed_roots.sessions_seen + excluded.sessions_seen`)
		if err != nil {
			return err
		}
		defer rootStmt.Close()
		sessionStmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO agent_identity_sessions
			(agent_id, session_id, first_seen, last_seen) VALUES (?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer sessionStmt.Close()
		rootSessionStmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO agent_identity_root_sessions
			(agent_id, claimed_root_key, session_id, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer rootSessionStmt.Close()

		touchedClaimedAgents := make(map[string]struct{})
		// The newest UPN of each agent_id goes on all its rows: they are one
		// person's (GAP-0947 restarts the rows of another account).
		type upnSighting struct {
			at  time.Time
			upn any
		}
		newestUPN := make(map[string]upnSighting)
		for _, rec := range batch {
			if strings.TrimSpace(rec.AgentID) == "" {
				continue
			}
			first, last := rec.FirstSeen, rec.LastSeen
			if last.IsZero() {
				last = time.Now()
			}
			if first.IsZero() || first.After(last) {
				first = last
			}
			// Every row is checked: a batch can hold the default and claimed
			// roots of one agent_id, and one of them can be another account's.
			if err := restartAnotherAccountsAgentIdentity(ctx, tx, rec); err != nil {
				return err
			}
			rootKey := rec.RowKey().ClaimedRootKey
			// Sightings the batch holds no id for count as they are; each
			// named session counts once while its deduplication row is retained.
			sessionFirstSeen := func(sessionID string, fallbackOffset int) string {
				if at := rec.SessionFirstSeenAt[sessionID]; !at.IsZero() {
					return formatAgentIdentityTime(at)
				}
				if at := rec.SessionSeenAt[sessionID]; !at.IsZero() {
					return formatAgentIdentityTime(at)
				}
				return formatAgentIdentityTime(last.Add(time.Duration(fallbackOffset) * time.Nanosecond))
			}
			sessionSeen := func(sessionID string, fallbackOffset int) string {
				if at := rec.SessionSeenAt[sessionID]; !at.IsZero() {
					return formatAgentIdentityTime(at)
				}
				return formatAgentIdentityTime(last.Add(time.Duration(fallbackOffset) * time.Nanosecond))
			}
			sessions := max(rec.SessionsSeen-int64(len(rec.SessionIDs)), 0)
			lastNewSessionID := ""
			lastSessionWasNamed := false
			for i, sessionID := range rec.SessionIDs {
				if sessionID == "" {
					continue
				}
				firstSeen := sessionFirstSeen(sessionID, i)
				seen := sessionSeen(sessionID, i)
				if firstSeen > seen {
					seen = firstSeen
				}
				var inserted sql.Result
				if rootKey == "" {
					inserted, err = sessionStmt.ExecContext(ctx, rec.AgentID, sessionID, firstSeen, seen)
				} else {
					inserted, err = rootSessionStmt.ExecContext(ctx, rec.AgentID, rootKey, sessionID, firstSeen, seen)
				}
				if err != nil {
					return err
				}
				added, err := inserted.RowsAffected()
				if err != nil {
					return err
				}
				sessions += added
				if added > 0 {
					lastNewSessionID = sessionID
				} else if rootKey == "" {
					if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_sessions
						SET last_seen = max(last_seen, ?) WHERE agent_id = ? AND session_id = ?`,
						seen, rec.AgentID, sessionID); err != nil {
						return err
					}
				} else {
					if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_root_sessions
						SET last_seen = max(last_seen, ?) WHERE agent_id = ? AND claimed_root_key = ? AND session_id = ?`,
						seen, rec.AgentID, rootKey, sessionID); err != nil {
						return err
					}
				}
				if sessionID == rec.LastSessionID {
					lastSessionWasNamed = true
				}
			}
			if rootKey != "" {
				for i, sessionID := range rec.RootSessionSightings {
					if sessionID == "" || slices.Contains(rec.SessionIDs, sessionID) {
						continue
					}
					seen := sessionSeen(sessionID, len(rec.SessionIDs)+i)
					if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_root_sessions
						SET last_seen = max(last_seen, ?) WHERE agent_id = ? AND claimed_root_key = ? AND session_id = ?`,
						seen, rec.AgentID, rootKey, sessionID); err != nil {
						return err
					}
				}
			}
			// A resumed older session was already counted. Its later hook
			// must not replace the last genuinely new session.
			lastSessionID := rec.LastSessionID
			if lastSessionWasNamed && lastNewSessionID != rec.LastSessionID {
				lastSessionID = lastNewSessionID
			}
			upn := any(strings.TrimSpace(rec.UPN))
			if rec.UPNUnavailable {
				upn = nil
			}
			if seen, ok := newestUPN[rec.AgentID]; !ok || last.After(seen.at) {
				newestUPN[rec.AgentID] = upnSighting{at: last, upn: upn}
			}
			if rootKey == "" {
				if _, err := stmt.ExecContext(ctx, rec.AgentID, rec.UserID, rec.UserName, rec.Connector,
					rec.InstallFP, rec.MachineHash, formatAgentIdentityTime(first), formatAgentIdentityTime(last),
					lastSessionID, sessions, strings.TrimSpace(rec.UserDomain), strings.TrimSpace(rec.UserIncarnation),
					upn); err != nil {
					return err
				}
			} else {
				hint := rec.InstallHint
				if hint == "" {
					hint = rootKey
				}
				if _, err := rootStmt.ExecContext(ctx, rec.AgentID, rootKey, hint, rec.UserID, rec.UserName, rec.Connector,
					rec.InstallFP, rec.MachineHash, formatAgentIdentityTime(first), formatAgentIdentityTime(last),
					lastSessionID, sessions, strings.TrimSpace(rec.UserDomain), strings.TrimSpace(rec.UserIncarnation),
					upn); err != nil {
					return err
				}
				touchedClaimedAgents[rec.AgentID] = struct{}{}
			}
		}

		for agentID, seen := range newestUPN {
			for _, table := range []string{"agent_identities", "agent_identity_claimed_roots"} {
				if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET user_upn = ? WHERE agent_id = ?`, seen.upn, agentID); err != nil {
					return err
				}
			}
		}

		// Bound claimed roots per agent_id to MaxClaimedRootsPerAgent, evicting
		// the oldest last_seen rows and recording evicted counts.
		totalDropped := make(map[string]int64, len(droppedRoots))
		for agentID, count := range droppedRoots {
			if agentID != "" && count > 0 {
				totalDropped[agentID] += count
			}
		}
		for agentID := range touchedClaimedAgents {
			evicted, err := evictExcessClaimedRoots(ctx, tx, agentID)
			if err != nil {
				return err
			}
			if len(evicted) > 0 {
				totalDropped[agentID] += int64(len(evicted))
				for _, rootKey := range evicted {
					evictedRows = append(evictedRows, AgentIdentityKey{AgentID: agentID, ClaimedRootKey: rootKey})
				}
			}
		}
		for agentID, count := range totalDropped {
			if count <= 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_identity_dropped_roots (agent_id, dropped_roots)
				VALUES (?, ?)
				ON CONFLICT(agent_id) DO UPDATE SET dropped_roots = agent_identity_dropped_roots.dropped_roots + excluded.dropped_roots`,
				agentID, count); err != nil {
				return err
			}
		}

		// A child link can arrive after the batch that first counted its
		// session. DELETE is idempotent across both default and claimed roots.
		for _, child := range excluded {
			if child.AgentID == "" || child.SessionID == "" {
				continue
			}
			result, err := tx.ExecContext(ctx, `DELETE FROM agent_identity_sessions WHERE agent_id = ? AND session_id = ?`,
				child.AgentID, child.SessionID)
			if err != nil {
				return err
			}
			removed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if removed > 0 {
				if _, err := tx.ExecContext(ctx, `UPDATE agent_identities SET
					sessions_seen = max(sessions_seen - 1, 0),
					last_session_id = CASE WHEN last_session_id = ? THEN
						COALESCE((SELECT session_id FROM agent_identity_sessions
							WHERE agent_id = ? ORDER BY first_seen DESC, session_id DESC LIMIT 1), '')
						ELSE last_session_id END
					WHERE agent_id = ?`, child.SessionID, child.AgentID, child.AgentID); err != nil {
					return err
				}
			}
			rootRows, err := tx.QueryContext(ctx, `SELECT claimed_root_key FROM agent_identity_root_sessions WHERE agent_id = ? AND session_id = ?`,
				child.AgentID, child.SessionID)
			if err != nil {
				return err
			}
			var affectedRoots []string
			for rootRows.Next() {
				var rk string
				if err := rootRows.Scan(&rk); err != nil {
					_ = rootRows.Close()
					return err
				}
				affectedRoots = append(affectedRoots, rk)
			}
			if err := rootRows.Err(); err != nil {
				_ = rootRows.Close()
				return err
			}
			if err := rootRows.Close(); err != nil {
				return err
			}
			for _, rk := range affectedRoots {
				res, err := tx.ExecContext(ctx, `DELETE FROM agent_identity_root_sessions WHERE agent_id = ? AND claimed_root_key = ? AND session_id = ?`,
					child.AgentID, rk, child.SessionID)
				if err != nil {
					return err
				}
				n, _ := res.RowsAffected()
				if n == 0 {
					continue
				}
				if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_claimed_roots SET
					sessions_seen = max(sessions_seen - 1, 0),
					last_session_id = CASE WHEN last_session_id = ? THEN
						COALESCE((SELECT session_id FROM agent_identity_root_sessions
							WHERE agent_id = ? AND claimed_root_key = ? ORDER BY first_seen DESC, session_id DESC LIMIT 1), '')
						ELSE last_session_id END
					WHERE agent_id = ? AND claimed_root_key = ?`,
					child.SessionID, child.AgentID, rk, child.AgentID, rk); err != nil {
					return err
				}
			}
		}
		return upsertAgentIdentitySubagents(ctx, tx, subagents)
	})
	if err != nil {
		return nil, err
	}
	return evictedRows, nil
}

// evictExcessClaimedRoots deletes the claimed roots of agentID past
// MaxClaimedRootsPerAgent, the least recently seen first, with the sessions
// and sub-agents they counted, and returns their claimed root keys.
func evictExcessClaimedRoots(ctx context.Context, tx *sql.Tx, agentID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT claimed_root_key FROM agent_identity_claimed_roots
		WHERE agent_id = ? ORDER BY last_seen DESC, claimed_root_key DESC LIMIT -1 OFFSET ?`,
		agentID, MaxClaimedRootsPerAgent)
	if err != nil {
		return nil, err
	}
	var toEvict []string
	for rows.Next() {
		var rk string
		if err := rows.Scan(&rk); err != nil {
			_ = rows.Close()
			return nil, err
		}
		toEvict = append(toEvict, rk)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, rk := range toEvict {
		for _, table := range []string{
			"agent_identity_root_sessions",
			"agent_identity_root_subagents",
			"agent_identity_claimed_roots",
		} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE agent_id = ? AND claimed_root_key = ?`, agentID, rk); err != nil {
				return nil, err
			}
		}
	}
	return toEvict, nil
}

// upsertAgentIdentitySubagents counts each sub-agent instance of a stored
// agent identity row once. The newest is selected from original first
// sightings, including instances written in earlier batches. A sub-agent of a
// row the store has no entry for is dropped.
func upsertAgentIdentitySubagents(ctx context.Context, tx *sql.Tx, subagents []AgentIdentitySubagent) error {
	updatedDefault := make(map[string]struct{})
	updatedRoots := make(map[AgentIdentityKey]struct{})
	for _, sub := range subagents {
		if sub.AgentID == "" || sub.InstanceID == "" {
			continue
		}
		first, last := sub.FirstSeen, sub.LastSeen
		if last.IsZero() {
			last = first
		}
		if last.IsZero() {
			last = time.Now()
		}
		if first.IsZero() || first.After(last) {
			first = last
		}
		firstAt, lastAt := formatAgentIdentityTime(first), formatAgentIdentityTime(last)
		if sub.ClaimedRootKey == "" {
			inserted, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO agent_identity_subagents (agent_id, instance_id, first_seen, last_seen)
				SELECT ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM agent_identities WHERE agent_id = ?)`,
				sub.AgentID, sub.InstanceID, firstAt, lastAt, sub.AgentID)
			if err != nil {
				return err
			}
			added, err := inserted.RowsAffected()
			if err != nil {
				return err
			}
			if added == 0 {
				if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_subagents SET first_seen = min(first_seen, ?), last_seen = max(last_seen, ?)
					WHERE agent_id = ? AND instance_id = ?`, firstAt, lastAt, sub.AgentID, sub.InstanceID); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx, `UPDATE agent_identities SET subagents_seen = subagents_seen + 1
					WHERE agent_id = ?`, sub.AgentID); err != nil {
					return err
				}
			}
			updatedDefault[sub.AgentID] = struct{}{}
		} else {
			inserted, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO agent_identity_root_subagents (agent_id, claimed_root_key, instance_id, first_seen, last_seen)
				SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM agent_identity_claimed_roots WHERE agent_id = ? AND claimed_root_key = ?)`,
				sub.AgentID, sub.ClaimedRootKey, sub.InstanceID, firstAt, lastAt, sub.AgentID, sub.ClaimedRootKey)
			if err != nil {
				return err
			}
			added, err := inserted.RowsAffected()
			if err != nil {
				return err
			}
			if added == 0 {
				if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_root_subagents SET first_seen = min(first_seen, ?), last_seen = max(last_seen, ?)
					WHERE agent_id = ? AND claimed_root_key = ? AND instance_id = ?`,
					firstAt, lastAt, sub.AgentID, sub.ClaimedRootKey, sub.InstanceID); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_claimed_roots SET subagents_seen = subagents_seen + 1
					WHERE agent_id = ? AND claimed_root_key = ?`, sub.AgentID, sub.ClaimedRootKey); err != nil {
					return err
				}
			}
			updatedRoots[sub.RowKey()] = struct{}{}
		}
	}
	for agentID := range updatedDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_identities SET last_subagent_id =
			(SELECT instance_id FROM agent_identity_subagents WHERE agent_id = ?
				ORDER BY first_seen DESC, instance_id DESC LIMIT 1)
			WHERE agent_id = ?`, agentID, agentID); err != nil {
			return err
		}
	}
	for key := range updatedRoots {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_claimed_roots SET last_subagent_id =
			(SELECT instance_id FROM agent_identity_root_subagents WHERE agent_id = ? AND claimed_root_key = ?
				ORDER BY first_seen DESC, instance_id DESC LIMIT 1)
			WHERE agent_id = ? AND claimed_root_key = ?`,
			key.AgentID, key.ClaimedRootKey, key.AgentID, key.ClaimedRootKey); err != nil {
			return err
		}
	}
	return nil
}

// AgentIdentitySubagentOverlay is the part of a buffered identity row that
// must be added to its stored row. LastSubagentID is the newest instance
// across both the store and the buffer, ordered by original first sighting.
type AgentIdentitySubagentOverlay struct {
	NewCount       int64
	LastSubagentID string
}

// ReconcileAgentIdentitySubagents compares a failed write's buffered
// instances with their retained keys. It looks up only the buffered keys and
// the newest other stored key per (agent_id, claimed_root_key), so a
// long-lived identity does not make an API read scan its entire sub-agent
// history.
func (s *InventoryStore) ReconcileAgentIdentitySubagents(
	ctx context.Context, buffered []AgentIdentitySubagent,
) (map[AgentIdentityKey]AgentIdentitySubagentOverlay, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("inventory store: not open")
	}
	if s.legacySchema || len(buffered) == 0 {
		return nil, nil
	}
	if err := ensureAgentIdentitiesTable(ctx, s.db); err != nil {
		return nil, err
	}
	type sighting struct {
		first  time.Time
		stored bool
	}
	byKey := make(map[AgentIdentityKey]map[string]*sighting)
	var uniqueDefault, uniqueRoot []AgentIdentitySubagent
	for _, sub := range buffered {
		if sub.AgentID == "" || sub.InstanceID == "" {
			continue
		}
		first := sub.FirstSeen
		if first.IsZero() || !sub.LastSeen.IsZero() && first.After(sub.LastSeen) {
			first = sub.LastSeen
		}
		rowKey := sub.RowKey()
		instances := byKey[rowKey]
		if instances == nil {
			instances = make(map[string]*sighting)
			byKey[rowKey] = instances
		}
		if known := instances[sub.InstanceID]; known != nil {
			if first.Before(known.first) {
				known.first = first
			}
			continue
		}
		instances[sub.InstanceID] = &sighting{first: first}
		if sub.ClaimedRootKey == "" {
			uniqueDefault = append(uniqueDefault, sub)
		} else {
			uniqueRoot = append(uniqueRoot, sub)
		}
	}
	// SQLite installations can have a 999-variable limit; each pair uses two.
	const pairsPerQuery = 400
	for start := 0; start < len(uniqueDefault); start += pairsPerQuery {
		chunk := uniqueDefault[start:min(start+pairsPerQuery, len(uniqueDefault))]
		args := make([]any, 0, 2*len(chunk))
		for _, sub := range chunk {
			args = append(args, sub.AgentID, sub.InstanceID)
		}
		query := `SELECT agent_id, instance_id, first_seen FROM agent_identity_subagents
			WHERE (agent_id, instance_id) IN (` + strings.TrimSuffix(strings.Repeat(`(?,?),`, len(chunk)), `,`) + `)`
		rows, err := s.queryDB(ctx, "agent_identities.subagents_buffered", query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var agentID, instanceID, firstAt string
			if err := rows.Scan(&agentID, &instanceID, &firstAt); err != nil {
				rows.Close()
				return nil, err
			}
			first, err := time.Parse(agentIdentityTimeLayout, firstAt)
			if err != nil {
				rows.Close()
				return nil, err
			}
			known := byKey[AgentIdentityKey{AgentID: agentID}][instanceID]
			known.stored = true
			if first.Before(known.first) || known.first.IsZero() {
				known.first = first
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	const triplesPerQuery = 300
	for start := 0; start < len(uniqueRoot); start += triplesPerQuery {
		chunk := uniqueRoot[start:min(start+triplesPerQuery, len(uniqueRoot))]
		args := make([]any, 0, 3*len(chunk))
		for _, sub := range chunk {
			args = append(args, sub.AgentID, sub.ClaimedRootKey, sub.InstanceID)
		}
		query := `SELECT agent_id, claimed_root_key, instance_id, first_seen FROM agent_identity_root_subagents
			WHERE (agent_id, claimed_root_key, instance_id) IN (` + strings.TrimSuffix(strings.Repeat(`(?,?,?),`, len(chunk)), `,`) + `)`
		rows, err := s.queryDB(ctx, "agent_identities.root_subagents_buffered", query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var agentID, rootKey, instanceID, firstAt string
			if err := rows.Scan(&agentID, &rootKey, &instanceID, &firstAt); err != nil {
				rows.Close()
				return nil, err
			}
			first, err := time.Parse(agentIdentityTimeLayout, firstAt)
			if err != nil {
				rows.Close()
				return nil, err
			}
			known := byKey[AgentIdentityKey{AgentID: agentID, ClaimedRootKey: rootKey}][instanceID]
			known.stored = true
			if first.Before(known.first) || known.first.IsZero() {
				known.first = first
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	overlays := make(map[AgentIdentityKey]AgentIdentitySubagentOverlay, len(byKey))
	for rowKey, instances := range byKey {
		var newestID string
		var newestAt time.Time
		choose := func(id string, first time.Time) {
			if newestID == "" || first.After(newestAt) || first.Equal(newestAt) && id > newestID {
				newestID, newestAt = id, first
			}
		}
		overlay := AgentIdentitySubagentOverlay{}
		for id, sub := range instances {
			if !sub.stored {
				overlay.NewCount++
			}
			choose(id, sub.first)
		}
		var rows *sql.Rows
		var err error
		if rowKey.ClaimedRootKey == "" {
			rows, err = s.queryDB(ctx, "agent_identities.subagents_newest", `SELECT instance_id, first_seen
				FROM agent_identity_subagents WHERE agent_id = ? ORDER BY first_seen DESC, instance_id DESC LIMIT ?`,
				rowKey.AgentID, len(instances)+1)
		} else {
			rows, err = s.queryDB(ctx, "agent_identities.root_subagents_newest", `SELECT instance_id, first_seen
				FROM agent_identity_root_subagents WHERE agent_id = ? AND claimed_root_key = ? ORDER BY first_seen DESC, instance_id DESC LIMIT ?`,
				rowKey.AgentID, rowKey.ClaimedRootKey, len(instances)+1)
		}
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, firstAt string
			if err := rows.Scan(&id, &firstAt); err != nil {
				rows.Close()
				return nil, err
			}
			if _, buffered := instances[id]; buffered {
				continue
			}
			first, err := time.Parse(agentIdentityTimeLayout, firstAt)
			if err != nil {
				rows.Close()
				return nil, err
			}
			choose(id, first)
			break
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		overlay.LastSubagentID = newestID
		overlays[rowKey] = overlay
	}
	return overlays, nil
}

// PruneAgentIdentitySessions deletes expired session deduplication rows and
// orphaned session and sub-agent rows across both default and claimed roots.
// A zero cutoff deletes only orphaned rows.
func (s *InventoryStore) PruneAgentIdentitySessions(ctx context.Context, cutoff time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("inventory store: not open")
	}
	if s.legacySchema {
		return 0, nil
	}
	var removed int64
	err := s.runInTx(ctx, "agent_identities.prune_sessions", func(tx *sql.Tx) error {
		if err := ensureAgentIdentitiesTable(ctx, tx); err != nil {
			return err
		}
		cutoffStr := formatAgentIdentityTime(cutoff)
		for _, deletion := range []struct {
			query string
			args  []any
		}{
			{`DELETE FROM agent_identity_sessions WHERE last_seen < ? OR NOT EXISTS
				(SELECT 1 FROM agent_identities WHERE agent_identities.agent_id = agent_identity_sessions.agent_id)`,
				[]any{cutoffStr}},
			{`DELETE FROM agent_identity_subagents WHERE NOT EXISTS
				(SELECT 1 FROM agent_identities WHERE agent_identities.agent_id = agent_identity_subagents.agent_id)`, nil},
			{`DELETE FROM agent_identity_root_sessions WHERE last_seen < ? OR NOT EXISTS
				(SELECT 1 FROM agent_identity_claimed_roots r WHERE r.agent_id = agent_identity_root_sessions.agent_id AND r.claimed_root_key = agent_identity_root_sessions.claimed_root_key)`,
				[]any{cutoffStr}},
			{`DELETE FROM agent_identity_root_subagents WHERE NOT EXISTS
				(SELECT 1 FROM agent_identity_claimed_roots r WHERE r.agent_id = agent_identity_root_subagents.agent_id AND r.claimed_root_key = agent_identity_root_subagents.claimed_root_key)`, nil},
		} {
			result, err := tx.ExecContext(ctx, deletion.query, deletion.args...)
			if err != nil {
				return err
			}
			n, _ := result.RowsAffected()
			removed += n
		}
		return nil
	})
	return removed, err
}

// ListAgentIdentities returns the stored identity rows (one per (agent_id,
// claimed_root_key)) matching filter, most recently seen first, and how many
// match in all.
func (s *InventoryStore) ListAgentIdentities(ctx context.Context, filter AgentIdentityFilter) ([]AgentIdentityRecord, int, error) {
	if s == nil || s.db == nil {
		return nil, 0, errors.New("inventory store: not open")
	}
	if s.legacySchema {
		return nil, 0, nil
	}
	if err := ensureAgentIdentitiesTable(ctx, s.db); err != nil {
		return nil, 0, err
	}
	where := ` WHERE 1=1`
	var args []any
	if connector := strings.TrimSpace(filter.Connector); connector != "" {
		where += ` AND combined.connector = ?`
		args = append(args, strings.ToLower(connector))
	}
	if len(filter.AgentIDs) > 0 {
		where += ` AND combined.agent_id IN (?` + strings.Repeat(`, ?`, len(filter.AgentIDs)-1) + `)`
		for _, id := range filter.AgentIDs {
			args = append(args, id)
		}
	}
	union := `SELECT ` + agentIdentityColumns + `, '' AS claimed_root_key, '' AS install_hint, user_domain, user_incarnation, user_upn, subagents_seen, last_subagent_id FROM agent_identities
		UNION ALL
		SELECT ` + agentIdentityColumns + `, claimed_root_key, install_hint, user_domain, user_incarnation, user_upn, subagents_seen, last_subagent_id FROM agent_identity_claimed_roots`
	if filter.Retired {
		// Retired rows are records 1.0.0 to 1.0.3 wrote, which keep no
		// account domains (v7) and no account incarnations: they are
		// selected by their uid.
		union += ` UNION ALL SELECT ` + agentIdentityColumns + `, '' AS claimed_root_key, '' AS install_hint, NULL AS user_domain, NULL AS user_incarnation, NULL AS user_upn, 0 AS subagents_seen, NULL AS last_subagent_id FROM agent_identities_retired`
	}
	from := ` FROM (` + union + `) AS combined LEFT JOIN agent_identity_dropped_roots d ON d.agent_id = combined.agent_id`
	query := `SELECT combined.agent_id, combined.claimed_root_key, combined.install_hint, combined.user_id,
		COALESCE(combined.user_name, ''), combined.connector, COALESCE(combined.install_fp, ''), combined.machine_hash,
		combined.first_seen, combined.last_seen, COALESCE(combined.last_session_id, ''), combined.sessions_seen,
		COALESCE(combined.user_domain, ''), COALESCE(combined.user_incarnation, ''), combined.user_upn,
		combined.subagents_seen, COALESCE(combined.last_subagent_id, ''), COALESCE(d.dropped_roots, 0)` +
		from + where + ` ORDER BY combined.last_seen DESC, combined.agent_id, combined.claimed_root_key`
	user := strings.TrimSpace(filter.User)
	account := filter.Account()
	total := -1
	if user == "" && (filter.Limit > 0 || filter.Offset > 0) {
		counted, err := s.queryDB(ctx, "agent_identities.count", `SELECT COUNT(*)`+from+where, args...)
		if err != nil {
			return nil, 0, err
		}
		for counted.Next() {
			err = counted.Scan(&total)
		}
		if err == nil {
			err = counted.Err()
		}
		counted.Close()
		if err != nil {
			return nil, 0, err
		}
		limit := filter.Limit
		if limit <= 0 {
			limit = -1
		}
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, max(filter.Offset, 0))
	}
	skip := 0
	if total < 0 {
		skip = filter.Offset
	}
	rows, err := s.queryDB(ctx, "agent_identities.list", query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []AgentIdentityRecord
	matched := 0
	for rows.Next() {
		var rec AgentIdentityRecord
		var first, last string
		var upn sql.NullString
		if err := rows.Scan(&rec.AgentID, &rec.ClaimedRootKey, &rec.InstallHint, &rec.UserID, &rec.UserName,
			&rec.Connector, &rec.InstallFP, &rec.MachineHash, &first, &last, &rec.LastSessionID, &rec.SessionsSeen,
			&rec.UserDomain, &rec.UserIncarnation, &upn, &rec.SubagentsSeen, &rec.LastSubagentID, &rec.DroppedRoots); err != nil {
			return nil, 0, err
		}
		rec.UPN, rec.UPNUnavailable = upn.String, !upn.Valid
		if user != "" && !account.MatchesIn(rec.UserID, rec.UserName, rec.UserDomain, rec.UserIncarnation) {
			continue
		}
		matched++
		if matched <= skip || filter.Limit > 0 && len(out) == filter.Limit {
			continue
		}
		rec.FirstSeen, _ = time.Parse(agentIdentityTimeLayout, first)
		rec.LastSeen, _ = time.Parse(agentIdentityTimeLayout, last)
		out = append(out, rec)
	}
	if total < 0 {
		total = matched
	}
	return out, total, rows.Err()
}

// AgentIdentityRootSession is one session a claimed config root counted.
type AgentIdentityRootSession struct {
	AgentID        string
	ClaimedRootKey string
	InstallHint    string
	SessionID      string
	// DefaultRoot reports that the agent also has a default-root row.
	DefaultRoot bool
}

// RecentAgentIdentityRootSessions returns up to limit sessions counted under
// claimed config roots, the most recently seen first, with the root each
// one claimed. The gateway reads them once at start, so a session that
// resumes after a restart stays on its claimed root without a read on the
// hook path.
func (s *InventoryStore) RecentAgentIdentityRootSessions(ctx context.Context, limit int) ([]AgentIdentityRootSession, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("inventory store: not open")
	}
	if s.legacySchema || limit <= 0 {
		return nil, nil
	}
	if err := ensureAgentIdentitiesTable(ctx, s.db); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT rs.agent_id, rs.claimed_root_key, cr.install_hint, rs.session_id,
			EXISTS (SELECT 1 FROM agent_identities d WHERE d.agent_id = rs.agent_id)
		FROM agent_identity_root_sessions rs
		JOIN agent_identity_claimed_roots cr ON cr.agent_id = rs.agent_id AND cr.claimed_root_key = rs.claimed_root_key
		ORDER BY rs.last_seen DESC, rs.agent_id, rs.claimed_root_key, rs.session_id
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentIdentityRootSession
	for rows.Next() {
		var rec AgentIdentityRootSession
		if err := rows.Scan(&rec.AgentID, &rec.ClaimedRootKey, &rec.InstallHint, &rec.SessionID, &rec.DefaultRoot); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func formatAgentIdentityTime(t time.Time) string {
	return t.UTC().Format(agentIdentityTimeLayout)
}
