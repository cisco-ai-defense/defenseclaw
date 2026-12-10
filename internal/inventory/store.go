// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// InventoryStore is the durable companion to AIStateStore: where the
// JSON state file is the fast boot-time hydration source, this
// SQLite database is the queryable history of every scan.
//
// The store is intentionally additive -- the existing JSON state
// file remains the authoritative current snapshot, and this DB only
// records what was already validated and persisted. If the DB is
// unavailable (path inaccessible, disk full, schema mismatch), the
// service degrades gracefully: scans still complete, the in-memory
// view still works, and only history-dependent queries are
// disabled. See the InventoryStore-aware code in ai_discovery.go
// (`recordScanIfPossible`) for the degradation path.
//
// Schema layout:
//   - ai_scans             one row per scan (scan_id, scanned_at, totals)
//   - ai_signals           one row per (scan_id, fingerprint) for active rows
//   - ai_confidence_snapshots  per (scan_id, ecosystem, name) confidence row
//   - ai_components_v      view: dedup'd components rolled up across scans
type InventoryStore struct {
	db *sql.DB
	// path is the database file; retention compaction checks the free
	// space of its volume before rewriting the file.
	path string
	// vacuumRetryAfter (unix nanoseconds) holds off the one-time legacy
	// VACUUM after it failed, so a volume that cannot fit the rewrite is
	// not filled again on every sweep.
	vacuumRetryAfter atomic.Int64
	// closeOnce makes the documented idempotent Close contract explicit. A
	// discovery service normally closes the store when Run exits, while a
	// sidecar reload that rejects a prepared (never-run) service closes it from
	// the rollback path. Both paths may race with defensive cleanup without
	// closing the database pool more than once.
	closeOnce sync.Once
	closeErr  error
	// legacySchema keeps the file on secureClientInventorySchema and makes
	// the store write no table or column of a later schema.
	legacySchema bool

	sqliteBusyMu       sync.RWMutex
	sqliteBusyObserver SQLiteBusyObservabilityV8
}

// SQLiteBusyObservabilityV8 is implemented by the process-owned generated
// runtime adapter. Inventory never receives a telemetry provider or exporter.
type SQLiteBusyObservabilityV8 interface {
	RecordSQLiteBusyMetric(context.Context, string) error
}

func (s *InventoryStore) bindSQLiteBusyObservabilityV8(observer SQLiteBusyObservabilityV8) {
	if s == nil {
		return
	}
	s.sqliteBusyMu.Lock()
	s.sqliteBusyObserver = observer
	s.sqliteBusyMu.Unlock()
}

func (s *InventoryStore) sqliteBusyObservabilityV8() SQLiteBusyObservabilityV8 {
	if s == nil {
		return nil
	}
	s.sqliteBusyMu.RLock()
	observer := s.sqliteBusyObserver
	s.sqliteBusyMu.RUnlock()
	return observer
}

// inventoryPragmas mirrors the audit store hardening: every pragma
// is anchored in the DSN so it is replayed on every connection in
// the pool (db.Exec PRAGMA only mutates the connection that served
// it — a classic source of "the busy_timeout I set at boot doesn't
// apply anymore" surprises). See internal/audit/store.go for the
// per-setting rationale; the inventory DB benefits from the same
// WAL + busy_timeout + synchronous=NORMAL + mmap configuration
// because its writers (RecordScan transactions) can be lengthy.
//
// auto_vacuum(INCREMENTAL) comes first: SQLite only honours it before
// the first table exists, so a new database is created able to return
// pages freed by retention pruning to the filesystem (see
// CompactScanHistory). On an existing auto_vacuum=NONE database it is
// a no-op until the one-time VACUUM that converts the file.
const inventoryPragmas = "?_pragma=auto_vacuum(INCREMENTAL)" +
	"&_pragma=journal_mode(WAL)" +
	"&_pragma=busy_timeout(5000)" +
	"&_pragma=synchronous(NORMAL)" +
	"&_pragma=cache_size(-20000)" +
	"&_pragma=temp_store(MEMORY)" +
	"&_pragma=mmap_size(268435456)" +
	"&_pragma=foreign_keys(ON)"

// NewInventoryStore opens (or creates) the inventory database at
// dbPath. The file is created with restrictive permissions (mode
// 0600) on first creation -- the database can contain workspace
// hashes and, when StoreRawLocalPaths is enabled, raw filesystem
// paths.
func NewInventoryStore(dbPath string) (*InventoryStore, error) {
	return NewInventoryStoreForProfile(dbPath, false)
}

// secureClientInventorySchema is the inventory.db schema of 1.0.0. The Secure
// Client profile keeps it (issue #1092): its gateway does not migrate the
// file further and writes no later table or column, so 1.0.0 still reads it
// after a rollback. A store opened for any other profile migrates it then.
const secureClientInventorySchema = 3

// NewInventoryStoreForProfile is NewInventoryStore for the deployment
// profile: a Secure Client store stays on secureClientInventorySchema.
func NewInventoryStoreForProfile(dbPath string, secureClient bool) (*InventoryStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("inventory store: db path is required")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("inventory store: ensure parent dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath+inventoryPragmas)
	if err != nil {
		return nil, fmt.Errorf("inventory store: open db %s: %w", dbPath, err)
	}
	// Single-writer pool: SQLite serializes writers internally and
	// any extra pool connection just races for the same write lock
	// (surfacing as SQLITE_BUSY). Go's database/sql mutex
	// serializes callers cleanly when MaxOpenConns is 1.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	st := &InventoryStore{db: db, path: dbPath, legacySchema: secureClient}
	if err := st.init(); err != nil {
		st.Close() //nolint:errcheck
		return nil, err
	}
	// Tighten file permissions even if SQLite created the file with
	// the default umask. We do this after init so the file
	// definitely exists.
	if err := os.Chmod(dbPath, 0o600); err != nil && !os.IsNotExist(err) {
		// Permission failures here are not fatal: in some
		// environments (containers, read-only mounts) chmod is
		// disallowed. Log via stderr only so the operator is
		// aware.
		fmt.Fprintf(os.Stderr, "[inventory] could not chmod %s to 0600: %v\n", dbPath, err)
	}
	return st, nil
}

// Close releases the underlying connection pool. Idempotent.
func (s *InventoryStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// SQLite BUSY retry policy: see internal/audit/store.go for the
// matching wrapper. We deliberately keep the constants in lockstep
// so the two stores age identically. Application-level retry is the
// safety net layered on top of the DSN busy_timeout=5000 — even
// with the 5-second pragma wait, a busy storm can in theory
// outpace SQLite's internal waiter (see the `database is locked`
// reports that motivated this fix); the retry absorbs those.
const (
	sqliteRetryAttempts = 5
	sqliteRetryBaseMs   = 10
)

// sqliteCoded mirrors the structural interface used in
// internal/audit/store.go — the modernc.org/sqlite *Error type
// implements Code() int. errors.As on this shape lets us detect
// SQLITE_BUSY (5) / SQLITE_LOCKED (6) reliably even after
// fmt.Errorf("...: %w", err) wrapping.
type sqliteCoded interface {
	Code() int
}

const (
	sqliteCodeBusy   = 5
	sqliteCodeLocked = 6
)

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	var coded sqliteCoded
	if errors.As(err, &coded) {
		switch coded.Code() {
		case sqliteCodeBusy, sqliteCodeLocked:
			return true
		}
	}
	s := err.Error()
	return strings.Contains(s, "database is locked") ||
		strings.Contains(s, "SQLITE_BUSY") ||
		strings.Contains(s, "SQLITE_LOCKED")
}

// retryBusy runs fn up to sqliteRetryAttempts times with exponential
// backoff on BUSY. Each retry records a telemetry event so
// contention shows up on the same counter the audit store uses.
func retryBusy(ctx context.Context, op string, fn func() error) error {
	return retryBusyObserved(ctx, op, nil, fn)
}

func retryBusyObserved(
	ctx context.Context,
	op string,
	observer SQLiteBusyObservabilityV8,
	fn func() error,
) error {
	delay := time.Duration(sqliteRetryBaseMs) * time.Millisecond
	var err error
	for attempt := 0; attempt < sqliteRetryAttempts; attempt++ {
		err = fn()
		if !isSQLiteBusy(err) {
			return err
		}
		if observer != nil {
			_ = observer.RecordSQLiteBusyMetric(ctx, op)
		}
		if attempt == sqliteRetryAttempts-1 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
	return err
}

// execDB / queryDB / scanRow centralize the inventory writes onto the
// retry helper. They mirror the audit store helpers so contention
// metrics line up across both DBs.
func (s *InventoryStore) execDB(ctx context.Context, op, query string, args ...any) (sql.Result, error) {
	var res sql.Result
	err := retryBusyObserved(ctx, op, s.sqliteBusyObservabilityV8(), func() error {
		var execErr error
		res, execErr = s.db.ExecContext(ctx, query, args...)
		return execErr
	})
	return res, err
}

func (s *InventoryStore) queryDB(ctx context.Context, op, query string, args ...any) (*sql.Rows, error) {
	var rows *sql.Rows
	err := retryBusyObserved(ctx, op, s.sqliteBusyObservabilityV8(), func() error {
		var qErr error
		rows, qErr = s.db.QueryContext(ctx, query, args...)
		return qErr
	})
	return rows, err
}

// runInTx wraps fn in a transaction that is retried (whole-tx) on
// SQLITE_BUSY at BeginTx time. Once the tx is open, mid-tx BUSY is
// returned to fn so the caller's invariants are not corrupted by a
// silent partial replay.
func (s *InventoryStore) runInTx(ctx context.Context, op string, fn func(*sql.Tx) error) error {
	return retryBusyObserved(ctx, op, s.sqliteBusyObservabilityV8(), func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// inventoryMigrations is the ordered, append-only list of schema
// changes. Mirrors the audit store's pattern: never reorder or
// delete entries; only append. Each entry's `apply` runs inside a
// transaction with the schema_version bump.
var inventoryMigrations = []invMigration{
	{
		description: "v1: ai_scans + ai_signals + ai_confidence_snapshots + ai_components_v view",
		apply: func(ex invDBExecer) error {
			stmts := []string{
				`CREATE TABLE IF NOT EXISTS ai_scans (
					scan_id TEXT PRIMARY KEY,
					scanned_at DATETIME NOT NULL,
					duration_ms INTEGER NOT NULL,
					source TEXT NOT NULL,
					privacy_mode TEXT NOT NULL,
					result TEXT NOT NULL,
					total_signals INTEGER NOT NULL,
					active_signals INTEGER NOT NULL,
					files_scanned INTEGER NOT NULL
				)`,
				`CREATE INDEX IF NOT EXISTS idx_ai_scans_scanned_at ON ai_scans(scanned_at)`,
				`CREATE TABLE IF NOT EXISTS ai_signals (
					scan_id TEXT NOT NULL REFERENCES ai_scans(scan_id) ON DELETE CASCADE,
					fingerprint TEXT NOT NULL,
					signal_id TEXT NOT NULL,
					signature_id TEXT NOT NULL,
					name TEXT NOT NULL,
					vendor TEXT NOT NULL,
					product TEXT NOT NULL,
					category TEXT NOT NULL,
					detector TEXT NOT NULL,
					state TEXT NOT NULL,
					confidence REAL NOT NULL,
					component_ecosystem TEXT,
					component_name TEXT,
					component_framework TEXT,
					component_version TEXT,
					last_seen DATETIME NOT NULL,
					last_active_at DATETIME,
					evidence_json TEXT,
					runtime_json TEXT,
					PRIMARY KEY (scan_id, fingerprint)
				)`,
				`CREATE INDEX IF NOT EXISTS idx_ai_signals_component
					ON ai_signals(component_ecosystem, component_name)`,
				`CREATE INDEX IF NOT EXISTS idx_ai_signals_signature_id
					ON ai_signals(signature_id)`,
				`CREATE TABLE IF NOT EXISTS ai_confidence_snapshots (
					scan_id TEXT NOT NULL REFERENCES ai_scans(scan_id) ON DELETE CASCADE,
					ecosystem TEXT NOT NULL,
					name TEXT NOT NULL,
					identity_score REAL NOT NULL,
					identity_band TEXT NOT NULL,
					presence_score REAL NOT NULL,
					presence_band TEXT NOT NULL,
					policy_version INTEGER NOT NULL,
					detectors TEXT,
					factors_json TEXT,
					PRIMARY KEY (scan_id, ecosystem, name)
				)`,
				// View: roll signals + the most-recent confidence
				// snapshot per (ecosystem, name) into one row. The
				// gateway's components endpoint computes the rollup
				// in memory (see rollupComponents in
				// internal/gateway/ai_usage.go); this view exists
				// for ad-hoc operator queries against the SQLite
				// file (`sqlite3 inventory.db "select * from
				// ai_components_v"`).
				//
				// NOTE: the v1 view JOIN was case-sensitive and
				// dropped the score columns whenever the original
				// `Component.Ecosystem` casing didn't already match
				// the lowercased copy stored in
				// ai_confidence_snapshots (e.g. "PyPI" vs "pypi").
				// Migration v2 below drops + recreates the view
				// with LOWER() on both sides so existing operator
				// installs pick up the fix automatically.
				`CREATE VIEW IF NOT EXISTS ai_components_v AS
					SELECT
						s.component_ecosystem AS ecosystem,
						s.component_name      AS name,
						MAX(s.component_framework)         AS framework,
						MAX(s.component_version)           AS version,
						MAX(s.vendor)                      AS vendor,
						COUNT(*)                           AS install_count,
						MAX(s.last_seen)                   AS last_seen,
						MAX(s.last_active_at)              AS last_active_at,
						MAX(c.identity_score)              AS identity_score,
						MAX(c.identity_band)               AS identity_band,
						MAX(c.presence_score)              AS presence_score,
						MAX(c.presence_band)               AS presence_band,
						MAX(c.policy_version)              AS policy_version
					FROM ai_signals s
					LEFT JOIN ai_confidence_snapshots c
						ON c.ecosystem = s.component_ecosystem
						AND c.name      = s.component_name
						AND c.scan_id   = s.scan_id
					WHERE s.component_ecosystem IS NOT NULL
						AND s.component_name      IS NOT NULL
					GROUP BY s.component_ecosystem, s.component_name`,
			}
			for _, q := range stmts {
				if _, err := ex.Exec(q); err != nil {
					return fmt.Errorf("ai inventory: v1 migration: %w (stmt: %s)", err, firstLine(q))
				}
			}
			return nil
		},
	},
	{
		// v2 fixes the case-mismatch bug in the ai_components_v
		// view: ai_signals stores the original casing of
		// component_ecosystem (e.g. "PyPI") because RecordScan
		// inserts compEco verbatim, but ai_confidence_snapshots
		// stores the lowercased copy keyed off
		// strings.ToLower(...). The v1 JOIN compared raw columns,
		// so any ecosystem whose discovered casing wasn't already
		// lowercase silently lost its identity_score /
		// presence_score columns whenever an operator queried the
		// view directly via sqlite3. The view is not used by the
		// gateway code path (see comment on v1) so this is a
		// data-quality fix for ad-hoc inspection only, but the
		// fix is cheap and the failure mode (missing scores) is
		// hard to diagnose without it.
		description: "v2: rebuild ai_components_v with case-insensitive JOIN",
		apply: func(ex invDBExecer) error {
			stmts := []string{
				`DROP VIEW IF EXISTS ai_components_v`,
				`CREATE VIEW ai_components_v AS
					SELECT
						s.component_ecosystem AS ecosystem,
						s.component_name      AS name,
						MAX(s.component_framework)         AS framework,
						MAX(s.component_version)           AS version,
						MAX(s.vendor)                      AS vendor,
						COUNT(*)                           AS install_count,
						MAX(s.last_seen)                   AS last_seen,
						MAX(s.last_active_at)              AS last_active_at,
						MAX(c.identity_score)              AS identity_score,
						MAX(c.identity_band)               AS identity_band,
						MAX(c.presence_score)              AS presence_score,
						MAX(c.presence_band)               AS presence_band,
						MAX(c.policy_version)              AS policy_version
					FROM ai_signals s
					LEFT JOIN ai_confidence_snapshots c
						ON LOWER(c.ecosystem) = LOWER(s.component_ecosystem)
						AND LOWER(c.name)     = LOWER(s.component_name)
						AND c.scan_id         = s.scan_id
					WHERE s.component_ecosystem IS NOT NULL
						AND s.component_name      IS NOT NULL
					GROUP BY LOWER(s.component_ecosystem), LOWER(s.component_name)`,
			}
			for _, q := range stmts {
				if _, err := ex.Exec(q); err != nil {
					return fmt.Errorf("ai inventory: v2 migration: %w (stmt: %s)", err, firstLine(q))
				}
			}
			return nil
		},
	},
	{
		description: "v3: preserve local-model metadata in signal history",
		apply: func(ex invDBExecer) error {
			if _, err := ex.Exec(`ALTER TABLE ai_signals ADD COLUMN model_json TEXT`); err != nil {
				return fmt.Errorf("ai inventory: v3 migration: %w", err)
			}
			return nil
		},
	},
	{
		// v4 attributes signals to accounts and adds the IDE inventory
		// and the agent identity ledger. ide_installations and
		// ide_plugins hang off ai_scans like ai_signals, so retention
		// pruning (PruneScanHistory) bounds them through ON DELETE
		// CASCADE. agent_identities is one row per agent, not per scan;
		// PruneAgentIdentities bounds it by last_seen.
		description: "v4: signal accounts, IDE inventory, agent identities",
		apply: func(ex invDBExecer) error {
			stmts := []string{
				`ALTER TABLE ai_signals ADD COLUMN user_id TEXT`,
				`ALTER TABLE ai_signals ADD COLUMN user_name TEXT`,
				`CREATE TABLE IF NOT EXISTS ide_installations (
					scan_id TEXT NOT NULL REFERENCES ai_scans(scan_id) ON DELETE CASCADE,
					install_id TEXT NOT NULL,
					user_id TEXT,
					user_name TEXT,
					ide_family TEXT NOT NULL,
					ide_product TEXT NOT NULL,
					channel TEXT,
					remote_kind TEXT,
					version TEXT,
					path_hash TEXT,
					last_seen DATETIME NOT NULL,
					PRIMARY KEY (scan_id, install_id)
				)`,
				`CREATE INDEX IF NOT EXISTS idx_ide_installations_last_seen ON ide_installations(last_seen)`,
				`CREATE TABLE IF NOT EXISTS ide_plugins (
					scan_id TEXT NOT NULL REFERENCES ai_scans(scan_id) ON DELETE CASCADE,
					fingerprint TEXT NOT NULL,
					user_id TEXT,
					user_name TEXT,
					install_id TEXT NOT NULL,
					ide_product TEXT NOT NULL,
					plugin_id TEXT NOT NULL,
					display_name TEXT,
					publisher TEXT,
					version TEXT,
					enabled TEXT NOT NULL,
					enabled_source TEXT,
					scope TEXT,
					is_ai INTEGER NOT NULL DEFAULT 0,
					ai_signature_id TEXT,
					path_hash TEXT,
					installed_at DATETIME,
					last_seen DATETIME NOT NULL,
					PRIMARY KEY (scan_id, fingerprint)
				)`,
				`CREATE INDEX IF NOT EXISTS idx_ide_plugins_user_id ON ide_plugins(user_id)`,
				`CREATE INDEX IF NOT EXISTS idx_ide_plugins_plugin_id ON ide_plugins(plugin_id)`,
				`CREATE TABLE IF NOT EXISTS agent_identities (agent_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_name TEXT, connector TEXT NOT NULL, install_fp TEXT, machine_hash TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_session_id TEXT, sessions_seen INTEGER NOT NULL DEFAULT 0)`,
				`CREATE INDEX IF NOT EXISTS idx_agent_identities_last_seen ON agent_identities(last_seen DESC, agent_id)`,
				`CREATE INDEX IF NOT EXISTS idx_agent_identities_connector ON agent_identities(connector)`,
			}
			for _, q := range stmts {
				if _, err := ex.Exec(q); err != nil {
					return fmt.Errorf("ai inventory: v4 migration: %w (stmt: %s)", err, firstLine(q))
				}
			}
			return nil
		},
	},
	{
		description: "v5: mark every persisted IDE inventory, including empty snapshots",
		apply: func(ex invDBExecer) error {
			for _, q := range []string{
				`CREATE TABLE IF NOT EXISTS ide_inventory_snapshots (
					scan_id TEXT PRIMARY KEY REFERENCES ai_scans(scan_id) ON DELETE CASCADE
				)`,
				`INSERT OR IGNORE INTO ide_inventory_snapshots(scan_id)
				SELECT DISTINCT scan_id FROM ide_installations`,
			} {
				if _, err := ex.Exec(q); err != nil {
					return fmt.Errorf("ai inventory: v5 migration: %w", err)
				}
			}
			return nil
		},
	},
	{
		description: "v6: track the last sighting of each agent identity session",
		apply: func(ex invDBExecer) error {
			// v5 stores may have this table (created on first upsert) or may
			// not. Create the old shape first so the ALTER works in either case.
			for _, q := range []string{
				`CREATE TABLE IF NOT EXISTS agent_identity_sessions (
					agent_id TEXT NOT NULL, session_id TEXT NOT NULL, first_seen TEXT NOT NULL,
					PRIMARY KEY (agent_id, session_id)) WITHOUT ROWID`,
				`ALTER TABLE agent_identity_sessions ADD COLUMN last_seen TEXT NOT NULL DEFAULT ''`,
				`UPDATE agent_identity_sessions SET last_seen = first_seen`,
				`CREATE INDEX IF NOT EXISTS idx_agent_identity_sessions_last_seen
					ON agent_identity_sessions(last_seen)`,
			} {
				if _, err := ex.Exec(q); err != nil {
					return fmt.Errorf("ai inventory: v6 migration: %w", err)
				}
			}
			return nil
		},
	},
	{
		// v7 keeps the domains of the account each agent identity was last
		// seen for (useridentity.AccountDomains): one bare name in two
		// domains derives one agent ID from a uid handed from one to the
		// other, and a qualified --user filter told their rows apart by
		// nothing (review of GAP-1263). Rows written before, and by a build
		// rolled back to, keep none and are selected by their uid as before.
		description: "v7: record the account domains of each agent identity",
		apply: func(ex invDBExecer) error {
			if _, err := ex.Exec(`CREATE TABLE IF NOT EXISTS agent_identities (agent_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_name TEXT, connector TEXT NOT NULL, install_fp TEXT, machine_hash TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_session_id TEXT, sessions_seen INTEGER NOT NULL DEFAULT 0)`); err != nil {
				return fmt.Errorf("ai inventory: v7 migration: %w", err)
			}
			var present int
			if err := ex.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('agent_identities') WHERE name = 'user_domain'`).Scan(&present); err != nil {
				return fmt.Errorf("ai inventory: v7 migration: %w", err)
			}
			if present > 0 {
				return nil
			}
			if _, err := ex.Exec(`ALTER TABLE agent_identities ADD COLUMN user_domain TEXT`); err != nil {
				return fmt.Errorf("ai inventory: v7 migration: %w", err)
			}
			return nil
		},
	},
	{
		// v8 keeps the account token (account incarnation or listed record)
		// of the account each agent identity was last seen for: the domains
		// of two accounts of one uid can overlap (UPNs under one suffix), and
		// a row without either kept being read as the uid's holder's after
		// the uid moved (review of GAP-1263, loop 3). Rows written before,
		// and by a build rolled back to, keep none.
		description: "v8: record the account token of each agent identity",
		apply: func(ex invDBExecer) error {
			var present int
			if err := ex.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('agent_identities') WHERE name = 'user_incarnation'`).Scan(&present); err != nil {
				return fmt.Errorf("ai inventory: v8 migration: %w", err)
			}
			if present > 0 {
				return nil
			}
			if _, err := ex.Exec(`ALTER TABLE agent_identities ADD COLUMN user_incarnation TEXT`); err != nil {
				return fmt.Errorf("ai inventory: v8 migration: %w", err)
			}
			return nil
		},
	},
	{
		// v9 keeps the UPN of the account each agent identity was last seen
		// for and counts its sub-agent instances, so agent-identities names
		// both on every OS (rel-1-0-4 GAP-0596). Rows written before, and by
		// a build rolled back to, keep no UPN and count no sub-agents.
		description: "v9: record the UPN and the sub-agents of each agent identity",
		apply: func(ex invDBExecer) error {
			columns := []struct{ name, ddl string }{
				{"user_upn", `ALTER TABLE agent_identities ADD COLUMN user_upn TEXT`},
				{"subagents_seen", `ALTER TABLE agent_identities ADD COLUMN subagents_seen INTEGER NOT NULL DEFAULT 0`},
				{"last_subagent_id", `ALTER TABLE agent_identities ADD COLUMN last_subagent_id TEXT`},
			}
			for _, column := range columns {
				var present int
				if err := ex.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('agent_identities') WHERE name = ?`, column.name).Scan(&present); err != nil {
					return fmt.Errorf("ai inventory: v9 migration: %w", err)
				}
				if present > 0 {
					continue
				}
				if _, err := ex.Exec(column.ddl); err != nil {
					return fmt.Errorf("ai inventory: v9 migration: %w", err)
				}
			}
			return nil
		},
	},
	{
		// v10 stores claimed non-default config roots (such as CODEX_HOME or
		// CLAUDE_CONFIG_DIR) as separate rows beside the verified default root in
		// agent_identities, keeping agent_identities PRIMARY KEY (agent_id) intact
		// for 1.0.12 compatibility and rollback safety. Each claimed root tracks
		// its own sessions, last_seen and sub-agents, bounded to 8 per agent_id
		// with evicted roots counted in agent_identity_dropped_roots.
		description: "v10: record per-claimed-root agent identity rows and dropped root counts",
		apply: func(ex invDBExecer) error {
			stmts := []string{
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
			for _, ddl := range stmts {
				if _, err := ex.Exec(ddl); err != nil {
					return fmt.Errorf("ai inventory: v10 migration: %w", err)
				}
			}
			return nil
		},
	},
}

type invMigration struct {
	description string
	apply       func(ex invDBExecer) error
}

// invDBExecer is satisfied by both *sql.DB and *sql.Tx so migration
// bodies can run in either context.
type invDBExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

func (s *InventoryStore) init() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (
		version INTEGER PRIMARY KEY,
		applied_at DATETIME NOT NULL
	)`); err != nil {
		return fmt.Errorf("inventory store: create schema_version: %w", err)
	}
	current := 0
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&current); err != nil {
		return fmt.Errorf("inventory store: read schema version: %w", err)
	}
	target := len(inventoryMigrations)
	if s.legacySchema {
		target = secureClientInventorySchema
	}
	for i := current; i < target; i++ {
		ver := i + 1
		m := inventoryMigrations[i]
		if err := s.applyMigration(ver, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *InventoryStore) applyMigration(ver int, m invMigration) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("inventory store: begin migration %d: %w", ver, err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := m.apply(tx); err != nil {
		return fmt.Errorf("inventory store: migration %d (%s): %w", ver, m.description, err)
	}
	if _, err := tx.Exec(`INSERT INTO schema_version (version, applied_at) VALUES (?, ?)`,
		ver, time.Now().UTC()); err != nil {
		return fmt.Errorf("inventory store: record migration %d: %w", ver, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("inventory store: commit migration %d: %w", ver, err)
	}
	return nil
}

// SchemaVersion returns the highest applied migration number.
func (s *InventoryStore) SchemaVersion() (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	var v int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&v)
	return v, err
}

// RecordScan persists a complete scan + every active signal in it
// + computed confidence snapshots per (ecosystem, name). The whole
// thing runs in one transaction so the database always sees a
// consistent set of rows for any given scan_id.
//
// `params` is passed to ComputeComponentConfidence; callers should
// hand the same ConfidenceParams the rest of the gateway uses so
// the snapshots match the wire-time scoring.
//
// Errors are returned but should not be fatal to the caller -- the
// JSON state file is the authoritative source of the current
// snapshot; this database is purely additive history. The discovery
// service caller (`classifyAndPersist`) wraps this in a
// degraded-mode helper.
func (s *InventoryStore) RecordScan(ctx context.Context, report AIDiscoveryReport, params ConfidenceParams) error {
	if s == nil || s.db == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("inventory store: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO ai_scans
		(scan_id, scanned_at, duration_ms, source, privacy_mode, result,
		 total_signals, active_signals, files_scanned)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		report.Summary.ScanID,
		report.Summary.ScannedAt.UTC(),
		report.Summary.DurationMs,
		report.Summary.Source,
		report.Summary.PrivacyMode,
		report.Summary.Result,
		report.Summary.TotalSignals,
		report.Summary.ActiveSignals,
		report.Summary.FilesScanned,
	); err != nil {
		return fmt.Errorf("inventory store: insert scan: %w", err)
	}

	// Bucket signals by (ecosystem, name) on the way through so we
	// can compute one confidence snapshot per component without a
	// second pass over the data.
	type compKey struct{ ecosystem, name string }
	buckets := map[compKey][]AISignal{}

	for _, sig := range report.Signals {
		// Only persist active states (new, changed, seen). "gone"
		// signals are interesting for the report but we do not
		// want them participating in the dedup view -- the view
		// joins on the latest scan, and gone rows would skew it.
		if sig.State != AIStateNew && sig.State != AIStateChanged && sig.State != AIStateSeen {
			continue
		}

		evidenceJSON, err := json.Marshal(sig.Evidence)
		if err != nil {
			return fmt.Errorf("inventory store: marshal evidence for %s: %w", sig.SignalID, err)
		}
		var runtimeJSON []byte
		if sig.Runtime != nil {
			runtimeJSON, err = json.Marshal(sig.Runtime)
			if err != nil {
				return fmt.Errorf("inventory store: marshal runtime for %s: %w", sig.SignalID, err)
			}
		}
		var modelJSON []byte
		if sig.Model != nil {
			modelJSON, err = json.Marshal(sig.Model)
			if err != nil {
				return fmt.Errorf("inventory store: marshal model for %s: %w", sig.SignalID, err)
			}
		}

		var compEco, compName, compFw, compVer sql.NullString
		if sig.Component != nil {
			if sig.Component.Ecosystem != "" {
				compEco = sql.NullString{String: sig.Component.Ecosystem, Valid: true}
			}
			if sig.Component.Name != "" {
				compName = sql.NullString{String: sig.Component.Name, Valid: true}
			}
			if sig.Component.Framework != "" {
				compFw = sql.NullString{String: sig.Component.Framework, Valid: true}
			}
			if sig.Component.Version != "" {
				compVer = sql.NullString{String: sig.Component.Version, Valid: true}
			}
		}
		var lastActive sql.NullTime
		if sig.LastActiveAt != nil {
			lastActive = sql.NullTime{Time: *sig.LastActiveAt, Valid: true}
		}

		args := []any{
			report.Summary.ScanID,
			sig.Fingerprint,
			sig.SignalID,
			sig.SignatureID,
			sig.Name,
			sig.Vendor,
			sig.Product,
			sig.Category,
			sig.Detector,
			sig.State,
			sig.Confidence,
			compEco, compName, compFw, compVer,
			sig.LastSeen.UTC(),
			lastActive,
			string(evidenceJSON),
			nullStringFromBytes(runtimeJSON),
			nullStringFromBytes(modelJSON),
		}
		insert := `INSERT OR REPLACE INTO ai_signals
			(scan_id, fingerprint, signal_id, signature_id, name, vendor, product,
			 category, detector, state, confidence,
			 component_ecosystem, component_name, component_framework, component_version,
			 last_seen, last_active_at, evidence_json, runtime_json, model_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if !s.legacySchema {
			insert = `INSERT OR REPLACE INTO ai_signals
			(scan_id, fingerprint, signal_id, signature_id, name, vendor, product,
			 category, detector, state, confidence,
			 component_ecosystem, component_name, component_framework, component_version,
			 last_seen, last_active_at, evidence_json, runtime_json, model_json,
			 user_id, user_name)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
			args = append(args, nullString(sig.UserID), nullString(sig.UserName))
		}
		if _, err := tx.ExecContext(ctx, insert, args...); err != nil {
			return fmt.Errorf("inventory store: insert signal %s: %w", sig.SignalID, err)
		}

		if sig.Component != nil && sig.Component.Ecosystem != "" && sig.Component.Name != "" {
			k := compKey{
				ecosystem: strings.ToLower(sig.Component.Ecosystem),
				name:      strings.ToLower(sig.Component.Name),
			}
			buckets[k] = append(buckets[k], sig)
		}
	}

	// Compute one confidence snapshot per component bucket.
	now := report.Summary.ScannedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for k, signals := range buckets {
		conf := ComputeComponentConfidence(signals, now, params)
		factorsJSON, err := json.Marshal(struct {
			Identity []ConfidenceFactor `json:"identity"`
			Presence []ConfidenceFactor `json:"presence"`
		}{Identity: conf.IdentityFactors, Presence: conf.PresenceFactors})
		if err != nil {
			return fmt.Errorf("inventory store: marshal factors for %s/%s: %w", k.ecosystem, k.name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO ai_confidence_snapshots
			(scan_id, ecosystem, name, identity_score, identity_band,
			 presence_score, presence_band, policy_version, detectors, factors_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			report.Summary.ScanID,
			k.ecosystem, k.name,
			conf.IdentityScore, conf.IdentityBand,
			conf.PresenceScore, conf.PresenceBand,
			conf.PolicyVersion,
			strings.Join(conf.Detectors, ","),
			string(factorsJSON),
		); err != nil {
			return fmt.Errorf("inventory store: insert confidence snapshot %s/%s: %w", k.ecosystem, k.name, err)
		}
	}

	if inv := report.IDEInventory; inv != nil && inv.persist && !inv.Carried && !s.legacySchema {
		if err := recordIDEInventory(ctx, tx, report.Summary.ScanID, inv); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("inventory store: commit scan %s: %w", report.Summary.ScanID, err)
	}
	return nil
}

// recordIDEInventory writes a scan's IDE installations and plugins.
func recordIDEInventory(ctx context.Context, tx *sql.Tx, scanID string, inv *IDEInventory) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO ide_inventory_snapshots(scan_id) VALUES (?)`, scanID); err != nil {
		return fmt.Errorf("inventory store: mark ide inventory: %w", err)
	}
	for _, inst := range inv.Installations {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO ide_installations
			(scan_id, install_id, user_id, user_name, ide_family, ide_product,
			 channel, remote_kind, version, path_hash, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scanID, inst.InstallID, nullString(inst.UserID), nullString(inst.UserName),
			inst.Family, inst.Product, nullString(inst.Channel), nullString(inst.RemoteKind),
			nullString(inst.Version), nullString(inst.PathHash), inst.LastSeen.UTC(),
		); err != nil {
			return fmt.Errorf("inventory store: insert ide installation: %w", err)
		}
	}
	for _, p := range inv.Plugins {
		var installed sql.NullTime
		if p.InstalledAt != nil {
			installed = sql.NullTime{Time: p.InstalledAt.UTC(), Valid: true}
		}
		isAI := 0
		if p.IsAI {
			isAI = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO ide_plugins
			(scan_id, fingerprint, user_id, user_name, install_id, ide_product,
			 plugin_id, display_name, publisher, version, enabled, enabled_source,
			 scope, is_ai, ai_signature_id, path_hash, installed_at, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scanID, p.Fingerprint, nullString(p.UserID), nullString(p.UserName), p.InstallID, p.Product,
			p.PluginID, nullString(p.DisplayName), nullString(p.Publisher), nullString(p.Version),
			p.Enabled, nullString(p.EnabledSource), nullString(p.Scope), isAI,
			nullString(p.AISignatureID), nullString(p.PathHash), installed, p.LastSeen.UTC(),
		); err != nil {
			return fmt.Errorf("inventory store: insert ide plugin: %w", err)
		}
	}
	return nil
}

// LatestIDEPlugins returns the plugins of the most recently recorded IDE
// inventory.
func (s *InventoryStore) LatestIDEPlugins(ctx context.Context) ([]IDEPlugin, error) {
	if s == nil || s.db == nil || s.legacySchema {
		return nil, nil
	}
	rows, err := s.queryDB(ctx, "inventory_ide_plugins", `
		SELECT p.fingerprint, p.user_id, p.user_name, p.install_id, i.ide_family, p.ide_product,
		       p.plugin_id, p.display_name, p.publisher, p.version, p.enabled, p.enabled_source,
		       p.scope, p.is_ai, p.ai_signature_id, p.path_hash, p.installed_at, p.last_seen
		FROM ide_plugins p
		LEFT JOIN ide_installations i ON i.scan_id = p.scan_id AND i.install_id = p.install_id
		WHERE p.scan_id = (SELECT snap.scan_id FROM ide_inventory_snapshots snap
			JOIN ai_scans sc ON sc.scan_id = snap.scan_id
			ORDER BY sc.scanned_at DESC, snap.scan_id DESC LIMIT 1)`)
	if err != nil {
		return nil, fmt.Errorf("inventory store: list ide plugins: %w", err)
	}
	defer rows.Close()
	var out []IDEPlugin
	for rows.Next() {
		var (
			p                                                     IDEPlugin
			userID, userName, family, display, publisher, version sql.NullString
			source, scope, signature, pathHash                    sql.NullString
			isAI                                                  int
			installed                                             sql.NullTime
		)
		if err := rows.Scan(&p.Fingerprint, &userID, &userName, &p.InstallID, &family, &p.Product,
			&p.PluginID, &display, &publisher, &version, &p.Enabled, &source,
			&scope, &isAI, &signature, &pathHash, &installed, &p.LastSeen); err != nil {
			return nil, fmt.Errorf("inventory store: scan ide plugin: %w", err)
		}
		p.UserID, p.UserName, p.Family = userID.String, userName.String, family.String
		p.DisplayName, p.Publisher, p.Version = display.String, publisher.String, version.String
		p.EnabledSource, p.Scope, p.AISignatureID, p.PathHash = source.String, scope.String, signature.String, pathHash.String
		p.IsAI = isAI != 0
		if installed.Valid {
			t := installed.Time
			p.InstalledAt = &t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LatestIDEInventoryRecordedAt also works for an empty recorded inventory.
func (s *InventoryStore) LatestIDEInventoryRecordedAt(ctx context.Context) (time.Time, error) {
	if s == nil || s.db == nil || s.legacySchema {
		return time.Time{}, nil
	}
	var at time.Time
	err := s.db.QueryRowContext(ctx, `SELECT sc.scanned_at FROM ide_inventory_snapshots snap
		JOIN ai_scans sc ON sc.scan_id = snap.scan_id
		ORDER BY sc.scanned_at DESC, snap.scan_id DESC LIMIT 1`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return at, err
}

func nullString(value string) sql.NullString {
	if value == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: value, Valid: true}
}

// ComponentLocationRow is one row for the locations endpoint /
// `agent components show` table -- it answers "where on this box
// did we see this component?".
type ComponentLocationRow struct {
	Detector      string     `json:"detector"`
	State         string     `json:"state"`
	Basename      string     `json:"basename,omitempty"`
	PathHash      string     `json:"path_hash,omitempty"`
	WorkspaceHash string     `json:"workspace_hash,omitempty"`
	RawPath       string     `json:"raw_path,omitempty"`
	Quality       float64    `json:"quality,omitempty"`
	MatchKind     string     `json:"match_kind,omitempty"`
	LastSeen      time.Time  `json:"last_seen"`
	LastActiveAt  *time.Time `json:"last_active_at,omitempty"`
}

// ListComponentLocations returns every active location currently
// known for the given (ecosystem, name) component, drawn from the
// most-recent scan that contains it. RawPath is included only for explicitly
// local, trusted callers that pass includeRawPaths=true; gateway API callers
// always pass false.
func (s *InventoryStore) ListComponentLocations(ctx context.Context, ecosystem, name string, includeRawPaths bool) ([]ComponentLocationRow, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.queryDB(ctx, "inventory_locations", `
		SELECT s.detector, s.state, s.evidence_json, s.last_seen, s.last_active_at
		FROM ai_signals s
		WHERE LOWER(s.component_ecosystem) = LOWER(?)
		  AND LOWER(s.component_name) = LOWER(?)
		  AND s.scan_id = (
		    SELECT scan_id FROM ai_signals
		    WHERE LOWER(component_ecosystem) = LOWER(?)
		      AND LOWER(component_name) = LOWER(?)
		    ORDER BY last_seen DESC LIMIT 1
		  )
		ORDER BY s.last_seen DESC`,
		ecosystem, name, ecosystem, name,
	)
	if err != nil {
		return nil, fmt.Errorf("inventory store: list locations: %w", err)
	}
	defer rows.Close()
	out := []ComponentLocationRow{}
	for rows.Next() {
		var (
			detector     string
			state        string
			evidenceJSON sql.NullString
			lastSeen     time.Time
			lastActive   sql.NullTime
		)
		if err := rows.Scan(&detector, &state, &evidenceJSON, &lastSeen, &lastActive); err != nil {
			return nil, fmt.Errorf("inventory store: scan location: %w", err)
		}
		var evidence []AIEvidence
		if evidenceJSON.Valid && evidenceJSON.String != "" {
			if err := json.Unmarshal([]byte(evidenceJSON.String), &evidence); err != nil {
				continue // skip bad rows rather than failing the whole list
			}
		}
		var lastActivePtr *time.Time
		if lastActive.Valid {
			t := lastActive.Time
			lastActivePtr = &t
		}
		// One row per evidence entry so the renderer can show
		// "manifest evidence" and "process evidence" as separate
		// locations rather than a single row with both.
		if len(evidence) == 0 {
			out = append(out, ComponentLocationRow{
				Detector:     detector,
				State:        state,
				LastSeen:     lastSeen,
				LastActiveAt: lastActivePtr,
			})
			continue
		}
		for _, ev := range evidence {
			row := ComponentLocationRow{
				Detector:      detector,
				State:         state,
				Basename:      ev.Basename,
				PathHash:      ev.PathHash,
				WorkspaceHash: ev.WorkspaceHash,
				Quality:       ev.Quality,
				MatchKind:     ev.MatchKind,
				LastSeen:      lastSeen,
				LastActiveAt:  lastActivePtr,
			}
			if includeRawPaths {
				row.RawPath = ev.RawPath
			}
			out = append(out, row)
		}
	}
	return out, rows.Err()
}

// ComponentHistoryRow is a single point in the score history
// returned to `agent components history`.
type ComponentHistoryRow struct {
	ScanID        string    `json:"scan_id"`
	ScannedAt     time.Time `json:"scanned_at"`
	IdentityScore float64   `json:"identity_score"`
	IdentityBand  string    `json:"identity_band"`
	PresenceScore float64   `json:"presence_score"`
	PresenceBand  string    `json:"presence_band"`
	Detectors     string    `json:"detectors,omitempty"`
	PolicyVersion int       `json:"policy_version"`
}

// ComponentHistory returns up to `limit` (most-recent first)
// confidence snapshots for the given component. Used by `agent
// components history NAME`.
func (s *InventoryStore) ComponentHistory(ctx context.Context, ecosystem, name string, limit int) ([]ComponentHistoryRow, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	rows, err := s.queryDB(ctx, "inventory_history", `
		SELECT c.scan_id, sc.scanned_at, c.identity_score, c.identity_band,
		       c.presence_score, c.presence_band, c.detectors, c.policy_version
		FROM ai_confidence_snapshots c
		JOIN ai_scans sc ON sc.scan_id = c.scan_id
		WHERE LOWER(c.ecosystem) = LOWER(?)
		  AND LOWER(c.name)      = LOWER(?)
		ORDER BY sc.scanned_at DESC
		LIMIT ?`,
		ecosystem, name, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("inventory store: query history: %w", err)
	}
	defer rows.Close()
	out := []ComponentHistoryRow{}
	for rows.Next() {
		var r ComponentHistoryRow
		if err := rows.Scan(&r.ScanID, &r.ScannedAt, &r.IdentityScore, &r.IdentityBand,
			&r.PresenceScore, &r.PresenceBand, &r.Detectors, &r.PolicyVersion); err != nil {
			return nil, fmt.Errorf("inventory store: scan history row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// nullStringFromBytes converts a possibly-empty []byte into a
// sql.NullString so JSON-marshaled fields land as NULL when nothing
// is set.
func nullStringFromBytes(b []byte) sql.NullString {
	if len(b) == 0 {
		return sql.NullString{}
	}
	return sql.NullString{String: string(b), Valid: true}
}

// firstLine extracts the first non-empty line of a SQL statement
// for error context. Keeps multi-line CREATE TABLE strings from
// blowing up error messages.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 80 {
				return line[:80] + "…"
			}
			return line
		}
	}
	return ""
}
