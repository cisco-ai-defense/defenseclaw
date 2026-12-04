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

package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

type Event struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Actor     string    `json:"actor"`
	Details   string    `json:"details"`
	Severity  string    `json:"severity"`
	RunID     string    `json:"run_id,omitempty"`
	TraceID   string    `json:"trace_id,omitempty"`
	SpanID    string    `json:"span_id,omitempty"`
	// RequestID is the per-request correlation key minted at the
	// top of every proxy path. Populated in Phase 5 via the
	// gateway context threading; older call sites may leave it
	// empty, in which case the column stays NULL in SQLite.
	RequestID string `json:"request_id,omitempty"`

	// SessionID ties every event produced during a single
	// OpenClaw agent session (derived from the WebSocket
	// sessionKey or from the guardrail-proxy conversation id)
	// so downstream consumers can fold tool-call, approval,
	// and verdict events into one row per session.
	SessionID string `json:"session_id,omitempty"`

	// EvaluationID / ScanID / FindingOccurrenceID are canonical v8 join keys.
	// They remain optional on ordinary audit actions and are populated together
	// for runtime inspection summaries/findings so logs, metrics, forensic rows,
	// and traces can be joined without parsing the event body.
	EvaluationID        string `json:"evaluation_id,omitempty"`
	ScanID              string `json:"scan_id,omitempty"`
	FindingOccurrenceID string `json:"finding_occurrence_id,omitempty"`

	// TurnID identifies a single agent turn inside a session. It is
	// currently sink-only for audit events; gatewaylog events persist it
	// directly in the canonical JSON envelope.
	TurnID string `json:"turn_id,omitempty"`

	// AgentName is the logical name of the agent producing the
	// event (e.g. "openclaw", "nemoclaw", or a caller-supplied
	// name from the incoming stream envelope). Falls back to
	// cfg.Claw.Mode at the router boundary when the stream does
	// not supply one.
	AgentName string `json:"agent_name,omitempty"`

	// AgentInstanceID identifies a single agent SESSION (v7 clean
	// break from v6). It is populated when the event has session
	// anchoring — i.e. deterministic hash of the session key so
	// multi-turn conversations cluster correctly. For events with
	// no session context (watcher admission, operator mutations,
	// scanner results fired outside a request), this stays empty.
	// The process-scoped identifier lives on SidecarInstanceID.
	AgentInstanceID string `json:"agent_instance_id,omitempty"`

	// PolicyID is the identifier of the policy that produced the
	// verdict / enforcement decision recorded by this event.
	// Required by downstream Splunk dashboards (see
	// splunk/apps/defenseclaw_local_mode/default/macros.conf)
	// which previously defaulted to "(none)" for every row.
	PolicyID string `json:"policy_id,omitempty"`

	// DestinationApp is the upstream system the event targets.
	// For tool events this is the tool provider (builtin |
	// mcp:<server> | skill:<key>); for LLM events this is the
	// gen_ai.system identifier (openai | anthropic | …).
	DestinationApp string `json:"destination_app,omitempty"`

	// ToolName / ToolID are populated on tool-runtime and
	// approval-flow events so /v1/agentwatch/summary can render
	// top_tools without re-parsing Details strings.
	ToolName string `json:"tool_name,omitempty"`
	ToolID   string `json:"tool_id,omitempty"`

	// v7 provenance + identity (SQLite columns from migration 10).
	SchemaVersion     int    `json:"schema_version,omitempty"`
	ContentHash       string `json:"content_hash,omitempty"`
	Generation        uint64 `json:"generation,omitempty"`
	BinaryVersion     string `json:"binary_version,omitempty"`
	AgentID           string `json:"agent_id,omitempty"`
	SidecarInstanceID string `json:"sidecar_instance_id,omitempty"`

	// Multi-connector identity + per-turn / enforcement fields
	// (SQLite columns from migration 16). All optional and additive —
	// older rows leave the columns NULL, and non-hook events (admin
	// mutations, scanner results) simply don't populate them.
	//
	//   - Connector: the hook connector that produced this event
	//     (codex, claudecode, antigravity, ...), recovered from the
	//     request context. Empty for proxy / non-connector events.
	//   - StepIdx: 1-indexed turn counter within a session_id. All hook
	//     events emitted during the same agent turn share one StepIdx;
	//     a new turn increments it. Zero means "not turn-anchored".
	//   - Enforced: true when the guardrail decision was actually
	//     enforced (blocked), as opposed to observe-mode would-block.
	//   - RulePackDir: the effective rule-pack directory the verdict was
	//     evaluated against (per-connector override or global).
	Connector   string `json:"connector,omitempty"`
	StepIdx     int    `json:"step_idx,omitempty"`
	Enforced    bool   `json:"enforced,omitempty"`
	RulePackDir string `json:"rule_pack_dir,omitempty"`
	// RulePackDirInEnvelope marks a Secure Client hook row, whose directory
	// rides in the structured envelope and the raw column as on main, not in
	// a path-class record field (issue #1092).
	RulePackDirInEnvelope bool `json:"-"`
	// SemanticEventID, LogicalEventID and ConnectorInstanceID name the
	// correlation event of a hook failure report row: the row of a call
	// whose audit write failed pairs with the hook_decision record of that
	// call, so readers count the call once (#1384). Empty on every other
	// row, whose runtime takes them from the context envelope.
	SemanticEventID     string `json:"-"`
	LogicalEventID      string `json:"-"`
	ConnectorInstanceID string `json:"-"`

	// WorkspaceHostPaths are the folders connected to the Claude Cowork
	// session of a claudecode hook row. There is no SQLite column: the
	// compatibility record carries them in its v8 body as a path-class
	// field, so a profile that hashes or removes paths reaches them.
	WorkspaceHostPaths []string `json:"-"`

	// SandboxID and SandboxName attribute an event to the OpenShell
	// sandbox whose request produced it. They are filled from the
	// correlation envelope, which takes them only from the authenticated
	// sandbox binding, and are empty for host traffic. There is no
	// dedicated SQLite column: generic (compatibility) records carry them
	// in their v8 body, so every sink that receives the record sees them.
	SandboxID   string `json:"sandbox_id,omitempty"`
	SandboxName string `json:"sandbox_name,omitempty"`

	// Structured carries sanitized machine-readable data for sink fanout
	// AND is persisted verbatim in the SQLite audit_events.structured_json
	// column (see migration 14). Downstream queries — the Alerts counter
	// via connector-hook severity, the alert-acknowledgement projection —
	// key off this durable column.
	Structured map[string]any `json:"structured,omitempty"`

	// RedactionEnabled carries the cloud-controlled per-inspection
	// redaction directive (Cisco AI Defense is_redaction_enabled) so the
	// audit-mirror sanitization path can honor a per-inspection "store
	// raw" / "force redact" decision instead of only the global config.
	// Tri-state: nil = no directive (honor local config), true = force
	// redact, false = store raw. In-process control metadata only —
	// never serialized (json:"-").
	RedactionEnabled *bool `json:"-"`
}

// ActionState tracks enforcement state across three independent dimensions.
type ActionState struct {
	File    string `json:"file,omitempty"`    // "quarantine" or "" (none)
	Runtime string `json:"runtime,omitempty"` // "disable" or "" (enable)
	Install string `json:"install,omitempty"` // "block", "allow", or "" (none)
}

func (a ActionState) IsEmpty() bool {
	return a.File == "" && a.Runtime == "" && a.Install == ""
}

func (a ActionState) Summary() string {
	var parts []string
	if a.Install == "block" {
		parts = append(parts, "blocked")
	}
	if a.Install == "allow" {
		parts = append(parts, "allowed")
	}
	if a.File == "quarantine" {
		parts = append(parts, "quarantined")
	}
	if a.Runtime == "disable" {
		parts = append(parts, "disabled")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

// AccountMCPActionType is the target type of the actions rows that hold the
// admission decision of an enrolled account MCP server. A server name is free
// text, so these rows live under their own type rather than beside the rows
// of account-less servers, which could otherwise share a row with them.
const AccountMCPActionType = "mcp-account"

// ActionEntry is the unified record for all enforcement actions on a target.
type ActionEntry struct {
	ID         string      `json:"id"`
	TargetType string      `json:"target_type"`
	TargetName string      `json:"target_name"`
	SourcePath string      `json:"source_path,omitempty"`
	Actions    ActionState `json:"actions"`
	Reason     string      `json:"reason"`
	UpdatedAt  time.Time   `json:"updated_at"`
	// Connector scopes the entry (SK-4). "" means the entry is global — it
	// applies to every connector. A non-empty value (e.g. "hermes") scopes
	// the action to one connector. The actions table is unique on
	// (target_type, target_name, connector), so a target can carry one global
	// entry plus one entry per connector. Mirrors ActionEntry.connector in
	// cli/defenseclaw/models.py.
	Connector string `json:"connector,omitempty"`
	// RuntimeSource is the event path whose admission recorded the runtime
	// disable, written in the same statement (SetRuntimeDisableForConnector).
	// Any other runtime write or clear drops it, and releases before 1.0.9
	// never wrote it, so it is the provenance of the current runtime value.
	RuntimeSource string `json:"-"`
}

type Store struct {
	db *sql.DB
	// readDB serves point-in-time queries outside Secure Client. The
	// writer remains a single connection for ordered durable transactions.
	readDB      *sql.DB
	dbPath      string
	dbPathGuard *preparedAuditDatabasePath

	// secureClientSchema keeps the tables, columns and indexes main creates
	// (WithSecureClientSchema).
	secureClientSchema bool
	// migrationTimeout, when over 0, bounds each schema migration (tests);
	// see startMigration for the default.
	migrationTimeout time.Duration
	// pageCacheKiB, when over 0, replaces the 20 MB page cache of every
	// connection, and noReadPool keeps the reads on the writer
	// (WithSmallFootprint).
	pageCacheKiB int
	noReadPool   bool
	// hookLoneTracked: the store keeps audit_hook_lone (ensureHookLoneTracking).
	hookLoneTracked bool

	// fieldClassSets: rows name their field class set (field_class_sets.go);
	// fieldClassSetCount is the number of sets, for the table bound.
	fieldClassSets     atomic.Bool
	fieldClassSetCount atomic.Int64

	// prepared holds the repeated hook-call inserts, prepared once the store
	// is ready (prepareStatements).
	prepared atomic.Pointer[map[string]*sql.Stmt]

	// lifecycleMu serializes initialization/close and lets mandatory v8
	// event-history transactions pin a ready store until commit or rollback.
	lifecycleMu sync.RWMutex
	ready       atomic.Bool
	closed      bool
	// toolChainRootTablesReady is set once the root-scope chain tables exist
	// (tool_chain_root.go); they are created on first use, not by a migration.
	toolChainRootTablesReady atomic.Bool
	// findingsRetentionInstant is set once scan_findings has its
	// retention_timestamp_unix_nano column (the retention migration only adds
	// it), so a hook's correlation read stops asking the schema for it on the
	// store's one connection on every call (rel-1-0-6 GAP-0152).
	findingsRetentionInstant atomic.Bool

	// checkpointDB is a second connection used only for PASSIVE WAL
	// checkpoints. It is opened on first use and closed with the store.
	checkpointMu sync.Mutex
	checkpointDB *sql.DB
	// durableDB is the synchronous=FULL connection of a Secure Client
	// store that makes committed writes power-loss durable
	// (SyncCommittedWrites). It is opened on first use under checkpointMu
	// and closed with the store; other stores have none (durableBatchConn).
	durableDB *sql.DB
	// walGuardMu guards the checkpoint connection's data_version as of the
	// previous WAL guard pass (CheckpointWALIfLarge).
	walGuardMu      sync.Mutex
	walGuardSeen    bool
	walGuardVersion int64
	// walBoundedMisses counts the bounded catch-ups in a row that gave the
	// writer back before the log restarted (boundedCatchUpPolicy). Guarded
	// by walGuardMu.
	walBoundedMisses int
	// walCappedHolds counts the bounded catch-ups whose hold reached its cap
	// since the log last restarted or was last under the limit, and
	// walHoldResume is when the next one may take the writer again
	// (walHoldBackoff). Only a restart or a log back under the limit resets
	// it; which other passes add to it is noteWALGuardPass's comment.
	// Guarded by walGuardMu.
	walCappedHolds int
	walHoldResume  time.Time
	// walPressure is true while the last WAL guard pass left the log over
	// its limit; background writers wait for it (awaitWALHeadroom).
	walPressure atomic.Bool
	// fullAlert is the one "ALERT audit_store_full" signal of a store whose
	// volume is full, whichever write hits it (NoteWriteError).
	fullAlert storeFullAlert

	// plannerStatsRows is the history size at the last ANALYZE
	// (RefreshPlannerStatistics).
	plannerStatsRows atomic.Int64
	// plannerStatsComplete is set once this process has checked that every
	// planner statistics target of the history has its statistics.
	plannerStatsComplete atomic.Bool
	// plannerStatsNext is the target a full ANALYZE pass that yielded to
	// the hooks goes on from (RefreshPlannerStatistics).
	plannerStatsNext atomic.Int64
	// observationGroup groups concurrent correlation observation writes
	// into one transaction (CorrelationRepository.RecordObservations).
	observationGroup writeGroup
	// connectorInstances holds the connector instances this store resolved
	// (connectorInstanceKey -> ConnectorInstance), so a hook call whose
	// instance needs no change does not take the store's one connection to
	// read it again (rel-1-0-6 GAP-0381). Only this store writes the table
	// (resolveConnectorInstance, UpsertConnectorInstance); an upsert and a
	// failed occurrence forget every entry.
	connectorInstances sync.Map
	// callGroup groups the flushes of concurrent hook calls' write batches
	// into one transaction (CallWriteBatch).
	callGroup writeGroup
	// durableGroup groups the commits of concurrent writes to the synchronous=FULL
	// connection into one transaction and one flush (durableGrouped).
	durableGroup writeGroup
	// writeBaton orders the write transactions of the store (writeBaton).
	writeBaton writeBaton
	// dirSyncedWAL is the write-ahead log file whose directory entry the last
	// folder flush of the durable connection covered (syncDurableDir).
	dirSyncMu    sync.Mutex
	dirSyncedWAL os.FileInfo
	// hookJournalReady is set once this store created the hook delivery
	// journal table, so later inserts skip the CREATE TABLE (#1384).
	hookJournalReady atomic.Bool

	sqliteBusyMu       sync.RWMutex
	sqliteBusyObserver SQLiteBusyObservabilityV8
	// lockWait stops the waits on a write lock another process holds
	// (GAP-1021).
	lockWait writeLockWait

	// progress receives the one-line notes Init writes while it applies
	// migrations. nil means os.Stderr, which is gateway.log in the daemon.
	progress io.Writer

	// findingLifecycleMu serializes the one mutable state projection and its
	// process-local up/down-counter baselines. SQLite serializes these writers
	// too, but owning the boundary here also keeps concurrent first scans from
	// publishing two current-state baselines after a runtime restart/reload.
	findingLifecycleMu      sync.Mutex
	findingGaugeInitialized map[string]struct{}
}

// SetMigrationProgress sends the notes Init writes while it applies
// migrations ("[audit] applying migration N: ...") to w instead of stderr.
// The daemon keeps stderr, which is its time-stamped gateway.log; the
// launcher and one-shot commands pass io.Discard, so an upgrade's installer
// output does not carry an internal description per migration (GAP-0153).
// Call it before Init.
func (s *Store) SetMigrationProgress(w io.Writer) {
	s.progress = w
}

func (s *Store) migrationProgress() io.Writer {
	if s.progress != nil {
		return s.progress
	}
	return os.Stderr
}

// SQLiteBusyObservabilityV8 is the generated metric capability used by audit,
// judge-body, and inventory SQLite retry loops. Stores never receive an OTel
// provider or exporter; the observer selects the exact generated family and
// the central runtime owns collection and destination routing.
type SQLiteBusyObservabilityV8 interface {
	RecordSQLiteBusyMetric(context.Context, string) error
}

// BindSQLiteBusyObservabilityV8 publishes or detaches the canonical observer.
func (s *Store) BindSQLiteBusyObservabilityV8(observer SQLiteBusyObservabilityV8) {
	if s == nil {
		return
	}
	s.sqliteBusyMu.Lock()
	s.sqliteBusyObserver = observer
	s.sqliteBusyMu.Unlock()
}

func (s *Store) sqliteBusyObservabilityV8() SQLiteBusyObservabilityV8 {
	if s == nil {
		return nil
	}
	s.sqliteBusyMu.RLock()
	observer := s.sqliteBusyObserver
	s.sqliteBusyMu.RUnlock()
	if observer == nil {
		return nil
	}
	return storeBusyObserver{store: s, inner: observer}
}

// groupedTxBusyObservabilityV8 is the busy observer of a grouped transaction
// (runGroupedTx). Its caller leads a writeGroup until the batch is handed
// on, and the busy metric records correlation observations and event-history
// rows through the same groups: reported in line, the report joined the
// group its own caller leads and waited for itself, every later audit write
// queued behind it, and a managed gateway answered no hook until a restart
// (rel-1-0-5 GAP-0027). It reports in the background, bounded, as a busy
// statement of an open transaction does.
func (s *Store) groupedTxBusyObservabilityV8() SQLiteBusyObservabilityV8 {
	observer, ok := s.sqliteBusyObservabilityV8().(storeBusyObserver)
	if !ok {
		return nil
	}
	observer.detached = true
	return observer
}

// auditPragmas is the pragma set applied to every connection in the
// audit store's pool via the DSN query string. Putting them in the
// DSN (as opposed to db.Exec at startup) is critical: PRAGMA
// statements run via db.Exec only mutate the *connection* that
// happened to serve them, but Go's database/sql pool can open new
// connections at any time. With the DSN form, modernc.org/sqlite
// replays the pragmas on every fresh connection so busy_timeout and
// synchronous stay consistent across the pool.
//
// Settings explained:
//   - journal_mode=WAL          enables write-ahead logging so readers
//     and writers do not block each other.
//   - busy_timeout=750          SQLite waits up to 0.75 seconds before
//     returning SQLITE_BUSY, absorbing the
//     vast majority of write contention
//     (auditBusyTimeoutMillis, writeLockWait).
//   - wal_autocheckpoint=0      disables SQLite's connection-local commit
//     hook. DefenseClaw copies the log on a dedicated checkpoint connection
//     (the WAL guard, health and retention maintenance); running a checkpoint from
//     inside a commit can race a retiring sidecar process over the shared WAL
//     mapping and terminate the gateway with SIGBUS.
//   - journal_size_limit=64MiB  cuts the WAL file back to 64 MiB when a
//     writer restarts the log, so a burst does not keep its disk space
//     (rel-1-0-2:GAP-0709; see CheckpointWALIfLarge).
//   - synchronous=NORMAL        the sweet spot for WAL: durable
//     across crashes (loses only the last
//     transaction on power loss) while ~3x
//     faster than the FULL default.
//   - cache_size=-20000         negative => kilobytes; ~20 MB of
//     in-memory page cache per connection.
//   - temp_store=MEMORY         spill temp tables to RAM instead of
//     disk; eliminates a common contention
//     source on writes that allocate temp.
//   - mmap_size=0               never map audit.db into the process; pages
//     are read into the page cache above (auditMmapSizeBytes). Secure
//     Client keeps main's 256 MiB map (secureClientMmapSizeBytes).
//   - foreign_keys=ON           defenseclaw relies on the FK between
//     findings and scan_results; turning
//     this off at the DSN level would be a
//     silent correctness regression.
type auditIntegerPragma struct {
	name     string
	dsnValue string
	want     int64
}

var auditMandatoryIntegerPragmas = [...]auditIntegerPragma{
	{name: "busy_timeout", dsnValue: strconv.Itoa(auditBusyTimeoutMillis), want: auditBusyTimeoutMillis},
	{name: "wal_autocheckpoint", dsnValue: "0", want: 0},
	{name: "journal_size_limit", dsnValue: strconv.Itoa(auditWALJournalSizeLimitBytes), want: auditWALJournalSizeLimitBytes},
	{name: "synchronous", dsnValue: "NORMAL", want: 1},
	{name: "cache_size", dsnValue: "-20000", want: -20000},
	{name: "temp_store", dsnValue: "MEMORY", want: 2},
	{name: "foreign_keys", dsnValue: "ON", want: 1},
}

var (
	auditPragmas = buildAuditPragmas(auditMmapSizeBytes)
	// secureClientAuditPragmas keep main's memory map on a Secure Client host
	// (#1092): 256 MiB, 0 on Windows (secureClientMmapSizeBytes).
	secureClientAuditPragmas = buildAuditPragmas(secureClientMmapSizeBytes())
)

// auditPragmasFor is the pragma set of a store's connections.
func auditPragmasFor(secureClient bool) string {
	if secureClient {
		return secureClientAuditPragmas
	}
	return auditPragmas
}

func buildAuditPragmas(mmapSize int64) string {
	var result strings.Builder
	result.WriteString("?_pragma=journal_mode(WAL)")
	for _, pragma := range auditMandatoryIntegerPragmas {
		fmt.Fprintf(&result, "&_pragma=%s(%s)", pragma.name, pragma.dsnValue)
	}
	fmt.Fprintf(&result, "&_pragma=mmap_size(%d)", mmapSize)
	return result.String()
}

// auditMmapSizeBytes is the mmap_size of every audit connection outside
// Secure Client: 0, so audit.db is never mapped into the gateway.
//
// Windows: a FlushFileBuffers of the memory-mapped audit.db cost about as much
// with a few dirty pages as with many and grew with the database: 120 ms at
// about 100 MB and 500 ms at 1.2 GB under a 10 calls/s hook flood, while the
// same sync of the WAL file, which SQLite does not map, took about 10 ms at
// 30 GB. The checkpoint that lets SQLite restart the log ends with that
// database sync, so it never fit in the WAL guard's hold of the writer, the
// log was never restarted and the WAL file grew past 12 GB (rel-1-0-3
// GAP-0247, GAP-0136).
//
// Linux and macOS: the 256 MiB map they had kept every page a connection read
// through it resident in the gateway. The startup quick_check read the whole
// store that way, and on Linux the kernel maps whole page-cache folios on a
// fault, so the gateway's RSS grew with the store about 1 MiB per MiB up to
// the map size: 215, 243 and 264 MiB on a 30, 57 and 85 MB store on macOS,
// 198, 224 and 251 MiB on a 27, 53 and 79 MB store on Linux (rel-1-0-6
// GAP-0327). Without the map, the same 80 MB store on Linux idled at 195
// instead of 272 MiB, with hook latency the same or lower (idle p50 55 against
// 56-57 ms, p95 61-63 against 66-76 ms, burst-32 p95 671-701 against
// 676-707 ms). The page cache the pragmas set (cache_size) bounds what a
// connection keeps.
const auditMmapSizeBytes = 0

// secureClientMmapSizeBytes is main's mmap_size, which a Secure Client host
// keeps (#1092): 256 MiB, and 0 on Windows (rel-1-0-3 GAP-0247, above).
func secureClientMmapSizeBytes() int64 {
	if runtime.GOOS == "windows" {
		return 0
	}
	return 256 << 20
}

// openSQLiteWithPragmas opens a SQLite connection with the audit-tier hardening
// applied (DSN pragmas + a single-connection pool). NewStore,
// JudgeBodyStore, and maintenance connections share these settings.
//
// Pool sizing: SQLite serializes writers internally. The Store's main pool
// has one connection; selected point reads use a separate read-only WAL
// pool once the store is ready.
func openSQLiteWithPragmas(dbPath, pragmas string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbPath+pragmas)
	if err != nil {
		return nil, fmt.Errorf("audit: open db %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	return db, nil
}

func NewStore(dbPath string, opts ...StoreOption) (*Store, error) {
	return newStoreWithHooks(dbPath, auditDBPathHooks{}, opts...)
}

func newStoreWithHooks(dbPath string, hooks auditDBPathHooks, opts ...StoreOption) (*Store, error) {
	hooks.secureClient = secureClientStoreOptions(opts)
	hooks.pageCacheKiB = pageCacheStoreOption(opts)
	db, identity, pathGuard, err := openHardenedAuditSQLiteWithIdentity(dbPath, hooks)
	if err != nil {
		return nil, err
	}
	store := &Store{db: db, dbPath: identity, dbPathGuard: pathGuard}
	for _, opt := range opts {
		opt(store)
	}
	return store, nil
}

// StoreOption configures a Store when it is opened.
type StoreOption func(*Store)

// StoreOptions are the options a store of the same deployment opens with
// (WithSecureClientSchema), for a store opened beside this one.
func (s *Store) StoreOptions() []StoreOption {
	if s != nil && s.secureClientSchema {
		return []StoreOption{WithSecureClientSchema()}
	}
	return nil
}

// SecureClientSchema reports whether this store uses the Secure Client layout.
func (s *Store) SecureClientSchema() bool {
	return s != nil && s.secureClientSchema
}

// WithSecureClientSchema keeps audit.db identical to main's on a Secure
// Client host: the indexes no query reads stay (#1092, GAP-0253). Every
// opener on such a host sets it.
func WithSecureClientSchema() StoreOption {
	return func(s *Store) { s.secureClientSchema = true }
}

// SmallFootprintPageCacheKiB is the page cache of each connection of a
// WithSmallFootprint store.
const SmallFootprintPageCacheKiB = 512

// WithSmallFootprint opens a store one of many in a process keeps open: the
// Substrate leader's per-actor chain stores (up to chainstate's
// MaxOpenStores at once). Each connection gets a SmallFootprintPageCacheKiB
// page cache instead of 20 MB, and the reads stay on the writer instead of
// a 4-connection read pool. The cache lives outside the Go heap and fills
// as the store grows: with the gateway's settings every actor's store held
// up to 5 x 20 MB, about 90 KiB more leader memory per audited tool call
// and never given back (substrate-1 GAP-0404).
func WithSmallFootprint() StoreOption {
	return func(s *Store) { s.pageCacheKiB, s.noReadPool = SmallFootprintPageCacheKiB, true }
}

func pageCacheStoreOption(opts []StoreOption) int {
	var probe Store
	for _, opt := range opts {
		opt(&probe)
	}
	return probe.pageCacheKiB
}

// auditCacheSizeDSN is the page cache pragma of the DSNs below.
const auditCacheSizeDSN = "cache_size(-20000)"

// withPageCache is pragmas with a page cache of kib KiB per connection
// (0 keeps the 20 MB of auditMandatoryIntegerPragmas).
func withPageCache(pragmas string, kib int) string {
	if kib <= 0 {
		return pragmas
	}
	return strings.Replace(pragmas, auditCacheSizeDSN, fmt.Sprintf("cache_size(-%d)", kib), 1)
}

// pragmas is the pragma set of this store's writer-mode connections.
func (s *Store) pragmas() string {
	return withPageCache(auditPragmasFor(s.secureClientSchema), s.pageCacheKiB)
}

// sqliteCoded is the structural interface implemented by the
// modernc.org/sqlite *Error type (Code() int returns the underlying
// SQLite result code). We match on it via errors.As so the
// detection survives error-wrapping (fmt.Errorf("...: %w", err))
// and stays decoupled from the concrete driver type.
type sqliteCoded interface {
	Code() int
}

// SQLite result codes we treat as "transient contention; safe to
// retry". Values mirror modernc.org/sqlite/lib (SQLITE_BUSY = 5,
// SQLITE_LOCKED = 6). Hard-coded here to avoid pulling the driver
// into a typed import that the rest of the package doesn't need.
const (
	sqliteCodeBusy   = 5
	sqliteCodeLocked = 6
)

// isSQLiteBusy reports whether err signals transient SQLite write
// contention. We check the driver's result code first (the
// authoritative source) and fall back to a substring match so the
// detection stays robust against driver versions that surface BUSY
// only in the rendered message (older modernc releases, or third-
// party drivers that wrap errors before returning them).
func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	var coded sqliteCoded
	if errors.As(err, &coded) {
		// Extended codes retain the primary result in their low byte.
		// SQLITE_BUSY_SNAPSHOT (517) needs a new transaction, not a retry
		// of the failed statement inside its stale read snapshot.
		switch coded.Code() & 0xff {
		case sqliteCodeBusy, sqliteCodeLocked:
			return true
		}
	}
	// Sanitizing wrappers intentionally hide driver diagnostics from callers.
	// Walk the bounded unwrap chain for message-only legacy drivers so privacy
	// wrappers do not accidentally disable contention retries.
	current := err
	for depth := 0; current != nil && depth < 32; depth++ {
		message := strings.ToLower(current.Error())
		if strings.Contains(message, "database is locked") ||
			strings.Contains(message, "sqlite_busy") ||
			strings.Contains(message, "sqlite_locked") {
			return true
		}
		next := errors.Unwrap(current)
		if next == current {
			break
		}
		current = next
	}
	return false
}

// IsSQLiteBusy reports transient SQLite contention to callers that must
// retry an entire transaction after a stale read snapshot.
//
// A busy error met while another process holds the write lock is not
// transient (writeLockWait): retrying would only hold the caller's answer.
func IsSQLiteBusy(err error) bool {
	return isSQLiteBusy(err) && !errors.Is(err, errAuditWriteLockHeld)
}

// SQLite BUSY retry policy. Even with busy_timeout=5000 some bursts
// outpace SQLite's internal waiter — we layer an application-level
// retry with exponential backoff on top so transient contention
// never bubbles up as a dropped write. The schedule
// (10ms, 20ms, 40ms, 80ms, 160ms; ~310ms worst case) is short
// enough not to push end-to-end latency past the proxy SLO and long
// enough to outlast a single fsync window.
const (
	sqliteRetryAttempts = 5
	sqliteRetryBaseMs   = 10
)

// retryBusy runs fn up to sqliteRetryAttempts times, backing off
// exponentially on BUSY errors. Each retry records a telemetry event
// so operators can correlate contention spikes; the final error
// (whether BUSY-related or not) is returned verbatim. ctx
// cancellation aborts the loop immediately, preserving cancellation
// semantics for request-scoped writes.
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
	store := busyObserverStore(observer)
	var err error
	for attempt := 0; attempt < sqliteRetryAttempts; attempt++ {
		started := time.Now()
		err = fn()
		store.noteWriteAttempt(started, err, false)
		if !isSQLiteBusy(err) {
			return err
		}
		if observer != nil {
			_ = observer.RecordSQLiteBusyMetric(ctx, op)
		}
		// Another process holds the write lock: stop waiting on it and fail
		// now (writeLockWait). fn has given the connection back.
		if store.writeLockHeld() {
			store.applyWriteLockWait(writeLockApplyWait)
			return store.markHeldLockError(err)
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

func (s *Store) execDB(ctx context.Context, op string, query string, args ...any) (sql.Result, error) {
	s.followWriteLockHold()
	var res sql.Result
	err := retryBusyObserved(ctx, op, s.sqliteBusyObservabilityV8(), func() error {
		var execErr error
		started := time.Now()
		res, execErr = s.db.ExecContext(ctx, query, args...)
		s.noteWriteAttempt(started, execErr, true)
		return execErr
	})
	if err == nil {
		s.noteWriteOK()
	}
	return res, err
}

func (s *Store) queryDB(ctx context.Context, op string, query string, args ...any) (*sql.Rows, error) {
	var rows *sql.Rows
	err := retryBusyObserved(ctx, op, s.sqliteBusyObservabilityV8(), func() error {
		var qErr error
		rows, qErr = s.db.QueryContext(ctx, query, args...)
		return qErr
	})
	return rows, err
}

func (s *Store) scanRow(ctx context.Context, op string, row *sql.Row, dest ...any) error {
	return retryBusyObserved(ctx, op, s.sqliteBusyObservabilityV8(), func() error {
		return row.Scan(dest...)
	})
}

// txExec is the in-transaction equivalent. We deliberately do NOT
// retry transactions here — once a tx has been opened the BUSY error
// usually means the whole tx must be rolled back and reattempted by
// the caller (otherwise we'd corrupt invariants halfway through). We
// still record the metric so contention shows up in dashboards.
func txExecContextObserved(
	ctx context.Context,
	tx *sql.Tx,
	op string,
	observer SQLiteBusyObservabilityV8,
	query string,
	args ...any,
) (sql.Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	started := time.Now()
	res, err := tx.ExecContext(ctx, query, args...)
	store := busyObserverStore(observer)
	store.noteWriteAttempt(started, err, true)
	if isSQLiteBusy(err) && observer != nil {
		reportSQLiteBusyDetached(ctx, observer, op)
	}
	return res, store.markHeldLockError(err)
}

// sqliteBusyDetachedReports bounds the BUSY reports of open transactions
// that are still running: a burst of contention drops the reports beyond it
// instead of piling up goroutines.
var sqliteBusyDetachedReports = make(chan struct{}, 4)

const sqliteBusyDetachedReportTimeout = 5 * time.Second

// reportSQLiteBusyDetached reports a BUSY that a statement of an open
// transaction met, in the background and bounded. The observer records the
// busy metric and its correlation observations in the audit store, whose
// pool has one connection, and the caller's open transaction holds that
// connection until the statement's error has gone back up. Reported in line,
// the observer waited for the connection its own caller held, with no
// deadline, and every later audit write and managed hook queued behind it:
// fresh native sessions were refused with HTTP 429 while /health answered
// 200 (rel-1-0-4 GAP-0944).
func reportSQLiteBusyDetached(ctx context.Context, observer SQLiteBusyObservabilityV8, op string) {
	if observer == nil {
		return
	}
	value := reflect.ValueOf(observer)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return
		}
	}
	select {
	case sqliteBusyDetachedReports <- struct{}{}:
	default:
		return
	}
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sqliteBusyDetachedReportTimeout)
	go func() {
		defer func() {
			_ = recover()
			cancel()
			<-sqliteBusyDetachedReports
		}()
		_ = observer.RecordSQLiteBusyMetric(reportCtx, op)
	}()
}

// ---------------------------------------------------------------------------
// Schema migration framework
// ---------------------------------------------------------------------------

// dbExecer is satisfied by both *sql.DB and *sql.Tx so migrations can run
// inside a transaction.
type dbExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// migration is a single versioned schema change. Migrations are applied
// sequentially from the current schema_version to len(migrations).
type migration struct {
	description string
	apply       func(ex dbExecer) error
}

// migrations is the ordered list of schema changes. Append new entries at the
// end; never reorder or remove existing entries.
var migrations = []migration{
	{
		description: "initial schema: audit_events, scan_results, findings, actions, egress, snapshots",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS audit_events (
				id TEXT PRIMARY KEY,
				timestamp DATETIME NOT NULL,
				action TEXT NOT NULL,
				target TEXT,
				actor TEXT NOT NULL DEFAULT 'defenseclaw',
				details TEXT,
				structured_json TEXT,
				severity TEXT,
				run_id TEXT
			);
			CREATE TABLE IF NOT EXISTS scan_results (
				id TEXT PRIMARY KEY,
				scanner TEXT NOT NULL,
				target TEXT NOT NULL,
				timestamp DATETIME NOT NULL,
				duration_ms INTEGER,
				finding_count INTEGER,
				max_severity TEXT,
				raw_json TEXT,
				run_id TEXT
			);
			CREATE TABLE IF NOT EXISTS findings (
				id TEXT PRIMARY KEY,
				scan_id TEXT NOT NULL,
				severity TEXT NOT NULL,
				title TEXT NOT NULL,
				description TEXT,
				location TEXT,
				remediation TEXT,
				scanner TEXT NOT NULL,
				tags TEXT,
				FOREIGN KEY (scan_id) REFERENCES scan_results(id)
			);
			CREATE TABLE IF NOT EXISTS actions (
				id TEXT PRIMARY KEY,
				target_type TEXT NOT NULL,
				target_name TEXT NOT NULL,
				source_path TEXT,
				actions_json TEXT NOT NULL DEFAULT '{}',
				reason TEXT,
				updated_at DATETIME NOT NULL
			);
			CREATE TABLE IF NOT EXISTS network_egress_events (
				id TEXT PRIMARY KEY,
				timestamp DATETIME NOT NULL,
				session_id TEXT,
				hostname TEXT NOT NULL,
				url TEXT,
				http_method TEXT,
				protocol TEXT,
				policy_outcome TEXT NOT NULL,
				decision_code TEXT,
				blocked INTEGER NOT NULL DEFAULT 0,
				severity TEXT NOT NULL DEFAULT 'INFO',
				details TEXT
			);
			CREATE TABLE IF NOT EXISTS target_snapshots (
				id TEXT PRIMARY KEY,
				target_type TEXT NOT NULL,
				target_path TEXT NOT NULL,
				content_hash TEXT NOT NULL,
				dependency_hashes TEXT,
				config_hashes TEXT,
				network_endpoints TEXT,
				scan_id TEXT,
				captured_at DATETIME NOT NULL,
				UNIQUE(target_type, target_path)
			);
			CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
			CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
			CREATE INDEX IF NOT EXISTS idx_audit_severity_timestamp ON audit_events(severity, timestamp);
			CREATE INDEX IF NOT EXISTS idx_scan_scanner ON scan_results(scanner);
			CREATE INDEX IF NOT EXISTS idx_finding_severity ON findings(severity);
			CREATE INDEX IF NOT EXISTS idx_finding_scan ON findings(scan_id);
			CREATE UNIQUE INDEX IF NOT EXISTS idx_actions_type_name ON actions(target_type, target_name);
			CREATE INDEX IF NOT EXISTS idx_egress_timestamp ON network_egress_events(timestamp);
			CREATE INDEX IF NOT EXISTS idx_egress_hostname ON network_egress_events(hostname);
			CREATE INDEX IF NOT EXISTS idx_egress_blocked ON network_egress_events(blocked);
			CREATE INDEX IF NOT EXISTS idx_egress_session ON network_egress_events(session_id);
			CREATE INDEX IF NOT EXISTS idx_snapshots_target ON target_snapshots(target_type, target_path);
			`)
			return err
		},
	},
	{
		description: "add run_id columns and indexes; migrate old block/allow lists",
		apply: func(ex dbExecer) error {
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"audit_events", "run_id", `ALTER TABLE audit_events ADD COLUMN run_id TEXT`},
				{"scan_results", "run_id", `ALTER TABLE scan_results ADD COLUMN run_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			for _, idx := range []string{
				`CREATE INDEX IF NOT EXISTS idx_audit_run_id ON audit_events(run_id)`,
				`CREATE INDEX IF NOT EXISTS idx_scan_run_id ON scan_results(run_id)`,
			} {
				if _, err := ex.Exec(idx); err != nil {
					return fmt.Errorf("create run_id index: %w", err)
				}
			}
			var blockCount, allowCount int
			_ = ex.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='block_list'`).Scan(&blockCount)
			_ = ex.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='allow_list'`).Scan(&allowCount)
			if blockCount > 0 {
				if _, err := ex.Exec(`INSERT OR REPLACE INTO actions (id, target_type, target_name, source_path, actions_json, reason, updated_at)
					SELECT id, target_type, target_name, NULL, '{"install":"block"}', reason, created_at FROM block_list`); err != nil {
					return fmt.Errorf("migrate block_list: %w", err)
				}
			}
			if allowCount > 0 {
				if _, err := ex.Exec(`INSERT OR REPLACE INTO actions (id, target_type, target_name, source_path, actions_json, reason, updated_at)
					SELECT id, target_type, target_name, NULL, '{"install":"allow"}', reason, created_at FROM allow_list`); err != nil {
					return fmt.Errorf("migrate allow_list: %w", err)
				}
			}
			_, _ = ex.Exec(`DROP TABLE IF EXISTS block_list`)
			_, _ = ex.Exec(`DROP TABLE IF EXISTS allow_list`)
			return nil
		},
	},
	{
		// Phase 2.3 of the observability refactor: when
		// guardrail.retain_judge_bodies is on, the sidecar mirrors
		// every LLM-judge response body to this table so operators
		// can later reconstruct why the judge returned a given
		// verdict (parse failures, model drift, prompt regressions).
		//
		// The table is separate from audit_events because (a)
		// bodies can be kilobytes, (b) it makes per-sink retention
		// policies trivial (drop the whole table without touching
		// verdict history), and (c) schema drift is cheaper when
		// bodies and verdicts live on different migration tracks.
		description: "add judge_responses table for retained LLM-judge bodies",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS judge_responses (
				id TEXT PRIMARY KEY,
				timestamp DATETIME NOT NULL,
				kind TEXT NOT NULL,
				direction TEXT,
				model TEXT,
				action TEXT,
				severity TEXT,
				latency_ms INTEGER,
				parse_error TEXT,
				raw_response TEXT NOT NULL
			);
			CREATE INDEX IF NOT EXISTS idx_judge_timestamp ON judge_responses(timestamp);
			CREATE INDEX IF NOT EXISTS idx_judge_kind ON judge_responses(kind);
			CREATE INDEX IF NOT EXISTS idx_judge_severity ON judge_responses(severity);
			`)
			return err
		},
	},
	{
		// Phase 3 of the observability refactor: land correlation
		// identifiers (request_id + trace_id) on audit_events so
		// operators can pivot across local history and canonical
		// destinations without a separate join table. request_id is
		// minted at the top of every proxy request in Phase 5;
		// trace_id mirrors the OTel span id the audit.Logger
		// already stamps onto emitted spans.
		//
		// The same correlation keys are mirrored onto judge_responses
		// so a single request_id lookup reveals every verdict and
		// every judge response tied to that request.
		description: "add trace_id/request_id columns for end-to-end correlation",
		apply: func(ex dbExecer) error {
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"audit_events", "trace_id", `ALTER TABLE audit_events ADD COLUMN trace_id TEXT`},
				{"audit_events", "request_id", `ALTER TABLE audit_events ADD COLUMN request_id TEXT`},
				{"judge_responses", "request_id", `ALTER TABLE judge_responses ADD COLUMN request_id TEXT`},
				{"judge_responses", "trace_id", `ALTER TABLE judge_responses ADD COLUMN trace_id TEXT`},
				{"judge_responses", "run_id", `ALTER TABLE judge_responses ADD COLUMN run_id TEXT`},
				{"judge_responses", "input_hash", `ALTER TABLE judge_responses ADD COLUMN input_hash TEXT`},
				{"judge_responses", "confidence", `ALTER TABLE judge_responses ADD COLUMN confidence REAL`},
				{"judge_responses", "fail_closed_applied", `ALTER TABLE judge_responses ADD COLUMN fail_closed_applied INTEGER NOT NULL DEFAULT 0`},
				{"judge_responses", "inspected_model", `ALTER TABLE judge_responses ADD COLUMN inspected_model TEXT`},
				{"judge_responses", "prompt_template_id", `ALTER TABLE judge_responses ADD COLUMN prompt_template_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			for _, idx := range []string{
				`CREATE INDEX IF NOT EXISTS idx_audit_trace_id ON audit_events(trace_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_request_id ON audit_events(request_id)`,
				`CREATE INDEX IF NOT EXISTS idx_judge_request_id ON judge_responses(request_id)`,
				`CREATE INDEX IF NOT EXISTS idx_judge_trace_id ON judge_responses(trace_id)`,
				`CREATE INDEX IF NOT EXISTS idx_judge_run_id ON judge_responses(run_id)`,
			} {
				if _, err := ex.Exec(idx); err != nil {
					return fmt.Errorf("create correlation index: %w", err)
				}
			}
			return nil
		},
	},
	{
		// Observability Phase 6: surface agent/tool/policy context
		// on every audit row so downstream aggregators (top_tools
		// in /v1/agentwatch/summary, Splunk dashboards keyed on
		// policy_id, per-agent incident timelines) can key off
		// first-class columns instead of parsing the free-form
		// details blob.
		description: "add session_id/agent/policy/destination/tool correlation columns",
		apply: func(ex dbExecer) error {
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"audit_events", "session_id", `ALTER TABLE audit_events ADD COLUMN session_id TEXT`},
				{"audit_events", "agent_name", `ALTER TABLE audit_events ADD COLUMN agent_name TEXT`},
				{"audit_events", "agent_instance_id", `ALTER TABLE audit_events ADD COLUMN agent_instance_id TEXT`},
				{"audit_events", "policy_id", `ALTER TABLE audit_events ADD COLUMN policy_id TEXT`},
				{"audit_events", "destination_app", `ALTER TABLE audit_events ADD COLUMN destination_app TEXT`},
				{"audit_events", "tool_name", `ALTER TABLE audit_events ADD COLUMN tool_name TEXT`},
				{"audit_events", "tool_id", `ALTER TABLE audit_events ADD COLUMN tool_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			for _, idx := range []string{
				`CREATE INDEX IF NOT EXISTS idx_audit_session_id ON audit_events(session_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_agent_instance_id ON audit_events(agent_instance_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_policy_id ON audit_events(policy_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_tool_name ON audit_events(tool_name)`,
			} {
				if _, err := ex.Exec(idx); err != nil {
					return fmt.Errorf("create correlation index: %w", err)
				}
			}
			return nil
		},
	},
	{
		// v7 observability Phase 1 (Track 0 pre-allocation):
		// stamp provenance + three-tier agent identity onto every
		// audit row and judge response. Parallel work tracks (1-10)
		// land the *writers* for these columns; Track 0 only
		// declares the schema so no downstream migration is needed
		// when each track merges.
		description: "v7: add provenance + agent_id + sidecar_instance_id columns",
		apply: func(ex dbExecer) error {
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"audit_events", "schema_version", `ALTER TABLE audit_events ADD COLUMN schema_version INTEGER`},
				{"audit_events", "content_hash", `ALTER TABLE audit_events ADD COLUMN content_hash TEXT`},
				{"audit_events", "generation", `ALTER TABLE audit_events ADD COLUMN generation INTEGER`},
				{"audit_events", "binary_version", `ALTER TABLE audit_events ADD COLUMN binary_version TEXT`},
				{"audit_events", "agent_id", `ALTER TABLE audit_events ADD COLUMN agent_id TEXT`},
				{"audit_events", "sidecar_instance_id", `ALTER TABLE audit_events ADD COLUMN sidecar_instance_id TEXT`},
				{"judge_responses", "schema_version", `ALTER TABLE judge_responses ADD COLUMN schema_version INTEGER`},
				{"judge_responses", "content_hash", `ALTER TABLE judge_responses ADD COLUMN content_hash TEXT`},
				{"judge_responses", "generation", `ALTER TABLE judge_responses ADD COLUMN generation INTEGER`},
				{"judge_responses", "binary_version", `ALTER TABLE judge_responses ADD COLUMN binary_version TEXT`},
				{"judge_responses", "agent_id", `ALTER TABLE judge_responses ADD COLUMN agent_id TEXT`},
				{"judge_responses", "sidecar_instance_id", `ALTER TABLE judge_responses ADD COLUMN sidecar_instance_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			for _, idx := range []string{
				`CREATE INDEX IF NOT EXISTS idx_audit_agent_id ON audit_events(agent_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_generation ON audit_events(generation)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_sidecar_instance_id ON audit_events(sidecar_instance_id)`,
			} {
				if _, err := ex.Exec(idx); err != nil {
					return fmt.Errorf("create v7 index: %w", err)
				}
			}
			return nil
		},
	},
	{
		// v7 observability Phase 2 (Track 0 pre-allocation):
		// scan_findings table is the per-finding row store that
		// backs EventScanFinding. scan_results becomes the summary
		// table (1 row per scan); scan_findings becomes a 1:N
		// detail table (N rows per scan). Tracks 1/2/3 (skill,
		// plugin, mcp scanners) insert into both tables.
		//
		// rule_id + line_number are added to findings (legacy
		// table) so downstream dashboards don't have to special-
		// case old vs new scans.
		description: "v7: add scan_findings detail table + rule_id/line_number on findings",
		apply: func(ex dbExecer) error {
			if _, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS scan_findings (
				id TEXT PRIMARY KEY,
				scan_id TEXT NOT NULL,
				scanner TEXT NOT NULL,
				target TEXT NOT NULL,
				rule_id TEXT,
				category TEXT,
				severity TEXT NOT NULL,
				title TEXT,
				description TEXT,
				location TEXT,
				line_number INTEGER,
				remediation TEXT,
				tags TEXT,
				timestamp DATETIME NOT NULL,
				run_id TEXT,
				request_id TEXT,
				session_id TEXT,
				agent_id TEXT,
				agent_instance_id TEXT,
				sidecar_instance_id TEXT,
				schema_version INTEGER,
				content_hash TEXT,
				generation INTEGER,
				binary_version TEXT
			);
			CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id ON scan_findings(scan_id);
			CREATE INDEX IF NOT EXISTS idx_scan_findings_scanner ON scan_findings(scanner);
			CREATE INDEX IF NOT EXISTS idx_scan_findings_severity ON scan_findings(severity);
			CREATE INDEX IF NOT EXISTS idx_scan_findings_rule_id ON scan_findings(rule_id);
			CREATE INDEX IF NOT EXISTS idx_scan_findings_timestamp ON scan_findings(timestamp);
			CREATE INDEX IF NOT EXISTS idx_scan_findings_agent_id ON scan_findings(agent_id);
			`); err != nil {
				return fmt.Errorf("create scan_findings: %w", err)
			}
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"findings", "rule_id", `ALTER TABLE findings ADD COLUMN rule_id TEXT`},
				{"findings", "line_number", `ALTER TABLE findings ADD COLUMN line_number INTEGER`},
				{"scan_results", "verdict", `ALTER TABLE scan_results ADD COLUMN verdict TEXT`},
				{"scan_results", "exit_code", `ALTER TABLE scan_results ADD COLUMN exit_code INTEGER`},
				{"scan_results", "error", `ALTER TABLE scan_results ADD COLUMN error TEXT`},
			} {
				// Some upgrade paths (pre-migration-1 databases)
				// never created the legacy `findings` table; skip
				// the alter if the table simply doesn't exist.
				present, err := tableExists(ex, spec.table)
				if err != nil {
					return err
				}
				if !present {
					continue
				}
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			return nil
		},
	},
	{
		// v7 observability Phase 3 (Track 0 pre-allocation):
		// activity_events is the SQLite store for EventActivity.
		// Every operator mutation (policy reload, config save,
		// block/allow change, skill approval, sink update) lands
		// here with a full before/after JSON snapshot + structured
		// diff. Track 6 (activity tracking) is the primary writer;
		// other tracks emit via audit.Logger.LogActivity.
		description: "v7: add activity_events table for operator mutations",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS activity_events (
				id TEXT PRIMARY KEY,
				timestamp DATETIME NOT NULL,
				actor TEXT NOT NULL,
				action TEXT NOT NULL,
				target_type TEXT NOT NULL,
				target_id TEXT NOT NULL,
				reason TEXT,
				before_json TEXT,
				after_json TEXT,
				diff_json TEXT,
				version_from TEXT,
				version_to TEXT,
				request_id TEXT,
				trace_id TEXT,
				run_id TEXT,
				schema_version INTEGER,
				content_hash TEXT,
				generation INTEGER,
				binary_version TEXT,
				agent_id TEXT,
				sidecar_instance_id TEXT
			);
			CREATE INDEX IF NOT EXISTS idx_activity_timestamp ON activity_events(timestamp);
			CREATE INDEX IF NOT EXISTS idx_activity_actor ON activity_events(actor);
			CREATE INDEX IF NOT EXISTS idx_activity_action ON activity_events(action);
			CREATE INDEX IF NOT EXISTS idx_activity_target ON activity_events(target_type, target_id);
			CREATE INDEX IF NOT EXISTS idx_activity_generation ON activity_events(generation);
			`)
			return err
		},
	},
	{
		// v7 observability Phase 4 (Track 0 pre-allocation):
		// sink_health is an audit store of every audit sink
		// delivery attempt outcome — batches delivered, batches
		// dropped, circuit breaker transitions, queue full events.
		// Track 7 (external integrations) is the primary writer.
		// The table intentionally keeps per-attempt rows so
		// on-call can see the exact batch that tripped a sink
		// into failing rather than rolled-up counters.
		description: "v7: add sink_health table for audit_sink delivery telemetry",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS sink_health (
				id TEXT PRIMARY KEY,
				timestamp DATETIME NOT NULL,
				sink_name TEXT NOT NULL,
				sink_kind TEXT NOT NULL,
				outcome TEXT NOT NULL,
				status_code INTEGER,
				latency_ms INTEGER,
				batch_size INTEGER,
				error TEXT,
				queue_depth INTEGER,
				dropped_count INTEGER,
				schema_version INTEGER,
				content_hash TEXT,
				generation INTEGER,
				binary_version TEXT,
				sidecar_instance_id TEXT
			);
			CREATE INDEX IF NOT EXISTS idx_sink_health_timestamp ON sink_health(timestamp);
			CREATE INDEX IF NOT EXISTS idx_sink_health_sink ON sink_health(sink_name);
			CREATE INDEX IF NOT EXISTS idx_sink_health_outcome ON sink_health(outcome);
			`)
			return err
		},
	},
	{
		// v7 observability Phase 5 (Track 0 pre-allocation):
		// lift schema_version / content_hash / generation /
		// binary_version onto the remaining correlated tables so
		// the whole audit database snapshots provenance
		// consistently. Actions + snapshots get them so a config
		// mutation and its resulting scans can be joined by
		// content_hash even if run_id was missed.
		description: "v7: extend actions, snapshots, network_egress with provenance",
		apply: func(ex dbExecer) error {
			tables := []string{"actions", "target_snapshots", "network_egress_events"}
			cols := []struct {
				name, typ string
			}{
				{"schema_version", "INTEGER"},
				{"content_hash", "TEXT"},
				{"generation", "INTEGER"},
				{"binary_version", "TEXT"},
				{"sidecar_instance_id", "TEXT"},
			}
			for _, t := range tables {
				present, err := tableExists(ex, t)
				if err != nil {
					return err
				}
				if !present {
					continue
				}
				for _, c := range cols {
					exists, err := hasColumnDB(ex, t, c.name)
					if err != nil {
						return err
					}
					if !exists {
						stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", t, c.name, c.typ)
						if _, err := ex.Exec(stmt); err != nil {
							return fmt.Errorf("alter %s.%s: %w", t, c.name, err)
						}
					}
				}
			}
			return nil
		},
	},
	{
		// v7 observability Phase 6 (Track 0 pre-allocation):
		// scan_results gets the same provenance quartet +
		// agent_id / sidecar_instance_id so a per-scan aggregate
		// can be drawn up in SQL without joining back to
		// audit_events just to find which sidecar emitted the
		// scan.
		description: "v7: extend scan_results + findings with provenance + agent identity",
		apply: func(ex dbExecer) error {
			extras := []struct {
				table, column, typ string
			}{
				{"scan_results", "schema_version", "INTEGER"},
				{"scan_results", "content_hash", "TEXT"},
				{"scan_results", "generation", "INTEGER"},
				{"scan_results", "binary_version", "TEXT"},
				{"scan_results", "agent_id", "TEXT"},
				{"scan_results", "agent_instance_id", "TEXT"},
				{"scan_results", "sidecar_instance_id", "TEXT"},
				{"scan_results", "session_id", "TEXT"},
				{"scan_results", "request_id", "TEXT"},
				{"scan_results", "trace_id", "TEXT"},
				{"findings", "schema_version", "INTEGER"},
				{"findings", "content_hash", "TEXT"},
				{"findings", "generation", "INTEGER"},
				{"findings", "binary_version", "TEXT"},
				{"findings", "agent_id", "TEXT"},
				{"findings", "sidecar_instance_id", "TEXT"},
			}
			for _, c := range extras {
				present, err := tableExists(ex, c.table)
				if err != nil {
					return err
				}
				if !present {
					continue
				}
				exists, err := hasColumnDB(ex, c.table, c.column)
				if err != nil {
					return err
				}
				if !exists {
					stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", c.table, c.column, c.typ)
					if _, err := ex.Exec(stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", c.table, c.column, err)
					}
				}
			}
			for _, idx := range []string{
				`CREATE INDEX IF NOT EXISTS idx_scan_agent_id ON scan_results(agent_id)`,
				`CREATE INDEX IF NOT EXISTS idx_scan_generation ON scan_results(generation)`,
			} {
				if _, err := ex.Exec(idx); err != nil {
					return fmt.Errorf("create v7 scan index: %w", err)
				}
			}
			// findings table may not exist in pre-migration-1 upgrades.
			if ok, _ := tableExists(ex, "findings"); ok {
				if _, err := ex.Exec(`CREATE INDEX IF NOT EXISTS idx_findings_agent_id ON findings(agent_id)`); err != nil {
					return fmt.Errorf("create findings.agent_id index: %w", err)
				}
			}
			return nil
		},
	},
	{
		// Track 3: complete judge_responses correlation for v7 SIEM joins
		// (session, policy, tool context, full three-tier identity).
		description: "v7: extend judge_responses with session/policy/tool/agent_instance",
		apply: func(ex dbExecer) error {
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"judge_responses", "session_id", `ALTER TABLE judge_responses ADD COLUMN session_id TEXT`},
				{"judge_responses", "agent_instance_id", `ALTER TABLE judge_responses ADD COLUMN agent_instance_id TEXT`},
				{"judge_responses", "policy_id", `ALTER TABLE judge_responses ADD COLUMN policy_id TEXT`},
				{"judge_responses", "destination_app", `ALTER TABLE judge_responses ADD COLUMN destination_app TEXT`},
				{"judge_responses", "tool_name", `ALTER TABLE judge_responses ADD COLUMN tool_name TEXT`},
				{"judge_responses", "tool_id", `ALTER TABLE judge_responses ADD COLUMN tool_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			return nil
		},
	},
	{
		// Sliding-window correlator enrichment: six columns on
		// scan_findings so the correlator can intersect lethal-
		// trifecta axes across a session's recent findings without
		// reaching back into the cleartext content.
		//
		//   data_axis               — CSV of ingress_untrusted /
		//                             sensitive_access / egress_external
		//   tool_capability_class   — read_fs / write_fs / exec_shell /
		//                             network_fetch / send_message
		//   content_fingerprint     — keyed hash-v1 evidence HMAC prefix
		//   external_endpoint       — host or URL for network findings
		//   turn_id                 — monotonic per-session counter
		//   decision_path           — JSON audit trail of severity
		//                             derivation (regex match, judge
		//                             category, sensitive-context boost,
		//                             rubric reconciliation)
		description: "correlator: enrich scan_findings with axis/capability/fingerprint/endpoint/turn/path",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "scan_findings")
			if err != nil {
				return err
			}
			if !present {
				return nil
			}
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"scan_findings", "data_axis", `ALTER TABLE scan_findings ADD COLUMN data_axis TEXT`},
				{"scan_findings", "tool_capability_class", `ALTER TABLE scan_findings ADD COLUMN tool_capability_class TEXT`},
				{"scan_findings", "content_fingerprint", `ALTER TABLE scan_findings ADD COLUMN content_fingerprint TEXT`},
				{"scan_findings", "external_endpoint", `ALTER TABLE scan_findings ADD COLUMN external_endpoint TEXT`},
				{"scan_findings", "turn_id", `ALTER TABLE scan_findings ADD COLUMN turn_id INTEGER`},
				{"scan_findings", "decision_path", `ALTER TABLE scan_findings ADD COLUMN decision_path TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			if _, err := ex.Exec(
				`CREATE INDEX IF NOT EXISTS idx_scan_findings_session_turn ` +
					`ON scan_findings(session_id, agent_instance_id, turn_id)`,
			); err != nil {
				return fmt.Errorf("create idx_scan_findings_session_turn: %w", err)
			}
			return nil
		},
	},
	{
		// First-class structured audit payloads. Hook outcomes used
		// to expose their JSON envelope only as an escaped
		// details_json= token inside the legacy details string. The
		// details column remains for backwards compatibility, but
		// structured_json is now the machine-readable contract for
		// audit sinks and export.
		description: "audit: add structured_json payload column",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "audit_events")
			if err != nil {
				return err
			}
			if !present {
				return nil
			}
			exists, err := hasColumnDB(ex, "audit_events", "structured_json")
			if err != nil {
				return err
			}
			if !exists {
				if _, err := ex.Exec(`ALTER TABLE audit_events ADD COLUMN structured_json TEXT`); err != nil {
					return fmt.Errorf("alter audit_events.structured_json: %w", err)
				}
			}
			return nil
		},
	},
	{
		// Unified runtime finding pipeline: scan_findings.confidence
		// captures the regex / judge / AID detector self-reported
		// score (0..1) so SIEM can rank by certainty alongside
		// severity. evaluation_id on both scan_results and
		// scan_findings joins each row to the upstream runtime
		// evaluation (hook, /api/v1/inspect/*, proxy guardrail,
		// mid-stream, tool-call-inspect, watcher rescan) that
		// produced it. Classic scanner-invocation paths leave
		// evaluation_id NULL.
		description: "runtime findings: add confidence + evaluation_id to scan_results/scan_findings",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "scan_findings")
			if err != nil {
				return err
			}
			if present {
				for _, spec := range []struct {
					table, column, stmt string
				}{
					{"scan_findings", "confidence", `ALTER TABLE scan_findings ADD COLUMN confidence REAL`},
					{"scan_findings", "evaluation_id", `ALTER TABLE scan_findings ADD COLUMN evaluation_id TEXT`},
				} {
					exists, err := hasColumnDB(ex, spec.table, spec.column)
					if err != nil {
						return err
					}
					if !exists {
						if _, err := ex.Exec(spec.stmt); err != nil {
							return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
						}
					}
				}
				if _, err := ex.Exec(
					`CREATE INDEX IF NOT EXISTS idx_scan_findings_evaluation_id ` +
						`ON scan_findings(evaluation_id)`,
				); err != nil {
					return fmt.Errorf("create idx_scan_findings_evaluation_id: %w", err)
				}
			}
			summaryPresent, err := tableExists(ex, "scan_results")
			if err != nil {
				return err
			}
			if summaryPresent {
				exists, err := hasColumnDB(ex, "scan_results", "evaluation_id")
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(
						`ALTER TABLE scan_results ADD COLUMN evaluation_id TEXT`,
					); err != nil {
						return fmt.Errorf("alter scan_results.evaluation_id: %w", err)
					}
				}
				if _, err := ex.Exec(
					`CREATE INDEX IF NOT EXISTS idx_scan_results_evaluation_id ` +
						`ON scan_results(evaluation_id)`,
				); err != nil {
					return fmt.Errorf("create idx_scan_results_evaluation_id: %w", err)
				}
			}
			return nil
		},
	},
	{
		// The watcher's periodic re-scan stores a baseline content hash
		// per target. Adding the scanner_fingerprint lets the watcher
		// invalidate that baseline when the scanner binary, ruleset, or
		// scan-affecting config changes — so an upgraded scanner re-runs
		// even on byte-identical content, while unchanged content + an
		// unchanged scanner is skipped entirely.
		description: "watcher: add scanner_fingerprint to target_snapshots for drift-gated rescans",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "target_snapshots")
			if err != nil {
				return err
			}
			if !present {
				return nil
			}
			exists, err := hasColumnDB(ex, "target_snapshots", "scanner_fingerprint")
			if err != nil {
				return err
			}
			if !exists {
				if _, err := ex.Exec(
					`ALTER TABLE target_snapshots ADD COLUMN scanner_fingerprint TEXT NOT NULL DEFAULT ''`,
				); err != nil {
					return fmt.Errorf("alter target_snapshots.scanner_fingerprint: %w", err)
				}
			}
			return nil
		},
	},
	{
		// Multi-connector support: per-connector identity + per-turn
		// counter + enforcement + rule-pack provenance on every audit
		// row. All columns are additive and optional — the ADD COLUMNs
		// are guarded by hasColumnDB so re-running Init on an
		// already-migrated DB is a no-op, and legacy rows keep their
		// existing values with the new columns left NULL. This
		// migration does NOT touch version.SchemaVersion (the v7
		// provenance envelope constant); these are optional fields, not
		// a breaking envelope change.
		description: "multi-connector: add connector + step_idx + enforced + rule_pack_dir columns",
		apply: func(ex dbExecer) error {
			for _, spec := range []struct {
				table, column, stmt string
			}{
				{"audit_events", "connector", `ALTER TABLE audit_events ADD COLUMN connector TEXT`},
				{"audit_events", "step_idx", `ALTER TABLE audit_events ADD COLUMN step_idx INTEGER`},
				{"audit_events", "enforced", `ALTER TABLE audit_events ADD COLUMN enforced INTEGER`},
				{"audit_events", "rule_pack_dir", `ALTER TABLE audit_events ADD COLUMN rule_pack_dir TEXT`},
			} {
				exists, err := hasColumnDB(ex, spec.table, spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter %s.%s: %w", spec.table, spec.column, err)
					}
				}
			}
			// Connector is the primary new query dimension (per-connector
			// dashboards, TUI filter chips); index it. step_idx is
			// usually filtered alongside connector or session_id, so no
			// standalone index is warranted yet.
			if _, err := ex.Exec(
				`CREATE INDEX IF NOT EXISTS idx_audit_connector ON audit_events(connector)`,
			); err != nil {
				return fmt.Errorf("create idx_audit_connector: %w", err)
			}
			return nil
		},
	},
	{
		// SK-4 foundation: per-connector scoping for the actions
		// (enforcement) table. Adds an additive connector column and swaps
		// the uniqueness index from (target_type, target_name) to
		// (target_type, target_name, connector), so a target can carry one
		// global entry (connector='') plus one entry per connector.
		//
		// Back-compat anchor: existing rows keep connector='' via the column
		// DEFAULT, meaning global / applies to every connector — so every
		// pre-existing block/allow stays in force after the upgrade. The
		// ADD COLUMN is guarded by hasColumnDB and the index statements use
		// IF EXISTS / IF NOT EXISTS, so re-running Init on an already-migrated
		// DB is a no-op. Mirrors _ensure_connector_column in
		// cli/defenseclaw/db.py. Like the multi-connector audit_events
		// migration above, this does NOT bump version.SchemaVersion — these
		// are additive schema changes, not a breaking envelope change.
		description: "multi-connector: per-connector column on actions + 3-col unique index",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "actions")
			if err != nil {
				return err
			}
			if !present {
				return nil
			}
			exists, err := hasColumnDB(ex, "actions", "connector")
			if err != nil {
				return err
			}
			if !exists {
				if _, err := ex.Exec(
					`ALTER TABLE actions ADD COLUMN connector TEXT NOT NULL DEFAULT ''`,
				); err != nil {
					return fmt.Errorf("alter actions.connector: %w", err)
				}
			}
			// Swap the legacy 2-column uniqueness index for the
			// connector-aware one. DROP first so an upgraded DB cannot keep
			// both (the old one would reject per-connector rows).
			if _, err := ex.Exec(`DROP INDEX IF EXISTS idx_actions_type_name`); err != nil {
				return fmt.Errorf("drop idx_actions_type_name: %w", err)
			}
			if _, err := ex.Exec(
				`CREATE UNIQUE INDEX IF NOT EXISTS idx_actions_type_name_conn ` +
					`ON actions(target_type, target_name, connector)`,
			); err != nil {
				return fmt.Errorf("create idx_actions_type_name_conn: %w", err)
			}
			return nil
		},
	},
	{
		description: "agent lifecycle: correlate network egress with connector, agent, execution, user, and tool",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "network_egress_events")
			if err != nil {
				return err
			}
			if !present {
				return nil
			}
			for _, spec := range []struct {
				column, stmt string
			}{
				{"connector", `ALTER TABLE network_egress_events ADD COLUMN connector TEXT`},
				{"agent_id", `ALTER TABLE network_egress_events ADD COLUMN agent_id TEXT`},
				{"agent_lifecycle_id", `ALTER TABLE network_egress_events ADD COLUMN agent_lifecycle_id TEXT`},
				{"agent_execution_id", `ALTER TABLE network_egress_events ADD COLUMN agent_execution_id TEXT`},
				{"user_id", `ALTER TABLE network_egress_events ADD COLUMN user_id TEXT`},
				{"tool_id", `ALTER TABLE network_egress_events ADD COLUMN tool_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, "network_egress_events", spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter network_egress_events.%s: %w", spec.column, err)
					}
				}
			}
			for _, stmt := range []string{
				`CREATE INDEX IF NOT EXISTS idx_egress_agent ON network_egress_events(agent_id)`,
				`CREATE INDEX IF NOT EXISTS idx_egress_lifecycle ON network_egress_events(agent_lifecycle_id)`,
				`CREATE INDEX IF NOT EXISTS idx_egress_user ON network_egress_events(user_id)`,
			} {
				if _, err := ex.Exec(stmt); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		description: "agent360: correlate network egress with root agent, parent agent, and root session",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "network_egress_events")
			if err != nil || !present {
				return err
			}
			for _, spec := range []struct {
				column, stmt string
			}{
				{"root_agent_id", `ALTER TABLE network_egress_events ADD COLUMN root_agent_id TEXT`},
				{"parent_agent_id", `ALTER TABLE network_egress_events ADD COLUMN parent_agent_id TEXT`},
				{"root_session_id", `ALTER TABLE network_egress_events ADD COLUMN root_session_id TEXT`},
			} {
				exists, err := hasColumnDB(ex, "network_egress_events", spec.column)
				if err != nil {
					return err
				}
				if !exists {
					if _, err := ex.Exec(spec.stmt); err != nil {
						return fmt.Errorf("alter network_egress_events.%s: %w", spec.column, err)
					}
				}
			}
			_, err = ex.Exec(`CREATE INDEX IF NOT EXISTS idx_egress_root_agent ON network_egress_events(root_agent_id)`)
			return err
		},
	},
	{
		// Observability v8 keeps audit_events as the compatibility anchor. Every
		// column here is additive and nullable so a v8-migrated database remains
		// readable by the immediately previous binary and legacy rows retain their
		// original meaning. The writer in event_history_v8.go is the only path that
		// requires and populates the new canonical local-projection fields.
		description: "observability v8: add canonical local event-history projection columns",
		apply: func(ex dbExecer) error {
			// Some legacy component-test and recovery databases intentionally
			// contain only one projection table while sharing the global migration
			// cursor. Preserve that historical migration behavior: a missing
			// compatibility anchor is not created or mutated by this additive step.
			present, err := tableExists(ex, "audit_events")
			if err != nil || !present {
				return err
			}
			for _, spec := range []struct {
				column string
				kind   string
			}{
				{"bucket", "TEXT"},
				{"event_name", "TEXT"},
				{"source", "TEXT"},
				{"signal", "TEXT"},
				{"bucket_catalog_version", "INTEGER"},
				{"payload_json", "TEXT"},
				{"projected_record_json", "TEXT"},
				{"record_schema_version", "INTEGER"},
				{"projection_hash", "TEXT"},
				{"redaction_profile", "TEXT"},
				{"mandatory", "INTEGER"},
				{"turn_id", "TEXT"},
				{"evaluation_id", "TEXT"},
				{"scan_id", "TEXT"},
				{"finding_id", "TEXT"},
				{"enforcement_action_id", "TEXT"},
				{"payload_hmac", "TEXT"},
				{"integrity_algorithm", "TEXT"},
				{"integrity_key_id", "TEXT"},
			} {
				exists, err := hasColumnDB(ex, "audit_events", spec.column)
				if err != nil {
					return err
				}
				if exists {
					continue
				}
				if _, err := ex.Exec(fmt.Sprintf(
					"ALTER TABLE audit_events ADD COLUMN %s %s", spec.column, spec.kind,
				)); err != nil {
					return fmt.Errorf("alter audit_events.%s: %w", spec.column, err)
				}
			}
			for _, stmt := range []string{
				`CREATE INDEX IF NOT EXISTS idx_audit_bucket_timestamp ON audit_events(bucket, timestamp)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_event_name_timestamp ON audit_events(event_name, timestamp)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_source_timestamp ON audit_events(source, timestamp)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_turn_id ON audit_events(turn_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_evaluation_id ON audit_events(evaluation_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_scan_id ON audit_events(scan_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_finding_id ON audit_events(finding_id)`,
				`CREATE INDEX IF NOT EXISTS idx_audit_enforcement_action_id ON audit_events(enforcement_action_id)`,
			} {
				if _, err := ex.Exec(stmt); err != nil {
					return fmt.Errorf("create observability v8 audit index: %w", err)
				}
			}
			return nil
		},
	},
	{
		description: "judge bodies: normalize timestamps for indexed retention",
		apply: func(ex dbExecer) error {
			return migrateJudgeBodyTimestampUnixNano(ex, legacyJudgeTimestampUnixNanoIndex)
		},
	},
	{
		// Alert disposition is mutable operator state, deliberately separate
		// from immutable finding occurrences and v8 audit_events. Operation
		// results and legacy baselines are protected state needed to make
		// retries and reconciliation deterministic; they are not event-history
		// retention targets.
		description: "alert acknowledgements: add CAS projection and reconciliation state",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS alert_acknowledgement_projection (
				alert_id TEXT PRIMARY KEY,
				disposition TEXT NOT NULL CHECK (disposition IN ('acknowledged','dismissed')),
				actor TEXT NOT NULL,
				disposition_at DATETIME NOT NULL,
				projection_version INTEGER NOT NULL CHECK (projection_version > 0),
				source TEXT NOT NULL CHECK (source IN ('modern','legacy_ack')),
				source_event_id TEXT NOT NULL,
				updated_at DATETIME NOT NULL
			);
			CREATE TABLE IF NOT EXISTS alert_acknowledgement_operations (
				operation_id TEXT PRIMARY KEY,
				command_fingerprint TEXT NOT NULL,
				alert_id TEXT NOT NULL,
				requested_disposition TEXT NOT NULL CHECK (requested_disposition IN ('acknowledged','dismissed')),
				actor TEXT NOT NULL,
				expected_projection_version INTEGER NOT NULL CHECK (expected_projection_version >= 0),
				outcome TEXT NOT NULL CHECK (outcome IN ('applied','no_change','rejected')),
				rejection_reason TEXT,
				observed_projection_version INTEGER NOT NULL CHECK (observed_projection_version >= 0),
				projection_version_before INTEGER NOT NULL CHECK (projection_version_before >= 0),
				projection_version_after INTEGER NOT NULL CHECK (projection_version_after >= 0),
				event_id TEXT NOT NULL UNIQUE,
				created_at DATETIME NOT NULL,
				CHECK (observed_projection_version = projection_version_before),
				CHECK (
					(outcome = 'applied' AND rejection_reason IS NULL AND
					 projection_version_after = projection_version_before + 1) OR
					(outcome = 'no_change' AND rejection_reason IS NULL AND
					 projection_version_after = projection_version_before) OR
					(outcome = 'rejected' AND rejection_reason IN
					 ('stale_projection_version','idempotency_conflict') AND
					 projection_version_after = projection_version_before)
				)
			);
			CREATE INDEX IF NOT EXISTS idx_alert_ack_operations_alert
				ON alert_acknowledgement_operations(alert_id, created_at);
			CREATE INDEX IF NOT EXISTS idx_alert_ack_operations_replay
				ON alert_acknowledgement_operations(
					alert_id, outcome, projection_version_after, event_id
				);
			CREATE TABLE IF NOT EXISTS alert_acknowledgement_baselines (
				alert_id TEXT PRIMARY KEY,
				baseline_version INTEGER NOT NULL CHECK (baseline_version = 1),
				disposition TEXT NOT NULL CHECK (disposition = 'acknowledged'),
				actor TEXT NOT NULL,
				disposition_at DATETIME NOT NULL,
				legacy_event_id TEXT NOT NULL UNIQUE,
				raw_legacy_severity TEXT NOT NULL CHECK (raw_legacy_severity = 'ACK'),
				legacy_original_severity TEXT NOT NULL CHECK (legacy_original_severity = 'unknown'),
				timestamp_provenance TEXT NOT NULL,
				created_at DATETIME NOT NULL
			);
			CREATE TABLE IF NOT EXISTS alert_acknowledgement_health (
				alert_id TEXT PRIMARY KEY,
				code TEXT NOT NULL,
				health_event_id TEXT NOT NULL UNIQUE,
				detected_at DATETIME NOT NULL
			);
			CREATE TRIGGER IF NOT EXISTS alert_ack_operations_no_update
				BEFORE UPDATE ON alert_acknowledgement_operations
				BEGIN SELECT RAISE(ABORT, 'alert acknowledgement operation history is immutable'); END;
			CREATE TRIGGER IF NOT EXISTS alert_ack_operations_no_delete
				BEFORE DELETE ON alert_acknowledgement_operations
				BEGIN SELECT RAISE(ABORT, 'alert acknowledgement operation history is immutable'); END;
			CREATE TRIGGER IF NOT EXISTS alert_ack_baselines_no_update
				BEFORE UPDATE ON alert_acknowledgement_baselines
				BEGIN SELECT RAISE(ABORT, 'alert acknowledgement baseline history is immutable'); END;
			CREATE TRIGGER IF NOT EXISTS alert_ack_baselines_no_delete
				BEFORE DELETE ON alert_acknowledgement_baselines
				BEGIN SELECT RAISE(ABORT, 'alert acknowledgement baseline history is immutable'); END;
			`)
			if err != nil {
				return fmt.Errorf("create alert acknowledgement projection tables: %w", err)
			}
			return materializeLegacyAlertAcknowledgementBaselines(ex)
		},
	},
	{
		// This singleton is protected current state, not event history. Init
		// commits an update before publishing readiness so a read-only,
		// quota-full, or otherwise unwritable database cannot serve traffic.
		description: "observability v8: add mandatory SQLite readiness state",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS observability_store_readiness (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				verification_generation INTEGER NOT NULL CHECK (verification_generation >= 0),
				last_verified_at DATETIME NOT NULL
			);
			INSERT OR IGNORE INTO observability_store_readiness (
				id, verification_generation, last_verified_at
			) VALUES (1, 0, '1970-01-01T00:00:00Z');
			`)
			if err != nil {
				return fmt.Errorf("create observability store readiness state: %w", err)
			}
			return nil
		},
	},
	{
		description: "observability v8: add exact indexed retention instants and scan integrity guards",
		apply: func(ex dbExecer) error {
			if err := migrateRetentionTimestampUnixNano(ex); err != nil {
				return err
			}
			return installRetentionScanIntegrityTriggers(ex)
		},
	},
	{
		description: "observability v8: retain source-backed finding evidence summaries",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "scan_findings")
			if err != nil || !present {
				return err
			}
			exists, err := hasColumnDB(ex, "scan_findings", "evidence_summary")
			if err != nil {
				return err
			}
			if exists {
				return nil
			}
			if _, err := ex.Exec(`ALTER TABLE scan_findings ADD COLUMN evidence_summary TEXT`); err != nil {
				return fmt.Errorf("alter scan_findings.evidence_summary: %w", err)
			}
			return nil
		},
	},
	{
		// Correlation state is additive protected/index state in audit.db. The
		// migration creates no trigger over audit_events and performs no data
		// scan or backfill, keeping rollback readers compatible with the same
		// database file.
		description: "observability v8: add durable focused correlation ledger",
		apply:       migrateCorrelationStateV8,
	},
	{
		description: "quarantine: separate physical provenance from connector enforcement decisions",
		apply: func(ex dbExecer) error {
			_, err := ex.Exec(`
			CREATE TABLE IF NOT EXISTS quarantine_records (
				id TEXT PRIMARY KEY, target_type TEXT NOT NULL, target_name TEXT NOT NULL,
				original_path TEXT NOT NULL, quarantine_path TEXT NOT NULL UNIQUE,
				content_hash TEXT NOT NULL, reason TEXT, state TEXT NOT NULL DEFAULT 'pending',
				ownership_json TEXT NOT NULL DEFAULT '{}', restore_path TEXT,
				created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
			);
			CREATE TABLE IF NOT EXISTS quarantine_record_connectors (
				quarantine_id TEXT NOT NULL, connector TEXT NOT NULL DEFAULT '',
				associated_at DATETIME NOT NULL, PRIMARY KEY (quarantine_id, connector),
				FOREIGN KEY (quarantine_id) REFERENCES quarantine_records(id) ON DELETE CASCADE
			);
			CREATE INDEX IF NOT EXISTS idx_quarantine_target ON quarantine_records(target_type, target_name, state);
			CREATE INDEX IF NOT EXISTS idx_quarantine_connector ON quarantine_record_connectors(connector, quarantine_id);
			`)
			return err
		},
	},
	{
		// WIN-AUD-070 was originally allocated migration 22. This branch
		// already has append-only migrations through 28, so inserting at 22
		// would reinterpret deployed schema_version rows. On this base the
		// runtime/provenance state is therefore migration 29.
		description: "runtime assets: add durable connector session provenance state",
		apply:       migrateRuntimeAssetState,
	},
	{
		description: "guardrails: add bounded durable tool-call chain state",
		apply:       migrateToolChainState,
	},
	{
		description: "guardrails: add pending tool-call predecessor lifecycle",
		apply:       migrateToolChainPendingState,
	},
	{
		// The sliding-window correlator reads this identity partition after
		// every finding insert and needs the newest bounded candidates. Include
		// both sort keys so the hot path does not build a temporary ordering as
		// scan_findings grows.
		description: "guardrails: index focused correlation candidate windows",
		apply: func(ex dbExecer) error {
			present, err := tableExists(ex, "scan_findings")
			if err != nil || !present {
				return err
			}
			if _, err := ex.Exec(
				`CREATE INDEX IF NOT EXISTS idx_scan_findings_correlation_window ` +
					`ON scan_findings(session_id, agent_instance_id, agent_id, timestamp DESC, id DESC)`,
			); err != nil {
				return fmt.Errorf("create idx_scan_findings_correlation_window: %w", err)
			}
			return nil
		},
	},
	{
		description: historicalEvidencePurgeMigrationDescription,
		apply:       purgeHistoricalEvidence,
	},
	{
		description: "scan findings: add compact distinct lifecycle projection",
		apply:       migrateFindingLifecycleState,
	},
	{
		description: "guardrails: bind pending SQL value sources to authoritative results",
		apply:       migrateToolChainSQLValueSourceState,
	},
	{
		description: "guardrails: bind pending credential sources to authoritative results",
		apply:       migrateToolChainReturnedCredentialSourceState,
	},
	{
		description: configChangeRecordDigestMigrationDescription,
		apply:       migrateAuditEventRecordDigest,
	},
	{
		description: sparseKeyIndexesMigrationDescription,
		apply:       migrateSparseKeyIndexes,
	},
	{
		description: rejectedRecordsMigrationDescription,
		apply:       migrateRejectedRecords,
	},
	{
		description: "MCP inventory: add bounded durable observed tool state",
		apply:       migrateMCPObservedTools,
	},
	{
		description: "MCP inventory: add bounded durable advertised tool state",
		apply:       migrateMCPAdvertisedTools,
	},
	{
		description: "MCP inventory: decouple observed tools from configured server parents",
		apply:       migrateMCPObservedToolCorrelationFields,
	},
	{
		description: "MCP inventory: persist observed collection overflow state",
		apply:       migrateMCPObservedToolCollectionState,
	},
}

// tableExists reports whether the given SQLite table is present.
// Safe to call inside a migration transaction; the query targets
// sqlite_master so it reflects changes made earlier in the same tx.
func tableExists(ex dbExecer, table string) (bool, error) {
	var count int
	err := ex.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table,
	).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("audit: sqlite_master lookup for %q: %w", table, err)
	}
	return count > 0, nil
}

// unreadAuditIndexes are audit.db indexes no query needs. Every hook
// writes several audit rows, and each index is another B-tree page per row in
// the write-ahead log (GAP-0246, B-26), so a store outside Secure Client drops
// them after the migrations, which still create them as main does. The schema
// version does not move, so an older binary opened on the store after a
// rollback runs without them.
//
// The readers of audit_events (the Go store, retention, export and alert
// projection, the Python CLI and TUI, the evidence scripts) filter, join or
// sort on id, timestamp, retention_timestamp_unix_nano, action, severity,
// bucket, event_name, run_id, request_id, session_id, evaluation_id and
// enforcement_action_id; their indexes stay. No reader filters on the columns
// below: the session lifecycle lookup (connector, session_id, agent_id) uses
// idx_audit_session_id, the scan-target join drives from the row id, and the
// TUI filters connectors in memory. The last two are created by the Python
// CLI, which no longer creates them (cli/defenseclaw/db.py); the gateway drops
// what an older CLI left.
var unreadAuditIndexes = []struct{ name, create string }{
	{"idx_audit_policy_id", `CREATE INDEX IF NOT EXISTS idx_audit_policy_id ON audit_events(policy_id)`},
	{"idx_audit_tool_name", `CREATE INDEX IF NOT EXISTS idx_audit_tool_name ON audit_events(tool_name)`},
	{"idx_audit_generation", `CREATE INDEX IF NOT EXISTS idx_audit_generation ON audit_events(generation)`},
	{"idx_audit_sidecar_instance_id", `CREATE INDEX IF NOT EXISTS idx_audit_sidecar_instance_id ON audit_events(sidecar_instance_id)`},
	{"idx_audit_finding_id", `CREATE INDEX IF NOT EXISTS idx_audit_finding_id ON audit_events(finding_id)`},
	{"idx_audit_trace_id", `CREATE INDEX IF NOT EXISTS idx_audit_trace_id ON audit_events(trace_id)`},
	{"idx_audit_turn_id", `CREATE INDEX IF NOT EXISTS idx_audit_turn_id ON audit_events(turn_id)`},
	{"idx_audit_agent_id", `CREATE INDEX IF NOT EXISTS idx_audit_agent_id ON audit_events(agent_id)`},
	{"idx_audit_agent_instance_id", `CREATE INDEX IF NOT EXISTS idx_audit_agent_instance_id ON audit_events(agent_instance_id)`},
	{"idx_audit_scan_id", `CREATE INDEX IF NOT EXISTS idx_audit_scan_id ON audit_events(scan_id)`},
	{"idx_audit_source_timestamp", `CREATE INDEX IF NOT EXISTS idx_audit_source_timestamp ON audit_events(source, timestamp)`},
	{"idx_audit_connector", `CREATE INDEX IF NOT EXISTS idx_audit_connector ON audit_events(connector)`},
	{"idx_audit_action_connector_timestamp", `CREATE INDEX IF NOT EXISTS idx_audit_action_connector_timestamp ON audit_events(action, connector, timestamp DESC)`},
	// These two are the leading columns of a unique index on the same table
	// (sqlite_autoindex_correlation_identifiers_2 and the correlation_receipts
	// primary key), which serves every query they served. Their keys are
	// random digests, so each hook call wrote another random page of each
	// (rel-1-0-3 GAP-0320).
	{"idx_correlation_identifiers_exact", `CREATE INDEX IF NOT EXISTS idx_correlation_identifiers_exact ON correlation_identifiers(connector_instance_id, namespace, identifier_kind, value_digest)`},
	{"idx_correlation_receipts_source", `CREATE INDEX IF NOT EXISTS idx_correlation_receipts_source ON correlation_receipts(connector_instance_id, source_key_digest)`},
	// Three more correlation indexes no query needs (S8 R5). The pending
	// operation's exact key is its primary key; status, the index's last
	// column, only filters the one row the key finds. The from index leads
	// with the two columns that lead the unique key of the relationship
	// (sqlite_autoindex_correlation_relationships_2), so the graph load and
	// the retention keep tests seek that one instead. No query filters
	// relationships by status, with or without the last-seen time: retention
	// orders them by idx_correlation_relationships_seen. A benign hook call
	// wrote about 300 bytes to these three (TestCorrelationLookupsUseUniqueIndexesAfterTheTrim).
	{"idx_correlation_pending_exact", `CREATE INDEX IF NOT EXISTS idx_correlation_pending_exact ON correlation_pending_operations(connector_instance_id, operation_namespace, operation_kind, operation_id, operation_type, scope_kind, scope_id, status)`},
	{"idx_correlation_relationships_from", `CREATE INDEX IF NOT EXISTS idx_correlation_relationships_from ON correlation_relationships(from_kind, from_id, status)`},
	{"idx_correlation_relationships_status", `CREATE INDEX IF NOT EXISTS idx_correlation_relationships_status ON correlation_relationships(status, last_seen_time_unix_nano)`},
}

// trimUnreadAuditIndexes drops the unread indexes, or on a Secure Client
// store makes sure they exist, so its schema stays main's.
func (s *Store) trimUnreadAuditIndexes() error {
	for _, index := range unreadAuditIndexes {
		statement := "DROP INDEX IF EXISTS " + index.name
		if s.secureClientSchema {
			statement = index.create
		}
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("audit: index %s: %w", index.name, err)
		}
	}
	return s.indexRetentionCandidates()
}

// retentionCandidateIndexes serve a retention batch that otherwise read its
// whole table. The pending-operation batch looks for operations that ended
// (status other than active) before the cutoff; no index leads with status or
// the update time, so each batch scanned correlation_pending_operations. A
// session's open operations stay active, so a store of a busy host holds tens
// of thousands of them: on a managed RHEL store with 70,000 active operations
// and a cold page cache the scan took 3.6 s inside the retention transaction,
// which holds the store's writer, and the hooks queued behind the gateway's
// first retention run after a start were closed as a gateway no-answer
// (GAP-1790). The partial index holds only the ended operations, in the
// batch's order, so the batch reads at most its own rows.
//
// Like the unread indexes, this is applied after the migrations without
// moving the schema version: an older binary opened on the store after a
// rollback keeps maintaining the index and does not read it. A Secure Client
// store keeps main's schema, so the index is dropped there.
var retentionCandidateIndexes = []struct{ name, table, create string }{
	{"idx_correlation_pending_retention", "correlation_pending_operations", `CREATE INDEX IF NOT EXISTS idx_correlation_pending_retention
		ON correlation_pending_operations(updated_time_unix_nano, connector_instance_id, operation_id, operation_type)
		WHERE status<>'active'`},
	// The open operations, for the same reason: retention also removes an
	// operation that stayed open for the whole retention window, and must
	// find it without reading the table (issue #1440).
	{"idx_correlation_pending_stale", "correlation_pending_operations", `CREATE INDEX IF NOT EXISTS idx_correlation_pending_stale
		ON correlation_pending_operations(updated_time_unix_nano, connector_instance_id, operation_id, operation_type)
		WHERE status='active'`},
}

func (s *Store) indexRetentionCandidates() error {
	for _, index := range retentionCandidateIndexes {
		// A partial schema without the table: the later readiness checks
		// report what is missing.
		if present, err := tableExists(s.db, index.table); err != nil {
			return err
		} else if !present {
			continue
		}
		statement := index.create
		if s.secureClientSchema {
			statement = "DROP INDEX IF EXISTS " + index.name
		}
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("audit: index %s: %w", index.name, err)
		}
	}
	return nil
}

func (s *Store) Init() error {
	if s == nil || s.db == nil {
		return fmt.Errorf("audit: store is not initialized")
	}
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.closed {
		return fmt.Errorf("audit: store is closed")
	}
	if s.ready.Load() {
		return nil
	}
	// Readiness is published only after every check below succeeds. Keeping the
	// flag false on retry also prevents a partially migrated store from being
	// captured by a new event-history writer.
	s.ready.Store(false)

	// Incremental auto_vacuum can only be enabled before the first table exists.
	// Retention then reclaims freed pages without a blocking full-file VACUUM.
	if err := s.enableIncrementalAutoVacuumIfUnset(); err != nil {
		return err
	}

	// Ensure the schema_version tracking table exists.
	if _, err := s.execDB(context.Background(), "audit", `CREATE TABLE IF NOT EXISTS schema_version (
		version INTEGER PRIMARY KEY,
		applied_at DATETIME NOT NULL
	)`); err != nil {
		return fmt.Errorf("audit: create schema_version table: %w", err)
	}

	current := 0
	row := s.db.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(version), 0) FROM schema_version`)
	if err := s.scanRow(context.Background(), "schema_version_peek", row, &current); err != nil {
		return fmt.Errorf("audit: read schema version: %w", err)
	}

	purgedHistory := false
	for i := current; i < len(migrations); i++ {
		m := migrations[i]
		ver := i + 1
		fmt.Fprintf(s.migrationProgress(), "[audit] applying migration %d: %s\n", ver, m.description)
		if err := s.applyMigration(ver, m); err != nil {
			return err
		}
		purgedHistory = purgedHistory || (current > 0 && m.description == historicalEvidencePurgeMigrationDescription)
	}
	// Before the reclaim below, so the dropped indexes' pages are reclaimed
	// with the purged history.
	if err := s.trimUnreadAuditIndexes(); err != nil {
		return err
	}
	if err := s.keepSecureClientSparseKeyIndexes(); err != nil {
		return err
	}
	if err := s.ensureFieldClassSets(); err != nil {
		return err
	}
	if purgedHistory {
		s.reclaimPurgedHistory()
	}
	if err := ensureJudgeBodyTimestampUnixNano(s.db, legacyJudgeTimestampUnixNanoIndex); err != nil {
		return fmt.Errorf("audit: verify judge timestamp retention index: %w", err)
	}
	// The previous supported binary may have written another legacy ACK row
	// after an operator rolled back. Re-scan idempotently on every current
	// startup before retention or alert mutation can proceed.
	if err := materializeLegacyAlertAcknowledgementBaselines(s.db); err != nil {
		return fmt.Errorf("audit: refresh legacy alert acknowledgement baselines: %w", err)
	}
	// The v8 local event-history anchor is mandatory. Some migration unit
	// fixtures intentionally exercise table-scoped migrations against partial
	// schemas, so individual migration functions remain replayable there; a
	// production Store.Init must nevertheless fail readiness rather than advance
	// successfully with no usable audit_events projection.
	present, err := tableExists(s.db, "audit_events")
	if err != nil {
		return fmt.Errorf("audit: verify mandatory event-history table: %w", err)
	}
	if !present {
		return fmt.Errorf("audit: mandatory event-history table is missing")
	}
	for _, column := range []string{
		"bucket", "event_name", "source", "signal", "payload_json", "projected_record_json",
		"record_schema_version", "projection_hash", "redaction_profile", "mandatory", "record_sha256",
	} {
		exists, err := s.hasColumn("audit_events", column)
		if err != nil {
			return fmt.Errorf("audit: verify mandatory event-history column %s: %w", column, err)
		}
		if !exists {
			return fmt.Errorf("audit: mandatory event-history column %s is missing", column)
		}
	}
	// A Secure Client store records the rejected_records migration without
	// the table (it keeps main's schema), so the same file opened later as a
	// standalone store never got it and every write of the opt-in store
	// failed. The table and its index are created idempotently here, before
	// the retention infrastructure that covers them (GAP-0072).
	if !s.secureClientSchema {
		if err := migrateRejectedRecords(s.db); err != nil {
			return fmt.Errorf("audit: ensure rejected_records: %w", err)
		}
	}
	if err := ensureRetentionTimestampInfrastructure(s.db, !s.secureClientSchema); err != nil {
		return fmt.Errorf("audit: verify event timestamp retention infrastructure: %w", err)
	}
	for _, table := range []string{
		"alert_acknowledgement_projection",
		"alert_acknowledgement_operations",
		"alert_acknowledgement_baselines",
		"alert_acknowledgement_health",
		"observability_store_readiness",
		"correlation_connector_instances",
		"correlation_events",
		"correlation_identifiers",
		"correlation_observations",
		"correlation_relationships",
		"correlation_relationship_evidence",
		"correlation_cursors",
		"correlation_pending_operations",
		"correlation_receipts",
		"correlation_identity_claims",
		"guardrail_chain_partitions",
		"guardrail_chain_events",
		"guardrail_chain_deny_receipts",
		"guardrail_chain_pending_actions",
		"guardrail_chain_pending_boundaries",
		"guardrail_chain_terminal_resets",
		"guardrail_chain_cutoff_barriers",
		"finding_scopes",
		"finding_states",
	} {
		present, err := tableExists(s.db, table)
		if err != nil {
			return fmt.Errorf("audit: verify mandatory SQLite table %s: %w", table, err)
		}
		if !present {
			return fmt.Errorf("audit: mandatory SQLite table %s is missing", table)
		}
	}
	if present, err := s.hasColumn("scan_findings", "finding_fingerprint"); err != nil {
		return fmt.Errorf("audit: verify mandatory finding lifecycle identity: %w", err)
	} else if !present {
		return fmt.Errorf("audit: mandatory finding lifecycle identity is missing")
	}
	// After the mandatory schema checks: its reconcile reads
	// correlation_observations, so a partial store fails on the missing
	// table or column, not inside the lone-row reconcile.
	if err := s.ensureHookLoneTracking(); err != nil {
		return err
	}
	if err := s.verifyMandatoryPragmas(context.Background()); err != nil {
		return err
	}
	if err := s.proveDurableWrite(context.Background()); err != nil {
		return err
	}
	if err := revalidateHardenedAuditSQLite(s.dbPathGuard); err != nil {
		return fmt.Errorf("audit: revalidate database paths after initialization: %w", err)
	}

	s.prepareStatements(context.Background())
	if !s.secureClientSchema && !s.noReadPool && s.dbPathGuard != nil && !s.dbPathGuard.inMemory {
		if s.readDB == nil {
			readDB, readErr := s.openReadPool()
			if readErr == nil {
				s.readDB = readDB
			} else if err := revalidateHardenedAuditSQLite(s.dbPathGuard); err != nil {
				return fmt.Errorf("audit: revalidate database paths after read pool open: %w", err)
			}
		}
	}
	s.ready.Store(true)
	return nil
}

// Ready reports whether migrations, mandatory schema/pragmas, a committed
// write, and post-migration path checks all succeeded and the store remains
// open. It is intentionally safe for health/readiness polling.
func (s *Store) Ready() bool {
	return s != nil && s.db != nil && s.ready.Load()
}

// DatabasePath returns the immutable constructor path identity for internal
// runtime binding checks. Callers must not include it in telemetry or errors;
// it exists so an already-open process-stable Store cannot be paired with an
// observability plan that names a different SQLite database.
func (s *Store) DatabasePath() string {
	if s == nil {
		return ""
	}
	return s.dbPath
}

// HasAuditEventID reports whether a durable event-history row already owns id.
// Spool replay uses this before re-offering an occurrence after a crash.
func (s *Store) HasAuditEventID(ctx context.Context, id string) (bool, error) {
	if s == nil || !s.Ready() || id == "" {
		return false, errors.New("audit: event lookup requires a ready store and id")
	}
	var one int
	err := s.scanRow(ctx, "audit", s.queryPool().QueryRowContext(ctx,
		`SELECT 1 FROM audit_events WHERE id = ?`, id), &one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return one == 1, err
}

// StoredHookVerdict is the decision a stored hook record holds, as the
// record stores it: the action and the reason in a connector hook row's
// envelope, or the effective action and the reason of a hook_decision
// record. A field the row does not hold, or holds in a form that is not
// text (a redaction profile removed it), is empty.
type StoredHookVerdict struct {
	Action, Reason string
	// ReasonRedacted: the row holds a reason that is not text (a redaction
	// profile transformed it), so Reason is empty and proves nothing.
	ReasonRedacted bool
}

// StoredHookVerdict returns the decision the stored hook record id holds.
// found is false when no row owns id.
func (s *Store) StoredHookVerdict(ctx context.Context, id string) (verdict StoredHookVerdict, found bool, err error) {
	if s == nil || !s.Ready() || id == "" {
		return StoredHookVerdict{}, false, errors.New("audit: hook decision lookup requires a ready store and id")
	}
	var envelope, decision StoredHookVerdict
	err = s.scanRow(ctx, "audit", s.queryPool().QueryRowContext(ctx, `SELECT
		CASE WHEN json_valid(COALESCE(structured_json,''))
			THEN COALESCE(json_extract(structured_json,'$.action'),'') ELSE '' END,
		CASE WHEN json_valid(COALESCE(structured_json,'')) AND json_type(structured_json,'$.reason') = 'text'
			THEN json_extract(structured_json,'$.reason') ELSE '' END,
		json_valid(COALESCE(structured_json,'')) AND COALESCE(json_type(structured_json,'$.reason'),'null') NOT IN ('text','null'),
		CASE WHEN json_valid(COALESCE(projected_record_json,''))
			THEN COALESCE(json_extract(projected_record_json,'$.body."defenseclaw.guardrail.effective_action"'),'') ELSE '' END,
		CASE WHEN json_valid(COALESCE(projected_record_json,''))
				AND json_type(projected_record_json,'$.body."defenseclaw.guardrail.reason"') = 'text'
			THEN json_extract(projected_record_json,'$.body."defenseclaw.guardrail.reason"') ELSE '' END,
		json_valid(COALESCE(projected_record_json,'')) AND
			COALESCE(json_type(projected_record_json,'$.body."defenseclaw.guardrail.reason"'),'null') NOT IN ('text','null')
		FROM audit_events WHERE id = ?`, id), &envelope.Action, &envelope.Reason, &envelope.ReasonRedacted,
		&decision.Action, &decision.Reason, &decision.ReasonRedacted)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredHookVerdict{}, false, nil
	}
	if err != nil {
		return StoredHookVerdict{}, false, err
	}
	if envelope.Action != "" {
		return envelope, true, nil
	}
	return decision, true, nil
}

// LatestHookVerdictOfEvent returns the verdict of the newest hook record
// (connector-hook or connector-hook-synthetic row, or a hook_decision record)
// observed for the semantic event id, so a repeat of that delivery can tell
// what the audit last recorded for it. found is false when no hook record is
// linked to the event (GAP-1060).
func (s *Store) LatestHookVerdictOfEvent(ctx context.Context, semanticEventID string) (verdict StoredHookVerdict, found bool, err error) {
	if s == nil || !s.Ready() || semanticEventID == "" {
		return StoredHookVerdict{}, false, errors.New("audit: hook verdict lookup requires a ready store and a semantic event id")
	}
	var id string
	// A benign per-user allow keeps only its hook_decision row (#1384), so
	// that row kind is a hook record too; both kinds stay readable.
	err = s.scanRow(ctx, "audit", s.queryPool().QueryRowContext(ctx, `SELECT event.id
		FROM correlation_observations AS observation JOIN audit_events AS event ON event.id = observation.record_id
		WHERE observation.semantic_event_id = ? AND event.action IN (?, ?, ?)
		ORDER BY observation.observed_time_unix_nano DESC, event.timestamp DESC, event.rowid DESC LIMIT 1`,
		semanticEventID, string(ActionConnectorHook), string(ActionConnectorHookSynthetic), hookDecisionEventName), &id)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredHookVerdict{}, false, nil
	}
	if err != nil {
		return StoredHookVerdict{}, false, err
	}
	return s.StoredHookVerdict(ctx, id)
}

// correlationEventExists reports whether the correlation ledger still holds
// the semantic event id.
func (s *Store) correlationEventExists(ctx context.Context, id string) bool {
	if s == nil || !s.Ready() || id == "" {
		return false
	}
	var one int
	return s.scanRow(ctx, "audit", s.queryPool().QueryRowContext(ctx,
		`SELECT 1 FROM correlation_events WHERE semantic_event_id = ?`, id), &one) == nil
}

// DatabaseFileReplaced reports whether the database path no longer names
// the file this store opened: it was deleted or replaced while the gateway
// ran. SQLite keeps writing to the open, unlinked file, so every new audit
// record is lost until the gateway opens the store again (GAP-0325).
func (s *Store) DatabaseFileReplaced() bool {
	if s == nil {
		return false
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.closed || s.dbPathGuard == nil || s.dbPathGuard.inMemory || s.dbPathGuard.pinned == nil {
		return false
	}
	pinned, err := s.dbPathGuard.pinned.Stat()
	if err != nil {
		return false
	}
	current, err := os.Lstat(s.dbPathGuard.path)
	if os.IsNotExist(err) {
		return true
	}
	return err == nil && !os.SameFile(pinned, current)
}

// acquireReady pins the store against Close for one mandatory v8 transaction.
// The returned release function must be called on every successful acquire.
func (s *Store) acquireReady() (func(), error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("audit: mandatory SQLite event history is unavailable")
	}
	s.lifecycleMu.RLock()
	if s.closed || !s.ready.Load() {
		s.lifecycleMu.RUnlock()
		return nil, fmt.Errorf("audit: mandatory SQLite event history is not ready")
	}
	return s.lifecycleMu.RUnlock, nil
}

func (s *Store) verifyMandatoryPragmas(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("audit: SQLite pragma verification context is required")
	}
	for _, pragma := range auditMandatoryIntegerPragmas {
		var got int64
		row := s.db.QueryRowContext(ctx, "PRAGMA "+pragma.name)
		if err := s.scanRow(ctx, "audit_pragma_"+pragma.name, row, &got); err != nil {
			return fmt.Errorf("audit: verify SQLite %s pragma: %w", pragma.name, err)
		}
		if pragma.name == "cache_size" && s.pageCacheKiB > 0 {
			pragma.want = -int64(s.pageCacheKiB)
		}
		if got != pragma.want && (pragma.name != "busy_timeout" || got != 0 || !s.writeLockHeld()) {
			return fmt.Errorf("audit: SQLite %s pragma is %d, want %d", pragma.name, got, pragma.want)
		}
	}
	var journalMode string
	if err := s.scanRow(ctx, "audit_pragma_journal_mode",
		s.db.QueryRowContext(ctx, "PRAGMA journal_mode"), &journalMode); err != nil {
		return fmt.Errorf("audit: verify SQLite journal_mode pragma: %w", err)
	}
	wantJournalMode := "wal"
	if s.dbPath == ":memory:" {
		wantJournalMode = "memory"
	}
	if !strings.EqualFold(journalMode, wantJournalMode) {
		return fmt.Errorf("audit: SQLite journal_mode is %q, want %q", journalMode, wantJournalMode)
	}
	return nil
}

func (s *Store) proveDurableWrite(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("audit: SQLite readiness write context is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("audit: begin mandatory SQLite readiness write: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	result, err := txExecContextObserved(ctx, tx, "audit_readiness_write", s.sqliteBusyObservabilityV8(), `
		UPDATE observability_store_readiness
		SET verification_generation = verification_generation + 1,
			last_verified_at = ?
		WHERE id = 1`, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("audit: mandatory SQLite readiness write failed: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("audit: mandatory SQLite readiness state is invalid")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("audit: commit mandatory SQLite readiness write: %w", err)
	}
	var generation int64
	if err := s.scanRow(ctx, "audit_readiness_readback",
		s.db.QueryRowContext(ctx, `SELECT verification_generation
			FROM observability_store_readiness WHERE id = 1`), &generation); err != nil {
		return fmt.Errorf("audit: verify mandatory SQLite readiness write: %w", err)
	}
	if generation <= 0 {
		return fmt.Errorf("audit: mandatory SQLite readiness write was not durable")
	}
	return nil
}

// storeMigrationTx is the transaction a store's migration runs in; it tells a
// migration that installs a schema object whose form depends on the store
// (the retention insert trigger) which form this store keeps.
type storeMigrationTx struct {
	*sql.Tx
	secureClient bool
	// ctx bounds every statement of the migration. The statements run in
	// SQLite C code that database/sql cannot stop, so a cancelled ctx is the
	// only way to turn a stalled ALTER or schema re-parse into an error
	// (GAP-0664). A zero value means no bound.
	ctx context.Context
	// run, when set, counts the statements that finished, for the
	// migration's watchdog (GAP-0945).
	run *migrationRun
}

func (tx storeMigrationTx) finished() {
	if tx.run != nil {
		tx.run.statements.Add(1)
	}
}

func (tx storeMigrationTx) secureClientMigration() bool { return tx.secureClient }

func (tx storeMigrationTx) context() context.Context {
	if tx.ctx == nil {
		return context.Background()
	}
	return tx.ctx
}

func (tx storeMigrationTx) Exec(query string, args ...any) (sql.Result, error) {
	defer tx.finished()
	return tx.ExecContext(tx.context(), query, args...)
}

func (tx storeMigrationTx) Query(query string, args ...any) (*sql.Rows, error) {
	defer tx.finished()
	return tx.QueryContext(tx.context(), query, args...)
}

func (tx storeMigrationTx) QueryRow(query string, args ...any) *sql.Row {
	defer tx.finished()
	return tx.QueryRowContext(tx.context(), query, args...)
}

const (
	// migrationTestTimeout bounds one schema migration of a store a test
	// binary opens: well under go test's 10 minute default, so a stall
	// fails that test, naming the migration, instead of the package
	// timing out (GAP-0945).
	migrationTestTimeout = 3 * time.Minute
	// migrationProgressInterval is how often the watchdog of a running
	// migration reports.
	migrationProgressInterval = 5 * time.Minute
)

// migrationRun is one schema migration's context and watchdog.
//
// A migration has no time limit in the gateway (GAP-0945). A one-time
// migration of a large audit database (the history purge, an index on
// every retention table) can take many minutes on a slow disk; a limit
// would roll it back, fail Init, and redo the same work on every restart,
// so the gateway would never start. Instead the watchdog says on stderr,
// every migrationProgressInterval, that the migration still runs and how
// many of its statements finished, and names a check in which none did.
type migrationRun struct {
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	statements atomic.Int64
}

// startMigration starts migration ver of component ("audit",
// "judge_body"). limit over 0 bounds it (tests); otherwise a store a test
// binary opens gets migrationTestTimeout and the gateway no bound.
func startMigration(component string, ver int, description string, limit time.Duration) *migrationRun {
	limit = migrationLimit(limit, testing.Testing())
	r := &migrationRun{done: make(chan struct{})}
	if limit > 0 {
		r.ctx, r.cancel = context.WithTimeout(context.Background(), limit)
	} else {
		r.ctx, r.cancel = context.WithCancel(context.Background())
	}
	go r.watch(os.Stderr, component, ver, description, time.Now(), migrationProgressInterval)
	return r
}

// migrationLimit is a migration's time limit, 0 for none: limit when over
// 0, else migrationTestTimeout in a test binary and none in the gateway.
func migrationLimit(limit time.Duration, underTest bool) time.Duration {
	switch {
	case limit > 0:
		return limit
	case underTest:
		return migrationTestTimeout
	}
	return 0
}

func (r *migrationRun) watch(w io.Writer, component string, ver int, description string, start time.Time, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	last := int64(-1)
	for {
		select {
		case <-r.done:
			return
		case <-tick.C:
			n := r.statements.Load()
			state := "running"
			if n == last {
				state = "no statement finished since the last report (one long statement, or a stall)"
			}
			last = n
			fmt.Fprintf(w, "[%s] migration %d (%s) still running after %s, %d statements done: %s. "+
				"Do not stop the gateway: a stopped migration rolls back and starts over.\n",
				component, ver, description, time.Since(start).Round(time.Second), n, state)
		}
	}
}

func (r *migrationRun) finish() {
	close(r.done)
	r.cancel()
}

// applyMigration runs a single migration inside a transaction so that both the
// DDL and the schema_version bump are atomic. On failure the transaction is
// rolled back and the version remains unchanged, making retries safe.
func (s *Store) applyMigration(ver int, m migration) error {
	run := startMigration("audit", ver, m.description, s.migrationTimeout)
	defer run.finish()
	ctx := run.ctx
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("audit: begin migration %d: %w", ver, err)
	}
	defer tx.Rollback() //nolint:errcheck

	if err := m.apply(storeMigrationTx{Tx: tx, secureClient: s.secureClientSchema, ctx: ctx, run: run}); err != nil {
		return fmt.Errorf("audit: migration %d (%s): %w", ver, m.description, err)
	}
	if _, err := txExecContextObserved(ctx, tx, "migration_version_insert", s.sqliteBusyObservabilityV8(), `INSERT INTO schema_version (version, applied_at) VALUES (?, ?)`,
		ver, time.Now().UTC()); err != nil {
		return fmt.Errorf("audit: record migration %d: %w", ver, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("audit: commit migration %d: %w", ver, err)
	}
	return nil
}

func (s *Store) enableIncrementalAutoVacuumIfUnset() error {
	if s == nil || s.db == nil {
		return fmt.Errorf("audit: store is not initialized")
	}
	var mode int
	if err := s.db.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return fmt.Errorf("audit: read auto_vacuum: %w", err)
	}
	if mode == 2 {
		return nil
	}
	var tables int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return fmt.Errorf("audit: inspect auto_vacuum eligibility: %w", err)
	}
	if tables > 0 {
		return nil
	}
	if _, err := s.db.Exec(`PRAGMA auto_vacuum=INCREMENTAL`); err != nil {
		return fmt.Errorf("audit: enable incremental auto_vacuum: %w", err)
	}
	// WAL-opened files already have a header page, so the pragma does not
	// persist until VACUUM rewrites the empty database.
	if _, err := s.db.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("audit: apply incremental auto_vacuum: %w", err)
	}
	return nil
}

// SchemaVersion returns the current schema version number.
func (s *Store) SchemaVersion() (int, error) {
	var v int
	err := s.scanRow(context.Background(), "schema_version",
		s.db.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(version), 0) FROM schema_version`), &v)
	return v, err
}

// hasColumnDB checks if a table has a specific column. Accepts dbExecer so it
// works inside transactions too.
func hasColumnDB(ex dbExecer, table, column string) (bool, error) {
	if !knownTables[table] {
		return false, fmt.Errorf("audit: hasColumn called with unknown table %q", table)
	}
	rows, err := ex.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, fmt.Errorf("audit: pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultV   sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultV, &primaryKey); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// knownTables is the set of tables hasColumn is allowed to inspect.
var knownTables = map[string]bool{
	"audit_events":          true,
	"scan_results":          true,
	"findings":              true,
	"actions":               true,
	"target_snapshots":      true,
	"network_egress_events": true,
	"judge_responses":       true,
	"schema_version":        true,
	// v7 additions
	"scan_findings":   true,
	"finding_states":  true,
	"finding_scopes":  true,
	"activity_events": true,
	"sink_health":     true,
	// Observability v8 alert acknowledgement protected state.
	"alert_acknowledgement_projection": true,
	"alert_acknowledgement_operations": true,
	"alert_acknowledgement_baselines":  true,
	"alert_acknowledgement_health":     true,
	"observability_store_readiness":    true,
	// Observability v8 durable correlation state. These are all additive
	// tables in the existing audit database.
	"correlation_connector_instances":   true,
	"correlation_events":                true,
	"correlation_identifiers":           true,
	"correlation_observations":          true,
	"correlation_relationships":         true,
	"correlation_relationship_evidence": true,
	"correlation_cursors":               true,
	"correlation_pending_operations":    true,
	"correlation_receipts":              true,
	"correlation_identity_claims":       true,
	// Bounded, content-free state for nine fixed tool-call chain slots.
	"guardrail_chain_partitions":         true,
	"guardrail_chain_events":             true,
	"guardrail_chain_deny_receipts":      true,
	"guardrail_chain_pending_actions":    true,
	"guardrail_chain_pending_boundaries": true,
	"guardrail_chain_terminal_resets":    true,
	"guardrail_chain_cutoff_barriers":    true,
	// Connector/session selection and load provenance (WIN-AUD-070/071).
	"runtime_asset_state":         true,
	"mcp_observed_tools":          true,
	"mcp_observed_tool_parents":   true,
	"mcp_observed_tool_state":     true,
	"mcp_advertised_tools":        true,
	"mcp_advertised_tool_parents": true,
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	if !knownTables[table] {
		return false, fmt.Errorf("audit: hasColumn called with unknown table %q", table)
	}
	rows, err := s.queryDB(context.Background(), "audit", fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, fmt.Errorf("audit: pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultV   sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultV, &primaryKey); err != nil {
			return false, fmt.Errorf("audit: scan pragma table_info(%s): %w", table, err)
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// --- Audit Events ---

func (s *Store) LogEvent(e Event) error {
	if e.ID == "" {
		e.ID = observability.NewTimeOrderedID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.Actor == "" {
		e.Actor = "defenseclaw"
	}
	if e.RunID == "" {
		e.RunID = currentRunID()
	}

	// Stamp the provenance quartet and per-process sidecar UUID for historical
	// direct inserts and migration/replay tooling. Runtime producers use the
	// generated v8 writer, but pre-existing databases still need this store API
	// to preserve fully populated rows. The snapshot is always taken from
	// version.Current() so a single wire run shows consistent
	// schema/content/generation across every event; pre-stamped
	// callers keep their values so historical replays stay stable.
	prov := version.Current()
	if e.SchemaVersion == 0 {
		e.SchemaVersion = prov.SchemaVersion
	}
	if e.ContentHash == "" {
		e.ContentHash = prov.ContentHash
	}
	if e.Generation == 0 {
		e.Generation = prov.Generation
	}
	if e.BinaryVersion == "" {
		e.BinaryVersion = prov.BinaryVersion
	}
	if e.SidecarInstanceID == "" {
		e.SidecarInstanceID = ProcessAgentInstanceID()
	}

	structuredJSON, err := encodeStructuredPayload(e.Structured)
	if err != nil {
		return fmt.Errorf("audit: marshal structured payload: %w", err)
	}

	ts := e.Timestamp.Format(time.RFC3339Nano)
	_, err = s.execDB(context.Background(), "audit",
		`INSERT INTO audit_events (id, timestamp, action, target, actor, details, structured_json, severity,
			run_id, trace_id, request_id,
			session_id, turn_id, agent_name, agent_instance_id, policy_id, destination_app, tool_name, tool_id,
			schema_version, content_hash, generation, binary_version, agent_id, sidecar_instance_id,
			connector, step_idx, enforced, rule_pack_dir, retention_timestamp_unix_nano)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, ts, e.Action, e.Target, e.Actor, e.Details, structuredJSON, e.Severity,
		nullStr(e.RunID), nullStr(e.TraceID), nullStr(e.RequestID),
		nullStr(e.SessionID), nullStr(e.TurnID), nullStr(e.AgentName), nullStr(e.AgentInstanceID),
		nullStr(e.PolicyID), nullStr(e.DestinationApp), nullStr(e.ToolName), nullStr(e.ToolID),
		nullInt(e.SchemaVersion), nullStr(e.ContentHash), nullUint64(e.Generation),
		nullStr(e.BinaryVersion), nullStr(e.AgentID), nullStr(e.SidecarInstanceID),
		nullStr(e.Connector), nullInt(e.StepIdx), nullBool(e.Enforced),
		nullStr(e.RulePackDir), retentionInstantOf(ts),
	)
	if err != nil {
		return fmt.Errorf("audit: log event: %w", err)
	}
	return nil
}

// ActivityEventRow is the SQLite shape for migration #8 activity_events.
type ActivityEventRow struct {
	ID                string    `json:"id"`
	Timestamp         time.Time `json:"timestamp"`
	Actor             string    `json:"actor"`
	Action            string    `json:"action"`
	TargetType        string    `json:"target_type"`
	TargetID          string    `json:"target_id"`
	Reason            string    `json:"reason,omitempty"`
	BeforeJSON        string    `json:"before_json,omitempty"`
	AfterJSON         string    `json:"after_json,omitempty"`
	DiffJSON          string    `json:"diff_json,omitempty"`
	VersionFrom       string    `json:"version_from,omitempty"`
	VersionTo         string    `json:"version_to,omitempty"`
	RequestID         string    `json:"request_id,omitempty"`
	TraceID           string    `json:"trace_id,omitempty"`
	RunID             string    `json:"run_id,omitempty"`
	SchemaVersion     int       `json:"schema_version,omitempty"`
	ContentHash       string    `json:"content_hash,omitempty"`
	Generation        uint64    `json:"generation,omitempty"`
	BinaryVersion     string    `json:"binary_version,omitempty"`
	AgentID           string    `json:"agent_id,omitempty"`
	SidecarInstanceID string    `json:"sidecar_instance_id,omitempty"`
}

// InsertActivityEvent persists a full operator mutation row (no redaction).
func (s *Store) InsertActivityEvent(a ActivityEventRow) error {
	if a.ID == "" {
		return fmt.Errorf("audit: activity id required")
	}
	if a.Timestamp.IsZero() {
		a.Timestamp = time.Now().UTC()
	}
	if a.RunID == "" {
		a.RunID = currentRunID()
	}
	_, err := s.execDB(context.Background(), "audit",
		`INSERT INTO activity_events (
			id, timestamp, actor, action, target_type, target_id, reason,
			before_json, after_json, diff_json, version_from, version_to,
			request_id, trace_id, run_id,
			schema_version, content_hash, generation, binary_version,
			agent_id, sidecar_instance_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Timestamp.Format(time.RFC3339Nano),
		a.Actor, a.Action, a.TargetType, a.TargetID, anyString(a.Reason),
		anyString(a.BeforeJSON), anyString(a.AfterJSON), anyString(a.DiffJSON),
		anyString(a.VersionFrom), anyString(a.VersionTo),
		anyString(a.RequestID), anyString(a.TraceID), anyString(a.RunID),
		nullInt(a.SchemaVersion), anyString(a.ContentHash), nullUint64(a.Generation),
		anyString(a.BinaryVersion), anyString(a.AgentID), anyString(a.SidecarInstanceID),
	)
	if err != nil {
		return fmt.Errorf("audit: insert activity event: %w", err)
	}
	return nil
}

// SinkHealthInput is one row in sink_health (migration #9).
type SinkHealthInput struct {
	ID                string
	Timestamp         time.Time
	SinkName          string
	SinkKind          string
	Outcome           string // delivered | failed | dropped_queue | dropped_circuit
	StatusCode        int    // HTTP status; 0 → NULL
	LatencyMs         int64
	BatchSize         int
	Error             string
	QueueDepth        int
	DroppedCount      int
	SchemaVersion     int
	ContentHash       string
	Generation        uint64
	BinaryVersion     string
	SidecarInstanceID string
}

// InsertSinkHealth records a single sink delivery attempt outcome.
func (s *Store) InsertSinkHealth(h SinkHealthInput) error {
	if h.ID == "" {
		h.ID = observability.NewTimeOrderedID()
	}
	if h.Timestamp.IsZero() {
		h.Timestamp = time.Now().UTC()
	}
	var status sql.NullInt64
	if h.StatusCode > 0 {
		status = sql.NullInt64{Int64: int64(h.StatusCode), Valid: true}
	}
	_, err := s.execDB(context.Background(), "audit",
		`INSERT INTO sink_health (
			id, timestamp, sink_name, sink_kind, outcome,
			status_code, latency_ms, batch_size, error,
			queue_depth, dropped_count,
			schema_version, content_hash, generation, binary_version,
			sidecar_instance_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.Timestamp.Format(time.RFC3339Nano),
		h.SinkName, h.SinkKind, h.Outcome,
		status, h.LatencyMs, h.BatchSize, anyString(h.Error),
		nullInt(h.QueueDepth), nullInt(h.DroppedCount),
		nullInt(h.SchemaVersion), nullStr(h.ContentHash), nullUint64(h.Generation),
		nullStr(h.BinaryVersion), nullStr(h.SidecarInstanceID),
	)
	if err != nil {
		return fmt.Errorf("audit: insert sink health: %w", err)
	}
	return nil
}

// ListActivityEvents returns recent activity rows, newest first.
func (s *Store) ListActivityEvents(limit int) ([]ActivityEventRow, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.queryDB(context.Background(), "audit", `
		SELECT id, timestamp, actor, action, target_type, target_id, COALESCE(reason,''),
			COALESCE(before_json,''), COALESCE(after_json,''), COALESCE(diff_json,''),
			COALESCE(version_from,''), COALESCE(version_to,''),
			COALESCE(request_id,''), COALESCE(trace_id,''), COALESCE(run_id,''),
			COALESCE(schema_version,0), COALESCE(content_hash,''), COALESCE(generation,0),
			COALESCE(binary_version,''), COALESCE(agent_id,''), COALESCE(sidecar_instance_id,'')
		FROM activity_events ORDER BY `+s.timeOrderForTable("activity_events", "", true)+` LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("audit: list activity events: %w", err)
	}
	defer rows.Close()

	var out []ActivityEventRow
	for rows.Next() {
		var a ActivityEventRow
		var ts string
		var gen sql.NullInt64
		var schema sql.NullInt64
		if err := rows.Scan(
			&a.ID, &ts, &a.Actor, &a.Action, &a.TargetType, &a.TargetID, &a.Reason,
			&a.BeforeJSON, &a.AfterJSON, &a.DiffJSON,
			&a.VersionFrom, &a.VersionTo,
			&a.RequestID, &a.TraceID, &a.RunID,
			&schema, &a.ContentHash, &gen,
			&a.BinaryVersion, &a.AgentID, &a.SidecarInstanceID,
		); err != nil {
			return nil, fmt.Errorf("audit: scan activity: %w", err)
		}
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			a.Timestamp = t
		}
		if schema.Valid {
			a.SchemaVersion = int(schema.Int64)
		}
		if gen.Valid {
			a.Generation = uint64(gen.Int64)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// JudgeResponse is the persisted shape of a single LLM-judge call
// (prompt-injection or PII detector). Rows are only written when
// guardrail.retain_judge_bodies is true — without that flag the sink
// pipeline receives a redacted placeholder and SQLite stores
// nothing, which is the safer default for PII.
type JudgeResponse struct {
	ID         string
	Timestamp  time.Time
	Kind       string
	Direction  string
	Model      string
	Action     string
	Severity   string
	LatencyMs  int64
	ParseError string
	Raw        string

	// Correlation + forensics fields (Phase 3/5). All are optional
	// at the call site — empty values persist as NULL so the audit
	// store stays usable for older callers (migration tests, ad-hoc
	// scripts) that haven't been updated yet.
	RequestID         string
	TraceID           string
	RunID             string
	SessionID         string
	InputHash         string  // sha256 of the judge input, never the raw input
	Confidence        float64 // 0–1 score, 0 when the judge did not return one
	FailClosedApplied bool    // set when a judge parse/timeout error forced a block
	InspectedModel    string  // the upstream model whose traffic we judged
	PromptTemplateID  string  // optional template identifier for drift diagnosis

	// v7 provenance + identity (Track 3 writer)
	SchemaVersion     int
	ContentHash       string
	Generation        uint64
	BinaryVersion     string
	AgentID           string
	AgentInstanceID   string
	SidecarInstanceID string
	PolicyID          string
	DestinationApp    string
	ToolName          string
	ToolID            string
}

// MaxJudgeRawBytes is the upper bound on the raw_response body
// stored in SQLite. Judge models occasionally echo entire
// conversation histories (we've seen >1MB); without a cap, a
// runaway response can bloat the audit DB by gigabytes and
// degrade query performance. 64KiB keeps every realistic
// detection trace intact while preventing pathological blowup.
const MaxJudgeRawBytes = 64 * 1024

// JudgeBatch is the *sql.Tx-backed batch handle returned from
// Store.BeginJudgeBatch. Exported so the gateway worker can declare
// its dependency on the concrete type without an internal-only
// import path. We deliberately do NOT expose the *sql.Tx itself —
// the interface stays tight (Insert / Commit / Rollback) so future
// callers cannot accidentally mix in random queries that defeat
// the per-batch fsync-amortization guarantee.
type JudgeBatch struct {
	tx                 *sql.Tx
	ctx                context.Context
	sqliteBusyObserver SQLiteBusyObservabilityV8
	// lifecycleMu serializes Commit and Rollback. Callers may retry either
	// finalizer concurrently, and the dedicated JudgeBodyStore attaches an
	// RWMutex release callback that must run exactly once.
	lifecycleMu sync.Mutex
	committed   bool
	// release is non-nil only for the dedicated JudgeBodyStore. It holds a
	// runtime read lock for the complete transaction so a cutover cannot race
	// a batch that passed the readiness gate.
	release func()
}

// InsertJudgeResponse writes one row inside the transaction. The
// statement is identical to the single-row path above so any future
// column additions only need updating in one place. We keep this
// method intentionally close to InsertJudgeResponse so reviewers can
// see the parity at a glance.
func (b *JudgeBatch) InsertJudgeResponse(e JudgeResponse) error {
	if b == nil || b.tx == nil {
		return fmt.Errorf("audit: judge batch handle is nil")
	}
	if e.Raw == "" {
		return nil
	}
	if e.ID == "" {
		e.ID = observability.NewTimeOrderedID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.RunID == "" {
		e.RunID = currentRunID()
	}
	timestampUnixNano, err := judgeBodyUnixNano(e.Timestamp)
	if err != nil {
		return fmt.Errorf("audit: normalize judge batch timestamp: %w", err)
	}
	raw := truncateJudgeRaw(e.Raw, MaxJudgeRawBytes)
	failClosed := 0
	if e.FailClosedApplied {
		failClosed = 1
	}
	if _, err := txExecContextObserved(b.ctx, b.tx, "audit_batch_insert", b.sqliteBusyObserver,
		`INSERT INTO judge_responses
			(id, timestamp, timestamp_unix_nano, kind, direction, model, action, severity, latency_ms,
			 parse_error, raw_response, request_id, trace_id, run_id, session_id, input_hash,
			 confidence, fail_closed_applied, inspected_model, prompt_template_id,
			 schema_version, content_hash, generation, binary_version,
			 agent_id, agent_instance_id, sidecar_instance_id,
			 policy_id, destination_app, tool_name, tool_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID,
		e.Timestamp.Format(time.RFC3339Nano),
		timestampUnixNano,
		e.Kind,
		nullStr(e.Direction),
		nullStr(e.Model),
		nullStr(e.Action),
		nullStr(e.Severity),
		e.LatencyMs,
		nullStr(e.ParseError),
		raw,
		nullStr(e.RequestID),
		nullStr(e.TraceID),
		nullStr(e.RunID),
		nullStr(e.SessionID),
		nullStr(e.InputHash),
		e.Confidence,
		failClosed,
		nullStr(e.InspectedModel),
		nullStr(e.PromptTemplateID),
		nullInt(e.SchemaVersion),
		nullStr(e.ContentHash),
		int64(e.Generation),
		nullStr(e.BinaryVersion),
		nullStr(e.AgentID),
		nullStr(e.AgentInstanceID),
		nullStr(e.SidecarInstanceID),
		nullStr(e.PolicyID),
		nullStr(e.DestinationApp),
		nullStr(e.ToolName),
		nullStr(e.ToolID),
	); err != nil {
		return fmt.Errorf("audit: judge batch insert: %w", err)
	}
	return nil
}

// Commit closes the transaction. We only flip b.committed=true on
// SUCCESS; a failed Commit leaves the handle in a state where the
// caller's Rollback() will still drive tx.Rollback() to release the
// connection. Without that order the connection can stay pinned in
// "transaction-in-progress" mode until the *sql.DB pool closes the
// underlying connection, blocking subsequent writes.
//
// After a successful Commit, every subsequent Commit/Rollback call
// on this handle is a no-op so a buggy caller cannot accidentally
// double-commit.
func (b *JudgeBatch) Commit() error {
	if b == nil {
		return fmt.Errorf("audit: judge batch handle is nil")
	}
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	if b.tx == nil {
		return fmt.Errorf("audit: judge batch handle is nil")
	}
	if b.committed {
		return nil
	}
	if err := b.tx.Commit(); err != nil {
		return err
	}
	b.committed = true
	b.releaseRuntime()
	return nil
}

// Rollback is the cleanup path on commit failure or per-row error.
// Idempotent so the worker can call it without tracking whether
// Commit already ran successfully (in which case Rollback is a
// no-op). When Commit FAILED, b.committed stays false and we
// genuinely drive tx.Rollback() — which is the bug-fix that keeps
// the SQLite connection from being pinned mid-tx.
func (b *JudgeBatch) Rollback() error {
	if b == nil {
		return nil
	}
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	if b.tx == nil {
		return nil
	}
	if b.committed {
		return nil
	}
	// Mark committed BEFORE calling tx.Rollback so a concurrent
	// retry (or a buggy double-call) doesn't fire two rollbacks
	// on the same handle, which would surface as
	// "sql: transaction has already been committed or rolled back".
	b.committed = true
	err := b.tx.Rollback()
	b.releaseRuntime()
	return err
}

func (b *JudgeBatch) releaseRuntime() {
	if b == nil || b.release == nil {
		return
	}
	b.release()
	b.release = nil
}

// BeginJudgeBatch opens a transaction dedicated to a single batch of
// judge_responses inserts. The gateway's async writer goroutine uses
// this to amortize SQLite's per-tx fsync over up to 32 rows.
//
// We return a typed handle so the worker can keep its loop tight:
// InsertJudgeResponse + Commit/Rollback are the only operations
// needed.
func (s *Store) BeginJudgeBatch(ctx context.Context) (*JudgeBatch, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("audit: begin judge batch: %w", err)
	}
	return &JudgeBatch{tx: tx, ctx: ctx, sqliteBusyObserver: s.sqliteBusyObservabilityV8()}, nil
}

// InsertJudgeResponse persists a single judge body. The caller is
// expected to supply a non-empty Raw; an empty body is treated as a
// no-op so the "retain off" path does not waste a row per request.
//
// Large raw_response payloads are truncated to MaxJudgeRawBytes with
// a terminal "…[truncated N bytes]" marker preserved so operators
// can see exactly how much was clipped. Truncation is UTF-8 safe —
// we rewind to the last codepoint boundary before appending the
// marker so downstream JSON decoders don't trip on partial runes.
func (s *Store) InsertJudgeResponse(e JudgeResponse) error {
	if e.Raw == "" {
		return nil
	}
	if e.ID == "" {
		e.ID = observability.NewTimeOrderedID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.RunID == "" {
		e.RunID = currentRunID()
	}
	timestampUnixNano, err := judgeBodyUnixNano(e.Timestamp)
	if err != nil {
		return fmt.Errorf("audit: normalize judge timestamp: %w", err)
	}
	raw := truncateJudgeRaw(e.Raw, MaxJudgeRawBytes)
	failClosed := 0
	if e.FailClosedApplied {
		failClosed = 1
	}
	_, err = s.execDB(context.Background(), "audit",
		`INSERT INTO judge_responses
			(id, timestamp, timestamp_unix_nano, kind, direction, model, action, severity, latency_ms,
			 parse_error, raw_response, request_id, trace_id, run_id, session_id, input_hash,
			 confidence, fail_closed_applied, inspected_model, prompt_template_id,
			 schema_version, content_hash, generation, binary_version,
			 agent_id, agent_instance_id, sidecar_instance_id,
			 policy_id, destination_app, tool_name, tool_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID,
		e.Timestamp.Format(time.RFC3339Nano),
		timestampUnixNano,
		e.Kind,
		nullStr(e.Direction),
		nullStr(e.Model),
		nullStr(e.Action),
		nullStr(e.Severity),
		e.LatencyMs,
		nullStr(e.ParseError),
		raw,
		nullStr(e.RequestID),
		nullStr(e.TraceID),
		nullStr(e.RunID),
		nullStr(e.SessionID),
		nullStr(e.InputHash),
		e.Confidence,
		failClosed,
		nullStr(e.InspectedModel),
		nullStr(e.PromptTemplateID),
		nullInt(e.SchemaVersion),
		nullStr(e.ContentHash),
		nullUint64(e.Generation),
		nullStr(e.BinaryVersion),
		nullStr(e.AgentID),
		nullStr(e.AgentInstanceID),
		nullStr(e.SidecarInstanceID),
		nullStr(e.PolicyID),
		nullStr(e.DestinationApp),
		nullStr(e.ToolName),
		nullStr(e.ToolID),
	)
	if err != nil {
		return fmt.Errorf("audit: insert judge response: %w", err)
	}
	return nil
}

// truncateJudgeRaw clips raw at maxBytes codepoint-safely and
// appends a marker so operators can see how much was dropped.
// Exported via test-internal access; kept lowercase to discourage
// callers outside the audit store.
func truncateJudgeRaw(raw string, maxBytes int) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	// Walk back to the start of the last complete UTF-8 rune so
	// we do not slice inside a multi-byte codepoint.
	cut := maxBytes
	for cut > 0 && raw[cut]&0xC0 == 0x80 {
		cut--
	}
	dropped := len(raw) - cut
	return raw[:cut] + fmt.Sprintf("…[truncated %d bytes]", dropped)
}

// ListJudgeResponses returns the most recent N persisted judge bodies,
// newest first. Intended for operator review via the CLI / TUI once
// retention is turned on during an incident.
func (s *Store) ListJudgeResponses(limit int) ([]JudgeResponse, error) {
	if err := verifyJudgeBodyTimestampUnixNanoReady(s.db); err != nil {
		return nil, fmt.Errorf("audit: judge timestamp readiness: %w", err)
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.queryDB(context.Background(), "audit", `
		SELECT id, timestamp, timestamp_unix_nano, kind, COALESCE(direction,''), COALESCE(model,''),
			COALESCE(action,''), COALESCE(severity,''), COALESCE(latency_ms,0),
			COALESCE(parse_error,''), raw_response,
			COALESCE(request_id,''), COALESCE(trace_id,''), COALESCE(run_id,''),
			COALESCE(session_id,''), COALESCE(input_hash,''), COALESCE(confidence,0),
			COALESCE(fail_closed_applied,0),
			COALESCE(inspected_model,''), COALESCE(prompt_template_id,''),
			COALESCE(schema_version,0), COALESCE(content_hash,''), COALESCE(generation,0), COALESCE(binary_version,''),
			COALESCE(agent_id,''), COALESCE(agent_instance_id,''), COALESCE(sidecar_instance_id,''),
			COALESCE(policy_id,''), COALESCE(destination_app,''), COALESCE(tool_name,''), COALESCE(tool_id,'')
		FROM judge_responses
		ORDER BY timestamp_unix_nano DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("audit: list judge responses: %w", err)
	}
	defer rows.Close()

	out := make([]JudgeResponse, 0, limit)
	for rows.Next() {
		var r JudgeResponse
		var ts string
		var timestampUnixNano int64
		var failClosed int
		var gen int64
		if err := rows.Scan(&r.ID, &ts, &timestampUnixNano, &r.Kind, &r.Direction, &r.Model,
			&r.Action, &r.Severity, &r.LatencyMs, &r.ParseError, &r.Raw,
			&r.RequestID, &r.TraceID, &r.RunID, &r.SessionID, &r.InputHash, &r.Confidence,
			&failClosed, &r.InspectedModel, &r.PromptTemplateID,
			&r.SchemaVersion, &r.ContentHash, &gen, &r.BinaryVersion,
			&r.AgentID, &r.AgentInstanceID, &r.SidecarInstanceID,
			&r.PolicyID, &r.DestinationApp, &r.ToolName, &r.ToolID); err != nil {
			return nil, fmt.Errorf("audit: scan judge response: %w", err)
		}
		r.Generation = uint64(gen)
		r.FailClosedApplied = failClosed != 0
		if err := assignJudgeResponseTimestamp(&r, ts, timestampUnixNano, "audit: list judge responses"); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: iterate judge responses: %w", err)
	}
	return out, nil
}

// GetJudgeResponsesByRequestID returns every judge row tied to the
// supplied correlation ID, newest first. Used by the TUI Judge panel
// (Phase 4) to pivot from a verdict row into all the judge calls
// that contributed to it.
func (s *Store) GetJudgeResponsesByRequestID(requestID string) ([]JudgeResponse, error) {
	if requestID == "" {
		return nil, nil
	}
	if err := verifyJudgeBodyTimestampUnixNanoReady(s.db); err != nil {
		return nil, fmt.Errorf("audit: judge timestamp readiness: %w", err)
	}
	rows, err := s.queryDB(context.Background(), "audit", `
		SELECT id, timestamp, timestamp_unix_nano, kind, COALESCE(direction,''), COALESCE(model,''),
			COALESCE(action,''), COALESCE(severity,''), COALESCE(latency_ms,0),
			COALESCE(parse_error,''), raw_response,
			COALESCE(request_id,''), COALESCE(trace_id,''), COALESCE(run_id,''),
			COALESCE(session_id,''), COALESCE(input_hash,''), COALESCE(confidence,0),
			COALESCE(fail_closed_applied,0),
			COALESCE(inspected_model,''), COALESCE(prompt_template_id,''),
			COALESCE(schema_version,0), COALESCE(content_hash,''), COALESCE(generation,0), COALESCE(binary_version,''),
			COALESCE(agent_id,''), COALESCE(agent_instance_id,''), COALESCE(sidecar_instance_id,''),
			COALESCE(policy_id,''), COALESCE(destination_app,''), COALESCE(tool_name,''), COALESCE(tool_id,'')
		FROM judge_responses WHERE request_id = ?
		ORDER BY timestamp_unix_nano DESC, id DESC`, requestID)
	if err != nil {
		return nil, fmt.Errorf("audit: judge by request_id: %w", err)
	}
	defer rows.Close()

	var out []JudgeResponse
	for rows.Next() {
		var r JudgeResponse
		var ts string
		var timestampUnixNano int64
		var failClosed int
		var gen int64
		if err := rows.Scan(&r.ID, &ts, &timestampUnixNano, &r.Kind, &r.Direction, &r.Model,
			&r.Action, &r.Severity, &r.LatencyMs, &r.ParseError, &r.Raw,
			&r.RequestID, &r.TraceID, &r.RunID, &r.SessionID, &r.InputHash, &r.Confidence,
			&failClosed, &r.InspectedModel, &r.PromptTemplateID,
			&r.SchemaVersion, &r.ContentHash, &gen, &r.BinaryVersion,
			&r.AgentID, &r.AgentInstanceID, &r.SidecarInstanceID,
			&r.PolicyID, &r.DestinationApp, &r.ToolName, &r.ToolID); err != nil {
			return nil, fmt.Errorf("audit: scan judge row: %w", err)
		}
		r.Generation = uint64(gen)
		r.FailClosedApplied = failClosed != 0
		if err := assignJudgeResponseTimestamp(&r, ts, timestampUnixNano, "audit: judge by request_id"); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertScanResult(id, scannerName, target string, ts time.Time, durationMs int64, findingCount int, maxSeverity, rawJSON string) error {
	runID := currentRunID()
	_, err := s.execDB(context.Background(), "audit",
		`INSERT INTO scan_results (id, scanner, target, timestamp, duration_ms, finding_count, max_severity, raw_json, run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, scannerName, target, ts, durationMs, findingCount, maxSeverity, rawJSON, nullStr(runID),
	)
	if err != nil {
		return fmt.Errorf("audit: insert scan result: %w", err)
	}
	return nil
}

func (s *Store) InsertFinding(id, scanID, severity, title, description, location, remediation, scannerName, tags string) error {
	_, err := s.execDB(context.Background(), "audit",
		`INSERT INTO findings (id, scan_id, severity, title, description, location, remediation, scanner, tags)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, scanID, severity, title, description, location, remediation, scannerName, tags,
	)
	if err != nil {
		return fmt.Errorf("audit: insert finding: %w", err)
	}
	return nil
}

func (s *Store) ListEvents(limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}

	rows, err := s.queryDB(context.Background(), "audit",
		`SELECT id, timestamp, action, target, actor, details, `+s.structuredJSONReadSQL("")+`, severity,
		        run_id, trace_id, request_id,
		        session_id, turn_id, agent_name, agent_instance_id, policy_id,
		        destination_app, tool_name, tool_id,
		        schema_version, content_hash, generation, binary_version,
		        agent_id, sidecar_instance_id,
		        connector, step_idx, enforced, rule_pack_dir
		 FROM audit_events ORDER BY `+s.auditEventsNewestFirst()+` LIMIT ?`, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("audit: list events: %w", err)
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		e, err := scanAuditEventRow(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// auditEventsNewestFirst is the ORDER BY of ListEvents: newest first by the
// exact instant the retention trigger parses from the timestamp text, then
// insert order. The RFC3339Nano text itself does not sort in time order: it
// drops trailing zeros (".12345Z" sorts after ".123451Z") and keeps the zone
// offset, so macOS microsecond clocks listed sandbox phases out of order
// (rel-1-0-2:GAP-0484). A read-only store over a database from before the
// v8 retention migration (an unmigrated 0.8.x store; kept while 0.8.x
// upgrades are supported) has no such column and sorts by julianday instead.
func (s *Store) auditEventsNewestFirst() string {
	return s.auditEventsNewestFirstForAlias("")
}

func (s *Store) auditEventsNewestFirstForAlias(alias string) string {
	if alias != "" {
		alias += "."
	}
	if ok, err := hasColumnDB(s.db, "audit_events", "retention_timestamp_unix_nano"); err == nil && ok {
		return alias + "retention_timestamp_unix_nano DESC, " + alias + "rowid DESC"
	}
	return "julianday(" + alias + "timestamp) DESC, " + alias + "rowid DESC"
}

// timeOrderForTable uses the exact timestamp filled by the retention migration.
// The date fallback keeps read-only access to older audit databases working.
func (s *Store) timeOrderForTable(table, alias string, newest bool) string {
	direction := " DESC"
	if !newest {
		direction = " ASC"
	}
	prefix := ""
	if alias != "" {
		prefix = alias + "."
	}
	instant := "julianday(" + prefix + "timestamp)"
	if ok, err := hasColumnDB(s.db, table, "retention_timestamp_unix_nano"); err == nil && ok {
		instant = prefix + "retention_timestamp_unix_nano"
	}
	return instant + direction + ", " + prefix + "rowid" + direction
}

// scanAuditEventRow holds the column-scan logic of ListEvents so the
// Observability Phase 6 columns (session_id, turn_id, agent_name,
// agent_instance_id, policy_id, destination_app, tool_name, tool_id) are
// threaded through the struct in a single place.
func scanAuditEventRow(rows rowScanner) (Event, error) {
	var e Event
	var (
		target, details, structuredJSON, severity               sql.NullString
		runID, traceID, requestID                               sql.NullString
		sessionID, turnID, agentName, agentInstanceID, policyID sql.NullString
		destinationApp, toolName, toolID                        sql.NullString
		schemaVerI                                              sql.NullInt64
		contentHashStr, binaryVerStr                            sql.NullString
		generation                                              sql.NullInt64
		agentID, sidecarInst                                    sql.NullString
		connector, rulePackDir                                  sql.NullString
		stepIdx, enforced                                       sql.NullInt64
	)
	if err := rows.Scan(
		&e.ID, &e.Timestamp, &e.Action, &target, &e.Actor, &details, &structuredJSON, &severity,
		&runID, &traceID, &requestID,
		&sessionID, &turnID, &agentName, &agentInstanceID, &policyID,
		&destinationApp, &toolName, &toolID,
		&schemaVerI, &contentHashStr, &generation, &binaryVerStr,
		&agentID, &sidecarInst,
		&connector, &stepIdx, &enforced, &rulePackDir,
	); err != nil {
		return Event{}, fmt.Errorf("audit: scan row: %w", err)
	}
	e.Target = target.String
	e.Details = details.String
	structured, err := decodeStructuredPayload(structuredJSON)
	if err != nil {
		return Event{}, err
	}
	e.Structured = structured
	e.Severity = severity.String
	e.RunID = runID.String
	e.TraceID = traceID.String
	e.RequestID = requestID.String
	e.SessionID = sessionID.String
	e.TurnID = turnID.String
	e.AgentName = agentName.String
	e.AgentInstanceID = agentInstanceID.String
	e.PolicyID = policyID.String
	e.DestinationApp = destinationApp.String
	e.ToolName = toolName.String
	e.ToolID = toolID.String
	if schemaVerI.Valid {
		e.SchemaVersion = int(schemaVerI.Int64)
	}
	if contentHashStr.Valid {
		e.ContentHash = contentHashStr.String
	}
	if generation.Valid {
		e.Generation = uint64(generation.Int64)
	}
	if binaryVerStr.Valid {
		e.BinaryVersion = binaryVerStr.String
	}
	if agentID.Valid {
		e.AgentID = agentID.String
	}
	if sidecarInst.Valid {
		e.SidecarInstanceID = sidecarInst.String
	}
	if connector.Valid {
		e.Connector = connector.String
	}
	if stepIdx.Valid {
		e.StepIdx = int(stepIdx.Int64)
	}
	if enforced.Valid {
		e.Enforced = enforced.Int64 == 1
	}
	if rulePackDir.Valid {
		e.RulePackDir = rulePackDir.String
	}
	return e, nil
}

// rowScanner lets scanAuditEventRow accept *sql.Rows without importing
// database/sql at the call site.
type rowScanner interface {
	Scan(dest ...interface{}) error
}

// --- Actions ---

// SetAction upserts the full action state for a target's global
// (connector="") entry.
func (s *Store) SetAction(targetType, targetName, sourcePath string, state ActionState, reason string) error {
	return s.SetActionForConnector(targetType, targetName, "", sourcePath, state, reason)
}

// SetActionForConnector upserts the full action state for a target scoped to
// connector (connector="" = global). See ActionEntry.Connector (SK-4).
func (s *Store) SetActionForConnector(targetType, targetName, connector, sourcePath string, state ActionState, reason string) error {
	actionsJSON, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("audit: marshal actions: %w", err)
	}
	id := observability.NewTimeOrderedID()
	now := time.Now().UTC()
	_, err = s.execDB(context.Background(), "audit",
		`INSERT INTO actions (id, target_type, target_name, source_path, actions_json, reason, updated_at, connector)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
		   actions_json = excluded.actions_json,
		   reason = excluded.reason,
		   updated_at = excluded.updated_at,
		   source_path = COALESCE(excluded.source_path, source_path)`,
		id, targetType, targetName, nullStr(sourcePath), string(actionsJSON), reason, now, connector,
	)
	if err != nil {
		return fmt.Errorf("audit: set action: %w", err)
	}
	return nil
}

// SetActionField updates a single action dimension on a target's global
// (connector="") entry without touching others.
func (s *Store) SetActionField(targetType, targetName, field, value, reason string) error {
	return s.SetActionFieldForConnector(targetType, targetName, "", field, value, reason)
}

// SetActionFieldForConnector updates a single action dimension scoped to
// connector (connector="" = global). See ActionEntry.Connector (SK-4).
func (s *Store) SetActionFieldForConnector(targetType, targetName, connector, field, value, reason string) error {
	if err := validateActionFieldAndValue(field, value); err != nil {
		return err
	}
	id := observability.NewTimeOrderedID()
	now := time.Now().UTC()
	path := "$." + field
	initJSON := "{}"
	switch field {
	case "install":
		initJSON = fmt.Sprintf(`{"install":"%s"}`, value)
	case "file":
		initJSON = fmt.Sprintf(`{"file":"%s"}`, value)
	case "runtime":
		initJSON = fmt.Sprintf(`{"runtime":"%s"}`, value)
	}
	update := "json_set(actions_json, ?, ?)"
	if field == "runtime" {
		// A runtime value written here has no deciding path recorded with
		// it (SetRuntimeDisableForConnector), so it carries none.
		update = "json_remove(" + update + ", '$.runtime_source')"
	}
	query :=
		`INSERT INTO actions (id, target_type, target_name, source_path, actions_json, reason, updated_at, connector)
		 VALUES (?, ?, ?, NULL, ?, ?, ?, ?)
		 ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
		   actions_json = ` + update + `,
		   reason = excluded.reason,
		   updated_at = excluded.updated_at`
	_, err := s.execDB(context.Background(), "audit", query, id, targetType, targetName, initJSON, reason, now, connector, path, value)
	if err != nil {
		return fmt.Errorf("audit: set action field %s: %w", field, err)
	}
	return nil
}

// SetRuntimeDisableForConnector records runtime=disable on the row scoped to
// connector together with the path whose admission decided it, in one
// statement: the row's source_path and its runtime_source
// (ActionEntry.RuntimeSource). A reader that must know the runtime disable
// is this admission's own decision, not an older row under the same name,
// checks RuntimeSource.
func (s *Store) SetRuntimeDisableForConnector(targetType, targetName, connector, sourcePath, reason string) error {
	initJSON, err := json.Marshal(map[string]string{"runtime": "disable", "runtime_source": sourcePath})
	if err != nil {
		return fmt.Errorf("audit: marshal runtime disable: %w", err)
	}
	_, err = s.execDB(context.Background(), "audit",
		`INSERT INTO actions (id, target_type, target_name, source_path, actions_json, reason, updated_at, connector)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
		   actions_json = json_set(actions_json, '$.runtime', 'disable', '$.runtime_source', ?),
		   source_path = COALESCE(excluded.source_path, source_path),
		   reason = excluded.reason,
		   updated_at = excluded.updated_at`,
		observability.NewTimeOrderedID(), targetType, targetName, nullStr(sourcePath), string(initJSON), reason,
		time.Now().UTC(), connector, sourcePath,
	)
	if err != nil {
		return fmt.Errorf("audit: set runtime disable: %w", err)
	}
	return nil
}

// SetSourcePath updates just the source_path for a target's global
// (connector="") action row.
func (s *Store) SetSourcePath(targetType, targetName, path string) error {
	return s.SetSourcePathForConnector(targetType, targetName, "", path)
}

// SetSourcePathForConnector updates source_path for the row scoped to
// connector (connector="" = global). See ActionEntry.Connector (SK-4).
func (s *Store) SetSourcePathForConnector(targetType, targetName, connector, path string) error {
	_, err := s.execDB(context.Background(), "audit",
		`UPDATE actions SET source_path = ? WHERE target_type = ? AND target_name = ? AND connector = ?`,
		path, targetType, targetName, connector,
	)
	if err != nil {
		return fmt.Errorf("audit: set source path: %w", err)
	}
	return nil
}

// ClearActionField removes a single dimension from the global (connector="")
// actions JSON. Deletes the row if all dimensions are empty afterward.
func (s *Store) ClearActionField(targetType, targetName, field string) error {
	return s.ClearActionFieldForConnector(targetType, targetName, "", field)
}

// ClearActionFieldForConnector removes a single dimension from the actions
// JSON of the row scoped to connector (connector="" = global). Deletes the row
// if all dimensions are empty afterward. See ActionEntry.Connector (SK-4).
func (s *Store) ClearActionFieldForConnector(targetType, targetName, connector, field string) error {
	if err := validateActionFieldAndValue(field, ""); err != nil {
		return err
	}
	remove := "json_remove(actions_json, ?)"
	if field == "runtime" {
		remove = "json_remove(actions_json, ?, '$.runtime_source')" // its provenance goes with it
	}
	_, err := s.execDB(context.Background(), "audit",
		`UPDATE actions SET actions_json = `+remove+`, updated_at = ?
		 WHERE target_type = ? AND target_name = ? AND connector = ?`,
		"$."+field, time.Now().UTC(), targetType, targetName, connector,
	)
	if err != nil {
		return fmt.Errorf("audit: clear action field %s: %w", field, err)
	}
	// Clean up rows with no active actions
	_, _ = s.execDB(context.Background(), "audit",
		`DELETE FROM actions WHERE target_type = ? AND target_name = ? AND connector = ? AND actions_json IN ('{}', 'null', '')`,
		targetType, targetName, connector,
	)
	return nil
}

// RemoveAction deletes the global (connector="") action row for a target.
func (s *Store) RemoveAction(targetType, targetName string) error {
	return s.RemoveActionForConnector(targetType, targetName, "")
}

// RemoveActionForConnector deletes the action row scoped to connector
// (connector="" = global). See ActionEntry.Connector (SK-4).
func (s *Store) RemoveActionForConnector(targetType, targetName, connector string) error {
	_, err := s.execDB(context.Background(), "audit",
		`DELETE FROM actions WHERE target_type = ? AND target_name = ? AND connector = ?`,
		targetType, targetName, connector,
	)
	if err != nil {
		return fmt.Errorf("audit: remove action: %w", err)
	}
	return nil
}

// GetAction returns the global (connector="") action entry for a target, or
// nil if none exists.
func (s *Store) GetAction(targetType, targetName string) (*ActionEntry, error) {
	return s.GetActionForConnector(targetType, targetName, "")
}

// GetActionForConnector returns the action entry scoped to connector
// (connector="" = global), or nil if none exists. This is an exact-match
// lookup: callers wanting most-specific-wins resolution (connector then global
// fallback) compose two lookups. See ActionEntry.Connector (SK-4).
func (s *Store) GetActionForConnector(targetType, targetName, connector string) (*ActionEntry, error) {
	var e ActionEntry
	var sourcePath, reason, actionsJSON sql.NullString
	err := s.scanRow(context.Background(), "get_action",
		s.queryPool().QueryRowContext(context.Background(),
			`SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
		 FROM actions WHERE target_type = ? AND target_name = ? AND connector = ?`,
			targetType, targetName, connector,
		), &e.ID, &e.TargetType, &e.TargetName, &sourcePath, &actionsJSON, &reason, &e.UpdatedAt, &e.Connector)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: get action: %w", err)
	}
	e.SourcePath = sourcePath.String
	e.Reason = reason.String
	e.parseActions(actionsJSON.String)
	return &e, nil
}

// HasAction checks if a target's global (connector="") entry has a specific
// field set to a specific value.
func (s *Store) HasAction(targetType, targetName, field, value string) (bool, error) {
	return s.HasActionForConnector(targetType, targetName, "", field, value)
}

// HasActionForConnector checks if the entry scoped to connector (connector=""
// = global) has a specific field set to a specific value. Exact-match: callers
// wanting most-specific-wins resolution compose connector + global lookups.
// See ActionEntry.Connector (SK-4).
func (s *Store) HasActionForConnector(targetType, targetName, connector, field, value string) (bool, error) {
	if err := validateActionFieldAndValue(field, value); err != nil {
		return false, err
	}
	var count int
	query := fmt.Sprintf(
		`SELECT COUNT(*) FROM actions WHERE target_type = ? AND target_name = ? AND connector = ? AND json_extract(actions_json, '$.%s') = ?`,
		field)
	err := s.scanRow(context.Background(), "has_action",
		s.queryPool().QueryRowContext(context.Background(), query, targetType, targetName, connector, value), &count)
	if err != nil {
		return false, fmt.Errorf("audit: has action: %w", err)
	}
	return count > 0, nil
}

// ListByAction returns all entries (across all connectors) where a given field
// has a given value. Each entry carries its own Connector.
func (s *Store) ListByAction(field, value string) ([]ActionEntry, error) {
	if err := validateActionFieldAndValue(field, value); err != nil {
		return nil, err
	}
	query := fmt.Sprintf(
		`SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
		 FROM actions WHERE json_extract(actions_json, '$.%s') = ?
		 ORDER BY updated_at DESC`, field)
	return s.queryActions(query, value)
}

// ListByActionAndType filters by both action field/value and target_type,
// across all connectors. Each entry carries its own Connector.
func (s *Store) ListByActionAndType(field, value, targetType string) ([]ActionEntry, error) {
	if err := validateActionFieldAndValue(field, value); err != nil {
		return nil, err
	}
	query := fmt.Sprintf(
		`SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
		 FROM actions WHERE json_extract(actions_json, '$.%s') = ? AND target_type = ?
		 ORDER BY updated_at DESC`, field)
	return s.queryActions(query, value, targetType)
}

// ListActionsByType returns all action entries for a given target type, across
// all connectors. Each entry carries its own Connector (SK-4).
func (s *Store) ListActionsByType(targetType string) ([]ActionEntry, error) {
	return s.ListActionsByTypeContext(context.Background(), targetType)
}

// ListActionsByTypeContext is ListActionsByType that stops waiting for the
// store when ctx ends, so a caller on a bounded path (a hook call) is not held
// by a connection that something else keeps.
func (s *Store) ListActionsByTypeContext(ctx context.Context, targetType string) ([]ActionEntry, error) {
	return s.queryActionsContext(ctx,
		`SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
		 FROM actions WHERE target_type = ? ORDER BY updated_at DESC`, targetType)
}

// ListActionsByTypeForConnector returns action entries for a target type
// scoped to exactly one connector (connector="" = global only). See
// ActionEntry.Connector (SK-4).
func (s *Store) ListActionsByTypeForConnector(targetType, connector string) ([]ActionEntry, error) {
	return s.queryActions(
		`SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
		 FROM actions WHERE target_type = ? AND connector = ? ORDER BY updated_at DESC`, targetType, connector)
}

// ListAllActions returns every action entry, across all connectors. Each entry
// carries its own Connector.
func (s *Store) ListAllActions() ([]ActionEntry, error) {
	return s.queryActions(
		`SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
		 FROM actions ORDER BY updated_at DESC`)
}

func (s *Store) queryActions(query string, args ...any) ([]ActionEntry, error) {
	return s.queryActionsContext(context.Background(), query, args...)
}

func (s *Store) queryActionsContext(ctx context.Context, query string, args ...any) ([]ActionEntry, error) {
	rows, err := s.queryDB(ctx, "audit", query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: query actions: %w", err)
	}
	defer rows.Close()

	var entries []ActionEntry
	for rows.Next() {
		var e ActionEntry
		var sourcePath, reason, actionsJSON sql.NullString
		if err := rows.Scan(&e.ID, &e.TargetType, &e.TargetName, &sourcePath, &actionsJSON, &reason, &e.UpdatedAt, &e.Connector); err != nil {
			return nil, fmt.Errorf("audit: scan action row: %w", err)
		}
		e.SourcePath = sourcePath.String
		e.Reason = reason.String
		e.parseActions(actionsJSON.String)
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (e *ActionEntry) parseActions(actionsJSON string) {
	if actionsJSON == "" {
		return
	}
	var stored struct {
		ActionState
		RuntimeSource string `json:"runtime_source"`
	}
	_ = json.Unmarshal([]byte(actionsJSON), &stored)
	e.Actions, e.RuntimeSource = stored.ActionState, stored.RuntimeSource
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func encodeStructuredPayload(payload map[string]any) (sql.NullString, error) {
	if len(payload) == 0 {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

func decodeStructuredPayload(raw sql.NullString) (map[string]any, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil, nil
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw.String), &payload); err != nil {
		return nil, fmt.Errorf("audit: decode structured payload: %w", err)
	}
	return payload, nil
}

func nullInt(v int) sql.NullInt64 {
	if v == 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(v), Valid: true}
}

func nullUint64(v uint64) sql.NullInt64 {
	if v == 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(v), Valid: true}
}

// nullBool persists a bool as a nullable INTEGER: true -> 1, false ->
// NULL. NULL (rather than 0) for the false case keeps `WHERE enforced=1`
// queries clean and lets legacy rows (which predate the column) and
// non-enforcement events share the same "absent" representation.
func nullBool(b bool) sql.NullInt64 {
	if !b {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: 1, Valid: true}
}

func anyString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func validateActionFieldAndValue(field, value string) error {
	switch field {
	case "install":
		switch value {
		case "", "block", "allow", "none":
			return nil
		default:
			return fmt.Errorf("audit: invalid install action value %q", value)
		}
	case "file":
		switch value {
		case "", "quarantine", "none":
			return nil
		default:
			return fmt.Errorf("audit: invalid file action value %q", value)
		}
	case "runtime":
		switch value {
		case "", "disable", "enable":
			return nil
		default:
			return fmt.Errorf("audit: invalid runtime action value %q", value)
		}
	default:
		return fmt.Errorf("audit: invalid action field %q", field)
	}
}

// --- TUI Queries ---

type ScanResultRow struct {
	ID           string    `json:"id"`
	Scanner      string    `json:"scanner"`
	Target       string    `json:"target"`
	Timestamp    time.Time `json:"timestamp"`
	DurationMs   int64     `json:"duration_ms"`
	FindingCount int       `json:"finding_count"`
	MaxSeverity  string    `json:"max_severity"`
}

type FindingRow struct {
	ID          string `json:"id"`
	ScanID      string `json:"scan_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Location    string `json:"location"`
	Remediation string `json:"remediation"`
	Scanner     string `json:"scanner"`
}

type AlertAcknowledgementTarget struct {
	AlertID           string
	ProjectionVersion int64
}

// AlertAcknowledgementSelector is the storage boundary for alert-review
// previews. AlertIDs are an exact, repeatable mode; all other fields select
// only currently active (unreviewed) alerts.
type AlertAcknowledgementSelector struct {
	AlertIDs  []string
	Connector string
	Target    string
	Severity  string
	Since     time.Time
	Before    time.Time
}

const alertNonAllowOutcomeSQL = `'alert','ask','block','blocked','confirm','deny','denied',
	'fail','failed','failure','quarantine','quarantined','reject','rejected',
	'revoked','terminated','timed_out'`

// SandboxEgressCodeHarnessFetch is the decision code of a refused request a
// sandbox's harness makes on its own and does without (OpenCode's model
// catalog, the Codex tip download). The refusal is expected: it is audited
// at INFO, but no alert (GAP-0130). Mirrors
// ALERT_AUDIT_ONLY_DECISION_CODES in cli/defenseclaw/alert_semantics.py.
const SandboxEgressCodeHarnessFetch = "SANDBOX_EGRESS_HARNESS_FETCH"

// SandboxEgressCodeLookupRefused is the decision code of OpenShell's refusal
// of a sandbox's name lookup. OpenShell judges the connection that follows
// on its own, and that denial is the alert; the lookup is audited at INFO
// (GAP-0134).
const SandboxEgressCodeLookupRefused = "SANDBOX_EGRESS_LOOKUP_REFUSED"

// auditOnlyEgressCode reports a decision code of a refusal that is audited
// only: no alert, no defenseclaw.egress.events point and no blocked count on
// the Sandboxes dashboard.
func auditOnlyEgressCode(code string) bool {
	return code == SandboxEgressCodeHarnessFetch || code == SandboxEgressCodeLookupRefused
}

// auditOnlyEgressSQL keeps the refusals that are audited only off the alert
// queue.
const auditOnlyEgressSQL = `COALESCE(CASE WHEN json_valid(COALESCE(event.payload_json,''))
		THEN json_extract(event.payload_json, '$."defenseclaw.network.decision_code"') END, '')
		NOT IN ('` + SandboxEgressCodeHarnessFetch + `','` + SandboxEgressCodeLookupRefused + `')`

func canonicalAlertOutcomeSQL() string {
	return `LOWER(COALESCE(
		CASE WHEN json_valid(COALESCE(event.payload_json,''))
			THEN json_extract(event.payload_json,
				'$."defenseclaw.enforcement.effective_action"') END,
		CASE WHEN json_valid(COALESCE(event.payload_json,''))
			THEN json_extract(event.payload_json,
				'$."defenseclaw.guardrail.decision"') END,
		CASE WHEN json_valid(COALESCE(event.payload_json,''))
			THEN json_extract(event.payload_json,
				'$."defenseclaw.network.decision"') END,
		CASE WHEN json_valid(COALESCE(event.payload_json,''))
			THEN json_extract(event.payload_json,
				'$."defenseclaw.network.policy_outcome"') END,
		CASE WHEN json_valid(COALESCE(event.payload_json,''))
			THEN json_extract(event.payload_json,
				'$."defenseclaw.scan.verdict"') END,
		CASE WHEN json_valid(COALESCE(event.projected_record_json,''))
			THEN json_extract(event.projected_record_json,'$.outcome') END,
		event.action,''))`
}

func legacyExplicitAlertSQL() string {
	return `(
		LOWER(COALESCE(event.action,'')) IN (` + alertNonAllowOutcomeSQL + `)
		OR LOWER(COALESCE(event.action,'')) LIKE '%-failure'
		OR LOWER(COALESCE(event.action,'')) LIKE '%-failed'
		OR (
			LOWER(COALESCE(event.action,'')) = 'connector-hook'
			AND (
				COALESCE(event.enforced, 0) = 1
				OR (
					INSTR(' ' || LOWER(COALESCE(event.details,'')) || ' ',
						' mode=observe ') = 0
					AND (
						INSTR(' ' || LOWER(COALESCE(event.details,'')) || ' ',
							' action=block ') > 0
						OR INSTR(' ' || LOWER(COALESCE(event.details,'')) || ' ',
							' action=deny ') > 0
					)
				)
			)
		)
	)`
}

// connectorEnforcedAlertSQL preserves the native-connector alert contract for
// hook records that predate the canonical enforcement.action bucket. Only an
// attributed, actually enforced decision is actionable; observe-mode and
// unattributed hook telemetry remain outside the alert queue.
func connectorEnforcedAlertSQL() string {
	return `(
		LOWER(COALESCE(event.action,'')) = 'connector-hook'
		AND COALESCE(event.enforced, 0) = 1
		AND LENGTH(TRIM(COALESCE(event.connector,''))) > 0
	)`
}

// alertEligibilitySQL is the one alert-queue predicate. The legacy finding
// actions are alerts when their severity is real, whether an older gateway
// wrote them without a bucket or a current one files them under
// security.finding with a legacy.audit.* event name (GAP-0187).
func alertEligibilitySQL(legacyActionPlaceholders string) string {
	findingTagsPath := `$."defenseclaw.finding.tags"`
	canonicalOutcome := canonicalAlertOutcomeSQL()
	legacyExplicit := legacyExplicitAlertSQL()
	return `(
		` + connectorEnforcedAlertSQL() + `
		OR
		(
			event.bucket = 'security.finding'
			AND event.event_name = 'finding.observed'
			AND UPPER(COALESCE(event.severity,'')) IN
				('CRITICAL','HIGH','MEDIUM','LOW','ERROR','WARNING')
			AND NOT EXISTS (
				SELECT 1 FROM json_each(
					CASE
						WHEN json_valid(COALESCE(event.payload_json,'')) THEN
							CASE
								WHEN json_type(event.payload_json, '` + findingTagsPath + `') = 'array'
								THEN json_extract(event.payload_json, '` + findingTagsPath + `')
								ELSE '[]'
							END
						ELSE '[]'
					END
				) AS finding_tag
				WHERE LOWER(TRIM(
					CAST(finding_tag.value AS TEXT),
					CHAR(9, 10, 11, 12, 13, 32)
				)) = 'detection-only'
			)
			AND LOWER(TRIM(
				COALESCE(
					CASE WHEN json_valid(COALESCE(event.payload_json,''))
						THEN json_extract(event.payload_json, '` + findingTagsPath + `') END,
					''
				),
				CHAR(9, 10, 11, 12, 13, 32)
			)) <> 'detection-only'
		)
		OR (
			event.bucket IN ('enforcement.action','network.egress')
			AND ` + canonicalOutcome + ` IN (` + alertNonAllowOutcomeSQL + `)
			AND ` + auditOnlyEgressSQL + `
		)
		OR (
			event.bucket IN ('platform.health','diagnostic')
			AND UPPER(COALESCE(event.severity,'')) IN ('CRITICAL','HIGH','ERROR')
		)
		OR (
			event.action IN (` + legacyActionPlaceholders + `)
			AND UPPER(COALESCE(event.severity,'')) IN
				('CRITICAL','HIGH','MEDIUM','LOW','ERROR','WARNING')
			AND (
				event.bucket IS NULL
				OR (
					event.bucket = 'security.finding'
					AND event.event_name LIKE 'legacy.audit.%'
				)
			)
		)
		OR (
			event.bucket IS NULL
			AND ` + legacyExplicit + `
		)
	)`
}

// connectorHookAlertSeveritySQL shows an enforced hook block that matched a
// CRITICAL rule as CRITICAL; the row's own severity stays INFO, so every
// other enforced block reads as HIGH.
const connectorHookAlertSeveritySQL = `CASE WHEN json_valid(COALESCE(event.structured_json,''))
		AND UPPER(COALESCE(json_extract(event.structured_json,'$.severity'),'')) = 'CRITICAL'
		THEN 'CRITICAL' ELSE 'HIGH' END`

func alertEffectiveSeveritySQL() string {
	canonicalOutcome := canonicalAlertOutcomeSQL()
	legacyExplicit := legacyExplicitAlertSQL()
	return `CASE
		WHEN UPPER(TRIM(COALESCE(event.severity,''))) NOT IN ('','INFO')
			THEN UPPER(TRIM(event.severity))
		WHEN ` + connectorEnforcedAlertSQL() + ` THEN ` + connectorHookAlertSeveritySQL + `
		WHEN event.bucket = 'network.egress'
		 AND ` + canonicalOutcome + ` IN (` + alertNonAllowOutcomeSQL + `)
			THEN 'WARNING'
		WHEN event.bucket = 'enforcement.action'
		 AND ` + canonicalOutcome + ` IN (` + alertNonAllowOutcomeSQL + `)
			THEN 'HIGH'
		WHEN event.bucket IS NULL AND ` + legacyExplicit + ` THEN 'HIGH'
		ELSE 'INFO'
	END`
}

// AIDHookEnforcementProducer is the authenticated provenance stamped on the
// durable enforcement companion when Cisco AI Defense supplied the block that
// the connector actually enforced. Kept as a shared constant so downstream
// projections that WANT to filter for the AID lane specifically can still do
// so; the Active-Alert count itself is provenance-agnostic (see the SQL
// below).
const AIDHookEnforcementProducer = "gateway.hook.aid.enforcement"

// HookDecisionMetricsProducer is the authenticated provenance stamped on the
// durable enforcement companion when a connector hook enforced a block whose
// origin was not the AID cloud lane (local ordered rules, MCP/asset policy,
// judge, panic fallback). Kept as a shared constant so the gateway emitters,
// the audit projection, and downstream consumers agree on the string.
const HookDecisionMetricsProducer = "gateway.hook.decision.metrics"

// activeConnectorHookBlockSQL identifies the durable enforcement companion
// emitted after a connector hook actually applies a block. This restores the
// 26.7.3 semantics: any enforced connector-hook block counts as an Active
// Alert, regardless of whether AID or a local ordered rule / MCP-asset policy
// / judge / panic-fallback originated the verdict. Managed-enterprise
// deployments frequently enforce through local rule packs, and gating the
// alert on a single actor string silently pinned the count at 0 for those
// scenarios. Severity, findings, advisory outcomes, health events, and legacy
// hook summaries without enforced=1 remain deliberately irrelevant.
func activeConnectorHookBlockSQL() string {
	canonicalOutcome := canonicalAlertOutcomeSQL()
	return `(
		event.bucket = 'enforcement.action'
		AND event.event_name = 'enforcement.block.applied'
		AND event.source = 'connector'
		AND COALESCE(event.enforced, 0) = 1
		AND ` + canonicalOutcome + ` IN ('block','blocked')
	)`
}

// activeAIDHookBlockSQL retains the historical name for callers that already
// spell the alert predicate this way; the underlying set is the 26.7.3-parity
// "any enforced connector-hook block" projection.
func activeAIDHookBlockSQL() string {
	return activeConnectorHookBlockSQL()
}

// SelectAlertAcknowledgementTargets returns a stable alert-ID ordering and
// the projection versions that must be included in the caller's preview
// digest. Every caller-controlled value is bound as a SQL parameter.
func (s *Store) SelectAlertAcknowledgementTargets(
	ctx context.Context,
	selector AlertAcknowledgementSelector,
) ([]AlertAcknowledgementTarget, error) {
	if ctx == nil {
		return nil, fmt.Errorf("audit: alert acknowledgement context is required")
	}
	if len(selector.AlertIDs) > 0 {
		return s.selectExactAlertAcknowledgementTargets(ctx, selector.AlertIDs)
	}

	legacyActions := legacyAlertEligibleActions()
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(legacyActions)), ",")
	query := `SELECT event.id, COALESCE(projection.projection_version, 0)
		FROM audit_events AS event
		LEFT JOIN alert_acknowledgement_projection AS projection ON projection.alert_id = event.id
		WHERE projection.alert_id IS NULL
		  AND ` + alertEligibilitySQL(placeholders)
	args := make([]any, 0, len(legacyActions)+5)
	for _, action := range legacyActions {
		args = append(args, action)
	}
	// A block that a rule finding explains is one alert: the finding row.
	// `defenseclaw alerts` does not list the connector-hook row of the same
	// request, so a selector must not match it either (GAP-0166).
	query += ` AND NOT (
			LOWER(COALESCE(event.action,'')) = 'connector-hook'
			AND COALESCE(event.request_id,'') <> ''
			AND EXISTS (
				SELECT 1 FROM audit_events AS finding
				WHERE finding.request_id = event.request_id
				  AND finding.action = 'scan-finding'
			)
		)`
	// An empty or "all" severity needs no extra predicate: eligibility already
	// excludes clean lifecycle telemetry and accepts promoted INFO non-allow
	// outcomes plus ERROR health records.
	severity := strings.ToUpper(strings.TrimSpace(selector.Severity))
	if severity != "" && severity != "ALL" {
		query += ` AND ` + alertEffectiveSeveritySQL() + ` = ?`
		args = append(args, severity)
	}
	if selector.Connector != "" {
		query += ` AND LOWER(COALESCE(event.connector,'')) = LOWER(?)`
		args = append(args, selector.Connector)
	}
	if selector.Target != "" {
		predicate, values := alertTargetPredicateSQL(selector.Target)
		query += ` AND ` + predicate
		args = append(args, values...)
	}
	if !selector.Since.IsZero() {
		query += ` AND julianday(event.timestamp) >= julianday(?)`
		args = append(args, selector.Since.UTC().Format(time.RFC3339Nano))
	}
	if !selector.Before.IsZero() {
		query += ` AND julianday(event.timestamp) < julianday(?)`
		args = append(args, selector.Before.UTC().Format(time.RFC3339Nano))
	}
	query += ` ORDER BY event.id`
	return s.queryAlertAcknowledgementTargets(ctx, query, args...)
}

func (s *Store) selectExactAlertAcknowledgementTargets(
	ctx context.Context,
	alertIDs []string,
) ([]AlertAcknowledgementTarget, error) {
	values := strings.TrimSuffix(strings.Repeat("(?),", len(alertIDs)), ",")
	legacyActions := legacyAlertEligibleActions()
	actionPlaceholders := strings.TrimSuffix(strings.Repeat("?,", len(legacyActions)), ",")
	query := `WITH requested(alert_id) AS (VALUES ` + values + `)
		SELECT requested.alert_id, COALESCE(projection.projection_version, 0)
		FROM requested
		LEFT JOIN audit_events AS event ON event.id = requested.alert_id
		LEFT JOIN alert_acknowledgement_projection AS projection
			ON projection.alert_id = requested.alert_id
		WHERE projection.alert_id IS NOT NULL
		   OR EXISTS (SELECT 1 FROM alert_acknowledgement_operations
		              WHERE alert_id = requested.alert_id)
		   OR EXISTS (SELECT 1 FROM alert_acknowledgement_baselines
		              WHERE alert_id = requested.alert_id)
		   OR EXISTS (SELECT 1 FROM alert_acknowledgement_health
		              WHERE alert_id = requested.alert_id)
		   OR (event.id IS NOT NULL AND ` + alertEligibilitySQL(actionPlaceholders) + `)
		ORDER BY requested.alert_id`
	args := make([]any, 0, len(alertIDs)+len(legacyActions))
	for _, alertID := range alertIDs {
		args = append(args, alertID)
	}
	for _, action := range legacyActions {
		args = append(args, action)
	}
	return s.queryAlertAcknowledgementTargets(ctx, query, args...)
}

func (s *Store) queryAlertAcknowledgementTargets(
	ctx context.Context,
	query string,
	args ...any,
) ([]AlertAcknowledgementTarget, error) {
	rows, err := s.queryDB(ctx, "audit", query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: list alert acknowledgement targets: %w", err)
	}
	defer rows.Close()
	var targets []AlertAcknowledgementTarget
	for rows.Next() {
		var target AlertAcknowledgementTarget
		if err := rows.Scan(&target.AlertID, &target.ProjectionVersion); err != nil {
			return nil, fmt.Errorf("audit: scan alert acknowledgement target: %w", err)
		}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}

// ListAlertAcknowledgementTargets returns immutable alert occurrences which
// remain unreviewed. Mutations must be performed by AlertAcknowledgementWriter;
// this query never rewrites event severity.
func (s *Store) ListAlertAcknowledgementTargets(
	ctx context.Context,
	severityFilter string,
) ([]AlertAcknowledgementTarget, error) {
	return s.SelectAlertAcknowledgementTargets(ctx, AlertAcknowledgementSelector{
		Severity: severityFilter,
	})
}

func (s *Store) ListAlerts(limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	legacyActions := legacyAlertEligibleActions()
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(legacyActions)), ",")
	query := `SELECT event.id, event.timestamp, event.action, event.target, event.actor,
			event.details, ` + s.structuredJSONReadSQL("event") + `, ` + alertEffectiveSeveritySQL() + `,
			event.run_id,
			event.trace_id, event.request_id, event.connector, event.enforced
		 FROM audit_events AS event
		 WHERE ((event.bucket IS NULL OR event.bucket IN (
			'security.finding','enforcement.action','network.egress',
			'platform.health','diagnostic'
		 )) OR ` + connectorEnforcedAlertSQL() + `)
		 AND ` + alertEligibilitySQL(placeholders) + `
		 AND NOT EXISTS (
			 SELECT 1 FROM alert_acknowledgement_projection AS projection
			 WHERE projection.alert_id = event.id
		 )
		 ORDER BY ` + s.auditEventsNewestFirstForAlias("event") + ` LIMIT ?`
	args := make([]any, 0, len(legacyActions)+1)
	for _, action := range legacyActions {
		args = append(args, action)
	}
	args = append(args, limit)
	rows, err := s.queryDB(context.Background(), "audit", query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: list alerts: %w", err)
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var e Event
		var target, details, structuredJSON, severity, runID, traceID, requestID, connector sql.NullString
		var enforced sql.NullBool
		if err := rows.Scan(
			&e.ID, &e.Timestamp, &e.Action, &target, &e.Actor, &details, &structuredJSON,
			&severity, &runID, &traceID, &requestID, &connector, &enforced,
		); err != nil {
			return nil, fmt.Errorf("audit: scan alert row: %w", err)
		}
		e.Target = target.String
		e.Details = details.String
		structured, err := decodeStructuredPayload(structuredJSON)
		if err != nil {
			return nil, err
		}
		e.Structured = structured
		e.Severity = severity.String
		e.RunID = runID.String
		e.TraceID = traceID.String
		e.RequestID = requestID.String
		e.Connector = connector.String
		e.Enforced = enforced.Bool
		events = append(events, e)
	}
	return events, rows.Err()
}

// ListFindingsByRunID returns findings from the scan whose ID matches the run_id.
func (s *Store) ListFindingsByRunID(runID string) ([]FindingRow, error) {
	if runID == "" {
		return nil, nil
	}
	return s.ListFindingsByScan(runID)
}

func (s *Store) ListScanResults(limit int) ([]ScanResultRow, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.queryDB(context.Background(), "audit",
		`SELECT id, scanner, target, timestamp, duration_ms, finding_count, max_severity
		 FROM scan_results ORDER BY `+s.timeOrderForTable("scan_results", "", true)+` LIMIT ?`, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("audit: list scan results: %w", err)
	}
	defer rows.Close()

	var results []ScanResultRow
	for rows.Next() {
		var r ScanResultRow
		var maxSev sql.NullString
		if err := rows.Scan(&r.ID, &r.Scanner, &r.Target, &r.Timestamp, &r.DurationMs, &r.FindingCount, &maxSev); err != nil {
			return nil, fmt.Errorf("audit: scan result row: %w", err)
		}
		r.MaxSeverity = maxSev.String
		results = append(results, r)
	}
	return results, rows.Err()
}

func (s *Store) ListFindingsByScan(scanID string) ([]FindingRow, error) {
	rows, err := s.queryDB(context.Background(), "audit",
		`SELECT id, scan_id, severity, title, description, location, remediation, scanner
		 FROM findings WHERE scan_id = ? ORDER BY severity DESC`, scanID,
	)
	if err != nil {
		return nil, fmt.Errorf("audit: list findings: %w", err)
	}
	defer rows.Close()

	var findings []FindingRow
	for rows.Next() {
		var f FindingRow
		var desc, loc, rem sql.NullString
		if err := rows.Scan(&f.ID, &f.ScanID, &f.Severity, &f.Title, &desc, &loc, &rem, &f.Scanner); err != nil {
			return nil, fmt.Errorf("audit: scan finding row: %w", err)
		}
		f.Description = desc.String
		f.Location = loc.String
		f.Remediation = rem.String
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

type Counts struct {
	BlockedSkills      int
	AllowedSkills      int
	BlockedMCPs        int
	AllowedMCPs        int
	Alerts             int
	TotalScans         int
	BlockedEgressCalls int // total outbound network calls blocked by policy
}

func (s *Store) GetCounts() (Counts, error) {
	var c Counts
	legacyActions := legacyAlertEligibleActions()
	legacyPlaceholders := strings.TrimSuffix(strings.Repeat("?,", len(legacyActions)), ",")
	alertCountSQL := `SELECT COUNT(*) FROM audit_events AS event
		WHERE ((event.bucket IS NULL OR event.bucket IN (
			'security.finding','enforcement.action','network.egress','platform.health','diagnostic'
		)) OR ` + connectorEnforcedAlertSQL() + `)
		  AND ` + alertEligibilitySQL(legacyPlaceholders) + `
		  AND ` + alertEffectiveSeveritySQL() + ` IN ('CRITICAL','HIGH','ERROR')
		  AND NOT EXISTS (
			  SELECT 1 FROM alert_acknowledgement_projection AS projection
			  WHERE projection.alert_id = event.id
		  )`
	alertCountArgs := make([]any, 0, len(legacyActions))
	for _, action := range legacyActions {
		alertCountArgs = append(alertCountArgs, action)
	}
	queries := []struct {
		sql  string
		args []any
		dest *int
	}{
		{`SELECT COUNT(*) FROM actions WHERE target_type = 'skill' AND json_extract(actions_json, '$.install') = 'block'`, nil, &c.BlockedSkills},
		{`SELECT COUNT(*) FROM actions WHERE target_type = 'skill' AND json_extract(actions_json, '$.install') = 'allow'`, nil, &c.AllowedSkills},
		{`SELECT COUNT(*) FROM actions WHERE target_type IN ('mcp', '` + AccountMCPActionType + `') AND json_extract(actions_json, '$.install') = 'block'`, nil, &c.BlockedMCPs},
		{`SELECT COUNT(*) FROM actions WHERE target_type = 'mcp' AND json_extract(actions_json, '$.install') = 'allow'`, nil, &c.AllowedMCPs},
		// ActiveAlerts is the unacknowledged actionable queue, not a count
		// of every non-INFO audit row. Keep this IPC surface aligned with
		// the v8 disposition selector: real findings, explicit non-allow
		// outcomes, and important health failures only. Detection-only,
		// clean lifecycle, LOW/MEDIUM/WARNING, and reviewed rows stay out.
		{alertCountSQL, alertCountArgs, &c.Alerts},
		{`SELECT COUNT(*) FROM scan_results`, nil, &c.TotalScans},
		{`SELECT COUNT(*) FROM network_egress_events WHERE blocked = 1`, nil, &c.BlockedEgressCalls},
	}
	for _, q := range queries {
		if err := s.scanRow(context.Background(), "get_counts",
			s.db.QueryRowContext(context.Background(), q.sql, q.args...), q.dest); err != nil {
			return c, fmt.Errorf("audit: count query: %w", err)
		}
	}
	return c, nil
}

// NetworkEgressFilter parameterises QueryNetworkEgressEvents.
// Zero values mean "no filter". Limit defaults to 100 when zero.
type NetworkEgressFilter struct {
	Hostname    string    // exact match; empty = all hosts
	SessionID   string    // exact match; empty = all sessions
	AgentID     string    // exact match; empty = all agents
	RootAgentID string    // exact match; empty = all agent trees
	UserID      string    // exact match; empty = all users
	Since       time.Time // only events at or after this time; zero = all time
	Blocked     *bool     // nil = all; &true = blocked only; &false = allowed only
	Limit       int       // defaults to 100
}

// QueryNetworkEgressEvents returns egress events matching the filter, newest first.
func (s *Store) QueryNetworkEgressEvents(f NetworkEgressFilter) ([]NetworkEgressRow, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}

	query := `SELECT id, timestamp, session_id, connector, agent_id, root_agent_id, parent_agent_id, root_session_id, agent_lifecycle_id,
	                 agent_execution_id, user_id, tool_id, hostname, url, http_method, protocol,
	                 policy_outcome, decision_code, blocked, severity, details
	          FROM network_egress_events WHERE 1=1`
	var args []any

	if f.Hostname != "" {
		query += " AND hostname = ?"
		args = append(args, f.Hostname)
	}
	if f.SessionID != "" {
		query += " AND session_id = ?"
		args = append(args, f.SessionID)
	}
	if f.AgentID != "" {
		query += " AND agent_id = ?"
		args = append(args, f.AgentID)
	}
	if f.RootAgentID != "" {
		query += " AND root_agent_id = ?"
		args = append(args, f.RootAgentID)
	}
	if f.UserID != "" {
		query += " AND user_id = ?"
		args = append(args, f.UserID)
	}
	if !f.Since.IsZero() {
		query += " AND julianday(timestamp) >= julianday(?)"
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	if f.Blocked != nil {
		blocked := 0
		if *f.Blocked {
			blocked = 1
		}
		query += " AND blocked = ?"
		args = append(args, blocked)
	}
	// Newest first by the exact instant, insert order on a tie (GAP-0251).
	query += " ORDER BY " + s.timeOrderForTable("network_egress_events", "", true) + " LIMIT ?"
	args = append(args, limit)

	rows, err := s.queryDB(context.Background(), "audit", query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: query network egress events: %w", err)
	}
	defer rows.Close()

	var events []NetworkEgressRow
	for rows.Next() {
		var e NetworkEgressRow
		var sessionID, connector, agentID, rootAgentID, parentAgentID, rootSessionID, lifecycleID, executionID, userID, toolID sql.NullString
		var url, httpMethod, protocol, decisionCode, details sql.NullString
		var blocked int
		if err := rows.Scan(
			&e.ID, &e.Timestamp, &sessionID, &connector, &agentID, &rootAgentID, &parentAgentID, &rootSessionID, &lifecycleID,
			&executionID, &userID, &toolID, &e.Hostname, &url, &httpMethod, &protocol,
			&e.PolicyOutcome, &decisionCode, &blocked, &e.Severity, &details,
		); err != nil {
			return nil, fmt.Errorf("audit: scan egress row: %w", err)
		}
		e.SessionID = sessionID.String
		e.Connector = connector.String
		e.AgentID = agentID.String
		e.RootAgentID = rootAgentID.String
		e.ParentAgentID = parentAgentID.String
		e.RootSessionID = rootSessionID.String
		e.AgentLifecycleID = lifecycleID.String
		e.AgentExecutionID = executionID.String
		e.UserID = userID.String
		e.ToolID = toolID.String
		e.URL = url.String
		e.HTTPMethod = httpMethod.String
		e.Protocol = protocol.String
		e.DecisionCode = decisionCode.String
		e.Details = details.String
		e.Blocked = blocked != 0
		events = append(events, e)
	}
	return events, rows.Err()
}

type LatestScanInfo struct {
	ID           string
	Target       string
	Timestamp    time.Time
	FindingCount int
	MaxSeverity  string
	RawJSON      string
}

func (s *Store) LatestScansByScanner(scannerName string) ([]LatestScanInfo, error) {
	rows, err := s.queryDB(context.Background(), "audit", `
		SELECT id, target, timestamp, finding_count, max_severity, raw_json
		FROM (
			SELECT sr.id, sr.target, sr.timestamp, sr.finding_count,
				sr.max_severity, sr.raw_json,
				ROW_NUMBER() OVER (
					PARTITION BY sr.target ORDER BY `+s.timeOrderForTable("scan_results", "sr", true)+`
				) AS dc_rank
			FROM scan_results sr
			WHERE sr.scanner = ? AND COALESCE(sr.exit_code, 0) = 0
				AND COALESCE(sr.error, '') = ''
		)
		WHERE dc_rank = 1`, scannerName)
	if err != nil {
		return nil, fmt.Errorf("audit: latest scans by scanner: %w", err)
	}
	defer rows.Close()

	var results []LatestScanInfo
	for rows.Next() {
		var r LatestScanInfo
		var maxSev, rawJSON sql.NullString
		if err := rows.Scan(&r.ID, &r.Target, &r.Timestamp, &r.FindingCount, &maxSev, &rawJSON); err != nil {
			return nil, fmt.Errorf("audit: scan latest row: %w", err)
		}
		r.MaxSeverity = maxSev.String
		r.RawJSON = rawJSON.String
		results = append(results, r)
	}
	return results, rows.Err()
}

// --- Network Egress Events ---

// NetworkEgressRow is the persisted shape of a network_egress_events row.
type NetworkEgressRow struct {
	ID               string    `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	SessionID        string    `json:"session_id,omitempty"`
	Connector        string    `json:"connector,omitempty"`
	AgentID          string    `json:"agent_id,omitempty"`
	RootAgentID      string    `json:"root_agent_id,omitempty"`
	ParentAgentID    string    `json:"parent_agent_id,omitempty"`
	RootSessionID    string    `json:"root_session_id,omitempty"`
	AgentLifecycleID string    `json:"agent_lifecycle_id,omitempty"`
	AgentExecutionID string    `json:"agent_execution_id,omitempty"`
	UserID           string    `json:"user_id,omitempty"`
	ToolID           string    `json:"tool_id,omitempty"`
	Hostname         string    `json:"hostname"`
	URL              string    `json:"url,omitempty"`
	HTTPMethod       string    `json:"http_method,omitempty"`
	Protocol         string    `json:"protocol,omitempty"`
	PolicyOutcome    string    `json:"policy_outcome"`
	DecisionCode     string    `json:"decision_code,omitempty"`
	Blocked          bool      `json:"blocked"`
	Severity         string    `json:"severity"`
	Details          string    `json:"details,omitempty"`
}

// InsertNetworkEgressEvent persists one outbound network call as a structured row.
func (s *Store) InsertNetworkEgressEvent(e NetworkEgressRow) error {
	rawURL := e.URL
	if strings.TrimSpace(rawURL) != "" {
		e.URL = netguard.ScrubURLString(rawURL)
		if len(e.URL) > 512 {
			e.URL = truncateUTF8(e.URL, 512)
		}
		if e.Details != "" && e.URL != rawURL {
			e.Details = strings.ReplaceAll(e.Details, rawURL, e.URL)
		}
	}
	e.Details = netguard.ScrubURLsInText(e.Details)
	if e.ID == "" {
		e.ID = observability.NewTimeOrderedID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.Severity == "" {
		e.Severity = "INFO"
	}
	ts := e.Timestamp.Format(time.RFC3339Nano)
	blocked := 0
	if e.Blocked {
		blocked = 1
	}
	_, err := s.execDB(context.Background(), "audit",
		`INSERT INTO network_egress_events
		 (id, timestamp, session_id, connector, agent_id, root_agent_id, parent_agent_id, root_session_id, agent_lifecycle_id, agent_execution_id, user_id, tool_id,
		  hostname, url, http_method, protocol, policy_outcome, decision_code, blocked, severity, details)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, ts,
		nullStr(e.SessionID), nullStr(e.Connector), nullStr(e.AgentID), nullStr(e.RootAgentID), nullStr(e.ParentAgentID), nullStr(e.RootSessionID), nullStr(e.AgentLifecycleID),
		nullStr(e.AgentExecutionID), nullStr(e.UserID), nullStr(e.ToolID),
		e.Hostname, nullStr(e.URL), nullStr(e.HTTPMethod), nullStr(e.Protocol),
		e.PolicyOutcome, nullStr(e.DecisionCode), blocked, e.Severity, nullStr(e.Details),
	)
	if err != nil {
		return fmt.Errorf("audit: insert network egress event: %w", err)
	}
	return nil
}

// GetScanRawJSON returns the raw JSON blob for a scan result by ID.
func (s *Store) GetScanRawJSON(scanID string) (string, error) {
	var raw string
	err := s.scanRow(context.Background(), "scan_raw_json",
		s.db.QueryRowContext(context.Background(), "SELECT raw_json FROM scan_results WHERE id = ?", scanID), &raw)
	if err != nil {
		return "", fmt.Errorf("audit: get scan raw json: %w", err)
	}
	return raw, nil
}

// SnapshotRow represents a stored target snapshot for drift detection.
type SnapshotRow struct {
	ID               string    `json:"id"`
	TargetType       string    `json:"target_type"`
	TargetPath       string    `json:"target_path"`
	ContentHash      string    `json:"content_hash"`
	DependencyHashes string    `json:"dependency_hashes"`
	ConfigHashes     string    `json:"config_hashes"`
	NetworkEndpoints string    `json:"network_endpoints"`
	ScanID           string    `json:"scan_id"`
	CapturedAt       time.Time `json:"captured_at"`
	// ScannerFingerprint identifies the scanner binary + ruleset +
	// scan-affecting config that produced ScanID. The watcher
	// re-scans when it no longer matches the current fingerprint so
	// an upgraded scanner re-evaluates byte-identical content.
	ScannerFingerprint string `json:"scanner_fingerprint"`
}

// SetTargetSnapshot upserts a snapshot baseline for drift comparison.
func (s *Store) SetTargetSnapshot(targetType, targetPath, contentHash, depHashes, cfgHashes, endpoints, scanID, scannerFingerprint string) error {
	id := observability.NewTimeOrderedID()
	now := time.Now().UTC()
	_, err := s.execDB(context.Background(), "audit",
		`INSERT INTO target_snapshots (id, target_type, target_path, content_hash, dependency_hashes, config_hashes, network_endpoints, scan_id, captured_at, scanner_fingerprint)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(target_type, target_path) DO UPDATE SET
		 	content_hash = excluded.content_hash,
		 	dependency_hashes = excluded.dependency_hashes,
		 	config_hashes = excluded.config_hashes,
		 	network_endpoints = excluded.network_endpoints,
		 	scan_id = excluded.scan_id,
		 	captured_at = excluded.captured_at,
		 	scanner_fingerprint = excluded.scanner_fingerprint`,
		id, targetType, targetPath, contentHash, depHashes, cfgHashes, endpoints, scanID, now, scannerFingerprint,
	)
	if err != nil {
		return fmt.Errorf("audit: set target snapshot: %w", err)
	}
	return nil
}

// DeleteTargetSnapshot drops the rescan baseline of a target that left its
// path, so a later copy at that path is a new install, not an unchanged one.
func (s *Store) DeleteTargetSnapshot(targetType, targetPath string) error {
	if _, err := s.execDB(context.Background(), "audit",
		`DELETE FROM target_snapshots WHERE target_type = ? AND target_path = ?`,
		targetType, targetPath,
	); err != nil {
		return fmt.Errorf("audit: delete target snapshot: %w", err)
	}
	return nil
}

// ListNetworkEgressEvents returns recent egress events. Optionally filter by
// hostname prefix (empty string returns all). Results are newest-first.
func (s *Store) ListNetworkEgressEvents(limit int, hostname string) ([]NetworkEgressRow, error) {
	if limit <= 0 {
		limit = 100
	}

	var (
		rows *sql.Rows
		err  error
	)
	// Newest first by the exact instant, insert order on a tie (GAP-0251).
	order := s.timeOrderForTable("network_egress_events", "", true)
	if hostname == "" {
		rows, err = s.queryDB(context.Background(), "audit",
			`SELECT id, timestamp, session_id, connector, agent_id, root_agent_id, parent_agent_id, root_session_id, agent_lifecycle_id,
			        agent_execution_id, user_id, tool_id, hostname, url, http_method, protocol,
			        policy_outcome, decision_code, blocked, severity, details
			 FROM network_egress_events
			 ORDER BY `+order+` LIMIT ?`, limit,
		)
	} else {
		rows, err = s.queryDB(context.Background(), "audit",
			`SELECT id, timestamp, session_id, connector, agent_id, root_agent_id, parent_agent_id, root_session_id, agent_lifecycle_id,
			        agent_execution_id, user_id, tool_id, hostname, url, http_method, protocol,
			        policy_outcome, decision_code, blocked, severity, details
			 FROM network_egress_events WHERE hostname = ?
			 ORDER BY `+order+` LIMIT ?`, hostname, limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("audit: list network egress events: %w", err)
	}
	defer rows.Close()

	var events []NetworkEgressRow
	for rows.Next() {
		var e NetworkEgressRow
		var sessionID, connector, agentID, rootAgentID, parentAgentID, rootSessionID, lifecycleID, executionID, userID, toolID sql.NullString
		var url, httpMethod, protocol, decisionCode, details sql.NullString
		var blocked int
		if err := rows.Scan(
			&e.ID, &e.Timestamp, &sessionID, &connector, &agentID, &rootAgentID, &parentAgentID, &rootSessionID, &lifecycleID,
			&executionID, &userID, &toolID, &e.Hostname, &url, &httpMethod, &protocol,
			&e.PolicyOutcome, &decisionCode, &blocked, &e.Severity, &details,
		); err != nil {
			return nil, fmt.Errorf("audit: scan egress row: %w", err)
		}
		e.SessionID = sessionID.String
		e.Connector = connector.String
		e.AgentID = agentID.String
		e.RootAgentID = rootAgentID.String
		e.ParentAgentID = parentAgentID.String
		e.RootSessionID = rootSessionID.String
		e.AgentLifecycleID = lifecycleID.String
		e.AgentExecutionID = executionID.String
		e.UserID = userID.String
		e.ToolID = toolID.String
		e.URL = url.String
		e.HTTPMethod = httpMethod.String
		e.Protocol = protocol.String
		e.DecisionCode = decisionCode.String
		e.Details = details.String
		e.Blocked = blocked != 0
		events = append(events, e)
	}
	return events, rows.Err()
}

// CountBlockedEgress returns the total number of blocked egress events.
func (s *Store) CountBlockedEgress() (int, error) {
	var count int
	err := s.scanRow(context.Background(), "count_blocked_egress",
		s.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM network_egress_events WHERE blocked = 1`), &count)
	if err != nil {
		return 0, fmt.Errorf("audit: count blocked egress: %w", err)
	}
	return count, nil
}

// ListTargetSnapshotPaths returns the paths of every stored baseline
// snapshot of targetType.
func (s *Store) ListTargetSnapshotPaths(targetType string) ([]string, error) {
	rows, err := s.queryDB(context.Background(), "list_target_snapshot_paths",
		`SELECT target_path FROM target_snapshots WHERE target_type = ?`, targetType)
	if err != nil {
		return nil, fmt.Errorf("audit: list target snapshot paths: %w", err)
	}
	defer rows.Close()
	var paths []string
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, fmt.Errorf("audit: list target snapshot paths: %w", err)
		}
		paths = append(paths, path)
	}
	return paths, rows.Err()
}

// GetTargetSnapshot loads the stored baseline snapshot for a target.
func (s *Store) GetTargetSnapshot(targetType, targetPath string) (*SnapshotRow, error) {
	var r SnapshotRow
	var ts string
	err := s.scanRow(context.Background(), "get_target_snapshot",
		s.db.QueryRowContext(context.Background(),
			`SELECT id, target_type, target_path, content_hash, dependency_hashes, config_hashes, network_endpoints, scan_id, captured_at, scanner_fingerprint
		 FROM target_snapshots WHERE target_type = ? AND target_path = ?`,
			targetType, targetPath,
		), &r.ID, &r.TargetType, &r.TargetPath, &r.ContentHash, &r.DependencyHashes, &r.ConfigHashes, &r.NetworkEndpoints, &r.ScanID, &ts, &r.ScannerFingerprint)
	if err != nil {
		return nil, fmt.Errorf("audit: get target snapshot: %w", err)
	}
	r.CapturedAt, _ = time.Parse(time.RFC3339Nano, ts)
	if r.CapturedAt.IsZero() {
		r.CapturedAt, _ = time.Parse("2006-01-02 15:04:05", ts)
	}
	return &r, nil
}

// ReleaseMemory has SQLite free the page cache of every connection the store
// holds (PRAGMA shrink_memory). Each connection keeps up to cache_size of
// pages in memory outside the Go heap; a hook flood fills them and nothing
// gave them back while the gateway sat idle (rel-1-0-3 GAP-0244). The gateway
// calls it once the calls stop; the next reads load their pages again.
func (s *Store) ReleaseMemory(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.closed {
		return nil
	}
	_, err := s.db.ExecContext(ctx, "PRAGMA shrink_memory")
	s.checkpointMu.Lock()
	defer s.checkpointMu.Unlock()
	for _, db := range []*sql.DB{s.checkpointDB, s.durableDB} {
		if db != nil {
			_, shrinkErr := db.ExecContext(ctx, "PRAGMA shrink_memory")
			err = errors.Join(err, shrinkErr)
		}
	}
	return err
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.closed {
		return nil
	}
	// Prevent new mandatory writes before waiting for already-pinned v8
	// transactions to release the lifecycle read lock.
	s.ready.Store(false)
	s.closed = true
	var readErr error
	if s.readDB != nil {
		readErr = s.readDB.Close()
	}
	err := s.db.Close()
	if readErr != nil {
		err = errors.Join(err, readErr)
	}
	s.checkpointMu.Lock()
	if s.checkpointDB != nil {
		err = errors.Join(err, s.checkpointDB.Close())
		s.checkpointDB = nil
	}
	if s.durableDB != nil {
		err = errors.Join(err, s.durableDB.Close())
		s.durableDB = nil
	}
	s.checkpointMu.Unlock()
	s.dbPathGuard.close()
	s.dbPathGuard = nil
	return err
}

// currentRunID resolves the per-process run id used to stamp audit
// rows whose caller did not supply one. It prefers the atomic value
// installed at sidecar boot by gatewaylog.SetProcessRunID over the
// legacy DEFENSECLAW_RUN_ID env var so short-lived subprocesses and
// `go run` entry points that never exported the env var still emit
// correlatable rows. Empty return is legal — CLI subcommands and
// pre-boot code legitimately have no run to attribute to.
func currentRunID() string {
	if v := gatewaylog.ProcessRunID(); v != "" {
		return v
	}
	return strings.TrimSpace(envvars.Getenv("DEFENSECLAW_RUN_ID"))
}

// processAgentInstanceID holds the per-process agent instance ID that
// the sidecar installs at startup via SetProcessAgentInstanceID. It
// is the stable fallback every audit row receives when the caller
// doesn't already carry a session-scoped instance id.
//
// We keep it as a package-level atomic string behind a setter rather
// than an env var (unlike currentRunID) because the sidecar mints a
// fresh UUID per process lifetime — there's no operator-facing
// configuration surface for it, and env vars propagate to child
// processes which would accidentally share instance ids.
var processAgentInstanceID atomic.Value

// SetProcessAgentInstanceID installs the per-process stable agent
// instance id. Intended to be called exactly once during sidecar
// boot, before the audit Logger starts receiving traffic. An empty
// value clears it.
func SetProcessAgentInstanceID(id string) {
	processAgentInstanceID.Store(strings.TrimSpace(id))
}

// ProcessAgentInstanceID returns the currently registered
// per-process agent instance id, or empty string if none was set.
func ProcessAgentInstanceID() string {
	v, _ := processAgentInstanceID.Load().(string)
	return v
}
