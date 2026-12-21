# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""SQLite audit store — mirrors internal/audit/store.go.

Uses the exact same schema so the Go orchestrator and Python CLI
can share the same database file.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from defenseclaw.alert_semantics import (
    ALERT_ACTIONABLE_SEVERITIES,
    ALERT_ALL_SEVERITIES,
    ALERT_AUDIT_ONLY_DECISION_CODES,
    ALERT_LEGACY_FINDING_ACTIONS,
    ALERT_NON_ALLOW_OUTCOMES,
)
from defenseclaw.audit_actions import (
    ACTION_EMERGENCY_STOP_ENFORCED,
    ACTION_EMERGENCY_STOP_ENGAGE,
    ACTION_EMERGENCY_STOP_EXPIRE,
    ACTION_EMERGENCY_STOP_INVALID,
    ACTION_EMERGENCY_STOP_REFUSE,
    ACTION_EMERGENCY_STOP_RELEASE,
)
from defenseclaw.hook_metrics import (
    CONNECTOR_HOOK_ACTION,
    CONNECTOR_HOOK_SYNTHETIC_ACTION,
    HOOK_DECISION_ACTION,
    HOOK_DECISION_VERDICT_KEYS,
    HOOK_ROWS_TABLE,
    aggregate_connector_hook_decision,
    aggregate_hook_row_decision,
    connector_hook_connector,
    count_once_hook_rows,
    hook_decision_body_sql,
    hook_decision_may_block_sql,
    hook_semantic_event_id_sql,
    lone_hook_decision_range_sql,
    lone_hook_decision_rows_sql,
    lone_hook_decision_sql,
)
from defenseclaw.models import (
    ActionEntry,
    ActionState,
    Counts,
    Event,
    QuarantineRecord,
    TargetSnapshot,
)

SCHEMA = """\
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
    updated_at DATETIME NOT NULL,
    connector TEXT NOT NULL DEFAULT ''
);

-- Physical quarantine provenance is separate from logical action state.
-- Removing one connector's action must not orphan files still in quarantine.
CREATE TABLE IF NOT EXISTS quarantine_records (
    id TEXT PRIMARY KEY,
    target_type TEXT NOT NULL,
    target_name TEXT NOT NULL,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL UNIQUE,
    content_hash TEXT NOT NULL,
    reason TEXT,
    state TEXT NOT NULL DEFAULT 'pending',
    ownership_json TEXT NOT NULL DEFAULT '{}',
    restore_path TEXT,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine_record_connectors (
    quarantine_id TEXT NOT NULL,
    connector TEXT NOT NULL DEFAULT '',
    associated_at DATETIME NOT NULL,
    PRIMARY KEY (quarantine_id, connector),
    FOREIGN KEY (quarantine_id) REFERENCES quarantine_records(id) ON DELETE CASCADE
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
CREATE INDEX IF NOT EXISTS idx_audit_action_timestamp ON audit_events(action, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_severity_timestamp ON audit_events(severity, timestamp);
CREATE INDEX IF NOT EXISTS idx_scan_scanner ON scan_results(scanner);
CREATE INDEX IF NOT EXISTS idx_scan_timestamp ON scan_results(timestamp);
CREATE INDEX IF NOT EXISTS idx_scan_scanner_target_timestamp
    ON scan_results(scanner, target, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_finding_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_finding_scan ON findings(scan_id);
-- The actions uniqueness index is connector-aware (target_type, target_name,
-- connector) and is created/migrated in _ensure_connector_column(). It is
-- deliberately NOT declared here: executescript(SCHEMA) runs on every init(),
-- so a 2-column UNIQUE index declared here would be recreated each open and
-- would reject per-connector rows (SK-4).
CREATE INDEX IF NOT EXISTS idx_egress_timestamp ON network_egress_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_quarantine_target
    ON quarantine_records(target_type, target_name, state);
CREATE INDEX IF NOT EXISTS idx_quarantine_connector
    ON quarantine_record_connectors(connector, quarantine_id);
CREATE INDEX IF NOT EXISTS idx_egress_hostname ON network_egress_events(hostname);
CREATE INDEX IF NOT EXISTS idx_egress_blocked ON network_egress_events(blocked);
CREATE INDEX IF NOT EXISTS idx_egress_session ON network_egress_events(session_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_target ON target_snapshots(target_type, target_path);
"""

# v7 tables (mirrors Go migrations 8–9). Created idempotently for CLI tests
# against DBs that were not opened by the Go sidecar yet.
_V7_EXTRA_DDL = """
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
"""

_VALID_FIELDS: dict[str, set[str]] = {
    "install": {"", "block", "allow", "none"},
    "file": {"", "quarantine", "none"},
    "runtime": {"", "disable", "enable"},
}
_SUMMARY_DETAILS_BYTES = 4096


# The Overview hook counter (Store.connector_hook_event_stats) keeps its
# totals by rowid chunk of 2**_HOOK_STATS_CHUNK_BITS rows: a retention pass
# that deletes part of a chunk costs one recount of that chunk's rows, and a
# chunk it empties costs nothing (rel-1-0-10:GAP-0340).
_HOOK_STATS_CHUNK_BITS = 14
_HOOK_STATS_PROXY_ACTIONS = (
    "inspect-tool-allow",
    "inspect-tool-alert",
    "inspect-tool-confirm",
    "inspect-tool-block",
    "inspect-tool-timeout",
    "guardrail-verdict",
    "block",
    "guardrail-block",
)
# Every action a counted row has: the chunk fingerprints count these rows.
_HOOK_STATS_ROW_ACTIONS = (CONNECTOR_HOOK_ACTION, HOOK_DECISION_ACTION, *_HOOK_STATS_PROXY_ACTIONS)


@dataclass
class _HookStatsCache:
    """What the hook counter counted: the rows up to ``mark``, by chunk."""

    key: tuple[Any, ...]
    mark: int
    mark_id: str
    sizes: dict[int, int]
    chunks: dict[int, dict[str, list[Any]]]
    awaiting: frozenset[int]


def _merge_hook_totals(target: dict[str, list[Any]], add: dict[str, list[Any]]) -> None:
    for connector, (calls, blocks, alerts, newest) in add.items():
        entry = target.setdefault(connector, [0, 0, 0, ""])
        entry[0] += int(calls or 0)
        entry[1] += int(blocks or 0)
        entry[2] += int(alerts or 0)
        if newest and str(newest) > str(entry[3]):
            entry[3] = newest


def _add_hook_stat(
    stats: dict[str, dict[str, Any]], connector: Any, calls: Any, blocks: Any, alerts: Any, newest: Any
) -> None:
    key = str(connector or "").strip().lower()
    if not key:
        return
    entry = stats.setdefault(key, {"calls": 0, "blocks": 0, "alerts": 0, "newest": ""})
    entry["calls"] = int(entry["calls"]) + int(calls or 0)
    entry["blocks"] = int(entry["blocks"]) + int(blocks or 0)
    entry["alerts"] = int(entry["alerts"]) + int(alerts or 0)
    if newest and str(newest) > str(entry["newest"]):
        entry["newest"] = newest


def _chunk_ranges(chunks: list[int], bits: int) -> list[tuple[int, int]]:
    """The rowid ranges ``(first, last)`` of sorted chunks, adjacent ones merged."""

    ranges: list[tuple[int, int]] = []
    for chunk in chunks:
        first, last = chunk << bits, ((chunk + 1) << bits) - 1
        if ranges and ranges[-1][1] + 1 == first:
            ranges[-1] = (ranges[-1][0], last)
        else:
            ranges.append((first, last))
    return ranges


# Live Store connections in this process, by database path. A connection
# whose POSIX lock was dropped looks absent to a peer process that closes the
# database: the peer checkpoints and unlinks the WAL and SHM files under it,
# and the live connection's later commits go to that unlinked WAL and corrupt
# audit.db once checkpointed. Store therefore opens and closes audit.db for
# its permission fix only while no Store here has it open.
_OPEN_STORES: dict[str, int] = {}
_OPEN_STORES_LOCK = threading.Lock()

# The rows the TUI's default Audit view shows (see
# list_actionable_event_summaries); everything else counts as routine.
_ACTIONABLE_EVENT_WHERE = """(
    severity IN ('CRITICAL','HIGH','ERROR')
    OR (
        action = 'connector-hook'
        AND (
            details LIKE '%severity=CRITICAL%'
            OR details LIKE '%severity=HIGH%'
        )
    )
)"""


def _validate(field: str, value: str) -> None:
    valid = _VALID_FIELDS.get(field)
    if valid is None:
        raise ValueError(f"audit: invalid action field {field!r}")
    if value not in valid:
        raise ValueError(f"audit: invalid {field} action value {value!r}")


# The audit rows of tool calls the gateway read only in part: the hook and
# inspect verdicts that carry the ACTION-PARSE-FAILURE record (a shell syntax
# error or a shell body it could not resolve; rel-1-0-10:GAP-0526). They are
# allowed by default, so status and doctor count them for the admin.
UNREAD_CALLS_SQL = "SELECT COUNT(*) FROM audit_events WHERE details LIKE '%ACTION-PARSE-FAILURE%'"


class Store:
    def __init__(
        self,
        db_path: str,
        *,
        read_only: bool = False,
        timeout: float = 5.0,
    ) -> None:
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("audit: SQLite timeout must be finite and non-negative")
        busy_timeout_ms = int(timeout * 1000)

        self.read_only = read_only
        self._scan_results_has_retention_timestamp: bool | None = None
        self._audit_schema_version: int | None = None
        self._audit_event_columns_cache: frozenset[str] = frozenset()
        self._audit_tables_cache: frozenset[str] = frozenset()
        self._hook_stats_cache: _HookStatsCache | None = None
        self._open_key: str | None = None
        newly_created = not read_only and self._db_will_be_created(db_path)
        connect_path = self._read_only_uri(db_path) if read_only else db_path
        # The audit DB stores audit events, scan results, findings, raw
        # scanner JSON, target paths, and action decisions, so it must be
        # private to the operator / service account. sqlite3.connect()
        # honours the process umask, which can leave a freshly created DB
        # world- or group-readable (F-0083). Pin the file to owner-only
        # (0600) and, for a DB we just created, drop world access on the
        # parent directory so a different local user cannot traverse to it.
        #
        # The fix opens and closes audit.db, and on POSIX closing a descriptor
        # drops every lock this process holds on the file, SQLite's included
        # (see _OPEN_STORES). There it runs before connecting, and only while
        # no other Store here has the file open. Windows keeps SQLite's locks
        # per handle, so it still hardens after connecting.
        if self._is_disk_path(db_path) and not db_path.startswith("file:"):
            self._open_key = os.path.realpath(db_path)
        with _OPEN_STORES_LOCK:
            if not read_only and os.name != "nt" and not _OPEN_STORES.get(self._open_key or ""):
                self._harden_permissions(db_path, newly_created)
            if self._open_key is not None:
                _OPEN_STORES[self._open_key] = _OPEN_STORES.get(self._open_key, 0) + 1
        try:
            self.db = sqlite3.connect(
                connect_path,
                detect_types=sqlite3.PARSE_DECLTYPES,
                timeout=timeout,
                uri=read_only,
            )
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.create_function("dc_hook_connector", 3, connector_hook_connector)
            self.db.create_function("dc_hook_decision", 3, aggregate_connector_hook_decision)
            self.db.create_function("dc_hook_row_decision", 4, aggregate_hook_row_decision)
            if read_only:
                # ``mode=ro`` prevents file writes while ``query_only`` also
                # rejects accidental mutations through writable attached DBs.
                # In particular, do not run the journal-mode pragma here: a TUI
                # reader must never attempt to change writer-owned journal state.
                self.db.execute("PRAGMA query_only=ON")
            else:
                self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
            if not read_only and os.name == "nt":
                self._harden_permissions(db_path, newly_created)
        except BaseException:
            self._release_open_key()
            raise

    @classmethod
    def open_read_only(cls, db_path: str, *, timeout: float = 0.1) -> Store:
        """Open an existing audit database for latency-bounded UI reads.

        The connection is deliberately not initialized or migrated. The
        gateway/writable CLI store owns schema and journal configuration.
        Create this Store in the worker thread that will use it because the
        standard sqlite3 same-thread safety check remains enabled.
        """

        return cls(db_path, read_only=True, timeout=timeout)

    @classmethod
    def _read_only_uri(cls, db_path: str) -> str:
        if not cls._is_disk_path(db_path):
            raise ValueError("audit: read-only Store requires an on-disk database")
        if db_path.startswith("file:"):
            base, _, raw_query = db_path.partition("?")
            query = [item for item in raw_query.split("&") if item and not item.lower().startswith("mode=")]
            query.append("mode=ro")
            return f"{base}?{'&'.join(query)}"
        return f"{Path(os.path.abspath(db_path)).as_uri()}?mode=ro"

    @staticmethod
    def _is_disk_path(db_path: str) -> bool:
        """True for an on-disk DB path (not an in-memory database)."""
        if not db_path or db_path == ":memory:":
            return False
        if db_path.startswith("file:") and (db_path.startswith("file::memory:") or "mode=memory" in db_path):
            return False
        return True

    @classmethod
    def _db_will_be_created(cls, db_path: str) -> bool:
        """True when ``sqlite3.connect`` will create a brand-new DB file."""
        return cls._is_disk_path(db_path) and not os.path.exists(db_path)

    def _harden_permissions(self, db_path: str, newly_created: bool) -> None:
        if not self._is_disk_path(db_path):
            return
        if newly_created and os.name != "nt":
            # POSIX hardens before SQLite opens the file, so create it here,
            # owner-only from the start.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                os.close(os.open(db_path, flags, 0o600))
            except FileExistsError:
                pass
            except FileNotFoundError:
                return  # no parent directory: sqlite3.connect reports it
        # Always tighten the DB file itself to owner read/write only.
        # This is functionally safe for pre-existing DBs (the owner keeps
        # full access) while closing the world/group-readable hole.
        from defenseclaw.file_permissions import protect_private_file

        protect_private_file(db_path)
        # Only adjust the parent directory when we just created the DB,
        # so we never mutate an unrelated directory a caller pointed us
        # at (e.g. a shared temp root holding a pre-existing file).
        if not newly_created:
            return
        parent = os.path.dirname(os.path.abspath(db_path))
        if not parent:
            return
        if os.name == "nt":
            from defenseclaw.file_permissions import make_private_directory

            make_private_directory(parent)
        else:
            try:
                current = stat.S_IMODE(os.stat(parent).st_mode)
                hardened = current & ~stat.S_IRWXO
                if hardened != current:
                    os.chmod(parent, hardened)
            except OSError:
                pass

    def init(self) -> None:
        if self.read_only:
            raise sqlite3.OperationalError("audit: read-only Store cannot initialize schema")
        self.db.executescript(SCHEMA)
        self._ensure_run_id_columns()
        self._ensure_audit_connector_columns()
        self._ensure_v8_alert_projection_schema()
        # Add the per-connector column + swap the actions uniqueness index to
        # (target_type, target_name, connector) BEFORE migrating the legacy
        # block/allow lists, so the INSERT OR REPLACE block-last-wins ordering
        # in _migrate_old_lists resolves conflicts against the new index and
        # the migrated rows pick up connector='' (global).
        self._ensure_connector_column()
        self._migrate_old_lists()
        self._ensure_v7_tables()

    def close(self) -> None:
        self.db.close()
        self._release_open_key()

    def _release_open_key(self) -> None:
        key = getattr(self, "_open_key", None)
        self._open_key = None
        if key is None:
            return
        with _OPEN_STORES_LOCK:
            remaining = _OPEN_STORES.get(key, 0) - 1
            if remaining > 0:
                _OPEN_STORES[key] = remaining
            else:
                _OPEN_STORES.pop(key, None)

    # -- Old list migration (matches Go migrateOldLists) --

    def _migrate_old_lists(self) -> None:
        cur = self.db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='block_list'")
        block_exists = cur.fetchone()[0] > 0
        cur = self.db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='allow_list'")
        allow_exists = cur.fetchone()[0] > 0

        if not block_exists and not allow_exists:
            return

        # BLOCK precedence: ``actions`` has a UNIQUE index on
        # (target_type, target_name), so when the same target appears in
        # both legacy tables the INSERT OR REPLACE that runs LAST wins.
        # We therefore migrate allow rows first and block rows last so a
        # conflicting blocked target can never be silently downgraded to
        # an allow entry during migration (F-0082). This matches the
        # admission ordering where explicit blocks override allows.
        if allow_exists:
            self.db.execute(
                """INSERT OR REPLACE INTO actions
                   (id, target_type, target_name, source_path, actions_json, reason, updated_at)
                   SELECT id, target_type, target_name, NULL, '{"install":"allow"}', reason, created_at
                   FROM allow_list"""
            )
        if block_exists:
            self.db.execute(
                """INSERT OR REPLACE INTO actions
                   (id, target_type, target_name, source_path, actions_json, reason, updated_at)
                   SELECT id, target_type, target_name, NULL, '{"install":"block"}', reason, created_at
                   FROM block_list"""
            )
        self.db.execute("DROP TABLE IF EXISTS block_list")
        self.db.execute("DROP TABLE IF EXISTS allow_list")
        self.db.commit()

    def _ensure_run_id_columns(self) -> None:
        for table in ("audit_events", "scan_results"):
            columns = {row[1] for row in self.db.execute(f"PRAGMA table_info({table})").fetchall()}
            if "run_id" in columns:
                continue
            self.db.execute(f"ALTER TABLE {table} ADD COLUMN run_id TEXT")
        audit_columns = {row[1] for row in self.db.execute("PRAGMA table_info(audit_events)").fetchall()}
        if "structured_json" not in audit_columns:
            self.db.execute("ALTER TABLE audit_events ADD COLUMN structured_json TEXT")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_audit_run_id ON audit_events(run_id)")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_scan_run_id ON scan_results(run_id)")
        self.db.commit()

    def _ensure_audit_connector_columns(self) -> None:
        """Mirror Go's additive audit_events connector columns."""

        columns = {row[1] for row in self.db.execute("PRAGMA table_info(audit_events)").fetchall()}
        for column, ddl in (
            ("connector", "ALTER TABLE audit_events ADD COLUMN connector TEXT"),
            ("step_idx", "ALTER TABLE audit_events ADD COLUMN step_idx INTEGER"),
            ("enforced", "ALTER TABLE audit_events ADD COLUMN enforced INTEGER"),
            ("rule_pack_dir", "ALTER TABLE audit_events ADD COLUMN rule_pack_dir TEXT"),
        ):
            if column not in columns:
                self.db.execute(ddl)
        # No reader filters audit_events on connector (the TUI filters it in
        # memory), so neither idx_audit_connector nor
        # idx_audit_action_connector_timestamp is created: each was one more
        # B-tree page per audit row in the gateway's write-ahead log, and the
        # gateway drops them (unreadAuditIndexes in internal/audit/store.go).
        self.db.commit()

    def _ensure_v8_alert_projection_schema(self) -> None:
        """Install the read-only v8 fields used by Python alert views.

        The gateway remains the only writer for protected disposition state.
        This exact additive shape lets a first-run CLI open the shared database
        before the Go process without creating an incompatible placeholder.
        """

        columns = {row[1] for row in self.db.execute("PRAGMA table_info(audit_events)").fetchall()}
        for column in ("bucket", "event_name", "payload_json"):
            if column not in columns:
                self.db.execute(f"ALTER TABLE audit_events ADD COLUMN {column} TEXT")
        self.db.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_audit_bucket_timestamp
                ON audit_events(bucket, timestamp);
            CREATE INDEX IF NOT EXISTS idx_audit_event_name_timestamp
                ON audit_events(event_name, timestamp);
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
            """
        )
        self.db.commit()

    def _ensure_connector_column(self) -> None:
        """Add the per-connector column on ``actions`` and connector-scope its
        uniqueness index (SK-4 foundation).

        Idempotent and PRAGMA-guarded, following the same pattern as
        :meth:`_ensure_run_id_columns`. Mirrors the Go migration
        "multi-connector: per-connector column on actions + 3-col unique index"
        in ``internal/audit/store.go`` so the two stores share one schema.

        Existing rows keep ``connector=''`` — meaning **global / applies to
        every connector** — so every pre-existing block/allow stays in force
        after the upgrade (the back-compat anchor). The uniqueness key moves
        from ``(target_type, target_name)`` to
        ``(target_type, target_name, connector)`` so a target can carry one
        global entry plus one entry per connector without colliding.
        """
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(actions)").fetchall()}
        if "connector" not in columns:
            self.db.execute("ALTER TABLE actions ADD COLUMN connector TEXT NOT NULL DEFAULT ''")
        # Swap the legacy 2-column uniqueness index for the connector-aware one.
        # DROP first so an upgraded DB cannot keep both (the old one would
        # reject per-connector rows). Both statements are guarded so re-running
        # init() on an already-migrated DB is a no-op.
        self.db.execute("DROP INDEX IF EXISTS idx_actions_type_name")
        self.db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_actions_type_name_conn "
            "ON actions(target_type, target_name, connector)"
        )
        self.db.commit()

    def _ensure_v7_tables(self) -> None:
        self.db.executescript(_V7_EXTRA_DDL)
        self.db.commit()

    def insert_activity_event(
        self,
        activity_id: str,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        reason: str = "",
        before_json: str = "",
        after_json: str = "",
        diff_json: str = "",
        version_from: str = "",
        version_to: str = "",
        run_id: str = "",
    ) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        rid = run_id or _current_run_id()
        self.db.execute(
            """INSERT INTO activity_events (
                id, timestamp, actor, action, target_type, target_id, reason,
                before_json, after_json, diff_json, version_from, version_to,
                run_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                activity_id,
                ts,
                actor,
                action,
                target_type,
                target_id,
                reason or None,
                before_json or None,
                after_json or None,
                diff_json or None,
                version_from or None,
                version_to or None,
                rid or None,
            ),
        )
        self.db.commit()

    def get_activity_event(self, activity_id: str) -> dict[str, Any] | None:
        cur = self.db.execute(
            """SELECT id, timestamp, actor, action, target_type, target_id, reason,
                      before_json, after_json, diff_json, version_from, version_to, run_id
               FROM activity_events WHERE id = ?""",
            (activity_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "timestamp": row[1],
            "actor": row[2],
            "action": row[3],
            "target_type": row[4],
            "target_id": row[5],
            "reason": row[6] or "",
            "before_json": row[7] or "",
            "after_json": row[8] or "",
            "diff_json": row[9] or "",
            "version_from": row[10] or "",
            "version_to": row[11] or "",
            "run_id": row[12] or "",
        }

    # -- Audit events --

    def log_event(self, event: Event) -> None:
        if not event.id:
            event.id = str(uuid.uuid4())
        if event.timestamp is None:
            event.timestamp = datetime.now(timezone.utc)
        if not event.actor:
            event.actor = "defenseclaw"
        if not event.run_id:
            event.run_id = _current_run_id()
        structured_json = json.dumps(event.structured, separators=(",", ":")) if event.structured else None
        connector = _event_connector_value(event)
        self.db.execute(
            """INSERT INTO audit_events (
                id, timestamp, action, target, actor, details,
                structured_json, severity, run_id, connector
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.id,
                event.timestamp.isoformat(),
                event.action,
                event.target or None,
                event.actor,
                event.details or None,
                structured_json,
                event.severity or None,
                event.run_id or None,
                connector or None,
            ),
        )
        self.db.commit()

    def list_events(self, limit: int = 100) -> list[Event]:
        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor, details, severity, run_id,
                      {self._structured_sql()} AS structured_json, connector, enforced
               FROM audit_events ORDER BY {self._audit_event_order()} LIMIT ?""",
            (max(limit, 1),),
        )
        return [self._row_to_event(r) for r in cur.fetchall()]

    # The few structured fields an audit list row shows (target and outcome
    # of guardrail-verdict, judge and hook_decision rows, GAP-1510); the full
    # payload stays out of the list query.
    _SUMMARY_STRUCTURED_KEYS = (
        "defenseclaw.guardrail.effective_action",
        "defenseclaw.guardrail.decision",
        "defenseclaw.guardrail.mode",
        "defenseclaw.guardrail.would_block",
        # A hook_decision row is the only local row of a benign per-user
        # allow (S8 R4, #1384): its verdict keys classify it as the
        # connector-hook row did (hook_metrics.hook_row_decision).
        "defenseclaw.guardrail.raw_action",
        "defenseclaw.guardrail.enforced",
        "defenseclaw.security.severity",
        "defenseclaw.guardrail.rule_ids",
        "defenseclaw.finding.rule_id",
        "defenseclaw.judge.action",
        "defenseclaw.judge.kind",
        "defenseclaw.acp.method",
        "defenseclaw.hook.event",
        # An operator change names its target and diff; the Audit table and
        # search read them from the summary row (GAP-2275).
        "defenseclaw.admin.target_ref",
        "defenseclaw.admin.diff",
    )

    def _summary_structured_sql(self) -> str:
        columns, _tables = self._audit_projection_schema()
        if "structured_json" not in columns:
            return "NULL"
        source = "structured_json"
        if {"payload_json", "projected_record_json"}.issubset(columns):
            source = f"COALESCE(NULLIF(structured_json, ''), {hook_decision_body_sql()})"
        elif "payload_json" in columns:
            source = "COALESCE(NULLIF(structured_json, ''), payload_json)"
        paths = ", ".join(f"'$.\"{key}\"'" for key in self._SUMMARY_STRUCTURED_KEYS)
        # With several paths json_extract returns one JSON array of the values.
        return f"CASE WHEN json_valid(COALESCE({source}, '')) THEN json_extract({source}, {paths}) END"

    @classmethod
    def _summary_row_to_event(cls, row: tuple[Any, ...]) -> Event:
        values: Any = None
        if row[8]:
            try:
                values = json.loads(row[8])
            except (json.JSONDecodeError, TypeError):
                values = None
        structured = (
            {key: value for key, value in zip(cls._SUMMARY_STRUCTURED_KEYS, values) if value is not None}
            if isinstance(values, list)
            else {}
        )
        return cls._row_to_event((*row[:8], json.dumps(structured) if structured else None, *row[9:]))

    def _hook_semantic_id_sql(self, alias: str = "") -> str:
        """The semantic event id of a hook row (both kinds), else NULL.

        It pairs a decision's connector-hook and hook_decision rows, so a
        reader shows and counts the decision once (S8 R4, #1384).
        """
        columns, _ = self._audit_projection_schema()
        if "projected_record_json" not in columns:
            return "NULL"
        prefix = f"{alias}." if alias else ""
        return (
            f"CASE WHEN {prefix}action IN ('{CONNECTOR_HOOK_ACTION}', '{HOOK_DECISION_ACTION}',"
            f" '{CONNECTOR_HOOK_SYNTHETIC_ACTION}')"
            f" THEN {hook_semantic_event_id_sql(prefix + 'projected_record_json')} END"
        )

    def list_event_summaries(self, limit: int = 100) -> list[Event]:
        """List recent audit rows without loading large structured payloads."""

        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor,
                      substr(COALESCE(details, ''), 1, ?) AS details,
                      severity, run_id, {self._summary_structured_sql()} AS structured_json, connector, enforced,
                      {self._hook_semantic_id_sql()} AS semantic_event_id
               FROM audit_events ORDER BY {self._audit_event_order()} LIMIT ?""",
            (_SUMMARY_DETAILS_BYTES, max(limit, 1)),
        )
        return [self._summary_row_to_event(r) for r in cur.fetchall()]

    def list_block_event_summaries(self, limit: int = 500, *, after_rowid: int | None = None) -> list[Event]:
        """List the newest block/deny rows from the whole trail.

        The Audit panel loads the newest 500 rows; with AI discovery on, those
        are minutes of discovery and OTLP rows, so the Blocks filter missed
        every older block (GAP-1355). This query reaches past them.

        ``after_rowid`` reads only rows added after that rowid: the filter
        walks every row, which on a huge audit.db costs real CPU (GAP-1816).
        """

        table = "audit_events"
        scope = ""
        params: tuple[int, ...] = (_SUMMARY_DETAILS_BYTES, max(limit, 1))
        if after_rowid is not None:
            # NOT INDEXED keeps SQLite on the rowid range instead of a
            # timestamp-index walk over the whole table.
            table = "audit_events NOT INDEXED"
            scope = "rowid > ? AND "
            params = (_SUMMARY_DETAILS_BYTES, int(after_rowid), max(limit, 1))
        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor,
                      substr(COALESCE(details, ''), 1, ?) AS details,
                      severity, run_id, {self._summary_structured_sql()} AS structured_json, connector, enforced,
                      {self._hook_semantic_id_sql()} AS semantic_event_id
               FROM {table}
               WHERE {scope}(COALESCE(enforced, 0) = 1
                  OR (action = 'connector-hook'
                      AND (' ' || COALESCE(details, '')) LIKE '% action=block%')
                  OR action LIKE '%block%' OR action LIKE '%deny%'
                  OR action LIKE '%quarantine%' OR action LIKE '%reject%')
               ORDER BY {self._audit_event_order()} LIMIT ?""",
            params,
        )
        return [self._summary_row_to_event(r) for r in cur.fetchall()]

    def list_actionable_event_summaries(self, limit: int = 100) -> list[Event]:
        """List high-signal audit rows for the default TUI view."""

        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor,
                      substr(COALESCE(details, ''), 1, ?) AS details,
                      severity, run_id, {self._summary_structured_sql()} AS structured_json, connector, enforced,
                      {self._hook_semantic_id_sql()} AS semantic_event_id
               FROM audit_events
               WHERE {_ACTIONABLE_EVENT_WHERE}
               ORDER BY {self._audit_event_order()} LIMIT ?""",
            (_SUMMARY_DETAILS_BYTES, max(limit, 1)),
        )
        return [self._summary_row_to_event(r) for r in cur.fetchall()]

    def count_routine_events(self, connector: str = "") -> int:
        """Count the rows :meth:`list_actionable_event_summaries` leaves out.

        With *connector*, only rows whose details name it (``connector=<name>``,
        how the TUI attributes events) are counted.
        """

        sql = f"SELECT COUNT(*) FROM audit_events WHERE NOT COALESCE({_ACTIONABLE_EVENT_WHERE}, 0)"
        params: tuple[str, ...] = ()
        if connector:
            # Match the name literally: % and _ would otherwise be wildcards.
            name = connector.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            # A row is the connector's when its connector column says so, as
            # the panel attributes it (event_connector), or, on rows older
            # than the column, when its details do. A hook_decision row
            # names its connector only in the column (S8 R4, #1384).
            sql += (
                " AND (lower(TRIM(COALESCE(connector, ''))) = ?"
                " OR (TRIM(COALESCE(connector, '')) = '' AND lower(COALESCE(details, '')) LIKE ? ESCAPE '\\'))"
            )
            params = (connector.strip().lower(), f"%connector={name}%")
        return int(self.db.execute(sql, params).fetchone()[0])

    def connector_hook_event_answered(self, connector: str, event: str, window: int = 2000) -> bool:
        """Whether one of the connector's newest ``window`` hook rows answered ``event``.

        A hook event the gateway refused is not an answer. The window walks
        the connector index newest first, so only its rows are read; a store
        without the connector column (older than migration 16) answers False.
        """

        columns, _ = self._audit_projection_schema()
        if "connector" not in columns:
            return False
        records = {"payload_json", "projected_record_json"}.issubset(columns)
        body = (
            f"CASE WHEN action = '{HOOK_DECISION_ACTION}' THEN {hook_decision_body_sql()} END"
            if records else "NULL"
        )
        row = self.db.execute(
            f"""SELECT 1 FROM (
                   SELECT action, target, details, {body} AS body
                   FROM audit_events
                   WHERE connector = ? AND +action IN ('{CONNECTOR_HOOK_ACTION}', '{HOOK_DECISION_ACTION}')
                   ORDER BY rowid DESC LIMIT ?
               )
               WHERE (CASE WHEN TRIM(COALESCE(target, '')) != '' THEN target
                           WHEN json_valid(COALESCE(body, ''))
                           THEN json_extract(body, '$."defenseclaw.hook.event"') END) = ?
                 AND NOT (action = '{CONNECTOR_HOOK_ACTION}'
                          AND (' ' || COALESCE(details, '') || ' ') LIKE '% result=rejected %')
                 AND NOT (json_valid(COALESCE(body, ''))
                          AND json_extract(body, '$."defenseclaw.hook.result"') = 'rejected')
               LIMIT 1""",
            (connector.strip().lower(), max(int(window), 1), event),
        ).fetchone()
        return row is not None

    def list_connector_hook_event_summaries(self, limit: int = 500) -> list[Event]:
        """List recent hook decisions, one row each, without the actionable filter.

        A decision is its connector-hook row, or its hook_decision row when
        that is its only local row (a benign per-user allow since 1.0.10, S8
        R4, #1384). Both rows of a decision are written in the same call, so
        pairing them inside a window twice the limit is exact for every row
        returned.
        """

        limit = max(limit, 1)
        columns, _ = self._audit_projection_schema()
        if not {"payload_json", "projected_record_json"}.issubset(columns):
            cur = self.db.execute(
                f"""SELECT id, timestamp, action, target, actor,
                          substr(COALESCE(details, ''), 1, ?) AS details,
                          severity, run_id, NULL AS structured_json, connector, enforced
                   FROM audit_events
                   WHERE action = '{CONNECTOR_HOOK_ACTION}'
                   ORDER BY {self._audit_event_order()} LIMIT ?""",
                (_SUMMARY_DETAILS_BYTES, limit),
            )
            return [self._row_to_event(r) for r in cur.fetchall()]
        verdict_keys = ", ".join(f"'{key}', json_extract(body, '$.\"{key}\"')" for key in HOOK_DECISION_VERDICT_KEYS)
        if "retention_timestamp_unix_nano" in columns:
            # The window is taken newest first through the time index
            # (idx_retention_audit_events_timestamp, which the gateway keeps):
            # +action keeps the planner off idx_audit_action, which sorted
            # every hook row by a column stored after its JSON records, a
            # cold read of each row's overflow pages (239 s on a grown 6.4 GB
            # store, rel-1-0-10:GAP-0316). Only the window's rows are read
            # and parsed.
            body = hook_decision_body_sql("a.payload_json", "a.projected_record_json")
            cur = self.db.execute(
                f"""SELECT id, timestamp, action,
                          CASE WHEN action = '{HOOK_DECISION_ACTION}' AND TRIM(COALESCE(target, '')) = ''
                               THEN json_extract(body, '$.\"defenseclaw.hook.event\"') ELSE target END,
                          actor, details, severity, run_id,
                          CASE WHEN action = '{HOOK_DECISION_ACTION}' AND json_valid(COALESCE(body, ''))
                               THEN json_object({verdict_keys}) END,
                          connector, enforced, semantic_event_id
                   FROM (
                       SELECT a.id, a.timestamp, a.action, a.target, a.actor,
                              substr(COALESCE(a.details, ''), 1, ?) AS details,
                              a.severity, a.run_id, a.connector, a.enforced, a.rowid AS row_order,
                              a.retention_timestamp_unix_nano AS instant,
                              CASE WHEN a.action = '{HOOK_DECISION_ACTION}' THEN {body} END AS body,
                              {self._hook_semantic_id_sql("a")} AS semantic_event_id
                       FROM (SELECT rowid AS window_row FROM audit_events
                             WHERE +action IN ('{CONNECTOR_HOOK_ACTION}', '{HOOK_DECISION_ACTION}',
                                               '{CONNECTOR_HOOK_SYNTHETIC_ACTION}')
                             ORDER BY retention_timestamp_unix_nano DESC LIMIT ?) AS window
                       CROSS JOIN audit_events AS a ON a.rowid = window.window_row
                   )
                   ORDER BY instant DESC, row_order DESC""",
                (_SUMMARY_DETAILS_BYTES, limit * 2 + 50),
            )
            return [
                event
                for event in count_once_hook_rows(self._row_to_event(r) for r in cur.fetchall())
                if event.action != CONNECTOR_HOOK_SYNTHETIC_ACTION
            ][:limit]
        body = hook_decision_body_sql()
        cur = self.db.execute(
            f"""SELECT id, timestamp, action,
                      CASE WHEN action = '{HOOK_DECISION_ACTION}' AND TRIM(COALESCE(target, '')) = ''
                           THEN json_extract(body, '$.\"defenseclaw.hook.event\"') ELSE target END,
                      actor, details, severity, run_id,
                      CASE WHEN action = '{HOOK_DECISION_ACTION}' AND json_valid(COALESCE(body, ''))
                           THEN json_object({verdict_keys}) END,
                      connector, enforced, semantic_event_id
               FROM (
                   SELECT id, timestamp, action, target, actor,
                          substr(COALESCE(details, ''), 1, ?) AS details,
                          severity, run_id, connector, enforced, rowid AS row_order,
                          {self._audit_event_order().split(" ", 1)[0]} AS instant,
                          CASE WHEN action = '{HOOK_DECISION_ACTION}' THEN {body} END AS body,
                          {self._hook_semantic_id_sql()} AS semantic_event_id
                   FROM audit_events
                   WHERE action IN ('{CONNECTOR_HOOK_ACTION}', '{HOOK_DECISION_ACTION}',
                                    '{CONNECTOR_HOOK_SYNTHETIC_ACTION}')
                   ORDER BY {self._audit_event_order()} LIMIT ?
               )
               ORDER BY instant DESC, row_order DESC""",
            (_SUMMARY_DETAILS_BYTES, limit * 2 + 50),
        )
        # A synthetic Stop pairs its hook_decision row (same semantic event)
        # but is not itself a listed decision, as before.
        return [
            event
            for event in count_once_hook_rows(self._row_to_event(r) for r in cur.fetchall())
            if event.action != CONNECTOR_HOOK_SYNTHETIC_ACTION
        ][:limit]

    def _hook_rows_tracked(self) -> bool:
        """Whether the store has audit_hook_lone (a 1.0.10 gateway opened it)."""

        return self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (HOOK_ROWS_TABLE,)
        ).fetchone() is not None

    def connector_hook_event_stats(self) -> dict[str, dict[str, Any]]:
        """Return exact all-time hook counters grouped by connector.

        Current rows use indexed connector identity; the SQLite callbacks also
        classify legacy rows whose identity or decision only exists in the
        structured envelope or exact ``key=value`` detail tokens.

        The rows are classified once. The Store keeps their totals by rowid
        chunk, and a later call classifies only the rows written since its
        mark plus the chunks whose counted rows changed: a call on a grown
        6.4 GB store classified every hook row's records again, 253 s with a
        cold page cache and 18.7 s warm (rel-1-0-10:GAP-0340). Audit rows are
        append-only between retention passes, which only delete; one
        index-only count of the counted rows per chunk finds the chunks a
        pass (or a purge) changed, and a fail-mode lone decision a later
        connector-hook row paired dirties its chunk. A rewritten table (the
        row at the mark is gone or another row) or a schema change counts
        all rows again. One call reads one snapshot of the store (a read
        transaction), as the single all-time statement did.
        """

        own = not self.db.in_transaction
        if own:
            self.db.execute("BEGIN")
        try:
            return self._connector_hook_event_stats_in_snapshot()
        finally:
            if own:
                self.db.rollback()

    def _connector_hook_event_stats_in_snapshot(self) -> dict[str, dict[str, Any]]:

        columns, _ = self._audit_projection_schema()
        records = {"payload_json", "projected_record_json"}.issubset(columns)
        tracked = records and self._hook_rows_tracked()
        bits = _HOOK_STATS_CHUNK_BITS
        key = (self._audit_schema_version, tracked, bits)
        newest = self.db.execute("SELECT rowid, id FROM audit_events ORDER BY rowid DESC LIMIT 1").fetchone()
        cache = self._hook_stats_cache
        # Cleared until this call completes: a failed call leaves no
        # half-merged totals behind, and the next one counts all rows again.
        self._hook_stats_cache = None
        if cache is not None and cache.key != key:
            cache = None
        if cache is not None:
            at_mark = self.db.execute("SELECT id FROM audit_events WHERE rowid = ?", (cache.mark,)).fetchone()
            if at_mark is None or str(at_mark[0]) != cache.mark_id:
                cache = None
        if newest is None:
            chunks: dict[int, dict[str, list[Any]]] = {}
        else:
            mark, mark_id = int(newest[0]), str(newest[1])
            old = cache.mark if cache is not None else None
            # The inputs are read before the rows they describe, so a write
            # racing this call makes the next call count again, never latch
            # a stale total.
            sizes: dict[int, int] = {}
            before: dict[int, int] = {}
            for chunk, is_new, count in self.db.execute(
                f"""SELECT rowid >> {bits}, rowid > ?, COUNT(*) FROM audit_events
                     WHERE action IN ({self._sql_string_values(_HOOK_STATS_ROW_ACTIONS)}) AND rowid <= ?
                     GROUP BY 1, 2""",
                (mark if old is None else old, mark),
            ):
                sizes[int(chunk)] = sizes.get(int(chunk), 0) + int(count)
                if not is_new:
                    before[int(chunk)] = int(count)
            awaiting: frozenset[int] = frozenset()
            if tracked:
                awaiting = frozenset(
                    int(row[0])
                    for row in self.db.execute(
                        f"""SELECT lone.rowid FROM {HOOK_ROWS_TABLE} AS hook_lone
                            CROSS JOIN audit_events AS lone ON lone.id = hook_lone.audit_event_id
                            WHERE hook_lone.semantic_event_id IS NOT NULL AND lone.rowid <= ?""",
                        (mark,),
                    )
                )
            if cache is None or old is None:
                chunks = self._hook_stats_pass(None, mark, records=records, tracked=tracked)
            else:
                dirty = {
                    chunk
                    for chunk in set(before) | set(cache.sizes)
                    if before.get(chunk, 0) != cache.sizes.get(chunk, 0)
                }
                dirty.update(rowid >> bits for rowid in cache.awaiting - awaiting)
                # Copies: the cached totals are never changed in place.
                chunks = {
                    chunk: {connector: list(entry) for connector, entry in totals.items()}
                    for chunk, totals in cache.chunks.items()
                    if chunk not in dirty
                }
                if mark > old:
                    for chunk, totals in self._hook_stats_pass(old, mark, records=records, tracked=tracked).items():
                        if chunk not in dirty:
                            _merge_hook_totals(chunks.setdefault(chunk, {}), totals)
                for low, high in _chunk_ranges(sorted(chunk for chunk in dirty if sizes.get(chunk)), bits):
                    chunks.update(self._hook_stats_pass(low - 1, min(high, mark), records=records, tracked=tracked))
            self._hook_stats_cache = _HookStatsCache(
                key=key, mark=mark, mark_id=mark_id, sizes=sizes, chunks=chunks, awaiting=awaiting
            )
        stats: dict[str, dict[str, Any]] = {}
        for totals in chunks.values():
            for connector, (calls, blocks, alerts, newest_at) in totals.items():
                _add_hook_stat(stats, connector, calls, blocks, alerts, newest_at)
        if records and not tracked:
            # A store no 1.0.10 gateway has opened (or a Secure Client store)
            # has no audit_hook_lone: whether a hook_decision row is alone
            # depends on every connector-hook row, so it is counted all-time
            # each call, from the projected records (S8 R4, #1384).
            cur = self.db.execute(
                f"""SELECT connector_name, COUNT(*),
                           SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END),
                           SUM(CASE WHEN decision = 'alert' THEN 1 ELSE 0 END),
                           MAX(timestamp)
                      FROM (SELECT COALESCE(NULLIF(LOWER(TRIM(COALESCE(connector, ''))), ''), '__unattributed__')
                                       AS connector_name,
                                   dc_hook_row_decision(action, '', {hook_decision_body_sql()}, enforced) AS decision,
                                   timestamp
                              FROM audit_events
                             WHERE action = '{HOOK_DECISION_ACTION}' AND {lone_hook_decision_sql()})
                     GROUP BY connector_name"""
            )
            for connector, calls, blocks, alerts, newest_at in cur.fetchall():
                _add_hook_stat(stats, connector, calls, blocks, alerts, newest_at)
        return dict(sorted(stats.items()))

    def _hook_stats_pass(
        self, low: int | None, high: int, *, records: bool, tracked: bool
    ) -> dict[int, dict[str, list[Any]]]:
        """Classify the counted rows with ``low < rowid <= high``, totals by chunk.

        ``low`` None reads from the first row. A lone hook_decision row is
        counted here only when audit_hook_lone lists it (``tracked``).
        """

        bits = _HOOK_STATS_CHUNK_BITS
        bound = "rowid <= ?" if low is None else "rowid > ? AND rowid <= ?"
        span: tuple[int, ...] = (high,) if low is None else (low, high)
        lone_hook_decisions = ""
        lone_span: tuple[int, ...] = ()
        if tracked:
            body = hook_decision_body_sql("lone.payload_json", "lone.projected_record_json")
            if low is None:
                # The lone rows come from audit_hook_lone, so only their own
                # records are read (rel-1-0-10:GAP-0316).
                rows = f"{lone_hook_decision_rows_sql('lone')} AND lone.rowid <= ?"
            else:
                # A range reads its own rows and looks each one up by key.
                rows = f"{lone_hook_decision_range_sql('lone')} AND lone.rowid > ? AND lone.rowid <= ?"
            # A decision whose only local row is its hook_decision row (a
            # benign per-user allow since 1.0.10) counts once, from that row;
            # a decision with a connector-hook row counts from it alone, as
            # before (S8 R4, #1384).
            lone_hook_decisions = f"""UNION ALL
                   SELECT lone.rowid >> {bits},
                          COALESCE(NULLIF(LOWER(TRIM(COALESCE(lone.connector, ''))), ''), '__unattributed__'),
                          dc_hook_row_decision(lone.action, '', {body}, lone.enforced),
                          lone.timestamp
                     {rows}"""
            lone_span = span
        chunks: dict[int, dict[str, list[Any]]] = {}
        cur = self.db.execute(
            f"""WITH source AS (
                   SELECT rowid >> {bits} AS chunk,
                          CASE
                              WHEN TRIM(COALESCE(connector, '')) <> ''
                                  THEN LOWER(TRIM(connector))
                              ELSE COALESCE(
                                  NULLIF(
                                      dc_hook_connector(connector, structured_json, details),
                                      ''
                                  ),
                                  '__unattributed__'
                              )
                          END AS connector_name,
                          details,
                          structured_json,
                          enforced,
                          timestamp
                     FROM audit_events
                    WHERE action = ? AND {bound}
               ), classified AS (
                   SELECT chunk,
                          connector_name,
                          dc_hook_decision(details, structured_json, enforced) AS decision,
                          timestamp
                     FROM source
                   {lone_hook_decisions}
               )
               SELECT chunk,
                      connector_name,
                      COUNT(*) AS calls,
                      SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) AS blocks,
                      SUM(CASE WHEN decision = 'alert' THEN 1 ELSE 0 END) AS alerts,
                      MAX(timestamp) AS newest
                 FROM classified
                GROUP BY chunk, connector_name""",
            (CONNECTOR_HOOK_ACTION, *span, *lone_span),
        )
        for chunk, connector, calls, blocks, alerts, newest_at in cur.fetchall():
            _merge_hook_totals(chunks.setdefault(int(chunk), {}), {connector: [calls, blocks, alerts, newest_at]})
        # Proxy connectors (OpenClaw, ZeptoClaw) write no connector-hook rows:
        # their guardrail records tool inspections (inspect-tool-*) and LLM
        # evaluations (guardrail-verdict), and a blocked LLM turn adds a
        # ``block`` row. Without them an OpenClaw-only Overview read "Blocks 0"
        # after a tool block and a prompt block (GAP-2496). A check that timed
        # out (inspect-tool-timeout) is a call with no gateway verdict, as
        # /health counts it, never a block (GAP-0919).
        cur = self.db.execute(
            f"""SELECT rowid >> {bits},
                      LOWER(TRIM(connector)) AS connector_name,
                      SUM(CASE WHEN action IN ('inspect-tool-allow', 'inspect-tool-alert',
                                               'inspect-tool-confirm', 'inspect-tool-block',
                                               'inspect-tool-timeout', 'guardrail-verdict')
                               THEN 1 ELSE 0 END) AS calls,
                      SUM(CASE WHEN action IN ('inspect-tool-block', 'block', 'guardrail-block')
                               THEN 1 ELSE 0 END) AS blocks,
                      SUM(CASE WHEN action IN ('inspect-tool-alert', 'inspect-tool-confirm')
                               THEN 1 ELSE 0 END) AS alerts,
                      MAX(timestamp) AS newest
                 FROM audit_events
                WHERE action IN ({self._sql_string_values(_HOOK_STATS_PROXY_ACTIONS)})
                  AND LOWER(TRIM(COALESCE(connector, ''))) IN ('openclaw', 'zeptoclaw')
                  AND {bound}
                GROUP BY 1, 2""",
            span,
        )
        for chunk, connector, calls, blocks, alerts, newest_at in cur.fetchall():
            _merge_hook_totals(chunks.setdefault(int(chunk), {}), {connector: [calls, blocks, alerts, newest_at]})
        return chunks

    def audit_data_version(self) -> tuple[int, int]:
        """Return a cheap token that changes for external or local writes."""
        data_version = int(self.db.execute("PRAGMA data_version").fetchone()[0])
        return data_version, int(self.db.total_changes)

    def count_scan_results_since(self, since: datetime | None) -> int:
        """Count scan results in the active Overview session window."""

        if since is None:
            return int(self.db.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0] or 0)
        if self._scan_results_supports_retention_timestamp():
            cutoff_unix_nano = _datetime_unix_nano(since)
            if -(2**63) <= cutoff_unix_nano <= (2**63) - 1:
                # Current gateway schemas maintain this indexed integer from
                # ``timestamp``. The second branch preserves correctness while
                # a legacy database's additive timestamp backfill is running;
                # the same index restricts that branch to NULL rows.
                return int(
                    self.db.execute(
                        """SELECT
                               (SELECT COUNT(*) FROM scan_results
                                WHERE retention_timestamp_unix_nano >= ?)
                             + (SELECT COUNT(*) FROM scan_results
                                WHERE retention_timestamp_unix_nano IS NULL
                                  AND datetime(timestamp) >= datetime(?))""",
                        (cutoff_unix_nano, since.isoformat()),
                    ).fetchone()[0]
                    or 0
                )
        return int(
            self.db.execute(
                "SELECT COUNT(*) FROM scan_results WHERE datetime(timestamp) >= datetime(?)",
                (since.isoformat(),),
            ).fetchone()[0]
            or 0
        )

    def _scan_results_supports_retention_timestamp(self) -> bool:
        cached = self._scan_results_has_retention_timestamp
        if cached is not None:
            return cached
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(scan_results)").fetchall()}
        supported = "retention_timestamp_unix_nano" in columns
        self._scan_results_has_retention_timestamp = supported
        return supported

    def _audit_projection_schema(self) -> tuple[frozenset[str], frozenset[str]]:
        """Return cached audit columns/tables for compatibility-safe reads."""

        schema_version = int(self.db.execute("PRAGMA schema_version").fetchone()[0])
        if schema_version != self._audit_schema_version:
            self._audit_event_columns_cache = frozenset(
                str(row[1]) for row in self.db.execute("PRAGMA table_info(audit_events)").fetchall()
            )
            self._audit_tables_cache = frozenset(
                str(row[0]) for row in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            )
            self._audit_schema_version = schema_version
        return self._audit_event_columns_cache, self._audit_tables_cache

    def _structured_sql(self, alias: str = "") -> str:
        """Read a row's structured fields.

        A native v8 row stores them once, in payload_json, and leaves
        structured_json NULL (GAP-0614); legacy and ``legacy.audit.*``
        compatibility rows keep their own structured_json.
        """
        columns, _ = self._audit_projection_schema()
        prefix = f"{alias}." if alias else ""
        if "structured_json" not in columns:
            return "NULL"
        if not {"payload_json", "event_name"}.issubset(columns):
            return f"{prefix}structured_json"
        native = f"{prefix}payload_json"
        if "projected_record_json" in columns:
            # payload_json, else the projected record's body: a native row
            # may keep its body only there (S8 R4, #1384).
            native = hook_decision_body_sql(f"{prefix}payload_json", f"{prefix}projected_record_json")
        return (
            f"COALESCE(NULLIF({prefix}structured_json, ''), CASE WHEN {prefix}event_name IS NOT NULL"
            f" AND {prefix}event_name NOT LIKE 'legacy.audit.%' THEN {native} END)"
        )

    def _audit_event_order(self, alias: str = "", *, newest: bool = True) -> str:
        """Order audit rows by their exact instant, with stable insert ties."""
        columns, _ = self._audit_projection_schema()
        prefix = f"{alias}." if alias else ""
        instant = (
            f"{prefix}retention_timestamp_unix_nano"
            if "retention_timestamp_unix_nano" in columns
            else f"julianday({prefix}timestamp)"
        )
        direction = "DESC" if newest else "ASC"
        return f"{instant} {direction}, {prefix}rowid {direction}"

    def _scan_result_order(self, alias: str = "") -> str:
        """Newest scan by parsed instant, then insertion order."""
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(scan_results)")}
        prefix = f"{alias}." if alias else ""
        instant = (
            f"{prefix}retention_timestamp_unix_nano"
            if "retention_timestamp_unix_nano" in columns
            else f"julianday({prefix}timestamp)"
        )
        return f"{instant} DESC, {prefix}rowid DESC"

    @staticmethod
    def _sql_string_values(values: tuple[str, ...]) -> str:
        """Render a fixed internal vocabulary as SQL string literals."""

        return ",".join(f"'{value}'" for value in values)

    @staticmethod
    def _safe_json_extract(column: str, path: str) -> str:
        """Return a malformed-JSON-safe extraction expression."""

        return f"CASE WHEN json_valid(COALESCE({column}, '')) THEN json_extract({column}, '{path}') END"

    def _legacy_explicit_alert_clause(self, columns: frozenset[str]) -> str:
        outcome_values = self._sql_string_values(ALERT_NON_ALLOW_OUTCOMES)
        structured = self._structured_sql() if "structured_json" in columns else "NULL"
        enforced = "enforced" if "enforced" in columns else "NULL"
        details = "COALESCE(details, '')" if "details" in columns else "''"
        legacy_decision = f"dc_hook_decision({details}, {structured}, {enforced})"
        may_block = hook_decision_may_block_sql(details, structured, enforced)
        return f"""(
            LOWER(COALESCE(action, '')) IN ({outcome_values})
            OR LOWER(COALESCE(action, '')) LIKE '%-failure'
            OR LOWER(COALESCE(action, '')) LIKE '%-failed'
            OR ({may_block} AND {legacy_decision} = 'block')
        )"""

    def _connector_hook_alert_clause(self, columns: frozenset[str]) -> str:
        """Keep attributed, enforced connector decisions visible in v8 rows."""

        if not {"connector", "enforced"}.issubset(columns):
            return "0 = 1"
        structured = "structured_json" if "structured_json" in columns else "NULL"
        details = "COALESCE(details, '')" if "details" in columns else "''"
        decision = f"dc_hook_decision({details}, {structured}, enforced)"
        may_block = hook_decision_may_block_sql(details, structured, "enforced")
        return f"""(
            LOWER(COALESCE(action, '')) = 'connector-hook'
            AND LENGTH(TRIM(COALESCE(connector, ''))) > 0
            AND {may_block}
            AND {decision} = 'block'
        )"""

    def _canonical_alert_outcome_expression(
        self,
        columns: frozenset[str],
    ) -> str:
        outcome_expressions: list[str] = []
        if "payload_json" in columns:
            outcome_expressions.extend(
                self._safe_json_extract("payload_json", path)
                for path in (
                    '$."defenseclaw.enforcement.effective_action"',
                    '$."defenseclaw.guardrail.decision"',
                    '$."defenseclaw.network.decision"',
                    '$."defenseclaw.network.policy_outcome"',
                    '$."defenseclaw.scan.verdict"',
                )
            )
        if "projected_record_json" in columns:
            outcome_expressions.append(self._safe_json_extract("projected_record_json", "$.outcome"))
        outcome_expressions.extend(("action", "''"))
        return "LOWER(COALESCE(" + ",".join(outcome_expressions) + "))"

    def _alert_display_severity_sql(self) -> str:
        """Promote explicit INFO outcomes to visible alert severities."""

        columns, _tables = self._audit_projection_schema()
        legacy_explicit = self._legacy_explicit_alert_clause(columns)
        connector_hook = self._connector_hook_alert_clause(columns)
        # An enforced hook block keeps the outer INFO severity; show the
        # matched rule's CRITICAL instead of the generic HIGH.
        hook_severity = "'HIGH'"
        if "structured_json" in columns:
            rule_severity = self._safe_json_extract("structured_json", "$.severity")
            hook_severity = (
                f"CASE WHEN UPPER(COALESCE({rule_severity}, '')) = 'CRITICAL' THEN 'CRITICAL' ELSE 'HIGH' END"
            )
        if {"bucket", "event_name"}.issubset(columns):
            outcomes = self._sql_string_values(ALERT_NON_ALLOW_OUTCOMES)
            canonical_outcome = self._canonical_alert_outcome_expression(columns)
            return f"""CASE
                WHEN UPPER(COALESCE(severity, 'INFO')) <> 'INFO' THEN severity
                WHEN bucket = 'network.egress'
                 AND {canonical_outcome} IN ({outcomes}) THEN 'WARNING'
                WHEN bucket = 'enforcement.action'
                 AND {canonical_outcome} IN ({outcomes}) THEN 'HIGH'
                WHEN {connector_hook} THEN {hook_severity}
                WHEN bucket IS NULL AND {legacy_explicit} THEN 'HIGH'
                ELSE COALESCE(severity, 'INFO')
            END"""
        return f"""CASE
            WHEN UPPER(COALESCE(severity, 'INFO')) = 'INFO'
             AND {legacy_explicit} THEN 'HIGH'
            ELSE COALESCE(severity, 'INFO')
        END"""

    # Emergency Stop lifecycle rows (internal/gateway/emergency_stop.go). The
    # gateway files them as compliance activity, so no bucket rule below
    # reaches them; an operator still needs every engage, release, expiry,
    # refusal and invalid store in the alerts list.
    _EMERGENCY_STOP_ALERT_ACTIONS = (
        ACTION_EMERGENCY_STOP_ENGAGE,
        ACTION_EMERGENCY_STOP_RELEASE,
        ACTION_EMERGENCY_STOP_EXPIRE,
        ACTION_EMERGENCY_STOP_REFUSE,
        ACTION_EMERGENCY_STOP_INVALID,
        ACTION_EMERGENCY_STOP_ENFORCED,
    )
    # The rule id every Emergency Stop layer writes into its block rows
    # (internal/emergencystop/directive.go RuleID).
    _EMERGENCY_STOP_RULE_ID = "EMERGENCY-STOP"

    def _emergency_stop_alert_clause(self, columns: frozenset[str], *, actionable: bool, severity_clause: str) -> str:
        """Emergency Stop rows: its lifecycle actions, and blocks it made.

        A lifecycle row is an alert at any severity (a release is INFO, and
        is the all-clear for the engage it ends); the actionable view keeps
        only the actionable severities. A block row of another action (a
        disabled connector's hook, a direct inspect, a hook's outage latch)
        names the rule in its details; an allow there (a lifecycle event let
        through so the agent can stop) is not an alert.
        """

        lifecycle = f"LOWER(COALESCE(action, '')) IN ({self._sql_string_values(self._EMERGENCY_STOP_ALERT_ACTIONS)})"
        if actionable:
            lifecycle = f"({lifecycle} AND {severity_clause})"
        if "details" not in columns:
            return lifecycle
        enforced = f"""(
            instr(COALESCE(details, ''), '{self._EMERGENCY_STOP_RULE_ID}') > 0
            AND instr(LOWER(COALESCE(details, '')), 'action=allow') = 0
            AND {severity_clause}
        )"""
        return f"({lifecycle} OR {enforced})"

    def _alert_where_clause(self, *, actionable: bool) -> str:
        """Build the one alert-eligibility predicate used by lists/counts.

        The gateway performs additive migrations, while read-only CLI/TUI
        processes may briefly observe an older schema. Optional v8 fields are
        therefore included only when present. Legacy explicit blocks remain
        alerts even when their historical outer severity was INFO.
        """

        columns, tables = self._audit_projection_schema()
        severities = ALERT_ACTIONABLE_SEVERITIES if actionable else ALERT_ALL_SEVERITIES
        severity_values = self._sql_string_values(severities)
        outcome_values = self._sql_string_values(ALERT_NON_ALLOW_OUTCOMES)
        severity_clause = f"UPPER(COALESCE(severity, '')) IN ({severity_values})"

        legacy_explicit = self._legacy_explicit_alert_clause(columns)
        connector_hook = self._connector_hook_alert_clause(columns)
        emergency_stop = self._emergency_stop_alert_clause(
            columns, actionable=actionable, severity_clause=severity_clause
        )
        legacy_actions = self._sql_string_values(ALERT_LEGACY_FINDING_ACTIONS)
        legacy_finding = f"""(
            {severity_clause}
            AND LOWER(COALESCE(action, '')) IN ({legacy_actions})
        )"""

        if {"bucket", "event_name"}.issubset(columns):
            finding = f"""(
                bucket = 'security.finding'
                AND event_name = 'finding.observed'
                AND {severity_clause}
            )"""

            canonical_outcome = self._canonical_alert_outcome_expression(columns)
            canonical_priority = "1 = 1"
            if actionable:
                canonical_priority = f"""(
                    {severity_clause}
                    OR (
                        bucket = 'enforcement.action'
                        AND UPPER(COALESCE(severity, 'INFO')) = 'INFO'
                    )
                )"""
            audit_only = "1 = 1"
            if "payload_json" in columns:
                decision_code = self._safe_json_extract("payload_json", '$."defenseclaw.network.decision_code"')
                audit_only = (
                    f"COALESCE({decision_code}, '') NOT IN ({self._sql_string_values(ALERT_AUDIT_ONLY_DECISION_CODES)})"
                )
            canonical_action = f"""(
                bucket IN ('enforcement.action', 'network.egress')
                AND {canonical_outcome} IN ({outcome_values})
                AND {canonical_priority}
                AND {audit_only}
            )"""
            health_failure = f"""(
                bucket IN ('platform.health', 'diagnostic')
                AND UPPER(COALESCE(severity, '')) IN (
                    {self._sql_string_values(ALERT_ACTIONABLE_SEVERITIES)}
                )
            )"""
            legacy = f"""(
                bucket IS NULL
                AND ({legacy_finding} OR {legacy_explicit})
            )"""
            # A current gateway files the legacy finding actions (for example
            # tool-result-pii-alert) under security.finding with a
            # legacy.audit.* event name, so they are alerts like the
            # bucket-less rows older gateways wrote.
            compat_finding = f"""(
                bucket = 'security.finding'
                AND event_name LIKE 'legacy.audit.%'
                AND {legacy_finding}
            )"""
            eligible = (
                f"({finding} OR {canonical_action} OR {connector_hook} "
                f"OR {health_failure} OR {legacy} OR {compat_finding} OR {emergency_stop})"
            )
        else:
            eligible = f"({legacy_finding} OR {legacy_explicit} OR {emergency_stop})"

        predicates = [eligible, "action NOT LIKE 'dismiss%'"]
        if "request_id" in columns:
            # A block that a rule finding explains is one alert: the finding
            # row (rule, severity; its detail names the hook decision).
            # Listing the connector-hook row too showed two CLI rows per block
            # next to one in the TUI, and the TUI's "Dismiss all" left the hook
            # rows active (GAP-1305). A hook block without a finding stays.
            predicates.append(
                """NOT (
                    LOWER(COALESCE(action, '')) = 'connector-hook'
                    AND COALESCE(request_id, '') <> ''
                    AND EXISTS (
                        SELECT 1 FROM audit_events AS finding
                        WHERE finding.request_id = audit_events.request_id
                          AND finding.action = 'scan-finding'
                    )
                )"""
            )
        if "payload_json" in columns:
            predicates.append(f"NOT {self._detection_only_clause()}")
        if "alert_acknowledgement_projection" in tables:
            predicates.append(
                """NOT EXISTS (
                    SELECT 1
                    FROM alert_acknowledgement_projection AS projection
                    WHERE projection.alert_id = audit_events.id
                )"""
            )
        return " AND ".join(f"({predicate})" for predicate in predicates)

    def _detection_only_clause(self) -> str:
        """SQL true for a finding tagged detection-only (an array tag or the
        whole scalar, any case or padding): a rule matched but could not decide
        the call. It needs the payload_json column."""

        safe_text_tags = self._safe_json_extract(
            "payload_json",
            '$."defenseclaw.finding.tags"',
        )
        return f"""(
            EXISTS (
                SELECT 1
                FROM json_each(
                    CASE
                        WHEN json_valid(COALESCE(payload_json, ''))
                         AND json_type(
                                 payload_json,
                                 '$."defenseclaw.finding.tags"'
                             ) = 'array'
                        THEN json_extract(
                            payload_json,
                            '$."defenseclaw.finding.tags"'
                        )
                        ELSE '[]'
                    END
                ) AS finding_tag
                WHERE LOWER(TRIM(
                    CAST(finding_tag.value AS TEXT),
                    CHAR(9, 10, 11, 12, 13, 32)
                )) = 'detection-only'
            )
            OR LOWER(TRIM(
                COALESCE({safe_text_tags}, ''),
                CHAR(9, 10, 11, 12, 13, 32)
            )) = 'detection-only'
        )"""

    def count_detection_only_findings(self, since: datetime) -> int:
        """Count the detection-only findings recorded at or after since.

        Alerts leave them out (#693), so ``defenseclaw alerts`` says how many
        there are and where to read them (GAP-0176)."""

        columns, _ = self._audit_projection_schema()
        if "payload_json" not in columns:
            return 0
        cutoff = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        row = self.db.execute(
            f"""SELECT COUNT(*) FROM audit_events
               WHERE timestamp >= ?
                 AND COALESCE(payload_json, '') LIKE '%detection-only%'
                 AND {self._detection_only_clause()}""",
            (cutoff,),
        ).fetchone()
        return int(row[0] or 0)

    def recent_action_targets(self, action: str, limit: int = 20) -> list[str]:
        """Targets of the newest audit events with this action, newest first."""
        cur = self.db.execute(
            f"SELECT target FROM audit_events WHERE action = ? ORDER BY {self._audit_event_order()} LIMIT ?",
            (action, max(limit, 1)),
        )
        return [str(row[0]) for row in cur.fetchall() if row[0]]

    def list_alerts(self, limit: int = 100) -> list[Event]:
        where = self._alert_where_clause(actionable=False)
        display_severity = self._alert_display_severity_sql()
        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor, details,
                      {display_severity} AS severity,
                      run_id, {self._structured_sql()} AS structured_json, connector
               FROM audit_events
               WHERE {where}
               ORDER BY {self._audit_event_order()} LIMIT ?""",
            (max(limit, 1),),
        )
        return [self._row_to_event(r) for r in cur.fetchall()]

    def list_alert_summaries(self, limit: int = 100) -> list[Event]:
        """List alert rows without loading large structured payloads."""

        where = self._alert_where_clause(actionable=False)
        display_severity = self._alert_display_severity_sql()
        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor,
                      substr(COALESCE(details, ''), 1, ?) AS details,
                      {display_severity} AS severity,
                      run_id, NULL AS structured_json, connector
               FROM audit_events
               WHERE {where}
               ORDER BY {self._audit_event_order()} LIMIT ?""",
            (_SUMMARY_DETAILS_BYTES, max(limit, 1)),
        )
        return [self._row_to_event(r) for r in cur.fetchall()]

    def list_actionable_alert_summaries(self, limit: int = 100) -> list[Event]:
        """List high-signal alert rows for the default TUI view."""

        where = self._alert_where_clause(actionable=True)
        display_severity = self._alert_display_severity_sql()
        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor,
                      substr(COALESCE(details, ''), 1, ?) AS details,
                      {display_severity} AS severity,
                      run_id, NULL AS structured_json, connector
               FROM audit_events
               WHERE {where}
               ORDER BY {self._audit_event_order()} LIMIT ?""",
            (_SUMMARY_DETAILS_BYTES, max(limit, 1)),
        )
        return [self._row_to_event(r) for r in cur.fetchall()]

    def get_event(self, event_id: str) -> Event | None:
        # v8 rows keep their fields in payload_json and may leave
        # structured_json empty; the detail view needs them (GAP-1215).
        columns, _tables = self._audit_projection_schema()
        structured = (
            "COALESCE(NULLIF(structured_json, ''), payload_json)" if "payload_json" in columns else "structured_json"
        )
        if {"payload_json", "projected_record_json"}.issubset(columns):
            structured = f"COALESCE(NULLIF(structured_json, ''), {hook_decision_body_sql()})"
        cur = self.db.execute(
            f"""SELECT id, timestamp, action, target, actor, details, severity, run_id, {structured}, connector,
                      enforced
               FROM audit_events WHERE id = ?""",
            (event_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return self._row_to_event(row)

    # -- Scan results --

    def insert_scan_result(
        self,
        scan_id: str,
        scanner: str,
        target: str,
        ts: datetime,
        duration_ms: int,
        finding_count: int,
        max_severity: str,
        raw_json: str,
    ) -> None:
        run_id = _current_run_id()
        self.db.execute(
            """INSERT INTO scan_results
               (id, scanner, target, timestamp, duration_ms, finding_count, max_severity, raw_json, run_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan_id,
                scanner,
                target,
                ts.isoformat(),
                duration_ms,
                finding_count,
                max_severity,
                raw_json,
                run_id or None,
            ),
        )
        self.db.commit()

    def insert_finding(
        self,
        finding_id: str,
        scan_id: str,
        severity: str,
        title: str,
        description: str,
        location: str,
        remediation: str,
        scanner: str,
        tags: str,
    ) -> None:
        self.db.execute(
            """INSERT INTO findings
               (id, scan_id, severity, title, description, location, remediation, scanner, tags)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (finding_id, scan_id, severity, title, description, location, remediation, scanner, tags),
        )
        self.db.commit()

    # -- Latest scans (for merged skill list) --

    def latest_scans_by_scanner(self, scanner_name: str) -> list[dict[str, Any]]:
        """Return the latest scan result per target for a given scanner.

        Each dict has keys: id, target, timestamp, finding_count, max_severity, raw_json.
        Mirrors Go Store.LatestScansByScanner(). A scan that failed (non-zero
        exit code or an error) has no findings but is not a clean result, so
        it is skipped: a target whose scans all failed stays unscanned
        (GAP-1746).
        """
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(scan_results)").fetchall()}
        succeeded = ""
        if "exit_code" in columns:
            succeeded += " AND COALESCE(candidate.exit_code, 0) = 0"
        if "error" in columns:
            succeeded += " AND COALESCE(candidate.error, '') = ''"
        cur = self.db.execute(
            f"""SELECT sr.id, sr.target, sr.timestamp, sr.finding_count,
                      sr.max_severity, sr.raw_json
               FROM scan_results sr
               WHERE sr.scanner = ?
                 AND sr.rowid = (
                     SELECT candidate.rowid FROM scan_results candidate
                     WHERE candidate.scanner = sr.scanner
                       AND candidate.target = sr.target{succeeded}
                     ORDER BY {self._scan_result_order("candidate")}
                     LIMIT 1
                 )""",
            (scanner_name,),
        )
        results: list[dict[str, Any]] = []
        for row in cur.fetchall():
            results.append(
                {
                    "id": row[0],
                    "target": row[1],
                    "timestamp": _parse_ts(row[2]),
                    "finding_count": row[3] or 0,
                    "max_severity": row[4] or "INFO",
                    "raw_json": row[5] or "",
                }
            )
        return results

    def latest_failed_scans_by_scanner(self, scanner_name: str) -> list[dict[str, Any]]:
        """Return the targets whose most recent scan for *scanner_name* failed.

        ``latest_scans_by_scanner`` skips failed scans (GAP-1746), so a list
        view can't tell "never scanned" from "last scan failed" without
        this (GAP-1906). Each dict has keys: target, timestamp, error.
        """
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(scan_results)").fetchall()}
        failed = []
        if "exit_code" in columns:
            failed.append("COALESCE(sr.exit_code, 0) != 0")
        if "error" in columns:
            failed.append("COALESCE(sr.error, '') != ''")
        if not failed:
            return []
        error_col = "sr.error" if "error" in columns else "''"
        cur = self.db.execute(
            f"""SELECT sr.target, sr.timestamp, {error_col}
               FROM scan_results sr
               WHERE sr.scanner = ? AND ({" OR ".join(failed)})
                 AND sr.rowid = (
                     SELECT candidate.rowid FROM scan_results candidate
                     WHERE candidate.scanner = sr.scanner AND candidate.target = sr.target
                     ORDER BY {self._scan_result_order("candidate")}
                     LIMIT 1
                 )""",
            (scanner_name,),
        )
        return [
            {"target": row[0], "timestamp": _parse_ts(row[1]), "error": row[2] or "scan failed"}
            for row in cur.fetchall()
        ]

    def get_severity_counts_for_target(
        self,
        target: str,
        scanner: str,
    ) -> dict[str, int]:
        """Return {severity: count} from the most recent scan for target+scanner."""
        cur = self.db.execute(
            f"""SELECT f.severity, COUNT(*) as cnt
               FROM findings f
               INNER JOIN scan_results sr ON f.scan_id = sr.id
               WHERE sr.id = (
                   SELECT id FROM scan_results
                   WHERE target = ? AND scanner = ?
                   ORDER BY {self._scan_result_order()} LIMIT 1
               )
               GROUP BY f.severity""",
            (target, scanner),
        )
        return {row[0]: row[1] for row in cur.fetchall()}

    def get_findings_for_target(
        self,
        target: str,
        scanner: str,
    ) -> list[dict[str, Any]]:
        """Return findings from the most recent scan for target+scanner."""
        cur = self.db.execute(
            f"""SELECT f.severity, f.title, f.location
               FROM findings f
               INNER JOIN scan_results sr ON f.scan_id = sr.id
               WHERE sr.id = (
                   SELECT id FROM scan_results
                   WHERE target = ? AND scanner = ?
                   ORDER BY {self._scan_result_order()} LIMIT 1
               )
               ORDER BY CASE f.severity
                   WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
                   WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END""",
            (target, scanner),
        )
        return [{"severity": r[0], "title": r[1], "location": r[2] or ""} for r in cur.fetchall()]

    _ALERT_AGENT_KEYS = (
        "defenseclaw.user.name", "user.id", "defenseclaw.agent.identity.id", "defenseclaw.agent.depth",
        "gen_ai.conversation.id",
    )

    def agent_facts_for_alerts(self, alert_ids: list[str]) -> dict[str, dict[str, str]]:
        """Map alert IDs to who the alert is about (GAP-0381).

        The user, the verified agent identity (``agt-``), the agent instance
        (``ais-``), the session and the sub-agent depth come from the alert
        row's structured facts and from a hook-decision or direct-inspect row
        of the same occurrence; the alert row's own structured value wins.

        Request, run and session IDs are client supplied or shared by many
        calls, so none of them names one occurrence. The gateway assigns the
        agent instance (``ais-``) from the verified agent identity and the
        session, and a row posted to ``/audit/event`` never carries one, so a
        hook or inspect row is borrowed from only when it carries the same
        non-empty instance as the alert row (GAP-0647). A row without
        that instance is never borrowed from, and a fact the matching rows
        disagree on is not shown, so a later request cannot change or replace
        an earlier alert's Agent.
        """
        ids = [alert_id for alert_id in alert_ids if alert_id]
        columns, _tables = self._audit_projection_schema()
        if not ids or "structured_json" not in columns:
            return {}

        def row_facts(alias: str) -> str:
            cols = [f"{alias}.{name}" if name in columns else "NULL" for name in ("session_id", "agent_instance_id")]
            for key in self._ALERT_AGENT_KEYS:
                value = self._safe_json_extract(self._structured_sql(alias), f'$."{key}"')
                cols.append(value)
            return ", ".join(cols)

        width = 2 + len(self._ALERT_AGENT_KEYS)
        join, hook_cols = "", ", ".join(["NULL"] * width)
        if "request_id" in columns and "agent_instance_id" in columns:
            # Borrow hook or direct inspect facts only from a row of the same
            # occurrence: the same user and connector, the gateway-assigned
            # agent instance of the alert row, and no conflicting run or
            # session. OpenClaw tool checks have no hook_decision row.
            f_user = self._safe_json_extract(self._structured_sql("f"), '$."user.id"')
            h_user = self._safe_json_extract(self._structured_sql("h"), '$."user.id"')
            occurrence = (
                "AND COALESCE(f.agent_instance_id, '') <> '' AND h.agent_instance_id = f.agent_instance_id "
                + "".join(
                    f"AND (COALESCE(f.{name}, '') = '' OR COALESCE(h.{name}, '') = '' OR h.{name} = f.{name}) "
                    for name in ("run_id", "session_id")
                    if name in columns
                )
            )
            join = (
                "LEFT JOIN audit_events AS h ON COALESCE(f.request_id, '') <> '' AND h.request_id = f.request_id "
                "AND h.connector = f.connector "
                "AND h.action IN ('hook_decision', 'action', 'inspect-tool-block', 'inspect-tool-confirm', "
                "'inspect-tool-alert', 'inspect-tool-allow') "
                f"AND h.id <> f.id {occurrence}"
                f"AND COALESCE({f_user}, '') <> '' AND {f_user} = {h_user}"
            )
            hook_cols = row_facts("h")
        placeholders = ",".join("?" for _ in ids)
        cur = self.db.execute(
            f"SELECT f.id, {row_facts('f')}, {hook_cols} FROM audit_events AS f {join} WHERE f.id IN ({placeholders})",
            ids,
        )
        names = ("session", "agent_instance", "user_name", "user_id", "agent_identity", "depth", "conversation")
        own: dict[str, dict[str, str]] = {}
        borrowed: dict[str, dict[str, set[str]]] = {}
        for row in cur.fetchall():
            facts = own.setdefault(row[0], {})
            for name, value in zip(names, row[1:1 + width]):
                text = "" if value is None else str(value).strip()
                if text:
                    facts.setdefault(name, text)
            others = borrowed.setdefault(row[0], {})
            for name, value in zip(names, row[1 + width:]):
                text = "" if value is None else str(value).strip()
                if text:
                    others.setdefault(name, set()).add(text)
        out: dict[str, dict[str, str]] = {}
        for alert_id, facts in own.items():
            for name, values in borrowed.get(alert_id, {}).items():
                if not facts.get(name) and len(values) == 1:
                    facts[name] = next(iter(values))
            shown = {
                "user": facts.get("user_name") or facts.get("user_id", ""),
                "agent_identity": facts.get("agent_identity", ""),
                "agent_instance": facts.get("agent_instance", ""),
                "session": facts.get("session") or facts.get("conversation", ""),
                "depth": facts.get("depth", "").split(".", 1)[0],
            }
            shown = {key: value for key, value in shown.items() if value}
            if shown:
                out[alert_id] = shown
        return out

    def hook_details_for_alerts(self, alert_ids: list[str]) -> dict[str, list[str]]:
        """Map alert IDs to the details of connector-hook rows of the same request.

        A hook-rule finding row carries the rule but not the decision; the
        connector-hook row written for the same request does. A redaction
        profile can drop that row's details (strict keeps metadata only), so
        the structured guardrail decision of the hook-decision ``action`` row
        of the same request is read as well (GAP-2096). The gateway stores
        that row as ``hook_decision`` (audit export shows it as ``action``).
        """
        ids = [alert_id for alert_id in alert_ids if alert_id]
        columns, _tables = self._audit_projection_schema()
        if not ids or "request_id" not in columns:
            return {}
        placeholders = ",".join("?" for _ in ids)
        # ACP prompts and OpenClaw tool calls have no connector-hook row: their
        # decision is in the guardrail-verdict or inspect-tool-<verdict> row of
        # the same request (GAP-1616, GAP-1629). Those rows are rendered in
        # the connector-hook ``key=value`` shape so one parser reads all three.
        payload = "h.structured_json"
        if "payload_json" in columns:
            payload = "COALESCE(NULLIF(h.structured_json, ''), h.payload_json)"
        facts = ", ".join(
            self._safe_json_extract(payload, f'$."defenseclaw.{key}"')
            for key in (
                "guardrail.effective_action", "guardrail.would_block", "guardrail.mode", "acp.method", "acp.client",
                "guardrail.raw_action", "sandbox.name",
            )
        )
        # The structured agent surface of the request's hook rows (the hook
        # decision's defenseclaw.agent.surface, the hook audit envelope's
        # surface or extra.surface) survives a profile that drops the
        # details, so alerts and the TUI agree on a Cowork call (cowork audit S1).
        surfaces = ", ".join(
            self._safe_json_extract(payload, path)
            for path in ('$."defenseclaw.agent.surface"', "$.surface", "$.extra.surface")
        )
        # A row with a valid structured payload (the one alerts read, as
        # coworkMarkerSQL in internal/audit/cowork_alert_target.go does) takes
        # its surface from that payload only; its details hold free text
        # (cowork audit review 2 N1).
        structured = self._structured_sql("h")
        has_payload = f"CASE WHEN COALESCE({structured}, '') <> '' AND json_valid({structured}) THEN 1 ELSE 0 END"
        cur = self.db.execute(
            f"""SELECT f.id, h.action, h.details, {facts}, {has_payload}, {surfaces}
               FROM audit_events AS f
               JOIN audit_events AS h
                 ON h.request_id = f.request_id
                AND (h.action IN ('connector-hook', 'guardrail-verdict', 'hook_decision', 'action')
                      OR h.action LIKE 'inspect-tool-%')
               WHERE f.id IN ({placeholders}) AND COALESCE(f.request_id, '') <> ''
               ORDER BY {self._audit_event_order("h", newest=False)}""",
            ids,
        )
        out: dict[str, list[str]] = {}
        rows = cur.fetchall()
        for (alert_id, action, details, effective, would_block, mode, acp_method, acp_client, raw, sandbox,
             has_payload, *row_surfaces) in rows:
            if has_payload:
                details = _without_detail_surface(details or "")
            surface = next((str(v).strip().lower() for v in row_surfaces if isinstance(v, str) and v.strip()), "")
            if surface and not any(ch.isspace() for ch in surface):
                out.setdefault(alert_id, []).append(f"surface={surface}")
            # Only the hook decision of the request names the sandbox whose
            # session raised the finding (GAP-0232); names hold no spaces.
            sandbox = str(sandbox or "").strip()
            if sandbox and not any(ch.isspace() for ch in sandbox):
                out.setdefault(alert_id, []).append(f"sandbox={sandbox}")
            if action == "connector-hook":
                out.setdefault(alert_id, []).append(details or "")
            elif action.startswith("inspect-tool-"):
                out.setdefault(alert_id, []).append(f"action={action.removeprefix('inspect-tool-')} {details or ''}")
            elif effective:
                parts = [f"action={str(effective).strip().lower()}"]
                if raw:
                    parts.append(f"raw_action={str(raw).strip().lower()}")
                if str(would_block).strip().lower() in ("1", "true"):
                    parts.append("would_block=true")
                if mode:
                    parts.append(f"mode={'action' if str(mode).lower() == 'enforce' else mode}")
                if acp_method:
                    parts.append(f"acp_method={acp_method}")
                if acp_client:
                    parts.append(f"acp_client={acp_client}")
                out.setdefault(alert_id, []).append(" ".join(parts))
        return out

    def alert_targets_for(self, alert_ids: list[str]) -> dict[str, dict[str, str]]:
        """Name what a target-less alert row is about (GAP-1590).

        A skill or path scan finding keeps its path only in ``scan_results``
        (by scan id), and a quarantine row only in the ``asset.quarantined``
        row of the same enforcement. Returns ``{id: {"target", "path"}}``.
        """

        ids = [alert_id for alert_id in alert_ids if alert_id]
        columns, tables = self._audit_projection_schema()
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        out: dict[str, dict[str, str]] = {}
        if "scan_id" in columns and "scan_results" in tables:
            for alert_id, target in self.db.execute(
                f"""SELECT f.id, s.target FROM audit_events AS f
                   JOIN scan_results AS s ON s.id = f.scan_id
                   WHERE f.id IN ({placeholders}) AND COALESCE(s.target, '') <> ''""",
                ids,
            ).fetchall():
                out[alert_id] = {"target": str(target), "path": str(target)}
        if "enforcement_action_id" in columns and "payload_json" in columns:
            asset = "COALESCE(NULLIF(a.structured_json, ''), a.payload_json)"
            for alert_id, name, path in self.db.execute(
                f"""SELECT f.id, {self._safe_json_extract(asset, '$."defenseclaw.asset.id"')},
                          {self._safe_json_extract(asset, '$."defenseclaw.asset.target_path"')}
                   FROM audit_events AS f
                   JOIN audit_events AS a
                     ON a.enforcement_action_id = f.enforcement_action_id AND a.id <> f.id
                    AND a.details = 'asset.quarantined'
                   WHERE f.id IN ({placeholders}) AND COALESCE(f.enforcement_action_id, '') <> ''""",
                ids,
            ).fetchall():
                if name or path:
                    out.setdefault(alert_id, {"target": str(name or path or ""), "path": str(path or "")})
        if "quarantine_records" in tables:
            self._quarantine_paths(out)
        return out

    def _quarantine_paths(self, targets: dict[str, dict[str, str]]) -> None:
        """Put the real quarantine path and asset type on quarantine targets.

        A redaction policy stores the ``asset.quarantined`` path as a
        ``<hashed ...>`` placeholder, so the alert told the user nothing about
        where the files went (GAP-1924). The quarantine record of the asset
        keeps the path ``skill restore`` uses."""
        for found in targets.values():
            name = found.get("target", "")
            if not name or (found.get("path") and not found["path"].startswith("<")):
                continue
            row = self.db.execute(
                """SELECT quarantine_path, target_type FROM quarantine_records
                   WHERE target_name = ? ORDER BY (state = 'active') DESC, created_at DESC LIMIT 1""",
                (name,),
            ).fetchone()
            if row is None:
                continue
            if found.get("path", "").startswith("<"):
                found["path"] = str(row[0] or "")
            found["type"] = str(row[1] or "")

    # -- Actions --
    #
    # Connector scoping (SK-4): every method below takes a ``connector``
    # argument that defaults to ``""`` (global — applies to every connector),
    # so existing callers are unchanged. Lookups and writes are **exact-match**
    # on connector: the actions table is unique on
    # (target_type, target_name, connector), so a target can hold one global
    # entry plus one entry per connector and they never collide. The store is
    # deliberately a storage primitive — it does NOT implement most-specific-
    # wins resolution (connector then global fallback); the enforcement /
    # admission layer composes the two exact-match lookups it needs.

    def set_action(
        self,
        target_type: str,
        target_name: str,
        source_path: str,
        state: ActionState,
        reason: str,
        connector: str = "",
    ) -> None:
        actions_json = json.dumps(state.to_dict())
        aid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        self.db.execute(
            """INSERT INTO actions (
                 id, target_type, target_name, source_path, actions_json, reason,
                 updated_at, connector)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
                 actions_json = excluded.actions_json,
                 reason = excluded.reason,
                 updated_at = excluded.updated_at,
                 source_path = COALESCE(excluded.source_path, source_path)""",
            (aid, target_type, target_name, source_path or None, actions_json, reason, now, connector),
        )
        self.db.commit()

    def set_action_field(
        self,
        target_type: str,
        target_name: str,
        field: str,
        value: str,
        reason: str,
        connector: str = "",
    ) -> None:
        _validate(field, value)
        aid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        init_json = json.dumps({field: value})
        path = f"$.{field}"
        update = "json_set(actions_json, ?, ?)"
        if field == "runtime":
            # runtime_source is the deciding path the gateway records with
            # its own runtime disable; any other runtime write drops it.
            update = f"json_remove({update}, '$.runtime_source')"
        self.db.execute(
            f"""INSERT INTO actions (
                 id, target_type, target_name, source_path, actions_json, reason,
                 updated_at, connector)
               VALUES (?, ?, ?, NULL, ?, ?, ?, ?)
               ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
                 actions_json = {update},
                 reason = excluded.reason,
                 updated_at = excluded.updated_at""",
            (aid, target_type, target_name, init_json, reason, now, connector, path, value),
        )
        self.db.commit()

    def clear_action_field(
        self,
        target_type: str,
        target_name: str,
        field: str,
        connector: str = "",
    ) -> None:
        _validate(field, "")
        path = f"$.{field}"
        now = datetime.now(timezone.utc).isoformat()
        remove = "json_remove(actions_json, ?)"
        if field == "runtime":
            remove = "json_remove(actions_json, ?, '$.runtime_source')"  # its provenance goes with it
        self.db.execute(
            f"""UPDATE actions SET actions_json = {remove}, updated_at = ?
               WHERE target_type = ? AND target_name = ? AND connector = ?""",
            (path, now, target_type, target_name, connector),
        )
        self.db.execute(
            """DELETE FROM actions WHERE target_type = ? AND target_name = ? AND connector = ?
               AND actions_json IN ('{}', 'null', '') AND source_path IS NULL""",
            (target_type, target_name, connector),
        )
        self.db.commit()

    def set_source_path(
        self,
        target_type: str,
        target_name: str,
        path: str,
        connector: str = "",
    ) -> None:
        self.db.execute(
            """INSERT INTO actions (
                 id, target_type, target_name, source_path, actions_json, reason,
                 updated_at, connector)
               VALUES (?, ?, ?, ?, '{}', '', ?, ?)
               ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
                 source_path = excluded.source_path,
                 updated_at = excluded.updated_at""",
            (
                str(uuid.uuid4()),
                target_type,
                target_name,
                path,
                datetime.now(timezone.utc).isoformat(),
                connector,
            ),
        )
        self.db.commit()

    def remove_action(
        self,
        target_type: str,
        target_name: str,
        connector: str = "",
    ) -> None:
        self.db.execute(
            "DELETE FROM actions WHERE target_type = ? AND target_name = ? AND connector = ?",
            (target_type, target_name, connector),
        )
        self.db.commit()

    def get_action(
        self,
        target_type: str,
        target_name: str,
        connector: str = "",
    ) -> ActionEntry | None:
        cur = self.db.execute(
            """SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
               FROM actions WHERE target_type = ? AND target_name = ? AND connector = ?""",
            (target_type, target_name, connector),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return self._row_to_action(row)

    def has_action(
        self,
        target_type: str,
        target_name: str,
        field: str,
        value: str,
        connector: str = "",
    ) -> bool:
        _validate(field, value)
        cur = self.db.execute(
            f"""SELECT COUNT(*) FROM actions
                WHERE target_type = ? AND target_name = ? AND connector = ?
                AND json_extract(actions_json, '$.{field}') = ?""",
            (target_type, target_name, connector, value),
        )
        return cur.fetchone()[0] > 0

    def list_actions_by_type(
        self,
        target_type: str,
        connector: str | None = None,
    ) -> list[ActionEntry]:
        """List action entries for a target type.

        ``connector=None`` (default) returns entries across **all** connectors
        — every returned :class:`ActionEntry` carries its own ``.connector`` so
        callers can group/resolve in Python. A concrete value (``""`` for
        global, ``"hermes"`` for a peer) filters to exactly that connector.
        """
        if connector is None:
            cur = self.db.execute(
                """SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
                   FROM actions WHERE target_type = ? ORDER BY updated_at DESC""",
                (target_type,),
            )
        else:
            cur = self.db.execute(
                """SELECT id, target_type, target_name, source_path, actions_json, reason, updated_at, connector
                   FROM actions WHERE target_type = ? AND connector = ? ORDER BY updated_at DESC""",
                (target_type, connector),
            )
        return [self._row_to_action(r) for r in cur.fetchall()]

    # -- Physical quarantine provenance --

    def create_quarantine_record(
        self,
        target_type: str,
        target_name: str,
        original_path: str,
        quarantine_path: str,
        content_hash: str,
        reason: str,
        connector: str = "",
        *,
        ownership_json: str = "{}",
        state: str = "pending",
    ) -> QuarantineRecord:
        """Create durable provenance before any filesystem move.

        Re-registering one physical quarantine path associates another
        connector instead of creating a competing record for the same files.
        """
        if state not in {"pending", "active", "restoring"}:
            raise ValueError(f"invalid quarantine state {state!r}")
        now = datetime.now(timezone.utc).isoformat()
        with self.db:
            row = self.db.execute(
                """SELECT id, target_type, target_name, original_path, content_hash
                   FROM quarantine_records WHERE quarantine_path = ?""",
                (quarantine_path,),
            ).fetchone()
            if row is None:
                record_id = str(uuid.uuid4())
                self.db.execute(
                    """INSERT INTO quarantine_records (
                         id, target_type, target_name, original_path,
                         quarantine_path, content_hash, reason, state,
                         ownership_json, restore_path, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)""",
                    (
                        record_id,
                        target_type,
                        target_name,
                        original_path,
                        quarantine_path,
                        content_hash,
                        reason,
                        state,
                        ownership_json or "{}",
                        now,
                        now,
                    ),
                )
            else:
                record_id = str(row[0])
                if (
                    str(row[1]) != target_type
                    or str(row[2]) != target_name
                    or os.path.normcase(str(row[3])) != os.path.normcase(original_path)
                    or str(row[4]) != content_hash
                ):
                    raise ValueError("quarantine path already belongs to a different asset")
                self.db.execute(
                    """UPDATE quarantine_records
                       SET reason = CASE WHEN ? != '' THEN ? ELSE reason END,
                           ownership_json = CASE WHEN ? != '{}' THEN ? ELSE ownership_json END,
                           updated_at = ?
                       WHERE id = ?""",
                    (reason, reason, ownership_json, ownership_json, now, record_id),
                )
            self.db.execute(
                """INSERT OR IGNORE INTO quarantine_record_connectors
                     (quarantine_id, connector, associated_at)
                   VALUES (?, ?, ?)""",
                (record_id, connector, now),
            )
        record = self.get_quarantine_record(record_id)
        if record is None:  # pragma: no cover - defensive against external DB mutation.
            raise RuntimeError("quarantine provenance write did not persist")
        return record

    def associate_quarantine_connector(self, record_id: str, connector: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self.db:
            exists = self.db.execute(
                "SELECT 1 FROM quarantine_records WHERE id = ?",
                (record_id,),
            ).fetchone()
            if exists is None:
                raise ValueError("quarantine record does not exist")
            self.db.execute(
                """INSERT OR IGNORE INTO quarantine_record_connectors
                     (quarantine_id, connector, associated_at)
                   VALUES (?, ?, ?)""",
                (record_id, connector, now),
            )
            self.db.execute(
                "UPDATE quarantine_records SET updated_at = ? WHERE id = ?",
                (now, record_id),
            )

    def update_quarantine_record_state(
        self,
        record_id: str,
        state: str,
        *,
        restore_path: str = "",
    ) -> None:
        if state not in {"pending", "active", "restoring"}:
            raise ValueError(f"invalid quarantine state {state!r}")
        cur = self.db.execute(
            """UPDATE quarantine_records
               SET state = ?, restore_path = ?, updated_at = ?
               WHERE id = ?""",
            (
                state,
                restore_path or None,
                datetime.now(timezone.utc).isoformat(),
                record_id,
            ),
        )
        self.db.commit()
        if cur.rowcount != 1:
            raise ValueError("quarantine record does not exist")

    def get_quarantine_record(self, record_id: str) -> QuarantineRecord | None:
        row = self.db.execute(
            """SELECT id, target_type, target_name, original_path,
                      quarantine_path, content_hash, reason, state,
                      ownership_json, restore_path, created_at, updated_at
               FROM quarantine_records WHERE id = ?""",
            (record_id,),
        ).fetchone()
        return self._row_to_quarantine_record(row) if row is not None else None

    def list_quarantine_records(
        self,
        target_type: str,
        target_name: str = "",
        connector: str | None = None,
    ) -> list[QuarantineRecord]:
        params: list[str] = [target_type]
        where = ["q.target_type = ?"]
        if target_name:
            where.append("q.target_name = ?")
            params.append(target_name)
        if connector is not None:
            where.append(
                "EXISTS (SELECT 1 FROM quarantine_record_connectors c WHERE c.quarantine_id = q.id AND c.connector = ?)"
            )
            params.append(connector)
        rows = self.db.execute(
            """SELECT q.id, q.target_type, q.target_name, q.original_path,
                      q.quarantine_path, q.content_hash, q.reason, q.state,
                      q.ownership_json, q.restore_path, q.created_at, q.updated_at
               FROM quarantine_records q
               WHERE """
            + " AND ".join(where)
            + " ORDER BY q.created_at, q.id",
            tuple(params),
        ).fetchall()
        return [self._row_to_quarantine_record(row) for row in rows]

    def delete_quarantine_record(self, record_id: str) -> None:
        with self.db:
            self.db.execute(
                "DELETE FROM quarantine_record_connectors WHERE quarantine_id = ?",
                (record_id,),
            )
            self.db.execute("DELETE FROM quarantine_records WHERE id = ?", (record_id,))

    def complete_quarantine_restore(self, record_id: str, destination: str) -> None:
        """Retire provenance and reconcile logical file state atomically."""
        now = datetime.now(timezone.utc).isoformat()
        with self.db:
            row = self.db.execute(
                """SELECT target_type, target_name FROM quarantine_records
                   WHERE id = ?""",
                (record_id,),
            ).fetchone()
            if row is None:
                return
            target_type, target_name = str(row[0]), str(row[1])
            connectors = [
                str(item[0])
                for item in self.db.execute(
                    """SELECT connector FROM quarantine_record_connectors
                       WHERE quarantine_id = ? ORDER BY connector""",
                    (record_id,),
                ).fetchall()
            ]
            for connector in connectors:
                self.db.execute(
                    """INSERT INTO actions (
                         id, target_type, target_name, source_path, actions_json,
                         reason, updated_at, connector)
                       VALUES (?, ?, ?, ?, '{}', '', ?, ?)
                       ON CONFLICT(target_type, target_name, connector) DO UPDATE SET
                         source_path = excluded.source_path,
                         actions_json = json_remove(actions_json, '$.file'),
                         reason = CASE
                           WHEN json_remove(actions_json, '$.file') = '{}' THEN ''
                           ELSE reason
                         END,
                         updated_at = excluded.updated_at""",
                    (
                        str(uuid.uuid4()),
                        target_type,
                        target_name,
                        destination,
                        now,
                        connector,
                    ),
                )
            self.db.execute(
                "DELETE FROM quarantine_record_connectors WHERE quarantine_id = ?",
                (record_id,),
            )
            self.db.execute("DELETE FROM quarantine_records WHERE id = ?", (record_id,))

    def _row_to_quarantine_record(self, row: Any) -> QuarantineRecord:
        connectors = tuple(
            str(item[0])
            for item in self.db.execute(
                """SELECT connector FROM quarantine_record_connectors
                   WHERE quarantine_id = ? ORDER BY connector""",
                (row[0],),
            ).fetchall()
        )
        return QuarantineRecord(
            id=str(row[0]),
            target_type=str(row[1]),
            target_name=str(row[2]),
            original_path=str(row[3]),
            quarantine_path=str(row[4]),
            content_hash=str(row[5]),
            reason=str(row[6] or ""),
            state=str(row[7] or "active"),
            ownership_json=str(row[8] or "{}"),
            restore_path=str(row[9] or ""),
            created_at=_parse_ts(row[10]),
            updated_at=_parse_ts(row[11]),
            connectors=connectors,
        )

    def _with_operator_lists(self, counts: Counts, cfg: Any) -> Counts:
        """``counts`` with the skill and MCP block/allow counts of the list
        views: the operator decisions in asset_policy are not audit.db rows."""
        if cfg is None:
            return counts
        from defenseclaw.enforce.asset_lists import install_counts

        blocked_skills, allowed_skills, blocked_mcps, allowed_mcps = install_counts(self, cfg)
        return replace(
            counts,
            blocked_skills=blocked_skills,
            allowed_skills=allowed_skills,
            blocked_mcps=blocked_mcps,
            allowed_mcps=allowed_mcps,
        )

    def get_counts(self, *, alert_count_seconds: float | None = None, cfg: Any = None) -> Counts:
        """Return status counters.

        With ``alert_count_seconds``, ``alerts`` is None when counting them
        takes longer: the alert predicate reads every audit row, which takes
        minutes on a large or not yet migrated audit database. With ``cfg``,
        the block/allow counts include the operator lists in its asset_policy.
        """

        def _count(sql: str) -> int:
            return self.db.execute(sql).fetchone()[0]

        q_skill = "SELECT COUNT(*) FROM actions WHERE target_type='skill' AND json_extract(actions_json,'$.install')="
        q_mcp = "SELECT COUNT(*) FROM actions WHERE target_type='mcp' AND json_extract(actions_json,'$.install')="
        q_blocked_mcp = (
            "SELECT COUNT(*) FROM actions WHERE target_type IN ('mcp', 'mcp-account') "
            "AND json_extract(actions_json,'$.install')='block'"
        )
        alert_where = self._alert_where_clause(actionable=False)
        return self._with_operator_lists(
            Counts(
                blocked_skills=_count(q_skill + "'block'"),
                allowed_skills=_count(q_skill + "'allow'"),
                blocked_mcps=_count(q_blocked_mcp),
                allowed_mcps=_count(q_mcp + "'allow'"),
                alerts=self._count_within(
                    f"SELECT COUNT(*) FROM audit_events WHERE {alert_where}", alert_count_seconds
                ),
                total_scans=_count("SELECT COUNT(*) FROM scan_results"),
                blocked_egress_calls=_count("SELECT COUNT(*) FROM network_egress_events WHERE blocked = 1"),
                unread_calls=self._count_within(UNREAD_CALLS_SQL, alert_count_seconds),
            ),
            cfg,
        )

    def _count_within(self, sql: str, seconds: float | None) -> int | None:
        """Run a COUNT query; None when it outlasts ``seconds`` (no limit when None)."""
        if seconds is None:
            return self.db.execute(sql).fetchone()[0]
        deadline = time.monotonic() + seconds
        # >=: a zero budget must stop even where the clock ticks coarsely (Windows).
        self.db.set_progress_handler(lambda: time.monotonic() >= deadline, 100_000)
        try:
            return self.db.execute(sql).fetchone()[0]
        except sqlite3.OperationalError as exc:
            if "interrupt" not in str(exc).lower():
                raise
            return None
        finally:
            self.db.set_progress_handler(None, 0)

    def get_enforcement_counts(self, cfg: Any = None) -> Counts:
        """Return cheap Overview enforcement counters.

        This intentionally leaves ``alerts`` at zero. Exact alert counts scan
        ``audit_events.severity`` and are still unnecessary for the TUI
        startup/refresh path. The TUI combines these exact policy/scan counts
        with the alert summaries it already loaded for the Alerts panel.
        """

        def _count(sql: str) -> int:
            return self.db.execute(sql).fetchone()[0]

        action_counts = self.db.execute(
            """SELECT
                   COALESCE(SUM(CASE
                       WHEN target_type = 'skill'
                        AND json_extract(actions_json, '$.install') = 'block'
                       THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE
                       WHEN target_type = 'skill'
                        AND json_extract(actions_json, '$.install') = 'allow'
                       THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE
                       WHEN target_type IN ('mcp', 'mcp-account')
                        AND json_extract(actions_json, '$.install') = 'block'
                       THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE
                       WHEN target_type = 'mcp'
                        AND json_extract(actions_json, '$.install') = 'allow'
                       THEN 1 ELSE 0 END), 0)
               FROM actions
               WHERE target_type IN ('skill', 'mcp', 'mcp-account')"""
        ).fetchone()
        blocked_skills, allowed_skills, blocked_mcps, allowed_mcps = (int(value or 0) for value in action_counts)
        return self._with_operator_lists(
            Counts(
                blocked_skills=blocked_skills,
                allowed_skills=allowed_skills,
                blocked_mcps=blocked_mcps,
                allowed_mcps=allowed_mcps,
                total_scans=_count("SELECT COUNT(*) FROM scan_results"),
                blocked_egress_calls=_count("SELECT COUNT(*) FROM network_egress_events WHERE blocked = 1"),
            ),
            cfg,
        )

    # -- Row converters --

    @staticmethod
    def _row_to_event(row: tuple[Any, ...]) -> Event:
        structured: dict[str, Any] = {}
        if len(row) > 8 and row[8]:
            try:
                decoded = json.loads(row[8])
                if isinstance(decoded, dict):
                    structured = decoded
            except (json.JSONDecodeError, TypeError):
                structured = {}
        return Event(
            id=row[0],
            timestamp=_parse_ts(row[1]),
            action=row[2],
            target=row[3] or "",
            actor=row[4],
            details=row[5] or "",
            severity=row[6] or "",
            run_id=row[7] or "",
            structured=structured,
            connector=(row[9] or "") if len(row) > 9 else "",
            enforced=(bool(row[10]) if row[10] is not None else None) if len(row) > 10 else None,
            semantic_event_id=str(row[11] or "") if len(row) > 11 else "",
        )

    def get_target_snapshot(self, target_type: str, target_path: str) -> TargetSnapshot | None:
        row = self.db.execute(
            "SELECT id, target_type, target_path, content_hash,"
            " dependency_hashes, config_hashes, network_endpoints,"
            " scan_id, captured_at"
            " FROM target_snapshots"
            " WHERE target_type = ? AND target_path = ?",
            (target_type, target_path),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_snapshot(row)

    def list_drift_events(self, limit: int = 50) -> list[Event]:
        rows = self.db.execute(
            "SELECT id, timestamp, action, target, actor,"
            " details, severity, run_id, structured_json"
            " FROM audit_events WHERE action = 'drift'"
            f" ORDER BY {self._audit_event_order()} LIMIT ?",
            (limit,),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    @staticmethod
    def _row_to_snapshot(row: tuple[Any, ...]) -> TargetSnapshot:
        dep_raw = row[4] or "{}"
        cfg_raw = row[5] or "{}"
        ep_raw = row[6] or "[]"
        try:
            dep = json.loads(dep_raw)
        except (json.JSONDecodeError, TypeError):
            dep = {}
        try:
            cfg = json.loads(cfg_raw)
        except (json.JSONDecodeError, TypeError):
            cfg = {}
        try:
            eps = json.loads(ep_raw)
        except (json.JSONDecodeError, TypeError):
            eps = []
        return TargetSnapshot(
            id=row[0],
            target_type=row[1],
            target_path=row[2],
            content_hash=row[3],
            dependency_hashes=dep,
            config_hashes=cfg,
            network_endpoints=eps,
            scan_id=row[7] or "",
            captured_at=_parse_ts(row[8]),
        )

    @staticmethod
    def _row_to_action(row: tuple[Any, ...]) -> ActionEntry:
        actions_raw = row[4] or "{}"
        try:
            actions_dict = json.loads(actions_raw)
        except (json.JSONDecodeError, TypeError):
            actions_dict = {}
        return ActionEntry(
            id=row[0],
            target_type=row[1],
            target_name=row[2],
            source_path=row[3] or "",
            actions=ActionState.from_dict(actions_dict),
            reason=row[5] or "",
            updated_at=_parse_ts(row[6]),
            connector=(row[7] or "") if len(row) > 7 else "",
        )


def _event_connector_value(event: Event) -> str:
    connector = (event.connector or "").strip().lower()
    if connector:
        return connector
    raw = event.structured.get("connector") if isinstance(event.structured, dict) else ""
    connector = str(raw or "").strip().lower()
    if connector:
        return connector
    return _details_connector(event.details)


_DETAIL_SURFACE_TOKEN = re.compile(r"(?<!\S)surface=\S*")


def _without_detail_surface(details: str) -> str:
    """The details with no ``surface=`` token before ``details_json``.

    The connector-hook details of a row with a structured payload hold free
    text split on spaces (an unquoted ``reason=``, a ``raw_payload=``); its
    surface is the payload's, which hook_details_for_alerts adds as its own
    entry (cowork audit review 2 N1). The decision fields are kept."""
    if details.startswith("details_json="):
        return details
    head, sep, tail = details.partition(" details_json=")
    # Any whitespace splits a token, as _kv reads it (audit review 3 S-1).
    return _DETAIL_SURFACE_TOKEN.sub("", head) + sep + tail


def _details_connector(details: str) -> str:
    marker = "connector="
    text = (details or "").strip()
    if not text:
        return ""
    start = text.find(marker)
    if start < 0:
        return ""
    value_start = start + len(marker)
    if value_start >= len(text):
        return ""
    if text[value_start] == '"':
        value_start += 1
        value_end = text.find('"', value_start)
        if value_end < 0:
            value_end = len(text)
    else:
        value_end = text.find(" ", value_start)
        if value_end < 0:
            value_end = len(text)
    return text[value_start:value_end].strip().lower()


def _parse_ts(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val
    if isinstance(val, str):
        text = val.strip()
        if text:
            iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
            try:
                return datetime.fromisoformat(iso_text)
            except ValueError:
                pass
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                continue
    return datetime.now(timezone.utc)


def _datetime_unix_nano(value: datetime) -> int:
    """Convert a datetime to Unix nanoseconds without float precision loss."""

    if value.tzinfo is None:
        normalized = value.replace(tzinfo=timezone.utc)
    else:
        normalized = value.astimezone(timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = normalized - epoch
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


def _current_run_id() -> str:
    return os.environ.get("DEFENSECLAW_RUN_ID", "").strip()
