# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""`defenseclaw alerts` lists Emergency Stop rows.

The gateway files Emergency Stop lifecycle rows (internal/gateway/
emergency_stop.go) as compliance activity, which no bucket rule of the alert
predicate reached, and its blocks on other surfaces name the rule
``EMERGENCY-STOP`` in their details.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

import pytest
from defenseclaw.audit_actions import (
    ACTION_EMERGENCY_STOP_ENFORCED,
    ACTION_EMERGENCY_STOP_ENGAGE,
    ACTION_EMERGENCY_STOP_EXPIRE,
    ACTION_EMERGENCY_STOP_INVALID,
    ACTION_EMERGENCY_STOP_REFUSE,
    ACTION_EMERGENCY_STOP_RELEASE,
)
from defenseclaw.db import Store
from defenseclaw.models import Event


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    db = Store(str(tmp_path / "audit.db"))
    db.init()
    try:
        yield db
    finally:
        db.close()


def _insert(store: Store, rows: list[tuple[str, str, str, str, str | None, str | None]]) -> None:
    """Insert (id, action, details, severity, bucket, event_name) rows as the gateway writes them."""
    now = datetime.now(timezone.utc).isoformat()
    store.db.executemany(
        """INSERT INTO audit_events (
               id, timestamp, action, target, actor, details, severity, bucket, event_name
           ) VALUES (?, ?, ?, 'emergency-stop', 'defenseclaw', ?, ?, ?, ?)""",
        [(row_id, now, *rest) for row_id, *rest in rows],
    )
    store.db.commit()


LIFECYCLE = [
    ("es-engage", ACTION_EMERGENCY_STOP_ENGAGE, "HIGH"),
    ("es-release", ACTION_EMERGENCY_STOP_RELEASE, "INFO"),
    ("es-expire", ACTION_EMERGENCY_STOP_EXPIRE, "INFO"),
    ("es-refuse", ACTION_EMERGENCY_STOP_REFUSE, "HIGH"),
    ("es-invalid", ACTION_EMERGENCY_STOP_INVALID, "HIGH"),
    ("es-enforced", ACTION_EMERGENCY_STOP_ENFORCED, "HIGH"),
]


def test_every_lifecycle_row_is_an_alert_at_any_severity(store: Store) -> None:
    _insert(
        store,
        [
            (row_id, action, f"action={action} epoch=3 directive_id=es-1 mode=deny", severity, "compliance.activity",
             "legacy.audit.action")
            for row_id, action, severity in LIFECYCLE
        ],
    )

    ids = {event.id for event in store.list_alerts(50)}
    summary_ids = {event.id for event in store.list_alert_summaries(50)}

    expected = {row_id for row_id, _action, _severity in LIFECYCLE}
    assert expected <= ids
    assert expected <= summary_ids
    release = next(event for event in store.list_alerts(50) if event.id == "es-release")
    assert release.action == ACTION_EMERGENCY_STOP_RELEASE
    assert release.severity == "INFO"


def test_the_actionable_view_keeps_only_actionable_lifecycle_rows(store: Store) -> None:
    _insert(
        store,
        [
            (row_id, action, "epoch=3", severity, "compliance.activity", "legacy.audit.action")
            for row_id, action, severity in LIFECYCLE
        ],
    )

    actionable = {event.id for event in store.list_actionable_alert_summaries(50)}

    assert {"es-engage", "es-refuse", "es-invalid", "es-enforced"} <= actionable
    assert "es-release" not in actionable
    assert "es-expire" not in actionable


def test_a_row_without_a_bucket_is_an_alert_too(store: Store) -> None:
    store.log_event(
        Event(id="legacy-engage", action=ACTION_EMERGENCY_STOP_ENGAGE, target="emergency-stop", severity="HIGH",
              details="action=engage epoch=1 directive_id=es-1 mode=deny")
    )
    store.log_event(
        Event(id="legacy-release", action=ACTION_EMERGENCY_STOP_RELEASE, target="emergency-stop", severity="INFO",
              details="action=release epoch=2 directive_id=rel-es-1")
    )

    ids = {event.id for event in store.list_alerts(50)}

    assert {"legacy-engage", "legacy-release"} <= ids


def test_blocks_that_name_the_rule_are_alerts_and_allows_are_not(store: Store) -> None:
    _insert(
        store,
        [
            (
                "disabled-connector-block",
                "guardrail-block",
                "connector=codex event=PreToolUse action=block mode=action rule_id=EMERGENCY-STOP "
                "directive_id=es-1 epoch=3 disabled_connector=true suppressed=0",
                "HIGH",
                "compliance.activity",
                "legacy.audit.guardrail.block",
            ),
            (
                "inspect-block",
                "inspect-tool-block",
                "severity=HIGH mode=action rule_id=EMERGENCY-STOP directive_id=es-1 epoch=3 suppressed=0",
                "HIGH",
                "compliance.activity",
                "legacy.audit.inspect.tool.block",
            ),
            (
                "lifecycle-allow",
                "guardrail-block",
                "connector=codex event=Stop action=allow rule_id=EMERGENCY-STOP directive_id=es-1",
                "HIGH",
                "compliance.activity",
                "legacy.audit.guardrail.block",
            ),
            (
                "unrelated-activity",
                "config-update",
                "emergency_stop.enabled changed",
                "INFO",
                "compliance.activity",
                "legacy.audit.config.update",
            ),
        ],
    )

    ids = {event.id for event in store.list_alerts(50)}
    actionable = {event.id for event in store.list_actionable_alert_summaries(50)}

    assert {"disabled-connector-block", "inspect-block"} <= ids
    assert {"disabled-connector-block", "inspect-block"} <= actionable
    assert "lifecycle-allow" not in ids
    assert "unrelated-activity" not in ids

