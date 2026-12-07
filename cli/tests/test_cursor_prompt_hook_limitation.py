# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""guardrail status names the Cursor prompt-hook limitation only until a
prompt hook was answered (rel-1-0-10:GAP-2611, the per-user side of the
managed verify finding cursor_agent_prompt_hook_unavailable, GAP-2586)."""

from __future__ import annotations

import json

import pytest
from defenseclaw.cursor_contract import cursor_prompt_hook_limitation
from defenseclaw.db import Store
from defenseclaw.models import Event


@pytest.fixture
def store(tmp_path):
    db = Store(str(tmp_path / "audit.db"))
    db.init()
    columns = {row[1] for row in db.db.execute("PRAGMA table_info(audit_events)")}
    for column in ("payload_json", "projected_record_json"):
        if column not in columns:
            db.db.execute(f"ALTER TABLE audit_events ADD COLUMN {column} TEXT")
    yield db
    db.close()


def _connector_hook(store: Store, connector: str, event: str, result: str = "ok") -> None:
    store.log_event(Event(
        action="connector-hook", target=event, connector=connector,
        details=f"connector={connector} event={event} result={result} action=allow",
    ))


def _hook_decision(store: Store, connector: str, event: str, result: str = "ok") -> None:
    eid = f"hd-{connector}-{event}-{result}"
    store.log_event(Event(id=eid, action="hook_decision", target="", connector=connector))
    body = {"defenseclaw.hook.event": event, "defenseclaw.hook.result": result,
            "defenseclaw.guardrail.effective_action": "allow"}
    store.db.execute("UPDATE audit_events SET projected_record_json=? WHERE id=?",
                     (json.dumps({"body": body}), eid))
    store.db.commit()


def test_limitation_is_shown_while_no_prompt_hook_was_answered(store):
    assert "beforeSubmitPrompt" in cursor_prompt_hook_limitation(store)
    _connector_hook(store, "cursor", "preToolUse")
    _connector_hook(store, "claudecode", "beforeSubmitPrompt")
    _connector_hook(store, "cursor", "beforeSubmitPrompt", result="rejected")
    _hook_decision(store, "cursor", "beforeSubmitPrompt", result="rejected")
    assert "prompt text not inspected" in cursor_prompt_hook_limitation(store)


@pytest.mark.parametrize("writer", [_connector_hook, _hook_decision])
def test_an_answered_prompt_hook_clears_the_limitation(store, writer):
    _connector_hook(store, "cursor", "preToolUse")
    writer(store, "cursor", "beforeSubmitPrompt")
    assert cursor_prompt_hook_limitation(store) == ""


def test_only_the_recent_window_counts(store):
    _connector_hook(store, "cursor", "beforeSubmitPrompt")
    for _ in range(3):
        _connector_hook(store, "cursor", "preToolUse")
    assert store.connector_hook_event_answered("cursor", "beforeSubmitPrompt", window=4)
    assert not store.connector_hook_event_answered("cursor", "beforeSubmitPrompt", window=3)


def test_no_store_or_an_unreadable_store_keeps_the_limitation():
    assert cursor_prompt_hook_limitation(None)

    class Broken:
        def connector_hook_event_answered(self, *_args):
            raise RuntimeError("database is locked")

    assert cursor_prompt_hook_limitation(Broken())


def test_guardrail_status_drops_the_limitation_once_a_prompt_hook_was_answered(store):
    from click.testing import CliRunner
    from defenseclaw.commands import cmd_guardrail

    from tests.test_cmd_guardrail import make_ctx

    app = make_ctx(enabled=True, connector="cursor")
    app.store = store
    shown = CliRunner().invoke(cmd_guardrail.status_cmd, [], obj=app)
    assert shown.exit_code == 0, shown.output
    assert "beforeSubmitPrompt" in shown.output

    _hook_decision(store, "cursor", "beforeSubmitPrompt")
    cleared = CliRunner().invoke(cmd_guardrail.status_cmd, [], obj=app)
    assert cleared.exit_code == 0, cleared.output
    assert "beforeSubmitPrompt" not in cleared.output
    assert "prompt text is not inspected" not in cleared.output
