# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""``defenseclaw agent identities`` command surface."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest
from click.testing import CliRunner
from defenseclaw.commands import cmd_agent
from defenseclaw.gateway import OrchestratorClient, claimed_root_key
from defenseclaw.main import cli

_ROW = {
    "agent_id": "agt-0123456789abcdef",
    "user_id": "1001",
    "user_name": "alice",
    "connector": "claudecode",
    "install_fp": "/home/alice/.claude",
    "install_hint": "/srv/other/.claude",
    "machine_hash": "f" * 64,
    "first_seen": "2026-10-05T12:00:00Z",
    "last_seen": "2026-10-05T12:30:00Z",
    "last_session_id": "s-2",
    "sessions_seen": 2,
}


_ROW2 = {**_ROW, "agent_id": "agt-fedcba9876543210", "last_seen": "2026-10-05T12:00:00Z"}


class _StubClient:
    agent_identities_all = OrchestratorClient.agent_identities_all

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def agent_identities(
        self, *, user: str | None = None, connector: str | None = None, cursor: str = "",
    ) -> dict[str, Any]:
        # Two pages; the second repeats _ROW, as when a new identity pushes it down between the reads.
        self.calls.append({"user": user, "connector": connector, "cursor": cursor})
        if cursor:
            return {"enabled": True, "persisted": True, "identities": [_ROW, _ROW2], "total": 2, "next_cursor": ""}
        return {"enabled": True, "persisted": True, "identities": [_ROW], "total": 2, "next_cursor": "1"}


@pytest.fixture()
def stub_client(monkeypatch: pytest.MonkeyPatch) -> _StubClient:
    client = _StubClient()
    monkeypatch.setattr(cmd_agent, "_usage_client", lambda *a, **k: client)
    return client



def test_identities_normalizes_connector_alias(stub_client: _StubClient) -> None:
    result = CliRunner().invoke(cli, ["agent", "identities", "--connector", "claude-code"])
    assert result.exit_code == 0, result.output
    assert stub_client.calls[0]["connector"] == "claudecode"
    assert "agt-0123456789abcdef" in result.output

def test_identities_forwards_filters_and_renders_rows(stub_client: _StubClient) -> None:
    result = CliRunner().invoke(cli, ["agent", "identities", "--user", "alice", "--connector", "claudecode"])
    assert result.exit_code == 0, result.output
    assert stub_client.calls == [
        {"user": "alice", "connector": "claudecode", "cursor": ""},
        {"user": "alice", "connector": "claudecode", "cursor": "1"},
    ]
    assert "agt-0123456789abcdef" in result.output
    assert "agent claims /srv/other/.claude" in result.output

    # GAP-0152: every page is listed, each identity once.
    as_json = CliRunner().invoke(cli, ["agent", "identities", "--json"])
    assert as_json.exit_code == 0, as_json.output
    assert json.loads(as_json.output) == {
        "enabled": True, "persisted": True, "identities": [_ROW, _ROW2], "total": 2, "next_cursor": "",
    }


def test_identities_not_saved_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    # GAP-0393: a ledger the gateway cannot save keeps the API's flag in --json
    # and warns in the table, status and doctor.
    from defenseclaw.commands.cmd_doctor import agent_identity_ledger_failure

    class _Unsaved(_StubClient):
        def agent_identities(self, **_: Any) -> dict[str, Any]:
            return {"enabled": True, "persisted": False, "persist_error": "attempt to write a readonly database",
                    "identities": [_ROW], "total": 1, "next_cursor": ""}

    monkeypatch.setattr(cmd_agent, "_usage_client", lambda *a, **k: _Unsaved())
    as_json = CliRunner().invoke(cli, ["agent", "identities", "--json"])
    assert json.loads(as_json.output)["persisted"] is False
    table = CliRunner().invoke(cli, ["agent", "identities"])
    assert "not being saved" in table.output
    health = {"agent_identities": {"persisted": False, "error": "attempt to write a readonly database"}}
    assert "readonly database" in agent_identity_ledger_failure(health)
    assert agent_identity_ledger_failure({"telemetry": {"state": "running"}}) == ""


def test_identity_filters_name_empty_results_and_reject_invalid_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    class EmptyClient:
        def agent_identities_all(self, **_kwargs: Any) -> dict[str, Any]:
            return {"enabled": True, "identities": [], "total": 0}

        def agent_identities(self, **_kwargs: Any) -> dict[str, Any]:
            return {"total": 2621}

    monkeypatch.setattr(cmd_agent, "_usage_client", lambda *a, **k: EmptyClient())
    runner = CliRunner()
    empty = runner.invoke(cli, ["agent", "identities", "--user", "nosuchuser"])
    # GAP-0089, GAP-0944: Linux, macOS and Windows refuse an unknown account.
    assert empty.exit_code == 2, empty.output
    assert "unknown account for --user: nosuchuser" in empty.output
    unknown = runner.invoke(cli, ["agent", "identities", "--connector", "bogus"])
    assert unknown.exit_code != 0 and "valid names" in unknown.output
    huge = runner.invoke(cli, ["agent", "identities", "--limit", "99999999999999999999"])
    assert huge.exit_code != 0 and "limit too large" in huge.output


def test_identity_no_match_reports_followup_gateway_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    class RestartingClient:
        def agent_identities_all(self, **_kwargs: Any) -> dict[str, Any]:
            return {"enabled": True, "identities": [], "total": 0}

        def agent_identities(self, **_kwargs: Any) -> dict[str, Any]:
            raise requests.ConnectionError("gateway restarted")

    monkeypatch.setattr(cmd_agent, "_usage_client", lambda *a, **k: RestartingClient())
    result = CliRunner().invoke(cli, ["agent", "identities", "--user", "unknown"])
    assert result.exit_code != 0
    assert "gateway is not running" in result.output.lower()
    assert isinstance(result.exception, SystemExit)


def test_identity_table_uses_cell_width_and_removes_control_characters() -> None:
    row = {**_ROW, "user_name": "李雷	name"}
    rendered = cmd_agent._render_agent_identities([row])
    assert "	" not in rendered
    heading, value = rendered.splitlines()
    from rich.cells import cell_len

    assert cell_len(heading[:heading.index("Connector")]) == cell_len(value[:value.index("claudecode")])
    # GAP-0947: an identity whose account no longer holds its uid says so.
    assert "o3x (retired)" in cmd_agent._render_agent_identities([{**_ROW, "user_name": "o3x", "retired": True}])


def test_ide_inventory_scope_option_and_read_only_log_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from types import SimpleNamespace

    import click
    from defenseclaw.main import _audit_logs_can_read_with_ide_scope_typo

    assert cmd_agent._build_discovery_overrides(ide_inventory="ai_only")["ide_inventory"] == "ai_only"
    help_text = CliRunner().invoke(cli, ["agent", "discovery", "enable", "--help"])
    assert help_text.exit_code == 0 and "--ide-inventory" in help_text.output

    ctx = click.Context(cli)
    ctx.invoked_subcommand = "audit"
    monkeypatch.setattr(sys, "argv", ["defenseclaw", "audit", "logs"])
    assert _audit_logs_can_read_with_ide_scope_typo(
        ctx, SimpleNamespace(errors=["ai_discovery.ide_inventory: invalid enum"], timed_out=False, parse_error="")
    )
    assert not _audit_logs_can_read_with_ide_scope_typo(
        ctx, SimpleNamespace(errors=["guardrail.block_at: invalid"], timed_out=False, parse_error="")
    )


def test_windows_account_lookup_answers_only_a_definite_unknown() -> None:
    # GAP-0944: the Windows form of the unknown-account refusal.
    known = cmd_agent._windows_account_known
    assert known("alice", lookup=lambda _u: (True, 0, 1)) is True
    assert known("Domain Users", lookup=lambda _u: (True, 0, 2)) is False
    assert known("nosuchuser", lookup=lambda _u: (False, 1332, 0)) is False
    # An unreachable domain or any other failure is no answer.
    assert known("CORP\\bob", lookup=lambda _u: (False, 1789, 0)) is None

    def broken(_user: str) -> tuple[bool, int, int]:
        raise OSError("advapi32 unavailable")

    assert known("alice", lookup=broken) is None


def test_identity_filter_with_a_real_account_or_id_keeps_the_no_match_text(monkeypatch: pytest.MonkeyPatch) -> None:
    account_known = cmd_agent._account_known

    class EmptyClient:
        def agent_identities_all(self, **_kwargs: Any) -> dict[str, Any]:
            return {"enabled": True, "identities": [], "total": 0}

        def agent_identities(self, **_kwargs: Any) -> dict[str, Any]:
            return {"total": 3}

    monkeypatch.setattr(cmd_agent, "_usage_client", lambda *a, **k: EmptyClient())
    monkeypatch.setattr(cmd_agent, "_account_known", lambda _user: True)
    result = CliRunner().invoke(cli, ["agent", "identities", "--user", "alice"])
    assert result.exit_code == 0, result.output
    assert "No agent identity matches --user alice (3 identities exist" in result.output
    # A lookup that cannot answer never refuses the filter.
    monkeypatch.setattr(cmd_agent, "_account_known", lambda _user: None)
    result = CliRunner().invoke(cli, ["agent", "identities", "--user", "S-1-5-21-1-2-3-1001"])
    assert result.exit_code == 0, result.output
    if os.name == "posix":
        import pwd

        current = pwd.getpwuid(os.getuid())
        assert account_known(str(os.getuid())) is True
        assert account_known(current.pw_name) is True


def test_identities_preserves_multiple_claimed_roots_for_same_agent_id(monkeypatch: pytest.MonkeyPatch) -> None:
    default_row = {
        **_ROW,
        "connector": "codex",
        "install_fp": "/home/alice/.codex",
        "install_hint": "",
        "sessions_seen": 2,
        "subagents_seen": 1,
        "last_seen": "2026-10-05T12:20:00Z",
    }
    default_row.pop("install_hint")
    claimed_row = {
        **_ROW,
        "connector": "codex",
        "install_fp": "/home/alice/.codex",
        "install_hint": "/home/alice/codex-work",
        "sessions_seen": 5,
        "subagents_seen": 2,
        "dropped_roots": 1,
        "last_seen": "2026-10-05T12:30:00Z",
    }

    class _MultiRootClient:
        agent_identities_all = OrchestratorClient.agent_identities_all

        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def agent_identities(
            self,
            *,
            user: str | None = None,
            connector: str | None = None,
            cursor: str = "",
            limit: int = 0,
        ) -> dict[str, Any]:
            self.calls.append({"user": user, "connector": connector, "cursor": cursor, "limit": limit})
            if limit == 1:
                return {"enabled": True, "persisted": True, "identities": [claimed_row], "total": 2, "next_cursor": "1"}
            if cursor:
                return {"enabled": True, "persisted": True, "identities": [claimed_row, default_row], "total": 2, "next_cursor": ""}
            return {"enabled": True, "persisted": True, "identities": [claimed_row], "total": 2, "next_cursor": "1"}

    client = _MultiRootClient()
    monkeypatch.setattr(cmd_agent, "_usage_client", lambda *a, **k: client)

    runner = CliRunner()
    table = runner.invoke(cli, ["agent", "identities", "--user", "alice", "--connector", "codex"])
    assert table.exit_code == 0, table.output
    lines = [line for line in table.output.splitlines() if "agt-0123456789abcdef" in line and not line.startswith("Note:")]
    assert len(lines) == 2, table.output
    assert any("(agent claims /home/alice/codex-work)" in line for line in lines)
    assert any("/home/alice/.codex" in line and "agent claims" not in line for line in lines)
    assert "1 older claimed config root dropped past the 8-root limit" in table.output

    as_json = runner.invoke(cli, ["agent", "identities", "--json"])
    assert as_json.exit_code == 0, as_json.output
    parsed = json.loads(as_json.output)
    assert len(parsed["identities"]) == 2
    assert parsed["identities"][0]["install_hint"] == "/home/alice/codex-work"
    assert parsed["identities"][0]["dropped_roots"] == 1
    assert "install_hint" not in parsed["identities"][1]

    limited = runner.invoke(cli, ["agent", "identities", "--limit", "1", "--json"])
    assert limited.exit_code == 0, limited.output
    assert len(json.loads(limited.output[limited.output.index("{"):])["identities"]) == 1


def test_identities_paging_keeps_one_row_when_a_claimed_root_is_respelled(monkeypatch: pytest.MonkeyPatch) -> None:
    # The gateway keys a claimed root on its normalized path; a later hook can
    # change the stored spelling between two pages.
    first = {**_ROW, "connector": "codex", "install_hint": "C:\\Users\\A\\Codex", "last_seen": "2026-10-05T12:00:00Z"}
    again = {**first, "install_hint": "c:\\users\\a\\codex\\", "last_seen": "2026-10-05T12:05:00Z"}

    class _Respelled:
        agent_identities_all = OrchestratorClient.agent_identities_all

        def agent_identities(self, *, user=None, connector=None, cursor: str = "", limit: int = 0) -> dict[str, Any]:
            if cursor:
                return {"enabled": True, "identities": [again], "total": 1, "next_cursor": ""}
            return {"enabled": True, "identities": [first], "total": 1, "next_cursor": "1"}

    payload = _Respelled().agent_identities_all()
    assert len(payload["identities"]) == 1, payload



def test_claimed_root_key_lowercases_like_go() -> None:
    # Go's strings.ToLower maps U+0130 to "i"; str.lower() gives "i" + U+0307,
    # which would merge two roots the gateway keeps apart.
    assert claimed_root_key("C:\\Users\\A\\Codex") == "c:/users/a/codex"
    assert claimed_root_key("C:/\u0130/codex") == "c:/i/codex"
    assert claimed_root_key("C:/\u0130/codex") != claimed_root_key("C:/i\u0307/codex")
    assert claimed_root_key("C:/\u039f\u03a3/codex") == "c:/\u03bf\u03c3/codex"
    assert claimed_root_key("/home/A/.codex") == "/home/A/.codex"
