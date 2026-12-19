# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""`defenseclaw emergency-stop` runs `defenseclaw-gateway emergency-stop`.

The Click stubs mirror the cobra commands in internal/cli/emergency_stop.go;
each forwards the flags the user gave and nothing else, so the Go defaults
apply. Linux and macOS replace the process; Windows waits for the gateway and
keeps its exit code.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import click
import pytest
from click.testing import CliRunner, Result
from defenseclaw import main as main_module
from defenseclaw.commands import cmd_emergency_stop

from tests.os_view import os_view

GATEWAY = "/opt/dc/defenseclaw-gateway"
GO_SOURCES = (
    Path(__file__).resolve().parents[2] / "internal" / "cli" / "emergency_stop.go",
    Path(__file__).resolve().parents[2] / "internal" / "cli" / "emergency_stop_status.go",
)


@pytest.fixture
def exec_capture(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []
    monkeypatch.setenv("DEFENSECLAW_DELEGATED_FROM", "")  # run_gateway sets it; undo removes it
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda path, argv: calls.append([path, *argv]))
    monkeypatch.setattr("defenseclaw.gateway.resolve_trusted_gateway_binary", lambda: GATEWAY)
    monkeypatch.setattr(cmd_emergency_stop, "os", os_view("posix"))

    def no_config(*_args, **_kwargs):
        raise AssertionError("emergency-stop loaded the CLI config")

    monkeypatch.setattr("defenseclaw.config.load", no_config)
    return calls


def _invoke(monkeypatch: pytest.MonkeyPatch, args: list[str]) -> Result:
    argv = ["emergency-stop", *args]
    monkeypatch.setattr(sys, "argv", ["defenseclaw", *argv])
    return CliRunner().invoke(main_module.cli, argv, catch_exceptions=False)


@pytest.mark.parametrize(
    ("args", "forwarded"),
    [
        (["engage"], ["engage"]),
        (
            ["engage", "--mode", "HALT", "--connector", "codex", "--connector", "claudecode", "--user", "alice",
             "--ttl", "2h", "--reason", "-pause agents", "--stop-sandboxes", "--json"],
            ["engage", "--mode=halt", "--connector=codex", "--connector=claudecode", "--user=alice", "--ttl=2h",
             "--reason=-pause agents", "--stop-sandboxes", "--json"],
        ),
        (["engage", "--uid", "1001", "--sid", "S-1-5-21-1-2-3-1001", "--id", "es-inc-1", "--issuer", "ops"],
         ["engage", "--uid=1001", "--sid=S-1-5-21-1-2-3-1001", "--id=es-inc-1", "--issuer=ops"]),
        (["release", "--all", "--reset-store", "--reason", "store repaired"],
         ["release", "--all", "--reset-store", "--reason=store repaired"]),
        (["release", "--id", "es-1", "--id", "es-2"], ["release", "--id=es-1", "--id=es-2"]),
        (["status", "--verbose", "--json"], ["status", "--verbose", "--json"]),
        (["list"], ["list"]),
        (["events", "--limit", "20"], ["events", "--limit=20"]),
        (["resync", "--issuer", "cp-prod", "--accept-seq", "42"], ["resync", "--issuer=cp-prod", "--accept-seq=42"]),
    ],
)
def test_each_verb_execs_the_gateway_with_the_flags_given(
    exec_capture: list[list[str]], monkeypatch: pytest.MonkeyPatch, args: list[str], forwarded: list[str]
) -> None:
    result = _invoke(monkeypatch, args)

    assert result.exit_code == 0, result.output
    assert exec_capture == [[GATEWAY, GATEWAY, "emergency-stop", *forwarded]]
    assert cmd_emergency_stop.os.environ["DEFENSECLAW_DELEGATED_FROM"] == "defenseclaw"


def test_engage_runs_without_a_config_yaml(
    exec_capture: list[list[str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A stop is what an operator reaches for when things are broken: the
    # wrapper must not need config.yaml (the gateway reads it if it is there).
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path / "missing"))

    result = _invoke(monkeypatch, ["engage", "--reason", "outage"])

    assert result.exit_code == 0, result.output
    assert exec_capture == [[GATEWAY, GATEWAY, "emergency-stop", "engage", "--reason=outage"]]


def test_registered_in_the_config_optional_command_sets() -> None:
    assert "emergency-stop" in main_module.SKIP_LOAD_COMMANDS
    assert "emergency-stop" in main_module.ALLOW_MISSING_V8_PREFLIGHT
    assert "emergency-stop" in main_module.MANAGED_LEFTOVER_COMMANDS
    assert main_module._LAZY_COMMANDS["emergency-stop"].module == "defenseclaw.commands.cmd_emergency_stop"


@pytest.mark.parametrize("args", [["--help"], ["engage", "--help"], ["release", "--help"], ["resync", "--help"]])
def test_help_does_not_need_the_gateway(monkeypatch: pytest.MonkeyPatch, args: list[str]) -> None:
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda *_: pytest.fail("help ran the gateway"))
    monkeypatch.setattr("defenseclaw.gateway.resolve_trusted_gateway_binary", lambda: pytest.fail("help resolved"))

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, args, terminal_width=80)

    assert result.exit_code == 0, result.output
    assert "Usage:" in result.output
    assert all(len(line) <= 80 for line in result.output.splitlines()), result.output


def test_group_help_names_every_verb_and_the_inspection_switch() -> None:
    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["--help"], terminal_width=100)
    text = " ".join(result.output.split())

    for verb in ("engage", "release", "status", "list", "events", "resync"):
        assert verb in text
    assert "guardrail disable" in text


def test_a_bad_mode_is_a_usage_error_before_the_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda *_: pytest.fail("ran the gateway"))

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["engage", "--mode", "freeze"])

    assert result.exit_code == 2
    assert "freeze" in result.output


def test_a_negative_accept_seq_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda *_: pytest.fail("ran the gateway"))

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["resync", "--issuer", "x", "--accept-seq", "-1"])

    assert result.exit_code == 2


def test_missing_gateway_names_the_fix(monkeypatch: pytest.MonkeyPatch) -> None:
    from defenseclaw.gateway import GATEWAY_NOT_FOUND_MESSAGE

    monkeypatch.setattr("defenseclaw.gateway.resolve_trusted_gateway_binary", lambda: None)
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda *_: pytest.fail("ran a gateway"))

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["status"])

    assert result.exit_code == 1
    assert GATEWAY_NOT_FOUND_MESSAGE in " ".join(result.output.split())


def test_an_untrusted_gateway_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from defenseclaw.file_permissions import UnsafePathError

    def untrusted() -> str:
        raise UnsafePathError("refusing to run /tmp/defenseclaw-gateway: group-writable")

    monkeypatch.setattr("defenseclaw.gateway.resolve_trusted_gateway_binary", untrusted)
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda *_: pytest.fail("ran an untrusted gateway"))

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["engage"])

    assert result.exit_code == 1
    assert "refusing to run" in result.output


def test_windows_waits_for_the_gateway_and_keeps_its_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.gateway.resolve_trusted_gateway_binary", lambda: GATEWAY)
    monkeypatch.setattr(cmd_emergency_stop, "os", os_view("nt"))
    monkeypatch.setenv("DEFENSECLAW_DELEGATED_FROM", "")
    monkeypatch.setattr(cmd_emergency_stop, "_execv", lambda *_: pytest.fail("exec on Windows"))
    calls: list[list[str]] = []

    def fake_run(argv: list[str], check: bool) -> subprocess.CompletedProcess:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 5)

    monkeypatch.setattr(cmd_emergency_stop, "_run", fake_run)

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["engage", "--connector", "codex"])

    assert result.exit_code == 5
    assert calls == [[GATEWAY, "emergency-stop", "engage", "--connector=codex"]]


def test_a_gateway_that_cannot_start_is_a_click_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.gateway.resolve_trusted_gateway_binary", lambda: GATEWAY)
    monkeypatch.setattr(cmd_emergency_stop, "os", os_view("posix"))
    monkeypatch.setenv("DEFENSECLAW_DELEGATED_FROM", "")

    def broken(_path: str, _argv: list[str]) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(cmd_emergency_stop, "_execv", broken)

    result = CliRunner().invoke(cmd_emergency_stop.emergency_stop, ["status"])

    assert result.exit_code == 1
    assert f"could not start {GATEWAY}: Permission denied" in result.output


def _go_flags(constructor: str) -> set[str]:
    source = "\n".join(p.read_text(encoding="utf-8") for p in GO_SOURCES)
    body = source.split(f"func {constructor}(", 1)[1].split("\nfunc ", 1)[0]
    return set(re.findall(r'cmd\.Flags\(\)\.\w+Var\(&\w+, "([a-z-]+)"', body))


@pytest.mark.skipif(not all(p.exists() for p in GO_SOURCES), reason="the Go command tree is not in this checkout")
@pytest.mark.parametrize(
    ("verb", "constructor"),
    [
        ("engage", "newEmergencyStopEngageCommand"),
        ("release", "newEmergencyStopReleaseCommand"),
        ("status", "newEmergencyStopStatusCommand"),
        ("list", "newEmergencyStopListCommand"),
        ("events", "newEmergencyStopEventsCommand"),
        ("resync", "newEmergencyStopResyncCommand"),
    ],
)
def test_stub_flags_match_the_go_command(verb: str, constructor: str) -> None:
    command = cmd_emergency_stop.emergency_stop.commands[verb]
    stub = {opt.lstrip("-") for param in command.params if isinstance(param, click.Option) for opt in param.opts}
    stub.discard("help")

    assert stub == _go_flags(constructor)


def test_stub_verbs_match_the_go_command() -> None:
    assert sorted(cmd_emergency_stop.emergency_stop.commands) == sorted(
        ["engage", "release", "status", "list", "events", "resync"]
    )
