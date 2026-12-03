# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""A downgrade to a release before 1.0.12 moves a config_version 10 file back to 9 first."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from defenseclaw import gateway_path, upgrade_shim


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.setattr(upgrade_shim, "_data_home", lambda: str(tmp_path))
    monkeypatch.setattr(gateway_path, "path_gateway", lambda **_kwargs: "/opt/dc/defenseclaw-gateway")
    return tmp_path


def _calls(monkeypatch: pytest.MonkeyPatch, returncode: int = 0, stderr: str = "") -> list[list[str]]:
    calls: list[list[str]] = []

    def run(argv, **_kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, returncode, "", stderr)

    monkeypatch.setattr(upgrade_shim.subprocess, "run", run)
    return calls


def test_a_v10_config_is_moved_back_for_an_older_release(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (home / "config.yaml").write_text("config_version: 10\nsandbox:\n  pack: open\n", encoding="utf-8")
    calls = _calls(monkeypatch)
    upgrade_shim._migrate_config_down("1.0.11")
    assert calls == [["/opt/dc/defenseclaw-gateway", "config", "migrate", "--to", "9", "--config",
                      str(home / "config.yaml")]]


@pytest.mark.parametrize(
    ("text", "version"),
    [
        ("config_version: 10\n", "1.0.12"),
        ("config_version: 10\n", "1.0.13"),
        ("config_version: 9\nopenshell: {}\n", "1.0.11"),
        ("not: [yaml\n", "1.0.11"),
    ],
)
def test_nothing_runs_when_the_target_reads_the_file(
    home: Path, monkeypatch: pytest.MonkeyPatch, text: str, version: str
) -> None:
    (home / "config.yaml").write_text(text, encoding="utf-8")
    calls = _calls(monkeypatch)
    upgrade_shim._migrate_config_down(version)
    assert calls == []


def test_a_refused_move_stops_the_downgrade_with_the_command(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (home / "config.yaml").write_text("config_version: 10\nsandbox:\n  backend: box\n", encoding="utf-8")
    _calls(monkeypatch, returncode=1, stderr="config: sandbox.backend (line 3) has no config_version 9 form; remove it first\n")
    with pytest.raises(upgrade_shim.ShimError) as raised:
        upgrade_shim._migrate_config_down("1.0.11")
    message = str(raised.value)
    assert "sandbox.backend (line 3) has no config_version 9 form" in message
    assert "defenseclaw-gateway config migrate --to 9 --config" in message
