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

"""On Windows a substrate command reaches defenseclaw-gateway with the words exactly as typed."""

from __future__ import annotations

import subprocess
from pathlib import Path

import click.core
import pytest
from defenseclaw import main
from defenseclaw.commands import cmd_substrate

from tests.os_view import os_view

_GATEWAY = "C:/dc/defenseclaw-gateway.exe"
_RUN = ["substrate", "run", "claude", "--template", "vfb-claude"]


def _forwarded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, argv: list[str]) -> list[str]:
    """Run main() as a Windows console script would and return the argv the gateway got."""
    for name in ("_keep_console_width_when_piped", "_force_utf8_io"):
        monkeypatch.setattr(main, name, lambda: None)
    monkeypatch.setattr(main.ux, "configure_console_output", lambda *_a: None)
    monkeypatch.setattr(main, "_try_launch_tui", lambda: False)
    # Click expands ~, variables and globs only when os.name is "nt"; the stub runs (no exec) on Windows.
    monkeypatch.setattr(click.core, "os", os_view("nt"))
    monkeypatch.setattr(cmd_substrate, "os", os_view("nt"))
    monkeypatch.setattr("defenseclaw.gateway.resolve_gateway_binary", lambda: _GATEWAY)
    monkeypatch.setattr(cmd_substrate, "_execv", lambda *_: pytest.fail("exec on Windows"))
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool) -> subprocess.CompletedProcess:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(cmd_substrate, "_run", fake_run)
    # Files a glob would match, and variables expandvars would replace.
    (tmp_path / "a.py").write_text("print(1)\n")
    (tmp_path / "b.py").write_text("print(2)\n")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "big.bin").write_text("x")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DCSW_WORD", "EXPANDED")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setattr(main.sys, "argv", ["defenseclaw", *argv])
    with pytest.raises(SystemExit) as exited:
        main.main()
    assert exited.value.code == 0
    assert len(calls) == 1, calls
    assert calls[0][0] == _GATEWAY
    return calls[0][1:]


@pytest.mark.parametrize(
    "words",
    [
        pytest.param(["--task", "hello there"], id="spaces"),
        pytest.param(["--task", "fix *.py"], id="glob-in-task"),
        pytest.param(["--task", "fix?.py [ab].py"], id="glob-classes"),
        pytest.param(["--exclude", "data/**", "--task", "go"], id="exclude-glob-docs-example"),
        pytest.param(["--exclude", "*.py"], id="bare-glob-flag-value"),
        pytest.param(["--task", "~/notes and ~"], id="tilde"),
        pytest.param(["--task", "say $DCSW_WORD and ${DCSW_WORD}"], id="dollar-variables"),
        pytest.param(["--task", "50% of %DCSW_WORD%"], id="percent-variables"),
        pytest.param(["--task", 'say "hi" to C:\\a b\\ and \\"x\\"\\'], id="quotes-and-backslashes"),
        pytest.param(["--task", "h\u00e9llo w\u00f6rld \u2713 \u65e5\u672c\u8a9e"], id="unicode"),
        pytest.param(["--task", ""], id="empty-task"),
        pytest.param(["--task", "--", "--", "--flag", "*.py", "a b"], id="agent-args-after-dashes"),
    ],
)
def test_windows_substrate_words_reach_the_gateway_as_typed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, words: list[str]
) -> None:
    assert _forwarded(monkeypatch, tmp_path, [*_RUN, *words]) == [*_RUN, *words]


def test_a_root_flag_before_substrate_keeps_the_words() -> None:
    assert not main._windows_expand_args(["--version-json", "substrate", "run", "claude", "*.py"])


def test_other_commands_keep_the_windows_expansion() -> None:
    # Only the commands that forward to the Go tree are verbatim; the Python commands keep Click's default.
    assert main._windows_expand_args(["skill", "scan", "*.md"])
    assert main._windows_expand_args([])
    assert main.VERBATIM_ARGV_COMMANDS == frozenset({"substrate"})
