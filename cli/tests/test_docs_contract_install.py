# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""The install page shows what doctor prints right after a plain install."""

import os
import re
import subprocess
import sys
from pathlib import Path, PureWindowsPath

import pytest
from click.testing import CliRunner
from defenseclaw.main import cli

REPO = Path(__file__).resolve().parents[2]
# The install page was merged into the quickstart.
PAGE = REPO / "docs-site" / "content" / "docs" / "get-started" / "quickstart.mdx"


def _read_page(path: Path) -> str:
    """Read the page the same way on every OS: UTF-8, whatever the locale, and LF line ends."""
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


@pytest.mark.parametrize("flavor", ["native", "windows"])
def test_install_page_shows_doctor_before_init(tmp_path, monkeypatch: pytest.MonkeyPatch, flavor: str) -> None:
    """GAP-0562: before init, doctor prints only the Config file row; the page must say so.

    The page is for every OS, so the row must match with Windows paths too.
    """
    home = tmp_path / "home"
    data_dir = home / ".defenseclaw"
    data_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DEFENSECLAW_HOME", str(data_dir))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    # The page shows a terminal. With TERM=dumb (a CI step or a detached job)
    # the CLI prints a hyphen where it prints an em dash on a terminal.
    monkeypatch.setenv("TERM", "xterm-256color")
    shown_home = str(home)
    if flavor == "windows":
        shown_home = r"C:\Users\dev\home"
        monkeypatch.setattr(
            "defenseclaw.config.config_path_for_data_dir",
            lambda _data_dir=None: PureWindowsPath(shown_home, ".defenseclaw", "config.yaml"),
        )

    result = CliRunner().invoke(cli, ["doctor"])
    rows = [
        line.replace(shown_home, "~").replace("\\", "/")
        for line in result.output.splitlines()
        if re.match(r"\s*\[[A-Z]+\]", line)
    ]
    assert len(rows) == 1 and "[FAIL] Config file" in rows[0], result.output

    text = _read_page(PAGE)
    # The quickstart runs init first, then says what doctor shows before init.
    assert text.index("### Run `defenseclaw init`") < text.index("### Check the install")
    marker = f"Before `init`, doctor shows one row and exits {result.exit_code}:"
    assert marker in text, "the page must say what doctor shows before init"
    shown = re.findall(r"```text\n(.*?)```", text.split(marker, 1)[1], re.S)
    assert [line for line in shown[0].splitlines() if line.strip()] == rows


def test_read_page_ignores_crlf_checkout(tmp_path) -> None:
    """A Windows checkout with core.autocrlf has CRLF line ends; the section split must still work."""
    crlf = tmp_path / "install.mdx"
    crlf.write_bytes(_read_page(PAGE).replace("\n", "\r\n").encode("utf-8"))
    assert _read_page(crlf) == _read_page(PAGE)
    assert "\n## Troubleshooting" in _read_page(crlf)


def test_install_page_check_passes_without_utf8_locale() -> None:
    """Windows CI runs without PYTHONUTF8, so the page must not be read with the locale codec.

    Runs on every OS: on Windows UTF-8 mode off means cp1252, elsewhere the C locale means ASCII.
    """
    env = {**os.environ, "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "LC_ALL": "C", "LANG": "C", "TERM": "xterm-256color"}
    node = Path(__file__).resolve().relative_to(REPO).as_posix()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            f"{node}::test_install_page_shows_doctor_before_init",
        ],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "2 passed" in proc.stdout, proc.stdout
