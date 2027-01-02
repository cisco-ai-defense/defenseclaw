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

"""Tests for the upgrade shim, the console entry point, and the update notice."""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
import time
import types
import urllib.error
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner
from defenseclaw import config as config_module
from defenseclaw import entry, sandbox_keys, update_notice, upgrade_shim
from defenseclaw.commands import cmd_config, cmd_upgrade

from tests.os_view import os_view

ROOT = Path(__file__).resolve().parents[2]
_FIND_COSIGN = upgrade_shim._cosign


@pytest.fixture(autouse=True)
def shim_os(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """The shim's own view of ``os``.

    Tests pretend a platform (``os.name``) and stub ``execv``/``chdir`` for
    the shim only. Patching the real module leaked the pretence into the
    config writer the shim calls: on a Windows runner a pretend POSIX host
    fsynced the config folder, which Windows refuses (GAP-0273).
    """
    view = types.ModuleType("os")
    view.__dict__.update(vars(os))
    monkeypatch.setattr(upgrade_shim, "os", view)
    return view


_REAL_WATCH_RECOVERY_COPY = upgrade_shim._watch_recovery_copy


@pytest.fixture(autouse=True)
def recovery_watchers(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, str]]:
    """Record the recovery watchers the shim starts instead of starting a PowerShell for each."""
    started: list[tuple[int, str]] = []

    def record(powershell: str, pid: int, recovery: tuple[str, str] | None, env: dict[str, str], packs: str | None = None) -> None:
        if recovery:
            started.append((pid, os.path.dirname(recovery[0])))

    monkeypatch.setattr(upgrade_shim, "_watch_recovery_copy", record)
    return started


def test_platform_pretence_stays_in_the_shim(monkeypatch: pytest.MonkeyPatch) -> None:
    # GAP-0273: a pretend platform reaches only the shim, never the config
    # writer and file helpers it calls; the environment stays shared.
    real = os.name
    monkeypatch.setattr(upgrade_shim.os, "name", "posix" if real == "nt" else "nt")
    assert os.name == real
    assert upgrade_shim.os.environ is os.environ


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = tmp_path / "home" / ".defenseclaw"
    data.mkdir(parents=True)
    (tmp_path / "tmp").mkdir()
    # The shim stages installers with tempfile.mkdtemp; keep them out of TMPDIR.
    monkeypatch.setattr(upgrade_shim.tempfile, "tempdir", str(tmp_path / "tmp"))
    monkeypatch.setenv("DEFENSECLAW_HOME", str(data))
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV, raising=False)
    monkeypatch.delenv(upgrade_shim.REPO_ENV, raising=False)
    monkeypatch.delenv(update_notice.NO_CHECK_ENV, raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    # The agents' own settings of this test, never the runner's (GAP-0602).
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "agent" / "claude"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "agent" / "codex"))
    for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)
    # A developer's own cosign must not take part; the signature tests add a fake one.
    monkeypatch.setattr(upgrade_shim, "_cosign", lambda: None)
    return data


@pytest.fixture()
def execs(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []
    monkeypatch.setattr(upgrade_shim.os, "execv", lambda path, argv: calls.append(list(argv)))
    # A downgrade waits for the older installer (rel-1-0-4:GAP-2503).
    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", lambda argv: calls.append(list(argv)) or 0)
    monkeypatch.setattr(upgrade_shim.os, "chdir", lambda path: None)
    monkeypatch.setattr(upgrade_shim.os, "name", "posix")
    return calls


def _release_dir(tmp_path: Path, version: str, *, tamper: bool = False) -> Path:
    release = tmp_path / f"release-{version}"
    release.mkdir()
    installer = f'#!/bin/bash\nDC_VERSION="{version}"\necho installing\n'
    # Bytes, so Windows newline translation cannot change the digest.
    (release / "install.sh").write_bytes(installer.encode())
    digest = hashlib.sha256(installer.encode()).hexdigest()
    if tamper:
        digest = "0" * 64
    (release / "checksums.txt").write_text(f"{digest}  install.sh\n{'1' * 64}  other.tar.gz\n", encoding="utf-8")
    return release


def test_parse_accepts_the_permanent_flag_set() -> None:
    assert upgrade_shim._parse("upgrade", ["--version", "v1.2.3", "-y"]) == {"version": "1.2.3", "yes": True}
    assert upgrade_shim._parse("upgrade", ["--version=1.0.0"]) == {"version": "1.0.0", "yes": False}
    assert upgrade_shim._parse("rollback", ["--yes"]) == {"version": None, "yes": True}
    assert upgrade_shim._parse("upgrade", ["--help"]) is None
    # The console entry sends upgrade straight here, so the hidden 0.8.x flag must be accepted too.
    assert upgrade_shim._parse("upgrade", ["--recover-corrupt-audit", "--yes"]) == {"version": None, "yes": True}


@pytest.mark.parametrize("args", [["--version", "1.2"], ["--bogus"], ["--version"]])
def test_parse_rejects_bad_input(args: list[str]) -> None:
    with pytest.raises(upgrade_shim.ShimError):
        upgrade_shim._parse("upgrade", args)


@pytest.mark.parametrize("args", [["--version"], ["--version", "--yes"], ["-y", "--version"], ["--version="]])
def test_a_version_flag_without_a_value_says_it_needs_one(args: list[str]) -> None:
    # GAP-2258: the flag is valid, so the error must not call it unknown.
    with pytest.raises(upgrade_shim.ShimUsageError) as excinfo:
        upgrade_shim._parse("upgrade", args)
    assert "unknown option" not in str(excinfo.value)
    assert "--version needs a release number" in str(excinfo.value)
    assert excinfo.value.exit_code == 2


def test_rollback_does_not_take_a_version() -> None:
    with pytest.raises(upgrade_shim.ShimError):
        upgrade_shim._parse("rollback", ["--version", "1.0.0"])


class _Response:
    def __init__(self, location: str) -> None:
        self.headers = {"Location": location}

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def test_latest_version_reads_the_redirect_without_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    requested: list[str] = []

    class Opener:
        def open(self, request, timeout):
            requested.append(request.full_url)
            raise urllib.error.HTTPError(
                request.full_url,
                302,
                "Found",
                {"Location": "https://github.com/o/r/releases/tag/1.4.2"},
                None,
            )

    monkeypatch.setattr(upgrade_shim.urllib.request, "build_opener", lambda *_handlers: Opener())

    assert upgrade_shim.latest_version("o/r") == "1.4.2"
    assert requested == ["https://github.com/o/r/releases/latest"]


def test_latest_version_rejects_a_non_release_location(monkeypatch: pytest.MonkeyPatch) -> None:
    class Opener:
        def open(self, request, timeout):
            return _Response("https://github.com/o/r/releases")

    monkeypatch.setattr(upgrade_shim.urllib.request, "build_opener", lambda *_handlers: Opener())
    monkeypatch.setattr(upgrade_shim, "_latest_from_api", lambda repo, timeout: None)

    with pytest.raises(upgrade_shim.ShimError):
        upgrade_shim.latest_version("o/r")


def test_latest_version_retries_with_get_when_head_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    methods: list[str] = []

    class Opener:
        def open(self, request, timeout):
            methods.append(request.get_method())
            if request.get_method() == "HEAD":
                raise urllib.error.HTTPError(request.full_url, 405, "Method Not Allowed", {}, None)
            return _Response("https://github.com/o/r/releases/tag/v2.0.1")

    monkeypatch.setattr(upgrade_shim.urllib.request, "build_opener", lambda *_handlers: Opener())

    assert upgrade_shim.latest_version("o/r") == "2.0.1"
    assert methods == ["HEAD", "GET"]


def test_latest_version_falls_back_to_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(upgrade_shim, "_latest_from_redirect", lambda repo, method, timeout: None)
    monkeypatch.setattr(upgrade_shim, "_latest_from_api", lambda repo, timeout: "3.1.4")

    assert upgrade_shim.latest_version("o/r") == "3.1.4"


def test_upgrade_is_a_no_op_when_current(
    home: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.2.0")
    monkeypatch.setattr(upgrade_shim, "_latest_version", lambda repo: "1.2.0")

    assert upgrade_shim.run(["upgrade"]) == 0
    assert execs == []
    assert "up to date" in capsys.readouterr().out


def test_upgrade_never_targets_0x(home: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.2.0")

    assert upgrade_shim.run(["upgrade", "--version", "0.8.10"]) == 1
    assert execs == []


def test_upgrade_runs_the_verified_release_installer(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    release = _release_dir(tmp_path, "1.0.1")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(release))

    assert upgrade_shim.run(["upgrade", "--yes"]) == 0

    assert len(execs) == 1
    bash, script, *args = execs[0]
    assert os.path.basename(script) == "install.sh"
    assert Path(script).read_text(encoding="utf-8") == (release / "install.sh").read_text(encoding="utf-8")
    assert args == ["--yes", "--local", str(release)]


@pytest.mark.parametrize("platform", ["posix", "nt"])
def test_installer_handoff_keeps_relative_retired_config_paths_bound_to_the_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shim_os: types.ModuleType, platform: str
) -> None:
    caller = tmp_path / "caller"
    caller.mkdir()
    staged = tmp_path / "staged"
    staged.mkdir()
    monkeypatch.chdir(caller)
    monkeypatch.setenv("OMNIGENT_CONFIG_HOME", "./policyhome")
    monkeypatch.setenv("OMNIGENT_CONFIG", "./config/agent.yaml")
    monkeypatch.setattr(upgrade_shim, "_configured_update_source", lambda: "")
    monkeypatch.setattr(shim_os, "name", platform)
    called: dict[str, object] = {}
    monkeypatch.setattr(shim_os, "chdir", lambda path: called.setdefault("chdir", path))
    monkeypatch.setattr(shim_os, "execv", lambda path, args: called.setdefault("env", dict(os.environ)))
    monkeypatch.setattr(upgrade_shim, "_windows_terminal_without_desktop", lambda: False)
    monkeypatch.setattr(
        upgrade_shim.subprocess,
        "Popen",
        lambda *args, **kwargs: called.update({"env": kwargs["env"], "cwd": kwargs["cwd"]}) or _child(lambda: 0),
    )

    assert upgrade_shim._run_installer(str(staged / "install.sh"), [], str(staged), rerun="defenseclaw upgrade") == 0
    assert "chdir" not in called
    if platform == "nt":
        assert called["cwd"] == str(staged)
    inherited = called["env"]
    assert isinstance(inherited, dict)
    assert inherited["OMNIGENT_CONFIG_HOME"] == str(caller / "policyhome")
    assert inherited["OMNIGENT_CONFIG"] == str(caller / "config" / "agent.yaml")


def test_upgrade_refuses_an_installer_that_does_not_match_checksums(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.1", tamper=True)))

    assert upgrade_shim.run(["upgrade", "--yes"]) == 1
    assert execs == []


def _fake_cosign(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, verify_rc: int) -> Path:
    tools = tmp_path / "tools"
    tools.mkdir()
    log = tmp_path / "cosign.log"
    cosign = tools / "cosign"
    cosign.write_text(
        "#!/bin/sh\n"
        f'echo "$*" >> "{log}"\n'
        'if [ "$1" = version ]; then echo "GitVersion:    v2.6.3"; exit 0; fi\n'
        f"exit {verify_rc}\n"
    )
    cosign.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(upgrade_shim, "_cosign", _FIND_COSIGN)
    return log


@pytest.mark.skipif(os.name == "nt", reason="the fake cosign is a shell script")
@pytest.mark.parametrize("verify_rc", [0, 1])
def test_installed_cosign_checks_the_release_signature_first(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verify_rc: int
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    release = _release_dir(tmp_path, "1.0.1")
    (release / "checksums.txt.bundle").write_text("{}")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(release))
    log = _fake_cosign(tmp_path, monkeypatch, verify_rc=verify_rc)

    rc = upgrade_shim.run(["upgrade", "--yes"])

    calls = log.read_text().splitlines()
    assert any(call.startswith("verify-blob --bundle ") for call in calls)
    # Nothing but the installer and checksums.txt, so the installer can remove the dir.
    assert not list((tmp_path / "tmp").glob("*/checksums.txt.bundle"))
    assert any("--certificate-oidc-issuer https://token.actions.githubusercontent.com" in call for call in calls)
    if verify_rc == 0:
        assert rc == 0 and len(execs) == 1
    else:
        assert rc == 1 and execs == []


@pytest.mark.skipif(os.name == "nt", reason="the fake cosign is a shell script")
def test_a_local_build_without_a_bundle_skips_the_signature(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.1")))
    log = _fake_cosign(tmp_path, monkeypatch, verify_rc=1)

    assert upgrade_shim.run(["upgrade", "--yes"]) == 0
    assert len(execs) == 1
    assert "verify-blob" not in log.read_text()


def test_a_failed_fetch_leaves_no_temporary_directory(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.1", tamper=True)))

    assert upgrade_shim.run(["upgrade", "--yes"]) == 1
    assert list((tmp_path / "tmp").iterdir()) == []


def test_an_installer_stamped_with_another_release_is_refused(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A mirror can serve a genuinely signed older release under the requested version.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.0")))

    assert upgrade_shim.run(["upgrade", "--version", "1.2.0"]) == 1
    assert execs == []


def test_a_downloaded_installer_without_a_version_stamp_is_refused(tmp_path: Path) -> None:
    # An older signed installer has no stamp in this format; only a local test build may lack one.
    unstamped = tmp_path / "install.sh"
    unstamped.write_text("#!/bin/bash\necho installing\n", encoding="utf-8")
    with pytest.raises(upgrade_shim.ShimError, match="release unknown"):
        upgrade_shim._check_installer_version(str(unstamped), "1.2.0")
    upgrade_shim._check_installer_version(str(unstamped), "1.2.0", test_build=True)


def test_explicit_version_may_reinstall_or_go_back(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.3.0")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.2.0")))

    assert upgrade_shim.run(["upgrade", "--version", "1.2.0"]) == 0
    assert len(execs) == 1


def test_windows_starts_the_installer_detached(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    release = tmp_path / "release"
    release.mkdir()
    script = '$DcVersion = "1.0.1"\n'
    (release / "install.ps1").write_bytes(script.encode())
    (release / "checksums.txt").write_text(
        f"{hashlib.sha256(script.encode()).hexdigest()}  install.ps1\n", encoding="utf-8"
    )
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(release))
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setenv("PSModulePath", r"C:\Program Files\PowerShell\7\Modules")
    started: list[list[str]] = []
    envs: list[dict[str, str]] = []

    def popen(argv: list[str], **kwargs: object) -> types.SimpleNamespace:
        started.append(argv)
        envs.append(kwargs["env"])  # type: ignore[arg-type]
        _write_transcript(home)
        return _child(lambda: None)

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "CREATE_NEW_CONSOLE", 16, raising=False)

    assert upgrade_shim.run(["upgrade", "--yes"]) == 0
    # Windows PowerShell 5.1 cannot load its modules from PowerShell 7 folders.
    assert not [key for key in envs[0] if key.upper() == "PSMODULEPATH"]
    assert envs[0]["PATH"] == os.environ["PATH"]

    assert started[0][1:6] == ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", started[0][5]]
    assert started[0][5].endswith("install.ps1")
    assert started[0][6:] == ["-Yes", "-Local", str(release)]


def test_windows_rollback_over_ssh_gives_the_command_for_this_terminal(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-1993: the new window never appears in an SSH session; rc 0 hid the result.
    from defenseclaw import __version__

    (home / "installer").mkdir()
    (home / "installer" / "install.ps1").write_text(f'$DcVersion = "{__version__}"\n', encoding="utf-8")
    _record(home, home / "installer" / "install.ps1")
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setenv("SSH_CONNECTION", "10.0.0.1 50000 10.0.0.2 22")
    started: list[object] = []
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: started.append(args))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    assert started == []
    err = capsys.readouterr().err
    assert "no desktop (SSH session)" in err and "Nothing was changed." in err
    command = next(line.strip() for line in err.splitlines() if line.strip().startswith("powershell "))
    assert command.endswith('install.ps1" -Rollback -Yes'), command
    staged = command.split('"')[1]
    assert os.path.isfile(staged) and staged != str(home / "installer" / "install.ps1")


_INSTALLER_PID = 4242
_LOG_NAME = "install-20261110T022503.log"


def _child(poll: object, pid: int = _INSTALLER_PID) -> types.SimpleNamespace:
    return types.SimpleNamespace(poll=poll, pid=pid)


def _write_transcript(home: Path, pid: int = _INSTALLER_PID, name: str = _LOG_NAME) -> None:
    """Append the header a PowerShell transcript of process *pid* starts with."""
    logs = home / "logs"
    logs.mkdir(exist_ok=True)
    header = f"**********************\nWindows PowerShell transcript start\nProcess ID: {pid}\nPSVersion: 5.1\n"
    with open(logs / name, "ab") as stream:
        stream.write(header.encode("utf-8"))


def _windows_rollback_with_desktop(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from defenseclaw import __version__

    (home / "installer").mkdir()
    (home / "installer" / "install.ps1").write_text(f'$DcVersion = "{__version__}"\n', encoding="utf-8")
    _record(home, home / "installer" / "install.ps1")
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setattr(upgrade_shim, "_windows_terminal_without_desktop", lambda: False)
    monkeypatch.setattr(upgrade_shim.time, "sleep", lambda seconds: None)


def test_windows_rollback_whose_installer_ends_before_its_log_is_an_error_not_rc_0(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-1011: the installer window closed before the installer opened its
    # log; the shim had printed "continues in a new window" and returned 0.
    _windows_rollback_with_desktop(home, monkeypatch)
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(lambda: 1))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    captured = capsys.readouterr()
    assert "exit code 1 before it opened its log" in captured.err, captured.err
    assert "defenseclaw doctor" in captured.err
    assert "continues in a new window" not in captured.out


def test_windows_rollback_whose_installer_holds_its_error_window_is_still_an_error(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A --yes installer that ends with an error keeps its console for 120
    # seconds (Wait-BeforeClose) before the process exits: the shim must still
    # be waiting then, not have reported a running install at 60 seconds.
    _windows_rollback_with_desktop(home, monkeypatch)
    clock = [0.0]
    monkeypatch.setattr(upgrade_shim.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(upgrade_shim.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    monkeypatch.setattr(
        upgrade_shim.subprocess,
        "Popen",
        lambda *args, **kwargs: _child(lambda: 1 if clock[0] >= 120.0 else None),
    )

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    captured = capsys.readouterr()
    assert "exit code 1 before it opened its log" in captured.err, captured.err
    assert "continues in a new window" not in captured.out


def test_windows_rollback_whose_installer_opens_its_log_keeps_the_new_window_notice(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)
    polls: list[int] = []

    def poll() -> None:
        polls.append(1)
        if len(polls) == 3:
            _write_transcript(home)

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    captured = capsys.readouterr()
    assert "The installer continues in a new window" in captured.out
    assert "not confirmed" not in captured.out
    assert len(polls) == 3


def test_windows_installer_that_takes_the_handoff_lets_the_cli_exit_before_any_log(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-2117: a downgrade's controller checks the venv before it opens a
    # log, and the shim, still waiting for that log, kept the CLI running from
    # the venv: the installer refused "in use by defenseclaw.exe,
    # defenseclaw.exe, python.exe". The installer sets the handoff event
    # instead, and the shim returns while the installer still runs.
    _windows_rollback_with_desktop(home, monkeypatch)
    value = "4100:134080000000000000:Local\\DefenseClaw-installer-handoff-" + "0" * 32
    polls: list[int] = []
    monkeypatch.setattr(upgrade_shim, "_installer_handoff", lambda: (value, lambda: len(polls) >= 2))
    envs: list[dict[str, str]] = []

    def popen(argv: list[str], **kwargs: object) -> types.SimpleNamespace:
        envs.append(kwargs["env"])  # type: ignore[arg-type]
        return _child(lambda: polls.append(1))

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    captured = capsys.readouterr()
    assert "The installer continues in a new window" in captured.out, captured
    # Two polls, then the exit code read at the handoff: no log was needed.
    assert len(polls) == 3
    assert envs[0][upgrade_shim._HANDOFF_ENV] == value
    # Only the installer takes the handoff, never another process the shim starts.
    assert all(upgrade_shim._HANDOFF_ENV not in env for env in envs[1:])


def test_windows_installer_handoff_is_not_made_without_the_windows_api(monkeypatch: pytest.MonkeyPatch) -> None:
    # The shim then waits for the installer's log, as before GAP-2117.
    import ctypes

    monkeypatch.delattr(ctypes, "WinDLL", raising=False)
    assert upgrade_shim._installer_handoff() is None


def test_windows_upgrade_that_goes_on_in_its_window_says_it_is_not_finished_and_how_to_check(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-1068: the command ended after 3 s while the installer ran for minutes
    # and stopped the gateway; a doctor run then showed failures, and the
    # window closed with nothing left to say the install was still going.
    _windows_rollback_with_desktop(home, monkeypatch)

    def poll() -> None:
        _write_transcript(home)

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    out = capsys.readouterr().out
    assert "the install is not finished yet" in out, out
    assert "2 to 5 minutes" in out and "stops the gateway and starts it again" in out, out
    assert "wait for it to end before you run defenseclaw doctor" in out, out
    assert str(home / "logs") in out and "install-<time>.log" in out, out
    assert "defenseclaw --version and defenseclaw doctor" in out, out


def test_windows_installer_that_already_ended_with_0_is_not_reported_as_running(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)

    def poll() -> int:
        _write_transcript(home)
        return 0

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "ended with exit code 0" in out, out
    assert "not finished" not in out and "continues in a new window" not in out, out


def test_windows_installer_that_appends_to_a_same_second_log_has_opened_its_log(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The installer names a log to the second and opens it with -Append: a
    # name that was already there is not proof of nothing.
    _windows_rollback_with_desktop(home, monkeypatch)
    _write_transcript(home, pid=999)

    def poll() -> int:
        _write_transcript(home)
        return 1

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    # The log is the proof the installer ran; its own window shows a failure.
    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    assert "ended with exit code 1; the window shows why" in capsys.readouterr().out


def test_windows_installer_whose_log_name_is_taken_by_another_run_is_not_confirmed_by_it(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Another install's log that grows while ours ends before opening one is
    # not ours: the transcript header names the process.
    _windows_rollback_with_desktop(home, monkeypatch)
    _write_transcript(home, pid=999)

    def poll() -> int:
        _write_transcript(home, pid=999)
        _write_transcript(home, pid=42420, name="install-20261110T022504.log")
        return 1

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1
    assert "exit code 1 before it opened its log" in capsys.readouterr().err


def test_windows_installer_that_fails_after_opening_its_log_is_not_a_shim_error(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)

    def poll() -> int:
        _write_transcript(home)
        return 1

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    # The log is the proof the installer ran; its own window shows a failure.
    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    assert "ended with exit code 1; the window shows why" in capsys.readouterr().out


def test_windows_installer_still_running_without_a_log_is_an_unconfirmed_error_not_rc_0(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)
    clock = [0.0]
    monkeypatch.setattr(upgrade_shim.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(upgrade_shim.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(lambda: None))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    captured = capsys.readouterr()
    assert "still running and has not opened its log after 450 seconds, so the start is not confirmed" in captured.err
    assert "continues in a new window" not in captured.out
    assert clock[0] >= 450.0


def test_windows_installer_that_waits_out_the_uninstall_cleanup_and_fails_is_an_error_not_rc_0(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Before it has a log the installer waits up to 300 s for an earlier
    # uninstall's cleanup, then fails and keeps its console for 120 s: the
    # process ends at 420 s, which the shim still waits for.
    _windows_rollback_with_desktop(home, monkeypatch)
    clock = [0.0]
    monkeypatch.setattr(upgrade_shim.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(upgrade_shim.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    monkeypatch.setattr(
        upgrade_shim.subprocess,
        "Popen",
        lambda *args, **kwargs: _child(lambda: 1 if clock[0] >= 420.0 else None),
    )

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    captured = capsys.readouterr()
    assert "exit code 1 before it opened its log" in captured.err, captured.err
    assert "still running" not in captured.err
    assert "continues in a new window" not in captured.out


def test_windows_installer_that_fails_without_a_log_does_not_claim_that_nothing_changed(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # install.ps1 goes on without a transcript when Start-Transcript fails, so
    # it can reach a changing step and then fail with no log: no log is not
    # proof of no change, and the staged installer stays for a recovery run.
    _windows_rollback_with_desktop(home, monkeypatch)
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(lambda: 1))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    err = capsys.readouterr().err
    assert "result is not known" in err, err
    assert "no change" not in err.lower() and "nothing was changed" not in err.lower()
    assert "may have stopped before changing anything" in err
    assert "defenseclaw --version" in err and "run this command again" in err
    command = next(line.strip() for line in err.splitlines() if line.strip().startswith("powershell "))
    assert command.endswith("-Rollback -Yes"), command
    assert os.path.isfile(command.split('"')[1])


_INSTALLER_CLEANUP_LEAF = re.compile(r"^defenseclaw-(upgrade|rollback)-[a-z0-9_]+$")


def _installer_that_cleans_up_then_fails(created: list[str]) -> object:
    """A Popen stand-in whose child does what install.ps1 does in its finally block, then ends with exit 1."""

    def popen(argv: list[str], **kwargs: object) -> types.SimpleNamespace:
        script = argv[argv.index("-File") + 1]
        launch_dir = os.path.dirname(script)
        created.append(launch_dir)

        def poll() -> int:
            names = set(os.listdir(launch_dir)) if os.path.isdir(launch_dir) else set()
            if _INSTALLER_CLEANUP_LEAF.match(os.path.basename(launch_dir)) and names <= {
                "install.ps1",
                "checksums.txt",
                "checksums.txt.bundle",
            }:
                shutil.rmtree(launch_dir)
            return 1

        return _child(poll)

    return popen


def _recovery_dirs(home: Path) -> list[Path]:
    return list((home.parent.parent / "tmp").glob("defenseclaw-recovery-*"))


def _printed_target(err: str) -> str:
    command = next(line.strip() for line in err.splitlines() if line.strip().startswith("powershell "))
    return command.split('"')[1]


def test_windows_no_log_failure_names_a_verified_installer_that_outlives_the_installer_cleanup(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # install.ps1 deletes the temporary directory it runs from before it
    # exits; the command in the message must name a copy that survives that.
    _windows_rollback_with_desktop(home, monkeypatch)
    created: list[str] = []
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", _installer_that_cleans_up_then_fails(created))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    err = capsys.readouterr().err
    assert created and not os.path.exists(created[0]), "the fake child did not perform the installer cleanup"
    target = _printed_target(err)
    assert os.path.isfile(target), err
    assert not _INSTALLER_CLEANUP_LEAF.match(os.path.basename(os.path.dirname(target)))
    saved = (home / "installer" / "install.ps1").read_bytes()
    assert Path(target).read_bytes() == saved
    assert hashlib.sha256(saved).hexdigest() in err


@pytest.mark.parametrize("damage", ["missing", "changed"])
def test_windows_no_log_failure_prints_the_release_command_when_the_recovery_copy_does_not_verify(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], damage: str
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)
    created: list[str] = []
    cleanup = _installer_that_cleans_up_then_fails(created)

    def popen(argv: list[str], **kwargs: object) -> types.SimpleNamespace:
        child = cleanup(argv, **kwargs)
        recovery = _recovery_dirs(home)[0]
        if damage == "missing":
            shutil.rmtree(recovery)
        else:
            (recovery / "install.ps1").write_bytes(b"changed")
        return child

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    err = capsys.readouterr().err
    assert "powershell -NoProfile" not in err, err
    # The command the user ran goes back through the shim; no release URL.
    assert "run this command again (the kept copy is not available)" in err, err
    assert err.rstrip().splitlines()[-2].strip() == "defenseclaw rollback --yes", err
    assert "releases/" not in err and "irm " not in err, err
    assert _recovery_dirs(home) == []


def test_windows_downgrade_names_the_kept_copy_and_the_command_the_user_ran_for_a_failure_in_the_window(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A downgrade stages the current saved installer, because an older one
    # cannot read the recovery receipts of this install. The shim ends before
    # the installer can fail (GAP-1084), so it names the way back up front: the
    # verified copy the watcher keeps after a failure, and the command the user
    # ran, never the older release installer.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.9")
    _windows_rollback_with_desktop(home, monkeypatch)
    launched: list[list[str]] = []

    def popen(argv: list[str], **kwargs: object) -> types.SimpleNamespace:
        if "-File" not in argv:  # a hardware probe of the upgrade, not the installer
            raise FileNotFoundError(argv[0])
        launched.append(argv)
        return _child(lambda: None)

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)

    assert upgrade_shim.run(["upgrade", "--version", "v1.0.5", "--yes"]) == 0

    out = capsys.readouterr().out
    assert "-Version 1.0.5" in " ".join(launched[0]), launched
    kept = _recovery_dirs(home)
    assert len(kept) == 1
    saved = (kept[0] / "install.ps1").read_bytes()
    assert hashlib.sha256(saved).hexdigest() in out and str(kept[0] / "install.ps1") in out, out
    assert "run this command again:" in out and "defenseclaw upgrade --version 1.0.5 --yes" in out, out
    assert "/releases/" not in out and "irm https" not in out and "scriptblock" not in out, out


def test_windows_recovery_copy_is_removed_when_the_installer_ended_with_exit_code_0(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(lambda: 0))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    assert _recovery_dirs(home) == []


def test_windows_recovery_copy_is_kept_when_the_installer_opened_its_log_and_then_failed(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An open log is a start, not a result: the installer may fail later and
    # delete the folder it runs from, so the verified copy is the way back.
    _windows_rollback_with_desktop(home, monkeypatch)

    def poll() -> int:
        _write_transcript(home)
        return 1

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    kept = _recovery_dirs(home)
    assert len(kept) == 1
    assert (kept[0] / "install.ps1").read_bytes() == (home / "installer" / "install.ps1").read_bytes()


def test_windows_recovery_copy_is_kept_when_the_installer_still_runs_without_a_log(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)
    clock = [0.0]
    monkeypatch.setattr(upgrade_shim.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(upgrade_shim.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(lambda: None))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1
    assert len(_recovery_dirs(home)) == 1


def test_windows_recovery_copy_is_removed_when_the_installer_opened_its_log_and_ended_with_exit_code_0(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)

    def poll() -> int:
        _write_transcript(home)
        return 0

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    assert _recovery_dirs(home) == []


def test_windows_rollback_that_returns_while_the_installer_runs_hands_its_recovery_copy_to_a_watcher(
    home: Path, monkeypatch: pytest.MonkeyPatch, recovery_watchers: list[tuple[int, str]]
) -> None:
    # The shim exits while the installer still runs, so it cannot see the exit
    # code: the copy stays for the watcher, which removes it after exit code 0.
    _windows_rollback_with_desktop(home, monkeypatch)

    def poll() -> None:
        _write_transcript(home)

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(poll))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    kept = _recovery_dirs(home)
    assert len(kept) == 1
    assert recovery_watchers == [(_INSTALLER_PID, str(kept[0]))]


def test_recovery_watcher_takes_the_pid_and_folder_from_the_environment_and_never_stands_in_the_folder(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launches: list[tuple[list[str], dict[str, object]]] = []

    def popen(argv: list[str], **kwargs: object) -> object:
        launches.append((argv, kwargs))
        return object()

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)
    monkeypatch.setenv("SystemRoot", str(home.parent))
    staged = home.parent / "install.ps1"
    staged.write_text("x", encoding="utf-8")
    recovery = upgrade_shim._stage_recovery_copy(str(staged))
    assert recovery is not None

    assert _REAL_WATCH_RECOVERY_COPY("powershell.exe", 4242, None, {}) is None
    _REAL_WATCH_RECOVERY_COPY("powershell.exe", 4242, recovery, {"KEEP": "1"})

    assert len(launches) == 1
    argv, kwargs = launches[0]
    folder = os.path.dirname(recovery[0])
    assert argv[0] == "powershell.exe" and argv[-2] == "-Command"
    assert folder not in " ".join(argv)
    env = kwargs["env"]
    assert env["DC_WATCH_PID"] == "4242" and env["DC_WATCH_DIR"] == folder and env["KEEP"] == "1"
    assert kwargs["cwd"] == str(home.parent)
    assert not str(kwargs["cwd"]).startswith(folder)
    upgrade_shim._drop_recovery_copy(recovery)


@pytest.mark.skipif(sys.platform != "win32", reason="runs the Windows PowerShell watcher")
def test_recovery_watcher_removes_the_folder_after_exit_code_0_and_keeps_it_after_a_failure(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    powershell = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    staged = home.parent / "install.ps1"
    staged.write_text("x", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}

    # Let the test release the installer only when the real watcher holds
    # its handle. A fixed sleep races PowerShell startup on a busy runner.
    attached = home.parent / "watcher-attached"
    env["DC_TEST_WATCH_ATTACHED"] = str(attached)
    wait = "$p.WaitForExit();"
    assert upgrade_shim._RECOVERY_WATCHER.count(wait) == 1
    monkeypatch.setattr(
        upgrade_shim, "_RECOVERY_WATCHER",
        upgrade_shim._RECOVERY_WATCHER.replace(wait, "[System.IO.File]::WriteAllText($env:DC_TEST_WATCH_ATTACHED, ''); " + wait),
    )

    def watch(code: int, *, ended_first: bool) -> tuple[int, Path]:
        recovery = upgrade_shim._stage_recovery_copy(str(staged))
        assert recovery is not None
        attached.unlink(missing_ok=True)
        wait_for_watcher = (
            "$timer = [System.Diagnostics.Stopwatch]::StartNew(); "
            "while (-not [System.IO.File]::Exists($env:DC_TEST_WATCH_ATTACHED)) { "
            "if ($timer.Elapsed.TotalSeconds -gt 60) { exit 99 }; "
            "[System.Threading.Thread]::Sleep(50) }; "
        )
        script = ("" if ended_first else wait_for_watcher) + f"exit {code}"
        with subprocess.Popen([powershell, "-NoProfile", "-NonInteractive", "-Command", script], env=env) as installer:  # noqa: S603
            if ended_first:
                assert installer.wait(timeout=60) == code
            watcher = _REAL_WATCH_RECOVERY_COPY(powershell, installer.pid, recovery, env)
            assert watcher is not None
            try:
                status = watcher.wait(timeout=90)
                assert installer.wait(timeout=10) == code
                return status, Path(recovery[0]).parent
            finally:
                if watcher.poll() is None:
                    watcher.kill()
                    watcher.wait(timeout=10)
                if installer.poll() is None:
                    installer.kill()

    status, folder = watch(0, ended_first=False)
    assert status == 0
    assert not folder.exists()
    status, folder = watch(7, ended_first=False)
    assert status == 4
    assert folder.is_dir()
    shutil.rmtree(folder)
    _, folder = watch(7, ended_first=True)
    assert folder.is_dir()
    shutil.rmtree(folder)


def test_windows_installer_that_appends_beyond_the_first_chunk_of_a_same_second_log_has_opened_its_log(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Another run appends more than a read chunk to the same-second log before
    # this installer's header: the scan goes on through the later bytes.
    logs = home / "logs"
    _write_transcript(home, pid=999)
    known = upgrade_shim._install_logs(str(logs))
    with open(logs / _LOG_NAME, "ab") as stream:
        stream.write(b"x" * (upgrade_shim._INSTALLER_LOG_CHUNK * 2 + 17))
    _write_transcript(home)

    assert upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID)
    assert not upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID + 1)


def test_windows_installer_header_cut_by_a_chunk_edge_and_utf16_is_found(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(upgrade_shim, "_INSTALLER_LOG_CHUNK", 1024)
    logs = home / "logs"
    logs.mkdir()
    known = upgrade_shim._install_logs(str(logs))
    header = f"Windows PowerShell transcript start\r\nProcess ID: {_INSTALLER_PID}\r\n".encode("utf-16-le")
    for lead in range(1000, 1030):
        (logs / _LOG_NAME).write_bytes("\ufeff".encode("utf-16-le") + b"y" * lead + header)
        assert upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID), lead
        assert not upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID + 1), lead


def test_windows_installer_log_scan_reads_only_new_bytes_on_later_polls(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logs = home / "logs"
    _write_transcript(home, pid=999)
    known = upgrade_shim._install_logs(str(logs))
    scanned: dict[str, int] = {}
    assert not upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID, scanned)
    with open(logs / _LOG_NAME, "ab") as stream:
        stream.write(b"z" * 5000)
    assert not upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID, scanned)
    assert scanned[_LOG_NAME] == known[_LOG_NAME] + 5000
    _write_transcript(home)
    assert upgrade_shim._log_opened_by(str(logs), known, _INSTALLER_PID, scanned)


def test_windows_installer_that_ends_with_rc_0_and_no_log_says_so(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _windows_rollback_with_desktop(home, monkeypatch)
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: _child(lambda: 0))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    out = capsys.readouterr().out
    assert "ended with exit code 0 without opening an install log" in out
    assert "continues in a new window" not in out


def test_rollback_uses_the_saved_installer(home: Path, execs: list[list[str]]) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert execs[0][2:] == ["--rollback", "--yes"]
    assert execs[0][1] != str(saved)


def test_rollback_names_the_custom_packs_the_restored_release_refuses(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)
    outside = tmp_path / "packs" / "team"
    outside.mkdir(parents=True)
    (outside / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    (outside / "tiers.yaml").write_text("version: 1\n", encoding="utf-8")
    # A pack in the data folder is the copy the rollback moves back, which has no steering.yaml.
    (home / "policies" / "guardrail" / "mine").mkdir(parents=True)
    (home / "policies" / "guardrail" / "mine" / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    restored = home / "previous" / "data"
    (restored / "policies" / "guardrail" / "mine").mkdir(parents=True)
    (home / "previous" / "VERSION").write_text("1.0.14\n", encoding="utf-8")
    packs = {
        "team": {"path": str(outside), "digest": "sha256:" + "a" * 64},
        "mine": {"path": "policies/guardrail/mine", "digest": "sha256:" + "b" * 64},
    }
    (restored / "config.yaml").write_text(yaml.safe_dump({"guardrail": {"custom_packs": packs}}), encoding="utf-8")
    monkeypatch.setattr(upgrade_shim.os, "execv", lambda path, argv: print("the installer runs"))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    out = capsys.readouterr().out
    warning = (
        "  ! Custom rule pack 'team': DefenseClaw 1.0.14 refuses a custom rule pack holding steering.yaml "
        "and enforces the built-in 'default' pack in its place."
    )
    assert warning in out
    assert out.index(warning) < out.index("the installer runs")
    assert "'mine'" not in out


INSIDE = "home/.defenseclaw/conf/dc.yaml"


@pytest.mark.parametrize(
    ("config_at", "active_at", "saved_at", "marker", "saved_packs", "live_packs", "warns"),
    [
        # install.sh and install.ps1 keep a config outside the data folder under different names.
        ("work/dc.yaml", None, "external-config.yaml", "EXTERNAL_CONFIG", True, False, True),
        ("work/dc.yaml", None, "config/dc.yaml", "CONFIG_PATH", True, False, True),
        ("work/dc.yaml", None, "external-config.yaml", "EXTERNAL_CONFIG", False, True, False),
        # None was saved, so the rollback leaves the live one in place.
        ("work/dc.yaml", None, None, None, False, True, True),
        (INSIDE, None, "data/conf/dc.yaml", None, True, False, True),
        (INSIDE, None, "data/conf/dc.yaml", None, False, True, False),
        # DEFENSECLAW_CONFIG spells the config another way: through a linked folder, as a linked file,
        # in another case on Windows, or in another case that this disk may tell apart.
        (INSIDE, f"link/{INSIDE}", "data/conf/dc.yaml", None, True, False, True),
        (INSIDE, "link.yaml", "data/conf/dc.yaml", None, True, False, True),
        (INSIDE, "home/.DefenseClaw/conf/dc.yaml", "data/conf/dc.yaml", None, True, False, True),
        (INSIDE, "home/.DEFENSECLAW/conf/dc.yaml", "data/conf/dc.yaml", None, True, False, None),
        ("work/dc.yaml", "link.yaml", "config/dc.yaml", "CONFIG_PATH", True, False, True),
        # The same with the live config gone.
        ("work/dc.yaml", "link/work/dc.yaml", "external-config.yaml", "EXTERNAL_CONFIG", True, None, True),
        # The saved config goes back to a file that is not the active one.
        ("work/dc.yaml", "other/dc.yaml", "external-config.yaml", "EXTERNAL_CONFIG", True, False, False),
        # The config's folder in the data folder is now a link leading out of it.
        ("far/dc.yaml", INSIDE, "data/conf/dc.yaml", None, True, False, True),
        # The saved config is a relative link out of the data folder, which leads nowhere from its copy.
        ("far/dc.yaml", INSIDE, "data/conf/dc.yaml", None, None, True, True),
        # The live config is newer than the saved data folder, so the rollback removes it.
        (INSIDE, None, None, None, False, True, False),
    ],
)
def test_rollback_reads_the_packs_of_the_config_it_puts_back(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    config_at: str,
    active_at: str | None,
    saved_at: str | None,
    marker: str | None,
    saved_packs: bool | None,
    live_packs: bool | None,
    warns: bool | None,
) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)
    previous = home / "previous"
    (previous / "data").mkdir(parents=True)
    (previous / "VERSION").write_text("1.0.14\n", encoding="utf-8")
    config = tmp_path / config_at
    active = tmp_path / (active_at or config_at)
    if active_at == "link.yaml":
        active.symlink_to(config)
    elif active_at and active_at.startswith("link/"):
        (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
    elif config_at.startswith("far/"):
        active.parent.symlink_to(config.parent, target_is_directory=True)
    if warns is None:
        warns = (tmp_path / "HOME").exists()
    if active_at == "home/.DefenseClaw/conf/dc.yaml":
        # Only the Windows path rules say the two are one folder, not this disk.
        windows = types.SimpleNamespace(**vars(os.path))
        windows.normcase, windows.samefile = ntpath.normcase, lambda one, other: one == other
        monkeypatch.setattr(upgrade_shim.os, "path", windows)
    inside = active.parent.name == "conf"
    # A relative path is against the folder the config goes back to, not the one it is saved in.
    pack = (previous / "data" / "conf" if inside else active.parent) / "team"
    pack.mkdir(parents=True)
    (pack / "steering.yaml").write_text("version: 1\n", encoding="utf-8")

    def write(path: Path, packs: bool) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"team": {"path": "team", "digest": "sha256:" + "a" * 64}} if packs else {}
        path.write_text(yaml.safe_dump({"config_version": 9, "guardrail": {"custom_packs": entry}}), encoding="utf-8")

    config.parent.mkdir(parents=True, exist_ok=True)
    if live_packs is not None:
        write(active, live_packs)
    if saved_at and saved_packs is None:
        (previous / saved_at).symlink_to(os.path.relpath(config, active.parent))
    elif saved_at:
        write(previous / saved_at, saved_packs)
    if marker:
        (previous / marker).write_text(f"{config}\n", encoding="utf-8-sig" if marker == "CONFIG_PATH" else "utf-8")
    # A config.yaml the restored install does not read selects nothing.
    if config_at.startswith("work/"):
        write(previous / "data" / "config.yaml", not warns)
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(active))

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert len(execs) == 1
    assert ("  ! Custom rule pack 'team': DefenseClaw 1.0.14 refuses" in capsys.readouterr().out) is warns


def test_rollback_runs_when_the_previous_version_is_unreadable(
    home: Path, execs: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)
    (home / "previous").mkdir()
    (home / "previous" / "VERSION").write_bytes(b"\xff\xfe1.0.14\n")

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert len(execs) == 1
    assert "Custom rule pack" not in capsys.readouterr().out


def test_downgrade_names_the_custom_packs_the_older_release_refuses(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.15")
    pack = tmp_path / "packs" / "team"
    pack.mkdir(parents=True)
    (pack / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    (pack / "tiers.yaml").write_text("version: 1\n", encoding="utf-8")
    packs = {"team": {"path": str(pack), "digest": "sha256:" + "a" * 64}}
    (home / "config.yaml").write_text(yaml.safe_dump({"guardrail": {"custom_packs": packs}}), encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.10")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert (
        "  ! Custom rule pack 'team': DefenseClaw 1.0.10 refuses a custom rule pack holding tiers.yaml and "
        "steering.yaml, so the downgrade will stop before it changes a program." in capsys.readouterr().out
    )


def test_rollback_names_the_rule_pack_dir_pack_the_restored_release_refuses(
    home: Path, execs: list[list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)
    pack = tmp_path / "packs" / "team"
    pack.mkdir(parents=True)
    (pack / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    (home / "previous" / "data").mkdir(parents=True)
    (home / "previous" / "VERSION").write_text("1.0.14\n", encoding="utf-8")
    document = {"config_version": 8, "guardrail": {"rule_pack_dir": str(pack)}}
    (home / "previous" / "data" / "config.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert (
        "  ! Custom rule pack in guardrail.rule_pack_dir: DefenseClaw 1.0.14 refuses a custom rule pack "
        "holding steering.yaml and the config that selects it." in capsys.readouterr().out
    )


def test_downgrade_names_custom_packs_as_the_gateway_reads_their_names(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.15")
    pack = home / "team"
    pack.mkdir()
    (pack / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    entry = "{path: team, digest: 'sha256:" + "a" * 64 + "'}"
    (home / "config.yaml").write_text(
        f"config_version: 9\nguardrail:\n  custom_packs:\n    team: {entry}\n    on: {entry}\n    7: {entry}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.14")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.14", "--yes"]) == 0

    warned = [line.split("'")[1] for line in capsys.readouterr().out.splitlines() if "! Custom rule pack" in line]
    assert warned == ["7", "on", "team"]


@pytest.mark.parametrize(
    "config",
    [
        b"guardrail: [\n",
        b"\xff\xfe\x00",
        b"",
        b"guardrail:\n  custom_packs: [team]\n",
        b'guardrail:\n  custom_packs: {team: {path: "/\\0"}}\n',
    ],
)
def test_rollback_runs_when_the_config_it_puts_back_is_unreadable(
    home: Path, execs: list[list[str]], capsys: pytest.CaptureFixture[str], config: bytes
) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)
    (home / "previous" / "data").mkdir(parents=True)
    (home / "previous" / "VERSION").write_text("1.0.14\n", encoding="utf-8")
    (home / "previous" / "data" / "config.yaml").write_bytes(config)

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert len(execs) == 1
    assert "Custom rule pack" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("scope", "rule_pack_at"),
    [
        (("guardrail",), ()),
        (("guardrail", "connectors", "codex"), ()),
        (("guardrail", "profiles", "eng"), ()),
        (("guardrail", "profiles", "eng", "connectors", "codex"), ()),
        (("guardrail", "connectors", "codex"), ("guardrail", "connectors", "codex")),
        (("guardrail", "connectors", "codex"), ("guardrail",)),
    ],
)
def test_downgrade_names_the_rule_pack_dir_packs_the_older_release_refuses(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    scope: tuple[str, ...],
    rule_pack_at: tuple[str, ...],
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.15")
    pack = tmp_path / "packs" / "team"
    pack.mkdir(parents=True)
    (pack / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    clean = tmp_path / "packs" / "clean"
    clean.mkdir()
    document: dict = {"config_version": 8, "guardrail": {"connectors": {"claudecode": {"rule_pack_dir": str(clean)}}}}

    def block(path: tuple[str, ...]) -> dict:
        node = document
        for key in path:
            node = node.setdefault(key, {})
        return node

    block(scope)["rule_pack_dir"] = str(pack)
    if rule_pack_at:
        block(rule_pack_at)["rule_pack"] = "strict"
    (home / "config.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.14")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.14", "--yes"]) == 0

    warnings = [line for line in capsys.readouterr().out.splitlines() if line.startswith("  ! Custom rule pack")]
    assert warnings == (
        []
        if rule_pack_at == scope
        else [
            f"  ! Custom rule pack in {'.'.join(scope)}.rule_pack_dir: DefenseClaw 1.0.14 refuses a custom rule pack "
            "holding steering.yaml, so the downgrade will stop before it changes a program."
        ]
    )


@pytest.mark.parametrize(
    ("written", "in_user_home", "warns"),
    [("packs/team", False, True), ("~/team", True, False), ("~/team", False, True)],
)
def test_downgrade_reads_a_rule_pack_dir_where_the_gateway_loads_it(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    written: str,
    in_user_home: bool,
    warns: bool,
) -> None:
    # The migration pins the folder as written, and the gateway loads the pin against the
    # config file's folder without expanding ~ (customPackPathIn).
    monkeypatch.setattr("defenseclaw.__version__", "1.0.15")
    user = home.parent
    monkeypatch.setenv("HOME", str(user))
    pack = user / "team" if in_user_home else home / written
    pack.mkdir(parents=True)
    (pack / "steering.yaml").write_text("version: 1\n", encoding="utf-8")
    document = {"config_version": 8, "guardrail": {"rule_pack_dir": written}}
    (home / "config.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.14")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.14", "--yes"]) == 0

    warning = (
        "  ! Custom rule pack in guardrail.rule_pack_dir: DefenseClaw 1.0.14 refuses a custom rule pack "
        "holding steering.yaml, so the downgrade will stop before it changes a program."
    )
    assert (warning in capsys.readouterr().out) is warns


def test_windows_rollback_to_the_setup_package_refuses_in_this_terminal(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (home / "installer").mkdir()
    (home / "installer" / "install.ps1").write_text("", encoding="utf-8")
    (home / "previous" / "legacy-setup").mkdir(parents=True)
    (home / "previous" / "VERSION").write_text("0.8.10\n", encoding="utf-8")
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    started: list[object] = []
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: started.append(args))

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    assert started == []
    err = capsys.readouterr().err
    assert "DefenseClaw Setup 0.8.10, which cannot be restored automatically" in err
    assert "defenseclaw uninstall" in err
    assert "releases/tag/0.8.10" in err


def test_rollback_from_a_source_install_uses_the_installer_it_replaced(home: Path, execs: list[list[str]]) -> None:
    # GAP-2459: a 'make all' install has no installer/; the release it rolled
    # back from keeps one in previous/, and that rolls forward again.
    saved = home / "previous" / "installer" / "install.sh"
    saved.parent.mkdir(parents=True)
    saved.write_text("#!/bin/bash\n", encoding="utf-8")

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert execs[0][2:] == ["--rollback", "--yes"]
    assert execs[0][1] != str(saved)


def test_rollback_without_a_saved_installer_explains(
    home: Path, execs: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    assert upgrade_shim.run(["rollback"]) == 1
    assert execs == []
    assert "previous" in capsys.readouterr().err


def test_entry_dispatches_upgrade_before_importing_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(sys, "argv", ["defenseclaw", "upgrade", "--help"])
    monkeypatch.setattr(upgrade_shim, "run", lambda argv: seen.append(argv) or 0)
    monkeypatch.delitem(sys.modules, "defenseclaw.main", raising=False)

    with pytest.raises(SystemExit) as exc:
        entry.main()

    assert exc.value.code == 0
    assert seen == [["upgrade", "--help"]]
    assert "defenseclaw.main" not in sys.modules


def test_entry_version_matches_click_without_importing_the_cli(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    from click.testing import CliRunner
    from defenseclaw.main import cli

    expected = CliRunner().invoke(cli, ["--version"], prog_name="defenseclaw").output
    notices: list[list[str]] = []
    monkeypatch.setattr(sys, "argv", ["defenseclaw", "--version"])
    monkeypatch.setattr(entry, "_notice", lambda argv: notices.append(argv))
    monkeypatch.delitem(sys.modules, "defenseclaw.main", raising=False)

    with pytest.raises(SystemExit) as exc:
        entry.main()

    assert exc.value.code == 0
    assert "defenseclaw.main" not in sys.modules
    assert notices == [["--version"]]
    assert capsys.readouterr().out == expected


def test_entry_pin_names_match_config() -> None:
    from defenseclaw import config

    assert entry._DEPLOYMENT_PIN_ENVS == config._DEPLOYMENT_PIN_ENVS


def test_entry_skips_the_config_import_without_a_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in entry._DEPLOYMENT_PIN_ENVS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delitem(sys.modules, "defenseclaw.config", raising=False)

    entry.ignore_stray_deployment_pins()

    assert "defenseclaw.config" not in sys.modules


def test_entry_notice_survives_an_uninstall_that_removed_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """uninstall --all --binaries finished, then the notice import raised ModuleNotFoundError."""
    monkeypatch.setitem(sys.modules, "defenseclaw.update_notice", None)

    entry._notice(["uninstall", "--all", "--binaries"])
    entry._notice(["status"])


def test_notice_is_silent_without_a_terminal(home: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setattr(update_notice, "available_message", lambda: "update!")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)

    update_notice.maybe_print(["status"])

    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("argv", [[], ["upgrade"], ["status", "--json"], ["audit", "-o", "json"]])
def test_notice_skips_quiet_invocations(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_notice.sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(update_notice.sys.stderr, "isatty", lambda: True, raising=False)

    assert update_notice._interactive(["status"])
    assert not update_notice._interactive(argv)


def test_notice_never_creates_the_data_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "not-initialized"
    monkeypatch.setenv("DEFENSECLAW_HOME", str(missing))
    monkeypatch.setattr(update_notice, "_lookup_latest", lambda: "9.9.9")

    assert update_notice._latest_cached() == "9.9.9"
    assert not missing.exists()


def test_notice_reads_update_check_from_defenseclaw_config(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    external = tmp_path / "elsewhere.yaml"
    external.write_text("config_version: 9\nupdate:\n  check: false\n")
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(external))

    assert update_notice._disabled()


def test_notice_uses_the_daily_cache(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    (home / ".update-check.json").write_text(json.dumps({"checked_at": time.time(), "latest": "1.1.0"}))
    monkeypatch.setattr(upgrade_shim, "_latest_from_redirect", lambda *_args: pytest.fail("network used"))

    assert update_notice.available_message() == (
        "DefenseClaw 1.1.0 is available (you have 1.0.0) — run 'defenseclaw upgrade'"
    )


def test_notice_refreshes_a_stale_cache(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.1.0")
    (home / ".update-check.json").write_text(json.dumps({"checked_at": 0, "latest": "1.2.0"}))
    monkeypatch.setattr(upgrade_shim, "_latest_from_redirect", lambda repo, method, timeout: "1.1.0")

    assert update_notice.available_message() is None
    assert json.loads((home / ".update-check.json").read_text())["latest"] == "1.1.0"


@pytest.mark.parametrize("setting", ["env", "ci", "config"])
def test_notice_can_be_disabled(home: Path, monkeypatch: pytest.MonkeyPatch, setting: str) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    (home / ".update-check.json").write_text(json.dumps({"checked_at": time.time(), "latest": "9.0.0"}))
    if setting == "env":
        monkeypatch.setenv(update_notice.NO_CHECK_ENV, "1")
    elif setting == "ci":
        monkeypatch.setenv("CI", "true")
    else:
        (home / "config.yaml").write_text("config_version: 9\nupdate:\n  check: false\n")

    assert update_notice.available_message() is None


def test_notice_respects_the_windows_self_update_policy(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    (home / ".update-check.json").write_text(json.dumps({"checked_at": time.time(), "latest": "9.0.0"}))
    opened: list[str] = []

    class FakeKey:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    def open_key(_root, path, _reserved, _access):
        opened.append(path)
        if path == upgrade_shim.WINDOWS_MANAGED_MARKER_KEY:
            raise OSError("no managed deployment on this host")
        return FakeKey()

    fake_winreg = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(),
        KEY_READ=1,
        KEY_WOW64_64KEY=256,
        OpenKey=open_key,
        QueryValueEx=lambda _key, name: (1, 4) if name == "DisableSelfUpdate" else (0, 4),
    )
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    monkeypatch.setattr(update_notice, "os", os_view("nt"))
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")

    assert update_notice.available_message() is None
    # The managed-deployment marker is checked first; without it the
    # DisableSelfUpdate policy still silences the notice.
    assert opened == [upgrade_shim.WINDOWS_MANAGED_MARKER_KEY, r"SOFTWARE\Policies\Cisco\DefenseClaw"]


def test_notice_gives_up_on_a_slow_network(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    monkeypatch.setattr(update_notice, "_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(upgrade_shim, "_latest_from_redirect", lambda *_args: time.sleep(5) or "9.9.9")

    started = time.monotonic()
    assert update_notice.available_message() is None
    assert time.monotonic() - started < 2


def test_notice_swallows_ctrl_c(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_notice, "_interactive", lambda argv: True)

    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(update_notice, "available_message", interrupted)

    update_notice.maybe_print(["status"])


def test_shim_output_survives_a_console_that_cannot_encode_it(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr("defenseclaw.__version__", "1.2.0")
    monkeypatch.setattr(upgrade_shim, "_latest_version", lambda repo: "1.2.0")

    assert upgrade_shim.run(["upgrade"]) == 0


def test_an_installer_that_cannot_start_is_an_error_not_a_traceback(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.1")))
    monkeypatch.setattr(upgrade_shim.os, "name", "posix")
    monkeypatch.setattr(upgrade_shim.os, "chdir", lambda path: None)

    def execv(path: str, argv: list[str]) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(upgrade_shim.os, "execv", execv)

    assert upgrade_shim.run(["upgrade", "--yes"]) == 1
    assert "could not run" in capsys.readouterr().err
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.parametrize("version,wrong,valid", [(8, "sandbox", "openshell"), (9, "sandbox", "openshell"), (10, "openshell", "sandbox")])
@pytest.mark.parametrize("enterprise", [False, True])
@pytest.mark.parametrize("tier", ["permissive", "default", "balanced", "strict", "enterprise"])
@pytest.mark.parametrize("connector", ["claude-code", "codex"])
def test_upgrade_source_refuses_wrong_sandbox_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: int, wrong: str,
    valid: str, enterprise: bool, tier: str, connector: str, capsys: pytest.CaptureFixture[str],
) -> None:
    config = tmp_path / "config.yaml"
    prefix = "enterprise:\n  " if enterprise else ""
    indent = "  " if enterprise else ""
    source = "https://example.invalid/release"
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))

    for block in (wrong, valid):
        config.write_text(
            f"config_version: {version}\n"
            f"guardrail:\n  mode: {tier}\n  connectors:\n    {connector}: {{}}\n"
            f"{prefix}{indent}{block}: {{}}\nupdate:\n  source: {source}\n"
        )
        if block == wrong:
            refusal = sandbox_keys.sandbox_version_shape_error(yaml.safe_load(config.read_text()))
            assert refusal is not None
            expected_message = refusal[1]
            with pytest.raises(ValueError, match="config migrate|openshell|sandbox"):
                config_module.parse_config_yaml(config.read_text())
            with pytest.raises(ValueError) as file_error:
                config_module.load(data_dir=tmp_path)
            assert expected_message in str(file_error.value)
            with pytest.raises(ValueError, match="config migrate|openshell|sandbox"):
                config_module.load(data_dir=tmp_path, parsed_source=yaml.safe_load(config.read_text()))
            with pytest.raises(upgrade_shim.ShimError) as source_error:
                upgrade_shim.release_source()
            assert str(source_error.value) == expected_message
            monkeypatch.setattr(upgrade_shim, "_download", lambda *_a, **_k: pytest.fail("download from refused config"))
            assert upgrade_shim.run(["upgrade", "--yes", "--version", "1.0.12"]) == 1
            err = capsys.readouterr().err
            assert expected_message in err
            assert "Nothing was changed." in err
            assert source not in err
        else:
            assert config_module.parse_config_yaml(config.read_text())["update"]["source"] == source
            assert upgrade_shim.release_source() == source


@pytest.mark.parametrize("version,wrong,valid", [(8, "sandbox", "openshell"), (9, "sandbox", "openshell"), (10, "openshell", "sandbox")])
def test_downgrade_refuses_wrong_shape_and_manual_repair_restores_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: int, wrong: str, valid: str,
) -> None:
    config = tmp_path / "config.yaml"
    source = "https://example.invalid/release"
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    config.write_text(f"config_version: {version}\n{wrong}: {{}}\nupdate:\n  source: {source}\n")
    refusal = sandbox_keys.sandbox_version_shape_error(yaml.safe_load(config.read_text()))
    assert refusal is not None
    with pytest.raises(upgrade_shim.ShimError) as downgrade_error:
        upgrade_shim._set_aside_newer_keys("1.0.11")
    assert str(downgrade_error.value) == refusal[1]
    if version == 10:
        with pytest.raises(upgrade_shim.ShimError) as migrate_error:
            upgrade_shim._migrate_config_down("1.0.11")
        assert str(migrate_error.value) == refusal[1]
    # Apply the corrective move named by the refusal, then use the source.
    config.write_text(f"config_version: {version}\n{valid}: {{}}\nupdate:\n  source: {source}\n")
    assert upgrade_shim.release_source() == source


def test_a_release_mirror_changes_only_where_bytes_come_from(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """update.source (and DEFENSECLAW_REPO) move the downloads; the release
    signature is always checked against the compiled official identity, and a
    mirror is refused without cosign instead of trusting its checksums.txt."""
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    release = _release_dir(tmp_path, "1.0.1")
    (release / "checksums.txt.bundle").write_text("{}")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(release))
    monkeypatch.setenv(upgrade_shim.REPO_ENV, "acme+corp/defense.claw")
    config = tmp_path / "config.yaml"
    config.write_text("update:\n  source: https://mirror.example/defenseclaw\n")
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    assert upgrade_shim.release_source() == "https://mirror.example/defenseclaw"
    seen: list[list[str]] = []
    monkeypatch.setattr(upgrade_shim, "_cosign", lambda: "/usr/bin/cosign")

    def run(argv, **_kwargs):
        seen.append(list(argv))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(upgrade_shim.subprocess, "run", run)

    assert upgrade_shim.run(["upgrade", "--yes"]) == 0
    pattern = seen[0][seen[0].index("--certificate-identity-regexp") + 1]
    assert pattern == upgrade_shim.RELEASE_SIGNER
    assert pattern.startswith("^https://github\\.com/cisco-ai-defense/defenseclaw/")

    monkeypatch.setattr(upgrade_shim, "_cosign", lambda: None)
    with pytest.raises(upgrade_shim.ShimError, match="install cosign"):
        upgrade_shim._verify_release_signature(upgrade_shim.release_source(), "1.0.1", None, str(tmp_path), "")


def test_the_update_notice_lookup_swallows_network_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    def broken(*_args, **_kwargs):
        raise RuntimeError("no network stack")

    uncaught: list[object] = []
    monkeypatch.setattr(upgrade_shim, "_latest_from_redirect", broken)
    # An exception escaping the thread would print a traceback through this hook.
    monkeypatch.setattr(threading, "excepthook", uncaught.append)

    assert update_notice._lookup_latest() == ""
    assert uncaught == []


def test_a_download_without_cosign_says_the_signature_was_not_checked(
    home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    upgrade_shim._verify_release_signature("cisco-ai-defense/defenseclaw", "1.0.1", None, str(tmp_path), "")

    assert "checked against checksums.txt only" in capsys.readouterr().out


# ---- managed hosts: per-user upgrades, installs and notices stay out of the way


class _FakeKey:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = values

    def __enter__(self) -> _FakeKey:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def _fake_winreg(values: dict[str, str] | None) -> types.ModuleType:
    module = types.ModuleType("winreg")
    module.HKEY_LOCAL_MACHINE = object()
    module.KEY_READ = 1
    module.KEY_WOW64_64KEY = 2

    def open_key(_hive, path, _reserved, _access):
        assert path == r"SOFTWARE\Cisco\DefenseClaw\Enterprise"
        if values is None:
            raise FileNotFoundError(path)
        return _FakeKey(values)

    def query_value(key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name], 1

    module.OpenKey = open_key
    module.QueryValueEx = query_value
    return module


@pytest.mark.parametrize(
    ("values", "expected"),
    [(None, None), ({"Profile": "standalone"}, "standalone"), ({}, "managed")],
)
def test_marker_detection(monkeypatch: pytest.MonkeyPatch, values, expected) -> None:
    # One managed-host check serves the click commands and the console
    # entry point, which runs the upgrade shim directly.
    monkeypatch.setattr(upgrade_shim, "os", types.SimpleNamespace(name="nt", path=os.path))
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg(values))
    assert cmd_upgrade._managed_enterprise_profile() == expected
    assert upgrade_shim.managed_deployment() == expected


@pytest.mark.parametrize("command", [cmd_upgrade.upgrade, cmd_upgrade.rollback])
def test_commands_refuse_before_running_the_shim(monkeypatch: pytest.MonkeyPatch, command) -> None:
    monkeypatch.setattr(cmd_upgrade, "_managed_enterprise_profile", lambda: "standalone")
    shim = types.ModuleType("defenseclaw.upgrade_shim")

    def run(_argv):
        raise AssertionError("the upgrade shim must not run on a managed host")

    shim.run = run
    monkeypatch.setitem(sys.modules, "defenseclaw.upgrade_shim", shim)
    result = CliRunner().invoke(command, ["--yes"])
    assert result.exit_code == 1
    assert "managed DefenseClaw enterprise deployment (standalone)" in result.output


@pytest.fixture
def descriptor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "managed-runtime.json"
    monkeypatch.setattr(upgrade_shim, "MANAGED_DESCRIPTORS", (str(path),))
    return path


@pytest.mark.skipif(os.name == "nt", reason="POSIX managed hosts only")
def test_upgrade_and_rollback_refuse_on_a_managed_host(descriptor: Path, capsys: pytest.CaptureFixture[str]) -> None:
    descriptor.write_text("{}", encoding="utf-8")
    for command in (["upgrade", "--yes"], ["rollback", "--yes"]):
        assert upgrade_shim.run(command) == 1
        err = capsys.readouterr().err
        assert "managed by your organization" in err
        assert "Nothing was changed" in err


def test_update_notice_is_silent_on_any_managed_deployment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(update_notice.NO_CHECK_ENV, raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(tmp_path / "missing-config.yaml"))
    monkeypatch.setattr(update_notice, "_windows_self_update_policy", lambda: False)
    monkeypatch.setattr(update_notice, "_latest_cached", lambda: "999.0.0")
    monkeypatch.setattr(upgrade_shim, "managed_deployment", lambda: None)
    assert update_notice.available_message() is not None
    monkeypatch.setattr(upgrade_shim, "managed_deployment", lambda: "standalone")
    assert update_notice.available_message() is None


@pytest.mark.skipif(os.name == "nt", reason="install.sh is POSIX")
def test_install_sh_refuses_before_changing_anything(tmp_path: Path) -> None:
    descriptor = tmp_path / "managed-runtime.json"
    descriptor.write_text("{}", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "DEFENSECLAW_INSTALL_MANAGED_DESCRIPTOR": str(descriptor),
    }
    completed = subprocess.run(
        ["bash", str(ROOT / "scripts" / "install.sh"), "--yes"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 1
    assert "managed by your organization" in completed.stdout + completed.stderr
    assert list(home.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="install.sh is POSIX")
def test_install_sh_environment_cannot_replace_the_platform_descriptor(tmp_path: Path) -> None:
    # The test hook may only add a descriptor. Pointing it elsewhere must not
    # skip the platform descriptor, or any user could bypass the refusal.
    text = (ROOT / "scripts" / "install.sh").read_text(encoding="utf-8")
    block = text[text.index("# ── Managed hosts") : text.index("# ── Which version")]
    platform = tmp_path / "managed-runtime.json"
    platform.write_text("{}", encoding="utf-8")
    assert "/etc/defenseclaw/managed-runtime.json" in block
    script = (
        'die() { echo "DIE: $*"; exit 1; }\nOS=linux\n'
        + block.replace("/etc/defenseclaw/managed-runtime.json", str(platform))
        + "\necho proceeded\n"
    )
    for override in (str(tmp_path / "missing.json"), ""):
        completed = subprocess.run(
            ["bash", "-c", script],
            env={"PATH": "/usr/bin:/bin", "DEFENSECLAW_INSTALL_MANAGED_DESCRIPTOR": override},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert completed.returncode == 1, (override, completed.stdout, completed.stderr)
        assert "managed by your organization" in completed.stdout
        assert "proceeded" not in completed.stdout


def test_upgrade_with_an_older_latest_release_is_up_to_date(
    home: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-1801: 1.0.1 with 0.8.10 as the newest published release said
    # "cannot install 0.8.10" (rc 1), as if a downgrade had been asked for.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.1")
    monkeypatch.setattr(upgrade_shim, "_latest_version", lambda repo: "0.8.10")

    assert upgrade_shim.run(["upgrade", "--yes"]) == 0
    assert execs == []
    out = capsys.readouterr()
    assert "DefenseClaw 1.0.1 is up to date (latest release: 0.8.10 is older). Nothing was changed." in out.out
    assert "defenseclaw upgrade --version X.Y.Z" in out.out
    assert "cannot install" not in out.out + out.err


def test_the_rollback_refusal_prints_a_normalized_path(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-1842: Windows printed C:\\Users\\x/.defenseclaw\\previous (expanduser
    # keeps the "/" of "~/.defenseclaw"); normpath gives one separator style.
    (home / "installer").mkdir()
    (home / "installer" / "install.ps1").write_text("", encoding="utf-8")
    (home / "previous" / "legacy-setup").mkdir(parents=True)
    monkeypatch.setenv("DEFENSECLAW_HOME", f"{home}/sub/..")
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: None)

    assert upgrade_shim.run(["rollback", "--yes"]) == 1
    assert f"are in {home / 'previous'}\n" in capsys.readouterr().err


# GAP-0137: the installer of a release older than a config key refuses a
# config.yaml that sets it ("unknown field"), so a downgrade sets the key
# aside, and a release that has it puts it back (test_migrate).
_CA_CONFIG = "config_version: 9\nopenshell:\n  trusted_ca_bundle: ~/proxy-root-ca.pem\n"


def _set_aside(home: Path) -> Path:
    return home / upgrade_shim.SET_ASIDE_FILE


def test_downgrade_sets_aside_the_keys_the_older_release_lacks(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.3")
    (home / "config.yaml").write_text(_CA_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.2")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.2", "--yes"]) == 0

    assert len(execs) == 1
    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert "trusted_ca_bundle" not in (config.get("openshell") or {})
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record == {"version": 1, "for": "1.0.2", "keys": {"openshell.trusted_ca_bundle": "~/proxy-root-ca.pem"}}
    # The execs fixture sets the shim's os.name to posix; the platform says what the file system is.
    if sys.platform != "win32":
        assert _set_aside(home).stat().st_mode & 0o777 == 0o600


# rel-1-0-10:GAP-0644: 1.0.9 refuses a 1.0.10 key inside a routing model or a
# profile too, so a downgrade sets aside each one (with the model's name).
_NESTED_CONFIG = """config_version: 9
routing:
  models:
    - name: fast
      provider: openai
      model: gpt-5-mini
    - name: deep
      provider: bedrock
      model: anthropic.claude-sonnet-5
      apis: [converse]
      bedrock:
        region: us-east-1
      credential: ROUTE_KEY
guardrail:
  profiles:
    dev:
      mode: observe
      routing:
        allowed_aliases: [fast]
    ops:
      mode: action
"""


def test_downgrade_to_1_0_9_sets_aside_keys_inside_models_and_profiles(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    (home / "config.yaml").write_text(_NESTED_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    assert len(execs) == 1
    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert config["routing"]["models"] == [
        {"name": "fast", "provider": "openai", "model": "gpt-5-mini"},
        {"name": "deep", "provider": "bedrock", "model": "anthropic.claude-sonnet-5"},
    ]
    assert config["guardrail"]["profiles"] == {"dev": {"mode": "observe"}, "ops": {"mode": "action"}}
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record == {
        "version": 1,
        "for": "1.0.9",
        "keys": {
            "routing.models[1].apis": ["converse"],
            "routing.models[1].bedrock": {"region": "us-east-1"},
            "routing.models[1].credential": "ROUTE_KEY",
            "guardrail.profiles.dev.routing": {"allowed_aliases": ["fast"]},
        },
        "items": {"routing.models[1]": "deep"},
    }


def test_bare_local_base_id_refuses_rollback_below_1_0_12(home: Path) -> None:
    path = home / "config.yaml"
    before = "config_version: 9\nopenshell:\n  image:\n    base: sha256:" + "a" * 64 + "\n"
    path.write_text(before, encoding="utf-8")
    with pytest.raises(upgrade_shim.ShimError, match="openshell.image.base"):
        upgrade_shim._set_aside_newer_keys("1.0.11")
    assert path.read_text(encoding="utf-8") == before
    assert not _set_aside(home).exists()


@pytest.mark.parametrize("version, reorder_models", [("1.0.11", False), ("1.0.11", True), ("1.0.9", False)])
def test_pricing_tier_is_set_aside_on_downgrade(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, reorder_models: bool
) -> None:
    import yaml
    from defenseclaw import migrations

    monkeypatch.setattr("defenseclaw.__version__", "1.0.12")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, version)))
    tier = {"above_input_tokens": 100000, "input_per_mtok": 0.5, "output_per_mtok": 2.5}
    base = [
        {"provider": "bedrock", "model": "claude-haiku-5-5*", "input_per_mtok": 0.1, "output_per_mtok": 0.5},
        {"provider": "anthropic", "model": "claude-haiku-5-5*", "input_per_mtok": 0.1, "output_per_mtok": 0.5},
    ]
    full = [base[0], {**base[1], "long_context": tier}]
    config = {"config_version": 9, "observability": {"pricing": {"version": "test-1", "models": full}}}
    path = home / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")

    assert upgrade_shim.run(["upgrade", "--version", version, "--yes"]) == 0
    assert len(execs) == 1
    downgraded = yaml.safe_load(path.read_text(encoding="utf-8"))
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    if version == "1.0.9":
        assert "pricing" not in downgraded.get("observability", {})
        assert record["keys"] == {"observability.pricing": config["observability"]["pricing"]}
    else:
        assert downgraded["observability"]["pricing"]["models"] == base
        assert record["keys"] == {"observability.pricing.models[1].long_context": tier}
        assert record["items"] == {
            "observability.pricing.models[1]": {"provider": "anthropic", "model": "claude-haiku-5-5*"}
        }

    if reorder_models:
        downgraded["observability"]["pricing"]["models"].reverse()
        path.write_text(yaml.safe_dump(downgraded), encoding="utf-8")
    migrations._restore_set_aside_keys(str(home), str(path))
    restored = yaml.safe_load(path.read_text(encoding="utf-8"))
    if reorder_models:
        assert restored == downgraded
        assert json.loads(_set_aside(home).read_text(encoding="utf-8")) == record
    else:
        assert restored["observability"]["pricing"]["models"] == full
        assert not _set_aside(home).exists()


def test_1_0_11_list_item_budget_warning_is_set_aside_and_restored(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import jsonschema
    import yaml
    from defenseclaw import migrations

    target = "1.0.10"
    monkeypatch.setattr("defenseclaw.__version__", "1.0.12")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))
    budget = {
        "id": "daily", "scope": "user", "subject": "*", "period": "day", "limit_usd": 20, "on_exceed": "deny"
    }
    budgets = [{**budget, "id": "other"}, {**budget, "warn_at_percent": 0}]
    config = {"config_version": 9, "routing": {"admin": {"budgets": budgets}}}
    path = home / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0
    assert len(execs) == 1

    downgraded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert downgraded["routing"]["admin"]["budgets"] == [budgets[0], budget]
    schema = json.loads(_SCHEMA_1_0_10.read_text(encoding="utf-8"))
    jsonschema.validators.validator_for(schema)(schema).validate(downgraded)
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record["keys"] == {"routing.admin.budgets[1].warn_at_percent": 0}
    assert record["items"] == {"routing.admin.budgets[1]": "daily"}

    migrations._restore_set_aside_keys(str(home), str(path))
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["routing"]["admin"]["budgets"] == budgets
    assert not _set_aside(home).exists()


@pytest.mark.parametrize("target", ["1.0.9", "1.0.10", "1.0.11"])
@pytest.mark.parametrize(
    ("parent", "setting", "body"),
    [
        *(
            pytest.param(
                "routing.admin",
                "routing.admin.rules[0].match.substrate",
                f"""routing:
  admin:
    rules:
      - id: example
        match:
{groups}          substrate: {{atespaces: [example]}}
        action: deny
        message: Restricted route.
""",
                id=case,
            )
            for case, groups in (("substrate-only", ""), ("substrate-and-groups", "          groups: [example]\n"))
        ),
        *(
            pytest.param(
                "substrate",
                "substrate.secrets[0].inject.allow_echo",
                f"""substrate:
  enabled: false
  secrets:
    - name: example
      source: ate-secret://k8s.io/default/example/reference/value
      inject: {{hosts: [service.example.invalid], header: X-Example, allow_echo: {value}}}
      profiles: [example]
""",
                id=f"allow-echo-{value}",
            )
            for value in ("false", "true")
        ),
    ],
)
def test_downgrade_keeps_list_item_security_controls_or_refuses(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
    parent: str,
    setting: str,
    body: str,
) -> None:
    import jsonschema
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.12")
    path = home / "config.yaml"
    raw = "config_version: 9\n" + body
    path.write_text(raw, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))

    rc = upgrade_shim.run(["upgrade", "--version", target, "--yes"])
    if target == "1.0.10":
        older_schema = json.loads(_SCHEMA_1_0_10.read_text(encoding="utf-8"))
        validator = jsonschema.validators.validator_for(older_schema)(older_schema)
        field = setting.rsplit(".", 1)[1]
        assert any(
            error.validator == "additionalProperties" and field in error.message
            for error in validator.iter_errors(yaml.safe_load(raw))
        )
        assert rc == 1
        err = capsys.readouterr().err
        assert setting in err
        assert execs == []
        assert path.read_text(encoding="utf-8") == raw
        assert not _set_aside(home).exists()
        if parent == "routing.admin":
            assert "config unset" not in err
            assert "1.0.11 or later" in err
            assert "administrator to edit or remove the listed routing rules" in err
        else:
            assert f'defenseclaw config unset "{setting}"' in err
            result = CliRunner().invoke(cmd_config.config_cmd, ["unset", setting])
            assert result.exit_code == 0, result.output
            validator.validate(yaml.safe_load(path.read_text(encoding="utf-8")))
            assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0
            assert len(execs) == 1
        return

    assert rc == 0, capsys.readouterr().err
    assert len(execs) == 1
    if target == "1.0.9":
        original = yaml.safe_load(raw)
        downgraded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if parent == "routing.admin":
            held = original["routing"]["admin"]
            assert "admin" not in (downgraded.get("routing") or {})
        else:
            held = original["substrate"]
            assert "substrate" not in downgraded
        older_schema = json.loads(_SCHEMA_1_0_9.read_text(encoding="utf-8"))
        jsonschema.validators.validator_for(older_schema)(older_schema).validate(downgraded)
        record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
        assert record == {"version": 1, "for": target, "keys": {parent: held}}
    else:
        assert path.read_text(encoding="utf-8") == raw
        assert not _set_aside(home).exists()


def test_a_newer_key_pattern_names_concrete_keys_only() -> None:
    assert upgrade_shim.newer_config_key("routing.models[3].bedrock") == ("routing.models[].bedrock", (1, 0, 10))
    assert upgrade_shim.newer_config_key("guardrail.profiles.dev.routing") == ("guardrail.profiles.*.routing", (1, 0, 10))
    assert upgrade_shim.newer_config_key("routing.models[].bedrock") is None
    assert upgrade_shim.newer_config_key("routing.models[0].name") is None
    assert upgrade_shim.newer_config_key("guardrail.secret_flow") == ("guardrail.secret_flow", (1, 0, 10))

    assert upgrade_shim.newer_config_key("guardrail.profiles.p.connectors.codex.cascade") is not None
    assert upgrade_shim.newer_config_key("guardrail.connectors.codex.cascade") is not None
    assert upgrade_shim.newer_config_key("guardrail.connectors.codex.block_at") is None
    assert upgrade_shim.newer_config_key("guardrail.profiles.p.connectors.codex") is None


# guardrail.chains (1.0.6, root-scope chains, issue #1391): 1.0.5 and 1.0.4
# refuse the block itself, so a downgrade sets it aside whole.
@pytest.mark.parametrize("target", ["1.0.5", "1.0.4"])
def test_downgrade_sets_aside_the_chains_block(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    (home / "config.yaml").write_text(
        "config_version: 9\nguardrail:\n  mode: observe\n  chains:\n    root_scope: true\n", encoding="utf-8"
    )
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))

    assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0

    assert len(execs) == 1
    guardrail = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))["guardrail"]
    assert "chains" not in guardrail
    assert guardrail["mode"] == "observe"
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record == {"version": 1, "for": target, "keys": {"guardrail.chains": {"root_scope": True}}}


# connectors (connectors.agent_gateway, 1.0.6): 1.0.5 and 1.0.4 refuse the
# top-level block, so a downgrade sets it aside with guardrail.chains.
@pytest.mark.parametrize("target", ["1.0.5", "1.0.4"])
def test_downgrade_sets_aside_the_connectors_block(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    (home / "config.yaml").write_text(
        "config_version: 9\nconnectors:\n  agent_gateway:\n    enabled: true\n"
        "guardrail:\n  chains:\n    root_scope: true\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))

    assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0

    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert "connectors" not in config
    assert "chains" not in (config.get("guardrail") or {})
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record["keys"] == {
        "guardrail.chains": {"root_scope": True},
        "connectors": {"agent_gateway": {"enabled": True}},
    }


def test_a_downgrade_that_would_leave_opencode_v2_unguarded_is_refused_before_anything_changes(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """rel-1-0-6 GAP-0128: 'upgrade --version 1.0.5' runs the check 'defenseclaw rollback' runs."""
    from defenseclaw import migrations

    seen: list[tuple[str, str]] = []
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    monkeypatch.setattr(
        migrations, "_opencode_configured", lambda data_dir: seen.append(("configured", data_dir)) or True
    )
    monkeypatch.setattr(
        migrations, "_installed_opencode", lambda _data_dir: ("opencode v2.2.5", "/u/.npm/bin/opencode")
    )
    (home / "config.yaml").write_text(_DOMAINS_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.5")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.5", "--yes"]) == 1

    assert execs == []
    assert seen == [("configured", str(home))]
    assert (home / "config.yaml").read_text(encoding="utf-8") == _DOMAINS_CONFIG
    assert not _set_aside(home).exists()
    err = capsys.readouterr().err
    assert "DefenseClaw 1.0.5 guards OpenCode V1 only and the OpenCode here is V2 (opencode v2.2.5)" in err
    assert "opencode-ai@1.18" in err and "Nothing was changed." in err
    assert "Installing DefenseClaw" not in err

    # The same OpenCode V2 and a release that guards it: no refusal.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.7")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.6")))
    assert upgrade_shim.run(["upgrade", "--version", "1.0.6", "--yes"]) == 0
    assert len(execs) == 1


def test_a_downgrade_goes_on_when_the_check_cannot_load(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The way back from a broken install stays open (the shim runs before the rest of the CLI)."""
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    monkeypatch.setitem(sys.modules, "defenseclaw.migrations", None)
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.5")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.5", "--yes"]) == 0
    assert len(execs) == 1


def test_a_downgrade_refuses_when_the_check_cannot_load_and_config_exists(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    monkeypatch.setitem(sys.modules, "defenseclaw.migrations", None)
    (home / "config.yaml").write_text("guardrail:\n  mode: observe\n", encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.5")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.5", "--yes"]) == 1
    assert execs == []
    assert "Cannot check older connector downgrade safety" in capsys.readouterr().err


@pytest.mark.parametrize("ancestor", [False, True])
def test_a_downgrade_refuses_broken_config_links_when_the_check_cannot_load(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], ancestor: bool,
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    monkeypatch.setitem(sys.modules, "defenseclaw.migrations", None)
    config = home / "config.yaml"
    if ancestor:
        parent = tmp_path / "broken-parent"
        parent.symlink_to(tmp_path / "missing-parent", target_is_directory=True)
        config = parent / "config.yaml"
        monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    else:
        config.symlink_to(tmp_path / "missing-config")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.5")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.5", "--yes"]) == 1
    assert execs == []
    assert "broken link" in capsys.readouterr().err


def test_a_downgrade_refuses_box_state_when_the_check_cannot_load(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    monkeypatch.setitem(sys.modules, "defenseclaw.migrations", None)
    root = home / "sandbox" / "box"
    root.mkdir(parents=True)
    (root / "existing").mkdir()
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.5")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.5", "--yes"]) == 1
    assert execs == []
    assert "Box state may remain" in capsys.readouterr().err


@pytest.mark.parametrize(("installed", "target"), [("1.0.3", "1.0.4"), ("1.0.4", "1.0.3")])
def test_upgrade_keeps_keys_the_target_release_has(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, installed: str, target: str
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", installed)
    (home / "config.yaml").write_text(_CA_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))

    assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0

    assert len(execs) == 1
    assert (home / "config.yaml").read_text(encoding="utf-8") == _CA_CONFIG
    assert not _set_aside(home).exists()


# #1390: guardrail.internal_domains is new in 1.0.6; 1.0.5 and 1.0.4 refuse it.
_DOMAINS_CONFIG = "config_version: 9\nguardrail:\n  internal_domains:\n  - corp.example.com\n"


# 1.0.10 keys: 1.0.9's gateway (LoadRuntimeV8File) and every 1.0.9 config
# write (ValidateCandidate) refuse each one ("additionalProperties"), so a
# downgrade to 1.0.9 sets them aside (s7-nscfg).
_KEYS_1_0_10 = (
    "config_version: 9\n"
    "guardrail:\n"
    "  mode: observe\n"
    "  cascade:\n    lanes:\n      nonshell: \"off\"\n      effects: shadow\n"
    "  secret_flow:\n    sink_action:\n      strict: alert\n"
    "  effects_rules_tier: restricted\n"
    "decision_model:\n  escalate_rule_flagged: true\n"
    "observability:\n  local:\n    keep_rejected_records: true\n"
    "routing:\n  min_confidence: 0.5\n"
)


def test_downgrade_to_1_0_9_sets_aside_the_1_0_10_keys(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    (home / "config.yaml").write_text(_KEYS_1_0_10, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    assert len(execs) == 1
    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    guardrail = config["guardrail"]
    for key in ("cascade", "secret_flow", "effects_rules_tier"):
        assert key not in guardrail, key
    assert guardrail["mode"] == "observe"
    assert "escalate_rule_flagged" not in (config.get("decision_model") or {})
    assert "keep_rejected_records" not in ((config.get("observability") or {}).get("local") or {})
    assert "min_confidence" not in (config.get("routing") or {})
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record["for"] == "1.0.9"
    assert record["keys"] == {
        "guardrail.cascade": {"lanes": {"nonshell": "off", "effects": "shadow"}},
        "guardrail.secret_flow": {"sink_action": {"strict": "alert"}},
        "guardrail.effects_rules_tier": "restricted",
        "decision_model.escalate_rule_flagged": True,
        "observability.local.keep_rejected_records": True,
        "routing.min_confidence": 0.5,
    }


@pytest.mark.parametrize("collect", [True, False])
def test_downgrade_to_1_0_10_sets_aside_only_the_manifest_opt_in(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collect: bool
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.11")
    current = {"config_version": 9, "ai_discovery": {"enabled": True, "mode": "passive", "include_skill_manifests": collect}}
    (home / "config.yaml").write_text(yaml.safe_dump(current), encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.10")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0
    assert len(execs) == 1
    downgraded = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert downgraded["ai_discovery"] == {"enabled": True, "mode": "passive"}
    assert json.loads(_set_aside(home).read_text(encoding="utf-8")) == {
        "version": 1,
        "for": "1.0.10",
        "keys": {"ai_discovery.include_skill_manifests": collect},
    }


_REPO_ROOT = Path(__file__).resolve().parents[2]
_CONFIG_KEYS_1_0_9 = Path(__file__).parent / "fixtures" / "config_keys" / "1.0.9.txt"


@pytest.mark.parametrize("scan", [{"enabled": False}, {"enabled": True, "upload_origin": "https://uploads.example"}])
def test_skill_scan_downgrade_release_boundary(scan: dict[str, object]) -> None:
    config = {"ai_discovery": {"enabled": True, "skill_scan": scan}}
    for target in ((1, 0, 11), (1, 0, 12), (1, 0, 13)):
        assert upgrade_shim.newer_config_values(config, target) == {"ai_discovery.skill_scan": scan}
    assert upgrade_shim.newer_config_values(config, (1, 0, 14)) == {}


@pytest.mark.parametrize("enabled", [True, False])
def test_skill_scan_is_set_aside_for_1_0_13_and_restored(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    from defenseclaw import migrations

    monkeypatch.setattr("defenseclaw.__version__", "1.0.14")
    scan = {"enabled": enabled, "upload_origin": "https://uploads.example"}
    current = {"config_version": 9, "ai_discovery": {"enabled": True, "skill_scan": scan}}
    path = home / "config.yaml"
    path.write_text(yaml.safe_dump(current), encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.13")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.13", "--yes"]) == 0
    assert len(execs) == 1
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["ai_discovery"] == {"enabled": True}
    assert json.loads(_set_aside(home).read_text(encoding="utf-8")) == {
        "version": 1,
        "for": "1.0.13",
        "keys": {"ai_discovery.skill_scan": scan},
    }
    migrations._restore_set_aside_keys(str(home), str(path))
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == current
    assert not _set_aside(home).exists()


def _schema_key_paths(schema: dict) -> set[str]:
    """Every key the v8 config schema names (properties, through $ref and *Of), also inside list
    items (``routing.models[].bedrock``) and map values (``guardrail.profiles.*.routing``):
    1.0.9 refuses a 1.0.10 key there too (rel-1-0-10:GAP-0644)."""

    defs = schema.get("$defs", {})
    out: set[str] = set()

    def walk(node: object, prefix: str, refs: tuple[str, ...]) -> None:
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/") and ref.count("/") == 2:
            name = ref.rsplit("/", 1)[-1]
            if name not in refs:
                walk(defs.get(name), prefix, (*refs, name))
        for keyword in ("allOf", "anyOf", "oneOf"):
            for branch in node.get(keyword, []):
                walk(branch, prefix, refs)
        for key, child in node.get("properties", {}).items():
            dotted = f"{prefix}.{key}" if prefix else key
            out.add(dotted)
            walk(child, dotted, refs)
        if isinstance(node.get("items"), dict):
            walk(node["items"], f"{prefix}[]", refs)
        for value in [node.get("additionalProperties"), *(node.get("patternProperties") or {}).values()]:
            if isinstance(value, dict):
                walk(value, f"{prefix}.*", refs)

    walk(schema, "", ())
    return out


_SCHEMA_1_0_9 = Path(__file__).parent / "fixtures" / "config_keys" / "1.0.9.schema.json"
_SCHEMA_1_0_10 = Path(__file__).parent / "fixtures" / "config_keys" / "1.0.10.schema.json"


def _missing_from_newer_config_keys(new_paths: set[str], old_paths: set[str]) -> list[str]:
    """Keys in the new schema, absent from 1.0.9, that NEWER_CONFIG_KEYS (a key or a block above it) does not list.
    A listed list key holds the keys of its items (``url_rules`` holds ``url_rules[].hosts``): the
    whole list is set aside."""

    listed = [key for key, since in _shim_keys() if since > (1, 0, 9)]
    return sorted(
        path
        for path in new_paths - old_paths
        if not any(path == key or path.startswith((key + ".", key + "[")) for key in listed)
    )


def test_the_frozen_1_0_9_key_list_is_the_published_1_0_9_schema() -> None:
    # fixtures/config_keys/1.0.9.txt is not typed by hand: it is _schema_key_paths of
    # fixtures/config_keys/1.0.9.schema.json, a byte copy of the schema 1.0.9 published:
    #   git show 1.0.9:schemas/config/v8/defenseclaw-config.schema.json > 1.0.9.schema.json
    # This test regenerates the list from that copy and requires the two to match, so a
    # hand edit of either one fails here.
    schema = json.loads(_SCHEMA_1_0_9.read_text(encoding="utf-8"))
    regenerated = sorted(_schema_key_paths(schema))
    assert regenerated == _CONFIG_KEYS_1_0_9.read_text(encoding="utf-8").split()
    assert "guardrail.mode" in regenerated
    assert not {"guardrail.cascade", "guardrail.secret_flow", "guardrail.effects_rules_tier", "routing.min_confidence"} & set(regenerated)


def test_every_key_new_since_1_0_9_is_set_aside_on_a_downgrade() -> None:
    # A key the schema adds after 1.0.9 is refused by 1.0.9, so it must be in
    # NEWER_CONFIG_KEYS (itself or a block that holds it), or a downgrade
    # leaves a config.yaml 1.0.9 does not start with.
    old = set(_CONFIG_KEYS_1_0_9.read_text(encoding="utf-8").split())
    schema = json.loads(
        (_REPO_ROOT / "schemas" / "config" / "v8" / "defenseclaw-config.schema.json").read_text(encoding="utf-8")
    )
    new = _schema_key_paths(schema)
    missing = _missing_from_newer_config_keys(new, old)
    assert missing == [], f"add these to upgrade_shim.NEWER_CONFIG_KEYS: {missing}"


def _schema_enum_values(schema: dict) -> dict[str, set]:
    """The enum values of every key path (_schema_key_paths naming) that has an enum."""

    defs = schema.get("$defs", {})
    out: dict[str, set] = {}

    def walk(node: object, prefix: str, refs: tuple[str, ...]) -> None:
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/") and ref.count("/") == 2:
            name = ref.rsplit("/", 1)[-1]
            if name not in refs:
                walk(defs.get(name), prefix, (*refs, name))
        if prefix and isinstance(node.get("enum"), list):
            out.setdefault(prefix, set()).update(json.dumps(v) for v in node["enum"])
        for keyword in ("allOf", "anyOf", "oneOf"):
            for branch in node.get(keyword, []):
                walk(branch, prefix, refs)
        for key, child in node.get("properties", {}).items():
            walk(child, f"{prefix}.{key}" if prefix else key, refs)
        if isinstance(node.get("items"), dict):
            walk(node["items"], f"{prefix}[]", refs)
        for value in [node.get("additionalProperties"), *(node.get("patternProperties") or {}).values()]:
            if isinstance(value, dict):
                walk(value, f"{prefix}.*", refs)

    walk(schema, "", ())
    return out


# Keys both releases have whose allowed values 1.0.10 widens, and what a downgrade does with a
# value 1.0.9 refuses (rel-1-0-10:GAP-0767): the decision is set aside whole.
_WIDENED_SINCE_1_0_9 = {
    "ai_discovery.runtime.planes[]": "Plane D selection set aside",
    "routing.decisions[].conditions[].type": "decision set aside",
    # config_version 10 (1.0.12): a downgrade moves the file back to 9 first (_migrate_config_down).
    "config_version": "moved back to 9",
}


def test_plane_d_alias_is_removed_from_older_plane_selection() -> None:
    assert upgrade_shim.planes_without_d(["a", " D ", "c"]) == ["a", "c"]


def test_every_value_new_since_1_0_9_is_handled_on_a_downgrade() -> None:
    # A value 1.0.9 refuses under a key it has is the same failure as a new key (1.0.9 refuses
    # config.yaml), so every widened enum must be handled by the set-aside.
    old = _schema_enum_values(json.loads(_SCHEMA_1_0_9.read_text(encoding="utf-8")))
    new = _schema_enum_values(
        json.loads((_REPO_ROOT / "schemas" / "config" / "v8" / "defenseclaw-config.schema.json").read_text(encoding="utf-8"))
    )
    widened = sorted(path for path in set(old) & set(new) if new[path] - old[path])
    assert widened == sorted(_WIDENED_SINCE_1_0_9), f"handle these in upgrade_shim and list them here: {widened}"
    assert {json.dumps(t) for t in upgrade_shim.OLDER_DECISION_CONDITION_TYPES} | {'"KEYWORD"'} == old[
        "routing.decisions[].conditions[].type"
    ]


_DECISION_AND_CLASSIFIER_CONFIG = """config_version: 9
routing:
  enabled: true
  classifier: rules
  models:
    - name: fast
      provider: openai
      model: gpt-5-mini
  signals:
    keywords:
      - name: quick
        keywords: [quick question]
  decisions:
    - name: quick
      conditions: [{type: keyword, name: quick}]
      model_refs: [fast]
    - name: codex-fast
      conditions: [{type: connector, name: codex}]
      model_refs: [fast]
    - name: last
      conditions: [{type: KEYWORD, name: quick}]
      model_refs: [fast]
"""


def test_downgrade_to_1_0_9_sets_aside_a_newer_decision_and_switches_routing_off(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    (home / "config.yaml").write_text(_DECISION_AND_CLASSIFIER_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert [d["name"] for d in config["routing"]["decisions"]] == ["quick", "last"]
    assert config["routing"]["enabled"] is False and "classifier" not in config["routing"]
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record["keys"] == {"routing.classifier": "rules"}
    assert record["decisions"] == [
        {"index": 1, "value": {"name": "codex-fast", "conditions": [{"type": "connector", "name": "codex"}], "model_refs": ["fast"]}}
    ]
    assert record["switched"] == {"routing.enabled": True}
    out = capsys.readouterr().out
    assert "routing decision codex-fast" in out and "Routing is switched off for 1.0.9" in out


# A profile assignment that matches Substrate actors (upgrade_shim.NEWER_ITEM_KEYS): 1.0.9's
# match is closed, needs one key and ANDs its keys, so the item is set aside whole on a
# downgrade, never narrowed to its other keys, and migrate puts it back in its place.
_CI_ONLY = {"profile": "ci", "match": {"substrate": {"atespaces": ["ci-runs"]}}}
_ENG_GROUPS = {"profile": "eng", "match": {"groups": ["eng"]}}
_OPS_SUBSTRATE_AND_GROUPS = {"profile": "ops", "match": {"groups": ["ops"], "substrate": {"templates": ["ci-runs/claude"]}}}
_ENG_USERS = {"profile": "eng", "match": {"users": ["alice"]}}


def _assignments_config(assignments: list[dict]) -> str:
    import yaml

    return yaml.safe_dump(
        {
            "config_version": 9,
            "guardrail": {"profiles": {"ci": {}, "eng": {}, "ops": {}}, "profile_assignments": assignments},
        },
        sort_keys=False,
    )


def _downgrade_and_restore(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assignments: list[dict]
) -> tuple[dict, dict, dict]:
    """config.yaml after the downgrade to 1.0.9, the set-aside record, and config.yaml after migrate."""
    import jsonschema
    import yaml
    from defenseclaw import migrations

    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    config_path = home / "config.yaml"
    config_path.write_text(_assignments_config(assignments), encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    downgraded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    schema = json.loads(_SCHEMA_1_0_9.read_text(encoding="utf-8"))
    jsonschema.validators.validator_for(schema)(schema).validate(downgraded)  # 1.0.9 starts with it
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    migrations._restore_set_aside_keys(str(home), str(config_path))
    restored = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert not _set_aside(home).exists()
    return downgraded, record, restored


def test_a_substrate_only_profile_assignment_is_set_aside_and_put_back(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    downgraded, record, restored = _downgrade_and_restore(home, tmp_path, monkeypatch, [_CI_ONLY])

    assert "profile_assignments" not in downgraded["guardrail"]
    assert record["assignments"] == [{"index": 0, "profile": "ci", "value": _CI_ONLY}]
    assert record["keys"] == {}
    assert restored["guardrail"]["profile_assignments"] == [_CI_ONLY]
    assert "the Substrate profile assignment of ci" in capsys.readouterr().out


def test_a_substrate_and_groups_profile_assignment_is_set_aside_whole_not_narrowed(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    downgraded, record, restored = _downgrade_and_restore(home, tmp_path, monkeypatch, [_OPS_SUBSTRATE_AND_GROUPS])

    # Never {"profile": "ops", "match": {"groups": ["ops"]}}: that would give the host
    # subjects of group ops a profile only Substrate actors had.
    assert "profile_assignments" not in downgraded["guardrail"]
    assert record["assignments"] == [{"index": 0, "profile": "ops", "value": _OPS_SUBSTRATE_AND_GROUPS}]
    assert restored["guardrail"]["profile_assignments"] == [_OPS_SUBSTRATE_AND_GROUPS]


def test_a_mixed_profile_assignment_list_keeps_its_order_through_a_downgrade(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = [_CI_ONLY, _ENG_GROUPS, _OPS_SUBSTRATE_AND_GROUPS, _ENG_USERS]
    downgraded, record, restored = _downgrade_and_restore(home, tmp_path, monkeypatch, original)

    assert downgraded["guardrail"]["profile_assignments"] == [_ENG_GROUPS, _ENG_USERS]
    assert [(a["index"], a["profile"]) for a in record["assignments"]] == [(0, "ci"), (2, "ops")]
    assert restored["guardrail"]["profile_assignments"] == original


def _valid_for_1_0_9(config: dict) -> bool:
    """config.yaml as 1.0.9's own validator reads it: the schema 1.0.9 published (a byte copy)."""
    import jsonschema

    schema = json.loads(_SCHEMA_1_0_9.read_text(encoding="utf-8"))
    return jsonschema.validators.validator_for(schema)(schema).is_valid(config)


@pytest.mark.parametrize(
    ("planes", "legacy_edit"),
    [(["c", "d", "a", "b"], {}), (["d"], {}), (["c", "d"], {"planes": ["a"]}), (["d"], {"enabled": True})],
    ids=["mixed", "d-only", "legacy-planes-changed", "legacy-runtime-enabled"],
)
@pytest.mark.parametrize("target", ["1.0.9", "1.0.11"])
def test_downgrade_sets_aside_plane_d_and_file_drop_options(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    planes: list[str], legacy_edit: dict, target: str,
) -> None:
    import yaml
    from defenseclaw import migrations
    from defenseclaw.config import AIRuntimeConfig, runtime_plane_c_selected

    runtime = {"enabled": True, "enable_host_plane": True, "planes": planes}
    if "c" in planes:
        runtime.update(enable_file_drop_detection=True, file_drop_roots=[str(tmp_path)])
    before = {"config_version": 9, "ai_discovery": {"runtime": runtime}}
    config_path = home / "config.yaml"
    config_path.write_text(yaml.safe_dump(before), encoding="utf-8")
    monkeypatch.setattr("defenseclaw.__version__", "1.0.12")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))

    assert not _valid_for_1_0_9(before)
    assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0

    downgraded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert _valid_for_1_0_9(downgraded)
    older_runtime = downgraded["ai_discovery"]["runtime"]
    legacy_planes = [plane for plane in planes if plane != "d"]
    assert older_runtime.get("planes", []) == legacy_planes
    assert older_runtime["enabled"] is bool(legacy_planes)
    assert older_runtime["enable_host_plane"] is True
    assert "enable_file_drop_detection" not in older_runtime and "file_drop_roots" not in older_runtime

    if legacy_edit:
        older_runtime.update(legacy_edit)
        config_path.write_text(yaml.safe_dump(downgraded), encoding="utf-8")
    migrations._restore_set_aside_keys(str(home), str(config_path))
    restored = yaml.safe_load(config_path.read_text(encoding="utf-8"))["ai_discovery"]["runtime"]
    if legacy_edit:
        assert all(restored[key] == value for key, value in legacy_edit.items())
        assert "d" not in restored.get("planes", [])
        assert json.loads(_set_aside(home).read_text(encoding="utf-8"))["keys"][upgrade_shim.RUNTIME_PLANES_KEY] == planes
        if "planes" in legacy_edit:
            assert restored["enable_file_drop_detection"] is True
            assert restored["file_drop_roots"] == [str(tmp_path)]
            assert not runtime_plane_c_selected(AIRuntimeConfig(**restored))
    else:
        assert restored == runtime
        assert not _set_aside(home).exists()


@pytest.mark.parametrize(
    "assignments",
    [[_CI_ONLY], [_OPS_SUBSTRATE_AND_GROUPS], [_CI_ONLY, _ENG_GROUPS, _OPS_SUBSTRATE_AND_GROUPS, _ENG_USERS]],
    ids=["substrate-only", "substrate-and-groups", "mixed"],
)
def test_1_0_9_accepts_the_downgraded_profile_assignments_and_refuses_the_others(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assignments: list[dict]
) -> None:
    import yaml

    before = yaml.safe_load(_assignments_config(assignments))
    # The validator bites: 1.0.9 refuses the config as 1.0.10 wrote it (a substrate match
    # key), and the match a key-only set-aside would leave on a substrate-only item ({}).
    assert not _valid_for_1_0_9(before)
    emptied = yaml.safe_load(_assignments_config([{"profile": "ci", "match": {}}]))
    assert not _valid_for_1_0_9(emptied)
    assert _valid_for_1_0_9(yaml.safe_load(_assignments_config([_ENG_GROUPS])))

    downgraded, _record, restored = _downgrade_and_restore(home, tmp_path, monkeypatch, assignments)

    assert _valid_for_1_0_9(downgraded)
    left = (downgraded.get("guardrail") or {}).get("profile_assignments") or []
    assert all("substrate" not in a["match"] for a in left)
    assert [a for a in assignments if "substrate" not in a["match"]] == left
    assert restored["guardrail"]["profile_assignments"] == assignments


def test_an_upgrade_to_1_0_10_keeps_substrate_profile_assignments(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    body = _assignments_config([_CI_ONLY, _ENG_GROUPS])
    (home / "config.yaml").write_text(body, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.10")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert (home / "config.yaml").read_text(encoding="utf-8") == body
    assert not _set_aside(home).exists()


def test_downgrade_keeps_routing_on_with_the_vllm_classifier(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    body = _DECISION_AND_CLASSIFIER_CONFIG.replace("  classifier: rules\n", "").replace(
        "    - name: codex-fast\n      conditions: [{type: connector, name: codex}]\n      model_refs: [fast]\n", ""
    )
    (home / "config.yaml").write_text(body, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    assert yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))["routing"]["enabled"] is True
    assert not _set_aside(home).exists()


def test_the_downgrade_guard_fails_on_a_key_the_list_does_not_cover() -> None:
    # The guard above would pass on an empty diff; prove it bites: a key that is in the
    # 1.0.10 schema, not in the frozen 1.0.9 list and not in NEWER_CONFIG_KEYS is reported,
    # and a key under a listed block is not.
    old = set(_CONFIG_KEYS_1_0_9.read_text(encoding="utf-8").split())
    new = set(old) | {"guardrail.brand_new_switch", "guardrail.secret_flow.sink_action.default"}
    assert _missing_from_newer_config_keys(new, old) == ["guardrail.brand_new_switch"]
    assert _missing_from_newer_config_keys(old, old) == []
    # It sees keys inside list items and map values too (rel-1-0-10:GAP-0644).
    assert "routing.models[].name" in old and "guardrail.profiles.*.block_at" in old
    nested = set(old) | {"routing.models[].brand_new", "guardrail.profiles.*.brand_new", "routing.models[].bedrock.region"}
    assert _missing_from_newer_config_keys(nested, old) == ["guardrail.profiles.*.brand_new", "routing.models[].brand_new"]


@pytest.mark.parametrize("target", ["1.0.5", "1.0.4"])
def test_downgrade_below_1_0_6_sets_aside_internal_domains(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    (home / "config.yaml").write_text(_DOMAINS_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, target)))

    assert upgrade_shim.run(["upgrade", "--version", target, "--yes"]) == 0

    assert len(execs) == 1
    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert "internal_domains" not in (config.get("guardrail") or {})
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record == {"version": 1, "for": target, "keys": {"guardrail.internal_domains": ["corp.example.com"]}}


def test_upgrade_to_1_0_6_keeps_internal_domains(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    (home / "config.yaml").write_text(_DOMAINS_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.6")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.6", "--yes"]) == 0

    assert (home / "config.yaml").read_text(encoding="utf-8") == _DOMAINS_CONFIG
    assert not _set_aside(home).exists()


def test_downgrade_stops_with_the_unset_command_when_the_key_cannot_be_set_aside(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from defenseclaw import config_writer

    monkeypatch.setattr("defenseclaw.__version__", "1.0.3")
    (home / "config.yaml").write_text(_CA_CONFIG, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.2")))

    def refuse(*_args, **_kwargs):
        raise config_writer.ConfigWriteError("config.yaml is locked")

    monkeypatch.setattr(config_writer, "apply", refuse)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.2", "--yes"]) == 1

    assert execs == []
    assert (home / "config.yaml").read_text(encoding="utf-8") == _CA_CONFIG
    assert not _set_aside(home).exists()
    err = capsys.readouterr().err
    assert "defenseclaw config unset openshell.trusted_ca_bundle" in err
    assert "Nothing was changed." in err


@pytest.mark.parametrize("running", [True, False])
def test_a_downgrade_drops_the_hook_helper_this_release_left_and_restarts_the_gateway(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, running: bool
) -> None:
    # rel-1-0-4:GAP-2503: the 1.0.2 installer kept the 1.0.5 hooks/_hardening.sh
    # (a 1.0.2 gateway keeps a helper with a newer schema line), and its
    # native commands are not in the 1.0.2 binaries: every hook call was
    # refused until the helper was removed and the gateway restarted. The shim
    # waits for the older installer, then does that when the helper is the
    # one the replaced install (previous/) has.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.5")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.2")))
    monkeypatch.setenv("HOME", str(home.parent))
    monkeypatch.setattr(upgrade_shim.os, "name", "posix")
    newer = b"#!/bin/bash\n# defenseclaw-managed-hook v10\n"
    calls: list[list[str]] = []

    def installer(argv: list[str]) -> int:
        calls.append(list(argv))
        for root in (home, home / "previous" / "data"):
            (root / "hooks").mkdir(parents=True, exist_ok=True)
            (root / "hooks" / "_hardening.sh").write_bytes(newer)
        (home / "previous" / "VERSION").write_text("1.0.5\n", encoding="utf-8")
        pid = os.getpid() if running else 2**22 + 7
        (home / "gateway.pid").write_text(json.dumps({"pid": pid}), encoding="utf-8")
        return 0

    def probe(pid: int, sig: int) -> None:
        # The liveness probe only: a real os.kill(pid, 0) on a Windows runner
        # is CTRL_C_EVENT and interrupts the test run itself.
        assert sig == 0
        if pid != os.getpid():
            raise ProcessLookupError(pid)

    monkeypatch.setattr(upgrade_shim.os, "kill", probe)
    restarts: list[list[str]] = []
    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", installer)
    monkeypatch.setattr(upgrade_shim.subprocess, "call", lambda argv, **kw: restarts.append(list(argv)) or 0)
    monkeypatch.setattr(
        upgrade_shim.os, "execv", lambda path, argv: pytest.fail("a downgrade must wait for its installer")
    )

    assert upgrade_shim.run(["upgrade", "--version", "1.0.2", "--yes"]) == 0

    assert len(calls) == 1 and calls[0][-1] != "--rollback"
    assert not (home / "hooks" / "_hardening.sh").exists()
    assert (home / "previous" / "data" / "hooks" / "_hardening.sh").read_bytes() == newer
    gateway = str(home.parent / ".local" / "bin" / "defenseclaw-gateway")
    assert restarts == ([[gateway, "restart"]] if running else [])


def test_a_downgrade_to_1_0_5_or_later_keeps_the_hook_helper(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, execs: list[list[str]]
) -> None:
    # rel-1-0-6:GAP-0047: 1.0.5 and 1.0.6 ship the same hooks/_hardening.sh,
    # and a 1.0.5 gateway with only OpenCode set up never writes one: after
    # the shim dropped it, that gateway refused to start. The installer runs
    # as for an upgrade; nothing is dropped or restarted afterwards.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.6")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.5")))
    monkeypatch.setattr(upgrade_shim, "_drop_newer_hook_helper", lambda newer: pytest.fail("helper dropped"))
    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", lambda argv: pytest.fail("waited for the installer"))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.5", "--yes"]) == 0

    assert len(execs) == 1 and execs[0][-1] != "--rollback"


@pytest.mark.parametrize("case", ["other-helper", "previous-not-newer", "installer-failed"])
def test_a_downgrade_keeps_a_hook_helper_it_did_not_leave(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.5")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.2")))
    monkeypatch.setattr(upgrade_shim.os, "name", "posix")
    live = b"#!/bin/bash\n# defenseclaw-managed-hook v8\n" if case == "other-helper" else b"v10\n"

    def installer(argv: list[str]) -> int:
        (home / "hooks").mkdir(parents=True, exist_ok=True)
        (home / "hooks" / "_hardening.sh").write_bytes(live)
        (home / "previous" / "data" / "hooks").mkdir(parents=True, exist_ok=True)
        (home / "previous" / "data" / "hooks" / "_hardening.sh").write_bytes(b"v10\n")
        (home / "previous" / "VERSION").write_text(
            "1.0.4\n" if case == "previous-not-newer" else "1.0.5\n", encoding="utf-8"
        )
        return 1 if case == "installer-failed" else 0

    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", installer)
    monkeypatch.setattr(upgrade_shim.subprocess, "call", lambda argv, **kw: pytest.fail("nothing to restart"))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.2", "--yes"]) == (1 if case == "installer-failed" else 0)

    assert (home / "hooks" / "_hardening.sh").read_bytes() == live


# ── GAP-1067: rollback runs only the saved installer the install recorded ───


def _record(data: Path, saved: Path, name: str | None = None, digest: str | None = None) -> Path:
    record = data / "receipts" / "installer.sha256"
    record.parent.mkdir(parents=True, exist_ok=True)
    digest = digest if digest is not None else hashlib.sha256(saved.read_bytes()).hexdigest()
    record.write_bytes(f"{digest}  {name or saved.name}\n".encode())
    return record


def _saved_installer(root: Path, name: str = "install.sh", body: str = "#!/bin/bash\n") -> Path:
    saved = root / "installer" / name
    saved.parent.mkdir(parents=True, exist_ok=True)
    saved.write_bytes(body.encode())
    return saved


@pytest.mark.parametrize("platform", ["posix", "nt"])
@pytest.mark.parametrize("change", ["appended", "missing-record", "wrong-name", "not-hex", "oversized", "empty"])
def test_rollback_refuses_a_saved_installer_the_install_did_not_save(
    home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
    change: str,
) -> None:
    from defenseclaw import __version__

    name = "install.ps1" if platform == "nt" else "install.sh"
    body = f'$DcVersion = "{__version__}"\n' if platform == "nt" else "#!/bin/bash\n"
    saved = _saved_installer(home, name, body)
    record = _record(home, saved)
    if change == "appended":
        saved.write_bytes(saved.read_bytes() + b"# r28sa note\n")
    elif change == "missing-record":
        record.unlink()
    elif change == "wrong-name":
        _record(home, saved, name="other.sh")
    elif change == "not-hex":
        _record(home, saved, digest="z" * 64)
    elif change == "oversized":
        record.write_bytes(record.read_bytes() + b" " * 300)
    else:
        record.write_bytes(b"")
    execs: list[list[str]] = []
    started: list[object] = []
    monkeypatch.setattr(upgrade_shim.os, "execv", lambda path, argv: execs.append(list(argv)))
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *args, **kwargs: started.append(args))
    monkeypatch.setattr(upgrade_shim.os, "name", platform)

    assert upgrade_shim.run(["rollback", "--yes"]) == 1

    assert execs == [] and started == []
    err = capsys.readouterr().err
    assert f"defenseclaw upgrade --version {__version__} --yes" in err, err
    assert "nothing was changed" in err
    assert ("is missing" if change == "missing-record" else "is not the one DefenseClaw saved") in err or (
        change == "oversized" and "could not read the record" in err
    ), err
    # The staged copy is removed with the refusal.
    assert list((home.parent.parent / "tmp").iterdir()) == []


@pytest.mark.parametrize("platform", ["posix", "nt"])
def test_rollback_runs_the_recorded_saved_installer(home: Path, monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    from defenseclaw import __version__

    name = "install.ps1" if platform == "nt" else "install.sh"
    saved = _saved_installer(home, name, f'$DcVersion = "{__version__}"\n' if platform == "nt" else "#!/bin/bash\n")
    _record(home, saved)
    ran: list[tuple[str, list[str], bytes]] = []
    monkeypatch.setattr(
        upgrade_shim,
        "_run_installer",
        lambda path, args, workdir, *, rerun: ran.append((path, args, Path(path).read_bytes())) or 0,
    )
    monkeypatch.setattr(upgrade_shim.os, "name", platform)

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    assert ran[0][0] != str(saved) and ran[0][1:] == (["--rollback", "--yes"], saved.read_bytes())


def test_rollback_checks_a_previous_installer_only_when_it_was_recorded(home: Path, execs: list[list[str]]) -> None:
    # until 1.1: an installer that 1.0.3 or older saved in previous/ has no
    # record (GAP-2459 roll forward from a source install keeps working).
    previous = home / "previous"
    saved = _saved_installer(previous)
    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    assert len(execs) == 1
    _record(previous / "data", saved, digest="0" * 64)
    assert upgrade_shim.run(["rollback", "--yes"]) == 1
    assert len(execs) == 1
    _record(previous / "data", saved)
    assert upgrade_shim.run(["rollback", "--yes"]) == 0
    assert len(execs) == 2


@pytest.mark.parametrize(
    "value",
    [
        "http://127.0.0.1:8765/defenseclaw",
        "ftp://mirror.example/dc",
        "justaname",
        "a/b/c",
        "owner/na me",
        "file:///tmp/dc",
    ],
)
def test_a_bad_defenseclaw_repo_is_refused_with_the_https_requirement(
    home: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    """GAP-1065: DEFENSECLAW_REPO is an owner/name or an https:// URL. Anything
    else used to be appended to github.com and ended in an HTTP 404; it is now
    refused before any download, without echoing the value."""
    monkeypatch.setenv(upgrade_shim.REPO_ENV, value)
    downloads: list[str] = []
    monkeypatch.setattr(upgrade_shim, "_download", lambda url, *_a, **_k: downloads.append(url))

    assert upgrade_shim.run(["upgrade", "--yes", "--version", "1.0.8200"]) == 2
    err = capsys.readouterr().err
    assert "DEFENSECLAW_REPO must be a GitHub owner/name or an https:// mirror URL" in err
    assert "Nothing was changed." in err
    assert value not in err
    assert downloads == [] and execs == []
    # The update notice stays quiet about it.
    assert update_notice._lookup_latest() == ""


@pytest.mark.parametrize(
    ("value", "base"),
    [
        ("fork/defense.claw", "https://github.com/fork/defense.claw"),
        ("https://mirror.example/dc/", "https://mirror.example/dc"),
    ],
)
def test_a_good_defenseclaw_repo_is_still_accepted(
    home: Path, monkeypatch: pytest.MonkeyPatch, value: str, base: str
) -> None:
    monkeypatch.setenv(upgrade_shim.REPO_ENV, value)
    assert upgrade_shim.release_source() == base


# GAP-0583: a cascade block under a connector or a profile scope is a 1.0.10
# key inside a map of named entries. 1.0.9 refuses it as it refuses
# guardrail.cascade (GAP-0544), so a downgrade sets each one aside by its own
# dotted key (NEWER_CONFIG_SUBTREES) and keeps everything else of the entry.
_SCOPED_CASCADE = (
    "config_version: 9\n"
    "guardrail:\n"
    "  mode: action\n"
    "  connectors:\n"
    "    codex:\n"
    "      block_at: HIGH\n"
    "      cascade:\n        unknown: block\n"
    "  profiles:\n"
    "    contractors:\n"
    "      block_at: MEDIUM\n"
    "      cascade:\n        judge:\n          max_action: alert\n"
    "      connectors:\n"
    "        claudecode:\n"
    "          mode: observe\n"
    "          cascade:\n            unknown: confirm\n"
)


def test_downgrade_to_1_0_9_sets_aside_every_scoped_cascade(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    (home / "config.yaml").write_text(_SCOPED_CASCADE, encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    assert len(execs) == 1
    guardrail = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))["guardrail"]
    assert guardrail["connectors"] == {"codex": {"block_at": "HIGH"}}
    profile = guardrail["profiles"]["contractors"]
    assert profile == {"block_at": "MEDIUM", "connectors": {"claudecode": {"mode": "observe"}}}
    record = json.loads(_set_aside(home).read_text(encoding="utf-8"))
    assert record["for"] == "1.0.9"
    assert record["keys"] == {
        "guardrail.connectors.codex.cascade": {"unknown": "block"},
        "guardrail.profiles.contractors.cascade": {"judge": {"max_action": "alert"}},
        "guardrail.profiles.contractors.connectors.claudecode.cascade": {"unknown": "confirm"},
    }


def test_downgrade_to_1_0_10_keeps_the_scoped_cascades(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.11")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.10")))
    path = home / "config.yaml"
    path.write_text(_SCOPED_CASCADE, encoding="utf-8")

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0
    assert len(execs) == 1
    assert path.read_text(encoding="utf-8") == _SCOPED_CASCADE
    assert not _set_aside(home).exists()


def _schema_key_paths_with_maps(schema: dict) -> set[str]:
    """Schema paths, including keys inside named maps (*) and list items ([])."""

    defs = schema.get("$defs", {})
    out: set[str] = set()

    def walk(node: object, prefix: str, refs: tuple[str, ...]) -> None:
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/") and ref.count("/") == 2:
            name = ref.rsplit("/", 1)[-1]
            if name not in refs:
                walk(defs.get(name), prefix, (*refs, name))
        for keyword in ("allOf", "anyOf", "oneOf"):
            for branch in node.get(keyword, []):
                walk(branch, prefix, refs)
        for key, child in node.get("properties", {}).items():
            dotted = f"{prefix}.{key}" if prefix else key
            out.add(dotted)
            walk(child, dotted, refs)
        if prefix:
            walk(node.get("items"), f"{prefix}[]", refs)
        entries = [node.get("additionalProperties"), *node.get("patternProperties", {}).values()]
        for child in entries:
            if isinstance(child, dict) and prefix:
                walk(child, f"{prefix}.*", refs)

    walk(schema, "", ())
    return out


def _shim_keys() -> tuple[tuple[str, tuple[int, int, int]], ...]:
    return (
        *upgrade_shim.NEWER_CONFIG_KEYS,
        *upgrade_shim.NEWER_CONFIG_SUBTREES,
        *upgrade_shim.NEWER_ITEM_KEYS,
        *upgrade_shim.NEWER_CONFIG_REFUSAL_KEYS,
    )


def _covered_by_newer_keys(path: str, older: tuple[int, int, int] = (1, 0, 9)) -> bool:
    """A registered entry newer than ``older`` is the path or a block above it."""
    parts = path.replace("[]", ".[]").split(".")
    for dotted, since in _shim_keys():
        if since <= older:
            continue
        pattern = dotted.replace("[]", ".[]").split(".")
        if len(parts) >= len(pattern) and all(p == k or (p == "*" and k != "[]") for p, k in zip(pattern, parts)):
            return True
    return False


def test_every_scoped_key_new_since_1_0_9_is_set_aside_on_a_downgrade() -> None:
    # The GAP-0544 guard reads properties only, so a key inside a map of named
    # entries (guardrail.connectors.<c>, guardrail.profiles.<p>) passed it
    # unseen (GAP-0583). This walks the maps too, on the frozen 1.0.9 schema
    # and on this release's.
    old = _schema_key_paths_with_maps(json.loads(_SCHEMA_1_0_9.read_text(encoding="utf-8")))
    new = _schema_key_paths_with_maps(
        json.loads((_REPO_ROOT / "schemas" / "config" / "v8" / "defenseclaw-config.schema.json").read_text(encoding="utf-8"))
    )
    assert "guardrail.connectors.*.block_at" in old
    assert "guardrail.profiles.*.connectors.*.cascade" in new
    missing = sorted(p for p in new - old if not _covered_by_newer_keys(p))
    assert missing == [], f"add these to upgrade_shim.NEWER_CONFIG_KEYS or NEWER_CONFIG_SUBTREES: {missing}"


def test_every_key_new_since_1_0_10_is_guarded_on_a_downgrade_to_1_0_10() -> None:
    # GAP-2035: the 1.0.9 guards pass a key this release adds under a block
    # 1.0.10 already has (substrate.bundles.oci under substrate, 1.0.10), but
    # a downgrade to 1.0.10 kept it and 1.0.10 refuses config.yaml. Every key
    # of this release's schema that the frozen 1.0.10 schema lacks needs an
    # entry newer than 1.0.10.
    old = _schema_key_paths_with_maps(json.loads(_SCHEMA_1_0_10.read_text(encoding="utf-8")))
    new = _schema_key_paths_with_maps(
        json.loads((_REPO_ROOT / "schemas" / "config" / "v8" / "defenseclaw-config.schema.json").read_text(encoding="utf-8"))
    )
    assert "substrate.enabled" in old and "ai_discovery.include_skill_manifests" not in old
    assert "observability.pricing.models[].input_per_mtok" in old
    missing = sorted(p for p in new - old if not _covered_by_newer_keys(p, (1, 0, 10)))
    assert missing == [], f"register these as newer than 1.0.10 in upgrade_shim: {missing}"


@pytest.mark.parametrize("target", [(1, 0, 10), (1, 0, 11), (1, 0, 12)])
@pytest.mark.parametrize("threshold", [None, 0])
def test_downgrade_sets_aside_explicit_tool_result_settings(threshold: float | None, target: tuple[int, int, int]) -> None:
    config = {"guardrail": {"detection_strategy_tool_result": "", "semantic_tool_result_threshold": threshold}}
    assert upgrade_shim.newer_config_values(config, target) == {
        "guardrail.detection_strategy_tool_result": "",
        "guardrail.semantic_tool_result_threshold": threshold,
    }
    assert upgrade_shim.newer_config_values({"guardrail": {}}, target) == {}
    assert upgrade_shim.newer_config_values(config, (1, 0, 13)) == {}


def test_downgrade_below_1_0_15_sets_steering_aside_at_every_scope() -> None:
    steering = [{"id": "STEER-X", "instead": "Ask the user which files to remove first."}]
    config = {
        "guardrail": {
            "rules": {"steering_enabled": False, "disable": ["CMD-SUDO"]},
            "connectors": {"codex": {"rules": {"steering": steering}}},
            "profiles": {"eng": {"connectors": {"codex": {"rules": {"steering_enabled": True}}}}},
        },
        "application_protection": {"connectors": {"bedrock": {"guardrail": {"rules": {"steering_enabled": True}}}}},
    }
    assert upgrade_shim.newer_config_values(config, (1, 0, 14)) == {
        "guardrail.rules.steering_enabled": False,
        "guardrail.connectors.codex.rules.steering": steering,
        "guardrail.profiles.eng.connectors.codex.rules.steering_enabled": True,
        "application_protection.connectors.bedrock.guardrail.rules.steering_enabled": True,
    }
    assert upgrade_shim.newer_config_values(config, (1, 0, 15)) == {}


def test_the_managed_floor_check_lists_the_keys_the_shim_guards() -> None:
    # GAP-2035: a managed package downgrade cannot set keys aside (the config
    # is the administrator's); floor-check refuses it before any file is
    # replaced, from its own copy of these lists (internal/cli).
    src = (_REPO_ROOT / "internal" / "cli" / "enterprise_bundle_floor_config.go").read_text(encoding="utf-8")
    go = sorted(
        (key, (int(a), int(b), int(c)))
        for key, a, b, c in re.findall(r'\{"([^"]+)", \[3\]int\{(\d+), (\d+), (\d+)\}\}', src)
    )
    shim = sorted(_shim_keys())
    assert len(go) > 60 and go == shim


def test_the_scoped_downgrade_guard_fails_on_an_uncovered_scoped_key() -> None:
    assert not _covered_by_newer_keys("guardrail.profiles.*.brand_new_switch")
    assert _covered_by_newer_keys("guardrail.profiles.*.connectors.*.cascade.unknown")
    assert _covered_by_newer_keys("guardrail.cascade.admin.locked")


# rel-1-0-10 GAP-0602: a downgrade to a release without route-only puts the
# agent model settings back first (asked, gateway stopped), or refuses with
# the command that does it; a rollback leaves it to the saved installer's
# prepare-rollback step, which runs after its prompt with the gateway stopped.
_CLAUDE_ROUTED = '{"env": {"ANTHROPIC_BEDROCK_BASE_URL": "http://127.0.0.1:18970/r/claudecode", "ANTHROPIC_CUSTOM_HEADERS": "X-DC-Route-Auth: dcr1-x", "CLAUDE_CODE_SKIP_BEDROCK_AUTH": "1"}}'
_CLAUDE_DIRECT = '{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}'


def _routed_claude() -> Path:
    settings = Path(os.environ["CLAUDE_CONFIG_DIR"]) / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(_CLAUDE_ROUTED, encoding="utf-8")
    return settings


def _fake_gateway(
    monkeypatch: pytest.MonkeyPatch, settings: Path, *, restores: bool, running: bool = True
) -> list[list[str]]:
    calls: list[list[str]] = []

    def call(argv: list[str], **_kw: object) -> int:
        calls.append(list(argv[1:]))
        if argv[1:3] == ["connector", "route-restore"] and restores:
            settings.write_text(_CLAUDE_DIRECT, encoding="utf-8")
        return 0

    monkeypatch.setattr(upgrade_shim.subprocess, "call", call)
    monkeypatch.setattr(upgrade_shim, "_gateway_running", lambda _home: running)
    return calls


def _downgrade_to_1_0_9(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rc: int = 0) -> list[list[str]]:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.10")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.9")))
    waited: list[list[str]] = []
    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", lambda argv: waited.append(list(argv)) or rc)
    return waited


def test_downgrade_puts_the_route_only_settings_back_with_the_gateway_stopped(
    home: Path,
    tmp_path: Path,
    execs: list[list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=True)
    waited = _downgrade_to_1_0_9(tmp_path, monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0

    # Stopped before the restore, started again (the 1.0.9 gateway) after:
    # the older installer saw no gateway running and starts none.
    assert calls == [["stop"], ["connector", "route-restore", "--all"], ["start"]]
    assert "/r/claudecode" not in settings.read_text(encoding="utf-8")
    assert len(waited) == 1 and "--yes" in waited[0] and execs == []
    assert "Put back the claudecode model settings" in capsys.readouterr().out


def test_a_failed_downgrade_starts_the_gateway_again(
    home: Path, tmp_path: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=True)
    _downgrade_to_1_0_9(tmp_path, monkeypatch, rc=3)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 3

    assert calls[-1] == ["start"]


def test_downgrade_refuses_when_the_route_only_settings_stay(
    home: Path,
    tmp_path: Path,
    execs: list[list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=False)
    waited = _downgrade_to_1_0_9(tmp_path, monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 1

    assert waited == [] and execs == []
    assert calls[-1] == ["start"]
    err = capsys.readouterr().err
    assert "defenseclaw routing disable --connector claudecode" in err and "401" in err and "Nothing was changed" in err


def test_a_downgrade_whose_installer_cannot_start_starts_the_gateway_again(
    home: Path, tmp_path: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=True)
    _downgrade_to_1_0_9(tmp_path, monkeypatch)

    def broken(argv: list[str]) -> int:
        raise upgrade_shim.ShimError("could not run bash")

    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", broken)
    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 1
    assert calls[-1] == ["start"]


def test_a_downgrade_with_the_gateway_stopped_leaves_it_stopped(
    home: Path, tmp_path: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=True, running=False)
    _downgrade_to_1_0_9(tmp_path, monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9", "--yes"]) == 0
    assert calls == [["connector", "route-restore", "--all"]]


def test_downgrade_without_yes_and_no_terminal_changes_nothing(
    home: Path,
    tmp_path: Path,
    execs: list[list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=True)
    _downgrade_to_1_0_9(tmp_path, monkeypatch)
    monkeypatch.setattr(upgrade_shim.sys.stdin, "isatty", lambda: False, raising=False)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.9"]) == 1

    assert calls == [] and execs == []
    assert "/r/claudecode" in settings.read_text(encoding="utf-8")
    assert "--yes" in capsys.readouterr().err


def test_rollback_leaves_the_route_only_settings_to_the_installer(
    home: Path, execs: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    saved = home / "installer" / "install.sh"
    saved.parent.mkdir()
    saved.write_text("#!/bin/bash\n", encoding="utf-8")
    _record(home, saved)
    settings = _routed_claude()
    calls = _fake_gateway(monkeypatch, settings, restores=True)

    assert upgrade_shim.run(["rollback", "--yes"]) == 0

    # Nothing changes before the installer's own prompt.
    assert calls == [] and execs[0][2:] == ["--rollback", "--yes"]


def test_codex_route_render_is_found(home: Path) -> None:
    codex = Path(os.environ["CODEX_HOME"])
    codex.mkdir(parents=True)
    assert upgrade_shim._route_only_rendered() == []
    (codex / "config.toml").write_text('model_provider = "defenseclaw_route"\n', encoding="utf-8")
    assert upgrade_shim._route_only_rendered() == ["codex"]


# GAP-1077: the downgrade of a release that seeded new rule packs. The older
# release's migrate keeps a pack whose files it does not know as the user's edit
# (guardrail_profiles.refresh_stock_profiles of 1.0.10), so it ran with the
# packs of this release. The check below is that keep check; it cannot change,
# so this release's downgrade puts the target's own packs in place first.
def _older_release_keeps(pack: Path, shipped: Path, known: set[str]) -> bool:
    from defenseclaw.guardrail_profiles import profile_digest

    current = profile_digest(pack)
    return current != profile_digest(shipped) and current not in known


def _rule_pack_downgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: Path, *, wheel: bool = True):
    """A 1.0.11 install with unedited seeded packs, and a 1.0.10 release dir with its own packs."""

    from defenseclaw.paths import bundled_guardrail_profiles_dir

    monkeypatch.setattr("defenseclaw.__version__", "1.0.11")
    bundled = bundled_guardrail_profiles_dir()
    assert bundled is not None
    guardrail = home / "policies" / "guardrail"
    shipped_1010 = tmp_path / "shipped-1.0.10"
    for name in ("default", "strict"):
        shutil.copytree(bundled / name, guardrail / name)
        shutil.copytree(bundled / name, shipped_1010 / name)
        older = shipped_1010 / name / "rules" / "c2.yaml"
        older.write_text(older.read_text(encoding="utf-8") + "\n# shipped by 1.0.10\n", encoding="utf-8")
    (home / "config.yaml").write_text("config_version: 9\n", encoding="utf-8")
    release = _release_dir(tmp_path, "1.0.10")
    if wheel:
        import zipfile

        name = "defenseclaw-1.0.10-py3-none-any.whl"
        with zipfile.ZipFile(release / name, "w") as archive:
            archive.writestr("defenseclaw/__init__.py", "")
            for path in sorted(shipped_1010.rglob("*")):
                if path.is_file():
                    archive.write(path, "defenseclaw/_data/policies/guardrail/" + path.relative_to(shipped_1010).as_posix())
        digest = hashlib.sha256((release / name).read_bytes()).hexdigest()
        with open(release / "checksums.txt", "a", encoding="utf-8") as stream:
            stream.write(f"{digest}  {name}\n")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(release))
    return guardrail, shipped_1010


def test_a_downgrade_puts_the_older_releases_rule_packs_in_place_of_the_unedited_ones(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, shipped = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    known_1010 = {profile_digest(shipped / "default"), profile_digest(shipped / "strict")}
    # Before the downgrade, the older release's keep check reads this release's packs as edited.
    assert _older_release_keeps(guardrail / "default", shipped / "default", known_1010)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    for name in ("default", "strict"):
        assert profile_digest(guardrail / name) == profile_digest(shipped / name)
        assert not _older_release_keeps(guardrail / name, shipped / name, known_1010)
    # The copies it replaced are kept.
    assert len(list((home / "backups").glob("guardrail-profiles-*/default"))) == 1
    assert "Rule packs default, strict are DefenseClaw 1.0.10's again" in capsys.readouterr().out
    assert len(execs) == 1


def test_a_downgrade_keeps_a_rule_pack_the_user_edited(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, shipped = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    edited = guardrail / "default" / "rules" / "c2.yaml"
    edited.write_text(edited.read_text(encoding="utf-8") + "# my own rule\n", encoding="utf-8")
    mine = edited.read_bytes()

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert edited.read_bytes() == mine
    # The other pack was not edited and is the older release's.
    assert profile_digest(guardrail / "strict") == profile_digest(shipped / "strict")
    assert "Kept your edited rules/c2.yaml in rule pack default" in capsys.readouterr().out


def test_a_downgrade_goes_on_when_the_older_releases_rule_packs_cannot_be_read(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home, wheel=False)
    before = profile_digest(guardrail / "default")

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert profile_digest(guardrail / "default") == before
    assert "Could not put the rule packs of DefenseClaw 1.0.10 in place" in capsys.readouterr().out
    assert len(execs) == 1


def test_a_downgrade_with_no_seeded_rule_packs_fetches_no_wheel(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.11")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.10")))
    monkeypatch.setattr(upgrade_shim, "_download", lambda *a: pytest.fail("no rule pack is seeded: nothing to fetch"))

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0
    assert len(execs) == 1


def test_a_wheel_rule_pack_path_outside_its_folder_is_refused(tmp_path: Path) -> None:
    import zipfile

    wheel = tmp_path / "bad.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("defenseclaw/_data/policies/guardrail/../../../../escape.txt", "x")
    with pytest.raises(upgrade_shim.ShimError, match="outside its folder"):
        upgrade_shim._extract_rule_packs(str(wheel), str(tmp_path / "out"))
    assert not (tmp_path / "escape.txt").exists()


# GAP-1081: the same swap on Windows, whose downgrade runs the saved installer
# and so never fetched checksums.txt; and the failures around it.
def _serve_release(monkeypatch: pytest.MonkeyPatch, release: Path) -> list[str]:
    """Answer ``_download`` from a release folder; returns the file names asked for."""

    asked: list[str] = []

    def download(url: str, destination: str) -> None:
        name = url.rsplit("/", 1)[-1]
        asked.append(name)
        if not (release / name).is_file():
            raise upgrade_shim.ShimError(f"could not download {url}")
        shutil.copyfile(release / name, destination)

    monkeypatch.setattr(upgrade_shim, "_download", download)
    return asked


def _windows_downgrade(monkeypatch: pytest.MonkeyPatch, installer_rc: int = 0) -> list[list[str]]:
    """A Windows downgrade with the saved-installer staging and the installer window faked."""

    def stage(saved: str, installer: str) -> None:
        Path(installer).write_text('$DcVersion = "1.0.11"\n', encoding="utf-8")

    ran: list[list[str]] = []

    def run_installer(path: str, args: list[str], workdir: str, **kwargs: object) -> int:
        ran.append(args)
        shutil.rmtree(workdir, ignore_errors=True)
        return installer_rc

    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setattr(upgrade_shim, "_copy_windows_saved_installer", stage)
    monkeypatch.setattr(upgrade_shim, "_check_saved_installer", lambda *a, **k: None)
    monkeypatch.setattr(upgrade_shim, "_check_installer_version", lambda *a, **k: None)
    monkeypatch.setattr(upgrade_shim, "_run_installer", run_installer)
    return ran


def test_a_windows_downgrade_fetches_and_checks_checksums_before_it_swaps_the_rule_packs(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, shipped = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    asked = _serve_release(monkeypatch, tmp_path / "release-1.0.10")
    verified: list[str] = []
    monkeypatch.setattr(upgrade_shim, "_verify_release_signature", lambda *a: verified.append(a[2] or "download"))
    ran = _windows_downgrade(monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert asked == ["checksums.txt", "defenseclaw-1.0.10-py3-none-any.whl"]
    assert verified == ["download"]
    for name in ("default", "strict"):
        assert profile_digest(guardrail / name) == profile_digest(shipped / name)
    assert "Rule packs default, strict are DefenseClaw 1.0.10's again" in capsys.readouterr().out
    assert len(ran) == 1


def test_a_windows_downgrade_keeps_the_rule_packs_when_the_wheel_is_not_in_checksums(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    release = tmp_path / "release-1.0.10"
    (release / "checksums.txt").write_text(f"{'2' * 64}  defenseclaw-1.0.10-py3-none-any.whl\n", encoding="utf-8")
    _serve_release(monkeypatch, release)
    before = profile_digest(guardrail / "default")
    ran = _windows_downgrade(monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert profile_digest(guardrail / "default") == before
    assert "does not match checksums.txt" in capsys.readouterr().out
    assert len(ran) == 1


def test_a_windows_downgrade_whose_signature_does_not_verify_swaps_nothing(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    asked = _serve_release(monkeypatch, tmp_path / "release-1.0.10")

    def refuse(*args: object) -> None:
        raise upgrade_shim.ShimError("the release signature on checksums.txt did not verify")

    monkeypatch.setattr(upgrade_shim, "_verify_release_signature", refuse)
    before = profile_digest(guardrail / "default")
    _windows_downgrade(monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert asked == ["checksums.txt"]  # the wheel is never fetched
    assert profile_digest(guardrail / "default") == before
    assert "did not verify" in capsys.readouterr().out


@pytest.mark.parametrize("platform", ["posix", "nt"])
def test_a_downgrade_whose_installer_fails_puts_this_releases_rule_packs_back(
    home: Path,
    execs: list[list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    before = {name: profile_digest(guardrail / name) for name in ("default", "strict")}
    if platform == "nt":
        monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
        _serve_release(monkeypatch, tmp_path / "release-1.0.10")
        _windows_downgrade(monkeypatch, installer_rc=1)
    else:
        monkeypatch.setattr(upgrade_shim, "_wait_for_installer", lambda argv: 1)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 1

    # Swapped for the installer, then put back: this release's own packs, byte for byte.
    assert {name: profile_digest(guardrail / name) for name in before} == before
    assert "The downgrade did not finish: rule packs default, strict are this release's again" in capsys.readouterr().out
    assert list((home / "backups").glob("guardrail-profiles-*")) == []


def test_a_downgrade_the_user_cancels_at_the_installer_puts_the_rule_packs_back_and_keeps_an_edit(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    edited = guardrail / "default" / "rules" / "c2.yaml"
    edited.write_text(edited.read_text(encoding="utf-8") + "# my own rule\n", encoding="utf-8")
    mine = edited.read_bytes()
    strict = profile_digest(guardrail / "strict")
    monkeypatch.setattr(upgrade_shim, "_wait_for_installer", lambda argv: 1)  # "n" at the installer prompt

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 1

    assert edited.read_bytes() == mine
    assert profile_digest(guardrail / "strict") == strict


def test_a_downgrade_with_an_unknown_installer_outcome_leaves_the_rule_packs_alone(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, shipped = _rule_pack_downgrade(tmp_path, monkeypatch, home)

    def unknown(*args: object, **kwargs: object) -> int:
        raise upgrade_shim.ShimOutcomeUnknownError("the installer is still running")

    monkeypatch.setattr(upgrade_shim, "_run_installer", unknown)

    with pytest.raises(upgrade_shim.ShimOutcomeUnknownError):
        upgrade_shim._upgrade("1.0.10", yes=True)

    # The installer may be running and may have changed things: its packs stay.
    assert profile_digest(guardrail / "default") == profile_digest(shipped / "default")


def test_ctrl_c_during_the_wheel_download_starts_the_stopped_gateway_again(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _rule_pack_downgrade(tmp_path, monkeypatch, home)
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    monkeypatch.setattr(upgrade_shim, "_fetch_installer", lambda *a: str(tmp_path / "install.sh"))
    monkeypatch.setattr(upgrade_shim, "_release_route_only", lambda *a, **k: (True, True))
    monkeypatch.setattr(upgrade_shim, "_set_aside_newer_keys", lambda version: None)
    started: list[str] = []
    monkeypatch.setattr(upgrade_shim, "_start_gateway_again", started.append)

    def interrupted(url: str, destination: str) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(upgrade_shim, "_download", interrupted)

    with pytest.raises(KeyboardInterrupt):
        upgrade_shim._upgrade("1.0.10", yes=True)

    assert started == ["this release's"]
    assert execs == []
    assert list((tmp_path / "tmp").iterdir()) == []  # the staging folder is gone


def test_ctrl_c_part_way_through_the_rule_pack_swap_puts_the_swapped_packs_back(
    home: Path, execs: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from defenseclaw import guardrail_profiles
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    before = {name: profile_digest(guardrail / name) for name in ("default", "strict")}
    swap = guardrail_profiles._swap_in
    calls: list[str] = []

    def second_one_is_interrupted(source: Path, dst: Path, backup: Path) -> None:
        if calls:
            raise KeyboardInterrupt
        calls.append(dst.name)
        swap(source, dst, backup)

    monkeypatch.setattr(guardrail_profiles, "_swap_in", second_one_is_interrupted)

    with pytest.raises(KeyboardInterrupt):
        upgrade_shim._upgrade("1.0.10", yes=True)

    assert {name: profile_digest(guardrail / name) for name in before} == before
    assert execs == []


def test_a_windows_downgrade_whose_installer_ended_with_an_error_puts_the_rule_packs_back(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    before = {name: profile_digest(guardrail / name) for name in ("default", "strict")}
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    _serve_release(monkeypatch, tmp_path / "release-1.0.10")
    _windows_downgrade(monkeypatch)

    def ended(*args: object, **kwargs: object) -> int:
        # What _run_installer raises when the installer window closed with exit code 1 before it opened its log.
        error = upgrade_shim.ShimOutcomeUnknownError("the installer ended with exit code 1 before it opened its log")
        error.installer_ended = True
        raise error

    monkeypatch.setattr(upgrade_shim, "_run_installer", ended)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 1

    assert {name: profile_digest(guardrail / name) for name in before} == before
    assert "rule packs default, strict are this release's again" in capsys.readouterr().out


# GAP-1084: the saved installer of a Windows downgrade checks that no DefenseClaw
# program runs from the venv before it opens a log, and the shim is such a
# program, so a shim that waits for the log deadlocks with it. The shim starts
# the installer, hands the rule packs and the recovery copy to a watcher outside
# the venv, and ends.
def _windows_downgrade_launch(monkeypatch: pytest.MonkeyPatch, *, popen_error: bool = False):
    """A Windows downgrade with the installer window and the watcher faked, and the log wait booby-trapped."""

    def stage(saved: str, installer: str) -> None:
        Path(installer).write_text('$DcVersion = "1.0.11"\n', encoding="utf-8")

    started: list[list[str]] = []
    watched: list[tuple[int, tuple[str, str] | None, str | None]] = []

    def popen(argv: list[str], **kwargs: object) -> types.SimpleNamespace:
        if popen_error:
            raise OSError("no such file")
        started.append(argv)
        return _child(lambda: None)

    def waited(*args: object, **kwargs: object) -> tuple[bool, int | None]:
        raise AssertionError("the shim waited for the installer's log from inside the venv")

    def watch(powershell: str, pid: int, recovery: tuple[str, str] | None, env: dict[str, str], packs: str | None = None):
        watched.append((pid, recovery, packs))
        return object()

    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setattr(upgrade_shim, "_copy_windows_saved_installer", stage)
    monkeypatch.setattr(upgrade_shim, "_check_saved_installer", lambda *a, **k: None)
    monkeypatch.setattr(upgrade_shim, "_check_installer_version", lambda *a, **k: None)
    monkeypatch.setattr(upgrade_shim, "_windows_terminal_without_desktop", lambda: False)
    monkeypatch.setattr(upgrade_shim.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(upgrade_shim, "_await_installer_log", waited)
    monkeypatch.setattr(upgrade_shim, "_watch_recovery_copy", watch)
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)
    return started, watched


def test_a_windows_downgrade_ends_after_starting_the_installer_and_does_not_wait_for_its_log(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, shipped = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    _serve_release(monkeypatch, tmp_path / "release-1.0.10")
    started, watched = _windows_downgrade_launch(monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert len(started) == 1 and started[0][-3:-1] == ["-Yes", "-Version"]
    # The packs stay swapped: the watcher, not this process, puts them back if the installer fails.
    for name in ("default", "strict"):
        assert profile_digest(guardrail / name) == profile_digest(shipped / name)
    assert len(watched) == 1
    pid, recovery, packs = watched[0]
    assert pid == _INSTALLER_PID and recovery is not None and packs is not None
    spec = json.loads(packs)
    assert spec["dir"] == str(guardrail) and sorted(spec["packs"]) == ["default", "strict"]
    assert spec["packs"]["default"] == profile_digest(guardrail / "default")
    assert Path(spec["backup"]).parent == home / "backups" and Path(spec["backup"], "default").is_dir()
    out = capsys.readouterr().out
    # GAP-1011: started is not running, and no log was seen.
    assert "was started in a new window" in out and "has not reported a result yet" in out
    assert "continues in a new window" not in out and "Its log is saved" not in out
    assert "If it fails, this release's rule packs are put back" in out
    upgrade_shim._drop_recovery_copy(recovery)


def test_a_windows_downgrade_without_swapped_packs_still_does_not_wait_for_the_log(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("defenseclaw.__version__", "1.0.11")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(_release_dir(tmp_path, "1.0.10")))
    started, watched = _windows_downgrade_launch(monkeypatch)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 0

    assert len(started) == 1 and len(watched) == 1 and watched[0][2] is None
    upgrade_shim._drop_recovery_copy(watched[0][1])


def test_a_windows_upgrade_still_waits_for_the_installer_to_open_its_log(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The upgrade installer opens its log before its in-use check, so GAP-1011's wait stays.
    monkeypatch.setattr("defenseclaw.__version__", "1.0.0")
    release = tmp_path / "release"
    release.mkdir()
    script = '$DcVersion = "1.0.1"\n'
    (release / "install.ps1").write_bytes(script.encode())
    (release / "checksums.txt").write_text(f"{hashlib.sha256(script.encode()).hexdigest()}  install.ps1\n", encoding="utf-8")
    monkeypatch.setenv(upgrade_shim.LOCAL_DIR_ENV, str(release))
    monkeypatch.setattr(upgrade_shim.os, "name", "nt")
    monkeypatch.setattr(upgrade_shim, "_windows_terminal_without_desktop", lambda: False)
    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", lambda *a, **k: _child(lambda: None))
    waits: list[int] = []

    def waited(
        proc: types.SimpleNamespace, logs: str, known: dict[str, int], handed_off: object = None
    ) -> tuple[bool, int | None]:
        waits.append(proc.pid)
        return True, None

    monkeypatch.setattr(upgrade_shim, "_await_installer_log", waited)

    assert upgrade_shim.run(["upgrade", "--yes"]) == 0
    assert waits == [_INSTALLER_PID]


def test_a_windows_downgrade_whose_installer_cannot_start_puts_the_rule_packs_back(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    before = {name: profile_digest(guardrail / name) for name in ("default", "strict")}
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    _serve_release(monkeypatch, tmp_path / "release-1.0.10")
    _, watched = _windows_downgrade_launch(monkeypatch, popen_error=True)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 1

    assert watched == []
    assert {name: profile_digest(guardrail / name) for name in before} == before


def test_a_windows_downgrade_over_ssh_still_refuses_and_puts_the_rule_packs_back(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GAP-1993 stays: no desktop, no installer window; nothing started, nothing left swapped.
    from defenseclaw.guardrail_profiles import profile_digest

    guardrail, _ = _rule_pack_downgrade(tmp_path, monkeypatch, home)
    before = {name: profile_digest(guardrail / name) for name in ("default", "strict")}
    monkeypatch.delenv(upgrade_shim.LOCAL_DIR_ENV)
    _serve_release(monkeypatch, tmp_path / "release-1.0.10")
    started, watched = _windows_downgrade_launch(monkeypatch)
    monkeypatch.setattr(upgrade_shim, "_windows_terminal_without_desktop", lambda: True)

    assert upgrade_shim.run(["upgrade", "--version", "1.0.10", "--yes"]) == 1

    assert started == [] and watched == []
    assert {name: profile_digest(guardrail / name) for name in before} == before
    assert "no desktop" in capsys.readouterr().err


def test_the_watcher_gets_the_packs_without_a_recovery_copy_and_neither_name_leaks_from_the_environment(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launches: list[dict[str, str]] = []

    def popen(argv: list[str], **kwargs: object) -> object:
        launches.append(kwargs["env"])  # type: ignore[arg-type]
        return object()

    monkeypatch.setattr(upgrade_shim.subprocess, "Popen", popen)
    spec = json.dumps({"dir": "d", "backup": "b", "packs": {"default": "0" * 64}})

    assert _REAL_WATCH_RECOVERY_COPY("powershell.exe", 7, None, {}, None) is None
    _REAL_WATCH_RECOVERY_COPY("powershell.exe", 7, None, {"DC_WATCH_DIR": "x", "DC_WATCH_PACKS": "y"}, spec)

    assert launches[0]["DC_WATCH_PACKS"] == spec and "DC_WATCH_DIR" not in launches[0]
    assert '"' not in upgrade_shim._RECOVERY_WATCHER  # one -Command argument, no quoting to get wrong


@pytest.mark.skipif(sys.platform != "win32", reason="runs the Windows PowerShell watcher")
def test_recovery_watcher_puts_the_packs_back_after_a_failure_and_leaves_an_edited_pack_alone(
    home: Path, tmp_path: Path
) -> None:
    from defenseclaw.guardrail_profiles import profile_digest

    powershell = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}

    def swapped_packs(label: str) -> tuple[Path, Path, str]:
        guardrail = tmp_path / label / "policies" / "guardrail"
        backup = tmp_path / label / "backups" / "guardrail-profiles-1"
        for name in ("default", "strict"):
            (backup / name / "rules").mkdir(parents=True)
            (backup / name / "rules" / "c2.yaml").write_text(f"{name} of this release\n", encoding="utf-8")
            (guardrail / name / "rules").mkdir(parents=True)
            (guardrail / name / "rules" / "c2.yaml").write_text(f"{name} of the older release\n", encoding="utf-8")
            (guardrail / name / "rules" / "ünï.yaml").write_text("x\n", encoding="utf-8")
            (guardrail / name / ".hidden").write_text("ignored\n", encoding="utf-8")
        spec = json.dumps(
            {"dir": str(guardrail), "backup": str(backup), "packs": {n: profile_digest(guardrail / n) for n in ("default", "strict")}}
        )
        return guardrail, backup, spec

    def watch(code: int, spec: str) -> int:
        installer = subprocess.Popen([powershell, "-NoProfile", "-Command", f"Start-Sleep -Seconds 3; exit {code}"])  # noqa: S603
        watcher = _REAL_WATCH_RECOVERY_COPY(powershell, installer.pid, None, env, spec)
        assert watcher is not None
        return watcher.wait(timeout=90)

    failed, failed_backup, spec = swapped_packs("failed")
    assert watch(7, spec) == 4
    for name in ("default", "strict"):
        assert (failed / name / "rules" / "c2.yaml").read_text(encoding="utf-8") == f"{name} of this release\n"
    assert not failed_backup.exists()  # every backup left it

    edited, edited_backup, spec = swapped_packs("edited")
    (edited / "default" / "rules" / "c2.yaml").write_text("my own rule\n", encoding="utf-8")
    assert watch(1, spec) == 4
    assert (edited / "default" / "rules" / "c2.yaml").read_text(encoding="utf-8") == "my own rule\n"
    assert (edited / "strict" / "rules" / "c2.yaml").read_text(encoding="utf-8") == "strict of this release\n"
    assert (edited_backup / "default").is_dir()  # the left-alone pack's backup is kept

    done, done_backup, spec = swapped_packs("done")
    assert watch(0, spec) == 0
    assert (done / "default" / "rules" / "c2.yaml").read_text(encoding="utf-8") == "default of the older release\n"
    assert (done_backup / "default").is_dir()


@pytest.mark.parametrize("target", [(1, 0, 9), (1, 0, 10), (1, 0, 11), (1, 0, 12), (1, 0, 13)])
@pytest.mark.parametrize("interval", [0, 300])
def test_downgrade_sets_aside_endpoint_config_poll_interval(target: tuple[int, int, int], interval: int) -> None:
    config = {"cisco_ai_defense": {"endpoint": "https://inspect.example.cisco.com", "config_poll_interval_seconds": interval}}
    assert upgrade_shim.newer_config_values(config, target) == {"cisco_ai_defense.config_poll_interval_seconds": interval}
    assert upgrade_shim.newer_config_values(config, (1, 0, 14)) == {}



@pytest.mark.parametrize("operation", ["set-aside", "restore"])
def test_poll_interval_downgrade_preserves_concurrent_config_edit(
    home: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    from defenseclaw import config_writer, migrations

    path = home / "config.yaml"
    bootstrap = "config_version: 9\ncisco_ai_defense:\n  endpoint: https://inspect.example.cisco.com\n"
    initial = bootstrap + ("  config_poll_interval_seconds: 300\n" if operation == "set-aside" else "")
    latest = bootstrap + "  config_poll_interval_seconds: 0\n"
    path.write_bytes(initial.encode("utf-8"))
    held = _set_aside(home)
    record = {"version": 1, "for": "1.0.13", "keys": {upgrade_shim.ENDPOINT_CONFIG_POLL_INTERVAL_KEY: 300}}
    held.write_text(json.dumps(record), encoding="utf-8")

    original_apply = config_writer.apply

    def edit_before_apply(*args: object, **kwargs: object) -> config_writer.WriteResult:
        path.write_bytes(latest.encode("utf-8"))
        return original_apply(*args, **kwargs)

    monkeypatch.setattr(config_writer, "apply", edit_before_apply)

    if operation == "set-aside":
        with pytest.raises(upgrade_shim.ShimError, match="config.yaml changed since it was read"):
            upgrade_shim._set_aside_newer_keys("1.0.13")
    else:
        migrations._restore_set_aside_keys(str(home), str(path))

    assert path.read_bytes() == latest.encode("utf-8")
    assert json.loads(held.read_text(encoding="utf-8")) == record



def test_restore_routing_decision_preserves_concurrent_config_edit(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import yaml
    from defenseclaw import config_writer, migrations

    current = yaml.safe_load(_DECISION_AND_CLASSIFIER_CONFIG)
    decision = current["routing"]["decisions"].pop(1)
    path = home / "config.yaml"
    path.write_bytes(yaml.safe_dump(current).encode("utf-8-sig"))
    held = _set_aside(home)
    record = {"version": 1, "for": "1.0.9", "keys": {}, "decisions": [{"index": 1, "value": decision}]}
    held.write_text(json.dumps(record), encoding="utf-8")

    current["routing"]["decisions"][0]["name"] = "edited"
    latest = yaml.safe_dump(current).encode("utf-8-sig")
    original_apply = config_writer.apply

    def edit_before_apply(*args: object, **kwargs: object) -> config_writer.WriteResult:
        path.write_bytes(latest)
        return original_apply(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(config_writer, "apply", edit_before_apply)
        migrations._restore_set_aside_keys(str(home), str(path))

    assert path.read_bytes() == latest
    assert json.loads(held.read_text(encoding="utf-8")) == record

    migrations._restore_set_aside_keys(str(home), str(path))
    restored = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    assert [item["name"] for item in restored["routing"]["decisions"]] == ["edited", "codex-fast", "last"]
    assert not held.exists()


@pytest.mark.parametrize("second_operation", ["set-aside", "restore"])
@pytest.mark.parametrize("fail_first", [False, True])
def test_set_aside_record_serializes_concurrent_transactions(
    home: Path, monkeypatch: pytest.MonkeyPatch, second_operation: str, fail_first: bool
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Event, local

    from defenseclaw import config_writer, file_lock, migrations

    path = home / "config.yaml"
    path.write_text(
        "config_version: 9\ncisco_ai_defense:\n"
        "  endpoint: https://inspect.example.cisco.com\n  config_poll_interval_seconds: 300\n",
        encoding="utf-8",
    )
    held = _set_aside(home)
    first_ready, second_attempted, second_acquired = Event(), Event(), Event()
    worker = local()
    original_lock, original_apply = file_lock.locked_file_update, config_writer.apply

    @contextmanager
    def observed_lock(target: str, **kwargs: object):
        is_second = str(target) == str(held) and getattr(worker, "role", "") == "second"
        if is_second:
            second_attempted.set()
        with original_lock(target, **kwargs):
            if is_second:
                second_acquired.set()
            yield

    def paused_apply(*args: object, **kwargs: object) -> config_writer.WriteResult:
        if getattr(worker, "role", "") == "first":
            first_ready.set()  # The recovery record has been written.
            assert second_attempted.wait(5), "second transaction never attempted the record lock"
            assert not second_acquired.wait(0.1), "second transaction entered before commit/rollback"
            if fail_first:
                raise RuntimeError("injected config rejection")
        return original_apply(*args, **kwargs)

    def run(role: str) -> None:
        worker.role = role
        if role == "second" and second_operation == "restore":
            migrations._restore_set_aside_keys(str(home), str(path))
        else:
            upgrade_shim._set_aside_newer_keys("1.0.13")

    monkeypatch.setattr(file_lock, "locked_file_update", observed_lock)
    monkeypatch.setattr(config_writer, "apply", paused_apply)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(run, "first")
        assert first_ready.wait(5)
        second = pool.submit(run, "second")
        if fail_first:
            with pytest.raises(upgrade_shim.ShimError, match="injected config rejection"):
                first.result(timeout=10)
        else:
            first.result(timeout=10)
        second.result(timeout=10)

    assert second_acquired.is_set()
    current = yaml.safe_load(path.read_text(encoding="utf-8"))["cisco_ai_defense"]
    if second_operation == "set-aside":
        assert "config_poll_interval_seconds" not in current
        assert json.loads(held.read_text(encoding="utf-8"))["keys"] == {
            upgrade_shim.ENDPOINT_CONFIG_POLL_INTERVAL_KEY: 300
        }
    else:
        assert current["config_poll_interval_seconds"] == 300
        assert not held.exists()

def test_set_aside_round_trip_preserves_zero_poll_interval(home: Path) -> None:
    from defenseclaw import migrations

    path = home / "config.yaml"
    path.write_text("config_version: 9\ncisco_ai_defense:\n  config_poll_interval_seconds: 0\n", encoding="utf-8")
    held = _set_aside(home)
    upgrade_shim._set_aside_newer_keys("1.0.13")
    assert json.loads(held.read_text(encoding="utf-8"))["keys"][upgrade_shim.ENDPOINT_CONFIG_POLL_INTERVAL_KEY] == 0
    migrations._restore_set_aside_keys(str(home), str(path))
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["cisco_ai_defense"]["config_poll_interval_seconds"] == 0
    assert not held.exists()


def test_set_aside_keeps_poll_interval_when_config_rollback_fails(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from defenseclaw import config_writer

    path = home / "config.yaml"
    initial = b"config_version: 9\ncisco_ai_defense:\n  config_poll_interval_seconds: 0\n"
    path.write_bytes(initial)
    original_write = config_writer._write_durable

    def fail_restore(target: str, data: bytes, mode: int) -> None:
        if data == initial:
            raise OSError("injected restore error")
        original_write(target, data, mode)

    def fail_generation(*args: object) -> None:
        raise OSError("injected generation error")

    monkeypatch.setattr(config_writer, "_write_durable", fail_restore)
    monkeypatch.setattr(config_writer, "record_generation", fail_generation)
    def downgrade(version: str, *, yes: bool) -> int:
        upgrade_shim._set_aside_newer_keys(version)
        return 0

    monkeypatch.setattr(upgrade_shim, "_upgrade", downgrade)
    assert upgrade_shim.run(["upgrade", "--version", "1.0.13", "--yes"]) == 1
    message = capsys.readouterr().err
    assert "settings remain saved" in message
    assert "Nothing was changed" not in message
    assert "config_poll_interval_seconds" not in path.read_text(encoding="utf-8")
    assert json.loads(_set_aside(home).read_text(encoding="utf-8"))["keys"][
        upgrade_shim.ENDPOINT_CONFIG_POLL_INTERVAL_KEY
    ] == 0

def test_restore_profile_assignment_preserves_concurrent_edit(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from defenseclaw import config_writer, migrations

    path = home / "config.yaml"
    path.write_text(_assignments_config([_ENG_GROUPS]), encoding="utf-8")
    held = _set_aside(home)
    record = {"version": 1, "for": "1.0.9", "keys": {}, "assignments": [
        {"index": 0, "profile": "ci", "value": _CI_ONLY},
    ]}
    held.write_text(json.dumps(record), encoding="utf-8")
    latest = _assignments_config([_ENG_USERS])
    apply = config_writer.apply

    def edit_before_apply(*args: object, **kwargs: object) -> config_writer.WriteResult:
        path.write_text(latest, encoding="utf-8")
        return apply(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(config_writer, "apply", edit_before_apply)
        migrations._restore_set_aside_keys(str(home), str(path))

    assert path.read_text(encoding="utf-8") == latest
    assert json.loads(held.read_text(encoding="utf-8"))["assignments"] == record["assignments"]


def test_restore_fallback_advances_config_digest_after_committing(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from defenseclaw import config_writer, migrations

    path = home / "config.yaml"
    path.write_text("config_version: 9\n", encoding="utf-8")
    held = _set_aside(home)
    keys = {upgrade_shim.ENDPOINT_CONFIG_POLL_INTERVAL_KEY: 0, "ai_discovery.skill_scan": {"enabled": False}}
    held.write_text(json.dumps({"version": 1, "for": "1.0.9", "keys": keys}), encoding="utf-8")
    apply = config_writer.apply
    groups = []

    def reject_combined(changes: list[config_writer.Change], *args: object, **kwargs: object) -> config_writer.WriteResult:
        groups.append(len(changes))
        if len(changes) > 1:
            raise config_writer.ConfigWriteError("injected combined write rejection")
        return apply(changes, *args, **kwargs)

    monkeypatch.setattr(config_writer, "apply", reject_combined)
    migrations._restore_set_aside_keys(str(home), str(path))
    assert groups == [2, 1, 1]
    restored = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert restored["cisco_ai_defense"]["config_poll_interval_seconds"] == 0
    assert restored["ai_discovery"]["skill_scan"]["enabled"] is False
    assert not held.exists()
