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

from __future__ import annotations

import builtins
import hashlib
import json
import os
import plistlib
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from defenseclaw import file_permissions
from defenseclaw.config import PerConnectorGuardrailConfig, default_config
from defenseclaw.inventory import agent_discovery as ad

from tests.permissions import grant_everyone, set_known_windows_directory_acl


def _signal(name: str, installed: bool = False) -> ad.AgentSignal:
    return ad.AgentSignal(
        name=name,
        installed=installed,
        config_path=f"/tmp/{name}.config" if installed else "",
        binary_path="",
        version="",
        error="",
        configured=installed,
    )


def _discovery(*installed: str, cache_hit: bool = False) -> ad.AgentDiscovery:
    return ad.AgentDiscovery(
        scanned_at="2026-05-04T18:21:00Z",
        agents={name: _signal(name, name in installed) for name in ad.DISCOVERABLE_CONNECTORS},
        cache_hit=cache_hit,
    )


def _pin_home(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path / ".defenseclaw"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def _pin_claude_home(monkeypatch, tmp_path: Path) -> None:
    """Bind Claude's platform home without activating its optional override."""

    _pin_home(monkeypatch, tmp_path)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)


def test_copilot_packaged_inventory_uses_documented_version_probe() -> None:
    inventory_dir = Path(ad.__file__).parent
    probes = {
        name: json.loads((inventory_dir / name).read_text(encoding="utf-8"))["connectors"]["copilot"][
            "version_probe"
        ]
        for name in ("hook_contracts.json", "validated_versions.json")
    }

    assert probes == {
        "hook_contracts.json": "copilot --version",
        "validated_versions.json": "copilot --version",
    }


def test_devin_windows_version_probes_exact_cli_for_supported_version(monkeypatch) -> None:
    calls: list[tuple[str, tuple[str, ...], bool]] = []
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_version_for_binary",
        lambda path, args, **kwargs: (
            calls.append((path, args, kwargs["require_trusted_binary_paths"]))
            or "devin 3000.4.25 (7e8e528a)",
            "",
        ),
    )

    result = ad._version_for_agent_binary(
        "devin",
        r"C:\Users\tester\AppData\Local\devin\cli\bin\devin.exe",
        ("--version",),
        require_trusted_binary_paths=False,
    )

    assert result == ("3000.4.25", "")
    assert calls == [
        (
            r"C:\Users\tester\AppData\Local\devin\cli\bin\devin.exe",
            ("--version",),
            True,
        ),
    ]


def test_devin_version_probe_accepts_the_longer_linux_revision(monkeypatch) -> None:
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_version_for_binary", lambda *_a, **_k: ("devin 3000.11.3 (9c803229faa4)", ""))

    assert ad._version_for_agent_binary("devin", "/opt/devin/bin/devin", ("--version",)) == ("3000.11.3", "")


@pytest.mark.parametrize(
    "output",
    (
        "Devin 3000.4.25 (7e8e528a)",
        "devin 03000.4.25 (7e8e528a)",
        "devin 3000.4.25 (7e8e528g)",
        "devin 3000.11.3 (abcdefa)",
        "devin 3000.4.25 (7e8e528a) extra",
        "prefix devin 3000.4.25 (7e8e528a)",
        "devin 3000.4.25 runtime 1.2.3",
    ),
)
def test_devin_version_probe_does_not_extract_from_noncanonical_output(
    monkeypatch,
    output: str,
) -> None:
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_version_for_binary", lambda *_args, **_kwargs: (output, ""))

    version, error = ad._version_for_agent_binary(
        "devin",
        "/opt/devin/bin/devin",
        ("--version",),
    )

    assert error == ""
    assert version == output


def test_antigravity_windows_version_probe_requires_canonical_stable_digest(monkeypatch) -> None:
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(ad, "_is_canonical_antigravity_windows_binary", lambda _path: True)
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda *_args, **_kwargs: True)
    digests = iter(("a" * 128, "a" * 128))
    monkeypatch.setattr(ad, "_stable_binary_sha512", lambda _path: next(digests))

    def version_probe(path, args, **kwargs):
        assert path == r"C:\Users\tester\AppData\Local\agy\bin\agy.exe"
        assert args == ("--version",)
        assert kwargs["require_trusted_binary_paths"] is True
        return "1.1.9", ""

    monkeypatch.setattr(ad, "_version_for_binary", version_probe)

    result = ad._version_for_agent_binary(
        "antigravity",
        r"C:\Users\tester\AppData\Local\agy\bin\agy.exe",
        ("--version",),
        require_trusted_binary_paths=False,
    )

    assert result == ("1.1.9", "")

    changed = iter(("a" * 128, "b" * 128))
    monkeypatch.setattr(ad, "_stable_binary_sha512", lambda _path: next(changed))
    version, error = ad._version_for_agent_binary(
        "antigravity",
        r"C:\Users\tester\AppData\Local\agy\bin\agy.exe",
        ("--version",),
        require_trusted_binary_paths=False,
    )
    assert version == ""
    assert "changed during its version probe" in error


def test_antigravity_binary_digest_is_bounded_and_matches_stable_bytes(monkeypatch, tmp_path) -> None:
    binary = tmp_path / "agy.exe"
    payload = b"stable official cli bytes"
    binary.write_bytes(payload)

    assert ad._stable_binary_sha512(str(binary)) == hashlib.sha512(payload).hexdigest()

    monkeypatch.setattr(ad, "_ANTIGRAVITY_BINARY_MAX_BYTES", len(payload) - 1)
    with pytest.raises(OSError, match="provenance limit"):
        ad._stable_binary_sha512(str(binary))




@pytest.fixture
def windows_host_no_path(monkeypatch) -> None:
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    _windows_change_times_from_stat(monkeypatch)


@pytest.fixture
def macos_host_no_path(monkeypatch, isolate_macos_application_discovery) -> None:
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)
    monkeypatch.setattr(ad, "_is_macos_host", lambda: True)
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: ())


@pytest.fixture(autouse=True)
def isolate_macos_application_discovery(monkeypatch) -> None:
    """Keep unit scans independent of applications installed on the test Mac."""

    monkeypatch.setattr(ad, "_is_macos_host", lambda: False)


@pytest.fixture(autouse=True)
def isolate_configured_package_manager_roots(monkeypatch) -> None:
    """Keep unit scans independent of npm/pnpm installed on the test host."""

    monkeypatch.setattr(ad, "_windows_configured_package_manager_bin_prefixes", lambda: ())
    monkeypatch.setattr(ad, "_windows_current_user_known_folder", lambda _identifier: "")


def test_discovery_trust_config_honors_config_override(monkeypatch, tmp_path):
    data_dir = tmp_path / "data"
    config_path = tmp_path / "managed" / "config.yaml"
    config_path.parent.mkdir()
    config_path.write_text(
        "ai_discovery:\n  require_trusted_binary_paths: true\n  trusted_binary_prefixes: [/opt/enterprise/bin]\n"
    )
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config_path))

    required, prefixes = ad._ai_discovery_trust_config(data_dir)

    assert required is True
    assert prefixes == ("/opt/enterprise/bin",)


def test_shared_fresh_scans_probe_once_until_trust_changes(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    calls: list[str] = []
    trust = [(False, ())]

    def fake_scan(name: str, **_kwargs) -> ad.AgentSignal:
        calls.append(name)
        return _signal(name, name == "codex")

    monkeypatch.setattr(ad, "_scan_agent", fake_scan)
    monkeypatch.setattr(ad, "_ai_discovery_trust_config", lambda _data_dir=None: trust[0])
    with ad.share_fresh_scans():
        first = ad.discover_agents(use_cache=False, refresh=True)
        assert ad.discover_agents(use_cache=False, refresh=True) is first
        assert len(calls) == len(ad.DISCOVERABLE_CONNECTORS)
        trust[0] = (False, ("/opt/agents/bin",))
        assert ad.discover_agents(use_cache=False, refresh=True) is not first
    assert len(calls) == 2 * len(ad.DISCOVERABLE_CONNECTORS)
    ad.discover_agents(use_cache=False, refresh=True)
    assert len(calls) == 3 * len(ad.DISCOVERABLE_CONNECTORS)


def test_cache_miss_hit_and_ttl_expiry(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    now = datetime(2026, 5, 4, 18, 21, tzinfo=timezone.utc)
    calls: list[str] = []

    def fake_scan(name: str, **_kwargs) -> ad.AgentSignal:
        calls.append(name)
        return _signal(name, name == "codex")

    monkeypatch.setattr(ad, "_now_utc", lambda: now)
    monkeypatch.setattr(ad, "_scan_agent", fake_scan)

    first = ad.discover_agents()
    assert first.cache_hit is False
    assert first.agents["codex"].installed is True
    assert set(calls) == set(ad.DISCOVERABLE_CONNECTORS)

    cache_file = Path(os.environ["DEFENSECLAW_HOME"]) / ad.CACHE_FILENAME
    assert cache_file.is_file()
    if os.name == "nt":
        assert ad._windows_acl_write_error(str(cache_file)) is None
    else:
        assert stat.S_IMODE(cache_file.stat().st_mode) == 0o600

    calls.clear()
    monkeypatch.setattr(ad, "_scan_agent", lambda name, **_kwargs: (_ for _ in ()).throw(AssertionError(name)))
    cached = ad.discover_agents()
    assert cached.cache_hit is True
    assert cached.agents["codex"].installed is True
    assert calls == []

    expired = now + timedelta(seconds=ad.CACHE_TTL_SECONDS + 1)
    monkeypatch.setattr(ad, "_now_utc", lambda: expired)
    monkeypatch.setattr(ad, "_scan_agent", lambda name, **_kwargs: _signal(name, name == "claudecode"))
    refreshed = ad.discover_agents()
    assert refreshed.cache_hit is False
    assert refreshed.agents["codex"].installed is False
    assert refreshed.agents["claudecode"].installed is True


def test_cache_write_failure_is_truthful_and_preserves_existing(monkeypatch, tmp_path):
    cache = tmp_path / ad.CACHE_FILENAME
    cache.write_text("ORIGINAL\n", encoding="utf-8")

    def fail(*_args, **_kwargs):
        raise PermissionError("injected ACL failure")

    monkeypatch.setattr(ad, "atomic_write_private_bytes", fail)

    assert ad._write_cache(_discovery("codex"), data_dir=tmp_path) is False
    assert cache.read_text(encoding="utf-8") == "ORIGINAL\n"


def test_read_only_refresh_returns_fresh_scan_without_replacing_cache(monkeypatch, tmp_path):
    cached = _discovery("cursor")
    assert ad._write_cache(cached, data_dir=tmp_path) is True
    cache = tmp_path / ad.CACHE_FILENAME
    original = cache.read_bytes()

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(
        ad,
        "_scan_agent",
        lambda name, **_kwargs: _signal(name, installed=name == "hermes"),
    )

    refreshed = ad.discover_agents(
        use_cache=False,
        refresh=True,
        data_dir=tmp_path,
        persist_cache=False,
    )

    assert refreshed.cache_hit is False
    assert refreshed.agents["hermes"].installed is True
    assert refreshed.agents["cursor"].installed is False
    assert cache.read_bytes() == original


def test_cache_refuses_symlinked_parent_without_escape(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    linked = tmp_path / "linked-cache"
    try:
        linked.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable: {exc}")

    assert ad._write_cache(_discovery("codex"), data_dir=linked) is False
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name != "nt", reason="validates native Windows DACL convergence")
@pytest.mark.allow_subprocess
def test_cache_removes_inherited_everyone_write_on_windows(tmp_path):
    cache_dir = tmp_path / "agent cache 雪"
    cache_dir.mkdir()
    set_known_windows_directory_acl(cache_dir, everyone_write=True)

    assert ad._write_cache(_discovery("codex"), data_dir=cache_dir) is True
    assert ad._write_cache(_discovery("claudecode"), data_dir=cache_dir) is True

    cache = cache_dir / ad.CACHE_FILENAME
    assert file_permissions.windows_acl_write_error(cache_dir) is None
    assert file_permissions.windows_acl_write_error(cache) is None
    assert json.loads(cache.read_text(encoding="utf-8"))["agents"]["claudecode"]["installed"] is True
    assert list(cache_dir.glob(f".{ad.CACHE_FILENAME}.*.tmp")) == []


def test_schema_version_mismatch_rescans(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    data_dir = Path(os.environ["DEFENSECLAW_HOME"])
    data_dir.mkdir(parents=True)
    (data_dir / ad.CACHE_FILENAME).write_text(
        json.dumps(
            {
                "version": ad.CACHE_SCHEMA_VERSION - 1,
                "scanned_at": "2026-05-04T18:21:00Z",
                "ttl_seconds": ad.CACHE_TTL_SECONDS,
                "agents": {},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(ad, "_now_utc", lambda: datetime(2026, 5, 4, 18, 22, tzinfo=timezone.utc))
    monkeypatch.setattr(ad, "_scan_agent", lambda name, **_kwargs: _signal(name, name == "openclaw"))

    disc = ad.discover_agents()

    assert disc.cache_hit is False
    assert disc.agents["openclaw"].installed is True


def test_restricted_setup_scan_probes_its_active_peer(monkeypatch, tmp_path):
    if os.name == "nt":
        set_known_windows_directory_acl(tmp_path)
    (tmp_path / "config.yaml").write_text(
        "guardrail:\n  enabled: true\n  connector: claude-code\n"
        "  connectors:\n    claude-code:\n      enabled: true\n"
        "    cursor:\n      enabled: false\n",
        encoding="utf-8",
    )
    probed = {}

    def scan(name, **kwargs):
        probed[name] = kwargs["probe"]
        signal = _signal(name, installed=name in {"claudecode", "codex"})
        if kwargs["probe"] and name == "claudecode":
            signal.version = "2.1.286 (Claude Code)"
        return signal

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_scan_agent", scan)
    result = ad.discover_with_probes(["codex"], use_cache=False, refresh=True, data_dir=tmp_path)

    assert probed["codex"] is True
    assert probed["claudecode"] is True
    assert probed["cursor"] is False
    assert result.agents["claudecode"].version == "2.1.286 (Claude Code)"
    assert ad._read_cache(data_dir=tmp_path).agents["claudecode"].version == "2.1.286 (Claude Code)"


@pytest.mark.parametrize(
    "config_text",
    (
        # A 0.8.x single-connector config names its connector only in claw.mode.
        "claw:\n  mode: claude-code\nguardrail:\n  enabled: true\n",
        # A map entry written without a body is enabled.
        "guardrail:\n  enabled: true\n  connectors:\n    claudecode:\n",
    ),
    ids=("legacy-claw-mode", "bare-map-entry"),
)
def test_restricted_setup_scan_probes_every_form_of_an_active_peer(monkeypatch, tmp_path, config_text):
    if os.name == "nt":
        set_known_windows_directory_acl(tmp_path)
    (tmp_path / "config.yaml").write_text(config_text, encoding="utf-8")
    probed = {}

    def scan(name, **kwargs):
        probed[name] = kwargs["probe"]
        signal = _signal(name, installed=name in {"claudecode", "codex"})
        if kwargs["probe"] and name == "claudecode":
            signal.version = "2.1.286 (Claude Code)"
        return signal

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_scan_agent", scan)
    result = ad.discover_with_probes(["codex"], use_cache=False, refresh=True, data_dir=tmp_path)

    assert probed["claudecode"] is True
    assert result.agents["claudecode"].version == "2.1.286 (Claude Code)"


def _windows_change_times_from_stat(monkeypatch) -> None:
    """On a host that is not Windows, the change time Windows gives is the one this
    system keeps (``st_ctime``), so a test of Windows rules sees a readable change
    time that moves with every write. On Windows itself the real read is used."""
    if os.name == "nt":
        return
    monkeypatch.setattr(
        ad,
        "_windows_change_time",
        lambda path: os.lstat(path).st_ctime_ns // 100 + ad._WINDOWS_TICKS_AT_UNIX_EPOCH,
    )


@pytest.mark.parametrize(
    ("schema", "identified"),
    [(3, False), (6, False), (ad.CACHE_SCHEMA_VERSION, False), (ad.CACHE_SCHEMA_VERSION, True)],
    ids=("0.8.10", "1.0.0-1.0.3", "before-identities", "identified"),
)
@pytest.mark.parametrize("windows_semantics", (False, True))
def test_release_cache_keeps_a_peer_version_only_for_an_entry_that_names_its_executable(
    monkeypatch, tmp_path, schema, identified, windows_semantics
):
    """A cache from a release before executable identities (schema 3, 6, or
    an earlier 7) says nothing about which file answered, so it is never
    trusted: the slow peer is read again. An entry that names its executable
    is kept while that file is the one there."""
    if os.name == "nt":
        set_known_windows_directory_acl(tmp_path)
    # The executable is not inside the data folder: writing the cache re-applies
    # that folder access list to everything below it on Windows, which moves the
    # change time of a file there (nothing of an agent install lives in it).
    data = tmp_path / "data"
    data.mkdir()
    (tmp_path / "bin").mkdir()
    binary = tmp_path / "bin" / "claude"
    binary.write_text("agent binary", encoding="utf-8")
    old = os.stat(binary).st_mtime - 600
    os.utime(binary, (old, old))
    time.sleep(0.05)
    monkeypatch.setattr(ad, "_is_windows_host", lambda: windows_semantics)
    if windows_semantics:
        _windows_change_times_from_stat(monkeypatch)
    cached = _discovery("claudecode")
    cached.scanned_at = ad._format_rfc3339(ad._now_utc())
    cached.agents["claudecode"].binary_path = str(binary)
    cached.agents["claudecode"].version = "2.1.286 (Claude Code)"
    if identified:
        cached.agents["claudecode"].identity = ad._executable_identity(str(binary))
    assert ad._write_cache(cached, data_dir=data)
    path = data / ad.CACHE_FILENAME
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["version"] = schema
    path.write_text(json.dumps(payload), encoding="utf-8")

    def scan(name, **kwargs):
        signal = _signal(name, installed=name == "claudecode")
        if name == "claudecode":
            signal.binary_path = str(binary)
            signal.error = ad.VERSION_NOT_PROBED
        return signal

    monkeypatch.setattr(ad, "_windows_configured_package_manager_bin_prefixes", lambda: ())
    monkeypatch.setattr(ad, "_scan_agent", scan)
    result = ad.discover_with_probes(["codex"], use_cache=False, refresh=True, data_dir=data)

    kept = "2.1.286 (Claude Code)" if identified else ""
    assert result.agents["claudecode"].version == kept
    assert ad._read_cache(data_dir=data).agents["claudecode"].version == kept

    os.utime(binary, None)
    assert ad.discover_with_probes(["codex"], use_cache=False, refresh=True, data_dir=data).agents["claudecode"].version == ""


def test_empty_connector_home_does_not_detect_opencode(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".config" / "opencode" / "plugins").mkdir(parents=True)
    (tmp_path / ".opencode").mkdir()
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("opencode")

    assert signal.installed is False
    assert signal.config_path == ""
    assert signal.binary_path == ""


def test_opencode_discovery_honors_custom_config_dir(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path / "ambient-home")
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom-opencode"
    plugin = custom / "plugins" / "defenseclaw.js"
    plugin.parent.mkdir(parents=True)
    plugin.write_text("// defenseclaw-managed-plugin v6\n", encoding="utf-8")
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(custom))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("opencode")

    # Config evidence alone does not manufacture a verified installation;
    # discovery schema v3 keeps those states separate.
    assert signal.installed is False
    assert signal.configured is True
    assert signal.config_path == str(plugin)


@pytest.mark.parametrize("filename", ["opencode.json", "opencode.jsonc", "tui.json", "tui.jsonc"])
def test_opencode_discovery_honors_config_files_in_custom_dir(
    monkeypatch,
    tmp_path,
    filename,
):
    _pin_home(monkeypatch, tmp_path / "ambient-home")
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom-opencode"
    config = custom / filename
    config.parent.mkdir(parents=True)
    config.write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(custom))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("opencode")

    assert signal.configured is True
    assert signal.config_path == str(config)


def test_config_evidence_helper_rejects_directories(tmp_path):
    directory = tmp_path / "config-parent"
    directory.mkdir()

    assert ad._first_existing_file((str(directory),)) == ""


@pytest.mark.parametrize(
    ("connector", "empty_dir"),
    [
        ("claudecode", (".claude",)),
        ("antigravity", (".gemini", "antigravity-cli")),
        ("amp", (".config", "amp")),
    ],
)
def test_empty_connector_directories_are_not_install_evidence(
    monkeypatch,
    tmp_path,
    connector,
    empty_dir,
):
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    tmp_path.joinpath(*empty_dir).mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local-app-data"))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent(connector)

    assert signal.installed is False
    assert signal.config_path == ""
    assert signal.binary_path == ""


@pytest.mark.parametrize(
    "relative_path",
    [
        (".config", "opencode", "opencode.json"),
        (".config", "opencode", "opencode.jsonc"),
        (".config", "opencode", "plugins", "defenseclaw.js"),
        ("opencode.json",),
        ("opencode.jsonc",),
    ],
)
def test_meaningful_opencode_files_are_configuration_evidence(monkeypatch, tmp_path, relative_path):
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    config = tmp_path.joinpath(*relative_path)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("opencode")

    assert signal.installed is False
    assert signal.configured is True
    assert signal.config_path == str(config)


def test_empty_home_has_no_config_only_false_positives(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local-app-data"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming-app-data"))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "program-files"))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "program-files-x86"))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signals = {name: ad._scan_agent(name) for name in ad.DISCOVERABLE_CONNECTORS}

    assert {name for name, signal in signals.items() if signal.installed} == set()


def test_devin_discovery_uses_pinned_workspace_hook_not_ambient_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ambient = tmp_path / "ambient-profile"
    workspace = tmp_path / "workspace"
    hooks = workspace / ".devin" / "hooks.v1.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text("{}\n", encoding="utf-8")
    _pin_home(monkeypatch, ambient)
    monkeypatch.chdir(workspace)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("devin")

    assert signal.configured is True
    assert signal.config_path == str(hooks)
    assert str(ambient) not in signal.config_path


def test_devin_canonical_user_mcp_file_is_configuration_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = tmp_path / "ambient-profile"
    _pin_home(monkeypatch, home)
    if os.name == "nt":
        roaming = tmp_path / "roaming"
        monkeypatch.setenv("APPDATA", str(roaming))
        mcp = roaming / "devin" / "mcp_config.json"
    else:
        mcp = home / ".config" / "devin" / "mcp_config.json"
    mcp.parent.mkdir(parents=True)
    mcp.write_text('{"mcpServers": {}}\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("devin")

    assert signal.configured is True
    assert signal.config_path == str(mcp)


@pytest.mark.parametrize(
    ("connector", "relative_config"),
    [
        ("codex", (".codex", "config.toml")),
        ("claudecode", (".claude", "settings.json")),
        ("openclaw", (".openclaw", "openclaw.json")),
        ("zeptoclaw", (".zeptoclaw", "config.json")),
        ("hermes", (".hermes", "config.yaml")),
        ("cursor", (".cursor", "hooks.json")),
        ("devin", (".devin", "hooks.v1.json")),
        ("copilot", (".copilot", "mcp-config.json")),
        # GAP-1481: the user-level hooks file DefenseClaw writes for Copilot.
        ("copilot", (".copilot", "hooks", "defenseclaw.json")),
        ("antigravity", (".gemini", "config", "hooks.json")),
        ("opencode", (".config", "opencode", "opencode.json")),
        ("amp", (".config", "amp", "settings.json")),
    ],
)
def test_each_connector_tracks_meaningful_config_separately_from_installation(
    monkeypatch,
    tmp_path,
    connector,
    relative_config,
):
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    config = tmp_path.joinpath(*relative_config)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local-app-data"))
    if connector == "hermes":
        monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent(connector)

    assert signal.installed is False
    assert signal.configured is True
    assert ad._path_key(signal.config_path) == ad._path_key(str(config))


@pytest.mark.parametrize(
    ("connector", "variable", "file_name"),
    [
        ("codex", "CODEX_HOME", "config.toml"),
        ("claudecode", "CLAUDE_CONFIG_DIR", "settings.json"),
    ],
)
def test_codex_and_claude_discovery_honor_client_config_homes(
    monkeypatch,
    tmp_path,
    connector,
    variable,
    file_name,
):
    _pin_home(monkeypatch, tmp_path / "default-home")
    configured_home = tmp_path / f"custom-{connector}"
    monkeypatch.setenv(variable, str(configured_home))
    config = configured_home / file_name
    config.parent.mkdir(parents=True)
    config.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent(connector)

    assert signal.configured is True
    assert signal.config_path == str(config)


def test_claude_discovery_does_not_count_mcp_only_state_as_generic_config(
    monkeypatch,
    tmp_path,
):
    home = tmp_path / "default-home"
    _pin_claude_home(monkeypatch, home)
    state = home / ".claude.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text('{"mcpServers": {}}\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("claudecode")

    assert signal.configured is False
    assert signal.config_path == ""


def test_claude_discovery_finds_project_settings_without_user_settings(
    monkeypatch,
    tmp_path,
):
    _pin_claude_home(monkeypatch, tmp_path / "default-home")
    project_settings = tmp_path / ".claude" / "settings.json"
    project_settings.parent.mkdir(parents=True)
    project_settings.write_text("{}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("claudecode")

    assert signal.configured is True
    assert signal.config_path == str(project_settings)


def test_claude_discovery_prefers_local_over_project_and_user_settings(
    monkeypatch,
    tmp_path,
):
    home = tmp_path / "default-home"
    _pin_claude_home(monkeypatch, home)
    user_settings = home / ".claude" / "settings.json"
    project_settings = tmp_path / ".claude" / "settings.json"
    local_settings = tmp_path / ".claude" / "settings.local.json"
    for settings in (user_settings, project_settings, local_settings):
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text("{}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("claudecode")

    assert signal.configured is True
    assert signal.config_path == str(local_settings)


def test_claude_discovery_falls_back_to_user_settings(monkeypatch, tmp_path):
    home = tmp_path / "default-home"
    _pin_claude_home(monkeypatch, home)
    user_settings = home / ".claude" / "settings.json"
    user_settings.parent.mkdir(parents=True)
    user_settings.write_text("{}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("claudecode")

    assert signal.configured is True
    assert signal.config_path == str(user_settings)


def test_claude_global_discovery_ignores_unrelated_workspace_settings(
    monkeypatch,
    tmp_path,
):
    _pin_claude_home(monkeypatch, tmp_path / "default-home")
    project_settings = tmp_path / ".claude" / "settings.json"
    project_settings.parent.mkdir(parents=True)
    project_settings.write_text("{}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    signal = ad._scan_agent("claudecode", include_workspace_config=False)

    assert signal.configured is False
    assert signal.config_path == ""


def test_amp_discovery_reads_platform_managed_settings_without_mutating(
    monkeypatch,
    tmp_path,
):
    _pin_home(monkeypatch, tmp_path / "home")
    managed = tmp_path / "program-data" / "ampcode" / "managed-settings.json"
    managed.parent.mkdir(parents=True)
    managed.write_text('{"amp.dangerouslyAllowAll": false}\n', encoding="utf-8")
    monkeypatch.setattr(ad, "amp_managed_settings_path", lambda: str(managed))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    before = managed.read_bytes()
    signal = ad._scan_agent("amp")

    assert signal.installed is False
    assert signal.configured is True
    assert signal.config_path == str(managed)
    assert managed.read_bytes() == before


def test_hermes_legacy_windows_config_is_not_current_configuration_evidence(
    monkeypatch,
    tmp_path,
):
    _pin_home(monkeypatch, tmp_path)
    legacy = tmp_path / ".hermes" / "config.yaml"
    legacy.parent.mkdir(parents=True)
    legacy.write_text("synthetic credential fixture\n", encoding="utf-8")
    effective = tmp_path / "local-app-data" / "hermes" / "config.yaml"
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local-app-data"))
    monkeypatch.setattr(ad, "hermes_config_path", lambda: str(effective))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)
    real_open = builtins.open

    def deny_legacy_read(path, *args, **kwargs):
        if ad._path_key(os.fspath(path)) == ad._path_key(str(legacy)):
            raise AssertionError("legacy Hermes configuration must not be read")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", deny_legacy_read)

    signal = ad._scan_agent("hermes")

    assert signal.installed is False
    assert signal.configured is False
    assert signal.config_path == ""


def test_hermes_native_windows_venv_is_discovered_without_path(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    home = tmp_path / "home"
    local_app_data = tmp_path / "local-app-data"
    binary = local_app_data / "hermes" / "hermes-agent" / "venv" / "Scripts" / "hermes.exe"
    config = local_app_data / "hermes" / "config.yaml"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    config.write_text("hooks: {}\n", encoding="utf-8")
    _pin_home(monkeypatch, home)
    poisoned_local_app_data = tmp_path / "poisoned-local-app-data"
    poisoned_binary = poisoned_local_app_data / "hermes" / "hermes-agent" / "venv" / "Scripts" / "hermes.exe"
    poisoned_binary.parent.mkdir(parents=True)
    poisoned_binary.write_bytes(b"path decoy")
    monkeypatch.setenv("LOCALAPPDATA", str(poisoned_local_app_data))
    monkeypatch.delenv("HERMES_HOME", raising=False)
    monkeypatch.setattr(
        ad,
        "_windows_current_user_known_folder",
        lambda identifier: str(local_app_data)
        if identifier == ad._WINDOWS_LOCAL_APP_DATA_FOLDER_ID
        else "",
    )
    monkeypatch.setattr(ad, "hermes_config_path", lambda: str(config))
    monkeypatch.setattr(
        ad,
        "_version_for_agent_binary",
        lambda name, path, _args, **_kwargs: (
            ("Hermes Agent v0.20.0 (2026.8.3)", "")
            if name == "hermes" and ad._path_key(path) == ad._path_key(str(binary))
            else ("", "bad")
        ),
    )

    signal = ad._scan_agent("hermes")
    repeated = ad._scan_agent("hermes")

    assert signal.installed is True
    assert signal.configured is True
    assert ad._path_key(signal.binary_path) == ad._path_key(str(binary))
    assert ad._path_key(signal.config_path) == ad._path_key(str(config))
    assert signal.version == "Hermes Agent v0.20.0 (2026.8.3)"
    assert repeated.binary_path == signal.binary_path
    assert repeated.version == signal.version


def test_antigravity_windows_cli_fallback_is_detected(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    _pin_home(monkeypatch, tmp_path)
    local_app_data = tmp_path / "local-app-data"
    agy = local_app_data / "agy" / "bin" / "agy.exe"
    agy.parent.mkdir(parents=True)
    agy.write_bytes(b"test executable")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    probes: list[tuple[str, str, bool]] = []

    def version_probe(name, path, _args, **kwargs):
        probes.append((name, path, kwargs["require_trusted_binary_paths"]))
        return ("1.1.9", "") if name == "antigravity" and path == str(agy) else ("", "bad")

    monkeypatch.setattr(ad, "_version_for_agent_binary", version_probe)

    signal = ad._scan_agent("antigravity")

    assert signal.installed is True
    assert signal.binary_path == str(agy)
    assert signal.config_path == ""
    assert signal.version == "1.1.9"
    assert probes == [("antigravity", str(agy), True)]


def test_antigravity_config_evidence_ignores_undocumented_home_overrides(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    configured = tmp_path / "custom-antigravity"
    decoy = configured / "hooks.json"
    decoy.parent.mkdir(parents=True)
    decoy.write_text("{}\n", encoding="utf-8")
    hooks = tmp_path / ".gemini" / "config" / "hooks.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("ANTIGRAVITY_CONFIG_DIR", str(configured))
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args, **_kwargs: ())

    signal = ad._scan_agent("antigravity")

    assert signal.installed is False
    assert signal.configured is True
    assert signal.config_path == str(hooks)


def test_antigravity_windows_discovery_rejects_path_and_gui_fallbacks(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    _pin_home(monkeypatch, tmp_path)
    local_app_data = tmp_path / "local-app-data"
    gui = local_app_data / "Programs" / "antigravity" / "Antigravity.exe"
    gui.parent.mkdir(parents=True)
    gui.write_bytes(b"test executable")
    path_decoy = tmp_path / "path" / "agy.exe"
    path_decoy.parent.mkdir(parents=True)
    path_decoy.write_bytes(b"path decoy")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(ad, "_which", lambda _name: str(path_decoy))
    monkeypatch.setattr(
        ad,
        "_version_for_agent_binary",
        lambda *_args, **_kwargs: pytest.fail("non-canonical Antigravity binary was probed"),
    )

    signal = ad._scan_agent("antigravity")

    assert signal.installed is False
    assert signal.binary_path == ""
    assert signal.config_path == ""
    assert signal.version == ""


def test_antigravity_windows_version_probe_rejects_gui_fallback(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    local_app_data = tmp_path / "local-app-data"
    gui = local_app_data / "Programs" / "antigravity" / "Antigravity.exe"
    monkeypatch.setattr(
        ad,
        "_windows_current_user_local_app_data_roots",
        lambda: (str(local_app_data),),
    )
    monkeypatch.setattr(
        ad,
        "_windows_file_version_for_binary",
        lambda *_args, **_kwargs: pytest.fail("GUI metadata must not be trusted"),
    )

    version, error = ad._version_for_agent_binary(
        "antigravity",
        str(gui),
        ("--version",),
        require_trusted_binary_paths=False,
    )

    assert version == ""
    assert "official token-bound LocalAppData\\agy\\bin\\agy.exe path" in error


def test_cursor_macos_app_fallback_reads_metadata_without_launch(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    _pin_home(monkeypatch, tmp_path)
    applications = tmp_path / "Applications"
    bundle = applications / "Cursor.app"
    binary = bundle / "Contents" / "Resources" / "app" / "bin" / "cursor"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    binary.chmod(0o755)
    info_path = bundle / "Contents" / "Info.plist"
    with info_path.open("wb") as stream:
        plistlib.dump(
            {
                "CFBundleName": "Cursor",
                "CFBundleShortVersionString": "3.13.25",
            },
            stream,
        )
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("Cursor was launched")),
    )

    signal = ad._scan_agent("cursor", require_trusted_binary_paths=True)

    assert signal.installed is True
    assert signal.binary_path == str(binary)
    assert signal.version == "3.13.25"
    assert signal.error == ""


@pytest.mark.skipif(os.name == "nt", reason="POSIX execute bits are not meaningful on Windows")
def test_cursor_macos_app_non_executable_cli_is_ignored(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    applications = tmp_path / "Applications"
    bundle = applications / "Cursor.app"
    binary = bundle / "Contents" / "Resources" / "app" / "bin" / "cursor"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"not executable")
    binary.chmod(0o644)
    info_path = bundle / "Contents" / "Info.plist"
    with info_path.open("wb") as stream:
        plistlib.dump({"CFBundleShortVersionString": "3.13.25"}, stream)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))

    signal = ad._scan_agent("cursor", require_trusted_binary_paths=True)

    assert signal.installed is False
    assert signal.binary_path == ""


@pytest.mark.skipif(os.name == "nt", reason="symlink creation is not generally available on Windows CI")
def test_cursor_macos_app_symlink_escape_remains_untrusted(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    applications = tmp_path / "Applications"
    applications.mkdir()
    outside_bundle = tmp_path / "Downloads" / "Cursor.app"
    binary = outside_bundle / "Contents" / "Resources" / "app" / "bin" / "cursor"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    binary.chmod(0o755)
    info_path = outside_bundle / "Contents" / "Info.plist"
    with info_path.open("wb") as stream:
        plistlib.dump({"CFBundleShortVersionString": "3.13.25"}, stream)
    (applications / "Cursor.app").symlink_to(outside_bundle, target_is_directory=True)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))

    signal = ad._scan_agent("cursor", require_trusted_binary_paths=True)

    assert signal.installed is False
    assert ad.UNTRUSTED_PREFIX_ERROR in signal.error


def test_cursor_macos_app_outside_configured_roots_remains_untrusted(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    _pin_home(monkeypatch, tmp_path)
    applications = tmp_path / "Applications"
    bundle = tmp_path / "Downloads" / "Cursor.app"
    binary = bundle / "Contents" / "Resources" / "app" / "bin" / "cursor"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    binary.chmod(0o755)
    info_path = bundle / "Contents" / "Info.plist"
    with info_path.open("wb") as stream:
        plistlib.dump(
            {
                "CFBundleName": "Cursor",
                "CFBundleShortVersionString": "3.13.25",
            },
            stream,
        )
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(
        ad.shutil,
        "which",
        lambda name: str(binary) if name == "cursor" else None,
    )

    signal = ad._scan_agent("cursor", require_trusted_binary_paths=True)

    assert signal.installed is False
    assert signal.binary_path == str(binary)
    assert ad.UNTRUSTED_PREFIX_ERROR in signal.error


def test_cursor_macos_app_metadata_parser_errors_are_reported(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    applications = tmp_path / "Applications"
    bundle = applications / "Cursor.app"
    binary = bundle / "Contents" / "Resources" / "app" / "bin" / "cursor"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    info_path = bundle / "Contents" / "Info.plist"
    info_path.write_bytes(b"not a plist")
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(
        ad.plistlib,
        "load",
        lambda _stream: (_ for _ in ()).throw(ad.ExpatError("malformed metadata")),
    )

    version, error = ad._macos_app_version_for_binary(str(binary))

    assert version == ""
    assert error == "application metadata probe failed: malformed metadata"


def test_kiro_discovery_accepts_cli_or_app_as_one_connector():
    spec = ad._SPECS["kiro"]

    assert spec.binary_name == "kiro-cli"
    assert spec.binary_names == ("kiro-cli", "kiro")
    assert spec.windows_binary_names == ("kiro-cli", "kiro")
    assert spec.macos_bundle_binaries == (
        "Kiro.app/Contents/Resources/app/bin/kiro",
        "Kiro CLI.app/Contents/MacOS/kiro-cli",
    )


def test_kiro_path_discovery_prefers_cli_then_app(monkeypatch):
    candidates = {
        "kiro-cli": "/usr/local/bin/kiro-cli",
        "kiro": "/usr/local/bin/kiro",
    }
    monkeypatch.setattr(ad, "_which", lambda name: candidates.get(name, ""))
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_is_macos_host", lambda: False)

    resolved = ad._binary_candidates_for_agent("kiro", ad._SPECS["kiro"])

    assert tuple(map(ad._path_key, resolved)) == tuple(
        map(ad._path_key, (candidates["kiro-cli"], candidates["kiro"]))
    )


@pytest.mark.parametrize(
    ("ide_version", "selected"),
    (("1.0.182", "ide"), ("1.0.181", "cli")),
)
def test_kiro_discovery_uses_supported_ide_when_cli_cannot_load_hooks(monkeypatch, ide_version, selected):
    cli = "/usr/local/bin/kiro-cli"
    ide = "/usr/local/bin/kiro"
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: (cli, ide))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))
    monkeypatch.setattr(
        ad, "_version_for_agent_binary",
        lambda _name, path, _args, **_kwargs: (("2.26.1", "") if path == cli else (ide_version, "")),
    )

    signal = ad._scan_agent("kiro")
    assert signal.installed
    assert signal.binary_path == (ide if selected == "ide" else cli)
    assert signal.version == (ide_version if selected == "ide" else "kiro-cli 2.26.1")
    assert signal.kiro_cli_version == "kiro-cli 2.26.1"
    assert signal.kiro_ide_version == ide_version


def test_kiro_cli_metadata_version_is_identified_as_cli(monkeypatch):
    cli = "/Applications/Kiro CLI.app/Contents/MacOS/kiro-cli"
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: (cli,))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))
    monkeypatch.setattr(ad, "_version_for_agent_binary", lambda *_args, **_kwargs: ("2.26.1", ""))

    signal = ad._scan_agent("kiro")
    assert signal.version == "kiro-cli 2.26.1"
    assert signal.kiro_cli_version == signal.version


def test_kiro_alias_to_old_cli_does_not_impersonate_supported_ide(monkeypatch):
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: ("/usr/local/bin/kiro",))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))
    monkeypatch.setattr(ad, "_version_for_agent_binary", lambda *_args, **_kwargs: ("kiro-cli 2.26.1", ""))

    signal = ad._scan_agent("kiro")
    assert signal.version == "kiro-cli 2.26.1"
    assert signal.kiro_cli_version == signal.version
    assert signal.kiro_ide_version == ""


def test_kiro_supported_ide_gets_a_retry_when_older_cli_answered(monkeypatch):
    cli, ide = "/usr/local/bin/kiro-cli", "/usr/local/bin/kiro"
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: (cli, ide))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))
    ide_calls = 0

    def probe(_name, path, _args, **_kwargs):
        nonlocal ide_calls
        if path == cli:
            return "2.26.1", ""
        ide_calls += 1
        return ("", ad.VERSION_PROBE_TIMED_OUT) if ide_calls == 1 else ("1.0.182", "")

    monkeypatch.setattr(ad, "_version_for_agent_binary", probe)
    signal = ad._scan_agent("kiro")
    assert ide_calls == 2
    assert signal.version == "1.0.182"
    assert signal.kiro_cli_version == "kiro-cli 2.26.1"


def test_kiro_surface_versions_survive_discovery_cache(tmp_path):
    cache_dir = tmp_path / "kiro cache"
    cache_dir.mkdir()
    if os.name == "nt":
        set_known_windows_directory_acl(cache_dir)
    discovery = _discovery("kiro")
    discovery.scanned_at = ad._format_rfc3339(ad._now_utc())
    discovery.agents["kiro"].version = "1.0.182"
    discovery.agents["kiro"].kiro_cli_version = "kiro-cli 2.26.1"
    discovery.agents["kiro"].kiro_ide_version = "1.0.182"
    assert ad._write_cache(discovery, data_dir=cache_dir)
    cached = ad._read_cache(data_dir=cache_dir)
    assert cached is not None
    signal = cached.agents["kiro"]
    assert (signal.version, signal.kiro_cli_version, signal.kiro_ide_version) == (
        "1.0.182", "kiro-cli 2.26.1", "1.0.182",
    )


@pytest.mark.parametrize(
    ("product", "expected_ide"),
    (
        ({"nameShort": "Kiro", "applicationName": "kiro", "version": "1.0.182"}, True),
        ({"nameShort": "Other", "applicationName": "kiro", "version": "1.0.182"}, False),
        ({"nameShort": "Kiro", "applicationName": "kiro", "version": "1.0.181"}, False),
        ({"nameShort": "Kiro", "applicationName": "kiro", "version": "1.0.182junk"}, False),
    ),
)
@pytest.mark.parametrize("scope", ("per_user", "machine"))
def test_kiro_windows_official_ide_is_discovered_beside_old_cli_without_launch(
    monkeypatch, tmp_path, windows_host_no_path, product, expected_ide, scope,
):
    local = tmp_path / "local"
    cli = local / "Kiro-Cli" / "kiro-cli.exe"
    cli.parent.mkdir(parents=True)
    cli.write_bytes(b"CLI")
    machine = tmp_path / "programfiles"
    ide_root = local / "Programs" if scope == "per_user" else machine
    ide = ide_root / "Kiro" / "Kiro.exe"
    ide.parent.mkdir(parents=True)
    ide.write_bytes(b"IDE")
    metadata = ide.parent / "resources" / "app" / "product.json"
    metadata.parent.mkdir(parents=True)
    metadata.write_text(json.dumps(product), encoding="utf-8")
    monkeypatch.setattr(ad, "_windows_current_user_local_app_data_roots", lambda: (str(local),))
    monkeypatch.setattr(
        ad,
        "_windows_current_user_known_folder",
        lambda identifier: str(machine) if identifier == "6D809377-6AF0-444B-8957-A3773F02200E" else "",
    )
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))

    def probe(path, *_args, **_kwargs):
        assert ad._path_key(path) == ad._path_key(str(cli)), "Kiro IDE GUI must not be launched"
        return "2.26.1", ""

    monkeypatch.setattr(ad, "_version_for_binary", probe)
    signal = ad._scan_agent("kiro")

    assert signal.kiro_cli_version == "kiro-cli 2.26.1"
    assert signal.kiro_ide_version == (product["version"] if product["version"] == "1.0.181" or expected_ide else "")
    assert signal.binary_path == str(ide if expected_ide else cli)
    assert signal.version == ("1.0.182" if expected_ide else "kiro-cli 2.26.1")


def test_kiro_windows_official_cli_reparse_candidate_is_not_run(
    monkeypatch, tmp_path, windows_host_no_path,
):
    local = tmp_path / "local"
    launcher = local / "Kiro-Cli" / "kiro-cli.exe"
    launcher.parent.mkdir(parents=True)
    outside = tmp_path / "outside.exe"
    outside.write_bytes(b"not Kiro")
    launcher.symlink_to(outside)
    monkeypatch.setattr(ad, "_windows_current_user_local_app_data_roots", lambda: (str(local),))
    monkeypatch.setattr(ad, "_windows_current_user_known_folder", lambda _identifier: "")

    assert str(launcher) not in ad._binary_candidates_for_agent("kiro", ad._SPECS["kiro"])


def test_kiro_macos_app_fallback_reads_metadata_without_launch(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    _pin_home(monkeypatch, tmp_path)
    applications = tmp_path / "Applications"
    bundle = applications / "Kiro.app"
    binary = bundle / "Contents" / "Resources" / "app" / "bin" / "kiro"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    binary.chmod(0o755)
    info_path = bundle / "Contents" / "Info.plist"
    with info_path.open("wb") as stream:
        plistlib.dump(
            {
                "CFBundleName": "Kiro",
                "CFBundleShortVersionString": "1.2.3",
            },
            stream,
        )
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("Kiro was launched")),
    )

    signal = ad._scan_agent("kiro", require_trusted_binary_paths=True)

    assert signal.installed is True
    assert signal.binary_path == str(binary)
    assert signal.version == "1.2.3"
    assert signal.error == ""


def test_kiro_macos_cli_app_bundle_is_the_same_connector(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    _pin_home(monkeypatch, tmp_path)
    applications = tmp_path / "Applications"
    bundle = applications / "Kiro CLI.app"
    binary = bundle / "Contents" / "MacOS" / "kiro-cli"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    binary.chmod(0o755)
    info_path = bundle / "Contents" / "Info.plist"
    with info_path.open("wb") as stream:
        plistlib.dump({"CFBundleShortVersionString": "2.22.0"}, stream)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("Kiro CLI was launched")),
    )

    signal = ad._scan_agent("kiro", require_trusted_binary_paths=True)

    assert signal.name == "kiro"
    assert signal.installed is True
    assert signal.binary_path == str(binary)
    assert signal.version == "kiro-cli 2.22.0"


def test_cursor_standalone_agent_alias_is_detected(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    binary = tmp_path / "bin" / "cursor-agent"
    binary.parent.mkdir()
    binary.write_bytes(b"test executable")
    monkeypatch.setattr(
        ad.shutil,
        "which",
        lambda name: str(binary) if name == "cursor-agent" else None,
    )
    monkeypatch.setattr(
        ad,
        "_version_for_agent_binary",
        lambda name, path, _args, **_kwargs: (
            ("3.13.25", "") if name == "cursor" and path == str(binary) else ("", "bad")
        ),
    )

    signal = ad._scan_agent("cursor")

    assert signal.installed is True
    assert signal.binary_path == str(binary)
    assert signal.version == "3.13.25"


def test_antigravity_windows_roots_are_narrow_trusted_prefixes(monkeypatch, tmp_path):
    token_local_app_data = tmp_path / "token-local-app-data"
    ambient_local_app_data = tmp_path / "ambient-local-app-data"
    monkeypatch.setenv("LOCALAPPDATA", str(ambient_local_app_data))
    monkeypatch.setattr(
        ad,
        "_windows_current_user_local_app_data_roots",
        lambda: (str(token_local_app_data),),
    )

    prefixes = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}

    assert ad._path_key(str(token_local_app_data / "agy" / "bin")) in prefixes
    assert ad._path_key(str(ambient_local_app_data / "agy" / "bin")) not in prefixes
    assert ad._path_key(str(token_local_app_data / "Programs" / "antigravity")) not in prefixes
    assert ad._path_key(str(ambient_local_app_data / "Programs" / "antigravity")) not in prefixes
    assert ad._path_key(str(token_local_app_data)) not in prefixes
    assert ad._is_canonical_antigravity_windows_binary(
        str(token_local_app_data / "agy" / "bin" / "agy.exe")
    )
    assert not ad._is_canonical_antigravity_windows_binary(
        str(ambient_local_app_data / "agy" / "bin" / "agy.exe")
    )


@pytest.mark.parametrize("app_name", ("Codex.app", "ChatGPT.app"))
@pytest.mark.parametrize("signed", (True, False))
def test_codex_macos_desktop_discovery_requires_signature_and_engine_version(
    monkeypatch, tmp_path, macos_host_no_path, app_name, signed,
):
    _pin_home(monkeypatch, tmp_path)
    applications = tmp_path / "Applications"
    bundle = applications / app_name
    binary = bundle / "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"stub executable")
    binary.chmod(0o755)
    with (bundle / "Contents/Info.plist").open("wb") as stream:
        plistlib.dump({"CFBundleShortVersionString": "26.1218.51550"}, stream)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(ad.os, "geteuid", lambda: 501, raising=False)
    commands = []

    def run_probe(argv, **kwargs):
        commands.append(argv)
        if argv[0] == "/usr/bin/codesign":
            assert argv[1:3] == ["--verify", "--strict"]
            assert 'certificate leaf[subject.OU] = "2DC432GLL2" and identifier "codex"' in argv[3]
            assert argv[4] == str(binary.resolve())
            assert kwargs["env"] == {"PATH": "/usr/bin:/bin"}
            return subprocess.CompletedProcess(argv, 0 if signed else 3)
        assert signed
        assert argv == [str(binary.resolve()), "--version"]
        return subprocess.CompletedProcess(argv, 0, stdout=b"codex-cli 0.180.0-alpha.5.1\n", stderr=b"")

    monkeypatch.setattr(ad, "_run_probe", run_probe)
    signal = ad._scan_agent("codex", require_trusted_binary_paths=True)

    assert signal.installed is signed
    assert signal.binary_path == str(binary)
    assert signal.version == ("codex-cli 0.180.0-alpha.5.1" if signed else "")
    assert len(commands) == (2 if signed else 1)

    # A CLI on PATH keeps its precedence and does not verify a second app.
    standalone = tmp_path / "codex"
    monkeypatch.setattr(ad, "_which", lambda _name: str(standalone))
    assert ad._binary_candidates_for_agent("codex", ad._SPECS["codex"]) == (str(standalone), str(binary))


def test_codex_macos_desktop_rejects_executable_outside_bundle(monkeypatch, tmp_path, macos_host_no_path):
    _pin_home(monkeypatch, tmp_path)
    applications = tmp_path / "Applications"
    binary = applications / "Codex.app" / "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
    binary.parent.mkdir(parents=True)
    outside = tmp_path / "codex"
    outside.write_bytes(b"outside application bundle")
    outside.chmod(0o755)
    binary.symlink_to(outside)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))

    def unexpected_probe(*_args, **_kwargs):
        pytest.fail("a bundle executable pointing outside the app was probed")

    monkeypatch.setattr(ad, "_run_probe", unexpected_probe)
    signal = ad._scan_agent("codex", require_trusted_binary_paths=False)

    assert not signal.installed
    assert "outside its application bundle" in signal.error


def test_codex_desktop_runtime_is_a_narrow_trusted_prefix(monkeypatch, tmp_path):
    local_app_data = tmp_path / "local-app-data"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))

    prefixes = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}
    runtime_root = local_app_data / "OpenAI" / "Codex" / "runtimes"

    assert ad._path_key(str(runtime_root)) in prefixes
    assert ad._path_key(str(runtime_root.parent)) not in prefixes
    assert ad._path_key(str(local_app_data / "OpenAI")) not in prefixes
    assert ad._path_key(str(local_app_data)) not in prefixes


def test_codex_windows_discovery_skips_nonlaunchable_path_alias(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    local_app_data = tmp_path / "local-app-data"
    alias = local_app_data / "Microsoft" / "WindowsApps" / "codex.exe"
    desktop = local_app_data / "OpenAI" / "Codex" / "bin" / "release-hash" / "codex.exe"
    alias.parent.mkdir(parents=True)
    desktop.parent.mkdir(parents=True)
    alias.write_bytes(b"protected alias")
    desktop.write_bytes(b"desktop cli")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(ad.shutil, "which", lambda _name: str(alias))

    probes: list[str] = []

    def version(name, path, _args, **_kwargs):
        assert name == "codex"
        probes.append(path)
        if ad._path_key(path) == ad._path_key(str(alias)):
            return "", "version probe failed: [WinError 5] Access is denied"
        if ad._path_key(path) == ad._path_key(str(desktop)):
            return "codex-cli 0.144.3", ""
        return "", "not launchable"

    monkeypatch.setattr(ad, "_version_for_agent_binary", version)

    signal = ad._scan_agent("codex")

    assert signal.installed is True
    assert signal.version == "codex-cli 0.144.3"
    assert ad._path_key(signal.binary_path) == ad._path_key(str(desktop))
    assert probes[0] == str(alias)
    assert str(desktop) in probes


def test_codex_windows_discovery_uses_token_bound_local_app_data(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    known_local_app_data = tmp_path / "token-local-app-data"
    redirected_local_app_data = tmp_path / "redirected-local-app-data"
    desktop = known_local_app_data / "OpenAI" / "Codex" / "bin" / "release-hash" / "codex.exe"
    desktop.parent.mkdir(parents=True)
    desktop.write_bytes(b"desktop cli")
    monkeypatch.setenv("LOCALAPPDATA", str(redirected_local_app_data))
    monkeypatch.setattr(
        ad,
        "_windows_current_user_known_folder",
        lambda identifier: (
            str(known_local_app_data)
            if identifier == "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"
            else ""
        ),
    )
    monkeypatch.setattr(
        ad,
        "_version_for_agent_binary",
        lambda name, path, _args, **_kwargs: (
            ("codex-cli 0.133.0", "")
            if name == "codex" and ad._path_key(path) == ad._path_key(str(desktop))
            else ("", "not launchable")
        ),
    )

    signal = ad._scan_agent("codex")
    trusted = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}

    assert signal.installed is True
    assert signal.version == "codex-cli 0.133.0"
    assert ad._path_key(signal.binary_path) == ad._path_key(str(desktop))
    assert ad._path_key(str(desktop.parents[1])) in trusted


def test_codex_desktop_bin_is_a_narrow_trusted_prefix(monkeypatch, tmp_path):
    local_app_data = tmp_path / "local-app-data"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))

    prefixes = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}
    desktop_bin = local_app_data / "OpenAI" / "Codex" / "bin"

    assert ad._path_key(str(desktop_bin)) in prefixes
    assert ad._path_key(str(desktop_bin.parent)) not in prefixes


def test_codex_windows_discovery_ignores_ambient_package_manager_prefixes(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    home = tmp_path / "home"
    local_app_data = tmp_path / "local-app-data"
    roaming_app_data = tmp_path / "roaming-app-data"
    bun_install = tmp_path / "custom-bun"
    pnpm_home = tmp_path / "custom-pnpm"
    npm_prefix = tmp_path / "custom-npm"
    volta_home = tmp_path / "custom-volta"
    _pin_home(monkeypatch, home)
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setenv("APPDATA", str(roaming_app_data))
    monkeypatch.setenv("BUN_INSTALL", str(bun_install))
    monkeypatch.setenv("PNPM_HOME", str(pnpm_home))
    monkeypatch.setenv("NPM_CONFIG_PREFIX", str(npm_prefix))
    monkeypatch.setenv("VOLTA_HOME", str(volta_home))

    prefixes = {
        ad._path_key(path)
        for path in ad._windows_package_manager_bin_prefixes(
            local_app_data=str(local_app_data),
            roaming_app_data=str(roaming_app_data),
            home=str(home),
        )
    }
    documented = {
        home / ".bun" / "bin",
        home / ".volta" / "bin",
        local_app_data / "pnpm",
        roaming_app_data / "npm",
    }
    ambient = {
        bun_install / "bin",
        pnpm_home,
        npm_prefix,
        volta_home / "bin",
    }
    documented_keys = {ad._path_key(str(path)) for path in documented}
    ambient_keys = {ad._path_key(str(path)) for path in ambient}
    assert documented_keys <= prefixes
    assert ambient_keys.isdisjoint(prefixes)

    candidates = {
        ad._path_key(path)
        for path in ad._windows_binary_candidates("codex", "codex")
    }
    for prefix in documented:
        assert ad._path_key(str(prefix / "codex.exe")) in candidates
    for prefix in ambient:
        assert ad._path_key(str(prefix / "codex.exe")) not in candidates

    trusted = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}
    assert documented_keys <= trusted
    assert ambient_keys.isdisjoint(trusted)


def test_windows_package_manager_prefixes_ignore_relative_environment_roots(
    monkeypatch,
    tmp_path,
):
    _pin_home(monkeypatch, tmp_path / "home")
    monkeypatch.setenv("BUN_INSTALL", "relative-bun")
    monkeypatch.setenv("PNPM_HOME", "relative-pnpm")
    monkeypatch.setenv("NPM_CONFIG_PREFIX", "relative-npm")
    monkeypatch.setenv("VOLTA_HOME", "relative-volta")

    prefixes = ad._windows_package_manager_bin_prefixes(
        local_app_data="",
        roaming_app_data="",
        home="",
    )

    assert prefixes == ()


def _stub_windows_manager_folders(monkeypatch, tmp_path: Path) -> ad._WindowsPackageManagerFolders:
    folders = ad._WindowsPackageManagerFolders(
        profile=str(tmp_path / "token-profile"),
        local_app_data=str(tmp_path / "token-local"),
        roaming_app_data=str(tmp_path / "token-roaming"),
        program_files=str(tmp_path / "program-files"),
        program_files_x86=str(tmp_path / "program-files-x86"),
        system_directory=str(tmp_path / "windows" / "System32"),
    )
    for path in folders:
        Path(path).mkdir(parents=True)
    monkeypatch.setattr(ad, "_windows_package_manager_folders", lambda: folders)
    return folders


def test_windows_package_manager_probe_discovers_user_npmrc_prefix_without_ambient_environment(
    monkeypatch,
    tmp_path,
):
    folders = _stub_windows_manager_folders(monkeypatch, tmp_path)
    custom_prefix = tmp_path / "configured-only-in-npmrc"
    custom_prefix.mkdir()
    npm = Path(folders.local_app_data) / "Programs" / "DevTools" / "node" / "npm.cmd"
    npm.parent.mkdir(parents=True)
    npm.write_text("@echo off\n", encoding="utf-8")
    poisoned = tmp_path / "project-controlled"
    for name in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA"):
        monkeypatch.setenv(name, str(poisoned))
    monkeypatch.setenv("NPM_CONFIG_PREFIX", str(poisoned / "npm"))
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(poisoned / ".npmrc"))
    monkeypatch.setenv("PNPM_HOME", str(poisoned / "pnpm"))
    monkeypatch.setenv("NODE_OPTIONS", "--require=project-controlled.js")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_windows_package_manager_executable_candidates",
        lambda manager: (str(npm),) if manager == "npm" else (),
    )
    monkeypatch.setattr(
        ad,
        "_trusted_windows_package_manager_path",
        lambda manager, path: manager == "npm" and path == str(npm),
    )
    monkeypatch.setattr(
        ad,
        "_validated_windows_configured_bin_prefix",
        lambda path: path if ad._path_key(path) == ad._path_key(str(custom_prefix)) else "",
    )
    calls: list[list[str]] = []

    def run(command, **kwargs):
        calls.append(command)
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == ad.PACKAGE_MANAGER_CONFIG_TIMEOUT_SECONDS
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is False
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["cwd"] == folders.profile
        assert kwargs["close_fds"] is True
        expected_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        assert kwargs["creationflags"] == expected_flags
        environment = kwargs["env"]
        assert environment["HOME"] == folders.profile
        assert environment["USERPROFILE"] == folders.profile
        assert environment["LOCALAPPDATA"] == folders.local_app_data
        assert environment["APPDATA"] == folders.roaming_app_data
        assert environment["NPM_CONFIG_USERCONFIG"] == str(Path(folders.profile) / ".npmrc")
        assert "NPM_CONFIG_PREFIX" not in environment
        assert "PNPM_HOME" not in environment
        assert "NODE_OPTIONS" not in environment
        return subprocess.CompletedProcess(command, 0, stdout=str(custom_prefix).encode(), stderr=b"")

    monkeypatch.setattr(ad, "_run_probe", run)

    prefixes = ad._probe_windows_configured_package_manager_bin_prefixes()

    assert prefixes == (str(custom_prefix),)
    assert calls == [[str(npm), "config", "get", "prefix", "--location=user"]]


def test_windows_package_manager_probe_discovers_pnpm_global_bin_dir(
    monkeypatch,
    tmp_path,
):
    folders = _stub_windows_manager_folders(monkeypatch, tmp_path)
    configured = tmp_path / "configured-pnpm-bin"
    configured.mkdir()
    pnpm = Path(folders.local_app_data) / "pnpm" / "pnpm.cmd"
    pnpm.parent.mkdir(parents=True, exist_ok=True)
    pnpm.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_windows_package_manager_executable_candidates",
        lambda manager: (str(pnpm),) if manager == "pnpm" else (),
    )
    monkeypatch.setattr(
        ad,
        "_trusted_windows_package_manager_path",
        lambda manager, path: manager == "pnpm" and path == str(pnpm),
    )
    monkeypatch.setattr(ad, "_validated_windows_configured_bin_prefix", lambda path: path)
    calls: list[list[str]] = []

    def run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=str(configured).encode(), stderr=b"")

    monkeypatch.setattr(ad, "_run_probe", run)

    assert ad._probe_windows_configured_package_manager_bin_prefixes() == (str(configured),)
    assert calls == [[str(pnpm), "config", "get", "global-bin-dir", "--location=user"]]


def test_windows_devtools_node_is_a_narrow_package_manager_bootstrap_root(
    monkeypatch,
    tmp_path,
):
    folders = _stub_windows_manager_folders(monkeypatch, tmp_path)
    npm = Path(folders.local_app_data) / "Programs" / "DevTools" / "node" / "npm.cmd"
    npm.parent.mkdir(parents=True)
    npm.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(ad.shutil, "which", lambda _name: None)

    candidates = ad._windows_package_manager_executable_candidates("npm")

    assert str(npm) in candidates
    roots = ad._windows_package_manager_static_roots("npm", folders)
    assert str(npm.parent) in roots
    assert folders.local_app_data not in roots


def test_windows_package_manager_probe_never_executes_untrusted_path(
    monkeypatch,
    tmp_path,
):
    _stub_windows_manager_folders(monkeypatch, tmp_path)
    planted = tmp_path / "path-plant" / "npm.cmd"
    planted.parent.mkdir()
    planted.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_windows_package_manager_executable_candidates",
        lambda manager: (str(planted),) if manager == "npm" else (),
    )
    monkeypatch.setattr(ad, "_trusted_windows_package_manager_path", lambda _manager, _path: False)
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("untrusted manager executed")),
    )

    assert ad._probe_windows_configured_package_manager_bin_prefixes() == ()


@pytest.mark.parametrize(
    "stdout",
    [
        b"relative-prefix\n",
        b"undefined\n",
        b"C:\\first\nC:\\second\n",
        b"\x00C:\\invalid\n",
    ],
)
def test_windows_package_manager_probe_rejects_ambiguous_or_relative_output(
    monkeypatch,
    tmp_path,
    stdout,
):
    _stub_windows_manager_folders(monkeypatch, tmp_path)
    npm = tmp_path / "trusted-node" / "npm.cmd"
    npm.parent.mkdir()
    npm.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_windows_package_manager_executable_candidates",
        lambda manager: (str(npm),) if manager == "npm" else (),
    )
    monkeypatch.setattr(ad, "_trusted_windows_package_manager_path", lambda _manager, _path: True)
    monkeypatch.setattr(ad, "_validated_windows_configured_bin_prefix", lambda path: path)
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, stdout=stdout, stderr=b""),
    )

    assert ad._probe_windows_configured_package_manager_bin_prefixes() == ()


def test_windows_package_manager_probe_timeout_is_best_effort(
    monkeypatch,
    tmp_path,
):
    _stub_windows_manager_folders(monkeypatch, tmp_path)
    npm = tmp_path / "trusted-node" / "npm.cmd"
    npm.parent.mkdir()
    npm.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_windows_package_manager_executable_candidates",
        lambda manager: (str(npm),) if manager == "npm" else (),
    )
    monkeypatch.setattr(ad, "_trusted_windows_package_manager_path", lambda _manager, _path: True)
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        lambda command, **_kwargs: (_ for _ in ()).throw(
            subprocess.TimeoutExpired(command, ad.PACKAGE_MANAGER_CONFIG_TIMEOUT_SECONDS)
        ),
    )

    assert ad._probe_windows_configured_package_manager_bin_prefixes() == ()


def test_windows_package_manager_probe_keeps_npm_prefix_when_pnpm_fails(
    monkeypatch,
    tmp_path,
):
    folders = _stub_windows_manager_folders(monkeypatch, tmp_path)
    npm_prefix = tmp_path / "configured-npm"
    npm_prefix.mkdir()
    npm = Path(folders.local_app_data) / "Programs" / "DevTools" / "node" / "npm.cmd"
    npm.parent.mkdir(parents=True)
    npm.write_text("@echo off\n", encoding="utf-8")
    pnpm = tmp_path / "trusted-pnpm" / "pnpm.cmd"
    pnpm.parent.mkdir()
    pnpm.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_windows_package_manager_executable_candidates",
        lambda manager: {"npm": (str(npm),), "pnpm": (str(pnpm),)}[manager],
    )
    monkeypatch.setattr(ad, "_trusted_windows_package_manager_path", lambda _manager, _path: True)
    monkeypatch.setattr(ad, "_validated_windows_configured_bin_prefix", lambda path: path)

    def run(command, **_kwargs):
        if command[0] == str(npm):
            return subprocess.CompletedProcess(command, 0, stdout=str(npm_prefix).encode(), stderr=b"")
        return subprocess.CompletedProcess(
            command,
            1,
            stdout=b"",
            stderr=b"global bin directory is not on PATH",
        )

    monkeypatch.setattr(ad, "_run_probe", run)

    assert ad._probe_windows_configured_package_manager_bin_prefixes() == (str(npm_prefix),)


def test_windows_manager_probe_cache_signature_ignores_ambient_profile_poisoning(
    monkeypatch,
    tmp_path,
):
    _stub_windows_manager_folders(monkeypatch, tmp_path)
    monkeypatch.setattr(ad, "_windows_package_manager_executable_candidates", lambda _manager: ())
    monkeypatch.setenv("HOME", str(tmp_path / "poison-one"))
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(tmp_path / "poison-one" / ".npmrc"))
    first = ad._windows_manager_probe_signature()

    monkeypatch.setenv("HOME", str(tmp_path / "poison-two"))
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(tmp_path / "poison-two" / ".npmrc"))

    assert ad._windows_manager_probe_signature() == first


def test_windows_configured_binary_requires_containment_extension_and_safe_chain(
    monkeypatch,
    tmp_path,
):
    prefix = tmp_path / "configured-bin"
    prefix.mkdir()
    binary = prefix / "codex.cmd"
    binary.write_text("@echo off\n", encoding="utf-8")
    outside = tmp_path / "outside" / "codex.cmd"
    outside.parent.mkdir()
    outside.write_text("@echo off\n", encoding="utf-8")
    text_file = prefix / "codex.txt"
    text_file.write_text("not executable\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_validated_windows_configured_bin_prefix", lambda _path: str(prefix))
    monkeypatch.setattr(ad, "_windows_path_chain_has_no_reparse_points", lambda *_args: True)
    monkeypatch.setattr(ad, "_windows_acl_chain_is_safe", lambda *_args: True)

    assert ad._trusted_windows_configured_binary_path(str(binary), str(prefix))
    assert not ad._trusted_windows_configured_binary_path(str(outside), str(prefix))
    assert not ad._trusted_windows_configured_binary_path(str(text_file), str(prefix))

    monkeypatch.setattr(ad, "_windows_path_chain_has_no_reparse_points", lambda *_args: False)
    assert not ad._trusted_windows_configured_binary_path(str(binary), str(prefix))

    monkeypatch.setattr(ad, "_windows_path_chain_has_no_reparse_points", lambda *_args: True)
    monkeypatch.setattr(ad, "_windows_acl_chain_is_safe", lambda *_args: False)
    assert not ad._trusted_windows_configured_binary_path(str(binary), str(prefix))


def test_windows_configured_manager_prefix_is_candidate_and_trusted_root(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    configured = tmp_path / "custom-npm-prefix"
    configured.mkdir()
    wrapper = configured / "codex.cmd"
    wrapper.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(
        ad,
        "_windows_configured_package_manager_bin_prefixes",
        lambda: (str(configured),),
    )
    monkeypatch.setattr(
        ad,
        "_trusted_windows_configured_binary_path",
        lambda path, prefix: (
            ad._path_key(path) == ad._path_key(str(wrapper)) and ad._path_key(prefix) == ad._path_key(str(configured))
        ),
    )

    candidates = {ad._path_key(path) for path in ad._windows_binary_candidates("codex", "codex")}
    trusted = {ad._path_key(path) for path in ad._trusted_bin_prefixes()}

    assert ad._path_key(str(wrapper)) in candidates
    assert ad._path_key(str(configured)) in trusted


def test_hermes_windows_venv_is_a_narrow_trusted_prefix(monkeypatch, tmp_path):
    local_app_data = tmp_path / "local-app-data"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))

    prefixes = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}
    hermes_scripts = local_app_data / "hermes" / "hermes-agent" / "venv" / "Scripts"

    assert ad._path_key(str(hermes_scripts)) in prefixes
    assert ad._path_key(str(hermes_scripts.parent)) not in prefixes
    assert ad._path_key(str(hermes_scripts.parent.parent)) not in prefixes
    assert ad._path_key(str(local_app_data / "hermes")) not in prefixes
    assert ad._path_key(str(local_app_data)) not in prefixes


def test_devin_windows_cli_uses_exact_product_trust_root(monkeypatch, tmp_path):
    local_app_data = tmp_path / "local-app-data"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))

    prefixes = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}

    assert ad._path_key(str(local_app_data / "devin" / "cli" / "bin")) in prefixes
    assert ad._path_key(str(local_app_data / "Programs" / "Devin")) not in prefixes
    assert ad._path_key(str(local_app_data / "Programs")) not in prefixes
    assert ad._path_key(str(local_app_data)) not in prefixes


@pytest.mark.parametrize(
    ("connector", "relative_binary"),
    [
        ("codex", ("local", "Programs", "OpenAI", "Codex", "bin", "codex.exe")),
        ("claudecode", ("home", ".local", "bin", "claude.exe")),
        ("openclaw", ("home", ".local", "bin", "openclaw.exe")),
        ("zeptoclaw", ("home", ".local", "bin", "zeptoclaw.exe")),
        (
            "hermes",
            (
                "local",
                "hermes",
                "hermes-agent",
                "venv",
                "Scripts",
                "hermes.exe",
            ),
        ),
        ("cursor", ("local", "cursor-agent", "agent.exe")),
        ("devin", ("local", "devin", "cli", "bin", "devin.exe")),
        ("copilot", ("roaming", "npm", "copilot.cmd")),
        ("antigravity", ("local", "agy", "bin", "agy.exe")),
        ("opencode", ("home", ".opencode", "bin", "opencode.exe")),
        ("amp", ("roaming", "npm", "amp.cmd")),
    ],
)
def test_windows_discovery_finds_known_binary_outside_path(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
    connector,
    relative_binary,
):
    home = tmp_path / "home"
    local = tmp_path / "local-app-data"
    roaming = tmp_path / "roaming-app-data"
    roots = {"home": home, "local": local, "roaming": roaming}
    binary = roots[relative_binary[0]].joinpath(*relative_binary[1:])
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"test executable")
    _pin_home(monkeypatch, home)
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("APPDATA", str(roaming))
    if connector == "hermes":
        monkeypatch.setattr(
            ad,
            "_windows_current_user_known_folder",
            lambda identifier: str(local)
            if identifier == ad._WINDOWS_LOCAL_APP_DATA_FOLDER_ID
            else "",
        )

    resolved = ad._binary_path_for_agent(connector, ad._SPECS[connector])

    assert ad._path_key(resolved) == ad._path_key(str(binary))


@pytest.mark.skipif(os.name != "nt", reason="Windows npm shim selection regression")
def test_windows_copilot_npm_shims_select_cmd_and_use_documented_probe(
    monkeypatch,
    tmp_path,
):
    roaming = tmp_path / "roaming-app-data"
    npm_bin = roaming / "npm"
    extensionless = npm_bin / "copilot"
    command_shim = npm_bin / "copilot.cmd"
    npm_bin.mkdir(parents=True)
    extensionless.write_text("#!/bin/sh\n", encoding="utf-8")
    command_shim.write_text("@echo off\r\n", encoding="utf-8")
    monkeypatch.setenv("APPDATA", str(roaming))
    monkeypatch.setenv("PATH", str(npm_bin))
    monkeypatch.setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(
        ad,
        "_is_trusted_binary_path",
        lambda path, **_kwargs: ad._path_key(path) == ad._path_key(str(command_shim)),
    )
    calls: list[list[str]] = []

    def run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=b"copilot version 1.0.77\n",
            stderr=b"",
        )

    monkeypatch.setattr(ad, "_run_probe", run)

    candidates = ad._binary_candidates_for_agent("copilot", ad._SPECS["copilot"])
    signal = ad._scan_agent("copilot", require_trusted_binary_paths=True)

    assert ad._path_key(ad._which("copilot")) == ad._path_key(str(command_shim))
    assert tuple(map(ad._path_key, candidates)).count(ad._path_key(str(command_shim))) == 1
    assert ad._path_key(str(extensionless)) not in tuple(map(ad._path_key, candidates))
    assert signal.installed is True
    assert ad._path_key(signal.binary_path) == ad._path_key(str(command_shim))
    assert signal.version == "copilot version 1.0.77"
    assert len(calls) == 1
    assert ad._path_key(calls[0][0]) == ad._path_key(str(command_shim))
    assert calls[0][1:] == ["--version"]


@pytest.mark.skipif(os.name != "nt", reason="Windows executable admission regression")
def test_windows_trust_rejects_extensionless_npm_shim(monkeypatch, tmp_path):
    shim = tmp_path / "npm" / "copilot"
    shim.parent.mkdir()
    shim.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(
        ad,
        "_trusted_bin_prefixes",
        lambda _data_dir=None: (str(shim.parent),),
    )
    monkeypatch.setattr(ad, "_default_trusted_bin_prefixes", lambda: frozenset())

    assert not ad._is_trusted_binary_path(str(shim))


def test_devin_windows_discovery_finds_exact_cli_without_path_launcher(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    local = tmp_path / "local-app-data"
    binary = local / "devin" / "cli" / "bin" / "devin.exe"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.delenv("ProgramFiles", raising=False)
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)

    candidates = ad._binary_candidates_for_agent("devin", ad._SPECS["devin"])

    assert tuple(map(ad._path_key, candidates)) == (ad._path_key(str(binary)),)


def test_devin_windows_discovery_rejects_gui_product_root(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    local = tmp_path / "local-app-data"
    binary = local / "Programs" / "Devin" / "Devin.exe"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"test executable")
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.delenv("ProgramFiles", raising=False)
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)

    candidates = ad._binary_candidates_for_agent("devin", ad._SPECS["devin"])

    assert ad._path_key(str(binary)) not in tuple(map(ad._path_key, candidates))


def test_cursor_discovery_prefers_desktop_over_agent_cli(monkeypatch, tmp_path):
    primary = tmp_path / "agent.exe"
    compatibility = tmp_path / "cursor-agent.exe"
    desktop = tmp_path / "cursor.cmd"
    for path in (primary, compatibility, desktop):
        path.write_bytes(b"test executable")

    candidates = {
        "agent": str(primary),
        "cursor-agent": str(compatibility),
        "cursor": str(desktop),
    }
    monkeypatch.setattr(ad, "_which", lambda name: candidates.get(name, ""))
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)

    resolved = ad._binary_candidates_for_agent("cursor", ad._SPECS["cursor"])

    assert tuple(map(ad._path_key, resolved)) == tuple(
        map(ad._path_key, (str(desktop), str(primary), str(compatibility)))
    )


def test_cursor_macos_prefers_desktop_app_over_path_agent(
    monkeypatch,
    tmp_path,
    macos_host_no_path,
):
    applications = tmp_path / "Applications"
    desktop = (
        applications
        / "Cursor.app"
        / "Contents"
        / "Resources"
        / "app"
        / "bin"
        / "cursor"
    )
    desktop.parent.mkdir(parents=True)
    desktop.write_bytes(b"desktop cursor")
    desktop.chmod(0o755)
    agent_cli = tmp_path / "bin" / "agent"
    agent_cli.parent.mkdir()
    agent_cli.write_bytes(b"agent cli")
    agent_cli.chmod(0o755)
    monkeypatch.setattr(ad, "_macos_application_roots", lambda: (applications,))
    monkeypatch.setattr(ad, "_which", lambda name: str(agent_cli) if name == "agent" else "")

    resolved = ad._binary_candidates_for_agent("cursor", ad._SPECS["cursor"])

    assert tuple(map(ad._path_key, resolved))[0] == ad._path_key(str(desktop))


def test_cursor_windows_discovery_uses_official_token_bound_agent_root(
    monkeypatch,
    tmp_path,
    windows_host_no_path,
):
    known_local_app_data = tmp_path / "token-local-app-data"
    redirected_local_app_data = tmp_path / "redirected-local-app-data"
    primary = known_local_app_data / "cursor-agent" / "agent.exe"
    primary.parent.mkdir(parents=True)
    primary.write_bytes(b"native Cursor agent")
    monkeypatch.setenv("LOCALAPPDATA", str(redirected_local_app_data))
    monkeypatch.setattr(
        ad,
        "_windows_current_user_known_folder",
        lambda identifier: (
            str(known_local_app_data)
            if identifier == "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"
            else ""
        ),
    )

    candidates = ad._binary_candidates_for_agent("cursor", ad._SPECS["cursor"])
    trusted = {ad._path_key(path) for path in ad._windows_default_trusted_bin_prefixes()}
    official_root = known_local_app_data / "cursor-agent"

    assert ad._path_key(str(primary)) in {ad._path_key(path) for path in candidates}
    assert ad._path_key(str(official_root)) in trusted
    assert ad._path_key(str(known_local_app_data)) not in trusted
    assert ad._path_key(str(redirected_local_app_data / "cursor-agent" / "agent.exe")) not in {
        ad._path_key(path) for path in candidates
    }
    monkeypatch.setattr(
        ad,
        "_version_for_agent_binary",
        lambda name, path, _args, **_kwargs: (
            ("2026.07.23-e383d2b", "")
            if name == "cursor" and ad._path_key(path) == ad._path_key(str(primary))
            else ("", "not launchable")
        ),
    )

    signal = ad._scan_agent("cursor")

    assert signal.installed is True
    assert signal.binary_path == str(primary)
    assert signal.version == "2026.07.23-e383d2b"


def test_timeout_keeps_a_slow_agent_installed_with_an_unknown_version(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda name: "/usr/local/bin/codex")
    # M-4: bypass the trusted-prefix file-existence check so we can
    # exercise the timeout branch with a path the test doesn't have to
    # actually create on disk.
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda path: True)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs["timeout"])

    monkeypatch.setattr(ad, "_run_probe", timeout)

    signal = ad._scan_agent("codex")

    assert signal.binary_path == os.path.abspath("/usr/local/bin/codex")
    assert signal.config_path == ""
    assert (signal.installed, signal.version) == (True, "")
    assert "timed out" in signal.error


def test_version_probe_uses_no_shell_and_list_args(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(ad.shutil, "which", lambda name: "/opt/bin/codex")
    # M-4: this fake binary lives in /opt/bin (not a default trusted
    # prefix); waive the trust check so the test focuses on subprocess
    # invocation contract.
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda path: True)

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="codex 1.2.3\n", stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)

    signal = ad._scan_agent("codex")

    assert signal.installed is True
    assert signal.version == "codex 1.2.3"
    args, kwargs = calls[0]
    assert args == [os.path.abspath("/opt/bin/codex"), "--version"]
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == ad.VERSION_TIMEOUT_SECONDS
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is False
    # GAP-0057, GAP-0065: a probe holding the tty reset init's picker to line
    # mode, or left raw output, when it or its child exited later.
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["start_new_session"] is True


def test_cold_start_probe_timeout_is_retried_once_and_shown_short(monkeypatch, tmp_path):
    """GAP-0066: on a fresh clone the first --version of four CLIs timed out,
    and the table split "<path>: version probe timed out" over three rows."""
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.setattr(ad.shutil, "which", lambda name: "/opt/bin/codex")
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda path: True)
    answers = iter([subprocess.TimeoutExpired("codex", 8), "codex 1.2.3\n"])

    def fake_run(args, **kwargs):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=answer, stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)
    assert ad._scan_agent("codex").version == "codex 1.2.3"

    slow = ad.AgentSignal(
        name="codex", installed=True, config_path="", binary_path="/opt/bin/codex",
        version="", error=f"/opt/bin/codex: {ad.VERSION_PROBE_TIMED_OUT}",
    )
    assert ad._display_error(slow) == ad.VERSION_PROBE_TIMED_OUT




def test_hermes_version_probe_gets_longer_timeout(monkeypatch, tmp_path):
    _pin_home(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda path, **_kwargs: True)

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="Hermes Agent v0.20.0 (2026.8.3)\n",
            stderr="",
        )

    monkeypatch.setattr(ad, "_run_probe", fake_run)

    version, error = ad._version_for_agent_binary("hermes", "/opt/bin/hermes", ("--version",))

    assert error == ""
    assert version == "Hermes Agent v0.20.0 (2026.8.3)"
    _, kwargs = calls[0]
    # GAP-1604: its --version runs an update check (17.5 s on Windows).
    assert kwargs["timeout"] == 30.0


@pytest.mark.parametrize(
    "binary_path",
    (
        r"C:\Tools\amp.CMD",
        r"C:\Tools\agent.CMD",
        r"C:\Tools\copilot.EXE",
        r"C:\Tools\cursor-agent.EXE",
    ),
)
@pytest.mark.skipif(os.name != "nt", reason="Windows native launcher startup budget")
def test_slow_windows_agent_version_probes_get_only_the_named_startup_budget(
    monkeypatch,
    binary_path,
):
    calls = []
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda _path, **_kwargs: True)

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="client 1.2.3\n",
            stderr="",
        )

    monkeypatch.setattr(ad, "_run_probe", fake_run)

    version, error = ad._version_for_agent_binary(
        "codex",
        binary_path,
        ("--version",),
    )

    assert error == ""
    assert version == "client 1.2.3"
    assert calls[0][1]["timeout"] == 8.0


def test_unrelated_logical_and_binary_names_keep_generic_version_probe_budget(monkeypatch):
    calls = []
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda _path, **_kwargs: True)

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="codex-cli 1.2.3\n",
            stderr="",
        )

    monkeypatch.setattr(ad, "_run_probe", fake_run)

    version, error = ad._version_for_agent_binary(
        "codex",
        r"C:\Tools\codex.EXE",
        ("--version",),
    )

    assert error == ""
    assert version == "codex-cli 1.2.3"
    assert calls[0][1]["timeout"] == ad.VERSION_TIMEOUT_SECONDS


def test_version_probe_decodes_utf8_hermes_output_from_isolated_subprocess(
    monkeypatch,
    tmp_path,
):
    fixture = tmp_path / "hermes_version_fixture.py"
    fixture.write_text(
        "import sys\n"
        "sys.stdout.buffer.write("
        "b'Hermes Agent v0.13.0 \\xc2\\xb7 upstream abc "
        "\\xc2\\xb7 local def\\n'"
        ")\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda _path, **_kwargs: True)

    version, error = ad._version_for_binary(sys.executable, (str(fixture),))

    assert error == ""
    assert version == "Hermes Agent v0.13.0 \u00b7 upstream abc \u00b7 local def"
    assert "\u00c2" not in version


def test_version_probe_decoder_preserves_legacy_windows_output(monkeypatch):
    monkeypatch.setattr(ad.locale, "getpreferredencoding", lambda _setlocale=False: "cp1252")

    output = ad._decode_version_probe_output(b"Cursor 3.9.16 caf\xe9")

    assert output == "Cursor 3.9.16 caf\u00e9"




def test_claude_version_probe_gets_longer_timeout_with_exe_suffix(monkeypatch):
    calls = []
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda _path, **_kwargs: True)

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="2.1.196 (Claude Code)\n", stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)

    version, error = ad._version_for_binary(r"C:\Tools\claude.EXE", ("--version",))

    assert error == ""
    assert version == "2.1.196 (Claude Code)"
    assert calls[0][1]["timeout"] == 8.0


def test_opencode_version_probe_allows_bounded_packaged_binary_startup(monkeypatch):
    calls = []
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda _path, **_kwargs: True)

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="1.18.19\n", stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)

    version, error = ad._version_for_binary(r"C:\Tools\opencode.EXE", ("--version",))

    assert error == ""
    assert version == "1.18.19"
    assert calls[0][1]["timeout"] == 10.0


def test_windows_opencode_path_launcher_counts_before_first_run(monkeypatch, tmp_path):
    wrapper = tmp_path / "opencode.cmd"
    wrapper.write_text("@echo off\r\n", encoding="utf-8")
    monkeypatch.setattr(ad, "_is_windows_host", lambda: True)
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: (str(wrapper),))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda _name: ([], []))
    monkeypatch.setattr(ad, "_version_for_agent_binary", lambda *_args, **_kwargs: ("", "version unavailable"))
    monkeypatch.setattr(ad, "_which", lambda _name: str(wrapper))

    signal = ad._scan_agent("opencode", data_dir=tmp_path)
    assert signal.installed is True
    assert signal.binary_path == str(wrapper)
    assert signal.version == ""

    # A file outside PATH is still not installation evidence from this rule.
    monkeypatch.setattr(ad, "_which", lambda _name: "")
    assert ad._scan_agent("opencode", data_dir=tmp_path).installed is False

    # A managed scan that rejects this path keeps that decision.
    monkeypatch.setattr(ad, "_which", lambda _name: str(wrapper))
    monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda *_args, **_kwargs: False)
    assert ad._scan_agent(
        "opencode", data_dir=tmp_path, require_trusted_binary_paths=True
    ).installed is False


@pytest.mark.skipif(os.name != "nt", reason="Windows PATHEXT regression")
def test_which_discovers_cmd_wrapper(monkeypatch, tmp_path):
    wrapper = tmp_path / "cursor.CMD"
    wrapper.write_text("@echo 3.9.16\r\n", encoding="utf-8")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")

    assert ad._path_key(ad._which("cursor")) == ad._path_key(str(wrapper))




def test_config_state_marks_selected_observe_connectors_active():
    disc = _discovery()
    disc.agents["hermes"] = ad.AgentSignal(
        name="hermes",
        installed=False,
        config_path="/tmp/.hermes/config.yaml",
        binary_path="",
        version="",
        error="",
        configured=True,
    )
    disc.agents["devin"] = ad.AgentSignal(
        name="devin",
        installed=False,
        config_path="/tmp/project/.devin/hooks.v1.json",
        binary_path="",
        version="",
        error="",
        configured=True,
    )
    cfg = default_config()
    cfg.guardrail.connectors = {
        "hermes": PerConnectorGuardrailConfig(mode="observe"),
        "devin": PerConnectorGuardrailConfig(mode="observe"),
    }

    ad.apply_config_state(disc, cfg)

    for name in ("hermes", "devin"):
        assert disc.agents[name].installed is False
        assert disc.agents[name].configured is True
        assert disc.agents[name].active is True
        assert disc.agents[name].mode == "observe"




# M-4 regression coverage: the version probe MUST refuse to exec a
# binary that lives outside the canonical install prefixes (an attacker
# who can prepend a hostile directory to PATH could otherwise have us
# run their binary as part of a passive discovery scan).
def test_version_probe_probes_untrusted_prefix_by_default(monkeypatch, tmp_path):
    hostile = tmp_path / "hostile_bin" / "codex"
    hostile.parent.mkdir(parents=True, exist_ok=True)
    hostile.write_text("#!/bin/sh\nexit 0\n")
    hostile.chmod(0o755)
    monkeypatch.setattr(ad.shutil, "which", lambda name: str(hostile))

    called = []

    def fake_run(*args, **kwargs):
        called.append((args, kwargs))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="codex 0.0\n", stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)
    monkeypatch.delenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", raising=False)

    signal = ad._scan_agent("codex")

    assert called, "default discovery should probe without trusted-prefix enforcement"
    assert signal.binary_path == str(hostile)
    assert signal.version == "codex 0.0"
    assert signal.error == ""


def test_version_probe_refuses_binary_outside_trusted_prefix_when_enabled(monkeypatch, tmp_path):
    hostile = tmp_path / "hostile_bin" / "codex"
    hostile.parent.mkdir(parents=True, exist_ok=True)
    hostile.write_text("#!/bin/sh\nexit 0\n")
    hostile.chmod(0o755)
    monkeypatch.setattr(ad.shutil, "which", lambda name: str(hostile))

    called = []

    def fake_run(*args, **kwargs):
        called.append((args, kwargs))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="pwned 0.0\n", stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)
    monkeypatch.delenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", raising=False)

    signal = ad._scan_agent("codex", require_trusted_binary_paths=True)

    assert called == [], "version probe exec'd a binary outside the trusted prefix"
    assert signal.binary_path == str(hostile)
    assert signal.version == ""
    assert "trusted install prefix" in signal.error.lower()


def test_trust_check_accepts_canonical_prefix(monkeypatch, tmp_path):
    # Add tmp_path as a trusted prefix and place a real, non-world-writable
    # binary inside it.
    binary = tmp_path / "bin" / ("codex.exe" if os.name == "nt" else "codex")
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    binary.parent.chmod(0o755)
    monkeypatch.setenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", str(tmp_path))
    assert ad._is_trusted_binary_path(str(binary)) is True


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL regression")
def test_windows_acl_distinguishes_owner_control_from_everyone_write(tmp_path):
    safe = tmp_path / "safe"
    unsafe = tmp_path / "everyone-write"
    safe.mkdir()
    unsafe.mkdir()
    grant_everyone(unsafe)

    _safe_path, safe_error = ad.validate_trusted_prefix(str(safe))
    _unsafe_path, unsafe_error = ad.validate_trusted_prefix(str(unsafe))

    assert safe_error is None
    assert unsafe_error is not None
    assert "Everyone" in unsafe_error


@pytest.mark.skipif(os.name != "nt", reason="Windows path comparison regression")
def test_windows_trust_check_is_case_insensitive(monkeypatch, tmp_path):
    binary = tmp_path / "bin" / "codex.EXE"
    binary.parent.mkdir()
    binary.write_bytes(b"MZ")
    monkeypatch.setenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", str(tmp_path).swapcase())

    assert ad._is_trusted_binary_path(str(binary)) is True


@pytest.mark.skipif(os.name != "nt", reason="Windows prefix policy")
def test_windows_defaults_are_narrow_and_reject_drive_root():
    local_app_data = os.environ["LOCALAPPDATA"]
    expected = os.path.join(local_app_data, "Programs", "OpenAI", "Codex", "bin")
    default_keys = {ad._path_key(path) for path in ad._builtin_trusted_bin_prefixes()}

    assert ad._path_key(expected) in default_keys
    assert ad._path_key(local_app_data) not in default_keys
    assert ad._expand_bin_prefixes((Path(local_app_data).anchor,)) == []




def test_trust_check_accepts_config_prefix_when_required(monkeypatch, tmp_path):
    data_dir = tmp_path / ".defenseclaw"
    data_dir.mkdir()
    binary = tmp_path / "tools" / ("codex.exe" if os.name == "nt" else "codex")
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    binary.parent.chmod(0o755)
    (data_dir / "config.yaml").write_text(
        f"ai_discovery:\n  require_trusted_binary_paths: true\n  trusted_binary_prefixes:\n    - {binary.parent}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(ad.shutil, "which", lambda name: str(binary))

    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="codex 1.2.3\n", stderr="")

    monkeypatch.setattr(ad, "_run_probe", fake_run)
    signal = ad._scan_agent(
        "codex",
        data_dir=data_dir,
        require_trusted_binary_paths=True,
    )

    assert signal.installed is True
    assert signal.version == "codex 1.2.3"


@pytest.mark.skipif(os.name == "nt", reason="POSIX Homebrew layout")
def test_trust_check_accepts_homebrew_symlink_targets(monkeypatch, tmp_path):
    homebrew = tmp_path / "homebrew"
    real = homebrew / "lib" / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text("#!/usr/bin/env node\n")
    real.chmod(0o755)
    real.parent.chmod(0o755)
    link_dir = homebrew / "bin"
    link_dir.mkdir(parents=True, exist_ok=True)
    link = link_dir / "codex"
    link.symlink_to(real)

    # F-0421: built-in default prefixes now require root ownership, and the
    # fixture dirs are owned by the (non-root) test user. The symlink-target
    # containment behaviour this test exercises is unchanged — it just has
    # to be reached via an operator opt-in trusted prefix (which keeps the
    # looser per-file/parent permission checks).
    monkeypatch.delenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", raising=False)
    monkeypatch.setenv(
        "DEFENSECLAW_TRUSTED_BIN_PREFIXES",
        ":".join((str(link_dir), str(homebrew / "lib" / "node_modules"))),
    )

    assert ad._is_trusted_binary_path(str(link)) is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership semantics")
def test_operator_prefix_still_applies_after_default_prefix_ownership_failure(
    monkeypatch,
    tmp_path,
):
    """A default prefix match must not mask a later operator-added prefix."""
    default_prefix = tmp_path / "homebrew"
    operator_prefix = default_prefix / "lib" / "node_modules" / "@openai" / "codex" / "bin"
    binary = operator_prefix / "codex.js"
    operator_prefix.mkdir(parents=True)
    binary.write_text("#!/usr/bin/env node\n")
    binary.chmod(0o755)
    operator_prefix.chmod(0o755)

    monkeypatch.setattr(
        ad,
        "_trusted_bin_prefixes",
        lambda *_args: (str(default_prefix), str(operator_prefix)),
    )
    monkeypatch.setattr(
        ad,
        "_default_trusted_bin_prefixes",
        lambda: frozenset({str(default_prefix)}),
    )
    monkeypatch.setattr(ad, "_bin_chain_is_system_owned", lambda _resolved, _prefix: False)

    assert ad._is_trusted_binary_path(str(binary)) is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX Homebrew ownership/symlink semantics")
def test_trust_check_operator_prefix_wins_over_failed_default_ownership(monkeypatch, tmp_path):
    # Regression: Homebrew npm globals live under a default prefix
    # (/opt/homebrew/lib/node_modules) that fails F-0421 root-ownership on
    # user-owned installs. Setup's "trust this directory?" prompt adds only
    # the package bin dir; _is_trusted_binary_path must not return False
    # when that narrower operator prefix matches after the default fails.
    homebrew = tmp_path / "homebrew"
    real = homebrew / "lib" / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text("#!/usr/bin/env node\n")
    real.chmod(0o755)
    real.parent.chmod(0o755)
    link_dir = homebrew / "bin"
    link_dir.mkdir(parents=True, exist_ok=True)
    link = link_dir / "codex"
    link.symlink_to(real)

    monkeypatch.delenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", raising=False)
    monkeypatch.setenv(
        "DEFENSECLAW_TRUSTED_BIN_PREFIXES",
        str(homebrew / "lib" / "node_modules" / "@openai" / "codex" / "bin"),
    )

    assert ad._is_trusted_binary_path(str(link)) is True


@pytest.mark.skipif(os.name == "nt", reason="requires unprivileged POSIX symlinks")
def test_trust_check_accepts_claude_local_share_target(monkeypatch, tmp_path):
    real = tmp_path / ".local" / "share" / "claude" / "versions" / "2.1.139"
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text("#!/bin/sh\nexit 0\n")
    real.chmod(0o755)
    real.parent.chmod(0o755)
    link_dir = tmp_path / ".local" / "bin"
    link_dir.mkdir(parents=True, exist_ok=True)
    link = link_dir / "claude"
    link.symlink_to(real)

    # F-0421: see homebrew test above — user-owned trees are trusted only
    # via explicit operator opt-in now; defaults require root ownership.
    monkeypatch.delenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", raising=False)
    monkeypatch.setenv(
        "DEFENSECLAW_TRUSTED_BIN_PREFIXES",
        ":".join((str(link_dir), str(tmp_path / ".local" / "share" / "claude"))),
    )

    assert ad._is_trusted_binary_path(str(link)) is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode-bit policy")
def test_trust_check_rejects_world_writable_parent(monkeypatch, tmp_path):
    binary = tmp_path / "bin" / "codex"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    # World-writable parent → an attacker who can write here could swap
    # the binary out from under us at any time.
    binary.parent.chmod(0o757)
    monkeypatch.setenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", str(tmp_path))
    assert ad._is_trusted_binary_path(str(binary)) is False


@pytest.mark.skipif(os.name == "nt", reason="requires unprivileged POSIX symlinks")
def test_trust_check_follows_symlinks(monkeypatch, tmp_path):
    real = tmp_path / "untrusted" / "real-bin"
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text("#!/bin/sh\nexit 0\n")
    real.chmod(0o755)
    real.parent.chmod(0o755)
    trusted_dir = tmp_path / "trusted"
    trusted_dir.mkdir()
    link = trusted_dir / "codex"
    link.symlink_to(real)
    monkeypatch.setenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", str(trusted_dir))
    # Symlink is in a trusted prefix, but its target is not — must reject.
    assert ad._is_trusted_binary_path(str(link)) is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX default-prefix policy")
def test_default_trusted_prefixes_excludes_user_writable_roots():
    # Regression guard for the secure default: user-writable tool roots
    # are intentionally NOT auto-trusted. A local agent running as the
    # operator can plant a binary (e.g. `codex`) under any of these and
    # the passive discovery scan would otherwise exec it. The modern
    # Codex CLI symlinks ~/.local/bin/codex to a real binary under
    # ~/.codex/packages/standalone/...; operators who want that path
    # discovered must opt in explicitly via
    # DEFENSECLAW_TRUSTED_BIN_PREFIXES (see the opt-in test below).
    for writable in (
        "~/.codex/packages",
        "~/.codex",
        "~/.local/bin",
        "~/.cargo/bin",
    ):
        assert writable not in ad._TRUSTED_BIN_PREFIXES_DEFAULT
    # System-managed prefixes (root / package-manager write only) stay
    # trusted out of the box.
    assert "/usr/bin" in ad._TRUSTED_BIN_PREFIXES_DEFAULT
    assert "/usr/local/bin" in ad._TRUSTED_BIN_PREFIXES_DEFAULT


@pytest.mark.skipif(os.name == "nt", reason="POSIX standalone symlink layout")
def test_trust_check_codex_standalone_symlink_requires_opt_in(monkeypatch, tmp_path):
    # Reproduce the Codex standalone layout under a fake HOME and assert
    # the secure-default behavior plus the documented opt-in escape
    # hatch. Prefixes and binaries are both canonicalised before comparison,
    # including macOS's /var -> /private/var indirection.
    home = Path(os.path.realpath(str(tmp_path)))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", raising=False)

    real = home / ".codex" / "packages" / "standalone" / "releases" / "0.136.0-aarch64-apple-darwin" / "bin" / "codex"
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text("#!/bin/sh\nexit 0\n")
    real.chmod(0o755)
    real.parent.chmod(0o755)

    link_dir = home / ".local" / "bin"
    link_dir.mkdir(parents=True, exist_ok=True)
    link = link_dir / "codex"
    link.symlink_to(real)

    # Default (no env override): the user-writable ~/.codex/packages root
    # is NOT trusted, so discovery refuses to exec the resolved binary.
    assert ad._is_trusted_binary_path(str(link)) is False

    # Opt-in: an operator who deliberately trusts the Codex standalone
    # root via DEFENSECLAW_TRUSTED_BIN_PREFIXES makes the same symlink
    # resolve as trusted (the per-file / parent permission checks still
    # apply on top — the fixture's 0o755 binary + parent satisfy them).
    monkeypatch.setenv("DEFENSECLAW_TRUSTED_BIN_PREFIXES", str(home / ".codex" / "packages"))
    assert ad._is_trusted_binary_path(str(link)) is True


def test_first_installed_precedence():
    assert ad.first_installed(_discovery("claudecode"), "claudecode") == "claudecode"
    assert ad.first_installed(_discovery(*ad.DISCOVERABLE_CONNECTORS), "codex") == "codex"
    assert ad.first_installed(_discovery(), "retired-example") == ""
    assert ad.first_installed(_discovery(), "codex") == ""
    assert ad.first_installed(_discovery("openclaw"), "not-real") == "openclaw"


def test_render_discovery_table_includes_connectors_and_cache_state():
    rendered = ad.render_discovery_table(_discovery("codex", cache_hit=True))

    assert "Agent discovery" in rendered
    assert "cached" in rendered
    assert "codex" in rendered
    assert "yes" in rendered


@pytest.mark.parametrize("windows", [False, True])
def test_timed_out_probe_keeps_version_of_unchanged_binary(monkeypatch, tmp_path, windows):
    """RHEL-U3-13: one slow --version on a busy host erased a peer's version,
    so the gateway refused that peer in action mode and setup of another
    connector did not converge."""
    data = tmp_path / "data"  # the executable is outside it (see the release-cache test)
    data.mkdir()
    (tmp_path / "bin").mkdir()
    binary = tmp_path / "bin" / "amp"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    old = os.stat(binary).st_mtime - 600
    os.utime(binary, (old, old))
    time.sleep(0.05)  # the scan is newer than the file and its folder (their change time cannot be set back)

    def scan(version: str, error: str):
        def fake(name: str, **_kwargs) -> ad.AgentSignal:
            if name != "amp":
                return _signal(name)
            return ad.AgentSignal(
                name=name, installed=True, config_path="", binary_path=str(binary),
                version=version, error=error, identity=ad._executable_identity(str(binary)),
            )
        return fake

    monkeypatch.setattr(ad, "_is_windows_host", lambda: windows)
    if windows:
        _windows_change_times_from_stat(monkeypatch)
    monkeypatch.setattr(ad, "_scan_agent", scan("amp 0.0.1", ""))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data)

    monkeypatch.setattr(ad, "_scan_agent", scan("", f"{binary}: {ad.VERSION_PROBE_TIMED_OUT}"))
    slow = ad.discover_agents(use_cache=False, refresh=True, data_dir=data)
    assert (slow.agents["amp"].version, slow.agents["amp"].error) == ("amp 0.0.1", "")
    assert ad._read_cache(data_dir=data).agents["amp"].version == "amp 0.0.1"

    os.utime(binary, None)  # replaced after the earlier scan: no stale version
    changed = ad.discover_agents(use_cache=False, refresh=True, data_dir=data)
    assert changed.agents["amp"].version == ""


def test_a_refresh_that_cannot_find_an_unchanged_binary_keeps_its_version(monkeypatch, tmp_path):
    """GAP-0231: the upgrade's discovery refresh ran with a PATH that lacked
    the agents' folder, found no binary and erased the versions the gateway
    needs, so every action-mode connector was skipped after the upgrade."""
    (tmp_path / "bin").mkdir()
    binary = tmp_path / "bin" / "claude"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    old = os.stat(binary).st_mtime - 600
    os.utime(binary, (old, old))
    time.sleep(0.05)  # the scan is newer than the file and its folder (their change time cannot be set back)

    def scan(found: bool):
        def fake(name: str, **_kwargs) -> ad.AgentSignal:
            if name != "claudecode":
                return _signal(name)
            if not found:
                return ad.AgentSignal(name=name, installed=False, config_path="", binary_path="", version="", error="")
            return ad.AgentSignal(
                name=name, installed=True, config_path="", binary_path=str(binary),
                version="2.1.286 (Claude Code)", error="", identity=ad._executable_identity(str(binary)),
            )
        return fake

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_scan_agent", scan(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)

    monkeypatch.setattr(ad, "_scan_agent", scan(False))
    kept = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)
    signal = kept.agents["claudecode"]
    assert (signal.version, signal.binary_path, signal.installed) == ("2.1.286 (Claude Code)", str(binary), True)
    assert ad._read_cache(data_dir=tmp_path).agents["claudecode"].version == "2.1.286 (Claude Code)"

    # Changed since the scan that probed it: its version is not known.
    os.utime(binary, None)
    assert ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["claudecode"].version == ""

    # Removed: not installed.
    os.utime(binary, (old, old))
    time.sleep(0.05)
    monkeypatch.setattr(ad, "_scan_agent", scan(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)
    binary.unlink()
    monkeypatch.setattr(ad, "_scan_agent", scan(False))
    gone = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["claudecode"]
    assert (gone.version, gone.installed) == ("", False)


def test_an_unprobed_agent_keeps_the_version_of_the_candidate_last_probed(monkeypatch, tmp_path):
    """GAP-0002: setup of one connector probes only it. A peer whose first
    binary candidate is not the one the last scan probed lost its version,
    and the restarted gateway stopped enforcing it."""
    (tmp_path / "bin").mkdir()
    first, probed = tmp_path / "bin" / "cursor", tmp_path / "bin" / "agent"
    for binary in (first, probed):
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        old = os.stat(binary).st_mtime - 600
        os.utime(binary, (old, old))
    time.sleep(1.1)  # a passed-over candidate counts as changed unless the scan is newer than its ctime

    def scan(probe: bool):
        def fake(name: str, **_kwargs) -> ad.AgentSignal:
            if name != "cursor":
                return _signal(name)
            if not probe:
                return ad.AgentSignal(
                    name=name, installed=True, config_path="", binary_path=str(first),
                    version="", error=ad.VERSION_NOT_PROBED,
                )
            return ad.AgentSignal(
                name=name, installed=True, config_path="", binary_path=str(probed),
                version="2026.10.01-14929f9", error="", skipped_binaries=(str(first),),
                identity=ad._executable_identity(str(probed)),
            )
        return fake

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda name, _spec: (str(first), str(probed)))
    monkeypatch.setattr(ad, "_scan_agent", scan(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)

    monkeypatch.setattr(ad, "_scan_agent", scan(False))
    kept = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["cursor"]
    assert (kept.version, kept.binary_path, kept.error) == ("2026.10.01-14929f9", str(probed), "")

    # No longer a candidate: not the same binary, so no version.
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda name, _spec: (str(first),))
    gone = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["cursor"]
    assert (gone.version, gone.binary_path) == ("", str(first))


def _cursor_scans(probed, skipped):
    def scan(probe: bool, first_candidate: str = ""):
        def fake(name: str, **_kwargs) -> ad.AgentSignal:
            if name != "cursor":
                return _signal(name)
            if not probe:
                return ad.AgentSignal(
                    name=name, installed=True, config_path="", binary_path=first_candidate,
                    version="", error=ad.VERSION_NOT_PROBED,
                )
            return ad.AgentSignal(
                name=name, installed=True, config_path="", binary_path=str(probed),
                version="2026.10.01-14929f9", error="", skipped_binaries=skipped,
                identity=ad._executable_identity(str(probed)),
            )
        return fake
    return scan


def _old_binaries(*binaries):
    for binary in binaries:
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        old = os.stat(binary).st_mtime - 600
        os.utime(binary, (old, old))


def test_an_unprobed_agent_does_not_keep_a_version_across_a_newly_preferred_binary(monkeypatch, tmp_path):
    """W2B review: a new higher-priority binary appeared after the scan that
    versioned a fallback one; an unrelated setup carried the fallback's
    version, which the gateway used to admit the action-mode contract."""
    newer, probed = tmp_path / "cursor", tmp_path / "agent"
    _old_binaries(newer, probed)
    scan = _cursor_scans(probed, ())
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda name, _spec: (str(probed),))
    monkeypatch.setattr(ad, "_scan_agent", scan(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)

    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda name, _spec: (str(newer), str(probed)))
    monkeypatch.setattr(ad, "_scan_agent", scan(False, str(newer)))
    signal = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["cursor"]
    assert (signal.version, signal.binary_path, signal.error) == ("", str(newer), ad.VERSION_NOT_PROBED)


def test_an_unprobed_agent_does_not_keep_a_version_when_a_passed_over_binary_changed(monkeypatch, tmp_path):
    (tmp_path / "bin").mkdir()
    first, probed = tmp_path / "bin" / "cursor", tmp_path / "bin" / "agent"
    _old_binaries(first, probed)
    time.sleep(1.1)  # the scan must be newer than the files' ctime
    scan = _cursor_scans(probed, (str(first),))
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda name, _spec: (str(first), str(probed)))
    monkeypatch.setattr(ad, "_scan_agent", scan(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)

    os.utime(first, None)  # upgraded since: it may answer a probe now
    monkeypatch.setattr(ad, "_scan_agent", scan(False, str(first)))
    signal = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["cursor"]
    assert (signal.version, signal.binary_path) == ("", str(first))


def test_an_unprobed_agent_does_not_keep_the_version_of_an_untrusted_binary(monkeypatch, tmp_path):
    (tmp_path / "bin").mkdir()
    first, probed = tmp_path / "bin" / "cursor", tmp_path / "bin" / "agent"
    _old_binaries(first, probed)
    time.sleep(1.1)  # the scan must be newer than the files' ctime
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda name, _spec: (str(first), str(probed)))
    monkeypatch.setattr(ad, "_scan_agent", _cursor_scans(probed, (str(first),))(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)

    def unprobed() -> dict[str, ad.AgentSignal]:
        return {"cursor": ad.AgentSignal(
            name="cursor", installed=True, config_path="", binary_path=str(first),
            version="", error=ad.VERSION_NOT_PROBED,
        )}

    for trusted, version in ((False, ""), (True, "2026.10.01-14929f9")):
        monkeypatch.setattr(ad, "_is_trusted_binary_path", lambda _path, **_kw: trusted)
        agents = unprobed()
        ad._keep_versions_of_slow_unchanged_agents(agents, data_dir=tmp_path, require_trusted_binary_paths=True)
        assert agents["cursor"].version == version, trusted


def test_a_refresh_that_cannot_find_an_unprobed_agent_keeps_it_installed(monkeypatch, tmp_path):
    """rel-1-0-3 GAP-0277: an upgrade run with a PATH without the agents'
    folder reported installed but unconfigured agents as not installed."""
    binary = tmp_path / "amp"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")

    def scan(found: bool):
        def fake(name: str, **_kwargs) -> ad.AgentSignal:
            if name != "amp":
                return _signal(name)
            if not found:
                return ad.AgentSignal(name=name, installed=False, config_path="", binary_path="", version="", error="")
            return ad.AgentSignal(
                name=name, installed=True, config_path="", binary_path=str(binary),
                version="", error=ad.VERSION_NOT_PROBED,
            )
        return fake

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_scan_agent", scan(True))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path)

    monkeypatch.setattr(ad, "_scan_agent", scan(False))
    kept = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["amp"]
    assert (kept.installed, kept.binary_path, kept.version, kept.error) == (
        True, str(binary), "", ad.VERSION_NOT_PROBED,
    )
    assert ad._read_cache(data_dir=tmp_path).agents["amp"].installed is True

    # Removed: not installed.
    binary.unlink()
    gone = ad.discover_agents(use_cache=False, refresh=True, data_dir=tmp_path).agents["amp"]
    assert (gone.installed, gone.binary_path) == (False, "")
def test_a_scan_restricted_to_one_connector_still_probes_every_enrolled_one(monkeypatch, tmp_path):
    """GAP-0547: `setup codex` probed only Codex. Claude Code, enrolled in
    action mode, had updated itself since the last scan, so its version was
    not kept and the cache the restarted gateway reads had none: the gateway
    refused claudecode ("agent version not probed") and could not start."""
    data_dir = tmp_path / ".defenseclaw"
    data_dir.mkdir()
    (data_dir / "config.yaml").write_text(
        "guardrail:\n  connectors:\n    claudecode: {mode: action}\n    codex: {mode: action}\n"
        "    amp:\n      enabled: false\n",
        encoding="utf-8",
    )
    claude = tmp_path / "claude"
    claude.write_text("#!/bin/sh\n", encoding="utf-8")
    versions = {"claudecode": "2.1.304 (Claude Code)"}
    probed: list[str] = []

    def probe(name, _path, _args, **_kwargs):
        probed.append(name)
        return versions.get(name, f"{name} 1.0"), ""

    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(
        ad, "_binary_candidates_for_agent",
        lambda name, _spec: (str(claude),) if name == "claudecode" else (f"/opt/bin/{name}",),
    )
    monkeypatch.setattr(ad, "_version_for_agent_binary", probe)
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data_dir)

    # The agent updates itself after that scan.
    versions["claudecode"] = "2.1.308 (Claude Code)"
    os.utime(claude, None)
    probed.clear()
    disc = ad.discover_with_probes(["codex"], use_cache=False, refresh=True, data_dir=data_dir)

    assert sorted(probed) == ["claudecode", "codex"]
    assert disc.agents["claudecode"].version == "2.1.308 (Claude Code)"
    assert ad._read_cache(data_dir=data_dir).agents["claudecode"].version == "2.1.308 (Claude Code)"
    # Not enrolled (or disabled): still not started (GAP-0901).
    assert disc.agents["copilot"].error == ad.VERSION_NOT_PROBED
    assert disc.agents["amp"].error == ad.VERSION_NOT_PROBED


def _enrolled_pair(monkeypatch, tmp_path, candidates=None):
    """claudecode and codex enrolled, both binaries real files; returns (data_dir, versions, probed)."""
    data_dir = tmp_path / ".defenseclaw"
    data_dir.mkdir()
    (data_dir / "config.yaml").write_text(
        "guardrail:\n  connectors:\n    claudecode: {mode: action}\n    codex: {mode: action}\n",
        encoding="utf-8",
    )
    bins = tmp_path / "bin"
    bins.mkdir()
    for name in ("claude", "codex"):
        (bins / name).write_text("#!/bin/sh\n", encoding="utf-8")
    versions = {"claudecode": "2.1.304 (Claude Code)", "codex": "codex-cli 0.160.0"}
    probed: list[str] = []

    def probe(name, _path, _args, **_kwargs):
        probed.append(name)
        return versions.get(name, f"{name} 1.0"), ""

    paths = {"claudecode": str(bins / "claude"), "codex": str(bins / "codex")}
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(
        ad, "_binary_candidates_for_agent",
        lambda name, _spec: (candidates or {}).get(name) or ((paths[name],) if name in paths else (f"/opt/bin/{name}",)),
    )
    monkeypatch.setattr(ad, "_version_for_agent_binary", probe)
    return data_dir, versions, probed, bins


@pytest.mark.skipif(os.name == "nt", reason="Windows always probes enrolled peers")
def test_a_setup_scan_keeps_an_unchanged_enrolled_peer_version_without_running_it(monkeypatch, tmp_path):
    """rel-1-0-6:GAP-0491: `setup claude-code` re-ran the CLI of every enrolled
    peer; with six connectors on macOS that was 1.1 s instead of 0.76 s. A
    peer whose binary has not changed since the last scan keeps its version."""
    data_dir, versions, probed, _bins = _enrolled_pair(monkeypatch, tmp_path)
    later = datetime.now(timezone.utc) + timedelta(seconds=30)
    monkeypatch.setattr(ad, "_now_utc", lambda: later)
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data_dir)
    assert sorted(probed) == ["claudecode", "codex"]

    probed.clear()
    monkeypatch.setattr(ad, "_now_utc", lambda: later + timedelta(minutes=5))
    disc = ad.discover_with_probes(["claudecode"], use_cache=False, refresh=True, data_dir=data_dir)

    assert probed == ["claudecode"]
    assert disc.agents["codex"].version == "codex-cli 0.160.0"
    assert disc.agents["codex"].error == ""
    assert ad._read_cache(data_dir=data_dir).agents["codex"].version == "codex-cli 0.160.0"
    # An unrestricted scan still probes every enrolled agent.
    probed.clear()
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data_dir)
    assert sorted(probed) == ["claudecode", "codex"]


@pytest.mark.skipif(os.name == "nt", reason="Windows always probes enrolled peers")
@pytest.mark.parametrize(
    ("mode", "target_version", "admitted"),
    [
        ("action", "2.1.304 (Claude Code)", True),
        ("observe", "2.1.100 (Claude Code)", False),
    ],
)
def test_a_setup_preflight_probes_peer_when_binary_disappears_during_metadata_check(
    monkeypatch, tmp_path, mode, target_version, admitted
):
    """A vanishing peer triggers a full scan; setup still checks the target."""
    from defenseclaw.commands import cmd_setup

    data_dir, versions, probed, bins = _enrolled_pair(monkeypatch, tmp_path)
    later = datetime.now(timezone.utc) + timedelta(seconds=30)
    monkeypatch.setattr(ad, "_now_utc", lambda: later)
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data_dir)

    versions["claudecode"] = target_version
    versions["codex"] = "codex-cli 0.161.0"
    probed.clear()
    monkeypatch.setattr(ad, "_now_utc", lambda: later + timedelta(minutes=5))
    monkeypatch.delenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT", raising=False)
    original_lstat, original_stat = os.lstat, os.stat
    peer_reads = 0
    peer_vanished = False

    def lstat_with_peer_race(path, *args, **kwargs):
        nonlocal peer_reads
        if os.fspath(path) == str(bins / "codex"):
            peer_reads += 1
            if peer_reads == 1:
                raise FileNotFoundError("peer replaced during metadata check")
        return original_lstat(path, *args, **kwargs)

    def stat_with_peer_race(path, *args, **kwargs):
        # The same race seen by the read that follows the failed link lookup.
        nonlocal peer_vanished
        if peer_reads and not peer_vanished and os.fspath(path) == str(bins / "codex"):
            peer_vanished = True
            raise FileNotFoundError("peer replaced during metadata check")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(ad.os, "lstat", lstat_with_peer_race)
    monkeypatch.setattr(ad.os, "stat", stat_with_peer_race)
    result = cmd_setup._check_connector_version_supported_for_setup(
        "claudecode", mode=mode, emit=False, data_dir=data_dir, _allow_prompt=False
    )

    assert peer_reads >= 1 and peer_vanished
    assert sorted(probed) == ["claudecode", "codex"]
    assert result is admitted
    assert ad._read_cache(data_dir=data_dir).agents["codex"].version == "codex-cli 0.161.0"


@pytest.mark.skipif(os.name == "nt", reason="symlinks and ctime")
def test_a_setup_scan_probes_a_peer_whose_link_now_names_another_version(monkeypatch, tmp_path):
    """A retargeted link (a `current` folder link or a bin link) is a change even
    when the file it names now is older than the last scan (GAP-0491, GAP-0547)."""
    data_dir, versions, probed, bins = _enrolled_pair(monkeypatch, tmp_path)
    for version in ("v1", "v2"):
        (tmp_path / "pkg" / version / "bin").mkdir(parents=True)
        (tmp_path / "pkg" / version / "bin" / "codex").write_text("#!/bin/sh\n", encoding="utf-8")
    (tmp_path / "pkg" / "current").symlink_to("v1")
    (bins / "codex").unlink()
    (bins / "codex").symlink_to(tmp_path / "pkg" / "current" / "bin" / "codex")
    later = datetime.now(timezone.utc) + timedelta(seconds=30)
    assert ad._resolves_unchanged_since(str(bins / "codex"), later.timestamp())
    assert not ad._resolves_unchanged_since(str(bins / "missing"), later.timestamp())

    time.sleep(1.1)  # both version files must predate the rounded scan time
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data_dir)
    scanned_at = ad._parse_rfc3339(ad._read_cache(data_dir=data_dir).scanned_at).timestamp()
    assert os.stat(tmp_path / "pkg" / "v2" / "bin" / "codex").st_mtime < scanned_at
    assert ad._resolves_unchanged_since(str(bins / "codex"), scanned_at, data_dir)
    time.sleep(1.1)  # the scan time has whole seconds
    (tmp_path / "pkg" / "current").unlink()
    (tmp_path / "pkg" / "current").symlink_to("v2")
    assert not ad._resolves_unchanged_since(str(bins / "codex"), scanned_at, data_dir)
    versions["codex"] = "codex-cli 0.161.0"
    probed.clear()
    disc = ad.discover_with_probes(["claudecode"], use_cache=False, refresh=True, data_dir=data_dir)

    assert sorted(probed) == ["claudecode", "codex"]
    assert disc.agents["codex"].version == "codex-cli 0.161.0"


@pytest.mark.skipif(os.name == "nt", reason="Windows always probes enrolled peers")
def test_a_setup_scan_probes_a_skipped_peer_whose_version_cannot_be_kept(monkeypatch, tmp_path):
    """The binary the last scan versioned is unchanged, but another one is
    first on PATH now: the kept-version rules refuse it, so the peer is probed
    rather than left unversioned for the gateway (GAP-0491, GAP-0547)."""
    data_dir, versions, probed, bins = _enrolled_pair(monkeypatch, tmp_path)
    later = datetime.now(timezone.utc) + timedelta(seconds=30)
    monkeypatch.setattr(ad, "_now_utc", lambda: later)
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data_dir)

    ahead = tmp_path / "other" / "codex"
    ahead.parent.mkdir()
    ahead.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(
        ad, "_binary_candidates_for_agent",
        lambda name, _spec: {"claudecode": (str(bins / "claude"),), "codex": (str(ahead), str(bins / "codex"))}.get(
            name, (f"/opt/bin/{name}",)
        ),
    )
    versions["codex"] = "codex-cli 0.161.0"
    probed.clear()
    monkeypatch.setattr(ad, "_now_utc", lambda: later + timedelta(minutes=5))
    disc = ad.discover_with_probes(["claudecode"], use_cache=False, refresh=True, data_dir=data_dir)

    assert sorted(probed) == ["claudecode", "codex"]
    assert disc.agents["codex"].version == "codex-cli 0.161.0"
    assert disc.agents["codex"].binary_path == str(ahead)


def test_cached_discovery_rechecks_config_files(monkeypatch, tmp_path):
    """GAP-1627: setup / setup remove change hook files after the cache was written."""
    _pin_home(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ad, "_scan_agent", lambda name, **_kwargs: _signal(name, name == "copilot"))
    hooks = tmp_path / ".copilot" / "hooks" / "defenseclaw.json"

    ad.discover_agents()
    hooks.parent.mkdir(parents=True)
    hooks.write_text("{}\n")
    monkeypatch.setattr(ad, "_scan_agent", lambda name, **_kwargs: (_ for _ in ()).throw(AssertionError(name)))

    cached = ad.discover_agents()
    assert cached.cache_hit is True
    assert cached.agents["copilot"].configured is True
    assert Path(cached.agents["copilot"].config_path) == hooks

    hooks.unlink()
    removed = ad.discover_agents()
    assert removed.agents["copilot"].configured is False
    assert removed.agents["copilot"].config_path == ""


@pytest.mark.skipif(os.name == "nt", reason="POSIX job control")
def test_version_probe_never_reads_the_terminal(monkeypatch, tmp_path):
    # GAP-0376: a vendor CLI that reads stdin was stopped by SIGTTIN when
    # discovery ran in a background job, and the upgrade hung there.
    seen: dict = {}

    def fake_run(argv, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, b"tool 1.2.3\n", b"")

    monkeypatch.setattr(ad, "_run_probe", fake_run)
    binary = tmp_path / "tool"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    ad._version_for_binary(str(binary), ("--version",), require_trusted_binary_paths=False)
    assert seen.get("stdin") is subprocess.DEVNULL
    assert seen.get("start_new_session") is True


# Review loop round 2: an older kiro-cli found first kept signal.version (and
# the discovery cache the gateway writes its lock from) at the older version
# while setup preflight selected the supported form from kiro_forms, so the
# gateway's not-gated lock no longer matched what setup accepts. The cached
# version is now the form assess_kiro selects, whatever the probe order; the
# older forms are still recorded for reporting.
_KIRO_CLI_OLD, _KIRO_CLI_NEW = "/usr/local/bin/kiro-cli", "/opt/kiro/bin/kiro-cli"
_KIRO_IDE_OLD, _KIRO_IDE_NEW = "/usr/local/bin/kiro", "/opt/Kiro/bin/kiro"


@pytest.mark.parametrize(
    ("answers", "expected", "unprotected"),
    (
        pytest.param({_KIRO_CLI_OLD: "2.26.1", _KIRO_CLI_NEW: "2.27.1"}, (_KIRO_CLI_NEW, "kiro-cli 2.27.1"), 1, id="old-cli-then-cli"),
        pytest.param({_KIRO_CLI_OLD: "", _KIRO_CLI_NEW: "2.27.1"}, (_KIRO_CLI_NEW, "kiro-cli 2.27.1"), 1, id="unread-cli-then-cli"),
        pytest.param({_KIRO_IDE_OLD: "1.0.181", _KIRO_IDE_NEW: "1.2.4"}, (_KIRO_IDE_NEW, "1.2.4"), 1, id="old-ide-then-ide"),
        pytest.param(
            {_KIRO_CLI_OLD: "2.26.1", _KIRO_IDE_OLD: "1.0.181", _KIRO_IDE_NEW: "1.2.4"},
            (_KIRO_IDE_NEW, "1.2.4"),
            2,
            id="old-cli-old-ide-then-ide",
        ),
        pytest.param(
            {_KIRO_CLI_OLD: "2.26.1", _KIRO_CLI_NEW: "slow"},
            (_KIRO_CLI_NEW, "kiro-cli 2.27.1"),
            1,
            id="old-cli-then-slow-cli",
        ),
        pytest.param(
            {_KIRO_CLI_NEW: "2.27.1", _KIRO_CLI_OLD: "2.26.1"}, (_KIRO_CLI_NEW, "kiro-cli 2.27.1"), 1, id="cli-then-old-cli"
        ),
    ),
)
def test_kiro_cached_version_is_the_form_setup_protects(monkeypatch, answers, expected, unprotected):
    from defenseclaw.connector_contracts import (
        STATUS_NOT_GATED,
        assess_kiro_signal,
        connector_lock_contract_invariant,
    )

    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: tuple(answers))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))
    slow_calls: dict[str, int] = {}

    def probe(_name, path, _args, **_kwargs):
        answer = answers[path]
        if answer == "slow":
            slow_calls[path] = slow_calls.get(path, 0) + 1
            return ("", ad.VERSION_PROBE_TIMED_OUT) if slow_calls[path] == 1 else ("2.27.1", "")
        return (answer, "") if answer else ("", "exit status 1")

    monkeypatch.setattr(ad, "_version_for_agent_binary", probe)
    signal = ad._scan_agent("kiro")

    assert (signal.binary_path, signal.version) == expected
    kiro = assess_kiro_signal(signal)
    assert kiro.selected is not None
    assert (kiro.selected.path, kiro.selected.version) == expected
    # The surface version setup and doctor read is the protected one too.
    surface = signal.kiro_cli_version if expected[1].startswith("kiro-cli ") else signal.kiro_ide_version
    assert surface == expected[1]
    # Every install is still a form, and each older one is reported.
    assert {form["path"] for form in signal.kiro_forms} == set(answers)
    assert len(kiro.unprotected()) == unprotected
    # The lock the gateway writes for the cached version passes setup's
    # readiness check.
    lock = {
        "connector": "kiro",
        "raw_agent_version": signal.version,
        "compatibility_status": STATUS_NOT_GATED,
        "hook_fail_mode": "closed",
    }
    assert connector_lock_contract_invariant("kiro", lock) == ""


def test_kiro_without_a_protected_form_caches_the_cli_version_setup_refuses(monkeypatch):
    from defenseclaw.connector_contracts import STATUS_NOT_GATED, assess_kiro_signal, connector_lock_contract_invariant

    answers = {_KIRO_CLI_OLD: "2.26.1", _KIRO_CLI_NEW: "2.25.0", _KIRO_IDE_OLD: "1.0.181"}
    monkeypatch.setattr(ad, "_agent_config_path", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(ad, "_binary_candidates_for_agent", lambda *_args: tuple(answers))
    monkeypatch.setattr(ad, "_missing_probe_state", lambda *_args: ([], []))
    monkeypatch.setattr(ad, "_version_for_agent_binary", lambda _name, path, _args, **_kwargs: (answers[path], ""))

    signal = ad._scan_agent("kiro")
    assert (signal.binary_path, signal.version) == (_KIRO_CLI_OLD, "kiro-cli 2.26.1")
    assert assess_kiro_signal(signal).selected is None
    lock = {
        "connector": "kiro",
        "raw_agent_version": signal.version,
        "compatibility_status": STATUS_NOT_GATED,
        "hook_fail_mode": "closed",
    }
    assert connector_lock_contract_invariant("kiro", lock) != ""


@pytest.mark.skipif(os.name != "nt", reason="a Windows process tree that holds the probe's pipes")
def test_windows_probe_timeout_ends_the_tree_that_holds_its_pipes():
    # rel-1-0-6:GAP-0059: on a timeout subprocess.run killed npm.cmd's
    # cmd.exe, then waited for the pipes its node.exe still held, and
    # `defenseclaw setup claude-code` hung past its whole budget.
    from defenseclaw.process_liveness import pid_alive

    script = (
        "import subprocess, sys, time; "
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']); "
        "print(child.pid, flush=True); time.sleep(120)"
    )
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        ad._run_probe([sys.executable, "-c", script], timeout=15, capture_output=True, stdin=subprocess.DEVNULL)
    assert time.monotonic() - started < 45
    child = int((caught.value.stdout or b"").split()[0])
    assert not pid_alive(child)
