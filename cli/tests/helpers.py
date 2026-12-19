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

"""Shared test helpers — temp stores, configs, Click runner setup."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from click.testing import CliRunner
from defenseclaw.agent_selection import SELECTION_LIFETIME, SetupAgentSelection
from defenseclaw.config import (
    ClawConfig,
    Config,
    GatewayConfig,
    MCPScannerConfig,
    SandboxConfig,
    ScannersConfig,
    SkillScannerConfig,
    default_config,
    prepare_fresh_v8_config,
)
from defenseclaw.context import AppContext
from defenseclaw.db import Store
from defenseclaw.file_permissions import atomic_write_private_bytes
from defenseclaw.models import Event, ScanResult

# The PowerShell the tests launch, found once. None where it is not installed.
POWERSHELL = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or shutil.which("pwsh")

# Minimum subprocess timeout (seconds) for PowerShell invocations on hosted
# Windows CI runners, where parallel pytest-xdist workers can stall legacy
# powershell.exe (.NET 4.x CLR cold start) past a 30 s test bound.
_WINDOWS_CI_MIN_POWERSHELL_TIMEOUT_SECONDS = 90


def run_powershell(arguments, *, interpreter=None, **kwargs) -> subprocess.CompletedProcess:
    """The one place a test starts PowerShell.

    A host without PowerShell skips the test here instead of failing it with a
    TypeError from launching None. Tests pass the arguments after the
    interpreter; a test that runs once per discovered interpreter passes it as
    interpreter. Tests start PowerShell only through this function.
    """
    shell = POWERSHELL if interpreter is None else interpreter
    if shell is None:
        pytest.skip("PowerShell is not installed")
    if sys.platform == "win32" and os.environ.get("CI"):
        timeout = kwargs.get("timeout")
        if isinstance(timeout, (int, float)) and timeout < _WINDOWS_CI_MIN_POWERSHELL_TIMEOUT_SECONDS:
            kwargs = {**kwargs, "timeout": _WINDOWS_CI_MIN_POWERSHELL_TIMEOUT_SECONDS}
    return subprocess.run([shell, *arguments], **kwargs)


def record_test_setup_agent_selections(data_dir, connectors):
    """Publish a structurally real protected selection receipt for CLI tests."""

    os.makedirs(os.fspath(data_dir), exist_ok=True)
    now = datetime.now(timezone.utc)
    expires = now + SELECTION_LIFETIME
    stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    expires_stamp = expires.isoformat(timespec="seconds").replace("+00:00", "Z")
    records = {
        name: SetupAgentSelection(
            connector=name,
            executable=os.path.join(os.fspath(data_dir), "test-agents", f"{name}.exe"),
            raw_version="1.18.11" if name == "opencode" else "test-version",
            normalized_version="1.18.11" if name == "opencode" else "test-version",
            sha256=hashlib.sha256(name.encode()).hexdigest(),
        )
        for name in dict.fromkeys(connectors)
    }
    payload = {
        "schema_version": 1,
        "updated_at": stamp,
        "selections": {
            name: {
                "connector": record.connector,
                "source": "setup-selected",
                "executable": record.executable,
                "raw_version": record.raw_version,
                "normalized_version": record.normalized_version,
                "sha256": record.sha256,
                "selected_at": stamp,
                "expires_at": expires_stamp,
            }
            for name, record in sorted(records.items())
        },
    }
    atomic_write_private_bytes(
        os.path.join(os.fspath(data_dir), "agent_selection.json"),
        (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode(),
    )
    return records, {}


class _CommandReadModelFixture:
    """Test-only stand-in for canonical gateway projections.

    Command unit tests need existing SQLite read models but must not require a
    live gateway. Production never imports this class; gateway integration
    tests prove the real generated-family pipeline separately.
    """

    def __init__(self, store: Store) -> None:
        self.store = store

    def log_scan(self, result: ScanResult, *, connector: str | None = None, verdict: str = "") -> None:
        scan_id = str(uuid.uuid4())
        self.store.insert_scan_result(
            scan_id,
            result.scanner,
            result.target,
            result.timestamp,
            int(result.duration.total_seconds() * 1000),
            len(result.findings),
            result.max_severity(),
            result.to_json(),
        )
        for finding in result.findings:
            self.store.insert_finding(
                str(uuid.uuid4()),
                scan_id,
                finding.severity,
                finding.title,
                finding.description,
                finding.location,
                finding.remediation,
                finding.scanner,
                "[]",
            )
        self.log_action(
            "scan",
            result.target,
            f"scanner={result.scanner} findings={len(result.findings)}",
            severity=result.max_severity(),
        )

    def log_action(
        self,
        action: str,
        target: str,
        details: str,
        *,
        severity: str = "INFO",
    ) -> None:
        self.store.log_event(
            Event(action=action, target=target, details=details, severity=severity)
        )

    def log_activity(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        before=None,
        after=None,
        diff=None,
        version_from: str = "",
        version_to: str = "",
        severity: str = "INFO",
    ) -> None:
        activity_id = str(uuid.uuid4())
        target_type = target_type or "unknown"
        target_id = target_id or "unknown"
        payload = {
            "activity_id": activity_id,
            "actor": actor,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "before": before,
            "after": after,
            "diff": diff or [],
            "version_from": version_from,
            "version_to": version_to,
        }
        self.store.insert_activity_event(
            activity_id,
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=target_id,
            before_json=json.dumps(before) if before is not None else "",
            after_json=json.dumps(after) if after is not None else "",
            diff_json=json.dumps(diff or []),
            version_from=version_from,
            version_to=version_to,
        )
        self.store.log_event(
            Event(
                action=action,
                target=f"{target_type}:{target_id}",
                actor=actor,
                details=json.dumps(payload),
                severity=severity,
            )
        )

    def log_config_change(self, operation: str, details: str, *, actor: str = "cli:operator") -> None:
        from defenseclaw.logger import Logger

        Logger.log_config_change(self, operation, details, actor=actor)  # type: ignore[arg-type]

    def log_alert(self, source: str, severity: str, summary: str, details=None) -> None:
        self.store.log_event(
            Event(
                action="alert",
                target=source,
                details=json.dumps(
                    {"source": source, "summary": summary, "details": details or {}}
                ),
                severity=severity or "WARN",
            )
        )

    def close(self) -> None:
        return


def seed_cached_plugin(
    cache: str | os.PathLike[str],
    registry: str,
    name: str,
    version: str,
) -> str:
    """Create one cached Codex plugin manifest and return its version root."""

    root = Path(cache) / registry / name / version
    manifest = root / ".codex-plugin" / "plugin.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps(
            {
                "name": name,
                "version": version,
                "description": f"{name} plugin",
            }
        ),
        encoding="utf-8",
    )
    return str(root)


# The files digest the tests stand-in rule loaders report (tests/test_cmd_guardrail_packs.py _valid).
SELECTED_PACK_PIN = "sha256:" + "a" * 64


def select_pack(cfg: Config, block, path: str) -> None:
    """Make a guardrail scope (``cfg.guardrail`` or one connector entry) select the pack at *path*.

    A built-in preset name is selected by name; any other folder is registered under its
    folder name in ``guardrail.custom_packs`` (config_version 9 has no directory key),
    pinned to ``SELECTED_PACK_PIN``: an unpinned entry is a config error, which falls back to
    the built-in pack, so a test that registers one pins it to what its stand-in loader reports.
    """
    from defenseclaw.config import CustomRulePack
    from defenseclaw.policy_catalog import RULE_PACK_PRESETS

    name = os.path.basename(path.rstrip("/\\")) if path else ""
    if name and name not in RULE_PACK_PRESETS:
        cfg.guardrail.custom_packs[name] = CustomRulePack(path=path, digest=SELECTED_PACK_PIN)
    block.rule_pack = name


def make_temp_store() -> tuple[Store, str]:
    """Create a temporary SQLite store. Returns (store, db_path)."""
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    store = Store(tmp.name)
    store.init()
    return store, tmp.name


def make_temp_config(tmp_dir: str | None = None) -> Config:
    """Create a Config pointing at a temp directory."""
    if tmp_dir is None:
        tmp_dir = tempfile.mkdtemp(prefix="dclaw-test-")
    cfg = prepare_fresh_v8_config(default_config())
    cfg.data_dir = tmp_dir
    cfg.audit_db = os.path.join(tmp_dir, "audit.db")
    cfg.quarantine_dir = os.path.join(tmp_dir, "quarantine")
    cfg.plugin_dir = os.path.join(tmp_dir, "plugins")
    cfg.policy_dir = os.path.join(tmp_dir, "policies")
    cfg.environment = "macos"
    cfg.claw = ClawConfig(mode="openclaw", home_dir=tmp_dir)
    cfg.scanners = ScannersConfig(
        skill_scanner=SkillScannerConfig(),
        mcp_scanner=MCPScannerConfig(),
    )
    cfg.sandbox = SandboxConfig()
    cfg.gateway = GatewayConfig(host="127.0.0.1", api_port=18970)
    return cfg


def make_app_context(tmp_dir: str | None = None) -> tuple[AppContext, str, str]:
    """Build a fully wired AppContext with temp store and config.

    Returns (app, tmp_dir, db_path).
    """
    if tmp_dir is None:
        tmp_dir = tempfile.mkdtemp(prefix="dclaw-test-")
    cfg = make_temp_config(tmp_dir)
    db_path = cfg.audit_db
    store = Store(db_path)
    store.init()
    logger = _CommandReadModelFixture(store)

    app = AppContext()
    app.cfg = cfg
    app.store = store
    app.logger = logger
    return app, tmp_dir, db_path


def invoke_with_app(cli_group, args: list[str], app: AppContext | None = None):
    """Invoke a Click command with the given AppContext pre-loaded.

    Returns the CliRunner Result.
    """
    if app is None:
        app, _, _ = make_app_context()
    runner = CliRunner()
    return runner.invoke(cli_group, args, obj=app, catch_exceptions=False)


def make_separate_stderr_runner() -> CliRunner:
    """Create a Click runner with stderr captured separately across Click versions."""
    try:
        return CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        return CliRunner()


def registered_audit_action_count() -> int:
    # schemas/audit-event.json is the registry that make check-audit-actions
    # holds equal to the Go and Python constants, and the unfiltered audit-sink
    # selector lists exactly these actions. Tests that pin the selector size
    # read it here, so adding an action cannot leave a stale literal behind.
    schema = json.loads(
        (Path(__file__).resolve().parents[2] / "schemas" / "audit-event.json").read_text(encoding="utf-8")
    )
    for branch in schema["properties"]["action"]["anyOf"]:
        if "enum" in branch:
            return len(branch["enum"])
    raise AssertionError("schemas/audit-event.json has no literal action enum")


def cleanup_app(app: AppContext, db_path: str, tmp_dir: str) -> None:
    """Close store and clean up temp files."""
    import shutil

    if app.store:
        app.store.close()
    try:
        os.unlink(db_path)
    except OSError:
        pass
    try:
        shutil.rmtree(tmp_dir)
    except OSError:
        pass
