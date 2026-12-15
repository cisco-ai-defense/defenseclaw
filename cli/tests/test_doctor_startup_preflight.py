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

import json
import os
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner
from defenseclaw.bootstrap import FirstRunOptions, targeted_readiness
from defenseclaw.commands import cmd_doctor
from defenseclaw.commands.cmd_config import ValidationResult
from defenseclaw.config import default_config
from defenseclaw.main import cli, doctor, status


@pytest.mark.parametrize(
    "arguments",
    (
        ["doctor"],
        ["doctor", "--fix", "--dry-run"],
    ),
)
def test_doctor_dispatch_never_initializes_audit_store(arguments: list[str]) -> None:
    """Doctor must observe, rather than create, authoritative audit state."""

    cfg = SimpleNamespace(audit_db="/does/not/exist/audit.db")
    callback = Mock(return_value=None)
    with (
        patch("defenseclaw.config.load", return_value=cfg) as load,
        patch("defenseclaw.db.Store") as store,
        patch.object(doctor, "callback", callback),
    ):
        result = CliRunner().invoke(cli, arguments)

    assert result.exit_code == 0, result.output
    load.assert_called_once_with()
    store.assert_not_called()
    callback.assert_called_once()


def test_doctor_renders_raw_validation_when_runtime_config_load_fails() -> None:
    validation = ValidationResult()
    validation.path = "/isolated/.defenseclaw/config.yaml"
    validation.exists = True
    validation.errors.append("guardrail.port: must be between 1 and 65535")

    with (
        patch(
            "defenseclaw.config.load",
            side_effect=TypeError("gateway must be a mapping"),
        ),
        patch(
            "defenseclaw.commands.cmd_config.validate_config",
            return_value=validation,
        ) as validate,
        patch("defenseclaw.db.Store") as store,
        patch.object(cmd_doctor, "_json_mode", False),
    ):
        result = CliRunner().invoke(
            cli,
            ["doctor", "--fix", "--dry-run", "--json-output"],
        )

    assert result.exit_code == 1, result.output
    payload = json.loads(result.output)
    # One problem, one failure: the Config load row only says why doctor
    # stopped (GAP-1692).
    assert payload["failed"] == 1
    checks = payload["checks"]
    assert any(item["label"] == "Config validation" and "guardrail.port" in item["detail"] for item in checks)
    load_failure = next(item for item in checks if item["label"] == "Config load")
    assert load_failure["status"] == "skip"
    assert "nothing was changed or repaired" in load_failure["detail"]
    assert "TypeError" not in load_failure["detail"]
    validate.assert_called_once_with()
    store.assert_not_called()


def test_doctor_config_load_failure_replaces_stale_green_cache(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = tmp_path / "doctor_cache.json"
    cache.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "outcome": "healthy",
                "exit_code": 0,
                "summary": {"passed": 1, "failed": 0, "warned": 0, "skipped": 0},
                "repair_summary": {
                    "planned": 0,
                    "applied": 0,
                    "failed": 0,
                    "blocked": 0,
                    "manual": 0,
                    "noop": 0,
                    "declined": 0,
                    "requires_confirmation": 0,
                },
                "checks": [],
                "repairs": [],
            }
        ),
        encoding="utf-8",
    )
    validation = ValidationResult()
    validation.path = str(tmp_path / "config.yaml")
    validation.exists = True
    validation.errors.append("gateway.api_port: expected an integer")
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))

    with (
        patch(
            "defenseclaw.config.load",
            side_effect=TypeError("gateway must be a mapping"),
        ),
        patch(
            "defenseclaw.commands.cmd_config.validate_config",
            return_value=validation,
        ),
    ):
        result = CliRunner().invoke(cli, ["doctor", "--json"])

    assert result.exit_code == 1, result.output
    saved = json.loads(cache.read_text(encoding="utf-8"))
    assert saved["schema_version"] == 2
    assert saved["outcome"] == "failed"
    assert saved["exit_code"] == 1
    assert saved["failed"] == 1


def test_doctor_on_an_uninitialized_install_points_to_init_only(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BENIGN-MAC-05: with no config.yaml Doctor ran every check against the
    # built-in defaults and reported an OpenClaw connector, a stopped gateway
    # and --fix hints instead of saying that init never ran.
    home = tmp_path / "home"
    data_dir = home / ".defenseclaw"
    data_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DEFENSECLAW_HOME", str(data_dir))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)

    result = CliRunner().invoke(cli, ["doctor"])

    assert result.exit_code == 1, result.output
    assert "DefenseClaw is not initialized" in result.output
    assert "defenseclaw init" in result.output
    for leftover in ("openclaw", "OpenClaw", "doctor --fix", "Connectors", "Services"):
        assert leftover not in result.output

    result = CliRunner().invoke(cli, ["doctor", "--json"])

    assert result.exit_code == 1, result.output
    payload = json.loads(result.output)
    assert [(c["label"], c["status"]) for c in payload["checks"]] == [("Config file", "fail")]
    assert payload["checks"][0]["remediation"] == "defenseclaw init"
    assert json.loads((data_dir / "doctor_cache.json").read_text())["failed"] == 1


def test_doctor_json_on_a_managed_device_agrees_with_the_exit_code(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # GAP-0239: the process exited 3 while the JSON said healthy with exit_code 0, under a v8 check id.
    home = tmp_path / "home"
    data_dir = home / ".defenseclaw"
    data_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DEFENSECLAW_HOME", str(data_dir))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.setattr("defenseclaw.config_writer.machine_managed_standalone", lambda: True)

    result = CliRunner().invoke(cli, ["doctor", "--json"])

    assert result.exit_code == 3, result.output
    payload = json.loads(result.output)
    assert (payload["outcome"], payload["exit_code"]) == ("managed", 3)
    check = payload["checks"][0]
    assert (check["status"], check["reason_code"]) == ("skip", "managed-device")
    assert check["check_id"] == "doctor.config.validation"


def test_non_doctor_command_keeps_store_initialization() -> None:
    """The Doctor exemption must not weaken ordinary command startup."""

    cfg = SimpleNamespace(
        audit_db="/isolated/audit.db",
        _source_config_version=8,
    )
    validation = ValidationResult()
    callback = Mock(return_value=None)
    logger = Mock()
    with (
        patch("defenseclaw.config.require_v8_config"),
        patch("defenseclaw.config.load", return_value=cfg),
        patch(
            "defenseclaw.commands.cmd_config.validate_config",
            return_value=validation,
        ),
        patch("defenseclaw.db.Store") as store,
        patch("defenseclaw.logger.Logger.from_config", return_value=logger),
        patch.object(status, "callback", callback),
    ):
        result = CliRunner().invoke(cli, ["status"])

    assert result.exit_code == 0, result.output
    store.assert_called_once_with(cfg.audit_db)
    store.return_value.init.assert_called_once_with()
    callback.assert_called_once()


def test_invalid_config_guidance_does_not_claim_doctor_can_repair_it() -> None:
    cfg = SimpleNamespace(
        audit_db="/isolated/audit.db",
        _source_config_version=8,
    )
    validation = ValidationResult()
    validation.errors.append("gateway.api_port: expected an integer")
    with (
        patch("defenseclaw.config.require_v8_config"),
        patch("defenseclaw.config.load", return_value=cfg),
        patch(
            "defenseclaw.commands.cmd_config.validate_config",
            return_value=validation,
        ),
        patch("defenseclaw.db.Store") as store,
    ):
        # status now reports past a bad config (GAP-1788); alerts still stops.
        result = CliRunner().invoke(cli, ["alerts"])

    assert result.exit_code == 1, result.output
    assert "defenseclaw config validate" in result.output
    assert "doctor --fix" not in result.output
    store.assert_not_called()


def test_bootstrap_missing_authoritative_state_points_to_init(tmp_path) -> None:
    cfg = default_config()
    cfg.data_dir = str(tmp_path)
    cfg.audit_db = str(tmp_path / "audit.db")
    cfg.gateway.device_key_file = str(tmp_path / "device.key")

    steps = targeted_readiness(
        cfg,
        FirstRunOptions(connector="none", start_gateway=False),
    )
    by_name = {step.name: step for step in steps}

    assert by_name["Audit database"].status == "fail"
    assert by_name["Audit database"].next_command == (
        "defenseclaw doctor --fix --fix-id doctor.state.audit-db.initialize"
    )
    assert by_name["Device key"].status == "fail"
    assert by_name["Device key"].next_command == (
        "defenseclaw doctor --fix --fix-id doctor.identity.device-key.initialize"
    )


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (2 * 3600, "120 min old"),
        (None, "missing (no scan has published it yet)"),
        (60, ""),
        (-3600, "in the future"),
    ],
)
def test_doctor_on_a_managed_device_warns_of_a_pending_agent_install_scan(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    age,
    expected,
) -> None:
    # GAP-1430: status and verify report a missing or stale enumerator record as a
    # pending scan; Doctor says the same, with the command that runs a scan now.
    home = tmp_path / "home"
    data_dir = home / ".defenseclaw"
    data_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DEFENSECLAW_HOME", str(data_dir))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.setattr("defenseclaw.config_writer.machine_managed_standalone", lambda: True)
    record = tmp_path / "unprotected-agents.json"
    if age is not None:
        record.write_text("[]")
        os.utime(record, (time.time() - age, time.time() - age))
    monkeypatch.setattr(cmd_doctor.sys, "platform", "linux")
    monkeypatch.setitem(cmd_doctor._MANAGED_INSTALL_SCAN, "linux", (str(record), "sudo systemctl restart x"))

    result = CliRunner().invoke(cli, ["doctor", "--json"])

    assert result.exit_code == 3, result.output
    rows = [c for c in json.loads(result.output)["checks"] if c.get("check_id") == "doctor.managed.install-scan"]
    if not expected:
        assert rows == []
        return
    assert len(rows) == 1, rows
    assert rows[0]["status"] == "warn"
    assert "NOT COVERED (scan pending)" in rows[0]["detail"] and expected in rows[0]["detail"]
    assert rows[0]["remediation"] == "sudo systemctl restart x"


def test_doctor_on_a_managed_device_skips_a_scan_record_it_cannot_see(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A standard account cannot list the root-only record folder: no row.
    def denied(path, *args, **kwargs):
        raise PermissionError(path)

    monkeypatch.setattr(cmd_doctor.sys, "platform", "linux")
    monkeypatch.setattr(cmd_doctor, "os", SimpleNamespace(stat=denied))
    assert cmd_doctor._managed_install_scan_pending() == ("", "")


def test_write_doctor_cache_skips_when_install_lock_held(tmp_path) -> None:
    data_dir = tmp_path / "dc"
    data_dir.mkdir()
    (data_dir / ".install.lock").mkdir()
    cfg = SimpleNamespace(data_dir=str(data_dir))
    res = cmd_doctor._DoctorResult()
    cmd_doctor._write_doctor_cache(cfg, res)
    assert not (data_dir / cmd_doctor.DOCTOR_CACHE_FILENAME).exists()
