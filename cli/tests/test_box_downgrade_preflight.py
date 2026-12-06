# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""An older release must not inherit Box state it cannot manage."""

import builtins

import pytest
from click.testing import CliRunner

from defenseclaw import migrations
from defenseclaw.commands.cmd_migrate import migrate_cmd
from defenseclaw import upgrade_shim
from defenseclaw.migrations import MigrationError


@pytest.fixture(autouse=True)
def isolate_config_override(monkeypatch):
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)


def test_box_state_refuses_older_release_before_downgrade(tmp_path):
    (tmp_path / "sandbox" / "box" / "bx-0123456789ab").mkdir(parents=True)

    for option in ("--check-downgrade-to", "--check-rollback-to"):
        result = CliRunner().invoke(migrate_cmd, [option, "1.0.11", "--data-dir", str(tmp_path)])
        assert result.exit_code == 1, result.output
        assert "cannot manage Box state" in result.output
        assert "sandbox delete" in result.output


def test_empty_box_state_allows_older_release_preflight(tmp_path):
    (tmp_path / "sandbox" / "box").mkdir(parents=True)
    (tmp_path / "sandbox" / "box-records").mkdir()

    result = CliRunner().invoke(migrate_cmd, ["--check-downgrade-to", "1.0.11", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output


def test_box_custom_root_and_upgrade_shim_refuse_older_release(tmp_path, monkeypatch):
    custom = tmp_path / "box-outside-default"
    (custom / "bx-0123456789ab").mkdir(parents=True)
    (tmp_path / "config.yaml").write_text(
        f"config_version: 10\nsandbox:\n  box:\n    data_dir: {custom}\n", encoding="utf-8"
    )

    result = CliRunner().invoke(migrate_cmd, ["--check-downgrade-to", "1.0.11", "--data-dir", str(tmp_path)])
    assert result.exit_code == 1, result.output
    assert "cannot manage Box state" in result.output

    monkeypatch.setattr(upgrade_shim, "_data_home", lambda: str(tmp_path))
    monkeypatch.setattr(upgrade_shim, "_active_config_path", lambda: str(tmp_path / "config.yaml"))
    with pytest.raises(upgrade_shim.ShimError, match="cannot manage Box state"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    upgrade_shim._refuse_unguarding_downgrade("1.0.12")


def test_box_record_index_and_linked_root_refuse_older_release(tmp_path):
    index = tmp_path / "sandbox" / "box-records"
    index.mkdir(parents=True)
    (index / "held.json").write_text("{}", encoding="utf-8")
    with pytest.raises(MigrationError, match="cannot manage Box state"):
        migrations.check_box_rollback(str(tmp_path), "1.0.11")

    (index / "held.json").unlink()
    root = tmp_path / "sandbox" / "box"
    target = tmp_path / "target"
    target.mkdir()
    root.symlink_to(target, target_is_directory=True)
    with pytest.raises(MigrationError, match="not a directory"):
        migrations.check_box_rollback(str(tmp_path), "1.0.11")


def test_box_preflight_refuses_invalid_config_and_missing_override(tmp_path, monkeypatch):
    config = tmp_path / "config.yaml"
    for raw, reason in (
        (b"\xff", "unreadable"),
        (b"sandbox: []\n", "invalid"),
        (b"sandbox:\n  box: false\n", "invalid"),
        (b"sandbox:\n  box:\n    data_dir: false\n", "invalid"),
    ):
        config.write_bytes(raw)
        with pytest.raises(MigrationError, match=reason):
            migrations.check_box_rollback(str(tmp_path), "1.0.11")

    config.write_text(f'sandbox:\n  box:\n    data_dir: "{tmp_path}/bad\\0path"\n', encoding="utf-8")
    with pytest.raises(MigrationError, match="data directory is invalid"):
        migrations.check_box_rollback(str(tmp_path), "1.0.11")

    config.unlink()
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(tmp_path / "missing.yaml"))
    with pytest.raises(MigrationError, match="selected configuration is missing"):
        migrations.check_box_rollback(str(tmp_path), "1.0.11")


def test_box_target_version_is_conservative(tmp_path):
    (tmp_path / "sandbox" / "box" / "bx-0123456789ab").mkdir(parents=True)
    for target in ("1.0.11", "v1.0.11", "1.0.12rc1", "1.0.12.dev1"):
        with pytest.raises(MigrationError, match="cannot manage Box state"):
            migrations.check_box_rollback(str(tmp_path), target)
    for target in ("1.0.12", "1.0.12+local", "1.0.12.post1", "1.0.13"):
        migrations.check_box_rollback(str(tmp_path), target)
    with pytest.raises(MigrationError, match="invalid target version"):
        migrations.check_box_rollback(str(tmp_path), "unknown")


def test_upgrade_shim_keeps_newer_recovery_when_preflight_module_is_broken(monkeypatch):
    imported = builtins.__import__

    def fail_migrations(name, *args, **kwargs):
        if name == "defenseclaw.migrations":
            raise ImportError("fixture")
        return imported(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_migrations)
    upgrade_shim._refuse_unguarding_downgrade("1.0.12")
    with pytest.raises(upgrade_shim.ShimError, match="safety"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
