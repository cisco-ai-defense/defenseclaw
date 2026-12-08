# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""An older release must not inherit Box state it cannot manage."""

import builtins

import pytest
from click.testing import CliRunner
from defenseclaw import migrations, upgrade_shim
from defenseclaw.box_rollback_preflight import box_state_root, needs_guard
from defenseclaw.commands.cmd_migrate import migrate_cmd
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


def test_config_override_cannot_hide_the_data_dirs_custom_root(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    custom = tmp_path / "custom"
    (custom / "bx-0123456789ab").mkdir(parents=True)
    (data / "config.yaml").write_text(
        f"config_version: 10\nsandbox:\n  box:\n    data_dir: {custom}\n", encoding="utf-8"
    )
    override = tmp_path / "other.yaml"
    override.write_text("config_version: 10\nsandbox:\n  backend: openshell\n", encoding="utf-8")
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(override))

    result = CliRunner().invoke(migrate_cmd, ["--check-downgrade-to", "1.0.11", "--data-dir", str(data)])
    assert result.exit_code == 1, result.output
    assert "cannot manage Box state" in result.output
    result = CliRunner().invoke(migrate_cmd, ["--check-rollback-to", "1.0.11", "--data-dir", str(data)])
    assert result.exit_code == 1, result.output
    assert "cannot manage Box state" in result.output

    monkeypatch.setattr(upgrade_shim, "_data_home", lambda: str(data))
    monkeypatch.setattr(upgrade_shim, "_active_config_path", lambda: str(override))
    imported = builtins.__import__

    def fail_migrations(name, *args, **kwargs):
        if name == "defenseclaw.migrations":
            raise ImportError("fixture")
        return imported(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_migrations)
    with pytest.raises(upgrade_shim.ShimError, match="configuration cannot be ruled out"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")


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
    with pytest.raises(MigrationError, match="symbolic link"):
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

    config.write_text(f'sandbox:\n  box:\n    data_dir: "{tmp_path.as_posix()}/bad\\0path"\n', encoding="utf-8")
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


def test_shared_recovery_version_and_root_states(tmp_path):
    for version in ("1.0.5", "1.0.6-rc1", "1.0.6", "1.0.11", "1.0.12-rc1", "1.0.12"):
        assert needs_guard(version, (1, 0, 6)) == (version in ("1.0.5", "1.0.6-rc1"))
        assert needs_guard(version, (1, 0, 12)) == (version in ("1.0.5", "1.0.6-rc1", "1.0.6", "1.0.11", "1.0.12-rc1"))
    root = tmp_path / "sandbox" / "box-records"
    assert box_state_root(str(root)) == "missing"
    root.mkdir(parents=True)
    assert box_state_root(str(root)) == "empty"
    (root / "held.json").write_text("{}", encoding="utf-8")
    assert box_state_root(str(root)) == "present"


def test_upgrade_shim_fallback_proves_empty_state_when_migrations_is_broken(tmp_path, monkeypatch):
    config = tmp_path / "config.yaml"
    config.write_text("config_version: 10\nsandbox:\n  backend: openshell\ncache: C:\\Utils\\scratch\n", encoding="utf-8")
    monkeypatch.setattr(upgrade_shim, "_data_home", lambda: str(tmp_path))
    monkeypatch.setattr(upgrade_shim, "_active_config_path", lambda: str(config))
    imported = builtins.__import__

    def fail_migrations(name, *args, **kwargs):
        if name == "defenseclaw.migrations":
            raise ImportError("fixture")
        return imported(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_migrations)
    upgrade_shim._refuse_unguarding_downgrade("1.0.12")
    upgrade_shim._refuse_unguarding_downgrade("1.0.11")

    root = tmp_path / "sandbox" / "box"
    (root / "bx-0123456789ab").mkdir(parents=True)
    with pytest.raises(upgrade_shim.ShimError, match="Box state may remain"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    (root / "bx-0123456789ab").rmdir()
    config.write_text("config_version: 10\nsandbox:\n  box:\n    data_dir: /custom\n", encoding="utf-8")
    with pytest.raises(upgrade_shim.ShimError, match="configuration cannot be ruled out"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    config.write_text(
        f'config_version: 10\nnote: \'say "hi\'\nsandbox:\n  "\\x62ox":\n    data_dir: {tmp_path / "custom"}\n',
        encoding="utf-8",
    )
    with pytest.raises(upgrade_shim.ShimError, match="configuration cannot be ruled out"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")


def test_upgrade_shim_fallback_survives_broken_shared_module(tmp_path, monkeypatch):
    config = tmp_path / "config.yaml"
    config.write_text("config_version: 10\nsandbox:\n  backend: openshell\n", encoding="utf-8")
    monkeypatch.setattr(upgrade_shim, "_data_home", lambda: str(tmp_path))
    monkeypatch.setattr(upgrade_shim, "_active_config_path", lambda: str(config))
    imported = builtins.__import__

    def fail_both(name, *args, **kwargs):
        if name in ("defenseclaw.migrations", "defenseclaw.box_rollback_preflight"):
            raise ImportError("fixture")
        return imported(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_both)
    upgrade_shim._refuse_unguarding_downgrade("1.0.12")
    upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    (tmp_path / "sandbox" / "box-records").mkdir(parents=True)
    (tmp_path / "sandbox" / "box-records" / "held.json").write_text("{}", encoding="utf-8")
    with pytest.raises(upgrade_shim.ShimError, match="Box state may remain"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    (tmp_path / "sandbox" / "box-records" / "held.json").unlink()
    root = tmp_path / "sandbox" / "box"
    target = tmp_path / "target"
    target.mkdir()
    root.symlink_to(target, target_is_directory=True)
    with pytest.raises(upgrade_shim.ShimError, match="Box state may remain"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    root.unlink()
    root.write_text("not a directory", encoding="utf-8")
    with pytest.raises(upgrade_shim.ShimError, match="Box state may remain"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    root.unlink()
    root.mkdir()
    original_scandir = upgrade_shim.os.scandir

    def unreadable_box_root(path):
        if path == str(root):
            raise OSError("fixture")
        return original_scandir(path)

    with monkeypatch.context() as patch:
        patch.setattr(upgrade_shim.os, "scandir", unreadable_box_root)
        with pytest.raises(upgrade_shim.ShimError, match="Box state may remain"):
            upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    root.rmdir()
    config.write_text("config_version: 10\nconnectors: [opencode]\n", encoding="utf-8")
    upgrade_shim._refuse_unguarding_downgrade("1.0.11")
    with pytest.raises(upgrade_shim.ShimError, match="older connector downgrade safety"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.5")
    with pytest.raises(upgrade_shim.ShimError, match="older connector downgrade safety"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.6-rc1")
    upgrade_shim._refuse_unguarding_downgrade("1.0.6")


@pytest.mark.parametrize("linebreak", ["\r", "\x85", "\u2028", "\u2029"])
def test_recovery_refuses_box_key_hidden_by_yaml_linebreak(tmp_path, monkeypatch, linebreak):
    config = tmp_path / "config.yaml"
    custom = tmp_path / "custom"
    (custom / "bx-0123456789ab").mkdir(parents=True)
    config.write_text(
        'sandbox:\n  ? "b\\' + linebreak + f'   ox"\n  :\n    data_dir: {custom}\n', encoding="utf-8"
    )
    with pytest.raises(MigrationError, match="cannot manage Box state"):
        migrations.check_box_rollback(str(tmp_path), "1.0.11")
    monkeypatch.setattr(upgrade_shim, "_data_home", lambda: str(tmp_path))
    monkeypatch.setattr(upgrade_shim, "_active_config_path", lambda: str(config))
    imported = builtins.__import__

    def fail_migrations(name, *args, **kwargs):
        if name == "defenseclaw.migrations":
            raise ImportError("fixture")
        return imported(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_migrations)
    with pytest.raises(upgrade_shim.ShimError, match="configuration cannot be ruled out"):
        upgrade_shim._refuse_unguarding_downgrade("1.0.11")
