#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""WU7 tests: additive multi-connector ``setup`` behavior.

``setup <connector>`` can now ADD a hook connector to
``guardrail.connectors`` alongside the existing one(s) instead of always
overwriting ``guardrail.connector``. These tests pin the WU7 decisions:

* D1 — three-choice interactive prompt (Add / Replace / Cancel) when
  another HOOK connector is already configured.
* D2 — adding seeds the map with both the existing and new connector and
  keeps ``guardrail.connector`` / ``claw.mode`` pointing at the sorted-
  first primary as a backward-compat mirror.
* D3 — the ``--yes`` non-interactive default is ADD (backward-incompatible);
  ``--replace`` forces overwrite.
* D4 — only hook-enforced connectors are additive peers; an existing
  proxy connector (openclaw/zeptoclaw) is replaced, never added to.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import shlex
import shutil
import stat
import sys
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

import click
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from click.testing import CliRunner

pytestmark = pytest.mark.supported_connector_host
from defenseclaw.commands import cmd_setup
from defenseclaw.commands.cmd_setup import (
    _configured_connector_set,
    _print_observability_summary,
    _write_connector_identity,
)
from defenseclaw.commands.cmd_setup import (
    setup as setup_group,
)
from defenseclaw.config import CustomRulePack, HILTConfig, PerConnectorGuardrailConfig, load
from defenseclaw.file_permissions import atomic_write_private_bytes
from defenseclaw.logger import CanonicalObservabilityError, CanonicalObservabilityUnavailableError

from tests.helpers import cleanup_app, make_app_context, record_test_setup_agent_selections
from tests.permissions import set_known_windows_directory_acl


def test_unsupported_codex_batch_refuses_without_roster_change():
    app, root, db_path = make_app_context()
    try:
        before = tuple(app.cfg.active_connectors())
        ctx = click.Context(setup_group, obj=app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                return_value=False,
            ),
            patch.object(app.cfg, "save") as save,
            pytest.raises(click.ClickException, match="did not pass setup preflight"),
        ):
            cmd_setup._apply_setup_batch(
                ctx, app, ["codex"], mode="action", restart=False,
                prompt_per_connector=False,
            )
        save.assert_not_called()
        assert tuple(app.cfg.active_connectors()) == before
    finally:
        cleanup_app(app, db_path, root)


@pytest.mark.parametrize("launcher_state", ["missing", "empty", "directory", "damaged", "link"])
def test_windows_hook_setup_refuses_unusable_launcher_before_changing_peer_runtime(
    tmp_path, capsys, launcher_state,
):
    app, root, db_path = make_app_context()
    try:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        gateway = bin_dir / "defenseclaw-gateway.exe"
        launcher = bin_dir / "defenseclaw-hook.exe"
        if launcher_state == "empty":
            launcher.write_bytes(b"")
        elif launcher_state == "directory":
            launcher.mkdir()
        elif launcher_state == "damaged":
            launcher.write_bytes(b"not a Windows program")
        elif launcher_state == "link":
            unrelated = bin_dir / "unrelated.exe"
            unrelated.write_bytes(b"unrelated program")
            launcher.symlink_to(unrelated)
        app.cfg.guardrail.connector = "codex"
        app.cfg.guardrail.connectors = {
            "codex": PerConnectorGuardrailConfig(mode="action", hook_fail_mode="closed")
        }
        app.cfg.claw.mode = "codex"
        before = tuple(app.cfg.active_connectors())
        with (
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup", return_value=False)
            as version_check,
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
            patch.object(app.cfg, "save") as save,
        ):
            applied = cmd_setup._apply_hook_connector_setup(
                app, connector="claudecode", mode="action", restart=True, write_mode="add"
            )
        assert applied is False
        assert tuple(app.cfg.active_connectors()) == before
        assert "defenseclaw-hook.exe) is missing or unusable" in capsys.readouterr().err
        version_check.assert_not_called()
        snapshot.assert_not_called()
        save.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


def test_windows_hook_setup_with_installed_launcher_continues_normal_preflight(tmp_path, capsys):
    app, root, db_path = make_app_context()
    try:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        gateway = bin_dir / "defenseclaw-gateway.exe"
        (bin_dir / "defenseclaw-hook.exe").write_bytes(b"MZ native launcher fixture")
        identity = json.dumps({
            "schema_version": 1,
            "name": "defenseclaw-hook-launcher",
            "version": "1.0.8",
            "commit": "fixture",
        }).encode()
        with (
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup.subprocess.run", return_value=SimpleNamespace(
                returncode=0, stdout=identity,
            )) as launcher_probe,
            patch("defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup", return_value=False)
            as version_check,
        ):
            applied = cmd_setup._apply_hook_connector_setup(
                app, connector="claudecode", mode="action", restart=True, write_mode="add"
            )
        assert applied is False
        version_check.assert_called_once()
        launcher_probe.assert_called_once()
        assert launcher_probe.call_args.args[0] == [str(bin_dir / "defenseclaw-hook.exe"), "--version-json"]
        assert "defenseclaw-hook.exe) is missing or unusable" not in capsys.readouterr().err
    finally:
        cleanup_app(app, db_path, root)


def test_windows_hook_batch_refuses_missing_launcher_before_snapshot(tmp_path):
    app, root, db_path = make_app_context()
    try:
        gateway = tmp_path / "defenseclaw-gateway.exe"
        ctx = click.Context(setup_group, obj=app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
            pytest.raises(click.ClickException, match="defenseclaw-hook.exe.*missing or unusable"),
        ):
            cmd_setup._apply_setup_batch(
                ctx, app, ["codex", "claudecode"], mode="action", restart=True,
                prompt_per_connector=False,
            )
        snapshot.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


def test_windows_bare_setup_refuses_missing_launcher_before_agent_selection(tmp_path):
    app, root, db_path = make_app_context()
    try:
        gateway = tmp_path / "defenseclaw-gateway.exe"
        before = tuple(app.cfg.active_connectors())
        with (
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
            patch("defenseclaw.commands.cmd_setup._record_windows_setup_agent_selections") as selection,
        ):
            result = CliRunner().invoke(setup_group, ["-c", "codex", "--yes"], obj=app)
        assert result.exit_code != 0
        assert "defenseclaw-hook.exe) is missing or unusable" in result.output
        assert tuple(app.cfg.active_connectors()) == before
        snapshot.assert_not_called()
        selection.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


def test_windows_claude_code_alias_reports_missing_launcher_as_failure(tmp_path):
    app, root, db_path = make_app_context()
    try:
        gateway = tmp_path / "defenseclaw-gateway.exe"
        app.cfg.guardrail.connector = "codex"
        app.cfg.guardrail.connectors = {
            "codex": PerConnectorGuardrailConfig(mode="action", hook_fail_mode="closed")
        }
        app.cfg.claw.mode = "codex"
        before = tuple(app.cfg.active_connectors())
        with (
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
        ):
            result = CliRunner().invoke(setup_group, ["claude-code", "--yes", "--restart"], obj=app)
        assert result.exit_code != 0
        assert "defenseclaw-hook.exe) is missing or unusable" in result.output
        assert "No changes made" in result.output
        assert tuple(app.cfg.active_connectors()) == before
        snapshot.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


@pytest.mark.parametrize("restart, deployment", [(False, ""), (True, "managed_enterprise")])
def test_windows_hook_launcher_preflight_skips_offline_and_managed_setups(restart, deployment):
    cfg = SimpleNamespace(deployment_mode=deployment)
    with (
        patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
        patch("defenseclaw.gateway.canonical_install_path") as canonical,
    ):
        assert cmd_setup._windows_hook_launcher_setup_refusal(
            cfg, restart=restart, connectors=("claudecode",)
        ) == ""
    canonical.assert_not_called()


@pytest.mark.parametrize(
    "connectors",
    [("amp",), ("opencode",), ("amp", "openclaw"), ("opencode", "zeptoclaw")],
)
def test_windows_plugin_setup_does_not_require_native_hook_launcher(connectors):
    cfg = SimpleNamespace(deployment_mode="")
    with (
        patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
        patch("defenseclaw.gateway.canonical_install_path") as canonical,
    ):
        assert cmd_setup._windows_hook_launcher_setup_refusal(
            cfg, restart=True, connectors=connectors
        ) == ""
    canonical.assert_not_called()


def test_windows_plugin_setup_with_native_hook_peer_requires_launcher(tmp_path):
    cfg = SimpleNamespace(deployment_mode="")
    gateway = tmp_path / "defenseclaw-gateway.exe"
    with (
        patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
        patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
    ):
        assert "missing or unusable" in cmd_setup._windows_hook_launcher_setup_refusal(
            cfg, restart=True, connectors=("amp", "codex")
        )


@pytest.mark.parametrize("selector", ["detected", "all"])
def test_windows_bare_setup_checks_derived_native_hook_roster_before_snapshot(tmp_path, selector):
    app, root, db_path = make_app_context()
    try:
        gateway = tmp_path / "defenseclaw-gateway.exe"
        ctx = click.Context(setup_group, obj=app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._detect_installed_connectors", return_value=["codex"]),
            patch("defenseclaw.commands.cmd_setup.platform_support.supported_connectors", return_value=["codex"]),
            patch("defenseclaw.commands.cmd_setup.platform_support.connector_supported_on_os", return_value=True),
            patch("defenseclaw.commands.cmd_setup.platform_support.connector_platform_support",
                  return_value=SimpleNamespace(available=True)),
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
            pytest.raises(click.ClickException, match="defenseclaw-hook.exe.*missing or unusable"),
        ):
            cmd_setup._dispatch_bare_setup(
                ctx, app, connectors=[], detected=selector == "detected", add_detected=False,
                all_connectors=selector == "all", mode="observe", restart=True, yes=True,
            )
        snapshot.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


def test_windows_add_detected_checks_preserved_native_hook_peer_before_snapshot(tmp_path):
    app, root, db_path = make_app_context()
    try:
        app.cfg.guardrail.connector = "codex"
        app.cfg.guardrail.connectors = {"codex": PerConnectorGuardrailConfig(mode="action")}
        app.cfg.claw.mode = "codex"
        gateway = tmp_path / "defenseclaw-gateway.exe"
        ctx = click.Context(setup_group, obj=app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._detect_installed_connectors", return_value=["amp"]),
            patch("defenseclaw.commands.cmd_setup.platform_support.connector_supported_on_os", return_value=True),
            patch("defenseclaw.commands.cmd_setup.platform_support.connector_platform_support",
                  return_value=SimpleNamespace(available=True)),
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
            pytest.raises(click.ClickException, match="defenseclaw-hook.exe.*missing or unusable"),
        ):
            cmd_setup._dispatch_bare_setup(
                ctx, app, connectors=[], detected=False, add_detected=True,
                all_connectors=False, mode="observe", restart=True, yes=True,
            )
        snapshot.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


def test_windows_additive_batch_checks_preserved_native_hook_peer_before_snapshot(tmp_path):
    app, root, db_path = make_app_context()
    try:
        app.cfg.guardrail.connector = "codex"
        app.cfg.guardrail.connectors = {"codex": PerConnectorGuardrailConfig(mode="action")}
        app.cfg.claw.mode = "codex"
        gateway = tmp_path / "defenseclaw-gateway.exe"
        ctx = click.Context(setup_group, obj=app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot") as snapshot,
            pytest.raises(click.ClickException, match="defenseclaw-hook.exe.*missing or unusable"),
        ):
            cmd_setup._apply_setup_batch(
                ctx, app, ["amp"], mode="observe", restart=True,
                prompt_per_connector=False, preserve_global_settings=True,
            )
        snapshot.assert_not_called()
    finally:
        cleanup_app(app, db_path, root)


def test_windows_amp_setup_without_native_hook_launcher_reaches_normal_preflight(tmp_path, capsys):
    app, root, db_path = make_app_context()
    try:
        app.cfg.guardrail.connector = ""
        app.cfg.guardrail.connectors = {}
        app.cfg.claw.mode = ""
        gateway = tmp_path / "defenseclaw-gateway.exe"
        with (
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=str(gateway)),
            patch("defenseclaw.commands.cmd_setup._agent_settings_refusal", return_value=""),
            patch("defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup", return_value=False)
            as version_check,
        ):
            applied = cmd_setup._apply_hook_connector_setup(
                app, connector="amp", mode="observe", restart=True, write_mode="replace"
            )
        assert applied is False
        version_check.assert_called_once()
        assert "defenseclaw-hook.exe) is missing or unusable" not in capsys.readouterr().err
    finally:
        cleanup_app(app, db_path, root)


def test_batch_probes_all_selected_versions_in_one_cache_publication():
    app, root, db_path = make_app_context()
    try:
        ctx = click.Context(setup_group, obj=app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="linux"),
            patch("defenseclaw.commands.cmd_setup.agent_discovery.discover_with_probes") as discover,
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                return_value=False,
            ) as check,
            pytest.raises(click.ClickException, match="did not pass setup preflight"),
        ):
            cmd_setup._apply_setup_batch(
                ctx, app, ["codex", "cursor"], mode="action", restart=False,
                prompt_per_connector=False,
            )
        discover.assert_called_once()
        assert discover.call_args.args[0] == ["codex", "cursor"]
        assert check.call_args.kwargs["_discovery"] is discover.return_value
    finally:
        cleanup_app(app, db_path, root)


def test_batch_rollback_restores_prior_cursor_discovery_version():
    app, root, db_path = make_app_context()
    try:
        cache = os.path.join(root, "agent_discovery.json")
        prior = b'{"agents":{"cursor":{"version":"2026.10.01-14929f9"}}}\n'
        atomic_write_private_bytes(cache, prior)
        snapshot = cmd_setup._capture_setup_config_snapshot(app.cfg)
        atomic_write_private_bytes(cache, b'{"agents":{"cursor":{"version":""}}}\n')
        cmd_setup._restore_setup_config_snapshot(app, snapshot)
        with open(cache, "rb") as source:
            assert source.read() == prior
    finally:
        cleanup_app(app, db_path, root)


def test_failed_setup_restores_discovery_cache_from_before_version_preflight(tmp_path):
    root_dir = tmp_path / "setup"
    root_dir.mkdir()
    if os.name == "nt":
        set_known_windows_directory_acl(root_dir)
    app, root, db_path = make_app_context(str(root_dir))
    try:
        cache = os.path.join(root, "agent_discovery.json")
        prior = b'{"agents":{"claudecode":{"version":"2.1.286 (Claude Code)"}}}\n'
        atomic_write_private_bytes(cache, prior)
        if os.name != "nt":
            os.chmod(cache, 0o644)  # an older release's readable cache
        app.cfg.guardrail.connector = "claudecode"
        app.cfg.guardrail.connectors = {
            "claudecode": PerConnectorGuardrailConfig(mode="action", hook_fail_mode="closed")
        }

        def preflight(*_args, **_kwargs):
            atomic_write_private_bytes(cache, b'{"agents":{"claudecode":{"version":""}}}\n')
            return True

        def rollback(_app, snapshot, _cause):
            cmd_setup._restore_setup_agent_discovery_snapshot(_app.cfg, snapshot)
            raise click.ClickException("injected restart failure")

        with (
            patch("defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup", side_effect=preflight),
            patch.object(app.cfg, "save", return_value=None),
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="linux"),
            patch("defenseclaw.commands.cmd_setup._restart_services", side_effect=OSError("injected restart failure")),
            patch("defenseclaw.commands.cmd_setup._rollback_failed_connector_application", side_effect=rollback),
            pytest.raises(click.ClickException, match="injected restart failure"),
        ):
            cmd_setup._apply_hook_connector_setup(
                app, connector="codex", mode="action", restart=True, write_mode="add"
            )
        with open(cache, "rb") as stream:
            assert stream.read() == prior
    finally:
        cleanup_app(app, db_path, root)


def _invoke(args, app):
    runner = CliRunner()
    return runner.invoke(setup_group, args, obj=app, catch_exceptions=False)


def _custom_packs(root, *names):
    """config_version 9 custom rule packs: ``guardrail.custom_packs`` keys pinned by digest."""
    return {name: CustomRulePack(path=os.path.join(root, "packs", name), digest="sha256:" + "a" * 64) for name in names}


@contextlib.contextmanager
def _setup_patches(prompt=None):
    """Stub the heavyweight side effects so the command runs in CI.

    When *prompt* is given, the interactive three-choice ``click.prompt`` is
    patched to return it ("a"/"r"/"c").
    """
    with contextlib.ExitStack() as stack:
        runtime_captures = 0

        def capture_runtime(*_args, **_kwargs):
            nonlocal runtime_captures
            runtime_captures += 1
            return cmd_setup._SetupAppliedRuntimeEvidence(
                lifecycle="running",
                generation="generation-before" if runtime_captures == 1 else "generation-after",
                invariants=(),
            )

        stack.enter_context(
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                side_effect=capture_runtime,
            )
        )
        restart = stack.enter_context(patch("defenseclaw.commands.cmd_setup._restart_services", return_value=None))
        stack.enter_context(patch("defenseclaw.commands.cmd_setup._maybe_bring_up_local_stack", return_value=None))
        stack.enter_context(
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                return_value=True,
            )
        )
        if prompt is not None:
            stack.enter_context(patch("defenseclaw.commands.cmd_setup.click.prompt", return_value=prompt))
        yield restart


@pytest.mark.parametrize("batch", [False, True])
def test_refused_action_setup_does_not_stage_observe_or_report_success(batch):
    app, root, db_path = make_app_context()
    try:
        before = cmd_setup._capture_setup_config_snapshot(app.cfg)
        with (
            _setup_patches() as restart,
            patch.object(cmd_setup, "_check_connector_version_supported_for_setup", return_value=False),
            patch.object(app.cfg, "save") as save,
        ):
            if batch:
                ctx = click.Context(setup_group, obj=app)
                with ctx, pytest.raises(click.ClickException, match="did not pass setup preflight"):
                    cmd_setup._apply_setup_batch(
                        ctx, app, ["claudecode", "cursor"], mode="action", restart=False,
                        prompt_per_connector=False,
                    )
            else:
                for _ in range(2):
                    result = CliRunner().invoke(
                        setup_group,
                        ["cursor", "--yes", "--mode", "action", "--no-human-approval", "--no-restart"],
                        obj=app,
                    )
                    assert result.exit_code != 0, result.output
            save.assert_not_called()
            restart.assert_not_called()
        after = cmd_setup._capture_setup_config_snapshot(app.cfg)
        assert after == before
    finally:
        cleanup_app(app, db_path, root)


class TestAdditiveSetupCommand(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        preflight = patch("defenseclaw.commands.cmd_setup._preflight_opencode_plugin_folder")
        preflight.start()
        self.addCleanup(preflight.stop)
        self.cfg_path = os.path.join(self.tmp_dir, "config.yaml")
        self.app.cfg.save = lambda: atomic_write_private_bytes(  # type: ignore[assignment]
            self.cfg_path, b"x\n"
        )
        # setup guardrail asks whether the account has saved a config
        # (config_path()); without this it reads the real ~/.defenseclaw of
        # whoever runs the suite, and a box with one refused the first
        # connector choice (rel-1-0-10:GAP-0200, GAP-1120).
        config_env = patch.dict(os.environ, {"DEFENSECLAW_CONFIG": os.path.join(self.tmp_dir, "config.yaml")})
        config_env.start()
        self.addCleanup(config_env.stop)

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _seed_single(self, connector):
        self.app.cfg.claw.mode = connector
        self.app.cfg.guardrail.connector = connector
        self.app.cfg.guardrail.connectors = {}

    def _seed_map(self, *connectors):
        self.app.cfg.guardrail.connectors = {c: PerConnectorGuardrailConfig() for c in connectors}
        self.app.cfg.guardrail.connector = sorted(connectors)[0]
        self.app.cfg.claw.mode = sorted(connectors)[0]

    # D3: --yes defaults to ADD when another hook connector is configured.
    def test_yes_adds_alongside_existing_hook_connector(self):
        self._seed_single("codex")
        with _setup_patches():
            result = _invoke(["cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"codex", "cursor"})
        # Primary mirror is the sorted-first connector (D2).
        self.assertEqual(gc.connector, "codex")
        self.assertEqual(self.app.cfg.claw.mode, "codex")
        self.assertEqual(self.app.cfg.active_connectors(), ["codex", "cursor"])

    def test_cursor_action_preserves_peer_connector_modes(self):
        self.app.cfg.guardrail.connectors = {
            "claudecode": PerConnectorGuardrailConfig(mode="action", hook_fail_mode="closed"),
            "codex": PerConnectorGuardrailConfig(mode="observe", hook_fail_mode="open"),
        }
        self.app.cfg.guardrail.connector = "claudecode"
        self.app.cfg.claw.mode = "claudecode"

        with _setup_patches():
            result = _invoke(
                ["cursor", "--yes", "--mode", "action", "--no-human-approval", "--no-restart"],
                self.app,
            )

        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"claudecode", "codex", "cursor"})
        self.assertEqual(gc.connectors["claudecode"].mode, "action")
        self.assertEqual(gc.connectors["claudecode"].hook_fail_mode, "closed")
        self.assertEqual(gc.connectors["codex"].mode, "observe")
        self.assertEqual(gc.connectors["codex"].hook_fail_mode, "open")
        self.assertEqual(gc.connectors["cursor"].mode, "action")
        # The guardrail mode does not pin Cursor's fail mode (oss-outage-open).
        self.assertEqual(gc.connectors["cursor"].hook_fail_mode, "")
        self.assertFalse(gc.connectors["cursor"].hilt.enabled)
        self.assertIn("cursor gateway outage=open (failClosed=true)", result.output)

    def test_later_setup_revalidates_every_active_connector_before_success(self):
        self._seed_single("codex")
        with _setup_patches() as restart:
            result = _invoke(["cursor", "--yes"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        restart.assert_called_once_with(
            self.app.cfg.data_dir,
            self.app.cfg.gateway.host,
            self.app.cfg.gateway.port,
            connector="cursor",
            connectors=["codex", "cursor"],
            wait_for_connector_ready=True,
            notice_connectors=["cursor"],
        )

    def test_setup_waits_only_for_guarded_peers(self):
        # GAP-1976: a peer turned off with `guardrail disable --connector` is
        # never activated, so setup and rollback must not wait for it.
        self._seed_map("claudecode", "codex", "cursor")
        self.app.cfg.guardrail.connectors["codex"].enabled = False
        self.app.cfg.guardrail.connectors["cursor"].enabled = False
        with _setup_patches() as restart:
            result = _invoke(["codex", "--yes"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("codex guardrail re-enabled", result.output)
        self.assertTrue(self.app.cfg.guardrail.effective_enabled("codex"))
        self.assertFalse(self.app.cfg.guardrail.effective_enabled("cursor"))
        self.assertEqual(restart.call_args.kwargs["connectors"], ["claudecode", "codex"])

    def test_rollback_restart_skips_per_connector_disabled_peers(self):
        self._seed_map("claudecode", "codex", "cursor")
        self.app.cfg.guardrail.connectors["codex"].enabled = False
        with patch("defenseclaw.commands.cmd_setup._restart_services") as restart:
            cmd_setup._restart_restored_connector_runtime(self.app)
        self.assertEqual(restart.call_args.kwargs["connectors"], ["claudecode", "cursor"])

    def test_bare_batch_restart_waits_for_every_active_connector(self):
        self._seed_map("codex", "cursor")
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
        ):
            result = _invoke(["-c", "codex", "-c", "cursor", "--yes"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        restart.assert_called_once_with(
            self.app.cfg.data_dir,
            self.app.cfg.gateway.host,
            self.app.cfg.gateway.port,
            connector="codex",
            connectors=["codex", "cursor"],
            wait_for_connector_ready=True,
            start_if_stopped=True,
            required_connectors=frozenset({"codex", "cursor"}),
            notice_connectors=["codex", "cursor"],
        )

    def test_bare_batch_cannot_report_success_when_readiness_gate_fails(self):
        self._seed_map("codex", "cursor")
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
        ):
            restart.side_effect = click.ClickException("connector runtime readiness failed")
            result = _invoke(["-c", "codex", "-c", "cursor", "--yes"], self.app)
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("connector runtime readiness failed", result.output)

    def test_bare_batch_readiness_failure_restores_prior_single_active_roster(self):
        self._seed_single("claudecode")
        prior = tuple(self.app.cfg.active_connectors())
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
        ):
            restart.side_effect = [click.ClickException("connector runtime readiness failed"), None]
            result = _invoke(["-c", "codex", "-c", "opencode", "--yes"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("restored the prior connector configuration and runtime", result.output)
        self.assertEqual(tuple(self.app.cfg.active_connectors()), prior)
        self.assertEqual(self.app.cfg.guardrail.connector, "claudecode")
        self.assertEqual(self.app.cfg.claw.mode, "claudecode")
        self.assertEqual(restart.call_count, 2)
        self.assertEqual(restart.call_args_list[1].kwargs["connectors"], ["claudecode"])

    def test_bare_batch_that_drops_connectors_names_them_and_the_add_command_gap2615(self):
        # GAP-2615: the picker sets the exact roster; when the gateway refuses
        # that switch, the error must say the batch tried to remove the others
        # and how to add one instead. (-c adds and keeps the others, GAP-1095.)
        self._seed_map("claudecode", "codex")
        prior = tuple(self.app.cfg.active_connectors())
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
            patch("defenseclaw.commands.cmd_setup._is_interactive", return_value=True),
            patch("defenseclaw.commands.cmd_setup._run_setup_picker", return_value=["cursor"]),
        ):
            restart.side_effect = [click.ClickException("connector switch rollback boundary"), None]
            result = _invoke(["--mode", "action", "--yes"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("sets the exact connector list, so it removes: claudecode, codex", result.output)
        self.assertIn("tried to remove claudecode, codex", result.output)
        self.assertIn("defenseclaw setup cursor --mode action --yes", result.output)
        self.assertNotIn("run the same setup command again", result.output)
        self.assertEqual(tuple(self.app.cfg.active_connectors()), prior)

    def test_dash_c_one_connector_keeps_the_roster_and_peer_settings_gap1095_gap1110(self):
        # GAP-1095/GAP-1110: `setup -c X --mode action --yes` named one connector and
        # replaced the roster, tearing down every peer. It adds X (or updates it) and
        # leaves the others, with their own settings, as they were.
        self.app.cfg.guardrail.connectors = {
            "claudecode": PerConnectorGuardrailConfig(mode="action", hook_fail_mode="closed"),
            "codex": PerConnectorGuardrailConfig(mode="observe", hook_fail_mode="open"),
            "copilot": PerConnectorGuardrailConfig(mode="observe"),
        }
        self.app.cfg.guardrail.connector = "claudecode"
        self.app.cfg.claw.mode = "claudecode"
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
        ):
            result = _invoke(["-c", "cursor", "--mode", "action", "--yes"], self.app)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(self.app.cfg.active_connectors(), ["claudecode", "codex", "copilot", "cursor"])
        self.assertEqual(gc.connectors["claudecode"].mode, "action")
        self.assertEqual(gc.connectors["claudecode"].hook_fail_mode, "closed")
        self.assertEqual(gc.connectors["codex"].mode, "observe")
        self.assertEqual(gc.connectors["codex"].hook_fail_mode, "open")
        self.assertEqual(gc.connectors["cursor"].mode, "action")
        self.assertEqual(gc.connector, "claudecode")
        self.assertEqual(restart.call_args.kwargs["connectors"], ["claudecode", "codex", "copilot", "cursor"])
        self.assertEqual(restart.call_args.kwargs["required_connectors"], frozenset({"cursor"}))
        self.assertIn("- cursor: action", result.output)
        self.assertIn("Left as they were (3): claudecode, codex, copilot", result.output)
        self.assertNotIn("removes:", result.output)

    def test_dash_c_new_connector_gets_the_discovery_and_scanner_defaults_gap1121(self):
        # GAP-1121: `setup <connector>` turns AI discovery on and pins scanner mode
        # local; `setup -c X` on the same host left both as they were. A connector
        # new to the roster now gets the same defaults.
        self._seed_map("claudecode", "codex")
        gc = self.app.cfg.guardrail
        gc.scanner_mode = "both"
        self.app.cfg.ai_discovery.enabled = False
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False):
            result = _invoke(["-c", "cursor", "--yes", "--no-restart"], self.app)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.active_connectors(), ["claudecode", "codex", "cursor"])
        self.assertTrue(self.app.cfg.ai_discovery.enabled)
        self.assertEqual(gc.scanner_mode, "local")

    def test_dash_c_keeps_what_the_host_set_for_discovery_and_scanners_gap1121(self):
        # The defaults are for a host that has not set them: a scanner mode other
        # than the shipped default, an AI Defense key and enabled discovery stay.
        self._seed_map("claudecode", "codex")
        gc = self.app.cfg.guardrail
        gc.scanner_mode = "remote"
        self.app.cfg.ai_discovery.enabled = True
        self.app.cfg.ai_discovery.mode = "basic"
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False):
            result = _invoke(["-c", "cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(gc.scanner_mode, "remote")
        self.assertEqual(self.app.cfg.ai_discovery.mode, "basic")

        gc.scanner_mode = "both"
        self.app.cfg.cisco_ai_defense.api_key_env = "CISCO_AI_DEFENSE_API_KEY"
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False):
            result = _invoke(["-c", "copilot", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(gc.scanner_mode, "both")

    def test_dash_c_on_a_configured_connector_leaves_discovery_off_gap1121(self):
        # Updating a connector that is already on the roster is not an add: the
        # host's global settings are not touched.
        self._seed_map("claudecode", "codex")
        self.app.cfg.guardrail.scanner_mode = "both"
        self.app.cfg.ai_discovery.enabled = False
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False):
            result = _invoke(["-c", "codex", "--mode", "action", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertFalse(self.app.cfg.ai_discovery.enabled)
        self.assertEqual(self.app.cfg.guardrail.scanner_mode, "both")

    def test_dash_c_on_a_configured_connector_updates_it_and_says_what_changed_gap1095(self):
        self._seed_map("claudecode", "codex")
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False):
            result = _invoke(["-c", "codex", "--mode", "action", "--yes", "--no-restart"], self.app)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.active_connectors(), ["claudecode", "codex"])
        self.assertEqual(self.app.cfg.guardrail.connectors["codex"].mode, "action")
        self.assertIn("- codex: action (was observe)", result.output)
        self.assertIn("Left as they were (1): claudecode", result.output)

    def test_picker_after_detected_with_nothing_found_still_sets_the_exact_roster_gap1095(self):
        self._seed_map("claudecode", "codex")
        with (
            _setup_patches(),
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
            patch("defenseclaw.commands.cmd_setup._detect_installed_connectors", return_value=[]),
            patch("defenseclaw.commands.cmd_setup._is_interactive", return_value=True),
            patch("defenseclaw.commands.cmd_setup._run_setup_picker", return_value=["claudecode"]),
        ):
            result = _invoke(["--detected", "--yes", "--no-restart"], self.app)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.active_connectors(), ["claudecode"])
        self.assertIn("removes: codex", result.output)

    def test_dash_c_judge_prompt_keeps_the_judge_gate_of_unnamed_connectors_gap1095(self):
        # Without --yes the batch asks which named connectors get the judge; the others
        # on the roster keep the gate they have.
        self._seed_map("claudecode", "codex")
        gc = self.app.cfg.guardrail
        gc.connectors["claudecode"].mode = "action"
        gc.judge.enabled = True
        gc.judge.hook_connectors = ["claudecode"]
        with (
            _setup_patches(),
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
            patch("defenseclaw.commands.cmd_setup._is_interactive", return_value=True),
            patch("defenseclaw.commands.cmd_setup._prompt_batch_connector_modes", return_value={"codex": "action"}),
            patch("defenseclaw.commands.cmd_setup._prompt_batch_trusted_prefixes", return_value={}),
            patch("defenseclaw.commands.cmd_setup._prompt_checkbox_selection", return_value=[]),
            patch("defenseclaw.commands.cmd_setup.click.confirm", return_value=False),
        ):
            result = _invoke(["-c", "codex", "--no-restart"], self.app)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertTrue(gc.judge.enabled)
        self.assertEqual(gc.judge.hook_connectors, ["claudecode"])

    def test_dash_c_on_a_proxy_roster_still_replaces_it_and_names_what_goes_gap1095(self):
        # A proxy connector cannot share the hook path, so there is nothing to merge into.
        self._seed_single("openclaw")
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False):
            result = _invoke(["-c", "codex", "--yes", "--no-restart"], self.app)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.active_connectors(), ["codex"])
        self.assertIn("removes: openclaw", result.output)

    def test_bare_batch_that_keeps_the_roster_has_no_replace_hint_gap2615(self):
        self._seed_map("codex", "cursor")
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
            patch("defenseclaw.commands.cmd_setup._is_interactive", return_value=True),
            patch("defenseclaw.commands.cmd_setup._run_setup_picker", return_value=["codex", "cursor"]),
        ):
            restart.side_effect = [click.ClickException("connector runtime readiness failed"), None]
            result = _invoke(["--yes"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertNotIn("tried to remove", result.output)
        self.assertNotIn("sets the exact connector list", result.output)

    def test_failed_restart_restores_the_discovery_cache_from_before_the_version_check(self):
        # GAP-0547: `setup codex --mode action` republished agent_discovery.json
        # in its version check, before the rollback point was taken. The
        # restart failed on a peer the new cache left unversioned, and the
        # rollback put that same cache back, so the gateway still could not
        # start on the restored configuration.
        self._seed_map("claudecode", "codex")
        for name in ("claudecode", "codex"):
            self.app.cfg.guardrail.connectors[name].mode = "action"
        cache = os.path.join(self.app.cfg.data_dir, "agent_discovery.json")
        prior = b'{"agents":{"claudecode":{"version":"2.1.304 (Claude Code)"}}}\n'
        atomic_write_private_bytes(cache, prior)

        def version_check(*_args, **_kwargs):
            atomic_write_private_bytes(cache, b'{"agents":{"claudecode":{"version":""}}}\n')
            return True

        seen_by_restart: list[bytes] = []

        def _restart(*_args, **_kwargs):
            with open(cache, "rb") as handle:
                seen_by_restart.append(handle.read())
            if len(seen_by_restart) == 1:
                raise click.ClickException("connector claudecode refresh failed: agent version not probed")

        with (
            _setup_patches() as restart,
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                side_effect=version_check,
            ),
        ):
            restart.side_effect = _restart
            result = _invoke(["codex", "--yes", "--mode", "action"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("restored the prior connector configuration and runtime", result.output)
        self.assertEqual(len(seen_by_restart), 2)
        self.assertEqual(seen_by_restart[1], prior)
        with open(cache, "rb") as handle:
            self.assertEqual(handle.read(), prior)

    def _run_codex_action_setup_over_cache(self, mode: int, *, fail_first_restart: bool):
        self._seed_map("claudecode", "codex")
        for name in ("claudecode", "codex"):
            self.app.cfg.guardrail.connectors[name].mode = "action"
        cache = os.path.join(self.app.cfg.data_dir, "agent_discovery.json")
        prior = b'{"agents":{"claudecode":{"version":"2.1.304 (Claude Code)"}}}\n'
        checked = b'{"agents":{"claudecode":{"version":""}}}\n'
        atomic_write_private_bytes(cache, prior)
        os.chmod(cache, mode)

        def version_check(*_args, **_kwargs):
            atomic_write_private_bytes(cache, checked)
            return True

        def _restart(*_args, **_kwargs):
            if fail_first_restart and restart.call_count == 1:
                raise click.ClickException("connector claudecode refresh failed: agent version not probed")

        with (
            _setup_patches() as restart,
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                side_effect=version_check,
            ),
        ):
            restart.side_effect = _restart
            result = _invoke(["codex", "--yes", "--mode", "action"], self.app)
        with open(cache, "rb") as handle:
            final = handle.read()
        return result, restart.call_count, prior, checked, final

    @pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
    def test_group_readable_prior_discovery_cache_is_tightened_and_kept(self):
        # An older release's umask could leave agent_discovery.json 0644. The
        # early rollback copy refused setup on it on every retry.
        result, restarts, prior, _checked, final = self._run_codex_action_setup_over_cache(
            0o644, fail_first_restart=True
        )
        self.assertNotIn("Cannot establish connector setup rollback point", result.output)
        self.assertIn("restored the prior connector configuration and runtime", result.output)
        self.assertEqual(restarts, 2)
        self.assertEqual(final, prior)
        cache = os.path.join(self.app.cfg.data_dir, "agent_discovery.json")
        self.assertEqual(stat.S_IMODE(os.stat(cache).st_mode) & 0o077, 0)

    @pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
    def test_untrusted_prior_discovery_cache_does_not_refuse_setup(self):
        # A cache writable by others cannot be the rollback copy; setup uses
        # the private one the version check writes instead of exiting 1.
        result, restarts, _prior, checked, final = self._run_codex_action_setup_over_cache(
            0o666, fail_first_restart=False
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertNotIn("Cannot establish connector setup rollback point", result.output)
        self.assertIn("agent_discovery.json from before setup cannot be kept", result.output)
        self.assertEqual(restarts, 1)
        self.assertEqual(final, checked)

    @pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a non-root POSIX user")
    def test_root_owned_prior_discovery_cache_names_the_chown_step(self):
        cache = os.path.join(self.app.cfg.data_dir, "agent_discovery.json")
        atomic_write_private_bytes(cache, b"{}\n")
        real_lstat = os.lstat

        def lstat(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if os.fspath(path) == cache:
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0, *info[5:]))
            return info

        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_agent_discovery_file",
                side_effect=OSError("agent_discovery.json rollback source is root-owned from a sudo-started gateway"),
            ),
            patch("defenseclaw.commands.cmd_setup.os.lstat", side_effect=lstat),
            patch("defenseclaw.commands.cmd_setup.ux.warn") as warn,
        ):
            self.assertIsNone(cmd_setup._capture_setup_prior_agent_discovery(self.app.cfg.data_dir))
        message = warn.call_args.args[0]
        self.assertIn('sudo chown "$(id -un)"', message)
        self.assertIn(shlex.quote(cache), message)

    def test_replace_readiness_failure_restores_prior_connector_set(self):
        self._seed_map("claudecode", "codex")
        prior = tuple(self.app.cfg.active_connectors())
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=cmd_setup._SetupAppliedRuntimeEvidence(
                lifecycle="running",
                generation="snapshot-before",
                invariants=(),
            ),
        )
        with (
            _setup_patches() as restart,
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_config_snapshot",
                return_value=snapshot,
            ),
        ):
            restart.side_effect = [click.ClickException("replacement readiness failed"), None]
            result = _invoke(["cursor", "--yes", "--replace"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("restored the prior connector configuration and runtime", result.output)
        self.assertEqual(tuple(self.app.cfg.active_connectors()), prior)
        self.assertEqual(restart.call_count, 2)

    def test_later_opencode_failure_restores_exact_merged_selection_and_prior_runtime(self):
        self._seed_single("codex")
        data_dir = self.app.cfg.data_dir
        # This test reaches a later OpenCode failure, so supply the native
        # launcher prerequisite that a real Windows install already has.
        atomic_write_private_bytes(os.path.join(self.tmp_dir, "defenseclaw-hook.exe"), b"MZ installed fixture")
        selection_path = os.path.join(data_dir, "agent_selection.json")
        lock_path = os.path.join(data_dir, "hook_contract_lock.json")
        runtime_path = os.path.join(data_dir, "hooks", "prior-posture.json")
        prior_selection = (
            b'{"schema_version":1,"selections":{'
            b'"codex":{"executable":"prior-codex"},'
            b'"hermes":{"executable":"prior-hermes"}}}\n'
        )
        prior_lock = b'{"version":2,"connectors":{"codex":{"hook_fail_mode":"open"}}}\n'
        prior_runtime = b'{"connector":"codex","hook_fail_mode":"open"}\n'
        atomic_write_private_bytes(selection_path, prior_selection)
        atomic_write_private_bytes(lock_path, prior_lock)
        atomic_write_private_bytes(runtime_path, prior_runtime)

        def _record(data_dir_arg, connectors):
            self.assertEqual(tuple(connectors), ("codex", "opencode"))
            return record_test_setup_agent_selections(data_dir_arg, connectors)

        restart_attempt = 0

        def _restart(*_args, **kwargs):
            nonlocal restart_attempt
            restart_attempt += 1
            if restart_attempt == 1:
                self.assertIn("opencode", kwargs["connectors"])
                atomic_write_private_bytes(
                    lock_path,
                    b'{"version":2,"connectors":{"codex":{"hook_fail_mode":"closed"},"opencode":{}}}\n',
                )
                atomic_write_private_bytes(
                    runtime_path,
                    b'{"connector":"codex","hook_fail_mode":"closed","opencode":"applied"}\n',
                )
                raise click.ClickException("OpenCode active roster publication failed")
            self.assertEqual(kwargs["connectors"], ["codex"])
            atomic_write_private_bytes(lock_path, prior_lock)
            atomic_write_private_bytes(runtime_path, prior_runtime)

        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.gateway.canonical_install_path", return_value=os.path.join(self.tmp_dir, "defenseclaw-gateway.exe")),
            patch("defenseclaw.commands.cmd_setup.subprocess.run", return_value=SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"schema_version": 1, "name": "defenseclaw-hook-launcher"}).encode(),
            )),
            patch("defenseclaw.agent_selection.record_setup_agent_selections", side_effect=_record),
        ):
            restart.side_effect = _restart
            result = _invoke(["-c", "codex", "-c", "opencode", "--yes"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("restored the prior connector configuration and runtime", result.output)
        self.assertEqual(tuple(self.app.cfg.active_connectors()), ("codex",))
        with open(selection_path, "rb") as handle:
            self.assertEqual(handle.read(), prior_selection)
        with open(lock_path, "rb") as handle:
            self.assertEqual(handle.read(), prior_lock)
        with open(runtime_path, "rb") as handle:
            self.assertEqual(handle.read(), prior_runtime)
        self.assertEqual(restart.call_count, 2)

    def test_windows_opencode_batch_selects_before_trust_prompt_and_ignores_generic_decoy(self):
        events: list[str] = []
        original_save = self.app.cfg.save

        def save():
            events.append("save")
            original_save()

        def select(_data_dir, connectors):
            events.append("select-exact-2.1.4")
            self.assertEqual(tuple(connectors), ("opencode",))
            return record_test_setup_agent_selections(_data_dir, connectors)

        def prompt(_app, connector_modes):
            events.append("generic-trust-prompt")
            self.assertEqual(connector_modes, {"opencode": "action"})
            return {}

        self.app.cfg.save = save  # type: ignore[assignment]
        ctx = click.Context(setup_group, obj=self.app)
        forbidden = AssertionError("PATH/configured OpenCode 1.18.20 cannot authorize the exact image")
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch(
                "defenseclaw.agent_selection.record_setup_agent_selections",
                side_effect=select,
            ) as selected,
            patch(
                "defenseclaw.commands.cmd_setup._prompt_batch_trusted_prefixes",
                side_effect=prompt,
            ) as trusted,
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                side_effect=forbidden,
            ) as generic,
        ):
            cmd_setup._apply_setup_batch(
                ctx,
                self.app,
                ["opencode"],
                mode="action",
                restart=False,
                prompt_per_connector=False,
                connector_modes={"opencode": "action"},
                allow_trusted_path_prompt=True,
            )

        self.assertEqual(events[0], "select-exact-2.1.4")
        self.assertLess(events.index("select-exact-2.1.4"), events.index("generic-trust-prompt"))
        self.assertLess(events.index("select-exact-2.1.4"), events.index("save"))
        selected.assert_called_once()
        trusted.assert_called_once()
        generic.assert_not_called()
        self.assertEqual(self.app.cfg.guardrail.effective_mode("opencode"), "action")

    def test_windows_opencode_batch_exact_failure_precedes_all_generic_and_state_mutation(self):
        self._seed_map("codex", "hermes")
        data_dir = self.app.cfg.data_dir
        config_path = self.cfg_path
        receipt_path = os.path.join(data_dir, "agent_selection.json")
        lock_path = os.path.join(data_dir, "hook_contract_lock.json")
        prior_config = b"prior batch config\n"
        prior_receipt = b'{"prior":"batch-selection"}\n'
        prior_lock = b'{"prior":"batch-lock"}\n'
        atomic_write_private_bytes(config_path, prior_config)
        atomic_write_private_bytes(receipt_path, prior_receipt)
        atomic_write_private_bytes(lock_path, prior_lock)
        prior_roster = tuple(self.app.cfg.active_connectors())
        forbidden = AssertionError("exact selection failure must stop the batch")
        save = MagicMock(side_effect=forbidden)
        self.app.cfg.save = save  # type: ignore[assignment]
        ctx = click.Context(setup_group, obj=self.app)

        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch(
                "defenseclaw.commands.cmd_setup._record_windows_setup_agent_selections",
                side_effect=click.ClickException(
                    "exact SST OpenCode 1.18.20 rejected; PATH OpenCode 2.1.4 is not authority"
                ),
            ),
            patch(
                "defenseclaw.commands.cmd_setup._prompt_batch_trusted_prefixes",
                side_effect=forbidden,
            ) as trusted,
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                side_effect=forbidden,
            ) as generic,
            self.assertRaisesRegex(click.ClickException, "exact SST OpenCode 1.18.20"),
        ):
            cmd_setup._apply_setup_batch(
                ctx,
                self.app,
                ["opencode"],
                mode="observe",
                restart=False,
                prompt_per_connector=False,
                connector_modes={"opencode": "observe"},
                allow_trusted_path_prompt=True,
            )

        trusted.assert_not_called()
        generic.assert_not_called()
        save.assert_not_called()
        self.assertEqual(tuple(self.app.cfg.active_connectors()), prior_roster)
        for path, payload in (
            (config_path, prior_config),
            (receipt_path, prior_receipt),
            (lock_path, prior_lock),
        ):
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), payload)

    def test_windows_opencode_batch_tampered_proof_reselects_complete_roster(self):
        self._seed_single("amp")
        data_dir = self.app.cfg.data_dir
        receipt_path = os.path.join(data_dir, "agent_selection.json")
        with patch(
            "defenseclaw.commands.cmd_setup.platform_support.host_os",
            return_value="windows",
        ):
            before_selection = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
            records, errors = record_test_setup_agent_selections(
                data_dir,
                ("amp", "opencode"),
            )
            self.assertEqual(errors, {})
            proof = cmd_setup._validate_setup_agent_selection_receipt(
                data_dir,
                ("amp", "opencode"),
                records,
                prior_generation=before_selection.agent_selection_generation,
            )
            with open(receipt_path, "rb") as handle:
                tampered = handle.read() + b" "
            atomic_write_private_bytes(receipt_path, tampered)
            ctx = click.Context(setup_group, obj=self.app)
            forbidden = AssertionError("tampered proof must fail before generic discovery")
            with (
                ctx,
                patch(
                    "defenseclaw.commands.cmd_setup._record_windows_setup_agent_selections",
                    side_effect=click.ClickException("fresh complete roster required"),
                ) as reselect,
                patch(
                    "defenseclaw.commands.cmd_setup._prompt_batch_trusted_prefixes",
                    side_effect=forbidden,
                ) as trusted,
                patch(
                    "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                    side_effect=forbidden,
                ) as generic,
                self.assertRaisesRegex(click.ClickException, "complete roster required"),
            ):
                cmd_setup._apply_setup_batch(
                    ctx,
                    self.app,
                    ["amp", "opencode"],
                    mode="observe",
                    restart=False,
                    prompt_per_connector=False,
                    connector_modes={"amp": "observe", "opencode": "action"},
                    allow_trusted_path_prompt=True,
                    _protected_selection=proof,
                )

        reselect.assert_called_once()
        self.assertEqual(reselect.call_args.args[1], ("amp", "opencode"))
        trusted.assert_not_called()
        generic.assert_not_called()
        with open(receipt_path, "rb") as handle:
            self.assertEqual(handle.read(), tampered)

    def test_windows_opencode_batch_prompt_abort_restores_exact_prior_state(self):
        self._seed_map("codex", "hermes")
        data_dir = self.app.cfg.data_dir
        config_path = self.cfg_path
        receipt_path = os.path.join(data_dir, "agent_selection.json")
        lock_path = os.path.join(data_dir, "hook_contract_lock.json")
        prior_config = b"prior prompt config\n"
        prior_receipt = b'{"prior":"prompt-selection"}\n'
        prior_lock = b'{"prior":"prompt-lock"}\n'
        atomic_write_private_bytes(config_path, prior_config)
        atomic_write_private_bytes(receipt_path, prior_receipt)
        atomic_write_private_bytes(lock_path, prior_lock)
        prior_roster = tuple(self.app.cfg.active_connectors())

        def select(_data_dir, _connectors):
            return record_test_setup_agent_selections(_data_dir, _connectors)

        def abort_prompt(_app, _connector_modes):
            self.app.cfg.guardrail.mode = "action"
            self.app.cfg.save()
            raise click.Abort()

        ctx = click.Context(setup_group, obj=self.app)
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch(
                "defenseclaw.agent_selection.record_setup_agent_selections",
                side_effect=select,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._prompt_batch_trusted_prefixes",
                side_effect=abort_prompt,
            ),
            self.assertRaises(click.Abort),
        ):
            cmd_setup._apply_setup_batch(
                ctx,
                self.app,
                ["opencode"],
                mode="observe",
                restart=False,
                prompt_per_connector=False,
                connector_modes={"opencode": "observe"},
                allow_trusted_path_prompt=True,
            )

        self.assertEqual(tuple(self.app.cfg.active_connectors()), prior_roster)
        for path, payload in (
            (config_path, prior_config),
            (receipt_path, prior_receipt),
            (lock_path, prior_lock),
        ):
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), payload)



    def test_bare_batch_unsupported_target_never_reconciles_prior_roster(self):
        self._seed_map("codex", "cursor")
        prior = tuple(self.app.cfg.active_connectors())
        with (
            _setup_patches() as restart,
            patch(
                "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
                side_effect=lambda connector, **_kwargs: connector != "opencode",
            ),
        ):
            result = _invoke(["-c", "codex", "-c", "opencode", "--yes"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("prior roster was not changed", result.output)
        self.assertEqual(tuple(self.app.cfg.active_connectors()), prior)
        self.assertNotIn("opencode", self.app.cfg.active_connectors())
        restart.assert_not_called()

    def test_bare_batch_no_restart_remains_offline_staging(self):
        self._seed_map("codex", "cursor")
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=False),
            patch("defenseclaw.commands.cmd_setup._restart_defense_gateway") as generic,
        ):
            result = _invoke(
                ["-c", "codex", "-c", "cursor", "--yes", "--no-restart"],
                self.app,
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        # One restart note, from the batch summary (GAP-1951).
        self.assertEqual(result.output.count("takes effect once the gateway starts"), 1, msg=result.output)
        self.assertNotIn("--no-restart: config updated", result.output)
        restart.assert_not_called()
        generic.assert_not_called()

    def test_unrelated_setup_callback_keeps_generic_restart_policy(self):
        self._seed_map("codex", "cursor")
        ctx = click.Context(setup_group, obj=self.app)
        ctx.meta[cmd_setup._SETUP_CFG_MTIME_KEY] = None
        with open(self.cfg_path, "w", encoding="utf-8") as config_file:
            config_file.write("unrelated: true\n")
        with (
            ctx,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=True),
            patch("defenseclaw.commands.cmd_setup._restart_services") as readiness,
            patch("defenseclaw.commands.cmd_setup._restart_defense_gateway", return_value=True) as generic,
        ):
            cmd_setup._auto_restart_sidecar_after_setup()
        readiness.assert_not_called()
        generic.assert_called_once_with(self.app.cfg.data_dir, start_if_stopped=False)

    # D3: --replace forces overwrite even non-interactively.
    def test_replace_flag_overwrites_multi_set(self):
        self._seed_map("codex", "cursor")
        with _setup_patches():
            result = _invoke(["devin", "--replace", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.connectors, {})
        self.assertEqual(gc.connector, "devin")
        self.assertEqual(self.app.cfg.claw.mode, "devin")

    # D1: interactive three-choice prompt — Add.
    def test_interactive_add_choice(self):
        self._seed_single("codex")
        with _setup_patches(prompt="a"):
            result = _invoke(["cursor", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor"})

    # D1: interactive three-choice prompt — Replace.
    def test_interactive_replace_choice(self):
        self._seed_single("codex")
        with _setup_patches(prompt="r"):
            result = _invoke(["cursor", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connectors, {})
        self.assertEqual(self.app.cfg.guardrail.connector, "cursor")

    # D1: interactive three-choice prompt — Cancel leaves state untouched.
    def test_interactive_cancel_choice_is_noop(self):
        self._seed_single("codex")
        with _setup_patches(prompt="c"):
            result = _invoke(["cursor", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Aborted", result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")
        self.assertEqual(self.app.cfg.guardrail.connectors, {})

    # GAP-1231/GAP-1245: re-running setup for a configured connector is a
    # re-apply, not the Add/Replace decision for a new connector.
    def test_rerun_of_configured_connector_reapplies_without_add_replace(self):
        self._seed_map("claudecode", "codex", "cursor")
        with (
            _setup_patches(),
            patch("defenseclaw.commands.cmd_setup.click.prompt", side_effect=AssertionError("Add/Replace prompt")),
        ):
            result = CliRunner().invoke(
                setup_group,
                ["claude-code", "--mode", "action", "--no-enable-judge", "--no-restart"],
                obj=self.app,
                input="\n",
                catch_exceptions=False,
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Claude Code is already configured; re-apply its hooks (mode=action)?", result.output)
        self.assertNotIn("You are setting up", result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"claudecode", "codex", "cursor"})
        self.assertEqual(gc.connectors["claudecode"].mode, "action")

    # GAP-1178: a proxy connector cannot join the hook-only multi-connector
    # roster; setup must fail instead of exiting 0 with OpenClaw unprotected.
    def test_openclaw_next_to_hook_connectors_is_refused(self):
        self._seed_map("codex", "cursor")
        with _setup_patches():
            result = _invoke(["openclaw", "--yes", "--no-restart"], self.app)
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("cannot run next to hook connectors", result.output)
        self.assertIn("setup remove", result.output)
        # GAP-2407: a refused run prints no intro that announces a change.
        self.assertNotIn("Sets up DefenseClaw guardrails", result.output)
        self.assertNotIn("claw.mode", result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"codex", "cursor"})
        self.assertEqual(gc.connector, "codex")
        self.assertEqual(self.app.cfg.claw.mode, "codex")

    # GAP-2067: "init --connector hermes" leaves a single hook connector in
    # guardrail.connector (empty map); setup openclaw must refuse it too.
    def test_openclaw_next_to_single_hook_connector_is_refused(self):
        self._seed_single("hermes")
        with _setup_patches():
            result = _invoke(["openclaw", "--yes", "--no-restart"], self.app)
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("1 configured (hermes)", result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "hermes")
        with _setup_patches(), patch("defenseclaw.commands.cmd_setup.setup_guardrail"):
            result = _invoke(["openclaw", "--replace", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("--replace removes 1 hook connector(s): hermes", result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "openclaw")

    # GAP-1455: --replace switches a hook-connector install to OpenClaw in one
    # command, after listing (and confirming) what it removes.
    def test_openclaw_replace_removes_hook_connectors(self):
        self._seed_map("codex", "cursor")
        with _setup_patches():
            declined = CliRunner().invoke(
                setup_group, ["openclaw", "--replace", "--no-restart"], obj=self.app, input="n\n"
            )
        self.assertIn("--replace removes 2 hook connector(s): codex, cursor", declined.output)
        # GAP-2117: say when the removed hooks go away, not only in the prompt.
        self.assertIn("Their hooks stay installed until the gateway restarts (--no-restart).", declined.output)
        self.assertIn("Aborted", declined.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor"})

        with _setup_patches(), patch("defenseclaw.commands.cmd_setup.setup_guardrail") as backend:
            result = _invoke(["openclaw", "--replace", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        backend.assert_called_once()
        self.assertIn("Remove them now with: defenseclaw-gateway restart", result.output)
        self.assertIn("Sets up DefenseClaw guardrails for OpenClaw.", result.output)
        self.assertNotIn("claw.mode", result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.connectors, {})
        self.assertEqual(gc.connector, "openclaw")
        self.assertEqual(self.app.cfg.claw.mode, "openclaw")

    # GAP-1179 / R-TOK: setup openclaw saves OpenClaw's gateway token before the
    # restart, as the OpenClaw credential only; the DefenseClaw token stays.
    def test_openclaw_gateway_token_is_adopted_up_front(self):
        oc = os.path.join(self.tmp_dir, "openclaw.json")
        with open(oc, "w", encoding="utf-8") as handle:
            json.dump({"gateway": {"auth": {"token": "openclaw-side-token"}}}, handle)
        self.app.cfg.claw.config_file = oc
        self.app.cfg.gateway.token = ""
        self.app.cfg.gateway.token_env = ""
        with patch.dict(os.environ, {"DEFENSECLAW_GATEWAY_TOKEN": "defenseclaw-own-token"}):
            os.environ.pop("OPENCLAW_GATEWAY_TOKEN", None)
            cmd_setup._adopt_openclaw_gateway_token(self.app)
            self.assertEqual(self.app.cfg.gateway.resolved_token(), "defenseclaw-own-token")
            with open(os.path.join(self.app.cfg.data_dir, ".env"), encoding="utf-8") as handle:
                dotenv = handle.read()
        self.assertIn("OPENCLAW_GATEWAY_TOKEN=openclaw-side-token", dotenv)
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN=", dotenv)

    # R-TOK: the master does not change, so the running gateway is neither
    # stopped nor restarted by the token step (GAP-2259 needed both).
    def test_openclaw_token_adoption_never_stops_the_gateway(self):
        oc = os.path.join(self.tmp_dir, "openclaw.json")
        with open(oc, "w", encoding="utf-8") as handle:
            json.dump({"gateway": {"auth": {"token": "openclaw-side-token"}}}, handle)
        self.app.cfg.claw.config_file = oc
        self.app.cfg.gateway.token = ""
        self.app.cfg.gateway.token_env = ""
        dotenv_path = os.path.join(self.app.cfg.data_dir, ".env")
        with (
            patch.dict(os.environ, {"DEFENSECLAW_GATEWAY_TOKEN": "defenseclaw-own-token"}),
            patch.object(cmd_setup, "run_pinned_executable") as run,
            patch.object(cmd_setup, "_restart_defense_gateway") as restart,
        ):
            os.environ.pop("OPENCLAW_GATEWAY_TOKEN", None)
            cmd_setup._adopt_openclaw_gateway_token(self.app)
        run.assert_not_called()
        restart.assert_not_called()
        with open(dotenv_path, encoding="utf-8") as handle:
            self.assertIn("OPENCLAW_GATEWAY_TOKEN=openclaw-side-token", handle.read())

    # GAP-1524: DefenseClaw dials the OpenClaw gateway on openclaw.json's port.
    def test_openclaw_gateway_port_is_adopted_from_openclaw_json(self):
        oc = os.path.join(self.tmp_dir, "openclaw.json")
        with open(oc, "w", encoding="utf-8") as handle:
            json.dump({"gateway": {"mode": "local", "port": 19089}}, handle)
        self.app.cfg.claw.config_file = oc
        self.app.cfg.gateway.host = "127.0.0.1"
        self.app.cfg.gateway.port = 18789
        cmd_setup._adopt_openclaw_gateway_port(self.app)
        self.assertEqual(self.app.cfg.gateway.port, 19089)
        # A remote OpenClaw gateway keeps the configured endpoint.
        self.app.cfg.gateway.host = "10.0.0.5"
        self.app.cfg.gateway.port = 18789
        cmd_setup._adopt_openclaw_gateway_port(self.app)
        self.assertEqual(self.app.cfg.gateway.port, 18789)

    # D4: an existing PROXY connector is replaced, never added to.
    def test_proxy_existing_is_replaced_not_added(self):
        self._seed_single("openclaw")
        with _setup_patches():
            result = _invoke(["codex", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.connectors, {})
        self.assertEqual(gc.connector, "codex")
        self.assertEqual(self.app.cfg.claw.mode, "codex")

    # GAP-2426: a GUARDED proxy connector is never replaced silently; the
    # hook setup refuses with no changes and names --replace.
    def test_hook_setup_over_guarded_openclaw_is_refused(self):
        self._seed_single("openclaw")
        self.app.cfg.guardrail.enabled = True
        for args in (["codex", "--yes", "--no-restart"], ["claude-code", "--no-restart"]):
            with _setup_patches() as restart:
                result = CliRunner().invoke(setup_group, args, obj=self.app, input="y\ny\n")
            self.assertNotEqual(result.exit_code, 0, msg=result.output)
            self.assertIn("OpenClaw", result.output)
            self.assertIn("No changes made", result.output)
            self.assertIn(f"defenseclaw setup {args[0]} --replace", result.output)
            restart.assert_not_called()
            gc = self.app.cfg.guardrail
            self.assertEqual(gc.connector, "openclaw")
            self.assertEqual(self.app.cfg.claw.mode, "openclaw")
            self.assertFalse(os.path.exists(self.cfg_path))

    # GAP-2452: 'setup guardrail --connector <hook>' takes the same rule.
    def test_setup_guardrail_hook_connector_over_guarded_openclaw_is_refused(self):
        self._seed_single("openclaw")
        self.app.cfg.guardrail.enabled = True
        with _setup_patches() as restart:
            result = CliRunner().invoke(
                setup_group, ["guardrail", "--connector", "codex", "--non-interactive"], obj=self.app
            )
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("No changes made", result.output)
        self.assertIn("defenseclaw setup codex --replace", result.output)
        restart.assert_not_called()
        self.assertEqual(self.app.cfg.guardrail.connector, "openclaw")
        self.assertEqual(self.app.cfg.claw.mode, "openclaw")
        self.assertFalse(os.path.exists(self.cfg_path))

    # GAP-0371: with only Codex on the roster, '--connector claudecode'
    # repointed guardrail.connector and the restart dropped Codex's hooks.
    def test_setup_guardrail_for_a_connector_off_the_roster_is_refused(self):
        self._seed_map("codex")
        self.app.cfg.guardrail.enabled = True
        with _setup_patches() as restart:
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "claudecode", "--mode", "action"],
                obj=self.app,
            )
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Claude Code is not set up here (set up: codex)", result.output)
        self.assertIn("'defenseclaw setup claude-code'", result.output)
        restart.assert_not_called()
        self.assertEqual(sorted(self.app.cfg.guardrail.connectors), ["codex"])
        self.assertNotEqual(self.app.cfg.guardrail.connector, "claudecode")
        self.assertFalse(os.path.exists(self.cfg_path))

    def test_setup_guardrail_refuses_switch_from_single_codex_without_roster(self):
        self._seed_single("codex")
        self.app.cfg.guardrail.enabled = True
        with _setup_patches() as restart:
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "claudecode", "--mode", "action"],
                obj=self.app,
            )
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("No changes made", result.output)
        self.assertIn("set up: codex", result.output)
        restart.assert_not_called()
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")
        self.assertEqual(self.app.cfg.guardrail.connectors, {})
        self.assertFalse(os.path.exists(self.cfg_path))

    def test_setup_guardrail_refuses_switch_when_only_claw_mode_names_codex(self):
        self._seed_single("codex")
        self.app.cfg.guardrail.connector = ""
        with _setup_patches() as restart:
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "claudecode", "--mode", "action"],
                obj=self.app,
            )
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Claude Code is not set up here (set up: codex)", result.output)
        restart.assert_not_called()
        self.assertEqual(self.app.cfg.claw.mode, "codex")
        self.assertFalse(os.path.exists(self.cfg_path))

    def test_setup_guardrail_can_select_connector_on_unconfigured_install(self):
        self.app.cfg.guardrail.connector = ""
        self.app.cfg.claw.mode = ""
        self.app.cfg.guardrail.connectors = {}
        with _setup_patches():
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "claudecode", "--mode", "observe", "--no-restart"],
                obj=self.app,
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "claudecode")

    def test_setup_guardrail_accepts_connector_recorded_only_in_claw_mode(self):
        self.app.cfg.guardrail.connector = ""
        self.app.cfg.claw.mode = "claudecode"
        self.app.cfg.guardrail.connectors = {}
        with _setup_patches():
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "claudecode", "--mode", "observe", "--no-restart"],
                obj=self.app,
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)

    def test_setup_guardrail_default_unsaved_openclaw_allows_first_connector_choice(self):
        # The loader's OpenClaw default is not a saved registration.
        self.app.cfg.guardrail.connector = ""
        self.app.cfg.claw.mode = "openclaw"
        self.app.cfg.guardrail.connectors = {}
        self.assertFalse(os.path.exists(self.cfg_path))
        with _setup_patches():
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "claudecode", "--mode", "observe", "--no-restart"],
                obj=self.app,
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)

    # GAP-0371 reopen: an earlier build left guardrail.connector at claudecode
    # with only Codex on the roster. Re-running setup for Codex must repair the
    # mirror, not name Claude Code or enroll it.
    def test_stale_primary_off_the_roster_follows_the_connector_set_up(self):
        def seed_stale():
            self._seed_map("codex")
            self.app.cfg.guardrail.connector = "claudecode"
            self.app.cfg.claw.mode = "claudecode"
            self.app.cfg.guardrail.enabled = True

        seed_stale()
        with _setup_patches():
            result = CliRunner().invoke(
                setup_group,
                ["guardrail", "--non-interactive", "--connector", "codex", "--mode", "action", "--no-restart"],
                obj=self.app,
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Connector: Codex (codex)", result.output)
        self.assertNotIn("Claude Code", result.output)
        self.assertEqual((self.app.cfg.guardrail.connector, self.app.cfg.claw.mode), ("codex", "codex"))
        self.assertEqual(sorted(self.app.cfg.guardrail.connectors), ["codex"])

        seed_stale()
        with _setup_patches():
            result = _invoke(["codex", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(sorted(self.app.cfg.guardrail.connectors), ["codex"])
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")

    def test_hook_setup_replace_over_guarded_openclaw_confirms(self):
        self._seed_single("openclaw")
        self.app.cfg.guardrail.enabled = True
        with _setup_patches():
            result = CliRunner().invoke(
                setup_group,
                ["codex", "--replace", "--mode", "observe", "--no-restart"],
                obj=self.app,
                input="n\n",
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Replace OpenClaw with Codex?", result.output)
        self.assertIn("Aborted", result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "openclaw")
        with _setup_patches():
            result = _invoke(["codex", "--replace", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        # GAP-2418: --yes skips the question, so the output must still name OpenClaw.
        self.assertIn("--replace removes OpenClaw: DefenseClaw stops guarding it.", result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")
        self.assertEqual(self.app.cfg.claw.mode, "codex")

    # First connector on a clean config: replace shape, no map.
    def test_first_connector_uses_replace_shape(self):
        self.app.cfg.guardrail.connector = ""
        self.app.cfg.guardrail.connectors = {}
        with _setup_patches():
            result = _invoke(["codex", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connectors, {})
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")

    def test_no_restart_suppresses_parent_auto_restart_for_hook_alias(self):
        self._seed_map("antigravity", "codex", "hermes", "opencode")
        with (
            _setup_patches() as restart,
            patch("defenseclaw.commands.cmd_setup._is_pid_alive", return_value=True),
            patch("defenseclaw.commands.cmd_setup._restart_defense_gateway") as bounce,
        ):
            result = _invoke(["hermes", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        restart.assert_not_called()
        bounce.assert_not_called()

    def test_no_restart_allows_explicit_offline_connector_staging(self):
        self.app.logger = MagicMock()
        self.app.logger.log_action.side_effect = CanonicalObservabilityUnavailableError("offline")
        with _setup_patches():
            result = _invoke(["codex", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")
        self.assertIn("setup audit event was not recorded", result.output)

    def test_offline_exception_is_not_suppressed_when_restart_was_requested(self):
        self.app.logger = MagicMock()
        self.app.logger.log_action.side_effect = CanonicalObservabilityUnavailableError("offline")
        with _setup_patches():
            result = _invoke(["codex", "--yes"], self.app)
        # Still fail-closed, but as a plain ClickException (exit 1), not a traceback.
        self.assertEqual(result.exit_code, 1, msg=result.output)
        self.assertIn("audit event couldn't be recorded", result.output)
        self.assertIn("--no-restart", result.output)

    def test_no_restart_keeps_server_admission_rejection_fail_closed(self):
        self.app.logger = MagicMock()
        self.app.logger.log_action.side_effect = CanonicalObservabilityError("rejected")
        with _setup_patches():
            result = _invoke(["codex", "--yes", "--no-restart"], self.app)
        # Still fail-closed, as a plain ClickException (exit 1) since MAC-U2-03.
        self.assertEqual(result.exit_code, 1, msg=result.output)
        self.assertIn("did not accept its setup audit event", result.output)


class TestWriteConnectorIdentityUnit(unittest.TestCase):
    """Direct unit tests for the write-mode writer (no Click layer)."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_add_seeds_existing_and_keeps_primary_mirror(self):
        gc = self.app.cfg.guardrail
        gc.connector = "codex"
        gc.connectors = {}
        _write_connector_identity(self.app.cfg, "cursor", "add")
        self.assertEqual(set(gc.connectors), {"codex", "cursor"})
        self.assertEqual(gc.connector, "codex")  # sorted-first primary
        self.assertEqual(self.app.cfg.claw.mode, "codex")

    def test_add_is_idempotent_and_preserves_overrides(self):
        gc = self.app.cfg.guardrail
        gc.connectors = {"codex": PerConnectorGuardrailConfig(mode="action")}
        gc.connector = "codex"
        _write_connector_identity(self.app.cfg, "codex", "add")
        # Existing override block must not be clobbered.
        self.assertEqual(gc.connectors["codex"].mode, "action")

    def test_add_reenables_connector_disabled_per_connector(self):
        # GAP-1950: `guardrail disable --connector codex` then `setup codex`
        # must clear enabled=false, or the gateway never activates codex.
        gc = self.app.cfg.guardrail
        gc.connector = "claudecode"
        gc.connectors = {
            "claudecode": PerConnectorGuardrailConfig(mode="action"),
            "codex": PerConnectorGuardrailConfig(mode="observe", enabled=False),
        }
        _write_connector_identity(self.app.cfg, "codex", "add")
        self.assertIsNone(gc.connectors["codex"].enabled)
        self.assertTrue(gc.effective_enabled("codex"))
        self.assertEqual(gc.connectors["codex"].mode, "observe")

    def test_replace_clears_map(self):
        gc = self.app.cfg.guardrail
        gc.connectors = {"codex": PerConnectorGuardrailConfig(), "cursor": PerConnectorGuardrailConfig()}
        gc.connector = "codex"
        _write_connector_identity(self.app.cfg, "devin", "replace")
        self.assertEqual(gc.connectors, {})
        self.assertEqual(gc.connector, "devin")
        self.assertEqual(self.app.cfg.claw.mode, "devin")

    def test_add_seed_does_not_pin_observe_fail_open(self):
        # GAP-1109: seeding an observe predecessor must not pin its derived
        # "open" fail mode, so switching it to action inherits closed.
        gc = self.app.cfg.guardrail
        gc.connector = "claudecode"
        gc.connectors = {}
        gc.mode = "observe"
        gc.hook_fail_mode = "closed"
        _write_connector_identity(self.app.cfg, "codex", "add")
        self.assertEqual(gc.connectors["claudecode"].hook_fail_mode, "")
        # The saved global closed choice applies to the seeded connector.
        self.assertEqual(gc.effective_hook_fail_mode("claudecode"), "closed")
        # Secure Client hooks never fail closed, whatever is saved.
        gc._secure_client = True
        self.assertEqual(gc.effective_hook_fail_mode("claudecode"), "open")
        gc.connectors["claudecode"].mode = "action"
        self.assertEqual(gc.effective_hook_fail_mode("claudecode"), "open")

    def test_add_does_not_seed_proxy_predecessor(self):
        gc = self.app.cfg.guardrail
        gc.connector = "openclaw"  # proxy — must not become a multi peer
        gc.connectors = {}
        _write_connector_identity(self.app.cfg, "codex", "add")
        self.assertNotIn("openclaw", gc.connectors)
        self.assertIn("codex", gc.connectors)


class TestObservabilitySummaryDisplay(unittest.TestCase):
    """The post-setup summary must show all connectors as peers, never a
    misleading '(primary: X)' callout on a multi-connector install."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _seed_map(self, *connectors):
        self.app.cfg.guardrail.connectors = {
            c: PerConnectorGuardrailConfig() for c in connectors
        }
        self.app.cfg.guardrail.connector = sorted(connectors)[0]
        self.app.cfg.claw.mode = sorted(connectors)[0]

    def _capture_summary(self, connector, *, os_name=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _print_observability_summary(connector, self.app.cfg, mode="observe", os_name=os_name)
        return buf.getvalue()

    def test_multi_connector_summary_lists_all_peers_without_primary(self):
        self._seed_map("antigravity", "claudecode", "codex")
        out = self._capture_summary("codex")
        # roster row names every connector...
        self.assertIn("antigravity", out)
        self.assertIn("claudecode", out)
        self.assertIn("codex", out)
        self.assertIn("connectors:", out)
        self.assertIn("codex mode:", out)
        self.assertNotIn("guardrail.mode:", out)
        # ...and no '(primary: ...)' callout leaks the back-compat pointer.
        self.assertNotIn("primary:", out)

    def test_single_connector_summary_uses_connector_mode_label(self):
        self._seed_map("cursor")
        out = self._capture_summary("cursor")
        self.assertIn("active connector:", out)
        self.assertIn("cursor mode:", out)
        self.assertNotIn("claw.mode:", out)
        self.assertNotIn("guardrail.mode:", out)
        self.assertNotIn("connectors:", out)
        self.assertNotIn("primary:", out)

    def test_windows_summary_uses_canonical_tui_and_cli_filtering(self):
        self._seed_map("claudecode")

        out = self._capture_summary("claudecode", os_name="nt")

        self.assertIn("Watch decisions live: defenseclaw tui", out)
        self.assertIn("defenseclaw alerts --limit 25 --connector claudecode", out)
        self.assertNotIn("gateway.jsonl", out)
        self.assertNotIn("tail -f", out)
        self.assertNotIn("| jq", out)
        self.assertNotIn("Bash", out)
        self.assertNotIn("WSL", out)

    def test_posix_summary_uses_canonical_tui_and_alerts(self):
        self._seed_map("claudecode")

        out = self._capture_summary("claudecode", os_name="posix")

        self.assertIn("Watch decisions live: defenseclaw tui", out)
        self.assertIn("defenseclaw alerts --limit 25 --connector claudecode", out)
        self.assertNotIn("jq", out)
        self.assertNotIn("gateway.jsonl", out)
        self.assertNotIn("Get-Content -LiteralPath", out)

    def test_hermes_action_summary_reports_its_fail_mode_on_windows(self):
        self._seed_map("hermes")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _print_observability_summary(
                "hermes",
                self.app.cfg,
                mode="action",
                os_name="nt",
            )
        out = buf.getvalue()

        self.assertIn("pre_tool deny; pre_verify continue", out)
        self.assertIn("hook failure posture:", out)
        # rel-1-0-3 GAP-0269: the Windows native Hermes hook follows its fail mode.
        self.assertIn("fail mode applies", out)
        self.assertNotIn("upstream fail-open", out)
        self.assertIn("native ask/approve:", out)
        self.assertIn("unsupported", out)
        self.assertIn("native OTel:", out)
        self.assertIn("hook-derived audit only", out)


    # GAP-2013: a peer the restarted gateway refused is configured but not
    # guarded, so the Summary must not list it with the guarded connectors.
    def test_summary_marks_a_refused_peer_not_guarded(self):
        self._seed_map("claudecode", "codex", "hermes", "opencode")
        buf = io.StringIO()
        with click.Context(click.Command("setup")), contextlib.redirect_stdout(buf):
            cmd_setup._remember_runtime_skipped_peers({"hermes"})
            _print_observability_summary("opencode", self.app.cfg, mode="action", os_name="posix")
        out = buf.getvalue()

        self.assertRegex(out, r"connectors:\s+claudecode, codex, opencode\n")
        self.assertRegex(out, r"not guarded now:\s+hermes ")
        self.assertIn("This install now has 4 connectors configured; 3 guarded now: claudecode, codex, opencode.", out)
        self.assertIn("Not guarded now: hermes.", out)
        self.assertIn("To guard hermes again, run: defenseclaw setup hermes", out)

    def test_summary_does_not_offer_setup_for_a_refused_retired_peer(self):
        self._seed_map("codex", "hermes", "omnigent")
        buf = io.StringIO()
        with click.Context(click.Command("setup")), contextlib.redirect_stdout(buf):
            cmd_setup._remember_runtime_skipped_peers({"hermes", "omnigent"})
            _print_observability_summary("codex", self.app.cfg, mode="action", os_name="posix")
        out = buf.getvalue()

        self.assertIn("not guarded now:", out)
        self.assertIn("omnigent", out)
        self.assertIn("defenseclaw setup hermes", out)
        self.assertIn("defenseclaw doctor", out)
        self.assertNotIn("defenseclaw setup omnigent", out)


class TestConfiguredConnectorSet(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_map_keys_win_when_populated(self):
        gc = self.app.cfg.guardrail
        gc.connector = "codex"
        gc.connectors = {"cursor": PerConnectorGuardrailConfig(), "codex": PerConnectorGuardrailConfig()}
        self.assertEqual(_configured_connector_set(gc), ["codex", "cursor"])

    def test_falls_back_to_singular(self):
        gc = self.app.cfg.guardrail
        gc.connector = "codex"
        gc.connectors = {}
        self.assertEqual(_configured_connector_set(gc), ["codex"])

    def test_empty_when_unconfigured(self):
        gc = self.app.cfg.guardrail
        gc.connector = ""
        gc.connectors = {}
        self.assertEqual(_configured_connector_set(gc), [])


class TestRemoveConnector(unittest.TestCase):
    """WU8 tests: ``setup remove <connector>`` (inverse of setup-add).

    Pins the WU8 decisions:
    * D2=A — removing the last connector is refused unless ``--force``,
      which fully unconfigures enforcement.
    * D3=A — teardown is delegated to a gateway restart (no per-connector
      teardown plumbing); ``--no-restart`` defers it and is honored.
    * Mutation shape mirrors setup-add: the connector map remains authoritative
      when one peer survives, while singular fields mirror that survivor.
    """

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.cfg_path = os.path.join(self.tmp_dir, "config.yaml")

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _seed_map(self, *connectors):
        self.app.cfg.guardrail.connectors = {c: PerConnectorGuardrailConfig() for c in connectors}
        self.app.cfg.guardrail.connector = sorted(connectors)[0]
        self.app.cfg.claw.mode = sorted(connectors)[0]

    def _seed_single(self, connector):
        self.app.cfg.claw.mode = connector
        self.app.cfg.guardrail.connector = connector
        self.app.cfg.guardrail.connectors = {}

    @contextlib.contextmanager
    def _no_restart_bounce(self):
        runtime = cmd_setup._SetupAppliedRuntimeEvidence(
            lifecycle="running",
            generation="generation-before",
            invariants=(),
        )
        with (
            patch("defenseclaw.commands.cmd_setup._restart_defense_gateway", return_value=True) as bounce,
            patch("defenseclaw.commands.cmd_setup._capture_setup_applied_runtime", return_value=runtime),
        ):
            yield bounce

    # Removing one of three leaves a still-multi set; map retained, primary repointed.
    def test_remove_from_multi_keeps_map(self):
        self._seed_map("codex", "cursor", "devin")
        with self._no_restart_bounce():
            result = _invoke(["remove", "devin", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"codex", "cursor"})
        self.assertEqual(gc.connector, "codex")
        self.assertEqual(self.app.cfg.claw.mode, "codex")

    # GAP-1645: a scripted or MDM run has no terminal; the confirmation prompt
    # would block on stdin forever. Refuse with the flag to pass instead.
    def test_remove_without_yes_refuses_when_not_interactive(self):
        self._seed_map("codex", "cursor", "devin")
        with self._no_restart_bounce():
            result = _invoke(["remove", "devin", "--no-restart"], self.app)
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        text = " ".join(result.output.split())
        self.assertIn("no terminal to ask on", text)
        self.assertIn("--yes", text)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor", "devin"})

    def test_remove_last_connector_without_yes_refuses_when_not_interactive(self):
        self._seed_single("codex")
        with self._no_restart_bounce():
            result = _invoke(["remove", "codex", "--force", "--no-restart"], self.app)
        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("--yes", " ".join(result.output.split()))
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")

    def test_remove_prompts_on_a_terminal(self):
        self._seed_map("codex", "cursor", "devin")
        with (
            self._no_restart_bounce(),
            patch("defenseclaw.commands.cmd_setup._is_interactive", return_value=True),
        ):
            result = CliRunner().invoke(
                setup_group, ["remove", "devin", "--no-restart"], obj=self.app, input="n\n", catch_exceptions=False
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Aborted; no changes made.", result.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor", "devin"})

    # GAP-2125: a running gateway tears the connector down on its config
    # reload, so --no-restart must not say the hooks stay until a restart.
    def test_remove_no_restart_says_the_running_gateway_applies_it_on_reload(self):
        self._seed_map("codex", "cursor", "devin")
        with self._no_restart_bounce():
            result = _invoke(["remove", "devin", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        text = " ".join(result.output.split())
        self.assertNotIn("still installed until you restart", text)
        self.assertIn("removes the connector's hooks when it reloads the config", text)
        self.assertIn("a stopped one removes them when it next starts", text)

    # GAP-2125: a new primary (here the last connector) waits for a restart,
    # so the restart text stays true there.
    def test_remove_no_restart_of_the_primary_says_a_restart_applies_it(self):
        self._seed_single("codex")
        with self._no_restart_bounce():
            result = _invoke(["remove", "codex", "--force", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        text = " ".join(result.output.split())
        self.assertIn("still installed until you restart defenseclaw-gateway", text)
        self.assertNotIn("when it reloads the config", text)

    # Removing the next-to-last retains its map entry so overrides stay lossless.
    def test_remove_retains_one_entry_map(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce():
            result = _invoke(["remove", "cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"codex"})
        self.assertEqual(gc.connector, "codex")
        self.assertEqual(self.app.cfg.claw.mode, "codex")

    # D2=A: removing the last connector without --force is refused, no-op.
    def test_remove_last_without_force_refused(self):
        self._seed_single("codex")
        with self._no_restart_bounce():
            result = _invoke(["remove", "codex", "--yes", "--no-restart"], self.app)
        self.assertNotEqual(result.exit_code, 0)
        # State untouched.
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")

    # D2=A: --force --yes fully unconfigures the last connector.
    def test_remove_last_with_force_unconfigures(self):
        self._seed_single("codex")
        with self._no_restart_bounce():
            result = _invoke(["remove", "codex", "--force", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.connectors, {})
        self.assertEqual(gc.connector, "")
        self.assertEqual(self.app.cfg.claw.mode, "")

    # Removing a connector that isn't configured is refused.
    def test_remove_unknown_refused(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce():
            result = _invoke(["remove", "not-a-connector", "--yes", "--no-restart"], self.app)
        self.assertNotEqual(result.exit_code, 0)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor"})

    # Cowork audit P4-2: the Cowork plugin runs the Claude Code hook, so
    # removing claudecode leaves Cowork unchecked; say so when it was built.
    def test_remove_claudecode_says_cowork_is_no_longer_protected(self):
        from defenseclaw import cowork

        notice = "Cowork is no longer protected; remove the DefenseClaw plugin in Claude (Customize > Plugins)"
        self._seed_map("claudecode", "codex", "cursor")
        with self._no_restart_bounce():
            result = _invoke(["remove", "cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertNotIn("Cowork", result.output)
        cowork.save_state(self.app.cfg.data_dir, {"version": "1.0.1", "built_at": "2026-11-04T08:00:00+00:00"})
        with self._no_restart_bounce():
            result = _invoke(["remove", "claude-code", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(" ".join(result.output.split()).count(notice), 1, result.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex"})

    # Audit review S5: on Windows a failed gateway restart rolls the removal
    # back, so the notice prints only once the removal has stuck.
    def test_cowork_notice_prints_only_after_the_removal_sticks(self):
        from defenseclaw import cowork

        notice = "Cowork is no longer protected"
        cowork.save_state(self.app.cfg.data_dir, {"version": "1.0.1", "built_at": "2026-11-04T08:00:00+00:00"})

        def rollback(_app, _snapshot, _cause):
            raise click.ClickException("injected restart failure")

        for restart_ok in (False, True):
            with self.subTest(restart_ok=restart_ok):
                self._seed_map("claudecode", "codex")
                with (
                    self._no_restart_bounce() as bounce,
                    patch("defenseclaw.commands.cmd_setup._windows_runtime_rollback", return_value=True),
                    patch("defenseclaw.commands.cmd_setup._capture_setup_config_snapshot", return_value=object()),
                    patch(
                        "defenseclaw.commands.cmd_setup._rollback_failed_connector_application",
                        side_effect=rollback,
                    ) as rolled,
                ):
                    bounce.return_value = restart_ok
                    result = _invoke(["remove", "claudecode", "--yes"], self.app)
                bounce.assert_called_once()
                if restart_ok:
                    self.assertEqual(result.exit_code, 0, msg=result.output)
                    rolled.assert_not_called()
                    self.assertIn(notice, result.output)
                    self.assertLess(result.output.index("Restarting gateway"), result.output.index(notice))
                else:
                    self.assertNotEqual(result.exit_code, 0, msg=result.output)
                    rolled.assert_called_once()
                    self.assertNotIn(notice, result.output)

    def test_remove_known_absent_is_idempotent(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce():
            result = _invoke(["remove", "devin", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("already absent", result.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor"})

    # Connector name match is case-insensitive.
    def test_remove_case_insensitive(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce():
            result = _invoke(["remove", "Cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")

    def test_remove_connector_alias(self):
        self._seed_map("claudecode", "codex")
        with self._no_restart_bounce():
            result = _invoke(["remove", "claude-code", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")
        self.assertNotIn("claudecode", self.app.cfg.guardrail.connectors)

    def _effective_policy(self, connector):
        gc = self.app.cfg.guardrail
        hilt = gc.effective_hilt(connector)
        gate = [str(name).strip() for name in gc.judge.hook_connectors]
        return {
            "enabled": gc.effective_enabled(connector),
            "mode": gc.effective_mode(connector),
            "rule_pack_dir": gc.effective_rule_pack_dir(connector),
            "hook_fail_mode": gc.effective_hook_fail_mode(connector),
            "hilt_enabled": hilt.enabled,
            "hilt_min_severity": hilt.min_severity,
            "block_message": gc.effective_block_message(connector),
            "judge_gate": bool(gc.judge.enabled) and ("*" in gate or connector in gate),
        }

    def test_remove_preserves_each_survivor_policy_round_trip_and_is_idempotent(self):
        policies = {
            "codex": PerConnectorGuardrailConfig(
                enabled=False,
                mode="action",
                rule_pack="codex-pack",
                hook_fail_mode="closed",
                hilt=HILTConfig(enabled=True, min_severity="LOW"),
                block_message="codex-block",
            ),
            "claudecode": PerConnectorGuardrailConfig(
                enabled=False,
                mode="action",
                rule_pack="claude-pack",
                hook_fail_mode="closed",
                hilt=HILTConfig(enabled=True, min_severity="MEDIUM"),
                block_message="claude-block",
            ),
        }
        packs = _custom_packs(self.tmp_dir, "global-pack", "codex-pack", "claude-pack")
        cases = (("claudecode", "codex"), ("codex", "claudecode"))

        for removed, survivor in cases:
            with self.subTest(removed=removed, survivor=survivor):
                gc = self.app.cfg.guardrail
                gc.enabled = True
                gc.mode = "observe"
                gc.custom_packs = copy.deepcopy(packs)
                gc.rule_pack = "global-pack"
                gc.hook_fail_mode = "open"
                gc.hilt = HILTConfig(enabled=False, min_severity="HIGH")
                gc.block_message = "global-block"
                gc.connectors = copy.deepcopy(policies)
                gc.connector = "claudecode"
                self.app.cfg.claw.mode = "claudecode"
                gc.judge.enabled = True
                gc.judge.hook_connectors = ["codex", "claudecode"]

                expected_entry = copy.deepcopy(gc.connectors[survivor])
                expected_policy = self._effective_policy(survivor)
                with self._no_restart_bounce():
                    result = _invoke(["remove", removed, "--yes", "--no-restart"], self.app)
                self.assertEqual(result.exit_code, 0, msg=result.output)
                self.assertEqual(set(gc.connectors), {survivor})
                self.assertEqual(gc.connectors[survivor], expected_entry)
                self.assertEqual(self._effective_policy(survivor), expected_policy)
                self.assertEqual(self.app.cfg.active_connectors(), [survivor])
                self.assertEqual(gc.connector, survivor)
                self.assertEqual(self.app.cfg.claw.mode, survivor)

                with patch.dict(
                    os.environ,
                    {"DEFENSECLAW_HOME": self.tmp_dir, "DEFENSECLAW_CONFIG": self.cfg_path},
                ):
                    reloaded = load()
                self.assertEqual(set(reloaded.guardrail.connectors), {survivor})
                self.assertEqual(reloaded.guardrail.connectors[survivor], expected_entry)
                self.assertEqual(reloaded.guardrail.custom_packs, packs)
                self.assertEqual(reloaded.guardrail.connector, survivor)
                self.assertEqual(reloaded.claw.mode, survivor)

                saved = open(self.cfg_path, "rb").read()
                with self._no_restart_bounce():
                    repeated = _invoke(["remove", removed, "--yes", "--no-restart"], self.app)
                self.assertEqual(repeated.exit_code, 0, msg=repeated.output)
                self.assertIn("already absent", repeated.output)
                self.assertEqual(open(self.cfg_path, "rb").read(), saved)
                self.assertEqual(self._effective_policy(survivor), expected_policy)

    # D3=A: --restart bounces the gateway so boot-time set-diff teardown runs.
    def test_remove_modified_plugin_refuses_before_config_save(self):
        for connector in ("opencode", "amp"):
            with self.subTest(connector=connector):
                self._seed_map("codex", connector)
                plugin = os.path.join(self.tmp_dir, f"{connector}.js")
                pristine = b"// defenseclaw-managed-plugin v1\n"
                original = pristine + b"// operator edit\n"
                with open(plugin, "wb") as stream:
                    stream.write(original)
                record = {
                    "version": 1, "connector": connector, "logical_name": "config",
                    "path": plugin, "existed": False, "pristine_sha256": "missing",
                    "post_sha256": hashlib.sha256(pristine).hexdigest(),
                }
                receipt = os.path.join(self.app.cfg.data_dir, "connector_backups", connector, "config.json")
                atomic_write_private_bytes(receipt, json.dumps(record).encode())
                with (
                    patch("defenseclaw.connector_paths.managed_plugin_path", return_value=plugin),
                    self._no_restart_bounce() as bounce,
                    patch.object(self.app.cfg, "save") as save,
                ):
                    result = _invoke(["remove", connector, "--yes"], self.app)
                self.assertNotEqual(result.exit_code, 0, result.output)
                self.assertIn(f"defenseclaw setup {connector} --yes --restart", result.output)
                save.assert_not_called()
                bounce.assert_not_called()
                self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", connector})
                with open(plugin, "rb") as stream:
                    self.assertEqual(stream.read(), original)

    def _seed_intact_plugin(self, connector, home, *, target=None):
        """Install a pristine DefenseClaw plugin of *connector* plus its setup receipt."""
        from defenseclaw.connector_paths import managed_plugin_path

        with self._plugin_home(home):
            plugin = managed_plugin_path(connector)
        body = b"// defenseclaw-managed-plugin v1\n"
        os.makedirs(os.path.dirname(plugin), exist_ok=True)
        with open(plugin, "wb") as stream:
            stream.write(body)
        record = {
            "version": 1, "connector": connector, "logical_name": "config",
            "path": target or plugin, "existed": False, "pristine_sha256": "missing",
            "post_sha256": hashlib.sha256(body).hexdigest(),
        }
        receipt = os.path.join(self.app.cfg.data_dir, "connector_backups", connector, "config.json")
        atomic_write_private_bytes(receipt, json.dumps(record).encode())
        return plugin

    @contextlib.contextmanager
    def _plugin_home(self, home):
        """Resolve Amp's and OpenCode's config homes (and Amp's managed settings) under *home*."""
        from defenseclaw import connector_paths

        real_home = connector_paths.connector_home

        def connector_home(name, **kwargs):
            if connector_paths.normalize(name) == "opencode":
                return os.path.join(home, ".config", "opencode")
            return real_home(name, **kwargs)

        with (
            patch("defenseclaw.connector_paths.amp_config_home", return_value=os.path.join(home, ".config", "amp")),
            patch(
                "defenseclaw.connector_paths.amp_managed_settings_path",
                return_value=os.path.join(home, "managed", "amp-settings.json"),
            ),
            patch("defenseclaw.connector_paths.connector_home", side_effect=connector_home),
        ):
            yield

    # The plugin receipt binds only the plugin. The agent's own settings files
    # (edited freely by the operator) never block removal of an intact plugin.
    def test_remove_intact_plugin_succeeds_with_agent_settings_present(self):
        from defenseclaw.connector_paths import connector_config_files

        for connector in ("amp", "opencode"):
            with self.subTest(connector=connector):
                home = os.path.join(self.tmp_dir, f"home-{connector}")
                workspace = os.path.join(self.tmp_dir, f"ws-{connector}")
                plugin = self._seed_intact_plugin(connector, home)
                settings = [
                    os.path.join(home, ".config", "amp", "settings.json"),
                    os.path.join(home, ".config", "amp", "settings.jsonc"),
                    os.path.join(home, "managed", "amp-settings.json"),
                    os.path.join(workspace, ".amp", "settings.json"),
                    os.path.join(home, ".config", "opencode", "opencode.json"),
                    os.path.join(home, ".config", "opencode", "opencode.jsonc"),
                ]
                for index, path in enumerate(settings):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w", encoding="utf-8") as stream:
                        stream.write(f'{{"operator": {index}}}\n')
                self._seed_map("codex", connector)
                with self._plugin_home(home):
                    if connector == "amp":
                        listed = connector_config_files("amp")
                        self.assertIn(settings[0], listed)
                        self.assertIn(plugin, listed)
                    with self._no_restart_bounce() as bounce:
                        result = _invoke(["remove", connector, "--yes", "--no-restart"], self.app)
                self.assertEqual(result.exit_code, 0, result.output)
                self.assertIn(f"Removed connector {connector!r}", result.output)
                bounce.assert_not_called()
                self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex"})
                for index, path in enumerate(settings):
                    with open(path, encoding="utf-8") as stream:
                        self.assertEqual(stream.read(), f'{{"operator": {index}}}\n')

    # A receipt bound to anything but the active plugin (a settings file, a
    # stale home) is not proof of teardown: removal refuses before saving.
    def test_remove_refuses_receipt_bound_to_another_file(self):
        for connector in ("amp", "opencode"):
            with self.subTest(connector=connector):
                home = os.path.join(self.tmp_dir, f"foreign-{connector}")
                foreign = os.path.join(home, "settings.json")
                os.makedirs(home, exist_ok=True)
                with open(foreign, "wb") as stream:
                    stream.write(b"// defenseclaw-managed-plugin v1\n")
                self._seed_intact_plugin(connector, home, target=foreign)
                self._seed_map("codex", connector)
                with (
                    self._plugin_home(home),
                    self._no_restart_bounce() as bounce,
                    patch.object(self.app.cfg, "save") as save,
                ):
                    result = _invoke(["remove", connector, "--yes", "--no-restart"], self.app)
                self.assertNotEqual(result.exit_code, 0, result.output)
                self.assertIn("does not match the active plugin", result.output)
                save.assert_not_called()
                bounce.assert_not_called()
                self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", connector})

    # A supported home move (usermod -m, or rsync and then emptying the old
    # home) leaves the receipt naming the old home. The unchanged plugin in
    # the new home still proves the teardown; an edited one still refuses.
    def test_remove_plugin_after_home_move(self):
        from defenseclaw.commands.cmd_doctor import _managed_plugin_drift

        home = self.app.cfg.data_dir
        for connector in ("amp", "opencode"):
            for move in ("old home gone", "old home emptied", "edited after move", "old home kept"):
                with self.subTest(connector=connector, move=move):
                    old_home = os.path.join(os.path.dirname(home), f"old-{os.path.basename(home)}-{connector}")
                    plugin = self._seed_intact_plugin(connector, home)
                    old_plugin = os.path.join(old_home, os.path.relpath(plugin, home))
                    if move == "old home emptied":
                        os.makedirs(old_home)
                    if move == "old home kept":
                        os.makedirs(os.path.dirname(old_plugin))
                        shutil.copyfile(plugin, old_plugin)
                    self._seed_intact_plugin(connector, home, target=old_plugin)
                    if move == "edited after move":
                        with open(plugin, "ab") as stream:
                            stream.write(b"// operator edit\n")
                    with open(plugin, "rb") as stream:
                        plugin_bytes = stream.read()
                    self._seed_map("codex", connector)
                    with (
                        self._plugin_home(home),
                        patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}),
                        self._no_restart_bounce() as bounce,
                    ):
                        drift = _managed_plugin_drift(self.app.cfg, plugin, connector)
                        result = _invoke(["remove", connector, "--yes", "--no-restart"], self.app)
                    shutil.rmtree(old_home, ignore_errors=True)
                    bounce.assert_not_called()
                    if move in ("old home gone", "old home emptied"):
                        self.assertEqual(drift, "")
                        self.assertEqual(result.exit_code, 0, result.output)
                        self.assertIn(f"Removed connector {connector!r}", result.output)
                        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex"})
                    else:
                        self.assertNotEqual(drift, "")
                        self.assertNotEqual(result.exit_code, 0, result.output)
                        self.assertIn("plugin teardown is unverified", result.output)
                        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", connector})
                    with open(plugin, "rb") as stream:
                        self.assertEqual(stream.read(), plugin_bytes)

    # GAP-0986: `guardrail disable` saved guardrail.enabled=false with an
    # edited OpenCode plugin; the gateway teardown kept the edited plugin,
    # reported itself incomplete and the gateway could not start. Every
    # disable that tears a plugin connector down now refuses first, as remove
    # does: nothing is saved, nothing restarts, the plugin keeps its bytes.
    def test_guardrail_disable_refuses_before_saving_with_an_edited_plugin(self):
        from defenseclaw.commands.cmd_guardrail import guardrail as guardrail_group

        home = self.app.cfg.data_dir
        shapes = (
            ("single", ["disable", "--yes"]),
            ("single no restart", ["disable", "--yes", "--no-restart"]),
            ("peer global", ["disable", "--yes"]),
            ("peer scoped", ["disable", "--connector", "{c}", "--yes"]),
            ("peer scoped no restart", ["disable", "--connector", "{c}", "--yes", "--no-restart"]),
        )
        for connector in ("opencode", "amp"):
            for shape, args in shapes:
                for edited in (True, False):
                    with self.subTest(connector=connector, shape=shape, edited=edited):
                        if shape.startswith("single"):
                            self._seed_single(connector)
                        else:
                            self._seed_map("codex", connector)
                        self.app.cfg.guardrail.enabled = True
                        plugin = self._seed_intact_plugin(connector, home)
                        if edited:
                            with open(plugin, "ab") as stream:
                                stream.write(b"// operator comment\n")
                        with open(plugin, "rb") as stream:
                            before = stream.read()
                        with (
                            self._plugin_home(home),
                            patch("defenseclaw.commands.cmd_guardrail._gateway_running", return_value=False),
                            patch("defenseclaw.commands.cmd_setup._restart_services") as restart,
                            patch("defenseclaw.commands.cmd_guardrail._note_running_agent_restart"),
                            patch("defenseclaw.commands.cmd_guardrail._log_guardrail_action"),
                            patch.object(self.app.cfg, "save") as save,
                        ):
                            result = CliRunner().invoke(
                                guardrail_group, [a.format(c=connector) for a in args], obj=self.app,
                                catch_exceptions=False,
                            )
                        scoped = "scoped" in shape
                        entry = self.app.cfg.guardrail.connectors.get(connector)
                        if edited:
                            self.assertNotEqual(result.exit_code, 0, result.output)
                            self.assertIn("plugin teardown is unverified", result.output)
                            self.assertIn(f"defenseclaw setup {connector} --yes --restart", result.output)
                            self.assertIn("No configuration was saved", result.output)
                            save.assert_not_called()
                            restart.assert_not_called()
                            self.assertTrue(self.app.cfg.guardrail.enabled)
                            if scoped:
                                self.assertTrue(self.app.cfg.guardrail.effective_enabled(connector))
                        else:
                            self.assertEqual(result.exit_code, 0, result.output)
                            save.assert_called()
                            if scoped:
                                self.assertFalse(entry.enabled)
                            else:
                                self.assertFalse(self.app.cfg.guardrail.enabled)
                            self.assertEqual(restart.call_count, 0 if "no restart" in shape else 1)
                        with open(plugin, "rb") as stream:
                            self.assertEqual(stream.read(), before)
                        os.remove(plugin)

    # A connector disabled on its own was torn down before; a global disable
    # of the others does not judge its plugin again.
    def test_guardrail_disable_skips_a_plugin_connector_already_off(self):
        from defenseclaw.commands.cmd_guardrail import guardrail as guardrail_group

        home = self.app.cfg.data_dir
        self._seed_map("codex", "opencode")
        self.app.cfg.guardrail.enabled = True
        self.app.cfg.guardrail.connectors["opencode"].enabled = False
        plugin = self._seed_intact_plugin("opencode", home)
        with open(plugin, "ab") as stream:
            stream.write(b"// operator comment\n")
        with (
            self._plugin_home(home),
            patch("defenseclaw.commands.cmd_guardrail._gateway_running", return_value=False),
            patch("defenseclaw.commands.cmd_setup._restart_services") as restart,
            patch("defenseclaw.commands.cmd_guardrail._note_running_agent_restart"),
            patch("defenseclaw.commands.cmd_guardrail._log_guardrail_action"),
            patch.object(self.app.cfg, "save"),
        ):
            result = CliRunner().invoke(guardrail_group, ["disable", "--yes"], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertFalse(self.app.cfg.guardrail.enabled)
        restart.assert_called_once()

    def test_remove_restart_bounces_gateway(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce() as bounce:
            result = _invoke(["remove", "cursor", "--yes"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        bounce.assert_called_once()

    def test_remove_restart_failure_restores_prior_roster(self):
        self._seed_map("codex", "cursor")
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=cmd_setup._SetupAppliedRuntimeEvidence(
                lifecycle="running",
                generation="generation-before",
                invariants=(),
            ),
        )
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_config_snapshot",
                return_value=snapshot,
            ),
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch("defenseclaw.commands.cmd_setup._restart_defense_gateway", return_value=False),
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=None,
            ),
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=[]),
        ):
            result = _invoke(["remove", "cursor", "--yes"], self.app)

        self.assertNotEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("restored the prior connector configuration and runtime", result.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor"})

    def test_rollback_after_failed_gateway_start_keeps_its_guidance(self):
        # GAP-1705: setup guardrail / setup claude-code whose gateway start
        # failed (port held by another account) showed only a fixed reference.
        self._seed_map("codex")
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=cmd_setup._SetupAppliedRuntimeEvidence(
                lifecycle="stopped",
                generation=None,
                invariants=(),
            ),
        )
        try:
            cmd_setup._fail_if_restart_failed(["defenseclaw-gateway"])
        except click.ClickException as exc:
            cause = exc
        with (
            patch("defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle", return_value=None),
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=[]),
            patch("defenseclaw.commands.cmd_setup._capture_failed_setup_registration_locations", return_value=()),
            patch(
                "defenseclaw.commands.cmd_setup._capture_protected_setup_file",
                return_value=(False, b"", None),
            ),
            patch("defenseclaw.commands.cmd_setup._verify_preserved_setup_hook_contract_lock", return_value=[]),
            patch("defenseclaw.commands.cmd_setup._restore_setup_hook_contract_lock_snapshot"),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, cause)

        message = raised.exception.format_message()
        self.assertIn("the agents may not be", message)
        self.assertIn("Setup restored the prior connector configuration and runtime", message)
        self.assertNotIn("[ref ", message)

    def test_rollback_that_restarted_the_gateway_does_not_say_start_it(self):
        # GAP-1872: the rollback restarted the gateway on the previous
        # connectors; "may not be protected, run defenseclaw-gateway start"
        # told the user to start a gateway that was already running.
        self._seed_map("codex")
        snapshot = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        try:
            cmd_setup._fail_if_restart_failed(["defenseclaw-gateway"])
        except click.ClickException as exc:
            cause = exc
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime"),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, cause)

        message = raised.exception.format_message()
        self.assertIn("restored the prior connector configuration and runtime", message)
        self.assertIn("previous connectors, which stay protected", message)
        self.assertNotIn("may not be protected", message)
        self.assertNotIn("defenseclaw-gateway start", message)

    def test_rollback_after_a_still_starting_gateway_names_readiness_timing(self):
        # GAP-2105: a gateway that was still starting (kept running) ended in
        # "could not apply the new connector configuration ... Fix that error".
        self._seed_map("codex")
        snapshot = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        cause = cmd_setup._GatewayRestartFailed(
            cmd_setup._GATEWAY_KEPT_STARTING_TEXT + ", so the change is not confirmed as applied yet."
        )
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime"),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, cause)

        message = raised.exception.format_message()
        self.assertIn("did not become ready in time (it was still starting)", message)
        self.assertIn("`defenseclaw-gateway status` shows it healthy, run the same setup command again", message)
        self.assertNotIn("could not apply", message)
        self.assertNotIn("Fix that error", message)

    # D3=A: --no-restart does NOT bounce and warns teardown is deferred.
    def test_remove_no_restart_defers_teardown(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce() as bounce:
            result = _invoke(["remove", "cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        bounce.assert_not_called()
        self.assertIn("--no-restart", result.output)

    def test_remove_no_restart_allows_explicit_offline_staging(self):
        self._seed_map("codex", "cursor")
        self.app.logger = MagicMock()
        self.app.logger.log_action.side_effect = CanonicalObservabilityUnavailableError("offline")
        with self._no_restart_bounce():
            result = _invoke(["remove", "cursor", "--yes", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(self.app.cfg.guardrail.connector, "codex")
        self.assertIn("setup audit event was not recorded", result.output)

    # Declining the confirmation prompt is a no-op.
    def test_remove_declined_is_noop(self):
        self._seed_map("codex", "cursor")
        with self._no_restart_bounce(), patch(
            "defenseclaw.commands.cmd_setup._is_interactive", return_value=True
        ), patch("defenseclaw.commands.cmd_setup.click.confirm", return_value=False):
            result = _invoke(["remove", "cursor", "--no-restart"], self.app)
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Aborted", result.output)
        self.assertEqual(set(self.app.cfg.guardrail.connectors), {"codex", "cursor"})


class TestSetupAppliedRuntimeRollback(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    @staticmethod
    def _evidence(*, lifecycle="running", generation="before", invariants=(), registration_locations=()):
        return cmd_setup._SetupAppliedRuntimeEvidence(
            lifecycle=lifecycle,
            generation=generation,
            invariants=tuple(invariants),
            registration_locations=tuple(registration_locations),
        )

    @staticmethod
    def _lock_body(entries):
        return (json.dumps({"version": 2, "connectors": entries}, sort_keys=True) + "\n").encode()

    def _snapshot_with_registration_lock(self, entries):
        names = sorted(entries)
        self.app.cfg.guardrail.connectors = {name: PerConnectorGuardrailConfig() for name in names}
        self.app.cfg.guardrail.connector = names[0]
        self.app.cfg.claw.mode = names[0]
        lock_body = self._lock_body(entries)
        lock_path = os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json")
        atomic_write_private_bytes(lock_path, lock_body)
        locations = []
        for connector in sorted(entries):
            locations.extend(cmd_setup._capture_setup_registration_locations(connector, entries[connector]))
        runtime = self._evidence(
            invariants=(
                ("connector", "codex", "health-presence", "present"),
                ("watchdog", "runtime", "custody-health", "healthy"),
            ),
            registration_locations=locations,
        )
        return replace(cmd_setup._capture_setup_config_snapshot(self.app.cfg), applied_runtime=runtime), lock_body

    @staticmethod
    def _post_runtime(snapshot, required_registration_locations=()):
        locations = {
            cmd_setup._setup_registration_location_key(location): location
            for location in snapshot.applied_runtime.registration_locations
        }
        for required in required_registration_locations:
            normalized, identity, fingerprint = cmd_setup._capture_setup_runtime_location(required.path, required.role)
            current = replace(
                required,
                path=normalized,
                identity=identity,
                fingerprint=fingerprint,
            )
            locations[cmd_setup._setup_registration_location_key(current)] = current
        return replace(
            snapshot.applied_runtime,
            generation="after",
            registration_locations=tuple(locations[key] for key in sorted(locations)),
        )

    @staticmethod
    def _bounded_invariant_pair(mismatches, *, matching=0):
        expected = []
        actual = []
        for index in range(mismatches + matching):
            key = ("connector", "codex", f"bounded-evidence-{index:03}")
            expected.append((*key, "expected"))
            actual.append((*key, "actual" if index < mismatches else "expected"))
        return tuple(expected), tuple(actual)

    def _bounded_location_pair(self, mismatches, *, matching=0):
        expected = []
        actual = []
        for index in range(mismatches + matching):
            path = os.path.abspath(os.path.join(self.tmp_dir, "bounded-locations", f"{index:03}.json"))
            prior = cmd_setup._SetupRegistrationLocationEvidence(
                connector="codex",
                role="hook registration",
                identity=f"{index:064x}",
                fingerprint="present:1:" + ("a" * 64),
                path=path,
            )
            expected.append(prior)
            actual.append(replace(prior, fingerprint="missing") if index < mismatches else prior)
        return tuple(expected), tuple(actual)

    def test_manifest_comparison_is_symmetric_for_absent_and_present_runtime(self):
        stopped = self._evidence(
            lifecycle="stopped",
            generation=None,
            invariants=(
                ("connector", "codex", "health-presence", "missing"),
                ("connector", "codex", "hook-registration-a1", "missing"),
                ("watchdog", "runtime", "posture", "stopped"),
                ("watchdog", "runtime", "health-state", "missing"),
            ),
        )
        running = self._evidence(
            generation="after",
            invariants=(
                ("connector", "codex", "health-presence", "present"),
                ("connector", "codex", "hook-registration-a1", "present:9:digest"),
                ("connector", "codex", "receipt-b2", "present:7:digest"),
                ("watchdog", "runtime", "posture", "healthy"),
                ("watchdog", "runtime", "health-state", "running"),
            ),
        )

        stopped_to_running = cmd_setup._setup_runtime_manifest_mismatches(stopped, running)
        running_to_stopped = cmd_setup._setup_runtime_manifest_mismatches(running, stopped)

        self.assertIn("gateway lifecycle changed (stopped -> running)", stopped_to_running)
        self.assertIn("gateway generation was unexpectedly present", stopped_to_running)
        self.assertIn("connector codex: health presence changed", stopped_to_running)
        self.assertIn("watchdog: health state changed", stopped_to_running)
        self.assertIn("connector codex: unexpected receipt b2 is present", stopped_to_running)
        self.assertIn("gateway lifecycle changed (running -> stopped)", running_to_stopped)
        self.assertIn("prior running gateway generation is missing", running_to_stopped)
        self.assertIn("connector codex: receipt b2 is missing", running_to_stopped)

    def test_manifest_comparison_rejects_unchanged_running_generation(self):
        before = self._evidence(generation="same")
        after = self._evidence(generation="same")

        self.assertEqual(
            cmd_setup._setup_runtime_manifest_mismatches(before, after),
            ["restored gateway generation did not advance"],
        )

    def test_manifest_reports_omitted_peer_mode_digest_tombstone_and_watchdog(self):
        before = self._evidence(
            invariants=(
                ("connector", "codex", "guardrail-mode", "observe"),
                ("connector", "codex", "lock-identity", "prior-digest"),
                ("connector", "cursor", "health-presence", "present"),
                ("connector", "cursor", "roster-active", "present"),
                ("watchdog", "runtime", "posture", "healthy"),
            )
        )
        after = self._evidence(
            generation="after",
            invariants=(
                ("connector", "codex", "guardrail-mode", "action"),
                ("connector", "codex", "lock-identity", "changed-digest"),
                ("connector", "cursor", "roster-inactive", "present"),
                ("watchdog", "runtime", "posture", "degraded"),
            ),
        )

        failures = cmd_setup._setup_runtime_manifest_mismatches(before, after)

        self.assertIn("connector codex: guardrail mode changed", failures)
        self.assertIn("connector codex: lock identity changed", failures)
        self.assertIn("connector cursor: health presence is missing", failures)
        self.assertIn("connector cursor: roster active is missing", failures)
        self.assertIn("connector cursor: unexpected roster inactive is present", failures)
        self.assertIn("watchdog: posture changed", failures)

    def test_exactly_64_invariant_mismatches_keep_every_real_row(self):
        expected_invariants, actual_invariants = self._bounded_invariant_pair(64, matching=1)

        failures = cmd_setup._setup_runtime_manifest_mismatches(
            self._evidence(generation="before", invariants=expected_invariants),
            self._evidence(generation="after", invariants=actual_invariants),
        )

        self.assertEqual(len(failures), cmd_setup._SETUP_ROLLBACK_MAX_FAILURES)
        self.assertTrue(all(failure.endswith(" changed") for failure in failures))
        self.assertNotIn("additional runtime mismatches", "\n".join(failures))

    def test_exactly_64_location_mismatches_keep_every_real_row(self):
        expected_locations, actual_locations = self._bounded_location_pair(64, matching=1)

        failures = cmd_setup._setup_runtime_manifest_mismatches(
            self._evidence(generation="before", registration_locations=expected_locations),
            self._evidence(generation="after", registration_locations=actual_locations),
        )

        self.assertEqual(len(failures), cmd_setup._SETUP_ROLLBACK_MAX_FAILURES)
        self.assertTrue(all(failure.endswith(" changed") for failure in failures))
        self.assertNotIn("additional runtime mismatches", "\n".join(failures))

    def test_exactly_64_mixed_mismatches_have_no_omitted_marker(self):
        expected_invariants, actual_invariants = self._bounded_invariant_pair(31, matching=1)
        expected_locations, actual_locations = self._bounded_location_pair(31, matching=1)

        failures = cmd_setup._setup_runtime_manifest_mismatches(
            self._evidence(
                lifecycle="running",
                generation="before",
                invariants=expected_invariants,
                registration_locations=expected_locations,
            ),
            self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=actual_invariants,
                registration_locations=actual_locations,
            ),
        )

        self.assertEqual(len(failures), cmd_setup._SETUP_ROLLBACK_MAX_FAILURES)
        self.assertNotIn("additional runtime mismatches", "\n".join(failures))

    def test_more_than_64_mismatches_emit_one_truthful_bounded_marker(self):
        invariant_expected, invariant_actual = self._bounded_invariant_pair(65, matching=1)
        location_expected, location_actual = self._bounded_location_pair(65, matching=1)
        mixed_invariant_expected, mixed_invariant_actual = self._bounded_invariant_pair(32, matching=1)
        mixed_location_expected, mixed_location_actual = self._bounded_location_pair(31, matching=1)
        cases = (
            (
                "invariants",
                self._evidence(generation="before", invariants=invariant_expected),
                self._evidence(generation="after", invariants=invariant_actual),
            ),
            (
                "locations",
                self._evidence(generation="before", registration_locations=location_expected),
                self._evidence(generation="after", registration_locations=location_actual),
            ),
            (
                "mixed",
                self._evidence(
                    lifecycle="running",
                    generation="before",
                    invariants=mixed_invariant_expected,
                    registration_locations=mixed_location_expected,
                ),
                self._evidence(
                    lifecycle="stopped",
                    generation=None,
                    invariants=mixed_invariant_actual,
                    registration_locations=mixed_location_actual,
                ),
            ),
        )

        for label, expected, actual in cases:
            with self.subTest(label=label):
                failures = cmd_setup._setup_runtime_manifest_mismatches(expected, actual)
                self.assertEqual(len(failures), cmd_setup._SETUP_ROLLBACK_MAX_FAILURES)
                self.assertEqual(
                    failures[-1],
                    "additional runtime mismatches were omitted at the bounded reporting limit",
                )
                self.assertEqual(
                    sum("additional runtime mismatches" in failure for failure in failures),
                    1,
                )

    def test_registration_identity_prefix_collisions_remain_distinct(self):
        shared_prefix = "abcdef123456"
        first = cmd_setup._SetupRegistrationLocationEvidence(
            connector="codex",
            role="hook registration",
            identity=shared_prefix + ("0" * 52),
            fingerprint="present:5:first",
            path=os.path.abspath(os.path.join(self.tmp_dir, "registrations", "first.json")),
        )
        second = cmd_setup._SetupRegistrationLocationEvidence(
            connector="codex",
            role="hook registration",
            identity=shared_prefix + ("1" * 52),
            fingerprint="present:6:second",
            path=os.path.abspath(os.path.join(self.tmp_dir, "registrations", "second.json")),
        )
        locations = (first, second)

        self.assertEqual(len(cmd_setup._setup_registration_location_map(locations)), 2)
        digest = cmd_setup._setup_registration_fingerprint(locations)
        self.assertNotEqual(
            digest,
            cmd_setup._setup_registration_fingerprint((replace(first, fingerprint="missing"), second)),
        )
        self.assertNotEqual(
            digest,
            cmd_setup._setup_registration_fingerprint((first, replace(second, fingerprint="missing"))),
        )
        for changed in (
            (replace(first, fingerprint="missing"), second),
            (first, replace(second, fingerprint="missing")),
        ):
            failures = cmd_setup._setup_runtime_manifest_mismatches(
                self._evidence(generation="before", registration_locations=locations),
                self._evidence(generation="after", registration_locations=changed),
            )
            self.assertEqual(len([failure for failure in failures if failure.endswith(" changed")]), 1)
        with self.assertRaisesRegex(OSError, "duplicate full identity"):
            cmd_setup._setup_registration_fingerprint((first, first))

    def test_runtime_capture_retries_until_two_consecutive_manifests_match(self):
        first = self._evidence(generation="first")
        stable = self._evidence(generation="stable")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=[first, stable, stable],
            ) as capture,
            patch("defenseclaw.commands.cmd_setup.time.sleep"),
        ):
            result = cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        self.assertEqual(result, stable)
        self.assertEqual(capture.call_count, 3)

    def test_runtime_capture_waits_for_post_teardown_evidence_to_stabilize(self):
        stable = self._evidence(generation="stable")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=[OSError("private transient"), OSError("private transient"), stable, stable],
            ) as capture,
            patch("defenseclaw.commands.cmd_setup.time.sleep") as pause,
        ):
            result = cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        self.assertEqual(result, stable)
        self.assertEqual(capture.call_count, 4)
        self.assertEqual(pause.call_count, 3)
        pause.assert_called_with(cmd_setup._SETUP_RUNTIME_SNAPSHOT_RETRY_SECONDS)

    def test_runtime_capture_keeps_complete_sample_across_transient_read_error(self):
        stable = self._evidence(generation="stable")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=[stable, OSError("private transient"), stable],
            ) as capture,
            patch("defenseclaw.commands.cmd_setup.time.sleep") as pause,
        ):
            result = cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        self.assertEqual(result, stable)
        self.assertEqual(capture.call_count, 3)
        self.assertEqual(pause.call_count, 2)

    def test_runtime_capture_replaces_complete_sample_after_observed_change(self):
        first = self._evidence(generation="first")
        stable = self._evidence(generation="stable")
        with patch(
            "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
            side_effect=[first, OSError("private transient"), stable, stable],
        ) as capture:
            result = cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        self.assertEqual(result, stable)
        self.assertEqual(capture.call_count, 4)

    def test_runtime_capture_rejects_generation_race_without_leaking_details(self):
        private_detail = os.path.join(self.tmp_dir, "secret-profile", "gateway.json")
        evidence = [
            self._evidence(generation=private_detail + "-one"),
            self._evidence(generation=private_detail + "-two"),
            self._evidence(generation=private_detail + "-three"),
        ]
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=evidence,
            ),
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        message = str(raised.exception)
        self.assertIn("did not stabilize", message)
        self.assertIn("[diff=generation]", message)
        self.assertNotIn(private_detail, message)
        self.assertNotIn("secret-profile", message)

    def test_runtime_capture_reports_changed_invariant_name_without_values(self):
        private_first = os.path.join(self.tmp_dir, "secret-profile", "first")
        private_second = os.path.join(self.tmp_dir, "secret-profile", "second")
        first = self._evidence(
            invariants=(("watchdog", "runtime", "custody-health", private_first),),
        )
        second = self._evidence(
            invariants=(("watchdog", "runtime", "custody-health", private_second),),
        )
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=[first, second, first],
            ),
            patch("defenseclaw.commands.cmd_setup.time.sleep"),
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        message = str(raised.exception)
        self.assertIn("[diff=watchdog.runtime.custody-health]", message)
        self.assertNotIn(private_first, message)
        self.assertNotIn(private_second, message)
        self.assertNotIn("secret-profile", message)

    def test_runtime_capture_reports_redacted_local_error_site(self):
        private_detail = os.path.join(self.tmp_dir, "secret-profile", "gateway-boundary")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_gateway_boundary",
                side_effect=OSError(private_detail),
            ),
            patch("defenseclaw.commands.cmd_setup.time.sleep"),
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_setup_applied_runtime(self.app.cfg)

        message = str(raised.exception)
        self.assertRegex(
            message,
            r"\[site=_capture_setup_applied_runtime_once:\d+;error=[0-9a-f]{12}\]",
        )
        self.assertNotIn(private_detail, message)
        self.assertNotIn("secret-profile", message)

    def test_runtime_capture_has_start_end_generation_fence(self):
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_gateway_boundary",
                side_effect=[
                    ("running", {}, "generation-before"),
                    ("running", {}, "generation-after"),
                ],
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_protected_setup_file",
                return_value=(False, b"", None),
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_watchdog_fingerprint",
                return_value="watchdog-fingerprint",
            ),
            self.assertRaisesRegex(OSError, "generation changed"),
        ):
            cmd_setup._capture_setup_applied_runtime_once(self.app.cfg)

    def test_watchdog_fingerprint_accepts_repairable_invalid_stopped_record(self):
        evidence = MagicMock()
        evidence.watchdog_pid_record.return_value = MagicMock(
            status="malformed", reason="private malformed record detail", executable=""
        )
        evidence.watchdog_ownership.return_value = MagicMock(status="missing", source="stable")
        with patch("defenseclaw.doctor_gateway.GatewayEvidence", return_value=evidence):
            fingerprint = cmd_setup._capture_setup_watchdog_fingerprint(self.app.cfg)

        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")

    def test_watchdog_fingerprint_does_not_reread_validated_runtime_publications(self):
        evidence = MagicMock()
        evidence.watchdog_pid_record.side_effect = OSError("private concurrent PID publication")
        evidence.watchdog_ownership.side_effect = OSError("private concurrent ownership publication")
        health = MagicMock(status="fresh", state="healthy")
        with (
            patch("defenseclaw.doctor_gateway.GatewayEvidence", return_value=evidence),
            patch(
                "defenseclaw.commands.cmd_doctor._inspect_windows_watchdog_runtime",
                return_value=("running", "validated exact runtime", health),
            ),
        ):
            fingerprint = cmd_setup._capture_setup_watchdog_fingerprint(self.app.cfg)

        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
        evidence.watchdog_pid_record.assert_not_called()
        evidence.watchdog_ownership.assert_not_called()

    def test_watchdog_fingerprint_excludes_atomically_republished_health_hint(self):
        evidence = MagicMock()
        health_samples = (
            MagicMock(status="unavailable", state=""),
            MagicMock(status="ok", state="healthy"),
        )
        with (
            patch("defenseclaw.doctor_gateway.GatewayEvidence", return_value=evidence),
            patch(
                "defenseclaw.commands.cmd_doctor._inspect_windows_watchdog_runtime",
                side_effect=[("running", "validated exact runtime", health) for health in health_samples],
            ),
        ):
            fingerprints = tuple(cmd_setup._capture_setup_watchdog_fingerprint(self.app.cfg) for _ in health_samples)

        self.assertEqual(fingerprints[0], fingerprints[1])

    def test_watchdog_fingerprint_excludes_safe_teardown_liveness_posture(self):
        evidence = MagicMock()
        safe_samples = (
            ("running", "validated owned runtime", MagicMock(status="ok", state="healthy")),
            ("stale", "owned process exited", None),
            ("invalid", "retiring canonical publication", None),
            ("stopped", "owned teardown complete", None),
        )
        with (
            patch("defenseclaw.doctor_gateway.GatewayEvidence", return_value=evidence),
            patch(
                "defenseclaw.commands.cmd_doctor._inspect_windows_watchdog_runtime",
                side_effect=safe_samples,
            ),
        ):
            fingerprints = tuple(cmd_setup._capture_setup_watchdog_fingerprint(self.app.cfg) for _ in safe_samples)

        self.assertEqual(len(set(fingerprints)), 1)

    def test_watchdog_fingerprint_rejects_unsafe_custody(self):
        with patch(
            "defenseclaw.commands.cmd_doctor._inspect_windows_watchdog_runtime",
            return_value=("unsafe", "private custody detail", None),
        ):
            with self.assertRaisesRegex(OSError, "watchdog custody evidence is unavailable") as raised:
                cmd_setup._capture_setup_watchdog_fingerprint(self.app.cfg)

        self.assertNotIn("private custody detail", str(raised.exception))

    def test_runtime_capture_streams_files_larger_than_the_old_16mb_cap(self):
        # The Windows hook executable is about 115 MB (WIN-R1-15).
        path = os.path.join(self.tmp_dir, "defenseclaw-hook.exe")
        chunk = b"x" * (1 << 20)
        atomic_write_private_bytes(path, chunk * 17)

        _normalized, _identity, fingerprint = cmd_setup._capture_setup_runtime_location(path, "hook runtime")

        expected = hashlib.sha256(chunk * 17).hexdigest()
        self.assertEqual(fingerprint, f"present:{17 << 20}:{expected}")

    def test_runtime_capture_trusts_the_profile_administrators_entry_on_windows(self):
        # ~\\.local\\bin\\defenseclaw-hook.exe inherits the profile's
        # Administrators full-control entry (WIN2-U2-05).
        path = os.path.join(self.tmp_dir, "defenseclaw-hook.exe")
        atomic_write_private_bytes(path, b"hook")
        real = cmd_setup._capture_protected_setup_file
        seen = {}

        def spy(*args, **kwargs):
            seen.update(kwargs)
            return real(*args, **kwargs)

        with patch.object(cmd_setup, "_capture_protected_setup_file", side_effect=spy):
            cmd_setup._capture_setup_runtime_location(path, "hook runtime")

        self.assertIs(seen.get("trust_windows_administrators"), True)

    def test_final_success_proves_complete_registration_union_in_both_fenced_samples(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        failed_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "failed-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        snapshot, _prior_lock = self._snapshot_with_registration_lock(
            {"codex": {"locations": {"hook_config_paths": [prior_path]}}}
        )
        atomic_write_private_bytes(failed_path, b"failed-generation-b\n")
        normalized, identity, fingerprint = cmd_setup._capture_setup_runtime_location(failed_path, "hook registration")
        failed = cmd_setup._SetupRegistrationLocationEvidence(
            connector="codex",
            role="hook registration",
            identity=identity,
            fingerprint=fingerprint,
            path=normalized,
        )
        os.remove(failed_path)
        complete = self._post_runtime(snapshot, (failed,))

        with patch(
            "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
            return_value=complete,
        ) as capture:
            failures = cmd_setup._verify_restored_setup_runtime(self.app.cfg, snapshot, (failed,))

        self.assertEqual(failures, [])
        self.assertEqual(capture.call_count, 2)
        self.assertTrue(all(call.args == (self.app.cfg, (failed,)) for call in capture.call_args_list))
        self.assertEqual(
            complete.registration_locations,
            cmd_setup._expected_setup_registration_locations(snapshot, (failed,)),
        )

    def test_snapshot_authority_fence_retries_generation_change(self):
        baseline = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        changed = replace(baseline, config_generation=(1, 2, 3, 4))
        runtime = self._evidence()
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_desired_snapshot_once",
                side_effect=[baseline, changed, baseline, baseline],
            ) as desired,
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                return_value=runtime,
            ) as applied,
        ):
            snapshot = cmd_setup._capture_setup_config_snapshot(self.app.cfg, capture_runtime=True)

        self.assertEqual(snapshot.applied_runtime, runtime)
        self.assertEqual(desired.call_count, 4)
        self.assertEqual(applied.call_count, 2)

    def test_snapshot_fails_before_mutation_when_authority_never_stabilizes(self):
        baseline = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        changed = replace(baseline, config_generation=(1, 2, 3, 4))
        runtime = self._evidence()
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_desired_snapshot_once",
                side_effect=[baseline, changed] * cmd_setup._SETUP_RUNTIME_SNAPSHOT_ATTEMPTS,
            ) as desired,
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                return_value=runtime,
            ) as applied,
            self.assertRaisesRegex(OSError, "authority changed"),
        ):
            cmd_setup._capture_setup_config_snapshot(self.app.cfg, capture_runtime=True)

        self.assertEqual(desired.call_count, 2 * cmd_setup._SETUP_RUNTIME_SNAPSHOT_ATTEMPTS)
        self.assertEqual(applied.call_count, cmd_setup._SETUP_RUNTIME_SNAPSHOT_ATTEMPTS)

    def test_rollback_aggregates_restore_persistence_and_runtime_failures(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(),
        )
        private_detail = os.path.join(self.tmp_dir, "secret-profile", "config.yaml")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_setup_config_snapshot",
                side_effect=OSError(private_detail),
            ),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_persistence",
                side_effect=[["config.yaml differs"], ["agent_selection.json differs"]],
            ) as persistence,
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=None,
            ) as lifecycle,
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_runtime",
                return_value=["connector codex: health presence changed"],
            ) as runtime,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app,
                snapshot,
                OSError(private_detail),
            )

        message = str(raised.exception)
        self.assertIn("restore prior desired authority", message)
        self.assertIn("config.yaml differs", message)
        self.assertIn("runtime reconciliation was skipped", message)
        self.assertIn("agent_selection.json differs", message)
        self.assertIn("connector codex: health presence changed", message)
        self.assertNotIn(private_detail, message)
        self.assertNotIn("secret-profile", message)
        self.assertEqual(persistence.call_count, 2)
        lifecycle.assert_not_called()
        runtime.assert_called_once()

    def test_restart_failure_does_not_skip_persistence_or_runtime_verification(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(),
        )
        private_detail = os.path.join(self.tmp_dir, "private-identity", "gateway.lock")
        with (
            patch("defenseclaw.commands.cmd_setup._restore_setup_config_snapshot"),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_persistence",
                side_effect=[[], ["picked_connector differs"]],
            ) as persistence,
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=OSError(private_detail),
            ),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_runtime",
                return_value=["watchdog: posture changed"],
            ) as runtime,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, RuntimeError("failed"))

        message = str(raised.exception)
        self.assertIn("restore prior gateway lifecycle", message)
        self.assertIn("picked_connector differs", message)
        self.assertIn("watchdog: posture changed", message)
        self.assertNotIn(private_detail, message)
        self.assertNotIn("private-identity", message)
        self.assertEqual(persistence.call_count, 2)
        runtime.assert_called_once()

    def test_gateway_that_cannot_start_is_not_reported_as_incomplete_rollback(self):
        # GAP-1139: the config was restored; the gateway fails to start again
        # for the same reason, which is not an incomplete rollback.
        snapshot = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        self.assertIsNone(snapshot.applied_runtime)
        cause = click.ClickException("gateway restart/readiness failed for: defenseclaw-gateway.")
        with (
            patch("defenseclaw.commands.cmd_setup._restore_setup_config_snapshot"),
            patch(
                "defenseclaw.commands.cmd_setup._restart_restored_connector_runtime",
                side_effect=click.ClickException(str(cause.message)),
            ),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, cause)

        message = str(raised.exception)
        self.assertNotIn("rollback was incomplete", message)
        self.assertIn("gateway still cannot start for the same reason", message)

    def test_missing_hook_launcher_rollback_names_the_installer(self):
        # GAP-0549: the restored config needs the missing launcher too, so the
        # same readiness failure is not an incomplete rollback.
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        snapshot, _lock = self._snapshot_with_registration_lock(
            {"codex": {"locations": {"hook_config_paths": [prior_path]}}}
        )
        cause = cmd_setup._GatewayRestartFailed(
            "gateway restart/readiness failed for: connector runtime readiness. "
            f"{cmd_setup._LAUNCHER_MISSING_RESTART_TEXT}: run the DefenseClaw installer again."
        )
        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=cmd_setup._GatewayRestartFailed(cause.message),
            ),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_runtime",
                return_value=["connector codex: lock identity changed"],
            ),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, cause)

        message = str(raised.exception)
        self.assertNotIn("rollback was incomplete", message)
        self.assertIn("run the DefenseClaw installer again", message)
        self.assertIn("lock identity changed", message)

    def test_gateway_start_failure_ends_with_one_next_step(self):
        # GAP-1808: one cause and one next step after the restored config.
        snapshot = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        cause = cmd_setup._GatewayRestartFailed(
            "gateway restart/readiness failed for: defenseclaw-gateway. Run `defenseclaw-gateway start`, "
            "then `defenseclaw doctor`, before relying on enforcement."
        )
        with (
            patch("defenseclaw.commands.cmd_setup._restore_setup_config_snapshot"),
            patch(
                "defenseclaw.commands.cmd_setup._restart_restored_connector_runtime",
                side_effect=cmd_setup._GatewayRestartFailed(cause.message),
            ),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, cause)

        message = raised.exception.format_message()
        self.assertIn("put the previous connector configuration back", message)
        self.assertIn("Fix the start error shown above", message)
        self.assertNotIn("defenseclaw doctor", message)
        self.assertEqual(message.count("defenseclaw-gateway start"), 1)

    def test_persistence_exception_does_not_skip_remaining_verification(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(),
        )
        private_detail = os.path.join(self.tmp_dir, "private-profile", "receipt.json")
        with (
            patch("defenseclaw.commands.cmd_setup._restore_setup_config_snapshot"),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_persistence",
                side_effect=[OSError(private_detail), ["config.yaml differs"]],
            ) as persistence,
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=None,
            ) as lifecycle,
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_runtime",
                return_value=["connector cursor: roster active is missing"],
            ) as runtime,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, RuntimeError("failed"))

        message = str(raised.exception)
        self.assertIn("pre-reconciliation persistence verification unavailable", message)
        self.assertIn("runtime reconciliation was skipped", message)
        self.assertIn("config.yaml differs", message)
        self.assertIn("connector cursor: roster active is missing", message)
        self.assertNotIn(private_detail, message)
        self.assertNotIn("private-profile", message)
        self.assertEqual(persistence.call_count, 2)
        lifecycle.assert_not_called()
        runtime.assert_called_once()

    def test_runtime_artifact_capture_redacts_private_path_errors(self):
        private_detail = os.path.abspath(os.path.join(self.tmp_dir, "secret-profile", "registration.json"))
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_protected_setup_file",
                side_effect=OSError(private_detail),
            ),
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_setup_runtime_file(private_detail, "hook registration")

        message = str(raised.exception)
        self.assertIn("hook registration evidence", message)
        self.assertNotIn(private_detail, message)
        self.assertNotIn("secret-profile", message)

    def test_protected_snapshot_open_error_redacts_private_path(self):
        private_detail = os.path.abspath(os.path.join(self.tmp_dir, "private-profile", "config.yaml"))
        with (
            patch(
                "defenseclaw.commands.cmd_setup.open_regular_file_no_follow",
                side_effect=OSError(private_detail),
            ),
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_protected_setup_file(private_detail, 4096, "config.yaml")

        self.assertIn("config.yaml rollback source is unavailable", str(raised.exception))
        self.assertNotIn(private_detail, str(raised.exception))
        self.assertNotIn("private-profile", str(raised.exception))

    @unittest.skipIf(os.name == "nt", "POSIX ownership test")
    def test_protected_snapshot_names_root_owned_sudo_leftover(self):
        lock_path = os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json")
        with open(lock_path, "w", encoding="utf-8") as fh:
            fh.write("{}\n")
        os.chmod(lock_path, 0o600)
        real_lstat = os.lstat

        def lstat_root(target, *args, **kwargs):
            info = real_lstat(target, *args, **kwargs)
            if os.path.abspath(os.fspath(target)) == os.path.abspath(lock_path):
                fields = list(info)
                fields[stat.ST_UID] = 0
                return os.stat_result(fields)
            return info

        with (
            patch(
                "defenseclaw.commands.cmd_setup.open_regular_file_no_follow",
                side_effect=PermissionError("denied"),
            ),
            patch("defenseclaw.file_permissions.os.lstat", lstat_root),
            patch("defenseclaw.file_permissions.os.geteuid", lambda: 501),
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_protected_setup_file(lock_path, 4096, "hook_contract_lock.json")

        self.assertIn("root-owned from a sudo-started gateway", str(raised.exception))
        self.assertNotIn(lock_path, str(raised.exception))

    @unittest.skipIf(os.name == "nt", "POSIX mode-bit repair test")
    def test_picked_connector_hint_repairs_owner_readable_mode(self):
        hint_path = os.path.join(self.app.cfg.data_dir, "picked_connector")
        with open(hint_path, "w", encoding="utf-8") as fh:
            fh.write("codex\n")
        os.chmod(hint_path, 0o644)

        existed, body, generation = cmd_setup._capture_protected_setup_file(
            hint_path,
            4096,
            "picked_connector",
            repair_owned_read_bits=True,
            skip_if_untrusted=True,
        )

        self.assertTrue(existed)
        self.assertEqual(body, b"codex\n")
        self.assertIsNotNone(generation)
        self.assertEqual(os.stat(hint_path).st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "POSIX mode-bit rejection test")
    def test_picked_connector_hint_skips_world_writable_without_failing(self):
        hint_path = os.path.join(self.app.cfg.data_dir, "picked_connector")
        with open(hint_path, "w", encoding="utf-8") as fh:
            fh.write("codex\n")
        os.chmod(hint_path, 0o666)

        existed, body, generation = cmd_setup._capture_protected_setup_file(
            hint_path,
            4096,
            "picked_connector",
            repair_owned_read_bits=True,
            skip_if_untrusted=True,
        )

        self.assertFalse(existed)
        self.assertEqual(body, b"")
        self.assertIsNone(generation)
        snapshot = cmd_setup._capture_setup_desired_snapshot_once(self.app.cfg)
        self.assertFalse(snapshot.picked_connector_existed)

    @unittest.skipIf(os.name == "nt", "POSIX mode-bit repair test")
    def test_setup_snapshot_repairs_owner_readable_config_yaml_gap2603(self):
        config_path = os.path.abspath(os.fspath(cmd_setup.config_path_for_data_dir(self.app.cfg.data_dir)))
        with open(config_path, "w", encoding="utf-8") as fh:
            fh.write("config_version: 9\n")
        os.chmod(config_path, 0o644)

        snapshot = cmd_setup._capture_setup_desired_snapshot_once(self.app.cfg)

        self.assertTrue(snapshot.config_existed)
        self.assertEqual(snapshot.config_bytes, b"config_version: 9\n")
        self.assertEqual(os.stat(config_path).st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "POSIX mode-bit rejection test")
    def test_setup_snapshot_refuses_group_writable_config_yaml_and_names_the_fix(self):
        config_path = os.path.abspath(os.fspath(cmd_setup.config_path_for_data_dir(self.app.cfg.data_dir)))
        with open(config_path, "w", encoding="utf-8") as fh:
            fh.write("config_version: 9\n")
        os.chmod(config_path, 0o664)

        with self.assertRaises(OSError) as raised:
            cmd_setup._capture_setup_desired_snapshot_once(self.app.cfg)

        self.assertIn("config.yaml rollback source is not private", str(raised.exception))
        self.assertIn("chmod 600", str(raised.exception))
        self.assertNotIn(config_path, str(raised.exception))
        self.assertEqual(os.stat(config_path).st_mode & 0o777, 0o664)

    def test_name_stable_failed_registration_path_cannot_report_exact_success(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        failed_path = os.path.abspath(os.path.join(self.tmp_dir, "private-profile", "failed-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        prior_entry = {"locations": {"hook_config_paths": [prior_path]}}
        snapshot, _prior_lock = self._snapshot_with_registration_lock({"codex": prior_entry})
        failed_entry = {"locations": {"hook_config_paths": [failed_path]}}
        failed_lock = self._lock_body({"codex": failed_entry})
        atomic_write_private_bytes(failed_path, b"failed-generation-b\n")
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            failed_lock,
        )
        _normalized, failed_identity, _fingerprint = cmd_setup._capture_setup_runtime_location(
            failed_path, "hook registration"
        )

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=None,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                side_effect=lambda _cfg, required=(): self._post_runtime(snapshot, required),
            ),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app, snapshot, click.ClickException("readiness failed")
            )

        message = str(raised.exception)
        self.assertIn("rollback was incomplete", message)
        self.assertIn("failed hook registration", message)
        self.assertIn(failed_identity[:12], message)
        self.assertNotIn(failed_path, message)
        self.assertNotIn("private-profile", message)
        self.assertLess(len(message), 2048)
        self.assertEqual(open(failed_path, "rb").read(), b"failed-generation-b\n")
        self.assertEqual(
            open(os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"), "rb").read(),
            failed_lock,
        )

    def test_name_stable_reconciliation_removes_failed_path_and_restores_exact_runtime(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        failed_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "failed-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        snapshot, prior_lock = self._snapshot_with_registration_lock(
            {"codex": {"locations": {"hook_config_paths": [prior_path]}}}
        )
        atomic_write_private_bytes(failed_path, b"failed-generation-b\n")
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body({"codex": {"locations": {"hook_config_paths": [failed_path]}}}),
        )

        def reconcile(_app, _snapshot, _failed_locations=()):
            os.remove(failed_path)

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=reconcile,
            ) as lifecycle,
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                side_effect=lambda _cfg, required=(): self._post_runtime(snapshot, required),
            ) as runtime,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app, snapshot, click.ClickException("readiness failed")
            )

        self.assertIn("restored the prior connector configuration and runtime", str(raised.exception))
        self.assertFalse(os.path.exists(failed_path))
        self.assertEqual(open(prior_path, "rb").read(), b"prior-a\n")
        self.assertEqual(
            open(os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"), "rb").read(),
            prior_lock,
        )
        self.assertEqual(lifecycle.call_args.args[:2], (self.app, snapshot))
        self.assertEqual(runtime.call_count, 2)
        self.assertTrue(all(item.args[0] is self.app.cfg for item in runtime.call_args_list))
        self.assertTrue(all(len(item.args[1]) == 1 for item in runtime.call_args_list))

    def test_failed_location_reappearing_during_final_capture_is_incomplete(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        failed_path = os.path.abspath(os.path.join(self.tmp_dir, "private-race", "failed-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        snapshot, _prior_lock = self._snapshot_with_registration_lock(
            {"codex": {"locations": {"hook_config_paths": [prior_path]}}}
        )
        atomic_write_private_bytes(failed_path, b"failed-generation-b\n")
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body({"codex": {"locations": {"hook_config_paths": [failed_path]}}}),
        )
        samples = 0

        def reconcile(_app, _snapshot, _failed_locations=()):
            os.remove(failed_path)

        def capture_final(_cfg, required):
            nonlocal samples
            samples += 1
            if samples == 2:
                atomic_write_private_bytes(failed_path, b"reappeared-b\n")
            return self._post_runtime(snapshot, required)

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=reconcile,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=capture_final,
            ) as capture,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app, snapshot, click.ClickException("readiness failed")
            )

        message = str(raised.exception)
        self.assertIn("rollback was incomplete", message)
        self.assertIn("failed hook registration", message)
        self.assertNotIn("restored the prior connector configuration and runtime", message)
        self.assertNotIn(failed_path, message)
        self.assertNotIn("private-race", message)
        self.assertGreaterEqual(capture.call_count, 3)
        self.assertLessEqual(
            capture.call_count,
            2 * cmd_setup._SETUP_RUNTIME_SNAPSHOT_ATTEMPTS,
        )

    def test_failed_location_oscillation_between_final_samples_is_incomplete(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        failed_path = os.path.abspath(os.path.join(self.tmp_dir, "private-oscillation", "failed-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        snapshot, _prior_lock = self._snapshot_with_registration_lock(
            {"codex": {"locations": {"hook_config_paths": [prior_path]}}}
        )
        atomic_write_private_bytes(failed_path, b"failed-generation-b\n")
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body({"codex": {"locations": {"hook_config_paths": [failed_path]}}}),
        )
        samples = 0

        def reconcile(_app, _snapshot, _failed_locations=()):
            os.remove(failed_path)

        def capture_final(_cfg, required):
            nonlocal samples
            samples += 1
            if samples % 2:
                atomic_write_private_bytes(failed_path, b"oscillating-b\n")
            else:
                os.remove(failed_path)
            return self._post_runtime(snapshot, required)

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=reconcile,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime_once",
                side_effect=capture_final,
            ) as capture,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app, snapshot, click.ClickException("readiness failed")
            )

        message = str(raised.exception)
        self.assertIn("rollback was incomplete", message)
        self.assertIn("applied runtime verification unavailable", message)
        self.assertNotIn("restored the prior connector configuration and runtime", message)
        self.assertNotIn(failed_path, message)
        self.assertNotIn("private-oscillation", message)
        self.assertEqual(
            capture.call_count,
            2 * cmd_setup._SETUP_RUNTIME_SNAPSHOT_ATTEMPTS,
        )

    def test_multi_connector_name_stable_failed_location_union_is_verified(self):
        codex_a = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "codex-a.json"))
        codex_b = os.path.abspath(os.path.join(self.tmp_dir, "private-multi", "codex-b.json"))
        cursor_a = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "cursor-a.json"))
        atomic_write_private_bytes(codex_a, b"codex-a\n")
        atomic_write_private_bytes(cursor_a, b"cursor-a\n")
        prior_entries = {
            "codex": {"locations": {"hook_config_paths": [codex_a]}},
            "cursor": {"locations": {"hook_config_paths": [cursor_a]}},
        }
        snapshot, _prior_lock = self._snapshot_with_registration_lock(prior_entries)
        atomic_write_private_bytes(codex_b, b"codex-b-failed\n")
        failed_entries = {
            "codex": {"locations": {"hook_config_paths": [codex_b]}},
            "cursor": {"locations": {"hook_config_paths": [cursor_a]}},
        }
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body(failed_entries),
        )

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=None,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                side_effect=lambda _cfg, required=(): self._post_runtime(snapshot, required),
            ),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app, snapshot, click.ClickException("multi readiness failed")
            )

        message = str(raised.exception)
        self.assertIn("connector codex: failed hook registration", message)
        self.assertNotIn("connector cursor: failed hook registration", message)
        self.assertNotIn(codex_b, message)
        self.assertNotIn("private-multi", message)
        self.assertEqual(open(cursor_a, "rb").read(), b"cursor-a\n")

    def test_failed_location_with_proven_prior_fingerprint_is_restored_not_deleted(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        reused_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "existing-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        prior_reused = b"operator-existing-b\n"
        atomic_write_private_bytes(reused_path, prior_reused)
        prior_entry = {
            "locations": {
                "hook_config_paths": [prior_path],
                "telemetry_config_paths": [reused_path],
            }
        }
        snapshot, prior_lock = self._snapshot_with_registration_lock({"codex": prior_entry})
        atomic_write_private_bytes(reused_path, b"failed-owned-b\n")
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body({"codex": {"locations": {"hook_config_paths": [reused_path]}}}),
        )

        def reconcile(_app, _snapshot, _failed_locations=()):
            atomic_write_private_bytes(reused_path, prior_reused)

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=reconcile,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                side_effect=lambda _cfg, required=(): self._post_runtime(snapshot, required),
            ),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app, snapshot, click.ClickException("readiness failed")
            )

        self.assertIn("restored the prior connector configuration and runtime", str(raised.exception))
        self.assertEqual(open(reused_path, "rb").read(), prior_reused)
        self.assertEqual(
            open(os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"), "rb").read(),
            prior_lock,
        )

    def test_untrusted_failed_location_evidence_is_incomplete_redacted_and_never_scanned(self):
        prior_path = os.path.abspath(os.path.join(self.tmp_dir, "registrations", "prior-a.json"))
        failed_path = os.path.abspath(os.path.join(self.tmp_dir, "secret-location", "failed-b.json"))
        atomic_write_private_bytes(prior_path, b"prior-a\n")
        snapshot, _prior_lock = self._snapshot_with_registration_lock(
            {"codex": {"locations": {"hook_config_paths": [prior_path]}}}
        )
        failed_lock = self._lock_body({"codex": {"locations": {"hook_config_paths": [failed_path]}}})

        for label, error in (
            ("tampered", ValueError(failed_path)),
            ("untrusted", PermissionError(failed_path)),
            ("unreadable", OSError(failed_path)),
        ):
            with self.subTest(label=label):
                atomic_write_private_bytes(
                    os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
                    failed_lock,
                )
                with (
                    patch(
                        "defenseclaw.commands.cmd_setup._capture_setup_lock_registration_locations_once",
                        side_effect=error,
                    ) as capture,
                    patch(
                        "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                        return_value=None,
                    ),
                    patch(
                        "defenseclaw.commands.cmd_setup._capture_setup_applied_runtime",
                        side_effect=lambda _cfg, required=(): self._post_runtime(snapshot, required),
                    ),
                    patch(
                        "defenseclaw.commands.cmd_setup.os.walk", side_effect=AssertionError("wildcard scan")
                    ) as walk,
                    self.assertRaises(click.ClickException) as raised,
                ):
                    cmd_setup._rollback_failed_connector_application(
                        self.app, snapshot, click.ClickException("readiness failed")
                    )

                message = str(raised.exception)
                self.assertIn("failed-generation registration evidence unavailable", message)
                self.assertIn("rollback was incomplete", message)
                self.assertNotIn(failed_path, message)
                self.assertNotIn("secret-location", message)
                self.assertLess(len(message), 2048)
                self.assertEqual(capture.call_count, cmd_setup._SETUP_RUNTIME_SNAPSHOT_ATTEMPTS)
                walk.assert_not_called()

    def test_failed_lock_relative_location_is_rejected_without_scan_or_identity_exposure(self):
        private_identity = os.path.join("secret-location", "failed-b.json")
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body({"codex": {"locations": {"hook_config_paths": [private_identity]}}}),
        )
        with (
            patch("defenseclaw.commands.cmd_setup.os.walk", side_effect=AssertionError("wildcard scan")) as walk,
            self.assertRaises(OSError) as raised,
        ):
            cmd_setup._capture_failed_setup_registration_locations(self.app.cfg)

        message = str(raised.exception)
        self.assertIn("failed-generation registration evidence did not stabilize", message)
        self.assertNotIn(private_identity, message)
        self.assertNotIn("secret-location", message)
        walk.assert_not_called()

    def test_failed_lock_absence_is_fenced_against_late_publication(self):
        published = self._lock_body({"codex": {"locations": {"hook_config_paths": []}}})
        with (
            patch(
                "defenseclaw.commands.cmd_setup._capture_protected_setup_file",
                side_effect=[(False, b"", None), (True, published, (1, 2, len(published), 3))],
            ),
            self.assertRaisesRegex(OSError, "hook contract changed"),
        ):
            cmd_setup._capture_setup_lock_registration_locations_once(self.app.cfg)

    def test_restore_prior_stopped_lifecycle_reconciles_then_stops_failed_setup_gateway(self):
        self.app.cfg.guardrail.connectors = {
            "codex": PerConnectorGuardrailConfig(),
            "cursor": PerConnectorGuardrailConfig(),
        }
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=(
                    ("connector", "codex", "roster-active", "present"),
                    ("connector", "cursor", "roster-inactive", "present"),
                ),
            ),
        )
        trust = MagicMock(trusted=True)
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime") as reconcile,
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native", return_value=True) as stop,
            patch(
                "defenseclaw.commands.cmd_setup._restored_reactivated_inactive_connectors",
                return_value=("cursor",),
            ) as reactivated,
            patch("defenseclaw.commands.cmd_setup._teardown_restored_inactive_connectors") as teardown,
        ):
            cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        reconcile.assert_called_once_with(self.app)
        stop.assert_called_once_with(self.app.cfg.data_dir)
        reactivated.assert_called_once_with(self.app.cfg.data_dir, ("cursor",))
        teardown.assert_called_once_with(self.app.cfg.data_dir, ("cursor",))

    def test_restore_prior_stopped_lifecycle_preserves_prior_active_connectors(self):
        self.app.cfg.guardrail.connectors = {"codex": PerConnectorGuardrailConfig()}
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=(("connector", "codex", "roster-active", "present"),),
            ),
        )
        trust = MagicMock(trusted=True)
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime"),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native", return_value=True),
            patch("defenseclaw.commands.cmd_setup._restored_reactivated_inactive_connectors") as reactivated,
            patch("defenseclaw.commands.cmd_setup._teardown_restored_inactive_connectors") as teardown,
        ):
            cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        reactivated.assert_not_called()
        teardown.assert_not_called()

    def test_restore_prior_stopped_lifecycle_requires_trusted_reconciled_gateway(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(lifecycle="stopped", generation=None),
        )
        trust = MagicMock(trusted=False, code="foreign_process")
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime") as reconcile,
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native") as stop,
            self.assertRaisesRegex(OSError, "restored gateway cleanup is unavailable"),
        ):
            cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        reconcile.assert_called_once_with(self.app)
        stop.assert_not_called()

    def test_restore_prior_stopped_lifecycle_stops_after_readiness_failure(self):
        self.app.cfg.guardrail.connectors = {"cursor": PerConnectorGuardrailConfig()}
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=(("connector", "cursor", "roster-inactive", "present"),),
            ),
        )
        readiness_error = RuntimeError("readiness failed after process start")
        trust = MagicMock(trusted=True)
        with (
            patch(
                "defenseclaw.commands.cmd_setup._restart_restored_connector_runtime",
                side_effect=readiness_error,
            ),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native", return_value=True) as stop,
            patch(
                "defenseclaw.commands.cmd_setup._restored_reactivated_inactive_connectors",
                return_value=("cursor",),
            ),
            patch("defenseclaw.commands.cmd_setup._teardown_restored_inactive_connectors") as teardown,
        ):
            result = cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        self.assertIs(result, readiness_error)
        stop.assert_called_once_with(self.app.cfg.data_dir)
        teardown.assert_called_once_with(self.app.cfg.data_dir, ("cursor",))

    def test_restore_prior_stopped_lifecycle_reports_inactive_teardown_failure(self):
        self.app.cfg.guardrail.connectors = {"cursor": PerConnectorGuardrailConfig()}
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=(("connector", "cursor", "roster-inactive", "present"),),
            ),
        )
        trust = MagicMock(trusted=True)
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime"),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native", return_value=True),
            patch(
                "defenseclaw.commands.cmd_setup._restored_reactivated_inactive_connectors",
                return_value=("cursor",),
            ),
            patch(
                "defenseclaw.commands.cmd_setup._teardown_restored_inactive_connectors",
                side_effect=OSError("private teardown detail"),
            ),
            self.assertRaisesRegex(OSError, "snapshot-inactive connector cleanup failed") as raised,
        ):
            cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        self.assertNotIn("private teardown detail", str(raised.exception))

    def test_restore_prior_stopped_lifecycle_attempts_inactive_cleanup_after_missing_process(self):
        self.app.cfg.guardrail.connectors = {"cursor": PerConnectorGuardrailConfig()}
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=(("connector", "cursor", "roster-inactive", "present"),),
            ),
        )
        readiness_error = RuntimeError("replacement exited")
        trust = MagicMock(trusted=False, code="missing_process")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._restart_restored_connector_runtime",
                side_effect=readiness_error,
            ),
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=["residue"]),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native") as stop,
            patch(
                "defenseclaw.commands.cmd_setup._restored_reactivated_inactive_connectors",
                return_value=("cursor",),
            ) as reactivated,
            patch("defenseclaw.commands.cmd_setup._teardown_restored_inactive_connectors") as teardown,
        ):
            result = cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        self.assertIs(result, readiness_error)
        stop.assert_not_called()
        reactivated.assert_called_once_with(self.app.cfg.data_dir, ("cursor",))
        teardown.assert_called_once_with(self.app.cfg.data_dir, ("cursor",))

    def test_restore_prior_stopped_lifecycle_skips_restart_when_failed_start_left_nothing(self):
        # GAP-1705: the start never ran (another account held the port), so
        # nothing needs reconciling; a second start would fail the same way.
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(lifecycle="stopped", generation=None),
        )
        trust = MagicMock(trusted=False, code="missing")
        with (
            patch("defenseclaw.commands.cmd_setup._restart_restored_connector_runtime") as reconcile,
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=[]),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
        ):
            result = cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        self.assertIsNone(result)
        reconcile.assert_not_called()

    def test_stopped_snapshot_inactive_connectors_rejects_contradictory_or_unknown_evidence(self):
        self.app.cfg.guardrail.connectors = {"cursor": PerConnectorGuardrailConfig()}
        base = cmd_setup._capture_setup_config_snapshot(self.app.cfg)
        for invariants in (
            (
                ("connector", "cursor", "roster-active", "present"),
                ("connector", "cursor", "roster-inactive", "present"),
            ),
            (("connector", "id-private", "roster-inactive", "present"),),
        ):
            with self.subTest(invariants=invariants), self.assertRaises(OSError):
                cmd_setup._stopped_snapshot_inactive_connectors(
                    replace(
                        base,
                        applied_runtime=self._evidence(
                            lifecycle="stopped",
                            generation=None,
                            invariants=invariants,
                        ),
                    )
                )

    def test_stopped_snapshot_inactive_connectors_excludes_removed_tombstone(self):
        self.app.cfg.guardrail.connectors = {"cursor": PerConnectorGuardrailConfig()}
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(
                lifecycle="stopped",
                generation=None,
                invariants=(
                    ("connector", "cursor", "roster-inactive", "present"),
                    ("connector", "devin", "roster-inactive", "present"),
                ),
            ),
        )

        self.assertEqual(
            cmd_setup._stopped_snapshot_inactive_connectors(snapshot),
            ("cursor",),
        )

    def test_restored_reactivated_inactive_connectors_intersects_protected_active_roster(self):
        state_path = os.path.join(self.app.cfg.data_dir, "active_connector.json")
        atomic_write_private_bytes(
            state_path,
            (
                json.dumps(
                    {
                        "version": 3,
                        "names": ["codex", "cursor"],
                        "inactive_names": ["devin"],
                    },
                    sort_keys=True,
                )
                + "\n"
            ).encode(),
        )

        self.assertEqual(
            cmd_setup._restored_reactivated_inactive_connectors(
                self.app.cfg.data_dir,
                ("cursor", "devin"),
            ),
            ("cursor",),
        )

    def test_restored_inactive_connector_bindings_use_stable_lock_posture(self):
        hermes_home = os.path.abspath(os.path.join(self.tmp_dir, "hermes-home"))
        hook_executable = os.path.abspath(os.path.join(self.tmp_dir, "defenseclaw-hook.exe"))
        atomic_write_private_bytes(
            os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json"),
            self._lock_body(
                {
                    "cursor": {"registration_posture": {}},
                    "hermes": {
                        "registration_posture": {
                            "config_home": hermes_home,
                            "hook_executable": hook_executable,
                        }
                    },
                }
            ),
        )

        self.assertEqual(
            cmd_setup._restored_inactive_connector_bindings(
                self.app.cfg.data_dir,
                ("cursor", "hermes"),
            ),
            (
                ("cursor", "", ""),
                ("hermes", hermes_home, hook_executable),
            ),
        )

    def test_restored_inactive_proxy_binding_does_not_invent_hook_authority(self):
        self.assertEqual(
            cmd_setup._restored_inactive_connector_bindings(
                self.app.cfg.data_dir,
                ("openclaw",),
            ),
            (("openclaw", "", ""),),
        )

    def test_snapshot_inactive_teardown_uses_fixed_native_commands_and_verifies(self):
        runner = MagicMock()
        runner.run.return_value = MagicMock(returncode=0)
        executable = os.path.abspath(os.path.join(self.tmp_dir, "defenseclaw-gateway.exe"))
        environment = {"SYSTEMROOT": r"C:\Windows"}
        config_home = os.path.abspath(os.path.join(self.tmp_dir, "cursor-home"))
        config_file = os.path.abspath(str(cmd_setup.config_path_for_data_dir(self.app.cfg.data_dir)))
        with (
            patch("defenseclaw.commands.cmd_setup._gateway_lifecycle_executable", return_value=executable),
            patch(
                "defenseclaw.commands.cmd_setup._restored_inactive_connector_bindings",
                return_value=(("cursor", config_home, ""),),
            ),
            patch("defenseclaw.observability.local_stack.CommandRunner", return_value=runner),
            patch(
                "defenseclaw.observability.local_stack.native_command_environment",
                return_value=environment,
            ) as native_environment,
        ):
            cmd_setup._teardown_restored_inactive_connectors(self.app.cfg.data_dir, ("cursor",))

        self.assertEqual(
            [call.args[0] for call in runner.run.call_args_list],
            [
                [
                    executable,
                    "connector",
                    "teardown",
                    "--connector",
                    "cursor",
                    "--data-dir",
                    self.app.cfg.data_dir,
                    "--config-home",
                    config_home,
                ],
                [
                    executable,
                    "connector",
                    "verify",
                    "--connector",
                    "cursor",
                    "--data-dir",
                    self.app.cfg.data_dir,
                    "--config-home",
                    config_home,
                ],
            ],
        )
        self.assertTrue(
            all(
                call.kwargs
                == {
                    "timeout": cmd_setup._DEFENSE_GATEWAY_LIFECYCLE_TIMEOUT_SECONDS,
                    "env": environment,
                }
                for call in runner.run.call_args_list
            )
        )
        native_environment.assert_called_once_with(
            overrides={
                cmd_setup._DEFENSECLAW_HOME_ENV: self.app.cfg.data_dir,
                cmd_setup._DEFENSECLAW_DATA_DIR_ENV: self.app.cfg.data_dir,
                cmd_setup.CONFIG_PATH_ENV: config_file,
            }
        )

    def test_snapshot_inactive_teardown_sanitizes_verify_failure(self):
        runner = MagicMock()
        runner.run.side_effect = [
            MagicMock(returncode=0),
            MagicMock(returncode=1, stderr="private residue path"),
        ]
        executable = os.path.abspath(os.path.join(self.tmp_dir, "defenseclaw-gateway.exe"))
        config_home = os.path.abspath(os.path.join(self.tmp_dir, "cursor-home"))
        with (
            patch("defenseclaw.commands.cmd_setup._gateway_lifecycle_executable", return_value=executable),
            patch(
                "defenseclaw.commands.cmd_setup._restored_inactive_connector_bindings",
                return_value=(("cursor", config_home, ""),),
            ),
            patch("defenseclaw.observability.local_stack.CommandRunner", return_value=runner),
            self.assertRaisesRegex(OSError, "cursor verify failed.*exit-1") as raised,
        ):
            cmd_setup._teardown_restored_inactive_connectors(self.app.cfg.data_dir, ("cursor",))

        self.assertNotIn("private residue path", str(raised.exception))

    def test_restore_prior_stopped_lifecycle_reports_untrusted_cleanup_after_readiness_failure(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(lifecycle="stopped", generation=None),
        )
        readiness_error = RuntimeError("readiness failed after process start")
        trust = MagicMock(trusted=False, code="foreign_process")
        with (
            patch(
                "defenseclaw.commands.cmd_setup._restart_restored_connector_runtime",
                side_effect=readiness_error,
            ),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native") as stop,
            self.assertRaisesRegex(OSError, "restart failed.*cleanup incomplete") as raised,
        ):
            cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        self.assertIs(raised.exception.__cause__, readiness_error)
        self.assertIn(cmd_setup._setup_runtime_ref("foreign_process"), str(raised.exception))
        stop.assert_not_called()

    def test_restore_prior_stopped_lifecycle_aggregates_stop_failure_after_readiness_failure(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(lifecycle="stopped", generation=None),
        )
        readiness_error = RuntimeError("readiness failed after process start")
        trust = MagicMock(trusted=True)
        with (
            patch(
                "defenseclaw.commands.cmd_setup._restart_restored_connector_runtime",
                side_effect=readiness_error,
            ),
            patch("defenseclaw.commands.cmd_doctor._trusted_gateway_listener", return_value=trust),
            patch("defenseclaw.commands.cmd_setup._stop_defense_gateway_native", return_value=False) as stop,
            self.assertRaisesRegex(OSError, "restart failed.*did not stop") as raised,
        ):
            cmd_setup._restore_prior_setup_lifecycle(self.app, snapshot)

        self.assertIs(raised.exception.__cause__, readiness_error)
        stop.assert_called_once_with(self.app.cfg.data_dir)

    def test_successful_rollback_reports_exact_restoration(self):
        snapshot = replace(
            cmd_setup._capture_setup_config_snapshot(self.app.cfg),
            applied_runtime=self._evidence(),
        )
        with (
            patch("defenseclaw.commands.cmd_setup._restore_setup_config_snapshot"),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_persistence",
                side_effect=[[], []],
            ) as persistence,
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=None,
            ) as lifecycle,
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=[]) as runtime,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(self.app, snapshot, RuntimeError("failed"))

        self.assertIn("restored the prior connector configuration and runtime", str(raised.exception))
        self.assertEqual(persistence.call_count, 2)
        lifecycle.assert_called_once_with(self.app, snapshot, ())
        self.assertEqual(runtime.call_count, 2)
        runtime.assert_has_calls(
            [
                call(self.app.cfg, snapshot, ()),
                call(self.app.cfg, snapshot, ()),
            ]
        )

    def test_exact_rollback_preserves_failed_lock_until_gateway_reconciliation(self):
        snapshot, prior_lock = self._snapshot_with_registration_lock(
            {"claudecode": {"locations": {}}}
        )
        failed_lock = self._lock_body({"devin": {"locations": {}}})
        lock_path = os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json")
        atomic_write_private_bytes(lock_path, failed_lock)
        observed: list[bytes] = []

        def reconcile(_app, _snapshot, _failed_locations=()):
            with open(lock_path, "rb") as handle:
                observed.append(handle.read())
            atomic_write_private_bytes(lock_path, prior_lock)

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                side_effect=reconcile,
            ),
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=[]),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app,
                snapshot,
                RuntimeError("readiness failed"),
            )

        self.assertEqual(observed, [failed_lock])
        with open(lock_path, "rb") as handle:
            self.assertEqual(handle.read(), prior_lock)
        self.assertIn("restored the prior connector configuration and runtime", str(raised.exception))

    def test_exact_rollback_restores_prior_lock_before_reporting_lifecycle_error(self):
        snapshot, prior_lock = self._snapshot_with_registration_lock(
            {"claudecode": {"locations": {}}}
        )
        failed_lock = self._lock_body({"cursor": {"locations": {}}})
        lock_path = os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json")
        atomic_write_private_bytes(lock_path, failed_lock)
        readiness_error = RuntimeError("restored readiness remained unavailable")

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=readiness_error,
            ),
            patch("defenseclaw.commands.cmd_setup._verify_restored_setup_runtime", return_value=[]),
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app,
                snapshot,
                RuntimeError("initial readiness failed"),
            )

        with open(lock_path, "rb") as handle:
            self.assertEqual(handle.read(), prior_lock)
        self.assertIn("rollback was incomplete", str(raised.exception))
        self.assertIn("restore prior gateway lifecycle", str(raised.exception))

    def test_exact_rollback_preserves_failed_lock_when_pre_restore_runtime_is_not_exact(self):
        snapshot, _prior_lock = self._snapshot_with_registration_lock(
            {"claudecode": {"locations": {}}}
        )
        failed_lock = self._lock_body({"cursor": {"locations": {}}})
        lock_path = os.path.join(self.app.cfg.data_dir, "hook_contract_lock.json")
        atomic_write_private_bytes(lock_path, failed_lock)
        readiness_error = RuntimeError("restored readiness remained unavailable")
        runtime_failure = "connector cursor: failed registration is unexpectedly present"

        with (
            patch(
                "defenseclaw.commands.cmd_setup._restore_prior_setup_lifecycle",
                return_value=readiness_error,
            ),
            patch(
                "defenseclaw.commands.cmd_setup._verify_restored_setup_runtime",
                return_value=[runtime_failure],
            ) as runtime,
            self.assertRaises(click.ClickException) as raised,
        ):
            cmd_setup._rollback_failed_connector_application(
                self.app,
                snapshot,
                RuntimeError("initial readiness failed"),
            )

        with open(lock_path, "rb") as handle:
            self.assertEqual(handle.read(), failed_lock)
        self.assertEqual(runtime.call_count, 2)
        self.assertIn("rollback was incomplete", str(raised.exception))
        self.assertIn(runtime_failure, str(raised.exception))


class TestPerConnectorModeAndPreserve(unittest.TestCase):
    """SU-01 (per-connector mode write) + SU-02/ND-1 (preserve judge/strategy,
    keep the documented detection_strategy default) for the hook setup path."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        # Start from a clean, unconfigured guardrail block.
        self.app.cfg.guardrail.connector = ""
        self.app.cfg.guardrail.connectors = {}

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _setup(self, *args):
        with _setup_patches():
            return _invoke([*args, "--yes", "--no-restart"], self.app)

    # --- SU-01: per-connector mode ------------------------------------
    def test_sequential_codex_claude_action_closed_preserves_promoted_codex_posture(self):
        first = self._setup("codex", "--mode", "action", "--fail-mode", "closed")
        self.assertEqual(first.exit_code, 0, msg=first.output)

        second = self._setup("claude-code", "--mode", "action", "--fail-mode", "closed")
        self.assertEqual(second.exit_code, 0, msg=second.output)

        gc = self.app.cfg.guardrail
        self.assertEqual(set(gc.connectors), {"codex", "claudecode"})
        for connector in ("codex", "claudecode"):
            with self.subTest(connector=connector):
                self.assertEqual(gc.connectors[connector].mode, "action")
                self.assertEqual(gc.connectors[connector].hook_fail_mode, "closed")
                self.assertEqual(gc.effective_mode(connector), "action")
                # An explicit saved closed choice wins over the default tier.
                self.assertEqual(gc.effective_hook_fail_mode(connector), "closed")


    def test_toggling_one_connector_mode_lands_per_connector(self):
        # Configure two hook connectors (codex seeded into the map), then flip
        # codex to action. The action mode must land on codex's OWN override
        # block, not the shared global field, and the peer must be untouched.
        self.assertEqual(self._setup("codex", "--mode", "observe").exit_code, 0)
        self.assertEqual(self._setup("hermes", "--mode", "observe").exit_code, 0)
        r = self._setup("codex", "--mode", "action")
        self.assertEqual(r.exit_code, 0, msg=r.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.connectors["codex"].mode, "action")  # written per-connector
        self.assertEqual(gc.mode, "observe")  # global field NOT flipped to action
        self.assertEqual(gc.effective_mode("codex"), "action")
        self.assertEqual(gc.effective_mode("hermes"), "observe")

    def test_connector_setup_tui_unchanged_rerun_preserves_both_connectors(self):
        from defenseclaw.tui.panels.setup import SetupPanelModel, SetupWizard, build_wizard_args

        cases = (
            (
                "codex",
                "action",
                ("setup", "codex", "--yes", "--mode", "action"),
            ),
            (
                "claudecode",
                "observe",
                ("setup", "claude-code", "--yes", "--mode", "observe"),
            ),
        )
        packs = _custom_packs(self.tmp_dir, "global-pack", "codex-pack", "claude-pack")
        for connector, effective_mode, expected_argv in cases:
            with self.subTest(connector=connector):
                gc = self.app.cfg.guardrail
                gc.enabled = True
                gc.mode = "observe"
                gc.custom_packs = copy.deepcopy(packs)
                gc.rule_pack = "global-pack"
                gc.hook_fail_mode = "open"
                gc.hilt = HILTConfig(enabled=False, min_severity="HIGH")
                gc.block_message = "global-block"
                gc.connector = "claudecode"
                self.app.cfg.claw.mode = "claudecode"
                gc.connectors = {
                    "codex": PerConnectorGuardrailConfig(
                        enabled=False,
                        mode="action",
                        rule_pack="codex-pack",
                        hook_fail_mode="closed",
                        hilt=HILTConfig(enabled=True, min_severity="LOW"),
                        block_message="codex-block",
                    ),
                    "claudecode": PerConnectorGuardrailConfig(
                        enabled=True,
                        mode="observe",
                        rule_pack="claude-pack",
                        hook_fail_mode="open",
                        hilt=HILTConfig(enabled=False, min_severity="MEDIUM"),
                        block_message="claude-block",
                    ),
                }
                gc.judge.enabled = True
                gc.judge.hook_connectors = ["codex"]
                gc.detection_strategy = "regex_judge"
                gc.detection_strategy_completion = "regex_judge"
                before_policies = copy.deepcopy(gc.connectors)
                before_gate = list(gc.judge.hook_connectors)

                model = SetupPanelModel(cfg=self.app.cfg, os_name="windows")
                model.open_wizard_form(SetupWizard.CONNECTOR_SETUP)
                for index, field in enumerate(model.form_fields):
                    if field.label == "Connector":
                        model.form_fields[index] = field.with_value(connector)
                        break
                model.recompute_dependent_fields()
                argv = build_wizard_args(SetupWizard.CONNECTOR_SETUP, model.form_fields)

                self.assertEqual(argv, expected_argv)
                self.assertNotIn("--replace", argv)
                with _setup_patches():
                    result = _invoke(list(argv[1:]), self.app)
                self.assertEqual(result.exit_code, 0, msg=result.output)
                self.assertEqual(set(gc.connectors), {"codex", "claudecode"})
                self.assertEqual(gc.effective_mode(connector), effective_mode)
                # Setting codex up re-enables it (GAP-1950); everything else stays.
                if connector == "codex":
                    before_policies["codex"].enabled = None
                self.assertEqual(gc.connectors, before_policies)
                self.assertEqual(gc.judge.hook_connectors, before_gate)
                self.assertEqual(gc.connector, "claudecode")
                self.assertEqual(self.app.cfg.claw.mode, "claudecode")

                with patch.dict(
                    os.environ,
                    {
                        "DEFENSECLAW_HOME": self.tmp_dir,
                        "DEFENSECLAW_CONFIG": os.path.join(self.tmp_dir, "config.yaml"),
                    },
                ):
                    reloaded = load()
                self.assertEqual(reloaded.guardrail.connectors, before_policies)
                self.assertEqual(reloaded.guardrail.custom_packs, packs)
                self.assertEqual(reloaded.guardrail.judge.hook_connectors, before_gate)

    def test_pdf_repro_peer_mode_not_flipped(self):
        # PDF repro: `setup hermes --mode action` then `setup codex` (default
        # observe). The bug wrote the global mode, so configuring codex flipped
        # hermes back to observe. hermes must remain action.
        self.assertEqual(self._setup("hermes", "--mode", "action").exit_code, 0)
        self.assertEqual(self._setup("codex").exit_code, 0)  # default observe, ADD
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.effective_mode("hermes"), "action")
        self.assertEqual(gc.effective_mode("codex"), "observe")

    # --- SU-02: preserve operator's judge + strategy ------------------
    def test_rerun_preserves_enabled_judge_and_strategy(self):
        gc = self.app.cfg.guardrail
        gc.connector = "hermes"
        gc.connectors = {}
        gc.detection_strategy = "judge_first"
        gc.detection_strategy_completion = "regex_judge"
        gc.judge.enabled = True
        r = self._setup("hermes")
        self.assertEqual(r.exit_code, 0, msg=r.output)
        gc = self.app.cfg.guardrail
        self.assertEqual(gc.detection_strategy, "judge_first")  # not re-pinned
        self.assertEqual(gc.detection_strategy_completion, "regex_judge")  # preserved
        self.assertTrue(gc.judge.enabled)  # not silently disabled

    def test_fresh_setup_keeps_documented_regex_judge_default(self):
        # ND-1: a fresh hook setup no longer clobbers the documented
        # detection_strategy default (regex_judge) down to regex_only, and does
        # not force-toggle the judge.
        self.assertEqual(self.app.cfg.guardrail.detection_strategy, "regex_judge")
        r = self._setup("hermes")
        self.assertEqual(r.exit_code, 0, msg=r.output)
        self.assertEqual(self.app.cfg.guardrail.detection_strategy, "regex_judge")
        self.assertFalse(self.app.cfg.guardrail.judge.enabled)


class JudgePickerDefaults(unittest.TestCase):
    def test_judge_add_connector_stays_checked_while_the_judge_is_off(self):
        # GAP-1933: `guardrail judge add claudecode` lists claudecode with the
        # judge off and points to `setup guardrail`, whose picker showed it
        # unchecked, so Enter dropped it.
        labels = {"claudecode": "Claude Code", "codex": "Codex"}

        def picked(enabled, gate):
            gc = SimpleNamespace(judge=SimpleNamespace(enabled=enabled, hook_connectors=gate))
            return cmd_setup._default_batch_judge_labels(["claudecode", "codex"], gc, labels)

        self.assertEqual(picked(False, ["claudecode"]), ["Claude Code"])
        self.assertEqual(picked(False, ["*"]), [])
        self.assertEqual(picked(False, []), [])
        self.assertEqual(picked(True, ["*"]), ["Claude Code", "Codex"])


if __name__ == "__main__":
    unittest.main()
