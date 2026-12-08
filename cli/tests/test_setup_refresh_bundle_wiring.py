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

"""End-to-end wiring tests for ``--refresh-bundle``.

Asserts that ``defenseclaw setup splunk --logs`` and
``defenseclaw setup local-observability up`` both invoke the
bundle-refresh helper before bringing the stack up, and that the
running-stack detector is consulted so a stop → refresh → start cycle
happens when Docker shows the project running.

We mock at the boundary between the CLI and Docker / disk so these
tests don't need a real Docker daemon or filesystem-resident bundle.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import yaml
from click import ClickException
from click.testing import CliRunner
from defenseclaw import config
from defenseclaw.context import AppContext
from defenseclaw.observability.v8_config import load_validate_v8

from tests.permissions import assert_owner_only_file


def _make_app() -> tuple[AppContext, str]:
    """Build a Click context backed by a canonical-v8 throwaway data dir."""
    tmp_dir = tempfile.mkdtemp(prefix="dclaw-refresh-wiring-")
    with open(os.path.join(tmp_dir, "config.yaml"), "w", encoding="utf-8") as handle:
        handle.write("config_version: 8\nobservability:\n  destinations: []\n")
    cfg = config.Config(data_dir=tmp_dir)
    app = AppContext()
    app.cfg = cfg
    return app, tmp_dir


def _local_stack_controller() -> MagicMock:
    controller = MagicMock()
    controller.up.return_value = SimpleNamespace(
        readiness_verified=True,
        grafana_access_mode="password",
        contract={
            "otlp_endpoint": "127.0.0.1:4317",
            "otlp_protocol": "grpc",
            "grafana_url": "http://localhost:3000",
            "prometheus_url": "http://localhost:9090",
            "tempo_url": "http://localhost:3200",
            "loki_url": "http://localhost:3100",
            "otlp_http_endpoint": "127.0.0.1:4318",
        },
    )
    return controller


def _bridge_env_file(data_dir: str) -> str:
    return os.path.join(data_dir, "splunk-bridge", "env", ".env")


def _read_dotenv(path: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            entries[key] = value
    return entries


def _configured_destinations(data_dir: str) -> list[dict[str, object]]:
    """Return raw authored destinations after separately validating the fixture."""
    path = os.path.join(data_dir, "config.yaml")
    with open(path, "rb") as stream:
        raw = stream.read()
    load_validate_v8(raw, source_name=path)
    source = yaml.safe_load(raw)
    observability = source.get("observability", {})
    assert isinstance(observability, dict)
    destinations = observability.get("destinations", [])
    assert isinstance(destinations, list)
    return [destination for destination in destinations if isinstance(destination, dict)]


def _bridge_up_args(mock_run: MagicMock) -> list[str]:
    """Return the Splunk bridge `up` argv from mocked subprocess calls."""

    for call in mock_run.call_args_list:
        args = call.args[0]
        if len(args) >= 2 and args[1] == "up":
            return args
    raise AssertionError("Splunk bridge up command was not invoked")


class _UnreadableSecretEnvironment(dict[str, str]):
    """Mapping that fails if a blocked credential value is ever requested."""

    def __init__(self, values: dict[str, str], *, blocked_names: set[str]) -> None:
        super().__init__(values)
        self._blocked_names = {name.casefold() for name in blocked_names}

    def __getitem__(self, key: str) -> str:
        if key.casefold() in self._blocked_names:
            raise AssertionError(f"secret value for {key!r} was read")
        return super().__getitem__(key)


class TestSplunkBridgeChildEnvironment(unittest.TestCase):
    def test_windows_scrub_is_case_insensitive_and_never_reads_token_values(self) -> None:
        from defenseclaw.commands.cmd_setup import _splunk_bridge_child_env

        custom_name = "OPERATOR_MANAGED_GATEWAY_TOKEN"
        blocked_names = {
            custom_name,
            "DEFENSECLAW_GATEWAY_TOKEN",
            "OPENCLAW_GATEWAY_TOKEN",
        }
        source = _UnreadableSecretEnvironment(
            {
                "operator_managed_gateway_token": "custom-secret-sentinel",
                "DefenseClaw_Gateway_Token": "canonical-secret-sentinel",
                "openclaw_gateway_token": "legacy-secret-sentinel",
                "BRIDGE_UNRELATED_SETTING": "preserved",
            },
            blocked_names=blocked_names,
        )

        child_env = _splunk_bridge_child_env(
            custom_name,
            environment=source,
            platform_name="nt",
        )

        self.assertEqual(child_env, {"BRIDGE_UNRELATED_SETTING": "preserved"})

    def test_configured_token_name_must_be_a_portable_environment_name(self) -> None:
        from defenseclaw.commands.cmd_setup import (
            _configured_gateway_token_env_name,
            _splunk_bridge_child_env,
        )

        for invalid_name in (
            "INVALID-TOKEN-NAME",
            " OPERATOR_MANAGED_GATEWAY_TOKEN",
            "OPERATOR_MANAGED_GATEWAY_TOKEN ",
        ):
            with self.subTest(invalid_name=invalid_name):
                cfg = SimpleNamespace(gateway=SimpleNamespace(token_env=invalid_name))
                source = _UnreadableSecretEnvironment(
                    {
                        invalid_name: "whitespace-secret-sentinel",
                        "BRIDGE_UNRELATED_SETTING": "preserved",
                    },
                    blocked_names={invalid_name},
                )

                with self.assertRaisesRegex(ClickException, "gateway.token_env"):
                    _configured_gateway_token_env_name(cfg)
                with self.assertRaisesRegex(ClickException, "gateway.token_env"):
                    _splunk_bridge_child_env(
                        invalid_name,
                        environment=source,
                        platform_name="nt",
                    )

    def test_managed_name_contract_covers_current_and_historical_bridge_keys(self) -> None:
        from defenseclaw.commands.cmd_setup import _SPLUNK_BRIDGE_MANAGED_ENV_NAMES
        from defenseclaw.paths import bundled_splunk_bridge_dir

        current_names = set(_read_dotenv(str(bundled_splunk_bridge_dir() / "env" / ".env.example")))
        self.assertLessEqual(current_names, _SPLUNK_BRIDGE_MANAGED_ENV_NAMES)
        self.assertLessEqual(
            {
                "DEFENSECLAW_LOCAL_PASSWORD",
                "DEFENSECLAW_LOCAL_SPLUNK_HEC_TOKEN",
                "DEFENSECLAW_LOCAL_USERNAME",
                "SPLUNK_ENV_FILE",
            },
            _SPLUNK_BRIDGE_MANAGED_ENV_NAMES,
        )

    def test_every_managed_name_collision_is_windows_case_insensitive(self) -> None:
        from defenseclaw.commands.cmd_setup import (
            _SPLUNK_BRIDGE_MANAGED_ENV_NAMES,
            _splunk_bridge_child_env,
            _validated_splunk_gateway_token_env_name,
        )

        for managed_name in sorted(_SPLUNK_BRIDGE_MANAGED_ENV_NAMES):
            mixed_case_name = managed_name.swapcase()
            source = _UnreadableSecretEnvironment(
                {
                    mixed_case_name: "managed-collision-secret-sentinel",
                    "BRIDGE_UNRELATED_SETTING": "preserved",
                },
                blocked_names={mixed_case_name},
            )
            with self.subTest(managed_name=managed_name):
                with self.assertRaisesRegex(ClickException, "Local Splunk managed"):
                    _validated_splunk_gateway_token_env_name(
                        mixed_case_name,
                        platform_name="nt",
                    )
                with self.assertRaisesRegex(ClickException, "Local Splunk managed"):
                    _splunk_bridge_child_env(
                        mixed_case_name,
                        environment=source,
                        platform_name="nt",
                    )

    def test_managed_name_collision_is_exact_on_posix(self) -> None:
        from defenseclaw.commands.cmd_setup import (
            _SPLUNK_BRIDGE_MANAGED_ENV_NAMES,
            _validated_splunk_gateway_token_env_name,
        )

        for managed_name in sorted(_SPLUNK_BRIDGE_MANAGED_ENV_NAMES):
            with self.subTest(managed_name=managed_name):
                with self.assertRaisesRegex(ClickException, "Local Splunk managed"):
                    _validated_splunk_gateway_token_env_name(
                        managed_name,
                        platform_name="posix",
                    )

        self.assertEqual(
            _validated_splunk_gateway_token_env_name(
                "splunk_image",
                platform_name="posix",
            ),
            "splunk_image",
        )

    @patch("defenseclaw.commands.cmd_setup._ensure_private_splunk_bridge_env")
    def test_bootstrap_rejects_invalid_or_managed_name_before_private_env_mutation(
        self,
        ensure_private_env: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import _bootstrap_bridge

        for rejected_name in (
            " OPERATOR_MANAGED_GATEWAY_TOKEN",
            "SPLUNK_IMAGE",
            "DEFENSECLAW_LOCAL_USERNAME",
        ):
            secret = "rejected-bootstrap-secret-sentinel"
            source = _UnreadableSecretEnvironment(
                {
                    rejected_name: secret,
                    "BRIDGE_UNRELATED_SETTING": "preserved",
                },
                blocked_names={rejected_name},
            )
            with self.subTest(rejected_name=rejected_name):
                with (
                    patch("defenseclaw.commands.cmd_setup.os.environ", source),
                    self.assertRaisesRegex(ClickException, "gateway.token_env"),
                ):
                    _bootstrap_bridge(
                        "/unused",
                        gateway_token_env=rejected_name,
                    )

        ensure_private_env.assert_not_called()


class TestSetupSplunkRefreshWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.runner = CliRunner()
        self.app, self.tmp_dir = _make_app()
        self._native_local_splunk = patch(
            "defenseclaw.commands.cmd_setup._native_windows_local_splunk",
            return_value=False,
        )
        self._native_local_splunk.start()
        self.addCleanup(self._native_local_splunk.stop)
        # Local setup records the container it started; no Docker here.
        self._container = patch(
            "defenseclaw.commands.cmd_setup._local_splunk_container_id",
            return_value="0123456789abcdef" * 4,
        )
        self._container.start()
        self.addCleanup(self._container.stop)

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @patch(
        "defenseclaw.commands.cmd_setup._refresh_and_maybe_restart_splunk_bridge",
    )
    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch(
        "defenseclaw.commands.cmd_setup.splunk_bridge_bin",
        return_value="/tmp/fake-splunk-claw-bridge",
    )
    def test_setup_splunk_logs_default_refreshes_bundle(
        self,
        _bridge_bin: MagicMock,
        mock_run: MagicMock,
        _preflight: MagicMock,
        mock_refresh: MagicMock,
    ) -> None:
        from defenseclaw.bundle_refresh import RefreshResult
        from defenseclaw.commands.cmd_setup import setup

        mock_refresh.return_value = RefreshResult(
            bundle_kind="splunk-bridge",
            seeded_dest=os.path.join(self.tmp_dir, "splunk-bridge"),
            bundle_source="/dummy/bundle",
            stopped=True,
            refreshed=True,
            refreshed_paths=["compose/docker-compose.local.yml"],
        )
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        custom_name = "OPERATOR_MANAGED_GATEWAY_TOKEN"
        custom_secret = "setup-up-secret-sentinel"
        self.app.cfg.gateway.token_env = custom_name

        with (
            patch.dict(
                os.environ,
                {
                    custom_name: custom_secret,
                    "DEFENSECLAW_GATEWAY_TOKEN": "canonical-secret-sentinel",
                    "OPENCLAW_GATEWAY_TOKEN": "legacy-secret-sentinel",
                    "BRIDGE_UNRELATED_SETTING": "preserved",
                },
            ),
            patch(
                "defenseclaw.commands.cmd_setup_observability._require_v8_operator_status",
                return_value=SimpleNamespace(destinations=()),
            ),
            patch("defenseclaw.observability.v8_writer._validate_candidate"),
        ):
            result = self.runner.invoke(
                setup,
                ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
                obj=self.app,
                catch_exceptions=False,
            )

        self.assertEqual(result.exit_code, 0, result.output)
        env_file = _bridge_env_file(self.tmp_dir)
        mock_refresh.assert_called_once()
        refresh_call = mock_refresh.call_args
        self.assertEqual(refresh_call.args, (self.tmp_dir,))
        self.assertEqual(refresh_call.kwargs["env_file"], env_file)
        child_env = refresh_call.kwargs["child_env"]
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN", child_env)
        self.assertNotIn("OPENCLAW_GATEWAY_TOKEN", child_env)
        self.assertNotIn(custom_name, child_env)
        self.assertEqual(child_env["BRIDGE_UNRELATED_SETTING"], "preserved")
        self.assertEqual(
            _bridge_up_args(mock_run),
            ["/tmp/fake-splunk-claw-bridge", "up", "--env-file", env_file, "--output", "json"],
        )
        up_call = next(call for call in mock_run.call_args_list if call.args[0][1] == "up")
        self.assertNotIn(custom_name, up_call.kwargs["env"])
        self.assertEqual(up_call.kwargs["env"]["BRIDGE_UNRELATED_SETTING"], "preserved")
        self.assertNotIn(custom_secret, repr(up_call.args[0]))
        self.assertNotIn(custom_secret, result.output)

        assert_owner_only_file(env_file)
        entries = _read_dotenv(env_file)
        self.assertEqual(entries["SPLUNK_HEC_TOKEN"], entries["DEFENSECLAW_HEC_TOKEN"])
        uuid.UUID(entries["SPLUNK_HEC_TOKEN"])
        self.assertEqual(entries["DEFENSECLAW_INTEGRATION_ENABLED"], "true")
        self.assertTrue(entries["SPLUNK_PASSWORD"].startswith("DefenseClawLocal-"))
        self.assertTrue(entries["SPLUNK_PASSWORD"].endswith("!"))
        destinations = _configured_destinations(self.tmp_dir)
        self.assertEqual(len(destinations), 1)
        self.assertEqual(destinations[0]["kind"], "splunk_hec")
        self.assertEqual(
            destinations[0]["endpoint"],
            "http://127.0.0.1:8088/services/collector/event",
        )

    @patch(
        "defenseclaw.commands.cmd_setup._refresh_and_maybe_restart_splunk_bridge",
    )
    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch(
        "defenseclaw.commands.cmd_setup.splunk_bridge_bin",
        return_value="/tmp/fake-splunk-claw-bridge",
    )
    def test_setup_splunk_logs_no_refresh_bundle_skips_refresh(
        self,
        _bridge_bin: MagicMock,
        mock_run: MagicMock,
        _preflight: MagicMock,
        mock_refresh: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        with (
            patch(
                "defenseclaw.commands.cmd_setup_observability._require_v8_operator_status",
                return_value=SimpleNamespace(destinations=()),
            ),
            patch("defenseclaw.observability.v8_writer._validate_candidate"),
        ):
            result = self.runner.invoke(
                setup,
                [
                    "splunk",
                    "--logs",
                    "--non-interactive",
                    "--accept-splunk-license",
                    "--no-refresh-bundle",
                ],
                obj=self.app,
                catch_exceptions=False,
            )

        self.assertEqual(result.exit_code, 0, result.output)
        mock_refresh.assert_not_called()
        env_file = _bridge_env_file(self.tmp_dir)
        self.assertEqual(
            _bridge_up_args(mock_run),
            ["/tmp/fake-splunk-claw-bridge", "up", "--env-file", env_file, "--output", "json"],
        )
        destinations = _configured_destinations(self.tmp_dir)
        self.assertEqual(len(destinations), 1)
        self.assertEqual(destinations[0]["kind"], "splunk_hec")


class TestRefreshAndMaybeRestartSplunkBridge(unittest.TestCase):
    """Direct coverage of the stop → refresh decision logic."""

    @patch("defenseclaw.commands.cmd_setup.refresh_splunk_bridge")
    @patch("defenseclaw.commands.cmd_setup.is_compose_project_running", return_value=True)
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    def test_arm_emulation_preflight_refusal_does_not_stop_running_stack(
        self,
        mock_run: MagicMock,
        _running: MagicMock,
        mock_refresh: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import _refresh_and_maybe_restart_splunk_bridge

        mock_run.return_value = SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Local Splunk could not start its linux/amd64 image on this ARM64 Docker engine",
        )
        with self.assertRaisesRegex(ClickException, "local stack was left untouched"):
            _refresh_and_maybe_restart_splunk_bridge(
                "/data", env_file="/data/splunk-bridge/env/.env", child_env={}
            )

        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0][1], "preflight-image")
        mock_refresh.assert_not_called()

    def test_refreshed_bundle_message_names_custom_home(self) -> None:
        from defenseclaw.bundle_refresh import RefreshResult
        from defenseclaw.commands.cmd_setup import _refresh_and_maybe_restart_splunk_bridge

        with tempfile.TemporaryDirectory(prefix="dclaw-custom-home-") as data_dir:
            dest = os.path.join(data_dir, "splunk-bridge")
            refresh_result = RefreshResult(
                bundle_kind="splunk-bridge", seeded_dest=dest, bundle_source="/src",
                refreshed=True, refreshed_paths=["(initial seed)"],
            )
            output = io.StringIO()
            with (
                patch.dict(os.environ, {"DEFENSECLAW_HOME": data_dir}),
                patch("defenseclaw.commands.cmd_setup.is_compose_project_running", return_value=False),
                patch("defenseclaw.commands.cmd_setup.refresh_splunk_bridge", return_value=refresh_result),
                redirect_stdout(output),
            ):
                _refresh_and_maybe_restart_splunk_bridge(data_dir)
            self.assertIn(f"Bundle refreshed: {dest}{os.sep}", output.getvalue())
            self.assertNotIn("~/.defenseclaw/splunk-bridge/", output.getvalue())

    @patch(
        "defenseclaw.commands.cmd_setup.refresh_splunk_bridge",
    )
    @patch(
        "defenseclaw.commands.cmd_setup.is_compose_project_running",
        return_value=True,
    )
    @patch(
        "defenseclaw.commands.cmd_setup._resolve_bridge_bin",
        return_value="/fake/bin/splunk-claw-bridge",
    )
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    def test_running_stack_is_stopped_before_refresh(
        self,
        mock_run: MagicMock,
        _resolve: MagicMock,
        _running: MagicMock,
        mock_refresh: MagicMock,
    ) -> None:
        from defenseclaw.bundle_refresh import RefreshResult
        from defenseclaw.commands.cmd_setup import (
            _refresh_and_maybe_restart_splunk_bridge,
        )

        mock_refresh.return_value = RefreshResult(
            bundle_kind="splunk-bridge",
            seeded_dest="/dest",
            bundle_source="/src",
            refreshed=True,
            refreshed_paths=["compose/docker-compose.local.yml"],
        )
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        env_file = "/data/splunk-bridge/env/.env"
        custom_name = "OPERATOR_MANAGED_GATEWAY_TOKEN"
        custom_secret = "refresh-down-secret-sentinel"
        output = io.StringIO()
        with (
            patch.dict(
                os.environ,
                {
                    "DEFENSECLAW_GATEWAY_TOKEN": "gateway-sentinel",
                    "OPENCLAW_GATEWAY_TOKEN": "legacy-sentinel",
                    custom_name: custom_secret,
                    "BRIDGE_UNRELATED_SETTING": "preserved",
                },
            ),
            redirect_stdout(output),
        ):
            result = _refresh_and_maybe_restart_splunk_bridge(
                "/data",
                env_file=env_file,
                child_env=os.environ.copy(),
                gateway_token_env=custom_name,
                image_override="splunk/splunk:10.2.0",
            )

        self.assertTrue(result.was_running)
        self.assertTrue(result.stopped)
        self.assertEqual(
            mock_run.call_args_list[0].args[0][1:],
            ["preflight-image", "--env-file", env_file, "--image", "splunk/splunk:10.2.0"],
        )
        self.assertEqual(mock_run.call_args_list[1].args[0][1:], ["down", "--env-file", env_file])
        # The down call must precede the refresh call. Pull the
        # subprocess args to confirm we asked the bridge for `down`.
        self.assertTrue(
            any(
                call.args[0] == ["/fake/bin/splunk-claw-bridge", "down", "--env-file", env_file]
                for call in mock_run.call_args_list
            )
        )
        down_call = next(
            call
            for call in mock_run.call_args_list
            if call.args[0]
            == [
                "/fake/bin/splunk-claw-bridge",
                "down",
                "--env-file",
                env_file,
            ]
        )
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN", down_call.kwargs["env"])
        self.assertNotIn("OPENCLAW_GATEWAY_TOKEN", down_call.kwargs["env"])
        running_env = _running.call_args.kwargs["environment"]
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN", running_env)
        self.assertNotIn("OPENCLAW_GATEWAY_TOKEN", running_env)
        self.assertNotIn(custom_name, running_env)
        self.assertEqual(running_env["BRIDGE_UNRELATED_SETTING"], "preserved")
        self.assertNotIn(custom_name, down_call.kwargs["env"])
        self.assertEqual(down_call.kwargs["env"]["BRIDGE_UNRELATED_SETTING"], "preserved")
        self.assertNotIn(custom_secret, repr(down_call.args[0]))
        self.assertNotIn(custom_secret, output.getvalue())
        mock_refresh.assert_called_once_with("/data")

    @patch(
        "defenseclaw.commands.cmd_setup.refresh_splunk_bridge",
    )
    @patch(
        "defenseclaw.commands.cmd_setup.is_compose_project_running",
        return_value=False,
    )
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    def test_no_running_stack_skips_stop_step(
        self,
        mock_run: MagicMock,
        _running: MagicMock,
        mock_refresh: MagicMock,
    ) -> None:
        from defenseclaw.bundle_refresh import RefreshResult
        from defenseclaw.commands.cmd_setup import (
            _refresh_and_maybe_restart_splunk_bridge,
        )

        mock_refresh.return_value = RefreshResult(
            bundle_kind="splunk-bridge",
            seeded_dest="/dest",
            bundle_source="/src",
            refreshed=False,
        )

        result = _refresh_and_maybe_restart_splunk_bridge("/data")

        self.assertFalse(result.was_running)
        self.assertFalse(result.stopped)
        mock_run.assert_not_called()
        mock_refresh.assert_called_once_with("/data")


class TestStopSplunkBridgeReallyStops(unittest.TestCase):
    """GAP-0346: `setup splunk --disable --logs` ran `bridge down` without the
    env file the bridge requires, ignored its failure and said the container
    stopped; the next setup then took that running stack for a foreign
    holder of ports 8000 and 8088."""

    @patch("defenseclaw.commands.cmd_setup.local_shell_stacks_supported", return_value=True)
    @patch("defenseclaw.commands.cmd_setup._native_windows_local_splunk", return_value=False)
    @patch(
        "defenseclaw.commands.cmd_setup._resolve_bridge_bin", return_value="/data/splunk-bridge/bin/splunk-claw-bridge"
    )
    @patch("defenseclaw.commands.cmd_setup.is_compose_project_running")
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    def test_down_gets_the_env_file_and_a_failure_is_said(
        self, run: MagicMock, running: MagicMock, *_mocks: MagicMock
    ) -> None:
        from defenseclaw.commands.cmd_setup import _stop_bridge

        with tempfile.TemporaryDirectory() as data_dir:
            env_file = os.path.join(data_dir, "splunk-bridge", "env", ".env")
            os.makedirs(os.path.dirname(env_file))
            with open(env_file, "w", encoding="utf-8") as handle:
                handle.write("SPLUNK_PASSWORD=dccert-decoy\n")
            running.side_effect = [True, False]
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            output = io.StringIO()
            with redirect_stdout(output):
                _stop_bridge(data_dir)
            self.assertEqual(run.call_args.args[0][1:], ["down", "--env-file", env_file])
            self.assertIn("Local Splunk container stopped", output.getvalue())

            running.side_effect = [True, True]
            run.return_value = subprocess.CompletedProcess([], 1, "", "error: environment file not found\n")
            output = io.StringIO()
            with redirect_stdout(output):
                _stop_bridge(data_dir)
            self.assertIn(
                "Could not stop the local Splunk container: error: environment file not found", output.getvalue()
            )
            self.assertNotIn("container stopped", output.getvalue())

    @patch("defenseclaw.commands.cmd_setup.shutil.which", return_value="/usr/bin/docker")
    @patch("defenseclaw.commands.cmd_setup.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", ""))
    @patch("defenseclaw.commands.cmd_setup._port_in_use", return_value=True)
    @patch("defenseclaw.commands.cmd_setup.is_compose_project_running")
    def test_ports_held_by_its_own_stack_pass_the_preflight(self, running: MagicMock, *_mocks: MagicMock) -> None:
        from defenseclaw.commands.cmd_setup import _preflight_docker

        running.return_value = True
        with redirect_stdout(io.StringIO()):
            self.assertEqual(_preflight_docker(), (True, ""))
        running.return_value = False
        with redirect_stdout(io.StringIO()):
            self.assertEqual(_preflight_docker(), (False, "port_8000_in_use"))


class TestStopSplunkBridgeEnvironment(unittest.TestCase):
    @patch("defenseclaw.commands.cmd_setup.local_shell_stacks_supported", return_value=True)
    @patch("defenseclaw.commands.cmd_setup._native_windows_local_splunk", return_value=True)
    @patch(
        "defenseclaw.observability.local_splunk.stop_native_local_splunk",
        return_value=True,
    )
    def test_native_disable_does_not_inherit_gateway_tokens(
        self,
        native_stop: MagicMock,
        _native_windows: MagicMock,
        _supported: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import _stop_bridge

        with patch.dict(
            os.environ,
            {
                "DEFENSECLAW_GATEWAY_TOKEN": "gateway-sentinel",
                "OPENCLAW_GATEWAY_TOKEN": "legacy-sentinel",
                "BRIDGE_UNRELATED_SETTING": "preserved",
            },
        ):
            _stop_bridge("/data")

        native_stop.assert_called_once()
        environment = native_stop.call_args.kwargs["environment"]
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN", environment)
        self.assertNotIn("OPENCLAW_GATEWAY_TOKEN", environment)
        self.assertEqual(environment["BRIDGE_UNRELATED_SETTING"], "preserved")

    @patch("defenseclaw.commands.cmd_setup.local_shell_stacks_supported", return_value=True)
    @patch("defenseclaw.commands.cmd_setup._native_windows_local_splunk", return_value=True)
    @patch(
        "defenseclaw.observability.local_splunk.stop_native_local_splunk",
        return_value=True,
    )
    def test_native_disable_scrubs_mixed_case_custom_gateway_token(
        self,
        native_stop: MagicMock,
        _native_windows: MagicMock,
        _supported: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import _stop_bridge

        custom_name = "OPERATOR_MANAGED_GATEWAY_TOKEN"
        custom_secret = "native-stop-secret-sentinel"
        source = _UnreadableSecretEnvironment(
            {
                "operator_managed_gateway_token": custom_secret,
                "DefenseClaw_Gateway_Token": "canonical-secret-sentinel",
                "openclaw_gateway_token": "legacy-secret-sentinel",
                "BRIDGE_UNRELATED_SETTING": "preserved",
            },
            blocked_names={
                custom_name,
                "DEFENSECLAW_GATEWAY_TOKEN",
                "OPENCLAW_GATEWAY_TOKEN",
            },
        )
        output = io.StringIO()
        with (
            patch("defenseclaw.commands.cmd_setup.os.environ", source),
            redirect_stdout(output),
        ):
            _stop_bridge("/data", gateway_token_env=custom_name)

        environment = native_stop.call_args.kwargs["environment"]
        self.assertFalse(
            {
                "operator_managed_gateway_token",
                "DefenseClaw_Gateway_Token",
                "openclaw_gateway_token",
            }
            & set(environment)
        )
        self.assertEqual(environment["BRIDGE_UNRELATED_SETTING"], "preserved")
        self.assertNotIn(custom_secret, repr(native_stop.call_args.args))
        self.assertNotIn(custom_secret, output.getvalue())

    @patch("defenseclaw.commands.cmd_setup.local_shell_stacks_supported", return_value=True)
    @patch("defenseclaw.commands.cmd_setup._native_windows_local_splunk", return_value=True)
    @patch("defenseclaw.observability.local_splunk.stop_native_local_splunk")
    def test_native_disable_rejects_invalid_or_managed_custom_name_before_stop(
        self,
        native_stop: MagicMock,
        _native_windows: MagicMock,
        _supported: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import _stop_bridge

        for rejected_name in (
            "INVALID-TOKEN-NAME",
            " OPERATOR_MANAGED_GATEWAY_TOKEN",
            "OPERATOR_MANAGED_GATEWAY_TOKEN ",
            "defenseclaw_local_splunk_hec_token",
            "defenseclaw_local_password",
        ):
            secret = "rejected-native-stop-secret-sentinel"
            source = _UnreadableSecretEnvironment(
                {
                    rejected_name: secret,
                    "BRIDGE_UNRELATED_SETTING": "preserved",
                },
                blocked_names={rejected_name},
            )
            output = io.StringIO()
            with self.subTest(rejected_name=rejected_name):
                with (
                    patch("defenseclaw.commands.cmd_setup.os.environ", source),
                    redirect_stdout(output),
                    self.assertRaisesRegex(ClickException, "gateway.token_env"),
                ):
                    _stop_bridge("/data", gateway_token_env=rejected_name)
                self.assertNotIn(secret, output.getvalue())

        native_stop.assert_not_called()

    @patch("defenseclaw.commands.cmd_setup.local_shell_stacks_supported", return_value=True)
    @patch("defenseclaw.commands.cmd_setup._native_windows_local_splunk", return_value=False)
    @patch(
        "defenseclaw.commands.cmd_setup._resolve_bridge_bin",
        return_value="/fake/bin/splunk-claw-bridge",
    )
    @patch("defenseclaw.commands.cmd_setup.is_compose_project_running", side_effect=[True, False])
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    def test_disable_down_does_not_inherit_gateway_tokens(
        self,
        mock_run: MagicMock,
        _running: MagicMock,
        _resolve: MagicMock,
        _native_windows: MagicMock,
        _supported: MagicMock,
    ) -> None:
        from defenseclaw.commands.cmd_setup import _stop_bridge

        custom_name = "OPERATOR_MANAGED_GATEWAY_TOKEN"
        custom_secret = "disable-down-secret-sentinel"
        output = io.StringIO()
        with (
            patch.dict(
                os.environ,
                {
                    "DEFENSECLAW_GATEWAY_TOKEN": "gateway-sentinel",
                    "OPENCLAW_GATEWAY_TOKEN": "legacy-sentinel",
                    custom_name: custom_secret,
                    "BRIDGE_UNRELATED_SETTING": "preserved",
                },
            ),
            redirect_stdout(output),
        ):
            _stop_bridge("/data", gateway_token_env=custom_name)

        mock_run.assert_called_once()
        call = mock_run.call_args
        self.assertEqual(call.args[0], ["/fake/bin/splunk-claw-bridge", "down"])
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN", call.kwargs["env"])
        self.assertNotIn("OPENCLAW_GATEWAY_TOKEN", call.kwargs["env"])
        self.assertNotIn(custom_name, call.kwargs["env"])
        self.assertEqual(call.kwargs["env"]["BRIDGE_UNRELATED_SETTING"], "preserved")
        self.assertNotIn(custom_secret, repr(call.args[0]))
        self.assertNotIn(custom_secret, output.getvalue())


class TestSetupLocalObservabilityRefreshWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.runner = CliRunner()
        self.app, self.tmp_dir = _make_app()

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_up_default_calls_refresh_helper(self) -> None:
        from defenseclaw.commands.cmd_setup_local_observability import (
            local_observability,
        )

        controller = _local_stack_controller()
        with (
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.resolve_stack_dir",
                return_value="/fake/observability-stack",
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.LocalStackController",
                return_value=controller,
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._refresh_and_maybe_restart_local_observability",
            ) as mock_refresh,
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._apply_local_otlp_config",
            ) as mock_otlp,
        ):
            result = self.runner.invoke(
                local_observability,
                ["up"],
                obj=self.app,
                catch_exceptions=False,
            )

        self.assertEqual(result.exit_code, 0, result.output)
        mock_refresh.assert_called_once_with(
            self.tmp_dir,
            refresh_config=True,
            controller=controller,
        )
        # The standard setup path should bring host-mounted dashboards,
        # rules, and collector config up to the latest bundled version.
        mock_otlp.assert_called_once_with(
            self.app,
            endpoint="127.0.0.1:4317",
            protocol="grpc",
            signals=("traces", "metrics", "logs"),
            service_name="defenseclaw",
        )
        controller.preflight.assert_called_once_with()
        controller.up.assert_called_once_with(
            timeout=180,
            wait=True,
            grafana_access_mode=None,
        )

    def test_up_no_refresh_bundle_skips_refresh(self) -> None:
        from defenseclaw.commands.cmd_setup_local_observability import (
            local_observability,
        )

        controller = _local_stack_controller()
        with (
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.resolve_stack_dir",
                return_value="/fake/observability-stack",
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.LocalStackController",
                return_value=controller,
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._refresh_and_maybe_restart_local_observability",
            ) as mock_refresh,
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._apply_local_otlp_config",
            ) as mock_otlp,
        ):
            result = self.runner.invoke(
                local_observability,
                ["up", "--no-refresh-bundle"],
                obj=self.app,
                catch_exceptions=False,
            )

        self.assertEqual(result.exit_code, 0, result.output)
        mock_refresh.assert_not_called()
        mock_otlp.assert_called_once()
        controller.up.assert_called_once_with(
            timeout=180,
            wait=True,
            grafana_access_mode=None,
        )

    def test_up_refresh_config_propagates_flag(self) -> None:
        from defenseclaw.commands.cmd_setup_local_observability import (
            local_observability,
        )

        controller = _local_stack_controller()
        with (
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.resolve_stack_dir",
                return_value="/fake/observability-stack",
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.LocalStackController",
                return_value=controller,
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._refresh_and_maybe_restart_local_observability",
            ) as mock_refresh,
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._apply_local_otlp_config",
            ) as mock_otlp,
        ):
            result = self.runner.invoke(
                local_observability,
                ["up", "--refresh-config"],
                obj=self.app,
                catch_exceptions=False,
            )

        self.assertEqual(result.exit_code, 0, result.output)
        mock_refresh.assert_called_once_with(
            self.tmp_dir,
            refresh_config=True,
            controller=controller,
        )
        mock_otlp.assert_called_once()

    def test_up_no_refresh_config_preserves_local_config(self) -> None:
        from defenseclaw.commands.cmd_setup_local_observability import (
            local_observability,
        )

        controller = _local_stack_controller()
        with (
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.resolve_stack_dir",
                return_value="/fake/observability-stack",
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability.LocalStackController",
                return_value=controller,
            ),
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._refresh_and_maybe_restart_local_observability",
            ) as mock_refresh,
            patch(
                "defenseclaw.commands.cmd_setup_local_observability._apply_local_otlp_config",
            ) as mock_otlp,
        ):
            result = self.runner.invoke(
                local_observability,
                ["up", "--no-refresh-config"],
                obj=self.app,
                catch_exceptions=False,
            )

        self.assertEqual(result.exit_code, 0, result.output)
        mock_refresh.assert_called_once_with(
            self.tmp_dir,
            refresh_config=False,
            controller=controller,
        )
        mock_otlp.assert_called_once()


class TestRefreshAndMaybeRestartLocalObservability(unittest.TestCase):
    """Direct coverage for local-observability refresh messaging."""

    @patch("defenseclaw.commands.cmd_setup_local_observability.refresh_local_observability_stack")
    def test_refreshed_bundle_message_names_custom_home(self, mock_refresh: MagicMock) -> None:
        from defenseclaw.bundle_refresh import RefreshResult
        from defenseclaw.commands.cmd_setup_local_observability import _refresh_and_maybe_restart_local_observability

        with tempfile.TemporaryDirectory(prefix="dclaw-custom-home-") as data_dir:
            dest = os.path.join(data_dir, "observability-stack")
            mock_refresh.return_value = RefreshResult(
                bundle_kind="observability-stack", seeded_dest=dest, bundle_source="/src",
                refreshed=True, refreshed_paths=["bin/launcher"],
            )
            controller = MagicMock()
            controller.is_running.return_value = False
            output = io.StringIO()
            with patch.dict(os.environ, {"DEFENSECLAW_HOME": data_dir}), redirect_stdout(output):
                _refresh_and_maybe_restart_local_observability(
                    data_dir, refresh_config=False, controller=controller,
                )
            self.assertIn(f"Bundle refreshed: {dest}{os.sep}", output.getvalue())
            self.assertNotIn("~/.defenseclaw/observability-stack/", output.getvalue())

    @patch(
        "defenseclaw.commands.cmd_setup_local_observability.refresh_local_observability_stack",
    )
    def test_preserved_config_hint_is_printed(self, mock_refresh: MagicMock) -> None:
        from defenseclaw.bundle_refresh import RefreshResult
        from defenseclaw.commands.cmd_setup_local_observability import (
            _refresh_and_maybe_restart_local_observability,
        )

        mock_refresh.return_value = RefreshResult(
            bundle_kind="observability-stack",
            seeded_dest="/dest",
            bundle_source="/src",
            refreshed=False,
            preserved_paths=["grafana", "prometheus"],
        )

        controller = MagicMock()
        controller.is_running.return_value = False
        output = io.StringIO()
        with redirect_stdout(output):
            _refresh_and_maybe_restart_local_observability(
                "/data",
                refresh_config=False,
                controller=controller,
            )

        controller.is_running.assert_called_once_with()
        self.assertIn("Preserved local observability config", output.getvalue())
        self.assertIn("--refresh-config", output.getvalue())
        self.assertIn("--no-refresh-config", output.getvalue())


if __name__ == "__main__":
    unittest.main()
