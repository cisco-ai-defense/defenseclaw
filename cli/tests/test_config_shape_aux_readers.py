# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Direct config readers must not take decisions from a refused shape."""

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import click
import pytest
from click.testing import CliRunner
from defenseclaw import (
    bundle_refresh,
    migrations,
    openclaw_plugin_config,
    registry_policy,
    removed_connectors,
    upgrade_shim,
)
from defenseclaw.commands import (
    cmd_config,
    cmd_guardrail,
    cmd_keys,
    cmd_setup,
    cmd_setup_edge_connector,
    cmd_setup_mqtt,
    cmd_setup_tokenomics,
)
from defenseclaw.inventory import agent_discovery
from defenseclaw.observability import v8_activation
from defenseclaw.tui.services import judge_history


@pytest.fixture(params=[(8, "sandbox", "openshell"), (9, "sandbox", "openshell"), (10, "openshell", "sandbox")])
def shapes(request: pytest.FixtureRequest) -> tuple[int, str, str]:
    return request.param


def _document(version: int, block: str, body: str) -> str:
    return f"config_version: {version}\n{block}: {{}}\n{body}"


def test_bundle_preserves_fleet_template_when_config_shape_is_refused(
    tmp_path: Path, shapes: tuple[int, str, str]
) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block, want in ((wrong, True), (valid, False)):
        config.write_text(_document(version, block, "fleet:\n  enabled: false\n"))
        assert bundle_refresh._fleet_enabled_for_bundle(tmp_path) is want


def test_routing_reload_hint_ignores_refused_config(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block, want in ((wrong, ""), (valid, "rules")):
        config.write_text(_document(version, block, "routing:\n  enabled: true\n  classifier: rules\n"))
        assert cmd_config._routing_enabled_applies_on_reload(["routing.enabled"], ["routing.enabled"], str(config)) == want


def test_guardrail_list_edit_uses_loaded_list_when_config_shape_is_refused(
    tmp_path: Path, shapes: tuple[int, str, str]
) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    app = SimpleNamespace(cfg=SimpleNamespace(data_dir=str(tmp_path)))
    for block, want in ((wrong, ["loaded"]), (valid, ["saved"])):
        config.write_text(_document(version, block, "guardrail:\n  custom_packs:\n    - saved\n"))
        assert cmd_guardrail._listed_now(app, "guardrail.custom_packs", ["loaded"]) == want


def test_hook_scope_reader_treats_refused_config_as_unknown(shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    for block, want in ((wrong, None), (valid, {"codex"})):
        document = _document(version, block, "connector_hooks:\n  codex:\n    enabled: true\n")
        assert cmd_setup._rotate_token_hook_enabled_scopes(document.encode()) == want


def test_passive_probe_names_ignore_refused_config(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block, want in ((wrong, frozenset()), (valid, frozenset({"codex"}))):
        config.write_text(_document(version, block, "guardrail:\n  connectors:\n    codex: {}\n"))
        assert agent_discovery._configured_probe_names(str(tmp_path)) == want


def test_credential_removal_warning_ignores_refused_observability_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shapes: tuple[int, str, str]
) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    monkeypatch.setattr(cmd_keys, "classify", lambda _cfg: [])
    cfg = SimpleNamespace(data_dir=str(tmp_path))
    body = "observability:\n  destinations:\n    - name: sink\n      token_env: TEST_TOKEN\n"
    for block, required in ((wrong, False), (valid, True)):
        config.write_text(_document(version, block, body))
        assert ("TEST_TOKEN is still used" in cmd_keys.required_removal_warning(cfg, "TEST_TOKEN")) is required


def test_openclaw_raw_connector_and_home_ignore_refused_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shapes: tuple[int, str, str]
) -> None:
    from defenseclaw import config as config_module

    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    monkeypatch.setattr(config_module, "config_path", lambda: config)
    body = "connectors:\n  openclaw:\n    operator_admin: false\nclaw:\n  home_dir: /safe/openclaw\n"
    for block, usable in ((wrong, False), (valid, True)):
        config.write_text(_document(version, block, body))
        assert (openclaw_plugin_config._openclaw_connector_block().get("operator_admin") is False) is usable
        assert openclaw_plugin_config._configured_claw_home() == ("/safe/openclaw" if usable else "")


def test_migration_config_reads_refuse_wrong_shape(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block in (wrong, valid):
        document = _document(version, block, "claw:\n  home_dir: /safe/openclaw\n")
        config.write_bytes(document.encode("utf-8"))
        if block == wrong:
            with pytest.raises(migrations.MigrationError, match="config migrate|openshell|sandbox"):
                migrations._read_config_text(str(config))
            with pytest.raises(migrations.MigrationError, match="config migrate|openshell|sandbox"):
                migrations._configured_openclaw_home(str(config))
        else:
            assert migrations._read_config_text(str(config)) == document
            assert migrations._configured_openclaw_home(str(config)) == "/safe/openclaw"


def test_managed_activation_source_refuses_wrong_shape(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block in (wrong, valid):
        config.write_text(_document(version, block, "deployment_mode: managed_enterprise\n"))
        if block == wrong:
            with pytest.raises(ValueError, match="config migrate|openshell|sandbox"):
                v8_activation._managed_enterprise_source(str(config))
        else:
            assert v8_activation._managed_enterprise_source(str(config)) is True


def test_removed_connector_read_refuses_wrong_shape(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block in (wrong, valid):
        config.write_text(_document(version, block, "guardrail:\n  connectors:\n    openhands: {}\n"))
        if block == wrong:
            with pytest.raises(ValueError, match="config migrate|openshell|sandbox"):
                removed_connectors.configured(str(config))
        else:
            assert removed_connectors.configured(str(config)) is True


def test_ai_discovery_trust_reader_refuses_wrong_shape(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    body = "ai_discovery:\n  require_trusted_binary_paths: true\n  trusted_binary_prefixes:\n    - /safe/bin\n"
    for block in (wrong, valid):
        config.write_text(_document(version, block, body))
        if block == wrong:
            assert agent_discovery._ai_discovery_trust_config(str(tmp_path)) == (True, ())
        else:
            assert agent_discovery._ai_discovery_trust_config(str(tmp_path)) == (True, ("/safe/bin",))


def test_ai_discovery_refused_config_keeps_passive_scan_restricted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config.yaml").write_text(_document(
        10, "openshell",
        "ai_discovery:\n  require_trusted_binary_paths: false\n"
        "  trusted_binary_prefixes:\n    - /untrusted/bin\n",
    ))
    seen: list[bool] = []

    def scan(name: str, **kwargs: object) -> agent_discovery.AgentSignal:
        seen.append(bool(kwargs["require_trusted_binary_paths"]))
        return agent_discovery.AgentSignal(
            name=name, installed=False, config_path="", binary_path="",
            version="", error="", configured=False,
        )

    monkeypatch.setattr(agent_discovery, "_scan_agent", scan)
    result = agent_discovery.discover_agents(
        use_cache=False, refresh=True, data_dir=tmp_path, persist_cache=False,
    )
    assert result.agents
    assert seen and all(seen)
    assert "/untrusted/bin" not in agent_discovery._trusted_bin_prefixes(tmp_path)


def test_tokenomics_raw_reader_refuses_wrong_shape(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    for block in (wrong, valid):
        config.write_text(_document(version, block, "observability:\n  tokenomics:\n    enabled: true\n"))
        if block == wrong:
            with pytest.raises(click.ClickException, match="config migrate|openshell|sandbox"):
                cmd_setup_tokenomics._read(config)
        else:
            assert cmd_setup_tokenomics._read(config)["observability"]["tokenomics"]["enabled"] is True


def test_registry_verification_refuses_wrong_shape(tmp_path: Path, shapes: tuple[int, str, str]) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    result = SimpleNamespace(asset_type="skill", global_after=False, connector=None, active_connectors=())
    for block in (wrong, valid):
        config.write_text(_document(version, block, "asset_policy:\n  skill:\n    registry_required: false\n"))
        if block == wrong:
            with pytest.raises(ValueError, match="config migrate|openshell|sandbox"):
                registry_policy._verify_registry_required(str(config), result)
        else:
            registry_policy._verify_registry_required(str(config), result)


def test_tui_mapping_ignores_refused_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shapes: tuple[int, str, str]
) -> None:
    from defenseclaw import config as config_module

    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    monkeypatch.setattr(config_module, "config_path", lambda: config)
    for block, usable in ((wrong, False), (valid, True)):
        config.write_text(_document(version, block, "claw:\n  home_dir: /safe/openclaw\n"))
        mapping = judge_history._config_mapping(config_module.Config())
        assert (mapping.get("claw", {}).get("home_dir") == "/safe/openclaw") is usable


def test_upgrade_auxiliary_reads_refuse_wrong_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shapes: tuple[int, str, str]
) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    for block in (wrong, valid):
        config.write_text(_document(version, block, "update:\n  source: https://example.invalid/release\n"))
        if block == wrong:
            with pytest.raises(upgrade_shim.ShimError, match="config migrate|openshell|sandbox"):
                upgrade_shim._config_version_of(str(config))
            with pytest.raises(upgrade_shim.ShimError, match="config migrate|openshell|sandbox"):
                upgrade_shim._set_aside_newer_keys("9.9.9")
        else:
            assert upgrade_shim._config_version_of(str(config)) == version
            assert upgrade_shim._set_aside_newer_keys("9.9.9") is None


def test_edge_setup_does_not_rewrite_refused_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shapes: tuple[int, str, str]
) -> None:
    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    monkeypatch.setattr(cmd_setup_edge_connector, "config_path_for_data_dir", lambda _dir: config)
    monkeypatch.setattr(cmd_setup_edge_connector, "locked_config_yaml", lambda _path: nullcontext())
    written: list[dict] = []
    monkeypatch.setattr(cmd_setup_edge_connector, "write_config_yaml_secure", lambda _path, raw: written.append(raw))
    monkeypatch.setattr(cmd_setup_edge_connector.ux, "ok", lambda _message: None)
    for block, usable in ((wrong, False), (valid, True)):
        written.clear()
        document = _document(version, block, "fleet:\n  enabled: false\n")
        config.write_text(document)
        if not usable:
            with pytest.raises(click.ClickException, match="config migrate|openshell|sandbox"):
                cmd_setup_edge_connector._enable_fleet_config(str(tmp_path))
            assert not written
            assert config.read_text() == document
        else:
            cmd_setup_edge_connector._enable_fleet_config(str(tmp_path))
            assert len(written) == 1 and written[0]["fleet"]["enabled"] is True


def test_mqtt_setup_does_not_rewrite_refused_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shapes: tuple[int, str, str]
) -> None:
    from defenseclaw import config as config_module

    version, wrong, valid = shapes
    config = tmp_path / "config.yaml"
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    monkeypatch.setattr(cmd_setup_mqtt, "_setup_docker", lambda _port: {})
    monkeypatch.setattr(cmd_setup_mqtt, "_wait_for_broker", lambda *_args: True)
    monkeypatch.setattr(cmd_setup_mqtt, "_persist_env_var", lambda *_args: None)
    monkeypatch.setattr(cmd_setup_edge_connector, "_install_fleet_compiler", lambda _dir: None)
    monkeypatch.setattr(config_module, "config_path_for_data_dir", lambda _dir: config)
    monkeypatch.setattr(config_module, "locked_config_yaml", lambda _path: nullcontext())
    written: list[dict] = []
    monkeypatch.setattr(config_module, "write_config_yaml_secure", lambda _path, raw: written.append(raw))
    runner = CliRunner()
    for block, usable in ((wrong, False), (valid, True)):
        written.clear()
        document = _document(version, block, "fleet:\n  enabled: false\n")
        config.write_text(document)
        result = runner.invoke(cmd_setup_mqtt.mqtt_broker, ["--docker"])
        assert (result.exit_code == 0) is usable, result.output
        assert bool(written) is usable
        assert config.read_text() == document
        if usable:
            assert written[0]["fleet"]["mqtt_broker_url"] == "localhost:1883"
        else:
            assert "config migrate" in result.output
