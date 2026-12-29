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

"""The single config writer (config_writer) and Config.save on top of it."""

from __future__ import annotations

import os
import stat

import pytest
import yaml
from defenseclaw import config_writer
from defenseclaw.config import locked_config_yaml
from defenseclaw.config_writer import Change
from defenseclaw.observability.v8_config import V8ConfigError


@pytest.fixture(autouse=True)
def _offline_config_writer_audit(monkeypatch):
    """Writer unit tests do not emit facts to the developer's live gateway."""
    from defenseclaw.logger import Logger

    monkeypatch.setattr(Logger, "from_config", classmethod(lambda cls, cfg: cls.no_runtime()))


def _reference_page(name: str) -> str:
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "docs-site", "content", "docs", "reference", name), encoding="utf-8") as stream:
        return stream.read()


def _config(tmp_path, body: str = "") -> str:
    path = tmp_path / "config.yaml"
    path.write_text(f"config_version: 9\ndata_dir: {tmp_path}\n# operator note\n{body}observability: {{}}\n")
    return str(path)


def test_apply_keeps_comments_validates_and_advances_generation(tmp_path, monkeypatch):
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path, "guardrail:\n  mode: observe # keep\n")

    first = config_writer.apply([Change("guardrail.mode", "action")], "cli:test", "test", path=path)
    text = open(path, encoding="utf-8").read()
    assert first.generation == 1 and first.changed == ["guardrail.mode"]
    assert "# operator note" in text and "mode: action # keep" in text
    assert config_writer.read_generation_state(path).config_sha256 == first.sha256

    with pytest.raises(config_writer.ConfigConflictError):
        config_writer.apply([Change("guardrail.mode", "observe")], "cli:test", "t", "0" * 64, path=path)
    with pytest.raises(Exception):
        config_writer.apply([Change("guardrail.mode", "bogus")], "cli:test", "t", path=path)
    assert open(path, encoding="utf-8").read() == text

    second = config_writer.apply(
        [Change("gateway.api_port", 18971), Change("guardrail.mode", unset=True)],
        "cli:test",
        "t",
        first.sha256,
        path=path,
    )
    assert second.generation == 2 and second.restart_required == ["gateway.api_port"]
    # A truncated state file keeps its counter: the next write resumes past it.
    with open(config_writer.generation_path(path), "w", encoding="utf-8") as handle:
        handle.write('{"generation": 41, "config_sha')
    third = config_writer.apply([Change("guardrail.mode", "action")], "cli:test", "t", path=path)
    assert third.generation == 42 and config_writer.read_generation_state(path).generation_reset
    # The writer names every key the running gateway applies only on restart.
    assert config_writer.restart_required(
        [
            "guardrail.hook_fail_mode",
            "guardrail.hook_self_heal",
            "guardrail.connectors.codex.enabled",
            "guardrail.connectors.codex.hook_fail_mode",
            "guardrail.block_at",
            "gateway.watcher.enabled",
            "application_protection.connectors.codex.guardrail.block_at",
            "cisco_ai_defense.endpoint",
            "policy_dir",
            "plugin_dir",
        ]
    ) == ["guardrail.hook_self_heal", "plugin_dir"]


def test_unset_removes_a_dependent_pair_in_one_write(tmp_path, monkeypatch):
    # GAP-0084: the digest pins the pack, so each key alone is refused.
    from unittest.mock import patch

    from click.testing import CliRunner
    from defenseclaw.commands import cmd_config

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(
        tmp_path,
        "openshell:\n  admin:\n    required_pack: balanced\n    required_pack_digest: sha256:" + "ab" * 32 + "\n",
    )
    # A live gateway must never affect a writer unit test or receive its events.
    def refuse_transport(*_args, **_kwargs):
        pytest.fail("config writer test reached the host gateway")

    monkeypatch.setattr("defenseclaw.logger._GatewayConfigRecorder.emit_cli_observability", refuse_transport)
    pack, digest = "openshell.admin.required_pack", "openshell.admin.required_pack_digest"
    with (
        patch.object(cmd_config.config_module, "config_path", return_value=tmp_path / "config.yaml"),
        patch("defenseclaw.gateway.local_policy_digest", return_value=None),
    ):
        alone = CliRunner().invoke(cmd_config.config_cmd, ["unset", pack])
        both = CliRunner().invoke(cmd_config.config_cmd, ["unset", pack, digest])
        # GAP-0307: relabelling the file as version 8 would make the next
        # migration overwrite the 0.8.x backup; only the migration sets it.
        relabel = CliRunner().invoke(cmd_config.config_cmd, ["set", "config_version", "8"])
    assert alone.exit_code != 0 and f"config unset {pack} {digest}" in alone.output
    assert both.exit_code == 0, both.output
    assert relabel.exit_code == 1 and "defenseclaw migrate" in relabel.output
    text = open(path, encoding="utf-8").read()
    assert "required_pack" not in text and "config_version: 9" in text


def test_unset_multiple_list_indexes_uses_original_positions(tmp_path, monkeypatch):
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(
        tmp_path,
        "asset_policy:\n  skill:\n    allowed:\n"
        "      - {name: a}\n      - {name: b}\n      - {name: c}\n",
    )
    result = config_writer.apply(
        [Change("asset_policy.skill.allowed[0]", unset=True), Change("asset_policy.skill.allowed[1]", unset=True)],
        "cli:test",
        "t",
        path=path,
    )
    assert result.changed == ["asset_policy.skill.allowed[0]", "asset_policy.skill.allowed[1]"]
    assert yaml.safe_load(open(path, encoding="utf-8"))["asset_policy"]["skill"]["allowed"] == [{"name": "c"}]


def test_set_equal_integer_does_not_bypass_boolean_validation(tmp_path, monkeypatch):
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path, "admission:\n  skill:\n    scan_on_install: false\n")
    before = open(path, encoding="utf-8").read()
    with pytest.raises(V8ConfigError):
        config_writer.apply([Change("admission.skill.scan_on_install", 0)], "cli:test", "t", path=path)
    assert open(path, encoding="utf-8").read() == before


def test_codex_native_review_request_uses_existing_validated_writer(tmp_path, monkeypatch):
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(config_writer, "_use_go_validator", lambda: False)
    path = _config(tmp_path, "guardrail:\n  mode: observe\n")
    key = "connectors.codex.native_review_team_id"
    target = tmp_path / "config.yaml"
    config_writer.apply([Change(key, "ABCD123456")], "cli:test", "request", path=path)
    saved = target.read_bytes()
    assert yaml.safe_load(saved)["connectors"]["codex"]["native_review_team_id"] == "ABCD123456"
    for invalid in ("", "abcd123456", "ABCD123456\n", 1234567890):
        with pytest.raises(V8ConfigError, match="native_review_team_id"):
            config_writer.apply([Change(key, invalid)], "cli:test", "invalid request", path=path)
        assert target.read_bytes() == saved
    config_writer.apply([Change(key, unset=True)], "cli:test", "clear", path=path)
    cleared = yaml.safe_load(target.read_bytes())
    assert "native_review_team_id" not in cleared.get("connectors", {}).get("codex", {})
    assert cleared["guardrail"]["mode"] == "observe"


def test_removed_scanner_keys_are_ignored_on_load_and_refused_by_config_set(tmp_path, monkeypatch):
    # GAP-0295/GAP-0301: no scan read scanners.mcp_scanner.api or .timeouts
    # or skill_scanner.timeouts.llm_s. A file a pre-release build wrote with
    # them still validates and takes writes; config set refuses them.
    from unittest.mock import patch

    from click.testing import CliRunner
    from defenseclaw.commands import cmd_config
    from defenseclaw.observability.v8_config import validate_v8_source

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(
        tmp_path,
        "scanners:\n  skill_scanner:\n    timeouts: {scan_s: 600, llm_s: 60}\n"
        "  mcp_scanner:\n    api: {endpoint: https://aid.example.test}\n    timeouts: {remote_s: 5}\n",
    )
    validate_v8_source(open(path, encoding="utf-8").read())
    with (
        patch.object(cmd_config.config_module, "config_path", return_value=tmp_path / "config.yaml"),
        patch("defenseclaw.gateway.local_policy_digest", return_value=None),
    ):
        refused = CliRunner().invoke(cmd_config.config_cmd, ["set", "scanners.mcp_scanner.timeouts.remote_s", "9"])
        written = CliRunner().invoke(cmd_config.config_cmd, ["set", "guardrail.mode", "action"])
    assert refused.exit_code == 1 and "no scan read it" in refused.output, refused.output
    assert written.exit_code == 0, written.output
    assert "remote_s: 9" not in open(path, encoding="utf-8").read()


def test_a_field_of_an_unlisted_destination_names_the_range(tmp_path, monkeypatch):
    # GAP-0154: set indexes the destinations written in config.yaml, as get does.
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    before = open(path, encoding="utf-8").read()
    with pytest.raises(config_writer.ConfigWriteError, match=r"index is out of range \(config.yaml lists 0 destinations\)"):
        config_writer.apply([Change("observability.destinations[1].enabled", False)], "cli:test", "t", path=path)
    assert open(path, encoding="utf-8").read() == before


def test_a_field_under_a_scalar_shorthand_names_the_whole_key_form(tmp_path, monkeypatch):
    # GAP-0943: admission.skill.actions.high stored as "block" has no install field to set.
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path, "admission:\n  skill:\n    actions:\n      high: block\n")
    before = open(path, encoding="utf-8").read()
    with pytest.raises(config_writer.ConfigWriteError) as caught:
        config_writer.apply([Change("admission.skill.actions.high.install", "none")], "cli:test", "t", path=path)
    message = str(caught.value)
    assert 'admission.skill.actions.high is stored as the single value "block"' in message
    assert (
        "defenseclaw config set --json admission.skill.actions.high "
        '\'{"install": "none", "file": "none", "runtime": "disable"}\'' in message
    )
    assert open(path, encoding="utf-8").read() == before
    # The suggested form is one the writer accepts.
    config_writer.apply(
        [Change("admission.skill.actions.high", {"install": "none", "file": "none", "runtime": "disable"})],
        "cli:test", "t", path=path,
    )
    assert "install: none" in open(path, encoding="utf-8").read()


def test_every_write_re_renders_custom_providers_from_llm_providers(tmp_path, monkeypatch):
    import json

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    entry = {"name": "custom-gateway", "domains": ["llm.example.internal"], "env_keys": ["LLM_GATEWAY"]}
    config_writer.apply([Change("llm_providers.custom", [entry])], "cli:test", "t", path=path)
    overlay = json.loads((tmp_path / "custom-providers.json").read_text(encoding="utf-8"))
    assert overlay["_derived_from"] and [p["name"] for p in overlay["providers"]] == ["custom-gateway"]


def test_writer_refuses_local_actors_on_a_standalone_managed_device(tmp_path, monkeypatch):
    path = _config(tmp_path)
    (tmp_path / config_writer.MANAGED_RUNTIME_DESCRIPTOR).write_text("{}")
    tmp_path.chmod(0o755)
    monkeypatch.setenv("DEFENSECLAW_DEPLOYMENT_MODE", "managed_enterprise")
    monkeypatch.setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "standalone")
    with pytest.raises(config_writer.ManagedConfigWriteError):
        config_writer.apply([Change("guardrail.mode", "action")], "cli:test", "t", path=path)
    with pytest.raises(config_writer.ManagedConfigWriteError):
        with locked_config_yaml(path):
            pass
    with pytest.raises(FileNotFoundError):
        config_writer.read_generation_state(path)
    # A refusal leaves nothing behind: no lock file (GAP-0171), and the
    # lifecycle's folder keeps its mode, because every user's hook reads it.
    assert not os.path.lexists(path + config_writer.LOCK_SUFFIX)
    if os.name != "nt":
        assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755


def test_machine_marker_makes_a_standard_users_writers_managed(tmp_path, monkeypatch):
    # A standard user's per-user config says nothing about the host: the
    # machine marker the enterprise lifecycle publishes decides.
    from defenseclaw import upgrade_shim
    from defenseclaw.config import default_config
    from defenseclaw.enforce import asset_lists

    path = _config(tmp_path)
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(upgrade_shim, "managed_deployment", lambda: "standalone")
    with pytest.raises(config_writer.ManagedConfigWriteError):
        config_writer.apply([Change("guardrail.mode", "action")], "cli:test", "t", path=path)
    with pytest.raises(asset_lists.ManagedDeviceError):
        asset_lists.refuse_if_managed(default_config(), target_type="skill", op=asset_lists.OP_BLOCK, name="x")
    config_writer.apply([Change("guardrail.mode", "action")], config_writer.ACTOR_LIFECYCLE, "t", path=path)


def test_a_managed_device_without_a_user_config_is_not_told_to_run_init(tmp_path, monkeypatch):
    # GAP-0172: a standard user with no per-user config was sent to init, whose
    # wizard would create a config the device ignores.
    from click.testing import CliRunner
    from defenseclaw import upgrade_shim
    from defenseclaw.main import cli

    home = tmp_path / ".defenseclaw"
    monkeypatch.setenv("DEFENSECLAW_HOME", str(home))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(upgrade_shim, "managed_deployment", lambda: "standalone")
    from defenseclaw.enforce import asset_lists

    audited: list[tuple[str, str, str]] = []
    monkeypatch.setattr(asset_lists, "audit_managed_refusal", lambda *row: audited.append(row))
    for argv in (
        ["skill", "block", "x"],
        ["guardrail", "protection", "enable", "x"],
        ["setup", "codex", "--yes"],
        ["init"],
        # GAP-0215: the connector flags reach the first-run steps, which printed tracebacks.
        ["quickstart", "--connector", "claudecode", "--skip-gateway"],
        # GAP-0172: doctor said "not initialized, run init" on a managed device.
        ["doctor"],
    ):
        monkeypatch.setattr("sys.argv", ["defenseclaw", *argv])
        result = CliRunner().invoke(cli, argv)
        assert result.exit_code == 3, (argv, result.output)
        assert "This device is managed" in result.output and "run 'defenseclaw init'" not in result.output
    # GAP-0205: the refused writers leave the audit row an initialized user's refusal leaves.
    assert audited == [
        ("skill-block", "x", "type=skill"),
        ("action", "guardrail protection enable", "command=guardrail protection enable"),
    ]
    # config get names no init step either (it has no write to refuse, so exit 1).
    result = CliRunner().invoke(cli, ["config", "get", "guardrail.mode", "--effective"])
    assert "device is managed" in result.output and "defenseclaw init" not in result.output
    # GAP-0207: config show prints the built-in defaults, so it says they are not what is enforced.
    result = CliRunner().invoke(cli, ["config", "show", "--section", "guardrail"])
    assert "gateway enforces the administrator's config" in result.output
    assert not home.exists()


def test_a_managed_device_does_not_answer_from_a_leftover_per_user_install(tmp_path, monkeypatch):
    # GAP-0986, GAP-0987: a per-user install left on a managed computer answered
    # config get, guardrail mode, status and doctor from its own config and
    # gateway ("already observe", "start it: defenseclaw-gateway start").
    from click.testing import CliRunner
    from defenseclaw import upgrade_shim
    from defenseclaw.main import cli

    home = tmp_path / ".defenseclaw"
    home.mkdir()
    _config(home, "guardrail:\n  mode: observe\n")
    monkeypatch.setenv("DEFENSECLAW_HOME", str(home))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(upgrade_shim, "managed_deployment", lambda: "standalone")
    for argv in (
        ["config", "get", "guardrail.mode"],
        ["guardrail", "mode", "observe"],
        ["status"],
        ["doctor"],
    ):
        monkeypatch.setattr("sys.argv", ["defenseclaw", *argv])
        result = CliRunner().invoke(cli, argv)
        assert result.exit_code == 3, (argv, result.output)
        assert "per-user" in result.output and "uninstall --all --binaries --yes" in result.output, (argv, result.output)
        assert "already" not in result.output and "defenseclaw-gateway start" not in result.output, (argv, result.output)


def test_a_refusal_is_audited_when_the_command_has_no_logger(monkeypatch):
    # `config` skips the startup load, so the refusal opens its own logger.
    from unittest.mock import MagicMock

    import click
    from defenseclaw import config as config_module
    from defenseclaw import logger as logger_module
    from defenseclaw.context import AppContext
    from defenseclaw.enforce import asset_lists

    audit = MagicMock()
    monkeypatch.setattr(config_module, "load", lambda: object())
    monkeypatch.setattr(logger_module.Logger, "from_config", staticmethod(lambda _cfg: audit))
    with click.Context(click.Command("set"), obj=AppContext()):
        asset_lists.audit_managed_config_refusal("guardrail.mode", "config set")
    # Not config-update: the gateway would record that as an applied change.
    audit.log_action.assert_called_once_with(
        "action", "guardrail.mode", "outcome=refused reason=managed_device command=config set"
    )


@pytest.mark.skipif(os.name == "nt", reason="the managed gateway hook socket is a Unix socket")
def test_a_standard_users_refusal_goes_to_the_managed_gateway_hook_socket(monkeypatch):
    # A standard user holds no gateway token, so its refusal is reported over
    # the managed gateway hook socket, which names the caller from the kernel.
    import http.server
    import json
    import socketserver
    import tempfile
    import threading
    from unittest.mock import MagicMock

    import click
    from defenseclaw.enforce import asset_lists

    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        path = os.path.join(folder, "hook.sock")
        server = socketserver.UnixStreamServer(path, Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            monkeypatch.setattr(asset_lists, "_managed_hook_socket", lambda: path)
            logger = MagicMock()
            with click.Context(click.Command("block"), obj=MagicMock(logger=logger)):
                asset_lists.audit_managed_refusal("skill-block", "p0-test-skill", "type=skill")
        finally:
            server.shutdown()
            server.server_close()
    assert received == [
        (asset_lists.MANAGED_REFUSAL_PATH, {"action": "skill-block", "target": "p0-test-skill", "details": "type=skill"})
    ]
    logger.log_action.assert_not_called()
@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
def test_managed_refusal_leaves_the_config_directory_and_lock_alone(tmp_path, monkeypatch):
    path = _config(tmp_path)
    tmp_path.chmod(0o755)
    monkeypatch.setenv("DEFENSECLAW_DEPLOYMENT_MODE", "managed_enterprise")
    monkeypatch.setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "standalone")
    with pytest.raises(config_writer.ManagedConfigWriteError):
        config_writer.apply([Change("guardrail.mode", "action")], "cli:test", "t", path=path)
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755
    assert not os.path.exists(path + ".lock")


def test_failed_generation_record_restores_the_previous_config(tmp_path, monkeypatch):
    path = _config(tmp_path, "guardrail:\n  mode: observe\n")
    before = open(path, "rb").read()
    verified: list[str] = []

    def no_space(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(config_writer, "record_generation", no_space)
    with pytest.raises(OSError):
        config_writer.write_with(
            lambda current, _name: (current.replace(b"observe", b"action"), ["guardrail.mode"]),
            "cli:test",
            "t",
            path=path,
            verify=verified.append,
        )
    assert open(path, "rb").read() == before
    assert not verified


def test_writer_rejects_hand_edit_during_validation(tmp_path, monkeypatch):
    path = _config(tmp_path, "guardrail:\n  mode: observe\n")
    hand_edit = open(path, "rb").read() + b"# operator edit\n"

    def edit_during_validation(_path, _candidate):
        with open(path, "wb") as stream:
            stream.write(hand_edit)

    monkeypatch.setattr(config_writer, "validate_candidate", edit_during_validation)
    with pytest.raises(config_writer.ConfigConflictError):
        config_writer.apply([Change("guardrail.mode", "action")], "cli:test", "edit", path=path)
    assert open(path, "rb").read() == hand_edit
    assert not os.path.exists(config_writer.generation_path(path))


def test_config_save_goes_through_the_writer(tmp_path, monkeypatch):
    from defenseclaw import config as config_module

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    path = _config(tmp_path, "guardrail:\n  mode: observe # keep\n")
    cfg = config_module.load(data_dir=str(tmp_path))
    cfg.guardrail.mode = "action"

    result = cfg.save()

    assert result.generation == 1 and result.changed == ["guardrail.mode"]
    assert "mode: action # keep" in open(path, encoding="utf-8").read()


def test_stale_registry_sources_save_preserves_concurrent_addition(tmp_path, monkeypatch):
    from defenseclaw import config as config_module
    from defenseclaw.config import RegistrySource

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    path = _config(tmp_path)
    first = config_module.load(data_dir=str(tmp_path))
    second = config_module.load(data_dir=str(tmp_path))
    first.registries.sources.append(RegistrySource(id="source-a", kind="clawhub", content="skill"))
    second.registries.sources.append(RegistrySource(id="source-b", kind="clawhub", content="skill"))

    first.save()
    with pytest.raises(config_writer.ConfigConflictError, match="registries.sources"):
        second.save()
    sources = yaml.safe_load(open(path, encoding="utf-8"))["registries"]["sources"]
    assert [source["id"] for source in sources] == ["source-a"]


def test_verified_noop_rejects_a_concurrent_registry_policy_change(tmp_path, monkeypatch):
    from defenseclaw import config as config_module
    from defenseclaw.registry_policy import RegistryRequiredUpdateError, set_registry_required

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    path = _config(tmp_path, "asset_policy:\n  skill:\n    registry_required: true\n")
    stale = config_module.load(data_dir=str(tmp_path))
    changed = config_writer.apply(
        [Change("asset_policy.skill.registry_required", False)],
        "cli:other",
        "concurrent policy update",
        path=path,
    )

    with pytest.raises(RegistryRequiredUpdateError, match="persisted global"):
        set_registry_required(stale, "skill", True)

    assert config_module.load(data_dir=str(tmp_path)).asset_policy.skill.registry_required is False
    assert config_writer.read_generation_state(path).generation == changed.generation


def test_operator_block_from_a_stale_config_keeps_a_concurrent_block(tmp_path, monkeypatch):
    # Two processes load the same config, then each blocks a different skill:
    # the second write is made against the file on disk, so both stay blocked.
    from defenseclaw import config as config_module
    from defenseclaw.enforce import asset_lists

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    _config(tmp_path)
    first = config_module.load(data_dir=str(tmp_path))
    second = config_module.load(data_dir=str(tmp_path))

    for cfg, name in ((first, "evil-a"), (second, "evil-b")):
        asset_lists.write_operator_decision(cfg, op=asset_lists.OP_BLOCK, target_type="skill", name=name)

    on_disk = config_module.load(data_dir=str(tmp_path)).asset_policy.skill.denied
    assert [rule.name for rule in on_disk] == ["evil-a", "evil-b"]
    # GAP-0060: the file holds the two names, not the default asset_policy tree or empty rule fields.
    written = yaml.safe_load((tmp_path / "config.yaml").read_text(encoding="utf-8"))["asset_policy"]
    assert written == {"skill": {"denied": [{"name": "evil-a"}, {"name": "evil-b"}]}}

    # Names match case-insensitively, as the readers match them: an unblock
    # in another case finds and removes the rule (GAP-0319).
    cfg = config_module.load(data_dir=str(tmp_path))
    assert asset_lists.has_entry(cfg, None, "skill", "EVIL-A", "", "block")
    asset_lists.write_operator_decision(cfg, op=asset_lists.OP_UNBLOCK, target_type="skill", name="EVIL-A")
    on_disk = config_module.load(data_dir=str(tmp_path)).asset_policy.skill.denied
    assert [rule.name for rule in on_disk] == ["evil-b"]


def test_plain_error_names_the_key_without_the_validator_internals():
    """GAP-0050: a refused change says the key and the fix, not the JSON path, the bracketed code or the schema."""
    from defenseclaw.config_inspect import ConfigInspectError
    from defenseclaw.observability.v8_config import V8ConfigError

    reason = (
        '[config_semantic_invalid] config rule pack "/home/u/marker": guardrail.rules.enable: unknown rule NOPE-X; '
        "expected rule packs, custom pack digests and rule IDs the gateway can load; fix the reference, then retry"
    )
    inspected = ConfigInspectError(f"candidate field=$.guardrail; reason={reason}", field_path="$.guardrail", reason=reason)
    rejected = config_writer.ConfigWriteError(f"config.yaml change rejected: {inspected}")
    rejected.__cause__ = inspected
    assert config_writer.plain_error(rejected) == "guardrail.rules.enable: unknown rule NOPE-X. Fix the reference, then retry."

    # GAP-0261: the way out of a deleted pack folder is named, since each single change is refused meanwhile.
    gone = (
        '[config_semantic_invalid] config rule pack "/home/u/marker": rule pack directory_not_found at .: '
        "rule-pack directory does not exist; fix the reference, then retry"
    )
    missing = ConfigInspectError(f"candidate field=$.guardrail; reason={gone}", field_path="$.guardrail", reason=gone)
    refused = config_writer.ConfigWriteError("config.yaml change rejected")
    refused.__cause__ = missing
    assert config_writer.plain_error(refused).endswith(
        "To stop using the deleted pack: defenseclaw guardrail use-pack default."
    )

    pattern = V8ConfigError("config.yaml", "$.guardrail.custom_packs.bad.digest", "pattern", "correct the field using the configuration schema and reference")
    assert config_writer.plain_error(pattern) == (
        "guardrail.custom_packs.bad.digest is not in the expected format (sha256: followed by 64 hex digits)."
    )
    block_at = V8ConfigError("config.yaml", "$.guardrail.block_at", "pattern", "use one of CRITICAL, HIGH, MEDIUM, LOW in any case (empty inherits)")
    assert config_writer.plain_error(block_at) == (
        "guardrail.block_at is not in the expected format. Use one of CRITICAL, HIGH, MEDIUM, LOW in any case (empty inherits)."
    )
    other = V8ConfigError("config.yaml", "$.gateway.api_port", "type", "use the value type documented by the configuration schema")
    assert "configuration schema" not in config_writer.plain_error(other)

    # The CLI reference quotes this message for a rejected `config set`.
    shown = f"Error: config.yaml was not changed: {config_writer.plain_error(block_at)}\n"
    assert shown in _reference_page("cli.mdx")


@pytest.mark.parametrize("relative", ["proxy-root-ca.pem", "./proxy-root-ca.pem", "certs/root.pem", "../root.pem"])
def test_relative_trusted_ca_refusal_names_the_path_requirement(tmp_path, monkeypatch, relative):
    # rel-1-0-3 GAP-0180: the real writer validates before touching config.yaml.
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    before = (tmp_path / "config.yaml").read_bytes()
    with pytest.raises(V8ConfigError) as refused:
        config_writer.apply([Change("openshell.trusted_ca_bundle", relative)], "cli:test", "t", path=path)
    message = config_writer.plain_error(refused.value, value=relative)
    assert "openshell.trusted_ca_bundle" in message
    assert "absolute path" in message and "~/" in message
    assert (tmp_path / "config.yaml").read_bytes() == before
    assert not os.path.exists(config_writer.generation_path(path))


def test_plain_error_names_the_stray_folder_in_a_rule_pack_by_its_full_path() -> None:
    """p0-round:GAP-1566: a nested copy of another pack is named by its full path, with the pack, not the check."""
    from defenseclaw.config_inspect import ConfigInspectError

    for quoted, pack, stray in (
        ('"C:\\\\Users\\\\u\\\\teampack"', "C:\\Users\\u\\teampack", "C:\\Users\\u\\teampack\\default"),
        ('"/home/u/teampack"', "/home/u/teampack", "/home/u/teampack/default"),
    ):
        reason = (
            f"[config_semantic_invalid] config rule pack {quoted}: rule pack inventory_unexpected at "
            "default/judge/injection.yaml: unexpected YAML component: the folder default does not belong in a rule pack "
            "(a copy of another pack placed inside this one?); move default out of the rule-pack folder or remove it, "
            "then run the command or installer again; expected rule packs, custom pack digests and rule IDs the gateway "
            "can load; fix the reference, then retry"
        )
        inspected = ConfigInspectError("rejected", field_path="$.guardrail", reason=reason)
        message = config_writer.plain_error(inspected)
        assert message.startswith(f"guardrail: the rule pack {pack} holds the folder {stray},"), message
        assert f"Move {stray} out of the rule-pack folder or remove it" in message
        assert "inventory_unexpected" not in message

    # A stray file in the pack's own judge folder names the file, as before.
    own = (
        '[config_semantic_invalid] config rule pack "/home/u/teampack": rule pack inventory_unexpected at '
        "judge/custom.yaml: unexpected YAML component: move judge/custom.yaml out of the rule-pack folder or remove it, "
        "then run the command or installer again; fix the reference, then retry"
    )
    message = config_writer.plain_error(ConfigInspectError("rejected", field_path="$.guardrail", reason=own))
    assert "holds the folder" not in message and "judge/custom.yaml" in message


def test_plain_error_reports_length_and_write_directory() -> None:
    import errno

    from defenseclaw.observability.v8_config import V8ConfigError

    # The field's own limit, never a fixed 4096 (GAP-1040).
    too_long = V8ConfigError("config.yaml", "$.tenant_id", "maxLength", "use a string of at most 256 characters")
    assert config_writer.plain_error(too_long, value="T" * 257) == "tenant_id is longer than 256 characters (it has 257)"
    unknown = V8ConfigError("config.yaml", "$.guardrail.block_message", "maxLength", "check the value")
    assert config_writer.plain_error(unknown, value="B" * 5000) == (
        "guardrail.block_message is longer than the field allows (it has 5000)"
    )
    denied = OSError(errno.EACCES, "Permission denied", "/home/u/.defenseclaw/.config.yaml.candidate-abc.yaml")
    assert config_writer.plain_error(denied) == "cannot write in /home/u/.defenseclaw: permission denied"


def test_edited_pack_error_names_narrow_repin():
    from defenseclaw.config_inspect import ConfigInspectError

    reason = (
        "[config_semantic_invalid] config rule pack \"custom\": digest sha256:aaa does not match "
        "guardrail.custom_packs.custom.digest; fix the reference, then retry"
    )
    inspected = ConfigInspectError("rejected", field_path="$.guardrail", reason=reason)
    refused = config_writer.ConfigWriteError("config.yaml change rejected")
    refused.__cause__ = inspected
    assert (
        "defenseclaw config set guardrail.custom_packs.custom.digest sha256:<files digest>"
        in config_writer.plain_error(refused)
    )


def _go_restart_keys() -> list[str]:
    """restartKeys of internal/config/configwrite, read as text."""
    import re

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "internal", "config", "configwrite", "configwrite.go"), encoding="utf-8") as stream:
        source = stream.read()
    block = re.search(r"\nvar restartKeys = \[\]string\{(.*?)\n\}", source, re.S)
    assert block, "configwrite.go no longer declares restartKeys"
    return re.findall(r'"([^"]+)"', block.group(1))


def test_restart_keys_match_the_go_writer():
    """es:GAP-0734: the Python writer reports the same restart-required keys as
    configwrite.restartKeys; it left out enterprise.openshell, so a lifecycle
    write of the sandbox runtime said nothing about the restart it needs."""
    assert list(config_writer.RESTART_KEYS) == _go_restart_keys()


def test_fleet_startup_settings_need_restart_and_transport_settings_stay_hot():
    assert config_writer.restart_required(
        [
            "fleet.auto_register",
            "fleet.verdict_cache_size",
            "fleet.allow_key_over_http",
            "fleet.trust_proxy_headers",
        ]
    ) == ["fleet.auto_register", "fleet.verdict_cache_size"]


def test_an_enterprise_openshell_change_needs_a_restart_and_the_sandbox_floor_stays_hot():
    """Mirrors configwrite TestEnterpriseOpenShellRestartsAndSandboxFloorStaysHot."""
    changed = [
        "enterprise.openshell.install",
        "enterprise.openshell.gateway_port",
        "openshell.admin.required_for",
        "guardrail.profiles.contractors.sandbox.allowed",
    ]
    assert config_writer.restart_required(changed) == [
        "enterprise.openshell.install",
        "enterprise.openshell.gateway_port",
    ]


def test_source_of_truth_page_lists_every_restart_required_key():
    """The page names each key config set reports as restart-required, not a shorter list."""
    page = _reference_page("source-of-truth.mdx")
    section = page.split("Most keys apply with no restart.", 1)[1].split("`config set` says so", 1)[0]
    missing = [
        key
        for key in config_writer.RESTART_KEYS
        # The VM sensor key is documented with the VM sensor in a later release.
        if key != "enterprise.cowork_vm_sensor"
        and not any(f"`{form}`" in section for form in (key, f"{key}.*", key.replace("*", "<c>")))
    ]
    assert not missing, f"source-of-truth.mdx leaves out restart-required keys: {missing}"


def test_a_refused_config_set_names_the_missing_and_the_unknown_field(tmp_path):
    """GAP-0159: the key a typo or a missing field is about is in the sentence, with no v8 reference."""
    path = _config(tmp_path)
    expected = {
        "guardrail.custom_packs.bad": ({"path": str(tmp_path)}, "guardrail.custom_packs.bad: add the required field digest."),
        "guardrail.mdoe": ("observe", 'guardrail.mdoe: unknown field (did you mean "mode"?). All fields: '),
    }
    for key, (value, sentence) in expected.items():
        with pytest.raises(Exception) as refused:
            config_writer.apply([Change(key, value)], "cli:test", "t", path=path)
        assert config_writer.plain_error(refused.value).startswith(sentence)


def test_only_the_writer_writes_config_yaml():
    """Spec section 3 guard: config.yaml is written through config_writer
    (which takes config.yaml.lock, validates and records the generation).
    The modules listed here are that writer, its callers' shared helpers and
    the 0.x import steps, which lock and record the generation themselves."""
    import pathlib
    import re

    package = pathlib.Path(config_writer.__file__).resolve().parent
    allowed = {
        "config.py",
        "config_writer.py",
        "migrations.py",
        "observability/v8_writer.py",
        "commands/cmd_setup.py",  # setup rollback: replace_document, or a recorded exact restore
    }
    names = r"(?:config_path|cfg_path|config_file|CONFIG_PATH)"
    direct = re.compile(
        rf"open\([^)\n]*\b{names}\b[^)\n]*,\s*[\"'][wax]"
        rf"|os\.replace\([^)\n]*,\s*{names}\s*\)"
        rf"|\b\w*atomic_write\w*\(\s*{names}\b"
        rf"|\b{names}\.write_(?:text|bytes)\("
    )
    offenders = []
    for path in package.rglob("*.py"):
        rel = path.relative_to(package).as_posix()
        if rel in allowed:
            continue
        match = direct.search(path.read_text(encoding="utf-8"))
        if match:
            offenders.append(f"{rel}: {match.group(0)}")
    assert not offenders, "config.yaml written outside config_writer: " + "; ".join(offenders)


def test_a_stray_deployment_pin_is_ignored_for_a_per_user_config(tmp_path, monkeypatch):
    # GAP-0091: DEFENSECLAW_DEPLOYMENT_MODE exported in a user's shell made
    # the CLI refuse as a managed device (or fail on an invalid mode).
    from defenseclaw import config as config_module
    from defenseclaw import envvars

    home = tmp_path / "home"
    machine = tmp_path / "machine"
    for directory in (home / ".defenseclaw", machine):
        directory.mkdir(parents=True)
    monkeypatch.setattr(config_module, "_home", lambda: home)
    monkeypatch.setattr(config_module, "_ignored_deployment_pins", [])
    monkeypatch.setenv("DEFENSECLAW_HOME", str(home / ".defenseclaw"))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.setenv("DEFENSECLAW_JUDGE_TRACE", "1")

    for pin in ("managed_enterprise", "oss"):
        monkeypatch.setenv("DEFENSECLAW_DEPLOYMENT_MODE", pin)
        assert config_module.ignore_unmanaged_deployment_pins() == ["DEFENSECLAW_DEPLOYMENT_MODE"]
        assert "DEFENSECLAW_DEPLOYMENT_MODE" not in os.environ
    assert config_module.ignored_deployment_pins() == ["DEFENSECLAW_DEPLOYMENT_MODE"]
    assert envvars.ignored_off_secure_client() == ["DEFENSECLAW_JUDGE_TRACE"]

    # A machine-owned config (outside any home) keeps its pin.
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(machine / "config.yaml"))
    monkeypatch.setenv("DEFENSECLAW_DEPLOYMENT_MODE", "managed_enterprise")
    assert config_module.ignore_unmanaged_deployment_pins() == []
    assert os.environ["DEFENSECLAW_DEPLOYMENT_MODE"] == "managed_enterprise"


def test_a_global_mode_change_names_the_connectors_that_keep_their_own_mode(tmp_path, monkeypatch):
    # GAP-0259: guardrail.connectors.<C>.mode wins over guardrail.mode, so the change must say so.
    from click.testing import CliRunner
    from defenseclaw.commands import cmd_config

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    _config(tmp_path, "guardrail:\n  mode: observe\n  connectors:\n    codex: {mode: observe, enabled: true}\n")
    out = CliRunner().invoke(cmd_config.config_cmd, ["set", "guardrail.mode", "action"])
    assert out.exit_code == 0, out.output
    assert "keeps its own mode (observe)" in out.output
    assert "defenseclaw guardrail mode action --connector codex" in out.output


def test_derived_provider_keeps_yaml_12_name_after_unrelated_write(tmp_path, monkeypatch):
    import json

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path, "llm_providers:\n  custom:\n    - name: on\n      domains: [llm.example.test]\n")
    config_writer.apply([Change("update.check", False)], "cli:test", "t", path=path)
    overlay = json.loads((tmp_path / "custom-providers.json").read_text(encoding="utf-8"))
    assert overlay["providers"][0]["name"] == "on"


def test_severity_override_takes_block_at_words_in_any_case(tmp_path, monkeypatch):
    """GAP-0760 (#1099): the schema listed INFO for severity_overrides, which
    the rule composer refuses, and refused the lower case block_at takes."""
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    config_writer.apply([Change("guardrail.rules.severity_overrides", {"SEC-AWS-SECRET": "high"})], "cli:test", "t", path=path)
    with pytest.raises(Exception, match="use one of CRITICAL, HIGH, MEDIUM, LOW in any case"):
        config_writer.apply(
            [Change("guardrail.rules.severity_overrides", {"SEC-AWS-SECRET": "INFO"})], "cli:test", "t", path=path
        )


_SAME_NAME_PROVIDERS = """llm_providers:
  custom:
    - name: OpenAI
      domains: [llm.team.internal]
      profile_id: team
      env_keys: [TEAM_OPENAI_KEY]
      base_provider_type: openai
      base_url: https://llm.team.internal/v1
      allowed_requests: [chat, responses]
      available_models: [team-small]
      request_path_overrides: {chat: /team/chat}
      tls: {insecure_skip_verify: true}
      extra_headers: {X-Team: sec, llm-model: team-small}
    - name: bedrock
      domains: [bedrock.team.internal]
      env_keys: [TEAM_BEDROCK_KEY]
      bedrock: {region: us-east-1, inference_profile: us, deployment_aliases: {small: model-small}}
      extra_headers: {X-Team: sec}
    - name: azure
      azure: {endpoint: https://team.openai.azure.example, deployment_aliases: {gpt: team-gpt}}
    - name: vertex
      vertex: {project_id: lab-project, region: us-central1}
  ollama_ports: [11500]
"""


def test_same_name_providers_survive_a_write_field_by_field(tmp_path, monkeypatch):
    """GAP-0361 (#1099): a config_version 9 config written by 1.0.1 or 1.0.2
    with llm_providers.custom entries named like built-in providers reads
    back field by field after an unrelated write, and the derived
    custom-providers.json carries every field, extra_headers included."""
    import json

    from defenseclaw import config as config_module

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    path = _config(tmp_path, _SAME_NAME_PROVIDERS)
    before = yaml.safe_load(open(path, encoding="utf-8"))["llm_providers"]

    config_writer.apply([Change("update.check", False)], "cli:test", "t", path=path)

    assert yaml.safe_load(open(path, encoding="utf-8"))["llm_providers"] == before
    cfg = config_module.load(data_dir=str(tmp_path))
    openai, bedrock, azure, vertex = cfg.llm_providers.custom
    assert (openai.name, openai.domains, openai.profile_id, openai.env_keys) == (
        "OpenAI",
        ["llm.team.internal"],
        "team",
        ["TEAM_OPENAI_KEY"],
    )
    assert (openai.base_provider_type, openai.base_url) == ("openai", "https://llm.team.internal/v1")
    assert (openai.allowed_requests, openai.available_models) == (["chat", "responses"], ["team-small"])
    assert openai.request_path_overrides == {"chat": "/team/chat"}
    assert openai.tls is not None and openai.tls.insecure_skip_verify is True
    assert openai.extra_headers == {"X-Team": "sec", "llm-model": "team-small"}
    assert bedrock.bedrock is not None and bedrock.bedrock.deployment_aliases == {"small": "model-small"}
    assert (bedrock.bedrock.region, bedrock.bedrock.inference_profile) == ("us-east-1", "us")
    assert bedrock.extra_headers == {"X-Team": "sec"}
    assert azure.azure is not None and azure.azure.deployment_aliases == {"gpt": "team-gpt"}
    assert vertex.vertex is not None and vertex.vertex.project_id == "lab-project"
    assert cfg.llm_providers.ollama_ports == [11500]

    overlay = json.loads((tmp_path / "custom-providers.json").read_text(encoding="utf-8"))
    rendered = {entry["name"]: entry for entry in overlay["providers"]}
    assert rendered["OpenAI"]["extra_headers"] == {"X-Team": "sec", "llm-model": "team-small"}
    assert rendered["OpenAI"]["request_path_overrides"] == {"chat": "/team/chat"}
    assert rendered["OpenAI"]["tls"] == {"insecure_skip_verify": True}
    assert rendered["bedrock"]["extra_headers"] == {"X-Team": "sec"}
    assert rendered["bedrock"]["bedrock"]["deployment_aliases"] == {"small": "model-small"}
    assert overlay["ollama_ports"] == [11500]


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership")
def test_durable_replacement_preserves_existing_owner_and_group(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_bytes(b"old")
    owner = path.stat()
    wanted = (owner.st_uid + 1, owner.st_gid + 1)
    real_stat = os.stat
    seen = []

    def existing_owner(name, *args, **kwargs):
        result = real_stat(name, *args, **kwargs)
        if os.fspath(name) != str(path):
            return result
        fields = list(result)
        fields[4:6] = wanted
        return os.stat_result(fields)

    def record_owner(_fd, uid, gid):
        seen.append((uid, gid))

    monkeypatch.setattr(os, "stat", existing_owner)
    monkeypatch.setattr(os, "fchown", record_owner)
    config_writer._write_durable(str(path), b"new", 0o600)
    assert seen == [wanted]
    assert path.read_bytes() == b"new"


def test_alternate_config_uses_active_data_dir_for_derived_providers(tmp_path, monkeypatch):
    import json

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    active = tmp_path / "active"
    alternate = tmp_path / "alternate"
    active.mkdir()
    alternate.mkdir()
    monkeypatch.setenv("DEFENSECLAW_HOME", str(active))
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(alternate / "config.yaml"))
    path = alternate / "config.yaml"
    path.write_text("config_version: 9\nobservability: {}\n", encoding="utf-8")
    entry = {"name": "custom-gateway", "domains": ["llm.example.test"]}
    config_writer.apply([Change("llm_providers.custom", [entry])], "cli:test", "t", path=path)
    overlay = json.loads((active / "custom-providers.json").read_text(encoding="utf-8"))
    assert overlay["providers"][0]["name"] == "custom-gateway"
    assert not (alternate / "custom-providers.json").exists()


def test_operator_unblock_loaded_before_concurrent_block(tmp_path, monkeypatch):
    from defenseclaw import config as config_module
    from defenseclaw.enforce.policy import PolicyEngine

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    _config(tmp_path)
    stale = config_module.load(data_dir=str(tmp_path))
    writer = config_module.load(data_dir=str(tmp_path))
    PolicyEngine(None, writer).block("skill", "late", "operator")
    PolicyEngine(None, stale).unblock("skill", "late")

    persisted = config_module.load(data_dir=str(tmp_path))
    assert not persisted.asset_policy.skill.denied


def test_secure_client_v8_scanner_defaults_stay_on_previous_policy(tmp_path, monkeypatch):
    from defenseclaw import config as config_module

    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    (tmp_path / "config.yaml").write_text(
        "config_version: 8\nenterprise: {profile: secure_client}\n"
        "llm: {model: sample-model}\n"
    )
    scanner = config_module.load(data_dir=str(tmp_path)).scanners.skill_scanner
    assert scanner.use_llm is False
    assert scanner.policy == "permissive"


def test_secure_client_v8_plaintext_virustotal_key_is_resolved(tmp_path, monkeypatch):
    from defenseclaw import config as config_module

    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    (tmp_path / "config.yaml").write_text(
        "config_version: 8\nenterprise: {profile: secure_client}\n"
        "scanners: {skill_scanner: {use_virustotal: true, virustotal_api_key: sample-key}}\n"
    )
    scanner = config_module.load(data_dir=str(tmp_path)).scanners.skill_scanner
    assert scanner.resolved_virustotal_api_key() == "sample-key"


def test_empty_plugin_first_party_list_survives_config_save(tmp_path, monkeypatch):
    from defenseclaw import config as config_module

    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    path = _config(tmp_path)
    cfg = config_module.load(data_dir=str(tmp_path))
    cfg.admission.plugin.first_party_allow_list = []
    cfg.save()
    assert yaml.safe_load(open(path, encoding="utf-8"))["admission"]["plugin"]["first_party_allow_list"] == []
    assert config_module.load(data_dir=str(tmp_path)).admission.plugin.first_party_allow_list == []


def test_empty_skill_first_party_list_survives_config_save(tmp_path, monkeypatch):
    from defenseclaw import config as config_module

    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    path = _config(tmp_path)
    cfg = config_module.load(data_dir=str(tmp_path))
    cfg.admission.skill.first_party_allow_list = []
    cfg.save()
    assert yaml.safe_load(open(path, encoding="utf-8"))["admission"]["skill"]["first_party_allow_list"] == []
    assert config_module.load(data_dir=str(tmp_path)).admission.skill.first_party_allow_list == []


def test_config_actor_uses_os_identity_when_environment_is_forged(monkeypatch):
    if os.name == "nt":
        expected = config_writer.current_actor().removeprefix("cli:")
    else:
        import pwd

        expected = pwd.getpwuid(os.geteuid()).pw_name
    monkeypatch.setenv("LOGNAME", "pretend")
    monkeypatch.setenv("USER", "pretend")
    assert config_writer.current_actor() == f"cli:{expected}"


def test_schema_length_error_names_the_fields_limit() -> None:
    # GAP-1040: the Python validator carries the schema's maxLength.
    from defenseclaw.observability.v8_config import V8ConfigError, load_validate_v8

    raw = ("config_version: 9\nobservability: {}\nopenshell:\n  admin:\n    request_access: " + "a" * 513 + "\n").encode()
    with pytest.raises(V8ConfigError) as caught:
        load_validate_v8(raw, source_name="config.yaml")
    assert caught.value.keyword == "maxLength"
    assert config_writer.plain_error(caught.value, value="a" * 513) == (
        "openshell.admin.request_access is longer than 512 characters (it has 513)"
    )


def test_a_write_over_the_legacy_default_keeps_what_it_decides(tmp_path, monkeypatch):
    """GAP-1488: the pre-1.0.4 default MCP compatibility (HIGH, MEDIUM, LOW
    warn) covers only an untouched preset. A write that decides an MCP
    severity, also with the preset's own value, compiles it as written; one
    it did not decide keeps its warn. internal/policy compiles the same
    admission blocks in Go (TestWritesOverTheLegacyDefaultCompileInGo)."""
    import json
    from pathlib import Path

    from defenseclaw.config import _merge_admission, default_config
    from defenseclaw.enforce.admission import action_blocks, compile_admission

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(config_writer, "_use_go_validator", lambda: False)
    # Not about managed devices: a test host with a machine-managed config
    # must not refuse these writes.
    monkeypatch.setattr(config_writer, "managed_refuses", lambda current, actor: False)
    fixture = json.loads(
        (Path(__file__).resolve().parents[2] / "testdata" / "admission_legacy_default_writes.json").read_text()
    )

    def verdicts(admission):
        cfg = default_config()
        cfg.admission = _merge_admission(admission)
        actions = compile_admission(cfg, "mcp").actions
        return {sev: "rejected" if action_blocks(actions[sev][0]) else "warning"
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    assert verdicts(fixture["legacy"]) == {"CRITICAL": "rejected", "HIGH": "warning", "MEDIUM": "warning", "LOW": "warning"}
    for index, case in enumerate(fixture["cases"]):
        folder = tmp_path / str(index)
        folder.mkdir()
        legacy = yaml.safe_dump({"admission": json.loads(json.dumps(fixture["legacy"]))}, sort_keys=False)
        path = _config(folder, legacy)
        changes = [Change(w[0], w[1]) if len(w) == 2 else Change(w[0], unset=True) for w in case["writes"]]
        config_writer.apply(changes, "cli:test", "test", path=path)
        written = yaml.safe_load(open(path, encoding="utf-8"))["admission"]
        assert written == case["admission"], case["name"]
        assert verdicts(written) == case["verdicts"], case["name"]


def _live_edit_over_the_legacy_default(folder, case, legacy_admission):
    """Run one ``fixture["live_edits"]`` case on a config.yaml holding the
    pre-1.0.4 default preset and return (written admission, Config)."""
    from click.testing import CliRunner
    from defenseclaw import config as config_module
    from defenseclaw.commands.cmd_policy import policy
    from defenseclaw.context import AppContext
    from defenseclaw.tui.services.setup_state import apply_config_field

    path = _config(folder, yaml.safe_dump({"admission": legacy_admission}, sort_keys=False))
    cfg = config_module.load(data_dir=str(folder))
    if "cli" in case:
        app = AppContext()
        app.cfg = cfg
        result = CliRunner().invoke(policy, [*case["cli"], "--no-reload"], obj=app, catch_exceptions=False)
        assert result.exit_code == 0, (case["name"], result.output)
    else:
        for key, value in case["tui"]:
            apply_config_field(cfg, key, value)
        cfg.save()
    with open(path, encoding="utf-8") as stream:
        return yaml.safe_load(stream)["admission"], cfg


def _chosen_old_default_shape(folder, case):
    """Run one ``fixture["chosen"]`` case and return (written admission,
    active policy name). *base* is the admission block before it (None: no
    admission); the case runs config_writer.apply *writes*, policy *cli*
    arguments, TUI Setup *tui* rows, or activates the policy file *activate*
    (repo relative) saved as the named policy ``mine``."""
    import json
    from pathlib import Path

    from click.testing import CliRunner
    from defenseclaw import config as config_module
    from defenseclaw import policy_catalog
    from defenseclaw.commands.cmd_policy import policy
    from defenseclaw.context import AppContext

    base = case["base"]
    if "writes" in case or "activate" in case:
        text = "" if base is None else yaml.safe_dump({"admission": json.loads(json.dumps(base))}, sort_keys=False)
        path = _config(folder, text)
    if "writes" in case:
        changes = [Change(w[0], w[1]) if len(w) == 2 else Change(w[0], unset=True) for w in case["writes"]]
        config_writer.apply(changes, "cli:test", "test", path=path)
    elif "activate" in case:
        policy_dir = folder / "policies"
        policy_dir.mkdir()
        text = (Path(__file__).resolve().parents[2] / case["activate"]).read_text(encoding="utf-8")
        (policy_dir / "mine.yaml").write_text(text.replace("name: default", "name: mine", 1), encoding="utf-8")
        app = AppContext()
        app.cfg = config_module.load(data_dir=str(folder))
        app.cfg.policy_dir = str(policy_dir)
        result = CliRunner().invoke(policy, ["activate", "mine", "--no-reload"], obj=app, catch_exceptions=False)
        assert result.exit_code == 0, (case["name"], result.output)
        loaded = config_module.load(data_dir=str(folder))
        with open(path, encoding="utf-8") as stream:
            return yaml.safe_load(stream)["admission"], policy_catalog.active_policy_name(str(policy_dir), loaded)
    else:
        return _live_edit_over_the_legacy_default(folder, case, json.loads(json.dumps(base)))[0], None
    with open(path, encoding="utf-8") as stream:
        return yaml.safe_load(stream)["admission"], None


def test_a_chosen_old_default_shape_compiles_as_written(tmp_path, monkeypatch):
    """GAP-1488, review round d: only an untouched 1.0.0-1.0.3 config holds
    the pre-1.0.4 default preset's MCP shape without having chosen it in this
    release. A block that a 1.0.4 command writes with that shape compiles as
    written, MCP HIGH, MEDIUM and LOW refused as on rel/1.0.4: ``policy
    activate`` of a named policy with the 1.0.3 default actions (on a config
    with no admission and over the upgraded preset; it stays the active
    policy), and a config, ``policy edit`` or TUI Setup write that turns
    another block into that shape. internal/policy compiles the same blocks
    in Go (TestWritesOverTheLegacyDefaultCompileInGo)."""
    import json
    from pathlib import Path

    from defenseclaw.config import _merge_admission, default_config
    from defenseclaw.enforce.admission import action_blocks, compile_admission

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(config_writer, "_use_go_validator", lambda: False)
    # Not about managed devices: a test host with a machine-managed config
    # must not refuse these writes.
    monkeypatch.setattr(config_writer, "managed_refuses", lambda current, actor: False)
    monkeypatch.setattr(config_writer, "machine_managed_standalone", lambda: False)
    fixture = json.loads(
        (Path(__file__).resolve().parents[2] / "testdata" / "admission_legacy_default_writes.json").read_text()
    )

    def verdicts(admission):
        cfg = default_config()
        cfg.admission = _merge_admission(admission)
        actions = compile_admission(cfg, "mcp").actions
        return {sev: "rejected" if action_blocks(actions[sev][0]) else "warning"
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    assert len(fixture["chosen"]) >= 6
    for index, case in enumerate(fixture["chosen"]):
        # A base other than the upgraded preset compiles unlike it.
        base = case["base"]
        assert base is None or base == fixture["legacy"] or verdicts(base) != verdicts(fixture["legacy"]), case["name"]
        folder = tmp_path / str(index)
        folder.mkdir()
        written, active = _chosen_old_default_shape(folder, case)
        assert written == case["admission"], case["name"]
        assert verdicts(written) == case["verdicts"], case["name"]
        if "activate" in case:
            assert active == "mine", case["name"]


def test_a_live_policy_edit_over_the_legacy_default_keeps_what_it_decides(tmp_path, monkeypatch):
    """GAP-1488, the write paths other than config_writer.apply: ``policy edit
    actions`` and ``policy edit scanner`` (and its --remove) and a TUI Setup
    admission row save through Config.save. Over the pre-1.0.4 default
    preset, the severity they decide compiles as written, also when the
    value equals the preset's (``policy edit actions --severity high --file
    quarantine``), and the MCP severities they leave keep their warn. The
    saved Config reads as the file it wrote. internal/policy compiles the
    same written blocks in Go (TestWritesOverTheLegacyDefaultCompileInGo)."""
    import json
    from pathlib import Path

    from defenseclaw.config import _merge_admission, default_config
    from defenseclaw.enforce.admission import action_blocks, compile_admission

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(config_writer, "_use_go_validator", lambda: False)
    # Not about managed devices: a test host with a machine-managed config
    # must not refuse these writes.
    monkeypatch.setattr(config_writer, "managed_refuses", lambda current, actor: False)
    monkeypatch.setattr(config_writer, "machine_managed_standalone", lambda: False)
    fixture = json.loads(
        (Path(__file__).resolve().parents[2] / "testdata" / "admission_legacy_default_writes.json").read_text()
    )

    def verdicts(cfg):
        actions = compile_admission(cfg, "mcp").actions
        return {sev: "rejected" if action_blocks(actions[sev][0]) else "warning"
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    def of(admission):
        cfg = default_config()
        cfg.admission = _merge_admission(admission)
        return cfg

    assert len(fixture["live_edits"]) >= 10
    for index, case in enumerate(fixture["live_edits"]):
        folder = tmp_path / str(index)
        folder.mkdir()
        written, cfg = _live_edit_over_the_legacy_default(folder, case, json.loads(json.dumps(fixture["legacy"])))
        assert written == case["admission"], case["name"]
        assert verdicts(of(written)) == case["verdicts"], case["name"]
        assert verdicts(cfg) == case["verdicts"], case["name"]


def test_every_policy_source_compiles_a_chosen_quarantine_as_written(tmp_path, monkeypatch):
    """GAP-1488, review round e: the one choke point. The Go and Python
    compilers build their verdict tables only from config.yaml (Go
    CompileAdmission callers: gateway startup load and reload, the watcher,
    the policy CLI; a managed bundle installs a config.yaml), and every
    DefenseClaw write of config.yaml commits through
    config_writer._keep_chosen_admission (write_with callers: apply,
    Config.save, write_config_yaml_secure, replace_document). Each source
    below runs through its real entry point, and the written block is
    compiled. A block any source chooses never compiles through the pre-1.0.4
    default MCP compatibility, so a chosen quarantine at any severity is
    never a warning. Only an untouched upgraded preset (startup load, an
    unrelated write, a whole-document writer that leaves admission alone, a
    restore) keeps it. The TUI bypass row and the whole-document writer rows
    fail before the choke point; the activation rows guard named policy
    activation."""
    import copy
    import json
    from pathlib import Path

    from click.testing import CliRunner
    from defenseclaw import config as config_module
    from defenseclaw.commands.cmd_policy import policy
    from defenseclaw.config import _merge_admission, default_config, write_config_yaml_secure
    from defenseclaw.context import AppContext
    from defenseclaw.enforce.admission import _legacy_balanced_default_mcp, action_blocks, compile_admission
    from defenseclaw.tui.services.setup_state import apply_config_field

    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setattr(config_writer, "_use_go_validator", lambda: False)
    # Not about managed devices: a test host with a machine-managed config
    # must not refuse these writes.
    monkeypatch.setattr(config_writer, "managed_refuses", lambda current, actor: False)
    monkeypatch.setattr(config_writer, "machine_managed_standalone", lambda: False)
    root = Path(__file__).resolve().parents[2]
    legacy = json.loads((root / "testdata" / "admission_legacy_default_writes.json").read_text())["legacy"]
    policy_1_0_3 = yaml.safe_load((root / "testdata" / "legacy_default_1_0_3.yaml").read_text(encoding="utf-8"))

    def variant(**defaults):
        block = copy.deepcopy(legacy)
        block["defaults"].update(defaults)
        return block

    no_bypass = variant(allow_list_bypass_scan=False)
    chosen_high = copy.deepcopy(legacy)
    chosen_high["mcp"]["actions"]["high"] = "warn"

    def verdicts(admission):
        cfg = default_config()
        cfg.admission = _merge_admission(admission)
        actions = compile_admission(cfg, "mcp").actions
        return "".join("R" if action_blocks(actions[sev][0]) else "w" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))

    def writes(*changes):
        def run(folder, path):
            config_writer.apply(
                [Change(c[0], c[1]) if len(c) == 2 else Change(c[0], unset=True) for c in changes],
                "cli:test", "test", path=path,
            )
        return run

    def policy_cli(*args, mine=None):
        def run(folder, path):
            app = AppContext()
            app.cfg = config_module.load(data_dir=str(folder))
            if mine is not None:
                policy_dir = folder / "policies"
                policy_dir.mkdir()
                data = copy.deepcopy(policy_1_0_3)
                data["name"] = "mine"
                mine(data)
                (policy_dir / "mine.yaml").write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                app.cfg.policy_dir = str(policy_dir)
            result = CliRunner().invoke(policy, [*args, "--no-reload"], obj=app, catch_exceptions=False)
            assert result.exit_code == 0, result.output
        return run

    def tui(*rows):
        def run(folder, path):
            cfg = config_module.load(data_dir=str(folder))
            for key, value in rows:
                apply_config_field(cfg, key, value)
            cfg.save()
        return run

    def whole_document(edit):
        def run(folder, path):
            with open(path, encoding="utf-8") as stream:
                document = yaml.safe_load(stream)
            edit(document["admission"])
            write_config_yaml_secure(path, document)
        return run

    def restore(admission):
        def run(folder, path):
            other = folder / "snapshot"
            other.mkdir()
            raw = Path(_config(other, yaml.safe_dump({"admission": admission}, sort_keys=False))).read_bytes()
            config_writer.replace_document(raw, "cli:test", "setup rollback", path=path)
        return run

    def keep(data):
        return None

    def no_mcp_overrides(data):
        data["scanner_overrides"].pop("mcp")

    # (source, admission before, run, MCP CRITICAL/HIGH/MEDIUM/LOW, chosen)
    sources = [
        ("gateway startup load or reload of the untouched 1.0.3 preset", legacy, None, "Rwww", False),
        ("config set of an unrelated key", legacy, writes(("watch.rescan_interval_min", 45)), "Rwww", False),
        ("config set admission.defaults.actions.high quarantine", legacy,
         writes(("admission.defaults.actions.high", "quarantine")), "RRww", True),
        ("config unset admission.mcp.actions.high", chosen_high, writes(("admission.mcp.actions.high",)), "RRRR", True),
        ("config set admission.defaults.allow_list_bypass_scan true", no_bypass,
         writes(("admission.defaults.allow_list_bypass_scan", True)), "RRRR", True),
        ("policy edit actions --severity high --file quarantine", legacy,
         policy_cli("edit", "actions", "--severity", "high", "--file", "quarantine"), "RRww", True),
        ("policy edit scanner --type mcp --severity medium --file quarantine", legacy,
         policy_cli("edit", "scanner", "--type", "mcp", "--severity", "medium", "--file", "quarantine"), "RwRw", True),
        ("policy activate of a named policy with the 1.0.3 default actions, over the 1.0.3 preset", legacy,
         policy_cli("activate", "mine", mine=keep), "RRRR", True),
        ("policy activate of a named policy with the 1.0.3 default actions, on no admission", None,
         policy_cli("activate", "mine", mine=keep), "RRRR", True),
        ("policy activate of a named policy whose MCP inherits the defaults, over the 1.0.3 preset", legacy,
         policy_cli("activate", "mine", mine=no_mcp_overrides), "RRww", True),
        ("TUI Setup admission.mcp.actions.high quarantine", legacy,
         tui(("admission.mcp.actions.high", "quarantine")), "RRww", True),
        ("TUI Setup admission.defaults.allow_list_bypass_scan on", no_bypass,
         tui(("admission.defaults.allow_list_bypass_scan", "true")), "RRRR", True),
        ("TUI Setup admission.defaults.allow_list_bypass_scan off", legacy,
         tui(("admission.defaults.allow_list_bypass_scan", "false")), "Rwww", True),
        ("whole-document writer that turns the bypass on", no_bypass,
         whole_document(lambda adm: adm["defaults"].update(allow_list_bypass_scan=True)), "RRRR", True),
        ("whole-document writer that leaves admission alone", legacy, whole_document(lambda adm: None), "Rwww", False),
        ("restore (setup rollback) of the untouched 1.0.3 preset", chosen_high, restore(legacy), "Rwww", False),
    ]
    failures = []
    for index, (name, base, run, expected, chosen) in enumerate(sources):
        folder = tmp_path / str(index)
        folder.mkdir()
        path = _config(folder, "" if base is None else yaml.safe_dump({"admission": copy.deepcopy(base)}, sort_keys=False))
        if run is not None:
            run(folder, path)
        with open(path, encoding="utf-8") as stream:
            written = yaml.safe_load(stream).get("admission")
        compat = _legacy_balanced_default_mcp(_merge_admission(written))
        got = verdicts(written)
        if got != expected or compat == chosen or (not chosen and written != legacy):
            failures.append(f"{name}: MCP {got}, expected {expected}; compatibility {'on' if compat else 'off'}")
    assert not failures, "\n".join(failures)


@pytest.mark.parametrize("lane", ["secret_flow"])
@pytest.mark.parametrize("value", ["on", "ON", " On "])
def test_shadow_only_cascade_lane_refusal_says_on_is_not_available(tmp_path, monkeypatch, lane, value):
    # GAP-0546: `config set guardrail.cascade.lanes.secret_flow on` said only "not in the expected
    # format"; the gateway says "not available". The CLI names the same reason.
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    before = (tmp_path / "config.yaml").read_bytes()
    key = f"guardrail.cascade.lanes.{lane}"
    with pytest.raises(V8ConfigError) as refused:
        config_writer.apply([Change(key, value)], "cli:test", "t", path=path)
    message = config_writer.plain_error(refused.value, value=value)
    assert message.startswith(key)
    assert "is not available:" in message
    assert "1.0.1" not in message  # no hard-coded release in the text
    assert "off, shadow" in message
    assert "expected format" not in message
    assert (tmp_path / "config.yaml").read_bytes() == before

    config_writer.apply([Change(key, "shadow")], "cli:test", "t", path=path)


@pytest.mark.parametrize("lane", ["effects", "secret_flow", "nonshell"])
def test_cascade_lane_refusal_of_a_garbage_value_lists_the_allowed_values(tmp_path, monkeypatch, lane):
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    key = f"guardrail.cascade.lanes.{lane}"
    with pytest.raises(V8ConfigError) as refused:
        config_writer.apply([Change(key, "garbage")], "cli:test", "t", path=path)
    message = config_writer.plain_error(refused.value, value="garbage")
    assert message.startswith(f"{key} must be one of ")
    assert "expected format" not in message
    assert ("on, shadow, off" in message) == (lane != "secret_flow")


def test_effects_cascade_lane_takes_on(tmp_path, monkeypatch):
    # DET111: the effects lane ships on (raise-only); config set takes on, shadow and off.
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    for value in ("on", "shadow", "off"):
        config_writer.apply([Change("guardrail.cascade.lanes.effects", value)], "cli:test", "t", path=path)


@pytest.mark.parametrize("value", ["http://127.0.0.1:8765/defenseclaw", "mirror.example.com/dc", "ftp://mirror.example/dc"])
def test_update_source_refusal_asks_for_an_https_url(tmp_path, monkeypatch, value):
    # GAP-1065: the refusal said only "not in the expected format". https:// stays accepted.
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    path = _config(tmp_path)
    before = (tmp_path / "config.yaml").read_bytes()
    with pytest.raises(V8ConfigError) as refused:
        config_writer.apply([Change("update.source", value)], "cli:test", "t", path=path)
    message = config_writer.plain_error(refused.value, value=value)
    assert message.startswith("update.source must be an https:// URL")
    assert "https://mirror.example.com/defenseclaw" in message
    assert (tmp_path / "config.yaml").read_bytes() == before

    config_writer.apply([Change("update.source", "https://mirror.example.com/defenseclaw")], "cli:test", "t", path=path)
