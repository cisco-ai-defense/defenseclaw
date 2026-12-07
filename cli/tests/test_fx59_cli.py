"""FX59-CLI: CLI wording, exit codes and leftovers (GAP-2339 .. GAP-2406)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import click
import pytest
from click.testing import CliRunner

ROOT = Path(__file__).resolve().parents[2]


# GAP-2339 -----------------------------------------------------------------
def _absent_discovery(key: str) -> SimpleNamespace:
    signal = SimpleNamespace(installed=False, binary_path="", error="", version="")
    return SimpleNamespace(agents={key: signal})


def test_downgrade_record_for_an_absent_agent_says_it_is_not_installed() -> None:
    from defenseclaw import bootstrap

    record = bootstrap._action_downgrade_record("claudecode", _absent_discovery("claudecode"))
    assert record["not_installed"] is True
    assert "not installed" in record["reason"]
    assert "hook contract" not in record["reason"]
    # The install comes before the setup rerun.
    assert record["next_command"].startswith("install ")
    assert record["next_command"].endswith("defenseclaw setup claudecode --mode action")


def test_downgrade_record_for_an_installed_unknown_version_is_unchanged() -> None:
    from defenseclaw import bootstrap

    signal = SimpleNamespace(installed=True, binary_path="/usr/bin/claude", error="", version="")
    record = bootstrap._action_downgrade_record("claudecode", SimpleNamespace(agents={"claudecode": signal}))
    assert "not_installed" not in record
    assert record["next_command"] == "defenseclaw setup claudecode --mode action"


def test_downgrade_echo_does_not_suggest_the_drift_variable_for_an_absent_agent() -> None:
    from defenseclaw.bootstrap import _action_downgrade_record
    from defenseclaw.commands.cmd_init import _action_downgrade_echo

    absent = _action_downgrade_record("claudecode", _absent_discovery("claudecode"))
    text = _action_downgrade_echo("claudecode", absent)
    assert "not installed" in text and "DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT" not in text
    drifted = {"reason": "installed version 9 is not covered", "next_command": "x"}
    assert "DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1" in _action_downgrade_echo("claudecode", drifted)


# GAP-2341, GAP-2380 -------------------------------------------------------
def test_config_validate_of_a_missing_file_exits_nonzero(tmp_path: Path) -> None:
    from defenseclaw.commands import cmd_config

    missing = tmp_path / "config.yaml"
    with mock.patch.object(cmd_config.config_module, "config_path", return_value=missing):
        full = CliRunner().invoke(cmd_config.config_cmd, ["validate"])
        quiet = CliRunner().invoke(cmd_config.config_cmd, ["validate", "--quiet"])
    assert full.exit_code == 1
    assert "does not exist yet" in full.output and "config is valid" not in full.output
    assert quiet.exit_code == 1 and quiet.output == ""


def test_config_set_on_an_uninitialized_account_changes_nothing(tmp_path: Path) -> None:
    from defenseclaw.commands import cmd_config

    missing = tmp_path / "home" / "config.yaml"
    with (
        mock.patch.object(cmd_config.config_module, "config_path", return_value=missing),
        mock.patch.object(cmd_config.config_module, "default_data_path", return_value=missing.parent),
        mock.patch("defenseclaw.config_writer.machine_managed_standalone", return_value=False),
        mock.patch("defenseclaw.config_writer.apply", side_effect=AssertionError("the writer must not run")),
    ):
        result = CliRunner().invoke(cmd_config.config_cmd, ["set", "guardrail.mode", "observe"])
    assert result.exit_code == 1
    assert "not initialized" in result.output and "defenseclaw init" in result.output
    assert not (tmp_path / "home").exists()


# GAP-2344 -----------------------------------------------------------------
def test_installer_prints_the_path_step_before_next_commands() -> None:
    text = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    call = text.index('ensure_path_hint\nif [[ -z "${PREV_VERSION}" ]]; then\n    first_install_extras')
    assert call < text.index("\n    first_install_extras\n")
    assert text.count("\nensure_path_hint\n") == 1


# GAP-2348 -----------------------------------------------------------------
def test_doctor_missing_scanner_row_names_the_fix() -> None:
    from defenseclaw.commands import cmd_doctor

    calls: list[tuple] = []
    with (
        mock.patch.object(cmd_doctor, "resolve_scanner_binary", return_value=""),
        mock.patch.object(cmd_doctor, "_emit", side_effect=lambda *a, **k: calls.append((a, k))),
    ):
        cmd_doctor._check_skill_scanner_launcher(SimpleNamespace(), SimpleNamespace(), None)
    (args, kwargs), = calls
    assert args[0] == "fail" and "not found" in args[2]
    assert kwargs["remediation"].strip() == cmd_doctor._scanner_repair_hint().strip() != ""


# GAP-2353 -----------------------------------------------------------------
def test_route_only_enable_after_models_add_says_to_run_routing_enable() -> None:
    from defenseclaw import routing_route_only as ro

    cfg = SimpleNamespace(
        deployment_mode="",
        routing=SimpleNamespace(enabled=False, models=[object()], route_only={}),
    )
    with pytest.raises(ro.RouteOnlyError) as off:
        ro.enable(cfg, "claudecode")
    assert "routing enable" in str(off.value)
    cfg.routing.models = []
    with pytest.raises(ro.RouteOnlyError) as none:
        ro.enable(cfg, "claudecode")
    assert "routing models add" in str(none.value)


# GAP-2357 -----------------------------------------------------------------
def test_init_rerun_names_the_configured_connector() -> None:
    from defenseclaw import bootstrap

    cfg = SimpleNamespace(active_connectors=lambda: ["claudecode"])
    assert "claudecode" in bootstrap._kept_connectors_note(cfg)
    assert "claudecode" in bootstrap._connector_readiness(cfg, "none").detail
    assert bootstrap._kept_connectors_note(SimpleNamespace(active_connectors=lambda: [])) == ""


# GAP-2363 -----------------------------------------------------------------
def test_judge_without_model_or_key_gets_a_setup_warning(tmp_path: Path, monkeypatch) -> None:
    from defenseclaw.commands import cmd_setup

    monkeypatch.delenv("DEFENSECLAW_LLM_KEY", raising=False)
    cfg = SimpleNamespace(data_dir=str(tmp_path))
    bare = SimpleNamespace(
        model="", api_key_env="", needs_api_key=lambda: True, resolved_api_key=lambda: ""
    )
    warning = cmd_setup._judge_unconfigured_warning(cfg, bare)
    assert "has no model and no API key" in warning and "defenseclaw setup llm" in warning
    ready = SimpleNamespace(
        model="m", api_key_env="K", needs_api_key=lambda: True, resolved_api_key=lambda: "secret"
    )
    assert cmd_setup._judge_unconfigured_warning(cfg, ready) == ""
    local = SimpleNamespace(model="m", api_key_env="", needs_api_key=lambda: False, resolved_api_key=lambda: "")
    assert cmd_setup._judge_unconfigured_warning(cfg, local) == ""


# GAP-2369 -----------------------------------------------------------------
def test_registry_scan_failure_carries_the_cause() -> None:
    from defenseclaw.commands import cmd_registry

    class Skill:
        @staticmethod
        def _scan_from_http(*_a, **_k):
            click.echo("error: sha256 mismatch for skill archive", err=True)
            raise SystemExit(1)

    with pytest.raises(RuntimeError) as err:
        cmd_registry._scan_skill_via_http(Skill, SimpleNamespace(), "https://example.invalid/s.tgz")
    assert str(err.value) == "skill scan failed for https://example.invalid/s.tgz: sha256 mismatch for skill archive"


def test_registry_scan_success_keeps_what_the_helper_printed(capsys) -> None:
    from defenseclaw.commands import cmd_registry

    class Skill:
        @staticmethod
        def _scan_from_http(*_a, **_k):
            click.echo("note", err=True)
            return "result"

    assert cmd_registry._scan_skill_via_http(Skill, SimpleNamespace(), "https://example.invalid/s.tgz") == "result"
    assert "note" in capsys.readouterr().err


# GAP-2373 -----------------------------------------------------------------
@pytest.mark.parametrize("verb", ["start", "stop", "restart"])
def test_gateway_verbs_point_at_the_gateway_command(verb: str) -> None:
    from defenseclaw.main import cli

    result = CliRunner().invoke(cli, [verb])
    assert result.exit_code == 2
    assert f"defenseclaw-gateway {verb}" in result.output
    assert "Did you mean" not in result.output


# GAP-2377 -----------------------------------------------------------------
def test_setup_opencode_with_the_agent_absent_refuses_before_changing_anything() -> None:
    from defenseclaw.commands import cmd_setup

    scope: dict = {}
    absent = _absent_discovery("opencode")
    refused = cmd_setup._check_connector_version_supported_for_setup(
        "opencode", mode="observe", emit=False, _discovery=absent, _refusal_scope=scope, _allow_prompt=False
    )
    assert refused is False and scope
    # The refusal says why OpenCode differs from the other agents: its hook
    # contract is chosen by the installed version.
    reason = " ".join(scope["reason"].split())
    assert "setup stopped and changed nothing" in reason
    assert "OpenCode's hook contract is chosen by its installed version" in reason
    assert "install OpenCode first" in reason and reason.endswith("defenseclaw setup opencode")
    other = cmd_setup._check_connector_version_supported_for_setup(
        "cursor", mode="observe", emit=False, _discovery=_absent_discovery("cursor"), _allow_prompt=False
    )
    assert other is True

