# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""defenseclaw routing: config.yaml writes through the shared writer, managed refusal, gateway reads."""

from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from click.testing import CliRunner
from defenseclaw.commands import cmd_routing
from defenseclaw.gateway import RoutingAPIError
from defenseclaw.tokenomics_seed import load_default_pricing

BODY = """config_version: 9
routing:
  enabled: false
  models:
    - name: fast
      provider: openai
      model: gpt-4.1-mini
    - name: local
      provider: vllm
      model: qwen-local
"""


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    (tmp_path / "config.yaml").write_text(BODY)
    monkeypatch.setattr(cmd_routing, "_health_routing", lambda app: {"state": "running"})
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (None, "the gateway is not running"))
    return tmp_path


def run(*args: str):
    with patch("defenseclaw.gateway.local_policy_digest", return_value=None):
        return CliRunner().invoke(cmd_routing.routing_cmd, list(args), catch_exceptions=False)


def written(home: Path) -> dict:
    return yaml.safe_load((home / "config.yaml").read_text())


def test_models_add_list_and_duplicate(home: Path) -> None:
    result = run("models", "add", "coder", "--provider", "anthropic", "--model", "claude-sonnet-5-5", "--api", "messages")
    assert result.exit_code == 0, result.output
    models = written(home)["routing"]["models"]
    assert models[-1] == {"name": "coder", "provider": "anthropic", "model": "claude-sonnet-5-5", "apis": ["messages"]}
    listed = json.loads(run("models", "list", "--json").output)
    assert [m["name"] for m in listed] == ["fast", "local", "coder"]
    again = run("models", "add", "coder", "--provider", "anthropic", "--model", "x")
    assert again.exit_code != 0 and "already has coder" in again.output


def test_rules_add_move_remove(home: Path) -> None:
    assert run("rules", "add", "local-high", "--severity-at-least", "high", "--allow", "local", "--default", "local").exit_code == 0
    assert run("rules", "add", "ctr", "--groups", "DCLAB\\contractors", "--deny", "--message", "No cloud.", "--at", "1").exit_code == 0
    rules = written(home)["routing"]["admin"]["rules"]
    assert [r["id"] for r in rules] == ["ctr", "local-high"]
    assert rules[0] == {"id": "ctr", "match": {"groups": ["DCLAB\\contractors"]}, "action": "deny", "message": "No cloud."}
    assert rules[1]["match"] == {"severity_at_least": "HIGH"}
    assert run("rules", "move", "ctr", "--to", "2").exit_code == 0
    assert [r["id"] for r in written(home)["routing"]["admin"]["rules"]] == ["local-high", "ctr"]
    listed = json.loads(run("rules", "list", "--json").output)
    assert any("deny is reported, not enforced" in note for note in listed["lint"])
    assert run("rules", "remove", "ctr").exit_code == 0
    assert run("rules", "remove", "local-high").exit_code == 0
    assert "admin" not in written(home)["routing"] or "rules" not in written(home)["routing"]["admin"]


def test_rules_add_refuses_contradictions_before_writing(home: Path) -> None:
    before = (home / "config.yaml").read_bytes()
    deny_allow = run("rules", "add", "x", "--groups", "g", "--deny", "--allow", "fast")
    assert deny_allow.exit_code == 2 and "--deny refuses" in deny_allow.output
    no_match = run("rules", "add", "x", "--allow", "fast")
    assert no_match.exit_code == 2 and "name what the rule matches" in no_match.output
    assert (home / "config.yaml").read_bytes() == before


def test_validation_refusal_leaves_the_file(home: Path) -> None:
    before = (home / "config.yaml").read_bytes()
    bad = run("budgets", "add", "b", "--scope", "user", "--subject", "*", "--period", "day", "--limit-usd", "5", "--on-exceed", "block")
    assert bad.exit_code != 0 and "config.yaml was not changed" in bad.output
    assert (home / "config.yaml").read_bytes() == before


def test_budgets_add_and_list(home: Path, monkeypatch) -> None:
    ok = run("budgets", "add", "daily", "--scope", "user", "--subject", "*", "--period", "day", "--limit-usd", "20", "--on-exceed", "downgrade:local")
    assert ok.exit_code == 0, ok.output
    assert written(home)["routing"]["admin"]["budgets"] == [
        {"id": "daily", "scope": "user", "subject": "*", "period": "day", "limit_usd": 20.0, "on_exceed": "downgrade:local"}
    ]
    live = {"budgets": [{"id": "daily", "spent_usd": 12.5, "resets_at": "2026-11-19T00:00:00Z", "exceeded": False}]}
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (live, ""))
    out = run("budgets", "list")
    assert "12.50/20.0 USD per day" in out.output and "resets 2026-11-19" in out.output


def test_managed_device_refuses_writes_with_the_reason(home: Path, monkeypatch) -> None:
    monkeypatch.setattr(cmd_routing.config_writer, "machine_managed_standalone", lambda: True)
    monkeypatch.setattr("defenseclaw.enforce.asset_lists.audit_managed_config_refusal", lambda *a: None)
    before = (home / "config.yaml").read_bytes()
    for args in (["rules", "add", "r", "--groups", "g", "--allow", "fast"], ["models", "set-default", "fast"],
                 ["budgets", "remove", "x"], ["enable"], ["pricing", "set", "openai/gpt", "--input", "1", "--output", "2"],
                 ["enable", "--connector", "claudecode"], ["disable", "--connector", "claudecode"]):
        result = CliRunner().invoke(cmd_routing.routing_cmd, args)
        assert result.exit_code == 3, (args, result.output)
        assert "set by your administrator" in result.output
    assert (home / "config.yaml").read_bytes() == before


def test_locked_default_alias_is_refused(home: Path) -> None:
    (home / "config.yaml").write_text(BODY + "  admin:\n    locked: [default_alias]\n")
    result = run("models", "set-default", "fast")
    assert result.exit_code != 0 and "locked by routing.admin.locked" in result.output


def test_pricing_set_bumps_the_version(home: Path) -> None:
    assert run("pricing", "set", "openai/gpt-4.1-mini", "--input", "0.4", "--output", "1.6").exit_code in (0, 1)
    assert cmd_routing._next_version("", dt.date(2026, 11, 12)) == "2026-11-12.1"
    assert cmd_routing._next_version("2026-11-12.3", dt.date(2026, 11, 12)) == "2026-11-12.4"
    assert cmd_routing._next_version("2026-11-11.3", dt.date(2026, 11, 12)) == "2026-11-12.1"


def test_pricing_set_keeps_the_seeded_long_context_tier(home: Path) -> None:
    pricing = load_default_pricing()
    config = written(home)
    config["observability"] = {"pricing": pricing}
    (home / "config.yaml").write_text(yaml.safe_dump(config))
    provider, model = "anthropic", "claude-haiku-5-5*"
    seeded = next(p for p in pricing["models"] if (p["provider"], p["model"]) == (provider, model))
    result = run("pricing", "set", f"{provider}/{model}", "--input", "0.2", "--output", "0.8")
    assert result.exit_code == 0, result.output
    models = written(home)["observability"]["pricing"]["models"]
    assert [p for p in models if (p["provider"], p["model"]) == (provider, model)] == [
        {"provider": provider, "model": model, "input_per_mtok": 0.2,
         "output_per_mtok": 0.8, "long_context": seeded["long_context"]}
    ]


@pytest.mark.parametrize("command", ["show", "list"])
def test_pricing_listing_displays_the_seeded_long_context_tier(home: Path, command: str) -> None:
    pricing = load_default_pricing()
    config = written(home)
    config["observability"] = {"pricing": pricing}
    (home / "config.yaml").write_text(yaml.safe_dump(config))
    result = run("pricing", command)
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    for provider in ("anthropic", "bedrock"):
        index = next(i for i, line in enumerate(lines) if f"{provider}/claude-haiku-5-5*" in line)
        assert "Long context (>100,000 input tokens): in 0.5  out 2.5  cache read 0.05  cache write 0.625" in lines[index + 1]
    assert sum("Long context" in line for line in lines) == 2
    assert json.loads(run("pricing", command, "--json").output) == pricing


def test_status_json_reports_budget_and_off_warnings(home: Path, monkeypatch) -> None:
    (home / "config.yaml").write_text(BODY + "  admin:\n    rules:\n      - {id: r, match: {connectors: [codex]}, allow: [fast]}\n")
    effective = {"allowed_aliases": ["fast"], "recent": [], "budgets": [
        {"id": "daily", "period": "day", "on_exceed": "warn", "resets_at": "2026-11-19T00:00:00Z", "exceeded": True}]}
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (effective, ""))
    data = json.loads(run("status", "--json").output)
    assert data["enabled"] is False and data["classifier"] == "vllm_sr" and data["rules"] == 1
    assert [m["alias"] for m in data["models"]] == ["fast", "local"]
    assert any("routing is off" in w for w in data["warnings"])
    assert any("budget daily is used up" in w for w in data["warnings"])


def test_test_and_explain_show_the_gateway_answer(home: Path, monkeypatch) -> None:
    answer = {"category": "code", "confidence": 1.0, "candidate_alias": "coder", "filtered_by": "admin", "rule_ids": ["local-high"],
              "outcome": "applied", "selected_alias": "local", "selected_model": "qwen-local", "estimated_cost_usd": 0.0012}
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (answer, ""))
    out = run("test", "write a parser").output
    assert "Candidate:  coder" in out and "-> local (qwen-local)" in out and "Est. cost:  0.0012 USD" in out
    monkeypatch.setattr(cmd_routing, "_ask_gateway",
                        lambda app, method, path, **kw: (None, RoutingAPIError(404, "").plain()))
    missing = CliRunner().invoke(cmd_routing.routing_cmd, ["explain", "req-1"])
    assert missing.exit_code == 1 and "not in its recent decisions" in missing.output
    assert CliRunner().invoke(cmd_routing.routing_cmd, ["test", "x" * 9000]).exit_code == 2


def test_enable_needs_a_model(home: Path) -> None:
    (home / "config.yaml").write_text("config_version: 9\n")
    result = run("enable")
    assert result.exit_code != 0 and "needs at least one model" in result.output


def test_enable_names_the_default_classifier_and_warns_when_docker_is_down(home: Path, monkeypatch) -> None:
    monkeypatch.setattr(cmd_routing, "_docker_problem", lambda: "Docker daemon is not reachable. Start Docker Desktop and retry")
    result = run("enable")
    assert result.exit_code == 0, result.output
    assert written(home)["routing"]["enabled"] is True and "classifier" not in written(home)["routing"]
    assert "Classifier: vllm_sr (the default" in result.output
    assert "Docker" in result.output and "defenseclaw routing setup --classifier rules" in result.output


def test_enable_does_not_check_docker_for_rules_or_a_remote_router(home: Path, monkeypatch) -> None:
    def no_docker():
        raise AssertionError("Docker must not be checked")

    monkeypatch.setattr(cmd_routing, "_docker_problem", no_docker)
    (home / "config.yaml").write_text(BODY + "  classifier: rules\n")
    result = run("enable")
    assert result.exit_code == 0, result.output
    assert "Classifier: rules" in result.output and "Docker" not in result.output
    (home / "config.yaml").write_text(BODY + "  remote:\n    endpoint: http://router.example:8080\n")
    assert run("enable").exit_code == 0


def test_enable_with_docker_up_has_no_warning(home: Path, monkeypatch) -> None:
    monkeypatch.setattr(cmd_routing, "_docker_problem", lambda: "")
    result = run("enable")
    assert result.exit_code == 0, result.output
    assert "Classifier: vllm_sr" in result.output and "needs Docker" not in result.output


def test_routing_test_names_the_gateway_startup_cause(home: Path, monkeypatch) -> None:
    off = "routing is off for the configuration the gateway runs"
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (None, off))
    monkeypatch.setattr(
        cmd_routing,
        "_health_routing",
        lambda app: {"state": "error", "last_error": "routing: Docker is required but not running"},
    )
    result = run("test", "hi")
    assert result.exit_code == 1
    assert off in result.output and "Docker is required but not running" in result.output
    assert "defenseclaw routing setup --classifier rules" in result.output
    # No reported cause: the plain error stays as it was.
    monkeypatch.setattr(cmd_routing, "_health_routing", lambda app: {"state": "running"})
    plain = run("test", "hi")
    assert plain.exit_code == 1 and "The gateway reports" not in plain.output


def _setup_clock(monkeypatch) -> list[float]:
    slept: list[float] = []
    now = [0.0]

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    monkeypatch.setattr("time.monotonic", lambda: now[0])
    monkeypatch.setattr("time.sleep", sleep)
    return slept


def test_setup_waits_for_the_gateway_to_apply_the_change_then_tests(home: Path, monkeypatch) -> None:
    """GAP-0756: the test ran before the gateway reloaded and said routing is off."""
    slept = _setup_clock(monkeypatch)
    answers = iter(
        [(None, "routing is off for the configuration the gateway runs")] * 3
        + [({"selected_alias": "fast"}, "")]
    )
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: next(answers))
    result = run("setup", "--yes", "--classifier", "rules", "--model", "fast=openai/gpt-4.1-mini")
    assert result.exit_code == 0, result.output
    assert "Test: a coding prompt goes to fast." in result.output and "Test skipped" not in result.output
    assert len(slept) == 3


def test_setup_wait_is_bounded_and_says_the_gateway_has_not_applied_it(home: Path, monkeypatch) -> None:
    slept = _setup_clock(monkeypatch)
    off = "routing is off for the configuration the gateway runs"
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (None, off))
    result = run("setup", "--yes", "--classifier", "rules", "--model", "fast=openai/gpt-4.1-mini")
    assert result.exit_code == 0, result.output
    assert "Test skipped: the gateway has not applied the change yet" in result.output
    assert "defenseclaw-gateway restart" in result.output
    assert sum(slept) <= cmd_routing.SETUP_TEST_WAIT_SECONDS + 1


def test_setup_route_waits_until_the_test_names_the_new_alias(home: Path, monkeypatch) -> None:
    """GAP-1100, GAP-1102: the Test line named the alias the gateway still ran from before --route."""
    slept = _setup_clock(monkeypatch)
    answers = iter([({"selected_alias": "local", "candidate_alias": "local"}, "")] * 2 + [({"selected_alias": "fast", "candidate_alias": "fast"}, "")])
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: next(answers))
    result = run("setup", "--yes", "--classifier", "rules", "--route", "coding=fast")
    assert result.exit_code == 0, result.output
    assert "Test: a coding prompt goes to fast." in result.output and "local" not in result.output
    assert len(slept) == 2


def test_setup_route_never_prints_the_previous_alias_when_the_gateway_does_not_reload(home: Path, monkeypatch) -> None:
    slept = _setup_clock(monkeypatch)
    old = ({"selected_alias": "local", "candidate_alias": "local"}, "")
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: old)
    result = run("setup", "--yes", "--classifier", "rules", "--route", "coding=fast")
    assert result.exit_code == 0, result.output
    assert "Test: a coding prompt goes to" not in result.output
    assert "Test skipped: the gateway still routes a coding prompt to local, not fast" in result.output
    assert sum(slept) <= cmd_routing.SETUP_TEST_WAIT_SECONDS + 1


def test_setup_route_prints_an_answer_that_names_no_alias(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed classifier or a filtered default names no alias: that is the outcome, not a stale configuration."""
    slept = _setup_clock(monkeypatch)
    answer = ({"selected_alias": "", "candidate_alias": "", "outcome": "fallback", "failure": "upstream_status"}, "")
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: answer)
    result = run("setup", "--yes", "--classifier", "rules", "--route", "coding=fast")
    assert "Test: a coding prompt goes to fallback." in result.output and slept == []


def test_setup_route_accepts_a_candidate_the_filters_removed(home: Path, monkeypatch) -> None:
    """The coding route is applied when the gateway names it as the candidate, even if a filter kept it from serving."""
    slept = _setup_clock(monkeypatch)
    answer = ({"selected_alias": "", "candidate_alias": "fast", "outcome": "fallback"}, "")
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: answer)
    result = run("setup", "--yes", "--classifier", "rules", "--route", "coding=fast")
    assert "Test: a coding prompt goes to fallback." in result.output and slept == []


def test_setup_does_not_wait_for_a_stopped_gateway_or_a_reported_cause(home: Path, monkeypatch) -> None:
    slept = _setup_clock(monkeypatch)
    # The default fixture gateway is down: one try, no wait.
    result = run("setup", "--yes", "--classifier", "rules", "--model", "fast=openai/gpt-4.1-mini")
    assert "Test skipped: the gateway is not running" in result.output and slept == []
    # The gateway says why routing cannot start: no wait, the cause is named.
    off = "routing is off for the configuration the gateway runs"
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (None, off))
    monkeypatch.setattr(
        cmd_routing, "_health_routing",
        lambda app: {"state": "error", "last_error": "routing: Docker is required but not running"},
    )
    result = run("setup", "--yes", "--classifier", "vllm_sr", "--model", "fast=openai/gpt-4.1-mini")
    assert slept == []
    assert "Docker is required but not running" in result.output and "routing setup --classifier rules" in result.output


def test_status_warns_with_the_gateway_startup_cause(home: Path, monkeypatch) -> None:
    (home / "config.yaml").write_text(BODY.replace("enabled: false", "enabled: true"))
    monkeypatch.setattr(
        cmd_routing,
        "_health_routing",
        lambda app: {"state": "error", "last_error": "routing: Docker is required but not running"},
    )
    data = json.loads(run("status", "--json").output)
    assert any("could not start it: routing: Docker is required" in w for w in data["warnings"])


FAILING = {
    "alias_failures": [
        {"alias": "dead", "count": 3, "cause": "http_503", "connector": "codex", "last_at": "2026-11-17T08:01:02Z"},
        {"alias": "gone", "count": 1, "cause": "unreachable", "last_at": "2026-11-17T08:02:03Z"},
    ]
}


def test_status_warns_about_an_alias_whose_calls_the_original_model_served(home: Path, monkeypatch) -> None:
    """GAP-1099, GAP-1101: a dead alias endpoint fell back silently."""
    (home / "config.yaml").write_text(BODY.replace("enabled: false", "enabled: true"))
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: ({"recent": [], **FAILING}, ""))
    data = json.loads(run("status", "--json").output)
    dead = [w for w in data["warnings"] if w.startswith("alias dead failed 3 times")]
    gone = [w for w in data["warnings"] if w.startswith("alias gone failed 1 time ")]
    assert dead and "HTTP 503" in dead[0] and "08:01:02 UTC" in dead[0] and "original model served" in dead[0]
    assert gone and "the endpoint did not answer" in gone[0]
    assert "alias dead failed" in run("status").output
    # A gateway that lists none says nothing.
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: ({"recent": [], "alias_failures": []}, ""))
    assert not any("failed" in w for w in json.loads(run("status", "--json").output)["warnings"])


def test_doctor_alias_rows_name_each_failing_alias(monkeypatch) -> None:
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (dict(FAILING), ""))
    rows = cmd_routing.doctor_alias_rows(object())
    assert [status for status, _ in rows] == ["warn", "warn"]
    assert "alias dead failed 3 times" in rows[0][1] and "alias gone failed 1 time" in rows[1][1]
    # The gateway cannot be asked: doctor names that elsewhere.
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (None, "the gateway is not running"))
    assert cmd_routing.doctor_alias_rows(object()) == []


def test_doctor_rows(home: Path) -> None:
    assert cmd_routing.doctor_rows() == []
    (home / "config.yaml").write_text(BODY + "  admin:\n    rules:\n      - {id: c, match: {groups: [g]}, action: deny}\n")
    rows = cmd_routing.doctor_rows()
    assert ("warn", "routing is off: no rule or budget is applied until defenseclaw routing enable") in rows
    assert any("deny is reported, not enforced" in detail for _status, detail in rows)


def test_writes_keep_values_a_masked_read_would_hide(home: Path) -> None:
    (home / "config.yaml").write_text(BODY.replace("      model: qwen-local\n", "      model: qwen-local\n      base_url: http://localhost:8000/v1\n"))
    assert run("models", "add", "coder", "--provider", "anthropic", "--model", "claude-sonnet-5-5").exit_code == 0
    local = [m for m in written(home)["routing"]["models"] if m["name"] == "local"][0]
    assert local["base_url"] == "http://localhost:8000/v1"


def test_setup_adds_models_without_prompting(home: Path, monkeypatch) -> None:
    (home / "config.yaml").write_text("config_version: 9\n")
    result = run("setup", "--yes", "--classifier", "rules", "--model", "fast=openai/gpt-4.1-mini")
    assert result.exit_code == 0, result.output
    routing = written(home)["routing"]
    assert routing["models"] == [{"name": "fast", "provider": "openai", "model": "gpt-4.1-mini"}]
    assert routing["enabled"] is True and routing["default_alias"] == "fast"
    assert run("setup", "--yes", "--model", "bad").exit_code == 2


def test_setup_route_with_systemone_writes_routing_categories(home: Path) -> None:
    """GAP-1098: System One reads routing.categories, not the keyword decisions, so
    the remedy doctor names (setup --classifier systemone --route coding=ALIAS) must fill it."""
    result = run("setup", "--yes", "--classifier", "systemone", "--route", "coding=fast", "--route", "summarize=local")
    assert result.exit_code == 0, result.output
    routing = written(home)["routing"]
    assert routing["categories"] == {"coding": "fast", "summarize": "local"}
    assert {d["name"] for d in routing["decisions"]} == {"coding", "summarize"}
    # A later run re-points one category and keeps the others the user set.
    (home / "config.yaml").write_text(
        (home / "config.yaml").read_text().replace("  categories:", "  categories:\n    reasoning: fast", 1)
    )
    assert run("setup", "--yes", "--classifier", "systemone", "--route", "coding=local").exit_code == 0
    assert written(home)["routing"]["categories"] == {"reasoning": "fast", "coding": "local", "summarize": "local"}


def test_setup_route_with_rules_leaves_routing_categories_alone(home: Path) -> None:
    assert run("setup", "--yes", "--classifier", "rules", "--route", "coding=fast").exit_code == 0
    assert "categories" not in written(home)["routing"]


@pytest.mark.skipif(sys.platform == "win32", reason="chmod 0 does not take read access away on Windows")
def test_managed_unreadable_config_says_so(home: Path, monkeypatch) -> None:
    monkeypatch.setattr(cmd_routing.config_writer, "machine_managed_standalone", lambda: True)
    monkeypatch.setattr("defenseclaw.enforce.asset_lists.audit_managed_config_refusal", lambda *a: None)
    (home / "config.yaml").chmod(0)
    try:
        listed = CliRunner().invoke(cmd_routing.routing_cmd, ["models", "list"])
        assert listed.exit_code == 1 and "readable only by administrators" in listed.output
        assert CliRunner().invoke(cmd_routing.routing_cmd, ["enable"]).exit_code == 3
    finally:
        (home / "config.yaml").chmod(0o600)


def test_models_add_says_when_route_only_calls_cannot_reach_a_bedrock_model(home: Path) -> None:
    """rel-1-0-10:GAP-1167: a bedrock alias for the responses API without a
    base_url was accepted silently; route-only Codex calls never use it."""
    result = run(
        "models", "add", "oss", "--provider", "bedrock", "--model", "openai.gpt-oss-120b-1:0",
        "--api", "responses", "--api-key-env", "K",
    )
    assert result.exit_code == 0, result.output
    assert "cannot reach a bedrock model without --base-url" in result.output
    assert "filtered_by:endpoint" in result.output
    assert "--provider openai --base-url https://bedrock-runtime.REGION.amazonaws.com/openai/v1" in result.output
    assert written(home)["routing"]["models"][-1]["apis"] == ["responses"]
    for args in (
        ("conv", "--provider", "bedrock", "--model", "m", "--api", "converse"),
        ("based", "--provider", "bedrock", "--model", "m", "--api", "responses", "--base-url", "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1"),
        ("oai", "--provider", "openai", "--model", "m", "--api", "responses"),
    ):
        quiet = run("models", "add", *args)
        assert quiet.exit_code == 0, quiet.output
        assert "cannot reach" not in quiet.output, args


def test_budgets_list_says_over_for_a_pooled_budget_past_its_limit(home: Path, monkeypatch) -> None:
    # The gateway answers a pooled budget over its limit with exceeded and no total
    # (api_routing.go routingBudgetViews); "?" read as unknown (rel-1-0-10 GAP-1108).
    ok = run("budgets", "add", "team", "--scope", "user", "--subject", "*", "--period", "day", "--limit-usd", "20", "--on-exceed", "warn")
    assert ok.exit_code == 0, ok.output
    live = {"budgets": [{"id": "team", "exceeded": True, "seed": "seeded"}]}
    monkeypatch.setattr(cmd_routing, "_ask_gateway", lambda app, method, path, **kw: (live, ""))
    assert "over/20.0 USD per day" in run("budgets", "list").output
    live["budgets"][0]["exceeded"] = False
    assert "?/20.0 USD per day" in run("budgets", "list").output
