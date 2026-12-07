# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""``guardrail rule disable`` and ``rule severity`` refuse the gateway's own protections.

The gateway reports these findings from its own code, so a ``rules.disable``
entry never turned them off while the CLI said "turned off ... applied". The
id list is read from the file generated from the gateway's list, never typed
into the CLI.
"""

from __future__ import annotations

import json

import pytest
import yaml
from defenseclaw import policy_catalog as pc

from tests.test_cli_truth_r105_r4 import _guardrail, guardrail_app  # noqa: F401  (fixture)

OWNED = "tamper.detector_state_write"
ORDINARY = "CMD-CHMOD-WORLD"
BASE = b"config_version: 9\nguardrail:\n  enabled: true\n  connector: codex\n"


def _config(path) -> dict:
    return yaml.safe_load(path.read_text())


def test_the_owned_list_is_read_from_the_generated_file() -> None:
    owned = pc.gateway_owned_rule_ids()
    assert owned is not None
    assert OWNED.upper() in owned


@pytest.mark.parametrize("scope", [(), ("--connector", "codex")])
def test_rule_disable_refuses_a_gateway_owned_protection(guardrail_app, scope) -> None:  # noqa: F811
    app, path = guardrail_app
    path.write_bytes(BASE)
    result = _guardrail(app, "rule", "disable", OWNED, *scope)
    assert result.exit_code == 1, result.output
    assert "this protection cannot be turned off" in result.output
    assert "turned off for" not in result.output
    assert path.read_bytes() == BASE


def test_rule_disable_refuses_any_spelling_of_the_id(guardrail_app) -> None:  # noqa: F811
    app, path = guardrail_app
    path.write_bytes(BASE)
    result = _guardrail(app, "rule", "disable", OWNED.upper())
    assert result.exit_code == 1, result.output
    assert path.read_bytes() == BASE


def test_rule_disable_json_names_the_refusal(guardrail_app) -> None:  # noqa: F811
    app, path = guardrail_app
    path.write_bytes(BASE)
    result = _guardrail(app, "rule", "disable", OWNED, "--json")
    assert result.exit_code == 1, result.output
    body = json.loads(result.output)
    assert body["ok"] is False and "cannot be turned off" in body["message"]


@pytest.mark.parametrize("level", ["HIGH", "LOW", "default"])
def test_rule_severity_refuses_a_gateway_owned_protection(guardrail_app, level) -> None:  # noqa: F811
    app, path = guardrail_app
    path.write_bytes(BASE)
    result = _guardrail(app, "rule", "severity", OWNED, level)
    assert result.exit_code == 1, result.output
    assert "this protection cannot be turned off" in result.output
    assert path.read_bytes() == BASE


def test_rule_enable_of_a_gateway_owned_protection_is_not_refused(guardrail_app) -> None:  # noqa: F811
    # Benign twin: it is already on, so enabling changes nothing and says so.
    app, path = guardrail_app
    path.write_bytes(BASE)
    result = _guardrail(app, "rule", "enable", OWNED)
    assert "cannot be turned off" not in result.output


def test_an_ordinary_rule_can_still_be_turned_off_and_have_its_severity_set(guardrail_app) -> None:  # noqa: F811
    app, path = guardrail_app
    path.write_bytes(BASE)
    off = _guardrail(app, "rule", "disable", ORDINARY)
    assert off.exit_code == 0, off.output
    assert ORDINARY in _config(path)["guardrail"]["rules"]["disable"]
    level = _guardrail(app, "rule", "severity", ORDINARY, "LOW")
    assert level.exit_code == 0, level.output


def test_a_missing_list_fails_closed(guardrail_app, monkeypatch) -> None:  # noqa: F811
    app, path = guardrail_app
    path.write_bytes(BASE)
    monkeypatch.setattr(pc, "gateway_owned_rule_ids", lambda *_a, **_k: None)
    result = _guardrail(app, "rule", "disable", ORDINARY)
    assert result.exit_code == 1, result.output
    assert path.read_bytes() == BASE


def test_the_list_reader_rejects_a_wrong_shape(tmp_path) -> None:
    bad = tmp_path / "x.json"
    bad.write_text('{"version": 2, "rules": ["A"]}')
    assert pc.gateway_owned_rule_ids(bad) is None
    assert pc.gateway_owned_rule_ids(tmp_path / "absent.json") is None
    good = tmp_path / "y.json"
    good.write_text('{"version": 1, "rules": ["a.b", " C "]}')
    assert pc.gateway_owned_rule_ids(good) == frozenset({"A.B", "C"})
