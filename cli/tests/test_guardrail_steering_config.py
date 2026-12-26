# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""guardrail.rules steering keys in the Python mirror."""

import dataclasses
import json
from pathlib import Path

from defenseclaw import config as config_module

_SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "config" / "v8" / "defenseclaw-config.schema.json"

_ENTRY = {
    "id": "STEER-TEAM-DELETE",
    "finding_pattern": "CMD-RM-RF",
    "instead": "Ask the user which files to remove first.",
    "why": "Deleted files cannot be recovered later.",
    "preventive": True,
}

RAW = {
    "enabled": True,
    "rules": {"steering_enabled": False, "steering": [_ENTRY, {"id": "STEER-RECURSIVE-DELETE"}]},
    "connectors": {"codex": {"mode": "action", "rules": {"steering_enabled": True}}},
    "profiles": {
        "eng": {
            "rules": {"steering": [{"id": "STEER-REVERSE-SHELL", "instead": ""}]},
            "connectors": {"codex": {"rules": {"steering_enabled": True, "steering": [_ENTRY]}}},
        }
    },
}


def _written(raw: dict) -> dict:
    cfg = config_module.default_config()
    cfg.guardrail = config_module._merge_guardrail(raw, "/tmp/x")
    return config_module._config_to_dict(cfg)["guardrail"]


def test_every_scope_round_trips_as_written():
    gc = config_module._merge_guardrail(RAW, "/tmp/x")
    assert gc.rules.steering_enabled is False
    assert gc.rules.steering[0] == config_module.GuardrailSteeringEntry(**_ENTRY)
    assert gc.connectors["codex"].rules.steering_enabled is True
    assert gc.profiles["eng"].connectors["codex"].rules.steering == [config_module.GuardrailSteeringEntry(**_ENTRY)]

    out = _written(RAW)
    assert out["rules"] == RAW["rules"]  # an explicit false survives
    assert out["connectors"]["codex"]["rules"] == {"steering_enabled": True}
    # An entry that turns a pack entry off is written as its id alone.
    assert out["profiles"]["eng"]["rules"] == {"steering": [{"id": "STEER-REVERSE-SHELL"}]}
    assert (
        out["profiles"]["eng"]["connectors"]["codex"]["rules"] == RAW["profiles"]["eng"]["connectors"]["codex"]["rules"]
    )


def test_unset_steering_is_not_written():
    out = _written({"enabled": True, "rules": {"disable": ["CMD-SUDO"]}, "connectors": {"codex": {"rules": {}}}})
    assert out["rules"] == {"disable": ["CMD-SUDO"]}
    assert "rules" not in out["connectors"]["codex"]


def test_the_mirror_has_every_schema_key():
    defs = json.loads(_SCHEMA.read_text(encoding="utf-8"))["$defs"]
    for dataclass, name in (
        (config_module.GuardrailRulesConfig, "guardrailRules"),
        (config_module.GuardrailSteeringEntry, "guardrailSteeringEntry"),
    ):
        assert {f.name for f in dataclasses.fields(dataclass)} == set(defs[name]["properties"]), name
