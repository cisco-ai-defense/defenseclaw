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

"""guardrail.profile_selection and profile priority / machine_overlay mirror
the Go loader (internal/config/guardrail_profile_priority.go)."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from defenseclaw import config as config_mod
from defenseclaw import config_writer
from defenseclaw.config import Config, _merge_guardrail, load, validate_profile_selection


@pytest.fixture(autouse=True)
def _unmanaged_host(monkeypatch: pytest.MonkeyPatch) -> None:
    # These tests write a per-user config.yaml; a developer machine enrolled
    # as a standalone managed host would refuse that write.
    monkeypatch.setattr(config_writer, "machine_managed_standalone", lambda: False)
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)


def _priority_guardrail(tmp: str) -> config_mod.GuardrailConfig:
    return _merge_guardrail(
        {
            "profile_selection": "priority",
            "default_profile": "default",
            "profiles": {
                "default": {"mode": "observe"},
                "engineering": {"mode": "action", "priority": 1, "machine_overlay": "eng-strict"},
                "contractors": {"mode": "action", "priority": 2},
            },
            "profile_assignments": [
                {"profile": "engineering", "match": {"groups": ["eng"]}},
                {"profile": "contractors", "match": {"groups": ["contractors"]}},
            ],
        },
        tmp,
    )


def _config(tmp: str, guardrail: config_mod.GuardrailConfig) -> Config:
    return Config(
        data_dir=tmp,
        audit_db=os.path.join(tmp, "audit.db"),
        quarantine_dir=os.path.join(tmp, "quarantine"),
        plugin_dir=os.path.join(tmp, "plugins"),
        policy_dir=os.path.join(tmp, "policies"),
        environment="linux",
        guardrail=guardrail,
    )


def test_priority_keys_parse_and_round_trip(tmp_path: Path) -> None:
    tmp = str(tmp_path)
    guardrail = _priority_guardrail(tmp)
    assert guardrail.profile_selection == "priority"
    assert guardrail.effective_profile_selection() == "priority"
    assert guardrail.profiles["engineering"].priority == 1
    assert guardrail.profiles["engineering"].machine_overlay == "eng-strict"
    assert guardrail.profiles["default"].priority == 0
    # Python does not model the managed enterprise block. Seed that Go-owned
    # block so the canonical validator can resolve the profile's overlay.
    (tmp_path / "config.yaml").write_text(
        yaml.safe_dump(
            {
                "config_version": config_mod.new_config_version(),
                "deployment_mode": "managed_enterprise",
                "enterprise": {
                    "profile": "standalone",
                    "owner_selection": {
                        "population": "enrolled",
                        "overlays": {"eng-strict": "policies/machine/eng-strict.yaml"},
                    },
                },
            }
        )
    )
    with patch("defenseclaw.config.default_data_path", return_value=tmp_path):
        cfg = load()
    cfg.guardrail = guardrail
    cfg.save(actor=config_writer.ACTOR_LIFECYCLE)
    raw = yaml.safe_load((tmp_path / "config.yaml").read_text())
    assert raw["guardrail"]["profile_selection"] == "priority"
    assert raw["guardrail"]["profiles"]["engineering"] == {"mode": "action", "priority": 1, "machine_overlay": "eng-strict"}
    assert raw["guardrail"]["profiles"]["contractors"] == {"mode": "action", "priority": 2}
    # The default profile carries neither key: unset fields stay omitted.
    assert raw["guardrail"]["profiles"]["default"] == {"mode": "observe"}
    with patch("defenseclaw.config.default_data_path", return_value=tmp_path):
        loaded = load()
    assert loaded.guardrail.profile_selection == "priority"
    assert loaded.guardrail.profiles["contractors"].priority == 2


def test_unset_selection_is_strictest_and_not_written(tmp_path: Path) -> None:
    tmp = str(tmp_path)
    guardrail = _merge_guardrail({"profiles": {"a": {"mode": "action"}}, "default_profile": "a"}, tmp)
    assert guardrail.profile_selection == ""
    assert guardrail.effective_profile_selection() == "strictest"
    _config(tmp, guardrail).save()
    raw = yaml.safe_load((tmp_path / "config.yaml").read_text())
    # A config that never set the key stays byte-identical in meaning:
    # nothing new is written.
    assert "profile_selection" not in raw["guardrail"]
    assert raw["guardrail"]["profiles"]["a"] == {"mode": "action"}


def test_invalid_priority_type_is_not_deleted_on_load(tmp_path: Path) -> None:
    tmp = str(tmp_path)
    guardrail = _merge_guardrail({"profiles": {"a": {"mode": "action"}}, "default_profile": "a"}, tmp)
    _config(tmp, guardrail).save()
    path = tmp_path / "config.yaml"
    raw = yaml.safe_load(path.read_text())
    raw["guardrail"]["profiles"]["a"]["priority"] = "1"
    path.write_text(yaml.safe_dump(raw))
    with patch("defenseclaw.config.default_data_path", return_value=tmp_path):
        with pytest.raises(ValueError, match="priority.*integer"):
            load()


@pytest.mark.parametrize("priority", [0, -1, 1025])
def test_invalid_priority_number_is_not_deleted_on_load(tmp_path: Path, priority: int) -> None:
    tmp = str(tmp_path)
    guardrail = _merge_guardrail({"profiles": {"a": {"mode": "action"}}, "default_profile": "a"}, tmp)
    _config(tmp, guardrail).save()
    path = tmp_path / "config.yaml"
    raw = yaml.safe_load(path.read_text())
    raw["guardrail"]["profiles"]["a"]["priority"] = priority
    path.write_text(yaml.safe_dump(raw))
    with patch("defenseclaw.config.default_data_path", return_value=tmp_path):
        with pytest.raises(ValueError, match="priority.*1 to 1024"):
            load()


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda g: setattr(g, "profile_selection", "first"), 'guardrail.profile_selection: "first" is not strictest or priority'),
        (
            lambda g: setattr(g.profiles["contractors"], "priority", 1),
            'guardrail.profiles["engineering"].priority: 1 is also the priority of profile "contractors"; '
            "every profile needs its own priority",
        ),
        (
            lambda g: setattr(g.profiles["contractors"], "priority", 0),
            'guardrail.profiles["contractors"].priority: guardrail.profile_selection is priority, so every profile '
            "except the default profile needs a priority (1 is the highest)",
        ),
        (
            lambda g: setattr(g.profiles["contractors"], "priority", 1025),
            'guardrail.profiles["contractors"].priority: 1025 is above 1024',
        ),
        (
            lambda g: setattr(g.profiles["default"], "priority", 3),
            'guardrail.profiles["default"].priority: the default profile ranks below every other profile and takes '
            "no priority; remove it",
        ),
        (
            lambda g: setattr(g.profiles["default"], "machine_overlay", "eng-strict"),
            'guardrail.profiles["default"].machine_overlay: the default profile\'s machine settings are config.yaml\'s '
            "own; remove it",
        ),
        (
            lambda g: setattr(g, "profile_selection", "strictest"),
            'guardrail.profiles["engineering"].machine_overlay: needs guardrail.profile_selection: priority '
            "(the machine owner is the highest-priority profile)",
        ),
    ],
)
def test_validation_mirrors_go(tmp_path: Path, mutate, message: str) -> None:
    guardrail = _priority_guardrail(str(tmp_path))
    validate_profile_selection(guardrail)
    mutate(guardrail)
    with pytest.raises(ValueError) as excinfo:
        validate_profile_selection(guardrail)
    assert str(excinfo.value) == message
