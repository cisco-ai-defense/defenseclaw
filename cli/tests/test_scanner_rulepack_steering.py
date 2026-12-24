# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""The rule-pack overlay reads a custom pack's ``steering.yaml`` as the gateway does."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from defenseclaw.scanner import rulepack

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PACK = REPO_ROOT / "policies" / "guardrail" / "default"
# The table Go's TestSteeringParityTable reads (M-POL-5).
PARITY = json.loads((REPO_ROOT / "internal" / "guardrail" / "testdata" / "steering_parity.json").read_text(encoding="utf-8"))

CUSTOM_STEERING = """version: 1
steering:
  - id: STEER-CUSTOM-DELETE
    finding_pattern: CMD-RM-RF
    why: "  Deleted files cannot be recovered later.  "
    instead: Move the files to a trash folder the user can empty.
  - id: STEER-CUSTOM-NOTE
    preventive: true
    instead: Keep every change inside the project folder you were given.
    note: Keep changes inside the project folder.
source_steering:
  - source: emergency_stop
    why: An administrator stopped every agent on this device.
    instead: Tell the user the agents are stopped and wait for them.
    task_continues: false
"""


def _pack(tmp_path: Path, steering: str | None) -> str:
    pack = tmp_path / "pack"
    shutil.copytree(DEFAULT_PACK, pack)
    if steering is not None:
        (pack / rulepack.STEERING_FILE).write_text(steering, encoding="utf-8")
    return str(pack)


def _steering(tmp_path: Path, steering: str) -> rulepack.PackSteering | None:
    (tmp_path / rulepack.STEERING_FILE).write_text(steering, encoding="utf-8")
    return rulepack.load_pack_steering(str(tmp_path))


def _escaped(text: str) -> str:
    """*text* as Go's yamlEscapedScalar writes it."""
    return '"' + "".join(ch if 0x20 <= ord(ch) < 0x7F and ch not in '"\\' else f"\\U{ord(ch):08x}" for ch in text) + '"'


def test_a_pack_without_a_steering_file_keeps_the_builtin_text(tmp_path):
    pack = rulepack.load_rule_pack(_pack(tmp_path, None))
    assert pack.rules
    assert pack.steering is None


def test_a_pack_steering_file_is_read_whole_and_changes_no_rule(tmp_path):
    without = rulepack.load_rule_pack(_pack(tmp_path / "without", None))
    pack = rulepack.load_rule_pack(_pack(tmp_path / "with", CUSTOM_STEERING))
    assert pack.steering == rulepack.PackSteering(
        entries=[
            rulepack.SteeringEntry(
                id="STEER-CUSTOM-DELETE",
                finding_pattern="CMD-RM-RF",
                why="Deleted files cannot be recovered later.",
                instead="Move the files to a trash folder the user can empty.",
            ),
            rulepack.SteeringEntry(
                id="STEER-CUSTOM-NOTE",
                instead="Keep every change inside the project folder you were given.",
                note="Keep changes inside the project folder.",
                preventive=True,
            ),
        ],
        sources=[
            rulepack.SourceSteering(
                source="emergency_stop",
                why="An administrator stopped every agent on this device.",
                instead="Tell the user the agents are stopped and wait for them.",
                task_continues=False,
            ),
        ],
        unchecked=rulepack.STEERING_UNCHECKED,
    )
    assert [rule.rule_id for rule in pack.rules] == [rule.rule_id for rule in without.rules]


@pytest.mark.parametrize("case", PARITY["texts"], ids=[str(i) for i in range(len(PARITY["texts"]))])
def test_steering_text_is_left_out_as_go_leaves_it_out(tmp_path, case):
    file = "version: 1\nsteering:\n  - id: STEER-TEXT\n    preventive: true\n    instead: " + _escaped(case["text"]) + "\n"
    steering = _steering(tmp_path, file)
    want = [f"steering_invalid STEER-TEXT: {case['reason']}"] if case["reason"] else []
    assert steering.invalid == want
    assert [entry.id for entry in steering.entries] == ([] if want else ["STEER-TEXT"])


@pytest.mark.parametrize("case", PARITY["files"], ids=[case["name"] for case in PARITY["files"]])
def test_steering_file_is_left_out_as_go_leaves_it_out(tmp_path, case):
    steering = _steering(tmp_path, case["file"])
    go_only = case.get("go_only", [])
    assert steering.invalid == [line for line in case["invalid"] if line not in go_only]
    if go_only:
        assert steering.unchecked == rulepack.STEERING_UNCHECKED


def test_an_unusable_steering_file_keeps_the_pack(tmp_path):
    pack = rulepack.load_rule_pack(_pack(tmp_path, "version: 2\n"))
    assert pack.rules
    assert pack.steering == rulepack.PackSteering(
        invalid=["steering_invalid steering: the pack's steering.yaml must declare version: 1"]
    )
