# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""A scan applies a custom pack's rules whatever its ``steering.yaml`` holds."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from defenseclaw.scanner import rulepack

DEFAULT_PACK = Path(__file__).resolve().parents[2] / "policies" / "guardrail" / "default"
USABLE = """version: 1
steering:
  - id: STEER-CUSTOM-DELETE
    finding_pattern: CMD-RM-RF
    instead: Move the files to a trash folder the user can empty.
"""


@pytest.mark.parametrize(
    "steering",
    [USABLE, "version: 2\nsteering: []\n", "version: 1\nsteering: [\n", b"\xff\xfe\x00"],
    ids=["usable", "newer version", "not YAML", "not UTF-8"],
)
def test_a_pack_with_a_steering_file_finds_what_it_finds_without_one(tmp_path, steering):
    pack = tmp_path / "pack"
    shutil.copytree(DEFAULT_PACK, pack)
    text = "echo first\nrm -rf /\n"
    without = rulepack.load_rule_pack(str(pack)).scan_text(text, location="run.sh")
    assert [(f.rule_id, f.location) for f in without] == [("CMD-RM-RF", "run.sh:2")]

    (pack / "steering.yaml").write_bytes(steering if isinstance(steering, bytes) else steering.encode())
    found = rulepack.load_rule_pack(str(pack)).scan_text(text, location="run.sh")
    assert found == without
