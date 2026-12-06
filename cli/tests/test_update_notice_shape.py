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

"""A refused config cannot turn off the release update notice."""

from __future__ import annotations

from pathlib import Path

import pytest
from defenseclaw import update_notice


@pytest.mark.parametrize(
    ("version", "wrong", "valid"),
    [(8, "sandbox", "openshell"), (9, "sandbox", "openshell"), (10, "openshell", "sandbox")],
)
@pytest.mark.parametrize("nested", [False, True])
def test_refused_shape_does_not_disable_update_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: int, wrong: str, valid: str, nested: bool
) -> None:
    config = tmp_path / "config.yaml"
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    monkeypatch.delenv(update_notice.NO_CHECK_ENV, raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(update_notice, "_self_update_disabled_by_policy", lambda: False)
    for block, disabled in ((wrong, False), (valid, True)):
        sandbox = f"enterprise:\n  {block}: {{}}\n" if nested else f"{block}: {{}}\n"
        config.write_text(f"config_version: {version}\n{sandbox}update:\n  check: false\n")
        assert update_notice._disabled() is disabled
