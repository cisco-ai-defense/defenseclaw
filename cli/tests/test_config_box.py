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

"""The Python config view names the same Box keys as the Go model."""

import pytest
import yaml

from defenseclaw import config as cfgmod
from defenseclaw.config import SandboxBoxConfig, SandboxConfig, _merge_sandbox


def test_box_config_keys_decode_without_changing_defaults():
    cfg = _merge_sandbox({
        "backend": "box",
        "box": {
            "binary": "/opt/box/bin/box",
            "data_dir": "/var/lib/box-state",
            "decision_log": {"allows": True},
        },
    })
    assert cfg.backend == "box"
    assert cfg.box.binary == "/opt/box/bin/box"
    assert cfg.box.data_dir == "/var/lib/box-state"
    assert cfg.box.decision_log.allows is True
    assert _merge_sandbox(None) == SandboxConfig()
    assert cfg.box != SandboxBoxConfig()


def test_default_box_does_not_promote_a_v9_save(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    cfg = cfgmod.load()
    cfg.save()
    path = tmp_path / "config.yaml"
    before = path.read_bytes()
    doc = yaml.safe_load(before)
    assert doc["config_version"] == 9
    assert "sandbox" not in doc

    cfg.sandbox.box.binary = "/opt/box/bin/box"
    with pytest.raises(ValueError, match=r"sandbox\.box.*config_version 9"):
        cfg.save()
    assert path.read_bytes() == before
