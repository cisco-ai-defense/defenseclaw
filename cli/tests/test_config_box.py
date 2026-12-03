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
