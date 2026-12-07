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

"""The Sandboxes panel, launch screen and Sandbox wizard name sandbox backends."""

from __future__ import annotations

from defenseclaw.tui.panels.setup import sandbox_backend_lines
from defenseclaw.tui.screens.sandbox_launch import SandboxLaunchValues
from defenseclaw.tui.services.sandbox_state import (
    SandboxesPanelModel,
    backend_label,
    decode_status,
    launch_backends,
)

_SB = {"name": "app-1a2b", "harness": "claudecode", "phase": "ready", "project": "/p", "workdir": "/work/p"}


def _model(backends: list[str], *rows: dict) -> SandboxesPanelModel:
    model = SandboxesPanelModel()
    model.set_snapshot({"enabled": True, "available": True, "backend": "openshell", "backends": backends}, list(rows))
    return model


def test_one_backend_keeps_the_table() -> None:
    model = _model(["openshell"], _SB)
    assert not model.runtime_column
    for compact in (False, True):
        assert "Runtime" not in model.data_table_columns(compact)
        assert all(len(row) == len(model.data_table_columns(compact)) for row in model.data_table_rows(compact))


def test_two_backends_name_each_row() -> None:
    other = dict(_SB, name="b-3c4d", backend="elsewhere\x1b[2J")
    model = _model(["openshell", "elsewhere"], _SB, other)
    assert model.runtime_column
    for compact in (False, True):
        columns = model.data_table_columns(compact)
        rows = model.data_table_rows(compact)
        assert columns[1] == "Runtime"
        assert all(len(row) == len(columns) for row in rows)
        cells = {row[0]: row[1] for row in rows}
        assert cells["app-1a2b"] == "openshell"
        assert cells["b-3c4d"].startswith("elsewhere") and "\x1b" not in cells["b-3c4d"]


def test_detail_names_the_backend() -> None:
    model = _model(["openshell"], _SB)
    _title, pairs = model.detail_pairs()
    assert ("Backend", "OpenShell") in pairs
    assert backend_label("") == "OpenShell" and backend_label("elsewhere") == "elsewhere"


def test_launch_offers_a_backend_only_with_several(tmp_path) -> None:
    assert launch_backends(decode_status({"backend": "openshell", "backends": ["openshell"]})) == ()
    assert launch_backends(decode_status({})) == ()
    assert launch_backends(decode_status({"backend": "elsewhere", "backends": ["openshell", "elsewhere"]})) == (
        "elsewhere",
        "openshell",
    )
    plain = SandboxLaunchValues(harness="claudecode", folder=str(tmp_path)).build()
    assert "--backend" not in plain.argv
    picked = SandboxLaunchValues(harness="claudecode", folder=str(tmp_path), backend="openshell").build()
    assert picked.argv[-2:] == ("--backend", "openshell")


def test_wizard_backend_lines() -> None:
    report = {
        "managed": False,
        "backends": [
            {"name": "openshell", "display_name": "OpenShell", "installed": True, "version": "0.1.9",
             "version_supported": True, "supported": ">=0.1.6 <0.2.0", "platform": "supported", "enabled": True},
            {"name": "other", "display_name": "Other", "preview": True, "platform": "refused",
             "platform_reason": "not on Windows", "enabled": None},
            {"name": "old", "display_name": "Old", "installed": True, "version": "0.0.1", "version_supported": False,
             "supported": ">=1", "platform": "supported", "enabled": None},
            "not a row",
        ],
    }  # fmt: skip
    assert sandbox_backend_lines(report) == (
        "OpenShell: installed 0.1.9 · sandboxes on",
        "Other (preview): not on this machine (not on Windows)",
        "Old: 0.0.1, not supported (DefenseClaw drives >=1) · your organization decides",
    )
    assert sandbox_backend_lines(None) == () and sandbox_backend_lines({"backends": "x"}) == ()
