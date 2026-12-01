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

"""The Python backend table mirrors internal/sandboxbackend, and sandbox.backend loads."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from defenseclaw import sandbox_backends
from defenseclaw.config import load

GO = Path(__file__).resolve().parents[2] / "internal" / "sandboxbackend" / "sandboxbackend.go"


def _go_source() -> str:
    return GO.read_text(encoding="utf-8")


def test_capabilities_match_go_in_order() -> None:
    source = _go_source()
    constants = dict(re.findall(r'^\s*(\w+)\s+Capability = "([a-z_]+)"', source, re.M))
    listed = re.search(r"var Capabilities = \[\]Capability\{(.*?)\n\}", source, re.S)
    assert listed, "Capabilities list not found in sandboxbackend.go"
    order = [constants[name] for name in re.findall(r"\b(\w+)\b", listed.group(1))]
    assert tuple(order) == sandbox_backends.CAPABILITIES


def test_table_matches_go() -> None:
    source = _go_source()
    constants = dict(re.findall(r'^\s*(\w+)\s+Capability = "([a-z_]+)"', source, re.M))
    table = re.search(r"var table = \[\]Info\{(.*?)\n\}\n", source, re.S)
    assert table, "table not found in sandboxbackend.go"
    entries = re.split(r"\n\t\{\n", table.group(1))[1:]
    go_rows = []
    for entry in entries:
        name_const = re.search(r"Name:\s+(\w+),", entry).group(1)
        name = re.search(rf'^const {name_const} = "([a-z]+)"', source, re.M).group(1)
        display = re.search(r'DisplayName:\s+"([^"]+)"', entry).group(1)
        preview = bool(re.search(r"Preview:\s+true", entry))
        caps = {constants[c]: v == "true" for c, v in re.findall(r"\b(\w+):\s+(true|false)\b", entry) if c in constants}
        go_rows.append((name, display, preview, caps))
    py_rows = [(b.name, b.display_name, b.preview, b.capabilities) for b in sandbox_backends.backends()]
    assert py_rows == go_rows


@pytest.mark.parametrize(
    ("flag", "configured", "want"),
    [(None, None, "openshell"), ("", "openshell", "openshell"), (" openshell ", "", "openshell")],
)
def test_resolve(flag: str | None, configured: str | None, want: str) -> None:
    assert sandbox_backends.resolve(flag, configured) == want


def test_resolve_refuses_an_unknown_backend_as_go_does() -> None:
    with pytest.raises(sandbox_backends.UnknownBackendError) as raised:
        sandbox_backends.resolve(None, "box")
    assert str(raised.value) == 'unknown sandbox backend "box"; this build has: openshell'


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("config_version: 10\nsandbox:\n  backend: openshell\n", "openshell"),
        ("config_version: 10\nsandbox:\n  enabled: false\n", "openshell"),
        # A config_version 9 file has no backend: it is OpenShell.
        ("config_version: 9\nopenshell:\n  enabled: false\n", "openshell"),
    ],
)
def test_sandbox_backend_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, want: str) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(f"data_dir: {tmp_path}\n" + text, encoding="utf-8")
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    assert load().sandbox.backend == want
