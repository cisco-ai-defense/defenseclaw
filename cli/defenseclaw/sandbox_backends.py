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

"""The sandbox backends this build knows (mirrors internal/sandboxbackend).

Names are the values of ``sandbox.backend`` and ``--backend``. The capability
set is closed: a new backend sets values, it adds no names.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

OPENSHELL = "openshell"
DEFAULT = OPENSHELL

# In the order `sandbox backends` lists them (Go Capabilities).
CAPABILITIES: tuple[str, ...] = (
    "host_ports",
    "process_tree",
    "context",
    "copy",
    "cpu",
    "memory",
    "resource_limits",
    "images",
    "kernel_feed",
    "policy_suggest",
    "discover",
    "end_vm",
    "live_policy_reload",
    "url_rules",
    "ask_hosts",
)


@dataclass(frozen=True)
class BackendInfo:
    name: str
    display_name: str
    preview: bool = False
    capabilities: dict[str, bool] = field(default_factory=dict)

    @property
    def label(self) -> str:
        """The display name, with "(preview)" for a preview backend."""
        return f"{self.display_name} (preview)" if self.preview else self.display_name

    def can(self, capability: str) -> bool:
        return bool(self.capabilities.get(capability))


_TABLE: tuple[BackendInfo, ...] = (
    BackendInfo(
        name=OPENSHELL,
        display_name="OpenShell",
        capabilities={name: name not in ("url_rules", "ask_hosts") for name in CAPABILITIES},
    ),
)


class UnknownBackendError(ValueError):
    """A backend name this build does not have."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"unknown sandbox backend {json.dumps(name)}; this build has: {', '.join(names())}")


def backends() -> list[BackendInfo]:
    return [BackendInfo(b.name, b.display_name, b.preview, dict(b.capabilities)) for b in _TABLE]


def names() -> list[str]:
    return [b.name for b in _TABLE]


def lookup(name: str) -> BackendInfo | None:
    for b in _TABLE:
        if b.name == name:
            return BackendInfo(b.name, b.display_name, b.preview, dict(b.capabilities))
    return None


def resolve(flag: str | None, configured: str | None) -> str:
    """--backend when given, else sandbox.backend, else the default (Go Resolve)."""
    name = (flag or "").strip() or (configured or "").strip()
    if not name:
        return DEFAULT
    if lookup(name) is None:
        raise UnknownBackendError(name)
    return name
