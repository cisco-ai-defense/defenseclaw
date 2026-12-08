# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""GAP-3959: an additive value on a stable telemetry enum bumps the registry version.

Plane D added ``d`` to ``defenseclaw.ai.runtime.plane`` in telemetry registry
v5. Consumers key their handling of the closed enum on ``registry_version``,
so the table below pins which values each version carries: a new value
without a version bump, or a bump without its row, fails here.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
V8 = ROOT / "schemas" / "telemetry" / "v8"

PLANE_ENUM_BY_REGISTRY_VERSION = {
    4: ["a", "b", "c"],
    5: ["a", "b", "c", "d"],
}


def _plane_enum() -> list[str]:
    operations = yaml.safe_load((V8 / "operations.yaml").read_text(encoding="utf-8"))
    (attribute,) = [a for a in operations["attributes"] if a["id"] == "defenseclaw.ai.runtime.plane"]
    return list(attribute["normalization"]["overrides"]["enum"])


def test_gap3959_runtime_plane_enum_matches_registry_version() -> None:
    registry = yaml.safe_load((V8 / "registry.yaml").read_text(encoding="utf-8"))
    version = registry["registry_version"]
    assert version in PLANE_ENUM_BY_REGISTRY_VERSION, (
        f"registry_version {version} has no row; add the plane enum it carries"
    )
    assert _plane_enum() == PLANE_ENUM_BY_REGISTRY_VERSION[version]
    assert version == max(PLANE_ENUM_BY_REGISTRY_VERSION)


def test_gap3959_plane_enum_values_only_grow_across_versions() -> None:
    versions = sorted(PLANE_ENUM_BY_REGISTRY_VERSION)
    for older, newer in zip(versions, versions[1:]):
        before, after = PLANE_ENUM_BY_REGISTRY_VERSION[older], PLANE_ENUM_BY_REGISTRY_VERSION[newer]
        assert after[: len(before)] == before, "a stable enum may only gain values"
