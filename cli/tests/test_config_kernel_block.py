# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""enterprise.kernel and its old name enterprise.tetragon, as
``config get --effective`` shows them (mirrors Go's KernelBlock)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from defenseclaw.config import (
    KERNEL_OPTIN_FAMILIES,
    effective_kernel,
    effective_tetragon,
    expand_kernel_controls,
    kernel_block,
)

_PLANE_C = SimpleNamespace(enabled=True, enable_host_plane=True, planes=["a", "b", "c"])
_MANAGED = {"deployment_mode": "managed_enterprise", "runtime": _PLANE_C, "os_name": "linux"}


def _doc(name: str, **block: Any) -> dict:
    return {"deployment_mode": "managed_enterprise", "enterprise": {"profile": "standalone", name: block}}


def test_kernel_block_reads_the_old_name_when_only_it_is_written() -> None:
    assert kernel_block({}) == ({}, "kernel")
    assert kernel_block(_doc("tetragon", mode="observe")) == ({"mode": "observe"}, "tetragon")
    assert kernel_block(_doc("kernel", backend="shirudo")) == ({"backend": "shirudo"}, "kernel")


def test_kernel_and_tetragon_together_are_refused() -> None:
    document = _doc("kernel", mode="observe")
    document["enterprise"]["tetragon"] = {"mode": "enforce"}
    with pytest.raises(ValueError, match="enterprise.kernel and enterprise.tetragon are both set"):
        kernel_block(document)
    with pytest.raises(ValueError):
        effective_kernel(document, **_MANAGED)


def test_effective_kernel_matches_the_old_view(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    block = {"mode": "enforce", "burn_in": "24h", "enforce_ack": "sha256:3f9c2a7d41b0", "customer_events": "off"}
    old = effective_tetragon(_doc("tetragon", **block), **_MANAGED)
    via_alias = effective_kernel(_doc("tetragon", **block), **_MANAGED)
    assert via_alias.pop("backend") == ("auto", "builtin")
    assert via_alias.pop("controls")[0] == []
    assert via_alias == old
    renamed = effective_kernel(_doc("kernel", **block), **_MANAGED)
    assert renamed.pop("backend") == ("auto", "builtin")
    assert renamed.pop("controls")[0] == []
    assert {key: value for key, (value, _) in renamed.items()} == {key: value for key, (value, _) in old.items()}
    assert renamed["mode"][1] == "config:enterprise.kernel.mode"


def test_effective_kernel_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    assert effective_kernel({}, **_MANAGED)["backend"] == ("auto", "builtin")
    assert effective_kernel(_doc("kernel", backend="Shirudo"), **_MANAGED)["backend"] == (
        "shirudo",
        "config:enterprise.kernel.backend",
    )
    capped = effective_kernel(_doc("kernel", mode="observe"), **dict(_MANAGED, os_name="darwin"))
    assert capped["mode"][0] == "off" and "macOS and Windows ignore enterprise.kernel" in capped["mode"][1]


def test_effective_kernel_controls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    view = effective_kernel(
        _doc("kernel", controls=["kernel.agent_hook_config_write", "KERNEL.CREDENTIAL_FILE_READ"]), **_MANAGED
    )
    # Families expand to their ids, as Go's Effective shows them.
    credentials = KERNEL_OPTIN_FAMILIES["kernel.credential_file_read"]
    assert view["controls"][0] == ["kernel.agent_hook_config_write", *credentials]
    assert "Preview" in view["controls"][1]
    for bad in (["kernel.ssh_private_key_read"], ["kernel.credential_file_read.npmrc"]):
        with pytest.raises(ValueError, match="enterprise.kernel.controls"):
            effective_kernel(_doc("kernel", controls=bad), **_MANAGED)
    # The old name has no controls key.
    assert effective_kernel(_doc("tetragon", mode="observe"), **_MANAGED)["controls"][0] == []


def test_a_block_of_empty_values_is_not_written() -> None:
    # Go's kernelEmpty: an empty value writes nothing, so the old block runs.
    document = _doc("kernel", mode="")
    document["enterprise"]["tetragon"] = {"mode": "observe"}
    assert kernel_block(document) == ({"mode": "observe"}, "tetragon")
    assert kernel_block(_doc("kernel", controls=[], enforce_ack="")) == ({"controls": [], "enforce_ack": ""}, "kernel")
    # Only the keys Go reads count: a stray key does not write the old block.
    stray = _doc("kernel", mode="observe")
    stray["enterprise"]["tetragon"] = {"socket": "/x"}
    assert kernel_block(stray) == ({"mode": "observe"}, "kernel")


def test_effective_tetragon_shows_a_kernel_only_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    view = effective_tetragon(_doc("kernel", mode="observe", burn_in="24h"), **_MANAGED)
    assert view["mode"] == ("observe", "config:enterprise.kernel.mode")
    assert view["burn_in"][0] == "24h"


def test_expand_kernel_controls() -> None:
    assert expand_kernel_controls([" KERNEL.AGENT_HOOK_CONFIG_WRITE", "kernel.agent_hook_config_write", None, ""]) == [
        "kernel.agent_hook_config_write"
    ]
    assert expand_kernel_controls(["kernel.credential_file_read.kube"]) == ["kernel.credential_file_read.kube"]
    with pytest.raises(ValueError):
        expand_kernel_controls(["kernel.everything"])


def test_optin_table_matches_the_catalog() -> None:
    catalog = Path(__file__).resolve().parents[2] / "policies" / "kernel" / "optin" / "linux" / "controls.yaml"
    if not catalog.is_file():
        pytest.skip("the policies tree is not next to the CLI (installed wheel)")
    ids = sorted(control["id"] for control in yaml.safe_load(catalog.read_text())["controls"])
    mirrored = sorted({control for family in KERNEL_OPTIN_FAMILIES.values() for control in family})
    assert mirrored == ids
    for family, members in KERNEL_OPTIN_FAMILIES.items():
        assert all(member == family or member.startswith(family + ".") for member in members)
