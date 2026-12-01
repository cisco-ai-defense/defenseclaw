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

from types import SimpleNamespace
from typing import Any

import pytest

from defenseclaw.config import effective_kernel, effective_tetragon, kernel_block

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
    assert view["controls"][0] == ["kernel.agent_hook_config_write", "kernel.credential_file_read"]
    assert "Preview" in view["controls"][1]
    # The old name has no controls key.
    assert effective_kernel(_doc("tetragon", mode="observe"), **_MANAGED)["controls"][0] == []
