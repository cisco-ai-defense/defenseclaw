# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""The managed environment agrees with every package's own metadata.

Every install path installs the hash-pinned lock with --no-deps, so
scripts/check_python_dependency_metadata.py is the only check that the
installed set satisfies each package's requirements. MCP Scanner 4.8.8
admits the secure LiteLLM, so the check allows no exceptions.
"""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER = REPO_ROOT / "scripts" / "check_python_dependency_metadata.py"
SECURE_LITELLM = SpecifierSet(">=1.103.10,<1.104.0")
MCP_SCANNER_VERSION = "4.8.8"


def _checker():
    spec = importlib.util.spec_from_file_location("check_python_dependency_metadata", CHECKER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_installed_environment_runs_the_pinned_mcp_scanner_on_the_secure_litellm() -> None:
    assert importlib_metadata.version("cisco-ai-mcp-scanner") == MCP_SCANNER_VERSION
    assert Version(importlib_metadata.version("litellm")) in SECURE_LITELLM
    assert Version(importlib_metadata.version("mcp")) >= Version("2.2.0")


def test_installed_mcp_scanner_metadata_admits_the_secure_litellm() -> None:
    # 4.8.7 declared litellm==1.93.2 and needed an exception in the check.
    declared = [
        Requirement(raw)
        for raw in importlib_metadata.requires("cisco-ai-mcp-scanner") or ()
        if Requirement(raw).name == "litellm"
    ]
    assert len(declared) == 1
    installed = importlib_metadata.version("litellm")
    assert declared[0].specifier.contains(installed, prereleases=True)
    assert declared[0].specifier.contains("1.103.10", prereleases=True)


def test_checker_allows_no_exceptions() -> None:
    assert not hasattr(_checker(), "ALLOWED_OVERRIDES")


def test_installed_environment_passes_the_dependency_check() -> None:
    assert _checker().problems() == []


class _Dist:
    def __init__(self, name: str, version: str, requires: list[str]) -> None:
        self.metadata = {"Name": name}
        self.version = version
        self.requires = requires


@pytest.mark.parametrize(
    ("declared", "litellm_version", "expected"),
    [
        (">=1.93.2,!=1.94.0,!=1.94.1,!=1.94.2,!=1.95.0,!=1.96.0,!=1.96.1", "1.103.10", []),
        # An excluded release is reported ...
        (
            ">=1.93.2,!=1.94.0,!=1.94.1,!=1.94.2,!=1.95.0,!=1.96.0,!=1.96.1",
            "1.95.0",
            [
                "cisco-ai-mcp-scanner 4.8.8: litellm 1.95.0 violates !=1.94.0,!=1.94.1,!=1.94.2,!=1.95.0,!=1.96.0,!=1.96.1,>=1.93.2"
            ],
        ),
        # ... and so is an exact pin the environment does not hold.
        ("==1.93.2", "1.103.10", ["cisco-ai-mcp-scanner 4.8.8: litellm 1.103.10 violates ==1.93.2"]),
    ],
)
def test_unmet_litellm_requirements_fail(
    monkeypatch: pytest.MonkeyPatch, declared: str, litellm_version: str, expected: list[str]
) -> None:
    module = _checker()
    dists = [
        _Dist("cisco-ai-mcp-scanner", "4.8.8", [f"litellm{declared}"]),
        _Dist("litellm", litellm_version, []),
    ]
    monkeypatch.setattr(module.metadata, "distributions", lambda path=None: list(dists))
    assert module.problems() == expected


def test_other_unmet_requirements_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _checker()
    dists = [
        _Dist("cisco-ai-mcp-scanner", "4.8.8", ["litellm>=1.93.2", "mcp[cli]>=2.0.0", "puremagic>=1.28"]),
        _Dist("litellm", "1.103.10", []),
        _Dist("mcp", "1.30.0", []),
    ]
    monkeypatch.setattr(module.metadata, "distributions", lambda path=None: list(dists))
    assert module.problems() == [
        "cisco-ai-mcp-scanner 4.8.8: mcp 1.30.0 violates >=2.0.0",
        "cisco-ai-mcp-scanner 4.8.8: missing puremagic",
    ]


def test_a_distribution_seen_twice_is_checked_once(monkeypatch: pytest.MonkeyPatch) -> None:
    # A RHEL venv lists every distribution under lib64 and lib.
    module = _checker()
    scanner = _Dist("cisco-ai-mcp-scanner", "4.8.8", ["puremagic>=1.28"])
    monkeypatch.setattr(module.metadata, "distributions", lambda path=None: [scanner, scanner])
    assert module.problems() == ["cisco-ai-mcp-scanner 4.8.8: missing puremagic"]


def test_two_installed_versions_are_reported_and_both_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _checker()
    dists = [
        _Dist("cisco-ai-mcp-scanner", "4.8.8", ["litellm>=1.93.2"]),
        _Dist("cisco-ai-mcp-scanner", "4.8.7", ["litellm==1.93.2"]),
        _Dist("litellm", "1.103.10", []),
    ]
    monkeypatch.setattr(module.metadata, "distributions", lambda path=None: list(dists))
    assert module.problems() == [
        "cisco-ai-mcp-scanner: installed twice, 4.8.8 and 4.8.7",
        "cisco-ai-mcp-scanner 4.8.7: litellm 1.103.10 violates ==1.93.2",
    ]


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv exports the release requirements")
def test_release_requirements_pin_the_secure_litellm_and_the_attested_scanner() -> None:
    # The same export `make dist-requirements` ships next to the wheel.
    completed = subprocess.run(
        [
            shutil.which("uv"),
            "export",
            "--frozen",
            "--no-dev",
            "--no-emit-project",
            "--no-header",
            "--format",
            "requirements-txt",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    lines = completed.stdout.splitlines()
    pins = [line.split(" ", 1)[0] for line in lines if line and not line.startswith((" ", "#"))]
    litellm = [pin for pin in pins if pin.startswith("litellm==")]
    assert len(litellm) == 1 and Version(litellm[0].split("==", 1)[1]) in SECURE_LITELLM
    assert "litellm==1.93.2" not in completed.stdout
    scanner = [line for line in lines if line.startswith("cisco-ai-mcp-scanner @ ")]
    assert len(scanner) == 1 and f"cisco_ai_mcp_scanner-{MCP_SCANNER_VERSION}-py3-none-any.whl" in scanner[0]
    mcp = [pin for pin in pins if pin.startswith("mcp==")]
    assert len(mcp) == 1 and Version(mcp[0].split("==", 1)[1]) >= Version("2.2.0")
    # Every pinned package carries a hash, so installers can use --require-hashes --no-deps.
    assert completed.stdout.count("--hash=sha256:") >= len(pins)


def test_checker_is_run_by_the_dependency_check_ci_job() -> None:
    text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "check_python_dependency_metadata.py" in text
