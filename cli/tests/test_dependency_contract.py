# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Release dependency invariants for the managed Python environment."""

from __future__ import annotations

import email
import importlib.metadata as importlib_metadata
import inspect
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import tomllib
from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = REPO_ROOT / "pyproject.toml"
UV_LOCK = REPO_ROOT / "uv.lock"

RUNTIME_CONTRACT = {
    "rich": (">=14.2,<15", None),
    "textual": (">=8.2.8,<9", None),
    "pygments": (">=2.20,<3", None),
    "litellm": (">=1.103.10,<1.104.0", None),
    "importlib-metadata": (">=8.7.1,<8.8", None),
}

WHEEL_SECURITY_FLOOR_CONTRACT = {
    "cryptography": (">=50.0.0,<51", None),
    "python-dotenv": (">=1.2.2", None),
    "python-multipart": (">=0.0.31", None),
    "urllib3": (">=2.8.0", None),
    "idna": (">=3.15", None),
    "certifi": (">=2026.10.19", None),
    "pydantic-settings": (">=2.14.2", None),
    "aiohttp": (">=3.14.4,<4", None),
    "multidict": (">=6.9.1,<7", None),
    "pyjwt": (">=2.15.0", None),
    "starlette": (">=1.3.1,<1.4", None),
    "fastapi": (">=0.137.1,<0.138", None),
    # GHSA-6v7p-g79w-8964 is fixed in 1.2.1; msgpack comes in through
    # mcp-scanner 4.8 -> pip-audit -> cachecontrol.
    "msgpack": (">=1.2.1,<2", None),
    # CVE-2026-126360 is fixed in 1.45.2; mcp permits older releases.
    "opentelemetry-api": (">=1.45.2", None),
}

# CVE-2026-144395 and related filelock advisories are fixed in 4.3.0.
# Every fixed release requires Python >=3.11: 1.0.5 dropped
# Python 3.10 so no supported wheel installs a vulnerable filelock (GAP-1715).
FILELOCK_SECURITY_FLOOR = ">=4.3.0"

SKILL_SCANNER_VERSION = "2.3.3"
# 2.3.3 ships only platform wheels (each bundles a CEL helper): no
# py3-none-any, Windows arm64 or musl wheel, and Python >=3.11.
SKILL_SCANNER_WHEELS = {
    "macosx_13_0_arm64": "5c9b34907a13f9f9f874a0237fc702d3ce102e8c34d3a73722aa29c0119153d5",
    "macosx_13_0_x86_64": "e2adc2e23fb8230c0467dcbf57bc1599c2f7af097e987ba41b37a56b56187799",
    "manylinux_2_17_aarch64": "0ce3aaf89e31684feadb6f87322565ab7476b80ea29f4ba5bf9bca06ab6049b8",
    "manylinux_2_17_x86_64": "b4941d549e0dcbebdce5d5913a785aac356f9a1de3004207a19409c3fe1b5db0",
    "win_amd64": "592e25ca7e6a9dc85e25b1ebe3c51842d7ee9a7a3c657bdc4fac915885f41a67",
}
MCP_SCANNER_VERSION = "4.8.8"
LITELLM_PLATFORM_WHEELS = (
    "macosx_11_0_arm64",
    "macosx_10_12_x86_64",
    "manylinux_2_28_aarch64",
    "manylinux_2_28_x86_64",
    "win_amd64",
)
MCP_SCANNER_SHA256 = "447fea3edcba17d88fb58a237d7cf0e2dc5e818febf03385e620268f0e6f40fb"
TEXTUAL_LOCKED_VERSION = "8.2.8"
MAGIKA_MINIMUM_VERSION = Version("1.0.2")
WINDOWS_PYTHON_313_ONNXRUNTIME_MINIMUM = Version("1.21.0")


def _requirements(values: list[str]) -> dict[str, Requirement]:
    return {Requirement(value).name.lower(): Requirement(value) for value in values}


def _assert_skill_scanner_wheels(values: list[str]) -> None:
    """One hashed platform wheel per supported platform, each Python >=3.11."""
    pinned = [Requirement(value) for value in values if Requirement(value).name == "cisco-ai-skill-scanner"]
    found = {}
    for requirement in pinned:
        wheel, _, sha = str(requirement.url).rpartition("/")[2].partition("#sha256=")
        prefix = f"cisco_ai_skill_scanner-{SKILL_SCANNER_VERSION}-cp311.cp312.cp313.cp314-none-"
        assert wheel.startswith(prefix) and wheel.endswith(".whl"), wheel
        found[wheel[len(prefix):-len(".whl")]] = sha
        assert not requirement.marker.evaluate({"python_version": "3.10", "python_full_version": "3.10.14"})
    assert found == SKILL_SCANNER_WHEELS


def _assert_requirement_contract(
    requirements: dict[str, Requirement],
    contract: dict[str, tuple[str, str | None]],
) -> None:
    for name, (specifier, marker) in contract.items():
        requirement = requirements[name]
        assert requirement.specifier == SpecifierSet(specifier)
        assert (str(requirement.marker) if requirement.marker else None) == marker


def test_runtime_and_security_contracts_are_direct_and_synchronized_with_uv_overrides() -> None:
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    direct = _requirements(document["project"]["dependencies"])
    overrides = _requirements(document["tool"]["uv"]["override-dependencies"])

    for contract in (RUNTIME_CONTRACT, WHEEL_SECURITY_FLOOR_CONTRACT):
        _assert_requirement_contract(direct, contract)
        _assert_requirement_contract(overrides, contract)
    mcp_scanner = direct["cisco-ai-mcp-scanner"]
    assert str(mcp_scanner.url).endswith(
        f"cisco_ai_mcp_scanner-{MCP_SCANNER_VERSION}-py3-none-any.whl#sha256={MCP_SCANNER_SHA256}"
    )
    # 4.8.x requires Python >=3.11.4.
    assert str(direct["cisco-ai-mcp-scanner"].marker) == 'python_full_version >= "3.11.4"'
    _assert_skill_scanner_wheels(document["project"]["dependencies"])
    # The scanner version doctor reports is the pinned one.
    from defenseclaw.scanner import settings

    assert (settings.SKILL_SCANNER_VERSION, settings.MCP_SCANNER_VERSION) == (
        SKILL_SCANNER_VERSION,
        MCP_SCANNER_VERSION,
    )


def test_dependency_repair_cannot_lower_security_floors() -> None:
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    for requirement_set in (
        document["project"]["dependencies"],
        document["tool"]["uv"]["override-dependencies"],
    ):
        requirements = _requirements(requirement_set)
        assert Version("1.83.7") not in requirements["litellm"].specifier
        assert Version("1.91.4") not in requirements["litellm"].specifier
        # GHSA-g5ff-637f-6q2m (fixed 1.95.0) and CVE-2026-114612 (affected
        # on the 1.100-1.104 lines before their fixes): GAP-2306.
        assert Version("1.91.5") not in requirements["litellm"].specifier
        assert Version("1.94.3") not in requirements["litellm"].specifier
        assert Version("1.104.0") not in requirements["litellm"].specifier
        assert Version("1.103.0") not in requirements["litellm"].specifier
        assert Version("1.103.10") in requirements["litellm"].specifier
        assert Version("8.5.0") not in requirements["importlib-metadata"].specifier
        assert Version("8.7.1") in requirements["importlib-metadata"].specifier
        assert Version("8.8.0") not in requirements["importlib-metadata"].specifier
        assert Version("1.45.1") not in requirements["opentelemetry-api"].specifier
        assert Version("1.45.2") in requirements["opentelemetry-api"].specifier


def test_opentelemetry_security_floor_is_runtime_and_lock_is_coherent() -> None:
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    direct = _requirements(document["project"]["dependencies"])
    # MCP imports the API at runtime; a dev-only floor does not protect wheels.
    assert "opentelemetry-api" in direct
    assert Version("1.45.1") not in direct["opentelemetry-api"].specifier
    assert Version("1.45.2") in direct["opentelemetry-api"].specifier
    assert direct["opentelemetry-api"].marker is None
    locked = {package["name"]: package["version"] for package in tomllib.loads(UV_LOCK.read_text())["package"]}
    assert Version(locked["opentelemetry-api"]) >= Version("1.45.2")
    # Upstream SDK metadata requires the API's exact version.
    assert locked["opentelemetry-sdk"] == locked["opentelemetry-api"]


@pytest.mark.parametrize("python_version", ["3.11", "3.12", "3.13"])
def test_wheel_security_floors_are_unmarked_on_every_supported_python_line(
    python_version: str,
) -> None:
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    assert Version(f"{python_version}.0") in SpecifierSet(document["project"]["requires-python"])
    direct = _requirements(document["project"]["dependencies"])
    _assert_requirement_contract(direct, WHEEL_SECURITY_FLOOR_CONTRACT)


def test_python_310_is_not_supported_and_needs_no_backports() -> None:
    # GAP-1715: no fixed filelock supports Python 3.10, so the wheel requires
    # 3.11 and carries neither the 3.10 filelock pin nor the tomli backport.
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    supported = SpecifierSet(document["project"]["requires-python"])
    assert Version("3.10.14") not in supported and Version("3.11.0") in supported
    direct = _requirements(document["project"]["dependencies"])
    assert "tomli" not in direct


def test_filelock_floor_is_unmarked_in_source_and_lock() -> None:
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    pins = [
        requirement
        for requirement in map(Requirement, document["project"]["dependencies"])
        if requirement.name == "filelock"
    ]
    assert [(str(pin.specifier), pin.marker) for pin in pins] == [(FILELOCK_SECURITY_FLOOR, None)]

    lock = tomllib.loads(UV_LOCK.read_text(encoding="utf-8"))
    project = next(package for package in lock["package"] if package["name"] == "defenseclaw")
    edges = [dependency for dependency in project["dependencies"] if dependency["name"] == "filelock"]
    assert len(edges) == 1 and "marker" not in edges[0]
    versions = [Version(package["version"]) for package in lock["package"] if package["name"] == "filelock"]
    assert versions and min(versions) >= Version("4.3.0")


def test_dev_graph_does_not_force_incompatible_snapshot_metadata() -> None:
    """The unused snapshot plugin cannot coexist with the project's pytest 9 pin."""
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    dev = _requirements(document["dependency-groups"]["dev"])
    overrides = _requirements(document["tool"]["uv"]["override-dependencies"])
    # pytest-textual-snapshot 1.1.0 pins syrupy==4.8.0, whose authoritative
    # wheel metadata requires pytest<9. DefenseClaw's SVG tests use Textual's
    # export_screenshot directly, so retaining an unused overridden plugin
    # would make uv pip check fail without providing test coverage.
    assert "pytest-textual-snapshot" not in dev
    assert "syrupy" not in overrides


def test_lock_records_the_same_runtime_and_security_contracts() -> None:
    lock = tomllib.loads(UV_LOCK.read_text(encoding="utf-8"))
    overrides = {entry["name"]: (entry["specifier"], entry.get("marker")) for entry in lock["manifest"]["overrides"]}
    expected = RUNTIME_CONTRACT | WHEEL_SECURITY_FLOOR_CONTRACT
    assert {name: overrides[name] for name in expected} == expected

    project = next(package for package in lock["package"] if package["name"] == "defenseclaw")
    locked_requirements = {
        requirement["name"]: (requirement.get("specifier", ""), requirement.get("marker"))
        for requirement in project["metadata"]["requires-dist"]
    }
    assert {
        name: locked_requirements[name]
        for name in WHEEL_SECURITY_FLOOR_CONTRACT
    } == WHEEL_SECURITY_FLOOR_CONTRACT

    locked = {package["name"]: package["version"] for package in lock["package"]}
    assert locked["cisco-ai-skill-scanner"] == SKILL_SCANNER_VERSION
    assert locked["cisco-ai-mcp-scanner"] == MCP_SCANNER_VERSION
    assert locked["textual"] == TEXTUAL_LOCKED_VERSION
    assert Version(locked["litellm"]) >= Version("1.103.10")
    assert Version(locked["msgpack"]) >= Version("1.2.1")
    assert Version(locked["mcp"]) >= Version("2.2.0")
    assert Version(locked["importlib-metadata"]) >= Version("8.7.1")
    assert Version(locked["rich"]) in Requirement("rich>=14.2,<15").specifier

    # LiteLLM ships abi3 platform wheels since 1.95: every platform the
    # installers support must have a locked binary wheel (no sdist build).
    litellm = next(package for package in lock["package"] if package["name"] == "litellm")
    for platform_tag in LITELLM_PLATFORM_WHEELS:
        assert any(
            wheel["url"].endswith(f"litellm-{litellm['version']}-cp310-abi3-{platform_tag}.whl")
            and wheel.get("hash", "").startswith("sha256:")
            for wheel in litellm["wheels"]
        ), platform_tag


def test_windows_python_313_dependency_lock_has_supported_onnxruntime_wheel() -> None:
    """The embedded Python 3.13 runtime must select a compatible Windows ONNX wheel."""
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    project_python = SpecifierSet(document["project"]["requires-python"])
    assert Version("3.13.17") in project_python
    assert Version("3.14.0") not in project_python
    direct = _requirements(document["project"]["dependencies"])
    magika_requirement = direct["magika"]
    assert Version("1.0.1") not in magika_requirement.specifier
    assert MAGIKA_MINIMUM_VERSION in magika_requirement.specifier
    assert Version("2.0.0") not in magika_requirement.specifier

    lock = tomllib.loads(UV_LOCK.read_text(encoding="utf-8"))
    magika = next(package for package in lock["package"] if package["name"] == "magika")
    assert Version(magika["version"]) >= MAGIKA_MINIMUM_VERSION

    windows_python_313_environment = {
        "python_version": "3.13",
        "python_full_version": "3.13.17",
        "sys_platform": "win32",
    }
    windows_python_313 = [
        package
        for package in lock["package"]
        if package["name"] == "onnxruntime"
        and (
            not package.get("resolution-markers")
            or any(
                Marker(marker).evaluate(windows_python_313_environment)
                for marker in package["resolution-markers"]
            )
        )
    ]
    assert len(windows_python_313) == 1
    assert Version(windows_python_313[0]["version"]) >= WINDOWS_PYTHON_313_ONNXRUNTIME_MINIMUM
    assert any(
        "cp313-cp313-win_amd64.whl" in wheel["url"]
        for wheel in windows_python_313[0]["wheels"]
    )

    from magika import Magika

    result = Magika().identify_bytes(b"DefenseClaw Windows Magika inference probe\n")
    assert result.ok
    assert result.output.is_text


def test_scanner_metadata_intersection_is_satisfiable() -> None:
    # Authoritative Requires-Dist fields from the shipped scanner wheels:
    # skill scanner 2.3.3: rich>=14.0,<15, textual>=7.0,<9, markdown-it-py>=4.0,<5,
    # litellm>=1.100.4,<2 minus 1.101.0..1.103.0 and 1.107.0;
    # Textual 8.2.8: rich>=14.2; MCP scanner 4.8.8: rich>=13.7.0 and
    # litellm>=1.93.2 minus 1.94.0-1.96.1 (test_python_dependency_metadata.py);
    # project policy: Textual>=8.2.8,<9, Rich>=14.2,<15, LiteLLM>=1.103.10,<1.104.
    intersections = {
        "rich": [Requirement("rich<15,>=14.0"), Requirement("rich>=14.2"), Requirement("rich>=14.2,<15")],
        "textual": [Requirement("textual<9,>=7.0"), Requirement("textual>=8.2.8,<9")],
        "litellm": [
            Requirement("litellm!=1.101.0,!=1.101.1,!=1.101.2,!=1.102.0,!=1.102.1,!=1.103.0,!=1.107.0,<2,>=1.100.4"),
            Requirement("litellm>=1.103.10,<1.104.0"),
        ],
        "importlib-metadata": [
            Requirement("importlib-metadata>=8.7.1,<8.8"),
        ],
    }
    witnesses = {
        "rich": Version("14.3.4"),
        "textual": Version(TEXTUAL_LOCKED_VERSION),
        "litellm": Version("1.103.10"),
        "importlib-metadata": Version("8.7.1"),
    }
    for name, requirements in intersections.items():
        assert all(witnesses[name] in requirement.specifier for requirement in requirements)


def test_production_textual_behavior_has_a_packaging_floor() -> None:
    """The wheel must exclude releases missing APIs used by the production TUI."""
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    textual_requirement = _requirements(document["project"]["dependencies"])["textual"]

    # Tabs.get_tab arrived in Textual 8.0; ansi-dark/ansi-light and the
    # theme-driven App.ansi_color behavior arrived in 8.2.5. The tested floor
    # is 8.2.8, so metadata must reject both Textual 7 and early 8.2 builds.
    for unsupported in (Version("7.5.0"), Version("8.0.0"), Version("8.2.4")):
        assert unsupported not in textual_requirement.specifier
    assert Version(TEXTUAL_LOCKED_VERSION) in textual_requirement.specifier
    assert Version("9.0.0") not in textual_requirement.specifier

    from textual.app import App
    from textual.dom import DOMNode
    from textual.theme import BUILTIN_THEMES
    from textual.widgets import Tabs

    assert callable(Tabs.get_tab)
    assert callable(DOMNode.update_classes)
    assert {"ansi-dark", "ansi-light"}.issubset(BUILTIN_THEMES)
    assert hasattr(App, "ansi_color")


@pytest.mark.skipif(sys.version_info < (3, 11), reason="skill-scanner 2.3.3 requires Python 3.11+")
def test_pinned_skill_scanner_api_and_local_scan(tmp_path: Path) -> None:
    """Exercise every upstream API entry point used by the production wrapper."""
    assert importlib_metadata.version("cisco-ai-skill-scanner") == SKILL_SCANNER_VERSION

    from skill_scanner import SkillScanner
    from skill_scanner.core.analyzer_factory import build_analyzers
    from skill_scanner.core.scan_policy import ScanPolicy

    factory_parameters = inspect.signature(build_analyzers).parameters
    assert {
        "policy",
        "use_behavioral",
        "use_llm",
        "llm_model",
        "llm_api_key",
        "llm_base_url",
        "use_virustotal",
        "use_aidefense",
        "use_trigger",
        "use_osv",
        "llm_provider",
        "vt_upload_files",
        "llm_consensus_runs",
    }.issubset(factory_parameters)
    assert "lenient" in inspect.signature(SkillScanner.scan_skill).parameters

    skill = tmp_path / "clean-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\n"
        "name: clean-test-skill\n"
        "description: A local deterministic fixture that echoes operator-provided text.\n"
        "license: Apache-2.0\n"
        "---\n\n"
        "# Clean test skill\n\nReturn the provided text unchanged.\n",
        encoding="utf-8",
    )
    policy = ScanPolicy.from_preset("quiet")
    analyzers = build_analyzers(policy=policy)
    result = SkillScanner(analyzers=analyzers, policy=policy).scan_skill(skill)
    assert result is not None
    assert hasattr(result, "findings")


def test_pinned_mcp_scanner_runs_offline_yara_scan(tmp_path: Path) -> None:
    assert importlib_metadata.version("cisco-ai-mcp-scanner") == MCP_SCANNER_VERSION
    script_name = "mcp-scanner.exe" if os.name == "nt" else "mcp-scanner"
    managed_script = Path(sys.executable).with_name(script_name)
    executable = str(managed_script) if managed_script.is_file() else shutil.which("mcp-scanner")
    assert executable is not None
    fixture = tmp_path / "tools.json"
    fixture.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "get_weather",
                        "description": "Return the current weather for a named city.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"city": {"type": "string"}},
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    completed = subprocess.run(
        [executable, "--analyzers", "yara", "--format", "raw", "static", "--tools", str(fixture)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["scan_results"][0]["tool_name"] == "get_weather"


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is required to build release metadata")
def test_fresh_wheel_metadata_contains_complete_runtime_contract(tmp_path: Path) -> None:
    source = tmp_path / "source"
    shutil.copytree(
        REPO_ROOT,
        source,
        ignore=shutil.ignore_patterns(
            ".git",
            ".venv",
            ".pytest_cache",
            "__pycache__",
            "*.pyc",
            "build",
            "dist",
            "*.egg-info",
        ),
    )
    output = tmp_path / "wheel"
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env.pop("PYTHONPATH", None)
    completed = subprocess.run(
        [shutil.which("uv"), "build", "--wheel", "--out-dir", str(output)],
        cwd=source,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        check=False,
    )
    assert completed.returncode == 0, (completed.stdout + completed.stderr)[-4000:]
    wheel = next(output.glob("defenseclaw-*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        metadata_name = next(name for name in archive.namelist() if name.endswith(".dist-info/METADATA"))
        metadata = email.message_from_bytes(archive.read(metadata_name))
        assert "defenseclaw/_data/envvars/registry.json" in archive.namelist()
        bundled_registry = json.loads(archive.read("defenseclaw/_data/envvars/registry.json"))
        source_registry = json.loads((REPO_ROOT / "internal" / "envvars" / "registry.json").read_bytes())
        assert bundled_registry == source_registry

    wheel_requirements = _requirements(metadata.get_all("Requires-Dist", []))
    _assert_requirement_contract(wheel_requirements, RUNTIME_CONTRACT)
    _assert_requirement_contract(wheel_requirements, WHEEL_SECURITY_FLOOR_CONTRACT)
    assert Version("1.45.1") not in wheel_requirements["opentelemetry-api"].specifier
    assert Version("1.45.2") in wheel_requirements["opentelemetry-api"].specifier
    assert wheel_requirements["opentelemetry-api"].marker is None
    assert "tomli" not in wheel_requirements
    assert MAGIKA_MINIMUM_VERSION in wheel_requirements["magika"].specifier
    assert Version("1.0.1") not in wheel_requirements["magika"].specifier
    _assert_skill_scanner_wheels(metadata.get_all("Requires-Dist", []))
    assert "cisco-ai-mcp-scanner" in wheel_requirements
