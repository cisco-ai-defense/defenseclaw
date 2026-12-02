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

"""Centralized resolution of bundled data and repo-relative resources.

Wheel install (production):
    <site-packages>/defenseclaw/_data/policies/
    <site-packages>/defenseclaw/_data/skills/codeguard/
    <site-packages>/defenseclaw/_data/splunk_local_bridge/
    <site-packages>/defenseclaw/_data/local_observability_stack/
    <site-packages>/defenseclaw/_data/splunk_o11y_dashboards/

Editable install (dev):
    <repo>/policies/
    <repo>/skills/codeguard/
    <repo>/bundles/splunk_local_bridge/
    <repo>/bundles/local_observability_stack/
    <repo>/bundles/splunk_o11y_dashboards/
    <repo>/extensions/defenseclaw/

Every resolver tries _data/ first (wheel), then repo-relative (dev).
"""

from __future__ import annotations

import os
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent
_DATA_DIR = _PKG_DIR / "_data"
_REPO_ROOT = _PKG_DIR.parent.parent


def _first_existing(*candidates: Path) -> Path:
    """Return the first candidate directory that exists, or the first candidate."""
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


def bundled_policies_dir() -> Path:
    """YAML policy files (default.yaml, strict.yaml, etc.)."""
    return _first_existing(
        _DATA_DIR / "policies",
        _REPO_ROOT / "policies",
    )


def bundled_rego_dir() -> Path:
    """Rego modules for OPA."""
    return _first_existing(
        _DATA_DIR / "policies" / "rego",
        _REPO_ROOT / "policies" / "rego",
    )


def bundled_codeguard_dir() -> Path:
    """CodeGuard skill source (SKILL.md, skill.yaml, main.py)."""
    return _first_existing(
        _DATA_DIR / "skills" / "codeguard",
        _REPO_ROOT / "skills" / "codeguard",
    )


def bundled_splunk_bridge_dir() -> Path:
    """Vendored Splunk local bridge runtime."""
    # The source checkout is authoritative during development; ``_data`` is
    # build staging and may be stale. Installed wheels do not contain the
    # repository ``bundles`` directory and therefore resolve packaged data.
    repo_package = _REPO_ROOT / "cli" / "defenseclaw"
    in_source_checkout = (_REPO_ROOT / "pyproject.toml").is_file()
    try:
        in_source_checkout = in_source_checkout and repo_package.resolve() == _PKG_DIR.resolve()
    except OSError:
        in_source_checkout = False
    if in_source_checkout:
        return _first_existing(
            _REPO_ROOT / "bundles" / "splunk_local_bridge",
            _DATA_DIR / "splunk_local_bridge",
        )
    return _DATA_DIR / "splunk_local_bridge"


def bundled_local_observability_dir() -> Path:
    """Vendored local observability stack (OTel Collector + Prom + Loki + Tempo + Grafana).

    Ships the same compose-driven layout that historically lived under
    ``deploy/observability/``. The stack is seeded into the user's data
    directory by ``defenseclaw init`` so operators can customize
    dashboards / alert rules in place without editing the Python wheel.
    """
    # In a source checkout the maintained bundle is authoritative. The
    # ignored ``_data`` tree is build staging and can be stale between
    # ``make _bundle-data`` runs; preferring it made local setup silently miss
    # newly added dashboards and collector configuration. Installed wheels do
    # not contain ``bundles/``, so they continue to resolve packaged data.
    return _first_existing(
        _REPO_ROOT / "bundles" / "local_observability_stack",
        _DATA_DIR / "local_observability_stack",
    )


def bundled_splunk_o11y_dashboards_dir() -> Path:
    """Terraform dashboard bundle for Splunk Observability Cloud."""
    return _first_existing(
        _DATA_DIR / "splunk_o11y_dashboards",
        _REPO_ROOT / "bundles" / "splunk_o11y_dashboards",
    )


def bundled_splunk_o11y_dashboards_terraform_dir() -> Path:
    """Terraform module path for the Splunk Observability Cloud dashboard bundle."""
    return bundled_splunk_o11y_dashboards_dir() / "terraform"


def bundled_extensions_dir() -> Path:
    """Built OpenClaw plugin (package.json + dist/)."""
    dc_home = Path.home() / ".defenseclaw"
    return _first_existing(
        dc_home / "extensions" / "defenseclaw",
        _REPO_ROOT / "extensions" / "defenseclaw",
    )


def bundled_guardrail_profiles_dir() -> Path | None:
    """Guardrail rule-pack profile directory (default/strict/permissive)."""
    candidates = [
        _DATA_DIR / "policies" / "guardrail",
        _REPO_ROOT / "policies" / "guardrail",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    return None


def bundled_guardrail_use_cases_dir() -> Path | None:
    """Opt-in guardrail protection packs (``guardrail-use-cases/<name>/``)."""
    candidates = [
        _DATA_DIR / "policies" / "guardrail-use-cases",
        _REPO_ROOT / "policies" / "guardrail-use-cases",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    return None


def bundled_tool_chains_file() -> Path | None:
    """Catalog of the fixed bounded tool-call chains, generated from Go."""
    candidates = [
        _DATA_DIR / "policies" / "guardrail" / "tool-chains.json",
        _REPO_ROOT / "policies" / "guardrail" / "tool-chains.json",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def bundled_self_protection_rules_file() -> Path | None:
    """Rule ids the gateway reports itself, generated from Go (selfProtectionRules)."""
    candidates = [
        _DATA_DIR / "policies" / "guardrail" / "self-protection-rules.json",
        _REPO_ROOT / "policies" / "guardrail" / "self-protection-rules.json",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def bundled_mcp_yara_rules_dir() -> Path | None:
    """DefenseClaw's supplemental MCP tool-description YARA rules."""
    candidates = [
        _DATA_DIR / "policies" / "yara" / "mcp-tools",
        _REPO_ROOT / "policies" / "yara" / "mcp-tools",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def scripts_dir() -> str:
    """Return the paths to the scripts/ directory in the repository."""
    candidate = _REPO_ROOT / "scripts"
    return str(candidate) if candidate.is_dir() else str(_REPO_ROOT)


def splunk_bridge_bin(data_dir: str) -> str | None:
    """Locate the splunk-claw-bridge executable.

    Checks the user's seeded copy (~/.defenseclaw/splunk-bridge/) first,
    then the bundled source.
    """
    candidates = [
        os.path.join(data_dir, "splunk-bridge", "bin", "splunk-claw-bridge"),
        str(bundled_splunk_bridge_dir() / "bin" / "splunk-claw-bridge"),
    ]
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def local_observability_bridge_bin(data_dir: str) -> str | None:
    """Locate the openclaw-observability-bridge executable.

    Checks the user's seeded copy (~/.defenseclaw/observability-stack/)
    first, then the bundled source. The bridge is used by
    ``defenseclaw setup local-observability`` to drive a docker compose
    stack with Prometheus, Loki, Tempo, Grafana, and an OTel Collector
    on loopback.
    """
    candidates = [
        os.path.join(data_dir, "observability-stack", "bin", "openclaw-observability-bridge"),
        str(bundled_local_observability_dir() / "bin" / "openclaw-observability-bridge"),
    ]
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None
