# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Splunk Observability Terraform reads only metrics the v8 registry emits.

A SignalFlow ``data('name')`` on a metric nobody emits renders an empty chart
and a detector that can never fire, and nothing in Splunk says why. Every
metric the bundled charts and detectors read must therefore be a current v8
instrument, and the dimensions a DefenseClaw instrument is filtered or grouped
by must be its projected labels or a resource attribute.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _load_read_logical_asset():
    path = ROOT / "scripts/telemetry_runtime_assets.py"
    spec = importlib.util.spec_from_file_location("telemetry_runtime_assets", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.read_logical_asset


read_logical_asset = _load_read_logical_asset()
TERRAFORM = ROOT / "bundles/splunk_o11y_dashboards/terraform"
V8_SCHEMAS = ROOT / "schemas/telemetry/v8"
CATALOG = "schemas/telemetry/generated/catalog.json"
LOCAL_PROFILE = "schemas/telemetry/generated/compatibility/local-observability-v1.json"

_METRIC_CALL = re.compile(r"\b(data|histogram)\(\s*(['\"])([^'\"]+)\2")
_FILTER_DIMENSION = re.compile(r"filter\(\s*['\"]([^'\"]+)['\"]")
_GROUP_BY = re.compile(r"by=\[([^\]]*)\]")
_QUOTED = re.compile(r"['\"]([^'\"]+)['\"]")
# Dimensions Splunk Observability adds to every datapoint itself.
_SPLUNK_BUILTIN_DIMENSIONS = {"sf_service"}

EMERGENCY_STOP_INSTRUMENTS = {
    "defenseclaw.emergency_stop.active",
    "defenseclaw.emergency_stop.enforcements",
    "defenseclaw.emergency_stop.layer.state",
}


def _terraform_calls() -> list[tuple[str, int, str, str, str]]:
    """Return (file, line number, function, metric, line) for every metric read."""

    calls: list[tuple[str, int, str, str, str]] = []
    for path in sorted(TERRAFORM.glob("*.tf")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for match in _METRIC_CALL.finditer(line):
                calls.append((path.name, number, match.group(1), match.group(3), line))
    return calls


def _catalog() -> dict:
    return json.loads(read_logical_asset(ROOT, CATALOG))


def _catalog_instruments() -> dict[str, dict]:
    return {
        family["metric"]["instrument_name"]: family
        for family in _catalog()["families"]
        if family.get("signal") == "metrics" and isinstance(family.get("metric"), dict)
    }


def _yaml_instruments() -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(V8_SCHEMAS.glob("*.yaml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for value in document.values() if isinstance(document, dict) else ():
            if not isinstance(value, list):
                continue
            for item in value:
                metric = item.get("metric") if isinstance(item, dict) and item.get("type") == "metric" else None
                if isinstance(metric, dict) and metric.get("instrument_name"):
                    result[str(metric["instrument_name"])] = str(metric.get("instrument_type", ""))
    return result


def _projected_dimensions() -> dict[str, set[str]]:
    """Metric attribute keys as exported: the local profile's label renames applied."""

    aliases: dict[str, dict[str, str]] = {}
    profile = json.loads(read_logical_asset(ROOT, LOCAL_PROFILE))
    for family in profile.get("families", []):
        if family.get("signal") != "metrics":
            continue
        mappings = (family.get("projection") or {}).get("label_projection", {}).get("mappings", [])
        aliases[str(family.get("family_id"))] = {
            str(item[0]): str(item[1]) for item in mappings if isinstance(item, list) and len(item) == 2
        }
    result: dict[str, set[str]] = {}
    for name, family in _catalog_instruments().items():
        renames = aliases.get(family["id"], {})
        result[name] = {
            renames.get(field["ref"], field["ref"])
            for field in family.get("fields", [])
            if field.get("role") == "attributes" and isinstance(field.get("ref"), str)
        }
    return result


def _resource_dimensions() -> set[str]:
    return set(_catalog()["resource_attributes"]["fixed_keys"]) | _SPLUNK_BUILTIN_DIMENSIONS


def _dimensions(line: str) -> set[str]:
    dimensions = set(_FILTER_DIMENSION.findall(line))
    for group in _GROUP_BY.findall(line):
        dimensions.update(_QUOTED.findall(group))
    return dimensions


def test_terraform_bundle_reads_metrics() -> None:
    calls = _terraform_calls()

    assert {file for file, *_rest in calls} >= {"main.tf", "detectors.tf"}
    assert len({metric for *_head, metric, _line in calls}) > 50


def test_every_terraform_metric_is_a_current_v8_instrument() -> None:
    known = set(_catalog_instruments()) | set(_yaml_instruments())
    missing = sorted(
        f"{file}:{number}: {metric}"
        for file, number, _function, metric, _line in _terraform_calls()
        if metric not in known
    )

    assert missing == []


def test_generated_catalog_matches_the_v8_schema_sources() -> None:
    # The Terraform check above accepts either authority; they must agree so a
    # metric removed from the YAML cannot survive in a stale catalog.
    assert set(_catalog_instruments()) == set(_yaml_instruments())


def test_histogram_calls_read_histogram_instruments() -> None:
    kinds = {name: family["metric"]["instrument_type"] for name, family in _catalog_instruments().items()}
    wrong = sorted(
        f"{file}:{number}: {metric} is a {kinds.get(metric)}"
        for file, number, function, metric, _line in _terraform_calls()
        if function == "histogram" and kinds.get(metric) != "histogram"
    )

    assert wrong == []


def test_defenseclaw_metric_dimensions_are_projected_labels_or_resource_attributes() -> None:
    # gen_ai.* instruments also arrive as connector-forwarded inbound OTLP,
    # whose attributes the v8 registry does not own; DefenseClaw instruments
    # carry exactly their registered attributes.
    projected = _projected_dimensions()
    resource = _resource_dimensions()
    unknown = sorted(
        f"{file}:{number}: {metric} has no dimension {dimension!r}"
        for file, number, _function, metric, line in _terraform_calls()
        if metric.startswith("defenseclaw.") and len(_METRIC_CALL.findall(line)) == 1
        for dimension in _dimensions(line) - projected.get(metric, set()) - resource
    )

    assert unknown == []


def test_emergency_stop_has_charts_and_detectors() -> None:
    by_file: dict[str, set[str]] = {}
    for file, _number, _function, metric, _line in _terraform_calls():
        by_file.setdefault(file, set()).add(metric)

    assert EMERGENCY_STOP_INSTRUMENTS <= set(_catalog_instruments())
    assert EMERGENCY_STOP_INSTRUMENTS <= by_file["main.tf"]
    assert EMERGENCY_STOP_INSTRUMENTS <= by_file["detectors.tf"]
    detectors = (TERRAFORM / "detectors.tf").read_text(encoding="utf-8")
    for label in (
        "DefenseClawEmergencyStopEngaged",
        "DefenseClawEmergencyStopLayerDegraded",
        "DefenseClawEmergencyStopStateInvalid",
        "DefenseClawEmergencyStopRespawnStorm",
    ):
        assert re.search(rf'detect_label\s*=\s*"{label}"', detectors), label
        assert f".publish('{label}')" in detectors, label


def test_the_metric_extractor_sees_every_call_shape() -> None:
    line = (
        "A = data('defenseclaw.a', filter=filter('layer', 'x') and filter(\"mode\", 'y'))"
        ".sum(by=['host.name', 'outcome']) + histogram(\"defenseclaw.b\")"
    )

    assert [(match.group(1), match.group(3)) for match in _METRIC_CALL.finditer(line)] == [
        ("data", "defenseclaw.a"),
        ("histogram", "defenseclaw.b"),
    ]
    assert _dimensions(line) == {"layer", "mode", "host.name", "outcome"}
