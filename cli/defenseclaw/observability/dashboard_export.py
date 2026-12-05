# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Export the bundled Grafana boards for a customer's OTLP collector."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from defenseclaw.paths import bundled_local_observability_dir

_SOURCES = {
    "defenseclaw-prometheus": ("ds_prometheus", "prometheus"),
    "defenseclaw-loki": ("ds_loki", "loki"),
    "defenseclaw-tempo": ("ds_tempo", "tempo"),
}
_EXPRESSION_KEYS = frozenset({"expr", "definition", "query"})


def _canonical_expression(expression: str, mapping: dict[str, dict[str, str]]) -> str:
    matched = [
        labels
        for name, labels in mapping.items()
        if re.search(r"(?<![\w])" + re.escape(name) + r"(?:_total|_bucket|_sum|_count)?(?![\w])", expression)
    ]
    replacements: dict[str, str] = {}
    for labels in matched:
        for short, canonical in labels.items():
            if short in replacements and replacements[short] != canonical:
                raise ValueError(f"ambiguous canonical metric label {short!r}")
            replacements[short] = canonical
    for short, canonical in sorted(replacements.items(), key=lambda item: -len(item[0])):
        # Keep Grafana variable names, such as $connector, intact.
        expression = re.sub(r"(?<![\w$])" + re.escape(short) + r"(?![\w])", canonical, expression)
    return expression


def _project(value: Any, mapping: dict[str, dict[str, str]], key: str = "") -> Any:
    if isinstance(value, dict):
        return {name: _project(child, mapping, name) for name, child in value.items()}
    if isinstance(value, list):
        return [_project(child, mapping) for child in value]
    if isinstance(value, str):
        if value in _SOURCES:
            return "${" + _SOURCES[value][0] + "}"
        if key in _EXPRESSION_KEYS:
            return _canonical_expression(value, mapping)
    return value


def export_dashboards(output: Path) -> int:
    """Write a fresh importable dashboard directory; refuse existing output."""
    bundle = bundled_local_observability_dir() / "grafana"
    mapping = json.loads((bundle / "canonical-metric-labels.json").read_text(encoding="utf-8"))
    sources = sorted((bundle / "dashboards").glob("*.json"))
    if not sources:
        raise ValueError("bundled Grafana dashboards are missing")
    rendered = []
    for source in sources:
        dashboard = _project(json.loads(source.read_text(encoding="utf-8")), mapping)
        variables = dashboard.setdefault("templating", {}).setdefault("list", [])
        existing = {variable.get("name") for variable in variables}
        for name, kind in _SOURCES.values():
            if name not in existing:
                variables.insert(0, {
                    "name": name, "label": kind.title() + " datasource", "type": "datasource",
                    "query": kind, "refresh": 1,
                })
        rendered.append((source.name, json.dumps(dashboard, indent=2, ensure_ascii=False) + "\n"))
    output.mkdir(parents=True, exist_ok=False)
    for name, content in rendered:
        (output / name).write_text(content, encoding="utf-8")
    return len(sources)
