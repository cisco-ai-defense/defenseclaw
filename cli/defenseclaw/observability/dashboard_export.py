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
_LOCAL_ONLY_QUERY_MARKERS = ("defenseclaw_agent_span_", "defenseclaw_fleet_", "slo:defenseclaw_")


def _labels_for_expression(expression: str, mapping: dict[str, dict[str, str]]) -> dict[str, str]:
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
    return replacements


def _canonical_expression(expression: str, mapping: dict[str, dict[str, str]]) -> str:
    for short, canonical in sorted(_labels_for_expression(expression, mapping).items(), key=lambda item: -len(item[0])):
        # Keep Grafana variable names, such as $connector, intact.
        expression = re.sub(r"(?<![\w$])" + re.escape(short) + r"(?![\w])", canonical, expression)
    return expression


def _project(value: Any, mapping: dict[str, dict[str, str]], key: str = "") -> Any:
    if isinstance(value, dict):
        projected = {name: _project(child, mapping, name) for name, child in value.items()}
        if isinstance(value.get("expr"), str) and isinstance(value.get("legendFormat"), str):
            legend = projected["legendFormat"]
            labels = _labels_for_expression(value["expr"], mapping)
            for short, canonical in sorted(labels.items(), key=lambda item: -len(item[0])):
                legend = re.sub(r"{{\s*" + re.escape(short) + r"\s*}}", "{{" + canonical + "}}", legend)
            projected["legendFormat"] = legend
        return projected
    if isinstance(value, list):
        return [_project(child, mapping) for child in value]
    if isinstance(value, str):
        if key in _EXPRESSION_KEYS:
            value = _canonical_expression(value, mapping)
        # Grafana embeds datasource UIDs inside data-link URLs as well as
        # datasource objects. Replace them in both locations.
        for source, (name, _) in _SOURCES.items():
            value = value.replace(source, "${" + name + "}")
        return value
    return value


def _customer_panels(value: Any) -> Any:
    """Explain queries whose series the bundled local collector creates."""
    if isinstance(value, list):
        return [_customer_panels(item) for item in value]
    if not isinstance(value, dict):
        return value
    targets = value.get("targets", [])
    if isinstance(targets, list) and any(
        isinstance(target, dict) and isinstance(target.get("expr"), str) and any(
            marker in target["expr"] for marker in _LOCAL_ONLY_QUERY_MARKERS
        )
        for target in targets
    ):
        panel = {key: item for key, item in value.items() if key in {"id", "gridPos", "transparent"}}
        panel["title"] = value.get("title", "Collector processing")
        panel["type"] = "text"
        panel["options"] = {
            "mode": "markdown",
            "content": "This view needs span-to-metrics processing, a recording rule, or the separate Fleet service. "
                       "The bundled local stack or Fleet service creates that series; a customer OTLP destination "
                       "does not create it by itself.",
        }
        return panel
    return {key: _customer_panels(item) for key, item in value.items()}


def export_dashboards(output: Path) -> int:
    """Write a fresh importable dashboard directory; refuse existing output."""
    bundle = bundled_local_observability_dir() / "grafana"
    mapping = json.loads((bundle / "canonical-metric-labels.json").read_text(encoding="utf-8"))
    # Fleet counters come from a separate Fleet service, not customer OTLP.
    sources = [source for source in sorted((bundle / "dashboards").glob("*.json"))
               if source.name != "defenseclaw-fleet.json"]
    if not sources:
        raise ValueError("bundled Grafana dashboards are missing")
    rendered = []
    for source in sources:
        dashboard = _customer_panels(_project(json.loads(source.read_text(encoding="utf-8")), mapping))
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
