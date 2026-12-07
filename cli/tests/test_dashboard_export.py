# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Customer Grafana export keeps datasource and canonical label contracts."""

import gzip
import json
import re
from pathlib import Path

from click.testing import CliRunner
from defenseclaw.main import cli


def test_customer_label_map_matches_generated_metric_catalog():
    root = Path(__file__).resolve().parents[2]
    with gzip.open(root / "schemas/telemetry/runtime/compatibility/local-observability-v1.json.gz", "rt", encoding="utf-8") as source:
        catalog = json.load(source)
    expected = {}
    unit_suffix = {"ms": ("_milliseconds",), "ns": ("_nanoseconds",), "s": ("_seconds",),
                   "By": ("_bytes",), "USD": ("_USD", "_usd"), "1": ("_ratio",)}
    for family in catalog["families"]:
        if family["signal"] != "metrics":
            continue
        name = family["event_name"].replace(".", "_")
        labels = {}
        for canonical, short in family["projection"].get("label_projection", {}).get("mappings", []):
            labels[short] = canonical.replace(".", "_")
            labels[short.replace(".", "_")] = canonical.replace(".", "_")
        expected[name] = labels
        for suffix in unit_suffix.get(family["projection"].get("unit", ""), ()):
            expected[name + suffix] = labels
    actual = json.loads((root / "bundles/local_observability_stack/grafana/canonical-metric-labels.json").read_text(encoding="utf-8"))
    assert actual == expected


def test_dashboard_export_uses_customer_sources_and_canonical_metric_labels(tmp_path):
    output = tmp_path / "customer-dashboards"
    result = CliRunner().invoke(cli, ["observability", "dashboards", "export", str(output)])
    assert result.exit_code == 0, result.output
    dashboards = sorted(output.glob("*.json"))
    assert len(dashboards) >= 21
    assert not (output / "defenseclaw-fleet.json").exists()
    collector_notes = 0
    for path in dashboards:
        raw = path.read_text(encoding="utf-8")
        assert "defenseclaw-prometheus" not in raw
        assert "defenseclaw-loki" not in raw
        assert "defenseclaw-tempo" not in raw
        dashboard = json.loads(raw)
        variables = {item["name"]: item for item in dashboard["templating"]["list"]}
        for name in ("ds_prometheus", "ds_loki", "ds_tempo"):
            assert variables[name]["type"] == "datasource"
        for panel in dashboard.get("panels", []):
            if panel.get("type") == "text" and "span-to-metrics" in panel.get("options", {}).get("content", ""):
                collector_notes += 1
            for target in panel.get("targets", []):
                expr = target.get("expr", "")
                assert "defenseclaw_agent_span_" not in expr
                assert "slo:defenseclaw_" not in expr
                assert "defenseclaw_fleet_" not in expr
    assert collector_notes >= 9
    connectors = (output / "defenseclaw-connectors.json").read_text(encoding="utf-8")
    assert "defenseclaw_connector_source=~" in connectors
    assert "${ds_prometheus}" in connectors
    assert "${ds_loki}" in connectors
    scanners = (output / "defenseclaw-scanners.json").read_text(encoding="utf-8")
    assert "defenseclaw_scan_duration_milliseconds_bucket{defenseclaw_scan_scanner=" in scanners
    agent_identity = (output / "defenseclaw-agent-identity.json").read_text(encoding="utf-8")
    assert "defenseclaw_agent_discovery_installed_ratio{defenseclaw_connector_source=" in agent_identity
    tokenomics = (output / "defenseclaw-tokenomics.json").read_text(encoding="utf-8")
    assert "label_values(defenseclaw_model_cost_USD_total, defenseclaw_cost_price_entry)" in tokenomics

    mapping = json.loads((Path(__file__).resolve().parents[2] / "bundles/local_observability_stack/grafana/canonical-metric-labels.json").read_text(encoding="utf-8"))
    for path in dashboards:
        board = json.loads(path.read_text(encoding="utf-8"))
        for panel in board.get("panels", []):
            for target in panel.get("targets", []):
                expr = target.get("expr", "")
                families = [
                    name for name in mapping
                    if re.search(r"(?<![\w])" + re.escape(name) + r"(?:_total|_bucket|_sum|_count)?(?![\w])", expr)
                ]
                for short in {short for name in families for short, canonical in mapping[name].items() if short != canonical}:
                    assert not re.search(r"(?<![\w$])" + re.escape(short) + r"(?![\w])", expr), (path.name, short)
                    legend = target.get("legendFormat", "")
                    assert not re.search(r"{{\s*" + re.escape(short) + r"\s*}}", legend), (path.name, short, legend)

    second = CliRunner().invoke(cli, ["observability", "dashboards", "export", str(output)])
    assert second.exit_code != 0
