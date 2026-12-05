# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Customer Grafana export keeps datasource and canonical label contracts."""

import gzip
import json
from pathlib import Path

from click.testing import CliRunner
from defenseclaw.main import cli


def test_customer_label_map_matches_generated_metric_catalog():
    root = Path(__file__).resolve().parents[2]
    with gzip.open(root / "schemas/telemetry/runtime/compatibility/local-observability-v1.json.gz", "rt") as source:
        catalog = json.load(source)
    expected = {
        family["event_name"].replace(".", "_"): {
            short: canonical.replace(".", "_")
            for canonical, short in family["projection"].get("label_projection", {}).get("mappings", [])
        }
        for family in catalog["families"] if family["signal"] == "metrics"
    }
    actual = json.loads((root / "bundles/local_observability_stack/grafana/canonical-metric-labels.json").read_text())
    assert actual == expected


def test_dashboard_export_uses_customer_sources_and_canonical_metric_labels(tmp_path):
    output = tmp_path / "customer-dashboards"
    result = CliRunner().invoke(cli, ["observability", "dashboards", "export", str(output)])
    assert result.exit_code == 0, result.output
    dashboards = sorted(output.glob("*.json"))
    assert len(dashboards) >= 21
    for path in dashboards:
        raw = path.read_text()
        assert "defenseclaw-prometheus" not in raw
        assert "defenseclaw-loki" not in raw
        assert "defenseclaw-tempo" not in raw
        dashboard = json.loads(raw)
        variables = {item["name"]: item for item in dashboard["templating"]["list"]}
        for name in ("ds_prometheus", "ds_loki", "ds_tempo"):
            assert variables[name]["type"] == "datasource"
    connectors = (output / "defenseclaw-connectors.json").read_text()
    assert "defenseclaw_connector_source=~" in connectors
    assert "${ds_prometheus}" in connectors
    assert "${ds_loki}" in connectors

    second = CliRunner().invoke(cli, ["observability", "dashboards", "export", str(output)])
    assert second.exit_code != 0
