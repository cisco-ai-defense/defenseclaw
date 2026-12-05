# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Operator guidance for managed observability rollout and empty boards."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_managed_rollout_recommends_redaction_before_enrollment():
    for relative in (
        "docs-site/content/docs/enterprise/operations.mdx",
        "docs-site/content/docs/observability/index.mdx",
    ):
        content = (ROOT / relative).read_text()
        assert "redaction_profile" in content
        assert "sensitive" in content and "strict" in content
        assert "default is `none`" in content


def test_discovery_and_usage_boards_explain_missing_data():
    for name, expected in (
        ("defenseclaw-ai-discovery.json", "ai_discovery.enabled"),
        ("defenseclaw-tokenomics.json", "Hook connectors report"),
    ):
        source = ROOT / "bundles/local_observability_stack/grafana/dashboards" / name
        board = json.loads(source.read_text())
        notes = [panel.get("options", {}).get("content", "") for panel in board["panels"] if panel.get("type") == "text"]
        assert any(expected in note for note in notes)
