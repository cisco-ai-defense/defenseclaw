# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Pure-model tests for the p59 TUI fixes (GAP-2351, 2358, 2367, 2374)."""

from __future__ import annotations

import pytest
from defenseclaw.tui.models import HintState
from defenseclaw.tui.panels.setup import observability_wizard_fields
from defenseclaw.tui.services.catalog_state import SkillsPanelModel, skill_actions
from defenseclaw.tui.services.vault_state import (
    PROMPT_ADD_HOST,
    PROMPT_ADD_NAME,
    PROMPT_ADD_VALUE,
    PROMPT_BIND,
    PROMPT_RENAME,
    VaultPanelModel,
)
from defenseclaw.tui.widgets.hint_bar import HintEngine


@pytest.mark.parametrize("preset", ["otlp", "splunk-hec", "splunk-enterprise"])
def test_private_network_toggle_is_offered_where_the_cli_error_asks_for_it(preset: str) -> None:
    # GAP-2351: the error says to add --allow-private-networks, so the form needs the field.
    fields = {f.label: f for f in observability_wizard_fields(preset, {"config_version": 8})}
    field = fields["Allow Private Networks"]
    assert field.flag == "--allow-private-networks"
    assert field.value == "no"


def test_private_network_toggle_is_not_added_to_other_presets() -> None:
    labels = {f.label for f in observability_wizard_fields("datadog", {"config_version": 8})}
    assert "Allow Private Networks" not in labels


@pytest.mark.parametrize(
    ("prompt", "bad", "good"),
    [
        (PROMPT_ADD_NAME, "bad name!", "STRIPE_KEY"),
        (PROMPT_RENAME, "1abc", "_ok"),
        (PROMPT_ADD_HOST, "https://api.stripe.com/v1", "api.stripe.com"),
        (PROMPT_BIND, "api stripe", "api.stripe.com"),
    ],
)
def test_vault_prompt_reports_why_text_is_refused(prompt: str, bad: str, good: str) -> None:
    # GAP-2358: the editor shows this under the box and keeps what was typed.
    model = VaultPanelModel(entries=[{"name": "X"}])
    assert model.prompt_error(prompt, bad)
    assert model.prompt_error(prompt, good) is None
    assert model.prompt_error(prompt, "") is None


def test_vault_value_prompt_is_never_refused_by_the_validator() -> None:
    assert VaultPanelModel().prompt_error(PROMPT_ADD_VALUE, "any secret value ! ") is None


def test_quarantined_skill_is_not_offered_scan() -> None:
    # GAP-2367: the scan cannot find a quarantined skill; Restore is offered instead.
    keys = [a.key for a in skill_actions("quarantined")]
    assert "s" not in keys
    assert "r" in keys
    assert "s" in [a.key for a in skill_actions("allowed")]


def test_scan_key_on_a_quarantined_skill_says_why() -> None:
    model = SkillsPanelModel()
    model.apply_json(
        '{"skills": [{"name": "dangerous", "actions": {"file": "quarantine"}, "source": "enforcement"}]}'
    )
    row = model.selected()
    assert row is not None and row.status == "quarantined"
    action = model.direct_action("s", origin="skills")
    assert action.intent is None
    assert "quarantined" in action.hint


def test_alerts_detail_hint_advertises_scrolling() -> None:
    # GAP-2374: at 80x24 the detail is cut off; the hint says how to read the rest.
    hint = HintEngine().hint_for(HintState(active_panel="alerts", total_alerts=3, panel_view="detail"))
    assert "PgUp/PgDn scroll detail" in hint
    plain = HintEngine().hint_for(HintState(active_panel="alerts", total_alerts=3))
    assert "PgUp/PgDn" not in plain
