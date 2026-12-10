# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Inventory panel parity tests."""

from __future__ import annotations

import json

import pytest
from defenseclaw.tui.panels.inventory import (
    FAST_SCAN_CATEGORIES,
    INVENTORY_CATEGORIES,
    InventoryPanelModel,
    InventorySnapshot,
)


def _inventory_payload() -> dict[str, object]:
    return {
        "version": 1,
        "generated_at": "2026-05-20T12:00:00Z",
        "openclaw_config": "~/.openclaw/openclaw.json",
        "claw_home": "~/.openclaw",
        "claw_mode": "codex",
        "connector": "codex",
        "connector_home": "~/.codex",
        "connector_config_files": ["~/.codex/config.toml"],
        "skills": [
            {
                "id": "alpha",
                "source": "local",
                "eligible": True,
                "enabled": True,
                "description": "math helper",
                "policy_verdict": "allowed",
                "scan_findings": 0,
            },
            {
                "id": "beta",
                "source": "registry",
                "eligible": False,
                "enabled": False,
                "policy_verdict": "blocked",
                "policy_detail": "operator block",
                "scan_findings": 2,
                "scan_severity": "HIGH",
            },
            {
                "id": "gamma",
                "source": "local",
                "eligible": True,
                "policy_verdict": "warning",
                "scan_findings": 1,
                "scan_severity": "MEDIUM",
            },
        ],
        "plugins": [
            {
                "id": "plug_a",
                "name": "Tutor",
                "version": "1.0.0",
                "origin": "local",
                "enabled": True,
                "status": "loaded",
                "policy_verdict": "clean",
            },
            {
                "id": "plug_b",
                "name": "Risky",
                "origin": "remote",
                "enabled": False,
                "status": "disabled",
                "policy_verdict": "blocked",
            },
        ],
        "mcp": [{"id": "context7", "source": "codex", "transport": "stdio", "command": "uvx context7"}],
        "agents": [{"id": "default", "model": "gpt-5", "source": "codex", "is_default": True}],
        "tools": [
            {
                "id": "shell",
                "name": "Shell",
                "kind": "config-tool",
                "source": "~/.codex/config.toml",
                "description": "Execute a shell command",
            }
        ],
        "model_providers": [{"id": "openai", "source": "config", "default_model": "gpt-5", "status": "ready"}],
        "memory": [
            {
                "id": "mem",
                "backend": "sqlite",
                "files": 2,
                "chunks": 9,
                "provider": "local",
                "sources": ["notes.md"],
                "workspace": "/tmp/ws",
                "fts_available": True,
                "vector_enabled": False,
            }
        ],
        "errors": [],
        "limitations": [
            {
                "connector": "codex",
                "category": "tools",
                "status": "unsupported",
                "reason": "this connector has no local tool registry to read; its MCP servers are listed under MCP",
            }
        ],
        "summary": {
            "total_items": 10,
            "skills": {"count": 3, "eligible": 2},
            "plugins": {"count": 2, "loaded": 1, "disabled": 1},
            "mcp": {"count": 1},
            "agents": {"count": 1},
            "tools": {"count": 1},
            "model_providers": {"count": 1},
            "memory": {"count": 1},
            "errors": 0,
            "limitations": 1,
            "policy_skills": {"blocked": 1, "allowed": 1, "warning": 1},
            "policy_plugins": {"blocked": 1, "clean": 1},
            "scan_skills": {"scanned": 2, "unscanned": 1, "total_findings": 3},
            "scan_plugins": {"scanned": 1, "unscanned": 1, "total_findings": 0},
        },
    }


def _inventory() -> InventorySnapshot:
    return InventorySnapshot.from_mapping(_inventory_payload())


@pytest.mark.parametrize(
    ("host_agents", "identities", "connector_filter", "expected"),
    [
        ([], [{"agent_id": "agt-1", "connector": "codex"}], "", 1),
        ([{"id": "default", "source": "codex"}], [], "", 1),
        ([], [{"agent_id": "agt-1", "connector": "amp"}], "codex", 0),
    ],
)
def test_inventory_summary_agents_matches_subtab(
    host_agents: list[dict[str, str]],
    identities: list[dict[str, str]],
    connector_filter: str,
    expected: int,
) -> None:
    panel = InventoryPanelModel()
    panel.apply_json(json.dumps({
        "connector": "codex",
        "agents": host_agents,
        "summary": {"agents": {"count": len(host_agents)}},
    }))
    panel.apply_agent_identities(json.dumps({"identities": identities}))
    panel.set_connector_filter(connector_filter)

    summary_count = dict(panel.summary_table_rows())["Agents"]
    badge_count = next(info.count for info in panel.subtab_info() if info.subtab == "agents")
    assert summary_count == str(badge_count) == str(expected)


def test_inventory_load_args_scope_and_only_flag_format() -> None:
    panel = InventoryPanelModel()
    assert panel.load_args() == ("aibom", "scan", "--json")

    panel.set_category_scope(["skills", "plugins"])
    assert panel.load_args() == ("aibom", "scan", "--json", "--only", "skills,plugins")
    assert " " not in panel.load_args()[-1]

    panel.set_category_scope(None)
    assert panel.load_args() == ("aibom", "scan", "--json")
    panel.set_category_scope([])
    assert panel.load_args() == ("aibom", "scan", "--json")


def test_inventory_load_args_follows_focused_connector() -> None:
    # E1: when a connector is focused (multi-connector), Inventory passes
    # --connector so it inventories that connector, not the primary.
    panel = InventoryPanelModel()
    panel.set_connector("codex")
    # Focus off ⇒ no --connector (single-connector behaviour unchanged).
    assert panel.load_args() == ("aibom", "scan", "--json")

    panel.connector_focus_enabled = True
    assert panel.load_args() == ("aibom", "scan", "--json", "--connector", "codex")


def test_inventory_category_scope_filters_unknown_and_toggles() -> None:
    panel = InventoryPanelModel()
    panel.set_category_scope(["skills", "bogus", "plugins"])
    assert panel.category_scope == ("skills", "plugins")

    panel.set_category_scope(["nothing", "real", "here"])
    assert panel.category_scope == ()

    panel.toggle_category("skills")
    panel.toggle_category("plugins")
    assert panel.category_scope == ("skills", "plugins")
    panel.toggle_category("skills")
    assert panel.category_scope == ("plugins",)
    panel.toggle_category("plugins")
    assert panel.category_scope == ()
    panel.toggle_category("bogus")
    assert panel.category_scope == ()


def test_inventory_fast_scan_preset_stability_and_order_independent_check() -> None:
    panel = InventoryPanelModel()
    panel.toggle_fast_scan()
    assert panel.category_scope == FAST_SCAN_CATEGORIES
    assert panel.is_fast_scan() is True

    panel.toggle_fast_scan()
    assert panel.category_scope == ()

    panel.set_category_scope(["agents", "models"])
    panel.toggle_fast_scan()
    assert panel.category_scope == FAST_SCAN_CATEGORIES

    panel.set_category_scope(["mcp", "skills", "plugins"])
    assert panel.is_fast_scan() is True
    assert INVENTORY_CATEGORIES == (
        "skills", "plugins", "mcp", "agents", "tools", "models", "memory", "ide_plugins"
    )


def test_inventory_apply_json_summary_source_and_load_errors() -> None:
    panel = InventoryPanelModel(connector="openclaw")
    panel.apply_json(json.dumps(_inventory_payload()))
    assert panel.loaded is True
    summary = panel.summary_state()
    assert summary is not None
    assert summary.source_label == "Codex"
    assert summary.home_path == "~/.codex"
    assert summary.config_path == "~/.codex/config.toml"
    assert summary.counts["skills"] == "3"
    assert summary.counts["tools"] == "1"
    assert summary.policy_skill_verdicts["blocked"] == "1"
    assert summary.version == "1"
    assert summary.generated_at == "2026-05-20T12:00:00Z"
    assert summary.scan_skill_coverage["total_findings"] == "3"
    assert summary.errors == "0"
    assert summary.limitations == "1"
    rows = dict(panel.summary_table_rows())
    assert "Errors" not in rows
    assert rows["Unsupported capabilities"] == "1 (informational)"
    assert rows["Tools"] == "1"
    assert panel.inventory is not None
    assert panel.inventory.limitations[0].status == "unsupported"

    error_panel = InventoryPanelModel()
    error_panel.apply_loaded(None, RuntimeError("boom"))
    assert error_panel.loaded is False
    assert error_panel.message == "Error loading inventory: boom"

    with pytest.raises(ValueError, match="parse inventory json"):
        InventorySnapshot.from_json("{not-json")


def test_inventory_mixed_failure_and_limitations_remain_independent() -> None:
    payload = _inventory_payload()
    payload["errors"] = [{"command": "codex:skills", "error": "permission denied"}]
    summary = payload["summary"]
    assert isinstance(summary, dict)
    summary["errors"] = 1

    panel = InventoryPanelModel()
    panel.apply_json(json.dumps(payload))

    rows = dict(panel.summary_table_rows())
    assert rows["Errors"] == "1"
    assert rows["Unsupported capabilities"] == "1 (informational)"
    assert panel.loaded is True
    assert panel.message == ""


def test_inventory_summary_keyboard_reaches_agents_at_80x24() -> None:
    panel = InventoryPanelModel()
    panel.apply_json(json.dumps(_inventory_payload()))
    panel.set_size(80, 24)
    rows = panel.data_table_rows()
    agents = next(index for index, row in enumerate(rows) if row[0] == "Agents")

    assert panel.current_list_len() == len(rows)
    assert panel.handle_key("end").handled
    assert panel.cursor_at() == len(rows) - 1
    assert panel.handle_key("home").handled
    for _ in range(agents):
        assert panel.handle_key("j").handled
    assert panel.cursor_at() == agents
    assert rows[panel.cursor_at()][0] == "Agents"
    assert panel.handle_key("pagedown").handled
    assert panel.cursor_at() > agents


def test_inventory_skill_and_plugin_filters_clamp_cursor_and_detail() -> None:
    panel = InventoryPanelModel()
    panel.apply_loaded(_inventory())

    panel.set_active_subtab("skills")
    panel.set_cursor(2)
    panel.set_filter("blocked")
    assert [skill.id for skill in panel.filtered_skills()] == ["beta"]
    assert panel.cursor_at() == 0
    detail = panel.detail_info()
    assert detail is not None
    assert detail.title == "SKILL: beta"
    assert ("Verdict", "blocked") in detail.fields
    assert ("Scan Severity", "HIGH") in detail.fields

    panel.set_active_subtab("plugins")
    panel.set_filter("loaded")
    assert [plugin.display_name for plugin in panel.filtered_plugins()] == ["Tutor"]
    panel.set_filter("loaded")
    assert panel.filter == ""
    panel.set_filter("blocked")
    assert [plugin.display_name for plugin in panel.filtered_plugins()] == ["Risky"]
    detail = panel.detail_info()
    assert detail is not None
    assert detail.title == "PLUGIN: Risky"
    assert ("Status", "disabled") in detail.fields


def test_inventory_reload_keeps_selected_row_and_open_card() -> None:
    # GAP-0106: the 60 s background reload must not move the cursor or close
    # the card; only a row that is gone closes it.
    panel = InventoryPanelModel()
    panel.apply_loaded(_inventory())
    panel.set_active_subtab("skills")
    panel.set_cursor(2)
    panel.toggle_detail()

    payload = _inventory_payload()
    payload["skills"] = payload["skills"][1:]
    panel.apply_json(json.dumps(payload))
    assert panel.cursor_at() == 1
    assert panel.detail_open is True
    assert panel.detail_info().title == "SKILL: gamma"

    payload["skills"] = payload["skills"][:1]
    panel.apply_json(json.dumps(payload))
    assert panel.cursor_at() == 0
    assert panel.detail_open is False


def test_inventory_detail_info_for_all_non_summary_tabs_and_command_intent() -> None:
    panel = InventoryPanelModel()
    panel.apply_loaded(_inventory())

    for tab, want_title in (
        ("mcp", "MCP: context7"),
        ("agents", "AGENT: default"),
        ("tools", "TOOL: Shell"),
        ("models", "MODEL: openai"),
        ("memory", "MEMORY: mem"),
    ):
        panel.set_active_subtab(tab)
        detail = panel.detail_info()
        assert detail is not None
        assert detail.title == want_title

    action = panel.handle_key("r")
    assert action.intent is not None
    assert action.intent.argv == ("defenseclaw", "aibom", "scan", "--json")

    panel.handle_key("o")
    assert panel.category_scope == FAST_SCAN_CATEGORIES


def test_inventory_subtab_scope_and_summary_metadata_match_go_labels() -> None:
    panel = InventoryPanelModel()
    panel.apply_loaded(_inventory())

    tabs = panel.subtab_info()
    assert [tab.display_label for tab in tabs] == [
        "Summary",
        "Skills (3)",
        "Plugins (2)",
        "MCPs (1)",
        "Agents (1)",
        "Tools (1)",
        "Models (1)",
        "Memory (1)",
        "IDE plugins",
    ]
    assert tabs[0].active is True

    assert panel.handle_key("l").handled is True
    assert panel.active_sub == "skills"
    assert panel.handle_key("right").handled is True
    assert panel.active_sub == "plugins"
    assert panel.handle_key("h").handled is True
    assert panel.active_sub == "skills"
    for _ in range(6):
        assert panel.handle_key("l").handled is True
    assert panel.active_sub == "memory"

    scope = panel.scope_state()
    assert scope.label == "Scope (all)"
    assert all(chip.active for chip in scope.chips)
    panel.toggle_fast_scan()
    scope = panel.scope_state()
    assert scope.label == "Scope (fast)"
    assert scope.only_arg == "skills,plugins,mcp"
    assert [chip.category for chip in scope.chips if chip.active] == ["skills", "plugins", "mcp"]
    panel.set_category_scope(["agents", "models"])
    scope = panel.scope_state()
    assert scope.label == "Scope"
    assert [chip.category for chip in scope.chips if chip.active] == ["agents", "models"]

    rows = dict(panel.summary_table_rows())
    assert rows["Skills"] == "3 (2 eligible)"
    assert rows["Plugins"] == "2 (1 loaded, 1 disabled)"
    assert rows["Tools"] == "1"
    assert rows["Skill policy verdicts"] == "1 blocked  1 allowed  1 warning"
    assert rows["Skill scan coverage"] == "2 scanned  1 unscanned  3 findings"


def test_inventory_tools_subtab_renders_aibom_tool_rows_and_detail() -> None:
    panel = InventoryPanelModel()
    panel.apply_loaded(_inventory())
    panel.set_active_subtab("tools")

    assert panel.data_table_columns() == ("ID", "Name", "Kind", "Source")
    assert panel.data_table_rows() == (
        ("shell", "Shell", "config-tool", "~/.codex/config.toml"),
    )
    detail = panel.detail_info()
    assert detail is not None
    assert detail.title == "TOOL: Shell"
    assert ("Description", "Execute a shell command") in detail.fields


def test_inventory_merged_tags_connector_and_adds_column() -> None:
    """8.13 pass 2: merging multiple connectors tags every entity with its
    origin, prepends a CONNECTOR column, and concatenates the rows."""

    panel = InventoryPanelModel()
    panel.show_connector_column = True
    codex = json.dumps(
        {
            "connector": "codex",
            "skills": [{"id": "alpha", "enabled": True}],
            "mcp": [{"id": "context7", "transport": "stdio"}],
            "tools": [{"id": "shell", "source": "config.toml"}],
        }
    )
    cursor = json.dumps(
        {
            "connector": "cursor",
            "skills": [{"id": "beta"}],
            "agents": [{"id": "main", "model": "gpt"}],
            "tools": [{"id": "browser", "source": "plugin:browser"}],
        }
    )
    panel.apply_merged([("codex", codex), ("cursor", cursor)])
    assert panel.loaded is True

    panel.set_active_subtab("skills")
    assert panel.data_table_columns()[0] == "Connector"
    skill_rows = panel.data_table_rows()
    assert [row[0] for row in skill_rows] == ["codex", "cursor"]
    assert [row[1] for row in skill_rows] == ["alpha", "beta"]

    panel.set_active_subtab("tools")
    tool_rows = panel.data_table_rows()
    assert [row[0] for row in tool_rows] == ["codex", "cursor"]
    assert [row[1] for row in tool_rows] == ["shell", "browser"]

    # Per-connector snapshots are retained for the Summary breakdown.
    assert [name for name, _snap in panel.connector_snapshots] == ["codex", "cursor"]


def test_inventory_merged_connector_filter_narrows_every_subtab() -> None:
    panel = InventoryPanelModel()
    panel.show_connector_column = True
    codex = json.dumps(
        {"connector": "codex", "skills": [{"id": "alpha"}], "mcp": [{"id": "ctx"}]}
    )
    cursor = json.dumps({"connector": "cursor", "skills": [{"id": "beta"}]})
    panel.apply_merged([("codex", codex), ("cursor", cursor)])

    panel.set_connector_filter("cursor")
    panel.set_active_subtab("skills")
    assert [row[1] for row in panel.data_table_rows()] == ["beta"]
    panel.set_active_subtab("mcp")
    # The only MCP belongs to codex, so the cursor filter hides it.
    assert panel.data_table_rows() == ()

    counts = {tab.subtab: tab.count for tab in panel.subtab_info()}
    assert counts["skills"] == 1
    assert counts["mcp"] == 0

    # Clearing the filter restores the merged view.
    panel.set_connector_filter("")
    panel.set_active_subtab("skills")
    assert [row[1] for row in panel.data_table_rows()] == ["alpha", "beta"]


def test_inventory_summary_follows_connector_filter() -> None:
    """The Summary sub-tab must switch with the shared connector chip.

    Before the fix it always rendered the merged snapshot (whose Source/Home
    come from the primary connector), so selecting another connector still
    showed the primary's summary."""

    panel = InventoryPanelModel()
    panel.show_connector_column = True
    antigravity = json.dumps(
        {
            "connector": "antigravity",
            "claw_mode": "antigravity",
            "connector_home": "/home/ag",
            "skills": [{"id": "a1"}, {"id": "a2"}],
            "summary": {"total_items": 2, "skills": {"count": "2"}},
        }
    )
    codex = json.dumps(
        {
            "connector": "codex",
            "claw_mode": "codex",
            "connector_home": "/home/cx",
            "skills": [{"id": "c1"}],
            "summary": {"total_items": 1, "skills": {"count": "1"}},
        }
    )
    panel.apply_merged([("antigravity", antigravity), ("codex", codex)])

    # "All" -> merged: primary attribution + combined totals.
    panel.set_connector_filter("")
    merged = panel.summary_state()
    assert merged is not None
    assert merged.home_path == "/home/ag"
    assert merged.counts["total_items"] == "3"

    # Narrow to codex -> codex's own snapshot, not the primary's.
    panel.set_connector_filter("codex")
    scoped = panel.summary_state()
    assert scoped is not None
    assert scoped.connector_name == "codex"
    assert scoped.home_path == "/home/cx"
    assert scoped.counts["total_items"] == "1"


def test_inventory_single_connector_has_no_connector_column() -> None:
    """Single-connector installs keep the original columns (no CONNECTOR)."""

    panel = InventoryPanelModel()
    panel.apply_loaded(_inventory())
    panel.set_active_subtab("skills")
    assert "Connector" not in panel.data_table_columns()
    assert panel.data_table_columns()[0] == "ID"


def test_inventory_load_intent_for_targets_connector_and_restores() -> None:
    panel = InventoryPanelModel(connector="codex")
    intent = panel.load_intent_for("cursor")
    assert intent.args == ("aibom", "scan", "--json", "--connector", "cursor")
    # Prior single-connector state is untouched.
    assert panel.connector == "codex"
    assert panel.connector_focus_enabled is False


def test_inventory_all_summary_names_every_connector_and_digits_fall_through() -> None:
    """GAP-1156: the All summary is not one connector's Source/Home/Config,
    and digits only filter on the Skills and Plugins sub-tabs."""

    panel = InventoryPanelModel()
    panel.show_connector_column = True
    amp = json.dumps({"connector": "amp", "connector_home": "/home/amp", "skills": [{"id": "a"}]})
    codex = json.dumps({"connector": "codex", "connector_home": "/home/cx", "skills": [{"id": "c"}]})
    panel.apply_merged([("amp", amp), ("codex", codex)])

    panel.set_connector_filter("")
    rows = dict(panel.summary_table_rows())
    assert rows["Source"].startswith("All 2 connectors")
    assert "Home" not in rows
    panel.set_connector_filter("codex")
    assert dict(panel.summary_table_rows())["Home"] == "/home/cx"

    panel.set_active_subtab("summary")
    assert panel.handle_key("3").handled is False
    panel.set_active_subtab("plugins")
    action = panel.handle_key("3")
    assert action.handled is True and "Ctrl+P" in action.hint


def test_inventory_hermes_plugin_rows_show_origin_and_status() -> None:
    # GAP-1593: Hermes AIBOM rows carry source_kind/enabled, not origin/status.
    from defenseclaw.tui.services.inventory_state import InventoryPlugin, _verdict_summary

    on = InventoryPlugin.from_mapping({"id": "platforms/photon", "source_kind": "bundled", "enabled": True})
    off = InventoryPlugin.from_mapping({"id": "web/ddgs", "source_kind": "user", "enabled": False})
    fs = InventoryPlugin.from_mapping({"id": "x", "origin": "/p", "enabled": True, "status": "loaded"})
    assert (on.origin, on.status) == ("bundled", "enabled")
    assert (off.origin, off.status) == ("user", "disabled")
    assert (fs.origin, fs.status) == ("/p", "loaded")
    assert _verdict_summary({"clean": "1", "discovery-only": "5"}) == "1 clean  5 discovery-only"


def test_inventory_ide_plugins_users_and_agent_identities() -> None:
    def ide(user: str, plugin: str, **extra: object) -> dict[str, object]:
        return {"fingerprint": f"{user}/{plugin}", "user": user, "ide_product": "vscode",
                "plugin_id": plugin, "version": "1.0.0", **extra}

    payload = {
        "connector": "codex",
        "agents": [{"id": "default", "source": "codex"}],
        "plugins": [{"id": "p1", "user": "alice"}, {"id": "p2", "user": "alice"}],
        "ide_plugins": [
            ide("alice", "github.copilot", enabled="enabled", is_ai=True),
            ide("bob", "ms-python.python", enabled="disabled"),
        ],
    }
    panel = InventoryPanelModel()
    panel.show_connector_column = True
    panel.apply_merged([("codex", json.dumps(payload)), ("amp", json.dumps({**payload, "connector": "amp"}))])
    panel.set_connector_filter("codex")

    # One row per plugin across connector scans; the connector filter keeps them.
    panel.set_active_subtab("ide_plugins")
    assert panel.data_table_columns() == ("User", "IDE", "Plugin", "Version", "Enabled", "AI")
    assert panel.data_table_rows() == (
        ("alice", "vscode", "github.copilot", "1.0.0", "yes", "yes"),
        ("bob", "vscode", "ms-python.python", "1.0.0", "no", ""),
    )
    assert dict(panel.summary_table_rows())["IDE plugins"] == "2 (1 AI, 1 disabled, 2 users)"
    versioned = InventoryPanelModel()
    versioned.apply_json(json.dumps({"ide_plugins": [ide("alice", "com.tabnine", ide_version="2025.2")]}))
    versioned.set_active_subtab("ide_plugins")
    assert versioned.data_table_rows()[0][0] == "vscode 2025.2"
    versioned.set_cursor(0)
    assert dict(versioned.detail_info().fields)["IDE version"] == "2025.2"


    # At 80 columns long cells give way while Enabled and AI stay whole, a
    # remote install is marked (GAP-0055), and the detail leads with what the
    # row does not show (GAP-0098).
    remote = InventoryPanelModel()
    remote.set_size(80, 24)
    long_id = "ms-vscode-remote.remote-ssh-edit-nightly"
    remote.apply_merged([("codex", json.dumps({"ide_plugins": [
        ide("dcad-alice@dclab.test", long_id, version="2026.10.100500", enabled="client_side_unknown",
            is_ai=True, remote_kind="ssh_server", scope="remote"),
    ]}))])
    remote.set_active_subtab("ide_plugins")
    assert remote.data_table_columns() == ("IDE", "Plugin", "Version", "Enabled", "AI")
    (row,) = remote.data_table_rows()
    assert row[0] == "vscode (ssh)" and row[1].endswith("…") and row[3:] == ("client side", "yes")
    assert sum(len(cell) + 2 for cell in row) <= 72
    remote.set_cursor(0)
    assert [name for name, _ in remote.detail_info().fields] == ["User", "Scope", "Enabled", "AI", "IDE", "Version"]

    # One user on Plugins: no User column.
    panel.set_active_subtab("plugins")
    assert "User" not in panel.data_table_columns()

    # Identities join the Agents rows; a second user adds the User column.
    def identity(agent_id: str, user: str, connector: str = "codex") -> dict[str, object]:
        return {"agent_id": agent_id, "user_id": "1001", "user_name": user, "connector": connector,
                "first_seen": "2026-10-01T00:00:00Z", "last_seen": "2026-10-05T00:00:00Z", "sessions_seen": 3}

    panel.apply_agent_identities(json.dumps({"enabled": True, "identities": [
        identity("agt-0123456789abcdef", "bob"),
        identity("agt-fedcba9876543210", "alice"),
        identity("agt-1111111111111111", "carol", connector="amp"),
    ]}))
    panel.set_active_subtab("agents")
    assert panel.data_table_columns() == ("Connector", "User", "ID", "Source", "Model", "Workspace", "Default")
    assert len(panel.data_table_rows()) == 3
    assert panel.data_table_rows()[1] == ("codex", "bob", "agt-0123456789abcdef", "agent identity", "", "", "")
    long_user = "A" * 300
    panel.apply_agent_identities(json.dumps({"enabled": True, "identities": [
        identity("agt-long", long_user), identity("agt-short", "bob"),
    ]}))
    assert any(row[1] == "A" * 29 + "..." for row in panel.data_table_rows())

    panel.set_cursor(1)
    assert dict(panel.detail_info().fields)["Sessions"] == "3"
    # GAP-0152: a list cut at its bound says so on the sub-tab.
    panel.apply_agent_identities(json.dumps({"enabled": True, "total": 9, "next_cursor": "3", "identities": [
        identity("agt-0123456789abcdef", "bob"),
    ]}))
    assert next(info for info in panel.subtab_info() if info.subtab == "agents").display_label == "Agents (2+)"
    assert "newest 1 of 9" in panel.handle_key("h").hint + panel.handle_key("l").hint

    # A missing or failing `agent identities` command leaves only inventory rows.
    panel.apply_agent_identities("Error: No such command 'identities'.")
    assert len(panel.filtered_agents()) == 1
    assert "User" not in panel.data_table_columns()


def test_inventory_long_agent_list_jumps_and_does_not_rescan_users_per_row() -> None:
    """GAP-0184: page/end jumps work, and building the rows reads the items once."""

    panel = InventoryPanelModel(connector="codex")
    panel.apply_loaded(_inventory())
    rows = [
        {"agent_id": f"agt-{index:016x}", "user_id": str(1000 + index % 2), "user_name": f"user{index % 2}",
         "connector": "codex", "first_seen": "2026-10-01T00:00:00Z", "last_seen": "2026-10-05T00:00:00Z",
         "sessions_seen": 1}
        for index in range(1300)
    ]
    panel.apply_agent_identities(json.dumps({"enabled": True, "identities": rows}))
    panel.set_active_subtab("agents")
    panel.set_size(80, 24)

    calls = 0
    original = InventoryPanelModel._multi_user

    def counted(items):  # noqa: ANN001 - wraps the staticmethod for the test
        nonlocal calls
        calls += 1
        return original(items)

    InventoryPanelModel._multi_user = staticmethod(counted)  # type: ignore[method-assign]
    try:
        assert len(panel.data_table_rows()) == len(panel.filtered_agents())
    finally:
        InventoryPanelModel._multi_user = staticmethod(original)  # type: ignore[method-assign]
    assert calls <= 2, f"the user column was recomputed {calls} times for one table"

    total = panel.current_list_len()
    assert panel.handle_key("end").handled and panel.cursor == total - 1
    assert panel.handle_key("home").handled and panel.cursor == 0
    assert panel.handle_key("pagedown").handled and panel.cursor == 16
    assert panel.handle_key("pageup").handled and panel.cursor == 0
    assert panel.handle_key("G").handled and panel.cursor == total - 1


def test_ide_table_fits_wide_unicode_cells() -> None:
    from defenseclaw.tui.services.inventory_state import _fit_cells
    from rich.cells import cell_len

    columns = ("User", "IDE", "Plugin", "Version", "Enabled", "AI")
    row = ("alice", "vim", "漢" * 40, "1", "yes", "yes")
    fitted, = _fit_cells(columns, (row,), 80, keep=("Enabled", "AI"))
    assert sum(cell_len(cell) for cell in fitted) <= 80 - 8 - 2 * len(columns)
    assert fitted[4:] == ("yes", "yes")


async def test_inventory_sub_tabs_are_drawn_once_at_80x24(tmp_path) -> None:
    # GAP-2051: the sub-tab strip was drawn as body text and again as the button
    # bar below it, which took two rows and left the table 3 to 6 rows.
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).parent))
    from fixtures import snapshot_app

    app = snapshot_app(tmp_path)
    async with app.run_test(size=(80, 24)) as pilot:
        app.action_switch_panel("inventory")
        await pilot.pause()
        body = app._inventory_body_text()
    assert not any(label in body for label in ("Summary", "Skills", "Plugins", "MCPs", "Memory")), body
    assert body.count("\n") <= 1, body


async def test_inventory_tables_fit_80x24_without_scrolling_sideways(tmp_path) -> None:
    # GAP-2051: a long Source value ("All 10 connectors: Amp, Antigravity, ...")
    # made the Summary table wider than the screen, so it scrolled sideways and
    # drew a scrollbar of block glyphs instead of ending in an ellipsis. The
    # Skills tab spent 7 rows on two boxed bars.
    import sys
    from pathlib import Path

    from textual.widgets import DataTable

    sys.path.insert(0, str(Path(__file__).parent))
    from fixtures import screen_text, snapshot_app

    names = ("amp", "antigravity", "claudecode", "codex", "copilot", "cursor", "devin", "hermes", "kiro", "opencode")
    app = snapshot_app(tmp_path)
    app.inventory_model.show_connector_column = True
    app.inventory_model.apply_merged(
        [(name, json.dumps({"connector": name, "skills": [{"id": f"skill-{name}"}]})) for name in names]
    )
    async with app.run_test(size=(80, 24)) as pilot:
        app.action_switch_panel("inventory")
        await pilot.pause()
        table = app.query_one("#panel-table", DataTable)
        assert not table.show_horizontal_scrollbar
        assert any(cell.endswith("…") for row in app._table_rows for cell in row), app._table_rows
        source = next(row[1] for row in app._table_rows if row[0] == "Source")
        assert source.startswith("All 10 connectors") and len(source) <= 80 - 9 - 16, source

        await pilot.press("l")
        await pilot.pause()
        await pilot.pause()
        assert not table.show_horizontal_scrollbar
        # Tab bar 3 rows (border and tabs), the filter chips 1 row, no scrollbar rows.
        text = screen_text(app).splitlines()
        header = next(i for i, line in enumerate(text) if "Verdict" in line)
        chips = next(i for i, line in enumerate(text) if "Eligible" in line)
        assert header - chips == 1, text


def test_inventory_agents_renders_per_claimed_root_rows_and_preserves_cursor() -> None:
    panel = InventoryPanelModel(connector="codex")
    panel.apply_loaded(_inventory())
    default_row = {
        "agent_id": "agt-0123456789abcdef",
        "user_id": "1001",
        "user_name": "alice",
        "connector": "codex",
        "install_fp": "/home/alice/.codex",
        "first_seen": "2026-10-01T00:00:00Z",
        "last_seen": "2026-10-05T12:00:00Z",
        "sessions_seen": 2,
        "subagents_seen": 0,
    }
    claimed_row = {
        **default_row,
        "install_hint": "/home/alice/codex-work",
        "last_seen": "2026-10-05T12:30:00Z",
        "sessions_seen": 4,
        "subagents_seen": 3,
        "dropped_roots": 2,
    }
    panel.apply_agent_identities(json.dumps({"enabled": True, "identities": [claimed_row, default_row]}))
    panel.set_active_subtab("agents")
    rows = panel.data_table_rows()
    # Row 0 is the inventory agent; rows 1 & 2 are the two per-root identity rows.
    assert len(rows) == 3
    assert rows[1][0] == "agt-0123456789abcdef"
    assert rows[1][3] == "(agent claims /home/alice/codex-work)"
    assert rows[2][0] == "agt-0123456789abcdef"
    assert rows[2][3] == "/home/alice/.codex"

    # Select the default-root row (index 2), then re-apply with reversed order:
    # cursor must follow the default-root row by (id, ..., install_hint) key.
    panel.set_cursor(2)
    assert dict(panel.detail_info().fields)["Config root"] == "/home/alice/.codex"
    assert "Claimed root" not in dict(panel.detail_info().fields)

    panel.apply_agent_identities(json.dumps({"enabled": True, "identities": [default_row, claimed_row]}))
    assert panel.cursor == 1
    assert "Claimed root" not in dict(panel.detail_info().fields)

    # Selecting the claimed-root row shows Claimed root, Sub-agents, and Dropped roots.
    panel.set_cursor(2)
    detail = dict(panel.detail_info().fields)
    assert detail["Config root"] == "/home/alice/.codex"
    assert detail["Claimed root"] == "/home/alice/codex-work"
    assert detail["Sessions"] == "4"
    assert detail["Sub-agents"] == "3"
    assert detail["Dropped roots"] == "2"


@pytest.mark.asyncio
async def test_inventory_agents_tab_with_claimed_roots_fits_80x24(tmp_path) -> None:
    # One agent identity run from two config roots lists two rows with the same
    # agt- ID; the long claimed root ends in an ellipsis instead of scrolling.
    import sys
    from pathlib import Path

    from textual.widgets import DataTable

    sys.path.insert(0, str(Path(__file__).parent))
    from fixtures import screen_text, snapshot_app

    app = snapshot_app(tmp_path)
    app.inventory_model.apply_merged([("codex", json.dumps({"connector": "codex"}))])
    base = {
        "agent_id": "agt-0123456789abcdef", "user_id": "1001", "user_name": "alice", "connector": "codex",
        "install_fp": "/home/alice/.codex", "first_seen": "2026-10-01T00:00:00Z",
    }
    app.inventory_model.apply_agent_identities(json.dumps({"enabled": True, "identities": [
        {**base, "install_hint": "/home/alice/" + "w" * 60 + "/codex-work", "last_seen": "2026-10-05T12:30:00Z",
         "sessions_seen": 4},
        {**base, "last_seen": "2026-10-05T12:00:00Z", "sessions_seen": 2},
    ]}))
    async with app.run_test(size=(80, 24)) as pilot:
        app.action_switch_panel("inventory")
        await pilot.pause()
        for _ in range(4):
            await pilot.press("l")
            await pilot.pause()
        await pilot.pause()
        assert app.inventory_model.active_sub == "agents"
        table = app.query_one("#panel-table", DataTable)
        assert not table.show_horizontal_scrollbar
        text = screen_text(app)
        assert text.count("agt-0123456789ab") == 2, text
        assert "(agent claims" in text and "/home/alice/.codex" in text, text

