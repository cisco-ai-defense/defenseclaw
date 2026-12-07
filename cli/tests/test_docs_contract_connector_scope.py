# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Connector recipes must work with the single connector they set up."""

import re
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parents[2] / "docs-site/content/docs"
PAGES = sorted(p for p in (DOCS / "connectors").rglob("*.mdx") if "## Disable" in p.read_text() and "guardrail disable" in p.read_text())


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.relative_to(DOCS / "connectors").with_suffix("").as_posix())
def test_turn_off_explains_single_and_multi_connector_scope(page):
    from defenseclaw.platform_support import is_proxy_connector

    # A group folder (openclaw/) keeps the connector page as its index.
    name = page.parent.name if page.stem == "index" else page.stem

    text = page.read_text()
    section = text.split("## Disable", 1)[1].split("\n## ", 1)[0]
    if is_proxy_connector(name):
        # A proxy connector runs alone: setup refuses it next to hook
        # connectors (said in the page's setup text), and enable needs
        # guardrail.model.
        assert "defenseclaw guardrail disable --yes" in section
        assert "`defenseclaw guardrail enable`" in section
        assert "cannot run next to hook connectors" in text
        assert "--replace" in text
        assert "Turn it back on by running setup again" in section
        return
    # A hook connector names itself in the command, which works on a
    # single-connector install and on a multi-connector one; the switching
    # page says what the command does in each case.
    assert f"defenseclaw guardrail disable --connector {name} --yes" in section
    assert f"defenseclaw guardrail enable --connector {name}" in section
    switching = (DOCS / "connectors/switching-connectors.mdx").read_text()
    assert "On a single-connector install, the same command turns off the whole guardrail." in switching


def test_switching_page_explains_the_connector_selector():
    switching = (DOCS / "connectors/switching-connectors.mdx").read_text()
    assert "`disable --connector` removes DefenseClaw's hooks, plugin or settings from that one agent" in switching
    assert "Other agents stay guarded." in switching


@pytest.mark.parametrize("connector", ("openclaw", "zeptoclaw"))
def test_proxy_recovery_keeps_the_saved_mode(connector):
    group = DOCS / "connectors" / connector / "index.mdx"
    page = group if group.is_file() else DOCS / "connectors" / f"{connector}.mdx"
    section = page.read_text().split("## Disable", 1)[1]
    recovery = section.split("Turn it back on by running setup again", 1)[1].split("\n", 1)[0]
    commands = re.findall(rf"`(defenseclaw setup {connector}[^`]+)`", recovery)
    assert commands == [f"defenseclaw setup {connector} --restart"]


def test_hitl_selector_requires_multiple_connectors():
    text = (DOCS / "guardrail/human-approval.mdx").read_text()
    assert "multi-connector install" in text
    assert "single connector, omit `--connector`" in text


TURN_OFF_PAGES = sorted(p for p in (DOCS / "connectors").rglob("*.mdx") if "## Disable" in p.read_text())


@pytest.mark.parametrize("page", TURN_OFF_PAGES, ids=lambda p: p.relative_to(DOCS / "connectors").with_suffix("").as_posix())
def test_turn_off_lists_only_commands_the_cli_runs(page):
    """GAP-0563: every command in "Turn it off" is a real command the CLI does not refuse."""
    import click
    from defenseclaw.commands.cmd_plugin import _MANAGED_BRIDGES
    from defenseclaw.main import cli

    section = page.read_text().split("## Disable", 1)[1].split("\n## ", 1)[0]
    commands = re.findall(r"`(defenseclaw [^`]+)`", section) + re.findall(r"^(defenseclaw .+)$", section, re.M)
    assert commands
    for command in commands:
        words = command.split()[1:]
        group, path = cli, []
        while isinstance(group, click.Group) and words and not words[0].startswith("-"):
            sub = group.get_command(click.Context(group), words[0])
            assert sub is not None, f"{page.name}: {command!r} is not a defenseclaw command"
            group, path, words = sub, [*path, words[0]], words[1:]
        assert not isinstance(group, click.Group), f"{page.name}: {command!r} names a group, not a command"
        if path[:1] == ["plugin"] and words[:1] == ["defenseclaw"]:
            connector = words[words.index("--connector") + 1] if "--connector" in words else ""
            assert connector not in _MANAGED_BRIDGES, (
                f"{page.name}: {command!r} is refused by the CLI (managed {connector} bridge)"
            )


def test_kiro_setup_discloses_the_cli_setting_it_writes(capsys):
    from defenseclaw.commands import cmd_setup

    source = (DOCS.parents[2] / "internal/gateway/connector/kiro.go").read_text()
    assert "patchKiroDefaultAgentSetting(settingsPath" in source
    cmd_setup._print_connector_mutation_notice("kiro")
    notice = capsys.readouterr().out
    assert "~/.kiro/settings/cli.json" in notice
    assert "chat.defaultAgent" in notice
    assert "~/.kiro/settings/mcp.json is discovery-only" in notice
    assert "cli.json and ~/.kiro/settings/mcp.json are discovery-only" not in notice

    page = (DOCS / "connectors/kiro.mdx").read_text().split("## Files DefenseClaw will modify", 1)[1].split("## Native Windows", 1)[0]
    assert "~/.kiro/settings/cli.json" in page and "chat.defaultAgent" in page
    assert "unset or built-in" in page and "custom default" in page
