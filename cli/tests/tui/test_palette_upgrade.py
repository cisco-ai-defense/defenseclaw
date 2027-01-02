# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the Step 9 command-palette upgrade.

Covers the pure logic — risk badge derivation, MRU-aware ordering
for empty queries, and needs-arg hinting — without spinning up a
Textual event loop. The async ``test_app_shell`` suite still owns
the end-to-end keyboard/mouse coverage of the drawer.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

import pytest
from defenseclaw.tui.app import DefenseClawTUI, _palette_row_for_entry
from defenseclaw.tui.command_line import infer_command_risk
from defenseclaw.tui.registry import CmdEntry


@dataclass
class _Guardrail:
    mode: str = "ask"
    enabled: bool = True
    connector: str = "openclaw"
    paths: object | None = None


@dataclass
class _Claw:
    mode: str = "openclaw"


@dataclass
class _Config:
    guardrail: _Guardrail = field(default_factory=_Guardrail)
    claw: _Claw = field(default_factory=_Claw)


def _make_app(mru: tuple[str, ...] = ()) -> DefenseClawTUI:
    app = DefenseClawTUI(config=_Config())
    # Inject palette MRU directly into the in-memory state — this
    # bypasses the on-disk store so the test stays hermetic and
    # doesn't depend on whether ``$HOME/.defenseclaw/tui/state.json``
    # exists.
    app.state = replace(app.state, palette_mru=mru)
    return app


def test_risk_inference_examples() -> None:
    """Sanity-check the risk classifier the palette badge uses so a
    drift in classifier semantics is caught here, not by an operator
    seeing the wrong colour badge in production."""

    assert infer_command_risk("info", ("doctor",)) == "read-only"
    assert infer_command_risk("setup", ("setup", "guardrail")) == "setup"
    assert infer_command_risk("daemon", ("restart",)) == "restart"
    assert infer_command_risk("mutation", ("uninstall",)) == "destructive"
    assert infer_command_risk("info", ("keys", "list")) == "read-only"
    # An entry ID can be any word: only the subcommand of ``steer`` counts.
    for verb, risk in (("list", "read-only"), ("add", "mutation"), ("enable", "mutation"), ("disable", "mutation"),
                       ("remove", "destructive")):  # fmt: skip
        for entry in ((), ("OPS-X",), ("TEST",), ("REMOVE",)):
            assert infer_command_risk("policy", ("guardrail", "steer", verb, *entry)) == risk
    assert infer_command_risk("info", ("guardrail", "steer")) == "read-only"


def test_empty_query_prefers_mru_entries_first() -> None:
    """When the operator opens the palette without typing, their
    most recently used commands must float to the top."""

    app = _make_app(mru=("status", "alerts"))
    matches = app._palette_matches("")
    names = [entry.tui_name for entry in matches]
    # MRU items appear before the "preferred" fallback set.
    assert names[0] == "status"
    assert names[1] == "alerts"


def test_empty_query_dedupes_between_mru_and_preferred() -> None:
    """A command present in both MRU and the preferred starter set
    must not appear twice — the operator would scratch their head
    seeing ``doctor`` listed two rows apart."""

    app = _make_app(mru=("doctor",))
    matches = app._palette_matches("")
    names = [entry.tui_name for entry in matches]
    assert names.count("doctor") == 1
    # And it should still be first because MRU outranks the starter.
    assert names[0] == "doctor"


def test_empty_query_with_no_mru_uses_preferred_set() -> None:
    """Fresh boot / no MRU → fall back to the curated starter pack
    so the palette is never empty."""

    app = _make_app(mru=())
    matches = app._palette_matches("")
    names = [entry.tui_name for entry in matches]
    # The first row should be the legacy preferred head — ``doctor``.
    assert names[0] == "doctor"
    # And the list should be capped at limit, not the full registry.
    assert len(names) <= 12


@pytest.mark.parametrize("os_name", ["darwin", "linux", "windows"])
def test_palette_command_rows_are_unique(os_name: str) -> None:
    """GAP-0728: a tester read "routing usage" and "routing enable" twice in
    the palette on macOS. Each command name is one registry row on every OS,
    and a filter or an MRU that repeats a name still lists it once."""

    from collections import Counter

    from defenseclaw.tui.registry import build_registry

    registry = build_registry(os_name)
    assert [name for name, n in Counter(e.tui_name for e in registry).items() if n > 1] == []
    app = _make_app(mru=("routing usage", "routing usage", "routing enable", "routing enable"))
    app._command_registry = registry
    for query in ("routing", "routing usage", "routing enable", ""):
        rows = [_palette_row_for_entry(entry) for entry in app._palette_matches(query, limit=60)]
        assert len(rows) == len(set(rows)), f"duplicate palette rows for {query!r}: {rows}"
    names = [entry.tui_name for entry in app._palette_matches("routing", limit=60)]
    assert names.count("routing usage") == 1 and names.count("routing enable") == 1


def test_typed_query_ignores_mru_priority() -> None:
    """Active typing overrides MRU sort so the operator's typed
    fragment always controls ranking — MRU only kicks in for the
    empty-query "what do I want to do?" case."""

    app = _make_app(mru=("uninstall", "reset"))
    matches = app._palette_matches("doctor")
    names = [entry.tui_name for entry in matches]
    assert names, "expected at least one match for 'doctor'"
    # Even though MRU had uninstall/reset at the top, the typed
    # query forces ``doctor`` to surface.
    assert "doctor" in names
    # And MRU entries that don't satisfy the query must be excluded.
    assert "uninstall" not in names
    assert "reset" not in names


def test_needs_arg_entries_carry_hint_metadata() -> None:
    """Step 9 surfaces ``arg_hint`` for commands that demand an
    argument so the palette tells the operator what they have to
    type next."""

    app = _make_app()
    needs_arg_entries = [
        entry for entry in app._command_registry if entry.needs_arg
    ]
    # We don't care about the exact count — only that at least one
    # exists and that every needs_arg entry has a non-empty hint.
    assert needs_arg_entries, "expected registry to contain needs_arg commands"
    for entry in needs_arg_entries:
        assert entry.arg_hint, f"{entry.tui_name} has needs_arg=True but no arg_hint"


def test_limit_is_respected() -> None:
    """Even with a large MRU, the palette must respect the limit
    (default 12) so the drawer never overflows the screen."""

    big_mru = tuple(f"fake-{i}" for i in range(40))
    app = _make_app(mru=big_mru)
    matches = app._palette_matches("")
    # MRU entries that aren't real registry commands get filtered
    # out; the final list should still be capped at limit.
    assert len(matches) <= 12


def test_palette_match_dataclass_immutable() -> None:
    """``CmdEntry`` is a frozen dataclass — palette rendering
    relies on it staying hashable for ``key=str(index)`` row IDs."""

    app = _make_app()
    entry = app._command_registry[0]
    with pytest.raises(Exception):  # FrozenInstanceError subclasses TypeError on some versions
        entry.tui_name = "mutated"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# _palette_row_for_entry — the pure renderer helper.
#
# Composing the (name, badge, preview, hint) tuple is the bit that
# changes user-visible output. Testing it directly lets us catch
# format regressions (missing brackets, wrong join character,
# accidentally leaking arg_hint on non-needs_arg rows) without
# spinning up a Textual DataTable.
# ---------------------------------------------------------------------------


def test_row_helper_zero_arg_read_only_command() -> None:
    """A bare ``doctor`` row should produce the read-only badge, an
    argv preview that's just the binary + subcommand, and an empty
    needs hint (because ``needs_arg`` is False)."""

    entry = CmdEntry(
        tui_name="doctor",
        cli_binary="defenseclaw",
        cli_args=("doctor",),
        description="Run health checks",
        category="info",
    )
    name, badge, preview, hint = _palette_row_for_entry(entry)
    assert name == "doctor"
    assert badge == "[info/read-only]"
    assert preview == "defenseclaw doctor"
    assert hint == ""


def test_row_helper_setup_command_shows_setup_risk() -> None:
    """Setup-category commands must surface the ``[…/setup]`` badge
    so the operator knows a state-changing action will run before
    they confirm."""

    entry = CmdEntry(
        tui_name="setup guardrail",
        cli_binary="defenseclaw",
        cli_args=("setup", "guardrail"),
        description="Initialize guardrail",
        category="setup",
    )
    _, badge, preview, _ = _palette_row_for_entry(entry)
    assert badge == "[setup/setup]"
    assert preview == "defenseclaw setup guardrail"


def test_row_helper_destructive_command_badged() -> None:
    """``uninstall`` should infer the destructive risk so the badge
    column previews intent before the confirm dialog appears."""

    entry = CmdEntry(
        tui_name="uninstall",
        cli_binary="defenseclaw",
        cli_args=("uninstall",),
        description="Remove install",
        category="setup",
    )
    _, badge, _, _ = _palette_row_for_entry(entry)
    assert badge == "[setup/destructive]"


def test_row_helper_needs_arg_surfaces_hint() -> None:
    """When ``needs_arg`` is True the hint column must carry the
    arg_hint so operators see what to type next."""

    entry = CmdEntry(
        tui_name="set skill",
        cli_binary="defenseclaw",
        cli_args=("set", "skill"),
        description="Apply skill config",
        category="setup",
        needs_arg=True,
        arg_hint="<name>",
    )
    _, _, _, hint = _palette_row_for_entry(entry)
    assert hint == "<name>"


def test_row_helper_ignores_hint_for_complete_commands() -> None:
    """A registered command with ``needs_arg=False`` must NOT leak
    its (likely empty) arg_hint, even if the registry data carried
    one accidentally. Hint stays empty so the column collapses."""

    entry = CmdEntry(
        tui_name="status",
        cli_binary="defenseclaw",
        cli_args=("status",),
        description="Print status",
        category="info",
        needs_arg=False,
        arg_hint="<stale-hint>",
    )
    _, _, _, hint = _palette_row_for_entry(entry)
    assert hint == ""


def test_row_helper_gateway_binary_preserved() -> None:
    """Commands targeting ``defenseclaw-gateway`` must show that
    binary in the preview so operators don't think the alias is
    going through the main ``defenseclaw`` CLI."""

    entry = CmdEntry(
        tui_name="gateway status",
        cli_binary="defenseclaw-gateway",
        cli_args=("status",),
        description="Gateway health",
        category="info",
    )
    _, _, preview, _ = _palette_row_for_entry(entry)
    assert preview.startswith("defenseclaw-gateway ")


def test_row_helper_handles_empty_cli_args() -> None:
    """Defensive: a registry row with no cli_args (e.g. a top-level
    binary alias) shouldn't render a trailing space in the preview."""

    entry = CmdEntry(
        tui_name="open shell",
        cli_binary="defenseclaw",
        cli_args=(),
        description="open repl",
        category="info",
    )
    _, _, preview, _ = _palette_row_for_entry(entry)
    assert preview == "defenseclaw"
    # No trailing space, no double spaces.
    assert "  " not in preview
    assert not preview.endswith(" ")
