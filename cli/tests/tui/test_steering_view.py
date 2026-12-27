# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""The Policies panel's Steering view: what a blocked agent is told, and the entry and scope switches."""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from rich.text import Text
from textual import events

sys.path.insert(0, str(Path(__file__).parent))

import test_policies_panel  # noqa: E402
from defenseclaw.tui import app as app_module  # noqa: E402
from defenseclaw.tui import policy_panel  # noqa: E402
from defenseclaw.tui.policy_panel import steering_change_modal  # noqa: E402
from defenseclaw.tui.services.policy_state import (  # noqa: E402
    PoliciesPanelModel,
    policy_keymap_rows,
    steering_intent,
)
from defenseclaw.tui.widgets.status_strip import (  # noqa: E402
    ServiceStatus,
    StatusModel,
    render_status_with_hint,
)
from fixtures import screen_text  # noqa: E402
from test_policies_panel import confirm, policies_app, until  # noqa: E402
from test_protection_center import protection_model  # noqa: E402
from tests.steering_report import (  # noqa: E402
    CLAUDE,
    CODEX,
    CODEX_THERE,
    EVERYWHERE,
    PROFILE,
    WIRE,
    apart,
    rows_for,
)

OLD_GATEWAY = "Can't read the steering: this defenseclaw-gateway is too old to show it; run defenseclaw upgrade."
BAD_CONFIG = """Config validation failed:
  ✗ line 35: guardrail.rules.steering_enabled: configuration violates the type constraint; \
expected a value of type boolean; inspect the config_version 9 settings reference and correct this field. \
All fields: defenseclaw config reference --format json-schema
  Run 'defenseclaw config validate' for details, repair or upgrade the configuration, then rerun the command.
"""
BAD_KEY = "config.yaml is invalid: line 35: guardrail.rules.steering_enabled: configuration violates"


def wire(**changes) -> str:
    return json.dumps({**copy.deepcopy(WIRE), **changes})


def wire_for(connector: str, switches: dict | None = None, **changes) -> str:
    """The answer for a scope where the scopes of ``switches`` have their own steering switch."""
    own = {EVERYWHERE: True, CLAUDE: False} if switches is None else switches
    scope = {"connector": connector, "profile": ""}
    return wire(**{"scope": scope, "scopes": rows_for((connector, ""), own), **changes})


def steering_model(scope: str = "codex", text: str = "", *, multi: bool = True) -> PoliciesPanelModel:
    model = protection_model(multi=multi)
    model.select_view("steering")
    while model.scope_name() != scope:
        model.handle_key("s")
    connector = model.steering_connector()
    model.apply_steering_output(connector, 0, text or wire_for(connector))
    return model


def test_rows_show_the_text_and_state_of_the_scopes_entries() -> None:
    model = steering_model()
    columns, rows = model.table(72)
    assert rows[0][0] == "STEER-SUDO" and rows[0][1].startswith("Ask in the #infra channel")
    assert [row[-1] for row in rows] == ["● on", "○ off", "! check", "! check"]  # then the IDs with a problem
    widths = [max(len(column), *(len(row[i]) for row in rows)) + 2 for i, column in enumerate(columns)]
    assert sum(widths) <= 72
    # A wide table says who wrote each entry.
    assert [row[2] for row in model.table(120)[1][:2]] == ["codex", "global"]
    assert "steering on" in model.headline() and "1 of 2 entries on" in model.headline()


def test_details_give_the_exact_text_and_the_command_to_reword_it() -> None:
    model = steering_model()
    _title, lines = model.aside()
    assert WIRE["entries"][0]["block_text"] in lines[0]
    assert any(line.endswith("steer add STEER-SUDO --instead TEXT --connector codex") for line in lines)
    model.handle_key("down")
    assert "told nothing" in model.aside()[1][0]
    model.handle_key("down")
    assert model.aside() == ("OPS-LONG", (WIRE["invalid"][0]["reason"],))


def test_the_session_note_has_a_row_only_when_there_is_one() -> None:
    assert all(row.title != "Session note" for row in steering_model().steering_table_rows())
    model = steering_model(text=wire(session_note="Work in the project folder.\nAsk before you publish."))
    assert model.data_table_rows(72)[0][0] == "Session note" and model.data_table_rows(72)[0][-1] == "● on"
    assert steering_model(text=wire_for("codex", {}, session_note="Ask first.")).data_table_rows(72)[0][-1] == "○ off"
    told = ("Work in the project folder.", "Ask before you publish.")
    assert model.aside()[1] == ("What a new session is told:", *told)
    assert model.handle_key("space").kind == "hint"
    everywhere = steering_model("global", wire_for("", {EVERYWHERE: True}, session_note="\n".join(told)))
    assert everywhere.aside()[1] == ("What a new Codex or Claude Code session is told:", *told)
    # Without a note of the scope, advice for one reaches nobody.
    advice = {**WIRE["entries"][0], "finding_pattern": "", "preventive": True, "block_text": ""}
    unread = steering_model(text=wire(entries=[advice])).aside()[1]
    assert unread[0] == "This agent's sessions get no note, so this entry does nothing."


def test_space_and_t_switch_the_highlighted_entry_and_the_scope() -> None:
    model = steering_model()
    entry = model.handle_key("space")
    assert (entry.kind, entry.entry, entry.enable, entry.connector) == ("toggle_steering", "STEER-SUDO", False, "codex")
    scope = model.handle_key("t")
    assert (scope.kind, scope.entry, scope.enable, scope.connector) == ("toggle_steering", "", False, "codex")
    model.handle_key("down")
    assert model.handle_key("space").kind == "hint"  # turned off for every connector, so not from here
    # Enter confirms a change, so it starts none.
    assert model.handle_key("enter").kind == "render" and model.detail_open
    assert steering_model("claudecode").handle_key("t").enable is True
    assert steering_model("global").handle_key("t").connector == ""
    # One connector: its changes go to the global setting.
    single = steering_model(multi=False)
    assert single.handle_key("t").connector == ""
    assert steering_intent(enable=True).args == ("guardrail", "steer", "enable")


def reordered(*ids: str) -> str:
    entries = {entry["id"]: entry for entry in WIRE["entries"]}
    return wire(entries=[{**WIRE["entries"][0], "id": name, **entries.get(name, {})} for name in ids])


def test_the_highlight_stays_on_its_entry_when_a_refresh_reorders_the_list() -> None:
    model = steering_model(text=reordered("STEER-A", "STEER-SUDO", "STEER-Z"))
    model.handle_key("down")
    assert model.handle_key("space").entry == "STEER-SUDO"
    model.apply_steering_output("codex", 0, reordered("STEER-A", "STEER-Z", "STEER-SUDO"))
    assert model.handle_key("space").entry == "STEER-SUDO"
    # An entry that is gone leaves the highlight on the nearest row.
    model.apply_steering_output("codex", 0, reordered("STEER-A", "STEER-Z").replace("OPS-", "STEER-OPS-"))
    assert model.selected_steering().title == "STEER-OPS-LONG"


@pytest.mark.parametrize(
    ("scope", "steered", "why"),
    [
        ("codex", ["claudecode"], "DefenseClaw doesn't steer codex"),
        ("codex", [], "not available on a managed device"),
        ("global", [], "not available on a managed device"),
    ],
)
def test_a_scope_the_gateway_does_not_steer_says_why_and_offers_no_change(scope, steered, why) -> None:
    model = steering_model(scope, wire(steered_connectors=steered))
    assert model.data_table_rows(72) == ()
    assert model.headline().endswith(why)
    hint = f"{why[0].upper()}{why[1:]}."
    for view in ("steering", "posture"):
        model.select_view(view)
        assert model.handle_key("t").hint == hint
        assert " t " not in model.keys_hint() and "Space" not in model.keys_hint()
    assert steering_line(model) == f"Steering: {why}"


def fits_beside_the_services(text: str) -> bool:
    """Whether the status line has room for all of *text* at 80 columns."""
    services = [ServiceStatus(name, "running") for name in ("Gateway", "Watchdog", "Guardrail")]
    status = StatusModel(*services, applied_policy="gen 2 · 81c29ce2")
    return Text.from_markup(render_status_with_hint(status, text, 78)).plain.startswith(text)


def test_every_refusal_fits_whole_beside_the_services_at_80_columns() -> None:
    loading, failed = protection_model(), protection_model()
    for model in (loading, failed):
        model.select_view("steering")
    failed.set_steering_error("", "boom")
    off_in_global, unusable = steering_model(), steering_model()
    off_in_global.cursors["steering"], unusable.cursors["steering"] = 1, 2
    for model, part in (
        (loading, "still loading"),
        (failed, "see above"),
        (off_in_global, "Off in global"),
        (unusable, "steer add or steer remove"),
        (steering_model(text=wire(session_note="Ask first.")), "Turn its entries"),
        (steering_model(text=wire(entries=[], invalid=[], warnings=[])), "no steering entries"),
        (steering_model("claudecode", wire(steered_connectors=["codex"])), "doesn't steer claudecode"),
        (steering_model(text=wire(steered_connectors=[])), "managed device"),
    ):
        hint = model.handle_key("space").hint
        assert part in hint
        assert fits_beside_the_services(hint), hint


def test_each_scope_is_read_once_and_a_failed_read_keeps_the_rows() -> None:
    model = protection_model()
    assert model.select_view("steering").kind == "load_steering"
    model.apply_steering_output("", 0, wire())
    assert model.handle_key("s").kind == "load_steering"  # codex
    model.apply_steering_output("codex", 1, json.dumps({"ok": False, "message": OLD_GATEWAY}))
    assert model.headline() == OLD_GATEWAY
    assert model.handle_key("t").kind == "hint"
    model.handle_key("s")  # claudecode
    assert model.handle_key("s").kind == "render"  # global again
    model.steering_current.clear()
    model.apply_steering_output("", 1, "", "Traceback\nboom")
    assert model.headline() == "boom" and model.row_count() == 4
    model.apply_steering_output("", 1, "", BAD_CONFIG)
    assert model.headline().startswith(BAD_KEY)
    for broken in ("", "[]", wire(wire_version=99), wire(entries=None)):
        model.apply_steering_output("", 0, broken)
        assert model.headline().startswith("Can't read the steering")


def test_turning_steering_off_is_never_a_red_confirm() -> None:
    model = steering_model("global")
    for entry in ("", "STEER-SUDO"):
        for enable, state in ((True, "on"), (False, "off")):
            modal = steering_change_modal(model, "", entry, enable)
            assert modal.title == f"Turn {entry or 'steering'} {state} for every connector?"
            assert modal.actions[0].danger is False and not modal.consequence
    # A block names its rule and ends with "Do not retry it in another form." without steering too.
    assert "only told the rule, and not to retry" in steering_change_modal(model, "", "", False).details[0]
    # Claude Code sets its own switch, so turning it on everywhere doesn't reach it.
    assert any("claudecode" in line for line in steering_change_modal(model, "", "", True).details)
    assert not any("claudecode" in line for line in steering_change_modal(model, "", "", False).details)


def test_turning_steering_on_everywhere_names_an_agent_that_is_not_steered() -> None:
    model = steering_model("global", wire(steered_connectors=["codex"]))
    line = "DefenseClaw doesn't steer claudecode."
    assert line in steering_change_modal(model, "", "", True).details
    assert line not in steering_change_modal(model, "", "", False).details
    assert line not in steering_change_modal(model, "", "STEER-SUDO", True).details


def test_the_count_to_check_shows_at_80_columns_when_a_profile_differs() -> None:
    model = protection_model()
    model.postures = (model.postures[0], replace(model.postures[1], scope="antigravity"))
    model.select_view("steering")
    model.handle_key("s")
    entries = [{**WIRE["entries"][0], "id": f"STEER-{number}"} for number in range(40)]
    codex = wire_for("codex", {EVERYWHERE: True, PROFILE: False}, entries=entries)
    model.apply_steering_output("antigravity", 0, codex.replace('"codex"', '"antigravity"'))
    assert model.headline().endswith("steering on (off for some)  ·  40 of 40 entries on  ·  2 to check")
    assert model.headline(72) == "Scope: antigravity ▾ · on (off for some) · 40/40 entries · 2 to check"
    assert len(model.headline(72)) <= 72


@pytest.mark.parametrize(
    ("scope", "switches", "state"),
    [
        ("codex", {CODEX: False, PROFILE: True}, "off for this scope, except where it is set separately: codex in profile contractors"),
        ("codex", {EVERYWHERE: True, CODEX: False}, "off for this scope, so no agent is told this yet"),
        ("codex", {EVERYWHERE: True, PROFILE: False}, "on for this scope, except where it is set separately: codex in profile contractors"),
        ("codex", {EVERYWHERE: True, CLAUDE: False}, ""),
        ("global", {PROFILE: True, CODEX_THERE: False}, "off for this scope, except where it is set separately: profile contractors (not codex)"),
        ("global", {}, "off for this scope, so no agent is told this yet"),
    ],
)  # fmt: skip
def test_the_details_and_the_modal_say_who_is_steered(scope, switches, state) -> None:
    connector = "" if scope == "global" else scope
    model = steering_model(scope, wire_for(connector, switches))
    expected = [f"Steering is {state}."] if state else []
    assert [line for line in model.aside()[1] if line.startswith("Steering is ")] == expected
    assert (" for some)" in model.headline()) is ("except" in state)
    details = steering_change_modal(model, connector, "STEER-SUDO", False).details
    assert [line for line in details if line.startswith("Steering is ")] == expected


def test_a_change_names_the_scopes_it_does_not_reach() -> None:
    kept = "Not changed where it is set separately: codex in profile contractors."
    model = steering_model(text=wire_for("codex", {EVERYWHERE: True, PROFILE: True}))
    assert kept in steering_change_modal(model, "codex", "", False).details
    assert kept not in steering_change_modal(model, "codex", "", True).details
    # The same for one entry, with its own rows.
    on, rows = apart(CODEX, {PROFILE: True})
    model = steering_model(text=wire_for("codex", {EVERYWHERE: True}, entries=[{**WIRE["entries"][0], "on": on, "apart": rows}]))
    assert kept in steering_change_modal(model, "codex", "STEER-SUDO", False).details
    assert kept not in steering_change_modal(model, "codex", "", False).details
    assert "Set separately for: codex in profile contractors." in model.aside()[1]


def test_an_entry_with_a_line_in_the_session_note_says_so() -> None:
    line = "Install a service only when the task asks for it."
    entry = {**WIRE["entries"][0], "preventive": True, "note_text": line}
    model = steering_model(text=wire_for("codex", entries=[entry], session_note=f"DefenseClaw policy:\n- {line}"))
    model.handle_key("down")  # below the note itself
    assert model.aside()[1][1] == f"A new session is told: {line}"
    assert "Where it is off, its line is left out of the session note too." in steering_change_modal(model, "codex", "STEER-SUDO", False).details[0]
    for enable in (True, False):
        details = steering_change_modal(model, "codex", "", enable).details
        assert "A new session gets the session note only where steering is on." in details[0]


def posture_model(*extra) -> PoliciesPanelModel:
    model = protection_model()
    on = [replace(row, steering=True) for row in model.postures]
    on[2] = replace(on[2], steering=False, steering_source="override")
    model.postures = (*on, *extra)
    return model


def steering_line(model: PoliciesPanelModel) -> str:
    return next(line for line in model.aside()[1] if line.startswith("Steering: "))


def test_posture_marks_a_connector_unknown_until_the_gateway_answers() -> None:
    model = posture_model()
    # config.yaml turns the scopes on, and only the gateway knows if it steers them.
    assert [row[-1] for row in model.table(72)[1]] == ["●?", "●?", "○"]
    assert [row[-1] for row in model.table(120)[1]] == ["on?", "on?", "off (own)"]
    assert any("●? set on" in what for _keys, what, views in policy_keymap_rows() if "posture" in views)
    model.handle_key("down")
    assert steering_line(model).startswith("Steering: on? (global setting); the gateway hasn't said yet")
    model.apply_steering_output("", 1, "", "boom")  # a failed read is no answer
    assert model.table(72)[1][1][-1] == "●?"
    model.apply_steering_output("", 0, wire())
    assert [row[-1] for row in model.table(72)[1]] == ["●", "●", "○"]
    assert steering_line(model).startswith("Steering: on (global setting)")
    model.apply_steering_output("", 0, wire(steered_connectors=["claudecode"]))
    assert [row[-1] for row in model.table(72)[1]] == ["●", "-", "○"]


def test_posture_shows_what_the_gateway_applies_until_the_next_change() -> None:
    model = posture_model()
    off = [{**scope, "on": False} for scope in WIRE["scopes"]]
    model.apply_steering_output("", 0, wire(scopes=off))
    assert [row[-1] for row in model.table(72)[1]] == ["○", "○", "○"]
    assert model.handle_key("t").enable is True
    # After a change config.yaml is newer; which connectors are steered is still known.
    model.steering_current.clear()
    assert [row[-1] for row in model.table(72)[1]] == ["●", "●", "○"]
    assert model.handle_key("t").enable is False


def test_the_steering_mark_cuts_no_other_posture_value_at_80_columns() -> None:
    longest = replace(
        protection_model().postures[1],
        scope="antigravity", hilt="CRITICAL", pack="acme-finance-pack", block_at="CRITICAL", alert_at="CRITICAL",
    )  # fmt: skip
    model = posture_model(longest)
    columns, rows = model.table(72)
    assert rows[-1][:-1] == (
        "antigravity", "action", "CRITICAL", "CRITICAL", "CRITICAL", "acme-finan…", "1/5",
    )  # fmt: skip
    assert columns == ("Scope", "Mode", "Blocks", "Alerts", "Approval", "Pack", "Opt", "St")
    widths = [max(len(column), *(len(row[i]) for row in rows)) + 2 for i, column in enumerate(columns)]
    assert sum(widths) <= 74


def test_t_on_posture_switches_the_scope_and_names_who_keeps_their_own() -> None:
    model = posture_model()
    assert model.steering_to_read() == "" and " t " not in model.keys_hint()
    assert model.handle_key("t").kind == "hint"  # only the gateway knows if there is steering to change
    model.apply_steering_output("", 0, wire_for(""))
    assert model.steering_to_read() is None and " t steering " in model.keys_hint()
    off = model.handle_key("t")
    assert (off.kind, off.connector, off.enable) == ("toggle_steering", "", False)
    assert not any("set separately" in line for line in steering_change_modal(model, "", "", False).details)
    assert any("set separately: claudecode" in line for line in steering_change_modal(model, "", "", True).details)
    model.handle_key("down")
    model.handle_key("down")
    on = model.handle_key("t")
    assert (on.connector, on.enable) == ("claudecode", True)


def steering_app(tmp_path, monkeypatch, answer=None):
    """``policies_app`` whose ``steer list --json`` is answered from the wire fixture (or by ``answer``)."""
    app, _reads, _captured, runs = policies_app(tmp_path, monkeypatch, multi_connector=True)
    asked: list[tuple[str, ...]] = []

    async def fake_captured(_binary, args):
        asked.append(tuple(args))
        return await answer() if answer else (0, wire_for(args[-1] if "--connector" in args else "").encode(), b"")

    monkeypatch.setattr(app_module, "_communicate_captured", fake_captured)
    return app, asked, runs


async def test_the_keys_run_the_exact_commands_and_the_highlight_follows_its_entry(tmp_path, monkeypatch) -> None:
    sudo, env_file = WIRE["entries"]

    async def answer():
        # A change of the scope moves its entry in the gateway's order.
        moved = wire(entries=[env_file, {**sudo, "on": False}]) if len(runs) == 1 else wire()
        return 0, moved.encode(), b""

    app, asked, runs = steering_app(tmp_path, monkeypatch, answer)
    read = ("guardrail", "steer", "list", "--json", "--connector", "codex")
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "down", "right", "right")  # the codex row, then Steering
        for reads, key in enumerate(("space", "space", "t"), start=1):
            await until(pilot, lambda reads=reads: asked.count(read) == reads and "codex" in app.policy_model.steering_current)
            await pilot.pause()
            assert "Ask in the #infra channel" in screen_text(app)
            await pilot.press(key)
            await confirm(pilot)
        await until(pilot, lambda: asked.count(read) == 4)
    switch = ("STEER-SUDO", "--connector", "codex")
    assert runs == [
        ("defenseclaw", ("guardrail", "steer", "disable", *switch)),
        ("defenseclaw", ("guardrail", "steer", "enable", *switch)),
        ("defenseclaw", ("guardrail", "steer", "disable", "--connector", "codex")),
    ]


async def test_posture_at_80x24_offers_t_only_where_the_gateway_steers(tmp_path, monkeypatch) -> None:
    steered = [replace(row, steering=row.scope != "claudecode") for row in test_policies_panel.POSTURES]
    zeptoclaw = replace(steered[1], scope="zeptoclaw")
    monkeypatch.setattr(test_policies_panel, "POSTURES", [*steered, zeptoclaw])
    app, asked, runs = steering_app(tmp_path, monkeypatch)

    def marks() -> dict[str, str]:
        rows = [line.strip("│┃ ").split() for line in screen_text(app).splitlines()]
        return {row[0]: row[-1] for row in rows if row and row[0] in {"global", "codex", "claudecode", "zeptoclaw"}}

    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P")
        await until(pilot, lambda: marks() == {"global": "●", "codex": "●", "claudecode": "○", "zeptoclaw": "-"})
        await pilot.press("down")
        assert "t steering" in screen_text(app)
        await pilot.press("t")
        await confirm(pilot)
        await until(pilot, lambda: runs)
        await pilot.press("down", "down")  # zeptoclaw
        assert "p pack" in screen_text(app) and "t steering" not in screen_text(app)
        await pilot.press("t")
        assert "DefenseClaw doesn't steer zeptoclaw." in screen_text(app)
        await app.workers.wait_for_complete()
    assert runs == [("defenseclaw", ("guardrail", "steer", "disable", "--connector", "codex"))]
    # One answer serves every row, until the change. The modal needs the scope's own.
    read = ("guardrail", "steer", "list", "--json")
    assert asked == [read, (*read, "--connector", "codex"), read]


async def test_passing_by_a_scope_or_the_view_reads_nothing(monkeypatch) -> None:
    async def unexpected(*_args):
        raise AssertionError("no read was due")

    monkeypatch.setattr(app_module, "_communicate_captured", unexpected)
    monkeypatch.setattr(policy_panel, "STEERING_SETTLE", 0)
    panel = policy_panel.PolicyPanelMixin()
    panel.policy_model = protection_model()
    panel._policy_steering_running = {"codex"}
    panel.policy_model.select_view("steering")  # the global scope
    await panel._load_steering("codex")
    panel.policy_model.select_view("chains")
    await panel._load_steering("")
    assert panel._policy_steering_running == set()


def test_posture_reads_once_after_a_change_and_keeps_its_rows_meanwhile() -> None:
    model = posture_model()
    model.apply_steering_output("codex", 0, wire_for("codex", steered_connectors=[]))
    model.handle_key("down")  # codex, whose own answer stays the old one
    assert model.steering_to_read() is None  # a current answer of any scope will do
    model.steering_current.clear()  # a change, or r
    assert model.steering_to_read() == ""
    assert model.steering_refusal() == "Not available on a managed device."
    model.apply_steering_output("", 1, "", "boom")
    assert model.steering_to_read() is None  # a failed read waits for r
    model.steering_current.clear()
    assert model.steering_to_read() == ""
    model.apply_steering_output("", 0, wire())
    assert model.steering_to_read() is None and model.steering_refusal() == ""


@pytest.mark.parametrize("failure", [TimeoutError(), OSError("boom")])
async def test_a_read_from_before_a_change_that_fails_is_dropped(monkeypatch, failure) -> None:
    panel = policy_panel.PolicyPanelMixin()
    panel.policy_model, panel._policy_steering_changes = steering_model(), 0

    async def fail(*_args):
        if changed:
            panel._policy_steering_changed()  # r while the read runs
        raise failure

    monkeypatch.setattr(app_module, "_communicate_captured", fail)
    for changed in (True, False):
        await panel._read_steering("codex")
        assert (panel.policy_model.steering_to_read() == "codex") is changed
        assert bool(panel.policy_model.steering_error()) is not changed


async def test_t_on_posture_changes_nothing_when_the_scopes_answer_cannot_be_read(monkeypatch) -> None:
    async def boom(*_args):
        return 1, b"", b"boom"

    monkeypatch.setattr(app_module, "_communicate_captured", boom)
    panel, said = policy_panel.PolicyPanelMixin(), []
    panel.policy_model = posture_model()
    panel.policy_model.apply_steering_output("", 0, wire_for(""))
    panel.policy_model.handle_key("down")  # codex
    panel._policy_steering_changes = panel._policy_steering_asked = 0
    panel._set_status, panel._render_chrome, panel.screen_stack = said.append, lambda: None, [None]
    # With no push_screen_wait on this panel, opening the modal would fail the test.
    await panel._steering_flow("codex", "", False)
    # The rows of an earlier answer don't stand in for it.
    panel.policy_model.apply_steering_output("codex", 0, wire_for("codex"))
    panel.policy_model.set_steering_error("codex", "boom")
    await panel._steering_flow("codex", "", False)
    assert said == ["Reading the steering...", "Can't read the steering; see above."] * 2


async def test_a_gateway_that_does_not_answer_leaves_a_line_and_a_working_panel(tmp_path, monkeypatch) -> None:
    async def never():
        await asyncio.Event().wait()

    monkeypatch.setattr(policy_panel, "STEERING_TIMEOUT", 0.05)
    app, asked, runs = steering_app(tmp_path, monkeypatch, never)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "right", "right")
        await asyncio.wait_for(app.workers.wait_for_complete(), 10)
        await until(pilot, lambda: "press r to try again" in " ".join(screen_text(app).split()))
        await pilot.press("space", "right")
        assert app.policy_model.view == "chains"
    assert len(asked) == 1 and runs == []


async def test_the_line_under_the_view_switcher_stays_after_help_at_every_width(tmp_path, monkeypatch) -> None:
    app, _asked, _runs = steering_app(tmp_path, monkeypatch)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P")
        for width in range(78, 84):
            await pilot.resize_terminal(width, 24)
            for view, line in (("Posture", "Global: blocks CRITICAL"), ("Steering", "Scope: global ▾")):
                await until(pilot, lambda line=line: line in screen_text(app))
                await pilot.press("question_mark")
                await until(pilot, lambda: "Keybindings" in screen_text(app))
                await pilot.press("escape")
                await until(pilot, lambda: "Keybindings" not in screen_text(app))
                rows = screen_text(app).splitlines()
                y = next(y for y, row in enumerate(rows) if f"▸{view}" in row)
                assert line in rows[y + 1], (width, view)
                # A click selects the view that is drawn there: the other of the two.
                other = "Steering" if view == "Posture" else "Posture"
                await pilot.click(offset=(rows[y].index(other) + 1, y))
                assert app.policy_model.view == other.lower(), (width, view)


async def test_a_second_t_or_a_key_from_before_the_dialog_changes_nothing(tmp_path, monkeypatch) -> None:
    gate = asyncio.Event()

    async def answer():
        if len(asked) > 1:  # the scope's own answer, read for the dialog
            await gate.wait()
        return 0, wire_for(asked[-1][-1] if "--connector" in asked[-1] else "").encode(), b""

    app, asked, runs = steering_app(tmp_path, monkeypatch, answer)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "down")  # the codex row
        await until(pilot, lambda: "t steering" in screen_text(app))
        early = [events.Key("enter", None) for _ in range(2)]
        await pilot.press("t")
        assert "Reading the steering..." in screen_text(app)
        await pilot.press("t")
        gate.set()
        await until(pilot, lambda: "Turn steering off for codex?" in screen_text(app))
        app.post_message(early[0])
        app.query_one("#panel-table")._forward_event(early[1])  # typed at once with t, it goes to the panel
        await pilot.press("t", "s", "space")
        assert "Turn steering off for codex?" in screen_text(app)
        await pilot.press("escape")
        await until(pilot, lambda: "▸Posture" in screen_text(app))  # with no second dialog under it
        await app.workers.wait_for_complete()
        assert "▸Posture" in screen_text(app) and runs == []
        await pilot.press("t")
        await confirm(pilot)
        await until(pilot, lambda: runs)
    assert runs == [("defenseclaw", ("guardrail", "steer", "disable", "--connector", "codex"))]


@pytest.mark.parametrize("changed", [True, False])
async def test_a_confirm_runs_nothing_once_the_config_changed_under_the_dialog(tmp_path, monkeypatch, changed) -> None:
    app, _asked, runs = steering_app(tmp_path, monkeypatch)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "down")  # the codex row
        await until(pilot, lambda: "t steering" in screen_text(app))
        await pilot.press("t")
        await until(pilot, lambda: "Turn steering off for codex?" in screen_text(app))
        reloaded = copy.deepcopy(app.config)
        if changed:
            reloaded.guardrail.connectors["codex"].rules = "another writer's"
        app._apply_config_snapshot(reloaded, external=True, refresh_disk=False)
        await confirm(pilot)
        await app.workers.wait_for_complete()
        said = app.status_text
    assert runs == ([] if changed else [("defenseclaw", ("guardrail", "steer", "disable", "--connector", "codex"))])
    if changed:
        assert "the config changed" in said and fits_beside_the_services(said)


async def test_t_on_posture_asks_for_the_other_state_than_the_one_shown(tmp_path, monkeypatch) -> None:
    own = {EVERYWHERE: True, CODEX: True}

    async def answer():
        return 0, wire_for(asked[-1][-1] if "--connector" in asked[-1] else "", own).encode(), b""

    # config.yaml, as the TUI loaded it, has steering off for every scope.
    app, asked, runs = steering_app(tmp_path, monkeypatch, answer)
    async with app.run_test(size=(160, 45)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "down")  # the codex row
        await until(pilot, lambda: "Steering: on" in screen_text(app))
        assert "Steering off" in str(app.query_one("#policies-steering").label)
        await pilot.press("t")
        await until(pilot, lambda: "Turn steering off for codex?" in screen_text(app))
        await pilot.press("escape")
        # Turned off elsewhere: only the answer read for the dialog says so.
        app._policy_steering_changed()
        await until(pilot, lambda: "" in app.policy_model.steering_current)
        own[CODEX] = False
        await pilot.press("t")
        await until(pilot, lambda: app.status_text.startswith("Already off"))
        assert fits_beside_the_services(app.status_text)
        await until(pilot, lambda: "Steering: off" in screen_text(app))
        assert "Steering on" in str(app.query_one("#policies-steering").label)
        await pilot.press("t")
        await confirm(pilot)
        await until(pilot, lambda: runs)
    assert runs == [("defenseclaw", ("guardrail", "steer", "enable", "--connector", "codex"))]


async def test_the_panel_names_a_fault_in_config_yaml_and_the_scope_of_an_empty_list(tmp_path, monkeypatch) -> None:
    on = [replace(row, steering=True) for row in test_policies_panel.POSTURES]
    monkeypatch.setattr(test_policies_panel, "POSTURES", on)
    answers = [(1, b"", BAD_CONFIG.encode())]

    async def answer():
        return answers[-1]

    def said() -> str:
        return " ".join(screen_text(app).split())

    app, _asked, _runs = steering_app(tmp_path, monkeypatch, answer)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P")
        await until(pilot, lambda: BAD_KEY in said())
        assert "Global: blocks CRITICAL" in said() and "reference --format json-schema" in said()
        await pilot.press("down")
        assert BAD_KEY in said()  # every row needs the global answer
        await pilot.press("up")
        assert "yet" not in steering_line(app.policy_model)
        await pilot.press("t")
        assert "Can't read the steering; see above." in said()
        await pilot.press("right", "right")
        assert "▸Steering" in said() and BAD_KEY in said()
        answers.append((0, wire(entries=[], invalid=[], warnings=[]).encode(), b""))
        await pilot.press("r")
        await until(pilot, lambda: "No steering entries." in said())
        assert "Scope: global ▾ · steering on" in said()
        await pilot.press("left", "left")
        assert "▸Posture" in said() and BAD_KEY not in said()
