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

sys.path.insert(0, str(Path(__file__).parent))

import test_policies_panel  # noqa: E402
from defenseclaw.enforce import asset_lists  # noqa: E402
from defenseclaw.tui import app as app_module  # noqa: E402
from defenseclaw.tui import policy_panel  # noqa: E402
from defenseclaw.tui.policy_panel import steering_change_modal  # noqa: E402
from defenseclaw.tui.services.policy_state import (  # noqa: E402
    POLICY_VIEWS,
    PoliciesPanelModel,
    policy_keymap_rows,
    steering_intent,
)
from fixtures import screen_text  # noqa: E402
from test_policies_panel import policies_app, until  # noqa: E402
from test_protection_center import protection_model  # noqa: E402

WIRE = json.loads((Path(__file__).parents[1] / "testdata" / "steering_wire.json").read_text(encoding="utf-8"))
OLD_GATEWAY = "Can't read the steering: this defenseclaw-gateway is too old to show it; run defenseclaw upgrade."


def wire(**changes) -> str:
    return json.dumps({**copy.deepcopy(WIRE), **changes})


def steering_model(scope: str = "codex", text: str = "", *, multi: bool = True) -> PoliciesPanelModel:
    model = protection_model(multi=multi)
    model.select_view("steering")
    while model.scope_name() != scope:
        model.handle_key("s")
    model.apply_steering_output(model.steering_connector(), 0, text or wire())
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
    assert model.data_table_rows(72)[0][0] == "Session note"
    told = ("Work in the project folder.", "Ask before you publish.")
    assert model.aside()[1] == ("Every new session is told:", *told)
    assert model.handle_key("space").kind == "hint"
    everywhere = wire(session_note="\n".join(told), scope={"connector": "", "profile": ""})
    assert steering_model("global", everywhere).aside()[1] == ("Every new Codex or Claude Code session is told:", *told)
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
    assert steering_model("claudecode").handle_key("t").enable is True
    assert steering_model("global").handle_key("t").connector == ""
    # One connector: its changes go to the global setting.
    single = steering_model(multi=False)
    assert single.handle_key("t").connector == ""
    assert steering_intent(enable=True).args == ("guardrail", "steer", "enable")


def test_a_connector_the_gateway_does_not_steer_has_no_entries_to_switch() -> None:
    model = steering_model(text=wire(steered_connectors=["claudecode"]))
    assert model.data_table_rows(72) == ()
    assert model.headline().endswith("DefenseClaw doesn't steer codex")
    assert model.handle_key("t").hint == model.handle_key("space").hint == "DefenseClaw doesn't steer codex."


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
    for broken in ("", "[]", wire(wire_version=99), wire(entries=None)):
        model.apply_steering_output("", 0, broken)
        assert model.headline().startswith("Can't read the steering")


def test_turning_steering_off_is_never_a_red_confirm() -> None:
    model = steering_model("global")
    for entry in ("", "STEER-SUDO"):
        for enable in (True, False):
            modal = steering_change_modal(model, "", entry, enable)
            assert modal.actions[0].danger is False and not modal.consequence
    # Claude Code sets its own switch, so turning it on everywhere doesn't reach it.
    assert any("claudecode" in line for line in steering_change_modal(model, "", "", True).details)
    assert not any("claudecode" in line for line in steering_change_modal(model, "", "", False).details)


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
    # config.yaml turns codex on, and only the gateway knows if it steers codex.
    assert [row[-1] for row in model.table(72)[1]] == ["●", "●?", "○"]
    assert [row[-1] for row in model.table(120)[1]] == ["on", "on?", "off (own)"]
    assert any("●? set on" in what for _keys, what, views in policy_keymap_rows() if "posture" in views)
    model.handle_key("down")
    assert steering_line(model).startswith("Steering: on? (global setting); open the Steering view")
    model.apply_steering_output("", 1, "", "boom")  # a failed read is no answer
    assert model.table(72)[1][1][-1] == "●?"
    model.apply_steering_output("", 0, wire())
    assert [row[-1] for row in model.table(72)[1]] == ["●", "●", "○"]
    assert steering_line(model).startswith("Steering: on (global setting)")
    model.apply_steering_output("", 0, wire(steered_connectors=["claudecode"]))
    assert [row[-1] for row in model.table(72)[1]] == ["●", "-", "○"]
    assert model.handle_key("t").kind == "hint"
    model.steering_supported = False
    assert "St" not in model.table(72)[0] and model.handle_key("t").kind == "none"


def test_posture_shows_what_the_gateway_applies_until_the_next_change() -> None:
    model = posture_model()
    off = [{**scope, "on": False} for scope in WIRE["scopes"]]
    model.apply_steering_output("", 0, wire(scopes=off))
    assert [row[-1] for row in model.table(72)[1]] == ["○", "○", "○"]
    # After a change config.yaml is newer; which connectors are steered is still known.
    model.steering_current.clear()
    assert [row[-1] for row in model.table(72)[1]] == ["●", "●", "○"]


def test_the_steering_mark_cuts_no_other_posture_value_at_80_columns() -> None:
    longest = replace(
        protection_model().postures[1],
        scope="antigravity", hilt="CRITICAL", pack="acme-finance-pack", block_at="CRITICAL", alert_at="CRITICAL",
    )  # fmt: skip
    model = posture_model(longest)
    columns, rows = model.table(72)
    model.steering_supported = False
    assert [row[:-1] for row in rows] == list(model.table(72)[1])
    assert columns == ("Scope", "Mode", "Blocks", "Alerts", "Approval", "Pack", "Opt", "St")
    widths = [max(len(column), *(len(row[i]) for row in rows)) + 2 for i, column in enumerate(columns)]
    assert sum(widths) <= 74


def test_t_on_posture_switches_the_scope_and_names_who_keeps_their_own() -> None:
    model = posture_model()
    off = model.handle_key("t")
    assert (off.kind, off.connector, off.enable) == ("toggle_steering", "", False)
    assert not any("set separately" in line for line in steering_change_modal(model, "", "", False).details)
    assert any("set separately: claudecode" in line for line in steering_change_modal(model, "", "", True).details)
    model.handle_key("down")
    model.handle_key("down")
    on = model.handle_key("t")
    assert (on.connector, on.enable) == ("claudecode", True)


def test_a_managed_device_has_no_steering_view_and_no_help_for_it(monkeypatch) -> None:
    model = protection_model()
    assert policy_panel.read_policy_catalog(None).steering_supported is True
    monkeypatch.setattr(asset_lists, "is_managed_standalone", lambda _cfg: True)
    model.steering_supported = policy_panel.read_policy_catalog(None).steering_supported
    assert model.views() == tuple(view for view in POLICY_VIEWS if view != "steering")
    assert model.select_view("steering").kind == "hint"
    assert not any("Steering" in what for _keys, what, _views in policy_keymap_rows(model.views()))


def steering_app(tmp_path, monkeypatch, answer=None):
    """``policies_app`` whose ``steer list --json`` is answered from the wire fixture (or by ``answer``)."""
    app, _reads, _captured, runs = policies_app(tmp_path, monkeypatch, multi_connector=True)
    asked: list[tuple[str, ...]] = []

    async def fake_captured(_binary, args):
        asked.append(tuple(args))
        return await answer() if answer else (0, wire().encode(), b"")

    monkeypatch.setattr(app_module, "_communicate_captured", fake_captured)
    return app, asked, runs


@pytest.mark.parametrize(
    ("key", "command"),
    [
        ("space", ("guardrail", "steer", "disable", "STEER-SUDO", "--connector", "codex")),
        ("t", ("guardrail", "steer", "disable", "--connector", "codex")),
    ],
)
async def test_a_key_runs_the_exact_command_and_the_view_reads_again(tmp_path, monkeypatch, key, command) -> None:
    app, asked, runs = steering_app(tmp_path, monkeypatch)
    read = ("guardrail", "steer", "list", "--json", "--connector", "codex")
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "down", "right")  # the codex row, then Opt-in packs
        assert asked == []  # no other view asks the gateway
        await pilot.press("right")
        await until(pilot, lambda: app.policy_model.row_count() > 0)
        assert "Ask in the #infra channel" in screen_text(app)
        await pilot.press(key, "enter")
        await until(pilot, lambda: asked == [read, read])
    assert runs == [("defenseclaw", command)]


async def test_t_on_posture_runs_the_command_and_asks_the_gateway_nothing(tmp_path, monkeypatch) -> None:
    app, asked, runs = steering_app(tmp_path, monkeypatch)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P", "down")
        assert "t steering" in screen_text(app)
        await pilot.press("t", "enter")
        await until(pilot, lambda: runs)
        await app.workers.wait_for_complete()
    assert runs == [("defenseclaw", ("guardrail", "steer", "enable", "--connector", "codex"))]
    assert asked == []


async def test_posture_at_80x24_shows_the_mark_change_once_the_gateway_answered(tmp_path, monkeypatch) -> None:
    steered = [replace(row, steering=row.scope != "claudecode") for row in test_policies_panel.POSTURES]
    opencode = replace(steered[1], scope="opencode")
    monkeypatch.setattr(test_policies_panel, "POSTURES", [*steered, opencode])
    app, asked, _runs = steering_app(tmp_path, monkeypatch)

    def marks() -> dict[str, str]:
        rows = [line.strip("│┃ ").split() for line in screen_text(app).splitlines()]
        return {row[0]: row[-1] for row in rows if row and row[0] in {"Scope", "global", "codex", "claudecode", "opencode"}}

    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: app.policy_model.loaded)
        await pilot.press("P")
        await pilot.pause()
        assert marks() == {"Scope": "St", "global": "●", "codex": "●?", "claudecode": "○", "opencode": "●?"}
        assert asked == []
        await pilot.press("right", "right")
        await until(pilot, lambda: app.policy_model.row_count() > 0)
        await pilot.press("left", "left")
        await pilot.pause()
        assert marks() == {"Scope": "St", "global": "●", "codex": "●", "claudecode": "○", "opencode": "-"}
        assert len(asked) == 1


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
