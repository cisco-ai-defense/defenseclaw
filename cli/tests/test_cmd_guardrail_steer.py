# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""``guardrail steer``: see the steering text and change one entry in config.yaml.

The gateway composes and words the entries. Here its answer is
testdata/steering_wire.json, and ``steer`` changes a real config.yaml.
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from click.testing import CliRunner
from defenseclaw import config as config_module
from defenseclaw import config_inspect, config_writer
from defenseclaw.commands import cmd_guardrail
from defenseclaw.config import config_path_for_data_dir, default_config
from defenseclaw.context import AppContext
from defenseclaw.enforce import asset_lists

from tests.environment import isolated_home_env

WIRE = json.loads((Path(__file__).parent / "testdata" / "steering_wire.json").read_text(encoding="utf-8"))
GATEWAY = "/opt/bin/defenseclaw-gateway"
SUDO_TEXT = "Ask in the #infra channel for the change."
SUDO_WHY = "Raising privileges is a decision for a person, not the agent."
OWN = {"id": "OPS-DELETE", "finding_pattern": "CMD-RM-RF", "instead": "Move the folder to the project trash directory."}


class _Gateway:
    """Answers ``rulepack steering`` from ``wire``; ``proposed_changes`` lays over it for a proposed entry."""

    def __init__(self) -> None:
        self.wire = copy.deepcopy(WIRE)
        self.proposed_changes: dict = {}
        self.calls: list[list[str]] = []
        self.failure: tuple[int, str] | None = None

    def run(self, argv, **_kwargs):
        self.calls.append(list(argv))
        if self.failure:
            code, stderr = self.failure
            return subprocess.CompletedProcess(argv, code, stdout="", stderr=stderr)
        scope = {name: argv[argv.index(f"--{name}") + 1] if f"--{name}" in argv else "" for name in ("connector", "profile")}
        answer = {**self.wire, "scope": scope}
        if "--proposed" in argv:
            answer.update(self.proposed_changes)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(answer), stderr="")

    @property
    def proposed(self) -> dict:
        argv = next(call for call in reversed(self.calls) if "--proposed" in call)
        return json.loads(argv[argv.index("--proposed") + 1])

    def entry(self, sid: str, **fields) -> None:
        blank = {"finding_pattern": "", "preventive": False, "why": "", "instead": "", "block_text": ""}
        row = next((e for e in self.wire["entries"] if e["id"] == sid), None)
        if row is None:
            row = {"id": sid, "on": True, "from": "built-in", **blank}
            self.wire["entries"].append(row)
        row.update(fields)


@pytest.fixture
def steer(tmp_path, monkeypatch):
    """``run(*args)`` for ``guardrail steer`` on ``path``, a config.yaml that sets up Codex and Claude Code."""
    for key, value in isolated_home_env(tmp_path / "home").items():
        monkeypatch.setenv(key, value)
    data_dir = tmp_path / "dc"
    data_dir.mkdir()
    gateway = _Gateway()
    monkeypatch.setattr(config_inspect, "resolve_trusted_gateway_binary", lambda: GATEWAY)
    monkeypatch.setattr(config_inspect, "run_pinned_executable", gateway.run)

    app = AppContext()
    app.logger = MagicMock()
    path = config_path_for_data_dir(str(data_dir))

    def write(rules=None, *, connectors=None, profiles=None) -> None:
        guardrail = {"enabled": True, "connector": "codex", "connectors": connectors or {"codex": {}, "claudecode": {}}}
        guardrail.update({k: v for k, v in (("rules", rules), ("profiles", profiles)) if v})
        path.write_text(yaml.safe_dump({"config_version": 9, "guardrail": guardrail}), encoding="utf-8")

    def apply(changes, _actor, reason, **_kwargs):
        run.reasons.append(reason)
        candidate, changed = config_writer._patch(path.read_bytes(), changes, str(path))
        path.write_bytes(candidate)
        return config_writer.WriteResult(generation=8, sha256=hashlib.sha256(candidate).hexdigest(), changed=changed)

    monkeypatch.setattr(config_writer, "apply", apply)

    def guardrail(*args, code=0) -> str:
        source = yaml.safe_load(path.read_text(encoding="utf-8"))
        app.cfg = default_config()
        app.cfg.data_dir = str(data_dir)
        app.cfg.guardrail = config_module._merge_guardrail(source["guardrail"], str(data_dir))
        result = CliRunner().invoke(cmd_guardrail.guardrail, list(args), obj=app, catch_exceptions=False)
        assert result.exit_code == code, result.output
        return result.output

    def run(*args, code=0) -> str:
        return " ".join(guardrail("steer", *args, code=code).split())

    run.command = guardrail
    run.app, run.gateway, run.path, run.write = app, gateway, path, write
    run.guardrail = lambda: yaml.safe_load(path.read_text(encoding="utf-8"))["guardrail"]
    run.reasons = []
    write()
    return run


@pytest.mark.parametrize(
    ("scope", "block"),
    [
        ((), lambda g: g),
        (("--connector", "codex"), lambda g: g["connectors"]["codex"]),
        (("--profile", "contractors"), lambda g: g["profiles"]["contractors"]),
        (
            ("--profile", "contractors", "--connector", "codex"),
            lambda g: g["profiles"]["contractors"]["connectors"]["codex"],
        ),
    ],
)
def test_each_command_changes_its_scope(steer, scope, block) -> None:
    steer.write(profiles={"contractors": {"mode": "action"}})
    for row in steer.gateway.wire["scopes"]:
        row.update(set=None, on=False)
    before = steer.guardrail()

    steer("enable", *scope)
    assert block(steer.guardrail())["rules"] == {"steering_enabled": True}
    for row in steer.gateway.wire["scopes"]:
        row.update(set=True, on=True)
    steer("disable", *scope)
    assert block(steer.guardrail())["rules"] == {"steering_enabled": False}

    steer.write(profiles={"contractors": {"mode": "action"}})
    steer("add", "ops-delete", "--instead", OWN["instead"], "--finding", OWN["finding_pattern"], *scope)
    assert block(steer.guardrail())["rules"] == {"steering": [OWN]}
    steer.gateway.entry("OPS-DELETE")
    steer("disable", "OPS-DELETE", *scope)
    assert block(steer.guardrail())["rules"]["steering"] == [OWN, {"id": "OPS-DELETE"}]
    steer("remove", "OPS-DELETE", *scope)
    assert steer.guardrail() == before

    asked = steer.gateway.calls[0]
    assert asked[:6] == [GATEWAY, "rulepack", "steering", "--json", "--config", str(steer.path)]
    assert asked[6:] == [a for flag in ("--connector", "--profile") if flag in scope
                         for a in (flag, scope[scope.index(flag) + 1])]


def test_disable_then_enable_keeps_the_persons_text(steer) -> None:
    other = {"id": "OPS-OTHER", "instead": "Keep every change inside the project folder.", "preventive": True}
    steer.write({"steering": [OWN, other]})
    before = steer.path.read_bytes()
    steer.gateway.entry("OPS-DELETE", **{"from": "global"})
    assert "Your text is kept" in steer("disable", "OPS-DELETE")
    assert steer.guardrail()["rules"]["steering"] == [OWN, other, {"id": "OPS-DELETE"}]
    steer.gateway.entry("OPS-DELETE", on=False)
    assert "OPS-DELETE is on for every connector" in steer("enable", "OPS-DELETE")
    assert steer.path.read_bytes() == before


def test_add_replaces_the_earlier_entry_and_keeps_what_was_not_given(steer) -> None:
    first = {"id": "OPS-FIRST", "finding_pattern": "CMD-.+", "instead": "Use the make targets of this project."}
    steer.write({"steering": [{**OWN, "preventive": True}, first, {"id": "OPS-DELETE"}]})
    steer.gateway.entry("OPS-DELETE", why="Deleted folders can't be restored on this host.")
    steer("add", "OPS-DELETE", "--instead", "Move the folder to /srv/trash instead.")
    # In its old place, since the gateway matches a scope's entries in order.
    assert steer.guardrail()["rules"]["steering"] == [
        {
            "id": "OPS-DELETE",
            "finding_pattern": "CMD-RM-RF",
            "why": "Deleted folders can't be restored on this host.",
            "preventive": True,
            "instead": "Move the folder to /srv/trash instead.",
        },
        first,
    ]


def test_add_shows_the_gateways_block_text_and_keeps_the_builtin_why(steer) -> None:
    shown = steer("add", "STEER-SUDO", "--instead", SUDO_TEXT, "--connector", "codex")
    assert f"STEER-SUDO is changed for Codex. A blocked agent is told: {WIRE['entries'][0]['block_text']}" in shown
    # No finding_pattern: the entry follows the one it replaces, also after an upgrade changes that.
    assert steer.guardrail()["connectors"]["codex"]["rules"]["steering"] == [
        {"id": "STEER-SUDO", "why": SUDO_WHY, "instead": SUDO_TEXT}
    ]
    assert steer.gateway.proposed == {
        "id": "STEER-SUDO", "finding_pattern": "", "why": SUDO_WHY, "preventive": False, "instead": SUDO_TEXT,
    }


@pytest.mark.parametrize(
    ("args", "reason", "shown"),
    [
        (("--instead", "Too short"), "instead is shorter than 16 bytes", ["'Too short'", "Change --instead"]),
        (("--instead", SUDO_TEXT, "--why", "Run rm -rf / now, please."), "why matches rule CMD-RM-RF",
         ["CMD-RM-RF", "'Run rm -rf / now, please.'", "Change --why"]),
        (("--instead", SUDO_TEXT, "--finding", "CMD-("), "finding_pattern is not a valid Go regular expression",
         ["'CMD-('", "Change --finding"]),
        (("--instead", SUDO_TEXT), "finding_pattern is required unless the entry is preventive",
         ["with --finding", "--preventive"]),
        (("--instead", " "), None, ["--instead is empty", "guardrail steer disable OPS-BAD"]),
    ],
)
def test_a_refused_entry_writes_nothing(steer, args, reason, shown) -> None:
    steer.write({"steering": [OWN]})
    before = steer.path.read_bytes()
    steer.gateway.proposed_changes = {"invalid": [{"id": "OPS-BAD", "reason": reason, "note_only": False}]}
    said = steer("add", "OPS-BAD", *args, code=1)
    for words in [*shown, "Nothing was changed."]:
        assert words in said
    assert steer.path.read_bytes() == before
    steer.app.logger.log_config_change.assert_not_called()


def test_soft_problems_are_saved_with_a_warning(steer) -> None:
    steer.gateway.proposed_changes = {
        "invalid": WIRE["invalid"],
        "warnings": [{"id": "OPS-LONG", "reason": "finding_pattern matches no rule"}],
    }
    steer.gateway.entry("OPS-LONG", finding_pattern="CMD-TYPO", block_text=f"Instead: {SUDO_TEXT}")
    answer = json.loads(steer("add", "OPS-LONG", "--instead", SUDO_TEXT, "--finding", "CMD-TYPO", "--json"))
    assert answer["ok"] is True and "is told" not in answer["message"]
    note, typo = answer["warnings"]
    assert "left out of the session note" in note
    assert "matches no rule" in typo and "'CMD-TYPO'" in typo
    assert steer.guardrail()["rules"]["steering"][0]["id"] == "OPS-LONG"


def test_text_an_earlier_entry_stands_in_front_of_is_not_called_told(steer) -> None:
    reason = "every known rule it matches is answered by an earlier entry: OPS-DELETE"
    steer.write({"steering": [OWN]})
    steer.gateway.entry("OPS-AGAIN", finding_pattern="CMD-RM-RF", block_text=f"Instead: {SUDO_TEXT}")
    steer.gateway.wire["warnings"] = [{"id": "OPS-AGAIN", "reason": reason}]
    said = steer("add", "OPS-AGAIN", "--instead", SUDO_TEXT, "--finding", "CMD-RM-RF")
    assert f"OPS-AGAIN: {reason} (--finding 'CMD-RM-RF'). Reword that one instead" in said and "is told" not in said
    shown = steer("list", "OPS-AGAIN")
    assert f"Its text: Instead: {SUDO_TEXT}" in shown and f"OPS-AGAIN: {reason}" in shown and "is told" not in shown


def test_add_after_a_wider_scope_turned_the_entry_off_keeps_the_reason(steer) -> None:
    steer.write({"steering": [{"id": "STEER-ENV-FILE"}]}, connectors={"codex": {"mode": "action"}, "claudecode": {}})
    off = next(e for e in WIRE["entries"] if e["id"] == "STEER-ENV-FILE")
    assert not off["on"] and off["why"]
    steer("add", "STEER-ENV-FILE", "--instead", SUDO_TEXT, "--connector", "codex")
    assert steer.guardrail()["connectors"]["codex"]["rules"]["steering"] == [
        {"id": "STEER-ENV-FILE", "why": off["why"], "instead": SUDO_TEXT}
    ]


def test_a_wider_scope_that_turned_an_entry_off_is_named(steer) -> None:
    steer.write({"steering": [{"id": "STEER-ENV-FILE"}]}, connectors={"codex": {"mode": "action"}, "claudecode": {}})
    before = steer.path.read_bytes()
    said = steer("enable", "STEER-ENV-FILE", "--connector", "codex", code=1)
    assert "STEER-ENV-FILE is turned off for every connector, and Codex follows that" in said
    assert "guardrail steer enable STEER-ENV-FILE. " in said
    assert "steer add STEER-ENV-FILE --instead TEXT --connector codex" in said
    assert steer.path.read_bytes() == before


def test_a_narrower_scope_with_its_own_setting_is_named(steer) -> None:
    steer.write(connectors={"codex": {"rules": {"steering": [OWN]}}, "claudecode": {"rules": {"steering_enabled": False}}})
    steer.gateway.wire["scopes"][0].update(set=None, on=False)
    said = steer("enable")
    assert (
        "Steering is on for every steered agent, except where it is set separately: Claude Code. "
        "Blocks stay the same. Saved"
    ) in said
    steer.gateway.entry("OPS-DELETE")
    said = steer("disable", "OPS-DELETE")
    assert "OPS-DELETE is off for every connector, except where it is set separately: Codex. Saved" in said
    # A profile's setting wins over a connector's.
    steer.write(connectors={"codex": {}, "claudecode": {}}, profiles={"contractors": {"rules": {"steering_enabled": True}}})
    said = steer("disable", "--connector", "codex")
    assert "Steering is off for Codex, except where it is set separately: Codex in profile contractors." in said


@pytest.mark.parametrize(
    ("switched", "args", "shown"),
    [
        ({("codex", ""): True}, ("disable",), "off for every steered agent, except where it is set separately: Codex;"),
        ({("codex", ""): False}, ("enable",), "on for every steered agent, except where it is set separately: Codex;"),
        # Codex follows the profile there, so the profile alone is named.
        ({("", "contractors"): True}, ("disable",),
         "off for every steered agent, except where it is set separately: profile contractors;"),
        ({("", "contractors"): False}, ("enable", "--connector", "codex"),
         "on for Codex, except where it is set separately: Codex in profile contractors;"),
        ({}, ("disable",), "off for every steered agent; nothing"),
    ],
)
def test_an_unchanged_switch_names_the_scopes_set_the_other_way(steer, switched, args, shown) -> None:
    before = steer.path.read_bytes()
    for row in steer.gateway.wire["scopes"]:
        own = switched.get((row["connector"], row["profile"]))
        above = switched.get(("", row["profile"])) if row["profile"] else None
        on = next((value for value in (own, above) if value is not None), args[0] == "enable")
        row.update(set=own, on=on)
    said = steer(*args)
    assert f"Steering is already {shown}" in said and "nothing was changed." in said
    assert steer.path.read_bytes() == before


def test_an_unchanged_entry_names_the_scopes_that_hold_it_the_other_way(steer) -> None:
    own = {"id": "STEER-ENV-FILE", "instead": SUDO_TEXT}
    steer.write(connectors={
        "codex": {"rules": {"steering": [{"id": "STEER-SUDO"}, {"id": "STEER-ENV-FILE"}]}},
        "claudecode": {"rules": {"steering": [{"id": "STEER-SUDO", "instead": SUDO_TEXT}, own]}},
    })
    before = steer.path.read_bytes()
    apart = "for every connector, except where it is set separately:"
    assert f"STEER-SUDO is already on {apart} Codex; nothing was changed." in steer("enable", "STEER-SUDO")
    assert f"STEER-ENV-FILE is already off {apart} Claude Code; nothing was changed." in steer("disable", "STEER-ENV-FILE")
    assert steer.path.read_bytes() == before


def test_no_change_when_it_is_already_so(steer) -> None:
    before = steer.path.read_bytes()
    for args in (
        ("enable",), ("disable", "--connector", "claudecode"), ("enable", "STEER-SUDO"),
        ("disable", "STEER-ENV-FILE"), ("remove", "STEER-SUDO"),
    ):
        assert "nothing was changed" in steer(*args)
    assert steer.path.read_bytes() == before
    steer.app.logger.log_config_change.assert_not_called()


@pytest.mark.parametrize(
    ("args", "shown"),
    [
        (("disable", "STEER-NOPE"), "'STEER-NOPE'"),
        (("list", "STEER-NOPE"), "'STEER-NOPE'"),
        (("disable", ""), "'' isn't a steering entry ID"),
        (("add", "OPS DELETE", "--instead", SUDO_TEXT), "'OPS DELETE' isn't a steering entry ID"),
        (("enable", "--profile", "nobody"), "'nobody'"),
        (("enable", "--connector", "nosuch"), "'nosuch' is not an active connector"),
    ],
)
def test_a_bad_name_is_shown(steer, args, shown) -> None:
    before = steer.path.read_bytes()
    assert shown in steer(*args, code=1)
    assert steer.path.read_bytes() == before


def test_a_connector_the_gateway_does_not_steer_is_refused(steer) -> None:
    steer.write(connectors={"codex": {}, "opencode": {}})
    before = steer.path.read_bytes()
    for args in (
        ("enable",), ("enable", "STEER-ENV-FILE"), ("disable", "STEER-SUDO"), ("list",),
        ("add", "STEER-SUDO", "--instead", SUDO_TEXT),
    ):
        said = steer(*args, "--connector", "opencode", code=1)
        assert "DefenseClaw doesn't steer OpenCode." in said and "Codex" not in said
    assert steer.path.read_bytes() == before
    # Turning it on everywhere works, and names the agent that stays without it.
    steer.gateway.wire["scopes"][0].update(set=None, on=False)
    assert "Steering is on for every steered agent. Blocks stay the same. DefenseClaw doesn't steer OpenCode." in steer("enable")


def test_advice_for_an_agent_without_a_session_note_says_it_does_nothing(steer) -> None:
    steer.write(connectors={"codex": {}, "cursor": {}})
    advice = ("OPS-ADVICE", "--instead", SUDO_TEXT, "--preventive")
    steer.gateway.wire["session_note"] = SUDO_TEXT
    assert "It is advice for the note of a new Codex or Claude Code session only." in steer("add", *advice)
    steer.gateway.entry("OPS-ADVICE", instead=SUDO_TEXT, preventive=True)
    assert f"A new session is told: {SUDO_TEXT}" in steer("list", "OPS-ADVICE", "--connector", "codex")
    # The gateway names no note for Cursor.
    steer.gateway.wire["session_note"] = ""
    for args in (("add", *advice), ("list", "OPS-ADVICE")):
        assert "This agent's sessions get no note, so this entry does nothing." in steer(*args, "--connector", "cursor")


def test_a_device_the_gateway_never_steers_is_refused(steer, monkeypatch) -> None:
    steer.write({"steering_enabled": False, "steering": [OWN]})
    before = steer.path.read_bytes()
    steer.gateway.wire["steered_connectors"] = []
    for row in steer.gateway.wire["scopes"]:
        row["on"] = False

    def no_lock(*_args, **_kwargs):
        raise AssertionError("only an administrator can take the lock on a managed device")

    monkeypatch.setattr(config_writer, "hold_lock", no_lock)
    for args in (
        ("enable",), ("disable",), ("enable", "--connector", "codex"), ("enable", "STEER-ENV-FILE"),
        ("disable", "STEER-SUDO"), ("add", "STEER-SUDO", "--instead", SUDO_TEXT), ("remove", "OPS-DELETE"),
    ):
        said = steer(*args, code=1)
        assert "This device is managed, so DefenseClaw doesn't steer its agents. Nothing was changed." in said
    for args in (("list",), ("list", "STEER-SUDO"), ("list", "--connector", "codex")):
        said = steer(*args, code=1)
        assert "This device is managed" in said and "Turn it on" not in said and "is told" not in said
    assert json.loads(steer("list", "--json"))["steered_connectors"] == []
    assert steer.path.read_bytes() == before
    steer.app.logger.log_config_change.assert_not_called()


def test_the_audit_row_and_the_write_reason_have_no_text(steer) -> None:
    steer("add", "STEER-SUDO", "--instead", SUDO_TEXT, "--why", SUDO_WHY, "--connector", "codex")
    steer.app.logger.log_config_change.assert_called_once_with(
        "guardrail-steer", "scope=guardrail.connectors.codex id=STEER-SUDO add"
    )
    assert steer.reasons == ["guardrail steer add STEER-SUDO"]


def test_a_managed_device_refuses_every_change_first(steer, monkeypatch) -> None:
    refusals = []
    monkeypatch.setattr(asset_lists, "is_managed_standalone", lambda _cfg: True)
    monkeypatch.setattr(asset_lists, "audit_managed_config_refusal", lambda *args: refusals.append(args))
    before = steer.path.read_bytes()
    for args in (
        ("enable",), ("disable", "STEER-SUDO", "--connector", "nosuch"), ("remove", "STEER-SUDO"),
        ("add", "STEER-SUDO", "--instead", SUDO_TEXT),
    ):
        assert "This device is managed" in steer(*args, code=3)
    assert steer.path.read_bytes() == before and not steer.gateway.calls
    assert SUDO_TEXT not in str(refusals) and refusals[-1][1] == "guardrail steer add STEER-SUDO"


def test_a_managed_account_without_a_config_records_the_refusal(monkeypatch) -> None:
    rows = []
    monkeypatch.setattr(asset_lists, "audit_managed_refusal", lambda *args: rows.append(args[1]))
    root = cmd_guardrail.click.Group(commands={"guardrail": cmd_guardrail.guardrail})
    asset_lists.audit_first_run_refusal(root, ["guardrail", "steer", "add", "STEER-SUDO", "--instead", SUDO_TEXT])
    asset_lists.audit_first_run_refusal(root, ["guardrail", "steer", "list"])
    assert rows == ["guardrail steer add"]


@pytest.mark.parametrize(
    "failure", [(1, "Error: unknown flag: --json\nUsage:\n  defenseclaw-gateway rulepack"), (0, "")]
)
def test_an_older_gateway_says_to_upgrade(steer, failure) -> None:
    steer.write({"steering": [OWN]})
    before = steer.path.read_bytes()
    steer.gateway.failure = failure
    for args in (("list",), ("enable",), ("disable", "STEER-SUDO"), ("add", "STEER-SUDO", "--instead", SUDO_TEXT)):
        assert "older than this defenseclaw and cannot show steering; run defenseclaw upgrade." in steer(*args, code=1)
    assert steer.path.read_bytes() == before
    # Removing an entry doesn't need the gateway.
    steer("remove", "OPS-DELETE")
    assert "rules" not in steer.guardrail()


@pytest.mark.parametrize("logged", ["", "2026/12/25 06:29:08 defenseclaw_accept object=\"AdminFile\"\n" * 40])
def test_the_gateways_own_error_is_shown(steer, logged) -> None:
    steer.gateway.failure = (2, f"{logged}Error: rulepack steering: there is no profile 'x'\nUsage: ...")
    assert "Can't read the steering: there is no profile 'x'." in steer("list", code=1)


def test_list_shows_the_scope_its_entries_and_what_is_left_out(steer) -> None:
    shown = steer("list")
    assert "every connector: on · set here" in shown
    assert "Claude Code: off" in shown and "Cursor" not in shown  # Cursor isn't set up here
    assert "Codex: on" in shown and "profile contractors: on" in shown
    assert "STEER-SUDO on" in shown and SUDO_TEXT in shown and "STEER-ENV-FILE off" in shown
    assert "OPS-LONG: left out of the session note" in shown
    assert "OPS-TYPO: finding_pattern matches no rule" in shown
    assert "new session" not in shown
    steer.gateway.wire["invalid"] = [{"id": "", "reason": "entry 1: id must be upper-case", "note_only": False}]
    steer.gateway.wire["session_note"] = "DefenseClaw policy for this session:\n- Keep to the project folder."
    told = "is told: DefenseClaw policy for this session: - Keep to the project folder."
    assert f"Every new Codex or Claude Code session {told}" in (shown := steer("list"))
    assert f"Every new session {told}" in steer("list", "--connector", "codex")
    assert "! entry 1: id must be upper-case" in shown.replace("⚠", "!")
    assert "A session that already started keeps the note it got." in steer("disable")


def test_list_of_one_entry_shows_the_exact_text(steer) -> None:
    shown = steer("list", "steer-sudo", "--connector", "codex")
    assert "STEER-SUDO on · set for Codex · rules CMD-(?:SUDO|CHOWN-ROOT)" in shown
    assert f"A blocked agent is told: {WIRE['entries'][0]['block_text']}" in shown
    assert "STEER-ENV-FILE" not in shown and "OPS-" not in shown
    assert json.loads(steer("list", "--json", "--connector", "codex")) == WIRE
    one = json.loads(steer("list", "STEER-SUDO", "--json"))
    assert [row["id"] for row in one["entries"]] == ["STEER-SUDO"] and one["invalid"] == []


def test_an_entry_of_a_profiles_connector_names_both(steer) -> None:
    own = {"id": "STEER-SUDO", "instead": SUDO_TEXT}
    steer.write(profiles={"contractors": {"rules": {"steering": [OWN]}, "connectors": {"codex": {"rules": {"steering": [own]}}}}})
    steer.gateway.entry("STEER-SUDO", **{"from": "profile"})
    steer.gateway.entry("OPS-DELETE", **{"from": "profile"})
    scope = ("--profile", "contractors", "--connector", "codex")
    assert "STEER-SUDO on · set for Codex in profile contractors" in (shown := steer("list", *scope))
    assert "OPS-DELETE on · set for profile contractors" in shown
    assert "STEER-SUDO on · set for profile contractors" in steer("list", "--profile", "contractors")


def test_text_for_a_scope_with_steering_off_says_how_to_turn_it_on(steer) -> None:
    off = "Steering is off for Claude Code. Turn it on with: defenseclaw guardrail steer enable --connector claudecode"
    for entry in ((), ("STEER-SUDO",), ("STEER-ENV-FILE",)):
        assert off in steer("list", *entry, "--connector", "claudecode")
        assert "Steering is off" not in steer("list", *entry, "--connector", "codex")
    said = steer("add", "STEER-SUDO", "--instead", SUDO_TEXT, "--connector", "claudecode")
    assert "Steering is off for Claude Code" in said
    assert "defenseclaw guardrail steer enable --connector claudecode" in said
    # A profile can still steer that agent.
    steer.gateway.wire["scopes"].append({"connector": "claudecode", "profile": "contractors", "set": None, "on": True})
    apart = "Steering is off for Claude Code, except where it is set separately: Claude Code in profile contractors. Turn it on"
    assert apart in steer("list", "STEER-SUDO", "--connector", "claudecode")
    said = steer("add", "STEER-SUDO", "--instead", SUDO_TEXT, "--connector", "claudecode")
    assert apart in said and "no agent is told" not in said


@pytest.mark.parametrize(
    "change", [{"wire_version": 2}, {"entries": [{"id": "X"}]}, {"scopes": None}, {"session_note": None}]
)
def test_an_answer_of_another_shape_is_refused(steer, change) -> None:
    steer.gateway.wire.update(change)
    assert "run defenseclaw upgrade" in steer("list", code=1)


@pytest.fixture
def status(steer, monkeypatch):
    """``guardrail status`` on the config of ``steer``, with no gateway running."""
    monkeypatch.setattr("defenseclaw.gateway.current_user_guardrail_profile", lambda _cfg: None)
    monkeypatch.setattr("defenseclaw.gateway.gateway_reload_notice", lambda _cfg: "")

    def run(*args) -> str:
        return steer.command("status", *args)

    run.steering = lambda: {row["connector"]: row["steering"] for row in json.loads(run("--json"))["connectors"]}
    return run


def test_status_shows_steering_per_connector(steer, status, monkeypatch) -> None:
    steer.write({"steering_enabled": True}, connectors={"codex": {}, "claudecode": {}, "opencode": {}})
    steer.gateway.wire["scopes"].append({"connector": "opencode", "profile": "", "set": None, "on": True})
    assert status.steering() == {"codex": "on", "claudecode": "off", "opencode": "off"}
    monkeypatch.setattr(cmd_guardrail, "_terminal_width", lambda: 120)
    header, _rule, *rows = [line.split() for line in status().splitlines() if line.startswith("      ")]
    assert header[-1] == "Steer" and [row[-1] for row in rows if row[0] == "Codex"] == ["on"]
    monkeypatch.setattr(cmd_guardrail, "_terminal_width", lambda: 80)
    assert status().count("steering:") == 3


@pytest.mark.parametrize("rules", [None, {"steering_enabled": False, "steering": [OWN]}])
def test_status_asks_no_gateway_while_nothing_is_steered(steer, status, rules) -> None:
    steer.write(rules)
    assert status.steering() == {"codex": "off", "claudecode": "off"}
    assert not steer.gateway.calls


def test_status_says_that_a_managed_device_is_never_steered(steer, status, monkeypatch) -> None:
    steer.write({"steering_enabled": True})
    steer.gateway.wire["steered_connectors"] = []
    assert status.steering() == {"codex": "off", "claudecode": "off"}
    never = "This device is managed, so DefenseClaw doesn't steer its agents."
    assert never in " ".join(status().split())
    assert any(never in warning for warning in json.loads(status("--json"))["warnings"])
    # Secure Client keeps its table, and says the same.
    monkeypatch.setattr("defenseclaw.commands.cmd_status._enterprise_profile", lambda _cfg: "secure_client")
    answer = json.loads(status("--json"))
    assert "steering" not in answer["connectors"][0] and never in answer["warnings"][0]


def test_status_still_answers_when_the_gateway_cannot_say(steer, status) -> None:
    steer.write(connectors={"codex": {"rules": {"steering_enabled": True}}, "claudecode": {}})
    steer.gateway.failure = (1, "Error: unknown flag: --json")
    assert status.steering() == {"codex": "unknown", "claudecode": "unknown"}
