# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""The gateway's ``rulepack steering --json`` answer for the steer command and TUI tests."""

from __future__ import annotations

import json
from pathlib import Path

WIRE = json.loads((Path(__file__).parent / "testdata" / "steering_wire.json").read_text(encoding="utf-8"))

# Scopes as (connector, profile).
EVERYWHERE, CODEX, CLAUDE = ("", ""), ("codex", ""), ("claudecode", "")
PROFILE, CODEX_THERE = ("", "contractors"), ("codex", "contractors")


def rows_for(asked: tuple[str, str], own: dict, *, entry: bool = False) -> list[dict]:
    """The rows for *asked* where the scopes of *own* have a setting, resolved as the gateway does."""

    def on(scope, own) -> bool:
        connector, profile = scope
        return next((own[s] for s in (scope, ("", profile), (connector, ""), EVERYWHERE) if s in own), entry)

    turned_on = {**own, asked: True}
    if entry and not own.get(asked):  # turning an entry on only drops the scope's own opt-out
        del turned_on[asked]
    return [
        {
            **row,
            "set": own.get(scope),
            "on": on(scope, own),
            "follows": on(scope, turned_on) and not on(scope, {**own, asked: False}),
        }
        for row in WIRE["scopes"]
        for scope in [(row["connector"], row["profile"])]
    ]


def apart(asked: tuple[str, str], own: dict) -> tuple[bool, list[dict]]:
    """Whether an entry is on for *asked*, and the rows of the narrower scopes that differ or keep their own."""
    here, *inside = [
        row
        for row in rows_for(asked, own, entry=True)
        if asked[0] in ("", row["connector"]) and asked[1] in ("", row["profile"])
    ]
    return here["on"], [row for row in inside if row["on"] is not here["on"] or not row["follows"]]
