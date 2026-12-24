#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Fail when the gateway and the Python overlay leave out different steering.

Both read internal/guardrail/testdata/steering_parity.json: each case is a
custom pack's steering.yaml and the steering_invalid issues it must report.
The Python side runs here against cli/defenseclaw/scanner/rulepack.py; the Go
side is TestSteeringParityTable. ``make check`` runs both, so a change to one
side is checked whichever tests a diff selects.

Usage: check_steering_parity.py (from the repository root). Exit 1 with one
line per disagreement; 0 when both sides match the table.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))

from defenseclaw.scanner import rulepack  # noqa: E402

TABLE = ROOT / "internal" / "guardrail" / "testdata" / "steering_parity.json"
GO_TEST = "TestSteeringParityTable"
# A table cut below this checks less, and both sides still agree on what is left.
MIN_CASES = 63
TEXT_FILE = "version: 1\nsteering:\n  - id: STEER-TEXT\n    preventive: true\n    instead: {}\n"


def escaped(text: str) -> str:
    """*text* as Go's yamlEscapedScalar writes it."""
    return '"' + "".join(ch if 0x20 <= ord(ch) < 0x7F and ch not in '"\\' else f"\\U{ord(ch):08x}" for ch in text) + '"'


def cases(table: dict) -> list[tuple[str, str, list[str], list[str]]]:
    """Each case's name, file, the gateway's issues and those of them only it finds."""
    out = []
    for i, case in enumerate(table["texts"]):
        want = [f"steering_invalid STEER-TEXT: {case['reason']}"] if case["reason"] else []
        out.append((f"text {i}", TEXT_FILE.format(escaped(case["text"])), want, []))
    out.extend((case["name"], case["file"], case["invalid"], case.get("go_only", [])) for case in table["files"])
    return out


def python_problems(table: dict) -> list[str]:
    problems = []
    for name, file, want, go_only in cases(table):
        with tempfile.TemporaryDirectory() as pack:
            Path(pack, rulepack.STEERING_FILE).write_text(file, encoding="utf-8")
            steering = rulepack.load_pack_steering(pack)
        got = steering.invalid if steering is not None else None
        want = [line for line in want if line not in go_only]
        if got != want:
            problems.append(f"python: {name}: leaves out {got}, the table says {want}")
        elif go_only and steering.unchecked != rulepack.STEERING_UNCHECKED:
            problems.append(f"python: {name}: keeps what only the gateway refuses and does not say it was not checked")
    return problems


def go_problems() -> list[str]:
    run = subprocess.run(
        ["go", "test", "./internal/guardrail/", "-count=1", "-v", "-run", f"^{GO_TEST}$"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if run.returncode != 0:
        return [f"go: {GO_TEST} failed:\n{run.stdout}{run.stderr}"]
    if f"--- PASS: {GO_TEST}" not in run.stdout:
        return [f"go: {GO_TEST} did not run"]
    return []


def main() -> int:
    table = json.loads(TABLE.read_text(encoding="utf-8"))
    problems = []
    if len(cases(table)) < MIN_CASES:
        problems.append(f"{TABLE.relative_to(ROOT)} holds {len(cases(table))} cases, want at least {MIN_CASES}")
    problems += python_problems(table) + go_problems()
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
