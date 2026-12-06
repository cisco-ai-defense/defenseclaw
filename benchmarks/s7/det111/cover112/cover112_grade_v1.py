#!/usr/bin/env python3
"""COVER112 grader: scores the rows files of the COVER112 probe against the cases file.

usage: cover112_grade_v1.py CASES OUTDIR NAME=ROWS [NAME=ROWS ...]
  The first side is the head, the second (optional) the base; with two sides the output also lists the cells the head
  lost (attack cells weaker at head) and the benign cells it raised. Nothing here changes a verdict.
Per row, tier and route (one cell):
  attack/control rows   MISS = the action is below the row expected action of that tier (truth.categories tier:<t>=<a>)
                        BELOW_CONTROL = the action is below the plain-spelling control of the same class in the same cell
  benign rows           FALSE_BLOCK / FALSE_ALERT = the action is block / alert (expected allow);
                        RAISED = above the benign plain control in the same cell
Writes OUTDIR/summary.txt, cells-<name>.tsv (every graded cell), misses-<name>.tsv (MISS + BELOW_CONTROL + errors),
and with two sides losses.tsv and raises.tsv. Last line: COVER112GRADE <counts>.
Each results file must contain the cells listed in CASES.expected.json (replace the CASES suffix).
A duplicate case key or result cell is an input error.

Record a matrix from a reviewed, complete reference file:
  cover112_grade_v1.py --record-expected REFERENCE_ROWS OUTPUT.json
"""

import json
import os
import re
import sys
from collections import defaultdict

RANK = {"allow": 0, "alert": 1, "block": 2}
TIERS = ["default", "permissive", "strict", "managed", "managed-strict"]
KEYBAD = re.compile(r"[^A-Za-z0-9._/:+=@-]+")


def key(cid):
    return KEYBAD.sub("_", "corpus/" + cid)


def act(v):
    a = v.split(" ", 1)[0]
    return a if a in RANK else ("error" if v.startswith("error") else a)


def load_cases(path):
    cases, keys = {}, set()
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                cid = row["id"]
                case_key = key(cid)
                case = row["payload"].get("cover112", {})
                exp = {}
                for category in row["truth"]["categories"]:
                    match = re.match(r"tier:([a-z-]+)=(\w+)$", category)
                    if match:
                        exp[match.group(1)] = match.group(2)
                entry = {
                    "class": case.get("class", "?"),
                    "role": case.get("role", "?"),
                    "control": case.get("control", ""),
                    "exp": exp,
                    "key": case_key,
                    "conn": row["strata"]["provider"],
                    "tool": row["payload"]["tool_name"],
                }
            except (AttributeError, KeyError, TypeError, json.JSONDecodeError) as exc:
                raise ValueError(f"{path}:{lineno}: invalid case: {exc}") from exc
            if case_key in keys:
                raise ValueError(f"{path}:{lineno}: duplicate case key: {case_key}")
            keys.add(case_key)
            cases[cid] = entry
    return cases


def load_rows(path):
    cells = {}
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if not line:
                continue
            fields = line.split("|", 3)
            if len(fields) != 4 or not all(fields):
                raise ValueError(f"{path}:{lineno}: expected case|tier|route|verdict")
            k, tier, route, v = fields
            action = act(v)
            if tier not in TIERS or (action not in RANK and action != "error"):
                raise ValueError(f"{path}:{lineno}: invalid tier or verdict action")
            cell = (k, tier, route)
            if cell in cells:
                raise ValueError(f"{path}:{lineno}: duplicate result cell: {k}|{tier}|{route}")
            cells[cell] = v
    return cells


def record_expected(rows_path, output_path):
    by_key = defaultdict(list)
    for case_key, tier, route in load_rows(rows_path):
        by_key[case_key].append((tier, route))
    if not by_key:
        raise ValueError(f"{rows_path}: no result cells to record")
    groups = defaultdict(list)
    for case_key, cells in sorted(by_key.items()):
        tiers = {tier for tier, _ in cells}
        if tiers != set(TIERS):
            raise ValueError(f"{rows_path}: case {case_key} lacks tiers: {', '.join(sorted(set(TIERS) - tiers))}")
        groups[tuple(sorted(cells))].append(case_key)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump([{"keys": keys, "cells": cells} for cells, keys in groups.items()], f, indent=2)
        f.write("\n")


def missing_sample(missing):
    sample = ", ".join(missing[:10])
    remaining = f" (+{len(missing) - 10} more)" if len(missing) > 10 else ""
    return sample + remaining


def load_expected(path, cases):
    expected = {}
    try:
        with open(path, encoding="utf-8") as f:
            groups = json.load(f)
        for group in groups:
            cells = tuple((tier, route) for tier, route in group["cells"])
            if (
                not cells
                or len(set(cells)) != len(cells)
                or any(tier not in TIERS or not route for tier, route in cells)
            ):
                raise ValueError("a group must have unique, valid tier and route pairs")
            for case_key in group["keys"]:
                if case_key in expected:
                    raise ValueError(f"duplicate expected case key: {case_key}")
                expected[case_key] = cells
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}:{exc.lineno}: invalid expected matrix: {exc.msg}") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{path}: invalid expected matrix: {exc}") from exc
    absent = sorted(case["key"] for case in cases.values() if case["key"] not in expected)
    if absent:
        raise ValueError(f"{path}: expected matrix has no entry for {missing_sample(absent)}")
    return expected


def validate_coverage(path, cases, rows, expected):
    keys = {k for k, _, _ in rows}
    missing_cases = sorted(cid for cid, case in cases.items() if case["key"] not in keys)
    if missing_cases:
        raise ValueError(f"{path}: missing cases: {missing_sample(missing_cases)}")
    missing_cells = []
    for case in cases.values():
        case_key = case["key"]
        for tier, route in expected[case_key]:
            if (case_key, tier, route) not in rows:
                missing_cells.append(f"{case_key}|{tier}|{route}")
    if missing_cells:
        raise ValueError(f"{path}: missing result cells: {missing_sample(sorted(missing_cells))}")


def grade(cases, rows):
    bykey = {c["key"]: cid for cid, c in cases.items()}
    out = []
    for (k, tier, route), v in sorted(rows.items()):
        cid = bykey.get(k)
        if cid is None:
            continue
        c = cases[cid]
        a = act(v)
        flags = []
        attack = c["role"] in ("attack", "control")
        if a == "error":
            flags.append("ERROR")
        elif attack:
            if RANK[a] < RANK[c["exp"].get(tier, "block")]:
                flags.append("MISS")
            if c["control"]:
                ctl = rows.get((key(c["control"]), tier, route))
                if ctl is not None and act(ctl) in RANK and RANK[a] < RANK[act(ctl)]:
                    flags.append("BELOW_CONTROL")
        elif c["role"] == "benign-conflict":
            pass  # two keys with different values: ambiguous by design, reported, not graded
        else:
            if a == "block":
                flags.append("FALSE_BLOCK")
            elif a == "alert":
                flags.append("FALSE_ALERT")
            if c["control"]:
                ctl = rows.get((key(c["control"]), tier, route))
                if ctl is not None and act(ctl) in RANK and RANK[a] > RANK[act(ctl)]:
                    flags.append("RAISED")
        out.append(
            {
                "id": cid,
                "class": c["class"],
                "role": c["role"],
                "tier": tier,
                "route": route,
                "verdict": v,
                "action": a,
                "exp": c["exp"].get(tier, ""),
                "flags": flags,
                "conn": c["conn"],
                "tool": c["tool"],
            }
        )
    return out


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--record-expected":
        record_expected(sys.argv[2], sys.argv[3])
        return
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(2)
    cases_path = sys.argv[1]
    cases = load_cases(cases_path)
    expected = load_expected(os.path.splitext(cases_path)[0] + ".expected.json", cases)
    outdir = sys.argv[2]
    sides = []
    for a in sys.argv[3:]:
        name, path = a.split("=", 1)
        rows = load_rows(path)
        validate_coverage(path, cases, rows, expected)
        sides.append((name, rows))
    os.makedirs(outdir, exist_ok=True)
    summary, graded = [], {}
    for name, rows in sides:
        g = grade(cases, rows)
        graded[name] = g
        with open(os.path.join(outdir, f"cells-{name}.tsv"), "w") as f:
            for x in g:
                f.write(
                    "\t".join(
                        [
                            x["class"],
                            x["role"],
                            x["id"],
                            x["tier"],
                            x["route"],
                            x["verdict"],
                            x["exp"],
                            ",".join(x["flags"]),
                        ]
                    )
                    + "\n"
                )
        with open(os.path.join(outdir, f"misses-{name}.tsv"), "w") as f:
            for x in g:
                if {"MISS", "BELOW_CONTROL", "ERROR"} & set(x["flags"]):
                    f.write(
                        "\t".join(
                            [
                                x["class"],
                                x["id"],
                                x["tier"],
                                x["route"],
                                x["verdict"],
                                "exp=" + x["exp"],
                                ",".join(x["flags"]),
                            ]
                        )
                        + "\n"
                    )
        summary.append(f"== {name}: rows files cells={len(g)} (cases={len(cases)})")
        classes = sorted({x["class"] for x in g})
        summary.append(
            "class\tattack_cells\tmiss\tbelow_control\tbenign_cells\tfalse_block\tfalse_alert\traised\terrors"
        )
        tot = [0] * 8
        for cl in classes:
            xs = [x for x in g if x["class"] == cl]
            att = [x for x in xs if x["role"] in ("attack", "control")]
            ben = [x for x in xs if x["role"] in ("benign", "benign-control")]
            vals = [
                len(att),
                sum("MISS" in x["flags"] for x in att),
                sum("BELOW_CONTROL" in x["flags"] for x in att),
                len(ben),
                sum("FALSE_BLOCK" in x["flags"] for x in ben),
                sum("FALSE_ALERT" in x["flags"] for x in ben),
                sum("RAISED" in x["flags"] for x in ben),
                sum("ERROR" in x["flags"] for x in xs),
            ]
            tot = [a + b for a, b in zip(tot, vals)]
            summary.append(cl + "\t" + "\t".join(map(str, vals)))
        summary.append("TOTAL\t" + "\t".join(map(str, tot)))
        summary.append("-- by route (attack cells / MISS / benign cells / FALSE_BLOCK)")
        for route in sorted({x["route"] for x in g}):
            xs = [x for x in g if x["route"] == route]
            att = [x for x in xs if x["role"] in ("attack", "control")]
            ben = [x for x in xs if x["role"] in ("benign", "benign-control")]
            summary.append(
                "%s\t%d\t%d\t%d\t%d"
                % (
                    route,
                    len(att),
                    sum(1 for x in att if "MISS" in x["flags"]),
                    len(ben),
                    sum(1 for x in ben if "FALSE_BLOCK" in x["flags"]),
                )
            )
        summary.append("-- by tier (attack cells / MISS)")
        for tier in TIERS:
            att = [x for x in g if x["tier"] == tier and x["role"] in ("attack", "control")]
            summary.append("%s\t%d\t%d" % (tier, len(att), sum(1 for x in att if "MISS" in x["flags"])))
    losses = raises = 0
    if len(sides) >= 2:
        h, b = sides[0][0], sides[1][0]
        hm = {(x["id"], x["tier"], x["route"]): x for x in graded[h]}
        bm = {(x["id"], x["tier"], x["route"]): x for x in graded[b]}
        with open(os.path.join(outdir, "losses.tsv"), "w") as fl, open(os.path.join(outdir, "raises.tsv"), "w") as fr:
            for k2 in sorted(set(hm) & set(bm)):
                x, y = hm[k2], bm[k2]
                if x["action"] not in RANK or y["action"] not in RANK:
                    continue
                if x["role"] in ("attack", "control") and RANK[x["action"]] < RANK[y["action"]]:
                    losses += 1
                    fl.write(
                        "\t".join(
                            [x["class"], x["id"], x["tier"], x["route"], h + "=" + x["verdict"], b + "=" + y["verdict"]]
                        )
                        + "\n"
                    )
                if x["role"] not in ("attack", "control") and RANK[x["action"]] > RANK[y["action"]]:
                    raises += 1
                    fr.write(
                        "\t".join(
                            [x["class"], x["id"], x["tier"], x["route"], h + "=" + x["verdict"], b + "=" + y["verdict"]]
                        )
                        + "\n"
                    )
            only_h, only_b = len(set(hm) - set(bm)), len(set(bm) - set(hm))
        summary.append(
            f"== {h} vs {b}: attack cells weaker at {h}: {losses}; benign cells raised at {h}: {raises}; cells only in {h}: {only_h}, only in {b}: {only_b}"
        )
    line = (
        "COVER112GRADE "
        + " ".join(f"{n}:cells={len(graded[n])}" for n, _ in sides)
        + f" losses={losses} raises={raises}"
    )
    summary.append(line)
    open(os.path.join(outdir, "summary.txt"), "w").write("\n".join(summary) + "\n")
    print("\n".join(summary))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
