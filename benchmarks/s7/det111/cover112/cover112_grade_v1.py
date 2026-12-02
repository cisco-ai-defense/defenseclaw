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
Every input case must appear in each results file. A duplicate case key or result cell is an input error.
"""

import json
import os
import re
import sys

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
            r = json.loads(line)
            case_key = key(r["id"])
            if case_key in keys:
                raise ValueError(f"{path}:{lineno}: duplicate case key: {case_key}")
            keys.add(case_key)
            c = r["payload"].get("cover112", {})
            exp = {}
            for cat in r["truth"]["categories"]:
                m = re.match(r"tier:([a-z-]+)=(\w+)$", cat)
                if m:
                    exp[m.group(1)] = m.group(2)
            cases[r["id"]] = {
                "class": c.get("class", "?"),
                "role": c.get("role", "?"),
                "control": c.get("control", ""),
                "exp": exp,
                "key": case_key,
                "conn": r["strata"]["provider"],
                "tool": r["payload"]["tool_name"],
            }
    return cases


def load_rows(path, cases):
    cells, keys = {}, set()
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if not line:
                continue
            k, tier, route, v = line.split("|", 3)
            cell = (k, tier, route)
            if cell in cells:
                raise ValueError(f"{path}:{lineno}: duplicate result cell: {k}|{tier}|{route}")
            cells[cell] = v
            keys.add(k)
    missing = sorted(cid for cid, case in cases.items() if case["key"] not in keys)
    if missing:
        sample = ", ".join(missing[:10])
        remaining = f" (+{len(missing) - 10} more)" if len(missing) > 10 else ""
        raise ValueError(f"{path}: missing cases: {sample}{remaining}")
    return cells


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
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(2)
    cases = load_cases(sys.argv[1])
    outdir = sys.argv[2]
    sides = []
    for a in sys.argv[3:]:
        name, path = a.split("=", 1)
        sides.append((name, load_rows(path, cases)))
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
    except ValueError as exc:
        sys.exit(str(exc))
