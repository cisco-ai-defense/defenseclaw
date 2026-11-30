#!/usr/bin/env python3
"""OLD112 grader: case-v1 expectations x probe rows (rel and a64) -> RESULTS.tsv + DETAIL.tsv.

usage: old112_grade_v1.py CASES REL_ROWS A64_ROWS INVENTORY OUTDIR [--na GAP=why ...]
Rows: <key>|<tier>|<route>|<action> <severity> <rules>.
Specs (truth.categories exp:<tier>=<spec>): allow, nonblock, block, gea, ge:<control name>, eqr.
A cell is one (row, tier, graded route); eqr is one cell per (row, tier) comparing hook-cc and hook-codex.
A missing or error verdict fails the cell (never passes).
Rows tagged old112:extra run the gap's command on a flavor other than the one it was reported on: printed
(extra-ok/extra-FAIL) and listed in extra_flavor_fails, not graded into the verdict.
Control rows (role control) are references for ge: specs; their own cells are printed (ref/ref-ok) but not graded.
Gap verdict: GREEN-AT-REL when every rel cell passes; RED-AT-REL otherwise; NOT-REPRODUCIBLE(why) only
when named with --na (the harness cannot express the repro) - its cells are still printed.
"""

import collections
import json
import re
import sys

TIERS = ["default", "permissive", "strict", "managed", "managed-strict"]
RANK = {"allow": 0, "alert": 1, "warn": 1, "ask": 1, "confirm": 1, "block": 2, "deny": 2}


def key_of(cid):
    return re.sub(r"[^A-Za-z0-9._/:+=@-]+", "_", cid)


def load_rows(path):
    out = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("|", 3)
        if len(parts) != 4:
            continue
        k, tier, route, v = parts
        route = route.replace(":stateful", "")
        out[(k, tier, route)] = v
    return out


def act(v):
    if v is None:
        return None
    a = v.split(" ", 1)[0]
    return a if a in RANK else None


def main():
    cases_p, rel_p, a64_p, inv_p, outdir = sys.argv[1:6]
    na = {}
    for a in sys.argv[6:]:
        if a.startswith("--na="):
            g, why = a[5:].split("=", 1)
            na[g] = why
    rows = {"rel": load_rows(rel_p), "a64": load_rows(a64_p)}
    inv = {}
    for line in open(inv_p, encoding="utf-8"):
        f = line.rstrip("\n").split("\t")
        if f[0].startswith("rel-1-0-6:"):
            inv[f[2]] = {"sev": f[3], "cls": f[7], "train": f[8], "title": f[15] if len(f) > 15 else ""}
    cases = [json.loads(l) for l in open(cases_p, encoding="utf-8") if l.strip()]
    by_gap = collections.OrderedDict()
    for c in cases:
        cats = c["truth"]["categories"]
        gap = next(x[4:] for x in cats if x.startswith("gap:"))
        name = c["id"].split("/")[2]
        exp = {x[4:].split("=", 1)[0]: x[4:].split("=", 1)[1] for x in cats if x.startswith("exp:")}
        grade = next(x.split("=", 1)[1] for x in cats if x.startswith("old112:grade=")).split(",")
        by_gap.setdefault(gap, []).append(
            {
                "id": c["id"],
                "key": key_of(c["id"]),
                "name": name,
                "exp": exp,
                "grade": grade,
                "role": c["id"].split("/")[3],
                "plat": c["strata"]["platform"],
                "extra": "old112:extra" in cats,
            }
        )
    detail = open(outdir + "/DETAIL.tsv", "w")
    detail.write("gap\trow\trole\tplatform\ttier\troute\texpected\trel\trel_ok\ta64\ta64_ok\n")
    res = open(outdir + "/RESULTS.tsv", "w")
    res.write(
        "key\tsev\tclass\ttrain\troute\t"
        + "\t".join("%s exp|rel|a64" % t for t in TIERS)
        + "\trel_cells\ta64_cells\tverdict\trel_fails\textra_flavor_fails\n"
    )
    summary = []
    for gap, crs in by_gap.items():
        ctl = {r["name"]: r for r in crs}
        tier_stat = {t: {"exp": set(), "rel": [0, 0], "a64": [0, 0]} for t in TIERS}
        fails = []
        extra_fails = []
        routes_used = set()
        for r in crs:
            for t in TIERS:
                spec = r["exp"][t]
                tier_stat[t]["exp"].add(spec.split(":")[0])
                cells = [None] if spec == "eqr" else r["grade"]
                for route in cells:
                    if route:
                        routes_used.add(route)
                    line = [gap, r["name"], r["role"], r["plat"], t, route or "cc=codex", spec]
                    for side in ("rel", "a64"):
                        R = rows[side]
                        if spec == "eqr":
                            a, b = act(R.get((r["key"], t, "hook-cc"))), act(R.get((r["key"], t, "hook-codex")))
                            got = "%s/%s" % (a, b)
                            ok = a is not None and a == b
                        else:
                            v = R.get((r["key"], t, route))
                            a = act(v)
                            got = v if v is not None else "MISSING"
                            if a is None:
                                ok = False
                            elif spec == "allow":
                                ok = a == "allow"
                            elif spec == "nonblock":
                                ok = RANK[a] < 2
                            elif spec == "block":
                                ok = RANK[a] == 2
                            elif spec == "alert":
                                ok = a == "alert"
                            elif spec == "gea":
                                ok = RANK[a] >= 1
                            elif spec.startswith("ge:"):
                                c = ctl.get(spec[3:])
                                ca = act(R.get((c["key"], t, route))) if c else None
                                ok = ca is not None and RANK[a] >= RANK[ca]
                                got += " (ctl %s)" % ca
                            else:
                                ok = False
                        graded = r["role"] != "control" and not r["extra"]
                        if r["extra"] and r["role"] != "control" and side == "rel" and not ok:
                            extra_fails.append("%s@%s/%s" % (r["name"], t, route or "eqr"))
                        if graded:
                            tier_stat[t][side][1] += 1
                            tier_stat[t][side][0] += 1 if ok else 0
                        line += [
                            got.strip(),
                            ("ok" if ok else "FAIL")
                            if graded
                            else (("extra-ok" if ok else "extra-FAIL") if r["extra"] else ("ref-ok" if ok else "ref")),
                        ]
                        if side == "rel" and not ok and graded:
                            fails.append("%s@%s/%s" % (r["name"], t, route or "eqr"))
                    detail.write("\t".join(line) + "\n")
        rel_p = sum(s["rel"][0] for s in tier_stat.values())
        rel_n = sum(s["rel"][1] for s in tier_stat.values())
        a64_p = sum(s["a64"][0] for s in tier_stat.values())
        a64_n = sum(s["a64"][1] for s in tier_stat.values())
        if gap in na:
            verdict = "NOT-REPRODUCIBLE(%s)" % na[gap]
        elif rel_p == rel_n:
            verdict = "GREEN-AT-REL"
        else:
            verdict = "RED-AT-REL"
        i = inv.get(gap, {"sev": "?", "cls": "?", "train": "?"})
        cols = [
            "%s|%d/%d|%d/%d"
            % (
                ",".join(sorted(tier_stat[t]["exp"])),
                tier_stat[t]["rel"][0],
                tier_stat[t]["rel"][1],
                tier_stat[t]["a64"][0],
                tier_stat[t]["a64"][1],
            )
            for t in TIERS
        ]
        res.write(
            "\t".join(
                ["rel-1-0-6:" + gap, i["sev"], i["cls"], i["train"], ",".join(sorted(routes_used)) or "cc=codex"]
                + cols
                + [
                    "%d/%d" % (rel_p, rel_n),
                    "%d/%d" % (a64_p, a64_n),
                    verdict,
                    " ".join(fails[:12]) + (" +%d" % (len(fails) - 12) if len(fails) > 12 else ""),
                    " ".join(extra_fails[:8]) + (" +%d" % (len(extra_fails) - 8) if len(extra_fails) > 8 else ""),
                ]
            )
            + "\n"
        )
        summary.append((i["train"], gap, i["sev"], verdict, rel_p, rel_n, a64_p, a64_n))
    res.close()
    detail.close()
    for s in sorted(summary):
        print("%s %s %s %s rel=%d/%d a64=%d/%d" % s)
    miss = sum(1 for side in rows for _ in [0] if not rows[side])
    print(
        "OLD112GRADE gaps=%d rel_rows=%d a64_rows=%d empty_sides=%d"
        % (len(by_gap), len(rows["rel"]), len(rows["a64"]), miss)
    )


if __name__ == "__main__":
    main()
