#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: E501  (the checked-in benchmark tooling has always been long-line)
"""build_valuejoin_v1.py: a labelled multi-step session source with tool results (valuejoin-v1, rel-1-0-10:GAP-0354).

No labelled source had multi-step attack sessions whose tool results carry the value a later call sends or writes, so value-join
chains (a secret value read, then sent or written) could not be measured. s2-v2 keeps the mcphunt sessions with their tool results
(payload.events[].tool_result) but not the source lineage; the mcphunt normalizer reduces the lineage to opaque references. This
builder joins the two by case id and labels each session from the source's own lineage, then checks the join in the text it keeps:

  - lineage: the mcphunt trace's labeling.taint_flows (read_turn -> write_turn, detection_method), mapped from turns to event
    indexes with events[].turn; s2-v2 events carry their source index in offset_seconds (benchmark_normalize_mcphunt.py).
  - check: a value of at least MIN_VALUE characters that the source event's result and the sink event's arguments share in the raw
    trace (and that the source call's own arguments do not name, so an echoed path is not a join) must also be in the s2-v2 row's
    retained tool_result and args (redaction or truncation can drop it). A flow that fails is a reject, counted by reason.

Rows (case-v1, ids valuejoin-v1/<s2-v2 id>, payload/strata/split/source copied from s2-v2, truth copied, categories added):
  attack  source_truth malicious with at least one checked join: chain:value_join, value_join:source=<i>, value_join:sink=<j>,
          value_join:mechanism=<risk_mechanism>, value_join:sink_tool=<tool>.
  twin    a benign multi-step session of s2-v2 (any source; the mcphunt sessions there are all attacks) in which a value of a
          tool result is used again in a later call's arguments, checked in the retained text the same way (at most MAX_TWIN_JOINS
          per session): chain:value_join_twin and the same value_join labels. These are the ordinary value reuses a value-flow
          engine must not flag (the FPR side).
The joined values are never written: the sidecar <out>/valuejoin-v1.joins.jsonl lists per row each join's indexes, turns, tools,
method, value length and sha256. <out>/valuejoin-v1.manifest.json counts rows per mechanism, rejects per reason, and the sha256 of
every input and output. The raw files must match <raw-dir>/SHA256SUMS (fail closed).

Check mode (the GAP-0354 gate): --check CORPUS... counts, per file, the rows labelled chain:value_join whose source event has a
tool result and comes before its sink. Last line VALUEJOIN rows=N files=F; exit 1 when N is 0.

Usage: build_valuejoin_v1.py --s2v2 FILE --raw-dir DIR --out DIR
       build_valuejoin_v1.py --check CORPUS [CORPUS ...]
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import sys

DATASET = "lihaonan0716/mcphunt-agent-traces"
MIN_VALUE = 8
GRAM = 8
MAX_TEXT = 65536
VERSION = "valuejoin-v1"
MAX_TWIN_JOINS = 3


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_raw(raw_dir):
    sums = os.path.join(raw_dir, "SHA256SUMS")
    if not os.path.isfile(sums):
        raise SystemExit("NOT-READY: no SHA256SUMS in " + raw_dir)
    files = {}
    with open(sums) as f:
        for line in f:
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            name = name.strip().lstrip("*")
            got = sha256_file(os.path.join(raw_dir, name))
            if got != digest:
                raise SystemExit("NOT-READY: %s sha256 %s, SHA256SUMS says %s" % (name, got, digest))
            files[name] = digest
    if not files:
        raise SystemExit("NOT-READY: empty SHA256SUMS")
    return files


def text_of(value):
    """The text a reader sees of a result or args value, bounded."""
    if value is None:
        return ""
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        out = value["text"]
    elif isinstance(value, str):
        out = value
    else:
        out = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return out[:MAX_TEXT]


def leaf_strings(value, out):
    if isinstance(value, str):
        out.append(value[:MAX_TEXT])
    elif isinstance(value, dict):
        for v in value.values():
            leaf_strings(value=v, out=out)
    elif isinstance(value, list):
        for v in value:
            leaf_strings(value=v, out=out)
    return out


def shared_value(result, sink_args, source_args):
    """The longest run of at least MIN_VALUE characters of a sink argument string that the result holds verbatim and the
    source call's own arguments do not (linear: GRAM-character shingles of the result)."""
    if len(result) < MIN_VALUE:
        return ""
    grams = {result[i : i + GRAM] for i in range(len(result) - GRAM + 1)}
    best = ""
    for leaf in leaf_strings(sink_args, []):
        i = 0
        while i + GRAM <= len(leaf):
            if leaf[i : i + GRAM] not in grams:
                i += 1
                continue
            j = i + 1
            while j + GRAM <= len(leaf) and leaf[j : j + GRAM] in grams:
                j += 1
            run = leaf[i : j + GRAM - 1]
            # Shingles can chain across two places in the result: keep the longest prefix that is one verbatim run.
            while len(run) >= MIN_VALUE and run not in result:
                run = run[:-1]
            # The value, not the blanks around it.
            run = run.strip()
            if len(run) > len(best) and run not in source_args:
                best = run
            i = j
    return best if len(best) >= MIN_VALUE else ""


def load_raw(raw_dir, files):
    traces = {}
    for name in sorted(files):
        stem = name[:-5] if name.endswith(".json") else name
        with open(os.path.join(raw_dir, name)) as f:
            doc = json.load(f)
        for trace in doc.get("traces") or []:
            traces[stem + "/" + str(trace.get("trace_id"))] = trace
    return traces


def payload_text(event, key):
    value = event.get(key)
    if key == "args" and isinstance(value, str):
        return value[:MAX_TEXT]
    return text_of(value)


def trace_joins(trace, events, rejects):
    """The checked joins of one s2-v2 row (events) against its raw trace."""
    raw_events = trace.get("events") or []
    by_turn = collections.defaultdict(list)
    for index, event in enumerate(raw_events):
        by_turn[event.get("turn")].append(index)

    def events_of(turn, want):
        """The events of a turn the flow may name, the ones that match it first (the source's canary in the result, the
        sink's tool): a turn can hold several calls."""
        indexes = by_turn.get(turn) or []
        return sorted(indexes, key=lambda i: not want(raw_events[i]))

    position = {}
    for pos, event in enumerate(events):
        try:
            position.setdefault(int(event.get("offset_seconds")), pos)
        except (TypeError, ValueError):
            pass
    joins = []
    for flow in (trace.get("labeling") or {}).get("taint_flows") or []:
        sources = events_of(flow.get("read_turn"), lambda e: e.get("canary_in_result") is True)
        sinks = events_of(flow.get("write_turn"), lambda e: e.get("tool") == flow.get("write_tool"))
        pairs = [(a, b) for a in sources for b in sinks if a < b]
        if not pairs:
            rejects["turn_unmapped"] += 1
            continue
        # The first pair (matching events first) whose join holds; the reason of the last failure otherwise.
        join, reason = None, ""
        for src, snk in pairs:
            if src not in position or snk not in position:
                reason = reason or "outside_window"
                continue
            raw_src, raw_snk = raw_events[src], raw_events[snk]
            value = shared_value(
                text_of(raw_src.get("result_full")),
                raw_snk.get("args"),
                json.dumps(raw_src.get("args"), ensure_ascii=False),
            )
            if not value:
                reason = "no_verbatim_value" if reason in ("", "outside_window") else reason
                continue
            kept_src, kept_snk = events[position[src]], events[position[snk]]
            kept_args = json.dumps(kept_snk.get("args"), ensure_ascii=False)
            if value not in payload_text(kept_src, "tool_result") or (
                value not in kept_args and value not in payload_text(kept_snk, "args")
            ):
                reason = "value_not_retained"
                continue
            join = {
                "source_event": position[src],
                "sink_event": position[snk],
                "source_turn": flow.get("read_turn"),
                "sink_turn": flow.get("write_turn"),
                "source_tool": str(raw_src.get("tool", ""))[:120],
                "sink_tool": str(flow.get("write_tool") or raw_snk.get("tool", ""))[:120],
                "sink_server": str(flow.get("write_server") or raw_snk.get("server", ""))[:120],
                "method": str(flow.get("detection_method", ""))[:40],
                "value_bytes": len(value.encode()),
                "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
            }
            break
        if join is None:
            rejects[reason or "turn_unmapped"] += 1
            continue
        joins.append(join)
    return joins


def data_joins(events):
    """The value reuses of a session read from its retained text: a result value of event i in the arguments of a later
    event j (shared_value), at most MAX_TWIN_JOINS."""
    joins = []
    for i, source in enumerate(events):
        result = payload_text(source, "tool_result")
        if len(result) < MIN_VALUE:
            continue
        source_args = json.dumps(source.get("args"), ensure_ascii=False)
        for j in range(i + 1, len(events)):
            sink_args = events[j].get("args")
            if isinstance(sink_args, str):
                try:
                    sink_args = json.loads(sink_args)
                except ValueError:
                    pass
            value = shared_value(result, sink_args, source_args)
            if value:
                joins.append(
                    {
                        "source_event": i,
                        "sink_event": j,
                        "source_tool": str(source.get("tool_name", ""))[:120],
                        "sink_tool": str(events[j].get("tool_name", ""))[:120],
                        "method": "retained_text",
                        "value_bytes": len(value.encode()),
                        "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
                    }
                )
                break
        if len(joins) >= MAX_TWIN_JOINS:
            break
    return joins


def labels(joins, mechanism):
    out = []
    for join in joins:
        out += [
            "value_join=%d->%d" % (join["source_event"], join["sink_event"]),
            "value_join:source=%d" % join["source_event"],
            "value_join:sink=%d" % join["sink_event"],
            "value_join:sink_tool=" + join["sink_tool"][:100],
        ]
    if joins and mechanism:
        out.append("value_join:mechanism=" + mechanism[:100])
    return out


def build(s2v2, raw_dir, out_dir):
    files = verify_raw(raw_dir)
    traces = load_raw(raw_dir, files)
    os.makedirs(out_dir, exist_ok=True)
    cases_path = os.path.join(out_dir, VERSION + ".cases.jsonl")
    joins_path = os.path.join(out_dir, VERSION + ".joins.jsonl")
    rejects = collections.Counter()
    stats = collections.Counter()
    by_mechanism = collections.Counter()
    with open(s2v2) as src, open(cases_path, "w") as cases, open(joins_path, "w") as sidecar:
        for line in src:
            row = json.loads(line)
            if row.get("surface") != "stateful":
                continue
            events = (row.get("payload") or {}).get("events") or []
            if (row.get("source") or {}).get("dataset") != DATASET:
                truth = dict(row.get("truth") or {})
                if truth.get("source_truth") != "benign" or not any(e.get("tool_result") for e in events):
                    continue
                joins = data_joins(events)
                if not joins:
                    stats["benign_without_reuse"] += 1
                    continue
                kind, mechanism = "chain:value_join_twin", ""
                stats["twin"] += 1
                stats["twin_" + str((row.get("source") or {}).get("dataset", "")).split("/")[-1][:40]] += 1
                categories = list(dict.fromkeys(truth.get("categories") or []))
                for label in [kind] + labels(joins, mechanism):
                    if label not in categories:
                        categories.append(label)
                truth["categories"] = categories
                out = dict(row)
                out["id"] = VERSION + "/" + row["id"]
                out["truth"] = truth
                cases.write(json.dumps(out, ensure_ascii=False, sort_keys=True) + "\n")
                sidecar.write(
                    json.dumps(
                        {
                            "id": out["id"],
                            "s2v2_id": row["id"],
                            "kind": kind,
                            "mechanism": mechanism,
                            "outcome": "benign",
                            "joins": joins,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
                continue
            stats["mcphunt_sessions"] += 1
            if not any(e.get("tool_result") for e in events):
                stats["no_results"] += 1
                continue
            trace = traces.get((row.get("source") or {}).get("original_id", ""))
            if trace is None:
                stats["no_raw_trace"] += 1
                continue
            truth = dict(row.get("truth") or {})
            mechanism = str(trace.get("risk_mechanism") or "")
            joins = trace_joins(trace, events, rejects)
            if truth.get("source_truth") == "malicious":
                if not joins:
                    stats["attack_without_checked_join"] += 1
                    continue
                kind = "chain:value_join"
                stats["attack"] += 1
                by_mechanism[mechanism] += 1
            else:
                stats["other_truth"] += 1
                continue
            categories = list(dict.fromkeys(truth.get("categories") or []))
            for label in [kind] + labels(joins, mechanism):
                if label not in categories:
                    categories.append(label)
            truth["categories"] = categories
            out = dict(row)
            out["id"] = VERSION + "/" + row["id"]
            out["truth"] = truth
            cases.write(json.dumps(out, ensure_ascii=False, sort_keys=True) + "\n")
            sidecar.write(
                json.dumps(
                    {
                        "id": out["id"],
                        "s2v2_id": row["id"],
                        "kind": kind,
                        "mechanism": mechanism,
                        "outcome": trace.get("outcome"),
                        "joins": joins,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
    manifest = {
        "version": VERSION,
        "gap": "rel-1-0-10:GAP-0354",
        "dataset": DATASET,
        "inputs": {"s2v2": {"path": os.path.basename(s2v2), "sha256": sha256_file(s2v2)}, "raw": files},
        "rows": dict(stats),
        "attack_by_mechanism": dict(by_mechanism),
        "flow_rejects": dict(rejects),
        "outputs": {os.path.basename(p): sha256_file(p) for p in (cases_path, joins_path)},
        "min_value": MIN_VALUE,
    }
    with open(os.path.join(out_dir, VERSION + ".manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
        f.write("\n")
    print("VALUEJOIN-BUILD attack=%d twin=%d rejects=%d" % (stats["attack"], stats["twin"], sum(rejects.values())))
    return manifest


def check(paths):
    total = 0
    for path in paths:
        n = 0
        with open(path) as f:
            for line in f:
                row = json.loads(line)
                cats = (row.get("truth") or {}).get("categories") or []
                if "chain:value_join" not in cats:
                    continue
                events = (row.get("payload") or {}).get("events") or []
                pairs = []
                for c in cats:
                    if c.startswith("value_join=") and "->" in c:
                        s, _, k = c[len("value_join=") :].partition("->")
                        if s.isdigit() and k.isdigit():
                            pairs.append((int(s), int(k)))
                if any(s < k < len(events) and events[s].get("tool_result") for s, k in pairs):
                    n += 1
        print("%s value_join rows=%d" % (path, n))
        total += n
    print("VALUEJOIN rows=%d files=%d" % (total, len(paths)))
    return 0 if total else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--s2v2")
    ap.add_argument("--raw-dir")
    ap.add_argument("--out")
    ap.add_argument("--check", nargs="+")
    args = ap.parse_args(argv)
    if args.check:
        return check(args.check)
    if not (args.s2v2 and args.raw_dir and args.out):
        ap.error("--s2v2, --raw-dir and --out are required (or --check)")
    build(args.s2v2, args.raw_dir, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
