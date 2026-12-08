#!/usr/bin/env python3
"""Validate every DET111 shard before merging its rows."""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

COUNT = re.compile(r"^DET111_ROWS=(\d+) LINES=(\d+) ERRORS=(\d+)$")
TRAILER = re.compile(r"^#DET111_TRAILER rows=(\d+) lines=(\d+) errors=(\d+) shard=(\d+)/(\d+)$")
ROUTE = re.compile(
    r"^(?:hook-cc(?::(?:prompt|tool-result|stateful))?|hook-codex(?::stateful)?|inspect-oc|llm|"
    r"as-is:[a-z0-9-]+/[A-Za-z0-9_.-]+|native:[A-Za-z0-9_.-]+)$"
)
TIERS = {"default", "strict", "permissive", "managed", "managed-strict"}
ACTIONS = {"allow", "warn", "alert", "ask", "confirm", "block", "deny", "error"}
SEVERITIES = {"", "NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def merge(out: Path, shards: int) -> tuple[int, int, int, int]:
    bad = rows = lines = errors = 0
    paths = []
    for k in range(shards):
        path = out / f"rows-{k}.txt"
        log = out / f"log-{k}.txt"
        rc = out / f"rc-{k}"
        try:
            if rc.read_text().strip() != "0":
                raise ValueError("probe exit is not zero")
            counts = [COUNT.fullmatch(line) for line in log.read_text().splitlines() if line.startswith("DET111_ROWS=")]
            if len(counts) != 1 or counts[0] is None:
                raise ValueError("need exactly one complete DET111_ROWS line")
            expected = tuple(int(x) for x in counts[0].groups())
            actual_lines = actual_errors = 0
            with path.open("rb") as f:
                raw = f.readlines()
            if not raw or not raw[-1].endswith(b"\n"):
                raise ValueError("missing complete trailer")
            trailer = TRAILER.fullmatch(raw[-1].decode("utf-8", "strict").rstrip("\n"))
            if not trailer:
                raise ValueError("missing or malformed trailer")
            tr = tuple(int(x) for x in trailer.groups())
            if tr[:3] != expected or tr[3:] != (k, shards):
                raise ValueError(f"trailer {tr} differs from log {expected} or shard {k}/{shards}")
            for number, line in enumerate(raw[:-1], 1):
                try:
                    s = line.decode("utf-8", "strict")
                except UnicodeError as e:
                    raise ValueError(f"line {number}: invalid UTF-8: {e}") from e
                if not s.endswith("\n") or s.count("|") != 3:
                    raise ValueError(f"line {number}: malformed separator count or newline")
                if any(ord(c) < 32 or ord(c) == 127 for c in s[:-1]):
                    raise ValueError(f"line {number}: control byte")
                key, tier, route, verdict = s.rstrip("\n").split("|")
                if not key or tier not in TIERS or not ROUTE.fullmatch(route) or not verdict:
                    raise ValueError(f"line {number}: invalid key, tier, route, or verdict")
                verdict_parts = verdict.split(" ", 2)
                action = verdict_parts[0]
                severity = verdict_parts[1] if len(verdict_parts) > 1 else ""
                if action not in ACTIONS or (action != "error" and severity not in SEVERITIES):
                    raise ValueError(f"line {number}: invalid action or severity")
                actual_lines += 1
                actual_errors += action == "error"
            if actual_lines != expected[1] or actual_errors != expected[2]:
                raise ValueError(
                    f"parsed lines/errors {actual_lines}/{actual_errors} differ from log {expected[1]}/{expected[2]}"
                )
            with (out / f"rows-{k}.txt.meta").open("rb") as meta:
                meta_count = sum(1 for _ in meta)
            if meta_count != expected[0]:
                raise ValueError("meta row count differs from log")
            rows += expected[0]
            lines += actual_lines
            errors += actual_errors
            paths.append(path)
        except (OSError, UnicodeError, ValueError) as e:
            bad += 1
            print(f"DET111_MERGE shard={k} FAIL {e}", file=sys.stderr)
    if bad:
        return rows, lines, errors, bad

    # Exclude trailers from the sorted aggregate. The runner publishes rows.txt after all checks.
    unsorted = out / "rows.txt.unsorted"
    sorted_path = out / "rows.txt.tmp"
    try:
        with unsorted.open("wb") as merged:
            for path in paths:
                with path.open("rb") as f:
                    for line in f:
                        if line.startswith(b"#DET111_TRAILER "):
                            break
                        merged.write(line)
            merged.flush()
            os.fsync(merged.fileno())
        with sorted_path.open("wb") as merged:
            subprocess.run(["sort", str(unsorted)], stdout=merged, env={**os.environ, "LC_ALL": "C"}, check=True)
            merged.flush()
            os.fsync(merged.fileno())
        previous = None
        sorted_lines = 0
        with sorted_path.open("rb") as merged:
            for line in merged:
                cell = line.rsplit(b"|", 1)[0]
                if cell == previous:
                    raise ValueError(f"duplicate key/tier/route at sorted line {sorted_lines + 1}")
                previous = cell
                sorted_lines += 1
        if sorted_lines != lines:
            raise ValueError(f"sorted lines {sorted_lines} differ from parsed shard lines {lines}")
        unsorted.unlink()
    except (OSError, subprocess.CalledProcessError, ValueError) as e:
        bad += 1
        print(f"DET111_MERGE output FAIL {e}", file=sys.stderr)
    return rows, lines, errors, bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("shards", type=int)
    a = ap.parse_args()
    if a.shards < 1:
        ap.error("shards must be positive")
    rows, lines, errors, bad = merge(a.out, a.shards)
    print(f"DET111_MERGE rows={rows} lines={lines} errors={errors} bad={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
