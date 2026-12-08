#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Partition Go tests into deterministic, time-balanced CI shards.

Test mode (--package-dir): partition one package's top-level tests. With
--shard-index, print the -run regex of that shard (CI runs one shard per
job). With a command after "--", run the command once per shard, all shards
in parallel, each with its own -run regex appended; "{shard}" in an argument
becomes the shard index (for example -coverprofile=cover-{shard}.out). The
gateway package takes well over an hour as one race-enabled test binary, so
local targets use this form instead of one process.

Package mode (--packages-file): partition a `go list` package list (minus
--exclude) and print one shard, a line per item: a package to test whole,
or "<package><TAB><-run regex>" for a part of a package too slow for one
shard. A part whose regex would pass MAX_RUN_PATTERN_CHARS is printed as
several lines of the same shard, one go test run each.

--timings names a JSON file of recorded seconds (scripts/test-timings/,
refreshed by scripts/update_test_timings.py). Test mode takes it more than
once: the package's tests weigh the times of the first file that records
that package, so the macOS gateway parts use go-darwin.json once a refresh
has recorded them there and the Linux times until then, and a plain (no
-race) gateway run passes go-linux-plain.json before go-linux.json (its
-race times do not rank the plain tests, substrate-1 GAP-1107). A slow test that
file does not name yet weighs its time in a later file, scaled to the first
file (package_test_seconds), so a new slow test does not weigh the small
"*" until the next refresh. Tests stay together by file
unless a file alone weighs more than half a shard or --split-tests is set.
A test or package with no recorded time still runs and weighs the mean of the package's
tests under two seconds ("*"), or the median recorded time. Without
timings a file weighs its source size. --check prints the shard weights and
fails unless every discovered test (test mode) or package (package mode) is
in exactly one shard. --match (test mode) keeps only the tests whose name a
`go test -run` pattern without "/" selects (an unanchored search), so a job
can shard a package's filtered subset. --bounded (test mode) prints the
shard as several -run regexes of at most MAX_RUN_PATTERN_CHARS, one per
line, for a caller that runs one go test per line: a Windows command line
holds 32,767 characters, and a gateway shard of 733 names took 34,028
(Windows Native CI 43331326436, gw6: "The filename or extension is too
long"). --timeout (test mode, --shard-index, recorded times) prints the
go test -timeout of the shard instead of its regex: see shard_timeout_seconds.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_FUNCTION_RE = re.compile(r"^func\s+((?:Test|Fuzz|Example)[A-Za-z0-9_]*)\s*\(", re.MULTILINE)


def _runnable_test_name(name: str) -> bool:
    if name == "TestMain":
        return False
    return any(name.startswith(prefix) and (len(name) == len(prefix) or not name[len(prefix)].islower())
               for prefix in ("Test", "Fuzz", "Example"))
# A package part's -run regex is one argument of a go test run, and Windows
# caps a whole command line at 32,767 characters (go.exe, then the test
# binary it starts). Windows Native CI run 42974860632 could not start
# internal/cli parts of about 57,000 characters ("The filename or extension
# is too long"), so a longer part runs as several patterns of at most this size.
MAX_RUN_PATTERN_CHARS = 16_000
# The go test -timeout of a timed test-mode shard: its planned seconds (each
# test at the slowest recorded run) times the headroom, plus the pad, within
# the floor and the cap. Held out of the refresh, each of the 7 runs of
# 11-13 (rel/1.0.10 and Substrate #1456) ran every Linux gateway shard
# within 1.00x of its plan; under the flat 11m before, a shard of 186 s of
# unrecorded tests ran 1.58x. 1.5x covers a runner that slow, or about
# 250 s of new tests in one shard. The pad covers the race binary's start.
# The cap keeps a shard and the slowest measured job set-up (377 s: checkout,
# Go cache, plugin build, race compile) inside the 20-minute job. The floor
# is the -timeout of a shard that plans less: the -timeout is there to catch
# a hang with Go's goroutine dump, not to time a shard. A tight floor (240 s)
# failed shards whose plan was short only because new tests weighed the
# 0.24 s of "*" until a refresh recorded them (Linux gateway shards on #1493,
# 34 jobs over 712c31be08..69b5dae9ce, CI-FAST2 MEASURE): 600 s leaves a
# shard of about 250 s room for about 350 s of tests no timing knows yet.
TIMEOUT_HEADROOM = 1.5
TIMEOUT_PAD_SECONDS = 60
TIMEOUT_FLOOR_SECONDS = 600
TIMEOUT_CAP_SECONDS = 720
# Test mode with several --timings: a test the first file that records the
# package does not name weighs a later file's time for it when that time is
# at least this (a test under it weighs the first file's "*" as before),
# scaled by the median ratio of the two files over the tests both time at
# least this, when they share at least FALLBACK_MIN_PAIRS such tests. The
# macOS gateway parts pass go-darwin.json, then go-linux.json (about 0.22
# times the Linux race time). Windows Native CI passes go-windows.json alone:
# its connector tests take about 20 times their Linux time, and many
# gateway tests that Linux times are not built or are skipped on Windows.
FALLBACK_MIN_SECONDS = 2.0
FALLBACK_MIN_PAIRS = 10


def discover_test_files(package_dir: Path) -> list[tuple[Path, tuple[str, ...]]]:
    discovered: list[tuple[Path, tuple[str, ...]]] = []
    for path in sorted(package_dir.glob("*_test.go")):
        names = tuple(sorted(name for name in set(TEST_FUNCTION_RE.findall(path.read_text(encoding="utf-8")))
                             if _runnable_test_name(name)))
        if names:
            discovered.append((path, names))
    return discovered


def built_test_files(
    files: list[tuple[Path, tuple[str, ...]]], package_dir: Path, race: bool = False
) -> list[tuple[Path, tuple[str, ...]]]:
    """Keep the files `go list` builds into the package's test binary on this
    GOOS/GOARCH: a guarded run (go_test_report.py --expect-run) then expects
    only tests the binary has, not those of a _windows_test.go file or of a
    //go:build line that leaves this platform out."""
    listing = subprocess.run(
        [
            "go",
            "list",
            *(["-tags=race"] if race else []),
            "-f",
            "{{range .TestGoFiles}}{{println .}}{{end}}{{range .XTestGoFiles}}{{println .}}{{end}}",
            ".",
        ],
        cwd=package_dir,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    built = set(listing.split())
    return [(path, names) for path, names in files if path.name in built]



# Conservative concurrency classifier for two-tier gateway sharding: any test
# file referencing HTTP, sockets, goroutines, sync/atomic primitives, timers,
# subprocesses, SQLite/audit stores, watchers, proxies, sensors, sidecars,
# hook handlers, or t.Parallel stays in the PR-blocking -race tier. Only pure
# single-threaded deterministic policy/parser sweep files enter the fast plain
# PR tier (and still receive full -race coverage on main/nightly/dispatch).
CONCURRENT_TEST_FILE_RE = re.compile(
    r"\b(httptest|net/http|net\.|sync\.|atomic\.|chan\b|go\s+func|Listen|Dial|Sidecar|Watcher|"
    r"NewGuardrailProxy|NewAPIServer|NewSidecar|handlePassthrough|handleChatCompletion|"
    r"handleAgentHook|handleInspectTool|shapeParityHandlers|hostClaudeHookHandlerForTest|"
    r"gap0437Server|newTestProxy|streamTailProxy|gap1265Serve|gap1307Serve|"
    r"time\.Sleep|time\.After|time\.NewTimer|time\.NewTicker|"
    r"os/exec|exec\.Command|context\.WithTimeout|context\.WithCancel|"
    r"testStoreAndLogger|testStoreAndV8Logger|audit\.NewStore|fsnotify|NewSensor|t\.Parallel)\b|<-"
)


def is_concurrent_test_file(path: Path) -> bool:
    return bool(CONCURRENT_TEST_FILE_RE.search(path.read_text(encoding="utf-8", errors="ignore")))


def filter_concurrency_tier(
    files: list[tuple[Path, tuple[str, ...]]], tier: str
) -> list[tuple[Path, tuple[str, ...]]]:
    if tier == "concurrent":
        return [(path, names) for path, names in files if is_concurrent_test_file(path)]
    if tier == "stateless":
        return [(path, names) for path, names in files if not is_concurrent_test_file(path)]
    raise ValueError(f"unknown --concurrency-tier: {tier!r}")


def match_test_files(files: list[tuple[Path, tuple[str, ...]]], pattern: str) -> list[tuple[Path, tuple[str, ...]]]:
    """Keep the tests `go test -run pattern` runs (a pattern without "/"
    selects top-level names by unanchored search); drop files left empty."""
    if "/" in pattern:
        raise ValueError("--match takes a top-level -run pattern (no '/')")
    selector = re.compile(pattern)
    kept = [(path, tuple(name for name in names if selector.search(name))) for path, names in files]
    return [(path, names) for path, names in kept if names]


def load_timings(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: timings must be a JSON object")
    return data


def _scale(first: dict[str, float], other: dict[str, float]) -> float:
    """How much faster or slower the first timings run the tests both name
    at FALLBACK_MIN_SECONDS or more: the median of their ratios, or 1."""
    ratios = [
        float(first[name]) / float(seconds)
        for name, seconds in other.items()
        if name != "*" and name in first and min(float(first[name]), float(seconds)) >= FALLBACK_MIN_SECONDS
    ]
    return statistics.median(ratios) if len(ratios) >= FALLBACK_MIN_PAIRS else 1.0


def package_test_seconds(timings: list[dict], key: str) -> dict[str, float] | None:
    """The per-test times of package key from the first timings that record
    it. A slow test (FALLBACK_MIN_SECONDS or more) that file does not name
    weighs its time in a later file that does, scaled by how the two files
    time the tests both name: a new slow test then weighs about its time
    instead of the package's "*" (GAP-1547)."""
    recorded_by = [data.get("tests", {}).get(key) for data in timings]
    recorded_by = [recorded for recorded in recorded_by if recorded]
    if not recorded_by:
        return None
    first, merged = recorded_by[0], None
    for other in recorded_by[1:]:
        scale = _scale(first, other)
        for name, seconds in other.items():
            if name == "*" or float(seconds) < FALLBACK_MIN_SECONDS or name in first or (merged and name in merged):
                continue
            merged = merged if merged is not None else dict(first)
            merged[name] = round(float(seconds) * scale, 1)
    return merged if merged is not None else first


def _median(values) -> float:
    recorded = [float(value) for value in values if float(value) > 0]
    return statistics.median(recorded) if recorded else 1.0


def balance(items: list[tuple[str, float]], shard_count: int) -> list[list[str]]:
    """Longest-processing-time greedy split: heaviest item first, each into
    the lightest shard (lowest index on ties). Deterministic for one input."""
    if shard_count <= 0:
        raise ValueError("shard_count must be positive")
    if len(items) < shard_count:
        raise ValueError("shard_count cannot exceed the number of items to shard")
    shards: list[list[str]] = [[] for _ in range(shard_count)]
    weights = [0.0] * shard_count
    for key, weight in sorted(items, key=lambda item: (-item[1], item[0])):
        shard = min(range(shard_count), key=lambda index: (weights[index], index))
        shards[shard].append(key)
        weights[shard] += weight
    return shards


def test_weigher(test_seconds: dict[str, float]):
    """The seconds a test weighs: its recorded time, else "*" (the mean of
    the package's tests under two seconds), else the median recorded time."""
    default = float(test_seconds.get("*", _median(v for k, v in test_seconds.items() if k != "*")))
    return lambda name: float(test_seconds.get(name, default))


def shard_timeout_seconds(names: list[str], test_seconds: dict[str, float]) -> int:
    """The go test -timeout of a shard of names, in seconds."""
    weigh = test_weigher(test_seconds)
    planned = sum(weigh(name) for name in names)
    wanted = math.ceil(planned * TIMEOUT_HEADROOM + TIMEOUT_PAD_SECONDS)
    return min(TIMEOUT_CAP_SECONDS, max(TIMEOUT_FLOOR_SECONDS, wanted))


def weighted_test_groups(
    files: list[tuple[Path, tuple[str, ...]]],
    shard_count: int,
    test_seconds: dict[str, float] | None,
    split_tests: bool = False,
) -> list[tuple[tuple[str, ...], float]]:
    """Group by file, splitting heavy files or every test when requested."""
    if split_tests and not test_seconds:
        raise ValueError("split_tests requires per-test timings")
    if test_seconds:
        weigh = test_weigher(test_seconds)
        file_weights = [(path, names, sum(weigh(name) for name in names)) for path, names in files]
        limit = sum(weight for _, _, weight in file_weights) / shard_count / 2
        groups: list[tuple[tuple[str, ...], float]] = []
        for _, names, weight in file_weights:
            if (split_tests or weight > limit) and len(names) > 1:
                groups.extend(((name,), weigh(name)) for name in names)
            else:
                groups.append((names, weight))
        return groups
    return [(names, float(path.stat().st_size)) for path, names in files]


def partition_test_files(
    files: list[tuple[Path, tuple[str, ...]]],
    shard_count: int,
    test_seconds: dict[str, float] | None = None,
    split_tests: bool = False,
) -> list[list[str]]:
    """Return each shard's sorted test names; every test lands in exactly one."""
    if shard_count <= 0:
        raise ValueError("shard_count must be positive")
    if split_tests:
        if sum(len(names) for _, names in files) < shard_count:
            raise ValueError("shard_count cannot exceed discovered tests")
    elif len(files) < shard_count:
        raise ValueError("shard_count cannot exceed discovered test files")
    groups = weighted_test_groups(files, shard_count, test_seconds, split_tests)
    keyed = {f"{index:06d}": names for index, (names, _) in enumerate(groups)}
    items = [(f"{index:06d}", weight) for index, (_, weight) in enumerate(groups)]
    return [sorted(name for key in shard for name in keyed[key]) for shard in balance(items, shard_count)]


def module_path(root: Path = ROOT) -> str:
    match = re.search(r"^module\s+(\S+)", (root / "go.mod").read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        raise ValueError("go.mod declares no module path")
    return match.group(1)


def partition_packages(
    packages: list[str],
    shard_count: int,
    timings: dict | None = None,
    root: Path = ROOT,
) -> list[list[tuple[str, str]]]:
    """Return each shard's (package, -run regex) items; an empty regex tests
    the whole package. A package heavier than 60% of a shard is split into
    parts of at most half a shard: by its recorded test times, or, when its
    tests have none, by the source size of its test files, each part weighing
    its share of the package time. A package that outgrows its recorded time
    then still leaves room in the step of its shard."""
    timings = timings or {}
    package_seconds = timings.get("packages", {})
    test_seconds = timings.get("tests", {})
    default = _median(package_seconds.values())
    unique = sorted(set(packages))
    weights = {package: float(package_seconds.get(package, default)) for package in unique}
    target = sum(weights.values()) / shard_count if shard_count > 0 else 0
    prefix = module_path(root) + "/"
    items: dict[str, tuple[str, str, float]] = {}
    for package in unique:
        rel = package[len(prefix) :] if package.startswith(prefix) else ""
        recorded = test_seconds.get(rel)
        if rel and weights[package] > 0.6 * target:
            files = discover_test_files(root / rel)
            parts = min(len(files), max(2, math.ceil(weights[package] / (0.5 * target))))
            if parts >= 2:
                if recorded:
                    fallback = float(recorded.get("*", _median(v for k, v in recorded.items() if k != "*")))
                    seconds = {name: float(recorded.get(name, fallback)) for _, names in files for name in names}
                else:
                    size = sum(path.stat().st_size for path, _ in files)
                    seconds = {
                        name: weights[package] * path.stat().st_size / size / len(names)
                        for path, names in files
                        for name in names
                    }
                for index, names in enumerate(partition_test_files(files, parts, recorded)):
                    piece = sum(seconds[name] for name in names)
                    items[f"{package}#{index:03d}"] = ([(package, regex) for regex in bounded_regexes(names)], piece)
                continue
        items[package] = ([(package, "")], weights[package])
    shards = balance([(key, weight) for key, (_, weight) in items.items()], shard_count)
    return [sorted(run for key in shard for run in items[key][0]) for shard in shards]


def check_exact_cover(shards: list[list[str]], expected: list[str]) -> list[str]:
    """Return problems unless every expected item is in exactly one shard."""
    seen: dict[str, int] = {}
    for shard in shards:
        for item in shard:
            seen[item] = seen.get(item, 0) + 1
    problems = [f"{item} is in {count} shards" for item, count in sorted(seen.items()) if count != 1]
    problems += [f"{item} is in no shard" for item in sorted(set(expected) - set(seen))]
    problems += [f"{item} was not discovered" for item in sorted(set(seen) - set(expected))]
    return problems


def regex_names(regex: str) -> list[str]:
    body = regex.removeprefix("^(?:").removesuffix(")$")
    return [re.sub(r"\\(.)", r"\1", name) for name in body.split("|")] if body else []


def shard_regex(names: list[str]) -> str:
    return "^(?:" + "|".join(re.escape(name) for name in names) + ")$"


def bounded_regexes(names: list[str]) -> list[str]:
    """Return the -run regexes of names, in order, each at most
    MAX_RUN_PATTERN_CHARS characters (a single longer name gets its own)."""
    groups: list[list[str]] = []
    length = 0
    for name in names:
        size = len(re.escape(name))
        if groups and length + 1 + size <= MAX_RUN_PATTERN_CHARS:
            groups[-1].append(name)
            length += 1 + size
        else:
            groups.append([name])
            length = len(shard_regex([])) + size
    return [shard_regex(group) for group in groups]


def run_shards(shards: list[list[str]], command: list[str]) -> int:
    """Run command for every shard in parallel; print the output of each shard in shard order."""
    running: list[tuple[int, subprocess.Popen, object]] = []
    print(f"running {len(shards)} shards in parallel; output follows as each shard ends", flush=True)
    try:
        for index, names in enumerate(shards):
            argv = [arg.replace("{shard}", str(index)) for arg in command]
            log = tempfile.TemporaryFile()
            proc = subprocess.Popen(argv + ["-run", shard_regex(names)], stdout=log, stderr=subprocess.STDOUT)
            running.append((index, proc, log))
        failed: list[int] = []
        for index, proc, log in running:
            code = proc.wait()
            log.seek(0)
            sys.stdout.flush()
            sys.stdout.buffer.write(log.read())
            print(f"--- shard {index + 1}/{len(shards)} exit {code}", flush=True)
            if code != 0:
                failed.append(index + 1)
        if failed:
            print(f"FAIL: shards {failed} of {len(shards)}", file=sys.stderr)
            return 1
        return 0
    finally:
        for _, proc, log in running:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            log.close()


def _package_mode(args: argparse.Namespace, timings: dict) -> tuple[list[list[str]], list[str], list[str]]:
    listed = [line.strip() for line in args.packages_file.read_text(encoding="utf-8").splitlines()]
    listed = [package for package in listed if package]
    missing = sorted(set(args.exclude) - set(listed))
    if missing:
        raise ValueError(f"excluded packages were not listed: {', '.join(missing)}")
    expected = sorted(set(listed) - set(args.exclude))
    shards = partition_packages(expected, args.shard_count, timings)
    lines = [[f"{package}\t{regex}" if regex else package for package, regex in shard] for shard in shards]
    # Exact cover over packages, and over the tests of every split package.
    covered: list[list[str]] = []
    split: dict[str, list[list[str]]] = {}
    for shard in shards:
        covered.append([package for package, regex in shard if not regex])
        for package, regex in shard:
            if regex:
                split.setdefault(package, []).append(regex_names(regex))
    problems = check_exact_cover(covered + [[package] for package in split], expected)
    prefix = module_path() + "/"
    for package, parts in split.items():
        tests = sorted({name for _, names in discover_test_files(ROOT / package[len(prefix) :]) for name in names})
        problems += [f"{package}: {problem}" for problem in check_exact_cover(parts, tests)]
    return lines, expected, problems


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--package-dir", type=Path, help="test mode: the package directory")
    mode.add_argument("--packages-file", type=Path, help="package mode: `go list` output, one package per line")
    parser.add_argument("--exclude", action="append", default=[], help="package mode: a listed package to leave out")
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--shard-index", type=int)
    parser.add_argument(
        "--timings",
        type=Path,
        action="append",
        default=[],
        help="recorded seconds (scripts/test-timings/*.json); test mode: repeatable, first match wins",
    )
    parser.add_argument("--check", action="store_true", help="print every shard and verify the exact cover")
    parser.add_argument("--match", help="test mode: keep only the tests this go test -run pattern selects")
    parser.add_argument(
        "--concurrency-tier",
        choices=("concurrent", "stateless"),
        help="test mode: select either concurrent (-race) or pure stateless test files",
    )
    parser.add_argument(
        "--built-files",
        action="store_true",
        help=(
            "test mode: keep only the test files go list builds on this GOOS/GOARCH"
            " (for go_test_report.py --expect-run)"
        ),
    )
    parser.add_argument("--race-build", action="store_true", help="with --built-files, use the race build tag")
    parser.add_argument("--split-tests", action="store_true", help="test mode: balance each test separately")
    parser.add_argument(
        "--bounded",
        action="store_true",
        help="test mode, --shard-index: print the shard as -run regexes of at most MAX_RUN_PATTERN_CHARS, one per line",
    )
    parser.add_argument(
        "--timeout",
        action="store_true",
        help="test mode, --shard-index: print the shard's go test -timeout (needs recorded times)",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    test_seconds: dict[str, float] | None = None

    try:
        timings = [load_timings(path) for path in args.timings]
        if args.packages_file is not None:
            if len(timings) > 1:
                parser.error("package mode takes one --timings")
            if command:
                parser.error("package mode does not run a command")
            if args.match is not None:
                parser.error("--match is for test mode")
            if args.concurrency_tier is not None:
                parser.error("--concurrency-tier is for test mode")
            if args.split_tests:
                parser.error("--split-tests is for test mode")
            if args.timeout:
                parser.error("--timeout is for test mode")
            shards, expected, problems = _package_mode(args, timings[0] if timings else {})
        else:
            files = discover_test_files(args.package_dir)
            if args.race_build and not args.built_files:
                parser.error("--race-build requires --built-files")
            if args.built_files:
                files = built_test_files(files, args.package_dir, race=args.race_build)
            if args.concurrency_tier is not None:
                files = filter_concurrency_tier(files, args.concurrency_tier)
            if args.match is not None:
                files = match_test_files(files, args.match)
            package_dir = args.package_dir.resolve()
            key = package_dir.relative_to(ROOT).as_posix() if package_dir.is_relative_to(ROOT) else ""
            test_seconds = package_test_seconds(timings, key)
            if args.timeout and not test_seconds:
                parser.error("--timeout needs --timings that record the package")
            shards = partition_test_files(files, args.shard_count, test_seconds, args.split_tests)
            expected = sorted({name for _, names in files for name in names})
            problems = check_exact_cover(shards, expected)
    except ValueError as exc:
        parser.error(str(exc))

    if args.check:
        for index, shard in enumerate(shards):
            print(f"shard {index}: {len(shard)} items")
        print(f"{len(expected)} {'packages' if args.packages_file is not None else 'tests'} discovered")
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1 if problems else 0
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1
    if (args.shard_index is None) == (not command):
        parser.error("pass either --shard-index, --check, or a command after --")
    if args.timeout and (command or args.bounded):
        parser.error("--timeout prints one shard's timeout: pass --shard-index without --bounded or a command")
    if command:
        return run_shards(shards, command)
    if not 0 <= args.shard_index < args.shard_count:
        parser.error("shard-index must be within shard-count")
    selected = shards[args.shard_index]
    if not selected:
        parser.error("selected shard contains no tests")
    if args.timeout:
        seconds = shard_timeout_seconds(selected, test_seconds)
        if seconds == TIMEOUT_CAP_SECONDS:
            print(
                f"::warning::shard {args.shard_index} plans more than the {TIMEOUT_CAP_SECONDS}s timeout cap allows;"
                " add shards or refresh the timings",
                file=sys.stderr,
            )
        print(f"{seconds}s")
    elif args.packages_file is not None:
        print("\n".join(selected))
    elif args.bounded:
        print("\n".join(bounded_regexes(selected)))
    else:
        print(shard_regex(selected))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
