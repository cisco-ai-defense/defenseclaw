#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0
"""Mechanical bloat guardrails for DefenseClaw (Wave 1, Section 5).

Enforces:
1. Binary asset size cap (> 1 MB) for tracked binaries, explicitly exempting
   ``docs-site/public/videos/`` (served directly from GitHub Pages) and
   ``scripts/pwshoracle/fixture/`` (active Go PowerShell oracle test fixtures).
2. No new single-gap test files (``gap####_*_test.go``, ``*_gap####_test.go``,
   ``test_*gap####*.py``) when ``--base-ref`` is provided; add rows to existing
   domain table-driven suites instead.
3. File-size ratchet when ``--base-ref`` is provided: rejects newly added
   production source files over 1,000 LOC and warns (or fails with
   ``--strict-size``) when an edit grows an existing >2,000-LOC production
   file by >100 net LOC.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MAX_BINARY_BYTES = 1_000_000  # 1 MB
MAX_NEW_PROD_LOC = 1_000
MONOLITH_LOC_THRESHOLD = 2_000
MAX_MONOLITH_NET_GROWTH = 100

# Explicitly exempted binary directories (never flagged by the >1 MB binary cap).
BINARY_CAP_EXEMPT_PREFIXES = (
    "docs-site/public/videos/",
    "scripts/pwshoracle/fixture/",
)

BINARY_EXTENSIONS = frozenset(
    {
        ".bin",
        ".dll",
        ".dylib",
        ".exe",
        ".gif",
        ".gz",
        ".ico",
        ".jpeg",
        ".jpg",
        ".mov",
        ".mp4",
        ".pdf",
        ".png",
        ".so",
        ".tar",
        ".tgz",
        ".wasm",
        ".webm",
        ".webp",
        ".whl",
        ".xz",
        ".zip",
    }
)

SINGLE_GAP_TEST_PATTERNS = (
    re.compile(r"(^|/)gap\d+.*_test\.go$", re.IGNORECASE),
    re.compile(r"(^|/).*_gap\d+_test\.go$", re.IGNORECASE),
    re.compile(r"(^|/)test_.*gap\d+.*\.py$", re.IGNORECASE),
)

PROD_SOURCE_EXTENSIONS = frozenset({".go", ".py", ".ts", ".tsx", ".js", ".ps1", ".psm1", ".swift"})
EXCLUDED_PROD_PREFIXES = ("third_party/", "benchmarks/", "test/", "testdata/", "docs-site/")


def is_binary_file(path: Path) -> bool:
    """Return True if path has a binary extension or contains a NUL byte in its first 8 KiB."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return False


def is_exempt_binary(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return any(norm.startswith(prefix) for prefix in BINARY_CAP_EXEMPT_PREFIXES)


def check_binary_size_cap(root: Path, rel_paths: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in rel_paths:
        norm = rel.replace("\\", "/")
        if is_exempt_binary(norm):
            continue
        path = root / norm
        if not path.is_file() or path.is_symlink():
            continue
        size = path.stat().st_size
        if size > MAX_BINARY_BYTES and is_binary_file(path):
            errors.append(
                f"binary-size-cap: {norm} is {size / 1_000_000:.2f} MB (> {MAX_BINARY_BYTES / 1_000_000:.1f} MB limit)"
            )
    return errors


def is_single_gap_test_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return any(pat.search(norm) for pat in SINGLE_GAP_TEST_PATTERNS)


def check_no_new_single_gap_tests(added_paths: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in added_paths:
        if is_single_gap_test_file(rel):
            errors.append(
                f"no-new-gap-test-file: {rel} — add cases to an existing domain table-driven test file instead"
            )
    return errors


def is_prod_source_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    if any(norm.startswith(prefix) for prefix in EXCLUDED_PROD_PREFIXES):
        return False
    p = Path(norm)
    if p.suffix.lower() not in PROD_SOURCE_EXTENSIONS:
        return False
    name = p.name
    if (
        name.endswith("_test.go")
        or name.endswith(".pb.go")
        or name.startswith("zz_generated_")
        or name.startswith("test_")
        or "/tests/" in f"/{norm}"
        or name.endswith(".test.ts")
        or name.endswith("Tests.swift")
    ):
        return False
    return True


def _line_count(path: Path) -> int:
    try:
        with path.open("rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def _git_lines(root: Path, args: list[str]) -> list[str]:
    out = subprocess.check_output(["git", *args], cwd=root)
    return [line.decode("utf-8", "replace") for line in out.splitlines() if line]


def _git_tracked_files(root: Path) -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    return [item.decode("utf-8", "replace") for item in out.split(b"\0") if item]


def _git_base_line_count(root: Path, base_ref: str, rel_path: str) -> int | None:
    proc = subprocess.run(
        ["git", "show", f"{base_ref}:{rel_path}"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.count(b"\n") + (1 if proc.stdout and not proc.stdout.endswith(b"\n") else 0)


def check_file_size_ratchet(
    root: Path,
    added_paths: list[str],
    modified_paths: list[str],
    base_ref: str | None = None,
    *,
    base_line_counts: dict[str, int] | None = None,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    for rel in added_paths:
        if not is_prod_source_file(rel):
            continue
        loc = _line_count(root / rel)
        if loc > MAX_NEW_PROD_LOC:
            errors.append(
                f"file-size-ratchet: new prod file {rel} has {loc} LOC (> {MAX_NEW_PROD_LOC} LOC limit)"
            )
    for rel in modified_paths:
        if not is_prod_source_file(rel):
            continue
        if base_line_counts is not None:
            before = base_line_counts.get(rel)
        elif base_ref is not None:
            before = _git_base_line_count(root, base_ref, rel)
        else:
            before = None
        if before is None or before <= MONOLITH_LOC_THRESHOLD:
            continue
        after = _line_count(root / rel)
        delta = after - before
        if delta > MAX_MONOLITH_NET_GROWTH:
            warnings.append(
                f"file-size-ratchet: monolith {rel} grew by +{delta} LOC "
                f"({before} -> {after}; threshold +{MAX_MONOLITH_NET_GROWTH})"
            )
    return errors, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DefenseClaw mechanical bloat guardrails.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root.")
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Git base ref for diff-based checks (no new single-gap tests & file-size ratchet).",
    )
    parser.add_argument(
        "--strict-size",
        action="store_true",
        help="Fail (instead of warn) when an existing >2,000-LOC monolith grows by >100 net LOC.",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    tracked = _git_tracked_files(root)
    errors = check_binary_size_cap(root, tracked)
    warnings: list[str] = []

    if args.base_ref:
        added = _git_lines(root, ["diff", "--diff-filter=A", "--name-only", f"{args.base_ref}...HEAD"])
        modified = _git_lines(root, ["diff", "--diff-filter=M", "--name-only", f"{args.base_ref}...HEAD"])
        errors.extend(check_no_new_single_gap_tests(added))
        size_errors, size_warnings = check_file_size_ratchet(root, added, modified, args.base_ref)
        errors.extend(size_errors)
        if args.strict_size:
            errors.extend(size_warnings)
        else:
            warnings.extend(size_warnings)

    for warn in warnings:
        print(f"WARNING: {warn}", file=sys.stderr)
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    if errors:
        return 1
    print("bloat-guardrails: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
