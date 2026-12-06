#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Fail when source or version 10 docs use a version 9 sandbox key path.

config_version 10 holds the sandbox keys under ``sandbox:`` (OpenShell-only keys
under ``sandbox.openshell``) and the managed block under
``enterprise.sandbox.openshell``. Text that tells a user about a key names the
new path. The published docs still describe version 9, the version init and
upgrade write without a version 10-only key. Their version 9 paths remain
valid; version 10 YAML examples must use the new blocks. Kept on purpose,
and not reported:

* a string literal that is exactly a key path (a functional key, a constraint
  value or an origin ID), a prefix literal such as ``"openshell.admin."``, and
  ``openshell.admin.<key>``, the constraint-ID spelling;
* a line about the versions or the migration (it names both spellings);
* ``[openshell.gateway.*]`` sections, which are OpenShell's own configuration;
* the files below that hold config_version 9 spellings by design (migration,
  key tables, downgrade lists) and the enterprise pages, whose examples stay on
  config_version 9 for fleets that still run 1.0.11 or older.

Usage: check_sandbox_key_names.py [--list] (from the repository root). Exit 1
with one ``path:line: key`` per finding; 0 when there is none.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))

from defenseclaw import sandbox_keys  # noqa: E402

KEYS = sorted(sandbox_keys.SANDBOX_SHARED_KEYS | set(sandbox_keys.SANDBOX_OPENSHELL_ONLY_KEYS), key=len, reverse=True)
PATTERN = re.compile(r"(?<![\w/.\-\[])openshell\.(" + "|".join(KEYS) + r")\b((?:\.[a-z_]+)*)")
ENTERPRISE = re.compile(r"(?<![\w/.\-\[])enterprise\.openshell\b(?:\.[a-z_]+)*")
KEEP_LINE = re.compile(r"config_version|migrat|->|\bv9\b|\bv10\b|renamed|before 1\.0\.12|1\.0\.11", re.I)
QUOTES = "\"'"  # a Go or Python string literal; backticks are prose (Markdown, docstrings)

ALLOWED_FILES = {
    "internal/config/sandbox_keys.go",
    "internal/config/migrate_v10.go",
    "internal/config/yaml_v8.go",
    "internal/cli/config_migrate.go",
    "internal/cli/enterprise_bundle_floor_config.go",
    "cli/defenseclaw/sandbox_keys.py",
    "cli/defenseclaw/upgrade_shim.py",
    "cli/defenseclaw/config_writer.py",
    "cli/defenseclaw/openshell_validation.py",
    "cli/defenseclaw/migrations.py",
    "docs-site/content/docs/reference/migrate-v9.mdx",
    "scripts/check_sandbox_key_names.py",
}
ALLOWED_PREFIXES = ("internal/config/migrate_v9", "docs-site/content/docs/enterprise/")


def tracked() -> list[str]:
    out = subprocess.run(
        [
            "git", "-C", str(ROOT), "ls-files", "*.go", "cli/defenseclaw/*.py",
            "docs-site/content/docs/*.mdx", "macos/*.swift",
        ],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return [
        f for f in out
        if not f.endswith("_test.go") and "/Tests/" not in f and "/_data/" not in f and "/testdata/" not in f
        and f not in ALLOWED_FILES and not f.startswith(ALLOWED_PREFIXES)
    ]


# Constraint and origin IDs that are API identifiers and keep their spelling
# (the openshell.admin.<key> constraint IDs are kept by the rule below).
KEPT_IDS = {
    "openshell.gateway.compute_driver",
    "openshell.egress.block",  # Constraint of a user block (packs egress.go)
    "openshell.egress.allow",  # Constraint of a user allow entry (packs egress.go)
}


def findings(line: str) -> list[str]:
    if KEEP_LINE.search(line):
        return []
    found = []
    for match in PATTERN.finditer(line):
        head, rest = match.group(1), match.group(2)
        before, after = line[match.start() - 1 : match.start()], line[match.end() : match.end() + 2]
        if head == "admin" and rest:
            continue
        if head == "admin" and after[:1] == "." and after[1:2] and after[1:2] in QUOTES:
            continue
        if line[max(0, match.start() - 40) : match.start()].rstrip(" \"'").endswith(("Constraint:", "constraint=")):
            continue
        if match.group(0) in KEPT_IDS:
            continue
        found.append(match.group(0))
    for match in ENTERPRISE.finditer(line):
        before, after = line[match.start() - 1 : match.start()], line[match.end() : match.end() + 2]
        if (
            before and before in QUOTES and after
            and (after[0] in QUOTES or after[0] == "." and after[1:] in QUOTES and after[1:])
        ):
            continue
        found.append(match.group(0))
    return found


def version_10_yaml_legacy_paths(text: str) -> list[tuple[int, str]]:
    """Reject retired top-level blocks in copyable version 10 YAML examples."""
    problems: list[tuple[int, str]] = []
    block: list[tuple[int, str]] | None = None

    def inspect(lines: list[tuple[int, str]]) -> None:
        if not any(re.match(r"^\s*config_version:\s*10(?:\s|$)", line) for _, line in lines):
            return
        stack: list[tuple[int, str]] = []
        for number, line in lines:
            match = re.match(r"^(\s*)([A-Za-z_][\w-]*):(?:\s|$)", line)
            if not match:
                continue
            indent, key = len(match.group(1)), match.group(2)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            path = ".".join([item[1] for item in stack] + [key])
            if path in {"openshell", "enterprise.openshell"}:
                problems.append((number, path))
            stack.append((indent, key))

    for number, line in enumerate(text.splitlines(), 1):
        if block is None:
            if re.match(r"^\s*```ya?ml\b", line, re.I):
                block = []
        elif re.match(r"^\s*```\s*$", line):
            inspect(block)
            block = None
        else:
            block.append((number, line))
    if block is not None:
        inspect(block)
    return problems


def main(argv: list[str]) -> int:
    if any(arg in ("-h", "--help") for arg in argv):
        print(__doc__)
        return 0
    unknown = [arg for arg in argv if arg != "--list"]
    if unknown:
        print(f"check_sandbox_key_names: unknown argument {unknown[0]}", file=sys.stderr)
        return 2
    reference = (ROOT / "docs-site/content/docs/reference/configuration.mdx").read_text(encoding="utf-8")
    current = re.search(r"The current schema is `config_version: (\d+)`", reference)
    if current is None or int(current.group(1)) not in (9, 10):
        print("check_sandbox_key_names: current docs version missing or unsupported", file=sys.stderr)
        return 1
    docs_version = int(current.group(1))
    problems = []
    for name in tracked():
        content = (ROOT / name).read_text(encoding="utf-8", errors="replace")
        if name.startswith("docs-site/content/docs/"):
            problems.extend(f"{name}:{number}: {key}" for number, key in version_10_yaml_legacy_paths(content))
            if docs_version == 9:
                continue
        for number, line in enumerate(content.splitlines(), 1):
            for key in findings(line):
                problems.append(f"{name}:{number}: {key}")
    for problem in problems:
        print(problem)
    if problems:
        print(f"check_sandbox_key_names: {len(problems)} config_version 9 sandbox key path(s); "
              "name the sandbox.* / enterprise.sandbox.openshell key", file=sys.stderr)
        return 1
    print("check_sandbox_key_names: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
