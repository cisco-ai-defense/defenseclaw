#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
"""Check that every installed distribution's requirements are met.

This is ``pip check`` / ``uv pip check`` for DefenseClaw's managed Python
environments: every installer installs the complete hash-pinned lock with
``--no-deps``, so nothing else checks that the installed set agrees with
each package's own metadata. It allows no exceptions.

Usage: python -I check_python_dependency_metadata.py [--path SITE_PACKAGES ...]
Exit 0 when consistent, 1 with one line per problem otherwise.
"""

from __future__ import annotations

import argparse
import importlib.metadata as metadata
import platform
import sys

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name


def _environment(extra: str = "") -> dict[str, str]:
    return {"extra": extra}


def problems(paths: list[str] | None = None) -> list[str]:
    dists = list(metadata.distributions(path=paths) if paths else metadata.distributions())
    installed: dict[str, str] = {}
    for dist in dists:
        name = dist.metadata.get("Name")
        if name:
            installed.setdefault(canonicalize_name(name), dist.version)
    found: list[str] = []
    python_version = platform.python_version()
    checked: dict[str, str] = {}
    for dist in dists:
        name = dist.metadata.get("Name")
        if not name:
            continue
        key = canonicalize_name(name)
        if key in checked:
            # A venv whose lib64 links to lib (RHEL) lists every distribution
            # twice: the same version is the same files. Two versions are two
            # installed copies, and both are checked.
            if checked[key] == dist.version:
                continue
            found.append(f"{name}: installed twice, {checked[key]} and {dist.version}")
        checked.setdefault(key, dist.version)
        requires_python = dist.metadata.get("Requires-Python")
        if requires_python and not SpecifierSet(requires_python).contains(python_version, prereleases=True):
            found.append(f"{name} {dist.version}: Python {python_version} violates Requires-Python {requires_python}")
        for raw in dist.requires or ():
            try:
                requirement = Requirement(raw)
            except InvalidRequirement:
                found.append(f"{name} {dist.version}: unparsable requirement {raw!r}")
                continue
            if requirement.marker and not requirement.marker.evaluate(_environment()):
                continue
            key = canonicalize_name(requirement.name)
            version = installed.get(key)
            if version is None:
                found.append(f"{name} {dist.version}: missing {requirement.name}")
                continue
            if not requirement.specifier or requirement.specifier.contains(version, prereleases=True):
                continue
            found.append(f"{name} {dist.version}: {requirement.name} {version} violates {requirement.specifier}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--path", action="append", help="site-packages folder to check (default: this interpreter)")
    args = parser.parse_args(argv)
    found = problems(args.path)
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print("dependency metadata ok")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
