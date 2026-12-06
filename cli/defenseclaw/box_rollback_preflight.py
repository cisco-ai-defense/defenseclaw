# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Small standard-library checks shared by normal and recovery preflights."""

import os
import re
import stat

BOX_SINCE = (1, 0, 12)
OPENCODE_V2_SINCE = (1, 0, 6)


def needs_guard(version: str, since: tuple[int, int, int]) -> bool:
    """A prerelease of the first supported version still needs the guard."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(.*)", (version or "").strip())
    if match is None:
        raise ValueError("invalid target version")
    target = tuple(int(part) for part in match.groups()[:3])
    if target != since:
        return target < since
    suffix = match.group(4)
    return suffix != "" and not suffix.startswith(("+", ".post"))


def needs_box_preflight(version: str) -> bool:
    """Older and prerelease targets cannot be assumed to manage Box."""
    return needs_guard(version, BOX_SINCE)


def box_state_root(root: str) -> str:
    """Return missing, empty, present, linked, invalid or unreadable."""
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        return "unreadable"
    if stat.S_ISLNK(info.st_mode):
        return "linked"
    if not stat.S_ISDIR(info.st_mode):
        return "invalid"
    try:
        with os.scandir(root) as entries:
            return "present" if next(entries, None) is not None else "empty"
    except (OSError, ValueError):
        return "unreadable"
