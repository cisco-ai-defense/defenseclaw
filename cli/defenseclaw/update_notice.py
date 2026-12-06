# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""One-line "a new release is available" notice for interactive use.

Checks the latest release at most once a day and stays silent unless both
stdout and stderr are terminals. Disabled by ``DEFENSECLAW_NO_UPDATE_CHECK=1``,
by ``CI``, by ``update.check: false`` in config.yaml, on Windows by the
``DisableSelfUpdate`` enterprise policy that also stops install.ps1, and on
any computer whose DefenseClaw is managed by the organization, where
``defenseclaw upgrade`` always refuses. Never raises.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time

NO_CHECK_ENV = "DEFENSECLAW_NO_UPDATE_CHECK"
_CACHE_FILE = ".update-check.json"
_CACHE_SECONDS = 24 * 60 * 60
_TIMEOUT_SECONDS = 2.0
_QUIET_COMMANDS = {"upgrade", "rollback", "migrate", "uninstall", "reset"}


def maybe_print(argv: list[str]) -> None:
    """Print the notice to stderr when a newer release exists."""

    try:
        if not _interactive(argv):
            return
        message = available_message()
        if message:
            print(f"\n  {message}", file=sys.stderr)
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 - a notice must never break the command
        return


def available_message() -> str | None:
    """Return the notice text, or ``None`` when up to date or disabled."""

    from defenseclaw import __version__ as installed
    from defenseclaw.upgrade_shim import _key

    if _disabled():
        return None
    latest = _latest_cached()
    if latest and _key(latest) > _key(installed):
        return f"DefenseClaw {latest} is available (you have {installed}) — run 'defenseclaw upgrade'"
    return None


def _interactive(argv: list[str]) -> bool:
    if not (sys.stdout.isatty() and sys.stderr.isatty()):
        return False
    if not argv or argv[0] in _QUIET_COMMANDS:
        return False
    return not any(arg == "--json" or arg.startswith("--json") or arg in ("-o", "--output") for arg in argv)


def _disabled() -> bool:
    if os.environ.get(NO_CHECK_ENV, "").strip() not in ("", "0", "false") or os.environ.get("CI"):
        return True
    if _self_update_disabled_by_policy():
        return True
    try:
        import yaml

        config = os.environ.get("DEFENSECLAW_CONFIG", "").strip() or os.path.join(_data_dir(), "config.yaml")
        with open(os.path.expanduser(config), encoding="utf-8") as stream:
            raw = yaml.safe_load(stream)
    except Exception:  # noqa: BLE001 - missing or unreadable config keeps the default
        return False
    from defenseclaw.sandbox_keys import sandbox_version_shape_error

    if sandbox_version_shape_error(raw) is not None:
        return False
    update = raw.get("update") if isinstance(raw, dict) else None
    return isinstance(update, dict) and update.get("check") is False


def _self_update_disabled_by_policy() -> bool:
    if _managed_host():
        return True
    return os.name == "nt" and _windows_self_update_policy()


def _windows_self_update_policy() -> bool:
    try:
        import winreg

        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Cisco\DefenseClaw", 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, "DisableSelfUpdate")
        return int(value) != 0
    except (ImportError, OSError, TypeError, ValueError):
        return False


def _latest_cached() -> str | None:
    path = os.path.join(_data_dir(), _CACHE_FILE)
    try:
        with open(path, encoding="utf-8") as stream:
            cached = json.load(stream)
        if time.time() - float(cached["checked_at"]) < _CACHE_SECONDS:
            return str(cached["latest"])
    except (OSError, ValueError, KeyError, TypeError):
        pass

    latest = _lookup_latest()
    try:
        # Never create the data directory just to cache a notice.
        with open(path, "w", encoding="utf-8") as stream:
            json.dump({"checked_at": time.time(), "latest": latest}, stream)
    except OSError:
        pass
    return latest or None


def _lookup_latest() -> str:
    """One redirect lookup, abandoned after _TIMEOUT_SECONDS in total.

    Runs in a daemon thread because DNS resolution is not bounded by the
    socket timeout; a slow network must not hold the terminal.
    """

    from defenseclaw.upgrade_shim import _latest_from_redirect, release_source

    found: list[str] = []
    try:
        repo = release_source()
    except Exception:  # noqa: BLE001 - a notice never reports a bad DEFENSECLAW_REPO; upgrade does
        return ""

    def lookup() -> None:
        # A notice is best effort: nothing from the network may reach the terminal.
        try:
            tag = _latest_from_redirect(repo, "HEAD", _TIMEOUT_SECONDS)
        except Exception:  # noqa: BLE001
            return
        if tag:
            found.append(tag)

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(_TIMEOUT_SECONDS)
    return found[0] if found else ""


def _data_dir() -> str:
    return os.path.expanduser(os.environ.get("DEFENSECLAW_HOME") or "~/.defenseclaw")


def _managed_host() -> bool:
    """A managed deployment keeps notices off, whatever disable_self_update says.

    ``defenseclaw upgrade`` and ``rollback`` refuse on every managed host (the
    organization installs and updates DefenseClaw there), so a notice telling
    the user to run it would only lead to a refusal.
    """

    from defenseclaw.upgrade_shim import managed_deployment

    return bool(managed_deployment())
