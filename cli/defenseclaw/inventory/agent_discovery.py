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

"""Cached local agent discovery for first-run connector selection."""

from __future__ import annotations

import ctypes
import hashlib
import json
import locale
import ntpath
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from io import StringIO
from pathlib import Path
from typing import Any, NamedTuple
from xml.parsers.expat import ExpatError

import yaml

# `grp` is POSIX-only. We import it lazily-but-at-module-load so the
# group-ownership check below can run without an inline import,
# while still keeping Windows hosts importable.
try:  # pragma: no cover - Windows path
    import grp as _grp
except ImportError:  # pragma: no cover - non-POSIX
    _grp = None  # type: ignore[assignment]

from defenseclaw import envvars
from defenseclaw.config import config_path_for_data_dir, default_data_path
from defenseclaw.connector_paths import (
    KNOWN_CONNECTORS,
    _expand,
    amp_managed_settings_path,
    claude_settings_paths,
    connector_config_files,
    connector_home,
    devin_hook_config_path,
    hermes_config_path,
)
from defenseclaw.file_lock import locked_file_update
from defenseclaw.file_permissions import (
    atomic_write_private_bytes,
    make_private_directory,
    open_regular_file_no_follow,
    other_accounts_can_write,
    reject_reparse_path,
)
from defenseclaw.inventory.claude_desktop import EngineBuild, claude_desktop_engines

# Sentinel error returned by ``_version_for_binary`` when a connector
# binary resolves outside the trusted install prefixes. Callers (e.g.
# ``cmd_setup``) key off this exact value to decide whether to offer the
# "trust this directory" remediation, so it lives here as a shared
# constant rather than being duplicated as a string literal on both
# sides — if the wording ever changes, the consumer can't silently drift.
UNTRUSTED_PREFIX_ERROR = "binary path is not in a trusted install prefix"

#: ``AgentSignal.source`` of Claude Code: the ``claude`` CLI, or the Claude
#: Code engine Claude Desktop runs for Cowork and its Code tab (an account
#: with Claude Desktop and no CLI, cowork-1-0-8 GAP-0036).
SOURCE_CLI = "cli"
SOURCE_CLAUDE_DESKTOP = "claude-desktop"
_SOURCES = frozenset({SOURCE_CLI, SOURCE_CLAUDE_DESKTOP})

# Version 7 keeps Kiro CLI and IDE versions separately; an older cache can
# incorrectly call the whole connector supported after seeing only one binary.
CACHE_SCHEMA_VERSION = 7
CACHE_TTL_SECONDS = 86_400
CACHE_FILENAME = "agent_discovery.json"
# Node and Python CLIs take over a second for --version when idle, and
# discovery probes four at a time, so a 2 s budget hid installed agents on a
# busy host.
VERSION_TIMEOUT_SECONDS = 8.0
VERSION_PROBE_TIMED_OUT = "version probe timed out"
#: The error of an agent whose CLI the current command did not run because it
#: only sets up other connectors (GAP-0901).
VERSION_NOT_PROBED = "version not probed: not being set up"
# A launcher script whose interpreter is not on this process's PATH (a
# ``#!/usr/bin/env node`` Codex or Claude Code launcher run from cron, a
# non-login ``sudo`` shell or an MDM) exits 127 before the agent runs: the
# environment, not the agent, failed the probe (GAP-2384).
VERSION_PROBE_INTERPRETER_MISSING = "version probe exited 127"
VERSION_EXECUTABLE_CHANGED = "version probe: the executable could not be shown unchanged while it was being read"
PACKAGE_MANAGER_CONFIG_TIMEOUT_SECONDS = 5.0
_ANTIGRAVITY_BINARY_MAX_BYTES = 256 << 20
_KIRO_IDE_PRODUCT_MAX_BYTES = 256 << 10
_WINDOWS_LOCAL_APP_DATA_FOLDER_ID = "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"
_WINDOWS_KF_FLAG_NO_PACKAGE_REDIRECTION = 0x00010000

# Canonical install prefixes that we trust enough to exec
# `<binary> --version` against. Anything outside this allow-list is
# refused — even when ``shutil.which`` returns it — because a user PATH
# entry pointing to /tmp, the current directory, or some other
# attacker-writable location could otherwise have us run a hostile
# binary as part of a passive discovery scan.
#
# The default list is restricted to system-managed prefixes that
# require root / package-manager privilege to write. User-writable tool
# directories (~/.local/bin, ~/.cargo/bin, ~/.nvm, ~/.asdf, ~/.pyenv,
# ~/.pipx, ~/Library/Application Support, /Applications) are deliberately
# excluded: a local agent process running as the operator can write to
# those dirs, plant `codex` (or any other discovery target), and a
# default-trusted prefix would let the passive scan exec it. Operators
# with bespoke install layouts extend the allow-list at runtime via the
# ``DEFENSECLAW_TRUSTED_BIN_PREFIXES`` env var (``os.pathsep``-separated).
_TRUSTED_BIN_PREFIXES_DEFAULT_POSIX: tuple[str, ...] = (
    "/usr/bin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/local/sbin",
    "/bin",
    "/sbin",
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/opt/homebrew/Cellar",
    "/opt/homebrew/Caskroom",
    "/opt/homebrew/lib/node_modules",
    "/usr/local/Cellar",
    "/usr/local/lib/node_modules",
    "/opt/local/bin",
    "/opt/local/sbin",
    # User-writable tool dirs (~/.local/bin, ~/.codex/packages,
    # ~/.opencode/bin, ~/.cargo/bin, ~/.nvm, ~/.asdf, ~/.pyenv, ~/.pipx,
    # ~/Library/Application Support, /Applications, …) are intentionally
    # NOT trusted by default — a local agent running as the operator can
    # plant a binary there (e.g. `codex` or `opencode`) and the passive
    # scan would exec it. Operators who install discovery targets under a
    # user-owned tool root (modern Codex CLI lives in
    # ~/.codex/packages/standalone/...; opencode lives in ~/.opencode/bin)
    # must opt in explicitly via DEFENSECLAW_TRUSTED_BIN_PREFIXES
    # (``os.pathsep``-separated); the per-file/parent permission checks in
    # _is_trusted_binary_path still apply on top of any extension.
)


def _windows_package_manager_bin_prefixes(
    *,
    local_app_data: str,
    roaming_app_data: str,
    home: str,
) -> tuple[str, ...]:
    """Return documented per-user JavaScript package-manager bin roots.

    Only the package managers' documented locations below OS account roots are
    admitted automatically. Ambient package-manager prefix variables are not
    execution authority; operators can add a custom root through DefenseClaw's
    protected trusted-prefix configuration instead.
    """

    candidates: list[str] = []
    if local_app_data:
        candidates.append(os.path.join(local_app_data, "pnpm"))
    if roaming_app_data:
        candidates.append(os.path.join(roaming_app_data, "npm"))
    if home:
        candidates.extend(
            (
                os.path.join(home, ".bun", "bin"),
                os.path.join(home, ".volta", "bin"),
            )
        )

    deduplicated: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        # This helper runs while module-level trusted defaults are initialized,
        # before the shared _path_key helper is defined below.
        key = os.path.normcase(os.path.normpath(os.path.abspath(candidate)))
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(candidate)
    return tuple(deduplicated)


class _WindowsPackageManagerFolders(NamedTuple):
    profile: str
    local_app_data: str
    roaming_app_data: str
    program_files: str
    program_files_x86: str
    system_directory: str


def _windows_current_user_known_folder(identifier: str) -> str:
    """Resolve a Known Folder against the current process token."""

    if os.name != "nt":  # pragma: no cover - native Windows boundary
        return ""
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    guid = _GUID.from_buffer_copy(uuid.UUID(identifier).bytes_le)
    token = wintypes.HANDLE()
    result_path = ctypes.c_wchar_p()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    shell32.SHGetKnownFolderPath.argtypes = [
        ctypes.POINTER(_GUID),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_wchar_p),
    ]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None

    # Supplying the actual token prevents inherited HOME/USERPROFILE or
    # process-level Known Folder overrides from redirecting discovery. The
    # no-package flag is equally important: a packaged agent host such as
    # Codex Desktop otherwise redirects LocalAppData into its package cache,
    # which cannot identify an updater-managed connector installation.
    token_query = 0x0008
    token_impersonate = 0x0004
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        token_query | token_impersonate,
        ctypes.byref(token),
    ):
        return ""
    try:
        status = shell32.SHGetKnownFolderPath(
            ctypes.byref(guid),
            _WINDOWS_KF_FLAG_NO_PACKAGE_REDIRECTION,
            token,
            ctypes.byref(result_path),
        )
        if status != 0 or not result_path.value:
            return ""
        return os.path.abspath(result_path.value)
    finally:
        if result_path:
            ole32.CoTaskMemFree(ctypes.cast(result_path, ctypes.c_void_p))
        kernel32.CloseHandle(token)


def _windows_current_user_local_app_data_roots() -> tuple[str, ...]:
    """Return token-bound LocalAppData first, with the environment as fallback."""

    root = _windows_current_user_known_folder(_WINDOWS_LOCAL_APP_DATA_FOLDER_ID)
    if not root:
        root = os.environ.get("LOCALAPPDATA", "")
    return (os.path.abspath(root),) if root else ()


def _windows_native_system_directory() -> str:
    if os.name != "nt":  # pragma: no cover - native Windows boundary
        return ""
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel32.GetSystemDirectoryW.restype = wintypes.UINT
    buffer = ctypes.create_unicode_buffer(32_768)
    length = kernel32.GetSystemDirectoryW(buffer, len(buffer))
    if length == 0 or length >= len(buffer):
        return ""
    return os.path.abspath(buffer.value)


def _windows_package_manager_folders() -> _WindowsPackageManagerFolders:
    """Return token-bound roots used by npm/pnpm discovery."""

    if os.name != "nt":
        return _WindowsPackageManagerFolders("", "", "", "", "", "")
    return _WindowsPackageManagerFolders(
        profile=_windows_current_user_known_folder("5E6C858F-0E22-4760-9AFE-EA3317B67173"),
        local_app_data=_windows_current_user_known_folder(_WINDOWS_LOCAL_APP_DATA_FOLDER_ID),
        roaming_app_data=_windows_current_user_known_folder("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D"),
        program_files=_windows_current_user_known_folder("6D809377-6AF0-444B-8957-A3773F02200E"),
        program_files_x86=_windows_current_user_known_folder("7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E"),
        system_directory=_windows_native_system_directory(),
    )


def _windows_package_manager_static_roots(
    manager: str,
    folders: _WindowsPackageManagerFolders | None = None,
) -> tuple[str, ...]:
    folders = folders or _windows_package_manager_folders()
    node_roots = [os.path.join(root, "nodejs") for root in (folders.program_files, folders.program_files_x86) if root]
    if folders.local_app_data:
        node_roots.extend(
            (
                os.path.join(folders.local_app_data, "Programs", "nodejs"),
                # The native Windows development bootstrap installs Node and
                # its npm shims in this product-specific root.
                os.path.join(folders.local_app_data, "Programs", "DevTools", "node"),
            )
        )
    if manager == "npm":
        roots = node_roots
    elif manager == "pnpm":
        roots = list(node_roots)
        if folders.local_app_data:
            roots.append(os.path.join(folders.local_app_data, "pnpm"))
        if folders.roaming_app_data:
            roots.append(os.path.join(folders.roaming_app_data, "npm"))
    else:
        return ()
    return tuple(dict.fromkeys(os.path.abspath(root) for root in roots if root))


def _windows_package_manager_executable_candidates(manager: str) -> tuple[str, ...]:
    """Return exact, documented Windows locations for ``npm`` or ``pnpm``.

    A PATH result is only a candidate.  The caller independently verifies the
    executable and its complete ACL chain before running a configuration
    query, so a planted current-directory or PATH shim is never authoritative.
    """

    if manager not in {"npm", "pnpm"}:
        return ()
    candidates: list[str] = []
    resolved = shutil.which(manager)
    if resolved:
        candidates.append(os.path.abspath(resolved))

    for root in _windows_package_manager_static_roots(manager):
        for extension in (".exe", ".cmd", ".com", ".bat"):
            candidate = os.path.join(root, manager + extension)
            if os.path.isfile(candidate):
                candidates.append(os.path.abspath(candidate))

    deduplicated: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.normpath(candidate))
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(candidate)
    return tuple(deduplicated)


def _trusted_windows_package_manager_path(manager: str, binary_path: str) -> bool:
    """Admit a manager without recursing through manager-derived prefixes."""

    if os.name != "nt" or manager not in {"npm", "pnpm"} or not binary_path:
        return False
    try:
        lexical = os.path.abspath(binary_path)
        resolved = os.path.realpath(lexical)
    except (OSError, ValueError):
        return False
    if not os.path.isabs(resolved) or not os.path.isfile(resolved):
        return False
    if os.path.splitext(resolved)[1].lower() not in _WINDOWS_EXECUTABLE_EXTENSIONS:
        return False
    if _binary_command_name(resolved) != manager:
        return False

    # Deliberately use only token-bound static manager roots here. The normal
    # trusted-prefix resolver also includes these query results and would
    # otherwise recurse while deciding whether npm/pnpm is safe to execute.
    for lexical_prefix in _windows_package_manager_static_roots(manager):
        lexical_prefix = os.path.abspath(lexical_prefix)
        if not _path_is_within(lexical, lexical_prefix):
            continue
        if not _windows_path_chain_has_no_reparse_points(lexical, lexical_prefix):
            continue
        try:
            prefix = os.path.realpath(lexical_prefix)
        except (OSError, ValueError):
            continue
        if not _path_is_within(resolved, prefix):
            continue
        if _windows_acl_chain_is_safe(resolved, prefix):
            return True
    return False


def _windows_path_chain_has_no_reparse_points(path: str, prefix: str) -> bool:
    """Reject links/junctions from *path* through the configured root."""

    current = os.path.abspath(path)
    prefix_key = _path_key(os.path.abspath(prefix))
    seen: set[str] = set()
    while current:
        key = _path_key(current)
        if key in seen:
            return False
        seen.add(key)
        try:
            stat_result = os.lstat(current)
        except OSError:
            return False
        if stat.S_ISLNK(stat_result.st_mode):
            return False
        if getattr(stat_result, "st_file_attributes", 0) & 0x400:
            return False
        if key == prefix_key:
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent
    return False


def _validated_windows_configured_bin_prefix(path: str) -> str:
    """Return a safe configured root or an empty refusal."""

    if os.name != "nt" or not path or not os.path.isabs(path):
        return ""
    try:
        lexical = os.path.abspath(path)
        if _is_filesystem_root(lexical) or not os.path.isdir(lexical):
            return ""
        if not _windows_path_chain_has_no_reparse_points(lexical, lexical):
            return ""
        resolved = os.path.realpath(lexical)
    except (OSError, ValueError):
        return ""
    if _is_filesystem_root(resolved) or not os.path.isdir(resolved):
        return ""
    if not _windows_acl_chain_is_safe(resolved, resolved):
        return ""
    return resolved


def _trusted_windows_configured_binary_path(binary_path: str, prefix: str) -> bool:
    """Validate a client below a manager-reported root before any launch."""

    validated_prefix = _validated_windows_configured_bin_prefix(prefix)
    if not validated_prefix:
        return False
    try:
        lexical_prefix = os.path.abspath(prefix)
        lexical = os.path.abspath(binary_path)
        if not _path_is_within(lexical, lexical_prefix):
            return False
        if not _windows_path_chain_has_no_reparse_points(lexical, lexical_prefix):
            return False
        resolved = os.path.realpath(lexical)
    except (OSError, ValueError):
        return False
    if not os.path.isabs(resolved) or not os.path.isfile(resolved):
        return False
    if os.path.splitext(resolved)[1].lower() not in _WINDOWS_EXECUTABLE_EXTENSIONS:
        return False
    if not _path_is_within(resolved, validated_prefix):
        return False
    return _windows_acl_chain_is_safe(resolved, validated_prefix)


def _configured_manager_prefix_from_output(output: bytes | str | None) -> str:
    """Parse one absolute manager prefix, rejecting ambiguous output."""

    if output is None or len(output) > 32_767:
        return ""
    decoded = _decode_version_probe_output(output)
    lines = [line.strip() for line in decoded.splitlines() if line.strip()]
    if len(lines) != 1:
        return ""
    raw = lines[0].strip('"')
    if not raw or "\x00" in raw or len(raw) > 32_767:
        return ""
    # npm/pnpm must report an already-absolute path. Expanding variables or a
    # tilde here would reintroduce inherited HOME/USERPROFILE as authority.
    if not os.path.isabs(raw):
        return ""
    absolute = os.path.abspath(raw)
    if _is_filesystem_root(absolute):
        return ""
    return absolute


def _run_probe(argv: list[str], *, timeout: float, **kwargs) -> subprocess.CompletedProcess:
    """Run one bounded probe; on Windows a timeout ends its whole process tree."""
    if os.name != "nt":
        return subprocess.run(argv, timeout=timeout, **kwargs)
    from defenseclaw.tui.windows_process import run_in_job

    return run_in_job(argv, timeout=timeout, **kwargs)


def _windows_manager_probe_environment(
    executable: str,
    folders: _WindowsPackageManagerFolders,
) -> dict[str, str]:
    """Build a minimal token-bound environment for a config-only query."""

    profile = folders.profile
    local = folders.local_app_data
    roaming = folders.roaming_app_data
    system_directory = folders.system_directory
    windows_root = ntpath.dirname(system_directory) if system_directory else ""
    drive, tail = ntpath.splitdrive(profile)
    path_entries = [
        os.path.dirname(executable),
        *_windows_package_manager_static_roots("npm", folders),
        system_directory,
        windows_root,
    ]
    path_value = ";".join(dict.fromkeys(path for path in path_entries if path))
    environment = {
        "NO_COLOR": "1",
        "FORCE_COLOR": "0",
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
        "PATH": path_value,
    }
    if profile:
        environment.update(
            {
                "HOME": profile,
                "USERPROFILE": profile,
                "NPM_CONFIG_USERCONFIG": os.path.join(profile, ".npmrc"),
            }
        )
        if drive:
            environment["HOMEDRIVE"] = drive
        if tail:
            environment["HOMEPATH"] = tail
    if local:
        environment.update(
            {
                "LOCALAPPDATA": local,
                "TEMP": os.path.join(local, "Temp"),
                "TMP": os.path.join(local, "Temp"),
            }
        )
    if roaming:
        environment["APPDATA"] = roaming
    if system_directory:
        environment["COMSPEC"] = os.path.join(system_directory, "cmd.exe")
    if windows_root:
        environment["SYSTEMROOT"] = windows_root
        environment["WINDIR"] = windows_root
    return environment


def _probe_windows_configured_package_manager_bin_prefixes() -> tuple[str, ...]:
    """Query trusted npm/pnpm user configuration for off-PATH bin roots."""

    if not _is_windows_host():
        return ()
    queries = {
        "npm": ("config", "get", "prefix", "--location=user"),
        "pnpm": ("config", "get", "global-bin-dir", "--location=user"),
    }
    folders = _windows_package_manager_folders()
    cwd = next(
        (path for path in (folders.profile, folders.local_app_data) if path and os.path.isdir(path)),
        "",
    )
    if not cwd:
        return ()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    prefixes: list[str] = []

    for manager, query in queries.items():
        for executable in _windows_package_manager_executable_candidates(manager):
            if not _trusted_windows_package_manager_path(manager, executable):
                continue
            try:
                # npm.cmd runs node.exe under cmd.exe: run_in_job ends both on
                # a timeout (rel-1-0-6:GAP-0059).
                result = _run_probe(
                    [executable, *query],
                    shell=False,
                    timeout=PACKAGE_MANAGER_CONFIG_TIMEOUT_SECONDS,
                    capture_output=True,
                    text=False,
                    stdin=subprocess.DEVNULL,
                    cwd=cwd,
                    env=_windows_manager_probe_environment(executable, folders),
                    creationflags=creationflags,
                    close_fds=True,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if result.returncode != 0:
                continue
            prefix = _configured_manager_prefix_from_output(result.stdout)
            prefix = _validated_windows_configured_bin_prefix(prefix)
            if prefix:
                prefixes.append(prefix)
                # PATH precedence selected this trusted manager.  Do not mix
                # configuration from a second installation of the same tool.
                break

    deduplicated: list[str] = []
    seen: set[str] = set()
    for prefix in prefixes:
        key = _path_key(prefix)
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(prefix)
    return tuple(deduplicated)


def _windows_manager_probe_signature() -> tuple[str, ...]:
    """Return a cache key that changes with manager/config identity."""

    folders = _windows_package_manager_folders()
    folder_identity = tuple(f"folder|{value}" for value in folders)
    config_candidates: set[str] = set()
    if folders.profile:
        config_candidates.add(os.path.join(folders.profile, ".npmrc"))
    for root in (folders.local_app_data, folders.roaming_app_data):
        if root:
            config_candidates.add(os.path.join(root, "pnpm", "config", "rc"))

    config_identity: list[str] = []
    for path in sorted(config_candidates, key=_path_key):
        path = os.path.abspath(path)
        try:
            stat_result = os.stat(path)
        except OSError:
            config_identity.append(f"{path}|missing")
        else:
            config_identity.append(f"{path}|{stat_result.st_mtime_ns}|{stat_result.st_size}")

    manager_identity: list[str] = []
    for manager in ("npm", "pnpm"):
        for path in _windows_package_manager_executable_candidates(manager):
            if not _trusted_windows_package_manager_path(manager, path):
                continue
            try:
                stat_result = os.stat(path)
            except OSError:
                manager_identity.append(f"{manager}|{path}|missing")
            else:
                manager_identity.append(f"{manager}|{path}|{stat_result.st_mtime_ns}|{stat_result.st_size}")
    return (*folder_identity, *config_identity, *manager_identity)


@lru_cache(maxsize=8)
def _cached_windows_configured_manager_prefixes(
    _signature: tuple[str, ...],
) -> tuple[str, ...]:
    return _probe_windows_configured_package_manager_bin_prefixes()


def _windows_configured_package_manager_bin_prefixes() -> tuple[str, ...]:
    """Return cached, configuration-derived roots without import-time I/O."""

    if not _is_windows_host():
        return ()
    return _cached_windows_configured_manager_prefixes(_windows_manager_probe_signature())


def _windows_default_trusted_bin_prefixes() -> tuple[str, ...]:
    """Return narrow, documented Windows CLI installation roots.

    Do not trust ``%LOCALAPPDATA%`` or ``%APPDATA%`` wholesale: either root can
    contain unrelated executables.  These candidates are limited to the
    connector and package-manager bin directories used by supported Windows
    installers.  Admission still requires the real ACL checks below.
    """
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    roaming_app_data = os.environ.get("APPDATA", "")
    system_root = os.environ.get("SYSTEMROOT", "") or os.environ.get("WINDIR", "")
    home = os.path.expanduser("~")
    program_roots = tuple(
        path
        for path in (
            os.environ.get("ProgramFiles", ""),
            os.environ.get("ProgramFiles(x86)", ""),
        )
        if path
    )

    candidates: list[str] = []
    # A packaged subprocess may redirect LOCALAPPDATA for isolated state, but
    # the installed desktop CLI remains under the current token's Known Folder.
    # Keep these product roots narrow; executable admission still checks ACLs.
    for codex_local_app_data in _windows_current_user_local_app_data_roots():
        candidates.extend(
            (
                os.path.join(codex_local_app_data, "Programs", "OpenAI", "Codex", "bin"),
                os.path.join(codex_local_app_data, "OpenAI", "Codex", "bin"),
                os.path.join(codex_local_app_data, "OpenAI", "Codex", "runtimes"),
                # Cursor's official native PowerShell installer writes the
                # agent CLI and its agent/cursor-agent aliases directly here.
                # Use the token-bound Known Folder root, never an ambient
                # LOCALAPPDATA override, and retain the ACL-chain admission
                # checks applied to every built-in prefix.
                os.path.join(codex_local_app_data, "cursor-agent"),
                # Google's Windows installer writes the Antigravity CLI only
                # to this token-bound product directory and verifies its
                # updater-manifest SHA-512 before publication.
                os.path.join(codex_local_app_data, "agy", "bin"),
                # Devin Local installs its canonical CLI at one exact
                # token-bound product path. Native Setup performs signer
                # admission; passive Python discovery only trusts this
                # bounded path and the existing ACL-chain checks.
                os.path.join(codex_local_app_data, "devin", "cli", "bin"),
                os.path.join(codex_local_app_data, "Kiro-Cli"),
                # Hermes' official Windows updater owns this exact venv. Bind
                # discovery to the current token's Known Folder instead of an
                # inherited LOCALAPPDATA value or a coexisting legacy home.
                os.path.join(
                    codex_local_app_data,
                    "hermes",
                    "hermes-agent",
                    "venv",
                    "Scripts",
                ),
            )
        )
    if local_app_data:
        candidates.extend(
            (
                # Hermes/uv installs the native uvx.exe launcher here. Keep
                # the prefix product-specific; never trust all LOCALAPPDATA.
                os.path.join(local_app_data, "hermes", "bin"),
                os.path.join(local_app_data, "Programs", "cursor", "resources", "app", "bin"),
                os.path.join(local_app_data, "Microsoft", "WinGet", "Links"),
            )
        )
    candidates.extend(
        _windows_package_manager_bin_prefixes(
            local_app_data=local_app_data,
            roaming_app_data=roaming_app_data,
            home=home,
        )
    )
    if home:
        candidates.extend(
            (
                os.path.join(home, ".local", "bin"),
                os.path.join(home, ".opencode", "bin"),
                os.path.join(home, "scoop", "shims"),
            )
        )
    for root in program_roots:
        candidates.extend(
            (
                # The official Node.js MSI installs npx.cmd beside node.exe.
                # MCP scanning resolves only that exact wrapper and still
                # applies the owner/DACL chain checks below.
                os.path.join(root, "nodejs"),
                os.path.join(root, "OpenAI", "Codex", "bin"),
                os.path.join(root, "cursor", "resources", "app", "bin"),
            )
        )
    if system_root:
        # npx.cmd requires the native command processor because CreateProcess
        # cannot execute a batch wrapper as an image. Trust only System32 and
        # retain the same owner/DACL checks as every other executable prefix.
        candidates.append(os.path.join(system_root, "System32"))
    return tuple(candidates)


_TRUSTED_BIN_PREFIXES_DEFAULT: tuple[str, ...] = (
    _windows_default_trusted_bin_prefixes() if os.name == "nt" else _TRUSTED_BIN_PREFIXES_DEFAULT_POSIX
)


def _builtin_trusted_bin_prefixes() -> tuple[str, ...]:
    """Resolve identity-dependent Windows defaults at point of use."""
    if os.name == "nt":
        return _windows_default_trusted_bin_prefixes()
    return _TRUSTED_BIN_PREFIXES_DEFAULT_POSIX


_WINDOWS_EXECUTABLE_EXTENSIONS = frozenset({".com", ".exe", ".bat", ".cmd"})

DISCOVERY_PRECEDENCE: tuple[str, ...] = (
    "codex",
    "claudecode",
    "openclaw",
    "zeptoclaw",
    "hermes",
    "cursor",
    "devin",
    "copilot",
    "antigravity",
    "opencode",
    "amp",
    "kiro",
)

DISCOVERABLE_CONNECTORS: tuple[str, ...] = tuple(KNOWN_CONNECTORS)


@dataclass
class AgentSignal:
    name: str
    installed: bool
    config_path: str
    binary_path: str
    version: str
    error: str
    configured: bool = False
    active: bool = False
    mode: str = ""
    # Candidates ahead of binary_path that the version probe passed over. A
    # later scan that does not probe carries the version only while exactly
    # these are still ahead of it, so a newly preferred binary is not
    # reported at the old one's version.
    skipped_binaries: tuple[str, ...] = ()
    kiro_cli_version: str = ""
    kiro_ide_version: str = ""
    #: Every Kiro install the probe found (connector_contracts.assess_kiro):
    #: ``{"kind": "cli"|"ide", "version": ..., "unread": ..., "path": ...}``.
    #: ``version`` is empty and ``unread`` says why when the probe failed.
    kiro_forms: list[dict[str, str]] = field(default_factory=list)
    #: Claude Code only: SOURCE_CLI or SOURCE_CLAUDE_DESKTOP for the
    #: installation ``binary_path`` names; "" when none was found.
    source: str = ""
    #: When the version above was read (RFC 3339, microseconds): after the
    #: probe that returned it, or the time a kept version was first read.
    #: Two scans that overlap are ordered by this, not by when each started;
    #: "" means the scan time stands for it (GAP-0752).
    observed_at: str = ""
    #: Which executable ``version`` was read from (:func:`_executable_identity`,
    #: taken before the probe and checked after it); [] when it is not known.
    #: The cache keeps a version only while the file at ``binary_path`` is still
    #: that executable (GAP-0752).
    identity: list[Any] = field(default_factory=list)


#: The most Kiro forms one signal records.
_KIRO_FORMS_MAX = 16


def _kiro_forms_from_cache(raw: Any) -> list[dict[str, str]]:
    """Validated ``kiro_forms`` from a cache entry (bounded, strings only)."""

    if not isinstance(raw, list):
        return []
    forms: list[dict[str, str]] = []
    for item in raw[:_KIRO_FORMS_MAX]:
        if not isinstance(item, dict) or item.get("kind") not in ("cli", "ide"):
            continue
        forms.append({key: str(item.get(key) or "")[:512] for key in ("kind", "version", "unread", "path")})
    return forms


@dataclass
class AgentDiscovery:
    scanned_at: str
    agents: dict[str, AgentSignal]
    cache_hit: bool


class _AgentSpec(NamedTuple):
    config_candidates: tuple[str, ...]
    binary_name: str
    version_args: tuple[str, ...]
    binary_names: tuple[str, ...] = ()
    windows_binary_names: tuple[str, ...] = ()
    macos_bundle_binaries: tuple[str, ...] = ()


_CODEX_DESKTOP_CLI = "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
_CODEX_DESKTOP_REQUIREMENT = (
    'anchor apple generic'
    ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
    ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
    ' and certificate leaf[subject.OU] = "2DC432GLL2" and identifier "codex"'
)


_SPECS: dict[str, _AgentSpec] = {
    "codex": _AgentSpec(
        ("~/.codex/config.toml",),
        "codex",
        ("--version",),
        macos_bundle_binaries=(f"Codex.app/{_CODEX_DESKTOP_CLI}", f"ChatGPT.app/{_CODEX_DESKTOP_CLI}"),
    ),
    "claudecode": _AgentSpec(
        (
            "~/.claude/settings.json",
            "~/.claude.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
        ),
        "claude",
        ("--version",),
    ),
    "openclaw": _AgentSpec(("~/.openclaw/openclaw.json",), "openclaw", ("--version",)),
    "zeptoclaw": _AgentSpec(("~/.zeptoclaw/config.json",), "zeptoclaw", ("--version",)),
    # Hermes' path is resolved dynamically in _scan_agent so HERMES_HOME and
    # the native Windows %LOCALAPPDATA% default are honored.
    "hermes": _AgentSpec((), "hermes", ("--version",)),
    "cursor": _AgentSpec(
        ("~/.cursor/hooks.json", "~/.cursor/mcp.json"),
        "agent",
        ("--version",),
        ("cursor", "agent", "cursor-agent"),
        ("agent", "cursor-agent"),
        ("Cursor.app/Contents/Resources/app/bin/cursor",),
    ),
    # Devin configuration candidates are resolved dynamically so native
    # Windows uses %APPDATA% while macOS/Linux use ~/.config/devin.
    "devin": _AgentSpec((), "devin", ("--version",)),
    "copilot": _AgentSpec(
        (
            # GAP-1481: the user-level hooks file DefenseClaw writes.
            "~/.copilot/hooks/defenseclaw.json",
            "~/.copilot/mcp-config.json",
            ".github/hooks/defenseclaw.json",
            ".github/mcp.json",
            ".mcp.json",
        ),
        "copilot",
        ("--version",),
    ),
    "antigravity": _AgentSpec(
        # The documented global hooks file is configuration evidence, but
        # configuration alone never proves an installed official client.
        (
            "~/.gemini/config/hooks.json",
            "~/.gemini/antigravity-cli/hooks.json",
        ),
        "agy",
        ("--version",),
    ),
    "opencode": _AgentSpec(
        # opencode auto-loads plugins from ~/.config/opencode/plugins/;
        # DefenseClaw installs its bridge there. opencode.json / the
        # documented JSON/JSONC files are also signals the agent is present.
        # Bare config directories are deliberately not evidence.
        (
            "~/.config/opencode/plugins/defenseclaw.js",
            "~/.config/opencode/opencode.json",
            "~/.config/opencode/opencode.jsonc",
            "~/.config/opencode/tui.json",
            "~/.config/opencode/tui.jsonc",
            "opencode.json",
            "opencode.jsonc",
            ".opencode/plugins/defenseclaw.js",
        ),
        "opencode",
        ("--version",),
        binary_names=("opencode", "opencode2"),
    ),
    "amp": _AgentSpec(
        (
            "~/.config/amp/plugins/defenseclaw.ts",
            "~/.config/amp/settings.json",
            "~/.config/amp/settings.jsonc",
            ".amp/plugins/defenseclaw.ts",
            ".amp/settings.json",
            ".amp/settings.jsonc",
        ),
        "amp",
        ("--version",),
    ),
    "kiro": _AgentSpec(
        (
            "~/.kiro/settings/cli.json",
            "~/.kiro/settings/mcp.json",
            ".kiro/settings/mcp.json",
        ),
        "kiro-cli",
        ("--version",),
        # IDE and CLI share `.kiro/hooks`; show one connector for either binary.
        ("kiro-cli", "kiro"),
        ("kiro-cli", "kiro"),
        (
            "Kiro.app/Contents/Resources/app/bin/kiro",
            "Kiro CLI.app/Contents/MacOS/kiro-cli",
        ),
    ),
}


_FRESH_SCANS: ContextVar[dict[tuple, AgentDiscovery] | None] = ContextVar("_FRESH_SCANS", default=None)
_PROBE_ONLY: ContextVar[frozenset[str] | None] = ContextVar("_PROBE_ONLY", default=None)


def _configured_probe_names(data_dir: str | os.PathLike[str] | None) -> frozenset[str]:
    """Avoid starting unrelated agent CLIs during passive discovery."""
    try:
        path = config_path_for_data_dir(data_dir)
        with open(path, "rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            return frozenset()
        from defenseclaw.sandbox_keys import checked_safe_load

        document = checked_safe_load(raw) or {}
        guardrail = document.get("guardrail", {})
        connectors = guardrail.get("connectors", {})
        names = {
            _normalize_connector(str(name)) for name, entry in connectors.items()
            if not (isinstance(entry, dict) and entry.get("enabled") is False)
        } if isinstance(connectors, dict) else set()
        if guardrail.get("enabled"):
            # Config.active_connector precedence: guardrail.connector, then
            # claw.mode. A 0.8.x single-connector config names its connector
            # only in claw.mode, and a targeted setup scan must still probe
            # it before it replaces that peer's cached version.
            claw = document.get("claw", {})
            for primary in (guardrail.get("connector"), claw.get("mode") if isinstance(claw, dict) else None):
                if isinstance(primary, str) and primary.strip():
                    names.add(_normalize_connector(primary.strip()))
                    break
        return frozenset(names)
    except (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError):
        return frozenset()


def restrict_probes(connectors: list[str]) -> Any:
    """Limit version probes to ``connectors`` and configured peers.

    ``init --connector copilot`` ran every installed agent CLI as a version
    probe, and those CLIs wrote their own config and cache folders
    (~/.codex, ~/.cursor, ~/.config/opencode, ...) into the home of a user
    who never started them (GAP-0901). Configured active peers must also be
    checked before a setup scan replaces the gateway's version cache; an
    unchanged peer keeps its recent version and a changed peer is probed. Other
    agents are still found by binary and config path; their version is the
    last one observed for the same unchanged binary, else unknown. Returns
    the token for :func:`end_probe_restriction`.
    """
    return _PROBE_ONLY.set(frozenset(connectors))


def end_probe_restriction(token: Any) -> None:
    _PROBE_ONLY.reset(token)


def discover_with_probes(connectors: list[str], **kwargs: Any) -> AgentDiscovery:
    """Probe selected connectors and configured peers without reusable versions."""
    token = restrict_probes(connectors)
    try:
        return discover_agents(**kwargs)
    finally:
        end_probe_restriction(token)


#: What an agent CLI's ``--version`` creates in a home that never ran it
#: ("~" is the home, "$XDG_*" the XDG base folder) (GAP-0901).
_PROBE_STATE_PATHS: dict[str, tuple[str, ...]] = {
    "codex": ("~/.codex",),
    "cursor": (
        "~/.cursor", "~/.cursor/cli-config.json", "$XDG_CACHE_HOME/cursor-compile-cache",
        "/var/tmp/cursor-agent-logs-{uid}",
    ),
    "opencode": (
        "$XDG_CONFIG_HOME/opencode",
        "$XDG_DATA_HOME/opencode",
        "$XDG_STATE_HOME/opencode",
        "$XDG_CACHE_HOME/opencode",
    ),
    "amp": ("$XDG_CACHE_HOME/amp",),
    "copilot": ("$XDG_CACHE_HOME/copilot",),
}
_XDG_DEFAULTS = {
    "XDG_CONFIG_HOME": ".config",
    "XDG_CACHE_HOME": ".cache",
    "XDG_DATA_HOME": ".local/share",
    "XDG_STATE_HOME": ".local/state",
}
#: The record of what version probes created; uninstall removes each entry
#: that is still exactly as the probe left it.
PROBE_STATE_RECORD = "probe-created-paths.json"
PROBE_STATE_MAX_ENTRIES = 2000
_PROBE_STATE_LOCK = threading.Lock()


def _probe_state_paths(name: str) -> list[str]:
    home = os.path.expanduser("~")
    out = []
    for raw in _PROBE_STATE_PATHS.get(name, ()):
        if raw.startswith("/") and os.name != "nt":
            out.append(raw.format(uid=os.getuid()))
        elif raw.startswith("$"):
            var, _, rest = raw[1:].partition("/")
            base = os.environ.get(var) or os.path.join(home, _XDG_DEFAULTS[var])
            out.append(os.path.join(base, rest))
        else:
            out.append(os.path.join(home, raw[2:]))
    return out


def probe_state_fingerprint(path: str) -> str | None:
    """A digest of ``path`` and everything below it (names, types, sizes and
    modification times, links not followed), or None when it is missing or
    too large to compare."""
    entries: list[str] = []
    try:
        info = os.lstat(path)
    except OSError:
        return None
    entries.append(f".|{stat.S_IFMT(info.st_mode)}|{info.st_size}|{info.st_mtime_ns}")
    if stat.S_ISDIR(info.st_mode):
        for root, dirs, files in os.walk(path, followlinks=False):
            for entry in sorted(dirs + files):
                full = os.path.join(root, entry)
                try:
                    st = os.lstat(full)
                except OSError:
                    return None
                rel = os.path.relpath(full, path)
                entries.append(f"{rel}|{stat.S_IFMT(st.st_mode)}|{st.st_size}|{st.st_mtime_ns}")
                if len(entries) > PROBE_STATE_MAX_ENTRIES:
                    return None
    return hashlib.sha256("\n".join(entries).encode("utf-8", "surrogateescape")).hexdigest()


def _missing_probe_state(name: str) -> tuple[list[str], list[str]]:
    """The agent's probe state paths missing now, and their missing parent
    folders below the home folder."""
    if os.name == "nt":
        return [], []
    home = os.path.abspath(os.path.expanduser("~"))
    paths: list[str] = []
    parents: list[str] = []
    for path in _probe_state_paths(name):
        if os.path.lexists(path):
            continue
        paths.append(path)
        parent = os.path.dirname(path)
        while parent != home and parent.startswith(home + os.sep) and not os.path.lexists(parent):
            if parent not in parents:
                parents.append(parent)
            parent = os.path.dirname(parent)
    return paths, parents


def _record_probe_state(
    missing: tuple[list[str], list[str]],
    *,
    data_dir: str | os.PathLike[str] | None,
) -> None:
    """Add to :data:`PROBE_STATE_RECORD` what a probe created of ``missing``."""
    paths, parents = missing
    created: dict[str, str] = {}
    for path in paths:
        if any(path.startswith(done + os.sep) for done in created):
            continue
        fingerprint = probe_state_fingerprint(path)
        if fingerprint is not None:
            created[path] = fingerprint
    if not created:
        return
    dirs = [d for d in parents if os.path.isdir(d) and not os.path.islink(d)]
    target_dir = Path(data_dir) if data_dir else default_data_path()
    if not target_dir.is_dir():
        return
    record = target_dir / PROBE_STATE_RECORD
    with _PROBE_STATE_LOCK:
        try:
            with open(record, encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, ValueError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        known = payload.get("paths") if isinstance(payload.get("paths"), dict) else {}
        known.update(created)
        known_dirs = payload.get("dirs") if isinstance(payload.get("dirs"), list) else []
        payload = {"paths": known, "dirs": sorted(set(known_dirs) | set(dirs))}
        try:
            tmp = record.with_name(record.name + ".tmp")
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.replace(tmp, record)
        except OSError:
            pass


@contextmanager
def share_fresh_scans() -> Iterator[None]:
    """Let the fresh scans of one command reuse its first full scan.

    Setup's version gate asks for a fresh scan per connector, so a guided
    init with many connectors probed every agent once per connector and sat
    silent for a minute. The memo is keyed by the config's trust settings,
    so trusting another binary prefix still scans again.
    """
    token = _FRESH_SCANS.set({})
    try:
        yield
    finally:
        _FRESH_SCANS.reset(token)


def discover_agents(
    *,
    use_cache: bool = True,
    refresh: bool = False,
    data_dir: str | os.PathLike[str] | None = None,
    persist_cache: bool = True,
    reuse_shared: bool = True,
) -> AgentDiscovery:
    """Return cached or freshly scanned local agent install signals.

    ``reuse_shared=False`` reads the agents again even inside
    :func:`share_fresh_scans`, and the new scan replaces the shared one: the
    retry of a version probe that failed must not get the failed scan back.

    ``persist_cache=False`` is for a caller that needs a fresh, read-only
    admission decision for one connector.  The returned scan still covers the
    complete connector catalog, but it cannot replace unrelated version
    evidence that a subsequent gateway restart uses to refresh existing hook
    contract locks.
    """
    if use_cache and not refresh:
        cached = _read_cache(data_dir=data_dir)
        if cached is not None:
            # Binary and version probes are what the cache saves; config
            # files are re-checked so Configured/Config match the disk.
            for agent_name, signal in cached.agents.items():
                signal.config_path = _agent_config_path(agent_name, include_workspace_config=False)
                signal.configured = bool(signal.config_path)
            if _configured_agent_evidence_is_stale(cached, data_dir):
                # A configured connector the cache never probed, or whose
                # executable changed since the scan, is read again now instead
                # of reporting the old (or no) version for up to a day. The new
                # scan carries its own time, so this happens once per change.
                return discover_agents(use_cache=False, refresh=True, data_dir=data_dir, persist_cache=persist_cache)
            return cached

    scanned_at = _format_rfc3339(_now_utc())
    require_trusted, _prefixes = _ai_discovery_trust_config(data_dir)
    # A restricted scan checks every connector the config enrolls: the gateway
    # reads each one's version from this cache when setup restarts it, so an
    # enrolled agent that updated itself since the last scan must be probed
    # rather than returned unversioned (GAP-0547).
    restricted = _PROBE_ONLY.get()
    probe_only = _configured_probe_names(data_dir) | (restricted or frozenset())
    # A setup of one connector also re-ran the CLI of every enrolled peer (a
    # node CLI takes about 0.3 s on macOS), so `setup claude-code` with six
    # connectors took 1.1 s instead of 0.76 s (rel-1-0-6:GAP-0491). A peer
    # whose binary has not changed since the last scan keeps that scan's
    # version instead; one that changed is probed as before (GAP-0547).
    unchanged_peers = (
        _peers_with_unchanged_binaries(probe_only - restricted, data_dir, require_trusted)
        if restricted is not None
        else frozenset()
    )
    shared = _FRESH_SCANS.get()
    shared_key = (
        str(config_path_for_data_dir(data_dir)),
        require_trusted,
        tuple(_prefixes),
        tuple(sorted(probe_only)),
    )
    if reuse_shared and shared is not None and shared_key in shared:
        reused = shared[shared_key]
        if persist_cache:
            _write_cache(reused, data_dir=data_dir)
        return reused
    # Prime manager-derived Windows roots before worker threads request the
    # trusted-prefix set. functools.lru_cache does not coalesce concurrent
    # misses, so warming here prevents duplicate npm/pnpm subprocesses.
    if _is_windows_host():
        _windows_configured_package_manager_bin_prefixes()
    with ThreadPoolExecutor(max_workers=4) as pool:
        signals = list(
            pool.map(
                lambda name: _scan_agent(
                    name,
                    data_dir=data_dir,
                    require_trusted_binary_paths=require_trusted,
                    include_workspace_config=False,
                    probe=name in probe_only and name not in unchanged_peers,
                ),
                DISCOVERABLE_CONNECTORS,
            )
        )
    agents = {signal.name: signal for signal in signals}
    _keep_versions_of_slow_unchanged_agents(
        agents, data_dir=data_dir, require_trusted_binary_paths=require_trusted
    )
    # A peer whose last version could not be kept after all (another binary
    # is first on PATH now, say) is probed, so no enrolled agent ends up
    # unversioned because it was skipped.
    unkept = [name for name in DISCOVERABLE_CONNECTORS if name in unchanged_peers and not agents[name].version]
    if unkept:
        with ThreadPoolExecutor(max_workers=4) as pool:
            for signal in pool.map(
                lambda name: _scan_agent(
                    name,
                    data_dir=data_dir,
                    require_trusted_binary_paths=require_trusted,
                    include_workspace_config=False,
                ),
                unkept,
            ):
                agents[signal.name] = signal
        _keep_versions_of_slow_unchanged_agents(
            agents, data_dir=data_dir, require_trusted_binary_paths=require_trusted
        )
    discovery = AgentDiscovery(scanned_at=scanned_at, agents=agents, cache_hit=False)
    if shared is not None:
        shared[shared_key] = discovery
    # Cache persistence is deliberately best-effort: the freshly computed
    # discovery result is authoritative and must still be returned when the
    # optional acceleration cache cannot be protected or written.
    if persist_cache:
        _write_cache(discovery, data_dir=data_dir)
    # The caller gets what the cache got: a reading of an executable replaced
    # since its probe is dropped here too, in place, so a shared copy agrees.
    discovery.agents = {name: _current_signal(signal) for name, signal in discovery.agents.items()}
    return discovery


def _configured_agent_evidence_is_stale(cached: AgentDiscovery, data_dir: str | os.PathLike[str] | None) -> bool:
    """Whether a configured connector cached record needs a version probe.

    That is an installed agent the scan never ran (``VERSION_NOT_PROBED``: it
    was not set up when the scan ran, as on a fresh account after ``init``),
    or one whose selection changed since the scan: the executable, a link or
    folder on its way was written, replaced or re-linked at or after the scan
    (:func:`_resolves_unchanged_since`), or the launch order now offers a
    different executable ahead of it (:func:`_unchanged_candidates_ahead`).
    Agents nobody set up are never run (GAP-0901); an agent whose probe
    already failed for another reason is left to ``agent discover --refresh``,
    so a broken CLI is not run on every call. Kiro, which has several forms,
    is judged like the rest by the executable its version was read from (an
    entry that records none is read again); only the launch-order check is
    skipped, as the forms are not ordered candidates of one selection.
    """
    configured = _configured_probe_names(data_dir)
    if not configured or _PROBE_ONLY.get() is not None:
        return False
    scanned = _parse_rfc3339(cached.scanned_at)
    if scanned is None:
        return False
    since = scanned.timestamp()
    for name in configured:
        signal = cached.agents.get(name)
        if signal is None or not signal.installed or not signal.binary_path:
            continue
        if not signal.version:
            if signal.error == VERSION_NOT_PROBED:
                return True
            continue
        if not os.path.isabs(signal.binary_path) or not _resolves_unchanged_since(signal.binary_path, since, data_dir):
            return True
        if _executable_replaced_since_read(signal.binary_path, signal.identity):
            return True
        if name == "kiro":
            continue
        recorded = {"skipped_binaries": list(signal.skipped_binaries)}
        if _unchanged_candidates_ahead(name, signal.binary_path, recorded, since, data_dir) is None:
            return True
    return False


def _keep_versions_of_slow_unchanged_agents(
    agents: dict[str, AgentSignal],
    *,
    data_dir: str | os.PathLike[str] | None = None,
    require_trusted_binary_paths: bool = False,
) -> None:
    """Keep the last observed version of a CLI whose probe only timed out
    or was not run (:func:`restrict_probes`), whose launcher could not start
    because its interpreter is not on this PATH (exit 127, Linux and macOS,
    GAP-2384), or whose binary this scan did not find at all while the
    binary the last scan probed is still there, unchanged (GAP-0231).

    A per-user upgrade run without ``node`` on PATH (cron, a non-login sudo
    shell) read Codex's version as empty, so the upgraded gateway refused
    Codex in action mode and the installer restored the previous install
    with its gateway stopped. The version is kept only for the same binary
    path whose file is unchanged since the scan that read it.

    Setup rescans every agent and republishes this cache, and the gateway
    reads each peer's version from it when it restarts. On a busy host one
    slow ``--version`` used to erase a version seen minutes earlier, so action
    mode refused that peer and setup of an unrelated connector failed to
    converge (RHEL-U3-13). The old version is kept only for the same binary
    path, and only if that file has not changed since the earlier scan.

    The upgrade refreshes discovery before the gateway starts. Run from an
    environment whose PATH lacks the agents' folder (an MDM or ``sudo -u``
    run, a service manager), the refresh found no binary and replaced the
    versions the last scan recorded, so the upgraded gateway refused every
    action-mode connector as "agent version not probed" (GAP-0231). A binary
    this scan did not find keeps its version when the file the last scan
    probed still exists, is unchanged since that scan and (when discovery
    requires it) is under a trusted prefix; an agent that was removed has
    no file there and is reported as not installed. Windows keeps its
    protected selection rules.

    An agent that is not probed is reported at its first binary candidate;
    the last scan may have probed a later one (``cursor`` before ``agent``,
    GAP-0002). That still counts as the same selection only while the
    candidates ahead of it are exactly the ones that probe passed over and
    are unchanged since; a new or changed one ahead could answer, so the
    agent stays unversioned until probed. A binary outside the trusted
    prefixes (when discovery requires them) never keeps a version. An
    installed agent that was never probed has no version to keep; it keeps
    its binary path, so an upgrade run without the agents on PATH does not
    report it as not installed (rel-1-0-3 GAP-0277).
    """
    not_found = not _is_windows_host()
    slow = [
        signal
        for signal in agents.values()
        if not signal.version
        and (
            (
                signal.binary_path
                and (
                    VERSION_PROBE_TIMED_OUT in (signal.error or "")
                    or signal.error == VERSION_NOT_PROBED
                    or (not_found and VERSION_PROBE_INTERPRETER_MISSING in (signal.error or ""))
                )
            )
            or (not_found and not signal.binary_path and not signal.error)
        )
    ]
    if not slow:
        return
    try:
        with open(_cache_path(data_dir=data_dir), encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception:
        return
    # Only an entry that names the executable it was read from can be kept
    # (a cache from a release before executable identities has none, and is
    # read again instead). A fresh scan still owns the result.
    if not isinstance(payload, dict) or payload.get("version") != CACHE_SCHEMA_VERSION:
        return
    previous_scan = _parse_rfc3339(str(payload.get("scanned_at") or ""))
    previous_agents = payload.get("agents")
    if previous_scan is None or not isinstance(previous_agents, dict):
        return
    for signal in slow:
        previous = previous_agents.get(signal.name)
        if not isinstance(previous, dict):
            continue
        version = str(previous.get("version") or "")
        previous_binary = str(previous.get("binary_path") or "")
        if not previous_binary:
            continue
        if require_trusted_binary_paths and not _is_trusted_binary_path(previous_binary, data_dir=data_dir):
            continue
        skipped = signal.skipped_binaries
        if not signal.binary_path:
            if not os.path.isfile(previous_binary):
                continue
            skipped = _recorded_skipped_binaries(previous)
        elif previous_binary != signal.binary_path:
            if signal.error != VERSION_NOT_PROBED:
                continue
            ahead = _unchanged_candidates_ahead(
                signal.name, previous_binary, previous, previous_scan.timestamp(), data_dir
            )
            if ahead is None:
                continue
            skipped = ahead
        if not version:
            never_probed = previous.get("installed") is True and previous.get("error") == VERSION_NOT_PROBED
            if not signal.binary_path and never_probed:
                signal.binary_path = previous_binary
                signal.error = VERSION_NOT_PROBED
                signal.installed = True
            continue
        # The same judgement every other reader of a cached version makes: the
        # file must still be the one that answered, by its identity. An entry
        # that records none (written before identities) keeps nothing, and a
        # probe that timed out on a replaced file keeps nothing.
        recorded_identity = _recorded_identity(previous)
        if _executable_replaced_since_read(previous_binary, recorded_identity):
            continue
        signal.binary_path = previous_binary
        signal.version = version
        signal.identity = recorded_identity
        # The kept version was read when the last scan read it, not now.
        signal.observed_at = str(previous.get("observed_at") or payload.get("scanned_at") or "")
        if signal.name == "kiro":
            signal.kiro_cli_version = str(previous.get("kiro_cli_version") or "")
            signal.kiro_ide_version = str(previous.get("kiro_ide_version") or "")
            # The forms of the scan whose version is kept.
            signal.kiro_forms = _kiro_forms_from_cache(previous.get("kiro_forms"))
        signal.error = ""
        signal.installed = True
        signal.skipped_binaries = skipped


def _peers_with_unchanged_binaries(
    names: frozenset[str],
    data_dir: str | os.PathLike[str] | None,
    require_trusted_binary_paths: bool,
) -> frozenset[str]:
    """Enrolled peers whose binary the last scan (within the cache TTL)
    versioned and that has not changed since that scan.

    Not on Windows (its protected selection rules always probe) and never for
    Kiro (several CLI and IDE forms). Anything unreadable counts as changed.
    """
    if not names or _is_windows_host():
        return frozenset()
    try:
        with open(_cache_path(data_dir=data_dir), encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception:
        return frozenset()
    if not isinstance(payload, dict) or payload.get("version") != CACHE_SCHEMA_VERSION:
        return frozenset()
    previous_scan = _parse_rfc3339(str(payload.get("scanned_at") or ""))
    previous_agents = payload.get("agents")
    if previous_scan is None or not isinstance(previous_agents, dict):
        return frozenset()
    if not timedelta(0) <= _now_utc() - previous_scan <= timedelta(seconds=CACHE_TTL_SECONDS):
        return frozenset()
    unchanged = set()
    for name in names - {"kiro"}:
        previous = previous_agents.get(name)
        if not isinstance(previous, dict) or not previous.get("version") or previous.get("error"):
            continue
        binary = str(previous.get("binary_path") or "")
        if not binary or not os.path.isabs(binary):
            continue
        if require_trusted_binary_paths and not _is_trusted_binary_path(binary, data_dir=data_dir):
            continue
        if not _executable_replaced_since_read(binary, _recorded_identity(previous)):
            unchanged.add(name)
    return frozenset(unchanged)


def _resolves_unchanged_since(
    path: str,
    since: float,
    data_dir: str | os.PathLike[str] | None = None,
) -> bool:
    """Whether *path* resolves to a regular file through links and folders
    none of which, nor the file, changed (mtime or ctime) at or after *since*.

    Every link on the way counts, also a link in a parent folder: switching a
    ``current`` link to another version folder, or installing a new version
    over the old one, makes the agent changed. So does every folder on the
    resolved path, not only the one holding the file: replacing a higher
    folder with a ready-made one rebinds the whole tree below it while the
    file and its own folder keep their old times, and the move changes that
    folder ctime and its parent mtime. A folder that changed for another
    reason only costs one new probe. The DefenseClaw data
    folder and the folders above it are left out (the home folder changes
    whenever a file is saved in it, the data folder whenever the cache is
    written): replacing one of them replaces the cache being read as well.
    ctime cannot be set back.
    """
    drive, rest = os.path.splitdrive(path.replace(os.altsep, os.sep) if os.altsep else path)
    pending = [part for part in reversed(rest.split(os.sep)) if part]
    resolved = drive + os.sep
    chain = [resolved]
    links = 0
    while pending:
        part = pending.pop()
        if part == ".":
            continue
        if part == "..":
            resolved = os.path.dirname(resolved)
            chain.append(resolved)
            continue
        candidate = os.path.join(resolved, part)
        try:
            info = os.lstat(candidate)
        except OSError:
            return False
        if not stat.S_ISLNK(info.st_mode):
            resolved = candidate
            chain.append(resolved)
            continue
        links += 1
        if links > 40 or max(info.st_mtime, info.st_ctime) >= since:
            return False
        try:
            target = os.readlink(candidate)
        except OSError:
            return False
        target_drive, target_rest = os.path.splitdrive(target)
        if os.path.isabs(target):
            resolved = (target_drive or drive) + os.sep
        pending.extend(part for part in reversed(target_rest.split(os.sep)) if part)
    holders = _data_dir_holders(data_dir)
    always = {resolved, os.path.dirname(resolved)}
    for checked in dict.fromkeys(chain):
        normalized = os.path.normcase(checked)
        if normalized.startswith("\\\\?\\"):
            normalized = normalized[4:]
        if checked not in always and normalized in holders:
            continue
        try:
            info = os.lstat(checked)
        except OSError:
            return False
        changed = _changed_at(checked, info)
        if changed is None or max(info.st_mtime, changed) >= since:
            return False
    try:
        return stat.S_ISREG(os.lstat(resolved).st_mode)
    except OSError:
        return False


def _changed_at(path: str, info: os.stat_result) -> float | None:
    """When the file or folder at *path* last changed, in Unix seconds: ``st_ctime``
    where that is the change time. On Windows it is the creation time, which a
    rename leaves alone, so a folder swapped for a ready-made one would look
    untouched; the NTFS change time (:func:`_windows_change_time`) moves with the
    rename. When Windows gives none, nothing proves the path unchanged and None
    is returned (the creation time is no stand-in). A link is made new when it is
    retargeted, so its creation time says."""
    if _is_windows_host() and not stat.S_ISLNK(info.st_mode):
        ticks = _windows_change_time(path)
        if ticks is None:
            return None
        return max(info.st_ctime, (ticks - _WINDOWS_TICKS_AT_UNIX_EPOCH) / 10_000_000)
    return info.st_ctime


def _data_dir_holders(data_dir: str | os.PathLike[str] | None) -> frozenset[str]:
    """The DefenseClaw data folder and the folders above it, as written and resolved."""
    target = Path(data_dir) if data_dir else default_data_path()
    holders: set[str] = set()
    for form in (os.path.abspath(target), os.path.realpath(target)):
        holders.add(os.path.normcase(form))
        holders.update(os.path.normcase(str(parent)) for parent in Path(form).parents)
    return frozenset(holders)


def _executable_identity(path: str) -> list[Any]:
    """Which file *path* is right now: where it resolves, its size, its
    modification time, its file id and its change time; [] when it is not a
    regular file, or when the host is Windows and gives no change time (nothing
    then tells one write of the file from the next, so no reading is an identity).

    Two readings that name the same file have the same identity, and a file
    replaced (even by one of the same size and time), or a link moved to
    another file, does not. The change time moves with every write to the file
    and is not set by restoring the modification time, so a same-size update
    that restores that time is told apart too (:func:`_change_time_ns`: on
    Windows ``st_ctime`` is the creation time, so the NTFS change time is read
    instead). Only the executable itself is named: nothing a probe creates is
    part of it.
    """
    try:
        real = os.path.realpath(path)
        info = os.stat(real)
    except (OSError, ValueError):
        return []
    if not stat.S_ISREG(info.st_mode):
        return []
    changed = _change_time_ns(real, info)
    if changed is None:
        return []
    return [real, info.st_size, info.st_mtime_ns, info.st_ino, info.st_dev, changed]


class _WindowsFileBasicInfo(ctypes.Structure):
    """FILE_BASIC_INFO (FileBasicInfo of GetFileInformationByHandleEx)."""

    _fields_ = [
        ("creation_time", ctypes.c_longlong),
        ("last_access_time", ctypes.c_longlong),
        ("last_write_time", ctypes.c_longlong),
        ("change_time", ctypes.c_longlong),
        ("file_attributes", ctypes.c_ulong),
    ]


_WINDOWS_FILE_READ_ATTRIBUTES = 0x00000080
_WINDOWS_FILE_SHARE_ALL = 0x00000007
_WINDOWS_OPEN_EXISTING = 3
_WINDOWS_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_WINDOWS_FILE_BASIC_INFO_CLASS = 0


def _windows_change_time(path: str) -> int | None:
    """The NTFS change time of *path* in 100 ns ticks (the time of the last
    write to the file, whatever the modification time was set back to), or None
    when Windows does not give one."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        void_p = ctypes.c_void_p
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            void_p,
        ]
        create_file.restype = void_p
        get_information = kernel32.GetFileInformationByHandleEx
        get_information.argtypes = [void_p, ctypes.c_int, void_p, ctypes.c_ulong]
        get_information.restype = ctypes.c_int
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [void_p]
        close_handle.restype = ctypes.c_int
        handle = create_file(
            path,
            _WINDOWS_FILE_READ_ATTRIBUTES,
            _WINDOWS_FILE_SHARE_ALL,
            None,
            _WINDOWS_OPEN_EXISTING,
            _WINDOWS_FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if handle is None or handle == ctypes.c_void_p(-1).value:
            return None
        try:
            info = _WindowsFileBasicInfo()
            if not get_information(
                handle, _WINDOWS_FILE_BASIC_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)
            ):
                return None
        finally:
            close_handle(handle)
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        return None
    return info.change_time if info.change_time > 0 else None


#: FILETIME ticks (100 ns since 1601-01-01) at the Unix epoch.
_WINDOWS_TICKS_AT_UNIX_EPOCH = 116_444_736_000_000_000


def _change_time_ns(real: str, info: os.stat_result) -> int | None:
    """When the file at *real* was last written to, in Unix nanoseconds (the
    unit of the modification time and of a read time): the Windows change time
    there (``st_ctime`` is the creation time on Windows, which an in-place write
    leaves alone), ``st_ctime_ns`` elsewhere. None when Windows gives none: the
    creation time would let a same-size rewrite pass as the same file."""
    if _is_windows_host():
        ticks = _windows_change_time(real)
        if ticks is None:
            return None
        return (ticks - _WINDOWS_TICKS_AT_UNIX_EPOCH) * 100
    return info.st_ctime_ns


def _recorded_identity(raw: dict[str, Any]) -> list[Any]:
    recorded = raw.get("identity")
    return list(recorded) if isinstance(recorded, list) and len(recorded) == 6 else []


def _recorded_skipped_binaries(previous: dict[str, Any]) -> tuple[str, ...]:
    recorded = previous.get("skipped_binaries")
    if not isinstance(recorded, list):
        return ()
    return tuple(str(path) for path in recorded if isinstance(path, str))


def _unchanged_candidates_ahead(
    name: str,
    previous_binary: str,
    previous: dict[str, Any],
    previous_scan: float,
    data_dir: str | os.PathLike[str] | None = None,
) -> tuple[str, ...] | None:
    """Return the candidates ahead of *previous_binary* when they are exactly
    the ones the last probe passed over and none resolves differently since
    (:func:`_resolves_unchanged_since`), else None."""
    candidates = _binary_candidates_for_agent(name, _SPECS.get(name, _AgentSpec((), "", ("--version",))))
    if previous_binary not in candidates:
        return None
    ahead = tuple(candidates[: candidates.index(previous_binary)])
    if ahead != _recorded_skipped_binaries(previous):
        return None
    for candidate in ahead:
        # A skipped candidate counts as changed by the same rule as the
        # selected one: its file, its folder or any link on the way written or
        # re-linked since the scan. A link moved to another installed version
        # keeps that version's old mtime, so the target alone cannot show it.
        if not _resolves_unchanged_since(candidate, previous_scan, data_dir):
            return None
    return ahead


def first_installed(disc: AgentDiscovery, fallback: str = "codex") -> str:
    """Return the preferred installed connector, or no connector when none match."""
    fallback = _normalize_connector(fallback)
    preferred = disc.agents.get(fallback)
    if preferred and preferred.installed:
        return fallback

    for name in DISCOVERY_PRECEDENCE:
        signal = disc.agents.get(name)
        if signal and signal.installed:
            return name

    return ""


def apply_config_state(disc: AgentDiscovery, cfg: Any) -> AgentDiscovery:
    """Add DefenseClaw's active connector state to discovery signals.

    Application discovery and DefenseClaw configuration are intentionally
    separate sources of truth.  The filesystem scan determines whether an
    application is installed and whether a meaningful connector config file
    exists; ``config.yaml`` determines which connectors the operator selected
    and their effective observe/action modes.
    """
    try:
        active = {_normalize_connector(str(name)) for name in cfg.active_connectors() if str(name).strip()}
    except (AttributeError, TypeError):
        active = set()

    guardrail = getattr(cfg, "guardrail", None)
    for name, signal in disc.agents.items():
        normalized = _normalize_connector(name)
        signal.active = normalized in active
        signal.mode = ""
        if not signal.active or guardrail is None:
            continue
        try:
            mode = guardrail.effective_mode(normalized)
        except (AttributeError, TypeError):
            mode = getattr(guardrail, "mode", "")
        normalized_mode = str(mode or "observe").strip().lower()
        signal.mode = normalized_mode if normalized_mode in {"observe", "action"} else "observe"
    return disc


def _display_version(version: str) -> str:
    """Return a version for display: some CLIs end their banner with a period
    ("GitHub Copilot CLI 1.0.90."). The raw value stays untouched for the
    connector-contract gate."""
    return (version or "").strip().rstrip(".")


def _display_detail(signal: AgentSignal) -> str:
    """The Version / Error column: the version, and where a Claude Code
    engine came from when it is Claude Desktop's (GAP-0036)."""
    version = _display_version(signal.version)
    if not version:
        return _display_error(signal)
    return f"{version} (Claude Desktop engine)" if signal.source == SOURCE_CLAUDE_DESKTOP else version


def _display_error(signal: AgentSignal) -> str:
    """The probe error without the path the Binary column already shows.

    Each candidate's error reads "<path>: <reason>"; repeating the shown path
    cut a timed-out probe's reason over three rows (GAP-0066)."""
    prefix = f"{signal.binary_path}: " if signal.binary_path else ""
    parts = (signal.error or "").split("; ")
    return "; ".join(part[len(prefix) :] if prefix and part.startswith(prefix) else part for part in parts)


def render_discovery_table(disc: AgentDiscovery) -> str:
    """Render discovery as a Rich table string suitable for click.echo."""
    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        return _render_plain_table(disc)

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=120)
    title = "Agent discovery (cached)" if disc.cache_hit else "Agent discovery"
    table = Table(title=title)
    table.add_column("Connector")
    table.add_column("Installed")
    table.add_column("Configured")
    table.add_column("Active / Mode")
    table.add_column("Config")
    table.add_column("Binary")
    table.add_column("Version / Error")

    for name in _ordered_connector_names(disc):
        signal = disc.agents[name]
        detail = _display_detail(signal)
        table.add_row(
            signal.name,
            "yes" if signal.installed else "no",
            "yes" if signal.configured else "no",
            signal.mode if signal.active else "no",
            _display_path(signal.config_path),
            _display_path(signal.binary_path),
            detail,
        )

    console.print(table)
    return stream.getvalue()


def _agent_config_path(name: str, *, include_workspace_config: bool = True) -> str:
    """Return the first existing config/hook file for ``name``, or "".

    It is a cheap file check, so a cached discovery recomputes it on every
    read: setup and setup remove change these files after the cache was
    written (GAP-1627).
    """
    spec = _SPECS.get(name, _AgentSpec((), "", ("--version",)))
    config_candidates = spec.config_candidates
    if name == "codex":
        config_candidates = (connector_config_files("codex")[0],)
    elif name == "claudecode":
        # Interactive, workspace-scoped probes apply Claude's documented
        # effective precedence: local, project, then user.  The global cached
        # scan disables workspace evidence below so an unrelated checkout
        # cannot make every Claude installation look configured.
        explicit_config_home = bool((os.environ.get("CLAUDE_CONFIG_DIR") or "").strip())
        settings_paths = claude_settings_paths(
            os.getcwd() if include_workspace_config and not explicit_config_home else None
        )
        config_candidates = (
            tuple(reversed(settings_paths))
            if include_workspace_config and not explicit_config_home
            else (settings_paths[0],)
        )
    elif name == "hermes":
        config_candidates = (hermes_config_path(),)
    elif name == "antigravity":
        config_candidates = _dedup_nonempty_candidates(
            (
                os.path.join(connector_home("antigravity"), "hooks.json"),
                *spec.config_candidates,
            )
        )
    elif name == "opencode":
        config_home = connector_home("opencode")
        config_candidates = (
            connector_config_files("opencode")[0],
            os.path.join(config_home, "opencode.json"),
            os.path.join(config_home, "opencode.jsonc"),
            os.path.join(config_home, "tui.json"),
            os.path.join(config_home, "tui.jsonc"),
            *spec.config_candidates,
        )
    elif name == "amp":
        # Enterprise managed settings are read-only configuration evidence.
        # Keep the platform-owned path ahead of user/workspace candidates.
        config_candidates = _dedup_nonempty_candidates(
            (amp_managed_settings_path(), *config_candidates)
        )
    elif name == "devin":
        workspace = os.getcwd()
        config_candidates = _dedup_nonempty_candidates(
            (
                devin_hook_config_path(workspace),
                *connector_config_files("devin", workspace_dir=workspace),
            )
        )
    return _first_existing_file(config_candidates)


def _scan_agent(
    name: str,
    *,
    data_dir: str | os.PathLike[str] | None = None,
    require_trusted_binary_paths: bool = False,
    include_workspace_config: bool = True,
    probe: bool = True,
) -> AgentSignal:
    # connector_contracts loads its bundled manifest through inventory, so
    # importing it at module load time would create a cycle for CLI startup.
    from defenseclaw.connector_contracts import (
        assess_kiro,
        judge_kiro_form,
        kiro_cli_below_hook_floor,
        kiro_ide_below_hook_floor,
        normalize_agent_version,
    )

    spec = _SPECS.get(name, _AgentSpec((), "", ("--version",)))
    config_path = _agent_config_path(name, include_workspace_config=include_workspace_config)
    binary_candidates = _binary_candidates_for_agent(name, spec)
    binary_path = binary_candidates[0] if binary_candidates else ""
    if not probe:
        return AgentSignal(
            name=name,
            installed=bool(binary_path),
            config_path=config_path,
            binary_path=binary_path,
            version="",
            error=VERSION_NOT_PROBED if binary_path else "",
            configured=bool(config_path),
            source=_agent_source(name, binary_path),
        )
    version = ""
    error = ""
    version_ok = False

    if name == "antigravity" and _is_windows_host():
        require_trusted_binary_paths = True
    probe_errors: list[str] = []
    timed_out = ""
    skipped: tuple[str, ...] = ()
    kiro_versions: dict[str, tuple[str, str]] = {}
    # Every Kiro install probed, read or not (assess_kiro judges each one; a
    # failed probe is an installed form whose version is unknown, GAP-0895).
    kiro_forms: list[dict[str, str]] = []

    # When each binary was last asked for its version. The version a signal
    # carries was obtained then, not when the scan finishes (probe-state
    # bookkeeping after the probes can wait on another process), so this is
    # the time the cache orders competing writes by.
    read_at: dict[str, datetime] = {}
    # Which executable each answer came from, taken before the probe and kept
    # only when the file at the path is the same one after it.
    read_from: dict[str, list[Any]] = {}

    def read_version(candidate: str) -> tuple[str, str]:
        # A version belongs to the executable that answered. One replaced (or
        # re-linked) while the probe ran may have answered for the file that
        # is gone, so that answer is dropped and the path asked again; one that
        # keeps changing is unread, never recorded at either version. Two
        # empty identities of a file that is there (Windows gave no change
        # time) are not the same file twice: they prove nothing, so a version
        # read under them is dropped like one read from a changed file. Two
        # empty identities of a path with no file, and an answer without a
        # version, claim nothing and are returned as they are.
        for _attempt in range(2):
            identity = _executable_identity(candidate)
            was_there = os.path.isfile(candidate)
            answer = _version_for_agent_binary(
                name,
                candidate,
                spec.version_args,
                require_trusted_binary_paths=require_trusted_binary_paths,
                data_dir=data_dir,
            )
            read_at[candidate] = _now_utc()
            unproven = not identity and bool(answer[0]) and (was_there or os.path.isfile(candidate))
            if _executable_identity(candidate) == identity and not unproven:
                read_from[candidate] = identity
                return answer
        read_from[candidate] = []
        return "", VERSION_EXECUTABLE_CHANGED

    def kiro_found(surface: str, candidate: str, version_for_surface: str) -> None:
        # Per surface the first install at or above its floor wins over an
        # earlier one below it, so the version cached for the gateway is the
        # one setup protects; every install stays a form for reporting.
        below = kiro_cli_below_hook_floor if surface == "cli" else kiro_ide_below_hook_floor
        recorded = kiro_versions.get(surface)
        if recorded is None or (below(recorded[1]) and not below(version_for_surface)):
            kiro_versions[surface] = (candidate, version_for_surface)
        kiro_forms.append({"kind": surface, "version": version_for_surface, "unread": "", "path": candidate})

    def kiro_unread(candidate: str, why: str) -> None:
        kiro_forms.append(
            {
                "kind": "ide" if _kiro_binary_surface(candidate, "") == "ide" else "cli",
                "version": "",
                "unread": f"{candidate} is installed, but its version could not be read ({why})",
                "path": candidate,
            }
        )

    missing_state = _missing_probe_state(name) if binary_candidates else ([], [])
    for candidate in binary_candidates:
        candidate_version, candidate_error = read_version(candidate)
        if candidate_version and not candidate_error:
            if name == "kiro":
                surface = _kiro_binary_surface(candidate, candidate_version)
                normalized = normalize_agent_version(candidate_version)
                if not surface or not normalized:
                    probe_errors.append(f"{candidate}: Kiro surface or version could not be identified")
                    kiro_unread(candidate, "Kiro surface or version could not be identified")
                    continue
                kiro_found(surface, candidate, f"kiro-cli {normalized}" if surface == "cli" else normalized)
                continue
            binary_path = candidate
            version = candidate_version
            error = ""
            version_ok = True
            skipped = binary_candidates[: binary_candidates.index(candidate)]
            break
        if candidate_error:
            probe_errors.append(f"{candidate}: {candidate_error}")
            if candidate_error == VERSION_PROBE_TIMED_OUT and not timed_out:
                timed_out = candidate
            elif name == "kiro":
                kiro_unread(candidate, candidate_error)
    timed_out_read = False
    kiro_supported = bool(
        (cli := kiro_versions.get("cli")) and not kiro_cli_below_hook_floor(cli[1])
    ) or bool((ide := kiro_versions.get("ide")) and not kiro_ide_below_hook_floor(ide[1]))
    if not version_ok and timed_out and not kiro_supported:
        # The first start of a CLI on a cold disk (a fresh host or clone) can
        # outlast the budget and answer in seconds right after, so ask once
        # more before calling it slow (GAP-0066).
        candidate_version, candidate_error = read_version(timed_out)
        if candidate_version and not candidate_error:
            if name == "kiro":
                surface = _kiro_binary_surface(timed_out, candidate_version)
                normalized = normalize_agent_version(candidate_version)
                if surface and normalized:
                    kiro_found(surface, timed_out, f"kiro-cli {normalized}" if surface == "cli" else normalized)
                    timed_out_read = True
            else:
                binary_path, version, version_ok = timed_out, candidate_version, True
                skipped = binary_candidates[: binary_candidates.index(timed_out)]
    if name == "kiro" and timed_out and not timed_out_read:
        # A supported surface skips the retry; the slow install is still a
        # form whose version is unknown, never hidden by the supported one.
        kiro_unread(timed_out, VERSION_PROBE_TIMED_OUT)
    if name == "kiro" and kiro_versions:
        # The version cached for the gateway is the form setup preflight
        # selects (assess_kiro over the forms it records); without a protected one
        # it is the kiro-cli's, else the IDE's, so admission refuses it.
        protected = assess_kiro(
            [
                judge_kiro_form(form["kind"], form["version"], unread=form["unread"], path=form["path"])
                for form in kiro_forms[:_KIRO_FORMS_MAX]
            ]
        ).selected
        if protected is not None and protected.path:
            binary_path, version = protected.path, protected.version
        else:
            binary_path, version = kiro_versions.get("cli") or kiro_versions["ide"]
        version_ok = True
    if missing_state[0]:
        _record_probe_state(missing_state, data_dir=data_dir)
    if not version_ok and probe_errors:
        error = "; ".join(probe_errors)
    if not version_ok and timed_out:
        # A trusted binary that is only slow is installed; its version stays
        # unknown, so action mode still refuses it until a probe answers.
        binary_path = timed_out
        skipped = binary_candidates[: binary_candidates.index(timed_out)]

    if name == "kiro" and not version_ok and not timed_out and kiro_forms:
        # A Kiro whose every probe failed is installed with an unknown
        # version (GAP-0895): setup refuses action mode for it instead of
        # treating it as not installed.
        binary_path = kiro_forms[0]["path"]
    path_launcher = (
        name == "opencode"
        and _is_windows_host()
        and bool(binary_path)
        and os.path.normcase(binary_on_path(name)) == os.path.normcase(binary_path)
        and (
            not require_trusted_binary_paths
            or _is_trusted_binary_path(binary_path, data_dir=data_dir)
        )
    )
    installed = bool(binary_path) and (
        version_ok or bool(timed_out) or (name == "kiro" and bool(kiro_forms)) or path_launcher
    )
    return AgentSignal(
        name=name,
        installed=installed,
        config_path=config_path,
        binary_path=binary_path,
        version=version,
        error=error,
        configured=bool(config_path),
        skipped_binaries=tuple(skipped),
        kiro_cli_version=kiro_versions.get("cli", ("", ""))[1],
        kiro_ide_version=kiro_versions.get("ide", ("", ""))[1],
        kiro_forms=kiro_forms[:_KIRO_FORMS_MAX],
        source=_agent_source(name, binary_path) if installed or timed_out else "",
        observed_at=_format_rfc3339(read_at.get(binary_path) or _now_utc()),
        identity=list(read_from.get(binary_path, ())),
    )


def _agent_source(name: str, binary_path: str) -> str:
    """Which Claude Code installation *binary_path* is (``AgentSignal.source``)."""
    if name != "claudecode" or not binary_path:
        return ""
    return SOURCE_CLAUDE_DESKTOP if _claude_desktop_engine(binary_path) is not None else SOURCE_CLI


def _kiro_binary_surface(path: str, version: str) -> str:
    name = ntpath.splitext(ntpath.basename(path))[0].lower()
    # A `kiro` shim can invoke kiro-cli. Its banner is CLI evidence, never
    # evidence that an IDE capable of reading global hooks is installed.
    banner = version.split(maxsplit=1)
    if banner and banner[0].casefold() == "kiro-cli":
        return "cli"
    return "cli" if name == "kiro-cli" else "ide" if name == "kiro" else ""


def _dedup_nonempty_candidates(candidates: tuple[str, ...]) -> tuple[str, ...]:
    """Preserve ordered discovery candidates without empty path aliases."""

    out: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        out.append(candidate)
    return tuple(out)


def _ai_discovery_trust_config(
    data_dir: str | os.PathLike[str] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Return ``(require_trusted_paths, config_prefixes)`` from config.yaml.

    A refused document cannot relax passive binary probing or add a trusted
    prefix. Keep discovery usable with the restrictive defaults in that case.
    """
    path = config_path_for_data_dir(data_dir)
    from defenseclaw.sandbox_keys import checked_safe_load

    try:
        with open(path, encoding="utf-8") as f:
            raw = checked_safe_load(f) or {}
    except ValueError:
        return True, ()
    except OSError:
        raw = {}
    if not isinstance(raw, dict):
        return False, ()
    block = raw.get("ai_discovery")
    if not isinstance(block, dict):
        return False, ()
    prefixes = tuple(str(v).strip() for v in (block.get("trusted_binary_prefixes", []) or []) if str(v).strip())
    return bool(block.get("require_trusted_binary_paths", False)), prefixes


def _trusted_bin_prefixes(
    data_dir: str | os.PathLike[str] | None = None,
) -> tuple[str, ...]:
    """Return the allow-list of canonical install prefixes.

    The defaults cover platform-package, Homebrew, MacPorts, and common
    user-scoped tooling (cargo, npm, pyenv, asdf, pipx, etc.). Operators
    can extend the list at runtime via ``DEFENSECLAW_TRUSTED_BIN_PREFIXES``
    (``os.pathsep``-separated). Each entry is tilde-expanded and absolutised
    before comparison.
    """
    extras: list[str] = []
    _require, config_prefixes = _ai_discovery_trust_config(data_dir)
    extras.extend(config_prefixes)
    raw = envvars.lookup("DEFENSECLAW_TRUSTED_BIN_PREFIXES") or ""
    # Split on os.pathsep (':' POSIX, ';' Windows) so a Windows
    # drive-qualified path like 'C:\\Tools' survives unmangled.
    for piece in raw.split(os.pathsep):
        piece = piece.strip()
        if piece:
            extras.append(piece)
    builtins = list(_builtin_trusted_bin_prefixes())
    if _is_windows_host():
        builtins.extend(_windows_configured_package_manager_bin_prefixes())
    return tuple(_expand_bin_prefixes((*builtins, *extras)))


def _path_key(path: str) -> str:
    """Return the platform comparison key for an already-absolute path."""
    return os.path.normcase(os.path.normpath(path))


def _is_filesystem_root(path: str) -> bool:
    anchor = Path(path).anchor
    return bool(anchor) and _path_key(path) == _path_key(anchor)


def _path_is_within(path: str, prefix: str) -> bool:
    """Compare canonical paths with component and Windows case semantics."""
    path_key = _path_key(path)
    prefix_key = _path_key(prefix)
    try:
        return os.path.commonpath((path_key, prefix_key)) == prefix_key
    except ValueError:
        # Different Windows drives (or a malformed path) have no common path.
        return False


def _expand_bin_prefixes(prefixes: tuple[str, ...]) -> list[str]:
    expanded: list[str] = []
    seen: set[str] = set()
    for prefix in prefixes:
        try:
            # Binary admission compares against the binary's realpath, so
            # trusted prefixes must use the same canonical form. This matters
            # on macOS where /tmp and /var are symlinks into /private: an
            # operator-approved /tmp/tool/bin prefix otherwise never matches
            # the resolved /private/tmp/tool/bin/binary path.
            absolute = os.path.realpath(os.path.abspath(_expand(prefix)))
        except Exception:
            continue
        # Refuse degenerate prefixes that would defeat the allow-list:
        # `/` matches every absolute path, and `""` would normalize to
        # the current working directory which an attacker can pivot via
        # `cd`. The allow-list must name a real installation root.
        if _is_filesystem_root(absolute):
            continue
        key = _path_key(absolute)
        if not key or key in seen:
            continue
        seen.add(key)
        expanded.append(absolute)
    return expanded


def _default_trusted_bin_prefixes() -> frozenset[str]:
    """The absolutised built-in (non-operator-supplied) trusted prefixes.

    These are the prefixes we trust *by default*, without an operator
    opting in via ``DEFENSECLAW_TRUSTED_BIN_PREFIXES``. They get a stricter
    ownership requirement (see ``_is_trusted_binary_path``).
    """
    builtins = list(_builtin_trusted_bin_prefixes())
    if _is_windows_host():
        builtins.extend(_windows_configured_package_manager_bin_prefixes())
    return frozenset(_expand_bin_prefixes(tuple(builtins)))


def _bin_chain_is_system_owned(resolved: str, prefix: str) -> bool:
    """F-0421: require root ownership along the resolved→prefix chain.

    For a *default* trusted prefix (e.g. ``/opt/homebrew/bin``) we refuse to
    exec a binary when the binary itself, or any parent directory up to and
    including the prefix, is owner-writable while owned by a NON-root user.
    Such a path is swappable by that (non-root) owner — including
    operator-level malware running as that user — before the passive
    version probe execs it. Genuine system-managed prefixes are root-owned,
    so they pass; a user-owned Homebrew/MacPorts tree does not (operators
    who deliberately trust a user-owned root must opt in via
    ``DEFENSECLAW_TRUSTED_BIN_PREFIXES``, which routes around this check).
    """
    prefix_norm = prefix.rstrip(os.sep)
    current = resolved
    seen: set[str] = set()
    while current and current not in seen:
        seen.add(current)
        try:
            st = os.stat(current)
        except OSError:
            return False
        # Owner-writable while owned by a non-root user → swappable by a
        # non-root principal. (World/group-writable is already rejected by
        # the per-node checks in the caller.)
        if (st.st_mode & 0o200) and st.st_uid != 0:
            return False
        if current.rstrip(os.sep) == prefix_norm:
            break
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return True


def _windows_acl_snapshot(path: str) -> tuple[str, bool, list[tuple[int, int, int, str]]]:
    """Return ``(owner_sid, null_dacl, access_entries)`` for *path*.

    ``os.stat().st_mode`` on Windows is synthesized from DOS attributes and
    cannot answer who may replace an executable.  Read the owner and DACL from
    the Win32 security descriptor instead.  The ctypes declarations stay
    local so importing this module remains safe on Unix.
    """
    if os.name != "nt":  # pragma: no cover - guarded by Windows callers
        raise OSError("Windows ACLs are unavailable on this platform")

    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    class _TrusteeW(ctypes.Structure):
        pass

    _TrusteeW._fields_ = [
        ("pMultipleTrustee", ctypes.POINTER(_TrusteeW)),
        ("MultipleTrusteeOperation", wintypes.DWORD),
        ("TrusteeForm", wintypes.DWORD),
        ("TrusteeType", wintypes.DWORD),
        # For TRUSTEE_IS_SID this is a PSID, not a string pointer.
        ("ptstrName", ctypes.c_void_p),
    ]

    class _ExplicitAccessW(ctypes.Structure):
        _fields_ = [
            ("grfAccessPermissions", wintypes.DWORD),
            ("grfAccessMode", wintypes.DWORD),
            ("grfInheritance", wintypes.DWORD),
            ("Trustee", _TrusteeW),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    get_security = advapi32.GetNamedSecurityInfoW
    get_security.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    get_security.restype = wintypes.DWORD

    get_entries = advapi32.GetExplicitEntriesFromAclW
    get_entries.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
        ctypes.POINTER(ctypes.POINTER(_ExplicitAccessW)),
    ]
    get_entries.restype = wintypes.DWORD

    sid_to_string = advapi32.ConvertSidToStringSidW
    sid_to_string.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    sid_to_string.restype = wintypes.BOOL

    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p

    def _sid_string(sid: int | None) -> str:
        if not sid:
            return ""
        value = wintypes.LPWSTR()
        if not sid_to_string(ctypes.c_void_p(sid), ctypes.byref(value)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return value.value or ""
        finally:
            local_free(ctypes.cast(value, ctypes.c_void_p))

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    result = get_security(
        path,
        1,
        0x00000001 | 0x00000004,
        ctypes.byref(owner),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if result:
        raise OSError(result, ctypes.FormatError(result), path)

    entries_ptr = ctypes.POINTER(_ExplicitAccessW)()
    try:
        owner_sid = _sid_string(owner.value)
        if not dacl.value:
            return owner_sid, True, []

        count = wintypes.ULONG()
        result = get_entries(dacl, ctypes.byref(count), ctypes.byref(entries_ptr))
        if result:
            raise OSError(result, ctypes.FormatError(result), path)

        entries: list[tuple[int, int, int, str]] = []
        for index in range(count.value):
            entry = entries_ptr[index]
            # GetExplicitEntriesFromAcl normally returns SID trustees.  An
            # unknown form with write rights is retained as an empty identity
            # and rejected conservatively by the caller.
            sid = _sid_string(entry.Trustee.ptstrName) if entry.Trustee.TrusteeForm == 0 else ""
            entries.append(
                (
                    int(entry.grfAccessPermissions),
                    int(entry.grfAccessMode),
                    int(entry.grfInheritance),
                    sid,
                )
            )
        return owner_sid, False, entries
    finally:
        if entries_ptr:
            local_free(ctypes.cast(entries_ptr, ctypes.c_void_p))
        if descriptor.value:
            local_free(descriptor)


def _windows_acl_write_error(path: str) -> str | None:
    """Return a refusal when an untrusted Windows principal may write *path*."""
    try:
        owner_sid, null_dacl, entries = _windows_acl_snapshot(path)
    except OSError as exc:
        return f"cannot read Windows ACL ({exc})"

    if null_dacl:
        return "ACL grants write access to untrusted principal Everyone (null DACL)"

    # The object owner plus the two privileged Windows control principals may
    # retain write/full-control.  Other principals may read and execute, but
    # must not be able to replace the binary or change its DACL/owner.
    trusted_controllers = {
        "S-1-3-4",  # OWNER RIGHTS (the descriptor's owner only)
        "S-1-5-18",  # LocalSystem
        "S-1-5-32-544",  # BUILTIN\Administrators
    }
    if owner_sid:
        trusted_controllers.add(owner_sid)
    write_mask = (
        0x00000002  # FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x00000004  # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x00000010  # FILE_WRITE_EA
        | 0x00000040  # FILE_DELETE_CHILD
        | 0x00000100  # FILE_WRITE_ATTRIBUTES
        | 0x00010000  # DELETE
        | 0x00040000  # WRITE_DAC
        | 0x00080000  # WRITE_OWNER
        | 0x10000000  # GENERIC_ALL
        | 0x40000000  # GENERIC_WRITE
    )
    sid_labels = {
        "": "unknown trustee",
        "S-1-1-0": "Everyone",
        "S-1-3-0": "CREATOR OWNER",
        "S-1-5-11": "Authenticated Users",
        "S-1-5-32-545": "BUILTIN\\Users",
    }
    for permissions, access_mode, inheritance, sid in entries:
        # GRANT_ACCESS and SET_ACCESS are the allow modes emitted by
        # GetExplicitEntriesFromAcl.  Deny/audit entries do not grant writes.
        if access_mode not in (1, 2) or not (permissions & write_mask):
            continue
        if sid in trusted_controllers:
            continue
        # CREATOR OWNER on an inherit-only ACE becomes the already-trusted
        # owner of a newly created child; it grants nothing on this directory.
        if sid == "S-1-3-0" and inheritance & 0x08:  # INHERIT_ONLY_ACE
            continue
        principal = sid_labels.get(sid, sid)
        return f"ACL grants write access to untrusted principal {principal}"
    return None


def _windows_acl_chain_error(resolved: str, prefix: str) -> str | None:
    """Why the executable or an ancestor through *prefix* is not trusted, or None.

    The reason names the folder or file that failed, so a refusal can say which
    one to fix instead of reporting only that the path is not trusted.
    """
    current = resolved
    prefix_key = _path_key(prefix)
    seen: set[str] = set()
    while current:
        key = _path_key(current)
        if key in seen:
            return f"{current}: the path loops back on itself"
        seen.add(key)
        problem = _windows_acl_write_error(current)
        if problem is not None:
            return f"{current}: {problem}"
        if key == prefix_key:
            return None
        parent = os.path.dirname(current)
        if parent == current:
            return f"{resolved} is not below {prefix}"
        current = parent
    return f"{resolved} is not below {prefix}"


def _windows_acl_chain_is_safe(resolved: str, prefix: str) -> bool:
    """Check the executable and every ancestor through its trusted prefix."""
    return _windows_acl_chain_error(resolved, prefix) is None


def _trusted_prefix_dir_mode_error(path: str, st: os.stat_result) -> str | None:
    """Return a human-readable refusal when a directory mode is unsafe to trust.

    Mirrors the parent-directory permission checks in ``_is_trusted_binary_path``
    so ``trusted-paths add`` cannot succeed on directories discovery would still
    reject for version probing.
    """
    if st.st_mode & 0o002:
        return "directory is world-writable"
    if st.st_mode & 0o020:
        grp_name = ""
        if _grp is not None:
            try:
                grp_name = _grp.getgrgid(st.st_gid).gr_name
            except (KeyError, OSError):
                grp_name = ""
        if grp_name not in ("root", "wheel", "admin") and other_accounts_can_write(path, st):
            return "directory is group-writable"
    return None


def validate_trusted_prefix(path: str) -> tuple[str, str | None]:
    """Validate a candidate trusted-bin-prefix directory.

    Returns ``(resolved_abspath, error)`` where ``error`` is ``None`` when the
    directory is a safe place to trust, or a short human-readable reason
    otherwise. Shared by the ``setup trusted-paths`` CLI (and any other
    caller) so the security rules can never drift from the discovery gate.

    Rules:
      * a *non-absolute* input is rejected — the resolved location would
        otherwise depend on the caller's working directory;
      * existing paths are canonicalised with ``realpath`` so symlink aliases
        match the discovery gate;
      * a *world-writable* or unsafe *group-writable* directory is rejected —
        anyone on the host (or anyone sharing the group) could drop a malicious
        binary into it, the exact threat the allow-list defends against;
      * a path that exists but is not a directory is rejected;
      * a path that does not yet exist is allowed (the caller may warn) — it
        is not itself unsafe to trust.
    """
    raw = (path or "").strip()
    if not raw:
        return "", "path is empty"
    expanded = _expand(raw)
    if not os.path.isabs(expanded):
        return os.path.abspath(expanded), "path is not absolute"
    try:
        resolved = os.path.realpath(expanded)
    except OSError:
        resolved = os.path.abspath(expanded)
    try:
        st = os.stat(resolved)
    except FileNotFoundError:
        return resolved, None
    except OSError as exc:  # pragma: no cover - rare stat failure
        return resolved, f"cannot stat path ({exc})"
    if not os.path.isdir(resolved):
        return resolved, "path is not a directory"
    mode_err = _windows_acl_write_error(resolved) if os.name == "nt" else _trusted_prefix_dir_mode_error(resolved, st)
    if mode_err:
        return resolved, mode_err
    return resolved, None


def _is_trusted_binary_path(
    binary_path: str,
    data_dir: str | os.PathLike[str] | None = None,
) -> bool:
    """M-4: refuse to exec a binary that lives outside the allow-list.

    The check follows symlinks (``os.path.realpath``) so an attacker
    can't drop a symlink into a trusted prefix that points at a hostile
    target outside it. We also reject world-writable parent directories
    — a binary in ``/usr/local/bin`` is only trustworthy if root or the
    operator owns the directory.
    """
    if not binary_path:
        return False
    try:
        resolved = os.path.realpath(binary_path)
    except (OSError, ValueError):
        return False
    if not os.path.isabs(resolved):
        return False
    if not os.path.isfile(resolved):
        return False
    if os.name == "nt":
        if os.path.splitext(resolved)[1].lower() not in _WINDOWS_EXECUTABLE_EXTENSIONS:
            return False
    else:
        if not os.access(resolved, os.X_OK):
            return False
        # A parent another account can write lets it swap the binary at any
        # time. That holds for the folder of the command as named too: npm
        # puts a link in ~/.npm-global/bin, and whoever can write that folder
        # can point the link elsewhere (GAP-0053).
        for parent in dict.fromkeys((os.path.dirname(resolved), os.path.dirname(os.path.abspath(binary_path)))):
            try:
                parent_st = os.stat(parent)
            except OSError:
                return False
            if _trusted_prefix_dir_mode_error(parent, parent_st) is not None:
                return False
        # refuse a binary whose own file is writable by
        # anyone other than the trusted system owner. The user-writable
        # ~/.local/bin/* case is the canonical exploit path; even if an
        # operator extends DEFENSECLAW_TRUSTED_BIN_PREFIXES to include it,
        # we still refuse the individual file when its mode bits expose
        # group/world write.
        try:
            bin_st = os.stat(resolved)
        except OSError:
            return False
        if other_accounts_can_write(resolved, bin_st):
            return False
    prefixes = _trusted_bin_prefixes(data_dir)
    default_prefixes = _default_trusted_bin_prefixes()
    for prefix in prefixes:
        # Both the resolved binary and the candidate need to share a
        # path-component boundary; suffix-string match would let
        # /usr/binEvil sneak past /usr/bin.
        if _path_is_within(resolved, prefix):
            if os.name == "nt":
                if not _windows_acl_chain_is_safe(resolved, prefix):
                    continue
                return True
            # F-0421: built-in default prefixes additionally require the
            # resolved binary and its parent chain (up to the prefix) to be
            # root-owned. A user-owned, owner-writable binary under a
            # default "system" prefix (the classic /opt/homebrew/bin case)
            # is swappable by a non-root principal, so we refuse to exec it
            # during passive discovery. Operator opt-in prefixes
            # (DEFENSECLAW_TRUSTED_BIN_PREFIXES) keep the looser checks.
            if prefix in default_prefixes and not _bin_chain_is_system_owned(resolved, prefix):
                # A user-owned Homebrew tree can fail the default-prefix
                # ownership gate while a narrower operator opt-in prefix
                # (DEFENSECLAW_TRUSTED_BIN_PREFIXES) still matches — keep
                # scanning instead of rejecting early.
                continue
            return True
    return False


def _binary_command_name(binary_path: str) -> str:
    """Normalize a CLI basename, stripping Windows executable wrappers."""
    name = ntpath.basename(binary_path).lower()
    stem, extension = os.path.splitext(name)
    return stem if extension in _WINDOWS_EXECUTABLE_EXTENSIONS else name


def _decode_version_probe_output(output: bytes | str | None) -> str:
    """Decode CLI output without relying on the Windows ANSI code page.

    Modern CLIs commonly write UTF-8 to redirected stdout even when Python's
    preferred Windows text encoding is a legacy code page.  Decode UTF-8 first
    so multibyte punctuation remains intact, then preserve compatibility with
    older native tools by falling back to the host's preferred encoding.
    """

    if output is None:
        return ""
    if isinstance(output, str):
        # Test doubles and callers that already decoded the stream remain
        # supported; production probes request bytes below.
        return output

    encodings = ("utf-8-sig", locale.getpreferredencoding(False) or "utf-8")
    attempted: set[str] = set()
    for encoding in encodings:
        key = encoding.casefold().replace("_", "-")
        if key in attempted:
            continue
        attempted.add(key)
        try:
            return output.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return output.decode("utf-8", errors="replace")


def _version_for_binary(
    binary_path: str,
    version_args: tuple[str, ...],
    *,
    require_trusted_binary_paths: bool = True,
    data_dir: str | os.PathLike[str] | None = None,
    timeout_override: float | None = None,
) -> tuple[str, str]:
    # M-4: the value of ``binary_path`` is sourced from
    # ``shutil.which(binary_name)`` which honours $PATH — an attacker
    # who can prepend a hostile directory to PATH can otherwise have us
    # exec their binary as part of a passive discovery scan. Refuse
    # anything outside the canonical install prefixes.
    if require_trusted_binary_paths and not _is_trusted_binary_path(binary_path, data_dir=data_dir):
        return "", UNTRUSTED_PREFIX_ERROR
    binary_name = _binary_command_name(binary_path)
    env = None
    timeout = VERSION_TIMEOUT_SECONDS
    if binary_name == "hermes":
        # Hermes runs a synchronous update check (17.5 s on Windows), and a
        # timeout made init drop an enrolled Hermes (GAP-1604).
        timeout = 30.0
    elif binary_name in {"opencode", "opencode2"}:
        # The official WinGet binary is a packaged Bun executable. Windows
        # Defender inspection routinely makes its otherwise trivial
        # ``--version`` probe take 6-8 seconds on first and subsequent runs.
        # Keep discovery bounded, but do not reject the authentic client at
        # the generic two-second budget before signature/version admission.
        timeout = 10.0
    if timeout_override is not None:
        timeout = max(timeout, timeout_override)

    try:
        # A probe never gets the terminal. Node restores the tty mode it saw
        # at start when it exits, and a launcher's child outlives a timed-out
        # probe, so a probe that shared the tty switched init's checkbox
        # picker back to line mode (keys echoed, read only on Enter) or left
        # raw output behind (GAP-0057, GAP-0065). A new session also has no
        # controlling terminal, so /dev/tty cannot be opened either.
        result = _run_probe(
            [binary_path, *(version_args or ("--version",))],
            shell=False,
            timeout=timeout,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            text=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return "", VERSION_PROBE_TIMED_OUT
    except Exception as exc:
        return "", f"version probe failed: {exc}"

    stdout = _decode_version_probe_output(result.stdout).strip()
    stderr = _decode_version_probe_output(result.stderr).strip()
    if result.returncode != 0:
        detail = stderr or stdout
        if detail:
            return "", f"version probe exited {result.returncode}: {detail}"
        return "", f"version probe exited {result.returncode}"
    if not stdout:
        return "", "version probe returned empty stdout"
    return _version_line_for_binary(stdout), ""


def _version_for_agent_binary(
    name: str,
    binary_path: str,
    version_args: tuple[str, ...],
    *,
    require_trusted_binary_paths: bool = True,
    data_dir: str | os.PathLike[str] | None = None,
    timeout_override: float | None = None,
) -> tuple[str, str]:
    """Probe a CLI, or read metadata for a GUI that must not be launched.

    ``timeout_override`` raises the probe budget (never lowers it); setup's
    protected selection uses it so a busy host does not fail a probe that
    discovery just passed (GAP-1620).
    """

    spec = _SPECS.get(name)
    if name == "claudecode" and (engine := _claude_desktop_engine(binary_path)) is not None:
        return _claude_desktop_engine_version(
            engine,
            version_args,
            require_trusted_binary_paths=require_trusted_binary_paths,
            data_dir=data_dir,
            timeout_override=timeout_override,
        )
    bundle_relatives = spec.macos_bundle_binaries if spec is not None else ()
    if bundle_relatives:
        bundle = _macos_app_bundle_for_binary(binary_path, bundle_relatives)
        if name == "codex" and _is_macos_host():
            if bundle is not None:
                return _codex_desktop_cli_version(binary_path, version_args, timeout_override=timeout_override)
            if binary_path in _macos_binary_candidates(_SPECS["codex"]):
                return "", "Codex Desktop CLI resolves outside its application bundle"
        elif bundle is not None:
            return _macos_app_version_for_binary(binary_path, bundle_relatives)
    if name == "kiro" and _windows_kiro_ide_root_for_binary(binary_path):
        return _windows_kiro_ide_version_for_binary(binary_path)

    if name == "antigravity" and _is_windows_host():
        if not _is_canonical_antigravity_windows_binary(binary_path):
            return "", "binary is not the official token-bound LocalAppData\\agy\\bin\\agy.exe path"
        if not _is_trusted_binary_path(binary_path, data_dir=data_dir):
            return "", UNTRUSTED_PREFIX_ERROR
        try:
            before_digest = _stable_binary_sha512(binary_path)
        except OSError as exc:
            return "", f"official Antigravity CLI digest inspection failed: {exc}"
        version, error = _version_for_binary(
            binary_path,
            version_args,
            require_trusted_binary_paths=True,
            data_dir=data_dir,
            timeout_override=timeout_override,
        )
        if error:
            return version, error
        try:
            after_digest = _stable_binary_sha512(binary_path)
        except OSError as exc:
            return "", f"official Antigravity CLI digest revalidation failed: {exc}"
        if before_digest != after_digest:
            return "", "official Antigravity CLI changed during its version probe"
        return version, ""

    version, error = _version_for_binary(
        binary_path,
        version_args,
        require_trusted_binary_paths=(
            True if name == "devin" and _is_windows_host() else require_trusted_binary_paths
        ),
        data_dir=data_dir,
        timeout_override=timeout_override,
    )
    if name == "devin" and not error:
        version = _normalize_devin_cli_version_output(version)
    return version, error


def _codex_desktop_cli_version(
    binary_path: str,
    version_args: tuple[str, ...],
    *,
    timeout_override: float | None = None,
) -> tuple[str, str]:
    """Verify the stock embedded Mach-O before asking for the engine version."""

    # Keep the signer and application paths aligned with the gateway's
    # codex_native_review_setup.go. The outer app's version is a different number.
    if os.geteuid() == 0:
        return "", "Codex Desktop CLI must be verified as the current non-root account"
    identity = _executable_identity(binary_path)
    if not identity:
        return "", VERSION_EXECUTABLE_CHANGED
    executable = identity[0]
    try:
        signature = _run_probe(
            ["/usr/bin/codesign", "--verify", "--strict", f"-R={_CODEX_DESKTOP_REQUIREMENT}", executable],
            timeout=20.0,
            cwd="/",
            env={"PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "", "Codex Desktop CLI signature check did not complete"
    if signature.returncode != 0:
        return "", "Codex Desktop CLI does not have a valid OpenAI signature"
    if _executable_identity(binary_path) != identity:
        return "", VERSION_EXECUTABLE_CHANGED
    version, error = _version_for_binary(
        executable, version_args, require_trusted_binary_paths=False, timeout_override=timeout_override
    )
    if _executable_identity(binary_path) != identity:
        return "", VERSION_EXECUTABLE_CHANGED
    return version, error


def _claude_desktop_platform() -> str:
    """The table key of this host (behind the host helpers tests replace)."""
    if _is_windows_host():
        return "windows"
    return "darwin" if _is_macos_host() else "linux"


def _claude_desktop_engine_candidates() -> tuple[str, ...]:
    """Claude Desktop's engine executables for this account, newest first."""
    return tuple(build.path for build in claude_desktop_engines(_claude_desktop_platform()))


def _claude_desktop_engine(binary_path: str) -> EngineBuild | None:
    """The engine build *binary_path* is, when it is one of this account's."""
    if not binary_path:
        return None
    key = _path_key(os.path.abspath(binary_path))
    for build in claude_desktop_engines(_claude_desktop_platform()):
        if _path_key(build.path) == key:
            return build
    return None


def _claude_desktop_engine_metadata_problem(engine: EngineBuild) -> str:
    """Why the engine's own metadata does not name its folder's version, or "".

    The checks the Go side makes before it trusts a build, where Python can
    make them without running anything: the bundle's Info.plist
    (CFBundleShortVersionString) on macOS, the executable's file version on
    Windows. Linux builds carry neither; that the folder holds an executable
    is the evidence there, as in Go. The code signature Go checks too is not
    checked here (setup and the gateway do not take authority from this).
    """
    if engine.path.endswith(os.path.join("claude.app", "Contents", "MacOS", "claude")):
        info_path = os.path.join(os.path.dirname(os.path.dirname(engine.path)), "Info.plist")
        try:
            with open(info_path, "rb") as stream:
                info = plistlib.loads(stream.read(1 << 20))
        except (OSError, plistlib.InvalidFileException, ExpatError, ValueError) as exc:
            return f"Claude Desktop engine metadata could not be read ({exc})"
        named = str(info.get("CFBundleShortVersionString") or "").strip() if isinstance(info, dict) else ""
        if named != engine.version:
            return f"Claude Desktop engine in the {engine.version} folder: its Info.plist names {named!r}"
    elif _is_windows_host():
        from defenseclaw.connector_contracts import normalize_agent_version

        named, error = _windows_file_version_for_binary(engine.path, require_trusted_binary_paths=False)
        if error:
            return f"Claude Desktop engine file version could not be read ({error})"
        if normalize_agent_version(named) != normalize_agent_version(engine.version):
            return f"Claude Desktop engine in the {engine.version} folder: its file version is {named!r}"
    return ""


def _claude_desktop_engine_version(
    engine: EngineBuild,
    version_args: tuple[str, ...],
    *,
    require_trusted_binary_paths: bool,
    data_dir: str | os.PathLike[str] | None,
    timeout_override: float | None,
) -> tuple[str, str]:
    """The version of a Claude Desktop engine build (GAP-0036).

    Its metadata must name its folder's version first; then the engine is
    asked ``--version`` exactly as a ``claude`` CLI is (same trust check,
    same timeout), and it must answer with that version too. A build that
    fails either check is passed over for the next one.
    """
    from defenseclaw.connector_contracts import normalize_agent_version

    problem = _claude_desktop_engine_metadata_problem(engine)
    if problem:
        return "", problem
    version, error = _version_for_binary(
        engine.path,
        version_args,
        require_trusted_binary_paths=require_trusted_binary_paths,
        data_dir=data_dir,
        timeout_override=timeout_override,
    )
    if error:
        return version, error
    if normalize_agent_version(version) != normalize_agent_version(engine.version):
        return "", f"Claude Desktop engine in the {engine.version} folder reports version {version!r}"
    return version, ""


def _normalize_devin_cli_version_output(output: str) -> str:
    """Extract the version from Devin's exact canonical ``--version`` banner.

    The native CLI reports ``devin <semver> (<git revision>)``; the revision
    is an abbreviated hex hash (8 characters in 3000.4.x, 12 in 3000.11.x).  Keep
    this parser deliberately narrower than general version discovery: any
    extra field, non-canonical numeric component, or malformed revision is
    returned unchanged so the exact connector-contract gate rejects it.
    """

    fields = output.split(" ")
    if len(fields) != 3 or fields[0] != "devin":
        return output

    version = fields[1]
    components = version.split(".")
    if len(components) != 3:
        return output
    for component in components:
        if not component or any(character not in "0123456789" for character in component):
            return output
        if len(component) > 1 and component.startswith("0"):
            return output

    revision = fields[2]
    if len(revision) not in (10, 14) or not revision.startswith("(") or not revision.endswith(")"):
        return output
    if any(character not in "0123456789abcdef" for character in revision[1:-1]):
        return output
    return version


def _is_canonical_antigravity_windows_binary(binary_path: str) -> bool:
    candidate = _path_key(binary_path)
    return any(
        candidate == _path_key(os.path.join(root, "agy", "bin", "agy.exe"))
        for root in _windows_current_user_local_app_data_roots()
    )


def _stable_binary_sha512(binary_path: str) -> str:
    """Hash one stable no-follow executable and reject oversize/replacement races."""

    fd = open_regular_file_no_follow(binary_path)
    try:
        before = os.fstat(fd)
        if before.st_size > _ANTIGRAVITY_BINARY_MAX_BYTES:
            raise OSError(
                f"binary exceeds {_ANTIGRAVITY_BINARY_MAX_BYTES} byte provenance limit"
            )
        digest = hashlib.sha512()
        remaining = _ANTIGRAVITY_BINARY_MAX_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining == 0:
            raise OSError(
                f"binary exceeds {_ANTIGRAVITY_BINARY_MAX_BYTES} byte provenance limit"
            )
        after = os.fstat(fd)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise OSError("binary changed while it was hashed")
        reject_reparse_path(binary_path)
        named = os.stat(binary_path, follow_symlinks=False)
        if not os.path.samestat(before, named):
            raise OSError("binary was replaced while it was hashed")
        return digest.hexdigest()
    finally:
        os.close(fd)


def _macos_app_version_for_binary(
    binary_path: str,
    bundle_relatives: tuple[str, ...] = (),
) -> tuple[str, str]:
    """Read a known macOS app bundle's version without launching its executable."""

    bundle = _macos_app_bundle_for_binary(binary_path, bundle_relatives)
    if bundle is None:
        return "", "macOS application bundle is unavailable"
    info_path = bundle / "Contents" / "Info.plist"
    try:
        with info_path.open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException, ExpatError, ValueError) as exc:
        return "", f"application metadata probe failed: {exc}"
    if not isinstance(info, dict):
        return "", "application metadata is invalid"
    version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()
    if not version:
        return "", "application metadata has no version"
    return version, ""


def _windows_file_version_for_binary(
    binary_path: str,
    *,
    require_trusted_binary_paths: bool = True,
    data_dir: str | os.PathLike[str] | None = None,
) -> tuple[str, str]:
    """Read trusted Windows executable version metadata without launching it."""

    if require_trusted_binary_paths and not _is_trusted_binary_path(binary_path, data_dir=data_dir):
        return "", UNTRUSTED_PREFIX_ERROR
    if os.name != "nt":
        return "", "Windows file-version metadata is unavailable on this host"

    try:
        import ctypes
        from ctypes import wintypes

        class _VSFixedFileInfo(ctypes.Structure):
            _fields_ = [
                ("signature", wintypes.DWORD),
                ("struct_version", wintypes.DWORD),
                ("file_version_ms", wintypes.DWORD),
                ("file_version_ls", wintypes.DWORD),
                ("product_version_ms", wintypes.DWORD),
                ("product_version_ls", wintypes.DWORD),
                ("file_flags_mask", wintypes.DWORD),
                ("file_flags", wintypes.DWORD),
                ("file_os", wintypes.DWORD),
                ("file_type", wintypes.DWORD),
                ("file_subtype", wintypes.DWORD),
                ("file_date_ms", wintypes.DWORD),
                ("file_date_ls", wintypes.DWORD),
            ]

        version_dll = ctypes.WinDLL("version", use_last_error=True)
        get_size = version_dll.GetFileVersionInfoSizeW
        get_size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        get_size.restype = wintypes.DWORD
        get_info = version_dll.GetFileVersionInfoW
        get_info.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
        get_info.restype = wintypes.BOOL
        query_value = version_dll.VerQueryValueW
        query_value.argtypes = [
            wintypes.LPCVOID,
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.UINT),
        ]
        query_value.restype = wintypes.BOOL

        ignored = wintypes.DWORD()
        size = int(get_size(binary_path, ctypes.byref(ignored)))
        if size <= 0:
            return "", "version metadata is unavailable"
        payload = ctypes.create_string_buffer(size)
        if not get_info(binary_path, 0, size, payload):
            return "", "version metadata could not be read"

        value = wintypes.LPVOID()
        value_size = wintypes.UINT()
        if not query_value(payload, "\\", ctypes.byref(value), ctypes.byref(value_size)):
            return "", "version metadata has no fixed version block"
        if value_size.value < ctypes.sizeof(_VSFixedFileInfo):
            return "", "version metadata fixed block is truncated"

        info = ctypes.cast(value, ctypes.POINTER(_VSFixedFileInfo)).contents
        if info.signature != 0xFEEF04BD:
            return "", "version metadata fixed block is invalid"
        parts = [
            info.file_version_ms >> 16,
            info.file_version_ms & 0xFFFF,
            info.file_version_ls >> 16,
            info.file_version_ls & 0xFFFF,
        ]
        while len(parts) > 3 and parts[-1] == 0:
            parts.pop()
        return ".".join(str(part) for part in parts), ""
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        return "", f"version metadata probe failed: {exc}"


def _version_line_for_binary(stdout: str) -> str:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    return lines[0] if lines else ""


def _first_existing_file(candidates: tuple[str, ...]) -> str:
    """Return the first real config file; parent directories are not evidence."""

    for candidate in candidates:
        path = os.path.abspath(_expand(candidate))
        if os.path.isfile(path):
            return path
    return ""


def _which(binary_name: str) -> str:
    if not binary_name:
        return ""
    path = shutil.which(binary_name)
    if not path:
        return ""
    return os.path.abspath(path)


def binary_on_path(connector: str) -> str:
    """The connector's agent executable on this process's PATH now, or "" (a lookup, no run).

    Doctor and status read discovery evidence that is cached for a day and
    never run an agent themselves, so this names an agent that may have been
    installed after the last scan (GAP-0052). It is a hint, never proof: the
    caller's PATH is not the agent's, and only a refreshed scan or a hook
    call the gateway took makes the agent count (1.0.4 review, loop round 4)."""
    spec = _SPECS.get(_normalize_connector(connector))
    if spec is None or not spec.binary_name:
        return ""
    names = spec.binary_names or (spec.binary_name,)
    if _is_windows_host() and spec.windows_binary_names:
        names = spec.windows_binary_names
    return next((path for path in map(_which, dict.fromkeys(names)) if path), "")


def _binary_path_for_agent(name: str, spec: _AgentSpec) -> str:
    """Resolve PATH first, then narrow documented connector locations."""

    candidates = _binary_candidates_for_agent(name, spec)
    return candidates[0] if candidates else ""


def _windows_hermes_managed_executable(local_app_data: str) -> str:
    """Return the updater-managed Hermes image under a LocalAppData root.

    Mirrors internal/hermespath managedExecutableCandidates: the original
    installer's hermes-agent\\venv\\Scripts\\hermes.exe wins, then the stable
    bin\\hermes.exe launcher of the bootstrap installer (Hermes 0.21.5 and
    later). Falls back to the venv path so callers name the historical
    location when neither exists.
    """

    home = os.path.join(local_app_data, "hermes")
    candidates = (
        os.path.join(home, "hermes-agent", "venv", "Scripts", "hermes.exe"),
        os.path.join(home, "bin", "hermes.exe"),
    )
    for candidate in candidates:
        if os.path.isfile(candidate) and not os.path.islink(candidate):
            return candidate
    return candidates[0]


def _binary_candidates_for_agent(name: str, spec: _AgentSpec) -> tuple[str, ...]:
    """Enumerate launchable-location candidates without trusting the first alias.

    Windows App Execution Aliases can exist on PATH while being protected or
    otherwise nonlaunchable. Version validation is deliberately performed by
    the caller for every candidate until one succeeds.
    """

    if not spec.binary_name:
        return ()
    if name == "hermes" and _is_windows_host():
        root = _windows_current_user_known_folder(_WINDOWS_LOCAL_APP_DATA_FOLDER_ID)
        if not root:
            return ()
        candidate = _windows_hermes_managed_executable(root)
        return (candidate,) if os.path.isfile(candidate) else ()
    if name == "antigravity" and _is_windows_host():
        return tuple(
            candidate
            for root in _windows_current_user_local_app_data_roots()
            for candidate in (os.path.join(root, "agy", "bin", "agy.exe"),)
            if os.path.isfile(candidate)
        )
    candidates: list[str] = []
    # Cursor Desktop is the hook host for the 21-event hooks.json surface.
    # Prefer its PATH shim and macOS app bundle over Agent CLI fallbacks.
    # Windows certification remains the official Agent CLI install root.
    binary_names = spec.binary_names or (spec.binary_name,)
    if _is_windows_host() and spec.windows_binary_names:
        binary_names = spec.windows_binary_names
    # Windows Devin discovery is deliberately not PATH-based. The native
    # product exposes one canonical CLI under token-bound LocalAppData.
    if not (name == "devin" and _is_windows_host()):
        for index, binary_name in enumerate(dict.fromkeys(binary_names)):
            path = _which(binary_name)
            if path:
                candidates.append(path)
            # Cursor Desktop is the hook host. Put its app-bundle binary after
            # the primary `cursor` shim but before Agent CLI compatibility
            # aliases, preserving the documented launch preference.
            if index == 0 and not _is_windows_host() and _is_macos_host():
                for candidate in _macos_binary_candidates(spec):
                    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                        candidates.append(os.path.abspath(candidate))
    if not _is_windows_host():
        if name == "claudecode":
            # After every CLI, so a claude CLI still wins (GAP-0036).
            candidates.extend(_claude_desktop_engine_candidates())
        return _deduplicate_paths(candidates)

    for binary_name in dict.fromkeys(binary_names):
        for candidate in _windows_binary_candidates(name, binary_name):
            if os.path.isfile(candidate):
                candidates.append(os.path.abspath(candidate))

    if name == "kiro":
        for local_app_data in _windows_current_user_local_app_data_roots():
            cli = os.path.join(local_app_data, "Kiro-Cli", "kiro-cli.exe")
            if _windows_plain_kiro_executable(cli):
                candidates.append(os.path.abspath(cli))
        for root in _windows_kiro_ide_install_roots():
            ide = os.path.join(root, "Kiro.exe")
            if _windows_plain_kiro_executable(ide):
                candidates.append(os.path.abspath(ide))

    if name == "codex":
        for local_app_data in _windows_current_user_local_app_data_roots():
            desktop_bin = Path(local_app_data) / "OpenAI" / "Codex" / "bin"
            # Codex Desktop stores versioned native CLIs one directory below
            # the product bin root. Prefer a stable lexical order; the version
            # probe, not directory naming, decides whether a candidate works.
            for candidate in sorted(desktop_bin.glob("*/codex.exe")):
                if candidate.is_file():
                    candidates.append(os.path.abspath(candidate))

    if name == "claudecode":
        candidates.extend(_claude_desktop_engine_candidates())

    return _deduplicate_paths(candidates)


def _windows_plain_kiro_executable(path: str) -> bool:
    try:
        reject_reparse_path(path)
    except OSError:
        return False
    return os.path.isfile(path)


def _windows_kiro_ide_install_roots() -> tuple[str, ...]:
    """Exact per-user and machine roots of the Windows Kiro IDE."""

    roots = [
        os.path.join(local, "Programs", "Kiro")
        for local in _windows_current_user_local_app_data_roots()
    ]
    program_files = _windows_current_user_known_folder("6D809377-6AF0-444B-8957-A3773F02200E")
    if program_files:
        roots.append(os.path.join(program_files, "Kiro"))
    return tuple(root for root in roots if os.path.isabs(root))


def _windows_kiro_ide_root_for_binary(binary_path: str) -> str:
    if not _is_windows_host():
        return ""
    for root in _windows_kiro_ide_install_roots():
        if _path_key(binary_path) == _path_key(os.path.join(root, "Kiro.exe")):
            return root
    return ""


def _windows_kiro_ide_version_for_binary(binary_path: str) -> tuple[str, str]:
    """Read the official IDE's bounded product metadata without running its GUI."""

    from defenseclaw.connector_contracts import normalize_agent_version

    try:
        reject_reparse_path(binary_path)
        if not os.path.isfile(binary_path):
            return "", "Kiro IDE executable is missing"
        product_path = os.path.join(os.path.dirname(binary_path), "resources", "app", "product.json")
        fd = open_regular_file_no_follow(product_path)
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(_KIRO_IDE_PRODUCT_MAX_BYTES + 1)
        if len(data) > _KIRO_IDE_PRODUCT_MAX_BYTES:
            return "", "Kiro IDE product metadata exceeds size limit"
        product = json.loads(data)
    except (OSError, ValueError):
        return "", "Kiro IDE product metadata is unavailable or invalid"
    if (
        not isinstance(product, dict)
        or product.get("nameShort") != "Kiro"
        or product.get("applicationName") != "kiro"
    ):
        return "", "Kiro IDE product identity is invalid"
    version = str(product.get("version") or "").strip()
    if not version or normalize_agent_version(version) != version:
        return "", "Kiro IDE product version is invalid"
    return version, ""


def _deduplicate_paths(candidates: list[str]) -> tuple[str, ...]:
    """Return path candidates once, using host-appropriate comparisons."""

    deduplicated: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        key = _path_key(candidate)
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(candidate)
    return tuple(deduplicated)


def _is_macos_host() -> bool:
    """Return whether documented macOS application locations apply."""

    return sys.platform == "darwin"


def _macos_application_roots() -> tuple[Path, ...]:
    """Return the standard system and per-user macOS application roots."""

    return (Path("/Applications"), Path(os.path.expanduser("~/Applications")))


def _macos_binary_candidates(spec: _AgentSpec) -> tuple[str, ...]:
    """Return embedded CLIs from documented macOS application bundles."""

    return tuple(
        os.fspath(root / Path(relative))
        for root in _macos_application_roots()
        for relative in spec.macos_bundle_binaries
    )


_DEFAULT_MACOS_BUNDLE_BINARIES: tuple[str, ...] = ("Cursor.app/Contents/Resources/app/bin/cursor",)


def _macos_app_bundle_for_binary(
    binary_path: str,
    bundle_relatives: tuple[str, ...] = (),
) -> Path | None:
    """Resolve a known embedded app CLI back to its application bundle."""

    if not _is_macos_host() or not binary_path:
        return None
    try:
        candidate = os.path.realpath(os.path.abspath(binary_path))
    except (OSError, ValueError):
        return None
    relatives = bundle_relatives or _DEFAULT_MACOS_BUNDLE_BINARIES
    for application_root in _macos_application_roots():
        try:
            root = os.path.realpath(os.path.abspath(os.fspath(application_root)))
        except (OSError, ValueError):
            continue
        for relative in relatives:
            relative_path = Path(relative)
            if not relative_path.parts:
                continue
            try:
                bundle = os.path.realpath(os.path.join(root, relative_path.parts[0]))
                expected = os.path.realpath(os.path.join(root, relative))
            except (OSError, ValueError):
                continue
            # A symlinked bundle or embedded CLI must remain inside the resolved
            # application root. This is the bundle equivalent of trusted-prefix
            # validation and prevents passive metadata from blessing an app that
            # escapes to an attacker-controlled location.
            if not _path_is_within(bundle, root) or not _path_is_within(expected, bundle):
                continue
            if _path_key(candidate) == _path_key(expected):
                return Path(bundle)
    return None


def _is_windows_host() -> bool:
    """Return whether native Windows lookup rules apply.

    Kept behind a helper so cross-platform tests can exercise documented
    Windows install locations without mutating ``os.name`` process-wide.
    """
    return os.name == "nt"


def _windows_binary_candidates(connector: str, binary_name: str) -> tuple[str, ...]:
    """Return exact-name candidates under this connector's Windows bin roots."""

    if not binary_name:
        return ()
    if connector == "devin":
        if _binary_command_name(binary_name) != "devin":
            return ()
        return tuple(
            os.path.join(root, "devin", "cli", "bin", "devin.exe")
            for root in _windows_current_user_local_app_data_roots()
        )
    suffix = os.path.splitext(binary_name)[1]
    names = [binary_name] if suffix else [binary_name + ext for ext in (".exe", ".cmd", ".bat", ".com")]
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    roaming_app_data = os.environ.get("APPDATA", "")
    home = os.path.expanduser("~")
    program_roots = [
        root for root in (os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")) if root
    ]

    prefixes: list[str] = []
    if local_app_data:
        prefixes.append(os.path.join(local_app_data, "Microsoft", "WinGet", "Links"))
    prefixes.extend(
        _windows_package_manager_bin_prefixes(
            local_app_data=local_app_data,
            roaming_app_data=roaming_app_data,
            home=home,
        )
    )
    configured_prefixes = _windows_configured_package_manager_bin_prefixes()
    if home:
        prefixes.extend((os.path.join(home, ".local", "bin"), os.path.join(home, "scoop", "shims")))

    if connector == "codex":
        prefixes[0:0] = [
            os.path.join(root, "Programs", "OpenAI", "Codex", "bin")
            for root in _windows_current_user_local_app_data_roots()
        ]
    elif connector == "hermes":
        prefixes[0:0] = [
            os.path.dirname(_windows_hermes_managed_executable(root))
            for root in _windows_current_user_local_app_data_roots()
        ]
    elif connector == "cursor":
        prefixes[0:0] = [
            os.path.join(root, "cursor-agent")
            for root in _windows_current_user_local_app_data_roots()
        ]
        if local_app_data:
            prefixes.insert(0, os.path.join(local_app_data, "Programs", "cursor", "resources", "app", "bin"))
    elif connector == "antigravity":
        prefixes[0:0] = [
            os.path.join(root, "agy", "bin")
            for root in _windows_current_user_local_app_data_roots()
        ]
    elif connector == "opencode" and home:
        prefixes.insert(0, os.path.join(home, ".opencode", "bin"))

    for root in program_roots:
        if connector == "codex":
            prefixes.append(os.path.join(root, "OpenAI", "Codex", "bin"))
        elif connector == "cursor":
            prefixes.append(os.path.join(root, "cursor", "resources", "app", "bin"))

    candidates: list[str] = []
    for prefix in prefixes:
        for name in names:
            candidates.append(os.path.join(prefix, name))
    for prefix in configured_prefixes:
        for name in names:
            candidate = os.path.join(prefix, name)
            if _trusted_windows_configured_binary_path(candidate, prefix):
                candidates.append(candidate)
    return tuple(candidates)


def _read_cache(*, data_dir: str | os.PathLike[str] | None = None) -> AgentDiscovery | None:
    path = _cache_path(data_dir=data_dir)
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception:
        return None

    if not isinstance(payload, dict):
        return None
    if payload.get("version") != CACHE_SCHEMA_VERSION:
        return None
    if int(payload.get("ttl_seconds", 0) or 0) != CACHE_TTL_SECONDS:
        return None

    scanned_at = str(payload.get("scanned_at") or "")
    scanned_dt = _parse_rfc3339(scanned_at)
    if scanned_dt is None:
        return None
    if _now_utc() - scanned_dt > timedelta(seconds=CACHE_TTL_SECONDS):
        return None

    raw_agents = payload.get("agents")
    if not isinstance(raw_agents, dict):
        return None

    agents: dict[str, AgentSignal] = {}
    try:
        for name in DISCOVERABLE_CONNECTORS:
            raw = raw_agents.get(name)
            if not isinstance(raw, dict):
                return None
            agents[name] = AgentSignal(
                name=str(raw.get("name") or name),
                installed=bool(raw.get("installed")),
                config_path=str(raw.get("config_path") or ""),
                binary_path=str(raw.get("binary_path") or ""),
                version=str(raw.get("version") or ""),
                error=str(raw.get("error") or ""),
                configured=bool(raw.get("configured")),
                skipped_binaries=_recorded_skipped_binaries(raw),
                kiro_cli_version=str(raw.get("kiro_cli_version") or ""),
                kiro_ide_version=str(raw.get("kiro_ide_version") or ""),
                kiro_forms=_kiro_forms_from_cache(raw.get("kiro_forms")),
                source=str(raw.get("source") or "") if raw.get("source") in _SOURCES else "",
                observed_at=str(raw.get("observed_at") or ""),
                identity=_recorded_identity(raw),
            )
    except Exception:
        return None

    return AgentDiscovery(scanned_at=scanned_at, agents=agents, cache_hit=True)


#: How long a cache update waits for another process updating the same file.
_CACHE_LOCK_SECONDS = 5.0

#: Entry key: when the entry version was read (``AgentSignal.observed_at``). An
#: entry without it was written with the file and carries the file ``scanned_at``.
_ENTRY_OBSERVED_AT = "observed_at"


@contextmanager
def _cache_update(path: Path) -> Iterator[None]:
    """Hold the cache update lock for one read, compare and write.

    Two processes can scan at the same time (a setup and a doctor run), and
    each writes when its scan ends, so the one that ends last would otherwise
    replace the newer facts of the other. A fresh account has no folder yet and
    two first writers can arrive together, so the folder is created private
    here, before the lock, and every writer takes the same lock.
    """
    # The folder is created (or tightened) the way the write does it, and
    # refused when it redirects (a link): the lock file must not be created
    # through one either.
    make_private_directory(path.parent)
    reject_reparse_path(path)
    with locked_file_update(str(path), timeout_seconds=_CACHE_LOCK_SECONDS):
        yield


def _entry_was_read(entry: Any) -> bool:
    """Whether a cached entry records an installed agent that a probe was
    asked for its version: the version it answered, or the reason it did not
    (a timeout after the executable changed). Both are readings; an entry that
    was never probed is not."""
    return (
        isinstance(entry, dict)
        and bool(entry.get("installed"))
        and str(entry.get("error") or "") != VERSION_NOT_PROBED
    )


def _current_signal(signal: AgentSignal) -> AgentSignal:
    """*signal* while the executable at its path is still the one that
    answered; otherwise installed and not probed.

    Between the probe and the moment a result is used (written to the cache,
    or handed back to a caller) the file can be replaced, or its link moved. A
    version read from the one that went away is not the version of the one
    that is there now, and neither is the absence of one, so the result is
    dropped: the next reader probes again instead of trusting (or refusing on)
    the old answer. A signal that carries no identity (an older cache file, a
    hand-built signal) is returned as it is.
    """
    if (
        signal.identity
        and signal.installed
        and signal.binary_path
        and _executable_identity(signal.binary_path) != signal.identity
    ):
        return replace(
            signal,
            version="",
            kiro_cli_version="",
            kiro_ide_version="",
            kiro_forms=[],
            skipped_binaries=(),
            identity=[],
            error=VERSION_NOT_PROBED,
        )
    return signal


def _entry_for_cache(signal: AgentSignal, observed_at: str) -> dict[str, Any]:
    """The cache entry for *signal*, built at the moment it is written."""
    return {**asdict(_current_signal(signal)), _ENTRY_OBSERVED_AT: observed_at}


def _executable_replaced_since_read(path: str, recorded: list[Any]) -> bool:
    """Whether the version read from the executable at *path* is no longer the
    version of the file there.

    The version belongs to the file that answered, named by the identity taken
    before it was probed (:func:`_executable_identity`), and is trusted only
    while the file now is that one. A file that cannot be read now is changed:
    it was removed, and whatever is installed there next is another file. A
    reading that records no identity (a cache written before identities
    existed) is changed too: nothing says which file it was read from, so it
    is read again and rewritten with its identity, not judged by file times.
    """
    current = _executable_identity(path) if path else []
    return not current or not recorded or recorded != current


def _entry_executable_changed(entry: Any) -> bool:
    """Whether the version a cached *entry* records belongs to an executable
    that is no longer the one at its path (:func:`_executable_replaced_since_read`).

    Judged from the entry alone, so a peer scan that could not read the
    executable (a timeout, or one that kept changing so that nothing was
    selected) is still told apart from a slow answer of an unchanged one. An
    entry that records no identity is always changed.
    """
    if not isinstance(entry, dict) or not str(entry.get("version") or ""):
        return False
    path = str(entry.get("binary_path") or "")
    if not path:
        return False
    return _executable_replaced_since_read(path, _recorded_identity(entry))


def _entry_selected_elsewhere(entry: Any, fresh: AgentSignal) -> bool:
    """Whether a scan selected another executable than the one the version of a
    cached *entry* was read from (the launch order moved to a new install while
    the old file is still on disk): that version says nothing about the file
    the scan selected, however the scan fared reading it. A scan that selected
    nothing (the agent is not found) does not say."""
    if not isinstance(entry, dict) or not str(entry.get("version") or ""):
        return False
    recorded = _recorded_identity(entry)
    cached_path = str(recorded[0]) if recorded else ""
    selected_path = fresh.binary_path if fresh.installed else ""
    selected = str(fresh.identity[0]) if fresh.identity else _resolved_path(selected_path)
    return bool(cached_path and selected and os.path.normcase(cached_path) != os.path.normcase(selected))


def _resolved_path(path: str) -> str:
    try:
        return os.path.realpath(path) if path else ""
    except (OSError, ValueError):
        return ""


def _entry_observed_at(entry: dict[str, Any], payload: dict[str, Any]) -> datetime | None:
    return _parse_rfc3339(str(entry.get(_ENTRY_OBSERVED_AT) or payload.get("scanned_at") or ""))


def _signal_observed_at(signal: AgentSignal, disc: AgentDiscovery) -> datetime | None:
    """When the scan read the version of *signal*; the scan time when the
    signal does not say."""
    return _parse_rfc3339(signal.observed_at) or _parse_rfc3339(disc.scanned_at)


def _cached_entry_is_newer(entry: Any, payload: dict[str, Any], read_at: datetime | None) -> bool:
    """Whether a cached entry holds a reading (a version, or a probe that
    could not read one) taken after *read_at*, the time the scan being written
    took its own. Such an entry is newer evidence and stays, whichever scan
    started first or ended last: a later unread result for an executable that
    changed is not put back to the version of the one it replaced. Equal times
    are not proof of order, so the scan being written wins then. An entry whose
    version belongs to an executable replaced since is no evidence at all
    (:func:`_entry_executable_changed`): it is judged here, when it would be
    kept, so a late writer cannot restore it."""
    if read_at is None or not _entry_was_read(entry) or _entry_executable_changed(entry):
        return False
    observed = _entry_observed_at(entry, payload)
    return observed is not None and observed > read_at


def _read_cache_payload(path: Path) -> dict[str, Any] | None:
    """The cache file as written by this schema, else None."""
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    if (
        not isinstance(payload, dict)
        or payload.get("version") != CACHE_SCHEMA_VERSION
        or not isinstance(payload.get("agents"), dict)
    ):
        return None
    return payload


def _write_cache(
    disc: AgentDiscovery,
    *,
    data_dir: str | os.PathLike[str] | None = None,
) -> bool:
    """Write one complete scan, keeping an entry a newer scan already read.

    Another process can read a version later than this scan did, and publish
    it, while this one is still writing; that version is the newer fact and is
    replaced by nothing here.
    """
    target_dir = Path(data_dir) if data_dir else default_data_path()
    path = _cache_path(data_dir=target_dir)
    try:
        with _cache_update(path):
            # Built inside the lock: a writer that waited for it must not
            # write what was true before the wait.
            agents = {
                name: _entry_for_cache(signal, signal.observed_at or disc.scanned_at)
                for name, signal in disc.agents.items()
            }
            existing = _read_cache_payload(path)
            if existing is not None:
                for name, entry in existing["agents"].items():
                    if name in agents and _cached_entry_is_newer(
                        entry, existing, _signal_observed_at(disc.agents[name], disc)
                    ):
                        observed = _format_rfc3339(_entry_observed_at(entry, existing))
                        agents[name] = {**entry, _ENTRY_OBSERVED_AT: observed}
            payload = {
                "version": CACHE_SCHEMA_VERSION,
                "scanned_at": disc.scanned_at,
                "ttl_seconds": CACHE_TTL_SECONDS,
                "agents": agents,
            }
            body = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            atomic_write_private_bytes(path, body.encode("utf-8"))
        return True
    except (OSError, TypeError, ValueError):
        return False


def _scan_read_version(signal: AgentSignal) -> bool:
    """Whether a scan observed an installed agent and read a version from it."""
    return signal.installed and bool(signal.version or signal.kiro_cli_version or signal.kiro_ide_version)


def _publish_agent_signal(
    disc: AgentDiscovery,
    name: str,
    *,
    data_dir: str | os.PathLike[str] | None = None,
) -> bool:
    """Record one agent signal from a scan in the discovery cache and leave
    every other entry as the cache holds it.

    A scan made for one connector can miss an unrelated peer for a moment (a
    slow or unreadable CLI), and the gateway reads each peer version from this
    cache, so publishing the whole scan would erase a version a peer was
    reviewed at. A peer the scan did read (installed, with a version) is a
    newer fact than the cache holds and replaces it, whichever way the version
    moved: the gateway admits a peer by the version in this file. A peer the
    scan could not read keeps its cached entry. An entry whose version was
    read after this scan read its own is newer still and stays (the read,
    compare and write are one locked step, so a scan that ends late cannot put
    back what a later reading found, however the scans overlapped). A missing or unreadable cache has nothing to keep
    and takes the scan, and so does one past its time limit: no one reads it
    any more, so none of its entries is evidence to keep, and the scan (which
    reads every enrolled peer) is the refresh `agent discover --refresh` would
    write (GAP-0752, GAP-0882). A scan that lacks a catalog entry is not a
    cache anyone could read, so it is never written whole.
    """
    signal = disc.agents.get(name)
    if signal is None:
        return False
    path = _cache_path(data_dir=data_dir)
    try:
        with _cache_update(path):
            payload = _read_cache_payload(path)
            if payload is not None:
                scanned = _parse_rfc3339(str(payload.get("scanned_at") or ""))
                if scanned is not None and _now_utc() - scanned <= timedelta(seconds=CACHE_TTL_SECONDS):
                    for peer, fresh in disc.agents.items():
                        cached_peer = payload["agents"].get(peer)
                        if (
                            peer != name
                            and not _scan_read_version(fresh)
                            and not _entry_executable_changed(cached_peer)
                            and not _entry_selected_elsewhere(cached_peer, fresh)
                        ):
                            continue
                        read_at = _signal_observed_at(fresh, disc)
                        if _cached_entry_is_newer(cached_peer, payload, read_at):
                            continue
                        payload["agents"][peer] = _entry_for_cache(fresh, fresh.observed_at or disc.scanned_at)
                    body = json.dumps(payload, indent=2, sort_keys=True) + "\n"
                    atomic_write_private_bytes(path, body.encode("utf-8"))
                    return True
    except (OSError, TypeError, ValueError):
        return False
    # Nothing current to keep: the scan is the cache (written outside the
    # lock above, which the full write takes itself).
    if not set(DISCOVERABLE_CONNECTORS) <= set(disc.agents):
        return False
    return _write_cache(disc, data_dir=data_dir)


def publish_verified_agent(
    name: str,
    *,
    binary_path: str,
    version: str,
    data_dir: str | os.PathLike[str] | None = None,
) -> bool:
    """Record the executable and version a setup verified for one connector.

    Native Windows OpenCode setup selects its executable through the protected
    selection and runs no discovery scan, so the cache doctor reads never heard
    of the install and doctor failed a healthy fresh setup until
    ``agent discover --refresh`` (GAP-0882). This writes that one entry the way
    a scan would have: a readable cache keeps every other entry as it is
    (:func:`_publish_agent_signal`); a missing, unreadable or expired one is
    replaced by a scan of the host that carries the verified entry. Admission
    never comes from this cache, so nothing that goes wrong here (a write, or
    the host scan that stands in for a missing cache) may refuse a setup whose
    executable the protected selection already verified: every failure is a
    False return and the caller names the refresh step.
    """
    if not binary_path or not version:
        return False
    try:
        return _publish_verified_agent(name, binary_path, version, data_dir)
    except Exception:  # noqa: BLE001 - optional doctor evidence; see the docstring.
        return False


def _publish_verified_agent(
    name: str,
    binary_path: str,
    version: str,
    data_dir: str | os.PathLike[str] | None,
) -> bool:
    config_path = _agent_config_path(name, include_workspace_config=False)
    verified = AgentSignal(
        name=name,
        installed=True,
        config_path=config_path,
        binary_path=binary_path,
        version=version,
        error="",
        configured=bool(config_path),
        identity=_executable_identity(binary_path),
        observed_at=_format_rfc3339(_now_utc()),
    )
    if _read_cache(data_dir=data_dir) is not None:
        solo = AgentDiscovery(scanned_at=verified.observed_at, agents={name: verified}, cache_hit=False)
        if _publish_agent_signal(solo, name, data_dir=data_dir):
            return True
    scan = discover_with_probes([], use_cache=False, refresh=True, data_dir=data_dir, persist_cache=False)
    scan.agents[name] = verified
    return _publish_agent_signal(scan, name, data_dir=data_dir)


def _cache_path(*, data_dir: str | os.PathLike[str] | None = None) -> Path:
    return (Path(data_dir) if data_dir else default_data_path()) / CACHE_FILENAME


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _format_rfc3339(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_rfc3339(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _normalize_connector(value: str | None) -> str:
    if not value:
        return ""
    name = value.strip().lower()
    if name in {"claude-code", "claude_code", "claude"}:
        return "claudecode"
    return name


def _ordered_connector_names(disc: AgentDiscovery) -> list[str]:
    names: list[str] = []
    for name in DISCOVERY_PRECEDENCE:
        if name in disc.agents:
            names.append(name)
    for name in DISCOVERABLE_CONNECTORS:
        if name in disc.agents and name not in names:
            names.append(name)
    return names


def _display_path(path: str) -> str:
    return path or "-"


def _render_plain_table(disc: AgentDiscovery) -> str:
    lines = ["Agent discovery (cached)" if disc.cache_hit else "Agent discovery"]
    lines.append("connector | installed | configured | active/mode | config | binary | version/error")
    for name in _ordered_connector_names(disc):
        signal = disc.agents[name]
        lines.append(
            " | ".join(
                [
                    signal.name,
                    "yes" if signal.installed else "no",
                    "yes" if signal.configured else "no",
                    signal.mode if signal.active else "no",
                    _display_path(signal.config_path),
                    _display_path(signal.binary_path),
                    _display_detail(signal),
                ]
            )
        )
    return "\n".join(lines) + "\n"
