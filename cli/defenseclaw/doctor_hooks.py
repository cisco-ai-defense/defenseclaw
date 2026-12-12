# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Passive validation for every accepted native-Windows hook connector.

This module never starts a configured hook command. Agent hook configuration is
untrusted input, so Doctor only parses those command lines and inspects their
resolved launcher/setup evidence on disk. Codex is the narrow exception to a
fully passive check: explicit Setup evidence binds one trusted Codex executable
into the protected hook contract lock, and Doctor may start that exact binary's
app-server with a bounded/no-console RPC to re-read effective cloud/admin hook
policy. The registered hook command remains data and is never executed.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import json
import ntpath
import os
import queue
import re
import shlex
import stat
import subprocess
import sys
import threading
import time
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import yaml

from defenseclaw import codex_toml, connector_paths
from defenseclaw.connector_contracts import (
    compare_agent_versions,
    normalize_agent_version,
    resolve_connector_contract,
)
from defenseclaw.hook_guard_matrix import TOOL_GUARD_HOOKS
from defenseclaw.hook_integrity import (
    HERMES_ALLOWLIST_FILE,
    HOOK_GUARD_NAME,
    LAUNCHER_REINSTALL_STEP,
    claude_launcher_guard_view,
    hermes_approved_pairs,
    hermes_command_hash,
    hermes_command_written,
    hermes_recorded_kept_commands,
    hook_guard_problem,
)
from defenseclaw.inventory.plugin_identity import is_link_or_reparse
from defenseclaw.winquote import (
    powershell_literal,
    powershell_literal_before_typographic_quotes,
    powershell_literal_body,
    powershell_literal_is_current,
    powershell_literal_value,
    split_windows_words,
)

_SAFE_PATHEXT = (".exe", ".cmd")
_HOOK_RUNTIME_STATE_MAX_BYTES = 64 << 10
_HOOK_RUNTIME_EXECUTABLE_MAX_BYTES = 256 << 20
_WINDOWS_KF_FLAG_NO_PACKAGE_REDIRECTION = 0x00010000
_MANAGED_MARKER = re.compile(r"(?im)^\s*(?:#|rem\s+)\s*defenseclaw-managed-hook\s+v(\d+)\b")
_EXPECTED_CONTRACTS = {
    "codex": frozenset(
        {
            "codex-hooks-v1",
            "codex-hooks-v2",
            "codex-hooks-v3",
            "codex-hooks-v3-generic",
            "codex-hooks-v4",
        }
    ),
    "claudecode": frozenset({"claudecode-hooks-v1", "claudecode-hooks-v2"}),
    "copilot": frozenset({"copilot-hooks-v1", "copilot-hooks-v2"}),
    "devin": frozenset({"devin-hooks-v1"}),
    "antigravity": frozenset({"antigravity-hooks-v2"}),
    "hermes": frozenset({"hermes-hooks-v1", "hermes-hooks-v2"}),
}
_CODEX_HOOK_SPECS = {
    "SessionStart": ("session_start", "startup|resume|clear", 30),
    "UserPromptSubmit": ("user_prompt_submit", None, 30),
    "PreToolUse": ("pre_tool_use", "*", 30),
    "PermissionRequest": ("permission_request", "*", 30),
    "PostToolUse": ("post_tool_use", "*", 30),
    "SubagentStart": ("subagent_start", "*", 30),
    "SubagentStop": ("subagent_stop", "*", 90),
    "PreCompact": ("pre_compact", None, 30),
    "PostCompact": ("post_compact", None, 30),
    "Stop": ("stop", None, 90),
    "SessionEnd": ("session_end", None, 3),
}
_CODEX_CONTRACT_EVENTS = {
    "codex-hooks-v1": (
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "Stop",
    ),
    "codex-hooks-v2": (
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "PreCompact",
        "PostCompact",
        "Stop",
    ),
    "codex-hooks-v3": (
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "SubagentStart",
        "SubagentStop",
        "PreCompact",
        "PostCompact",
        "Stop",
    ),
    "codex-hooks-v3-generic": (
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "SubagentStart",
        "SubagentStop",
        "PreCompact",
        "PostCompact",
        "Stop",
    ),
    "codex-hooks-v4": (
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "SubagentStart",
        "SubagentStop",
        "PreCompact",
        "PostCompact",
        "Stop",
        "SessionEnd",
    ),
}
_CODEX_SESSION_START_MATCHERS = {
    "codex-hooks-v1": "startup|resume|clear",
    "codex-hooks-v2": "startup|resume|clear",
    "codex-hooks-v3": "startup|resume|clear|compact",
    "codex-hooks-v3-generic": "startup|resume|clear|compact",
    "codex-hooks-v4": "startup|resume|clear|compact",
}
_CODEX_BOUND_HOOK_PAIRS = frozenset(
    (event, contract_id)
    for contract_id, events in _CODEX_CONTRACT_EVENTS.items()
    for event in events
)
_CODEX_KNOWN_HOOK_EVENTS = frozenset(event for event, _contract_id in _CODEX_BOUND_HOOK_PAIRS)
_CODEX_TRUSTED_CONTRACTS = frozenset(
    {"codex-hooks-v2", "codex-hooks-v3", "codex-hooks-v3-generic", "codex-hooks-v4"}
)
_CODEX_POLICY_TIMEOUT_SECONDS = 20.0
# A Codex app-server that does not answer in time is slow, not a policy block
# (GAP-2190): doctor retries it once and then reports a WARN.
CODEX_PROBE_TIMEOUT_STATE = "probe-timeout"


def _codex_probe_timeout_detail(response_id: int) -> str:
    return (
        f"Codex app-server did not answer the policy probe within {_CODEX_POLICY_TIMEOUT_SECONDS:g} s "
        f"(timed out waiting for Codex policy response {response_id}); the host or Codex is slow"
    )
_CODEX_POLICY_MESSAGE_LIMIT = 2 * 1024 * 1024
_CLAUDE_FILE_CHANGED_MATCHER = ".+"
_REPAIR = {
    "codex": "defenseclaw setup codex --yes --restart",
    "claudecode": "defenseclaw setup claude-code --yes --restart",
    "copilot": "defenseclaw setup copilot --yes --restart",
    "antigravity": "defenseclaw setup antigravity --yes --restart",
    "devin": "defenseclaw setup devin --yes --restart",
    "hermes": "defenseclaw setup hermes --yes --restart",
}
_DEVIN_EVENTS = (
    "PreToolUse",
    "PostToolUse",
    "PermissionRequest",
    "UserPromptSubmit",
    "Stop",
    "PostCompaction",
    "SessionStart",
    "SessionEnd",
)

_CLAUDE_REQUIRED_HOOKS: dict[str, tuple[str | None, int]] = {
    "SessionStart": ("startup|resume|clear|compact|fork", 30),
    "InstructionsLoaded": ("*", 30),
    "UserPromptSubmit": (None, 30),
    "UserPromptExpansion": (None, 30),
    "MessageDisplay": (None, 10),
    "PreToolUse": ("*", 30),
    "PermissionRequest": ("*", 30),
    "PostToolUse": ("*", 30),
    "PostToolUseFailure": ("*", 30),
    "PostToolBatch": (None, 90),
    "PermissionDenied": ("*", 30),
    "Notification": ("*", 30),
    "SubagentStart": ("*", 30),
    "SubagentStop": ("*", 90),
    "TaskCreated": (None, 30),
    "TaskCompleted": (None, 30),
    "Stop": (None, 90),
    "StopFailure": ("*", 30),
    "TeammateIdle": (None, 30),
    "ConfigChange": ("*", 30),
    "CwdChanged": (None, 30),
    "DirectoryAdded": (None, 30),
    "FileChanged": (_CLAUDE_FILE_CHANGED_MATCHER, 30),
    "WorktreeRemove": (None, 30),
    "PreCompact": ("*", 30),
    "PostCompact": ("*", 30),
    "SessionEnd": (None, 60),
    "Elicitation": ("*", 30),
    "ElicitationResult": ("*", 30),
}

_CLAUDE_CONTRACT_EVENTS = {
    "claudecode-hooks-v1": tuple(
        event for event in _CLAUDE_REQUIRED_HOOKS if event != "DirectoryAdded"
    ),
    "claudecode-hooks-v2": tuple(_CLAUDE_REQUIRED_HOOKS),
}

_COPILOT_CONTRACT_EVENTS = {
    "copilot-hooks-v1": (
        "sessionStart",
        "sessionEnd",
        "userPromptSubmitted",
        "preToolUse",
        "postToolUse",
        "postToolUseFailure",
        "permissionRequest",
        "agentStop",
        "subagentStart",
        "subagentStop",
        "errorOccurred",
        "preCompact",
        "notification",
    ),
    "copilot-hooks-v2": (
        "sessionStart",
        "sessionEnd",
        "userPromptSubmitted",
        "userPromptTransformed",
        "preToolUse",
        "postToolUse",
        "postToolUseFailure",
        "permissionRequest",
        "agentStop",
        "subagentStart",
        "subagentStop",
        "errorOccurred",
        "preCompact",
        "notification",
    ),
}
_COPILOT_REQUIRED_HOOKS = _COPILOT_CONTRACT_EVENTS["copilot-hooks-v2"]

_COPILOT_POWERSHELL_COMMAND = re.compile(
    r"^& '((?:[^']|'')+copilot-hook\.ps1)' -Event '([^']+)'$",
    re.IGNORECASE,
)
_COPILOT_ADAPTER_HOOK_BINARY = re.compile(r"(?m)^\$hook = '((?:[^']|'')+)'\r?$")
_COPILOT_ADAPTER_TIMEOUT_MS = 25_000
_COPILOT_ADAPTER_TIMEOUT = re.compile(r"(?m)^\$timeoutMS = (\d+)\r?$")
_COPILOT_ADAPTER_TIMEOUT_ASSIGNMENT = f"$timeoutMS = {_COPILOT_ADAPTER_TIMEOUT_MS}"
_COPILOT_ADAPTER_MAX_BYTES = 128 * 1024

# Every Antigravity event Setup registers uses the matcher and timeout of the
# PreToolUse row of the shared tool-guard table.
_ANTIGRAVITY_GUARD = TOOL_GUARD_HOOKS["antigravity"]

_ANTIGRAVITY_REQUIRED_HOOKS: dict[str, bool] = {
    "PreInvocation": False,
    "PreToolUse": True,
    "PostToolUse": True,
    "PostInvocation": False,
    "Stop": False,
}

_HERMES_REQUIRED_HOOKS: dict[str, str | None] = {
    "pre_tool_call": ".*",
    "post_tool_call": ".*",
    "transform_terminal_output": None,
    "transform_tool_result": None,
    "transform_llm_output": None,
    "pre_llm_call": None,
    "post_llm_call": None,
    "pre_verify": None,
    "pre_api_request": None,
    "post_api_request": None,
    "api_request_error": None,
    "on_session_start": None,
    "on_session_end": None,
    "on_session_finalize": None,
    "on_session_reset": None,
    "subagent_start": None,
    "subagent_stop": None,
    "pre_gateway_dispatch": None,
    "pre_approval_request": None,
    "post_approval_response": None,
    "kanban_task_claimed": None,
    "kanban_task_completed": None,
    "kanban_task_blocked": None,
}


@dataclass(frozen=True)
class WindowsHookCheck:
    state: str
    detail: str
    command: str = ""
    target: str = ""
    raw_target: str = ""
    repair: str = ""
    # Set only by the Hermes execution probe once the exact registered target
    # ran and answered. A pending-reload Hermes registration is a warning only
    # then; an unproven one stays a failure (GAP-0586, GAP-1298).
    execution_proven: bool = False

    @property
    def healthy(self) -> bool:
        return self.state == "healthy"

    @property
    def runtime_description(self) -> str:
        """Describe the registered runtime without executing command text.

        A healthy resolved target is safe to render directly after the
        ownership and containment checks below.  Failed targets, unresolved
        targets, and malformed commands remain untrusted input, so ``repr``
        keeps control characters inert in Doctor's human output while still
        showing the operator the exact registration that needs repair.
        """
        if self.target:
            runtime = f"runtime_path={_display_path(self.target, trusted=self.healthy)}"
        elif self.raw_target:
            runtime = f"runtime_path={_display_path(self.raw_target)}"
        elif self.command:
            runtime = f"runtime_command={_display_command(self.command)!r}"
        else:
            runtime = "runtime_path=unresolved"
        if self.healthy:
            return runtime
        return f"{runtime} runtime_state={self.state} runtime_error={self.detail}"


class _InspectionError(Exception):
    def __init__(self, state: str, detail: str, *, repair: str = "") -> None:
        super().__init__(detail)
        self.state = state
        self.detail = detail
        # The command that fixes it, when DefenseClaw has one (doctor's Next step).
        self.repair = repair


class _WindowsGUID(ctypes.Structure):
    _fields_ = (
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    )


def _windows_known_folder_path(folder_id: str) -> str:
    """Resolve a Known Folder for the explicit current-process token.

    Passing a null token to ``SHGetKnownFolderPath`` can consult process-level
    profile overrides. Connector test and agent processes legitimately set
    ``USERPROFILE`` and ``LOCALAPPDATA``, so bind the lookup to the same token
    that native Setup uses. ``KF_FLAG_NO_PACKAGE_REDIRECTION`` also prevents a
    packaged desktop agent from moving that trust boundary into its package
    cache.
    """
    if os.name != "nt" or not hasattr(ctypes, "windll"):
        return ""
    raw = uuid.UUID(folder_id).bytes_le
    guid = _WindowsGUID.from_buffer_copy(raw)
    result = ctypes.c_void_p()
    token = ctypes.c_void_p()
    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32
    shell32 = ctypes.windll.shell32
    ole32 = ctypes.windll.ole32

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.OpenProcessToken.restype = ctypes.c_int
    shell32.SHGetKnownFolderPath.argtypes = [
        ctypes.POINTER(_WindowsGUID),
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None

    # TOKEN_QUERY | TOKEN_IMPERSONATE, as required when a non-null token is
    # supplied to SHGetKnownFolderPath.
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        0x0008 | 0x0004,
        ctypes.byref(token),
    ):
        return ""
    try:
        try:
            status = int(
                shell32.SHGetKnownFolderPath(
                    ctypes.byref(guid),
                    _WINDOWS_KF_FLAG_NO_PACKAGE_REDIRECTION,
                    token,
                    ctypes.byref(result),
                )
            )
            if status != 0 or not result.value:
                return ""
            return os.path.abspath(ctypes.wstring_at(result.value))
        finally:
            if result.value:
                ole32.CoTaskMemFree(result)
    finally:
        kernel32.CloseHandle(token)


def _windows_system_powershell_path() -> str:
    """Return the immutable system Windows PowerShell path used by hook setup."""
    if os.name != "nt":
        # Deterministic contract path for non-Windows schema/unit tests. Native
        # Windows validation below always uses GetSystemDirectoryW.
        return r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    if not hasattr(ctypes, "windll"):
        return ""
    buffer = ctypes.create_unicode_buffer(32_768)
    get_system_directory = ctypes.windll.kernel32.GetSystemDirectoryW
    get_system_directory.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_system_directory.restype = ctypes.c_uint
    length = int(get_system_directory(buffer, len(buffer)))
    if length == 0 or length >= len(buffer):
        return ""
    return ntpath.normpath(
        ntpath.join(
            buffer.value,
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe",
        )
    )


def _windows_system_cmd_path() -> str:
    """Return the system cmd.exe path the direct Codex hook command names
    (windowsSystemCmdExe in internal/gateway/connector/helpers.go)."""
    powershell = _windows_system_powershell_path()
    if not powershell:
        return ""
    return ntpath.join(ntpath.dirname(ntpath.dirname(ntpath.dirname(powershell))), "cmd.exe")


# The direct Codex hook command Setup writes since GAP-1908
# (windowsCmdDirectHookCommand in internal/gateway/connector/helpers.go):
#
#   <system>\cmd.exe /d /v:off /c "<launcher>" <arguments>
#
# Setup writes it only for a launcher path of letters, digits, spaces and
# \ : . _ - ~ and bare arguments of letters, digits and . _ -, so neither
# PowerShell nor cmd.exe can expand, split or redirect anything in it; any
# other launcher path keeps the encoded PowerShell bridge.
_CMD_DIRECT_SWITCHES = ("/d", "/v:off", "/c")
_CMD_DIRECT_TOKEN = re.compile(r"[A-Za-z0-9._-]+")
_CMD_DIRECT_FORBIDDEN = frozenset("\r\n\x00|<>&^%!()@$`\x27;,=")


def _cmd_direct_path(path: str) -> bool:
    """Report a launcher path the direct form carries (windowsCmdDirectPath, quoted)."""
    if len(path) >= 4 and path[0].isascii() and path[0].isalpha() and path[1:3] == ":\\":
        rest, separator, allowed = path[3:], "\\", "\\._-~ "
    elif os.name != "nt" and path.startswith("/"):
        # POSIX fixture paths of the non-Windows unit tests; a Windows
        # registration always names a drive path.
        rest, separator, allowed = path[1:], "/", "/._-~ "
    else:
        return False
    if not rest or rest.endswith(separator) or separator * 2 in rest:
        return False
    return all(char.isalpha() or unicodedata.category(char) == "Nd" or char in allowed for char in rest)


def _codex_cmd_direct_parts(command: str) -> tuple[str, list[str]] | None:
    """The launcher and arguments of an exact direct Codex hook command, or None.

    The command must be byte for byte what Setup renders for its launcher and
    arguments, so a lookalike (another cmd.exe, other switches, an unquoted
    or differently quoted launcher, shell metacharacters) stays foreign.
    """
    started = _codex_cmd_direct_start(command)
    if started is None:
        return None
    target, args = started
    if ntpath.basename(target).casefold() == HOOK_GUARD_NAME and args[:1] == [_CODEX_SIBLING_GUARD]:
        # The guarded start (rel-1-0-6 GAP-0676): on the events Codex can
        # block, the guard program starts the defenseclaw-hook.exe beside it
        # and answers Codex's block when that launcher cannot start.
        return _guard_launcher(target), args[1:]
    return target, args


def _codex_cmd_direct_start(command: str) -> tuple[str, list[str]] | None:
    """The program and arguments an exact direct Codex hook command starts, or None."""
    value = command.strip()
    if any(char in _CMD_DIRECT_FORBIDDEN for char in value):
        return None
    try:
        parts = _split_windows(value)
    except _InspectionError:
        return None
    if len(parts) < 6 or tuple(parts[1:4]) != _CMD_DIRECT_SWITCHES:
        return None
    system_cmd = _windows_system_cmd_path()
    if not system_cmd or parts[0].casefold() != system_cmd.casefold():
        return None
    target, args = parts[4], parts[5:]
    if not _cmd_direct_path(target) or not all(_CMD_DIRECT_TOKEN.fullmatch(arg) for arg in args):
        return None
    if value != parts[0] + " /d /v:off /c \"" + target + "\" " + " ".join(args):
        return None
    return target, args


# The guard argv of the guarded Codex start (hookguard.SiblingSubcommand).
_CODEX_SIBLING_GUARD = "launcher-guard-sibling"

# The guarded Devin start (hookguard.DevinSubcommand, rel-1-0-6 GAP-0676):
# per-user Setup writes it on the events Devin can block with a prompt or tool
# answer when the guard program sits beside the launcher; the guard starts
# that launcher with `hook --connector devin`.
_DEVIN_GUARD = "launcher-guard-devin"
_DEVIN_GUARDED_EVENTS = frozenset({"PreToolUse", "PermissionRequest", "UserPromptSubmit"})
_DEVIN_HOOK_ARGS = ["hook", "--connector", "devin"]


def _devin_bash_word(path: str) -> str:
    """windowsDevinBashHookCommand's single-quoted program word."""
    return "'" + path.replace("'", "'\\''") + "'"


def _devin_guarded_start(command: str) -> tuple[str, str] | None:
    """The guard program and event of an exact guarded Devin command, or None.

    The command must be byte for byte what Setup renders: a forward-slash
    absolute guard path in Devin's single-quoted word, then the guard argv.
    """
    value = command.strip()
    if not value.startswith("'"):
        return None
    try:
        parts = shlex.split(value, posix=True)
    except ValueError:
        return None
    if len(parts) != 6 or parts[1] != _DEVIN_GUARD or parts[3:] != _DEVIN_HOOK_ARGS:
        return None
    guard, event = parts[0], parts[2]
    if (
        ntpath.basename(guard).casefold() != HOOK_GUARD_NAME
        or "\\" in guard
        # POSIX fixture paths of the non-Windows unit tests, as _cmd_direct_path.
        or not (ntpath.isabs(guard) or (os.name != "nt" and guard.startswith("/")))
        or not _CMD_DIRECT_TOKEN.fullmatch(event)
    ):
        return None
    if value != " ".join([_devin_bash_word(guard), _DEVIN_GUARD, event, *_DEVIN_HOOK_ARGS]):
        return None
    return guard, event


def _guard_launcher(guard: str) -> str:
    """The defenseclaw-hook.exe in the folder of *guard*, the launcher it starts."""
    name = ntpath.basename(guard)
    return guard[: len(guard) - len(name)] + "defenseclaw-hook.exe"


# The guarded Antigravity start (hookguard.AntigravitySubcommand, issue #1553):
# per-user Setup writes it on PreToolUse when the guard sits beside a
# whitespace-free launcher path, avoiding PowerShell -EncodedCommand.
_ANTIGRAVITY_GUARD_SUBCOMMAND = "launcher-guard-antigravity"
_ANTIGRAVITY_GUARDED_EVENTS = frozenset({"PreToolUse"})


def _antigravity_guarded_start(command: str) -> tuple[str, str] | None:
    """The guard program and event of an exact guarded Antigravity command, or None.

    The command must be byte for byte what Setup renders: a whitespace-free
    absolute guard path followed by the event-bound guard argv.
    """
    value = command.strip()
    parts = value.split()
    if (
        len(parts) != 8
        or parts[1] != _ANTIGRAVITY_GUARD_SUBCOMMAND
        or parts[2] not in _ANTIGRAVITY_GUARDED_EVENTS
        or parts[3:] != ["hook", "--connector", "antigravity", "--event", parts[2]]
    ):
        return None
    guard, event = parts[0], parts[2]
    is_drive_abs = (
        len(guard) >= 3
        and guard[0].isascii()
        and guard[0].isalpha()
        and guard[1] == ":"
        and guard[2] in "\\/"
    )
    if (
        any(ch in guard for ch in "\"'\r\n\x00|<>")
        or ntpath.basename(guard).casefold() != HOOK_GUARD_NAME
        or not (is_drive_abs or (os.name != "nt" and guard.startswith("/")))
        or not _CMD_DIRECT_TOKEN.fullmatch(event)
    ):
        return None
    if value != " ".join(
        [guard, _ANTIGRAVITY_GUARD_SUBCOMMAND, event, "hook", "--connector", "antigravity", "--event", event]
    ):
        return None
    return guard, event


def _hook_guard_start(command: str, connector: str) -> str:
    """The hook guard program a guarded Antigravity, Codex or Devin command starts, else ""."""
    if connector == "antigravity":
        guarded = _antigravity_guarded_start(command)
        return guarded[0] if guarded else ""
    if connector == "devin":
        guarded = _devin_guarded_start(command)
        return guarded[0] if guarded else ""
    if connector == "codex":
        started = _codex_cmd_direct_start(command)
        if (
            started
            and ntpath.basename(started[0]).casefold() == HOOK_GUARD_NAME
            and started[1][:1] == [_CODEX_SIBLING_GUARD]
        ):
            return started[0]
    return ""


def _launcher_start_message(agent: str) -> str:
    """hookguard.LauncherMessage(agent, false), the sentence of a launcher that cannot start."""
    return (
        f"DefenseClaw blocked this: its {agent} hook launcher cannot start. "
        "Run the DefenseClaw installer again to repair it."
    )


def _codex_launcher_block(event: str, contract: str, message: str) -> dict[str, Any] | None:
    """hookguard.CodexBlock: Codex's block of event, None where a launcher that cannot start gets none."""
    if event == "PreToolUse":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": message,
            }
        }
    if event == "PermissionRequest":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": {"behavior": "deny", "message": message},
            }
        }
    if event in {"UserPromptSubmit", "PostToolUse"}:
        return {"decision": "block", "reason": message}
    if event in {"SessionStart", "PreCompact", "PostCompact"} and contract in {
        "codex-hooks-v3",
        "codex-hooks-v3-generic",
        "codex-hooks-v4",
    }:
        return {"continue": False, "stopReason": message}
    return None


def _launcher_start_answer(connector: str, event: str, contract: str) -> str | None:
    """The statements a per-user bridge answers a launcher that cannot start with.

    It mirrors launcherStartAnswer.powershell (rel-1-0-6 GAP-0676): None for a
    bridge Setup renders without the answer.
    """
    if connector == "kiro":
        agent, stdout, code = "Kiro", "", 2
    elif connector == "antigravity":
        if event != "PreToolUse":
            return None
        agent, code = "Antigravity", 0
        stdout = json.dumps(
            {"decision": "deny", "reason": _launcher_start_message(agent)}, separators=(",", ":"), sort_keys=True
        )
    elif connector == "codex":
        agent, code = "Codex", 0
        block = _codex_launcher_block(event, contract, _launcher_start_message(agent))
        if block is None:
            return None
        stdout = json.dumps(block, separators=(",", ":"), sort_keys=True)
    else:
        return None
    sentence = powershell_literal(_launcher_start_message(agent))
    text = (
        "try { [Console]::Error.WriteLine(" + sentence + ") } catch { "
        "Microsoft.PowerShell.Utility\\Write-Error -Message " + sentence + " -ErrorAction Continue }; "
    )
    if stdout:
        text += powershell_literal(stdout) + "; "
    return text + f"exit {code}"


def _repair_detail(connector: str, detail: str, *, configured_mode: str = "") -> str:
    repair = _REPAIR[connector]
    if connector == "copilot" and configured_mode in {"action", "observe"}:
        repair = f"defenseclaw setup copilot --mode {configured_mode} --yes --restart"
    return f"{detail}; run `{repair}` to repair the native registration"


def _windows_extensions(pathext: str) -> tuple[str, ...]:
    requested: list[str] = []
    for item in pathext.split(";"):
        extension = item.strip().lower()
        if extension and not extension.startswith("."):
            extension = "." + extension
        if extension in _SAFE_PATHEXT and extension not in requested:
            requested.append(extension)
    for extension in _SAFE_PATHEXT:
        if extension not in requested:
            requested.append(extension)
    return tuple(requested)


def _case_insensitive_file(directory: str, filename: str) -> str | None:
    try:
        entries = list(os.scandir(directory))
    except PermissionError as exc:
        raise _InspectionError("access-denied", f"access denied while searching {directory}: {exc}") from exc
    except OSError:
        return None
    for entry in entries:
        if entry.name.casefold() != filename.casefold():
            continue
        try:
            if entry.is_file(follow_symlinks=False) or entry.is_symlink():
                return os.path.abspath(entry.path)
        except PermissionError as exc:
            raise _InspectionError("access-denied", f"access denied while inspecting {entry.path}: {exc}") from exc
        except OSError:
            return None
    return None


def resolve_windows_command(
    binary: str,
    *,
    search_path: str,
    pathext: str,
) -> str | None:
    """Resolve an EXE/CMD with deterministic, non-executing PATHEXT rules."""
    binary = binary.strip()
    if not binary or any(char in binary for char in "\r\n\x00"):
        return None
    host_absolute = os.path.isabs(binary)
    windows_absolute = ntpath.isabs(binary)
    directory, filename = os.path.split(binary)
    if not directory and ("\\" in binary or windows_absolute):
        directory, filename = ntpath.split(binary)
    if directory or host_absolute or windows_absolute:
        directories = [directory or os.path.dirname(binary)]
    else:
        directories = [part.strip().strip('"') for part in search_path.split(";") if part.strip().strip('"')]

    _stem, extension = ntpath.splitext(filename)
    extensions = _windows_extensions(pathext)
    if extension:
        if extension.lower() not in extensions:
            return None
        names = [filename]
    else:
        names = [filename + suffix for suffix in extensions]

    for directory_name in directories:
        if not directory_name:
            continue
        for name in names:
            found = _case_insensitive_file(directory_name, name)
            if found:
                return found
    return None


def _is_within(path: str, root: str) -> bool:
    try:
        path_key = os.path.normcase(os.path.realpath(os.path.abspath(path)))
        root_key = os.path.normcase(os.path.realpath(os.path.abspath(root)))
        return os.path.commonpath((path_key, root_key)) == root_key and path_key != root_key
    except (OSError, ValueError):
        return False


def _stable_regular_file(path: str, root: str, *, read_limit: int = 0) -> bytes:
    """Inspect one contained regular file and detect links and replacement races."""
    try:
        before = os.lstat(path)
    except FileNotFoundError as exc:
        raise _InspectionError("missing", f"registered hook target is missing: {path}") from exc
    except PermissionError as exc:
        raise _InspectionError("access-denied", f"access denied to registered hook target {path}: {exc}") from exc
    except OSError as exc:
        raise _InspectionError("malformed", f"cannot inspect registered hook target {path}: {exc}") from exc
    if is_link_or_reparse(path) or not stat.S_ISREG(before.st_mode):
        raise _InspectionError("foreign", f"registered hook target is a symlink or reparse point: {path}")
    if not _is_within(path, root):
        raise _InspectionError("foreign", f"registered hook target escapes the DefenseClaw install directory: {path}")

    root_abs = os.path.abspath(root)
    current = os.path.dirname(os.path.abspath(path))
    inspected = [os.path.abspath(path)]
    while os.path.normcase(current) != os.path.normcase(root_abs):
        if is_link_or_reparse(current):
            raise _InspectionError("foreign", f"registered hook target crosses a symlink or reparse point: {current}")
        inspected.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            raise _InspectionError(
                "foreign", f"registered hook target is outside the DefenseClaw install directory: {path}"
            )
        current = parent
    if is_link_or_reparse(root_abs):
        raise _InspectionError("foreign", f"DefenseClaw install directory is a symlink or reparse point: {root_abs}")
    inspected.append(root_abs)
    if os.name == "nt":  # ACL ownership has no faithful POSIX simulation.
        from defenseclaw.inventory.agent_discovery import _windows_acl_write_error

        for item in inspected:
            acl_error = _windows_acl_write_error(item)
            if acl_error:
                state = "access-denied" if acl_error.startswith("cannot read") else "foreign"
                raise _InspectionError(state, f"untrusted ownership or ACL on {item}: {acl_error}")

    body = b""
    if read_limit:
        try:
            with open(path, "rb") as handle:
                body = handle.read(read_limit)
        except PermissionError as exc:
            raise _InspectionError(
                "access-denied", f"access denied while reading registered hook target {path}: {exc}"
            ) from exc
        except OSError as exc:
            raise _InspectionError("malformed", f"cannot read registered hook target {path}: {exc}") from exc
    try:
        after = os.lstat(path)
    except OSError as exc:
        raise _InspectionError("stale", f"registered hook target changed during inspection: {path}") from exc
    identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if identity_before != identity_after or is_link_or_reparse(path):
        raise _InspectionError("stale", f"registered hook target changed during inspection: {path}")
    return body


def _display_path(path: str, *, trusted: bool = False) -> str:
    """Render a path as-is unless it holds characters that need escaping."""
    return path if trusted or path.isprintable() else repr(path)


# A PowerShell -EncodedCommand (or an abbreviation of it) and its base64 script.
_ENCODED_SCRIPT = re.compile(r"(?i)((?:^|\s)[-/]e[a-z]*\s+)([A-Za-z0-9+/]{64,}={0,2})(?=\s|$)")


def _display_command(command: str) -> str:
    """A registered hook command for Doctor's text, with an encoded PowerShell
    script shown by its length: the base64 only restates the hook wrapper, and
    2.5 KB of it pushed the row's Next step off the screen (GAP-0158)."""
    return _ENCODED_SCRIPT.sub(lambda m: f"{m.group(1)}<{len(m.group(2))}-character encoded script>", command)


def _windows_hook_runtime_root(path: str) -> str | None:
    """Return the exact installer-managed stable hook root for ``path``."""
    # FOLDERID_LocalAppData = {F1B32785-6FBA-4FCF-9D55-7B8E7F157091}
    local_app_data = _windows_known_folder_path("f1b32785-6fba-4fcf-9d55-7b8e7f157091")
    if not local_app_data:
        return None
    root = os.path.abspath(os.path.join(local_app_data, "DefenseClaw", "HookRuntime"))
    expected = os.path.join(root, "defenseclaw-hook.exe")
    try:
        if os.path.normcase(os.path.abspath(path)) != os.path.normcase(os.path.abspath(expected)):
            return None
    except (OSError, ValueError):
        return None
    return root


def _same_windows_path(left: str, right: str) -> bool:
    try:
        return os.path.normcase(os.path.abspath(left)) == os.path.normcase(os.path.abspath(right))
    except (OSError, ValueError):
        return False


def _stable_file_sha256(path: str, root: str) -> str:
    """Hash a bounded protected file while retaining replacement checks."""

    try:
        size = os.lstat(path).st_size
    except OSError as exc:
        raise _InspectionError("missing", f"protected runtime file is unavailable: {path}: {exc}") from exc
    if size < 0 or size > _HOOK_RUNTIME_EXECUTABLE_MAX_BYTES:
        raise _InspectionError(
            "stale",
            f"protected runtime file size is outside Doctor's bounded verifier: {path}",
        )
    body = _stable_regular_file(path, root, read_limit=size + 1)
    if len(body) != size:
        raise _InspectionError("stale", f"protected runtime file changed during hashing: {path}")
    return hashlib.sha256(body).hexdigest()


def _validate_antigravity_hook_runtime_state(
    launcher_path: str,
    *,
    runtime_root: str,
    install_root: str,
    data_dir: str,
) -> str:
    """Validate the active installer-owned stable launcher generation."""

    state_path = os.path.join(runtime_root, "hook-runtime-state.json")
    raw = _stable_regular_file(
        state_path,
        runtime_root,
        read_limit=_HOOK_RUNTIME_STATE_MAX_BYTES + 1,
    )
    if len(raw) > _HOOK_RUNTIME_STATE_MAX_BYTES:
        raise _InspectionError("stale", "stable hook runtime state exceeds 64 KiB")
    try:
        state = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, ValueError) as exc:
        raise _InspectionError("stale", f"stable hook runtime state is malformed: {exc}") from exc
    if not isinstance(state, dict) or type(state.get("schema_version")) is not int:
        raise _InspectionError("stale", "stable hook runtime state schema is malformed")
    if state["schema_version"] != 2:
        raise _InspectionError(
            "stale",
            f"stable hook runtime state schema is {state['schema_version']!r}; expected 2",
        )
    if state.get("status") != "active":
        raise _InspectionError(
            "stale",
            f"stable hook runtime is not active (status={state.get('status')!r})",
        )
    transaction_id = state.get("transaction_id")
    if not isinstance(transaction_id, str) or re.fullmatch(r"[0-9a-f]{32}", transaction_id) is None:
        raise _InspectionError("stale", "stable hook runtime transaction identity is malformed")

    expected_paths = {
        "runtime_root": runtime_root,
        "launcher_path": launcher_path,
        "data_root": data_dir,
        "hook_path": os.path.join(install_root, "bin", "defenseclaw-hook.exe"),
        "gateway_path": os.path.join(install_root, "bin", "defenseclaw-gateway.exe"),
    }
    for field, expected in expected_paths.items():
        actual = state.get(field)
        if not isinstance(actual, str) or not os.path.isabs(actual) or not _same_windows_path(actual, expected):
            raise _InspectionError(
                "stale",
                f"stable hook runtime {field} does not match protected Setup custody",
            )
    if state.get("launcher_kind") != "trampoline":
        raise _InspectionError("stale", "stable hook runtime does not bind the installed full hook")

    for label, path_field, digest_field, root in (
        ("launcher", "launcher_path", "launcher_sha256", runtime_root),
        ("full hook", "hook_path", "hook_sha256", install_root),
        ("gateway", "gateway_path", "gateway_sha256", install_root),
    ):
        expected_digest = state.get(digest_field)
        if not isinstance(expected_digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", expected_digest) is None:
            raise _InspectionError("stale", f"stable hook runtime {label} digest is malformed")
        actual_digest = _stable_file_sha256(str(state[path_field]), root)
        if not hmac.compare_digest(actual_digest.casefold(), expected_digest.casefold()):
            raise _InspectionError(
                "stale",
                f"protected {label} digest does not match stable hook runtime state",
            )
    return f"runtime_state=active schema=2 transaction={transaction_id}"


def _packaged_windows_install_root(
    data_dir: str,
    *,
    executable: str | None = None,
    declared_root: str | None = None,
) -> str | None:
    """Prove the install root used by the packaged Windows interpreter.

    The launcher-provided environment value is only corroborating evidence:
    the running interpreter layout and the installer's stable, non-reparse
    state must independently agree with it and with the active data root.
    """

    def path_key(value: str) -> str:
        return os.path.normcase(os.path.realpath(os.path.abspath(value)))

    executable_path = os.path.abspath(executable or sys.executable)
    python_dir = os.path.dirname(executable_path)
    runtime_dir = os.path.dirname(python_dir)
    install_root = os.path.dirname(runtime_dir)
    expected_executable = os.path.join(install_root, "runtime", "python", "python.exe")
    declared = os.environ.get("DEFENSECLAW_INSTALL_ROOT", "") if declared_root is None else declared_root
    if not declared or not data_dir:
        return None
    try:
        if path_key(executable_path) != path_key(expected_executable):
            return None
        if path_key(declared) != path_key(install_root):
            return None
        if _stable_regular_file(executable_path, install_root, read_limit=2) != b"MZ":
            return None
        state_path = os.path.join(install_root, "installer", "install-state.json")
        state_bytes = _stable_regular_file(state_path, install_root, read_limit=128 * 1024 + 1)
        if len(state_bytes) > 128 * 1024:
            return None
        state = json.loads(state_bytes.decode("utf-8-sig"))
    except (_InspectionError, OSError, UnicodeError, ValueError):
        return None
    if not isinstance(state, dict):
        return None
    if type(state.get("schema_version")) is not int or state["schema_version"] != 1:
        return None
    if state.get("install_kind") != "native-windows-exe" or state.get("install_scope") != "user":
        return None
    expected_paths = {
        "install_root": install_root,
        "command_dir": os.path.join(install_root, "bin"),
        "runtime": os.path.join(install_root, "runtime", "python"),
        "data_root": data_dir,
    }
    for field, expected in expected_paths.items():
        recorded = state.get(field)
        if not isinstance(recorded, str) or not recorded:
            return None
        try:
            if path_key(recorded) != path_key(expected):
                return None
        except (OSError, ValueError):
            return None
    return install_root


def _read_config(path: str, connector: str) -> dict[str, Any]:
    try:
        before = os.lstat(path)
    except FileNotFoundError as exc:
        raise _InspectionError("missing", f"hook registration file is missing: {path}") from exc
    except PermissionError as exc:
        raise _InspectionError("access-denied", f"access denied to hook registration file {path}: {exc}") from exc
    except OSError as exc:
        raise _InspectionError("malformed", f"cannot inspect hook registration file {path}: {exc}") from exc
    if is_link_or_reparse(path):
        # Setup on Windows refuses to write through a link (GAP-0034), so the
        # repair step alone would fail the same way: say what to fix first.
        raise _InspectionError(
            "foreign",
            f"hook registration file is a symlink or reparse point: {path}; "
            "replace the link with the regular file it points to first",
        )
    if not stat.S_ISREG(before.st_mode):
        raise _InspectionError("foreign", f"hook registration file is a symlink or reparse point: {path}")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(2 * 1024 * 1024 + 1)
    except PermissionError as exc:
        raise _InspectionError(
            "access-denied", f"access denied while reading hook registration file {path}: {exc}"
        ) from exc
    except OSError as exc:
        raise _InspectionError("malformed", f"cannot read hook registration file {path}: {exc}") from exc
    if len(raw) > 2 * 1024 * 1024:
        raise _InspectionError("malformed", f"hook registration file is too large: {path}")
    try:
        after = os.lstat(path)
    except OSError as exc:
        raise _InspectionError("stale", f"hook registration file changed during inspection: {path}") from exc
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise _InspectionError("stale", f"hook registration file changed during inspection: {path}")
    try:
        if connector == "codex":
            document = codex_toml.loads(raw)
        elif connector == "hermes":
            document = yaml.safe_load(raw.decode("utf-8"))
        elif connector == "devin":
            document = json.loads(connector_paths._normalize_jsonc(raw.decode("utf-8")))
        else:
            document = json.loads(raw)
    except (UnicodeError, ValueError, yaml.YAMLError) as exc:
        raise _InspectionError("malformed", f"cannot parse hook registration file {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise _InspectionError("malformed", f"hook registration file does not contain an object: {path}")
    return document


_CODEX_RESELECT_STEP = (
    "after a Codex update or reinstall, select the Codex executable again: defenseclaw setup codex --yes"
)


def _codex_policy_executable(data_dir: str) -> str:
    """Resolve Setup's exact protected Codex executable evidence.

    ``agent_discovery.json`` is deliberately excluded: it is an automatic,
    expiring inventory cache and therefore cannot grant process-launch
    authority. Only the version/contract-bound lock written after an explicit
    Setup selection is accepted here.
    """

    lock_path = os.path.join(data_dir, "hook_contract_lock.json")
    try:
        raw = _stable_regular_file(
            lock_path,
            os.path.abspath(data_dir),
            read_limit=_CODEX_POLICY_MESSAGE_LIMIT + 1,
        )
        if len(raw) > _CODEX_POLICY_MESSAGE_LIMIT:
            raise OSError("hook contract lock is too large")
        payload = json.loads(raw.decode("utf-8-sig"))
    except (_InspectionError, OSError, UnicodeError, ValueError) as exc:
        detail = exc.detail if isinstance(exc, _InspectionError) else str(exc)
        raise _InspectionError(
            "policy-blocked", f"cannot inspect protected Codex executable evidence: {detail}"
        ) from exc
    if not isinstance(payload, dict) or type(payload.get("version")) is not int:
        raise _InspectionError("policy-blocked", "Codex hook contract lock schema is malformed")
    if payload["version"] not in {1, 2}:
        raise _InspectionError("policy-blocked", "Codex hook contract lock schema is unsupported")
    connectors = payload.get("connectors")
    entry = connectors.get("codex") if isinstance(connectors, dict) else None
    if not isinstance(entry, dict):
        raise _InspectionError("policy-blocked", "Codex hook contract lock entry is missing")

    executable = str(entry.get("agent_executable") or "").strip()
    source = str(entry.get("agent_executable_source") or "").strip()
    expected_digest = str(entry.get("agent_executable_sha256") or "").strip()
    raw_version = str(entry.get("raw_agent_version") or "").strip()
    normalized_version = str(entry.get("normalized_agent_version") or "").strip()
    contract_id = str(entry.get("contract_id") or "").strip()
    if source != "setup-selected":
        raise _InspectionError(
            "policy-blocked", "Codex executable evidence was not created by an explicit Setup selection"
        )
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise _InspectionError("policy-blocked", "Codex executable evidence has no valid SHA-256 digest")
    compatibility = resolve_connector_contract("codex", raw_version)
    resolved_contract = compatibility.contract.contract_id if compatibility.contract is not None else ""
    if (
        not raw_version
        or not normalized_version
        or compatibility.normalized_version != normalized_version
        or compatibility.status != "known"
        or resolved_contract != contract_id
    ):
        raise _InspectionError(
            "policy-blocked", "Codex executable evidence is not bound to the recorded agent contract/version"
        )
    if not os.path.isabs(executable) or any(char in executable for char in "\x00\r\n"):
        raise _InspectionError("policy-blocked", f"selected Codex executable is not absolute: {executable!r}")
    executable = os.path.abspath(executable)
    if os.path.splitext(executable)[1].casefold() != ".exe":
        raise _InspectionError(
            "policy-blocked",
            "selected Codex policy executable is not a native Windows .exe image",
        )

    from defenseclaw.agent_selection import is_setup_trusted_binary, stable_executable_sha256
    from defenseclaw.inventory.agent_discovery import _binary_command_name

    if _binary_command_name(executable) != "codex":
        raise _InspectionError(
            "policy-blocked", f"selected Codex executable has an unexpected product name: {executable}"
        )
    if not is_setup_trusted_binary(executable, data_dir):
        raise _InspectionError(
            "policy-blocked",
            f"selected Codex executable is no longer in a trusted executable location: {executable}",
        )
    try:
        actual_digest = stable_executable_sha256(executable)
    except OSError as exc:
        raise _InspectionError("policy-blocked", f"cannot revalidate selected Codex executable: {exc}") from exc
    if actual_digest != expected_digest:
        raise _InspectionError("policy-blocked", "selected Codex executable no longer matches protected Setup evidence")
    return executable


def _inspect_codex_effective_hook_policy(data_dir: str, config_path: str) -> tuple[bool, str]:
    """Read Codex's merged system/cloud/MDM hook policy through app-server."""

    try:
        executable = _codex_policy_executable(data_dir)
    except _InspectionError as exc:
        # Setup records the Codex executable it trusts; a Codex update or
        # reinstall changes it, and only a Setup re-run selects it again
        # (GAP-0129).
        raise _InspectionError(exc.state, exc.detail, repair=_CODEX_RESELECT_STEP) from exc
    env = dict(os.environ)
    env["CODEX_HOME"] = os.path.dirname(os.path.abspath(config_path))
    creationflags = 0
    windows_job = None
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_SUSPENDED", 0x00000004)
    try:
        process = subprocess.Popen(
            [executable, "app-server", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=env,
            creationflags=creationflags,
        )
    except (OSError, ValueError) as exc:
        raise _InspectionError("policy-blocked", f"cannot start Codex policy inspector: {exc}") from exc
    if os.name == "nt":
        from defenseclaw.tui.windows_process import WindowsJob

        try:
            # Popen created the native image suspended. Assign it before resume
            # so none of its descendants can escape in the start-to-assignment
            # race.
            windows_job = WindowsJob(process.pid, allow_breakaway=False)
        except BaseException as exc:
            try:
                process.kill()
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
            raise _InspectionError(
                "policy-blocked", f"cannot contain Codex policy inspector process tree: {exc}"
            ) from exc

    responses: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=4)
    stderr_bytes = bytearray()
    stderr_lock = threading.Lock()

    def emit_response(kind: str, payload: Any) -> None:
        try:
            responses.put_nowait((kind, payload))
        except queue.Full:
            # Only IDs 1 and 2 are admitted below, so a full queue is itself a
            # bounded protocol failure rather than a reason to block this pump.
            return

    def read_responses() -> None:
        total = 0
        assert process.stdout is not None
        while True:
            try:
                line = process.stdout.readline(_CODEX_POLICY_MESSAGE_LIMIT + 1)
            except OSError as exc:
                emit_response("error", f"cannot read Codex policy response: {exc}")
                return
            if not line:
                emit_response("error", "Codex policy inspector closed stdout before replying")
                return
            total += len(line)
            if len(line) > _CODEX_POLICY_MESSAGE_LIMIT or total > _CODEX_POLICY_MESSAGE_LIMIT:
                emit_response("error", "Codex policy response exceeds the bounded message limit")
                return
            try:
                message = json.loads(line)
            except (UnicodeError, ValueError) as exc:
                emit_response("error", f"cannot parse Codex policy response: {exc}")
                return
            if isinstance(message, dict) and type(message.get("id")) is int and message["id"] in {1, 2}:
                emit_response("message", message)

    def read_stderr() -> None:
        assert process.stderr is not None
        try:
            while True:
                chunk = process.stderr.read(4096)
                if not chunk:
                    return
                with stderr_lock:
                    remaining = (64 * 1024) - len(stderr_bytes)
                    if remaining > 0:
                        stderr_bytes.extend(chunk[:remaining])
        except OSError:
            return

    response_thread = threading.Thread(target=read_responses, name="codex-policy-stdout", daemon=True)
    stderr_thread = threading.Thread(target=read_stderr, name="codex-policy-stderr", daemon=True)
    response_thread.start()
    stderr_thread.start()

    deadline = time.monotonic() + _CODEX_POLICY_TIMEOUT_SECONDS

    def diagnostic(detail: str) -> str:
        with stderr_lock:
            stderr = bytes(stderr_bytes).decode("utf-8", errors="replace").strip()
        return f"{detail} (stderr: {stderr})" if stderr else detail

    def send(message: dict[str, Any]) -> None:
        assert process.stdin is not None
        try:
            process.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8"))
            process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise _InspectionError("policy-blocked", diagnostic(f"cannot send Codex policy RPC: {exc}")) from exc

    def wait_for(response_id: int) -> dict[str, Any]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _InspectionError(
                    CODEX_PROBE_TIMEOUT_STATE,
                    diagnostic(_codex_probe_timeout_detail(response_id)),
                )
            try:
                kind, payload = responses.get(timeout=remaining)
            except queue.Empty as exc:
                raise _InspectionError(
                    CODEX_PROBE_TIMEOUT_STATE,
                    diagnostic(_codex_probe_timeout_detail(response_id)),
                ) from exc
            if kind == "error":
                raise _InspectionError("policy-blocked", diagnostic(str(payload)))
            if payload.get("id") != response_id:
                continue
            error = payload.get("error")
            if error is not None:
                raise _InspectionError("policy-blocked", diagnostic(f"Codex policy RPC {response_id} failed: {error}"))
            result = payload.get("result")
            if not isinstance(result, dict):
                raise _InspectionError(
                    "policy-blocked", diagnostic(f"Codex policy RPC {response_id} returned no object result")
                )
            return result

    try:
        send(
            {
                "method": "initialize",
                "id": 1,
                "params": {"clientInfo": {"name": "defenseclaw", "title": "DefenseClaw", "version": "1"}},
            }
        )
        wait_for(1)
        send({"method": "initialized"})
        send({"method": "configRequirements/read", "id": 2, "params": {}})
        result = wait_for(2)
        requirements = result.get("requirements")
        if requirements is None:
            return False, f"Codex app-server {executable} effective requirements"
        if not isinstance(requirements, dict):
            raise _InspectionError("policy-blocked", "Codex effective requirements are malformed")
        managed_only = requirements.get("allowManagedHooksOnly")
        if managed_only is not None and type(managed_only) is not bool:
            raise _InspectionError("policy-blocked", "Codex allowManagedHooksOnly requirement is malformed")
        return managed_only is True, f"Codex app-server {executable} effective requirements"
    finally:
        active_exception = sys.exception()
        cleanup_errors: list[str] = []
        job_closed = False

        def close_windows_job() -> None:
            nonlocal job_closed
            if windows_job is None or job_closed:
                return
            # Mark first so an exceptional fake/OS close cannot trigger an
            # unbounded retry from a later cleanup branch.
            job_closed = True
            try:
                windows_job.close()
            except OSError as exc:
                cleanup_errors.append(f"close Codex policy inspector Job Object: {exc}")

        if process.stdin is not None:
            try:
                process.stdin.close()
            except OSError as exc:
                cleanup_errors.append(f"close stdin: {exc}")
        if windows_job is not None:
            try:
                if not windows_job.terminate_sync(timeout=2):
                    cleanup_errors.append("Codex policy inspector Job Object did not become empty")
                    # A descendant may still own stdout/stderr. Closing the
                    # kill-on-close handle before touching those streams keeps
                    # the remaining cleanup bounded.
                    close_windows_job()
            except OSError as exc:
                cleanup_errors.append(f"terminate Codex policy inspector Job Object: {exc}")
                close_windows_job()
        elif process.poll() is None:
            try:
                process.terminate()
            except OSError as exc:
                cleanup_errors.append(f"terminate Codex policy inspector: {exc}")
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            close_windows_job()
            try:
                process.kill()
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired) as exc:
                cleanup_errors.append(f"reap Codex policy inspector: {exc}")
        except OSError as exc:
            cleanup_errors.append(f"reap Codex policy inspector: {exc}")
            close_windows_job()

        for thread in (response_thread, stderr_thread):
            thread.join(timeout=2)
        for thread, stream in (
            (response_thread, process.stdout),
            (stderr_thread, process.stderr),
        ):
            if thread.is_alive():
                # Closing a buffered pipe while another thread is blocked in a
                # read can itself wait on that stream's internal lock. The job
                # has already been killed/closed above; leave the daemon reader
                # to observe EOF instead of turning cleanup into an unbounded
                # close.
                cleanup_errors.append(f"{thread.name} did not stop")
                continue
            if stream is not None:
                try:
                    stream.close()
                except OSError as exc:
                    cleanup_errors.append(f"close Codex policy stream: {exc}")
        close_windows_job()
        if active_exception is None and cleanup_errors:
            raise _InspectionError("policy-blocked", "; ".join(cleanup_errors))


_codex_effective_policy_inspector = _inspect_codex_effective_hook_policy


def _validate_codex_effective_hook_policy(data_dir: str, config_path: str) -> str:
    """Fail closed when current effective policy ignores this hook source."""

    try:
        try:
            managed_only, source = _codex_effective_policy_inspector(data_dir, config_path)
        except _InspectionError as exc:
            if exc.state != CODEX_PROBE_TIMEOUT_STATE:
                raise
            # One retry, like the gateway's slow agent probe (GAP-2190).
            managed_only, source = _codex_effective_policy_inspector(data_dir, config_path)
    except _InspectionError:
        raise
    except Exception as exc:
        raise _InspectionError("policy-blocked", f"cannot inspect effective Codex policy: {exc}") from exc
    managed_source = _is_codex_managed_hook_config(config_path)
    if managed_only and not managed_source:
        raise _InspectionError(
            "policy-blocked",
            "Codex effective policy sets allow_managed_hooks_only=true from "
            f"{source}, so the user-scoped DefenseClaw hooks are ignored",
        )
    if managed_source:
        return f"{source}; DefenseClaw hooks are source-trusted from managed_config.toml"
    return source


def _is_codex_managed_hook_config(config_path: str) -> bool:
    """Return whether *config_path* is Codex's documented managed layer."""

    return ntpath.basename(config_path).casefold() == "managed_config.toml"


def _default_claude_managed_settings_paths() -> tuple[str, ...]:
    """Return locally inspectable file-policy sources in merge order."""
    if os.name == "nt":
        # FOLDERID_ProgramFiles = {905E63B6-C1BF-494E-B29C-65B732D3D21A}
        program_files = _windows_known_folder_path("905e63b6-c1bf-494e-b29c-65b732d3d21a")
        if not program_files:
            raise _InspectionError(
                "policy-blocked",
                "cannot resolve the trusted Windows Program Files Known Folder for Claude Code managed policy",
            )
        root = os.path.join(program_files, "ClaudeCode")
    elif sys.platform == "darwin":
        root = "/Library/Application Support/ClaudeCode"
    else:
        root = "/etc/claude-code"
    paths = [os.path.join(root, "managed-settings.json")]
    dropins = os.path.join(root, "managed-settings.d")
    try:
        with os.scandir(dropins) as entries:
            names = sorted(
                entry.name
                for entry in entries
                if not entry.name.startswith(".") and entry.name.lower().endswith(".json")
            )
    except FileNotFoundError:
        names = []
    except OSError as exc:
        raise _InspectionError("policy-blocked", f"cannot inspect Claude Code managed policy directory: {exc}") from exc
    paths.extend(os.path.join(dropins, name) for name in names)
    return tuple(paths)


@dataclass(frozen=True)
class _ClaudeSettingsSource:
    name: str
    path: str
    settings: dict[str, Any]

    @property
    def label(self) -> str:
        return f"{self.name} ({self.path})" if self.path else self.name


def _read_optional_claude_policy(path: str) -> dict[str, Any] | None:
    """Read one passive JSON policy file, returning None when it is absent."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _InspectionError("policy-blocked", f"cannot inspect Claude Code managed policy {path}: {exc}") from exc
    if is_link_or_reparse(path) or not stat.S_ISREG(before.st_mode):
        raise _InspectionError("policy-blocked", f"Claude Code managed policy is not a regular file: {path}")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(2 * 1024 * 1024 + 1)
    except OSError as exc:
        raise _InspectionError("policy-blocked", f"cannot read Claude Code managed policy {path}: {exc}") from exc
    if len(raw) > 2 * 1024 * 1024:
        raise _InspectionError("policy-blocked", f"Claude Code managed policy is too large: {path}")
    try:
        after = os.lstat(path)
    except OSError as exc:
        raise _InspectionError(
            "policy-blocked", f"Claude Code managed policy changed during inspection: {path}"
        ) from exc
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise _InspectionError("policy-blocked", f"Claude Code managed policy changed during inspection: {path}")
    try:
        document = json.loads(raw)
    except (UnicodeError, ValueError) as exc:
        raise _InspectionError("policy-blocked", f"cannot parse Claude Code managed policy {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise _InspectionError("policy-blocked", f"Claude Code managed policy is not an object: {path}")
    return document


def _read_claude_registry_policy(hive_name: str) -> dict[str, Any] | None:
    """Read one locally inspectable Windows managed-settings registry tier."""
    if os.name != "nt":
        return None
    try:
        import winreg

        hive = getattr(winreg, hive_name)
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(hive, r"SOFTWARE\Policies\ClaudeCode", 0, access) as key:
            raw, value_type = winreg.QueryValueEx(key, "Settings")
    except FileNotFoundError:
        return None
    except (OSError, AttributeError) as exc:
        raise _InspectionError(
            "policy-blocked", f"cannot inspect Claude Code {hive_name} managed policy: {exc}"
        ) from exc
    if value_type not in {winreg.REG_SZ, winreg.REG_EXPAND_SZ} or not isinstance(raw, str):
        raise _InspectionError("policy-blocked", f"Claude Code {hive_name} Settings policy has an invalid type")
    if not raw.strip():
        return None
    try:
        document = json.loads(raw)
    except ValueError as exc:
        raise _InspectionError(
            "policy-blocked", f"cannot parse Claude Code {hive_name} Settings policy: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise _InspectionError("policy-blocked", f"Claude Code {hive_name} Settings policy is not an object")
    return document


def _merge_claude_file_policies(paths: tuple[str, ...]) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Merge Claude file-policy tiers in their documented precedence order."""
    managed: dict[str, Any] = {}
    loaded: list[str] = []
    for path in paths:
        policy = _read_optional_claude_policy(path)
        if policy is None:
            continue
        # Base policy is read first; sorted drop-ins override scalars, extend
        # arrays, and deep-merge objects, matching Claude Code's file tier.
        managed = _merge_claude_settings(managed, policy)
        loaded.append(path)
    return managed, tuple(loaded)


def _merge_claude_settings(lower: dict[str, Any], higher: dict[str, Any]) -> dict[str, Any]:
    result = dict(lower)
    for key, value in higher.items():
        existing = result.get(key)
        if isinstance(value, dict) and isinstance(existing, dict):
            result[key] = _merge_claude_settings(existing, value)
        elif isinstance(value, list) and isinstance(existing, list):
            combined = list(existing)
            combined.extend(item for item in value if item not in combined)
            result[key] = combined
        elif isinstance(value, dict):
            result[key] = _merge_claude_settings({}, value)
        elif isinstance(value, list):
            result[key] = list(value)
        else:
            result[key] = value
    return result


def _default_claude_remote_settings_path(config_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(config_path)), "remote-settings.json")


def _read_claude_cli_settings(raw: str, workspace_dir: str) -> _ClaudeSettingsSource:
    value = raw.strip()
    if value.startswith("{"):
        try:
            document = json.loads(value)
        except ValueError as exc:
            raise _InspectionError(
                "policy-blocked", f"cannot parse Claude Code CLI --settings inline JSON: {exc}"
            ) from exc
        if not isinstance(document, dict):
            raise _InspectionError("policy-blocked", "Claude Code CLI --settings inline JSON is not an object")
        return _ClaudeSettingsSource("CLI --settings", "inline JSON", document)
    path = os.path.expanduser(os.path.expandvars(value))
    if not os.path.isabs(path):
        path = os.path.join(workspace_dir or os.getcwd(), path)
    path = os.path.abspath(path)
    document = _read_optional_claude_policy(path)
    if document is None:
        raise _InspectionError("policy-blocked", f"Claude Code CLI --settings file is missing: {path}")
    return _ClaudeSettingsSource("CLI --settings", path, document)


_CLAUDE_SOURCE_CONTROL_KEYS = frozenset({"managedSourcesBehavior", "wslInheritsWindowsSettings"})
# First Claude Code release that honours managedSourcesBehavior: merge
# (claudeCodeMergeMinimumVersion in the Go connector).
_CLAUDE_MERGE_MINIMUM_VERSION = "2.1.242"


def _claude_source_has_policy_key(settings: dict[str, Any] | None) -> bool:
    """Whether Claude Code selects this managed source (a non-null key other than the source-control keys)."""
    return bool(settings) and any(
        key not in _CLAUDE_SOURCE_CONTROL_KEYS and value is not None for key, value in settings.items()
    )


def _claude_managed_sources(
    config_path: str,
    managed_settings_paths: tuple[str, ...] | None,
    remote_settings_path: str | None,
) -> tuple[
    _ClaudeSettingsSource | None,
    _ClaudeSettingsSource | None,
    _ClaudeSettingsSource | None,
    _ClaudeSettingsSource | None,
]:
    # An explicit managed path list is the deterministic test/embedding seam;
    # it excludes host registry and remote state unless a remote path is also
    # supplied explicitly.
    if managed_settings_paths is None:
        remote_path = remote_settings_path or _default_claude_remote_settings_path(config_path)
        remote_doc = _read_optional_claude_policy(remote_path)
        remote = (
            _ClaudeSettingsSource("remote/server-managed settings", remote_path, remote_doc) if remote_doc else None
        )
        hklm_doc = _read_claude_registry_policy("HKEY_LOCAL_MACHINE")
        hklm = (
            _ClaudeSettingsSource(
                "MDM/OS managed settings",
                r"HKLM\SOFTWARE\Policies\ClaudeCode\Settings",
                hklm_doc,
            )
            if hklm_doc
            else None
        )
        file_paths = _default_claude_managed_settings_paths()
        file_doc, loaded_file_paths = _merge_claude_file_policies(file_paths)
        file_source = (
            _ClaudeSettingsSource("file-based managed settings", ", ".join(loaded_file_paths), file_doc)
            if file_doc
            else None
        )
        hkcu_doc = _read_claude_registry_policy("HKEY_CURRENT_USER")
        hkcu = (
            _ClaudeSettingsSource(
                "HKCU managed settings fallback",
                r"HKCU\SOFTWARE\Policies\ClaudeCode\Settings",
                hkcu_doc,
            )
            if hkcu_doc
            else None
        )
        return remote, hklm, file_source, hkcu

    remote = None
    if remote_settings_path:
        remote_doc = _read_optional_claude_policy(remote_settings_path)
        remote = (
            _ClaudeSettingsSource("remote/server-managed settings", remote_settings_path, remote_doc)
            if remote_doc
            else None
        )
    file_doc, loaded_file_paths = _merge_claude_file_policies(managed_settings_paths)
    file_source = (
        _ClaudeSettingsSource("explicit managed settings", ", ".join(loaded_file_paths), file_doc) if file_doc else None
    )
    return remote, None, file_source, None


def inspect_claude_managed_enabled_plugins(
    config_path: str,
    *,
    managed_settings_paths: tuple[str, ...] | None = None,
    remote_settings_path: str | None = None,
) -> tuple[dict[str, bool], bool]:
    """Return the winning managed ``enabledPlugins`` map and evidence status.

    Claude uses exactly one managed source. A dynamic ``policyHelper`` replaces
    every passive source, so filesystem inventory must remain unverified rather
    than infer activation from lower user/project/local settings.
    """

    try:
        remote, os_managed, file_managed, hkcu = _claude_managed_sources(
            config_path,
            managed_settings_paths,
            remote_settings_path,
        )
    except _InspectionError:
        return {}, False

    # Claude Code skips a managed source that carries only source-control
    # keys (managedSourcesBehavior, wslInheritsWindowsSettings) and applies
    # the next one.
    active_managed = next(
        (
            source
            for source in (remote, os_managed, file_managed, hkcu)
            if source is not None and _claude_source_has_policy_key(source.settings)
        ),
        None,
    )
    if (
        active_managed is not None
        and (active_managed is os_managed or active_managed is file_managed)
        and active_managed.settings.get("policyHelper") is not None
    ):
        return {}, False
    if active_managed is None:
        return {}, True

    enabled = active_managed.settings.get("enabledPlugins")
    if enabled is None:
        return {}, True
    if not isinstance(enabled, dict):
        return {}, False
    resolved: dict[str, bool] = {}
    for plugin_id, value in enabled.items():
        if not isinstance(plugin_id, str) or not isinstance(value, bool):
            return {}, False
        resolved[plugin_id.casefold()] = value
    return resolved, True


def _validate_claude_managed_controls(source: _ClaudeSettingsSource | None, managed_hook: bool) -> None:
    if source is None:
        return
    settings = source.settings
    if "disableAllHooks" in settings and type(settings["disableAllHooks"]) is not bool:
        raise _InspectionError("policy-blocked", f"Claude Code disableAllHooks from {source.label} is malformed")
    if settings.get("disableAllHooks") is True:
        raise _InspectionError("policy-blocked", f"Claude Code {source.label} sets disableAllHooks=true")
    if "allowManagedHooksOnly" in settings and type(settings["allowManagedHooksOnly"]) is not bool:
        raise _InspectionError("policy-blocked", f"Claude Code allowManagedHooksOnly from {source.label} is malformed")
    strict = settings.get("strictPluginOnlyCustomization")
    if strict is not None and not (
        type(strict) is bool or (isinstance(strict, list) and all(isinstance(item, str) for item in strict))
    ):
        raise _InspectionError(
            "policy-blocked", f"Claude Code strictPluginOnlyCustomization from {source.label} is malformed"
        )
    if not managed_hook and settings.get("allowManagedHooksOnly") is True:
        raise _InspectionError(
            "policy-blocked",
            f"Claude Code {source.label} sets allowManagedHooksOnly=true, "
            "so the user-scoped DefenseClaw hooks are ignored",
        )
    if not managed_hook and (strict is True or (isinstance(strict, list) and "hooks" in strict)):
        raise _InspectionError(
            "policy-blocked",
            f"Claude Code {source.label} restricts hooks to plugins or managed settings, "
            "so the user-scoped DefenseClaw hooks are ignored",
        )


def _claude_lock_agent_version(data_dir: str) -> str:
    """Return the Claude Code version the hook contract lock records, or "".

    The guardian audit applies the managedSourcesBehavior merge floor to the
    same lock version (GAP-1731). An unreadable lock leaves the version
    unknown here; _contract_evidence reports the lock itself.
    """
    try:
        with open(os.path.join(data_dir, "hook_contract_lock.json"), encoding="utf-8") as handle:
            lock = json.load(handle)
    except (OSError, ValueError):
        return ""
    connectors = lock.get("connectors") if isinstance(lock, dict) else None
    entry = connectors.get("claudecode") if isinstance(connectors, dict) else None
    if not isinstance(entry, dict):
        return ""
    return str(entry.get("raw_agent_version") or entry.get("normalized_agent_version") or "").strip()


def _resolve_claude_effective_document(
    document: dict[str, Any],
    *,
    config_path: str,
    managed_settings_paths: tuple[str, ...] | None,
    workspace_dir: str,
    cli_settings: str | None,
    remote_settings_path: str | None,
    managed_enterprise: bool,
    agent_version: str = "",
) -> tuple[dict[str, Any], str]:
    remote, os_managed, file_managed, hkcu = _claude_managed_sources(
        config_path, managed_settings_paths, remote_settings_path
    )

    # Claude Code skips a managed source that carries only source-control
    # keys (managedSourcesBehavior, wslInheritsWindowsSettings) and applies
    # the next one.
    active_managed = next(
        (
            source
            for source in (remote, os_managed, file_managed, hkcu)
            if source is not None and _claude_source_has_policy_key(source.settings)
        ),
        None,
    )
    # policyHelper is honored only when its administrator-controlled MDM/file
    # source is the active managed tier. A non-empty remote source supersedes
    # both, and OS policy supersedes a helper in the lower file tier.
    if (
        active_managed is not None
        and (active_managed is os_managed or active_managed is file_managed)
        and active_managed.settings.get("policyHelper") is not None
    ):
        raise _InspectionError(
            "policy-blocked",
            f"Claude Code uses a dynamic policyHelper from {active_managed.label} that cannot be passively verified; "
            "include the DefenseClaw managed hook matrix in the helper output",
        )
    if managed_enterprise:
        authoritative_managed = (remote, os_managed, file_managed)
        if not any(active_managed is source for source in authoritative_managed if source is not None):
            raise _InspectionError(
                "policy-blocked",
                "Claude Code has no active administrator-managed settings source "
                "containing the DefenseClaw hook matrix",
            )
        _validate_claude_managed_controls(active_managed, True)
        merges = (
            active_managed is os_managed
            and active_managed.settings.get("managedSourcesBehavior") == "merge"
            and file_managed is not None
        )
        version = normalize_agent_version(agent_version)
        if merges and version and compare_agent_versions(version, _CLAUDE_MERGE_MINIMUM_VERSION) < 0:
            # An older client ignores merge: only the HKLM policy's own hooks
            # count, as in the Go connector's classifyClaudeCodeOSAdminPolicy.
            merges = False
            if not isinstance(active_managed.settings.get("hooks"), dict):
                raise _InspectionError(
                    "policy-blocked",
                    f"Claude Code {version} ignores managedSourcesBehavior: merge from {active_managed.label} "
                    f"(it needs {_CLAUDE_MERGE_MINIMUM_VERSION} or later), so the policy hides DefenseClaw's "
                    "file-based managed hooks; upgrade Claude Code or deploy the DefenseClaw hook matrix "
                    "through that source",
                )
        if merges:
            # GAP-1731: an HKLM policy that merges managed sources (Claude
            # Code 2.1.242+) leaves DefenseClaw's file-based drop-in in force;
            # the merged hooks carry the matrix exactly when the drop-in does.
            _validate_claude_managed_controls(file_managed, True)
            hooks = file_managed.settings.get("hooks")
            if not isinstance(hooks, dict):
                raise _InspectionError(
                    "policy-blocked",
                    f"Claude Code {file_managed.label} has no hooks table containing the DefenseClaw contract",
                )
            return file_managed.settings, f"managed_source={active_managed.label} merged with {file_managed.label}"
        hooks = active_managed.settings.get("hooks")
        if not isinstance(hooks, dict):
            raise _InspectionError(
                "policy-blocked",
                f"Claude Code {active_managed.label} has no hooks table containing the DefenseClaw contract",
            )
        return active_managed.settings, f"managed_source={active_managed.label}"

    _validate_claude_managed_controls(active_managed, False)
    sources: list[_ClaudeSettingsSource] = []
    if cli_settings and cli_settings.strip():
        sources.append(_read_claude_cli_settings(cli_settings, workspace_dir))
    if workspace_dir:
        workspace = os.path.abspath(os.path.expanduser(workspace_dir))
        local_path = os.path.join(workspace, ".claude", "settings.local.json")
        project_path = os.path.join(workspace, ".claude", "settings.json")
        for name, path in (("local project settings", local_path), ("project settings", project_path)):
            settings = _read_optional_claude_policy(path)
            if settings is not None:
                sources.append(_ClaudeSettingsSource(name, path, settings))
    sources.append(_ClaudeSettingsSource("user settings", config_path, document))

    for source in sources:
        if "hooks" in source.settings and not isinstance(source.settings["hooks"], dict):
            raise _InspectionError("policy-blocked", f"Claude Code hooks from {source.label} are malformed")
        if "disableAllHooks" not in source.settings:
            continue
        disabled = source.settings["disableAllHooks"]
        if type(disabled) is not bool:
            raise _InspectionError("policy-blocked", f"Claude Code disableAllHooks from {source.label} is malformed")
        if disabled:
            raise _InspectionError(
                "policy-blocked",
                f"Claude Code {source.name} sets disableAllHooks=true (source: {source.path}), "
                "so the user-scoped DefenseClaw hooks are inactive",
            )
        break

    managed_detail = active_managed.label if active_managed else "none observed"
    workspace_detail = (
        os.path.abspath(workspace_dir) if workspace_dir else "not pinned (project/local scopes not selected)"
    )
    cli_detail = "supplied" if cli_settings and cli_settings.strip() else "not supplied for this inspection"
    return document, f"managed_source={managed_detail}; workspace={workspace_detail}; cli_settings={cli_detail}"


def _managed_hook_command(command: str, connector: str) -> bool:
    """Report whether a command is a current or recognized legacy launcher."""
    try:
        target, _args, _kind = _command_target(command, connector, allow_enterprise_managed=True)
    except _InspectionError:
        target = _malformed_owned_hook_target(command, connector)
        if not target:
            return False
    legacy_script = {
        "codex": "codex-hook.sh",
        "claudecode": "claude-code-hook.sh",
        "hermes": "hermes-hook.sh",
    }.get(connector, "")
    return ntpath.basename(target).casefold() in {
        "defenseclaw-hook",
        "defenseclaw-hook.exe",
        "defenseclaw-hook.cmd",
        "defenseclaw-hook.bat",
        "defenseclaw-hook.ps1",
        "defenseclaw-gateway",
        "defenseclaw-gateway.exe",
        "defenseclaw-gateway.cmd",
        "defenseclaw-gateway.ps1",
        legacy_script,
    }


def _windows_bridge_event_suffixes(connector: str) -> tuple[str, str]:
    """Return the optional event/contract patterns of an encoded hook bridge.

    The first matches the Start-Process -ArgumentList form, the second the
    awaited bridge's quoted call-operator arguments; both name the groups
    ``event`` and ``contract``. Only Antigravity and Codex bind events.
    """
    event_suffix = ""
    awaited_suffix = ""
    if connector == "antigravity":
        event_suffix = (
            r"(?:,'--event','(?P<event>PreInvocation|PreToolUse|"
            r"PostToolUse|PostInvocation|Stop)')?"
        )
        awaited_suffix = (
            r"(?: '--event' '(?P<event>PreInvocation|PreToolUse|"
            r"PostToolUse|PostInvocation|Stop)')?"
        )
    elif connector == "codex":
        event_pattern = "|".join(
            re.escape(event) for event in sorted(_CODEX_KNOWN_HOOK_EVENTS)
        )
        contract_pattern = "|".join(
            re.escape(contract_id) for contract_id in sorted(_CODEX_CONTRACT_EVENTS)
        )
        # The optional forms are ownership evidence for registrations
        # emitted before event/contract binding. Healthy validation
        # requires both values and checks them against the table row.
        event_suffix = (
            r"(?:,'--event','(?P<event>"
            + event_pattern
            + r")'(?:,'--hook-contract','(?P<contract>"
            + contract_pattern
            + r")')?)?"
        )
        awaited_suffix = (
            r"(?: '--event' '(?P<event>"
            + event_pattern
            + r")'(?: '--hook-contract' '(?P<contract>"
            + contract_pattern
            + r")')?)?"
        )
    return event_suffix, awaited_suffix


def _awaited_hook_bridge_match(script: str, connector: str) -> re.Match[str] | None:
    """Match the encoded bridge the gateway's windowsAwaitedHookStatements renders.

    Process.Start awaits the GUI-subsystem launcher. A Constrained Language
    host refuses the .NET calls, so the bridge repeats the launcher and its
    arguments in a call-operator branch, which exits 1 when the launcher
    never started; ``fail_closed`` is that exit and is absent from bridges
    rendered before it existed. A per-user bridge since 1.0.9 answers a
    launcher that cannot start instead (``answer``, the same statements in all
    three places; rel-1-0-6 GAP-0676), which callers compare with
    _launcher_start_answer. ``arguments`` is the Process.Start copy of the
    arguments, which callers compare with the call-operator copy.
    """
    _event_suffix, awaited_suffix = _windows_bridge_event_suffixes(connector)
    return re.fullmatch(
        r"\$ErrorActionPreference='Stop'; "
        r"\$env:NoDefaultCurrentDirectoryInExePath='1'; "
        r"if \(\$ExecutionContext\.SessionState\.LanguageMode -ne 'FullLanguage'\) \{ "
        r"\$ErrorActionPreference='Continue'; "
        r"& '(?P<target>(?:[^']|'')+)' 'hook' '--connector' '"
        + re.escape(connector)
        + r"'"
        + awaited_suffix
        + r" \| Microsoft\.PowerShell\.Core\\Out-Host; "
        r"(?:(?P<fail_closed>if \(\$null -eq \$LASTEXITCODE\) \{ exit 1 \}; )"
        r"|if \(\$null -eq \$LASTEXITCODE -or \$LASTEXITCODE -lt 0\) \{ "
        r"(?P<answer>try \{ \[Console\]::Error\.WriteLine\('[^']*'\) \} "
        r"catch \{ Microsoft\.PowerShell\.Utility\\Write-Error -Message '[^']*' "
        r"-ErrorAction Continue \}; "
        r"(?:'[^']*'; )?exit [02]) \}; )?"
        r"exit \$LASTEXITCODE \}; "
        r"\$hookStart=\[System\.Diagnostics\.ProcessStartInfo\]::new\('(?P=target)','(?P<arguments>[^']*)'\); "
        r"\$hookStart\.UseShellExecute=\$false; "
        r"\$hookStart\.RedirectStandardError=\$true; "
        r"(?(answer)try \{ \$hookProcess=\[System\.Diagnostics\.Process\]::Start\(\$hookStart\) \} "
        r"catch \{ (?P=answer) \}"
        r"|\$hookProcess=\[System\.Diagnostics\.Process\]::Start\(\$hookStart\)); "
        r"\$hookProcess\.StandardError\.BaseStream\.CopyTo\(\[Console\]::OpenStandardError\(\)\); "
        r"\$hookProcess\.WaitForExit\(\); "
        r"(?(answer)if \(\$hookProcess\.ExitCode -lt 0\) \{ (?P=answer) \}; )"
        r"exit \$hookProcess\.ExitCode",
        script,
    )


def _malformed_owned_hook_target(command: str, connector: str) -> str:
    """Recover an exact owned target while preserving malformed diagnostics."""
    value = command.strip()
    prefix = "set NoDefaultCurrentDirectoryInExePath=1&& "
    if value.casefold().startswith(prefix.casefold()):
        value = value[len(prefix) :].strip()
    if any(char in value for char in "\r\n\x00|<>"):
        return ""
    try:
        parts = _split_windows(value)
    except _InspectionError:
        return ""
    if parts and parts[0] == "&":
        parts = parts[1:]
    if not parts:
        return ""

    first_base = ntpath.basename(parts[0]).casefold()
    direct = _codex_cmd_direct_parts(command) if connector == "codex" and first_base in {"cmd", "cmd.exe"} else None
    if direct is not None:
        target, args = direct
    elif first_base in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        lowered = [part.casefold() for part in parts]
        owned_target = ""
        if "-encodedcommand" in lowered:
            encoded_index = lowered.index("-encodedcommand")
            if encoded_index + 2 == len(parts) and lowered[1:encoded_index] == [
                "-nologo",
                "-noprofile",
                "-noninteractive",
            ]:
                try:
                    encoded = base64.b64decode(parts[encoded_index + 1], validate=True)
                    if len(encoded) <= 16 * 1024 and len(encoded) % 2 == 0:
                        script = encoded.decode("utf-16-le")
                        awaited = _awaited_hook_bridge_match(script, connector)
                        event_suffix = ""
                        if connector == "codex":
                            event_pattern = "|".join(
                                re.escape(event) for event in sorted(_CODEX_KNOWN_HOOK_EVENTS)
                            )
                            contract_pattern = "|".join(
                                re.escape(contract_id) for contract_id in sorted(_CODEX_CONTRACT_EVENTS)
                            )
                            event_suffix = (
                                r"(?:,'--event','(?:"
                                + event_pattern
                                + r")'(?:,'--hook-contract','(?:"
                                + contract_pattern
                                + r")')?)?"
                            )
                        match = re.fullmatch(
                            r"\$ErrorActionPreference='Stop'; "
                            r"\$env:NoDefaultCurrentDirectoryInExePath='1'; "
                            r"\$hookProcess=(?:Microsoft\.PowerShell\.Management\\)?Start-Process "
                            r"-FilePath '((?:[^']|'')+)' "
                            r"-ArgumentList @\('hook','--connector','"
                            + re.escape(connector)
                            + r"'"
                            + event_suffix
                            + r"\) -NoNewWindow -Wait -PassThru; exit \$hookProcess\.ExitCode",
                            script,
                        )
                        if not match:
                            match = re.fullmatch(
                                r"\$ErrorActionPreference='Stop'; "
                                r"\$env:NoDefaultCurrentDirectoryInExePath='1'; "
                                r"& '((?:[^']|'')+)' hook --connector "
                                + re.escape(connector)
                                + r"; exit \$LASTEXITCODE",
                                script,
                            )
                        if awaited:
                            owned_target = powershell_literal_value(awaited.group("target"))
                        elif match:
                            owned_target = powershell_literal_value(match.group(1))
                except (binascii.Error, UnicodeError, ValueError):
                    pass
        if owned_target:
            target = owned_target
            args = ["hook", "--connector", connector]
        else:
            try:
                file_index = lowered.index("-file")
            except ValueError:
                return ""
            if file_index + 1 >= len(parts):
                return ""
            target = parts[file_index + 1]
            args = parts[file_index + 2 :]
    else:
        target = parts[0]
        args = parts[1:]

    legacy_script = {
        "codex": "codex-hook.sh",
        "hermes": "hermes-hook.sh",
    }.get(connector, "claude-code-hook.sh")
    if ntpath.basename(target).casefold() == legacy_script and not args:
        return target
    if args[:3] != ["hook", "--connector", connector]:
        return ""
    return target


def _matcher_covers(event: str, actual: Any, required: str | None) -> bool:
    """Report whether a configured matcher covers a required hook matcher."""
    if required is None:
        return True
    if actual is None:
        actual = ""
    if not isinstance(actual, str):
        return False
    if event == "FileChanged":
        # The canonical `.+` segment matches every non-empty basename returned by the
        # dynamic watch list. Additional literal/static segments do not narrow
        # that filter. Unlike `.*`, `.+` is also a valid literal Windows filename
        # when Claude builds its initial CWD watch list from the same matcher.
        return set(required.split("|")).issubset(actual.split("|"))
    if actual in {"", "*", required}:
        return True
    return False


def _codex_hook_state_key_source(config_path: str) -> str:
    """Mirror Codex's Windows AbsolutePathBuf display normalization."""

    source = os.path.abspath(config_path)
    for prefix in ("\\\\?\\UNC\\", "\\\\.\\UNC\\"):
        if source.startswith(prefix):
            return "\\\\" + source[len(prefix) :]
    for prefix in ("\\\\?\\", "\\\\.\\"):
        if source.startswith(prefix):
            candidate = source[len(prefix) :]
            if re.match(r"(?i)^[a-z]:[\\/]", candidate):
                return candidate
    return source


# Codex caps the SessionEnd and Interrupt timeouts at three seconds (default
# one) and records trust for the capped value (codex-rs/hooks/src/engine/
# discovery.rs, normalize_command_hook), as codexCommandHookHashForPlatform does
# on the Go side.
_CODEX_CAPPED_TIMEOUT_EVENTS = frozenset({"session_end", "interrupt"})
_CODEX_CAPPED_TIMEOUT_MAX_SECONDS = 3
_CODEX_CAPPED_TIMEOUT_DEFAULT_SECONDS = 1


def _codex_command_hook_hash(event_key: str, matcher: str | None, hook: dict[str, Any]) -> str:
    """Return Codex's canonical command-handler fingerprint for native Windows."""

    command = hook.get("command")
    if not isinstance(command, str) or not command.strip():
        raise _InspectionError("stale", "Codex command handler has an empty generic command")
    windows_command = hook.get("command_windows", command)
    if not isinstance(windows_command, str) or not windows_command.strip():
        raise _InspectionError("stale", "Codex command handler has an empty native command")

    capped = event_key in _CODEX_CAPPED_TIMEOUT_EVENTS
    timeout = hook.get("timeout", _CODEX_CAPPED_TIMEOUT_DEFAULT_SECONDS if capped else 600)
    if type(timeout) is not int or timeout < 0:  # bool is intentionally not accepted as an integer.
        raise _InspectionError("stale", "Codex command handler has an invalid timeout")
    timeout = max(timeout, 1)
    if capped:
        timeout = min(timeout, _CODEX_CAPPED_TIMEOUT_MAX_SECONDS)
    async_value = hook.get("async", False)
    if type(async_value) is not bool:
        raise _InspectionError("stale", "Codex command handler has an invalid async value")
    status_message = hook.get("statusMessage")
    if status_message is not None and not isinstance(status_message, str):
        raise _InspectionError("stale", "Codex command handler has an invalid statusMessage")

    normalized_handler = {
        "async": async_value,
        "command": windows_command,
        "timeout": timeout,
        "type": "command",
    }
    if status_message is not None:
        normalized_handler["statusMessage"] = status_message
    identity: dict[str, Any] = {
        "event_name": event_key,
        "hooks": [normalized_handler],
    }
    if event_key not in {"user_prompt_submit", "stop"} and matcher is not None:
        if not isinstance(matcher, str):
            raise _InspectionError("stale", "Codex hook matcher is not a string")
        identity["matcher"] = matcher
    canonical_text = json.dumps(
        identity,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    # Go's encoding/json always escapes the two JavaScript line separators,
    # even when SetEscapeHTML(false) leaves <, >, and & untouched. Codex uses
    # that serializer for its identity hash, so preserve the distinction for
    # valid Windows paths containing either code point.
    canonical = canonical_text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _validate_codex_hook_contract(
    document: dict[str, Any],
    contract_id: str,
    config_path: str,
) -> None:
    """Require the complete installed Codex matrix and native trust evidence.

    Setup renders exactly the event rows supported by the selected versioned
    contract. This keeps the 0.133 through 0.144 ten-event matrix separate from
    the SessionEnd event first proven in the 0.145 schema.
    User-scoped hooks on Codex 0.129+ require ``hooks.state``; for those sources
    Doctor reproduces the vendor's positional hash contract instead of merely
    checking that some state value exists. Managed configuration is trusted by
    source and intentionally carries no private trust-state records.
    """

    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        raise _InspectionError("missing", "hook registration has no hooks table")
    managed_source = _is_codex_managed_hook_config(config_path)
    state = hooks.get("state")
    if contract_id in _CODEX_TRUSTED_CONTRACTS and not managed_source and not isinstance(state, dict):
        raise _InspectionError("stale", "Codex hook trust state is missing or malformed")

    key_source = _codex_hook_state_key_source(config_path)
    managed_targets: set[str] = set()
    expected_specs = _codex_hook_specs(contract_id)
    expected_events = set(expected_specs)
    for event, (event_key, expected_matcher, expected_timeout) in expected_specs.items():
        raw_groups = hooks.get(event)
        if not isinstance(raw_groups, list):
            raise _InspectionError("stale", f"Codex hook contract is missing {event}")
        owned: list[tuple[int, int, dict[str, Any], dict[str, Any], str]] = []
        for group_index, group in enumerate(raw_groups):
            if not isinstance(group, dict):
                continue
            handlers = group.get("hooks")
            if not isinstance(handlers, list):
                continue
            for handler_index, hook in enumerate(handlers):
                if not isinstance(hook, dict):
                    continue
                command = hook.get("command_windows")
                if not isinstance(command, str) or not command.strip():
                    command = hook.get("command")
                if not isinstance(command, str) or not command.strip():
                    continue
                if _managed_hook_command(command, "codex"):
                    owned.append((group_index, handler_index, group, hook, command))
        if len(owned) != 1:
            raise _InspectionError(
                "stale",
                f"Codex hook contract has {len(owned)} DefenseClaw handlers for {event}; expected exactly one",
            )

        group_index, handler_index, group, hook, command = owned[0]
        if hook.get("type") != "command":
            raise _InspectionError("stale", f"Codex {event} handler type is not command")
        generic_command = hook.get("command")
        windows_command = hook.get("command_windows")
        if (
            not isinstance(generic_command, str)
            or not generic_command.strip()
            or not isinstance(windows_command, str)
            or not windows_command.strip()
            or generic_command != windows_command
        ):
            raise _InspectionError(
                "stale",
                f"Codex {event} generic and native commands are not byte-identical",
            )
        target = _validate_codex_bound_hook_command(
            generic_command,
            event,
            contract_id,
        )
        managed_targets.add(ntpath.normcase(ntpath.normpath(target)))
        async_value = hook.get("async", False)
        if type(async_value) is not bool or async_value:
            raise _InspectionError("stale", f"Codex {event} enforcement handler is asynchronous")
        if hook.get("statusMessage") is not None:
            raise _InspectionError("stale", f"Codex {event} has an unexpected statusMessage")
        actual_matcher = group.get("matcher")
        if actual_matcher != expected_matcher:
            raise _InspectionError(
                "stale",
                f"Codex {event} matcher is {actual_matcher!r}; expected {expected_matcher!r}",
            )
        timeout = hook.get("timeout")
        if type(timeout) is not int or timeout != expected_timeout:
            raise _InspectionError(
                "stale",
                f"Codex {event} timeout is {timeout!r}; expected {expected_timeout}",
            )
        current_hash = _codex_command_hook_hash(event_key, actual_matcher, hook)
        if contract_id in _CODEX_TRUSTED_CONTRACTS and not managed_source:
            key = f"{key_source}:{event_key}:{group_index}:{handler_index}"
            trust = state.get(key) if isinstance(state, dict) else None
            if not isinstance(trust, dict):
                raise _InspectionError("stale", f"Codex {event} trust state is missing")
            enabled = trust.get("enabled", True)
            if type(enabled) is not bool or not enabled:
                raise _InspectionError("stale", f"Codex {event} trust state is disabled")
            if trust.get("trusted_hash") != current_hash:
                raise _InspectionError("stale", f"Codex {event} trust state does not match its native handler")
    for event, raw_groups in hooks.items():
        if event == "state" or event in expected_events or not isinstance(raw_groups, list):
            continue
        for group in raw_groups:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(handlers, list):
                continue
            for hook in handlers:
                if not isinstance(hook, dict):
                    continue
                command = hook.get("command_windows") or hook.get("command")
                if isinstance(command, str) and _managed_hook_command(command, "codex"):
                    raise _InspectionError("stale", f"Codex has an unexpected DefenseClaw handler for {event}")

    if len(managed_targets) != 1:
        raise _InspectionError("stale", "DefenseClaw Codex hook entries target inconsistent native runtimes")


def _commands_from_hooks(
    document: dict[str, Any],
    connector: str,
    *,
    claude_managed_settings_paths: tuple[str, ...] | None = None,
) -> list[str]:
    """Extract managed commands after validating connector-specific policy."""
    _ = claude_managed_settings_paths  # retained for call-site compatibility
    if connector == "devin":
        command, _count, guarded = _validate_devin_hook_matrix(document)
        return [command, *guarded]
    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        raise _InspectionError("missing", "hook registration has no hooks table")
    if connector == "codex":
        features = document.get("features")
        if isinstance(features, dict) and features.get("hooks") is False:
            raise _InspectionError("malformed", "Codex features.hooks is explicitly disabled")
    if connector == "hermes":
        commands: list[str] = []
        malformed_entry = False
        for entries in hooks.values():
            if not isinstance(entries, list):
                malformed_entry = True
                continue
            for entry in entries:
                command = entry.get("command") if isinstance(entry, dict) else None
                if isinstance(command, str) and command.strip():
                    commands.append(command.strip())
                else:
                    malformed_entry = True
        if malformed_entry and not commands:
            raise _InspectionError("malformed", "Hermes hook registration contains malformed entries")
        managed = [command for command in commands if _managed_hook_command(command, "hermes")]
        if not managed:
            raise _InspectionError("foreign", "Hermes hook registration contains no DefenseClaw command")
        if len(set(managed)) != 1:
            raise _InspectionError("malformed", "DefenseClaw Hermes hooks use inconsistent commands")
        return managed
    commands: list[str] = []
    command_entries: list[tuple[str, dict[str, Any], dict[str, Any], str]] = []
    malformed_entry = False
    for event, entries in hooks.items():
        if event == "state":
            continue
        if not isinstance(entries, list):
            malformed_entry = True
            continue
        for entry in entries:
            nested = entry.get("hooks") if isinstance(entry, dict) else None
            if not isinstance(nested, list):
                malformed_entry = True
                continue
            for hook in nested:
                command = None
                if connector == "claudecode":
                    hook = claude_launcher_guard_view(hook)
                if isinstance(hook, dict):
                    command = hook.get("command_windows") if connector == "codex" else None
                    if not isinstance(command, str) or not command.strip():
                        command = hook.get("command")
                if isinstance(command, str) and command.strip():
                    args = hook.get("args", None)
                    if "args" in hook:
                        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
                            malformed_entry = True
                            continue
                        # Claude Code exec form stores the executable and argv
                        # separately. Reconstruct only for passive validation;
                        # Doctor never launches the registered command.
                        command = subprocess.list2cmdline([command, *args])
                    command = command.strip()
                    commands.append(command)
                    command_entries.append((event, entry, hook, command))
                else:
                    malformed_entry = True
    if malformed_entry and not commands:
        raise _InspectionError("malformed", "hook registration contains malformed command entries")
    if not commands:
        raise _InspectionError("missing", "hook registration contains no command entries")
    managed = [entry[3] for entry in command_entries if _managed_hook_command(entry[3], connector)]
    if not managed:
        raise _InspectionError("foreign", "hook registration contains commands, but none target DefenseClaw")
    unique = set(managed)
    if connector != "codex" and len(unique) != 1:
        raise _InspectionError("malformed", "DefenseClaw hook entries use inconsistent commands")
    return managed


def _validate_devin_hook_matrix(document: dict[str, Any]) -> tuple[str, int, list[str]]:
    """Validate the exact DefenseClaw-owned Devin eight-event registration.

    Every event runs the same launcher command, except that PreToolUse,
    PermissionRequest and UserPromptSubmit may start the hook guard beside
    that launcher for their own event (rel-1-0-6 GAP-0676). It returns the
    launcher command, the entry count and the guarded commands.
    """

    nested = document.get("hooks")
    hooks = nested if isinstance(nested, dict) else document
    commands: list[str] = []
    guarded: list[str] = []
    for event in _DEVIN_EVENTS:
        groups = hooks.get(event)
        if not isinstance(groups, list):
            raise _InspectionError("stale", f"Devin hook contract is missing {event}")
        owned: list[tuple[dict[str, Any], dict[str, Any], str]] = []
        for group in groups:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(handlers, list):
                continue
            for handler in handlers:
                command = handler.get("command") if isinstance(handler, dict) else None
                if isinstance(command, str) and _managed_hook_command(command, "devin"):
                    owned.append((group, handler, command.strip()))
        if len(owned) != 1:
            raise _InspectionError(
                "stale",
                f"Devin hook contract has {len(owned)} DefenseClaw handlers for {event}; expected exactly one",
            )
        group, handler, command = owned[0]
        if group.get("matcher", "") != "" or handler.get("type") != "command":
            raise _InspectionError("stale", f"Devin {event} handler has an invalid matcher or type")
        if handler.get("timeout") != TOOL_GUARD_HOOKS["devin"].timeout:
            raise _InspectionError(
                "stale", f"Devin {event} handler timeout is not {TOOL_GUARD_HOOKS['devin'].timeout} seconds"
            )
        guard = _devin_guarded_start(command)
        if guard is None:
            commands.append(command)
            continue
        if event not in _DEVIN_GUARDED_EVENTS:
            raise _InspectionError(
                "stale", f"Devin {event} starts the DefenseClaw hook guard, which Setup never writes there"
            )
        if guard[1] != event:
            raise _InspectionError("stale", f"Devin {event} starts the DefenseClaw hook guard for event {guard[1]!r}")
        guarded.append(command)
        commands.append(" ".join([_devin_bash_word(_guard_launcher(guard[0])), *_DEVIN_HOOK_ARGS]))
    if len(set(commands)) != 1 or (guarded and len(commands) == len(guarded)):
        raise _InspectionError("stale", "DefenseClaw Devin hooks use inconsistent commands")
    for event, groups in hooks.items():
        if event in _DEVIN_EVENTS or not isinstance(groups, list):
            continue
        for group in groups:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            for handler in handlers if isinstance(handlers, list) else ():
                command = handler.get("command") if isinstance(handler, dict) else None
                if isinstance(command, str) and _managed_hook_command(command, "devin"):
                    raise _InspectionError("stale", f"unexpected Devin event {event} contains a DefenseClaw handler")
    return commands[0], len(commands), guarded


def _handler_command_line(handler: dict[str, Any], connector: str, *, windows: bool) -> str:
    command = handler.get("command_windows") if connector == "codex" and windows else handler.get("command")
    if not isinstance(command, str) or not command.strip():
        raise _InspectionError("malformed", f"{connector} handler has no executable command")
    args = handler.get("args")
    if "args" in handler:
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            raise _InspectionError("malformed", f"{connector} handler has malformed args")
        command = subprocess.list2cmdline([command, *args])
    return command.strip()


def _handler_targets_defenseclaw(handler: Any, connector: str) -> bool:
    if connector == "claudecode":
        handler = claude_launcher_guard_view(handler)
    if not isinstance(handler, dict):
        return False
    candidates = []
    for key in ("command_windows", "command") if connector == "codex" else ("command",):
        value = handler.get(key)
        if isinstance(value, str) and value.strip():
            candidates.append(value.strip())
    for command in candidates:
        lowered_command = command.casefold()
        if "defenseclaw-hook" in lowered_command or "defenseclaw-gateway" in lowered_command:
            return True
        if connector == "claudecode" and "args" in handler:
            args = handler.get("args")
            if isinstance(args, list) and all(isinstance(arg, str) for arg in args):
                command = subprocess.list2cmdline([command, *args])
        if _managed_hook_command(command, connector):
            return True
        try:
            target, _args, _kind = _command_target(command, connector, allow_enterprise_managed=True)
        except _InspectionError:
            continue
        if ntpath.basename(target).casefold() in {
            "defenseclaw-hook.exe",
            "defenseclaw-hook.cmd",
            "defenseclaw-hook.bat",
            "defenseclaw-hook.ps1",
            "defenseclaw-gateway.exe",
            "defenseclaw-gateway.cmd",
            "defenseclaw-gateway.ps1",
        }:
            return True
    legacy = "codex-hook.sh" if connector == "codex" else "claude-code-hook.sh"
    return any(legacy in command for command in candidates)


def _codex_normalized_source(config_path: str) -> str:
    source = os.path.abspath(config_path)
    for prefix in ("\\\\?\\UNC\\", "\\\\.\\UNC\\"):
        if source.startswith(prefix):
            return "\\\\" + source[len(prefix) :]
    for prefix in ("\\\\?\\", "\\\\.\\"):
        if source.startswith(prefix):
            candidate = source[len(prefix) :]
            if re.match(r"^[A-Za-z]:[\\/]", candidate):
                return candidate
    return source


def _codex_trusted_hash(event_key: str, matcher: Any, handler: dict[str, Any]) -> str:
    if handler.get("type") != "command":
        raise _InspectionError("malformed", "Codex DefenseClaw handler type is not command")
    selected = handler.get("command_windows") or handler.get("command")
    if not isinstance(selected, str) or not selected.strip():
        raise _InspectionError("malformed", "Codex DefenseClaw handler has no Windows command")
    timeout = handler.get("timeout", 600)
    if type(timeout) is not int or timeout < 0:
        raise _InspectionError("malformed", "Codex DefenseClaw handler timeout is invalid")
    timeout = max(timeout, 1)
    asynchronous = handler.get("async", False)
    if type(asynchronous) is not bool:
        raise _InspectionError("malformed", "Codex DefenseClaw handler async is not boolean")
    normalized_handler: dict[str, Any] = {
        "type": "command",
        "command": selected,
        "timeout": timeout,
        "async": asynchronous,
    }
    if "statusMessage" in handler:
        status = handler["statusMessage"]
        if not isinstance(status, str):
            raise _InspectionError("malformed", "Codex DefenseClaw statusMessage is not a string")
        normalized_handler["statusMessage"] = status
    identity: dict[str, Any] = {"event_name": event_key, "hooks": [normalized_handler]}
    if event_key not in {"user_prompt_submit", "stop"} and matcher is not None:
        if not isinstance(matcher, str):
            raise _InspectionError("malformed", "Codex DefenseClaw matcher is not a string")
        identity["matcher"] = matcher
    canonical_text = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical = canonical_text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _codex_hook_specs(contract_id: str) -> dict[str, tuple[str, str | None, int]]:
    events = _CODEX_CONTRACT_EVENTS.get(contract_id)
    if events is None:
        raise _InspectionError("stale", f"unsupported Codex hook contract {contract_id!r}")
    specs = {event: _CODEX_HOOK_SPECS[event] for event in events}
    event_key, _matcher, timeout = specs["SessionStart"]
    specs["SessionStart"] = (
        event_key,
        _CODEX_SESSION_START_MATCHERS[contract_id],
        timeout,
    )
    return specs


def _validate_codex_bound_hook_command(command: str, event: str, contract_id: str) -> str:
    target, args, _kind = _command_target(command, "codex")
    expected_args = [
        "hook",
        "--connector",
        "codex",
        "--event",
        event,
        "--hook-contract",
        contract_id,
    ]
    if args != expected_args:
        raise _InspectionError(
            "stale",
            f"Codex {event} command is not bound to event {event!r} and contract {contract_id!r}",
        )
    return target


def _validate_codex_hook_matrix(
    document: dict[str, Any],
    config_path: str,
    contract_id: str,
) -> int:
    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        raise _InspectionError("missing", "Codex hook registration has no hooks table")
    managed_source = _is_codex_managed_hook_config(config_path)
    state = hooks.get("state")
    if not managed_source and not isinstance(state, dict):
        raise _InspectionError("stale", "Codex hook registration has no trusted hooks.state table")

    command_targets: set[str] = set()
    source = _codex_normalized_source(config_path)
    count = 0
    required_hooks = _codex_hook_specs(contract_id)
    for event, (event_key, expected_matcher, expected_timeout) in required_hooks.items():
        groups = hooks.get(event)
        if not isinstance(groups, list):
            raise _InspectionError("missing", f"Codex DefenseClaw hook event {event} is missing")
        owned: list[tuple[int, int, dict[str, Any], dict[str, Any]]] = []
        for group_index, group in enumerate(groups):
            if not isinstance(group, dict):
                continue
            handlers = group.get("hooks")
            if not isinstance(handlers, list):
                continue
            for handler_index, handler in enumerate(handlers):
                if _handler_targets_defenseclaw(handler, "codex"):
                    owned.append((group_index, handler_index, group, handler))
        if len(owned) != 1:
            raise _InspectionError(
                "stale",
                f"Codex event {event} has {len(owned)} DefenseClaw handlers; expected exactly one",
            )
        group_index, handler_index, group, handler = owned[0]
        if handler.get("type") != "command":
            raise _InspectionError("malformed", f"Codex event {event} handler type is not command")
        matcher = group.get("matcher") if "matcher" in group else None
        if matcher != expected_matcher:
            raise _InspectionError(
                "stale",
                f"Codex event {event} matcher is {matcher!r}; expected {expected_matcher!r}",
            )
        timeout = handler.get("timeout")
        if type(timeout) is not int or timeout != expected_timeout:
            raise _InspectionError(
                "stale",
                f"Codex event {event} timeout is {timeout!r}; expected {expected_timeout}",
            )
        if handler.get("async", False) is not False:
            raise _InspectionError("stale", f"Codex event {event} is asynchronous and cannot enforce policy")
        if "statusMessage" in handler or "status_message" in handler:
            raise _InspectionError("stale", f"Codex event {event} has an unexpected status message")

        generic = handler.get("command")
        windows_command = handler.get("command_windows")
        if (
            not isinstance(generic, str)
            or not generic.strip()
            or not isinstance(windows_command, str)
            or not windows_command.strip()
            or generic != windows_command
        ):
            raise _InspectionError(
                "stale",
                f"Codex event {event} generic and native commands are not byte-identical",
            )
        target = _validate_codex_bound_hook_command(generic, event, contract_id)
        if ntpath.basename(target).casefold() not in {
            "defenseclaw-hook",
            "defenseclaw-hook.exe",
            "defenseclaw-hook.cmd",
            "defenseclaw-gateway",
            "defenseclaw-gateway.exe",
            "defenseclaw-gateway.cmd",
        }:
            raise _InspectionError(
                "stale",
                f"Codex event {event} command is not the native DefenseClaw hook runtime",
            )
        command_targets.add(ntpath.normcase(ntpath.normpath(target)))

        if not managed_source:
            key = f"{source}:{event_key}:{group_index}:{handler_index}"
            trust = state.get(key) if isinstance(state, dict) else None
            if not isinstance(trust, dict):
                raise _InspectionError("stale", f"Codex event {event} trust state is missing: {key}")
            if trust.get("enabled") is False:
                raise _InspectionError("stale", f"Codex event {event} is disabled in trust state")
            expected_hash = _codex_trusted_hash(event_key, matcher, handler)
            if trust.get("trusted_hash") != expected_hash:
                raise _InspectionError("stale", f"Codex event {event} is not trusted for its current definition")
        count += 1

    if len(command_targets) != 1:
        raise _InspectionError("stale", "Codex DefenseClaw hook events target inconsistent native runtimes")

    for event, groups in hooks.items():
        if event == "state" or event in required_hooks or not isinstance(groups, list):
            continue
        if any(
            _handler_targets_defenseclaw(handler, "codex")
            for group in groups
            if isinstance(group, dict)
            for handler in (group.get("hooks") if isinstance(group.get("hooks"), list) else [])
        ):
            raise _InspectionError("stale", f"unexpected Codex event {event} contains a DefenseClaw handler")
    return count


def _claude_native_handler_identity(
    handler: dict[str, Any],
    event: str,
    *,
    managed_enterprise: bool,
) -> str:
    """Validate Claude's native Windows command form without flattening away its schema."""
    handler = claude_launcher_guard_view(handler)
    raw_command = handler.get("command")
    if not isinstance(raw_command, str) or not raw_command.strip():
        raise _InspectionError("malformed", f"Claude Code event {event} has no executable command")

    shell = handler.get("shell")
    if shell is not None and (not isinstance(shell, str) or shell.casefold() != "powershell"):
        raise _InspectionError(
            "stale",
            f"Claude Code event {event} uses unsupported shell {shell!r}; expected powershell",
        )
    has_exec_args = "args" in handler
    if not has_exec_args and shell is None:
        raise _InspectionError(
            "stale",
            f"Claude Code event {event} uses unqualified shell form, which can route through Git Bash; "
            "use command plus args exec form or shell='powershell'",
        )

    command = _handler_command_line(handler, "claudecode", windows=True)
    target, _args, kind = _command_target(
        command,
        "claudecode",
        allow_enterprise_managed=managed_enterprise,
    )
    target_basename = ntpath.basename(target).casefold()
    target_extension = ntpath.splitext(target_basename)[1]
    if target_extension in {".cmd", ".bat"}:
        raise _InspectionError(
            "stale",
            f"Claude Code event {event} uses {target_extension} as a native hook target; "
            "Windows exec form requires a real .exe",
        )

    if has_exec_args:
        # Exec-form `command` is one executable path, not a shell command line.
        # Treating a Program Files path as shell text would split it at spaces
        # and falsely reject the canonical native registration.
        raw_parts = [raw_command.strip().strip('"')]
        call_operator = False
        raw_basename = ntpath.basename(raw_parts[0]).casefold()
    else:
        raw_parts = _split_windows(raw_command.strip())
        call_operator = bool(raw_parts and raw_parts[0] == "&")
        raw_target_index = 1 if call_operator else 0
        raw_basename = (
            ntpath.basename(raw_parts[raw_target_index]).casefold()
            if raw_target_index < len(raw_parts)
            else ""
        )
    direct_exec = (
        has_exec_args
        and kind == "direct"
        and raw_basename == "defenseclaw-hook.exe"
        and target_basename == "defenseclaw-hook.exe"
    )
    powershell_exec = (
        has_exec_args
        and raw_basename in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
        and kind == "powershell"
        and target_basename == "defenseclaw-hook.ps1"
    )
    explicit_powershell = (
        not has_exec_args
        and isinstance(shell, str)
        and shell.casefold() == "powershell"
        and (
            (
                call_operator
                and kind == "direct"
                and target_basename == "defenseclaw-hook.exe"
            )
            or (
                kind == "powershell"
                and target_basename == "defenseclaw-hook.ps1"
                and (
                    call_operator
                    or raw_basename
                    in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
                )
            )
        )
    )
    if not (direct_exec or powershell_exec or explicit_powershell):
        raise _InspectionError("stale", f"Claude Code event {event} does not use the native hook runtime")

    return json.dumps(
        {
            "command": raw_command,
            "args": handler.get("args") if has_exec_args else None,
            "shell": shell,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _validate_claude_hook_matrix(
    document: dict[str, Any],
    contract_id: str,
    *,
    managed_enterprise: bool = False,
) -> int:
    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        raise _InspectionError("missing", "Claude Code hook registration has no hooks table")
    expected_events = _CLAUDE_CONTRACT_EVENTS.get(contract_id)
    if expected_events is None:
        raise _InspectionError("stale", f"unsupported Claude Code hook contract {contract_id!r}")
    commands: set[str] = set()
    count = 0
    for event in expected_events:
        expected_matcher, expected_timeout = _CLAUDE_REQUIRED_HOOKS[event]
        groups = hooks.get(event)
        if not isinstance(groups, list):
            state = "stale" if event == "DirectoryAdded" else "missing"
            raise _InspectionError(state, f"Claude Code DefenseClaw hook event {event} is missing")
        owned: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for group in groups:
            if not isinstance(group, dict):
                continue
            handlers = group.get("hooks")
            if not isinstance(handlers, list):
                continue
            for handler in handlers:
                if _handler_targets_defenseclaw(handler, "claudecode"):
                    owned.append((group, handler))
        if len(owned) != 1:
            raise _InspectionError(
                "stale",
                f"Claude Code event {event} has {len(owned)} DefenseClaw handlers; expected exactly one",
            )
        group, handler = owned[0]
        if handler.get("type") != "command":
            raise _InspectionError("malformed", f"Claude Code event {event} handler type is not command")
        matcher = group.get("matcher") if "matcher" in group else None
        if not _matcher_covers(event, matcher, expected_matcher):
            raise _InspectionError(
                "stale",
                f"Claude Code event {event} matcher {matcher!r} does not cover {expected_matcher!r}",
            )
        timeout = handler.get("timeout")
        if type(timeout) is not int or timeout != expected_timeout:
            raise _InspectionError(
                "stale",
                f"Claude Code event {event} timeout is {timeout!r}; expected {expected_timeout}",
            )
        expected_async = event == "MessageDisplay"
        if handler.get("async", False) is not expected_async:
            raise _InspectionError(
                "stale",
                f"Claude Code event {event} async is {handler.get('async', False)!r}; expected {expected_async}",
            )
        for container, label in ((group, "matcher group"), (handler, "handler")):
            for key in ("asyncRewake", "async_rewake"):
                if container.get(key) is True:
                    raise _InspectionError(
                        "stale",
                        f"Claude Code event {event} {label} sets {key}=true and cannot enforce policy",
                    )
            condition = container.get("if", "")
            if not isinstance(condition, str) or condition:
                raise _InspectionError(
                    "stale",
                    f"Claude Code event {event} {label} has a narrowing if condition",
                )
        commands.add(
            _claude_native_handler_identity(
                handler,
                event,
                managed_enterprise=managed_enterprise,
            )
        )
        count += 1
    for event, groups in hooks.items():
        if event in expected_events or not isinstance(groups, list):
            continue
        owned = [
            handler
            for group in groups
            if isinstance(group, dict)
            for handler in (group.get("hooks") if isinstance(group.get("hooks"), list) else [])
            if _handler_targets_defenseclaw(handler, "claudecode")
        ]
        if owned:
            raise _InspectionError(
                "stale",
                f"unexpected Claude Code event {event} has {len(owned)} DefenseClaw handlers",
            )
    if len(commands) != 1:
        raise _InspectionError("stale", "Claude Code DefenseClaw hook events use inconsistent commands")
    return count


def _windows_antigravity_binding(event: str, command: str) -> str:
    """The hook a Windows Antigravity *command* runs, when it is the native hook bound to *event*."""

    target, args, _kind = _command_target(command, "antigravity")
    if args != ["hook", "--connector", "antigravity", "--event", event]:
        raise _InspectionError("stale", f"Antigravity {event} command is not bound to its registered event")
    if ntpath.basename(target).casefold() not in {
        "defenseclaw-hook",
        "defenseclaw-hook.exe",
        "defenseclaw-hook.cmd",
    }:
        raise _InspectionError("foreign", f"Antigravity {event} does not use DefenseClaw's hook runtime")
    return os.path.normcase(os.path.normpath(target))


def _validate_antigravity_hook_matrix(
    document: dict[str, Any],
    bind: Callable[[str, str], str] = _windows_antigravity_binding,
    owns: Callable[[Any], bool] | None = None,
) -> list[str]:
    """Validate Google's mixed matcher/direct lifecycle schema passively.

    Antigravity skips a disabled registration, a PreToolUse group whose
    matcher is not ``*`` for some tools, and a handler that is not a command,
    so each must be exactly what Setup writes. *bind* checks one handler's
    command against its event and returns the hook it runs (default: the
    Windows native hook); *owns* finds a DefenseClaw handler where Setup
    registers none.
    """

    if owns is None:

        def owns(value: Any) -> bool:
            return _hook_json_value_targets_defenseclaw(value, "antigravity")

    commands: list[str] = []
    targets: set[str] = set()
    expected_keys = {
        f"defenseclaw-antigravity-{event.lower()}" for event in _ANTIGRAVITY_REQUIRED_HOOKS
    }
    for event, uses_matcher in _ANTIGRAVITY_REQUIRED_HOOKS.items():
        key = f"defenseclaw-antigravity-{event.lower()}"
        container = document.get(key)
        if not isinstance(container, dict):
            raise _InspectionError("missing", f"Antigravity DefenseClaw registration {key} is missing")
        enabled = container.get("enabled", True)
        if type(enabled) is not bool or not enabled:
            raise _InspectionError("stale", f"Antigravity DefenseClaw registration {key} is disabled")
        entries = container.get(event)
        if not isinstance(entries, list) or len(entries) != 1:
            raise _InspectionError(
                "stale", f"Antigravity {event} must contain exactly one registered entry"
            )
        if uses_matcher:
            group = entries[0]
            if not isinstance(group, dict) or group.get("matcher") not in _ANTIGRAVITY_GUARD.matchers:
                raise _InspectionError("stale", f"Antigravity {event} matcher must be '*'")
            handlers = group.get("hooks")
            if not isinstance(handlers, list) or len(handlers) != 1:
                raise _InspectionError(
                    "stale", f"Antigravity {event} must contain exactly one command handler"
                )
            handler = handlers[0]
        else:
            handler = entries[0]
            if isinstance(handler, dict) and ("matcher" in handler or "hooks" in handler):
                raise _InspectionError(
                    "stale", f"Antigravity {event} must use a direct handler list without a matcher"
                )
        if not isinstance(handler, dict) or handler.get("type") != "command":
            raise _InspectionError("malformed", f"Antigravity {event} handler type is not command")
        # Setup writes no "enabled" below the registration key; one set on
        # the matcher group or the handler turns the guard off as surely as
        # the key's own (GAP-0538).
        for part in ([entries[0], handler] if uses_matcher else [handler]):
            if "enabled" in part and part["enabled"] is not True:
                raise _InspectionError(
                    "stale", f"Antigravity DefenseClaw registration {key} has a disabled {event} entry"
                )
        if type(handler.get("timeout")) is not int or handler.get("timeout") != _ANTIGRAVITY_GUARD.timeout:
            raise _InspectionError("stale", f"Antigravity {event} timeout must be {_ANTIGRAVITY_GUARD.timeout} seconds")
        command = handler.get("command")
        if not isinstance(command, str) or not command.strip():
            raise _InspectionError("malformed", f"Antigravity {event} handler has no command")
        targets.add(bind(event, command.strip()))
        commands.append(command.strip())
        for field, value in container.items():
            if field in {event, "enabled"}:
                continue
            if owns(value):
                raise _InspectionError(
                    "stale",
                    f"unexpected Antigravity event {field} in DefenseClaw registration {key}",
                )

    if len(targets) != 1:
        raise _InspectionError("stale", "Antigravity lifecycle events target inconsistent hook runtimes")
    for key, value in document.items():
        if key not in expected_keys and owns(value):
            raise _InspectionError("stale", f"unexpected Antigravity DefenseClaw registration {key}")
    return commands


_UNIX_EVENT_BOUND_HOOK_SCRIPTS = {"antigravity": "antigravity-hook.sh", "copilot": "copilot-hook.sh"}
_UNIX_REGISTRATION_LIMIT = 2 * 1024 * 1024


def unix_hermes_hook_problem(config_path: str, script_path: str, *, check_approvals: bool = True) -> tuple[str, str]:
    """Validate the Unix Hermes event matrix: one DefenseClaw handler per event,
    its matcher, its 30 s timeout and the command, and (check_approvals) the
    exact agent approval of that command. Doctor leaves the approvals to
    hook_integrity, which names each unapproved event."""
    try:
        document = _read_config(config_path, "hermes")
        hooks = document.get("hooks")
        if not isinstance(hooks, dict):
            raise _InspectionError("missing", "Hermes hook registration has no hooks table")
        if not os.path.isfile(script_path):
            raise _InspectionError("missing", f"Hermes hook script is missing: {script_path}")
        expected = os.path.realpath(script_path)
        # Setup owns an entry by identity (hermes_command_written): its own command and any plain
        # spelling of it. A command it did not write, one that runs another script, say, is kept for
        # the user and is not a second DefenseClaw handler.
        current = {os.path.normpath(script_path), expected}
        commands: set[str] = set()
        for event, matcher in _HERMES_REQUIRED_HOOKS.items():
            entries = hooks.get(event)
            if not isinstance(entries, list):
                raise _InspectionError("missing", f"Hermes DefenseClaw hook event {event} is missing")
            owned = [
                entry
                for entry in entries
                if isinstance(entry, dict)
                and isinstance(entry.get("command"), str)
                and hermes_command_written(entry["command"], current)
            ]
            if len(owned) != 1:
                raise _InspectionError(
                    "stale", f"Hermes event {event} has {len(owned)} DefenseClaw handlers; expected exactly one"
                )
            entry = owned[0]
            if type(entry.get("timeout")) is not int or entry["timeout"] != 30:
                raise _InspectionError("stale", f"Hermes event {event} timeout must be 30 seconds")
            actual_matcher = entry.get("matcher") if "matcher" in entry else None
            if actual_matcher != matcher:
                raise _InspectionError(
                    "stale", f"Hermes event {event} matcher is {actual_matcher!r}; expected {matcher!r}"
                )
            command = entry["command"].strip()
            try:
                argv = shlex.split(command)
            except ValueError as exc:
                raise _InspectionError("malformed", f"Hermes event {event} command cannot be parsed: {exc}") from exc
            if len(argv) != 1 or os.path.realpath(argv[0]) != expected:
                raise _InspectionError("stale", f"Hermes event {event} command does not run {script_path}")
            commands.add(command)
        if len(commands) != 1:
            raise _InspectionError("stale", "Hermes events use inconsistent DefenseClaw commands")
        for event, entries in hooks.items():
            if event in _HERMES_REQUIRED_HOOKS or not isinstance(entries, list):
                continue
            # Setup removes an extra event's entry by the same identity test, so a command it
            # did not write (one that runs another script, say) is the user's, as above.
            if any(
                isinstance(entry, dict)
                and isinstance(entry.get("command"), str)
                and hermes_command_written(entry["command"], current)
                for entry in entries
            ):
                raise _InspectionError("stale", f"unexpected Hermes event {event} contains a DefenseClaw handler")
        if check_approvals:
            _validate_hermes_allowlist(config_path, next(iter(commands)))
    except _InspectionError as exc:
        return exc.state, exc.detail
    return "", ""


def hermes_kept_hook_note(data_dir: str, config_path: str) -> str:
    """The notice `defenseclaw setup hermes` prints for hook entries Setup kept, else "".

    The gateway applies the registration and words the same notice in its own
    log (warnHermesKeptHookEntries in internal/gateway/connector), which the
    command that ran Setup does not show. Setup owns an entry by identity
    (hermes_command_written). The notice lists an event only when the record
    Setup made (hermes_recorded_kept_commands) names an entry still in the file
    that Setup does not own, the entry it wrote and a person edited; it never
    reads what a command says, and with no record it prints nothing. Per-user
    Unix only, where the exact command is known.
    """
    if os.name == "nt" or not data_dir:
        return ""
    recorded = hermes_recorded_kept_commands(data_dir)
    if not recorded:
        return ""
    try:
        hooks = _read_config(config_path, "hermes").get("hooks")
    except _InspectionError:
        return ""
    if not isinstance(hooks, dict):
        return ""
    script = os.path.join(data_dir, "hooks", "hermes-hook.sh")
    current = {os.path.normpath(script), os.path.realpath(script)}
    kept = sorted(
        event
        for event in _HERMES_REQUIRED_HOOKS
        if isinstance(hooks.get(event), list)
        and any(
            isinstance(entry, dict)
            and isinstance(entry.get("command"), str)
            and not hermes_command_written(entry["command"], current)
            and hermes_command_hash(entry["command"]) in recorded.get(event, ())
            for entry in hooks[event]
        )
    )
    if not kept:
        return ""
    events = ", ".join(kept)
    return (
        f"hermes setup: kept hook entries in {config_path} (events: {events}) "
        "that DefenseClaw did not write; remove any that runs a DefenseClaw hook by hand"
    )


def unix_hook_event_binding_problem(connector: str, config_path: str, script_path: str) -> tuple[str, str]:
    """Why a Linux or macOS Copilot CLI or Antigravity registration does not run *script_path* with each event exactly.

    Neither agent names the event in its hook input, so the hook takes it
    from its registered command: ``copilot-hook.sh --event <event>`` (Copilot
    runs the ``bash`` field in a shell) and ``antigravity-hook.sh <Event>``
    (Antigravity splits the command at whitespace). An entry bound to another
    event, or to none, answers a tool call as an event that cannot block, and
    an entry that runs another copy of the hook may run it fail-open. The
    agent skips an entry that is disabled, not a command or (Antigravity) has
    another matcher, so each must also be as Setup writes it. Returns
    ``("", "")`` when every DefenseClaw entry is exact, else a state
    (missing, malformed, stale, foreign) and the reason.
    """

    script_name = _UNIX_EVENT_BOUND_HOOK_SCRIPTS[connector]
    try:
        with open(config_path, "rb") as handle:
            raw = handle.read(_UNIX_REGISTRATION_LIMIT + 1)
    except FileNotFoundError:
        return "missing", f"{config_path} not found"
    except OSError as exc:
        return "malformed", f"cannot read {config_path}: {exc}"
    try:
        if len(raw) > _UNIX_REGISTRATION_LIMIT:
            raise ValueError("file is too large")
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        return "malformed", f"cannot parse {config_path}: {exc}"
    if not isinstance(document, dict):
        return "malformed", f"{config_path} is not a JSON object"
    expected = os.path.realpath(script_path)

    def owned(tokens: list[str]) -> bool:
        return bool(tokens) and os.path.basename(tokens[0]) == script_name

    def runs_this_hook(tokens: list[str]) -> bool:
        return os.path.realpath(tokens[0]) == expected

    if connector == "antigravity":

        def bind(event: str, command: str) -> str:
            tokens = command.split()
            if not owned(tokens):
                raise _InspectionError("foreign", f"Antigravity {event} does not run {script_name}: {command}")
            if tokens[1:] != [event]:
                raise _InspectionError(
                    "stale", f"Antigravity {event} command is not bound to its registered event: {command}"
                )
            if not runs_this_hook(tokens):
                raise _InspectionError("stale", f"Antigravity {event} runs {tokens[0]}, not {script_path}")
            return expected

        def owns(value: Any) -> bool:
            if isinstance(value, list):
                return any(owns(item) for item in value)
            if not isinstance(value, dict):
                return False
            command = value.get("command")
            return (isinstance(command, str) and owned(command.split())) or any(owns(item) for item in value.values())

        try:
            _validate_antigravity_hook_matrix(document, bind=bind, owns=owns)
        except _InspectionError as exc:
            return exc.state, exc.detail
        return "", ""

    # disableAllHooks turns off every hook in the file. Setup writes version
    # 1 and 30-second command entries; Copilot runs a call when its hook
    # times out, so a shorter timeout lets calls through.
    if type(document.get("version")) is not int or document.get("version") != 1:
        return "malformed", f"{config_path}: Copilot hook registration version must be integer 1"
    disabled = document.get("disableAllHooks", False)
    if type(disabled) is not bool:
        return "malformed", f"{config_path}: Copilot disableAllHooks must be boolean"
    if disabled:
        return "stale", f"{config_path}: disableAllHooks disables the DefenseClaw registration"
    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        return "missing", f"{config_path} has no hooks object"
    seen = {}
    for event, entries in hooks.items():
        for entry in entries if isinstance(entries, list) else []:
            command = entry.get("bash") if isinstance(entry, dict) else None
            if not isinstance(command, str) or script_name not in command:
                continue
            try:
                # posix=False only where doctor's tests run this Unix check on
                # Windows paths, whose backslashes are no shell escapes.
                tokens = shlex.split(command, posix=os.name != "nt")
            except ValueError:
                return "malformed", f"Copilot {event} command cannot be parsed: {command}"
            if not owned(tokens):
                continue
            if event not in _COPILOT_REQUIRED_HOOKS or tokens[1:] != ["--event", event]:
                return "stale", f"Copilot {event} command is not bound to its registered event: {command}"
            if not runs_this_hook(tokens):
                return "stale", f"Copilot {event} runs {tokens[0]}, not {script_path}"
            if entry.get("type") != "command":
                return "malformed", f"Copilot {event} handler type is not command"
            timeout = entry.get("timeoutSec")
            if type(timeout) is not int or timeout != 30:
                return "stale", f"Copilot {event} timeoutSec is {timeout!r}; expected 30"
            seen[event] = seen.get(event, 0) + 1
    for event in ("preToolUse", "permissionRequest"):
        if seen.get(event) != 1:
            return (
                "missing" if not seen.get(event) else "stale",
                f"Copilot {event} has {seen.get(event, 0)} DefenseClaw handlers; expected exactly one",
            )
    return "", ""


def _hook_json_value_targets_defenseclaw(value: Any, connector: str) -> bool:
    if isinstance(value, dict):
        if _handler_targets_defenseclaw(value, connector):
            return True
        return any(_hook_json_value_targets_defenseclaw(item, connector) for item in value.values())
    if isinstance(value, list):
        return any(_hook_json_value_targets_defenseclaw(item, connector) for item in value)
    return False


def _validate_hermes_hook_matrix(document: dict[str, Any]) -> int:
    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        raise _InspectionError("missing", "Hermes hook registration has no hooks table")
    commands: set[str] = set()
    count = 0
    for event, expected_matcher in _HERMES_REQUIRED_HOOKS.items():
        entries = hooks.get(event)
        if not isinstance(entries, list):
            raise _InspectionError("missing", f"Hermes DefenseClaw hook event {event} is missing")
        owned = [
            entry
            for entry in entries
            if isinstance(entry, dict) and _handler_targets_defenseclaw(entry, "hermes")
        ]
        if len(owned) != 1:
            raise _InspectionError(
                "stale",
                f"Hermes event {event} has {len(owned)} DefenseClaw handlers; expected exactly one",
            )
        entry = owned[0]
        if entry.get("timeout") != TOOL_GUARD_HOOKS["hermes"].timeout or type(entry.get("timeout")) is not int:
            raise _InspectionError(
                "stale", f"Hermes event {event} timeout must be {TOOL_GUARD_HOOKS['hermes'].timeout} seconds"
            )
        matcher = entry.get("matcher") if "matcher" in entry else None
        if matcher != expected_matcher:
            raise _InspectionError(
                "stale",
                f"Hermes event {event} matcher is {matcher!r}; expected {expected_matcher!r}",
            )
        command = str(entry.get("command") or "").strip()
        if (
            not command.startswith('"')
            or command.startswith("&")
            or "powershell" in command.casefold()
            or ".ps1" in command.casefold()
            or "bash" in command.casefold()
        ):
            raise _InspectionError(
                "stale",
                f"Hermes event {event} is not a directly quoted native executable argv",
            )
        target, args, kind = _command_target(command, "hermes")
        if kind != "direct" or ntpath.basename(target).casefold() != "defenseclaw-hook.exe":
            raise _InspectionError(
                "stale",
                f"Hermes event {event} does not use the direct native DefenseClaw executable",
            )
        if args != ["hook", "--connector", "hermes"]:
            raise _InspectionError("stale", f"Hermes event {event} has unexpected native argv")
        commands.add(command)
        count += 1
    if len(commands) != 1:
        raise _InspectionError("stale", "Hermes DefenseClaw hook events use inconsistent command identities")
    for event, entries in hooks.items():
        if event in _HERMES_REQUIRED_HOOKS or not isinstance(entries, list):
            continue
        if any(_handler_targets_defenseclaw(entry, "hermes") for entry in entries):
            raise _InspectionError("stale", f"unexpected Hermes event {event} contains a DefenseClaw handler")
    return count


def _validate_hermes_allowlist(config_path: str, command: str) -> int:
    path = os.path.join(os.path.dirname(config_path), HERMES_ALLOWLIST_FILE)
    document = _read_config(path, "hermes-allowlist")
    approvals = document.get("approvals")
    if not isinstance(approvals, list):
        raise _InspectionError("malformed", "Hermes shell hook allowlist approvals is not an array")
    for raw in approvals:
        if not isinstance(raw, dict):
            continue
        event = raw.get("event")
        approved_command = raw.get("command")
        if isinstance(event, str) and isinstance(approved_command, str):
            if approved_command == command and event not in _HERMES_REQUIRED_HOOKS:
                raise _InspectionError(
                    "stale",
                    f"unexpected Hermes event {event} contains a DefenseClaw approval",
                )
            if event in _HERMES_REQUIRED_HOOKS and approved_command != command:
                try:
                    target, args, kind = _command_target(approved_command, "hermes")
                except _InspectionError:
                    # Not a direct native DefenseClaw approval: a foreign
                    # command or one an older release approved (a PowerShell
                    # launcher) cannot conflict with ours. Failing here kept
                    # Hermes unenrollable after an upgrade (GAP-1304).
                    continue
                if (
                    kind == "direct"
                    and ntpath.basename(target).casefold() == "defenseclaw-hook.exe"
                    and args == ["hook", "--connector", "hermes"]
                ):
                    raise _InspectionError(
                        "stale",
                        f"Hermes event {event} has an inconsistent DefenseClaw approval",
                    )
    # The approval rule Linux and macOS doctor read too (rel-1-0-4 GAP-0339).
    approved = hermes_approved_pairs(document)
    missing = [event for event in _HERMES_REQUIRED_HOOKS if (event, command) not in approved]
    if missing:
        raise _InspectionError(
            "stale",
            "Hermes shell hook allowlist is missing exact DefenseClaw approvals for: "
            + ", ".join(missing),
        )
    return len(_HERMES_REQUIRED_HOOKS)


def _validate_hermes_pending_runtime_state(data_dir: str, command: str) -> None:
    path = os.path.join(data_dir, "hooks", "hermes-direct-native-state.json")
    state = _read_config(path, "hermes-runtime-state")
    if (
        state.get("schema_version") != 1
        or state.get("connector") != "hermes"
        or state.get("status") != "pending_reload"
        or state.get("command") != command
        or state.get("reload_required") is not True
        or state.get("running_host_verified") is not False
    ):
        raise _InspectionError(
            "stale",
            "Hermes direct-native lifecycle state does not match the staged registration",
        )


def _split_windows(command: str) -> list[str]:
    try:
        parts = split_windows_words(command)
    except ValueError as exc:
        raise _InspectionError("malformed", f"cannot parse registered hook command: {exc}") from exc
    normalized: list[str] = []
    for part in parts:
        if len(part) >= 2 and part[0] == part[-1] and part[0] in {'"', "'"}:
            quote = part[0]
            part = part[1:-1]
            if parts and parts[0] == "&" and quote == "'":
                part = powershell_literal_value(part)
        normalized.append(part)
    return normalized


def _command_target(
    command: str, connector: str, *, allow_enterprise_managed: bool = False
) -> tuple[str, list[str], str]:
    value = command.strip()
    if connector == "antigravity" and (
        value.casefold().startswith("set ")
        or value.startswith("&")
        or any(quote in value for quote in {'"', "'"})
    ):
        # Antigravity receives the registered command as a directly tokenized
        # native command. Setup emits no shell prefix, call operator, or quote
        # characters; accepting them here could normalize a host no-fire or
        # alternate-executable registration into the trusted command.
        raise _InspectionError(
            "stale",
            "Antigravity hook differs from the exact native outer command form",
        )
    prefix = "set NoDefaultCurrentDirectoryInExePath=1&& "
    if value.casefold().startswith("set "):
        if not value.casefold().startswith(prefix.casefold()):
            raise _InspectionError("malformed", "registered hook command has an unsupported environment prefix")
        value = value[len(prefix) :].strip()
    if any(char in value for char in "\r\n\x00|<>"):
        raise _InspectionError("malformed", "registered hook command contains shell control operators")
    if connector == "devin" and value.startswith("'"):
        # Migration-only support for the direct POSIX-quoted form emitted
        # before authentic testing proved that bash does not await the release
        # GUI-subsystem hook with inherited stdin/stdout.
        try:
            parts = shlex.split(value, posix=True)
        except ValueError as exc:
            raise _InspectionError("malformed", f"cannot parse registered hook command: {exc}") from exc
        guarded = _devin_guarded_start(value)
        if guarded is not None:
            # The guarded start reads as the launcher beside the guard; the
            # matrix checks the event it is registered under.
            parts = [_guard_launcher(guarded[0]), *_DEVIN_HOOK_ARGS]
    elif connector == "antigravity":
        guarded = _antigravity_guarded_start(value)
        if guarded is not None:
            parts = [_guard_launcher(guarded[0]), "hook", "--connector", "antigravity", "--event", guarded[1]]
        else:
            parts = _split_windows(value)
    else:
        parts = _split_windows(value)
    if not parts:
        raise _InspectionError("malformed", "registered hook command is empty")
    call_operator = parts[0] == "&"
    if call_operator:
        parts = parts[1:]
    if not parts:
        raise _InspectionError("malformed", "registered hook command has no target")

    first_base = ntpath.basename(parts[0]).casefold()
    if connector == "codex" and first_base in {"cmd", "cmd.exe"}:
        # The direct Codex command (GAP-1908): only its exact rendered form
        # is DefenseClaw-owned; any other cmd.exe line stays foreign.
        direct = None if call_operator else _codex_cmd_direct_parts(command)
        if direct is None:
            raise _InspectionError(
                "malformed",
                "cmd.exe hook differs from the exact direct DefenseClaw command form",
            )
        target, args = direct
        kind = "direct"
    elif first_base in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        lowered = [part.casefold() for part in parts]
        if "-encodedcommand" in lowered:
            if connector in {"antigravity", "devin"}:
                expected_powershell = _windows_system_powershell_path()
                if not expected_powershell or ntpath.normcase(
                    ntpath.normpath(parts[0])
                ) != ntpath.normcase(ntpath.normpath(expected_powershell)):
                    raise _InspectionError(
                        "stale",
                        f"{connector} hook does not use the trusted system Windows PowerShell",
                    )
            encoded_index = lowered.index("-encodedcommand")
            if encoded_index + 2 != len(parts):
                raise _InspectionError("malformed", "PowerShell EncodedCommand hook has unsupported launcher arguments")
            if lowered[1:encoded_index] != ["-nologo", "-noprofile", "-noninteractive"]:
                raise _InspectionError("malformed", "PowerShell EncodedCommand hook has unsupported launcher arguments")
            try:
                encoded = base64.b64decode(parts[encoded_index + 1], validate=True)
                if len(encoded) > 16 * 1024 or len(encoded) % 2:
                    raise ValueError("encoded script has invalid size")
                script = encoded.decode("utf-16-le")
            except (binascii.Error, UnicodeError, ValueError) as exc:
                raise _InspectionError("malformed", f"PowerShell EncodedCommand hook is invalid: {exc}") from exc
            event_suffix, _awaited_suffix = _windows_bridge_event_suffixes(connector)
            # The current bridge starts the launcher with Process.Start and
            # repeats the arguments in its Constrained Language branch; both
            # copies must name the same launcher and arguments.
            match = _awaited_hook_bridge_match(script, connector)
            if not match:
                match = re.fullmatch(
                    r"\$ErrorActionPreference='Stop'; "
                    r"\$env:NoDefaultCurrentDirectoryInExePath='1'; "
                    r"\$hookProcess=Microsoft\.PowerShell\.Management\\Start-Process "
                    r"-FilePath '(?P<target>(?:[^']|'')+)' "
                    r"-ArgumentList @\('hook','--connector','"
                    + re.escape(connector)
                    + r"'"
                    + event_suffix
                    + r"\) -NoNewWindow -Wait -PassThru; exit \$hookProcess\.ExitCode",
                    script,
                )
                if match and connector in {"antigravity", "codex"}:
                    raise _InspectionError(
                        "stale",
                        "PowerShell EncodedCommand hook uses the Start-Process launcher, "
                        "which loses the status of a hook that exits at once",
                    )
            if match:
                target = powershell_literal_value(match.group("target"))
                args = ["hook", "--connector", connector]
                event = match.groupdict().get("event")
                contract_id = match.groupdict().get("contract")
                if event:
                    args.extend(["--event", event])
                if contract_id:
                    if (event, contract_id) not in _CODEX_BOUND_HOOK_PAIRS:
                        raise _InspectionError(
                            "malformed",
                            "Codex hook command contains an unsupported event/contract pair",
                        )
                    args.extend(["--hook-contract", contract_id])
                arguments = match.groupdict().get("arguments")
                if arguments is not None and arguments != " ".join(args):
                    raise _InspectionError(
                        "malformed",
                        "PowerShell EncodedCommand hook starts different arguments in its two launch paths",
                    )
                answer = match.groupdict().get("answer")
                if arguments is not None and match.group("fail_closed") is None and answer is None:
                    raise _InspectionError(
                        "stale",
                        "PowerShell EncodedCommand hook exits 0 in Constrained Language mode "
                        "when the launcher cannot start",
                    )
                if answer is not None and answer != _launcher_start_answer(connector, event or "", contract_id or ""):
                    raise _InspectionError(
                        "malformed",
                        "PowerShell EncodedCommand hook answers a launcher that cannot start "
                        "differently from the DefenseClaw bridge",
                    )
                return target, args, "direct"
            unqualified = re.fullmatch(
                r"\$ErrorActionPreference='Stop'; "
                r"\$env:NoDefaultCurrentDirectoryInExePath='1'; "
                r"\$hookProcess=Start-Process -FilePath '(?P<target>(?:[^']|'')+)' "
                r"-ArgumentList @\('hook','--connector','"
                + re.escape(connector)
                + r"'"
                + event_suffix
                + r"\) -NoNewWindow -Wait -PassThru; exit \$hookProcess\.ExitCode",
                script,
            )
            if unqualified:
                raise _InspectionError(
                    "stale",
                    "PowerShell EncodedCommand hook uses an unqualified Start-Process launcher",
                )
            legacy = re.fullmatch(
                r"\$ErrorActionPreference='Stop'; "
                r"\$env:NoDefaultCurrentDirectoryInExePath='1'; "
                r"& '((?:[^']|'')+)' hook --connector " + re.escape(connector) + r"; exit \$LASTEXITCODE",
                script,
            )
            if legacy:
                raise _InspectionError(
                    "stale",
                    "PowerShell EncodedCommand hook uses the legacy non-waiting launcher",
                )
            raise _InspectionError("malformed", "PowerShell EncodedCommand hook has an unsupported script body")
        try:
            file_index = lowered.index("-file")
        except ValueError as exc:
            raise _InspectionError("malformed", "PowerShell hook command must use -File") from exc
        if file_index + 1 >= len(parts):
            raise _InspectionError("malformed", "PowerShell hook command has no script target")
        if lowered[1:file_index] != ["-noprofile", "-noninteractive"]:
            raise _InspectionError("malformed", "PowerShell hook command has unsupported launcher arguments")
        target = parts[file_index + 1]
        args = parts[file_index + 2 :]
        kind = "powershell"
    else:
        target = parts[0]
        args = parts[1:]
        kind = "powershell" if call_operator and ntpath.splitext(target)[1].casefold() == ".ps1" else "direct"
    expected = ["hook", "--connector", connector]
    codex_expected = False
    if connector == "codex":
        if args == expected:
            codex_expected = True
        elif (
            len(args) == 5
            and args[:3] == expected
            and args[3] == "--event"
            and args[4] in _CODEX_KNOWN_HOOK_EVENTS
        ):
            # Event-only commands remain recognized for repair; healthy
            # validation requires the versioned contract binding too.
            codex_expected = True
        elif (
            len(args) == 7
            and args[:3] == expected
            and args[3] == "--event"
            and args[5] == "--hook-contract"
            and (args[4], args[6]) in _CODEX_BOUND_HOOK_PAIRS
        ):
            codex_expected = True
    antigravity_event_expected = (
        len(args) == 5
        and args[:3] == expected
        and args[3] == "--event"
        and args[4] in _ANTIGRAVITY_REQUIRED_HOOKS
    )
    enterprise_expected = [*expected, "--enterprise-managed"]
    if args != expected and not codex_expected and not antigravity_event_expected and not (
        connector == "claudecode" and allow_enterprise_managed and args == enterprise_expected
    ):
        if len(args) == 3 and args[:2] == ["hook", "--connector"]:
            raise _InspectionError(
                "foreign",
                f"registered hook command targets connector {args[2]!r}, not {connector!r}",
            )
        raise _InspectionError("malformed", f"registered hook command has unexpected arguments for {connector}")
    return target, args, kind


def _resolve_target(raw_target: str, kind: str, *, search_path: str, pathext: str) -> str | None:
    if kind != "powershell":
        return resolve_windows_command(raw_target, search_path=search_path, pathext=pathext)
    directory, filename = os.path.split(raw_target)
    if not directory and "\\" in raw_target:
        directory, filename = ntpath.split(raw_target)
    if ntpath.splitext(filename)[1].casefold() != ".ps1" or not directory:
        return None
    return _case_insensitive_file(directory, filename)


def _contract_evidence(data_dir: str, connector: str, config_path: str) -> tuple[str, str, str]:
    lock_path = os.path.join(data_dir, "hook_contract_lock.json")
    try:
        with open(lock_path, encoding="utf-8") as handle:
            lock = json.load(handle)
    except FileNotFoundError as exc:
        raise _InspectionError("stale", "hook contract lock is missing") from exc
    except PermissionError as exc:
        raise _InspectionError("access-denied", f"access denied to hook contract lock {lock_path}: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise _InspectionError("stale", f"hook contract lock is unreadable: {exc}") from exc
    entry = (lock.get("connectors") or {}).get(connector) if isinstance(lock, dict) else None
    if not isinstance(entry, dict):
        raise _InspectionError("stale", f"hook contract lock has no {connector} entry")
    contract = str(entry.get("contract_id") or "")
    status = str(entry.get("compatibility_status") or "")
    version = str(entry.get("hook_script_version") or "")
    if contract not in _EXPECTED_CONTRACTS[connector] or status not in {"known", "unversioned"} or not version:
        evidence = f"contract={contract or '?'}, status={status or '?'}, version={version or '?'}"
        raise _InspectionError(
            "stale",
            f"hook contract evidence is stale ({evidence})",
        )
    normalized_agent_version = str(entry.get("normalized_agent_version") or "")
    if status == "known" and not normalized_agent_version:
        raise _InspectionError("stale", "known hook contract evidence has no normalized agent version")
    compatibility = resolve_connector_contract(
        connector,
        normalized_agent_version if status == "known" else "",
    )
    resolved_contract = compatibility.contract.contract_id if compatibility.contract is not None else ""
    if compatibility.status != status or resolved_contract != contract:
        evidence = (
            f"contract={contract or '?'}, status={status or '?'}, agent_version={normalized_agent_version or '?'}"
        )
        raise _InspectionError(
            "stale",
            f"hook contract evidence does not match the recorded agent version ({evidence})",
        )
    locations = entry.get("locations")
    configured = locations.get("hook_config_paths") if isinstance(locations, dict) else None
    if isinstance(configured, list) and configured:
        expected = {os.path.normcase(os.path.realpath(os.path.abspath(str(item)))) for item in configured if item}
        actual = os.path.normcase(os.path.realpath(os.path.abspath(config_path)))
        if actual not in expected:
            raise _InspectionError("stale", "hook contract lock points at a different registration file")
    return f"contract={contract} version={version} status={status}", version, contract


def _locked_hook_script_digest(data_dir: str, connector: str, name: str) -> str:
    """The digest Setup sealed in hook_contract_lock.json for *connector*'s hook script *name*, or ""."""

    try:
        with open(os.path.join(data_dir, "hook_contract_lock.json"), encoding="utf-8") as handle:
            lock = json.load(handle)
    except (OSError, ValueError):
        return ""  # _contract_evidence reports a missing or unreadable lock
    entry = (lock.get("connectors") or {}).get(connector) if isinstance(lock, dict) else None
    digests = entry.get("hook_script_digests") if isinstance(entry, dict) else None
    return str(digests.get(name) or "") if isinstance(digests, dict) else ""


def copilot_setup_command(adapter: str, event: str) -> str:
    """Setup's Copilot ``powershell`` handler for *event* (connector copilotHookInvocationCommandForEvent)."""
    return f"& {powershell_literal(adapter)} -Event {powershell_literal(event)}"


# g072 review 3 M3: a hook command whose PowerShell literal has a lone
# typographic quote is the render of a release before 1.0.9, which doubled only
# the apostrophe. It is DefenseClaw's own (setup rewrites it), but PowerShell
# ends the quoted path at that quote, so the hook does not run.
_PRE_TYPOGRAPHIC_QUOTE_RENDER = (
    "was written before 1.0.9 and does not run: PowerShell ends its quoted path at the "
    "typographic quote in it"
)
_POWERSHELL_SINGLE_QUOTED = re.compile(r"'((?:[^']|'')*)'")


def _powershell_literals_current(command: str) -> bool:
    """Whether every single-quoted literal of a PowerShell hook *command* is this release's render.

    It reads a call-operator command itself and an -EncodedCommand bridge's
    script. Other forms (cmd.exe, bash, shlex) do not read typographic quotes.
    """
    texts = [command] if command.lstrip().startswith("&") else []
    parts = command.split()
    lowered = [part.casefold() for part in parts]
    if "-encodedcommand" in lowered:
        index = lowered.index("-encodedcommand") + 1
        if index < len(parts):
            try:
                texts.append(base64.b64decode(parts[index], validate=True).decode("utf-16-le"))
            except (binascii.Error, UnicodeError, ValueError):
                pass
    return all(
        powershell_literal_is_current(match.group(1))
        for text in texts
        for match in _POWERSHELL_SINGLE_QUOTED.finditer(text)
    )


def _copilot_powershell_binding(command: str) -> tuple[str, str] | None:
    match = _COPILOT_POWERSHELL_COMMAND.fullmatch(command.strip())
    if match:
        return powershell_literal_value(match.group(1)), match.group(2)
    lowered = command.casefold()
    if (
        "hook --connector copilot" in lowered
        or "'hook','--connector','copilot'" in lowered
    ) and (
        "defenseclaw-hook" in lowered or "$hookprocess" in lowered or lowered.startswith("& ")
    ):
        if lowered.startswith("& & "):
            raise _InspectionError("stale", "Copilot PowerShell hook has the legacy duplicated call operator")
        if lowered.startswith("& "):
            raise _InspectionError(
                "stale",
                "Copilot PowerShell hook uses the legacy direct launcher",
            )
        raise _InspectionError(
            "stale",
            "Copilot PowerShell hook uses the legacy Start-Process form that drops redirected stdin/stdout",
        )
    return None


def _validate_copilot_hook_matrix(
    document: dict[str, Any],
    contract_id: str,
    expected_adapter: str,
) -> tuple[str, str, int, dict[str, str]]:
    if type(document.get("version")) is not int or document.get("version") != 1:
        raise _InspectionError("malformed", "Copilot hook registration version must be integer 1")
    if "disableAllHooks" in document:
        disabled = document["disableAllHooks"]
        if type(disabled) is not bool:
            raise _InspectionError("malformed", "Copilot disableAllHooks must be boolean")
        if disabled:
            raise _InspectionError("stale", "Copilot disableAllHooks disables the DefenseClaw registration")
    hooks = document.get("hooks")
    if not isinstance(hooks, dict):
        raise _InspectionError("missing", "Copilot hook registration has no hooks object")

    required_hooks = _COPILOT_CONTRACT_EVENTS.get(contract_id)
    if required_hooks is None:
        raise _InspectionError("stale", f"unsupported Copilot hook contract {contract_id!r}")
    commands: dict[str, str] = {}
    targets: set[str] = set()
    expected = set(required_hooks)
    count = 0
    for event in required_hooks:
        entries = hooks.get(event)
        if not isinstance(entries, list):
            raise _InspectionError("missing", f"Copilot DefenseClaw hook event {event} is missing")
        owned: list[tuple[dict[str, Any], str, str]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            command = entry.get("powershell")
            if not isinstance(command, str) or not command.strip():
                continue
            binding = _copilot_powershell_binding(command)
            if binding is not None:
                target, bound_event = binding
                owned.append((entry, command, target))
                if bound_event != event:
                    raise _InspectionError(
                        "stale",
                        f"Copilot event {event} handler is bound to {bound_event!r}",
                    )
        if len(owned) != 1:
            raise _InspectionError(
                "stale",
                f"Copilot event {event} has {len(owned)} DefenseClaw handlers; expected exactly one",
            )
        if len(entries) != 1:
            # defenseclaw.json is DefenseClaw's file; Setup leaves its handler
            # alone on a bound event (rel-1-0-4 GAP-0600).
            raise _InspectionError(
                "foreign",
                f"Copilot event {event} runs {len(entries) - 1} other handler(s) beside DefenseClaw's "
                "in DefenseClaw's hook file",
            )
        entry, command, target = owned[0]
        if entry.get("type") != "command":
            raise _InspectionError("malformed", f"Copilot event {event} handler type is not command")
        timeout = entry.get("timeoutSec")
        expected_timeout = TOOL_GUARD_HOOKS["copilot"].timeout
        if type(timeout) is not int or timeout != expected_timeout:
            raise _InspectionError(
                "stale",
                f"Copilot event {event} timeoutSec is {timeout!r}; expected {expected_timeout}",
            )
        if "bash" in entry or "command" in entry:
            raise _InspectionError(
                "stale",
                f"Copilot event {event} mixes the Windows powershell handler with another command field",
            )
        extra = sorted(set(entry) - {"type", "powershell", "timeoutSec"})
        if extra:
            # Setup writes these three keys only (copilotHookRegistration); a
            # per-entry env or cwd runs DefenseClaw's hook under other terms.
            raise _InspectionError(
                "foreign",
                f"Copilot event {event} handler has keys Setup does not write: {', '.join(extra)}",
            )
        commands[event] = command
        targets.add(target)
        count += 1

    def unexpected_commands(value: Any):
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "powershell" and isinstance(item, str):
                    yield item
                elif isinstance(item, (dict, list)):
                    yield from unexpected_commands(item)
        elif isinstance(value, list):
            for item in value:
                yield from unexpected_commands(item)

    # The adapter as this release quotes it, and as releases before 1.0.9 did.
    adapter_body = powershell_literal_body(expected_adapter)
    adapter_literals = {
        adapter_body.casefold(),
        powershell_literal_before_typographic_quotes(adapter_body).casefold(),
    }
    for event, entries in hooks.items():
        if event in expected:
            continue
        for command in unexpected_commands(entries):
            if (
                any(literal in command.casefold() for literal in adapter_literals)
                or _copilot_powershell_binding(command) is not None
            ):
                raise _InspectionError("stale", f"unexpected Copilot event {event} contains a DefenseClaw handler")

    if len(targets) != 1:
        raise _InspectionError("stale", "Copilot DefenseClaw hook events use inconsistent PowerShell targets")
    first_event = required_hooks[0]
    return commands[first_event], next(iter(targets)), count, commands


def validate_windows_copilot_hook_registration(
    *,
    config_path: str,
    data_dir: str,
    install_root: str,
    search_path: str,
    pathext: str,
    workspace_dir: str = "",
    configured_mode: str = "",
) -> WindowsHookCheck:
    """Passively validate Copilot's native Windows PowerShell hook contract."""
    command = ""
    target = ""
    raw_target = ""
    try:
        settings = connector_paths.copilot_settings_resolution(workspace_dir)
        if settings.errors:
            raise _InspectionError(
                "malformed",
                "Copilot settings cascade cannot be verified: " + "; ".join(settings.errors),
            )
        if settings.disable_all_hooks:
            return WindowsHookCheck(
                "disabled",
                "Copilot hooks are disabled by effective operator setting "
                f"disableAllHooks=true at {settings.source}; DefenseClaw did not "
                "overwrite it; enterprise/managed policy remains unverified",
                command,
                target,
                raw_target,
            )
        document = _read_config(config_path, "copilot")
        evidence, _runtime_version, contract_id = _contract_evidence(data_dir, "copilot", config_path)
        expected_adapter = os.path.normpath(os.path.join(data_dir, "hooks", "copilot-hook.ps1"))
        command, raw_adapter, matrix_entries, commands = _validate_copilot_hook_matrix(
            document, contract_id, expected_adapter
        )
        resolved_adapter = _resolve_target(raw_adapter, "powershell", search_path=search_path, pathext=pathext)
        if not resolved_adapter:
            raise _InspectionError("missing", f"registered Copilot adapter cannot be resolved: {raw_adapter}")
        if not _same_windows_path(resolved_adapter, expected_adapter):
            raise _InspectionError(
                "foreign",
                f"registered Copilot adapter is outside the DefenseClaw runtime: {resolved_adapter}",
            )
        for event, registered in commands.items():
            setup_command = copilot_setup_command(expected_adapter, event)
            if registered == setup_command:
                continue
            if registered == powershell_literal_before_typographic_quotes(setup_command):
                raise _InspectionError("stale", f"Copilot event {event} handler {_PRE_TYPOGRAPHIC_QUOTE_RENDER}")
            raise _InspectionError("foreign", f"Copilot event {event} handler differs from Setup's command")
        adapter_bytes = _stable_regular_file(
            resolved_adapter,
            data_dir,
            read_limit=_COPILOT_ADAPTER_MAX_BYTES + 1,
        )
        if len(adapter_bytes) > _COPILOT_ADAPTER_MAX_BYTES:
            raise _InspectionError("malformed", "registered Copilot adapter is too large")
        try:
            adapter = adapter_bytes.decode("utf-8-sig")
        except UnicodeError as exc:
            raise _InspectionError("malformed", f"registered Copilot adapter is not UTF-8: {exc}") from exc
        for marker in (
            "# defenseclaw-managed-hook v7",
            "[Console]::In.ReadToEnd()",
            "$payload[0] -eq [char]0xFEFF",
            "$startInfo.RedirectStandardInput = $true",
            "$startInfo.RedirectStandardOutput = $true",
            "$startInfo.RedirectStandardError = $true",
            "[Console]::InputEncoding = $utf8NoBom",
            "[Console]::OutputEncoding = $utf8NoBom",
            _COPILOT_ADAPTER_TIMEOUT_ASSIGNMENT,
            "$process.StandardInput.AutoFlush = $true",
            "$deadline.Restart()",
            "$process.StandardInput.Write($payload)",
            "$process.WaitForExit($remainingMS)",
            "hook --connector copilot --event ",
            "[System.Environment]::Exit(0)",
        ):
            if marker not in adapter:
                raise _InspectionError(
                    "stale",
                    f"registered Copilot adapter is missing byte-stream marker {marker!r}",
                )

        # Marker presence alone accepted a broken adapter: setting the console
        # input encoding *after* ReadToEnd() has no effect on the bytes already
        # decoded, so Copilot's UTF-8 JSON would be mangled while Doctor still
        # reported the adapter healthy. Require the documented order.
        encoding_at = adapter.find("[Console]::InputEncoding = $utf8NoBom")
        read_at = adapter.find("[Console]::In.ReadToEnd()")
        if encoding_at < 0 or read_at < 0 or encoding_at > read_at:
            raise _InspectionError(
                "stale",
                "registered Copilot adapter sets the console input encoding after "
                "reading stdin; UTF-8 payloads would be decoded with the ambient "
                "code page",
            )
        timeout_matches = list(_COPILOT_ADAPTER_TIMEOUT.finditer(adapter))
        if len(timeout_matches) != 1:
            raise _InspectionError(
                "stale",
                "registered Copilot adapter must contain exactly one bounded timeout assignment",
            )
        timeout_ms = int(timeout_matches[0].group(1))
        if timeout_ms != _COPILOT_ADAPTER_TIMEOUT_MS:
            raise _InspectionError(
                "stale",
                f"registered Copilot adapter timeout is {timeout_ms}ms; "
                f"expected {_COPILOT_ADAPTER_TIMEOUT_MS}ms",
            )
        hook_matches = list(_COPILOT_ADAPTER_HOOK_BINARY.finditer(adapter))
        if len(hook_matches) != 1:
            raise _InspectionError(
                "malformed",
                "registered Copilot adapter must contain exactly one bound hook executable",
            )
        raw_target = powershell_literal_value(hook_matches[0].group(1))
        resolved = _resolve_target(raw_target, "direct", search_path=search_path, pathext=pathext)
        if not resolved:
            raise _InspectionError("missing", f"Copilot adapter hook executable cannot be resolved: {raw_target}")
        target = resolved
        if ntpath.basename(resolved).casefold() != "defenseclaw-hook.exe":
            raise _InspectionError(
                "foreign",
                f"Copilot adapter target is not the DefenseClaw hook launcher: {resolved}",
            )
        runtime_root = _windows_hook_runtime_root(resolved) or install_root
        if _stable_regular_file(resolved, runtime_root, read_limit=2) != b"MZ":
            raise _InspectionError("foreign", f"registered hook executable is not a Windows PE file: {resolved}")
        # The markers above are in every release's adapter; only the digest
        # Setup sealed tells an old copy from the current one (rel-1-0-4 GAP-0600).
        sealed = _locked_hook_script_digest(data_dir, "copilot", "copilot-hook.ps1")
        if not sealed:
            raise _InspectionError("stale", "hook contract lock has no digest for the Copilot adapter")
        if not hmac.compare_digest("sha256:" + hashlib.sha256(adapter_bytes).hexdigest(), sealed):
            raise _InspectionError(
                "stale",
                f"registered Copilot adapter {resolved_adapter} changed since setup (an edit, or a copy from "
                "another build; it does not match hook_contract_lock.json)",
            )
        mode_detail = (
            f"configured mode={configured_mode}; "
            if configured_mode in {"action", "observe"}
            else ""
        )
        return WindowsHookCheck(
            "healthy",
            f"healthy Windows-native Copilot PowerShell byte-stream registration; entries={matrix_entries}; "
            f"{mode_detail}adapter={resolved_adapter}; target={resolved}; local settings verified; "
            f"enterprise/managed policy unverified; {evidence}",
            command,
            resolved,
            raw_target,
        )
    except _InspectionError as exc:
        return WindowsHookCheck(
            exc.state,
            _repair_detail("copilot", exc.detail, configured_mode=configured_mode),
            command,
            target,
            raw_target,
        )


def validate_windows_hook_registration(
    *,
    connector: str,
    config_path: str,
    data_dir: str,
    install_root: str,
    search_path: str,
    pathext: str,
    claude_managed_settings_paths: tuple[str, ...] | None = None,
    inspect_effective_policy: bool = True,
    workspace_dir: str = "",
    claude_cli_settings: str | None = None,
    claude_remote_settings_path: str | None = None,
    managed_enterprise: bool = False,
    codex_per_user: bool = False,
) -> WindowsHookCheck:
    """Return a classified Windows registration and effective-policy result.

    ``codex_per_user`` marks a per-user install, where current Codex ignores
    CODEX_HOME/managed_config.toml, so a registration there is reported stale.

    Registered hook commands are never executed. Codex validation may start the
    independently trusted Codex app-server for the bounded policy RPC described
    in the module docstring. Passive UI callers set ``inspect_effective_policy``
    false and surface that policy state as unverified rather than spawning from
    a render path.
    """
    connector = connector.strip().lower()
    command = ""
    target = ""
    raw_target = ""
    try:
        document = _read_config(config_path, connector)
        policy_detail = ""
        if connector == "claudecode":
            document, policy_detail = _resolve_claude_effective_document(
                document,
                config_path=config_path,
                managed_settings_paths=claude_managed_settings_paths,
                workspace_dir=workspace_dir,
                cli_settings=claude_cli_settings,
                remote_settings_path=claude_remote_settings_path,
                managed_enterprise=managed_enterprise,
                agent_version=_claude_lock_agent_version(data_dir),
            )
        if connector == "antigravity":
            commands = _validate_antigravity_hook_matrix(document)
            matrix_entries = len(commands)
        else:
            commands = _commands_from_hooks(
                document,
                connector,
                claude_managed_settings_paths=claude_managed_settings_paths,
            )
        command = commands[0]
        if connector == "codex" and codex_per_user and _is_codex_managed_hook_config(config_path):
            raise _InspectionError(
                "stale",
                "Codex ignores CODEX_HOME\\managed_config.toml on Windows, so these hooks never run; "
                "run 'defenseclaw setup codex' to register them in config.toml",
            )
        if connector == "codex":
            if inspect_effective_policy:
                policy_detail = _validate_codex_effective_hook_policy(data_dir, config_path)
        elif connector == "devin":
            _command, matrix_entries, _guarded = _validate_devin_hook_matrix(document)
        elif connector == "claudecode":
            evidence, expected_runtime_version, contract_id = _contract_evidence(
                data_dir,
                connector,
                config_path,
            )
            matrix_entries = _validate_claude_hook_matrix(
                document,
                contract_id,
                managed_enterprise=managed_enterprise,
            )
        elif connector == "antigravity":
            pass
        elif connector == "hermes":
            matrix_entries = _validate_hermes_hook_matrix(document)
            allowlist_entries = _validate_hermes_allowlist(config_path, command)
            _validate_hermes_pending_runtime_state(data_dir, command)
        else:
            raise _InspectionError("foreign", f"unsupported Windows hook connector: {connector}")
        raw_target, _args, kind = _command_target(
            command,
            connector,
            allow_enterprise_managed=managed_enterprise,
        )
        resolved = _resolve_target(raw_target, kind, search_path=search_path, pathext=pathext)
        if not resolved:
            if not managed_enterprise and ntpath.basename(raw_target).casefold() == "defenseclaw-hook.exe":
                # Only the per-user installer puts the launcher back (GAP-0378);
                # managed installs keep their own repair text.
                raise _InspectionError(
                    "launcher-missing",
                    f"the DefenseClaw hook launcher {raw_target} is missing, so every hook call fails",
                )
            raise _InspectionError("missing", f"registered hook target cannot be resolved with PATHEXT: {raw_target}")
        target = resolved
        basename = ntpath.basename(resolved).casefold()
        if connector != "claudecode":
            evidence, expected_runtime_version, contract_id = _contract_evidence(
                data_dir,
                connector,
                config_path,
            )
        antigravity_runtime_evidence = ""
        if connector == "antigravity":
            if basename != "defenseclaw-hook.exe":
                raise _InspectionError(
                    "foreign",
                    f"Antigravity requires the protected native defenseclaw-hook.exe PE target: {resolved}",
                )
            # The per-user installer registers the packaged launcher in its
            # bin directory, which the generic PE check below keeps contained
            # in the install root. Only the stable launcher that the earlier
            # native Setup published carries runtime state to validate.
            stable_runtime_root = _windows_hook_runtime_root(resolved)
            if stable_runtime_root:
                antigravity_runtime_evidence = _validate_antigravity_hook_runtime_state(
                    resolved,
                    runtime_root=stable_runtime_root,
                    install_root=install_root,
                    data_dir=data_dir,
                )
        if basename in {"defenseclaw-gateway.exe", "defenseclaw-gateway.cmd"}:
            _stable_regular_file(resolved, install_root, read_limit=64 * 1024)
            raise _InspectionError("stale", f"registered hook uses the obsolete gateway launcher: {resolved}")
        if connector == "codex":
            matrix_entries = _validate_codex_hook_matrix(document, config_path, contract_id)
            _validate_codex_hook_contract(document, contract_id, config_path)
        if kind == "powershell":
            allowed_scripts = {"defenseclaw-hook.ps1", "defenseclaw-gateway.ps1"}
            runtime_root = install_root
            if not basename.endswith(".ps1") or basename not in allowed_scripts:
                raise _InspectionError("foreign", f"PowerShell hook target is not DefenseClaw-owned: {resolved}")
            body = _stable_regular_file(resolved, runtime_root, read_limit=64 * 1024)
            marker = _MANAGED_MARKER.search(body.decode("utf-8", errors="replace"))
            if not marker:
                raise _InspectionError(
                    "foreign", f"PowerShell hook target has no DefenseClaw ownership marker: {resolved}"
                )
            if f"v{marker.group(1)}" != expected_runtime_version:
                raise _InspectionError(
                    "stale",
                    f"PowerShell hook target is version v{marker.group(1)}; expected {expected_runtime_version}",
                )
            runtime = "PowerShell"
        elif basename == "defenseclaw-hook.exe":
            # Native Setup publishes the stable launcher outside the replaceable
            # install tree. Trust only its exact Known Folder-derived location;
            # legacy install-tree launchers retain the normal containment check.
            runtime_root = _windows_hook_runtime_root(resolved) or install_root
            header = _stable_regular_file(resolved, runtime_root, read_limit=2)
            if header != b"MZ":
                raise _InspectionError("foreign", f"registered hook executable is not a Windows PE file: {resolved}")
            runtime = "executable"
        elif basename == "defenseclaw-hook.cmd":
            body = _stable_regular_file(resolved, install_root, read_limit=64 * 1024)
            marker = _MANAGED_MARKER.search(body.decode("utf-8", errors="replace"))
            if not marker:
                raise _InspectionError("foreign", f"CMD hook target has no DefenseClaw ownership marker: {resolved}")
            if f"v{marker.group(1)}" != expected_runtime_version:
                raise _InspectionError(
                    "stale",
                    f"CMD hook target is version v{marker.group(1)}; expected {expected_runtime_version}",
                )
            runtime = "CMD"
        else:
            raise _InspectionError(
                "foreign", f"registered hook target is not the DefenseClaw hook launcher: {resolved}"
            )
        for guard in dict.fromkeys(_hook_guard_start(item, connector) for item in commands):
            # A missing or altered guard lets the calls it starts run
            # uninspected (rel-1-0-6 GAP-0676).
            problem = hook_guard_problem(data_dir, connector, guard) if guard else None
            if problem is not None:
                raise _InspectionError("guard-unusable", f"{problem}; {problem.repair}", repair=problem.repair)
        # Every command, not only the first: Codex has one per event, and a
        # hand-merged file can mix forms (g072 review 4 S1).
        if not all(_powershell_literals_current(item) for item in commands):
            raise _InspectionError("stale", f"registered hook command {_PRE_TYPOGRAPHIC_QUOTE_RENDER}")
        limitations = ""
        if connector == "devin":
            limitations = (
                "; limitations=exit 2 blocks supported pre/control events; "
                "other hook errors fail open; Restricted Mode disables hooks and agents; "
                "native OTLP, proxy, ACP, cloud, and plugins are unclaimed"
            )
        if connector == "hermes":
            return WindowsHookCheck(
                "pending-reload",
                f"on-disk Windows-native {runtime} registration is valid; "
                f"hook_entries={matrix_entries}; allowlist_entries={allowlist_entries}; "
                f"target={resolved}; {evidence}; running Hermes CLI/TUI/gateway/desktop/service hosts "
                "are unverified: doctor cannot verify which hooks an already running host loaded, "
                "even after a restart or successful hook traffic; live=false",
                command,
                resolved,
                raw_target,
                repair=(
                    "close every Hermes CLI/TUI/gateway/desktop/service host, then run 'defenseclaw doctor'; "
                    "start Hermes again after the on-disk checks pass. "
                    "Running-host load verification is unavailable"
                ),
            )
        return WindowsHookCheck(
            "healthy",
            f"healthy Windows-native {runtime} registration; entries={matrix_entries}; target={resolved}; {evidence}"
            + (f"; {antigravity_runtime_evidence}" if antigravity_runtime_evidence else "")
            + (f"; policy={policy_detail}" if policy_detail else "")
            + limitations,
            command,
            resolved,
            raw_target,
        )
    except _InspectionError as exc:
        return WindowsHookCheck(
            exc.state,
            exc.detail
            if exc.state in {"policy-blocked", CODEX_PROBE_TIMEOUT_STATE, "guard-unusable"}
            else f"{exc.detail}; {LAUNCHER_REINSTALL_STEP}"
            if exc.state == "launcher-missing"
            else _repair_detail(connector, exc.detail),
            command,
            target,
            raw_target,
            repair=exc.repair,
        )
