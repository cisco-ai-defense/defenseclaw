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

"""Explicit, short-lived agent executable evidence for connector setup.

The ordinary discovery cache is an inventory acceleration and never grants
permission to execute a cached path.  An explicit first-run/setup selection
instead performs a fresh trusted-path probe and writes this protected receipt.
The gateway may consume it only while installing or repairing the connector,
then seals the exact executable identity into ``hook_contract_lock.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from defenseclaw import windows_acl
from defenseclaw.cause_text import single_line
from defenseclaw.connector_contracts import (
    STATUS_KNOWN,
    compare_agent_versions,
    normalize_agent_version,
    resolve_connector_contract,
)
from defenseclaw.file_permissions import atomic_write_private_bytes, other_accounts_can_write
from defenseclaw.inventory import agent_discovery
from defenseclaw.inventory.plugin_identity import is_link_or_reparse

SELECTION_FILENAME = "agent_selection.json"
#: Connectors whose executable the last setup run could not verify. The gateway
#: keeps their previously sealed version, so Doctor reports them (GAP-1711).
UNVERIFIED_FILENAME = "agent_selection_unverified.json"
SELECTION_SCHEMA_VERSION = 1
SELECTION_LIFETIME = timedelta(minutes=15)
CODEX_APP_SERVER_STDIO_MIN_VERSION = "0.136.0"


def codex_setup_version_problem(raw_version: str) -> str:
    """Name Codex versions lacking the app-server flag used by setup."""
    normalized = normalize_agent_version(raw_version)
    if normalized and compare_agent_versions(normalized, CODEX_APP_SERVER_STDIO_MIN_VERSION) < 0:
        return (
            f"Codex {normalized} cannot run the app-server command this connector requires; "
            f"update to Codex {CODEX_APP_SERVER_STDIO_MIN_VERSION} or newer before setup"
        )
    return ""
_CODEX_WINDOWS_PLATFORM_VARIANTS = (
    ("codex-win32-x64", "x86_64-pc-windows-msvc"),
    ("codex-win32-arm64", "aarch64-pc-windows-msvc"),
)
_MAX_AGENT_EXECUTABLE_BYTES = 512 * 1024 * 1024
_WINDOWS_KF_FLAG_NO_PACKAGE_REDIRECTION = 0x00010000
_SUPPORTED_CONNECTORS = frozenset(
    {"codex", "claudecode", "hermes", "opencode", "amp"}
)
_PROTECTED_LOCK_EXECUTABLE_NAMES = {
    "codex": frozenset({"codex.exe"}),
    "hermes": frozenset({"hermes.exe"}),
    "opencode": frozenset({"opencode.exe"}),
    "amp": frozenset({"amp.exe"}),
}
_OPENCODE_WINGET_PACKAGE_DIRS = (
    "SST.opencode_Microsoft.Winget.Source_8wekyb3d8bbwe",
)


@dataclass(frozen=True)
class SetupAgentSelection:
    """One executable selected by an explicit connector setup action."""

    connector: str
    executable: str
    raw_version: str
    normalized_version: str
    sha256: str


def setup_agent_selection_connectors(connectors: Iterable[str]) -> tuple[str, ...]:
    """Return the ordered protected-selection subset for one setup transaction.

    Connector-specific admission remains owned by this module's supported set.
    Batch callers use this boundary so newly admitted protected connectors are
    selected together without duplicating their rules in setup orchestration.
    """

    return tuple(
        dict.fromkeys(
            name
            for raw in connectors
            if (name := agent_discovery._normalize_connector(str(raw))) in _SUPPORTED_CONNECTORS
        )
    )


def setup_agent_selection_problems(
    data_dir: str | os.PathLike[str],
    connectors: Iterable[str],
) -> dict[str, str]:
    """Return why each protected connector has no selectable executable.

    Read-only: nothing is recorded. Batch callers use it to leave out a
    connector that setup would refuse before the protected transaction starts.
    """

    target_dir = os.path.abspath(os.fspath(data_dir))
    problems: dict[str, str] = {}
    for connector in setup_agent_selection_connectors(connectors):
        try:
            _select_agent_executable(target_dir, connector)
        except OSError as exc:
            problems[connector] = str(exc)
    return problems


def record_setup_agent_selections(
    data_dir: str | os.PathLike[str],
    connectors: Iterable[str],
) -> tuple[dict[str, SetupAgentSelection], dict[str, str]]:
    """Probe and persist explicit executable selections for supported agents.

    Returns ``(selections, errors)``.  A connector that is not installed in an
    admissible location is reported rather than represented by weak evidence;
    callers decide whether their workflow supports pre-provisioning hooks for
    an agent that is not installed yet.
    """

    target_dir = os.path.abspath(os.fspath(data_dir))
    requested = setup_agent_selection_connectors(connectors)
    selections: dict[str, SetupAgentSelection] = {}
    errors: dict[str, str] = {}
    for connector in requested:
        try:
            selections[connector] = _select_agent_executable(target_dir, connector)
        except OSError as exc:
            errors[connector] = str(exc)
    if errors:
        # Selection is a preflight authority receipt. A partial/failed probe
        # must not erase or replace the last valid receipt before setup has
        # touched connector roster, mode, locks, or desired/applied state.
        return selections, errors

    publish_setup_agent_selections(target_dir, selections)
    return selections, errors


def publish_setup_agent_selections(
    data_dir: str | os.PathLike[str],
    selections: dict[str, SetupAgentSelection],
) -> None:
    """Write a fresh receipt that covers exactly ``selections``.

    Callers that decided to continue without some peers (their probe failed)
    publish the verified subset; the gateway keeps an omitted peer's existing
    sealed lock as its authority.
    """

    target_dir = os.path.abspath(os.fspath(data_dir))
    now = datetime.now(timezone.utc)
    expires = now + SELECTION_LIFETIME
    # This receipt authorizes only the current transaction's full protected
    # set. Replacing it deliberately removes stale/unrequested entries; batch
    # callers must therefore pass every protected connector in one call.
    payload = {
        "schema_version": SELECTION_SCHEMA_VERSION,
        "updated_at": _format_rfc3339(now),
        "selections": {
            name: {
                "connector": selection.connector,
                "source": "setup-selected",
                "executable": selection.executable,
                "raw_version": selection.raw_version,
                "normalized_version": selection.normalized_version,
                "sha256": selection.sha256,
                "selected_at": _format_rfc3339(now),
                "expires_at": _format_rfc3339(expires),
            }
            for name, selection in sorted(selections.items())
        },
    }
    body = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_private_bytes(os.path.join(target_dir, SELECTION_FILENAME), body)


def record_unverified_setup_agents(
    data_dir: str | os.PathLike[str],
    errors: dict[str, str],
    verified: Iterable[str],
) -> None:
    """Remember which connectors setup could not verify, and forget verified ones."""

    path = os.path.join(os.path.abspath(os.fspath(data_dir)), UNVERIFIED_FILENAME)
    current = unverified_setup_agents(data_dir)
    for name in verified:
        current.pop(name, None)
    now = _format_rfc3339(datetime.now(timezone.utc))
    for name, detail in errors.items():
        current[name] = {"detail": str(detail)[:300], "at": now}
    if not current:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        return
    body = (json.dumps({"unverified": current}, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_private_bytes(path, body)


def unverified_setup_agents(data_dir: str | os.PathLike[str]) -> dict[str, dict[str, str]]:
    """Connectors the last setup could not verify: ``{name: {"detail", "at"}}``."""

    path = os.path.join(os.path.abspath(os.fspath(data_dir)), UNVERIFIED_FILENAME)
    try:
        with open(path, encoding="utf-8") as fh:
            entries = json.load(fh).get("unverified")
    except (OSError, ValueError, AttributeError):
        return {}
    if not isinstance(entries, dict):
        return {}
    return {
        str(name): {"detail": str(entry.get("detail") or ""), "at": str(entry.get("at") or "")}
        for name, entry in entries.items()
        if isinstance(entry, dict)
    }


# Setup's protected selection probes the agent once more right after
# discovery; on a loaded Windows host `claude --version` took about 43 s, so
# the 8 s discovery budget refused an agent setup had just verified
# (GAP-1620).
SELECTION_VERSION_TIMEOUT_SECONDS = 90.0

_WINDOWS_NATIVE_INSTALL_HINTS = {
    "claudecode": "install the native Claude Code build with `claude install`",
}


# The next step for an agent that ran and failed its version probe (a node
# script with no node on PATH exits 127): the advice admission gives for the
# same cause (GAP-1167), so setup does not call a found agent "not installed"
# or stop at a bare exit code (GAP-2479).
AGENT_DID_NOT_RUN_STEP = "make it run from this account, for example by putting its runtime on PATH, and re-run setup"
_AGENT_DID_NOT_RUN_MARKERS = (
    "version probe exited",
    "version probe failed",
    "version probe returned empty stdout",
)


def probe_error_means_agent_did_not_run(error: str) -> bool:
    """True when a recorded probe error says the agent ran and failed."""
    return any(marker in (error or "") for marker in _AGENT_DID_NOT_RUN_MARKERS)


def agent_did_not_run_message(label: str, error: str) -> str:
    """One line naming the failed probe and the step that fixes it."""
    detail = single_line(error or "")
    if len(detail) > 300:
        detail = detail[:300] + "..."
    return (
        f"{label}: the agent was found but did not run when setup read its version ({detail}); "
        f"{AGENT_DID_NOT_RUN_STEP}"
    )


def _select_agent_executable(data_dir: str, connector: str) -> SetupAgentSelection:
    spec = agent_discovery._SPECS[connector]
    if connector == "opencode" and os.name == "nt":
        rejection = (
            "no official V2 SST WinGet or @opencode/cli native image was found or trusted "
            "for this user; install V2 with 'npm install -g @opencode/cli@2.2'"
        )
    else:
        rejection = "no installed executable was found in a built-in or operator-approved trusted prefix"
    untrusted_found = ""
    untrusted_reason = NOT_IN_TRUSTED_PREFIX
    for candidate in _setup_agent_candidates(connector, spec, data_dir):
        protected_windows_opencode = connector == "opencode" and os.name == "nt"
        if protected_windows_opencode:
            trust_problem = "" if _is_windows_opencode_setup_binary(candidate) else NOT_IN_TRUSTED_PREFIX
        elif is_setup_trusted_binary(candidate, data_dir):
            trust_problem = ""
        else:
            trust_problem = setup_binary_trust_problem(candidate, data_dir) or NOT_IN_TRUSTED_PREFIX
        if trust_problem:
            if not untrusted_found:
                untrusted_found = os.path.realpath(os.path.abspath(candidate))
                untrusted_reason = trust_problem
            continue
        executable = os.path.realpath(os.path.abspath(candidate))
        digest = ""
        if protected_windows_opencode:
            try:
                raw_version, probe_error, digest = _stable_windows_executable_version_and_sha256(
                    connector,
                    executable,
                    spec.version_args,
                    data_dir,
                )
            except OSError as exc:
                rejection = str(exc)
                continue
        else:
            raw_version, probe_error = agent_discovery._version_for_agent_binary(
                connector,
                executable,
                spec.version_args,
                # The setup-specific admission immediately above already binds the
                # candidate to token-resolved roots and validates its ACL chain.
                # Generic discovery roots intentionally follow the discovery
                # environment and must not override that stronger setup decision.
                require_trusted_binary_paths=False,
                data_dir=data_dir,
                timeout_override=SELECTION_VERSION_TIMEOUT_SECONDS,
            )
        if probe_error == agent_discovery.VERSION_PROBE_TIMED_OUT:
            rejection = (
                f"{executable} did not answer its version probe within "
                f"{SELECTION_VERSION_TIMEOUT_SECONDS:.0f} s (the host may be busy); re-run setup"
            )
            continue
        if probe_error or not raw_version:
            rejection = probe_error or "version probe returned no version"
            if probe_error_means_agent_did_not_run(rejection):
                rejection = f"{rejection}; the agent did not run: {AGENT_DID_NOT_RUN_STEP}"
            continue
        normalized = normalize_agent_version(raw_version)
        if not normalized:
            rejection = f"could not normalize agent version {raw_version!r}"
            continue
        if connector == "codex" and (problem := codex_setup_version_problem(raw_version)):
            rejection = problem
            continue
        if connector == "amp" or protected_windows_opencode:
            compatibility = resolve_connector_contract(connector, raw_version)
            if compatibility.status != STATUS_KNOWN or compatibility.normalized_version != normalized:
                label = "Amp"
                if protected_windows_opencode:
                    label = "OpenCode"
                rejection = f"{label} version {raw_version!r} is outside the validated hook contract"
                continue
        if not digest:
            try:
                digest = stable_executable_sha256(executable)
            except OSError as exc:
                rejection = str(exc)
                continue
        return SetupAgentSelection(
            connector=connector,
            executable=executable,
            raw_version=raw_version,
            normalized_version=normalized,
            sha256=digest,
        )
    if (
        untrusted_found
        and rejection.startswith("no installed executable")
        and os.name == "nt"
        and os.path.splitext(untrusted_found)[1].casefold() != ".exe"
    ):
        # A .cmd/.bat/.ps1 shim (npm's claude.cmd) is refused wherever it
        # lives, so trusted-paths add cannot help (GAP-1612): name the real
        # reason and the native install instead.
        native = _WINDOWS_NATIVE_INSTALL_HINTS.get(connector, "install the agent's native Windows (.exe) build")
        rejection = (
            f"{untrusted_found} is a script wrapper, not a native .exe that setup can verify; "
            f"{native} and re-run setup"
        )
    elif (
        untrusted_found
        and rejection.startswith("no installed executable")
        and untrusted_reason != NOT_IN_TRUSTED_PREFIX
    ):
        # The file is a candidate, but another check refused it. Naming that
        # check is the only useful remedy: trusted-paths add cannot change it.
        rejection = f"setup cannot trust {untrusted_found}: {untrusted_reason}; fix that and re-run setup"
    elif untrusted_found and rejection.startswith("no installed executable"):
        # Name what was found and the one command that admits it; a bare
        # "no installed executable" reads as if the agent were missing.
        rejection = (
            f"{untrusted_found} is not in a built-in or operator-approved trusted prefix; "
            "if you installed it, run `defenseclaw setup trusted-paths add "
            f"{os.path.dirname(untrusted_found)}` and re-run setup"
        )
    if (
        connector == "claudecode"
        and not untrusted_found
        and agent_discovery._is_windows_host()
        and agent_discovery._claude_desktop_engine_candidates()
    ):
        # No claude CLI: an account with Claude Desktop only (GAP-0039).
        selection, rejection = _select_claude_desktop_engine(data_dir, spec)
        if selection is not None:
            return selection
    raise OSError(f"cannot select {connector} executable: {rejection}")


def _verified_claude_desktop_engine() -> dict:
    """This account's Claude Desktop engine build whose Authenticode signature
    verifies, as the gateway checks it for enrolment
    (``defenseclaw-gateway connector claude-desktop-engine --json``):
    ``{"version", "engine_dir", "executable", "sha256"}``, sha256 computed
    over the handle whose signature verified, or ``{"reason": "not_found",
    "unverified"}``. Python has no signature check of its own."""
    import subprocess

    from defenseclaw.commands.cmd_setup import _gateway_lifecycle_executable
    from defenseclaw.pinned_exec import run_pinned_executable

    gateway = _gateway_lifecycle_executable()
    if not gateway:
        raise OSError("defenseclaw-gateway was not found, so Claude Desktop's engine signature cannot be checked")
    try:
        result = run_pinned_executable(
            [gateway, "connector", "claude-desktop-engine", "--json"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise OSError(f"the signature of Claude Desktop's engine could not be checked ({exc})") from exc
    try:
        document = json.loads(result.stdout or "")
    except ValueError:
        document = None
    if not isinstance(document, dict):
        raise OSError(_engine_check_failure(result))
    return document


def _engine_check_failure(result) -> str:
    """Why the gateway's engine check gave no JSON answer, in one sentence.

    Only a gateway without the hidden command (older than this CLI) needs an
    update; any other failure names what the gateway said (cowork-1-0-8
    GAP-0043: a missing config.yaml read as "update DefenseClaw")."""
    detail = ""
    for stream in (result.stderr, result.stdout):
        for line in str(stream or "").splitlines():
            line = line.strip()
            if line:
                detail = line.removeprefix("Error: ")[:300]
                break
        if detail:
            break
    if "unknown command" in detail or "unknown flag" in detail:
        return (
            "this defenseclaw-gateway is older than this CLI and cannot check Claude Desktop's engine; "
            "update DefenseClaw and re-run setup"
        )
    said = f": {detail}" if detail else " and printed nothing"
    return (
        f"defenseclaw-gateway could not check Claude Desktop's engine signature (exit {result.returncode}{said}); "
        "run defenseclaw doctor, then re-run setup"
    )


def _select_claude_desktop_engine(data_dir: str, spec) -> tuple[SetupAgentSelection | None, str]:
    """Claude Desktop's Claude Code engine as the selected executable of an
    account without the claude CLI (Windows, cowork-1-0-8 GAP-0039).

    The engine sits in the account's own data folder, so no setup prefix
    trusts it: it is admitted by its Authenticode signature instead, as
    enrolment and the gateway admit it (GAP-0037). The build must be one this
    account's discovery lists, answer ``--version`` with its folder's version
    (the discovery check), and hash, before the version probe and after it,
    to the sha256 the gateway took over the very handle whose signature it
    verified, in both signature checks. So the digest setup records is of the
    signed bytes, not of a file swapped in between the checks (GAP-0039).
    """

    def verified() -> tuple[str, str, str, str]:
        document = _verified_claude_desktop_engine()
        executable = str(document.get("executable") or "")
        if not executable:
            found = agent_discovery._claude_desktop_engine_candidates()
            detail = str(document.get("unverified") or "") or "no build is signed by Anthropic"
            return "", "", "", (
                f"Claude Desktop's Claude Code engine ({found[0] if found else 'none'}) did not verify: {detail}; "
                "update Claude Desktop or install the claude CLI, then re-run setup"
            )
        signed = str(document.get("sha256") or "").strip().lower()
        if not signed:
            return "", "", "", (
                "this defenseclaw-gateway does not report the hash of the Claude Desktop engine it verified; "
                "update DefenseClaw and re-run setup"
            )
        return executable, str(document.get("version") or ""), signed, ""

    def changed(path: str) -> str:
        return f"Claude Desktop's engine {path} changed while setup checked it"

    try:
        executable, version, signed, problem = verified()
        if problem:
            return None, problem
        engine = agent_discovery._claude_desktop_engine(executable)
        if engine is None or engine.version != version:
            return None, f"the verified Claude Desktop engine {executable} is not one of this account's engine builds"
        digest = stable_executable_sha256(executable)
        if digest != signed:
            return None, changed(executable)
        raw_version, probe_error = agent_discovery._version_for_agent_binary(
            "claudecode",
            executable,
            spec.version_args,
            require_trusted_binary_paths=False,
            data_dir=data_dir,
            timeout_override=SELECTION_VERSION_TIMEOUT_SECONDS,
        )
        if probe_error or not raw_version:
            return None, f"Claude Desktop's engine {executable}: {probe_error or 'version probe returned no version'}"
        again, _version, signed_again, problem = verified()
        if problem or os.path.normcase(again) != os.path.normcase(executable):
            return None, problem or f"Claude Desktop's verified engine changed while setup checked {executable}"
        if signed_again != digest or stable_executable_sha256(executable) != digest:
            return None, changed(executable)
    except OSError as exc:
        return None, str(exc)
    return (
        SetupAgentSelection(
            connector="claudecode",
            executable=executable,
            raw_version=raw_version,
            normalized_version=normalize_agent_version(raw_version),
            sha256=digest,
        ),
        "",
    )




#: The reason :func:`setup_binary_trust_problem` gives for a file that sits outside every admitted prefix.
NOT_IN_TRUSTED_PREFIX = "it is not in a built-in or operator-approved trusted prefix"


def setup_binary_trust_problem(candidate: str, data_dir: str, *, connector: str = "") -> str:
    """Why setup refuses to trust *candidate*, or ``""`` when it admits it.

    Admits only built-in or protected-config prefixes, never env extras. This
    is the one admission predicate for selection and doctor, and a refusal
    carries the check that failed (the prefix, the link, or the folder whose
    permissions are unsafe) so the person is not told to trust a folder that is
    already trusted (GAP-0866). ``trusted-paths`` takes "built-in" from the
    same prefix list.
    """

    try:
        resolved = os.path.realpath(os.path.abspath(candidate))
    except (OSError, ValueError):
        return "its path cannot be resolved"
    if is_link_or_reparse(candidate) or is_link_or_reparse(resolved):
        return "it is a link or a reparse point"
    _require, configured = agent_discovery._ai_discovery_trust_config(data_dir)
    allowed_roots = agent_discovery._expand_bin_prefixes((*_builtin_setup_trusted_prefixes(), *configured))
    matching_roots = tuple(root for root in allowed_roots if agent_discovery._path_is_within(resolved, root))
    if not matching_roots:
        return NOT_IN_TRUSTED_PREFIX
    if os.name == "nt":
        # Doctor starts this exact path to inspect Codex's merged policy. A
        # CMD/BAT wrapper is not executable authority: Windows dispatches it
        # through the inherited command processor and its mutable Node/JS
        # payload is not covered by the wrapper digest. Bind only the native
        # image that CreateProcess launches directly.
        if os.path.splitext(resolved)[1].casefold() != ".exe":
            return "it is a script wrapper, not a native .exe"
        if any(agent_discovery._windows_acl_chain_is_safe(resolved, root) for root in matching_roots):
            return ""
        return agent_discovery._windows_acl_chain_error(resolved, matching_roots[0]) or NOT_IN_TRUSTED_PREFIX
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        return "it is not an executable file"
    try:
        binary_info = os.stat(resolved)
        parent_info = os.stat(os.path.dirname(resolved))
    except OSError as exc:
        return f"its permissions cannot be read ({exc})"
    # The binary file as well: npm and pip make it 0775 under umask 002, and
    # group write by the owner's own private group is the owner's (GAP-0053).
    if other_accounts_can_write(resolved, binary_info):
        return f"{resolved}: another account can write to the file"
    folder_problem = agent_discovery._trusted_prefix_dir_mode_error(os.path.dirname(resolved), parent_info)
    if folder_problem is not None:
        return f"{os.path.dirname(resolved)}: {folder_problem}"
    # Setup's built-in roots are explicit executable authority, but they still
    # receive the same per-file and parent permission checks as passive
    # discovery. Do not re-resolve them through the passive discovery registry:
    # that would discard a setup-only root after it was already validated.
    return ""


def is_setup_trusted_binary(candidate: str, data_dir: str, *, connector: str = "") -> bool:
    """True when :func:`setup_binary_trust_problem` finds nothing wrong."""

    return not setup_binary_trust_problem(candidate, data_dir, connector=connector)




def _posix_setup_chain_is_safe(executable: str, root: str) -> bool:
    """Validate every executable-path element through its admitted root."""

    try:
        resolved = os.path.abspath(executable)
        boundary = os.path.abspath(root)
        if not agent_discovery._path_is_within(resolved, boundary):
            return False
        trusted_owners = {0, os.getuid(), os.geteuid()}
        current = resolved
        leaf = True
        reached_boundary = False
        while True:
            info = os.lstat(current)
            writable = other_accounts_can_write(current, info)
            trusted_sticky_ancestor = (
                not leaf
                and stat.S_ISDIR(info.st_mode)
                and bool(info.st_mode & stat.S_ISVTX)
                and info.st_uid == 0
            )
            if (
                is_link_or_reparse(current)
                or info.st_uid not in trusted_owners
                or (writable and not trusted_sticky_ancestor)
            ):
                return False
            if leaf:
                if not stat.S_ISREG(info.st_mode) or not os.access(current, os.X_OK):
                    return False
                leaf = False
            elif not stat.S_ISDIR(info.st_mode):
                return False
            if os.path.normcase(current) == os.path.normcase(boundary):
                reached_boundary = True
            parent = os.path.dirname(current)
            if parent == current:
                return reached_boundary
            if not reached_boundary and not agent_discovery._path_is_within(parent, boundary):
                return False
            current = parent
    except (OSError, ValueError):
        return False


def setup_agent_lock_executable_invariant(data_dir: str, connector: str, entry: object) -> str:
    """Revalidate protected Windows executable identity without launching it."""

    name = agent_discovery._normalize_connector(connector)
    expected_names = _PROTECTED_LOCK_EXECUTABLE_NAMES.get(name)
    if os.name != "nt" or expected_names is None:
        return ""
    if not isinstance(entry, dict) or entry.get("agent_executable_source") != "setup-selected":
        return "executable"
    executable = entry.get("agent_executable")
    expected_digest = entry.get("agent_executable_sha256")
    if (
        not isinstance(executable, str)
        or not os.path.isabs(executable)
        or os.path.normpath(executable) != executable
        or any(char in executable for char in "\x00\r\n")
        or os.path.basename(executable).casefold() not in expected_names
    ):
        return "executable"
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        return "digest"
    trusted = (
        _is_windows_opencode_setup_binary(executable)
        if name == "opencode"
        else is_setup_trusted_binary(executable, data_dir)
    )
    if not trusted:
        return "location"
    try:
        actual_digest = stable_executable_sha256(executable)
    except OSError:
        return "executable"
    return "" if actual_digest == expected_digest else "digest"


def _setup_agent_candidates(connector: str, spec, data_dir: str) -> tuple[str, ...]:
    """Enumerate PATH candidates plus exact names under trusted API roots."""

    if connector == "opencode" and os.name == "nt":
        # Protected native setup admits the reviewed native images, the same ones the
        # gateway admits (opencode_admission_windows.go): the official SST
        # @opencode/cli V2 image, then the official WinGet image.
        # Passive inventory may still display aliases and other
        # installations, but PATH, WinGet Links, generic roots, and configured
        # prefixes never participate in the mutation-authorizing selection.
        return tuple(
            candidate
            for candidate in (
                _windows_opencode_npm_executable(),
                _windows_opencode_winget_executable(),
            )
            if candidate and os.path.isfile(candidate)
        )

    discovered = list(agent_discovery._binary_candidates_for_agent(connector, spec))
    if connector == "claudecode":
        # Claude Desktop's engine counts as an installation (GAP-0036), but it
        # sits in this account's own data folder, so no setup prefix trusts
        # it: _select_claude_desktop_engine admits it by its signature.
        discovered = [path for path in discovered if agent_discovery._claude_desktop_engine(path) is None]
    _require, configured = agent_discovery._ai_discovery_trust_config(data_dir)
    roots = agent_discovery._expand_bin_prefixes((*_builtin_setup_trusted_prefixes(), *configured))
    if connector == "hermes" and os.name == "nt":
        roots = list(_windows_managed_hermes_prefixes())
        discovered = [
            candidate
            for candidate in discovered
            if any(agent_discovery._path_is_within(candidate, root) for root in roots)
        ]
    if connector == "amp" and os.name == "nt":
        # Amp's supported npm package exposes a native amp.exe. Never let a
        # wrapper or differently named image inherit the protected selection
        # authority merely because passive discovery returned it.
        discovered = [
            candidate
            for candidate in discovered
            if os.path.basename(candidate).casefold() == "amp.exe"
        ]
    candidates: list[str] = []
    paired_codex_root = ""
    if connector == "codex" and discovered:
        # `_binary_candidates_for_agent` preserves PATH precedence, so its
        # first entry is the CLI the user actually launches.  When that entry
        # is npm's CMD wrapper, prefer the native image from the same approved
        # package root over an unrelated Codex Desktop image discovered later.
        # The native candidate still passes the normal root, ACL, version, and
        # digest admission checks before it can be selected.
        path_candidate = os.path.realpath(os.path.abspath(discovered[0]))
        if os.path.splitext(path_candidate)[1].casefold() != ".exe":
            for root in roots:
                if agent_discovery._path_is_within(path_candidate, root):
                    recognized, paired = _codex_wrapper_native_candidates(
                        root,
                        path_candidate,
                        _CODEX_WINDOWS_PLATFORM_VARIANTS,
                    )
                    if not recognized:
                        paired = _codex_npm_native_candidates(root)
                    if recognized or paired:
                        candidates.extend(paired)
                        paired_codex_root = os.path.normcase(os.path.abspath(root))
                        break
    candidates.extend(discovered)
    names = {
        "codex": ("codex.exe", "codex.cmd", "codex.bat", "codex.com"),
        "claudecode": ("claude.exe", "claude.cmd", "claude.bat", "claude.com"),
        "hermes": ("hermes.exe",),
        "opencode": ("opencode.exe",),
        "amp": ("amp.exe",),
    }[connector]
    for root in roots:
        for name in names:
            candidate = os.path.join(root, name)
            if os.path.isfile(candidate):
                candidates.append(candidate)
        if connector == "codex" and os.path.basename(root).casefold() == "bin":
            try:
                candidates.extend(str(path) for path in sorted(Path(root).glob("*/codex.exe")) if path.is_file())
            except OSError:
                pass
        if connector == "codex" and os.path.normcase(os.path.abspath(root)) != paired_codex_root:
            candidates.extend(_codex_npm_native_candidates(root))
        if connector == "amp" and os.name == "nt":
            # npm puts only amp.cmd/amp.ps1 shims on PATH; the native image
            # they launch sits at one of these fixed package-relative paths,
            # the same ones the per-user admission table names.
            for relative in _AMP_NPM_NATIVE_RELATIVES:
                candidate = os.path.join(root, *relative)
                if os.path.isfile(candidate):
                    candidates.append(candidate)

    # Prefer a native image over a script wrapper. This both avoids shell
    # interpretation and binds the protected digest to the process that
    # actually implements app-server when a native Codex install is present.
    # Python's sort is stable: move native images ahead of wrappers while
    # preserving PATH/discovery precedence within each class.  A stale package
    # tree must not outrank the currently selected Codex executable merely
    # because its absolute path sorts first.
    candidates.sort(key=lambda value: os.path.splitext(value)[1].casefold() != ".exe")
    result: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.abspath(candidate))
        if key not in seen:
            seen.add(key)
            result.append(candidate)
    return tuple(result)


_AMP_NPM_NATIVE_RELATIVES = (
    ("node_modules", "@ampcode", "cli", "bin", "amp.exe"),
    # `npm i -g @sourcegraph/amp` nests the same native package (GAP-1437).
    ("node_modules", "@sourcegraph", "amp", "node_modules", "@ampcode", "cli", "bin", "amp.exe"),
)
_OPENCODE_NPM_NATIVE_RELATIVE = ("npm", "node_modules", "@opencode", "cli", "bin", "opencode.exe")


def _codex_npm_native_candidates(root: str) -> tuple[str, ...]:
    """Return bounded native Codex images below an approved npm/pnpm root.

    The Windows npm launcher is a mutable ``.cmd`` wrapper and cannot be the
    executable identity sealed into the hook contract.  The official package
    ships the real image at one of the fixed package-relative paths below.
    Enumerating only those paths keeps the existing trusted-root, reparse, ACL,
    version, and digest checks authoritative without recursively searching a
    package-manager tree or granting the wrapper execution authority.
    """

    package_variants = (
        ("node_modules", "@openai", "codex", "node_modules", "@openai"),
        ("node_modules", "@openai"),
    )
    candidates: list[str] = []
    for prefix in package_variants:
        for package_name, target in _CODEX_WINDOWS_PLATFORM_VARIANTS:
            candidate = os.path.join(
                root,
                *prefix,
                package_name,
                "vendor",
                target,
                "bin",
                "codex.exe",
            )
            if os.path.isfile(candidate):
                candidates.append(candidate)
    candidates.extend(_codex_pnpm_native_candidates(root, _CODEX_WINDOWS_PLATFORM_VARIANTS, ()))
    return tuple(candidates)


def _codex_wrapper_native_candidates(
    root: str,
    wrapper: str,
    platform_variants: tuple[tuple[str, str], ...],
) -> tuple[bool, tuple[str, ...]]:
    """Pair an npm/pnpm PATH shim to the exact package-native executable."""

    try:
        root = os.path.realpath(os.path.abspath(root))
        wrapper = os.path.realpath(os.path.abspath(wrapper))
        if not agent_discovery._path_is_within(wrapper, root) or os.path.splitext(wrapper)[1].casefold() not in {
            ".cmd",
            ".bat",
        }:
            return False, ()
        with open(wrapper, "rb") as stream:
            body = stream.read(65_537)
        if len(body) > 65_536:
            return False, ()
        text = body.decode("utf-8-sig")
    except (OSError, UnicodeError, ValueError):
        return False, ()

    package_roots: dict[str, tuple[Path, Path]] = {}
    saw_target = False
    target_pattern = re.compile(
        r'"([^"\r\n]*node_modules[\\/]@openai[\\/]codex[\\/]bin[\\/]codex\.js)"',
        re.IGNORECASE,
    )
    for match in target_pattern.finditer(text):
        saw_target = True
        value = match.group(1)
        folded = value.casefold()
        if folded.startswith("%~dp0\\"):
            relative = value[len("%~dp0\\") :].replace("\\", os.sep).replace("/", os.sep)
            target = os.path.join(os.path.dirname(wrapper), relative)
        elif folded.startswith("%dp0%\\"):
            relative = value[len("%dp0%\\") :].replace("\\", os.sep).replace("/", os.sep)
            target = os.path.join(os.path.dirname(wrapper), relative)
        elif os.path.isabs(value):
            target = value
        else:
            continue
        lexical_target = os.path.abspath(target)
        if not agent_discovery._path_is_within(lexical_target, root):
            continue
        if not os.path.isfile(lexical_target):
            continue
        resolved_target = os.path.realpath(lexical_target)
        if not agent_discovery._path_is_within(resolved_target, root):
            continue
        target_path = Path(resolved_target)
        if tuple(part.casefold() for part in target_path.parts[-5:]) != (
            "node_modules",
            "@openai",
            "codex",
            "bin",
            "codex.js",
        ):
            continue
        lexical_package_root = Path(lexical_target).parents[1]
        resolved_package_root = target_path.parents[1]
        package_roots[os.path.normcase(str(lexical_package_root))] = (
            lexical_package_root,
            resolved_package_root,
        )
    if len(package_roots) != 1:
        return saw_target, ()

    lexical_package_root, resolved_package_root = next(iter(package_roots.values()))
    candidates: list[str] = []
    seen: set[str] = set()
    for package_name, target in platform_variants:
        bases = (
            lexical_package_root,
            lexical_package_root / "node_modules" / "@openai" / package_name,
            lexical_package_root.parent / package_name,
            lexical_package_root.parents[1] / ".pnpm" / "node_modules" / "@openai" / package_name,
            resolved_package_root,
            resolved_package_root / "node_modules" / "@openai" / package_name,
            resolved_package_root.parent / package_name,
            resolved_package_root.parents[1] / ".pnpm" / "node_modules" / "@openai" / package_name,
        )
        for base in bases:
            candidate = os.path.realpath(base / "vendor" / target / "bin" / "codex.exe")
            key = os.path.normcase(os.path.abspath(candidate))
            if key in seen or not agent_discovery._path_is_within(candidate, root):
                continue
            if os.path.isfile(candidate):
                seen.add(key)
                candidates.append(candidate)
    return True, tuple(candidates)


def _codex_pnpm_native_candidates(
    root: str,
    platform_variants: tuple[tuple[str, str], ...],
    generations: tuple[str, ...],
) -> tuple[str, ...]:
    """Resolve the platform package paired with pnpm's active Codex link."""

    root = os.path.realpath(os.path.abspath(root))
    candidates: list[str] = []
    seen: set[str] = set()
    try:
        if generations:
            active_packages = [
                Path(root) / "global" / generation / "node_modules" / "@openai" / "codex" for generation in generations
            ]
        else:
            # Generic root enumeration is allowed only when exactly one active
            # pnpm generation exists. PATH-specific discovery above pairs the
            # wrapper to its exact generation and therefore tolerates stale
            # generations without selecting them.
            active_packages = sorted(Path(root).glob("global/*/node_modules/@openai/codex"))
            active_generations = {str(package.parents[2]) for package in active_packages}
            if len(active_generations) > 1:
                return ()
    except (IndexError, OSError):
        return ()
    for active_package in active_packages:
        if not active_package.is_dir():
            continue
        resolved_package = Path(os.path.realpath(active_package))
        if not agent_discovery._path_is_within(str(resolved_package), root):
            continue
        try:
            virtual_node_modules = resolved_package.parents[1]
            generation_node_modules = active_package.parents[1]
        except IndexError:
            continue
        dependency_roots = (
            virtual_node_modules,
            generation_node_modules / ".pnpm" / "node_modules",
        )
        for dependency_root in dependency_roots:
            for package_name, target in platform_variants:
                linked_candidate = dependency_root / "@openai" / package_name / "vendor" / target / "bin" / "codex.exe"
                candidate = os.path.realpath(linked_candidate)
                key = os.path.normcase(os.path.abspath(candidate))
                if key in seen or not agent_discovery._path_is_within(candidate, root):
                    continue
                if os.path.isfile(candidate):
                    seen.add(key)
                    candidates.append(candidate)
    return tuple(candidates)


def _builtin_setup_trusted_prefixes() -> tuple[str, ...]:
    """Resolve Windows roots through APIs, independent of inherited env vars."""

    if os.name != "nt":
        return agent_discovery._builtin_trusted_bin_prefixes()

    local = _windows_known_folder("F1B32785-6FBA-4FCF-9D55-7B8E7F157091")
    roaming = _windows_known_folder("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D")
    profile = _windows_known_folder("5E6C858F-0E22-4760-9AFE-EA3317B67173")
    program_files = tuple(
        value
        for value in (
            _windows_known_folder("6D809377-6AF0-444B-8957-A3773F02200E"),
            _windows_known_folder("7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E"),
        )
        if value
    )
    roots: list[str] = []
    if local:
        roots.extend(
            (
                os.path.join(local, "Programs", "OpenAI", "Codex", "bin"),
                os.path.join(local, "OpenAI", "Codex", "bin"),
                os.path.join(local, "OpenAI", "Codex", "runtimes"),
                os.path.join(local, "hermes", "hermes-agent", "venv", "Scripts"),
                os.path.join(local, "hermes", "bin"),
                os.path.join(local, "Microsoft", "WinGet", "Links"),
                os.path.join(local, "pnpm"),
            )
        )
        # WinGet's Links directory contains mutable reparse aliases, while the
        # official portable image lives in the exact package-ID directory.
        # SST.opencode is the current manifest ID and the retained ID for its
        # older official WinGet releases.  Construct exact names rather than
        # globbing so lookalike/substring package directories grant no trust.
        roots.extend(_windows_opencode_winget_package_prefixes(local))
    if roaming:
        roots.append(os.path.join(roaming, "npm"))
    if profile:
        roots.extend((os.path.join(profile, ".local", "bin"), os.path.join(profile, "scoop", "shims")))
    for root in program_files:
        roots.extend((os.path.join(root, "nodejs"), os.path.join(root, "OpenAI", "Codex", "bin")))
    system = _windows_system_directory()
    if system:
        roots.append(system)
    # npm/pnpm may place Codex or Claude outside their default Windows bins.
    # Discovery admits these manager-reported roots only after a token-bound,
    # no-shell query plus ACL and reparse validation; reuse that exact evidence
    # for explicit native-image selection instead of trusting ambient HOME or
    # package-manager environment variables here.
    roots.extend(agent_discovery._windows_configured_package_manager_bin_prefixes())
    return tuple(dict.fromkeys(os.path.abspath(root) for root in roots if root))


def _windows_opencode_winget_package_prefixes(local_app_data: str) -> tuple[str, ...]:
    """Return existing non-reparse roots for proven official package IDs."""

    package_root = os.path.join(local_app_data, "Microsoft", "WinGet", "Packages")
    roots: list[str] = []
    for directory in _OPENCODE_WINGET_PACKAGE_DIRS:
        candidate = os.path.abspath(os.path.join(package_root, directory))
        try:
            if os.path.isdir(candidate) and not is_link_or_reparse(candidate):
                roots.append(candidate)
        except OSError:
            continue
    return tuple(roots)


def _windows_opencode_winget_executable(local_app_data: str = "") -> str:
    """Return the exact current-token official SST WinGet image path."""

    local = local_app_data or _windows_known_folder("F1B32785-6FBA-4FCF-9D55-7B8E7F157091")
    if not local:
        return ""
    return os.path.abspath(
        os.path.join(
            local,
            "Microsoft",
            "WinGet",
            "Packages",
            _OPENCODE_WINGET_PACKAGE_DIRS[0],
            "opencode.exe",
        )
    )


def _windows_opencode_npm_executable(roaming_app_data: str = "") -> str:
    """Return the current-token @opencode/cli V2 native image path."""

    roaming = roaming_app_data or _windows_known_folder("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D")
    if not roaming:
        return ""
    return os.path.abspath(os.path.join(roaming, *_OPENCODE_NPM_NATIVE_RELATIVE))


def _opencode_npm_package_identity_verified(executable: str) -> bool:
    """Mirror the gateway: package.json must name the exact V2 package."""

    manifest = os.path.join(os.path.dirname(os.path.dirname(executable)), "package.json")
    try:
        if os.path.islink(manifest) or not os.path.isfile(manifest) or os.path.getsize(manifest) > 256 << 10:
            return False
        with open(manifest, encoding="utf-8") as handle:
            parsed = json.load(handle)
    except (OSError, ValueError):
        return False
    package = os.path.dirname(os.path.dirname(executable))
    parent = os.path.dirname(package)
    expected = ""
    if (os.path.basename(package).casefold() == "cli" and os.path.basename(parent).casefold() == "@opencode"
          and os.path.basename(os.path.dirname(parent)).casefold() == "node_modules"):
        expected = "@opencode/cli"
    return bool(expected) and isinstance(parsed, dict) and parsed.get("name") == expected


def _is_windows_opencode_setup_binary(candidate: str) -> bool:
    """Admit only the exact reviewed WinGet/npm image with its protected chain."""

    lexical = os.path.abspath(candidate)
    local = _windows_known_folder("F1B32785-6FBA-4FCF-9D55-7B8E7F157091")
    expected = _windows_opencode_winget_executable(local) if local else ""
    if not expected or os.path.normcase(lexical) != os.path.normcase(expected):
        local = _windows_known_folder("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D")
        expected_paths = (
            (_windows_opencode_npm_executable(local),) if local else ()
        )
        if (
            not any(os.path.normcase(lexical) == os.path.normcase(path) for path in expected_paths)
            or not _opencode_npm_package_identity_verified(lexical)
        ):
            return False
    try:
        local = os.path.abspath(local)
        if not os.path.isfile(lexical):
            return False
        if not agent_discovery._windows_path_chain_has_no_reparse_points(lexical, local):
            return False
        resolved_local = os.path.realpath(local)
        resolved = os.path.realpath(lexical)
    except (OSError, ValueError):
        return False
    if os.path.basename(resolved).casefold() != "opencode.exe":
        return False
    if not agent_discovery._path_is_within(resolved, resolved_local):
        return False
    return agent_discovery._windows_acl_chain_is_safe(resolved, resolved_local)


def _windows_managed_hermes_prefixes() -> tuple[str, ...]:
    """Return only the official updater-managed Hermes executable directory.

    The same single image the gateway admits (internal/hermespath): the
    hermes-agent venv image, else the bootstrap installer's bin launcher.
    """

    local = _windows_known_folder("F1B32785-6FBA-4FCF-9D55-7B8E7F157091")
    if not local:
        return ()
    executable = agent_discovery._windows_hermes_managed_executable(local)
    return (os.path.abspath(os.path.dirname(executable)),)


def _windows_known_folder(identifier: str) -> str:
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    value = uuid.UUID(identifier)
    raw = value.bytes_le
    guid = GUID.from_buffer_copy(raw)
    path = ctypes.c_wchar_p()
    token = wintypes.HANDLE()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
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
        ctypes.POINTER(GUID),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_wchar_p),
    ]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    # A null token lets Known Folder resolution consume process-level profile
    # overrides inherited from an agent. Bind setup authority to the actual
    # current-user token, matching internal/winpath on the native Go side, and
    # bypass package redirection inherited from packaged desktop agent hosts.
    token_query = 0x0008
    token_impersonate = 0x0004
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        token_query | token_impersonate,
        ctypes.byref(token),
    ):
        return ""
    try:
        result = shell32.SHGetKnownFolderPath(
            ctypes.byref(guid),
            _WINDOWS_KF_FLAG_NO_PACKAGE_REDIRECTION,
            token,
            ctypes.byref(path),
        )
        if result != 0:
            return ""
        return os.path.abspath(path.value or "") if path.value else ""
    finally:
        if path:
            ole32 = ctypes.WinDLL("ole32", use_last_error=True)
            ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole32.CoTaskMemFree.restype = None
            ole32.CoTaskMemFree(ctypes.cast(path, ctypes.c_void_p))
        kernel32.CloseHandle(token)


def _windows_system_directory() -> str:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel32.GetSystemDirectoryW.restype = wintypes.UINT
    size = 32768
    buffer = ctypes.create_unicode_buffer(size)
    length = kernel32.GetSystemDirectoryW(buffer, size)
    if length == 0 or length >= size:
        return ""
    return os.path.abspath(buffer.value)


def _stable_windows_executable_version_and_sha256(
    connector: str,
    path: str,
    version_args: tuple[str, ...],
    data_dir: str,
) -> tuple[str, str, str]:
    """Probe and hash one replacement-locked Windows executable object."""

    descriptor = -1
    try:
        before = os.lstat(path)
        if is_link_or_reparse(path) or not stat.S_ISREG(before.st_mode):
            raise OSError(f"selected agent executable is not a regular non-reparse file: {path}")
        if before.st_size <= 0 or before.st_size > _MAX_AGENT_EXECUTABLE_BYTES:
            raise OSError(f"selected agent executable has an invalid size: {path}")
        descriptor = windows_acl.open_regular_execution_fd(path)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise OSError(f"selected agent executable changed while opening: {path}")

        raw_version, probe_error = agent_discovery._version_for_agent_binary(
            connector,
            path,
            version_args,
            require_trusted_binary_paths=False,
            data_dir=data_dir,
            timeout_override=SELECTION_VERSION_TIMEOUT_SECONDS,
        )
        after_probe = os.fstat(descriptor)
        path_after_probe = os.lstat(path)
        opened_identity = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
        probe_identity = (
            after_probe.st_dev,
            after_probe.st_ino,
            after_probe.st_size,
            after_probe.st_mtime_ns,
        )
        if (
            opened_identity != probe_identity
            or not os.path.samestat(after_probe, path_after_probe)
            or is_link_or_reparse(path)
        ):
            raise OSError(f"selected agent executable changed while probing its version: {path}")

        os.lseek(descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 1024 * 1024):
            digest.update(chunk)
        after_hash = os.fstat(descriptor)
        path_after_hash = os.lstat(path)
        hashed_identity = (
            after_hash.st_dev,
            after_hash.st_ino,
            after_hash.st_size,
            after_hash.st_mtime_ns,
        )
        if (
            opened_identity != hashed_identity
            or not os.path.samestat(after_hash, path_after_hash)
            or is_link_or_reparse(path)
        ):
            raise OSError(f"selected agent executable changed while hashing: {path}")
        return raw_version, probe_error, digest.hexdigest()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def stable_executable_sha256(path: str) -> str:
    """Hash one stable, non-reparse regular file with a bounded size."""

    descriptor = -1
    try:
        before = os.lstat(path)
        if is_link_or_reparse(path) or not stat.S_ISREG(before.st_mode):
            raise OSError(f"selected agent executable is not a regular non-reparse file: {path}")
        if before.st_size <= 0 or before.st_size > _MAX_AGENT_EXECUTABLE_BYTES:
            raise OSError(f"selected agent executable has an invalid size: {path}")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise OSError(f"selected agent executable changed while opening: {path}")
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 1024 * 1024):
            digest.update(chunk)
        after = os.fstat(descriptor)
        identity_before = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        if identity_before != identity_after or is_link_or_reparse(path):
            raise OSError(f"selected agent executable changed while hashing: {path}")
        return digest.hexdigest()
    except OSError:
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _format_rfc3339(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
