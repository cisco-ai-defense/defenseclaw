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

"""defenseclaw doctor — Verify credentials, endpoints, and connectivity.

Runs after setup to catch bad API keys, unreachable services, and
misconfiguration before the user discovers them at runtime.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import getpass
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import posixpath
import queue
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from dataclasses import replace as _dc_replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import click

from defenseclaw import (
    codex_toml,
    credential_provenance,
    envvars,
    legacy_connector,
    rulepack_validation,
    ux,
    venv_integrity,
)
from defenseclaw.audit_actions import ACTION_DOCTOR
from defenseclaw.audit_time_order import audit_time_order
from defenseclaw.cause_text import single_line
from defenseclaw.config import gateway_home_for_data_dir, gateway_pid_path
from defenseclaw.connector_contracts import (
    HOOK_CONTRACT_MANIFEST,
    HOOK_CONTRACTS,
    PROXY_CONNECTORS,
    normalize_connector,
    resolve_connector_contract,
    stable_agent_version,
)
from defenseclaw.connector_paths import (
    KNOWN_CONNECTORS,
    amp_config_home,
    amp_managed_settings_path,
    claude_config_dir,
    codex_home,
    connector_config_files,
    connector_home,
    connector_hook_config_paths,
    connector_policy_settings,
    copilot_home,
    copilot_settings_resolution,
    devin_hook_config_path,
    devin_user_config_path,
    hermes_config_path,
    hermes_profile_unsupported_reason,
    managed_plugin_path,
    normalize,
    opencode_custody_text,
    opencode_unsafe_plugin_paths,
    rule_paths,
)
from defenseclaw.context import AppContext, pass_ctx
from defenseclaw.cursor_contract import validate_cursor_registration
from defenseclaw.doctor_engine import (
    RepairDecision,
    RepairRecord,
    RepairRunSummary,
    RepairSpec,
    default_repair_verifier,
    legacy_outcome_state,
    stable_doctor_id,
)
from defenseclaw.doctor_gateway import (
    GATEWAY_PROCESS_NAMES,
    GatewayEvidence,
    ListenerEvidence,
    PIDRecord,
    ProcessEvidence,
    canonical_path,
    gateway_executable_name,
    parse_pid_record_bytes,
    paths_same,
    pid_file_fingerprint,
    pid_file_fingerprint_from_fd,
    read_pid_record,
    trusted_lsof_path,
    windows_process_user_sid,
)
from defenseclaw.doctor_hooks import (
    CODEX_PROBE_TIMEOUT_STATE,
    WindowsHookCheck,
    _packaged_windows_install_root,
    validate_windows_copilot_hook_registration,
    validate_windows_hook_registration,
)
from defenseclaw.envvars import active_security_overrides
from defenseclaw.file_lock import FileLockTimeoutError, locked_file_update
from defenseclaw.file_permissions import (
    MAX_DOTENV_BYTES,
    SUDO_RUNTIME_LEFTOVER_NAMES,
    atomic_write_private_bytes,
    darwin_acl_confidentiality_error,
    darwin_acl_write_error,
    dotenv_key_is_process_control,
    dotenv_key_is_valid,
    read_regular_file_no_follow,
    root_owned_private_regular_file,
    root_owned_start_blockers,
    sudo_runtime_leftover_relpaths,
    trusted_system_subprocess_env,
)
from defenseclaw.gateway import gateway_api_client_host
from defenseclaw.inventory.plugin_identity import is_link_or_reparse
from defenseclaw.notification_capabilities import (
    desktop_notification_capability,
    desktop_notifier_tool_missing,
)
from defenseclaw.openclaw_presence import (
    OPENCLAW_NOT_INSTALLED_DETAIL,
    openclaw_implied_but_not_installed,
)
from defenseclaw.pinned_exec import pinned_executable, run_pinned_executable
from defenseclaw.process_liveness import pid_alive
from defenseclaw.safety import NoRedirectError, build_no_redirect_opener, is_symlink
from defenseclaw.scanner_binary import SKILL_SCANNER_BINARY, resolve_scanner_binary
from defenseclaw.webhooks import list_webhooks, network_error_text, validate_webhook_url
from defenseclaw.winquote import powershell_command_line, powershell_literal, run_instruction

# Doctor status markers, recomputed per emission so the per-call
# TTY/NO_COLOR gate in ``ux._color_enabled`` takes effect. Caching at
# module load froze the gate to whatever the import-time stdout was —
# fine for normal runs, broken for tests that monkey-patch stdout
# between invocations and for ``--json-output`` runs that toggle
# ``_json_mode`` part-way through a process.
_DOCTOR_MARKERS: dict[str, tuple[str, str]] = {
    "pass": ("✓", "green"),
    "fail": ("✗", "red"),
    "warn": ("⚠", "yellow"),
    "skip": ("-", "bright_black"),
}
_DOCTOR_GALILEO_CANARY_LIMIT = 4


def _normalized_gateway_token(value: object) -> str:
    """Preserve token bytes while treating whitespace-only values as empty.

    SecretRef text an earlier build saved as a token is empty too (#1404).
    """
    from defenseclaw.connector_paths import is_secret_ref_text

    return value if isinstance(value, str) and value.strip() and not is_secret_ref_text(value) else ""


def _gateway_tokens_equal(left: str, right: str) -> bool:
    """Compare two gateway tokens in constant time.

    Both operands are already readable by this local user, so this is defense
    in depth rather than the fix for a live timing oracle. It keeps every
    token comparison on one auditable path, so none of them turns into an
    oracle later if a token starts crossing a process or RPC boundary.

    Bytes rather than str: ``compare_digest`` rejects non-ASCII str operands,
    and a custom ``gateway.token_env`` provider is externally managed and may
    legitimately hold any UTF-8 value.
    """
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _gateway_api_host(cfg) -> str:
    """Return the same connectable API host used by gateway clients/setup."""
    return gateway_api_client_host(cfg)


def _gateway_api_port(cfg) -> int:
    """Return a validated gateway API port, or zero for malformed config."""
    try:
        port = int(getattr(getattr(cfg, "gateway", None), "api_port", 0) or 0)
    except (TypeError, ValueError):
        return 0
    return port if 1 <= port <= 65_535 else 0


def _gateway_api_url(cfg, path: str) -> str:
    """Build an HTTP URL for the configured local gateway API."""
    host = _gateway_api_host(cfg)
    authority_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    api_port = _gateway_api_port(cfg)
    normalized_path = path if path.startswith("/") else f"/{path}"
    return f"http://{authority_host}:{api_port}{normalized_path}"


def _gateway_api_host_is_loopback(cfg) -> bool:
    """Return True only for a literal loopback gateway connect target."""
    host = _gateway_api_host(cfg).strip("[]")
    if host.casefold() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _doctor_subsection(title: str) -> None:
    """Print a doctor sub-section divider.

    Format: blank line, then ``  ── <title> ──`` with the title bold
    and the box-drawing dashes dimmed in TTY mode. Plain mode keeps
    The legacy uncolored layout so cron logs and log shippers see
    the same byte stream they always have.
    """
    ux.echo()
    if ux._color_enabled():
        ux.echo("  " + ux.dim("──") + " " + ux._style(title, fg="cyan", bold=True) + " " + ux.dim("──"))
    else:
        ux.echo(f"  ── {title} ──")


def _doctor_marker(tag: str) -> str:
    """Return the inline marker for ``tag`` (``pass``/``fail``/...).

    Color-on: ``✓`` (or matching glyph) painted in the tag's color.
    Color-off: legacy 4-char verb in square brackets (``[PASS]``,
    ``[FAIL]``, ...) so screen scrapers that grep doctor output for
    ``[PASS]`` keep working unchanged. The width difference between
    the two formats is intentional and documented — interactive
    sessions get a tighter glyph, CI logs get a wider verb.
    """
    glyph, fg = _DOCTOR_MARKERS.get(tag, ("?", "white"))
    if ux._color_enabled():
        return ux._style(glyph, fg=fg, bold=True)
    # Plain mode → legacy "[VERB]" so existing log pattern matchers
    # (and any cron job that splits on `[FAIL]`) keep matching.
    verb = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "skip": "SKIP"}.get(tag, tag.upper())
    return f"[{verb}]"


class _DoctorResult:
    """One schema-v2 Doctor run with health and repairs kept separate.

    The legacy top-level counters and ``checks`` list remain present so older
    TUI/cache consumers continue to work.  New consumers should use
    ``schema_version``, ``summary``, ``repairs``, and ``repair_summary``.
    """

    __slots__ = (
        "passed",
        "failed",
        "warned",
        "skipped",
        "checks",
        "repairs",
        "repair_summary",
        "section",
        "run_id",
        "mode",
        "passive",
        "list_processes",
        "quiet",
        "gateway_down",
        "gateway_holder",
        "sidecar_unverified",
        "gateway_start_waited",
        "install_running",
    )

    def __init__(
        self,
        *,
        mode: str = "check",
        run_id: str | None = None,
        passive: bool = False,
        quiet: bool = False,
        list_processes: bool | None = None,
    ) -> None:
        self.passed = 0
        self.failed = 0
        self.warned = 0
        self.skipped = 0
        self.checks: list[dict] = []
        self.repairs: list[dict] = []
        self.repair_summary = RepairRunSummary()
        self.section = "general"
        self.run_id = run_id or str(uuid.uuid4())
        self.mode = mode
        self.passive = passive
        # Listing this account's processes creates no telemetry, so a
        # --fix --dry-run still does it; only --passive (and Setup's passive
        # readiness check) skip it (GAP-0100).
        self.list_processes = not passive if list_processes is None else list_processes
        self.quiet = quiet
        # "stopped", "foreign" or "foreground" (this account's own gateway,
        # started without a PID file, whose identity cannot authorize the
        # token) once the Sidecar API row explained that this account's
        # supervised gateway is not serving the API port; later rows that
        # would only repeat it stay quiet.
        self.gateway_down = ""
        # The process the Sidecar API row named when gateway_down is "foreign".
        self.gateway_holder = ""
        # True once the Sidecar API row found a listener on the API port that
        # is not this account's verified gateway (its /health still answers).
        self.sidecar_unverified = False
        # True once a gateway row waited for the gateway start lock, so a
        # start, restart or stop that outlasts the wait is waited for once.
        self.gateway_start_waited = False
        # The Install lock row's detail once it found a live installer
        # (GAP-1068): rows after it report a failure as a warning, as the
        # installer stops the gateway and starts it again.
        self.install_running = ""

    @property
    def passive_reason(self) -> str:
        """What made this run passive, as skip rows name it (GAP-0102).

        --fix --dry-run is passive too; naming "passive mode" there points at
        a mode the user never chose.
        """
        return "--dry-run" if self.mode == "plan" else "passive mode"

    def set_section(self, section: str) -> None:
        self.section = section.strip() or "general"

    def record(
        self,
        tag: str,
        label: str = "",
        detail: str = "",
        *,
        check_id: str = "",
        reason_code: str = "",
        remediation: str = "",
        duration_ms: int = 0,
    ) -> None:
        if tag == "pass":
            self.passed += 1
        elif tag == "fail":
            self.failed += 1
        elif tag == "warn":
            self.warned += 1
        else:
            self.skipped += 1
        if label:
            self.checks.append(
                {
                    "check_id": check_id or stable_doctor_id("check", self.section, label),
                    "section": self.section,
                    "status": tag,
                    "label": label,
                    "detail": detail,
                    "reason_code": reason_code,
                    "remediation": remediation,
                    "duration_ms": max(0, int(duration_ms)),
                }
            )

    def record_repair(self, record: RepairRecord) -> None:
        self.repairs.append(record.to_dict())
        self.repair_summary.record(record.state)

    def to_dict(self) -> dict:
        repair_failed = bool(self.repair_summary.failed or self.repair_summary.blocked)
        outcome = "failed" if self.failed or repair_failed else "healthy"
        if outcome == "healthy" and (
            self.warned
            or self.repair_summary.planned
            or self.repair_summary.manual
            or self.repair_summary.declined
            or self.repair_summary.requires_confirmation
        ):
            outcome = "warning"
        return {
            "schema_version": 2,
            "run_id": self.run_id,
            "mode": self.mode,
            "passive": self.passive,
            "outcome": outcome,
            "exit_code": 1 if outcome == "failed" else 0,
            "passed": self.passed,
            "failed": self.failed,
            "warned": self.warned,
            "skipped": self.skipped,
            "summary": {
                "passed": self.passed,
                "failed": self.failed,
                "warned": self.warned,
                "skipped": self.skipped,
            },
            "checks": self.checks,
            "repair_summary": self.repair_summary.to_dict(),
            "repairs": self.repairs,
        }


DOCTOR_CACHE_FILENAME = "doctor_cache.json"


def _write_doctor_cache(cfg, result: _DoctorResult) -> None:
    """Persist the doctor snapshot to ``<data_dir>/doctor_cache.json``.

    The Textual TUI Overview panel reads this file to show cached health and
    repair summaries without re-probing every network endpoint on every
    redraw. Writing the cache from inside the CLI means the command and TUI
    share the same result contract, including failed or blocked repairs.

    The write is best-effort — a failure here must not break the
    actual doctor run, so we swallow and log to stderr.
    """
    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        return
    path = os.path.join(data_dir, DOCTOR_CACHE_FILENAME)
    payload = dict(result.to_dict())
    # RFC3339 in UTC avoids TZ confusion between CLI and TUI runs.
    import datetime as _dt

    payload["captured_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    try:
        if os.name != "nt" and getattr(os, "geteuid", lambda: -1)() == 0:
            sudo_uid = str(os.environ.get("SUDO_UID", "") or "").strip()
            if sudo_uid.isdecimal() and os.path.isdir(data_dir):
                owner_uid = getattr(os.stat(data_dir, follow_symlinks=False), "st_uid", 0)
                if owner_uid == int(sudo_uid):
                    ux.echo(
                        f"warning: skipped doctor cache at {path}: "
                        "sudo would replace a user-owned cache with a root-owned file",
                        err=True,
                    )
                    return
        body = json.dumps(payload, indent=2).encode("utf-8")
        atomic_write_private_bytes(path, body)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            # The cache is optional; the Audit storage capacity row already
            # names the full disk and the next step (GAP-2015).
            ux.echo(f"note: doctor results were not cached: the disk holding {data_dir} is full", err=True)
            return
        ux.echo(
            f"warning: could not write doctor cache at {path}: {exc.strerror or exc}",
            err=True,
        )


_json_mode = False

# Optional per-row label suffix (e.g. ``"[codex]"``). Defaults to empty so
# single-connector output is byte-identical; the Services section sets it
# around each connector's hook check on multi-connector installs so the
# rows ("Codex hooks [codex]", "Claude Code hooks [claudecode]", …) are
# attributable instead of reading as one primary connector.
_label_suffix = ""

# Probe bodies are bounded before decoding so an endpoint cannot make doctor
# buffer an unbounded response. Most probe bodies are rendered only as short
# diagnostics, but /health is structured input and can legitimately exceed
# the display limit on multi-connector installs.
_HTTP_PROBE_DISPLAY_BYTES = 2_000
_HEALTH_DOCUMENT_MAX_BYTES = 1_048_576


@contextlib.contextmanager
def _capture_stdout_when_json():
    """Keep third-party probe chatter from corrupting ``--json-output``.

    Some optional provider SDKs print helper text directly to stdout instead
    of returning it to us. In JSON mode stdout is the machine-readable result
    channel, so the final ``json.dumps`` below must be the only stdout write.
    """
    if not _json_mode:
        yield
        return
    with contextlib.redirect_stdout(io.StringIO()):
        yield


@contextlib.contextmanager
def _doctor_label_suffix(suffix: str):
    """Append ``suffix`` to every :func:`_emit` row label within the block."""
    global _label_suffix
    prev = _label_suffix
    _label_suffix = suffix
    try:
        yield
    finally:
        _label_suffix = prev


_BACKTICK_COMMAND = re.compile(r"`([^`\n]+)`")


def _plain_commands(text: str) -> str:
    """Show `cmd` as 'cmd' in terminal output (the JSON keeps the raw text)."""
    return _BACKTICK_COMMAND.sub(r"'\1'", text)


_DETAIL_CLAUSE_BREAK = re.compile(r"(?:\.\s+|;\s+|\s+—\s+)")


def _remediation_from_detail(detail: str) -> str:
    """Return the clause of *detail* that names a `command`, for the JSON row.

    Many warn/fail rows spell their next step inside the detail ("... — run
    `defenseclaw doctor --fix` to ..."). The TUI and scripts read
    ``remediation``, so such rows would otherwise carry an empty one.
    """
    match = _BACKTICK_COMMAND.search(detail)
    if not match:
        return ""
    start = 0
    for brk in _DETAIL_CLAUSE_BREAK.finditer(detail, 0, match.start()):
        start = brk.end()
    return detail[start:].strip().rstrip(".")


def _emit(
    tag: str,
    label: str,
    detail: str = "",
    *,
    r: _DoctorResult | None = None,
    check_id: str = "",
    reason_code: str = "",
    remediation: str = "",
) -> None:
    if label and _label_suffix:
        label = f"{label} {_label_suffix}"
    if tag == "fail" and r is not None and r.install_running:
        # GAP-1068: an install or upgrade stops the gateway and starts it
        # again (on Windows for about a minute of its 2 to 5), so a gateway
        # or hook row read meanwhile is its progress, not a fault, and its
        # usual next step (start the gateway) would race the installer.
        tag = "warn"
        detail = f"{detail} ({_INSTALL_RUNNING_NOTE})" if detail else _INSTALL_RUNNING_NOTE
        remediation = _INSTALL_RUNNING_NEXT
    if not _json_mode and not (r is not None and r.quiet):
        marker = _doctor_marker(tag)
        # Marker + label form the row's primary signal. We bold the
        # label only when color is on so plain-text output keeps its
        # legacy width. Detail text is intentionally NOT dimmed —
        # operators read paths, ports, and HTTP codes from there.
        if ux._color_enabled():
            line = f"  {marker} {ux.bold(label)}"
        else:
            line = f"  {marker} {label}"
        if detail:
            # Em-dash separator dims so it visually recedes between
            # the bold label and the detail value without losing the
            # connection between the two halves.
            line += "  " + ux.dim("—") + f"  {_plain_commands(detail)}"
        ux.echo(line)
        # A warn/fail row names its next step. Rows that already spell the
        # step out in their detail stay one line.
        hint = remediation.strip()
        if tag in {"warn", "fail"} and hint and hint not in detail:
            _emit_hint(f"Next step: {_plain_commands(hint)}")
    if r is not None:
        if tag in {"warn", "fail"} and not remediation.strip():
            remediation = _remediation_from_detail(detail)
        r.record(
            tag,
            label,
            detail,
            check_id=check_id,
            reason_code=reason_code,
            remediation=remediation,
        )


def _emit_hint(text: str, *, indent: str = "      ") -> None:
    """Print an advisory hint line attached to the previous check row.

    Hints don't count toward the pass/fail/warn/skip tally and are
    suppressed in JSON mode (consumers parse the result dict, not
    rendered text). Used today by the AI Defense probe to surface
    the bound endpoint after a 401 — the most common cause is a
    valid key for a different region, and the API can't disambiguate
    that on its own.
    """
    if _json_mode:
        return
    ux.echo(f"{indent}{ux.dim('↪ ' + text)}")


def _emit_aid_hint(text: str) -> None:
    """Convenience wrapper for AI Defense hint rows.

    Kept as a named helper (rather than calling ``_emit_hint``
    directly at every site) so tests and grep can target the
    AI-Defense-specific hints without false matches against future
    hints from other probes.
    """
    _emit_hint(text)


def _resolve_api_key(env_name: str, dotenv_path: str) -> str:
    """Resolve an API key from env → .env file → empty."""
    data_dir = os.path.dirname(os.path.abspath(dotenv_path))
    scope = SimpleNamespace(data_dir=data_dir)
    val = os.environ.get(env_name, "")
    if val:
        if credential_provenance.was_injected_from_dotenv(
            data_dir,
            env_name,
            val,
        ) and _gateway_dotenv_safety_problem(scope):
            return ""
        return val
    try:
        if _gateway_dotenv_safety_problem(scope):
            return ""
        body = read_regular_file_no_follow(dotenv_path, max_bytes=MAX_DOTENV_BYTES)
        expected = env_name.encode("ascii")
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(b"#"):
                continue
            key, separator, value = line.partition(b"=")
            if not separator or key.strip() != expected:
                continue
            value = value.strip()
            if len(value) >= 2 and value[:1] == value[-1:] and value[:1] in {b'"', b"'"}:
                value = value[1:-1]
            try:
                return value.decode("utf-8")
            except UnicodeError:
                return ""
    except (OSError, UnicodeError):
        pass
    return ""


# defenseclaw_gateway_post: hooks rendered before it gave curl the gateway
# bearer and the prompt or tool payload as command-line arguments, which every
# local account can read (GAP-0027).
_GENERATED_HOOK_SENTINELS: dict[str, dict[str, tuple[str, ...]]] = {
    "codex": {
        "codex-hook.sh": ("defenseclaw_response_failure_reason", "defenseclaw_gateway_post"),
        "_hardening.sh": (
            "defenseclaw_response_failure_reason",
            "possible token drift",
            "defenseclaw_gateway_post",
        ),
    },
    "claudecode": {
        "claude-code-hook.sh": ("defenseclaw_response_failure_reason", "defenseclaw_gateway_post"),
        "_hardening.sh": (
            "defenseclaw_response_failure_reason",
            "possible token drift",
            "defenseclaw_gateway_post",
        ),
    },
}


_GENERATED_HOOK_REGEN_COMMANDS: dict[str, str] = {
    "codex": "defenseclaw setup codex --yes --restart",
    "claudecode": "defenseclaw setup claude-code --yes --restart",
}


def _registered_hook_script_paths(
    settings: dict,
    script_name: str,
) -> list[str]:
    """Extract registered hook script paths from an agent settings object."""
    paths: list[str] = []
    hooks = settings.get("hooks", {})
    if not isinstance(hooks, dict):
        return paths

    for entries in hooks.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            hook_list = entry.get("hooks", []) if isinstance(entry, dict) else []
            if not isinstance(hook_list, list):
                continue
            for hook in hook_list:
                cmd = hook.get("command", "") if isinstance(hook, dict) else ""
                if not isinstance(cmd, str) or script_name not in cmd:
                    continue
                try:
                    tokens = shlex.split(cmd, posix=os.name != "nt")
                except ValueError:
                    tokens = [cmd]
                # The shell runs the first word. An unquoted path with a space
                # splits there, and the fragment that still names the script is
                # relative; that registration cannot run at all, which the Hook
                # command row reports (GAP-0382), so it names no script here.
                match = next(
                    (tok for i, tok in enumerate(tokens) if script_name in tok and (i == 0 or os.path.isabs(tok))),
                    "",
                )
                if len(match) >= 2 and match[0] == match[-1] and match[0] in {'"', "'"}:
                    match = match[1:-1]
                if match:
                    paths.append(os.path.abspath(os.path.expanduser(match)))

    deduped: list[str] = []
    seen: set[str] = set()
    for path in paths:
        if path not in seen:
            seen.add(path)
            deduped.append(path)
    return deduped


def _stale_generated_hook_reasons(
    cfg,
    connector: str,
    *,
    hook_script_paths: list[str] | None = None,
) -> list[str]:
    """Return stale/missing generated-hook diagnostics for *connector*.

    Generated hooks live outside the package in ``cfg.data_dir/hooks``.
    When a user updates the source/venv but the gateway has not been
    restarted yet, Codex/Claude can still execute an older script. This
    check intentionally looks for tiny, non-secret template sentinels
    rather than comparing whole files, because setup renders runtime
    values into the scripts.
    """
    connector = (connector or "").lower()
    sentinels = _GENERATED_HOOK_SENTINELS.get(connector)
    if not sentinels:
        return []

    hook_dir = os.path.join(getattr(cfg, "data_dir", "") or "", "hooks")
    reasons: list[str] = []

    expected_script_paths = {
        filename: os.path.abspath(os.path.join(hook_dir, filename))
        for filename in sentinels
        if filename.endswith(".sh") and filename != "_hardening.sh"
    }
    script_path_overrides = [os.path.abspath(p) for p in (hook_script_paths or []) if p]

    for filename, needles in sentinels.items():
        expected_path = os.path.abspath(os.path.join(hook_dir, filename))
        if filename in expected_script_paths and script_path_overrides:
            paths = script_path_overrides
        elif filename == "_hardening.sh" and script_path_overrides:
            paths = [os.path.join(os.path.dirname(path), filename) for path in script_path_overrides]
        else:
            paths = [expected_path]

        for path in paths:
            path = os.path.abspath(path)
            display = filename if path == expected_path else f"{filename} at {path}"
            if filename in expected_script_paths and path != expected_path:
                reasons.append(f"{filename} registered at {path}; expected {expected_path}")
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except FileNotFoundError:
                reasons.append(f"{display} missing")
                continue
            except OSError as exc:
                reasons.append(f"{display} unreadable: {exc}")
                continue

            missing = [needle for needle in needles if needle not in text]
            if missing:
                reasons.append(f"{display} missing {', '.join(missing)}")
            if filename in expected_script_paths:
                derived = _derived_hook_header_reason(cfg, connector, text)
                if derived:
                    reasons.append(f"{display} {derived}")
    return reasons


_DERIVED_HOOK_HEADER = "# defenseclaw-derived:"


def _derived_hook_header_reason(cfg, connector: str, text: str) -> str:
    """Why a per-user connector script was not rendered from the current
    config ("" when it was): its ``# defenseclaw-derived:`` header is missing
    (an older build rendered it) or names another hook fail mode. Managed
    installs compare the whole render in the gateway instead."""
    if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise":
        return ""
    header = next((line for line in text.splitlines()[:5] if line.startswith(_DERIVED_HOOK_HEADER)), "")
    if not header:
        return "was rendered without the derived-from header (an older build)"
    fields = dict(part.split("=", 1) for part in header[len(_DERIVED_HOOK_HEADER):].split() if "=" in part)
    resolver = getattr(getattr(cfg, "guardrail", None), "effective_hook_fail_mode", None)
    want = str(resolver(connector) if callable(resolver) else "").strip().lower()
    baked = fields.get("fail_mode", "").strip().lower()
    if want and baked and baked != want:
        return f"bakes hook fail mode {baked}; config.yaml says {want}"
    return ""


def _check_generated_hook_freshness(
    cfg,
    connector: str,
    label: str,
    r: _DoctorResult,
    *,
    hook_script_paths: list[str] | None = None,
) -> None:
    reasons = _stale_generated_hook_reasons(cfg, connector, hook_script_paths=hook_script_paths)
    if not reasons:
        from defenseclaw.hook_integrity import hook_runtime_problems

        if any("changed since setup" in problem for problem in hook_runtime_problems(cfg, connector)):
            # The sentinels can match an older build's render; the lock digest
            # does not (GAP-1316). The Hook runtime files row names the repair.
            _emit(
                "warn",
                f"{label} freshness",
                "a generated script is not the one setup rendered (an edit, or a copy from another build)",
                r=r,
                remediation="run 'defenseclaw doctor --fix' to render the scripts again",
            )
            return
        _emit("pass", f"{label} freshness", "generated scripts include latest diagnostics", r=r)
        return

    if any(reason.endswith(" missing") for reason in reasons):
        _emit("skip", f"{label} freshness", "missing hook script is covered by Hook runtime files", r=r)
        return
    detail = "; ".join(reasons[:2])
    if len(reasons) > 2:
        detail += f"; +{len(reasons) - 2} more"
    regen = _GENERATED_HOOK_REGEN_COMMANDS.get(
        (connector or "").lower(),
        "defenseclaw-gateway restart",
    )
    _emit(
        "warn",
        f"{label} freshness",
        f"stale generated script ({detail}); run `{regen}` to regenerate and re-register hooks",
        r=r,
    )


def _http_probe(
    url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    verify_tls: bool = True,
    response_limit: int = _HTTP_PROBE_DISPLAY_BYTES,
    allow_truncation: bool = True,
    bypass_proxy: bool = False,
    bound_peer: _GatewayTrust | None = None,
) -> tuple[int, str]:
    """Run one HTTP probe with a portable total wall-clock deadline.

    ``urllib`` applies its timeout to individual socket operations, so a peer
    can otherwise keep Doctor alive indefinitely by trickling one byte before
    every read timeout.  A daemon worker bounds the entire open/read sequence
    on Linux, macOS, and Windows.  A timed-out worker owns no mutable Doctor
    state and cannot delay process exit.

    Pass ``bound_peer`` for requests that carry a gateway token or consume a
    local gateway health decision: the request is written only on a connection
    whose accepting process is the verified gateway.
    """

    if timeout <= 0:
        return 0, "probe timeout must be positive"
    result: queue.Queue[tuple[int, str]] = queue.Queue(maxsize=1)

    def _run() -> None:
        try:
            if bound_peer is not None:
                value = _gateway_peer_bound_request(
                    url,
                    bound_peer,
                    method=method,
                    headers=headers,
                    body=body,
                    timeout=timeout,
                    response_limit=response_limit,
                    allow_truncation=allow_truncation,
                )
            else:
                value = _http_probe_once(
                    url,
                    method=method,
                    headers=headers,
                    body=body,
                    timeout=timeout,
                    verify_tls=verify_tls,
                    response_limit=response_limit,
                    allow_truncation=allow_truncation,
                    bypass_proxy=bypass_proxy,
                )
        except Exception as exc:  # noqa: BLE001 - redact arbitrary transport detail.
            value = (0, f"{type(exc).__name__}: probe failed")
        try:
            result.put_nowait(value)
        except queue.Full:
            pass

    worker = threading.Thread(target=_run, name="defenseclaw-doctor-http", daemon=True)
    worker.start()
    try:
        # Publication is the completion boundary.  Worker teardown can still
        # be in progress after a complete result is queued, so waiting for the
        # thread itself can discard valid evidence at the deadline.
        return result.get(timeout=timeout)
    except queue.Empty:
        return 0, f"probe exceeded {timeout:g}s total deadline"


def _http_probe_once(
    url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    verify_tls: bool = True,
    response_limit: int = _HTTP_PROBE_DISPLAY_BYTES,
    allow_truncation: bool = True,
    bypass_proxy: bool = False,
) -> tuple[int, str]:
    """Fire an HTTP request; return (status_code, body_text). Returns (0, error) on failure.

    Redirects are NOT followed. Several probes attach credential-bearing
    headers (Cisco AI-Defense ``X-Cisco-AI-Defense-API-Key``, Splunk HEC
    ``Authorization: Splunk ...``, LLM API keys). Python's default opener
    transparently replays those headers to a 30x redirect target, so a
    hostile or misconfigured endpoint could harvest the secret simply by
    returning a redirect. We route through ``build_no_redirect_opener`` and
    surface a refused redirect as a non-following ``(0, message)`` result —
    the same shape callers already treat as "could not complete the probe".
    Loopback requests also bypass environment-configured HTTP proxies. This
    prevents local gateway bearer tokens from being forwarded to a proxy and
    prevents a proxy response from impersonating local gateway health.

    ``response_limit`` is a byte bound, not just a post-read display slice.
    The default retains the compact diagnostic-body behavior. Structured
    callers such as the sidecar health check opt into a larger bounded document
    and disable truncation so an oversized response is rejected rather than
    parsed as if it were complete.
    """
    if response_limit <= 0:
        raise ValueError("response_limit must be positive")

    def _read_response(stream) -> str:
        raw = stream.read(response_limit + 1)
        if len(raw) > response_limit and not allow_truncation:
            return f"response exceeds {response_limit}-byte limit"
        return raw[:response_limit].decode("utf-8", errors="replace")

    context = None
    if not verify_tls and url.lower().startswith("https://"):
        context = ssl._create_unverified_context()
    # Preserve the verify_tls / SSL-context behavior by passing an
    # HTTPSHandler carrying the (possibly unverified) context to the opener.
    # urllib does not consistently bypass proxies for 127.0.0.1 when NO_PROXY
    # is unset, so install an explicit empty ProxyHandler for loopback.
    try:
        req = urllib.request.Request(url, method=method, headers=headers or {}, data=body)
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        try:
            loopback_host = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback_host = host == "localhost"
    except ValueError as exc:
        return 0, str(exc)
    handlers: list[urllib.request.BaseHandler] = []
    if bypass_proxy or loopback_host:
        handlers.append(urllib.request.ProxyHandler({}))
    handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = build_no_redirect_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, _read_response(resp)
    except urllib.error.HTTPError as exc:
        body_text = ""
        try:
            body_text = _read_response(exc)
        except Exception:
            pass
        return exc.code, body_text
    except NoRedirectError as exc:
        # Refused redirect: report as an unreachable probe so the caller warns
        # instead of leaking the auth header to the redirect target.
        return 0, str(exc)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return 0, network_error_text(exc, url)


# Upper bound for the accepted server socket to show up in the verified
# gateway's descriptors. Go's accept loop takes microseconds; this only covers
# a loaded host.
_GATEWAY_PEER_BIND_SECONDS = 2.0
_GATEWAY_TOKEN_REFUSED = "; refusing to send the gateway token"


class _PeerBoundHTTPConnection(http.client.HTTPConnection):
    """HTTP on one socket that is already connected and peer-verified."""

    def __init__(self, host: str, port: int, sock: socket.socket, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._verified_sock: socket.socket | None = sock

    def connect(self) -> None:
        # Never dial again: a new connection could reach a different listener.
        if self._verified_sock is None:
            raise http.client.NotConnected("the verified gateway connection is closed")
        self.sock, self._verified_sock = self._verified_sock, None


def _gateway_peer_bound_request(
    url: str,
    bound_peer: _GatewayTrust,
    *,
    method: str = "GET",
    headers: dict | None = None,
    body: bytes | None = None,
    timeout: float = 3.0,
    response_limit: int = _HTTP_PROBE_DISPLAY_BYTES,
    allow_truncation: bool = True,
    evidence: GatewayEvidence | None = None,
) -> tuple[int, str]:
    """Send one local request only over a connection the gateway accepted.

    Listener inspection says which process owned the endpoint a moment ago,
    but the request needs its own connection, and the endpoint can change
    hands in between. So connect first, require the kernel to attribute the
    accepted server socket to the verified gateway PID, confirm that PID is
    still the same process generation, and only then write the request on
    that same socket. A listener that took the endpoint over in between gets
    a connection and no bytes.
    """
    refused = _GATEWAY_TOKEN_REFUSED
    parts = urllib.parse.urlsplit(url)
    try:
        host, port = parts.hostname, parts.port
    except ValueError:
        host, port = None, None
    if parts.scheme != "http" or not host or not port:
        return 0, "a gateway token request needs a local http endpoint" + refused
    process = bound_peer.process
    if not bound_peer.trusted or process is None or process.status != "ok" or not process.start_identity:
        return 0, "the verified gateway process identity is unavailable" + refused
    evidence = evidence or GatewayEvidence()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        return 0, str(exc)
    try:
        client, server = sock.getsockname(), sock.getpeername()
        deadline = time.monotonic() + min(timeout, _GATEWAY_PEER_BIND_SECONDS)
        owner = evidence.connection_owner(bound_peer.pid, client, server)
        while owner.status == "missing" and time.monotonic() < deadline:
            time.sleep(0.01)
            owner = evidence.connection_owner(bound_peer.pid, client, server)
        if owner.status != "ok" or owner.pid != bound_peer.pid:
            return 0, "the connected gateway endpoint is not served by the verified gateway process" + refused
        current = evidence.process(bound_peer.pid)
        if (
            current.status != "ok"
            or current.start_identity != process.start_identity
            or current.executable != process.executable
        ):
            return 0, "the verified gateway process changed while the connection was checked" + refused
        connection = _PeerBoundHTTPConnection(host, port, sock, timeout)
        sock = None
        try:
            target = parts.path or "/"
            if parts.query:
                target = f"{target}?{parts.query}"
            connection.request(method, target, body=body, headers=headers or {})
            response = connection.getresponse()
            if 300 <= response.status < 400:
                return 0, f"refused to follow a gateway redirect (HTTP {response.status})"
            raw = response.read(response_limit + 1)
            if len(raw) > response_limit and not allow_truncation:
                return response.status, f"response exceeds {response_limit}-byte limit"
            return response.status, raw[:response_limit].decode("utf-8", errors="replace")
        finally:
            connection.close()
    except (http.client.HTTPException, OSError, ValueError) as exc:
        return 0, str(exc)
    finally:
        if sock is not None:
            sock.close()


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


# ``defenseclaw-gateway sandbox doctor --json`` probes Docker, the OpenShell
# service and CLI, and the daemon; each probe has its own short deadline.
SANDBOX_DOCTOR_TIMEOUT_SECONDS = 90
_SANDBOX_DOCTOR_MAX_OUTPUT_CHARS = 1_000_000
_SANDBOX_DOCTOR_STATUSES = frozenset({"pass", "warn", "fail", "skip"})


def sandbox_doctor_report(binary: str) -> tuple[dict | None, str]:
    """Run the Go sandbox doctor and return its JSON report, or why not.

    Also the TUI Sandbox wizard's machine check.
    """
    try:
        completed = subprocess.run(
            [binary, "sandbox", "doctor", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=SANDBOX_DOCTOR_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"'defenseclaw-gateway sandbox doctor' did not finish within {SANDBOX_DOCTOR_TIMEOUT_SECONDS}s"
    except (OSError, UnicodeError) as exc:
        return None, f"could not run 'defenseclaw-gateway sandbox doctor': {exc}"
    stdout = completed.stdout if isinstance(completed.stdout, str) else ""
    if len(stdout) > _SANDBOX_DOCTOR_MAX_OUTPUT_CHARS:
        return None, "'defenseclaw-gateway sandbox doctor' returned an oversized report"
    try:
        report = json.loads(stdout) if stdout.strip() else None
    except json.JSONDecodeError:
        report = None
    if not isinstance(report, dict) or not isinstance(report.get("checks"), list):
        stderr = completed.stderr if isinstance(completed.stderr, str) else ""
        first = next((line.strip() for line in stderr.splitlines() if line.strip()), "")
        first = first.lstrip("✗").strip()
        if first:
            return None, first
        return None, (
            f"'defenseclaw-gateway sandbox doctor --json' exited {completed.returncode} without a report; "
            "this gateway may predate OpenShell 0.1 sandboxes (run 'defenseclaw upgrade')"
        )
    return report, ""


# The Gateway row's words for an OpenShell release DefenseClaw starts no
# sandbox on (openshell.ErrSandboxRelease: older than 0.1.5, or a prerelease).
_SANDBOX_RELEASE_REFUSED = "runs no DefenseClaw sandbox"
_OPENSHELL_UPGRADE_COMMAND = "defenseclaw sandbox setup --install-openshell"


def openshell_floor_upgrade_notice(cfg) -> str:
    """The line an upgrade prints while sandboxes are on and OpenShell is below the floor.

    install.sh prints it after ``Upgraded from`` (GAP-0059): DefenseClaw
    starts no sandbox on an OpenShell older than 0.1.5, and the Gateway row
    of ``defenseclaw doctor`` fails until OpenShell is upgraded, so the
    upgrade names the floor and the fix right away. "" when sandboxes are
    off, on Windows, or when the gateway's OpenShell runs sandboxes.
    """
    from defenseclaw.gateway import resolve_gateway_binary
    from defenseclaw.platform_support import host_os

    if host_os() == "windows" or getattr(getattr(cfg, "openshell", None), "enabled", False) is not True:
        return ""
    binary = resolve_gateway_binary()
    report = sandbox_doctor_report(binary)[0] if binary else None
    row = next(
        (c for c in (report or {}).get("checks", []) if isinstance(c, dict) and c.get("id") == "gateway-version"),
        {},
    )
    detail = str(row.get("detail") or "").strip()
    if str(row.get("status") or "").strip().lower() != "fail" or _SANDBOX_RELEASE_REFUSED not in detail:
        return ""
    fix = row.get("fix") if isinstance(row.get("fix"), dict) else {}
    # An OpenShell installed another way names no command: its upgrade is the user's.
    command = str(fix.get("command") or "").strip() or _OPENSHELL_UPGRADE_COMMAND
    return (
        f"Sandboxes: {detail}. Until then DefenseClaw starts no sandbox and `defenseclaw doctor` fails its "
        f"Gateway check. Stop running sandboxes first, then run: {command}"
    )


_SANDBOX_GATEWAY_DEPENDENCY = "depends on: OpenShell gateway"
# Services that are simply not running; an install or policy problem stays a
# failure even before the first sandbox run.
_SANDBOX_RUNTIME_CHECKS = frozenset({"docker", "gateway-service", "defenseclaw-daemon"})


def _sandbox_checks_by_root_cause(checks: list) -> list[dict]:
    """Report one root cause once, and keep unused sandboxes from failing doctor.

    When the OpenShell gateway does not answer, the gateway service and the
    daemon's "sandboxes are unavailable" rows restate that one problem: they
    become skips that name the dependency. Until a harness image is built no
    sandbox has ever run, so a service that is not running only blocks the
    first run: it is a warning with the same next step.
    """
    rows = [dict(check) for check in checks if isinstance(check, dict)]
    by_id = {str(row.get("id") or ""): row for row in rows}

    def status(check_id: str) -> str:
        return str((by_id.get(check_id) or {}).get("status") or "").strip().lower()

    def detail(check_id: str) -> str:
        return str((by_id.get(check_id) or {}).get("detail") or "").strip()

    gateway_down = (
        status("gateway-version") == "fail"
        and status("gateway-driver") == "skip"
        and detail("gateway-driver") == "the gateway is not answering"
    )
    images = detail("overlay-images")
    unused = (
        status("overlay-images") == "warn"
        and images.startswith("not built yet:")
        and "hook-verified:" not in images
        and "MicroVM" not in images
        and status("sandbox-hooks") in {"", "pass"}
        and detail("sandbox-hooks") in {"", "no sandbox is running"}
    )
    for row in rows:
        row_id = str(row.get("id") or "")
        row_status = str(row.get("status") or "").strip().lower()
        row_detail = str(row.get("detail") or "").strip()
        if (
            gateway_down
            and row_status == "fail"
            and (
                row_id == "gateway-service"
                or (row_id == "defenseclaw-daemon" and row_detail.startswith("running, but sandboxes are unavailable"))
            )
        ):
            # The daemon's own reason repeats the gateway's error; the
            # service row says something of its own (how it is installed).
            reason = "the daemon is running" if row_id == "defenseclaw-daemon" else row_detail
            row["status"] = "skip"
            row["detail"] = f"{_SANDBOX_GATEWAY_DEPENDENCY} ({reason})" if reason else _SANDBOX_GATEWAY_DEPENDENCY
            row.pop("fix", None)
        elif (
            unused
            and row_status == "fail"
            and (
                row_id in _SANDBOX_RUNTIME_CHECKS
                or (row_id == "gateway-version" and row_detail.startswith("the gateway is not answering"))
            )
        ):
            row["status"] = "warn"
            row["detail"] = (
                f"{row_detail}; no sandbox has run yet (no harness image is built), so this blocks only the first run"
            )
    return rows


def _sandbox_state_signature(cfg) -> str | None:
    """A cheap fingerprint of the daemon state used by the sandbox checks.

    When it cannot be read, a prefetched passing report needs a fresh run at
    the Sandbox section. The gateway client verifies the local listener before
    sending the token.
    """
    gateway = getattr(cfg, "gateway", None)
    if gateway is None or not callable(getattr(gateway, "resolved_token", None)):
        return None
    try:
        from defenseclaw.gateway import OrchestratorClient

        token = _daemon_effective_gateway_token(cfg)[0]
        port = _gateway_api_port(cfg)
        if not token or not port:
            return None
        client = OrchestratorClient(host=_gateway_api_host(cfg), port=port, timeout=0.25, token=token)
        try:
            status = client.sandbox_status()
            sandboxes = client.list_sandboxes()
        finally:
            client._session.close()
        snapshot = json.dumps((status, sandboxes), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(snapshot.encode("utf-8")).hexdigest()
    except Exception:  # noqa: BLE001 - an unverifiable snapshot triggers a fresh check.
        return None


def _prefetch_sandbox_report(
    cfg,
) -> tuple[ThreadPoolExecutor | None, tuple[str, Future[tuple[dict | None, str]], str | None] | None]:
    """Start the read-only Go probe without letting a worker emit doctor rows."""
    if getattr(getattr(cfg, "openshell", None), "enabled", False) is not True:
        return None, None
    from defenseclaw.gateway import resolve_gateway_binary
    from defenseclaw.platform_support import host_os

    if host_os() == "windows" or not (binary := resolve_gateway_binary()):
        return None, None
    signature = _sandbox_state_signature(cfg)
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="doctor-sandbox")
    return pool, (binary, pool.submit(sandbox_doctor_report, binary), signature)


def _prefetch_audit_db_health(cfg) -> tuple[ThreadPoolExecutor, tuple[str, str, Future]]:
    """Start the read-only audit database inspection in one worker.

    The integrity walk of a large store is the longest step of a check run
    (1.8 s of 4.35 s for 590 MiB, rel-1-0-10:GAP-0938). It reads the file
    only, so it can run while the earlier configuration checks do; the row is
    still emitted at its usual position, and only ordinary checks prefetch it,
    because a repair can create or replace the database.
    """
    # Import in this thread: a worker never runs a first import of these.
    from defenseclaw import file_permissions  # noqa: F401
    from defenseclaw.doctor_recovery import inspect_audit_db

    if os.name == "nt":
        from defenseclaw import windows_acl  # noqa: F401
    db_path = str(getattr(cfg, "audit_db", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="doctor-audit-db")
    return pool, (db_path, data_dir, pool.submit(inspect_audit_db, db_path, data_dir=data_dir))


def _check_sandbox(
    cfg,
    r: _DoctorResult,
    *,
    prefetched: tuple[str, Future[tuple[dict | None, str]], str | None] | None = None,
) -> None:
    """The Sandbox section: the Go ``sandbox doctor`` checks, one row each.

    Skipped (one row) while ``openshell.enabled`` is off, so hosts that never
    set sandboxes up do not pay for Docker and OpenShell probes.
    """
    from defenseclaw.gateway import resolve_gateway_binary
    from defenseclaw.platform_support import host_os

    openshell = getattr(cfg, "openshell", None)
    # Identity check: a stand-in config object must not read as enabled.
    enabled = getattr(openshell, "enabled", False) is True
    if host_os() == "windows":
        # Skipped whatever openshell.enabled holds: a team config can carry
        # it from Linux or macOS, and the platform wins (GAP-0246).
        _emit(
            "skip",
            "Sandboxes",
            "OpenShell sandboxes run on Linux and macOS only; Windows and WSL2 are not supported"
            + ("; openshell.enabled has no effect here" if enabled else ""),
            r=r,
            check_id="doctor.sandbox.platform",
            reason_code="sandbox-platform-unsupported",
        )
        return
    if not enabled:
        _emit(
            "skip",
            "Sandboxes",
            "off (openshell.enabled is false); run 'defenseclaw sandbox setup' to run agents in OpenShell sandboxes",
            r=r,
            check_id="doctor.sandbox.enabled",
            reason_code="sandbox-disabled",
        )
        return
    binary = resolve_gateway_binary()
    if not binary:
        _emit(
            "fail",
            "Sandbox doctor",
            "defenseclaw-gateway is not installed, so the sandbox checks cannot run",
            r=r,
            check_id="doctor.sandbox.gateway-binary",
            reason_code="sandbox-gateway-missing",
            remediation=_install_repair_hint("the gateway"),
        )
        return
    if prefetched is not None:
        report, problem = prefetched[1].result()
        current_signature = _sandbox_state_signature(cfg)
        has_failure = isinstance(report, dict) and any(
            check.get("status") == "fail"
            for check in _sandbox_checks_by_root_cause(
                [dict(c) for c in report.get("checks", []) if isinstance(c, dict)]
            )
        )
        if (
            binary != prefetched[0]
            or current_signature != prefetched[2]
            or (current_signature is None and not has_failure)
        ):
            report, problem = sandbox_doctor_report(binary)
    else:
        report, problem = sandbox_doctor_report(binary)
    if report is None:
        _emit(
            "warn",
            "Sandbox doctor",
            problem,
            r=r,
            check_id="doctor.sandbox.report",
            reason_code="sandbox-doctor-unavailable",
            remediation="run 'defenseclaw sandbox doctor' for the full output",
        )
        return
    for check in _sandbox_checks_by_root_cause(report["checks"]):
        status = str(check.get("status") or "").strip().lower()
        tag = status if status in _SANDBOX_DOCTOR_STATUSES else "warn"
        check_id = str(check.get("id") or "").strip()
        title = str(check.get("title") or check_id or "Sandbox check").strip()
        detail = str(check.get("detail") or "").strip()
        fix = check.get("fix") if isinstance(check.get("fix"), dict) else {}
        remediation = str(fix.get("summary") or "").strip()
        command = str(fix.get("command") or "").strip()
        if command:
            remediation = f"{remediation}: {command}" if remediation else command
        if fix.get("automatic") and tag != "pass":
            remediation += " (or 'defenseclaw sandbox doctor --fix')"
        _emit(
            tag,
            title,
            detail,
            r=r,
            check_id=f"doctor.sandbox.{check_id}" if check_id else "",
            reason_code=f"sandbox-{check_id}" if check_id and tag != "pass" else "",
            remediation=remediation if tag != "pass" else "",
        )


_SANDBOX_KERNEL_FEED_LABEL = "Sandbox kernel feed"
_SANDBOX_KERNEL_FEED_CHECK_ID = "doctor.sandbox.kernel-feed"


def _check_sandbox_kernel_feed(
    cfg,
    r: _DoctorResult,
    *,
    unit_path: str | None = None,
    os_name: str | None = None,
    binary: str | None = None,
    run=subprocess.run,
) -> None:
    """The Sandbox kernel feed row: Linux, only when the root feed service is installed.

    The feed is a root service an administrator installs with
    ``sudo defenseclaw-gateway sandbox kernel-feed install``; this user's
    upgrade cannot update it, so the row names the command when the feed runs
    an older release or another protocol. It runs
    ``defenseclaw-gateway sandbox kernel-feed status --json``, which reads the
    unit, asks the installed helper its version and opens the feed's socket
    only to read its header.
    """
    from defenseclaw.commands.cmd_uninstall import _SANDBOX_FEED_UNIT
    from defenseclaw.gateway import resolve_gateway_binary
    from defenseclaw.platform_support import host_os

    openshell = getattr(cfg, "openshell", None)
    if (os_name or host_os()) != "linux" or getattr(openshell, "enabled", False) is not True:
        return
    if not os.path.exists(unit_path or _SANDBOX_FEED_UNIT):
        return
    binary = binary or resolve_gateway_binary()
    if not binary:
        return  # The Sandbox section already reports the missing gateway.

    def emit(tag: str, detail: str, reason_code: str = "", remediation: str = "") -> None:
        _emit(
            tag,
            _SANDBOX_KERNEL_FEED_LABEL,
            detail,
            r=r,
            check_id=_SANDBOX_KERNEL_FEED_CHECK_ID,
            reason_code=reason_code,
            remediation=remediation,
        )

    try:
        proc = run(
            [binary, "sandbox", "kernel-feed", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        report = json.loads(proc.stdout or "")
    except (OSError, subprocess.SubprocessError, ValueError):
        report = None
    if not isinstance(report, dict):
        emit(
            "warn",
            "installed, but `sandbox kernel-feed status` gave no report",
            "kernel-feed-status-unavailable",
            "run `defenseclaw sandbox kernel-feed status` for the details",
        )
        return
    install = str(report.get("install_command") or "").strip()
    build = str(report.get("build") or report.get("version") or "unknown").strip()
    if report.get("update_needed"):
        emit(
            "warn",
            f"the feed runs {build}, protocol {report.get('protocol') or 'unknown'}; "
            f"this gateway is {report.get('gateway_version') or 'dev'}, protocol {report.get('gateway_protocol')}",
            "kernel-feed-update",
            f"update it with `{install or 'sudo defenseclaw-gateway sandbox kernel-feed install'}`",
        )
        return
    reason = str(report.get("reason") or "").strip()
    if report.get("reachable"):
        tetragon = str(report.get("tetragon") or "unknown").strip()
        if report.get("tetragon_reason"):
            tetragon += f" ({report.get('tetragon_reason')})"
        detail = f"build {build}, protocol {report.get('protocol')}; its Tetragon stream is {tetragon}"
        if str(report.get("tetragon") or "").strip() != "connected":
            # The feed answers but has nothing to send: sandbox ps falls back to
            # the sample, so the row says so too (GAP-0086).
            emit(
                "warn",
                detail,
                "kernel-feed-tetragon-unavailable",
                "ask the administrator to check Tetragon (`sudo systemctl status tetragon`); "
                "the feed reconnects by itself, and sandbox process trees use the 5-second sample until then",
            )
            return
        emit("pass", detail)
        return
    if reason == "kernel_feed_not_permitted":
        emit(
            "skip",
            "installed; this account cannot read it (members of the docker group can), "
            "so sandbox process trees use the 5-second sample",
            "kernel-feed-not-permitted",
        )
        return
    active = str(report.get("active") or "unknown").strip()
    # A stopped feed gets the command that starts it (GAP-0091).
    next_step = (
        "run `sudo systemctl status defenseclaw-sandbox-feed.service`"
        if active == "active"
        else "start it with `sudo systemctl restart defenseclaw-sandbox-feed.service`"
    )
    emit(
        "warn",
        f"installed ({active}), but not answering: {reason or 'unknown'}",
        "kernel-feed-unavailable",
        f"{next_step}; sandbox process trees use the 5-second sample until it answers",
    )


def _doctor_secure_client(cfg) -> bool:
    from defenseclaw.commands.cmd_status import _enterprise_profile

    return _enterprise_profile(cfg) == "secure_client"


# The config.yaml bytes the validator accepted in this Doctor check run, by
# path; None outside a check run. See _config_validated_this_run.
_config_validation_run: dict[str, tuple] | None = None


def _begin_config_validation_run() -> None:
    global _config_validation_run
    _config_validation_run = {}


def _end_config_validation_run() -> None:
    global _config_validation_run
    _config_validation_run = None


def _config_fingerprint(path: str) -> tuple | None:
    """The identity and content of config.yaml: path, (dev, ino, size, mtime_ns), sha256."""
    try:
        with open(path, "rb") as stream:
            info = os.fstat(stream.fileno())
            digest = hashlib.sha256(stream.read()).hexdigest()
    except OSError:
        return None
    return (os.path.abspath(path), info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, digest)


def _remember_config_valid(path: str, before: tuple | None) -> None:
    """Keep a positive decision only when the file did not change while the validator read it."""
    run = _config_validation_run
    if run is None or before is None or _config_fingerprint(path) != before:
        return
    run[before[0]] = before


def _config_validated_this_run(path: str) -> bool:
    """True when this check run's validator already accepted these exact bytes.

    The repair preflight then needs no second Go helper run (0.34 s each on
    dc-rhel, rel-1-0-10:GAP-0938). Only a positive decision is kept, only for
    one check run (never --fix, never on disk), and any change to the file's
    identity, size, mtime or content runs the validator again.
    """
    run = _config_validation_run
    if not run:
        return False
    fingerprint = _config_fingerprint(path)
    return fingerprint is not None and run.get(fingerprint[0]) == fingerprint


def _check_config(cfg, r: _DoctorResult) -> None:
    from defenseclaw.config import config_path_for_data_dir
    from defenseclaw.config_inspect import ConfigInspectError, ConfigInspectTimeoutError, inspect_v8_config

    secure_client = _doctor_secure_client(cfg)
    check_id = "doctor.config.canonical-v8" if secure_client else "doctor.config.validation"
    cfg_path = str(config_path_for_data_dir(cfg.data_dir))
    if not os.path.isfile(cfg_path):
        _emit("fail", "Config file", "not found — run 'defenseclaw init'", r=r)
        return
    fingerprint = _config_fingerprint(cfg_path) if _config_validation_run is not None else None
    try:
        validation = inspect_v8_config("validate", config_path=cfg_path)
    except ConfigInspectTimeoutError as exc:
        # A busy host, not a bad config (GAP-1621).
        _emit(
            "warn",
            "Config validation",
            f"{exc}; re-run defenseclaw doctor",
            r=r,
            check_id=check_id,
            reason_code="canonical-validation-timeout",
        )
        return
    except ConfigInspectError as exc:
        from defenseclaw.commands.cmd_config import _v8_failure_detail
        from defenseclaw.file_permissions import UNSAFE_PATH_NAMESPACE_VIEW

        if getattr(exc.__cause__, "code", "") == UNSAFE_PATH_NAMESPACE_VIEW:
            # Not judged: an agent sandbox hides who owns the gateway's
            # folders, so the validator did not run (GAP-1561, as
            # config validate and status say since GAP-1395).
            _emit(
                "warn",
                "Config validation",
                f"not run: {exc.__cause__}",
                r=r,
                check_id=check_id,
                reason_code="canonical-validation-not-run",
                remediation="run `defenseclaw doctor` in a normal terminal to check config.yaml",
            )
            return
        detail = _v8_failure_detail(cfg_path, exc)
        # Not `config validate`: it prints the same line again (GAP-1662).
        # A refusal outside the file (the validator could not run) keeps
        # the step its detail names.
        remediation = (
            "correct config.yaml as shown, then rerun `defenseclaw doctor`"
            if exc.field_path
            else "do the step shown, then rerun `defenseclaw doctor`"
        )
        missing_key = re.search(r"Save it with: (defenseclaw keys set \S+?)\.?(?:\s|$)", detail)
        if missing_key:
            # The file is fine; the referenced key has no value (GAP-1915).
            remediation = (
                f"run `{missing_key.group(1)}` (or delete that destination from config.yaml), "
                "then rerun `defenseclaw doctor`"
            )
        _emit(
            "fail",
            "Config validation",
            # The same plain line, field and next step as config validate
            # (GAP-1499), not the wire record.
            detail,
            r=r,
            check_id=check_id,
            reason_code="canonical-validation-failed",
            remediation=remediation,
        )
        return
    if validation.valid is not True:
        _emit(
            "fail",
            "Config validation",
            (
                "canonical v8 validator returned no validity decision"
                if secure_client
                else "the configuration validator returned no validity decision"
            ),
            r=r,
            check_id=check_id,
            reason_code="canonical-validation-unavailable",
            remediation="defenseclaw config validate",
        )
        return
    _remember_config_valid(cfg_path, fingerprint)
    _emit(
        "pass",
        "Config file",
        f"{cfg_path}; canonical schema {'v8 ' if secure_client else ''}valid",
        r=r,
        check_id=check_id,
    )
    # A routing.admin group this host knows by no spelling the matcher
    # selects: its deny never acts here (rel-1-0-10:GAP-1124).
    for warning in getattr(validation, "warnings", None) or []:
        if isinstance(warning, str) and warning.endswith(f"({_ROUTING_GROUP_UNMATCHED})"):
            _emit(
                "warn",
                "Routing policy",
                warning.removesuffix(f" ({_ROUTING_GROUP_UNMATCHED})"),
                r=r,
                remediation=(
                    "write the group as this host lists an account's groups (id -Gn on Linux and macOS, "
                    "whoami /groups on Windows); name@domain and DOMAIN\\name of one domain both match"
                ),
            )


# The Go config validate code of a routing.admin group no spelling matches.
_ROUTING_GROUP_UNMATCHED = "routing_admin_group_unmatched"


# The managed enumerator's unprotected-agents record and the command that runs
# a scan now, per OS; status and verify call a record older than 16 minutes (or
# none) a pending scan (GAP-1430).
_MANAGED_INSTALL_SCAN = {
    "linux": (
        "/etc/defenseclaw/hook-guardian/unprotected-agents.json",
        "sudo systemctl restart defenseclaw-hook-enumerator.service",
    ),
    "darwin": (
        "/opt/cisco/defenseclaw/etc/hook-guardian/unprotected-agents.json",
        "sudo launchctl kickstart -k system/com.cisco.defenseclaw.hook-enumerator",
    ),
}


def _managed_install_scan_pending() -> tuple[str, str]:
    """The managed status/verify scan-pending warning and its remedy, or
    ("", "") when the record is current or this account cannot see it."""
    record, remedy = _MANAGED_INSTALL_SCAN.get("linux" if sys.platform.startswith("linux") else sys.platform, ("", ""))
    if not record:
        return "", ""
    try:
        age = time.time() - os.stat(record).st_mtime
    except FileNotFoundError:
        state = "missing (no scan has published it yet)"
    except OSError:
        return "", ""
    else:
        if -300 <= age <= 16 * 60:
            return "", ""
        state = f"dated {int(-age)}s in the future" if age < 0 else f"{int(age) // 60} min old"
    return (
        f"NOT COVERED (scan pending): the enumerator's unprotected-agents record is {state} (limit 16 min), "
        "so agents installed since its last scan are not proven protected; enforcement is unchanged; "
        "the record refreshes on the next scheduled scan (every five minutes)",
        remedy,
    )


_OPENCODE_PORT_RECORD_CODES = (
    "opencode_port_record_unreadable",
    "opencode_port_record_unchecked",
    "opencode_port_account_unknown",
    "opencode_port_contested",
)


def _managed_opencode_port_record_problem() -> tuple[str, str]:
    """The managed status warning about the guardian's OpenCode ports record
    and its remedy, or ("", "") (gas-ux-r1 GAP-0053, REVIEW-gx053-5 MF2).

    Doctor asks the managed lifecycle's own status, so a root and a non-root
    run see what status says: the record cannot be read (no account gets a
    new OpenCode port), or this account cannot check it.
    """
    from defenseclaw.upgrade_shim import managed_lifecycle_command

    command = managed_lifecycle_command()
    if not command:
        return "", ""
    try:
        report = subprocess.run(
            [*command.split(), "status", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        status = json.loads(report.stdout) if report.stdout and len(report.stdout) < 4 << 20 else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        return "", ""
    for warning in (status.get("warnings") or []) if isinstance(status, dict) else []:
        if isinstance(warning, dict) and warning.get("code") in _OPENCODE_PORT_RECORD_CODES:
            message = str(warning.get("message") or "")
            remedy = message.rsplit(": ", 1)[-1] if ": sudo " in message else f"sudo {command} status"
            return f"{warning['code']}: {message}", remedy
    return "", ""


def _report_uninitialized_install(
    cfg, r: _DoctorResult, *, json_out: bool, write_cache: bool, leftover: str = ""
) -> int:
    """Render the whole Doctor result for an install that was never initialized
    and return the exit code. A managed device has no per-user config by
    design: the administrator's config rules, so Doctor says that (exit 3, as
    every command that needs a per-user config) instead of sending the user
    to ``defenseclaw init``. A per-user install left on a managed device
    (``leftover``, its config.yaml) is reported the same way, not checked as
    if its gateway and hooks were the protection (GAP-0987)."""

    from defenseclaw.config import config_path_for_data_dir
    from defenseclaw.config_writer import machine_managed_standalone
    from defenseclaw.upgrade_shim import managed_lifecycle_command

    secure_client = _doctor_secure_client(cfg)
    managed = machine_managed_standalone() and not secure_client
    cfg_path = str(config_path_for_data_dir(getattr(cfg, "data_dir", None)))
    r.set_section("configuration")
    if not json_out:
        _doctor_subsection("Configuration")
    if managed:
        detail = (
            "This device is managed: DefenseClaw is configured by your administrator (MDM or management plane), "
            "so there is no per-user config and no per-user check applies"
        )
        if leftover:
            detail += (
                f"; the per-user install this account still has ({leftover}) is not used here, so neither its "
                "gateway nor its hooks are checked"
            )
        _emit(
            "skip",
            "Config file",
            detail,
            r=r,
            check_id="doctor.config.validation",
            reason_code="managed-device",
            remediation="defenseclaw uninstall --all --binaries --yes" if leftover else "",
        )
        pending, remedy = _managed_install_scan_pending()
        if pending:
            _emit(
                "warn",
                "Agent install scan",
                pending,
                r=r,
                check_id="doctor.managed.install-scan",
                reason_code="scan-pending",
                remediation=remedy,
            )
        record_problem, record_remedy = _managed_opencode_port_record_problem()
        if record_problem:
            _emit(
                "warn",
                "OpenCode ports record",
                record_problem,
                r=r,
                check_id="doctor.managed.opencode-port-record",
                reason_code="opencode-port-record",
                remediation=record_remedy,
            )
    else:
        _emit(
            "fail",
            "Config file",
            f"{cfg_path} not found; DefenseClaw is not initialized, so no other check can run",
            r=r,
            check_id="doctor.config.canonical-v8" if secure_client else "doctor.config.validation",
            reason_code="not-initialized",
            remediation="defenseclaw init",
        )
    if write_cache and os.path.isdir(str(getattr(cfg, "data_dir", "") or "")):
        _write_doctor_cache(cfg, r)
    if json_out:
        payload = r.to_dict()
        if managed:
            # The process exits 3 on a managed device, as every command that needs a per-user
            # config does; the JSON must say the same, not "healthy" with exit_code 0 (GAP-0239).
            payload["outcome"] = "managed"
            payload["exit_code"] = 3
        click.echo(json.dumps(payload, indent=2))
        return 3 if managed else 1
    _doctor_subsection("Summary")
    if managed:
        lifecycle = managed_lifecycle_command()
        ux.echo("  Health: managed by your administrator")
        ux.echo()
        ux.warn(
            "DefenseClaw is managed on this device."
            + (f" An administrator checks it with: sudo {lifecycle} status" if lifecycle else ""),
            indent="  ",
        )
        if leftover:
            ux.warn(
                f"The per-user DefenseClaw install this account still has ({leftover}) is not used on this device. "
                "Remove it with: defenseclaw uninstall --all --binaries --yes",
                indent="  ",
            )
        ux.echo()
        return 3
    ux.echo("  Health: " + ux._style(f"{r.failed} failed", fg="red", bold=True))
    ux.echo()
    ux.warn("DefenseClaw is not initialized. Run: defenseclaw init, then re-run: defenseclaw doctor", indent="  ")
    ux.echo()
    return 1


def _doctor_managed(cfg) -> bool:
    """Whether cfg is a managed (enterprise) install, Secure Client included."""
    return str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise"


def _watch_root_coverage_severity(cfg, connectors: list[str]) -> str:
    if _doctor_managed(cfg):
        return "fail"
    tier = getattr(getattr(cfg, "guardrail", None), "hook_policy_tier", None)
    return "fail" if callable(tier) and any(tier(name) == "strict" for name in connectors) else "warn"


def _root_owned_file(path: str) -> bool:
    """Whether *path* is a regular file owned by root while doctor runs as another account."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_uid == 0 and os.geteuid() != 0


def _root_owned_agent_config_paths() -> list[str]:
    """Agent config files and folders inside the account home that root owns while doctor does not run as root.

    A gateway run as root for an account wrote them before the writers kept the
    account as the owner (GAP-0848): the account cannot read or replace a
    root-owned file, nor create the atomic temp file in a root-owned folder, so
    its own start fails on them. A file is listed when root owns it and it has
    one hard link; a root-owned folder is listed whole (outermost first),
    because it hides what it holds. Each path is walked from the physical home
    one name at a time with ``lstat`` and a link on the way ends the walk, so
    a linked folder or file, or a file whose inode may live outside the home,
    is never listed. A file outside the home (a machine-wide config) is
    root-owned by design and is not listed. Go lists the same paths in
    ``connector.RootOwnedAgentConfigPaths``.
    """
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        return []
    home = os.path.abspath(str(Path.home()))
    physical_home = os.path.realpath(home)
    candidates = [os.path.join(claude_config_dir(), "settings.json"), os.path.join(codex_home(), "config.toml")]
    for name in KNOWN_CONNECTORS:
        candidates.extend(connector_hook_config_paths(name))
    found: set[str] = set()
    for path in candidates:
        path = os.path.normpath(path)
        if not os.path.isabs(path) or path == home or os.path.commonpath([home, path]) != home:
            continue
        owned = _root_owned_under(physical_home, os.path.relpath(path, home).split(os.sep))
        if owned:
            found.add(owned)
    return sorted(found)


def _root_owned_under(directory: str, names: list[str]) -> str:
    """The first root-owned folder on the way down ``names``, or the last name when it is a root-owned one-link file.

    Empty at the first name that is missing, unreadable or a link.
    """
    for index, name in enumerate(names):
        directory = os.path.join(directory, name)
        try:
            info = os.lstat(directory)
        except OSError:
            return ""
        if index == len(names) - 1:
            return directory if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 else ""
        if not stat.S_ISDIR(info.st_mode):
            return ""
        if info.st_uid == 0:
            return directory
    return ""


# The body of the sh -c step that returns those paths to the account, one
# argument each. The scan ran earlier and the account can change its own
# folders at any moment, so each path is bound to the folder that holds it
# before sudo runs: the step enters that folder (cd -P), proves with the
# external pwd -P (a getcwd of the folder it is in, not a lookup of the name)
# that the folder is the physical in-home one, and runs sudo find on the bare
# name inside it. sudo keeps the working directory, so replacing the folder or
# its parent with a link after the check changes nothing about the folder the
# find walks. find does not follow a link at the path itself, -execdir runs the
# change inside the folder find is walking, and -xdev keeps the walk of a
# returned folder on its own volume.
#
# The owner change is made on the inode that was checked, not on a name. A name
# can be swapped between any test of it and the privileged command that uses it
# (for a link, or for a hard link to a root-owned file outside the home), so
# find hands each item to a small perl program that opens it without following
# a link, reads its owner, type and link count from the open descriptor, and
# changes the owner of that descriptor. A swapped-in link fails the open; a hard
# link to an outside inode has a second link, so it is skipped; a name swapped
# after the open changes nothing about the descriptor. perl is therefore
# required (macOS ships it; the step stops with a message where it is missing).
#
# Only the owner change runs under sudo. The access repair that follows is a
# plain find run by the account, so a name the account swaps for a link cannot
# send a privileged chmod to a target outside the home: the account can only
# change what it already owns. It touches only its own items that lack owner
# access. Go renders the same step in ``rootOwnedAgentConfigStep``; the perl
# program holds no single quote so the step can hold it in one.
_ROOT_AGENT_CONFIG_OWNER_PROGRAM = (
    r"use Fcntl; my ($from, $to, @items) = @ARGV; "
    r"my $owner = (getpwnam $from)[2]; defined $owner or die "
    r'"no account named $from\n"; my $rc = 0; '
    r"for my $item (@items) { "
    r"sysopen(my $fh, $item, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY) or do { "
    r'warn "skipped $item: $!\n"; next }; '
    r"my @st = stat $fh; "
    r"if (@st && $st[4] == $owner && (-d _ || (-f _ && $st[3] == 1))) { "
    r'chown($to, -1, $fh) or do { warn "$item: $!\n"; $rc = 1 } } '
    r'else { warn "skipped $item: not a $from-owned folder or a file with one link\n" } } exit $rc'
)
_ROOT_AGENT_CONFIG_RETURN_SCRIPT = (
    "command -v perl >/dev/null 2>&1 || "
    + '{ echo "perl is needed to return these paths by the inode it checks: '
    + 'install it and run this step again" >&2; exit 1; }; '
    + "for p; do d=${p%/*}; b=${p##*/}; "
    + "(cd -P \"$d\" 2>/dev/null && [ \"$(/bin/pwd -P)\" = \"$d\" ] "
    + "|| { echo \"skipped $p: its folder is a link or moved\" >&2; exit 0; }; "
    + "[ -e \"$b\" ] || exit 0; "
    + "sudo find -P \"./$b\" -xdev -user root \\( -type d -o -type f \\) "
    + "-execdir perl -e '" + _ROOT_AGENT_CONFIG_OWNER_PROGRAM + "' root \"$(id -u)\" {} + && "
    + "find -P \"./$b\" -xdev -user \"$(id -un)\" "
    + "\\( \\( -type f ! -perm -u=rw \\) -o \\( -type d ! -perm -u=rwx \\) \\) "
    + "-exec chmod u+rwX {} \\;) || exit 1; done"
)


def _root_agent_config_return_step(paths: list[str]) -> str:
    """The chain step that returns the root-owned agent config paths to this account."""
    quoted = " ".join(shlex.quote(item) for item in paths)
    return "sh -c " + shlex.quote(_ROOT_AGENT_CONFIG_RETURN_SCRIPT) + " sh " + quoted


def _check_sudo_runtime_leftovers(cfg, r: _DoctorResult) -> None:
    """Name root-owned ~/.defenseclaw leftovers from a sudo-started gateway."""

    if os.name == "nt":
        return
    if _gateway_store_unknown(cfg):
        _emit_gateway_store_unknown("Sudo leftovers", r)
        return
    data_dir = _gateway_store_dir(cfg)
    if not data_dir:
        return
    leftovers = sudo_runtime_leftover_relpaths(data_dir)
    # config.yaml and gateway.log are not private runtime files, but a sudo
    # run leaves them root-owned too; chown gives them back (GAP-0398).
    chown = (
        []
        if _doctor_managed(cfg)
        else [name for name in ("config.yaml", "gateway.log") if _root_owned_file(os.path.join(data_dir, name))]
    )
    agent_configs = [] if _doctor_managed(cfg) else _root_owned_agent_config_paths()
    if chown:
        user = getpass.getuser()
        _emit(
            "fail",
            "Sudo leftovers",
            "root-owned from a sudo defenseclaw run: " + ", ".join(chown + leftovers + agent_configs),
            r=r,
            check_id="doctor.state.sudo-leftovers",
            reason_code="sudo-runtime-leftovers",
            remediation="give them back to this account: "
            + " && ".join(
                ["sudo chown " + user + " " + " ".join(os.path.join(data_dir, name) for name in chown)]
                + ([_root_agent_config_return_step(agent_configs)] if agent_configs else [])
            )
            + (", then rerun `defenseclaw doctor`" if not leftovers else ", then rerun doctor for the rest"),
        )
        return
    leftovers = leftovers + agent_configs
    if not leftovers:
        _emit(
            "pass",
            "Sudo leftovers",
            "no root-owned runtime files in the data directory",
            r=r,
            check_id="doctor.state.sudo-leftovers",
        )
        return
    if _root_leftovers_account_can_repair(cfg):
        remediation = _root_leftovers_remedy(cfg)
        guidance = "; give them back to this account"
    else:
        remediation = (
            "stop the gateway, preserve a backup, then rerun the gateway once with sudo "
            "from the owning account so verified descriptor-bound ownership repair can run"
        )
        guidance = "; use the guided ownership repair"
    _emit(
        "fail",
        "Sudo leftovers",
        "root-owned from a sudo-started gateway: "
        + ", ".join(leftovers)
        + guidance,
        r=r,
        check_id="doctor.state.sudo-leftovers",
        reason_code="sudo-runtime-leftovers",
        remediation=remediation,
    )


def _process_uid(pid: int) -> int | None:
    """Return the real-user owner of *pid* from the kernel, or None."""

    if pid <= 0:
        return None
    if sys.platform.startswith("linux"):
        try:
            return os.stat(f"/proc/{pid}").st_uid
        except OSError:
            return None
    if sys.platform != "darwin":
        return None
    try:
        completed = subprocess.run(
            ["/bin/ps", "-o", "uid=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = completed.stdout.strip()
    return int(value) if completed.returncode == 0 and value.isdecimal() else None


ROOT_GATEWAY_REASON = "Your DefenseClaw gateway is running as root."


def _root_gateway_remedy(cfg) -> str:
    """The next step for a root-run gateway, in the words of this OS (GAP-0706).

    Same table as ``daemon.RootGatewayListenerRemedy``. A root run leaves
    root-owned files in the home, so the Unix remedy is one sequence that stops
    the root gateway, returns the home and starts it as this account
    (GAP-0711, GAP-0713). DefenseClawMac exists only on macOS. No final period:
    callers end the sentence themselves.
    """
    return _root_gateway_remedy_for(sys.platform, cfg)


def _root_gateway_remedy_for(platform_name: str, cfg) -> str:
    if platform_name.startswith("win"):
        executable = _root_gateway_windows_executable()
        stop = powershell_command_line(executable, "stop")
        start = powershell_command_line(executable, "start")
        return (
            f"Stop it from an elevated PowerShell prompt ({stop}), "
            f"then start it as yourself from a normal PowerShell prompt ({start})"
        )
    note = _root_gateway_recovery_note(cfg)
    if platform_name == "darwin":
        return (
            note
            + "Open DefenseClawMac and choose Start Gateway: it stops the root gateway with "
            "administrator approval, returns its files to you and starts the gateway as you. "
            "Without the app, run: " + _root_gateway_recovery_command(cfg)
        )
    return (
        note
        + "Stop it, return its files to your account and start it as yourself with: "
        + _root_gateway_recovery_command(cfg)
    )


def _root_gateway_windows_executable() -> str:
    """The gateway of this account for the Windows remedy, as the Go windowsRootGatewayRemedy renders it.

    The resolved binary when it is an absolute path, else the bare file name
    a per-user install has on PATH.
    """
    from defenseclaw.gateway import resolve_gateway_binary

    binary = resolve_gateway_binary()
    if binary and os.path.isabs(binary):
        return binary
    return "defenseclaw-gateway.exe"


def _root_gateway_recovery_command(cfg, loosen: tuple[str, ...] = ()) -> str:
    """Stop the root gateway, return the home and the store, start as this account."""
    return _root_gateway_stop_command(cfg) + " && " + _root_gateway_return_and_start_command(cfg, loosen)


def _root_gateway_return_and_start_command(cfg, loosen: tuple[str, ...] = ()) -> str:
    """Give the install home and the moved store back to this account, then start.

    The owner change alone leaves a root-owned file of mode 000 or 044, or a
    folder without owner access, unusable to its new owner, so the owner bits
    are restored (``chmod -R u+rwX``, group and other bits untouched) before
    ``loosen`` files lose their group and other access and the gateway starts.
    Go renders the same chain in ``rootGatewayRecoveryStepsLoosening``.
    """
    home = _root_gateway_install_home(cfg)
    store = _root_gateway_moved_store()[0]
    homes = [home]
    if store and store not in homes:
        homes.append(store)
    owned = " ".join(shlex.quote(item) for item in homes)
    # The agent config files and folders a root run wrote in the account home
    # (GAP-0848): the owner return above does not reach them. Go renders the
    # same step.
    configs = _root_owned_agent_config_paths()
    return (
        f'sudo chown -R "$(id -un)" {owned} && chmod -R u+rwX {owned}'
        + (" && " + _root_agent_config_return_step(configs) if configs else "")
        + "".join(" && " + step for step in _root_gateway_loosen_steps(loosen))
        + " && defenseclaw-gateway start"
    )


def _root_gateway_loosen_steps(loosen: tuple[str, ...]) -> list[str]:
    """Take group and other access away from the files the owner return leaves loose.

    A path that ends in a separator is a folder whose files could not be seen
    (a root-owned 0700 store): a ``find`` over it takes the access away from
    the runtime files it holds. Go renders the same steps in
    ``rootGatewayLoosenStep``.
    """
    files = [item for item in loosen if not item.endswith(os.sep)]
    folders = [item for item in loosen if item.endswith(os.sep)]
    steps: list[str] = []
    if files:
        steps.append("chmod go-rwx " + " ".join(shlex.quote(item) for item in files))
    if folders:
        tests = [f"-name {name}" for name in SUDO_RUNTIME_LEFTOVER_NAMES] + ["-path '*/hooks/.hook-*.token'"]
        steps.append(
            "find "
            + " ".join(shlex.quote(item) for item in folders)
            + " -maxdepth 2 -type f \\( "
            + " -o ".join(tests)
            + " \\) -exec chmod go-rwx {} +"
        )
    return steps


def _root_gateway_moved_store() -> tuple[str, str, bool]:
    """The folder the gateway's config moved the store to, as the gateway reads it.

    Returns ``(store, config_file, unreadable)``. The gateway starts with the
    install home as its working directory, so a relative ``DEFENSECLAW_CONFIG``
    and a relative ``data_dir`` are both taken from there, not from the folder
    doctor was run in (GAP-0711, GAP-0713). The config is read from that
    place and from nowhere else: the data_dir this process loaded may come from
    a different file of the same relative name in the folder doctor runs in, so
    it never stands in. A config that does not exist moves nothing (the gateway
    uses the install home); ``unreadable`` reports one that exists but cannot
    be read, whose store is unknown, so the caller says the folder list may be
    incomplete.
    """
    import yaml

    from defenseclaw.config import (
        CONFIG_FILE_NAME,
        CONFIG_PATH_ENV,
        default_data_path,
        parse_config_yaml,
        read_config_text,
    )

    home = os.path.abspath(os.fspath(default_data_path()))
    config_file = os.environ.get(CONFIG_PATH_ENV) or os.path.join(home, CONFIG_FILE_NAME)
    if not os.path.isabs(config_file):
        config_file = os.path.join(home, config_file)
    config_file = os.path.normpath(config_file)
    try:
        raw = parse_config_yaml(read_config_text(config_file))
    except (FileNotFoundError, NotADirectoryError):
        return "", config_file, False
    except (OSError, UnicodeError, ValueError, yaml.YAMLError):
        return "", config_file, True
    configured = raw.get("data_dir") if isinstance(raw, dict) else None
    if not isinstance(configured, str) or not configured.strip():
        return "", config_file, False
    return os.path.abspath(os.path.join(home, configured.strip())), config_file, False


def _install_home_store(cfg) -> str:
    """The store the gateway reads when ``cfg`` was loaded from another folder, else "".

    A relative ``DEFENSECLAW_CONFIG`` names a file in the folder this process
    runs in, but the gateway starts in the install home and reads it there
    (GAP-0711, GAP-0713). ``cfg`` then came from a different file of the same
    name, so a check of the store the gateway owns reads the install home's one,
    the store the printed recovery command names. With an absolute or no
    ``DEFENSECLAW_CONFIG`` both readers see the same file and ``cfg`` stands. A
    config that exists but cannot be read leaves the store unknown: "" again.
    """
    from defenseclaw.config import CONFIG_PATH_ENV, default_data_path

    configured = os.environ.get(CONFIG_PATH_ENV)
    if not configured or os.path.isabs(configured):
        return ""
    store, _config_file, unreadable = _root_gateway_moved_store()
    if store or unreadable:
        return store
    return os.path.abspath(os.fspath(default_data_path()))


def _gateway_store_unknown(cfg) -> bool:
    """Whether the gateway reads a config doctor cannot read, so its store is unknown.

    A relative ``DEFENSECLAW_CONFIG`` names a file in the install home for the
    gateway. When that file exists but cannot be read here, nothing doctor
    loaded from another folder says where the gateway keeps its store, so no
    check may stand a different folder in for it (GAP-0711, GAP-0713).
    """
    from defenseclaw.config import CONFIG_PATH_ENV

    configured = os.environ.get(CONFIG_PATH_ENV)
    if not configured or os.path.isabs(configured):
        return False
    return _root_gateway_moved_store()[2]


def _gateway_store_dir(cfg) -> str:
    """The folder the gateway reads and writes its store in, as a checked path.

    The one rule for every check of the gateway store: the install-home
    config store when ``cfg`` was loaded from another folder, else ``cfg``
    ``data_dir`` made absolute from the install home, the gateway working
    directory (GAP-0711, GAP-0713). "" when no store is configured or the store
    is unknown (``_gateway_store_unknown``), never another folder.
    """
    if _gateway_store_unknown(cfg):
        return ""
    return _install_home_store(cfg) or _configured_gateway_data_dir(cfg)


def _emit_gateway_store_unknown(label: str, r: _DoctorResult) -> None:
    """Report a check that could not run because the gateway store is unknown."""
    config_file = _root_gateway_moved_store()[1]
    _emit(
        "warn",
        label,
        f"not checked: the configuration {config_file} the gateway reads could not be read "
        "here, so the folder it keeps its store in is unknown",
        r=r,
    )


def _root_gateway_recovery_note(cfg) -> str:
    """A sentence to read before the recovery command, or "".

    The command itself stays one pasteable line. When the config exists but
    cannot be read here, the moved store is unknown and the chown does not
    cover it.
    """
    _store, config_file, unreadable = _root_gateway_moved_store()
    if not unreadable:
        return ""
    return (
        f"The configuration {config_file} could not be read here, so a data_dir it sets is "
        "not in the chown command below: return that folder to your account too. "
    )


def _root_leftovers_account_can_repair(cfg) -> bool:
    """Whether root-owned runtime files are this account's to take back.

    A managed install keeps its runtime root-owned by design, and a Secure
    Client host is unchanged, so both keep their own guidance.
    """
    if os.name == "nt" or _doctor_managed(cfg):
        return False
    from defenseclaw.enforce import asset_lists

    return not asset_lists.is_secure_client(cfg)


def _root_leftovers_remedy(cfg, loosen: tuple[str, ...] = ()) -> str:
    """The one repair for root-owned files a sudo-started gateway left behind.

    The gateway refuses to run as root over an account's files, so asking for
    another sudo run cannot repair them (GAP-0711, GAP-0713). The same
    stop, return, start sequence as ``_root_gateway_remedy``, in that order:
    a root gateway that is still alive keeps writing, and the stop of one that
    is already stopped succeeds, so the sequence reads the same either way.
    ``loosen`` names root-owned files that also grant group or others access,
    which the gateway refuses after the owner is returned: the chain takes
    that access away before the start.
    """
    note = _root_gateway_recovery_note(cfg)
    return (
        (note + "Then stop" if note else "stop")
        + " the gateway if it runs as root, give its files back to this account and start it as yourself: "
        + _root_gateway_recovery_command(cfg, loosen)
    )


def _root_leftover_start_blocker(cfg) -> tuple[list[str], str]:
    """Root-owned state that stops the gateway of this account from starting (GAP-0788).

    Returns ``(names, remedy)``, or ``([], "")`` when nothing blocks the start.
    It reads the same store as the Sudo leftovers row and gives the same remedy
    chain, so the Sidecar API row and ``doctor --fix`` never send the user to a
    start the gateway refuses over files only root can change. Beyond that row
    it names a root-owned file of any mode (the chain then also takes the group
    and other access away), a root-owned store this account cannot use, a
    root-owned PID record in the install home, and AI discovery state only when
    discovery is enabled. A managed install and a Secure Client host keep their
    own guidance, as the Sudo leftovers row does.
    """
    if os.name == "nt" or _gateway_store_unknown(cfg) or not _root_leftovers_account_can_repair(cfg):
        return [], ""
    data_dir = _gateway_store_dir(cfg)
    if not data_dir:
        return [], ""
    names, loose = root_owned_start_blockers(
        data_dir,
        ai_discovery_enabled=bool(getattr(getattr(cfg, "ai_discovery", None), "enabled", False)),
        pid_dir=_root_gateway_install_home(cfg),
    )
    if not names:
        return [], ""
    return names, _root_leftovers_remedy(cfg, tuple(loose))


def _stopped_gateway_start_advice(cfg) -> tuple[str, str]:
    """The Sidecar API row's ``(detail suffix, remediation)`` for a stopped gateway.

    A start cannot work while root-owned runtime files remain, so the row names
    them and the chain instead of advising a start that fails (GAP-0788).
    """
    names, remedy = _root_leftover_start_blocker(cfg)
    if names:
        return f"it cannot start while these files are root-owned: {', '.join(names)}; {remedy}", remedy
    start = "start it: 'defenseclaw-gateway start' or 'defenseclaw doctor --fix'"
    return start, start


def _root_gateway_install_home(cfg) -> str:
    """The PID-record home that the root gateway was started for."""
    from defenseclaw.config import default_data_path, install_home_for_bound_store

    store = _root_gateway_moved_store()[0]
    if store:
        return install_home_for_bound_store(store)
    data_dir = os.fspath(default_data_path())
    try:
        return gateway_home_for_data_dir(data_dir)
    except (OSError, TypeError, ValueError):
        return data_dir


def _root_gateway_stop_command(cfg) -> str:
    """Use the PID-record home and resolve the binary before sudo resets PATH."""
    from defenseclaw.gateway import resolve_gateway_binary

    install_home = _root_gateway_install_home(cfg)
    binary = resolve_gateway_binary()
    if binary and os.path.isabs(binary) and os.path.isfile(binary) and os.access(binary, os.X_OK):
        executable = shlex.quote(binary)
    else:
        # The caller's shell can still find a just-installed binary when the
        # Python process was launched with an older PATH.
        executable = '"$(command -v defenseclaw-gateway)"'
    return f"sudo env DEFENSECLAW_HOME={shlex.quote(install_home)} {executable} stop"


def _root_gateway_record_without_listener(cfg, trust: _GatewayTrust) -> bool:
    """Recognize a home-bound root process while listener evidence is pending."""
    if trust.code not in {"missing_listener", "ambiguous_listener", "unavailable"} or not trust.home_bound:
        return False
    record = trust.record
    return bool(
        record is not None
        and record.status == "ok"
        and record.pid > 0
        and record.pid == trust.pid
        and record.executable
        and record.start_identity
        and record.data_dir
        and _gateway_record_home_matches(cfg, record.data_dir)
        and gateway_executable_name(record.executable, platform_name=sys.platform) in GATEWAY_PROCESS_NAMES
        and (
            (trust.process is None and _process_uid(record.pid) == 0)
            or (
                trust.process is not None
                and trust.process.status == "ok"
                and trust.process.pid == record.pid
                and trust.process.start_identity == record.start_identity
                and trust.process.uid == 0
            )
        )
        and pid_alive(record.pid)
    )


def _check_gateway_account(cfg, r: _DoctorResult) -> None:
    """Warn when this per-user home's live gateway runs as root.

    A per-user gateway runs as its account. DefenseClawMac up to 1.0.8 could
    run it as root ("Run gateway as administrator"), and ``sudo
    defenseclaw-gateway start`` does the same; both leave root-owned files in
    the home. A managed install is skipped: its macOS gateway is root by design.
    """

    if os.name == "nt" or _doctor_managed(cfg) or os.geteuid() == 0:
        return
    from defenseclaw.enforce import asset_lists

    if asset_lists.is_secure_client(cfg):
        return
    trust = _trusted_gateway_listener(cfg)
    if trust.code != "root_gateway" and not _root_gateway_record_without_listener(cfg, trust):
        return
    remediation = _root_gateway_remedy(cfg)
    _emit(
        "warn",
        "Gateway account",
        f"{ROOT_GATEWAY_REASON} PID {trust.pid} runs for this per-user home; "
        "this account's gateway token is withheld until it runs as this account.",
        r=r,
        check_id="doctor.gateway.account",
        reason_code="per-user-gateway-runs-as-root",
        remediation=remediation,
    )


# Vendor machine-policy folders agents read administrator policy from. An
# agent treats the folder's presence as policy: Codex pauses every launch with
# "Organization settings could not be loaded" when /etc/codex exists but it
# cannot read it. A gateway run as root (the Mac app's administrator mode up to
# 1.0.8, or sudo) used to create /etc/codex with mode 0700 for its /etc/codex/skills
# watch; the watcher no longer creates vendor folders and a root gateway
# removes the empty ones it recorded, but a folder left by an older release
# needs an administrator. Keyed by platform so tests can substitute paths.
_VENDOR_POLICY_DIRS: dict[str, tuple[str, ...]] = {
    "darwin": (
        "/etc/codex",
        "/etc/cursor",
        "/etc/github-copilot",
        "/Library/Application Support/ClaudeCode",
        "/Library/Application Support/opencode",
    ),
    "linux": (
        "/etc/codex",
        "/etc/cursor",
        "/etc/github-copilot",
        "/etc/claude-code",
        "/etc/opencode",
    ),
}


def _vendor_policy_dirs(platform_name: str | None = None) -> tuple[str, ...]:
    platform_name = platform_name or sys.platform
    if platform_name.startswith("linux"):
        return _VENDOR_POLICY_DIRS["linux"]
    if platform_name == "darwin":
        return _VENDOR_POLICY_DIRS["darwin"]
    return ()


def _unreadable_vendor_policy_dirs(paths: tuple[str, ...]) -> list[str]:
    """Vendor policy folders that exist but this account cannot traverse."""

    unreadable: list[str] = []
    for path in paths:
        try:
            if not os.path.isdir(path) or os.path.islink(path):
                continue
        except OSError:
            continue
        if not os.access(path, os.R_OK | os.X_OK):
            unreadable.append(path)
    return unreadable


def _check_vendor_policy_dirs(cfg, r: _DoctorResult, *, platform_name: str | None = None) -> None:
    """Name vendor policy folders this account cannot read (an agent would pause)."""

    paths = _vendor_policy_dirs(platform_name)
    if not paths:
        return
    unreadable = _unreadable_vendor_policy_dirs(paths)
    if not unreadable:
        _emit(
            "pass",
            "Vendor policy folders",
            "no unreadable agent policy folder on this computer",
            r=r,
            check_id="doctor.state.vendor-policy-folders",
        )
        return
    _emit(
        "fail",
        "Vendor policy folders",
        "unreadable by this account (an agent treats the folder as administrator "
        "policy and pauses when it cannot read it; Codex: \"Organization settings "
        "could not be loaded\"): " + ", ".join(unreadable),
        r=r,
        check_id="doctor.state.vendor-policy-folders",
        reason_code="vendor-policy-folder-unreadable",
        remediation="as an administrator, remove a folder that only holds empty folders "
        "a root gateway's watcher created (sudo rm -rf <folder>), or make real policy "
        "readable (sudo chmod -R a+rX <folder>); then relaunch the agent",
    )


def _doctor_config_present(cfg) -> bool:
    """Return whether Doctor has an initialized config it may repair."""
    from defenseclaw.config import config_path_for_data_dir

    data_dir = getattr(cfg, "data_dir", None)
    # Compatibility for narrow config facades used by embedding callers; the
    # real CLI Config always carries data_dir and takes the strict path below.
    if data_dir is None:
        return True
    if not str(data_dir).strip():
        return False
    return os.path.isfile(config_path_for_data_dir(data_dir))


_CONFIG_PREFLIGHT_REPAIR_ID = "doctor.config.validation.preflight"


def _plan_canonical_config_preflight(cfg) -> RepairDecision:
    """Authorize mutations only from one initialized canonical-v8 config."""

    from defenseclaw.config import config_path_for_data_dir
    from defenseclaw.config_inspect import ConfigInspectError, inspect_v8_config

    data_dir = getattr(cfg, "data_dir", None)
    if data_dir is None or not str(data_dir).strip():
        reason = "authoritative DefenseClaw data directory is unavailable"
        return RepairDecision("blocked", reason, blockers=(reason,))
    config_path = config_path_for_data_dir(data_dir)
    if not os.path.isfile(config_path):
        reason = "config.yaml is missing; run `defenseclaw init` before applying repairs"
        return RepairDecision("blocked", reason, blockers=(reason,))
    if _config_validated_this_run(str(config_path)):
        return RepairDecision("noop", f"{config_path}; canonical schema valid")
    try:
        validation = inspect_v8_config("validate", config_path=str(config_path))
    except ConfigInspectError as exc:
        from defenseclaw.file_permissions import UNSAFE_PATH_NAMESPACE_VIEW

        if getattr(exc.__cause__, "code", "") == UNSAFE_PATH_NAMESPACE_VIEW:
            # The check did not run (GAP-1561); repairs still wait for it.
            reason = (
                f"the configuration check did not run: {exc.__cause__}; Doctor repairs nothing from inside "
                "this sandbox. Run `defenseclaw doctor --fix` in a normal terminal"
            )
            return RepairDecision("blocked", reason, blockers=("configuration check not run",))
        # ConfigInspectError text is bounded and display-safe; it names the
        # real problem (for example the folder that fails the custody check).
        field_path = getattr(exc, "field_path", None)
        field_reason = str(getattr(exc, "reason", "") or "")
        if field_path and field_reason:
            field_reason = field_reason.replace(
                "; inspect the canonical v8 schema or generated reference and correct this field", ""
            )
            reason = (
                f"{config_path}: {field_path} is invalid ({field_reason}); Doctor repairs nothing until "
                "config.yaml is valid. Correct that field, check it with `defenseclaw config validate`, "
                "then rerun `defenseclaw doctor --fix`"
            )
        else:
            reason = (
                f"configuration check failed: {exc}; "
                "run `defenseclaw config validate` before applying repairs"
            )
        return RepairDecision("blocked", reason, blockers=("configuration validation failed",))
    except (OSError, ValueError):
        reason = (
            "configuration preflight failed; "
            "run `defenseclaw config validate` before applying repairs"
        )
        return RepairDecision("blocked", reason, blockers=("configuration validation failed",))
    if validation.valid is not True:
        reason = (
            "the configuration validator returned no positive validity decision; "
            "run `defenseclaw config validate` before applying repairs"
        )
        return RepairDecision("blocked", reason, blockers=("configuration validation unavailable",))
    return RepairDecision("noop", f"{config_path}; canonical schema valid")


def _fix_canonical_config_preflight(cfg, *, assume_yes: bool) -> tuple[str, str]:
    """Defense-in-depth adapter; the preflight is expected to plan as a no-op."""

    del assume_yes
    decision = _plan_canonical_config_preflight(cfg)
    if decision.state == "noop":
        return ("skip", decision.detail)
    return ("fail", decision.detail)


def _env_names_equal(left: str, right: str, *, platform_name: str | None = None) -> bool:
    """Compare environment names with native platform semantics."""
    platform_name = platform_name or os.name
    return left.casefold() == right.casefold() if platform_name == "nt" else left == right


_CANONICAL_GATEWAY_TOKEN_ENV = "DEFENSECLAW_GATEWAY_TOKEN"
_OPENCLAW_GATEWAY_TOKEN_ENV = "OPENCLAW_GATEWAY_TOKEN"


def _known_gateway_token_env(name: str) -> str:
    """Return the canonical spelling for a built-in gateway token env name."""
    for candidate in (_CANONICAL_GATEWAY_TOKEN_ENV, _OPENCLAW_GATEWAY_TOKEN_ENV):
        if _env_names_equal(name, candidate):
            return candidate
    return ""


def _custom_gateway_token_env(cfg) -> str:
    """Return an explicitly configured external token provider, if any."""
    gateway = getattr(cfg, "gateway", None)
    configured = str(getattr(gateway, "token_env", "") or "").strip()
    return configured if configured and not _known_gateway_token_env(configured) else ""


def _configured_gateway_data_dir(cfg) -> str:
    """Return a normalized configured data directory, never the implicit CWD."""
    raw_data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not raw_data_dir.strip():
        return ""
    try:
        if not os.path.isabs(raw_data_dir):
            # The gateway makes a relative data_dir absolute from its working
            # directory, the install home, never from where doctor runs.
            from defenseclaw.config import default_data_path

            raw_data_dir = os.path.join(os.fspath(default_data_path()), raw_data_dir)
        return os.path.abspath(raw_data_dir)
    except (OSError, ValueError):
        return ""


def _gateway_dotenv_tokens(data_dir: str) -> dict[str, str]:
    """Read the token values the Go daemon will inject into its child."""
    values: dict[str, str] = {}
    normalized_data_dir = _configured_gateway_data_dir(SimpleNamespace(data_dir=data_dir))
    if not normalized_data_dir:
        return values
    path = os.path.join(normalized_data_dir, ".env")
    try:
        body = read_regular_file_no_follow(path, max_bytes=MAX_DOTENV_BYTES)
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(b"#"):
                continue
            raw_key, separator, raw_value = line.partition(b"=")
            if not separator:
                continue
            try:
                key = raw_key.strip().decode("ascii")
            except UnicodeError:
                continue
            canonical_key = _known_gateway_token_env(key)
            if not canonical_key:
                continue
            value = raw_value.strip()
            if len(value) >= 2 and value[:1] == value[-1:] and value[:1] in {b'"', b"'"}:
                value = value[1:-1]
            try:
                decoded_value = value.decode("utf-8")
            except UnicodeError:
                continue
            normalized = _normalized_gateway_token(decoded_value)
            if normalized:
                values[canonical_key] = normalized
    except OSError:
        return {}
    return values


def _gateway_data_dir_integrity_problem(cfg) -> str:
    """Return why another local principal can replace managed state paths."""
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return "gateway data directory is unavailable"
    try:
        if is_symlink(data_dir):
            return "gateway data directory is a symbolic link or reparse point"
        info = os.lstat(data_dir)
        if getattr(info, "st_file_attributes", 0) & 0x400:
            return "gateway data directory is a symbolic link or reparse point"
        if not stat.S_ISDIR(info.st_mode):
            return "gateway data directory is not a directory"
        if os.name == "nt":
            from defenseclaw.file_permissions import windows_acl_custody_write_error

            problem = windows_acl_custody_write_error(
                data_dir,
                allow_current_user=True,
                require_current_user_owner=True,
            )
            return f"gateway data directory has unsafe ACLs ({problem})" if problem else ""
        geteuid = getattr(os, "geteuid", None)
        if callable(geteuid) and info.st_uid != geteuid():
            if info.st_uid == 0:
                return "gateway data directory is root-owned from a sudo-started gateway"
            return "gateway data directory is not owned by the current user"
        if stat.S_IMODE(info.st_mode) & 0o022:
            return "gateway data directory is writable by another local principal"
        if sys.platform == "darwin":
            acl_problem = darwin_acl_write_error(data_dir)
            if acl_problem:
                return f"gateway data directory has unsafe ACLs ({acl_problem})"
    except OSError:
        return "gateway data directory could not be safely inspected"
    return ""


def _gateway_dotenv_safety_problem(cfg) -> str:
    """Return why credential/lifecycle repair must not consume ``.env``."""
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return "gateway data directory is unavailable"
    if data_dir_problem := _gateway_data_dir_integrity_problem(cfg):
        return data_dir_problem
    path = os.path.join(data_dir, ".env")
    if not os.path.lexists(path):
        return ""
    try:
        if is_symlink(path):
            return "dotenv is a symbolic link or reparse point"
        info = os.lstat(path)
        if getattr(info, "st_file_attributes", 0) & 0x400:
            return "dotenv is a symbolic link or reparse point"
        if not stat.S_ISREG(info.st_mode):
            return "dotenv is not a regular file"
        if os.name != "nt":
            geteuid = getattr(os, "geteuid", None)
            if callable(geteuid) and info.st_uid != geteuid():
                if info.st_uid == 0:
                    return "dotenv is root-owned from a sudo-started gateway"
                return "dotenv is not owned by the current user"
        read_regular_file_no_follow(path, max_bytes=MAX_DOTENV_BYTES)
        if os.name == "nt":
            from defenseclaw.file_permissions import windows_acl_confidentiality_error

            return windows_acl_confidentiality_error(path) or ""
        geteuid = getattr(os, "geteuid", None)
        if stat.S_IMODE(info.st_mode) != 0o600:
            return "dotenv permissions are not 0600"
        if sys.platform == "darwin":
            return darwin_acl_write_error(path) or darwin_acl_confidentiality_error(path) or ""
    except OSError:
        return "dotenv could not be safely inspected"
    return ""


def _daemon_effective_gateway_token(cfg) -> tuple[str, str, str]:
    """Resolve the master token a newly started gateway child will actually use.

    The Go daemon replaces inherited gateway token variables with values from
    ``.env`` whenever that file contains them. A custom ``gateway.token_env``
    remains externally managed and retains precedence. ``OPENCLAW_GATEWAY_TOKEN``
    is the OpenClaw WebSocket credential, never the master (R-TOK), and a
    ``DEFENSECLAW_GATEWAY_TOKEN`` equal to it does not count either: the gateway
    mints a separate one. Return ``(token, env_name, source_label)`` without
    ever rendering the token itself.
    """
    gateway = getattr(cfg, "gateway", None)
    if gateway is None:
        return "", "", ""

    configured_env = str(getattr(gateway, "token_env", "") or "").strip()
    custom_env = _custom_gateway_token_env(cfg)
    if custom_env:
        custom_value = _normalized_gateway_token(os.environ.get(custom_env, ""))
        if custom_value:
            return custom_value, custom_env, "configured token provider"

    dotenv_values = _gateway_dotenv_tokens(str(getattr(cfg, "data_dir", "") or ""))
    openclaw = dotenv_values.get(_OPENCLAW_GATEWAY_TOKEN_ENV) or _normalized_gateway_token(
        os.environ.get(_OPENCLAW_GATEWAY_TOKEN_ENV, "")
    )
    canonical = dotenv_values.get(_CANONICAL_GATEWAY_TOKEN_ENV, "")
    if canonical and not (openclaw and _gateway_tokens_equal(canonical, openclaw)):
        return canonical, _CANONICAL_GATEWAY_TOKEN_ENV, "gateway dotenv"

    resolved = _normalized_gateway_token(gateway.resolved_token())
    if not resolved:
        return "", "" if _env_names_equal(configured_env, _OPENCLAW_GATEWAY_TOKEN_ENV) else configured_env, ""
    if (
        configured_env
        and not _env_names_equal(configured_env, _OPENCLAW_GATEWAY_TOKEN_ENV)
        and _gateway_tokens_equal(_normalized_gateway_token(os.environ.get(configured_env, "")), resolved)
    ):
        return resolved, configured_env, "configured environment"
    if _gateway_tokens_equal(_normalized_gateway_token(os.environ.get(_CANONICAL_GATEWAY_TOKEN_ENV, "")), resolved):
        return resolved, _CANONICAL_GATEWAY_TOKEN_ENV, "process environment"
    return resolved, "", "gateway config"


def _unreadable_gateway_dotenv(cfg) -> str:
    """Return the gateway ``.env`` path when it exists but this account cannot read it."""
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return ""
    path = os.path.join(data_dir, ".env")
    try:
        read_regular_file_no_follow(path, max_bytes=MAX_DOTENV_BYTES)
    except PermissionError:
        return path
    except OSError:
        return ""
    return ""


def _missing_gateway_token_detail(cfg) -> str:
    """Return an actionable missing-token message without false fix promises."""
    custom_env = _custom_gateway_token_env(cfg)
    if custom_env:
        return (
            f"custom token provider {custom_env!r} is empty — populate it or "
            "explicitly change gateway.token_env; auto-fix preserves custom providers"
        )
    canonical = _normalized_gateway_token(os.environ.get(_CANONICAL_GATEWAY_TOKEN_ENV, ""))
    openclaw = _normalized_gateway_token(os.environ.get(_OPENCLAW_GATEWAY_TOKEN_ENV, ""))
    if canonical and openclaw and _gateway_tokens_equal(canonical, openclaw):
        return (
            "DEFENSECLAW_GATEWAY_TOKEN holds the OpenClaw gateway token, which the DefenseClaw "
            "gateway no longer accepts as its own — run `defenseclaw doctor --fix` to generate a separate one"
        )
    # The token is in a .env this account cannot read: a new token would
    # replace the file and its other secrets (GAP-0662).
    unreadable = _unreadable_gateway_dotenv(cfg)
    if unreadable:
        return (
            f"this account cannot read {unreadable}, which holds the gateway token — "
            "restore this account's read access to it; doctor --fix does not replace it"
        )
    return "no gateway token is configured — run `defenseclaw doctor --fix` to generate and persist one"


def _cli_effective_gateway_token(cfg) -> tuple[str, str]:
    """Return the token/source normal Python gateway clients will use.

    Same ladder as ``GatewayConfig.resolved_token`` (R-TOK).
    """
    gateway = getattr(cfg, "gateway", None)
    if gateway is None:
        return "", ""
    openclaw = _normalized_gateway_token(os.environ.get(_OPENCLAW_GATEWAY_TOKEN_ENV, ""))

    def usable(value: str) -> str:
        return value if value and not (openclaw and _gateway_tokens_equal(value, openclaw)) else ""

    configured_env = str(getattr(gateway, "token_env", "") or "").strip()
    for name in (configured_env, _CANONICAL_GATEWAY_TOKEN_ENV):
        if not name or _env_names_equal(name, _OPENCLAW_GATEWAY_TOKEN_ENV):
            continue
        value = usable(_normalized_gateway_token(os.environ.get(name, "")))
        if value:
            return value, name
    literal = usable(_normalized_gateway_token(getattr(gateway, "token", "")))
    return (literal, "gateway.token") if literal else ("", "")


def _gateway_cli_token_mismatch_detail(cfg, daemon_token: str) -> str:
    """Explain a CLI-vs-daemon provider mismatch without rendering values."""
    stale_parent_names = tuple(str(name) for name in getattr(cfg, "_doctor_stale_parent_gateway_env_names", ()) if name)
    if stale_parent_names:
        name = stale_parent_names[0]
        return (
            f"gateway accepted the repaired daemon token, but the parent shell still "
            f"exports {name}; unset or update {name}, then start a new shell"
        )

    cli_token, source = _cli_effective_gateway_token(cfg)
    if not cli_token or _gateway_tokens_equal(cli_token, daemon_token):
        return ""
    if source == "gateway.token":
        return (
            "gateway accepted the daemon-effective token, but normal CLI commands "
            "resolve deprecated gateway.token differently; remove or update that "
            "config value"
        )
    return (
        f"gateway accepted the daemon-effective token, but normal CLI commands "
        f"resolve {source} differently; unset or update {source} in the parent shell"
    )


def _gateway_rotated_provider_converged(cfg) -> bool:
    """Return whether a rotated canonical token has effective precedence.

    A ``token_env`` naming ``OPENCLAW_GATEWAY_TOKEN`` is ignored by every
    resolver (R-TOK), so the canonical token has precedence then too.
    """
    configured = str(getattr(getattr(cfg, "gateway", None), "token_env", "") or "").strip()
    return not configured or bool(_known_gateway_token_env(configured))


def _hilt_observe_remediation(profiles: list[str], connector: str = "<name>") -> str:
    """How to get approval prompts, from the setting that decides the mode.

    ``guardrail mode`` edits guardrail.mode or a connector's mode, which a
    guardrail profile that sets its own mode overrides (GAP-1269).
    """
    if profiles:
        name = profiles[0] if len(profiles) == 1 else "<profile>"
        return (
            f"the guardrail profile {', '.join(profiles)} sets observe mode for this account, and "
            "'guardrail mode' does not change it: set guardrail.profiles."
            f"{name}.mode (or its connectors.<name>.mode) to action with defenseclaw config set, "
            f"or set guardrail.profiles.{name}.hilt.enabled to false; check with "
            f"defenseclaw guardrail profile explain --connector {connector}"
        )
    return (
        "switch a connector to action mode to get approval prompts "
        f"(defenseclaw guardrail mode action --connector {connector}), "
        "or turn approvals off: defenseclaw guardrail hilt off"
    )


def _profile_sets_mode(cfg, profile: str, connector: str) -> bool:
    """Whether guardrail profile *profile* sets the mode of *connector* itself."""
    from defenseclaw.connector_paths import normalize

    item = (getattr(getattr(cfg, "guardrail", None), "profiles", None) or {}).get(profile)
    if item is None:
        # Not in this config.yaml: the gateway's profile decides.
        return True
    if str(getattr(item, "mode", "") or "").strip():
        return True
    for name, override in (getattr(item, "connectors", None) or {}).items():
        if normalize(name) == normalize(connector) and str(getattr(override, "mode", "") or "").strip():
            return True
    return False


def _emit_hilt_observe_summary(observe_only: list[tuple[str, ...]], r: _DoctorResult, *, tagged: bool) -> None:
    """One Human approval row for every connector whose approvals observe mode mutes.

    Each entry is ``(connector, min_severity[, profile])``; *profile* names
    the guardrail profile that sets the observe mode, if one does.
    """
    if not observe_only:
        return
    entries = [(item[0], item[1], item[2] if len(item) > 2 else "") for item in observe_only]
    profiles = sorted({profile for _, _, profile in entries if profile})
    if len(entries) == 1:
        connector, min_sev, _profile = entries[0]
        with _doctor_label_suffix(f"[{connector}]" if tagged else ""):
            _emit(
                "warn",
                "Human approval",
                f"enabled at {min_sev}, but {connector} mode is observe",
                r=r,
                remediation=_hilt_observe_remediation(profiles, connector),
            )
        return
    levels = sorted({min_sev for _, min_sev, _ in entries})
    if len(levels) == 1:
        names = ", ".join(connector for connector, _, _ in entries)
        enabled = f"enabled at {levels[0]}"
    else:
        names = ", ".join(f"{connector} ({min_sev})" for connector, min_sev, _ in entries)
        enabled = "enabled"
    _emit(
        "warn",
        "Human approval",
        f"{enabled}, but these connectors are in observe mode, so they never ask: {names}",
        r=r,
        remediation=_hilt_observe_remediation(profiles),
    )


def _check_hilt_support(
    cfg,
    connector: str,
    r: _DoctorResult,
    *,
    observe_only: list[tuple[str, str]] | None = None,
) -> None:
    guardrail = getattr(cfg, "guardrail", None)
    # Resolve the connector's EFFECTIVE hilt + mode (per-connector override >
    # global default) so a multi-connector install reports each connector's
    # own human-approval posture, not just the primary's. Falls back to the
    # global block for older configs without the effective_* resolvers.
    hilt = getattr(guardrail, "hilt", None)
    mode_src = getattr(guardrail, "mode", "") or "observe"
    if guardrail is not None and hasattr(guardrail, "effective_hilt"):
        try:
            hilt = guardrail.effective_hilt(connector)
        except Exception:  # noqa: BLE001 — keep the global hilt block.
            pass
    if guardrail is not None and hasattr(guardrail, "effective_mode"):
        try:
            mode_src = guardrail.effective_mode(connector) or mode_src
        except Exception:  # noqa: BLE001 — keep the global mode.
            pass
    hilt_enabled = bool(getattr(hilt, "enabled", False))
    min_sev = (getattr(hilt, "min_severity", "") or "HIGH").upper()
    mode = mode_src.lower()
    from defenseclaw import policy_catalog

    block_at = policy_catalog.scope_levels(cfg, connector).block_at
    mode_profile = ""
    if getattr(guardrail, "profiles", None):
        from defenseclaw.gateway import current_user_guardrail_profile

        resolved = current_user_guardrail_profile(cfg, connector=connector)
        effective = (resolved or {}).get("effective") or {}
        profile_hilt = effective.get("hilt") or {}
        if (
            not resolved
            or resolved.get("error")
            or resolved.get("lookup_error")
            or not effective.get("mode")
            or "enabled" not in profile_hilt
        ):
            _emit(
                "warn",
                "Human approval",
                f"{connector} approval posture unknown: could not resolve the account guardrail profile",
                r=r,
                remediation="defenseclaw guardrail profile explain --connector " + connector,
            )
            return
        hilt_enabled = bool(profile_hilt["enabled"])
        min_sev = str(profile_hilt.get("min_severity") or "HIGH").upper()
        mode = str(effective["mode"]).lower()
        block_at = str(effective.get("resolved_block_at") or effective.get("block_at") or block_at)
        profile_name = str(resolved.get("profile") or "")
        if profile_name and _profile_sets_mode(cfg, profile_name, connector):
            mode_profile = profile_name
    if not hilt_enabled:
        _emit("pass", "Human approval", "disabled (default)", r=r)
        return
    if mode != "action":
        if observe_only is not None:
            # The caller prints one row for every connector in this state.
            observe_only.append((connector, min_sev, mode_profile))
            return
        _emit(
            "warn",
            "Human approval",
            f"enabled at {min_sev}, but {connector} mode is observe",
            r=r,
            remediation=_hilt_observe_remediation([mode_profile] if mode_profile else [], connector),
        )
        return

    if note := policy_catalog.inert_hilt_warning(min_sev, block_at):
        _emit("warn", "Human approval", f"{connector}: {note}", r=r)
        return

    if connector == "openclaw":
        _emit(
            "pass",
            "Human approval",
            f"OpenClaw prompts supported at {min_sev}+ (Control UI, chat channels that "
            "forward /approve, and openclaw tui from OpenClaw 2026.10.9)",
            r=r,
        )
    elif connector == "claudecode":
        _emit("pass", "Human approval", f"Claude Code PreToolUse ask supported at {min_sev}+", r=r)
    elif connector == "copilot":
        if _doctor_secure_client(cfg):
            _emit("pass", "Human approval", f"Copilot Secure Client preToolUse ask supported at {min_sev}+", r=r)
        else:
            _emit(
                "warn",
                "Human approval",
                "Copilot CLI cannot prove an approval prompt is available at preToolUse; "
                "action-mode confirmations block and audit as block (raw_action=confirm). "
                "VS Code Local has a separate native ask.",
                r=r,
            )
    elif connector == "cursor":
        _emit(
            "warn",
            "Human approval",
            "Cursor native human approval is not implemented; confirm verdicts remain "
            "attributed alerts",
            r=r,
        )
    elif connector == "codex":
        _emit(
            "warn",
            "Human approval",
            "Codex has no native ask surface here; confirm verdicts alert with raw_action preserved",
            r=r,
        )
    elif connector == "zeptoclaw":
        _emit(
            "warn",
            "Human approval",
            "ZeptoClaw has no native ask surface; confirm verdicts alert with raw_action preserved",
            r=r,
        )
    elif connector == "opencode":
        _emit(
            "warn",
            "Human approval",
            "OpenCode v1.18.10-v1.18.33 publishes permission.ask, but the DefenseClaw bridge "
            "intentionally does not implement or claim that surface",
            r=r,
        )
    elif connector in {"hermes", "devin"}:
        _emit(
            "warn",
            "Human approval",
            f"{connector} can block supported hook events but has no native human approval surface",
            r=r,
        )
    elif connector == "antigravity":
        _emit(
            "pass",
            "Human approval",
            "Antigravity documents native PreToolUse ask; no override of permission-bypass flags is claimed",
            r=r,
        )
    elif connector == "amp":
        _emit(
            "pass",
            "Human approval",
            "Amp supports native foreground confirmation on synchronous tool.call and "
            "model-bound tool.result; unavailable headless UI rejects or withholds safely",
            r=r,
        )
    else:
        _emit("warn", "Human approval", f"connector {connector!r} support is unknown", r=r)


def _configured_local_retention_days(cfg) -> int:
    """Return the configured local retention window, defaulting to 7 days."""
    observability = getattr(cfg, "observability", None)
    local = getattr(observability, "local", None)
    raw = getattr(local, "retention_days", None)
    if raw is None and isinstance(observability, dict):
        raw = (observability.get("local") or {}).get("retention_days")
    if raw is None:
        # The CLI config model does not carry observability.local, so read
        # the value the gateway honors straight from config.yaml (GAP-1329).
        raw = _config_yaml_local_retention_days(cfg)
    if raw is None:
        return 7
    try:
        days = int(raw)
    except (TypeError, ValueError):
        return 7
    return days if days >= 0 else 7


def _config_yaml_local_retention_days(cfg):
    """Read observability.local.retention_days from config.yaml, or None."""
    import yaml

    from defenseclaw.config import config_path_for_data_dir

    try:
        path = config_path_for_data_dir(getattr(cfg, "data_dir", None))
        if path.stat().st_size > 4 * 1024 * 1024:
            return None
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        return None
    observability = data.get("observability") if isinstance(data, dict) else None
    local = observability.get("local") if isinstance(observability, dict) else None
    return local.get("retention_days") if isinstance(local, dict) else None


def _human_size(num_bytes: int) -> str:
    """Render a file size so a small non-empty file never reads as 0 MiB."""
    size = max(int(num_bytes), 0)
    if size < 1024:
        return f"{size} bytes"
    if size < 1024 * 1024:
        return f"{size / 1024:.0f} KiB"
    mib = size / (1024 * 1024)
    return f"{mib:.1f} MiB" if mib < 10 else f"{mib:.0f} MiB"


def _check_audit_db(cfg, r: _DoctorResult, *, prefetched: tuple[str, str, Future] | None = None) -> None:
    _check_audit_db_store(cfg, r, prefetched=prefetched)
    _check_moved_aside_audit_stores(str(getattr(cfg, "audit_db", "") or ""), r)
    _check_unread_calls(cfg, r)


def _check_unread_calls(cfg, r: _DoctorResult) -> None:
    """Count the tool calls the gateway read only in part (ACTION-PARSE-FAILURE
    records, rel-1-0-10:GAP-0526): a shell syntax error or a shell body it could
    not resolve. Their readable statements were judged; the rest is allowed in
    the default and permissive packs, so the admin sees how many there are.
    A warning when there are any; nothing when the audit store is unreadable
    (its own check reports that)."""
    import sqlite3

    from defenseclaw.db import UNREAD_CALLS_SQL

    db_path = str(getattr(cfg, "audit_db", "") or "")
    if not db_path or not os.path.isfile(db_path):
        return
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
        try:
            count = int(conn.execute(UNREAD_CALLS_SQL).fetchone()[0] or 0)
        finally:
            conn.close()
    except sqlite3.Error:
        return
    if count == 0:
        _emit("pass", "Unread tool calls", "none recorded", r=r, check_id="doctor.guardrail.unread-calls")
        return
    _emit(
        "warn",
        "Unread tool calls",
        f"{count} tool call(s) were read only in part (ACTION-PARSE-FAILURE): a shell syntax error or a shell "
        "body that could not be resolved. Their readable statements were checked; the rest was allowed outside "
        "the strict pack",
        r=r,
        check_id="doctor.guardrail.unread-calls",
        reason_code="unread-tool-calls",
        remediation="list them: defenseclaw alerts, or search the audit log for ACTION-PARSE-FAILURE",
    )


_CARRY_OVER_NOTE_SUFFIX = ".carryover.json"
_REVIEW_BLOCK_ALLOW_LISTS = (
    "check your MCP, skill, plugin and tool block/allow entries with defenseclaw mcp list, skill list,"
    " plugin list and tool list, and block or allow them again."
)


# SQLite changes the files it opens (it can fold a WAL into the main file), so recovery
# works on a copy of the whole archive set, never on the archive itself (GAP-0575).
_ARCHIVE_COPY_FIRST = (
    "Copy the archive together with its -wal, -shm and any -journal files to a new folder before you "
    "use SQLite tools, and work on the copy."
)

_ARCHIVE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")


def _archive_header_repair() -> str:
    """Say how to write back a zeroed SQLite header on the copy, never on the
    archive (rel-1-0-2:GAP-0647; audit.ArchiveRecoveryHint says the same). It
    ends with the command, so callers put it last and add no period."""
    if os.name == "nt":
        command = (
            "PowerShell: $f=[IO.File]::OpenWrite('<copy>'); "
            '$f.Write([Text.Encoding]::ASCII.GetBytes("SQLite format 3`0"),0,16); $f.Close()'
        )
    else:
        command = "printf 'SQLite format 3\\000' | dd of=<copy> bs=16 count=1 conv=notrunc"
    return (
        "If SQLite says the copy is not a database, its first 16 bytes were zeroed: write the SQLite header back "
        f"on the copy, never on the archive, and run .recover again. To write it, run: {command}"
    )


def _archived_sidecars(archive: Path) -> str:
    """Name the -wal, -shm and -journal files archived with ``archive``, as the
    gateway's start warning does (GAP-0614)."""
    names = [suffix for suffix in _ARCHIVE_SIDECAR_SUFFIXES if Path(str(archive) + suffix).is_file()]
    if not names:
        return ""
    if len(names) == 1:
        return f" together with its {names[0]} file"
    return " together with its " + ", ".join(names[:-1]) + f" and {names[-1]} files"


def _moved_store_block_allow_summary(moved: Path) -> str:
    """Say what the gateway's note (internal/audit/corrupt_store.go) recorded
    about the block/allow entries it carried over from a moved store."""
    try:
        note = json.loads(Path(str(moved) + _CARRY_OVER_NOTE_SUFFIX).read_text(encoding="utf-8"))
        kept = int(note.get("carried_over", 0))
        error = str(note.get("error") or "")
    except (OSError, ValueError, TypeError, AttributeError):
        return (
            "started a new store; DefenseClaw cannot tell whether the old block/allow entries were carried over"
            f" (the store was moved by an earlier version that kept no record), so {_REVIEW_BLOCK_ALLOW_LISTS}"
        )
    entries = "1 block/allow entry" if kept == 1 else f"{kept} block/allow entries"
    if not error:
        return f"started a new store and carried over {entries}."
    if kept == 0:
        return (
            "started a new store, but the old block/allow lists could not be read, so 0 entries were "
            f"carried over and earlier blocks no longer apply; {_REVIEW_BLOCK_ALLOW_LISTS}"
        )
    return (
        f"started a new store and carried over {entries}, but some could not be read; "
        f"{_REVIEW_BLOCK_ALLOW_LISTS}"
    )


def _is_pre_1_0_archive(moved: Path) -> bool:
    """True when the gateway's note marks ``moved`` as a store DefenseClaw 0.x
    wrote (internal/audit/corrupt_store.go, ``pre_1_0``)."""
    try:
        note = json.loads(Path(str(moved) + _CARRY_OVER_NOTE_SUFFIX).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(note, dict) and note.get("pre_1_0") is True


def _report_pre_1_0_audit_archive(archive: Path, r: _DoctorResult) -> None:
    """A damaged 0.x store the gateway could not rebuild is an archive, not lost
    history: 1.0 starts a new audit history after a 0.x upgrade in any case, so
    this is no warning (GAP-1222)."""
    size = _human_size(sum(p.stat().st_size for p in archive.parent.glob(archive.name + "*") if p.is_file()))
    _emit(
        "pass",
        "0.x audit store archive",
        f"the audit store DefenseClaw 0.x wrote failed SQLite's integrity check during the upgrade, so it is kept as "
        f"an archive in {archive}{_archived_sidecars(archive)} ({size}). 1.0 starts a new audit history after a 0.x "
        f"upgrade in any case, and block/allow lists live in config.yaml, so they are not affected. "
        f"{_ARCHIVE_COPY_FIRST} "
        f"Then read the copy with: sqlite3 <copy> .recover. Delete {archive} and its -wal, -shm and -journal "
        f"files when you no longer need them. {_archive_header_repair()}",
        r=r,
        check_id="doctor.state.audit-db-archive",
        reason_code="audit-db-0x-archive",
    )


def _moved_aside_audit_stores(db_path: str) -> list[Path]:
    """The files named like a store the gateway moved aside next to ``db_path``
    (``<db>.corrupt-<UTC time>[-<id>]``), oldest first; doctor and status
    report them (internal/audit/corrupt_store.go, ``MovedCorruptStores``)."""
    if not db_path:
        return []
    try:
        return sorted(
            path
            for path in Path(db_path).parent.glob(Path(db_path).name + ".corrupt-*")
            if not path.name.endswith(("-wal", "-shm", "-journal", _CARRY_OVER_NOTE_SUFFIX)) and path.is_file()
        )
    except OSError:
        return []


def _reported_moved_stores(moved: list[Path]) -> list[Path]:
    """Keep the stores with the note the gateway writes next to every store it
    moves; only when none has one keep all of them (an earlier version moved
    them). A file that only has an archive's name is no record of a move, and
    reporting the newest such name pointed recovery away from the archive
    (rel-1-0-3:GAP-0106; ``ReportedMovedCorruptStores`` in Go)."""
    recorded = [path for path in moved if Path(str(path) + _CARRY_OVER_NOTE_SUFFIX).is_file()]
    return recorded or moved


def _archive_recovery_hint(archive: Path) -> str:
    """The copy-first recovery hint the gateway's start warning and
    ``defenseclaw-gateway status`` print (``audit.ArchiveRecoveryHint``). It
    ends with the repair command, so callers print nothing after it."""
    return (
        f"To read its audit records, first copy {archive} together with its -wal, -shm and any -journal files "
        "to a new folder and work only on the copy, because SQLite can change the files it opens. "
        f"Then run sqlite3 <copy> .recover on the copy. {_archive_header_repair()}"
    )


def _check_moved_aside_audit_stores(db_path: str, r: _DoctorResult) -> None:
    """Report audit stores the gateway moved aside as corrupt.

    The gateway renames a corrupt store to ``<db>.corrupt-<UTC time>`` and
    starts a new one; only its log said so, so the reset audit history went
    unnoticed.
    """
    moved = _moved_aside_audit_stores(db_path)
    archives = [path for path in moved if _is_pre_1_0_archive(path)]
    if archives:
        _report_pre_1_0_audit_archive(archives[-1], r)
    moved = _reported_moved_stores([path for path in moved if path not in archives])
    if not moved:
        return
    newest = moved[-1]
    size = _human_size(sum(p.stat().st_size for p in newest.parent.glob(newest.name + "*") if p.is_file()))
    count = f"{len(moved)} corrupt audit stores were" if len(moved) > 1 else "the audit store was corrupt and was"
    recover = f"{_ARCHIVE_COPY_FIRST} Then recover them from the copy with: sqlite3 <copy> .recover"
    if shutil.which("sqlite3") is None:
        recover += " (sqlite3 is not installed; get the command-line tool from https://sqlite.org/download.html)"
    _emit(
        "warn",
        "Audit store moved aside",
        f"{count} moved aside by the gateway, which {_moved_store_block_allow_summary(newest)} "
        f"Older audit records stay in {newest}{_archived_sidecars(newest)} ({size}). {recover}. "
        f"Delete {newest} and its -wal, -shm and -journal files when they are no longer needed. "
        f"{_archive_header_repair()}",
        r=r,
        check_id="doctor.state.audit-db-moved-aside",
        reason_code="audit-db-moved-aside",
        remediation=(
            f"copy {newest} with its -wal, -shm and any -journal files to a new folder, "
            "write a zeroed SQLite header back on the copy if SQLite says it is not a database, "
            "then run sqlite3 <copy> .recover on the copy"
        ),
    )


def _folder_custody_text(
    reason: str, path: str, data_dir: str, what: str = "the audit database", itself: str = "the database"
) -> tuple[str, str]:
    """Detail and fix for a file (``what``) whose folders failed the private-custody check.

    Restoring the file from a backup does not help there: the folders are
    what need fixing, and the file was not touched (GAP-0300 for the audit
    database, GAP-0344 for the device key).
    """
    from defenseclaw.doctor_recovery import RecoveryRefusedError, _controlled_directory_paths

    try:
        chain = _controlled_directory_paths(data_dir, os.path.dirname(path))
    except RecoveryRefusedError:
        chain = (data_dir,)
    if reason == "directory-chain-is-writable-by-others":
        writable = []
        for folder in chain:
            with contextlib.suppress(OSError):
                if stat.S_IMODE(os.lstat(folder).st_mode) & 0o022:
                    writable.append(folder)
        folders = writable or [data_dir]
        return (
            f"{', '.join(folders)} can be written by other accounts, so {what} in it is not trusted; "
            f"{itself} itself is untouched ({reason})",
            "chmod go-w " + " ".join(shlex.quote(folder) for folder in folders),
        )
    if reason == "directory-owner-mismatch":
        return (
            f"a folder of {data_dir} on the way to {what} belongs to another account ({reason})",
            f"make {data_dir} and the folders in it yours (chown), then run 'defenseclaw doctor' again",
        )
    return (
        f"the folders that hold {what} failed the private custody check ({reason})",
        f"keep {data_dir} a private folder of your own (chmod 700 {shlex.quote(data_dir)}), "
        "then run 'defenseclaw doctor' again",
    )


_AUDIT_STORE_REOPEN_REPAIR_ID = "doctor.state.audit-db.reopen"


def _audit_store_replaced(health: dict | None) -> bool:
    entry = health.get("audit_store") if isinstance(health, dict) else None
    return isinstance(entry, dict) and entry.get("state") == "replaced"


def _check_live_audit_store(health: dict | None, r: _DoctorResult) -> None:
    """FAIL when the running gateway writes to an audit.db that was deleted or
    replaced on disk: every new audit record is lost while the file on disk
    looks healthy (GAP-0325)."""
    if _audit_store_replaced(health):
        _emit(
            "fail",
            "Audit store",
            "the running gateway writes to an audit.db that was deleted or replaced on disk, "
            "so new audit records are lost",
            r=r,
            check_id="doctor.state.audit-db.live",
            reason_code="audit-db-replaced-while-running",
            remediation="restart the gateway: defenseclaw-gateway restart (doctor --fix --yes restarts it)",
        )


def _gateway_health_probe(cfg, **kwargs) -> tuple[int, str]:
    """Read gateway health only from a verified accepting process."""
    trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        return 0, f"gateway listener identity is unverified: {trust.detail}"
    return _http_probe(_gateway_api_url(cfg, "/health"), bound_peer=trust, **kwargs)


def _live_gateway_health(cfg) -> dict | None:
    code, body = _gateway_health_probe(
        cfg,
        timeout=5.0,
        response_limit=_HEALTH_DOCUMENT_MAX_BYTES,
        allow_truncation=False,
        bypass_proxy=True,
    )
    if code != 200:
        return None
    try:
        document = json.loads(body)
    except (TypeError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def _fix_audit_store_reopen(cfg, *, assume_yes: bool, plan_only: bool = False) -> tuple[str, str]:
    """Restart a gateway whose audit.db was deleted or replaced under it."""
    if not _audit_store_replaced(_live_gateway_health(cfg)):
        return ("skip", "the running gateway writes to the audit.db on disk")
    if plan_only:
        return ("plan", "restart the gateway so it opens the audit.db on disk again")
    if not assume_yes and not click.confirm(
        "    Restart the gateway so it opens the audit.db on disk again?", default=True
    ):
        return ("skip", "declined by user")
    trust = _trusted_gateway_listener_for_lifecycle(cfg)
    if not trust.trusted:
        return ("fail", f"{trust.detail}; run `defenseclaw-gateway restart`")
    repaired, detail = _repair_gateway_lifecycle(cfg, start_if_stopped=False)
    if not repaired:
        return ("fail", f"could not restart the gateway ({detail}); run `defenseclaw-gateway restart`")
    return ("pass", "restarted the gateway; it writes to the audit.db on disk again")


def _audit_db_exposing_modes(db_path: str) -> list[tuple[str, int]]:
    """(path, mode) of audit.db and its directory when other accounts may read them (POSIX)."""
    if os.name == "nt" or not db_path:
        return []
    found: list[tuple[str, int]] = []
    for path in (db_path, os.path.dirname(db_path)):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISLNK(info.st_mode) and stat.S_IMODE(info.st_mode) & 0o077:
            found.append((path, stat.S_IMODE(info.st_mode)))
    return found


def _data_dir_writer_problem(path: str) -> str | None:
    """Why another account may write the data directory by ACL, else None.

    Windows: the write custody check of ``doctor_recovery`` (current-user
    owner, only trusted writers). macOS: an extended ACL write grant. Other
    platforms have no ACL beyond the mode bits the caller checks.
    """
    from defenseclaw.file_permissions import darwin_acl_write_error, windows_acl_custody_write_error

    if os.name == "nt":
        return windows_acl_custody_write_error(path, allow_current_user=True, require_current_user_owner=True)
    return darwin_acl_write_error(path)


# BUILTIN\Administrators: the default owner of what an elevated token creates.
_WINDOWS_ADMINISTRATORS_SID = "S-1-5-32-544"


def _administrators_owner_step(data_dir: str, paths: list[str]) -> str:
    """The cause and the fix for private files the Administrators group owns.

    The fix names the account by its SID (icacls ``*SID``): USERDOMAIN can
    name another account's domain (an SSH session on dc-win2 had DCLAB for a
    local Administrator), and icacls then gave the files to that account.
    """
    from defenseclaw.file_permissions import _windows_current_user_sid

    try:
        account = "*" + _windows_current_user_sid()
    except (OSError, ValueError):
        account = os.environ.get("USERNAME", "").strip() or "<your account>"
    return (
        ", ".join(paths) + " belong to the Administrators group because DefenseClaw ran from an elevated "
        "administrator session; from an elevated prompt run: "
        f'icacls "{data_dir}" /setowner "{account}" /T /C /Q, then defenseclaw doctor'
    )


def _check_private_file_exposure(cfg, r: _DoctorResult) -> None:
    """FAIL when other local accounts can read DefenseClaw secrets or state.

    .env holds the gateway token and device.key the device identity; only the
    repair planner noticed a world-readable .env, so plain doctor reported all
    passed (GAP-0336).
    """
    from defenseclaw.file_permissions import windows_acl_confidentiality_error

    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir or _doctor_managed(cfg):
        # Managed installs own their file modes; Secure Client keeps its rows.
        return
    gateway = getattr(cfg, "gateway", None)
    dotenv = os.path.join(data_dir, ".env")
    targets = (
        (dotenv, False),
        (str(getattr(gateway, "device_key_file", "") or os.path.join(data_dir, "device.key")), False),
        (str(getattr(cfg, "audit_db", "") or os.path.join(data_dir, "audit.db")), False),
        (data_dir, True),
    )
    exposed: list[str] = []
    unverified: list[str] = []
    files: list[str] = []
    admin_owned: list[str] = []
    dotenv_requires_review = False
    # Another account that can write the data directory can replace the
    # private files in it, so this fails like an exposed file (GAP-1329).
    directory_writable = directory_acl_writable = False
    for path, is_dir in targets:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            unverified.append(f"{path} (cannot inspect)")
            continue
        if stat.S_ISLNK(info.st_mode):
            continue
        if path == dotenv:
            try:
                read_regular_file_no_follow(path, max_bytes=MAX_DOTENV_BYTES)
            except PermissionError:
                unverified.append(f"{path} (cannot read)")
            except OSError:
                # A size or file-type refusal does not erase the mode finding.
                unverified.append(f"{path} (cannot safely read)")
        if is_dir:
            # The same write custody the recovery planner requires of the
            # data directory: a Windows ACL or a macOS extended ACL can let
            # another account replace private state behind private mode bits.
            writer = _data_dir_writer_problem(path)
            if writer and _acl_inspection_unavailable(writer):
                unverified.append(f"{path} ({writer})")
            elif writer:
                exposed.append(f"{path} (unsafe {'Windows' if os.name == 'nt' else 'extended'} ACL: {writer})")
                directory_writable = directory_acl_writable = True
        if os.name == "nt":
            problem = None if is_dir else windows_acl_confidentiality_error(path)
            if problem:
                if _acl_inspection_unavailable(problem):
                    unverified.append(f"{path} ({problem})")
                else:
                    exposed.append(f"{path} (unsafe Windows ACL: {problem})")
                    files.append(path)
                    if f"owner SID {_WINDOWS_ADMINISTRATORS_SID} " in problem:
                        admin_owned.append(path)
                    if path == dotenv and ("write" in problem.lower() or "owner SID" in problem):
                        dotenv_requires_review = True
            continue
        mode = stat.S_IMODE(info.st_mode)
        if is_dir and mode & 0o022:
            directory_writable = True
        if mode & 0o077:
            exposed.append(f"{path} (mode {mode:04o})")
            if not is_dir:
                files.append(path)
                if path == dotenv and mode & 0o022:
                    dotenv_requires_review = True
    if not exposed and not unverified:
        _emit(
            "pass",
            "Private files",
            "only this account can read .env, device.key, audit.db and the data directory",
            r=r,
            check_id="doctor.state.private-files",
        )
        return
    steps = []
    if dotenv in files:
        if dotenv_requires_review:
            steps.append(
                f"review {dotenv}, replace it securely, then rotate its gateway token and other credentials"
            )
        else:
            steps.append("defenseclaw doctor --fix --yes (rotates the exposed gateway token and makes .env private)")
    if unverified:
        steps.append(
            "restore this account's read access; inspect ownership and permissions for " + ", ".join(unverified)
        )
    others = [path for path in files if path != dotenv]
    # doctor.state.private-files.protect (GAP-0560) removes read access for
    # other accounts; another unsafe Windows ACL, such as a write grant or
    # another owner, needs a review (GAP-0715).
    fixable = [path for path in others if os.name != "nt" or _private_state_file_exposed(path)]
    review = [path for path in others if path not in fixable and path not in admin_owned]
    if admin_owned:
        # An elevated token names Administrators as the owner of what it
        # creates; this CLI now creates files as the user (windows_owner), but
        # files an earlier elevated run made keep that owner (GAP-0050).
        steps.append(_administrators_owner_step(data_dir, admin_owned))
    if fixable:
        steps.append("defenseclaw doctor --fix --yes (makes " + ", ".join(fixable) + " private)")
    if review:
        steps.append("review ownership and remove untrusted permissions on " + ", ".join(review))
    if os.name != "nt" and any(item.startswith(f"{data_dir} (mode ") for item in exposed):
        steps.append(f"chmod 700 {data_dir}")
    if directory_acl_writable:
        steps.append(
            f"remove other accounts' write access to {data_dir}"
            + (" (chmod -N removes a macOS extended ACL)" if os.name != "nt" else " (review its ACL and owner)")
        )
    _emit(
        "fail" if files or directory_writable else "warn",
        "Private files",
        "; ".join(
            part for part in (
                "private files are unsafe: " + ", ".join(exposed) if exposed else "",
                "could not inspect private files: " + ", ".join(unverified) if unverified else "",
            ) if part
        ),
        r=r,
        check_id="doctor.state.private-files",
        reason_code="private-files-exposed" if exposed else "private-files-unverified",
        remediation="; ".join(steps),
    )


# The install-lock rule of the per-user OpenCode and Amp plugins
# (installLockState) and doctor. Both plugins hold back a healthy gateway's
# answer while an install may be running, so a lock a killed installer left
# blocked them for good. An interrupted install keeps its lock on purpose,
# next to one of these records, until the installer runs again.
_INSTALL_RECOVERY_RECORDS = ("previous.new", ".repair", ".rollback-hold", ".lifecycle-txn.json")
# The owner record install.sh and install.ps1 write beside the lock's pid:
# the installer's process identity (hookexec InstallLockIdentityName).
_INSTALL_LOCK_IDENTITY_NAME = "proc-start"
# A takeover claim in a lock (install.sh take_lock, install.ps1): its pid,
# then its process identity. Doctor claims a stale lock the same way before
# it removes it, so it and an installer never both take one.
_INSTALL_LOCK_CLAIM_PREFIX = "claim-"


def _process_ended(pid: int) -> bool:
    """A process that has exited but keeps its pid: a zombie its parent has not reaped.

    It keeps its start (_process_identity) and still answers a signal, but
    it runs nothing, so its install lock is no lock (hookexec
    procidentity.Ended). Windows (pid_alive) reads the exit code of a
    process object a handle keeps. False when the system does not say.
    """
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
                line = handle.read()
        except OSError:
            return False
        end = line.rfind(")")
        fields = line[end + 1 :].split()
        return end >= 0 and bool(fields) and fields[0] in ("Z", "X", "x")
    if sys.platform == "darwin":
        try:
            out = subprocess.run(
                ["/bin/ps", "-o", "stat=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return out.returncode == 0 and out.stdout.strip().startswith("Z")
    return False


def _pid_running(pid: int) -> bool:
    from defenseclaw.process_liveness import pid_alive

    return pid_alive(pid) and not _process_ended(pid)


def _process_identity(pid: int) -> str | None:
    """Process pid as install.sh and install.ps1 record their own in a lock.

    What the system keeps of the process's creation, which no clock step
    moves (hookexec procidentity): on Linux "<boot_id> <starttime>" (field
    22 of /proc/<pid>/stat), on macOS its creation second as
    ``LC_ALL=C TZ=UTC ps -o lstart=`` prints it, on Windows its creation
    FILETIME in decimal. None when the system does not say.
    """
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as handle:
                boot = handle.read().strip()
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
                line = handle.read()
        except OSError:
            return None
        end = line.rfind(")")
        fields = line[end + 1 :].split()
        if end < 0 or len(fields) < 20 or not fields[19].isdigit() or not re.fullmatch(r"[0-9a-f-]+", boot):
            return None
        return f"{boot} {fields[19]}"
    if sys.platform == "darwin":
        try:
            out = subprocess.run(
                ["/bin/ps", "-o", "lstart=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                env={"LC_ALL": "C", "TZ": "UTC", "PATH": "/usr/bin:/bin"},
            )
        except (OSError, subprocess.SubprocessError):
            return None
        fields = out.stdout.split()
        return " ".join(fields) if out.returncode == 0 and len(fields) == 5 else None
    if os.name == "nt":  # pragma: no cover - Windows only
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel32.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            times = [wintypes.FILETIME() for _ in range(4)]
            if not kernel32.GetProcessTimes(handle, *(ctypes.byref(item) for item in times)):
                return None
            ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
            return str(ticks) if ticks else None
        finally:
            kernel32.CloseHandle(handle)
    return None


# How much later than its pid file was written a record-less lock's process
# may have started and still be its installer (every release writes the pid
# right after it makes the folder; times have a coarse resolution): hookexec
# installLockLegacySlack, install.sh lock_owner_live.
_INSTALL_LOCK_LEGACY_SLACK = 2.0


def _process_started(pid: int) -> float | None:
    """The epoch second process pid started (hookexec procidentity.StartTime), or None.

    Linux: boot time (btime of /proc/stat) plus field 22 of /proc/<pid>/stat
    in clock ticks; macOS: its creation second (_process_identity); Windows:
    its creation FILETIME (_process_identity).
    """
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/stat", encoding="ascii", errors="replace") as handle:
                btime = next((line.split()[1] for line in handle if line.startswith("btime ")), "")
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
                line = handle.read()
            hz = os.sysconf("SC_CLK_TCK")
        except (OSError, ValueError, IndexError):
            return None
        end = line.rfind(")")
        fields = line[end + 1 :].split()
        if end < 0 or len(fields) < 20 or not fields[19].isdigit() or not btime.isdigit() or hz <= 0:
            return None
        return int(btime) + int(fields[19]) / hz
    identity = _process_identity(pid)
    if identity is None:
        return None
    if sys.platform == "darwin":
        try:
            started = datetime.strptime(identity, "%a %b %d %H:%M:%S %Y")
        except ValueError:
            return None
        return started.replace(tzinfo=timezone.utc).timestamp()
    if os.name == "nt" and identity.isdigit():  # pragma: no cover - Windows only
        return (int(identity) - 116_444_736_000_000_000) / 10_000_000
    return None


def _legacy_install_lock_pid_reused(lock: str, pid: int, held: _HeldInstallLock | None = None) -> bool:
    """A lock without a proc-start record (1.0.2-1.0.4) whose pid a later process got.

    Its pid names a process that started more than the slack after the pid
    file was written, so the installer that wrote it is gone and the lock is
    stale (lead decision 2026-10-26 13:58, GAP-1465 and GAP-2057; the rule of
    hookexec legacyInstallLockPIDReused and install.sh lock_owner_live). The
    pid file's time, not the folder's: doctor's own takeover claim
    (_claim_install_lock) changes the folder before it checks again. A live
    installer started before its lock. A time that cannot be read keeps the
    lock.
    """
    try:
        if held is not None and held.dir_fd is not None:
            info = os.stat("pid", dir_fd=held.dir_fd, follow_symlinks=False)
        else:
            info = os.lstat(os.path.join(lock, "pid"))
    except OSError:
        return False
    started = _process_started(pid)
    return started is not None and started > info.st_mtime + _INSTALL_LOCK_LEGACY_SLACK


def _install_lock_file(lock: str, name: str, limit: int, held: _HeldInstallLock | None = None) -> tuple[str, str]:
    """("absent" | "valid" | "invalid" | "unreadable", text) of a small owner file in the lock.

    "invalid" is anything but a regular file of at most limit bytes. With
    held (_open_install_lock), the file is read in that very folder: through
    its descriptor on POSIX, by a path the held folder pins on Windows.
    """
    dir_fd = held.dir_fd if held is not None else None
    path = os.path.join(lock, name)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False) if dir_fd is not None else os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return ("invalid", "")
        fd = os.open(name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(path, flags)
        try:
            data = os.read(fd, limit + 1)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return ("absent", "")
    except OSError as exc:
        return ("invalid", "") if exc.errno == errno.ELOOP else ("unreadable", "")
    if len(data) > limit:
        return ("invalid", "")
    return ("valid", data.decode("ascii", errors="replace").strip())


def _install_lock_state(folder: str, held: _HeldInstallLock | None = None) -> tuple[str, str]:
    """("none" | "stale" | "recovery" | "held", detail) of the lock in folder.

    The one rule of every per-user hook (hookexec installLockStale). It reads
    no clock but the lock's own time: the installer is gone when the lock
    is a folder and its pid names no process or one that has ended (a
    zombie), or doctor's own (no reader writes a lock), or another process
    than its proc-start record names (a reused pid), or, for a lock without
    a proc-start record (1.0.2-1.0.4), a process that started after its pid
    file was written (_legacy_install_lock_pid_reused). Such a lock is
    "stale", or "recovery" when an interrupted-install record sits beside it
    (hookexec InstallRecoveryPending: the next installer run finishes or
    undoes that install, so doctor --fix leaves it). A live installer keeps
    its lock ("held") for as long as it runs, records or not; so do a lock
    without a valid pid, a record-less lock whose pid names a process that
    started before its pid file was written and an owner whose identity or
    start cannot be read. With held, the owner files are read in the folder
    doctor holds open, whatever the path names now (_fix_stale_install_lock).
    """
    lock = os.path.join(folder, ".install.lock")
    if held is None:
        try:
            info = os.lstat(lock)
        except FileNotFoundError:
            return ("none", "")
        except OSError as exc:
            return ("held", f"{lock} cannot be inspected ({exc.strerror or exc})")
        if not stat.S_ISDIR(info.st_mode):
            return ("held", f"{lock} is not a folder")
    recovery = ""
    for record in _INSTALL_RECOVERY_RECORDS:
        path = os.path.join(folder, record)
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            return ("held", f"{path} cannot be inspected")
        recovery = path
        break

    def gone(detail: str) -> tuple[str, str]:
        if recovery:
            return ("recovery", f"{lock} is kept by an interrupted install ({recovery}); its installer is gone")
        return ("stale", detail)

    pid_file = os.path.join(lock, "pid")
    pid_state, text = _install_lock_file(lock, "pid", 64, held)
    if pid_state == "invalid":
        return ("held", f"{pid_file} is not a pid file")
    if pid_state == "unreadable":
        return ("held", f"{pid_file} cannot be read")
    pid = int(text) if re.fullmatch(r"[1-9][0-9]{0,9}", text) else 0
    if not pid or pid > 2_147_483_647:
        return (
            "held",
            f"{lock} names no installer pid yet; if no install is running, run the installer again to clear it",
        )
    if pid == os.getpid():
        return gone(f"{lock} names pid {pid}, this process; its installer is gone")
    if not _pid_running(pid):
        return gone(f"{lock} names installer pid {pid}, which is no longer running")
    record_state, record = _install_lock_file(lock, _INSTALL_LOCK_IDENTITY_NAME, 128, held)
    if record_state == "valid" and record:
        current = _process_identity(pid)
        if current is not None and current != record:
            return gone(
                f"{lock} names pid {pid}, another process than the installer that wrote it; its installer is gone"
            )
    elif record_state == "absent" and _legacy_install_lock_pid_reused(lock, pid, held):
        return gone(f"{lock} names pid {pid}, a process that started after the lock was made; its installer is gone")
    return ("held", f"an installer (pid {pid}) holds {lock}")


_INSTALL_RUNNING_NOTE = "an upgrade is in progress, so this may be the installer at work"
_INSTALL_RUNNING_NEXT = "wait for the installer to end, then run: defenseclaw doctor"


def _install_lock_installer_pid(folder: str) -> int:
    """The pid of the running installer a "held" lock names, or 0 (GAP-1068).

    Of the "held" states of _install_lock_state, only the last has a valid
    pid file whose process runs: the others name no pid or one that cannot
    be read. So a "held" lock with such a pid is held by its live installer.
    """
    state, text = _install_lock_file(os.path.join(folder, ".install.lock"), "pid", 64)
    pid = int(text) if state == "valid" and re.fullmatch(r"[1-9][0-9]{0,9}", text) else 0
    if not pid or pid > 2_147_483_647 or pid == os.getpid():
        return 0
    return pid if _pid_running(pid) else 0


def _install_lock_folders(cfg) -> list[str]:
    """The data directory and the installer's home, the folders the plugins check."""
    home = os.environ.get("DEFENSECLAW_HOME") or os.path.join(os.path.expanduser("~"), ".defenseclaw")
    folders: list[str] = []
    for folder in (_configured_gateway_data_dir(cfg), home):
        if not folder:
            continue
        folder = os.path.abspath(folder)
        if any(_same_install_folder(folder, seen) for seen in folders):
            continue
        folders.append(folder)
    return folders


def _same_install_folder(left: str, right: str) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError:
        return os.path.normcase(os.path.normpath(left)) == os.path.normcase(os.path.normpath(right))


def _check_install_lock(cfg, r: _DoctorResult) -> None:
    """WARN on an install lock that is still there (oss-outage-open round h).

    Hooks close outages, and OpenCode and Amp in the strict tier hold answered
    calls, while an install may be running; a stale lock (its installer
    proven gone) is no lock to them and is removed by
    doctor.install.stale-lock.clear. The lock of an interrupted install whose
    installer is gone holds no tool call either (GAP-1024): calls follow the
    outage rule, the strict tier blocks them, and no hook or watchdog starts
    the gateway until the installer runs again (GAP-2082, GAP-2092).
    """
    if _doctor_managed(cfg):
        return
    for folder in _install_lock_folders(cfg):
        state, detail = _install_lock_state(folder)
        if state == "none":
            continue
        if state == "stale":
            _emit(
                "warn",
                "Install lock",
                f"{detail}; hooks ignore it, so it holds no tool call",
                r=r,
                check_id="doctor.install.lock",
                reason_code="install-lock-stale",
                remediation="defenseclaw doctor --fix --yes (removes the install lock the stopped installer left)",
            )
        elif state == "recovery":
            _emit(
                "warn",
                "Install lock",
                f"{detail}; hooks hold no tool call for it (the strict tier blocks them), "
                "and no hook starts the gateway until the installer runs again",
                r=r,
                check_id="doctor.install.lock",
                reason_code="install-lock-interrupted-install",
                remediation="run the DefenseClaw installer again to finish or undo the interrupted install",
            )
        elif _install_lock_installer_pid(folder):
            # GAP-1068: `defenseclaw upgrade` on Windows ends while its
            # installer still runs, so this is often the first doctor run
            # of an upgrade in progress. Say so once, and read the rows after
            # it as that (_emit).
            running = (
                f"an upgrade is in progress: {detail}; it stops the gateway and starts it again, "
                "and hooks hold tool calls until it is done"
            )
            _emit(
                "warn",
                "Install lock",
                running,
                r=r,
                check_id="doctor.install.lock",
                reason_code="install-in-progress",
                remediation=_INSTALL_RUNNING_NEXT,
            )
            r.install_running = running
        else:
            _emit(
                "warn",
                "Install lock",
                f"{detail}; hooks hold tool calls until the install is done",
                r=r,
                check_id="doctor.install.lock",
                reason_code="install-lock-held",
                remediation="wait for the installer to finish; if it has stopped, run the installer again",
            )


@dataclass
class _HeldInstallLock:
    """An install lock folder doctor holds open (_open_install_lock).

    identity is the folder's file identity: (st_dev, st_ino) on POSIX, the
    volume serial and file index on Windows.
    """

    identity: tuple[int, int]
    dir_fd: int | None = None
    handle: int | None = None


def _open_install_lock(lock: str, *, pin: bool = False) -> _HeldInstallLock | None:
    """Hold the lock folder itself open, or None when lock is no plain folder.

    On POSIX a descriptor of the folder (no link followed): doctor reads and
    removes the owner files through it, so it never touches a folder an
    installer put at the path since, and the open folder keeps its inode, so
    no new folder gets its identity while doctor holds it. On Windows a
    handle; with pin it shares no delete access, so no other process can
    remove or rename the folder (an installer's takeover fails, and the
    folder stays at its path) until doctor closes it, and the handle removes
    exactly that folder (_remove_held_install_lock). Raises OSError when the
    folder cannot be opened.
    """
    if os.name != "nt":
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            dir_fd = os.open(lock, flags)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None
            raise
        info = os.fstat(dir_fd)
        return _HeldInstallLock(identity=(info.st_dev, info.st_ino), dir_fd=dir_fd)
    import ctypes  # pragma: no cover - Windows only
    from ctypes import wintypes

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    kernel32.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ByHandleFileInformation))
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    # FILE_READ_ATTRIBUTES, plus DELETE to remove it by this handle; share
    # read and write, and delete only when not pinned.
    access = 0x80 | (0x00010000 if pin else 0)
    share = 0x1 | 0x2 | (0 if pin else 0x4)
    # OPEN_EXISTING; FILE_FLAG_BACKUP_SEMANTICS (a folder), FILE_FLAG_OPEN_REPARSE_POINT (no link followed).
    handle = kernel32.CreateFileW(lock, access, share, None, 3, 0x02000000 | 0x00200000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        code = ctypes.get_last_error()
        if code in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
            return None
        raise ctypes.WinError(code)
    info = _ByHandleFileInformation()
    if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        code = ctypes.get_last_error()
        kernel32.CloseHandle(handle)
        raise ctypes.WinError(code)
    # FILE_ATTRIBUTE_DIRECTORY, and no FILE_ATTRIBUTE_REPARSE_POINT (a junction or link).
    if not info.dwFileAttributes & 0x10 or info.dwFileAttributes & 0x400:
        kernel32.CloseHandle(handle)
        return None
    identity = (int(info.dwVolumeSerialNumber), (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow))
    return _HeldInstallLock(identity=identity, handle=int(handle))


def _close_install_lock(held: _HeldInstallLock) -> None:
    if held.dir_fd is not None:
        os.close(held.dir_fd)
        held.dir_fd = None
    if held.handle is not None:  # pragma: no cover - Windows only
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel32.CloseHandle(held.handle)
        held.handle = None


def _install_lock_entries(lock: str, held: _HeldInstallLock) -> list[str]:
    return sorted(os.listdir(held.dir_fd if held.dir_fd is not None else lock))


def _install_lock_owner(lock: str, held: _HeldInstallLock, claim: str = "") -> tuple:
    """What the held lock records of its owner: its entries and owner files.

    A stale decision holds only for this record and the folder's identity:
    an installer that took the lock over since, in place or by a new folder,
    or that claimed it to, changes one of them (_fix_stale_install_lock).
    Doctor's own claim is not part of it.
    """
    return (
        held.identity,
        tuple(name for name in _install_lock_entries(lock, held) if name != claim),
        tuple(_install_lock_file(lock, name, 128, held) for name in ("pid", "started", _INSTALL_LOCK_IDENTITY_NAME)),
    )


def _claim_install_lock(lock: str, held: _HeldInstallLock) -> str:
    """Put doctor's takeover claim in the held lock (install.sh take_lock); its name.

    The claim is written apart and put in place by one rename, so a reader
    never sees half of it. Raises OSError when it cannot be written.
    """
    claim = f"{_INSTALL_LOCK_CLAIM_PREFIX}{os.getpid()}-{secrets.token_hex(4)}"
    body = f"{os.getpid()}\n{_process_identity(os.getpid()) or ''}\n".encode("ascii", errors="replace")
    part = "." + claim
    dir_fd = held.dir_fd
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    if dir_fd is not None:
        fd = os.open(part, flags, 0o600, dir_fd=dir_fd)
    else:
        fd = os.open(os.path.join(lock, part), flags, 0o600)
    try:
        os.write(fd, body)
    finally:
        os.close(fd)
    if dir_fd is not None:
        os.rename(part, claim, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    else:
        os.rename(os.path.join(lock, part), os.path.join(lock, claim))
    return claim


def _unclaim_install_lock(lock: str, held: _HeldInstallLock, claim: str) -> None:
    for name in (claim, "." + claim):
        try:
            if held.dir_fd is not None:
                os.unlink(name, dir_fd=held.dir_fd)
            else:
                os.unlink(os.path.join(lock, name))
        except OSError:
            continue


def _install_lock_claimed(lock: str, held: _HeldInstallLock, claim: str) -> bool:
    """Another run's live takeover claim is in the held lock (install.sh lock_claim_live).

    A claim whose pid names no other running process is none; one whose
    identity cannot be read holds.
    """
    for name in _install_lock_entries(lock, held):
        if not name.startswith(_INSTALL_LOCK_CLAIM_PREFIX) or name == claim:
            continue
        state, text = _install_lock_file(lock, name, 128, held)
        if state != "valid":
            continue
        lines = text.splitlines()
        pid_text = lines[0].strip() if lines else ""
        if not re.fullmatch(r"[1-9][0-9]{0,9}", pid_text):
            continue
        pid = int(pid_text)
        if pid == os.getpid() or pid > 2_147_483_647 or not _pid_running(pid):
            continue
        recorded = lines[1].strip() if len(lines) > 1 else ""
        current = _process_identity(pid) if recorded else None
        if not recorded or current is None or current == recorded:
            return True
    return False


def _stale_install_lock(folder: str) -> tuple | None:
    """The owner record (_install_lock_owner) of the stale lock in folder, or None."""
    lock = os.path.join(folder, ".install.lock")
    try:
        held = _open_install_lock(lock)
    except OSError:
        return None
    if held is None:
        return None
    try:
        if _install_lock_state(folder, held)[0] != "stale":
            return None
        return _install_lock_owner(lock, held)
    except OSError:
        return None
    finally:
        _close_install_lock(held)


def _remove_held_install_lock(lock: str, held: _HeldInstallLock, names: tuple[str, ...], claim: str) -> str:
    """Remove the held lock folder and its owner files: "removed", "changed" or why not.

    Only the entries doctor checked (names) go, its pid first, so a hook
    reads the lock as held (no installer pid yet), never as missing, until
    the folder itself goes; doctor's claim (claim) goes last. A file an
    installer put there since stays, and so does the folder then. A lock
    with a folder inside is left whole. On POSIX the files go through the
    descriptor, and the folder goes only while the path still names it; on
    Windows the pinned handle removes it.
    """
    dir_fd = held.dir_fd
    for name in names:
        if dir_fd is not None:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        else:
            info = os.lstat(os.path.join(lock, name))
        if stat.S_ISDIR(info.st_mode):
            return f"{lock} holds a folder ({name}); it was left in place"
    for name in [*sorted(names, key=lambda item: item != "pid"), claim]:
        try:
            if dir_fd is not None:
                os.unlink(name, dir_fd=dir_fd)
            else:
                os.unlink(os.path.join(lock, name))
        except FileNotFoundError:
            continue
    if dir_fd is not None:
        try:
            info = os.lstat(lock)
        except FileNotFoundError:
            return "removed"
        # The descriptor keeps this folder's inode: another identity at the
        # path is a lock an installer took since, which stays.
        if (info.st_dev, info.st_ino) != held.identity:
            return "changed"
        try:
            os.rmdir(lock)
        except FileNotFoundError:
            return "removed"
        except OSError as exc:
            if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                return "changed"
            raise
        return "removed"
    import ctypes  # pragma: no cover - Windows only
    from ctypes import wintypes

    class _FileDispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.SetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    disposition = _FileDispositionInfo(True)
    # FileDispositionInfo: the folder goes when doctor closes the handle.
    if not kernel32.SetFileInformationByHandle(held.handle, 4, ctypes.byref(disposition), ctypes.sizeof(disposition)):
        code = ctypes.get_last_error()
        if code == 145:  # ERROR_DIR_NOT_EMPTY
            return "changed"
        raise ctypes.WinError(code)
    return "removed"


def _fix_stale_install_lock(cfg, *, assume_yes: bool, plan_only: bool = False) -> tuple[str, str]:
    """Remove an install lock whose installer is proven gone (_install_lock_state).

    The stale decision is bound to the lock it was made on: the folder's
    file identity and its owner record (_install_lock_owner). After the
    prompt doctor holds the folder open, puts its takeover claim in it
    (_claim_install_lock, as install.sh and install.ps1 do before they take
    a lock over), and removes it only when both are unchanged, no other
    run's claim there is live and its installer is still gone; a lock an
    installer took over or claimed meanwhile, in place or by a new folder,
    stays where it is. An installer that claims it later sees doctor's
    claim and waits. The canonical lock is never moved away, so no hook sees
    a running install without it.
    """
    if _doctor_managed(cfg):
        return ("skip", "the installation owns its install lock")
    stale = [(folder, owner) for folder in _install_lock_folders(cfg) if (owner := _stale_install_lock(folder))]
    if not stale:
        return ("skip", "no install lock is left by an installer that is gone")
    names = ", ".join(os.path.join(folder, ".install.lock") for folder, _ in stale)
    if plan_only:
        return ("plan", f"remove {names}, left by an installer that is no longer running")
    if not assume_yes and not click.confirm(
        f"    Remove {names}, left by an installer that is no longer running?", default=True
    ):
        return ("skip", "declined by user")
    removed: list[str] = []
    changed: list[str] = []
    for folder, owner in stale:
        lock = os.path.join(folder, ".install.lock")
        try:
            held = _open_install_lock(lock, pin=True)
        except OSError as exc:
            return ("fail", f"could not open {lock}: {exc}")
        if held is None:
            changed.append(lock)
            continue
        claim = ""
        outcome = "changed"
        try:
            claim = _claim_install_lock(lock, held)
            if (
                _install_lock_owner(lock, held, claim) == owner
                and not _install_lock_claimed(lock, held, claim)
                and _install_lock_state(folder, held)[0] == "stale"
            ):
                outcome = _remove_held_install_lock(lock, held, owner[1], claim)
        except OSError as exc:
            outcome = f"could not remove {lock}: {exc}"
        finally:
            if claim and outcome != "removed":
                _unclaim_install_lock(lock, held, claim)
            _close_install_lock(held)
        if outcome == "removed":
            removed.append(lock)
        elif outcome == "changed":
            changed.append(lock)
        else:
            return ("fail", outcome)
    if changed:
        left = ", ".join(changed)
        detail = f"{left} changed since the check (an installer took it over or removed it); it was left in place"
        return ("pass", f"removed {', '.join(removed)}; {detail}") if removed else ("skip", detail)
    return ("pass", f"removed {names}, left by an installer that is no longer running")


def _private_state_files(cfg, data_dir: str) -> tuple[str, ...]:
    """device.key, its provenance files and audit.db: private state other than .env."""
    gateway = getattr(cfg, "gateway", None)
    device_key = str(getattr(gateway, "device_key_file", "") or os.path.join(data_dir, "device.key"))
    return (
        device_key,
        device_key + ".provenance",
        os.path.join(data_dir, "device.provenance.secret"),
        str(getattr(cfg, "audit_db", "") or os.path.join(data_dir, "audit.db")),
    )


def _private_state_file_exposed(path: str) -> bool:
    from defenseclaw.file_permissions import windows_acl_confidentiality_error

    if os.name == "nt":
        problem = windows_acl_confidentiality_error(path)
        return bool(problem) and "read" in problem.lower()
    return bool(stat.S_IMODE(os.lstat(path).st_mode) & 0o077)


def _fix_private_state_files(cfg, *, assume_yes: bool, plan_only: bool = False) -> tuple[str, str]:
    """Make device.key, its provenance files and audit.db readable by this
    account only. A Windows per-user upgrade kept an older device.key whose
    DACL still granted BUILTIN\\Administrators read access, and nothing
    repaired it (GAP-0560). .env has its own repair: an exposed one rotates
    the gateway token."""
    from defenseclaw.file_permissions import protect_private_file

    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir or _doctor_managed(cfg):
        return ("skip", "the installation owns the modes of its state files")
    exposed: list[str] = []
    for path in _private_state_files(cfg, data_dir):
        try:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            if _private_state_file_exposed(path):
                exposed.append(path)
        except OSError:
            continue
    if not exposed:
        return ("skip", "device.key and audit.db are readable by this account only")
    names = ", ".join(exposed)
    if plan_only:
        return ("plan", f"make {names} readable by this account only")
    if not assume_yes and not click.confirm(f"    Make {names} readable by this account only?", default=True):
        return ("skip", "declined by user")
    for path in exposed:
        try:
            protect_private_file(path)
            still_exposed = _private_state_file_exposed(path)
        except OSError as exc:
            return ("fail", f"could not make {path} private: {exc}")
        if still_exposed:
            return ("fail", f"{path} is still readable by other accounts")
    return ("pass", f"made {names} readable by this account only")


def _check_audit_db_store(cfg, r: _DoctorResult, *, prefetched: tuple[str, str, Future] | None = None) -> None:
    from defenseclaw.doctor_recovery import (
        _AUDIT_INTEGRITY_TIME_BUDGET_SECONDS,
        AuditDBHealthStatus,
        inspect_audit_db,
    )

    db_path = str(getattr(cfg, "audit_db", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if prefetched is not None and prefetched[:2] == (db_path, data_dir):
        # Started at Doctor start (_prefetch_audit_db_health); an exception
        # from the worker is raised here, as an inline call would raise it.
        health = prefetched[2].result()
    else:
        health = inspect_audit_db(db_path, data_dir=data_dir)
    if health.status is AuditDBHealthStatus.MISSING:
        # A running gateway still writes to the deleted file, and the
        # initialize repair refuses while it runs (GAP-0325).
        running = bool(_recovery_gateway_blocker(cfg))
        _emit(
            "fail",
            "Audit database",
            f"not found at {db_path}" + ("; the running gateway still writes to the deleted file" if running else ""),
            r=r,
            check_id="doctor.state.audit-db",
            reason_code="audit-db-missing",
            remediation=(
                "restart the gateway so it creates a new one: defenseclaw-gateway restart"
                if running
                else "defenseclaw doctor --fix --fix-id doctor.state.audit-db.initialize"
            ),
        )
        return
    if health.status is AuditDBHealthStatus.INVALID:
        reason = health.reason_code
        if reason == "audit-db-schema-incomplete":
            detail = "required schema is incomplete"
            remediation = "defenseclaw-gateway restart"
        elif reason == "audit-db-corrupt":
            detail = "SQLite quick_check reported corruption"
            remediation = (
                "run 'defenseclaw-gateway restart': the gateway rebuilds a damaged 0.x store in place, moves "
                "any other corrupt store aside, starts a new "
                "one and keeps the block/allow lists; or stop the gateway and restore "
                f"{db_path} from a trusted backup"
            )
        elif reason == "audit-db-integrity-unavailable":
            detail = f"read-only integrity check failed ({reason})"
            remediation = (
                "run 'defenseclaw-gateway restart': the gateway moves the unreadable store aside, starts a new "
                "one and keeps the block/allow lists; or stop the gateway and restore "
                f"{db_path} from a trusted backup"
            )
            try:
                free = shutil.disk_usage(os.path.dirname(db_path)).free
            except OSError:
                free = -1
            if free == 0:
                detail = f"the disk holding {db_path} is full (0 MiB free)"
                remediation = "free space on that disk, then rerun 'defenseclaw doctor'"
        elif reason == "audit-db-changed-during-inspection":
            detail = f"read-only integrity check failed ({reason})"
            remediation = (
                "the gateway wrote to the store while doctor read it; run 'defenseclaw doctor' again, "
                "and if it keeps failing, run 'defenseclaw-gateway restart'"
            )
        elif reason.startswith("directory-"):
            # The folders that hold it failed the check, not the database
            # (GAP-0300).
            detail, remediation = _folder_custody_text(reason, db_path, str(getattr(cfg, "data_dir", "") or ""))
        elif reason == "target-outside-data-dir":
            detail = f"observability.local.path ({db_path}) must be inside {cfg.data_dir}"
            remediation = "move observability.local.path into the DefenseClaw data directory"
        elif not _doctor_managed(cfg) and (modes := _audit_db_exposing_modes(db_path)):
            # A permission slip, not damage: tighten, do not restore (GAP-0337).
            detail = "; ".join(f"{path} has mode {mode:04o}" for path, mode in modes) + (
                ", so other accounts can read the audit history; its content is checked once the mode is fixed"
            )
            remediation = " && ".join(
                f"chmod {700 if os.path.isdir(path) else 600} {path}" for path, _mode in modes
            )
        else:
            detail = f"private custody validation failed ({reason})"
            remediation = "restore the audit database from a trusted backup"
        _emit(
            "fail",
            "Audit database",
            detail,
            r=r,
            check_id="doctor.state.audit-db",
            reason_code=reason,
            remediation=remediation,
        )
        return
    if health.status is AuditDBHealthStatus.INTEGRITY_UNVERIFIED:
        # Nothing was found wrong: the walk only ran out of time on a very
        # large file. That is not a health problem, so it must not raise a
        # WARN on every Doctor run of a long-lived install.
        size_mib = max(health.file_bytes, 0) // (1024 * 1024)
        budget = f"{_AUDIT_INTEGRITY_TIME_BUDGET_SECONDS:g}"
        detail = (
            f"{db_path}; required schema present; no errors found, but the integrity check of the "
            f"{size_mib} MiB file did not finish within its {budget} s budget (full check: stop the "
            f"gateway and run sqlite3 {db_path} 'PRAGMA quick_check')"
        )
    else:
        detail = f"{db_path}; SQLite quick_check=ok; required schema present"
    _emit(
        "pass",
        "Audit database",
        detail,
        r=r,
        check_id="doctor.state.audit-db",
    )
    retention_days = _configured_local_retention_days(cfg)
    if health.file_bytes >= 1024 * 1024 * 1024:
        reclaim_mib = max(health.freelist_bytes, 0) // (1024 * 1024)
        if reclaim_mib >= 64:
            # audit compact replaces the manual sqlite3 VACUUM (issue #1440):
            # sqlite3 is often not installed, and a plain VACUUM keeps
            # auto_vacuum off, so the next retention pass left free pages again.
            if _doctor_managed(cfg):
                size_remediation = (
                    f"to give back the {reclaim_mib} MiB, an administrator stops the gateway service, runs "
                    "'defenseclaw audit compact' and starts the service again (the command names the service commands)"
                )
            else:
                size_remediation = (
                    f"to give back the {reclaim_mib} MiB: run 'defenseclaw-gateway stop', then "
                    "'defenseclaw audit compact', then 'defenseclaw-gateway start' "
                    "('defenseclaw audit compact --dry-run' shows what it reclaims)"
                )
        elif retention_days == 0:
            size_remediation = (
                "local retention is off (observability.local.retention_days: 0 keeps every event); set it "
                "to the days of history you need in config.yaml, run 'defenseclaw-gateway restart', and "
                "once older events are deleted, run this check again for the compact step"
            )
        else:
            size_remediation = (
                f"nothing to reclaim yet; the {retention_days}-day retention deletes older events as they "
                "age out. To keep less history, lower observability.local.retention_days (or set an "
                "observability.local.max_store_mb size cap) in config.yaml and run 'defenseclaw-gateway restart'"
            )
        _emit(
            "warn",
            "Audit database size",
            f"{health.file_bytes // (1024 * 1024)} MiB on disk "
            f"({reclaim_mib} MiB already deleted but not reclaimed); "
            "SQLite does not shrink after retention deletes",
            r=r,
            check_id="doctor.state.audit-storage-size",
            reason_code="audit-storage-unreclaimed",
            remediation=size_remediation,
        )
    if (
        retention_days > 0
        and health.oldest_retention_unix_nano is not None
        and health.oldest_retention_unix_nano
        < int((time.time() - retention_days * 24 * 60 * 60) * 1_000_000_000)
    ):
        _emit(
            "warn",
            "Audit retention window",
            f"oldest retained event is older than the configured {retention_days}-day window",
            r=r,
            check_id="doctor.state.audit-retention-lag",
            reason_code="audit-retention-lag",
            remediation=(
                f"keep the gateway running so the {retention_days}-day reaper can finish draining history"
            ),
        )

    try:
        free_bytes = shutil.disk_usage(os.path.dirname(os.path.abspath(db_path)) or os.curdir).free
    except OSError:
        return
    if free_bytes < 16 * 1024 * 1024:
        # Below this SQLite cannot grow the audit database, so audit events
        # are being lost now, not later (GAP-1308).
        _emit(
            "fail",
            "Audit storage capacity",
            f"the disk holding {os.path.dirname(os.path.abspath(db_path))} is full "
            f"({free_bytes // (1024 * 1024)} MiB free); audit events cannot be written and are being lost",
            r=r,
            check_id="doctor.state.audit-storage-capacity",
            reason_code="audit-storage-full",
            remediation="free space on that disk; the gateway resumes writing audit events once there is room",
        )
    elif free_bytes < 256 * 1024 * 1024:
        _emit(
            "warn",
            "Audit storage capacity",
            f"less than 256 MiB free ({free_bytes // (1024 * 1024)} MiB)",
            r=r,
            check_id="doctor.state.audit-storage-capacity",
            reason_code="audit-storage-low",
            remediation="free disk space before continuing gateway operation",
        )


def _check_inventory_storage(cfg, r: _DoctorResult) -> None:
    """Warn when AI discovery scan history in inventory.db has grown large.

    Read-only: only file sizes are inspected, so a running gateway's
    database is never opened.
    """
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not data_dir:
        return
    db_path = os.path.join(data_dir, "inventory.db")
    total = 0
    for path in (db_path, db_path + "-wal"):
        try:
            total += os.stat(path).st_size
        except OSError:
            if path == db_path:
                return
    if total < 1024 * 1024 * 1024:
        return
    retention_days = _configured_local_retention_days(cfg)
    discovery_enabled = bool(getattr(getattr(cfg, "ai_discovery", None), "enabled", False))
    if not discovery_enabled:
        # The gateway only prunes and compacts inventory.db from the running
        # discovery service, so with discovery off nothing maintains it.
        remediation = (
            "the gateway does not maintain inventory.db while ai_discovery is disabled; "
            "re-enable ai_discovery so the gateway prunes and compacts it, or stop the "
            "gateway and delete inventory.db (it only holds AI discovery scan history)"
        )
    elif retention_days > 0:
        remediation = (
            f"keep the gateway running; it prunes AI discovery scan history older than the "
            f"{retention_days}-day observability.local.retention_days window and compacts the file; "
            f"if it stays this large, the history inside the window is itself large, so lower "
            f"observability.local.retention_days"
        )
    else:
        remediation = (
            "set observability.local.retention_days to a positive window; 0 keeps AI discovery "
            "scan history indefinitely"
        )
    _emit(
        "warn",
        "Inventory database size",
        f"{total // (1024 * 1024)} MiB of AI discovery scan history on disk",
        r=r,
        check_id="doctor.state.inventory-storage-size",
        reason_code="inventory-storage-large",
        remediation=remediation,
    )


def _check_guardrail_profile(cfg, r: _DoctorResult) -> None:
    """Name the guardrail profile the gateway resolves for this account."""
    from defenseclaw.commands.cmd_guardrail import profile_status_text
    from defenseclaw.gateway import current_user_guardrail_profile

    result = current_user_guardrail_profile(cfg)
    if result is None:
        return
    lookup_error = result.get("lookup_error")
    if result.get("error") or lookup_error:
        _emit(
            "warn",
            "Guardrail profile",
            profile_status_text(cfg, result) + ("; the user lookup failed" if lookup_error else ""),
            r=r,
            check_id="doctor.guardrail.profile",
            remediation="defenseclaw guardrail profile explain",
        )
    else:
        _emit("pass", "Guardrail profile", profile_status_text(cfg, result), r=r, check_id="doctor.guardrail.profile")
    # A directory that does not answer can leave refused requests whose
    # assignments need missing facts; each refusal names its fact (GAP-0145).
    directory = (result.get("directory") or {}).get("message")
    if directory:
        _emit(
            "warn",
            "Directory lookups",
            str(directory),
            r=r,
            check_id="doctor.guardrail.directory",
            remediation="getent passwd $USER; on SSSD hosts also: sssctl domain-status",
        )
    # What the decision alone does not show: a warning, never a failure.
    for note in result.get("warnings") or []:
        _emit(
            "warn",
            "Guardrail assignments",
            str(note),
            r=r,
            check_id="doctor.guardrail.assignments",
            remediation="defenseclaw guardrail profile explain",
        )


def _check_device_identity(cfg, r: _DoctorResult) -> None:
    """Validate the local Ed25519 identity and its continuity evidence."""

    from defenseclaw.doctor_recovery import (
        DEVICE_KEY_UNUSABLE_REASONS,
        DeviceKeyHealthStatus,
        inspect_device_key,
        unusable_key_message,
    )

    gateway = getattr(cfg, "gateway", None)
    target = str(getattr(gateway, "device_key_file", "") or "")
    health = inspect_device_key(
        target,
        data_dir=str(getattr(cfg, "data_dir", "") or ""),
    )
    if health.status is DeviceKeyHealthStatus.VALID:
        _emit(
            "pass",
            "Device identity",
            "Ed25519 key custody and HMAC-bound provenance are valid",
            r=r,
            check_id="doctor.identity.device-key",
            reason_code=health.reason_code,
        )
        return
    if health.status is DeviceKeyHealthStatus.LEGACY_UNPROVENANCED:
        # Keys an earlier release created carry no provenance record and
        # never will; Doctor keeps them (replacing one breaks pairings), so
        # a warning would only stay forever on every upgraded install.
        _emit(
            "pass",
            "Device identity",
            "Ed25519 key is valid and private; it predates key provenance records "
            "(created by an earlier release) and is kept as is; no action needed",
            r=r,
            check_id="doctor.identity.device-key",
            reason_code=health.reason_code,
        )
        return
    if health.status is DeviceKeyHealthStatus.MISSING:
        _emit(
            "fail",
            "Device identity",
            f"device key is missing at {target}",
            r=r,
            check_id="doctor.identity.device-key",
            reason_code=health.reason_code,
            remediation=("defenseclaw doctor --fix --fix-id doctor.identity.device-key.initialize"),
        )
        return
    if health.reason_code == _DEVICE_KEY_LEFTOVERS:
        # Only the key is gone: neither Doctor nor init replaces the provenance files (they may be the only
        # trace of that identity); Doctor names them and the manual steps (GAP-0927).
        from defenseclaw.doctor_recovery import device_identity_leftovers, keyless_identity_message

        files = device_identity_leftovers(target, str(getattr(cfg, "data_dir", "") or ""))
        _emit(
            "fail",
            "Device identity",
            f"device key is missing at {target}, but the provenance files of that key remain",
            r=r,
            check_id="doctor.identity.device-key",
            reason_code=health.reason_code,
            remediation=keyless_identity_message(target, files),
        )
        return
    if health.reason_code in DEVICE_KEY_UNUSABLE_REASONS:
        # The key file cannot be used (empty or cut short after a stopped creation, not private, a link):
        # not replaced, and the steps name the file and the reason (GAP-0927).
        _emit(
            "fail",
            "Device identity",
            f"device key at {target} cannot be used ({health.reason_code})",
            r=r,
            check_id="doctor.identity.device-key",
            reason_code=health.reason_code,
            remediation=unusable_key_message(
                target, str(getattr(cfg, "data_dir", "") or ""), str(health.reason_code)
            ),
        )
        return
    detail = f"device key recovery is unsafe: {health.reason_code}"
    remediation = "stop the gateway and restore the identity from a trusted backup; Doctor will not overwrite it"
    if str(health.reason_code or "").startswith("directory-"):
        # The folders that hold the key failed the check, not the key: a
        # restore from backup would not help (GAP-0344, as GAP-0300).
        detail, remediation = _folder_custody_text(
            str(health.reason_code),
            target,
            str(getattr(cfg, "data_dir", "") or ""),
            what="the device key",
            itself="the key",
        )
    _emit(
        "fail",
        "Device identity",
        detail,
        r=r,
        check_id="doctor.identity.device-key",
        reason_code=health.reason_code,
        remediation=remediation,
    )


def _health_remediation_text(choices: tuple[object, ...]) -> str:
    """Render one bounded health remediation without shell interpolation."""

    if not choices:
        return ""
    choice = choices[0]
    argv = tuple(getattr(choice, "argv", ()) or ())
    if argv and all(isinstance(part, str) for part in argv):
        return " ".join(argv)
    return str(getattr(choice, "summary", "") or "")


def _openclaw_plugin_required(cfg, enabled_connectors) -> bool:
    """Whether the OpenClaw plugin is a required component.

    Only an enabled OpenClaw connector needs it. The ``claw.mode`` openclaw
    default on a machine without OpenClaw (#958) is not one: the OpenClaw
    gateway row reads "off (OpenClaw is not installed)", and ``defenseclaw
    version`` lists the plugin as ``(not used)``.
    """
    if "openclaw" not in enabled_connectors:
        return False
    if _guardrail_disabled(cfg) and _gateway_reports_guardrail_disabled(cfg):
        # setup guardrail --disable restarts the gateway, whose teardown
        # removes the plugin on purpose: its missing version evidence is not a
        # reinstall (GAP-2511 review row). guardrail.enabled=false alone is
        # also the default of a config that never enabled the guardrail, so
        # only the running gateway's own disabled state proves the teardown.
        return False
    return not openclaw_implied_but_not_installed(cfg)


def _unverified_executable_note(cfg, connector: str) -> tuple[str, str]:
    """Detail suffix and next step when setup could not verify *connector*.

    Setup skips a peer whose executable it cannot verify (for example a
    replaced claude.exe whose version probe hangs) and the gateway keeps the
    version it sealed before, so the version rows would otherwise PASS with
    the old version (GAP-1711).
    """
    from defenseclaw.agent_selection import unverified_setup_agents
    from defenseclaw.hook_integrity import setup_command

    entry = unverified_setup_agents(str(getattr(cfg, "data_dir", "") or "")).get(connector)
    if not entry:
        return "", ""
    reason = entry.get("detail") or "no reason recorded"
    when = f" at {entry['at']}" if entry.get("at") else ""
    detail = (
        f"; setup could not verify the current executable{when} ({reason}), "
        "so this is the version recorded before it changed"
    )
    return detail, f"run '{setup_command(connector)}' once the executable starts normally"


def _check_component_connector_compatibility(
    cfg,
    connectors: list[str],
    r: _DoctorResult,
) -> None:
    """Render bounded component and connector-contract evidence.

    Discovery is read from the existing protected cache only, and never
    rescanned or written, so ``doctor --fix --dry-run`` stays read-only. The
    one thing run is the bounded ``--version`` probe of the executable that
    evidence names, at a trusted install path (``recheck_installed_versions``):
    a cached or setup-recorded version can be a day or an agent update old,
    and the row must not call it installed (GAP-0723). A probe that cannot
    run leaves the row on the recorded version and says so.
    """

    from defenseclaw.doctor_health import (
        HealthStatus,
        build_health_report,
        hook_call_after_scan,
        read_run_discovery,
        recheck_installed_versions,
        supported_range_text,
    )

    enabled = tuple(connector for connector in connectors if _connector_enabled(cfg, connector))
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    live_activity: dict[str, object] | None = None

    def last_hook_call(connector: str) -> object:
        # Read once, and only for a connector the scan found missing.
        nonlocal live_activity
        if live_activity is None:
            live_activity = {}
            try:
                health, _reason, _checked = _authenticated_gateway_health(cfg)
                if health is not None:
                    from defenseclaw.commands.cmd_status import _fetch_health_connectors

                    rows = _fetch_health_connectors(health=health)
                    live_activity = {name: row.get("last_activity_at") for name, row in rows.items()}
            except Exception:  # noqa: BLE001 - live evidence is optional here.
                live_activity = {}
        return live_activity.get(connector)

    try:
        rechecked = recheck_installed_versions(read_run_discovery(data_dir), enabled, data_dir)
        discovery = rechecked.discovery
        report = build_health_report(
            enabled,
            discovery,
            components=_doctor_component_evidence(cfg),
        )
    except Exception as exc:  # noqa: BLE001 - emit only the exception class.
        _emit(
            "warn",
            "Compatibility evidence",
            f"{type(exc).__name__}: bounded compatibility probes were unavailable",
            r=r,
            check_id="doctor.compatibility.evidence",
            reason_code="compatibility-evidence-unavailable",
            remediation="defenseclaw version --json --no-drift-exit",
        )
        return

    component_required = {"cli", "gateway"}
    if _openclaw_plugin_required(cfg, enabled):
        component_required.add("plugin")
    for finding in report.components:
        label = f"Component compatibility: {finding.component}"
        remediation = _health_remediation_text(finding.remediations)
        detail = finding.summary
        if finding.installed_version:
            detail += f"; installed={finding.installed_version}"
        if finding.expected_version and finding.expected_version != finding.installed_version:
            detail += f"; expected={finding.expected_version}"
        if finding.component not in component_required and finding.status is HealthStatus.UNAVAILABLE:
            tag = "skip"
            detail = f"{finding.component} is not required by the active connector set"
        elif finding.status is HealthStatus.SUPPORTED:
            tag = "pass"
        elif finding.status is HealthStatus.UNSUPPORTED:
            tag = "fail"
        elif finding.status is HealthStatus.UNTESTED:
            tag = "warn"
        else:
            tag = "fail"
        _emit(
            tag,
            label,
            detail,
            r=r,
            check_id=f"doctor.component.{finding.component}.compatibility",
            reason_code=finding.reason_code,
            remediation=remediation,
        )

    agents = getattr(discovery, "agents", None)
    for finding in report.connectors:
        detail = finding.summary
        if finding.installed_version and finding.connector in rechecked.unchecked:
            detail += (
                f"; recorded={finding.installed_version} "
                f"(not re-checked now: {rechecked.unchecked[finding.connector]})"
            )
        elif finding.installed_version:
            detail += f"; installed={finding.installed_version}"
            if finding.connector in rechecked.moved:
                # Another install answered, not an update of the recorded one
                # (GAP-0195): name the executable read and the one recorded.
                recorded_path, read_path = rechecked.moved[finding.connector]
                was = rechecked.changed.get(finding.connector, "")
                detail += (
                    f" (read from {read_path}, the install this shell launches first; recorded"
                    + (f" as {was}" if was else "")
                    + f" from {recorded_path}, another install)"
                )
            elif finding.connector in rechecked.changed:
                # Only a plain semver of the recorded text reaches the row.
                was = rechecked.changed[finding.connector]
                detail += (
                    f" (recorded as {was} before the agent updated)" if was else " (it changed since it was recorded)"
                )
        if finding.installed_version:
            signal = agents.get(finding.connector) if isinstance(agents, dict) else None
            if getattr(signal, "source", "") == "claude-desktop":
                # GAP-0036: the version is the one of Claude Desktop's engine.
                detail += " (Claude Desktop's Claude Code engine)"
        if finding.contract_id:
            detail += f"; contract={finding.contract_id}"
        if finding.supported_agent_ranges:
            detail += f"; supported={supported_range_text(finding.supported_agent_ranges)}"

        if finding.status is HealthStatus.SUPPORTED:
            tag = "pass"
        elif finding.status is HealthStatus.UNSUPPORTED:
            tag = "fail"
        elif finding.status is HealthStatus.UNAVAILABLE and finding.reason_code == "connector-agent-unavailable":
            tag = "fail"
        else:
            tag = "warn"
        remediation = _health_remediation_text(finding.remediations)
        if finding.reason_code == "connector-agent-unavailable":
            from defenseclaw.inventory import agent_discovery

            seen = hook_call_after_scan(data_dir, last_hook_call(finding.connector))
            harness = None
            if not seen:
                from defenseclaw.sandbox_images import verified_harness_contract

                harness = verified_harness_contract(data_dir, finding.connector)
            on_path = "" if seen or harness is not None else agent_discovery.binary_on_path(finding.connector)
            if on_path:
                # Maybe installed after the last agent discovery: refresh the
                # evidence rather than install it again (GAP-0052). This
                # shell's PATH is not the agent's, so it stays a failure,
                # as status keeps the row off (1.0.4 review, loop round 4).
                detail += (
                    f"; {on_path} is on this shell's PATH, unverified until agent discovery is refreshed"
                )
                remediation = _health_remediation_text(finding.remediations[1:])
            elif seen:
                # The agent runs from a path or an IDE the scan did not see:
                # status counts it live on the same evidence (1.0.4 review).
                tag = "warn"
                detail += (
                    f"; the gateway took an authenticated hook call from it at {seen}, "
                    "after the last agent discovery (started by absolute path or from an IDE)"
                )
                remediation = _health_remediation_text(finding.remediations[1:])
            elif harness is not None:
                # The sandbox-only layout: the agent runs inside a verified
                # harness image, which setup, the gateway and status admit.
                tag = "pass"
                image = str(getattr(harness, "tag", "") or "").strip()
                detail = (
                    f"{finding.connector} runs inside the verified sandbox harness image"
                    + (f" {image}" if image else "")
                    + "; the host has no installation to check"
                )
                remediation = ""
        if finding.reason_code == "connector-version-unparseable":
            # Setup refuses a version it cannot read in both modes (GAP-0554),
            # so `setup --mode action|observe` exits 1 here.
            refresh, install = (_health_remediation_text((choice,)) for choice in finding.remediations[:2])
            slug = "claude-code" if finding.connector == "claudecode" else finding.connector
            remediation = (
                f"run '{refresh}'; if the version still cannot be read, {install[:1].lower()}{install[1:]}, "
                f"then run 'defenseclaw setup {slug}'"
            )
        if finding.reason_code == "connector-version-not-observed":
            # A slow or failed version probe leaves the connector in observe.
            # Refreshing discovery and rerunning setup restores the mode.
            steps = [_health_remediation_text((choice,)) for choice in finding.remediations[:2]]
            steps = [step for step in steps if step]
            if steps:
                # Plain `setup <connector>` prompts with observe as the default,
                # so name the mode that restores enforcement (GAP-1372).
                steps = [
                    f"{step} --mode action"
                    if step.startswith("defenseclaw setup ") and " --mode " not in step
                    else step
                    for step in steps
                ]
                remediation = "run " + ", then ".join(f"'{step}'" for step in steps)
                remediation += (
                    " to verify the version and turn action mode back on (or --mode observe to keep observing)"
                )
        if finding.connector in rechecked.changed and finding.installed_version:
            # The gateway and its hook events keep the version setup recorded
            # (agent_version_normalized) until setup records the one installed
            # now. Say so when that matters: a verdict that is not a pass, or a
            # contract other than the one recorded (GAP-0164).
            was = rechecked.changed[finding.connector]
            before = resolve_connector_contract(finding.connector, was) if was else None
            before_contract = before.contract.contract_id if before is not None and before.contract is not None else ""
            if tag != "pass" or (before is not None and before_contract != (finding.contract_id or "")):
                from defenseclaw.hook_integrity import setup_command

                if tag == "pass":
                    tag = "warn"
                detail += (
                    f"; the gateway and its hook events still use the recorded version "
                    f"{was or 'from before the update'} until setup records this one"
                )
                step = f"run '{setup_command(finding.connector)} --yes' to record the version installed now"
                remediation = f"{remediation}; {step}" if remediation else step
        unverified_detail, unverified_step = _unverified_executable_note(cfg, finding.connector)
        if unverified_detail:
            detail += unverified_detail
            remediation = unverified_step
            if tag == "pass":
                tag = "warn"
        _emit(
            tag,
            f"Connector compatibility: {finding.connector}",
            detail,
            r=r,
            check_id=f"doctor.connector.{finding.connector}.compatibility",
            reason_code=finding.reason_code,
            remediation=remediation,
        )
    if "cursor" in enabled:
        _emit_cursor_agent_cli_compatibility(discovery, data_dir, r)


def _emit_cursor_agent_cli_compatibility(discovery: object, data_dir: str, r: _DoctorResult) -> None:
    """Judge Cursor's Agent CLI against its own pins beside the Desktop (GAP-0196).

    The cursor row judges the executable discovery recorded, which is the
    Desktop hook host when both are installed. The Agent CLI runs the same
    hooks.json, so it gets its own row, naming the executable read.
    """

    from defenseclaw.doctor_health import (
        HealthStatus,
        build_health_report,
        cursor_agent_cli_discovery,
        supported_range_text,
    )

    found = cursor_agent_cli_discovery(discovery, data_dir)
    if found is None:
        return
    cli_discovery, executable = found
    for finding in build_health_report(("cursor",), cli_discovery, components=()).connectors:
        detail = finding.summary
        if finding.installed_version:
            detail += f"; installed={finding.installed_version} ({executable})"
        if finding.contract_id:
            detail += f"; contract={finding.contract_id}"
        if finding.supported_agent_ranges:
            detail += f"; supported={supported_range_text(finding.supported_agent_ranges)}"
        if finding.status is HealthStatus.SUPPORTED:
            tag = "pass"
        elif finding.status is HealthStatus.UNSUPPORTED:
            tag = "fail"
        else:
            tag = "warn"
        _emit(
            tag,
            "Connector compatibility: cursor Agent CLI",
            detail,
            r=r,
            check_id="doctor.connector.cursor.agent_cli.compatibility",
            reason_code=finding.reason_code,
            remediation=_health_remediation_text(finding.remediations),
        )


_DOCS_URL = venv_integrity.DOCS_URL


def _install_repair_hint(what: str) -> str:
    """The command that repairs *what* on this host (Windows: the install command)."""

    return venv_integrity.install_repair_hint(what, windows=os.name == "nt")


def _scanner_repair_hint() -> str:
    """The command that repairs the skill-scanner launcher of this install."""

    return _install_repair_hint("the launcher")


def _scanner_version_note(dist: str, expected: str) -> tuple[str, str]:
    """``(status, note)`` for the installed scanner distribution's version."""
    import importlib.metadata as importlib_metadata

    try:
        installed = importlib_metadata.version(dist)
    except importlib_metadata.PackageNotFoundError:
        return "fail", f"{dist} is not installed; {_scanner_repair_hint()}"
    if installed != expected:
        return "warn", f"{dist} {installed} (this release pins {expected}); {_scanner_repair_hint()}"
    return "pass", f"{dist} {installed}"


def _mcp_scanner_import_note(status: str, note: str, dist: str, data_dir: str = "") -> tuple[str, str, str]:
    """``(status, note, remediation)`` once the MCP scanner SDK imports.

    The installed metadata said cisco-ai-mcp-scanner was there while the SDK
    failed to import (an upgrade had left files of an older LiteLLM wheel), so
    doctor passed and `defenseclaw mcp scan` failed (GAP-0006). The import runs
    in a child interpreter, as `defenseclaw mcp scan` would, so a damaged
    package cannot break this run; a failure names the files that differ from
    their wheels and the repair, which rebuilds the environment.

    The import takes seconds (it loads LiteLLM), so the result is remembered in
    *data_dir* while the environment is unchanged (GAP-0938,
    :func:`venv_integrity.cached_import_error`).
    """
    try:
        # The first import after an install compiles and scans LiteLLM.
        from defenseclaw import __version__ as defenseclaw_version
        from defenseclaw.scanner import settings as scanner_settings

        error = venv_integrity.cached_import_error(
            "from mcpscanner import Config, Scanner",
            os.path.join(data_dir, venv_integrity.PROBE_CACHE_NAME) if data_dir else "",
            venv_integrity.probe_key("mcpscanner", (dist, scanner_settings.LITELLM_DIST), defenseclaw_version),
            env=trusted_system_subprocess_env(),
        )
    except OSError as exc:
        return "warn", f"{note}; could not start {sys.executable} to import it: {exc}", ""
    if error is None:
        slow = "its import did not finish within 60 s (a first start after an install can take longer)"
        return "warn", f"{note}; {slow}, so run `defenseclaw doctor` again", ""
    if not error:
        return status, f"{note}, imports", ""
    detail = f"{dist} is installed but does not import ({error})"
    damaged = venv_integrity.damaged_files(venv_integrity.site_packages())
    if damaged:
        detail += "; files that differ from their wheels: " + venv_integrity.describe(damaged)
    repair = _install_repair_hint("the Python environment")
    return "fail", f"{detail}; {repair}", repair


def _litellm_version_note() -> tuple[str, str]:
    """``(status, note)`` for the installed LiteLLM, which both scanners call (GAP-0073)."""
    import importlib.metadata as importlib_metadata
    import re

    from defenseclaw.scanner import settings as scanner_settings

    dist, floor = scanner_settings.LITELLM_DIST, scanner_settings.LITELLM_MIN_VERSION
    try:
        installed = importlib_metadata.version(dist)
    except importlib_metadata.PackageNotFoundError:
        return "fail", f"{dist} is not installed; {_scanner_repair_hint()}"
    if tuple(int(part) for part in re.findall(r"\d+", installed)[:3]) < floor:
        needed = ".".join(str(part) for part in floor)
        return "warn", f"{dist} {installed} (this release needs {needed} or newer); {_scanner_repair_hint()}"
    return "pass", f"{dist} {installed}"


def _check_scanners(cfg, r: _DoctorResult) -> None:
    from defenseclaw.scanner import settings as scanner_settings

    if sys.version_info < (3, 11):
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        for name in ("skill-scanner", "mcp-scanner"):
            _emit(
                "warn",
                f"Scanner: {name}",
                f"skill and MCP scanning need Python 3.11+; this runtime is Python {version}",
                r=r,
            )
        return

    _check_skill_scanner_launcher(cfg, r, scanner_settings)
    # The gateway scans MCP servers with `defenseclaw mcp scan`, the SDK in
    # this environment, not a standalone mcp-scanner launcher.
    status, note = _scanner_version_note(scanner_settings.MCP_SCANNER_DIST, scanner_settings.MCP_SCANNER_VERSION)
    remediation = ""
    if status != "fail":
        status, note, remediation = _mcp_scanner_import_note(
            status, note, scanner_settings.MCP_SCANNER_DIST, str(getattr(cfg, "data_dir", "") or "")
        )
    _emit(status, "Scanner: mcp-scanner", note, r=r, remediation=remediation)
    status, note = _litellm_version_note()
    _emit(status, "Scanner: litellm", note, r=r)

    issue = scanner_settings.recommended_settings_issue(cfg) if hasattr(cfg, "resolve_llm") else ""
    if issue:
        _emit("warn", "Scanner settings", issue, r=r)
    elif hasattr(cfg, "resolve_llm"):
        _emit("pass", "Scanner settings", "recommended: quiet policy with the LLM judge", r=r)
    _check_recent_judge_outage(cfg, r)


# The watcher's alert for a skill scan whose LLM judge did not run.
_JUDGE_OUTAGE_MARKER = "the LLM judge did not run"


def _check_recent_judge_outage(cfg, r: _DoctorResult, *, window_hours: int = 24) -> None:
    """Warn when the install watcher's judge failed in the last day (GAP-0376).

    Such a scan fails closed (the skill is blocked), so the outage must be as
    visible as the block; the row is shown only when there was one.
    """
    import sqlite3

    db_path = str(getattr(cfg, "audit_db", "") or "")
    if not db_path or not os.path.isfile(db_path):
        return
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
        try:
            row = conn.execute(
                "SELECT timestamp, target FROM audit_events WHERE action = 'watcher-block' "
                f"AND details LIKE ? ORDER BY {audit_time_order(conn)} LIMIT 1",
                (f"%{_JUDGE_OUTAGE_MARKER}%",),
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return
    if not row:
        return
    when, target = str(row[0] or ""), str(row[1] or "")
    try:
        seen = datetime.fromisoformat(when.replace("Z", "+00:00"))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - seen > timedelta(hours=window_hours):
            return
    except ValueError:
        pass
    name = os.path.basename(target.rstrip("/\\")) or target
    _emit(
        "warn",
        "Skill judge",
        f"the LLM judge did not answer during an install scan at {when[:19]} ({name} was blocked, fail-closed); "
        "check the judge model, its key and the network, then run 'defenseclaw skill restore' for skills it blocked",
        r=r,
    )


def _missing_launcher_interpreter(path: str) -> str:
    """Return a missing absolute shebang interpreter for an existing launcher."""

    try:
        with open(path, "rb") as launcher:
            first_line = launcher.readline(256)
    except OSError:
        return ""
    if not first_line.startswith(b"#!"):
        return ""
    interpreter = first_line[2:].decode("utf-8", errors="replace").strip().split()
    if not interpreter or not os.path.isabs(interpreter[0]) or os.path.exists(interpreter[0]):
        return ""
    return interpreter[0]


def _check_skill_scanner_launcher(cfg, r: _DoctorResult, scanner_settings) -> None:
    """The gateway runs the skill-scanner launcher; probe it and its version."""
    name = "skill-scanner"
    binary = SKILL_SCANNER_BINARY
    path = resolve_scanner_binary(binary)
    if not path:
        _emit(
            "fail",
            f"Scanner: {name}",
            f"'{binary}' not found in the managed environment or on PATH",
            r=r,
            # The other FAIL rows name their fix; this one did not (GAP-2348).
            remediation=_scanner_repair_hint(),
        )
        return
    probe_path = path
    if os.name != "nt":
        installed_launcher = os.path.abspath(os.path.expanduser("~/.local/bin/skill-scanner"))
        if os.path.lexists(installed_launcher):
            # Scanner resolution intentionally prefers the managed venv so
            # internal calls cannot be shadowed by PATH. Doctor additionally
            # exercises the documented POSIX launcher when it exists; that
            # is where legacy pip-generated shebangs became stale.
            probe_path = installed_launcher
    try:
        probe = subprocess.run(
            [probe_path, "--version"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=trusted_system_subprocess_env(),
            # The first run after an install compiles the scanner's
            # modules and took longer than 10 s on a test host.
            timeout=30.0,
            check=False,
        )
    except subprocess.TimeoutExpired:
        # Slow is not broken: a first start after an install or upgrade
        # (files scanned on first use, modules cached) or a busy machine
        # can exceed the budget. A scanner that cannot start fails below.
        _emit(
            "warn",
            f"Scanner: {name}",
            f"{probe_path} did not answer --version within 30 s; the first start after an install or "
            f"upgrade, or a busy machine, can take longer, so run `defenseclaw doctor` again, and if it "
            f"keeps timing out, {_scanner_repair_hint()}",
            r=r,
        )
        return
    except OSError as exc:
        interpreter = _missing_launcher_interpreter(probe_path) if exc.errno == errno.ENOENT else ""
        detail = (
            f"{probe_path} exists, but its launcher interpreter {interpreter} is missing"
            if interpreter
            else f"{probe_path} could not start: {exc}"
        )
        _emit("fail", f"Scanner: {name}", f"{detail}; {_scanner_repair_hint()}", r=r)
        return
    output = " ".join(
        line.strip()
        for line in ((probe.stdout or "") + "\n" + (probe.stderr or "")).splitlines()
        if line.strip()
    )[:300]
    if probe.returncode != 0:
        detail = f"{probe_path} failed --version (exit {probe.returncode})"
        if output:
            detail += f": {output}"
        detail += "; " + _scanner_repair_hint()
        _emit("fail", f"Scanner: {name}", detail, r=r)
        return
    status, note = _scanner_version_note(
        scanner_settings.SKILL_SCANNER_DIST, scanner_settings.SKILL_SCANNER_VERSION
    )
    _emit(
        status,
        f"Scanner: {name}",
        f"{probe_path} ({output or 'launcher executed successfully'}); {note}",
        r=r,
    )


def _gateway_fleet_expected_enabled(cfg) -> bool:
    """Mirror the gateway's connector/host fleet-loop decision."""
    gateway = getattr(cfg, "gateway", None)
    fleet_mode = str(getattr(gateway, "fleet_mode", "") or "").strip().lower()
    if fleet_mode in {"enabled", "on", "true"}:
        return True
    if fleet_mode in {"disabled", "off", "false"}:
        return False

    if not _doctor_active_connectors(cfg):
        return False
    connector = _active_connector(cfg)
    if connector == "zeptoclaw":
        return True
    if connector not in {"openclaw", "codex", "claudecode"}:
        return False
    host = str(getattr(gateway, "host", "") or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or host.casefold() == "localhost":
        loopback = True
    else:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            # The Go runtime intentionally does not resolve DNS here; a
            # non-empty hostname expresses an external fleet endpoint.
            loopback = False
    if connector == "openclaw":
        # The gateway reports the fleet uplink off instead of dialing when
        # claw.mode alone names OpenClaw and OpenClaw is not installed (#958),
        # or when discovery found no OpenClaw behind a loopback host.
        return not (
            openclaw_implied_but_not_installed(cfg)
            or (loopback and _discovery_found_no_openclaw(cfg))
        )
    return not loopback


def _discovery_found_no_openclaw(cfg) -> bool:
    """Mirror the gateway's ``connector.CachedAgentNotFound("openclaw")``.

    True only when ``agent_discovery.json`` records a scan that found no
    OpenClaw binary; a missing or unreadable cache keeps the dial expected.
    """
    path = os.path.join(str(getattr(cfg, "data_dir", "") or ""), "agent_discovery.json")
    try:
        with open(path, encoding="utf-8") as fh:
            entry = (json.load(fh).get("agents") or {}).get("openclaw")
    except (OSError, ValueError, AttributeError):
        return False
    return (
        isinstance(entry, dict)
        and entry.get("installed") is False
        and not str(entry.get("binary_path") or "").strip()
    )


def _subsystem_expected_enabled(cfg, sub: str) -> bool | None:
    """Return whether a sidecar subsystem is *expected* to be enabled
    based on the on-disk config, or ``None`` if the subsystem has no
    meaningful off/on toggle in config.

    The sidecar reads ``config.yaml`` only at startup, so this
    predicate is used by :func:`_check_sidecar` to detect stale
    sidecars: if a subsystem reports ``disabled`` but config says it
    should be enabled, the running process is out of date and needs a
    restart (most commonly after ``defenseclaw setup …``).
    """
    if sub == "telemetry":
        # Exact-v8 startup always binds the unified observability runtime: its
        # mandatory local SQLite destination exists even when no remote export
        # is configured. The retired OTel master-switch DTO cannot describe
        # this subsystem and made doctor accept a stale disabled runtime.
        from defenseclaw.config import is_current_schema

        return is_current_schema(getattr(cfg, "_source_config_version", 0))
    if sub == "gateway":
        return _gateway_fleet_expected_enabled(cfg)
    if sub == "watcher":
        watcher = getattr(getattr(cfg, "gateway", None), "watcher", None)
        return None if watcher is None else bool(getattr(watcher, "enabled", False))
    if sub == "guardrail":
        guardrail = getattr(cfg, "guardrail", None)
        if guardrail is None:
            return None
        if not bool(getattr(guardrail, "enabled", False)):
            return False
        connectors = _doctor_active_connectors(cfg)
        if not connectors:
            return False
        effective_enabled = getattr(guardrail, "effective_enabled", None)
        if callable(effective_enabled):
            enabled_states: list[bool] = []
            for connector in connectors:
                try:
                    enabled_states.append(bool(effective_enabled(connector)))
                except Exception:  # noqa: BLE001 - fall back to global config.
                    enabled_states = []
                    break
            if enabled_states:
                return any(enabled_states)
        return True
    if sub == "sandbox":
        # The gateway runs the sandbox subsystem when OpenShell sandboxes are
        # on (openshell.enabled: running, or degraded while a listener or the
        # manager fails). Where sandboxes are unsupported (a platform other
        # than Linux or macOS, managed_enterprise) it reports them disabled
        # on purpose, which is no stale sidecar.
        oc = getattr(cfg, "openshell", None)
        if oc is None:
            return None
        if not bool(getattr(oc, "enabled", False)):
            return False
        if not sys.platform.startswith(("linux", "darwin")):
            return None
        if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise":
            return None
        return True
    # The local API has no off switch.
    return None


def _linux_foreign_listener_accounts(port: int, proc_root: str = "/proc") -> str:
    """Name the other accounts whose sockets listen on ``port`` (Linux only)."""
    if not sys.platform.startswith("linux"):
        return ""
    from defenseclaw.doctor_gateway import linux_proc_net_table

    uids: set[int] = set()
    for table_name in ("tcp", "tcp6"):
        try:
            with open(linux_proc_net_table(table_name, proc_root), encoding="ascii") as table:
                rows = table.readlines()[1:]
        except (OSError, UnicodeError):
            continue
        for row in rows:
            fields = row.split()
            if len(fields) < 8 or fields[3] != "0A" or not fields[7].isdigit():
                continue
            try:
                if int(fields[1].rsplit(":", 1)[1], 16) == port:
                    uids.add(int(fields[7]))
            except (IndexError, ValueError):
                continue
    if not uids:
        return ""
    uids.discard(os.getuid())
    names = []
    for uid in sorted(uids):
        try:
            import pwd

            names.append(f"uid {uid} ({pwd.getpwuid(uid).pw_name})")
        except (ImportError, KeyError):
            names.append(f"uid {uid}")
    return ", ".join(names)


def _gateway_port_holder(cfg) -> str:
    """Name the process that listens on the configured API port, or ""."""
    port = cfg.gateway.api_port
    others = _linux_foreign_listener_accounts(port)
    if others:
        return f"another account ({others})"
    try:
        listener = _managed_gateway_listener_evidence(port, host=_gateway_api_host(cfg))
    except Exception:  # noqa: BLE001 - inspection is best effort
        return ""
    if listener.status != "ok" or listener.pid <= 0:
        return ""
    try:
        executable = GatewayEvidence().process(listener.pid).executable
    except Exception:  # noqa: BLE001
        executable = ""
    name = os.path.basename(executable) if executable else ""
    if not name and sys.platform == "win32":
        name = _windows_process_label(listener.pid)
    return f"PID {listener.pid}" + (f" ({name})" if name else "")


def _windows_process_label(pid: int) -> str:
    """Image name and, when Windows shows it, the account of another process (GAP-1345).

    A standard account cannot open another account's process, but tasklist
    still lists its image name (and its account where this one may see it).
    """
    import csv

    try:
        proc = subprocess.run(
            ["tasklist", "/V", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    for row in csv.reader(proc.stdout.splitlines()):
        if len(row) < 7 or row[1].strip() != str(pid):
            continue
        image, account = row[0].strip(), row[6].strip()
        if account and account.upper() not in {"N/A", "UNKNOWN"}:
            return f"{image}, {account}"
        return _windows_image_label(image)
    # tasklist answers "Access denied" to a standard user on some hosts; a
    # process snapshot still names the program (GAP-1345).
    try:
        from defenseclaw.process_liveness import process_image_name_windows

        return _windows_image_label(process_image_name_windows(int(pid)))
    except Exception:  # noqa: BLE001 - the label is best effort
        return ""


def _windows_image_label(image: str) -> str:
    if image.lower() == "defenseclaw-gateway.exe":
        return f"{image}, probably another account's DefenseClaw gateway"
    return image


def _free_api_port_hint(cfg) -> str:
    """A concrete free API port for the fix text, or a placeholder."""
    try:
        from defenseclaw.bootstrap import suggest_free_api_port

        port = suggest_free_api_port(_gateway_api_host(cfg), int(cfg.gateway.api_port))
    except Exception:  # noqa: BLE001 - the suggestion is best effort
        port = 0
    return str(port) if port else "<free port>"


def _foreign_gateway_port_holder(cfg, *, status_only: bool = False) -> str:
    """Name an unverified holder; status may use the public foreground proof."""
    holder = _gateway_port_holder(cfg)
    trust = None
    if holder or sys.platform == "darwin":
        try:
            trust = _trusted_gateway_listener(cfg)
            if trust.code == "root_gateway":
                return ROOT_GATEWAY_REASON
        except Exception:  # noqa: BLE001 - ownership inspection remains best effort
            pass
    if not holder:
        # macOS lsof sees only this account's sockets. A peer listener can
        # answer on the port while lsof gives us no PID; use the same
        # loopback holder check that protects token-bearing CLI calls.
        from defenseclaw.gateway import foreign_loopback_listener

        problem = foreign_loopback_listener(_gateway_api_host(cfg), cfg.gateway.api_port)
        if problem.startswith(ROOT_GATEWAY_REASON):
            return ROOT_GATEWAY_REASON
        if problem:
            return "a process of another account"
        return ""
    if trust is not None and trust.trusted:
        return ""
    if status_only and _foreground_gateway_status_owner(cfg) is not None:
        return ""
    return holder


def _own_foreground_gateway(cfg, *, platform_name: str | None = None) -> _ForegroundGatewayOwner | None:
    """This account's PID-file-less foreground gateway on the API port, or None.

    The one ownership proof "defenseclaw status" and "defenseclaw-gateway
    status" use (_foreground_gateway_status_owner), so Doctor cannot call
    the same process foreign. A failed proof is "not proven", never an error.
    """
    try:
        return _foreground_gateway_status_owner(cfg, platform_name=platform_name)
    except Exception:  # noqa: BLE001 - a failed ownership proof is unverified
        return None


def _emit_foreground_gateway_sidecar(cfg, r: _DoctorResult, owner: _ForegroundGatewayOwner) -> None:
    """The Sidecar API row for this account's own foreground gateway.

    Ownership alone never authorizes sending the gateway token, so the
    token-bearing checks are skipped (as for any unverified listener), but
    the process is this account's own: it is not named foreign and the user
    is not told to stop it.
    """
    _emit(
        "warn",
        "Sidecar API",
        f"{_gateway_api_host(cfg)}:{cfg.gateway.api_port} is served by this account's own foreground "
        f"gateway (PID {owner.pid}), started without a PID file; its live state is unverified, so the "
        "checks that send the gateway token are skipped",
        r=r,
        remediation=(
            "No action needed. To run those checks, start the gateway as a service with "
            "'defenseclaw-gateway start' instead of in the foreground"
        ),
    )
    r.sidecar_unverified = True
    r.gateway_down = "foreground"


def _holder_is_other_account(holder: str) -> bool:
    """Whether the named port holder is another account's process (GAP-1706)."""
    if "another account" in holder:
        return True
    match = re.search(r", ([^,()]+)\)$", holder)
    if sys.platform == "win32" and match and "\\" in match.group(1):
        account = match.group(1).rsplit("\\", 1)[-1].strip().lower()
        return account != (os.environ.get("USERNAME") or "").strip().lower()
    if sys.platform == "win32":
        # A standard account cannot see who owns an elevated or another
        # user's process, so the label is only "PID N (image)". Windows then
        # refuses to open it, which is how the gateway tells (Go
        # daemon.ForeignListenerPID); doctor said "Stop that process" while
        # status and start said it belongs to another account.
        pid = re.match(r"PID (\d+)", holder)
        if pid:
            from defenseclaw.process_liveness import process_access_denied

            return process_access_denied(int(pid.group(1)))
    return False


def _foreign_gateway_port_remediation(cfg, then: str = "start", holder: str = "") -> str:
    if holder == ROOT_GATEWAY_REASON:
        return _root_gateway_remedy(cfg)
    # The same command as defenseclaw-gateway status and start; another
    # account's process is not this account's to stop (GAP-1706).
    lead = "That process belongs to another account, so move" if _holder_is_other_account(holder) else (
        "Stop that process, or move"
    )
    # Word for word the gateway's foreignGatewayListenerFix text.
    return (
        f"{lead} this account's gateway to a free port with: "
        f"defenseclaw setup gateway --api-port {_free_api_port_hint(cfg)} --non-interactive, "
        f"then run: defenseclaw-gateway {then}"
    )


def _foreign_gateway_port_detail(cfg, holder: str) -> str:
    if holder == ROOT_GATEWAY_REASON:
        return ROOT_GATEWAY_REASON + " " + _root_gateway_remedy(cfg)
    return (
        f"{_gateway_api_host(cfg)}:{cfg.gateway.api_port} is held by {holder}, not by this account's gateway. "
        + _foreign_gateway_port_remediation(cfg, holder=holder)
    )


def _foreign_gateway_port_detail_with_trust(cfg, holder: str, trust: _GatewayTrust) -> str:
    detail = _foreign_gateway_port_detail(cfg, holder)
    return detail if holder == ROOT_GATEWAY_REASON else f"{detail} ({trust.detail})"


def _token_probe_failure(code: int, body: str) -> str:
    """Describe a failed token-bearing probe; a refused send is not a transport failure."""
    if code == 0 and body.endswith(_GATEWAY_TOKEN_REFUSED):
        return "the token was not sent: " + body[: -len(_GATEWAY_TOKEN_REFUSED)]
    return "transport failure" if code == 0 else f"HTTP {code}"


def _guardrail_health_mode(details: dict) -> str:
    """Describe the guardrail's policy mode from its /health details.

    Hook connectors report ``policy_mode`` (observe/action); gateways before
    1.0 also set ``mode`` to the data path ("observability"), which read as
    observe mode for a connector that blocks through its hooks.
    """
    connector_modes = details.get("connector_modes")
    if isinstance(connector_modes, dict) and connector_modes:
        return "mode=" + ", ".join(f"{name}:{connector_modes[name]}" for name in sorted(connector_modes))
    mode = details.get("policy_mode") or details.get("mode") or "?"
    surface = {"agent_lifecycle_hooks": "hook-enforced"}.get(
        details.get("enforcement_surface"), ""
    )
    if mode == "action" and surface and details.get("enforcement_enabled") is True:
        return f"mode={mode}, {surface}"
    return f"mode={mode}"


_TETRAGON_INFO_PATH = "/var/run/tetragon/tetragon-info.json"
_KERNEL_SENSOR_LABEL = "Kernel sensor (Tetragon)"
_KERNEL_SENSOR_CHECK_ID = "doctor.runtime.tetragon"

#: The restart every Tetragon change needs, with what it costs: a restart
#: drops the policies added with ``tetra`` (``tetragon.tp.d`` policies reload).
_TETRAGON_RESTART = (
    "`sudo systemctl restart tetragon` (this drops policies added with tetra; tetragon.tp.d policies reload)"
)


def _read_tetragon_info(path: str) -> dict | None:
    """Tetragon's world-readable discovery file: None when absent, {} when unreadable."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _check_kernel_sensor(
    r: _DoctorResult,
    *,
    info_path: str = _TETRAGON_INFO_PATH,
    os_name: str | None = None,
) -> None:
    """The Kernel sensor (Tetragon) row of a per-user Linux install.

    A per-user install never connects to Tetragon (its socket is root-only and
    grants kernel policy control), so the row says so, and warns when Tetragon
    serves its API on TCP, which any local account can use. It reads only
    Tetragon's world-readable info file: it never opens the socket and runs no
    binary. The managed sensor helper's Tetragon state is shown by the Go
    commands (``enterprise linux discovery``, ``enterprise linux tetragon
    status``, ``defenseclaw-gateway status``): the enterprise packages ship no
    Python CLI in this release.
    """
    from defenseclaw.platform_support import host_os

    if (os_name or host_os()) != "linux":
        return
    info = _read_tetragon_info(info_path)
    if info is None:
        _emit(
            "skip",
            _KERNEL_SENSOR_LABEL,
            "Tetragon is not detected on this host; per-user DefenseClaw does not use a kernel sensor.",
            r=r,
            check_id=_KERNEL_SENSOR_CHECK_ID,
            reason_code="tetragon-not-detected",
        )
        return
    address = str(info.get("server_address") or "").strip()
    if address and not address.startswith("unix://"):
        _emit(
            "warn",
            _KERNEL_SENSOR_LABEL,
            f"Tetragon serves its API on {address}: any local account can load kernel policies; "
            "set server-address to a unix socket",
            r=r,
            check_id=_KERNEL_SENSOR_CHECK_ID,
            reason_code="tetragon-tcp-api",
            remediation=(
                "Run `echo unix:///var/run/tetragon/tetragon.sock | sudo tee "
                f"/etc/tetragon/tetragon.conf.d/server-address`, then {_TETRAGON_RESTART}"
            ),
        )
        return
    _emit(
        "skip",
        _KERNEL_SENSOR_LABEL,
        "Tetragon detected. Per-user DefenseClaw does not use it: its socket is root-only and grants "
        "kernel policy control. The enterprise package's sensor helper can.",
        r=r,
        check_id=_KERNEL_SENSOR_CHECK_ID,
        reason_code="tetragon-not-used-per-user",
    )


def _check_sidecar(cfg, r: _DoctorResult) -> dict | None:
    if _config_validation_failed(r):
        _emit(
            "skip",
            "Sidecar API",
            "not checked while config.yaml is invalid; run defenseclaw config validate",
            r=r,
        )
        return None
    bind = _gateway_api_host(cfg)
    while True:
        lock_holder = None
        trust = _trusted_gateway_listener(cfg)
        if not trust.trusted:
            # The listener can be mid-handover (GAP-0535): wait for a start,
            # restart or stop that holds the start lock before reading it.
            locked, lock_holder = _gateway_start_in_progress(cfg, r)
            if locked and lock_holder is None:
                # The start lock was released, so the listener may have
                # changed hands: read it again. The run waits for the lock
                # only once, so this ends.
                continue
        code, body = _gateway_health_probe(
            cfg,
            timeout=5.0,
            response_limit=_HEALTH_DOCUMENT_MAX_BYTES,
            allow_truncation=False,
            bypass_proxy=True,
        )
        break
    if code == 200:
        holder = "" if trust.trusted or lock_holder is not None else _gateway_port_holder(cfg)
        if lock_holder is not None:
            # The listener can be mid-handover (GAP-0535): it is neither this
            # account's verified gateway nor shown to be another process's.
            _emit(
                "warn",
                "Sidecar API",
                f"{bind}:{cfg.gateway.api_port} answers, but {_gateway_start_in_progress_detail(lock_holder)}",
                r=r,
                remediation=_GATEWAY_START_IN_PROGRESS_REMEDIATION,
            )
            r.sidecar_unverified = True
        elif trust.trusted and _replaced_gateway_executable(trust.record, trust.process, platform_name=sys.platform):
            _emit(
                "warn",
                "Sidecar API",
                f"{bind}:{cfg.gateway.api_port} — this account's gateway (PID {trust.pid}) is still running "
                "a binary that was replaced after it started. Run `defenseclaw-gateway restart` to load "
                "the installed one",
                r=r,
                remediation="Run `defenseclaw-gateway restart`",
            )
        elif trust.trusted:
            _emit("pass", "Sidecar API", f"{bind}:{cfg.gateway.api_port}", r=r)
        elif (owner := _own_foreground_gateway(cfg)) is not None:
            _emit_foreground_gateway_sidecar(cfg, r, owner)
            return None
        elif holder:
            # Another process's /health says nothing about this account's
            # gateway, so its subsystem rows are not shown.
            _emit(
                "fail",
                "Sidecar API",
                _foreign_gateway_port_detail_with_trust(cfg, holder, trust),
                r=r,
                remediation=_foreign_gateway_port_remediation(cfg, holder=holder),
            )
            r.gateway_down, r.gateway_holder = "foreign", holder
            return None
        else:
            # /health is public: any process on the port answers it. This row
            # passed while another account's listener held the API port.
            holders = _linux_foreign_listener_accounts(cfg.gateway.api_port)
            held = f"; the port is held by {holders}" if holders else ""
            move = _foreign_gateway_port_remediation(cfg, then="restart")
            _emit(
                "warn",
                "Sidecar API",
                f"{bind}:{cfg.gateway.api_port} answers, but not as this account's verified gateway "
                f"({trust.detail}){held}. {move}",
                r=r,
                remediation=move,
            )
            # Its effective policy is no evidence about this account's gateway:
            # Policy compared another account's digest with config.yaml and
            # failed (GAP-0384).
            r.sidecar_unverified = True

        try:
            health = json.loads(body)
            if not isinstance(health, dict):
                raise TypeError("health response is not an object")
            subsystems = ["gateway", "watcher", "guardrail", "api", "telemetry", "sandbox"]
            stale_hint_printed = False
            for sub in subsystems:
                expected = _subsystem_expected_enabled(cfg, sub)
                info = health.get(sub)
                if info is None:
                    if sub in {"gateway", "watcher", "guardrail", "api", "telemetry"} or expected is True:
                        _emit("fail", f"  └─ {sub}", "absent from health response", r=r)
                    continue
                if not isinstance(info, dict) or not info:
                    _emit("fail", f"  └─ {sub}", "malformed health entry", r=r)
                    continue
                raw_state = info.get("state", info.get("status", "unknown"))
                if not isinstance(raw_state, str):
                    _emit("fail", f"  └─ {sub}", "malformed health state", r=r)
                    continue
                details = info.get("details")
                if details is not None and not isinstance(details, dict):
                    _emit("fail", f"  └─ {sub}", "malformed health details", r=r)
                    continue
                state = raw_state.strip() or "unknown"
                normalized_state = state.lower()
                unavailable = details.get("watch_roots_unavailable") if isinstance(details, dict) else None
                if sub == "watcher" and isinstance(unavailable, int) and unavailable > 0:
                    names = details.get("admission_scanning_off")
                    connectors = [name for name in names if isinstance(name, str)] if isinstance(names, list) else []
                    severity = _watch_root_coverage_severity(cfg, connectors)
                    label = ", ".join(connectors) if connectors else "configured connectors"
                    from defenseclaw.commands.cmd_status import _watch_root_fix_hint, _watch_root_rescan_hint

                    hint = _watch_root_fix_hint(details)
                    # Another root can be admitted but watched closely at the
                    # same time (GAP-0905): name it too.
                    rescan = _watch_root_rescan_hint(details)
                    _emit(
                        severity,
                        f"  └─ {sub}",
                        f"admission scanning is off for {label}; "
                        f"{unavailable} root(s) unavailable; "
                        + (f"{hint}; " if hint else "")
                        + (f"another root is on, watched closely: {rescan}; " if rescan else "")
                        + "the gateway log names each root",
                        r=r,
                    )
                    continue
                if normalized_state in ("running", "healthy"):
                    if expected is False and sub in {
                        "gateway",
                        "watcher",
                        "guardrail",
                        "sandbox",
                    }:
                        _emit(
                            "warn",
                            f"  └─ {sub}",
                            "running but disabled in config — sidecar is stale, restart it",
                            r=r,
                        )
                        continue
                    detail = state
                    if sub == "guardrail" and isinstance(details, dict):
                        detail += f" ({_guardrail_health_mode(details)})"
                    if sub == "watcher" and isinstance(details, dict):
                        from defenseclaw.commands.cmd_status import _watch_root_rescan_hint

                        rescan = _watch_root_rescan_hint(details)
                        if rescan:
                            # Admission scanning is on; the root is watched closely
                            # while pam_group could add an account to the folder
                            # group (GAP-0905).
                            _emit("warn", f"  └─ {sub}", f"{state}, {rescan}", r=r)
                            continue
                    unverified = details.get("project_skill_roots_unverified") if isinstance(details, dict) else None
                    if sub == "watcher" and isinstance(unverified, int) and unverified > 0:
                        # A managed Windows gateway could not verify a project
                        # skill folder: it is not watched and its skills are
                        # refused (GAP-1356). The gateway log names it.
                        _emit(
                            "warn",
                            f"  └─ {sub}",
                            f"{state}, {unverified} project skill folder(s) could not be verified, are not "
                            "watched and their skills are refused; the gateway log names each folder",
                            r=r,
                        )
                        continue
                    if (
                        sub == "telemetry"
                        and isinstance(details, dict)
                        and details.get("optional_destination_state") == "degraded"
                    ):
                        # An optional destination (a jsonl file whose folder the
                        # gateway cannot reach) fails while local history keeps
                        # working: warn, it recovers without a restart (GAP-1265).
                        summary = str(details.get("optional_destination_failure_summary") or "").strip()
                        _emit(
                            "warn",
                            f"  └─ {sub}",
                            f"{state}, optional destination failing: {summary or 'see gateway /health'}; "
                            "the gateway retries it and the gateway log names the path",
                            r=r,
                        )
                        continue
                    _emit("pass", f"  └─ {sub}", detail, r=r)
                elif normalized_state in ("disabled", "stopped"):
                    # Cross-check the sidecar's view against on-disk
                    # config. A divergence here is almost always a
                    # stale sidecar — the operator ran `defenseclaw
                    # setup …` but never restarted the gateway, so its
                    # in-memory view is out of date. Surface this as a
                    # WARN (not SKIP) so it doesn't get lost in the
                    # noise.
                    if expected is True:
                        _emit(
                            "warn",
                            f"  └─ {sub}",
                            "disabled (reported by sidecar) but enabled in config — sidecar is stale, restart it",
                            r=r,
                        )
                        if not stale_hint_printed:
                            _emit(
                                "warn",
                                "  ",
                                "Run: defenseclaw-gateway restart",
                                r=r,
                            )
                            stale_hint_printed = True
                    else:
                        # When the sidecar published a `details.summary`
                        # (today: gateway standalone-mode short-circuit
                        # in runGatewayLoop), surface it instead of the
                        # generic "disabled (reported by sidecar)".
                        # Otherwise an operator reading doctor output
                        # has no way to tell apart "intentionally
                        # disabled" from "broken but the sidecar
                        # quietly gave up". Falls back to the generic
                        # message when no summary is published, so
                        # other subsystems (telemetry / sandbox / …)
                        # are unaffected.
                        details_obj = details or {}
                        summary = ""
                        if isinstance(details_obj, dict):
                            raw = details_obj.get("summary")
                            if isinstance(raw, str):
                                summary = raw.strip()
                        detail_msg = f"disabled — {summary}" if summary else "disabled (reported by sidecar)"
                        if sub == "gateway" and _fleet_uplink_unused(cfg):
                            # health.gateway is the OpenClaw fleet uplink,
                            # which only proxy connectors use (GAP-1363).
                            detail_msg = "disabled — not used: the configured connectors run through hooks"
                        _emit("skip", f"  └─ {sub}", detail_msg, r=r)
                elif normalized_state == "degraded":
                    # Up but needs operator action (the sandbox subsystem
                    # with a failed listener, manager or OpenShell
                    # gateway), so warn rather than fail.
                    last_error = info.get("last_error")
                    reason = last_error.strip() if isinstance(last_error, str) else ""
                    if sub == "sandbox" and reason.startswith("openshell:"):
                        # The Sandbox section reports the OpenShell gateway
                        # once, with its next step.
                        _emit(
                            "skip",
                            f"  └─ {sub}",
                            f"{_SANDBOX_GATEWAY_DEPENDENCY} (see the Sandbox section)",
                            r=r,
                        )
                    else:
                        _emit("warn", f"  └─ {sub}", f"degraded — {reason}" if reason else "degraded", r=r)
                elif sub == "gateway" and isinstance(details, dict) and isinstance(details.get("hint"), str):
                    # The OpenClaw gateway refused this sidecar's device or
                    # token, and only the operator can fix it: the gateway
                    # keeps retrying and names the step (GAP-0592).
                    last_error = info.get("last_error")
                    reason = last_error.strip() if isinstance(last_error, str) else ""
                    _emit(
                        "fail",
                        f"  └─ {sub}",
                        f"{state} — {reason}" if reason else state,
                        r=r,
                        remediation=details["hint"].strip(),
                    )
                else:
                    audit_db = str(getattr(cfg, "audit_db", "") or "")
                    reason = _telemetry_error_reason(details, audit_db) if sub == "telemetry" else ""
                    _, next_step, freed = _audit_write_failure(health, audit_db) if reason else ("", "", False)
                    # A freed audit disk is a WARN that clears on the next
                    # event, so do not lead with the raw "error" (GAP-2139).
                    shown_state = "recovering" if freed else state
                    _emit(
                        "warn" if freed else "fail",
                        f"  └─ {sub}",
                        f"{shown_state} — {reason}" if reason else state,
                        r=r,
                        remediation=next_step,
                    )
            return health
        except (json.JSONDecodeError, TypeError):
            detail = body if body.startswith("response exceeds") else "could not parse /health response"
            _emit("warn", "Sidecar health JSON", detail, r=r)
    elif code == 0 and lock_holder is not None:
        # Neither this account's verified gateway nor shown to be another
        # process's while a start, restart or stop still runs.
        _emit(
            "warn",
            "Sidecar API",
            f"{bind}:{cfg.gateway.api_port}: {_gateway_start_in_progress_detail(lock_holder)}",
            r=r,
            remediation=_GATEWAY_START_IN_PROGRESS_REMEDIATION,
        )
        r.sidecar_unverified = True
    elif code == 0 and body.startswith("gateway listener identity is unverified:"):
        trust = _trusted_gateway_listener(cfg)
        if (owner := _own_foreground_gateway(cfg)) is not None:
            _emit_foreground_gateway_sidecar(cfg, r, owner)
        elif holder := _foreign_gateway_port_holder(cfg):
            _emit(
                "fail",
                "Sidecar API",
                _foreign_gateway_port_detail_with_trust(cfg, holder, trust),
                r=r,
                remediation=_foreign_gateway_port_remediation(cfg, holder=holder),
            )
            r.gateway_down, r.gateway_holder = "foreign", holder
        elif trust.code == "missing":
            start, remediation = _stopped_gateway_start_advice(cfg)
            _emit(
                "fail",
                "Sidecar API",
                f"the gateway is not running (no verified listener on {bind}:{cfg.gateway.api_port}); {start}",
                r=r,
                remediation=remediation,
            )
            r.gateway_down = "stopped"
        else:
            _emit("fail", "Sidecar API", body, r=r)
            r.sidecar_unverified = True
    elif (owner := _own_foreground_gateway(cfg)) is not None:
        _emit_foreground_gateway_sidecar(cfg, r, owner)
    elif holder := _foreign_gateway_port_holder(cfg):
        # A refused health probe does not prove the port is free. A holder
        # found independently is the cause the operator needs to act on.
        _emit(
            "fail",
            "Sidecar API",
            _foreign_gateway_port_detail(cfg, holder),
            r=r,
            remediation=_foreign_gateway_port_remediation(cfg, holder=holder),
        )
        r.gateway_down, r.gateway_holder = "foreign", holder
    elif code == 0 and "refused" in body.lower():
        start, remediation = _stopped_gateway_start_advice(cfg)
        _emit(
            "fail",
            "Sidecar API",
            f"the gateway is not running (nothing listens on {bind}:{cfg.gateway.api_port}); {start}",
            r=r,
            remediation=remediation,
        )
        r.gateway_down = "stopped"
    else:
        _emit(
            "fail",
            "Sidecar API",
            f"not reachable on port {cfg.gateway.api_port}",
            r=r,
            remediation=(
                "run 'defenseclaw-gateway restart', then 'defenseclaw doctor'; "
                f"if it still fails, read {os.path.join(gateway_home_for_data_dir(cfg.data_dir), 'gateway.log')}"
            ),
        )
    return None


def _check_gateway_auth(cfg, r: _DoctorResult) -> bool:
    """Verify that the CLI's resolved token authenticates to the local API.

    ``/health`` is intentionally public, so a healthy response only proves
    liveness.  Probe ``/status`` as well or Doctor can report a green sidecar
    while every real CLI and hook request receives HTTP 401.
    """
    token, _token_env, _token_source = _daemon_effective_gateway_token(cfg)
    if not token and r.gateway_down == "stopped" and not _custom_gateway_token_env(cfg):
        # The gateway generates and persists its token on its first start, so
        # right after `init --no-start-gateway` nothing needs repair (GAP-1975).
        _emit(
            "skip",
            "Gateway authentication",
            "no gateway token yet — the gateway creates one when it starts: `defenseclaw-gateway start`",
            r=r,
        )
        return True
    if not token:
        _emit(
            "fail",
            "Gateway authentication",
            _missing_gateway_token_detail(cfg),
            r=r,
        )
        return False

    if r.gateway_down:
        # The Sidecar API row already says the gateway is stopped or that the
        # port belongs to another process; the token is not sent either way.
        return True

    trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        locked, holder = _gateway_start_in_progress(cfg, r)
        if holder is not None:
            _emit(
                "warn",
                "Gateway authentication",
                f"{_gateway_start_in_progress_detail(holder)}; the gateway token was not sent",
                r=r,
                remediation=_GATEWAY_START_IN_PROGRESS_REMEDIATION,
            )
            return True
        if locked:
            trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        _emit(
            "fail",
            "Gateway authentication",
            f"{trust.detail}; refusing to send the gateway token",
            r=r,
        )
        return False

    code, body = _http_probe(
        _gateway_api_url(cfg, "/status"),
        headers={"Authorization": f"Bearer {token}"},
        timeout=3.0,
        response_limit=64 * 1024,
        allow_truncation=False,
        bypass_proxy=True,
        bound_peer=trust,
    )
    if code == 200:
        runtime_ok, runtime_detail = _authenticated_runtime_matches(cfg, trust.pid, body)
        if not runtime_ok:
            _emit("fail", "Gateway authentication", runtime_detail, r=r)
            return True
        mismatch_detail = _gateway_cli_token_mismatch_detail(cfg, token)
        if mismatch_detail:
            _emit("fail", "Gateway authentication", mismatch_detail, r=r)
        else:
            _emit("pass", "Gateway authentication", "local token accepted", r=r)
    elif code in {401, 403, 503}:
        _emit(
            "fail",
            "Gateway authentication",
            f"local token rejected (HTTP {code}) — run `defenseclaw doctor --fix` to reconcile the running gateway",
            r=r,
        )
    elif code == 0:
        _emit(
            "fail",
            "Gateway authentication",
            body
            if body.endswith(_GATEWAY_TOKEN_REFUSED)
            else "gateway authentication could not be verified because the trusted status endpoint was unreachable",
            r=r,
        )
    else:
        _emit(
            "fail",
            "Gateway authentication",
            f"verification unavailable (HTTP {code})",
            r=r,
        )
    return True


def _strict_authenticated_runtime_pid(value: object) -> int | None:
    """Parse the exact JSON PID representation emitted by gateway ``/status``.

    The Go producer serializes ``os.Getpid()`` as a JSON number, which
    ``json.loads`` decodes as ``int``. PID-file decimal-string compatibility
    does not apply to this authenticated API contract, so strings, booleans,
    floats, and containers are rejected without coercion.
    """

    if type(value) is not int or value <= 0:
        return None
    return value


def _authenticated_runtime_matches(cfg, trusted_pid: int, body: str) -> tuple[bool, str]:
    """Require authenticated runtime metadata to match local process trust."""
    try:
        payload = json.loads(body)
        runtime = payload.get("runtime", {}) if isinstance(payload, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return False, "authenticated runtime metadata is malformed"
    if not isinstance(runtime, dict):
        return False, "authenticated runtime metadata is unavailable"
    runtime_pid = _strict_authenticated_runtime_pid(runtime.get("pid"))
    if runtime_pid is None:
        return False, "authenticated runtime PID is unavailable"
    if runtime_pid != trusted_pid:
        return False, "authenticated runtime identity does not match the managed listener"
    runtime_home = runtime.get("data_dir", "")
    if not isinstance(runtime_home, str) or not runtime_home.strip():
        return False, "authenticated runtime data home is unavailable"
    if not paths_same(runtime_home, cfg.data_dir):
        return False, "authenticated runtime uses a different canonical data home"
    return True, ""


def _check_openclaw_gateway(cfg, r: _DoctorResult) -> None:
    if openclaw_implied_but_not_installed(cfg):
        # Only claw.mode's default names OpenClaw and nothing on this machine
        # is OpenClaw, so there is no OpenClaw gateway to reach (#958).
        _emit("skip", "OpenClaw gateway", OPENCLAW_NOT_INSTALLED_DETAIL, r=r)
        return
    url = f"http://{cfg.gateway.host}:{cfg.gateway.port}/health"
    code, _ = _http_probe(url, timeout=5.0)
    if code == 200:
        _emit("pass", "OpenClaw gateway", f"{cfg.gateway.host}:{cfg.gateway.port}", r=r)
    else:
        detail = f"not reachable at {cfg.gateway.host}:{cfg.gateway.port}"
        from defenseclaw.commands.cmd_setup import _openclaw_json_gateway_port

        oc_port = _openclaw_json_gateway_port(cfg.claw.config_file)
        if oc_port is not None and oc_port != cfg.gateway.port:
            # GAP-1524: OpenClaw was onboarded on another port.
            detail += (
                f"; openclaw.json sets gateway.port {oc_port}, "
                f"run: defenseclaw setup gateway --port {oc_port}"
            )
        _emit("fail", "OpenClaw gateway", detail, r=r)


def _check_gateway_token_env_alignment(cfg, r: _DoctorResult) -> None:
    """Check that ``gateway.token_env`` names a DefenseClaw master token.

    ``OPENCLAW_GATEWAY_TOKEN`` is the OpenClaw WebSocket credential: the
    OpenClaw account, its plugins and any tool that reads openclaw.json hold
    it, so no resolver uses it as the DefenseClaw master any more (R-TOK).
    DefenseClaw 1.0.9 and earlier saved ``token_env: OPENCLAW_GATEWAY_TOKEN``;
    ``doctor --fix`` (and the upgrade) repoint it at the canonical
    ``DEFENSECLAW_GATEWAY_TOKEN``. A custom ``token_env`` that is empty while
    the canonical var is populated is reported too.
    """
    gw = getattr(cfg, "gateway", None)
    if gw is None:
        return

    configured_env = getattr(gw, "token_env", "") or ""
    if not configured_env:
        # No env var configured at all: the sidecar auth probe covers it.
        return

    if _env_names_equal(configured_env, _OPENCLAW_GATEWAY_TOKEN_ENV):
        _emit(
            "warn",
            "Gateway token env",
            "gateway.token_env names the OpenClaw credential; the DefenseClaw gateway no longer "
            "uses it as its token. Run `defenseclaw doctor --fix` to repoint it at "
            "DEFENSECLAW_GATEWAY_TOKEN.",
            r=r,
            remediation="defenseclaw doctor --fix",
        )
        return

    configured_val = _normalized_gateway_token(os.environ.get(configured_env, ""))
    if configured_val:
        _emit("pass", "Gateway token env", f"{configured_env} is set", r=r)
        return

    canonical = _normalized_gateway_token(os.environ.get(_CANONICAL_GATEWAY_TOKEN_ENV, ""))
    custom_env = _custom_gateway_token_env(cfg)
    if custom_env:
        fallback = "; the canonical fallback is populated" if canonical else ""
        _emit(
            "warn",
            "Gateway token env",
            f"custom token provider {custom_env!r} is empty{fallback} — populate it or "
            "intentionally change gateway.token_env; auto-fix preserves custom providers",
            r=r,
        )
        return

    _emit(
        "warn",
        "Gateway token env",
        f"{configured_env} is empty. Start the gateway (it generates the token) or run "
        "`defenseclaw doctor --fix`.",
        r=r,
    )


def _read_pid_from_file(pid_file: str) -> int:
    """Return the live PID recorded in ``gateway.pid``, or 0.

    Tolerates both the legacy plain-integer format and the current
    ``{"pid": N, ...}`` JSON envelope. Returns 0 on any read/parse
    error or when the PID is not actually alive — callers treat 0 as
    "no live sidecar to inspect".
    """
    record = read_pid_record(pid_file)
    if record.status != "ok" or not pid_alive(record.pid):
        return 0
    return record.pid


@dataclass(frozen=True)
class _GatewayTrust:
    """Result of proving that the configured API target is this home's gateway."""

    code: str
    detail: str
    pid: int = 0
    home_bound: bool = False
    record: PIDRecord | None = None
    process: ProcessEvidence | None = None
    authenticated_migration: bool = False

    @property
    def trusted(self) -> bool:
        return self.code == "trusted" and self.pid > 0


@dataclass(frozen=True)
class _GatewayLifecycleSelection:
    """One custody-checked controller selected for a Doctor lifecycle call."""

    executable: str | None
    requires_running_process: bool


def _gateway_executable_matches(
    record: PIDRecord,
    process: ProcessEvidence,
    *,
    platform_name: str,
) -> bool:
    """Mirror the daemon's platform-specific executable comparison."""
    if not record.executable:
        return False
    if (
        platform_name.startswith("linux")
        and not record.data_dir
        and process.executable == record.executable + " (deleted)"
    ):
        # Linux marks the old mapped inode this way after an atomic binary
        # replacement. This exact path+suffix exception is migration-only.
        return True
    return paths_same(record.executable, process.executable)


def _retired_install_copy(recorded: str, live: str) -> bool:
    """Mirror ``daemon.IsRetiredInstallCopy``: ``live`` is the retirement copy of ``recorded``.

    A source install moves the installed file into
    ``.defenseclaw-install-custody/retired-<sha256>`` beside it while the
    gateway runs; the rename keeps the running inode, so Linux shows that path.
    """
    live = live.removesuffix(" (deleted)")
    custody = posixpath.dirname(live)
    digest = posixpath.basename(live).removeprefix("retired-")
    return (
        bool(recorded)
        and posixpath.basename(custody) == ".defenseclaw-install-custody"
        and posixpath.dirname(custody) == posixpath.dirname(recorded)
        and posixpath.basename(live).startswith("retired-")
        and len(digest) == 64
        and all(c in "0123456789abcdef" for c in digest)
    )


def _replaced_gateway_executable(
    record: PIDRecord | None,
    process: ProcessEvidence | None,
    *,
    platform_name: str,
) -> bool:
    """A home-bound record whose gateway runs a file replaced after it started (#1047).

    Linux then shows the recorded path plus " (deleted)", or the retired
    custody copy beside it. This mirrors ``daemon.verifyReplacedExecutable``:
    the record must still carry this home (checked by the caller), the exact
    install path and the kernel start identity, so it is this account's
    gateway, and a restart loads the installed binary.
    """
    if record is None or process is None or not platform_name.startswith("linux"):
        return False
    if not record.executable or not record.data_dir or not record.start_identity:
        return False
    live = process.executable
    return live == record.executable + " (deleted)" or _retired_install_copy(record.executable, live)


def _gateway_runs_replaced_binary(cfg) -> bool:
    """Whether this home's verified gateway runs a replaced binary."""
    try:
        trust = _managed_gateway_process_trust(cfg)
    except Exception:  # noqa: BLE001 - only refines an already trusted row
        return False
    return trust.trusted and _replaced_gateway_executable(trust.record, trust.process, platform_name=sys.platform)


def _gateway_process_home_binding(
    cfg,
    record: PIDRecord,
    process: ProcessEvidence,
    *,
    platform_name: str,
) -> tuple[bool, bool]:
    """Return ``(bound_to_this_home, positively_foreign_home)``.

    The gateway writes its PID record, with its own data home, in the install
    home (``DEFENSECLAW_HOME``, else ``~/.defenseclaw``). After ``config set
    data_dir`` that is not cfg.data_dir, so the install home that owns this
    data_dir (gateway_home_for_data_dir) is this home as well; setup otherwise
    called its own running gateway foreign and timed out (rel-1-0-6 GAP-0287).
    """
    if record.data_dir:
        matches = _gateway_record_home_matches(cfg, record.data_dir)
        return matches, not matches
    if not platform_name.startswith("linux"):
        return False, False

    for env_name in ("DEFENSECLAW_DATA_DIR", "DEFENSECLAW_HOME"):
        value = _read_linux_process_env_var(process.pid, env_name)
        if value:
            matches = _gateway_record_home_matches(cfg, value)
            return matches, not matches
    return False, False


def _gateway_record_home_matches(cfg, recorded_home: str) -> bool:
    """Accept the configured store or the install home holding gateway.pid."""
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir or not recorded_home:
        return False
    if paths_same(recorded_home, data_dir):
        return True
    try:
        install_home = gateway_home_for_data_dir(data_dir)
    except (OSError, TypeError, ValueError):
        return False
    return paths_same(recorded_home, install_home)


def _darwin_origin_main_launch_generation_matches(
    record: PIDRecord,
    process: ProcessEvidence,
) -> bool:
    """Bridge localized origin/main lstart text to the native start epoch."""
    if record.data_dir or not record.start_time:
        return False
    try:
        recorded_lower_bound = int(record.start_time)
        native_start = int(process.start_identity.partition(".")[0])
    except (TypeError, ValueError, OverflowError):
        return False
    delta = native_start - recorded_lower_bound
    # origin/main captured StartTime immediately before cmd.Start; mirror the
    # daemon's bounded child-registration window without trying to reproduce
    # the inherited locale/timezone used by its `ps -o lstart=` string.
    return 0 <= delta <= 5


def _gateway_process_trust(
    cfg,
    record: PIDRecord,
    process: ProcessEvidence | None,
    *,
    platform_name: str,
) -> _GatewayTrust:
    """Prove a PID generation and bind it to this installation when possible."""
    if record.status == "missing":
        return _GatewayTrust("missing", "the gateway is not running (PID file is missing)", record=record)
    if record.status == "malformed":
        return _GatewayTrust("identity", "managed gateway PID file is invalid", record=record)
    if record.status in {"denied", "unavailable"}:
        return _GatewayTrust(
            "unavailable",
            "managed gateway PID record could not be verified",
            record=record,
        )
    if process is None or process.status == "missing":
        return _GatewayTrust(
            "missing_process",
            "recorded gateway process does not exist",
            record=record,
            process=process,
        )
    if process.status in {"denied", "unavailable"}:
        return _GatewayTrust(
            "unavailable",
            "managed gateway process identity could not be verified",
            record=record,
            process=process,
        )
    deleted_linux_migration = (
        platform_name.startswith("linux")
        and not record.data_dir
        and bool(record.executable)
        and process.executable == record.executable + " (deleted)"
    )
    replaced = _replaced_gateway_executable(record, process, platform_name=platform_name)
    process_name_source = record.executable if deleted_linux_migration or replaced else process.executable
    if (
        gateway_executable_name(
            process_name_source,
            platform_name=platform_name,
        )
        not in GATEWAY_PROCESS_NAMES
    ):
        return _GatewayTrust(
            "identity",
            "recorded PID belongs to an unexpected executable",
            record=record,
            process=process,
        )
    if not record.executable or not record.start_identity:
        return _GatewayTrust(
            "legacy_identity",
            "legacy PID record lacks strong executable/start identity",
            record=record,
            process=process,
        )
    if not replaced and not _gateway_executable_matches(record, process, platform_name=platform_name):
        return _GatewayTrust(
            "identity",
            "recorded gateway executable identity changed",
            record=record,
            process=process,
        )
    start_identity_matches = record.start_identity == process.start_identity
    if platform_name == "darwin" and _darwin_origin_main_launch_generation_matches(record, process):
        start_identity_matches = True
    if not start_identity_matches:
        return _GatewayTrust(
            "identity",
            "recorded gateway process start identity changed",
            record=record,
            process=process,
        )
    home_bound, foreign_home = _gateway_process_home_binding(
        cfg,
        record,
        process,
        platform_name=platform_name,
    )
    if foreign_home:
        return _GatewayTrust(
            "foreign_home",
            "managed PID record belongs to a different canonical data home",
            record.pid,
            record=record,
            process=process,
        )
    if not home_bound:
        return _GatewayTrust(
            "unbound_home",
            "gateway process identity is not bound to this canonical data home",
            record.pid,
            record=record,
            process=process,
        )
    return _GatewayTrust(
        "trusted",
        "managed gateway process identity is current",
        record.pid,
        home_bound=home_bound,
        record=record,
        process=process,
    )


def _managed_gateway_process_trust(
    cfg,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> _GatewayTrust:
    """Collect and validate the managed process identity for this home."""
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return _GatewayTrust("unavailable", "gateway data directory is unavailable")
    platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    record = evidence.pid_record(gateway_pid_path(data_dir))
    process = evidence.process(record.pid) if record.status == "ok" else None
    return _gateway_process_trust(
        cfg,
        record,
        process,
        platform_name=platform_name,
    )


def _authenticated_origin_main_gateway_lifecycle_trust(
    cfg,
    process_trust: _GatewayTrust,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> _GatewayTrust:
    """Bridge one origin/main PID generation into current lifecycle control.

    The previous release wrote executable + kernel start identity but no
    ``data_dir``. That record remains insufficient for signal-based control.
    For an attended Doctor lifecycle repair only, corroborate it with exact
    listener ownership and token-authenticated runtime PID/home metadata. The
    Go daemon then permits only the authenticated graceful shutdown request;
    it never turns this bridge into OS-signal authority.
    """
    if process_trust.code not in {"trusted", "unbound_home"}:
        return process_trust
    record = process_trust.record
    process = process_trust.process
    if (
        record is None
        or process is None
        or bool(record.data_dir.strip())
        or not record.executable.strip()
        or not record.start_identity.strip()
    ):
        return process_trust
    if not _gateway_api_host_is_loopback(cfg):
        return _GatewayTrust(
            "unavailable",
            "configured API target is not loopback; refusing to send gateway credentials",
            process_trust.pid,
            record=record,
            process=process,
        )
    api_port = _gateway_api_port(cfg)
    if not api_port:
        return _GatewayTrust(
            "unavailable",
            "configured API port is invalid",
            process_trust.pid,
            record=record,
            process=process,
        )

    platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    listener = _managed_gateway_listener_evidence(
        api_port,
        host=_gateway_api_host(cfg),
        platform_name=platform_name,
        evidence=evidence,
    )
    strong_identity = _GatewayTrust(
        "trusted",
        "origin/main gateway process identity is current",
        process_trust.pid,
        record=record,
        process=process,
    )
    endpoint_trust = _gateway_listener_trust(strong_identity, listener)
    if not endpoint_trust.trusted:
        return _GatewayTrust(
            endpoint_trust.code,
            "gateway process identity is not bound to this canonical data home; " + endpoint_trust.detail,
            endpoint_trust.pid,
            record=record,
            process=process,
        )

    token, _token_env_name, _token_source = _daemon_effective_gateway_token(cfg)
    if not token:
        return _GatewayTrust(
            "unbound_home",
            "origin/main gateway identity is strong, but no token is available to authenticate its runtime home",
            process_trust.pid,
            record=record,
            process=process,
        )
    code, body = _http_probe(
        _gateway_api_url(cfg, "/status"),
        headers={"Authorization": f"Bearer {token}"},
        timeout=3.0,
        response_limit=64 * 1024,
        allow_truncation=False,
        bypass_proxy=True,
        bound_peer=endpoint_trust,
    )
    if code != 200:
        detail = _token_probe_failure(code, body)
        return _GatewayTrust(
            "unbound_home",
            f"origin/main gateway runtime-home authentication failed ({detail})",
            process_trust.pid,
            record=record,
            process=process,
        )
    runtime_ok, runtime_detail = _authenticated_runtime_matches(
        cfg,
        process_trust.pid,
        body,
    )
    if not runtime_ok:
        return _GatewayTrust(
            "unbound_home",
            runtime_detail,
            process_trust.pid,
            record=record,
            process=process,
        )
    return _GatewayTrust(
        "trusted",
        "origin/main gateway listener and authenticated runtime home are current; "
        "eligible for one bounded graceful migration",
        process_trust.pid,
        home_bound=True,
        record=record,
        process=process,
        authenticated_migration=True,
    )


def _managed_gateway_process_trust_for_lifecycle(
    cfg,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> _GatewayTrust:
    """Return process trust, allowing only the authenticated upgrade bridge."""
    if evidence is None and platform_name is None:
        process_trust = _managed_gateway_process_trust(cfg)
    else:
        process_trust = _managed_gateway_process_trust(
            cfg,
            evidence=evidence,
            platform_name=platform_name,
        )
    record = process_trust.record
    if record is None or bool(record.data_dir.strip()) or process_trust.code not in {"trusted", "unbound_home"}:
        return process_trust
    return _authenticated_origin_main_gateway_lifecycle_trust(
        cfg,
        process_trust,
        evidence=evidence,
        platform_name=platform_name,
    )


def _gateway_listener_trust(
    process_trust: _GatewayTrust,
    listener: ListenerEvidence,
) -> _GatewayTrust:
    """Combine strong process identity with exact endpoint ownership."""
    if not process_trust.trusted:
        return process_trust
    if listener.status == "missing":
        return _GatewayTrust(
            "missing_listener",
            "no listener on the configured API endpoint",
            process_trust.pid,
            home_bound=process_trust.home_bound,
            record=process_trust.record,
            process=process_trust.process,
            authenticated_migration=process_trust.authenticated_migration,
        )
    if listener.status == "ambiguous":
        return _GatewayTrust(
            "ambiguous_listener",
            listener.reason or "multiple processes own the configured API endpoint",
            process_trust.pid,
            home_bound=process_trust.home_bound,
            record=process_trust.record,
            process=process_trust.process,
            authenticated_migration=process_trust.authenticated_migration,
        )
    if listener.status in {"denied", "unavailable"}:
        return _GatewayTrust(
            "unavailable",
            listener.reason or "gateway listener ownership could not be verified",
            process_trust.pid,
            home_bound=process_trust.home_bound,
            record=process_trust.record,
            process=process_trust.process,
            authenticated_migration=process_trust.authenticated_migration,
        )
    if listener.pid != process_trust.pid:
        return _GatewayTrust(
            "foreign_listener",
            "configured API endpoint is owned by another process",
            process_trust.pid,
            home_bound=process_trust.home_bound,
            record=process_trust.record,
            process=process_trust.process,
            authenticated_migration=process_trust.authenticated_migration,
        )
    return _GatewayTrust(
        "trusted",
        "managed gateway owns the configured API endpoint",
        process_trust.pid,
        home_bound=process_trust.home_bound,
        record=process_trust.record,
        process=process_trust.process,
        authenticated_migration=process_trust.authenticated_migration,
    )


def _trusted_gateway_listener(
    cfg,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
    api_port: int | None = None,
) -> _GatewayTrust:
    """Prove an exact local API target before sending a master token.

    *api_port* names the running gateway's own listener when a saved port
    edit has not been applied yet; the proof is the same.
    """
    host = _gateway_api_host(cfg)
    api_port = api_port if api_port is not None and 1 <= api_port <= 65_535 else _gateway_api_port(cfg)
    if not api_port:
        return _GatewayTrust("unavailable", "configured API port is invalid")

    platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    process_trust = _managed_gateway_process_trust(
        cfg,
        evidence=evidence,
        platform_name=platform_name,
    )
    if not process_trust.trusted:
        root_listener = _linux_root_gateway_diagnosis(cfg, process_trust, host, api_port, platform_name)
        if root_listener is not None:
            return root_listener
        from defenseclaw.enforce import asset_lists

        if (
            process_trust.code == "missing"
            and platform_name.startswith("linux")
            and not asset_lists.is_secure_client(cfg)
            and str(getattr(cfg, "deployment_mode", "") or "").strip().lower() != "managed_enterprise"
            and api_port == _gateway_api_port(cfg)
            and _gateway_api_host_is_loopback(cfg)
        ):
            transient = _transient_same_home_gateway_listener(cfg, evidence, host, api_port)
            if transient is not None:
                return transient
        return process_trust
    listener = _managed_gateway_listener_evidence(
        api_port,
        host=host,
        platform_name=platform_name,
        evidence=evidence,
    )
    unlisted = getattr(listener, "status", "") in {"missing", "unavailable"}
    if unlisted and _gateway_runs_as_another_account(process_trust):
        corroborated = _other_account_gateway_listener_evidence(cfg, process_trust.pid, host, api_port)
        if corroborated is not None:
            listener = corroborated
    trust = _gateway_listener_trust(process_trust, listener)
    if trust.trusted and _per_user_root_gateway_process(cfg, trust):
        return _GatewayTrust(
            "root_gateway", ROOT_GATEWAY_REASON + " " + _root_gateway_remedy(cfg),
            trust.pid, home_bound=trust.home_bound, record=trust.record, process=trust.process,
        )
    return trust


def _per_user_root_gateway_process(cfg, trust: _GatewayTrust) -> bool:
    """The fully proven listener is root-owned for a non-root per-user caller."""
    if os.name == "nt" or os.geteuid() == 0 or _doctor_managed(cfg):
        return False
    from defenseclaw.enforce import asset_lists

    return (
        not asset_lists.is_secure_client(cfg)
        and trust.home_bound
        and trust.record is not None
        and bool(trust.record.start_identity)
        and bool(trust.record.data_dir)
        and trust.process is not None
        and trust.process.uid == 0
    )


def _linux_root_gateway_diagnosis(
    cfg, process_trust: _GatewayTrust, host: str, port: int, platform_name: str
) -> _GatewayTrust | None:
    """Name a root listener when procfs hides its executable from this account.

    This result can only explain a refusal. It never has the trusted code used
    for a token-bearing call.
    """
    if (
        not platform_name.startswith("linux")
        or os.name == "nt"
        or os.geteuid() == 0
        or _doctor_managed(cfg)
        or process_trust.code not in {"unavailable", "identity"}
    ):
        return None
    from defenseclaw.enforce import asset_lists

    if asset_lists.is_secure_client(cfg):
        return None
    record = process_trust.record
    data_dir = _configured_gateway_data_dir(cfg)
    if (
        record is None
        or record.status != "ok"
        or record.pid <= 0
        or not record.start_identity
        or not record.executable
        or not record.data_dir
        or not data_dir
        or not _gateway_record_home_matches(cfg, record.data_dir)
        or gateway_executable_name(record.executable, platform_name="linux") not in GATEWAY_PROCESS_NAMES
        or _process_uid(record.pid) != 0
        or not pid_alive(record.pid)
        or not _linux_root_process_identity_matches(record)
        or not _linux_root_listener_at(host, port)
    ):
        return None
    return _GatewayTrust(
        "root_gateway", ROOT_GATEWAY_REASON + " " + _root_gateway_remedy(cfg),
        record.pid, home_bound=True, record=record, process=process_trust.process,
    )


def _linux_root_process_identity_matches(record: PIDRecord) -> bool:
    """Match the kernel start generation and command name without /proc/PID/exe."""
    try:
        with open(f"/proc/{record.pid}/stat", encoding="ascii") as stream:
            raw = stream.read(1 << 20)
        with open(f"/proc/{record.pid}/comm", encoding="ascii") as stream:
            command = stream.read(256).strip()
    except (OSError, UnicodeError):
        return False
    end = raw.rfind(")")
    if end < 0:
        return False
    fields = raw[end + 1 :].split()
    return (
        len(fields) >= 20
        and fields[19] == record.start_identity
        and command == os.path.basename(record.executable)[:15]
    )


def _linux_root_listener_at(host: str, port: int) -> bool:
    """Whether the exact loopback target has a root-owned listening socket."""
    from defenseclaw.doctor_gateway import _linux_proc_net_endpoint, linux_proc_net_table

    try:
        target = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if not target.is_loopback or not 1 <= port <= 65_535:
        return False
    for table_name in ("tcp", "tcp6"):
        try:
            with open(linux_proc_net_table(table_name), encoding="ascii") as table:
                rows = table.readlines()[1:]
        except (OSError, UnicodeError):
            continue
        for row in rows:
            fields = row.split()
            if len(fields) < 8 or fields[3] != "0A" or fields[7] != "0":
                continue
            endpoint = _linux_proc_net_endpoint(fields[1])
            if endpoint is not None and endpoint[1] == port and endpoint[0].version == target.version and (
                endpoint[0] == target or endpoint[0].is_unspecified
            ):
                return True
    return False


def _gateway_runs_as_another_account(trust: _GatewayTrust) -> bool:
    """Whether the verified gateway process belongs to another account (POSIX).

    The macOS app's privileged helper starts this account's gateway as root
    for this home. Its identity verifies (sysctl and ``ps`` describe every
    account's processes), but ``lsof`` lists only this account's sockets, so
    the listener proof sees no listener on the port it holds.
    """
    if os.name == "nt" or trust.process is None:
        return False
    uid = getattr(trust.process, "uid", -1)
    return isinstance(uid, int) and not isinstance(uid, bool) and uid >= 0 and uid != os.getuid()


def _loopback_ip_literal(
    value: object, *, brackets: bool = False
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The loopback IP ``value`` spells literally, or None.

    A name (``localhost``) is no listener: it can resolve to either loopback,
    where another account may listen on the same port.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if brackets and text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return address if address.is_loopback else None


def _foreground_loopback_endpoints(
    host: str, port: int
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """Resolve a connect host once to concrete loopback endpoints."""
    literal = _loopback_ip_literal(host, brackets=True)
    if literal is not None:
        return (literal,)
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except (OSError, ValueError, UnicodeError):
        return ()
    endpoints: dict[ipaddress.IPv4Address | ipaddress.IPv6Address, None] = {}
    for family, _, _, _, sockaddr in rows:
        if family not in {socket.AF_INET, socket.AF_INET6}:
            return ()
        try:
            address = ipaddress.ip_address(sockaddr[0])
        except (IndexError, TypeError, ValueError):
            return ()
        if family == socket.AF_INET6 and (address.version != 6 or len(sockaddr) < 4 or sockaddr[3] != 0):
            return ()
        if family == socket.AF_INET and address.version != 4:
            return ()
        if not address.is_loopback:
            return ()
        endpoints[address] = None
    return tuple(endpoints)


def _foreground_endpoint_closed(address: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> bool:
    """Confirm an alternate resolved endpoint cannot accept a TCP connection."""
    try:
        with socket.create_connection((str(address), port), timeout=0.3):
            return False
    except ConnectionRefusedError:
        return True
    except OSError as exc:
        return exc.errno in {
            errno.EAFNOSUPPORT,
            errno.EPROTONOSUPPORT,
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
            errno.EADDRNOTAVAIL,
        }


def _other_account_gateway_listener_evidence(cfg, pid: int, host: str, api_port: int) -> ListenerEvidence | None:
    """Bind another account's verified gateway to ``host:api_port``, or None.

    No socket table this account may read names that process's listener. The
    gateway publishes its own listener beside gateway.pid (gateway-api.json,
    recordRuntimeAPIAddress): a private file in this home that names the
    verified PID and this exact loopback endpoint, with a listener answering
    there, is the proof ``lsof`` cannot give. The record and the target must
    spell the same loopback IP, and the probe connects to that IP only.
    Anything less keeps the listener unproven, and no token is sent.
    """
    from defenseclaw.logger import _running_gateway_record

    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir or pid <= 0 or not 1 <= api_port <= 65_535:
        return None
    record = _running_gateway_record(data_dir, "gateway-api.json")
    if not record or record.get("pid") != pid:
        return None
    record_host, record_port = record.get("host"), record.get("port")
    if type(record_port) is not int or record_port != api_port or not isinstance(record_host, str):
        return None
    record_ip = _loopback_ip_literal(record_host)
    if record_ip is None or record_ip != _loopback_ip_literal(host, brackets=True):
        return None
    try:
        with socket.create_connection((str(record_ip), api_port), timeout=1):
            pass
    except OSError:
        return None
    return ListenerEvidence("ok", pid=pid, reason="the gateway's own runtime record names this endpoint")


def _transient_same_home_gateway_listener(
    cfg, evidence: GatewayEvidence, host: str, api_port: int
) -> _GatewayTrust | None:
    """Read the gateway's own status proof for a Linux process without a PID file."""
    from defenseclaw.gateway import resolve_trusted_gateway_binary

    home = gateway_home_for_data_dir(cfg.data_dir)
    if not os.path.isabs(home):
        return None
    listener = _managed_gateway_listener_evidence(
        api_port, host=host, platform_name="linux", evidence=evidence
    )
    if listener.status != "ok" or listener.pid <= 0 or _linux_foreign_listener_accounts(api_port):
        return None
    try:
        binary = resolve_trusted_gateway_binary()
        if not binary:
            return None
        env = dict(os.environ)
        env["DEFENSECLAW_HOME"] = home
        report = subprocess.run(
            [binary, "status", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=8,
            env=env,
            check=False,
        )
        if report.returncode != 0 or len(report.stdout) > 2 << 20:
            return None
        status = json.loads(report.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return None
    # Go status checks the process at its reported endpoint. That endpoint
    # must be the listener whose PID was inspected before and after the call.
    if (
        not isinstance(status, dict)
        or status.get("running") is not True
        or status.get("endpoint") != _gateway_api_url(cfg, "/health")
        or not isinstance(status.get("health"), dict)
    ):
        return None
    after = _managed_gateway_listener_evidence(
        api_port, host=host, platform_name="linux", evidence=evidence
    )
    if after.status != "ok" or after.pid != listener.pid:
        return None
    return _GatewayTrust("trusted", "this account's gateway owns the API endpoint", listener.pid, home_bound=True)


def _foreground_current_uid() -> int:
    """Return the effective POSIX account for a status-only foreground proof."""
    return os.geteuid() if hasattr(os, "geteuid") else -1


def _linux_process_uids(pid: int, *, proc_root: str = "/proc") -> tuple[int, ...] | None:
    """The real, effective, saved and filesystem uids the kernel reports for ``pid``."""
    if pid <= 0:
        return None
    try:
        with open(os.path.join(proc_root, str(pid), "status"), encoding="utf-8", errors="replace") as status:
            lines = status.read(1 << 16).splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith("Uid:"):
            fields = line.split()[1:]
            if len(fields) == 4 and all(field.isascii() and field.isdecimal() for field in fields):
                return tuple(int(field) for field in fields)
            return None
    return None


def _foreground_process_owner_uid(
    pid: int, process: ProcessEvidence, platform_name: str, evidence: GatewayEvidence
) -> int:
    """The one account that owns ``process``, or -1 when that is not proven.

    macOS reports the owner with the process identity. On Linux the owner is
    read from the kernel process table and must be the same account in all
    four uid fields, for the same process generation that was identified.
    """
    if process.uid >= 0:
        return process.uid
    if not platform_name.startswith("linux"):
        return -1
    uids = _linux_process_uids(pid)
    if not uids or len(uids) != 4 or len(set(uids)) != 1:
        return -1
    current = evidence.process(pid)
    if (
        current.status != "ok"
        or current.start_identity != process.start_identity
        or current.executable != process.executable
    ):
        return -1
    return uids[0]


@dataclass(frozen=True)
class _ForegroundGatewayOwner:
    pid: int
    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    process: ProcessEvidence


def _foreground_gateway_status_owner(
    cfg, *, platform_name: str | None = None, evidence: GatewayEvidence | None = None
) -> _ForegroundGatewayOwner | None:
    """Prove this account owns a foreground gateway listener for status display.

    Public health may be unavailable while the listener is starting or hung.
    Ownership alone never authorizes token-bearing requests.
    """
    from defenseclaw.enforce import asset_lists
    from defenseclaw.gateway import resolve_trusted_gateway_binary
    from defenseclaw.logger import _running_gateway_record

    platform_name = platform_name or sys.platform
    if not (platform_name in {"win32", "darwin"} or platform_name.startswith("linux")):
        return None
    if asset_lists.is_secure_client(cfg):
        return None
    if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise":
        return None
    port = _gateway_api_port(cfg)
    host = _gateway_api_host(cfg)
    endpoints = _foreground_loopback_endpoints(host, port) if port else ()
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not endpoints or not os.path.isabs(data_dir):
        return None
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    if _managed_gateway_process_trust(cfg, evidence=evidence, platform_name=platform_name).code != "missing":
        return None

    def endpoint_listeners() -> dict[ipaddress.IPv4Address | ipaddress.IPv6Address, ListenerEvidence] | None:
        found: dict[ipaddress.IPv4Address | ipaddress.IPv6Address, ListenerEvidence] = {}
        for address in endpoints:
            listener = _managed_gateway_listener_evidence(
                port, host=str(address), platform_name=platform_name, evidence=evidence
            )
            if listener.status == "ok" and listener.pid > 0:
                found[address] = listener
                continue
            if listener.status == "missing" and _foreground_endpoint_closed(address, port):
                continue
            return None
        return found if len({listener.pid for listener in found.values()}) == 1 else None

    before = endpoint_listeners()
    if before is None:
        return None
    listener_pid = next(iter(before.values())).pid
    # The private record selects one numeric endpoint. Listener inspection and
    # the public request both use that endpoint, never a fresh name lookup.
    record = _running_gateway_record(data_dir, "gateway-api.json", expected_pid=listener_pid)
    if not isinstance(record, dict) or type(record.get("port")) is not int or record["port"] != port:
        return None
    target_ip = _loopback_ip_literal(record.get("host"))
    if target_ip not in before:
        return None
    listener = before[target_ip]

    def runtime_record_matches() -> bool:
        record = _running_gateway_record(data_dir, "gateway-api.json", expected_pid=listener_pid)
        return (
            isinstance(record, dict)
            and type(record.get("port")) is int
            and record["port"] == port
            and _loopback_ip_literal(record.get("host")) == target_ip
        )
    process = evidence.process(listener.pid)
    if process.status != "ok" or not process.start_identity:
        return None
    if gateway_executable_name(process.executable, platform_name=platform_name) not in GATEWAY_PROCESS_NAMES:
        return None
    try:
        binary = resolve_trusted_gateway_binary()
        if not binary or not paths_same(binary, process.executable):
            return None
        if platform_name == "win32":
            from defenseclaw.file_permissions import _windows_current_user_sid

            own_sid = _windows_current_user_sid()
            peer_sid = windows_process_user_sid(listener.pid)
            if not own_sid or own_sid in {"S-1-5-18", "S-1-5-19", "S-1-5-20"} or peer_sid != own_sid:
                return None
        else:
            own_uid = _foreground_current_uid()
            if own_uid <= 0 or _foreground_process_owner_uid(listener.pid, process, platform_name, evidence) != own_uid:
                return None
    except (OSError, ValueError):
        return None

    if not runtime_record_matches():
        return None
    return _ForegroundGatewayOwner(listener.pid, target_ip, process)


def _foreground_gateway_status_health(
    cfg, *, platform_name: str | None = None, evidence: GatewayEvidence | None = None
) -> tuple[int, dict] | None:
    """Read public health from a current foreground owner, without a token."""
    platform_name = platform_name or sys.platform
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    owner = _foreground_gateway_status_owner(cfg, platform_name=platform_name, evidence=evidence)
    if owner is None:
        return None
    port = _gateway_api_port(cfg)
    peer = _GatewayTrust(
        "trusted", "foreground gateway status only", owner.pid, home_bound=True, process=owner.process
    )
    code, body = _http_probe(
        f"http://[{owner.address}]:{port}/health"
        if owner.address.version == 6
        else f"http://{owner.address}:{port}/health",
        timeout=3.0,
        response_limit=2 << 20,
        allow_truncation=False,
        bound_peer=peer,
    )
    if code != 200:
        return None
    try:
        health = json.loads(body)
    except (TypeError, ValueError):
        return None
    if not isinstance(health, dict) or not isinstance(health.get("gateway"), dict):
        return None
    after = _foreground_gateway_status_owner(cfg, platform_name=platform_name, evidence=evidence)
    if (
        after is None
        or after.pid != owner.pid
        or after.address != owner.address
        or after.process.executable != owner.process.executable
        or after.process.start_identity != owner.process.start_identity
        or after.process.uid != owner.process.uid
    ):
        return None
    return owner.pid, health


def _trusted_gateway_listener_for_lifecycle(
    cfg,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> _GatewayTrust:
    """Prove an endpoint, with the authenticated origin/main bridge if needed."""
    if evidence is None and platform_name is None:
        endpoint_trust = _trusted_gateway_listener(cfg)
    else:
        endpoint_trust = _trusted_gateway_listener(
            cfg,
            evidence=evidence,
            platform_name=platform_name,
        )
    if (
        endpoint_trust.code in {"trusted", "unbound_home"}
        and endpoint_trust.record is not None
        and not endpoint_trust.record.data_dir.strip()
    ):
        return _authenticated_origin_main_gateway_lifecycle_trust(
            cfg,
            endpoint_trust,
            evidence=evidence,
            platform_name=platform_name,
        )
    return endpoint_trust


def _read_linux_process_env_var(pid: int, var_name: str) -> str | None:
    """Read one Linux process variable exactly from its NUL-delimited table."""
    if not 0 < pid <= 2_147_483_647 or not var_name:
        return None
    try:
        with open(f"/proc/{pid}/environ", "rb") as process_environment:
            blob = process_environment.read()
    except (FileNotFoundError, PermissionError, OSError):
        return None
    for entry in blob.split(b"\x00"):
        if not entry:
            continue
        key, separator, value = entry.partition(b"=")
        if separator and key.decode("utf-8", errors="replace") == var_name:
            return value.decode("utf-8", errors="replace")
    return ""


def _read_process_env_var(pid: int, var_name: str) -> str | None:
    """Return the named env var's value from a running process's env.

    Tries ``/proc/<pid>/environ`` first (Linux fast path; no
    subprocess), falls back to ``ps eww -p <pid>`` (macOS / BSD where
    /proc isn't a thing, plus a backup path if /proc read fails).
    The fallback parses the FIRST line of ps output (the env line)
    and matches ``VAR=`` tokens; it intentionally does NOT shell out
    to grep so this works with hostile env values (which can contain
    spaces, single quotes, equals signs).

    Returns:
      * The env-var value (possibly empty string "") on success.
      * ``None`` when the process is gone, the env is unreadable
        (perms — common on macOS for processes owned by other users),
        or the var is genuinely not in the process env. ``None`` is
        the "I don't know" sentinel; callers MUST treat it as
        "can't detect drift" not "drift confirmed". Conflating the
        two would turn a permissions blip into a false alarm that
        nags the operator to restart a healthy sidecar.
    """
    if pid <= 0 or not var_name:
        return None

    # Linux fast path: /proc/<pid>/environ is null-separated KEY=VALUE.
    if sys.platform.startswith("linux") or os.path.exists(f"/proc/{pid}"):
        exact_value = _read_linux_process_env_var(pid, var_name)
        if exact_value is not None:
            return exact_value

    # macOS / fallback: ps eww -p <pid> prints "PID TTY STAT TIME CMD ENV...".
    # We ask for just the args (the env appears inline on macOS).
    try:
        proc = subprocess.run(
            ["/bin/ps", "eww", "-p", str(pid)],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=trusted_system_subprocess_env(),
            timeout=2.0,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None

    # ps output: header line, then one or more lines for the process.
    # The env tokens are space-separated VAR=VALUE pairs. Iterate
    # tokens and pick the first one whose key matches; this handles
    # multi-line output and values that don't contain unescaped spaces.
    needle = var_name + "="
    for line in proc.stdout.splitlines()[1:]:
        for token in line.split():
            if token.startswith(needle):
                return token[len(needle) :]
    # We could parse, but the var wasn't there — definitive absence.
    return ""


_NEEDS_RUNNING_GATEWAY = "needs the gateway, which is not running (see Sidecar API)"


def _emit_windows_foreground_gateway_rows(
    cfg, r: _DoctorResult, evidence: GatewayEvidence, platform_name: str
) -> bool:
    """Skip the PID-bound rows for this account's own foreground gateway.

    The Sidecar API row already named the process (r.gateway_down is
    "foreground"). A gateway started without a PID file cannot pass the
    PID-bound identity, owner, token and home rows, and the token is never
    sent to it, so those rows would only call it foreign. The ownership is
    proven again now, for the listener this pass sees, before any row is
    downgraded; if the proof no longer holds the normal rows run and fail.
    """
    owner = _own_foreground_gateway(cfg, platform_name=platform_name)
    if owner is None:
        return False
    # The rows are downgraded only while this pass still sees the proven
    # process on the port. A missing, ambiguous or unreadable listener, or
    # another PID, is what the normal rows fail on.
    listener = evidence.listener(_gateway_api_port(cfg), host=_gateway_api_host(cfg))
    if listener.status != "ok" or listener.pid != owner.pid:
        return False
    served = f"this account's own foreground gateway (PID {owner.pid}) serves the API port without a PID file"
    _emit("skip", "Gateway PID identity", f"{served}; its identity is unverified (see Sidecar API)", r=r)
    _emit("skip", "Gateway listener owner", f"{served}; ownership is proven, PID-bound checks do not apply", r=r)
    for label in ("Gateway token drift", "Gateway home"):
        _emit("skip", label, f"{served}; refusing to send the gateway token", r=r)
    return True


def _check_windows_gateway_diagnostics(
    cfg,
    r: _DoctorResult,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> bool:
    """Run the complete native Windows gateway identity diagnostic set.

    Returns ``True`` when the Windows checks were applicable.  ``evidence``
    and ``platform_name`` are explicit seams so every branch is testable on
    non-Windows CI without pretending the host platform changed globally.
    """
    platform_name = platform_name or sys.platform
    if platform_name != "win32":
        return False
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        _emit("fail", "Gateway PID identity", "gateway data directory is unavailable", r=r)
        return True
    if r.gateway_down == "stopped":
        # The Sidecar API row already names the one cause and its fix; these
        # rows inspect the running gateway, so they would only repeat it
        # (GAP-1389).
        for label in ("Gateway PID identity", "Gateway listener owner", "Gateway token drift", "Gateway home"):
            _emit("skip", label, _NEEDS_RUNNING_GATEWAY, r=r)
        return True
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    if r.gateway_down == "foreground" and _emit_windows_foreground_gateway_rows(cfg, r, evidence, platform_name):
        return True
    pid_path = gateway_pid_path(data_dir)
    record = evidence.pid_record(pid_path)
    process = evidence.process(record.pid) if record.status == "ok" else None
    process_trust = _gateway_process_trust(
        cfg,
        record,
        process,
        platform_name="win32",
    )
    identity_ok = process_trust.trusted
    if identity_ok:
        _emit(
            "pass",
            "Gateway PID identity",
            "executable, process start identity, and data home match",
            r=r,
        )
    elif process_trust.code == "unavailable":
        _emit("skip", "Gateway PID identity", process_trust.detail, r=r)
    else:
        _emit("fail", "Gateway PID identity", process_trust.detail, r=r)

    api_port = _gateway_api_port(cfg)
    api_host = _gateway_api_host(cfg)
    listener = evidence.listener(api_port, host=api_host)

    # Exact native listener ownership + strong PID/home identity authorizes
    # both loopback and documented local standalone bridge addresses. Requests
    # never use proxy state and never follow redirects.
    token, _token_env, _token_source = _daemon_effective_gateway_token(cfg)
    status_code = 0
    status_body = ""
    trust = _gateway_listener_trust(process_trust, listener)
    if not api_port:
        status_error = "configured API port is invalid"
    elif not token:
        status_error = "no local gateway authentication state is configured"
    elif not trust.trusted:
        status_error = f"{trust.detail}; refusing to send the gateway token"
    else:
        status_code, status_body = _http_probe(
            _gateway_api_url(cfg, "/status"),
            headers={"Authorization": f"Bearer {token}"},
            timeout=3.0,
            response_limit=64 * 1024,
            allow_truncation=False,
            bypass_proxy=True,
            bound_peer=trust,
        )
        status_error = ""

    runtime: dict = {}
    peer_broker = None
    if status_code == 200:
        try:
            payload = json.loads(status_body)
            candidate = payload.get("runtime", {}) if isinstance(payload, dict) else {}
            if isinstance(candidate, dict):
                runtime = candidate
            if isinstance(payload, dict):
                peer_broker = payload.get("route_peer_broker")
        except (json.JSONDecodeError, TypeError):
            runtime = {}

    runtime_pid = _strict_authenticated_runtime_pid(runtime.get("pid"))

    if listener.status == "missing":
        _emit("fail", "Gateway listener owner", "no listener on the configured API port", r=r)
    elif listener.status == "ambiguous":
        _emit(
            "fail",
            "Gateway listener owner",
            listener.reason or "multiple processes own the configured API endpoint",
            r=r,
        )
    elif listener.status in {"denied", "unavailable"}:
        _emit("skip", "Gateway listener owner", listener.reason or "listener inspection unavailable", r=r)
    elif record.status != "ok" or listener.pid != record.pid:
        holder = _gateway_port_holder(cfg) if listener.pid > 0 else ""
        _emit(
            "fail",
            "Gateway listener owner",
            "configured API port is owned by "
            + (holder or "an unexpected process")
            + ", not by this account's gateway",
            r=r,
        )
    elif not identity_ok:
        _emit("fail", "Gateway listener owner", "listener PID matches an unverified or stale PID record", r=r)
    elif status_code == 200 and runtime_pid is None:
        _emit("fail", "Gateway listener owner", "authenticated runtime PID is unavailable", r=r)
    elif runtime_pid is not None and runtime_pid != listener.pid:
        _emit("fail", "Gateway listener owner", "authenticated runtime identity does not match listener owner", r=r)
    else:
        _emit("pass", "Gateway listener owner", "configured API listener is owned by the managed gateway", r=r)

    if status_error == "no local gateway authentication state is configured":
        _emit(
            "fail",
            "Gateway token drift",
            _missing_gateway_token_detail(cfg),
            r=r,
        )
    elif status_error:
        _emit("fail", "Gateway token drift", status_error, r=r)
    elif status_code in {401, 403, 503}:
        _emit("fail", "Gateway token drift", "gateway authentication drift detected", r=r)
    elif status_code == 0:
        _emit(
            "fail",
            "Gateway token drift",
            status_body
            if status_body.endswith(_GATEWAY_TOKEN_REFUSED)
            else "gateway authentication could not be verified because the trusted status endpoint was unreachable",
            r=r,
        )
    elif status_code != 200:
        _emit("fail", "Gateway token drift", f"authentication verification failed (HTTP {status_code})", r=r)
    elif not runtime:
        _emit("fail", "Gateway token drift", "authenticated runtime metadata is unavailable", r=r)
    else:
        _emit("pass", "Gateway token drift", "local authentication state matches the live gateway", r=r)

    runtime_home = runtime.get("data_dir", "") if runtime else ""
    if process_trust.code == "foreign_home":
        _emit(
            "fail",
            "Gateway home",
            "managed PID record is bound to a different canonical data home",
            r=r,
        )
    elif status_error and status_error != "no local gateway authentication state is configured":
        _emit("skip", "Gateway home", status_error, r=r)
    elif status_code in {401, 403, 503}:
        _emit("skip", "Gateway home", "authentication drift prevents trusted runtime-home inspection", r=r)
    elif status_code == 0:
        _emit("skip", "Gateway home", "gateway is unreachable; runtime home could not be inspected", r=r)
    elif status_code != 200 or not isinstance(runtime_home, str) or not runtime_home.strip():
        _emit("skip", "Gateway home", "authenticated runtime-home evidence is unavailable", r=r)
    elif not paths_same(runtime_home, cfg.data_dir):
        _emit("fail", "Gateway home", "running gateway uses a different canonical data home", r=r)
    else:
        _emit("pass", "Gateway home", "running gateway uses this canonical data home", r=r)
    _emit_route_peer_broker_row(peer_broker, r)
    return True


def _capacity_count(counts, key: str) -> int:
    value = counts.get(key) if isinstance(counts, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _check_hook_capacity(cfg, health: dict | None, r: _DoctorResult) -> None:
    """The Hook capacity row on every OS (S8 DESIGN 18, review P2-2).

    A managed gateway gives its administrator the window in /health. A
    per-user gateway serves it only in its authenticated /status, because
    its /health needs no credential and the counts are this account load
    (review P3-2), so it is read there with the gateway token, the way the
    runtime rows are. No row without a credential or on an older gateway.
    """
    capacity = health.get("hook_capacity") if isinstance(health, dict) else None
    if not isinstance(capacity, dict):
        document, _problem, _checked = _authenticated_gateway_status_document(cfg)
        capacity = document.get("hook_capacity") if isinstance(document, dict) else None
    _emit_hook_capacity_row(capacity, r)


def _emit_hook_capacity_row(capacity, r: _DoctorResult) -> None:
    """Hook capacity: tool calls that ended at their answer budget (S8 DESIGN 18).

    The gateway counts, per minute over its last hour, the hook calls it
    answered in time and the ones that ran out of their answer budget: a
    deadline deny (the hook blocked the call, the managed and strict
    answer) or a late allow (the call ran without a check, the default
    per-user answer). Any of them means the host got more tool calls than it
    can check in time; the sizing page gives the measured rate per host.
    """
    if not isinstance(capacity, dict):
        return
    window = capacity.get("window") if isinstance(capacity.get("window"), dict) else {}
    peak = capacity.get("peak_minute") if isinstance(capacity.get("peak_minute"), dict) else {}
    minutes = _capacity_count(capacity, "window_minutes") or 60
    doc = str(capacity.get("sizing_doc") or "")[:200]
    carried = _capacity_count(capacity, "answered_per_minute_peak")
    denies, late = _capacity_count(window, "deadline_denies"), _capacity_count(window, "late_allows")
    shed = _capacity_count(window, "shed")
    if denies + late + shed == 0:
        detail = (
            f"no tool call ran out of its answer budget in the last {minutes} min "
            f"(peak {carried} calls answered in one minute)"
        )
        _emit("pass", "Hook capacity", detail, r=r)
        return
    start = str(capacity.get("peak_minute_start") or "")[:40]
    peak_denies = _capacity_count(peak, "deadline_denies")
    peak_late = _capacity_count(peak, "late_allows")
    peak_shed = _capacity_count(peak, "shed")
    peak_answered = _capacity_count(peak, "answered")
    clauses = []
    if denies + late:
        clauses.append(
            f"{denies} tool call(s) were denied and {late} ran unchecked "
            "because DefenseClaw could not check them in time"
        )
    if shed:
        # A refused call is blocked by its hook when its budget ends unless a
        # resend is admitted (review P2-3); the clause is the status one.
        from defenseclaw.commands.cmd_status import _hook_capacity_shed_clause

        clauses.append(_hook_capacity_shed_clause(shed))
    verdict = (
        "This host is over its hook capacity"
        if denies + late
        else "An account is over its hook budget or this host is over its hook capacity"
    )
    detail = (
        f"in the last {minutes} min " + "; and ".join(clauses) + f" (busiest minute {start}: "
        f"{peak_denies} denied, {peak_late} unchecked, {peak_shed} refused, "
        f"{peak_answered} answered). {verdict}, not a policy result; "
        f"run fewer agents at once or use a larger host"
    )
    if doc:
        detail += f" (sizing: {doc})"
    _emit("warn", "Hook capacity", detail, r=r)


def _check_host_records(cfg, health: dict | None, r: _DoctorResult) -> None:
    """The Host records row of a managed gateway (GAP-2042).

    The managed gateway gives its administrator the count in /health, and
    in its authenticated /status (read once per Doctor run). No row on a
    per-user gateway, Secure Client or an older gateway.
    """
    records = health.get("host_records") if isinstance(health, dict) else None
    if not isinstance(records, dict):
        document, _problem, _checked = _authenticated_gateway_status_document(cfg)
        records = document.get("host_records") if isinstance(document, dict) else None
    _emit_host_records_row(records, r)


def _emit_host_records_row(records, r: _DoctorResult) -> None:
    """Host records: the managed hook's decisions taken without the gateway.

    A managed hook that cannot get a gateway answer decides by its fail mode
    and writes one record to the host log (journal, unified log or the
    Windows Application event log). Those decisions are not in the audit
    log. Blocks in the window while the gateway reports healthy now are the
    case to look at: calls were blocked with no policy answer. The records are counted
    only; any local account can write the same tag, so they are not proof.
    """
    from defenseclaw.commands.cmd_status import _host_records_status, _host_records_summary

    status = _host_records_status({"host_records": records})
    if status is None:
        return
    if not status["readable"]:
        reason = status["reason"] or "unknown"
        _emit("skip", "Host records", f"the host log was not read: {reason}", r=r)
        return
    detail = _host_records_summary(status)
    if status["last_read"]:
        detail += f" (last read {status['last_read']})"
    if status["blocks"]:
        detail += (
            f". {status['blocks']} blocks in the last {status['window_hours']} h; the gateway reports healthy now. "
            "A managed hook blocked those calls without a gateway answer; the decisions are in the host log, "
            "not in the audit log"
        )
        _emit("warn", "Host records", detail, r=r)
        return
    _emit("pass", "Host records", detail, r=r)


def _emit_route_peer_broker_row(broker, r: _DoctorResult) -> None:
    """Managed Windows route-only: the hook guardian peer SID broker.

    The gateway adds ``route_peer_broker`` to its authenticated status only
    on a managed Windows host with route-only connectors; it asks the broker
    about the status connection itself. While the broker does not answer the
    gateway refuses every route-only caller.
    """
    if not isinstance(broker, dict):
        return
    state = broker.get("state")
    detail = str(broker.get("detail") or "")[:300]
    suffix = f" ({detail})" if detail else ""
    if state == "ok":
        _emit("pass", "Route-only peer broker", "the hook guardian proves the account of each route-only caller", r=r)
    elif state == "unavailable":
        _emit(
            "fail",
            "Route-only peer broker",
            "the hook guardian peer broker does not answer, so the gateway refuses every route-only "
            "Claude Code and Codex call (401); start or repair the DefenseClaw hook guardian service" + suffix,
            r=r,
        )
    else:
        _emit(
            "warn",
            "Route-only peer broker",
            "the hook guardian peer broker did not verify this connection" + suffix,
            r=r,
        )


def _watchdog_enabled(cfg) -> bool:
    watchdog = getattr(getattr(cfg, "gateway", None), "watchdog", None)
    return bool(getattr(watchdog, "enabled", True))


def _inspect_windows_watchdog_runtime(cfg, evidence: GatewayEvidence) -> tuple[str, str, object | None]:
    """Return a read-only lifecycle posture and optional last-known state.

    The result deliberately distinguishes repairable stopped/invalid records
    from unsafe or live-foreign identity evidence. Only the former may be
    handed to the gateway's own lifecycle repair path.
    """
    # The watchdog keeps its PID, ownership lock and state beside gateway.pid
    # in the install home, which is not the data_dir once config set data_dir
    # has moved the store (GAP-0801).
    home = gateway_home_for_data_dir(cfg.data_dir)
    pid_path = os.path.join(home, "watchdog.pid")
    ownership_path = os.path.join(home, ".watchdog.lock")
    record = evidence.watchdog_pid_record(pid_path)
    if record.status == "malformed":
        reason = record.reason or "canonical PID file is invalid"
        lowered = reason.lower()
        unsafe_markers = (
            "reparse",
            "symbolic link",
            "not a regular file",
            "exceeds",
            "owner",
            "dacl",
            "broad",
            "custody",
        )
        if any(marker in lowered for marker in unsafe_markers):
            return ("unsafe", reason, None)
    if record.status in {"denied", "unavailable"}:
        return ("uninspectable", record.reason or "canonical PID file could not be inspected", None)

    ownership = evidence.watchdog_ownership(ownership_path, pid_path)
    ownership_label = "stable .watchdog.lock" if ownership.source == "stable" else "legacy canonical PID"
    if ownership.status == "unsafe":
        return ("unsafe", f"{ownership_label} ownership is unsafe: {ownership.reason}", None)
    if ownership.status in {"denied", "unavailable"}:
        return (
            "uninspectable",
            f"{ownership_label} ownership could not be verified: {ownership.reason}",
            None,
        )
    ownership_held = ownership.status == "held"

    if record.status == "missing":
        if ownership_held:
            return (
                "uninspectable",
                f"{ownership_label} ownership is held but the canonical PID publication is missing",
                None,
            )
        return ("stopped", "canonical PID file is missing and no ownership lock is held", None)
    if record.status == "malformed":
        reason = record.reason or "canonical PID file is invalid"
        if ownership_held:
            return (
                "uninspectable",
                f"{ownership_label} ownership is held but the canonical PID publication is invalid: {reason}",
                None,
            )
        return ("invalid", f"{reason}; no ownership lock is held", None)

    process = evidence.process(record.pid)
    if process.status == "missing":
        if ownership_held:
            return (
                "uninspectable",
                f"{ownership_label} ownership is held but the recorded watchdog process does not exist",
                None,
            )
        return ("stale", "recorded watchdog process does not exist", None)
    if process.status in {"denied", "unavailable"}:
        return ("uninspectable", process.reason or "watchdog process could not be inspected", None)
    if gateway_executable_name(process.executable) not in GATEWAY_PROCESS_NAMES:
        return ("foreign", "recorded PID belongs to an unexpected executable", None)
    if not record.executable or not record.start_identity:
        if ownership_held:
            return (
                "uninspectable",
                f"{ownership_label} ownership is held but the PID record lacks the strong Windows identity",
                None,
            )
        return ("invalid", "PID record lacks the strong executable/start identity required on Windows", None)
    if canonical_path(record.executable) != canonical_path(process.executable):
        return ("foreign", "recorded PID executable identity does not match the live process", None)
    if record.start_identity != process.start_identity:
        return ("foreign", "recorded PID start identity does not match the live process", None)

    if not ownership_held:
        return (
            "unowned",
            f"matching live PID {record.pid} has no held stable or legacy watchdog ownership lock",
            None,
        )

    state_path = os.path.join(home, "watchdog.state")
    return (
        "running",
        f"PID {record.pid} executable/start identity match and {ownership_label} ownership is held",
        evidence.watchdog_state(state_path),
    )


def _check_windows_watchdog_diagnostics(
    cfg,
    r: _DoctorResult,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> bool:
    """Surface watchdog lifecycle and downstream protection health on Windows."""
    platform_name = platform_name or sys.platform
    if platform_name != "win32":
        return False
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    enabled = _watchdog_enabled(cfg)
    posture, detail, state = _inspect_windows_watchdog_runtime(cfg, evidence)

    if not enabled:
        if posture == "stopped":
            _emit("skip", "Watchdog runtime", "disabled by configuration and not running", r=r)
        else:
            _emit("warn", "Watchdog runtime", f"disabled by configuration, but lifecycle posture is {posture}", r=r)
        _emit("skip", "Watchdog last-known state", "watchdog enforcement is disabled", r=r)
        return True

    if posture == "running":
        _emit("pass", "Watchdog runtime", detail, r=r)
    elif posture == "stopped" and r.gateway_down == "stopped":
        # `defenseclaw-gateway stop` stops the watchdog too, and start starts
        # both, so this is the Sidecar API failure again (GAP-1389).
        _emit(
            "skip",
            "Watchdog runtime",
            "stopped with the gateway; 'defenseclaw-gateway start' starts both",
            r=r,
        )
        _emit("skip", "Watchdog last-known state", "watchdog is not running", r=r)
        return True
    elif posture in {"stopped", "invalid", "stale"}:
        _emit("fail", "Watchdog runtime", f"enabled but not running: {detail}", r=r)
        _emit("skip", "Watchdog last-known state", "watchdog is not running", r=r)
        return True
    elif posture in {"unsafe", "foreign", "unowned"}:
        _emit("fail", "Watchdog runtime", f"enabled but lifecycle ownership is {posture}: {detail}", r=r)
        _emit("skip", "Watchdog last-known state", "watchdog process identity is not trusted", r=r)
        return True
    else:
        _emit("warn", "Watchdog runtime", f"enabled but lifecycle posture cannot be verified: {detail}", r=r)
        _emit("skip", "Watchdog last-known state", "watchdog process identity could not be verified", r=r)
        return True

    if state is None or state.status == "missing":
        _emit("warn", "Watchdog last-known state", "running, but no last-known protection state is available", r=r)
    elif state.status != "ok":
        _emit("warn", "Watchdog last-known state", state.reason or "last-known state could not be verified", r=r)
    elif state.state == "healthy":
        _emit("pass", "Watchdog last-known state", "healthy", r=r)
    elif state.state == "degraded":
        _emit(
            "warn",
            "Watchdog last-known state",
            "degraded: a required downstream connector or protection subsystem did not converge; "
            "repair that subsystem (restarting the watchdog is not a repair)",
            r=r,
        )
    elif any(
        repair.get("state") == "applied"
        and repair.get("repair_id") in {"doctor.gateway.service.reconcile", "doctor.gateway.watchdog.reconcile"}
        for repair in r.repairs
    ):
        _emit(
            "warn",
            "Watchdog last-known state",
            "down when last recorded, before this run started the gateway; "
            "run 'defenseclaw doctor' again in a minute to confirm it is healthy",
            r=r,
        )
    else:
        _emit(
            "fail",
            "Watchdog last-known state",
            "down: gateway health is unavailable and protection status cannot be verified",
            r=r,
        )
    return True


_HOOK_CREDENTIAL_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")
_HOOK_CREDENTIAL_VALUE_RE = re.compile(r"[0-9a-f]{64}")


def _connector_hook_credential_problems(cfg, trust: _GatewayTrust | None) -> list[str]:
    """Name active connectors whose scoped hook credential is damaged or refused.

    GAP-1244: a hook credential that drifted from the one the gateway loaded
    blocked every prompt while Doctor reported the gateway token as fine. A
    malformed file is reported without sending it; a well-formed one is sent
    only to the verified gateway, on a GET the hook route answers with 405 once
    authentication passed, so no hook event is submitted. ``trust`` is resolved
    on first use when None.
    """
    hooks_dir = os.path.join(str(getattr(cfg, "data_dir", "") or ""), "hooks")
    problems: list[str] = []
    for scope in _doctor_active_connectors(cfg):
        if not _HOOK_CREDENTIAL_NAME_RE.fullmatch(scope):
            continue
        path = os.path.join(hooks_dir, f".hook-{scope}.token")
        if os.path.islink(path):
            # The gateway refuses a redirected credential path. Do not read
            # its target, but report the connector whose hooks will get 401.
            problems.append(scope)
            continue
        if not os.path.isfile(path):
            # A gateway restart mints a missing credential as it replaces a
            # damaged one, so both get the same repair (GAP-1436).
            from defenseclaw.hook_integrity import hook_runtime_problems

            if any(problem.startswith("hook token ") for problem in hook_runtime_problems(cfg, scope)):
                problems.append(scope)
            continue
        try:
            with open(path, "rb") as stream:
                body = stream.read(4097)
        except OSError:
            continue
        value = body.decode("ascii", "replace").strip()
        if len(body) > 4096 or not _HOOK_CREDENTIAL_VALUE_RE.fullmatch(value):
            problems.append(scope)
            continue
        if trust is None:
            trust = _trusted_gateway_listener(cfg)
        if not trust.trusted:
            continue
        code, _detail = _http_probe(
            _gateway_api_url(cfg, "/api/v1/inspect/tool"),
            headers={
                "Authorization": f"Bearer {value}",
                "X-DefenseClaw-Connector": scope,
                "X-DefenseClaw-Client": "doctor-hook-credential-probe",
            },
            timeout=3.0,
            response_limit=4096,
            bypass_proxy=True,
            bound_peer=trust,
        )
        if code == 401:
            problems.append(scope)
    return problems


def _check_connector_hook_credentials(cfg, r: _DoctorResult) -> None:
    """Report connector hook credentials the gateway would refuse (GAP-1244)."""
    problems = _connector_hook_credential_problems(cfg, None)
    if not problems:
        return
    names = ", ".join(problems)
    _emit(
        "fail",
        "Connector hook credential",
        f"the {names} hook credential is missing, damaged or not the one the gateway issued, "
        "so its hooks are refused; run `defenseclaw doctor --fix` (or `defenseclaw-gateway restart`) to re-issue it",
        r=r,
    )


def _check_gateway_token_drift(cfg, r: _DoctorResult) -> None:
    """Compare daemon-effective auth state only after strong PID/home proof.

    This is a read-only fallback for platforms where endpoint ownership or the
    authenticated status probe is unavailable.  It deliberately reuses the
    daemon-effective provider (including custom ``token_env`` values) instead
    of hard-coding the canonical variable, and never reads an untrusted PID's
    environment.
    """
    trust = _managed_gateway_process_trust(cfg)
    if trust.code in {"missing", "missing_process"}:
        return
    if not trust.trusted:
        _emit(
            "skip",
            "Gateway token drift",
            f"{trust.detail}; process authentication state was not inspected",
            r=r,
        )
        return

    configured_token, token_env_name, _token_source = _daemon_effective_gateway_token(cfg)
    if not configured_token or not token_env_name:
        return

    process_token = _read_process_env_var(trust.pid, token_env_name)
    if process_token is None:
        _emit(
            "skip",
            "Gateway token drift",
            f"could not inspect managed sidecar pid {trust.pid} authentication environment",
            r=r,
        )
        return
    process_token = _normalized_gateway_token(process_token)
    if not process_token:
        _emit(
            "skip",
            "Gateway token drift",
            f"managed sidecar pid {trust.pid} has no inspectable {token_env_name} value",
            r=r,
        )
        return

    if _gateway_tokens_equal(process_token, configured_token):
        _emit(
            "pass",
            "Gateway token drift",
            f"managed sidecar pid {trust.pid} authentication matches the daemon-effective provider",
            r=r,
        )
        return

    _emit(
        "fail",
        "Gateway token drift",
        f"managed sidecar pid {trust.pid} authentication differs from the "
        "daemon-effective provider. Run `defenseclaw doctor --fix` (or "
        "`defenseclaw-gateway restart`) to reconcile.",
        r=r,
    )


def _lsof_gateway_listener_evidence(port: int, *, host: str = "") -> ListenerEvidence:
    """Inspect one API listener through a fixed, trusted ``lsof`` binary.

    Uses ``lsof`` (present on macOS and many Linux installs), then filters its
    machine-readable endpoint records for either the exact connect address or
    an unspecified/wildcard bind.  An exact ``lsof -iTCP@host:port`` selector
    alone is insufficient on macOS: it omits a ``0.0.0.0``/``::`` listener
    even though that listener receives loopback traffic.
    """
    if not 1 <= port <= 65_535:
        return ListenerEvidence("unavailable", reason="configured API port is invalid")
    lsof_path = _trusted_lsof_path()
    if not lsof_path:
        return ListenerEvidence("unavailable", reason="trusted lsof binary is unavailable")
    selector = f"-iTCP:{port}"
    target_host = host.strip("[]")
    if target_host and target_host.casefold() != "localhost":
        try:
            target_version = ipaddress.ip_address(target_host).version
        except ValueError:
            return ListenerEvidence("unavailable", reason="configured API host is not an IP literal")
        selector = f"-i{target_version}TCP:{port}"
    try:
        proc = subprocess.run(
            [
                lsof_path,
                "-nP",
                "-a",
                selector,
                "-sTCP:LISTEN",
                "-FpRcn",
            ],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=trusted_system_subprocess_env(),
            timeout=2.0,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ListenerEvidence("unavailable", reason="lsof listener inspection failed")
    if proc.returncode != 0:
        if proc.returncode == 1 and not proc.stdout.strip():
            return ListenerEvidence("missing", reason="no TCP listener on the configured API endpoint")
        return ListenerEvidence("unavailable", reason="lsof listener inspection failed")
    listener_pids: set[int] = set()
    images: dict[int, tuple[int, str]] = {}
    current_pid = 0
    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("p"):
            try:
                current_pid = int(raw_line[1:])
            except ValueError:
                current_pid = 0
            images[current_pid] = (0, "")
        elif raw_line.startswith("R") and current_pid:
            with contextlib.suppress(ValueError):
                images[current_pid] = (int(raw_line[1:]), images[current_pid][1])
        elif raw_line.startswith("c") and current_pid:
            images[current_pid] = (images[current_pid][0], raw_line[1:])
        elif raw_line.startswith("n") and current_pid and _lsof_listener_address_matches(raw_line[1:], host, port):
            listener_pids.add(current_pid)
    listener_pids = _without_unexeced_forks(listener_pids, images)
    if len(listener_pids) == 1:
        return ListenerEvidence("ok", pid=next(iter(listener_pids)))
    if len(listener_pids) > 1:
        # Multiple owners can occur with SO_REUSEPORT. Returning an arbitrary
        # first PID could authorize a bearer request to an attacker-controlled
        # listener selected by the kernel, so ambiguity fails closed.
        return ListenerEvidence("ambiguous", reason=_multiple_listener_owners_reason(listener_pids))
    return ListenerEvidence("missing", reason="no TCP listener on the configured API endpoint")


def _without_unexeced_forks(owners: set[int], images: dict[int, tuple[int, object]]) -> set[int]:
    """Drop the owners that are another owner's fork that has not exec'd yet.

    Between fork and exec a child holds a copy of every descriptor of its
    parent, the listening socket included, and runs the parent's image. The
    gateway forks for its scanners and helpers, so a listener scan can see
    such a child as a second owner (GAP-0535). ``images`` maps a PID to its
    parent PID and image; a child whose parent is an owner with the same
    image is that owner. A child that exec'd another program is not dropped.
    """
    forks = set()
    for pid in owners:
        parent, image = images.get(pid, (0, None))
        if image and parent != pid and parent in owners and images.get(parent, (0, None))[1] == image:
            forks.add(pid)
    return owners - forks


def _multiple_listener_owners_reason(owners: set[int]) -> str:
    return "multiple processes own listeners for the configured API endpoint: PIDs " + ", ".join(
        str(pid) for pid in sorted(owners)
    )


def _gateway_listener_pid(port: int, *, host: str = "") -> int:
    """Backward-compatible PID view over the structured lsof evidence."""
    listener = _lsof_gateway_listener_evidence(port, host=host)
    return listener.pid if listener.status == "ok" else 0


def _trusted_lsof_path() -> str:
    """Return a fixed system lsof path, never a PATH-resolved executable."""
    return trusted_lsof_path()


def _lsof_listener_address_matches(endpoint: str, host: str, port: int) -> bool:
    """Match an lsof listener endpoint to an exact or wildcard target."""
    endpoint = endpoint.strip()
    if endpoint.endswith(" (LISTEN)"):
        endpoint = endpoint[: -len(" (LISTEN)")].rstrip()
    address, separator, raw_port = endpoint.rpartition(":")
    if not separator or raw_port != str(port):
        return False
    address = address.strip().strip("[]")
    if not host:
        return True
    if address == "*":
        return True
    try:
        local_address = ipaddress.ip_address(address)
        if host.strip("[]").casefold() == "localhost":
            return local_address.is_unspecified or local_address.is_loopback
        target_address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return local_address.version == target_address.version and (
        local_address.is_unspecified or local_address == target_address
    )


def _linux_gateway_listener_evidence(
    port: int,
    *,
    host: str = "",
    proc_root: str = "/proc",
) -> ListenerEvidence:
    """Resolve one Linux TCP listener owner without optional userland tools.

    Linux exposes listening socket inodes in ``/proc/self/net/tcp*`` and each
    process's descriptors as ``socket:[inode]`` links.  Require every socket
    inode for the port to resolve to the same PID; partial visibility and
    ``SO_REUSEPORT`` ambiguity fail closed.
    """
    from defenseclaw.doctor_gateway import linux_proc_net_table

    if not 1 <= port <= 65_535:
        return ListenerEvidence("unavailable", reason="configured API port is invalid")

    target_address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    target_is_localhost = False
    if host:
        target_host = host.strip("[]")
        if target_host.casefold() == "localhost":
            target_is_localhost = True
        else:
            try:
                target_address = ipaddress.ip_address(target_host)
            except ValueError:
                return ListenerEvidence("unavailable", reason="configured API host is not an IP literal")

    socket_inodes: set[str] = set()
    table_found = False
    for table_name in ("tcp", "tcp6"):
        table_path = linux_proc_net_table(table_name, proc_root)
        try:
            with open(table_path, encoding="ascii") as table:
                rows = table.readlines()[1:]
            table_found = True
        except FileNotFoundError:
            continue
        except (OSError, UnicodeError):
            return ListenerEvidence("unavailable", reason="Linux listener table could not be read")
        for row in rows:
            fields = row.split()
            if len(fields) < 10 or fields[3] != "0A":
                continue
            try:
                local_port = int(fields[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            if local_port != port or not fields[9].isdigit():
                continue
            try:
                packed = bytes.fromhex(fields[1].rsplit(":", 1)[0])
                if table_name == "tcp":
                    local_address = ipaddress.ip_address(packed[::-1])
                else:
                    # Linux exposes each 32-bit IPv6 word in host byte order.
                    network_bytes = b"".join(packed[index : index + 4][::-1] for index in range(0, len(packed), 4))
                    local_address = ipaddress.ip_address(network_bytes)
            except ValueError:
                continue
            address_matches = target_address is None or (
                local_address.version == target_address.version
                and (local_address.is_unspecified or local_address == target_address)
            )
            if target_is_localhost:
                address_matches = local_address.is_unspecified or local_address.is_loopback
            if not address_matches:
                continue
            socket_inodes.add(fields[9])

    if not table_found:
        return ListenerEvidence("unavailable", reason="Linux listener tables are unavailable")
    if not socket_inodes:
        return ListenerEvidence("missing", reason="no TCP listener on the configured API endpoint")

    owners_by_inode: dict[str, set[int]] = {inode: set() for inode in socket_inodes}
    try:
        process_entries = list(os.scandir(proc_root))
    except OSError:
        return ListenerEvidence("unavailable", reason="Linux process descriptors could not be enumerated")
    for process_entry in process_entries:
        if not process_entry.name.isdigit():
            continue
        pid = int(process_entry.name)
        if not 0 < pid <= 2_147_483_647:
            continue
        for inode in _linux_process_socket_inodes(process_entry.path):
            if inode in owners_by_inode:
                owners_by_inode[inode].add(pid)

    if any(len(owners) > 1 for owners in owners_by_inode.values()):
        holders = set().union(*owners_by_inode.values())
        images = {pid: image for pid in holders if (image := _linux_process_image(proc_root, pid)) is not None}
        for inode, owners in owners_by_inode.items():
            owners = _without_unexeced_forks(owners, images)
            if len(owners) > 1:
                # A holder seen mid-scan that has since exited or exec'd
                # (which closes the gateway's descriptors) no longer owns it.
                owners = {
                    pid for pid in owners if inode in _linux_process_socket_inodes(os.path.join(proc_root, str(pid)))
                }
            owners_by_inode[inode] = owners
    if any(not owners for owners in owners_by_inode.values()):
        return ListenerEvidence("unavailable", reason="listener owner could not be resolved from Linux descriptors")
    owners = set().union(*owners_by_inode.values())
    if len(owners) != 1:
        return ListenerEvidence("ambiguous", reason=_multiple_listener_owners_reason(owners))
    return ListenerEvidence("ok", pid=next(iter(owners)))


def _linux_process_socket_inodes(process_path: str) -> set[str]:
    """Return the socket inodes one ``/proc/<pid>`` entry holds descriptors to."""
    inodes: set[str] = set()
    try:
        descriptors = os.scandir(os.path.join(process_path, "fd"))
    except OSError:
        return inodes
    with descriptors:
        for descriptor in descriptors:
            try:
                target = os.readlink(descriptor.path)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inodes.add(target[8:-1])
    return inodes


def _linux_process_image(proc_root: str, pid: int) -> tuple[int, tuple[int, int, bytes]] | None:
    """Return a process's parent PID and image: its executable and argv."""
    process_path = os.path.join(proc_root, str(pid))
    try:
        with open(os.path.join(process_path, "stat"), encoding="utf-8", errors="replace") as process_stat:
            parent = int(process_stat.read().rsplit(")", 1)[1].split()[1])
        executable = os.stat(os.path.join(process_path, "exe"))
        with open(os.path.join(process_path, "cmdline"), "rb") as process_cmdline:
            argv = process_cmdline.read()
    except (OSError, ValueError, IndexError):
        return None
    return parent, (executable.st_dev, executable.st_ino, argv)


def _linux_gateway_listener_pid(
    port: int,
    *,
    host: str = "",
    proc_root: str = "/proc",
) -> int:
    """Backward-compatible PID view over native Linux listener evidence."""
    listener = _linux_gateway_listener_evidence(port, host=host, proc_root=proc_root)
    return listener.pid if listener.status == "ok" else 0


def _managed_gateway_listener_evidence(
    port: int,
    *,
    host: str = "",
    platform_name: str | None = None,
    evidence: GatewayEvidence | None = None,
) -> ListenerEvidence:
    """Return structured listener ownership through the safest native path."""
    platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
    if platform_name == "win32":
        evidence = evidence or GatewayEvidence(platform_name="win32")
        return evidence.listener(port, host=host)
    if platform_name.startswith("linux"):
        listener = _linux_gateway_listener_evidence(port, host=host)
        if listener.status != "unavailable":
            return listener
        fallback = _lsof_gateway_listener_evidence(port, host=host)
        # lsof can omit another account's sockets. If /proc was unreadable,
        # its absence is not proof that the port is free.
        return listener if fallback.status == "missing" else fallback
    return _lsof_gateway_listener_evidence(port, host=host)


#: How long doctor waits for a gateway start, restart or stop in progress to
#: finish before it reports it instead of listener ownership.
_GATEWAY_RESTART_WAIT_SECONDS = 20.0

#: The lock ``defenseclaw-gateway start`` and ``restart`` hold until the
#: gateway is ready, and ``stop`` holds while it stops the gateway
#: (internal/cli/gateway_cold_start.go gatewayStartLockName).
_GATEWAY_START_LOCK_NAME = "gateway.start.lock"

_GATEWAY_START_IN_PROGRESS_REMEDIATION = "rerun `defenseclaw doctor` when the gateway start, restart or stop finishes"


def _gateway_start_lock_holder(data_dir: str, *, proc_locks: str = "/proc/locks") -> int | None:
    """Return the PID holding the gateway start lock, 0 if unknown, None if free.

    On Linux ``/proc/locks`` names the holder without touching the lock, so
    doctor never makes a hook's cold start give way to it. Elsewhere on POSIX
    a shared non-blocking ``flock`` is taken and dropped at once. Windows is
    not inspected (None).
    """
    path = os.path.join(data_dir, _GATEWAY_START_LOCK_NAME)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        if sys.platform.startswith("linux"):
            info = os.fstat(fd)
            device = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
            try:
                with open(proc_locks, encoding="ascii", errors="replace") as locks:
                    rows = locks.read().splitlines()
            except OSError:
                rows = None
            if rows is not None:
                for row in rows:
                    # "N: FLOCK ADVISORY WRITE pid maj:min:inode 0 EOF"; a
                    # "N: -> ..." row is a waiter, not a holder.
                    fields = row.split()
                    if len(fields) >= 6 and fields[1] == "FLOCK" and fields[5] == device:
                        return int(fields[4]) if fields[4].isdigit() else 0
                return None
        try:
            import fcntl
        except ImportError:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        except OSError:
            return None
        fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    finally:
        os.close(fd)


def _wait_for_gateway_start_lock(data_dir: str, timeout: float) -> bool:
    """Wait until no start, restart or stop holds the gateway start lock."""
    deadline = time.monotonic() + timeout
    while _gateway_start_lock_holder(data_dir) is not None:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.2)
    return True


def _gateway_start_in_progress(cfg, r: _DoctorResult) -> tuple[bool, int | None]:
    """Return whether the start lock was held, and its holder if it still is.

    A start, restart or stop holds the gateway start lock while the listener
    can be mid-handover (GAP-0535), so listener ownership is read once it has
    finished. One doctor run waits for it once; a later row reports the same
    one still running without waiting again. The holder is 0 when unknown.
    """
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return False, None
    holder = _gateway_start_lock_holder(data_dir)
    if holder is None:
        return False, None
    if r.gateway_start_waited:
        return True, holder
    r.gateway_start_waited = True
    if _wait_for_gateway_start_lock(data_dir, _GATEWAY_RESTART_WAIT_SECONDS):
        return True, None
    return True, holder


def _gateway_start_in_progress_detail(holder: int) -> str:
    by = f" (PID {holder})" if holder else ""
    return (
        f"a gateway start, restart or stop{by} was still in progress after "
        f"{_GATEWAY_RESTART_WAIT_SECONDS:g} s; listener ownership was not checked"
    )


def _check_gateway_home_mismatch(cfg, r: _DoctorResult) -> None:
    """Report home ownership only from the same strong trust chain as auth."""
    trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        locked, holder = _gateway_start_in_progress(cfg, r)
        if holder is not None:
            _emit(
                "warn",
                "Gateway home",
                _gateway_start_in_progress_detail(holder),
                r=r,
                remediation=_GATEWAY_START_IN_PROGRESS_REMEDIATION,
            )
            return
        if locked:
            trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        if trust.code == "foreign_home":
            _emit("fail", "Gateway home", "managed PID record is bound to a different canonical data home", r=r)
        elif trust.code in {"foreign_listener", "ambiguous_listener"}:
            _emit("fail", "Gateway home", trust.detail, r=r)
        else:
            _emit("skip", "Gateway home", f"{trust.detail}; canonical runtime-home ownership was not inferred", r=r)
        return
    code, _ = _gateway_health_probe(
        cfg,
        timeout=5.0,
        bypass_proxy=True,
    )
    if code != 200:
        return

    _emit(
        "pass",
        "Gateway home",
        "managed listener is bound to this canonical data home",
        r=r,
    )


def _check_windows_native_hooks(
    cfg,
    connector: str,
    label: str,
    r: _DoctorResult,
    *,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    """Validate the command Windows setup actually registered, without running it."""
    check = _windows_native_hook_check(
        cfg,
        connector,
        config_path=config_path,
        install_root=install_root,
        search_path=search_path,
        pathext=pathext,
    )
    if connector == "hermes":
        check = _hermes_idle_native_check(check, r)
        if os.name == "nt":
            check = _hermes_windows_execution_probe(check)
    if check.state == CODEX_PROBE_TIMEOUT_STATE:
        _emit("warn", label, f"{check.state}: {check.detail}", r=r, remediation=_CODEX_PROBE_TIMEOUT_STEP)
        return
    if _hermes_passive_unverified(check, r):
        _emit("warn", label, f"{check.state}: {check.detail}", r=r, remediation=_HERMES_PASSIVE_STEP)
        return
    if connector == "hermes" and check.state == "pending-reload" and check.execution_proven:
        host_detail, step = _hermes_running_host_warning()
        _emit("warn", label, f"{check.state}: {check.detail}; {host_detail}", r=r,
              remediation=f"{step}; run 'defenseclaw doctor'")
        return
    if not check.healthy and check.state == "missing" and _hook_runtime_file_problems(cfg, connector):
        # The registered adapter is gone with the hooks folder: the Hook
        # runtime files row names the one repair (p0-round GAP-0402).
        _emit("skip", label, f"{check.state}: {check.detail.split('; run ')[0]}: covered by Hook runtime files", r=r)
        return
    status = "pass" if check.healthy else "fail"
    _emit(status, label, f"{check.state}: {check.detail}", r=r, remediation=check.repair)


_HERMES_EXECUTION_PROBE_RESPONSE = b"defenseclaw-execution-probe-ok\n"
# One probe run, and the wait for stdout to close once the probe has exited or
# been killed (a descendant can inherit it). Tests shorten both. The first run
# of a launcher an upgrade just replaced waits for its antivirus scan (2.8 s
# for the Windows defenseclaw-hook.exe on an idle host); Verify uses the same
# bound (GAP-0837).
_HERMES_EXECUTION_PROBE_TIMEOUT = 10.0
_HERMES_EXECUTION_PROBE_PIPE_WAIT = 1.0
# The wait for a terminated Windows probe job to empty, or for the Linux
# supervisor to end the probe's tree.
_HERMES_EXECUTION_PROBE_TREE_REAP = 2.0
# The Linux supervisor's budget to kill and reap what the probe left; tests
# set it to zero to reach the fail-closed result.
_HERMES_EXECUTION_PROBE_SWEEP = 2.0
# How Doctor ends what a Unix probe started. A hook could start a child in a
# session of its own (setsid) or another process group, out of the session
# Doctor killed, and Doctor passed while the child kept running (r104 W5b).
# "pidns" (Linux): the probe runs below PID 1 of a PID namespace of its own,
# owned by a user namespace unless Doctor holds CAP_SYS_ADMIN. The hook cannot
# address the supervisor outside it, and the kernel kills everything in the
# namespace when its init ends: a hook that SIGKILLed the subreaper custodian
# used before left its setsid child running (r104 W5b review). "forkless"
# (macOS): the probe drops any inherited real root UID and fixes RLIMIT_NPROC
# at zero before it executes the registered command.
_HERMES_PROBE_UNIX_CONTAINMENT = (
    "pidns" if sys.platform.startswith("linux") else "forkless" if sys.platform == "darwin" else "unsupported"
)
# The supervisor's exit code when it cannot establish that nothing is left;
# any other code is the probe's own (124 when Doctor ended it).
_HERMES_PROBE_NOT_CONTAINED = 125
# The supervisor's exit code when the kernel or a seccomp filter refused the
# probe's user/PID namespace, so the registered command never ran (GAP-1945:
# a container seccomp profile, not only the two sysctls). A probe that ran
# never ends with it: the supervisor returns it only before the namespace,
# and reports a hook's own exit 123 as 1.
_HERMES_PROBE_NAMESPACE_REFUSED = 123
_HERMES_PROOF_NAMESPACE_REFUSED = "this host refuses the user namespace the probe needs (a seccomp profile or sandbox)"
_HERMES_PROBE_SUPERVISOR = r"""
import ctypes, os, select, signal, subprocess, sys, time

CLONE_NEWUSER, CLONE_NEWPID = 0x10000000, 0x20000000
CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN = 6, 7, 21
PR_SET_PDEATHSIG, PR_SET_CHILD_SUBREAPER = 1, 36


def children(me):
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/" + name + "/stat", "rb") as stat:
                fields = stat.read().rsplit(b")", 1)[1].split()
            if int(fields[1]) == me:
                found.append(int(name))
        except (OSError, IndexError, ValueError):
            pass
    return found


def reap_all(budget):
    # A subreaper is the parent of every orphaned descendant: no child left
    # means nothing the probe started is left.
    deadline = time.monotonic() + budget
    me = os.getpid()
    while True:
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            return True
        if time.monotonic() >= deadline:
            return False
        for pid in children(me):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.005)


def effective_caps():
    with open("/proc/self/status") as status:
        for line in status:
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    return 0


def release_stdout():
    null = os.open(os.devnull, os.O_RDWR)
    os.dup2(null, 1)
    os.close(null)


def status(code):
    if os.WIFEXITED(code):
        return os.WEXITSTATUS(code)
    return 128 + os.WTERMSIG(code) if os.WIFSIGNALED(code) else 125


def init(libc, lifeline, argv):
    # PID 1 of the namespace: when it ends, the kernel kills the rest. It
    # ends with the process that created the namespace, also one that died
    # before the parent-death signal was armed (the lifeline then reads EOF).
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0 or os.getpid() != 1:
        return 125
    if select.select([lifeline], [], [], 0)[0]:
        return 125
    try:
        proc = subprocess.Popen(argv, start_new_session=True)
    except (OSError, ValueError):
        return 127
    release_stdout()
    code = proc.wait()
    return code if code >= 0 else 128 - code


def namespace(libc, flags, ready, mapped, argv):
    # Below the supervisor: unshare, wait for the supervisor to write the ID
    # maps from outside, then start the namespace's init.
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        return 125
    if libc.unshare(flags) != 0:
        # EPERM (a seccomp profile, a sandbox) or ENOSPC/EUSERS (limits):
        # this host refuses the namespace. Anything else fails closed.
        return 123 if ctypes.get_errno() in (1, 28, 87) else 125
    os.write(ready, b"u")
    if os.read(mapped, 1) != b"m":
        return 125
    lifeline, keep = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(keep)
        os._exit(init(libc, lifeline, argv))
    os.close(lifeline)
    release_stdout()
    return status(os.waitpid(pid, 0)[1])


def write_maps(pid, caps):
    uid, gid = os.geteuid(), os.getegid()
    if caps & (1 << CAP_SETUID) and caps & (1 << CAP_SETGID):
        # The identity map of every ID, so every file keeps its owner.
        maps = (("uid_map", "0 0 2147483647\n"), ("gid_map", "0 0 2147483647\n"))
    else:
        maps = (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1\n"), ("gid_map", f"{gid} {gid} 1\n"))
    for name, value in maps:
        with open(f"/proc/{pid}/{name}", "w") as handle:
            handle.write(value)


def main():
    budget = float(sys.argv[1])
    argv = sys.argv[3:]
    parent = os.getppid()
    libc = ctypes.CDLL(None, use_errno=True)
    # PR_SET_CHILD_SUBREAPER, then PR_SET_PDEATHSIG: the supervisor reaps the
    # namespace's init however the process between them ends.
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        return 125
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0) != 0:
        return 125
    if parent == 1 or os.getppid() != parent:
        return 124
    ruid, euid, suid = os.getresuid()
    rgid, egid, sgid = os.getresgid()
    if len({ruid, euid, suid}) != 1 or len({rgid, egid, sgid}) != 1:
        return 125
    caps = effective_caps()
    flags = CLONE_NEWPID if caps & (1 << CAP_SYS_ADMIN) else CLONE_NEWUSER | CLONE_NEWPID
    state = {"pid": None, "ended": False}

    def end(_signum, _frame):
        state["ended"] = True
        if state["pid"] is not None:
            try:
                os.kill(state["pid"], signal.SIGKILL)
            except OSError:
                pass

    signal.signal(signal.SIGTERM, end)
    ready_r, ready_w = os.pipe()
    mapped_r, mapped_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        os.close(ready_r)
        os.close(mapped_w)
        os._exit(namespace(libc, flags, ready_w, mapped_r, argv))
    state["pid"] = pid
    os.close(ready_w)
    os.close(mapped_r)
    if state["ended"]:
        end(None, None)
    release_stdout()
    contained = os.read(ready_r, 1) == b"u"
    if contained and flags & CLONE_NEWUSER:
        try:
            write_maps(pid, caps)
        except OSError:
            contained = False
    # Ended by a signal (not by the end() below for a refused namespace).
    signalled = state["ended"]
    if contained:
        os.write(mapped_w, b"m")
    else:
        end(None, None)
    os.close(mapped_w)
    try:
        code = status(os.waitpid(pid, 0)[1])
    except ChildProcessError:
        code = 125
    reaped = reap_all(budget)
    if reaped and not contained and code == 123 and not signalled:
        return 123
    if not reaped or not contained:
        return 125
    if state["ended"]:
        return 124
    # The hook ran: its own 123 is a plain failure, never a refused
    # namespace (GAP-1945).
    return 1 if code == 123 else code


sys.exit(main())
"""

_HERMES_PROBE_FORKLESS = r"""
import errno, os, resource, signal, sys


def main():
    uid, euid, egid = os.getuid(), os.geteuid(), os.getegid()
    if euid <= 0:
        return 125
    if uid == 0:
        try:
            os.seteuid(0)
            os.setgid(egid)
            os.setuid(euid)
        except OSError:
            return 125
    elif uid != euid:
        return 125
    if os.getuid() != euid or os.geteuid() != euid:
        return 125
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    except (OSError, ValueError):
        return 125
    # The XNU limit checks the real UID. A kernel or host where it is not
    # enforced must fail before running the registered hook.
    try:
        pid = os.fork()
    except OSError as exc:
        if exc.errno != errno.EAGAIN:
            return 125
    else:
        if pid == 0:
            os._exit(125)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        return 125
    # Noninteractive bash reads BASH_ENV and imports exported functions
    # before the registered script starts.
    for name in tuple(os.environ):
        if name in {"BASH_ENV", "ENV"} or name.startswith("BASH_FUNC_"):
            os.environ.pop(name, None)
    try:
        os.execv(sys.argv[1], sys.argv[1:])
    except OSError:
        return 125


sys.exit(main())
"""


def _run_hermes_execution_probe(argv: list[str]) -> tuple[int | None, bytes]:
    """Run a registered Hermes command with bounded output and time.

    Returns the exit code and stdout, or ``None`` for the exit code when the
    command could not start, timed out, wrote more than the proof, left
    stdout open past the pipe wait, or left descendants that could not be
    ended. One byte more than the proof closes the pipe, so the hook's output
    never accumulates in Doctor. Whatever the command started ends with it on
    exit, overflow and timeout: on Linux the kernel ends every descendant
    with the probe's PID namespace, also one in a session of its own; on macOS the probe's
    session is killed after a forkless launcher has refused descendant
    creation; on Windows its
    kill-on-close job is terminated. A launcher that started a long-lived
    child left it running, one more for each Doctor run (r104 W5b).
    """
    limit = len(_HERMES_EXECUTION_PROBE_RESPONSE)
    windows = os.name == "nt"
    creationflags = 0
    command = list(argv)
    supervised = False
    lifeline: tuple[int, int] | None = None
    if windows:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(
            subprocess, "CREATE_SUSPENDED", 0x00000004
        )
    elif _HERMES_PROBE_UNIX_CONTAINMENT == "pidns":
        if not sys.executable:
            return None, b""
        command = [
            sys.executable, "-I", "-S", "-c", _HERMES_PROBE_SUPERVISOR,
            str(_HERMES_EXECUTION_PROBE_SWEEP), "--", *argv,
        ]
        supervised = True
    elif _HERMES_PROBE_UNIX_CONTAINMENT == "forkless":
        if not sys.executable:
            return None, b""
        command = [sys.executable, "-I", "-S", "-c", _HERMES_PROBE_FORKLESS, *argv]
        lifeline = os.pipe()
    else:
        return None, b""
    try:
        proc = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=not windows, creationflags=creationflags,
            pass_fds=(lifeline[1],) if lifeline is not None else (),
        )
    except (OSError, ValueError):
        if lifeline is not None:
            os.close(lifeline[0])
            os.close(lifeline[1])
        return None, b""
    if lifeline is not None:
        os.close(lifeline[1])
    job = None
    if windows:
        from defenseclaw.tui.windows_process import WindowsJob

        try:
            # The kill-on-close job owns the suspended launcher before its
            # first instruction runs, so nothing it starts escapes the job's
            # termination; breakaway is refused. Then it resumes the launcher.
            job = WindowsJob(proc.pid, allow_breakaway=False)
        except (OSError, ValueError):
            # A probe Doctor cannot contain never runs: it is still suspended.
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                proc.wait(timeout=_HERMES_EXECUTION_PROBE_TREE_REAP)
            proc.stdout.close()
            return None, b""
    try:
        return _collect_hermes_execution_probe(
            proc, job, limit, supervised=supervised, lifeline=lifeline[0] if lifeline is not None else None,
        )
    finally:
        if job is not None:
            job.close()
        if lifeline is not None:
            os.close(lifeline[0])


def _hermes_probe_lifeline_closed(fd: int, wait: float) -> bool:
    """Whether every inherited write end of the lifeline closed within ``wait``."""
    deadline = time.monotonic() + wait
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            ready, _, _ = select.select([fd], [], [], remaining)
            if ready and not os.read(fd, 4096):
                return True
        except (OSError, ValueError):
            return False


def _collect_hermes_execution_probe(
    proc: subprocess.Popen, job, limit: int, *, supervised: bool = False, lifeline: int | None = None,
) -> tuple[int | None, bytes]:
    captured = bytearray()
    overflow = threading.Event()

    def drain() -> None:
        fd = proc.stdout.fileno()
        try:
            while True:
                chunk = os.read(fd, limit + 1 - len(captured))
                if not chunk:
                    return
                captured.extend(chunk)
                if len(captured) > limit:
                    overflow.set()
                    return
        except OSError:
            return
        finally:
            proc.stdout.close()

    reader = threading.Thread(target=drain, name="hermes-execution-probe", daemon=True)
    reader.start()

    def kill_tree() -> bool:
        """End the probe and everything it started; False when that is unproven."""
        if job is not None:
            try:
                return job.terminate_sync(timeout=_HERMES_EXECUTION_PROBE_TREE_REAP)
            except OSError:
                with contextlib.suppress(OSError):
                    proc.kill()
                return False
        if supervised:
            # The supervisor ends the probe's namespace and reaps its init, so
            # its exit means nothing is left.
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=_HERMES_EXECUTION_PROBE_TREE_REAP)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    return False
            # Killed by a signal (by the probe, say): what it supervised is unknown.
            return proc.returncode >= 0 and proc.returncode != _HERMES_PROBE_NOT_CONTAINED
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        return True

    deadline = time.monotonic() + _HERMES_EXECUTION_PROBE_TIMEOUT
    returncode: int | None
    while True:
        try:
            returncode = proc.wait(timeout=0.05)
            break
        except subprocess.TimeoutExpired:
            if overflow.is_set() or time.monotonic() >= deadline:
                kill_tree()
                try:
                    proc.wait(timeout=_HERMES_EXECUTION_PROBE_TREE_REAP)
                except subprocess.TimeoutExpired:
                    # A failed Job Object termination must never turn the
                    # hard probe deadline into an unbounded leader wait.
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=_HERMES_EXECUTION_PROBE_TREE_REAP)
                returncode = None
                break
    # The probe exited or was killed: end whatever it left running.
    if not kill_tree():
        returncode = None
    reader.join(_HERMES_EXECUTION_PROBE_PIPE_WAIT)
    if reader.is_alive() or overflow.is_set():
        return None, bytes(captured[:limit])
    if lifeline is not None and not _hermes_probe_lifeline_closed(lifeline, _HERMES_EXECUTION_PROBE_PIPE_WAIT):
        # The forkless launcher or registered command still holds a stream.
        return None, bytes(captured)
    return returncode, bytes(captured)


def _hermes_windows_execution_probe(check: WindowsHookCheck) -> WindowsHookCheck:
    """Execute the exact active Windows target after the registration validator read it."""
    if not check.healthy and check.state != "pending-reload":
        return check
    if not check.target:
        return WindowsHookCheck(
            "unexecutable", "registered Hermes command has no active runtime target",
            check.command, check.target, check.raw_target,
            "run 'defenseclaw setup hermes --yes --restart', then rerun 'defenseclaw doctor'",
        )
    returncode, stdout = _run_hermes_execution_probe(
        [check.target, "hook", "--connector", "hermes", "--defenseclaw-execution-probe"],
    )
    if returncode == 0 and stdout == _HERMES_EXECUTION_PROBE_RESPONSE:
        return _dc_replace(check, execution_proven=True)
    return WindowsHookCheck(
        "unexecutable", "registered Hermes command did not complete its active runtime execution probe",
        check.command, check.target, check.raw_target,
        "run 'defenseclaw setup hermes --yes --restart', then rerun 'defenseclaw doctor'",
    )


_CODEX_PROBE_TIMEOUT_STEP = "rerun defenseclaw doctor in a minute; Codex answers faster once the host is less busy"
_HERMES_PASSIVE_STEP = (
    "run 'defenseclaw doctor' without --passive to check for running Hermes hosts; "
    "restart any running Hermes host so it loads the hooks"
)


def _hermes_passive_unverified(check: WindowsHookCheck | None, r: _DoctorResult) -> bool:
    """A valid Hermes registration --passive could not check for running hosts.

    --passive does not list processes, so an idle Hermes is unknown there,
    not a failure; the full doctor checks it, as on Unix (GAP-0660).
    """
    return check is not None and check.state == "pending-reload" and not r.list_processes


def _windows_native_hook_check(
    cfg,
    connector: str,
    *,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> WindowsHookCheck:
    """Return the authoritative passive runtime inspection for Windows.

    Both the Services registration row and the Hook contract row use this
    exact path.  The lock records portable generated assets for digest and
    freshness checks; the live agent registration is the source of truth for
    the runtime Windows will actually resolve.
    """
    if connector == "copilot":
        settings = copilot_settings_resolution(_workspace_dir(cfg))
        if settings.errors:
            return WindowsHookCheck(
                "malformed",
                "Copilot settings cascade cannot be verified: " + "; ".join(settings.errors),
                "",
                "",
                "",
            )
    paths = _hook_health_paths_from_lock(cfg, connector)
    if config_path is None:
        if paths:
            config_path = paths[0]
        elif connector == "codex":
            from defenseclaw.fail_mode import codex_windows_hook_config_path

            config_path = codex_windows_hook_config_path(cfg)
        elif connector == "copilot":
            workspace = _workspace_dir(cfg)
            data_dir = getattr(cfg, "data_dir", "") or ""
            config_path = (
                os.path.join(workspace, ".github", "hooks", "defenseclaw.json")
                if workspace and not _path_is_inside(workspace, data_dir)
                else os.path.join(copilot_home(), "hooks", "defenseclaw.json")
            )
        elif connector == "antigravity":
            config_path = os.path.join(connector_home("antigravity"), "hooks.json")
        else:
            config_path = connector_config_files(connector)[0]
    if install_root is None:
        install_root = _packaged_windows_install_root(getattr(cfg, "data_dir", "") or "")
    if install_root is None:
        install_root = os.path.expanduser("~/.local/bin")
    validator = (
        validate_windows_copilot_hook_registration
        if connector == "copilot"
        else validate_windows_hook_registration
    )
    common = {
        "config_path": config_path,
        "data_dir": getattr(cfg, "data_dir", "") or "",
        "install_root": install_root,
        "search_path": os.environ.get("PATH", "") if search_path is None else search_path,
        "pathext": os.environ.get("PATHEXT", "") if pathext is None else pathext,
    }
    if connector == "copilot":
        guardrail = getattr(cfg, "guardrail", None)
        configured_mode = (
            _doctor_effective_guardrail_mode(guardrail, connector)
            if guardrail is not None
            else ""
        )
        return validator(
            **common,
            workspace_dir=_workspace_dir(cfg),
            configured_mode=configured_mode,
        )
    return validator(
        connector=connector,
        **common,
        workspace_dir=_workspace_dir(cfg) if connector == "claudecode" else "",
        managed_enterprise=(
            connector == "claudecode"
            and str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise"
        ),
        codex_per_user=(
            connector == "codex"
            and str(getattr(cfg, "deployment_mode", "") or "").strip().lower() != "managed_enterprise"
        ),
    )


_CLAUDECODE_HOOKS_FIX = "re-register the hooks: defenseclaw setup claude-code --yes, then restart Claude Code"


def _agent_hook_switch_problem(cfg, connector: str) -> str:
    """The agent setting that keeps the registered hooks from running, or "" (GAP-1066, GAP-1094, GAP-1102)."""
    try:
        from defenseclaw.hook_integrity import agent_hook_switch_problems

        problems = agent_hook_switch_problems(cfg, connector, workspace_dir=_workspace_dir(cfg) or None)
    except Exception:  # noqa: BLE001 - the other hook rows still report what they can read.
        return ""
    return problems[0] if problems else ""


def _emit_agent_hook_env_warnings(cfg, connector: str, label: str, r: _DoctorResult) -> None:
    """WARN for agent settings or this shell's variables that can stop the hooks (rel-1-0-6:GAP-0322).

    The strict tier fails the hooks row for the settings instead
    (agent_hook_switch_problems); the inherited environment is a warning in
    every tier: DefenseClaw cannot change what an agent inherits.
    """
    try:
        from defenseclaw.hook_integrity import agent_hook_env_warnings

        warnings = agent_hook_env_warnings(cfg, connector, workspace_dir=_workspace_dir(cfg) or None)
    except Exception:  # noqa: BLE001 - the other hook rows still report what they can read.
        return
    for warning in warnings:
        _emit("warn", label, str(warning), r=r, remediation=warning.repair)


def _claude_missing_registration_problem(cfg, settings_path: str, settings):
    """The first required Claude Code event whose rendered registration is missing, or "" (rel-1-0-2 GAP-0645).

    The same check status reads (fail_mode.claude_missing_registration):
    every event of the recorded contract needs the guard and, for a
    synchronous event, its companion on a per-user Linux install, or the
    hook script elsewhere. Counting handlers passed a file without PreToolUse.
    """
    from defenseclaw.fail_mode import claude_missing_registration
    from defenseclaw.hook_guard_matrix import TOOL_GUARD_HOOKS
    from defenseclaw.hook_integrity import HookProblem, setup_command, tool_inspection_hook_problem

    missing = claude_missing_registration(cfg, settings)
    if missing is None:
        return ""
    event, what = missing
    if what == "hook is not registered" and event in TOOL_GUARD_HOOKS["claudecode"].events:
        return tool_inspection_hook_problem("claudecode", event, settings_path)
    return HookProblem(
        f"the DefenseClaw {event} {what} in {settings_path}",
        f"run `{setup_command('claudecode')} --yes`; it registers the missing hook",
    )


def _check_claudecode_hooks(
    cfg,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    if (platform_name or os.name) == "nt":
        _check_windows_native_hooks(
            cfg,
            "claudecode",
            "Claude Code hooks",
            r,
            config_path=config_path,
            install_root=install_root,
            search_path=search_path,
            pathext=pathext,
        )
        return
    # Honor an explicitly modeled config path on every platform.  This keeps
    # Doctor bound to the same Claude invocation that the caller selected and
    # avoids accidentally inspecting an unrelated process-wide
    # CLAUDE_CONFIG_DIR while validating a project or alternate home.
    settings_path = config_path or connector_config_files("claudecode")[0]
    if not os.path.isfile(settings_path):
        _emit("fail", "Claude Code hooks", f"{settings_path} not found", r=r, remediation=_CLAUDECODE_HOOKS_FIX)
        return
    try:
        with open(settings_path, encoding="utf-8") as fh:
            settings = json.load(fh)
    except json.JSONDecodeError as exc:
        # The gateway refuses to set up Claude Code until the file parses
        # again; the other connectors still start (GAP-0368).
        _emit(
            "fail",
            "Claude Code hooks",
            f"{settings_path} is not valid JSON at line {exc.lineno}, column {exc.colno}",
            r=r,
            remediation="fix the JSON or restore the settings.json backup, then run: defenseclaw-gateway restart",
        )
        return
    except OSError as exc:
        _emit(
            "fail",
            "Claude Code hooks",
            f"cannot read {settings_path}: {exc}",
            r=r,
            remediation=_CLAUDECODE_HOOKS_FIX,
        )
        return
    hooks = settings.get("hooks", {})
    if not hooks:
        _emit(
            "fail",
            "Claude Code hooks",
            "no hooks registered in settings.json",
            r=r,
            remediation=_CLAUDECODE_HOOKS_FIX,
        )
        return
    hook_script_paths = _registered_hook_script_paths(settings, "claude-code-hook.sh")
    dc_hooks = 0
    for _event, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            hook_list = entry.get("hooks", []) if isinstance(entry, dict) else []
            for h in hook_list:
                cmd = h.get("command", "") if isinstance(h, dict) else ""
                if "defenseclaw" in cmd or "claude-code-hook" in cmd:
                    dc_hooks += 1
    switched_off = _agent_hook_switch_problem(cfg, "claudecode") if dc_hooks > 0 else ""
    edited = _edited_hook_problem(cfg, "claudecode") if dc_hooks > 0 else ""
    uninspected = _unguarded_tool_call_problem(cfg, "claudecode", settings_path, settings) if dc_hooks > 0 else ""
    if dc_hooks > 0 and not uninspected:
        uninspected = _claude_missing_registration_problem(cfg, settings_path, settings)
    if uninspected:
        # Counting hooks kept a settings file without PreToolUse, or with an
        # edited PreToolUse entry, passing while no tool call was inspected
        # (GAP-0645, rel-1-0-4 GAP-0538). The per-user Linux native handlers
        # name no hook script, so each required event is checked for the
        # exact registration Setup renders (rel-1-0-2 GAP-0645).
        _emit(
            "fail",
            "Claude Code hooks",
            f"{dc_hooks} DefenseClaw hook(s) registered, but {uninspected}",
            r=r,
            remediation=uninspected.repair,
        )
    elif switched_off:
        _emit(
            "fail",
            "Claude Code hooks",
            f"{dc_hooks} DefenseClaw hook(s) registered, but {switched_off}",
            r=r,
            remediation=getattr(switched_off, "repair", "") or _CLAUDECODE_HOOKS_FIX,
        )
    elif edited:
        _emit("fail", "Claude Code hooks", edited, r=r, remediation=edited.repair)
    elif dc_hooks > 0:
        _emit("pass", "Claude Code hooks", f"{dc_hooks} DefenseClaw hook(s) registered", r=r)
        _check_generated_hook_freshness(
            cfg,
            "claudecode",
            "Claude Code hooks",
            r,
            hook_script_paths=hook_script_paths,
        )
        _emit_agent_hook_env_warnings(cfg, "claudecode", "Claude Code hook environment", r)
    else:
        _emit(
            "fail",
            "Claude Code hooks",
            "no DefenseClaw hooks found in settings.json",
            r=r,
            remediation=_CLAUDECODE_HOOKS_FIX,
        )


# The marker line of the placeholder a connector teardown writes over its
# hook script (disabledHookTombstone in internal/gateway/connector).
_DISABLED_HOOK_TOMBSTONE_MARKER = "# defenseclaw-managed-hook v0 (disabled tombstone)"


def _is_disabled_hook_tombstone(path: str) -> bool:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            head = fh.read(512)
    except OSError:
        return False
    return _DISABLED_HOOK_TOMBSTONE_MARKER in head


def _codex_effective_config_path(cfg) -> str:
    """Read the root that the gateway recorded for this connector."""
    for path in _hook_health_paths_from_lock(cfg, "codex"):
        if os.path.basename(path).lower() == "config.toml":
            return path
    return os.path.join(codex_home(), "config.toml")


def _codex_app_server_processes() -> list[tuple[int, float]]:
    """(PID, start time in epoch seconds) of each running `codex app-server` this account can see, or [].

    Windows lists codex.exe through CIM, where a standard account sees the
    command line of its own processes only; elsewhere `ps -u <uid>`. Any
    failure is [] (the doctor row is advisory, GAP-1938).
    """
    import re
    import subprocess
    import time

    pattern = re.compile(r"(^|[\\/\s])codex(\.js|\.exe)?\"?\s(.*\s)?app-server(\s|$)", re.IGNORECASE)
    found: list[tuple[int, float]] = []
    try:
        if os.name == "nt":
            powershell = os.path.join(
                os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
            )
            script = (
                "Get-CimInstance Win32_Process -Filter \"Name='codex.exe'\" | "
                "Where-Object { $_.CommandLine } | ForEach-Object { '{0}|{1}|{2}' -f $_.ProcessId, "
                "([DateTimeOffset]$_.CreationDate).ToUnixTimeSeconds(), $_.CommandLine }"
            )
            done = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, text=True, timeout=20, check=False, stdin=subprocess.DEVNULL,
            )
            for line in done.stdout.splitlines():
                pid, started, command = (line.split("|", 2) + ["", ""])[:3]
                if pid.strip().isdigit() and started.strip().isdigit() and pattern.search(command):
                    found.append((int(pid), float(started)))
            return found
        done = subprocess.run(
            ["ps", "-u", str(os.getuid()), "-o", "pid=,lstart=,args="],
            capture_output=True, text=True, timeout=10, check=False, stdin=subprocess.DEVNULL,
            env={**os.environ, "LC_ALL": "C"},
        )
        for line in done.stdout.splitlines():
            parts = line.split(None, 6)
            if len(parts) < 7 or not parts[0].isdigit() or not pattern.search(parts[6]):
                continue
            started = time.mktime(time.strptime(" ".join(parts[1:6]), "%a %b %d %H:%M:%S %Y"))
            found.append((int(parts[0]), started))
    except (OSError, ValueError, subprocess.SubprocessError, OverflowError):
        return []
    return found


def _check_codex_app_server_age(cfg, r: _DoctorResult) -> None:
    """Name a codex app-server older than DefenseClaw's Codex token (GAP-1938).

    The daemon outlives its sessions and keeps the credentials it started
    with, so after a reinstall Codex can answer 401 until it restarts.
    Advisory only: doctor never stops the process.
    """
    token = os.path.join(cfg.data_dir, "hooks", ".hook-codex.token")
    try:
        written = os.stat(token).st_mtime
    except OSError:
        return
    stale = sorted((pid, started) for pid, started in _codex_app_server_processes() if started < written - 1)
    if not stale:
        return

    def _utc(value: float) -> str:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

    names = ", ".join(f"PID {pid} (started {_utc(started)})" for pid, started in stale)
    pids = ", ".join(str(pid) for pid, _ in stale)
    stop = f"Stop-Process -Id {pids}" if os.name == "nt" else f"kill {' '.join(str(pid) for pid, _ in stale)}"
    _emit(
        "warn",
        "Codex app-server",
        f"codex app-server {names} started before DefenseClaw last wrote its Codex token ({_utc(written)}); "
        "it keeps the credentials it started with, so Codex can answer 401 until it restarts",
        r=r,
        remediation=f"run 'codex app-server daemon restart', or stop it ({stop}); DefenseClaw does not stop it for you",
    )


def _check_codex_hooks(
    cfg,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    config_path = config_path or _codex_effective_config_path(cfg)
    switched_off = _agent_hook_switch_problem(cfg, "codex")
    if (platform_name or os.name) == "nt":
        _check_windows_native_hooks(
            cfg,
            "codex",
            "Codex hooks",
            r,
            config_path=config_path,
            install_root=install_root,
            search_path=search_path,
            pathext=pathext,
        )
        if switched_off:
            _emit("fail", "Codex hook settings", switched_off, r=r, remediation=switched_off.repair)
        _check_codex_notify(cfg, config_path, r, windows=True)
        return
    hook_dir = os.path.join(cfg.data_dir, "hooks")
    hook_script = os.path.join(hook_dir, "codex-hook.sh")
    if _is_disabled_hook_tombstone(hook_script):
        # Teardown leaves this placeholder for running Codex sessions and
        # removes the registration, so nothing is guarded (GAP-1312).
        _emit(
            "fail",
            "Codex hooks",
            f"connector torn down: {hook_script} is the disabled placeholder teardown leaves",
            r=r,
            remediation="re-register the hooks: defenseclaw setup codex --yes",
        )
    elif os.path.isfile(hook_script) and switched_off:
        _emit("fail", "Codex hooks", switched_off, r=r, remediation=switched_off.repair)
    elif os.path.isfile(hook_script):
        _check_generated_hook_freshness(cfg, "codex", "Codex hooks", r)
        _emit_agent_hook_env_warnings(cfg, "codex", "Codex hook environment", r)
        try:
            with open(config_path, "rb") as stream:
                document = codex_toml.loads(stream.read(1024 * 1024 + 1))
            # The hook command runs a script in this data directory's hooks
            # folder, wherever DEFENSECLAW_HOME puts it: a custom home has no
            # "defenseclaw" in its path (GAP-1882).
            from defenseclaw.hook_integrity import registers_defenseclaw_hooks

            wired = registers_defenseclaw_hooks(cfg, "codex", config_path)
        except (OSError, UnicodeError, ValueError):
            wired = False
        if not wired:
            _emit(
                "fail", "Codex hooks", f"DefenseClaw hooks are missing in {config_path}", r=r,
                remediation="run defenseclaw setup codex --yes for this CODEX_HOME",
            )
            return
        if unguarded := _unguarded_tool_call_problem(cfg, "codex", config_path, document):
            _emit("fail", "Codex hooks", unguarded, r=r, remediation=unguarded.repair)
        else:
            _emit("pass", "Codex hooks", f"hook script at {hook_script}; registered in {config_path}", r=r)
        _check_codex_notify(cfg, config_path, r, windows=False)
        config_toml = config_path
        live, broken = _foreign_defenseclaw_codex_hook_scripts(config_toml, hook_script)
        if live or broken:
            details = []
            if live:
                details.append(
                    f"{config_toml} also runs {len(live)} hook script(s) of another DefenseClaw "
                    f"install ({', '.join(live)}), so every Codex event runs two hook chains"
                )
            if broken:
                details.append(
                    f"{config_toml} also lists {len(broken)} hook script(s) of another DefenseClaw "
                    f"install that this account cannot run ({', '.join(broken)}: missing or not "
                    "readable), so those hook entries fail on every Codex event"
                )
            _emit(
                "warn",
                "Codex hooks of another install",
                "; ".join(details),
                r=r,
                remediation=(
                    f"delete the hook entries that run {(live or broken)[0]} from {config_toml}, "
                    "then run: defenseclaw setup codex --yes"
                ),
            )
    elif r.gateway_down == "stopped":
        # The gateway writes the hook script when it starts (GAP-1975).
        _emit(
            "skip",
            "Codex hooks",
            f"hook script not written yet — the gateway writes {hook_script} when it starts: "
            "`defenseclaw-gateway start`",
            r=r,
        )
    elif _hook_runtime_file_problems(cfg, "codex"):
        # The Hook runtime files row reports the missing script with its one
        # repair (doctor --fix renders it again); a second next step here
        # was printed for the same cause (p0-round GAP-0402).
        _emit("skip", "Codex hooks", f"hook script {hook_script} is missing: covered by Hook runtime files", r=r)
    else:
        _emit(
            "fail",
            "Codex hooks",
            f"hook script not found at {hook_script}",
            r=r,
            remediation="re-register the hooks: defenseclaw setup codex --yes",
        )


def _codex_notify_problem(cfg, config_path: str, *, windows: bool) -> str:
    """Why the Codex notify entry is not the DefenseClaw notifier Setup writes, or "" (GAP-1248)."""
    # Setup writes notify into config.toml next to the hook config (managed
    # Windows keeps its hooks in managed_config.toml in the same directory).
    user_config = os.path.join(os.path.dirname(config_path), "config.toml")
    try:
        with open(user_config, "rb") as stream:
            document = codex_toml.loads(stream.read(1024 * 1024 + 1))
    except (OSError, UnicodeError, ValueError):
        return ""
    argv = document.get("notify")
    if not _doctor_secure_client(cfg):
        # Only Secure Client registers a DefenseClaw notifier. Codex hands a
        # notify program the turn record on its command line, so one left by
        # an older setup is removed; the hooks deliver the turn instead.
        if _codex_notify_is_defenseclaw(cfg, argv):
            return (
                f"notify in {user_config} still runs the DefenseClaw notifier, which gets each "
                "Codex turn on its command line; the Codex hooks already report the turn"
            )
        return ""
    if not isinstance(argv, list) or not argv:
        return f"{user_config} has no notify entry, so Codex sends no turn-complete events to DefenseClaw"
    if len(argv) != 2 or not all(isinstance(part, str) for part in argv):
        return f"notify in {user_config} is not the DefenseClaw notifier ({argv!r})"
    if windows:
        program = argv[0]
        owned = argv[1] == "notify" and os.path.basename(program.replace("\\", "/")).lower() == "defenseclaw-hook.exe"
    else:
        program = argv[1]
        bridge = os.path.join(getattr(cfg, "data_dir", "") or "", "notify-bridge.sh")
        owned = argv[0] == "bash" and paths_same(program, bridge)
    if not owned:
        return f"notify in {user_config} runs {program}, not the DefenseClaw notifier"
    if not os.path.isfile(program):
        return f"notify in {user_config} runs {program}, which does not exist"
    return ""


def _codex_notify_is_defenseclaw(cfg, argv) -> bool:
    """Whether a Codex notify value is the notifier an older DefenseClaw setup wrote."""
    if not isinstance(argv, list) or len(argv) != 2 or not all(isinstance(part, str) for part in argv):
        return False
    program, arg = argv
    if arg == "notify":
        return os.path.basename(program.replace("\\", "/")).lower() in ("defenseclaw-hook.exe", "defenseclaw-hook")
    if program != "bash":
        return False
    data_dir = getattr(cfg, "data_dir", "") or ""
    if paths_same(arg, os.path.join(data_dir, "notify-bridge.sh")):
        return True
    return bool(data_dir) and os.path.basename(arg).lower().startswith("notify-bridge") and paths_same(
        os.path.dirname(arg), data_dir
    )


def _check_codex_notify(cfg, config_path: str, r: _DoctorResult, *, windows: bool) -> None:
    problem = _codex_notify_problem(cfg, config_path, windows=windows)
    if problem:
        _emit(
            "warn",
            "Codex notify",
            problem,
            r=r,
            remediation=(
                "restore it: defenseclaw setup codex --yes"
                if _doctor_secure_client(cfg)
                else "remove it: defenseclaw setup codex --yes"
            ),
        )


_CODEX_HOOK_SCRIPT = "codex-hook.sh"
_MANAGED_HOOK_MARKER = "# defenseclaw-managed-hook v"


def _foreign_defenseclaw_codex_hook_scripts(
    config_toml: str, own_hook_script: str
) -> tuple[list[str], list[str]]:
    """DefenseClaw codex-hook.sh scripts in config.toml other than our own.

    Copied dotfiles or a second DEFENSECLAW home leave another install's
    hook entries next to ours; setup keeps them because they are not this
    install's, and every Codex event then runs both chains (GAP-1529). A
    script counts as DefenseClaw's when it carries the managed-hook marker
    or, when deleted or unreadable (another account's home, GAP-1854), sits
    under a .defenseclaw directory. Returns (live, broken): live scripts run
    a second chain, broken ones fail on every event.
    """
    try:
        with open(config_toml, "rb") as fh:
            raw = fh.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            return [], []
        document = codex_toml.loads(raw)
    except (OSError, UnicodeError, ValueError):
        return [], []
    hooks = document.get("hooks") if isinstance(document, dict) else None
    if not isinstance(hooks, dict):
        return [], []
    own = os.path.realpath(own_hook_script)
    found: dict[str, bool] = {}
    for groups in hooks.values():
        for group in groups if isinstance(groups, list) else []:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            for handler in handlers if isinstance(handlers, list) else []:
                command = handler.get("command") if isinstance(handler, dict) else None
                if not isinstance(command, str):
                    continue
                script = command.split(" --event ", 1)[0].strip()
                if (
                    os.path.basename(script) != _CODEX_HOOK_SCRIPT
                    or os.path.basename(os.path.dirname(script)) != "hooks"
                    or os.path.realpath(script) == own
                ):
                    continue
                kind = _defenseclaw_hook_script_kind(script)
                if kind:
                    found[script] = kind == "live"
    return sorted(k for k, v in found.items() if v), sorted(k for k, v in found.items() if not v)


def _defenseclaw_hook_script_kind(path: str) -> str:
    """'live' for a readable DefenseClaw hook script, 'broken' for a missing
    or unreadable one under a .defenseclaw directory, '' otherwise."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return "live" if _MANAGED_HOOK_MARKER in fh.read(512) else ""
    except OSError:
        return "broken" if ".defenseclaw" in path.replace("\\", "/").split("/") else ""


# GAP-1550: Codex's native OTLP exporter follows HTTP(S)_PROXY for the
# loopback gateway too. On Linux and macOS Codex Setup appends this marked
# NO_PROXY block to CODEX_HOME/.env (internal/gateway/connector/codex_dotenv.go);
# Codex loads that file at start.
_CODEX_DOTENV_PROXY_MARKER = (
    "# >>> DefenseClaw (managed; removed on uninstall): keep Codex telemetry to the local gateway off HTTP(S)_PROXY"
)
# GAP-2620: the block also lists the instance-metadata endpoints; an older
# block without them is refreshed by the next Codex Setup.
_CODEX_DOTENV_METADATA_ENTRY = b"169.254.169.254"
_TELEMETRY_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
_LOOPBACK_NO_PROXY_FIX_POSIX = (
    'export NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1,localhost,::1" '
    'no_proxy="${no_proxy:+$no_proxy,}127.0.0.1,localhost,::1"'
)
_LOOPBACK_NO_PROXY_FIX_NT = "setx NO_PROXY 127.0.0.1,localhost,::1 (then open a new terminal)"


_DOTENV_NO_PROXY_LINE = re.compile(r"^\s*(?:export\s+)?NO_PROXY\s*=(.*)$")
_DOTENV_NO_PROXY_REF = re.compile(r"\$\{?(?:NO_PROXY|no_proxy)\}?")
_LOOPBACK_NO_PROXY = frozenset({"*", "127.0.0.1", "localhost"})


def _no_proxy_entries(value: str) -> set[str]:
    return {entry.strip().lower() for entry in value.split(",") if entry.strip()}


def _codex_dotenv_no_proxy(text: str, shell_value: str) -> tuple[set[str], int]:
    """The NO_PROXY Codex ends up with after loading its .env, and the line that set it.

    Codex applies every .env line in order and a later line replaces an
    earlier one, so a corporate ``NO_PROXY=.corp.example`` after DefenseClaw's
    entry drops the loopback again (GAP-1097). A line that names
    ``${NO_PROXY}`` keeps what was there.
    """
    entries, line_number = _no_proxy_entries(shell_value), 0
    for number, line in enumerate(text.splitlines(), 1):
        match = _DOTENV_NO_PROXY_LINE.match(line)
        if not match:
            continue
        value = match.group(1).strip()
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        assigned = _no_proxy_entries(_DOTENV_NO_PROXY_REF.sub("", value))
        if _DOTENV_NO_PROXY_REF.search(value):
            assigned |= entries
        entries, line_number = assigned, number
    return entries, line_number


def codex_telemetry_proxy_status(
    environ=None, *, os_name: str | None = None, codex_root: str | None = None
) -> tuple[str, str, str] | None:
    """Say whether Codex's telemetry to the local gateway would use a proxy.

    Returns ``(status, detail, remediation)``, or ``None`` when no proxy
    variable is set. Codex (reqwest) reads NO_PROXY first, then no_proxy.
    """
    env = os.environ if environ is None else environ
    os_name = os.name if os_name is None else os_name
    proxy_var = next((key for key in _TELEMETRY_PROXY_VARS if str(env.get(key) or "").strip()), "")
    if not proxy_var:
        return None
    dotenv_path = os.path.join(codex_root or codex_home(), ".env")
    try:
        with open(dotenv_path, "rb") as fh:
            dotenv = fh.read(1024 * 1024)
    except OSError:
        dotenv = b""
    if _CODEX_DOTENV_PROXY_MARKER.encode() in dotenv:
        shell_no_proxy = str(env.get("NO_PROXY") or "").strip() or str(env.get("no_proxy") or "").strip()
        effective, line_number = _codex_dotenv_no_proxy(dotenv.decode("utf-8", "replace"), shell_no_proxy)
        if not effective & _LOOPBACK_NO_PROXY:
            return (
                "warn",
                f"{proxy_var} is set, but line {line_number} of {dotenv_path} sets NO_PROXY again after "
                "DefenseClaw's entry and drops the loopback: Codex sends its telemetry for the local gateway, "
                "with its OTLP credential, through the proxy",
                "add 127.0.0.1,localhost,::1 to that NO_PROXY line (or start its value with ${NO_PROXY},), "
                "then restart Codex",
            )
    if _CODEX_DOTENV_PROXY_MARKER.encode() in dotenv and _CODEX_DOTENV_METADATA_ENTRY not in dotenv:
        return (
            "warn",
            f"{proxy_var} is set; the DefenseClaw NO_PROXY entry in {dotenv_path} keeps Codex telemetry off the "
            "proxy but predates the instance-metadata addresses, so AWS credential lookups still use the proxy",
            "run: defenseclaw-gateway restart (it refreshes the entry), then restart Codex",
        )
    if _CODEX_DOTENV_PROXY_MARKER.encode() in dotenv:
        return (
            "pass",
            f"{proxy_var} is set; Codex loads DefenseClaw's loopback NO_PROXY entry from {dotenv_path}, "
            "so its telemetry to the gateway stays off the proxy",
            "",
        )
    no_proxy = str(env.get("NO_PROXY") or "").strip() or str(env.get("no_proxy") or "").strip()
    entries = {entry.strip().lower() for entry in no_proxy.split(",")}
    if entries & {"*", "127.0.0.1", "localhost"}:
        return ("pass", f"{proxy_var} is set and NO_PROXY in this shell lists the loopback", "")
    fix = _LOOPBACK_NO_PROXY_FIX_NT if os_name == "nt" else _LOOPBACK_NO_PROXY_FIX_POSIX
    detail = (
        f"{proxy_var} is set and NO_PROXY does not list 127.0.0.1: Codex sends its telemetry for the "
        "local gateway, with its OTLP credential, through the proxy"
    )
    if os_name != "nt":
        detail += f" ({dotenv_path} has no DefenseClaw NO_PROXY entry; defenseclaw-gateway restart adds it)"
    return ("warn", detail, f"in the shell that starts Codex run: {fix}")


def _check_codex_telemetry_proxy(cfg, r: _DoctorResult) -> None:
    status = codex_telemetry_proxy_status(codex_root=os.path.dirname(_codex_effective_config_path(cfg)))
    if status is None:
        return
    tag, detail, remediation = status
    _emit(tag, "Codex telemetry proxy", detail, r=r, remediation=remediation)


def _codex_otel_exports_to_defenseclaw(otel, product_token: str = "") -> bool:
    """Whether a Codex [otel] table holds an exporter DefenseClaw wrote.

    Ownership mirrors the gateway's codexExporterLooksManaged: an exporter that
    carries a DefenseClaw credential. Stale x-defenseclaw-* markers alone are
    the operator's collector and need no DefenseClaw environment.
    """
    if not isinstance(otel, dict):
        return False
    known = [product_token] if product_token else []
    return any(
        isinstance(otel.get(key), dict) and _otel_carries_product_credential(otel.get(key), known)
        for key in ("exporter", "trace_exporter", "metrics_exporter")
    )


# The base64 user:password of an HTTP Basic Authorization value (RFC 7617).
_OTEL_BASIC_CREDENTIAL_RE = re.compile(r"(?:^|[^0-9A-Za-z])basic[ \t]+([0-9A-Za-z+/_-]{4,}=*)", re.IGNORECASE)
# The decode budget for one string (gateway otlpMaxPercentLayers,
# otlpMaxBasicCredentials and otlpMaxDecodeBytes).
_OTEL_MAX_PERCENT_LAYERS = 2
_OTEL_MAX_BASIC_CREDENTIALS = 4
_OTEL_MAX_DECODE_BYTES = 64 << 10


def _otel_base64_decode(text: str):
    """Standard or URL-safe base64, padded or not (gateway otlpBase64Decode)."""
    raw = text.rstrip("=")
    padded = (raw + "=" * (-len(raw) % 4)).encode("ascii")
    for alphabet in (None, b"-_"):
        try:
            return base64.b64decode(padded, altchars=alphabet, validate=True).decode("latin-1")
        except ValueError:  # binascii.Error included
            continue
    return None


def _otel_percent_decode(text: str) -> str:
    """Lenient %XX decode, as the gateway's otlpPercentDecode."""
    return urllib.parse.unquote(text, encoding="latin-1")


def _otel_value_forms(text: str) -> tuple[list[str], bool]:
    """Mirror of the gateway's otlpValueForms.

    The value, up to _OTEL_MAX_PERCENT_LAYERS percent-decode layers, and the
    base64-decoded user:password of each Basic credential in those. The flag
    reports a value the budget did not finish: larger than
    _OTEL_MAX_DECODE_BYTES, a further percent layer, more Basic credentials, or
    a Basic credential encoded again. The work is linear in the value.
    """
    forms = [text]
    if len(text.encode("utf-8", "surrogatepass")) > _OTEL_MAX_DECODE_BYTES:
        return forms, "%" in text or bool(_OTEL_BASIC_CREDENTIAL_RE.search(text))
    layer, limited = text, False
    for _ in range(_OTEL_MAX_PERCENT_LAYERS):
        decoded = _otel_percent_decode(layer)
        if decoded == layer:
            break
        forms.append(decoded)
        layer = decoded
    if _otel_percent_decode(layer) != layer:
        limited = True
    for form in list(forms):
        matches = []
        for match in _OTEL_BASIC_CREDENTIAL_RE.finditer(form):
            if len(matches) == _OTEL_MAX_BASIC_CREDENTIALS:
                limited = True
                break
            matches.append(match.group(1))
        for credential in matches:
            decoded = _otel_base64_decode(credential)
            if decoded is None:
                continue
            forms.append(decoded)
            if _otel_percent_decode(decoded) != decoded or _OTEL_BASIC_CREDENTIAL_RE.search(decoded):
                limited = True
    return forms, limited


def _otel_strings(value):
    """Every string in a value, TOML table keys included, without recursion."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for key, child in item.items():
                stack.extend((key, child))
        elif isinstance(item, list):
            stack.extend(item)


def _otel_carries_product_credential(value, known) -> bool:
    """Mirror of the gateway's otlpCarriesProductCredential.

    Ownership is decided by the secret: a value that contains a credential
    this install can name (percent-encoded or inside a Basic credential
    included, within the decode budget) is DefenseClaw's, whatever its host,
    port, header-name or scheme spelling. A value that only looks like a
    DefenseClaw token, with or without x-defenseclaw-* markers, is the
    operator's.
    """
    known = [token for token in known if len(token) >= 8]
    if not known:
        return False
    for text in _otel_strings(value):
        forms, _ = _otel_value_forms(text)
        if any(token in form for form in forms for token in known):
            return True
    return False


def _codex_otel_unchecked_value(otel, product_token: str = "") -> str:
    """Name a Codex [otel] value encoded past the decode budget.

    Cleanup cannot tell whether such a value holds a DefenseClaw credential,
    so it keeps it; Doctor reports it so the operator can decide.
    """
    if not isinstance(otel, dict):
        return ""
    known = [product_token] if product_token else []
    for key in sorted(otel, key=str):
        if _otel_carries_product_credential(otel[key], known):
            continue
        if any(_otel_value_forms(text)[1] for text in _otel_strings(otel[key])):
            return f"otel.{key}"
    return ""


def _codex_otel_marked_kept(otel, api_port: int, product_token: str = "") -> list[tuple[str, str]]:
    """Name Codex exporters that look like an earlier DefenseClaw render but are kept.

    An exporter with both of DefenseClaw's markers (x-defenseclaw-source =
    codex, x-defenseclaw-client = codex-otel/...) and a bearer, sent to a
    loopback port other than this gateway's, with no credential this install
    can name, is kept by setup as the operator's (the ownership rule never
    goes by markers, GAP-1511). It is often a pre-setup copy an earlier
    release saved and setup put back (GAP-1610), so Doctor warns with the
    fields and the manual step (LEAD DECISION 05:36, option (b)); it never
    fails or removes it. Returns (field, endpoint) pairs.
    """
    if not isinstance(otel, dict):
        return []
    known = [product_token] if product_token else []
    kept = []
    for key in sorted(otel, key=str):
        table = otel.get(key)
        if not isinstance(table, dict) or _otel_carries_product_credential(table, known):
            continue
        for kind in ("otlp-http", "otlp-grpc"):
            exporter = table.get(kind)
            if not isinstance(exporter, dict):
                continue
            raw_headers = exporter.get("headers")
            headers = (
                {str(k).strip().lower(): str(v).strip() for k, v in raw_headers.items() if isinstance(v, str)}
                if isinstance(raw_headers, dict)
                else {}
            )
            if headers.get("x-defenseclaw-source") != "codex" or not headers.get("x-defenseclaw-client", "").startswith(
                "codex-otel/"
            ):
                continue
            scheme, _, credential = headers.get("authorization", "").partition(" ")
            if scheme.lower() != "bearer" or len(credential.strip()) < 8:
                continue
            endpoint = exporter.get("endpoint")
            try:
                parsed = urllib.parse.urlsplit(endpoint) if isinstance(endpoint, str) else None
                port = parsed.port if parsed is not None else None
            except ValueError:
                parsed, port = None, None
            if (
                parsed is None
                or (parsed.hostname or "") not in ("127.0.0.1", "localhost", "::1")
                or port is None
                or port == api_port
            ):
                continue
            kept.append((f"otel.{key}", f"{parsed.hostname}:{port}"))
    return kept


def _codex_scoped_otlp_token(cfg) -> str:
    """The scoped Codex OTLP credential this install issued, or ""."""
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not data_dir:
        return ""
    try:
        with open(os.path.join(data_dir, "hooks", ".otlp-codex.token"), "rb") as fh:
            raw = fh.read(4097)
    except OSError:
        return ""
    if len(raw) > 4096:
        return ""
    try:
        return raw.decode("ascii").strip()
    except UnicodeError:
        return ""


def _codex_credential_off_gateway(otel, api_port: int, product_token: str = "") -> str:
    """Name a Codex exporter that sends a DefenseClaw credential off this gateway.

    An exporter carrying a DefenseClaw credential this install can name is the
    product's; only the current loopback gateway port may receive it. Exporters
    without one are the operator's and pass here, on any host or port.
    """
    if not isinstance(otel, dict):
        return ""
    known = [product_token] if product_token else []
    for key in ("exporter", "trace_exporter", "metrics_exporter"):
        exporter = otel.get(key)
        if not isinstance(exporter, dict) or not _otel_carries_product_credential(exporter, known):
            continue
        http = exporter.get("otlp-http")
        endpoint = http.get("endpoint") if isinstance(http, dict) else None
        try:
            parsed = urllib.parse.urlsplit(endpoint) if isinstance(endpoint, str) else None
            port = parsed.port if parsed is not None else None
        except ValueError:
            parsed, port = None, None
        on_gateway = (
            parsed is not None
            and parsed.scheme == "http"
            and (parsed.hostname or "") in ("127.0.0.1", "localhost", "::1")
            and port == api_port
        )
        if not on_gateway:
            return f"otel.{key}.otlp-http.endpoint"
    # Any other [otel] value that carries one (otel.environment, a resource
    # table, a string exporter) is DefenseClaw residue wherever Codex sends it.
    for key, value in otel.items():
        if key in ("exporter", "trace_exporter", "metrics_exporter") and isinstance(value, dict):
            continue
        if _otel_carries_product_credential(value, known):
            return f"otel.{key}"
    return ""


def _check_codex_otel_alignment(cfg, r: _DoctorResult) -> None:
    """Bind Codex's configured OTel tag to trusted live runtime status.

    Codex defaults ``otel.environment`` to ``dev`` when Setup omits it, while
    DefenseClaw's telemetry runtime uses ``cfg.environment``. Read the actual
    CODEX_HOME document and the authenticated local status endpoint so Doctor
    cannot report those two distinct environments as one healthy setup.
    """
    expected = str(getattr(cfg, "environment", "") or "").strip()
    config_path = _codex_effective_config_path(cfg)
    otel = {}
    try:
        with open(config_path, "rb") as fh:
            raw = fh.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("config.toml exceeds the 1 MiB Doctor limit")
        document = codex_toml.loads(raw)
        otel = document.get("otel", {}) if isinstance(document, dict) else {}
        actual = otel.get("environment", "") if isinstance(otel, dict) else ""
        if not isinstance(actual, str):
            raise TypeError("otel.environment is not a string")
        actual = actual.strip()
    except FileNotFoundError:
        actual = ""
        config_error = f"config.toml not found under CODEX_HOME ({config_path})"
    except (OSError, UnicodeError, TypeError, ValueError) as exc:
        actual = ""
        config_error = f"could not validate CODEX_HOME/config.toml: {exc}"
    else:
        config_error = ""

    if config_error:
        _emit("fail", "Codex OTel environment", config_error, r=r)
    elif stale := _codex_credential_off_gateway(otel, _gateway_api_port(cfg), _codex_scoped_otlp_token(cfg)):
        detail = (
            f"config.toml {stale} sends a DefenseClaw credential to a port DefenseClaw does not own; "
            "remove this exporter, then rerun Codex setup"
            if stale.endswith(".endpoint")
            else f"config.toml {stale} carries a DefenseClaw credential that Codex sends with its telemetry; "
            "remove it, then rerun Codex setup"
        )
        _emit("fail", "Codex OTel environment", detail, r=r)
    elif not _codex_otel_exports_to_defenseclaw(otel, _codex_scoped_otlp_token(cfg)):
        # Host Codex sends no native OTLP to DefenseClaw since 1.0.4: setup
        # writes [otel] only inside an OpenShell sandbox and puts the user's
        # own [otel] back on upgrade (GAP-1101). Hook telemetry carries
        # DefenseClaw's environment, so there is nothing to align here.
        _emit(
            "pass",
            "Codex OTel environment",
            "Codex sends no native OTLP to DefenseClaw on this host; hook telemetry carries its environment",
            r=r,
        )
    elif not expected:
        _emit("fail", "Codex OTel environment", "DefenseClaw environment is empty", r=r)
    elif not actual:
        _emit(
            "fail",
            "Codex OTel environment",
            f"otel.environment is missing (Codex would use 'dev'); expected {expected!r}",
            r=r,
        )
    elif actual != expected:
        _emit(
            "fail",
            "Codex OTel environment",
            f"config.toml reports {actual!r}; DefenseClaw config reports {expected!r}",
            r=r,
        )
    else:
        _emit("pass", "Codex OTel environment", f"config.toml and DefenseClaw use {expected!r}", r=r)

    if not config_error:
        unchecked = _codex_otel_unchecked_value(otel, _codex_scoped_otlp_token(cfg))
        if unchecked:
            _emit(
                "warn",
                "Codex OTel ownership",
                f"config.toml {unchecked} is encoded too deeply for Doctor to check for a DefenseClaw credential, "
                "so DefenseClaw kept it",
                r=r,
                remediation="if it is a DefenseClaw token, remove it; otherwise no action is needed",
            )
        marked = _codex_otel_marked_kept(otel, _gateway_api_port(cfg), _codex_scoped_otlp_token(cfg))
        if marked:
            fields = ", ".join(field for field, _ in marked)
            targets = ", ".join(sorted({target for _, target in marked}))
            _emit(
                "warn",
                "Codex OTel ownership",
                f"config.toml {fields} carries DefenseClaw's x-defenseclaw-source and "
                "x-defenseclaw-client headers and a bearer, but no credential this install "
                "recorded, so setup keeps it as yours; Codex sends its prompt telemetry and "
                f"that bearer to {targets}, which DefenseClaw does not serve",
                r=r,
                remediation=f"if you did not add it, delete the {fields} tables from {config_path} "
                "(an earlier DefenseClaw setup or a copied config may have left them)",
            )

    try:
        api_port = int(getattr(cfg.gateway, "api_port", 0) or 0)
    except (AttributeError, TypeError, ValueError):
        api_port = 0
    token_resolver = getattr(getattr(cfg, "gateway", None), "resolved_token", None)
    token = token_resolver() if callable(token_resolver) else ""
    if not 1 <= api_port <= 65_535 or not token:
        _emit(
            "skip",
            "Codex OTel runtime",
            "authenticated runtime telemetry status is unavailable",
            r=r,
        )
        return
    trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        _emit(
            "skip",
            "Codex OTel runtime",
            f"authenticated runtime telemetry status is unavailable: {trust.detail}",
            r=r,
        )
        return

    code, body = _http_probe(
        _gateway_api_url(cfg, "/status"),
        headers={"Authorization": f"Bearer {token}"},
        timeout=3.0,
        response_limit=64 * 1024,
        allow_truncation=False,
        bypass_proxy=True,
        bound_peer=trust,
    )
    if code != 200:
        detail = "gateway is unreachable" if code == 0 else f"authenticated status returned HTTP {code}"
        _emit("skip", "Codex OTel runtime", detail, r=r)
        return
    try:
        payload = json.loads(body)
        runtime_info = payload.get("runtime", {}) if isinstance(payload, dict) else {}
        health = payload.get("health", {}) if isinstance(payload, dict) else {}
        telemetry = health.get("telemetry", {}) if isinstance(health, dict) else {}
        runtime_environment = runtime_info.get("environment", "") if isinstance(runtime_info, dict) else ""
        telemetry_state = telemetry.get("state", telemetry.get("status", "")) if isinstance(telemetry, dict) else ""
        if not isinstance(runtime_environment, str) or not isinstance(telemetry_state, str):
            raise TypeError
        runtime_environment = runtime_environment.strip()
        telemetry_state = telemetry_state.strip().lower()
    except (json.JSONDecodeError, TypeError):
        _emit("fail", "Codex OTel runtime", "authenticated runtime telemetry status is malformed", r=r)
        return

    if not runtime_environment:
        _emit(
            "fail",
            "Codex OTel runtime",
            "authenticated status omits runtime.environment; the running gateway is stale",
            r=r,
        )
    elif runtime_environment != expected:
        _emit(
            "fail",
            "Codex OTel runtime",
            f"live runtime reports {runtime_environment!r}; DefenseClaw config reports {expected!r}",
            r=r,
        )
    elif telemetry_state not in {"running", "healthy"}:
        details = telemetry.get("details") if isinstance(telemetry, dict) else None
        audit_db = str(getattr(cfg, "audit_db", "") or "")
        reason = _telemetry_error_reason(details, audit_db)
        if reason and _audit_disk_freed(details, audit_db):
            # Only the gateway's stale disk-full state is left; the telemetry
            # row already says it clears with the next event (GAP-2016).
            _emit(
                "pass",
                "Codex OTel runtime",
                f"Codex telemetry settings are correct (environment {runtime_environment!r}); "
                "live telemetry recovers with the next audit event now that the audit disk has room",
                r=r,
            )
            return
        if reason:
            # The audit store, not Codex, is failing; the audit storage and
            # telemetry rows already FAIL with the fix (GAP-1927).
            _emit(
                "warn",
                "Codex OTel runtime",
                f"Codex telemetry settings are correct (environment {runtime_environment!r}), "
                f"but DefenseClaw cannot store its events: {reason}",
                r=r,
                remediation="fix the audit storage problem reported above, then rerun `defenseclaw doctor`",
            )
            return
        _emit(
            "fail",
            "Codex OTel runtime",
            f"environment is {runtime_environment!r}, but telemetry state is {telemetry_state or 'unknown'!r}"
            + (f" ({reason})" if reason else ""),
            r=r,
        )
    else:
        _emit(
            "pass",
            "Codex OTel runtime",
            f"live telemetry is {telemetry_state} in environment {runtime_environment!r}",
            r=r,
        )


_EVENT_HISTORY_SQLITE_REMEDIATION = {
    "full": "free space on the disk that holds the audit database; the gateway resumes writing audit events "
    "once there is room",
}


def _audit_write_failure(live_health, audit_db: str = "") -> tuple[str, str, bool]:
    """(reason, next step, disk freed) when the live gateway reports failing audit writes (GAP-1984)."""
    telemetry = live_health.get("telemetry") if isinstance(live_health, dict) else None
    if not isinstance(telemetry, dict):
        return "", "", False
    state = str(telemetry.get("state", telemetry.get("status", "")) or "").strip().lower()
    if state in {"running", "healthy", "disabled"}:
        return "", "", False
    details = telemetry.get("details")
    reason = _telemetry_error_reason(details, audit_db)
    if not reason:
        return "", "", False
    if _audit_disk_freed(details, audit_db):
        return reason, "", True
    if details.get("event_history_failure") != "sqlite_write_failed":
        # Only the loss journal fails (GAP-1129); the gateway retries it.
        return (
            reason,
            "free space on, or restore write access to, the gateway data directory; "
            "the gateway writes the journal again once it can",
            False,
        )
    sqlite_class = str(details.get("event_history_last_sqlite_class") or "")
    remediation = _EVENT_HISTORY_SQLITE_REMEDIATION.get(
        sqlite_class,
        "fix the audit database storage, then run 'defenseclaw-gateway restart'",
    )
    return reason, remediation, False


def _audit_disk_freed(details, audit_db: str) -> bool:
    """The gateway last failed on a full disk that has room again (GAP-2016).

    The gateway clears the failure on its next audit write, not on its own.
    """
    from defenseclaw.audit_capacity import audit_disk_freed

    if not isinstance(details, dict) or details.get("event_history_last_sqlite_class") != "full":
        return False
    return audit_disk_freed(audit_db)


def _telemetry_error_reason(details, audit_db: str = "") -> str:
    """Plain words for the gateway's event-history failure tokens (GAP-1308)."""
    from defenseclaw.audit_capacity import audit_write_failure_reason

    return audit_write_failure_reason(details, audit_db)


def _check_hermes_hooks(
    cfg,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    try:
        current_config = hermes_config_path()
    except ValueError as exc:
        _emit(
            "fail", _HERMES_HOOKS_LABEL,
            f"Hermes active config path cannot be resolved: {exc}; live=false", r=r,
            remediation="set HERMES_HOME to the home in use, then run 'defenseclaw setup hermes --yes --restart'",
        )
        return
    selected_config = config_path or current_config
    if selected_config != current_config:
        _emit(
            "fail", _HERMES_HOOKS_LABEL,
            f"Hermes requested config {selected_config} differs from current config {current_config}; live=false",
            r=r, remediation="run 'defenseclaw setup hermes --yes --restart' for the current HERMES_HOME",
        )
        return
    unsupported = hermes_profile_unsupported_reason(selected_config)
    if unsupported:
        _emit(
            "fail",
            _HERMES_HOOKS_LABEL,
            f"unsupported profile topology: {unsupported}",
            r=r,
        )
        return
    if (platform_name or os.name) == "nt":
        if _hook_health_paths_from_lock(cfg, "hermes") != [current_config]:
            _emit("fail", _HERMES_HOOKS_LABEL,
                  f"Hermes lock does not bind its current effective config {current_config}; live=false", r=r,
                  remediation="run 'defenseclaw setup hermes --yes --restart' for the current HERMES_HOME")
            return
        _check_windows_native_hooks(
            cfg,
            "hermes",
            _HERMES_HOOKS_LABEL,
            r,
            config_path=selected_config,
            install_root=install_root,
            search_path=search_path,
            pathext=pathext,
        )
        return
    from defenseclaw.doctor_hooks import unix_hermes_hook_problem

    script = os.path.join(getattr(cfg, "data_dir", "") or "", "hooks", "hermes-hook.sh")
    # A missing registration and the approvals are _check_hook_health's
    # (hook_integrity names each unapproved event); this checks the event
    # matrix, matchers, timeouts and command of one that is there (GAP-0339).
    state, problem = (
        unix_hermes_hook_problem(selected_config, script, check_approvals=False)
        if os.path.isfile(selected_config) else ("", "")
    )
    if state:
        _emit(
            "fail", _HERMES_HOOKS_LABEL,
            f"{problem}; a Hermes tool call can run unchecked", r=r,
            remediation="run 'defenseclaw setup hermes --yes' to re-register the hooks",
        )
        return
    _check_hook_health(cfg, "hermes", r)


def _check_devin_hooks(
    cfg,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    """Validate Devin's encoded native command instead of raw marker text."""
    if (platform_name or os.name) != "nt":
        _emit_agent_hook_env_warnings(cfg, "devin", "Devin hook environment", r)
    if (platform_name or os.name) == "nt":
        _check_windows_native_hooks(
            cfg,
            "devin",
            "Devin hooks",
            r,
            config_path=config_path,
            install_root=install_root,
            search_path=search_path,
            pathext=pathext,
        )
        return
    _check_hook_health(cfg, "devin", r)


# ---------------------------------------------------------------------------
# Generic per-connector hook-health (D4)
# ---------------------------------------------------------------------------

# Connectors whose hooks live in an agent config file but that lack a bespoke
# Services check above. Each maps to (home-relative fallback path(s), marker
# substrings). The fallback paths mirror the Go source of truth in
# ``internal/gateway/connector/hook_only.go`` (hermesConfigPath / cursorHooksPath
# / devinHooksPath / opencodePluginPath); the gateway's
# hook_contract_lock.json is consulted first. Hermes requires a lock for the
# current HERMES_HOME and parses its YAML matrix and approvals. Other entries
# retain offline fallbacks and marker checks.
_HOOK_HEALTH_FALLBACK: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "hermes": (
        (os.path.join(".hermes", "config.yaml"),),
        ("hermes-hook.sh", "hook --connector hermes", "defenseclaw"),
    ),
    "cursor": (
        (os.path.join(".cursor", "hooks.json"),),
        ("cursor-hook.sh", "cursor-hook.ps1", "hook --connector cursor", "defenseclaw"),
    ),
    "devin": (
        (os.path.join(".devin", "hooks.v1.json"),),
        ("devin-hook.ps1", "devin-hook.sh", "hook --connector devin", "defenseclaw"),
    ),
    "opencode": (
        (os.path.join(".config", "opencode", "plugins", "defenseclaw.js"),),
        ("defenseclaw",),
    ),
    "amp": (
        (os.path.join(".config", "amp", "plugins", "defenseclaw.ts"),),
        ("DefenseClaw Amp policy bridge", "/api/v1/amp/hook"),
    ),
    "kiro": (
        (os.path.join(".kiro", "hooks", "defenseclaw.json"),),
        ("defenseclaw-", "kiro-hook.sh", "hook --connector kiro"),
    ),
}

# The Hermes hook follows its fail mode on every OS (rel-1-0-3 GAP-0150 on
# Linux and macOS, GAP-0269 on Windows).
_HERMES_HOOKS_LABEL = "Hermes hooks"

_HOOK_HEALTH_LABELS = {
    "hermes": _HERMES_HOOKS_LABEL,
    "cursor": "Cursor hooks",
    "devin": "Devin hooks",
    "opencode": "OpenCode hooks",
    "amp": "Amp policy plugin",
    "kiro": "Kiro hooks",
}


# Kiro IDE 1.0.182 is the first build that reads the global ~/.kiro/hooks
# (kiro.dev/changelog/ide/1-0-182, "adds user-level global hooks"); the floor
# is judged by connector_contracts.judge_kiro_form, like setup and Go.
_KIRO_IDE_PRODUCT_MAX_BYTES = 256 << 10


def _kiro_ide_product_candidates() -> list[str]:
    """Where the Kiro IDE packages keep ``resources/app/product.json``.

    Kiro 1.2.4 ships it in every package: ``Kiro.app/Contents/Resources/app``
    on macOS, ``/usr/share/kiro`` in the Linux deb, a ``Kiro/`` folder in the
    Linux tar.gz. The Windows folders are the Code OSS installer defaults and
    are not live-verified.
    """
    home = os.path.expanduser("~")
    app = os.path.join("resources", "app", "product.json")
    if sys.platform == "darwin":
        bundle = os.path.join("Kiro.app", "Contents", "Resources", "app", "product.json")
        return [os.path.join(home, "Applications", bundle), os.path.join("/Applications", bundle)]
    if os.name == "nt":
        roots = [
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Kiro"),
            os.path.join(os.environ.get("ProgramFiles", ""), "Kiro"),
        ]
        return [os.path.join(root, app) for root in roots if os.path.isabs(root)]
    return [os.path.join(home, "Kiro", app), os.path.join("/usr/share/kiro", app), os.path.join("/opt/Kiro", app)]


def _installed_kiro_ide_forms() -> list:
    """Judge every installed Kiro IDE, read from product.json, never run.

    A product.json that exists but cannot be read, or that does not name the
    Kiro IDE and a version, is an install whose version is unknown, and
    unknown is not protected (judge_kiro_form).
    """
    from defenseclaw.connector_contracts import KIRO_FORM_IDE, judge_kiro_form

    forms = []
    for path in _kiro_ide_product_candidates():
        if not os.path.lexists(path):
            continue
        version = ""
        try:
            with open(path, "rb") as fh:
                data = fh.read(_KIRO_IDE_PRODUCT_MAX_BYTES + 1)
            product = json.loads(data) if len(data) <= _KIRO_IDE_PRODUCT_MAX_BYTES else None
        except (OSError, ValueError):
            product = None
        named = isinstance(product, dict) and product.get("nameShort") == "Kiro"
        if named and product.get("applicationName") == "kiro":
            version = str(product.get("version") or "").strip()
        unread = f"Kiro IDE at {path} is installed, but its version could not be read"
        forms.append(judge_kiro_form(KIRO_FORM_IDE, version, unread=unread, path=path))
    return forms


def _check_cowork(cfg, live_health: dict | None, r: _DoctorResult) -> None:
    """Report whether Claude Cowork reaches DefenseClaw on this account.

    Cowork runs the Claude Code connector's hook from an account plugin
    (``defenseclaw setup cowork``), so it passes only on Cowork activity in
    the gateway's authenticated status or a Cowork event setup recorded for
    the current plugin build; the public /health snapshot is no evidence.
    Managed hosts are covered by machine policy and get no row; neither does
    an account without Claude Desktop or a plugin.
    """
    from defenseclaw import cowork
    from defenseclaw.commands.cmd_status import _connectors_not_started

    authenticated = None
    if live_health is not None:
        try:
            authenticated, _reason, _checked = _authenticated_gateway_health(cfg)
        except Exception:  # noqa: BLE001 - reported below as unreadable
            authenticated = None
    row = cowork.cowork_status(
        cfg,
        authenticated,
        gateway_running=live_health is not None,
        health_authenticated=authenticated is not None,
        claudecode_skipped="claudecode" in _connectors_not_started(live_health),
    )
    if row is None:
        return
    _emit(
        "pass" if row.protected else "warn",
        "Cowork",
        row.detail,
        r=r,
        check_id="doctor.cowork",
        reason_code=row.reason_code,
        remediation=row.step,
    )


def _check_kiro_global_scope(r: _DoctorResult) -> None:
    """Report the Kiro hook scope of an install without claw.workspace_dir.

    Kiro merges hooks from every scope, and its global scope is
    ``~/.kiro/hooks/`` (kiro.dev/docs/configuration: "Hooks: All scopes
    merged"). Kiro IDE 1.0.182 and later and ``kiro-cli --v3`` read the global
    ``~/.kiro/hooks/defenseclaw.json`` that setup writes, and bare
    ``kiro-cli`` runs the defenseclaw agent. Kiro IDE builds before 1.0.182
    read only the project's ``.kiro/hooks``: doctor reads the installed IDE's
    version and warns for such a build; when it finds no IDE the pass names
    that limit. Without the global registration nothing runs DefenseClaw's
    hooks.
    """
    global_hooks = os.path.join(connector_home("kiro"), "hooks", "defenseclaw.json")
    if _file_references_marker(global_hooks, _HOOK_HEALTH_FALLBACK["kiro"][1]):
        ides = _installed_kiro_ide_forms()
        unprotected = [form for form in ides if not form.protected]
        for form in unprotected:
            if form.below_floor:
                _emit(
                    "warn",
                    "Connector scope",
                    f"Kiro IDE {form.version} reads only the project's .kiro/hooks, so its agent sessions run "
                    f"without DefenseClaw hooks; {global_hooks} covers kiro-cli --v3",
                    r=r,
                    reason_code="kiro_ide_below_global_hooks_floor",
                    remediation="Update Kiro IDE to 1.0.182 or later, then run `defenseclaw setup kiro`",
                )
            else:
                _emit(
                    "warn",
                    "Connector scope",
                    f"Kiro IDE at {form.path} is installed, but its version could not be read, so it is not "
                    "counted as protected; Kiro IDE reads the global hooks file from 1.0.182",
                    r=r,
                    reason_code="kiro_ide_version_unknown",
                    remediation="Reinstall or update Kiro IDE so its product.json names its version",
                )
        if unprotected:
            return
        if ides:
            detail = f"global user config ({global_hooks}); Kiro IDE {ides[0].version} and kiro-cli --v3 load it"
        else:
            detail = (
                f"global user config ({global_hooks}); Kiro IDE 1.0.182+ and kiro-cli --v3 "
                "load it. Kiro IDE builds before 1.0.182 read only the project's "
                ".kiro/hooks, so they are not covered"
            )
        _emit("pass", "Connector scope", detail, r=r)
        return
    _emit(
        "fail",
        "Connector scope",
        f"no DefenseClaw hooks in {global_hooks} and claw.workspace_dir is unset, "
        "so Kiro runs none of DefenseClaw's hooks",
        r=r,
        reason_code="kiro_hooks_not_workspace_scoped",
        remediation=(
            "Run `defenseclaw setup kiro`, which writes ~/.kiro/hooks/defenseclaw.json "
            "(read by Kiro IDE 1.0.182+ and kiro-cli --v3); update an older Kiro IDE first"
        ),
    )


_KIRO_BUILT_IN_AGENTS = frozenset({"kiro_default", "kiro_help", "kiro_planner"})


def _check_kiro_custom_default_agent(r: _DoctorResult) -> None:
    """Report a custom Kiro CLI default agent and whether it carries hooks.

    ``~/.kiro/hooks/defenseclaw.json`` is DefenseClaw's authoritative Kiro
    registration: Kiro IDE 1.0.182+ and ``kiro-cli --v3`` read it for every
    agent. Bare ``kiro-cli`` 2.x instead runs the agent ``chat.defaultAgent``
    names. A per-user setup adds DefenseClaw's hooks to a custom default agent,
    and Kiro IDE hides agents whose config holds ``hooks`` (the field is CLI
    only); a managed install never edits that agent, so bare ``kiro-cli`` runs
    it without DefenseClaw's hooks. Both are reported, never changed here.
    """
    home = connector_home("kiro")
    try:
        with open(os.path.join(home, "settings", "cli.json"), encoding="utf-8") as fh:
            settings = json.load(fh)
    except (OSError, ValueError):
        return
    name = settings.get("chat.defaultAgent") if isinstance(settings, dict) else None
    if not isinstance(name, str):
        return
    name = name.strip()
    if name in ("", "defenseclaw", ".", "..") or name in _KIRO_BUILT_IN_AGENTS or "/" in name or "\\" in name:
        return
    agent = os.path.join(home, "agents", name + ".json")
    if _file_references_marker(agent, _HOOK_HEALTH_FALLBACK["kiro"][1]):
        _emit(
            "warn",
            "Kiro default agent",
            f"custom agent {name!r} ({agent}) carries DefenseClaw hooks for bare kiro-cli, so Kiro IDE "
            "hides it (the IDE ignores agents that contain hooks); IDE sessions use "
            "~/.kiro/hooks/defenseclaw.json",
            r=r,
            reason_code="kiro_custom_agent_hooked",
            remediation=(
                "Keep the agent for kiro-cli, or use `kiro-cli --v3` / `kiro-cli --agent defenseclaw` "
                "and remove the hooks from the agent to show it in the IDE again"
            ),
        )
        return
    _emit(
        "warn",
        "Kiro default agent",
        f"bare kiro-cli runs custom agent {name!r} ({agent}), which carries no DefenseClaw hooks; "
        "~/.kiro/hooks/defenseclaw.json covers Kiro IDE and kiro-cli --v3",
        r=r,
        reason_code="kiro_custom_agent_unhooked",
        remediation="Run `kiro-cli --v3` or `kiro-cli --agent defenseclaw`",
    )


def _file_references_marker(path: str, markers: tuple[str, ...]) -> bool:
    """Report whether the file at ``path`` contains any ``markers`` substring.

    Deliberately format-agnostic for Cursor/Devin JSON and the OpenCode
    ``.js`` plugin. Hermes has a structured read-back in _check_hook_health.
    Mirrors the Go self-heal guard's ``configFileReferencesHook`` (raw-bytes
    substring match) so doctor and the guard agree on what "the hook is
    installed" means. A missing/unreadable file reports ``False``.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            data = fh.read()
    except OSError:
        return False
    return any(m and m in data for m in markers)


def _managed_path_within(path: str, root: str) -> bool:
    try:
        rel = os.path.relpath(path, root)
    except ValueError:  # another Windows drive
        return False
    if os.name == "nt":
        rel = rel.lower()
    return rel == "." or (rel != ".." and not rel.startswith(".." + os.sep))


def _managed_backup_target_under(home: str, old_root: str, captured: str) -> str:
    if _managed_path_within(home, old_root) or _managed_path_within(old_root, home):
        return ""
    rel = os.path.relpath(captured, old_root)
    if rel == "." or rel.startswith(".."):
        return ""
    candidate = os.path.join(home, rel)
    return candidate if os.path.lexists(candidate) else ""


def _shallowest_missing_ancestor(path: str) -> str:
    chain = [path]
    while os.path.dirname(chain[-1]) != chain[-1]:
        chain.append(os.path.dirname(chain[-1]))
    for ancestor in reversed(chain[1:]):
        try:
            os.lstat(ancestor)
        except FileNotFoundError:
            return ancestor
        except OSError:
            return ""
    return ""


def managed_backup_target_after_home_move(record_path: str, captured: str) -> str:
    """The current-home file a receipt captured before the account home moved, or "".

    The same proof as the gateway's managedBackupTargetAfterHomeMove
    (GAP-0543, GAP-0633): the receipt lives under the current home, the
    captured target is outside it, the old root of that target no longer
    exists (or is the empty folder an rsync-then-empty move leaves), and the
    same relative file exists under the current home. It only re-targets the
    receipt; the caller still compares the current file with the recorded
    digest, so an edited plugin is never accepted.
    """
    home = os.path.expanduser("~")
    if not home or home == "~" or not captured.strip() or not os.path.isabs(captured):
        return ""
    home, captured = os.path.normpath(home), os.path.normpath(captured)
    if not _managed_path_within(os.path.abspath(record_path), home) or _managed_path_within(captured, home):
        return ""
    missing = _shallowest_missing_ancestor(captured)
    if not missing:
        return ""
    if candidate := _managed_backup_target_under(home, missing, captured):
        return candidate
    parent = os.path.dirname(missing)
    if parent != os.path.dirname(parent) and os.path.isdir(parent) and not os.path.islink(parent):
        try:
            if not os.listdir(parent):
                return _managed_backup_target_under(home, parent, captured)
        except OSError:
            return ""
    return ""


def _managed_plugin_drift(cfg, path: str, connector: str = "opencode") -> str:
    """Return an integrity failure for a user-scoped plugin bridge, if any."""

    data_dir = str(getattr(cfg, "data_dir", "") or "")
    backup_path = os.path.join(data_dir, "connector_backups", connector, "config.json")
    try:
        with open(backup_path, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return f"managed backup evidence is missing or unreadable: {backup_path}"
    if not isinstance(record, dict) or record.get("connector") != connector or record.get("logical_name") != "config":
        return f"managed backup identity is invalid: {backup_path}"
    recorded_path = str(record.get("path") or "")
    # A supported home move leaves the receipt naming the old home.
    recorded_path = managed_backup_target_after_home_move(backup_path, recorded_path) or recorded_path
    if not recorded_path or os.path.normcase(os.path.abspath(recorded_path)) != os.path.normcase(os.path.abspath(path)):
        return f"managed backup target does not match the active plugin: {backup_path}"
    expected = str(record.get("post_sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        return f"managed backup digest is missing or invalid: {backup_path}"
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return f"managed plugin is not a regular file: {path}"
        with open(path, "rb") as fh:
            body = fh.read(2 * 1024 * 1024 + 1)
    except OSError as exc:
        return f"managed plugin cannot be read: {exc}"
    if len(body) > 2 * 1024 * 1024:
        return f"managed plugin exceeds the 2 MiB integrity limit: {path}"
    if hashlib.sha256(body).hexdigest() != expected:
        return (
            "managed plugin drift detected; run "
            f"`defenseclaw setup {connector} --yes --restart` to reconcile"
        )
    return ""


def _connector_health_row(document: str, connector: str) -> dict[str, object] | None:
    try:
        parsed = json.loads(document)
    except (json.JSONDecodeError, TypeError):
        return None
    connectors = parsed.get("connectors") if isinstance(parsed, dict) else None
    if not isinstance(connectors, list):
        return None
    target = connector.strip().lower()
    for row in connectors:
        if isinstance(row, dict) and str(row.get("name") or "").strip().lower() == target:
            return row
    return None


def _cursor_health_row(document: str) -> dict[str, object] | None:
    return _connector_health_row(document, "cursor")


_OPENCODE_V1_REMEDY = (
    "install OpenCode V2 (`npm uninstall -g opencode-ai && npm install -g @opencode/cli@2`), "
    "then run `opencode service restart`"
)


def _opencode_v1_problem(cfg) -> str:
    """Why the registered OpenCode plugin protects nothing: the account runs OpenCode V1.

    The V2 plugin file stays after OpenCode is downgraded, and OpenCode V1
    loads it without ever registering its hooks, so every tool call runs
    unchecked. That is a failure, not a skipped row (rel-1-0-6 GAP-0069).
    Empty when the installed OpenCode is V2 or cannot be determined.
    """
    from defenseclaw.connector_contracts import opencode_requires_v2_upgrade
    from defenseclaw.migrations import _installed_opencode

    try:
        found = _installed_opencode(str(getattr(cfg, "data_dir", "") or ""))
    except Exception:  # noqa: BLE001 - no answer is no verdict; the other rows still report
        return ""
    if found is None:
        return ""
    raw, executable = found
    if not opencode_requires_v2_upgrade(raw):
        return ""
    return (
        f"OpenCode {raw.strip() or '(unknown version)'} at {executable} is OpenCode V1, which cannot run the "
        "DefenseClaw OpenCode V2 plugin, so its tool calls run unchecked; the hooks are NOT protected"
    )


def _opencode_runtime_remediation(status: str, runtime_detail: str) -> str:
    """Next step for the OpenCode hooks row's runtime-load warning."""
    if status != "warn":
        return ""
    if "the gateway is not running" in runtime_detail:
        # Starting OpenCode cannot help until the gateway runs (GAP-1712).
        return "start the gateway with `defenseclaw-gateway start`, then rerun `defenseclaw doctor`"
    return "start OpenCode (restart it if it is open) so it loads the plugin, then rerun `defenseclaw doctor`"


# OpenCode loads every {plugin,plugins}/*.{js,ts} file of a config folder.
_OPENCODE_PLUGIN_SUFFIXES = (".js", ".ts")


def _authenticated_gateway_health(cfg) -> tuple[dict | None, str, bool]:
    """The gateway's health from its authenticated ``/status`` document.

    Returns ``(health, "", True)``, or ``(None, reason, checked)`` as
    ``_authenticated_gateway_status_document`` does.
    """
    document, problem, checked = _authenticated_gateway_status_document(cfg)
    if document is None:
        return None, problem, checked
    health = document.get("health")
    if not isinstance(health, dict):
        return None, "authenticated status health is malformed", True
    return health, "", True


#: The authenticated ``/status`` documents of the current Doctor run, by
#: config object, or None outside a run. Several rows read the document (hook
#: capacity, connector activity, Cowork, the OpenCode heartbeat); each read
#: was a trusted-listener check, a runtime binding and an HTTP probe of up to
#: 3 s, so a per-user run fetched it two or more times (GAP-0742 N4). A run
#: fetches it once, after its repairs (a repair may restart the gateway).
_status_document_run: dict[int, tuple[dict | None, str, bool]] | None = None


def _begin_status_document_run() -> None:
    """Share one authenticated /status fetch until the Doctor run ends."""

    global _status_document_run
    _status_document_run = {}


def _end_status_document_run() -> None:
    """Forget the run's /status document; every later call fetches again."""

    global _status_document_run
    _status_document_run = None


def _authenticated_gateway_status_document(cfg) -> tuple[dict | None, str, bool]:
    """The gateway's authenticated ``/status`` document, once per Doctor run.

    See ``_fetch_authenticated_gateway_status_document``.
    """
    run = _status_document_run
    if run is None:
        return _fetch_authenticated_gateway_status_document(cfg)
    key = id(cfg)
    if key not in run:
        run[key] = _fetch_authenticated_gateway_status_document(cfg)
    return run[key]


def _fetch_authenticated_gateway_status_document(cfg) -> tuple[dict | None, str, bool]:
    """The gateway's authenticated ``/status`` document.

    The document counts only when the listener is this profile's gateway
    process and the runtime it reports binds back to it, the same trust as
    ``cmd_status._fetch_runtime_bound_health``. Returns
    ``(document, "", True)``, or ``(None, reason, checked)``: ``checked`` is
    False when no gateway runs.
    """
    gateway = getattr(cfg, "gateway", None)
    try:
        api_port = int(getattr(gateway, "api_port", 0) or 0)
    except (TypeError, ValueError):
        api_port = 0
    if not 1 <= api_port <= 65_535:
        return None, "sidecar API port is unavailable", True

    token, _token_env, _token_source = _daemon_effective_gateway_token(cfg)
    if not token:
        return None, "authenticated gateway token is unavailable", True
    trust = _trusted_gateway_listener(cfg)
    if not trust.trusted and trust.code == "missing":
        return None, "the gateway is not running", False
    if not trust.trusted:
        return None, trust.detail, True

    code, body = _http_probe(
        _gateway_api_url(cfg, "/status"),
        headers={"Authorization": f"Bearer {token}"},
        timeout=3.0,
        response_limit=64 * 1024,
        allow_truncation=False,
        bypass_proxy=True,
        bound_peer=trust,
    )
    if code != 200:
        return None, ("gateway is unreachable" if code == 0 else f"authenticated status returned HTTP {code}"), True
    runtime_ok, runtime_detail = _authenticated_runtime_matches(cfg, trust.pid, body)
    if not runtime_ok:
        return None, runtime_detail, True
    try:
        document = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        document = None
    if not isinstance(document, dict):
        return None, "authenticated status health is malformed", True
    return document, "", True


def _opencode_load_heartbeat_status(cfg) -> tuple[str, str]:
    """Report whether the managed OpenCode bridge actually loaded.

    A current file digest cannot distinguish a normal OpenCode process from
    ``--pure`` or another external-plugin-disabled launch. The bridge emits a
    scoped, secret-free heartbeat from its v1.18.10-v1.18.19 config hook.
    Consume it only through the authenticated, process/profile-bound status
    document; missing or old evidence stays unverified and never guesses why
    the client did not load the plugin.
    """
    health, problem, checked = _authenticated_gateway_health(cfg)
    if health is None:
        return "warn", f"runtime load {'unverified' if checked else 'not checked'}: {problem}"

    from defenseclaw.commands.cmd_status import (
        _RUNTIME_HEALTHY_STATES,
        _fetch_health_connectors,
        _opencode_runtime_truth,
    )

    state, detail = _opencode_runtime_truth(
        _fetch_health_connectors(health=health).get("opencode"),
        gateway_started_at=health.get("started_at"),
    )
    return ("pass" if state in _RUNTIME_HEALTHY_STATES else "warn"), detail


def _windows_system_powershell() -> tuple[str, str]:
    """Resolve Windows PowerShell through the kernel's system directory.

    ``SystemRoot``/``WINDIR`` and ``PATH`` are process inputs, so they cannot
    select an executable used by Doctor's live Cursor probe. Return the
    custody-checked absolute executable and authoritative Windows directory,
    or two empty strings when that proof is unavailable.
    """
    if os.name != "nt":
        return "", ""

    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_system_directory = kernel32.GetSystemDirectoryW
    get_system_directory.argtypes = (wintypes.LPWSTR, wintypes.UINT)
    get_system_directory.restype = wintypes.UINT

    size = 32768
    buffer = ctypes.create_unicode_buffer(size)
    written = int(get_system_directory(buffer, size))
    if written <= 0 or written >= size:
        return "", ""
    system_directory = os.path.abspath(buffer.value)
    windows_directory = os.path.dirname(system_directory)
    executable = os.path.join(
        system_directory,
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    )
    if not os.path.isfile(executable):
        return "", ""

    from defenseclaw.file_permissions import (
        UnsafePathError,
        reject_reparse_path,
        windows_acl_custody_write_error,
    )

    try:
        reject_reparse_path(executable)
    except (OSError, UnsafePathError):
        return "", ""
    custody_chain = [executable]
    parent = os.path.dirname(executable)
    system_identity = os.path.normcase(os.path.normpath(system_directory))
    while True:
        custody_chain.append(parent)
        if os.path.normcase(os.path.normpath(parent)) == system_identity:
            break
        next_parent = os.path.dirname(parent)
        if not next_parent or next_parent == parent:
            return "", ""
        parent = next_parent
    for candidate in custody_chain:
        if (
            windows_acl_custody_write_error(
                candidate,
                allow_current_user=False,
            )
            is not None
        ):
            return "", ""
    return executable, windows_directory


_CURSOR_NATIVE_HOOK_TIMEOUT_SECONDS = 30.0
# Hosted Windows PowerShell cold-starts EncodedCommand plus Add-Type before
# the native 30-second hook deadline begins. The previous 20-second overhead
# lost both bounded retries on loaded runners. Keep the hook contract at 30s
# and give the host enough startup budget to finish the same probe.
_CURSOR_WINDOWS_RUNTIME_PROCESS_OVERHEAD_SECONDS = 45.0
_CURSOR_WINDOWS_RUNTIME_PROBE_TIMEOUT_SECONDS = (
    _CURSOR_NATIVE_HOOK_TIMEOUT_SECONDS + _CURSOR_WINDOWS_RUNTIME_PROCESS_OVERHEAD_SECONDS
)
_CURSOR_WINDOWS_RUNTIME_PROBE_ATTEMPTS = 2
_CURSOR_WINDOWS_PROBE_CORE_MODULES = ", ".join(
    f'"$PSHOME\\Modules\\{name}\\{name}.psd1"'
    for name in ("Microsoft.PowerShell.Management", "Microsoft.PowerShell.Utility")
)
_CURSOR_WINDOWS_RUNTIME_TREE_REAP_SECONDS = 2.0


def _run_cursor_windows_runtime_process(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout: float,
) -> subprocess.CompletedProcess:
    """Run one Cursor transport probe with bounded descendant ownership.

    Windows PowerShell starts the generated adapter, which starts the stable
    native launcher, which may in turn delegate to the installed full hook.
    ``subprocess.run`` terminates only the PowerShell process on timeout and can
    leave those descendants running with inherited stdout/stderr handles. Put
    the suspended PowerShell process in a kill-on-close Job Object before it can
    create children so a timeout is fully reaped before the caller may retry.
    """

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if os.name != "nt":
        return subprocess.run(
            argv,
            capture_output=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=timeout,
            check=False,
            creationflags=creationflags,
        )

    from defenseclaw.tui.windows_process import WindowsJob

    creationflags |= getattr(subprocess, "CREATE_SUSPENDED", 0x00000004)
    # Hold the custody-checked PowerShell image open without write or delete
    # sharing until the process exists, so it is the file that was checked.
    with pinned_executable(argv[0]) as pinned:
        process = pinned.popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=env,
            creationflags=creationflags,
        )
    job = None
    try:
        try:
            job = WindowsJob(process.pid, allow_breakaway=False)
        except BaseException:
            try:
                process.kill()
                process.wait(timeout=_CURSOR_WINDOWS_RUNTIME_TREE_REAP_SECONDS)
            except (OSError, subprocess.TimeoutExpired):
                pass
            raise

        communication: queue.Queue[tuple[str, object]] = queue.Queue(maxsize=1)

        def communicate() -> None:
            try:
                value: tuple[str, object] = ("result", process.communicate())
            except BaseException as exc:
                value = ("error", exc)
            try:
                communication.put_nowait(value)
            except queue.Full:
                pass

        # Drain both pipes while the root runs so bounded output cannot fill a
        # Windows pipe and prevent process exit. Pipe EOF is not the completion
        # boundary: a descendant can retain an inherited handle after the
        # PowerShell/adapter root has returned its authenticated response.
        communicator = threading.Thread(
            target=communicate,
            name="defenseclaw-cursor-runtime-output",
            daemon=True,
        )
        communicator.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True

        # Closing the kill-on-close job would apply the same cleanup in the
        # outer finally block, but do it synchronously here so inherited pipe
        # handles are released before collecting the bounded probe evidence.
        try:
            reaped = job.terminate_sync(timeout=_CURSOR_WINDOWS_RUNTIME_TREE_REAP_SECONDS)
        except OSError as cleanup_exc:
            if timed_out:
                raise OSError("could not terminate timed-out Cursor runtime probe tree") from cleanup_exc
            raise OSError("could not terminate completed Cursor runtime probe descendants") from cleanup_exc
        if not reaped:
            if timed_out:
                raise OSError("timed-out Cursor runtime probe tree did not terminate")
            raise OSError("completed Cursor runtime probe descendants did not terminate")

        try:
            kind, payload = communication.get(timeout=_CURSOR_WINDOWS_RUNTIME_TREE_REAP_SECONDS)
        except queue.Empty as cleanup_exc:
            if timed_out:
                raise OSError("could not reap timed-out Cursor runtime probe") from cleanup_exc
            raise OSError("could not drain completed Cursor runtime probe output") from cleanup_exc
        if kind == "error":
            if isinstance(payload, BaseException):
                raise payload
            raise OSError("Cursor runtime probe output reader failed")
        if not isinstance(payload, tuple) or len(payload) != 2:
            raise OSError("Cursor runtime probe output reader returned an invalid result")
        stdout, stderr = payload
        if timed_out:
            # A timed-out root never becomes a successful runtime proof merely
            # because cleanup recovered JSON from its output pipes.
            raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr)
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
    finally:
        if job is not None:
            job.close()


def _probe_cursor_windows_runtime(cfg, adapter_path: str) -> tuple[bool, str]:
    """Exercise Cursor's real PowerShell transport and verify gateway receipt.

    A valid fail-open response alone is insufficient: the launcher deliberately
    emits one when the gateway is unavailable. Compare the live Cursor request
    counter before/after so Doctor proves stdin -> adapter -> launcher ->
    gateway -> stdout instead of merely proving that files exist.
    """
    gateway = getattr(cfg, "gateway", None)
    try:
        api_port = int(getattr(gateway, "api_port", 0) or 0)
    except (TypeError, ValueError):
        api_port = 0
    if api_port <= 0 or api_port > 65535:
        return False, "cannot resolve the sidecar API port for a Cursor runtime probe"

    payload = json.dumps(
        {
            "hook_event_name": "sessionStart",
            # The gateway does not record this session on the agent identity
            # (doctorProbeSessionID in internal/gateway/agent_hook.go).
            "session_id": "defenseclaw-doctor-probe",
            "source": "defenseclaw-doctor",
            "workspace_roots": [],
        },
        separators=(",", ":"),
    )
    vendor_input = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".json",
            prefix="defenseclaw-cursor-doctor-",
            delete=False,
        ) as fh:
            fh.write(payload)
            vendor_input = fh.name

        # This mirrors Cursor's Windows PowerShell command-hook boundary. Paths are
        # encoded as PowerShell literals, the whole script is UTF-16LE/base64,
        # and subprocess receives an argv list (never shell=True).
        #
        # Get-Content here and the adapter's only cmdlets (Test-Path,
        # New-Object) live in the two core modules imported first by their
        # $PSHOME path. Without the import, the first auto-loaded cmdlet in a
        # fresh Windows profile makes Windows PowerShell search and analyze
        # the modules on PSModulePath before it runs. On a busy host that can
        # use the whole probe budget, and an attempt killed at its deadline
        # never saves the analysis cache, so the retry pays the same cost.
        script = (
            "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            "Import-Module -ErrorAction Stop -Name "
            f"{_CURSOR_WINDOWS_PROBE_CORE_MODULES}; "
            f"Get-Content -LiteralPath {powershell_literal(vendor_input)} -Raw | "
            f"& {{ $input | & {powershell_literal(adapter_path)} }}"
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        powershell, windows_directory = _windows_system_powershell()
        if not powershell:
            return False, "the custody-verified system PowerShell executable is unavailable"
        child_env = trusted_system_subprocess_env()
        child_env["SystemRoot"] = windows_directory
        child_env["WINDIR"] = windows_directory
        for name in ("HOME", "USERPROFILE"):
            value = os.environ.get(name)
            if value:
                child_env[name] = value
        data_dir = os.path.abspath(str(getattr(cfg, "data_dir", "") or ""))
        if data_dir:
            child_env["DEFENSECLAW_HOME"] = data_dir
            child_env["DEFENSECLAW_DATA_DIR"] = data_dir
        argv = [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            encoded,
        ]
        # The registered Cursor command contract permits 30 seconds. Doctor
        # allows the adapter's bounded five-second child-drain interval plus
        # Windows PowerShell host startup and cold Add-Type compilation on top
        # of that contract. The native hook's own 30-second deadline is not
        # extended. A contained timeout may be retried once, but the first
        # process tree is fully reaped and live sidecar state is read again
        # before a second native event is allowed to start.
        for attempt in range(_CURSOR_WINDOWS_RUNTIME_PROBE_ATTEMPTS):
            before_code, before_body = _gateway_health_probe(
                cfg,
                timeout=3.0,
                response_limit=_HEALTH_DOCUMENT_MAX_BYTES,
                allow_truncation=False,
                bypass_proxy=True,
            )
            before = _cursor_health_row(before_body) if before_code == 200 else None
            if before is None:
                return False, "sidecar /health has no live Cursor connector row"
            try:
                proc = _run_cursor_windows_runtime_process(
                    argv,
                    env=child_env,
                    timeout=_CURSOR_WINDOWS_RUNTIME_PROBE_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                if attempt + 1 < _CURSOR_WINDOWS_RUNTIME_PROBE_ATTEMPTS:
                    continue
                return False, "Cursor runtime probe timed out"
            break
    except FileNotFoundError:
        return False, "powershell.exe is unavailable for the Cursor runtime probe"
    except OSError as exc:
        return False, f"Cursor runtime probe could not start: {exc}"
    finally:
        if vendor_input:
            try:
                os.remove(vendor_input)
            except OSError:
                pass

    stdout = proc.stdout[:_HTTP_PROBE_DISPLAY_BYTES].decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    stderr = proc.stderr[:_HTTP_PROBE_DISPLAY_BYTES].decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        detail = stderr.splitlines()[0] if stderr else f"exit code {proc.returncode}"
        return False, f"configured Cursor adapter failed: {detail}"
    try:
        response = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return False, "configured Cursor adapter returned no valid JSON response"
    if not isinstance(response, dict):
        return False, "configured Cursor adapter did not return a sessionStart response object"
    unexpected_fields = sorted(set(response) - {"env", "additional_context"})
    if unexpected_fields:
        return (
            False,
            "configured Cursor adapter returned invalid sessionStart fields: "
            + ", ".join(unexpected_fields),
        )
    if "env" in response and not isinstance(response["env"], dict):
        return False, "configured Cursor adapter returned invalid sessionStart env"
    if "additional_context" in response and not isinstance(response["additional_context"], str):
        return False, "configured Cursor adapter returned invalid sessionStart additional_context"

    after_code, after_body = _gateway_health_probe(
        cfg,
        timeout=3.0,
        response_limit=_HEALTH_DOCUMENT_MAX_BYTES,
        allow_truncation=False,
        bypass_proxy=True,
    )
    after = _cursor_health_row(after_body) if after_code == 200 else None
    if after is None:
        return False, "sidecar /health lost the Cursor connector row after the probe"
    try:
        before_requests = int(before.get("requests") or 0)
        after_requests = int(after.get("requests") or 0)
        before_errors = int(before.get("errors") or 0)
        after_errors = int(after.get("errors") or 0)
    except (TypeError, ValueError):
        return False, "sidecar returned invalid Cursor counter values"
    if after_requests <= before_requests:
        return False, "adapter returned sessionStart JSON but the gateway Cursor request counter did not advance"
    if after_errors > before_errors:
        return False, "gateway Cursor error counter increased during the runtime probe"
    return True, f"live round trip OK (requests {before_requests}->{after_requests})"


def _check_cursor_configured_runtime(
    cfg,
    path: str,
    label: str,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    probe_runtime: bool = False,
) -> None:
    """Validate Cursor's persisted mode contract and optional live round trip."""
    repair = "run `defenseclaw setup cursor --yes --restart` to reconcile the managed registration"
    guardrail = getattr(cfg, "guardrail", None)
    mode_resolver = getattr(guardrail, "effective_mode", None)
    fail_resolver = getattr(guardrail, "effective_hook_fail_mode", None)
    mode = str(mode_resolver("cursor") if callable(mode_resolver) else "observe").strip().lower()
    fail_mode = str(fail_resolver("cursor") if callable(fail_resolver) else "open").strip().lower()
    mode = "action" if mode == "action" else "observe"
    # On a managed deployment outside Secure Client the Cursor registration
    # carries the administrator's fail mode (unset closed) in either
    # guardrail mode. A per-user registration has failClosed: true in both
    # modes, and its hook's outage mode follows the policy tier
    # (oss-outage-open), so no guardrail mode makes it inconsistent. Secure
    # Client keeps its observe-open, action-closed registration.
    standalone = getattr(cfg, "managed_outside_secure_client", None)
    per_user = str(getattr(cfg, "deployment_mode", "") or "").strip().lower() != "managed_enterprise"
    if callable(standalone) and standalone() is True:
        expected_fail_mode = "open" if fail_mode == "open" else "closed"
        expected_fail_closed = expected_fail_mode == "closed"
    elif per_user:
        expected_fail_mode = fail_mode
        expected_fail_closed = True
    else:
        expected_fail_mode = "closed" if mode == "action" else "open"
        expected_fail_closed = expected_fail_mode == "closed"
    hilt = None
    hilt_resolver = getattr(guardrail, "effective_hilt", None)
    if callable(hilt_resolver):
        try:
            hilt = hilt_resolver("cursor")
        except Exception:  # noqa: BLE001 - report the persisted registration independently.
            hilt = None
    hilt_enabled = getattr(hilt, "enabled", False) is True
    # Cursor has no native approval prompt, so an inherited human_approval
    # changes nothing: confirm verdicts stay attributed alerts, and the
    # Human approval row already says so, as it does for the other
    # connectors without a prompt. Only a managed deployment, whose posture
    # an administrator pins, still treats it as inconsistent.
    managed = str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise"
    if fail_mode != expected_fail_mode or (hilt_enabled and managed):
        _emit(
            "fail",
            label,
            f"inconsistent Cursor posture is persisted (mode={mode}, fail_mode={fail_mode or 'open'}, "
            f"human_approval={str(hilt_enabled).lower()}); {repair}",
            r=r,
        )
        return

    result = validate_cursor_registration(
        path,
        expected_runtime_paths=_hook_runtime_paths_from_lock(cfg, "cursor"),
        platform_name=platform_name,
        expected_fail_closed=expected_fail_closed,
    )
    if not result.ok:
        _emit("fail", label, f"{result.detail}; {repair}", r=r)
        return

    runtime_detail = ""
    if (platform_name or os.name) == "nt" and probe_runtime:
        resolved = result.runtime_path
        managed_runtime_paths = _hook_runtime_paths_from_lock(cfg, "cursor")
        if not any(paths_same(resolved, candidate) for candidate in managed_runtime_paths):
            _emit(
                "fail",
                label,
                "configured Cursor adapter is not the exact runtime recorded by "
                "DefenseClaw setup; refusing to execute it",
                r=r,
            )
            return
        if is_symlink(resolved):
            _emit("fail", label, "configured Cursor adapter is a symbolic link", r=r)
            return
        if os.name == "nt":
            from defenseclaw.file_permissions import windows_acl_write_error

            if acl_problem := windows_acl_write_error(resolved):
                _emit(
                    "fail",
                    label,
                    f"configured Cursor adapter has unsafe integrity ACLs ({acl_problem})",
                    r=r,
                )
                return
        runtime_ok, runtime_detail = _probe_cursor_windows_runtime(cfg, resolved)
        if not runtime_ok:
            _emit("fail", label, runtime_detail, r=r)
            return

    _emit(
        "pass",
        label,
        f"configured runtime={result.runtime_path}; entries={result.entry_count}; "
        f"mode={mode}; failClosed={str(expected_fail_closed).lower()}; "
        f"failure=fail-{expected_fail_mode}; enforcement="
        f"{'user-hook native deny' if mode == 'action' else 'observe-only'}; "
        "priority=Enterprise > Team > Project > User; "
        "higher-priority conflict detection=unavailable (none inferred); "
        "human-approval=unsupported"
        + (f"; {runtime_detail}" if runtime_detail else ""),
        r=r,
    )


def _hook_health_paths_from_lock(cfg, connector: str) -> list[str]:
    """Return the hook config path(s) the gateway actually wrote for
    ``connector``, read from ``hook_contract_lock.json``.

    These paths are captured from Go's ``HookConfigPathsForConnector`` /
    ``ResolvedConnectorLocations``. Hermes compares the receipt with the
    current effective config path; other callers may use a static fallback.
    """
    from defenseclaw.doctor_hooks import _InspectionError, _read_config

    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        return []
    try:
        lock = _read_config(os.path.join(data_dir, "hook_contract_lock.json"), "hook-lock")
    except _InspectionError:
        return []
    connectors = lock.get("connectors")
    entry = connectors.get(connector) if isinstance(connectors, dict) else None
    if not isinstance(entry, dict):
        return []
    locations = entry.get("locations")
    if not isinstance(locations, dict):
        return []
    paths = locations.get("hook_config_paths")
    if not isinstance(paths, list) or not all(isinstance(path, str) and path for path in paths):
        return []
    return paths


def _hook_runtime_paths_from_lock(cfg, connector: str) -> list[str]:
    """Return the installed runtime artifacts recorded for a hook connector."""
    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        return []
    try:
        with open(os.path.join(data_dir, "hook_contract_lock.json"), encoding="utf-8") as fh:
            lock = json.load(fh)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return []
    entry = (lock.get("connectors") or {}).get(connector) or {}
    locations = entry.get("locations") or {}
    if not isinstance(locations, dict):
        return []
    return [str(p) for p in (locations.get("hook_script_paths") or []) if p]


def _acl_inspection_unavailable(problem: str) -> bool:
    """Distinguish unprovable ACL inspection from a proven unsafe grant."""
    return any(
        marker in problem
        for marker in (
            "extended ACL could not be inspected",
            "extended ACL could not be interpreted",
            "cannot read Windows ACL (",
            "current user SID could not be resolved",
        )
    )




























def _windows_command_line_argv(command_line: str) -> tuple[str, ...] | None:
    """Parse one Windows process command line with CommandLineToArgvW."""
    if not command_line or len(command_line) > 64 * 1024:
        return None
    try:  # pragma: no cover - native Windows API, callers test via seams
        import ctypes
        from ctypes import wintypes

        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        command_line_to_argv = shell32.CommandLineToArgvW
        command_line_to_argv.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int))
        command_line_to_argv.restype = ctypes.POINTER(wintypes.LPWSTR)
        local_free = ctypes.WinDLL("kernel32", use_last_error=True).LocalFree
        local_free.argtypes = (ctypes.c_void_p,)
        local_free.restype = ctypes.c_void_p
        count = ctypes.c_int()
        parsed = command_line_to_argv(command_line, ctypes.byref(count))
        if not parsed:
            return None
        try:
            return tuple(str(parsed[index]) for index in range(count.value))
        finally:
            local_free(ctypes.cast(parsed, ctypes.c_void_p))
    except (AttributeError, OSError, ValueError):
        return None


_HERMES_HOST_EXECUTABLES = frozenset({"hermes", "hermes-agent"})
_HERMES_LAUNCHERS = frozenset(
    {"uv", "uvx", "pipx", "env", "poetry", "pdm", "hatch", "rye", "pixi", "conda", "mamba", "micromamba"}
)


def _hermes_argv_verdict(args, basename=os.path.basename) -> bool | None:
    """Classify one process argv: True a Hermes host, None maybe one, False not.

    Only an interpreter or launcher can run Hermes under another name. Any
    other program (an agent whose prompt mentions Hermes, an editor) is not a
    Hermes host, whatever words its arguments hold.
    """

    def name(arg: str) -> str:
        base = basename(arg).lower()
        return base[:-4] if base.endswith(".exe") else base

    if not args:
        return None
    program = name(args[0])
    if program in _HERMES_HOST_EXECUTABLES:
        return True
    if program.startswith("python"):
        return _hermes_python_argv_verdict(args, name)
    if program not in _HERMES_LAUNCHERS:
        return False
    if len(args) > 1 and name(args[1]) in _HERMES_HOST_EXECUTABLES:
        return True  # uvx hermes-agent, env hermes
    # A wrapper (uv run hermes) may be a host too: that is not proof of absence.
    if any(name(arg) in _HERMES_HOST_EXECUTABLES or arg.lower().startswith("hermes_cli") for arg in args[2:]):
        return None
    return False


def _hermes_python_argv_verdict(args, name) -> bool | None:
    """Classify ``python [options] (-m module | -c code | script) [args]``.

    Only the program Python runs decides: arguments passed to it are that
    program's own (``python -m defenseclaw.main plugin list --connector
    hermes`` is DefenseClaw's TUI refresh, not a Hermes host; GAP-1804).
    """
    interpreter = args[0].replace("\\", "/").lower()
    if "/hermes-agent/" in interpreter or "/hermes_cli/" in interpreter:
        return None  # Hermes' own environment may run a host under any name
    hermes_python = "/.hermes/tools/" in interpreter
    index = 1
    while index < len(args):
        arg = args[index]
        if arg == "--" or not arg.startswith("-") or arg == "-":
            break
        if arg.startswith("--"):
            index += 2 if arg == "--check-hash-based-pycs" else 1
            continue
        for position, flag in enumerate(arg[1:], start=1):
            if flag not in "mcWX":
                continue
            value = arg[position + 1 :]
            if not value:
                index += 1
                value = args[index] if index < len(args) else ""
            if flag == "m":
                module = value.lower()
                if module in _HERMES_HOST_EXECUTABLES or module.split(".")[0] in {"hermes_cli", "hermes_agent"}:
                    return None  # python -m hermes_cli may be a host
                return False
            if flag == "c":
                # `ps -o args` loses the shell quoting around Python's one
                # code argument. Its `-c import os, ... import hermes_bootstrap`
                # therefore arrives as several tokens here.
                code = " ".join([value, *args[index + 1 :]]).lower()
                if "hermes_bootstrap" in code or "hermes_cli" in code:
                    return True
                return None if hermes_python else False
            break  # -W / -X take one value
        index += 1
    if index < len(args) and args[index] == "--":
        index += 1
    if index >= len(args) or args[index] == "-":
        return False
    script = args[index]
    if name(script) in _HERMES_HOST_EXECUTABLES:
        return True  # a script launcher: python .../bin/hermes
    lowered = script.replace("\\", "/").lower()
    if name(script).startswith("hermes_bootstrap") and "/.hermes/tools/" in lowered:
        return True
    return None if hermes_python or "/hermes_cli/" in lowered or "/hermes-agent/" in lowered else False


def _hermes_proc_argv(pid: str, proc_root: str = "/proc") -> tuple[str, ...] | None:
    """Read the complete argv when procps splits a multiline ``-c`` value."""
    try:
        with open(f"{proc_root}/{pid}/cmdline", "rb") as stream:
            data = stream.read()
    except OSError:
        return None
    return tuple(arg.decode("utf-8", "replace") for arg in data.rstrip(b"\0").split(b"\0")) if data else None


def _hermes_host_running(found_pids: list[str] | None = None) -> bool | None:
    """Whether a Hermes host runs as this account; ``None`` when unknown.

    Hermes reads its hook registration only at startup, so doctor can not
    prove a running host loaded it. With no host running there is nothing to
    reload: the next host starts with the registration.
    """
    if os.name == "nt":
        return _hermes_host_running_windows(found_pids=found_pids)
    if not hasattr(os, "getuid"):
        return None
    try:
        proc = subprocess.run(
            ["ps", "-A", "-o", "pid=,uid=,args="],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return (
            _hermes_host_running_from_proc()
            if found_pids is None else _hermes_host_running_from_proc(found_pids=found_pids)
        )
    if proc.returncode != 0:
        # ps fails where /proc hides its system files (hidepid=2,subset=pid
        # has no /proc/stat): this account's own processes are still there
        # (GAP-0015).
        return (
            _hermes_host_running_from_proc()
            if found_pids is None else _hermes_host_running_from_proc(found_pids=found_pids)
        )
    uid = str(os.getuid())
    own = {str(os.getpid()), str(os.getppid())}
    wrapped = False
    for line in proc.stdout.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1] != uid or fields[0] in own:
            continue
        args = fields[2:]
        verdict = _hermes_argv_verdict(args)
        # ps renders embedded newlines in Python's -c argument as separate
        # output lines. Only /proc keeps the full argument and its boundaries.
        if os.path.basename(args[0]).lower().startswith("python") and ("-c" in args or "/.hermes/tools/" in args[0]):
            complete = _hermes_proc_argv(fields[0])
            if complete:
                verdict = _hermes_argv_verdict(complete)
        if verdict is True:
            if found_pids is None:
                return True
            found_pids.append(fields[0])
        if verdict is None:
            wrapped = True
    return True if found_pids else None if wrapped else False


def _hermes_host_running_from_proc(proc_root: str = "/proc", found_pids: list[str] | None = None) -> bool | None:
    """:func:`_hermes_host_running` from /proc when ps cannot list processes.

    Reads each process's real uid from ``status`` and its argv from
    ``cmdline``; only processes of this account count. A /proc that cannot be
    listed, or that does not show this process itself, leaves it unknown.
    """
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return None
    me = str(os.getpid())
    if me not in entries:
        return None
    uid = str(os.getuid())
    own = {me, str(os.getppid())}
    wrapped = False
    for pid in entries:
        if not pid.isdigit() or pid in own:
            continue
        try:
            with open(f"{proc_root}/{pid}/status", encoding="utf-8", errors="replace") as stream:
                status = stream.read()
        except OSError:
            continue
        real = next(
            (line.split()[1] for line in status.splitlines() if line.startswith("Uid:") and len(line.split()) > 1),
            None,
        )
        if real != uid:
            continue
        argv = _hermes_proc_argv(pid, proc_root)
        if not argv:
            continue
        verdict = _hermes_argv_verdict(list(argv))
        if verdict is True:
            if found_pids is None:
                return True
            found_pids.append(pid)
        if verdict is None:
            wrapped = True
    return True if found_pids else None if wrapped else False


_WINDOWS_PROCESS_LISTING_PS = (
    # USERDOMAIN reads WORKGROUP in an SSH session; the token name does not.
    "$u = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; "
    "try { $p = Get-Process -IncludeUserName -ErrorAction Stop | Where-Object { $_.UserName -eq $u } } "
    "catch { $p = Get-Process; '#all-accounts' }; "
    "$q = [char]34; $p | ForEach-Object { $q + $_.ProcessName + $q + ',' + $q + $_.Id + $q }"
)


def _windows_native_command_lines(pids: list[str]) -> tuple[dict[str, str], set[str], set[str]]:
    """Read command lines with NtQueryInformationProcess; ``(lines, denied, gone)``.

    Unlike WMI (Win32_Process, which PowerShell's CommandLine uses too), this
    works for a standard user in an SSH (network) logon, where Get-CimInstance
    answers "Access denied" (GAP-1605). ``denied`` holds the PIDs this account
    may not open at all and ``gone`` the ones that exited.
    """
    lines: dict[str, str] = {}
    denied: set[str] = set()
    gone: set[str] = set()
    try:  # pragma: no cover - native Windows API, callers test via seams
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")
        open_process = kernel32.OpenProcess
        open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        open_process.restype = wintypes.HANDLE
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)
        query = ntdll.NtQueryInformationProcess
        query.argtypes = (
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
        )
        query.restype = ctypes.c_long

        class _UnicodeString(ctypes.Structure):
            _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]

        process_query_limited_information = 0x1000
        process_command_line_information = 60
        for pid in pids:
            handle = open_process(process_query_limited_information, False, int(pid))
            if not handle:
                error = ctypes.get_last_error()
                if error == 5:  # ERROR_ACCESS_DENIED
                    denied.add(pid)
                elif error == 87:  # ERROR_INVALID_PARAMETER: no such process
                    gone.add(pid)
                continue
            try:
                needed = wintypes.ULONG(0)
                query(handle, process_command_line_information, None, 0, ctypes.byref(needed))
                if not ctypes.sizeof(_UnicodeString) <= needed.value <= 128 * 1024:
                    continue
                buffer = ctypes.create_string_buffer(needed.value)
                if query(handle, process_command_line_information, buffer, needed.value, ctypes.byref(needed)) < 0:
                    continue
                text = _UnicodeString.from_buffer(buffer)
                if text.Buffer:
                    lines[pid] = ctypes.wstring_at(text.Buffer, text.Length // 2)
            finally:
                close_handle(handle)
    except (AttributeError, OSError, ValueError):
        pass
    return lines, denied, gone


def _windows_process_command_lines(pids: list[str]) -> dict[str, str | None] | None:
    """Command lines of these PIDs as ``{pid: command line}``; None when unknown.

    A PID that is gone is left out; one whose command line cannot be read maps
    to an empty string, and one this account may not open maps to None.
    """
    import shutil

    ids = [pid for pid in pids if pid.isdigit()]
    if not ids:
        return None
    native, denied, gone = _windows_native_command_lines(ids)
    result: dict[str, str | None] = dict(native)
    result.update({pid: None for pid in denied})
    rest = [pid for pid in ids if pid not in result and pid not in gone]
    if not rest:
        return result
    shell = shutil.which("pwsh") or shutil.which("powershell")
    cim = _windows_cim_command_lines(shell, rest) if shell else None
    if cim is None:
        if not result and not gone:
            return None
        result.update({pid: "" for pid in rest})
        return result
    result.update(cim)
    return result


def _windows_cim_command_lines(shell: str, ids: list[str]) -> dict[str, str] | None:
    """Command lines of these PIDs through WMI; None when WMI is refused."""
    script = (
        f"$ids = @({','.join(ids)}); "
        "Get-CimInstance -ClassName Win32_Process | Where-Object { $ids -contains [int]$_.ProcessId } | "
        "ForEach-Object { [string]$_.ProcessId + [char]9 + ([string]$_.CommandLine -replace '[\\r\\n]', ' ') }"
    )
    try:
        proc = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if proc.returncode != 0:
        return None
    lines: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        pid, _, command_line = line.partition("\t")
        if pid.strip().isdigit():
            lines[pid.strip()] = command_line.strip()
    return lines


def _windows_process_listing_powershell() -> str | None:
    """List this account's processes as tasklist-style CSV through PowerShell.

    Falls back to every process (names only) when -IncludeUserName is refused
    and then prints a ``#all-accounts`` line first. A hermes.exe of another
    account still reads as a host, which keeps the pending-reload state rather
    than hiding one; an interpreter this account may not open is another
    account's and is left out.
    """
    import shutil

    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        return None
    try:
        proc = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_PROCESS_LISTING_PS],
            capture_output=True,
            text=True,
            # PowerShell writes the console (OEM) code page; a strict decode
            # in the ANSI one fails on some non-ASCII names (GAP-0751).
            errors="replace",
            timeout=15.0,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _hermes_host_running_windows(
    tasklist_output: str | None = None, found_pids: list[str] | None = None
) -> bool | None:
    """Windows form of :func:`_hermes_host_running` (GAP-1298).

    ``tasklist`` lists this account's processes by image name only, so a
    hermes.exe is proof of a host and anything other than an interpreter or
    launcher is not one. An interpreter or launcher is judged by its command
    line, as on Unix: DefenseClaw's own TUI is a python.exe too (GAP-1605).
    An unreadable command line leaves it unknown.
    """
    if tasklist_output is None:
        user = os.environ.get("USERNAME", "")
        if not user:
            return None
        domain = os.environ.get("USERDOMAIN", "")
        account = f"{domain}\\{user}" if domain else user
        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH", "/FI", f"USERNAME eq {account}"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.SubprocessError, OSError):
            proc = None
        if proc is not None and proc.returncode == 0 and '","' in proc.stdout:
            tasklist_output = proc.stdout
        else:
            # tasklist prints "ERROR: Access denied" for a standard user in an
            # SSH session, where USERDOMAIN also reads WORKGROUP so the filter
            # matches nothing; Get-Process works there (GAP-1298).
            tasklist_output = _windows_process_listing_powershell()
            if tasklist_output is None:
                return None
    import csv
    import ntpath

    own = {str(os.getpid()), str(os.getppid())}
    candidates: list[str] = []
    hosts: set[str] = set()
    listed = False
    all_accounts = "#all-accounts" in tasklist_output.splitlines()
    for fields in csv.reader(tasklist_output.splitlines()):
        if len(fields) < 2 or not fields[1].strip().isdigit():
            continue
        listed = True
        pid = fields[1].strip()
        if pid in own:
            continue
        program = fields[0].strip().lower().removesuffix(".exe")
        if program in _HERMES_HOST_EXECUTABLES:
            if not all_accounts:
                if found_pids is None:
                    return True
                found_pids.append(pid)
                continue
            hosts.add(pid)  # ours unless this account may not open it
            candidates.append(pid)
        elif program.startswith("python") or program in _HERMES_LAUNCHERS:
            candidates.append(pid)
    if not listed:
        return None  # tasklist printed only an "INFO: no tasks" line or nothing usable
    if not candidates:
        return bool(found_pids)
    command_lines = _windows_process_command_lines(candidates)
    if command_lines is None:
        return None
    wrapped = False
    for pid in candidates:
        if pid not in command_lines:
            continue  # exited since the listing
        if command_lines[pid] is None:
            # This account may not open it: another account's process in an
            # all-accounts listing, else one of ours running elevated.
            if not all_accounts:
                wrapped = True
            continue
        if pid in hosts:
            if found_pids is None:
                return True
            found_pids.append(pid)
            continue
        argv = _windows_command_line_argv(command_lines[pid])
        verdict = _hermes_argv_verdict(argv, ntpath.basename) if argv else None
        if verdict is True:
            if found_pids is None:
                return True
            found_pids.append(pid)
        if verdict is None:
            wrapped = True
    return True if found_pids else None if wrapped else False


def _hermes_running_host_warning() -> tuple[str, str]:
    """Describe a current registration whose running host cannot be inspected."""
    pids: list[str] = []
    _hermes_host_running(pids)
    if pids:
        names = ", ".join(dict.fromkeys(pids))
        stop = f"Stop-Process -Id {', '.join(pids)}" if os.name == "nt" else f"kill {' '.join(pids)}"
        process = f"Hermes PID(s) {names}"
        step = f"close the Hermes session or run `{stop}`, then start Hermes again"
    else:
        process = "Hermes PID unavailable"
        step = "close every running Hermes CLI/TUI/gateway/desktop/service host, then start Hermes again"
    return (
        f"{process}; loaded hooks cannot be verified; a new Hermes session loads the current hooks; live=false",
        step,
    )


def _hermes_idle_native_check(check: WindowsHookCheck, r: _DoctorResult) -> WindowsHookCheck:
    """Report an idle Hermes as healthy on Windows, as on Unix (GAP-1298).

    Hermes reads its hooks at startup, so with no Hermes host running there
    is nothing to reload. --passive does not list processes and keeps the
    pending-reload state.
    """
    if check.state != "pending-reload" or not r.list_processes:
        return check
    running = _hermes_host_running()
    if running is None:
        # The process listing can time out right after an upgrade on a busy
        # host; one retry keeps a transient probe from failing doctor (GAP-2190).
        running = _hermes_host_running()
    if running is not False:
        return check
    detail = check.detail.split("; running Hermes", 1)[0]
    return WindowsHookCheck(
        "healthy",
        f"{detail}; no Hermes host is running, so the next one starts with the DefenseClaw hooks",
        check.command,
        check.target,
        check.raw_target,
    )
















def _check_hook_health(cfg, connector: str, r: _DoctorResult) -> None:
    """Generic "is this connector's hook installed and reachable?" row.

    Covers active generic-hook connectors that previously got no Services hook
    row at all, so an operator
    could not tell from doctor whether their hooks were installed (D4).
    Hermes binds the current config path to the lock, then checks its matrix,
    approvals and sealed execution proof. Other hooks use their lock path or
    static fallback. The Connectors section checks contract/version drift.
    """
    fallback = _HOOK_HEALTH_FALLBACK.get(connector)
    if fallback is None:
        return  # not a generic-hook connector — nothing to check
    rel_candidates, markers = fallback
    label = _HOOK_HEALTH_LABELS.get(connector, f"{connector} hooks")
    home = os.path.expanduser("~")
    # Hermes must read the path the agent resolves now. A lock for a former
    # HERMES_HOME cannot prove the active registration, even if it still runs.
    locked_paths = _hook_health_paths_from_lock(cfg, connector)
    if connector == "hermes":
        try:
            current_config = hermes_config_path()
        except ValueError as exc:
            _emit(
                "fail", label, f"Hermes active config path cannot be resolved: {exc}; live=false", r=r,
                remediation="set HERMES_HOME to the home in use, then run 'defenseclaw setup hermes --yes --restart'",
            )
            return
        if locked_paths != [current_config]:
            _emit("fail", label,
                  f"Hermes lock does not bind its current effective config {current_config}; live=false", r=r,
                  remediation="run 'defenseclaw setup hermes --yes --restart' for the current HERMES_HOME")
            return
        candidates = [current_config]
    else:
        # Other connectors retain their existing lock-path and fallback rules.
        candidates = locked_paths
    if not candidates:
        if connector == "opencode":
            # The official custom config directory is also a plugin search
            # root. Match Setup/discovery instead of silently inspecting the
            # unrelated default home when the lock is unavailable.
            candidates = connector_config_files("opencode")
        elif connector == "devin":
            candidates = [devin_hook_config_path(_workspace_dir(cfg)) or devin_user_config_path()]
        else:
            candidates = [os.path.join(home, rel) for rel in rel_candidates]
    present = [p for p in candidates if os.path.isfile(p)]
    if not present:
        if connector == "hermes":
            _emit(
                "fail", label, f"Hermes active hook registration is missing at {candidates[0]}; live=false", r=r,
                remediation="run 'defenseclaw setup hermes --yes --restart' for the current HERMES_HOME",
            )
            return
        if connector == "opencode" and (unsafe := opencode_unsafe_plugin_paths(candidates)):
            # The gateway refuses to publish the plugin into a folder other
            # accounts can write, and stops; the other rows only showed the
            # gateway down.
            advice = opencode_custody_text(unsafe)
            _emit(
                "fail",
                label,
                f"{advice.named} {advice.why}, so the gateway refuses to install the "
                f"OpenCode plugin there and does not start. {advice.action[:1].upper()}{advice.action[1:]}, "
                "then `defenseclaw-gateway restart`",
                r=r,
            )
            return
        _emit("fail", label, "hook file not found: " + ", ".join(candidates), r=r)
        return
    if edited := _edited_hook_problem(cfg, connector):
        _emit("fail", label, edited, r=r, remediation=edited.repair)
        return
    for path in present:
        # The Hermes branch below parses the bounded YAML matrix directly.
        registered = connector == "hermes" or _file_references_marker(path, markers)
        if not registered and connector in ("cursor", "kiro") and locked_paths:
            from defenseclaw.hook_integrity import _registers_defenseclaw_hooks

            registered = _registers_defenseclaw_hooks(cfg, connector, Path(path), strict=False)
        if registered and (unguarded := _unguarded_tool_call_problem(cfg, connector, path)):
            _emit("fail", label, unguarded, r=r, remediation=unguarded.repair)
            return
        if registered:
            # Per-user Windows: a hook that names a launcher the agent cannot
            # start is blocked on every call, so the row cannot pass on the
            # registration alone. The launcher is looked at once and both the
            # FAIL and the unverified WARN come from that result
            # (rel-1-0-6 GAP-0810).
            launcher, unverified = _hook_launcher_report(cfg, connector)
            if launcher:
                from defenseclaw.hook_integrity import repair_command

                _emit("fail", label, launcher, r=r, remediation=repair_command(connector, launcher))
                return
            if connector == "cursor":
                _check_cursor_configured_runtime(
                    cfg,
                    path,
                    label,
                    r,
                    probe_runtime=not r.passive,
                )
            elif connector == "opencode":
                if v1 := _opencode_v1_problem(cfg):
                    _emit("fail", label, v1, r=r, remediation=_OPENCODE_V1_REMEDY)
                elif drift := _managed_plugin_drift(cfg, path):
                    _emit("fail", label, drift, r=r)
                elif unsafe := opencode_unsafe_plugin_paths([path]):
                    # The running gateway installed the plugin before another
                    # account could write there; its next start refuses to
                    # (GAP-0730), so name the fix while it still runs.
                    advice = opencode_custody_text(unsafe)
                    _emit(
                        "warn",
                        label,
                        f"plugin installed at {path}, but {advice.named} {advice.why}, "
                        "so the next gateway start refuses to load OpenCode",
                        r=r,
                        remediation=f"{advice.remedy}, then defenseclaw-gateway restart",
                    )
                else:
                    status, runtime_detail = _opencode_load_heartbeat_status(cfg)
                    if status == "warn" and "no authenticated load heartbeat" in runtime_detail:
                        # OpenCode reports the load when it starts, so a closed
                        # OpenCode is normal, not a warning (GAP-1565).
                        _emit(
                            "skip",
                            label,
                            f"plugin installed at {path} (digest current); OpenCode has not loaded it "
                            "since the gateway started, which is normal while OpenCode is closed "
                            "(no load heartbeat yet)",
                            r=r,
                        )
                    else:
                        _emit(
                            status,
                            label,
                            f"plugin installed at {path} (digest current); {runtime_detail}",
                            r=r,
                            remediation=_opencode_runtime_remediation(status, runtime_detail),
                        )
            elif connector == "hermes":
                problem = _hermes_registered_execution_problem(cfg, path)
                refused = problem == _HERMES_PROOF_NAMESPACE_REFUSED
                if problem and not refused:
                    _emit("fail", label, problem, r=r,
                          remediation="run 'defenseclaw setup hermes --yes --restart', then rerun 'defenseclaw doctor'")
                    return
                if unavailable := (problem if refused else _hermes_execution_proof_unavailable()):
                    _emit(
                        "warn",
                        label,
                        f"registered at {path}; {_HERMES_PROOF_UNAVAILABLE}: {unavailable}, so the "
                        "registered hook is read back without running it",
                        r=r,
                        remediation="enable unprivileged user namespaces (sysctl user.max_user_namespaces, "
                        "or the container seccomp profile) for the execution proof",
                    )
                    return
                if r.list_processes and _hermes_host_running() is False:
                    _emit(
                        "pass",
                        label,
                        f"registered at {path}; no Hermes host is running, so the next one "
                        "starts with the DefenseClaw hooks",
                        r=r,
                    )
                    return
                if not r.list_processes:
                    # --passive does not list processes, so an idle Hermes is
                    # unknown here, not a failure (the full doctor checks it).
                    _emit(
                        "warn",
                        label,
                        f"on-disk registration is present at {path}; running Hermes hosts are unverified "
                        "because --passive does not check processes; live=false",
                        r=r,
                        remediation=_HERMES_PASSIVE_STEP,
                    )
                    return
                host_detail, step = _hermes_running_host_warning()
                _emit("warn", label, f"on-disk registration is present at {path}; {host_detail}",
                      r=r, remediation=f"{step}; run 'defenseclaw doctor'")
            elif connector == "amp":
                _emit(
                    "pass",
                    label,
                    f"reachable at {path}; execute mode must use "
                    "`amp -x ... --plugin-ready-timeout 30` for plugin readiness "
                    "and complete lifecycle capture",
                    r=r,
                )
            elif unverified:
                from defenseclaw.hook_integrity import LAUNCHER_REINSTALL_STEP

                _emit("warn", label, f"reachable at {path}; {unverified}", r=r, remediation=LAUNCHER_REINSTALL_STEP)
            else:
                _emit("pass", label, f"reachable at {path}", r=r)
            return
    _emit(
        "fail",
        label,
        "hook file exists but does not reference DefenseClaw: " + ", ".join(present),
        r=r,
    )


def _hermes_execution_proof_unavailable() -> str:
    """Why this host cannot run the contained Hermes probe, or "" (GAP-1525).

    On Linux an account without CAP_SYS_ADMIN needs an unprivileged user
    namespace for the probe's PID namespace; ``user.max_user_namespaces=0`` (or
    ``kernel.unprivileged_userns_clone=0``) refuses it. The gateway reads the
    sealed registration back without running it there
    (hermesExecutionContainmentUnavailable), and doctor says so as a warning,
    not as a registration that is gone.
    """
    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        return ""
    for path, name in (
        ("/proc/sys/user/max_user_namespaces", "user.max_user_namespaces"),
        ("/proc/sys/kernel/unprivileged_userns_clone", "kernel.unprivileged_userns_clone"),
    ):
        try:
            with open(path, encoding="ascii") as handle:
                value = handle.read().strip()
        except OSError:
            continue
        if value == "0":
            return f"unprivileged user namespaces are disabled ({name}=0)"
    return ""


def _hermes_registered_execution_problem(cfg, config_path: str) -> str:
    """Read Hermes' active matrix and execute its sealed command as a bounded probe."""
    problem = _hermes_registration_problem(cfg, config_path)
    if problem:
        return problem
    if _hermes_execution_proof_unavailable():
        # The caller reports the unavailable proof as a warning.
        return ""
    expected = os.path.normpath(os.path.join(str(getattr(cfg, "data_dir", "") or ""), "hooks", "hermes-hook.sh"))
    probe_argv = [expected, "--defenseclaw-execution-probe"]
    if sys.platform == "darwin":
        probe_argv.append("--forkless")
    returncode, stdout = _run_hermes_execution_probe(probe_argv)
    if returncode == _HERMES_PROBE_NAMESPACE_REFUSED and _HERMES_PROBE_UNIX_CONTAINMENT == "pidns":
        # The probe never ran; the sealed registration was read back above.
        return _HERMES_PROOF_NAMESPACE_REFUSED
    if returncode is None:
        return "Hermes registered hook execution probe could not run"
    if returncode != 0 or stdout != _HERMES_EXECUTION_PROBE_RESPONSE:
        return f"Hermes registered hook execution probe failed (exit {returncode})"
    return ""


def _hermes_registration_problem(cfg, config_path: str) -> str:
    """Read Hermes' active matrix, approvals and sealed hook without running it.

    The fail-mode status uses this alone: whether the registration is this
    install's sealed hook does not depend on whether this host can run the
    contained execution probe (a Linux host without unprivileged user
    namespaces cannot). Doctor adds the probe.
    """
    from defenseclaw.doctor_hooks import _HERMES_REQUIRED_HOOKS, _InspectionError, _read_config
    from defenseclaw.hook_integrity import _locked_hook_scripts, hermes_command_written

    try:
        current_config = hermes_config_path()
    except ValueError:
        return "Hermes current effective config path cannot be resolved"
    if config_path != current_config:
        return f"Hermes config {config_path} differs from current effective config {current_config}"

    data_dir = str(getattr(cfg, "data_dir", "") or "")
    expected = os.path.normpath(os.path.join(data_dir, "hooks", "hermes-hook.sh"))
    # Setup owns a Hermes hook entry by identity (hermes_command_written), never by the file
    # name: a user hook that only shares the name hermes-hook.sh sits in another folder is
    # kept beside ours and is not judged here (GAP-0985).
    current = {expected, os.path.normpath(os.path.join(os.path.realpath(data_dir), "hooks", "hermes-hook.sh"))}
    scripts, digests = _locked_hook_scripts(cfg, "hermes")
    # The gateway seals Hermes' script beside the shared inspect-*.sh runtime
    # and _hardening.sh it sources (connector.hookRuntimeArtifactPaths), so the
    # lock lists all of them. The probe runs only the one Hermes script, which
    # must be sealed once, at this install's path (GAP-0833).
    sealed = [os.fspath(script) for script in scripts if script.name == "hermes-hook.sh"]
    if not data_dir or sealed != [expected]:
        return f"Hermes execution probe for {config_path} has no exact sealed hook script; live=false; run setup"
    digest = digests.get("hermes-hook.sh", "")
    try:
        config_stat = os.lstat(config_path)
        script_stat = os.lstat(expected)
        if not stat.S_ISREG(config_stat.st_mode) or config_stat.st_size > 2 * 1024 * 1024:
            return "Hermes active registration is not a bounded regular file"
        if not stat.S_ISREG(script_stat.st_mode) or not script_stat.st_mode & 0o111:
            return "Hermes registered hook is not a regular executable file"
        if script_stat.st_size > 4 * 1024 * 1024:
            return "Hermes registered hook exceeds the bounded script size"
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(expected, flags), "rb") as script_file:
            opened = os.fstat(script_file.fileno())
            if not os.path.samestat(script_stat, opened):
                return "Hermes registered hook changed during inspection"
            script_body = script_file.read(4 * 1024 * 1024 + 1)
            after = os.fstat(script_file.fileno())
        if len(script_body) > 4 * 1024 * 1024 or not os.path.samestat(opened, after) or opened.st_size != after.st_size:
            return "Hermes registered hook changed or exceeded the bounded script size"
        actual_digest = "sha256:" + hashlib.sha256(script_body).hexdigest()
        if not hmac.compare_digest(digest, actual_digest):
            return "Hermes registered hook has no matching sealed digest"
        document = _read_config(config_path, "hermes")
    except (OSError, UnicodeError, _InspectionError) as exc:
        return f"Hermes active registration or hook cannot be read: {type(exc).__name__}"
    hooks = document.get("hooks") if isinstance(document, dict) else None
    if not isinstance(hooks, dict):
        return "Hermes active registration has no hooks table"
    registered_commands: set[str] = set()
    # An entry is DefenseClaw's by the one identity test Setup, repair and teardown use
    # (hermes_command_written), not by a command that merely names the script: an entry Setup
    # keeps for the user is not a second DefenseClaw command here either (GAP-0873).
    current = {expected, os.path.realpath(expected)}
    for event, matcher in _HERMES_REQUIRED_HOOKS.items():
        entries = hooks.get(event)
        if not isinstance(entries, list):
            return f"Hermes active registration is missing {event}"
        owned = []
        for entry in entries:
            command = entry.get("command") if isinstance(entry, dict) else None
            if not isinstance(command, str) or not hermes_command_written(command, current):
                continue
            try:
                argv = shlex.split(command)
            except ValueError:
                argv = []
            if argv != [expected]:
                return f"Hermes {event} does not run the sealed hook command"
            owned.append(entry)
            registered_commands.add(command)
        if len(owned) != 1:
            return f"Hermes {event} has {len(owned)} registered DefenseClaw commands; expected one"
        entry = owned[0]
        if type(entry.get("timeout")) is not int or entry["timeout"] != 30:
            return f"Hermes {event} timeout differs from the registered contract"
        if entry.get("matcher") != matcher:
            return f"Hermes {event} matcher differs from the registered contract"
    for event, entries in hooks.items():
        if event not in _HERMES_REQUIRED_HOOKS and isinstance(entries, list) and any(
            isinstance(entry, dict)
            and isinstance(entry.get("command"), str)
            and hermes_command_written(entry["command"], current)
            for entry in entries
        ):
            return f"unexpected Hermes event {event} registers a DefenseClaw hook"
    if len(registered_commands) != 1:
        return "Hermes events do not use one exact approved hook command"
    command = registered_commands.pop()
    allowlist_path = os.path.join(os.path.dirname(config_path), "shell-hooks-allowlist.json")
    try:
        allowlist = _read_config(allowlist_path, "hermes-allowlist")
    except _InspectionError as exc:
        return f"Hermes hook approvals cannot be read at {allowlist_path}: {exc.detail}"
    approvals = allowlist.get("approvals")
    if not isinstance(approvals, list):
        return f"Hermes hook approvals are missing at {allowlist_path}"
    approved = {
        entry["event"] for entry in approvals
        if isinstance(entry, dict) and isinstance(entry.get("event"), str) and entry.get("command") == command
    }
    for event in _HERMES_REQUIRED_HOOKS:
        if event not in approved:
            return f"Hermes hook approval for {event} is missing at {allowlist_path}"
    return ""


def _check_amp_native_policy_surfaces(cfg, r: _DoctorResult) -> None:
    """Report Amp-native settings/guidance without taking ownership of them."""

    workspace = _workspace_dir(cfg)
    third_party_plugins = _amp_non_defenseclaw_direct_plugins(cfg)
    if third_party_plugins:
        rendered = ", ".join(third_party_plugins)
        _emit(
            "warn",
            "Amp plugin initialization",
            f"non-DefenseClaw direct TypeScript plugin(s) discovered: {rendered}. "
            "Amp executes top-level plugin code outside DefenseClaw's tool.call "
            "interception, plugin handler order is undefined, and DefenseClaw does "
            "not sandbox Amp plugin initialization. Review every direct plugin.",
            r=r,
        )

    managed = amp_managed_settings_path()
    if managed and os.path.isfile(managed):
        _emit("pass", "Amp managed settings", f"read-only enterprise policy at {managed}", r=r)

    settings = connector_policy_settings("amp", workspace_dir=workspace)
    if settings:
        keys = ", ".join(sorted(settings))
        dangerously_allow_all = settings.get("amp.dangerouslyAllowAll")
        if dangerously_allow_all is True:
            _emit(
                "warn",
                "Amp native permissions",
                f"discovered {keys}; amp.dangerouslyAllowAll=true disables Amp's legacy "
                "permission prompts, while the DefenseClaw policy plugin remains active",
                r=r,
            )
        else:
            _emit("pass", "Amp native permissions", f"discovered read-only settings: {keys}", r=r)

    guidance = [path for path in rule_paths("amp", workspace_dir=workspace) if os.path.exists(path)]
    if guidance:
        _emit(
            "pass",
            "Amp guidance / checks",
            f"{len(guidance)} read-only AGENTS.md or checks surface(s) discovered",
            r=r,
        )


def _amp_non_defenseclaw_direct_plugins(cfg) -> list[str]:
    """Return direct third-party Amp ``.ts`` files without following links."""

    try:
        roots = tuple(cfg.plugin_dirs("amp"))
    except Exception:
        return []
    first_party = os.path.normcase(
        os.path.abspath(os.path.join(amp_config_home(), "plugins", "defenseclaw.ts"))
    )
    discovered: list[str] = []
    seen: set[str] = set()
    for root in roots:
        if not isinstance(root, str) or not root or is_link_or_reparse(root):
            continue
        try:
            with os.scandir(root) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name.casefold())
        except OSError:
            continue
        for entry in entries:
            if not entry.name.casefold().endswith(".ts"):
                continue
            try:
                if (
                    entry.is_symlink()
                    or is_link_or_reparse(entry.path)
                    or not entry.is_file(follow_symlinks=False)
                ):
                    continue
            except OSError:
                continue
            normalized = os.path.normcase(os.path.abspath(entry.path))
            if normalized == first_party or normalized in seen:
                continue
            seen.add(normalized)
            discovered.append(entry.path)
    return discovered


_RECORDED_REASON_CAUSE_LIMIT = 400


def _bounded_recorded_reason(reason: object, repair: str = "") -> str:
    """The gateway's recorded reason, bounded, followed by its repair as recorded.

    The reason is bounded and folded to one line; spaces inside a line are
    kept, because the reason names folders and accounts unquoted and a run of
    spaces can be part of a name (GAP-0881). The repair arrives as fields of
    its own (``_connectors_not_started_repairs``), never found inside the
    reason, and holds paths and accounts inside quotes, where a run of spaces
    is part of the argument, so it is shown exactly.
    """
    text = single_line(reason)
    if len(text) > _RECORDED_REASON_CAUSE_LIMIT:
        text = text[:_RECORDED_REASON_CAUSE_LIMIT] + "…"
    return text + repair


def _check_connector_skipped_at_start(connector: str, live_health: dict | None, r: _DoctorResult) -> None:
    """Warn when the running gateway skipped *connector* at start.

    The gateway can skip a connector whose setup it refused while its
    old hook file still passes the hook row, so name the fix here.
    """
    from defenseclaw.commands.cmd_status import (
        _connector_recorded_cause,
        _connectors_not_started,
        _connectors_refused_by_agent_settings,
    )

    if connector not in _connectors_not_started(live_health):
        return
    if (reason := _connectors_refused_by_agent_settings(live_health).get(connector)) and reason.startswith(
        "the agent is not installed for this account"
    ):
        # Setup cannot restore an agent removed outside DefenseClaw.
        _emit(
            "warn",
            "Connector setup",
            f"{_CONNECTOR_LABELS.get(connector, connector)} was skipped when the gateway started, so it is not "
            f"enforced: {reason}",
            r=r,
        )
        return
    # The gateway recorded why it skipped the connector; quote it (bounded)
    # instead of sending the user to gateway.log (GAP-0731).
    recorded = _connector_recorded_cause(live_health, connector)
    label = _CONNECTOR_LABELS.get(connector, connector)
    _emit(
        "warn",
        "Connector setup",
        f"{label} was skipped when the gateway started, so it is not enforced: {recorded}"
        if recorded
        else f"{label} was skipped when the gateway started, so it is not enforced; gateway.log has the reason",
        r=r,
        remediation=f"defenseclaw setup {connector}",
    )


def _check_connector_hooks(cfg, connector: str, r: _DoctorResult) -> None:
    """Run the Services hook/health check matching *connector*.

    Single dispatch point so the Services section can iterate every active
    connector (multi-connector installs) instead of probing only the
    primary. Unknown connectors are skipped silently (no new failure row).
    """
    if connector == "openclaw":
        _check_openclaw_gateway(cfg, r)
    elif connector == "claudecode":
        _check_claudecode_hooks(cfg, r)
    elif connector == "codex":
        _check_codex_hooks(cfg, r)
        _check_codex_app_server_age(cfg, r)
    elif connector == "devin":
        _check_devin_hooks(cfg, r)
    elif connector == "hermes":
        _check_hermes_hooks(cfg, r)
    elif connector == "zeptoclaw":
        _check_zeptoclaw_config(cfg, r)
    elif connector == "copilot":
        _check_copilot_hooks(cfg, r)
    elif connector == "antigravity":
        _check_antigravity_hooks(cfg, r)
    elif connector == "kiro":
        _check_hook_health(cfg, connector, r)
    elif connector in _HOOK_HEALTH_FALLBACK:
        # Cursor / OpenCode use the lock-file-driven health row;
        # Windows-native connectors with richer contracts dispatch above.
        _check_hook_health(cfg, connector, r)
        if connector == "amp":
            _check_amp_native_policy_surfaces(cfg, r)


@dataclass(frozen=True)
class ConnectorSetupReadiness:
    ready: bool
    connector: str
    invariant: str
    detail: str = ""

    def __bool__(self) -> bool:
        return self.ready


# The Hermes hooks row where this host cannot run the contained execution
# proof (GAP-1525): the sealed registration is current, so it is a warning
# that the proof did not run, and setup is ready (GAP-1994).
_HERMES_PROOF_UNAVAILABLE = "execution proof unavailable"

_SETUP_READINESS_PRIMARY_LABELS = {
    "codex": "Codex hooks",
    "claudecode": "Claude Code hooks",
    "cursor": "Cursor hooks",
    "devin": "Devin hooks",
    "copilot": "Copilot hooks",
    "antigravity": "Antigravity hooks",
    "opencode": "OpenCode hooks",
    "amp": "Amp policy plugin",
    "hermes": _HERMES_HOOKS_LABEL,
    "kiro": "Kiro hooks",
}


def _setup_readiness_invariant(detail: str, *, default: str) -> str:
    lowered = detail.casefold()
    for invariant, markers in (
        ("live-runtime", ("pending-reload", "live=false", "heartbeat")),
        ("digest", ("digest", "sha-256")),
        ("executable", ("launcher", "executable", "product name")),
        ("live-runtime", ("runtime",)),
        ("location", ("path", "profile", "install-root")),
        ("contract", ("contract",)),
        ("version", ("version",)),
        ("fail-mode", ("fail-mode", "fail mode")),
    ):
        if any(marker in lowered for marker in markers):
            return invariant
    return default


def connector_setup_readiness(cfg, connector: str) -> ConnectorSetupReadiness:
    """Run the real passive Doctor path required before Setup reports ready."""

    name = normalize(connector)
    primary_label = _SETUP_READINESS_PRIMARY_LABELS.get(name)
    if primary_label is None:
        return ConnectorSetupReadiness(False, name, "roster", "unsupported readiness connector")

    from defenseclaw.fail_mode import (
        connector_fail_mode_report,
        connector_registration_lock_state,
        upstream_fail_open,
    )

    try:
        lock_mode, lock_drift = connector_registration_lock_state(cfg, name)
        fail_mode = connector_fail_mode_report(cfg, name, inspect_effective_policy=False)
    except Exception as exc:  # noqa: BLE001 - convert passive validation failure to readiness evidence.
        return ConnectorSetupReadiness(False, name, "validation", type(exc).__name__)
    if lock_drift:
        return ConnectorSetupReadiness(
            False,
            name,
            _setup_readiness_invariant(lock_drift, default="registration"),
            lock_drift,
        )

    configured_mode = str(fail_mode.get("configured") or fail_mode.get("desired") or "")
    lock_mode_target = configured_mode
    # Runtime locks are rendered from the mode-aware desired posture.  The
    # report keeps the raw legacy/global value in ``configured`` so Status can
    # explain observe-mode compatibility, but that raw value is not lock
    # authority.  Upstream fail-open connectors are the exception: their lock
    # records configured policy while the host remains effectively open.
    if not upstream_fail_open(cfg, name):
        lock_mode_target = str(fail_mode.get("desired") or configured_mode)
    if name == "cursor":
        configured_mode = _cursor_lock_fail_mode(cfg)
        lock_mode_target = configured_mode
    if lock_mode != lock_mode_target:
        effective = str(fail_mode.get("effective") or "unknown")
        return ConnectorSetupReadiness(
            False,
            name,
            "fail-mode",
            f"lock={lock_mode or 'missing'} configured={configured_mode or 'missing'} effective={effective}",
        )
    # The lock records what Setup asked for; the hook runs what was rendered
    # (the hook script, Windows .hookcfg or the plugin). A Windows .hookcfg
    # left open next to a closed lock lets calls run with the gateway down.
    from defenseclaw.fail_mode import rendered_fail_mode, report_renders_fail_mode

    rendered = rendered_fail_mode(fail_mode)
    # A current OSS OpenCode bridge asks the installed runtime config when a
    # proven outage occurs. It has no install-time outage mode to render.
    # The Doctor hook/contract checks below still validate its exact plugin
    # bytes and custody receipt before Setup can report ready.
    call_time_opencode = (
        name == "opencode"
        and str(getattr(cfg, "deployment_mode", "") or "").strip().lower()
        not in {"managed_enterprise", "secure_client"}
    )
    if report_renders_fail_mode(fail_mode) and rendered != lock_mode_target and not call_time_opencode:
        return ConnectorSetupReadiness(
            False,
            name,
            "fail-mode",
            f"rendered={rendered or 'missing'} lock={lock_mode} configured={configured_mode or 'missing'}",
        )

    result = _DoctorResult(passive=True, quiet=True)
    try:
        result.set_section("connectors")
        _check_hook_contract_lock(cfg, name, result)
        result.set_section("services")
        _check_connector_hooks(cfg, name, result)
        if name == "codex":
            _check_codex_otel_alignment(cfg, result)
    except Exception as exc:  # noqa: BLE001 - readiness must name a failed validator, not escape it.
        return ConnectorSetupReadiness(False, name, "validation", type(exc).__name__)

    required_labels = ["Hook contract", primary_label]
    if name == "codex":
        required_labels.extend(("Codex OTel environment", "Codex OTel runtime"))
    for label in required_labels:
        rows = [row for row in result.checks if row.get("label") == label]
        if not rows:
            return ConnectorSetupReadiness(False, name, "dispatch", f"Doctor emitted no {label!r} row")
        for row in rows:
            status = str(row.get("status") or "")
            detail = str(row.get("detail") or "")
            if status == "warn" and name == "hermes" and label == primary_label and _HERMES_PROOF_UNAVAILABLE in detail:
                continue
            if status != "pass":
                return ConnectorSetupReadiness(
                    False,
                    name,
                    _setup_readiness_invariant(detail, default="registration"),
                    f"{label}: {status}: {detail}",
                )
    return ConnectorSetupReadiness(
        True,
        name,
        "ready",
        f"configured={configured_mode}; effective={fail_mode.get('effective') or 'unknown'}",
    )


def _workspace_dir(cfg) -> str:
    resolver = getattr(cfg, "connector_workspace_dir", None)
    if callable(resolver):
        try:
            return resolver()
        except Exception:
            pass
    claw = getattr(cfg, "claw", None)
    raw = (getattr(claw, "workspace_dir", "") or "").strip()
    if not raw:
        return ""
    return os.path.abspath(os.path.expanduser(raw))


def _path_is_inside(path: str, parent: str) -> bool:
    if not path or not parent:
        return False
    try:
        path_abs = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
        parent_abs = os.path.realpath(os.path.abspath(os.path.expanduser(parent)))
        return os.path.commonpath([path_abs, parent_abs]) == parent_abs
    except (OSError, ValueError):
        return False


def _hook_json_references(path: str, script_name: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (json.JSONDecodeError, OSError):
        return False

    stack = [raw]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key in ("command", "bash", "cmd"):
                value = current.get(key)
                if isinstance(value, str) and ("defenseclaw" in value or script_name in value):
                    return True
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return False


def _check_antigravity_hooks(cfg, r: _DoctorResult, platform_name: str | None = None) -> None:
    """Validate Antigravity's documented global lifecycle registration."""

    if (platform_name or os.name) == "nt":
        _check_windows_native_hooks(cfg, "antigravity", "Antigravity hooks", r)
        _check_antigravity_workspace_duplicates(cfg, r)
        return

    canonical = os.path.join(connector_home("antigravity"), "hooks.json")
    if not os.path.isfile(canonical):
        _emit(
            "fail",
            "Antigravity hooks",
            f"not found at {canonical}; re-run `defenseclaw setup antigravity`",
            r=r,
        )
    elif _hook_json_references(canonical, "antigravity-hook.sh"):
        if unguarded := _unguarded_tool_call_problem(cfg, "antigravity", canonical):
            _emit("fail", "Antigravity hooks", unguarded, r=r, remediation=unguarded.repair)
        else:
            _emit_unix_event_binding(cfg, "antigravity", "Antigravity hooks", canonical, f"reachable at {canonical}", r)
    else:
        _emit(
            "fail",
            "Antigravity hooks",
            f"{canonical} exists but does not reference DefenseClaw hook script",
            r=r,
        )

    _check_antigravity_workspace_duplicates(cfg, r)


def _check_antigravity_workspace_duplicates(cfg, r: _DoctorResult) -> None:
    """Warn when the host will merge a second DefenseClaw registration."""

    workspace = _workspace_dir(cfg)
    extras = [os.path.join(workspace, ".agents", "hooks.json")] if workspace else []
    duplicates = [
        extra for extra in extras if os.path.isfile(extra) and _hook_json_references(extra, "antigravity-hook.sh")
    ]
    if duplicates:
        _emit(
            "warn",
            "Antigravity hooks",
            "DefenseClaw hook is also registered in a documented workspace "
            "hooks file and will fire twice: " + ", ".join(duplicates),
            r=r,
        )




def _check_copilot_hooks(
    cfg,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    from defenseclaw.hook_integrity import copilot_registration_switch_problem

    if (platform_name or os.name) != "nt":
        _emit_agent_hook_env_warnings(cfg, "copilot", "Copilot hook environment", r)
    workspace = _workspace_dir(cfg)
    data_dir = getattr(cfg, "data_dir", "") or ""
    if workspace and _path_is_inside(workspace, data_dir):
        _emit(
            "fail",
            "Copilot hooks",
            f"workspace_dir points inside DefenseClaw data dir ({workspace}); run setup from the target repository",
            r=r,
        )
        return
    settings = copilot_settings_resolution(workspace)
    if settings.errors:
        _emit(
            "fail",
            "Copilot hooks",
            "settings cascade cannot be verified: " + "; ".join(settings.errors),
            r=r,
        )
        return
    if settings.disable_all_hooks:
        _emit(
            "fail",
            "Copilot hooks",
            "disabled by effective operator setting disableAllHooks=true at "
            f"{settings.source}; policy was not overwritten; managed policy unverified",
            r=r,
        )
        return
    if (platform_name or os.name) == "nt":
        _check_windows_native_hooks(
            cfg,
            "copilot",
            "Copilot hooks",
            r,
            config_path=config_path,
            install_root=install_root,
            search_path=search_path,
            pathext=pathext,
        )
        return
    if edited := _edited_hook_problem(cfg, "copilot"):
        _emit("fail", "Copilot hooks", edited, r=r, remediation=edited.repair)
        return
    if workspace:
        path = os.path.join(workspace, ".github", "hooks", "defenseclaw.json")
    else:
        path = os.path.join(copilot_home(), "hooks", "defenseclaw.json")
    if not os.path.isfile(path):
        _emit("fail", "Copilot hooks", f"{path} not found", r=r)
    elif not _hook_json_references(path, "copilot-hook.sh"):
        _emit("fail", "Copilot hooks", f"{path} does not reference DefenseClaw hook script", r=r)
    elif switched_off := copilot_registration_switch_problem(path):
        _emit("fail", "Copilot hooks", switched_off, r=r, remediation=switched_off.repair)
    elif unguarded := _unguarded_tool_call_problem(cfg, "copilot", path):
        _emit("fail", "Copilot hooks", unguarded, r=r, remediation=unguarded.repair)
    else:
        _emit_unix_event_binding(
            cfg, "copilot", "Copilot hooks", path,
            f"reachable at {path}; local settings verified; managed policy unverified", r,
        )


def _emit_unix_event_binding(cfg, connector: str, label: str, path: str, healthy: str, r: _DoctorResult) -> None:
    """Pass the Linux or macOS registration only when each event runs this install's hook exactly.

    Copilot CLI and Antigravity name no event in their hook input: an entry
    bound to another event, or to none, lets a tool call run unchecked.
    """
    from defenseclaw.doctor_hooks import unix_hook_event_binding_problem
    from defenseclaw.hook_integrity import setup_command

    script = os.path.join(getattr(cfg, "data_dir", "") or "", "hooks", f"{connector}-hook.sh")
    state, problem = unix_hook_event_binding_problem(connector, path, script)
    if state:
        _emit(
            "fail",
            label,
            f"{problem}; a tool call can run unchecked",
            r=r,
            remediation=f"re-register the hooks: {setup_command(connector)} --yes",
        )
        return
    _emit("pass", label, healthy, r=r)


def _check_zeptoclaw_config(cfg, r: _DoctorResult) -> None:
    config_path = os.path.expanduser("~/.zeptoclaw/config.json")
    if not os.path.isfile(config_path):
        _emit("fail", "ZeptoClaw config", f"{config_path} not found", r=r)
        return
    try:
        with open(config_path, encoding="utf-8") as fh:
            zcfg = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        _emit("fail", "ZeptoClaw config", f"cannot read {config_path}: {exc}", r=r)
        return
    providers = zcfg.get("providers", {})
    proxy_count = 0
    for name, prov in providers.items():
        if not isinstance(prov, dict):
            continue
        api_base = prov.get("api_base", "")
        if "defenseclaw" in api_base or "/c/zeptoclaw" in api_base:
            proxy_count += 1
    if proxy_count > 0:
        _emit("pass", "ZeptoClaw config", f"{proxy_count} provider(s) routed through proxy", r=r)
    else:
        _emit("fail", "ZeptoClaw config", "no providers routed through DefenseClaw proxy", r=r)


def _check_guardrail_proxy(cfg, r: _DoctorResult) -> None:
    if not cfg.guardrail.enabled:
        _emit("skip", "Guardrail proxy", "disabled", r=r)
        return

    # With no active connector nothing routes through the proxy, so a closed
    # port is expected (GAP-2291); the Connectors row already says what to run.
    if not _doctor_active_connectors(cfg):
        _emit(
            "skip",
            "Guardrail proxy",
            "no active connector; proxy not needed - run 'defenseclaw setup <connector>'",
            r=r,
        )
        return

    closed_detail = _guardrail_proxy_intentionally_closed(cfg)
    if closed_detail:
        _emit("pass", "Guardrail proxy", closed_detail, r=r)
        return

    # An empty guardrail.model is the normal state: connectors route LLM
    # traffic through the OpenClaw fetch interceptor, an api_base rewrite or
    # a /c/<connector> base URL, never through an advertised model name.

    host = getattr(cfg.guardrail, "host", None) or "127.0.0.1"
    trust = _trusted_gateway_listener(cfg)
    if not trust.trusted:
        _emit("fail", "Guardrail proxy", f"gateway listener identity is unverified: {trust.detail}", r=r)
        return
    url = f"http://{host}:{cfg.guardrail.port}/health"
    code, detail = _http_probe(url, timeout=5.0, bypass_proxy=True, bound_peer=trust)
    if code == 200:
        _emit("pass", "Guardrail proxy", f"healthy on port {cfg.guardrail.port}", r=r)
    else:
        reason = (
            "connected proxy listener is not the verified DefenseClaw gateway process"
            if "connected gateway endpoint is not served" in detail
            else f"not responding on port {cfg.guardrail.port}"
        )
        _emit("fail", "Guardrail proxy", reason, r=r)


# ZeptoClaw rewrites api_base natively and does not run the fetch
# interceptor or publish the OpenClaw self-test document.
_PROXY_DOCTOR_CONNECTORS = frozenset({"openclaw"})
# Three 60s plugin cadences. A stopped interceptor must not keep doctor green.
_INTERCEPTION_SELF_TEST_FRESHNESS = timedelta(minutes=3)
# The plugin reports every 60 s and a restarted sidecar starts with no
# report, so a fresh sidecar gets two cadences before a missing one fails.
_INTERCEPTION_FIRST_REPORT_WINDOW = timedelta(minutes=2)


def _openclaw_plugin_host_is_loopback(host: str) -> bool:
    """Mirror the OpenClaw plugin's loopback rule (listener-proof.ts isLoopbackHost)."""
    value = str(host or "").strip().lower().strip("[]")
    if value in ("localhost", "::1"):
        return True
    parts = value.split(".")
    return len(parts) == 4 and parts[0] == "127" and all(p.isdigit() and int(p) <= 255 for p in parts[1:])


def _check_openclaw_gateway_host(cfg, r: _DoctorResult) -> None:
    """GAP-0594: the OpenClaw plugin sends its token only to a loopback
    gateway.host. With any other host every tool check is blocked and every
    model call fails, so say it here."""
    if "openclaw" not in _doctor_active_connectors(cfg) or not _connector_enabled(cfg, "openclaw"):
        return
    host = str(getattr(getattr(cfg, "gateway", None), "host", "") or "127.0.0.1")
    if _openclaw_plugin_host_is_loopback(host):
        return
    _emit(
        "fail",
        "OpenClaw gateway.host",
        f"{host} is not a loopback address: the OpenClaw plugin sends nothing to it, so tool checks "
        "are blocked and model calls fail",
        r=r,
        remediation=(
            "defenseclaw config set gateway.host 127.0.0.1, then defenseclaw-gateway restart and restart OpenClaw"
        ),
    )


def _check_openclaw_plugin_rows(cfg, r: _DoctorResult, *, live_health: dict | None = None) -> str:
    """The OpenClaw plugin rows: hook mode, remediation and install admission.

    Returns the configured hook mode.
    """
    from defenseclaw.openclaw_plugin_config import (
        configured_openclaw_hook_mode,
        openclaw_plugin_evidence,
    )

    hook_mode = configured_openclaw_hook_mode(cfg)
    if hook_mode != "proxy":
        # Proxy mode has the interception row below as its evidence.
        live_mode, live_detail, _seen = openclaw_plugin_evidence(cfg, live_health)
        if live_mode == "unverified":
            _emit("warn", "OpenClaw hook mode", live_detail, r=r)
        else:
            _emit("pass", "OpenClaw hook mode", f"{live_mode}: {live_detail}", r=r)
    from defenseclaw.openclaw_plugin_config import (
        openclaw_install_policy_recorded_state,
        openclaw_install_policy_remediation,
        openclaw_install_policy_stale_remediation,
        openclaw_install_policy_stale_version,
        openclaw_install_policy_state,
        openclaw_install_policy_wanted,
        openclaw_operator_admin_off,
    )

    if openclaw_operator_admin_off():
        _emit(
            "skip",
            "OpenClaw remediation",
            "off (no operator.admin): blocks are enforced by DefenseClaw, OpenClaw is not told to disable them",
            r=r,
        )

    policy_state = openclaw_install_policy_state(cfg)
    stale, _certain = openclaw_install_policy_stale_version(cfg) if policy_state == "ours" else ("", False)
    if stale:
        # GAP-1198: registered under a newer OpenClaw than the one installed
        # now; the gateway re-checks within 30 seconds, and this says so
        # until it has.
        _emit(
            "warn",
            "OpenClaw install admission",
            stale,
            remediation=openclaw_install_policy_stale_remediation(),
            r=r,
        )
    elif policy_state == "ours":
        _emit(
            "pass", "OpenClaw install admission", "OpenClaw asks DefenseClaw before a skill or plugin install", r=r
        )
    elif openclaw_install_policy_wanted(cfg):
        recorded = openclaw_install_policy_recorded_state(cfg)
        _emit(
            "warn",
            "OpenClaw install admission",
            "connectors.openclaw.install_policy is on, but OpenClaw does not ask DefenseClaw before installs"
            + (" (another security.installPolicy is configured)" if policy_state == "operator" else "")
            + (f"; {recorded}" if recorded.startswith("not registered:") else ""),
            remediation=openclaw_install_policy_remediation(policy_state, recorded=recorded),
            r=r,
        )
    return hook_mode


def _check_proxy_interception(cfg, r: _DoctorResult, *, live_health: dict | None = None) -> None:
    """Fail closed when a proxy connector's :4000 listener is unused.

    Liveness on ``/health`` only proves the port is open. OpenClaw
    2026.6.x can talk to a provider without hopping the interceptor, so doctor
    reads the sidecar's additive ``interception`` document (plugin self-test
    plus last ``X-DC-Target-URL`` hop).
    """
    if not cfg.guardrail.enabled:
        return
    connectors = [
        c
        for c in _doctor_active_connectors(cfg)
        if c in _PROXY_DOCTOR_CONNECTORS and _connector_enabled(cfg, c)
    ]
    if not connectors:
        return
    # The OpenClaw plugin rows (hook mode, remediation, install admission)
    # are not about the proxy port: native OpenClaw (Windows) closes it on
    # purpose, and doctor skipped them there (GAP-1139).
    hook_mode = _check_openclaw_plugin_rows(cfg, r, live_health=live_health) if "openclaw" in connectors else ""
    if _guardrail_proxy_intentionally_closed(cfg):
        return

    label = "OpenClaw interception" if connectors == ["openclaw"] else "Proxy interception"
    if "openclaw" in connectors:
        from defenseclaw.openclaw_plugin_config import (
            configured_openclaw_plugin_config_issue,
            openclaw_plugin_config_unreadable,
        )

        if hook_mode == "native" and connectors == ["openclaw"]:
            # No guardrail proxy carries OpenClaw traffic in native mode, so
            # there is no proxy hop to prove; the plugin hooks guard it.
            return

        if issue := configured_openclaw_plugin_config_issue(cfg):
            _emit(
                "fail", label, issue,
                remediation=(
                    "fix the syntax error in openclaw.json at the position above (OpenClaw reads JSON5), "
                    "then rerun doctor"
                    if openclaw_plugin_config_unreadable(issue)
                    else "run `defenseclaw setup openclaw` to migrate the plugin config, then rerun doctor"
                ),
                r=r,
            )
            return
    info = live_health.get("interception") if isinstance(live_health, dict) else None
    uptime_ms = live_health.get("uptime_ms") if isinstance(live_health, dict) else None
    if (
        not isinstance(info, dict)
        and "openclaw" in connectors
        and any(c["status"] == "fail" and c["label"].startswith("OpenClaw gateway") for c in r.checks)
    ):
        # GAP-2506: the plugin runs inside the OpenClaw gateway, so it cannot
        # report while that gateway is unreachable; rerunning doctor won't help.
        _emit(
            "fail",
            label,
            "no interception self-test: the OpenClaw gateway is not reachable (see the OpenClaw gateway row)",
            remediation="start or fix the OpenClaw gateway first, then rerun doctor",
            r=r,
        )
        return
    if (
        not isinstance(info, dict)
        and isinstance(uptime_ms, int)
        and 0 <= uptime_ms < _INTERCEPTION_FIRST_REPORT_WINDOW.total_seconds() * 1000
    ):
        # GAP-2487: the sidecar just (re)started and the plugin has not
        # reported yet; it does so within a minute without an OpenClaw restart.
        _emit(
            "warn",
            label,
            f"the DefenseClaw gateway started {uptime_ms // 1000} s ago; waiting for the OpenClaw plugin "
            "to report its interception self-test (it reports every 60 s)",
            remediation="rerun doctor in a minute",
            r=r,
        )
        return
    if not isinstance(info, dict):
        _emit(
            "fail",
            label,
            "guardrail proxy is up but the sidecar has not reported an interceptor self-test",
            remediation=(
                "restart the OpenClaw gateway so the DefenseClaw plugin can publish "
                "its interception self-test, then rerun doctor"
            ),
            r=r,
        )
        return
    if info.get("verified") is True and _interception_self_test_is_fresh(info):
        level, missed = _model_call_missed_the_proxy(info)
        if missed:
            _emit(
                level,
                label,
                f"the plugin self-test passed, but {missed} - possible bypass",
                remediation=(
                    "restart the OpenClaw gateway so the DefenseClaw plugin reloads, then rerun doctor; if "
                    "this returns, look for '[defenseclaw] intercept via=' lines in the OpenClaw gateway log "
                    "(the counts start again when the DefenseClaw gateway restarts)"
                ),
                r=r,
            )
            return
        detail = "plugin self-test rewrote an LLM URL onto the local guardrail proxy"
        last_traffic = info.get("last_agent_traffic_at")
        if isinstance(last_traffic, str) and last_traffic.strip():
            detail += f"; agent traffic has reached :{cfg.guardrail.port}"
        _emit("pass", label, detail, r=r)
        return
    if info.get("verified") is True:
        _emit(
            "fail",
            label,
            "guardrail proxy is up but the interceptor self-test is stale — possible bypass",
            remediation=(
                "restart the OpenClaw gateway so the DefenseClaw plugin can publish "
                "a fresh interception self-test, then rerun doctor"
            ),
            r=r,
        )
        return
    _emit(
        "fail",
        label,
        "guardrail proxy is up but OpenClaw agent traffic is not being intercepted — possible bypass",
        remediation=(
            "inspect gateway.log for '[defenseclaw] interceptor layers' and "
            "'interception self-test', confirm the DefenseClaw plugin is enabled, "
            "then rerun doctor"
        ),
        r=r,
    )


def _interception_time(info: dict, key: str) -> datetime | None:
    raw = info.get(key)
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _interception_self_test_is_fresh(info: dict) -> bool:
    verified_at = _interception_time(info, "last_verified_at")
    return verified_at is not None and datetime.now(timezone.utc) - verified_at <= _INTERCEPTION_SELF_TEST_FRESHNESS


def _interception_count(info: dict, key: str) -> int:
    raw = info.get(key)
    return raw if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0 else 0


def _model_call_missed_the_proxy(info: dict) -> tuple[str, str]:
    """Return (level, detail) when OpenClaw completed model calls that never
    reached the proxy, or ("", "").

    The plugin self-test proves the patched transports work, not that the
    application sends its model calls through them (GAP-0190). The gateway
    pairs every completed model call with an agent proxy hop of its own, so
    recent proxied traffic never vouches for a later call (GAP-0836). It
    fails while the latest such call is newer than the latest proxied one.
    """
    calls = _interception_count(info, "agent_model_calls")
    missed = calls - _interception_count(info, "agent_model_calls_proxied")
    if missed <= 0:
        return "", ""
    last_missed = _interception_time(info, "last_unproxied_model_call_at")
    last_proxied = _interception_time(info, "last_proxied_model_call_at")
    detail = (
        f"{missed} of {calls} OpenClaw model calls since the DefenseClaw gateway started did not go "
        "through the guardrail proxy"
    )
    if last_missed is not None:
        detail += f" (latest at {last_missed:%H:%M:%S}Z)"
    if last_missed is not None and last_proxied is not None and last_proxied > last_missed:
        return "warn", detail + "; the calls after it did"
    return "fail", detail


def agent_identity_ledger_failure(health: dict | None) -> str:
    """The gateway's report that agent identities are not saved, in plain words, or "" (GAP-0393)."""
    ledger = health.get("agent_identities") if isinstance(health, dict) else None
    if not isinstance(ledger, dict) or ledger.get("persisted") is not False:
        return ""
    reason = str(ledger.get("error") or "").strip()[:200]
    detail = "not saved to inventory.db" + (f" ({reason})" if reason else "")
    return detail + ": session counts and first-seen times reset at the next gateway restart"


def _check_agent_identity_ledger(health: dict | None, r: _DoctorResult) -> None:
    detail = agent_identity_ledger_failure(health)
    if detail:
        _emit(
            "warn",
            "Agent identity ledger",
            detail,
            r=r,
            remediation=(
                "make inventory.db in the data directory writable and free disk space; "
                "the gateway saves the identities it holds on its next write, without a restart"
            ),
        )


def _check_routing_aliases(cfg, r: _DoctorResult) -> None:
    """A routed alias whose calls failed before their first byte and were served
    by the original model instead: one WARN row per alias. Routing looks healthy
    while a dead endpoint sends everything to the original model
    (rel-1-0-10:GAP-1099, GAP-1101)."""
    routing = getattr(cfg, "routing", None)
    if routing is None or not bool(getattr(routing, "enabled", False)):
        return
    from defenseclaw.commands.cmd_routing import doctor_alias_rows

    for status, detail in doctor_alias_rows(cfg):
        _emit(
            status,
            "Routed alias",
            detail,
            remediation="fix or remove the alias: defenseclaw routing models list; routing models remove NAME",
            r=r,
        )


def _check_routing_policy(r: _DoctorResult) -> None:
    """routing.admin rules and budgets that do less than they look (defenseclaw routing rules list)."""
    from defenseclaw.commands.cmd_routing import doctor_rows

    for status, detail in doctor_rows():
        remediation = "see defenseclaw routing rules list" if status == "warn" else ""
        _emit(status, "Routing policy", detail, remediation=remediation, r=r)


def _check_routing_budget_keys(cfg, r: _DoctorResult) -> None:
    """Actor and batch budgets whose retired keys pile up (GAP-0848): the
    gateway's budget view, read with the administrator's token, names the
    keys waiting to be stored; warn from half the bound."""
    from defenseclaw.commands.cmd_routing import retired_key_rows

    admin = getattr(getattr(cfg, "routing", None), "admin", None)
    budgets = admin.get("budgets") if isinstance(admin, dict) else getattr(admin, "budgets", None)
    scopes = {str(b.get("scope") if isinstance(b, dict) else getattr(b, "scope", "")) for b in budgets or []}
    if not scopes & {"actor", "batch"} or r.gateway_down:
        return
    try:
        token = cfg.gateway.resolved_token()
        if not token:
            return
        from defenseclaw.gateway import OrchestratorClient

        client = OrchestratorClient(host=_gateway_api_host(cfg), port=int(cfg.gateway.api_port), timeout=3, token=token)
        try:
            answer = client.routing_request("GET", "/api/v1/routing/budgets")
        finally:
            client.close()
    except Exception:  # noqa: BLE001 - no token, no gateway, a refusal: the budget list says why
        return
    for status, detail in retired_key_rows((answer or {}).get("budgets") if isinstance(answer, dict) else None):
        remedy = "defenseclaw routing budgets list; check the budget store or leader"
        _emit(status, "Routing budget keys", detail, remediation=remedy, r=r)


def routing_sensitive_row(cfg) -> tuple[str, str, str] | None:
    """The routing.sensitive row (GAP-0003): what keeps sensitive prompts
    local, and how to add the decision-model check. None when routing or
    routing.sensitive is off."""
    routing = getattr(cfg, "routing", None)
    if routing is None or not bool(getattr(routing, "enabled", False)):
        return None
    sens = getattr(routing, "sensitive", None) or {}
    if not isinstance(sens, dict) or not sens.get("aliases"):
        return None
    floor = []
    if sens.get("severity_at_least"):
        floor.append(f"guardrail severity {str(sens['severity_at_least']).upper()}+")
    if sens.get("signals"):
        floor.append(f"{len(sens['signals'])} signal(s)")
    floor_text = " and ".join(floor) or "no regex floor"
    check = str(sens.get("check") or "off").strip().lower()
    if check == "off":
        return (
            "info",
            f"{floor_text}; decision-model check off (regex and keywords miss personal data written in prose)",
            "to also ask the decision model: defenseclaw config set routing.sensitive.check auto "
            "(needs decision_model or a judge; adds about 0.4 s per routed request)",
        )
    dm = getattr(cfg, "decision_model", None)
    has_dm = bool(getattr(dm, "enabled", False)) and bool(str(getattr(dm, "base_url", "") or "").strip())
    s1 = getattr(routing, "systemone", None) or {}
    if str(getattr(routing, "classifier", "") or "").strip().lower() == "systemone" and isinstance(s1, dict):
        has_dm = has_dm or bool(str(s1.get("base_url") or "").strip())
    judge = getattr(getattr(cfg, "guardrail", None), "judge", None)
    has_judge = bool(getattr(judge, "enabled", False))
    if check == "auto":
        source = "the decision model" if has_dm else ("the guardrail judge" if has_judge else "")
    else:
        source = {
            "decision_model": "the decision model" if has_dm else "",
            "judge": "the guardrail judge" if has_judge else "",
        }.get(check, "")
    if not source:
        return (
            "warn",
            f"{floor_text}; routing.sensitive.check is {check} but no model answers it: regex-only",
            "set up the decision model (defenseclaw setup decision-model) or the guardrail judge, "
            "or set routing.sensitive.check off",
        )
    unavailable = str(sens.get("on_unavailable") or "local").strip().lower()
    return (
        "pass",
        f"{floor_text}; sensitive-data check by {source} (the newest turns go to it on every routed request), "
        f"unavailable -> {unavailable}",
        "",
    )


def _check_routing_sensitive(cfg, r: _DoctorResult) -> None:
    row = routing_sensitive_row(cfg)
    if row is not None:
        status, detail, remediation = row
        _emit(status, "Routing sensitive data", detail, remediation=remediation, r=r)


def _check_routing_tokenomics(cfg, r: _DoctorResult) -> None:
    """Routing or a budget is on while tokenomics is off (GAP-0932): the dashboard
    panels and budgets stay empty. It stays off by default; say how to turn it on."""
    from defenseclaw.routing_tokenomics import note_from_cfg

    note = note_from_cfg(cfg)
    if note:
        _emit(
            "warn" if note.budgets else "info",
            "Routing tokenomics",
            note.detail,
            remediation=note.remedy,
            r=r,
        )


def _check_routing_managed_key_env(cfg, r: _DoctorResult) -> None:
    """Warn about routed models a managed host keys by api_key_env.

    1.0.9 and 1.0.8 managed configs name routed keys by api_key_env; 1.0.10
    keeps them working (the gateway service environment or its .env), and
    asks for a protected credential instead (S1 lead item 1).
    """
    if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() != "managed_enterprise":
        return
    enterprise = getattr(cfg, "enterprise", None)
    if str(getattr(enterprise, "profile", "") or "").strip().lower() == "secure_client":
        return
    routing = getattr(cfg, "routing", None)
    if routing is None or not bool(getattr(routing, "enabled", False)):
        return
    models = getattr(routing, "models", []) or []
    legacy = [
        str(m.get("name") or i)
        for i, m in enumerate(models)
        if isinstance(m, dict)
        and str(m.get("api_key_env") or "").strip()
        and not str(m.get("credential") or "").strip()
    ]
    if not legacy:
        return
    names = ", ".join(legacy[:8])
    _emit(
        "warn",
        "Routing model keys",
        f"{len(legacy)} routed model(s) read their key from the gateway service environment: {names}",
        remediation=(
            "store each key with defenseclaw-gateway enterprise secret set --name <name> --from-stdin "
            "and name it in routing.models[].credential in the admin config"
        ),
        r=r,
    )


def _systemone_endpoint(routing, cfg) -> str:
    """The endpoint routing.classifier systemone calls: its own base_url, or
    the decision model when routing.systemone.use_decision_model is on (the
    default)."""
    own = getattr(routing, "systemone", None) or {}
    own = own if isinstance(own, dict) else {}
    if own.get("use_decision_model", True) is False:
        return str(own.get("base_url") or "").strip()
    return str(getattr(getattr(cfg, "decision_model", None), "base_url", "") or "").strip()


def _systemone_categories(routing) -> dict:
    """routing.categories (category -> alias), {} when unset or malformed."""
    categories = getattr(routing, "categories", None)
    return categories if isinstance(categories, dict) else {}


def _endpoint_origin(url: str) -> str:
    """scheme://host[:port] of url: no path, query or credentials in a row."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}" if parts.scheme and host else "the configured endpoint"


def _check_systemone_reachable(routing, cfg, r: _DoctorResult) -> None:
    """One real request to the System One endpoint (any HTTP answer means it
    is up; the classifier has its own breaker, so a healthy gateway can still
    be routing on the rules fallback: GAP-0591)."""
    if not _systemone_categories(routing):
        # System One picks one of routing.categories; without them the gateway
        # never asks it, so every request falls back with reason
        # configuration_failure whether or not the endpoint is up (GAP-0591).
        _emit(
            "fail",
            "System One classifier",
            "routing.categories is empty, so System One has nothing to choose from: every request takes "
            "on_classifier_error (reason configuration_failure)",
            remediation=(
                "add categories with defenseclaw routing setup --classifier systemone --route coding=<alias> "
                "(or set routing.categories), or use defenseclaw routing setup --classifier rules"
            ),
            r=r,
        )
        return
    endpoint = _systemone_endpoint(routing, cfg)
    if not endpoint:
        _emit(
            "warn",
            "System One classifier",
            "no endpoint: every request takes the classifier-failure path",
            remediation=(
                "set decision_model.base_url and decision_model.model, or set "
                "routing.systemone.use_decision_model false with routing.systemone.base_url and model"
            ),
            r=r,
        )
        return
    code, _detail = _http_probe(endpoint, timeout=2.0)
    mode = getattr(routing, 'on_classifier_error', '') or 'original'
    origin = _endpoint_origin(endpoint)
    if code > 0:
        _emit("pass", "System One classifier", f"{origin} answers (HTTP {code})", r=r)
        return
    _emit(
        "fail",
        "System One classifier",
        f"{origin} is not reachable: routing uses on_classifier_error ({mode}) for every request",
        remediation=(
            "start the System One endpoint, or check its URL with defenseclaw setup decision-model --ping; "
            "routing.on_classifier_error rules keeps keyword routing while it is down"
        ),
        r=r,
    )


def _check_inprocess_routing(routing, classifier: str, models: list, r: _DoctorResult, cfg=None) -> None:
    """The rules and systemone classifiers run inside the gateway: there is no
    container or router endpoint to probe (GAP-0567). A rules classifier with
    no routing.decisions sends every request to default_alias (GAP-0565)."""
    default = str(getattr(routing, "default_alias", "") or "")
    label = "rules classifier, in process" if classifier == "rules" else f"{classifier} classifier"
    detail = f"{label}; {len(models)} model(s)" + (f"; default {default}" if default else "")
    decisions = getattr(routing, "decisions", []) or []
    if classifier == "rules" and not decisions:
        first = default or (str(models[0].get("name") or "") if models and isinstance(models[0], dict) else "")
        first = first or "the default model"
        _emit(
            "warn",
            "Semantic routing",
            f"{detail}; no route rules (routing.decisions is empty), so every request goes to "
            f"{first}",
            remediation=(
                "add rules: defenseclaw routing setup --route coding=ALIAS (and reasoning, summarize), "
                "or write routing.signals and routing.decisions in config.yaml"
            ),
            r=r,
        )
        return
    _emit("pass", "Semantic routing", detail, r=r)
    if classifier == "systemone":
        _check_systemone_reachable(routing, cfg, r)


def _check_semantic_routing(cfg, r: _DoctorResult, *, live_health: dict | None = None) -> None:
    routing = getattr(cfg, "routing", None)
    if routing is None or not bool(getattr(routing, "enabled", False)):
        _emit("skip", "Semantic routing", "disabled", r=r)
        return

    from defenseclaw.commands.cmd_routing import DEFAULT_CLASSIFIER, routing_classifier  # noqa: PLC0415

    classifier = routing_classifier(routing)
    remote = getattr(routing, "remote", {}) or {}
    remote_endpoint = str(remote.get("endpoint") or "").strip() if isinstance(remote, dict) else ""
    port = int(getattr(routing, "port", 0) or 8080)
    endpoint = remote_endpoint or f"http://127.0.0.1:{port}"
    models = getattr(routing, "models", []) or []
    if classifier != DEFAULT_CLASSIFIER:
        _check_inprocess_routing(routing, classifier, models, r, cfg)
        return
    mode = "remote" if remote_endpoint else "managed Docker"

    live = live_health.get("routing") if isinstance(live_health, dict) else None
    if isinstance(live, dict):
        state = str(live.get("state") or "").strip().lower()
        last_error = str(live.get("last_error") or "").strip()
        if state == "running":
            _emit("pass", "Semantic routing", f"{mode}; healthy; {len(models)} model(s)", r=r)
            return
        if state == "error":
            detail = f"{mode}; gateway reports router error"
            if last_error:
                detail += f": {last_error[:256]}"
            _emit(
                "fail",
                "Semantic routing",
                detail,
                remediation=(
                    "run 'defenseclaw setup routing --status', inspect the labeled Docker container, "
                    "then restart the gateway"
                ),
                r=r,
            )
            return
        if state in {"starting", "reconnecting"}:
            _emit("warn", "Semantic routing", f"{mode}; runtime state is {state}", r=r)
            return
        if state == "disabled":
            _emit(
                "fail",
                "Semantic routing",
                "configured enabled but the gateway runtime reports disabled",
                remediation="restart the gateway and inspect routing startup diagnostics",
                r=r,
            )
            return

    code, _ = _http_probe(endpoint.rstrip("/") + "/health", timeout=2.0)
    if code == 200:
        _emit("pass", "Semantic routing", f"{mode}; classifier healthy; {len(models)} model(s)", r=r)
    else:
        _emit(
            "fail",
            "Semantic routing",
            f"{mode}; classifier is not responding at its configured health endpoint",
            remediation="run 'defenseclaw setup routing --status' and restart the gateway",
            r=r,
        )


def _administrator_health(cfg, r: _DoctorResult, live_health: dict | None) -> dict | None:
    """live_health as an administrator reads it: the AUTHENTICATED /health.

    Only the verified gateway of this account is asked: a foreground gateway, a
    port another process holds and an unverified listener keep the public body
    (their own state rows say why)."""
    if r.gateway_down in {"foreground", "foreign"}:
        return live_health
    if r.sidecar_unverified and r.gateway_down != "stopped":
        return live_health
    return _administrator_route_only_health(cfg, live_health)


def _administrator_route_only_health(cfg, live_health: dict | None) -> dict | None:
    """live_health with the routing subsystem of the AUTHENTICATED /health.

    On a managed (standalone) host the unauthenticated /health gives an ordinary
    account closed codes and a closed start error, so a doctor run by an
    administrator would read "run doctor as an administrator" back to itself
    (GAP-0989, GAP-1008). With the gateway token, which only an administrator can
    read, the gateway answers the full rows (the rule, the model and the
    credential to store) and the real routing state and start error. The token
    is never printed. When it cannot be read, or the call fails, the public body
    stays, so the answer is the one an ordinary account gets (its text points to
    the administrator's own commands), never a better one.
    """
    from defenseclaw.commands.cmd_status import _enterprise_profile

    routing = live_health.get("routing") if isinstance(live_health, dict) else None
    if not isinstance(routing, dict):
        return live_health
    details = routing.get("details")
    has_rows = isinstance(details, dict) and isinstance(details.get("route_only"), list)
    if not has_rows and str(routing.get("state") or "").strip().lower() != "error":
        return live_health
    if _enterprise_profile(cfg) != "standalone":
        return live_health
    try:
        token = cfg.gateway.resolved_token()
        if not token:
            return live_health
        from defenseclaw.gateway import OrchestratorClient

        full = OrchestratorClient(
            host=_gateway_api_host(cfg), port=int(cfg.gateway.api_port), timeout=3, token=token
        ).health()
    except Exception:  # noqa: BLE001 - no token, no gateway, a refusal: keep the public body
        return live_health
    full_routing = full.get("routing") if isinstance(full, dict) else None
    if not isinstance(full_routing, dict):
        return live_health
    merged = dict(live_health)
    merged["routing"] = dict(routing)
    for key in ("state", "last_error"):
        if isinstance(full_routing.get(key), str):
            merged["routing"][key] = full_routing[key]
    rows = (full_routing.get("details") or {}).get("route_only")
    if isinstance(rows, list):
        merged["routing"]["details"] = {**(details if isinstance(details, dict) else {}), "route_only": rows}
    return merged


def _check_route_only(cfg, r: _DoctorResult, *, live_health: dict | None = None) -> None:
    """Route-only rows per connector (S1 DESIGN 7.2, 7.4, 17.1): readiness the
    gateway reports in /health (custody without a gateway key fails), the
    agent config, gateway Bedrock signing, a held API port, a shared Mac.

    Live readiness is read only from this account's verified gateway: a
    foreground gateway, a port another process holds and an unverified
    listener each get their own state row (REVIEW-code-doctor P2-2)."""
    from defenseclaw import doctor_route_only as dro
    from defenseclaw.commands.cmd_status import _enterprise_profile

    gateway = ""
    if r.gateway_down == "foreground":
        gateway = dro.GATEWAY_FOREGROUND
    elif r.gateway_down == "foreign":
        gateway = dro.GATEWAY_FOREIGN
    elif r.sidecar_unverified and r.gateway_down != "stopped":
        gateway = dro.GATEWAY_UNVERIFIED
    holder = r.gateway_holder if gateway == dro.GATEWAY_FOREIGN else ""
    try:
        rows = dro.route_only_rows(
            cfg,
            live_health,
            profile=_enterprise_profile(cfg),
            gateway=gateway,
            holder="" if holder == ROOT_GATEWAY_REASON else holder,
            holder_fix=_foreign_gateway_port_remediation(cfg, holder=holder) if gateway == dro.GATEWAY_FOREIGN else "",
        )
    except Exception as exc:  # a broken agent file must not stop doctor
        _emit("warn", "Route-only", f"could not check route-only: {single_line(str(exc))[:200]}", r=r)
        return
    for row in rows:
        _emit(row.tag, row.label, row.detail, r=r, remediation=row.fix)


# Connectors that enforce in-process via an agent-native lifecycle surface
# (hook bus or a native policy API) and talk directly to their
# upstream provider. They do NOT bind the guardrail proxy listener on port
# 4000. Proxy connectors (openclaw, zeptoclaw) are deliberately absent.
_HOOK_ENFORCED_CONNECTORS = frozenset(
    {
        "codex",
        "claudecode",
        "hermes",
        "cursor",
        "devin",
        "copilot",
        "antigravity",
        "opencode",
        "amp",
        "kiro",
    }
)


def _openclaw_runs_native_hooks(cfg) -> bool:
    """Whether the OpenClaw plugin runs in native hook mode (Windows, no proxy)."""
    from defenseclaw.openclaw_plugin_config import configured_openclaw_hook_mode
    from defenseclaw.platform_support import uses_guardrail_proxy

    return not uses_guardrail_proxy("openclaw") or configured_openclaw_hook_mode(cfg) == "native"


def _guardrail_proxy_intentionally_closed(cfg) -> str:
    """Return a detail string when the proxy port is expected to be closed.

    Hook/policy-enforced connectors feed DefenseClaw through the agent's
    native lifecycle surface
    while the agent talks directly to its upstream provider. Port
    4000 is deliberately unbound in that topology, so doctor must
    not report a hard proxy failure. Action mode IS supported on
    this surface — enforcement happens via the PreToolUse deny
    verdict, not the proxy.

    Evaluated over the FULL active set, not just the primary connector
    (D6): the port is only "intentionally closed" when EVERY active
    connector is hook-enforced. If ANY active connector is a proxy type
    (openclaw/zeptoclaw) — or an unknown connector that may bind the
    listener — this returns ``""`` so :func:`_check_guardrail_proxy` runs
    the real ``/health`` probe. Previously the singular primary
    decided this alone, so a hook-enforced primary masked a proxy peer that
    genuinely needed port 4000 up and the probe was wrongly skipped.
    """
    gc = cfg.guardrail
    connectors = _doctor_active_connectors(cfg)
    if not connectors:
        return ""
    native_openclaw = "openclaw" in connectors and _openclaw_runs_native_hooks(cfg)
    if any(c not in _HOOK_ENFORCED_CONNECTORS and not (c == "openclaw" and native_openclaw) for c in connectors):
        return ""
    modes = {c: _doctor_effective_guardrail_mode(gc, c) for c in sorted(connectors)}
    if native_openclaw:
        # Native Windows OpenClaw: the plugin hooks guard it and DefenseClaw
        # hosts no guardrail proxy there.
        parts = [
            f"{c} (mode={mode} via native plugin hooks)" if c == "openclaw" else f"{c} (mode={mode})"
            for c, mode in modes.items()
        ]
        return "plugin-enforced for " + ", ".join(parts) + " — no guardrail proxy in native hook mode"
    # Preserve the exact single-connector wording; aggregate (sorted, stable)
    # for a multi-connector all-hook-enforced fan-out.
    label = connectors[0] if len(connectors) == 1 else ", ".join(sorted(connectors))
    if len(connectors) == 1:
        mode = modes.get(connectors[0], "observe")
        if connectors[0] == "amp":
            if mode == "action":
                return (
                    "plugin-enforced for amp (mode=action via synchronous tool.call/tool.result) "
                    "— proxy port intentionally closed"
                )
            return "plugin-driven for amp (mode=observe) — proxy port intentionally closed"
        if mode == "action":
            return f"hook-enforced for {label} (mode=action via PreToolUse deny) — proxy port intentionally closed"
        return f"hook-driven for {label} (mode=observe) — proxy port intentionally closed"
    if "amp" not in modes and all(mode == "action" for mode in modes.values()):
        return f"hook-enforced for {label} (mode=action via PreToolUse deny) — proxy port intentionally closed"
    if "amp" not in modes and all(mode != "action" for mode in modes.values()):
        return f"hook-driven for {label} (mode=observe) — proxy port intentionally closed"
    parts = []
    for connector, mode in modes.items():
        if connector == "cursor":
            parts.append(
                "cursor (mode=action via user-hook native deny)"
                if mode == "action"
                else "cursor (mode=observe)"
            )
        elif connector == "amp" and mode == "action":
            parts.append("amp (mode=action via synchronous tool.call/tool.result)")
        elif connector == "amp":
            parts.append("amp (mode=observe via policy plugin)")
        elif mode == "action":
            parts.append(f"{connector} (mode=action via PreToolUse deny)")
        else:
            parts.append(f"{connector} (mode=observe)")
    prefix = "enforced" if all(mode == "action" for mode in modes.values()) else "native-driven"
    return f"{prefix} for {', '.join(parts)} — proxy port intentionally closed"


def _cursor_lock_fail_mode(cfg) -> str:
    """The fail mode Cursor's hook contract lock records.

    A per-user lock records the outage mode its config gives (Go
    connector.OutageHookFailMode): a saved choice, else the policy tier. No
    setup or mode switch writes a Cursor fail mode any more (owner decision
    2026-10-23), so the guardrail mode no longer predicts it. A managed lock
    keeps its guardrail-mode reading.
    """
    gc = cfg.guardrail
    if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() != "managed_enterprise":
        resolver = getattr(gc, "effective_hook_fail_mode", None)
        mode = resolver("cursor") if callable(resolver) else None
        if isinstance(mode, str) and mode.strip().lower() in ("open", "closed"):
            return mode.strip().lower()
    return "closed" if _doctor_effective_guardrail_mode(gc, "cursor") == "action" else "open"


def _doctor_effective_guardrail_mode(gc, connector: str) -> str:
    mode = (getattr(gc, "mode", "") or "observe").strip().lower()
    if hasattr(gc, "effective_mode"):
        try:
            mode = (gc.effective_mode(connector) or mode).strip().lower()
        except Exception:  # noqa: BLE001 — keep the global fallback.
            pass
    return "action" if mode == "action" else "observe"


def _check_llm_api_key(cfg, r: _DoctorResult) -> None:
    """Verify the unified LLM key used by the guardrail proxy.

    In v5 the guardrail's LLM settings come from
    ``Config.resolve_llm("guardrail")`` — which layers
    ``guardrail.llm`` on top of the top-level ``llm:`` block. We
    read from there rather than the legacy ``guardrail.api_key_env``/
    ``guardrail.model`` fields so edits to the unified block are
    honored without re-running ``setup``.

    Local providers (Ollama, vLLM, LM Studio) and localhost base URLs
    skip the API-key check entirely — these runtimes don't
    authenticate incoming requests, so demanding a key would surface
    a misleading failure. We still warn if the model string is
    empty, because without it Bifrost has nothing to route to.
    """
    gc = cfg.guardrail
    if not gc.enabled:
        _emit("skip", "LLM API key", "guardrail disabled", r=r)
        return

    # Hook/policy-only connectors do not route LLM traffic through the
    # guardrail provider. When the optional judge is also off, requiring a
    # guardrail LLM key is a false failure: local regex/Cisco-AID policy lanes
    # remain fully functional without one.
    judge = getattr(gc, "judge", None)
    proxy_closed = _guardrail_proxy_intentionally_closed(cfg)
    if proxy_closed and not bool(getattr(judge, "enabled", False)):
        _emit(
            "skip",
            "LLM API key",
            "not required by hook/policy enforcement while the LLM judge is disabled",
            r=r,
        )
        return

    # With the proxy closed, only the judge calls an LLM: check its block.
    llm = cfg.resolve_llm("guardrail.judge" if proxy_closed else "guardrail")
    model = llm.model or gc.model or ""

    keyless_mode = llm.keyless_auth_mode()
    if keyless_mode:
        _emit(
            "skip",
            "LLM API key",
            f"bedrock auth_mode={keyless_mode} uses AWS credentials, not an API key",
            r=r,
        )
        return

    if llm.is_local_provider():
        base = llm.base_url or "(default)"
        if not model:
            _emit(
                "warn",
                "LLM API key",
                f"local provider '{llm.provider}' configured (base_url={base}) but no model set",
                r=r,
            )
        else:
            _emit(
                "skip",
                "LLM API key",
                f"local provider '{llm.provider}' needs no key (base_url={base}, model={model})",
                r=r,
            )
        return

    dotenv_path = os.path.join(cfg.data_dir, ".env")
    # Pre-v5 configs stash the env name on ``guardrail.api_key_env``;
    # Config.load() migrates that into cfg.guardrail.llm.api_key_env
    # so resolve_llm() picks it up, but tests (and any in-memory
    # Config constructed without load()) may still rely on the
    # legacy field. Fall back here so those paths don't spuriously
    # report "api_key_env not configured".
    env_name = llm.api_key_env or gc.api_key_env or "DEFENSECLAW_LLM_KEY"
    api_key = llm.resolved_api_key()
    if not api_key:
        api_key = _resolve_api_key(env_name, dotenv_path)

    if not api_key and not model.strip() and not bool(getattr(judge, "enabled", False)):
        # A proxy connector (OpenClaw) with no guardrail model passes the
        # agent's own provider credentials through; nothing uses this key
        # (GAP-1453).
        _emit(
            "skip",
            "LLM API key",
            "not required: no guardrail LLM model is configured and the LLM judge is disabled",
            r=r,
        )
        return
    if not api_key and llm.provider_prefix() in {"bedrock", "amazon-bedrock"}:
        _emit(
            "skip",
            "LLM API key",
            "no Bedrock bearer key configured; AWS credential chain is checked by LLM reachable",
            r=r,
        )
        return
    if not api_key:
        _emit(
            "fail",
            "LLM API key",
            f"{env_name} not set (checked env + {dotenv_path})",
            r=r,
            remediation=f"run 'defenseclaw setup llm' to store the key, or add {env_name}=<key> to {dotenv_path}",
        )
        return
    # Route by the resolved provider prefix first. A bare Bedrock model
    # with ``provider: bedrock`` is valid config; treating the bare model
    # id as the provider made doctor say it "cannot verify" Bedrock keys.
    # Env-name fallback remains last-resort only for empty provider/model
    # configs so a misleading variable name cannot override an explicit
    # provider.
    provider = llm.provider_prefix()
    if not provider and "/" in model:
        provider = model.split("/", 1)[0].lower()

    anthropic_provider = provider == "anthropic" or (
        provider == "" and env_name.startswith("ANTHROPIC")
    )
    if anthropic_provider:
        if r.passive:
            _emit(
                "skip",
                "LLM API key (Anthropic)",
                f"{env_name} is set; {r.passive_reason} skips the inference-based authentication probe",
                r=r,
            )
        else:
            _verify_anthropic(api_key, r, model)
    elif provider == "openai":
        _verify_openai(api_key, r)
    elif provider in ("bedrock", "amazon-bedrock"):
        _verify_bedrock(api_key, r, key_env=env_name)
    elif provider == "" and env_name.startswith("OPENAI"):
        _verify_openai(api_key, r)
    elif provider == "" and env_name.startswith("AWS_BEARER_TOKEN_BEDROCK"):
        _verify_bedrock(api_key, r, key_env=env_name)
    else:
        _emit(
            "pass",
            "LLM API key",
            f"{env_name} is set (cannot verify provider '{provider or model}')",
            r=r,
        )


_PRIVATE_UPSTREAM_REFUSAL = re.compile(r"\[guardrail\] refused private upstream: host=(\S+) ip=([0-9A-Fa-f:.]+);")


def _check_private_upstream_refusals(cfg, r: _DoctorResult) -> None:
    """WARN when the guardrail proxy refused an upstream on a private address.

    An AWS VPC endpoint for Bedrock resolves to private IPs; the proxy then
    refuses every call while the other rows stay green, and agent UIs cut the
    fix out of the error (GAP-1703). The gateway logs each refusal in a fixed
    format; addresses already in guardrail.allow_private_upstreams are
    ignored, so an allowed endpoint stops warning. Emits nothing otherwise.
    """
    if not cfg.guardrail.enabled:
        return
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    log_path = os.path.join(gateway_home_for_data_dir(data_dir) if data_dir else "", "gateway.log")
    try:
        with open(log_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - (1 << 20)))
            tail = fh.read().decode("utf-8", "replace")
    except OSError:
        return
    allowed = {str(v).strip() for v in (cfg.guardrail.allow_private_upstreams or [])}
    refused: dict[str, list[str]] = {}
    for host, ip in _PRIVATE_UPSTREAM_REFUSAL.findall(tail):
        if ip not in allowed and ip not in refused.setdefault(host, []):
            refused[host].append(ip)
    for host, ips in sorted(refused.items()):
        if not ips:
            continue
        _emit(
            "warn",
            "Private upstream",
            f"the guardrail proxy refused {host} because it resolved to private {', '.join(ips)} "
            "(for example an AWS VPC endpoint), so LLM calls through it fail",
            r=r,
            remediation=f"if you trust it, run 'defenseclaw guardrail allow-private-upstream {host}'",
        )


def _llm_identity(llm) -> tuple[str, str, str, str]:
    return tuple(
        str(getattr(llm, name, "") or "").strip() for name in ("provider", "model", "base_url", "api_key_env")
    )


def _check_decision_model(cfg, r: _DoctorResult, *, live_health: dict | None = None) -> None:
    """``Decision model`` row: one benign System One request when
    ``decision_model`` is on. Silent while it is off (the default). It names
    the tool-call cascade each active connector runs. An unreachable model
    warns, never fails: tool calls are then decided without it (the rules
    verdict, and the LLM judge where it runs). Failed calls in the running
    gateway warn too, even when this one request answers (GAP-0604)."""
    dm = getattr(cfg, "decision_model", None)
    if dm is None or not dm.enabled:
        return
    from defenseclaw import decision_model as dmod
    from defenseclaw.commands.cmd_status import decision_model_health_note

    gateway_note = decision_model_health_note(live_health)
    if gateway_note:
        gateway_note = "; in the gateway it is " + gateway_note

    problem = dm.validation_error()
    if problem:
        _emit("fail", "Decision model", problem, r=r, remediation="defenseclaw setup decision-model")
        return
    if dm.effective_on_confident_block() == "decide":
        _emit(
            "warn",
            "Decision model",
            "decision_model.on_confident_block: decide is retired in 1.0.10 and acts as escalate "
            "(a confident block always goes to the LLM judge); remove the key",
            r=r,
            remediation="defenseclaw setup decision-model --on-confident-block escalate",
        )
    if dmod.managed_host(cfg) and dm.credential:
        detail = f"{dm.model}: token from the managed credential {dm.credential} (the gateway checks it)"
        if dmod.cascade_lines(cfg):
            detail += "; " + "; ".join(dmod.cascade_lines(cfg))
        _emit("warn" if gateway_note else "pass", "Decision model", detail + gateway_note, r=r)
        return
    result = dmod.ping(dm, cfg.data_dir, send_token=not dmod.managed_host(cfg))
    if not result.ok:
        _emit(
            "warn",
            "Decision model",
            f"{dm.model}: {result.detail}; tool calls are decided without it until it is reachable{gateway_note}",
            r=r,
            remediation="defenseclaw setup decision-model --show --ping",
        )
        return
    detail = f"{dm.model}: {result.detail}"
    cascades = dmod.cascade_lines(cfg)
    if cascades:
        detail += "; " + "; ".join(cascades)
    cascade_names = {dmod.cascade_for(cfg, c) for c in cfg.active_connectors()}
    if cascade_names == {dmod.CASCADE_RULES_ONLY}:
        # Reachable, but it answers no connector's tool calls.
        _emit("warn", "Decision model", detail + "; " + dmod.judge_note(cfg) + gateway_note, r=r)
        return
    if gateway_note:
        # This request answered, but the gateway's recent calls failed.
        _emit(
            "warn",
            "Decision model",
            detail + gateway_note,
            r=r,
            remediation="defenseclaw setup decision-model --show --ping",
        )
        return
    _emit("pass", "Decision model", detail, r=r)



def _check_guardrail_cascade(cfg, r: _DoctorResult) -> None:
    """``Guardrail cascade`` row, only when guardrail.cascade is set at some
    scope. FAIL when the gateway found it invalid (the guardrail then decides
    with the last-known-good cascade or the pack defaults, which the row
    names, and says when that is weaker); WARN on settings that let the
    guardrail do less than its pack."""
    from defenseclaw import cascade

    if not cascade.configured(cfg):
        return
    payload, error = cascade.gateway_explain()
    if error:
        _emit("warn", "Guardrail cascade", f"could not resolve: {error}", r=r,
              remediation="defenseclaw guardrail cascade explain")
        return
    view = (payload or {}).get("cascade") or {}
    invalid = view.get("invalid")
    if invalid:
        fallback = (
            "the last-known-good cascade" if invalid.get("fallback") == "last_known_good" else "the rule pack defaults"
        )
        detail = (
            f"invalid: {invalid.get('error')}; a running gateway refuses the reload and keeps its current "
            f"configuration; a gateway started now decides with {fallback}"
        )
        if invalid.get("weaker"):
            detail += "; WEAKER than your configuration: " + "; ".join(invalid["weaker"])
        _emit("fail", "Guardrail cascade", detail, r=r,
              remediation="fix the named guardrail.cascade key, then: defenseclaw guardrail cascade explain")
        return
    notes = cascade.loosening_notes(view)
    ignored = view.get("ignored") or []
    if ignored:
        # A locked key or an invalid connector/profile cascade: the
        # administrator's top-level values apply, the narrower one does not.
        shown = "; ".join(f"{i.get('path')}: {i.get('reason')}" for i in ignored[:5])
        if len(ignored) > 5:
            shown += f"; and {len(ignored) - 5} more"
        notes = [f"{len(ignored)} narrower-scope setting(s) not applied: {shown}", *notes]
    summary = (
        f"unknown {(view.get('unknown') or {}).get('action')}, judge {(view.get('judge') or {}).get('runs')}, "
        f"System One {(view.get('system_one') or {}).get('runs')}, Rego policy "
        f"{'on' if (view.get('policy') or {}).get('active') else 'off'}, CRITICAL floor {view.get('critical_floor')}"
    )
    lanes = cascade.lane_summary(view)
    if lanes:
        summary += f", lanes {lanes}"
    if notes:
        _emit("warn", "Guardrail cascade", summary + "; " + "; ".join(notes), r=r,
              remediation="defenseclaw guardrail cascade explain")
        return
    _emit("pass", "Guardrail cascade", summary, r=r)


def _active_route_only_connectors(cfg) -> list[str]:
    """Set-up connectors that route their model traffic through the gateway (route-only)."""

    if not getattr(getattr(cfg, "routing", None), "enabled", False):
        return []
    from defenseclaw import routing_route_only

    connectors, _upstreams = routing_route_only._route_only(cfg)
    active = set(_doctor_active_connectors(cfg))
    return [c for c in connectors if c in active]


def _check_llm_reachable(cfg, r: _DoctorResult) -> None:
    """One-shot ``llm.ping`` against the guardrail's resolved LLM.

    Complements :func:`_check_llm_api_key`: where that probe asserts the
    key is *plausible* against provider-specific introspection endpoints,
    this probe sends a single ``max_tokens=1`` chat to LiteLLM with the
    full resolved provider routing — exactly the path the gateway and
    scanners exercise at runtime. Skipped when the guardrail is off or
    the model is unset because there's nothing meaningful to ping.

    Implementation detail: ``defenseclaw.llm.ping`` returns
    ``(ok, message)`` and never raises, so the doctor can render the
    outcome without catching exceptions itself.
    """
    gc = cfg.guardrail
    if not gc.enabled:
        _emit("skip", "LLM reachable", "guardrail disabled", r=r)
        return
    judge = getattr(gc, "judge", None)
    if _guardrail_proxy_intentionally_closed(cfg) and not bool(getattr(judge, "enabled", False)):
        # As for the LLM API key: hook/policy connectors send no model traffic
        # through the guardrail proxy, and with the judge off nothing calls this
        # LLM. A route-only connector does send its model traffic through the
        # gateway, so the row says so and points at the Route-only rows that
        # check that path (GAP-0915).
        routed = _active_route_only_connectors(cfg)
        if routed:
            detail = (
                "not used: the LLM judge is disabled; "
                f"{', '.join(routed)} {'reaches its model' if len(routed) == 1 else 'reach their models'} "
                "through route-only routing (the Route-only rows check it)"
            )
        else:
            detail = "not used: the LLM judge is disabled and no connector routes through the proxy"
        _emit("skip", "LLM reachable", detail, r=r)
        return
    llm = cfg.resolve_llm("guardrail")
    prefix = ""
    if not (llm.model or "").strip() and bool(getattr(judge, "enabled", False)):
        # A judge-only setup (`setup llm --role judge`) leaves the unified
        # model empty; probe the judge LLM instead (GAP-1365).
        llm = cfg.resolve_llm("guardrail.judge")
        prefix = "judge LLM: "
    elif bool(getattr(judge, "enabled", False)) and _llm_identity(
        judge_llm := cfg.resolve_llm("guardrail.judge")
    ) != _llm_identity(llm):
        # guardrail.judge.llm overrides the unified LLM: the judge calls that
        # one, so probe it (GAP-0383).
        llm = judge_llm
        prefix = "judge LLM: "
    if not (llm.model or "").strip():
        _emit(
            "skip",
            "LLM reachable",
            "no LLM model is configured",
            r=r,
            remediation="run 'defenseclaw setup llm' to configure one",
        )
        return
    if getattr(llm, "base_url", ""):
        from urllib.parse import urlsplit

        try:
            parsed = urlsplit(llm.base_url)
            if not parsed.scheme or not parsed.hostname:
                raise ValueError("missing URL scheme or host")
        except ValueError:
            _emit("fail", "LLM reachable", prefix + "configured llm.base_url is malformed", r=r,
                  remediation="correct llm.base_url in config.yaml, then rerun 'defenseclaw doctor'")
            return
    if r.passive:
        _emit(
            "skip",
            "LLM reachable",
            f"{r.passive_reason} skips the billable max_tokens=1 inference probe",
            r=r,
        )
        return
    try:
        from defenseclaw import llm as _llm
    except Exception as exc:
        _emit("warn", "LLM reachable", f"llm.ping unavailable: {exc}", r=r)
        return
    try:
        with _capture_stdout_when_json():
            ok, msg = _llm.ping(llm, timeout=5)
    except ValueError:
        _emit("fail", "LLM reachable", prefix + "configured llm.base_url is malformed", r=r,
              remediation="correct llm.base_url in config.yaml, then rerun 'defenseclaw doctor'")
        return
    if not ok and getattr(llm, "base_url", ""):
        from urllib.parse import urlsplit, urlunsplit

        try:
            parsed = urlsplit(llm.base_url)
        except ValueError:
            # A malformed authority may contain credentials; do not echo it.
            msg += " (configured llm.base_url is malformed)"
        else:
            safe_url = urlunsplit((parsed.scheme, parsed.netloc.rsplit("@", 1)[-1], parsed.path, "", ""))
            msg += f" (configured llm.base_url: {safe_url})"
    if ok:
        _emit("pass", "LLM reachable", prefix + msg, r=r)
    elif bool(getattr(judge, "enabled", False)) and f" {_llm._PING_FAILURE_WORDS['auth_failed']}:" in msg:
        # The judge is on but its key is rejected, so judge verdicts
        # silently fail open (GAP-2108).
        key_env = (getattr(llm, "api_key_env", "") or "DEFENSECLAW_LLM_KEY").strip()
        _emit(
            "fail",
            "LLM reachable",
            prefix + msg + " (the LLM judge cannot run, so its verdicts fail open)",
            r=r,
            remediation=(
                f"replace the key: defenseclaw keys set {key_env} --value-stdin "
                "(or defenseclaw setup llm --role judge), then defenseclaw-gateway restart"
            ),
        )
    elif " through the proxy " in msg and (proxy := _llm.env_proxy(llm)) is not None:
        # Doctor's probe uses this shell's proxy; say how to fix or skip it (GAP-2421).
        source = proxy[1] if proxy[1].upper().endswith("_PROXY") else "the system proxy"
        _emit(
            "warn",
            "LLM reachable",
            prefix + msg,
            r=r,
            remediation=(
                f"check that the proxy at {proxy[0]} is running, or unset {source} (or add the provider "
                "host to NO_PROXY) in this shell and rerun 'defenseclaw doctor'; the gateway uses the "
                "proxy settings it was started with"
            ),
        )
    else:
        _emit("warn", "LLM reachable", prefix + msg, r=r)


# A judge that cannot reach its provider or credential source (dead proxy,
# blocked network, instance-role fetch) is not fixed by re-running
# 'setup llm' (GAP-1669). Kept in step with internal/cli/status.go.
_JUDGE_NETWORK_NEXT_STEP = (
    "check the network and the gateway's proxy settings (HTTPS_PROXY, NO_PROXY; an instance role "
    "also needs 169.254.169.254 in NO_PROXY), then restart the gateway (defenseclaw-gateway restart)"
)
_JUDGE_NETWORK_ERROR_MARKERS = (
    "proxyconnect",
    "proxy",
    "connection refused",
    "connection reset",
    "no such host",
    "network is unreachable",
    "i/o timeout",
    "dial tcp",
    "tls handshake",
    "failed to retrieve aws credentials",
    "failed to refresh cached credentials",
    "ec2 imds",
    "no route to host",
)


def _judge_error_is_network(text: str) -> bool:
    low = (text or "").lower()
    return any(marker in low for marker in _JUDGE_NETWORK_ERROR_MARKERS)


def _check_judge_running(health: dict | None, r: _DoctorResult) -> bool:
    """FAIL when the gateway reports that the enabled judge could not start.

    Returns True when it did, so the judge-calls row does not count the calls
    of the judge it replaced as working (GAP-0383).
    """
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    if not isinstance(details, dict) or details.get("judge_state") != "unavailable":
        return False
    reason = str(details.get("judge_unavailable_reason") or "it could not start").strip()
    _emit(
        "fail",
        "LLM judge",
        f"enabled but not running: {reason}; the hook and proxy lanes decide on the rules only",
        r=r,
        reason_code="judge-unavailable",
        remediation=(
            "fix the judge LLM (defenseclaw setup llm --role judge, or defenseclaw keys set for its key), "
            "then run: defenseclaw-gateway restart"
        ),
    )
    return True


def _check_judge_calls(cfg, r: _DoctorResult) -> None:
    """Report whether the LLM judge's calls since the gateway started worked.

    The Detection rows only show what is configured, so a judge whose provider
    rejects every call still looked active. The gateway records each judge call
    as an ``llm-judge-response`` audit row; ``defenseclaw.judge.action`` is
    ``error`` when the call failed, with the provider's ``error_summary``.
    Rows from before the current gateway start (``gateway.pid`` mtime) are
    ignored so a fixed configuration is not reported against old failures.
    """
    import sqlite3

    label = "LLM judge calls"
    judge = getattr(cfg.guardrail, "judge", None)
    if not cfg.guardrail.enabled or not bool(getattr(judge, "enabled", False)):
        _emit("skip", label, "judge disabled", r=r)
        return
    db_path = str(getattr(cfg, "audit_db", "") or "")
    if not db_path or not os.path.isfile(db_path):
        _emit("skip", label, "no audit database yet", r=r)
        return
    since = ""
    try:
        started = os.path.getmtime(gateway_pid_path(cfg.data_dir))
        since = datetime.fromtimestamp(started, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    except OSError:
        pass
    try:
        uri = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=0.5)) as db:
            # A v8 judge row keeps its fields only in payload_json (GAP-0614).
            columns = {str(row[1]) for row in db.execute("PRAGMA table_info(audit_events)").fetchall()}
            structured = "structured_json"
            if "payload_json" in columns:
                structured = "COALESCE(NULLIF(structured_json, ''), payload_json)"
            rows = db.execute(
                f"SELECT {structured} FROM audit_events WHERE action = ? AND timestamp >= ? "
                f"ORDER BY {audit_time_order(db)} LIMIT 20",
                ("llm-judge-response", since),
            ).fetchall()
    except sqlite3.Error as exc:
        _emit("skip", label, f"audit database not readable: {exc}", r=r)
        return
    if not rows:
        _emit("skip", label, "no judge calls since the gateway started", r=r)
        return
    errors: list[str] = []
    total = 0
    for (raw,) in rows:
        try:
            payload = json.loads(raw or "{}")
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        # The decision model logs its own rows (kind decision_model); its
        # health has its own "Decision model" row and is not the judge's.
        if payload.get("defenseclaw.judge.kind") == "decision_model":
            continue
        total += 1
        if str(payload.get("defenseclaw.judge.action", "")).lower() == "error":
            errors.append(str(payload.get("defenseclaw.judge.error_summary") or "no error summary"))
    if not total:
        _emit("skip", label, "no judge calls since the gateway started", r=r)
        return
    if not errors:
        _emit("pass", label, f"last {total} judge call(s) completed", r=r)
        return
    latest = errors[0] if len(errors[0]) <= 240 else errors[0][:240] + "..."
    if len(errors) == total:
        _emit(
            "fail",
            label,
            f"all {total} recent judge call(s) failed, so the judge decides nothing: {latest}",
            r=r,
            remediation=(
                _JUDGE_NETWORK_NEXT_STEP if _judge_error_is_network(latest) else "defenseclaw setup llm --role judge"
            ),
        )
    else:
        _emit("warn", label, f"{len(errors)} of {total} recent judge call(s) failed: {latest}", r=r)


def _check_regional_provider_config(cfg, r: _DoctorResult) -> None:
    """Sanity-check provider-typed sub-blocks on the resolved LLM.

    Bedrock requires a region; Vertex requires both ``project_id`` and
    a region; Azure requires an ``endpoint`` and an ``api_version``.
    We emit ``fail`` when the structured block is in use but missing a
    required field — the runtime would otherwise reject every call with
    a cryptic upstream error. When the structured block is absent we
    skip silently so non-regional setups don't see noise.
    """
    if not cfg.guardrail.enabled:
        _emit("skip", "Regional provider", "guardrail disabled", r=r)
        return
    llm = cfg.resolve_llm("guardrail")
    label = "Regional provider"
    provider = (llm.provider or "").strip().lower()
    if provider in ("bedrock", "amazon-bedrock") and llm.bedrock is not None:
        b = llm.bedrock
        region = (b.region or llm.region or "").strip()
        if not region:
            _emit(
                "fail",
                label,
                "bedrock configured without a region",
                r=r,
                remediation="defenseclaw setup llm --provider bedrock --bedrock-region <region>",
            )
            return
        mode = (b.auth_mode or "").strip().lower() or "api_key"
        if mode == "iam_credentials" and not (b.access_key_env and b.secret_key_env):
            _emit(
                "warn",
                label,
                "bedrock auth_mode=iam_credentials requires access/secret key env names",
                r=r,
            )
            return
        if mode == "profile" and not b.profile_name:
            _emit("warn", label, "bedrock auth_mode=profile requires profile_name", r=r)
            return
        _emit("pass", label, f"bedrock region={region} auth_mode={mode}", r=r)
        return
    if provider == "vertex_ai" and llm.vertex is not None:
        v = llm.vertex
        if not (v.project_id or "").strip():
            _emit("fail", label, "vertex_ai configured without project_id", r=r)
            return
        if not (v.region or llm.region or "").strip():
            _emit("fail", label, "vertex_ai configured without region", r=r)
            return
        mode = (v.auth_mode or "").strip().lower() or "service_account"
        if mode == "service_account" and not (v.service_account_json_env or "").strip():
            _emit(
                "warn",
                label,
                "vertex_ai auth_mode=service_account requires service_account_json_env",
                r=r,
            )
            return
        _emit("pass", label, f"vertex_ai project={v.project_id} region={v.region or llm.region}", r=r)
        return
    if provider == "azure" and llm.azure is not None:
        a = llm.azure
        if not (a.endpoint or "").strip():
            _emit("fail", label, "azure configured without endpoint", r=r)
            return
        if not (a.api_version or "").strip():
            _emit("warn", label, "azure configured without api_version", r=r)
            return
        _emit(
            "pass",
            label,
            f"azure endpoint={a.endpoint} api_version={a.api_version}",
            r=r,
        )
        return
    _emit("skip", label, "no regional provider in use", r=r)


def _check_ignored_dotenv_keys(cfg, r: _DoctorResult) -> None:
    """WARN for a .env line that sets a variable .env may not set (GAP-0387)."""
    from defenseclaw.config import ignored_dotenv_control_keys

    keys = ignored_dotenv_control_keys(cfg.data_dir)
    if not keys:
        return
    env_path = os.path.join(cfg.data_dir, ".env")
    _emit(
        "warn",
        ".env",
        f"{env_path} sets variable(s) DefenseClaw does not read from .env: {'; '.join(keys)}",
        r=r,
        remediation=f"Do as each one says, then remove those lines from {env_path}",
    )


def _short_policy_digest(digest: str) -> str:
    """``sha256:`` plus the first 12 hex digits, as status and the TUI show it."""
    return digest[: len("sha256:") + 12] if digest.startswith("sha256:") else digest


def _local_policy_digest(cfg, *, failure: list[str] | None = None) -> dict | None:
    """effective_policy_digest computed from disk (see gateway.local_policy_digest)."""
    from defenseclaw.gateway import local_policy_digest

    return local_policy_digest(cfg, failure=failure)


def _saved_config_generation(cfg) -> int:
    """The config generation the DefenseClaw writer last recorded, 0 when unknown."""
    from defenseclaw import config_writer
    from defenseclaw.config import config_path_for_data_dir

    try:
        return int(config_writer.read_generation_state(config_path_for_data_dir(cfg.data_dir)).generation)
    except Exception:  # noqa: BLE001 - no record, or no data directory: nothing to compare.
        return 0


def _policy_dir_remediation(cfg, error: str) -> str:
    """The next step for a policy_dir the gateway cannot read, or ""."""
    policy_dir = str(getattr(cfg, "policy_dir", "") or "")
    if "read rego directory" not in error or not policy_dir or os.path.isabs(policy_dir):
        return ""
    # The gateway reads policy_dir as written: "~/x" names no folder (GAP-1033).
    return (
        f"policy_dir must be an absolute path ({policy_dir} is read as written, ~ is not expanded): "
        f"defenseclaw config set policy_dir {os.path.abspath(os.path.expanduser(policy_dir))}"
    )


def _gateway_repair_route() -> str:
    """The step that restores the gateway executable of this install, by origin.

    A machine-wide managed deployment is repaired by the administrator who
    deploys it: defenseclaw-upgrade.sh refuses it and the per-user install
    command bypasses it. Otherwise the per-user route applies (the release
    upgrade resolver on macOS and Linux, the install command again on Windows).
    """

    from defenseclaw.upgrade_shim import managed_deployment, managed_lifecycle_command

    deployment = managed_deployment()
    if not deployment:
        return _install_repair_hint("the gateway")
    lifecycle = managed_lifecycle_command()
    check = f"; an administrator checks it with `sudo {lifecycle} status`" if lifecycle else ""
    return (
        f"DefenseClaw on this computer is managed by your organization ({deployment}): "
        f"ask your IT department to repair or redeploy the managed package{check}"
    )


def _policy_digest_unavailable_remediation(reason: str) -> str:
    """The next step for a Policy row whose local digest could not be computed.

    Running ``defenseclaw-gateway policy digest --json`` shows why a gateway that
    ran and failed did; it cannot help when the executable itself is missing,
    refused by the custody check, or not startable, so those name the step that
    corrects the executable for the install this is (the cause is in the row
    detail). DEFENSECLAW_GATEWAY_BIN is named only where the resolver reads it:
    a corroborated native Windows package ignores it by design.
    """

    from defenseclaw.gateway import gateway_executable_problem, packaged_windows_install_root
    from defenseclaw.upgrade_shim import managed_deployment

    again = "then run `defenseclaw doctor` again"
    problem = gateway_executable_problem(reason)
    if problem is None:
        return f"Run `defenseclaw-gateway policy digest --json` to see why the digest cannot be computed, {again}"
    route = _gateway_repair_route()
    if os.environ.get("DEFENSECLAW_GATEWAY_BIN", "").strip() and not packaged_windows_install_root():
        return (
            "DEFENSECLAW_GATEWAY_BIN points at a gateway that cannot run: set it to the installed "
            f"defenseclaw-gateway, or unset it (if the installed gateway is missing too: {route}), {again}"
        )
    if problem == "unverified" and not managed_deployment():
        return (
            "Make the gateway executable the cause names, and every directory above it, writable only by this "
            f"account (or root), {again}; if it is damaged, {route}"
        )
    return f"{route[:1].upper()}{route[1:]}, {again}"


def _check_policy_state(cfg, r: _DoctorResult, *, live_health: dict | None) -> None:
    """The effective policy the gateway applied: its generation and digest.

    FAIL when the gateway rejected the last change (``last_reload_error``) or
    applies a different digest than config.yaml and its assets compute to
    (a stale gateway). WARN when config.yaml changed outside the DefenseClaw
    writer (config.generation.json did not record its bytes).
    """
    if _doctor_secure_client(cfg):
        return
    label = "Policy"
    if r.sidecar_unverified or r.gateway_down == "foreign":
        _emit_policy_without_gateway(cfg, r, label, "the API port is not served by this account's verified gateway")
        return
    if not isinstance(live_health, dict):
        reason = (
            "live state was not checked while config.yaml is invalid; see the Config validation row"
            if _config_validation_failed(r)
            else "the gateway is not running"
        )
        _emit_policy_without_gateway(cfg, r, label, reason)
        return
    policy = live_health.get("policy")
    if not isinstance(policy, dict) or not policy.get("effective_digest"):
        _emit_policy_without_gateway(cfg, r, label, "the gateway does not report an effective policy")
        return
    from defenseclaw.gateway import applied_config_generation, policy_reload_rejection

    digest = str(policy.get("effective_digest") or "")
    config_generation = applied_config_generation(policy)
    applied = f"digest {_short_policy_digest(digest)}"
    if config_generation:
        applied = f"config generation {config_generation}, {applied}"

    reload_error = policy_reload_rejection(policy)
    if reload_error:
        from defenseclaw.config_writer import pack_pin_repair

        schema_issue = re.search(r"\[config_schema_invalid\]\s+(\$\.[^:\s]+):\s*(.*)", reload_error)
        if schema_issue:
            from defenseclaw.commands.cmd_config import _plain_v8_issue

            reload_error = _plain_v8_issue(
                None, schema_issue.group(1), f"[config_schema_invalid] {schema_issue.group(2)}"
            )
        repair = pack_pin_repair(reload_error)
        if repair:
            reload_error += f"; re-pin the edited pack: {repair}"
        reload_error = reload_error.replace(
            "; inspect the canonical v8 schema or generated reference and correct this field", ""
        )
        _emit(
            "fail",
            label,
            f"{applied} is still enforcing: the last change was rejected ({reload_error})",
            r=r,
            check_id="doctor.policy.reload",
            reason_code="policy-reload-rejected",
            remediation=_policy_dir_remediation(cfg, reload_error) or (
                "Fix the change the error names in config.yaml or the policy asset; "
                "the gateway applies it once it builds"
            ),
        )
        return
    opa_unavailable = str(policy.get("opa_unavailable") or "").strip()
    if opa_unavailable:
        # The generation was built and applied without the Rego modules, not
        # rejected: the config-driven admission and levels apply (GAP-1033).
        from defenseclaw.paths import bundled_rego_dir

        rego_dir = os.path.join(str(getattr(cfg, "policy_dir", "") or ""), "rego")
        _emit(
            "warn",
            "Policy modules",
            f"{applied} applies admission and the guardrail levels from config.yaml: the Rego modules "
            f"did not load ({opa_unavailable})",
            r=r,
            check_id="doctor.policy.rego-unavailable",
            reason_code="policy-rego-unavailable",
            remediation=_policy_dir_remediation(cfg, opa_unavailable)
            or f"Copy this release's admission.rego and guardrail.rego from {bundled_rego_dir()} into {rego_dir}",
        )
    digest_failure: list[str] = []
    local = _local_policy_digest(cfg, failure=digest_failure)
    if local is None:
        cause = f" ({digest_failure[0]})" if digest_failure else ""
        remediation = _policy_digest_unavailable_remediation(digest_failure[0] if digest_failure else "")
        _emit(
            "warn",
            label,
            f"{applied}; local policy digest comparison was unavailable{cause}",
            r=r,
            check_id="doctor.policy.comparison-unavailable",
            reason_code="policy-comparison-unavailable",
            remediation=remediation,
        )
        return
    pending = [str(key) for key in policy.get("pending_restart") or []]
    if local.get("effective_digest") != digest and pending:
        # The gateway announced these keys apply only after a restart, so the
        # difference is the pending change, not a stale gateway.
        _emit(
            "warn",
            label,
            f"{applied}; restart the gateway to apply {', '.join(pending)}: `defenseclaw-gateway restart`",
            r=r,
            check_id="doctor.policy.restart-pending",
            reason_code="policy-restart-pending",
            remediation="Run `defenseclaw-gateway restart`",
        )
        return
    if local is not None and local.get("effective_digest") != digest:
        # Name the cause on every path (GAP-0362, GAP-0382): a later save than
        # the one the gateway built from, also when the gateway reports no
        # config generation (an imported 0.8 install), else an asset change.
        saved = _saved_config_generation(cfg)
        if saved > config_generation > 0:
            cause = (
                f": it has not applied the change saved as config generation {saved} (it enforces config "
                f"generation {config_generation})"
            )
        elif saved > config_generation:
            cause = f": it has not applied the change saved as config generation {saved}"
        else:
            cause = ": it has not applied the current config.yaml and policy assets"
        _emit(
            "fail",
            label,
            f"the gateway applies {_short_policy_digest(digest)} but config.yaml and its policy assets compute to "
            f"{_short_policy_digest(str(local.get('effective_digest')))}{cause}; "
            "run `defenseclaw-gateway restart` to apply them",
            r=r,
            check_id="doctor.policy.stale",
            reason_code="policy-stale",
            remediation="Check `defenseclaw-gateway status` for a rejected reload if a restart does not clear it",
        )
        return
    if config_generation > 0 and policy.get("config_generation_recorded") is False:
        _emit(
            "warn",
            label,
            f"{applied}; config.yaml was edited outside the DefenseClaw writer "
            f"(config generation {config_generation} does not record the current file)",
            r=r,
            check_id="doctor.policy.hand-edit",
            reason_code="config-hand-edit",
            remediation="Make changes with `defenseclaw config set`, the TUI or `defenseclaw setup`",
        )
        return
    _emit("pass", label, f"{applied} (applied by the gateway)", r=r)


def _unrecorded_config_generation(cfg) -> int | None:
    """The generation config.generation.json records when config.yaml no
    longer holds the bytes it recorded (a hand edit), else None. A file the
    writer never recorded (no generation file yet) is not a hand edit."""
    from defenseclaw import config_writer
    from defenseclaw.config import config_path_for_data_dir

    path = config_path_for_data_dir(getattr(cfg, "data_dir", None))
    try:
        state = config_writer.read_generation_state(path)
        current = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except (OSError, ValueError):
        return None
    recorded = state.config_sha256.strip().lower().removeprefix("sha256:")
    return state.generation if recorded and recorded != current else None


def _emit_policy_without_gateway(cfg, r: _DoctorResult, label: str, why: str) -> None:
    """With no live policy to read, still WARN about a hand edit from the
    generation file next to config.yaml; otherwise the row is a skip."""
    generation = _unrecorded_config_generation(cfg)
    if generation is None:
        _emit("skip", label, why, r=r)
        return
    _emit(
        "warn",
        label,
        f"config.yaml was edited outside the DefenseClaw writer (config generation {generation} "
        f"does not record the current file); {why}",
        r=r,
        check_id="doctor.policy.hand-edit",
        reason_code="config-hand-edit",
        remediation="Make changes with `defenseclaw config set`, the TUI or `defenseclaw setup`",
    )


def _check_signature_packs(cfg, r: _DoctorResult) -> None:
    """A signature pack that fails its pin, or whose file is gone, is not
    loaded and discovery is blind to the agents it describes: name it, with
    both digests for a pin mismatch."""
    discovery = getattr(cfg, "ai_discovery", None)
    if not getattr(discovery, "enabled", False) or not getattr(discovery, "signature_packs", None):
        return
    from defenseclaw.inventory import ai_signatures

    total, refused = ai_signatures.refused_packs(cfg)
    if not refused:
        _emit("pass", "Signature packs", f"{total} loaded", r=r)
        return
    detail = "; ".join(
        f"{pack.path}: " + (f"digest {pack.digest} is not the pinned {pack.pinned}" if pack.pinned else pack.reason)
        for pack in refused
    )
    _emit(
        "warn",
        "Signature packs",
        f"{len(refused)} of {total} not loaded ({detail})",
        r=r,
        check_id="doctor.discovery.signature-pack-refused",
        reason_code="signature-pack-refused",
        remediation=(
            "Restore the pack file, drop it from ai_discovery.signature_packs, or pin the file you trust in "
            "ai_discovery.signature_pack_digests with `defenseclaw config set`"
        ),
    )


def _check_policy_evidence_files(cfg, r: _DoctorResult) -> None:
    """Retired policy inputs and the config_version 9 migration record."""
    from defenseclaw.config import CONFIG_VERSION_V9, config_path_for_data_dir

    if _doctor_secure_client(cfg):
        return
    data_dir = getattr(cfg, "data_dir", "") or ""
    if getattr(cfg, "_source_config_version", 0) >= CONFIG_VERSION_V9:
        policy_dir = getattr(cfg, "policy_dir", "") or ""
        stale = []
        # The 0.8 firewall.rego, audit.rego and data-sandbox.json are not
        # reported: nothing reads them, and the migration removes the
        # unmodified copies.
        for base in (os.path.join(policy_dir, "rego"), policy_dir):
            candidate = os.path.join(base, "data.json")
            if policy_dir and os.path.isfile(candidate) and candidate not in stale:
                stale.append(candidate)
        if stale:
            _emit(
                "warn",
                "Retired policy data",
                f"ignored since config_version 9 (admission and thresholds live in config.yaml): {', '.join(stale)}",
                r=r,
                check_id="doctor.policy.data-json",
                reason_code="retired-policy-data",
                remediation="Review `defenseclaw config get admission`, then remove the file",
            )
    if not data_dir:
        return
    record_path = os.path.join(os.path.dirname(str(config_path_for_data_dir(data_dir))), "migration-v9.json")
    try:
        with open(record_path, encoding="utf-8") as f:
            record = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(record, dict):
        return
    _check_unscannable_mcp(cfg, record, r)
    if record.get("acknowledged"):
        return
    _check_migrated_rules(record, r)
    # GAP-1358: the upgrade pinned a custom pack without its 1.0 copy.
    for failure in record.get("rule_pack_rebase_failures") or []:
        if isinstance(failure, str) and failure.isprintable():
            _emit(
                "warn",
                "Rule pack rebase",
                failure,
                r=r,
                check_id="doctor.config.rule-pack-rebase",
                reason_code="rule-pack-not-rebased",
                remediation="Rebase the pack on the 1.0 default pack, run `defenseclaw guardrail use-pack <folder>`, "
                "then `defenseclaw-gateway config migrate --ack`",
            )
    # GAP-1399: a Rego module read a data.json key 1.0 no longer loads.
    for lost in record.get("unenforced_rego_data") or []:
        if isinstance(lost, str) and lost.isprintable():
            _emit(
                "warn",
                "Rego data",
                lost,
                r=r,
                check_id="doctor.config.rego-data",
                reason_code="rego-data-not-enforced",
                remediation="Express the rules in config.yaml or in a module that reads input, "
                "then run `defenseclaw-gateway config migrate --ack`",
            )
    moved = len(record.get("moved") or [])
    conflicts = len(record.get("conflicts") or [])
    when = str(record.get("migrated_at") or "")[:10] or "an earlier upgrade"
    _emit(
        "warn" if conflicts else "pass",
        "Config migration",
        f"migrated to 9 on {when}: {moved} value(s) moved, {conflicts} conflict(s); details in {record_path}",
        r=r,
        check_id="doctor.config.migration-v9",
        reason_code="config-migrated-v9",
        remediation="Read the record, then run `defenseclaw-gateway config migrate --ack`",
    )


def _check_migrated_rules(record: dict, r: _DoctorResult) -> None:
    """The rules of a custom pack the upgrade rebased (migration-v9.json),
    as the upgrade printed them: a WARN while one blocks less than on 0.8.x
    or now has an ID of its own (GAP-1314), until the record is read."""
    from defenseclaw.migrations import migrated_rule_lines

    lines = migrated_rule_lines(record)
    if not lines:
        return
    attention = any(kind != "expressed" or " (your edited " in line for kind, line in lines)
    _emit(
        "warn" if attention else "pass",
        "Migrated custom rules",
        f"{len(lines)} rule(s) changed by the 1.0 upgrade: " + "; ".join(line for _, line in lines),
        r=r,
        check_id="doctor.config.migrated-rules",
        reason_code="custom-rules-migrated",
        remediation="Review the rules in the pinned 1.0 copy of the pack, then run "
        "`defenseclaw-gateway config migrate --ack`",
    )


def _check_unscannable_mcp(cfg, record: dict, r: _DoctorResult) -> None:
    """A WARN row per MCP server the upgrade kept that a scan still refuses to
    start (migration-v9.json ``unscannable_mcp``, GAP-1340). A server whose
    definition changed since is admitted like a new one and left out."""
    kept = {
        (str(row.get("name")), str(row.get("connector")), str(row.get("command")))
        for row in record.get("unscannable_mcp") or []
        if isinstance(row, dict)
    }
    if not kept:
        return
    from defenseclaw.scanner.mcp import unscannable_mcp_servers

    for row in unscannable_mcp_servers(cfg):
        if (row["name"], row["connector"], row["command"]) not in kept:
            continue
        _emit(
            "warn",
            f"MCP server {row['name']} ({row['connector']})",
            f"can no longer be scanned: {row['reason']}; {row['runtime_effect']}",
            r=r,
            check_id="doctor.mcp.unscannable",
            reason_code="mcp-unscannable",
            remediation=row["fix"],
        )


def _check_custom_provider_overlay(cfg, r: _DoctorResult) -> None:
    """Validate ``~/.defenseclaw/custom-providers.json`` consistency.

    Checks:

    * The overlay file parses (anything else is silently treated as
      empty by ``LoadProviders`` on the Go side, but here we surface
      the parse error so the operator can fix it).
    * Any ``instance_name`` referenced in a resolved LLM block points
      at an actual overlay entry. A typo here would route requests
      through the default provider instead of the operator's custom
      endpoint — a silent fallback that's hard to debug later.
    * Per-instance TLS settings declare exactly one of
      ``ca_cert_pem`` or ``insecure_skip_verify``; declaring both is
      almost always a misconfiguration (we accept it on the Go side,
      but the warning matches the CLI's own validation).
    * When an overlay entry declares ``base_url``, the host portion of
      that URL must appear in the entry's ``domains`` list. The Go
      gateway's ``inferProviderFromURL`` resolves an inbound request
      to an overlay entry by host match; if the host is absent from
      ``domains`` the resolver bails before the instance-binding
      branch and the overlay's TLS / sub-block posture silently does
      not apply.
    """
    label = "Custom-provider overlay"
    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        _emit("skip", label, "no data_dir configured", r=r)
        return
    path = os.path.join(data_dir, "custom-providers.json")
    # custom-providers.json is derived from config.yaml llm_providers.
    from defenseclaw import derived_providers

    state, _ = derived_providers.overlay_state(cfg, path)
    if state == derived_providers.STATE_STALE and not os.path.exists(path):
        # Nothing reads a derived file back (Python and the gateway take
        # llm_providers from config); the next config write renders it.
        _emit("pass", label, "llm_providers apply from config.yaml (the overlay is rendered on the next write)", r=r)
        return
    if state in (derived_providers.STATE_EDITED, derived_providers.STATE_STALE):
        why = (
            "was edited by hand; the gateway ignores those edits"
            if state == derived_providers.STATE_EDITED
            else "does not match llm_providers in config.yaml"
        )
        _emit(
            "fail",
            label,
            f"{path} {why}",
            r=r,
            check_id="doctor.providers.overlay.derived",
            reason_code="derived-file-drift",
            remediation=(
                "Run `defenseclaw doctor --fix` to regenerate it from config.yaml "
                "(change providers with `defenseclaw setup provider`)"
            ),
        )
        return
    if not os.path.isfile(path):
        _emit("skip", label, "no overlay configured", r=r)
        return
    try:
        with open(path, encoding="utf-8") as f:
            payload = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        _emit("fail", label, f"cannot parse {path}: {exc}", r=r)
        return
    providers = payload.get("providers") or []
    if not isinstance(providers, list):
        _emit("fail", label, "providers field must be a list", r=r)
        return
    names: set[str] = set()
    for entry in providers:
        if isinstance(entry, dict) and entry.get("name"):
            names.add(str(entry["name"]).strip().lower())
    missing: list[tuple[str, str]] = []
    for component in ("", "guardrail", "guardrail.judge", "scanners.skill", "scanners.mcp", "scanners.plugin"):
        try:
            resolved = cfg.resolve_llm(component)
        except Exception:
            continue
        name = (getattr(resolved, "instance_name", "") or "").strip().lower()
        if name and name not in names:
            missing.append((component or "llm", name))
    if missing:
        rows = ", ".join(f"{c}->{n}" for c, n in missing)
        _emit("fail", label, f"instance_name not found in overlay: {rows}", r=r)
        return
    tls_warns: list[str] = []
    family_warns: list[str] = []
    auth_warns: list[str] = []
    domain_warns: list[str] = []
    bedrock_auth_modes = {"api_key", "iam_credentials", "profile", "instance_role"}
    vertex_auth_modes = {"service_account", "adc", "workload_identity"}
    azure_auth_modes = {"api_key", "managed_identity"}
    for entry in providers:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "?")
        tls = entry.get("tls") or {}
        if isinstance(tls, dict) and tls.get("ca_cert_pem") and tls.get("insecure_skip_verify"):
            tls_warns.append(name)
        # Domain coverage: when an overlay declares base_url, requests
        # whose X-DC-Target-URL (fetch-interceptor agents) or connector
        # snapshot URL (native binaries like ZeptoClaw / Codex) carry
        # that same URL must be recognizable to the Go gateway's
        # inferProviderFromURL. If the host portion of base_url is
        # not in this entry's domains, the resolver returns "" and
        # bails before the instance-binding branch — the overlay's
        # TLS / sub-block posture then silently does not apply and
        # the user sees stock TLS / default routing instead.
        base_url_raw = str(entry.get("base_url") or "").strip()
        if base_url_raw:
            try:
                parsed = urllib.parse.urlparse(base_url_raw)
                host = (parsed.hostname or "").lower()
            except ValueError:
                host = ""
            entry_domains = entry.get("domains") or []
            domain_strs: list[str] = []
            if isinstance(entry_domains, list):
                for d in entry_domains:
                    s = str(d or "").strip().lower()
                    if s:
                        domain_strs.append(s)
            if host:
                covered = any(host == d or host.endswith("." + d) for d in domain_strs)
                if not covered:
                    rendered = ", ".join(domain_strs) if domain_strs else "(empty)"
                    domain_warns.append(f"{name}: base_url host {host!r} not covered by domains [{rendered}]")
        # Family-mismatch: a bedrock/vertex/azure sub-block paired with
        # a base_provider_type from a different family is dead config.
        # The Go gateway tolerates it (the dispatcher only consults the
        # matching family) but surfacing it here saves the operator a
        # confused stare at "why is my Bedrock region not applied?".
        bpt = str(entry.get("base_provider_type") or "").strip().lower()
        if entry.get("bedrock") and bpt and bpt != "bedrock":
            family_warns.append(f"{name}: bedrock sub-block with base_provider_type={bpt!r}")
        if entry.get("vertex") and bpt and bpt != "vertex_ai":
            family_warns.append(f"{name}: vertex sub-block with base_provider_type={bpt!r}")
        if entry.get("azure") and bpt and bpt != "azure":
            family_warns.append(f"{name}: azure sub-block with base_provider_type={bpt!r}")
        # Unknown auth_mode values are stored verbatim by the resolver
        # and silently ignored by the dispatcher. Catch them here.
        bedrock = entry.get("bedrock") or {}
        vertex = entry.get("vertex") or {}
        azure = entry.get("azure") or {}
        if isinstance(bedrock, dict):
            mode = str(bedrock.get("auth_mode") or "").strip().lower()
            if mode and mode not in bedrock_auth_modes:
                auth_warns.append(f"{name}: bedrock.auth_mode={mode!r}")
        if isinstance(vertex, dict):
            mode = str(vertex.get("auth_mode") or "").strip().lower()
            if mode and mode not in vertex_auth_modes:
                auth_warns.append(f"{name}: vertex.auth_mode={mode!r}")
        if isinstance(azure, dict):
            mode = str(azure.get("auth_mode") or "").strip().lower()
            if mode and mode not in azure_auth_modes:
                auth_warns.append(f"{name}: azure.auth_mode={mode!r}")
    # Role+overlay duplicate-field detection: when both a resolved LLM
    # role *and* the overlay it references set the same scalar, the
    # role wins (per the documented precedence). The overlay value is
    # then dead config — informational, not a failure, but worth a
    # heads-up so operators reconcile the two.
    dup_warns: list[str] = []
    overlay_by_name: dict[str, dict] = {}
    for entry in providers:
        if isinstance(entry, dict) and entry.get("name"):
            overlay_by_name[str(entry["name"]).strip().lower()] = entry
    for component in ("", "guardrail", "guardrail.judge", "scanners.skill", "scanners.mcp", "scanners.plugin"):
        try:
            resolved = cfg.resolve_llm(component)
        except Exception:
            continue
        inst_name = (getattr(resolved, "instance_name", "") or "").strip().lower()
        if not inst_name or inst_name not in overlay_by_name:
            continue
        overlay_entry = overlay_by_name[inst_name]
        # Scalar role fields whose role-level value silences the overlay
        # equivalent are tracked here. Sub-block scalars (Bedrock.Region
        # vs role.bedrock.region) are checked field-by-field on the
        # resolved object — _apply_instance_overlay already does the
        # merge, so equality here means the role explicitly set the
        # value and the overlay declared a different one.
        if resolved.base_url and overlay_entry.get("base_url") and resolved.base_url != overlay_entry.get("base_url"):
            dup_warns.append(
                f"{component or 'llm'}: base_url role={resolved.base_url!r} "
                f"overlay={overlay_entry['base_url']!r} (role wins)"
            )
        # Bedrock/Vertex/Azure: compare each scalar field where both
        # sides have a value. The overlay value is dead config.
        role_b = getattr(resolved, "bedrock", None)
        ov_b = overlay_entry.get("bedrock") or {}
        if role_b is not None and isinstance(ov_b, dict):
            for fld in ("region", "auth_mode", "profile_name", "inference_profile"):
                rv = (getattr(role_b, fld, "") or "").strip()
                ov = str(ov_b.get(fld) or "").strip()
                if rv and ov and rv != ov:
                    dup_warns.append(f"{component or 'llm'}: bedrock.{fld} role={rv!r} overlay={ov!r} (role wins)")
        role_v = getattr(resolved, "vertex", None)
        ov_v = overlay_entry.get("vertex") or {}
        if role_v is not None and isinstance(ov_v, dict):
            for fld in ("project_id", "region", "auth_mode", "service_account_json_env"):
                rv = (getattr(role_v, fld, "") or "").strip()
                ov = str(ov_v.get(fld) or "").strip()
                if rv and ov and rv != ov:
                    dup_warns.append(f"{component or 'llm'}: vertex.{fld} role={rv!r} overlay={ov!r} (role wins)")
        role_a = getattr(resolved, "azure", None)
        ov_a = overlay_entry.get("azure") or {}
        if role_a is not None and isinstance(ov_a, dict):
            for fld in ("endpoint", "api_version", "auth_mode"):
                rv = (getattr(role_a, fld, "") or "").strip()
                ov = str(ov_a.get(fld) or "").strip()
                if rv and ov and rv != ov:
                    dup_warns.append(f"{component or 'llm'}: azure.{fld} role={rv!r} overlay={ov!r} (role wins)")
    if tls_warns:
        _emit(
            "warn",
            label,
            "instances declare both ca_cert_pem and insecure_skip_verify: " + ", ".join(tls_warns),
            r=r,
        )
    if family_warns:
        _emit(
            "warn",
            label,
            "overlay sub-block family does not match base_provider_type: " + "; ".join(family_warns),
            r=r,
        )
    if auth_warns:
        _emit(
            "warn",
            label,
            "overlay declares unrecognized auth_mode: " + "; ".join(auth_warns),
            r=r,
        )
    if domain_warns:
        _emit(
            "warn",
            label,
            "base_url host not declared in domains (gateway cannot resolve "
            "the overlay from inbound URL): " + "; ".join(domain_warns),
            r=r,
        )
    if dup_warns:
        _emit(
            "warn",
            label,
            "role and overlay disagree (role wins, overlay value is dead config): " + "; ".join(dup_warns),
            r=r,
        )
    if tls_warns or family_warns or auth_warns or domain_warns or dup_warns:
        return
    _emit("pass", label, f"{len(providers)} overlay entries OK", r=r)


# Default model used for the Anthropic auth probe when the configured model
# is not an Anthropic model. The probe sends max_tokens=1 so cost is
# negligible; any valid model id accepted by the account works. We pick a
# stable identifier that the OpenClaw docs list as generally available.
# Operators running against an older plan can override via
# DEFENSECLAW_ANTHROPIC_PROBE_MODEL.
_ANTHROPIC_DEFAULT_PROBE_MODEL = "claude-3-5-haiku-latest"


def _anthropic_probe_model(configured_model: str) -> str:
    if configured_model.startswith("anthropic/"):
        # Use the model the operator actually intends to call — avoids a
        # surprising "valid key, but model not enabled" 403 when the
        # default probe model isn't in the account's allowed list.
        return configured_model.split("/", 1)[1]
    override = (envvars.lookup("DEFENSECLAW_ANTHROPIC_PROBE_MODEL") or "").strip()
    if override:
        return override
    return _ANTHROPIC_DEFAULT_PROBE_MODEL


# Default model used for the Anthropic auth probe when the configured model
# is not an Anthropic model. The probe sends max_tokens=1 so cost is
# negligible; any valid model id accepted by the account works. We pick a
# stable identifier that the OpenClaw docs list as generally available.
# Operators running against an older plan can override via
# DEFENSECLAW_ANTHROPIC_PROBE_MODEL.
_ANTHROPIC_DEFAULT_PROBE_MODEL = "claude-3-5-haiku-latest"


def _verify_anthropic(api_key: str, r: _DoctorResult, configured_model: str = "") -> None:
    probe_model = _anthropic_probe_model(configured_model)
    payload = json.dumps(
        {
            "model": probe_model,
            "max_tokens": 1,
            "messages": [{"role": "user", "content": "ping"}],
        }
    ).encode()
    code, body = _http_probe(
        "https://api.anthropic.com/v1/messages",
        method="POST",
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        body=payload,
        timeout=15.0,
    )
    if code == 200:
        _emit("pass", "LLM API key (Anthropic)", "authenticated successfully", r=r)
    elif code == 401:
        _emit("fail", "LLM API key (Anthropic)", "invalid key (401 Unauthorized)", r=r)
    elif code == 403:
        _emit("fail", "LLM API key (Anthropic)", "forbidden (403) — key may be revoked or restricted", r=r)
    elif code == 429:
        _emit("pass", "LLM API key (Anthropic)", "authenticated (rate limited, but key is valid)", r=r)
    elif code == 400:
        _emit("pass", "LLM API key (Anthropic)", "authenticated (model/request error, but key accepted)", r=r)
    elif code == 0:
        _emit("warn", "LLM API key (Anthropic)", f"could not reach api.anthropic.com: {body}", r=r)
    else:
        try:
            err_body = json.loads(body)
            msg = err_body.get("error", {}).get("message", body[:120])
        except (json.JSONDecodeError, TypeError):
            msg = body[:120]
        _emit("fail", "LLM API key (Anthropic)", f"HTTP {code}: {msg}", r=r)


def _verify_openai(api_key: str, r: _DoctorResult) -> None:
    code, body = _http_probe(
        "https://api.openai.com/v1/models",
        method="GET",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=10.0,
    )
    if code == 200:
        _emit("pass", "LLM API key (OpenAI)", "authenticated successfully", r=r)
    elif code == 401:
        _emit("fail", "LLM API key (OpenAI)", "invalid key (401 Unauthorized)", r=r)
    elif code == 0:
        _emit("warn", "LLM API key (OpenAI)", f"could not reach api.openai.com: {body}", r=r)
    else:
        _emit("fail", "LLM API key (OpenAI)", f"HTTP {code}", r=r)


# Region used when we have to probe Bedrock but no region is pinned on
# the resolved LLM config or in the environment. us-east-1 has the
# broadest Bedrock foundation-model availability, which is what the
# probe queries — a key that's valid in another region still returns
# 200 here because the listFoundationModels endpoint is bearer-token
# authed, not region-scoped auth. Operators running Bedrock in an
# isolated partition (GovCloud etc.) should override via AWS_REGION.
_BEDROCK_DEFAULT_REGION = "us-east-1"


def _bedrock_region() -> str:
    for env_var in ("AWS_REGION", "AWS_REGION_NAME", "AWS_DEFAULT_REGION"):
        val = os.environ.get(env_var, "").strip()
        if val:
            return val
    return _BEDROCK_DEFAULT_REGION


def _verify_bedrock(api_key: str, r: _DoctorResult, *, key_env: str = "DEFENSECLAW_LLM_KEY") -> None:
    """Verify an AWS Bedrock API key (short-term ABSK bearer token).

    LiteLLM and the DefenseClaw scanner bridge authenticate to Bedrock
    via ``Authorization: Bearer <ABSK…>`` — the short-term API key
    format AWS introduced alongside GA of Bedrock. That's a different
    auth path from the long-term SigV4 ``AKIA…`` key-id / secret pair:

    * ``ABSK…`` (long-term) and ``bedrock-api-key-…`` (short-term, from
      the AWS token generator) → bearer token, verifiable with a single GET.
    * ``AKIA…``  → SigV4 credentials; we can't verify without signing,
                  which would pull in botocore just for the doctor.
                  Emit a ``warn`` pointing at ``aws sts get-caller-identity``.
    * anything else → not a Bedrock key shape; warn with a next step
                      (Bedrock rejects it with "Must start with pre-defined
                      prefix", GAP-2195), and don't probe it.

    The foundation-models list endpoint is a cheap GET that returns
    the list of models enabled for the account. ``200`` confirms auth
    is working end-to-end; ``401/403`` flags a bad or scoped-out key
    before the operator discovers it at scan time.
    """
    if api_key.startswith("AKIA") or api_key.startswith("ASIA"):
        _emit(
            "warn",
            "LLM API key (Bedrock)",
            "AWS SigV4 credentials detected — doctor skips signed probes; run 'aws sts get-caller-identity' to verify.",
            r=r,
        )
        return
    if not api_key.startswith(("ABSK", "bedrock-api-key-")):
        _emit(
            "warn",
            "LLM API key (Bedrock)",
            f"key is set ({len(api_key)} chars) but does not look like a Bedrock API key "
            "(ABSK... or bedrock-api-key-...), so it is not checked",
            r=r,
            remediation=(
                f"replace it: defenseclaw keys set {key_env} --value-stdin "
                "(or defenseclaw setup llm), then defenseclaw-gateway restart"
            ),
        )
        return
    region = _bedrock_region()
    url = f"https://bedrock.{region}.amazonaws.com/foundation-models"
    code, body = _http_probe(
        url,
        method="GET",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=10.0,
    )
    if code == 200:
        _emit("pass", "LLM API key (Bedrock)", f"authenticated successfully ({region})", r=r)
    elif code == 401:
        _emit("fail", "LLM API key (Bedrock)", "invalid key (401 Unauthorized)", r=r)
    elif code == 403 and _bedrock_403_is_permission_denial(body):
        # The token authenticated, but the IAM policy doesn't grant
        # bedrock:ListFoundationModels. That's a policy problem, not a key
        # problem — downgrade to warn so the scan still runs (the scanner
        # uses InvokeModel, which may be permitted even when List is not).
        _emit(
            "warn",
            "LLM API key (Bedrock)",
            "403 Forbidden — key authenticates but lacks bedrock:ListFoundationModels; InvokeModel may still work.",
            r=r,
        )
    elif code == 403:
        # Bedrock answers an expired or invalid bearer key with 403
        # ("Authentication failed: Please make sure your API Key is valid."),
        # which InvokeModel rejects the same way (GAP-2108).
        _emit(
            "fail",
            "LLM API key (Bedrock)",
            f"key rejected (403 Forbidden: {_bedrock_error_message(body)}); it is expired or invalid",
            r=r,
            remediation=(
                f"replace it: defenseclaw keys set {key_env} --value-stdin "
                "(or defenseclaw setup llm), then defenseclaw-gateway restart"
            ),
        )
    elif code == 0:
        _emit(
            "warn",
            "LLM API key (Bedrock)",
            f"could not reach bedrock.{region}.amazonaws.com: {body}",
            r=r,
        )
    else:
        _emit("fail", "LLM API key (Bedrock)", f"HTTP {code}", r=r)


def _bedrock_403_is_permission_denial(body: str) -> bool:
    """True when a Bedrock 403 is an IAM denial, not a rejected key (GAP-2108)."""
    low = (body or "").lower()
    return any(m in low for m in ("not authorized to perform", "accessdenied", "access denied"))


def _bedrock_error_message(body: str) -> str:
    """The ``Message`` of a Bedrock error body, short and single-line."""
    try:
        data = json.loads(body or "")
    except ValueError:
        data = None
    msg = ""
    if isinstance(data, dict):
        msg = str(data.get("Message") or data.get("message") or "")
    msg = " ".join((msg or body or "no detail").split())
    return msg[:160]


def _check_cisco_ai_defense(cfg, r: _DoctorResult) -> None:
    gc = cfg.guardrail
    if not gc.enabled or gc.scanner_mode not in ("remote", "both"):
        _emit("skip", "Cisco AI Defense", "not configured for remote scanning", r=r)
        return

    endpoint = cfg.cisco_ai_defense.endpoint
    key_env = cfg.cisco_ai_defense.api_key_env
    if not endpoint:
        _emit("fail", "Cisco AI Defense", "endpoint not configured", r=r)
        return

    dotenv_path = os.path.join(cfg.data_dir, ".env")
    api_key = _resolve_api_key(key_env, dotenv_path) if key_env else cfg.cisco_ai_defense.resolved_api_key()

    if not key_env and not api_key:
        # GAP-0464: a configuration error, not an outage. The gateway builds no
        # AI Defense client without a key, so the remote scan never runs.
        _emit(
            "fail",
            "Cisco AI Defense",
            f"guardrail.scanner_mode is {gc.scanner_mode} but no AI Defense API key is configured "
            "(cisco_ai_defense.api_key_env), so the remote scan never runs; set the key, "
            "or set guardrail.scanner_mode to local",
            r=r,
        )
        return
    if not api_key:
        display = key_env if key_env.isupper() and len(key_env) < 50 else "(env var not configured properly)"
        _emit("fail", "Cisco AI Defense", f"{display} not set", r=r)
        return
    if r.passive:
        _emit(
            "skip",
            "Cisco AI Defense",
            f"{r.passive_reason} checks configuration and credential presence only; endpoint={endpoint}",
            r=r,
        )
        return

    # Probe the actual inspect route the runtime scanner hits rather
    # than /health. Two reasons:
    #
    # 1. Cisco AI Defense authenticates with the
    #    ``X-Cisco-AI-Defense-API-Key`` header, not ``Authorization:
    #    Bearer`` — the gateway-side scanner already sets this (see
    #    internal/gateway/cisco_inspect.go::Inspect). A doctor probe
    #    using the wrong header got 403 on preview deployments even
    #    when the same key worked end-to-end at runtime, which made
    #    the diagnostic actively misleading ("authentication failed"
    #    reported against a perfectly good key).
    #
    # 2. Some AID deployments (notably preview) don't expose an
    #    unauthenticated ``/health`` route at all, so even with the
    #    right header the probe would come back with a 404 / 5xx and
    #    be hard to interpret. The ``/api/v1/inspect/chat`` route is
    #    load-bearing on every deployment because the runtime uses
    #    it, so probing it here exercises the same code path an
    #    operator's real traffic will hit.
    probe_url = endpoint.rstrip("/") + "/api/v1/inspect/chat"
    probe_body = b'{"messages":[{"role":"user","content":"defenseclaw-doctor-probe"}],"metadata":{},"config":{}}'
    code, body = _http_probe(
        probe_url,
        method="POST",
        headers={
            "X-Cisco-AI-Defense-API-Key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body=probe_body,
        timeout=float(cfg.cisco_ai_defense.timeout_ms) / 1000.0,
    )

    if code == 200:
        _emit("pass", "Cisco AI Defense", endpoint, r=r)
    elif code == 401 or code == 403:
        _emit("fail", "Cisco AI Defense", f"authentication failed (HTTP {code})", r=r)
        # AI Defense has three regional deployments (us / eu / preview)
        # and all of them reply with the same opaque "401 invalid api
        # key" body — there's no way for the API itself to tell the
        # operator "your key is for a different region". Surface the
        # endpoint that was probed plus an actionable next step right
        # under the failure so a wrong-region key (the most common
        # post-rotation cause) doesn't get misdiagnosed as a revoked
        # one. Hints are advisory rows: not counted in the result
        # tally and suppressed in JSON mode (consumers there see the
        # endpoint via the spec, not the rendered hint).
        _emit_aid_hint(f"endpoint: {endpoint}")
        _emit_aid_hint("if the key was issued for a different region, run: defenseclaw setup")
    elif code == 0:
        _emit("warn", "Cisco AI Defense", f"endpoint unreachable: {body[:100]}", r=r)
        _emit_aid_hint(f"endpoint: {endpoint}")
    else:
        _emit("warn", "Cisco AI Defense", f"HTTP {code} (unexpected — endpoint responded but not 200)", r=r)
        _emit_aid_hint(f"endpoint: {endpoint}")


def _config_validation_failed(r: _DoctorResult) -> bool:
    """True once this run's Config validation row reported a failure."""
    return any(
        check.get("check_id") == "doctor.config.validation" and check.get("status") == "fail"
        for check in r.checks
    )


def _check_observability(cfg, r: _DoctorResult, *, live_health: dict | None = None) -> None:
    """Inspect v8 status and exercise each enabled Galileo runtime route."""
    from defenseclaw.config import config_path_for_data_dir
    from defenseclaw.config_inspect import ConfigInspectError, ConfigInspectTimeoutError
    from defenseclaw.observability.custody_status import gateway_api_addr, inspect_connector_custody
    from defenseclaw.observability.v8_config import V8ConfigError
    from defenseclaw.observability.v8_status import inspect_v8_operator_status

    config_path = config_path_for_data_dir(cfg.data_dir)
    try:
        status = inspect_v8_operator_status(config_path)
    except ConfigInspectTimeoutError as exc:
        # A busy host, not a bad config (GAP-1621).
        _emit("warn", "Observability plan", f"{exc}; re-run defenseclaw doctor", r=r)
        return
    except (ConfigInspectError, V8ConfigError, ValueError) as exc:
        if _config_validation_failed(r):
            # The Config validation row already names the field and its fix;
            # one bad value is one failure (GAP-1662).
            _emit(
                "skip",
                "Observability plan",
                "not evaluated until config.yaml validates (see the Config validation row above)",
                r=r,
            )
            return
        _emit("fail", "Observability plan", str(exc), r=r)
        return
    except OSError as exc:
        # A full volume prevents temporary effective-plan snapshots.
        import errno

        if exc.errno == errno.ENOSPC or "No usable temporary directory" in str(exc):
            try:
                full = os.statvfs(cfg.data_dir).f_bavail == 0
            except (OSError, AttributeError):
                full = exc.errno == errno.ENOSPC
            if full:
                _emit(
                    "skip", "Observability plan",
                    "skipped because the disk is full; free space and rerun defenseclaw doctor", r=r,
                )
                return
        # A config or snapshot the account cannot read or protect is a
        # finding, not a crash of the whole report.
        _emit("fail", "Observability plan", f"cannot inspect the configuration: {exc}", r=r)
        return
    from defenseclaw.commands.cmd_status import _enterprise_profile

    _check_observability_v8_status(
        status,
        r,
        live_health=live_health,
        audit_db=str(getattr(cfg, "audit_db", "") or ""),
        secure_client=_enterprise_profile(cfg) == "secure_client",
    )
    _check_connector_export_custody(
        inspect_connector_custody(
            status.local_path or getattr(cfg, "audit_db", os.path.join(cfg.data_dir, "audit.db")),
            cfg.data_dir,
            api_addr=gateway_api_addr(cfg),
        ),
        r,
        configured=_otlp_configured_connectors(cfg),
        gateway_addr=gateway_api_addr(cfg),
        native_export_expected=_enterprise_profile(cfg) in {"standalone", "secure_client"},
    )
    _check_galileo_trace_canaries(
        status,
        r,
        config_path=str(config_path),
        data_dir=cfg.data_dir,
    )


def _native_drop_remediation(connector: str, state: str) -> str:
    """Next step for a connector whose native OTLP batches were dropped."""
    if state not in {"partial_drop_only", "all_drop_only"}:
        return ""
    connector = "claude-code" if connector == "claudecode" else connector
    return (
        "the gateway dropped those records as invalid or unattributed (hook telemetry is not affected); "
        f"if it keeps growing, run 'defenseclaw setup {connector}' to rewrite the native exporter "
        "and 'defenseclaw observability plan' to review the routes"
    )


def _warnings_label(count: int) -> str:
    """'1 warning', '2 warnings' for the Health summary (GAP-1913)."""
    return f"{count} warning" if count == 1 else f"{count} warnings"


def _otlp_configured_connectors(cfg) -> set[str] | None:
    """Connectors set up now (host and sandbox), or None when unknown."""
    for name in ("policy_connectors", "active_connectors"):
        getter = getattr(cfg, name, None)
        if callable(getter):
            try:
                return {normalize(str(c)) for c in getter() if str(c).strip()}
            except Exception:  # noqa: BLE001 - unknown: keep every row.
                return None
    return None


def _claude_exporter_reaches_gateway(gateway_addr: str) -> bool:
    """Check the effective user exporter before describing its custody."""
    from urllib.parse import urlsplit

    from defenseclaw.connector_paths import claude_settings_paths

    if not gateway_addr:
        return False
    try:
        path = claude_settings_paths()[0]
        with open(path, "rb") as stream:
            settings = json.loads(stream.read(1024 * 1024 + 1))
        endpoint = settings.get("env", {}).get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
        url = urlsplit(endpoint)
        return url.scheme == "http" and url.netloc == gateway_addr and url.path.rstrip("/") in {"", "/v1/logs"}
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _check_connector_export_custody(
    report, r: _DoctorResult, *, configured: set[str] | None = None, gateway_addr: str = "",
    native_export_expected: bool = True,
) -> None:
    """Render per-instance custody and bounded native-ingest evidence.

    This is intentionally diagnostic only. In particular, doctor never edits
    a connector exporter, and an ``external`` row is the expected result for
    a migrated connector until the operator runs explicit managed setup.

    ``configured`` (when known) limits the rows to connectors set up now:
    the evidence outlives ``setup remove``, and advising setup for a removed
    connector would undo the removal (GAP-1931).
    """

    if report.state != "available":
        _emit(
            "skip",
            "Connector export custody",
            f"unavailable ({report.reason}); correlation remains active for received telemetry",
            r=r,
        )
        return
    if not report.instances:
        _emit(
            "skip",
            "Connector export custody",
            "no connector instance has emitted correlation evidence yet",
            r=r,
        )
    from defenseclaw.observability.custody_status import native_evidence_row_limit, summarize_native_delivery

    delivery_rows = iter(summarize_native_delivery(report).connectors)
    removed: list[str] = []
    idle: dict[str, int] = {}
    for item in report.instances:
        suffix = "" if item.default else f"/{item.connector_instance_id[:8]}"
        label = f"Connector OTLP: {item.connector}{suffix}"
        delivery = None if item.custody == "hook_only" else next(delivery_rows)
        if configured is not None and normalize(item.connector) not in configured:
            if item.connector not in removed:
                removed.append(item.connector)
            continue
        if (
            not item.default
            and (delivery is None or delivery.state == "no_evidence")
            and item.credential_state not in {"invalid", "recovered"}
        ):
            # An additional instance (one per OpenShell sandbox run) with no
            # evidence is an idle or deleted sandbox, not a custody problem:
            # fold it into one line per connector, as status does (GAP-2097).
            # Hook-only ones fold too: they are the same past runs (GAP-2104).
            idle[item.connector] = idle.get(item.connector, 0) + 1
            continue
        if (
            not native_export_expected
            and item.default
            and item.connector in {"codex", "claudecode"}
            and item.custody in {"defenseclaw", "external"}
        ):
            # Upgrades retain native-exporter receipts already in the audit
            # ledger. Per-user setup removes that unsafe TCP exporter, so a
            # historical row cannot justify reinstalling it (GAP-0775).
            credential_problem = item.credential_state == "invalid"
            _emit(
                "warn" if credential_problem else "pass",
                label,
                f"historical custody={item.custody}; no DefenseClaw native exporter is expected "
                "in this per-user profile; hook telemetry remains active",
                r=r,
                remediation=(
                    "restart agents and background servers launched before the upgrade to discard their "
                    "in-memory exporter"
                    if credential_problem else ""
                ),
            )
            continue
        if item.custody == "external":
            if item.connector == "claudecode" and _claude_exporter_reaches_gateway(gateway_addr):
                # Same delivery rule as custody=defenseclaw: a stream whose
                # every batch was dropped lost data, it is no pass (GAP-1229).
                tag = "pass"
                remediation = _native_drop_remediation(item.connector, delivery.state)
                if item.credential_state == "invalid":
                    tag, remediation = "fail", "rerun defenseclaw setup claude-code"
                elif delivery.state == "all_drop_only":
                    tag = "fail"
                elif delivery.state == "partial_drop_only":
                    tag = "warn"
                _emit(
                    tag, label,
                    "native exporter points at this gateway; " + delivery.detail,
                    r=r,
                    remediation=remediation,
                )
                continue
            tag = "warn"
            if delivery.state == "unmapped_only":
                # The exporter does reach this gateway; custody turns to
                # defenseclaw with the first record DefenseClaw maps, so
                # setup is not the next step (GAP-1664).
                conditions = ["native exporter reaches this gateway; custody is confirmed by its first mapped record"]
            else:
                conditions = [
                    "native exporter bypasses DefenseClaw",
                    "migration left its endpoint and credentials untouched",
                    "run explicit managed connector setup to opt in",
                ]
            if item.credential_state == "invalid":
                tag = "fail"
                conditions.append(f"invalid credentials observed ({item.authentication_failures} recent failures)")
            elif item.credential_state == "recovered":
                conditions.append(f"credentials recovered after {item.authentication_failures} recent failures")
            if delivery.state == "all_drop_only":
                tag = "fail"
            conditions.append(delivery.detail)
            remediation = (
                "to send it through DefenseClaw, run 'defenseclaw setup "
                f"{'claude-code' if item.connector == 'claudecode' else item.connector}'"
            )
            if delivery.state == "unmapped_only" and item.credential_state != "invalid":
                remediation = "use the agent until a model call succeeds, then rerun 'defenseclaw doctor'"
            _emit(
                tag,
                label,
                "custody=external; " + "; ".join(conditions),
                r=r,
                remediation=remediation,
            )
            continue
        if item.custody == "hook_only":
            _emit(
                "pass",
                label,
                "custody=hook_only; no native exporter is expected; correlation remains active on hook telemetry",
                r=r,
            )
            continue

        tag = "pass"
        conditions: list[str] = []
        setup_name = "claude-code" if item.connector == "claudecode" else item.connector
        if item.managed_config_state == "drifted":
            # The file changed after setup: agents such as Codex write their
            # own settings to it. Teardown then removes only DefenseClaw's
            # entries, so this is not a failure; setup re-applies them and
            # records the file again (GAP-1448, GAP-0043). The remedy goes on
            # the row's Next step line, not in the detail (GAP-0076).
            tag = "warn"
            conditions.append("managed-exporter drift detected (the file changed after setup)")
        elif item.managed_config_state == "unverifiable":
            tag = "warn"
            conditions.append("managed-exporter state is unverifiable")
        elif item.managed_config_state == "verified":
            conditions.append(f"managed-exporter verified ({item.managed_config_files} files)")
        elif item.managed_config_state == "untracked":
            conditions.append(
                "no exporter setup record to compare, so drift is not checked; "
                f"run 'defenseclaw setup {setup_name}' to record one"
            )
        else:
            conditions.append(f"managed-exporter={item.managed_config_state}")

        if item.credential_state == "invalid":
            tag = "fail"
            conditions.append(f"invalid credentials observed ({item.authentication_failures} recent failures)")
        elif item.credential_state == "recovered":
            if tag == "pass":
                tag = "warn"
            conditions.append(f"credentials recovered after {item.authentication_failures} recent failures")
        else:
            conditions.append("credentials=no recent failure")

        if delivery.state == "all_drop_only":
            tag = "fail"
        elif delivery.state == "partial_drop_only":
            if tag == "pass":
                tag = "warn"
        conditions.append(delivery.detail)
        remediation = _native_drop_remediation(item.connector, delivery.state)
        if not remediation and tag != "pass":
            if item.managed_config_state == "drifted":
                remediation = f"run 'defenseclaw setup {setup_name}' to re-apply"
            else:
                remediation = (
                    f"run 'defenseclaw setup {setup_name}' to rewrite the native exporter, "
                    "then rerun 'defenseclaw doctor'"
                )
        _emit(
            tag,
            label,
            f"custody=defenseclaw; profile={item.profile_version}; " + "; ".join(conditions),
            r=r,
            remediation=remediation,
        )

    for connector, count in idle.items():
        noun = "instance" if count == 1 else "instances"
        _emit(
            "pass",
            f"Connector OTLP: {connector} ({count} additional {noun})",
            "inactive (for example past sandbox runs); no recent native delivery evidence, nothing to do",
            r=r,
        )
    if removed:
        _emit(
            "skip",
            "Connector OTLP: not configured",
            "telemetry history only, not checked: " + ", ".join(removed),
            r=r,
        )
    if report.unattributed_authentication_failures:
        _emit_unattributed_otlp_credentials(report, r)
    if report.event_rows_truncated:
        # A busy install passes the read cap every day; the newest events
        # are a fair sample and there is nothing to do (GAP-2555).
        _emit(
            "pass",
            "Connector OTLP evidence",
            f"busy install: counts cover the newest {native_evidence_row_limit()} events "
            f"of the last {report.observation_window_hours} h; nothing to do",
            r=r,
        )


def _short_age(seconds: float) -> str:
    """Compact age for a doctor row: 'under a minute', '12 min', '23 h' or '3 d'."""
    if seconds < 60:
        return "under a minute"
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    return f"{hours} h" if hours < 48 else f"{hours // 24} d"


def _emit_unattributed_otlp_credentials(report, r: _DoctorResult, *, now=None) -> None:
    """Rejected OTLP attempts no trusted connector owns (GAP-2294).

    The count covers a rolling window, so the row names the window and the
    age of the last attempt. A rejected request has no trusted sender identity,
    so it cannot show that a configured exporter needs to be rewritten.
    """
    from defenseclaw.observability.custody_status import _format_time, _parse_time

    count = report.unattributed_authentication_failures
    window = int(getattr(report, "observation_window_hours", 0) or 24)
    noun = "attempt" if count == 1 else "attempts"
    last = _parse_time(report.last_unattributed_authentication_failure)
    current = now or datetime.now(timezone.utc)
    age = (current - last).total_seconds() if last else None
    if age is None:
        when = "last attempt time unknown"
    else:
        when = f"last {_short_age(age)} ago ({_format_time(last)})"
    detail = (
        f"{count} rejected OTLP {noun} in the last {window} h, {when}; "
        "the sender had no valid DefenseClaw token, so nothing was stored or attributed to a connector"
    )
    if age is not None and age > 3600:
        clears = _format_time(last + timedelta(hours=window))
        remediation = (
            "no new attempts in the last hour; this row clears on its own at "
            f"{clears} if none arrive. Re-running setup does not clear it. "
            "If 'defenseclaw doctor' later shows a newer 'last', look for a stale "
            "OTEL_EXPORTER_OTLP_* setting in a shell profile or agent config"
        )
    else:
        # A running agent keeps the token it started with, but a rejected
        # route might also be a peer probe (GAP-0803). Neither proves that
        # the installed exporter is wrong.
        remediation = (
            "attempts are recent, but a rejected route does not prove an installed exporter is broken. "
            "An agent that was already running when its DefenseClaw token "
            "changed (an upgrade, a rollback, 'defenseclaw setup' or 'setup rotate-token') keeps sending the old "
            "token until it restarts: restart your agents and their background servers (Codex's "
            "app-server outlives its sessions: run 'codex app-server daemon restart'). "
            "If the count keeps growing, inspect which process sends OTLP to the gateway port and "
            "check any stale OTEL_EXPORTER_OTLP_* setting before changing agent configuration"
        )
    _emit("warn", "Native OTLP credentials", detail, r=r, remediation=remediation)


def _local_observability_stack_stopped(
    destination, live, tag: str, *, secure_client: bool = False
) -> bool:
    """Whether a failing route is only the bundled local stack being stopped.

    The stack runs in Docker and is often down on purpose (Docker quit, a
    reboot). A failure counts only while the stack is up (its Grafana
    answers on 127.0.0.1:3000) or the failure is not a connection one.
    """
    from defenseclaw.platform_support import is_local_observability_stack_destination

    if not is_local_observability_stack_destination(name=destination.name, preset_id=destination.preset):
        return False
    endpoint = str(getattr(destination, "endpoint", "") or "").strip()
    if endpoint and not secure_client:
        try:
            parsed = urllib.parse.urlsplit(endpoint if "://" in endpoint else f"//{endpoint}")
            host = (parsed.hostname or "").lower()
        except ValueError:
            return False
        if host not in {"localhost", "127.0.0.1", "::1"}:
            return False
    failing = tag == "fail" or live.circuit_state == "open"
    if not failing or live.last_failure_class in {"authentication", "permanent_payload", "unsafe_endpoint"}:
        return False
    try:
        with socket.create_connection(("127.0.0.1", 3000), timeout=0.25):
            return False
    except OSError:
        return True


def _destination_remediation(destination, live) -> str:
    """Next step for a Destination row that warns or fails."""
    name = shlex.quote(destination.name)
    test = f"'defenseclaw observability destination test {name}'"
    if live is None:
        return "start the gateway ('defenseclaw-gateway start') so doctor can read live delivery health"
    if live.circuit_state == "open":
        return ""  # the row already says what to do
    state = live.state or "unavailable"
    if state in {"initializing", "draining"}:
        return (
            f"the gateway is still {state} this route; run 'defenseclaw doctor' again in a minute, "
            f"and if it stays {state}, run {test}"
        )
    target = f" at {destination.endpoint}" if destination.endpoint else ""
    return (
        f"check that the collector{target} is running and reachable from this machine ({test}), "
        "then run 'defenseclaw-gateway restart'. The test connects directly; the gateway uses the "
        "proxy it was started with (HTTPS_PROXY/NO_PROXY), so if the test passes, restart the "
        "gateway from a shell with the right proxy settings and check gateway.log. To stop using "
        f"this route, run 'defenseclaw setup observability disable {name}'"
    )


def _galileo_canary_remediation(failure_class: str, destination_name: str) -> str:
    """Next step for a failed Galileo canary row."""
    if failure_class == "gateway_unavailable":
        return "start the gateway with 'defenseclaw-gateway start', then run 'defenseclaw doctor' again"
    test = f"'defenseclaw observability destination test {shlex.quote(destination_name)}'"
    if failure_class == "delivery_failed":
        return (
            f"{test} connects directly, so it can pass while the gateway still cannot deliver. "
            "Check the Galileo credentials and endpoint ('defenseclaw setup galileo') and the "
            "gateway's proxy settings (HTTPS_PROXY/NO_PROXY), then run 'defenseclaw-gateway restart' "
            "from a shell with the right proxy settings, check gateway.log, and run 'defenseclaw doctor' again"
        )
    return f"run {test} to check the route"


def _check_galileo_trace_canaries(
    status,
    r: _DoctorResult,
    *,
    config_path: str,
    data_dir: str,
) -> None:
    """Emit real canaries up to the automatic enabled-Galileo limit."""

    from defenseclaw.observability.trace_canary import TraceCanaryError, run_trace_canary

    destinations = [
        destination
        for destination in status.destinations
        if destination.enabled and getattr(destination, "preset", "") == "galileo"
    ]
    if r.passive:
        if destinations:
            _emit(
                "skip",
                "Galileo canaries",
                f"{r.passive_reason} does not send synthetic traces; configured={len(destinations)}",
                r=r,
            )
        return
    if destinations and r.gateway_down == "stopped":
        _emit("skip", "Galileo canaries", _NEEDS_RUNNING_GATEWAY, r=r)
        return
    for destination in destinations[:_DOCTOR_GALILEO_CANARY_LIMIT]:
        label = f"Galileo canary: {destination.name}"
        try:
            result = run_trace_canary(
                destination=destination.name,
                config_path=config_path,
                data_dir=data_dir,
                timeout=15.0,
            )
        except TraceCanaryError as exc:
            _emit(
                "fail",
                label,
                f"{exc.failure_class}: {exc.message}",
                r=r,
                remediation=_galileo_canary_remediation(exc.failure_class, destination.name),
            )
            continue
        _emit(
            "pass",
            label,
            f"acknowledged; trace_id={result.trace_id}; generation={result.generation}",
            r=r,
        )
    remaining = len(destinations) - _DOCTOR_GALILEO_CANARY_LIMIT
    if remaining > 0:
        _emit(
            "warn",
            "Galileo canary coverage",
            f"untested={remaining}; automatic_limit={_DOCTOR_GALILEO_CANARY_LIMIT}; "
            "remaining enabled routes retain bounded runtime-health checks",
            r=r,
        )


def _check_observability_v8_status(
    status,
    r: _DoctorResult,
    *,
    live_health: dict | None = None,
    audit_db: str = "",
    secure_client: bool = False,
) -> None:
    """Render one canonical v8 operator snapshot into doctor checks."""

    from defenseclaw.observability.v8_status import (
        destination_health_from_gateway,
        local_collector_opt_in_destination,
        retention_health_from_gateway,
    )

    retention = status.retention_label
    local_path = status.local_path or "built-in data directory"
    write_failure, write_next_step, disk_freed = _audit_write_failure(live_health, audit_db)
    local_detail = f"retention={retention}; path={local_path}"
    local_tag = "warn" if status.unbounded_retention else "pass"
    if write_failure:
        local_detail += f"; {write_failure}"
        local_tag = "warn" if disk_freed else "fail"
    _emit(
        local_tag,
        "Local SQLite",
        local_detail,
        r=r,
        remediation=write_next_step,
    )
    if status.judge_bodies_path:
        # The store sits outside every redaction profile; say so (GAP-1693).
        capture = (
            "enabled (raw judge text, not redacted; turn off with guardrail.retain_judge_bodies: false)"
            if status.judge_bodies_enabled
            else "disabled"
        )
        _emit(
            "pass",
            "Judge-body store",
            f"capture={capture}; retention={retention}; path={status.judge_bodies_path}",
            r=r,
        )

    destination_health = destination_health_from_gateway(live_health)
    for destination in status.destinations:
        signals = ",".join(destination.selected_signals) or "none"
        detail = (
            f"kind={destination.kind}; signals={signals}; policy={destination.policy_form}; "
            f"buckets={len(destination.buckets)}; redaction={destination.redaction_label}; "
            f"limits={destination.delivery_limits_label}"
        )
        if destination.endpoint:
            detail += f"; target={destination.endpoint}"
        live = destination_health.get(destination.name)
        tag = "pass" if destination.enabled else "skip"
        local_stack_stopped = False
        sqlite_write_failure = bool(destination.enabled and destination.kind == "sqlite" and write_failure)
        if sqlite_write_failure:
            # The sink's own counters lag the gateway's audit-write failure
            # (healthy, 0 consecutive failures), so leave them out and say
            # what the telemetry row says (GAP-1984, GAP-2002).
            tag = "warn" if disk_freed else "fail"
            detail += f"; {write_failure}"
        elif destination.enabled and live is not None:
            live_state = live.state or "unavailable"
            detail += f"; health={live_state}"
            if live.display_reason:
                detail += f"/{live.display_reason}"
            detail += (
                f"; queue={live.queue_label_for(secure_client=secure_client)};"
                f" last={live.activity_label}; circuit={live.circuit_label}"
            )
            if destination.kind == "splunk_hec" and live.last_error_class in {"http_rejected", "hec_ack_rejected"}:
                detail += (
                    "; HEC rejected an event: check that the index exists and the token can write to it; "
                    f"run defenseclaw observability destination test {shlex.quote(destination.name)} --write-probe"
                )
            if live_state == "unavailable" and destination.kind != "sqlite":
                tag = "warn"
            elif live_state in {"degraded", "initializing", "draining"}:
                tag = "warn"
            elif live_state in {"failing", "stopped", "disabled"}:
                tag = "fail"
            if live.circuit_state == "half_open":
                tag = "warn"
                detail += "; awaiting or running one bounded recovery probe"
            local_stack_stopped = _local_observability_stack_stopped(
                destination, live, tag, secure_client=secure_client
            )
            if local_stack_stopped:
                # Nothing to repair: the bundled stack is not running, and
                # local SQLite keeps every record meanwhile.
                tag = "warn"
                detail += "; the local observability stack is not running"
            elif live.circuit_state == "open":
                if live.last_failure_class in {
                    "authentication",
                    "permanent_payload",
                    "unsafe_endpoint",
                }:
                    tag = "fail"
                else:
                    tag = "warn"
                destination_arg = shlex.quote(destination.name)
                detail += (
                    "; export work is automatically suppressed while local SQLite "
                    "continues; repair credentials/endpoint and reload the gateway, "
                    "or explicitly disable this optional route with "
                    f"`defenseclaw setup observability disable {destination_arg}`"
                )
        elif destination.enabled and destination.kind != "sqlite" and r.gateway_down == "stopped":
            tag = "skip"
            detail += "; live health " + _NEEDS_RUNNING_GATEWAY
        elif destination.enabled and destination.kind != "sqlite":
            tag = "warn"
            detail += "; health=unavailable; queue=unavailable; last=unavailable"
        next_step = ""
        if local_stack_stopped:
            next_step = (
                "start it: defenseclaw setup local-observability up (Docker must be running), "
                "or stop sending to it: defenseclaw setup observability disable "
                f"{shlex.quote(destination.name)}"
            )
        elif tag in {"warn", "fail"}:
            next_step = write_next_step if sqlite_write_failure else _destination_remediation(destination, live)
        _emit(
            tag,
            f"Destination: {destination.name}",
            detail if destination.enabled else f"disabled; {detail}",
            r=r,
            remediation=next_step,
        )

    retention_state, retention_failure = retention_health_from_gateway(live_health)
    if retention_state:
        detail = retention_state
        if retention_failure:
            detail += f"; failure={retention_failure}"
        if retention_state == "warning":
            from defenseclaw.observability.v8_status import retention_cap_warning_from_gateway

            detail = retention_cap_warning_from_gateway(live_health) or (
                "audit store cap not reached; inspect gateway status"
            )
        _emit(
            "warn" if retention_state in {"warning", "degraded", "stopped"} else "pass",
            "Retention controller",
            detail,
            r=r,
        )

    collected = sum(bool(bucket.collected_signals) for bucket in status.buckets)
    _emit(
        "pass",
        "Bucket catalog",
        f"version={status.bucket_catalog_version}; collected={collected}/{len(status.buckets)}",
        r=r,
    )
    for code, path, summary in status.warnings:
        if local_collector_opt_in_destination(code, path, status.destinations):
            # The operator chose this for a collector on this machine
            # (--plaintext / --allow-private-networks): not a warning.
            _emit(
                "pass",
                f"Observability option: {code}",
                f"{path}: set on purpose for a collector on this machine; no action needed",
                r=r,
            )
            continue
        _emit(
            "warn",
            f"Observability warning: {code}",
            f"{path}: {summary}",
            r=r,
            remediation=_LOCAL_COLLECTOR_OPT_INS.get(code, ""),
        )


_LOCAL_COLLECTOR_OPT_INS = {
    "tls_verification_disabled": (
        "if the collector is not on this machine, add the destination again without --plaintext "
        "(defenseclaw setup observability add ...)"
    ),
    "private_export_network_allowed": (
        "if this was not intended, add the destination again without --allow-private-networks "
        "(defenseclaw setup observability add ...)"
    ),
}


def _endpoint_is_loopback(endpoint: str) -> bool:
    """Whether an exporter endpoint names this machine (shared with setup redaction, GAP-1577)."""
    from defenseclaw.observability.v8_status import endpoint_is_loopback

    return endpoint_is_loopback(endpoint)


def substrate_admin_notifications_off(value) -> bool:
    """``substrate.activity.notifications`` is the administrator's ``off``.

    Same test as Go ``SubstrateActivityConfig.NotificationsOn``: spaces
    trimmed, case ignored (GAP-1020).
    """
    return str(value or "").strip().lower() == "off"


def _substrate_notifier_applies(cfg) -> bool:
    """Whether the notifier row belongs in this doctor run (GAP-1020).

    ``substrate watch`` runs on a person's machine, where substrate.enabled
    (a cluster-only key) is false: the row also shows when the launcher has
    a context file (<DEFENSECLAW_HOME>/substrate/contexts.json, the same
    path as Go ``auth.ContextsPath``).
    """
    if getattr(getattr(cfg, "substrate", None), "enabled", False):
        return True
    from defenseclaw.config import default_data_path

    return (default_data_path() / "substrate" / "contexts.json").is_file()


def _check_substrate_notifier(cfg, r: _DoctorResult, *, system: str | None = None, which=None) -> None:
    """Doctor row for the desktop notifier ``substrate watch`` uses.

    Mirrors the Go ``substrate doctor`` ``notifier`` row: off is a skip, a
    missing tool is a warning with the way to install it, never a failure.
    Go shows that row wherever the launcher runs ``substrate doctor``; here it
    shows where the launcher is set up (a signed-in context file, where
    ``substrate watch`` runs) or on a cluster (substrate.enabled), GAP-1020.
    """
    label = "Substrate notifier"
    try:
        applies = _substrate_notifier_applies(cfg)
    except OSError:
        # The launcher dir exists but cannot be searched (mode 000, a
        # protected parent): Path.is_file() re-raises EACCES on Python
        # 3.11-3.13. A plain row, never a doctor crash (GAP-1045).
        _emit("skip", label, "not checked: the launcher folder cannot be read", r=r)
        return
    if not applies:
        return
    capab = desktop_notification_capability(system)
    note = getattr(cfg, "notifications", None)
    sub = getattr(note, "substrate", None)
    if not capab.supported:
        _emit("skip", label, f"not checked: {capab.unsupported_reason}", r=r)
    elif substrate_admin_notifications_off(getattr(getattr(cfg.substrate, "activity", None), "notifications", "")):
        _emit("skip", label, "an administrator turned notifications off (substrate.activity.notifications: off)", r=r)
    elif not getattr(note, "enabled", False):
        _emit(
            "skip",
            label,
            "desktop notifications are off (notifications.enabled is false); substrate watch prints only",
            r=r,
        )
    elif sub is not None and not (sub.asks or sub.task_end):
        _emit("skip", label, "notifications.substrate.asks and notifications.substrate.task_end are both off", r=r)
    else:
        kwargs = {"which": which} if which is not None else {}
        missing = desktop_notifier_tool_missing(system, **kwargs)
        if not missing:
            _emit("pass", label, f"desktop notifications can be shown with {capab.provider}", r=r)
        else:
            fix = f"install {missing}"
            if capab.system == "linux":
                fix = "install notify-send (Debian and Ubuntu: apt install libnotify-bin; RHEL: dnf install libnotify)"
            _emit(
                "warn",
                label,
                f"{missing} is not installed, so substrate watch cannot show desktop notifications",
                r=r,
                remediation=fix,
            )


def _check_webhooks(cfg, r: _DoctorResult) -> None:
    """Validate every entry in ``webhooks[]`` (notifier webhooks).

    Checks (per entry):

    * SSRF guard — same validation the Go gateway runs at start-up
      (non-http(s) scheme, private/link-local, metadata endpoints).
    * Secret presence — for types that require one (pagerduty, webex,
      signed generic) the ``secret_env`` variable must resolve to a
      non-empty value.
    * Reachability — a best-effort OPTIONS request. We do *not* dispatch
      a synthetic payload here because receivers may page on-call; for
      that use ``defenseclaw setup webhook test <name>`` explicitly.
    """
    try:
        entries = list_webhooks(cfg.data_dir)
    except Exception as exc:
        _emit("warn", "Webhooks", f"could not enumerate webhooks: {exc}", r=r)
        return

    if not entries:
        _emit("skip", "Webhooks", "no webhooks configured", r=r)
        return

    dotenv_path = os.path.join(cfg.data_dir, ".env")
    for v in entries:
        label = f"{v.name} (webhook/{v.type})"

        if not v.enabled:
            _emit("skip", label, "disabled", r=r)
            continue

        try:
            validate_webhook_url(v.url)
        except ValueError as exc:
            _emit("fail", label, f"URL rejected by SSRF guard: {exc}", r=r)
            continue

        # Secret-presence: pagerduty routing key and webex bot token are
        # required at runtime; for generic, an HMAC secret is optional
        # but we warn loudly if the caller wired a secret_env that
        # doesn't resolve.
        if v.secret_env:
            secret_value = _resolve_api_key(v.secret_env, dotenv_path)
            if not secret_value:
                if v.type in ("pagerduty", "webex"):
                    _emit("fail", label, f"env var {v.secret_env!r} is empty", r=r)
                    continue
                _emit("warn", label, f"env var {v.secret_env!r} is empty", r=r)
        elif v.type in ("pagerduty", "webex"):
            _emit("fail", label, "secret_env is required for this type", r=r)
            continue

        if v.type == "webex" and not v.room_id:
            _emit("fail", label, "room_id is required for webex", r=r)
            continue

        # Reachability probe — OPTIONS is the safest, many webhooks
        # reject HEAD. Chat providers typically 405/400/404 on OPTIONS
        # from unknown origins; that still proves the host is live.
        code, body = _http_probe(v.url, method="OPTIONS", timeout=5.0)
        if code == 0:
            _emit("warn", label, f"unreachable: {body[:100]}", r=r)
        elif 500 <= code < 600:
            _emit("warn", label, f"server error (HTTP {code})", r=r)
        else:
            _emit("pass", label, f"reachable (HTTP {code})", r=r)


def _check_virustotal(cfg, r: _DoctorResult) -> None:
    from defenseclaw.scanner import settings as scanner_settings

    sc = cfg.scanners.skill_scanner
    if not scanner_settings.virustotal_enabled(sc):
        _emit("skip", "VirusTotal API", "not enabled", r=r)
        return
    vt_key = sc.resolved_virustotal_api_key()
    if not vt_key:
        env_name = scanner_settings.virustotal_key_env(sc)
        _emit(
            "warn",
            "VirusTotal API",
            f"enabled, but {env_name} is not set",
            r=r,
            remediation=f"run 'defenseclaw keys set {env_name}', or turn VirusTotal off in "
            "'defenseclaw setup skill-scanner'",
        )
        return

    code, _ = _http_probe(
        "https://www.virustotal.com/api/v3/files/upload_url",
        headers={"x-apikey": vt_key},
        timeout=10.0,
    )

    if code == 200:
        _emit("pass", "VirusTotal API", "key valid", r=r)
    elif code == 401 or code == 403:
        _emit("fail", "VirusTotal API", "invalid or unauthorized key", r=r)
    elif code == 0:
        _emit("warn", "VirusTotal API", "could not reach virustotal.com", r=r)
    else:
        _emit("warn", "VirusTotal API", f"HTTP {code}", r=r)


# ---------------------------------------------------------------------------
# Security-overrides check (env-var registry-driven)
# ---------------------------------------------------------------------------

# Severity → doctor-tag mapping. Anything we surface in doctor is at
# minimum a 'warn' because the operator made a deliberate choice; we
# don't want to FAIL on legitimate dev/test overrides. High-impact
# overrides still warn loudly so they stand out in the summary line.
_OVERRIDE_TAG_BY_IMPACT = {
    "high": "warn",
    "medium": "warn",
    "low": "warn",
}


def _check_security_overrides(cfg, r: _DoctorResult) -> None:
    """Surface DEFENSECLAW_* env vars that weaken security defaults.

    Reads the centralized registry (``cli/defenseclaw/envvars.py``) and
    emits one warn per active opt-out so operators can see at a glance
    which bypasses are in effect. Idle installs see a single PASS row
    ("none active") — typical for production deployments.

    Why this matters: the codebase has ~70 ``DEFENSECLAW_*`` env vars
    and several of them (legacy privacy overrides,
    ``DEFENSECLAW_CODEX_LOOPBACK_TRUST``,
    ...) materially weaken security defaults. Without this check an
    operator has no way to spot a forgotten override left over from a
    debugging session.
    """
    try:
        active = active_security_overrides()
    except (FileNotFoundError, ValueError) as exc:
        # Registry load failure is a programmer error (malformed JSON,
        # missing file) — surface it loudly without bringing down the
        # rest of doctor.
        _emit("fail", "Security overrides", f"registry load failed: {exc}", r=r)
        return

    # A managed standalone device ignores these, and any host ignores a
    # Secure-Client-only variable or a deployment pin exported in a user's
    # shell; name them, never values.
    from defenseclaw.config import ignored_deployment_pins
    from defenseclaw.envvars import ignored_in_managed_mode, ignored_off_secure_client

    managed_ignored = set(ignored_in_managed_mode())
    ignored = managed_ignored | set(ignored_off_secure_client()) | set(ignored_deployment_pins())
    if ignored:
        why = (
            "this device is managed, so these have no effect"
            if managed_ignored
            else "this host is not managed and takes these settings from config.yaml, so these have no effect"
        )
        _emit("pass", "Ignored environment overrides", f"{why}: {', '.join(sorted(ignored))}", r=r)
        active = [entry for entry in active if entry.name not in ignored]

    private_env_name = "DEFENSECLAW_ALLOW_PRIVATE_UPSTREAMS"
    active = [entry for entry in active if entry.name != private_env_name]
    configured = getattr(getattr(cfg, "guardrail", None), "allow_private_upstreams", [])
    config_entries = configured if isinstance(configured, (list, tuple)) else []
    env_entries = [] if private_env_name in ignored else os.environ.get(private_env_name, "").split(",")
    private_entries: list[str] = []
    sources: list[str] = []
    for source, values in (("config.yaml", config_entries), ("environment", env_entries)):
        added_source = False
        for value in values:
            normalized = str(value).strip()
            if normalized and normalized not in private_entries:
                private_entries.append(normalized)
                added_source = True
        if added_source:
            sources.append(source)

    if not active and not private_entries:
        _emit("pass", "Security overrides", "none active", r=r)
        return

    if private_entries:
        detail = f"active entries: {', '.join(private_entries)} | impact=high | sources={', '.join(sources)}"
        _emit("warn", "Private upstream allowlist", detail, r=r)

    for entry in active:
        tag = _OVERRIDE_TAG_BY_IMPACT.get(entry.security_impact, "warn")
        # Detail format: "<name>: <purpose-headline> | impact=<level> | <security-note> | fix: <hint>"
        # Split on a true sentence boundary (period + whitespace + capital
        # letter) so that internal periods inside IP literals
        # ("100.64.0.0/10"), filenames (".aws/credentials"), and common
        # abbreviations ("e.g.", "i.e.", "etc.") don't truncate the headline
        # mid-thought.
        sentence_break = re.search(r"\.\s+(?=[A-Z])", entry.purpose)
        purpose_one_liner = (entry.purpose[: sentence_break.start()] if sentence_break else entry.purpose).strip()
        if len(purpose_one_liner) > 100:
            purpose_one_liner = purpose_one_liner[:97] + "..."
        bits = [purpose_one_liner, f"impact={entry.security_impact}"]
        if entry.security_note:
            note = entry.security_note
            if len(note) > 90:
                note = note[:87] + "..."
            bits.append(note)
        if entry.replacement_hint:
            # Truncated replacement hint; full text lives in the
            # auto-generated docs page.
            hint = entry.replacement_hint
            if len(hint) > 80:
                hint = hint[:77] + "..."
            bits.append(f"fix: {hint}")
        detail = f"{entry.name}: " + " | ".join(bits)
        _emit(tag, "Security override", detail, r=r)


# ---------------------------------------------------------------------------
# Main command
# ---------------------------------------------------------------------------


class _VerifiedGatewayRecorder:
    """Doctor's canonical recorder: only the verified gateway gets the token.

    The action fact authenticates with the gateway token. The generic CLI
    recorder dialed whatever listened on the API port, so another account's
    process there received the token although Doctor's own probes refused
    it (#642). This one sends the fact over a connection the verified gateway
    accepted, or not at all.
    """

    def __init__(self, cfg) -> None:
        self._cfg = cfg

    def emit_cli_observability(self, payload) -> None:
        from defenseclaw.logger import CanonicalObservabilityError, CanonicalObservabilityUnavailableError

        token, _token_env, _token_source = _daemon_effective_gateway_token(self._cfg)
        if not token:
            raise CanonicalObservabilityUnavailableError("gateway authentication is unavailable")
        trust = _trusted_gateway_listener(self._cfg)
        if not trust.trusted:
            raise CanonicalObservabilityUnavailableError(trust.detail + _GATEWAY_TOKEN_REFUSED)
        code, detail = _gateway_peer_bound_request(
            _gateway_api_url(self._cfg, "/api/v1/observability/cli"),
            trust,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "X-DC-Auth": f"Bearer {token}",
                "X-DefenseClaw-Client": "python-cli",
                "Content-Type": "application/json",
            },
            body=json.dumps(dict(payload)).encode("utf-8"),
            timeout=10.0,
        )
        if code != 204:
            raise CanonicalObservabilityError(
                f"canonical observability admission was not acknowledged: {code or detail}"
            )

    def close(self) -> None:
        return


def _record_doctor_action(app: AppContext, cfg, r: _DoctorResult, mode: str) -> None:
    """Emit one canonical action fact unless the operator requested passivity."""

    if r.passive:
        return
    from requests import RequestException

    from defenseclaw.logger import CanonicalObservabilityError, Logger

    try:
        logger = app.logger
        if logger is None and _plan_canonical_config_preflight(cfg).state == "noop":
            # Main deliberately avoids Store.init() for Doctor so inspection
            # cannot create a missing database. The canonical recorder is lazy
            # and needs no Store, network, or secret lookup at construction.
            logger = Logger(_VerifiedGatewayRecorder(cfg))
            app.logger = logger
        if logger is None:
            return
        logger.log_action(
            ACTION_DOCTOR,
            mode,
            " ".join(
                (
                    f"run_id={r.run_id}",
                    f"passed={r.passed}",
                    f"failed={r.failed}",
                    f"warned={r.warned}",
                    f"skipped={r.skipped}",
                    f"repairs_applied={r.repair_summary.applied}",
                    f"repairs_failed={r.repair_summary.failed}",
                    f"repairs_blocked={r.repair_summary.blocked}",
                )
            ),
        )
    except (CanonicalObservabilityError, RequestException):
        # Doctor commonly runs precisely because the local gateway is absent,
        # unauthorized, or unhealthy. The best-effort audit fact must never
        # replace the already-rendered health/repair result with a late crash.
        return


@click.command()
@click.option(
    "--json-output",
    "--json",
    "json_out",
    is_flag=True,
    help="Output the schema-v2 health and repair result as JSON",
)
@click.option(
    "--fix",
    "do_fix",
    is_flag=True,
    help=(
        "Plan and repair eligible issues (missing audit state, stale PID files, "
        "gateway token/lifecycle drift, an enabled stopped watchdog, dotenv perms). "
        "Identity and unsupported component/connector decisions remain explicit "
        "and attended. NOTE: repair may START the watchdog or START/RESTART the "
        "gateway sidecar — preview with --dry-run."
    ),
)
@click.option("--yes", "assume_yes", is_flag=True, help="When used with --fix, apply fixes without prompting")
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    help=(
        "When used with --fix, list the fixers that would run without "
        "mutating anything on disk. Useful as a preview step before "
        "approving a real ``--fix --yes`` run from a TUI/CI wrapper."
    ),
)
@click.option(
    "--fix-id",
    "fix_ids",
    multiple=True,
    metavar="REPAIR_ID",
    help=(
        "Apply only the named repair and its declared dependencies (repeatable). "
        "Policy-changing or experimental repairs are never selected by a "
        "blanket --fix --yes."
    ),
)
@click.option(
    "--passive",
    is_flag=True,
    help=(
        "Skip probes that create synthetic telemetry, invoke an LLM, or submit "
        "inspection content. --fix --dry-run is always passive."
    ),
)
@pass_ctx
def doctor(
    app: AppContext,
    json_out: bool,
    do_fix: bool,
    assume_yes: bool,
    dry_run: bool,
    fix_ids: tuple[str, ...] = (),
    passive: bool = False,
) -> None:
    """Verify credentials, endpoints, and connectivity.

    Runs a series of checks against every configured service and API key
    to catch problems before they surface at runtime. On multi-connector
    installs it inventories and runs hook/health checks for every active
    connector (each row tagged ``[<connector>]``), not just the primary.
    For up to four enabled Galileo destinations it emits a content-free
    generated trace and requires an acknowledgement from that exact runtime
    route; additional enabled routes receive a bounded coverage warning.

    Use ``--fix`` to plan and auto-repair applicable issues (stale sidecar PID
    files, a safely absent audit database, missing gateway tokens, token-env
    drift, stopped/stale gateways, an enabled stopped watchdog, dotenv
    permissions, and pristine config backups). Repair may **start the
    watchdog** or **start/restart the gateway sidecar**; a gateway restart
    briefly interrupts in-flight requests. Preview the applicable set first
    with ``--fix --dry-run``. A missing device identity is a
    no-overwrite, custody-bound, explicitly selected attended recovery.
    Select policy-changing work by its exact ``--fix-id``; blanket ``--yes``
    never opts into it. Component release drift and unsupported/untested
    connector versions appear in the repair plan but remain attended
    upgrade/vendor decisions rather than blind unattended mutations.

    ``--passive`` suppresses probes that create telemetry, invoke an LLM, or
    submit inspection content; every dry-run is passive. Doctor no longer
    tears connectors down as part of ``--fix`` (it only *reports*
    inactive-connector residue); run ``defenseclaw-gateway connector teardown
    --connector <name>`` to remove a specific connector. Other destructive or
    ambiguous fixes still require the relevant setup command explicitly.

    Exit codes: 0 = no hard failure, 1 = a failed health check or a
    failed/dependency-blocked repair.
    """
    global _json_mode
    from defenseclaw.doctor_health import begin_installed_version_run, end_installed_version_run

    # One version probe per agent for the whole run, however long it takes (GAP-0723).
    begin_installed_version_run()
    if (click_ctx := click.get_current_context(silent=True)) is not None:
        click_ctx.call_on_close(end_installed_version_run)
        click_ctx.call_on_close(_end_status_document_run)
    if dry_run and not do_fix:
        raise click.UsageError("--dry-run requires --fix")
    if assume_yes and not do_fix:
        raise click.UsageError("--yes requires --fix")
    if fix_ids and not do_fix:
        raise click.UsageError("--fix-id requires --fix")
    if json_out and do_fix and not dry_run and not assume_yes:
        raise click.UsageError("--json-output repair runs require --yes or --dry-run")

    cfg = app.cfg
    mode = "plan" if do_fix and dry_run else "repair" if do_fix else "check"
    r = _DoctorResult(mode=mode, passive=passive or dry_run, list_processes=not passive)
    _json_mode = json_out

    if not json_out:
        ux.echo()
        ux.echo(ux._style("DefenseClaw Doctor", fg="cyan", bold=True))
        ux.echo(ux._style("══════════════════", fg="cyan"))
        ux.echo()

    startup_diagnostics = getattr(app, "doctor_startup_diagnostics", None)
    if startup_diagnostics is not None:
        r.set_section("configuration")
        if not json_out:
            _doctor_subsection("Configuration")
        for check in startup_diagnostics.checks:
            _emit(check.status, check.label, check.detail, r=r)
        if not (do_fix and dry_run):
            _write_doctor_cache(cfg, r)
        if json_out:
            click.echo(json.dumps(r.to_dict(), indent=2))
        else:
            _doctor_subsection("Summary")
            parts = []
            if r.passed:
                parts.append(ux._style(f"{r.passed} passed", fg="green", bold=True))
            if r.failed:
                parts.append(ux._style(f"{r.failed} failed", fg="red", bold=True))
            if r.warned:
                parts.append(ux._style(_warnings_label(r.warned), fg="yellow", bold=True))
            ux.echo("  " + ", ".join(parts))
            ux.echo()
            ux.warn(startup_diagnostics.remediation, indent="  ")
            ux.echo()
        raise SystemExit(1)

    # BENIGN-MAC-05: without config.yaml every later check ran against the
    # built-in defaults (OpenClaw connector, stopped gateway, missing hooks),
    # so an install where `defenseclaw init` never ran read as a broken one
    # with a page of failures and --fix / gateway start hints. Say once that
    # DefenseClaw is not initialized and stop, as `defenseclaw status` does.
    from defenseclaw.config_writer import managed_leftover_config

    leftover = managed_leftover_config()
    if leftover or not _doctor_config_present(cfg):
        raise SystemExit(
            _report_uninitialized_install(
                cfg, r, json_out=json_out, write_cache=not (do_fix and dry_run), leftover=leftover
            )
        )

    if not do_fix and click_ctx is not None:
        # The repair preflight reuses this run's positive validate decision.
        _begin_config_validation_run()
        click_ctx.call_on_close(_end_config_validation_run)

    # The audit database walk only reads; start it now and render its row at
    # the usual position (rel-1-0-10:GAP-0938). Repairs run it inline.
    audit_pool, audit_probe = _prefetch_audit_db_health(cfg) if not do_fix else (None, None)

    # Sandbox doctor is an independent, read-only subprocess. Start it while
    # the earlier sections run, then render its rows at the usual position.
    # Repairs can change the gateway, so only ordinary checks prefetch it.
    sandbox_pool, sandbox_probe = (
        _prefetch_sandbox_report(cfg) if not do_fix else (None, None)
    )

    # Repair first, then diagnose the resulting state.  The former ordering
    # ran fixers after every check, leaving already-repaired failures in the
    # result and forcing a misleading exit 1 until the operator ran Doctor a
    # second time.
    if do_fix:
        r.set_section("repairs")
        if not json_out:
            _doctor_subsection("Auto-fix" + (" (dry-run)" if dry_run else ""))
            _emit_hint(_auto_fix_hint(dry_run))
        _run_fixers_with_lock(
            cfg,
            r,
            assume_yes=assume_yes,
            json_out=json_out,
            dry_run=dry_run,
            fix_ids=fix_ids,
        )

    # The checks share one authenticated /status fetch (after the repairs).
    if click_ctx is not None:
        _begin_status_document_run()

    r.set_section("configuration")
    try:
        _check_config(cfg, r)
        _check_ignored_dotenv_keys(cfg, r)
        _check_sudo_runtime_leftovers(cfg, r)
        _check_vendor_policy_dirs(cfg, r)
        _check_audit_db(cfg, r, prefetched=audit_probe)
    finally:
        if audit_pool is not None:
            audit_pool.shutdown(wait=True)
    _check_inventory_storage(cfg, r)
    _check_device_identity(cfg, r)
    _check_private_file_exposure(cfg, r)
    _check_install_lock(cfg, r)

    # S6.5 — surface the active connector + its configured paths
    # before any scanner runs. Operators routinely point doctor at a
    # config that *thinks* it's running on (say) Codex but actually
    # has stale openclaw.json paths under .openclaw/extensions; a
    # per-connector inventory pass catches that drift.
    if not json_out:
        _doctor_subsection("Connectors")
    r.set_section("connectors")
    active_connector = _active_connector(cfg)
    # Inventory EVERY active connector uniformly — there is no separate
    # "single" vs "multi" rendering. ``_doctor_active_connectors`` returns one
    # name on a single-connector install and N on a fan-out install, so the
    # same loop covers both: each connector gets its own block tagged
    # "[<connector>]" carrying its paths, effective policy, rule pack, and
    # hook contract. On a genuinely unconfigured install it returns ``[]`` and
    # we render an explicit empty state instead of fabricating a phantom
    # "openclaw" row (D3) — the operator should read "nothing is set up", not a
    # never-configured OpenClaw install reported as broken.
    inventory_connectors = _doctor_active_connectors(cfg)
    _check_component_connector_compatibility(cfg, inventory_connectors, r)
    _check_windows_hook_binary_release(cfg, r)
    if not inventory_connectors:
        _emit(
            "skip",
            "Connectors",
            "no connector configured — run 'defenseclaw setup <connector>'",
            r=r,
        )
    # Validate each distinct effective pack once. Per-connector inventory rows
    # still render inside their label context, so two peers sharing a pack
    # retain attribution without executing the authoritative helper twice.
    rule_pack_validation_cache: dict[str, object] = {}
    inventory_health = None
    if not _config_validation_failed(r) and _trusted_gateway_listener(cfg).trusted:
        inventory_health = _live_gateway_health(cfg)
    guardrail_off = _guardrail_disabled(cfg)
    for _c in inventory_connectors:
        if guardrail_off:
            # setup guardrail --disable: the gateway removed the hooks and the
            # lock entry of every connector, so the Mode, Hook contract and
            # runtime rows below would warn about a fail mode and a lock that a
            # disabled guardrail does not have (GAP-2511). Services checks the
            # hooks.
            with _doctor_label_suffix(f"[{_c}]"):
                _emit(
                    "skip",
                    "Connector",
                    f"{_CONNECTOR_LABELS.get(_c, _c)} — guardrail disabled; "
                    f"enable with: {_guardrail_enable_command(cfg, _c)}",
                    r=r,
                )
            continue
        if not _connector_enabled(cfg, _c):
            # Operator-disabled (guardrail disable --connector X): the Go boot
            # loop drops it from the active set and tears its hooks down, so
            # the inventory/contract probes below would read as active and the
            # missing hook artifacts would FAIL spuriously. Surface it once,
            # explicitly disabled, and skip the active-enforcement checks
            # (mirrors cmd_status's DISABLED row). (N1)
            with _doctor_label_suffix(f"[{_c}]"):
                _emit(
                    "skip",
                    "Connector",
                    f"{_CONNECTOR_LABELS.get(_c, _c)} — operator-disabled "
                    f"(guardrail disable --connector {_c}); hooks torn down",
                    r=r,
                )
            continue
        with _doctor_label_suffix(f"[{_c}]"):
            _check_connector_inventory(
                cfg,
                _c,
                r,
                rule_pack_validation_cache=rule_pack_validation_cache,
                live_health=inventory_health,
            )
            _check_hook_contract_lock(cfg, _c, r)
            if _c == "hermes":
                _check_hermes_shipped_plugins(cfg, r)
            _check_hook_runtime_integrity(cfg, _c, r)
    # S7.5 — surface inactive-connector residue (backup files / hook
    # scripts left over from a previous connector). Without this check
    # operators who switch connectors via 'defenseclaw setup guardrail
    # --agent <new>' get a silent half-state where the old adapter's
    # config patches are still on disk. This is a global filesystem sweep
    # (not per-active-connector), so it runs once against the install.
    _check_connector_residue(cfg, active_connector, r)
    _check_removed_connector_cleanup(cfg, r)
    _check_orphaned_hook_entries(cfg, active_connector, r)
    # Surface a dead-end asset_policy.plugin.registry_required flag, which can
    # only ever deny (no plugin-registry pipeline exists in v1) and silently
    # blocks all plugins under enforcement. (OTHER-5)
    _check_plugin_registry_required(cfg, r)
    _check_acp_bindings(cfg, r)

    if not json_out:
        _doctor_subsection("Scanners")
    r.set_section("scanners")
    _check_scanners(cfg, r)
    _check_scan_coverage(cfg, r)

    if not json_out:
        _doctor_subsection("Services")
    r.set_section("services")
    sidecar_health = _check_sidecar(cfg, r)
    if sidecar_health is not None:
        _check_guardrail_profile(cfg, r)
        _check_agent_identity_ledger(sidecar_health, r)
        _check_live_audit_store(sidecar_health, r)
        _check_hook_capacity(cfg, sidecar_health, r)
        _check_host_records(cfg, sidecar_health, r)
    _check_policy_state(cfg, r, live_health=sidecar_health)
    _check_policy_evidence_files(cfg, r)
    _check_signature_packs(cfg, r)
    routing_health = _administrator_health(cfg, r, sidecar_health)
    _check_semantic_routing(cfg, r, live_health=routing_health)
    _check_routing_aliases(cfg, r)
    _check_routing_policy(r)
    _check_routing_budget_keys(cfg, r)
    _check_routing_sensitive(cfg, r)
    _check_routing_tokenomics(cfg, r)
    _check_route_only(cfg, r, live_health=routing_health)
    _check_routing_managed_key_env(cfg, r)
    _check_gateway_token_env_alignment(cfg, r)
    if not _check_windows_gateway_diagnostics(cfg, r):
        # Preserve the established Linux/macOS evidence collectors. Windows
        # uses the native/injectable path above because os.kill(pid, 0), lsof,
        # /proc, and ps are not reliable evidence there.
        auth_attempted = _check_gateway_auth(cfg, r)
        if not auth_attempted:
            _check_gateway_token_drift(cfg, r)
        _check_gateway_home_mismatch(cfg, r)
        _check_gateway_account(cfg, r)
    _check_connector_hook_credentials(cfg, r)
    _check_windows_watchdog_diagnostics(cfg, r)
    # Run the per-connector hook/health check for EVERY active connector,
    # not just the primary. ``_doctor_active_connectors`` returns the single
    # active connector on single-connector installs (no label suffix applied,
    # so their Services output is unchanged), N on a fan-out install (each row
    # tagged "[<connector>]" so the codex/claudecode/antigravity rows are
    # individually attributable), and ``[]`` when nothing is configured — in
    # which case the loop emits no hook rows rather than probing a phantom
    # "openclaw" gateway (D3).
    hook_connectors = _doctor_active_connectors(cfg)
    # Single-vs-multi label suffix is decided over the ENABLED set: an
    # operator-disabled connector is reported separately (below) and must not
    # flip a genuinely single-connector install into multi-connector "[name]"
    # labeling. (N1)
    _enabled_hook_connectors = [c for c in hook_connectors if _connector_enabled(cfg, c)]
    _multi_hooks = len(_enabled_hook_connectors) > 1
    # Observe mode mutes approvals the same way for every connector: one row.
    _hilt_observe_only: list[tuple[str, str]] = []
    for _conn in hook_connectors:
        if guardrail_off and _connector_enabled(cfg, _conn):
            with _doctor_label_suffix(f"[{_conn}]" if _multi_hooks else ""):
                _check_disabled_guardrail_hooks(cfg, _conn, r)
            continue
        if not _connector_enabled(cfg, _conn):
            # Disabled connector: hooks were torn down, so probing hook health
            # / HILT would FAIL spuriously. Mark it disabled and move on,
            # mirroring the inventory loop and cmd_status. (N1)
            with _doctor_label_suffix(f"[{_conn}]"):
                _emit(
                    "skip",
                    "Connector hooks",
                    f"{_CONNECTOR_LABELS.get(_conn, _conn)} — operator-disabled; hooks torn down",
                    r=r,
                )
            continue
        with _doctor_label_suffix(f"[{_conn}]" if _multi_hooks else ""):
            _check_connector_skipped_at_start(_conn, sidecar_health, r)
            _check_connector_hooks(cfg, _conn, r)
            if _conn == "codex":
                _check_codex_otel_alignment(cfg, r)
                _check_codex_telemetry_proxy(cfg, r)
            # Human-approval (HILT) support is per-connector: each connector
            # has a different native ask surface AND may carry its own hilt
            # override, so run it for EVERY active connector (tagged like the
            # hook rows) instead of only the primary.
            _check_hilt_support(cfg, _conn, r, observe_only=_hilt_observe_only)
    _emit_hilt_observe_summary(_hilt_observe_only, r, tagged=_multi_hooks)
    _check_cowork(cfg, sidecar_health, r)
    _check_guardrail_proxy(cfg, r)
    _check_proxy_interception(cfg, r, live_health=sidecar_health)
    _check_openclaw_gateway_host(cfg, r)
    _check_kernel_sensor(r)
    if not json_out:
        _doctor_subsection("Credentials")
    r.set_section("credentials")
    _check_llm_api_key(cfg, r)
    _check_llm_reachable(cfg, r)
    _check_decision_model(cfg, r, live_health=sidecar_health)
    _check_guardrail_cascade(cfg, r)
    _check_private_upstream_refusals(cfg, r)
    if not _check_judge_running(sidecar_health, r):
        _check_judge_calls(cfg, r)
    _check_regional_provider_config(cfg, r)
    _check_custom_provider_overlay(cfg, r)
    _check_cisco_ai_defense(cfg, r)
    _check_virustotal(cfg, r)
    _check_registry_credentials(cfg, r)
    if not json_out:
        _doctor_subsection("Observability")
    r.set_section("observability")
    _check_observability(cfg, r, live_health=sidecar_health)
    if not json_out:
        _doctor_subsection("Webhooks")
    r.set_section("webhooks")
    _check_webhooks(cfg, r)
    _check_substrate_notifier(cfg, r)
    if not json_out:
        _doctor_subsection("Sandbox")
    r.set_section("sandbox")
    try:
        _check_sandbox(cfg, r, prefetched=sandbox_probe)
    finally:
        if sandbox_pool is not None:
            sandbox_pool.shutdown(wait=True)
    _check_sandbox_kernel_feed(cfg, r)

    # Surface any DEFENSECLAW_* env-var bypass that's currently active.
    # The registry at internal/envvars/registry.json is the single
    # source of truth; operators with no overrides set see a single
    # PASS row here.
    if not json_out:
        _doctor_subsection("Security Overrides")
    r.set_section("security-overrides")
    _check_security_overrides(cfg, r)

    # Persist the cached snapshot before exit so the Textual TUI (and any
    # other cron-style caller) can pick it up without re-probing. We
    # do this *before* the SystemExit(1) below so failing runs still
    # update the cache — the TUI needs to see "doctor last reported
    # 2 failures", not a stale green state from yesterday.
    if not (do_fix and dry_run):
        _write_doctor_cache(cfg, r)

    if json_out:
        click.echo(json.dumps(r.to_dict(), indent=2))
    else:
        _doctor_subsection("Summary")
        parts = []
        if r.passed:
            parts.append(ux._style(f"{r.passed} passed", fg="green", bold=True))
        if r.failed:
            parts.append(ux._style(f"{r.failed} failed", fg="red", bold=True))
        if r.warned:
            parts.append(ux._style(_warnings_label(r.warned), fg="yellow", bold=True))
        if r.skipped:
            parts.append(ux._style(f"{r.skipped} skipped", fg="bright_black"))
        ux.echo("  Health: " + ", ".join(parts))
        if r.install_running:
            ux.warn(
                "An upgrade is in progress: run defenseclaw doctor again when the installer has ended",
                indent="  ",
            )
        if do_fix:
            repair_parts = []
            for state, count in r.repair_summary.to_dict().items():
                if count:
                    repair_parts.append(f"{count} {state.replace('_', ' ')}")
            ux.echo("  Repairs: " + (", ".join(repair_parts) if repair_parts else "none selected"))
        ux.echo()

    repair_failed = bool(r.repair_summary.failed or r.repair_summary.blocked)
    _record_doctor_action(app, cfg, r, mode)

    if r.failed or repair_failed:
        if not json_out:
            # Surface the remediation hint in yellow — it's the
            # primary call-to-action when doctor fails. We use
            # ``ux.warn`` rather than ``ux.err`` because the line
            # itself isn't a failure; the failures above are.
            ux.warn("Fix the failures above, then re-run: defenseclaw doctor", indent="  ")
            ux.echo()
        raise SystemExit(1)


# Note: earlier revisions exposed a ``run_doctor_checks(cfg)`` helper
# that bundled a subset of checks for ``setup --verify``. It was never
# wired up — ``cmd_setup.py`` calls each ``_check_*`` directly — and the
# helper also wrote a partial cache that would clobber a full-coverage
# ``doctor_cache.json``. It has been removed to prevent the Overview
# panel from silently reporting "3 pass" after a partial verify.


# ---------------------------------------------------------------------------
# Registry-driven credentials check
# ---------------------------------------------------------------------------


def _check_registry_credentials(cfg, r: _DoctorResult) -> None:
    """Report any REQUIRED credential the current config needs but is unset.

    The per-feature ``_check_*`` helpers above do *connectivity* checks
    against specific APIs (Cisco AI Defense, VirusTotal, etc.). This
    extra pass is a belt-and-braces sweep using the credentials
    registry: any REQUIRED entry that isn't set is flagged here so new
    features automatically get coverage the moment they're added to
    ``defenseclaw.credentials.CREDENTIALS``.
    """
    from defenseclaw.credentials import Requirement, classify

    for status in classify(cfg):
        if status.requirement is Requirement.REQUIRED and not status.resolution.is_set:
            _emit(
                "fail",
                f"credential {status.resolution.env_name}",
                detail=f"required by {status.spec.feature} — "
                f"set with 'defenseclaw keys set {status.resolution.env_name}'",
                r=r,
            )


# ---------------------------------------------------------------------------
# --fix auto-repair
# ---------------------------------------------------------------------------

_AUTO_FIX_DRY_RUN_HINT = (
    "dry-run: previewing fixers; nothing on disk changes. A real --fix --yes "
    "may start an enabled stopped watchdog and may start or restart the gateway sidecar; doctor never runs "
    "connector teardown."
)

_AUTO_FIX_REAL_HINT = (
    "blast radius: repair may START an enabled stopped watchdog or START/RESTART the sidecar "
    "(a restart interrupts in-flight requests); teardown is never run. Re-run with "
    "--dry-run to preview without mutating."
)


def _auto_fix_hint(dry_run: bool) -> str:
    return _AUTO_FIX_DRY_RUN_HINT if dry_run else _AUTO_FIX_REAL_HINT


def _fixer_blocker(cfg, title: str, dotenv_safety_problem: str) -> str:
    """Return why a dotenv-dependent fixer must not run, or an empty string."""
    dotenv_dependent_fixers = {
        "gateway token",
        "gateway token_env",
        "gateway token drift",
        "gateway service",
    }
    if title not in dotenv_dependent_fixers:
        return ""

    rotation_required = bool(getattr(cfg, "_doctor_gateway_token_rotation_required", False))
    token_rotated = bool(getattr(cfg, "_doctor_gateway_token_was_rotated", False))
    if title == "gateway token":
        return dotenv_safety_problem if dotenv_safety_problem and not rotation_required else ""

    provider_not_converged = token_rotated and not _gateway_rotated_provider_converged(cfg)
    should_block = (
        bool(dotenv_safety_problem)
        or (rotation_required and not token_rotated)
        or (title in {"gateway token drift", "gateway service"} and provider_not_converged)
    )
    if not should_block:
        return ""
    if title in {"gateway token drift", "gateway service"} and provider_not_converged:
        return "gateway.token_env did not converge on the rotated canonical provider"
    if rotation_required and not token_rotated:
        return "required gateway token rotation did not complete"
    return dotenv_safety_problem


def _plan_existing_fixer(
    fixer,
    cfg,
    *,
    effects: tuple[str, ...],
) -> RepairDecision:
    """Run the read-only branch of one legacy fixer."""

    try:
        tag, detail = fixer(cfg, assume_yes=True, plan_only=True)
    except Exception as exc:  # noqa: BLE001 - redact arbitrary exception text.
        return RepairDecision(
            "blocked",
            f"{type(exc).__name__}: planner raised unexpectedly",
            effects=effects,
        )
    if tag == "plan":
        state_key = ""
        if fixer is _fix_gateway_token:
            if _CANONICAL_GATEWAY_TOKEN_ENV in detail:
                state_key = "gateway-token-canonical-present"
            elif _OPENCLAW_GATEWAY_TOKEN_ENV in detail:
                state_key = "gateway-token-legacy-present"
        return RepairDecision(
            "applicable",
            detail,
            effects=effects,
            state_key=state_key,
        )
    if tag == "fail":
        return RepairDecision("blocked", detail, effects=effects, blockers=(detail,))
    if tag == "warn":
        return RepairDecision("blocked", detail, effects=effects, blockers=(detail,))
    manual_markers = (
        "externally managed",
        "run `",
        "run '",
        "no backup strategy",
        "no backup found",
        "review ",
    )
    if any(marker in detail.casefold() for marker in manual_markers):
        return RepairDecision("manual", detail, effects=effects)
    return RepairDecision("noop", detail, effects=effects)


def _recovery_gateway_blocker(cfg) -> str:
    """Require positive evidence that local state is not in active use."""

    projected_repairs = set(getattr(cfg, "_doctor_projected_repair_ids", ()))
    if "doctor.gateway.pid.remove-stale" in projected_repairs:
        # Dry-run planners do not mutate the PID file. A preceding applicable
        # stale-PID plan has already proven that record removable and the
        # endpoint absent, so model only that bounded effect while rechecking
        # listener inactivity. This lets the dependent recovery produce one
        # coherent plan without weakening the real apply-time proof.
        listener = _verified_listener_gateway_evidence(cfg)
        if listener.status == "missing":
            return ""
        if listener.status == "ok":
            return "the verified managed gateway is running; stop it before recovering durable state"
        return "configured gateway endpoint inactivity could not be proven" + (
            f" ({listener.reason})" if listener.reason else ""
        )

    process = _managed_gateway_process_trust(cfg)
    if process.trusted:
        return "the verified managed gateway process is running; stop it before recovering durable state"
    if process.code not in {"missing", "missing_process"}:
        return "managed gateway process inactivity could not be proven" + (
            f" ({process.detail})" if process.detail else ""
        )

    listener = _verified_listener_gateway_evidence(cfg)
    if listener.status == "missing":
        return ""
    if listener.status == "ok":
        return "the verified managed gateway is running; stop it before recovering durable state"
    return "configured gateway endpoint inactivity could not be proven" + (
        f" ({listener.reason})" if listener.reason else ""
    )


def _plan_audit_db_recovery(cfg) -> RepairDecision:
    from defenseclaw.doctor_recovery import (
        AuditDBHealthStatus,
        RecoveryDisposition,
        inspect_audit_db,
        plan_missing_audit_db,
    )

    target = str(getattr(cfg, "audit_db", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    effects = ("initialize a verified empty audit schema without replacing an existing name",)
    if not _doctor_config_present(cfg):
        reason = "config.yaml is missing; refusing to create durable audit state"
        return RepairDecision("blocked", reason, effects=effects, blockers=(reason,))
    health = inspect_audit_db(target, data_dir=data_dir)
    if health.status is AuditDBHealthStatus.VALID:
        return RepairDecision(
            "noop",
            "audit database passed private-custody, integrity, and schema checks",
            effects=effects,
        )
    if health.status is AuditDBHealthStatus.INTEGRITY_UNVERIFIED:
        return RepairDecision(
            "noop",
            "audit database schema is present and the integrity check found no errors "
            "before its time budget ran out, so Doctor leaves it as is",
            effects=effects,
        )
    if health.status is AuditDBHealthStatus.INVALID:
        remediation = (
            "run `defenseclaw-gateway restart` (it applies audit database migrations) after a trusted backup review"
            if health.reason_code == "audit-db-schema-incomplete"
            else "restore the audit database from a trusted backup"
        )
        detail = (
            f"existing audit database is not safe to use ({health.reason_code}); "
            f"{remediation}; Doctor will not replace it"
        )
        return RepairDecision(
            "blocked",
            detail,
            effects=effects,
            blockers=(health.reason_code,),
        )

    plan = plan_missing_audit_db(target, data_dir=data_dir)
    if plan.disposition is RecoveryDisposition.BLOCKED:
        return RepairDecision(
            "blocked",
            f"audit database recovery refused: {plan.reason_code}",
            effects=effects,
            blockers=(plan.reason_code,),
        )
    if blocker := _recovery_gateway_blocker(cfg):
        if _audit_store_replaced(_live_gateway_health(cfg)):
            # The running gateway still holds the deleted file. The reopen
            # repair restarts it and the gateway creates audit.db as it
            # starts; a blocked plan here skipped that repair as a dependent
            # of the service repair (GAP-0325).
            return RepairDecision(
                "noop",
                "the running gateway still holds the deleted audit database; "
                f"{_AUDIT_STORE_REOPEN_REPAIR_ID} restarts it and the gateway creates a new one",
                effects=effects,
            )
        return RepairDecision("blocked", blocker, effects=effects, blockers=(blocker,))
    return RepairDecision(
        "applicable",
        f"create {target} with the current audit schema using no-overwrite publication",
        effects=effects,
    )


def _fix_audit_db_recovery(cfg, *, assume_yes: bool) -> tuple[str, str]:
    from defenseclaw.doctor_recovery import (
        AuditDBHealthStatus,
        RecoveryApplyStatus,
        RecoveryRefusedError,
        apply_audit_db_recovery,
        inspect_audit_db,
        plan_missing_audit_db,
    )

    target = str(getattr(cfg, "audit_db", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not _doctor_config_present(cfg):
        return ("fail", "config.yaml is missing; refusing to create durable audit state")
    health = inspect_audit_db(target, data_dir=data_dir)
    if health.status is AuditDBHealthStatus.VALID:
        return ("skip", "audit database already passed integrity and schema checks")
    if health.status is AuditDBHealthStatus.INTEGRITY_UNVERIFIED:
        return ("skip", "audit database schema is present and no integrity errors were found; it is kept")
    if health.status is AuditDBHealthStatus.INVALID:
        return (
            "fail",
            f"existing audit database is invalid ({health.reason_code}); refusing to replace it",
        )
    if blocker := _recovery_gateway_blocker(cfg):
        return ("fail", blocker)
    plan = plan_missing_audit_db(target, data_dir=data_dir)
    if not assume_yes and not click.confirm(
        f"    Initialize the missing audit database at {target}?",
        default=True,
    ):
        return ("skip", "declined by user")
    try:
        result = apply_audit_db_recovery(
            plan,
            approved=True,
            unattended=assume_yes,
        )
    except RecoveryRefusedError as exc:
        return ("fail", f"audit database recovery refused: {exc.code}")
    if result.status is RecoveryApplyStatus.CREATED:
        return ("pass", f"created and verified the audit database at {target}")
    return ("fail", f"audit database recovery failed: {result.reason_code}")


# The plan reason for a device key that is gone while its provenance files
# remain (deleted by hand, or a creation that did not finish).
_DEVICE_KEY_LEFTOVERS = "continuity-evidence-present"


def _plan_device_key_recovery(cfg) -> RepairDecision:
    from defenseclaw.doctor_recovery import (
        DeviceKeyHealthStatus,
        RecoveryDisposition,
        inspect_device_key,
        plan_missing_device_key,
    )

    gateway = getattr(cfg, "gateway", None)
    target = str(getattr(gateway, "device_key_file", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    effects = (
        "mint a new Ed25519 device identity",
        "publish HMAC-bound provenance before making the key visible",
    )
    if not _doctor_config_present(cfg):
        reason = "config.yaml is missing; refusing to mint durable device identity state"
        return RepairDecision("blocked", reason, effects=effects, blockers=(reason,))
    health = inspect_device_key(target, data_dir=data_dir)
    if health.status is DeviceKeyHealthStatus.VALID:
        return RepairDecision(
            "noop",
            "device identity passed private-custody, payload, and provenance checks",
            effects=effects,
        )
    if health.status is DeviceKeyHealthStatus.LEGACY_UNPROVENANCED:
        return RepairDecision(
            "noop",
            f"existing device identity is structurally valid but uses legacy provenance "
            f"({health.reason_code}); continuity is preserved and Doctor will not replace it",
            effects=effects,
        )
    if health.status is DeviceKeyHealthStatus.INVALID and health.reason_code == _DEVICE_KEY_LEFTOVERS:
        # The key is gone but its provenance files remain: DefenseClaw never replaces them (GAP-0927);
        # the way out is the manual steps Doctor prints.
        detail = (
            "the device key was deleted but its provenance files remain; DefenseClaw does not replace "
            "them, remove them by hand (see the Device identity check) and run defenseclaw init again"
        )
        return RepairDecision("blocked", detail, effects=effects, blockers=(health.reason_code,))
    if health.status is DeviceKeyHealthStatus.INVALID:
        detail = (
            f"existing device identity is invalid ({health.reason_code}); restore the "
            "identity from a trusted backup or re-pair it explicitly; Doctor will not replace it"
        )
        return RepairDecision(
            "blocked",
            detail,
            effects=effects,
            blockers=(health.reason_code,),
        )

    plan = plan_missing_device_key(target, data_dir=data_dir)
    if plan.disposition is RecoveryDisposition.BLOCKED:
        return RepairDecision(
            "blocked",
            f"device identity recovery refused: {plan.reason_code}",
            effects=effects,
            blockers=(plan.reason_code,),
        )
    if blocker := _recovery_gateway_blocker(cfg):
        return RepairDecision("blocked", blocker, effects=effects, blockers=(blocker,))
    return RepairDecision(
        "requires_confirmation",
        "mint a new device identity only after an attended continuity review",
        effects=effects,
    )


def _fix_device_key_recovery(cfg, *, assume_yes: bool) -> tuple[str, str]:
    from defenseclaw.doctor_recovery import (
        DeviceKeyHealthStatus,
        RecoveryApplyStatus,
        RecoveryRefusedError,
        apply_device_key_recovery,
        inspect_device_key,
        plan_missing_device_key,
    )

    # The declarative engine deliberately passes assume_yes=False for
    # experimental repairs.  Keep this defense in depth in case another caller
    # reaches the adapter directly.
    if assume_yes:
        return (
            "warn",
            "device identity recovery requires an attended confirmation; blanket --yes was ignored",
        )
    gateway = getattr(cfg, "gateway", None)
    target = str(getattr(gateway, "device_key_file", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not _doctor_config_present(cfg):
        return ("fail", "config.yaml is missing; refusing to mint durable device identity state")
    health = inspect_device_key(target, data_dir=data_dir)
    if health.status in {
        DeviceKeyHealthStatus.VALID,
        DeviceKeyHealthStatus.LEGACY_UNPROVENANCED,
    }:
        return ("skip", "existing device identity is valid and will be preserved")
    if health.status is DeviceKeyHealthStatus.INVALID and health.reason_code == _DEVICE_KEY_LEFTOVERS:
        return (
            "fail",
            "the device key was deleted but its provenance files remain; refusing to replace them "
            "(remove them by hand and run defenseclaw init again)",
        )
    if health.status is DeviceKeyHealthStatus.INVALID:
        return (
            "fail",
            f"existing device identity is invalid ({health.reason_code}); refusing to replace it",
        )
    if blocker := _recovery_gateway_blocker(cfg):
        return ("fail", blocker)
    if not click.confirm(
        "    Mint a NEW device identity? Existing pairings tied to a prior key will not be recoverable.",
        default=False,
    ):
        return ("skip", "declined by user")
    plan = plan_missing_device_key(target, data_dir=data_dir)
    try:
        result = apply_device_key_recovery(plan, approved=True, unattended=False)
    except RecoveryRefusedError as exc:
        return ("fail", f"device identity recovery refused: {exc.code}")
    if result.status is RecoveryApplyStatus.CREATED:
        return ("pass", f"created a provenance-bound device identity at {target}")
    return ("fail", f"device identity recovery failed: {result.reason_code}")


def _connector_compatibility_problems(cfg) -> tuple[object, ...]:
    """Return current unsupported/untested connector findings."""

    from defenseclaw.doctor_health import (
        HealthStatus,
        assess_connector_health,
        read_run_discovery,
        recheck_installed_versions,
    )

    connectors = tuple(connector for connector in _doctor_active_connectors(cfg) if _connector_enabled(cfg, connector))
    if not connectors:
        return ()
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    discovery = recheck_installed_versions(read_run_discovery(data_dir), connectors, data_dir).discovery
    findings = assess_connector_health(connectors, discovery)
    return tuple(finding for finding in findings if finding.status is not HealthStatus.SUPPORTED)


def _plan_connector_compatibility_review(cfg) -> RepairDecision:
    """Offer an attended evidence refresh, never an unsupported install."""

    from defenseclaw.doctor_health import RemediationKind

    try:
        problems = _connector_compatibility_problems(cfg)
    except Exception as exc:  # noqa: BLE001 - never render cache/probe output.
        return RepairDecision(
            "manual",
            f"{type(exc).__name__}: connector compatibility evidence is unavailable; "
            "rerun bounded discovery before making a version decision",
            effects=("refresh bounded local agent version evidence without emitting telemetry",),
        )
    if not problems:
        return RepairDecision("noop", "active connector versions match registered contracts")
    summary = ", ".join(f"{finding.connector}={finding.status.value}/{finding.reason_code}" for finding in problems)
    refresh_argv = (
        "defenseclaw",
        "agent",
        "discover",
        "--refresh",
        "--no-emit-otel",
    )
    has_bounded_refresh = any(
        choice.kind is RemediationKind.COMMAND and choice.argv == refresh_argv
        for finding in problems
        for choice in finding.remediations
    )
    if has_bounded_refresh:
        return RepairDecision(
            "requires_confirmation",
            "unsupported or untested connector evidence can be refreshed with "
            "attended approval; Doctor will run only bounded version discovery, "
            f"not install or launch connector workloads ({summary})",
            effects=("refresh bounded local agent version evidence without emitting telemetry",),
        )
    return RepairDecision(
        "manual",
        "unsupported or untested external connector versions require an "
        f"attended vendor/setup decision ({summary}); Doctor will not execute them",
        effects=("review vendor version changes and rerun connector setup interactively",),
    )


def _plan_connector_compatibility_gate(cfg) -> RepairDecision:
    """Block lifecycle only on positive unsupported connector evidence."""

    from defenseclaw.doctor_health import HealthStatus

    try:
        problems = _connector_compatibility_problems(cfg)
    except Exception as exc:  # noqa: BLE001 - never render cache/probe output.
        return RepairDecision(
            "noop",
            f"{type(exc).__name__}: connector compatibility evidence is unavailable; "
            "no unsupported version decision was inferred",
        )
    # A Kiro form beside the protected one setup covers (assess_kiro) is
    # reported, but it does not block repairing that form.
    auxiliary_kiro = tuple(
        finding for finding in problems
        if finding.connector == "kiro" and finding.reason_code.endswith("-auxiliary")
    )
    unsupported = tuple(
        finding
        for finding in problems
        if finding.status is HealthStatus.UNSUPPORTED and finding not in auxiliary_kiro
    )
    if unsupported:
        summary = ", ".join(
            f"{finding.connector}={finding.reason_code}"
            for finding in unsupported
        )
        return RepairDecision(
            "manual",
            "gateway lifecycle repair is blocked by positively unsupported "
            f"connector compatibility evidence ({summary})",
            blockers=("unsupported connector compatibility",),
        )
    if auxiliary_kiro and len(auxiliary_kiro) == len(problems):
        return RepairDecision(
            "noop",
            "the selected Kiro surface can be repaired; each Kiro form that is not protected "
            "(an older or unreadable kiro-cli or Kiro IDE) is reported separately",
        )
    if problems:
        return RepairDecision(
            "noop",
            "connector version evidence is unavailable or untested, but no "
            "positively unsupported version was observed; the separate "
            "compatibility review remains available",
        )
    return RepairDecision("noop", "no unsupported active connector version was observed")


def _fix_connector_compatibility_review(cfg, *, assume_yes: bool) -> tuple[str, str]:
    from defenseclaw.doctor_health import (
        RemediationAuthorizationError,
        RemediationKind,
        authorize_remediation,
    )

    if assume_yes:
        return (
            "warn",
            "connector compatibility review requires attended approval; blanket --yes was ignored",
        )
    problems = _connector_compatibility_problems(cfg)
    if not problems:
        return ("skip", "connector compatibility already matches registered contracts")
    refresh_argv = (
        "defenseclaw",
        "agent",
        "discover",
        "--refresh",
        "--no-emit-otel",
    )
    refresh_choice = next(
        (
            choice
            for finding in problems
            for choice in finding.remediations
            if choice.kind is RemediationKind.COMMAND and choice.argv == refresh_argv
        ),
        None,
    )
    if refresh_choice is None:
        return (
            "skip",
            "manual connector vendor/setup decision required; Doctor has no bounded executable remediation",
        )
    if not click.confirm(
        "    Refresh connector version evidence now? This runs version discovery "
        "only; it will not install, upgrade, downgrade, or launch connector workloads.",
        default=False,
    ):
        return ("skip", "declined by user")
    try:
        argv = authorize_remediation(
            refresh_choice,
            confirmed=True,
            unattended=False,
        )
    except RemediationAuthorizationError as exc:
        return ("fail", f"connector evidence refresh authorization failed: {exc.code}")
    if argv != refresh_argv:
        return ("fail", "connector evidence refresh resolved an unexpected command")
    try:
        from defenseclaw.inventory import agent_discovery

        agent_discovery.discover_agents(
            use_cache=False,
            refresh=True,
            data_dir=str(getattr(cfg, "data_dir", "") or ""),
        )
    except Exception as exc:  # noqa: BLE001 - do not render probe output.
        return (
            "fail",
            f"{type(exc).__name__}: bounded connector version discovery failed; no version change was attempted",
        )
    from defenseclaw.doctor_health import reset_installed_version_probes

    reset_installed_version_probes()  # the refresh just re-read every version
    remaining = _connector_compatibility_problems(cfg)
    if not remaining:
        return ("pass", "refreshed version evidence now matches registered connector contracts")
    summary = ", ".join(f"{finding.connector}={finding.status.value}/{finding.reason_code}" for finding in remaining)
    return (
        "skip",
        "manual connector vendor/setup decision remains after attended evidence "
        f"refresh ({summary}); no version change was attempted",
    )


def _component_compatibility_problems(cfg) -> tuple[object, ...]:
    selection = _gateway_lifecycle_selection(cfg)
    return _component_compatibility_problems_for_executable(
        cfg,
        selection.executable,
    )


def _component_compatibility_problems_for_executable(
    cfg,
    gateway_executable: str | None,
) -> tuple[object, ...]:
    from defenseclaw.doctor_health import (
        HealthStatus,
        assess_component_health,
    )

    required = {"cli", "gateway"}
    enabled_connectors = {
        connector for connector in _doctor_active_connectors(cfg) if _connector_enabled(cfg, connector)
    }
    if _openclaw_plugin_required(cfg, enabled_connectors):
        required.add("plugin")
    findings = assess_component_health(
        _doctor_component_evidence_for_executable(gateway_executable)
    )

    return tuple(
        finding
        for finding in findings
        if finding.component in required and finding.status is not HealthStatus.SUPPORTED
    )


def _hook_binary_release_check(hook_path: str, cli_version: str) -> tuple[str, str, str]:
    """Compare one defenseclaw-hook binary with this CLI's release (GAP-1415).

    Returns ``(tag, detail, remediation)``. A partial upgrade or a restored
    backup can leave an older hook beside a newer gateway; every agent hook
    call runs it, so doctor names it instead of reporting healthy hooks.
    """
    from defenseclaw.doctor_health import _safe_semver, _safe_token

    reinstall = "rerun the DefenseClaw installer (install.ps1) for this release to replace it"
    expected = _safe_semver(cli_version)
    installed = ""
    # GAP-0252: say why no release came back, instead of only that it did not.
    why = ""
    try:
        proc = subprocess.run(
            [hook_path, "--version-json"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
            # The hook is a GUI-subsystem program: give it a closed stdin, as
            # setup does, rather than whatever this console has inherited.
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            why = f"it exited {proc.returncode} for --version-json"
        else:
            try:
                identity = json.loads(proc.stdout or "{}")
            except ValueError:
                identity = None
            if not isinstance(identity, dict):
                why = "it printed no JSON for --version-json"
            else:
                installed = _safe_semver(identity.get("version"))
                if not installed:
                    reported = _safe_token(identity.get("version"))
                    why = (
                        f"it reported version {reported!r}, which is not a release number "
                        "(a build made without the release version)"
                        if reported
                        else "it reported no version"
                    )
    except subprocess.TimeoutExpired:
        why = "it did not answer --version-json within 10 seconds"
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError) as exc:
        why = f"it could not be started ({type(exc).__name__})"
    if not installed:
        return "warn", f"{hook_path} did not report its release: {why}", reinstall
    if expected and installed != expected:
        return "warn", f"{hook_path} is {installed}; this CLI is {expected}", reinstall
    return "pass", f"{installed}, the same release as this CLI", ""


def _check_windows_hook_binary_release(cfg, r: _DoctorResult) -> None:
    """Render the hook binary release row on Windows per-user installs."""
    if os.name != "nt":
        return
    try:
        gateway_executable = _gateway_lifecycle_selection(cfg).executable
    except Exception:  # noqa: BLE001 - the gateway rows report selection problems.
        return
    if not gateway_executable:
        return
    hook_path = os.path.join(os.path.dirname(gateway_executable), "defenseclaw-hook.exe")
    if not os.path.isfile(hook_path):
        return
    from defenseclaw import __version__

    tag, detail, remediation = _hook_binary_release_check(hook_path, __version__)
    _emit(
        tag,
        "Component compatibility: hook",
        detail,
        r=r,
        check_id="doctor.component.hook.compatibility",
        remediation=remediation,
    )


def _doctor_component_evidence(cfg) -> tuple[object, ...]:
    """Probe component versions through Doctor's exact lifecycle selection."""
    selection = _gateway_lifecycle_selection(cfg)
    return _doctor_component_evidence_for_executable(selection.executable)


def _doctor_component_evidence_for_executable(
    gateway_executable: str | None,
) -> tuple[object, ...]:
    """Probe component versions with one already-selected gateway controller."""
    from defenseclaw.doctor_health import probe_component_evidence

    return probe_component_evidence(gateway_executable=gateway_executable)


def _plan_component_compatibility_review(cfg) -> RepairDecision:
    """Expose component drift to ``--fix`` without launching an upgrade."""

    try:
        problems = _component_compatibility_problems(cfg)
    except Exception as exc:  # noqa: BLE001 - never render probe output.
        return RepairDecision(
            "manual",
            f"{type(exc).__name__}: component compatibility evidence is unavailable",
            effects=("review the bounded component version report before changing releases",),
        )

    if not problems:
        return RepairDecision("noop", "required DefenseClaw components use one supported release")

    details: list[str] = []
    for finding in problems:
        remediation = _health_remediation_text(finding.remediations)
        item = f"{finding.component}={finding.status.value}/{finding.reason_code}"
        if remediation:
            item += f" (review: {remediation})"
        details.append(item)
    return RepairDecision(
        "manual",
        "component release drift requires an attended upgrade/reinstall decision; "
        "Doctor will not launch an upgrade from inside a repair transaction "
        f"({'; '.join(details)})",
        effects=("review authenticated DefenseClaw upgrade or trusted component reinstall",),
    )


def _plan_component_compatibility_gate(cfg) -> RepairDecision:
    """Block lifecycle only on positive component release mismatch."""

    from defenseclaw.doctor_health import HealthStatus

    try:
        problems = _component_compatibility_problems(cfg)
    except Exception as exc:  # noqa: BLE001 - never render probe output.
        return RepairDecision(
            "noop",
            f"{type(exc).__name__}: component compatibility evidence is unavailable; "
            "no unsupported release decision was inferred",
        )
    unsupported = tuple(
        finding
        for finding in problems
        if finding.status is HealthStatus.UNSUPPORTED
    )
    if unsupported:
        summary = ", ".join(
            f"{finding.component}={finding.reason_code}"
            for finding in unsupported
        )
        return RepairDecision(
            "manual",
            "gateway lifecycle repair is blocked by positively unsupported "
            f"component compatibility evidence ({summary})",
            blockers=("unsupported component compatibility",),
        )
    if problems:
        return RepairDecision(
            "noop",
            "component version evidence is unavailable or untested, but no "
            "positive release mismatch was observed; the separate compatibility "
            "review remains available",
        )
    return RepairDecision("noop", "no unsupported required component release was observed")


def _fix_compatibility_gate(cfg, *, assume_yes: bool) -> tuple[str, str]:
    del cfg, assume_yes
    return ("skip", "compatibility safety gate already converged")


def _fix_component_compatibility_review(cfg, *, assume_yes: bool) -> tuple[str, str]:
    del cfg, assume_yes
    return (
        "warn",
        "component release changes require an attended upgrade or trusted reinstall",
    )


_WATCHDOG_REPAIR_EFFECTS = (
    "start an enabled stopped watchdog through the guarded gateway lifecycle",
)


def _plan_watchdog_runtime(cfg) -> RepairDecision:
    """Plan the PR watchdog repair without invoking its lifecycle command."""

    repair, detail = _watchdog_repair_posture(cfg)
    if repair:
        if not _watchdog_lifecycle_executable():
            return RepairDecision(
                "manual",
                f"{detail}; no verified defenseclaw-gateway executable is installed, so no supported "
                "repair is available",
                effects=_WATCHDOG_REPAIR_EFFECTS,
                blockers=("verified watchdog lifecycle executable is unavailable",),
            )
        return RepairDecision(
            "applicable",
            f"would run 'defenseclaw-gateway watchdog start' for {detail}",
            effects=_WATCHDOG_REPAIR_EFFECTS,
        )
    if detail.startswith(("refusing", "watchdog lifecycle cannot")):
        return RepairDecision(
            "blocked",
            detail,
            effects=_WATCHDOG_REPAIR_EFFECTS,
            blockers=(detail,),
        )
    return RepairDecision("noop", detail, effects=_WATCHDOG_REPAIR_EFFECTS)


def _doctor_repair_specs() -> tuple[RepairSpec, ...]:
    """Return the ordered declarative repair graph.

    The order remains compatible with the credential A/B transaction while
    dependencies are now visible to JSON/TUI consumers instead of existing
    only as title-string control flow.
    """

    definitions = (
        (
            "doctor.credentials.dotenv.protect",
            "defenseclaw dotenv perms",
            "safe",
            _fix_dotenv_perms,
            (),
            ("enforce owner-only credential-file custody",),
            False,
            False,
        ),
        (
            "doctor.state.private-files.protect",
            "private state files",
            "safe",
            _fix_private_state_files,
            (),
            ("make device.key, its provenance files and audit.db readable by this account only",),
            False,
            False,
        ),
        (
            "doctor.install.stale-lock.clear",
            "install lock left by a stopped installer",
            "safe",
            _fix_stale_install_lock,
            (),
            ("remove an .install.lock whose installer is no longer running and that no interrupted install keeps",),
            False,
            False,
        ),
        (
            "doctor.gateway.token.ensure",
            "gateway token",
            "disruptive",
            _fix_gateway_token,
            ("doctor.credentials.dotenv.protect",),
            (
                "create or rotate the locally managed gateway token",
                "repoint a supported legacy token provider in config.yaml when exposure rotation requires it",
            ),
            True,
            False,
        ),
        (
            "doctor.gateway.token-env.canonicalize",
            "gateway token_env",
            "safe",
            _fix_gateway_token_env,
            ("doctor.gateway.token.ensure",),
            ("save the canonical gateway token provider in config.yaml",),
            False,
            False,
        ),
        (
            "doctor.gateway.token.reconcile-runtime",
            "gateway token drift",
            "disruptive",
            _fix_gateway_token_drift,
            (
                "doctor.state.audit-db.initialize",
                "doctor.identity.device-key.initialize",
                "doctor.gateway.token.ensure",
                "doctor.gateway.token-env.canonicalize",
                "doctor.component.compatibility.gate",
                "doctor.connector.compatibility.gate",
            ),
            ("restart a verified gateway generation and authenticate its replacement",),
            True,
            False,
        ),
        (
            "doctor.gateway.service.reconcile",
            "gateway service",
            "disruptive",
            _fix_gateway_service,
            (
                "doctor.state.audit-db.initialize",
                "doctor.identity.device-key.initialize",
                "doctor.gateway.pid.remove-stale",
                "doctor.gateway.token.ensure",
                "doctor.gateway.token-env.canonicalize",
                "doctor.gateway.token.reconcile-runtime",
                "doctor.component.compatibility.gate",
                "doctor.connector.compatibility.gate",
            ),
            ("start or restart the verified managed gateway",),
            True,
            False,
        ),
        (
            "doctor.connector.backup.capture",
            "pristine config backup",
            "safe",
            _fix_pristine_backup,
            (),
            ("capture a restorable connector configuration baseline",),
            False,
            False,
        ),
        (
            "doctor.policy.plugin-registry.clear-dead-end",
            "plugin registry dead-end",
            "policy",
            _fix_plugin_registry_required,
            (),
            ("change explicit plugin admission policy in config.yaml",),
            False,
            True,
        ),
        (
            "doctor.connector.hook-scripts.restore-mode",
            "hook script mode",
            "safe",
            _fix_hook_script_modes,
            (),
            ("restore the owner execute bit on the generated hook scripts setup sealed",),
            False,
            False,
        ),
        (
            _AUDIT_STORE_REOPEN_REPAIR_ID,
            "audit store of the running gateway",
            "disruptive",
            _fix_audit_store_reopen,
            ("doctor.gateway.service.reconcile",),
            ("restart the gateway whose audit.db was deleted or replaced on disk, so it opens the file again",),
            True,
            False,
        ),
        (
            "doctor.connector.hook-scripts.regenerate",
            "generated hook scripts",
            "disruptive",
            _fix_hook_script_drift,
            ("doctor.gateway.service.reconcile",),
            (
                "restart the gateway so it renders the hook scripts setup sealed again,"
                " replacing an edited or deleted copy",
            ),
            True,
            False,
        ),
        (
            "doctor.connector.proxy-lock.refresh",
            "stale proxy connector lock entry",
            "disruptive",
            _fix_stale_proxy_contract_lock,
            ("doctor.gateway.service.reconcile",),
            ("drop an OpenClaw or ZeptoClaw lock entry that names another agent version and restart the gateway",),
            True,
            False,
        ),
        (
            "doctor.acp.guard.repin",
            "ACP guard pins",
            "safe",
            _fix_acp_guard_pins,
            (),
            (
                "re-pin the upgraded DefenseClaw ACP guard, or an agent you updated once you confirm it, "
                "in the editor entries DefenseClaw wrote",
            ),
            False,
            False,
        ),
        (
            "doctor.providers.overlay.regenerate",
            "custom-providers.json",
            "safe",
            _fix_custom_provider_overlay,
            (),
            ("rewrite custom-providers.json from llm_providers in config.yaml",),
            False,
            False,
        ),
    )
    specs: list[RepairSpec] = [
        RepairSpec(
            repair_id=_CONFIG_PREFLIGHT_REPAIR_ID,
            label="canonical configuration preflight",
            risk="safe",
            plan=_plan_canonical_config_preflight,
            apply=_fix_canonical_config_preflight,
            effects=(),
        ),
        RepairSpec(
            repair_id="doctor.gateway.pid.remove-stale",
            label="stale gateway PID file",
            risk="safe",
            plan=lambda cfg: _plan_existing_fixer(
                _fix_stale_pid,
                cfg,
                effects=("remove positively stale same-install PID state",),
            ),
            apply=_fix_stale_pid,
            dependencies=(_CONFIG_PREFLIGHT_REPAIR_ID,),
            effects=("remove positively stale same-install PID state",),
        ),
        RepairSpec(
            repair_id="doctor.state.audit-db.initialize",
            label="missing audit database",
            risk="safe",
            plan=_plan_audit_db_recovery,
            apply=_fix_audit_db_recovery,
            verify=lambda cfg: default_repair_verifier(_plan_audit_db_recovery, cfg),
            dependencies=(
                _CONFIG_PREFLIGHT_REPAIR_ID,
                "doctor.gateway.pid.remove-stale",
            ),
            effects=("initialize a verified empty audit schema without replacing an existing name",),
        ),
        RepairSpec(
            repair_id="doctor.identity.device-key.initialize",
            label="missing device identity",
            risk="experimental",
            plan=_plan_device_key_recovery,
            apply=_fix_device_key_recovery,
            verify=lambda cfg: default_repair_verifier(_plan_device_key_recovery, cfg),
            effects=(
                "mint a new Ed25519 device identity",
                "publish HMAC-bound provenance before making the key visible",
            ),
            dependencies=(
                _CONFIG_PREFLIGHT_REPAIR_ID,
                "doctor.gateway.pid.remove-stale",
            ),
            explicit_selection_required=True,
        ),
        RepairSpec(
            repair_id="doctor.component.compatibility.gate",
            label="component compatibility safety gate",
            risk="safe",
            plan=_plan_component_compatibility_gate,
            apply=_fix_compatibility_gate,
            dependencies=(_CONFIG_PREFLIGHT_REPAIR_ID,),
            effects=(),
        ),
        RepairSpec(
            repair_id="doctor.connector.compatibility.gate",
            label="connector compatibility safety gate",
            risk="safe",
            plan=_plan_connector_compatibility_gate,
            apply=_fix_compatibility_gate,
            dependencies=(_CONFIG_PREFLIGHT_REPAIR_ID,),
            effects=(),
        ),
        RepairSpec(
            repair_id="doctor.component.compatibility.review",
            label="component compatibility",
            risk="experimental",
            plan=_plan_component_compatibility_review,
            apply=_fix_component_compatibility_review,
            dependencies=(_CONFIG_PREFLIGHT_REPAIR_ID,),
            effects=("review authenticated DefenseClaw upgrade or trusted component reinstall",),
            explicit_selection_required=True,
        ),
        RepairSpec(
            repair_id="doctor.connector.compatibility.review",
            label="connector compatibility",
            risk="experimental",
            plan=_plan_connector_compatibility_review,
            apply=_fix_connector_compatibility_review,
            dependencies=(_CONFIG_PREFLIGHT_REPAIR_ID,),
            effects=("review vendor version changes and rerun connector setup interactively",),
            explicit_selection_required=True,
        ),
    ]
    for (
        repair_id,
        label,
        risk,
        fixer,
        dependencies,
        effects,
        may_restart,
        explicit_selection_required,
    ) in definitions:
        specs.append(
            RepairSpec(
                repair_id=repair_id,
                label=label,
                risk=risk,
                plan=lambda cfg, _fixer=fixer, _effects=effects: _plan_existing_fixer(
                    _fixer,
                    cfg,
                    effects=_effects,
                ),
                apply=fixer,
                dependencies=(
                    (_CONFIG_PREFLIGHT_REPAIR_ID, *dependencies)
                    if _CONFIG_PREFLIGHT_REPAIR_ID not in dependencies
                    else dependencies
                ),
                effects=effects,
                may_restart=may_restart,
                explicit_selection_required=explicit_selection_required,
            )
        )
    # Declared after the gateway service repair: a watchdog started while the
    # gateway is still down records "down" and failed the same run (GAP-1401).
    # Starting the gateway also starts an enabled watchdog, so this then
    # usually has nothing left to do.
    specs.append(
        RepairSpec(
            repair_id="doctor.gateway.watchdog.reconcile",
            label="watchdog runtime",
            risk="disruptive",
            plan=_plan_watchdog_runtime,
            apply=_fix_watchdog_runtime,
            dependencies=(
                _CONFIG_PREFLIGHT_REPAIR_ID,
                "doctor.state.audit-db.initialize",
                "doctor.identity.device-key.initialize",
                "doctor.gateway.pid.remove-stale",
                "doctor.gateway.token.ensure",
                "doctor.gateway.token-env.canonicalize",
                "doctor.gateway.token.reconcile-runtime",
                "doctor.component.compatibility.gate",
                "doctor.connector.compatibility.gate",
            ),
            effects=_WATCHDOG_REPAIR_EFFECTS,
            may_restart=True,
            # Listed on every platform: outside Windows the planner reports
            # it not applicable (noop). As a Windows-only spec it warned
            # "repair is unavailable on platform" on every Linux and macOS run.
        )
    )
    return tuple(specs)


def _repair_display_tag(state: str) -> str:
    if state == "applied":
        return "pass"
    if state == "failed":
        return "fail"
    if state == "blocked":
        return "skip"
    if state in {"applicable", "manual", "requires_confirmation"}:
        return "warn"
    return "skip"


def _doctor_platform_name(platform_name: str | None = None) -> str:
    """Return the stable platform name used by repair declarations."""

    current = (platform_name or sys.platform).strip().casefold()
    if current.startswith("linux"):
        return "linux"
    if current in {"nt", "windows"} or current.startswith("win"):
        return "win32"
    return current


def _legacy_apply_decision(
    spec: RepairSpec,
    tag: str,
    detail: str,
) -> RepairDecision:
    """Translate a legacy fixer result without guessing that warnings succeeded."""

    normalized_tag = tag.strip().casefold()
    lowered = detail.casefold()
    if normalized_tag == "warn":
        # These two warnings describe a completed, bounded step.  The dotenv
        # fixer intentionally hands an exposed file to the dependent token
        # rotation transaction; the gateway lifecycle fixer may complete its
        # ownership repair while a separately diagnosed upstream subsystem
        # remains operationally degraded.
        dotenv_handoff = (
            spec.repair_id == "doctor.credentials.dotenv.protect"
            and "leaving the file unchanged until" in lowered
            and "gateway-token fixer" in lowered
        )
        verified_lifecycle = spec.repair_id == "doctor.gateway.service.reconcile" and "ownership verified" in lowered
        if dotenv_handoff or verified_lifecycle:
            return RepairDecision("applied", detail, effects=spec.effects)
        return RepairDecision(
            "failed",
            detail,
            effects=spec.effects,
            blockers=(detail,),
        )

    state = legacy_outcome_state(normalized_tag, detail)
    blockers = (detail,) if state in {"failed", "blocked"} else ()
    return RepairDecision(
        state,
        detail,
        effects=spec.effects,
        blockers=blockers,
    )


def _stable_topological_repair_specs(
    specs: tuple[RepairSpec, ...],
    selected_ids: set[str],
) -> tuple[tuple[RepairSpec, ...], tuple[str, ...]]:
    """Order the selected repair graph and report bounded registry defects."""

    first_by_id: dict[str, RepairSpec] = {}
    declaration_order: list[str] = []
    duplicate_ids: set[str] = set()
    for spec in specs:
        if spec.repair_id in first_by_id:
            duplicate_ids.add(spec.repair_id)
            continue
        first_by_id[spec.repair_id] = spec
        declaration_order.append(spec.repair_id)

    active_ids = (
        {repair_id for repair_id in selected_ids if repair_id in first_by_id}
        if selected_ids
        else set(first_by_id)
    )
    indegree = {repair_id: 0 for repair_id in active_ids}
    dependents: dict[str, list[str]] = {repair_id: [] for repair_id in active_ids}
    missing_edges: list[str] = []
    for repair_id in declaration_order:
        if repair_id not in active_ids:
            continue
        for dependency in first_by_id[repair_id].dependencies:
            if dependency not in first_by_id:
                missing_edges.append(f"{repair_id} -> {dependency}")
                continue
            if dependency not in active_ids:
                missing_edges.append(f"{repair_id} -> unselected {dependency}")
                continue
            indegree[repair_id] += 1
            dependents[dependency].append(repair_id)

    remaining = set(active_ids)
    ordered_ids: list[str] = []
    while remaining:
        ready = next(
            (
                repair_id
                for repair_id in declaration_order
                if repair_id in remaining and indegree[repair_id] == 0
            ),
            "",
        )
        if not ready:
            break
        remaining.remove(ready)
        ordered_ids.append(ready)
        for dependent in dependents[ready]:
            indegree[dependent] -= 1

    blockers: list[str] = []
    if duplicate_ids:
        blockers.append("duplicate repair IDs: " + ", ".join(sorted(duplicate_ids)))
    if missing_edges:
        blockers.append("missing repair dependencies: " + ", ".join(sorted(missing_edges)))
    if remaining:
        blockers.append("cyclic repair dependencies: " + ", ".join(sorted(remaining)))
        ordered_ids.extend(
            repair_id for repair_id in declaration_order if repair_id in remaining
        )
    return tuple(first_by_id[repair_id] for repair_id in ordered_ids), tuple(blockers)


def _run_fixers(
    cfg,
    r: _DoctorResult,
    *,
    assume_yes: bool,
    json_out: bool,
    dry_run: bool = False,
    fix_ids: tuple[str, ...] = (),
) -> None:
    """Plan or apply the declarative repair graph.

    Dry-run executes only each fixer's explicit read-only planner.  Real runs
    preserve the established credential ordering, while schema-v2 records
    keep repair attempts out of post-repair health counts. The watchdog repair
    may start an enabled stopped watchdog through its guarded lifecycle; it
    never runs in a dry-run or tears down a connector.
    """
    # NOTE (D7): the connector-teardown fixer was deliberately REMOVED from
    # this list. Doctor is a diagnostic — it *reports* inactive-connector
    # residue (a WARN from _check_connector_residue) but must never run
    # ``connector teardown`` as a side effect of ``--fix``, which on a
    # multi-connector install could destroy a live connector. Operators run
    # ``defenseclaw-gateway connector teardown --connector <name>`` for
    # residue, and ``defenseclaw setup remove <name>`` for hook entries a
    # connector that is not configured left in its agent settings.
    specs = _doctor_repair_specs()
    known_ids = {spec.repair_id for spec in specs}
    explicit_ids = set(fix_ids)
    selected_ids = set(explicit_ids)
    for unknown_id in sorted(selected_ids - known_ids):
        record = RepairRecord(
            repair_id=unknown_id,
            label=unknown_id,
            state="failed",
            risk="safe",
            detail="unknown Doctor repair ID",
            blockers=("repair ID is not registered",),
            platform=sys.platform,
        )
        r.record_repair(record)
        if not json_out:
            _emit("fail", f"fix: {unknown_id}", detail=record.detail)

    if selected_ids:
        dependencies_by_id = {spec.repair_id: spec.dependencies for spec in specs}
        pending = list(selected_ids & known_ids)
        while pending:
            current = pending.pop()
            for dependency in dependencies_by_id.get(current, ()):
                if dependency not in selected_ids:
                    selected_ids.add(dependency)
                    pending.append(dependency)

    ordered_specs, graph_blockers = _stable_topological_repair_specs(specs, selected_ids)
    if graph_blockers:
        graph_record = RepairRecord(
            repair_id="doctor.repair.graph",
            label="repair dependency graph",
            state="failed",
            risk="safe",
            detail="Doctor repair registry is invalid; affected repairs will fail closed",
            blockers=graph_blockers,
            platform=sys.platform,
        )
        r.record_repair(graph_record)
        if not json_out:
            _emit("fail", "fix: repair dependency graph", detail=graph_record.detail)

    dotenv_safety_problem = ""
    external_gateway_env_names: list[str] = []
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    for env_name in (_CANONICAL_GATEWAY_TOKEN_ENV, _OPENCLAW_GATEWAY_TOKEN_ENV):
        value = _normalized_gateway_token(os.environ.get(env_name, ""))
        if value and not credential_provenance.was_injected_from_dotenv(
            data_dir,
            env_name,
            value,
        ):
            external_gateway_env_names.append(env_name)
    setattr(cfg, "_doctor_external_gateway_env_names", tuple(external_gateway_env_names))

    outcomes: dict[str, str] = {}
    outcome_state_keys: dict[str, str] = {}
    platform_name = _doctor_platform_name()
    # Repairs that never ran because config.yaml failed its preflight are
    # summarized in one row instead of one red row each.
    config_blocked: list[str] = []
    for spec in ordered_specs:
        started = time.monotonic()
        unsupported_platform = platform_name not in spec.platforms
        dependency_states = {dependency: outcomes.get(dependency, "not-run") for dependency in spec.dependencies}
        acceptable_dependency_states = {"applicable", "noop", "applied"} if dry_run else {"noop", "applied"}
        unsatisfied_dependencies = tuple(
            dependency for dependency, state in dependency_states.items() if state not in acceptable_dependency_states
        )

        if graph_blockers:
            decision = RepairDecision(
                "blocked",
                "repair registry validation failed; repair was not attempted",
                effects=spec.effects,
                blockers=graph_blockers,
            )
        elif unsupported_platform:
            decision = RepairDecision(
                "manual",
                f"repair is unavailable on platform {platform_name!r}",
                effects=spec.effects,
                blockers=(f"supported platforms: {', '.join(spec.platforms)}",),
            )
        elif unsatisfied_dependencies:
            blockers = tuple(
                f"{dependency} ended in {dependency_states[dependency]}" for dependency in unsatisfied_dependencies
            )
            decision = RepairDecision(
                "blocked",
                "prerequisite repair did not converge; dependent repair was not attempted",
                effects=spec.effects,
                blockers=blockers,
            )
        else:
            projected_attr = "_doctor_projected_repair_ids"
            projected_state_attr = "_doctor_projected_repair_state_keys"
            previous_projection = getattr(cfg, projected_attr, None)
            previous_state_projection = getattr(cfg, projected_state_attr, None)
            had_previous_projection = hasattr(cfg, projected_attr)
            had_previous_state_projection = hasattr(cfg, projected_state_attr)
            projected_repairs = (
                tuple(
                    repair_id
                    for repair_id, state in outcomes.items()
                    if state == "applicable"
                )
                if dry_run
                else ()
            )
            setattr(cfg, projected_attr, projected_repairs)
            setattr(
                cfg,
                projected_state_attr,
                tuple(outcome_state_keys.values()) if dry_run else (),
            )
            try:
                try:
                    plan = spec.plan(cfg)
                except Exception as exc:  # noqa: BLE001 - preserve typed/redacted output.
                    plan = RepairDecision(
                        "failed",
                        f"{type(exc).__name__}: planner raised unexpectedly",
                        effects=spec.effects,
                        blockers=("repair planner did not complete",),
                    )
            finally:
                if had_previous_projection:
                    setattr(cfg, projected_attr, previous_projection)
                else:
                    delattr(cfg, projected_attr)
                if had_previous_state_projection:
                    setattr(cfg, projected_state_attr, previous_state_projection)
                else:
                    delattr(cfg, projected_state_attr)
            blocker = "" if dry_run else _fixer_blocker(cfg, spec.label, dotenv_safety_problem)
            if plan.state not in {"applicable", "requires_confirmation"}:
                decision = plan
            elif dry_run and spec.risk == "experimental":
                decision = RepairDecision(
                    "requires_confirmation",
                    f"{plan.detail}; real repair requires an attended confirmation",
                    effects=plan.effects or spec.effects,
                    blockers=plan.blockers,
                    state_key=plan.state_key,
                )
            elif dry_run and spec.explicit_selection_required and spec.repair_id not in explicit_ids:
                decision = RepairDecision(
                    "requires_confirmation",
                    f"{plan.detail}; real repair requires explicit --fix-id {spec.repair_id}",
                    effects=plan.effects or spec.effects,
                    blockers=plan.blockers,
                    state_key=plan.state_key,
                )
            elif dry_run:
                decision = plan
            elif (spec.explicit_selection_required or spec.risk == "experimental") and (
                spec.repair_id not in explicit_ids
            ):
                decision = RepairDecision(
                    "manual",
                    f"{spec.risk} repair requires explicit --fix-id {spec.repair_id}",
                    effects=plan.effects or spec.effects,
                )
            elif spec.risk == "experimental" and assume_yes:
                decision = RepairDecision(
                    "requires_confirmation",
                    "experimental repair requires an attended confirmation; blanket --yes was deliberately ignored",
                    effects=plan.effects or spec.effects,
                )
            elif blocker:
                repair_scope = (
                    "credential repair" if spec.label == "gateway token" else "credential or lifecycle repair"
                )
                decision = RepairDecision(
                    "blocked",
                    f"blocked because {blocker}; review and securely replace .env before {repair_scope}",
                    effects=spec.effects,
                    blockers=(blocker,),
                )
            else:
                try:
                    tag, detail = spec.apply(
                        cfg,
                        assume_yes=False if spec.risk == "experimental" else assume_yes,
                    )
                    decision = _legacy_apply_decision(spec, tag, detail)
                    if decision.state == "applied" and spec.verify is not None:
                        try:
                            verified = spec.verify(cfg)
                        except Exception as exc:  # noqa: BLE001 - redact arbitrary verifier output.
                            decision = RepairDecision(
                                "failed",
                                f"{type(exc).__name__}: postcondition verifier raised unexpectedly",
                                effects=decision.effects or spec.effects,
                                blockers=("repair postcondition could not be verified",),
                            )
                        else:
                            if verified.state == "applied":
                                decision = RepairDecision(
                                    "applied",
                                    f"{decision.detail}; {verified.detail}",
                                    effects=verified.effects or decision.effects or spec.effects,
                                    state_key=verified.state_key or decision.state_key,
                                )
                            else:
                                decision = RepairDecision(
                                    "failed",
                                    f"postcondition verification did not converge: {verified.detail}",
                                    effects=verified.effects or decision.effects or spec.effects,
                                    blockers=verified.blockers
                                    or ("repair postcondition did not converge",),
                                    state_key=verified.state_key,
                                )
                except click.exceptions.Abort:
                    # A confirmation prompt with no answer (stdin closed or not
                    # a terminal) is a declined repair, not a failed one: DV18
                    # showed "[FAIL] ... fixer raised unexpectedly" for
                    # doctor --fix without --yes (p0-round GAP-0402).
                    decision = RepairDecision(
                        "declined",
                        "declined: no answer to the confirmation prompt; run `defenseclaw doctor --fix --yes`",
                        effects=spec.effects,
                    )
                except Exception as exc:  # defensive — one fixer shouldn't abort the rest
                    # ``error`` is not a Doctor schema status and used to fall
                    # through as a skipped check, allowing a broken repair to
                    # preserve exit 0. Do not render arbitrary exception text:
                    # filesystem and child-process errors can contain secrets.
                    decision = RepairDecision(
                        "failed",
                        f"{type(exc).__name__}: fixer raised unexpectedly",
                        effects=spec.effects,
                    )
                if spec.label in {"defenseclaw dotenv perms", "gateway token"}:
                    dotenv_safety_problem = _gateway_dotenv_safety_problem(cfg)

        record = RepairRecord(
            repair_id=spec.repair_id,
            label=spec.label,
            state=decision.state,
            risk=spec.risk,
            detail=decision.detail,
            dependencies=spec.dependencies,
            effects=decision.effects or spec.effects,
            blockers=decision.blockers,
            may_restart=spec.may_restart,
            explicit_selection_required=spec.explicit_selection_required,
            platform=platform_name,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        )
        r.record_repair(record)
        outcomes[spec.repair_id] = record.state
        if dry_run and record.state == "applicable" and decision.state_key:
            outcome_state_keys[spec.repair_id] = decision.state_key
        if (
            not json_out
            and record.state == "blocked"
            and unsatisfied_dependencies
            and _CONFIG_PREFLIGHT_REPAIR_ID in unsatisfied_dependencies
            and not graph_blockers
        ):
            config_blocked.append(spec.label)
        elif not json_out:
            _emit(
                _repair_display_tag(record.state),
                f"fix: {spec.label} [{spec.repair_id}]",
                detail=record.detail,
            )
    if config_blocked:
        _emit(
            "skip",
            "fix: other repairs",
            f"{len(config_blocked)} repairs were not attempted because config.yaml is invalid; "
            "fix config.yaml first, then rerun `defenseclaw doctor --fix`",
        )


def _run_fixers_with_lock(
    cfg,
    r: _DoctorResult,
    *,
    assume_yes: bool,
    json_out: bool,
    dry_run: bool = False,
    fix_ids: tuple[str, ...] = (),
) -> None:
    """Serialize real repair transactions without making previews write state."""

    if dry_run:
        _run_fixers(
            cfg,
            r,
            assume_yes=assume_yes,
            json_out=json_out,
            dry_run=True,
            fix_ids=fix_ids,
        )
        return

    data_dir = _configured_gateway_data_dir(cfg)
    integrity_problem = _gateway_data_dir_integrity_problem(cfg)
    if integrity_problem:
        record = RepairRecord(
            repair_id="doctor.repair.transaction-lock",
            label="repair transaction",
            state="blocked",
            risk="safe",
            detail=f"{integrity_problem}; no repair was attempted",
            blockers=(integrity_problem,),
            platform=sys.platform,
        )
        r.record_repair(record)
        if not json_out:
            _emit("fail", "fix: repair transaction", detail=record.detail)
        return

    lock_target = os.path.join(data_dir, ".doctor-repair")
    try:
        with locked_file_update(lock_target, timeout_seconds=0.25):
            _run_fixers(
                cfg,
                r,
                assume_yes=assume_yes,
                json_out=json_out,
                dry_run=False,
                fix_ids=fix_ids,
            )
    except FileLockTimeoutError:
        record = RepairRecord(
            repair_id="doctor.repair.transaction-lock",
            label="repair transaction",
            state="blocked",
            risk="safe",
            detail="another Doctor repair owns the installation lock; retry after it completes",
            blockers=("repair transaction lock is busy",),
            platform=sys.platform,
        )
        r.record_repair(record)
        if not json_out:
            _emit("fail", "fix: repair transaction", detail=record.detail)
    except OSError:
        record = RepairRecord(
            repair_id="doctor.repair.transaction-lock",
            label="repair transaction",
            state="failed",
            risk="safe",
            detail="the cross-platform repair lock could not be acquired; no repair was attempted",
            blockers=("repair transaction lock is unavailable",),
            platform=sys.platform,
        )
        r.record_repair(record)
        if not json_out:
            _emit("fail", "fix: repair transaction", detail=record.detail)


def _active_connector(cfg) -> str:
    """Return the active connector name in lowercase.

    Prefer the unified ``Config.active_connector()`` from S4.1 — it
    handles the legacy ``guardrail.connector`` field plus the
    ``claw.mode`` fallback the same way the rest of the CLI does.
    Older config objects without the method use their explicit connector
    fields. An unconfigured install has no active connector.
    """
    if hasattr(cfg, "active_connector"):
        try:
            return (cfg.active_connector() or "").lower()
        except Exception:
            pass
    return (getattr(getattr(cfg, "guardrail", None), "connector", "") or "").lower()


def _doctor_active_connectors(cfg) -> list[str]:
    """Return the connectors doctor should inventory / probe, in stable order.

    Prefers ``Config.active_connectors()`` — the authoritative set that the
    rest of the CLI fans out over. Crucially that resolver returns ``[]`` on a
    genuinely unconfigured install (every connector marker cleared, e.g. after
    ``setup remove`` drops the last one); doctor must honor that empty signal
    and render an explicit "no connector configured" state rather than
    flooring to a fabricated OpenClaw connector on an install that never used
    OpenClaw (D3).

    Only legacy configs that predate ``active_connectors()`` fall back to the
    singular primary, preserving their single-connector behavior. Names are
    lowercased and de-duplicated; the empty list is returned verbatim so
    callers can distinguish "nothing configured" from "one connector".
    """
    getter = getattr(cfg, "active_connectors", None)
    if callable(getter):
        try:
            ordered: list[str] = []
            for c in getter():
                name = str(c).strip().lower()
                if name and name not in ordered:
                    ordered.append(name)
            return ordered
        except Exception:  # noqa: BLE001 — fall back to the singular primary.
            pass
    primary = _active_connector(cfg)
    return [primary] if primary else []


_FLEET_PROXY_CONNECTORS = frozenset({"openclaw", "zeptoclaw"})


def _fleet_uplink_unused(cfg) -> bool:
    """True when connectors are configured and none of them is a proxy connector."""
    names = set(_doctor_active_connectors(cfg))
    return bool(names) and not (names & _FLEET_PROXY_CONNECTORS)


def _guardrail_disabled(cfg) -> bool:
    """Whether ``guardrail.enabled`` is false (``setup guardrail --disable``)."""
    gc = getattr(cfg, "guardrail", None)
    return gc is not None and getattr(gc, "enabled", True) is False


def _gateway_reports_guardrail_disabled(cfg) -> bool:
    """Whether the verified running gateway reports its guardrail disabled.

    A gateway that booted with ``guardrail.enabled=false`` ran the connector
    teardown before it published that state. No verified gateway, or any
    other state, is not proof (GAP-2511).
    """
    health = _live_gateway_health(cfg)
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    state = guardrail.get("state") if isinstance(guardrail, dict) else None
    return isinstance(state, str) and state.strip().lower() == "disabled"


def _guardrail_enable_command(cfg, connector: str) -> str:
    """The command that turns a disabled guardrail back on for *connector*.

    ``guardrail enable`` refuses a proxy connector (OpenClaw, ZeptoClaw) with
    no ``guardrail.model``: it would forward model traffic to an unset
    upstream. Their setup command asks for it (docs guardrail/disabling).
    Native Windows OpenClaw has no proxy, so it needs no model.
    """
    from defenseclaw.platform_support import uses_guardrail_proxy

    gc = getattr(cfg, "guardrail", None)
    llm = getattr(cfg, "llm", None)
    if uses_guardrail_proxy(connector) and not (getattr(gc, "model", "") or getattr(llm, "model", "")):
        return f"defenseclaw setup {connector}"
    return "defenseclaw guardrail enable"


def _check_disabled_guardrail_hooks(cfg, connector: str, r: _DoctorResult) -> None:
    """Report the hooks of a disabled guardrail: removed is expected (GAP-2511).

    The disable restarts the gateway, which removes the connector hooks.
    The usual hook check then fails on every missing entry, so it runs
    quietly: any problem means the hooks are gone (SKIP); a clean pass means
    DefenseClaw hooks are still registered and still call the gateway (WARN).
    """
    if connector == "openclaw":
        _check_disabled_openclaw_plugin(cfg, r)
        return
    probe = _DoctorResult(passive=True, quiet=True)
    probe.set_section("services")
    try:
        _check_connector_hooks(cfg, connector, probe)
    except Exception:  # noqa: BLE001 - an unreadable registration is not a registered hook.
        probe.failed += 1
    label = _CONNECTOR_LABELS.get(connector, connector)
    if probe.passed and not probe.failed and not probe.warned:
        _emit(
            "warn",
            "Connector hooks",
            f"{label} — guardrail disabled, but its DefenseClaw hooks are still registered",
            r=r,
            remediation="defenseclaw-gateway restart (removes them), or defenseclaw guardrail enable",
        )
        return
    _emit(
        "skip",
        "Connector hooks",
        f"{label} — hooks removed (guardrail disabled; expected after a disable)",
        r=r,
    )


def _check_disabled_openclaw_plugin(cfg, r: _DoctorResult) -> None:
    """OpenClaw after a disable: its gateway row stays, the plugin decides.

    OpenClaw has no hook registration. Its Services check probes the OpenClaw
    gateway, which a disable leaves running, so a clean pass there does not
    mean DefenseClaw still guards it. What the teardown removes is the
    DefenseClaw plugin in ``<openclaw home>/extensions/defenseclaw``. The
    gateway row runs as usual (an unreachable OpenClaw gateway still FAILs)
    and the plugin directory reads removed (SKIP) or still installed (WARN).
    """
    _check_openclaw_gateway(cfg, r)
    if openclaw_implied_but_not_installed(cfg):
        return
    claw = getattr(cfg, "claw", None)
    home = os.path.expanduser(str(getattr(claw, "home_dir", "") or "~/.openclaw"))
    plugin_dir = os.path.join(home, "extensions", "defenseclaw")
    label = _CONNECTOR_LABELS.get("openclaw", "OpenClaw")
    if os.path.lexists(plugin_dir):
        _emit(
            "warn",
            "Connector hooks",
            f"{label} — guardrail disabled, but the DefenseClaw plugin is still installed ({plugin_dir})",
            r=r,
            remediation=f"defenseclaw-gateway restart (removes it), or {_guardrail_enable_command(cfg, 'openclaw')}",
        )
        return
    _emit(
        "skip",
        "Connector hooks",
        f"{label} — DefenseClaw plugin removed (guardrail disabled; expected after a disable)",
        r=r,
    )


def _connector_enabled(cfg, connector: str) -> bool:
    """Whether *connector* is effectively enabled (not operator-disabled).

    ``Config.active_connectors()`` returns every key in
    ``guardrail.connectors`` regardless of its ``enabled`` flag, so a
    connector turned off via ``guardrail disable --connector X`` still shows
    up in :func:`_doctor_active_connectors`. The Go boot loop drops a
    ``enabled: false`` connector from the active set and tears its hooks down,
    so doctor must not render it as active — its inventory/contract/hook rows
    would read as live enforcement and its (intentionally) missing hook
    artifacts would FAIL spuriously.

    Mirrors ``cmd_status._is_enabled`` (the sibling fix): default ``True`` so
    single-connector installs and any never-disabled connector keep reading as
    active; only an explicit ``enabled: false`` resolves to ``False``. (N1)
    """
    gc = getattr(cfg, "guardrail", None)
    if gc is None or not hasattr(gc, "effective_enabled"):
        return True
    try:
        return bool(gc.effective_enabled(connector))
    except Exception:  # noqa: BLE001
        return True


_CONNECTOR_LABELS = {
    "openclaw": "OpenClaw",
    "claudecode": "Claude Code",
    "codex": "Codex",
    "zeptoclaw": "ZeptoClaw",
    "hermes": "Hermes",
    "cursor": "Cursor",
    "devin": "Devin",
    "copilot": "GitHub Copilot CLI",
    "antigravity": "Antigravity",
    "opencode": "OpenCode",
    "amp": "Amp",
    "kiro": "Kiro",
}


def _rule_pack_cache_key(path: str) -> str:
    """Return a stable identity for de-duplicating helper invocations."""
    return os.path.normcase(
        os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    )


_SAFE_EXCEPTION_CLASS_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


class _UnexpectedRulePackValidatorFailure:
    """Cached, display-safe evidence for an unexpected validator exception."""

    __slots__ = ("exception_class",)

    def __init__(self, exc: Exception) -> None:
        name = type(exc).__name__
        self.exception_class = (
            name if _SAFE_EXCEPTION_CLASS_NAME.fullmatch(name) else "Exception"
        )


def _emit_custom_pack_config_error(gc: object, cfg: object, connector: str, r: object) -> None:
    """Name the config error of the ``guardrail.custom_packs`` entry a connector selects.

    The gateway, the hook and status read one verdict on the entry; a broken one
    is a config error, the selection runs its built-in fallback pack, and the
    hook's outage mode follows the strict tier (Go ``CustomRulePackError``).
    """
    from defenseclaw import policy_catalog

    try:
        name = gc.effective_rule_pack(connector)  # type: ignore[attr-defined]
        problem = policy_catalog.custom_pack_problem(cfg, name) if isinstance(name, str) and name else ""
        mode = gc.effective_hook_outage_fail_mode(connector)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - doctor must still report the rest.
        return
    if not problem:
        return
    if isinstance(problem, policy_catalog.StalePinProblem):
        consequence = "the gateway refuses the pack until the pin matches the files"
    else:
        fallback = policy_catalog.builtin_rule_pack_fallback(name)
        consequence = f"the connector enforces the built-in {fallback} pack"
    _emit(
        "fail",
        "Rule pack",
        f"config error: {problem}; {consequence}, "
        f"and its hooks fail {mode} while the gateway is down",
        r=r,
        remediation=(
            f"defenseclaw config set guardrail.custom_packs.{name}.path <folder> "
            "(and .digest, from defenseclaw guardrail validate-pack)"
        ),
    )


def _selected_rule_pack(gc: object, connector: str) -> tuple[str, str]:
    """The ``guardrail.rule_pack`` name a connector uses and, for a custom pack, its pinned digest.

    Returns ``("", "")`` when the connector selects no pack by name.
    """
    resolve = getattr(gc, "effective_rule_pack", None)
    packs = getattr(gc, "custom_packs", None)
    try:
        name = resolve(connector) if callable(resolve) else ""
    except Exception:  # noqa: BLE001 - doctor must still report the row.
        name = ""
    if not isinstance(name, str) or not name:
        return "", ""
    custom = packs.get(name) if isinstance(packs, dict) else None
    digest = getattr(custom, "digest", "")
    return name, digest.strip() if isinstance(digest, str) else ""


_PROMPT_BLOCKS = "blocks"
_PROMPT_NO_HOOK = "no-hook"
_PROMPT_SURFACE = "surface"
_PROMPT_UNKNOWN = "unknown"

# What a connector whose prompt veto depends on the client that runs its hook
# (_PROMPT_SURFACE) does with a prompt, per client. Kiro: the IDE vetoes a
# blocked prompt; neither kiro-cli engine does (kiro.mdx, threat-model.mdx).
_PROMPT_SURFACE_DETAIL = {
    "kiro": "prompts still block only in Kiro IDE; kiro-cli sends every prompt to the model and blocks tool calls only",
}


def _prompt_block_capability(connector: str) -> str:
    """Whether *connector* can stop a user prompt, from the hook contract manifest.

    A proxy connector's LLM proxy inspects every model request, so its
    prompts block. A hook connector blocks prompts only when one of its
    contract's ``block_events`` is a prompt event (the gateway's own test,
    internal/sandbox/openshell/manager/hooks.go isPromptEvent: the name contains
    "prompt"). A connector whose contracts disagree, or that the manifest
    does not know, gets no claim either way.

    A connector without versioned contracts (Kiro) lists its events in
    ``native_hook_inventory``, whose ``block_events`` the gateway resolves per
    request from the hook surface that invoked it, not from the release
    (KiroBlockEventsForSurface: an unmarked request gets the set without a
    prompt event). A prompt event there blocks only on some of its clients:
    surface-dependent, never "prompts still block" (GAP-0461).
    """
    name = normalize_connector(connector)
    if name in PROXY_CONNECTORS:
        return _PROMPT_BLOCKS
    event_sets = [contract.capabilities.get("block_events") for contract in HOOK_CONTRACTS.get(name, ())]
    per_surface = False
    if not event_sets:
        spec = (HOOK_CONTRACT_MANIFEST.get("connectors") or {}).get(name)
        inventory = spec.get("native_hook_inventory") if isinstance(spec, dict) else None
        if isinstance(inventory, dict):
            event_sets = [inventory.get("block_events")]
            per_surface = True
    answers = {
        any(isinstance(event, str) and "prompt" in event.lower() for event in events)
        for events in event_sets
        if isinstance(events, list)
    }
    if per_surface and answers == {True}:
        return _PROMPT_SURFACE
    if answers == {True}:
        return _PROMPT_BLOCKS
    if answers == {False}:
        return _PROMPT_NO_HOOK
    return _PROMPT_UNKNOWN


# Tool-result hook events whose block answer the agent honours (contract
# block_events, compared without case and punctuation): Claude Code and Codex
# PostToolUse, Amp tool.result (rel-1-0-10 GAP-0605).
_TOOL_RESULT_BLOCK_EVENTS = frozenset({"posttooluse", "toolresult"})


def tool_result_block_capability(connector: str) -> str:
    """Whether *connector* has a block form for a tool result, from the hook contract manifest.

    A proxy connector refuses the model call that would carry the output. A
    hook connector has one when every contract lists a tool-result event in
    ``block_events``. Every other connector can only alert on a tool-result
    finding (a prompt injection in a file, page or command output): the
    output reaches the model. Returns the _PROMPT_* values.
    """
    name = normalize_connector(connector)
    if name in PROXY_CONNECTORS:
        return _PROMPT_BLOCKS
    event_sets = [contract.capabilities.get("block_events") for contract in HOOK_CONTRACTS.get(name, ())]
    if not event_sets:
        spec = (HOOK_CONTRACT_MANIFEST.get("connectors") or {}).get(name)
        inventory = spec.get("native_hook_inventory") if isinstance(spec, dict) else None
        if isinstance(inventory, dict):
            event_sets = [inventory.get("block_events")]
    answers = {
        any(
            isinstance(event, str) and "".join(ch for ch in event.lower() if ch.isalnum()) in _TOOL_RESULT_BLOCK_EVENTS
            for event in events
        )
        for events in event_sets
        if isinstance(events, list)
    }
    if answers == {True}:
        return _PROMPT_BLOCKS
    if answers == {False}:
        return _PROMPT_NO_HOOK
    return _PROMPT_UNKNOWN


def tool_result_injection_limit(connector: str) -> str:
    """The documented limit line for a connector with no tool-result block form, else ""."""
    if tool_result_block_capability(connector) != _PROMPT_NO_HOOK:
        return ""
    label = _CONNECTOR_LABELS.get(normalize_connector(connector), connector)
    return f"tool-result injection: alert only on {label}"


def _emit_tool_result_row(connector: str, r: _DoctorResult) -> None:
    """One row: what a prompt injection in this connector's tool results gets (GAP-0605)."""
    capability = tool_result_block_capability(connector)
    label = _CONNECTOR_LABELS.get(normalize_connector(connector), connector)
    if capability == _PROMPT_BLOCKS:
        _emit(
            "pass", "Tool-result injection",
            "alerts in default and permissive, blocks in strict; the agent is told not to follow it",
            r=r,
        )
    elif capability == _PROMPT_NO_HOOK:
        _emit(
            "skip", "Tool-result injection",
            f"{tool_result_injection_limit(connector)}: {label} has no hook that can block a tool result, "
            "so the output reaches the model in every posture (see defenseclaw alerts)",
            r=r,
        )


def _detection_only_prompt_clause(connector: str) -> str:
    """The prompt half of the detection-only rule-pack warning for *connector*.

    GAP-0461: the row said "prompts still block" for every connector, also
    for OpenCode, whose user prompts reach the model because it has no hook
    that can block one.
    """
    capability = _prompt_block_capability(connector) if connector else _PROMPT_UNKNOWN
    if capability == _PROMPT_BLOCKS:
        return "; prompts still block"
    if capability == _PROMPT_NO_HOOK:
        label = _CONNECTOR_LABELS.get(normalize_connector(connector), connector)
        return (
            f"; {label} has no hook that can block a prompt, so no rule stops its user prompts: "
            "they reach the model, and only tool calls are blocked"
        )
    if capability == _PROMPT_SURFACE:
        name = normalize_connector(connector)
        label = _CONNECTOR_LABELS.get(name, connector)
        detail = _PROMPT_SURFACE_DETAIL.get(
            name,
            f"whether {label} blocks a prompt depends on the client that runs its hook, "
            "so a prompt-only rule may not stop its user prompts; tool calls are still blocked",
        )
        return f"; {detail}"
    return ""


def _emit_rule_pack_row(
    path: str,
    kind: str,
    r: _DoctorResult,
    *,
    validation_cache: dict[str, object] | None = None,
    pack: tuple[str, str] = ("", ""),
    connector: str = "",
) -> None:
    """Authoritatively validate a resolved rule pack and emit one doctor row.

    *kind* identifies a configured or built-in-default path. Filesystem
    presence is never treated as proof of validity: only a compatible response
    from the offline Go validator can emit PASS. Invalid packs FAIL. A missing,
    unstartable, or protocol-incompatible helper emits WARN so doctor remains
    usable during an incomplete upgrade without claiming enforcement is sound.
    A valid partial overlay with no direct rule-category overrides also WARNs;
    compiled categories remain active, but the row does not claim that the
    overlay itself enables rules. *pack* is the selected ``(name, pinned
    digest)``: a custom pack whose files no longer match its pin FAILs, because
    the gateway refuses the edit and keeps the pack it loaded before.
    *connector* picks the prompt wording of the detection-only warning.
    """
    cache_key = _rule_pack_cache_key(path)
    outcome: object
    if validation_cache is not None and cache_key in validation_cache:
        outcome = validation_cache[cache_key]
    else:
        try:
            outcome = rulepack_validation.validate_rule_pack(path)
        except rulepack_validation.RulePackValidationBridgeError as exc:
            outcome = exc
        except Exception as exc:  # noqa: BLE001 - doctor must remain usable on unexpected validator failures.
            outcome = _UnexpectedRulePackValidatorFailure(exc)
        if validation_cache is not None:
            validation_cache[cache_key] = outcome

    shown_path = rulepack_validation.safe_display_path(path)
    if isinstance(outcome, _UnexpectedRulePackValidatorFailure):
        _emit(
            "warn",
            "Rule pack",
            f"{kind} {shown_path}: validation unavailable "
            f"(unexpected validator failure: {outcome.exception_class})",
            r=r,
        )
        return

    if isinstance(outcome, rulepack_validation.RulePackValidationBridgeError):
        _emit(
            "warn",
            "Rule pack",
            f"{kind} {shown_path}: validation unavailable ({outcome})",
            r=r,
        )
        return

    if not isinstance(outcome, rulepack_validation.RulePackValidationResult):
        _emit(
            "warn",
            "Rule pack",
            f"{kind} {shown_path}: validation unavailable (internal response mismatch)",
            r=r,
        )
        return

    if not outcome.valid:
        issue = outcome.error
        if issue is None:  # Defensive: the wire decoder already enforces this.
            _emit(
                "warn",
                "Rule pack",
                f"{kind} {shown_path}: validation unavailable (missing diagnostic)",
                r=r,
            )
            return
        _emit(
            "fail",
            "Rule pack",
            f"{kind} {shown_path}: {issue.code} at {issue.path}: {issue.reason}",
            r=r,
        )
        return

    summary = outcome.summary or {}
    pack_name, pinned = pack
    files_digest = str(summary.get("files_digest", "") or "")
    if pinned and files_digest and pinned.lower().removeprefix("sha256:") != files_digest.lower():
        # The gateway refuses a custom pack whose files no longer match the
        # pin and keeps enforcing the previous one; a green row hid that.
        _emit(
            "fail",
            "Rule pack",
            f"{kind} {shown_path}: the pack files no longer match guardrail.custom_packs.{pack_name}.digest "
            f"(pinned {pinned.lower().removeprefix('sha256:')[:12]}, files {files_digest[:12]}); "
            "the gateway treats the entry as a config error and enforces the built-in pack of that name instead",
            r=r,
            remediation=(
                f"defenseclaw config set guardrail.custom_packs.{pack_name}.digest "
                f"sha256:{files_digest}"
            ),
        )
        return
    enabled_rule_count = summary.get("enabled_rule_count", 0)
    rule_count = summary.get("rule_count", 0)
    digest = summary.get("digest", "")
    stale = summary.get("stale_rule_count", 0)
    alert_only = summary.get("alert_only_rule_count", 0)
    if stale or alert_only:
        # GAP-0360: a 0.8.x copy of the default pack enforced nothing in 1.0,
        # where a rule blocks a tool call only with an expression, and this
        # row said PASS. GAP-1225: the operator's own rules count in every
        # category, not only the command, path, agent-file and C2 ones.
        problems = []
        if stale:
            problems.append(f"{stale} are 0.8.x copies of built-in command, path, agent-file or C2 rules")
        if alert_only:
            problems.append(f"{alert_only} are custom rules of yours")
        if stale:
            remediation = (
                "Rebase it on the 1.0 default pack: copy policies/guardrail/default to a new folder, add your own "
                "rules to its rules/*.yaml with an expression (see the CEL rule authoring guide), then run "
                "defenseclaw guardrail use-pack <folder>"
            )
        else:
            remediation = (
                "Add an expression to each of your own rules (see policies/rules and the CEL rule authoring "
                "guide), then run defenseclaw guardrail use-pack <folder> to pin the edited pack"
            )
        _emit(
            "warn",
            "Rule pack",
            f"{kind} {shown_path}: {enabled_rule_count}/{rule_count} rules enabled, but "
            f"{' and '.join(problems)} with no expression: they are detection-only for tool calls "
            f"(a match is recorded, never blocked{_detection_only_prompt_clause(connector)})",
            r=r,
            remediation=remediation,
        )
        return
    detail = (
        f"{kind} {shown_path}: "
        f"{enabled_rule_count}/{rule_count} rules enabled"
    )
    if enabled_rule_count == 0 and rule_count == 0:
        detail += "; compiled default categories retained"
    if digest:
        detail += f"; digest={digest}"
    _emit(
        "warn" if enabled_rule_count == 0 else "pass",
        "Rule pack",
        detail,
        r=r,
    )


def _check_connector_mode(cfg, gc, connector: str, r: _DoctorResult) -> None:
    """The Mode row: the connector's guardrail mode and the fail mode its hooks run."""
    if gc is not None and hasattr(gc, "effective_mode"):
        try:
            mode = (gc.effective_mode(connector) or "").strip()
        except Exception:  # noqa: BLE001
            mode = ""
        if mode:
            try:
                from defenseclaw.fail_mode import (
                    connector_fail_mode_report,
                    failure_outcomes_summary,
                    managed_windows_verify_command,
                    rendered_fail_mode,
                    report_renders_fail_mode,
                )

                fail_mode = connector_fail_mode_report(cfg, connector)
                # What each kind of hook failure does (#1441).
                outcomes = failure_outcomes_summary(fail_mode.get("on_failure"))
                rendered = rendered_fail_mode(fail_mode)
                renders = report_renders_fail_mode(fail_mode)
            except Exception:  # noqa: BLE001 - doctor must still report partial state.
                fail_mode = {"effective": "unknown", "provenance": "unavailable"}
                outcomes = ""
                rendered = None
                renders = False
            if mode in {"observe", "action"}:
                fail_mode_note = f" ({fail_mode['note']})" if fail_mode.get("note") else ""
                detail = (
                    f"{mode}; fail-mode={fail_mode['effective']}{fail_mode_note}; "
                    f"provenance={fail_mode['provenance']}"
                )
                if outcomes:
                    detail += f"; on failure: {outcomes}"
                desired = fail_mode.get("desired")
                # Check the installed render against the desired policy;
                # neither doctor's nor the agent's environment changes it.
                rendered_open = desired == "closed" and rendered == "open"
                # A hook or plugin that records its mode but has none that
                # can be read (missing, or a value no installer writes) does
                # not run the configured mode for certain.
                rendered_missing = renders and rendered is None
                runtime_mismatch = fail_mode.get("runtime") is not None and fail_mode.get("effective") != desired
                managed_windows_runtime = any(
                    isinstance(source, dict) and source.get("name") == "windows-managed-runtime"
                    for source in fail_mode.get("sources") or ()
                )
                if fail_mode.get("runtime_verified") is False and managed_windows_runtime:
                    # A managed native Windows hook runs the mode of the
                    # guardian's authenticated runtime generation, which doctor
                    # cannot read: never a pass. A warning, not a failure,
                    # because doctor can never verify it; the guardian's
                    # elevated verify does.
                    _emit(
                        "warn",
                        "Mode",
                        f"{detail}; runtime fail mode unverified: the guardian's runtime generation sets it",
                        r=r,
                        remediation=f"from an elevated PowerShell prompt run `{managed_windows_verify_command()}`",
                    )
                elif fail_mode.get("runtime_verified") is False:
                    # The installed hook takes its mode from the agent's
                    # environment, which doctor cannot see, so it can run
                    # open whatever its default says: never a pass. Outside
                    # Secure Client (#1163) that render is a stale one a
                    # closed policy must not keep.
                    from defenseclaw.hook_integrity import setup_command

                    secure_client_check = getattr(gc, "secure_client_hook_fail_modes", None)
                    secure_client = callable(secure_client_check) and bool(secure_client_check())
                    _emit(
                        "fail" if desired == "closed" and not secure_client else "warn",
                        "Mode",
                        f"{detail}; runtime fail mode unverified",
                        r=r,
                        remediation=(
                            "check DEFENSECLAW_FAIL_MODE in the environment the agent starts in"
                            if secure_client
                            else "re-render the hooks: defenseclaw-gateway start (or restart), or "
                            f"`{setup_command(connector)}`"
                        ),
                    )
                elif (
                    rendered_missing
                    # On Windows a hook with no installed mode runs closed,
                    # so the runtime differs for the same cause.
                    and (not runtime_mismatch or fail_mode.get("provenance") == "no-installed-mode")
                    and desired in {"open", "closed"}
                    and _hook_runtime_file_problems(cfg, connector)
                ):
                    # A missing or changed hook script has no readable fail
                    # mode; the Hook runtime files row names its one repair
                    # (doctor --fix), so this row adds no second next step
                    # for the same cause (p0-round GAP-0402).
                    _emit("skip", "Mode", f"{detail}; the hook script is covered by Hook runtime files", r=r)
                elif desired in {"open", "closed"} and (runtime_mismatch or rendered_open or rendered_missing):
                    # The hooks run another fail mode than config.yaml asks
                    # for (GAP-0009): an open hook while config says closed
                    # lets calls through with the gateway down.
                    if rendered_missing:
                        detail += "; the installed hook has no readable fail mode"
                    elif rendered_open and fail_mode.get("effective") == desired:
                        detail += "; the installed hook is rendered fail-mode=open"
                    _emit(
                        "fail" if desired == "closed" else "warn",
                        "Mode",
                        f"{detail}; config wants fail-mode={desired}",
                        r=r,
                        remediation=(
                            "re-render the hooks: defenseclaw-gateway start (or restart), or "
                            f"defenseclaw guardrail fail-mode {desired} --connector {connector}"
                        ),
                    )
                else:
                    _emit("pass", "Mode", detail, r=r)
            else:
                # An invalid mode never gets a green tick (GAP-1363); the
                # Config validation row names the same field.
                from defenseclaw.hook_integrity import setup_command

                _emit(
                    "fail",
                    "Mode",
                    f"{mode!r} is not a guardrail mode (expected observe or action)",
                    r=r,
                    remediation=(
                        f"set guardrail.mode to observe or action, or run `{setup_command(connector)} --mode action`"
                    ),
                )


def _check_connector_inventory(
    cfg,
    connector: str,
    r: _DoctorResult,
    *,
    rule_pack_validation_cache: dict[str, object] | None = None,
    live_health: dict | None = None,
) -> None:
    """Surface one connector and everything it resolves to.

    Each connector has its own conventions for where skills, plugins,
    and MCP server registrations live. ``Config.skill_dirs()`` /
    ``plugin_dirs()`` / ``mcp_servers()`` are now polymorphic per
    connector (S4.1), so this check makes that mapping visible to the
    operator: if Codex is active but skill_dirs() still points at
    ``~/.openclaw/skills``, that's a config bug doctor should flag.

    Rendered identically for every active connector (the caller tags each
    block with a "[<connector>]" suffix) so the output reads the same
    whether one or many connectors are active — there is no separate
    single- vs multi-connector layout. Alongside the path inventory this
    also surfaces the connector's effective guardrail mode and rule pack.
    """
    label = _CONNECTOR_LABELS.get(connector, connector)
    if connector not in _CONNECTOR_LABELS:
        _emit(
            "warn",
            "Connector",
            f"unknown connector {connector!r} — known: " + ", ".join(sorted(_CONNECTOR_LABELS)),
            r=r,
        )
    else:
        _emit("pass", "Connector", label, r=r)

    # Effective guardrail mode for this connector (falls back to the
    # global guardrail.mode when the connector sets no override).
    gc = getattr(cfg, "guardrail", None)
    _check_connector_mode(cfg, gc, connector, r)

    workspace = _workspace_dir(cfg)
    if workspace:
        _emit("pass", "Connector scope", f"workspace ({workspace})", r=r)
    elif connector == "kiro":
        _check_kiro_global_scope(r)
    else:
        _emit("pass", "Connector scope", "global user config", r=r)
    if connector == "kiro":
        _check_kiro_custom_default_agent(r)

    # Skill dirs (scoped to this connector so a multi-connector loop
    # inventories each connector's own layout, not just the primary's).
    try:
        sdirs = cfg.skill_dirs(connector) if hasattr(cfg, "skill_dirs") else []
    except Exception as exc:
        _emit("warn", "Skill paths", f"could not enumerate: {exc}", r=r)
        sdirs = []
    if sdirs:
        existing = sum(1 for d in sdirs if os.path.isdir(d))
        detail = f"{existing}/{len(sdirs)} present — " + ", ".join(sdirs)
        if existing == 0:
            # The agent creates its skill folder with the first skill, so a
            # missing folder is normal, not a warning (GAP-1814).
            _emit("skip", "Skill paths", f"{detail} (no skills installed yet; nothing to do)", r=r)
        else:
            _emit("pass", "Skill paths", detail, r=r)
    else:
        _emit("skip", "Skill paths", f"no skill dirs configured for {label}", r=r)

    # Plugin dirs (scoped to this connector).
    try:
        pdirs = cfg.plugin_dirs(connector) if hasattr(cfg, "plugin_dirs") else []
    except Exception as exc:
        _emit("warn", "Plugin paths", f"could not enumerate: {exc}", r=r)
        pdirs = []
    if pdirs:
        existing = sum(1 for d in pdirs if os.path.isdir(d))
        detail = f"{existing}/{len(pdirs)} present — " + ", ".join(pdirs)
        if existing == 0:
            # The agent creates its plugin folder with the first plugin, so a
            # missing folder is normal, not a problem.
            _emit("skip", "Plugin paths", f"{detail} (no plugins installed yet; nothing to do)", r=r)
        else:
            _emit("pass", "Plugin paths", detail, r=r)
    else:
        _emit("skip", "Plugin paths", f"no plugin dirs configured for {label}", r=r)

    # MCP servers (scoped to this connector).
    try:
        servers = cfg.mcp_servers(connector) if hasattr(cfg, "mcp_servers") else []
    except Exception as exc:
        _emit("warn", "MCP servers", f"could not enumerate: {exc}", r=r)
        servers = []
    count = len(servers)
    if count:
        names = ", ".join(s.name for s in servers[:5])
        more = f" (+{count - 5} more)" if count > 5 else ""
        not_loaded = [
            s.name for s in servers
            if isinstance(getattr(s, "load_problem", None), str) and s.load_problem
        ]
        if not_loaded:
            # GAP-2514: an entry the agent skips is not a configured server.
            _emit(
                "warn", "MCP servers",
                f"{count} configured: {names}{more}; not loaded by the agent: "
                f"{', '.join(not_loaded)} (repair: defenseclaw mcp list --connector {connector})",
                r=r,
            )
        else:
            _emit("pass", "MCP servers", f"{count} configured: {names}{more}", r=r)
    else:
        _emit("skip", "MCP servers", "no MCP servers registered", r=r)

    # Effective rule pack for this connector (falls back to built-in defaults
    # when no rule pack is configured). The offline Go loader validates
    # the resolved pack; Python filesystem presence is never treated as proof.
    if gc is not None and hasattr(gc, "effective_rule_pack_dir"):
        try:
            rule_pack_dir = (gc.effective_rule_pack_dir(connector) or "").strip()
        except Exception:  # noqa: BLE001
            rule_pack_dir = ""
        _emit_custom_pack_config_error(gc, cfg, connector, r)
        if rule_pack_dir:
            pack = _selected_rule_pack(gc, connector)
            _emit_rule_pack_row(
                rule_pack_dir,
                f'configured rule pack "{pack[0]}"' if pack[0] else "configured rule pack",
                r,
                validation_cache=rule_pack_validation_cache,
                pack=pack,
                connector=connector,
            )
        else:
            # No explicit rule pack → the gateway resolves the built-in
            # default to <data_dir>/policies/guardrail/default and loads packs
            # from there (Go: config.go cfg.Guardrail.RulePackDir fallback +
            # the viper default). Validate THAT resolved path rather than
            # emitting a benign "no dir set" skip: if it is unseeded or has
            # been deleted, enforcement silently runs with no rule packs while
            # doctor would otherwise show green. (D9)
            data_dir = getattr(cfg, "data_dir", "") or ""
            if data_dir:
                default_dir = os.path.join(data_dir, "policies", "guardrail", "default")
                _emit_rule_pack_row(
                    default_dir,
                    "built-in default rule pack",
                    r,
                    validation_cache=rule_pack_validation_cache,
                    connector=connector,
                )
            else:
                _emit(
                    "skip",
                    "Rule pack",
                    "built-in defaults (data_dir unresolved)",
                    r=r,
                )

    _emit_tool_result_row(connector, r)

    # Detection strategy + judge gating for this connector (read-only). This
    # is root #4 in the doctor fix-plan made visible: the judge can be
    # configured globally yet silently NOT run for a given connector, so
    # surface what actually fires rather than what's merely configured.
    # ``detection_strategy`` is a global guardrail field
    # (regex_only | regex_judge | judge_first); the judge ADDITIONALLY has to
    # be enabled, and — for hook-enforced connectors — this connector must be
    # listed in ``guardrail.judge.hook_connectors`` (or "*") for the hook lane
    # to forward content to the LLM judge (Go: JudgeConfig.HookConnectorEnabled).
    # Proxy connectors (openclaw/zeptoclaw) run the judge via the proxy lane
    # whenever it is enabled. Report-only: this does NOT touch the judge
    # wiring. (N3)
    if gc is not None:
        strategy = (getattr(gc, "detection_strategy", "") or "").strip() or "regex_judge"
        judge = getattr(gc, "judge", None)
        judge_enabled = bool(getattr(judge, "enabled", False)) if judge is not None else False
        guardrail_health = live_health.get("guardrail") if isinstance(live_health, dict) else None
        judge_details = guardrail_health.get("details") if isinstance(guardrail_health, dict) else None
        judge_failing = isinstance(judge_details, dict) and judge_details.get("judge_state") == "failing"
        detail = f"strategy={strategy}"
        # An enabled judge with an empty hook gate judges no hook connector:
        # setup, the TUI and ``guardrail judge add`` write the gate, a
        # hand-written or pushed config may not (rel-1-0-10:GAP-0247).
        gate_empty = False
        if not judge_enabled:
            detail += "; judge disabled (regex and Cisco AI Defense lanes only)"
        elif connector not in _HOOK_ENFORCED_CONNECTORS:
            # Proxy connector: the judge runs in the proxy lane.
            detail += "; judge active (proxy lane)"
        else:
            hook_conns = list(getattr(judge, "hook_connectors", []) or [])
            gated_on = any(entry.strip() == "*" or entry.strip().lower() == connector.lower() for entry in hook_conns)
            if gated_on:
                detail += "; judge active (hook lane)"
            else:
                gate_empty = not any(str(entry).strip() for entry in hook_conns)
                detail += (
                    "; judge enabled but not turned on for this connector's hook "
                    "lane (regex and Cisco AI Defense lanes only); opt in: "
                    f"defenseclaw guardrail judge add {connector}"
                )
                if gate_empty:
                    detail += (
                        "; no hook connector is turned on, so the judge reviews proxy traffic only "
                        "(all: defenseclaw guardrail judge add all)"
                    )
        if judge_enabled and judge_failing:
            detail += "; judge failing: all recent calls failed, so only the rules decide"
        by_connector = judge_details.get("judge_fallbacks_by_connector") if isinstance(judge_details, dict) else None
        fallbacks = by_connector.get(connector) if isinstance(by_connector, dict) else None
        if judge_enabled and isinstance(fallbacks, int) and not isinstance(fallbacks, bool) and fallbacks > 0:
            # Hook checks the rules decided without a judge verdict (#1395).
            detail += f"; the rules decided {fallbacks} hook check(s) because the judge gave no verdict in time"
            from defenseclaw.commands.cmd_status import judge_max_parallel_hint

            hint = judge_max_parallel_hint(cfg)
            if hint:
                detail += f" ({hint})"
        _emit("warn" if judge_enabled and (judge_failing or gate_empty) else "pass", "Detection", detail, r=r)


def _check_hook_contract_lock(
    cfg,
    connector: str,
    r: _DoctorResult,
    *,
    platform_name: str | None = None,
    config_path: str | None = None,
    install_root: str | None = None,
    search_path: str | None = None,
    pathext: str | None = None,
) -> None:
    if connector in {"openclaw", "zeptoclaw"}:
        detail = f"{connector} uses proxy/chat surfaces"
        if connector == "openclaw":
            from defenseclaw.openclaw_plugin_config import configured_openclaw_hook_mode

            mode = configured_openclaw_hook_mode(cfg)
            if mode != "proxy":
                detail = f"openclaw uses its plugin hooks in {mode} mode, which need no hook contract lock"
        _emit("skip", "Hook contract", detail, r=r)
        return
    if connector == "kiro":
        _emit(
            "pass",
            "Hook contract",
            "not-gated; native hooks install to .kiro/hooks and the defenseclaw CLI 2.x agent. ACP remains optional",
            r=r,
        )
        return
    if _gateway_store_unknown(cfg):
        _emit_gateway_store_unknown("Hook contract", r)
        return
    data_dir = _gateway_store_dir(cfg)
    lock_path = os.path.join(data_dir, "hook_contract_lock.json")
    try:
        with open(lock_path, encoding="utf-8") as fh:
            lock = json.load(fh)
    except FileNotFoundError:
        strict_contracts = {
            "devin": (
                "Devin",
                "defenseclaw setup devin --yes --restart",
                "project hook registration and hook contract lock",
            ),
            "opencode": (
                "OpenCode",
                "defenseclaw setup opencode --yes",
                "managed plugin and hook contract lock",
            ),
        }
        if (platform_name or os.name) == "nt":
            strict_contracts["amp"] = (
                "Amp",
                "defenseclaw setup amp --yes",
                "managed plugin and sealed hook contract lock",
            )
        if connector in strict_contracts:
            owner, command, evidence = strict_contracts[connector]
            _emit(
                "fail",
                "Hook contract",
                f"active {owner} connector has no hook_contract_lock.json; "
                f"rerun `{command}` to publish and verify the {evidence}",
                r=r,
            )
        else:
            _emit(
                "warn",
                "Hook contract",
                "no hook_contract_lock.json yet — the gateway writes it when it starts: "
                "`defenseclaw-gateway restart` (also starts a stopped gateway)",
                r=r,
            )
        return
    except PermissionError:
        if root_owned_private_regular_file(lock_path):
            if _root_leftovers_account_can_repair(cfg):
                _emit(
                    "fail",
                    "Hook contract",
                    "hook_contract_lock.json is root-owned from a sudo-started gateway",
                    r=r,
                    remediation=_root_leftovers_remedy(cfg),
                )
                return
            _emit(
                "fail",
                "Hook contract",
                "hook_contract_lock.json is root-owned from a sudo-started gateway; "
                "stop the gateway and rerun it once with sudo from the owning account "
                "so verified descriptor-bound ownership repair can run",
                r=r,
            )
            return
        _emit("fail", "Hook contract", "hook_contract_lock.json could not be read", r=r)
        return
    except Exception as exc:
        _emit("fail", "Hook contract", f"cannot read {lock_path}: {exc}", r=r)
        return

    entry = (lock.get("connectors") or {}).get(connector) or {}
    if not entry:
        strict_contracts = {
            "devin": ("Devin", "defenseclaw setup devin --yes --restart"),
            "opencode": ("OpenCode", "defenseclaw setup opencode --yes"),
        }
        if (platform_name or os.name) == "nt":
            strict_contracts["amp"] = ("Amp", "defenseclaw setup amp --yes")
        if connector in strict_contracts:
            owner, command = strict_contracts[connector]
            _emit(
                "fail",
                "Hook contract",
                f"active {owner} connector has no {connector} lock entry; rerun `{command}`",
                r=r,
            )
        else:
            _emit("warn", "Hook contract", f"no lock entry for active connector {connector}", r=r)
        return

    status = str(entry.get("compatibility_status") or "")
    contract = str(entry.get("contract_id") or "")
    # Amp appends a release age ("3d ago") that goes stale in the lock.
    raw_version = stable_agent_version(connector, str(entry.get("raw_agent_version") or ""))
    normalized = str(entry.get("normalized_agent_version") or "")
    script_version = str(entry.get("hook_script_version") or "")
    # Native setup records the exact executable, version, and digest used
    # to select the hook contract.  Automatic discovery can legitimately find a
    # different installation (for example an npm .CMD wrapper ahead of the
    # desktop app on PATH); it must not override that protected setup evidence.
    protected_setup_connector = connector in {"codex", "hermes",  "amp"} or (
        connector == "opencode" and (platform_name or os.name) == "nt"
    )
    protected_setup_agent = protected_setup_connector and all(
        (
            str(entry.get("agent_executable") or "").strip(),
            str(entry.get("agent_executable_sha256") or "").strip(),
            str(entry.get("agent_executable_source") or "").strip() == "setup-selected",
        )
    )
    # The version the agent reports now. Doctor does not rediscover a protected
    # agent: after an update the lock value is the old version, next to the
    # executable mismatch (GAP-0158).
    current_version, current_proven = (
        ("", False) if protected_setup_agent else _agent_version_now(data_dir, connector)
    )
    detail = f"contract={contract or '?'} status={status or '?'}"
    if raw_version:
        detail += f" {'agent_cli' if connector == 'cursor' else 'agent'}={raw_version}"
        if not (
            current_proven
            and stable_agent_version(connector, current_version) == stable_agent_version(connector, raw_version)
        ):
            # Every connector row says the same thing (GAP-0823): the lock value is
            # unlabeled only when the agent just reported it. Otherwise it is what
            # setup recorded, and `agent_updated=` below names a newer one.
            detail += " (recorded at setup)"
    if normalized:
        detail += f" normalized={normalized}"
    if script_version:
        detail += f" script={script_version}"
    locations = entry.get("locations") or {}
    native_runtime = None
    if (platform_name or os.name) == "nt" and connector in {
        "codex",
        "claudecode",
        "copilot",
        "hermes",
        "antigravity",
    }:
        native_runtime = _windows_native_hook_check(
            cfg,
            connector,
            config_path=config_path,
            install_root=install_root,
            search_path=search_path,
            pathext=pathext,
        )
        if connector == "hermes":
            native_runtime = _hermes_idle_native_check(native_runtime, r)
            if os.name == "nt":
                native_runtime = _hermes_windows_execution_probe(native_runtime)
    if isinstance(locations, dict):
        workspace_dir = str(locations.get("workspace_dir") or "").strip()
        hook_paths = [str(v) for v in locations.get("hook_config_paths", []) if v]
        runtime_paths = [str(v) for v in locations.get("hook_script_paths", []) if v]
        if (platform_name or os.name) == "nt":
            # The lock also records portable generated assets for digest and
            # freshness checks.  They are not Windows runtimes.  Retain real
            # native artifacts such as Cursor's .ps1 adapter and other
            # .py/.pth files, but never label a generated shell script as the
            # configured Windows runtime.
            runtime_paths = [path for path in runtime_paths if not path.lower().endswith(".sh")]
        if native_runtime is not None:
            runtime_paths = []
        if workspace_dir:
            detail += f" workspace={workspace_dir}"
        if hook_paths:
            detail += f" hook_path={hook_paths[0]}"
        if runtime_paths:
            detail += f" runtime_path={runtime_paths[0]}"
    if native_runtime is not None:
        detail += f" {native_runtime.runtime_description}"

    # OpenCode and Amp are auto-loaded plugin connectors whose ordinary
    # gateway restart has no independent native-client handshake. Their
    # reviewed hook contract therefore depends on the durable executable seal
    # added by setup. Other native connectors retain their existing Doctor
    # compatibility behavior and validate their runtime through their own
    # registration checks.
    windows_protected_authority_required = (
        connector in {"opencode", "amp"} and (platform_name or os.name) == "nt"
    )
    windows_protected_authority_missing = windows_protected_authority_required and (
        status != "known" or not protected_setup_agent
    )
    windows_protected_authority_invalid = ""
    if windows_protected_authority_missing:
        detail += " exact_setup_executable_evidence=missing"
    elif windows_protected_authority_required:
        from defenseclaw.agent_selection import setup_agent_lock_executable_invariant

        windows_protected_authority_invalid = setup_agent_lock_executable_invariant(data_dir, connector, entry)
        if windows_protected_authority_invalid:
            detail += f" exact_setup_executable_evidence=invalid:{windows_protected_authority_invalid}"
    if protected_setup_agent:
        detail += f" agent_executable={entry['agent_executable']}"
    if connector == "cursor":
        discovered_path = _discovered_agent_path(data_dir, connector)
        discovered_binary = os.path.basename(discovered_path).lower()
        if discovered_binary in {"cursor", "cursor.exe", "cursor.cmd", "cursor.bat", "cursor.com"}:
            if current_version:
                detail += (
                    f" desktop={current_version} "
                    "(Desktop hook host; compared separately from Agent CLI date-hash pins)"
                )
            current_version = ""
    if (
        current_version
        and raw_version
        and stable_agent_version(connector, current_version) != stable_agent_version(connector, raw_version)
    ):
        # An agent update to a version that still resolves to a hook contract
        # (tested, or untested newer with no known problems) is routine: setup
        # or the next gateway start refreshes the lock. Secure Client keeps
        # refusing every agent change, so its drift stays a failure.
        current = resolve_connector_contract(connector, current_version)
        from defenseclaw.commands.cmd_status import _enterprise_profile

        if (
            current.status != "known"
            or current.contract is None
            or _enterprise_profile(cfg) == "secure_client"
        ):
            _emit(
                "fail",
                "Hook contract",
                f"drift: lock has {raw_version!r}, discovery now reports {current_version!r}"
                + (f" ({current.reason})" if current.status != "known" else "")
                + (f"; {native_runtime.runtime_description}" if native_runtime is not None else ""),
                r=r,
                remediation=(
                    ""
                    if _enterprise_profile(cfg) == "secure_client"
                    else (
                        f"check that '{connector} --version' prints a version, reinstall or update "
                        f"{connector} if it does not, then run 'defenseclaw setup {connector}' to re-record it"
                    )
                ),
            )
            return
        detail += (
            f" agent_updated={current_version!r} ({current.reason});"
            f" `defenseclaw setup {connector}` or the next gateway start refreshes the lock"
        )
    if connector == "cursor":
        expected_cursor_fail_mode = _cursor_lock_fail_mode(cfg)
        detail += " priority_conflict_detection=unavailable none_inferred=true"
        if str(entry.get("hook_fail_mode") or "") != expected_cursor_fail_mode:
            _emit("fail", "Hook contract", detail + f" expected_hook_fail_mode={expected_cursor_fail_mode}", r=r)
            return
    if windows_protected_authority_missing or windows_protected_authority_invalid:
        from defenseclaw.hook_integrity import setup_command

        if windows_protected_authority_invalid == "digest":
            # Amp updates itself at launch, which changes the sealed executable
            # (GAP-1050); agent= above is the version setup sealed.
            detail += f"; the {connector} executable changed since setup sealed it (an agent update does this)"
        action = "re-seal" if windows_protected_authority_invalid else "seal"
        detail += f"; run `{setup_command(connector)} --yes` to {action} it"
        _emit("fail", "Hook contract", detail, r=r)
    elif native_runtime is not None and native_runtime.state == CODEX_PROBE_TIMEOUT_STATE:
        _emit("warn", "Hook contract", detail, r=r, remediation=_CODEX_PROBE_TIMEOUT_STEP)
    elif _hermes_passive_unverified(native_runtime, r) and status in {"known", "unversioned"}:
        _emit("warn", "Hook contract", detail, r=r, remediation=_HERMES_PASSIVE_STEP)
    elif (
        connector == "hermes"
        and native_runtime is not None
        and native_runtime.state == "pending-reload"
        and native_runtime.execution_proven
        and status in {"known", "unversioned"}
    ):
        host_detail, step = _hermes_running_host_warning()
        _emit("warn", "Hook contract", f"{detail}; {host_detail}", r=r,
              remediation=f"{step}; run 'defenseclaw doctor'")
    elif (
        native_runtime is not None
        and not native_runtime.healthy
        and native_runtime.state == "missing"
        and _hook_runtime_file_problems(cfg, connector)
    ):
        # The adapter went with the hooks folder; one finding, one step
        # (p0-round GAP-0402).
        _emit("skip", "Hook contract", f"{detail}; the hook adapter is covered by Hook runtime files", r=r)
    elif native_runtime is not None and not native_runtime.healthy:
        _emit("fail", "Hook contract", detail, r=r, remediation=native_runtime.repair)
    elif status == "unknown":
        _emit(
            "fail",
            "Hook contract",
            detail,
            r=r,
            remediation=f"update {connector} to a supported version, then run 'defenseclaw setup {connector}'",
        )
    elif status in {"known", "unversioned"}:
        unverified_detail, unverified_step = _unverified_executable_note(cfg, connector)
        if unverified_detail:
            _emit("warn", "Hook contract", detail + unverified_detail, r=r, remediation=unverified_step)
        else:
            _emit("pass", "Hook contract", detail, r=r)
    else:
        _emit("warn", "Hook contract", detail, r=r)


def _hook_launcher_report(cfg, connector: str) -> tuple[str, str]:
    """The first launcher or guard problem and the first unverified launcher of ``connector`` (GAP-0810)."""
    from defenseclaw.hook_integrity import hook_launcher_report

    try:
        report = hook_launcher_report(cfg, connector)
    except Exception:  # noqa: BLE001 - the hook rows still report what they can read.
        return "", ""
    return (report.problems[0] if report.problems else ""), report.unverified


def _hook_runtime_file_problems(cfg, connector: str) -> list[str]:
    """The drifted or missing hook scripts the Hook runtime files row reports for ``connector``.

    Token problems are reported once, by the Connector hook credential row,
    with the repair doctor --fix applies (GAP-1436). Rows that a missing hook
    script also trips (Mode, Codex hooks) defer to this one finding.
    """
    from defenseclaw.hook_integrity import hook_runtime_problems

    try:
        problems = hook_runtime_problems(cfg, connector)
    except Exception:  # noqa: BLE001 - the hook rows still report what they can read.
        return []
    return [problem for problem in problems if not problem.startswith("hook token ")]


def _check_hook_runtime_integrity(cfg, connector: str, r: _DoctorResult) -> None:
    """FAIL when a generated hook script or its token sidecar drifted.

    An edited script (an early ``exit 0``) silently disables enforcement and a
    missing token blocks every call, while the other hook rows stay green
    (GAP-1141, GAP-1138). Both are repaired by rerunning setup.
    """
    problems = _hook_runtime_file_problems(cfg, connector)
    if problems:
        # A hook file another account can change carries its own repair
        # (rel-1-0-4 GAP-0600); doctor --fix re-renders the others.
        own_repair = next(filter(None, (getattr(problem, "repair", "") for problem in problems)), "")
        _emit(
            "fail",
            "Hook runtime files",
            f"{'; '.join(problems)}; {own_repair or 'run `defenseclaw doctor --fix`'}",
            r=r,
        )
    from defenseclaw.hook_integrity import hook_command_problems, setup_command

    for problem in hook_command_problems(cfg, connector):
        own_repair = getattr(problem, "repair", "")
        _emit(
            "fail",
            "Hook command",
            problem if own_repair else f"{problem}; the agent runs its tool calls unguarded",
            r=r,
            remediation=own_repair or f"re-register the hooks: {setup_command(connector)} --yes",
        )


def _check_hermes_shipped_plugins(cfg, r: _DoctorResult) -> None:
    """Say whether the gateway recognizes the shipped plugins of the installed Hermes (rel-1-0-10:GAP-0765).

    DefenseClaw ships the shipped-plugin digests of every Hermes release a
    hook contract covers. A Hermes newer than all of them makes every shipped
    plugin an unknown plugin that the gateway scans; this row says so.
    """
    from defenseclaw.hermes_vendor_plugins import COVERED, shipped_plugin_coverage

    if _gateway_store_unknown(cfg):
        return
    version, _proven = _agent_version_now(_gateway_store_dir(cfg), "hermes")
    coverage = shipped_plugin_coverage(version)
    if not coverage.state:
        _emit("skip", "Hermes shipped plugins", coverage.detail, r=r)
    elif coverage.state == COVERED:
        _emit("pass", "Hermes shipped plugins", coverage.detail, r=r)
    else:
        _emit("warn", "Hermes shipped plugins", coverage.detail, r=r, remediation=coverage.step)


def _agent_version_now(data_dir: str, connector: str) -> tuple[str, bool]:
    """The agent version for a row, and whether the agent itself just reported it.

    The Connector compatibility row re-reads the version with the bounded
    ``--version`` probe, shared by every row of a Doctor run, because the
    discovery cache and the hook contract lock keep the version from before an
    agent update. The Hook contract row reads it the same way (GAP-0823). A probe
    that cannot run leaves the cached version, flagged as not proven.
    """

    from defenseclaw.doctor_health import read_run_discovery, recheck_installed_versions

    try:
        checked = recheck_installed_versions(read_run_discovery(data_dir), (connector,), data_dir)
        agents = getattr(checked.discovery, "agents", None)
        signal = agents.get(connector) if isinstance(agents, dict) else None
        found = str(getattr(signal, "version", "") or "").strip()
        if found and connector not in checked.unchecked:
            return found, True
    except Exception:  # noqa: BLE001 - a probe problem leaves the cached version.
        pass
    return str(_discovered_agent_signal(data_dir, connector).get("version") or "").strip(), False


def _discovered_agent_path(data_dir: str, connector: str) -> str:
    signal = _discovered_agent_signal(data_dir, connector)
    return str(signal.get("binary_path") or signal.get("path") or signal.get("binary") or "").strip()


def _discovered_agent_signal(data_dir: str, connector: str) -> dict[str, object]:
    try:
        with open(os.path.join(data_dir, "agent_discovery.json"), encoding="utf-8") as fh:
            disc = json.load(fh)
    except Exception:
        return {}
    signal = (disc.get("agents") or {}).get(connector) or {}
    return signal if isinstance(signal, dict) else {}


# Maps connector name → list of *expected* artifact filenames (relative
# to data_dir) that Connector.Setup writes. When the active connector
# is X but data_dir contains Y's artifacts, that's residue from a prior
# install and Connector.Teardown was never invoked for Y.
#
# OpenClaw can leave either the old ``<openclaw.json>.pristine`` backup
# next to its config or a managed backup under connector_backups/, so it
# is handled separately by :func:`_check_connector_residue`.
_CONNECTOR_RESIDUE_ARTIFACTS: dict[str, tuple[str, ...]] = {
    "amp": (
        os.path.join("connector_backups", "amp", "config.json"),
    ),
    "antigravity": (
        os.path.join("connector_backups", "antigravity", "hooks.json.json"),
        # Pre-canonicalization builds used the generic logical name.
        os.path.join("connector_backups", "antigravity", "config.json"),
    ),
    "claudecode": (
        "claudecode_backup.json",
        os.path.join("connector_backups", "claudecode", "settings.json.json"),
    ),
    "codex": (
        "codex_backup.json",
        "codex_config_backup.json",
        os.path.join("connector_backups", "codex", "config.toml.json"),
        os.path.join("connector_backups", "codex", "managed_config.toml.json"),
    ),
    "copilot": (
        os.path.join("connector_backups", "copilot", "config.json"),
    ),
    "cursor": (
        os.path.join("connector_backups", "cursor", "config.json"),
        # Older native-Windows builds named the receipt after hooks.json.
        os.path.join("connector_backups", "cursor", "hooks.json.json"),
    ),
    "hermes": (
        os.path.join("connector_backups", "hermes", "config.yaml.json"),
        os.path.join("connector_backups", "hermes", "shell-hooks-allowlist.json.json"),
        # Pre-canonicalization builds used the generic logical name.
        os.path.join("connector_backups", "hermes", "config.json"),
    ),
    "opencode": (
        os.path.join("connector_backups", "opencode", "config.json"),
    ),
    "devin": (
        os.path.join("connector_backups", "devin", "config.json"),
    ),
    # A retired connector ID's setup backup is residue an older release left.
    **legacy_connector.BACKUP_MARKERS,
    "zeptoclaw": (
        "zeptoclaw_backup.json",
        os.path.join("connector_backups", "zeptoclaw", "config.json.json"),
    ),
}
_OPENCLAW_RESIDUE_ARTIFACTS: tuple[str, ...] = (os.path.join("connector_backups", "openclaw", "openclaw.json.json"),)


def _residue_active_set(cfg, active: str) -> set[str]:
    """Return every connector that is genuinely active (never residue).

    On a multi-connector install each active connector's backups are
    legitimate state, so the residue sweep must exclude the FULL
    ``active_connectors()`` set — not just the singular primary. Scoping to
    the primary alone made all-but-one connector look like residue, which
    raised a false WARN and (through the fixer) shelled
    ``connector teardown`` against a live connector (D7).

    The singular ``active`` argument is unioned in so older configs / tests
    that pass a primary but expose no ``active_connectors()`` keep their
    exact single-connector behavior.
    """
    out = {(active or "").strip().lower()}
    getter = getattr(cfg, "active_connectors", None)
    if callable(getter):
        try:
            for c in getter():
                name = str(c).strip().lower()
                if name:
                    out.add(name)
        except Exception:  # noqa: BLE001 — keep the singular primary.
            pass
    out.discard("")
    return out


def _plugin_registry_required_offenders(cfg) -> list[str]:
    """Return where ``asset_policy.plugin.registry_required`` is explicitly on.

    Labels are ``"global"`` for the top-level per-type policy and
    ``"connector:<name>"`` for each per-connector override that sets it to a
    literal ``True`` (the per-connector field is tri-state — ``None`` means
    inherit, so only an explicit ``True`` is an offender; an inherited-from-
    global require is already covered by the ``"global"`` label). Shared by the
    OTHER-5 check and fixer.
    """
    ap = getattr(cfg, "asset_policy", None)
    if ap is None:
        return []
    offenders: list[str] = []
    plugin = getattr(ap, "plugin", None)
    if plugin is not None and bool(getattr(plugin, "registry_required", False)):
        offenders.append("global")
    connectors = getattr(ap, "connectors", None) or {}
    for name, pc in connectors.items():
        pc_plugin = getattr(pc, "plugin", None) if pc is not None else None
        if pc_plugin is not None and getattr(pc_plugin, "registry_required", None) is True:
            offenders.append(f"connector:{name}")
    return offenders


def _check_acp_bindings(cfg, r: _DoctorResult) -> None:
    """One row per ACP editor/agent binding, failing on drift (GAP-1534).

    Runs the same per-binding check as 'defenseclaw acp verify', so a drifted
    or broken guard entry shows up in doctor too. Prints nothing when no
    binding is configured: ACP is optional.
    """
    acp = getattr(cfg, "acp", None)
    if acp is None:
        return
    try:
        from defenseclaw.acp_catalog import own_tools_notice
        from defenseclaw.commands import cmd_acp

        data_dir = str(Path(str(getattr(cfg, "data_dir", "") or "")).expanduser().resolve())
        pairs = set(cmd_acp._managed_pairs(data_dir))
        for key in list(getattr(acp, "bindings", {}) or {}):
            client, _, agent = str(key).partition("/")
            if client in cmd_acp._CLIENTS and agent in cmd_acp._AGENTS:
                pairs.add((client, agent))
    except Exception as exc:  # unreadable editor settings must not abort doctor
        _emit(
            "warn",
            "ACP bindings",
            f"could not read the editor ACP settings: {exc}",
            r=r,
            remediation="defenseclaw acp status",
        )
        return
    if not pairs:
        return
    managed = str(getattr(cfg, "deployment_mode", "") or "") == "managed_enterprise"
    for client, agent in sorted(pairs):
        label = f"ACP binding [{client}/{agent}]"
        try:
            problems = cmd_acp._verify_binding(data_dir, client, agent, acp, cmd_acp._expected_gateway(cfg))
            profile = acp.profile_for_pair(client, agent)
            resolved = acp.profiles.get(profile)
            mode = (resolved.mode if resolved else "") or acp.mode
        except Exception as exc:
            problems, profile, mode = [f"could not be checked: {exc}"], "?", "?"
        if not problems:
            notice = own_tools_notice(agent)
            _emit("pass", label, f"healthy; profile {profile} ({mode})" + (f"; {notice}" if notice else ""), r=r)
            continue
        if all("acp refresh" in problem for problem in problems):
            # The upgraded guard, or an agent the user updated (acp refresh
            # --agent re-pins it after its custody check, rel-1-0-10:GAP-0250).
            fix = (
                "re-pin it: defenseclaw doctor --fix (or defenseclaw acp refresh"
                + (f" --agent {agent}" if any("--agent" in problem for problem in problems) else "")
                + ")"
            )
        else:
            # Setup re-pins the agent and the guard.
            fix = cmd_acp.setup_repair_command(cfg, client, agent, data_dir)
            if os.name == "nt":
                fix = run_instruction(fix)
        if managed:
            # A managed enrollment keeps its locks in a per-user runtime dir
            # that doctor does not know, so only acp verify can be sure.
            fix = f"defenseclaw acp verify --client {client} --agent {agent} --runtime-data-dir <dir>"
        _emit(
            "warn" if managed else "fail",
            label,
            "; ".join(problems),
            r=r,
            remediation=fix,
        )


def _check_plugin_registry_required(cfg, r: _DoctorResult) -> None:
    """Flag a dead-end ``asset_policy.plugin.registry_required=true``.

    There is no plugin-registry pipeline in v1 — nothing can populate
    ``asset_policy.plugin.registry`` (``registry sync``/``promote``/``approve``
    are skill+mcp only, and ``registry require --type`` no longer offers
    ``plugin``). So a leftover ``plugin.registry_required: true`` is a
    dead-end: with the default ``registry_empty_action: deny`` and asset-policy
    enforcement on, the gateway blocks EVERY plugin (``required + empty
    registry + default-deny`` → ``registry-required-empty``) with no operator
    recovery path but hand-editing config.

    Surfaces it (WARN) so ``doctor --fix`` can clear it. Checks the global
    per-type policy AND every per-connector override. Report-only here; the
    matching fixer does the clearing. (OTHER-5, doctor half)
    """
    ap = getattr(cfg, "asset_policy", None)
    if ap is None:
        return
    offenders = _plugin_registry_required_offenders(cfg)
    if not offenders:
        _emit(
            "pass",
            "Plugin registry policy",
            "no dead-end plugin.registry_required flag set",
            r=r,
        )
        return
    enforcing = bool(getattr(ap, "enabled", False))
    where = ", ".join(offenders)
    impact = (
        "blocks ALL plugins (the plugin registry can never be populated in v1)"
        if enforcing
        else "would block ALL plugins once asset-policy enforcement is enabled"
    )
    _emit(
        "warn",
        "Plugin registry policy",
        f"plugin.registry_required=true [{where}] is a dead-end — {impact}; run 'doctor --fix' to clear it",
        r=r,
    )


def _check_connector_residue(cfg, active: str, r: _DoctorResult) -> None:
    """Detect leftover artifacts from connectors that aren't active.

    Each connector's ``Setup`` writes a pristine backup of the agent
    framework's config plus (for some connectors) hook scripts and env
    files. ``Teardown`` removes them. When an operator switches
    connectors without first running ``defenseclaw guardrail disable``
    (or the gateway crashes mid-handoff), we end up with the *prior*
    connector's residue on disk.

    This check walks every known connector that isn't the active one and emits
    a WARN listing any artifact still present. Operators should clean each
    residual connector directly with
    ``defenseclaw-gateway connector teardown --connector <name>``.
    """
    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        _emit("skip", "Connector residue", "no data dir configured", r=r)
        return

    # Exclude the FULL active set, not just the singular primary (D7): an
    # active connector can never be its own residue. Build the inactive set
    # explicitly so unknown active connectors (plugins) don't accidentally
    # suppress residue detection.
    active_set = _residue_active_set(cfg, active)
    inactive = [name for name in _CONNECTOR_RESIDUE_ARTIFACTS if name not in active_set]

    found: list[tuple[str, str]] = []  # (connector_name, full_path)
    for name in inactive:
        for filename in _CONNECTOR_RESIDUE_ARTIFACTS[name]:
            full = os.path.join(data_dir, filename)
            if os.path.isfile(full):
                found.append((name, full))

    if "antigravity" in inactive:
        hooks = os.path.join(connector_home("antigravity"), "hooks.json")
        if os.path.isfile(hooks) and not os.path.islink(hooks):
            try:
                if os.path.getsize(hooks) <= 1024 * 1024:
                    with open(hooks, encoding="utf-8") as stream:
                        document = json.load(stream)
                    if isinstance(document, dict) and any(
                        key.startswith("defenseclaw-antigravity-") for key in document
                    ):
                        found.append(("antigravity", hooks))
            except (OSError, ValueError):
                pass

    # OpenClaw's pristine backup is its only residue marker and lives
    # next to openclaw.json, not under data_dir. Only flag it when
    # OpenClaw is *not* among the active connectors.
    if "openclaw" not in active_set:
        for filename in _OPENCLAW_RESIDUE_ARTIFACTS:
            full = os.path.join(data_dir, filename)
            if os.path.isfile(full):
                found.append(("openclaw", full))
        oc_path = getattr(getattr(cfg, "claw", None), "config_file", "") or ""
        oc_path = os.path.expanduser(oc_path)
        if oc_path:
            pristine = oc_path + ".pristine"
            if os.path.isfile(pristine):
                found.append(("openclaw", pristine))

    if not found:
        _emit(
            "pass",
            "Connector residue",
            "no leftover artifacts from inactive connectors",
            r=r,
        )
        return

    # Group residue by connector for a readable message — operators
    # need to see "Codex left X behind" not just a flat path list.
    by_conn: dict[str, list[str]] = {}
    for name, path in found:
        by_conn.setdefault(name, []).append(path)
    parts = []
    for name in sorted(by_conn):
        paths = ", ".join(by_conn[name])
        parts.append(f"{name}: {paths}")
    detail = (
        "found residue from inactive connectors — "
        + "; ".join(parts)
        + ". Run 'defenseclaw-gateway connector teardown --connector <name>' "
        "for each residual connector, or "
        "'defenseclaw uninstall --keep-openclaw' for a manual sweep."
    )
    _emit("warn", "Connector residue", detail, r=r)


def _check_removed_connector_cleanup(cfg, r: _DoctorResult) -> None:
    """until 1.1: one information row when OpenHands or OmniGent left something on this host.

    DefenseClaw no longer guards either agent, and the gateway teardown
    removes what an older setup wrote for them (``defenseclaw.removed_connectors``).
    What it could not remove is information, never a failure. A host with
    nothing left prints no row.
    """
    from defenseclaw.removed_connectors import NOTICE, leftovers

    workspace = cfg.connector_workspace_dir() if hasattr(cfg, "connector_workspace_dir") else ""
    found = leftovers(str(getattr(cfg, "data_dir", "") or ""), workspace=workspace)
    if not found:
        return
    steps = "; ".join(f"{item.path}: {item.what} (to remove: {item.step})" for left in found for item in left.items)
    _emit("skip", "Removed connectors", f"{NOTICE} Left on this host: {steps}", r=r)


def _check_orphaned_hook_entries(cfg, active: str, r: _DoctorResult) -> None:
    """Flag DefenseClaw hook entries of a connector that is not configured (GAP-0009).

    A rollback restores the data directory from before a connector was set
    up, but the agent settings keep that connector's DefenseClaw hook
    entries. They run a hook script of this data directory that the restored
    install does not have: Claude Code then blocks every prompt. The next
    upgrade removes them, and so does ``defenseclaw setup remove <name>``.
    Windows registers the native launcher, not a script, so the hook entry
    check is a POSIX one. A plugin-file connector (OpenCode, Amp) is
    registered by DefenseClaw's managed plugin instead, which reads its
    credential from this data directory: without it the plugin refuses every
    tool call. That check runs on every OS. A clean install prints no row.
    """
    from defenseclaw import hook_integrity
    from defenseclaw.connector_paths import connector_config_files

    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not data_dir:
        return
    hooks_dir = os.path.join(data_dir, "hooks")
    active_set = _residue_active_set(cfg, active)
    found: list[tuple[str, str, str]] = []  # (connector, agent config file, hook script)
    for name, script_name in sorted(hook_integrity.HOOK_SCRIPT_NAMES.items()):
        if os.name == "nt" or name in active_set:
            continue
        script = os.path.join(hooks_dir, script_name)
        pattern = re.compile(re.escape(script) + r"(?![A-Za-z0-9._/-])")
        for path in connector_config_files(name):
            document = hook_integrity._read_agent_config(Path(path))
            if document is None:
                continue
            if any(pattern.search(command) for command in hook_integrity._registered_commands(document)):
                found.append((name, path, script))
                break
    # Nothing to say when there are none, as for ACP bindings.
    for name, path, script in found:
        if os.path.lexists(script):
            _emit(
                "warn",
                f"Orphaned hook entries [{name}]",
                f"{path} has DefenseClaw hook entries for {name}, which is not configured",
                r=r,
                remediation=f"defenseclaw setup remove {name}",
            )
        else:
            _emit(
                "fail",
                f"Orphaned hook entries [{name}]",
                f"{path} has DefenseClaw hook entries for {name}, which is not configured, and they run "
                f"{script}, which does not exist, so the agent cannot run them (Claude Code blocks every "
                "prompt); a rollback to a release set up without it leaves this",
                r=r,
                remediation=f"defenseclaw setup remove {name}",
            )
    plugins = {name: managed_plugin_path(name) for name in ("amp", "opencode")}
    for name, path in sorted(plugins.items()):
        token = "" if name in active_set else _managed_plugin_credential(path, hooks_dir)
        if not token:
            continue
        if os.path.lexists(token):
            _emit(
                "warn",
                f"Orphaned hook entries [{name}]",
                f"{path} is the DefenseClaw plugin of {name}, which is not configured",
                r=r,
                remediation=f"defenseclaw setup remove {name}",
            )
        else:
            _emit(
                "fail",
                f"Orphaned hook entries [{name}]",
                f"{path} is the DefenseClaw plugin of {name}, which is not configured, and it reads its "
                f"credential from {token}, which does not exist, so {name} refuses every tool call; a "
                "rollback to a release set up without it leaves this",
                r=r,
                remediation=f"defenseclaw setup remove {name}",
            )


_MANAGED_PLUGIN_MARKER = re.compile(r"// defenseclaw-managed-plugin v[1-9][0-9]*")
_MANAGED_PLUGIN_CREDENTIAL = re.compile(r'^const DC_TOKEN_FILE = ("(?:[^"\\\r\n]|\\.)*");?\r?$', re.MULTILINE)
_MANAGED_PLUGIN_LIMIT = 4 << 20


def _managed_plugin_credential(path: str, hooks_dir: str) -> str:
    """Return the credential file DefenseClaw's managed plugin at *path* reads.

    Only when the plugin is DefenseClaw's (a regular file whose first line is
    the ownership marker, the test its teardown removes it by) and the
    credential is a file of *hooks_dir*; "" otherwise, so the operator's own
    plugins and another data directory's plugin are never named.
    """
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MANAGED_PLUGIN_LIMIT:
            return ""
        with open(path, "rb") as handle:
            text = handle.read(_MANAGED_PLUGIN_LIMIT).decode("utf-8", errors="replace")
    except OSError:
        return ""
    match = _MANAGED_PLUGIN_CREDENTIAL.search(text)
    if match is None or not _MANAGED_PLUGIN_MARKER.fullmatch(text.split("\n", 1)[0].rstrip("\r")):
        return ""
    try:
        token = json.loads(match.group(1))
    except ValueError:
        return ""
    if not isinstance(token, str) or not os.path.isabs(token):
        return ""
    folder = os.path.normcase(os.path.normpath(os.path.dirname(token)))
    return token if folder == os.path.normcase(os.path.normpath(os.path.abspath(hooks_dir))) else ""


def _check_scan_coverage(cfg, r: _DoctorResult) -> None:
    """Advertise what each scanner will check.

    Mirrors the bullet list rendered by ``_scan_ui.render_preamble``
    so operators see the *same* category contract from doctor as
    they see when they actually run the scanner. Anything we can't
    look up via :func:`_scan_ui.categories_for` falls through as
    SKIP — the helper is the source of truth.
    """
    del cfg  # unused: categories are static per component
    from defenseclaw.commands import _scan_ui

    for component in _scan_ui.supported_components():
        cats = _scan_ui.categories_for(component)
        label = _scan_ui._COMPONENT_LABELS.get(  # type: ignore[attr-defined]
            component,
            (component, component + "s"),
        )[0]
        if cats:
            _emit(
                "pass",
                f"Scanner coverage ({label})",
                "; ".join(cats),
                r=r,
            )
        else:
            _emit("skip", f"Scanner coverage ({label})", "no categories registered", r=r)


def _verified_listener_gateway_evidence(
    cfg,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> ListenerEvidence:
    """Return structured endpoint evidence without trusting ``gateway.pid``."""
    gateway = getattr(cfg, "gateway", None)
    if gateway is None:
        return ListenerEvidence("unavailable", reason="gateway configuration is unavailable")
    try:
        api_port = int(getattr(gateway, "api_port", 0) or 0)
    except (TypeError, ValueError):
        return ListenerEvidence("unavailable", reason="configured API port is invalid")
    host = _gateway_api_host(cfg)
    platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    listener = _managed_gateway_listener_evidence(
        api_port,
        host=host,
        platform_name=platform_name,
        evidence=evidence,
    )
    if listener.status != "ok":
        return listener
    process = evidence.process(listener.pid)
    if (
        process.status == "ok"
        and gateway_executable_name(
            process.executable,
            platform_name=platform_name,
        )
        in GATEWAY_PROCESS_NAMES
    ):
        return listener
    return ListenerEvidence(
        "unavailable",
        pid=listener.pid,
        reason="listener exists but its process identity could not be verified as DefenseClaw",
    )


def _remove_stale_pid_if_unchanged(
    pid_file: str,
    inspected_fingerprint: tuple[int, int, int, int, bytes],
    *,
    platform_name: str | None = None,
) -> tuple[str, str]:
    """Delete only the PID-file object represented by prior evidence."""

    changed_detail = "gateway PID record changed or disappeared after inspection; no replacement was deleted"
    platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
    if platform_name != "win32":
        parent = os.path.dirname(os.path.abspath(pid_file)) or os.curdir
        try:
            quarantine_dir = tempfile.mkdtemp(
                prefix=".gateway-pid-doctor-",
                dir=parent,
            )
        except OSError as exc:
            return ("fail", f"could not create a private PID-file quarantine beside {pid_file}: {exc}")
        quarantined = os.path.join(quarantine_dir, os.path.basename(pid_file))
        try:
            os.rename(pid_file, quarantined)
        except FileNotFoundError:
            with contextlib.suppress(OSError):
                os.rmdir(quarantine_dir)
            return ("warn", changed_detail)
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.rmdir(quarantine_dir)
            return ("fail", f"could not atomically quarantine {pid_file} for safe removal: {exc}")

        # The rename atomically claims whichever pathname object exists at that
        # instant. Delete only if that claimed object is the one Doctor
        # inspected. A publisher may create a fresh gateway.pid after the
        # rename; it is independent and remains untouched.
        if pid_file_fingerprint(quarantined) == inspected_fingerprint:
            try:
                os.unlink(quarantined)
            except OSError as exc:
                return (
                    "fail",
                    f"could not remove the verified stale PID record; it remains preserved at {quarantined}: {exc}",
                )
            with contextlib.suppress(OSError):
                os.rmdir(quarantine_dir)
            return ("pass", "")

        # The claimed object is a concurrent replacement. Restore a regular
        # replacement with a no-clobber hard link when the canonical pathname
        # is still absent. Keep the quarantined link even after restoration:
        # another publisher could replace the restored pathname before a
        # cleanup unlink, otherwise making this safety copy its last link.
        try:
            quarantined_info = os.lstat(quarantined)
        except OSError as exc:
            return (
                "fail",
                f"{changed_detail}; the quarantined record could not be inspected at {quarantined}: {exc}",
            )
        if not stat.S_ISREG(quarantined_info.st_mode):
            return (
                "fail",
                f"{changed_detail}; a non-regular replacement remains preserved at {quarantined}",
            )
        try:
            os.link(
                quarantined,
                pid_file,
                follow_symlinks=False,
            )
        except FileExistsError:
            return (
                "fail",
                f"{changed_detail}; the current pathname and quarantined "
                f"replacement at {quarantined} were both preserved",
            )
        except (NotImplementedError, OSError) as exc:
            return (
                "fail",
                f"{changed_detail}; the replacement remains preserved at "
                f"{quarantined} because no-overwrite restoration failed: {exc}",
            )
        return (
            "warn",
            f"{changed_detail}; the replacement was restored without overwrite "
            f"and a safety link remains at {quarantined}",
        )

    # On Windows, a separate fingerprint followed by pathname deletion can
    # remove a replacement published in between. Hold a descriptor that denies
    # both writes and delete-sharing, compare that exact object, then mark that
    # same handle for deletion.
    from defenseclaw.windows_acl import delete_regular_fd, open_regular_mutation_fd

    try:
        fd = open_regular_mutation_fd(pid_file)
    except OSError as exc:
        error = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
        if error in {2, 3}:
            return ("warn", changed_detail)
        return (
            "fail",
            f"could not exclusively claim {pid_file} for safe removal: {exc}",
        )
    outcome = ("pass", "")
    try:
        if pid_file_fingerprint_from_fd(fd) != inspected_fingerprint:
            outcome = ("warn", changed_detail)
        else:
            delete_regular_fd(fd)
    except OSError as exc:
        outcome = ("fail", f"could not remove {pid_file} through its verified handle: {exc}")
    try:
        os.close(fd)
    except OSError:
        # A failed close leaves the delete disposition ambiguous. Never report
        # successful convergence in that state.
        return ("fail", f"could not close the verified PID-file handle for {pid_file}")
    return outcome


def _fix_stale_pid(
    cfg,
    *,
    assume_yes: bool,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Remove only a stale PID record that has not changed since inspection."""
    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return ("fail", "gateway data directory is unavailable; refusing PID-file repair")
    pid_file = gateway_pid_path(data_dir)
    inspected_fingerprint = pid_file_fingerprint(pid_file)
    if not inspected_fingerprint:
        record = read_pid_record(pid_file)
        if record.status == "missing":
            return ("skip", "no pid file")
        return (
            "fail",
            "PID record is unsafe or could not be bound to one inspection; refusing to remove it",
        )
    record = parse_pid_record_bytes(inspected_fingerprint[4])
    if pid_file_fingerprint(pid_file) != inspected_fingerprint:
        return (
            "fail",
            "PID record is unsafe or changed during inspection; refusing to remove it",
        )
    if record.status in {"denied", "unavailable"}:
        return ("warn", record.reason or "PID record could not be safely inspected")

    stale_reason = ""
    if record.status == "malformed":
        listener = _verified_listener_gateway_evidence(
            cfg,
            evidence=evidence,
            platform_name=platform_name,
        )
        if listener.status == "ok":
            return (
                "warn",
                "PID record is malformed but a verified gateway still owns the "
                "configured endpoint; preserving management state",
            )
        if listener.status != "missing":
            return (
                "warn",
                f"PID record is malformed but endpoint absence is not proven "
                f"({listener.reason or listener.status}); preserving management state",
            )
        stale_reason = record.reason or "PID record is malformed"
    else:
        platform_name = platform_name or ("win32" if os.name == "nt" else sys.platform)
        evidence = evidence or GatewayEvidence(platform_name=platform_name)
        process = evidence.process(record.pid)
        trust = _gateway_process_trust(
            cfg,
            record,
            process,
            platform_name=platform_name,
        )
        if trust.trusted:
            return (
                "skip",
                f"pid {record.pid} has current executable, start, and data-home identity",
            )
        if trust.code in {"legacy_identity", "unbound_home", "unavailable"}:
            return (
                "warn",
                f"{trust.detail}; preserving the PID record and refusing automatic lifecycle repair",
            )
        stale_reason = trust.detail

    if plan_only:
        return ("plan", f"remove stale PID record {pid_file}: {stale_reason}")

    if not assume_yes and not click.confirm(
        f"    Remove stale pid file {pid_file} ({stale_reason})?",
        default=True,
    ):
        return ("skip", "declined by user")

    removal_tag, removal_detail = _remove_stale_pid_if_unchanged(
        pid_file,
        inspected_fingerprint,
    )
    if removal_tag != "pass":
        return (removal_tag, removal_detail)
    return ("pass", f"removed {pid_file}: {stale_reason}")


def _fix_gateway_token(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Re-sync or create the gateway token for the active connector."""
    if not _doctor_config_present(cfg):
        return ("skip", "config.yaml is missing; run `defenseclaw init` before generating a token")

    rotate_required = bool(getattr(cfg, "_doctor_gateway_token_rotation_required", False))
    active_connector = _active_connector(cfg)
    cleaned = ""
    if not plan_only:
        from defenseclaw.commands.cmd_setup import _drop_secret_ref_gateway_tokens

        cleaned = _drop_secret_ref_gateway_tokens(cfg.data_dir)
    status, detail = _fix_gateway_token_after_cleanup(
        cfg,
        assume_yes=assume_yes,
        plan_only=plan_only,
        rotate_required=rotate_required,
        active_connector=active_connector,
    )
    if cleaned:
        # Say what was removed (issue #1404); the removal itself is a fix.
        removed = "removed a stale OpenClaw secret reference line from .env (it was not a token)"
        return ("pass" if status == "skip" else status, f"{removed}; {detail}")
    return status, detail


def _fix_gateway_token_after_cleanup(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool,
    rotate_required: bool,
    active_connector: str,
) -> tuple[str, str]:
    # The OpenClaw WebSocket credential is kept in sync first. It is never the
    # DefenseClaw master (R-TOK), so the master is still ensured below.
    synced = ""
    if active_connector == "openclaw" and not rotate_required:
        from defenseclaw.commands.cmd_setup import (
            _detect_openclaw_gateway_token,
            _save_secret_to_dotenv,
        )

        token = _normalized_gateway_token(_detect_openclaw_gateway_token(cfg.claw.config_file, cfg=cfg))
        oc_var = _OPENCLAW_GATEWAY_TOKEN_ENV
        if token and not _gateway_tokens_equal(_gateway_dotenv_tokens(cfg.data_dir).get(oc_var, ""), token):
            if plan_only:
                synced = f"persist {oc_var} (the OpenClaw credential) from the trusted OpenClaw configuration"
            elif assume_yes or click.confirm(
                f"    Update {oc_var} (the OpenClaw credential) in ~/.defenseclaw/.env from OpenClaw?",
                default=True,
            ):
                _save_secret_to_dotenv(oc_var, token, cfg.data_dir)
                synced = f"{oc_var} updated from openclaw.json"

    def _with_sync(status: str, detail: str) -> tuple[str, str]:
        if not synced:
            return status, detail
        if status == "skip":
            return ("plan" if plan_only else "pass"), synced
        return status, f"{synced}; {detail}"

    env_var = _CANONICAL_GATEWAY_TOKEN_ENV
    current, _current_env, _current_source = _daemon_effective_gateway_token(cfg)
    if current and not rotate_required:
        return _with_sync("skip", f"{env_var} already set")
    if _unreadable_gateway_dotenv(cfg):
        return _with_sync("fail", _missing_gateway_token_detail(cfg))

    configured_env = (getattr(cfg.gateway, "token_env", "") or "").strip()
    if configured_env and not any(
        _env_names_equal(configured_env, allowed) for allowed in (_OPENCLAW_GATEWAY_TOKEN_ENV, env_var)
    ):
        if rotate_required:
            return (
                "fail",
                f"token_env={configured_env!r} is externally managed and may have "
                "been exposed; rotate that provider manually before restarting",
            )
        return _with_sync("skip", f"token_env={configured_env!r} is externally managed; not generating a replacement")

    action = "Rotate" if rotate_required else "Generate and store"
    if plan_only:
        verb = "rotate" if rotate_required else "generate"
        provider_effect = ""
        if rotate_required and _env_names_equal(
            configured_env,
            _OPENCLAW_GATEWAY_TOKEN_ENV,
        ):
            provider_effect = (
                f"; repoint gateway.token_env from {_OPENCLAW_GATEWAY_TOKEN_ENV!r} "
                f"to {_CANONICAL_GATEWAY_TOKEN_ENV!r} in config.yaml"
            )
        return _with_sync(
            "plan",
            f"{verb} {env_var} in {os.path.join(cfg.data_dir, '.env')} "
            f"({'restart and authenticate replacement gateway' if rotate_required else 'value remains redacted'})"
            f"{provider_effect}",
        )
    if not assume_yes and not click.confirm(
        f"    {action} {env_var} in {cfg.data_dir}/.env?",
        default=True,
    ):
        return _with_sync("skip", "declined by user")

    import secrets

    token = secrets.token_hex(32)
    if rotate_required:
        return _rotate_exposed_gateway_token(cfg, token)

    from defenseclaw.commands.cmd_setup import _save_secret_to_dotenv

    try:
        _save_secret_to_dotenv(env_var, token, cfg.data_dir)
    except OSError as exc:
        return _with_sync("fail", f"could not persist gateway token: {exc}")
    return _with_sync("pass", f"generated {env_var} in {os.path.join(cfg.data_dir, '.env')} (value redacted)")


def _rotate_exposed_gateway_token(cfg, token: str) -> tuple[str, str]:
    """Rotate an exposed token across one fail-closed A/B lifecycle boundary."""
    from defenseclaw.commands.cmd_setup import _rotate_token_transaction
    from defenseclaw.context import AppContext

    gateway = getattr(cfg, "gateway", None)
    configured_env = str(getattr(gateway, "token_env", "") or "").strip()
    repointed = bool(configured_env) and _env_names_equal(
        configured_env,
        _OPENCLAW_GATEWAY_TOKEN_ENV,
    )

    # The transaction starts B from an authoritative reload of config.yaml.
    # Repoint the one supported legacy provider before taking its snapshot so
    # B cannot reload the still-exposed legacy value. Custom providers were
    # rejected by _fix_gateway_token before this helper is reached.
    if repointed:
        try:
            gateway.token_env = _CANONICAL_GATEWAY_TOKEN_ENV
            cfg.save()
        except (OSError, AttributeError):
            gateway.token_env = configured_env
            return (
                "fail",
                "could not repoint the legacy gateway token provider before the fail-closed rotation transaction",
            )

    app = AppContext()
    app.cfg = cfg
    dotenv_path = os.path.join(cfg.data_dir, ".env")
    try:
        _rotate_token_transaction(
            app,
            dotenv_path,
            token,
            "action=doctor-exposure-rotation restart=true",
            recover_previous_runtime=False,
        )
    except Exception as exc:  # noqa: BLE001 - redact transaction internals.
        restore_failed = False
        if repointed:
            gateway.token_env = configured_env
            try:
                cfg.save()
            except (OSError, AttributeError):
                restore_failed = True
        detail = (
            "exposed-token rotation did not reach verified gateway B; "
            "the compromised generation was not intentionally restarted"
        )
        if restore_failed:
            detail += "; the prior gateway.token_env could not be restored"
        return ("fail", f"{detail} ({type(exc).__name__})")

    # Keep this Doctor process aligned with B. If the value came from a stale
    # parent export, _doctor_stale_parent_gateway_env_names still preserves the
    # actionable warning for subsequent shells.
    os.environ[_CANONICAL_GATEWAY_TOKEN_ENV] = token
    setattr(cfg, "_doctor_gateway_token_was_rotated", True)
    setattr(cfg, "_doctor_gateway_token_activation_verified", True)
    setattr(
        cfg,
        "_doctor_stale_parent_gateway_env_names",
        tuple(getattr(cfg, "_doctor_external_gateway_env_names", ())),
    )
    return (
        "pass",
        f"rotated {_CANONICAL_GATEWAY_TOKEN_ENV} in {dotenv_path} after prior "
        "read exposure; gateway B reached verified readiness (value redacted)",
    )


def _fix_gateway_token_env(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Repoint ``cfg.gateway.token_env`` at the canonical var when stale.

    Companion to :func:`_check_gateway_token_env_alignment`. The check
    just flags drift; this fixer actually rewrites
    ``cfg.gateway.token_env`` from the legacy ``OPENCLAW_GATEWAY_TOKEN``
    (or any other empty-in-env value) to ``DEFENSECLAW_GATEWAY_TOKEN``
    when the latter is populated. Saves config.yaml in place.

    Returns ``("skip", ...)`` when no fix is needed (config already
    aligned, or no canonical token to repoint AT), ``("pass", ...)``
    when the rewrite lands successfully, ``("fail", ...)`` on write
    error.

    Why ``cfg.save()`` and not a surgical YAML patch: ``GatewayConfig``
    is a small dataclass and the save round-trips through the
    canonical writer — this guarantees the field is serialized the
    same way as anywhere else in the codebase. Surgical patching
    would diverge from the live config schema if a future field is
    added between writes.
    """
    gw = getattr(cfg, "gateway", None)
    if gw is None:
        return ("skip", "no gateway config")
    if not _doctor_config_present(cfg):
        return ("skip", "config.yaml is missing; refusing to create it from an auto-fix")

    configured_env = getattr(gw, "token_env", "") or ""
    canonical = "DEFENSECLAW_GATEWAY_TOKEN"
    exposure_rotation = bool(getattr(cfg, "_doctor_gateway_token_was_rotated", False))
    projected_state_keys = set(
        getattr(cfg, "_doctor_projected_repair_state_keys", ())
    )
    canonical_projected = "gateway-token-canonical-present" in projected_state_keys

    # Already on the canonical name — nothing to do, regardless of whether
    # the value is populated. The missing-value fixer owns that case.
    if _env_names_equal(configured_env, canonical):
        return ("skip", f"token_env already set to {canonical}")
    if (
        plan_only
        and canonical_projected
        and bool(getattr(cfg, "_doctor_gateway_token_rotation_required", False))
        and _env_names_equal(configured_env, _OPENCLAW_GATEWAY_TOKEN_ENV)
    ):
        return (
            "skip",
            "the preceding exposed-token rotation plan already discloses and "
            f"performs the gateway.token_env repoint to {canonical}",
        )

    # OPENCLAW_GATEWAY_TOKEN is the OpenClaw credential, never the master
    # (R-TOK): it is repointed even when populated. Any other populated
    # provider is working and retains precedence.
    legacy = _env_names_equal(configured_env, _OPENCLAW_GATEWAY_TOKEN_ENV)
    if (
        not exposure_rotation
        and configured_env
        and not legacy
        and _normalized_gateway_token(os.environ.get(configured_env, ""))
    ):
        return ("skip", f"configured token provider {configured_env} is populated")

    # Do not touch a custom operator override. Only auto-repoint the
    # legacy OPENCLAW_ default.
    if configured_env and not legacy:
        return (
            "skip",
            f"token_env={configured_env!r} is a custom override; not auto-rewriting",
        )

    # Only proceed when the canonical var is actually populated —
    # otherwise we'd be repointing at another empty var, which buys
    # nothing and obscures the underlying "no token anywhere" state.
    if not _normalized_gateway_token(os.environ.get(canonical, "")) and not canonical_projected:
        return ("skip", f"{canonical} is not set; nothing to repoint at")

    if plan_only:
        return (
            "plan",
            f"repoint gateway.token_env from {configured_env!r} to {canonical!r} in config.yaml",
        )

    if not assume_yes and not click.confirm(
        f"    Repoint cfg.gateway.token_env from {configured_env!r} to {canonical!r} in config.yaml?",
        default=True,
    ):
        return ("skip", "declined by user")

    try:
        gw.token_env = canonical
        cfg.save()
    except (OSError, AttributeError) as exc:
        gw.token_env = configured_env
        return ("fail", f"could not save config: {type(exc).__name__}: {exc}")

    return ("pass", f"token_env repointed to {canonical}")


def _watchdog_repair_posture(
    cfg,
    *,
    evidence: GatewayEvidence | None = None,
    platform_name: str | None = None,
) -> tuple[bool, str]:
    """Return whether the gateway lifecycle may safely attempt a start."""
    platform_name = platform_name or sys.platform
    if platform_name != "win32":
        # Only native Windows installs run a watchdog process; say so plainly
        # without naming another OS (GAP-1363).
        return (False, "not needed on this system (no watchdog process to repair)")
    if not _watchdog_enabled(cfg):
        return (False, "watchdog is disabled by configuration")
    evidence = evidence or GatewayEvidence(platform_name=platform_name)
    posture, detail, state = _inspect_windows_watchdog_runtime(cfg, evidence)
    if posture in {"stopped", "invalid", "stale"}:
        return (True, f"enabled but not running: {detail}")
    if posture == "running":
        if state is not None and state.status == "ok" and state.state in {"degraded", "down"}:
            return (
                False,
                f"watchdog is running with last-known state {state.state}; repair the downstream subsystem instead",
            )
        return (False, "watchdog is already running")
    if posture in {"unsafe", "foreign", "unowned"}:
        return (False, f"refusing automatic repair of {posture} lifecycle ownership: {detail}")
    return (False, f"watchdog lifecycle cannot be inspected safely: {detail}")


def _watchdog_lifecycle_executable() -> str | None:
    """Resolve the custody-checked gateway controller, as other lifecycle repairs do."""
    from defenseclaw.commands.cmd_setup import _gateway_lifecycle_executable

    return _gateway_lifecycle_executable(native=True)


def _preview_watchdog_runtime_fix(cfg) -> tuple[str, str]:
    repair, detail = _watchdog_repair_posture(cfg)
    if not repair:
        tag = "warn" if detail.startswith(("refusing", "watchdog lifecycle cannot")) else "skip"
        return (tag, f"{detail} (dry-run; no changes made)")
    gw_binary = _watchdog_lifecycle_executable()
    if not gw_binary:
        return (
            "warn",
            f"{detail}; no verified defenseclaw-gateway executable is installed, so no supported "
            "repair is available (dry-run; no changes made)",
        )
    return (
        "skip",
        f"would run 'defenseclaw-gateway watchdog start' for {detail}; the gateway lifecycle will "
        "revalidate ownership and refuse unsafe PID/reparse/process identity evidence "
        "(dry-run; no changes made)",
    )


def _fix_watchdog_runtime(cfg, *, assume_yes: bool) -> tuple[str, str]:
    """Start an enabled stopped watchdog through its guarded lifecycle path."""
    repair, detail = _watchdog_repair_posture(cfg)
    if not repair:
        tag = "warn" if detail.startswith(("refusing", "watchdog lifecycle cannot")) else "skip"
        return (tag, detail)
    gw_binary = _watchdog_lifecycle_executable()
    if not gw_binary:
        return ("warn", f"{detail}; no verified defenseclaw-gateway executable is installed")
    if not assume_yes and not click.confirm(
        "    Start the enabled stopped watchdog through the guarded gateway lifecycle?",
        default=True,
    ):
        return ("skip", "declined by user")
    try:
        result = run_pinned_executable(
            [gw_binary, "watchdog", "start"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ("fail", "watchdog start command timed out after 30s")
    except OSError as exc:
        return ("fail", f"could not invoke watchdog start: {exc}")
    if result.returncode != 0:
        lines = (result.stderr or result.stdout or "watchdog start failed").strip().splitlines()
        return ("fail", lines[0] if lines else "watchdog start failed")
    return ("pass", "watchdog started through the guarded gateway lifecycle")


def _gateway_lifecycle_selection(
    cfg,
    *,
    search_path: str | None = None,
) -> _GatewayLifecycleSelection:
    """Select the exact executable used by compatibility and lifecycle work."""
    from defenseclaw.commands.cmd_setup import (
        _gateway_lifecycle_executable,
        _trusted_gateway_lifecycle_executable,
    )

    process_trust = _managed_gateway_process_trust_for_lifecycle(cfg)
    if (
        process_trust.trusted
        and process_trust.record is not None
        and not process_trust.authenticated_migration
    ):
        candidate = process_trust.record.executable
        if not candidate or not os.path.isabs(candidate):
            return _GatewayLifecycleSelection(None, True)
        executable = _trusted_gateway_lifecycle_executable(
            str(os.path.realpath(candidate))
        )
        return _GatewayLifecycleSelection(executable, True)

    return _GatewayLifecycleSelection(
        _gateway_lifecycle_executable(search_path=search_path),
        False,
    )


def _untrusted_gateway_on_path(search_path: str) -> str:
    """Name a defenseclaw-gateway on the search path that failed the custody check.

    The lifecycle refuses such a binary, and the repair used to report it as
    "binary not found".
    """
    from defenseclaw.commands.cmd_setup import _refused_gateway_lifecycle_candidate

    return _refused_gateway_lifecycle_candidate(search_path)


def _repair_gateway_lifecycle(cfg, *, start_if_stopped: bool) -> tuple[bool, str]:
    """Run setup's ownership-aware gateway lifecycle in the selected home.

    The setup boundary resolves the verified packaged Windows sibling instead
    of trusting PATH, validates live PID identity before a restart, and waits
    for API readiness.  Pin all supported home/config variables so a Doctor
    process launched from another checkout cannot repair the wrong install.
    Presentation is captured to preserve ``doctor --json-output``.
    """
    from defenseclaw.commands.cmd_setup import (
        _restart_defense_gateway,
        _rotate_token_child_environment,
    )
    from defenseclaw.config import config_path_for_data_dir

    data_dir = os.path.abspath(cfg.data_dir)
    config_file = str(config_path_for_data_dir(data_dir))
    token, token_env_name, _token_source = _daemon_effective_gateway_token(cfg)
    child_env = _rotate_token_child_environment(data_dir, config_file, token)
    if token_env_name and (not dotenv_key_is_valid(token_env_name) or dotenv_key_is_process_control(token_env_name)):
        return False, "configured gateway token_env is unsafe for lifecycle execution"
    if token and token_env_name:
        child_env[token_env_name] = token

    selection = _gateway_lifecycle_selection(
        cfg,
        search_path=child_env.get("PATH", os.defpath),
    )
    if selection.executable is None:
        if selection.requires_running_process:
            return False, "verified running gateway executable is unavailable"
        return False, _untrusted_gateway_on_path(child_env.get("PATH", os.defpath)) or "binary not found"
    from defenseclaw.commands.cmd_setup import _trusted_gateway_lifecycle_executable

    revalidated_executable = _trusted_gateway_lifecycle_executable(
        selection.executable
    )
    if (
        revalidated_executable is None
        or os.path.normcase(os.path.abspath(revalidated_executable))
        != os.path.normcase(os.path.abspath(selection.executable))
    ):
        if selection.requires_running_process:
            return False, "verified running gateway executable is unavailable"
        return False, "binary not found"
    try:
        compatibility_problems = _component_compatibility_problems_for_executable(
            cfg,
            revalidated_executable,
        )
    except Exception:
        # Preserve the compatibility gate's fail-open-on-unknown policy:
        # only positive unsupported evidence blocks lifecycle work.
        compatibility_problems = ()
    if compatibility_problems:
        from defenseclaw.doctor_health import HealthStatus

        if any(
            finding.status is HealthStatus.UNSUPPORTED
            for finding in compatibility_problems
        ):
            return (
                False,
                "selected lifecycle components are positively unsupported",
            )

    managed_env = {
        "DEFENSECLAW_HOME": data_dir,
        "DEFENSECLAW_DATA_DIR": data_dir,
        "DEFENSECLAW_CONFIG": config_file,
    }
    previous_env = {name: os.environ.get(name) for name in managed_env}
    output = io.StringIO()
    try:
        os.environ.update(managed_env)
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            repaired = _restart_defense_gateway(
                data_dir,
                start_if_stopped=start_if_stopped,
                child_env=child_env,
                lifecycle_executable=revalidated_executable,
                lifecycle_executable_requires_running=selection.requires_running_process,
            )
    finally:
        for name, value in previous_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    rendered = " ".join(output.getvalue().split())
    safe_reasons = (
        "live gateway.pid did not verify as DefenseClaw gateway",
        "binary not found",
        "API health timed out",
        "ready after launcher timeout",
        "timed out; final status is not healthy",
        "not running — skipping restart",
        "verified running executable is no longer active",
        "binary is not a verified executable file",
    )
    reason = next((candidate for candidate in safe_reasons if candidate in rendered), "")
    if not repaired and not reason:
        # The gateway's own start refusal (for example a port held by another
        # process) is fixed, secret-free text; pass it through.
        for line in output.getvalue().splitlines():
            for marker in (
                "cannot start the gateway: ",
                "cannot restart the gateway: ",
                "start daemon readiness: ",
                "restart daemon readiness: ",
            ):
                if marker in line:
                    reason = line[line.index(marker):].strip()[:400]
                    break
            if reason:
                break
    if not repaired and not reason and "opencode" in _doctor_active_connectors(cfg):
        # The gateway stops when OpenCode's plugin folder is writable by
        # other accounts; name the folder instead of a generic readiness line.
        if unsafe := opencode_unsafe_plugin_paths(connector_config_files("opencode")[:1]):
            advice = opencode_custody_text(unsafe)
            reason = f"{advice.named} {advice.why}; {advice.action}"
    if not repaired and not reason:
        reason = (
            "managed lifecycle did not reach verified readiness; run `defenseclaw-gateway start` to see why"
        )
    return repaired, reason


def _fix_gateway_token_drift(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Restart the sidecar when its in-memory token != current .env.

    Companion to :func:`_check_gateway_token_drift`. The check just
    flags the drift; this fixer offers to bounce the sidecar so it
    re-reads the dotenv and starts serving the current token. We
    deliberately do NOT touch the dotenv itself — the operator's
    intent is preserved.

    Why a restart and not an in-place token reload: the sidecar
    holds the token in memory in a dozen places (auth middleware,
    connector credentials, hook scripts cached on disk). A
    SIGHUP-style reload would have to walk all of those; a clean
    restart is the only honest fix.

    Returns ``("skip", ...)`` when there's nothing to fix (no drift
    detected, no live sidecar, can't introspect), ``("pass", ...)``
    on successful restart, ``("fail", ...)`` when the restart
    invocation errors out.
    """
    if not _doctor_config_present(cfg):
        return ("skip", "config.yaml is missing; refusing to restart an uninitialized gateway")

    projected_repairs = set(getattr(cfg, "_doctor_projected_repair_ids", ()))
    if plan_only and "doctor.gateway.pid.remove-stale" in projected_repairs:
        return (
            "skip",
            "the preceding stale-PID removal plan establishes that no managed "
            "gateway generation remains to reconcile",
        )
    if (
        plan_only
        and "doctor.gateway.token.ensure" in projected_repairs
        and bool(getattr(cfg, "_doctor_gateway_token_rotation_required", False))
    ):
        return (
            "skip",
            "the preceding exposed-token rotation plan already performs the "
            "gateway A/B restart and authenticated replacement verification",
        )

    pid_file = gateway_pid_path(cfg.data_dir)
    process_trust = _managed_gateway_process_trust_for_lifecycle(cfg)
    if process_trust.code in {"missing", "missing_process"}:
        return ("skip", "no live sidecar to restart")
    if not process_trust.trusted:
        return (
            "fail",
            f"{process_trust.detail}; refusing to send credentials or restart. "
            "Stop an older unbound generation through the trusted service "
            "manager that launched it, verify it exited, then rerun "
            "`defenseclaw doctor --fix` to remove the stale record and start "
            "a current bound generation.",
        )
    pid = process_trust.pid
    inspected_fingerprint = pid_file_fingerprint(pid_file)
    if not inspected_fingerprint:
        return ("fail", "gateway PID record is unsafe or changed during inspection")

    probe_token, token_env_name, token_source = _daemon_effective_gateway_token(cfg)
    if not probe_token:
        projected_state_keys = set(
            getattr(cfg, "_doctor_projected_repair_state_keys", ())
        )
        known_token_projected = bool(
            projected_state_keys
            & {
                "gateway-token-canonical-present",
                "gateway-token-legacy-present",
            }
        )
        if plan_only and known_token_projected:
            listener_trust = _trusted_gateway_listener(cfg)
            if listener_trust.code in {"foreign_listener", "ambiguous_listener"}:
                return (
                    "fail",
                    f"{listener_trust.detail}; refusing to plan a credential-bearing restart",
                )
            if not listener_trust.trusted and listener_trust.code not in {
                "missing_listener",
                "unavailable",
            }:
                return (
                    "fail",
                    f"{listener_trust.detail}; refusing automatic authentication repair",
                )
            return (
                "plan",
                f"restart verified sidecar pid {pid} after the preceding managed "
                "token persistence, then authenticate and verify the replacement; "
                "no placeholder credential was sent during planning",
            )
        return ("skip", "no configured gateway token to reconcile")

    # The authenticated endpoint is authoritative, but a master token is sent
    # only after exact listener/PID/home identity is proven. Listener-only
    # uncertainty may fall back to read-only process-environment evidence, but
    # identity, home, foreign-owner, and ambiguity failures never authorize a
    # lifecycle mutation.
    auth_rejected = False
    hook_drift = ""
    trust = _trusted_gateway_listener_for_lifecycle(cfg)
    if trust.code in {"foreign_listener", "ambiguous_listener"}:
        return (
            "fail",
            f"{trust.detail}; refusing to send the configured token",
        )
    if trust.trusted:
        code, body = _http_probe(
            _gateway_api_url(cfg, "/status"),
            headers={"Authorization": f"Bearer {probe_token}"},
            timeout=3.0,
            response_limit=64 * 1024,
            allow_truncation=False,
            bypass_proxy=True,
            bound_peer=trust,
        )
        if code == 200:
            runtime_ok, runtime_detail = _authenticated_runtime_matches(cfg, trust.pid, body)
            if not runtime_ok:
                return ("fail", runtime_detail)
            # A restart re-reads every connector hook credential and re-issues
            # a damaged one (GAP-1244).
            hook_drift = ", ".join(_connector_hook_credential_problems(cfg, trust))
            if not hook_drift:
                return ("skip", "gateway already accepts the configured token")
        auth_rejected = code in {401, 403, 503}
        if not auth_rejected and not hook_drift:
            detail = _token_probe_failure(code, body)
            return (
                "fail",
                f"trusted gateway authentication verification was unavailable ({detail}); "
                "refusing to restart based only on process-environment evidence",
            )
    elif trust.code not in {"missing_listener", "unavailable"}:
        return (
            "fail",
            f"{trust.detail}; refusing automatic authentication repair",
        )

    if not auth_rejected and not hook_drift:
        if not token_env_name:
            return ("skip", f"authentication could not be verified ({trust.detail})")
        process_token = _read_process_env_var(pid, token_env_name)
        if process_token is None:
            return ("skip", f"could not inspect sidecar pid {pid} env or verify authentication")
        process_token = _normalized_gateway_token(process_token)
        if not process_token:
            return ("skip", f"sidecar pid {pid} has no inspectable {token_env_name} value")
        if _gateway_tokens_equal(process_token, probe_token):
            return ("skip", "sidecar token already matches the daemon-effective token")

    if plan_only:
        if hook_drift:
            return (
                "plan",
                f"restart verified sidecar pid {pid} to re-read or re-issue the {hook_drift} hook credential",
            )
        return (
            "plan",
            f"restart verified sidecar pid {pid} and authenticate the replacement "
            f"with the {token_source or 'configured token'}",
        )

    if not assume_yes and not click.confirm(
        f"    Restart sidecar (pid {pid}) to pick up the "
        f"{f'{hook_drift} hook credential' if hook_drift else token_source or 'configured token'}? "
        "In-flight requests will be interrupted.",
        default=True,
    ):
        return ("skip", "declined by user")

    if pid_file_fingerprint(pid_file) != inspected_fingerprint:
        return (
            "fail",
            "gateway PID record changed after verification; refusing to restart a replacement",
        )
    repaired, lifecycle_detail = _repair_gateway_lifecycle(cfg, start_if_stopped=False)
    if not repaired:
        return (
            "fail",
            f"gateway restart or readiness verification failed ({lifecycle_detail}); run `defenseclaw-gateway status`",
        )

    # A public /health readiness result is not enough to claim authentication
    # repair. Re-resolve the daemon-effective token and verify it against the
    # replacement process using the strongest evidence available.
    replacement_token, _replacement_env, _replacement_source = _daemon_effective_gateway_token(cfg)
    if not replacement_token:
        return ("fail", "gateway restarted but no daemon-effective token remains configured")
    replacement_trust = _trusted_gateway_listener(cfg)
    if not replacement_trust.trusted:
        return (
            "fail",
            "gateway restarted but replacement endpoint ownership/authentication "
            f"could not be verified ({replacement_trust.detail})",
        )
    code, body = _http_probe(
        _gateway_api_url(cfg, "/status"),
        headers={"Authorization": f"Bearer {replacement_token}"},
        timeout=3.0,
        response_limit=64 * 1024,
        allow_truncation=False,
        bypass_proxy=True,
        bound_peer=replacement_trust,
    )
    if code != 200:
        return ("fail", f"gateway restarted but still rejects configured authentication (HTTP {code})")
    runtime_ok, runtime_detail = _authenticated_runtime_matches(
        cfg,
        replacement_trust.pid,
        body,
    )
    if not runtime_ok:
        return ("fail", runtime_detail)
    if hook_drift:
        still = ", ".join(_connector_hook_credential_problems(cfg, replacement_trust))
        if still:
            return ("fail", f"gateway restarted but still refuses the {still} hook credential")
        return ("pass", f"sidecar restarted and the {hook_drift} hook credential is accepted again")
    return ("pass", "sidecar restarted and authenticated token acceptance was verified")


def _gateway_service_health_assessment(cfg, health: dict) -> tuple[str, str]:
    """Classify health without treating operational failures as stale config.

    Returns ``(kind, detail)`` where kind is ``healthy``, ``repairable``,
    ``operational``, or ``invalid``.  Only deterministic on-disk/runtime
    divergence is repairable; reconnecting/error/starting states generally
    depend on an upstream service and must remain diagnostics, not restart
    loops.
    """
    healthy_states = {"running", "healthy"}
    inactive_states = {"disabled", "stopped"}
    repair_reasons: list[str] = []
    operational_reasons: list[str] = []
    invalid_reasons: list[str] = []

    api = health.get("api")
    if not isinstance(api, dict):
        return ("invalid", "required api subsystem is absent from health")
    api_state = api.get("state", api.get("status", ""))
    if not isinstance(api_state, str):
        return ("invalid", "required api subsystem has malformed health state")
    api_state = api_state.strip().lower()
    if api_state in inactive_states:
        repair_reasons.append(f"required api subsystem reports {api_state}")
    elif api_state not in healthy_states:
        operational_reasons.append(f"required api subsystem reports {api_state or 'unknown'}")

    for subsystem in ("gateway", "watcher", "telemetry", "guardrail", "sandbox"):
        info = health.get(subsystem)
        expected = _subsystem_expected_enabled(cfg, subsystem)
        if not isinstance(info, dict):
            if expected is True:
                invalid_reasons.append(f"{subsystem} is enabled in config but absent from health")
            continue
        raw_state = info.get("state", info.get("status", ""))
        if not isinstance(raw_state, str):
            invalid_reasons.append(f"{subsystem} has malformed health state")
            continue
        state = raw_state.strip().lower()
        if subsystem == "sandbox" and state == "degraded":
            # A sandbox listener or manager that failed: a gateway restart
            # cannot be relied on to fix it, and it may not block repairs of
            # real drift. `defenseclaw sandbox doctor` reports it.
            continue

        if expected is True and state in inactive_states:
            repair_reasons.append(f"{subsystem} is enabled in config but reports {state}")
        elif (
            expected is False
            and subsystem
            in {
                "gateway",
                "watcher",
                "guardrail",
                "sandbox",
            }
            and state in healthy_states
        ):
            repair_reasons.append(f"{subsystem} is disabled in config but reports {state}")
        elif state not in healthy_states | inactive_states:
            operational_reasons.append(f"{subsystem} reports {state or 'unknown'}")

    if invalid_reasons:
        return ("invalid", "; ".join(invalid_reasons))
    if operational_reasons:
        return ("operational", "; ".join(operational_reasons))
    if repair_reasons:
        return ("repairable", "; ".join(repair_reasons))
    return ("healthy", "gateway health matches the current configuration")


def _gateway_restart_cooldown_remaining(
    trust: _GatewayTrust,
    *,
    now: float | None = None,
    cooldown_seconds: float = 60.0,
) -> int:
    """Return a bounded cooldown for a recently started managed generation."""

    record = trust.record
    if not trust.trusted or record is None or not record.start_time:
        return 0
    try:
        started_at = float(record.start_time)
    except (TypeError, ValueError, OverflowError):
        return 0
    current = time.time() if now is None else now
    age = current - started_at
    if age < 0 or age >= cooldown_seconds:
        return 0
    return max(1, int(cooldown_seconds - age))


def _fix_gateway_service(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Start an absent gateway or restart one with stale subsystem state."""
    if not _doctor_config_present(cfg):
        return ("skip", "config.yaml is missing; run `defenseclaw init` before starting the gateway")

    projected_repairs = set(getattr(cfg, "_doctor_projected_repair_ids", ()))
    if plan_only and "doctor.gateway.token.reconcile-runtime" in projected_repairs:
        return (
            "skip",
            "the preceding runtime-token reconciliation plan already restarts "
            "and verifies the managed gateway; service health will be re-evaluated afterward",
        )
    if (
        plan_only
        and "doctor.gateway.token.ensure" in projected_repairs
        and bool(getattr(cfg, "_doctor_gateway_token_rotation_required", False))
    ):
        return (
            "skip",
            "the preceding exposed-token rotation plan already performs and "
            "verifies the gateway A/B restart; service health will be re-evaluated afterward",
        )
    stale_pid_projected = (
        plan_only and "doctor.gateway.pid.remove-stale" in projected_repairs
    )

    code, body = _gateway_health_probe(
        cfg,
        timeout=3.0,
        response_limit=_HEALTH_DOCUMENT_MAX_BYTES,
        allow_truncation=False,
        bypass_proxy=True,
    )
    if (
        code == 0
        and body.startswith("gateway listener identity is unverified:")
        and not stale_pid_projected
    ):
        endpoint_trust = _trusted_gateway_listener_for_lifecycle(cfg)
        if endpoint_trust.code != "missing":
            return ("fail", f"{endpoint_trust.detail}; refusing lifecycle mutation")

    reason = ""
    process_trust: _GatewayTrust | None = None
    inspected_fingerprint: tuple[int, int, int, int, bytes] | None = None
    port_refused = code == 0 and "refused" in body.lower()
    foreground = None if port_refused else _own_foreground_gateway(cfg)
    if foreground is not None:
        return (
            "skip",
            f"this account's own foreground gateway (PID {foreground.pid}) serves the API port; "
            "its state is unverified, so it was not restarted",
        )
    foreign_holder = "" if port_refused else _foreign_gateway_port_holder(cfg)
    if foreign_holder:
        return ("fail", _foreign_gateway_port_detail(cfg, foreign_holder))
    if code == 200:
        try:
            health = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return ("skip", "gateway is reachable; health details are not parseable")
        if not isinstance(health, dict):
            return ("skip", "gateway is reachable; health details are not an object")
        health_kind, reason = _gateway_service_health_assessment(cfg, health)
        if health_kind == "healthy":
            return ("skip", "gateway service already healthy and current")
        if health_kind in {"operational", "invalid"}:
            return (
                "skip",
                f"gateway is reachable but {reason}; automatic restart was not attempted",
            )
        endpoint_trust = _trusted_gateway_listener_for_lifecycle(cfg)
        if not endpoint_trust.trusted:
            return (
                "fail",
                f"gateway health suggests repair, but {endpoint_trust.detail}; refusing lifecycle mutation",
            )
        process_trust = endpoint_trust
        inspected_fingerprint = pid_file_fingerprint(gateway_pid_path(cfg.data_dir))
    else:
        if code != 0:
            return (
                "fail",
                f"configured gateway endpoint returned HTTP {code} without a valid health document; "
                "refusing automatic startup/restart",
            )
        reason = "gateway service is unreachable"
        process_trust = _managed_gateway_process_trust_for_lifecycle(cfg)
        pid_path = gateway_pid_path(cfg.data_dir)
        listener = _managed_gateway_listener_evidence(
            _gateway_api_port(cfg),
            host=_gateway_api_host(cfg),
        )
        if stale_pid_projected:
            process_trust = _GatewayTrust(
                "missing",
                "preceding repair plan removes positively stale managed PID state",
            )
        if process_trust.trusted:
            inspected_fingerprint = pid_file_fingerprint(pid_path)
            if listener.status == "ok" and listener.pid != process_trust.pid:
                return (
                    "fail",
                    "configured API endpoint is owned by another process; refusing to restart the managed gateway",
                )
            if listener.status in {"ambiguous", "denied", "unavailable"}:
                return (
                    "fail",
                    f"{listener.reason or 'configured API endpoint ownership is unavailable'}; "
                    "refusing to restart the managed gateway",
                )
        elif process_trust.code == "missing":
            if listener.status != "missing":
                return (
                    "fail",
                    f"{listener.reason or 'configured API endpoint ownership is unavailable'}; "
                    "refusing to start a potentially conflicting gateway",
                )
        else:
            return (
                "fail",
                f"{process_trust.detail}; refusing automatic gateway startup/restart. "
                "Run `defenseclaw doctor --fix` again after reconciling gateway.pid.",
            )

    pid = process_trust.pid if process_trust and process_trust.trusted else 0
    if process_trust and (cooldown := _gateway_restart_cooldown_remaining(process_trust)):
        return (
            "warn",
            f"managed gateway generation started recently; restart cooldown has {cooldown}s remaining",
        )
    if pid and not inspected_fingerprint:
        return ("fail", "gateway PID record changed or is unsafe; refusing lifecycle mutation")
    action = "restart" if pid else "start"
    # A start or restart the gateway will refuse over files only root can
    # change is not tried: it would fail, and a restart would leave a running
    # gateway stopped. Say so and print the chain instead (GAP-0788).
    blocked_by, chain = _root_leftover_start_blocker(cfg)
    if blocked_by:
        return (
            "fail",
            f"cannot {action} the gateway: {', '.join(blocked_by)} are root-owned and doctor cannot "
            f"repair root-owned files as this account, so the {action} was not tried; {chain}",
        )
    if plan_only:
        return (
            "plan",
            f"{action} the verified managed gateway because {reason}; "
            "verify replacement listener ownership and complete health",
        )
    if not assume_yes and not click.confirm(
        f"    {action.capitalize()} the gateway because {reason}?",
        default=True,
    ):
        return ("skip", "declined by user")

    if pid and pid_file_fingerprint(gateway_pid_path(cfg.data_dir)) != inspected_fingerprint:
        return (
            "fail",
            "gateway PID record changed after verification; refusing to restart a replacement",
        )
    repaired, lifecycle_detail = _repair_gateway_lifecycle(cfg, start_if_stopped=True)
    if not repaired:
        return (
            "fail",
            f"could not {action} gateway service ({lifecycle_detail}); run `defenseclaw-gateway status`",
        )

    verified_code, verified_body = _gateway_health_probe(
        cfg,
        timeout=3.0,
        response_limit=_HEALTH_DOCUMENT_MAX_BYTES,
        allow_truncation=False,
        bypass_proxy=True,
    )
    if verified_code != 200:
        return (
            "fail",
            f"gateway {action}ed but the complete health document is unavailable (HTTP {verified_code})",
        )
    try:
        verified_health = json.loads(verified_body)
    except (json.JSONDecodeError, TypeError):
        return ("fail", f"gateway {action}ed but its health document is not parseable")
    if not isinstance(verified_health, dict):
        return ("fail", f"gateway {action}ed but its health document is not an object")
    verified_api = verified_health.get("api")
    verified_api_state = (
        verified_api.get("state", verified_api.get("status", "")) if isinstance(verified_api, dict) else ""
    )
    if not isinstance(verified_api_state, str) or verified_api_state.strip().lower() not in {
        "running",
        "healthy",
    }:
        return ("fail", f"gateway {action}ed but the local API is not ready")
    verified_kind, verified_detail = _gateway_service_health_assessment(cfg, verified_health)
    if verified_kind in {"repairable", "invalid"}:
        return (
            "fail",
            f"gateway {action}ed but repair did not converge: {verified_detail}",
        )
    replacement_trust = _trusted_gateway_listener(cfg)
    if not replacement_trust.trusted:
        return (
            "fail",
            f"gateway {action}ed but replacement ownership did not converge: {replacement_trust.detail}",
        )
    if verified_kind == "operational":
        return (
            "warn",
            f"gateway service {action}ed and ownership verified; {verified_detail}",
        )
    return ("pass", f"gateway service {action}ed and ownership verified (repaired because {reason})")


def _fix_dotenv_perms(
    cfg,
    *,
    assume_yes: bool,
    platform_name: str | None = None,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Protect the dotenv with POSIX 0600 or a private Windows DACL."""
    from defenseclaw.file_permissions import (
        protect_private_file,
        windows_acl_confidentiality_error,
        windows_acl_write_error,
    )

    data_dir = _configured_gateway_data_dir(cfg)
    if not data_dir:
        return (
            "fail",
            "gateway data directory is unavailable; refusing to repair or consume dotenv credentials",
        )
    if data_dir_problem := _gateway_data_dir_integrity_problem(cfg):
        return (
            "fail",
            f"{data_dir_problem}; refusing to repair or consume dotenv credentials",
        )
    path = os.path.join(data_dir, ".env")
    try:
        if is_symlink(path):
            return ("fail", "dotenv is a symbolic link or reparse point; refusing permission repair")
        info = os.lstat(path)
    except FileNotFoundError:
        return ("skip", "no dotenv file")
    except OSError as exc:
        return ("warn", f"dotenv could not be safely inspected: {type(exc).__name__}")
    reparse_point = 0x400
    if getattr(info, "st_file_attributes", 0) & reparse_point:
        return ("fail", "dotenv is a symbolic link or reparse point; refusing permission repair")
    if not stat.S_ISREG(info.st_mode):
        return ("fail", "dotenv is not a regular file; refusing permission repair")

    platform_name = platform_name or sys.platform
    if platform_name in {"nt", "win32"}:
        problem = windows_acl_confidentiality_error(path)
        integrity_problem = windows_acl_write_error(path)
        if integrity_problem is not None:
            return (
                "fail",
                f"dotenv integrity is untrusted ({integrity_problem}); refusing to "
                "bless or consume its contents. Review the file, replace it securely, "
                "then rerun Doctor.",
            )
        if problem is not None and "read access" in problem.lower():
            setattr(cfg, "_doctor_gateway_token_rotation_required", True)
            if plan_only:
                return (
                    "plan",
                    "replace the read-exposed dotenv through the dependent "
                    "gateway-token rotation transaction and apply a private Windows DACL",
                )
            return (
                "warn",
                "dotenv ACL exposed its contents; leaving the file unchanged until "
                "the gateway-token fixer can atomically replace it with a rotated "
                "token and private DACL. Rotate any other credentials stored in it.",
            )
        if problem is None:
            try:
                current = os.lstat(path)
            except OSError:
                return ("warn", "dotenv changed while its Windows DACL was inspected")
            if is_symlink(path) or not os.path.samestat(info, current):
                return ("warn", "dotenv changed while its Windows DACL was inspected")
            return ("skip", "permissions already use a private Windows DACL")
        if plan_only:
            return ("plan", f"protect {path} with a private Windows DACL")
        if not assume_yes and not click.confirm(
            f"    Tighten the Windows ACL on {path}?",
            default=True,
        ):
            return ("skip", "declined by user")
        try:
            protect_private_file(path)
            remaining_problem = windows_acl_confidentiality_error(path)
        except OSError as exc:
            return ("fail", f"could not protect dotenv with a private Windows DACL: {exc}")
        if remaining_problem is not None:
            return ("fail", f"dotenv Windows ACL remains unsafe: {remaining_problem}")
        return ("pass", f"protected {path} with a private Windows DACL")

    mode = info.st_mode & 0o777
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid) and info.st_uid != geteuid():
        if info.st_uid == 0:
            return (
                "fail",
                "dotenv is root-owned from a sudo-started gateway; "
                "refusing permission or credential repair",
            )
        return (
            "fail",
            "dotenv is not owned by the current user; refusing permission or credential repair",
        )
    if mode & 0o022:
        return (
            "fail",
            "dotenv was writable by another local principal; refusing to bless or "
            "consume its contents. Review the file, replace it securely, then rerun Doctor.",
        )
    acl_write_problem = darwin_acl_write_error(path) if platform_name == "darwin" else None
    if acl_write_problem is not None:
        return (
            "fail",
            f"dotenv integrity is untrusted ({acl_write_problem}); refusing to bless "
            "or consume its contents. Review the file, replace it securely, then rerun Doctor.",
        )
    acl_read_problem = darwin_acl_confidentiality_error(path) if platform_name == "darwin" else None
    if mode & 0o044 or acl_read_problem is not None:
        setattr(cfg, "_doctor_gateway_token_rotation_required", True)
        if plan_only:
            return (
                "plan",
                "replace the read-exposed dotenv through the dependent "
                "gateway-token rotation transaction and enforce mode 0600",
            )
        return (
            "warn",
            "dotenv permissions exposed its contents; leaving the file unchanged "
            "until the gateway-token fixer can atomically replace it with a rotated "
            "token and mode 0600. Rotate any other credentials stored in it.",
        )
    if mode == 0o600 and acl_read_problem is None:
        try:
            current = os.lstat(path)
        except OSError:
            return ("warn", "dotenv changed while its permissions were inspected")
        if is_symlink(path) or not os.path.samestat(info, current):
            return ("warn", "dotenv changed while its permissions were inspected")
        return ("skip", "permissions already 0600")

    prompt = f"    Tighten {path} permissions from {mode:04o} to 0600?"
    if acl_read_problem:
        prompt = f"    Remove the read-capable extended ACL from {path} and enforce 0600?"
    if plan_only:
        return ("plan", f"enforce owner-only permissions on {path}")
    if not assume_yes and not click.confirm(prompt, default=True):
        return ("skip", "declined by user")

    try:
        protect_private_file(path)
        repaired = os.lstat(path)
        if is_symlink(path) or not stat.S_ISREG(repaired.st_mode) or not os.path.samestat(info, repaired):
            return ("fail", "dotenv changed while its repaired permissions were verified")
        if stat.S_IMODE(repaired.st_mode) != 0o600:
            return ("fail", f"dotenv permissions on {path} are still not 0600 after repair")
        remaining_acl_problem = darwin_acl_confidentiality_error(path) if platform_name == "darwin" else None
        if remaining_acl_problem is not None:
            return ("fail", f"dotenv extended ACL remains unsafe: {remaining_acl_problem}")
        verified = os.lstat(path)
        if not os.path.samestat(repaired, verified) or stat.S_IMODE(verified.st_mode) != 0o600:
            return ("fail", "dotenv changed while its repaired permissions were verified")
        return ("pass", f"set {path} to 0600")
    except OSError as exc:
        return ("fail", f"chmod failed: {exc}")


def _fix_pristine_backup(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Capture a pristine backup of the active connector's config if one
    isn't recorded yet.

    For openclaw: backs up openclaw.json via the guardrail module.
    For other connectors: checks for their respective backup files in
    the data directory.
    """
    del assume_yes  # unused: capturing a snapshot is always safe
    if not _doctor_config_present(cfg):
        return ("skip", "config.yaml is missing; refusing to snapshot an uninitialized install")
    active_connector = _active_connector(cfg)

    if active_connector == "openclaw":
        from defenseclaw.guardrail import (
            pristine_backup_path,
            record_pristine_backup,
        )

        oc_path = cfg.claw.config_file
        if not oc_path:
            return ("skip", "no openclaw.json configured")
        if not os.path.isfile(os.path.expanduser(oc_path)):
            return ("skip", "openclaw.json not present")
        existing = pristine_backup_path(oc_path, cfg.data_dir)
        if existing:
            return ("skip", f"already captured at {existing}")
        if plan_only:
            return ("plan", f"capture a pristine OpenClaw configuration backup for {oc_path}")
        created = record_pristine_backup(oc_path, cfg.data_dir)
        if created:
            return ("pass", f"captured pristine backup at {created}")
        return ("warn", "could not capture backup (permissions?)")

    backup_names = _CONNECTOR_RESIDUE_ARTIFACTS.get(active_connector)
    if not backup_names:
        return ("skip", f"no backup strategy for connector {active_connector}")
    for backup_name in backup_names:
        backup_path = os.path.join(cfg.data_dir, backup_name)
        if os.path.isfile(backup_path):
            return ("skip", f"backup exists at {backup_path}")
    return ("skip", "no backup found — run `defenseclaw setup guardrail` to create one")


def _fix_plugin_registry_required(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Clear a dead-end ``asset_policy.plugin.registry_required=true``.

    Companion to :func:`_check_plugin_registry_required`. Resets the flag to
    ``False`` (global) / ``None`` (per-connector inherit) everywhere it is
    explicitly on, then saves config.yaml. No plugin-registry pipeline exists
    in v1, so the flag can only ever deny — clearing it is always safe and
    non-disruptive (config write only; no sidecar restart).

    Returns ``("skip", …)`` when nothing is set, ``("pass", …)`` on a
    successful rewrite, ``("fail", …)`` on write error. (OTHER-5)
    """
    offenders = _plugin_registry_required_offenders(cfg)
    if not offenders:
        return ("skip", "no plugin.registry_required flag set")

    if plan_only:
        return (
            "plan",
            f"clear the dead-end plugin.registry_required flag for [{', '.join(offenders)}] in config.yaml",
        )

    if not assume_yes and not click.confirm(
        f"    Clear the dead-end plugin.registry_required flag for [{', '.join(offenders)}] in config.yaml?",
        default=True,
    ):
        return ("skip", "declined by user")

    if not _doctor_config_present(cfg):
        return ("skip", "config.yaml is missing; refusing to create it from an auto-fix")

    ap = getattr(cfg, "asset_policy", None)
    plugin = getattr(ap, "plugin", None)
    connector_plugins = [
        pc_plugin
        for pc in (getattr(ap, "connectors", None) or {}).values()
        if pc is not None
        and (pc_plugin := getattr(pc, "plugin", None)) is not None
        and getattr(pc_plugin, "registry_required", None) is True
    ]
    original_global = getattr(plugin, "registry_required", None) if plugin is not None else None
    original_connector_values = [
        (pc_plugin, getattr(pc_plugin, "registry_required", None)) for pc_plugin in connector_plugins
    ]
    try:
        if plugin is not None and bool(getattr(plugin, "registry_required", False)):
            plugin.registry_required = False
        for pc_plugin in connector_plugins:
            # Tri-state per-connector field: None = inherit the (now cleared)
            # global value, so reset to None rather than False.
            pc_plugin.registry_required = None
        cfg.save()
    except (OSError, AttributeError) as exc:
        if plugin is not None:
            plugin.registry_required = original_global
        for pc_plugin, original_value in original_connector_values:
            pc_plugin.registry_required = original_value
        return ("fail", f"could not save config: {type(exc).__name__}: {exc}")

    return ("pass", f"cleared plugin.registry_required [{', '.join(offenders)}]")


def _fix_custom_provider_overlay(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Regenerate the derived custom-providers.json from ``llm_providers``."""
    from defenseclaw import derived_providers

    if str(getattr(cfg, "deployment_mode", "") or "").strip() == "managed_enterprise":
        return ("skip", "managed device: the enterprise ensure regenerates it")
    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        return ("skip", "no data_dir configured")
    path = os.path.join(data_dir, "custom-providers.json")
    state, _ = derived_providers.overlay_state(cfg, path)
    if state not in (derived_providers.STATE_EDITED, derived_providers.STATE_STALE):
        return ("skip", "custom-providers.json matches config.yaml")
    if plan_only:
        return ("plan", f"rewrite {path} from llm_providers in config.yaml")
    if not assume_yes and not click.confirm(f"    Rewrite {path} from llm_providers in config.yaml?", default=True):
        return ("skip", "declined by user")
    try:
        derived_providers.write(cfg, path)
    except OSError as exc:
        return ("fail", f"could not write {path}: {type(exc).__name__}: {exc}")
    return ("pass", f"regenerated {path}")


def _fix_hook_script_modes(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Restore execute mode only after checking each script's sealed digest."""
    from defenseclaw.fail_mode import _MAX_DIGEST_FILE
    from defenseclaw.hook_integrity import _locked_hook_scripts, non_executable_hook_scripts

    targets = [
        (script, digests.get(script.name, ""))
        for connector in _doctor_active_connectors(cfg)
        for scripts, digests in [_locked_hook_scripts(cfg, connector)]
        for script in non_executable_hook_scripts(cfg, connector)
        if script in scripts
    ]
    if not targets:
        return ("skip", "the generated hook scripts are executable")
    names = ", ".join(str(script) for script, _ in targets)
    if plan_only:
        return ("plan", f"verify sealed digests, then restore mode 0700 on {names}")
    if not assume_yes and not click.confirm(f"    Verify and restore mode 0700 on {names}?", default=True):
        return ("skip", "declined by user")
    for script, expected in targets:
        try:
            before = script.lstat()
            if not stat.S_ISREG(before.st_mode) or not expected:
                return ("fail", f"could not verify sealed hook script {script}; run setup to render it again")
            mode = stat.S_IMODE(before.st_mode)
            # A mode-000 script cannot be read by its owner. Grant read only,
            # keeping it non-executable until its sealed digest is verified.
            read_added = not mode & stat.S_IRUSR
            descriptor = None
            opened = None
            verified = False
            try:
                if read_added:
                    os.chmod(script, mode | stat.S_IRUSR, follow_symlinks=False)
                flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(script, flags)
                opened = os.fstat(descriptor)
                if (
                    stat.S_ISREG(opened.st_mode)
                    and opened.st_size <= _MAX_DIGEST_FILE
                    and os.path.samestat(before, opened)
                ):
                    digest = hashlib.sha256()
                    while chunk := os.read(descriptor, 1024 * 1024):
                        digest.update(chunk)
                    after = os.fstat(descriptor)
                    stable = (
                        (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                        == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                        == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    )
                    verified = stable and "sha256:" + digest.hexdigest() == expected
                    if verified:
                        # fchmod applies to the verified inode even if its path
                        # is replaced after the read.
                        os.fchmod(descriptor, 0o700)
            finally:
                try:
                    if read_added and not verified:
                        if descriptor is not None and opened is not None and os.path.samestat(before, opened):
                            os.fchmod(descriptor, mode)
                        elif descriptor is None:
                            current = script.lstat()
                            if os.path.samestat(before, current):
                                os.chmod(script, mode, follow_symlinks=False)
                finally:
                    if descriptor is not None:
                        os.close(descriptor)
            if not verified:
                return ("fail", f"hook script {script} differs from its sealed digest; run setup to render it again")
        except OSError as exc:
            return ("fail", f"could not verify or restore hook script {script}: {exc}")
    return ("pass", f"verified sealed digests and restored mode 0700 on {names}")


def _unguarded_tool_call_problem(cfg, connector: str, path: str, document=None):
    """Why the hook file at *path* leaves *connector* tool calls unguarded, or "" (GAP-0645, rel-1-0-4 GAP-0538).

    Reads the shared table of tool-guard hook fields
    (hook_guard_matrix.TOOL_GUARD_HOOKS) that status, quickstart and
    ``guardrail fail-mode`` read too.
    """
    from defenseclaw.hook_integrity import _read_agent_config, unguarded_tool_call_problem

    if document is None:
        document = _read_agent_config(Path(path))
    return unguarded_tool_call_problem(cfg, connector, document, path)


def _edited_hook_problem(cfg, connector: str):
    """The first edited DefenseClaw hook entry of *connector*, or "" (GAP-0906, GAP-0907)."""
    from defenseclaw.hook_integrity import edited_hook_problems

    problems = edited_hook_problems(cfg, connector)
    return problems[0] if problems else ""


def _drifted_hook_connectors(cfg) -> list[str]:
    from defenseclaw.hook_integrity import (
        agent_hook_switch_problems,
        edited_hook_problems,
        hook_runtime_problems,
        missing_hook_scripts,
        unguarded_tool_call_hooks,
    )

    # Codex hook entries left without a command may leave Codex running unguarded, and
    # an edited hook entry fails or runs unguarded; the restart re-runs the
    # gateway's setup of the connector, which removes or replaces them
    # (GAP-1102, GAP-0906, GAP-0907, rel-1-0-4 GAP-0538). A deleted script or hooks
    # folder is rendered again by the same restart (p0-round GAP-0402).
    return [
        connector
        for connector in _doctor_active_connectors(cfg)
        if any("changed since setup" in problem for problem in hook_runtime_problems(cfg, connector))
        or missing_hook_scripts(cfg, connector)
        or edited_hook_problems(cfg, connector)
        or unguarded_tool_call_hooks(cfg, connector)
        or (
            connector == "codex"
            and any("without a command" in problem for problem in agent_hook_switch_problems(cfg, connector))
        )
    ]


def _fix_hook_script_drift(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Render a hand-edited or deleted generated hook script again (GAP-0098, GAP-0402).

    The script is derived from config.yaml: the gateway renders it, with its
    digest sealed in hook_contract_lock.json, each time it starts. So the
    repair is a restart of the verified gateway, which replaces the edited
    copy, never a chmod that would make it runnable.
    """
    drifted = _drifted_hook_connectors(cfg)
    if not drifted:
        return ("skip", "the generated hook scripts match the digests setup sealed")
    names = ", ".join(drifted)
    if plan_only:
        return ("plan", f"restart the gateway so it renders the {names} hook script(s) again")
    if not assume_yes and not click.confirm(
        f"    Restart the gateway to render the {names} hook script(s) again?", default=True
    ):
        return ("skip", "declined by user")
    trust = _trusted_gateway_listener_for_lifecycle(cfg)
    if not trust.trusted:
        return (
            "fail",
            f"{trust.detail}; start the gateway with `defenseclaw-gateway start`, then run doctor --fix again",
        )
    repaired, detail = _repair_gateway_lifecycle(cfg, start_if_stopped=False)
    if not repaired:
        return ("fail", f"could not restart the gateway ({detail}); run `defenseclaw-gateway restart`")
    left = _drifted_hook_connectors(cfg)
    if left:
        from defenseclaw.hook_integrity import setup_command

        commands = ", ".join(f"`{setup_command(c)}`" for c in left)
        return (
            "fail",
            f"the gateway restarted but {', '.join(left)} still differs from setup's render; run {commands}",
        )
    return ("pass", f"rendered the {names} hook script(s) again")


_PROXY_LOCK_CONNECTORS = ("openclaw", "zeptoclaw")


def _stale_proxy_lock_entries(cfg) -> dict[str, tuple[str, str]]:
    """Proxy connector lock entries that name another agent version (GAP-0225).

    OpenClaw and ZeptoClaw have no hook contract, so their entry in
    hook_contract_lock.json only records the agent version the gateway last
    started with. A gateway from before the GAP-0225 fix refused to start after
    an OpenClaw upgrade or downgrade until that entry was gone. The installed
    version comes from the discovery cache setup refreshes; nothing is run.
    """
    from defenseclaw.connector_contracts import resolve_connector_contract
    from defenseclaw.inventory.agent_discovery import _read_cache

    data_dir = str(getattr(cfg, "data_dir", "") or "")
    try:
        with open(os.path.join(data_dir, "hook_contract_lock.json"), encoding="utf-8") as fh:
            entries = json.load(fh).get("connectors")
    except (OSError, ValueError, AttributeError):
        return {}
    if not isinstance(entries, dict):
        return {}
    agents = getattr(_read_cache(data_dir=data_dir), "agents", None) or {}
    stale: dict[str, tuple[str, str]] = {}
    for name in _PROXY_LOCK_CONNECTORS:
        entry = entries.get(name)
        recorded = str(entry.get("raw_agent_version") or "").strip() if isinstance(entry, dict) else ""
        installed = str(getattr(agents.get(name), "version", "") or "").strip()
        if not recorded or not installed:
            continue
        if (
            resolve_connector_contract(name, recorded).normalized_version
            != resolve_connector_contract(name, installed).normalized_version
        ):
            stale[name] = (recorded, installed)
    return stale


def _fix_stale_proxy_contract_lock(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Drop a stale OpenClaw/ZeptoClaw lock entry and restart the gateway (GAP-0225)."""
    from defenseclaw.file_permissions import atomic_write_private_bytes

    stale = _stale_proxy_lock_entries(cfg)
    if not stale:
        return ("skip", "the proxy connector lock entries match the installed agent versions")
    detail = "; ".join(f"{name} records {old!r}, installed is {new!r}" for name, (old, new) in sorted(stale.items()))
    if plan_only:
        return ("plan", f"drop the stale hook contract lock entry and restart the gateway to record it ({detail})")
    prompt = f"    Drop the stale lock entry ({detail}) and restart the gateway?"
    if not assume_yes and not click.confirm(prompt, default=True):
        return ("skip", "declined by user")
    lock_path = os.path.join(str(cfg.data_dir), "hook_contract_lock.json")
    try:
        with open(lock_path, encoding="utf-8") as fh:
            lock = json.load(fh)
        for name in stale:
            lock["connectors"].pop(name, None)
        atomic_write_private_bytes(lock_path, (json.dumps(lock, indent=2) + "\n").encode("utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return ("fail", f"could not update {lock_path}: {exc}")
    trust = _trusted_gateway_listener_for_lifecycle(cfg)
    if not trust.trusted:
        return ("pass", f"dropped the stale lock entry ({detail}); the next gateway start records the new version")
    repaired, restart_detail = _repair_gateway_lifecycle(cfg, start_if_stopped=False)
    if not repaired:
        return (
            "fail",
            f"dropped the stale lock entry but could not restart the gateway ({restart_detail}); "
            "run `defenseclaw-gateway restart`",
        )
    return ("pass", f"dropped the stale lock entry and restarted the gateway ({detail})")


def _fix_acp_guard_pins(
    cfg,
    *,
    assume_yes: bool,
    plan_only: bool = False,
) -> tuple[str, str]:
    """Re-pin the upgraded DefenseClaw ACP guard, as ``defenseclaw acp refresh`` does.

    Companion to :func:`_check_acp_bindings`. Only the editor entries
    DefenseClaw wrote are touched, and only their pins. An agent that changed
    since setup is re-pinned only when you confirm it at the prompt and it
    passes the custody check of ``acp refresh --agent`` (rel-1-0-10:GAP-0250);
    with --yes, or when it fails that check, it is named with its command and
    left for you to review, so an unattended repair never accepts agent bytes
    nobody looked at. Managed enrollments keep their locks in a per-user
    runtime directory that doctor does not know, so they are left alone.
    """
    if getattr(cfg, "acp", None) is None:
        return ("skip", "no ACP binding is configured")
    if str(getattr(cfg, "deployment_mode", "") or "") == "managed_enterprise":
        return ("skip", "managed ACP enrollments are checked with acp verify, not repaired by doctor")
    from defenseclaw.commands import cmd_acp

    data_dir = str(Path(str(getattr(cfg, "data_dir", "") or "")).expanduser().resolve())
    try:
        # Locks too: refresh re-pins this runtime's own locks, also one behind an
        # entry 1.0.0-1.0.3 wrote without a record.
        pairs = sorted(cmd_acp._managed_pairs(data_dir) | cmd_acp._lock_pairs(data_dir))
        if not pairs:
            return ("skip", "no ACP binding is configured")
        pending = cmd_acp.refresh_guard_pins(data_dir, apply=False)
        drifted = {
            (client, agent)
            for client, agent in pairs
            if "agent executable digest has drifted" in " ".join(cmd_acp._verify_binding(data_dir, client, agent))
        }
        # An agent the user updated is re-pinned at its pinned path after
        # the custody check (rel-1-0-10:GAP-0250); one that fails it keeps
        # its setup command.
        agent_pending, agent_refused = (
            cmd_acp.refresh_agent_pins(data_dir, pairs=drifted, apply=False) if drifted else ([], [])
        )
    except Exception as exc:  # noqa: BLE001 - unreadable editor settings must not abort the repair run.
        return ("skip", f"could not read the editor ACP settings: {exc}")
    if agent_pending and assume_yes:
        # An unattended repair (--yes, the TUI auto-repair) does not accept
        # changed agent bytes: it names the refresh instead.
        agent_refused = agent_refused + [
            (pair, f"the agent changed since setup ({old[:12]} to {new[:12]}); "
             f"review it and run: defenseclaw acp refresh --agent {pair.split('/', 1)[1]}")
            for pair, _path, old, new in agent_pending
        ]
        agent_pending = []
    agent_note = ""
    if agent_refused:
        agent_note = "; ".join(
            f"{pair}: the agent changed since setup and cannot be re-pinned ({reason}); review it and "
            + run_instruction(f"`{cmd_acp.setup_repair_command(cfg, *pair.split('/'), data_dir)}`")
            for pair, reason in agent_refused
        )
    agent_pairs = [pair for pair, _path, _old, _new in agent_pending]
    work = []
    if pending:
        work.append(f"the DefenseClaw ACP guard for {', '.join(pending)}")
    if agent_pairs:
        changes = ", ".join(f"{pair} ({old[:12]} to {new[:12]})" for pair, _path, old, new in agent_pending)
        work.append(f"the updated agent for {changes}")
    if not work:
        current = "the ACP guard pins are current"
        return ("skip", f"{current}; {agent_note}" if agent_note else current)
    suffix = f"; {agent_note}" if agent_note else ""
    if plan_only:
        return (
            "plan",
            f"re-pin {' and '.join(work)} (as 'defenseclaw acp refresh' [--agent]){suffix}",
        )
    if not assume_yes and not click.confirm(f"    Re-pin {' and '.join(work)}?", default=True):
        return ("skip", "declined by user")
    try:
        done = cmd_acp.refresh_guard_pins(data_dir) if pending else []
        agent_done = (
            cmd_acp.refresh_agent_pins(data_dir, pairs={tuple(pair.split("/", 1)) for pair in agent_pairs})[0]
            if agent_pairs
            else []
        )
    except (OSError, click.ClickException) as exc:
        return ("fail", f"could not re-pin the ACP pins: {exc}")
    _log_acp_agent_repins(cfg, agent_done)
    parts = []
    if done:
        parts.append(f"the DefenseClaw ACP guard for {', '.join(done)}")
    if agent_done:
        parts.append(f"the updated agent for {', '.join(pair for pair, _p, _o, _n in agent_done)}")
    if not parts:
        return ("skip", "the ACP guard pins are current")
    return ("pass", f"re-pinned {' and '.join(parts)}{suffix}")


def _log_acp_agent_repins(cfg, repinned) -> None:
    """Record each agent doctor re-pinned, as 'acp refresh --agent' does (rel-1-0-10:GAP-0250)."""
    if not repinned:
        return
    from defenseclaw.logger import CanonicalObservabilityError, Logger

    try:
        logger = Logger(_VerifiedGatewayRecorder(cfg))
        for pair, path_value, previous, digest in repinned:
            logger.log_config_change(
                "acp-agent-repin",
                f"scope={pair} agent={path_value} previous_sha256={previous} sha256={digest} source=doctor",
            )
    except (CanonicalObservabilityError, OSError) as exc:
        ux.echo(f"    ⚠ Re-pinned, but the audit event was not recorded ({exc}).", err=True)
