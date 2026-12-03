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

"""defenseclaw status — Show current enforcement status and health.

Mirrors internal/cli/status.go.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shlex
import shutil
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click

from defenseclaw import ux
from defenseclaw.config import config_path, gateway_pid_path
from defenseclaw.context import AppContext, pass_ctx
from defenseclaw.openclaw_presence import openclaw_implied_but_not_installed
from defenseclaw.scanner_binary import MCP_SCANNER_BINARY, SKILL_SCANNER_BINARY, resolve_scanner_binary

# ---------------------------------------------------------------------------
# Color conventions for `defenseclaw status`
# ---------------------------------------------------------------------------
#
# Labels (e.g. "Environment:", "Data dir:") render as bold-and-dim
# so they recede slightly compared to the value. The values use the
# default foreground because operators eye-scan for *what's set*,
# not for the labels.
#
# Status verbs use marker-color pairs the rest of the CLI shares:
#   - running / installed / available / built-in → green
#   - not running / not found / not available     → yellow (advisory)
#   - never red — `status` is observational; failures live in `doctor`
#
# Layout intentionally preserves the original two-space separator
# between label and value (e.g. "  Data dir:     /Users/...") so
# tests that grep for substrings like ``"Environment:"`` keep
# matching unchanged.

_STATUS_LABEL_WIDTH = 14  # "Environment:  " — locks legacy alignment

# Reuse the established operator-evidence staleness semantics from the TUI's
# Doctor cache.  This is a presentation freshness bound, not a transport or
# readiness timeout: an idle/stopped OpenCode client simply becomes
# unverified, and is never guessed to be running with ``--pure``.
_OPENCODE_HEARTBEAT_FRESHNESS = timedelta(minutes=15)
_OPENCODE_CLOCK_SKEW_TOLERANCE = timedelta(minutes=5)
_OPENCODE_REGISTRATION_SOURCES = frozenset({"manual", "automatic"})
_RUNTIME_HEALTHY_STATES = frozenset({"running", "active", "ready", "up", "healthy", "ok"})


# Only the standalone profile reports its profile in `status`. The Secure
# Client and unmanaged output (text rows and JSON keys) stays exactly as it
# was before enterprise profiles existed.
_STANDALONE_ENTERPRISE_PROFILE = "standalone"


def _enterprise_profile(cfg) -> str:
    """Return the managed_enterprise profile, or "" for unmanaged installs.

    Mirrors internal/managed/profile.go: the service pin, then the config's
    ``enterprise.profile``, then the per-OS default (standalone on Linux,
    secure_client elsewhere). A pin that contradicts the declared profile is
    ignored, as Go's StandaloneManagedSource does, so a user-set environment
    variable cannot reclassify the host. Read-only; never raises.
    """
    if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() != "managed_enterprise":
        return ""
    pinned = os.environ.get("DEFENSECLAW_ENTERPRISE_PROFILE", "").strip().lower()
    configured = ""
    try:
        import yaml

        from defenseclaw.config import read_config_text

        raw = yaml.safe_load(read_config_text(config_path())) or {}
        from defenseclaw.sandbox_keys import sandbox_version_shape_error

        if sandbox_version_shape_error(raw) is not None:
            raw = {}
        enterprise = raw.get("enterprise") if isinstance(raw, dict) else None
        if isinstance(enterprise, dict):
            configured = str(enterprise.get("profile") or "").strip().lower()
    except (OSError, ValueError, ImportError):
        configured = ""
    except Exception:  # noqa: BLE001 - status must never fail on a malformed config
        configured = ""
    if pinned and (not configured or pinned == configured):
        return pinned
    if configured:
        return configured
    return _default_enterprise_profile()


def _default_enterprise_profile() -> str:
    """Return the per-OS default profile: standalone on Linux, secure_client elsewhere."""
    import sys

    return "standalone" if sys.platform.startswith("linux") else "secure_client"


def _opencode_registration_source_valid(value: object) -> bool:
    """Accept only an exact source emitted by gateway registration."""

    return isinstance(value, str) and value in _OPENCODE_REGISTRATION_SOURCES


def _runtime_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _opencode_runtime_truth(
    row: dict | None,
    *,
    gateway_started_at: object = "",
    gateway_available: bool = True,
    now: datetime | None = None,
) -> tuple[str, str]:
    """Return the bounded OpenCode runtime state and operator detail.

    The connector row is accepted only from the authenticated, profile-bound
    status document at each caller.  A heartbeat proves that the managed
    plugin loaded in the current gateway generation; freshness prevents an
    old client session from leaving the configured adapter green forever.
    OpenCode exposes no authenticated ``--pure`` signal, so this helper never
    infers that reason from absent runtime evidence.
    """

    if not gateway_available:
        return "degraded", "runtime load unverified: authenticated gateway status is unavailable"
    if not isinstance(row, dict):
        return "degraded", "runtime load unverified: authenticated status has no OpenCode connector row"

    raw_state = str(row.get("state") or "").strip().lower() or "unknown"
    if raw_state in {"stopped", "offline", "down", "disabled"}:
        return raw_state, f"OpenCode runtime reports {raw_state}; managed bridge load is not asserted"

    if not _opencode_registration_source_valid(row.get("source")):
        return (
            "degraded",
            "runtime load unverified: authenticated status does not prove a current "
            "manual or automatic OpenCode registration",
        )

    heartbeat_raw = row.get("load_heartbeat_at")
    if not isinstance(heartbeat_raw, str) or not heartbeat_raw.strip():
        # OpenCode reports the load when it starts, so a closed OpenCode is
        # idle, not degraded (GAP-1632; doctor shows it as a skip, GAP-1565).
        return (
            "idle",
            "no authenticated load heartbeat yet: OpenCode has not loaded the plugin since the "
            "gateway started, which is normal while OpenCode is closed",
        )
    heartbeat = _runtime_timestamp(heartbeat_raw)
    if heartbeat is None:
        return "degraded", "runtime load unverified: authenticated load heartbeat is malformed"

    gateway_started = _runtime_timestamp(gateway_started_at)
    if gateway_started is None:
        return "degraded", "runtime load unverified: gateway generation timestamp is missing or malformed"
    if heartbeat < gateway_started:
        return "degraded", "runtime load unverified: load heartbeat predates the current gateway generation"

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    else:
        current = current.astimezone(timezone.utc)
    age = current - heartbeat
    if age < -_OPENCODE_CLOCK_SKEW_TOLERANCE:
        return "degraded", "runtime load unverified: authenticated load heartbeat is ahead of the local clock"
    if age > _OPENCODE_HEARTBEAT_FRESHNESS:
        return (
            "degraded",
            "runtime load unverified: authenticated load heartbeat is stale "
            f"(last received at {heartbeat_raw.strip()}); "
            "OpenCode may be stopped or idle",
        )
    if raw_state not in _RUNTIME_HEALTHY_STATES:
        return raw_state, f"OpenCode runtime reports {raw_state}; authenticated load heartbeat is fresh"
    return raw_state, f"managed bridge authenticated load heartbeat is fresh (received at {heartbeat_raw.strip()})"


# GAP-1149: counting alerts reads every audit row, which took minutes on a
# 2 GB audit database; status shows "not counted" (JSON: null) after this.
_ALERT_COUNT_SECONDS = 3.0


def _label(text: str) -> str:
    """Render a status label bold-and-dim.

    Returns plain text when colors are off so the substring stays
    intact for ``CliRunner`` output assertions.
    """
    return ux._style(text, fg="bright_black", bold=True)


def _status_row(key: str, value: str) -> None:
    """Print one ``  Label: value`` row using the legacy 14-col layout.

    Padding goes inside the dim label so the bold style covers the
    whole "Environment:  " region. Empty values render as a dim
    em-dash to keep the row tracking its column.
    """
    # Keep at least one space after the colon for labels as long as the
    # column ("Model routing:").
    label_padded = (key + ":").ljust(max(_STATUS_LABEL_WIDTH, len(key) + 2))
    rendered_value = ux.dim("—") if not value else value
    ux.echo(f"  {ux._style(label_padded, fg='bright_black', bold=True)}{rendered_value}")


def _status_columns() -> int:
    """Terminal width to wrap status lines to, or 0 when stdout is not a terminal."""

    import shutil
    import sys

    try:
        if not sys.stdout.isatty():
            return 0
    except (AttributeError, ValueError):
        return 0
    return shutil.get_terminal_size((100, 24)).columns


def _echo_wrapped(text: str, hang: int) -> None:
    """Echo one status line, wrapped at spaces to the terminal width.

    The terminal hard-wrapped long lines mid-word to column 1 ("does not
    prove a" / "ccepted delivery"). Break at a space instead and hang the
    rest ``hang`` columns in (GAP-2566). Width counts visible text only,
    so styled spans survive; a single word wider than the line stays whole.
    Piped output is not wrapped, so each item stays on one line for grep.
    """

    import re

    width = _status_columns()
    if not width or len(click.unstyle(text)) <= width:
        ux.echo(text)
        return
    parts = re.split(r"( +)", text)
    line, used = parts[0], len(click.unstyle(parts[0]))
    for sep, word in zip(parts[1::2], parts[2::2]):
        size = len(click.unstyle(word))
        if click.unstyle(line).strip() and used + len(sep) + size > width:
            ux.echo(line)
            line, used = " " * hang + word, hang + size
        else:
            line, used = line + sep + word, used + len(sep) + size
    ux.echo(line)


def _print_moved_audit_store(db_path: str) -> None:
    """Say when the gateway moved a corrupt audit store aside, with the
    copy-first recovery hint, as ``defenseclaw-gateway status`` and doctor do.
    Otherwise status showed the new, empty store as if nothing had happened
    (rel-1-0-3:GAP-0105)."""
    from defenseclaw.commands.cmd_doctor import (
        _archive_recovery_hint,
        _archived_sidecars,
        _is_pre_1_0_archive,
        _moved_aside_audit_stores,
        _moved_store_block_allow_summary,
        _reported_moved_stores,
    )

    moved = _reported_moved_stores(_moved_aside_audit_stores(db_path))
    if not moved:
        return
    newest = moved[-1]
    stamp = newest.name[len(Path(db_path).name + ".corrupt-") :][:16]
    try:
        when = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).astimezone()
        on = f" on {when.isoformat(timespec='seconds')}"
    except ValueError:
        on = ""
    ux.echo()
    if _is_pre_1_0_archive(newest):
        ux.ok(
            f"The audit store DefenseClaw 0.x wrote could not be upgraded and is kept as an archive in "
            f"{newest}{_archived_sidecars(newest)}{on}; 1.0 starts a new audit history after a 0.x upgrade in "
            "any case, and block/allow lists live in config.yaml, so they are not affected."
        )
        delete = "Delete the archive and its -wal, -shm and -journal files when you no longer need them."
    else:
        ux.warn(
            f"The audit store was corrupt and was moved to {newest}{_archived_sidecars(newest)}{on} by the "
            f"gateway, which {_moved_store_block_allow_summary(newest)}"
        )
        delete = "Delete the moved file and its -wal, -shm and -journal files when they are no longer needed."
    if shutil.which("sqlite3") is None:
        ux.subhead("sqlite3 is not installed; get the command-line tool from https://sqlite.org/download.html")
    ux.subhead(_archive_recovery_hint(newest))
    ux.subhead(delete)


@click.command()
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    help=(
        "Emit status as a JSON document (environment, scanners, enforcement, "
        "activity, and the full per-connector roster with effective mode). "
        "Includes authenticated, profile-bound sidecar state when available."
    ),
)
@pass_ctx
def status(app: AppContext, as_json: bool) -> None:
    """Show DefenseClaw status.

    Displays environment, sandbox state, scanner availability,
    enforcement counts, and activity summary. On multi-connector installs
    it also lists the active connector roster with each peer's mode.

    ``--json`` emits the same information as a machine-readable document for
    automation and the TUI.
    """
    cfg = app.cfg

    # SU-13: machine-readable status for automation/TUI. Emitted before any
    # human rendering so the output is pure JSON.
    if as_json:
        import json

        payload = _status_payload(app)
        problems = list(getattr(app, "config_problems", None) or [])
        if problems:
            payload["config_errors"] = problems
        if not_checked := getattr(app, "config_not_checked", ""):
            payload["config_not_checked"] = not_checked
        click.echo(json.dumps(payload, indent=2))
        if problems:
            raise SystemExit(1)
        return

    # Title block — `═` divider matches the legacy double-line look
    # but now scales to the title length and renders cyan-bold.
    ux.echo()
    ux.echo(ux._style("DefenseClaw Status", fg="cyan", bold=True))
    ux.echo(ux._style("══════════════════", fg="cyan"))

    from defenseclaw import __version__

    _status_row("Version", f"{__version__} (all components: defenseclaw version)")
    _status_row("Environment", cfg.environment)
    if getattr(cfg, "deployment_mode", ""):
        _status_row("Deployment", cfg.deployment_mode)
    profile = _enterprise_profile(cfg)
    if profile == _STANDALONE_ENTERPRISE_PROFILE:
        _status_row("Enterprise", f"{profile} (managed by your organization)")
    _status_row("Data dir", cfg.data_dir)
    _status_row("Config", str(config_path()))
    config_problems = list(getattr(app, "config_problems", None) or [])
    if config_problems:
        _status_row(
            "Config check",
            ux._style(f"{len(config_problems)} problem(s), listed above", fg="yellow")
            + ux.dim(" (details: defenseclaw config validate)"),
        )
    elif not_checked := getattr(app, "config_not_checked", ""):
        _status_row("Config check", ux._style(f"not run: {not_checked}", fg="yellow"))
    _status_row("Audit DB", cfg.audit_db)
    _status_row("Scope", _connector_scope_text(cfg))
    _print_removed_connector_cleanup(cfg)
    ux.echo()

    if _host_is_windows():
        # The platform wins over sandbox.enabled, which a team config can
        # carry from Linux or macOS (GAP-0246).
        note = " (sandbox.enabled has no effect here)" if _sandboxes_enabled(cfg) else ""
        _status_row("Sandbox", ux.dim("not supported on Windows" + note))
    elif _sandboxes_enabled(cfg):
        _status_row("Sandbox", ux._style("on", fg="green") + ux.dim(" (details: defenseclaw sandbox status)"))
    else:
        _status_row("Sandbox", ux.dim("off (set up with: defenseclaw sandbox setup)"))

    # Scanners
    ux.section("Scanners")
    scanner_bins = [
        ("skill-scanner", SKILL_SCANNER_BINARY),
        ("mcp-scanner", MCP_SCANNER_BINARY),
        ("codeguard", "built-in"),
    ]
    for name, binary in scanner_bins:
        if binary == "built-in":
            ux.echo(f"    {ux.bold(f'{name:<16s}')}{ux.dim('built-in')}")
        elif resolve_scanner_binary(binary):
            ux.echo(f"    {ux.bold(f'{name:<16s}')}{ux._style('installed', fg='green')}")
        else:
            ux.echo(f"    {ux.bold(f'{name:<16s}')}{ux._style('not found', fg='yellow')}")

    # N3: surface the admission actions config.yaml sets for an asset type
    # (admission.<type>.actions) when they differ from the built-in policy, so
    # `status` shows a type that, say, downgrades a severity to warn/allow.
    # Empty when config.yaml sets none, so the common case renders nothing.
    overrides_summary = _scanner_overrides_summary(cfg)
    if overrides_summary:
        _echo_wrapped(f"    {ux.bold('overrides'.ljust(16))}{ux.dim(overrides_summary)}", 20)

    # Counts from DB. The numeric labels stay tight-aligned to match
    # the legacy 16-char column; we color the labels and leave the
    # numbers in default fg so they stand out.
    if app.store:
        # SU-05: surface audit-DB errors instead of silently dropping the
        # Enforcement + Activity sections. The previous bare `except: pass`
        # made the output look complete when the DB was missing/locked/corrupt
        # — the operator saw neither counts nor any error. Render the section
        # headers with an explicit "unavailable" line on failure. status stays
        # exit-0 (it is an informational command parsed by the TUI/scripts and
        # should not hard-fail on a transient DB read); the error is visible.
        try:
            counts = app.store.get_counts(alert_count_seconds=_ALERT_COUNT_SECONDS, cfg=app.cfg)
        except Exception as exc:  # noqa: BLE001 — surface the error, don't hide it
            counts = None
            db_error = str(exc)
        else:
            db_error = ""

        ux.section("Enforcement")
        if counts is not None:
            for label, val in (
                ("Blocked skills", counts.blocked_skills),
                ("Allowed skills", counts.allowed_skills),
                ("Blocked MCPs", counts.blocked_mcps),
                ("Allowed MCPs", counts.allowed_mcps),
            ):
                ux.echo(f"    {_label((label + ':').ljust(16))} {val}")
        else:
            ux.echo(f"    {ux._style('unavailable', fg='yellow')} {ux.dim(f'(audit DB error: {db_error})')}")
        ux.section("Activity")
        if counts is not None:
            for label, val in (
                ("Total scans", counts.total_scans),
                ("Active alerts", counts.alerts),
                ("Unread calls", counts.unread_calls),
            ):
                if val is None:
                    val = ux.dim("not counted (too many audit events to count quickly; list them: defenseclaw alerts)")
                elif label == "Unread calls" and val:
                    val = f"{val} " + ux.dim("(ACTION-PARSE-FAILURE: tool calls read only in part)")
                ux.echo(f"    {_label((label + ':').ljust(16))} {val}")
        else:
            ux.echo(f"    {ux._style('unavailable', fg='yellow')} {ux.dim(f'(audit DB error: {db_error})')}")
    elif app.audit_db_error:
        for section in ("Enforcement", "Activity"):
            ux.section(section)
            ux.echo(f"    {ux._style('unavailable', fg='yellow')} {ux.dim(f'(audit DB error: {app.audit_db_error})')}")

    _print_moved_audit_store(str(getattr(cfg, "audit_db", "") or ""))

    # Canonical v8 collection, routing, redaction, and destination status.
    _print_observability_status(cfg, config_has_problems=bool(config_problems))

    # Sidecar status
    ux.echo()
    from defenseclaw.gateway import OrchestratorClient, gateway_api_client_host

    bind = gateway_api_client_host(cfg)
    client = OrchestratorClient(
        host=bind,
        port=cfg.gateway.api_port,
        token=cfg.gateway.resolved_token(),
    )
    from defenseclaw.commands import hint

    # Render the "Agents" roster uniformly — one section that lists every
    # active connector with its effective mode (and, when the sidecar is up,
    # live counters from its identity-bound status snapshot). The same code
    # path drives a single-connector install (one row) and a fan-out install
    # (N rows), so the output never branches on connector count.
    # Secure Client has historically reported its live accepted state even
    # when a later on-disk edit is invalid.
    skip_live_health = bool(config_problems) and profile != "secure_client"
    health = None if skip_live_health else _fetch_runtime_bound_health(client, cfg)
    if skip_live_health:
        _status_row(
            "Sidecar",
            ux._style("not checked while config.yaml is invalid; run defenseclaw config validate", fg="yellow"),
        )
        _print_agents(cfg, sidecar_down=True, sidecar_unchecked=True)
    elif health is not None:
        from defenseclaw.commands.cmd_doctor import _gateway_runs_replaced_binary

        if _gateway_runs_replaced_binary(cfg):
            _status_row(
                "Sidecar",
                ux._style("running a replaced binary; run defenseclaw-gateway restart", fg="yellow"),
            )
        else:
            _status_row(
                "Sidecar",
                ux._style("running", fg="green") + ux.dim(_sidecar_running_detail(health, bind, cfg.gateway.api_port)),
            )
        _print_policy(health)
        _print_hook_capacity(health)
        _print_host_records(health)
        _print_watch_root_coverage(health)
        _print_audit_log_health(cfg, health)
        _print_retention_cap_warning(health)
        _print_agent_identity_ledger(health)
        _print_agents(cfg, health=health)
        _print_cowork(cfg, health, gateway_running=True)
        _print_guardrail_profile(cfg)
        _print_application_protection(cfg, health=health)
        _print_semantic_routing(cfg, health=health)
        _print_llm_judge(health, cfg)
        _print_decision_model(cfg, health)
        _print_alignment_lane(cfg)
        _print_hook_guardian(cfg)
        _print_fleet_health(cfg, _fleet_status_client(client, health))
        hint(
            "Dashboard:     defenseclaw alerts",
            "Health check:  defenseclaw doctor",
            "Subsystems:    defenseclaw-gateway status",
        )
    else:
        holder_failed = False
        try:
            from defenseclaw.commands.cmd_doctor import (
                _foreground_gateway_status_owner,
                _foreign_gateway_port_holder,
                _free_api_port_hint,
            )

            holder = _foreign_gateway_port_holder(cfg, status_only=True)
        except Exception:  # noqa: BLE001 - status stays best effort
            holder = ""
            holder_failed = True
        # GAP-2081: a live gateway.pid with no /health answer is a gateway
        # that is still starting or hung, as defenseclaw-gateway status says;
        # "start it" was a dead end (start says it is already running).
        hung_pid = 0 if holder else _live_gateway_pid(cfg)
        # A PID-file-less foreground gateway can also own the listener while
        # public health is unavailable. Keep its live state unverified.
        try:
            foreground = _foreground_gateway_status_owner(cfg) if not holder and not hung_pid else None
        except Exception:  # noqa: BLE001 - failed ownership proof is unverified
            foreground = None
        foreground_pid = foreground.pid if foreground is not None else 0
        # A gateway that answers the public /health while its authenticated
        # /status refuses this account is not hung (GAP-0150).
        unread = (
            _status_refused_detail(cfg, client, OrchestratorClient(host=bind, port=cfg.gateway.api_port))
            if hung_pid
            else ""
        )
        listener_state, listener_reason = (None, "API listener inspection failed") if holder_failed else (None, "")
        if not holder_failed and not holder and not hung_pid and not foreground_pid:
            listener_state, listener_reason = _sidecar_listener_state(cfg.gateway.api_port, bind)
        root_holder = False
        if holder:
            from defenseclaw.commands.cmd_doctor import ROOT_GATEWAY_REASON, _root_gateway_remedy

            root_holder = holder == ROOT_GATEWAY_REASON

            _status_row(
                "Sidecar",
                ux._style(
                    ROOT_GATEWAY_REASON + " " + _root_gateway_remedy(cfg) if root_holder else
                    f"not running; port {cfg.gateway.api_port} is held by {holder}",
                    fg="yellow",
                ),
            )
        elif unread:
            _status_row(
                "Sidecar",
                ux._style(f"running (PID {hung_pid}) and answering /health, but {unread}", fg="yellow"),
            )
        elif hung_pid:
            _status_row(
                "Sidecar",
                ux._style(
                    f"running (PID {hung_pid}) but not answering /health; it is still starting or hung",
                    fg="yellow",
                ),
            )
        elif foreground_pid:
            _status_row(
                "Sidecar",
                ux._style(
                    f"foreground gateway (PID {foreground_pid}) owns the listener; "
                    "public health unavailable; live state unverified",
                    fg="yellow",
                ),
            )
        elif listener_state is False:
            _status_row(
                "Sidecar",
                ux._style("not running; start it: defenseclaw-gateway start", fg="yellow"),
            )
        else:
            _status_row("Sidecar", ux._style(listener_reason, fg="yellow"))
        _print_audit_log_health(cfg, None)
        # Even when the sidecar is down, show the *configured* agents
        # so operators know what `start` will spin up.
        unconfirmed = not holder and not hung_pid and listener_state is not False
        _print_agents(
            cfg,
            sidecar_down=not unconfirmed and not root_holder,
            sidecar_hung=bool(hung_pid),
            sidecar_unread=bool(unread),
            sidecar_unconfirmed=unconfirmed,
            sidecar_root=root_holder,
        )
        _print_cowork(cfg, None, gateway_running=bool(hung_pid or foreground_pid))
        _print_application_protection(cfg)
        _print_semantic_routing(cfg)
        _print_hook_guardian(cfg)
        _print_fleet_health(cfg, _fleet_status_client(client, health))
        if holder:
            from defenseclaw.commands.cmd_doctor import ROOT_GATEWAY_REASON, _root_gateway_remedy

            first_hint = (
                _root_gateway_remedy(cfg) if holder == ROOT_GATEWAY_REASON else
                "Free the port:  stop that process, or run: defenseclaw setup gateway --api-port "
                f"{_free_api_port_hint(cfg)} --non-interactive"
            )
        elif unread:
            first_hint = "Check access:   defenseclaw doctor"
        elif hung_pid:
            first_hint = "Check sidecar:  defenseclaw-gateway status (restart it if it stays this way)"
        elif foreground_pid:
            first_hint = "Check sidecar:  defenseclaw-gateway status"
        elif listener_reason == SANDBOX_HIDES_GATEWAY:
            first_hint = "Check sidecar:  run defenseclaw status outside the sandbox"
        elif unconfirmed:
            first_hint = "Check sidecar:  defenseclaw doctor"
        else:
            first_hint = "Start sidecar:  defenseclaw-gateway start"
        hint(first_hint, "Subsystems:    defenseclaw-gateway status")
    if config_problems:
        raise SystemExit(1)


SANDBOX_HIDES_GATEWAY = (
    "not visible from this sandbox: this command runs inside a sandbox (a user namespace) "
    "that hides the gateway's process and port, so it cannot tell whether the gateway runs; "
    "run defenseclaw status outside the sandbox to check"
)


def _sidecar_listener_state(port: int, host: str) -> tuple[bool | None, str]:
    """Confirm a stopped API only when listener evidence covers other accounts."""
    from defenseclaw.commands.cmd_doctor import _managed_gateway_listener_evidence

    try:
        listener = _managed_gateway_listener_evidence(port, host=host)
    except Exception:  # noqa: BLE001 - a failed probe cannot prove absence
        return None, "API listener inspection failed"
    if listener.status != "missing":
        reason = listener.reason or (
            f"API listener PID {listener.pid} has no live gateway PID file"
            if listener.status == "ok"
            else "API listener state is unconfirmed"
        )
        return None, reason

    stopped_reason = "no gateway process or API listener; start it: defenseclaw-gateway start"
    if sys.platform.startswith("linux"):
        from defenseclaw.file_permissions import in_child_user_namespace

        # A sandbox (another user namespace, as Codex runs its tools in)
        # hides the host's gateway process and its listener (GAP-2206).
        if in_child_user_namespace():
            return None, SANDBOX_HIDES_GATEWAY
        return False, stopped_reason
    if sys.platform == "win32":
        return False, stopped_reason

    target = host.strip("[]")
    try:
        loopback = target.casefold() == "localhost" or ipaddress.ip_address(target).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        return None, "API listener state is unconfirmed at a non-loopback host"
    try:
        with socket.create_connection((target, port), timeout=0.25):
            pass
    except ConnectionRefusedError:
        return False, stopped_reason
    except OSError:
        return None, "API listener state is unconfirmed; loopback connection could not be checked"
    return None, (
        f"the API port answers at {port} and is held by another account; its owner is not visible to this account"
    )


def _status_refused_detail(cfg, client, public) -> str:
    """Why /status gave this account nothing while /health answers, else "".

    *public* is a client without the gateway token, for the public /health.
    *client* carries the token and is used only once the listener is proven to
    be this account's gateway. "" when /health does not answer either: that
    gateway is starting or hung.
    """
    import requests

    try:
        public.health()
    except Exception:  # noqa: BLE001 - no answer at all: starting or hung.
        return ""
    if not cfg.gateway.resolved_token():
        dotenv = os.path.join(str(getattr(cfg, "data_dir", "") or ""), ".env")
        try:
            with open(dotenv, "rb"):
                pass
        except PermissionError:
            repair = (
                "run defenseclaw doctor for Windows file-access repair guidance"
                if sys.platform == "win32"
                else f"restore read access (chmod 600 {dotenv})"
            )
            return f"this account cannot read {dotenv}, so status has no gateway token to read the live state; {repair}"
        except OSError:
            pass
        return "status has no gateway token (DEFENSECLAW_GATEWAY_TOKEN) to read the live state; run defenseclaw doctor"
    try:
        from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener

        trusted = _trusted_gateway_listener(cfg).trusted
    except Exception:  # noqa: BLE001 - unproven is not trusted.
        trusted = False
    if not trusted:
        # Never send the gateway token to a listener not proven to be ours.
        return (
            "this account could not verify that the listener is its gateway, so status did not send "
            "the gateway token; run defenseclaw doctor"
        )
    try:
        client.status()
    except requests.HTTPError as exc:
        code = getattr(exc.response, "status_code", 0)
        if code in (401, 403):
            return f"it refused this account's gateway token (HTTP {code}); run defenseclaw doctor"
        return f"its authenticated /status failed (HTTP {code})"
    except Exception:  # noqa: BLE001 - the same as no answer.
        return ""
    return "its /status answer does not match this data directory; run defenseclaw doctor"


def _print_removed_connector_cleanup(cfg) -> None:
    """until 1.1: one row when OpenHands or OmniGent left something on this host (information)."""
    from defenseclaw.removed_connectors import NOTICE, leftovers

    workspace = cfg.connector_workspace_dir() if hasattr(cfg, "connector_workspace_dir") else ""
    if found := leftovers(str(getattr(cfg, "data_dir", "") or ""), workspace=workspace):
        count = sum(len(left.items) for left in found)
        _status_row("Removed", NOTICE + ux.dim(f" ({count} item(s) left; steps: defenseclaw doctor)"))


def _live_gateway_pid(cfg) -> int:
    """PID of a live gateway recorded in ``gateway.pid``, else 0 (best effort)."""
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not data_dir:
        return 0
    try:
        from defenseclaw.commands.cmd_doctor import _read_pid_from_file

        return _read_pid_from_file(gateway_pid_path(data_dir))
    except Exception:  # noqa: BLE001 - status stays best effort
        return 0


def _format_uptime(ms: object) -> str:
    """``3725000`` → ``1h 2m``; empty for a missing or bad value."""
    if isinstance(ms, bool) or not isinstance(ms, int | float) or ms < 0:
        return ""
    minutes = int(ms // 60000)
    days, rem = divmod(minutes, 1440)
    hours, mins = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {mins}m"
    return f"{mins}m" if mins else "<1m"


def _watch_root_fix_hint(details: dict) -> str:
    """Name the folders other accounts can write and the chmod that fixes them.

    The gateway lists them as ``admission_root_writable_folders`` when a linked
    skill root is refused for a group or other write bit on its route (GAP-0905).
    Empty when it listed none.
    """
    folders = details.get("admission_root_writable_folders")
    if not isinstance(folders, list):
        return ""
    quoted = [shlex.quote(item) for item in folders if isinstance(item, str) and item and item.isprintable()]
    if not quoted:
        return ""
    return f"{', '.join(quoted)} can be written by another account; run: chmod go-w {' '.join(quoted)}"


def _watch_root_rescan_hint(details: dict) -> str:
    """Name the group-writable folders of a root that is admitted but watched closely.

    The gateway lists them as ``admission_root_rescan_folders`` when a linked
    skill root passes folders that only the private group of the owner can
    write while ``pam_group`` is loaded (GAP-0905). The root is scanned, and
    every change under it is scanned again, until the group write bit is gone.
    Empty when it listed none.
    """
    folders = details.get("admission_root_rescan_folders")
    if not isinstance(folders, list):
        return ""
    quoted = [shlex.quote(item) for item in folders if isinstance(item, str) and item and item.isprintable()]
    if not quoted:
        return ""
    return (
        f"{', '.join(quoted)} is group-writable and pam_group is loaded, so every change under the linked "
        f"skill root is scanned again; run: chmod g-w {' '.join(quoted)}"
    )


def _print_watch_root_coverage(health: dict) -> None:
    """Name connectors whose skill or plugin admission root is unavailable, and roots watched closely."""
    watcher = health.get("watcher")
    details = watcher.get("details") if isinstance(watcher, dict) else None
    if not isinstance(details, dict):
        return
    rescan = _watch_root_rescan_hint(details)
    if rescan:
        _status_row("Admission scan", ux._style(f"on, watched closely: {rescan}", fg="yellow"))
    if not details.get("watch_roots_unavailable"):
        return
    names = details.get("admission_scanning_off")
    connectors = ", ".join(name for name in names if isinstance(name, str)) if isinstance(names, list) else ""
    suffix = f" for {connectors}" if connectors else ""
    hint = _watch_root_fix_hint(details)
    follow = f"{hint}; see gateway log and defenseclaw doctor" if hint else "see gateway log and defenseclaw doctor"
    _status_row("Admission scan", ux._style(f"off{suffix}; {follow}", fg="yellow"))


def _sidecar_running_detail(health: dict, host: str, port: object) -> str:
    """`` (PID 1234, up 2h 5m, API http://127.0.0.1:18970)`` for the Sidecar row (GAP-1789)."""
    parts = []
    pid = health.get("pid")
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        parts.append(f"PID {pid}")
    uptime = _format_uptime(health.get("uptime_ms"))
    if uptime:
        parts.append(f"up {uptime}")
    if host and port:
        shown = f"[{host}]" if ":" in str(host) else str(host)
        parts.append(f"API http://{shown}:{port}")
    return f" ({', '.join(parts)})" if parts else ""


_FRIENDLY_CONNECTOR_NAMES = {
    "openclaw": "OpenClaw",
    "zeptoclaw": "ZeptoClaw",
    "claudecode": "Claude Code",
    "codex": "Codex",
    "hermes": "Hermes",
    "cursor": "Cursor",
    "devin": "Devin",
    "copilot": "GitHub Copilot CLI",
    "antigravity": "Antigravity",
    "opencode": "OpenCode",
    "amp": "Amp",
    "kiro": "Kiro",
}
# Plain words, as on the TUI Overview (GAP-2561).
_CURSOR_PRIORITY_CONFLICT_DISCLOSURE = "(overrides by Enterprise, Team or Project hooks can't be detected)"


def _friendly_connector_name(name: str | None) -> str:
    """Mirror internal/tui/connector_label.go::FriendlyConnectorName.

    Kept duplicated to avoid coupling the Python CLI to the Go TUI
    binary — the friendly-name table is small and rarely changes.
    """
    if not name:
        return "OpenClaw"
    name = name.strip()
    if name in _FRIENDLY_CONNECTOR_NAMES:
        return _FRIENDLY_CONNECTOR_NAMES[name]
    return name[:1].upper() + name[1:]


def _cursor_priority_conflict_disclosure(name: str) -> str:
    if name.strip().lower() == "cursor":
        return _CURSOR_PRIORITY_CONFLICT_DISCLOSURE
    return ""


def _connector_scope_text(cfg) -> str:
    workspace = ""
    resolver = getattr(cfg, "connector_workspace_dir", None)
    if callable(resolver):
        try:
            workspace = resolver()
        except Exception:
            workspace = ""
    if not workspace:
        workspace = (getattr(getattr(cfg, "claw", None), "workspace_dir", "") or "").strip()
    if workspace:
        return f"workspace ({workspace})"
    return "global user config"


def _print_guardrail_profile(cfg) -> None:
    """The guardrail profile that decides for this account, when any are set."""
    from defenseclaw.commands.cmd_guardrail import profile_status_text
    from defenseclaw.gateway import current_user_guardrail_profile

    result = current_user_guardrail_profile(cfg)
    if result is not None:
        _status_row("Profile", profile_status_text(cfg, result))
        for note in result.get("warnings") or []:
            ux.warn(str(note))


def _guardrail_turned_off(gc) -> bool:
    """Whether ``guardrail.enabled`` is explicitly false in the config."""
    return getattr(gc, "enabled", True) is False


def _print_openclaw_install_admission(cfg, platform: str | None = None) -> None:
    """The "OpenClaw installs" row for an OpenClaw whose install_policy is on."""
    from defenseclaw.openclaw_plugin_config import (
        openclaw_install_policy_recorded_state,
        openclaw_install_policy_stale_version,
        openclaw_install_policy_state,
    )

    if openclaw_install_policy_state(cfg) == "ours":
        stale, certain = openclaw_install_policy_stale_version(cfg, platform)
        if stale:
            # Not certain: the Windows ACL rule is the gateway's to settle
            # (GAP-1198).
            checked = "not checked" if certain else "may not be checked"
            _status_row(
                "OpenClaw installs",
                ux._style(f"OpenClaw version changed; {checked} (defenseclaw doctor)", fg="yellow"),
            )
        else:
            _status_row("OpenClaw installs", "checked by DefenseClaw before OpenClaw installs them")
        return
    recorded = openclaw_install_policy_recorded_state(cfg)
    _status_row(
        "OpenClaw installs",
        ux._style(
            (
                recorded.split(":", 2)[1].strip()[:60] + "... (defenseclaw doctor)"
                if recorded.startswith("not registered:")
                else "not registered (run defenseclaw doctor)"
            ),
            fg="yellow",
        ),
    )


def _print_agents(
    cfg,
    *,
    health: dict | None = None,
    sidecar_down: bool = False,
    sidecar_hung: bool = False,
    sidecar_unread: bool = False,
    sidecar_unchecked: bool = False,
    sidecar_unconfirmed: bool = False,
    sidecar_root: bool = False,
) -> None:
    """Render the "Agents" roster as one section, for ANY connector count.

    Config-derived (``active_connectors()`` + ``GuardrailConfig.effective_mode``)
    so it lists every active connector and its effective mode regardless of
    sidecar state. The exact same section is rendered whether the install has
    zero, one, or many connectors — there is no separate single-connector
    ``Agent:`` block. ``active_connectors()`` returns one name on a
    single-connector install and N on a fan-out install, so the same loop
    drives both.

    When a runtime-bound health snapshot is supplied, *every* connector is
    annotated with its own live state and counters. There is no privileged
    "primary" — each active agent reports its own tally.
    """
    try:
        manual_actives = [c for c in (cfg.active_connectors() if hasattr(cfg, "active_connectors") else []) if c]
    except Exception:
        manual_actives = []
    health_map = _fetch_health_connectors(health=health)
    not_started = _connectors_not_started(health)
    refused_by_agent_settings = _connectors_refused_by_agent_settings(health)
    removed_agent_reasons = {
        name: reason
        for name, reason in refused_by_agent_settings.items()
        if name in not_started and reason.startswith("the agent is not installed for this account")
    }
    state = _application_protection_status(cfg, health=health)

    roster: dict[str, dict] = {}
    for conn in manual_actives:
        key = conn.strip().lower()
        if key:
            roster[key] = {"name": key, "source": "manual"}
    for key, hc in health_map.items():
        source = str(hc.get("source") or "").strip().lower() or "manual"
        if key and source == "automatic":
            roster[key] = {"name": key, "source": "automatic"}
    for row in state.get("active") or []:
        if not isinstance(row, dict):
            continue
        key = str(row.get("connector") or "").strip().lower()
        if key and str(row.get("source") or "").strip().lower() == "automatic":
            roster.setdefault(key, {"name": key, "source": "automatic"})

    actives = sorted(roster)
    if not actives:
        # Uniform empty state — same "Agents" section whether the install has
        # zero, one, or many connectors (no separate single-connector block).
        _status_row("Agents", ux.dim("(no active connector)"))
        return

    refused_credentials = _refused_scoped_hook_credentials(cfg, health)

    gc = getattr(cfg, "guardrail", None)
    agent_missing = {c for c in actives if _agent_missing(cfg, c, health_map.get(c))}
    desktop_engine = _claude_desktop_engine_version(cfg) if "claudecode" in actives else ""
    hermes_plugins = _hermes_shipped_plugins_note(cfg) if "hermes" in actives else ""
    # ``guardrail.enabled: false`` (``setup guardrail --disable``, or the
    # default ``uninstall``) makes the gateway tear every hook connector
    # down, so none of them enforces (GAP-1312). The OpenClaw row reports the
    # OpenClaw gateway connection instead (#958) and keeps its own state.
    guardrail_off = _guardrail_turned_off(gc) and any(c != "openclaw" for c in actives)

    def _is_enabled(name: str) -> bool:
        # An explicit ``enabled: false`` override (set by
        # ``guardrail disable --connector X``) means the connector was torn
        # down and is no longer enforcing. Default True so single-connector
        # installs and never-disabled connectors keep reading as active.
        if guardrail_off and name != "openclaw":
            return False
        if gc is None or not hasattr(gc, "effective_enabled"):
            return True
        try:
            return bool(gc.effective_enabled(name))
        except Exception:
            return True

    enabled_count = sum(1 for c in actives if _is_enabled(c))
    disabled_count = len(actives) - enabled_count
    # GAP-1937: a connector whose setup failed at gateway start is not
    # enforced; count it the way `defenseclaw-gateway status` does.
    not_running_count = sum(1 for c in actives if _is_enabled(c) and (c in agent_missing or c in not_started))
    header = f"{enabled_count - not_running_count} active"
    if not_running_count:
        header += f", {not_running_count} not running"
    if disabled_count:
        header += f", {disabled_count} disabled"
    if guardrail_off and not enabled_count:
        header = ux._style(f"{len(actives)} configured, guardrail off (nothing is guarded)", fg="yellow")
    if sidecar_down and enabled_count:
        # Hooks are configured but nothing answers them: each connector falls
        # back to its fail-mode (open = calls run unchecked, closed = blocked).
        header = (
            f"{enabled_count} configured, no hook verdicts while the sidecar is not answering"
            if sidecar_hung
            else f"{enabled_count} configured, not enforced while the sidecar is stopped"
        )
        if disabled_count:
            header += f" ({disabled_count} disabled)"
        header = ux._style(header, fg="yellow")
    if sidecar_unread and enabled_count:
        # The gateway answers hooks; only this command cannot read its state.
        header = ux._style(f"{enabled_count} configured; live hook state not readable by this account", fg="yellow")
    if sidecar_unchecked and enabled_count:
        # Invalid local config prevented a runtime check. It says nothing
        # about whether the gateway currently answers hook requests.
        header = ux._style(
            f"{enabled_count} configured; live hook state not checked while config.yaml is invalid", fg="yellow"
        )
    if sidecar_unconfirmed and enabled_count:
        header = ux._style(f"{enabled_count} configured; live hook state is unconfirmed", fg="yellow")
    if sidecar_root and enabled_count:
        header = ux._style(f"{enabled_count} configured; hooks refuse the root-run gateway", fg="yellow")
    _status_row("Agents", header)
    if "openclaw" in actives and _is_enabled("openclaw"):
        from defenseclaw.openclaw_plugin_config import (
            configured_openclaw_plugin_config_issue,
            openclaw_plugin_config_unreadable,
        )

        if issue := configured_openclaw_plugin_config_issue(cfg):
            if openclaw_plugin_config_unreadable(issue):
                ux.warn(f"{issue}. Fix the syntax error in openclaw.json (OpenClaw reads JSON5).")
            else:
                ux.warn(f"{issue}; OpenClaw may skip reload. Run defenseclaw setup openclaw.")
        else:
            from defenseclaw.openclaw_plugin_config import openclaw_plugin_evidence

            hook_mode, hook_detail, _seen = openclaw_plugin_evidence(cfg, None if sidecar_down else health)
            _status_row("OpenClaw hooks", f"{hook_mode} ({hook_detail})")
            from defenseclaw.openclaw_plugin_config import (
                openclaw_install_policy_wanted,
                openclaw_operator_admin_off,
            )

            if openclaw_operator_admin_off():
                _status_row("OpenClaw remediation", "off (no operator.admin)")
            if openclaw_install_policy_wanted(cfg):
                _print_openclaw_install_admission(cfg)
    if guardrail_off:
        ux.echo(" " * 16 + ux.dim("Turn protection back on: defenseclaw setup guardrail"))
    if sidecar_down and enabled_count and not sidecar_unread and not sidecar_unchecked:
        _echo_wrapped(
            " " * 16
            + ux.dim(
                "Hooks fall back to each connector's fail-mode: open lets calls run "
                "unchecked, closed blocks them. "
                + ("Check it: defenseclaw-gateway status" if sidecar_hung else "Start it: defenseclaw-gateway start")
            ),
            16,
        )
    if sidecar_root and enabled_count:
        from defenseclaw.commands.cmd_doctor import _root_gateway_remedy

        _echo_wrapped(" " * 16 + ux.dim(_root_gateway_remedy(cfg)), 16)
    for conn in actives:
        source = roster.get(conn, {}).get("source", "manual")
        mode = _effective_status_mode(cfg, conn, source)
        fail_mode = _effective_status_fail_mode(cfg, conn)
        fail_mode_note = f" ({fail_mode['note']})" if fail_mode.get("note") else ""
        fail_mode_suffix = f" fail-mode={fail_mode['effective']}{fail_mode_note} provenance={fail_mode['provenance']}"
        fail_mode_suffix += _status_failure_outcomes_suffix(fail_mode)
        friendly = _friendly_connector_name(conn)
        disclosure = _cursor_priority_conflict_disclosure(conn)
        disclosure_suffix = f" {disclosure}" if disclosure else ""
        if not _is_enabled(conn):
            # Operator-disabled: hooks were torn down, so there is no live
            # health entry. Mark it explicitly rather than letting it fall to
            # the dim "not reporting" branch, which is indistinguishable from a
            # connector the sidecar simply hasn't surfaced yet.
            disabled_label = ux._style("DISABLED", fg="yellow")
            disabled_text = ux.dim(f"{friendly} ({conn}) — mode={mode or '?'}{fail_mode_suffix}{disclosure_suffix}")
            _echo_wrapped(f"                {disabled_text} — {disabled_label}", 18)
            continue
        hc = health_map.get(conn.strip().lower())
        source_suffix = f" source={source}"
        if conn == "claudecode" and desktop_engine:
            # GAP-0036: no claude CLI; Claude Desktop's engine runs the hooks.
            source_suffix += f" agent=Claude Desktop engine {desktop_engine}"
        if hc:
            runtime_detail = ""
            runtime_state = str(hc.get("state") or "")
            if conn in removed_agent_reasons:
                runtime_state, runtime_detail = "not running", removed_agent_reasons[conn]
            elif conn in agent_missing:
                # The gateway registers a staged connector, but no agent
                # runs its hooks (GAP-0513).
                runtime_state, runtime_detail = "off", _agent_missing_detail(conn)
            elif conn == "opencode":
                runtime_state, runtime_detail = _opencode_runtime_truth(
                    hc,
                    gateway_started_at=health.get("started_at") if isinstance(health, dict) else "",
                    gateway_available=isinstance(health, dict),
                )
            elif conn == "openclaw" and openclaw_implied_but_not_installed(cfg):
                # The gateway does not dial an OpenClaw gateway that is only
                # the claw.mode default and is not installed (#958).
                runtime_state, runtime_detail = "off", "OpenClaw is not installed"
            suffix = _connector_state_verb(runtime_state)
            if runtime_detail:
                suffix += ux.dim(f" ({runtime_detail})")
            if conn in refused_credentials:
                suffix += _hook_runtime_degraded_suffix(cfg, conn, credential_refused=True)
            else:
                suffix += _hook_runtime_degraded_suffix(cfg, conn)
            # The state comes right after the mode and the long fail-mode
            # sentence last, so a degraded agent shows on the first line at 80
            # columns instead of after 550 characters (GAP-2370).
            _echo_wrapped(
                f"                {friendly} ({conn}) — mode={mode or '?'}"
                f"{suffix}{fail_mode_suffix}{source_suffix}{disclosure_suffix}",
                18,
            )
            _print_agent_counters(hc, indent="                  ")
        else:
            dim_text = ux.dim(f"{friendly} ({conn}) — mode={mode or '?'}")
            dim_tail = ux.dim(f"{fail_mode_suffix}{source_suffix}{disclosure_suffix}")
            if conn in removed_agent_reasons:
                suffix = _connector_state_verb("not running") + ux.dim(
                    f" (not enforced: {removed_agent_reasons[conn]})"
                )
                _echo_wrapped(f"                {dim_text}{suffix}{dim_tail}", 18)
            elif conn in agent_missing:
                suffix = _connector_state_verb("off") + ux.dim(f" ({_agent_missing_detail(conn)})")
                _echo_wrapped(f"                {dim_text}{suffix}{dim_tail}", 18)
            elif conn == "openclaw" and openclaw_implied_but_not_installed(cfg):
                suffix = _connector_state_verb("off") + ux.dim(" (OpenClaw is not installed)")
                _echo_wrapped(f"                {dim_text}{suffix}{dim_tail}", 18)
            elif conn.strip().lower() in refused_by_agent_settings:
                # Rerunning setup cannot help: the agent's own settings refuse
                # the hooks, and the reason names their fix (GAP-0578).
                reason = refused_by_agent_settings[conn.strip().lower()]
                suffix = _connector_state_verb("not running") + ux.dim(f" (not enforced: {reason})")
                _echo_wrapped(f"                {dim_text}{suffix}{dim_tail}", 18)
            elif conn.strip().lower() in not_started:
                # Setup failed when the gateway started (GAP-1714). This comes
                # before the OpenCode runtime branch: a connector the gateway
                # refused has no connector row, so the runtime branch would
                # call it "unverified" and hide the refusal and its fix.
                suffix = _connector_state_verb("not running") + ux.dim(
                    f" ({_connector_not_started_detail(health, conn.strip().lower(), conn.strip().lower())})"
                )
                _echo_wrapped(f"                {dim_text}{suffix}{dim_tail}", 18)
            elif conn == "opencode" and not sidecar_down:
                # With the sidecar stopped the header already says no
                # connector is enforced; tag none of them (GAP-1871).
                runtime_state, runtime_detail = _opencode_runtime_truth(
                    None,
                    gateway_started_at=health.get("started_at") if isinstance(health, dict) else "",
                    gateway_available=isinstance(health, dict),
                )
                suffix = _connector_state_verb(runtime_state)
                suffix += ux.dim(f" ({runtime_detail})")
                _echo_wrapped(f"                {dim_text}{suffix}{dim_tail}", 18)
            else:
                # A drifted or removed hook registration shows with the
                # gateway stopped too (GAP-1230).
                degraded = (
                    _hook_runtime_degraded_suffix(cfg, conn, credential_refused=True)
                    if conn in refused_credentials
                    else _hook_runtime_degraded_suffix(cfg, conn)
                )
                _echo_wrapped(
                    f"                {dim_text}{degraded}{dim_tail}",
                    18,
                )
    if hermes_plugins:
        _echo_wrapped(" " * 16 + ux._style(hermes_plugins, fg="yellow"), 18)
    # A connector with no tool-result block form says so (GAP-0605).
    from defenseclaw.commands.cmd_doctor import tool_result_injection_limit

    for conn in actives:
        limit = tool_result_injection_limit(conn) if _is_enabled(conn) else ""
        if limit:
            _echo_wrapped(" " * 16 + ux.dim(f"{limit}: the output reaches the model; see defenseclaw alerts"), 16)


class _PublicForegroundHealth(dict):
    """Public health used for display without authorizing token-bearing calls."""


def _fleet_status_client(client, health):
    """Use Fleet credentials only after authenticated gateway health."""
    return None if health is None or isinstance(health, _PublicForegroundHealth) else client


def _fetch_runtime_bound_health(client, cfg) -> dict | None:
    """Fetch health only from this home's verified gateway listener.

    ``/health`` is intentionally unauthenticated and a different profile may
    already own the configured loopback port. A PID-file-backed gateway uses
    authenticated ``/status`` with Doctor's existing token-bearing trust.
    A foreground Windows/macOS gateway uses only public ``/health`` after
    its listener, process, account, and private runtime record are bound to
    this data directory. The latter path never calls ``client.status()``.
    """
    try:
        from defenseclaw.commands.cmd_doctor import (
            _authenticated_runtime_matches,
            _foreground_gateway_status_health,
            _trusted_gateway_listener,
        )

        trust = _trusted_gateway_listener(cfg)
    except Exception:
        return None
    if not trust.trusted:
        try:
            foreground = _foreground_gateway_status_health(cfg)
        except Exception:  # noqa: BLE001 - unverified health is unavailable
            foreground = None
        if foreground is None:
            return None
        pid, health = foreground
        return _PublicForegroundHealth({**health, "pid": pid})
    try:
        document = client.status()
    except Exception:
        return None
    if not isinstance(document, dict):
        return None
    try:
        runtime_ok, _runtime_detail = _authenticated_runtime_matches(
            cfg,
            trust.pid,
            json.dumps(document),
        )
    except (TypeError, ValueError):
        return None
    if not runtime_ok:
        return None
    health = document.get("health")
    if not isinstance(health, dict):
        return None
    policy = document.get("policy")
    if isinstance(policy, dict):
        # The effective policy the gateway applied, for the Policy row.
        health = {**health, "policy": policy}
    capacity = document.get("hook_capacity")
    if isinstance(capacity, dict):
        # The hook load of the last hour (S8 DESIGN 18): only the
        # authenticated /status of a per-user gateway carries it.
        health = {**health, "hook_capacity": capacity}
    records = document.get("host_records")
    if isinstance(records, dict) and "host_records" not in health:
        # The managed hook's host records (GAP-2042), for an account that
        # reads the managed /status with the gateway credential.
        health = {**health, "host_records": records}
    # The verified runtime PID, for the Sidecar row (GAP-1789).
    return {**health, "pid": trust.pid} if "pid" not in health else health


def print_gateway_while_config_unloadable(config_error: str, *, as_json: bool = False) -> None:
    """The running gateway's state while config.yaml does not load (GAP-0006).

    The gateway keeps enforcing the last configuration it loaded, but status
    printed only the load error: the gateway state, the digest it enforces
    and the reload it rejected were in /health alone. The live process's own
    runtime record (gateway-api.json in the data directory, bound to the PID
    in gateway.pid) names its listener without config.yaml. Doctor's
    process and listener proof, run over the built-in defaults with that
    data directory, checks that this account's gateway holds the listener
    before the unauthenticated /health is read; no token is sent.
    """
    from defenseclaw import config as cfg_mod
    from defenseclaw.gateway import policy_reload_rejection
    from defenseclaw.logger import _running_gateway_address

    data_dir = str(cfg_mod.default_data_path())
    address = _running_gateway_address(data_dir)
    health = None
    if address is not None:
        try:
            import requests

            from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener

            defaults = cfg_mod.default_config()
            defaults.data_dir = data_dir
            if _trusted_gateway_listener(defaults, api_port=address[1]).trusted:
                with requests.Session() as session:
                    session.trust_env = False  # never through a proxy
                    shown = f"[{address[0]}]" if ":" in address[0] else address[0]
                    response = session.get(f"http://{shown}:{address[1]}/health", timeout=3, allow_redirects=False)
                    response.raise_for_status()
                    health = response.json()
        except Exception:  # noqa: BLE001 - any transport or ownership failure: not answering
            health = None
    policy = _policy_status(health if isinstance(health, dict) else None)
    if as_json:
        click.echo(
            json.dumps(
                {
                    "config_error": config_error,
                    "sidecar": {
                        "running": isinstance(health, dict),
                        "api": f"{address[0]}:{address[1]}" if address else "",
                    },
                    "policy": policy,
                },
                indent=2,
            )
        )
        return
    if address is None:
        _status_row("Sidecar", "not running")
        return
    if not isinstance(health, dict):
        _status_row("Sidecar", "not answering" + _sidecar_running_detail({}, *address))
        return
    _status_row("Sidecar", "running on its last good configuration" + _sidecar_running_detail(health, *address))
    _print_policy(health)
    rejected = policy_reload_rejection((health or {}).get("policy") or {})
    if rejected:
        _status_row("Reload error", " ".join(rejected.split())[:300])


def _policy_status(health: dict | None) -> dict | None:
    """The applied effective policy from /status, or None when not reported."""
    from defenseclaw.gateway import policy_reload_rejection

    policy = (health or {}).get("policy")
    if not isinstance(policy, dict) or not policy.get("effective_digest"):
        return None
    return {
        "effective_digest": policy.get("effective_digest"),
        "generation": policy.get("generation"),
        "config_generation": policy.get("config_generation"),
        "last_reload_error": policy_reload_rejection(policy),
        "opa_unavailable": policy.get("opa_unavailable") or "",
    }


def _hook_capacity_status(health: dict | None) -> dict | None:
    """The hook capacity window of the gateway (S8 DESIGN 18), or None.

    Counts of the last hour: tool calls answered in time, and the ones that
    ran out of their answer budget (deadline denies, late allows) or were
    refused by the admission limits (shed). It comes from the authenticated
    /status, or the /health a managed gateway gives an administrator. Absent
    on older gateways, on Secure Client and for an ordinary account of a
    managed host.
    """
    capacity = (health or {}).get("hook_capacity")
    if not isinstance(capacity, dict):
        return None
    window = capacity.get("window") if isinstance(capacity.get("window"), dict) else {}

    def count(key: str) -> int:
        value = window.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0

    minutes = capacity.get("window_minutes")
    return {
        "window_minutes": minutes if isinstance(minutes, int) and not isinstance(minutes, bool) else 60,
        "answered": count("answered"),
        "deadline_denies": count("deadline_denies"),
        "late_allows": count("late_allows"),
        "shed": count("shed"),
        "sizing_doc": str(capacity.get("sizing_doc") or "")[:200],
    }


def _hook_capacity_shed_clause(shed: int) -> str:
    """The clause of the calls the admission limits refused (status and doctor).

    A refused call whose hook resent it and got in ran with a policy answer,
    so the clause says the count is of calls refused at least once and names
    the block only for a call no resend got in (GAP-0742 N1).
    """
    return (
        f"{shed} call(s) refused by the admission limits at least once; "
        "a call no resend got in is blocked when its budget ends"
    )


def _hook_capacity_clauses(denies: int, late: int, shed: int) -> list[str]:
    """What the window holds, one clause per kind (doctor shares the shed clause)."""
    clauses = []
    if denies + late:
        clauses.append(f"{denies} denied and {late} unchecked tool call(s) ran out of their answer budget")
    if shed:
        clauses.append(_hook_capacity_shed_clause(shed))
    return clauses


def _host_records_status(health: dict | None) -> dict | None:
    """The managed hook's host record count of the gateway, or None (GAP-2042).

    A managed hook that decides without the gateway (fail open or closed, a
    call shed past its retry budget, an integrity boundary) writes one record
    to the host log (journal, unified log or Application event log); those
    decisions are not in the audit log. A managed gateway counts the records
    of the last 24 h. Absent on per-user gateways, Secure Client, older
    gateways and for an ordinary account of a managed host.
    """
    records = (health or {}).get("host_records")
    if not isinstance(records, dict):
        return None

    def count(key: str) -> int:
        value = records.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0

    return {
        "readable": records.get("readable") is True,
        "reason": str(records.get("reason") or "")[:200],
        "window_hours": count("window_hours") or 24,
        "records": count("records"),
        "blocks": count("blocks"),
        "allows": count("allows"),
        "dropped": count("dropped"),
        "read_limit_reached": records.get("read_limit_reached") is True,
        "read_max": count("read_max") or 500,
        "last_read": str(records.get("last_read") or "")[:40],
    }


def _host_records_summary(records: dict) -> str:
    """'N in 24 h, B blocks, D dropped' of a _host_records_status value."""
    text = (
        f"{records['records']} in {records['window_hours']} h, {records['blocks']} blocks, {records['dropped']} dropped"
    )
    if records["read_limit_reached"]:
        text += f" (newest {records['read_max']} read)"
    return text


def _print_host_records(health: dict | None) -> None:
    """One row only when the managed hook wrote records in the window (GAP-2042)."""
    records = _host_records_status(health)
    if records is None or not records["readable"] or not (records["records"] or records["dropped"]):
        return
    value = _host_records_summary(records)
    if records["blocks"]:
        _status_row(
            "Host records",
            ux._style(
                value + "; a managed hook blocked calls without a gateway answer, see defenseclaw doctor", fg="yellow"
            ),
        )
        return
    _status_row("Host records", value)


def _print_hook_capacity(health: dict | None) -> None:
    """One row only when a call ran out of its answer budget or was refused in the window."""
    capacity = _hook_capacity_status(health)
    if capacity is None:
        return
    clauses = _hook_capacity_clauses(capacity["deadline_denies"], capacity["late_allows"], capacity["shed"])
    if not clauses:
        return
    minutes, answered = capacity["window_minutes"], capacity["answered"]
    value = (
        f"over capacity in the last {minutes} min: " + "; and ".join(clauses) + f" ({answered} answered in time); "
        "not a policy result, see defenseclaw doctor"
    )
    _status_row("Hook capacity", ux._style(value, fg="yellow"))


def _print_policy(health: dict | None) -> None:
    policy = _policy_status(health)
    if policy is None:
        return
    from defenseclaw.gateway import applied_config_generation

    digest = str(policy["effective_digest"])
    short = digest[: len("sha256:") + 12] if digest.startswith("sha256:") else digest
    generation = applied_config_generation(policy)
    value = f"config generation {generation}, {short}" if generation else short
    if policy["last_reload_error"]:
        _status_row("Policy", ux._style(f"{value}; the last change was rejected (see defenseclaw doctor)", fg="yellow"))
        return
    if policy["opa_unavailable"]:
        # Applied without the Rego modules, not rejected (GAP-1033).
        note = "the Rego modules did not load, config.yaml decides (see defenseclaw doctor)"
        _status_row("Policy", ux._style(f"{value}; {note}", fg="yellow"))
        return
    _status_row("Policy", value)


def _fetch_health_connectors(
    *,
    health: dict | None = None,
) -> dict[str, dict]:
    """Map ``connector-name`` → its bound ``ConnectorHealth`` snapshot.

    Reads the per-connector ``connectors[]`` array so every active connector
    can render its own live counters. Falls back to folding in the singular
    ``connector`` field so an older gateway (which only reports the primary)
    still surfaces at least that connector's counters.
    """
    if not isinstance(health, dict):
        return {}
    out: dict[str, dict] = {}
    conns = health.get("connectors")
    if isinstance(conns, list):
        for c in conns:
            if isinstance(c, dict):
                nm = str(c.get("name") or "").strip().lower()
                if nm:
                    out[nm] = c
    single = health.get("connector")
    if isinstance(single, dict):
        nm = str(single.get("name") or "").strip().lower()
        if nm and nm not in out:
            out[nm] = single
    return out


def _cowork_status(cfg, health: dict | None, *, gateway_running: bool):
    """The Cowork row (cowork.cowork_status), or None when Cowork plays no part.

    *health* is the runtime-bound authenticated status; *gateway_running* says
    whether this account's gateway runs even when that status is unreadable (a
    live PID that refuses /status or hangs), which reads as unconfirmed, not as
    a stopped gateway.
    """
    from defenseclaw import cowork

    try:
        return cowork.cowork_status(
            cfg,
            health,
            gateway_running=gateway_running,
            health_authenticated=health is not None,
            claudecode_skipped="claudecode" in _connectors_not_started(health),
        )
    except Exception:  # noqa: BLE001 - status stays best effort
        return None


def _print_cowork(cfg, health: dict | None, *, gateway_running: bool) -> None:
    row = _cowork_status(cfg, health, gateway_running=gateway_running)
    if row is None:
        return
    _status_row("Cowork", ux._style(row.detail, fg="green" if row.protected else "yellow"))
    if row.step:
        _echo_wrapped(" " * 16 + ux.dim(f"Next: {row.step}"), 16)


def _effective_status_mode(cfg, connector: str, source: str = "manual") -> str:
    if source == "automatic":
        try:
            app = getattr(cfg, "application_protection", None)
            if app is not None and hasattr(app, "effective_guardrail_mode"):
                return app.effective_guardrail_mode(connector)
        except Exception:
            pass
    gc = getattr(cfg, "guardrail", None)
    if gc is not None and hasattr(gc, "effective_mode"):
        try:
            return (gc.effective_mode(connector) or "").strip()
        except Exception:
            return ""
    return ""


def _status_failure_outcomes_suffix(fail_mode: dict) -> str:
    """What each kind of hook failure does, after fail-mode= (#1441), or ""."""

    from defenseclaw.fail_mode import failure_outcomes_summary

    summary = failure_outcomes_summary(fail_mode.get("on_failure"))
    return f" on-failure=({summary})" if summary else ""


def _effective_status_fail_mode(cfg, connector: str) -> dict:
    """Return the shared fail-mode report without making status fragile."""

    try:
        from defenseclaw.fail_mode import connector_fail_mode_report

        # Passive: the effective-policy check starts the Codex app-server,
        # which calls OpenAI and the model provider; that belongs to doctor
        # (GAP-1466).
        return connector_fail_mode_report(cfg, connector, inspect_effective_policy=False)
    except Exception:  # noqa: BLE001 - status must survive incomplete runtime state.
        guardrail = getattr(cfg, "guardrail", None)
        resolver = getattr(guardrail, "effective_hook_fail_mode", None)
        try:
            effective = str(resolver(connector) if callable(resolver) else "").strip().lower()
        except Exception:  # noqa: BLE001 - preserve the informational command.
            effective = ""
        return {
            "effective": effective or "unknown",
            "provenance": "config-unverified",
            "configured": effective or "unknown",
            "desired": effective or "unknown",
            "runtime": None,
            "current": None,
            "drift": ["report-unavailable"],
            "sources": [],
        }


_HOOK_CREDENTIAL_REFUSED_DETAIL = (
    "the scoped hook credential is refused by the gateway (HTTP 401), so hook calls cannot obtain policy decisions"
)


def _refused_scoped_hook_credentials(cfg, health: dict | None) -> set[str]:
    """Ask the verified gateway whether installed scoped credentials authenticate.

    Local token shape checks cannot catch a mode, owner, ACL or directory trust
    fault, or a valid-looking token the gateway no longer recognizes. Doctor's
    read-only hook-route probe covers the same refusal the native hook sees.
    """
    if not isinstance(health, dict) or not _fetch_health_connectors(health=health):
        return set()
    try:
        from defenseclaw.commands.cmd_doctor import _connector_hook_credential_problems

        return set(_connector_hook_credential_problems(cfg, None))
    except Exception:  # noqa: BLE001 - retain status if the read-only probe is unavailable.
        return set()


def _hook_runtime_degraded_suffix(cfg, connector: str, *, credential_refused: bool = False) -> str:
    """`` — DEGRADED (...)`` when a hook script, token or registration drifted (GAP-1141, GAP-1138, GAP-1230)
    or the agent's own settings turn its hooks off (GAP-1634)."""
    try:
        from defenseclaw.hook_integrity import (
            HookProblem,
            agent_hook_switch_problems,
            hook_registration_problems,
            hook_runtime_problems,
            pinned_workspace_dir,
            repair_command,
        )

        problems = (
            [
                HookProblem(
                    _HOOK_CREDENTIAL_REFUSED_DETAIL,
                    "run `defenseclaw doctor --passive` to diagnose the scoped hook credential",
                    blocking=True,
                )
            ]
            if credential_refused
            # An agent setting that turns every hook off (Claude Code or
            # Copilot disableAllHooks, Codex [features] hooks = false) is
            # DEGRADED here as in the alert and doctor (GAP-1634).
            else hook_runtime_problems(cfg, connector)
            or hook_registration_problems(cfg, connector)
            # The same workspace as doctor and the gateway: the pinned
            # claw.workspace_dir, else (disableAllHooks only) this folder.
            or agent_hook_switch_problems(cfg, connector, workspace_dir=pinned_workspace_dir(cfg) or None)
        )
    except Exception:  # noqa: BLE001 - status must survive incomplete runtime state.
        return ""
    if not problems:
        return _hook_env_warning_suffix(cfg, connector)
    step = repair_command(connector, problems[0])
    if not (step.startswith("run ") or getattr(problems[0], "repair", "")):
        step = f"run `{step}`"
    return " — " + ux._style("DEGRADED", fg="red", bold=True) + ux.dim(f" ({problems[0]}; {step})")


def _hook_env_warning_suffix(cfg, connector: str) -> str:
    """`` — WARNING (...)`` when agent settings or this shell's environment can stop the hooks (rel-1-0-6:GAP-0322)."""
    try:
        from defenseclaw.hook_integrity import agent_hook_env_warnings

        warnings = agent_hook_env_warnings(cfg, connector)
    except Exception:  # noqa: BLE001 - status must survive incomplete runtime state.
        return ""
    if not warnings:
        return ""
    return " — " + ux._style("WARNING", fg="yellow", bold=True) + ux.dim(f" ({warnings[0]}; {warnings[0].repair})")


def _connectors_not_started(health: dict | None) -> set[str]:
    """Configured connectors the gateway could not set up at start (GAP-1714)."""
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    names = details.get("connectors_not_started") if isinstance(details, dict) else None
    if not isinstance(names, list):
        return set()
    return {name.strip().lower() for name in names if isinstance(name, str) and name.strip()}


def _connectors_refused_by_agent_settings(health: dict | None) -> dict[str, str]:
    """Connectors the gateway left unguarded because their agent's own settings
    turn its hooks off or do not parse (GAP-0578), or because the agent is no
    longer installed (GAP-0492), each with the gateway's reason, which names
    the fix."""
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    refused = details.get("connectors_refused_by_agent_settings") if isinstance(details, dict) else None
    if not isinstance(refused, dict):
        return {}
    return {
        name.strip().lower(): reason.strip()
        for name, reason in refused.items()
        if isinstance(name, str) and name.strip() and isinstance(reason, str) and reason.strip()
    }


def _connectors_not_started_reasons(health: dict | None) -> dict[str, str]:
    """Each configured connector the gateway did not start, with the reason its
    setup gave (GAP-0620)."""
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    reasons = details.get("connectors_not_started_reasons") if isinstance(details, dict) else None
    if not isinstance(reasons, dict):
        return {}
    return {
        name.strip().lower(): reason.strip()
        for name, reason in reasons.items()
        if isinstance(name, str) and name.strip() and isinstance(reason, str) and reason.strip()
    }


def _connectors_not_started_repairs(health: dict | None) -> dict[str, str]:
    """The repair each skipped connector's refusal carries, ready to show after its reason (GAP-0731).

    The gateway sends the fix command and the by-hand steps as fields of their
    own, apart from the reason, so no folder or account name in the reason can
    move the boundary between them. They hold paths and accounts inside quotes,
    where a run of spaces is part of the argument, so they are shown exactly as
    recorded. A repair too long for the health field was left out by the
    gateway, which says so here and points to the gateway log.
    """
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    repairs = details.get("connectors_not_started_repairs") if isinstance(details, dict) else None
    if not isinstance(repairs, dict):
        return {}
    shown: dict[str, str] = {}
    for name, repair in repairs.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(repair, dict):
            continue
        fix, by_hand, omitted = repair.get("fix"), repair.get("by_hand"), repair.get("omitted_bytes")
        text = ""
        if isinstance(fix, str) and fix:
            text += f"; fix: {fix}"
        if isinstance(by_hand, str) and by_hand:
            text += f"; then by hand: {by_hand}" if text else f"; by hand: {by_hand}"
        if isinstance(omitted, int) and not isinstance(omitted, bool) and omitted > 0:
            text += f"; repair omitted: it is {omitted} bytes, too long for this field; the gateway log has it whole"
        if text:
            shown[name.strip().lower()] = text
    return shown


def _connector_recorded_cause(health: dict | None, name: str) -> str:
    """The reason the gateway recorded for skipping *name*, bounded, followed by
    its repair as recorded; empty when the gateway recorded no reason.

    The one place status, ``status --json`` and doctor read a refusal's cause
    and fix from, so none of them falls back to "see gateway.log" while the
    gateway has already named the folder and the command (GAP-0832).
    """
    reason = _connectors_not_started_reasons(health).get(name, "")
    if not reason:
        return ""
    from defenseclaw.commands.cmd_doctor import _bounded_recorded_reason

    return _bounded_recorded_reason(reason, _connectors_not_started_repairs(health).get(name, ""))


def _connector_not_started_detail(health: dict | None, name: str, setup_name: str) -> str:
    """Why a connector the gateway did not start is not enforced, and the fix."""
    if recorded := _connector_recorded_cause(health, name):
        return (
            f"setup failed when the gateway started, so it is not enforced: {recorded}; "
            f"then run: defenseclaw setup {setup_name}"
        )
    return (
        "setup failed when the gateway started, so it is not enforced; "
        f"see gateway.log, then run: defenseclaw setup {setup_name}"
    )


def _agent_missing(cfg, connector: str, live: dict | None = None) -> bool:
    """Whether the connector's agent is not installed (GAP-0513).

    The rule of doctor's Connector compatibility row
    (``doctor_health.connector_agent_missing``), so a connector setup staged
    for an agent that is not installed is not shown RUNNING or counted
    active while doctor fails it. Claude Code uses the same proof: a
    ``claude`` missing from the PATH of the shell that runs status is no
    evidence, because Claude Code often runs from an absolute path or an IDE
    (GAP-1331, GAP-1333), and one on that PATH is no proof that it runs the
    hooks (1.0.4 review, loop round 4). ``live`` is the gateway's health row for the
    connector: a hook call it took after the scan outranks the scan.
    OpenClaw keeps its own install check.
    """
    if connector == "openclaw":
        return False
    try:
        from defenseclaw.doctor_health import connector_agent_missing

        return connector_agent_missing(
            str(getattr(cfg, "data_dir", "") or ""),
            connector,
            last_activity_at=(live or {}).get("last_activity_at") if isinstance(live, dict) else None,
        )
    except Exception:  # noqa: BLE001 - status must survive incomplete evidence.
        return False


def _hermes_shipped_plugins_note(cfg) -> str:
    """A note when the gateway cannot recognize the shipped plugins of the installed Hermes, or "".

    Reads the version the last agent discovery recorded; nothing is run
    (rel-1-0-10:GAP-0765).
    """
    try:
        from defenseclaw.hermes_vendor_plugins import COVERED, shipped_plugin_coverage
        from defenseclaw.inventory import agent_discovery

        disc = agent_discovery._read_cache(data_dir=str(getattr(cfg, "data_dir", "") or "") or None)
        signal = disc.agents.get("hermes") if disc is not None else None
        if signal is None or not signal.installed:
            return ""
        coverage = shipped_plugin_coverage(signal.version)
    except Exception:  # noqa: BLE001 - the note is optional.
        return ""
    if coverage.state in ("", COVERED):
        return ""
    return f"Hermes shipped plugins: {coverage.detail}; {coverage.step}"


def _claude_desktop_engine_version(cfg) -> str:
    """The Claude Code version the last agent discovery read from Claude
    Desktop's engine (no claude CLI, GAP-0036), or "". Reads the cache only."""
    try:
        from defenseclaw.inventory import agent_discovery

        disc = agent_discovery._read_cache(data_dir=str(getattr(cfg, "data_dir", "") or "") or None)
    except Exception:  # noqa: BLE001 - the note is optional.
        return ""
    signal = disc.agents.get("claudecode") if disc is not None else None
    if signal is None or signal.source != agent_discovery.SOURCE_CLAUDE_DESKTOP or not signal.installed:
        return ""
    from defenseclaw.connector_contracts import normalize_agent_version

    return normalize_agent_version(signal.version) or "(version not read)"


def _agent_missing_detail(connector: str) -> str:
    name = _friendly_connector_name(connector)
    try:
        from defenseclaw.inventory import agent_discovery

        on_path = agent_discovery.binary_on_path(connector)
    except Exception:  # noqa: BLE001 - the hint is optional.
        on_path = ""
    if on_path:
        # This shell's PATH is a hint, not proof that the agent runs the
        # hooks (1.0.4 review, loop round 4): name it, keep the row off.
        return (
            f"the last agent discovery found no {name}; {on_path} on this shell's PATH is unverified, "
            "so nothing shows it runs the hooks setup staged; run: defenseclaw agent discover --refresh"
        )
    return (
        f"{name} is not installed, so nothing runs the hooks setup staged; "
        "install it, then run: defenseclaw agent discover --refresh"
    )


def _connector_state_verb(state: str) -> str:
    """Format a connector state as a colored ``— STATE`` suffix.

    RUNNING green, anything else yellow (dormant / starting / etc.). Empty
    state yields an empty string so callers can append unconditionally.
    """
    s = (state or "").strip().upper()
    if not s:
        return ""
    if s in ("RUNNING", "ACTIVE", "READY", "UP"):
        return " — " + ux._style(s, fg="green")
    return " — " + ux._style(s, fg="yellow")


def _print_agent_counters(conn: dict, indent: str = "                ") -> None:
    """Print the tool-inspection + request/blocks counter lines for a connector."""
    tool_mode = str(conn.get("tool_inspection_mode") or "").strip()
    sub_policy = str(conn.get("subprocess_policy") or "").strip()
    if tool_mode or sub_policy:
        ux.echo(
            f"{indent}{ux.dim('tool inspection:')} {tool_mode or 'n/a'}    "
            f"{ux.dim('subprocess:')} {sub_policy or 'n/a'}"
        )

    requests = int(conn.get("requests") or 0)
    errors = int(conn.get("errors") or 0)
    inspections = int(conn.get("tool_inspections") or 0)
    tool_blocks = int(conn.get("tool_blocks") or 0)
    sub_blocks = int(conn.get("subprocess_blocks") or 0)
    # Errors get colored when non-zero so eyes catch them first.
    err_text = ux._style(f"errors: {errors}", fg="red", bold=True) if errors else ux.dim(f"errors: {errors}")
    block_text_tool = (
        ux._style(f"tool blocks: {tool_blocks}", fg="yellow") if tool_blocks else ux.dim(f"tool blocks: {tool_blocks}")
    )
    block_text_sub = (
        ux._style(f"subprocess blocks: {sub_blocks}", fg="yellow")
        if sub_blocks
        else ux.dim(f"subprocess blocks: {sub_blocks}")
    )
    _echo_wrapped(
        f"{indent}{ux.dim(f'requests: {requests}')}  {err_text}  "
        f"{ux.dim(f'tool inspections: {inspections}')}  {block_text_tool}  "
        f"{block_text_sub}",
        len(indent),
    )


def _print_application_protection(cfg, health: dict | None = None) -> None:
    state = _application_protection_status(cfg, health=health)
    enabled = bool(state.get("enabled", getattr(getattr(cfg, "application_protection", None), "enabled", False)))
    status_text = ux._style("enabled", fg="green") if enabled else ux._style("disabled", fg="yellow")
    health_state = str(state.get("health_state") or "").strip()
    if health_state and health_state.lower() not in ("enabled", "disabled"):
        status_text += ux.dim(f" ({health_state})")
    _status_row("App protect", status_text)
    if not enabled:
        # GAP-1498: no "(disabled)" echo, no scan that will never run; say
        # what the feature does and how to turn it on.
        _echo_wrapped(
            "                "
            + ux.dim(
                "guards AI apps that discovery finds; to turn it on, set "
                "application_protection.enabled: true in the config file "
                "('defenseclaw config path') and restart the gateway"
            ),
            16,
        )
        return
    guardrail_mode = str(state.get("guardrail_mode") or "observe")
    asset_mode = str(state.get("asset_policy_mode") or "observe")
    trust_check = "on" if bool(state.get("require_trusted_binary_paths")) else "off"
    ux.echo(
        "                "
        + ux.dim(f"auto guardrail={guardrail_mode} asset_policy={asset_mode} trusted-path-check={trust_check}")
    )

    discovered = [r for r in state.get("discovered") or [] if isinstance(r, dict)]
    active = [r for r in state.get("active") or [] if isinstance(r, dict)]
    skipped = [r for r in state.get("skipped") or [] if isinstance(r, dict)]
    errors = state.get("last_activation_errors") or {}
    if not discovered and not active and not skipped and not errors:
        ux.echo("                " + ux.dim("(awaiting discovery scan)"))
        return

    if discovered:
        ux.echo("                " + ux.bold("discovered"))
        for row in discovered[:8]:
            conn = str(row.get("connector") or "").strip()
            conf = row.get("confidence")
            conf_text = f"{float(conf):.2f}" if isinstance(conf, int | float) else "?"
            state_text = str(row.get("state") or "active")
            ux.echo(
                f"                  {_friendly_connector_name(conn)} ({conn}) — "
                f"confidence={conf_text} state={state_text}"
            )
    if active:
        ux.echo("                " + ux.bold("auto-protected"))
        for row in active:
            conn = str(row.get("connector") or "").strip()
            source = str(row.get("source") or "automatic")
            ux.echo(f"                  {_friendly_connector_name(conn)} ({conn}) — source={source}")
    if skipped:
        ux.echo("                " + ux.bold("skipped"))
        for row in skipped[:8]:
            conn = str(row.get("connector") or "").strip()
            reason = str(row.get("reason") or "unknown")
            detail = str(row.get("detail") or "")
            suffix = f" — {detail}" if detail else ""
            ux.echo(f"                  {_friendly_connector_name(conn)} ({conn}) — {reason}{ux.dim(suffix)}")
    if isinstance(errors, dict) and errors:
        ux.echo("                " + ux.bold("last activation errors"))
        for conn, err in sorted(errors.items()):
            ux.echo(f"                  {_friendly_connector_name(conn)} ({conn}) — {ux._style(str(err), fg='yellow')}")


def _application_protection_status(cfg, health: dict | None = None) -> dict:
    state = _load_application_protection_state(cfg)
    app_cfg = getattr(cfg, "application_protection", None)
    if app_cfg is not None:
        state.setdefault("enabled", bool(getattr(app_cfg, "enabled", False)))
        state.setdefault("min_confidence", getattr(app_cfg, "min_confidence", 0.80))
        state.setdefault("remove_when_gone", getattr(app_cfg, "remove_when_gone", False))
        state.setdefault("gone_after_min", getattr(app_cfg, "gone_after_min", 60))
        if hasattr(app_cfg, "effective_guardrail_mode"):
            state.setdefault("guardrail_mode", app_cfg.effective_guardrail_mode("__automatic__"))
        else:
            state.setdefault("guardrail_mode", "observe")
        if hasattr(app_cfg, "effective_asset_policy_mode"):
            state.setdefault("asset_policy_mode", app_cfg.effective_asset_policy_mode("__automatic__"))
        else:
            state.setdefault("asset_policy_mode", "observe")
    ai_cfg = getattr(cfg, "ai_discovery", None)
    if ai_cfg is not None:
        state.setdefault(
            "require_trusted_binary_paths",
            bool(getattr(ai_cfg, "require_trusted_binary_paths", False)),
        )
        state.setdefault(
            "trusted_binary_prefixes",
            list(getattr(ai_cfg, "trusted_binary_prefixes", []) or []),
        )

    live = None
    if isinstance(health, dict):
        live = health.get("application_protection")
    if isinstance(live, dict):
        state["health_state"] = str(live.get("state") or "")
        if live.get("last_error"):
            state["last_error"] = live.get("last_error")
        details = live.get("details")
        if isinstance(details, dict):
            for key in (
                "enabled",
                "last_scan",
                "discovered",
                "active",
                "skipped",
                "guardrail_mode",
                "asset_policy_mode",
                "require_trusted_binary_paths",
                "trusted_binary_prefixes",
            ):
                if key in details:
                    state[key] = details[key]
            if "last_errors" in details:
                state["last_activation_errors"] = details.get("last_errors") or {}
            if "state_file" in details:
                state["state_file"] = details["state_file"]

    state.setdefault("state_file", str(Path(getattr(cfg, "data_dir", "")) / "application_protection_state.json"))
    state.setdefault("discovered", [])
    state.setdefault("active", [])
    state.setdefault("skipped", [])
    state.setdefault("last_activation_errors", {})
    state.setdefault("guardrail_mode", "observe")
    state.setdefault("asset_policy_mode", "observe")
    state.setdefault("require_trusted_binary_paths", False)
    state.setdefault("trusted_binary_prefixes", [])
    return state


def _semantic_routing_status(cfg, health: dict | None = None) -> dict:
    routing = getattr(cfg, "routing", None)
    enabled = bool(getattr(routing, "enabled", False)) if routing is not None else False
    remote = getattr(routing, "remote", {}) or {} if routing is not None else {}
    endpoint = str(remote.get("endpoint") or "").strip() if isinstance(remote, dict) else ""
    state = {
        "configured": enabled,
        "mode": "remote" if endpoint else "managed",
        "version": str(getattr(routing, "version", "") or "0.3.0") if routing is not None else "0.3.0",
        "port": int(getattr(routing, "port", 0) or 8080) if routing is not None else 8080,
        "model_count": len(getattr(routing, "models", []) or []) if routing is not None else 0,
        "runtime_state": "unknown" if enabled else "disabled",
    }
    live = health.get("routing") if isinstance(health, dict) else None
    if isinstance(live, dict):
        state["runtime_state"] = str(live.get("state") or state["runtime_state"])
        if live.get("last_error"):
            state["last_error"] = str(live["last_error"])
    return state


def _route_only_status(cfg, health: dict | None = None) -> list[dict]:
    """One state per route-only connector: the doctor rows without the agent
    config and signing detail rows (S1 DESIGN 7.4)."""
    from defenseclaw.doctor_route_only import route_only_rows

    try:
        rows = route_only_rows(cfg, health, profile=_enterprise_profile(cfg))
    except Exception:
        return []
    listed = (getattr(cfg.routing, "route_only", None) or {}).get("connectors") or []
    keep = {f"Route-only {c}" for c in listed} | {"Route-only", "Route-only API port"}
    return [
        {"label": row.label, "tag": row.tag, "detail": row.detail, "fix": row.fix} for row in rows if row.label in keep
    ]


def _print_semantic_routing(cfg, health: dict | None = None) -> None:
    state = _semantic_routing_status(cfg, health=health)
    if not state["configured"]:
        _status_row("Model routing", ux._style("disabled", fg="bright_black"))
        return
    runtime = str(state["runtime_state"])
    color = "green" if runtime == "running" else "yellow"
    value = f"{state['mode']} — {runtime}; {state['model_count']} model(s)"
    _status_row("Model routing", ux._style(value, fg=color))
    for row in _route_only_status(cfg, health):
        row_color = {"pass": "green", "fail": "red"}.get(row["tag"], "yellow")
        _status_row(row["label"], ux._style(row["detail"], fg=row_color))


def _print_audit_log_health(cfg, health: dict | None) -> None:
    """Warn when audit events are not being recorded (GAP-1528).

    Enforcement keeps working when the audit database cannot be written (a
    full disk), so without this row status looked healthy while blocks were
    missing from alerts and audit.
    """
    from defenseclaw.audit_capacity import audit_disk_full_notice

    value = audit_disk_full_notice(str(getattr(cfg, "audit_db", "") or ""))
    if not value:
        value = _gateway_audit_write_failure(health)
        if value:
            value += "; run 'defenseclaw doctor'"
    if value:
        _status_row("Audit log", ux._style(value[0].upper() + value[1:], fg="yellow"))


def _print_retention_cap_warning(health: dict | None) -> None:
    from defenseclaw.observability.v8_status import retention_cap_warning_from_gateway

    if value := retention_cap_warning_from_gateway(health):
        _status_row("Audit retention", ux._style("Warning: " + value, fg="yellow"))


def _print_agent_identity_ledger(health: dict | None) -> None:
    """Warn when the gateway cannot save agent identities (GAP-0393)."""
    from defenseclaw.commands.cmd_doctor import agent_identity_ledger_failure

    value = agent_identity_ledger_failure(health)
    if value:
        value = value[0].upper() + value[1:] + "; run 'defenseclaw doctor'"
        _status_row("Agent identities", ux._style(value, fg="yellow"))


def _gateway_audit_write_failure(health: dict | None) -> str:
    """The gateway's own report that audit writes fail, in plain words, or "".

    The free-space check misses volumes that report some room but reject
    writes (APFS showed 32 MiB free on a full volume), so this signal from the
    gateway is what status and alerts rely on (GAP-1528).
    """
    telemetry = health.get("telemetry") if isinstance(health, dict) else None
    if not isinstance(telemetry, dict):
        return ""
    state = str(telemetry.get("state") or "").strip().lower()
    if not state or state in _RUNTIME_HEALTHY_STATES:
        return ""
    from defenseclaw.commands.cmd_doctor import _telemetry_error_reason

    reason = _telemetry_error_reason(telemetry.get("details"))
    if not reason:
        return ""
    since = str(telemetry.get("since") or "").strip()
    return reason + (f" (since {since})" if since and not since.startswith("0001") else "")


def gateway_audit_write_failure(cfg) -> str:
    """Ask the running gateway whether audit writes fail; "" when they don't or it can't tell."""
    from defenseclaw.gateway import OrchestratorClient, gateway_api_client_host

    try:
        client = OrchestratorClient(
            host=gateway_api_client_host(cfg),
            port=cfg.gateway.api_port,
            token=cfg.gateway.resolved_token(),
        )
        return _gateway_audit_write_failure(_fetch_runtime_bound_health(client, cfg))
    except Exception:
        return ""


def judge_fallback_summary(details: dict) -> str:
    """Hook checks the rules decided because the judge gave no verdict in time (#1395), or ""."""
    try:
        total = int(details.get("judge_fallbacks") or 0)
    except (TypeError, ValueError):
        return ""
    if total <= 0:
        return ""
    text = f"the rules decided {total} hook check(s) because the judge gave no verdict in time"
    by_connector = details.get("judge_fallbacks_by_connector")
    if isinstance(by_connector, dict) and by_connector:
        text += " (" + ", ".join(f"{name} {by_connector[name]}" for name in sorted(by_connector)) + ")"
    last = str(details.get("judge_last_fallback") or "").strip()
    if last:
        text += f"; last: {last}"
    return text


JUDGE_MAX_PARALLEL_HINT = "a slow judge model: set guardrail.judge.max_parallel"


def judge_max_parallel_hint(cfg) -> str:
    """The max_parallel suggestion, only while guardrail.judge.max_parallel is 0 (off)."""
    judge = getattr(getattr(cfg, "guardrail", None), "judge", None)
    value = getattr(judge, "max_parallel", 0)
    if isinstance(value, bool) or not isinstance(value, int) or value > 0:
        return ""
    return JUDGE_MAX_PARALLEL_HINT


def _print_judge_fallbacks(details: dict, cfg=None) -> None:
    summary = judge_fallback_summary(details)
    if summary:
        hint = judge_max_parallel_hint(cfg)
        _status_row("Judge fallbacks", ux._style(summary + ("; " + hint if hint else ""), fg="yellow"))


def _print_alignment_lane(cfg) -> None:
    """``Alignment check`` row while guardrail.cascade.lanes.alignment is not
    off (the lane is opt-in; nothing is printed while it is off)."""
    from defenseclaw import cascade

    mode = cascade.alignment_mode(cfg)
    if mode.startswith("off") and "scopes" not in mode:
        return
    _status_row("Alignment check", mode)


def decision_model_health_note(health: dict | None) -> str:
    """Plain words for the gateway's recent decision-model calls when some
    failed (guardrail decision_model_* details), or "". A dead endpoint fails
    open, so it showed nowhere but the gateway log (GAP-0604)."""
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    if not isinstance(details, dict):
        return ""
    state = details.get("decision_model_state")
    if state not in ("failing", "degraded"):
        return ""
    total = details.get("decision_model_recent_calls", 0)
    if state == "failing":
        note = (
            f"failing: all of its last {total} call(s) failed, so tool calls are decided without it "
            "(the LLM judge where it runs, else the rules)"
        )
    else:
        note = f"degraded: {details.get('decision_model_failed_calls', 0)} of its last {total} call(s) failed"
    last_error = str(details.get("decision_model_last_error") or "").strip()
    if last_error:
        note += f"; last error: {last_error}"
    return note


def _print_decision_model(cfg, health: dict | None = None) -> None:
    """One row naming the tool-call cascade per active connector, while the
    decision model is on (rules only / rules -> decision model / ... -> LLM judge),
    and whether its recent calls in the gateway failed."""
    from defenseclaw import decision_model as dmod

    dm = getattr(cfg, "decision_model", None)
    if dm is None or not dm.active():
        return
    value = "; ".join(dmod.cascade_lines(cfg))
    note = decision_model_health_note(health)
    if note:
        problem = ux._style(note + "; run 'defenseclaw doctor'", fg="yellow")
        value = f"{value}; {problem}" if value else problem
    if value:
        _status_row("Decision model", value)


def _print_llm_judge(health: dict | None, cfg=None) -> None:
    """Show the LLM judge row when the gateway has made judge calls.

    A judge whose provider failed every call was invisible here: the hook
    lane kept the rule verdicts and only the audit rows said so (GAP-1120).
    """
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    details = guardrail.get("details") if isinstance(guardrail, dict) else None
    if not isinstance(details, dict):
        return
    _print_judge_fallbacks(details, cfg)
    if not details.get("judge_state"):
        return
    state = str(details.get("judge_state"))
    total = details.get("judge_recent_calls", 0)
    failed = details.get("judge_failed_calls", 0)
    if state == "unavailable":
        # The enabled judge could not start (GAP-0383).
        reason = str(details.get("judge_unavailable_reason") or "it could not start").strip()
        _status_row(
            "LLM judge",
            ux._style(f"not running: {reason}; only the rules decide; run defenseclaw doctor", fg="yellow"),
        )
        return
    if state == "ok":
        _status_row("LLM judge", ux._style(f"working (last {total} call(s) completed)", fg="green"))
        return
    if state == "failing":
        value = f"failing: all of its last {total} call(s) failed, so only the rules decide"
    else:
        value = f"degraded: {failed} of its last {total} call(s) failed"
    last_error = str(details.get("judge_last_error") or "").strip()
    if last_error:
        value += f"; last error: {last_error}"
    _status_row("LLM judge", ux._style(value + "; run 'defenseclaw doctor'", fg="yellow"))


def _load_application_protection_state(cfg) -> dict:
    data_dir = getattr(cfg, "data_dir", "") or ""
    if not data_dir:
        return {}
    path = Path(data_dir) / "application_protection_state.json"
    try:
        data = json.loads(path.read_text())
    except Exception:
        return {"state_file": str(path)}
    return data if isinstance(data, dict) else {"state_file": str(path)}


def _print_hook_guardian(cfg) -> None:
    state = _hook_guardian_status(cfg)
    managed = str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise"
    if not managed and not state.get("configured"):
        return

    if not state.get("configured"):
        _status_row("Hook guardian", ux._style("not reconciled", fg="yellow"))
        ux.echo("                " + ux.dim("(no hook_guardian_state.json yet)"))
        return

    ok = bool(state.get("ok"))
    status_text = ux._style("healthy", fg="green") if ok else ux._style("attention", fg="yellow")
    target_count = int(state.get("target_count") or 0)
    success_count = int(state.get("success_count") or 0)
    failure_count = int(state.get("failure_count") or 0)
    status_text += ux.dim(f" ({success_count}/{target_count} targets ok)")
    if failure_count:
        status_text += ux.dim(f", {failure_count} failed")
    _status_row("Hook guardian", status_text)

    updated = str(state.get("updated_at") or "").strip()
    manifest = str(state.get("manifest") or "").strip()
    if updated or manifest:
        detail = []
        if updated:
            detail.append(f"last run: {updated}")
        if manifest:
            detail.append(f"manifest: {manifest}")
        ux.echo("                " + ux.dim("  ".join(detail)))

    results = [r for r in state.get("results") or [] if isinstance(r, dict)]
    for row in results[:8]:
        conn = str(row.get("connector") or "").strip()
        user = str(row.get("user") or row.get("user_home") or "").strip()
        label = f"{_friendly_connector_name(conn)} ({conn})"
        if user:
            label += f" for {user}"
        if row.get("ok"):
            ux.echo(f"                  {label} — ok")
        else:
            err = str(row.get("error") or "failed")
            ux.echo(f"                  {label} — {ux._style(err, fg='yellow')}")


def _hook_guardian_status(cfg) -> dict:
    data_dir = getattr(cfg, "data_dir", "") or ""
    path = Path(data_dir) / "hook_guardian_state.json" if data_dir else Path("hook_guardian_state.json")
    try:
        data = json.loads(path.read_text())
    except Exception:
        return {"configured": False, "state_file": str(path)}
    if not isinstance(data, dict):
        return {"configured": False, "state_file": str(path)}
    data.setdefault("state_file", str(path))
    data["configured"] = True
    data.setdefault("results", [])
    data.setdefault("target_count", len(data.get("results") or []))
    data.setdefault("success_count", sum(1 for r in data.get("results") or [] if isinstance(r, dict) and r.get("ok")))
    data.setdefault("failure_count", max(0, int(data.get("target_count") or 0) - int(data.get("success_count") or 0)))
    return data


def _print_observability_status(cfg, *, config_has_problems: bool = False) -> None:
    """Render the compiler-owned canonical v8 destination plan."""

    from defenseclaw.config import config_path_for_data_dir
    from defenseclaw.observability.v8_status import inspect_v8_operator_status

    ux.section("Observability")
    try:
        status = inspect_v8_operator_status(config_path_for_data_dir(cfg.data_dir))
    except Exception as exc:  # noqa: BLE001 - status remains useful when the sidecar is stopped.
        # The config check above already names the problem and its remedy;
        # the loader's raw diagnostic repeated both (GAP-1995).
        reason = "the config has a problem, listed above" if config_has_problems else str(exc)
        ux.echo("    " + ux._style(f"destination plan unavailable: {reason}", fg="yellow"))
        _print_native_delivery_status(_native_delivery_summary(cfg), configured=_configured_connectors(cfg))
        return

    retention = status.retention_label
    ux.echo(f"    {ux.dim('plan:')} {status.plan_digest[:12]}  {ux.dim('retention:')} {retention}")
    for destination in status.destinations:
        state = ux._style("enabled", fg="green") if destination.enabled else ux._style("disabled", fg="bright_black")
        signals = ",".join(destination.selected_signals) or "none"
        _echo_wrapped(
            f"    {ux.bold(f'{destination.name:<26s}')}"
            f"{ux.dim(f'[{destination.kind}]')} {state}  "
            f"{signals}  {destination.redaction_label}",
            30,
        )
        if destination.endpoint:
            ux.echo(f"      {ux.dim('target:')} {destination.endpoint}")
    _print_native_delivery_status(
        _native_delivery_summary(cfg, audit_db=status.local_path),
        configured=_configured_connectors(cfg),
    )


def _configured_connectors(cfg) -> set[str] | None:
    """Connectors set up now, as doctor scopes its OTLP rows (GAP-2242)."""

    from defenseclaw.commands.cmd_doctor import _otlp_configured_connectors

    return _otlp_configured_connectors(cfg)


def _native_delivery_summary(cfg, *, audit_db: str = ""):
    """Return the shared bounded, path-free native OTLP evidence summary."""

    from defenseclaw.observability.custody_status import (
        gateway_api_addr,
        inspect_connector_custody,
        summarize_native_delivery,
    )

    data_dir = str(getattr(cfg, "data_dir", "") or "")
    database = audit_db
    if not database:
        try:
            from defenseclaw.config import config_path_for_data_dir
            from defenseclaw.observability.v8_status import inspect_v8_operator_status

            database = inspect_v8_operator_status(config_path_for_data_dir(data_dir)).local_path
        except Exception:  # noqa: BLE001 - fall back to the configured audit ledger.
            database = ""
    database = database or str(getattr(cfg, "audit_db", "") or "")
    if not database:
        database = os.path.join(data_dir, "audit.db")
    return summarize_native_delivery(inspect_connector_custody(database, data_dir, api_addr=gateway_api_addr(cfg)))


def _print_native_delivery_status(summary, *, configured: set[str] | None = None) -> None:
    """Render delivery truth separately from collector/runtime health.

    ``configured`` (when known) keeps per-connector rows for connectors set up
    now. Evidence outlives ``setup remove``, so removed connectors fold into
    one "not configured" line, as doctor does (GAP-2242).
    """

    from defenseclaw.observability.custody_status import native_evidence_scope

    scope = native_evidence_scope(summary.observation_window_hours, summary.event_rows_truncated)
    delivery_context = f"native OTLP delivery ({scope}; collector/runtime health does not prove accepted delivery):"
    _echo_wrapped("    " + ux.dim(delivery_context), 6)
    if not summary.connectors:
        reason = f"; {summary.reason.replace('_', ' ')}" if summary.reason else ""
        ux.echo(f"      {ux.dim(f'no evidence ({scope}{reason})')}")
        return
    from defenseclaw.connector_paths import normalize
    from defenseclaw.observability.custody_status import native_delivery_display_rows

    connectors = summary.connectors
    removed: list[str] = []
    if configured is not None:
        connectors = tuple(item for item in connectors if normalize(item.connector) in configured)
        for item in summary.connectors:
            if normalize(item.connector) not in configured and item.connector not in removed:
                removed.append(item.connector)
    import shutil
    import textwrap

    columns = shutil.get_terminal_size((100, 24)).columns
    for label, item in native_delivery_display_rows(connectors):
        name = item.connector + (f" ({label})" if label else "")
        color = "green" if item.state == "accepted" else "yellow"
        if item.state == "no_evidence":
            color = "bright_black"
        # The detail already starts with the state ("accepted native delivery
        # observed ..."), so the state word is the color only, and wrapped
        # lines hang under the detail instead of column 1 (GAP-2549, as the
        # TUI does since GAP-2545).
        indent = " " * (6 + len(name) + 2)
        wrapped = textwrap.wrap(item.detail, max(columns - len(indent), 30)) or [item.detail]
        ux.echo(f"      {ux.bold(name)}  {ux._style(wrapped[0], fg=color)}")
        for rest in wrapped[1:]:
            ux.echo(indent + ux._style(rest, fg=color))
    if removed:
        ux.echo("      " + ux.dim("not configured (telemetry history only, not checked): " + ", ".join(removed)))


def _scanner_overrides_summary(cfg) -> str:
    """Summarize v9 admission actions or Secure Client v8 scanner overrides."""
    try:
        from defenseclaw.enforce import asset_lists
        from defenseclaw.enforce.admission_overrides import (
            admission_action_overrides,
            format_scanner_overrides_summary,
        )

        if asset_lists.is_secure_client(cfg):
            from defenseclaw.enforce.admission import _read_policy_data

            data = _read_policy_data(getattr(cfg, "policy_dir", "") or "")
            if not isinstance(data, dict):
                return ""
            flat: list[tuple[str, str, str, str]] = []
            overrides = data.get("scanner_overrides", {})
            if isinstance(overrides, dict):
                for scanner_type, sevs in overrides.items():
                    if not isinstance(sevs, dict):
                        continue
                    for severity, surface_actions in sevs.items():
                        if not isinstance(surface_actions, dict):
                            continue
                        for surface in ("install", "file", "runtime"):
                            action = surface_actions.get(surface)
                            if action:
                                flat.append((str(scanner_type), str(severity), surface, str(action)))
            return format_scanner_overrides_summary(tuple(flat))
        return format_scanner_overrides_summary(admission_action_overrides(cfg))
    except Exception:  # noqa: BLE001 — the override line is purely informational.
        return ""


def _scanner_status_map(cfg) -> dict[str, str]:
    """Scanner availability as a JSON-friendly map (mirrors the text Scanners
    section): ``installed`` / ``not_found`` / ``built-in``."""
    out: dict[str, str] = {}
    for name, binary in (
        ("skill-scanner", SKILL_SCANNER_BINARY),
        ("mcp-scanner", MCP_SCANNER_BINARY),
        ("codeguard", "built-in"),
    ):
        if binary == "built-in":
            out[name] = "built-in"
        else:
            out[name] = "installed" if resolve_scanner_binary(binary) else "not_found"
    return out


def _connector_roster(cfg, health: dict | None = None) -> list[dict]:
    """Config-derived connector roster (name / friendly / mode / enabled).

    Shares the ``active_connectors()`` + ``effective_mode`` / ``effective_enabled``
    derivation used by the human ``Agents`` section (minus the live /health
    annotations), so ``status --json`` and the text output never disagree. It is
    phantom-safe: ``active_connectors()`` returns ``[]`` on an unconfigured
    install, so the roster is empty rather than a fabricated ``openclaw``.
    """
    try:
        actives = [c for c in (cfg.active_connectors() if hasattr(cfg, "active_connectors") else []) if c]
    except Exception:
        actives = []
    gc = getattr(cfg, "guardrail", None)

    def _mode(name: str) -> str:
        if gc is not None and hasattr(gc, "effective_mode"):
            try:
                return (gc.effective_mode(name) or "").strip()
            except Exception:
                return ""
        return ""

    def _enabled(name: str) -> bool:
        if name != "openclaw" and _guardrail_turned_off(gc):
            return False
        if gc is None or not hasattr(gc, "effective_enabled"):
            return True
        try:
            return bool(gc.effective_enabled(name))
        except Exception:
            return True

    rows: dict[str, dict] = {
        c: {
            "name": c,
            "friendly": _friendly_connector_name(c),
            "mode": _mode(c),
            "fail_mode": _effective_status_fail_mode(cfg, c),
            "enabled": _enabled(c),
            "source": "manual",
        }
        for c in actives
    }
    for name, hc in _fetch_health_connectors(health=health).items():
        source = str(hc.get("source") or "").strip().lower()
        if source != "automatic":
            continue
        rows[name] = {
            "name": name,
            "friendly": _friendly_connector_name(name),
            "mode": _effective_status_mode(cfg, name, source),
            "fail_mode": _effective_status_fail_mode(cfg, name),
            "enabled": True,
            "source": "automatic",
            "state": hc.get("state"),
        }
    state = _application_protection_status(cfg, health=health)
    for row in state.get("active") or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("connector") or "").strip().lower()
        if not name:
            continue
        rows.setdefault(
            name,
            {
                "name": name,
                "friendly": _friendly_connector_name(name),
                "mode": _effective_status_mode(cfg, name, "automatic"),
                "fail_mode": _effective_status_fail_mode(cfg, name),
                "enabled": True,
                "source": "automatic",
            },
        )
    health_map = _fetch_health_connectors(health=health)
    not_started = _connectors_not_started(health)
    removed_agent_reasons = {
        name: reason
        for name, reason in _connectors_refused_by_agent_settings(health).items()
        if name in not_started and reason.startswith("the agent is not installed for this account")
    }
    refused_credentials = _refused_scoped_hook_credentials(cfg, health)
    for name, row in rows.items():
        # The text roster already uses this authenticated runtime state. Keep
        # the JSON projection in agreement, including manual hook connectors.
        if row.get("enabled") and name in health_map and health_map[name].get("state"):
            row["state"] = health_map[name]["state"]
        elif not row.get("enabled"):
            row["state"] = "disabled"
        if name in health_map:
            row["tool_blocks"] = max(0, _safe_int(health_map[name].get("tool_blocks")))
        if row.get("enabled") and _agent_missing(cfg, name, health_map.get(name)):
            # As the text output: not running while doctor fails it (GAP-0513).
            row["state"] = "off"
            row["runtime_detail"] = _agent_missing_detail(name)
        if row.get("enabled") and name in not_started:
            row["state"] = "not running"
            row["runtime_detail"] = removed_agent_reasons.get(name) or _connector_not_started_detail(
                health, name, "claude-code" if name == "claudecode" else name
            )
    if "opencode" in rows and rows["opencode"].get("enabled") and "runtime_detail" not in rows["opencode"]:
        runtime_state, runtime_detail = _opencode_runtime_truth(
            health_map.get("opencode"),
            gateway_started_at=health.get("started_at") if isinstance(health, dict) else "",
            gateway_available=isinstance(health, dict),
        )
        rows["opencode"]["state"] = runtime_state
        rows["opencode"]["runtime_detail"] = runtime_detail
    for name in refused_credentials & rows.keys() & health_map.keys():
        if rows[name].get("enabled"):
            rows[name]["state"] = "degraded"
            rows[name]["runtime_detail"] = _HOOK_CREDENTIAL_REFUSED_DETAIL
    cursor = rows.get("cursor")
    if cursor is not None:
        if cursor.get("enabled") and cursor.get("state") == "running":
            lock_path = Path(str(getattr(cfg, "data_dir", "") or ""), "hook_contract_lock.json")
            try:
                if lock_path.stat().st_size <= 4 << 20:
                    lock = json.loads(lock_path.read_text(encoding="utf-8"))
                    entry = (lock.get("connectors") or {}).get("cursor")
                    if isinstance(entry, dict) and entry.get("contract_id"):
                        version = entry.get("raw_agent_version")
                        if isinstance(version, str) and version.strip():
                            cursor["agent_version"] = version.strip()
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        cursor["priority_conflict_detection"] = {
            "status": "unavailable",
            "conflict_inferred": False,
        }
    return [rows[name] for name in sorted(rows)]


def _status_payload(app) -> dict:
    """Build the machine-readable status document for ``status --json`` (SU-13).

    Config + audit-DB data forms the reliable baseline for automation. Live
    sidecar state is accepted only from an authenticated ``/status`` response
    whose runtime data directory matches the resolved configuration.
    SU-05: audit-DB read failures surface as ``enforcement``/``activity`` =
    ``null`` plus an ``audit_db_error`` field, never a silent drop.
    """
    cfg = app.cfg
    payload: dict = {
        "environment": cfg.environment,
        "deployment_mode": getattr(cfg, "deployment_mode", ""),
    }
    profile = _enterprise_profile(cfg)
    if profile == _STANDALONE_ENTERPRISE_PROFILE:
        payload["enterprise_profile"] = profile
    payload.update(
        {
            "data_dir": cfg.data_dir,
            "config": str(config_path()),
            "audit_db": cfg.audit_db,
            "scope": _connector_scope_text(cfg),
            "sandbox": {
                "available": False,
                "enabled": _sandboxes_enabled(cfg),
            },
            "scanners": _scanner_status_map(cfg),
        }
    )
    from defenseclaw.removed_connectors import leftovers

    workspace = cfg.connector_workspace_dir() if hasattr(cfg, "connector_workspace_dir") else ""
    if left := [item.as_json() for item in leftovers(str(cfg.data_dir or ""), workspace=workspace)]:
        # until 1.1: what the OpenHands/OmniGent teardown could not remove.
        payload["removed_connector_cleanup"] = left

    if app.store:
        try:
            counts = app.store.get_counts(alert_count_seconds=_ALERT_COUNT_SECONDS, cfg=app.cfg)
        except Exception as exc:  # noqa: BLE001 — surface, don't hide (SU-05)
            payload["enforcement"] = None
            payload["activity"] = None
            payload["audit_db_error"] = str(exc)
        else:
            payload["enforcement"] = {
                "blocked_skills": counts.blocked_skills,
                "allowed_skills": counts.allowed_skills,
                "blocked_mcps": counts.blocked_mcps,
                "allowed_mcps": counts.allowed_mcps,
            }
            payload["activity"] = {
                "total_scans": counts.total_scans,
                "active_alerts": counts.alerts,
                "unread_calls": counts.unread_calls,
            }
    else:
        payload["enforcement"] = None
        payload["activity"] = None
        if app.audit_db_error:
            payload["audit_db_error"] = app.audit_db_error

    config_invalid = bool(getattr(app, "config_problems", None))
    skip_live_health = config_invalid and profile != "secure_client"
    health = None
    client = None
    live_pid = 0
    if not skip_live_health:
        from defenseclaw.gateway import OrchestratorClient, gateway_api_client_host

        bind = gateway_api_client_host(cfg)
        try:
            client = OrchestratorClient(
                host=bind,
                port=cfg.gateway.api_port,
                token=cfg.gateway.resolved_token(),
            )
            health = _fetch_runtime_bound_health(client, cfg)
        except Exception:
            health = None
    if skip_live_health:
        payload["sidecar"] = {"running": None, "reason": "not checked while config.yaml is invalid"}
    elif health is not None:
        payload["sidecar"] = {"running": True}
    else:
        from defenseclaw.commands.cmd_doctor import (
            _foreground_gateway_status_owner,
            _foreign_gateway_port_holder,
        )

        try:
            holder = _foreign_gateway_port_holder(cfg, status_only=True)
        except Exception:  # noqa: BLE001 - a failed probe cannot prove the gateway stopped
            payload["sidecar"] = {"running": None, "reason": "API listener inspection failed"}
            # As the human view (hung_pid): a live PID still means a running gateway.
            live_pid = _live_gateway_pid(cfg)
        else:
            pid = live_pid = 0 if holder else _live_gateway_pid(cfg)
            try:
                foreground = _foreground_gateway_status_owner(cfg) if not holder and not pid else None
            except Exception:  # noqa: BLE001 - failed ownership proof is unverified
                foreground = None
            if holder:
                from defenseclaw.commands.cmd_doctor import ROOT_GATEWAY_REASON, _root_gateway_remedy

                reason = (
                    ROOT_GATEWAY_REASON + " " + _root_gateway_remedy(cfg) if holder == ROOT_GATEWAY_REASON else
                    f"port {cfg.gateway.api_port} is held by {holder}; this gateway's state is unconfirmed"
                )
                payload["sidecar"] = {"running": None, "reason": reason}
            elif pid:
                reason = (
                    _status_refused_detail(cfg, client, OrchestratorClient(host=bind, port=cfg.gateway.api_port))
                    or f"PID file names a live process ({pid}), but authenticated gateway status is unreadable"
                )
                payload["sidecar"] = {"running": None, "reason": reason}
            elif foreground is not None:
                live_pid = foreground.pid
                payload["sidecar"] = {
                    "running": None,
                    "reason": (
                        f"foreground gateway (PID {foreground.pid}) owns the listener; "
                        "public health unavailable; live state unverified"
                    ),
                }
            else:
                running, reason = _sidecar_listener_state(cfg.gateway.api_port, bind)
                payload["sidecar"] = {"running": running, "reason": reason}
    if health is not None:
        payload["tool_blocks"] = sum(
            max(0, _safe_int(connector.get("tool_blocks")))
            for connector in _fetch_health_connectors(health=health).values()
        )
        if failure := _gateway_audit_write_failure(health):
            payload["audit_write_failure"] = failure
        from defenseclaw.observability.v8_status import retention_cap_warning_from_gateway

        if warning := retention_cap_warning_from_gateway(health):
            payload["audit_store_cap_warning"] = warning
    if (policy := _policy_status(health)) is not None:
        payload["policy"] = policy
    if (capacity := _hook_capacity_status(health)) is not None:
        payload["hook_capacity"] = capacity
    if (records := _host_records_status(health)) is not None:
        payload["host_records"] = records
    payload["connectors"] = _connector_roster(cfg, health=health)
    if any(row.get("name") == "openclaw" and row.get("enabled") for row in payload["connectors"]):
        from defenseclaw.openclaw_plugin_config import configured_openclaw_plugin_config_issue

        if issue := configured_openclaw_plugin_config_issue(cfg):
            payload["openclaw_plugin_config_issue"] = issue
    if (
        not skip_live_health
        and (cowork_row := _cowork_status(cfg, health, gateway_running=health is not None or bool(live_pid)))
        is not None
    ):
        payload["cowork"] = cowork_row.as_dict()
    payload["application_protection"] = _application_protection_status(cfg, health=health)
    payload["semantic_routing"] = _semantic_routing_status(cfg, health=health)
    payload["semantic_routing"]["route_only"] = _route_only_status(cfg, health)
    payload["hook_guardian"] = _hook_guardian_status(cfg)
    payload["fleet"] = _fleet_health_payload(cfg, _fleet_status_client(client, health))
    payload["native_otlp_delivery"] = _native_delivery_summary(cfg).as_json()

    return payload


def _fleet_enabled(cfg) -> bool:
    # Identity check, as _sandboxes_enabled: a stand-in config is not "on".
    return getattr(getattr(cfg, "fleet", None), "enabled", False) is True


def _fetch_fleet_health(cfg, client) -> dict | None:
    """GET /api/v1/fleet/health from the gateway; None when unavailable.

    Only a Fleet-enabled config asks: with Fleet off the route does not
    exist, and a Fleet token sent in place of the gateway token made every
    status call log an api-auth-failure row (DAMAGE-678 A7).
    """
    if client is None or not _fleet_enabled(cfg):
        return None
    import os

    try:
        # The Fleet bearer token, not the gateway token. Loading the config
        # already merged the data dir's .env into the environment.
        token_env = getattr(cfg.fleet, "api_token_env", "") or "DCLAW_FLEET_API_TOKEN"
        fleet_token = os.environ.get(token_env, "").strip()
        headers = {}
        if fleet_token:
            headers["Authorization"] = f"Bearer {fleet_token}"

        resp = client._session.get(
            f"{client.base_url}/api/v1/fleet/health",
            timeout=client.timeout,
            allow_redirects=False,
            headers=headers,
        )
        if resp.status_code in (404, 503):
            return None
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            return None
        # The fleet health endpoint returns {"fleet": {...}, "cache_hits": ..., ...}.
        # Extract the nested "fleet" object which contains online/offline/total_devices.
        return data.get("fleet") if "fleet" in data else data
    except Exception:  # noqa: BLE001 - status is observational; fleet is optional
        return None


def _safe_int(val, default=0):
    """Convert a value to int, returning *default* on failure."""
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _print_fleet_health(cfg, client) -> None:
    """Render a Fleet row when Fleet is enabled; nothing otherwise."""
    if not _fleet_enabled(cfg):
        return
    if client is None:
        _status_row("Fleet", ux.dim("unavailable without authenticated gateway status"))
        return
    data = _fetch_fleet_health(cfg, client)
    if data is None:
        _status_row("Fleet", ux.dim("not configured"))
        return
    online = _safe_int(data.get("online", 0))
    offline = _safe_int(data.get("offline", 0))
    total = _safe_int(data.get("total_devices", online + offline))
    if total == 0:
        _status_row("Fleet", ux.dim("no devices registered"))
        return
    online_text = ux._style(f"{online} devices online", fg="green") if online else ux.dim("0 devices online")
    offline_text = ux._style(f"{offline} offline", fg="yellow") if offline else ux.dim("0 offline")
    _status_row("Fleet", f"{online_text}, {offline_text}")


def _fleet_health_payload(cfg, client) -> dict:
    """Fleet health as a JSON-friendly dict for ``status --json``."""
    data = _fetch_fleet_health(cfg, client)
    if data is None:
        return {"available": False}
    return {
        "available": True,
        "total_devices": _safe_int(data.get("total_devices", 0)),
        "online": _safe_int(data.get("online", 0)),
        "offline": _safe_int(data.get("offline", 0)),
        "degraded": _safe_int(data.get("degraded", 0)),
        "lockdown": _safe_int(data.get("lockdown", 0)),
    }


def _sandboxes_enabled(cfg) -> bool:
    # Identity check, as doctor's: a stand-in config must not read as on.
    return getattr(getattr(cfg, "sandbox", None), "enabled", False) is True


def _host_is_windows() -> bool:
    from defenseclaw.platform_support import host_os

    return host_os() == "windows"
