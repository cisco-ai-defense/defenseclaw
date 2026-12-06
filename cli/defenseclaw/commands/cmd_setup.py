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

"""defenseclaw setup — Configure DefenseClaw settings and integrations.

Mirrors internal/cli/setup.go.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import copy
import hashlib
import json as _json
import ntpath
import os
import queue
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import cmp_to_key
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import click

# Tasteful TTY-aware color helpers. Imported as a module rather than
# pulled name-by-name so the wizard call sites read like
# ``ux.section("Hook fail mode")`` and the source of the color
# convention is obvious to anybody auditing this file.
from defenseclaw import (
    agent_config_notice,
    codex_toml,
    connector_paths,
    envvars,
    openclaw_presence,
    platform_support,
    removed_connectors,
    terminal_checkbox,
    ux,
)
from defenseclaw.audit_actions import (
    ACTION_SETUP_GATEWAY,
    ACTION_SETUP_GUARDRAIL,
    ACTION_SETUP_HOOK_CONNECTOR,
    ACTION_SETUP_MCP_SCANNER,
    ACTION_SETUP_NOTIFICATIONS_SET,
    ACTION_SETUP_NOTIFICATIONS_TOGGLE,
    ACTION_SETUP_ROUTING,
    ACTION_SETUP_SKILL_SCANNER,
    ACTION_SETUP_SPLUNK,
)
from defenseclaw.bundle_refresh import (
    SPLUNK_COMPOSE_PROJECT,
    RefreshResult,
    is_compose_project_running,
    refresh_splunk_bridge,
)
from defenseclaw.cause_text import single_line
from defenseclaw.commands.redaction_status import print_redaction_status_hint
from defenseclaw.config import (
    CONFIG_PATH_ENV,
    DEFENSECLAW_LLM_KEY_ENV,
    HILTConfig,
    PerConnectorGuardrailConfig,
    config_path_for_data_dir,
    enable_all_runtime_planes,
    enable_user_runtime_planes,
    gateway_home_for_data_dir,
    gateway_pid_path,
    locked_config_yaml,
    locked_file_update,
    outage_block_hint,
    saved_hook_fail_mode_scope,
)
from defenseclaw.config import (
    load as load_config,
)
from defenseclaw.connector_contracts import (
    HOOK_CONTRACTS,
    KIRO_CLI_HOOK_FLOOR,
    OPENCLAW_APPROVAL_SURFACES,
    OPENCLAW_BEDROCK_PLUGIN_PACKAGE,
    OPENCLAW_PLUGIN_APPROVALS_SINCE,
    PROXY_CONNECTORS,
    STATUS_KNOWN,
    STATUS_NOT_GATED,
    STATUS_UNKNOWN,
    STATUS_UNVERSIONED,
    assess_kiro_signal,
    compare_agent_versions,
    connector_lock_contract_invariant,
    known_broken_entry,
    normalize_agent_version,
    normalize_connector,
    openclaw_bedrock_plugin_missing,
    openclaw_lacks_plugin_approvals,
    openclaw_needs_interception_advisory,
    openclaw_tui_shows_approvals,
    opencode_requires_v2_upgrade,
    resolve_connector_contract,
    stable_agent_version,
)
from defenseclaw.context import SETUP_RESTART_HANDLED_META_KEY, SETUP_SECRET_CHANGED_META_KEY, AppContext, pass_ctx
from defenseclaw.doctor_health import VersionRange, supported_range_text, version_range_label
from defenseclaw.file_permissions import (
    MAX_DOTENV_BYTES,
    UnsafePathError,
    atomic_write_private_bytes,
    darwin_acl_confidentiality_error,
    darwin_acl_write_error,
    delete_file_durable,
    dotenv_key_is_valid,
    dotenv_line_ending,
    open_regular_file_no_follow,
    read_regular_file_no_follow,
    reject_reparse_path,
    root_owned_private_regular_file,
    serialize_dotenv,
    trusted_runtime_owner,
    windows_acl_custody_confidentiality_error,
    windows_acl_custody_write_error,
    windows_acl_write_error,
    windows_untrusted_writer_sid,
)
from defenseclaw.inventory import agent_discovery
from defenseclaw.logger import (
    CanonicalObservabilityError,
    CanonicalObservabilityUnavailableError,
    keep_running_gateway_token,
)
from defenseclaw.notification_capabilities import desktop_notification_capability
from defenseclaw.paths import bundled_splunk_bridge_dir, splunk_bridge_bin
from defenseclaw.pinned_exec import pinned_executable, run_pinned_executable
from defenseclaw.platform_support import (
    LOCAL_SHELL_STACKS_UNSUPPORTED_REASON,
    local_shell_stacks_supported,
)
from defenseclaw.safety import DotenvValueError, reject_symlink, sanitize_dotenv_value
from defenseclaw.sandbox_images import verified_harness_contract
from defenseclaw.scanner import settings as scanner_settings

_supports_terminal_redraw = terminal_checkbox.supports_terminal_redraw
_checkbox_key_name = terminal_checkbox.checkbox_key_name
_render_checkbox_menu = terminal_checkbox.render_checkbox_menu

# --workspace help (GAP-2471): setup without the flag keeps a claw.workspace_dir
# pin that is a folder (GAP-0201), so the default is the pin when one is set.
_WORKSPACE_OPTION_HELP = (
    "Opt into workspace-scoped config for this setup. Defaults to the claw.workspace_dir "
    "pin when one is set (it must be a folder), else global/user config. "
    '--workspace "" selects global/user config.'
)

# GAP-2474: setup antigravity refuses --workspace (DefenseClaw owns only the
# global hooks file), so its help names the refusal instead of the pin text.
_ANTIGRAVITY_WORKSPACE_OPTION_HELP = (
    "Not supported for Antigravity: setup antigravity refuses --workspace, because "
    "DefenseClaw owns only the global ~/.gemini/config/hooks.json."
)

# Key used to stash the pre-invocation config.yaml mtime in the Click
# context so the post-invocation hook can tell whether a `setup`
# subcommand actually mutated config on disk. Using ``ctx.meta``
# (Click's per-context scratchpad) keeps this out of the shared
# ``AppContext`` object so unrelated command modules don't accidentally
# collide with it.
_SETUP_CFG_MTIME_KEY = "defenseclaw._setup_config_mtime_before"
# The config.yaml bytes before the subcommand ran: the result callback diffs
# them to see whether a change reaches a key the gateway reads once at start.
_SETUP_CFG_BYTES_KEY = "defenseclaw._setup_config_bytes_before"

# Set by :func:`_restart_defense_gateway` when a subcommand has
# already restarted the sidecar explicitly (e.g.
# ``setup guardrail --restart``); the auto-restart result callback
# below honors this flag and becomes a no-op to avoid a double bounce.
_SETUP_RESTART_HANDLED_KEY = SETUP_RESTART_HANDLED_META_KEY
# Set only by the bare connector batch after it has staged every selected
# target. The result callback consumes this exact roster to make that batch's
# default restart a synchronous readiness gate, without changing restart
# policy for unrelated setup subcommands that merely share the same config.
_SETUP_BATCH_READINESS_KEY = "defenseclaw._setup_batch_readiness_connectors"
# The connectors this batch configured; the rest of the readiness roster are peers.
_SETUP_BATCH_REQUIRED_KEY = "defenseclaw._setup_batch_required_connectors"
# Peers this setup run skipped because their executable did not verify.
_SETUP_UNVERIFIED_PEERS_KEY = "defenseclaw._setup_unverified_peers"
# Peers the restarted gateway refused in this setup run. They stay configured
# but are not guarded until setup runs for them again (GAP-2013).
_SETUP_RUNTIME_SKIPPED_PEERS_KEY = "defenseclaw._setup_runtime_skipped_peers"
_SETUP_BATCH_ROLLBACK_KEY = "defenseclaw._setup_batch_rollback_snapshot"
# Active connectors a bare `setup -c ...` batch drops because -c names the
# exact roster. A failed restart names them and the add-one command (GAP-2615).
_SETUP_BATCH_REMOVED_KEY = "defenseclaw._setup_batch_removed_connectors"
# Deferred per-connector audit records for a restarting bare batch. The result
# callback emits these only after the gateway is healthy, so a fresh quickstart
# can retain fail-closed canonical admission without trying to audit through a
# sidecar that ``init --no-start-gateway`` deliberately left stopped.
_SETUP_BATCH_AUDIT_KEY = "defenseclaw._setup_batch_audits"
# A loaded Windows host (Defender at 50-100 % CPU) took minutes to admit
# each connector after a restart, so the 60 s no-progress budget failed a
# gateway that was still converging and the rollback then raced it
# (GAP-1206).
_CONNECTOR_RUNTIME_READY_TIMEOUT_SECONDS = 180.0 if os.name == "nt" else 60.0
_CONNECTOR_RUNTIME_READY_ABSOLUTE_CAP_SECONDS = 900.0 if os.name == "nt" else 300.0
# How long Setup waits for a running OpenCode to report that it loaded the
# managed plugin before it accepts the plugin as current but not yet loaded.
_OPENCODE_LOAD_HEARTBEAT_GRACE_SECONDS = 10.0


@dataclass(frozen=True)
class _ConnectorRuntimeReadiness:
    ready: bool
    connector: str = ""
    invariant: str = ""
    detail: str = ""
    # Peers the restarted gateway refused and setup skipped (GAP-1710).
    skipped: frozenset[str] = frozenset()

    def __bool__(self) -> bool:
        return self.ready


_GATEWAY_API_READY_TIMEOUT_SECONDS = 45.0
# `defenseclaw-gateway start|restart` prints this when its readiness deadline
# passed but the new gateway is still alive and was kept (GAP-2022).
_GATEWAY_LEFT_STARTING_MARKER = "is still starting and was left running"
# The restart error for a gateway that was still starting and was kept
# (GAP-2080); setup's rollback reports that cause, not "could not apply" (GAP-2105).
_GATEWAY_KEPT_STARTING_TEXT = "the gateway is still starting and was kept running"
# Set when the last _restart_defense_gateway failed only because the gateway
# was still starting and was kept (GAP-2080); read once by the caller.
_gateway_left_starting = False


def _take_gateway_left_starting() -> bool:
    """Whether the last restart left a still-starting gateway running; clears it."""
    global _gateway_left_starting
    left, _gateway_left_starting = _gateway_left_starting, False
    return left


# Set when the last restart's connector readiness failed because the Windows
# hook launcher is missing (GAP-0378): neither the new nor the restored
# configuration can pass readiness until the installer puts it back, so the
# restart error and the rollback report name the installer (GAP-0549).
_gateway_launcher_missing = False
# The restart error for that case; the rollback recognises it by this text.
_LAUNCHER_MISSING_RESTART_TEXT = "The DefenseClaw hook launcher (defenseclaw-hook.exe) is missing"


def _note_gateway_launcher_missing() -> None:
    global _gateway_launcher_missing
    _gateway_launcher_missing = True


def _take_gateway_launcher_missing() -> bool:
    """Whether the last readiness failure was a missing hook launcher; clears it."""
    global _gateway_launcher_missing
    missing, _gateway_launcher_missing = _gateway_launcher_missing, False
    return missing
_GATEWAY_PID_GENERATION_MAX_BYTES = 16 * 1024
_DEFENSE_GATEWAY_LIFECYCLE_TIMEOUT_SECONDS = 60
# `defenseclaw-gateway start|restart` stops the old gateway (up to 10 s), waits
# for the port (up to 10 s), then waits for READY itself (600 s on Windows,
# 60 s elsewhere) and only then starts the watchdog. Killing it earlier left a
# slow Windows start without its watchdog and raced the setup rollback against
# a gateway that was still coming up (GAP-1206, GAP-1396, GAP-1659). Elsewhere
# setup progress can extend the 60 s wait to 180 s; 30 s stopped a first start
# that was still migrating a 2 GB 0.x audit database (GAP-1909). The launcher
# now applies such a one-time audit upgrade itself before that wait starts, so
# both bounds also allow for it.
_GATEWAY_AUDIT_UPGRADE_ALLOWANCE_SECONDS = 600
_DEFENSE_GATEWAY_LAUNCHER_TIMEOUT_SECONDS_WINDOWS = 660 + _GATEWAY_AUDIT_UPGRADE_ALLOWANCE_SECONDS
_DEFENSE_GATEWAY_LAUNCHER_TIMEOUT_SECONDS_POSIX = 220 + _GATEWAY_AUDIT_UPGRADE_ALLOWANCE_SECONDS
_DEFENSE_GATEWAY_LAUNCHER_TIMEOUT_SECONDS = (
    _DEFENSE_GATEWAY_LAUNCHER_TIMEOUT_SECONDS_WINDOWS
    if os.name == "nt"
    else _DEFENSE_GATEWAY_LAUNCHER_TIMEOUT_SECONDS_POSIX
)
_DEFENSE_GATEWAY_STATUS_TIMEOUT_SECONDS = 10
_DEFENSE_GATEWAY_STOP_TIMEOUT_SECONDS = 15
_TOKEN_ROTATION_LIFECYCLE_TIMEOUT_SECONDS = 120
_TOKEN_ROTATION_TRANSACTION_FLAG = "--rotation-transaction"
_TOKEN_ROTATION_CLEANUP_FLAG = "--rotation-cleanup"
_TOKEN_ROTATION_CONNECTOR_STATE_FLAG = "--rotation-connector-state"
_TOKEN_ROTATION_MAX_HOOK_DIRECTORY_ENTRIES = 4096
_TOKEN_ROTATION_MAX_HOOK_SIDECARS = 128
_TOKEN_ROTATION_MAX_HOOK_SCOPE_LENGTH = 128
# ``locked_file_update`` appends ``.lock``. Keep this base name byte-for-byte
# aligned with ``hookAPITokenPublishLockBaseName`` in the Go connector so CLI
# rotation and managed-enterprise publication share one cross-process boundary.
_TOKEN_ROTATION_HOOK_PUBLISH_LOCK_BASE_NAME = ".hook-api-token-publish"
_GATEWAY_TOKEN_ENV = "DEFENSECLAW_GATEWAY_TOKEN"
_OPENCLAW_GATEWAY_TOKEN_ENV = "OPENCLAW_GATEWAY_TOKEN"
_DEFENSECLAW_HOME_ENV = "DEFENSECLAW_HOME"
_DEFENSECLAW_DATA_DIR_ENV = "DEFENSECLAW_DATA_DIR"
_TOKEN_ROTATION_CHILD_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    # The native launcher replaces these selectors with installer-recorded
    # connector homes; preserve that binding across every rotation child.
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "COPILOT_HOME",
    "DEFENSECLAW_CURSOR_CONFIG_HOME",
    "OPENCODE_CONFIG_DIR",
    "HERMES_HOME",
    # Connector setup may require an operator-approved user-owned runtime
    # prefix. Preserve that explicit trust decision across the A/B lifecycle.
    # On POSIX, current-user-owned 0700 prefixes/executables are trusted (a
    # same-user attacker is outside this boundary); unsafe modes are rejected.
    # Windows paths must pass the equivalent ACL write-access checks.
    "DEFENSECLAW_TRUSTED_BIN_PREFIXES",
)
_NATIVE_SPLUNK_CONFIG_SNAPSHOT_ATTR = "_native_splunk_config_snapshot"
_NATIVE_SPLUNK_DOTENV_SNAPSHOT_ATTR = "_native_splunk_dotenv_snapshot"


@dataclass(frozen=True)
class _GatewayRuntimeGeneration:
    """Pre-lifecycle evidence used to reject the retiring gateway."""

    pid_marker: bytes | None
    started_at: str | None
    replacement_not_before: float


_SETUP_CHILD_ARGS_KEY = "defenseclaw.setup.child_args"
_SETUP_OFFLINE_NOTED_KEY = "defenseclaw.setup.offline_noted"
_SETUP_OFFLINE_AUDIT_NOTE_KEY = "defenseclaw.setup.offline_audit_note"
#: Set once the run has told the user to start a stopped gateway, so the audit note
#: and the closing line do not give a second, differently worded next step (GAP-0204).
_SETUP_START_HINT_KEY = "defenseclaw.setup.start_hint"


def _log_setup_action(
    app: AppContext,
    action: str,
    details: str,
    *,
    allow_offline: bool,
    offline_note: str = "",
    change: tuple[str, str] | None = None,
) -> None:
    """Audit a setup mutation without breaking explicit offline staging.

    ``change`` (``operation, key=value details``) also records an operator
    Activity mutation: its target survives redaction profile ``strict``,
    which drops the setup row's details (GAP-2192).

    Canonical admission and server responses remain fail-closed.  The only
    exception is a setup command that explicitly selected an offline staging
    option such as ``--no-restart`` or ``--no-verify`` while the gateway
    runtime is absent or unreachable; those modes stage configuration for the
    next gateway start.
    """

    if not app.logger:
        return
    try:
        app.logger.log_action(action, "config", details)
        if change is not None:
            app.logger.log_config_change(*change)
    except CanonicalObservabilityUnavailableError as exc:
        if not allow_offline:
            # Stay fail-closed, but say so plainly instead of a traceback: the
            # change is already saved, only its audit event is missing.
            raise click.ClickException(
                "The change was saved, but the gateway isn't running, so its setup audit event "
                "couldn't be recorded. Start defenseclaw-gateway and run the command again, or use "
                "the command's offline option (--no-restart or --no-verify, where it has one) to "
                "stage the change for the next gateway start."
            ) from exc
        current = click.get_current_context(silent=True)
        if offline_note:
            note = offline_note
        elif current is not None and current.meta.get(_SETUP_START_HINT_KEY):
            note = "  ⚠ Change saved, but the gateway isn't running, so the setup audit event was not recorded."
        else:
            note = (
                "  ⚠ Change saved, but the gateway isn't running, so the setup audit event was not "
                "recorded. Start it with 'defenseclaw-gateway start' before the next change."
            )
        # A multi-connector run audits once per connector; say it once (GAP-1951).
        if current is not None and current.meta.get(_SETUP_OFFLINE_AUDIT_NOTE_KEY) == note:
            return
        click.echo(note, err=True)
        if current is not None:
            current.meta[_SETUP_OFFLINE_AUDIT_NOTE_KEY] = note
        # A note that already says how to start the gateway must not be
        # repeated in other words by the setup result callback (GAP-1369).
        if current is not None and "defenseclaw-gateway start" in note:
            current.meta[_SETUP_OFFLINE_NOTED_KEY] = True
    except CanonicalObservabilityError as exc:
        # Still fail-closed, without a traceback: for example another
        # account's gateway on this port refuses this account's token.
        raise click.ClickException(
            f"The change was saved, but the gateway did not accept its setup audit event ({exc.__cause__ or exc}). "
            "Check with 'defenseclaw doctor' that the gateway on this port is this account's, "
            "then run the command again."
        ) from exc


class _SetupGroup(click.Group):
    """``setup`` with hidden aliases for connector ids.

    init, status and ``--connector`` name Claude Code ``claudecode``, so
    ``defenseclaw setup claudecode`` runs ``setup claude-code`` instead of
    failing with "No such command" (GAP-1356).
    """

    _ALIASES = {"claudecode": "claude-code"}

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        return super().get_command(ctx, self._ALIASES.get(cmd_name, cmd_name))

    def resolve_command(self, ctx: click.Context, args: list[str]):
        name, command, rest = super().resolve_command(ctx, args)
        # click clears ctx.args before this group's callback runs; keep the child's own
        # arguments (its subcommand verb) for the callback's pre-checks (GAP-0219).
        ctx.meta[_SETUP_CHILD_ARGS_KEY] = list(rest)
        return (command.name if command is not None else name), command, rest


def _config_yaml_path_from_ctx(ctx: click.Context) -> str | None:
    """Return the active config path when the AppContext is loaded.

    Some setup subcommands (notably ``setup migrate-llm``) are invoked
    before :func:`defenseclaw.main.cli` populates ``app.cfg``; in that
    case the mtime-snapshot hook silently skips and the result callback
    will also skip the restart. That's fine — those commands manage
    their own restart prompts.
    """
    app = ctx.find_object(AppContext)
    if app is None or app.cfg is None:
        return None
    data_dir = getattr(app.cfg, "data_dir", None)
    if not data_dir:
        return None
    return str(config_path_for_data_dir(data_dir))


def _safe_mtime(path: str | None) -> float | None:
    if not path:
        return None
    try:
        return os.stat(path).st_mtime
    except (OSError, ValueError):
        return None


def _read_config_bytes(path: str | None) -> bytes | None:
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            return handle.read(4 * 1024 * 1024)
    except (OSError, ValueError):
        return None


def _only_hot_config_changes(ctx: click.Context, cfg_path: str | None) -> bool:
    """Whether the subcommand changed only keys the running gateway applies
    from its next config generation. Any doubt (no snapshot, unreadable or
    unparsable YAML) reads as a restart-required change."""
    from defenseclaw import config_writer

    before = ctx.meta.get(_SETUP_CFG_BYTES_KEY)
    after = _read_config_bytes(cfg_path)
    if before is None or after is None:
        return False
    try:
        return not config_writer.restart_required(config_writer.diff_documents(before, after))
    except Exception:  # noqa: BLE001 - an unreadable document is not provably hot.
        return False


def _echo_saved_without_restart(*, plural: bool = False) -> None:
    """Closing line of a connector setup run with ``--no-restart`` (GAP-0199).

    A running gateway applies a hot key (a rule pack, a mode) from its next
    config generation on its own; anything else waits for a restart. A stopped
    gateway needs a start, not a restart: that is the one next step (GAP-0204).
    """
    ctx = click.get_current_context(silent=True)
    app = ctx.find_object(AppContext) if ctx is not None else None
    known = ctx is not None and app is not None and app.cfg is not None
    running = known and _is_pid_alive(gateway_pid_path(app.cfg.data_dir))
    noun = "connectors" if plural else "connector"
    if running and _only_hot_config_changes(ctx, _config_yaml_path_from_ctx(ctx)):
        ux.echo("  ℹ Saved. The running gateway applies it on its own, without a restart.")
        return
    if known and not running:
        ux.echo(
            f"  ℹ Saved. It takes effect once the gateway starts and confirms the {noun} (defenseclaw-gateway start)."
        )
        ctx.meta[_SETUP_START_HINT_KEY] = True
        ctx.meta[_SETUP_OFFLINE_NOTED_KEY] = True
        return
    ux.echo(
        f"  ℹ Saved. It takes effect once the gateway restarts and confirms the {noun} (defenseclaw-gateway restart)."
    )


@click.group(cls=_SetupGroup, invoke_without_command=True)
@click.option(
    "--connector",
    "-c",
    "batch_connectors",
    multiple=True,
    help=(
        "(no subcommand) Add or update this hook connector. Repeatable: "
        "`-c hermes -c codex`. Connectors you do not name keep their "
        "configuration and stay on the roster."
    ),
)
@click.option(
    "--detected",
    "batch_detected",
    is_flag=True,
    help="(no subcommand) Add every locally-detected hook connector; the others on the roster stay.",
)
@click.option(
    "--add-detected",
    "batch_add_detected",
    is_flag=True,
    help=(
        "(no subcommand) Add newly detected hook connectors without removing or "
        "changing existing connectors. New connectors use --mode."
    ),
)
@click.option(
    "--all",
    "batch_all",
    is_flag=True,
    help="(no subcommand) Add every supported hook connector; the others on the roster stay.",
)
@click.option(
    "--mode",
    "batch_mode",
    type=click.Choice(["observe", "action"], case_sensitive=False),
    default="observe",
    show_default=True,
    help="(no subcommand) Enforcement mode for the batch-selected connectors.",
)
@click.option(
    "--restart/--no-restart",
    "batch_restart",
    default=True,
    show_default=True,
    help="(no subcommand) Restart defenseclaw-gateway after a batch/picker setup.",
)
@click.option(
    "--yes",
    "-y",
    "batch_yes",
    is_flag=True,
    help="(no subcommand) Skip batch mode/judge prompts (use defaults).",
)
@click.pass_context
def setup(
    ctx: click.Context,
    batch_connectors: tuple[str, ...],
    batch_detected: bool,
    batch_add_detected: bool,
    batch_all: bool,
    batch_mode: str,
    batch_restart: bool,
    batch_yes: bool,
) -> None:
    """Configure DefenseClaw components.

    Run 'defenseclaw setup <connector>' to add an agent connector, or one of
    the subcommands below for guardrails, observability, keys and more.

    \b
    Multi-connector:
      One gateway enforces several agent-native connectors (codex, claudecode,
      hermes, antigravity and others), listed under
      guardrail.connectors.
        Add one:       defenseclaw setup <connector>  (choose Add when asked)
        Remove one:    defenseclaw setup remove <name>
        Scope policy:  defenseclaw guardrail ... --connector <name>
        See them all:  defenseclaw status, defenseclaw guardrail status
      OpenClaw and ZeptoClaw use the proxy path, so they can't be added this way.

    \b
    With no subcommand:
      'defenseclaw setup' opens a connector picker (detected connectors are
      pre-checked), then asks for the mode and an optional judge connector.
      For scripts, pick connectors with -c/--connector (repeatable),
      --detected or --all, for example:
        defenseclaw setup -c hermes -c codex --mode action
      These flags add the named connectors, or update them if they are
      already set up, and leave every other connector on the roster and its
      settings as they are. The output lists what was set up and what was
      kept. Only the interactive picker sets the exact roster: unchecked
      connectors are removed. Use `defenseclaw setup remove <name>` to remove
      one from a script.
      Use --add-detected --yes to add newly installed connectors in observe
      mode without changing the existing connectors or their modes.
    """
    app = ctx.find_object(AppContext)
    if (
        app is not None
        and app.preinit_setup_bootstrap
        and ctx.invoked_subcommand != "trusted-paths"
    ):
        _exit_not_initialized(ctx)

    if (
        ctx.invoked_subcommand != "trusted-paths"
        and app is not None
        and app.setup_runtime_deferred
    ):
        _initialize_setup_runtime(app, ctx)
        app.setup_runtime_deferred = False

    # Snapshot config.yaml's mtime before the subcommand runs. The
    # result callback below (``_auto_restart_sidecar_after_setup``)
    # compares this to the post-invocation mtime and only restarts the
    # sidecar when the file actually changed — so read-only subcommands
    # like ``setup llm --show`` don't bounce a running gateway.
    ctx.meta[_SETUP_CFG_MTIME_KEY] = _safe_mtime(_config_yaml_path_from_ctx(ctx))
    ctx.meta[_SETUP_CFG_BYTES_KEY] = _read_config_bytes(_config_yaml_path_from_ctx(ctx))

    if ctx.invoked_subcommand is not None:
        # A subcommand (setup codex, setup guardrail, …) will run; the
        # group-level batch flags only apply to the bare `setup` form.
        if batch_connectors or batch_detected or batch_add_detected or batch_all:
            ux.echo(
                "  ⚠ --connector/--detected/--add-detected/--all are ignored when a setup "
                "subcommand is given; use them with bare `defenseclaw setup`.",
                err=True,
            )
        return

    # SU-11: bare `defenseclaw setup` is repurposed (Hybrid C) from "print
    # help" to an interactive multi-connector picker (+ scripting flags).
    _dispatch_bare_setup(
        ctx,
        app,
        connectors=list(batch_connectors),
        detected=batch_detected,
        add_detected=batch_add_detected,
        all_connectors=batch_all,
        mode=batch_mode,
        restart=batch_restart,
        yes=batch_yes,
    )


_WEBHOOK_URL_ISSUE = re.compile(r"^(?:line \d+: )?webhooks\[\d+\]\.url: ")


def _webhook_url_cleanup(ctx: click.Context, result: Any) -> bool:
    """Whether ``setup webhook list|disable|remove`` may run on a config whose only
    errors are webhook URLs (a loopback or private address, for example)."""
    child_args = ctx.meta.get(_SETUP_CHILD_ARGS_KEY) or []
    verb = child_args[0] if child_args else ""
    return (
        ctx.invoked_subcommand == "webhook"
        and verb in ("list", "disable", "remove")
        and not getattr(result, "parse_error", "")
        and not getattr(result, "timed_out", False)
        and bool(result.errors)
        and all(_WEBHOOK_URL_ISSUE.match(str(issue)) for issue in result.errors)
    )


def _exit_not_initialized(ctx: click.Context) -> None:
    """Stop with the missing-config message: run init, or on a managed
    device that it is managed (exit 3)."""
    from defenseclaw.config import not_initialized_error

    error = not_initialized_error()
    ux.echo(str(error), err=True)
    ctx.exit(error.exit_code)


def _initialize_setup_runtime(app: AppContext | None, ctx: click.Context) -> None:
    """Validate and initialize every setup path except trusted-paths.

    Root command dispatch cannot see the nested setup child without guessing
    from raw argv. Deferring this boundary until the setup callback keeps the
    trusted-path bootstrap genuinely offline while retaining the original
    fail-closed canonical validation for every other setup command.
    """

    if app is None or app.cfg is None:
        _exit_not_initialized(ctx)

    from defenseclaw.commands.cmd_config import validate_config

    result = validate_config()
    if not_checked := getattr(result, "not_checked", ""):
        ux.echo(f"Config check: not run: {not_checked}", err=True)
    if not result.ok and _webhook_url_cleanup(ctx, result):
        # The message says "fix the url, or remove the webhook": list, disable and remove
        # have to run for that to be possible (GAP-0219).
        for issue in result.errors:
            ux.echo(f"  ⚠ {issue}", err=True)
    elif not result.ok:
        timed_out = getattr(result, "timed_out", False)
        ux.echo("Config check did not finish:" if timed_out else "Config validation failed:", err=True)
        if result.parse_error:
            ux.echo(f"  ✗ {result.parse_error}", err=True)
        for issue in result.errors:
            ux.echo(f"  ✗ {issue}", err=True)
        if timed_out:
            # A busy host, not a bad file (GAP-1621).
            ux.echo("  Nothing was changed; re-run the command.", err=True)
        else:
            # doctor --fix repairs nothing until config.yaml is valid, so don't
            # offer it here (GAP-1442).
            ux.echo("  Fix config.yaml first (check it with: defenseclaw config validate).", err=True)
        ctx.exit(1)

    from defenseclaw.db import Store
    from defenseclaw.logger import Logger

    try:
        app.store = Store(app.cfg.audit_db)
        app.store.init()
    except Exception as exc:
        from defenseclaw.audit_capacity import audit_open_failure_notice

        ux.echo(audit_open_failure_notice(app.cfg.audit_db, exc), err=True)
        ctx.exit(1)
    app.logger = Logger.from_config(app.cfg)


# Register canonical v8 destination setup.
# Imported here rather than at module top so the subcommand surface can
# grow without cluttering cmd_setup.py.
from defenseclaw.commands.cmd_setup_observability import observability  # noqa: E402

setup.add_command(observability)

# Register the canonical v8 redaction-policy editor.  This is deliberately a
# profile/bucket/route workflow rather than the retired v7 global bypass.
from defenseclaw.commands.cmd_setup_redaction import redaction  # noqa: E402

setup.add_command(redaction)

# Per-call model usage and cost (observability.tokenomics / observability.pricing).
from defenseclaw.commands.cmd_setup_tokenomics import tokenomics  # noqa: E402

setup.add_command(tokenomics)

# Register the first-class Galileo cloud/self-hosted setup workflow. It writes
# a named OTLP destination through the shared observability writer, so Galileo
# can coexist with local-observability and every other OTLP backend.
from defenseclaw.commands.cmd_setup_galileo import galileo  # noqa: E402

setup.add_command(galileo)

# Register `defenseclaw setup local-observability` (bundled
# Prom/Loki/Tempo/Grafana stack driver). It preflights Docker, drives the
# compose bridge, and wires a canonical local-observability destination.
from defenseclaw.commands.cmd_setup_local_observability import (  # noqa: E402
    local_observability,
)

setup.add_command(local_observability)

# Import the Terraform-backed Splunk O11y dashboard installer so the
# interactive Splunk wizard can reuse the same idempotent apply path and
# the command group can be registered below.
from defenseclaw.commands.cmd_setup_splunk_o11y_dashboards import (  # noqa: E402
    apply_dashboards,
    splunk_o11y_dashboards,
)

# Register `defenseclaw setup webhook` (Slack/PagerDuty/Webex/generic
# notifiers). Distinct from `setup observability add webhook` (generic
# HTTP JSONL audit-log forwarder) — see the published webhook guide for the
# disambiguation:
# https://cisco-ai-defense.github.io/defenseclaw/docs/observability/webhooks/
from defenseclaw.commands.cmd_setup_webhook import webhook  # noqa: E402

setup.add_command(webhook)

# Register `defenseclaw setup provider` (custom-providers.json overlay).
# Drives the Layer-4 "add a new LLM endpoint without a release" flow
# that the shape-detection rails and the Go /v1/config/providers
# endpoint rely on. See cmd_setup_provider.py for the full rationale.
from defenseclaw.commands.cmd_setup_provider import provider  # noqa: E402

setup.add_command(provider)

# Register `defenseclaw setup edge-connector` (fleet management API wiring).
# Guides the operator through building the edge-connector, setting the fleet
# API bearer token, and emitting a sample fleet policy YAML.
from defenseclaw.commands.cmd_setup_edge_connector import edge_connector  # noqa: E402

setup.add_command(edge_connector)

# Register `defenseclaw setup mqtt-broker` (bundled MQTT broker setup).
# Stands up an MQTT broker via Docker or systemd for fleet communication.
from defenseclaw.commands.cmd_setup_mqtt import mqtt_broker  # noqa: E402

setup.add_command(mqtt_broker)

# `defenseclaw setup acp` is the discovery-first entry point: it finds
# unguarded ACP agents and routes them through the guard, where
# `defenseclaw acp setup` requires the operator to already know the pair.
from defenseclaw.commands.cmd_acp import adopt_cmd as _acp_adopt_cmd  # noqa: E402

setup.add_command(_acp_adopt_cmd, name="acp")



# Local LLM providers that run on-box and don't require an API key.
# This is intentionally a *subset* of ``_LOCAL_LLM_PROVIDERS`` in
# ``defenseclaw/config.py`` and ``IsLocalProvider()`` in
# ``internal/config/config.go`` — the wizard only offers entries that
# have a sensible default base URL. The generic ``local`` alias is
# excluded because it has no canonical endpoint; operators choosing
# that route configure ``llm.base_url`` directly in ``config.yaml``.
_LOCAL_LLM_WIZARD_PROVIDERS = {"ollama", "vllm", "lm_studio", "lmstudio"}

# Default base URLs for local providers so the wizard can offer a sane
# prefill. Operators can still override to point at a shared LAN host.
_LOCAL_LLM_DEFAULT_BASE_URL = {
    "ollama": "http://127.0.0.1:11434",
    "vllm": "http://127.0.0.1:8000/v1",
    "lm_studio": "http://127.0.0.1:1234/v1",
    "lmstudio": "http://127.0.0.1:1234/v1",
}

# Provider choices offered in the wizard. Cloud providers first (most
# operators), then local runtimes. Kept in lockstep with
# ``_RECOGNIZED_LLM_PROVIDERS`` in ``defenseclaw/config.py`` so any
# provider the resolver accepts is also pickable in the wizard. The
# scanner wrappers and the LiteLLM bridge are provider-agnostic — any
# entry here works end-to-end with a unified ``DEFENSECLAW_LLM_KEY`` +
# ``DEFENSECLAW_LLM_MODEL``.
_WIZARD_LLM_PROVIDERS = [
    "anthropic",
    "openai",
    "openrouter",
    "azure",
    "gemini",
    "gemini-openai",
    "groq",
    "mistral",
    "cohere",
    "deepseek",
    "xai",
    "bedrock",
    "vertex_ai",
    "fireworks_ai",
    "perplexity",
    "huggingface",
    "replicate",
    "together_ai",
    "cerebras",
    "ollama",
    "vllm",
    "lm_studio",
]

# The scanner wizards' --llm-provider choices: every wizard provider (the
# judge routes by its LiteLLM model prefix) plus an OpenAI-shaped endpoint.
_SCANNER_LLM_PROVIDERS = (*_WIZARD_LLM_PROVIDERS, "openai-compatible")
_SCANNER_SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


# --------------------------------------------------------------------------
# `defenseclaw setup migrate-llm`
# --------------------------------------------------------------------------
# Rewrites ~/.defenseclaw/config.yaml to scrub legacy v4 LLM fields
# (``inspect_llm:``, ``default_llm_*``, and the bare
# ``guardrail.{model,api_key_env,api_base}`` / ``guardrail.judge.*``
# slots) after the values have been copied into the unified top-level
# ``llm:`` block. The load-time migration in
# :func:`defenseclaw.config._migrate_llm_fields` is idempotent and
# additive — it never clears the legacy slots — so operators upgrading
# from v4 will keep round-tripping a redundant copy of the same values
# in their YAML until they run this command.
#
# Safety posture: we snapshot the current file to ``config.yaml.bak``
# before writing so operators always have a one-command undo. The
# command is intentionally idempotent; running it twice is a no-op and
# is safe inside CI pipelines.
@setup.command("migrate-llm")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would change without modifying config.yaml.",
)
@click.option(
    "--no-backup",
    is_flag=True,
    default=False,
    help="Skip writing config.yaml.bak (advanced; use only when orchestrated by a VCS).",
)
@pass_ctx
def migrate_llm(app: AppContext, dry_run: bool, no_backup: bool) -> None:
    """Rewrite config.yaml to the unified v5 LLM shape.

    Copies the old inspect_llm, default_llm_* and guardrail LLM fields into
    the llm: section (if not already there) and removes the old fields.
    Writes config.yaml.bak next to the file first unless --no-backup is given.
    """
    import shutil

    cfg = app.cfg
    # Surface what we're about to remove before touching disk, so
    # operators eyeballing CI logs can sanity-check the change.
    legacy_summary: list[str] = []
    il = getattr(cfg, "inspect_llm", None)
    if il is not None and (il.model or il.provider or il.api_key_env or il.api_key or il.base_url):
        legacy_summary.append(
            f"inspect_llm: provider={il.provider!r} model={il.model!r} "
            f"api_key_env={il.api_key_env!r} base_url={il.base_url!r}"
        )
    if cfg.default_llm_model:
        legacy_summary.append(f"default_llm_model={cfg.default_llm_model!r}")
    if cfg.default_llm_api_key_env:
        legacy_summary.append(f"default_llm_api_key_env={cfg.default_llm_api_key_env!r}")
    if cfg.guardrail.model or cfg.guardrail.api_key_env or cfg.guardrail.api_base:
        legacy_summary.append(
            f"guardrail: model={cfg.guardrail.model!r} "
            f"api_key_env={cfg.guardrail.api_key_env!r} api_base={cfg.guardrail.api_base!r}"
        )
    jc = cfg.guardrail.judge
    if jc.model or jc.api_key_env or jc.api_base:
        legacy_summary.append(
            f"guardrail.judge: model={jc.model!r} api_key_env={jc.api_key_env!r} api_base={jc.api_base!r}"
        )

    if not legacy_summary:
        ux.subhead("Config already in v5 shape — nothing to migrate.")
        # Still scrub the one-shot warning flag so a follow-up load
        # doesn't re-emit it in the same process.
        if hasattr(cfg, "_llm_migration_warned"):
            cfg._llm_migration_warned = False  # type: ignore[attr-defined]
        return

    ux.section("Legacy v4 LLM fields detected")
    for line in legacy_summary:
        click.echo(f"    {ux.dim('-')} {line}")
    click.echo()
    ux.section("Unified llm: block (post-migration)")
    llm = cfg.llm
    click.echo(f"    provider={llm.provider!r}, model={llm.model!r}, api_key_env={llm.api_key_env!r}")
    click.echo(f"    base_url={llm.base_url!r}, timeout={llm.timeout}, max_retries={llm.max_retries}")
    click.echo()

    if dry_run:
        ux.subhead("--dry-run: no files modified.")
        return

    # Backup before we mutate. We use the app's configured data_dir
    # rather than os.path.expanduser so this works inside sandboxed
    # tests and portable installs.
    cfg_path = str(config_path_for_data_dir(cfg.data_dir))
    if not no_backup and os.path.exists(cfg_path):
        backup_path = cfg_path + ".bak"
        shutil.copy2(cfg_path, backup_path)
        ux.ok(f"Backed up {cfg_path} -> {backup_path}")

    # Clear the legacy slots. This mirrors _clear_legacy_llm_fields()
    # but is kept inline so the command has no hidden behavior — an
    # operator reading the source sees exactly which fields are
    # cleared.
    if il is not None:
        il.provider = ""
        il.model = ""
        il.api_key = ""
        il.api_key_env = ""
        il.base_url = ""
        il.timeout = 0
        il.max_retries = 0
    cfg.default_llm_model = ""
    cfg.default_llm_api_key_env = ""
    cfg.guardrail.model = ""
    cfg.guardrail.api_key_env = ""
    cfg.guardrail.api_base = ""
    jc.model = ""
    jc.api_key_env = ""
    jc.api_base = ""

    cfg.save()
    ux.ok(f"Wrote {cfg_path} (v5 shape).")


# --------------------------------------------------------------------------
# `defenseclaw setup llm`
# --------------------------------------------------------------------------
# First-class CLI entry point for (re)configuring the unified top-level
# ``llm:`` block. Before this subcommand existed, operators had three
# partial paths to the same config:
#
#   * ``scripts/setup-llm.sh`` — shell script invoked by ``make all``,
#     but invisible from ``defenseclaw --help``.
#   * ``defenseclaw setup skill-scanner`` / ``mcp-scanner`` — prompt for
#     LLM settings as a side effect, but scoped to that scanner.
#   * Hand-editing ``~/.defenseclaw/.env`` + ``config.yaml``.
#
# Exposing ``_configure_llm`` as ``defenseclaw setup llm`` gives the
# unified configurator a stable, discoverable surface. It's a thin
# wrapper — the prompt logic lives in ``_configure_llm`` so the init
# wizard and this command stay in lockstep.
@setup.command("llm")
@click.option(
    "--show",
    is_flag=True,
    default=False,
    help="Print the current unified LLM config and exit (no prompts).",
)
@click.option(
    "--provider",
    type=click.Choice(_WIZARD_LLM_PROVIDERS + ["custom"], case_sensitive=False),
    default=None,
    help=(
        "LLM provider to write non-interactively. Use 'custom' with "
        "--instance-name to bind a custom-providers.json instance."
    ),
)
@click.option("--model", default=None, help="LLM model id to write non-interactively.")
@click.option(
    "--api-key-env",
    default=None,
    help="Environment variable name holding the LLM API key.",
)
@click.option(
    "--api-key",
    default=None,
    envvar="DEFENSECLAW_SETUP_LLM_API_KEY",
    show_envvar=True,
    help=(
        "Secret value to persist into ~/.defenseclaw/.env under --api-key-env."
        " Command-line values are visible to other local users (ps); prefer the env var."
    ),
)
@click.option("--base-url", default=None, help="Provider base URL override.")
@click.option("--timeout", type=int, default=None, help="LLM timeout in seconds.")
@click.option("--max-retries", type=int, default=None, help="LLM retry count.")
@click.option(
    "--region",
    default=None,
    help="Generic provider region (Bedrock, Vertex, etc.). Stored on llm.region.",
)
@click.option(
    "--instance-name",
    default=None,
    help=(
        "Custom-provider instance name as registered via "
        "`defenseclaw setup provider add`. Selects the overlay entry whose "
        "base_url, env keys, and TLS settings are applied at resolve time."
    ),
)
@click.option(
    "--inherit-from",
    type=click.Choice(["guardrail", "guardrail.judge", "scanners.skill", "scanners.mcp", "scanners.plugin"]),
    default=None,
    help=(
        "Copy a resolved component config (provider/model/api_key_env/base_url) "
        "into the unified top-level llm block before applying other flags."
    ),
)
@click.option(
    "--inherit/--no-inherit",
    "inherit_preflight",
    default=None,
    help=(
        "Run the interactive 'inherit preflight' that lists sibling LLM "
        "configs (per-scanner / guardrail / judge) and offers to reuse "
        "one. Defaults to on in interactive mode, off under --non-interactive."
    ),
)
@click.option(
    "--role",
    type=click.Choice(["unified", "agent", "judge"]),
    default="unified",
    show_default=True,
    help=(
        "Where to write the LLM settings. 'unified' updates the top-level "
        "llm: block (default). 'judge' writes to guardrail.judge.llm so a "
        "hook-based connector can keep its own agent LLM. 'agent' writes "
        "to the top-level llm: block AND leaves guardrail.judge.llm empty "
        "so it inherits through the unified merge."
    ),
)
@click.option(
    "--auth-mode",
    default=None,
    help=(
        "Generic auth mode flag. When --provider bedrock, maps to "
        "--bedrock-auth-mode; --provider azure maps to --azure-auth-mode; "
        "--provider vertex_ai maps to --vertex-auth-mode."
    ),
)
@click.option("--bedrock-region", default=None, help="AWS region for Bedrock (e.g. us-east-1).")
@click.option(
    "--bedrock-auth-mode",
    type=click.Choice(["api_key", "iam_credentials", "profile", "instance_role"]),
    default=None,
    help="Bedrock auth strategy.",
)
@click.option("--bedrock-access-key-env", default=None, help="Env var holding AWS access key ID for Bedrock.")
@click.option("--bedrock-secret-key-env", default=None, help="Env var holding AWS secret access key for Bedrock.")
@click.option("--bedrock-session-token-env", default=None, help="Env var holding AWS session token for Bedrock.")
@click.option("--bedrock-profile-name", default=None, help="AWS profile name when bedrock-auth-mode=profile.")
@click.option("--bedrock-inference-profile", default=None, help="Bedrock inference-profile prefix (e.g. 'us.').")
@click.option(
    "--bedrock-deployment",
    "bedrock_deployment_aliases",
    multiple=True,
    help="Bedrock model alias formatted ``alias=model-id`` (repeatable).",
)
@click.option("--vertex-project-id", default=None, help="GCP project ID for Vertex AI.")
@click.option("--vertex-region", default=None, help="GCP region/location for Vertex AI.")
@click.option(
    "--vertex-auth-mode",
    type=click.Choice(["service_account", "adc", "workload_identity"]),
    default=None,
    help="Vertex auth strategy.",
)
@click.option(
    "--vertex-service-account-json-env",
    default=None,
    help="Env var holding the path to the Vertex service-account JSON.",
)
@click.option("--azure-endpoint", default=None, help="Azure OpenAI endpoint (e.g. https://name.openai.azure.com).")
@click.option("--azure-api-version", default=None, help="Azure OpenAI api-version (e.g. 2024-10-21).")
@click.option(
    "--azure-auth-mode",
    type=click.Choice(["api_key", "managed_identity"]),
    default=None,
    help="Azure auth strategy.",
)
@click.option(
    "--azure-deployment-alias",
    "azure_deployment_aliases",
    multiple=True,
    help="Azure deployment alias formatted ``model=deployment`` (repeatable).",
)
@click.option(
    "--tls-ca-cert-file",
    default=None,
    type=click.Path(exists=False, dir_okay=False),
    help="PEM CA bundle for self-signed LLM endpoints (inline-stored on llm.tls.ca_cert_pem).",
)
@click.option(
    "--insecure-skip-verify",
    is_flag=True,
    default=False,
    help="Disable TLS verification for this LLM endpoint (lab use only).",
)
@click.option(
    "--ping/--no-ping",
    "run_ping",
    default=False,
    help="After saving, send a one-shot 'ping' request via LiteLLM to verify reachability.",
)
@click.option(
    "--non-interactive",
    "--accept-defaults",
    is_flag=True,
    help="Use flags/current defaults instead of prompting.",
)
@pass_ctx
def setup_llm(
    app: AppContext,
    show: bool,
    provider: str | None,
    model: str | None,
    api_key_env: str | None,
    api_key: str | None,
    base_url: str | None,
    timeout: int | None,
    max_retries: int | None,
    region: str | None,
    instance_name: str | None,
    inherit_from: str | None,
    inherit_preflight: bool | None,
    role: str,
    auth_mode: str | None,
    bedrock_region: str | None,
    bedrock_auth_mode: str | None,
    bedrock_access_key_env: str | None,
    bedrock_secret_key_env: str | None,
    bedrock_session_token_env: str | None,
    bedrock_profile_name: str | None,
    bedrock_inference_profile: str | None,
    bedrock_deployment_aliases: tuple[str, ...],
    vertex_project_id: str | None,
    vertex_region: str | None,
    vertex_auth_mode: str | None,
    vertex_service_account_json_env: str | None,
    azure_endpoint: str | None,
    azure_api_version: str | None,
    azure_auth_mode: str | None,
    azure_deployment_aliases: tuple[str, ...],
    tls_ca_cert_file: str | None,
    insecure_skip_verify: bool,
    run_ping: bool,
    non_interactive: bool,
) -> None:
    """Configure the unified top-level ``llm:`` block.

    Prompts for provider, model, API key env var, and base URL, writing
    the values to ``~/.defenseclaw/config.yaml`` (config) and
    ``~/.defenseclaw/.env`` (secret, chmod 0600). Every LLM-using
    component (guardrail judge, MCP scanner, skill scanner, plugin
    scanner) resolves through this block via ``Config.resolve_llm``, so
    a single edit reroutes them all.

    Use ``--show`` to inspect the current resolved values without
    modifying anything. This is the CLI equivalent of
    ``scripts/setup-llm.sh`` and the LLM section of ``defenseclaw init``.
    """
    cfg = app.cfg

    target_path = _role_to_target_path(role)
    llm = _target_llm_block(cfg, target_path)

    # --auth-mode delegates to the appropriate provider-typed flag so an
    # operator who only knows "I want IAM creds for Bedrock" doesn't have
    # to remember the long-form flag name.
    if auth_mode is not None:
        prov = (provider or llm.provider or "").strip().lower()
        if prov == "bedrock" and bedrock_auth_mode is None:
            bedrock_auth_mode = auth_mode
        elif prov in ("azure", "azure_openai") and azure_auth_mode is None:
            azure_auth_mode = auth_mode
        elif prov in ("vertex_ai", "vertex", "gemini") and vertex_auth_mode is None:
            vertex_auth_mode = auth_mode
        else:
            ux.warn(
                f"--auth-mode is only honored for bedrock/azure/vertex_ai providers; "
                f"current provider is {prov!r} — ignoring."
            )

    if show:
        resolved = cfg.resolve_llm(target_path)
        click.echo()
        ux.section("Unified LLM configuration")
        click.echo(f"    {ux.dim('provider:')}    {resolved.provider or '(unset)'}")
        click.echo(f"    {ux.dim('model:')}       {resolved.model or '(unset)'}")
        key_env = resolved.api_key_env or DEFENSECLAW_LLM_KEY_ENV
        key_val = resolved.resolved_api_key()
        key_state = _llm_key_state(resolved, key_val)
        click.echo(f"    {ux.dim('api_key_env:')} {key_env} = {key_state}")
        if resolved.base_url:
            click.echo(f"    {ux.dim('base_url:')}    {resolved.base_url}")
        # Show what callers use: 0 means unset, so print the default (GAP-2613).
        timeout_note = "" if resolved.timeout > 0 else " (default)"
        retries_note = "" if resolved.max_retries > 0 else " (default)"
        click.echo(f"    {ux.dim('timeout:')}     {resolved.effective_timeout()}s{timeout_note}")
        click.echo(f"    {ux.dim('max_retries:')} {resolved.effective_max_retries()}{retries_note}")
        ux.subhead(
            "To change: run 'defenseclaw setup llm' without --show.",
        )
        return

    if api_key_env is not None:
        # Refuse a pasted key before anything is written (GAP-2593).
        api_key_env = _validated_api_key_env_name(api_key_env, "'--api-key-env'", DEFENSECLAW_LLM_KEY_ENV)

    previous_llm = _llm_audit_model(cfg.resolve_llm(target_path))

    if not non_interactive and provider and model:
        # Flags typed on the command line answer their prompts; asking
        # "Pick provider [anthropic]" again would let Enter undo --provider
        # (GAP-1290).
        ux.subhead("Using --provider and --model from the command line; nothing to ask.")
        non_interactive = True

    if non_interactive:
        _configure_llm_non_interactive(
            cfg,
            cfg.data_dir,
            provider=provider,
            model=model,
            api_key_env=api_key_env,
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            region=region,
            instance_name=instance_name,
            inherit_from=inherit_from,
            target_path=target_path,
            bedrock_region=bedrock_region,
            bedrock_auth_mode=bedrock_auth_mode,
            bedrock_access_key_env=bedrock_access_key_env,
            bedrock_secret_key_env=bedrock_secret_key_env,
            bedrock_session_token_env=bedrock_session_token_env,
            bedrock_profile_name=bedrock_profile_name,
            bedrock_inference_profile=bedrock_inference_profile,
            bedrock_deployment_aliases=bedrock_deployment_aliases,
            vertex_project_id=vertex_project_id,
            vertex_region=vertex_region,
            vertex_auth_mode=vertex_auth_mode,
            vertex_service_account_json_env=vertex_service_account_json_env,
            azure_endpoint=azure_endpoint,
            azure_api_version=azure_api_version,
            azure_auth_mode=azure_auth_mode,
            azure_deployment_aliases=azure_deployment_aliases,
            tls_ca_cert_file=tls_ca_cert_file,
            insecure_skip_verify=insecure_skip_verify,
        )
        cfg.save()
        _log_llm_change(app, target_path, previous_llm)

        click.echo()
        ux.ok(f"Saved to {config_path_for_data_dir(cfg.data_dir)}")
        resolved = cfg.resolve_llm(target_path)
        key_env = resolved.api_key_env or DEFENSECLAW_LLM_KEY_ENV
        key_state = _llm_key_state(resolved, os.environ.get(key_env, ""))
        label_prefix = "llm" if not target_path else f"{target_path}.llm"
        ux.kv(f"{label_prefix}.provider", resolved.provider or "(unset)")
        ux.kv(f"{label_prefix}.model", resolved.model or "(unset)")
        ux.kv(f"{label_prefix}.api_key_env", f"{key_env} = {key_state}")
        if resolved.base_url:
            ux.kv(f"{label_prefix}.base_url", resolved.base_url)
        if resolved.instance_name:
            ux.kv(f"{label_prefix}.instance_name", resolved.instance_name)
            _echo_custom_provider_enforcement(cfg)
        if run_ping:
            _run_llm_ping(resolved)
        return

    click.echo()
    terminal_checkbox.restore_line_prompt_mode()
    if target_path == "guardrail.judge":
        ux.section("Judge LLM configuration")
        ux.subhead("Saved to guardrail.judge.llm and used by the LLM judge.")
        ux.subhead("Other components keep the unified llm block.")
    else:
        ux.section("Unified LLM configuration")
        ux.subhead("Every LLM-using component (guardrail judge, MCP scanner,")
        ux.subhead("skill scanner, plugin scanner) resolves through this block")
        ux.subhead("by default. Per-component overrides live under")
        ux.subhead("scanners.*.llm / guardrail.{llm,judge.llm}.")
    click.echo()
    if llm.model:
        click.echo(f"  Current: {_llm_current_summary(cfg, target_path, llm)}")
        click.echo()

    preflight_result: dict[str, Any] | None = None
    if inherit_preflight is not False:
        preflight_result = _maybe_inherit_existing_llm(
            cfg,
            target_path=target_path,
            inherit_from=inherit_from,
        )
    if preflight_result and preflight_result.get("action") == "inherit":
        # Operator picked "Inherit fully" — skip the full prompt
        # walkthrough and go straight to save.
        _clear_legacy_llm_fields(cfg)
    elif preflight_result and preflight_result.get("action") == "partial":
        # Inherit-then-prompt-for-model: keep the inherited fields,
        # but let the operator type a different model id.
        target_llm = _target_llm_block(cfg, target_path)
        target_llm.model = click.prompt(
            "  LLM model id (overrides the inherited model)",
            default=target_llm.model or "",
            show_default=bool(target_llm.model),
        ).strip()
        _clear_legacy_llm_fields(cfg)
    else:
        _configure_llm(cfg, cfg.data_dir, target_path=target_path)
        missing_key_env = _interactive_llm_missing_key_env(cfg, target_path)
        if missing_key_env:
            users = "the LLM judge" if target_path == "guardrail.judge" else "the LLM judge and LLM scanners"
            ux.warn(
                f"{missing_key_env} has no value, so {users} cannot use "
                f"{cfg.resolve_llm(target_path).model} and doctor reports the key as missing."
            )
            if not click.confirm("  Save this LLM configuration without a key?", default=False):
                # Name the command that was run, including --role (GAP-1490).
                rerun = "defenseclaw setup llm" + (f" --role {role}" if role and role != "unified" else "")
                click.echo(f"  LLM configuration not saved. Run '{rerun}' when you have a key.")
                return
    cfg.save()
    _log_llm_change(app, target_path, previous_llm)

    click.echo()
    ux.ok(f"Saved to {config_path_for_data_dir(cfg.data_dir)}")
    click.echo()
    # doctor's "LLM reachable" row probes the unified LLM, or the judge LLM
    # when no unified model is set (GAP-1365).
    which = "the judge LLM" if target_path == "guardrail.judge" else "the LLM"
    ux.subhead(f"Next: defenseclaw doctor       # checks that {which} is reachable (row 'LLM reachable')")
    if run_ping:
        _run_llm_ping(cfg.resolve_llm(target_path))


@setup.command("decision-model")
@click.option("--show", is_flag=True, default=False, help="Print the current decision model settings and exit.")
@click.option("--enable/--disable", "enabled", default=None, help="Turn the decision model on or off.")
@click.option("--model", default=None, help="Model name the System One endpoint serves (sent in each request).")
@click.option(
    "--base-url",
    default=None,
    help="Full endpoint URL, e.g. http://127.0.0.1:8791/v1/systemone. https anywhere, http only to loopback.",
)
@click.option(
    "--protocol",
    type=click.Choice(["system-one", "gemini-decisions"], case_sensitive=False),
    default=None,
    help="Wire protocol: system-one (default) or gemini-decisions (Gemini Decision 1, Google AI Studio key).",
)
@click.option(
    "--api-key-env",
    default=None,
    help="Env var holding the token (default DEFENSECLAW_DECISION_MODEL_KEY; local servers need none).",
)
@click.option(
    "--timeout",
    type=float,
    default=None,
    help="Seconds one call may take (default 1; never more than a quarter of the judge's time).",
)
@click.option(
    "--allow-threshold", type=float, default=None, help="Risk at or below this skips the judge (default 0.30)."
)
@click.option(
    "--block-threshold", type=float, default=None, help="Risk at or above this is a confident block (default 0.75)."
)
@click.option(
    "--on-confident-block",
    type=click.Choice(["escalate", "decide"], case_sensitive=False),
    default=None,
    help=(
        "Retired: a confident block always goes to the judge. "
        "Accepted for old scripts; either value removes the key from config.yaml."
    ),
)
@click.option(
    "--connectors",
    default=None,
    help=(
        "Connectors the decision model answers on its own where the LLM judge does not run: "
        "comma-separated names, or * for all. An empty string clears it."
    ),
)
@click.option(
    "--ping/--no-ping", "run_ping", default=False, help="After saving, send one benign request to check the endpoint."
)
@click.option("--non-interactive", "--accept-defaults", is_flag=True, help="Use flags instead of prompts.")
@pass_ctx
def setup_decision_model(
    app: AppContext,
    show: bool,
    enabled: bool | None,
    model: str | None,
    base_url: str | None,
    protocol: str | None,
    api_key_env: str | None,
    timeout: float | None,
    allow_threshold: float | None,
    block_threshold: float | None,
    on_confident_block: str | None,
    connectors: str | None,
    run_ping: bool,
    non_interactive: bool,
) -> None:
    """Configure the unified decision model (``decision_model:``).

    A small, fast model that speaks the System One protocol. Per connector
    the guardrail runs tool calls through one of three cascades: rules only,
    rules -> decision model, or rules -> decision model -> LLM judge. Where
    the judge runs, the model sits in front of it: it allows the clear
    benign calls and sends the rest to the judge. Where it does not, list the
    connector with ``--connectors`` and the model answers alone: a confident
    allow is allowed, a confident block is denied, anything else asks (Claude
    Code, Copilot, Amp, Antigravity) or raises a HIGH alert (strict: blocks).
    ``skill scan`` records its advisory score. Off by default; when it is
    down, the rules verdict (and the judge, where it runs) stands. The token,
    if any, goes in ~/.defenseclaw/.env with
    ``defenseclaw keys set DEFENSECLAW_DECISION_MODEL_KEY``.
    """
    from defenseclaw import decision_model as dmod
    from defenseclaw.enforce import asset_lists

    cfg = app.cfg
    if not show and asset_lists.is_secure_client(cfg):
        raise click.ClickException("the decision model is not available on Secure Client deployments")
    if show:
        click.echo()
        ux.section("Decision model")
        for label, value in dmod.summary_rows(cfg):
            click.echo(f"    {ux.dim(label + ':')} {value}")
        for line in dmod.cascade_lines(cfg):
            click.echo(f"    {ux.dim('cascade ' + line.split(': ', 1)[0] + ':')} {line.split(': ', 1)[1]}")
        note = dmod.judge_note(cfg)
        if note:
            ux.subhead(note)
        ux.subhead("To change: run 'defenseclaw setup decision-model' without --show.")
        return

    if api_key_env is not None and api_key_env.strip():
        api_key_env = _validated_api_key_env_name(
            api_key_env, "'--api-key-env'", dmod.DECISION_MODEL_KEY_ENV
        )
    flags_given = any(v is not None for v in (enabled, model, base_url, protocol, api_key_env, timeout,
                                              allow_threshold, block_threshold, on_confident_block, connectors))
    if not non_interactive and not flags_given:
        dm = cfg.decision_model
        click.echo()
        terminal_checkbox.restore_line_prompt_mode()
        ux.section("Decision model")
        ux.subhead("A fast model for tool calls: in front of the LLM judge it allows the clear benign")
        ux.subhead("calls and sends the rest on; where the judge is off it can answer alone.")
        ux.subhead("Benchmarks: " + dmod.BENCHMARK_URL)
        click.echo()
        enabled = click.confirm(f"  {dmod.INIT_QUESTION}", default=dm.enabled)
        if enabled:
            protocol = click.prompt(
                "  Protocol (system-one, or gemini-decisions for Gemini Decision 1)",
                type=click.Choice(["system-one", "gemini-decisions"], case_sensitive=False),
                default=dm.effective_protocol(),
            ).strip().lower()
            gemini = protocol == "gemini-decisions"
            url_default = dmod.GEMINI_BASE_URL if gemini else dmod.DEFAULT_BASE_URL
            base_url = click.prompt("  Endpoint URL", default=dm.base_url or url_default).strip()
            model = click.prompt("  Model name", default=dm.model or (dmod.GEMINI_MODEL if gemini else "")).strip()
            api_key_env = click.prompt(
                "  Token env var (leave the default for a local server)",
                default=dm.effective_api_key_env(),
            ).strip()
            connectors = _prompt_decision_model_connectors(cfg)
    elif enabled is None and (base_url or model):
        # Naming an endpoint or model on the command line turns it on.
        enabled = True
    previous = "on" if cfg.decision_model.enabled else "off"
    try:
        updated = dmod.apply_settings(
            cfg,
            enabled=enabled,
            model=model,
            base_url=base_url,
            protocol=protocol,
            api_key_env=api_key_env,
            timeout=timeout,
            allow_threshold=allow_threshold,
            block_threshold=block_threshold,
            on_confident_block=on_confident_block,
            hook_connectors=None if connectors is None else dmod.parse_connectors(connectors),
        )
    except dmod.DecisionModelError as exc:
        raise click.ClickException(str(exc)) from exc
    cfg.save()
    if app.logger:
        from defenseclaw.commands._audit_notice import saved_change_audit

        details = (
            f"enabled={'true' if updated.enabled else 'false'} previous={previous} "
            f"model={''.join(updated.model.split()) or '(unset)'} protocol={updated.effective_protocol()} "
            f"api_key_env={updated.effective_api_key_env()}"
        )
        try:
            saved_change_audit(app.logger).log_config_change("decision_model", details)
        except CanonicalObservabilityError as exc:
            ux.echo(f"  ⚠ Change saved, but the gateway did not confirm the audit event ({exc}).", err=True)
    click.echo()
    ux.ok(f"Saved to {config_path_for_data_dir(cfg.data_dir)}")
    for label, value in dmod.summary_rows(cfg):
        ux.kv(label, value)
    for line in dmod.cascade_lines(cfg) if updated.active() else ():
        ux.kv("cascade " + line.split(": ", 1)[0], line.split(": ", 1)[1])
    note = dmod.judge_note(cfg)
    if note:
        ux.subhead(note)
    click.echo()
    ux.subhead("The running gateway applies it without a restart.")
    if run_ping and updated.active():
        result = dmod.ping(updated, cfg.data_dir)
        if result.ok:
            ux.ok(f"Decision model reachable: {result.detail}")
        else:
            ux.warn(
                f"Decision model not reachable: {result.detail}; "
                "tool calls are decided without it until it is reachable"
            )


def _prompt_decision_model_connectors(cfg) -> str:
    """Ask which connectors the decision model answers for on its own where
    the LLM judge does not run. Enter keeps the saved list, or offers the
    active connectors that have no judge."""
    from defenseclaw import decision_model as dmod

    active = cfg.active_connectors()
    without_judge = [c for c in active if not dmod.judge_runs_for(cfg, c)]
    default = ",".join(cfg.decision_model.hook_connectors or without_judge)
    click.echo()
    if active:
        ux.subhead("Active connectors: " + ", ".join(f"{c} ({dmod.cascade_for(cfg, c)})" for c in active))
    answer = click.prompt(
        "  Connectors the decision model answers alone where the LLM judge is off (names, * for all, - for none)",
        default=default,
        show_default=bool(default),
    )
    return answer.strip() if answer.strip() != "-" else ""


@setup.command("skill-scanner")
@click.option("--use-llm/--no-use-llm", default=None, help="Enable (or disable) the LLM analyzer")
@click.option("--use-behavioral/--no-use-behavioral", default=None, help="Enable (or disable) the behavioral analyzer")
@click.option("--enable-meta/--no-enable-meta", default=None, help="Enable (or disable) the meta-analyzer")
@click.option("--use-trigger/--no-use-trigger", default=None, help="Enable (or disable) the trigger analyzer")
@click.option("--use-virustotal/--no-use-virustotal", default=None, help="Enable (or disable) the VirusTotal scanner")
@click.option("--use-aidefense/--no-use-aidefense", default=None, help="Enable (or disable) the AI Defense analyzer")
@click.option("--use-osv/--no-use-osv", default=None, help="Enable (or disable) OSV dependency checks")
@click.option(
    "--llm-provider",
    default=None,
    type=click.Choice(list(_SCANNER_LLM_PROVIDERS)),
    help="Judge LLM provider (any `setup llm` provider, or openai-compatible with --llm-base-url)",
)
@click.option("--llm-model", default=None, help="LLM model name")
@click.option("--llm-base-url", default=None, help="Base URL for openai-compatible and vllm judges")
@click.option("--llm-consensus-runs", type=int, default=None, help="LLM consensus runs (0=disabled)")
@click.option(
    "--policy",
    default=None,
    type=click.Choice(list(scanner_settings.POLICY_PRESETS), case_sensitive=False),
    help="Scan policy preset (recommended: quiet)",
)
@click.option(
    "--fail-on-severity",
    default=None,
    type=click.Choice(_SCANNER_SEVERITIES, case_sensitive=False),
    help="Findings at or above this severity block (recommended: HIGH)",
)
@click.option(
    "--review-queue-min",
    default=None,
    type=click.Choice(_SCANNER_SEVERITIES, case_sensitive=False),
    help="Findings from this severity up to the gate go to review (recommended: MEDIUM)",
)
@click.option("--lenient/--no-lenient", default=None, help="Tolerate malformed skills (or fail them)")
@click.option("--verify/--no-verify", default=True, help="Run connectivity checks after setup (default: on)")
@click.option("--non-interactive", is_flag=True, help="Use flags instead of prompts")
@pass_ctx
def setup_skill_scanner(
    app: AppContext,
    use_llm,
    use_behavioral,
    enable_meta,
    use_trigger,
    use_virustotal,
    use_aidefense,
    use_osv,
    llm_provider,
    llm_model,
    llm_base_url,
    llm_consensus_runs,
    policy,
    fail_on_severity,
    review_queue_min,
    lenient,
    verify,
    non_interactive,
) -> None:
    """Configure skill-scanner analyzers, API keys, and policy.

    The recommended setup is the default: the quiet policy with the LLM
    judge, block at HIGH and review MEDIUM and above. The judge uses the
    top-level ``llm:`` block. VirusTotal, AI Defense and OSV are optional.

    LLM settings land in the unified top-level ``llm:`` block (see
    ``Config.resolve_llm`` for the merge semantics) so skill, MCP,
    plugin, and guardrail scanners all share the same defaults. Cisco
    AI Defense settings continue to live in ``cisco_ai_defense``.

    Use --non-interactive with flags for CI/scripted configuration.
    """
    sc = app.cfg.scanners.skill_scanner
    llm = app.cfg.llm
    aid = app.cfg.cisco_ai_defense

    if non_interactive:
        if use_llm is not None:
            sc.use_llm = use_llm
        if use_behavioral is not None:
            sc.use_behavioral = use_behavioral
        if enable_meta is not None:
            sc.enable_meta = enable_meta
        if use_trigger is not None:
            sc.use_trigger = use_trigger
        if use_virustotal is not None:
            _set_skill_virustotal(sc, use_virustotal)
        if use_aidefense is not None:
            _set_skill_aidefense(sc, use_aidefense)
        if use_osv is not None:
            sc.analyzers.osv.enabled = use_osv
        _apply_scanner_llm_flags(llm, llm_provider, llm_model, llm_base_url)
        if llm_consensus_runs is not None:
            sc.llm_consensus_runs = llm_consensus_runs
        if policy is not None:
            sc.policy = policy.lower()
        if fail_on_severity is not None:
            sc.fail_on_severity = fail_on_severity.upper()
        if review_queue_min is not None:
            sc.review_queue_min = review_queue_min.upper()
        if lenient is not None:
            sc.lenient = lenient
    else:
        _interactive_setup(sc, llm, aid, app.cfg)

    gate = scanner_settings.effective_fail_on_severity(sc)
    review = scanner_settings.effective_review_queue_min(sc)
    if _SCANNER_SEVERITIES.index(review) > _SCANNER_SEVERITIES.index(gate):
        raise click.UsageError(
            f"--review-queue-min {review} is above --fail-on-severity {gate}; pick a review level at or below the gate"
        )

    # In non-interactive mode, a successful write to cfg.llm should
    # still scrub the legacy inspect_llm block so the YAML converges on
    # the v5 shape.
    if non_interactive and (llm.provider or llm.model):
        _clear_legacy_llm_fields(app.cfg)

    app.cfg.save()
    _print_summary(sc, llm, aid, app.cfg.data_dir)
    issue = scanner_settings.recommended_settings_issue(app.cfg)
    if issue:
        click.echo(f"  {ux.dim('Recommended:')} {issue}")
    if (llm.provider_prefix() or "") == "vllm":
        click.echo(f"  {ux.dim('vLLM:')} serve the judge model with")
        click.echo(f"    {scanner_settings.VLLM_SERVE_HINT}")

    if verify:
        from defenseclaw.commands.cmd_doctor import _check_scanners, _check_virustotal, _DoctorResult

        ux.section("Verifying scanner configuration")
        r = _DoctorResult()
        _check_scanners(app.cfg, r)
        _check_virustotal(app.cfg, r)
        click.echo()
        if r.failed:
            click.echo("  Tip: fix the issues above, then run 'defenseclaw doctor' to re-check.")
            click.echo()

    if app.logger:
        parts = [f"use_llm={sc.use_llm}", f"use_behavioral={sc.use_behavioral}", f"enable_meta={sc.enable_meta}"]
        if llm.provider:
            parts.append(f"llm_provider={llm.provider}")
        parts.append(f"policy={scanner_settings.effective_policy(sc)}")
        # The scanner config is local; a stopped gateway skips only the
        # audit event, with one note, instead of failing a saved change (GAP-1970).
        _log_setup_action(app, ACTION_SETUP_SKILL_SCANNER, " ".join(parts), allow_offline=True)


def _interactive_setup(sc, llm, aid, cfg) -> None:
    """Skill scanner interactive wizard.

    Takes the parent ``cfg`` rather than just ``data_dir`` so the LLM
    helper can clean up legacy ``inspect_llm`` fields and so other
    cross-cutting concerns stay addressable without widening callers.
    """
    data_dir = cfg.data_dir
    click.echo()
    ux.section("Skill Scanner Configuration")
    click.echo()

    sc.use_llm = click.confirm("  Use the LLM judge (recommended)?", default=sc.use_llm)
    if sc.use_llm:
        _configure_llm(cfg, data_dir)
        sc.llm_consensus_runs = click.prompt(
            "  LLM consensus runs (0 = disabled)",
            type=int,
            default=sc.llm_consensus_runs,
        )
    # NB: disabling the skill scanner's LLM analyzer no longer clears
    # the unified cfg.llm block — the MCP scanner, plugin scanner, and
    # guardrail judge all share it. If the operator truly wants to
    # remove the key they should edit ~/.defenseclaw/.env directly or
    # run `defenseclaw setup migrate-llm --clear`.

    click.echo()
    current = scanner_settings.effective_policy(sc)
    presets = list(scanner_settings.POLICY_PRESETS)
    sc.policy = click.prompt(
        "  Scan policy preset (quiet is recommended)",
        type=click.Choice(presets),
        default=current if current in presets else scanner_settings.DEFAULT_POLICY,
        show_default=True,
    )
    sc.use_behavioral = click.confirm("  Enable behavioral analyzer (dataflow analysis)?", default=sc.use_behavioral)
    sc.use_trigger = click.confirm("  Enable trigger analyzer (vague description checks)?", default=sc.use_trigger)

    click.echo()
    click.echo(f"  {ux.dim('Optional analyzers (off by default; each sends data to a remote service):')}")
    _set_skill_virustotal(
        sc, click.confirm("  Enable VirusTotal binary scanner?", default=scanner_settings.virustotal_enabled(sc))
    )
    if sc.analyzers.virustotal.enabled:
        _prompt_and_save_secret("VIRUSTOTAL_API_KEY", "", data_dir)
    _set_skill_aidefense(
        sc, click.confirm("  Enable Cisco AI Defense analyzer?", default=scanner_settings.aidefense_enabled(sc))
    )
    if sc.analyzers.aidefense.enabled:
        _configure_cisco_ai_defense(aid, data_dir)
    sc.analyzers.osv.enabled = click.confirm(
        "  Enable OSV dependency checks?", default=scanner_settings.osv_enabled(sc)
    )

    sc.lenient = click.confirm("  Lenient mode (tolerate malformed skills)?", default=sc.lenient)


_LLM_ROLE_TO_TARGET_PATH: dict[str, str] = {
    "unified": "",
    "agent": "",
    "judge": "guardrail.judge",
}


def _llm_audit_model(resolved: Any) -> str:
    """``provider/model`` as one whitespace-free audit token."""

    provider = "".join((resolved.provider or "").split()) or "(unset)"
    model = "".join((resolved.model or "").split()) or "(unset)"
    return f"{provider}/{model}"


def _log_llm_change(app: AppContext, target_path: str, previous: str) -> None:
    """Record a saved ``setup llm`` change as an operator Activity mutation.

    Without it the change showed up only as the gateway's internal
    ``config.change.applied`` row with no actor or target (GAP-2191).  The
    row names the block (``config:llm:guardrail.judge``), the model diff and
    the key variable name; never a key value.
    """

    if not app.logger:
        return
    from defenseclaw.commands._audit_notice import saved_change_audit

    resolved = app.cfg.resolve_llm(target_path)
    key_env = "".join((resolved.api_key_env or DEFENSECLAW_LLM_KEY_ENV).split())
    details = (
        f"scope={target_path or 'unified'} model={_llm_audit_model(resolved)} "
        f"previous={previous} api_key_env={key_env}"
    )
    try:
        saved_change_audit(app.logger).log_config_change("llm", details)
    except CanonicalObservabilityError as exc:
        ux.echo(f"  ⚠ Change saved, but the gateway did not confirm the audit event ({exc}).", err=True)


def _role_to_target_path(role: str) -> str:
    """Map a ``--role`` value to a target_path accepted by
    :func:`_target_llm_block` / :meth:`Config.resolve_llm`.
    """
    return _LLM_ROLE_TO_TARGET_PATH.get(role, "")


def _interactive_llm_missing_key_env(cfg, target_path: str) -> str:
    """Name the key variable an interactively configured LLM still lacks, or "".

    Local providers and Bedrock IAM, profile or instance-role auth need no
    key, even when ``api_key_env`` is inherited from the unified block.
    """
    resolved = cfg.resolve_llm(target_path)
    env_name = resolved.api_key_env
    if not env_name or not resolved.model or not resolved.needs_api_key():
        return ""
    if os.environ.get(env_name, "").strip():
        return ""
    if _load_dotenv(os.path.join(cfg.data_dir, ".env")).get(env_name, "").strip():
        return ""
    return env_name


def _configure_llm(
    cfg,
    data_dir: str,
    *,
    target_path: str = "",
    _pending_secrets: list[_PendingGuardrailSecret] | None = None,
) -> None:
    """Prompt for unified ``llm:`` settings (provider, model, API key).

    Writes to the target block selected by ``target_path`` (defaults to
    the top-level ``cfg.llm`` block — the single source of truth
    consumed by guardrail (Bifrost), MCP scanner, skill scanner, and
    the plugin scanner via :meth:`Config.resolve_llm`). Per-scanner
    overrides can be added later by editing ``scanners.*.llm`` or
    ``guardrail.judge.llm`` directly.

    The API key is stored in ``~/.defenseclaw/.env`` (never in
    ``config.yaml``) under the canonical ``DEFENSECLAW_LLM_KEY`` env
    var, so rotating it requires a single edit rather than one per
    scanner. Operators who need a custom env var name can still set
    ``cfg.llm.api_key_env`` by hand.

    Local providers (ollama, vllm, lm_studio) skip the API key prompt
    entirely and instead prompt for a base URL with a sensible default
    — these runtimes don't authenticate incoming requests.
    """
    from defenseclaw.commands._llm_picker import (  # noqa: PLC0415
        custom_instance,
        list_custom_instances,
        pick_auth_mode,
        pick_key_env,
        pick_local_runtime,
        pick_model,
        pick_provider,
        pick_region,
        summary_panel,
    )
    from defenseclaw.guardrail import detect_api_key_env  # noqa: PLC0415

    llm = _target_llm_block(cfg, target_path)
    previous_provider = (llm.provider or "").strip().lower()

    default_provider = llm.provider if llm.provider in _WIZARD_LLM_PROVIDERS else "anthropic"
    instances = list_custom_instances(data_dir, cfg)
    llm.provider = pick_provider(
        current=default_provider,
        instances=instances,
        flag_value=None,
        non_interactive=False,
    )
    if llm.provider != previous_provider and llm.provider != "custom" and llm.provider in _WIZARD_LLM_PROVIDERS:
        # A catalog provider replacing provider custom drops its instance
        # binding, as setup llm --provider does (GAP-2379, GAP-2235).
        llm.instance_name = ""
    current_model = (llm.model or "") if llm.provider == previous_provider else ""
    if llm.provider in _LOCAL_LLM_WIZARD_PROVIDERS:
        # Local runtimes: no API key. Ask for the endpoint first so we
        # can list the models actually installed on that runtime.
        current_base_url = llm.base_url if llm.provider == previous_provider else ""
        default_base = current_base_url or _LOCAL_LLM_DEFAULT_BASE_URL.get(llm.provider, "")
        llm.model, llm.base_url = pick_local_runtime(
            provider=llm.provider,
            current_model=current_model,
            current_base_url=current_base_url,
            default_base_url=default_base,
            flag_model=None,
            flag_base_url=None,
            non_interactive=False,
        )
        llm.api_key = ""
        llm.api_key_env = ""
    else:
        instance_obj = custom_instance(data_dir, llm.instance_name, cfg) if llm.instance_name else None
        llm.model = pick_model(
            current=current_model,
            provider=llm.provider,
            instance=instance_obj,
            flag_value=None,
            non_interactive=False,
        )
        # Provider-typed prompts: region + auth-mode for bedrock / vertex / azure.
        # Asked before the key: Bedrock IAM, profile and instance-role auth use
        # no API key, so the key prompt is skipped for them.
        prov = (llm.provider or "").strip().lower()
        auth_value = ""
        if prov in ("bedrock", "vertex_ai", "vertex", "gemini", "azure", "azure_openai"):
            region_default = ""
            if prov == "bedrock" and llm.bedrock is not None:
                region_default = llm.bedrock.region
            elif prov in ("vertex_ai", "vertex", "gemini") and llm.vertex is not None:
                region_default = llm.vertex.region
            region_value = pick_region(
                provider=prov,
                current=region_default,
                flag_value=None,
                non_interactive=False,
            )
            auth_default = ""
            if prov == "bedrock" and llm.bedrock is not None:
                auth_default = llm.bedrock.auth_mode
            elif prov in ("vertex_ai", "vertex", "gemini") and llm.vertex is not None:
                auth_default = llm.vertex.auth_mode
            elif prov in ("azure", "azure_openai") and llm.azure is not None:
                auth_default = llm.azure.auth_mode
            auth_value = pick_auth_mode(
                provider=prov,
                current=auth_default,
                flag_value=None,
                non_interactive=False,
            )
            if prov == "bedrock":
                profile_value = None
                if auth_value == "profile":
                    # Ask which named AWS profile to use (GAP-1492).
                    current_profile = (llm.bedrock.profile_name if llm.bedrock is not None else "") or ""
                    profile_value = click.prompt(
                        "  AWS profile name",
                        default=current_profile or os.environ.get("AWS_PROFILE", "") or "default",
                    ).strip()
                _apply_llm_provider_typed_flags(
                    llm,
                    bedrock_region=region_value,
                    bedrock_auth_mode=auth_value,
                    bedrock_profile_name=profile_value,
                )
            elif prov in ("vertex_ai", "vertex", "gemini"):
                _apply_llm_provider_typed_flags(
                    llm,
                    vertex_region=region_value,
                    vertex_auth_mode=auth_value,
                )
            elif prov in ("azure", "azure_openai"):
                _apply_llm_provider_typed_flags(
                    llm,
                    azure_auth_mode=auth_value,
                )

        # Cloud providers: prompt once for the unified key and store it
        # under DEFENSECLAW_LLM_KEY so every scanner / guardrail call
        # picks it up via Config.resolve_llm(...).
        #
        # If the operator already has a provider-specific env var in
        # their .env (e.g. ANTHROPIC_API_KEY), we surface that as the
        # suggested target so existing setups keep working without
        # forcing a rename; otherwise we default to the canonical
        # DEFENSECLAW_LLM_KEY.
        existing_env = llm.api_key_env
        suggested_env = existing_env or DEFENSECLAW_LLM_KEY_ENV
        # Surface LiteLLM's native env-var name as a hint when the
        # operator hasn't already pinned a custom one (so they can
        # reuse an existing ANTHROPIC_API_KEY / OPENAI_API_KEY).
        if prov == "bedrock" and auth_value and auth_value != "api_key":
            llm.api_key = ""
            llm.api_key_env = ""
        else:
            guessed = detect_api_key_env(f"{llm.provider}/{llm.model}")
            if not existing_env and guessed and guessed != "LLM_API_KEY" and guessed != DEFENSECLAW_LLM_KEY_ENV:
                click.echo(f"    Note: LiteLLM's native env var for {llm.provider} is {guessed}.")
            env_name = pick_key_env(
                provider=llm.provider,
                current=suggested_env,
                flag_value=None,
                non_interactive=False,
            )
            _prompt_and_save_secret(env_name, llm.api_key, data_dir, _pending_secrets=_pending_secrets)
            llm.api_key = ""
            llm.api_key_env = env_name
        llm.base_url = click.prompt(
            "  LLM base URL (leave blank to use provider default)",
            default=llm.base_url if llm.provider == previous_provider else "",
            show_default=bool(llm.base_url and llm.provider == previous_provider),
        )

    llm.timeout = click.prompt("  LLM timeout (seconds)", type=int, default=llm.timeout or 30)
    llm.max_retries = click.prompt("  LLM max retries", type=int, default=llm.max_retries or 2)

    # Clear legacy v4 fields so the next save() doesn't re-emit a stale
    # inspect_llm: block. The v5 migration in config.load() copies
    # inspect_llm → llm one-way when llm is empty, so leaving the old
    # block populated after a successful wizard run would round-trip a
    # redundant copy of the same values into YAML.
    _clear_legacy_llm_fields(cfg)

    click.echo()
    summary_panel(role=("unified" if not target_path else "judge"), llm=llm)


def _configure_llm_non_interactive(
    cfg,
    data_dir: str,
    *,
    provider: str | None = None,
    model: str | None = None,
    api_key_env: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    timeout: int | None = None,
    max_retries: int | None = None,
    region: str | None = None,
    instance_name: str | None = None,
    inherit_from: str | None = None,
    target_path: str = "",
    bedrock_region: str | None = None,
    bedrock_auth_mode: str | None = None,
    bedrock_access_key_env: str | None = None,
    bedrock_secret_key_env: str | None = None,
    bedrock_session_token_env: str | None = None,
    bedrock_profile_name: str | None = None,
    bedrock_inference_profile: str | None = None,
    bedrock_deployment_aliases: tuple[str, ...] = (),
    vertex_project_id: str | None = None,
    vertex_region: str | None = None,
    vertex_auth_mode: str | None = None,
    vertex_service_account_json_env: str | None = None,
    azure_endpoint: str | None = None,
    azure_api_version: str | None = None,
    azure_auth_mode: str | None = None,
    azure_deployment_aliases: tuple[str, ...] = (),
    tls_ca_cert_file: str | None = None,
    insecure_skip_verify: bool = False,
) -> None:
    """Apply unified ``llm:`` settings without prompting.

    Secret values supplied through ``--api-key`` are written to the
    env-backed ``.env`` store and never persisted into ``config.yaml``.

    Provider-typed flags (``bedrock_*`` / ``vertex_*`` / ``azure_*``) and
    TLS flags populate the corresponding sub-blocks on :class:`LLMConfig`;
    ``instance_name`` selects a custom-providers.json overlay entry whose
    ``base_url``, env keys, and TLS settings are applied at resolve time.

    ``target_path`` routes the write to a non-default block — for
    example ``"guardrail.judge"`` so a hook-based connector can keep
    its own agent LLM while DefenseClaw judges with a different model.
    """
    _apply_llm_inherit(cfg, inherit_from=inherit_from, target_path=target_path)

    llm = _target_llm_block(cfg, target_path)
    if provider is not None:
        next_provider = provider.strip().lower()
        provider_changed = next_provider != (llm.provider or "").strip().lower()
        if provider_changed and base_url is None:
            llm.base_url = ""
        # A switch away from provider custom drops its instance binding
        # unless --instance-name names one again, so the role cannot keep
        # routing to the old custom instance (GAP-2235).
        if provider_changed and next_provider != "custom" and instance_name is None:
            llm.instance_name = ""
        llm.provider = next_provider
    elif not llm.provider:
        llm.provider = "anthropic"

    if model is not None:
        llm.model = model.strip()
    if region is not None:
        llm.region = region.strip()
    if instance_name is not None:
        llm.instance_name = instance_name.strip()

    is_local = llm.provider in _LOCAL_LLM_WIZARD_PROVIDERS
    if is_local:
        llm.api_key = ""
        llm.api_key_env = ""
        if base_url is not None:
            llm.base_url = base_url.strip()
        elif not llm.base_url:
            llm.base_url = _LOCAL_LLM_DEFAULT_BASE_URL.get(llm.provider, "")
    else:
        env_name = (api_key_env or llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV).strip()
        if not env_name:
            env_name = DEFENSECLAW_LLM_KEY_ENV
        if api_key:
            _save_secret_to_dotenv(env_name, api_key, data_dir)
        llm.api_key = ""
        llm.api_key_env = env_name
        if base_url is not None:
            llm.base_url = base_url.strip()

    if timeout is not None:
        llm.timeout = timeout
    elif not llm.timeout:
        llm.timeout = 30
    if max_retries is not None:
        llm.max_retries = max_retries
    elif not llm.max_retries:
        llm.max_retries = 2

    _apply_llm_provider_typed_flags(
        llm,
        bedrock_region=bedrock_region,
        bedrock_auth_mode=bedrock_auth_mode,
        bedrock_access_key_env=bedrock_access_key_env,
        bedrock_secret_key_env=bedrock_secret_key_env,
        bedrock_session_token_env=bedrock_session_token_env,
        bedrock_profile_name=bedrock_profile_name,
        bedrock_inference_profile=bedrock_inference_profile,
        bedrock_deployment_aliases=bedrock_deployment_aliases,
        vertex_project_id=vertex_project_id,
        vertex_region=vertex_region,
        vertex_auth_mode=vertex_auth_mode,
        vertex_service_account_json_env=vertex_service_account_json_env,
        azure_endpoint=azure_endpoint,
        azure_api_version=azure_api_version,
        azure_auth_mode=azure_auth_mode,
        azure_deployment_aliases=azure_deployment_aliases,
        tls_ca_cert_file=tls_ca_cert_file,
        insecure_skip_verify=insecure_skip_verify,
    )
    _settle_bedrock_model_and_region(llm)

    _clear_legacy_llm_fields(cfg)


# Short names people type for the Bedrock models the docs use. Anything else
# that is not a Bedrock id is refused before it is saved (GAP-2638).
_BEDROCK_HAIKU_4_5 = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
_BEDROCK_LUNA = "us.openai.gpt-5.6-luna"
_BEDROCK_SHORT_MODEL_NAMES = {
    "haiku-4.5": _BEDROCK_HAIKU_4_5,
    "haiku-4-5": _BEDROCK_HAIKU_4_5,
    "claude-haiku-4.5": _BEDROCK_HAIKU_4_5,
    "claude-haiku-4-5": _BEDROCK_HAIKU_4_5,
    "luna": _BEDROCK_LUNA,
    "gpt-5.6-luna": _BEDROCK_LUNA,
}
_BEDROCK_PROVIDERS = ("bedrock", "amazon-bedrock")


def _settle_bedrock_model_and_region(llm) -> None:
    """Give a Bedrock LLM block a real model id and a region (GAP-2638).

    ``--model haiku-4.5`` was saved as written, so the ping failed with
    LiteLLM's ``Unknown provider=None`` and every judge call would too. A
    known short name now becomes its full Bedrock id; any other value that is
    not a Bedrock id, an ARN or a ``--bedrock-deployment`` alias is refused.
    Without ``--bedrock-region`` the region came from nowhere, so doctor
    failed "bedrock configured without a region"; it is now taken from
    ``AWS_REGION``, then ``AWS_DEFAULT_REGION``, then ``us-east-1`` (the
    default the gateway's Bedrock client uses), saved and printed.
    """
    from defenseclaw.config import BedrockKeyConfig, is_bedrock_model_id  # noqa: PLC0415

    if (llm.provider or "").strip().lower() not in _BEDROCK_PROVIDERS:
        return
    if (llm.instance_name or "").strip():
        # A bound llm_providers entry names its own models and region; a
        # role-level region here would override the entry's.
        return
    prefix, sep, bare = (llm.model or "").partition("/")
    if not sep or prefix.lower() not in _BEDROCK_PROVIDERS:
        prefix, sep, bare = "", "", llm.model or ""
    aliases = llm.bedrock.deployment_aliases if llm.bedrock is not None else {}
    if bare and not is_bedrock_model_id(bare) and not bare.startswith("arn:") and bare not in aliases:
        full = _BEDROCK_SHORT_MODEL_NAMES.get(bare.strip().lower())
        if full is None:
            raise click.UsageError(
                f"{bare!r} is not an Amazon Bedrock model id. Give the full id or inference profile, "
                f"for example {_BEDROCK_HAIKU_4_5} or {_BEDROCK_LUNA}."
            )
        llm.model = f"{prefix}{sep}{full}"
        ux.subhead(f"Using the Bedrock model id {full} for {bare}.")
    if llm.bedrock is not None and (llm.bedrock.region or llm.region or "").strip():
        return
    if llm.bedrock is None and (llm.region or "").strip():
        return
    source = "AWS_REGION"
    region = (os.environ.get("AWS_REGION") or "").strip()
    if not region:
        source, region = "AWS_DEFAULT_REGION", (os.environ.get("AWS_DEFAULT_REGION") or "").strip()
    if not region:
        source, region = "the default", "us-east-1"
    if llm.bedrock is None:
        llm.bedrock = BedrockKeyConfig()
    llm.bedrock.region = region
    ux.subhead(f"Bedrock region {region} (from {source}); change it with --bedrock-region.")


def _apply_llm_inherit(cfg, *, inherit_from: str | None, target_path: str) -> None:
    """Copy a resolved component config into the unified or sub-block llm.

    ``target_path`` is either ``""`` (top-level ``cfg.llm``) or a component
    path accepted by :meth:`Config.resolve_llm` (e.g. ``"guardrail.judge"``).

    ``inherit_from`` selects the *source* component. The source's
    resolved fields (provider/model/api_key_env/base_url/region/
    instance_name and the provider-typed sub-blocks) are copied into the
    target block; further flag/prompt overrides win because they run
    after this step.
    """
    if not inherit_from:
        return
    try:
        src = cfg.resolve_llm(inherit_from)
    except Exception as exc:
        raise click.ClickException(f"--inherit-from {inherit_from!r}: could not resolve source: {exc}") from exc

    target_llm = _target_llm_block(cfg, target_path)
    target_llm.provider = src.provider or target_llm.provider
    target_llm.model = src.model or target_llm.model
    if src.api_key_env:
        target_llm.api_key_env = src.api_key_env
    if getattr(src, "base_url", ""):
        target_llm.base_url = src.base_url
    if getattr(src, "region", ""):
        target_llm.region = src.region
    if getattr(src, "instance_name", ""):
        target_llm.instance_name = src.instance_name
    for attr in ("bedrock", "vertex", "azure", "tls"):
        src_val = getattr(src, attr, None)
        if src_val is not None:
            setattr(target_llm, attr, _clone_dataclass(src_val))


def _maybe_inherit_existing_llm(cfg, *, target_path: str, inherit_from: str | None) -> dict[str, Any] | None:
    """Wrapper around :func:`_apply_llm_inherit` for the interactive
    path: applies the flag if present, otherwise runs the
    :func:`preflight_inherit` two-panel card with per-candidate ping
    and a four-option menu (Inherit / Partial / Reconfigure / Back).

    Returns the preflight result dict so the caller can act on
    ``"partial"`` (re-prompt only the changed field) or ``"back"``
    (abort the wizard) — or ``None`` when ``inherit_from`` was already
    supplied / no candidates exist.
    """
    if inherit_from:
        _apply_llm_inherit(cfg, inherit_from=inherit_from, target_path=target_path)
        return None
    try:
        from defenseclaw.commands._llm_picker import (  # noqa: PLC0415
            preflight_inherit,
        )
    except ImportError:
        return None
    target = _target_llm_block(cfg, target_path)
    # If the target is already populated, don't badger the operator —
    # they ran the wizard with the intent to *update* the block.
    if (target.provider or "").strip() or (target.model or "").strip():
        return None
    result = preflight_inherit(cfg, target_path=target_path)
    if not result:
        return None
    action = result.get("action")
    src = result.get("source_path") or ""
    if action == "back":
        raise click.Abort()
    if action == "reconfigure":
        return result
    if src:
        # Both "inherit" and "partial" copy first; "partial" causes
        # the caller to immediately re-prompt for the model.
        _apply_llm_inherit(cfg, inherit_from=src, target_path=target_path)
        ux.ok(f"inherited from {src}")
    return result


def _target_llm_block(cfg, target_path: str):
    """Return the mutable :class:`LLMConfig` for ``target_path``.

    Supports ``""`` (top-level), ``"guardrail"``, ``"guardrail.judge"``,
    ``"scanners.skill"``, ``"scanners.mcp"``, and ``"scanners.plugin"``.
    """
    if not target_path:
        return cfg.llm
    if target_path == "guardrail":
        return cfg.guardrail.llm
    if target_path == "guardrail.judge":
        return cfg.guardrail.judge.llm
    if target_path == "scanners.skill":
        return cfg.scanners.skill_scanner.llm
    if target_path == "scanners.mcp":
        return cfg.scanners.mcp_scanner.llm
    if target_path == "scanners.plugin":
        return cfg.scanners.plugin_llm
    raise click.ClickException(f"unknown llm target path: {target_path!r}")


def _clone_dataclass(value):
    """Best-effort copy of a dataclass instance (provider-typed blocks)."""
    from dataclasses import replace  # noqa: PLC0415

    try:
        return replace(value)
    except TypeError:
        return value


def _apply_llm_provider_typed_flags(
    llm,
    *,
    bedrock_region: str | None = None,
    bedrock_auth_mode: str | None = None,
    bedrock_access_key_env: str | None = None,
    bedrock_secret_key_env: str | None = None,
    bedrock_session_token_env: str | None = None,
    bedrock_profile_name: str | None = None,
    bedrock_inference_profile: str | None = None,
    bedrock_deployment_aliases: tuple[str, ...] = (),
    vertex_project_id: str | None = None,
    vertex_region: str | None = None,
    vertex_auth_mode: str | None = None,
    vertex_service_account_json_env: str | None = None,
    azure_endpoint: str | None = None,
    azure_api_version: str | None = None,
    azure_auth_mode: str | None = None,
    azure_deployment_aliases: tuple[str, ...] = (),
    tls_ca_cert_file: str | None = None,
    insecure_skip_verify: bool = False,
) -> None:
    """Populate the provider-typed sub-blocks on ``llm`` from CLI flags.

    Initializes the nested dataclass lazily so a config that doesn't
    use Bedrock/Vertex/Azure stays free of empty sub-blocks (and is
    pruned by :func:`config._strip_empty_llm` on save).
    """
    from defenseclaw.config import (  # noqa: PLC0415
        AzureKeyConfig,
        BedrockKeyConfig,
        LLMTLSConfig,
        VertexKeyConfig,
    )

    bedrock_touched = any(
        v not in (None, "")
        for v in (
            bedrock_region,
            bedrock_auth_mode,
            bedrock_access_key_env,
            bedrock_secret_key_env,
            bedrock_session_token_env,
            bedrock_profile_name,
            bedrock_inference_profile,
        )
    ) or bool(bedrock_deployment_aliases)
    if bedrock_touched:
        if llm.bedrock is None:
            llm.bedrock = BedrockKeyConfig()
        b = llm.bedrock
        if bedrock_region is not None:
            b.region = bedrock_region.strip()
        if bedrock_auth_mode is not None:
            b.auth_mode = bedrock_auth_mode.strip().lower()
        if bedrock_access_key_env is not None:
            b.access_key_env = bedrock_access_key_env.strip()
        if bedrock_secret_key_env is not None:
            b.secret_key_env = bedrock_secret_key_env.strip()
        if bedrock_session_token_env is not None:
            b.session_token_env = bedrock_session_token_env.strip()
        if bedrock_profile_name is not None:
            b.profile_name = bedrock_profile_name.strip()
        if bedrock_inference_profile is not None:
            b.inference_profile = bedrock_inference_profile.strip()
        for raw in bedrock_deployment_aliases:
            if "=" not in raw:
                raise click.BadParameter(f"--bedrock-deployment expects ``alias=model`` (got {raw!r})")
            mname, _, dname = raw.partition("=")
            mname, dname = mname.strip(), dname.strip()
            if not mname or not dname:
                raise click.BadParameter(f"--bedrock-deployment both sides required (got {raw!r})")
            b.deployment_aliases[mname] = dname

    vertex_touched = any(
        v not in (None, "")
        for v in (vertex_project_id, vertex_region, vertex_auth_mode, vertex_service_account_json_env)
    )
    if vertex_touched:
        if llm.vertex is None:
            llm.vertex = VertexKeyConfig()
        v = llm.vertex
        if vertex_project_id is not None:
            v.project_id = vertex_project_id.strip()
        if vertex_region is not None:
            v.region = vertex_region.strip()
        if vertex_auth_mode is not None:
            v.auth_mode = vertex_auth_mode.strip().lower()
        if vertex_service_account_json_env is not None:
            v.service_account_json_env = vertex_service_account_json_env.strip()

    azure_touched = any(v not in (None, "") for v in (azure_endpoint, azure_api_version, azure_auth_mode)) or bool(
        azure_deployment_aliases
    )
    if azure_touched:
        if llm.azure is None:
            llm.azure = AzureKeyConfig()
        a = llm.azure
        if azure_endpoint is not None:
            a.endpoint = azure_endpoint.strip()
        if azure_api_version is not None:
            a.api_version = azure_api_version.strip()
        if azure_auth_mode is not None:
            a.auth_mode = azure_auth_mode.strip().lower()
        for raw in azure_deployment_aliases:
            if "=" not in raw:
                raise click.BadParameter(f"--azure-deployment-alias expects ``model=deployment`` (got {raw!r})")
            mname, _, dname = raw.partition("=")
            mname, dname = mname.strip(), dname.strip()
            if not mname or not dname:
                raise click.BadParameter(f"--azure-deployment-alias both sides required (got {raw!r})")
            a.deployment_aliases[mname] = dname

    tls_touched = bool(tls_ca_cert_file) or insecure_skip_verify
    if tls_touched:
        if insecure_skip_verify and tls_ca_cert_file:
            raise click.BadParameter("--insecure-skip-verify and --tls-ca-cert-file are mutually exclusive.")
        if llm.tls is None:
            llm.tls = LLMTLSConfig()
        if tls_ca_cert_file:
            if not os.path.isfile(tls_ca_cert_file):
                raise click.BadParameter(f"--tls-ca-cert-file: not found: {tls_ca_cert_file!r}")
            with open(tls_ca_cert_file, encoding="utf-8") as f:
                pem = f.read()
            if "BEGIN CERTIFICATE" not in pem:
                raise click.BadParameter(f"--tls-ca-cert-file: {tls_ca_cert_file!r} is not a PEM certificate")
            llm.tls.ca_cert_pem = pem
            # A later CA pin replaces a prior skip-verify opt-in (F-0141).
            llm.tls.insecure_skip_verify = False
        if insecure_skip_verify:
            llm.tls.insecure_skip_verify = True
            ux.warn(
                "--insecure-skip-verify enabled for llm.tls; the gateway will trust "
                "ANY server certificate. Use only in trusted labs."
            )


def _run_llm_ping(resolved) -> None:
    """Call :func:`defenseclaw.llm.ping` against a resolved LLMConfig
    and print the outcome. Errors are caught so a flaky network does
    not block the wizard save.
    """
    try:
        from defenseclaw import llm as llm_mod  # noqa: PLC0415
    except Exception as exc:
        ux.warn(f"llm.ping unavailable: {exc}")
        return
    ok, msg = llm_mod.ping(resolved)
    if ok:
        ux.ok(f"llm ping: {msg}")
    else:
        ux.warn(f"llm ping failed: {msg}")


def _clear_legacy_llm_fields(cfg) -> None:
    """Zero out v4-era LLM fields after a successful wizard write.

    Idempotent. Only called once the caller has populated ``cfg.llm``.
    """
    il = getattr(cfg, "inspect_llm", None)
    if il is not None:
        il.provider = ""
        il.model = ""
        il.api_key = ""
        il.api_key_env = ""
        il.base_url = ""
        il.timeout = 0
        il.max_retries = 0
    # Top-level v4 fallbacks.
    if hasattr(cfg, "default_llm_model"):
        cfg.default_llm_model = ""
    if hasattr(cfg, "default_llm_api_key_env"):
        cfg.default_llm_api_key_env = ""


# Back-compat alias: older call sites (and any out-of-tree scripts)
# still reference _configure_inspect_llm. Kept as a thin shim; both
# spellings write to the unified block now.
def _configure_inspect_llm(llm, data_dir: str) -> None:  # pragma: no cover
    """DEPRECATED: use :func:`_configure_llm` with the full Config.

    Retained so external callers (e.g. TUI shelling out to Python) keep
    working during the migration window. Mutates the provided LLMConfig
    directly; cannot clean up legacy ``inspect_llm`` fields because it
    doesn't have the parent Config in hand.
    """
    from defenseclaw.guardrail import detect_api_key_env

    default_provider = llm.provider if llm.provider in _WIZARD_LLM_PROVIDERS else "anthropic"
    llm.provider = click.prompt(
        "  LLM provider",
        type=click.Choice(_WIZARD_LLM_PROVIDERS),
        default=default_provider,
    )
    llm.model = click.prompt("  LLM model name", default=llm.model or "", show_default=bool(llm.model))
    if llm.provider in _LOCAL_LLM_WIZARD_PROVIDERS:
        default_base = llm.base_url or _LOCAL_LLM_DEFAULT_BASE_URL.get(llm.provider, "")
        llm.base_url = click.prompt(f"  {llm.provider} base URL", default=default_base)
        llm.api_key = ""
        llm.api_key_env = ""
    else:
        env_name = detect_api_key_env(f"{llm.provider}/{llm.model}")
        _prompt_and_save_secret(env_name, llm.api_key, data_dir)
        llm.api_key = ""
        llm.api_key_env = env_name
        llm.base_url = click.prompt(
            "  LLM base URL (leave blank to use provider default)",
            default=llm.base_url or "",
            show_default=bool(llm.base_url),
        )
    llm.timeout = click.prompt("  LLM timeout (seconds)", type=int, default=llm.timeout or 30)
    llm.max_retries = click.prompt("  LLM max retries", type=int, default=llm.max_retries or 2)


def _configure_cisco_ai_defense(aid, data_dir: str) -> None:
    """Prompt for shared cisco_ai_defense settings (endpoint, API key).

    The API key is stored in ~/.defenseclaw/.env, not in config.yaml.
    """
    aid.endpoint = click.prompt(
        "  Cisco AI Defense endpoint URL",
        default=aid.endpoint,
    )
    _prompt_and_save_secret("CISCO_AI_DEFENSE_API_KEY", aid.api_key, data_dir)
    aid.api_key = ""
    aid.api_key_env = "CISCO_AI_DEFENSE_API_KEY"


def _prompt_and_save_secret(
    env_name: str,
    current: str,
    data_dir: str,
    *,
    _pending_secrets: list[_PendingGuardrailSecret] | None = None,
) -> None:
    """Prompt for a secret, save it to ~/.defenseclaw/.env, and set it in os.environ.

    The value is never returned — callers should store only the *env var name*
    in config.yaml (via the corresponding ``*_env`` field).
    """
    dotenv_path = os.path.join(data_dir, ".env")
    dotenv_val = _load_dotenv(dotenv_path).get(env_name, "")
    env_val = os.environ.get(env_name, "")
    effective = current or env_val or dotenv_val
    if effective:
        hint = _mask(effective)
    else:
        hint = "(not set)"
    val = click.prompt(
        f"  {env_name} [{hint}]",
        default="",
        show_default=False,
        hide_input=True,
    )
    secret = val or effective
    if secret:
        if _pending_secrets is None:
            _save_secret_to_dotenv(env_name, secret, data_dir)
        else:
            if not dotenv_key_is_valid(env_name):
                raise DotenvValueError(f"invalid dotenv key: {env_name!r}")
            sanitize_dotenv_value(secret, key=env_name)
            for pending in _pending_secrets:
                if pending.env_name == env_name:
                    pending.clear()
            _pending_secrets[:] = [pending for pending in _pending_secrets if pending.env_name != env_name]
            _pending_secrets.append(_PendingGuardrailSecret(env_name, secret))


def _mask(key: str) -> str:
    # Last four only, like keys set/list (GAP-1133, GAP-1366).
    if len(key) <= 8:
        return "****"
    return "..." + key[-4:]


def _llm_current_summary(cfg, target_path: str, llm) -> str:
    """'provider=..., model=..., ...' for the setup llm header (GAP-1730).

    Keyless Bedrock auth (instance_role, profile, iam_credentials) and local
    runtimes take no API key, so the header names the auth mode instead of
    an api_key_env the LLM never reads.
    """
    resolved = cfg.resolve_llm(target_path)
    parts: list[str] = []
    provider = resolved.provider or llm.provider
    if provider:
        parts.append(f"provider={provider}")
    parts.append(f"model={llm.model}")
    keyless = resolved.keyless_auth_mode()
    if keyless:
        region = (resolved.bedrock.region if resolved.bedrock else "") or resolved.region
        if region:
            parts.append(f"region={region}")
        parts.append(f"auth={keyless} (AWS credentials, no API key)")
    elif resolved.needs_api_key():
        parts.append(f"api_key_env={resolved.api_key_env or llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV}")
    return ", ".join(parts)


def _llm_key_state(resolved, key_val: str) -> str:
    """Masked key, or why no key is needed, for the setup llm summary."""
    if key_val:
        return _mask(key_val)
    keyless_mode = resolved.keyless_auth_mode()
    if keyless_mode:
        return f"(not needed: bedrock auth_mode={keyless_mode} uses AWS credentials)"
    return "(not set)"


def _parse_dotenv_lines(lines) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
            v = v[1:-1]
        if k:
            result[k] = v
    return result


def _parse_dotenv_snapshot(payload: bytes | None) -> dict[str, str]:
    if payload is None:
        return {}
    return _parse_dotenv_lines(payload.decode().splitlines())


def _load_dotenv(path: str) -> dict[str, str]:
    """Read a KEY=VALUE .env file into a dict."""
    try:
        with open(path) as f:
            return _parse_dotenv_lines(f)
    except FileNotFoundError:
        return {}


def _snapshot_regular_file(path: str, *, what: str) -> tuple[bytes | None, int | None]:
    reject_symlink(path, what=what)
    try:
        _ensure_regular_file(os.lstat(path).st_mode, path)
    except FileNotFoundError:
        return None, None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, "rb") as handle:
        file_stat = os.fstat(handle.fileno())
        _ensure_regular_file(file_stat.st_mode, path)
        mode = file_stat.st_mode & 0o777
        return handle.read(), mode


def _restore_regular_file_snapshot(path: str, payload: bytes | None, mode: int | None, *, what: str) -> None:
    if payload is None:
        try:
            _ensure_regular_file(os.lstat(path).st_mode, path)
            os.unlink(path)
        except FileNotFoundError:
            pass
        return
    reject_symlink(path, what=what)
    try:
        _ensure_regular_file(os.lstat(path).st_mode, path)
    except FileNotFoundError:
        pass
    restored_mode = mode if mode is not None else 0o600
    atomic_write_private_bytes(path, payload)
    if os.name != "nt":
        os.chmod(path, restored_mode)


def _ensure_regular_file(mode: int, path: str) -> None:
    if not stat.S_ISREG(mode):
        raise OSError(f"file is not a regular file: {path}")


def _snapshot_dotenv(path: str) -> tuple[bytes | None, int | None]:
    """Capture exact dotenv bytes and mode for transactional rollback."""
    return _snapshot_regular_file(path, what="dotenv file")


def _restore_dotenv_snapshot(path: str, payload: bytes | None, mode: int | None) -> None:
    """Restore a dotenv snapshot without normalizing comments or quoting."""
    _restore_regular_file_snapshot(path, payload, mode, what="dotenv file")


def _write_dotenv(path: str, entries: dict[str, str]) -> None:
    with locked_file_update(path):
        _write_dotenv_locked(path, entries)


def _write_dotenv_locked(path: str, entries: dict[str, str]) -> None:
    """Write entries to a .env file with owner-only access.

    Note: ``O_CREAT`` only applies the ``0o600`` mode on *initial*
    creation. Tighten the open descriptor before writing so repeat runs also
    converge on POSIX 0600 or the equivalent protected Windows DACL.
    """
    lines = [f"{key}={sanitize_dotenv_value(value, key=key)}".encode() for key, value in sorted(entries.items())]
    # A symlink or special file is refused by the write below, not read here.
    existing = None
    if os.path.isfile(path) and not os.path.islink(path):
        existing, _mode = _snapshot_dotenv(path)
    atomic_write_private_bytes(path, serialize_dotenv(lines, existing))


def _load_config_for_data_dir(data_dir: str):
    old_home = os.environ.get("DEFENSECLAW_HOME")
    os.environ["DEFENSECLAW_HOME"] = data_dir
    try:
        return load_config()
    finally:
        if old_home is None:
            os.environ.pop("DEFENSECLAW_HOME", None)
        else:
            os.environ["DEFENSECLAW_HOME"] = old_home


def _config_trusted_bin_prefixes(cfg) -> list[str]:
    ai = getattr(cfg, "ai_discovery", None)
    values = getattr(ai, "trusted_binary_prefixes", []) if ai is not None else []
    return [str(p).strip() for p in (values or []) if str(p).strip()]


def _set_config_trusted_bin_prefixes(
    cfg,
    prefixes: list[str],
    *,
    locked_path: str | None = None,
) -> None:
    ai = getattr(cfg, "ai_discovery", None)
    if ai is None:
        return
    deduped: list[str] = []
    seen: set[str] = set()
    for raw in prefixes:
        resolved, _err = agent_discovery.validate_trusted_prefix(raw)
        entry = resolved or str(raw).strip()
        key = agent_discovery._path_key(entry) if entry else ""
        if not key or key in seen:
            continue
        seen.add(key)
        deduped.append(entry)
    ai.trusted_binary_prefixes = deduped
    if locked_path is None:
        cfg.save()
    else:
        cfg._save_locked(locked_path)


def _add_trusted_bin_prefix(prefix: str, data_dir: str, cfg=None) -> bool:
    """Add a directory to ai_discovery.trusted_binary_prefixes in config.yaml."""
    if any(ch in prefix for ch in ("\n", "\r", "\x00")):
        raise DotenvValueError("trusted binary prefix contains a control character")
    cfg = cfg or _load_config_for_data_dir(data_dir)
    parts = _config_trusted_bin_prefixes(cfg)
    resolved, _err = agent_discovery.validate_trusted_prefix(prefix)
    entry = resolved or prefix
    prefix_key = agent_discovery._path_key(os.path.realpath(os.path.abspath(entry)))
    added = not any(agent_discovery._path_key(os.path.realpath(os.path.abspath(part))) == prefix_key for part in parts)
    if added:
        parts.append(entry)
        _set_config_trusted_bin_prefixes(cfg, parts)
    return added


# ---------------------------------------------------------------------------
# `defenseclaw setup trusted-paths` — manage the binary-discovery allow-list.
#
# Built-in defaults are the prefixes setup itself admits
# (agent_selection._builtin_setup_trusted_prefixes, resolved from the account's
# own token) and are read-only here; a passive-discovery default setup does not
# admit is listed apart and can still be added (GAP-0866). New operator additions persist to config.yaml under
# ai_discovery.trusted_binary_prefixes. Legacy .env / process env entries are
# still listed and honored for backward compatibility.
# ---------------------------------------------------------------------------


def _trusted_prefix_status(resolved: str) -> str:
    """Classify a resolved prefix for trusted-paths list output."""
    if not os.path.exists(resolved):
        return "missing"
    if not os.path.isdir(resolved):
        return "not-a-dir"
    _path, error = agent_discovery.validate_trusted_prefix(resolved)
    if error:
        if "write access" in error or "writable" in error:
            return "unsafe-permissions"
        return "error"
    return "ok"


def _setup_default_prefixes() -> tuple[str, ...]:
    """The built-in prefixes setup admits, which is what "trusted by default" means."""
    from defenseclaw.agent_selection import _builtin_setup_trusted_prefixes

    return _builtin_setup_trusted_prefixes()


def _default_resolved_prefixes() -> set[str]:
    """Resolved absolute paths of the built-in (non-removable) defaults."""
    out: set[str] = set()
    for raw in _setup_default_prefixes():
        resolved, _ = agent_discovery.validate_trusted_prefix(raw)
        if resolved:
            out.add(resolved)
    return out


def _configured_resolved_prefix_keys(cfg) -> set[str]:
    """Canonical comparison keys explicitly owned by config.yaml."""
    out: set[str] = set()
    for raw in _config_trusted_bin_prefixes(cfg):
        resolved, _ = agent_discovery.validate_trusted_prefix(raw)
        if resolved:
            out.add(agent_discovery._path_key(resolved))
    return out


def _collect_trusted_prefixes(data_dir: str, cfg=None) -> list[dict[str, object]]:
    """Unified trusted-prefix view: built-in defaults + config + legacy env."""
    cfg = cfg or _load_config_for_data_dir(data_dir)
    dotenv_path = os.path.join(data_dir, ".env")
    config_file = _config_trusted_bin_prefixes(cfg)
    env_file_raw = _load_dotenv(dotenv_path).get("DEFENSECLAW_TRUSTED_BIN_PREFIXES", "")
    env_file = [p.strip() for p in env_file_raw.split(os.pathsep) if p.strip()]
    proc_raw = envvars.lookup("DEFENSECLAW_TRUSTED_BIN_PREFIXES") or ""
    proc = [p.strip() for p in proc_raw.split(os.pathsep) if p.strip()]
    env_only = [p for p in proc if p not in env_file and p not in config_file]

    rows: list[dict[str, object]] = []
    seen: set[str] = set()

    def _push(raw: str, source: str, removable: bool) -> None:
        resolved, _err = agent_discovery.validate_trusted_prefix(raw)
        key = agent_discovery._path_key(resolved) if resolved else ""
        if not key or key in seen:
            return
        seen.add(key)
        rows.append(
            {
                "path": raw,
                "resolved": resolved,
                "source": source,
                "status": _trusted_prefix_status(resolved),
                "removable": removable,
            }
        )

    # Operator provenance wins when a configured path later becomes a
    # built-in default (for example after the Windows HOME/profile changes).
    # Keeping the config row visible also keeps the explicit entry removable.
    for raw in config_file:
        _push(raw, "config", True)
    for raw in _setup_default_prefixes():
        _push(raw, "default", False)
    for raw in agent_discovery._builtin_trusted_bin_prefixes():
        _push(raw, "discovery default", False)
    for raw in env_file:
        _push(raw, "legacy .env", True)
    for raw in env_only:
        _push(raw, "env", False)
    return rows


# The gateway route for each connector's hook endpoint (Go HookAPIPath()).
# Only Claude Code's route differs from its connector name.
_HOOK_API_ROUTE_NAMES = {"claudecode": "claude-code"}


def _hook_api_path(connector: str) -> str:
    return f"/api/v1/{_HOOK_API_ROUTE_NAMES.get(connector, connector)}/hook"


def _emit_trusted_path_result(as_json: bool, *, ok: bool, path: str, message: str) -> None:
    if as_json:
        click.echo(_json.dumps({"ok": ok, "path": path, "message": message}, indent=2))
    elif ok:
        ux.ok(f"{message}: {path}" if path else message)
    else:
        ux.err(f"{message}: {path}" if path else message)


@setup.group("trusted-paths")
@click.pass_context
def trusted_paths(ctx: click.Context) -> None:
    """Manage directories DefenseClaw trusts for connector-binary discovery.

    Action-mode setup reads a connector's version by executing its binary, but
    only when that binary lives under a trusted prefix — a guard against a
    hostile binary planted on $PATH. Built-in defaults cover system and
    Homebrew locations; trust additional roots here for bespoke installs.
    Additions persist to ~/.defenseclaw/config.yaml under ai_discovery.trusted_binary_prefixes.
    """
    app = ctx.find_object(AppContext)
    if (
        app is not None
        and app.preinit_setup_bootstrap
        and ctx.invoked_subcommand not in {"add", "list", "remove"}
    ):
        _exit_not_initialized(ctx)


@trusted_paths.command("list")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON instead of a table.")
@pass_ctx
def trusted_paths_list(app: AppContext, as_json: bool) -> None:
    """List trusted binary prefixes (built-in defaults + operator-added)."""
    rows = _collect_trusted_prefixes(app.cfg.data_dir, cfg=app.cfg)
    if as_json:
        click.echo(_json.dumps(rows, indent=2))
        return
    if not rows:
        click.echo(f"  {ux.dim('No trusted prefixes configured.')}")
        return
    click.echo()
    src_w = max(len(str(r["source"])) for r in rows)
    st_w = max(len(str(r["status"])) for r in rows)
    for r in rows:
        mark = "✓" if r["status"] == "ok" else "✗"
        source = str(r["source"]).ljust(src_w)
        status = str(r["status"]).ljust(st_w)
        line = f"  {mark}  {ux.dim(source)}  {status}  {r['resolved']}"
        if r["removable"]:
            line += f"  {ux.dim('(removable)')}"
        click.echo(line)
    click.echo()
    click.echo(f"  {ux.dim('Add with: defenseclaw setup trusted-paths add <dir>')}")
    click.echo()


@trusted_paths.command("add")
@click.argument("directory")
@click.option("--force", is_flag=True, help="Record the path even when it is missing or has unsafe permissions.")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON instead of text.")
@pass_ctx
def trusted_paths_add(app: AppContext, directory: str, force: bool, as_json: bool) -> None:
    """Trust DIRECTORY for connector-binary discovery (persisted to config.yaml)."""
    resolved, err = agent_discovery.validate_trusted_prefix(directory)
    if not resolved:
        _emit_trusted_path_result(as_json, ok=False, path=directory, message=f"invalid path ({err})")
        click.get_current_context().exit(1)
    resolved_key = agent_discovery._path_key(resolved)
    explicitly_configured = resolved_key in _configured_resolved_prefix_keys(app.cfg)
    default_keys = {
        agent_discovery._path_key(path) for path in _default_resolved_prefixes()
    }
    if resolved_key in default_keys and not explicitly_configured:
        if err:
            # Setup refuses this folder whatever the list says, so "already
            # trusted" would send the person back to the same refusal.
            _emit_trusted_path_result(
                as_json,
                ok=False,
                path=resolved,
                message=f"a built-in prefix, but setup will not trust it until this is fixed: {err}",
            )
            click.get_current_context().exit(1)
        _emit_trusted_path_result(as_json, ok=True, path=resolved, message="already trusted by default; nothing to do")
        return
    if err and not force:
        _emit_trusted_path_result(
            as_json,
            ok=False,
            path=resolved,
            message=f"refusing to trust ({err}); re-run with --force to override",
        )
        click.get_current_context().exit(1)
    added = _add_trusted_bin_prefix(resolved, app.cfg.data_dir, cfg=app.cfg)
    message = "added to trusted prefixes" if added else "already an operator-added trusted prefix"
    if err and force:
        message += f" (forced despite: {err})"
    _emit_trusted_path_result(as_json, ok=True, path=resolved, message=message)


@trusted_paths.command("remove")
@click.argument("directory")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON instead of text.")
@pass_ctx
def trusted_paths_remove(app: AppContext, directory: str, as_json: bool) -> None:
    """Remove an operator-added trusted prefix (never a built-in default)."""
    resolved, _err = agent_discovery.validate_trusted_prefix(directory)
    resolved_key = agent_discovery._path_key(resolved) if resolved else ""
    explicitly_configured = resolved_key in _configured_resolved_prefix_keys(app.cfg)
    default_keys = {
        agent_discovery._path_key(path) for path in _default_resolved_prefixes()
    }
    if resolved_key in default_keys and not explicitly_configured:
        _emit_trusted_path_result(
            as_json, ok=False, path=resolved, message="refusing to remove a built-in default prefix"
        )
        click.get_current_context().exit(1)
    data_dir = app.cfg.data_dir
    target = (directory or "").strip()
    dotenv_path = os.path.join(data_dir, ".env")
    config_file = str(config_path_for_data_dir(data_dir))
    with locked_config_yaml(config_file), locked_file_update(dotenv_path):
        removed = _remove_trusted_path_files_locked(app, target, resolved, dotenv_path, config_file)

    process_entries = [
        value.strip()
        for value in (envvars.lookup("DEFENSECLAW_TRUSTED_BIN_PREFIXES") or "").split(os.pathsep)
        if value.strip()
    ]
    kept_process = [
        value
        for value in process_entries
        if value != target and agent_discovery.validate_trusted_prefix(value)[0] != resolved
    ]
    if len(kept_process) != len(process_entries):
        if kept_process:
            os.environ["DEFENSECLAW_TRUSTED_BIN_PREFIXES"] = os.pathsep.join(kept_process)
        else:
            os.environ.pop("DEFENSECLAW_TRUSTED_BIN_PREFIXES", None)
        removed = True

    if not removed:
        _emit_trusted_path_result(
            as_json,
            ok=False,
            path=resolved,
            message="not an operator-added trusted prefix; nothing to remove",
        )
        click.get_current_context().exit(1)
    _emit_trusted_path_result(as_json, ok=True, path=resolved, message="removed from trusted prefixes")


def _remove_trusted_path_files_locked(
    app: AppContext,
    target: str,
    resolved: str,
    dotenv_path: str,
    config_file: str,
) -> bool:
    """Update config and dotenv while both sibling locks remain held."""

    config_entries = _config_trusted_bin_prefixes(app.cfg)
    kept_config = [
        entry
        for entry in config_entries
        if entry != target and agent_discovery.validate_trusted_prefix(entry)[0] != resolved
    ]
    dotenv_snapshot, dotenv_mode = _snapshot_dotenv(dotenv_path)
    existing = _parse_dotenv_snapshot(dotenv_snapshot)
    current = existing.get("DEFENSECLAW_TRUSTED_BIN_PREFIXES", "")
    entries = [p.strip() for p in current.split(os.pathsep) if p.strip()]
    kept = [e for e in entries if e != target and agent_discovery.validate_trusted_prefix(e)[0] != resolved]
    config_changed = len(kept_config) != len(config_entries)
    dotenv_changed = len(kept) != len(entries)
    if dotenv_changed:
        new_val = os.pathsep.join(kept)
        if new_val:
            existing["DEFENSECLAW_TRUSTED_BIN_PREFIXES"] = new_val
        else:
            existing.pop("DEFENSECLAW_TRUSTED_BIN_PREFIXES", None)

    removed = config_changed or dotenv_changed
    try:
        if dotenv_changed:
            _write_dotenv_locked(dotenv_path, existing)
        if config_changed:
            _set_config_trusted_bin_prefixes(app.cfg, kept_config, locked_path=config_file)
    except BaseException:
        rollback_error = None
        if dotenv_changed:
            try:
                _restore_dotenv_snapshot(dotenv_path, dotenv_snapshot, dotenv_mode)
            except BaseException as exc:
                if rollback_error is None:
                    rollback_error = exc
        if config_changed:
            ai = getattr(app.cfg, "ai_discovery", None)
            if ai is not None:
                ai.trusted_binary_prefixes = config_entries
        if rollback_error is not None:
            raise rollback_error
        raise
    return removed


def _emit_untrusted_prefix_setup_hints(resolved_binary: str, parent: str) -> None:
    """Actionable remediation when action-mode setup cannot probe a connector binary."""
    ux.subhead(f"  Binary resolves to: {resolved_binary}")
    ux.subhead(f"  Trust it with: defenseclaw setup trusted-paths add {parent}")
    ux.subhead(f"  `trusted-paths add` writes {config_path_for_data_dir()} (ai_discovery.trusted_binary_prefixes).")


def _echo_summary_rows(rows: list[tuple[str, str, str]]) -> None:
    """Print "section.key: value" rows with every value in one column (GAP-2568).

    Padding only the key left values of a longer section (scanners.mcp_scanner)
    to the right of a shorter one (cisco_ai_defense, llm).
    """
    labels = [f"{section}.{key}:" for section, key, _ in rows]
    width = max((len(label) for label in labels), default=0)
    for label, (_, _, val) in zip(labels, rows):
        click.echo(f"    {label:<{width}s} {val}")
    click.echo()


def _print_summary(sc, llm, aid, data_dir: str | None = None) -> None:
    click.echo()
    click.echo(f"  Saved to {config_path_for_data_dir(data_dir)}")
    click.echo()

    rows: list[tuple[str, str, str]] = [
        ("scanners.skill_scanner", "use_behavioral", str(sc.use_behavioral).lower()),
        ("scanners.skill_scanner", "use_llm", str(sc.use_llm).lower()),
    ]
    if sc.use_llm:
        rows.append(("llm", "provider", llm.provider))
        if llm.model:
            rows.append(("llm", "model", llm.model))
        rows.append(("scanners.skill_scanner", "enable_meta", str(sc.enable_meta).lower()))
        if sc.llm_consensus_runs > 0:
            rows.append(("scanners.skill_scanner", "llm_consensus_runs", str(sc.llm_consensus_runs)))
        api_key = llm.resolved_api_key()
        if api_key:
            rows.append(("llm", "api_key_env", llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV))
        if llm.base_url:
            rows.append(("llm", "base_url", llm.base_url))
    if sc.use_trigger:
        rows.append(("scanners.skill_scanner", "use_trigger", "true"))
    if scanner_settings.virustotal_enabled(sc):
        rows.append(("scanners.skill_scanner", "analyzers.virustotal", "on"))
    if scanner_settings.aidefense_enabled(sc):
        rows.append(("scanners.skill_scanner", "analyzers.aidefense", "on"))
        rows.append(("cisco_ai_defense", "endpoint", aid.endpoint))
    if scanner_settings.osv_enabled(sc):
        rows.append(("scanners.skill_scanner", "analyzers.osv", "on"))
    rows.append(("scanners.skill_scanner", "policy", scanner_settings.effective_policy(sc)))
    rows.append(("scanners.skill_scanner", "fail_on_severity", scanner_settings.effective_fail_on_severity(sc)))
    rows.append(("scanners.skill_scanner", "review_queue_min", scanner_settings.effective_review_queue_min(sc)))
    if sc.lenient:
        rows.append(("scanners.skill_scanner", "lenient", "true"))

    _echo_summary_rows(rows)


def _apply_scanner_llm_flags(llm, provider: str | None, model: str | None, base_url: str | None) -> None:
    """Write the scanner wizards' judge flags to the shared ``llm:`` block.

    ``openai-compatible`` is an OpenAI-shaped endpoint (a gateway or a
    proxy) and needs ``--llm-base-url``; ``vllm`` defaults to the local
    server's URL.
    """
    if provider == "openai-compatible":
        if not base_url:
            raise click.UsageError("--llm-provider openai-compatible needs --llm-base-url")
        llm.provider = "openai"
    elif provider is not None:
        llm.provider = provider
        if base_url is None:
            base_url = _LOCAL_LLM_DEFAULT_BASE_URL.get(provider, "")
    if model is not None:
        llm.model = model
    if base_url is not None:
        llm.base_url = base_url


def _set_skill_virustotal(sc, enabled: bool) -> None:
    """analyzers.virustotal.enabled and the variable that holds its key."""
    sc.analyzers.virustotal.enabled = enabled
    if enabled and not sc.analyzers.virustotal.api_key_env:
        sc.analyzers.virustotal.api_key_env = "VIRUSTOTAL_API_KEY"
    if not enabled:
        sc.analyzers.virustotal.api_key_env = ""


def _set_skill_aidefense(sc, enabled: bool) -> None:
    sc.analyzers.aidefense.enabled = enabled


# ---------------------------------------------------------------------------
# setup mcp-scanner
# ---------------------------------------------------------------------------


@setup.command("mcp-scanner")
@click.option(
    "--analyzers",
    default=None,
    help="Comma-separated analyzer list (yara,api,llm,behavioral,readiness); auto picks YARA plus a ready LLM",
)
@click.option(
    "--llm-provider",
    default=None,
    type=click.Choice(list(_SCANNER_LLM_PROVIDERS)),
    help="Judge LLM provider (any `setup llm` provider, or openai-compatible)",
)
@click.option("--llm-model", default=None, help="LLM model for semantic analysis")
@click.option("--llm-base-url", default=None, help="Base URL for openai-compatible and vllm judges")
@click.option("--api-endpoint", default=None, help="Cisco AI Defense API URL for the api analyzer")
@click.option("--api-key-env", default=None, help="Env var holding the Cisco AI Defense API key")
@click.option(
    "--api-timeout-ms",
    type=click.IntRange(min=1),
    default=None,
    help="Cisco AI Defense request timeout in milliseconds",
)
@click.option("--scan-prompts/--no-scan-prompts", default=None, help="Scan MCP prompts (or stop)")
@click.option("--scan-resources/--no-scan-resources", default=None, help="Scan MCP resources (or stop)")
@click.option("--scan-instructions/--no-scan-instructions", default=None, help="Scan server instructions (or stop)")
@click.option("--verify/--no-verify", default=True, help="Run connectivity checks after setup (default: on)")
@click.option("--non-interactive", is_flag=True, help="Use flags instead of prompts")
@pass_ctx
def setup_mcp_scanner(
    app: AppContext,
    analyzers,
    llm_provider,
    llm_model,
    llm_base_url,
    api_endpoint,
    api_key_env,
    api_timeout_ms,
    scan_prompts,
    scan_resources,
    scan_instructions,
    verify: bool,
    non_interactive,
) -> None:
    """Configure mcp-scanner analyzers and scan options.

    Interactively configure how mcp-scanner runs. MCP servers are managed
    via ``defenseclaw mcp set/unset`` rather than directory watching.

    LLM settings land in the unified top-level ``llm:`` block (shared
    with skill/plugin scanners and guardrail). Cisco AI Defense settings
    continue to live in ``cisco_ai_defense``.

    Use --non-interactive with flags for CI/scripted configuration.
    """
    mc = app.cfg.scanners.mcp_scanner
    llm = app.cfg.llm
    aid = app.cfg.cisco_ai_defense

    if non_interactive:
        if analyzers is not None:
            names = scanner_settings.normalize_mcp_analyzers(analyzers)
            problem = _unknown_mcp_analyzers(names)
            if problem:
                raise click.BadParameter(problem, param_hint="'--analyzers'")
            mc.analyzers = ",".join(names) or "auto"
        _apply_scanner_llm_flags(llm, llm_provider, llm_model, llm_base_url)
        # The TUI's "Use a remote scan API" goal sends these; without them
        # the command failed with "No such option: --api-endpoint" (GAP-2529).
        if api_endpoint is not None:
            aid.endpoint = api_endpoint
        if api_key_env is not None:
            aid.api_key_env = _validated_api_key_env_name(api_key_env)
        if api_timeout_ms is not None:
            aid.timeout_ms = api_timeout_ms
        if scan_prompts is not None:
            mc.scan_prompts = scan_prompts
        if scan_resources is not None:
            mc.scan_resources = scan_resources
        if scan_instructions is not None:
            mc.scan_instructions = scan_instructions
    else:
        _interactive_mcp_setup(mc, app.cfg)

    # In non-interactive mode, when the operator passed --llm-provider
    # or --llm-model we also want the YAML to converge on v5 shape.
    if non_interactive and (llm.provider or llm.model):
        _clear_legacy_llm_fields(app.cfg)

    app.cfg.save()
    _print_mcp_summary(mc, llm, aid, app.cfg.data_dir)

    if verify:
        from defenseclaw.commands.cmd_doctor import _check_scanners, _DoctorResult

        ux.section("Verifying scanner configuration")
        r = _DoctorResult()
        _check_scanners(app.cfg, r)
        click.echo()
        if r.failed:
            click.echo("  Tip: fix the issues above, then run 'defenseclaw doctor' to re-check.")
            click.echo()

    if app.logger:
        parts = [f"analyzers={mc.analyzers or 'auto'}"]
        if llm.provider:
            parts.append(f"llm_provider={llm.provider}")
        if llm.model:
            parts.append(f"llm_model={llm.model}")
        parts.append("mcp_managed_via=openclaw_config")
        _log_setup_action(app, ACTION_SETUP_MCP_SCANNER, " ".join(parts), allow_offline=True)


def _unknown_mcp_analyzers(names: list[str]) -> str:
    """The message for analyzers the MCP scanner does not have, or "" (GAP-0055).

    The skill scanner has a virustotal analyzer; the MCP scanner does not, and the
    config schema rejects the name at save time.
    """
    unknown = [name for name in names if name not in scanner_settings.MCP_ANALYZERS]
    if not unknown:
        return ""
    return (
        f"{', '.join(unknown)} {'is' if len(unknown) == 1 else 'are'} not an MCP scanner analyzer; "
        f"use {', '.join(scanner_settings.MCP_ANALYZERS)} or auto."
    )


def _validated_api_key_env_name(
    value: str,
    param_hint: str = "'--api-key-env'",
    example: str = "CISCO_AI_DEFENSE_API_KEY",
) -> str:
    """Refuse a pasted key in --api-key-env, which takes a variable NAME (GAP-2569).

    Without this check the key itself was saved to config.yaml as
    cisco_ai_defense.api_key_env. An empty value still clears the field.
    setup guardrail --cisco-api-key-env writes the same field (GAP-2579).
    The LLM and judge key fields use it too, with example DEFENSECLAW_LLM_KEY
    (GAP-2593).
    """
    name = value.strip()
    if name and (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) or _looks_like_secret(name)):
        raise click.BadParameter(
            f"takes the NAME of the variable that holds the key, e.g. {example}; "
            f"store the key itself with 'defenseclaw keys set {example}'.",
            param_hint=param_hint,
        )
    return name


def _prompt_cisco_api_key_env_name(default: str) -> str:
    """Ask for the Cisco AI Defense key's env var NAME; re-ask on a pasted key (GAP-2579)."""
    while True:
        value = click.prompt("  API key env var name", default=default)
        try:
            return _validated_api_key_env_name(value)
        except click.BadParameter:
            click.echo("  Enter the NAME of the variable that holds the key, e.g. CISCO_AI_DEFENSE_API_KEY.")
            click.echo("  Store the key itself with 'defenseclaw keys set CISCO_AI_DEFENSE_API_KEY'.")


def _interactive_mcp_setup(mc, cfg) -> None:
    # Read model presence from the unified llm: block so the "enable
    # LLM analyzer?" default tracks whatever the shared config already
    # holds, regardless of which scanner first populated it.
    llm = cfg.llm
    aid = cfg.cisco_ai_defense

    click.echo()
    ux.section("MCP Scanner Configuration")
    click.echo()

    while True:
        raw = click.prompt(
            "  Analyzers (comma-separated, e.g. yara,llm,behavioral; auto = YARA plus a ready LLM)",
            default=",".join(scanner_settings.normalize_mcp_analyzers(mc.analyzers)) or "auto",
        )
        # "auto" inside a list stands for YARA: appending llm to "auto" used to
        # save "auto,llm", which ran the LLM alone and dropped YARA.
        names = scanner_settings.normalize_mcp_analyzers(raw)
        problem = _unknown_mcp_analyzers(names)
        if not problem:
            break
        click.echo(f"  {problem}")

    use_llm = click.confirm("  Enable LLM analyzer?", default=bool(llm.model))
    if use_llm:
        _configure_llm(cfg, cfg.data_dir)
        if names and "llm" not in names:
            names.append("llm")

    click.echo()
    use_api = click.confirm("  Enable API analyzer (Cisco AI Defense)?", default=False)
    if use_api:
        _configure_cisco_ai_defense(aid, cfg.data_dir)
        if not names:
            names = ["yara", "llm"] if use_llm else ["yara"]
        if "api" not in names:
            names.append("api")
    mc.analyzers = ",".join(names) or "auto"

    click.echo()
    mc.scan_prompts = click.confirm("  Scan MCP prompts?", default=mc.scan_prompts)
    mc.scan_resources = click.confirm("  Scan MCP resources?", default=mc.scan_resources)
    mc.scan_instructions = click.confirm("  Scan server instructions?", default=mc.scan_instructions)


def _print_mcp_summary(mc, llm, aid, data_dir: str | None = None) -> None:
    click.echo()
    click.echo(f"  Saved to {config_path_for_data_dir(data_dir)}")
    click.echo()

    rows: list[tuple[str, str, str]] = [
        ("scanners.mcp_scanner", "analyzers", mc.analyzers or "auto"),
    ]
    if llm.provider:
        rows.append(("llm", "provider", llm.provider))
    if llm.model:
        rows.append(("llm", "model", llm.model))
        if llm.api_key_env:
            rows.append(("llm", "api_key_env", llm.api_key_env))
        if llm.base_url:
            rows.append(("llm", "base_url", llm.base_url))
    if aid.endpoint:
        rows.append(("cisco_ai_defense", "endpoint", aid.endpoint))
        # --api-key-env and --api-timeout-ms are saved too (GAP-2539).
        if aid.api_key_env:
            rows.append(("cisco_ai_defense", "api_key_env", aid.api_key_env))
        rows.append(("cisco_ai_defense", "timeout_ms", str(aid.timeout_ms)))
    if mc.scan_prompts:
        rows.append(("scanners.mcp_scanner", "scan_prompts", "true"))
    if mc.scan_resources:
        rows.append(("scanners.mcp_scanner", "scan_resources", "true"))
    if mc.scan_instructions:
        rows.append(("scanners.mcp_scanner", "scan_instructions", "true"))

    _echo_summary_rows(rows)


# ---------------------------------------------------------------------------
# setup rotate-token  (plan B5 / S0.5)
# ---------------------------------------------------------------------------


def _rotate_token_dotenv_path(app: AppContext) -> str:
    """Resolve ~/.defenseclaw/.env relative to the configured DataDir."""
    data_dir = app.cfg.data_dir or os.path.expanduser("~/.defenseclaw")
    return os.path.join(data_dir, ".env")


@dataclass(frozen=True, repr=False)
class _RotateTokenDotenvSnapshot:
    existed: bool
    body: bytes
    mode: int | None


@dataclass(repr=False)
class _PendingGuardrailSecret:
    """One local-only judge secret awaiting the guardrail commit boundary."""

    env_name: str
    value: str

    def clear(self) -> None:
        self.value = ""


@dataclass(repr=False)
class _GuardrailSecretKeyTransaction:
    """Exact, local-only custody for one transaction-owned secret key."""

    env_name: str
    dotenv_before_existed: bool
    dotenv_before_value: bytes | None
    dotenv_published_value: bytes
    dotenv_changed: bool
    process_before_existed: bool = False
    process_before_value: str | None = None
    process_published_value: str = ""
    process_changed: bool = False

    def clear(self) -> None:
        self.dotenv_before_value = None
        self.dotenv_published_value = b""
        self.process_before_value = None
        self.process_published_value = ""


@dataclass(repr=False)
class _GuardrailSecretTransaction:
    """Secret-safe exact rollback state for one guardrail publication."""

    dotenv_path: str
    dotenv_before: _RotateTokenDotenvSnapshot
    dotenv_after: _RotateTokenDotenvSnapshot
    dotenv_after_sha256: str
    dotenv_after_authoritative: bool
    keys: tuple[_GuardrailSecretKeyTransaction, ...]

    def clear(self) -> None:
        for key in self.keys:
            key.clear()
        self.dotenv_before = _RotateTokenDotenvSnapshot(False, b"", None)
        self.dotenv_after = _RotateTokenDotenvSnapshot(False, b"", None)
        self.dotenv_after_sha256 = ""
        self.dotenv_after_authoritative = False


@dataclass(frozen=True, repr=False)
class _GuardrailSecretRollbackStatus:
    """Bounded, secret-free result of a compare-before-restore rollback."""

    codes: tuple[str, ...] = ()

    @property
    def complete(self) -> bool:
        return not self.codes


class _GuardrailSecretFailure(click.ClickException):
    """Public-safe sentinel with no retained secret-bearing exception."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        message = f"guardrail secret transaction failed safely ({code})"
        super().__init__(f"{message}: {detail}" if detail else message)


def _clear_pending_guardrail_secrets(pending_secrets: list[_PendingGuardrailSecret]) -> None:
    for pending in pending_secrets:
        pending.clear()
    pending_secrets.clear()


def _guardrail_secret_rollback_status(*codes: str) -> _GuardrailSecretRollbackStatus:
    return _GuardrailSecretRollbackStatus(tuple(dict.fromkeys(code for code in codes if code)))


def _guardrail_dotenv_snapshot_sha256(snapshot: _RotateTokenDotenvSnapshot) -> str:
    digest = hashlib.sha256()
    digest.update(b"1" if snapshot.existed else b"0")
    digest.update(b"\0")
    digest.update(str(snapshot.mode if snapshot.mode is not None else -1).encode("ascii"))
    digest.update(b"\0")
    digest.update(snapshot.body)
    return digest.hexdigest()


def _guardrail_dotenv_snapshot_matches(
    current: _RotateTokenDotenvSnapshot,
    expected: _RotateTokenDotenvSnapshot,
    expected_sha256: str,
) -> bool:
    return current == expected and _guardrail_dotenv_snapshot_sha256(current) == expected_sha256


def _dotenv_snapshot_raw_key_state(
    snapshot: _RotateTokenDotenvSnapshot,
    key: str,
) -> tuple[bool, bytes | None]:
    """Return the last exact raw value for *key* without exposing it."""

    key_bytes = key.encode("ascii")
    requested_key = key_bytes.upper() if os.name == "nt" else key_bytes
    found = False
    value: bytes | None = None
    for line in snapshot.body.splitlines():
        candidate = line.strip()
        existing_key, separator, existing_value = candidate.partition(b"=")
        compared_key = existing_key.strip()
        if os.name == "nt":
            compared_key = compared_key.upper()
        if separator and compared_key == requested_key:
            found = True
            value = existing_value
    return found, value


def _dotenv_restore_raw_key_render(
    snapshot: _RotateTokenDotenvSnapshot,
    key: str,
    existed: bool,
    value: bytes | None,
) -> bytes:
    """Restore one owned key while retaining every unrelated current byte."""

    key_bytes = key.encode("ascii")
    requested_key = key_bytes.upper() if os.name == "nt" else key_bytes
    restored = False
    lines: list[bytes] = []
    for line in snapshot.body.splitlines(keepends=True):
        candidate = line.rstrip(b"\r\n").strip()
        existing_key, separator, _existing_value = candidate.partition(b"=")
        compared_key = existing_key.strip()
        if os.name == "nt":
            compared_key = compared_key.upper()
        if not separator or compared_key != requested_key:
            lines.append(line)
            continue
        if existed and not restored:
            terminator = line[len(line.rstrip(b"\r\n")) :]
            lines.append(key_bytes + b"=" + (value or b"") + terminator)
            restored = True
    body = b"".join(lines)
    if existed and not restored:
        newline = dotenv_line_ending(snapshot.body)
        if body and not body.endswith((b"\r", b"\n")):
            body += newline
        body += key_bytes + b"=" + (value or b"") + newline
    return body


def _set_guardrail_secret_process_value(env_name: str, value: str) -> None:
    os.environ[env_name] = value


def _restore_guardrail_secret_transaction(
    transaction: _GuardrailSecretTransaction,
    *,
    dotenv_lock_held: bool = False,
) -> _GuardrailSecretRollbackStatus:
    """Compare-before-restore only state still owned by this transaction."""

    status_codes: list[str] = []
    try:
        with nullcontext() if dotenv_lock_held else locked_file_update(transaction.dotenv_path):
            current = _rotate_token_snapshot_locked(transaction.dotenv_path)
            if transaction.dotenv_after_authoritative and _guardrail_dotenv_snapshot_matches(
                current,
                transaction.dotenv_after,
                transaction.dotenv_after_sha256,
            ):
                _rotate_token_restore_locked(
                    transaction.dotenv_path,
                    transaction.dotenv_before,
                )
            else:
                restored = current
                for key in transaction.keys:
                    if not key.dotenv_changed:
                        continue
                    current_existed, current_value = _dotenv_snapshot_raw_key_state(
                        restored,
                        key.env_name,
                    )
                    if not current_existed or current_value != key.dotenv_published_value:
                        status_codes.append("dotenv-owned-key-conflict")
                        continue
                    restored = _RotateTokenDotenvSnapshot(
                        existed=True,
                        body=_dotenv_restore_raw_key_render(
                            restored,
                            key.env_name,
                            key.dotenv_before_existed,
                            key.dotenv_before_value,
                        ),
                        mode=restored.mode,
                    )
                if restored.body != current.body:
                    atomic_write_private_bytes(transaction.dotenv_path, restored.body)
                    if os.name != "nt" and current.mode is not None:
                        os.chmod(transaction.dotenv_path, current.mode)
    except BaseException:  # Restore process keys even when file custody fails.
        status_codes.append("dotenv-rollback-error")
    for key in transaction.keys:
        if not key.process_changed:
            continue
        try:
            current_existed = key.env_name in os.environ
            current_value = os.environ.get(key.env_name)
            if not current_existed or current_value != key.process_published_value:
                status_codes.append("process-owned-key-conflict")
                continue
            if key.process_before_existed and key.process_before_value is not None:
                os.environ[key.env_name] = key.process_before_value
            else:
                os.environ.pop(key.env_name, None)
        except BaseException:  # Restore every changed key independently.
            status_codes.append("process-rollback-error")
    transaction.clear()
    return _guardrail_secret_rollback_status(*status_codes)


def _publish_pending_guardrail_secrets(
    pending_secrets: list[_PendingGuardrailSecret],
    data_dir: str,
    *,
    dotenv_lock_held: bool = False,
) -> _GuardrailSecretTransaction | None:
    """Atomically publish deferred judge secrets and return rollback custody."""

    if not pending_secrets:
        return None
    dotenv_path = os.path.join(data_dir, ".env")
    updates: tuple[tuple[str, str], ...] = ()
    dotenv_before: _RotateTokenDotenvSnapshot | None = None
    dotenv_after: _RotateTokenDotenvSnapshot | None = None
    dotenv_after_authoritative = False
    key_transactions: list[_GuardrailSecretKeyTransaction] = []
    publication_failed = False
    try:
        updates = tuple(
            (
                pending.env_name,
                sanitize_dotenv_value(pending.value, key=pending.env_name),
            )
            for pending in pending_secrets
        )
        with nullcontext() if dotenv_lock_held else locked_file_update(dotenv_path):
            dotenv_before = _rotate_token_snapshot_locked(dotenv_path)
            for env_name, value in updates:
                before_existed, before_value = _dotenv_snapshot_raw_key_state(
                    dotenv_before,
                    env_name,
                )
                published_value = value.encode("utf-8")
                key_transactions.append(
                    _GuardrailSecretKeyTransaction(
                        env_name=env_name,
                        dotenv_before_existed=before_existed,
                        dotenv_before_value=before_value,
                        dotenv_published_value=published_value,
                        dotenv_changed=(not before_existed or before_value != published_value),
                        process_published_value=value,
                    )
                )
            try:
                _save_secrets_to_dotenv_locked(
                    dotenv_path,
                    dotenv_before,
                    updates,
                )
            except _DotenvSizeError:
                raise
            except BaseException:
                publication_failed = True
            try:
                dotenv_after = _rotate_token_snapshot_locked(dotenv_path)
                dotenv_after_authoritative = True
            except BaseException:
                publication_failed = True
    except _DotenvSizeError as error:
        _clear_pending_guardrail_secrets(pending_secrets)
        raise _GuardrailSecretFailure("publication-dotenv-size-limit", str(error)) from None
    except BaseException:
        publication_failed = True
    if publication_failed and dotenv_before is not None and dotenv_after is None:
        try:
            with nullcontext() if dotenv_lock_held else locked_file_update(dotenv_path):
                dotenv_after = _rotate_token_snapshot_locked(dotenv_path)
        except BaseException:
            dotenv_after = None
    transaction: _GuardrailSecretTransaction | None = None
    if dotenv_before is not None and dotenv_after is not None:
        if publication_failed:
            for key in key_transactions:
                after_existed, after_value = _dotenv_snapshot_raw_key_state(
                    dotenv_after,
                    key.env_name,
                )
                key.dotenv_changed = bool(
                    key.dotenv_changed and after_existed and after_value == key.dotenv_published_value
                )
        transaction = _GuardrailSecretTransaction(
            dotenv_path=dotenv_path,
            dotenv_before=dotenv_before,
            dotenv_after=dotenv_after,
            dotenv_after_sha256=_guardrail_dotenv_snapshot_sha256(dotenv_after),
            dotenv_after_authoritative=dotenv_after_authoritative,
            keys=tuple(key_transactions),
        )
    if not publication_failed and transaction is not None:
        for key in transaction.keys:
            key.process_before_existed = key.env_name in os.environ
            key.process_before_value = os.environ.get(key.env_name)
            if key.process_before_existed and key.process_before_value == key.process_published_value:
                continue
            process_update_failed = False
            try:
                _set_guardrail_secret_process_value(
                    key.env_name,
                    key.process_published_value,
                )
            except BaseException:
                process_update_failed = True
            key.process_changed = bool(
                key.env_name in os.environ and os.environ.get(key.env_name) == key.process_published_value
            )
            if process_update_failed:
                publication_failed = True
                break
    if publication_failed or transaction is None:
        rollback_status = _guardrail_secret_rollback_status("publication-custody-unavailable")
        if transaction is not None:
            try:
                rollback_status = _restore_guardrail_secret_transaction(
                    transaction, dotenv_lock_held=dotenv_lock_held
                )
            except BaseException:
                rollback_status = _guardrail_secret_rollback_status("publication-rollback-error")
        _clear_pending_guardrail_secrets(pending_secrets)
        failure_code = (
            "publication-failed-restored" if rollback_status.complete else "publication-failed-rollback-incomplete"
        )
        raise _GuardrailSecretFailure(failure_code) from None
    _clear_pending_guardrail_secrets(pending_secrets)
    return transaction


def _preflight_pending_guardrail_secret_size(
    pending_secrets: list[_PendingGuardrailSecret],
    data_dir: str,
) -> None:
    """Check the complete judge-secret update before setup publishes authority."""

    if not pending_secrets:
        return
    dotenv_path = os.path.join(data_dir, ".env")
    # The interactive caller holds the file lock through final publication,
    # so this size decision stays stable while selection authority changes.
    snapshot = _rotate_token_snapshot_locked(dotenv_path)
    updates = tuple(
        (pending.env_name, sanitize_dotenv_value(pending.value, key=pending.env_name))
        for pending in pending_secrets
    )
    rendered = _render_secrets_to_dotenv(snapshot, updates)
    _check_dotenv_size(dotenv_path, rendered)


@dataclass(frozen=True)
class _RotateTokenHookSnapshot:
    connector: str
    path: str
    existed: bool
    body: bytes
    mode: int | None
    fingerprint: str | None
    windows_security: Any | None = None


def _rotate_token_hook_scope(raw: str) -> str:
    scope = normalize_connector(raw)
    if (
        not scope
        or len(scope) > _TOKEN_ROTATION_MAX_HOOK_SCOPE_LENGTH
        or not scope[0].isalnum()
        or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for character in scope)
    ):
        raise click.ClickException("Configured connector name is invalid; refusing token rotation.")
    return scope


def _rotate_token_configured_connectors(cfg: Any) -> list[str]:
    if hasattr(cfg, "active_connectors"):
        configured = cfg.active_connectors()
    else:
        configured = [(getattr(getattr(cfg, "guardrail", None), "connector", "") or "").strip()]
    result: list[str] = []
    for raw in configured:
        if not str(raw or "").strip():
            continue
        scope = _rotate_token_hook_scope(raw)
        if scope not in result:
            result.append(scope)
    return sorted(result)


def _rotate_token_enabled_connectors(cfg: Any) -> list[str]:
    guardrail = getattr(cfg, "guardrail", None)
    enabled_resolver = getattr(guardrail, "effective_enabled", None)
    return [
        connector
        for connector in _rotate_token_configured_connectors(cfg)
        if (bool(enabled_resolver(connector)) if callable(enabled_resolver) else True)
    ]


def _rotate_token_scoped_connectors(cfg: Any, data_dir: str) -> list[str]:
    """Return configured token owners, including disabled persisted owners."""

    persisted = set(_rotate_token_persisted_hook_scopes(data_dir))
    result: set[str] = set()
    enabled = set(_rotate_token_enabled_connectors(cfg))
    for connector in _rotate_token_configured_connectors(cfg):
        sidecar_exists = connector in persisted
        has_enabled_contract = connector in enabled and (connector in PROXY_CONNECTORS or connector in HOOK_CONTRACTS)
        if sidecar_exists or has_enabled_contract:
            result.add(connector)
    return sorted(result)


_TOKEN_ROTATION_HOOK_PROOF_TIMEOUT_SECONDS = 120
_TOKEN_ROTATION_RUNTIME_STATE_MAX_BYTES = 64 << 10


def _rotate_token_true(value: Any) -> bool:
    """Read a config boolean as the gateway does (strconv.ParseBool)."""

    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "t", "true"}


def _rotate_token_hook_enabled_scopes(config_bytes: bytes) -> set[str] | None:
    """Return the connectors whose hook requests the gateway evaluates outside the roster.

    ``connector_hooks.<name>.enabled`` (and the legacy top-level
    ``claude_code.enabled`` / ``codex.enabled``) opts a connector's hook route
    in even when ``guardrail.connectors`` does not name it (agentHookEnabled
    in internal/gateway/agent_hook.go). ``None`` means the config could not be
    read, so every hook is taken to be enabled.
    """

    import yaml

    try:
        raw = yaml.safe_load(config_bytes.decode("utf-8")) if config_bytes else {}
    except (UnicodeDecodeError, yaml.YAMLError):
        return None
    from defenseclaw.sandbox_keys import sandbox_version_shape_error

    if sandbox_version_shape_error(raw) is not None:
        return None
    if raw is None:
        return set()
    if not isinstance(raw, dict):
        return None
    scopes: set[str] = set()
    hooks = raw.get("connector_hooks")
    if isinstance(hooks, dict):
        for name, hook in hooks.items():
            if isinstance(name, str) and isinstance(hook, dict) and _rotate_token_true(hook.get("enabled")):
                scopes.add(normalize_connector(name))
    for key, name in (("claude_code", "claudecode"), ("codex", "codex")):
        legacy = raw.get(key)
        if isinstance(legacy, dict) and _rotate_token_true(legacy.get("enabled")):
            scopes.add(name)
    return scopes


def _rotate_token_runtime_roster(data_dir: str) -> set[str] | None:
    """Return the connectors the gateway's runtime state still owns.

    The gateway keeps a connector in ``active_connector.json`` while it is
    active and while its removal is still being retried, so its hooks may
    still be registered. ``None`` means the state could not be read.
    """

    path = os.path.join(data_dir, "active_connector.json")
    if not os.path.lexists(path):
        return set()
    try:
        reject_symlink(path)
        with open(path, "rb") as stream:
            body = stream.read(_TOKEN_ROTATION_RUNTIME_STATE_MAX_BYTES + 1)
        if len(body) > _TOKEN_ROTATION_RUNTIME_STATE_MAX_BYTES:
            return None
        state = _json.loads(body.decode("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict):
        return None
    names = state.get("names")
    raw_names = list(names) if isinstance(names, list) else []
    raw_names.append(state.get("name"))
    return {normalize_connector(name) for name in raw_names if isinstance(name, str) and name.strip()}


def _rotate_token_hook_registration_clean(data_dir: str, config_file: str, connector: str) -> bool:
    """Whether the gateway proves that no agent registers *connector*'s hooks any more.

    Runs ``defenseclaw-gateway connector verify`` (VerifyClean), the proof
    per-user teardown gives before it revokes a credential
    (revokePerUserHookAPIToken). An unknown connector, which neither this
    build nor a plugin ships, has no DefenseClaw hook and no gateway route
    that accepts its sidecar. Anything else, including a proof that cannot
    run, is not clean.
    """

    executable = _gateway_lifecycle_executable()
    if not executable:
        return False
    env = _rotate_token_child_environment(data_dir, config_file, "")
    env.pop(_GATEWAY_TOKEN_ENV, None)
    command = [executable, "connector", "verify", "--connector", connector, "--data-dir", data_dir, "--json"]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=_TOKEN_ROTATION_HOOK_PROOF_TIMEOUT_SECONDS,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    if result.returncode == 2:
        return f'unknown connector "{connector}"' in (result.stderr or "")
    if result.returncode != 0:
        return False
    lines = (result.stdout or "").strip().splitlines()
    try:
        payload = _json.loads(lines[-1]) if lines else None
    except ValueError:
        return False
    return isinstance(payload, dict) and payload.get("connector") == connector and payload.get("clean") is True


def _rotate_token_live_unconfigured_scopes(
    cfg: Any,
    config_bytes: bytes,
    data_dir: str,
    config_file: str,
    connectors: list[str],
) -> list[str]:
    """Return the unconfigured sidecar owners whose hooks may still call the gateway.

    A registered hook that finds no credential lets every call through in
    fail mode open, so rotation revokes a sidecar only after proving its hook
    can no longer run: the gateway's runtime state does not own the
    connector, no config enables its hook route, application protection
    cannot activate it, and VerifyClean proves no agent registers its hooks.
    Every other sidecar is rotated like a configured one.
    """

    if not connectors:
        return []
    runtime = _rotate_token_runtime_roster(data_dir)
    enabled_hooks = _rotate_token_hook_enabled_scopes(config_bytes)
    application = getattr(cfg, "application_protection", None)
    application_enabled = getattr(application, "effective_enabled", None)
    live: list[str] = []
    for connector in connectors:
        if (
            runtime is None
            or connector in runtime
            or enabled_hooks is None
            or connector in enabled_hooks
            or (callable(application_enabled) and bool(application_enabled(connector)))
            or not _rotate_token_hook_registration_clean(data_dir, config_file, connector)
        ):
            live.append(connector)
    return live


def _rotate_token_hook_path(data_dir: str, connector: str) -> str:
    scope = _rotate_token_hook_scope(connector)
    return os.path.join(data_dir, "hooks", f".hook-{scope}.token")


def _rotate_token_preflight_writable(paths: list[str]) -> None:
    """Prove every credential folder takes a new file before the gateway stops.

    Rotation writes each credential through a temporary file in its folder.
    An unwritable folder used to fail only after the gateway and watchdog
    were stopped, leaving every hook failing closed (GAP-1636). A folder that
    does not exist yet is left to the writer, which creates it.
    """

    import tempfile

    for directory in sorted({os.path.dirname(os.path.abspath(path)) for path in paths}):
        if not os.path.isdir(directory):
            continue
        try:
            fd, probe = tempfile.mkstemp(prefix=".rotate-probe.", suffix=".tmp", dir=directory)
        except OSError as exc:
            raise click.ClickException(
                f"Token rotation cannot write to {directory} ({exc.strerror or exc}). Nothing was "
                "changed and the gateway was not stopped. Make the folder writable for your "
                "account, then run the command again."
            ) from exc
        os.close(fd)
        try:
            os.unlink(probe)
        except OSError:
            pass


def _rotate_token_trusted_posix_owner(info: os.stat_result) -> bool:
    if os.name == "nt" or not hasattr(info, "st_uid"):
        return True
    trusted = {0}
    for resolver in (getattr(os, "getuid", None), getattr(os, "geteuid", None)):
        if callable(resolver):
            trusted.add(int(resolver()))
    return int(info.st_uid) in trusted


def _rotate_token_validate_hooks_directory(data_dir: str) -> str | None:
    """Return the trusted hooks directory without following a redirect."""

    hooks_dir = os.path.abspath(os.path.join(data_dir, "hooks"))
    if not os.path.lexists(hooks_dir):
        return None
    try:
        reject_reparse_path(hooks_dir)
        info = os.lstat(hooks_dir)
    except OSError as exc:
        raise click.ClickException(
            "The connector hook credential directory is unsafe; refusing token rotation."
        ) from exc
    if not stat.S_ISDIR(info.st_mode):
        raise click.ClickException(
            "The connector hook credential directory is not a directory; refusing token rotation."
        )
    if not _rotate_token_trusted_posix_owner(info):
        raise click.ClickException(
            "The connector hook credential directory has an untrusted owner; refusing token rotation."
        )
    if os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o022:
        raise click.ClickException(
            "The connector hook credential directory is writable by another user; refusing token rotation."
        )
    if (
        os.name == "nt"
        and windows_acl_custody_write_error(
            hooks_dir,
            allow_current_user=True,
            require_current_user_owner=True,
        )
        is not None
    ):
        raise click.ClickException(
            "The connector hook credential directory ACL is not trusted; refusing token rotation."
        )
    if sys.platform == "darwin" and darwin_acl_write_error(hooks_dir) is not None:
        raise click.ClickException(
            "The connector hook credential directory ACL is not trusted; refusing token rotation."
        )
    return hooks_dir


def _rotate_token_hook_metadata(path: str) -> os.stat_result:
    """Validate one secret-bearing sidecar without opening or following it."""

    try:
        reject_reparse_path(path)
        info = os.lstat(path)
    except OSError as exc:
        raise click.ClickException("A connector hook credential path is unsafe; refusing token rotation.") from exc
    if not stat.S_ISREG(info.st_mode):
        raise click.ClickException("A connector hook credential is not a regular file; refusing token rotation.")
    if not _rotate_token_trusted_posix_owner(info):
        raise click.ClickException("A connector hook credential has an untrusted owner; refusing token rotation.")
    if os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077:
        raise click.ClickException("A connector hook credential is not owner-only; refusing token rotation.")
    problem = None
    if os.name == "nt":
        problem = windows_acl_custody_confidentiality_error(path)
    elif sys.platform == "darwin":
        problem = darwin_acl_confidentiality_error(path)
    if problem is not None:
        # Name the file, why, and the fix: the message named none (GAP-0364).
        if os.name == "nt":
            import getpass

            fix = f'icacls "{path}" /inheritance:r /grant:r "{getpass.getuser()}:F" "SYSTEM:F"'
        else:
            fix = f'chmod -N "{path}" && chmod 600 "{path}"'
        raise click.ClickException(
            f"The connector hook credential {path} is not private ({problem}); refusing token rotation. "
            f"Make it private to your account ({fix}), then run the command again."
        )
    return info


def _rotate_token_persisted_hook_scopes(data_dir: str) -> list[str]:
    """Discover bounded, canonical, private ``.hook-*.token`` sidecars."""

    hooks_dir = _rotate_token_validate_hooks_directory(data_dir)
    if hooks_dir is None:
        return []
    scopes: set[str] = set()
    try:
        with os.scandir(hooks_dir) as entries:
            for entry_count, entry in enumerate(entries, start=1):
                if entry_count > _TOKEN_ROTATION_MAX_HOOK_DIRECTORY_ENTRIES:
                    raise click.ClickException(
                        "The connector hook credential directory contains too many entries; refusing token rotation."
                    )
                folded = entry.name.casefold()
                if not (folded.startswith(".hook-") and folded.endswith(".token")):
                    continue
                raw_scope = entry.name[len(".hook-") : -len(".token")]
                try:
                    scope = _rotate_token_hook_scope(raw_scope)
                except click.ClickException as exc:
                    raise click.ClickException(
                        "A persisted connector hook credential has an unsafe name; refusing token rotation."
                    ) from exc
                if entry.name != f".hook-{scope}.token":
                    raise click.ClickException(
                        "A persisted connector hook credential has a non-canonical name; refusing token rotation."
                    )
                if scope in scopes:
                    raise click.ClickException(
                        "The connector hook credential directory repeats a scope; refusing token rotation."
                    )
                _rotate_token_hook_metadata(entry.path)
                scopes.add(scope)
                if len(scopes) > _TOKEN_ROTATION_MAX_HOOK_SIDECARS:
                    raise click.ClickException(
                        "The connector hook credential roster is too large; refusing token rotation."
                    )
    except click.ClickException:
        raise
    except OSError as exc:
        raise click.ClickException("Connector hook credentials could not be enumerated safely.") from exc
    return sorted(scopes)


def _rotate_token_hook_value(body: bytes, connector: str = "") -> str:
    # Name the connector and the way out: a gateway restart re-issues a
    # damaged scoped credential (GAP-1244).
    message = (
        f"The {connector or 'connector'} hook credential is malformed; refusing token rotation. "
        "Run `defenseclaw-gateway restart` to re-issue it, then retry."
    )
    try:
        value = body.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise click.ClickException(message) from exc
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise click.ClickException(message)
    return value


def _rotate_token_hook_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _rotate_token_hook_snapshot_locked(
    data_dir: str,
    connector: str,
) -> _RotateTokenHookSnapshot:
    """Capture one scoped sidecar without returning its value to callers."""

    path = _rotate_token_hook_path(data_dir, connector)
    if not os.path.lexists(path):
        return _RotateTokenHookSnapshot(connector, path, False, b"", None, None)
    info = _rotate_token_hook_metadata(path)

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise click.ClickException("A connector hook credential changed while opening; refusing token rotation.")
        windows_security = None
        if os.name == "nt":
            from defenseclaw import windows_acl

            windows_security = windows_acl.capture_fd(fd)
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            body = stream.read(4097)
            if os.name == "nt":
                from defenseclaw import windows_acl

                if windows_acl.capture_fd(stream.fileno()) != windows_security:
                    raise click.ClickException(
                        "A connector hook credential security descriptor changed while reading; "
                        "refusing token rotation."
                    )
        if len(body) > 4096:
            raise click.ClickException("A connector hook credential is oversized; refusing token rotation.")
        value = _rotate_token_hook_value(body, connector)
        return _RotateTokenHookSnapshot(
            connector=connector,
            path=path,
            existed=True,
            body=body,
            mode=stat.S_IMODE(opened.st_mode),
            fingerprint=_rotate_token_hook_fingerprint(value),
            windows_security=windows_security,
        )
    finally:
        if fd >= 0:
            os.close(fd)


def _rotate_token_new_hook_values(
    connectors: list[str],
    gateway_token: str,
    previous_fingerprints: dict[str, str],
) -> dict[str, str]:
    """Mint distinct connector credentials without exposing them to child processes."""

    values: dict[str, str] = {}
    forbidden = {gateway_token}
    forbidden_fingerprints = set(previous_fingerprints.values())
    for connector in connectors:
        for _attempt in range(16):
            value = secrets.token_bytes(32).hex()
            if value not in forbidden and _rotate_token_hook_fingerprint(value) not in forbidden_fingerprints:
                break
        else:
            raise click.ClickException("Could not mint distinct connector hook credentials.")
        forbidden.add(value)
        values[connector] = value
    return values


def _rotate_token_restore_hook_snapshot_locked(snapshot: _RotateTokenHookSnapshot) -> None:
    if snapshot.existed:
        atomic_write_private_bytes(
            snapshot.path,
            snapshot.body,
            windows_managed_custody=True,
            windows_managed_security=snapshot.windows_security,
        )
        if os.name != "nt" and snapshot.mode is not None:
            os.chmod(snapshot.path, snapshot.mode)
        return
    if os.path.lexists(snapshot.path):
        reject_symlink(snapshot.path, what="connector hook credential")
        if not stat.S_ISREG(os.lstat(snapshot.path).st_mode):
            raise click.ClickException("A connector hook credential rollback path is not a regular file.")
        delete_file_durable(snapshot.path)


def _rotate_token_restore_hook_snapshots_locked(snapshots: list[_RotateTokenHookSnapshot]) -> None:
    first_error: BaseException | None = None
    for snapshot in snapshots:
        try:
            _rotate_token_restore_hook_snapshot_locked(snapshot)
        except BaseException as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise click.ClickException(
            "One or more connector hook credentials could not be restored exactly."
        ) from first_error


def _rotate_token_verify_restored_hook_snapshots_locked(snapshots: list[_RotateTokenHookSnapshot]) -> None:
    """Re-read every restored sidecar and prove exact bytes/mode/absence."""

    first_error: BaseException | None = None
    for expected in snapshots:
        try:
            actual = _rotate_token_hook_snapshot_locked(
                os.path.dirname(os.path.dirname(expected.path)), expected.connector
            )
            if expected.existed:
                if not actual.existed or actual.body != expected.body:
                    raise click.ClickException("A connector hook credential was not restored byte-for-byte.")
                if os.name != "nt" and actual.mode != expected.mode:
                    raise click.ClickException("A connector hook credential mode was not restored exactly.")
                if os.name == "nt" and actual.windows_security != expected.windows_security:
                    raise click.ClickException(
                        "A connector hook credential Windows security descriptor was not restored exactly."
                    )
            elif actual.existed or os.path.lexists(expected.path):
                raise click.ClickException("A newly created connector hook credential was not removed during rollback.")
        except BaseException as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise click.ClickException(
            "One or more connector hook credential rollback snapshots could not be verified exactly."
        ) from first_error


@dataclass(frozen=True)
class _RotateTokenOutcome:
    rotated_unconfigured: tuple[str, ...] = ()
    revoked: tuple[str, ...] = ()


def _rotate_token_verify_live_orphans_locked(data_dir: str, config_file: str, values: dict[str, str]) -> None:
    """Prove each rotated unconfigured sidecar converged or its hook is gone.

    Gateway B may finish removing such a connector while it starts, and that
    teardown revokes the credential only after VerifyClean. A credential that
    is gone while a hook still registers would let that hook allow every call
    in fail mode open, so it fails the rotation and A is restored.
    """

    for connector, expected in sorted(values.items()):
        snapshot = _rotate_token_hook_snapshot_locked(data_dir, connector)
        if snapshot.existed:
            if snapshot.fingerprint != _rotate_token_hook_fingerprint(expected):
                raise click.ClickException("A connector hook credential did not converge during token rotation.")
        elif not _rotate_token_hook_registration_clean(data_dir, config_file, connector):
            raise click.ClickException(
                f"The {connector} hook is still registered but lost its credential during token rotation."
            )


def _rotate_token_verify_hook_values_locked(data_dir: str, values: dict[str, str]) -> None:
    for connector, expected in sorted(values.items()):
        snapshot = _rotate_token_hook_snapshot_locked(data_dir, connector)
        if not snapshot.existed or snapshot.fingerprint != _rotate_token_hook_fingerprint(expected):
            raise click.ClickException("A connector hook credential did not converge during token rotation.")


def _rotate_token_snapshot_locked(dotenv_path: str) -> _RotateTokenDotenvSnapshot:
    """Capture the exact dotenv bytes while the caller owns its lock."""

    if not os.path.lexists(dotenv_path):
        return _RotateTokenDotenvSnapshot(existed=False, body=b"", mode=None)
    reject_symlink(dotenv_path)
    info = os.lstat(dotenv_path)
    if not stat.S_ISREG(info.st_mode):
        raise click.ClickException("Gateway dotenv is not a regular file; refusing token rotation.")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(dotenv_path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise click.ClickException("Gateway dotenv identity changed while opening; refusing token rotation.")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            body = stream.read(MAX_DOTENV_BYTES + 1)
            if len(body) > MAX_DOTENV_BYTES:
                raise click.ClickException(
                    f"Gateway dotenv exceeds the {MAX_DOTENV_BYTES}-byte safety limit; refusing token rotation."
                )
            return _RotateTokenDotenvSnapshot(
                existed=True,
                body=body,
                mode=stat.S_IMODE(opened.st_mode),
            )
    finally:
        if fd >= 0:
            os.close(fd)


def _dotenv_upsert_render(
    snapshot: _RotateTokenDotenvSnapshot,
    key: str,
    value: str,
) -> bytes:
    """Replace one dotenv key while retaining every unrelated byte."""
    if not dotenv_key_is_valid(key):
        raise DotenvValueError(f"invalid dotenv key: {key!r}")
    safe_value = sanitize_dotenv_value(value, key=key).encode("utf-8")
    key_bytes = key.encode("ascii")
    requested_key = key_bytes.upper() if os.name == "nt" else key_bytes
    replaced = False
    lines: list[bytes] = []
    for line in snapshot.body.splitlines(keepends=True):
        candidate = line.rstrip(b"\r\n").strip()
        existing_key, separator, _existing_value = candidate.partition(b"=")
        compared_key = existing_key.strip()
        if os.name == "nt":
            compared_key = compared_key.upper()
        if separator and compared_key == requested_key:
            if replaced:
                continue
            lines.append(key_bytes + b"=" + safe_value)
            replaced = True
            continue
        lines.append(line)
    if not replaced:
        lines.append(key_bytes + b"=" + safe_value)
    return serialize_dotenv(lines, snapshot.body)


class _DotenvSizeError(click.ClickException):
    """A secret-free refusal that callers can handle before other changes."""


def _check_dotenv_size(dotenv_path: str, body: bytes) -> None:
    if len(body) > MAX_DOTENV_BYTES:
        raise _DotenvSizeError(
            f"{dotenv_path} would be {len(body)} bytes, over the {MAX_DOTENV_BYTES}-byte limit "
            "every reader accepts; it was left unchanged. Remove entries you no longer need and retry."
        )


def _publish_dotenv_locked(dotenv_path: str, body: bytes) -> None:
    """Publish a complete new dotenv once, or change nothing.

    Every reader rejects a dotenv over ``MAX_DOTENV_BYTES`` whole, so the new file
    is built in memory and checked against that limit before it is written. A file
    over it is refused with the cause; the current file stays as it is.
    """

    _check_dotenv_size(dotenv_path, body)
    atomic_write_private_bytes(dotenv_path, body)


def _save_secrets_to_dotenv_locked(
    dotenv_path: str,
    snapshot: _RotateTokenDotenvSnapshot,
    updates: tuple[tuple[str, str], ...],
) -> None:
    """Publish a validated dotenv batch once while the caller owns its lock."""

    body = _render_secrets_to_dotenv(snapshot, updates)
    if not snapshot.existed or body != snapshot.body:
        _publish_dotenv_locked(dotenv_path, body)


def _render_secrets_to_dotenv(
    snapshot: _RotateTokenDotenvSnapshot,
    updates: tuple[tuple[str, str], ...],
) -> bytes:
    """Render all secret updates with the same rules for preflight and commit."""

    rendered = snapshot
    for key, value in updates:
        rendered = _RotateTokenDotenvSnapshot(
            existed=True,
            body=_dotenv_upsert_render(rendered, key, value),
            mode=rendered.mode,
        )
    return rendered.body


def _rotate_token_render(snapshot: _RotateTokenDotenvSnapshot, new_token: str) -> bytes:
    """Replace the master token lines and retain every unrelated byte.

    Every ``DEFENSECLAW_GATEWAY_TOKEN`` line (including duplicates) is removed
    and exactly one new value appended. ``OPENCLAW_GATEWAY_TOKEN`` is the
    OpenClaw WebSocket credential, not the master (R-TOK), so rotation keeps
    it byte-for-byte, like every other unrelated key.
    """

    safe_token = sanitize_dotenv_value(new_token, key=_GATEWAY_TOKEN_ENV).encode("utf-8")
    token_prefix = (_GATEWAY_TOKEN_ENV + "=").encode("ascii")
    token_key = _GATEWAY_TOKEN_ENV.encode("ascii")

    def is_token_line(line: bytes) -> bool:
        candidate = line.rstrip(b"\r\n").strip()
        key, separator, _value = candidate.partition(b"=")
        if not separator:
            return False
        key = key.strip()
        return key.upper() == token_key if os.name == "nt" else key == token_key

    lines = [line for line in snapshot.body.splitlines(keepends=True) if not is_token_line(line)]
    return serialize_dotenv([*lines, token_prefix + safe_token], snapshot.body)


def _rotate_token_restore_locked(
    dotenv_path: str,
    snapshot: _RotateTokenDotenvSnapshot,
) -> None:
    """Durably restore the exact pre-transaction dotenv bytes or absence."""

    if snapshot.existed:
        atomic_write_private_bytes(dotenv_path, snapshot.body)
        if os.name != "nt" and snapshot.mode is not None:
            os.chmod(dotenv_path, snapshot.mode)
        return
    if os.path.lexists(dotenv_path):
        reject_symlink(dotenv_path)
        delete_file_durable(dotenv_path)


def _rotate_token_atomic_write(dotenv_path: str, new_token: str) -> None:
    with locked_file_update(dotenv_path):
        _rotate_token_atomic_write_locked(dotenv_path, new_token)


def _rotate_token_atomic_write_locked(dotenv_path: str, new_token: str) -> None:
    """Rewrite the dotenv file with the new token, preserving every
    unrelated byte. Atomic and durable; mode 0o600.

    Uses the canonical key consumed by internal/gateway/firstboot.go while
    preserving the existing file's unrelated byte shape.
    """
    snapshot = _rotate_token_snapshot_locked(dotenv_path)
    _publish_dotenv_locked(dotenv_path, _rotate_token_render(snapshot, new_token))


def _restore_rotate_token_environment(snapshot: dict[str, str | None]) -> None:
    for name, value in snapshot.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def _rotate_token_snapshot_value(snapshot: _RotateTokenDotenvSnapshot, name: str) -> str:
    """Return one named dotenv value without materializing unrelated entries."""

    expected = name.encode("ascii")
    value = b""
    for raw_line in snapshot.body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(b"#"):
            continue
        key, separator, candidate = line.partition(b"=")
        if not separator:
            continue
        key = key.strip()
        matches = key.upper() == expected if os.name == "nt" else key == expected
        if not matches:
            continue
        value = candidate.strip()
        if len(value) >= 2 and value[:1] == value[-1:] and value[:1] in {b'"', b"'"}:
            value = value[1:-1]
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise click.ClickException("Gateway dotenv token is not valid UTF-8; refusing token rotation.") from exc


def _rotate_token_previous_value(app: AppContext, snapshot: _RotateTokenDotenvSnapshot) -> str:
    """Resolve A using the daemon's dotenv-before-process precedence.

    Only the master counts: OPENCLAW_GATEWAY_TOKEN is never it (R-TOK).
    """

    value = _rotate_token_snapshot_value(snapshot, _GATEWAY_TOKEN_ENV).strip()
    if value:
        return value
    value = str(os.environ.get(_GATEWAY_TOKEN_ENV, "") or "").strip()
    if value:
        return value
    return str(getattr(app.cfg.gateway, "token", "") or "").strip()


def _rotate_token_child_environment(data_dir: str, config_file: str, token: str) -> dict[str, str]:
    """Build the bounded lifecycle environment from individually named inputs."""

    child_env: dict[str, str] = {}
    for name in _TOKEN_ROTATION_CHILD_ENV_ALLOWLIST:
        value = os.environ.get(name)
        if value is not None:
            child_env[name] = value
    normalized_data_dir = os.path.abspath(data_dir)
    normalized_config_file = os.path.abspath(config_file)
    child_env[_DEFENSECLAW_HOME_ENV] = normalized_data_dir
    child_env[_DEFENSECLAW_DATA_DIR_ENV] = normalized_data_dir
    child_env[CONFIG_PATH_ENV] = normalized_config_file
    child_env[_GATEWAY_TOKEN_ENV] = token
    return child_env


@dataclass(frozen=True)
class _RotateTokenConnectorPolicy:
    name: str
    mode: str
    hook_fail_mode: str
    enabled: bool


def _rotate_token_connector_state(
    cfg: Any,
    hook_token_fingerprints: dict[str, str] | None = None,
    orphan_hook_token_fingerprints: dict[str, str] | None = None,
) -> str:
    """Serialize the complete configured connector posture for A/B verification.

    ``orphan_hook_token_fingerprints`` names the rotated credentials of
    unconfigured connectors whose hooks may still run. Readiness proves the
    gateway accepts each one, unless the gateway's own teardown revoked it.
    """

    if hasattr(cfg, "active_connectors"):
        configured = cfg.active_connectors()
    else:
        configured = [(getattr(getattr(cfg, "guardrail", None), "connector", "") or "").strip()]
    guardrail = getattr(cfg, "guardrail", None)
    policies: dict[str, _RotateTokenConnectorPolicy] = {}
    for raw in configured:
        name = normalize_connector(raw)
        if not name:
            continue
        if name in policies:
            continue

        mode_resolver = getattr(guardrail, "effective_mode", None)
        mode = (
            str(mode_resolver(name) or "").strip().lower()
            if callable(mode_resolver)
            else str(getattr(guardrail, "mode", "") or "observe").strip().lower()
        )
        fail_mode_resolver = getattr(guardrail, "effective_hook_fail_mode", None)
        if callable(fail_mode_resolver):
            hook_fail_mode = str(fail_mode_resolver(name) or "").strip().lower()
        else:
            configured_fail_mode = str(getattr(guardrail, "hook_fail_mode", "") or "closed").strip().lower()
            hook_fail_mode = configured_fail_mode if mode == "action" else "open"
        enabled_resolver = getattr(guardrail, "effective_enabled", None)
        enabled = bool(enabled_resolver(name)) if callable(enabled_resolver) else True

        if mode not in {"observe", "action"} or hook_fail_mode not in {"open", "closed"}:
            raise click.ClickException("Configured connector posture is invalid; refusing token rotation.")
        policies[name] = _RotateTokenConnectorPolicy(name, mode, hook_fail_mode, enabled)

    payload = {
        "version": 1,
        "connectors": [
            {
                "name": policy.name,
                "mode": policy.mode,
                "hook_fail_mode": policy.hook_fail_mode,
                "enabled": policy.enabled,
            }
            for policy in sorted(policies.values(), key=lambda policy: policy.name)
        ],
    }
    for key, fingerprints, configured in (
        ("hook_token_fingerprints", hook_token_fingerprints, True),
        ("orphan_hook_token_fingerprints", orphan_hook_token_fingerprints, False),
    ):
        checked: dict[str, str] = {}
        for raw_name, fingerprint in (fingerprints or {}).items():
            name = _rotate_token_hook_scope(raw_name)
            if name != raw_name:
                raise click.ClickException(
                    "Connector hook credential scope is not canonical; refusing token rotation."
                )
            if (
                len(fingerprint) != 64
                or fingerprint != fingerprint.lower()
                or any(character not in "0123456789abcdef" for character in fingerprint)
            ):
                raise click.ClickException(
                    "Connector hook credential fingerprint is invalid; refusing token rotation."
                )
            if (name in policies) != configured:
                raise click.ClickException(
                    "A connector hook credential is in the wrong rotation roster; refusing token rotation."
                )
            checked[name] = fingerprint
        if checked:
            payload[key] = {name: checked[name] for name in sorted(checked)}
    return _json.dumps(payload, sort_keys=True, separators=(",", ":"))


_ROTATE_TOKEN_CAUSE_MAX = 300
_ROTATE_TOKEN_CREDENTIAL_RUN = re.compile(r"[A-Za-z0-9+_=-]{24,}")


def _rotate_token_child_cause(stderr: str | None, secrets_in_play: tuple[str, ...]) -> str:
    """Return the gateway CLI's own one-line error, credential-shaped runs masked.

    Only a line the gateway CLI printed as ``Error: ...`` is used; any
    other output is dropped, and every long token-like run is masked, so a
    credential can never reach the operator's terminal.
    """

    lines = [line.strip() for line in (stderr or "").splitlines()]
    errors = [line[len("Error:"):].strip() for line in lines if line.startswith("Error:")]
    if not errors or not errors[-1]:
        return ""
    cause = errors[-1]
    for value in secrets_in_play:
        if value:
            cause = cause.replace(value, "<redacted>")
    cause = _ROTATE_TOKEN_CREDENTIAL_RUN.sub("<redacted>", cause)
    if len(cause) > _ROTATE_TOKEN_CAUSE_MAX:
        cause = cause[: _ROTATE_TOKEN_CAUSE_MAX - 3] + "..."
    return cause


def _rotate_token_error_text(error: BaseException) -> str:
    message = getattr(error, "message", "") or str(error) or type(error).__name__
    return message.rstrip(".")


_ROTATE_TOKEN_START_AGAIN = (
    "The gateway is stopped now, so agent hooks cannot reach it. Start it again with: "
    "defenseclaw-gateway start (run defenseclaw doctor if it does not come up)."
)


class _RotateTokenLifecycleError(click.ClickException):
    """Secret-free retry sentinel for one bounded gateway lifecycle phase."""


def _run_rotate_token_lifecycle(
    data_dir: str,
    action: str,
    *,
    token: str,
    config_file: str,
    connector_state: str | None = None,
    cleanup: bool = False,
) -> None:
    """Run one bounded lifecycle phase without placing a token on argv."""

    if action not in {"start", "stop"}:
        raise ValueError("unsupported token-rotation lifecycle action")
    if cleanup and action != "stop":
        raise ValueError("token-rotation cleanup is only valid for stop")
    executable = _gateway_lifecycle_executable()
    if not executable:
        raise click.ClickException("Gateway lifecycle executable was not found.")
    command = [executable, action, _TOKEN_ROTATION_TRANSACTION_FLAG]
    if cleanup:
        command.append(_TOKEN_ROTATION_CLEANUP_FLAG)
    if action == "start":
        if not connector_state:
            raise ValueError("token-rotation start requires the authoritative connector state")
        command.extend([_TOKEN_ROTATION_CONNECTOR_STATE_FLAG, connector_state])
    elif connector_state is not None:
        raise ValueError("token-rotation connector state is only valid for start")
    child_env = _rotate_token_child_environment(data_dir, config_file, token)
    lifecycle_error: str | None = None
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=child_env,
            timeout=_TOKEN_ROTATION_LIFECYCLE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        lifecycle_error = f"Gateway {action} timed out during the token-rotation transaction."
    except OSError:
        lifecycle_error = f"Gateway {action} could not be executed during the token-rotation transaction."
    else:
        returncode = result.returncode
        cause = _rotate_token_child_cause(result.stderr, (token,)) if returncode != 0 else ""
        # Do not retain captured child output in the retry sentinel's
        # traceback. Lifecycle diagnostics are not a trusted redaction
        # boundary, even when the child failed before producing a result.
        del result
        if returncode != 0:
            lifecycle_error = f"Gateway {action} failed during the token-rotation transaction"
            lifecycle_error += f": {cause}" if cause else "."
    if lifecycle_error is not None:
        # Raw child output is never replayed (it is not a trusted redaction
        # boundary); only its masked one-line Error: cause is (GAP-1514).
        raise _RotateTokenLifecycleError(lifecycle_error) from None

    try:
        ctx = click.get_current_context(silent=True)
    except RuntimeError:
        ctx = None
    if ctx is not None:
        ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True


def _rotate_token_transaction(
    app: AppContext,
    dotenv_path: str,
    new_token: str,
    audit_details: str,
    *,
    recover_previous_runtime: bool = True,
    scoped_connectors: tuple[str, ...] = (),
    require_complete_scoped_roster: bool = False,
) -> _RotateTokenOutcome:
    """Commit gateway and scoped token B only between stop(A) and start(B).

    Normal operator-initiated rotation restores ready gateway A if B cannot
    activate. Doctor passes ``recover_previous_runtime=False`` when A's token
    was already exposed: the exact files are still restored for operator
    recovery, but the compromised runtime is deliberately left stopped.
    """

    data_dir = os.path.abspath(app.cfg.data_dir or os.path.dirname(dotenv_path))
    config_file = os.path.abspath(str(config_path_for_data_dir(data_dir)))
    environment_before = {_GATEWAY_TOKEN_ENV: os.environ.get(_GATEWAY_TOKEN_ENV)}

    # PR #444 later centralizes daemon config loading. Integration must retain
    # this on-disk A/B boundary: stop loads config+dotenv A, while start reloads
    # config+dotenv B under the explicit data directory. Do not reuse a
    # post-commit loader result for the authenticated stop phase.
    requested_scopes = sorted({_rotate_token_hook_scope(name) for name in scoped_connectors})
    hook_publish_lock_base = os.path.join(
        data_dir,
        _TOKEN_ROTATION_HOOK_PUBLISH_LOCK_BASE_NAME,
    )
    _rotate_token_preflight_writable(
        [dotenv_path, *(_rotate_token_hook_path(data_dir, connector) for connector in requested_scopes)]
    )
    with (
        locked_file_update(hook_publish_lock_base),
        locked_config_yaml(config_file),
        locked_file_update(dotenv_path),
        ExitStack() as hook_locks,
    ):
        config_snapshot, config_mode = _snapshot_regular_file(config_file, what="gateway config")
        authoritative_cfg = load_config(data_dir=data_dir)
        current_config, current_mode = _snapshot_regular_file(config_file, what="gateway config")
        if current_config != config_snapshot or current_mode != config_mode:
            raise click.ClickException("Gateway configuration changed while token rotation was taking its snapshot.")
        configured_scopes = set(_rotate_token_configured_connectors(authoritative_cfg))
        if not set(requested_scopes).issubset(configured_scopes):
            raise click.ClickException(
                "Connector hook credential scope changed before rotation; no credentials were modified."
            )
        persisted_scopes = set(_rotate_token_persisted_hook_scopes(data_dir))
        unconfigured_scopes = sorted(persisted_scopes - configured_scopes)
        tracked_scopes = sorted(configured_scopes | persisted_scopes)
        for connector in tracked_scopes:
            hook_locks.enter_context(locked_file_update(_rotate_token_hook_path(data_dir, connector)))
        _rotate_token_preflight_writable(
            [_rotate_token_hook_path(data_dir, connector) for connector in unconfigured_scopes]
        )
        # An unconfigured sidecar can still authenticate against a gateway
        # hook route, so it is revoked once its hook can no longer run. One
        # whose hook may still run is rotated: deleting it would let that hook
        # allow every call in fail mode open.
        live_orphan_scopes = _rotate_token_live_unconfigured_scopes(
            authoritative_cfg,
            config_snapshot,
            data_dir,
            config_file,
            unconfigured_scopes,
        )
        orphan_scopes = [connector for connector in unconfigured_scopes if connector not in live_orphan_scopes]
        if require_complete_scoped_roster and set(requested_scopes) != set(
            _rotate_token_scoped_connectors(authoritative_cfg, data_dir)
        ):
            raise click.ClickException(
                "The authoritative scoped-hook connector roster changed before rotation; no credentials were modified."
            )
        snapshot = _rotate_token_snapshot_locked(dotenv_path)
        hook_snapshots = [_rotate_token_hook_snapshot_locked(data_dir, connector) for connector in tracked_scopes]
        old_token = _rotate_token_previous_value(app, snapshot)
        rendered_dotenv = _rotate_token_render(snapshot, new_token)
        _check_dotenv_size(dotenv_path, rendered_dotenv)
        pid_file = gateway_pid_path(data_dir)
        was_running = _is_pid_alive(pid_file)
        if was_running and any(
            hook_snapshot.connector in requested_scopes and not hook_snapshot.existed
            for hook_snapshot in hook_snapshots
        ):
            raise click.ClickException(
                "A running connector is missing its scoped hook credential; restart or repair setup before rotation."
            )
        old_hook_fingerprints = {
            hook_snapshot.connector: hook_snapshot.fingerprint
            for hook_snapshot in hook_snapshots
            if hook_snapshot.connector in requested_scopes and hook_snapshot.fingerprint is not None
        }
        old_orphan_fingerprints = {
            hook_snapshot.connector: hook_snapshot.fingerprint
            for hook_snapshot in hook_snapshots
            if hook_snapshot.connector in live_orphan_scopes and hook_snapshot.fingerprint is not None
        }
        hook_windows_security = {
            hook_snapshot.connector: hook_snapshot.windows_security for hook_snapshot in hook_snapshots
        }
        connector_state_a = _rotate_token_connector_state(authoritative_cfg, old_hook_fingerprints)
        new_hook_values = _rotate_token_new_hook_values(
            [*requested_scopes, *live_orphan_scopes],
            new_token,
            {**old_hook_fingerprints, **old_orphan_fingerprints},
        )
        new_hook_fingerprints = {
            connector: _rotate_token_hook_fingerprint(value) for connector, value in new_hook_values.items()
        }
        connector_state_b = _rotate_token_connector_state(
            authoritative_cfg,
            {name: value for name, value in new_hook_fingerprints.items() if name in requested_scopes},
            {name: value for name, value in new_hook_fingerprints.items() if name in live_orphan_scopes},
        )
        old_stopped = False
        mutation_attempted = False
        try:
            try:
                _run_rotate_token_lifecycle(data_dir, "stop", token=old_token, config_file=config_file)
            except BaseException as stop_error:
                # The bounded child may fail after it has completed shutdown
                # (for example while verifying listener release). If A's
                # authenticated PID disappeared, restore and readiness-check A
                # before returning without ever committing B.
                if was_running and not _is_pid_alive(pid_file) and recover_previous_runtime:
                    try:
                        _run_rotate_token_lifecycle(
                            data_dir,
                            "start",
                            token=old_token,
                            config_file=config_file,
                            connector_state=connector_state_a,
                        )
                    except BaseException:
                        cause = _rotate_token_error_text(stop_error)
                        raise click.ClickException(
                            f"Token rotation failed while stopping the gateway ({cause}); nothing was "
                            f"changed, but the gateway could not be started again. {_ROTATE_TOKEN_START_AGAIN}"
                        ) from stop_error
                raise
            old_stopped = True

            mutation_attempted = True
            _publish_dotenv_locked(dotenv_path, rendered_dotenv)
            for connector, value in sorted(new_hook_values.items()):
                atomic_write_private_bytes(
                    _rotate_token_hook_path(data_dir, connector),
                    (value + "\n").encode("ascii"),
                    windows_managed_custody=True,
                    windows_managed_security=hook_windows_security[connector],
                )
            for connector in orphan_scopes:
                path = _rotate_token_hook_path(data_dir, connector)
                _rotate_token_hook_metadata(path)
                delete_file_durable(path)
            os.environ[_GATEWAY_TOKEN_ENV] = new_token

            _run_rotate_token_lifecycle(
                data_dir,
                "start",
                token=new_token,
                config_file=config_file,
                connector_state=connector_state_b,
            )
            _rotate_token_verify_hook_values_locked(
                data_dir,
                {name: value for name, value in new_hook_values.items() if name in requested_scopes},
            )
            _rotate_token_verify_live_orphans_locked(
                data_dir,
                config_file,
                {name: value for name, value in new_hook_values.items() if name in live_orphan_scopes},
            )
            if any(os.path.lexists(_rotate_token_hook_path(data_dir, connector)) for connector in orphan_scopes):
                raise click.ClickException("A removed connector hook credential was recreated during rotation.")
            current_config, current_mode = _snapshot_regular_file(config_file, what="gateway config")
            if current_config != config_snapshot or current_mode != config_mode:
                raise click.ClickException("Gateway configuration changed during token rotation.")
            _log_setup_action(
                app,
                ACTION_SETUP_GATEWAY,
                audit_details,
                allow_offline=False,
            )
            return _RotateTokenOutcome(rotated_unconfigured=tuple(live_orphan_scopes), revoked=tuple(orphan_scopes))
        except BaseException as primary_error:
            if not old_stopped:
                raise

            if mutation_attempted:
                try:
                    # Reconcile a READY replacement (including a watchdog-start
                    # failure) while B is still the durable authentication state.
                    _run_rotate_token_lifecycle(
                        data_dir,
                        "stop",
                        token=new_token,
                        config_file=config_file,
                        cleanup=True,
                    )
                except BaseException:
                    raise click.ClickException(
                        f"Token rotation failed ({_rotate_token_error_text(primary_error)}) and the replacement "
                        "gateway could not be safely stopped; the new token was kept on disk. Run "
                        "defenseclaw-gateway restart, then defenseclaw doctor."
                    ) from primary_error

            restore_error: BaseException | None = None
            try:
                _rotate_token_restore_hook_snapshots_locked(hook_snapshots)
                _rotate_token_verify_restored_hook_snapshots_locked(hook_snapshots)
            except BaseException as exc:
                restore_error = exc
            try:
                _rotate_token_restore_locked(dotenv_path, snapshot)
            except BaseException as exc:
                if restore_error is None:
                    restore_error = exc
            if restore_error is not None:
                raise click.ClickException(
                    f"Token rotation failed ({_rotate_token_error_text(primary_error)}) and the exact prior "
                    "credential snapshots could not all be restored; the gateway remains stopped. Run "
                    "defenseclaw doctor --fix to re-issue the credentials."
                ) from restore_error

            try:
                current_config, current_mode = _snapshot_regular_file(config_file, what="gateway config")
                if current_config != config_snapshot or current_mode != config_mode:
                    _restore_regular_file_snapshot(
                        config_file,
                        config_snapshot,
                        config_mode,
                        what="gateway config",
                    )
            except BaseException:
                raise click.ClickException(
                    "Token rotation failed and the exact prior gateway configuration could not be restored; "
                    "the gateway remains stopped."
                ) from primary_error

            _restore_rotate_token_environment(environment_before)
            if was_running and recover_previous_runtime:
                try:
                    _run_rotate_token_lifecycle(
                        data_dir,
                        "start",
                        token=old_token,
                        config_file=config_file,
                        connector_state=connector_state_a,
                    )
                except BaseException:
                    raise click.ClickException(
                        f"Token rotation failed ({_rotate_token_error_text(primary_error)}). The previous "
                        f"credentials were restored, but the gateway could not be started with them. "
                        f"{_ROTATE_TOKEN_START_AGAIN}"
                    ) from primary_error
            raise
        finally:
            _restore_rotate_token_environment(environment_before)


def _refuse_rotate_token_on_managed_host() -> None:
    """Refuse per-user rotation where the organization manages DefenseClaw.

    The per-user gateway lifecycle is disabled on a standalone managed host,
    so the transaction could only fail at its first stop. Secure Client
    hosts publish no such marker and are unaffected.
    """

    from defenseclaw.upgrade_shim import managed_deployment, managed_lifecycle_command

    deployment = managed_deployment()
    if not deployment:
        return
    gateway = managed_lifecycle_command()
    if not gateway:
        remedy = "rotating the credentials of a managed Windows deployment is not available yet"
    else:
        remedy = f"an administrator rotates its per-user credentials with `sudo {gateway} rotate-credentials`"
    raise click.ClickException(
        f"This computer's DefenseClaw is managed by your organization ({deployment}), so per-user "
        f"token rotation is disabled; {remedy}. Nothing was changed."
    )


@setup.command("rotate-token")
@click.option(
    "--connector",
    default=None,
    help=(
        "Optional presentation hint (rotation covers configured scopes and every hook that may still run, "
        "and revokes unconfigured sidecars whose hooks are gone)."
    ),
)
@click.option(
    "--yes",
    "--non-interactive",
    "--accept-defaults",
    "yes",
    is_flag=True,
    help="Skip the confirmation prompt and rotate immediately (--non-interactive and --accept-defaults are aliases).",
)
@pass_ctx
def rotate_token_cmd(app: AppContext, connector: str | None, yes: bool) -> None:
    """Rotate the gateway token and connector-scoped hook credentials.

    Generates distinct 32-byte CSPRNG values, verifies and stops gateway A,
    durably commits the gateway and scoped sidecars for generation B, then
    refreshes every affected hook/plugin and verifies gateway B. Any post-stop
    failure restores the exact credential snapshots and prior ready generation.

    Rotation is global by design: configured scoped-hook credentials, and
    those of unconfigured connectors whose hooks may still run, receive
    distinct replacements; an unconfigured sidecar is revoked in the same
    transaction once the gateway proves its hook is gone. ``--connector``
    remains a presentation hint and never narrows this security boundary.

    Plan B5 / S0.5.
    """
    import secrets

    _refuse_rotate_token_on_managed_host()
    dotenv_path = _rotate_token_dotenv_path(app)
    token_env = str(getattr(app.cfg.gateway, "token_env", "") or "").strip()
    canonical_token_env = (
        token_env.casefold() == _GATEWAY_TOKEN_ENV.casefold() if os.name == "nt" else token_env == _GATEWAY_TOKEN_ENV
    )
    # A token_env naming OPENCLAW_GATEWAY_TOKEN is ignored by every resolver
    # (R-TOK), so DEFENSECLAW_GATEWAY_TOKEN is the master that rotates.
    from defenseclaw.config import is_openclaw_gateway_token_env

    if token_env and not canonical_token_env and not is_openclaw_gateway_token_env(token_env):
        raise click.ClickException(
            "Token rotation requires gateway.token_env to be unset or DEFENSECLAW_GATEWAY_TOKEN; "
            "an externally managed token environment cannot be durably rotated here."
        )

    # ``active_connectors`` is the authoritative configured roster.  The
    # command-line connector is only a restart presentation hint: treating it
    # as configuration could refresh an inactive connector while leaving the
    # real hook token stale.  Older config facades without the roster API may
    # fall back to their singular configured connector, but an explicitly
    # empty roster remains empty.
    if hasattr(app.cfg, "active_connectors"):
        configured = app.cfg.active_connectors()
    else:
        configured = [(getattr(app.cfg.guardrail, "connector", "") or "").strip()]
    actives: list[str] = []
    for raw in configured:
        active = normalize_connector(raw)
        if active and active not in actives:
            actives.append(active)
    rotation_data_dir = os.path.abspath(app.cfg.data_dir or os.path.dirname(dotenv_path))
    scoped_actives = _rotate_token_scoped_connectors(app.cfg, rotation_data_dir)

    requested_hint = normalize_connector(connector)
    if requested_hint and requested_hint not in actives:
        click.echo(f"  Ignoring inactive connector restart hint {connector!r}.")

    if not yes:
        scope = f"{len(scoped_actives)} scoped-hook credential(s)" if scoped_actives else "no scoped-hook credential"
        click.confirm(
            f"This will rotate DEFENSECLAW_GATEWAY_TOKEN in {dotenv_path},\n"
            f"replace configured scoped-hook credentials ({scope}) and those of hooks that may still run,\n"
            "revoke unconfigured sidecars whose hooks are gone,\n"
            "refresh their hooks/plugins, and restart the gateway. Continue?",
            abort=True,
        )

    audit_details = (
        f"action=rotate-token active_connectors={len(actives)} scoped_hook_tokens={len(scoped_actives)} restart=true"
    )
    target_summary = ", ".join(actives) if actives else "no active connectors"
    ux.echo(f"  {ux.dim('Rotating gateway and scoped hook credentials for')} {target_summary}…")
    # The transaction lets this typed error escape only before mutation or
    # after generation A's exact snapshots and required ready runtime have
    # been restored. Unsafe rollback/recovery failures become fatal Click errors.
    outcome = _RotateTokenOutcome()
    for attempt in range(2):
        new_token = secrets.token_hex(32)
        try:
            outcome = _rotate_token_transaction(
                app,
                dotenv_path,
                new_token,
                audit_details,
                scoped_connectors=tuple(scoped_actives),
                require_complete_scoped_roster=True,
            )
        except _RotateTokenLifecycleError as exc:
            if attempt != 0:
                raise click.ClickException(
                    f"Token rotation failed: {_rotate_token_error_text(exc)}. The previous credentials are "
                    "still in place, so nothing changed."
                ) from exc
            continue
        break

    ux.ok(
        f"Rotated DEFENSECLAW_GATEWAY_TOKEN in {dotenv_path} (mode 0o600); "
        "the gateway restarted with it and is ready."
    )
    if scoped_actives:
        ux.ok(
            f"Rotated {len(scoped_actives)} connector-scoped hook credential(s); "
            "affected hooks/plugins are verified ready."
        )
    elif actives:
        ux.subhead("no connector-scoped hook credentials to rotate")
    else:
        ux.subhead("active connector roster: none")
    for name in outcome.rotated_unconfigured:
        ux.warn(
            f"{name} is not configured, but its hook may still run, so its credential was rotated "
            f"too. Remove its hook with: defenseclaw setup remove {name}"
        )
    click.echo()
    ux.subhead("Next step: restart each agent so it picks up the new token in its")
    ux.subhead("inspect / hook subprocess invocations.")


# ---------------------------------------------------------------------------
# setup gateway
# ---------------------------------------------------------------------------


class _PortNumber(click.ParamType):
    """A TCP port, 1-65535, refused at parse time like a config.yaml port.

    An out-of-range --api-port reached the free-port probe, whose bind raised
    OverflowError as a traceback (GAP-1650).
    """

    name = "port"

    def convert(self, value, param, ctx):
        if isinstance(value, int) and not isinstance(value, bool):
            number = value
        else:
            try:
                number = int(str(value).strip(), 10)
            except ValueError:
                self.fail("use a number between 1 and 65535", param, ctx)
        if not 1 <= number <= 65535:
            self.fail("use a number between 1 and 65535", param, ctx)
        return number


_PORT_NUMBER = _PortNumber()


@setup.command("gateway")
@click.option("--remote", is_flag=True, help="Configure for a remote OpenClaw gateway (requires auth token)")
@click.option("--host", default=None, help="Gateway host")
@click.option("--port", type=_PORT_NUMBER, default=None, help="Gateway WebSocket port")
@click.option("--api-port", type=_PORT_NUMBER, default=None, help="Sidecar REST API port")
@click.option(
    "--token",
    default=None,
    envvar="DEFENSECLAW_SETUP_GATEWAY_TOKEN",
    show_envvar=True,
    help=(
        "Gateway auth token."
        " Command-line values are visible to other local users (ps); prefer the env var."
    ),
)
@click.option("--ssm-param", default=None, help="AWS SSM parameter name for token")
@click.option("--ssm-region", default=None, help="AWS region for SSM")
@click.option("--ssm-profile", default=None, help="AWS CLI profile for SSM")
@click.option("--verify/--no-verify", default=True, help="Run connectivity checks after setup (default: on)")
@click.option("--non-interactive", is_flag=True, help="Use flags instead of prompts")
@pass_ctx
def setup_gateway(
    app: AppContext,
    remote: bool,
    host,
    port,
    api_port,
    token,
    ssm_param,
    ssm_region,
    ssm_profile,
    verify: bool,
    non_interactive: bool,
) -> None:
    """Configure gateway connection for the DefenseClaw sidecar.

    By default configures for a local OpenClaw instance (auth token from
    ~/.defenseclaw/.env when OpenClaw requires it).
    Use --remote to configure for a remote gateway that requires an auth token,
    optionally fetched from AWS SSM Parameter Store.
    """
    gw = app.cfg.gateway
    previous_api_port = gw.api_port
    previous_target = (gw.host, gw.port)
    # The running gateway keeps this token until the restart after this command.
    previous_token = gw.resolved_token()

    data_dir = app.cfg.data_dir
    uses_openclaw = remote or "openclaw" in app.cfg.active_connectors()

    # Values given as flags are used as given, with or without a terminal;
    # only a bare `setup gateway` asks for them.
    if non_interactive or any(v is not None for v in (host, port, api_port, token, ssm_param)):
        if host is not None:
            gw.host = host
        if port is not None:
            gw.port = port
        if api_port is not None:
            gw.api_port = api_port
        if api_port is not None or port is not None:
            from defenseclaw.bootstrap import port_layout_conflict

            if conflict := port_layout_conflict(
                gw.api_port, int(app.cfg.guardrail.port or 0), gw.port if uses_openclaw else 0
            ):
                raise click.UsageError(conflict)
        # --token and --ssm-param give the OpenClaw gateway token: it is saved
        # as OPENCLAW_GATEWAY_TOKEN, the OpenClaw credential only (R-TOK).
        if token is not None:
            _save_secret_to_dotenv(_OPENCLAW_GATEWAY_TOKEN_ENV, token, data_dir)
        elif ssm_param:
            fetched = _fetch_ssm_token(ssm_param, ssm_region or "us-east-1", ssm_profile)
            if fetched:
                _save_secret_to_dotenv(_OPENCLAW_GATEWAY_TOKEN_ENV, fetched, data_dir)
            else:
                click.echo("error: failed to fetch token from SSM", err=True)
                raise SystemExit(1)
        elif remote and not _openclaw_credential_saved():
            ux.echo("  ⚠ --remote specified but no OpenClaw gateway token configured", err=True)
            click.echo("    Provide --token or --ssm-param, or set OPENCLAW_GATEWAY_TOKEN", err=True)
        elif uses_openclaw and not _openclaw_credential_saved():
            detected = _detect_openclaw_gateway_token(app.cfg.claw.config_file, cfg=app.cfg)
            if detected:
                _save_secret_to_dotenv(_OPENCLAW_GATEWAY_TOKEN_ENV, detected, data_dir)
    elif remote:
        _interactive_gateway_remote(gw, data_dir)
    else:
        _interactive_gateway_local(gw, app.cfg.claw.config_file, data_dir, uses_openclaw=uses_openclaw)
    _repoint_openclaw_token_env(gw)
    _ensure_master_gateway_token(data_dir)

    if gw.api_port != previous_api_port:
        _refuse_held_api_port(app.cfg, gw.api_port)
    app.cfg.save()
    # A new API port takes effect only when the gateway (re)starts, so nothing
    # listens on it yet: the connectivity check and the audit event cannot
    # succeed until then, and the gateway may be down precisely because the
    # old port was taken.
    api_port_changed = gw.api_port != previous_api_port
    # A gateway that was never started (or was stopped) has nothing to
    # verify yet and cannot record the audit event; the change applies when
    # it starts (GAP-2009). That holds for a new API port too, so a stopped
    # gateway gets the same single note (GAP-2153).
    gateway_stopped = not _is_pid_alive(gateway_pid_path(data_dir))
    keep_running_gateway_token(app.logger, data_dir, previous_token, gw.resolved_token())
    # The running gateway keeps its old OpenClaw host and port until the
    # restart that follows this command, so checking it now reports a
    # "reconnecting" FAIL row that the restart fixes (GAP-2478).
    target_changed = (gw.host, gw.port) != previous_target
    _print_gateway_summary(gw, openclaw=uses_openclaw, data_dir=app.cfg.data_dir)

    # The sidecar can only be checked while it runs on its current API port.
    check_sidecar = verify and not api_port_changed and not gateway_stopped
    if check_sidecar or (verify and uses_openclaw):
        from defenseclaw.commands.cmd_doctor import _check_openclaw_gateway, _check_sidecar, _DoctorResult

        ux.section("Verifying gateway connectivity")
        r = _DoctorResult()
        # Hook-only installs have no OpenClaw gateway to reach. The OpenClaw
        # listener check does not depend on the running sidecar, so it runs
        # for a new address (GAP-2486) and with the sidecar stopped (GAP-2505).
        if uses_openclaw:
            _check_openclaw_gateway(app.cfg, r)
        if check_sidecar and not target_changed:
            _check_sidecar(app.cfg, r)
        elif check_sidecar and not r.failed:
            click.echo("  The gateway connects to the new address after the restart below.")
            click.echo("  Check it then with: defenseclaw doctor")
        click.echo()
        if r.failed:
            click.echo("  Tip: fix the issues above, then run 'defenseclaw doctor' to re-check.")
            click.echo()

    mode = "remote" if (remote or gw.resolved_token()) else "local"
    _log_setup_action(
        app,
        ACTION_SETUP_GATEWAY,
        f"mode={mode} host={gw.host} port={gw.port}",
        # ``--no-verify`` is the explicit offline bootstrap mode used before
        # the sidecar has started. Suppress only definite runtime
        # unavailability; server rejections and every other admission failure
        # remain fatal through _log_setup_action.
        allow_offline=not verify or api_port_changed or gateway_stopped,
        # The start hint follows from the setup restart step; say only what
        # the missing gateway means for this change.
        offline_note=(
            "  Note: the gateway isn't running, so this change takes effect when it starts and was not "
            "written to the audit log. Start it with: defenseclaw-gateway start"
            if gateway_stopped
            else "  Note: nothing listens on the new API port until the gateway restarts, so this change "
            "was not written to the audit log."
            if api_port_changed
            else "  Note: the gateway could not be reached, so this change was not written to the audit log."
        ),
    )


def _refuse_held_api_port(cfg, port: int) -> None:
    """Refuse a new API port that another account or program holds (GAP-1345).

    Saving it would leave this account's gateway unable to start and send its
    hook calls, with its token, to that listener.
    """
    from defenseclaw.bootstrap import _api_port_available, _api_port_free, suggest_free_api_port
    from defenseclaw.config import api_bind_host

    host = (api_bind_host(cfg) or "127.0.0.1").strip("[]")
    if host == "localhost":
        host = "127.0.0.1"
    if _api_port_available(host, port):
        return
    free = suggest_free_api_port(host, port)
    if _api_port_free(host, port):
        # Nothing listens there, but another account's DefenseClaw config
        # uses the port: its gateway takes it again on its next start
        # (GAP-1762), so this is not "already in use".
        click.echo(
            f"error: {host}:{port} is reserved by another account's DefenseClaw gateway "
            "(that gateway is not running now, but it uses this port when it starts). "
            "config.yaml was not changed.",
            err=True,
        )
    else:
        try:
            from defenseclaw.commands.cmd_doctor import _gateway_port_holder

            holder = _gateway_port_holder(cfg)  # cfg.gateway.api_port is the new port here
        except Exception:  # noqa: BLE001 - naming the holder is best effort
            holder = ""
        click.echo(
            f"error: {host}:{port} is already in use"
            + (f" by {holder}" if holder else " (often another account's DefenseClaw gateway)")
            + "; this account's gateway could not listen there. config.yaml was not changed.",
            err=True,
        )
    click.echo(
        "  Choose a free port: defenseclaw setup gateway --api-port "
        + (str(free) if free else "<free port>")
        + " --non-interactive",
        err=True,
    )
    raise SystemExit(1)


def _interactive_gateway_local(gw, openclaw_config_file: str, data_dir: str, *, uses_openclaw: bool = True) -> None:
    click.echo()
    ux.section("Gateway Configuration (local)")
    click.echo()

    gw.host = click.prompt("  Gateway host", default=gw.host)
    gw.port = click.prompt("  Gateway port", default=gw.port, type=_PORT_NUMBER)
    gw.api_port = click.prompt("  Sidecar API port", default=gw.api_port, type=_PORT_NUMBER)
    # A hook-only roster has no OpenClaw gateway to authenticate to.
    if not uses_openclaw:
        return
    detected = _detect_openclaw_gateway_token(openclaw_config_file)
    if detected:
        _save_secret_to_dotenv(_OPENCLAW_GATEWAY_TOKEN_ENV, detected, data_dir)
        click.echo(f"  OpenClaw token saved to ~/.defenseclaw/.env ({_mask(detected)})")
    click.echo()
    click.echo("  Auth: DefenseClaw connects to OpenClaw with OPENCLAW_GATEWAY_TOKEN from ~/.defenseclaw/.env")
    click.echo("  when set, else with gateway.auth.token from openclaw.json. OpenClaw may require it even")
    click.echo("  for 127.0.0.1. The DefenseClaw API uses its own DEFENSECLAW_GATEWAY_TOKEN.")


def _interactive_gateway_remote(gw, data_dir: str) -> None:
    click.echo()
    ux.section("Gateway Configuration (remote)")
    click.echo()

    gw.host = click.prompt("  Gateway host", default=gw.host)
    gw.port = click.prompt("  Gateway port", default=gw.port, type=_PORT_NUMBER)
    gw.api_port = click.prompt("  Sidecar API port", default=gw.api_port, type=_PORT_NUMBER)

    click.echo()
    use_ssm = click.confirm("  Fetch token from AWS SSM Parameter Store?", default=True)

    token_value: str = ""
    if use_ssm:
        param = click.prompt(
            "  SSM parameter name",
            default="/openclaw/openclaw-bedrock/gateway-token",
        )
        region = click.prompt("  AWS region", default="us-east-1")
        profile = click.prompt("  AWS CLI profile", default="devops")

        click.echo("  Fetching token from SSM...", nl=False)
        fetched = _fetch_ssm_token(param, region, profile)
        if fetched:
            token_value = fetched
            click.echo(f" ok ({_mask(fetched)})")
        else:
            click.echo(" failed")
            click.echo("  Falling back to manual entry.")
            _prompt_and_save_secret(_OPENCLAW_GATEWAY_TOKEN_ENV, "", data_dir)
    else:
        _prompt_and_save_secret(_OPENCLAW_GATEWAY_TOKEN_ENV, "", data_dir)

    if token_value:
        _save_secret_to_dotenv(_OPENCLAW_GATEWAY_TOKEN_ENV, token_value, data_dir)

    if not _openclaw_credential_saved():
        ux.echo("  warning: no OpenClaw token set — sidecar will fail to connect to a remote gateway", err=True)


_OPENCLAW_TOKEN_NOTICES_SHOWN: set[str] = set()


def _detect_openclaw_gateway_token(openclaw_config_file: str, cfg=None) -> str:
    """Read the gateway auth token from openclaw.json (gateway.auth.token).

    A SecretRef token is resolved from the environment when its source is
    ``env``; any other one is never returned as a token, and one notice per
    process asks for the token in an environment variable (issue #1404).
    """
    from defenseclaw.connector_paths import _read_openclaw_json, defenseclaw_credential_names, openclaw_gateway_token

    token = openclaw_gateway_token(
        _read_openclaw_json(openclaw_config_file), credential_names=defenseclaw_credential_names(cfg)
    )
    if token.notice and token.notice not in _OPENCLAW_TOKEN_NOTICES_SHOWN:
        _OPENCLAW_TOKEN_NOTICES_SHOWN.add(token.notice)
        ux.warn(token.notice)
    return token.value


def _fetch_ssm_token(param: str, region: str, profile: str | None) -> str | None:
    cmd = [
        "aws",
        "ssm",
        "get-parameter",
        "--name",
        param,
        "--with-decryption",
        "--query",
        "Parameter.Value",
        "--output",
        "text",
        "--region",
        region,
    ]
    if profile:
        cmd.extend(["--profile", profile])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_DEFENSE_GATEWAY_LIFECYCLE_TIMEOUT_SECONDS,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return None


# ---------------------------------------------------------------------------
# Connector metadata (mirrors internal/gateway/connector/*.go)
# ---------------------------------------------------------------------------

_CONNECTOR_NAMES_FALLBACK = [
    "openclaw",
    "zeptoclaw",
    "claudecode",
    "codex",
    "hermes",
    "cursor",
    "devin",
    "copilot",
    "antigravity",
    "opencode",
    "amp",
    "kiro",
]


_CONNECTOR_NAMES = platform_support.supported_connectors(_CONNECTOR_NAMES_FALLBACK)
_HILT_MIN_SEVERITIES = ["HIGH", "MEDIUM", "LOW", "CRITICAL"]


class _PlatformConnectorChoice(click.Choice):
    """Hide unsupported choices while returning their reason on explicit use."""

    def convert(
        self,
        value: Any,
        param: click.Parameter | None,
        ctx: click.Context | None,
    ) -> Any:
        if isinstance(value, str):
            connector = normalize_connector(value)
            if connector in _CONNECTOR_NAMES_FALLBACK:
                support = platform_support.connector_platform_support(connector)
                if not support.available:
                    self.fail(
                        f"connector {connector!r} is {support.status} on "
                        f"{platform_support.host_os()}: {support.reason}",
                        param,
                        ctx,
                    )
        return super().convert(value, param, ctx)


_CONNECTOR_META: dict[str, dict[str, str]] = {
    "openclaw": {
        "label": "OpenClaw",
        "description": "fetch interceptor + before_tool_call plugin",
        "tool_mode": "both",
        "subprocess_policy": "shims",
    },
    "zeptoclaw": {
        "label": "ZeptoClaw",
        "description": "api_base redirect + proxy response-scan",
        "tool_mode": "both",
        "subprocess_policy": "shims",
    },
    "claudecode": {
        "label": "Claude Code",
        "description": "native owned hook matrix + OTLP env",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "codex": {
        "label": "Codex",
        "description": "env var + hook script + response-scan",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "hermes": {
        "label": "Hermes",
        "description": "config.yaml hooks (JSON block; fail-open) + MCP/skills/plugin inventory",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "cursor": {
        "label": "Cursor",
        "description": "user hooks with event-scoped deny + bounded local inventory",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "devin": {
        "label": "Devin",
        "description": (
            "Devin CLI and Devin Desktop (Devin Local) hooks + documented local MCP, "
            "skill, rule, and agent discovery"
        ),
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "copilot": {
        "label": "GitHub Copilot CLI",
        "description": "~/.copilot/hooks command hooks by default; optional .github/hooks workspace override",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "antigravity": {
        "label": "Antigravity",
        "description": (
            "five lifecycle hooks in ~/.gemini/config/hooks.json; only "
            "PreToolUse has documented native ask and deny responses"
        ),
        "tool_mode": "pre-execution",
        "subprocess_policy": "none",
    },
    "opencode": {
        "label": "OpenCode",
        "description": (
            "auto-loaded JS bridge with tool.execute.before blocking; "
            "bounded native local skills, plugins, agents, instructions, tools, and commands"
        ),
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "amp": {
        "label": "Amp",
        "description": "system TypeScript policy plugin with synchronous tool.call allow/confirm/block verdicts",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
    "kiro": {
        "label": "Kiro",
        "description": "Kiro IDE or CLI connector; they share the same hooks, with optional ACP",
        "tool_mode": "both",
        "subprocess_policy": "none",
    },
}


def _connector_presentation_label(connector: str) -> str:
    """Return the connector label with an explicit preview marker."""
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    if platform_support.connector_preview_on_os(connector):
        return f"{label} (preview)"
    return label


def _ensure_connector_available(connector: str) -> None:
    """Reject an unsupported host/connector pair with its recorded reason."""
    support = platform_support.connector_platform_support(connector)
    if not support.available:
        raise click.ClickException(
            f"connector {connector!r} is {support.status} on {platform_support.host_os()}: {support.reason}"
        )


_CONNECTOR_CHANGE_SURFACES: dict[str, tuple[str, ...]] = {
    "openclaw": (
        "~/.openclaw/openclaw.json plugin allow/load entries",
        "~/.openclaw/extensions/defenseclaw/",
        "~/.defenseclaw/hooks/ and subprocess policy files",
    ),
    "zeptoclaw": (
        "~/.zeptoclaw/config.json providers.*.api_base",
        "~/.zeptoclaw/config.json safety.allow_private_endpoints",
        "~/.defenseclaw/hooks/ and subprocess policy files",
    ),
    "claudecode": (
        "~/.claude/settings.json hooks",
        "~/.claude/settings.json cleanup of older DefenseClaw OTEL_* env entries",
        "Optional CodeGuard native plugin only when explicitly installed",
        "~/.defenseclaw/hooks/",
    ),
    "codex": (
        "~/.codex/config.toml hooks / features.hooks / hook trust state",
        "~/.codex/config.toml cleanup of older DefenseClaw otel entries",
        "Optional CodeGuard native skill only when explicitly installed",
        "~/.defenseclaw/hooks/ (including owner-only scoped hook credential)",
    ),
    "hermes": (
        (
            "HERMES_HOME/config.yaml hooks (defaults to "
            "%LOCALAPPDATA%\\hermes\\config.yaml on Windows and "
            "~/.hermes/config.yaml elsewhere)"
        ),
        "HERMES_HOME/config.yaml MCP entries when configured explicitly",
        "HERMES_HOME/skills and HERMES_HOME/plugins discovery/install surfaces",
        "DefenseClaw's platform-native hook runtime and connector-scoped token files",
    ),
    "cursor": (
        "~/.cursor/hooks.json hooks",
        "<workspace>/.cursor/mcp.json MCP entries when configured explicitly",
        (
            "Recursive project/user .cursor/.agents skills plus documented "
            ".claude/.codex compatibility roots"
        ),
        "<workspace>/.cursor/rules/**/*.mdc and root/nested AGENTS.md",
        (
            "Existing ~/.cursor/plugins/local plugins and user/project "
            ".cursor/.claude/.codex agents are inventoried read-only"
        ),
    ),
    "devin": (
        "<workspace>/.devin/hooks.v1.json project hooks",
        "%APPDATA%\\devin on Windows or ~/.config/devin on macOS/Linux",
        "Canonical user/project mcp_config.json plus read-only legacy config*.json MCP compatibility",
        "User and project .devin/.agents skills, rules, and file agents are discovered locally",
        "Plugins are closed beta and are not claimed; native OTLP is not claimed",
    ),
    "copilot": (
        "~/.copilot/hooks/defenseclaw.json hooks by default",
        "<workspace>/.github/hooks/defenseclaw.json hooks only when --workspace is provided",
        "~/.copilot/mcp-config.json MCP entries; optional workspace .github/mcp.json with --workspace",
        "~/.copilot/skills and ~/.copilot/agents install surfaces; optional workspace surfaces with --workspace",
        "Native OTLP env vars are documented for the process env; shell rc files are not mutated",
    ),
    "antigravity": (
        (
            "~/.gemini/config/hooks.json — five DefenseClaw-owned registrations "
            "using Antigravity's documented direct-list and matcher-group shapes; "
            "the host separately discovers <workspace>/.agents/hooks.json, so "
            "DefenseClaw owns only the global registration"
        ),
        "~/.defenseclaw/hooks/antigravity-hook.sh",
    ),
    "opencode": (
        (
            "~/.config/opencode/plugins/defenseclaw.js — DefenseClaw bridge "
            "plugin auto-loaded by opencode; no opencode.json edit and no "
            "shell-hook config patch"
        ),
        (
            "<workspace>/.opencode/skills or ~/.config/opencode/skills — "
            "native target only when the operator installs a skill"
        ),
        (
            "other local OpenCode skills, plugins, agents, instructions, tools, "
            "and commands are discovered read-only; the managed bridge is not "
            "ordinary plugin inventory and is never scanned or blocked"
        ),
    ),
    "amp": (
        (
            "~/.config/amp/plugins/defenseclaw.ts — owner-only system "
            "policy plugin loaded by Amp on macOS, Linux, and native Windows"
        ),
        (
            "~/.config/amp/settings.json or settings.jsonc, "
            "<workspace>/.amp/settings.json or settings.jsonc, "
            "and OS enterprise managed-settings.json are discovery-only"
        ),
        (
            "Amp-native amp.permissions, amp.guardedFiles.allowlist, "
            "amp.dangerouslyAllowAll, and amp.mcpPermissions are reported but never mutated"
        ),
        (
            "AGENTS.md guidance and .agents/checks / global checks are "
            "discovered read-only; DefenseClaw does not rewrite them"
        ),
        "Amp MCP registrations are discovered read-only; manage them with `amp mcp add`",
    ),
    "kiro": (
        "~/.kiro/settings/cli.json — setup sets chat.defaultAgent=defenseclaw when unset or built-in; "
        "keeps a custom default",
        "~/.kiro/settings/mcp.json is discovery-only",
        "Kiro IDE and Kiro CLI share .kiro/hooks; setup writes ~/.kiro/hooks/defenseclaw.json",
        "CLI 2.x uses a defenseclaw agent (built-in kiro_default cannot carry hooks); /agent swap defenseclaw",
        "A custom chat.defaultAgent also gets the hooks, and Kiro IDE hides agents with hooks; doctor reports it",
        "Optional ACP enforcement is configured with `defenseclaw acp setup --agent kiro`",
    ),
}


# The hook files setup writes for a connector, per host OS (Windows, other).
# On native Windows Cursor and Copilot register a PowerShell adapter and setup
# also writes the shell script (HookScriptNames in
# internal/gateway/connector/hook_only.go); Devin calls the native hook binary.
_CONNECTOR_HOOK_SCRIPT_SURFACES: dict[str, tuple[str, str]] = {
    "cursor": (
        "~/.defenseclaw/hooks/cursor-hook.ps1 (the hook Cursor runs on Windows) and cursor-hook.sh",
        "~/.defenseclaw/hooks/cursor-hook.sh",
    ),
    "copilot": (
        "~/.defenseclaw/hooks/copilot-hook.ps1 (the hook Copilot runs on Windows) and copilot-hook.sh",
        "~/.defenseclaw/hooks/copilot-hook.sh",
    ),
    "devin": (
        "the protected native defenseclaw-hook.exe boundary on Windows",
        "~/.defenseclaw/hooks/devin-hook.sh on non-Windows",
    ),
}


def _print_connector_mutation_notice(
    connector: str, *, switching_from: str | None = None, native_export_expected: bool = False
) -> None:
    """Tell operators which agent-owned files DefenseClaw will edit.

    The Go connector setup stores hash-checked snapshots before touching
    these files. On teardown, unchanged files are restored byte-for-byte;
    drifted files fall back to removing only DefenseClaw-owned hooks,
    OTel env, notify, plugin, and proxy entries.
    """
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    prefix = f"  DefenseClaw will update {label} integration files"
    if switching_from and switching_from != connector:
        old = _CONNECTOR_META.get(switching_from, {}).get("label", switching_from)
        prefix = f"  Switching from {old} first tears down its DefenseClaw integration, then updates {label}"
    click.echo(prefix + ":")
    surfaces = _CONNECTOR_CHANGE_SURFACES.get(connector, ())
    if native_export_expected and connector in {"codex", "claudecode"}:
        surfaces = (*surfaces, "managed native OTel exporter configuration and scoped credential")
    if connector in _CONNECTOR_HOOK_SCRIPT_SURFACES:
        windows_hook, other_hook = _CONNECTOR_HOOK_SCRIPT_SURFACES[connector]
        surfaces = (*surfaces, windows_hook if platform_support.host_os() == "windows" else other_hook)
    for surface in surfaces:
        click.echo(f"    - {surface}")
    click.echo(
        "  A hash-checked backup is stored before edits; teardown restores or surgically removes only "
        "DefenseClaw-owned entries."
    )


def _read_picked_connector(data_dir: str | None) -> str | None:
    """Read the connector hint written by ``scripts/install.sh``.

    The installer records the operator's chosen connector at
    ``<data_dir>/picked_connector`` (a single-line plaintext file) so
    that subsequent CLI invocations can default to it without
    re-prompting. We treat the file as advisory: the canonical runtime
    value lives in ``guardrail.connector`` once setup has run, but the
    hint lets the *first* `defenseclaw setup guardrail` after install
    pick up the operator's intent.

    The function is intentionally tolerant — a missing file, an
    unreadable file, or an unrecognized value all yield ``None`` so
    callers can fall through to detection / defaults.
    """
    if not data_dir:
        return None
    path = os.path.join(data_dir, "picked_connector")
    try:
        # Bound the read to defend against a tampered or accidentally
        # huge file: the legitimate contents are a 4-10 byte connector
        # name. We never interpret the file as code.
        with open(path, encoding="utf-8") as fh:
            raw = fh.read(64)
    except OSError:
        return None
    name = raw.strip().lower()
    if name in _CONNECTOR_NAMES:
        return name
    return None


def _detect_installed_connectors() -> list[str]:
    """Return verified installed applications in discovery precedence order.

    A connector config file is configuration evidence, not installation
    evidence.  Reuse the shared discovery model so setup, quickstart, and
    ``agent discover`` cannot disagree about that distinction.
    """
    # Setup/quickstart must reflect applications installed since the last
    # inventory cache was written, so always perform a fresh shared scan.
    disc = agent_discovery.discover_agents(use_cache=False)
    order = getattr(agent_discovery, "DISCOVERY_PRECEDENCE", ()) or tuple(disc.agents)
    found = [name for name in order if name in disc.agents and disc.agents[name].installed]
    return platform_support.supported_connectors(found)


def _detect_connector(data_dir: str | None = None) -> str | None:
    """Guess the active agent framework, preferring the install-time hint.

    Resolution order:
      1. ``<data_dir>/picked_connector`` (written by ``scripts/install.sh
         --connector ...``) — the operator's explicit choice at install
         time — when that agent is installed.
      2. Shared verified application discovery — the highest-priority
         installed agent (see ``_detect_installed_connectors``).

    Returns ``None`` when no installed agent is found: a default never
    selects an agent the machine does not have (GAP-0568), including the
    codex an older installer recorded when it had no terminal to ask on.
    """
    installed = _detect_installed_connectors()
    picked = _installed_picked_connector(data_dir, installed)
    if picked:
        return picked
    return installed[0] if installed else None


def _installed_picked_connector(data_dir: str | None, installed: list[str] | None = None) -> str | None:
    """Return the ``picked_connector`` hint only when that agent is installed.

    An older installer recorded codex when it had no terminal to ask on, so a
    hint alone never selects an agent the machine does not have (GAP-0568).
    ``installed`` reuses a discovery the caller already ran.
    """
    picked = _read_picked_connector(data_dir)
    if not picked:
        return None
    if installed is None:
        installed = _detect_installed_connectors()
    return picked if picked in installed else None


def _non_interactive_guardrail_connector(app: AppContext, gc) -> str:
    """Return the connector a non-interactive ``setup guardrail`` configures.

    Precedence:
      1. the configured primary, roster or non-default ``claw.mode``
         (``Config.active_connector``);
      2. otherwise the ``picked_connector`` hint, only when that agent is
         installed;
      3. otherwise an older implied OpenClaw that the loader kept.

    Whether an implied OpenClaw (3) exists is the loader's decision
    (``openclaw_implied_but_not_installed``). OpenClaw from 1 is kept only
    when this host has OpenClaw or a fleet link points at an OpenClaw gateway
    (``openclaw_setup_fleet_link_configured``). A stale OpenClaw instead
    yields the installed hint when it is in the enabled roster, else the
    first installed enabled roster connector, else (no roster) the installed
    hint. With none of these the result is ``""`` and setup refuses: a
    default never selects an agent the host does not have (GAP-0568), and
    roster entries stay enrolled either way.
    """
    cfg = app.cfg
    data_dir = getattr(cfg, "data_dir", None)
    configured = cfg.active_connector() if cfg.has_connector_configured() else ""
    pinned = bool(str(gc.connector or "").strip() or gc.connectors) or configured not in {"", "openclaw"}
    if not pinned:
        return _installed_picked_connector(data_dir) or configured
    if configured != "openclaw" or openclaw_presence.openclaw_setup_fleet_link_configured(cfg):
        return configured
    installed = _detect_installed_connectors()
    if platform_support.connector_supported_on_os("openclaw") and (
        "openclaw" in installed or openclaw_presence.openclaw_installed(cfg)
    ):
        return "openclaw"
    picked = _installed_picked_connector(data_dir, installed)
    if not gc.connectors:
        return picked or ""
    enrolled = [
        name
        for name in cfg.active_connectors()
        if name in installed and getattr(_existing_connector_override(gc, name), "enabled", None) is not False
    ]
    return picked if picked in enrolled else next(iter(enrolled), "")


def _select_connector_interactive(current: str, data_dir: str | None = None) -> str:
    """Present a numbered menu and return the selected connector name.

    ``data_dir`` is forwarded to ``_detect_connector`` so the install-time
    ``picked_connector`` hint can seed the menu's default. We only
    override ``current`` when it is empty or still the historical
    fallback ("openclaw") — operators who already configured a non-
    default connector should not see their choice silently flipped by
    a leftover hint file. With no installed agent the menu has no
    default and the operator picks one.
    """
    default = current
    if not default or default == "openclaw":
        default = _detect_connector(data_dir)
    click.echo()
    click.echo("  Which agent framework are you using?")
    click.echo()
    for i, name in enumerate(_CONNECTOR_NAMES, 1):
        meta = _CONNECTOR_META[name]
        marker = " *" if name == default else ""
        label = _connector_presentation_label(name)
        ux.echo(f"    {i}. {label:<22s} — {meta['description']}{marker}")
    click.echo()
    default_idx = _CONNECTOR_NAMES.index(default) + 1 if default in _CONNECTOR_NAMES else None
    raw = click.prompt(
        "  Selection",
        type=click.IntRange(1, len(_CONNECTOR_NAMES)),
        default=default_idx,
    )
    return _CONNECTOR_NAMES[raw - 1]


def _print_connector_info(name: str) -> None:
    """Print connector details after selection."""
    meta = _CONNECTOR_META.get(name, {})
    if not meta:
        return
    tool_mode = meta["tool_mode"]
    if tool_mode == "both":
        tool_display = "pre-execution + response-scan"
    else:
        tool_display = tool_mode
    support = platform_support.connector_platform_support(name)
    click.echo(f"    Connector:         {_connector_presentation_label(name)} ({name})")
    # Keep the status visible even for stable connectors when this detail view
    # is explicitly requested; it makes preview classification auditable.
    ux.echo(f"    Platform support:  {support.status} — {support.reason}")
    click.echo(f"    Tool inspection:   {tool_display}")
    click.echo(f"    Subprocess policy: {meta['subprocess_policy']}")
    click.echo()
    _print_connector_mutation_notice(name)
    if tool_mode == "response-scan":
        click.echo()
        click.secho(
            f"    Warning: {meta['label']} does not support pre-execution tool hooks.",
            fg="yellow",
        )
        click.echo("      Tool calls are scanned in LLM responses only (response-scan mode).")
        click.echo("      DefenseClaw can block the response but cannot prevent individual")
        click.echo("      tool execution if the response has already been delivered.")


def _connector_not_detected_message(label: str) -> str:
    """SU-09: the one standard 'connector not detected locally' message.

    Both the hook-connector aliases and the proxy (openclaw/zeptoclaw)
    ``setup guardrail`` path run their setup-time install check through
    ``_check_connector_version_supported_for_setup``, so routing the message
    through this single helper makes it literally one standard string across
    both connector classes (decision: unify). The *operational* "openclaw CLI
    not found" surface during a gateway restart is deliberately left distinct:
    a proxy connector genuinely needs a running CLI/gateway to restart, which a
    hook connector does not — that is a different failure than "the agent isn't
    installed".
    """
    return (
        f"{label}: agent is not installed (connector was not detected locally); "
        "setup will write DefenseClaw config, but it is not ready until the agent is installed."
    )


def _untrusted_install_found(label: str, signal: Any, probe_error: str) -> tuple[str, str, str]:
    """The agent discovery found in a folder it does not trust (GAP-2479).

    Returns the sentence that names the folder and the cause, the resolved
    binary and its folder; empty strings when the agent was not found that
    way. Discovery lists such an agent with the error "binary path is not in
    a trusted install prefix" and does not run it, so setup must not call it
    "not installed" or tell the person to install it.
    """
    binary = getattr(signal, "binary_path", "") if signal is not None else ""
    # Discovery records the cause with the binary in front of it
    # ("/path/codex: binary path is not in a trusted install prefix").
    if agent_discovery.UNTRUSTED_PREFIX_ERROR not in probe_error or not binary:
        return "", "", ""
    resolved = os.path.realpath(binary)
    parent = os.path.dirname(resolved)
    return (
        f"{label}: the agent was found at {resolved}, in a folder that is not a built-in or operator-approved "
        "trusted install prefix, so setup did not run it to read its version",
        resolved,
        parent,
    )


def _connector_contract_upgrade_guidance(
    connector: str,
    label: str,
    normalized_version: str = "",
    rerun: str = "",
) -> str:
    """Give range-aware remediation without calling every mismatch an upgrade.

    *rerun* is the command to run after the agent changes; it defaults to
    ``defenseclaw setup <connector>``.
    """

    key = normalize_connector(connector)
    rerun = rerun or f"defenseclaw setup {'claude-code' if key == 'claudecode' else key}"
    if key == "opencode":
        # V1 (opencode-ai) and V2 install the same `opencode` command, so npm
        # refuses V2 beside an npm-installed V1 (GAP-0053).
        remove_v1 = (
            "Remove OpenCode V1 first: 'npm uninstall -g opencode-ai' (with the same --prefix if you gave one). "
            if normalized_version.split(".", 1)[0] == "1"
            else ""
        )
        return (
            f"{remove_v1}Install OpenCode V2 with 'npm install -g @opencode/cli@2' "
            "(where you cannot write npm's global "
            "prefix, for your account: 'npm install -g --prefix ~/.npm-global @opencode/cli@2', with "
            f"~/.npm-global/bin first on PATH), then run: {rerun}."
        )
    broken, _ = known_broken_entry(key, normalized_version)
    if broken is not None:
        return f"Install a {label} release that is not known broken ({broken['issue']}), then run: {rerun}."
    contracts = HOOK_CONTRACTS.get(key, ())
    if key == "opencode" and normalized_version:
        major = normalized_version.split(".", 1)[0]
        contracts = tuple(c for c in contracts if c.min_agent_version.split(".", 1)[0] == major)
    if key == "kiro":
        return f"Update Kiro CLI to {KIRO_CLI_HOOK_FLOOR} or later, then run: {rerun}."
    if not contracts:
        return f"Use a {label} version covered by a DefenseClaw hook contract, then run: {rerun}."

    contract = contracts[0]
    ranged = _ranged_contracts(contracts)
    if len(contracts) > 1 and normalized_version and ranged:
        # A connector may carry consecutive reviewed contracts. For a version
        # below or above the entire covered span, point at the nearest exact
        # contract so remediation names a useful boundary instead of falling
        # back to a generic "covered version" message. The latest contract is
        # the one that starts last: without an upper bound, nothing is above
        # the span (a capped older contract was taken for the last one).
        first, last = ranged[0], ranged[-1]
        if first.min_agent_version and compare_agent_versions(normalized_version, first.min_agent_version) < 0:
            contract = first
        elif last.max_agent_version and compare_agent_versions(normalized_version, last.max_agent_version) >= 0:
            contract = last
        else:
            return f"Use a {label} version covered by a DefenseClaw hook contract, then run: {rerun}."
    requirement_parts: list[str] = []
    pins = contract.exact_agent_versions
    if normalized_version:
        # Name only the pins of the installed version's scheme: a release
        # such as Hermes 0.17.0 is never one of its release-date pins.
        def date_style(value: str) -> bool:
            major = value.split(".", 1)[0]
            return major.isdigit() and int(major) >= 1000

        installed_date_style = date_style(normalized_version)
        pins = tuple(
            pin for pin in pins if date_style(normalize_agent_version(pin)) == installed_date_style
        )
    if pins:
        requirement_parts.append("one of " + ", ".join(pins))
    range_requirement = version_range_label(contract.min_agent_version, contract.max_agent_version)
    if range_requirement:
        requirement_parts.append(range_requirement)
    requirement = " or ".join(requirement_parts) if requirement_parts else "an explicitly supported version"
    # With consecutive contracts, the nearest one alone reads as if newer
    # releases were unsupported (GAP-0049: "claudecode-hooks-v1 requires
    # >=2.1.154 and <2.1.219" for Claude Code 2.1.121, though
    # claudecode-hooks-v2 covers >=2.1.219). Name the whole supported range.
    supported = (
        supported_range_text(
            VersionRange(
                contract_id=c.contract_id,
                min_inclusive=c.min_agent_version,
                max_exclusive=c.max_agent_version,
            )
            for c in ranged
        )
        if len(contracts) > 1
        else ""
    )
    if normalized_version and range_requirement:
        if contract.min_agent_version and compare_agent_versions(
            normalized_version,
            contract.min_agent_version,
        ) < 0:
            if supported:
                return (
                    f"Upgrade {label}; installed version {normalized_version} is older than the validated "
                    f"minimum. DefenseClaw supports {label} {supported}; {contract.contract_id} covers "
                    f"{requirement}. Then run: {rerun}."
                )
            return (
                f"Upgrade {label}; installed version {normalized_version} is older than the validated "
                f"minimum. {contract.contract_id} requires {requirement}. Then run: {rerun}."
            )
        if contract.max_agent_version and compare_agent_versions(
            normalized_version,
            contract.max_agent_version,
        ) >= 0:
            return (
                f"{label} {normalized_version} is newer than DefenseClaw's validated range "
                f"({supported or requirement}). Use a validated version, or update DefenseClaw when a "
                f"matching hook contract is available; then run: {rerun}."
            )
    return (
        f"{label} {normalized_version or 'version'} is outside the validated hook contract; "
        f"{contract.contract_id} requires {requirement}. Use a covered version, then run: {rerun}."
    )


def _ranged_contracts(contracts: tuple[Any, ...]) -> list[Any]:
    """The contracts that bound a version range, oldest first."""
    return sorted(
        (c for c in contracts if c.min_agent_version or c.max_agent_version),
        key=cmp_to_key(lambda a, b: compare_agent_versions(a.min_agent_version or "0", b.min_agent_version or "0")),
    )


def _no_hook_contract_detail(label: str, version_display: str, compatibility: Any) -> str:
    """Say that the installed version has no hook contract, as the gateway does.

    Setup and first run use this sentence. "is not covered by a known hook
    contract" is the gateway's admission refusal (sidecar.go), so the CLI and
    the gateway log name the same cause.
    """
    detected_state = (
        "detected-but-unsupported-version"
        if compatibility.normalized_version
        else "detected-but-unrecognized-version"
    )
    return (
        f"{label}: {detected_state}; installed version {version_display} is not covered by a "
        f"known hook contract ({compatibility.reason})."
    )


def _unversioned_probe_next_step(probe_error: str) -> str:
    """The next step for an installed agent whose version probe recorded why it
    gave no version, matching the gateway's per-cause refusal (GAP-2479). An
    untrusted install path has its own hints; other causes have none."""
    if agent_discovery.VERSION_PROBE_TIMED_OUT in probe_error:
        return (
            "The agent did not answer its version probe in time (a cold first start or a busy host): "
            "start it once from this account and let it finish, then run setup again."
        )
    if any(
        cause in probe_error
        for cause in ("version probe exited", "version probe failed", "version probe returned empty stdout")
    ):
        return (
            "The agent did not run when its version was read: make it run from this account, "
            "for example by putting its runtime on PATH, then run setup again."
        )
    return ""


def _version_scan_persists(connector: str) -> bool:
    """Whether a setup version probe of *connector* republishes the discovery cache.

    Native Windows OpenCode/Amp setup immediately records a protected,
    connector-scoped executable selection, so its admission scan does not
    republish the process-wide discovery cache: a whole-scan write would let
    an unrelated connector whose CLI is temporarily undiscoverable lose
    already-sealed version and contract status when the gateway restarts
    every active connector. The version setup read is still recorded for
    this connector alone, by :func:`_publish_agent_signal`, so doctor and
    ``agent discover`` do not report a fresh setup as not installed until
    ``agent discover --refresh`` (GAP-0882).
    """
    connector = normalize_connector(connector)
    return connector != "codex" and not (
        connector in {"opencode", "amp"} and platform_support.host_os() == "windows"
    )


def _version_probe_did_not_answer(signal: Any) -> bool:
    """Whether the probe ran the agent and got no version: it timed out or failed.

    A cold first start of an agent (its first run on the account, an antivirus
    scan of a new install) can fail one probe that the next one passes, so the
    version gate reads such an agent once more before it refuses (GAP-1077).
    An agent the probe never reached (not found, outside the trusted prefixes)
    has another cause that a second reading does not change.
    """
    from defenseclaw.agent_selection import probe_error_means_agent_did_not_run

    if signal is None or getattr(signal, "version", "") or not getattr(signal, "binary_path", ""):
        return False
    error = getattr(signal, "error", "") or ""
    return agent_discovery.VERSION_PROBE_TIMED_OUT in error or probe_error_means_agent_did_not_run(error)


def _check_connector_version_supported_for_setup(
    connector: str,
    *,
    mode: str = "observe",
    emit: bool = True,
    data_dir: str | os.PathLike[str] | None = None,
    _allow_prompt: bool = True,
    _trusted_prompt_cache: dict[str, bool] | None = None,
    _discovery: Any = None,
    _refusal_scope: dict[str, Any] | None = None,
    human_approval: bool = False,
    openclaw_config_file: str | None = None,
) -> bool:
    """Verify the selected connector's installed version before setup.

    Runtime enforcement happens in the Go gateway too, but setup should tell
    the operator before it writes config and restarts services. A version with
    no hook contract is fatal in observe and action mode unless the explicit
    exploratory override used by the gateway is set.

    ``_allow_prompt`` gates the interactive "trust this directory" remediation.
    It defaults to ``True`` so direct CLI use is unchanged, but callers that
    must never block on stdin — the TUI, or this function's own re-entry after
    trusting a prefix — pass ``False`` to force the non-interactive path.
    ``_trusted_prompt_cache`` is a flow-local map keyed by trusted directory so
    batch setup can avoid asking the same yes/no question repeatedly.
    ``_refusal_scope`` receives ``observe_admitted=False`` and the reason when
    the refusal holds in every mode, so an action refusal is not turned into
    an observe setup (:func:`_observe_fallback_admitted`, GAP-0828).
    """
    connector = normalize_connector(connector)
    label = _CONNECTOR_META.get(connector, {}).get("label", connector or "connector")
    action_mode = (mode or "").strip().lower() == "action"
    allow_drift = envvars.lookup("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") == "1"
    try:
        disc = _discovery if _discovery is not None else agent_discovery.discover_with_probes([connector],
            use_cache=False,
            refresh=True,
            data_dir=data_dir,
            persist_cache=_version_scan_persists(connector),
        )
        signal = disc.agents.get(connector)
        if _discovery is None and _version_probe_did_not_answer(signal):
            disc = agent_discovery.discover_with_probes([connector],
                use_cache=False,
                refresh=True,
                data_dir=data_dir,
                persist_cache=_version_scan_persists(connector),
                reuse_shared=False,
            )
            signal = disc.agents.get(connector)
    except Exception as exc:
        compatibility = resolve_connector_contract(connector, "")
        if action_mode and compatibility.status != STATUS_NOT_GATED and not allow_drift:
            if emit:
                ux.err(f"{label}: could not refresh local version discovery ({exc}); refusing action-mode hook setup.")
                ux.subhead("Set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 only for exploratory testing.")
            return False
        if emit:
            ux.warn(f"{label}: could not refresh local version discovery ({exc}); setup will continue.")
        return True

    raw_version = ""
    installed = False
    probe_error = ""
    if signal is not None:
        raw_version = signal.version or ""
        installed = bool(signal.installed)
        probe_error = signal.error or ""

    if connector == "codex" and installed:
        from defenseclaw.agent_selection import codex_setup_version_problem

        if problem := codex_setup_version_problem(raw_version):
            if emit:
                ux.err(problem)
            _refuse_in_every_mode(_refusal_scope, problem)
            return False
        if _discovery is None and platform_support.host_os() == "windows":
            # Windows never takes Codex authority from this cache (the gateway
            # reads the protected setup selection), so a write that fails
            # changes no admission. The version setup just accepted is still
            # published where doctor and `agent discover` read it, or both
            # report it as not observed until `agent discover --refresh`.
            # This connector and every peer the scan read replace their
            # entries; a peer the scan missed keeps its evidence (GAP-0752).
            agent_discovery._publish_agent_signal(disc, connector, data_dir=data_dir)
        elif _discovery is None:
            if not agent_discovery._write_cache(disc, data_dir=data_dir):
                if emit:
                    ux.err("Codex version evidence could not be saved for gateway restart; no setup change was made.")
                _refuse_in_every_mode(_refusal_scope, "Codex version evidence could not be saved for gateway restart")
                return False
    elif installed and _discovery is None and not _version_scan_persists(connector):
        # Native Windows OpenCode/Amp: the scan above wrote nothing, and the
        # protected selection is not what doctor reads, so the executable and
        # version setup just verified are published here, for this connector
        # only; every peer entry stays as the cache holds it (GAP-0882). A
        # failed write changes no admission, which comes from the selection.
        agent_discovery._publish_agent_signal(disc, connector, data_dir=data_dir)

    compatibility = resolve_connector_contract(connector, raw_version)
    if connector == "kiro":
        # Every installed Kiro form is judged on its own (assess_kiro, the
        # table Go's AssessKiro holds too): setup covers a protected form,
        # and each other form is named as not protected. An installed form
        # whose version could not be read is unknown, and unknown is not
        # protected (GAP-0895, GAP-0829).
        kiro = assess_kiro_signal(signal)
        installed = installed or bool(kiro.forms)
        if kiro.selected is not None:
            raw_version = kiro.selected.version
            compatibility = resolve_connector_contract(connector, raw_version)
            if emit:
                for form in kiro.unprotected():
                    ux.warn(f"{label}: {form.reason}; it is not counted as protected.")
        elif kiro.every_mode_refusal:
            # A Kiro IDE below its floor reads no global hooks; with no
            # protected form, observe setup would stage hooks it never runs.
            if emit:
                ux.err(f"{label}: {kiro.every_mode_refusal}")
                ux.subhead("Refusing Kiro setup in observe and action mode before activation.")
            _refuse_in_every_mode(_refusal_scope, kiro.every_mode_refusal)
            return False
        elif kiro.forms and not kiro.every_mode_refusal and compatibility.status == STATUS_NOT_GATED:
            # Only unknown forms: action refuses, observe warns.
            compatibility = replace(compatibility, status=STATUS_UNVERSIONED)
    # Some CLIs end their version banner with a period ("... 1.0.90.").
    version_display = raw_version.rstrip(".") or "(not probed)"
    contract = compatibility.contract.contract_id if compatibility.contract else "none"

    if not installed:
        from defenseclaw.agent_selection import agent_did_not_run_message, probe_error_means_agent_did_not_run

        # Discovery found the agent but it failed its version probe: name that
        # and its step, not "not installed" (GAP-2479).
        did_not_run = ""
        if probe_error_means_agent_did_not_run(probe_error):
            did_not_run = agent_did_not_run_message(label, probe_error)
        untrusted, untrusted_binary, untrusted_parent = _untrusted_install_found(label, signal, probe_error)
        # Kiro is not version-gated, but nothing proves a protected Kiro form
        # on this host, so action mode refuses it like a gated connector.
        if action_mode and (compatibility.status != STATUS_NOT_GATED or connector == "kiro") and not allow_drift:
            # F9: no agent on this host is not the same as no verified hook
            # surface. In the layout the sandbox documentation recommends the
            # agent lives inside the harness image, and that image carries a
            # harness version DefenseClaw pinned and hook-fire verified. Accept
            # that evidence here; the gateway accepts the same evidence at
            # admission (hook_contract_sandbox_evidence.go), so setup and the
            # daemon do not disagree about the same host.
            evidence = verified_harness_contract(data_dir, connector)
            if evidence is not None:
                if emit:
                    ux.ok(
                        f"{label}: connector was not detected locally, but the verified harness "
                        f"image {evidence.tag} carries {evidence.harness_version} "
                        f"({evidence.contract_id}); action mode will enforce that contract."
                    )
                return True
            if emit:
                if did_not_run:
                    ux.err(f"{did_not_run}; refusing action-mode hook setup.")
                    return False
                if untrusted:
                    ux.err(f"{untrusted}; refusing action-mode hook setup.")
                    _emit_untrusted_prefix_setup_hints(untrusted_binary, untrusted_parent)
                    ux.subhead("  Or install the agent where only administrators or this account can write.")
                    return False
                ux.err(f"{label}: connector was not detected locally; refusing action-mode hook setup.")
                ux.subhead("Install the connector locally, or use observe mode until it is available.")
            return False
        if connector == "opencode" and not allow_drift:
            # The gateway refuses OpenCode while it cannot read the version
            # (no reviewed hook contract applies), so setup that wrote its
            # config first rolled back and exited 1 after the other agents'
            # "not installed" warning. Say it first and change nothing
            # (GAP-2377).
            problem = (
                f"{did_not_run or untrusted or f'{label}: agent is not installed'}; setup stopped and changed "
                f"nothing. {label}'s hook contract is chosen by its installed version, so install {label} first "
                "so it runs for this account, then run setup again: defenseclaw setup opencode"
            )
            if emit:
                ux.err(problem)
            _refuse_in_every_mode(_refusal_scope, problem)
            return False
        if emit:
            if untrusted:
                ux.warn(
                    f"{untrusted}; setup will write DefenseClaw config, but the agent is not protected until "
                    "its folder is trusted or it is installed in a trusted one."
                )
                _emit_untrusted_prefix_setup_hints(untrusted_binary, untrusted_parent)
            else:
                ux.warn(did_not_run or _connector_not_detected_message(label))
        return True

    if emit and getattr(signal, "source", "") == agent_discovery.SOURCE_CLAUDE_DESKTOP:
        # GAP-0036: a Desktop-only account. Say which Claude Code was read.
        cli_state = "the claude CLI did not answer" if signal.skipped_binaries else "no claude CLI was found"
        ux.subhead(f"{label}: using Claude Desktop's Claude Code engine {signal.binary_path} ({cli_state}).")
    if compatibility.status == STATUS_KNOWN:
        if emit and compatibility.untested:
            ux.ok(
                f"{label}: version {version_display} is an untested newer version "
                f"(tested versions end at {compatibility.newest_tested.lstrip('<')}); "
                f"no known problems, using {contract}."
            )
        elif emit:
            ux.ok(f"{label}: version {version_display} is supported by {contract}.")
        if emit and compatibility.warning:
            # Hermes 0.19.0-0.21.0: guarded, except their TUI and dashboard chat.
            ux.warn(f"{label} {version_display}: {compatibility.warning}.")
        return True

    if compatibility.status == STATUS_NOT_GATED:
        from defenseclaw.connector_contracts import OPENCLAW_NATIVE_HOOKS_SINCE, openclaw_lacks_native_hooks
        from defenseclaw.platform_support import uses_guardrail_proxy

        if (
            connector == "openclaw"
            and not uses_guardrail_proxy("openclaw")
            and openclaw_lacks_native_hooks(raw_version)
        ):
            # Windows has no guardrail proxy: OpenClaw needs its native plugin
            # hooks. Refuse before anything is saved (rel-1-0-10 GAP-0066).
            if emit:
                ux.err(
                    f"{label} {normalize_agent_version(raw_version)}: on this OS DefenseClaw guards OpenClaw "
                    f"through its native plugin hooks, which need OpenClaw {OPENCLAW_NATIVE_HOOKS_SINCE} or later. "
                    "No changes made."
                )
                ux.subhead("Upgrade OpenClaw (npm install -g openclaw@latest), then run setup again.")
            return False
        if connector == "openclaw" and human_approval and openclaw_lacks_plugin_approvals(raw_version):
            # OpenClaw before 2026.3.28 rejects approvals.plugin, so its
            # gateway would no longer start (GAP-1956).
            if emit:
                ux.err(
                    f"{label} {normalize_agent_version(raw_version)}: human approval needs OpenClaw "
                    f"{OPENCLAW_PLUGIN_APPROVALS_SINCE} or later; this version has no plugin approvals and "
                    "rejects approvals.plugin in openclaw.json. No changes made."
                )
                ux.subhead(
                    f"Upgrade OpenClaw (npm install -g openclaw@{OPENCLAW_PLUGIN_APPROVALS_SINCE} or later), "
                    "or run setup with --no-human-approval."
                )
            return False
        if emit:
            ux.ok(f"{label}: version {version_display}; connector has no hook contract gate.")
            if (
                connector == "openclaw"
                and openclaw_needs_interception_advisory(raw_version)
                and not _openclaw_native_here(connector)
            ):
                ux.warn(
                    f"{label} {normalize_agent_version(raw_version)} is in the ≥2026.6.8 transport range. "
                    "A live guardrail proxy port is not proof that agent LLM traffic is intercepted — "
                    "run `defenseclaw doctor` and confirm the OpenClaw interception check."
                )
            if connector == "openclaw":
                _warn_openclaw_setup_advisories(raw_version, human_approval, openclaw_config_file)
        return True

    if compatibility.status == STATUS_UNVERSIONED:
        detail = f"{label}: version not available"
        if probe_error:
            detail += f" ({probe_error})"
        if connector == "kiro":
            detail += (
                f"; Kiro CLI is supported from {KIRO_CLI_HOOK_FLOOR}, so this install is not "
                "counted as protected until its version is read."
            )
        else:
            detail += f"; using default hook contract {contract}."
        # SU-08: the untrusted-binary-prefix remediation prompt used to be
        # nested inside the action-mode branch, so an OBSERVE-mode setup with an
        # untrusted binary path only got a bare warning and no way to fix it.
        # Detect the untrusted-prefix case and offer the same "add to trusted
        # prefixes?" prompt in BOTH modes. Only the *consequence* of declining
        # differs: action mode refuses (the hook contract can't be verified),
        # observe mode warns and continues.
        is_untrusted_path = bool(
            probe_error == agent_discovery.UNTRUSTED_PREFIX_ERROR and signal and signal.binary_path
        )
        interactive = _allow_prompt and sys.stdin.isatty() and sys.stdout.isatty()
        resolved_bin = ""
        parent = ""
        if is_untrusted_path:
            resolved_bin = os.path.realpath(signal.binary_path)
            parent = os.path.dirname(resolved_bin)
        already_asked = bool(
            is_untrusted_path and _trusted_prompt_cache is not None and parent in _trusted_prompt_cache
        )
        if already_asked:
            interactive = False
        if emit and is_untrusted_path and interactive:
            ux.warn(detail)
            ux.subhead(f"  Binary resolves to: {resolved_bin}")
            ux.subhead(f"  Directory '{parent}' is not in the trusted prefix list.")
            ux.subhead(
                "  Trusting a directory lets DefenseClaw execute any binary placed "
                "there during discovery — only trust locations you control."
            )
            if click.confirm(f"  Add '{parent}' to trusted binary prefixes?", default=False):
                _add_trusted_bin_prefix(parent, data_dir or os.path.expanduser("~/.defenseclaw"))
                if _trusted_prompt_cache is not None:
                    _trusted_prompt_cache[parent] = True
                ux.subhead(f"  Trusted '{parent}' (saved in {config_path_for_data_dir(data_dir)}); re-checking…")
                ux.subhead(
                    "  Note: if this path is version-specific it may need re-trusting "
                    "after an upgrade — `defenseclaw setup trusted-paths add <dir>`."
                )
                # Re-run the FULL gate (now non-interactive) so the
                # version -> hook-contract check still applies. Trusting the
                # path only lets us READ the version; it must not be treated
                # as version approval. Suppressing the prompt on re-entry
                # also prevents an infinite loop when trusting the directory
                # cannot help (e.g. a world-writable parent the per-file
                # guard still rejects).
                return _check_connector_version_supported_for_setup(
                    connector,
                    mode=mode,
                    emit=emit,
                    data_dir=data_dir,
                    _allow_prompt=False,
                    _trusted_prompt_cache=_trusted_prompt_cache,
                    _refusal_scope=_refusal_scope,
                )
            if _trusted_prompt_cache is not None:
                _trusted_prompt_cache[parent] = False
            # Declined: fall through to the mode-specific handling below.

        next_step = _unversioned_probe_next_step(probe_error)
        if action_mode and not allow_drift:
            if emit:
                if not (is_untrusted_path and interactive):
                    ux.err(
                        detail + " Refusing action-mode hook setup because the installed "
                        "connector version could not be verified."
                    )
                if is_untrusted_path:
                    _emit_untrusted_prefix_setup_hints(resolved_bin, parent)
                if next_step:
                    ux.subhead(next_step)
                ux.subhead("Set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 only for exploratory testing.")
            return False

        # Observe mode (or drift override): warn and continue. When the
        # untrusted-prefix prompt above already ran interactively we've shown
        # the warning, so only append the persistent trusted-paths hint; the
        # non-prompt path still emits the generic warning.
        if emit:
            if not (is_untrusted_path and interactive):
                ux.warn(detail)
            if is_untrusted_path:
                _emit_untrusted_prefix_setup_hints(resolved_bin, parent)
            if next_step:
                ux.subhead(next_step)
        return True

    detail = _no_hook_contract_detail(label, version_display, compatibility)
    if probe_error:
        detail += f" Probe detail: {probe_error}."
    upgrade_guidance = _connector_contract_upgrade_guidance(
        connector,
        label,
        compatibility.normalized_version,
    )
    # Refused in observe mode too: a gateway started with this connector alone
    # refuses a version with no contract in every mode, so "continuing in
    # observe mode" left the gateway down after the restart (GAP-0554).
    # OpenCode needs a validated plugin contract, and a kiro-cli below the
    # floor has a surface that sends no hooks (GAP-0227): their messages say so.
    strict_unknown = connector in {"opencode", "kiro"}
    if connector == "opencode" and opencode_requires_v2_upgrade(compatibility.raw_version):
        detail = _opencode_v2_required(version_display, upgrade_guidance)
        if emit:
            ux.err(detail)
        _refuse_in_every_mode(_refusal_scope, detail)
        return False
    if compatibility.status == STATUS_UNKNOWN and not allow_drift:
        if emit:
            ux.err(detail)
            ux.subhead(upgrade_guidance)
            if connector == "opencode":
                ux.subhead(
                    "OpenCode requires a bounded validated plugin contract in both observe and action mode; "
                    "refusing setup before activation."
                )
            elif strict_unknown:
                ux.subhead("Refusing Kiro setup in observe and action mode before activation.")
            else:
                mode_name = "action" if action_mode else "observe"
                ux.subhead(
                    f"Refusing {mode_name}-mode connector setup before activation: a gateway started with "
                    "this connector alone refuses a version without a hook contract. Nothing was changed."
                )
            ux.subhead("Set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 only for exploratory testing.")
        _refuse_in_every_mode(_refusal_scope, f"{detail} {upgrade_guidance}")
        return False
    if emit:
        ux.warn(detail + " Continuing because the explicit drift override is set.")
        ux.subhead(upgrade_guidance)
    return True


def _opencode_v2_required(version_display: str, upgrade_guidance: str) -> str:
    """The refusal for an OpenCode that is not V2 (V1, another major, a git build)."""
    return (
        f"OpenCode V2 is required; detected {version_display}. This DefenseClaw guards OpenCode V2 only "
        f"(V1 is not supported). {upgrade_guidance}"
    )


def _refuse_opencode_v1_before_questions(app: AppContext) -> None:
    """Refuse an OpenCode that is not V2 before setup asks anything (rel-1-0-6 GAP-0012).

    Setup asked for the mode, whether to re-apply the hooks and whether to
    add the LLM judge, and only then refused V1 in its version check. The
    same discovery probe answers here first, without writing the discovery
    cache; anything it cannot tell (no OpenCode, no version, a probe error,
    an untrusted prefix) is left to the full check, which still runs.
    """
    try:
        disc = agent_discovery.discover_with_probes(
            ["opencode"],
            use_cache=False,
            refresh=True,
            data_dir=getattr(app.cfg, "data_dir", None) or None,
            persist_cache=False,
        )
        signal = disc.agents.get("opencode")
    except Exception:  # noqa: BLE001 - the full version check reports a probe failure
        return
    raw = (getattr(signal, "version", "") or "").strip() if signal is not None else ""
    if signal is None or not signal.installed or not raw or not opencode_requires_v2_upgrade(raw):
        return
    ux.err(
        _opencode_v2_required(
            raw.rstrip("."),
            _connector_contract_upgrade_guidance("opencode", "OpenCode", normalize_agent_version(raw)),
        )
    )
    raise click.ClickException("OpenCode setup stopped before any change; nothing was changed")


def _refuse_in_every_mode(scope: dict[str, Any] | None, reason: str) -> None:
    """Record that a setup refusal does not depend on the requested mode."""
    if scope is not None:
        scope["observe_admitted"] = False
        scope["reason"] = reason


def _observe_fallback_admitted(scope: dict[str, Any] | None) -> bool:
    """Whether a refused action request may be configured in observe mode.

    Only a refusal that depends on action mode falls back (no local install,
    an unreadable version, a version outside the action contract). A refusal
    that holds in every mode stays a refusal: a kiro-cli below its hook floor
    runs headless sessions that load no hooks, so an observe fallback would
    stage an agent DefenseClaw never sees (GAP-0828); the same holds for an
    OpenCode version outside its plugin contract and for an old Codex.
    """
    return (scope or {}).get("observe_admitted", True) is not False


def _kiro_setup_refusal(*, data_dir: str | os.PathLike[str] | None, _discovery: Any = None) -> str:
    """The reason no setup mode can protect the installed Kiro, else "".

    First-run and init extras configure connectors without the setup command;
    they ask this before they write a Kiro connector in any mode (GAP-0828).
    """
    scope: dict[str, Any] = {}
    if _check_connector_version_supported_for_setup(
        "kiro", mode="observe", emit=False, data_dir=data_dir, _allow_prompt=False,
        _discovery=_discovery, _refusal_scope=scope,
    ):
        return ""
    return str(scope.get("reason") or "Kiro cannot be protected in observe or action mode")


def _windows_opencode_requires_exact_selection(connector: str) -> bool:
    """Return whether generic discovery is forbidden as setup authority."""

    return normalize_connector(connector) == "opencode" and platform_support.host_os() == "windows"


def _remember_unverified_setup_peers(names: Any) -> None:
    try:
        ctx = click.get_current_context(silent=True)
    except RuntimeError:
        ctx = None
    if ctx is None:
        return
    peers = set(ctx.meta.get(_SETUP_UNVERIFIED_PEERS_KEY) or ())
    peers.update(normalize_connector(name) for name in names if name)
    ctx.meta[_SETUP_UNVERIFIED_PEERS_KEY] = frozenset(peers)


def _remember_runtime_skipped_peers(names: Any) -> None:
    ctx = click.get_current_context(silent=True)
    if ctx is None or not names:
        return
    peers = set(ctx.meta.get(_SETUP_RUNTIME_SKIPPED_PEERS_KEY) or ())
    peers.update(normalize_connector(name) for name in names if name)
    ctx.meta[_SETUP_RUNTIME_SKIPPED_PEERS_KEY] = frozenset(peers)


def _runtime_skipped_setup_peers() -> frozenset[str]:
    ctx = click.get_current_context(silent=True)
    if ctx is None:
        return frozenset()
    return frozenset(ctx.meta.get(_SETUP_RUNTIME_SKIPPED_PEERS_KEY) or ())


def _unverified_setup_peers() -> frozenset[str]:
    try:
        ctx = click.get_current_context(silent=True)
    except RuntimeError:
        ctx = None
    if ctx is None:
        return frozenset()
    return frozenset(ctx.meta.get(_SETUP_UNVERIFIED_PEERS_KEY) or ())


def _protected_selection_targets(connectors: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Connectors whose executable setup must verify on this OS."""

    host_os = platform_support.host_os()
    if host_os not in {"windows", "darwin"}:
        return ()
    from defenseclaw.agent_selection import setup_agent_selection_connectors

    selected = setup_agent_selection_connectors(connectors)
    if host_os == "darwin":
        return ()
    return selected


def _record_windows_setup_agent_selections(
    data_dir: str | os.PathLike[str] | None,
    connectors: list[str] | tuple[str, ...],
    *,
    _prior_snapshot: _SetupConfigSnapshot | None = None,
    required: set[str] | None = None,
    skip_unverified: bool = False,
) -> _VerifiedSetupAgentSelections | None:
    """Refresh protected executable authority for native runtime inspection.

    ``required`` names the connectors whose executable must verify; with
    ``skip_unverified`` none must (``setup --add-detected`` leaves an
    unverifiable newcomer out instead of failing the batch). Skipped peers are
    reported and are absent from the returned selection.
    """

    host_os = platform_support.host_os()
    if host_os not in {"windows", "darwin"}:
        return None
    from defenseclaw.agent_selection import (
        publish_setup_agent_selections,
        record_setup_agent_selections,
    )

    selected = _protected_selection_targets(connectors)
    if not selected:
        return None

    target_dir = data_dir or os.path.expanduser("~/.defenseclaw")
    # Each executable is probed and hashed again here; with ten connectors on
    # a busy Windows host that took minutes with no output, so setup looked
    # hung after its version line (GAP-1571).
    started = time.monotonic()
    if host_os == "windows":
        ux.subhead(
            f"Verifying {len(selected)} agent executable(s) ({', '.join(selected)}): "
            "version probe and digest; this can take a few minutes on a busy host..."
        )
    try:
        selections, selection_errors = record_setup_agent_selections(target_dir, selected)
    except OSError as exc:
        raise click.ClickException(f"could not protect explicit agent executable selection: {exc}") from exc
    if host_os == "windows" and selections:
        ux.ok(f"Verified {len(selections)} agent executable(s) in {time.monotonic() - started:.0f} s")

    for connector in selected:
        if connector not in selections and connector not in selection_errors:
            selection_errors[connector] = "selection was not recorded"
    try:
        from defenseclaw.agent_selection import record_unverified_setup_agents

        record_unverified_setup_agents(target_dir, selection_errors, selections)
    except OSError:
        pass  # Doctor's hint only; never fail setup over it.
    if selection_errors:
        # A peer's executable custody is not a prerequisite for the connector
        # being configured. This roster is the whole additive set, so on macOS
        # a slow or failing version probe aborted every
        # `defenseclaw setup <other connector>` run before a single hook file
        # was written. Fail only for the connector this run is for, and report
        # the peers that were skipped.
        must_verify = {normalize_connector(name) for name in (required or set()) if name}
        blocking = {
            name: detail
            for name, detail in selection_errors.items()
            if not skip_unverified and (not must_verify or normalize_connector(name) in must_verify)
        }
        if blocking:
            details = "; ".join(f"{name}: {detail}" for name, detail in sorted(blocking.items()))
            raise click.ClickException(
                f"cannot configure native hooks without a freshly verified selected agent executable ({details})"
            )
        for name, detail in sorted(selection_errors.items()):
            ux.warn(f"skipping {name}: could not verify its executable ({detail})")
        rerun = ", ".join(
            f"defenseclaw setup {'claude-code' if name == 'claudecode' else name}" for name in sorted(selection_errors)
        )
        ux.subhead(f"Continuing with the rest of the roster. Once the executable verifies, re-run: {rerun}")
        # The gateway may refuse a skipped peer it cannot vouch for, so the
        # readiness wait must not require it either (GAP-1052).
        _remember_unverified_setup_peers(selection_errors)
        selected = tuple(name for name in selected if name not in selection_errors)
        if not selected:
            return None
        # record_setup_agent_selections publishes nothing when any probe
        # fails, so the receipt binding below always found the previous
        # generation and aborted (GAP-1052). Publish the verified subset; the
        # gateway keeps a skipped peer's existing sealed lock as its authority.
        selections = {name: selections[name] for name in selected}
        try:
            publish_setup_agent_selections(target_dir, selections)
        except OSError as exc:
            raise click.ClickException(f"could not protect explicit agent executable selection: {exc}") from exc
    try:
        verified = _validate_setup_agent_selection_receipt(
            target_dir,
            selected,
            selections,
            prior_generation=(_prior_snapshot.agent_selection_generation if _prior_snapshot is not None else None),
        )
    except OSError as exc:
        raise click.ClickException(
            f"could not bind selected agent executables to the protected receipt: {exc}"
        ) from exc
    _publish_verified_selection_discovery(target_dir, selections)
    return verified


def _publish_verified_selection_discovery(
    data_dir: str | os.PathLike[str],
    selections: dict[str, Any],
) -> None:
    """Leave doctor the executable and version setup verified (GAP-0882).

    Native-Windows OpenCode setup skips the generic version check, so no scan
    wrote the discovery cache doctor reads and a healthy fresh setup failed
    Connector compatibility until `agent discover --refresh`. Every route
    reaches this through the one place that verifies the executables.
    Only the entry of that one connector is written; admission comes from the protected
    selection, so a write that fails changes nothing but this notice.
    """
    for name, selection in selections.items():
        if not _windows_opencode_requires_exact_selection(name):
            continue
        if not agent_discovery.publish_verified_agent(
            name,
            binary_path=selection.executable,
            version=selection.raw_version,
            data_dir=data_dir,
        ):
            ux.warn(
                f"could not record the verified {name} install for doctor; "
                "run: defenseclaw agent discover --refresh"
            )


def _guardrail_effective_mode(gc, connector: str) -> str:
    """Effective enforcement mode for CONNECTOR (tolerates SimpleNamespace stubs)."""
    if hasattr(gc, "effective_mode"):
        return gc.effective_mode(connector)
    return getattr(gc, "mode", "") or "observe"


def _judge_observe_mode_hint(connectors: list[str]) -> str:
    """Explain that the hook-lane judge skips observe-mode CONNECTORS, with the fix."""
    first = connectors[0]
    verb = "is" if len(connectors) == 1 else "are"
    return (
        f"the LLM judge reviews hook calls only for action-mode connectors, and "
        f"{', '.join(connectors)} {verb} in observe mode. Enable it with: "
        f"defenseclaw setup {'claude-code' if first == 'claudecode' else first} --mode action --enable-judge --yes"
    )


def _guardrail_setup_check_targets(app: AppContext, gc, explicit_connector: str | None) -> list[str]:
    """Connectors whose binaries should be verified before guardrail setup."""
    targets: list[str] = []

    def _add(raw: str | None) -> None:
        if not raw:
            return
        try:
            connector = normalize_connector(raw)
        except Exception:  # noqa: BLE001 - defensive against unmodeled test stubs.
            connector = str(raw).strip().lower()
        if connector and connector not in targets:
            targets.append(connector)

    if explicit_connector:
        _add(explicit_connector)
        return targets

    try:
        for connector in app.cfg.active_connectors():
            _add(connector)
    except Exception:  # noqa: BLE001 - SimpleNamespace tests may omit the method.
        pass

    if not targets:
        _add(getattr(gc, "connector", ""))
    return targets


def _guardrail_hilt_enabled_for(gc, connector: str) -> bool:
    """Effective human approval for *connector* in this setup run."""
    try:
        hilt = gc.effective_hilt(connector) if hasattr(gc, "effective_hilt") else getattr(gc, "hilt", None)
    except Exception:  # noqa: BLE001 - SimpleNamespace test stubs.
        hilt = getattr(gc, "hilt", None)
    return bool(getattr(hilt, "enabled", False))


def _check_guardrail_setup_connector_versions(
    app: AppContext,
    gc,
    *,
    explicit_connector: str | None,
    allow_prompt: bool,
    _prior_snapshot: _SetupConfigSnapshot | None = None,
    _protected_selection: _VerifiedSetupAgentSelections | None = None,
    _transaction_targets: tuple[str, ...] | None = None,
) -> bool:
    """Verify every connector affected by a guardrail setup run."""
    trusted_prompt_cache: dict[str, bool] | None = {} if allow_prompt else None
    targets = (
        list(_transaction_targets)
        if _transaction_targets is not None
        else _guardrail_setup_check_targets(app, gc, explicit_connector)
    )
    setup_snapshot = _prior_snapshot or _capture_setup_config_snapshot(app.cfg)
    exact_windows_opencode = any(_windows_opencode_requires_exact_selection(name) for name in targets)

    for connector in targets:
        if _windows_opencode_requires_exact_selection(connector):
            continue
        mode = gc.effective_mode(connector) if hasattr(gc, "effective_mode") else (getattr(gc, "mode", "") or "observe")
        version_check_kwargs = {
            "mode": mode or "observe",
            "data_dir": getattr(app.cfg, "data_dir", None),
            "_allow_prompt": allow_prompt,
            "human_approval": _guardrail_hilt_enabled_for(gc, connector),
        }
        if connector == "openclaw":
            version_check_kwargs["openclaw_config_file"] = getattr(getattr(app.cfg, "claw", None), "config_file", None)
        if trusted_prompt_cache is not None:
            version_check_kwargs["_trusted_prompt_cache"] = trusted_prompt_cache
        if not _check_connector_version_supported_for_setup(connector, **version_check_kwargs):
            _restore_setup_config_snapshot(app, setup_snapshot)
            return False
    if exact_windows_opencode:
        try:
            if _protected_selection is None:
                raise OSError("exact OpenCode selection was not recorded")
            from defenseclaw.agent_selection import setup_agent_selection_connectors

            if _protected_selection.connectors != setup_agent_selection_connectors(tuple(targets)):
                raise OSError("exact OpenCode selection does not cover this guardrail transaction")
            _revalidate_setup_agent_selections(
                app.cfg.data_dir,
                _protected_selection,
                transaction_snapshot=setup_snapshot,
            )
        except OSError as exc:
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve proof and rollback failures.
                raise click.ClickException(
                    f"guardrail executable selection proof was invalid ({exc}); "
                    f"prior state restoration failed: {rollback_exc}"
                ) from exc
            raise click.ClickException(f"guardrail executable selection changed before mutation: {exc}") from exc
    else:
        _record_windows_setup_agent_selections(
            getattr(app.cfg, "data_dir", None),
            tuple(targets),
            _prior_snapshot=setup_snapshot,
        )
    # Reconcile the judge gate only after every requested mode is admitted.
    _prune_judge_gate_to_action_scope(gc, targets)
    return True


def _warn_openclaw_setup_advisories(
    raw_version: str | None, human_approval: bool, openclaw_config_file: str | None
) -> None:
    """Name where OpenClaw shows approvals (GAP-1958, GAP-0597) and a missing
    Bedrock provider plugin (GAP-1959). Setup goes on either way. The approval
    note is a warning only for an OpenClaw whose openclaw tui does not show
    the requests (or whose version is unknown)."""
    label = f"OpenClaw {normalize_agent_version(raw_version or '') or ''}".strip()
    if human_approval:
        if openclaw_tui_shows_approvals(raw_version):
            ux.subhead(f"{OPENCLAW_APPROVAL_SURFACES}.")
        else:
            ux.warn(f"{OPENCLAW_APPROVAL_SURFACES}.")
    if not openclaw_config_file:
        return
    from defenseclaw.openclaw_json5 import load_file as _load_openclaw_json5

    try:
        openclaw_config = _load_openclaw_json5(os.path.expanduser(openclaw_config_file))
    except (OSError, ValueError):
        return
    if openclaw_bedrock_plugin_missing(raw_version, openclaw_config):
        ux.warn(
            f"{label} loads Amazon Bedrock from the external plugin {OPENCLAW_BEDROCK_PLUGIN_PACKAGE}, "
            "and openclaw.json names a Bedrock model without it, so OpenClaw model calls fail with "
            '"No API provider registered for api: bedrock-converse-stream".'
        )
        ux.subhead(f"Run: openclaw plugins install {OPENCLAW_BEDROCK_PLUGIN_PACKAGE}")
        ux.subhead("Then: openclaw plugins enable amazon-bedrock")
        plugins = openclaw_config.get("plugins") if isinstance(openclaw_config, dict) else None
        if isinstance(plugins, dict):
            allowed = plugins.get("allow")
            if isinstance(allowed, list) and "amazon-bedrock" not in allowed:
                value = _json.dumps([*allowed, "amazon-bedrock"], separators=(",", ":"))
                ux.subhead(f"Then: openclaw config set plugins.allow {shlex.quote(value)} --strict-json")
            denied = plugins.get("deny")
            if isinstance(denied, list) and "amazon-bedrock" in denied:
                value = _json.dumps(
                    [name for name in denied if name != "amazon-bedrock"], separators=(",", ":"),
                )
                ux.subhead(f"Then: openclaw config set plugins.deny {shlex.quote(value)} --strict-json")
        ux.subhead("Then: openclaw gateway restart")


def _hilt_support_note(connector: str) -> str:
    """Return the operator-facing HILT support note for a connector."""
    if connector == "openclaw":
        return f"OpenClaw supports DefenseClaw approval prompts for tool actions. {OPENCLAW_APPROVAL_SURFACES}."
    if connector == "claudecode":
        return "Claude Code supports native PreToolUse ask prompts."
    if connector == "codex":
        return "Codex has no native ask surface here; confirm verdicts are downgraded with raw_action preserved."
    if connector == "zeptoclaw":
        return "ZeptoClaw has no native ask surface; confirm verdicts are downgraded with raw_action preserved."
    if connector == "copilot":
        return (
            "Ordinary Copilot CLI cannot prove an approval prompt is available; action-mode "
            "confirmations block at preToolUse. VS Code Local retains native ask, and the "
            "Secure Client profile keeps its approval path."
        )
    if connector == "cursor":
        return (
            "Cursor setup does not enable native human approval; confirm verdicts "
            "remain attributed alerts."
        )
    if connector == "antigravity":
        return "Antigravity documents native ask only for PreToolUse."
    if connector in {"hermes", "devin",  "opencode"}:
        return (
            "This connector can block supported hook events but has no native human approval surface; "
            "confirm falls back explicitly."
        )
    return "Support depends on the connector surface."


def _configure_hilt_interactive(
    gc,
    *,
    action_connectors: list[str] | None = None,
    target_connector: str | None = None,
    flag_enabled: bool | None = None,
    flag_min_severity: str | None = None,
) -> None:
    """Prompt for human approval settings from the guardrail advanced section.

    ``flag_enabled`` / ``flag_min_severity`` are ``--human-approval`` and
    ``--hilt-min-severity``: when given, the prompts default to them, so
    pressing Enter keeps what the command line asked for (GAP-1614).
    """
    ux.section("Human Approval (HILT)")
    if action_connectors is not None:
        if not action_connectors:
            ux.subhead("Human approval is action-mode only.")
            ux.subhead("No connector is currently in action mode, so approvals are inactive.")
            return
        ux.subhead("Applies to action-mode connector(s): " + ", ".join(action_connectors))
        connector = action_connectors[0] if len(action_connectors) == 1 else (target_connector or gc.connector)
    elif (gc.mode or "observe").lower() != "action":
        ux.subhead("Human approval is action-mode only.")
        ux.subhead("Current mode is observe, so approvals are inactive and no prompts will appear.")
        return
    else:
        connector = target_connector or gc.connector
    ux.subhead(_hilt_support_note(connector))
    ux.subhead("CRITICAL findings still block. HILT can confirm risky HIGH findings first.")
    hilt = gc.hilt
    if target_connector and target_connector in (getattr(gc, "connectors", None) or {}):
        override = gc.connectors[target_connector]
        if override.hilt is None:
            current = gc.effective_hilt(target_connector)
            override.hilt = HILTConfig(enabled=current.enabled, min_severity=current.min_severity)
        hilt = override.hilt
    enabled = click.confirm(
        "  Human approval for risky actions?",
        default=hilt.enabled if flag_enabled is None else flag_enabled,
    )
    hilt.enabled = enabled
    if not enabled:
        hilt.min_severity = hilt.min_severity or "HIGH"
        return

    default_min = (flag_min_severity or hilt.min_severity or "HIGH").upper()
    if default_min not in _HILT_MIN_SEVERITIES:
        default_min = "HIGH"
    hilt.min_severity = click.prompt(
        "  Approval minimum severity",
        type=click.Choice(_HILT_MIN_SEVERITIES, case_sensitive=False),
        default=default_min,
    ).upper()


def _apply_rule_pack_selection(gc, name: str, *, connector: str | None) -> bool:
    """Select the built-in rule pack *name* with per-connector scoping (R3).

    When *connector* already owns an override block in ``gc.connectors``, the
    pack is written there and peers keep their current rule pack. Without an
    explicit connector, this is a global/all-connectors write: set
    ``gc.rule_pack`` and clear every per-connector rule-pack override so all
    active connectors inherit the same pack. Returns True when the write was
    per-connector. A custom pack is registered with ``guardrail use-pack``.
    """
    if connector and getattr(gc, "connectors", None) and connector in gc.connectors:
        gc.connectors[connector].rule_pack = name
        return True
    gc.rule_pack = name
    for block in (getattr(gc, "connectors", None) or {}).values():
        block.rule_pack = ""
    return False


def _apply_guardrail_extra_options(
    gc,
    *,
    rule_pack: str | None,
    connector: str | None = None,
    human_approval: bool | None,
    hilt_min_severity: str | None,
) -> None:
    """Apply guardrail options shared by the CLI and TUI non-interactive wizard.

    *connector* (when supplied by the caller) scopes the rule-pack write
    per-connector if that connector owns an override block, else global — the
    R3 consistency fix so ``setup guardrail --connector X`` matches ``setup X``.
    """

    if rule_pack is not None:
        _apply_rule_pack_selection(gc, rule_pack, connector=connector)
    per_connector = bool(connector and getattr(gc, "connectors", None) and connector in gc.connectors)
    _apply_hilt_setup(
        gc,
        connector=connector or "",
        per_connector=per_connector,
        hilt=human_approval,
        hilt_min_severity=hilt_min_severity,
    )
    if not per_connector and not gc.hilt.min_severity:
        gc.hilt.min_severity = "HIGH"


def _resolve_judge_hook_gate(
    value: str | None,
    *,
    judge_just_enabled: bool,
    current: list[str],
    connector: str | None = None,
    judge_enabled_by_run: bool = False,
    judge_was_on: bool = False,
) -> list[str] | None:
    """Resolve ``--judge-hook-connectors`` into a new ``judge.hook_connectors`` gate (B2).

    The hook-lane judge is tunable per connector via
    ``guardrail.judge.hook_connectors``. Guardrail-level setup can still opt
    every hook connector into judge review; direct connector setup defaults to
    the connector being configured. This flag remains the explicit
    non-interactive / advanced surface for widening or narrowing that gate.

    Accepted values:
      * ``all`` / ``*``  → ``["*"]`` (the all-hook-connectors sentinel)
      * ``none`` / ``""``→ ``[]`` (judge proxy lane only)
      * a comma-separated list of hook-enforced connector names

    Returns the new gate list, or ``None`` to leave the existing gate
    untouched. When the flag is omitted and the judge is being turned on for the
    first time this run with no gate yet, default to ALL active hook connectors
    (``["*"]``) — the agreed product default (tui.md §10.2) so enabling the
    judge never silently no-ops on the hook lane. A deliberate empty gate on a
    re-run (judge already enabled) is preserved, not re-armed.

    ``connector`` is the hook connector the operator named (``--connector``).
    A command that names one connector must not change the others (GAP-1113),
    so the default gate is that connector alone, added to a gate that already
    lists others. An ``["*"]`` gate of a judge that was already on covers it and
    stays; the ``["*"]`` a config carries while the judge is off is only the
    dormant default, so the named connector replaces it.
    """
    if value is not None:
        low = value.strip().lower()
        if low in ("all", "*"):
            return ["*"]
        if low in ("", "none"):
            return []
        names: list[str] = []
        for token in value.split(","):
            token = token.strip()
            if not token:
                continue
            norm = normalize_connector(token)
            if norm not in _HOOK_ENFORCED_CONNECTORS:
                raise click.UsageError(
                    f"--judge-hook-connectors: {token!r} is not a hook-enforced "
                    f"connector. Choose from {sorted(_HOOK_ENFORCED_CONNECTORS)}, "
                    "or pass 'all' / 'none'."
                )
            if norm not in names:
                names.append(norm)
        return names
    named = normalize_connector(connector) if connector else ""
    if named in _HOOK_ENFORCED_CONNECTORS:
        if not judge_enabled_by_run or (judge_was_on and current == ["*"]):
            return None
        kept = list(current) if judge_was_on else [c for c in current if c != "*"]
        return kept if named in kept else [*kept, named]
    if judge_just_enabled and not current:
        return ["*"]
    return None


# ---------------------------------------------------------------------------
# setup guardrail
# ---------------------------------------------------------------------------


@setup.command("guardrail")
@click.option(
    "--disable",
    is_flag=True,
    help="Disable guardrail and restore connector config where applicable.",
)
# ``--connector`` is the canonical name (matches scripts/install.sh and
# /v1/connectors). ``--agent`` is kept as an alias for backward
# compatibility with existing scripts and docs. Both bind to the same
# ``agent_name`` parameter; supplying both flags will simply use the
# last one parsed by Click, which is consistent with Click's standard
# behavior for aliased options.
@click.option(
    "--connector",
    "--agent",
    "agent_name",
    type=_PlatformConnectorChoice(_CONNECTOR_NAMES, case_sensitive=False),
    default=None,
    help=(
        "Agent framework connector. Alias: --agent. When omitted: the "
        "connector an earlier run saved, else the one picked at install "
        "time; if neither is set, pass --connector with the agent you use "
        "(the interactive wizard also suggests a connector it finds on "
        "this machine)."
    ),
)
@click.option("--mode", "guard_mode", type=click.Choice(["observe", "action"]), default=None, help="Guardrail mode")
@click.option(
    "--scanner-mode",
    type=click.Choice(["local", "remote", "both"]),
    default=None,
    help="Scanner mode (local patterns, remote Cisco API, or both)",
)
@click.option("--cisco-endpoint", default=None, help="Cisco AI Defense API endpoint")
@click.option("--cisco-api-key-env", default=None, help="Env var name holding Cisco AI Defense API key")
@click.option("--cisco-timeout-ms", type=int, default=None, help="Cisco AI Defense timeout (ms)")
@click.option("--port", "guard_port", type=int, default=None, help="Guardrail proxy port")
@click.option("--block-message", default=None, help="Custom message shown when a request is blocked (empty = default)")
@click.option(
    "--detection-strategy",
    type=click.Choice(["regex_only", "regex_judge", "judge_first"]),
    default=None,
    help="Detection strategy (regex_only, regex_judge, judge_first)",
)
# J3: per-direction detection-strategy overrides. The base --detection-strategy
# only sets the global field; these write the existing per-direction slots
# (guardrail.detection_strategy_{prompt,completion,tool_call}) so an operator
# can opt the judge into the tool-output / tool-call lanes. OFF by default
# (opt-in) — omitting a flag leaves that direction inheriting the base
# strategy. The gateway reads them through GuardrailConfig.EffectiveStrategy.
@click.option(
    "--detection-strategy-prompt",
    type=click.Choice(["regex_only", "regex_judge", "judge_first"]),
    default=None,
    help="Per-direction detection strategy for the prompt lane (opt-in; default inherits --detection-strategy).",
)
@click.option(
    "--detection-strategy-completion",
    type=click.Choice(["regex_only", "regex_judge", "judge_first"]),
    default=None,
    help=(
        "Per-direction detection strategy for the tool-output/completion lane "
        "(opt-in; off by default: judging tool output adds an LLM round-trip "
        "per tool call)."
    ),
)
@click.option(
    "--detection-strategy-tool-call",
    type=click.Choice(["regex_only", "regex_judge", "judge_first"]),
    default=None,
    help=(
        "Per-direction detection strategy for the tool-call lane (opt-in; off "
        "by default)."
    ),
)
@click.option(
    "--rule-pack",
    type=click.Choice(["default", "strict", "permissive"]),
    default=None,
    help="Guardrail rule-pack profile",
)
@click.option("--judge-model", default=None, help="LLM judge model (e.g. anthropic/claude-sonnet-4-20250514)")
@click.option("--judge-api-base", default=None, help="LLM judge API base URL (e.g. Bifrost URL)")
@click.option("--judge-api-key-env", default=None, help="Env var name for judge API key")
@click.option(
    "--judge-provider",
    default=None,
    help=("Judge LLM provider (e.g. anthropic, bedrock, vertex_ai). Persisted to guardrail.judge.llm.provider."),
)
@click.option(
    "--judge-region",
    default=None,
    help="Judge regional provider region (Bedrock/Vertex). Persisted to guardrail.judge.llm.region.",
)
@click.option(
    "--judge-instance-name",
    default=None,
    help="Custom-provider instance for the judge. Persisted to guardrail.judge.llm.instance_name.",
)
@click.option(
    "--judge-hook-connectors",
    default=None,
    help=(
        "Hook-lane judge gate (guardrail.judge.hook_connectors). The judge "
        "always covers the proxy lane; hook connectors are opt-in. Pass 'all' "
        "(or '*'), 'none', or a comma-separated list of hook-enforced "
        "connectors (e.g. hermes,codex). When omitted and the judge is being "
        "enabled with --connector X, only X is added to the gate and the other "
        "connectors are left as they are; without --connector, the first "
        "enablement covers all active hook connectors."
    ),
)
@click.option(
    "--llm-role",
    type=click.Choice(["judge_only", "judge_and_agent"]),
    default=None,
    help=(
        "How the LLM is used by this connector. 'judge_only' (hook-based "
        "connectors like Codex/Claude Code) configures only the guardrail "
        "judge. 'judge_and_agent' (proxy-backed connectors like OpenClaw/"
        "ZeptoClaw) configures both judge and the agent's upstream LLM."
    ),
)
@click.option(
    "--inherit-from",
    "judge_inherit_from",
    type=click.Choice(["", "guardrail", "scanners.skill", "scanners.mcp", "scanners.plugin"]),
    default=None,
    help=(
        "Copy resolved provider/model/api_key_env from a sibling LLM "
        "block onto guardrail.judge.llm before applying flags."
    ),
)
@click.option(
    "--inherit-llm/--no-inherit-llm",
    "judge_inherit_llm",
    default=None,
    help=(
        "Shortcut for --inherit-from guardrail. Copies the connector's "
        "agent-side LLM into guardrail.judge.llm so the judge reuses the "
        "same model/key."
    ),
)
@click.option(
    "--judge-auth-mode",
    default=None,
    help=(
        "Generic judge auth-mode. Maps to --judge-bedrock-auth-mode / "
        "--judge-azure-auth-mode / --judge-vertex-auth-mode depending on "
        "--judge-provider."
    ),
)
@click.option("--judge-bedrock-region", default=None, help="AWS region for the Bedrock judge (e.g. us-east-1).")
@click.option(
    "--judge-bedrock-auth-mode",
    type=click.Choice(["api_key", "iam_credentials", "profile", "instance_role"]),
    default=None,
    help="Bedrock auth strategy for the judge.",
)
@click.option(
    "--judge-bedrock-access-key-env", default=None, help="Env var holding AWS access key ID for the Bedrock judge."
)
@click.option(
    "--judge-bedrock-secret-key-env", default=None, help="Env var holding AWS secret access key for the Bedrock judge."
)
@click.option(
    "--judge-bedrock-session-token-env", default=None, help="Env var holding AWS session token for the Bedrock judge."
)
@click.option(
    "--judge-bedrock-profile-name", default=None, help="AWS profile name when judge-bedrock-auth-mode=profile."
)
@click.option(
    "--judge-bedrock-inference-profile",
    default=None,
    help="Bedrock inference-profile prefix for the judge (e.g. 'us.').",
)
@click.option(
    "--judge-bedrock-deployment",
    "judge_bedrock_deployment_aliases",
    multiple=True,
    help="Judge Bedrock model alias formatted ``alias=model-id`` (repeatable).",
)
@click.option("--judge-vertex-project-id", default=None, help="GCP project ID for the Vertex AI judge.")
@click.option("--judge-vertex-region", default=None, help="GCP region/location for the Vertex AI judge.")
@click.option(
    "--judge-vertex-auth-mode",
    type=click.Choice(["service_account", "adc", "workload_identity"]),
    default=None,
    help="Vertex auth strategy for the judge.",
)
@click.option(
    "--judge-vertex-service-account-json-env",
    default=None,
    help="Env var holding the path to the Vertex service-account JSON (judge).",
)
@click.option(
    "--judge-azure-endpoint",
    default=None,
    help="Azure OpenAI endpoint for the judge (e.g. https://name.openai.azure.com).",
)
@click.option(
    "--judge-azure-api-version", default=None, help="Azure OpenAI api-version for the judge (e.g. 2024-10-21)."
)
@click.option(
    "--judge-azure-auth-mode",
    type=click.Choice(["api_key", "managed_identity"]),
    default=None,
    help="Azure auth strategy for the judge.",
)
@click.option(
    "--judge-azure-deployment-alias",
    "judge_azure_deployment_aliases",
    multiple=True,
    help="Judge Azure deployment alias formatted ``model=deployment`` (repeatable).",
)
@click.option(
    "--judge-tls-ca-cert-file",
    default=None,
    type=click.Path(exists=False, dir_okay=False),
    help="PEM CA bundle for self-signed judge endpoints (inline-stored on guardrail.judge.llm.tls.ca_cert_pem).",
)
@click.option(
    "--judge-insecure-skip-verify",
    is_flag=True,
    default=False,
    help="Disable TLS verification for the judge endpoint (lab use only).",
)
@click.option(
    "--human-approval/--no-human-approval",
    default=None,
    help="Enable or disable human approval (HILT) for risky actions",
)
@click.option(
    "--hilt-min-severity",
    type=click.Choice(_HILT_MIN_SEVERITIES, case_sensitive=False),
    default=None,
    help="Minimum severity that asks for human approval",
)
@click.option(
    "--workspace",
    "--workspace-dir",
    "workspace_dir",
    default=None,
    help=_WORKSPACE_OPTION_HELP,
)
@click.option(
    "--restart/--no-restart", default=True, help="Restart gateway and the active connector after setup (default: on)"
)
@click.option(
    "--non-interactive",
    "--accept-defaults",
    "--yes",
    "non_interactive",
    is_flag=True,
    help="Use flags instead of prompts (aliases: --accept-defaults, --yes)",
)
@pass_ctx
def setup_guardrail(
    app: AppContext,
    disable: bool,
    agent_name: str | None,
    guard_mode,
    guard_port,
    scanner_mode,
    cisco_endpoint,
    cisco_api_key_env,
    cisco_timeout_ms,
    block_message,
    detection_strategy,
    detection_strategy_prompt: str | None,
    detection_strategy_completion: str | None,
    detection_strategy_tool_call: str | None,
    rule_pack,
    judge_model,
    judge_api_base,
    judge_api_key_env,
    judge_provider: str | None,
    judge_region: str | None,
    judge_instance_name: str | None,
    judge_hook_connectors: str | None,
    llm_role: str | None,
    judge_inherit_from: str | None,
    judge_inherit_llm: bool | None,
    judge_auth_mode: str | None,
    judge_bedrock_region: str | None,
    judge_bedrock_auth_mode: str | None,
    judge_bedrock_access_key_env: str | None,
    judge_bedrock_secret_key_env: str | None,
    judge_bedrock_session_token_env: str | None,
    judge_bedrock_profile_name: str | None,
    judge_bedrock_inference_profile: str | None,
    judge_bedrock_deployment_aliases: tuple[str, ...],
    judge_vertex_project_id: str | None,
    judge_vertex_region: str | None,
    judge_vertex_auth_mode: str | None,
    judge_vertex_service_account_json_env: str | None,
    judge_azure_endpoint: str | None,
    judge_azure_api_version: str | None,
    judge_azure_auth_mode: str | None,
    judge_azure_deployment_aliases: tuple[str, ...],
    judge_tls_ca_cert_file: str | None,
    judge_insecure_skip_verify: bool,
    human_approval,
    hilt_min_severity,
    workspace_dir: str | None,
    restart: bool,
    non_interactive: bool,
    _prior_snapshot: _SetupConfigSnapshot | None = None,
) -> None:
    """Configure the LLM guardrail that inspects your agent's prompts and responses.

    Every prompt and response is inspected for prompt injection, secrets,
    PII, and data exfiltration patterns, through the agent's hooks or the
    DefenseClaw gateway, depending on the connector.

    Use --connector (alias: --agent) to pick the agent connector. It
    decides how LLM traffic is intercepted, how tool calls are inspected
    and which subprocess policy applies. When omitted, it is the connector
    an earlier run saved, then the one picked at install time. If neither
    is set, pass --connector with the agent you use.

    \b
    Two modes:
      observe - log findings, never block (default, recommended to start)
      action  - block prompts/responses that match security policies

    Use --disable to turn off the guardrail and restore direct LLM access.
    To check the result afterwards, run: defenseclaw doctor
    """

    if cisco_api_key_env is not None:
        cisco_api_key_env = _validated_api_key_env_name(cisco_api_key_env, "'--cisco-api-key-env'")
    if judge_api_key_env is not None:
        # Same check for the judge key's env var name (GAP-2593).
        judge_api_key_env = _validated_api_key_env_name(
            judge_api_key_env, "'--judge-api-key-env'", DEFENSECLAW_LLM_KEY_ENV
        )

    gc = app.cfg.guardrail
    explicit_connector = normalize_connector(agent_name) if agent_name else None
    no_connector_message = (
        "no agent connector is configured, so setup guardrail has nothing to protect. "
        "Pass --connector <agent> (for example --connector claudecode), "
        "or run defenseclaw setup <connector> first."
    )

    if disable:
        # Always restart on disable — leaving the proxy running defeats the
        # purpose of disabling. The fetch interceptor also needs OpenClaw
        # to restart (which happens automatically when openclaw.json changes).
        _disable_guardrail(app, gc, restart=True)
        return

    # Validate explicit operator input before mutating the in-memory config.
    # Stored/picked fallback values are checked after resolution below.
    if explicit_connector:
        _ensure_connector_available(explicit_connector)
        _refuse_proxy_next_to_hook_connectors(gc, explicit_connector)
        # GAP-2452: the same rule as 'setup <connector>' (GAP-2426): a hook
        # connector here would replace a guarded OpenClaw/ZeptoClaw.
        proxy_active = _guarded_proxy_connector(gc)
        if proxy_active and explicit_connector not in _PROXY_BACKED_CONNECTORS:
            _refuse_hook_setup_over_proxy_connector(explicit_connector, proxy_active)
        _refuse_guardrail_for_connector_not_set_up(app.cfg, explicit_connector)
    elif (
        non_interactive
        and not app.cfg.has_connector_configured()
        and not _installed_picked_connector(getattr(app.cfg, "data_dir", None))
    ):
        # GAP-2609: on a no-connector install (init --connector none) the
        # fallback below enrolled OpenClaw, an agent the operator never chose.
        raise click.ClickException(no_connector_message)

    try:
        # `setup openclaw|zeptoclaw` switches the connector in memory before it
        # gets here, so it passes the rollback point it took first (GAP-2473).
        setup_snapshot = _prior_snapshot or _capture_setup_config_snapshot(
            app.cfg, capture_runtime=_windows_runtime_rollback(restart)
        )
    except OSError as exc:
        reason, next_step = _setup_rollback_point_failure(exc)
        raise click.ClickException(f"cannot establish guardrail setup rollback point: {reason}\n{next_step}") from exc

    protected_selection: _VerifiedSetupAgentSelections | None = None
    selection_attempted = False
    transaction_targets: tuple[str, ...] | None = None
    pending_guardrail_secrets: list[_PendingGuardrailSecret] = []
    guardrail_secret_transaction: _GuardrailSecretTransaction | None = None

    def preselect_guardrail_targets(targets: list[str] | tuple[str, ...]) -> None:
        """Select exact OpenCode authority once, before guardrail mutation."""

        nonlocal protected_selection, selection_attempted, transaction_targets
        normalized_targets = tuple(dict.fromkeys(normalize_connector(name) for name in targets if name))
        if not any(_windows_opencode_requires_exact_selection(name) for name in normalized_targets):
            return
        if transaction_targets is not None and transaction_targets != normalized_targets:
            raise click.ClickException("guardrail transaction targets changed after selection")
        transaction_targets = normalized_targets
        if selection_attempted:
            raise click.ClickException("guardrail executable selection was attempted more than once")
        selection_attempted = True
        try:
            protected_selection = _record_windows_setup_agent_selections(
                getattr(app.cfg, "data_dir", None),
                normalized_targets,
                _prior_snapshot=setup_snapshot,
            )
            if protected_selection is None or protected_selection.record_for("opencode") is None:
                raise click.ClickException("native-Windows OpenCode guardrail setup has no concrete exact selection")
        except Exception as exc:
            rollback_errors: list[str] = []
            for label, restore in (
                ("agent_selection.json", _restore_setup_agent_selection_snapshot),
                ("hook_contract_lock.json", _restore_setup_hook_contract_lock_snapshot),
            ):
                try:
                    restore(app.cfg, setup_snapshot)
                except Exception as rollback_exc:  # noqa: BLE001 — restore independent authority files.
                    rollback_errors.append(f"{label}: {rollback_exc}")
            if rollback_errors:
                raise click.ClickException(
                    f"guardrail executable selection failed ({exc}); "
                    f"authority rollback was incomplete: {'; '.join(rollback_errors)}"
                ) from exc
            raise

    def restore_precommit_guardrail_selection() -> None:
        """Restore transaction-owned exact authority after an interactive no-op."""

        if protected_selection is None:
            _restore_setup_config_in_memory(app, setup_snapshot)
            return
        rollback_errors: list[str] = []
        for label, restore in (
            (
                "in-memory config",
                lambda: _restore_setup_config_in_memory(app, setup_snapshot),
            ),
            (
                "agent_selection.json",
                lambda: _restore_setup_agent_selection_snapshot(app.cfg, setup_snapshot),
            ),
            (
                "hook_contract_lock.json",
                lambda: _restore_setup_hook_contract_lock_snapshot(app.cfg, setup_snapshot),
            ),
        ):
            try:
                restore()
            except Exception as exc:  # noqa: BLE001 — restore independent transaction state.
                rollback_errors.append(f"{label}: {exc}")
        if rollback_errors:
            raise click.ClickException(
                "guardrail cancellation authority rollback was incomplete: " + "; ".join(rollback_errors)
            )

    def restore_guardrail_secret_publication() -> _GuardrailSecretRollbackStatus:
        """Restore a published judge secret and release its rollback snapshot."""

        nonlocal guardrail_secret_transaction
        if guardrail_secret_transaction is None:
            return _guardrail_secret_rollback_status()
        transaction = guardrail_secret_transaction
        try:
            status = _restore_guardrail_secret_transaction(transaction)
        except BaseException:
            transaction.clear()
            status = _guardrail_secret_rollback_status("secret-rollback-error")
        guardrail_secret_transaction = None
        return status

    def restore_guardrail_setup_after_secret_publication() -> _GuardrailSecretRollbackStatus:
        """Restore desired setup state and independently restore secret custody."""

        status_codes: list[str] = []
        try:
            _restore_setup_config_snapshot(app, setup_snapshot)
        except BaseException:  # Secret restoration must still run.
            status_codes.append("setup-rollback-error")
        status_codes.extend(restore_guardrail_secret_publication().codes)
        return _guardrail_secret_rollback_status(*status_codes)

    def publish_guardrail_secrets(*, dotenv_lock_held: bool = False) -> _GuardrailSecretTransaction | None:
        """Publish pending secrets and preserve the setup rollback contract."""

        secret_publication_expected = bool(pending_guardrail_secrets)
        secret_publication_failed = False
        secret_publication_rollback_incomplete = False
        size_refusal: _GuardrailSecretFailure | None = None
        try:
            transaction = _publish_pending_guardrail_secrets(
                pending_guardrail_secrets,
                app.cfg.data_dir,
                dotenv_lock_held=dotenv_lock_held,
            )
        except _GuardrailSecretFailure as publication_failure:
            if not secret_publication_expected:
                raise
            secret_publication_rollback_incomplete = (
                publication_failure.code == "publication-failed-rollback-incomplete"
            )
            if publication_failure.code == "publication-dotenv-size-limit":
                size_refusal = publication_failure
            secret_publication_failed = True
        except BaseException:
            if not secret_publication_expected:
                raise
            secret_publication_failed = True
        if secret_publication_failed:
            if size_refusal is not None and not selection_attempted:
                # The bounded writer has changed no file or process value. Restore
                # only the in-memory setup draft; republishing the snapshot would
                # change file identity on a refusal that needs no rollback.
                _restore_setup_config_in_memory(app, setup_snapshot)
                raise size_refusal from None
            setup_rollback_failed = False
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except BaseException:
                setup_rollback_failed = True
            if setup_rollback_failed and secret_publication_rollback_incomplete:
                failure_code = "publication-failed-setup-and-secret-rollback-incomplete"
            elif secret_publication_rollback_incomplete:
                failure_code = "publication-failed-secret-rollback-incomplete"
            elif setup_rollback_failed:
                failure_code = "publication-failed-setup-rollback-incomplete"
            else:
                failure_code = "publication-failed-setup-restored"
            if size_refusal is not None and not setup_rollback_failed:
                raise size_refusal from None
            raise _GuardrailSecretFailure(failure_code) from None

        return transaction

    aid = app.cfg.cisco_ai_defense

    if non_interactive:
        # B2: snapshot the judge gate state BEFORE the judge config below can
        # flip ``gc.judge.enabled`` on, so the hook-gate default only fires when
        # this run actually turns the judge on (not on every re-run).
        judge_enabled_by_this_run = False
        judge_was_on = bool(gc.judge.enabled)
        # Connector resolution order in non-interactive mode: an explicit
        # --connector / --agent flag, then _non_interactive_guardrail_connector
        # (configured primary or roster, installed picked hint, older implied
        # OpenClaw). There is no connector fallback on an unconfigured host.
        # We deliberately do NOT run filesystem auto-detect (the
        # ``~/.claude`` / ``~/.codex`` heuristic) in non-interactive mode:
        # those directories often pre-exist on developer workstations
        # and would silently flip the connector behind the operator's
        # back during scripted installs. Filesystem detection is only
        # used in the interactive picker where the operator can see and
        # confirm the suggested default.
        target_connector = explicit_connector or _non_interactive_guardrail_connector(app, gc)
        if not target_connector:
            raise click.ClickException(no_connector_message)
        _ensure_connector_available(normalize_connector(target_connector))
        configured_connectors = getattr(gc, "connectors", None)
        if (
            explicit_connector
            or not configured_connectors
            or not any(_windows_opencode_requires_exact_selection(name) for name in configured_connectors)
        ):
            target_connectors = (target_connector,)
        else:
            target_connectors = tuple(_guardrail_setup_check_targets(app, gc, None))
        preselect_guardrail_targets(target_connectors)

        if explicit_connector:
            roster = getattr(gc, "connectors", None) or {}
            if not (roster and target_connector in roster):
                gc.connector = target_connector
            elif normalize_connector((gc.connector or "").strip()) not in {normalize_connector(n) for n in roster}:
                # GAP-0371: a primary mirror that is not on the roster (an
                # earlier build's half switch left one) names a connector that
                # is not set up; the summary, claw.mode and the gateway's
                # primary must follow the connector this run configures.
                gc.connector = target_connector
        elif not (gc.connector or "").strip() or normalize_connector(gc.connector.strip()) == "openclaw":
            gc.connector = target_connector
        per_connector_target = bool(
            explicit_connector
            and getattr(gc, "connectors", None)
            and target_connector in gc.connectors
        )
        if guard_mode and not explicit_connector:
            mode_targets = _guardrail_setup_check_targets(app, gc, None)
            gc.mode = guard_mode
            if getattr(gc, "connectors", None) and mode_targets:
                _write_per_connector_modes(
                    gc,
                    {connector: guard_mode for connector in mode_targets},
                )
        elif per_connector_target:
            if guard_mode:
                gc.connectors[target_connector].mode = guard_mode
            elif not gc.mode:
                gc.mode = "observe"
        else:
            gc.mode = guard_mode or gc.mode or "observe"
        gc.scanner_mode = scanner_mode or gc.scanner_mode or "local"
        if cisco_endpoint is not None:
            aid.endpoint = cisco_endpoint
        if cisco_api_key_env is not None:
            aid.api_key_env = cisco_api_key_env
        if cisco_timeout_ms is not None:
            aid.timeout_ms = cisco_timeout_ms
        gc.port = guard_port or gc.port or 4000
        if guard_port:
            from defenseclaw.bootstrap import port_layout_conflict

            if conflict := port_layout_conflict(
                int(app.cfg.gateway.api_port or 0),
                gc.port,
                app.cfg.gateway.port if "openclaw" in app.cfg.active_connectors() else 0,
            ):
                raise click.UsageError(conflict)
        if block_message is not None and per_connector_target:
            gc.connectors[target_connector].block_message = block_message
        elif block_message is not None:
            gc.block_message = block_message
            block_message_targets = (
                _guardrail_setup_check_targets(app, gc, None) if getattr(gc, "connectors", None) else []
            )
            for connector in block_message_targets:
                entry = gc.connectors.get(connector)
                if entry is None:
                    entry = PerConnectorGuardrailConfig()
                    gc.connectors[connector] = entry
                entry.block_message = block_message
        if detection_strategy is not None:
            gc.detection_strategy = detection_strategy
        _apply_guardrail_extra_options(
            gc,
            rule_pack=rule_pack,
            connector=explicit_connector,
            human_approval=human_approval,
            hilt_min_severity=hilt_min_severity,
        )
        # Optional: inherit a sibling LLM block onto guardrail.judge.llm
        # before applying per-judge flags so non-empty operator overrides
        # always win on top.
        effective_inherit_from = judge_inherit_from
        if judge_inherit_llm and not effective_inherit_from:
            # --inherit-llm is a friendlier alias for --inherit-from guardrail.
            effective_inherit_from = "guardrail"
        if effective_inherit_from:
            _apply_llm_inherit(app.cfg, inherit_from=effective_inherit_from, target_path="guardrail.judge")
        if judge_model is not None:
            gc.judge.llm.model = judge_model
            gc.judge.enabled = True
            judge_enabled_by_this_run = True
        if judge_api_base is not None:
            gc.judge.llm.base_url = judge_api_base
        if judge_api_key_env is not None:
            gc.judge.llm.api_key_env = judge_api_key_env
            # Mirror the interactive path (see _interactive_guardrail_setup):
            # when the operator supplies a NEW env var that diverges from the
            # unified DEFENSECLAW_LLM_KEY, share it into the v5 top-level
            # ``llm.api_key_env`` so every other LLM-using component
            # (MCP/skill/plugin scanners) resolves through the same key.
            # Writing to the deprecated v4 ``default_llm_api_key_env`` would
            # be scrubbed by ``setup migrate-llm`` on next load and silently
            # undo this setting.
            unified_env = app.cfg.llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV
            if (
                judge_api_key_env
                and judge_api_key_env != DEFENSECLAW_LLM_KEY_ENV
                and judge_api_key_env != unified_env
                and not app.cfg.llm.api_key_env
            ):
                app.cfg.llm.api_key_env = judge_api_key_env
        if judge_model is not None or judge_api_base is not None or judge_api_key_env is not None:
            # GAP-2176: write only the v5 guardrail.judge.llm block, like the
            # wizard (GAP-1121). Config load already copied any v4
            # judge.{model,api_base,api_key_env} into judge.llm, so clearing
            # them loses nothing and stops the deprecation warning.
            gc.judge.model = ""
            gc.judge.api_base = ""
            gc.judge.api_key_env = ""
        if judge_provider is not None:
            next_judge_provider = judge_provider.strip().lower()
            # A switch away from provider custom drops the judge's instance
            # binding unless --judge-instance-name names one (GAP-2379, as GAP-2235).
            if (
                next_judge_provider != (gc.judge.llm.provider or "").strip().lower()
                and next_judge_provider != "custom"
                and judge_instance_name is None
            ):
                gc.judge.llm.instance_name = ""
            gc.judge.llm.provider = next_judge_provider
        if judge_region is not None:
            gc.judge.llm.region = judge_region.strip()
        if judge_instance_name is not None:
            gc.judge.llm.instance_name = judge_instance_name.strip()

        # Generic --judge-auth-mode → provider-typed alias.
        effective_jbed_auth = judge_bedrock_auth_mode
        effective_jver_auth = judge_vertex_auth_mode
        effective_jaz_auth = judge_azure_auth_mode
        if judge_auth_mode is not None:
            jprov = (judge_provider or gc.judge.llm.provider or "").strip().lower()
            if jprov == "bedrock" and effective_jbed_auth is None:
                effective_jbed_auth = judge_auth_mode
            elif jprov in ("azure", "azure_openai") and effective_jaz_auth is None:
                effective_jaz_auth = judge_auth_mode
            elif jprov in ("vertex_ai", "vertex", "gemini") and effective_jver_auth is None:
                effective_jver_auth = judge_auth_mode

        _apply_llm_provider_typed_flags(
            gc.judge.llm,
            bedrock_region=judge_bedrock_region,
            bedrock_auth_mode=effective_jbed_auth,
            bedrock_access_key_env=judge_bedrock_access_key_env,
            bedrock_secret_key_env=judge_bedrock_secret_key_env,
            bedrock_session_token_env=judge_bedrock_session_token_env,
            bedrock_profile_name=judge_bedrock_profile_name,
            bedrock_inference_profile=judge_bedrock_inference_profile,
            bedrock_deployment_aliases=judge_bedrock_deployment_aliases,
            vertex_project_id=judge_vertex_project_id,
            vertex_region=judge_vertex_region,
            vertex_auth_mode=effective_jver_auth,
            vertex_service_account_json_env=judge_vertex_service_account_json_env,
            azure_endpoint=judge_azure_endpoint,
            azure_api_version=judge_azure_api_version,
            azure_auth_mode=effective_jaz_auth,
            azure_deployment_aliases=judge_azure_deployment_aliases,
            tls_ca_cert_file=judge_tls_ca_cert_file,
            insecure_skip_verify=judge_insecure_skip_verify,
        )

        if llm_role is not None:
            gc.llm_role = llm_role
        elif not gc.llm_role:
            # Default the role based on the connector class so saved
            # configs declare the intent even when the operator didn't
            # supply --llm-role explicitly.
            gc.llm_role = (
                "judge_and_agent"
                if (target_connector or app.cfg.active_connector()) in _PROXY_BACKED_CONNECTORS
                else "judge_only"
            )
        if detection_strategy is not None:
            if _strategy_uses_judge(detection_strategy):
                gc.judge.enabled = True
                judge_enabled_by_this_run = True
            elif detection_strategy == "regex_only":
                gc.judge.enabled = False
        if judge_hook_connectors is not None:
            hook_gate_value = judge_hook_connectors.strip().lower()
            if hook_gate_value in ("", "none"):
                gc.judge.enabled = False
                gc.detection_strategy = "regex_only"
                gc.detection_strategy_completion = "regex_only"
            else:
                gc.judge.enabled = True
                judge_enabled_by_this_run = True
                if not gc.detection_strategy or gc.detection_strategy == "regex_only":
                    gc.detection_strategy = "regex_judge"
        gc.enabled = True

        # Apply sensible strategy defaults when judge is enabled
        if gc.judge.enabled:
            if not gc.detection_strategy or gc.detection_strategy == "regex_only":
                gc.detection_strategy = "regex_judge"
            if not getattr(gc, "detection_strategy_completion", None):
                gc.detection_strategy_completion = "regex_only"

        # J3: explicit per-direction strategy overrides win over auto-seeded
        # defaults. A regex_only completion flag remains the operator's opt-out
        # from tool-output judge coverage.
        if detection_strategy_prompt is not None:
            gc.detection_strategy_prompt = detection_strategy_prompt
        if detection_strategy_completion is not None:
            gc.detection_strategy_completion = detection_strategy_completion
        if detection_strategy_tool_call is not None:
            gc.detection_strategy_tool_call = detection_strategy_tool_call

        # B2: hook-lane judge gate. Honor an explicit --judge-hook-connectors,
        # else default to ALL active hook connectors when the judge is turned on
        # for the first time (tui.md §10.2), so a non-interactive / TUI-driven
        # judge setup never leaves the hook lane silently un-judged.
        new_gate = _resolve_judge_hook_gate(
            judge_hook_connectors,
            judge_just_enabled=(
                gc.judge.enabled and judge_enabled_by_this_run and not list(gc.judge.hook_connectors or [])
            ),
            current=list(gc.judge.hook_connectors or []),
            connector=explicit_connector,
            judge_enabled_by_run=bool(gc.judge.enabled and judge_enabled_by_this_run),
            judge_was_on=judge_was_on,
        )
        if new_gate is not None:
            gc.judge.hook_connectors = new_gate
        if judge_hook_connectors is not None and new_gate and "*" not in new_gate:
            # GAP-2175: the hook-lane judge only covers action-mode connectors,
            # and the version check below would silently drop observe-mode
            # ones (leaving the judge off). Refuse before anything is saved.
            scope = (
                list(transaction_targets)
                if transaction_targets is not None
                else _guardrail_setup_check_targets(app, gc, target_connector)
            )
            observe_named = [c for c in new_gate if c in scope and _guardrail_effective_mode(gc, c) != "action"]
            if observe_named:
                _clear_pending_guardrail_secrets(pending_guardrail_secrets)
                restore_precommit_guardrail_selection()
                raise click.UsageError(
                    "--judge-hook-connectors was not applied: " + _judge_observe_mode_hint(observe_named)
                )

        if gc.judge.enabled and list(gc.judge.hook_connectors or []) and detection_strategy_completion is None:
            _default_hook_judge_completion_strategy(gc)

        if gc.scanner_mode in ("remote", "both"):
            key_env = aid.api_key_env or "CISCO_AI_DEFENSE_API_KEY"
            if scanner_mode:
                if not aid.endpoint:
                    ux.echo("  ✗ --scanner-mode=remote requires --cisco-endpoint or a configured endpoint", err=True)
                    raise SystemExit(1)
                if not os.environ.get(key_env):
                    ux.echo(f"  ✗ --scanner-mode=remote but ${key_env} is not set", err=True)
                    raise SystemExit(1)
            elif not aid.endpoint or not os.environ.get(key_env):
                gc.scanner_mode = "local"
                ux.echo("  ℹ Cisco AI Defense credentials not configured — using local scanner only")
    else:
        secret_collection_failure_code: str | None = None
        interactive_targets: list[tuple[str, ...]] = []
        if guard_mode or human_approval is not None or hilt_min_severity:
            click.echo("  The prompts below default to the flags you passed; add --yes to skip them.")
        try:
            interactive_completed = _interactive_guardrail_setup(
                app,
                gc,
                agent_name=agent_name,
                default_mode=guard_mode,
                human_approval=human_approval,
                hilt_min_severity=hilt_min_severity,
                _pre_mutation_selection=lambda targets: interactive_targets.append(tuple(targets)),
                _pending_secrets=pending_guardrail_secrets,
            )
            if not interactive_completed:
                _clear_pending_guardrail_secrets(pending_guardrail_secrets)
                restore_precommit_guardrail_selection()
                click.echo("  Guardrail not enabled. Run again without declining to configure.")
                return
            # Keep the complete-size decision stable while selection authority
            # changes and the pending secrets are published.
            pending_secret_lock_held = bool(pending_guardrail_secrets)
            dotenv_path = os.path.join(app.cfg.data_dir, ".env")
            with locked_file_update(dotenv_path) if pending_secret_lock_held else nullcontext():
                _preflight_pending_guardrail_secret_size(pending_guardrail_secrets, app.cfg.data_dir)
                for targets in interactive_targets:
                    preselect_guardrail_targets(targets)
                _apply_guardrail_extra_options(
                    gc,
                    rule_pack=rule_pack,
                    connector=explicit_connector,
                    human_approval=human_approval,
                    hilt_min_severity=hilt_min_severity,
                )
                guardrail_secret_transaction = publish_guardrail_secrets(
                    dotenv_lock_held=pending_secret_lock_held
                )
        except _DotenvSizeError as error:
            _clear_pending_guardrail_secrets(pending_guardrail_secrets)
            restore_precommit_guardrail_selection()
            raise _GuardrailSecretFailure("publication-dotenv-size-limit", str(error)) from None
        except click.Abort:
            secret_was_collected = bool(pending_guardrail_secrets)
            _clear_pending_guardrail_secrets(pending_guardrail_secrets)
            selection_rollback_failed = False
            try:
                restore_precommit_guardrail_selection()
            except BaseException:
                selection_rollback_failed = True
            if not secret_was_collected:
                if selection_rollback_failed:
                    raise click.ClickException(
                        "guardrail setup was aborted; prior selection authority restoration failed"
                    ) from None
                raise
            secret_collection_failure_code = (
                "collection-aborted-rollback-incomplete" if selection_rollback_failed else "collection-aborted-restored"
            )
        except _GuardrailSecretFailure:
            raise
        except BaseException:
            if not pending_guardrail_secrets:
                restore_precommit_guardrail_selection()
                raise
            _clear_pending_guardrail_secrets(pending_guardrail_secrets)
            selection_rollback_failed = False
            try:
                restore_precommit_guardrail_selection()
            except BaseException:
                selection_rollback_failed = True
            secret_collection_failure_code = (
                "collection-failed-rollback-incomplete" if selection_rollback_failed else "collection-failed-restored"
            )
        if secret_collection_failure_code is not None:
            raise _GuardrailSecretFailure(secret_collection_failure_code) from None

    if non_interactive:
        guardrail_secret_transaction = publish_guardrail_secrets()

    if not gc.enabled:
        if guardrail_secret_transaction is not None:
            rollback_status = restore_guardrail_setup_after_secret_publication()
            if not rollback_status.complete:
                raise _GuardrailSecretFailure("not-enabled-rollback-incomplete") from None
        click.echo("  Guardrail not enabled. Run again without declining to configure.")
        return

    judge_on_before_versions = bool(gc.judge.enabled)
    # An 'all' gate pruned to nothing already warns (GAP-2297); don't repeat it.
    judge_gate_was_all = list(gc.judge.hook_connectors or []) == ["*"]
    validation_failed_with_secret = False
    try:
        versions_supported = _check_guardrail_setup_connector_versions(
            app,
            gc,
            explicit_connector=(target_connector if non_interactive else explicit_connector),
            allow_prompt=not non_interactive,
            _prior_snapshot=setup_snapshot,
            _protected_selection=protected_selection,
            _transaction_targets=transaction_targets,
        )
    except BaseException:
        if guardrail_secret_transaction is None:
            raise
        validation_failed_with_secret = True
    if validation_failed_with_secret:
        rollback_status = restore_guardrail_setup_after_secret_publication()
        failure_code = (
            "validation-failed-restored" if rollback_status.complete else "validation-failed-rollback-incomplete"
        )
        raise _GuardrailSecretFailure(failure_code) from None
    if not versions_supported:
        rollback_status = restore_guardrail_secret_publication()
        if not rollback_status.complete:
            raise _GuardrailSecretFailure("validation-refused-rollback-incomplete") from None
        raise click.ClickException(
            "guardrail setup did not pass connector preflight; prior settings were restored. "
            f"Resolve the error above, then rerun: {_guardrail_setup_command_name()}"
        )
    if non_interactive and judge_on_before_versions and not gc.judge.enabled and not judge_gate_was_all:
        # GAP-2175: the judge was requested, but every connector in scope is
        # in observe mode, so the gate prune turned it back off. Say so.
        observe_scope = [
            c
            for c in (
                list(transaction_targets)
                if transaction_targets is not None
                else _guardrail_setup_check_targets(app, gc, target_connector)
            )
            if _guardrail_effective_mode(gc, c) != "action"
        ]
        if observe_scope:
            ux.warn("The LLM judge was not enabled: " + _judge_observe_mode_hint(observe_scope), indent="  ")

    setup_failed_with_secret = False
    try:
        ok, warnings = execute_guardrail_setup(app, save_config=True, workspace_dir=workspace_dir)
    except BaseException as exc:
        if guardrail_secret_transaction is not None:
            setup_failed_with_secret = True
        else:
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve the original setup failure.
                raise click.ClickException(
                    f"guardrail setup failed ({exc}); prior state restoration failed: {rollback_exc}"
                ) from exc
            raise
    if setup_failed_with_secret:
        rollback_status = restore_guardrail_setup_after_secret_publication()
        failure_code = "setup-failed-restored" if rollback_status.complete else "setup-failed-rollback-incomplete"
        raise _GuardrailSecretFailure(failure_code) from None
    if not ok:
        rollback_status = restore_guardrail_setup_after_secret_publication()
        if not rollback_status.complete:
            raise _GuardrailSecretFailure("setup-refused-rollback-incomplete") from None
        return
    if any(warning.startswith("Config not saved") for warning in warnings):
        rollback_status = restore_guardrail_setup_after_secret_publication()
        if not rollback_status.complete:
            raise _GuardrailSecretFailure("config-save-rollback-incomplete") from None
        return

    aid = app.cfg.cisco_ai_defense

    # --- Summary ---
    click.echo()
    summary_connector = app.cfg.active_connector()
    connector_label = _CONNECTOR_META.get(summary_connector, {}).get("label", summary_connector)
    _actives = list(app.cfg.active_connectors()) if hasattr(app.cfg, "active_connectors") else []
    _multi = len(_actives) > 1
    scope_val = (
        f"workspace ({app.cfg.claw.workspace_dir})"
        if getattr(app.cfg.claw, "workspace_dir", "")
        else "global user config"
    )
    if _multi:
        # All connectors are peers. Show each connector's *effective*
        # per-connector policy (override > global) instead of collapsing
        # the summary to the singular guardrail.connector. The genuinely
        # global fields (port/model/scanner/judge/redaction) are listed
        # once below since they apply to every connector.
        rows = [
            ("guardrail.connectors", ", ".join(_actives)),
            ("scope", scope_val),
        ]
        for c in _actives:
            hilt_c = gc.effective_hilt(c)
            # An unset rule_pack is the built-in default pack.
            rp_label = gc.effective_rule_pack(c) or "default"
            rows.append((f"  [{c}] mode", gc.effective_mode(c)))
            rows.append((f"  [{c}] rule_pack", rp_label))
            rows.append((f"  [{c}] hook_fail_mode", _guardrail_summary_hook_fail_mode(app.cfg, c)))
            rows.append(
                (
                    f"  [{c}] hilt",
                    f"{str(bool(hilt_c.enabled)).lower()} (min {hilt_c.min_severity or 'HIGH'})",
                )
            )
        rows.append(("guardrail.port", str(gc.port)))
        rows += _legacy_guardrail_llm_rows(gc)
        # The strategy that runs, as guardrail status shows it: regex_only
        # while the judge is off (GAP-1647).
        for c in _actives:
            rows.append((f"  [{c}] detection_strategy", _effective_detection_strategy(gc, c)))
        if gc.api_base:
            rows.append(("guardrail.api_base", gc.api_base[:60] + "..." if len(gc.api_base) > 60 else gc.api_base))
    else:
        rows = [
            ("guardrail.connector", f"{connector_label} ({gc.connector})"),
            ("scope", scope_val),
            # The values this connector runs with: a guardrail.connectors entry
            # wins over the top-level keys, as guardrail status shows (GAP-2239).
            ("guardrail.mode", gc.effective_mode(gc.connector)),
            # No guardrail proxy carries native OpenClaw (Windows): no port.
            *(() if _openclaw_native_here(gc.connector) else (("guardrail.port", str(gc.port)),)),
            *_legacy_guardrail_llm_rows(gc),
            ("guardrail.detection_strategy", _effective_detection_strategy(gc, gc.connector)),
            ("guardrail.rule_pack", gc.effective_rule_pack(gc.connector) or "default"),
        ]
        if gc.api_base:
            rows.append(("guardrail.api_base", gc.api_base[:60] + "..." if len(gc.api_base) > 60 else gc.api_base))
        if gc.block_message:
            truncated = gc.block_message[:60] + "..." if len(gc.block_message) > 60 else gc.block_message
            rows.append(("guardrail.block_message", truncated))
        rows.append(("guardrail.hook_fail_mode", _guardrail_summary_hook_fail_mode(app.cfg, gc.connector)))
        hilt = gc.effective_hilt(gc.connector)
        rows.append(("guardrail.hilt.enabled", str(bool(hilt.enabled)).lower()))
        rows.append(("guardrail.hilt.min_severity", hilt.min_severity or "HIGH"))
    if gc.judge.enabled:
        rows.append(("guardrail.judge.enabled", "true"))
        # GAP-2056: show the judge LLM in use (guardrail.judge.llm layered on
        # llm), not the deprecated guardrail.judge.{model,api_base,api_key_env}
        # fields the judge step clears.
        judge_llm = app.cfg.resolve_llm("guardrail.judge")
        rows.append(("guardrail.judge.llm.model", judge_llm.model))
        if judge_llm.base_url:
            judge_base_url = judge_llm.base_url
            if len(judge_base_url) > 60:
                judge_base_url = judge_base_url[:60] + "..."
            rows.append(("guardrail.judge.llm.base_url", judge_base_url))
        rows.append(("judge credentials", _judge_llm_credentials(judge_llm)))
        hook_gate = gc.judge.hook_connectors or []
        rows.append(
            (
                "guardrail.judge.hook_connectors",
                "all" if hook_gate == ["*"] else (", ".join(hook_gate) if hook_gate else "(none — hook lane off)"),
            )
        )
        if gc.judge.fallbacks:
            rows.append(("guardrail.judge.fallbacks", ", ".join(gc.judge.fallbacks)))
    if gc.scanner_mode in ("remote", "both"):
        rows.append(("cisco_ai_defense.endpoint", aid.endpoint))
        rows.append(("cisco_ai_defense.api_key_env", aid.api_key_env))
        rows.append(("cisco_ai_defense.timeout_ms", str(aid.timeout_ms)))
    # Colored two-column rendering. ``ux.kv`` aligns and dims the
    # key while keeping the value in the default fg so it pops out.
    # Empty/missing values render as a dim em-dash so the row still
    # tracks the column instead of looking truncated.
    for key, val in rows:
        ux.kv(key, val)
    click.echo()

    if gc.judge.enabled and (
        judge_warning := _judge_unconfigured_warning(app.cfg, app.cfg.resolve_llm("guardrail.judge"))
    ):
        # Doctor was the first to say the judge could not run (GAP-2363).
        warnings = [*warnings, judge_warning]

    if warnings:
        ux.section("Warnings", divider_char="─")
        for w in warnings:
            ux.warn(w)
        click.echo()

    if restart:
        readiness_failed_with_secret = False
        try:
            _restart_services(
                app.cfg.data_dir,
                app.cfg.gateway.host,
                app.cfg.gateway.port,
                connector=app.cfg.active_connector(),
                connectors=app.cfg.active_connectors(),
            )
        except BaseException as exc:
            if guardrail_secret_transaction is None:
                _rollback_failed_connector_application(app, setup_snapshot, exc)
            readiness_failed_with_secret = True
        if readiness_failed_with_secret:
            secret_rollback_status = restore_guardrail_secret_publication()
            safe_cause = _GuardrailSecretFailure("readiness-failed")
            unexpected_rollback_failure = False
            try:
                _rollback_failed_connector_application(
                    app,
                    setup_snapshot,
                    safe_cause,
                    _secret_safe=True,
                    _secret_rollback_complete=secret_rollback_status.complete,
                )
            except _GuardrailSecretFailure:
                raise
            except BaseException:
                unexpected_rollback_failure = True
            if unexpected_rollback_failure:
                raise _GuardrailSecretFailure("readiness-rollback-error") from None
    else:
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True
        click.echo("  Next steps:")
        click.echo("    Restart the defenseclaw sidecar for changes to take effect:")
        click.echo("       defenseclaw-gateway restart")
        click.echo()

    click.echo("  To disable and revert:")
    click.echo("    defenseclaw setup guardrail --disable")
    click.echo()

    _log_setup_action(
        app,
        ACTION_SETUP_GUARDRAIL,
        f"mode={gc.mode} scanner_mode={gc.scanner_mode} port={gc.port} model={gc.model} hilt={bool(gc.hilt.enabled)!s}",
        allow_offline=not restart,
        change=(
            "guardrail-setup",
            f"scope={app.cfg.active_connector() or 'unconfigured'}:{gc.mode} "
            f"mode={gc.mode} scanner_mode={gc.scanner_mode}",
        ),
    )
    if guardrail_secret_transaction is not None:
        guardrail_secret_transaction.clear()
    guardrail_secret_transaction = None


# ---------------------------------------------------------------------------
# setup <hook connector>  —  observe-by-default aliases
# ---------------------------------------------------------------------------
#
# These are thin wrappers around the hook-driven setup branch. They
# exist because operators who only want telemetry (no traffic
# interception, no enforcement) currently have to walk through the full
# ``setup guardrail`` wizard, answer "yes" to a single confirm, and
# trust that the wizard does the right thing under the hood. The
# aliases shortcut that by defaulting to observe mode while still
# accepting ``--mode action`` for hook-native blocking:
#
#   defenseclaw setup codex          → observe by default for Codex
#   defenseclaw setup claude-code    → observe by default for Claude Code
#   defenseclaw setup hermes         → observe by default for Hermes
#   defenseclaw setup cursor         → observe by default for Cursor
#   defenseclaw setup devin          → observe by default for Devin
#   defenseclaw setup copilot        → observe by default for GitHub Copilot CLI
#   defenseclaw setup antigravity    → observe by default for Antigravity (agy)
#
# Both commands also flip ``claw.mode`` so the rest of the CLI/TUI
# (skill scanner, MCP scanner, plugin scanner, overview panels) reads
# from the matching connector's source-of-truth files (``~/.codex`` or
# ``~/.claude``) instead of OpenClaw's default ``~/.openclaw`` layout.
# Without this flip, ``defenseclaw scan skills`` after ``setup codex``
# would scan ``~/.openclaw/skills`` and miss every Codex skill — a
# foot-gun we explicitly want to close.
#
# Hook connectors have no proxy data path to engage. Observe mode
# records via hooks and native OTel where documented; action mode uses
# the same hook bus to return deny verdicts on policy hits.

# Stable hint filename used by ``defenseclaw setup guardrail`` and
# ``defenseclaw quickstart`` to default the connector picker after a
# fresh install. Mirrors the ``picked_connector`` constant baked into
# scripts/install.sh — keeping these in sync means re-running the
# alias commands here updates the hint just like the installer would.
_PICKED_CONNECTOR_FILENAME = "picked_connector"
_AGENT_SELECTION_FILENAME = "agent_selection.json"
_AGENT_DISCOVERY_FILENAME = "agent_discovery.json"
_HOOK_CONTRACT_LOCK_FILENAME = "hook_contract_lock.json"
_AGENT_SELECTION_MAX_BYTES = 64 << 10
_AGENT_DISCOVERY_MAX_BYTES = 4 << 20
_HOOK_CONTRACT_LOCK_MAX_BYTES = 16 << 20
_SETUP_CONFIG_MAX_BYTES = 16 << 20
_SETUP_CODEX_BACKUP_MAX_BYTES = 32 << 20
_ACTIVE_CONNECTOR_STATE_MAX_BYTES = 64 << 10
# Runtime evidence is hashed in chunks and never held in memory. The Windows
# hook executable (about 115 MB) is one of these files, so the cap only stops
# an endless read.
_SETUP_RUNTIME_ARTIFACT_MAX_BYTES = 1 << 30
_SETUP_RUNTIME_RECEIPT_MAX_FILES = 128
_SETUP_RUNTIME_REGISTRATION_MAX_FILES = 128
_SETUP_RUNTIME_SNAPSHOT_ATTEMPTS = 6
_SETUP_RUNTIME_SNAPSHOT_RETRY_SECONDS = 0.2
_SETUP_ROLLBACK_MAX_FAILURES = 64
_WINDOWS_REPARSE_POINT_ATTRIBUTE = 0x400


_SETUP_ROLLBACK_POINT_NEXT_STEP = (
    "Nothing was changed. Run the command again; if it still fails, run "
    "'defenseclaw doctor' and include the bracketed reference in a report."
)


def _windows_runtime_rollback(restart: bool) -> bool:
    return restart and platform_support.host_os() == "windows"


def _windows_hook_launcher_setup_refusal(cfg, *, restart: bool, connectors: Iterable[str]) -> str:
    """Refuse a per-user restart that must publish a native hook launcher."""

    if (
        not restart
        or platform_support.host_os() != "windows"
        or str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise"
        or not any(
            normalized in _HOOK_ENFORCED_CONNECTORS and normalized not in {"amp", "opencode"}
            for name in connectors
            if (normalized := normalize_connector(name))
        )
    ):
        return ""
    # The per-user gateway registers the installer's stable ~/.local/bin
    # launcher, even when the gateway executable came from a different PATH.
    from defenseclaw.gateway import canonical_install_path

    launcher = os.path.join(os.path.dirname(canonical_install_path()), "defenseclaw-hook.exe")
    try:
        info = os.lstat(launcher)
        usable = (
            stat.S_ISREG(info.st_mode)
            and info.st_size > 0
            and not (getattr(info, "st_file_attributes", 0) & _WINDOWS_REPARSE_POINT_ATTRIBUTE)
        )
        if usable:
            # Both the installed hook and the stable launcher expose this
            # bounded identity mode without starting a hook or changing state.
            probe = subprocess.run(  # noqa: S603 - fixed identity argument and selected installed path.
                [launcher, "--version-json"],
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            identity = _json.loads(probe.stdout) if probe.returncode == 0 and len(probe.stdout) <= 4096 else None
            usable = (
                isinstance(identity, dict)
                and type(identity.get("schema_version")) is int
                and identity["schema_version"] == 1
                and identity.get("name") in {"defenseclaw-hook", "defenseclaw-hook-launcher"}
            )
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        usable = False
    if usable:
        return ""
    from defenseclaw.hook_integrity import LAUNCHER_REINSTALL_STEP

    return (
        "The DefenseClaw hook launcher (defenseclaw-hook.exe) is missing or unusable. "
        f"No changes made; {LAUNCHER_REINSTALL_STEP}."
    )


_SETUP_SELECTION_PROOF_SEAL = object()


@dataclass(frozen=True)
class _VerifiedSetupAgentSelections:
    """Concrete, receipt-bound executable selections for one transaction."""

    connectors: tuple[str, ...]
    records: tuple[Any, ...]
    receipt_sha256: str
    receipt_generation: tuple[int, int, int, int]
    prior_receipt_generation: tuple[int, int, int, int] | None
    _seal: object = field(repr=False, compare=False)

    def record_for(self, connector: str):
        wanted = normalize_connector(connector)
        return next(
            (record for record in self.records if normalize_connector(record.connector) == wanted),
            None,
        )


def _write_picked_connector_hint(data_dir: str | None, connector: str) -> None:
    """Persist *connector* as the install-time picked-connector hint.

    Writes ``<data_dir>/picked_connector`` with the same private atomic writer
    required when setup later captures it as rollback evidence. Failures are
    non-fatal and surface as a warning —
    a stale hint never blocks setup, it only affects the *default*
    selected by future ``defenseclaw setup guardrail`` invocations.

    The bound on contents is intentional: the file is one short word
    (one of ``_CONNECTOR_NAMES_FALLBACK``) and ``_read_picked_connector``
    rejects anything outside the host's supported connector names, so even a
    corrupted write can never escalate to remote code paths. Valid aliases
    remain persistable when tests or a cross-platform installer deliberately
    configure a connector that is filtered from the current host's menu.
    """
    if not data_dir:
        return
    if connector not in _CONNECTOR_NAMES_FALLBACK:
        return
    try:
        os.makedirs(data_dir, exist_ok=True)
        path = os.path.join(data_dir, _PICKED_CONNECTOR_FILENAME)
        atomic_write_private_bytes(path, (connector + "\n").encode("utf-8"))
    except OSError as exc:
        ux.echo(
            f"  ⚠ Failed to update picked_connector hint: {exc}",
            err=True,
        )


@dataclass(frozen=True)
class _OpenClawConfigMark:
    """What one openclaw.json held before setup, as a digest.

    A failed setup never rewrites openclaw.json: nothing on disk, and nothing a
    gateway reports, says who wrote the bytes that are there at the end, so any
    automatic put-back can overwrite a save made by OpenClaw or the operator
    (GAP-0973). The mark only lets the failure message say whether setup
    changed the file.
    """

    path: str
    digest: str


def _openclaw_config_digest(path: str) -> str:
    """SHA-256 of the file, "missing" when absent, "unreadable" when it cannot be read."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    return digest.hexdigest()


def _openclaw_config_marks(config_file: str | None) -> tuple[_OpenClawConfigMark, ...]:
    """The configured openclaw.json, and the one in the account's OpenClaw home that the registration writes."""
    paths: list[str] = []
    for raw in (config_file, os.path.join("~", ".openclaw", "openclaw.json")):
        if not raw:
            continue
        path = os.path.realpath(os.path.expanduser(raw))
        if os.path.normcase(path) not in {os.path.normcase(known) for known in paths}:
            paths.append(path)
    return tuple(_OpenClawConfigMark(path, _openclaw_config_digest(path)) for path in paths)


def _with_openclaw_config_marks(snapshot: _SetupConfigSnapshot, config_file: str | None) -> _SetupConfigSnapshot:
    return replace(snapshot, openclaw_config=_openclaw_config_marks(config_file))


# What a failed setup says about an openclaw.json that differs from before setup. Nothing on disk says who
# wrote those bytes, so the text claims no writer: the file changed during setup and may still hold DefenseClaw
# entries. The teardown removes them from the OpenClaw home file whatever the rollback left configured (it
# does not depend on the connector set) and leaves a copy at any other path alone (GAP-0973).
_OPENCLAW_SETUP_LEFT_FILE_NOTICE = (
    "{paths} changed during setup and may still contain DefenseClaw entries; run "
    "`defenseclaw-gateway connector teardown --connector openclaw` to remove them. The command works on "
    "the OpenClaw home file (~/.openclaw/openclaw.json), keeps everything else in it, and leaves a copy at "
    "any other path as it is."
)


def _openclaw_config_changed_by_setup(marks: tuple[_OpenClawConfigMark, ...]) -> list[str]:
    return [mark.path for mark in marks if _openclaw_config_digest(mark.path) != mark.digest]


@dataclass(frozen=True)
class _SetupConfigSnapshot:
    """Exact rollback point for desired config and setup authority receipts."""

    config: Any
    config_existed: bool
    config_bytes: bytes
    config_generation: tuple[int, int, int, int] | None
    picked_connector_existed: bool
    picked_connector_bytes: bytes
    picked_connector_generation: tuple[int, int, int, int] | None
    agent_selection_existed: bool
    agent_selection_bytes: bytes
    agent_selection_generation: tuple[int, int, int, int] | None
    agent_discovery_existed: bool
    agent_discovery_bytes: bytes
    agent_discovery_generation: tuple[int, int, int, int] | None
    hook_contract_lock_existed: bool
    hook_contract_lock_bytes: bytes
    hook_contract_lock_generation: tuple[int, int, int, int] | None
    applied_runtime: _SetupAppliedRuntimeEvidence | None
    codex_rollback: _SetupCodexRollbackPoint | None = None
    openclaw_config: tuple[_OpenClawConfigMark, ...] = ()


@dataclass(frozen=True)
class _SetupCodexRollbackPoint:
    backup_existed: bool
    backup_bytes: bytes = field(repr=False)
    backup_generation: tuple[int, int, int, int] | None
    registration_path: str | None
    root: str | None


def _codex_backup_path(data_dir: str) -> str:
    return os.path.join(os.path.abspath(os.fspath(data_dir)), "connector_backups", "codex", "config.toml.json")


def _codex_backup_identity(body: bytes) -> dict[str, Any]:
    try:
        backup = _json.loads(body)
    except (UnicodeDecodeError, ValueError):
        raise OSError("Codex rollback backup is malformed") from None
    if not isinstance(backup, dict) or (
        backup.get("version") != 1
        or backup.get("connector") != "codex"
        or backup.get("logical_name") != "config.toml"
    ):
        raise OSError("Codex rollback backup has an invalid identity")
    path = backup.get("path")
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.basename(path) != "config.toml":
        raise OSError("Codex rollback backup has an invalid registration path")
    return backup


def _codex_registration_path(lock_body: bytes) -> str | None:
    _document, entries = _decode_setup_hook_contract_lock(lock_body)
    entry = entries.get("codex")
    if entry is None:
        return None
    locations = entry.get("locations")
    paths = locations.get("hook_config_paths") if isinstance(locations, dict) else None
    if paths is None:
        return None
    if not isinstance(paths, list):
        raise OSError("Codex rollback registration is malformed")
    matches = [path for path in paths if isinstance(path, str) and os.path.basename(path) == "config.toml"]
    if not matches:
        return None
    if len(matches) != 1 or not os.path.isabs(matches[0]):
        raise OSError("Codex rollback registration has no unique config.toml path")
    return os.path.abspath(matches[0])


def _codex_config_matches_backup(path: str, expected_sha256: str | None) -> bool:
    """Match a bounded regular config against the pre-setup installed hash."""
    if not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
        return False
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    except OSError:
        return False
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > _SETUP_CODEX_BACKUP_MAX_BYTES:
            return False
        digest = hashlib.sha256()
        remaining = _SETUP_CODEX_BACKUP_MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        stable = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        )
        return stable and remaining > 0 and digest.hexdigest() == expected_sha256
    except OSError:
        return False
    finally:
        os.close(fd)


def _codex_config_has_managed_hooks(
    path: str, data_dir: str | None, copied_data_dir: str | None = None,
) -> bool:
    """Find Codex hook commands in one stable bounded config, ignoring user edits."""
    from defenseclaw.doctor_hooks import _codex_cmd_direct_parts

    try:
        config = codex_toml.loads(read_regular_file_no_follow(path, max_bytes=_SETUP_CODEX_BACKUP_MAX_BYTES))
    except (OSError, ValueError, UnicodeError):
        return False
    hooks = config.get("hooks")
    if not isinstance(hooks, dict):
        return False
    expected_scripts = tuple(
        os.path.join(root, "hooks", "codex-hook.sh").replace("\\", "/")
        for root in (data_dir, copied_data_dir) if root is not None
    )
    for event, groups in hooks.items():
        if event == "state" or not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                continue
            for handler in group["hooks"]:
                if not isinstance(handler, dict):
                    continue
                for key in ("command", "command_windows", "commandWindows"):
                    command = handler.get(key)
                    if not isinstance(command, str):
                        continue
                    if os.name != "nt":
                        try:
                            words = shlex.split(command)
                        except ValueError:
                            continue
                        if len(words) >= 3 and words[1] == "--event":
                            script = words[0].replace("\\", "/")
                            if script in expected_scripts or (
                                not expected_scripts and script.endswith("/hooks/codex-hook.sh")
                            ):
                                return True
                        continue
                    normalized = command.replace("\\", "/").casefold()
                    scripts = expected_scripts or ("/hooks/codex-hook.sh",)
                    if "--event" in command and any(
                        re.search(re.escape(script.casefold()) + r"(?=['\"\s])", normalized)
                        for script in scripts
                    ):
                        return True
                    # Windows writes the direct cmd.exe launcher command
                    # (GAP-1908) or, for a launcher path that form cannot carry,
                    # an encoded native launcher command; neither has a data-dir
                    # path. Its Codex hook signature is root proof.
                    direct = _codex_cmd_direct_parts(command)
                    if (
                        direct is not None
                        and ntpath.basename(direct[0]).casefold() == "defenseclaw-hook.exe"
                        and direct[1][:3] == ["hook", "--connector", "codex"]
                        and "--hook-contract" in direct[1]
                    ):
                        return True
                    encoded = re.search(r"-EncodedCommand\s+([A-Za-z0-9+/=]+)", command, re.IGNORECASE)
                    if encoded is None or len(encoded.group(1)) > 65536:
                        continue
                    try:
                        script = base64.b64decode(encoded.group(1), validate=True).decode("utf-16-le")
                    except (ValueError, UnicodeError, binascii.Error):
                        continue
                    if (
                        "$env:NoDefaultCurrentDirectoryInExePath='1'" in script
                        and "[System.Diagnostics.ProcessStartInfo]::new" in script
                        and "'hook' '--connector' 'codex'" in script
                        and "'--hook-contract'" in script
                        and "defenseclaw-hook.exe" in script.casefold()
                    ):
                        return True
    return False


def _effective_codex_rollback_path(
    record_path: str, captured: str, *, installed_sha256: str | None = None,
) -> str:
    """Resolve the installed Codex config before a failed root migration.

    A copied backup can still name an obsolete home even if that home has
    unrelated files or an empty .codex directory. The installed hash or this
    data dir's or copied receipt's hook commands prove which file moved, even
    after Codex writes unrelated settings. An old home with hooks keeps its root.
    """
    home = os.path.abspath(os.path.expanduser("~"))
    captured = os.path.normpath(captured)

    def within(path: str, root: str) -> bool:
        try:
            relative = os.path.relpath(path, root)
        except ValueError:  # Different Windows volumes.
            return False
        return relative == "." or (relative != ".." and not relative.startswith(".." + os.sep))

    if not (within(os.path.abspath(record_path), home) and not within(captured, home)):
        return captured

    if installed_sha256 and not _codex_config_matches_backup(captured, installed_sha256):
        matches: set[str] = set()
        if not _codex_config_has_managed_hooks(captured, None):
            data_dir = os.path.dirname(os.path.dirname(os.path.dirname(record_path)))
            copied_data_dir = None
            if os.path.basename(os.path.dirname(captured)).casefold() == ".codex" and within(data_dir, home):
                old_home = os.path.dirname(os.path.dirname(captured))
                copied_data_dir = os.path.join(old_home, os.path.relpath(data_dir, home))
            ancestor = os.path.dirname(captured)
            for _ in range(32):
                parent = os.path.dirname(ancestor)
                if parent == ancestor:
                    break
                try:
                    candidate = os.path.join(home, os.path.relpath(captured, ancestor))
                except ValueError:  # Different Windows volumes.
                    break
                if within(candidate, home) and (
                    _codex_config_matches_backup(candidate, installed_sha256)
                    or _codex_config_has_managed_hooks(candidate, data_dir, copied_data_dir)
                ):
                    matches.add(os.path.normpath(candidate))
                ancestor = parent
        if len(matches) == 1:
            return matches.pop()
        if len(matches) > 1:
            raise OSError("Codex rollback root is ambiguous after an account home move")

    def target_under(old_root: str) -> str | None:
        if within(home, old_root) or within(old_root, home):
            return None
        relative = os.path.relpath(captured, old_root)
        if relative in (".", "..") or relative.startswith(".." + os.sep):
            return None
        candidate = os.path.join(home, relative)
        return candidate if os.path.lexists(candidate) else None

    ancestors: list[str] = []
    parent = os.path.dirname(captured)
    while parent != os.path.dirname(parent):
        ancestors.append(parent)
        parent = os.path.dirname(parent)
    missing = None
    for ancestor in reversed(ancestors):
        try:
            os.lstat(ancestor)
        except FileNotFoundError:
            missing = ancestor
            break
        except OSError:
            return captured
    if missing is None:
        return captured
    target = target_under(missing)
    if target is not None:
        return target
    previous_home = os.path.dirname(missing)
    try:
        previous_info = os.lstat(previous_home)
        if (
            stat.S_ISDIR(previous_info.st_mode)
            and not (
                os.name == "nt"
                and getattr(previous_info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
            )
        ):
            with os.scandir(previous_home) as entries:
                if next(entries, None) is None:
                    target = target_under(previous_home)
    except OSError:
        pass
    return target if target is not None else captured


@dataclass(frozen=True)
class _SetupRegistrationLocationEvidence:
    connector: str
    role: str
    identity: str
    fingerprint: str
    path: str = field(repr=False)


@dataclass(frozen=True)
class _SetupAppliedRuntimeEvidence:
    lifecycle: str
    generation: str | None
    invariants: tuple[tuple[str, str, str, str], ...]
    registration_locations: tuple[_SetupRegistrationLocationEvidence, ...] = ()


class RollbackSourceRefusedError(OSError):
    """A rollback source DefenseClaw did not write: refused, with the way out.

    The refusal stays: a file another account could change is never read as
    a rollback point, and DefenseClaw never moves or deletes it for the user.
    ``str()`` names the file by its label only, like every rollback-source
    error, because setup commands wrap and record these messages.
    :meth:`for_user` names the full path for the account's own first run
    (``defenseclaw init``), so the user knows which file to move
    (cowork-1-0-8 GAP-0074).
    """

    def __init__(self, label: str, path: str, problem: str, kind: str, detail: str | None = None) -> None:
        self.label = label
        self.path = path
        self.problem = problem
        self.kind = kind
        self.detail = detail
        self._account: tuple[str, str] | None = None
        super().__init__(self._render("the file", "run the command again"))

    def _render(self, file: str, rerun: str) -> str:
        head = f"{self.label} rollback source is {self.problem}: "
        if self.kind == "shared":
            chmod = f"chmod 600 {shlex.quote(self.path)}" if file == self.path else "chmod 600"
            return f"{head}other accounts can read or change {file}; make it owner-only ({chmod}) and {rerun}"
        return (
            f"{head}{file} is not protected the way DefenseClaw writes its files. "
            f"Move it out of the folder, or delete it if you did not create it, then {rerun}"
        )

    def for_user(self, command: str) -> str:
        """The message with the full path, for the account that owns the file."""
        return self._render(self.path, f"run {command} again")

    def writer(self) -> tuple[str, str] | None:
        """The account that can write the file, as (name for a sentence, icacls argument), on Windows."""
        if (sid := windows_untrusted_writer_sid(self.detail)) is None:
            return None
        if self._account is None:
            try:
                from defenseclaw.inventory.claw_inventory import _windows_account_name_for_sid

                name = _windows_account_name_for_sid(sid)
            except Exception:  # noqa: BLE001 - an unresolved account is named by its SID, which icacls takes after *.
                name = ""
            self._account = (name, f'"{name}"') if name else (sid, f"*{sid}")
        return self._account

    def repair(self, path: str | None = None) -> tuple[str, str]:
        """The one way out as (sentence, command) for the full path; the command is empty when only a person acts."""
        shown = path or self.path
        if (writer := self.writer()) is not None:
            command = f'icacls "{shown}" /remove:g {writer[1]}'
            return "Remove that account's access to it, then run the command again:", command
        if self.kind == "shared":
            return "Make it owner-only, then run the command again:", f"chmod 600 {shlex.quote(shown)}"
        return "Move it out of the folder, or delete it if you did not create it, then run the command again.", ""


def _capture_protected_setup_file(
    path: str,
    maximum: int,
    label: str,
    *,
    repair_owned_read_bits: bool = False,
    skip_if_untrusted: bool = False,
    hasher: Any = None,
    trust_windows_administrators: bool = False,
) -> tuple[bool, bytes, tuple[int, int, int, int] | None]:
    """Read one bounded private regular file without following path redirects.

    With ``hasher``, the content is fed to it in chunks and the returned body
    is empty, so a large file is fingerprinted without being held in memory.

    ``repair_owned_read_bits`` tightens an owner-only file that is merely
    group/other-readable (no extra write bits) so an informational hint
    written with a loose umask does not abort first-run. World-writable
    or foreign-owned files stay untrusted. ``skip_if_untrusted`` treats
    those untrusted hint files as missing instead of failing the
    transaction — used only for advisory files such as ``picked_connector``.
    ``trust_windows_administrators`` admits the built-in Administrators
    group's write entry on Windows, which every file under the profile
    (``~\\.local\\bin`` included) inherits.
    """

    try:
        fd = open_regular_file_no_follow(path)
    except FileNotFoundError:
        return False, b"", None
    except OSError:
        if root_owned_private_regular_file(path):
            raise OSError(
                f"{label} rollback source is root-owned from a sudo-started gateway"
            ) from None
        raise OSError(f"{label} rollback source is unavailable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{label} rollback source is not a regular file")
        if info.st_size > maximum:
            raise OSError(f"{label} rollback source is unexpectedly large")
        if os.name == "nt":
            acl_error = windows_acl_write_error(path, trust_administrators=trust_windows_administrators)
            if acl_error is not None:
                if skip_if_untrusted:
                    return False, b"", None
                raise RollbackSourceRefusedError(label, path, "not protected", "foreign", acl_error)
        else:
            if not trusted_runtime_owner(info.st_uid):
                if skip_if_untrusted:
                    return False, b"", None
                raise RollbackSourceRefusedError(label, path, "not owned by a trusted principal", "foreign")
            extra_bits = stat.S_IMODE(info.st_mode) & 0o077
            if extra_bits:
                can_repair = (
                    repair_owned_read_bits
                    and (extra_bits & 0o022) == 0
                    and (not hasattr(os, "geteuid") or info.st_uid == os.geteuid())
                )
                if can_repair:
                    os.fchmod(fd, stat.S_IMODE(info.st_mode) & 0o700)
                    info = os.fstat(fd)
                    extra_bits = stat.S_IMODE(info.st_mode) & 0o077
                if extra_bits:
                    if skip_if_untrusted:
                        return False, b"", None
                    raise RollbackSourceRefusedError(label, path, "not private", "shared")
        body = bytearray()
        size = 0
        while size <= maximum:
            chunk = os.read(fd, min(1 << 20, maximum + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if hasher is None:
                body.extend(chunk)
            else:
                hasher.update(chunk)
        if size > maximum:
            raise OSError(f"{label} rollback source grew while reading")
        after = os.fstat(fd)
        if after.st_size != size or not os.path.samestat(info, after):
            raise OSError(f"{label} rollback source changed while reading")
        try:
            path_after = os.stat(path, follow_symlinks=False)
        except OSError:
            raise OSError(f"{label} rollback source path is unavailable") from None
        if not stat.S_ISREG(path_after.st_mode) or not os.path.samestat(info, path_after):
            raise OSError(f"{label} rollback source path changed while reading")
        generation = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        return True, bytes(body), generation
    finally:
        os.close(fd)


def _setup_runtime_digest(value: Any) -> str:
    body = _json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _setup_runtime_ref(value: object) -> str:
    return hashlib.sha256(str(value).encode("utf-8", errors="replace")).hexdigest()[:12]


def _setup_runtime_subject(name: object) -> str:
    raw = str(name).strip()
    normalized = normalize_connector(raw) if raw else ""
    if normalized in _CONNECTOR_NAMES_FALLBACK:
        return normalized
    return f"id-{_setup_runtime_ref(raw)}"


class _SetupRuntimeCustodyRefusedError(OSError):
    """A file read for the rollback point can be changed by another account.

    Not a transient read failure: setup stays refused and nothing is written,
    and the account gets the file, who can change it and the one repair.
    ``str()`` names no path, like every recorded rollback-point error;
    :meth:`reason` and :meth:`next_step` name it for the account's own terminal.
    """

    def __init__(self, role: str, identity: str, path: str, refusal: RollbackSourceRefusedError) -> None:
        self.role = role
        self.path = path
        self.refusal = refusal
        refusal.writer()  # resolve the account now, while the capture still sees the host as it was
        super().__init__(f"{role} evidence {identity[:12]} is not protected")

    def reason(self) -> str:
        if (writer := self.refusal.writer()) is not None:
            return f"{self.role} file {self.path} can be changed by {writer[0]}"
        return f"{self.role} file {self.path} is not protected the way DefenseClaw writes its files"

    def next_step(self) -> str:
        sentence, command = self.refusal.repair(self.path)
        return f"Nothing was changed. {sentence}" + (f"\n      {command}" if command else "")


def _setup_rollback_point_failure(exc: OSError) -> tuple[str, str]:
    """The reason and next step to print for a rollback point setup could not take."""
    if isinstance(exc, _SetupRuntimeCustodyRefusedError):
        return exc.reason(), exc.next_step()
    return str(exc), _SETUP_ROLLBACK_POINT_NEXT_STEP


def _capture_setup_runtime_location(path: object, role: str) -> tuple[str, str, str]:
    raw = os.fspath(path) if isinstance(path, str | os.PathLike) else ""
    if not raw or not os.path.isabs(raw) or "\x00" in raw:
        raise OSError(f"{role} evidence {_setup_runtime_ref(raw)} has an invalid identity")
    normalized = os.path.normcase(os.path.normpath(os.path.abspath(raw)))
    identity = hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()
    digest = hashlib.sha256()
    try:
        existed, _body, generation = _capture_protected_setup_file(
            normalized,
            _SETUP_RUNTIME_ARTIFACT_MAX_BYTES,
            role,
            hasher=digest,
            # Runtime evidence is only fingerprinted, never restored from.
            # The hook executable and agent registrations live in the
            # profile, which grants Administrators full control, so the
            # gateway's custody rule (#1026) applies here as well.
            trust_windows_administrators=True,
        )
    except RollbackSourceRefusedError as exc:
        # The refusal stays; the account is told which file and the repair
        # instead of a bounded-retry reference (rel-1-0-6 GAP-0804).
        raise _SetupRuntimeCustodyRefusedError(role, identity, os.path.normpath(os.path.abspath(raw)), exc) from None
    except Exception:
        raise OSError(f"{role} evidence {identity[:12]} is unavailable") from None
    if not existed or generation is None:
        return normalized, identity, "missing"
    return normalized, identity, f"present:{generation[2]}:{digest.hexdigest()}"


def _capture_setup_runtime_file(path: object, role: str) -> tuple[str, str]:
    _normalized, identity, fingerprint = _capture_setup_runtime_location(path, role)
    return identity[:12], fingerprint


def _capture_setup_receipt_fingerprint(data_dir: str, connector: str) -> str:
    subject = _setup_runtime_subject(connector)
    if connector not in _CONNECTOR_NAMES_FALLBACK:
        raise OSError(f"connector {subject}: receipt ownership is unavailable")
    root = os.path.join(data_dir, "connector_backups", connector)
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return "missing"
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & _WINDOWS_REPARSE_POINT_ATTRIBUTE:
        raise OSError(f"connector {subject}: receipt root is unsafe")
    try:
        with os.scandir(root) as iterator:
            entries = sorted(iterator, key=lambda item: os.path.normcase(item.name))
    except OSError:
        raise OSError(f"connector {subject}: receipts are unavailable") from None
    if len(entries) > _SETUP_RUNTIME_RECEIPT_MAX_FILES:
        raise OSError(f"connector {subject}: receipt set exceeds the bounded limit")
    fingerprints: dict[str, str] = {}
    for entry in entries:
        reference, fingerprint = _capture_setup_runtime_file(entry.path, "owned receipt")
        fingerprints[reference] = fingerprint
    return f"present:{_setup_runtime_digest(fingerprints)}"


def _capture_setup_registration_locations(
    connector: str,
    lock_entry: dict[str, Any],
    *,
    remaining: int = _SETUP_RUNTIME_REGISTRATION_MAX_FILES,
) -> tuple[_SetupRegistrationLocationEvidence, ...]:
    locations = lock_entry.get("locations", {})
    subject = _setup_runtime_subject(connector)
    if not isinstance(locations, dict):
        raise OSError(f"connector {subject}: registration locations are malformed")
    requested: list[tuple[str, object]] = []
    for field_name, role in (
        ("hook_config_paths", "hook registration"),
        ("hook_script_paths", "hook runtime"),
        ("telemetry_config_paths", "telemetry registration"),
    ):
        paths = locations.get(field_name, [])
        if not isinstance(paths, list):
            raise OSError(f"connector {subject}: {role} set is malformed")
        for path in paths:
            requested.append((role, path))
    if len(requested) > remaining:
        raise OSError(f"connector {subject}: registration set exceeds the bounded limit")

    evidence: dict[tuple[str, str, str], _SetupRegistrationLocationEvidence] = {}
    for role, path in requested:
        normalized, identity, fingerprint = _capture_setup_runtime_location(path, role)
        key = (subject, role, identity)
        current = _SetupRegistrationLocationEvidence(
            connector=subject,
            role=role,
            identity=identity,
            fingerprint=fingerprint,
            path=normalized,
        )
        if key in evidence:
            raise OSError(f"connector {subject}: registration identity is duplicated")
        evidence[key] = current
    return tuple(evidence[key] for key in sorted(evidence))


def _setup_registration_fingerprint(locations: tuple[_SetupRegistrationLocationEvidence, ...]) -> str:
    mapped = _setup_registration_location_map(locations)
    return _setup_runtime_digest(
        {
            f"{connector}:{role}:{identity}": location.fingerprint
            for (connector, role, identity), location in mapped.items()
        }
    )


def _setup_registration_location_key(
    location: _SetupRegistrationLocationEvidence,
) -> tuple[str, str, str]:
    if (
        location.role not in {"hook registration", "hook runtime", "telemetry registration"}
        or len(location.identity) != 64
        or any(character not in "0123456789abcdef" for character in location.identity)
    ):
        raise OSError("registration location evidence has an invalid identity")
    return location.connector, location.role, location.identity


def _setup_registration_location_map(
    locations: tuple[_SetupRegistrationLocationEvidence, ...],
) -> dict[tuple[str, str, str], _SetupRegistrationLocationEvidence]:
    mapped: dict[tuple[str, str, str], _SetupRegistrationLocationEvidence] = {}
    fingerprints: dict[str, str] = {}
    paths: dict[str, str] = {}
    for location in locations:
        key = _setup_registration_location_key(location)
        if key in mapped:
            raise OSError("registration location evidence contains a duplicate full identity")
        prior_fingerprint = fingerprints.get(location.identity)
        if prior_fingerprint is not None and prior_fingerprint != location.fingerprint:
            raise OSError("registration location evidence contains conflicting full identities")
        prior_path = paths.get(location.identity)
        if prior_path is not None and prior_path != location.path:
            raise OSError("registration location evidence contains conflicting exact paths")
        fingerprints[location.identity] = location.fingerprint
        paths[location.identity] = location.path
        mapped[key] = location
    return mapped


def _decode_setup_hook_contract_lock(body: bytes) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    try:
        document = _json.loads(body)
    except (UnicodeDecodeError, ValueError):
        raise OSError("hook contract evidence is malformed") from None
    if not isinstance(document, dict):
        raise OSError("hook contract evidence has an unsupported schema")
    version = document.get("version")
    raw_entries = document.get("connectors")
    if type(version) is not int or not 1 <= version <= 2 or not isinstance(raw_entries, dict):
        raise OSError("hook contract evidence has an unsupported schema")
    entries: dict[str, dict[str, Any]] = {}
    for raw_name, raw_entry in raw_entries.items():
        if not isinstance(raw_name, str) or not raw_name.strip() or not isinstance(raw_entry, dict):
            raise OSError("hook contract connector evidence is malformed")
        name = normalize_connector(raw_name)
        if not name or name in entries:
            raise OSError(f"connector {_setup_runtime_subject(name)}: hook contract identity is duplicated")
        entries[name] = raw_entry
    return document, entries


def _capture_setup_lock_registration_locations_once(cfg) -> tuple[_SetupRegistrationLocationEvidence, ...]:
    lock_path = os.path.join(os.path.abspath(os.fspath(cfg.data_dir)), _HOOK_CONTRACT_LOCK_FILENAME)
    existed, body, generation = _capture_protected_setup_file(
        lock_path,
        _HOOK_CONTRACT_LOCK_MAX_BYTES,
        "hook contract lock",
    )
    if not existed:
        existed_after, _body_after, _generation_after = _capture_protected_setup_file(
            lock_path,
            _HOOK_CONTRACT_LOCK_MAX_BYTES,
            "hook contract lock",
        )
        if existed_after:
            raise OSError("hook contract changed while registration evidence was captured")
        return ()
    _document, entries = _decode_setup_hook_contract_lock(body)
    locations: list[_SetupRegistrationLocationEvidence] = []
    for name in sorted(entries):
        captured = _capture_setup_registration_locations(
            name,
            entries[name],
            remaining=_SETUP_RUNTIME_REGISTRATION_MAX_FILES - len(locations),
        )
        locations.extend(captured)
    existed_after, body_after, generation_after = _capture_protected_setup_file(
        lock_path,
        _HOOK_CONTRACT_LOCK_MAX_BYTES,
        "hook contract lock",
    )
    if not existed_after or generation_after != generation or body_after != body:
        raise OSError("hook contract changed while registration evidence was captured")
    return tuple(sorted(locations, key=lambda item: (item.connector, item.role, item.identity)))


def _capture_failed_setup_registration_locations(cfg) -> tuple[_SetupRegistrationLocationEvidence, ...]:
    previous: tuple[_SetupRegistrationLocationEvidence, ...] | None = None
    last_error: Exception | None = None
    for _attempt in range(_SETUP_RUNTIME_SNAPSHOT_ATTEMPTS):
        try:
            current = _capture_setup_lock_registration_locations_once(cfg)
        except Exception as exc:  # noqa: BLE001 - retry a bounded failed-publication race.
            previous = None
            last_error = exc
            continue
        if previous == current:
            return current
        previous = current
    reference = _setup_runtime_ref(type(last_error).__name__) if last_error is not None else "unstable"
    raise OSError(f"failed-generation registration evidence did not stabilize [{reference}]") from None


class _SetupGatewayNoAnswerError(OSError):
    """The running gateway (a trusted PID) did not answer its health check (GAP-1859)."""

    def __init__(self, pid: int, seconds: float | None = None) -> None:
        self.pid = pid
        self.seconds = seconds
        if seconds is None:
            super().__init__("authenticated gateway generation evidence is unavailable")
        else:
            super().__init__(f"the running gateway (PID {pid}) did not answer within {max(1, round(seconds))} s")


def _capture_setup_gateway_boundary(cfg) -> tuple[str, dict[str, Any] | None, str | None]:
    from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener
    from defenseclaw.commands.cmd_status import _fetch_runtime_bound_health
    from defenseclaw.gateway import OrchestratorClient, gateway_api_client_host

    trust = _trusted_gateway_listener(cfg, platform_name="win32")
    if trust.code in {"missing", "missing_process"}:
        return "stopped", None, None
    if not trust.trusted:
        raise OSError(f"gateway lifecycle evidence is unavailable [{_setup_runtime_ref(trust.code)}]")
    try:
        client = OrchestratorClient(
            host=gateway_api_client_host(cfg),
            port=int(cfg.gateway.api_port),
            token=cfg.gateway.resolved_token(),
        )
        health = _fetch_runtime_bound_health(client, cfg)
    except Exception:
        health = None
    if health is None:
        raise _SetupGatewayNoAnswerError(trust.pid)
    generation = health.get("started_at") if isinstance(health, dict) else None
    if (
        not isinstance(generation, str)
        or not generation.strip()
        or len(generation) > 256
        or any(character in generation for character in "\x00\r\n")
    ):
        raise OSError("authenticated gateway generation evidence is unavailable")
    return "running", health, generation.strip()


def _capture_setup_watchdog_fingerprint(cfg) -> str:
    from defenseclaw.commands.cmd_doctor import _inspect_windows_watchdog_runtime
    from defenseclaw.doctor_gateway import GatewayEvidence

    evidence = GatewayEvidence(platform_name="win32")
    posture, _detail, _health = _inspect_windows_watchdog_runtime(cfg, evidence)
    if posture in {"foreign", "uninspectable", "unowned", "unsafe"}:
        raise OSError(f"watchdog custody evidence is unavailable [{_setup_runtime_ref(posture)}]")
    # The inspection above fail-closes every contradictory custody posture.
    # Safe lifecycle postures are not durable rollback identity: during hosted
    # teardown the same owned watchdog can move through running, stale/invalid,
    # and stopped while its atomically published files are retired. Binding
    # that liveness hint prevents two otherwise identical snapshots from ever
    # converging. The gateway boundary and durable connector publications below
    # remain authoritative for rollback comparison.
    return _setup_runtime_digest(
        {
            "enabled": str(bool(getattr(getattr(cfg.gateway, "watchdog", None), "enabled", True))).lower(),
        }
    )


def _stable_lock_identity_entry(name: str, raw_entry: dict[str, Any]) -> dict[str, Any]:
    """A lock entry without the fields that change with no setup change.

    Each gateway generation rewrites ``updated_at``, and Amp's raw version
    ends in a relative release age ("..., 8h ago") that moves as time passes
    (Go compares it through stableRawAgentVersionForContract). A rollback
    restart that crossed such an hour boundary reported "connector amp: lock
    identity changed" and left the rollback incomplete (GAP-1206).
    """
    stable_entry = copy.deepcopy(raw_entry)
    stable_entry.pop("updated_at", None)
    raw_version = stable_entry.get("raw_agent_version")
    if isinstance(raw_version, str):
        stable_entry["raw_agent_version"] = stable_agent_version(name, raw_version)
    return stable_entry


def _capture_setup_applied_runtime_once(
    cfg,
    required_registration_locations: tuple[_SetupRegistrationLocationEvidence, ...] = (),
) -> _SetupAppliedRuntimeEvidence:
    from defenseclaw.commands.cmd_status import _fetch_health_connectors

    lifecycle, health, generation = _capture_setup_gateway_boundary(cfg)
    invariants: dict[tuple[str, str, str], str] = {}

    def put(key: tuple[str, str, str], value: object) -> None:
        normalized = str(value)
        if key in invariants and invariants[key] != normalized:
            raise OSError(f"{key[0]} {_setup_runtime_subject(key[1])}: duplicate evidence")
        invariants[key] = normalized

    data_dir = os.path.abspath(os.fspath(cfg.data_dir))
    active_existed, active_body, _active_generation = _capture_protected_setup_file(
        os.path.join(data_dir, "active_connector.json"),
        _ACTIVE_CONNECTOR_STATE_MAX_BYTES,
        "active connector state",
    )
    active: set[str] = set()
    inactive: set[str] = set()
    put(("runtime", "gateway", "active-state-presence"), "present" if active_existed else "missing")
    if active_existed:
        try:
            active_document = _json.loads(active_body)
        except (UnicodeDecodeError, ValueError):
            raise OSError("active connector evidence is malformed") from None
        runtime_sets = _connector_runtime_state_sets(active_document)
        if runtime_sets is None:
            raise OSError("active connector evidence has an unsupported schema")
        active, raw_inactive = runtime_sets
        inactive = raw_inactive or set()
        version = active_document.get("version") if isinstance(active_document, dict) else None
        put(("runtime", "gateway", "active-state-version"), version)

    lock_existed, lock_body, _lock_generation = _capture_protected_setup_file(
        os.path.join(data_dir, _HOOK_CONTRACT_LOCK_FILENAME),
        _HOOK_CONTRACT_LOCK_MAX_BYTES,
        "hook contract lock",
    )
    put(("runtime", "gateway", "lock-presence"), "present" if lock_existed else "missing")
    lock_entries: dict[str, dict[str, Any]] = {}
    if lock_existed:
        lock_document, lock_entries = _decode_setup_hook_contract_lock(lock_body)
        version = lock_document.get("version")
        shared_digests = lock_document.get("shared_hook_script_digests", {})
        if not isinstance(shared_digests, dict):
            raise OSError("hook contract shared digest evidence is malformed")
        put(("runtime", "gateway", "lock-version"), version)
        put(("runtime", "gateway", "shared-lock-digests"), _setup_runtime_digest(shared_digests))
        for name, raw_entry in lock_entries.items():
            subject = _setup_runtime_subject(name)
            stable_entry = _stable_lock_identity_entry(name, raw_entry)
            put(("connector", subject, "lock-identity"), _setup_runtime_digest(stable_entry))
            fail_mode = raw_entry.get("hook_fail_mode")
            posture = raw_entry.get("registration_posture")
            mode = posture.get("guardrail_mode") if isinstance(posture, dict) else None
            put(("connector", subject, "hook-fail-mode"), fail_mode)
            put(("connector", subject, "guardrail-mode"), mode)
        expected_hook_connectors = active & _HOOK_ENFORCED_CONNECTORS
        lock_covers = _hook_contract_lock_covers(lock_document, expected_hook_connectors, inactive)
        put(("runtime", "gateway", "lock-covers-active-roster"), str(lock_covers).lower())
        publications = _validated_hook_contract_lock_publications(lock_document, expected_hook_connectors)
        for name in sorted(expected_hook_connectors):
            put(
                ("connector", _setup_runtime_subject(name), "lock-publication-presence"),
                "present" if name in publications else "missing",
            )

    health_connectors = _fetch_health_connectors(health=health)
    health_records: dict[str, dict[str, str]] = {}
    for raw_name, record in health_connectors.items():
        name = normalize_connector(raw_name)
        subject = _setup_runtime_subject(name)
        if not name or name in health_records or not isinstance(record, dict):
            raise OSError(f"connector {subject}: authenticated health identity is malformed")
        health_records[name] = {
            attribute: value if isinstance(value := record.get(attribute), str) and value else "missing"
            for attribute in ("state", "source", "tool_inspection_mode", "subprocess_policy")
        }
    health_modes: dict[str, str] = {}
    if isinstance(health, dict):
        subsystem_states = {}
        for subsystem in ("gateway", "guardrail", "watcher"):
            subsystem_record = health.get(subsystem)
            state = subsystem_record.get("state") if isinstance(subsystem_record, dict) else None
            subsystem_states[subsystem] = state if isinstance(state, str) and state else "missing"
        put(("runtime", "gateway", "health"), _setup_runtime_digest(subsystem_states))
        guardrail = health.get("guardrail")
        details = guardrail.get("details") if isinstance(guardrail, dict) else None
        raw_modes = details.get("connector_modes") if isinstance(details, dict) else None
        if raw_modes is not None:
            if not isinstance(raw_modes, dict):
                raise OSError("authenticated connector mode evidence is malformed")
            for raw_name, raw_mode in raw_modes.items():
                name = normalize_connector(raw_name) if isinstance(raw_name, str) else ""
                subject = _setup_runtime_subject(raw_name)
                if not name or name in health_modes or not isinstance(raw_mode, str):
                    raise OSError(f"connector {subject}: authenticated mode evidence is malformed")
                health_modes[name] = raw_mode

    configured_names = {normalize_connector(name) for name in cfg.active_connectors() if name}
    connector_names = configured_names | active | inactive | set(lock_entries) | set(health_records) | set(health_modes)
    registration_locations: list[_SetupRegistrationLocationEvidence] = []
    for name in sorted(connector_names):
        subject = _setup_runtime_subject(name)
        if name in active:
            put(("connector", subject, "roster-active"), "present")
        if name in inactive:
            put(("connector", subject, "roster-inactive"), "present")
        put(("connector", subject, "health-presence"), "present" if name in health_records else "missing")
        put(
            ("connector", subject, "health-identity"),
            _setup_runtime_digest(health_records[name]) if name in health_records else "missing",
        )
        put(("connector", subject, "health-guardrail-mode"), health_modes.get(name, "missing"))
        put(
            ("connector", subject, "lock-entry-presence"),
            "present" if name in lock_entries else "missing",
        )
        put(
            ("connector", subject, "owned-receipts"),
            _capture_setup_receipt_fingerprint(data_dir, name),
        )
        entry = lock_entries.get(name)
        captured_locations = ()
        if entry is not None:
            captured_locations = _capture_setup_registration_locations(
                name,
                entry,
                remaining=_SETUP_RUNTIME_REGISTRATION_MAX_FILES - len(registration_locations),
            )
            registration_locations.extend(captured_locations)
        put(
            ("connector", subject, "registrations"),
            _setup_registration_fingerprint(captured_locations) if entry is not None else "missing",
        )

    registration_map = _setup_registration_location_map(tuple(registration_locations))
    by_identity = {location.identity: location for location in registration_map.values()}
    for required in required_registration_locations:
        key = _setup_registration_location_key(required)
        current = registration_map.get(key)
        if current is not None:
            if current.path != required.path:
                raise OSError("registration location evidence has a conflicting exact path")
            continue
        if len(registration_map) >= _SETUP_RUNTIME_REGISTRATION_MAX_FILES:
            raise OSError("registration location union exceeds the bounded limit")
        identity_match = by_identity.get(required.identity)
        if identity_match is not None:
            if identity_match.path != required.path:
                raise OSError("registration location evidence has a conflicting exact path")
            current = _SetupRegistrationLocationEvidence(
                connector=required.connector,
                role=required.role,
                identity=required.identity,
                fingerprint=identity_match.fingerprint,
                path=required.path,
            )
        else:
            normalized, identity, fingerprint = _capture_setup_runtime_location(required.path, required.role)
            if identity != required.identity:
                raise OSError("registration location evidence changed exact identity")
            current = _SetupRegistrationLocationEvidence(
                connector=required.connector,
                role=required.role,
                identity=identity,
                fingerprint=fingerprint,
                path=normalized,
            )
        registration_map[key] = current
        by_identity[current.identity] = current
    normalized_locations = tuple(registration_map[key] for key in sorted(registration_map))
    _setup_registration_location_map(normalized_locations)

    put(("watchdog", "runtime", "custody-health"), _capture_setup_watchdog_fingerprint(cfg))
    end_lifecycle, _end_health, end_generation = _capture_setup_gateway_boundary(cfg)
    if (lifecycle, generation) != (end_lifecycle, end_generation):
        raise OSError("gateway generation changed while applied runtime evidence was captured")
    normalized = tuple((*key, value) for key, value in sorted(invariants.items()))
    return _SetupAppliedRuntimeEvidence(
        lifecycle=lifecycle,
        generation=generation,
        invariants=normalized,
        registration_locations=normalized_locations,
    )


def _capture_setup_applied_runtime(
    cfg,
    required_registration_locations: tuple[_SetupRegistrationLocationEvidence, ...] = (),
) -> _SetupAppliedRuntimeEvidence:
    previous: _SetupAppliedRuntimeEvidence | None = None
    last_error: Exception | None = None
    last_error_site: str | None = None
    last_difference: str | None = None
    refusal: _SetupRuntimeCustodyRefusedError | None = None
    started = time.monotonic()
    for attempt in range(_SETUP_RUNTIME_SNAPSHOT_ATTEMPTS):
        try:
            current = _capture_setup_applied_runtime_once(cfg, required_registration_locations)
        except Exception as exc:  # noqa: BLE001 - retry one bounded evidence race.
            # An unavailable read is not contradictory runtime evidence. Keep
            # the last complete, internally generation-fenced sample so a
            # later equal complete sample can establish the rollback point.
            # A later different sample still replaces it below, and the
            # bounded loop still fails closed without two equal successes.
            last_error = exc
            last_error_site = _setup_runtime_error_site(exc)
            # A custody refusal is deterministic: when the last attempt ends in
            # one, it is reported with its file and repair even after an
            # earlier complete sample.
            refusal = exc if isinstance(exc, _SetupRuntimeCustodyRefusedError) else None
        else:
            refusal = None
            if previous == current:
                return current
            if previous is not None:
                last_difference = _setup_applied_runtime_difference(previous, current)
            previous = current
        if attempt + 1 < _SETUP_RUNTIME_SNAPSHOT_ATTEMPTS:
            time.sleep(_SETUP_RUNTIME_SNAPSHOT_RETRY_SECONDS)
    if last_difference is None and isinstance(last_error, _SetupGatewayNoAnswerError):
        raise _SetupGatewayNoAnswerError(last_error.pid, time.monotonic() - started) from None
    if refusal is not None:
        raise refusal from None
    if last_difference is not None:
        reference = f"diff={last_difference}"
    elif last_error is not None:
        error_ref = _setup_runtime_ref(type(last_error).__name__)
        reference = f"site={last_error_site};error={error_ref}" if last_error_site else error_ref
    else:
        reference = "unstable"
    raise OSError(f"applied runtime evidence did not stabilize [{reference}]") from None


def _setup_runtime_error_site(exc: Exception) -> str | None:
    """Return the deepest local capture site without exposing exception data."""
    site: str | None = None
    traceback = exc.__traceback__
    while traceback is not None:
        frame = traceback.tb_frame
        function = frame.f_code.co_name
        if frame.f_globals.get("__name__") == __name__ and function != "_capture_setup_applied_runtime":
            site = f"{function}:{traceback.tb_lineno}"
        traceback = traceback.tb_next
    return site


def _setup_applied_runtime_difference(
    previous: _SetupAppliedRuntimeEvidence,
    current: _SetupAppliedRuntimeEvidence,
) -> str:
    """Name the first changed evidence field without exposing its value."""
    if previous.lifecycle != current.lifecycle:
        return "lifecycle"
    if previous.generation != current.generation:
        return "generation"
    previous_invariants = {item[:3]: item[3] for item in previous.invariants}
    current_invariants = {item[:3]: item[3] for item in current.invariants}
    for key in sorted(previous_invariants.keys() | current_invariants.keys()):
        if previous_invariants.get(key) != current_invariants.get(key):
            return ".".join(key)
    if previous.registration_locations != current.registration_locations:
        return "registration-locations"
    return "unknown"


def _capture_setup_agent_discovery_file(data_dir) -> tuple[bool, bytes, tuple[int, int, int, int] | None]:
    # The cache is rewritten private by every discovery run; a copy left
    # group/other-readable by an older release's umask is tightened in place.
    return _capture_protected_setup_file(
        os.path.join(os.path.abspath(os.fspath(data_dir)), _AGENT_DISCOVERY_FILENAME),
        _AGENT_DISCOVERY_MAX_BYTES,
        "agent_discovery.json",
        repair_owned_read_bits=True,
    )


def _capture_setup_prior_agent_discovery(data_dir) -> tuple[bool, bytes, tuple[int, int, int, int] | None] | None:
    """Return the discovery cache from before the version check, or None.

    The version check republishes the cache as a private user-owned file, so
    a copy this user cannot take (root-owned, foreign-owned, or writable by
    others) does not refuse setup: the rollback point taken after the check
    holds the cache instead (GAP-0547).
    """
    path = os.path.join(os.path.abspath(os.fspath(data_dir)), _AGENT_DISCOVERY_FILENAME)
    try:
        return _capture_setup_agent_discovery_file(data_dir)
    except OSError as exc:
        try:
            root_owned = hasattr(os, "geteuid") and os.geteuid() != 0 and os.lstat(path).st_uid == 0
        except OSError:
            root_owned = False
        if root_owned:
            next_step = f'To keep it on a failed setup, run: sudo chown "$(id -un)" {shlex.quote(path)}'
        else:
            next_step = "It is replaced by the version check; a failed setup restores that copy."
        ux.warn(f"agent_discovery.json from before setup cannot be kept: {exc}. {next_step}")
        return None


def _capture_setup_desired_snapshot_once(cfg, *, capture_codex_backup: bool = False) -> _SetupConfigSnapshot:
    data_dir = getattr(cfg, "data_dir", None)
    config_existed = False
    config_body = b""
    config_generation = None
    if data_dir:
        config_existed, config_body, config_generation = _capture_protected_setup_file(
            os.path.abspath(os.fspath(config_path_for_data_dir(data_dir))),
            _SETUP_CONFIG_MAX_BYTES,
            "config.yaml",
            # An owner-only config.yaml that is merely group/other-readable
            # (0644 from an older restore or a loose umask) is tightened to
            # 0600 instead of refusing every setup (GAP-2603). Writable or
            # foreign-owned files still refuse.
            repair_owned_read_bits=True,
        )
    existed = False
    body = b""
    picked_generation = None
    if data_dir:
        existed, body, picked_generation = _capture_protected_setup_file(
            os.path.join(os.path.abspath(os.fspath(data_dir)), _PICKED_CONNECTOR_FILENAME),
            4096,
            "picked_connector",
            repair_owned_read_bits=True,
            skip_if_untrusted=True,
        )
    selection_existed = False
    selection_body = b""
    selection_generation = None
    discovery_existed = False
    discovery_body = b""
    discovery_generation = None
    lock_existed = False
    lock_body = b""
    lock_generation = None
    if data_dir:
        selection_existed, selection_body, selection_generation = _capture_protected_setup_file(
            os.path.join(os.path.abspath(os.fspath(data_dir)), _AGENT_SELECTION_FILENAME),
            _AGENT_SELECTION_MAX_BYTES,
            "agent_selection.json",
        )
        discovery_existed, discovery_body, discovery_generation = _capture_setup_agent_discovery_file(data_dir)
        lock_existed, lock_body, lock_generation = _capture_protected_setup_file(
            os.path.join(os.path.abspath(os.fspath(data_dir)), _HOOK_CONTRACT_LOCK_FILENAME),
            _HOOK_CONTRACT_LOCK_MAX_BYTES,
            "hook_contract_lock.json",
        )
    codex_rollback = None
    if capture_codex_backup and data_dir:
        backup_record = _codex_backup_path(data_dir)
        backup_existed, backup_body, backup_generation = _capture_protected_setup_file(
            backup_record,
            _SETUP_CODEX_BACKUP_MAX_BYTES,
            "Codex managed backup",
            trust_windows_administrators=True,
        )
        backup = _codex_backup_identity(backup_body) if backup_existed else None
        backup_path = (
            _effective_codex_rollback_path(
                backup_record, backup["path"], installed_sha256=backup.get("post_sha256")
            ) if backup is not None else None
        )
        registration_path = _codex_registration_path(lock_body) if lock_existed else None
        if backup_existed and registration_path is not None:
            registration_path = _effective_codex_rollback_path(
                backup_record, registration_path,
                installed_sha256=backup.get("post_sha256") if registration_path == backup["path"] else None,
            )
        prior_path = registration_path or backup_path
        codex_rollback = _SetupCodexRollbackPoint(
            backup_existed=backup_existed,
            backup_bytes=backup_body,
            backup_generation=backup_generation,
            registration_path=registration_path,
            root=os.path.dirname(prior_path) if prior_path is not None else None,
        )
    return _SetupConfigSnapshot(
        config=copy.deepcopy(cfg),
        config_existed=config_existed,
        config_bytes=config_body,
        config_generation=config_generation,
        picked_connector_existed=existed,
        picked_connector_bytes=body,
        picked_connector_generation=picked_generation,
        agent_selection_existed=selection_existed,
        agent_selection_bytes=selection_body,
        agent_selection_generation=selection_generation,
        agent_discovery_existed=discovery_existed,
        agent_discovery_bytes=discovery_body,
        agent_discovery_generation=discovery_generation,
        hook_contract_lock_existed=lock_existed,
        hook_contract_lock_bytes=lock_body,
        hook_contract_lock_generation=lock_generation,
        applied_runtime=None,
        codex_rollback=codex_rollback,
    )


def _setup_snapshot_authority_fence(snapshot: _SetupConfigSnapshot) -> tuple[Any, ...]:
    codex = snapshot.codex_rollback
    return (
        snapshot.config_existed,
        snapshot.config_generation,
        hashlib.sha256(snapshot.config_bytes).digest(),
        snapshot.picked_connector_existed,
        snapshot.picked_connector_generation,
        hashlib.sha256(snapshot.picked_connector_bytes).digest(),
        snapshot.agent_selection_existed,
        snapshot.agent_selection_generation,
        hashlib.sha256(snapshot.agent_selection_bytes).digest(),
        snapshot.agent_discovery_existed,
        snapshot.agent_discovery_generation,
        hashlib.sha256(snapshot.agent_discovery_bytes).digest(),
        snapshot.hook_contract_lock_existed,
        snapshot.hook_contract_lock_generation,
        hashlib.sha256(snapshot.hook_contract_lock_bytes).digest(),
        codex.backup_existed if codex is not None else None,
        codex.backup_generation if codex is not None else None,
        hashlib.sha256(codex.backup_bytes).digest() if codex is not None else None,
        codex.registration_path if codex is not None else None,
    )


def _capture_setup_config_snapshot(
    cfg,
    *,
    capture_runtime: bool = False,
    capture_codex_backup: bool = False,
) -> _SetupConfigSnapshot:
    if not capture_runtime:
        return _capture_setup_desired_snapshot_once(cfg, capture_codex_backup=capture_codex_backup)
    for _attempt in range(_SETUP_RUNTIME_SNAPSHOT_ATTEMPTS):
        before = _capture_setup_desired_snapshot_once(cfg, capture_codex_backup=capture_codex_backup)
        runtime = _capture_setup_applied_runtime(cfg)
        after = _capture_setup_desired_snapshot_once(cfg, capture_codex_backup=capture_codex_backup)
        if _setup_snapshot_authority_fence(before) == _setup_snapshot_authority_fence(after):
            return replace(after, applied_runtime=runtime)
    raise OSError("setup rollback authority changed while runtime evidence was captured")


def _restore_setup_config_snapshot(
    app: AppContext,
    snapshot: _SetupConfigSnapshot,
    *,
    restore_hook_contract_lock: bool = True,
) -> None:
    """Atomically republish prior desired config, hint, and authority receipt.

    Exact runtime rollback temporarily preserves the failed generation's hook
    lock so the gateway still has complete teardown authority for that active
    generation. The gateway replaces it with the restored generation's lock
    during reconciliation.
    """

    cfg = _restore_setup_config_in_memory(app, snapshot)
    restore_errors: list[str] = []
    try:
        _restore_setup_config_file_snapshot(cfg, snapshot)
    except Exception as exc:  # noqa: BLE001 — still restore independent protected receipts.
        restore_errors.append(f"config [{_setup_runtime_ref(type(exc).__name__)}]")

    if cfg.data_dir:
        hint_path = os.path.join(cfg.data_dir, _PICKED_CONNECTOR_FILENAME)
        try:
            if snapshot.picked_connector_existed:
                atomic_write_private_bytes(hint_path, snapshot.picked_connector_bytes)
            elif os.path.lexists(hint_path):
                delete_file_durable(hint_path)
        except Exception as exc:  # noqa: BLE001 — continue to the authority receipt.
            restore_errors.append(f"picked_connector [{_setup_runtime_ref(type(exc).__name__)}]")
        try:
            _restore_setup_agent_selection_snapshot(cfg, snapshot)
        except Exception as exc:  # noqa: BLE001 — report exact protected-receipt failure.
            restore_errors.append(f"agent_selection.json [{_setup_runtime_ref(type(exc).__name__)}]")
        try:
            _restore_setup_agent_discovery_snapshot(cfg, snapshot)
        except Exception as exc:  # noqa: BLE001 — keep prior verified peer versions for restart.
            restore_errors.append(f"agent_discovery.json [{_setup_runtime_ref(type(exc).__name__)}]")
        if restore_hook_contract_lock:
            try:
                _restore_setup_hook_contract_lock_snapshot(cfg, snapshot)
            except Exception as exc:  # noqa: BLE001 — report exact sealed-authority failure.
                restore_errors.append(f"hook_contract_lock.json [{_setup_runtime_ref(type(exc).__name__)}]")
    if restore_errors:
        raise OSError("setup rollback was incomplete: " + "; ".join(restore_errors))


def _restore_setup_config_file_snapshot(cfg, snapshot: _SetupConfigSnapshot) -> None:
    """Restore exact pre-setup YAML without the modeled-delta save path.

    ``Config.save()`` applies only values that differ from the object's loaded
    v8 baseline. The restored object and its baseline both describe the prior
    generation, while the file still describes the failed requested generation;
    another modeled save would therefore see no delta and preserve the failed
    file. Republish the captured bytes before asking the gateway to re-apply
    and verify the prior runtime generation.
    """

    if not cfg.data_dir:
        return
    from defenseclaw import config_writer

    config_path = os.path.abspath(os.fspath(config_path_for_data_dir(cfg.data_dir)))
    actor = config_writer.current_actor(config_writer.ACTOR_PREFIX_CLI)
    with locked_config_yaml(config_path):
        if snapshot.config_existed:
            try:
                config_writer.replace_document(snapshot.config_bytes, actor, "setup rollback", path=config_path)
            except (config_writer.ConfigWriteError, ValueError):
                # The prior bytes are restored exactly even when today's
                # validator would not accept them; the rollback must not
                # leave the failed generation in place.
                atomic_write_private_bytes(config_path, snapshot.config_bytes)
                config_writer.record_generation(
                    config_path, hashlib.sha256(snapshot.config_bytes).hexdigest(), actor, "setup rollback"
                )
        elif os.path.lexists(config_path):
            delete_file_durable(config_path)


def _restore_setup_agent_selection_snapshot(cfg, snapshot: _SetupConfigSnapshot) -> None:
    """Restore exact pre-setup executable authority without rewriting config."""

    if not cfg.data_dir:
        return
    selection_path = os.path.join(
        os.path.abspath(os.fspath(cfg.data_dir)),
        _AGENT_SELECTION_FILENAME,
    )
    if snapshot.agent_selection_existed:
        atomic_write_private_bytes(selection_path, snapshot.agent_selection_bytes)
    elif os.path.lexists(selection_path):
        delete_file_durable(selection_path)


def _restore_setup_agent_discovery_snapshot(cfg, snapshot: _SetupConfigSnapshot) -> None:
    """Restore peer versions that the prior guarded runtime used at startup."""
    _restore_setup_agent_discovery_state(
        cfg, snapshot.agent_discovery_existed, snapshot.agent_discovery_bytes
    )


def _restore_setup_agent_discovery_state(cfg, existed: bool, body: bytes) -> None:
    """Restore the protected cache captured before setup's version preflight."""
    if not cfg.data_dir:
        return
    path = os.path.join(os.path.abspath(os.fspath(cfg.data_dir)), _AGENT_DISCOVERY_FILENAME)
    if existed:
        atomic_write_private_bytes(path, body)
    elif os.path.lexists(path):
        delete_file_durable(path)


def _restore_setup_hook_contract_lock_snapshot(cfg, snapshot: _SetupConfigSnapshot) -> None:
    """Restore exact pre-setup sealed executable authority."""

    if not cfg.data_dir:
        return
    lock_path = os.path.join(
        os.path.abspath(os.fspath(cfg.data_dir)),
        _HOOK_CONTRACT_LOCK_FILENAME,
    )
    if snapshot.hook_contract_lock_existed:
        atomic_write_private_bytes(lock_path, snapshot.hook_contract_lock_bytes)
    elif os.path.lexists(lock_path):
        delete_file_durable(lock_path)


def _parse_setup_selection_time(raw: Any, label: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise OSError(f"agent_selection.json has no valid {label}")
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise OSError(f"agent_selection.json has invalid {label}") from exc
    if parsed.tzinfo is None:
        raise OSError(f"agent_selection.json {label} is not timezone-bound")
    return parsed.astimezone(timezone.utc)


def _validate_setup_agent_selection_receipt(
    data_dir: str | os.PathLike[str],
    connectors: tuple[str, ...],
    records: dict[str, Any],
    *,
    expected_receipt_sha256: str | None = None,
    expected_generation: tuple[int, int, int, int] | None = None,
    prior_generation: tuple[int, int, int, int] | None = None,
) -> _VerifiedSetupAgentSelections:
    """Bind concrete selection records to the current fresh protected receipt."""

    from defenseclaw.agent_selection import (
        SELECTION_LIFETIME,
        SetupAgentSelection,
        setup_agent_selection_connectors,
    )

    expected = setup_agent_selection_connectors(connectors)
    if not expected:
        raise OSError("no protected executable selections were requested")
    if set(records) != set(expected) or any(not isinstance(record, SetupAgentSelection) for record in records.values()):
        raise OSError("selection records do not cover the complete protected connector roster")

    receipt_path = os.path.join(
        os.path.abspath(os.fspath(data_dir)),
        _AGENT_SELECTION_FILENAME,
    )
    existed, body, generation = _capture_protected_setup_file(
        receipt_path,
        _AGENT_SELECTION_MAX_BYTES,
        "agent_selection.json",
    )
    if not existed or generation is None:
        raise OSError("fresh agent_selection.json is missing")
    if expected_generation is not None and generation != expected_generation:
        raise OSError("agent_selection.json generation changed after protected selection")
    if prior_generation is not None and generation == prior_generation:
        raise OSError("agent_selection.json was not freshly published for this transaction")

    digest = hashlib.sha256(body).hexdigest()
    if expected_receipt_sha256 is not None and digest != expected_receipt_sha256:
        raise OSError("agent_selection.json bytes changed after protected selection")
    try:
        payload = _json.loads(body)
    except (UnicodeDecodeError, ValueError) as exc:
        raise OSError("agent_selection.json is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise OSError("agent_selection.json has an unsupported schema")
    entries = payload.get("selections")
    if payload.get("schema_version") != 1 or not isinstance(entries, dict):
        raise OSError("agent_selection.json has an unsupported schema")
    if set(entries) != set(expected):
        raise OSError("agent_selection.json does not contain the complete protected connector roster")

    updated_at = _parse_setup_selection_time(payload.get("updated_at"), "updated_at")
    now = datetime.now(timezone.utc)
    if updated_at > now or now - updated_at > SELECTION_LIFETIME:
        raise OSError("agent_selection.json is not fresh for this transaction")

    ordered_records: list[SetupAgentSelection] = []
    for connector in expected:
        record = records[connector]
        entry = entries.get(connector)
        if not isinstance(entry, dict):
            raise OSError(f"agent_selection.json has no record for {connector}")
        selected_at = _parse_setup_selection_time(entry.get("selected_at"), f"{connector}.selected_at")
        expires_at = _parse_setup_selection_time(entry.get("expires_at"), f"{connector}.expires_at")
        if selected_at != updated_at or expires_at - selected_at != SELECTION_LIFETIME:
            raise OSError(f"agent_selection.json has invalid freshness bounds for {connector}")
        if expires_at <= now or selected_at > now:
            raise OSError(f"agent_selection.json record for {connector} is stale or future-dated")
        expected_fields = {
            "connector": record.connector,
            "source": "setup-selected",
            "executable": record.executable,
            "raw_version": record.raw_version,
            "normalized_version": record.normalized_version,
            "sha256": record.sha256,
        }
        if any(entry.get(key) != value for key, value in expected_fields.items()):
            raise OSError(f"agent_selection.json does not match the selected {connector} executable")
        ordered_records.append(record)

    return _VerifiedSetupAgentSelections(
        connectors=expected,
        records=tuple(ordered_records),
        receipt_sha256=digest,
        receipt_generation=generation,
        prior_receipt_generation=prior_generation,
        _seal=_SETUP_SELECTION_PROOF_SEAL,
    )


def _revalidate_setup_agent_selections(
    data_dir: str | os.PathLike[str],
    verified: _VerifiedSetupAgentSelections,
    *,
    transaction_snapshot: _SetupConfigSnapshot | None = None,
) -> _VerifiedSetupAgentSelections:
    """Re-read and validate a transaction-owned selection result before mutation."""

    if not isinstance(verified, _VerifiedSetupAgentSelections) or verified._seal is not _SETUP_SELECTION_PROOF_SEAL:
        raise OSError("protected executable selection proof was not created by this transaction")
    if (
        transaction_snapshot is not None
        and verified.prior_receipt_generation != transaction_snapshot.agent_selection_generation
    ):
        raise OSError("protected executable selection proof belongs to a different setup transaction")
    records = {record.connector: record for record in verified.records}
    return _validate_setup_agent_selection_receipt(
        data_dir,
        verified.connectors,
        records,
        expected_receipt_sha256=verified.receipt_sha256,
        expected_generation=verified.receipt_generation,
    )


def _verify_restored_setup_persistence(
    cfg,
    snapshot: _SetupConfigSnapshot,
    *,
    include_lock: bool,
) -> list[str]:
    data_dir = getattr(cfg, "data_dir", None)
    if not data_dir:
        return ["desired authority data directory is unavailable"]
    root = os.path.abspath(os.fspath(data_dir))
    checks: list[tuple[str, str, int, bool, bytes]] = [
        (
            "config.yaml",
            os.path.abspath(os.fspath(config_path_for_data_dir(root))),
            _SETUP_CONFIG_MAX_BYTES,
            snapshot.config_existed,
            snapshot.config_bytes,
        ),
        (
            "picked_connector",
            os.path.join(root, _PICKED_CONNECTOR_FILENAME),
            4096,
            snapshot.picked_connector_existed,
            snapshot.picked_connector_bytes,
        ),
        (
            "agent_selection.json",
            os.path.join(root, _AGENT_SELECTION_FILENAME),
            _AGENT_SELECTION_MAX_BYTES,
            snapshot.agent_selection_existed,
            snapshot.agent_selection_bytes,
        ),
        (
            "agent_discovery.json",
            os.path.join(root, _AGENT_DISCOVERY_FILENAME),
            _AGENT_DISCOVERY_MAX_BYTES,
            snapshot.agent_discovery_existed,
            snapshot.agent_discovery_bytes,
        ),
    ]
    if include_lock:
        checks.append(
            (
                "hook_contract_lock.json",
                os.path.join(root, _HOOK_CONTRACT_LOCK_FILENAME),
                _HOOK_CONTRACT_LOCK_MAX_BYTES,
                snapshot.hook_contract_lock_existed,
                snapshot.hook_contract_lock_bytes,
            )
        )

    failures: list[str] = []
    for label, path, maximum, expected_existed, expected_body in checks:
        try:
            existed, body, _generation = _capture_protected_setup_file(path, maximum, label)
        except Exception as exc:  # noqa: BLE001 - continue every independent check.
            failures.append(f"{label} verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]")
            continue
        if (existed, body) != (expected_existed, expected_body):
            failures.append(f"{label} differs from the rollback point")
    return failures


def _verify_restored_codex_root(cfg, snapshot: _SetupConfigSnapshot) -> list[str]:
    """Prove a failed root move did not leave Codex pinned to the new root."""
    prior = getattr(snapshot, "codex_rollback", None)
    if prior is None or prior.root is None:
        return []
    failures: list[str] = []
    backup_record = _codex_backup_path(cfg.data_dir)
    current: dict[str, Any] | None = None
    try:
        existed, body, _generation = _capture_protected_setup_file(
            backup_record, _SETUP_CODEX_BACKUP_MAX_BYTES, "Codex managed backup",
            trust_windows_administrators=True,
        )
        if not existed:
            failures.append("Codex managed backup is missing after rollback")
        else:
            current = _codex_backup_identity(body)
            # Resolve the same installed-hash and managed-hook evidence as
            # Go's loader before judging a copied-home receipt.
            current_root = os.path.dirname(_effective_codex_rollback_path(
                backup_record, current["path"], installed_sha256=current.get("post_sha256"),
            ))
            if os.path.normcase(os.path.normpath(current_root)) != os.path.normcase(os.path.normpath(prior.root)):
                selected = os.environ.get("CODEX_HOME")
                is_new = selected is not None and (
                    os.path.normcase(os.path.normpath(current_root))
                    == os.path.normcase(os.path.normpath(selected))
                )
                location = "new root" if is_new else "old root"
                failures.append(f"Codex managed backup still names an unresolved or obsolete root ({location})")
            if prior.backup_existed:
                original = _codex_backup_identity(prior.backup_bytes)
                for key in ("existed", "mode", "pristine_sha256", "pristine_bytes"):
                    if current.get(key) != original.get(key):
                        failures.append("Codex managed backup lost the prior settings restore point")
                        break
    except Exception as exc:  # noqa: BLE001 - report without exposing private backup bytes.
        failures.append(f"Codex managed backup verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]")
    if prior.registration_path is not None:
        try:
            existed, body, _generation = _capture_protected_setup_file(
                os.path.join(os.path.abspath(os.fspath(cfg.data_dir)), _HOOK_CONTRACT_LOCK_FILENAME),
                _HOOK_CONTRACT_LOCK_MAX_BYTES,
                "hook_contract_lock.json",
            )
            current_path = _codex_registration_path(body) if existed else None
            if prior.backup_existed and current_path is not None and current is not None:
                current_path = _effective_codex_rollback_path(
                    backup_record, current_path,
                    installed_sha256=current.get("post_sha256") if current_path == current["path"] else None,
                )
            if current_path is None or (
                os.path.normcase(os.path.normpath(current_path))
                != os.path.normcase(os.path.normpath(prior.registration_path))
            ):
                failures.append("Codex hook registration did not return to the previous root")
        except Exception as exc:  # noqa: BLE001 - continue bounded rollback reporting.
            failures.append(
                f"Codex hook registration verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]"
            )
    return failures


def _restore_setup_codex_backup_snapshot(cfg, snapshot: _SetupConfigSnapshot) -> None:
    """Return the prior Codex restore point after the gateway has restored hooks."""
    prior = getattr(snapshot, "codex_rollback", None)
    if prior is None or not prior.backup_existed or prior.root is None:
        return
    original = _codex_backup_identity(prior.backup_bytes)
    if not isinstance(original.get("post_sha256"), str):
        return  # Older receipts do not have the installed-file evidence.
    backup_record = _codex_backup_path(cfg.data_dir)
    existed, body, _generation = _capture_protected_setup_file(
        backup_record, _SETUP_CODEX_BACKUP_MAX_BYTES, "Codex managed backup",
        trust_windows_administrators=True,
    )
    if not existed:
        raise OSError("Codex managed backup is missing after gateway rollback")
    if body == prior.backup_bytes:
        return
    current = _codex_backup_identity(body)
    effective = _effective_codex_rollback_path(
        backup_record, current["path"], installed_sha256=current.get("post_sha256"),
    )
    expected = os.path.join(prior.root, "config.toml")
    if (
        os.path.normcase(os.path.normpath(effective)) != os.path.normcase(os.path.normpath(expected))
        or not _codex_config_has_managed_hooks(expected, os.path.abspath(os.fspath(cfg.data_dir)))
    ):
        raise OSError("Codex gateway rollback did not restore the prior managed hooks")
    atomic_write_private_bytes(backup_record, prior.backup_bytes)


def _verify_preserved_setup_hook_contract_lock(
    cfg,
    expected: tuple[bool, bytes, tuple[int, int, int, int] | None],
) -> list[str]:
    """Prove the failed generation's teardown authority did not change."""

    data_dir = getattr(cfg, "data_dir", None)
    if not data_dir:
        return ["failed-generation hook authority data directory is unavailable"]
    try:
        actual = _capture_protected_setup_file(
            os.path.join(os.path.abspath(os.fspath(data_dir)), _HOOK_CONTRACT_LOCK_FILENAME),
            _HOOK_CONTRACT_LOCK_MAX_BYTES,
            "hook_contract_lock.json",
        )
    except Exception as exc:  # noqa: BLE001 - caller continues bounded rollback verification.
        return [f"failed-generation hook authority verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]"]
    if actual != expected:
        return ["failed-generation hook authority changed before runtime reconciliation"]
    return []


def _setup_runtime_manifest_mismatches(
    expected: _SetupAppliedRuntimeEvidence,
    actual: _SetupAppliedRuntimeEvidence,
    *,
    failed_location_keys: set[tuple[str, str, str]] | None = None,
) -> list[str]:
    failures: list[str] = []
    omitted = False

    def add(message: str) -> bool:
        nonlocal omitted
        if len(failures) >= _SETUP_ROLLBACK_MAX_FAILURES:
            omitted = True
            return False
        failures.append(message)
        return True

    if expected.lifecycle != actual.lifecycle:
        add(f"gateway lifecycle changed ({expected.lifecycle} -> {actual.lifecycle})")
    if expected.generation is None:
        if actual.generation is not None:
            add("gateway generation was unexpectedly present")
    elif actual.generation is None:
        add("prior running gateway generation is missing")
    elif actual.generation == expected.generation:
        add("restored gateway generation did not advance")

    expected_map = {(scope, subject, attribute): value for scope, subject, attribute, value in expected.invariants}
    actual_map = {(scope, subject, attribute): value for scope, subject, attribute, value in actual.invariants}
    keys = sorted(set(expected_map) | set(actual_map))
    for scope, subject, attribute in keys:
        label = attribute.replace("-", " ")
        if scope == "connector":
            prefix = f"connector {subject}: "
        elif scope == "watchdog":
            prefix = "watchdog: "
        else:
            prefix = f"runtime {subject}: "
        key = (scope, subject, attribute)
        if key not in actual_map:
            add(prefix + label + " is missing")
        elif key not in expected_map:
            add(prefix + "unexpected " + label + " is present")
        elif expected_map[key] != actual_map[key]:
            add(prefix + label + " changed")

    try:
        expected_locations = _setup_registration_location_map(expected.registration_locations)
        actual_locations = _setup_registration_location_map(actual.registration_locations)
    except Exception as exc:  # noqa: BLE001 - malformed evidence must fail closed without details.
        add(f"registration location evidence is inconsistent [{_setup_runtime_ref(type(exc).__name__)}]")
    else:
        for key in sorted(set(expected_locations) | set(actual_locations)):
            connector, role, identity = key
            display_role = f"failed {role}" if key in (failed_location_keys or set()) else role
            label = f"connector {connector}: {display_role} {identity[:12]}"
            if key not in actual_locations:
                add(label + " is missing")
            elif key not in expected_locations:
                add(label + " is unexpectedly present")
            elif expected_locations[key].fingerprint != actual_locations[key].fingerprint:
                add(label + " changed")
    if omitted:
        failures[-1] = "additional runtime mismatches were omitted at the bounded reporting limit"
    return failures


def _expected_setup_registration_locations(
    snapshot: _SetupConfigSnapshot,
    failed_locations: tuple[_SetupRegistrationLocationEvidence, ...],
) -> tuple[_SetupRegistrationLocationEvidence, ...]:
    expected = snapshot.applied_runtime
    if expected is None:
        return ()
    prior = _setup_registration_location_map(expected.registration_locations)
    failed = _setup_registration_location_map(failed_locations)
    if len(prior) > _SETUP_RUNTIME_REGISTRATION_MAX_FILES:
        raise OSError("registration location union exceeds the bounded limit")
    prior_by_identity = {location.identity: location for location in prior.values()}
    union = dict(prior)
    for key, location in failed.items():
        prior_location = prior_by_identity.get(location.identity)
        fingerprint = prior_location.fingerprint if prior_location is not None else "missing"
        current = union.get(key)
        if current is not None:
            if current.path != location.path or current.fingerprint != fingerprint:
                raise OSError("registration location union contains conflicting exact authority")
            continue
        if prior_location is not None and prior_location.path != location.path:
            raise OSError("registration location union contains conflicting exact authority")
        if len(union) >= _SETUP_RUNTIME_REGISTRATION_MAX_FILES:
            raise OSError("registration location union exceeds the bounded limit")
        union[key] = _SetupRegistrationLocationEvidence(
            connector=location.connector,
            role=location.role,
            identity=location.identity,
            fingerprint=fingerprint,
            path=location.path,
        )
    normalized = tuple(union[key] for key in sorted(union))
    _setup_registration_location_map(normalized)
    return normalized


def _verify_restored_setup_runtime(
    cfg,
    snapshot: _SetupConfigSnapshot,
    failed_locations: tuple[_SetupRegistrationLocationEvidence, ...] = (),
) -> list[str]:
    expected = snapshot.applied_runtime
    if expected is None:
        return []
    try:
        expected_locations = _expected_setup_registration_locations(snapshot, failed_locations)
        actual = _capture_setup_applied_runtime(cfg, failed_locations)
    except Exception as exc:  # noqa: BLE001 - persistence verification still completed.
        return [f"applied runtime verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]"]
    return _setup_runtime_manifest_mismatches(
        replace(expected, registration_locations=expected_locations),
        actual,
        failed_location_keys={_setup_registration_location_key(item) for item in failed_locations},
    )


def _stopped_snapshot_inactive_connectors(snapshot: _SetupConfigSnapshot) -> tuple[str, ...]:
    """Return the exact bounded connector tombstones captured before setup."""

    expected = snapshot.applied_runtime
    if expected is None or expected.lifecycle != "stopped":
        return ()
    known = set(_CONNECTOR_NAMES_FALLBACK)
    configured: set[str] = set()
    if not hasattr(snapshot.config, "active_connectors"):
        raise OSError("stopped connector desired roster is unavailable")
    for raw_name in snapshot.config.active_connectors():
        connector = normalize_connector(raw_name)
        if connector != raw_name or connector not in known:
            raise OSError(
                f"stopped connector desired roster is unavailable [{_setup_runtime_ref(raw_name)}]"
            )
        configured.add(connector)
        if len(configured) > len(known):
            raise OSError("stopped connector desired roster exceeds the bounded limit")
    active: set[str] = set()
    inactive: set[str] = set()
    for scope, subject, attribute, value in expected.invariants:
        if scope != "connector" or attribute not in {"roster-active", "roster-inactive"}:
            continue
        if value != "present":
            raise OSError("stopped connector roster evidence is malformed")
        connector = normalize_connector(subject)
        if connector != subject or connector not in known:
            raise OSError(
                f"stopped connector roster evidence is unavailable [{_setup_runtime_ref(subject)}]"
            )
        (active if attribute == "roster-active" else inactive).add(connector)
        if len(active | inactive) > len(known):
            raise OSError("stopped connector roster evidence exceeds the bounded limit")
    if active & inactive:
        raise OSError("stopped connector roster evidence is contradictory")
    # Reconciliation can only reactivate configured connectors. Preserve
    # tombstones for removed connectors by leaving them untouched.
    return tuple(sorted(inactive & configured))


def _restored_inactive_connector_bindings(
    data_dir: str,
    connectors: tuple[str, ...],
) -> tuple[tuple[str, str, str], ...]:
    """Read stable, protected maintenance paths from the reconciled lock."""

    lock_path = os.path.join(data_dir, _HOOK_CONTRACT_LOCK_FILENAME)
    existed, body, generation = _capture_protected_setup_file(
        lock_path,
        _HOOK_CONTRACT_LOCK_MAX_BYTES,
        "hook contract lock",
    )
    if not existed or generation is None:
        existed_after, _body_after, _generation_after = _capture_protected_setup_file(
            lock_path,
            _HOOK_CONTRACT_LOCK_MAX_BYTES,
            "hook contract lock",
        )
        if existed_after:
            raise OSError("snapshot-inactive connector maintenance authority changed")
        if all(connector in _PROXY_BACKED_CONNECTORS for connector in connectors):
            return tuple((connector, "", "") for connector in connectors)
        raise OSError("snapshot-inactive connector maintenance authority is missing")
    _document, entries = _decode_setup_hook_contract_lock(body)
    config_home_connectors = {
        "amp",
        "antigravity",
        "claudecode",
        "codex",
        "copilot",
        "cursor",
        "devin",
        "hermes",
        "kiro",
        "opencode",
    }
    bindings: list[tuple[str, str, str]] = []
    for connector in connectors:
        entry = entries.get(connector)
        if entry is None and connector in _PROXY_BACKED_CONNECTORS:
            bindings.append((connector, "", ""))
            continue
        posture = entry.get("registration_posture") if isinstance(entry, dict) else None
        config_home = posture.get("config_home", "") if isinstance(posture, dict) else None
        hook_executable = posture.get("hook_executable", "") if isinstance(posture, dict) else None
        if not isinstance(config_home, str):
            raise OSError(
                f"snapshot-inactive connector {connector} has no exact config-home authority"
            )
        if config_home:
            if (
                connector not in config_home_connectors
                or config_home.strip() != config_home
                or any(character in config_home for character in "\x00\r\n")
                or not os.path.isabs(config_home)
                or os.path.normpath(config_home) != config_home
            ):
                raise OSError(
                    f"snapshot-inactive connector {connector} has no exact config-home authority"
                )
        if not isinstance(hook_executable, str):
            raise OSError(
                f"snapshot-inactive connector {connector} has malformed hook authority"
            )
        if connector == "hermes" and config_home:
            if (
                not hook_executable
                or hook_executable.strip() != hook_executable
                or any(character in hook_executable for character in '\"\x00\r\n')
                or not os.path.isabs(hook_executable)
                or os.path.normpath(hook_executable) != hook_executable
            ):
                raise OSError(
                    "snapshot-inactive connector hermes has no exact hook authority"
                )
        elif hook_executable:
            raise OSError(
                f"snapshot-inactive connector {connector} has unexpected hook authority"
            )
        bindings.append((connector, config_home, hook_executable))

    existed_after, body_after, generation_after = _capture_protected_setup_file(
        lock_path,
        _HOOK_CONTRACT_LOCK_MAX_BYTES,
        "hook contract lock",
    )
    if not existed_after or generation_after != generation or body_after != body:
        raise OSError("snapshot-inactive connector maintenance authority changed")
    return tuple(bindings)


def _restored_reactivated_inactive_connectors(
    data_dir: str,
    candidates: tuple[str, ...],
) -> tuple[str, ...]:
    """Intersect prior tombstones with the protected roster just reconciled."""

    bounded = tuple(sorted(set(candidates)))
    known = set(_CONNECTOR_NAMES_FALLBACK)
    if (
        bounded != candidates
        or len(bounded) > len(known)
        or any(normalize_connector(name) != name or name not in known for name in bounded)
    ):
        raise OSError("snapshot-inactive connector roster has invalid bounded authority")
    state_path = os.path.join(data_dir, "active_connector.json")
    existed, body, generation = _capture_protected_setup_file(
        state_path,
        _ACTIVE_CONNECTOR_STATE_MAX_BYTES,
        "active connector state",
    )
    if not existed:
        existed_after, _body_after, _generation_after = _capture_protected_setup_file(
            state_path,
            _ACTIVE_CONNECTOR_STATE_MAX_BYTES,
            "active connector state",
        )
        if existed_after:
            raise OSError("reconciled connector roster changed while inspected")
        return ()
    try:
        state = _json.loads(body)
    except (UnicodeDecodeError, ValueError):
        raise OSError("reconciled connector roster is malformed") from None
    runtime_sets = _connector_runtime_state_sets(state)
    if runtime_sets is None:
        raise OSError("reconciled connector roster has an unsupported schema")
    active, _inactive = runtime_sets
    if any(name not in known for name in active):
        raise OSError("reconciled connector roster has unknown authority")
    existed_after, body_after, generation_after = _capture_protected_setup_file(
        state_path,
        _ACTIVE_CONNECTOR_STATE_MAX_BYTES,
        "active connector state",
    )
    if not existed_after or generation_after != generation or body_after != body:
        raise OSError("reconciled connector roster changed while inspected")
    return tuple(name for name in candidates if name in active)


def _teardown_restored_inactive_connectors(data_dir: str, connectors: tuple[str, ...]) -> None:
    """Restore snapshot-inactive connectors through the trusted native sentinel."""

    if not connectors:
        return
    raw_data_dir = os.fspath(data_dir) if isinstance(data_dir, str | os.PathLike) else ""
    if (
        not raw_data_dir
        or raw_data_dir.strip() != raw_data_dir
        or any(character in raw_data_dir for character in "\x00\r\n")
        or not os.path.isabs(raw_data_dir)
        or os.path.normpath(raw_data_dir) != raw_data_dir
    ):
        raise OSError("snapshot-inactive connector teardown has no absolute data directory")
    bounded = tuple(sorted(set(connectors)))
    known = set(_CONNECTOR_NAMES_FALLBACK)
    if (
        bounded != connectors
        or len(bounded) > len(known)
        or any(normalize_connector(name) != name or name not in known for name in bounded)
    ):
        raise OSError("snapshot-inactive connector teardown has invalid bounded authority")

    from defenseclaw.observability.local_stack import (
        CommandRunner,
        LocalStackError,
        native_command_environment,
    )

    executable = _gateway_lifecycle_executable(native=True)
    if not executable:
        raise OSError("snapshot-inactive connector teardown has no trusted native gateway")
    runner = CommandRunner()
    normalized_config_file = os.path.abspath(os.fspath(config_path_for_data_dir(raw_data_dir)))
    if os.path.normpath(normalized_config_file) != normalized_config_file:
        raise OSError("snapshot-inactive connector teardown has no exact config authority")
    environment = native_command_environment(
        overrides={
            _DEFENSECLAW_HOME_ENV: raw_data_dir,
            _DEFENSECLAW_DATA_DIR_ENV: raw_data_dir,
            CONFIG_PATH_ENV: normalized_config_file,
        }
    )
    bindings = _restored_inactive_connector_bindings(raw_data_dir, bounded)
    for connector, config_home, hook_executable in bindings:
        for action in ("teardown", "verify"):
            argv = [
                executable,
                "connector",
                action,
                "--connector",
                connector,
                "--data-dir",
                raw_data_dir,
            ]
            if config_home:
                argv.extend(("--config-home", config_home))
            if hook_executable:
                argv.extend(("--hook-executable", hook_executable))
            try:
                result = runner.run(
                    argv,
                    timeout=_DEFENSE_GATEWAY_LIFECYCLE_TIMEOUT_SECONDS,
                    env=environment,
                )
            except LocalStackError as exc:
                raise OSError(
                    f"snapshot-inactive connector {connector} {action} failed "
                    f"[{_setup_runtime_ref(type(exc).__name__)}]"
                ) from exc
            if result.returncode != 0:
                raise OSError(
                    f"snapshot-inactive connector {connector} {action} failed "
                    f"[exit-{result.returncode}]"
                )


def _failed_start_left_nothing(
    cfg,
    snapshot: _SetupConfigSnapshot,
    failed_locations: tuple[_SetupRegistrationLocationEvidence, ...],
) -> bool:
    """Whether a stopped gateway's failed setup start left nothing to reconcile.

    When the start never ran a gateway (for example another account holds the
    API port), no gateway is running and the restored runtime already matches
    the snapshot. Starting it again only to stop it fails the same way and
    reported the rollback as incomplete (GAP-1705).
    """
    from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener

    try:
        trust = _trusted_gateway_listener(cfg, platform_name="win32")
        if trust.code not in {"missing", "missing_process"}:
            return False
        return not _verify_restored_setup_runtime(cfg, snapshot, failed_locations)
    except Exception:  # noqa: BLE001 - fall back to the reconciling restart.
        return False


def _restore_prior_setup_lifecycle(
    app: AppContext,
    snapshot: _SetupConfigSnapshot,
    failed_locations: tuple[_SetupRegistrationLocationEvidence, ...] = (),
) -> Exception | None:
    expected = snapshot.applied_runtime
    if expected is None:
        return None
    if expected.lifecycle == "running":
        _restart_restored_connector_runtime(app)
        return None

    inactive_connectors = _stopped_snapshot_inactive_connectors(snapshot)
    if _failed_start_left_nothing(app.cfg, snapshot, failed_locations):
        if inactive_connectors:
            reactivated = _restored_reactivated_inactive_connectors(app.cfg.data_dir, inactive_connectors)
            if reactivated:
                _teardown_restored_inactive_connectors(app.cfg.data_dir, reactivated)
        return None

    from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener

    # A failed start has already let the gateway publish connector-owned host
    # registrations, receipts, active-roster state, and watchdog custody. A
    # plain stop cannot undo those writes. Reboot once under the already
    # restored and verified desired authority so the existing gateway
    # teardown/reconciliation transaction removes the failed generation, then
    # return the lifecycle to its proven stopped state. No untrusted path or
    # wildcard cleanup is introduced: the gateway consumes only the restored
    # config plus the protected failed-generation roster/lock evidence.
    restart_error: Exception | None = None
    try:
        _restart_restored_connector_runtime(app)
    except Exception as exc:  # Cleanup must run even when readiness fails after process start.
        restart_error = exc

    cleanup_error: OSError | None = None
    reconciled_stopped = False
    try:
        trust = _trusted_gateway_listener(app.cfg, platform_name="win32")
    except Exception as exc:  # noqa: BLE001 - bounded below; preserve restart failure as cause.
        cleanup_error = OSError(
            f"restored gateway cleanup inspection failed [{_setup_runtime_ref(type(exc).__name__)}]"
        )
    else:
        if trust.trusted:
            try:
                stopped = _stop_defense_gateway_native(app.cfg.data_dir)
            except Exception as exc:  # noqa: BLE001 - bounded below; preserve restart failure as cause.
                cleanup_error = OSError(f"reconciled gateway cleanup failed [{_setup_runtime_ref(type(exc).__name__)}]")
            else:
                if not stopped:
                    cleanup_error = OSError("reconciled gateway created by the failed setup did not stop")
                else:
                    reconciled_stopped = True
        elif restart_error is not None and trust.code in {"missing", "missing_process"}:
            # The failed replacement exited before inspection. Native
            # connector maintenance is process-independent, so any protected
            # roster it published can still be restored below.
            reconciled_stopped = True
        else:
            cleanup_error = OSError(f"restored gateway cleanup is unavailable [{_setup_runtime_ref(trust.code)}]")

    if reconciled_stopped and inactive_connectors:
        try:
            reactivated = _restored_reactivated_inactive_connectors(
                app.cfg.data_dir,
                inactive_connectors,
            )
            if reactivated:
                _teardown_restored_inactive_connectors(app.cfg.data_dir, reactivated)
        except Exception as exc:  # noqa: BLE001 - report bounded rollback cleanup failure.
            cleanup_error = OSError(
                "snapshot-inactive connector cleanup failed "
                f"[{_setup_runtime_ref(type(exc).__name__)}]"
            )

    if restart_error is not None:
        if cleanup_error is not None:
            raise OSError(
                "restored gateway restart failed "
                f"[{_setup_runtime_ref(type(restart_error).__name__)}]; cleanup incomplete: {cleanup_error}"
            ) from restart_error
    if cleanup_error is not None:
        raise cleanup_error
    # The failed readiness proof still makes the rollback incomplete, but the
    # connector cleanup has reached a trusted stopped boundary. Return that
    # failure so the caller can restore the exact prior hook lock before it is
    # reported; raising here would strand the failed-generation lock.
    return restart_error


def _restore_setup_config_in_memory(app: AppContext, snapshot: _SetupConfigSnapshot):
    cfg = app.cfg
    cfg.__dict__.clear()
    cfg.__dict__.update(copy.deepcopy(snapshot.config.__dict__))
    return cfg


_ROLLBACK_RESTART_TITLE = "Restoring the previous configuration"
_CONFIG_WRITE_REMEDY_KEY = "defenseclaw.setup.config_write_remedy"


def _guardrail_setup_command_name() -> str:
    """The setup command the operator ran (GAP-2110).

    ``setup openclaw`` and the other connector aliases run ``setup guardrail``
    through ``ctx.invoke``, so the alias is the parent command, not the group.
    """
    ctx = click.get_current_context(silent=True)
    parent = ctx.parent if ctx is not None else None
    if parent is not None and not isinstance(parent.command, click.Group):
        return parent.command_path
    return "defenseclaw setup guardrail"


def _setup_rerun_command() -> str:
    """Name the active setup command and the options needed to repeat it."""
    ctx = click.get_current_context(silent=True)
    if ctx is None:
        return "the same defenseclaw setup command"
    command = ctx.command_path
    params = ctx.params
    if params.get("connector"):
        command += f" --connector {params['connector']}"
    if params.get("mode"):
        command += f" --mode {params['mode']}"
    if params.get("yes"):
        command += " --yes"
    return command


def _setup_config_write_remedy(message: str) -> str | None:
    from defenseclaw.connector_failure import unwritable_config_remedy

    ctx = click.get_current_context(silent=True)
    connector_match = re.search(r"connector ([a-z][a-z0-9_-]*) setup failed", message, re.IGNORECASE)
    connector = (
        connector_match.group(1).lower()
        if connector_match
        else connector_paths.normalize(ctx.params.get("connector") or ctx.command.name)
        if ctx is not None
        else ""
    )
    return unwritable_config_remedy(message, connector=connector, command=_setup_rerun_command())


def _guarded_connectors(cfg: Any, names: list[str]) -> list[str]:
    """*names* minus the ones `guardrail disable --connector X` turned off.

    The gateway leaves a disabled connector out of its roster, so waiting for
    it to become active can only fail (GAP-1976).
    """
    resolver = getattr(getattr(cfg, "guardrail", None), "effective_enabled", None)
    return [name for name in names if not callable(resolver) or resolver(name)]


def _restart_restored_connector_runtime(
    app: AppContext,
    *,
    skip_openclaw: bool = False,
    same_failure: BaseException | None = None,
) -> None:
    """Restart the gateway on the restored config, labelled as the rollback step.

    ``same_failure`` is the start failure that triggered the rollback: when the
    restart fails the same way, its output is one line instead of the same
    start error again (GAP-1808).
    """
    cfg = app.cfg
    restored = _guarded_connectors(cfg, cfg.active_connectors()) if hasattr(cfg, "active_connectors") else []
    primary = normalize_connector(cfg.active_connector()) if hasattr(cfg, "active_connector") else ""
    if not restored:
        # The prior config guarded nothing (for example after `setup remove
        # --force`). There is no agent gateway to bounce, so restart only
        # DefenseClaw's gateway (GAP-1470).
        primary = ""
    if skip_openclaw and primary == "openclaw":
        # The OpenClaw gateway is down: waiting for it again only repeats the
        # same 30 s timeout. It loads the restored plugin when it starts
        # (GAP-1702).
        primary = ""
    restart_kwargs: dict[str, Any] = {
        "connector": primary,
        "connectors": restored,
        "wait_for_connector_ready": bool(
            {normalize_connector(name) for name in restored} & _HOOK_ENFORCED_CONNECTORS
        ),
        "start_if_stopped": True,
        "title": _ROLLBACK_RESTART_TITLE,
    }
    with _keep_openclaw_merge_block(cfg.data_dir):
        _restart_restored_services(cfg, restart_kwargs, same_failure)


@contextlib.contextmanager
def _keep_openclaw_merge_block(data_dir: str):
    # The separate-user merge block the failed attempt saved is the one the
    # operator merges next; the rollback start of the previous config would
    # overwrite it with that config's block (rel-1-0-10 GAP-0182).
    path = os.path.join(str(data_dir or ""), "openclaw-merge.json")
    try:
        with open(path, "rb") as stream:
            kept = stream.read()
    except OSError:
        kept = None
    try:
        yield
    finally:
        if kept is not None:
            try:
                with open(path, "wb") as stream:
                    stream.write(kept)
            except OSError:
                pass


def _restart_restored_services(cfg, restart_kwargs: dict[str, Any], same_failure: BaseException | None) -> None:
    if same_failure is None:
        _restart_services(cfg.data_dir, cfg.gateway.host, cfg.gateway.port, **restart_kwargs)
        return
    import io

    captured = io.StringIO()
    try:
        with contextlib.redirect_stdout(captured):
            _restart_services(cfg.data_dir, cfg.gateway.host, cfg.gateway.port, **restart_kwargs)
    except Exception as exc:
        if _setup_config_write_remedy(str(same_failure)):
            ux.section(_ROLLBACK_RESTART_TITLE)
            click.echo("  Previous connector runtime could not be verified")
        elif str(exc) != str(same_failure):
            click.echo(captured.getvalue(), nl=False)
        else:
            ux.section(_ROLLBACK_RESTART_TITLE)
            click.echo("  defenseclaw-gateway: still cannot start (same error as above)")
        raise
    if _setup_config_write_remedy(str(same_failure)):
        ux.section(_ROLLBACK_RESTART_TITLE)
        click.echo("  Previous connector runtime restored")
    else:
        click.echo(captured.getvalue(), nl=False)


def _rollback_failed_connector_application(
    app: AppContext,
    snapshot: _SetupConfigSnapshot,
    cause: BaseException,
    *,
    _secret_safe: bool = False,
    _secret_rollback_complete: bool = True,
) -> None:
    """Restore, reconcile, and verify every feasible rollback phase."""
    config_write_remedy = _setup_config_write_remedy(str(cause))

    exact_runtime = snapshot.applied_runtime is not None
    rollback_errors: list[str] = []
    secret_rollback_failed = False
    failed_registration_locations: tuple[_SetupRegistrationLocationEvidence, ...] | None = None
    failed_hook_authority: tuple[bool, bytes, tuple[int, int, int, int] | None] | None = None
    if exact_runtime:
        try:
            failed_registration_locations = _capture_failed_setup_registration_locations(app.cfg)
        except BaseException as exc:  # Capture must precede restoration of the failed lock.
            if not isinstance(exc, Exception) and not _secret_safe:
                raise
            rollback_errors.append(
                f"failed-generation registration evidence unavailable [{_setup_runtime_ref(type(exc).__name__)}]"
            )
        try:
            failed_hook_authority = _capture_protected_setup_file(
                os.path.join(os.path.abspath(os.fspath(app.cfg.data_dir)), _HOOK_CONTRACT_LOCK_FILENAME),
                _HOOK_CONTRACT_LOCK_MAX_BYTES,
                "hook_contract_lock.json",
            )
        except BaseException as exc:  # Preserve the lock only after exact protected capture.
            if not isinstance(exc, Exception) and not _secret_safe:
                raise
            rollback_errors.append(
                f"failed-generation hook authority unavailable [{_setup_runtime_ref(type(exc).__name__)}]"
            )
    restore_complete = True
    gateway_still_down = False
    openclaw_gateway_down = False
    launcher_still_missing = False
    try:
        # Keep the hook lock the gateway published for the failed generation.
        # It is the gateway's teardown authority for that generation: with
        # the prior lock back in place, the restart below refused to switch
        # the failed connector (OpenClaw with its own gateway down) back to
        # the prior one and the gateway stayed stopped (GAP-1826). Only the
        # gateway writes this lock, and it republishes the prior generation's
        # entries when it reapplies the restored config.
        _restore_setup_config_snapshot(
            app,
            snapshot,
            restore_hook_contract_lock=False,
        )
    except BaseException as exc:  # Preserve the original non-secret readiness failure too.
        if _secret_safe:
            secret_rollback_failed = True
        elif not isinstance(exc, Exception):
            raise
        restore_complete = False
        if not _secret_safe:
            detail = (
                f"restore prior desired authority [{_setup_runtime_ref(type(exc).__name__)}]"
                if exact_runtime
                else f"restore prior desired config: {exc}"
            )
            rollback_errors.append(detail)

    pre_verification_complete = True
    pre_reconcile_failures: list[str] = []
    if exact_runtime:
        try:
            pre_reconcile_failures = _verify_restored_setup_persistence(app.cfg, snapshot, include_lock=False)
            if failed_hook_authority is not None:
                pre_reconcile_failures.extend(
                    _verify_preserved_setup_hook_contract_lock(app.cfg, failed_hook_authority)
                )
        except BaseException as exc:  # Continue to every other independently feasible phase.
            if not isinstance(exc, Exception) and not _secret_safe:
                raise
            pre_verification_complete = False
            pre_reconcile_failures.append(
                f"pre-reconciliation persistence verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]"
            )
    rollback_errors.extend(pre_reconcile_failures)
    failed_authority_complete = (
        not exact_runtime
        or (failed_registration_locations is not None and failed_hook_authority is not None)
    )
    authority_safe = (
        restore_complete
        and pre_verification_complete
        and not pre_reconcile_failures
        and failed_authority_complete
    )
    if authority_safe:
        try:
            with _temporary_codex_rollback_root(snapshot, app.cfg):
                if exact_runtime:
                    lifecycle_error = _restore_prior_setup_lifecycle(
                        app,
                        snapshot,
                        failed_registration_locations or (),
                    )
                    pre_lock_runtime_failures = _verify_restored_setup_runtime(
                        app.cfg,
                        snapshot,
                        failed_registration_locations or (),
                    )
                    if pre_lock_runtime_failures:
                        # The failed-generation lock is still the only protected
                        # authority for any residue that reconciliation did not
                        # remove. Preserve it until the applied runtime is proven
                        # exact; the final verifier reports the bounded mismatch.
                        raise OSError("restored applied runtime is not exact before lock restoration")
                    # Reconciliation consumed the preserved failed-generation
                    # lock to remove that active registration, republished the
                    # prior connector generation, and now matches the captured
                    # runtime. Restore the exact prior lock bytes only after that
                    # proof has succeeded.
                    _restore_setup_hook_contract_lock_snapshot(app.cfg, snapshot)
                    if lifecycle_error is not None:
                        raise lifecycle_error
                    _restore_setup_codex_backup_snapshot(app.cfg, snapshot)
                else:
                    restore_kwargs: dict[str, Any] = {"skip_openclaw": isinstance(cause, _OpenClawGatewayNotRunning)}
                    if isinstance(cause, _GatewayRestartFailed) and not isinstance(cause, _OpenClawGatewayNotRunning):
                        restore_kwargs["same_failure"] = cause
                    _restart_restored_connector_runtime(app, **restore_kwargs)
                    _restore_setup_codex_backup_snapshot(app.cfg, snapshot)
        except BaseException as exc:  # Report both non-secret transaction failures.
            if _secret_safe:
                secret_rollback_failed = True
            elif not isinstance(exc, Exception):
                raise
            if not _secret_safe and not exact_runtime and str(exc) == str(cause):
                # GAP-1139: the restored config is in place; the gateway
                # cannot start for the same reason the setup failed.
                gateway_still_down = True
            elif (
                not _secret_safe
                and exact_runtime
                and str(exc) == str(cause)
                and _LAUNCHER_MISSING_RESTART_TEXT in str(cause)
            ):
                # GAP-0549: the restored configuration needs the missing
                # launcher too, so the restart fails the same way. That is no
                # incomplete rollback; what the failed setup left is listed.
                launcher_still_missing = True
            elif not _secret_safe and not exact_runtime and isinstance(exc, _OpenClawGatewayNotRunning):
                # GAP-2477: defenseclaw-gateway is back on the restored config;
                # only OpenClaw's own gateway is down, which is a note, not an
                # incomplete rollback.
                openclaw_gateway_down = True
            elif not _secret_safe:
                detail = (
                    f"restore prior gateway lifecycle [{_setup_runtime_ref(type(exc).__name__)}]"
                    if exact_runtime
                    else f"re-apply prior connector runtime: {exc}"
                )
                rollback_errors.append(detail)
    elif exact_runtime:
        rollback_errors.append("runtime reconciliation was skipped because restored authority was not exact")

    openclaw_files_changed = _openclaw_config_changed_by_setup(snapshot.openclaw_config)

    rollback_errors.extend(_verify_restored_codex_root(app.cfg, snapshot))

    left_changed: list[str] = []
    if exact_runtime:
        final_registration_locations = failed_registration_locations or ()
        verification_checks: list[tuple[str, Any]] = [
            (
                "post-reconciliation persistence",
                lambda: _verify_restored_setup_persistence(app.cfg, snapshot, include_lock=True),
            ),
            (
                "applied runtime",
                lambda: _verify_restored_setup_runtime(app.cfg, snapshot, final_registration_locations),
            ),
        ]
        # With the launcher still missing the gateway cannot republish the
        # prior hook lock, so these differences are what stays changed until
        # the installer runs, not rollback failures.
        verification_errors = left_changed if launcher_still_missing else rollback_errors
        for label, check in verification_checks:
            try:
                verification_errors.extend(check())
            except BaseException as exc:  # Continue every independent verification.
                if not isinstance(exc, Exception) and not _secret_safe:
                    raise
                verification_errors.append(
                    f"{label} verification unavailable [{_setup_runtime_ref(type(exc).__name__)}]"
                )
    if len(rollback_errors) > _SETUP_ROLLBACK_MAX_FAILURES:
        rollback_errors = rollback_errors[: _SETUP_ROLLBACK_MAX_FAILURES - 1]
        rollback_errors.append("additional rollback failures were omitted at the bounded reporting limit")

    if _secret_safe:
        failure_code = (
            "readiness-failed-rollback-incomplete"
            if secret_rollback_failed or rollback_errors or not _secret_rollback_complete
            else "readiness-failed-restored"
        )
        raise _GuardrailSecretFailure(failure_code) from None

    cause_text = f"[ref {_setup_runtime_ref(type(cause).__name__)}]" if exact_runtime else f"({cause})"
    if rollback_errors:
        outcome = "rollback was incomplete: " + "; ".join(error.rstrip(".") for error in rollback_errors)
    elif gateway_still_down:
        outcome = (
            "restored the prior connector configuration, but the gateway still cannot start for the "
            "same reason; fix that, then run `defenseclaw-gateway start`"
        )
    else:
        outcome = "restored the prior connector configuration and runtime"
    if config_write_remedy:
        notice = (
            " Setup rollback was incomplete; agents may not be protected."
            if rollback_errors else " Setup restored the previous connector configuration and runtime."
        )
        failure = click.ClickException(config_write_remedy + notice)
    elif launcher_still_missing and not rollback_errors:
        from defenseclaw.hook_integrity import LAUNCHER_REINSTALL_STEP

        kept = "; ".join(error.rstrip(".") for error in left_changed[:_SETUP_ROLLBACK_MAX_FAILURES])
        failure = click.ClickException(
            "the DefenseClaw hook launcher (defenseclaw-hook.exe) is missing, so the gateway cannot verify the "
            "connector hooks of the new or the previous configuration. Setup put the previous connector "
            "configuration back"
            + (f"; until the launcher is back, the hook lock stays as the failed setup left it ({kept})"
               if kept else "")
            + f". To fix it, {LAUNCHER_REINSTALL_STEP}; the gateway then verifies the hooks again."
        )
    elif gateway_still_down and type(cause) is _GatewayRestartFailed and "defenseclaw-gateway" in str(cause):
        # GAP-1808: one cause and one next step, not the restart error's
        # generic advice followed by a second, different one.
        failure = click.ClickException(
            "the gateway could not start, so setup put the previous connector configuration back. "
            "Fix the start error shown above, then run `defenseclaw-gateway start`."
        )
    elif (
        type(cause) is _GatewayRestartFailed
        and _GATEWAY_KEPT_STARTING_TEXT in str(cause)
        and not rollback_errors
        and not gateway_still_down
        and (not exact_runtime or snapshot.applied_runtime.lifecycle == "running")
    ):
        # GAP-2105: nothing failed but readiness timing; say that, not "fix that error".
        failure = click.ClickException(
            "the gateway did not become ready in time (it was still starting), so setup put the "
            "previous connector configuration back and the gateway runs with it. Once "
            "`defenseclaw-gateway status` shows it healthy, run the same setup command again."
        )
    elif (
        type(cause) is _GatewayRestartFailed
        and not rollback_errors
        and not gateway_still_down
        and (not exact_runtime or snapshot.applied_runtime.lifecycle == "running")
    ):
        # GAP-1872: the rollback restarted the gateway on the previous
        # connectors, so "may not be protected, run defenseclaw-gateway
        # start" sent the user to start a gateway that was already running.
        failure = click.ClickException(
            "the gateway could not apply the new connector configuration (see the error above). "
            f"Setup {outcome}: the gateway is running again with the previous connectors, which "
            "stay protected. Fix that error, then run the same setup command again; "
            "`defenseclaw status` shows each connector's current mode."
        )
    elif isinstance(cause, _GatewayRestartFailed):
        # GAP-1705: the gateway did not start; say that (with its next steps)
        # instead of a reference that is the same for every such failure.
        failure = click.ClickException(f"{cause.format_message()} Setup {outcome}.")
    else:
        failure = click.ClickException(
            f"connector setup did not converge {cause_text}; {outcome}. "
            "Check each connector's current mode with `defenseclaw status`, then run the same setup command again."
        )
    if openclaw_files_changed:
        left_file_notice = _OPENCLAW_SETUP_LEFT_FILE_NOTICE.format(paths=", ".join(openclaw_files_changed))
        failure = click.ClickException(f"{failure.format_message()} {left_file_notice}")
    if openclaw_gateway_down:
        failure = click.ClickException(
            f"{failure.format_message()} Note: the OpenClaw gateway is not running; start it with "
            "`openclaw gateway run` (or `openclaw gateway restart`) and it loads the DefenseClaw plugin."
        )
    if exact_runtime:
        raise failure from None
    raise failure from cause


def _resolve_connector_workspace(workspace_dir: str | None) -> str:
    raw = (workspace_dir or "").strip()
    if not raw:
        return ""
    workspace = os.path.abspath(os.path.expanduser(raw))
    try:
        return str(Path(workspace).resolve(strict=False))
    except OSError:
        return workspace


def _workspace_peer_move_refusal(setup_slug: str, peers: list[str], requested: str, current: str) -> str:
    """Refusal text for a --workspace that would move configured peers.

    Setup without --workspace keeps the current pin (GAP-0201), so with a
    pin set that is not "user-global hooks": name the pin it keeps and the
    explicit global choice instead (GAP-2472).
    """
    head = (
        f"--workspace pins one workspace for the whole install, so it would also move "
        f"{', '.join(peers)} to {requested}, and their hooks would stop guarding "
        "other folders. No changes made. "
    )
    scope_all = f"'defenseclaw setup guardrail --workspace {requested}' to scope every connector to that folder."
    if current:
        return head + (
            f"Run 'defenseclaw setup {setup_slug}' without --workspace to keep the current pin "
            f"{current}, 'defenseclaw setup {setup_slug} --workspace \"\"' (or "
            "'defenseclaw config unset claw.workspace_dir', then setup again) to return every "
            f"connector to user-global hooks, or {scope_all}"
        )
    return head + (
        f"Run 'defenseclaw setup {setup_slug}' without --workspace to keep user-global hooks, or {scope_all}"
    )


def _setup_workspace_for_check(cfg, workspace_dir: str | None) -> str | None:
    """The workspace setup will use, for the agent-settings precheck.

    Setup without --workspace keeps a pin that is still a folder
    (GAP-0201), so the precheck reads that workspace's files too.
    """
    if workspace_dir is not None:
        return workspace_dir
    try:
        kept = _resolve_connector_workspace(str(getattr(cfg.claw, "workspace_dir", "") or ""))
    except AttributeError:
        return None
    return kept if kept and os.path.isdir(kept) else None


def _configure_connector_workspace(cfg, workspace_dir: str | None = None) -> str:
    """Persist an explicit workspace, keep a valid earlier pin, or clear it.

    ``--workspace <dir>`` pins *dir*; ``--workspace ""`` selects global scope.
    Setup without ``--workspace`` keeps a workspace pinned earlier
    (``config set claw.workspace_dir`` or an earlier ``--workspace``), so the
    documented pre-set survives setup and the connector writes its workspace
    copy (GAP-0201). A pin that is no longer a folder is cleared with a
    warning, because hooks cannot be scoped to it.
    """
    try:
        previous = str(getattr(cfg.claw, "workspace_dir", "") or "").strip()
    except AttributeError:
        return _resolve_connector_workspace(workspace_dir)
    if workspace_dir is None and previous:
        kept = _resolve_connector_workspace(previous)
        if os.path.isdir(kept):
            cfg.claw.workspace_dir = kept
            ux.ok(
                f"Keeping workspace pin {kept} (claw.workspace_dir). To return to global scope: "
                "defenseclaw config unset claw.workspace_dir, then run setup again."
            )
            return kept
        cfg.claw.workspace_dir = ""
        ux.warn(
            f"Workspace pin {previous} cleared: it is not a folder, so setup selects global scope. "
            "To pin a workspace, pass --workspace <folder>."
        )
        return ""
    workspace = _resolve_connector_workspace(workspace_dir)
    cfg.claw.workspace_dir = workspace
    return workspace


def _configured_connector_set(gc) -> list[str]:
    """Return the connectors already configured, in stable sorted order.

    Prefers the multi-connector ``guardrail.connectors`` map keys when
    populated; otherwise falls back to the singular ``guardrail.connector``
    field. Empty when nothing is configured yet.
    """
    connectors = getattr(gc, "connectors", None)
    if connectors:
        return sorted(name for name in connectors if (name or "").strip())
    single = (getattr(gc, "connector", "") or "").strip()
    return [single] if single else []


def _prompt_checkbox_selection(
    options: list[str],
    *,
    default_selected: list[str],
    title: str,
    empty_ok: bool,
) -> list[str]:
    return terminal_checkbox.prompt_checkbox_selection(
        options,
        default_selected=default_selected,
        title=title,
        empty_ok=empty_ok,
        redraw=_supports_terminal_redraw(),
        getchar=click.getchar,
    )


def _prompt_add_replace_cancel(connector: str, others: list[str]) -> str | None:
    """Three-choice interactive prompt for the additive-setup decision (WU7 D1).

    Returns ``"add"``, ``"replace"``, or ``None`` (cancel).
    """
    others_label = ", ".join(others)
    click.echo()
    click.echo(f"  DefenseClaw is already configured for: {others_label}")
    click.echo(f"  You are setting up: {connector}")
    ux.echo("    [a] Add     — run it alongside the existing connector(s) (multi-connector)")
    ux.echo("    [r] Replace — switch to only this connector")
    ux.echo("    [c] Cancel  — make no changes")
    choice = click.prompt(
        "  Choose",
        type=click.Choice(["a", "r", "c"], case_sensitive=False),
        default="a",
        show_default=True,
    ).lower()
    return {"a": "add", "r": "replace", "c": None}[choice]


def _write_connector_identity(
    cfg,
    connector: str,
    write_mode: str,
    *,
    preserve_primary: bool = False,
) -> None:
    """Persist the active-connector identity honoring the WU7 write mode.

    ``replace`` (default, legacy behavior): this connector becomes the sole
    active connector — the ``guardrail.connectors`` map is cleared and the
    singular ``guardrail.connector`` / ``claw.mode`` fields are pinned to it.

    ``add`` (WU7 D2=A): merge this connector into ``guardrail.connectors``
    alongside the existing one(s). On the first add the existing singular
    connector is seeded into the map so BOTH are represented. By default the
    singular ``guardrail.connector`` and ``claw.mode`` fields point at the
    sorted-first connector for backward compatibility. ``preserve_primary``
    retains an already active primary for non-destructive additive discovery.
    """
    gc = cfg.guardrail
    existing_primary = normalize_connector(
        (getattr(gc, "connector", "") or getattr(cfg.claw, "mode", "") or "").strip()
    )
    if write_mode == "add":
        first_add = not getattr(gc, "connectors", None)
        if first_add:
            gc.connectors = {}
        existing_single = (getattr(gc, "connector", "") or "").strip()
        # Only seed a HOOK-enforced predecessor into the multi map — a
        # proxy-backed connector cannot be a multi-connector peer (D4=A).
        # Only on the first add: once the roster exists the singular field is
        # just its mirror, and a stale mirror is not a connector that was set
        # up (GAP-0371: 'setup codex' enrolled a Claude Code nobody set up).
        if (
            first_add
            and existing_single
            and existing_single != connector
            and existing_single in _HOOK_ENFORCED_CONNECTORS
            and existing_single not in gc.connectors
        ):
            # An action predecessor keeps its fail mode: a managed install's
            # resolved one, including Secure Client connector limits, and a
            # per-user install's explicitly saved choice. A per-user
            # predecessor without one saves none, so its policy tier keeps
            # deciding (owner decision 2026-10-23: setup never writes a fail
            # mode as a side effect, and never the in-memory "closed"
            # placeholder of an unset value).
            seeded_mode = gc.effective_mode(existing_single)
            managed = cfg.managed_outside_secure_client() or gc.secure_client_hook_fail_modes()
            saved = getattr(gc, "_hook_fail_mode_saved", False)
            pinned = (
                gc.effective_hook_fail_mode(existing_single)
                if managed
                else ((gc.hook_fail_mode or "").strip().lower() if saved else "")
            )
            gc.connectors[existing_single] = PerConnectorGuardrailConfig(
                mode=seeded_mode,
                hook_fail_mode=pinned if str(seeded_mode).strip().lower() == "action" else "",
            )
        if connector not in gc.connectors:
            gc.connectors[connector] = PerConnectorGuardrailConfig()
        # Setting a connector up means guarding it. `guardrail disable
        # --connector X` leaves enabled=false, which the gateway honours by
        # keeping X out of its active set, so setup waited for a connector that
        # could never start and then rolled back (GAP-1950).
        override = _existing_connector_override(gc, connector)
        if override is not None and override.enabled is False:
            override.enabled = None
            ux.echo(f"  ✓ {connector} guardrail re-enabled (it was turned off with guardrail disable --connector)")
        primary = (
            existing_primary if preserve_primary and existing_primary in gc.connectors else sorted(gc.connectors)[0]
        )
        gc.connector = primary
        cfg.claw.mode = primary
    else:  # replace
        gc.connectors = {}
        gc.connector = connector
        cfg.claw.mode = connector


def _apply_hilt_setup(
    gc,
    *,
    connector: str,
    per_connector: bool,
    hilt: bool | None,
    hilt_min_severity: str | None,
) -> None:
    """Write the HILT (human-approval) override for *connector* (B3/E4d).

    When *per_connector* the override lands on the connector's own
    ``PerConnectorGuardrailConfig.hilt`` block (which fully replaces the
    global block for that connector — see ``GuardrailConfig.effective_hilt``);
    otherwise it edits the shared global ``gc.hilt``. ``hilt`` toggles
    enablement; ``hilt_min_severity`` updates the threshold. A min-severity
    given without an explicit enable updates the threshold in place without
    flipping enablement. Both ``None`` is a no-op (preserve existing).
    """
    if hilt is None and hilt_min_severity is None:
        return

    def _target() -> HILTConfig:
        if per_connector:
            block = gc.connectors[connector].hilt or HILTConfig()
            gc.connectors[connector].hilt = block
            return block
        return gc.hilt

    block = _target()
    if hilt is not None:
        block.enabled = bool(hilt)
    if hilt_min_severity is not None:
        block.min_severity = str(hilt_min_severity).upper()
    elif not block.min_severity:
        block.min_severity = "HIGH"


def _apply_judge_enablement(
    gc,
    *,
    connector: str,
    enable_judge: bool | None,
    judge_hook_connectors: str | None,
) -> None:
    """Wire setup-time LLM-judge enablement for *connector* (SU-07/B3).

    ``enable_judge=True`` turns the judge on globally, bumps the strategy off
    ``regex_only`` so it actually runs, and defaults the hook-lane gate
    (``judge.hook_connectors``) to this connector. An explicit
    ``judge_hook_connectors`` spec is still honored for scripted advanced
    setup.
    ``enable_judge=False`` opts *connector* out of a concrete gate (leaving the
    global ``judge.enabled`` alone — peers may still use it). ``None`` is a
    no-op unless an explicit gate spec was passed.
    """
    if enable_judge is None and judge_hook_connectors is None:
        return

    if enable_judge:
        was_enabled = bool(gc.judge.enabled)
        gc.judge.enabled = True
        if not gc.detection_strategy or gc.detection_strategy == "regex_only":
            gc.detection_strategy = "regex_judge"
        _default_hook_judge_completion_strategy(gc)
        if judge_hook_connectors is None:
            current = list(gc.judge.hook_connectors or []) if was_enabled else []
            if current == ["*"]:
                new_gate = current
            else:
                new_gate = list(current)
                if connector not in new_gate:
                    new_gate.append(connector)
        else:
            new_gate = _resolve_judge_hook_gate(
                judge_hook_connectors,
                judge_just_enabled=not was_enabled,
                current=list(gc.judge.hook_connectors or []),
            )
        if new_gate is not None:
            gc.judge.hook_connectors = new_gate
        return

    if judge_hook_connectors is not None:
        new_gate = _resolve_judge_hook_gate(
            judge_hook_connectors,
            judge_just_enabled=False,
            current=list(gc.judge.hook_connectors or []),
        )
        if new_gate is not None:
            gc.judge.hook_connectors = new_gate

    if enable_judge is False:
        # Explicit opt-out: drop this connector from a concrete gate. A "*"
        # sentinel is left intact (expanding-then-subtracting "all" is the
        # ambiguous case `guardrail judge remove` deliberately rejects, J6).
        gate = list(gc.judge.hook_connectors or [])
        if gate != ["*"] and connector in gate:
            gate.remove(connector)
            gc.judge.hook_connectors = gate


def _scanner_mode_is_unset_default(cfg) -> bool:
    """True when guardrail.scanner_mode is still the shipped default (both) or
    empty, and no AI Defense client is configured, so local is what the host
    can run. A host that chose remote, or wired AI Defense, keeps its mode."""
    gc = cfg.guardrail
    if (gc.scanner_mode or "").strip().lower() not in ("", "both"):
        return False
    aid = getattr(cfg, "cisco_ai_defense", None)
    return not (getattr(aid, "api_key", "") or getattr(aid, "api_key_env", ""))


def _apply_ai_discovery_setup_defaults(cfg) -> None:
    """The AI-discovery settings a hook connector setup turns on."""
    cfg.ai_discovery.enabled = True
    cfg.ai_discovery.mode = cfg.ai_discovery.mode or "enhanced"
    cfg.ai_discovery.include_shell_history = True
    cfg.ai_discovery.include_package_manifests = True
    cfg.ai_discovery.include_env_var_names = True
    cfg.ai_discovery.include_network_domains = True
    runtime = cfg.ai_discovery.runtime
    host_plane_already_enabled = bool(
        runtime.enable_host_plane
        and "c" in {str(plane).strip().lower() for plane in (runtime.planes or [])}
    )
    if host_plane_already_enabled:
        enable_all_runtime_planes(runtime)
    else:
        enable_user_runtime_planes(runtime)


def _apply_hook_connector_setup(
    app: AppContext,
    *,
    connector: str,
    mode: str = "observe",
    restart: bool,
    allow_offline_audit: bool = False,
    defer_audit: bool = False,
    workspace_dir: str | None = None,
    write_mode: str = "replace",
    preserve_global_settings: bool = False,
    seed_new_connector_defaults: bool = False,
    rule_pack: str | None = None,
    block_message: str | None = None,
    fail_mode: str | None = None,
    hilt: bool | None = None,
    hilt_min_severity: str | None = None,
    enable_judge: bool | None = None,
    judge_hook_connectors: str | None = None,
    allow_trusted_path_prompt: bool = True,
    trusted_prompt_cache: dict[str, bool] | None = None,
    _version_preflighted: bool = False,
    _protected_selection: _VerifiedSetupAgentSelections | None = None,
    _selection_transaction_snapshot: _SetupConfigSnapshot | None = None,
    _batch_summary: dict[str, Any] | None = None,
    _selection_roster: tuple[str, ...] | None = None,
) -> bool:
    """Pin DefenseClaw to *connector* in hook-driven mode.

    ``_batch_summary``: a multi-connector run collects the per-connector
    status lines here and prints one summary for the run (GAP-1781).

    Idempotent: running twice with the same arguments yields the same
    on-disk state. The function:

      1. Sets ``guardrail.connector`` and ``claw.mode`` to *connector*
         so the active-connector resolver
         (``Config.active_connector``) returns *connector* even if a
         future ``guardrail.enabled = false`` toggle is applied.
      2. Sets ``gc.enabled=True`` and ``gc.mode`` to the operator's
         choice (``observe`` or ``action``). Both modes are supported
         end-to-end via the hook surface: ``observe`` only records,
         ``action`` returns a deny verdict from the connector's
         pre-tool hook so the agent blocks the tool call inside its
         own permission flow.
         The LLM data path is direct-to-upstream in both cases — no
         proxy listener binds for hook-enforced connectors.
      3. Defaults scanner mode, detection strategy, AI-discovery
         flags, etc., to sensible-for-hook-only values that keep the
         YAML loadable.
      4. Persists config.yaml and writes the
         ``<data_dir>/picked_connector`` hint.
      5. When ``restart`` is true, bounces the gateway so its
         ``Connector.Setup()`` wires the hooks against the running
         sidecar (for codex under Secure Client also the notify
         bridge; a host install never writes a native OTel exporter).

    Returns True on success, False on any persistence error.
    """
    # Canonicalize the connector name at the boundary so the
    # guardrail.connectors key and the singular guardrail.connector / claw.mode
    # mirror are always the registry name (e.g. "claude-code" -> "claudecode").
    # Without this a caller passing an alias could write a second map entry that
    # collides with the canonical one — which GuardrailConfig.Validate now
    # rejects at load, so an un-normalized write would brick config loading.
    connector = normalize_connector(connector)
    if connector not in _HOOK_ENFORCED_CONNECTORS:
        ux.echo(
            f"  ✗ hook-driven setup is only supported for {sorted(_HOOK_ENFORCED_CONNECTORS)} (got {connector!r})",
            err=True,
        )
        return False

    if connector == "opencode":
        _preflight_opencode_plugin_folder()

    desired = (
        (*app.cfg.active_connectors(), connector)
        if write_mode == "add" and hasattr(app.cfg, "active_connectors")
        else (connector,)
    )
    if refusal := _windows_hook_launcher_setup_refusal(app.cfg, restart=restart, connectors=desired):
        ux.echo(f"  ✗ {refusal}", err=True)
        return False

    if refusal := _agent_settings_refusal(
        app.cfg, connector, workspace_dir=_setup_workspace_for_check(app.cfg, workspace_dir), will_restart=restart
    ):
        ux.echo(f"  ✗ {refusal}", err=True)
        return False

    # Normalize mode at the boundary. Anything other than the literal
    # ``action`` sentinel is downgraded to ``observe`` because failing-
    # safe on a typo is strictly less surprising than enforcing on one.
    desired_mode = (mode or "").strip().lower()
    if desired_mode not in ("observe", "action"):
        desired_mode = "observe"

    exact_windows_opencode = _windows_opencode_requires_exact_selection(connector)
    prior_discovery: tuple[bool, bytes, tuple[int, int, int, int] | None] | None = None

    def restore_preflight_discovery() -> None:
        if prior_discovery is None:
            return
        try:
            _restore_setup_agent_discovery_state(app.cfg, prior_discovery[0], prior_discovery[1])
        except OSError as exc:
            raise click.ClickException("connector setup preflight could not restore agent_discovery.json") from exc

    # Preserve the predecessor's ordering for every non-OpenCode connector:
    # generic version admission still precedes rule-pack validation and the
    # setup snapshot. Only native-Windows OpenCode takes the exact-selection
    # branch below.
    prior_discovery = None
    if not _version_preflighted and not exact_windows_opencode:
        # The version check republishes agent_discovery.json, the peer
        # versions the gateway reads when it restarts. A failed setup must
        # put back the cache the running gateway started with, not the one
        # this check wrote (GAP-0547), so it is captured first.
        data_dir = getattr(app.cfg, "data_dir", None)
        if data_dir:
            prior_discovery = _capture_setup_prior_agent_discovery(data_dir)
        version_check_kwargs = {
            "mode": desired_mode,
            "data_dir": getattr(app.cfg, "data_dir", None),
            "_allow_prompt": allow_trusted_path_prompt,
        }
        if trusted_prompt_cache is not None:
            version_check_kwargs["_trusted_prompt_cache"] = trusted_prompt_cache
        # The scope records why a refusal holds; the train has no observe
        # fallback for a refused version (GAP-0554).
        refusal_scope: dict[str, Any] = {}
        if not _check_connector_version_supported_for_setup(
            connector, _refusal_scope=refusal_scope, **version_check_kwargs
        ):
            restore_preflight_discovery()
            return False

    cfg = app.cfg
    gc = cfg.guardrail
    try:
        setup_snapshot = _capture_setup_config_snapshot(
            app.cfg,
            capture_runtime=_windows_runtime_rollback(restart),
            capture_codex_backup=connector == "codex" and restart,
        )
    except _SetupGatewayNoAnswerError as exc:
        restore_preflight_discovery()
        # Same next step as the busy-gateway restart check (GAP-1668).
        ux.echo(
            f"  ✗ Setup did not start: {exc}; the host may be busy.\n"
            "    Nothing was changed. Retry, or check it with: defenseclaw-gateway status",
            err=True,
        )
        return False
    except OSError as exc:
        restore_preflight_discovery()
        reason, next_step = _setup_rollback_point_failure(exc)
        ux.echo(
            f"  ✗ Cannot establish connector setup rollback point: {reason}\n    {next_step}",
            err=True,
        )
        return False
    if prior_discovery is not None:
        setup_snapshot = replace(
            setup_snapshot,
            agent_discovery_existed=prior_discovery[0],
            agent_discovery_bytes=prior_discovery[1],
            agent_discovery_generation=prior_discovery[2],
        )

    verified = _protected_selection
    selection_roster = (connector,)
    if _selection_roster is not None:
        # A batch that adds to the roster recorded one receipt for the whole
        # desired roster; setting up its first connector must not look for a
        # roster that has not yet received the later ones.
        selection_roster = _selection_roster
    elif write_mode == "add":
        # A protected selection receipt is transaction-scoped and replacing
        # it removes entries that are not named by the new receipt.  Carry the
        # complete additive roster so a sequence of ``--no-restart`` setup
        # calls cannot erase an earlier peer's still-unpublished executable
        # authority before the gateway gets its first chance to seal it in the
        # contract lock.
        selection_roster = tuple(
            dict.fromkeys(
                (
                    *(normalize_connector(name) for name in cfg.active_connectors() if name),
                    connector,
                )
            )
        )
    if (
        isinstance(verified, _VerifiedSetupAgentSelections)
        and verified._seal is _SETUP_SELECTION_PROOF_SEAL
        and connector in verified.connectors
    ):
        from defenseclaw.agent_selection import setup_agent_selection_connectors

        if verified.connectors == setup_agent_selection_connectors(selection_roster):
            selection_roster = verified.connectors
        else:
            verified = None
    if verified is not None:
        try:
            verified = _revalidate_setup_agent_selections(
                cfg.data_dir,
                verified,
                transaction_snapshot=_selection_transaction_snapshot or setup_snapshot,
            )
        except OSError:
            verified = None
    if verified is None or verified.record_for(connector) is None:
        try:
            verified = _record_windows_setup_agent_selections(
                getattr(app.cfg, "data_dir", None),
                selection_roster,
                _prior_snapshot=setup_snapshot,
                required={normalize_connector(connector)} if connector else None,
            )
        except Exception as exc:
            try:
                _restore_setup_agent_selection_snapshot(app.cfg, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both authority failures.
                raise click.ClickException(
                    f"connector {connector!r} executable selection failed ({exc}); "
                    f"agent_selection.json rollback was incomplete: {rollback_exc}"
                ) from exc
            raise
    if exact_windows_opencode and (verified is None or verified.record_for(connector) is None):
        raise click.ClickException("native-Windows OpenCode setup has no concrete receipt-bound exact SST selection")

    workspace = _configure_connector_workspace(cfg, workspace_dir)
    # WU7: honor the resolved write mode — "replace" pins this as the sole
    # connector (legacy behavior); "add" merges it into guardrail.connectors
    # alongside the existing one(s) while keeping the singular field as a
    # backward-compatible primary mirror.
    # GAP-1121: a connector the operator named (setup -c) that is new to the
    # roster seeds the host defaults below, as setup <connector> does. Read
    # before the connector is written. --add-detected keeps the host's settings.
    connector_new_to_roster = seed_new_connector_defaults and normalize_connector(connector) not in {
        normalize_connector(str(name)) for name in cfg.active_connectors() if str(name).strip()
    }
    _write_connector_identity(
        cfg,
        connector,
        write_mode,
        preserve_primary=preserve_global_settings,
    )
    # Per-connector rule pack (parity with single-connector --rule-pack).
    # Each connector scans against its own EffectiveRulePackDir at boot, so
    # this lets one connector run strict while a peer runs permissive.
    #
    #   * multi (write_mode == "add"): the pack is written to THIS
    #     connector's per-connector override block, so peers keep their own
    #     pack (or inherit the global default). The existing connector that
    #     gets seeded into the map on the first add keeps an empty block and
    #     therefore inherits the global pack — unchanged.
    #   * sole connector (replace / first-ever single): there is no
    #     per-connector block, so it sets the global rule_pack exactly
    #     like `setup guardrail --rule-pack` does for a single-connector
    #     install. "Set this connector's pack" thus means the same thing in
    #     both shapes.
    if rule_pack is not None:
        if write_mode == "add" and connector in gc.connectors:
            gc.connectors[connector].rule_pack = rule_pack
            ux.echo(f"  ✓ {connector} rule pack: {rule_pack} (per-connector override)")
        else:
            gc.rule_pack = rule_pack
            ux.echo(f"  ✓ rule pack: {rule_pack} (global)")
    gc.enabled = True
    # SU-01/G1: write the guardrail mode PER-CONNECTOR when this connector owns
    # an override block (the multi/add shape), so flipping one connector to
    # action no longer silently switches every peer via the shared global
    # field. Mirrors the per-connector rule-pack scoping just above and the
    # per-connector write `init` already does (cmd_init.py). The sole-connector
    # / replace shape (no map entry) keeps writing the global gc.mode, which
    # effective_mode() resolves as the inherited default — so single-connector
    # installs are unchanged and an existing global mode is still honored.
    per_connector = write_mode == "add" and connector in gc.connectors
    if per_connector:
        gc.connectors[connector].mode = desired_mode
    else:
        gc.mode = desired_mode

    # B3 / E4d: per-connector guardrail write-surface. The TUI B4 editor and
    # `setup <connector> --block-message/--fail-mode/--human-approval/...`
    # need every per-connector guardrail field writable from the setup path,
    # not just mode + rule-pack. Each field lands on this connector's override
    # block in the multi/add shape (so peers keep their own value) and on the
    # shared global field for a sole-connector install — mirroring the
    # mode/rule-pack scoping above. Readers resolve via gc.effective_*(connector),
    # which falls back to the global field, so single-connector installs stay
    # byte-identical and an unset field never disturbs a peer. Every write is
    # guarded by `is not None`, so omitting the flag leaves the value untouched
    # (SU-02/J1 preserve-don't-clobber).
    if block_message is not None:
        if per_connector:
            gc.connectors[connector].block_message = block_message
        else:
            gc.block_message = block_message
    if fail_mode is not None:
        # Saved as given. The guardrail mode no longer pins Cursor's value;
        # an explicit choice wins over the per-user tier's outage default.
        normalized_fail = "closed" if str(fail_mode).strip().lower() == "closed" else "open"
        if per_connector:
            gc.connectors[connector].hook_fail_mode = normalized_fail
        else:
            gc.hook_fail_mode = normalized_fail
    if (
        fail_mode is None
        and desired_mode == "action"
        and connector not in {"cursor", "hermes", "copilot", "antigravity"}
        and gc.effective_hook_fail_mode(connector) == "open"
    ):
        if _batch_summary is not None and saved_hook_fail_mode_scope(gc, connector):
            # A saved open wins over the strict policy (GAP-0039).
            _batch_summary.setdefault("fail_open_saved", {})[connector] = outage_block_hint(gc, connector)
        elif _batch_summary is not None:
            _batch_summary.setdefault("fail_open", []).append(connector)
        else:
            why = "your saved fail mode" if saved_hook_fail_mode_scope(gc, connector) else "default policy"
            ux.echo(
                f"  ⚠ {connector} hooks let tool calls run with a warning while the gateway is not "
                f"running ({why}). To block them: {outage_block_hint(gc, connector)}"
            )
    if connector == "cursor":
        if hilt:
            ux.echo("  ⚠ Cursor native human approval is not implemented; disabling it for this connector.")
        hilt = False
    _apply_hilt_setup(
        gc,
        connector=connector,
        per_connector=per_connector,
        hilt=hilt,
        hilt_min_severity=hilt_min_severity,
    )
    # SU-07 / B3: setup-time LLM-judge enablement. Flips the global
    # gc.judge.enabled switch, opts this connector into hook-lane coverage,
    # and bumps the strategy off regex_only so the judge actually runs. Full
    # judge LLM config (model/key) stays the job of `setup guardrail` /
    # `setup llm`; this only wires setup-time enablement. Default
    # (enable_judge is None) leaves judge state alone.
    _apply_judge_enablement(
        gc,
        connector=connector,
        enable_judge=enable_judge,
        judge_hook_connectors=judge_hook_connectors,
    )
    # Judge eligibility follows the connector's final enforcement mode. Do
    # this before cfg.save(): action validation may have fallen back to a
    # second observe-mode setup call, and pruning only after that save leaves
    # a stale gate on disk that the restarted gateway immediately reloads.
    _gate_before = [normalize_connector(str(c)) for c in (getattr(gc.judge, "hook_connectors", None) or [])]
    _prune_judge_gate_to_action_scope(gc, [connector])
    _judge_gate = [normalize_connector(str(c)) for c in (getattr(gc.judge, "hook_connectors", None) or [])]
    _conn_key = normalize_connector(connector)
    if (
        not enable_judge
        and _conn_key in _gate_before
        and "*" not in _judge_gate
        and _conn_key not in _judge_gate
    ):
        # GAP-2083: the prune is by design, but it must not be silent.
        ux.warn(
            f"{connector} was removed from the LLM judge gate: the judge reviews {connector} hook "
            f"calls only in action mode, and {connector} is in observe mode.",
            indent="  ",
        )
    if enable_judge and "*" not in _judge_gate and normalize_connector(connector) not in _judge_gate:
        # GAP-1333: the gate drops observe-mode connectors; say so instead
        # of exiting 0 with the judge silently left off.
        ux.warn(
            f"--enable-judge was not applied: the LLM judge reviews {connector} hook calls only in "
            f"action mode, and {connector} is in observe mode. Enable it with: "
            f"defenseclaw setup {'claude-code' if connector == 'claudecode' else connector} "
            "--mode action --enable-judge --yes",
            indent="  ",
        )

    if not preserve_global_settings:
        gc.scanner_mode = "local"
    elif connector_new_to_roster and _scanner_mode_is_unset_default(cfg):
        # GAP-1121: `setup -c X` adds X to the roster the way `setup X` does,
        # so a connector new to the roster gets the same scanner default when
        # the host still has the shipped one and no AI Defense client.
        gc.scanner_mode = "local"
    gc.port = gc.port or 4000
    # SU-02/J1/J2: preserve the operator's detection strategy + judge state
    # across re-runs. setup used to unconditionally re-pin detection_strategy =
    # "regex_only" and force gc.judge.enabled = False on EVERY invocation,
    # silently undoing a prior `guardrail judge add` / `setup guardrail` the
    # next time the operator re-ran `setup <connector>` for any reason. Only
    # seed the per-direction completion strategy when unset; never clobber an
    # existing non-regex_only strategy or an enabled judge. The dataclass
    # default (regex_judge) now survives a hook setup, aligning with the
    # documented default (ND-1).
    if not gc.detection_strategy:
        gc.detection_strategy = "regex_only"
    if not gc.detection_strategy_completion:
        gc.detection_strategy_completion = "regex_only"
    if not preserve_global_settings or (connector_new_to_roster and not cfg.ai_discovery.enabled):
        _apply_ai_discovery_setup_defaults(cfg)

    try:
        cfg.save()
        if _batch_summary is None:
            ux.echo(f"  ✓ Config saved to {config_path_for_data_dir(cfg.data_dir)}")
    except OSError as exc:
        try:
            _restore_setup_config_snapshot(app, setup_snapshot)
        except Exception as rollback_exc:  # noqa: BLE001 — no authority receipt may be stranded.
            raise click.ClickException(
                f"connector {connector!r} config save failed ({exc}); rollback was incomplete: {rollback_exc}"
            ) from exc
        ux.echo(f"  ✗ Failed to save config: {exc}", err=True)
        return False

    try:
        _write_picked_connector_hint(getattr(cfg, "data_dir", None), connector)
    except Exception as exc:  # noqa: BLE001 — no post-save side effect may strand desired state.
        try:
            _restore_setup_config_snapshot(app, setup_snapshot)
        except Exception as rollback_exc:  # noqa: BLE001 — preserve both transaction failures.
            raise click.ClickException(
                f"connector {connector!r} setup failed after saving desired config ({exc}); "
                f"prior desired state restoration failed: {rollback_exc}"
            ) from exc
        ux.echo(
            f"  ✗ Connector setup failed after saving desired config: {exc}; "
            "restored the prior desired connector state",
            err=True,
        )
        return False
    _actives = list(cfg.active_connectors()) if hasattr(cfg, "active_connectors") else [connector]
    if _batch_summary is not None:
        _batch_summary.setdefault("modes", {})[connector] = desired_mode
        _batch_summary["workspace"] = workspace
    elif len(_actives) > 1:
        ux.echo(
            f"  ✓ Desired roster staged for {connector!r} — "
            f"{len(_actives)} connectors selected: {', '.join(_actives)}"
        )
    else:
        ux.echo(f"  ✓ Desired connector {connector!r} staged")
    if _batch_summary is None:
        if workspace:
            ux.echo(f"  ✓ Workspace root pinned to {workspace}")
        else:
            ux.echo("  ✓ Scope: global user config (no workspace pinned)")
        # Hook connector setup should describe mode in connector terms. The
        # first connector may still be represented through legacy global
        # fields on disk, but presenting that as guardrail.mode nudges users
        # toward unsafe global edits on multi-connector installs.
        ux.echo(f"  ✓ {connector} mode={desired_mode}")
    if connector == "cursor":
        # Cursor registers failClosed: true in both modes; while the gateway
        # is down its hook follows the outage mode (oss-outage-open).
        ux.echo(f"  ✓ cursor gateway outage={gc.effective_hook_fail_mode('cursor')} (failClosed=true)")
        ux.echo(
            "  ℹ Cursor runs all matching hooks and merges Enterprise > Team > Project > User; "
            "DefenseClaw cannot safely detect an actual higher-priority conflict, so none is inferred"
        )

    if restart:
        click.echo()
        click.echo("  Restarting gateway to wire connector runtime and telemetry...")
        try:
            forward_root = _selected_codex_setup_root() if connector == "codex" else None
            with _temporary_codex_setup_marker(forward_root) if connector == "codex" else nullcontext():
                _restart_services(
                    cfg.data_dir,
                    cfg.gateway.host,
                    cfg.gateway.port,
                    connector=connector,
                    connectors=_guarded_connectors(cfg, _actives),
                    wait_for_connector_ready=True,
                    notice_connectors=[connector],
                )
        except Exception as exc:  # noqa: BLE001 — readiness failure triggers transaction rollback.
            with _temporary_codex_setup_marker(None) if connector == "codex" else nullcontext():
                _rollback_failed_connector_application(app, setup_snapshot, exc)
        if connector == "hermes":
            ux.echo("  ✓ Hermes on-disk hook registration staged")
            if _hermes_hosts_idle():
                ux.echo("  ✓ No Hermes host is running, so the next one starts with the DefenseClaw hooks")
            else:
                ux.warn(
                    "Hermes callbacks are not live-verified: reload or restart every running "
                    "Hermes CLI, TUI, gateway, desktop, and service host before relying on registration changes."
                )
        else:
            ux.echo(f"  ✓ {_CONNECTOR_META[connector]['label']} connector setup complete")
            if connector == "copilot":
                _warn_leftover_copilot_managed_plugin_key()
    elif _batch_summary is None:
        if connector == "codex":
            _warn_codex_home_not_applied_without_restart(cfg)
        _echo_saved_without_restart()

    if not defer_audit:
        _log_setup_action(
            app,
            ACTION_SETUP_HOOK_CONNECTOR,
            f"connector={connector} mode={desired_mode} surface=hook",
            allow_offline=allow_offline_audit,
        )

    return True


def _echo_batch_setup_summary(
    applied: list[str], summary: dict[str, Any], *, restart: bool, data_dir: str | None = None,
) -> None:
    """One summary for a multi-connector setup run (GAP-1781)."""
    modes: dict[str, str] = summary.get("modes", {})
    click.echo()
    ux.echo(f"  ✓ Config saved to {config_path_for_data_dir(data_dir)}")
    ux.echo(f"  ✓ {len(applied)} connector(s) set up:")
    was: dict[str, str] = summary.get("was", {})
    for name in applied:
        suffix = f" (was {was[name]})" if name in was else ""
        click.echo(f"      - {name}: {modes.get(name, 'observe')}{suffix}")
    kept: list[str] = summary.get("kept") or []
    if kept:
        ux.echo(f"  ✓ Left as they were ({len(kept)}): {', '.join(kept)}")
    workspace = summary.get("workspace")
    if workspace:
        ux.echo(f"  ✓ Workspace root pinned to {workspace}")
    else:
        ux.echo("  ✓ Scope: global user config (no workspace pinned)")
    fail_open = summary.get("fail_open") or []
    if fail_open:
        ux.echo(
            f"  ⚠ While the gateway is not running, {', '.join(fail_open)} hooks let tool calls run "
            "with a warning (default policy). To block them: defenseclaw guardrail use-pack strict"
        )
    for name, hint in (summary.get("fail_open_saved") or {}).items():
        ux.echo(
            f"  ⚠ While the gateway is not running, {name} hooks let tool calls run with a warning "
            f"(your saved fail mode). To block them: {hint}"
        )
    if not restart:
        if "codex" in applied:
            ctx = click.get_current_context(silent=True)
            app = ctx.find_object(AppContext) if ctx is not None else None
            if app is not None and app.cfg is not None:
                _warn_codex_home_not_applied_without_restart(app.cfg)
        _echo_saved_without_restart(plural=True)


def _outage_sentence(outage_fail_mode: str) -> tuple[str, str]:
    """Two banner lines: what the hooks do while the gateway is down (rel-1-0-6 GAP-0011).

    "A failed hook can block" read as the outage behaviour, while the
    per-user default tier is fail open and status and doctor said so.
    """
    if outage_fail_mode == "closed":
        return "While the gateway is down, tool calls are", "blocked (hook fail mode closed)."
    if outage_fail_mode == "open":
        return "While the gateway is down, tool calls run", "with a warning (hook fail mode open)."
    return "While the gateway is down, the hook fail mode", "decides (defenseclaw guardrail status)."


def _setup_outage_fail_mode(cfg, connector: str, *, fail_mode: str | None, rule_pack: str | None) -> str:
    """The gateway-outage mode ``connector``'s hooks get from this setup run.

    Read before the run saves anything, so the flags of the run count: an
    explicit ``--fail-mode``, and a built-in ``--rule-pack`` whose tier
    decides while no fail mode is saved.
    """
    if fail_mode is not None:
        return "closed" if str(fail_mode).strip().lower() == "closed" else "open"
    gc = cfg.guardrail
    pack = (rule_pack or "").strip().lower()
    if (
        pack in {"strict", "default", "permissive"}
        and not saved_hook_fail_mode_scope(gc, connector)
        and not cfg.managed_outside_secure_client()
        and not gc.secure_client_hook_fail_modes()
    ):
        return "closed" if pack == "strict" else "open"
    return gc.effective_hook_outage_fail_mode(connector)


def _print_connector_observability_banner(
    connector: str,
    *,
    mode: str = "observe",
    native_export_expected: bool = False,
    outage_fail_mode: str = "",
) -> None:
    setup_slug = "claude-code" if connector == "claudecode" else connector
    label = _CONNECTOR_META[connector]["label"]
    outage_first, outage_second = _outage_sentence(outage_fail_mode)
    click.echo()
    ux.echo(f"  DefenseClaw — {label} {mode} setup")
    ux.echo("  ─────────────────────────────────────────────────────────")
    click.echo()
    if connector == "amp":
        click.echo("  This installs DefenseClaw as Amp's system TypeScript policy")
        click.echo("  plugin. No proxy is inserted in the LLM data path; Amp")
        if mode == "action":
            click.echo("  waits for synchronous tool.call allow, confirm, or reject")
            click.echo("  verdicts before the requested tool can execute.")
        else:
            click.echo(f"  observes policy findings. {outage_first}")
            click.echo(f"  {outage_second}")
    else:
        click.echo(f"  This wires {label} into DefenseClaw via the agent's")
        click.echo("  native hook bus. No proxy is inserted in the LLM data")
        if connector == "hermes" and mode == "action":
            click.echo("  path; valid synchronous pre_tool_call JSON can deny tools,")
            click.echo("  while pre_verify JSON can continue verification. A gateway")
            click.echo("  outage follows the hook fail mode; Hermes itself still runs")
            click.echo("  the call when a hook times out, and there is no ask.")
        elif connector == "antigravity" and mode == "action":
            click.echo("  path; only synchronous PreToolUse JSON can ask or deny.")
            click.echo("  Other lifecycle outputs are non-blocking, and nonzero")
            click.echo("  hook exit status is not an enforcement interface.")
        elif connector == "cursor" and mode == "action":
            click.echo("  path; supported pre-action events return Cursor's native deny")
            click.echo("  response with failClosed=true. Native human approval is not enabled.")
        elif mode == "action":
            click.echo("  path; supported actions flagged by policy are blocked")
            click.echo("  by the connector's native lifecycle verdict.")
        else:
            click.echo(f"  path; policy findings are observed. {outage_first}")
            click.echo(f"  {outage_second}")
    click.echo()
    click.echo("  Telemetry channels:")
    if connector == "amp":
        ux.echo("    • Plugin API — session/agent/tool lifecycle → /api/v1/amp/hook")
        ux.echo("    • Enforcement — synchronous tool.call execution gate + model-bound tool.result output gate")
        ux.echo(
            "    • Agent360 / Galileo — correlated session, turn, tool, outcome, "
            "decision, audit, log, metric, and trace views"
        )
    elif connector == "hermes":
        ux.echo("    • Hooks      — 23 classified v0.19 events → /api/v1/hermes/hook")
    elif connector == "antigravity":
        ux.echo("    • Hooks      — five bound lifecycle events → /api/v1/antigravity/hook")
        click.echo("                   only PreToolUse carries documented ask/deny output")
    else:
        ux.echo(f"    • Hooks      — tool calls, prompt-submit, agent stop → {_hook_api_path(connector)}")
    if native_export_expected and connector in {"codex", "claudecode"}:
        if connector == "codex":
            ux.echo("    • Native OTel — logs, metrics, and traces → scoped bearer + source header on /v1/<signal>")
        else:
            ux.echo("    • Native OTel — documented agent telemetry → /v1/logs, /v1/metrics, and/or /v1/traces")
    elif connector in {"codex", "claudecode"}:
        click.echo("    Restart agents and background servers after setup to discard older native telemetry settings.")
    if connector == "amp":
        ux.echo("    • Headless   — use `amp -x ... --plugin-ready-timeout 30` for complete lifecycle telemetry")
    click.echo()
    if mode == "observe":
        click.echo("  To later turn enforcement on:")
        click.echo(f"    defenseclaw setup {setup_slug} --mode action")
    else:
        click.echo("  To revert to observe-only:")
        click.echo(f"    defenseclaw setup {setup_slug} --mode observe")
    click.echo()
    _print_connector_mutation_notice(connector, native_export_expected=native_export_expected)
    click.echo()


def _hermes_hosts_idle() -> bool:
    """True when no Hermes host runs as this account (doctor's check).

    Hermes reads its hooks only at startup, so with no host running there is
    nothing to reload (GAP-1339). Unknown (Windows, ps failure) is not idle.
    """
    from defenseclaw.commands import cmd_doctor

    return cmd_doctor._hermes_host_running() is False


def _print_connector_next_steps(connector: str, *, os_name: str | None = None) -> None:
    """Print native commands for inspecting one connector's activity."""

    if os_name is None:
        os_name = os.name

    click.echo("  Next steps:")
    ux.echo(
        "    • Check the gateway has the connector: defenseclaw-gateway status "
        "(start it with defenseclaw-gateway start if it is stopped)"
    )
    ux.echo("    • Optionally launch the bundled local stack: defenseclaw setup local-observability up")
    if connector == "hermes" and not _hermes_hosts_idle():
        ux.echo(
            "    • Reload/restart every running Hermes CLI, TUI, gateway, desktop, and service host; "
            "DefenseClaw does not manage Hermes PortableGit terminal behavior"
        )
    if connector == "codex":
        from defenseclaw.commands.cmd_doctor import codex_telemetry_proxy_status

        proxy_status = codex_telemetry_proxy_status(os_name=os_name)
        if proxy_status is not None and proxy_status[0] == "warn":
            ux.echo(f"    • Keep Codex telemetry off your HTTP proxy: {proxy_status[2]}")
    if os_name == "nt":
        ux.echo("    • Watch decisions live: defenseclaw tui")
        ux.echo(f"    • Recent alerts for this connector: defenseclaw alerts --limit 25 --connector {connector}")
        return

    ux.echo("    • Watch decisions live: defenseclaw tui  (Logs and Alerts read canonical SQLite history)")
    ux.echo(f"    • Recent alerts for this connector: defenseclaw alerts --limit 25 --connector {connector}")


def _print_observability_summary(
    connector: str,
    cfg=None,
    *,
    mode: str = "observe",
    os_name: str | None = None,
) -> None:
    """One-screen summary surfaced after a successful alias run."""
    label = _CONNECTOR_META[connector]["label"]
    setup_slug = "claude-code" if connector == "claudecode" else connector
    if connector == "amp":
        enforcement_label = (
            "enabled (synchronous policy plugin)"
            if mode == "action"
            else "disabled (observe-only)"
        )
    elif connector == "hermes":
        enforcement_label = (
            "pre_tool deny; pre_verify continue; failures follow the fail mode; no ask"
            if mode == "action"
            else "disabled (observe-only)"
        )
    elif connector == "cursor":
        enforcement_label = (
            "enabled (user-hook native deny; failClosed=true; no native ask)"
            if mode == "action"
            else "disabled (observe-only; failClosed=true: a gateway outage follows the hook fail mode)"
        )
    else:
        enforcement_label = "enabled (hook-driven)" if mode == "action" else "disabled (observe-only)"

    # Multi-connector awareness: a singular legacy mirror row + a global
    # "setup guardrail --disable" revert line both read as if this one
    # connector IS the whole install. When more than one connector is
    # configured, show the full roster (all connectors are peers) and point
    # revert / mode guidance at the per-connector commands. Single-connector
    # output still uses connector-specific wording rather than exposing
    # claw.mode.
    actives: list[str] = []
    if cfg is not None and hasattr(cfg, "active_connectors"):
        try:
            actives = list(cfg.active_connectors())
        except Exception:  # noqa: BLE001 — fall back to single-connector view.
            actives = []
    multi = len(actives) > 1
    # Peers the restarted gateway refused stay configured but are not guarded
    # now; the summary must not list them as connectors in force (GAP-2013).
    refused = _runtime_skipped_setup_peers()
    unguarded = [c for c in actives if c in refused and c != connector] if multi else []
    guarded = [c for c in actives if c not in unguarded]

    click.echo()
    click.echo("  Summary")
    ux.echo("  ───────")
    if multi:
        mode_row = ("connectors", ", ".join(guarded))
    else:
        mode_row = ("active connector", connector)
    rows = [
        ("connector", f"{label} ({connector})"),
        mode_row,
        (
            "scope",
            (
                f"workspace ({getattr(getattr(cfg, 'claw', None), 'workspace_dir', '')})"
                if cfg and getattr(getattr(cfg, "claw", None), "workspace_dir", "")
                else "global user config"
            ),
        ),
        ("guardrail.enabled", "true"),
        (f"{connector} mode", mode),
        ("enforcement", enforcement_label),
        ("ai_discovery", f"enabled ({cfg.ai_discovery.mode})" if cfg else "enabled"),
    ]
    if unguarded:
        rows.insert(2, ("not guarded now", f"{', '.join(unguarded)} (configured; the gateway did not activate it)"))
    if connector == "hermes":
        rows.extend(
            [
                (
                    "hook failure posture",
                    "fail mode applies; Hermes hook timeouts still run the call",
                ),
                ("native ask/approve", "unsupported"),
                ("native OTel", "unsupported; hook-derived audit only"),
                (
                    "running Hermes hosts",
                    "none; the next one starts with the DefenseClaw hooks"
                    if _hermes_hosts_idle()
                    else "unverified; reload/restart required",
                ),
                ("validation evidence", "not recorded; live=false"),
            ]
        )
    elif connector == "cursor":
        rows.extend(
            [
                ("native human approval", "unsupported"),
                ("priority conflict check", "unavailable; none inferred"),
                ("validation evidence", "not recorded; live=false"),
            ]
        )
    for k, v in rows:
        click.echo(f"    {k + ':':<22s} {v}")
    click.echo()
    print_redaction_status_hint(cfg)
    click.echo()
    _print_connector_next_steps(connector, os_name=os_name)
    if multi:
        ux.echo(f"    • Change this connector's mode: defenseclaw setup {setup_slug} --mode observe|action")
    click.echo()
    if multi:
        if unguarded:
            click.echo(
                f"  This install now has {len(actives)} connectors configured; "
                f"{len(guarded)} guarded now: {', '.join(guarded)}."
            )
            click.echo(f"  Not guarded now: {', '.join(unguarded)}.")
            retry = _retryable_setup_peers(set(unguarded))
            if retry:
                fixes = "; ".join(
                    f"defenseclaw setup {'claude-code' if c == 'claudecode' else c}" for c in retry
                )
                click.echo(f"  To guard {', '.join(retry)} again, run: {fixes}")
            retired = sorted(c for c in unguarded if removed_connectors.is_removed(c))
            if retired:
                click.echo(
                    f"  Removed in 1.0.4: {', '.join(retired)}. "
                    "Run defenseclaw doctor for the manual cleanup steps."
                )
        else:
            click.echo(f"  This install now has {len(actives)} connectors: {', '.join(actives)}.")
        click.echo("  To revert just this connector (the others keep running):")
        click.echo(f"    defenseclaw setup remove {setup_slug}")
        click.echo("  Or keep it configured but stop enforcing it:")
        click.echo(f"    defenseclaw guardrail disable --connector {connector}")
    else:
        click.echo("  To disable the DefenseClaw integration:")
        click.echo("    defenseclaw guardrail disable --yes")
    click.echo()


def _local_observability_already_up(data_dir: str) -> bool:
    """Best-effort check: are the bundled stack containers already running?

    We probe the Grafana port — the cheapest signal that ``setup
    local-observability up`` has run successfully. False positives are
    benign (we'll just call ``up`` again, which is idempotent), but we
    err on "skip the auto-up" when uncertain so we don't shadow a
    pre-existing operator-managed stack.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            return s.connect_ex(("127.0.0.1", 3000)) == 0
    except OSError:
        return False


def _maybe_bring_up_local_stack(app: AppContext, *, auto: bool) -> None:
    """Optionally bootstrap the bundled local OTel stack.

    Honours ``--with-local-stack`` (auto=True) by invoking the existing
    ``local_observability up`` Click command in-process. We never run
    it in non-interactive mode without an explicit flag — Docker
    starts are heavyweight, can fail noisily, and we don't want a
    quick ``setup codex --non-interactive`` to hang for 30s in CI.
    """
    if not auto:
        return

    if _local_observability_already_up(app.cfg.data_dir):
        ux.echo("  ✓ Local observability stack already reachable on :3000 (skipping `up`)")
        return

    try:
        from defenseclaw.commands.cmd_setup_local_observability import (
            up_cmd,
        )
    except ImportError as exc:
        ux.echo(
            f"  ⚠ Could not load local-observability bridge: {exc}",
            err=True,
        )
        return

    click.echo()
    click.echo("  Bringing up bundled local observability stack...")
    ctx = click.get_current_context()
    try:
        ctx.invoke(
            up_cmd,
            timeout=180,
            no_wait=False,
            no_config=False,
            endpoint=None,
            signals="traces,metrics,logs",
            service_name="defenseclaw",
        )
    except SystemExit:
        # ``up_cmd`` raises SystemExit(1) on Docker preflight failure.
        # Don't propagate — observability mode is still useful without
        # the local stack (operators can target a remote SIEM via
        # ``defenseclaw setup observability add ...``). Just warn.
        ux.echo(
            "  ⚠ Local stack failed to start; continuing without it. "
            "Re-run `defenseclaw setup local-observability up` after "
            "fixing Docker.",
            err=True,
        )


def _is_interactive() -> bool:
    """True when both stdin and stdout are TTYs.

    The interactive setup prompts (SU-06 mode, SU-07 judge, SU-08 trusted
    prefix, SU-11 picker) gate on this so a piped / non-interactive invocation
    — including the whole CLI test suite — never blocks on stdin and stays
    byte-for-byte unchanged. ``--yes`` is a separate, explicit opt-out checked
    alongside this.
    """
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (ValueError, OSError):  # pragma: no cover - closed std streams
        return False


def _prompt_connector_mode(connector: str, *, default_mode: str) -> str:
    """SU-06: interactive observe/action prompt for a hook connector.

    Returns the chosen mode. *default_mode* (from ``--mode``, normally
    ``observe``) seeds the default so passing ``--mode action`` pre-selects
    action while still letting the operator confirm or change it.
    """
    ux.section(f"Enforcement mode for {_CONNECTOR_META[connector]['label']}")
    ux.echo(
        "    " + ux.bold("[1] observe") + " — scan and report findings, never block " + ux.dim("(recommended to start)")
    )
    ux.echo(
        "    "
        + ux.bold("[2] action ")
        + " — scan and block/confirm when policy requires "
        + ux.dim("(PreToolUse deny)")
    )
    mode_default = "2" if default_mode == "action" else "1"
    choice = click.prompt(
        "  Select mode",
        type=click.Choice(["1", "2"]),
        default=mode_default,
    )
    return "action" if choice == "2" else "observe"


def _prompt_enable_judge(connector: str, gc) -> bool:
    """SU-07: interactive setup-time LLM judge prompt.

    Returns True when the operator opts in. Default reflects whether the judge
    already covers this connector (so re-running setup with Enter preserves
    state). The full judge LLM config stays the job of ``setup guardrail`` /
    ``setup llm``; this only offers setup-time enablement.
    """
    gate = list(gc.judge.hook_connectors or [])
    already = bool(gc.judge.enabled) and (gate == ["*"] or connector in gate)
    ux.section("Optional LLM judge")
    ux.subhead(f"Rule/regex scanning is already enabled for {_CONNECTOR_META[connector]['label']}.")
    ux.subhead("The judge adds semantic injection/PII/exfil detection on top of those rules.")
    ux.subhead("Judged hook calls add latency (up to the hook timeout) and LLM cost.")
    ux.subhead("These LLM settings are shared by all connectors with judge enabled.")
    ux.subhead(
        "This only enables judge scanning; configure provider/model/key with "
        "`defenseclaw setup guardrail` or `defenseclaw setup llm`."
    )
    return click.confirm(
        "  Add LLM judge on top of rule scanning?",
        default=already,
    )


def _hermes_profile_options(connector: str):
    """Add Hermes's --profile / --no-profiles to its setup alias only."""

    def decorate(func):
        if connector != "hermes":
            return func
        func = click.option(
            "--no-profiles",
            "no_hermes_profiles",
            is_flag=True,
            default=False,
            help="Guard only the default Hermes profile (clears connectors.hermes.profiles).",
        )(func)
        return click.option(
            "--profile",
            "hermes_profiles",
            multiple=True,
            metavar="NAME[=MODE]",
            help=(
                "Preview. Also guard the Hermes named profile NAME (repeat for each; "
                "replaces the saved selection). MODE is observe or action; omit it to "
                "use the Hermes mode. Every named profile Hermes can run must be "
                "selected. Linux and macOS, Hermes 0.21.3 (2026.9.14) or later."
            ),
        )(func)

    return decorate


def _hermes_profile_config_file(app: AppContext) -> str:
    """The config.yaml setup writes connectors.hermes.profiles to."""
    from defenseclaw.config import config_path_for_data_dir

    return str(config_path_for_data_dir(getattr(app.cfg, "data_dir", None)))


def _resolve_hermes_profile_selection(
    profiles: tuple[str, ...], no_profiles: bool, config_file: str | None = None
) -> dict[str, str]:
    """The Hermes profile selection a setup run applies: --profile, none
    with --no-profiles, else the saved connectors.hermes.profiles."""
    if profiles and no_profiles:
        raise click.ClickException("use either --profile or --no-profiles; no changes made")
    if no_profiles:
        return {}
    if not profiles:
        return connector_paths.hermes_selected_profiles(config_file)
    selection: dict[str, str] = {}
    for item in profiles:
        name, _, mode = str(item).strip().partition("=")
        name, mode = name.strip(), mode.strip().lower()
        if not connector_paths.hermes_profile_id(name):
            raise click.ClickException(
                f"--profile {item!r}: {name!r} is not a Hermes profile id (lowercase letters, "
                "digits, - and _; default is the main profile and is always guarded); no changes made"
            )
        if mode not in ("", "observe", "action"):
            raise click.ClickException(f"--profile {item!r}: mode must be observe or action; no changes made")
        if name in selection:
            raise click.ClickException(f"--profile {name!r} is given twice; no changes made")
        selection[name] = mode
    if len(selection) > connector_paths.HERMES_PROFILE_MAX:
        raise click.ClickException(
            f"at most {connector_paths.HERMES_PROFILE_MAX} Hermes profiles can be selected; no changes made"
        )
    return selection


def _save_hermes_profile_selection(app: AppContext, selection: dict[str, str]) -> None:
    """Write connectors.hermes.profiles when the selection changed."""
    from defenseclaw import config_writer

    target = _hermes_profile_config_file(app)
    if connector_paths.hermes_selected_profiles(target) == selection:
        return
    if selection:
        change = config_writer.Change(
            "connectors.hermes.profiles",
            {name: ({"mode": mode} if mode else {}) for name, mode in sorted(selection.items())},
        )
    else:
        change = config_writer.Change("connectors.hermes", unset=True)
    try:
        config_writer.apply(
            [change],
            config_writer.current_actor(config_writer.ACTOR_PREFIX_CLI),
            "defenseclaw setup hermes --profile",
            path=target,
        )
    except config_writer.ConfigWriteError as exc:
        raise click.ClickException(f"save the Hermes profile selection: {exc}") from exc


def _setup_observability_alias(
    app: AppContext,
    *,
    connector: str,
    yes: bool,
    restart: bool,
    with_local_stack: bool,
    mode: str | None = None,
    workspace_dir: str | None = None,
    replace: bool = False,
    rule_pack: str | None = None,
    block_message: str | None = None,
    fail_mode: str | None = None,
    human_approval: bool | None = None,
    hilt_min_severity: str | None = None,
    enable_judge: bool | None = None,
    judge_hook_connectors: str | None = None,
    hermes_profiles: tuple[str, ...] = (),
    no_hermes_profiles: bool = False,
) -> None:
    """Shared body for hook-based connector setup aliases.

    Splitting this out (rather than calling each Click command from
    the other) keeps the wiring linear: each Click command parses its
    own flags, then defers to this helper for the actual work.

    *mode* ``None`` keeps an already configured connector's mode and
    starts a new one in ``observe`` (the safe one-line setup the alias
    was designed for). Pass ``action`` to provision hook-driven
    enforcement: the connector's pre-tool hook returns a deny
    verdict on policy hits and the agent blocks inside its own
    permission flow. The LLM
    data path is direct-to-upstream in either mode.
    """
    if connector not in _HOOK_ENFORCED_CONNECTORS:
        raise click.ClickException(f"unsupported connector for hook alias: {connector!r}")
    _ensure_connector_available(connector)
    if connector == "opencode":
        _refuse_opencode_v1_before_questions(app)
    if connector == "hermes":
        selection = _resolve_hermes_profile_selection(
            hermes_profiles, no_hermes_profiles, _hermes_profile_config_file(app)
        )
        if selection and str(getattr(app.cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise":
            raise click.ClickException(
                "Hermes named profiles are not supported on managed installs yet; no changes made"
            )
        if selection:
            unsupported = connector_paths.hermes_profile_unsupported_reason(selected=list(selection))
        else:
            unsupported = connector_paths.hermes_profile_unsupported_reason()
        if unsupported:
            raise click.ClickException(f"{unsupported}; no changes made")
        # The gateway's Hermes setup reads the selection from config.yaml
        # (connectors.hermes.profiles) and registers the hooks in each
        # selected profile; it refuses an older Hermes or a managed install.
        _save_hermes_profile_selection(app, selection)
        if selection:
            click.echo(
                "  Hermes profiles (Preview): default, "
                + ", ".join(f"{name} ({mode or 'hermes mode'})" for name, mode in sorted(selection.items()))
                + ". Restart the Hermes gateway and every Hermes session so each profile loads the hooks."
            )

    # Antigravity documents global customization at
    # ~/.gemini/config/hooks.json and workspace customization at
    # <workspace>/.agents/hooks.json. The host discovers both, so Setup owns
    # only the global file and rejects --workspace to avoid duplicate
    # DefenseClaw registrations.
    if connector == "antigravity" and (workspace_dir or "").strip():
        raise click.ClickException(
            "antigravity setup does not support --workspace: Antigravity "
            "discovers both ~/.gemini/config/hooks.json and "
            "<workspace>/.agents/hooks.json, so DefenseClaw owns only the "
            "global file to avoid duplicate registrations. "
            "Re-run without --workspace."
        )

    # claw.workspace_dir is one value for the whole install. Pinning it from
    # one connector's setup re-scopes every configured peer too, and hooks
    # that move into the workspace (Copilot's, for example) stop guarding
    # other folders (MAC-U3-08). Refuse instead of doing that silently.
    requested_workspace = _resolve_connector_workspace(workspace_dir)
    if (
        requested_workspace
        and not replace
        and requested_workspace != _resolve_connector_workspace(getattr(app.cfg.claw, "workspace_dir", ""))
    ):
        peers = [
            name
            for name in _configured_connector_set(app.cfg.guardrail)
            if name != connector and name in _HOOK_ENFORCED_CONNECTORS
        ]
        if peers:
            setup_slug = "claude-code" if connector == "claudecode" else connector
            raise click.ClickException(
                _workspace_peer_move_refusal(
                    setup_slug,
                    peers,
                    requested_workspace,
                    _setup_workspace_for_check(app.cfg, None) or "",
                )
            )

    # GAP-2426: a guarded proxy connector (OpenClaw/ZeptoClaw) cannot run next
    # to hook connectors, so setting this one up removes its plugin and leaves
    # that agent unguarded. Mirror the reverse refusal (GAP-1178): no changes
    # without an explicit --replace.
    proxy_active = _guarded_proxy_connector(app.cfg.guardrail)
    if proxy_active and not replace:
        _refuse_hook_setup_over_proxy_connector(connector, proxy_active)

    mode_from_flag = mode is not None
    if mode is None:
        # Doctor's repair advice is `setup <connector> --yes`: leaving
        # --mode out must not turn an action install into observe.
        gc = app.cfg.guardrail
        mode = gc.effective_mode(connector) if connector in _configured_connector_set(gc) else "observe"
    normalized_mode = "action" if (mode or "").strip().lower() == "action" else "observe"
    interactive = not yes and _is_interactive()

    # SU-06: interactive observe/action prompt. Asked before the banner so the
    # banner + the "configure now?" confirm reflect the chosen mode. Only runs
    # on a real TTY without --yes and without --mode (GAP-1097: the flag
    # already answered it); a piped run keeps the flag default. The prompt is
    # per-connector-meaningful here (this alias configures exactly one
    # connector), unlike the global `setup guardrail` wizard which skips it on
    # multi-connector installs.
    if interactive and not mode_from_flag:
        normalized_mode = _prompt_connector_mode(connector, default_mode=normalized_mode)

    _print_connector_observability_banner(
        connector,
        mode=normalized_mode,
        native_export_expected=str(getattr(app.cfg, "deployment_mode", "")).strip().lower() == "managed_enterprise",
        outage_fail_mode=_setup_outage_fail_mode(app.cfg, connector, fail_mode=fail_mode, rule_pack=rule_pack),
    )
    # WU7: resolve add-vs-replace. Only HOOK-ENFORCED peers count as valid
    # multi-connector neighbors (D4=A) — proxy-backed connectors
    # (openclaw/zeptoclaw) bind the proxy and cannot coexist, so an existing
    # proxy connector is treated as "no additive peer" and this stays the
    # legacy confirm-then-replace flow byte-for-byte. When another HOOK
    # connector is configured this becomes the multi-connector decision point.
    gc = app.cfg.guardrail
    configured_now = _configured_connector_set(gc)
    existing_others = [c for c in configured_now if c != connector and c in _HOOK_ENFORCED_CONNECTORS]
    already_configured = connector in {normalize_connector(c) for c in configured_now}
    label = _CONNECTOR_META[connector]["label"]
    if already_configured and not (replace and existing_others):
        # GAP-1231: re-running setup for a configured connector re-applies its
        # hooks (a repair); it is not a new connector, so never offer
        # Add/Replace as if it were.
        if not yes and not click.confirm(
            f"  {label} is already configured; re-apply its hooks (mode={normalized_mode})?",
            default=True,
        ):
            ux.echo("  Aborted — no changes made.")
            return
        write_mode = "add" if _existing_connector_override(gc, connector) is not None else "replace"
    elif proxy_active:
        # --replace over a guarded proxy connector: confirm the switch. Name
        # what is removed in every mode, not only in the prompt (GAP-2418).
        proxy_label = _CONNECTOR_META.get(proxy_active, {}).get("label", proxy_active)
        click.echo(f"  --replace removes {proxy_label}: DefenseClaw stops guarding it.")
        if not yes and not click.confirm(
            f"  Replace {proxy_label} with {label}? {proxy_label} stops being guarded by DefenseClaw.",
            default=False,
        ):
            ux.echo("  Aborted — no changes made.")
            return
        write_mode = "replace"
    elif not existing_others:
        if not yes:
            verb = "enforcement" if normalized_mode == "action" else "observability"
            if not click.confirm(
                f"  Configure DefenseClaw for {label} {verb} now?",
                default=True,
            ):
                ux.echo("  Aborted — no changes made.")
                return
        # Preserve an existing per-connector override block on re-run;
        # otherwise pin as the sole connector.
        if getattr(gc, "connectors", None) and connector in gc.connectors:
            write_mode = "add"
        else:
            write_mode = "replace"
    elif replace:
        # --replace with other connectors configured: confirm the
        # destructive switch unless running non-interactively.
        if not yes and not click.confirm(
            f"  Replace {', '.join(existing_others)} with {connector}? This removes the other connector(s).",
            default=False,
        ):
            ux.echo("  Aborted — no changes made.")
            return
        write_mode = "replace"
    elif yes:
        # WU7 D3=A: the non-interactive default is ADD (backward-incompatible
        # — previously --yes overwrote). Use --replace to overwrite.
        write_mode = "add"
    else:
        write_mode = _prompt_add_replace_cancel(connector, existing_others)
        if write_mode is None:
            ux.echo("  Aborted — no changes made.")
            return

    # SU-07: judge-enable prompt. Asked after the operator commits to
    # proceeding (write_mode resolved, not cancelled). Only when the operator
    # didn't already decide via --enable-judge/--no-enable-judge. On yes,
    # _apply_hook_connector_setup flips the judge on for this connector and
    # bumps the strategy off regex_only.
    if interactive and normalized_mode == "action" and enable_judge is None and _prompt_enable_judge(connector, gc):
        enable_judge = True

    trusted_prompt_cache: dict[str, bool] | None = {} if interactive else None
    ok = _apply_hook_connector_setup(
        app,
        connector=connector,
        mode=normalized_mode,
        restart=restart,
        allow_offline_audit=not restart,
        workspace_dir=workspace_dir,
        write_mode=write_mode,
        rule_pack=rule_pack,
        block_message=block_message,
        fail_mode=fail_mode,
        hilt=human_approval,
        hilt_min_severity=hilt_min_severity,
        enable_judge=enable_judge,
        judge_hook_connectors=judge_hook_connectors,
        allow_trusted_path_prompt=interactive,
        trusted_prompt_cache=trusted_prompt_cache,
    )
    if not ok:
        raise click.ClickException(
            f"failed to configure {connector} (mode={normalized_mode}); resolve the error above, then rerun: "
            f"defenseclaw setup {connector} --yes --mode {normalized_mode}"
        )
    normalized_mode = app.cfg.guardrail.effective_mode(connector)

    if interactive:
        _prune_judge_gate_to_action_scope(app.cfg.guardrail, [connector])

    if interactive and enable_judge and normalized_mode == "action":
        configure_model = click.confirm(
            "  Configure LLM judge provider/model/API settings now?",
            default=_judge_llm_needs_configuration(app),
        )
        if configure_model:
            _prompt_judge_model_config(app, app.cfg.guardrail)
            try:
                app.cfg.save()
                ux.echo(f"  ✓ Judge LLM config saved to {config_path_for_data_dir(app.cfg.data_dir)}")
            except OSError as exc:
                raise click.ClickException(f"failed to save judge LLM config: {exc}") from exc

    if not restart:
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True

    _maybe_bring_up_local_stack(app, auto=with_local_stack)
    _print_observability_summary(connector, app.cfg, mode=normalized_mode)


def _run_setup_picker(app: AppContext) -> list[str]:
    """SU-11: interactive multi-connector picker for bare ``setup``.

    Lists every supported hook connector with detected/configured tags,
    pre-selects the already-active set (or detected applications on a fresh
    install), and returns the operator's chosen active set (batch mode/judge
    pickers happen later in
    ``_dispatch_bare_setup``). Returns an empty list when the operator selects
    nothing. Only called on an interactive TTY (the caller falls back to help
    on a non-interactive stream).
    """
    candidates = platform_support.supported_connectors(sorted(_HOOK_ENFORCED_CONNECTORS))
    detected = {c for c in _detect_installed_connectors() if c in _HOOK_ENFORCED_CONNECTORS}
    configured = {c for c in _configured_connector_set(app.cfg.guardrail) if c in _HOOK_ENFORCED_CONNECTORS}
    # Once a connector set exists, it is the source of truth for defaults:
    # discovering another installed application must not silently activate it.
    # First-time setup still preselects detected applications for convenience.
    preselect = configured if configured else detected

    display_by_connector: dict[str, str] = {}
    for c in candidates:
        tags = []
        if c in detected:
            tags.append("detected")
        if c in configured:
            tags.append("configured")
        suffix = f"  {ux.dim('(' + ', '.join(tags) + ')')}" if tags else ""
        display_by_connector[c] = f"{_connector_presentation_label(c)}{suffix}"
    connector_by_display = {label: c for c, label in display_by_connector.items()}

    ux.section("Select active connectors")
    if configured:
        ux.subhead("Active connectors are pre-selected. Detected inactive connectors remain unchecked.")
    else:
        ux.subhead("No connectors are active yet. Detected connectors are pre-selected for initial setup.")
    ux.subhead("Unchecked connectors will not remain active after this setup run.")
    selected = _prompt_checkbox_selection(
        [display_by_connector[c] for c in candidates],
        default_selected=[display_by_connector[c] for c in candidates if c in preselect],
        title="Use Space to choose active connectors.",
        empty_ok=True,
    )
    return [connector_by_display[label] for label in selected]


def _connector_display_options(connectors: list[str]) -> tuple[list[str], dict[str, str], dict[str, str]]:
    """Return checkbox labels plus connector/display lookup maps."""
    display_by_connector = {c: _connector_presentation_label(c) for c in connectors}
    connector_by_display = {label: c for c, label in display_by_connector.items()}
    return [display_by_connector[c] for c in connectors], display_by_connector, connector_by_display


def _prompt_batch_connector_modes(connectors: list[str], gc, *, default_mode: str | None) -> dict[str, str]:
    """Ask once which selected connectors should use action mode."""
    options, display_by_connector, connector_by_display = _connector_display_options(connectors)
    default_action = [
        display_by_connector[c]
        for c in connectors
        if (
            (default_mode or "").strip().lower() == "action"
            or (hasattr(gc, "effective_mode") and gc.effective_mode(c) == "action")
        )
    ]
    ux.section("Action enforcement")
    ux.subhead("Rule/regex scanning applies to every selected connector.")
    ux.subhead("Checked connectors run in action mode and can block.")
    ux.subhead("Unchecked connectors stay in observe mode and only report findings.")
    selected = _prompt_checkbox_selection(
        options,
        default_selected=default_action,
        title="Select connector(s) for action enforcement.",
        empty_ok=True,
    )
    action_connectors = {connector_by_display[label] for label in selected}
    return {c: ("action" if c in action_connectors else "observe") for c in connectors}


def _write_per_connector_modes(gc, connector_modes: dict[str, str]) -> bool:
    """Persist per-connector observe/action choices and report whether any changed."""
    if not connector_modes:
        return False
    if not getattr(gc, "connectors", None):
        gc.connectors = {}

    changed = False
    for connector, mode in connector_modes.items():
        current = (
            gc.effective_mode(connector) if hasattr(gc, "effective_mode") else (getattr(gc, "mode", "") or "observe")
        )
        normalized = "action" if str(mode).strip().lower() == "action" else "observe"
        if connector not in gc.connectors:
            gc.connectors[connector] = PerConnectorGuardrailConfig()
        gc.connectors[connector].mode = normalized
        changed = changed or normalized != current
    return changed


def _existing_connector_override(gc, connector: str):
    """Return an existing per-connector override matching *connector*, if any."""
    wanted = normalize_connector(connector)
    for key, pc in (getattr(gc, "connectors", None) or {}).items():
        try:
            normalized_key = normalize_connector(str(key))
        except Exception:  # noqa: BLE001 - defensive for hand-written configs.
            normalized_key = str(key).strip().lower()
        if normalized_key == wanted:
            return pc
    return None


def _reconcile_batch_active_connectors(cfg, connectors: list[str]) -> list[str]:
    """Make bare setup's active connector map exactly match the selected set."""
    selected: list[str] = []
    for raw in connectors:
        name = normalize_connector(raw)
        if name not in selected:
            selected.append(name)
    if not selected:
        return []

    gc = cfg.guardrail
    before = {normalize_connector(str(c)) for c in (getattr(gc, "connectors", None) or {}) if str(c).strip()}
    if not before:
        current = (getattr(gc, "connector", "") or getattr(cfg.claw, "mode", "") or "").strip()
        if current:
            before.add(normalize_connector(current))

    gc.connectors = {
        name: (_existing_connector_override(gc, name) or PerConnectorGuardrailConfig()) for name in selected
    }
    primary = sorted(selected)[0]
    gc.connector = primary
    cfg.claw.mode = primary

    gate = list(gc.judge.hook_connectors or [])
    if gate != ["*"]:
        selected_set = set(selected)
        gc.judge.hook_connectors = [
            normalize_connector(c) for c in gate if c and normalize_connector(c) in selected_set
        ]

    removed = sorted(before - set(selected))
    if removed:
        click.echo(
            "  "
            + ux.dim(
                "This setup sets the exact connector list, so it removes: "
                + ", ".join(removed)
                + ". To add a connector and keep the others, run: defenseclaw setup <connector>"
            )
        )
    return removed


def _batch_replace_hint(removed: object, added: list[tuple[str, str]]) -> str:
    """Explain a failed exact-roster batch and give the add-one command (GAP-2615)."""
    names = [n for n in removed if isinstance(n, str) and n] if isinstance(removed, list | tuple) else []
    if not names or not added:
        return ""
    commands = " and ".join(f"`defenseclaw setup {c} --mode {m} --yes`" for c, m in added)
    added_names = ", ".join(c for c, _ in added)
    return (
        "This setup sets the exact connector list, so it also tried to remove "
        + ", ".join(names)
        + f". To add {added_names} and keep the others, run {commands} instead "
        "(or check every connector to keep in the picker)."
    )


def _strategy_uses_judge(strategy: str) -> bool:
    return (strategy or "").strip().lower() in {"regex_judge", "judge_first"}


def _default_hook_judge_completion_strategy(gc) -> None:
    """Default opted-in hook connectors to judge-capable tool-output scans."""
    current = (getattr(gc, "detection_strategy_completion", "") or "").strip().lower()
    if current in ("", "regex_only"):
        gc.detection_strategy_completion = "regex_judge"


def _prompt_batch_scan_strategy(gc) -> str:
    """Ask once how hook calls should be scanned for a batch setup."""
    ux.section("Scan strategy")
    ux.subhead("Choose the detection strategy for all configured hook connectors.")
    ux.subhead("Judge strategies use your configured LLM judge; this setup can ask for model settings next.")
    ux.subhead(
        "You can also configure provider/model/key later with `defenseclaw setup guardrail` or `defenseclaw setup llm`."
    )
    ux.echo("    " + ux.bold("[1] regex only") + "   — rules and regex scanning, no LLM judge calls")
    ux.echo("    " + ux.bold("[2] regex + judge") + " — rules first, then LLM judge review")
    ux.echo("    " + ux.bold("[3] judge first") + "  — LLM judge first, with regex fallback")
    current = (getattr(gc, "detection_strategy", "") or "regex_only").strip().lower()
    default = {"regex_only": "1", "regex_judge": "2", "judge_first": "3"}.get(current, "1")
    choice = click.prompt(
        "  Select scan strategy",
        type=click.Choice(["1", "2", "3"]),
        default=default,
    )
    return {"1": "regex_only", "2": "regex_judge", "3": "judge_first"}[choice]


def _set_hook_judge_coverage_all(gc) -> None:
    gc.judge.hook_connectors = ["*"]
    click.echo("  " + ux.dim("Hook judge coverage: all configured hook connectors"))


def _default_batch_judge_labels(
    connectors: list[str],
    gc,
    display_by_connector: dict[str, str],
) -> list[str]:
    gate = list(getattr(gc.judge, "hook_connectors", []) or [])
    if not bool(getattr(gc.judge, "enabled", False)):
        # GAP-1933: `guardrail judge add X` lists X while the judge is off
        # and points here to turn it on; keep X checked. The "*" default
        # still means nothing is preselected for a judge that is off.
        gate = [c for c in gate if c != "*"]
    if gate == ["*"]:
        selected = set(connectors)
    else:
        selected = {c for c in connectors if c in gate}
    return [display_by_connector[c] for c in connectors if c in selected]


def _merge_batch_judge_selection(
    gc,
    connectors: list[str],
    selected_connectors: set[str],
    *,
    preserve_outside_targets: bool = False,
) -> list[str]:
    """Apply a judge checkbox selection without exposing strategy jargon."""
    targets = {normalize_connector(c) for c in connectors if c}
    selected = {normalize_connector(c) for c in selected_connectors if c}
    if preserve_outside_targets:
        current_gate = [
            normalize_connector(str(c)) for c in (getattr(gc.judge, "hook_connectors", []) or []) if str(c).strip()
        ]
        if "*" in current_gate:
            removed_targets = targets - selected
            if removed_targets:
                configured_hook_connectors = {
                    normalize_connector(c)
                    for c in _configured_connector_set(gc)
                    if normalize_connector(c) in _HOOK_ENFORCED_CONNECTORS
                }
                new_gate = sorted(configured_hook_connectors - removed_targets)
            else:
                new_gate = ["*"]
        else:
            preserved = {c for c in current_gate if c not in targets}
            new_gate = sorted(preserved | {c for c in selected if c in targets})
    else:
        # Bare setup is scoped to the connectors selected at the top of the flow.
        # Do not carry previously configured, unselected connectors into the judge
        # gate; otherwise the checkbox summary can name connectors the operator
        # deliberately left out of this setup run.
        new_gate = sorted(c for c in selected if c in targets)
    gc.judge.hook_connectors = new_gate
    if new_gate:
        gc.judge.enabled = True
        if not gc.detection_strategy or gc.detection_strategy == "regex_only":
            gc.detection_strategy = "regex_judge"
        _default_hook_judge_completion_strategy(gc)
        _apply_judge_runtime_defaults(gc)
        click.echo("  " + ux.dim(f"Hook judge connectors: {', '.join(new_gate)}"))
    else:
        gc.judge.enabled = False
        gc.detection_strategy = "regex_only"
        gc.detection_strategy_completion = "regex_only"
        click.echo("  " + ux.dim("LLM judge: off (rule/regex scanning only)"))
    return new_gate


def _prune_judge_gate_to_action_scope(gc, connectors: list[str]) -> list[str]:
    """Remove observe-mode connectors in this interactive setup scope from judge."""
    targets = {normalize_connector(c) for c in connectors if c and normalize_connector(c) in _HOOK_ENFORCED_CONNECTORS}
    if not targets:
        return list(getattr(gc.judge, "hook_connectors", []) or [])

    def _is_action(c: str) -> bool:
        return (gc.effective_mode(c) if hasattr(gc, "effective_mode") else getattr(gc, "mode", "observe")) == "action"

    action_targets = {c for c in targets if _is_action(c)}
    current_gate = [
        normalize_connector(str(c)) for c in (getattr(gc.judge, "hook_connectors", []) or []) if str(c).strip()
    ]
    if not current_gate:
        return []

    if current_gate == ["*"]:
        # Nothing in this setup scope needs removing. Keep the wildcard rather
        # than needlessly narrowing "all" to today's configured connector
        # list, which would stop future action-mode connectors inheriting it.
        if action_targets == targets:
            return current_gate
        configured_hook_connectors = {
            normalize_connector(c)
            for c in _configured_connector_set(gc)
            if normalize_connector(c) in _HOOK_ENFORCED_CONNECTORS
        }
        # GAP-2083: the same action-mode rule for every connector 'all'
        # covered, and say that 'all' is gone instead of narrowing silently.
        new_gate = sorted({c for c in configured_hook_connectors - targets if _is_action(c)} | action_targets)
        dropped = sorted((configured_hook_connectors | targets) - set(new_gate))
        if new_gate:
            ux.warn(
                "LLM judge gate 'all' was replaced with "
                + ", ".join(new_gate)
                + f": {', '.join(dropped)} {'is' if len(dropped) == 1 else 'are'} in observe mode, and the judge "
                "reviews hook calls only for action-mode connectors. Connectors set up later are not added "
                "automatically: defenseclaw guardrail judge add <connector>",
                indent="  ",
            )
        else:
            # GAP-2297: no 'all' talk and no 'judge add' hint (it refuses
            # observe-mode connectors); say the judge is off and how to fix it.
            ux.warn("The LLM judge is off: " + _judge_observe_mode_hint(dropped), indent="  ")
    else:
        new_gate = sorted(c for c in current_gate if c not in targets or c in action_targets)

    gc.judge.hook_connectors = new_gate
    if not new_gate:
        gc.judge.enabled = False
        gc.detection_strategy = "regex_only"
        gc.detection_strategy_completion = "regex_only"
    return new_gate


def _prompt_batch_judge_connectors(connectors: list[str], gc, *, preserve_outside_targets: bool = False) -> set[str]:
    """Ask once which selected action connectors should add LLM judge review."""
    options, display_by_connector, connector_by_display = _connector_display_options(connectors)
    ux.section("Optional LLM judge")
    ux.subhead("Rule/regex scanning is enabled by default for every active connector selected above.")
    ux.subhead("Only action-mode connectors can add LLM judge review in this setup flow.")
    selected = _prompt_checkbox_selection(
        options,
        default_selected=_default_batch_judge_labels(connectors, gc, display_by_connector),
        title="Select action connector(s) that should use the LLM judge.",
        empty_ok=True,
    )
    selected_connectors = {connector_by_display[label] for label in selected}
    _merge_batch_judge_selection(
        gc, connectors, selected_connectors, preserve_outside_targets=preserve_outside_targets
    )
    return selected_connectors


def _prompt_guardrail_judge_enablement(
    gc,
    judge_targets: list[str],
    *,
    preserve_outside_targets: bool = False,
) -> set[str]:
    """Interactive ``setup guardrail`` judge prompt without scan-strategy jargon."""
    if judge_targets:
        options, display_by_connector, connector_by_display = _connector_display_options(judge_targets)
        ux.subhead("Rule/regex scanning is already enabled for every active connector.")
        ux.subhead("Only action-mode connectors can add LLM judge review in this setup flow.")
        selected = _prompt_checkbox_selection(
            options,
            default_selected=_default_batch_judge_labels(judge_targets, gc, display_by_connector),
            title="Select action connector(s) for LLM judge.",
            empty_ok=True,
        )
        selected_connectors = {connector_by_display[label] for label in selected}
        _merge_batch_judge_selection(
            gc,
            judge_targets,
            selected_connectors,
            preserve_outside_targets=preserve_outside_targets,
        )
        return selected_connectors

    enabled = click.confirm(
        "  Add LLM judge on top of rule scanning?",
        default=bool(gc.judge.enabled),
    )
    if enabled:
        gc.judge.enabled = True
        if not gc.detection_strategy or gc.detection_strategy == "regex_only":
            gc.detection_strategy = "regex_judge"
        _apply_judge_runtime_defaults(gc)
    else:
        gc.judge.enabled = False
        gc.detection_strategy = "regex_only"
        gc.detection_strategy_completion = "regex_only"
    return set()


def _prompt_batch_trusted_prefixes(
    app: AppContext,
    connector_modes: dict[str, str],
) -> dict[str, bool]:
    """Prompt once per untrusted binary directory before batch judge prompts."""
    cache: dict[str, bool] = {}
    if not connector_modes:
        return cache

    try:
        disc = agent_discovery.discover_with_probes(list(connector_modes),
            use_cache=False,
            refresh=True,
            data_dir=getattr(app.cfg, "data_dir", None),
        )
    except Exception as exc:  # noqa: BLE001 - final per-connector validation reports details.
        ux.warn(f"Could not refresh local connector discovery before setup ({exc}); continuing.")
        return cache

    for connector in connector_modes:
        if _windows_opencode_requires_exact_selection(connector):
            continue
        signal = disc.agents.get(connector)
        if (
            signal is None
            or not bool(getattr(signal, "installed", False))
            or getattr(signal, "error", "") != agent_discovery.UNTRUSTED_PREFIX_ERROR
            or not getattr(signal, "binary_path", "")
        ):
            continue
        resolved_bin = os.path.realpath(signal.binary_path)
        parent = os.path.dirname(resolved_bin)
        if parent in cache:
            continue

        label = _CONNECTOR_META.get(connector, {}).get("label", connector)
        ux.warn(f"{label}: binary path is outside DefenseClaw's trusted prefixes.")
        ux.subhead(f"  Binary resolves to: {resolved_bin}")
        ux.subhead(f"  Directory '{parent}' is not in the trusted prefix list.")
        ux.subhead(
            "  Trusting a directory lets DefenseClaw execute any binary placed "
            "there during discovery — only trust locations you control."
        )
        if click.confirm(f"  Add '{parent}' to trusted binary prefixes?", default=False):
            _add_trusted_bin_prefix(parent, getattr(app.cfg, "data_dir", None) or os.path.expanduser("~/.defenseclaw"))
            cache[parent] = True
            saved_in = config_path_for_data_dir(getattr(app.cfg, "data_dir", None))
            ux.subhead(f"  Trusted '{parent}' (saved in {saved_in}).")
        else:
            cache[parent] = False
    return cache


def _judge_llm_needs_configuration(app: AppContext) -> bool:
    try:
        resolved = app.cfg.resolve_llm("guardrail.judge")
        return not (
            bool(resolved.model) and (bool(resolved.resolved_api_key()) or not resolved.needs_api_key())
        )
    except Exception:  # noqa: BLE001 — prompt conservatively if resolution fails.
        return True


def _apply_setup_batch(
    ctx: click.Context,
    app: AppContext,
    connectors: list[str],
    *,
    mode: str,
    restart: bool,
    prompt_per_connector: bool,
    connector_modes: dict[str, str] | None = None,
    preserve_global_settings: bool = False,
    explicit_targets: bool = False,
    allow_trusted_path_prompt: bool = True,
    trusted_prompt_cache: dict[str, bool] | None = None,
    _prior_snapshot: _SetupConfigSnapshot | None = None,
    _protected_selection: _VerifiedSetupAgentSelections | None = None,
) -> None:
    """Configure each connector in *connectors* as a multi-connector batch (SU-11).

    ``preserve_global_settings`` adds to the current roster and leaves its
    settings alone; without it the batch sets the exact roster (the picker).
    ``explicit_targets`` marks connectors the operator named (``-c``), which must
    be set up or fail, unlike newly detected ones that are skipped when their
    executable cannot be verified.

    Each connector is written with the additive (``add``) shape so they all
    land in ``guardrail.connectors`` as peers, with per-connector mode
    overrides. The gateway is bounced once at the end via the
    group's auto-restart result callback (suppressed for ``--no-restart``)
    rather than per connector.
    """
    default_mode = "action" if (mode or "").strip().lower() == "action" else "observe"
    desired = (*app.cfg.active_connectors(), *connectors) if preserve_global_settings else connectors
    if refusal := _windows_hook_launcher_setup_refusal(app.cfg, restart=restart, connectors=desired):
        raise click.ClickException(refusal)

    setup_snapshot = _prior_snapshot or _capture_setup_config_snapshot(
        app.cfg,
        capture_runtime=_windows_runtime_rollback(restart),
        capture_codex_backup="codex" in connectors and restart,
    )

    # Naming connectors adds them to the roster, so the executable receipt covers
    # the whole desired roster; a receipt for the named ones alone would drop the
    # peers' executable authority (agent_selection.json replaces what it omits).
    selection_roster: tuple[str, ...] | None = None
    if preserve_global_settings and explicit_targets:
        selection_roster = tuple(dict.fromkeys(normalize_connector(str(n)) for n in desired))
    named = {normalize_connector(str(n)) for n in connectors}

    if "opencode" in connectors:
        _preflight_opencode_plugin_folder()
    for connector_name in connectors:
        if refusal := _agent_settings_refusal(app.cfg, connector_name, workspace_dir="", will_restart=restart):
            _restore_setup_config_snapshot(app, setup_snapshot)
            raise click.ClickException(refusal)

    resolved_connector_modes = {
        connector_name: (connector_modes or {}).get(connector_name, default_mode)
        for connector_name in connectors
    }

    # Exact protected selection is the first compatibility authority in the
    # batch. Windows OpenCode must succeed here before generic discovery can
    # prompt for or persist any unrelated trusted prefix.
    exact_windows_opencode = any(_windows_opencode_requires_exact_selection(name) for name in connectors)
    protected_selection = _protected_selection
    if protected_selection is not None:
        try:
            protected_selection = _revalidate_setup_agent_selections(
                app.cfg.data_dir,
                protected_selection,
                transaction_snapshot=setup_snapshot,
            )
        except OSError:
            protected_selection = None
    if exact_windows_opencode and (protected_selection is None or protected_selection.record_for("opencode") is None):
        try:
            protected_selection = _record_windows_setup_agent_selections(
                getattr(app.cfg, "data_dir", None),
                selection_roster or tuple(connectors),
                _prior_snapshot=setup_snapshot,
                required=named if selection_roster else None,
            )
        except Exception as exc:
            _restore_setup_config_in_memory(app, setup_snapshot)
            try:
                _restore_setup_agent_selection_snapshot(app.cfg, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both authority failures.
                raise click.ClickException(
                    f"batch executable selection failed ({exc}); "
                    f"agent_selection.json rollback was incomplete: {rollback_exc}"
                ) from exc
            raise

    if allow_trusted_path_prompt and exact_windows_opencode:
        try:
            trusted_prompt_cache = _prompt_batch_trusted_prefixes(app, resolved_connector_modes)
        except Exception as exc:
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both transaction failures.
                raise click.ClickException(
                    f"batch setup prompt failed ({exc}); rollback was incomplete: {rollback_exc}"
                ) from exc
            raise

    # Resolve every contract before replacing the desired roster. A selected
    # connector that cannot be set up must leave the exact prior roster intact,
    # rather than becoming desired state that the gateway can never apply.
    # One batch scan probes every selected version and publishes one coherent
    # cache. Per-connector scans replace the cache with unprobed peers; the
    # gateway would then restart against an empty Cursor version.
    batch_discovery = None
    if platform_support.host_os() != "windows":
        batch_discovery = agent_discovery.discover_with_probes(
            list(connectors), use_cache=False, refresh=True,
            data_dir=getattr(app.cfg, "data_dir", None),
            persist_cache=False,
        )
    for connector_name in connectors:
        connector_mode = resolved_connector_modes[connector_name]
        if _windows_opencode_requires_exact_selection(connector_name):
            continue
        preflight_kwargs = {
            "mode": connector_mode,
            "emit": True,
            "data_dir": getattr(app.cfg, "data_dir", None),
            "_allow_prompt": False,
        }
        if batch_discovery is not None:
            preflight_kwargs["_discovery"] = batch_discovery
        if trusted_prompt_cache is not None:
            preflight_kwargs["_trusted_prompt_cache"] = trusted_prompt_cache
        if not _check_connector_version_supported_for_setup(connector_name, **preflight_kwargs):
            _restore_setup_config_snapshot(app, setup_snapshot)
            raise click.ClickException(
                f"connector {connector_name!r} did not pass setup preflight; prior roster was not changed. "
                "Resolve the error above, then rerun: "
                f"defenseclaw setup {connector_name} --yes --mode {connector_mode}"
            )

    if batch_discovery is not None and not agent_discovery._write_cache(
        batch_discovery, data_dir=app.cfg.data_dir
    ):
        _restore_setup_config_snapshot(app, setup_snapshot)
        raise click.ClickException(
            "connector versions could not be saved for gateway restart; prior roster was not changed"
        )

    if protected_selection is not None:
        try:
            protected_selection = _revalidate_setup_agent_selections(
                app.cfg.data_dir,
                protected_selection,
                transaction_snapshot=setup_snapshot,
            )
        except OSError:
            protected_selection = None
    if protected_selection is None:
        try:
            protected_selection = _record_windows_setup_agent_selections(
                getattr(app.cfg, "data_dir", None),
                selection_roster or tuple(connectors),
                _prior_snapshot=setup_snapshot,
                required=named if selection_roster else None,
                skip_unverified=preserve_global_settings and not explicit_targets,
            )
        except Exception as exc:
            try:
                _restore_setup_agent_selection_snapshot(app.cfg, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both authority failures.
                raise click.ClickException(
                    f"batch executable selection failed ({exc}); "
                    f"agent_selection.json rollback was incomplete: {rollback_exc}"
                ) from exc
            raise
        if preserve_global_settings and not explicit_targets:
            # --add-detected (make all): a newly detected connector whose
            # executable cannot be verified is left out with the warning
            # above instead of failing every other connector (GAP-1148).
            unverified = {
                name
                for name in _protected_selection_targets(tuple(connectors))
                if protected_selection is None or protected_selection.record_for(name) is None
            }
            connectors = [c for c in connectors if normalize_connector(c) not in unverified]
            if not connectors:
                click.echo("  No newly detected connector could be verified; nothing was added.")
                ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True
                return

    prior_modes = {
        n: app.cfg.guardrail.effective_mode(n)
        for n in (normalize_connector(str(c)) for c in app.cfg.active_connectors() if str(c).strip())
    }
    removed_by_batch: list[str] = []
    if not preserve_global_settings:
        removed_by_batch = _reconcile_batch_active_connectors(app.cfg, connectors)
    gc = app.cfg.guardrail
    click.echo()
    click.echo(f"  Configuring {len(connectors)} connector(s): {', '.join(connectors)}")

    applied: list[str] = []
    deferred_audits: list[tuple[str, str]] = []
    batch_summary: dict[str, Any] = {}
    if allow_trusted_path_prompt:
        trusted_prompt_cache = trusted_prompt_cache if trusted_prompt_cache is not None else {}
    else:
        trusted_prompt_cache = None
    for c in connectors:
        connector_mode = resolved_connector_modes[c]
        enable_judge: bool | None = None
        if prompt_per_connector:
            connector_mode = _prompt_connector_mode(c, default_mode=connector_mode)
            if _prompt_enable_judge(c, gc):
                enable_judge = True
        applied_mode = "action" if (connector_mode or "").strip().lower() == "action" else "observe"
        try:
            ok = _apply_hook_connector_setup(
                app,
                connector=c,
                mode=connector_mode,
                restart=False,
                allow_offline_audit=not restart,
                defer_audit=restart,
                write_mode="add",
                preserve_global_settings=preserve_global_settings,
                seed_new_connector_defaults=explicit_targets,
                enable_judge=enable_judge,
                judge_hook_connectors=None,
                allow_trusted_path_prompt=allow_trusted_path_prompt,
                trusted_prompt_cache=trusted_prompt_cache,
                _version_preflighted=True,
                _protected_selection=protected_selection,
                _selection_transaction_snapshot=setup_snapshot,
                _batch_summary=batch_summary,
                _selection_roster=selection_roster,
            )
        except Exception as exc:
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both transaction failures.
                raise click.ClickException(
                    f"connector {c!r} setup failed ({exc}); batch rollback was incomplete: {rollback_exc}"
                ) from exc
            raise
        if ok:
            normalized = normalize_connector(c)
            applied.append(normalized)
            if restart:
                deferred_audits.append((normalized, applied_mode))
        else:
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except Exception as exc:  # noqa: BLE001 — surface rollback failure with setup refusal.
                raise click.ClickException(
                    f"connector {c!r} setup failed and prior desired roster restoration failed: {exc}"
                ) from exc
            raise click.ClickException(
                f"connector {c!r} setup failed; restored the prior desired connector roster"
            )

    if not applied:
        raise click.ClickException("no connectors were configured — see errors above")

    batch_summary["kept"] = [
        n for n in (normalize_connector(str(c)) for c in app.cfg.active_connectors() if str(c).strip())
        if n not in applied
    ]
    batch_summary["was"] = {
        n: prior_modes[n]
        for n in applied
        if n in prior_modes and prior_modes[n] != batch_summary.get("modes", {}).get(n, prior_modes[n])
    }
    _echo_batch_setup_summary(applied, batch_summary, restart=restart, data_dir=app.cfg.data_dir)

    # Restart handling: the bare batch owns one narrow result-callback marker.
    # Its default restart must start or restart the gateway and verify every
    # selected target, even when the gateway was stopped or the config bytes
    # were already current. Unrelated setup subcommands never set this marker.
    if restart:
        ctx.meta[_SETUP_BATCH_ROLLBACK_KEY] = setup_snapshot
        ctx.meta[_SETUP_BATCH_REMOVED_KEY] = tuple(removed_by_batch)
        readiness_targets = set(applied)
        if preserve_global_settings:
            # Adding to an existing roster: the gateway republishes the whole
            # roster, so verify all of it. Waiting only for the added
            # connectors read the existing ones as unexpected lock peers and
            # failed `setup --add-detected` (and `make all`).
            readiness_targets.update(
                normalize_connector(str(name)) for name in app.cfg.active_connectors() if str(name).strip()
            )
        ctx.meta[_SETUP_BATCH_READINESS_KEY] = tuple(sorted(readiness_targets))
        ctx.meta[_SETUP_BATCH_REQUIRED_KEY] = tuple(sorted(set(applied)))
        ctx.meta[_SETUP_BATCH_AUDIT_KEY] = tuple(sorted(deferred_audits))
    else:
        # The summary above already says the change applies on the next
        # gateway restart; a second note said it again (GAP-1951).
        ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True


def _roster_accepts_hook_merge(cfg) -> bool:
    """True when ``setup -c/--detected/--all`` can add to the current roster.

    An empty roster has nothing to keep, and a roster with a proxy connector
    (OpenClaw, ZeptoClaw) cannot share the hook path, so both take the
    full setup path.
    """
    active = [normalize_connector(str(n)) for n in cfg.active_connectors() if str(n).strip()]
    return bool(active) and all(c in _HOOK_ENFORCED_CONNECTORS for c in active)


def _dispatch_bare_setup(
    ctx: click.Context,
    app: AppContext | None,
    *,
    connectors: list[str],
    detected: bool,
    add_detected: bool,
    all_connectors: bool,
    mode: str,
    restart: bool,
    yes: bool,
) -> None:
    """Resolve and apply the bare-``setup`` target set (SU-11, Hybrid C).

    Scripting flags (``-c/--connector``, ``--detected``, ``--add-detected``,
    ``--all``) select the batch non-interactively; with no flags and a TTY this
    launches the interactive picker. With no flags on a non-interactive stream
    it falls back to printing the group help — preserving the pre-SU-11
    bare-``setup`` behavior in CI / pipelines so nothing hangs on stdin.
    """
    if add_detected and (connectors or detected or all_connectors):
        raise click.UsageError("--add-detected cannot be combined with --connector, --detected, or --all")
    if app is None or getattr(app, "cfg", None) is None:
        click.echo(ctx.get_help())
        return

    targets: list[str] = []
    scripted = bool(connectors or detected or all_connectors)

    def _add(raw: str) -> None:
        c = normalize_connector(raw)
        if c not in _HOOK_ENFORCED_CONNECTORS:
            raise click.UsageError(
                f"{raw!r} is not a hook-enforced connector. Choose from "
                f"{sorted(_HOOK_ENFORCED_CONNECTORS)}. (OpenClaw/ZeptoClaw use "
                "`defenseclaw setup openclaw` — they cannot be batch peers.)"
            )
        support = platform_support.connector_platform_support(c)
        if not support.available:
            raise click.UsageError(
                f"connector {c!r} is {support.status} on {platform_support.host_os()}: {support.reason}"
            )
        if c not in targets:
            targets.append(c)

    for raw in connectors:
        _add(raw)
    if add_detected:
        active = {normalize_connector(str(name)) for name in app.cfg.active_connectors() if str(name).strip()}
        for c in _detect_installed_connectors():
            if c not in active and c in _HOOK_ENFORCED_CONNECTORS and platform_support.connector_supported_on_os(c):
                _add(c)
        if not targets:
            click.echo("  No newly detected hook connectors to add.")
            return
        active_proxies = sorted(name for name in active if platform_support.is_proxy_connector(name))
        if active_proxies:
            click.echo(
                "  Detected hook connectors were not added because the active proxy connector "
                f"({', '.join(active_proxies)}) cannot share the multi-connector hook path."
            )
            return
    if detected:
        for c in _detect_installed_connectors():
            if c in _HOOK_ENFORCED_CONNECTORS and platform_support.connector_supported_on_os(c):
                _add(c)
    if all_connectors:
        for c in platform_support.supported_connectors(sorted(_HOOK_ENFORCED_CONNECTORS)):
            _add(c)

    if not targets:
        if not _is_interactive():
            # No scripting flags and no TTY: keep the historical behavior of
            # bare `setup` (print help) rather than blocking on a picker prompt.
            click.echo(ctx.get_help())
            return
        targets = _run_setup_picker(app)
        if not targets:
            ux.echo("  Aborted — no connectors selected.")
            return
        scripted = False  # the picker sets the exact roster

    # Flags name the connectors to add or update; only the picker sets the exact
    # roster. A roster with a proxy connector cannot be merged into (proxies do
    # not share the hook path), so that case still replaces and names what goes.
    merge_roster = add_detected or (scripted and _roster_accepts_hook_merge(app.cfg))
    desired = (*app.cfg.active_connectors(), *targets) if merge_roster else targets
    if refusal := _windows_hook_launcher_setup_refusal(app.cfg, restart=restart, connectors=desired):
        raise click.ClickException(refusal)

    setup_snapshot = _capture_setup_config_snapshot(
        app.cfg,
        capture_runtime=_windows_runtime_rollback(restart),
        capture_codex_backup="codex" in targets and restart,
    )
    exact_windows_opencode = any(_windows_opencode_requires_exact_selection(name) for name in targets)
    protected_selection: _VerifiedSetupAgentSelections | None = None
    if exact_windows_opencode:
        try:
            protected_selection = _record_windows_setup_agent_selections(
                getattr(app.cfg, "data_dir", None),
                tuple(desired) if merge_roster and not add_detected else tuple(targets),
                _prior_snapshot=setup_snapshot,
                required=set(targets) if merge_roster and not add_detected else None,
            )
        except Exception as exc:
            _restore_setup_config_in_memory(app, setup_snapshot)
            try:
                _restore_setup_agent_selection_snapshot(app.cfg, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both authority failures.
                raise click.ClickException(
                    f"batch executable selection failed ({exc}); "
                    f"agent_selection.json rollback was incomplete: {rollback_exc}"
                ) from exc
            raise

    prompt_batch = (not yes) and _is_interactive()
    connector_modes: dict[str, str] | None = None
    judge_connectors: set[str] | None = None
    trusted_prompt_cache: dict[str, bool] | None = None
    if prompt_batch:
        try:
            gc = app.cfg.guardrail
            connector_modes = _prompt_batch_connector_modes(targets, gc, default_mode=mode)
            if exact_windows_opencode:
                # Trusted-path remediation runs inside _apply_setup_batch only
                # after this exact protected selection has succeeded.
                trusted_prompt_cache = {}
            else:
                trusted_prompt_cache = _prompt_batch_trusted_prefixes(app, connector_modes)
            judge_targets = [
                c for c in targets if (connector_modes.get(c, "observe") or "").strip().lower() == "action"
            ]
            if judge_targets:
                # When the flags add to the roster, the judge gate of the connectors
                # that were not named stays as it is.
                judge_connectors = _prompt_batch_judge_connectors(
                    judge_targets, gc, preserve_outside_targets=merge_roster
                )
            else:
                judge_connectors = set()
                click.echo("  " + ux.dim("LLM judge: skipped because no selected connector is in action mode."))
            if judge_connectors:
                configure_model = click.confirm(
                    "  Configure LLM judge provider/model/API settings now?",
                    default=_judge_llm_needs_configuration(app),
                )
                if configure_model:
                    _prompt_judge_model_config(app, gc)
        except Exception as exc:
            if not exact_windows_opencode:
                raise
            try:
                _restore_setup_config_snapshot(app, setup_snapshot)
            except Exception as rollback_exc:  # noqa: BLE001 — preserve both transaction failures.
                raise click.ClickException(
                    f"batch setup prompt failed ({exc}); rollback was incomplete: {rollback_exc}"
                ) from exc
            raise

    _apply_setup_batch(
        ctx,
        app,
        targets,
        mode=mode,
        restart=restart,
        prompt_per_connector=False,
        connector_modes=connector_modes,
        preserve_global_settings=merge_roster,
        explicit_targets=not add_detected,
        allow_trusted_path_prompt=prompt_batch,
        trusted_prompt_cache=trusted_prompt_cache,
        _prior_snapshot=setup_snapshot,
        _protected_selection=protected_selection,
    )
    if prompt_batch:
        _prune_judge_gate_to_action_scope(app.cfg.guardrail, targets)


def _hook_guardrail_options(fn):
    """SU-10 parity: per-connector guardrail options for hook setup commands.

    The hook factory historically exposed only mode/workspace/rule-pack, while
    the proxy factory (``_make_guardrail_connector_setup_command``) exposed
    judge/HILT/block-message. That fork is *why* judge/HILT/block-message were
    unreachable on hook connectors (SU-06/07/08/10). These options close the
    gap and, because every field writes per-connector (B3/E4d via
    ``_apply_hook_connector_setup``), they make the per-connector guardrail
    write-surface the TUI B4 editor consumes reachable from the CLI too.

    Applied as a shared decorator (rather than copied across codex,
    claude-code, and the factory) so the surface stays consistent by
    construction. All default to ``None`` → omitting the flag leaves the field
    untouched (judge stays OFF by default; SU-02/J1 preserve-don't-clobber).
    """
    opts = [
        click.option(
            "--enable-judge/--no-enable-judge",
            "enable_judge",
            default=None,
            help=(
                "Enable LLM judge scanning for this connector and bump "
                "the detection strategy off regex_only (action mode only; "
                "observe-mode connectors are not judged). --no-enable-judge "
                "opts this connector out of a concrete hook-lane gate while "
                "leaving the global judge switch alone. Configure the judge "
                "model via `setup guardrail` / `setup llm`."
            ),
        ),
        click.option(
            "--judge-hook-connectors",
            default=None,
            help=(
                "Hook-lane judge gate to write (guardrail.judge.hook_connectors): "
                "'all'/'*', 'none', or a comma list of hook connectors. When "
                "--enable-judge is given without this, defaults to this connector."
            ),
        ),
        click.option(
            "--human-approval/--no-human-approval",
            "human_approval",
            default=None,
            help="Enable or disable human approval (HILT) for this connector (action mode).",
        ),
        click.option(
            "--hilt-min-severity",
            type=click.Choice(_HILT_MIN_SEVERITIES, case_sensitive=False),
            default=None,
            help="Minimum severity that asks for human approval for this connector.",
        ),
        click.option(
            "--block-message",
            default=None,
            help="Custom block message for THIS connector (empty = inherit the global/default).",
        ),
        click.option(
            "--fail-mode",
            type=click.Choice(["open", "closed"], case_sensitive=False),
            default=None,
            help=(
                "Saves this connector's choice for a gateway outage ('open' or 'closed'), which "
                "wins over the policy tier. Omitted, nothing is saved: default and permissive policy let "
                "calls run with a warning while the gateway is down, strict blocks them. "
                "Every other hook failure blocks."
            ),
        ),
    ]
    for opt in reversed(opts):
        fn = opt(fn)
    return fn


@setup.command(
    "codex",
    epilog=(
        "Hook connectors enforce via the agent's PreToolUse deny verdict (no "
        "LLM proxy). The judge/HILT/block-message options here write "
        "per-connector overrides; openclaw/zeptoclaw use the proxy backend "
        "(`setup openclaw --help`) and additionally expose proxy/scanner "
        "options that do not apply to hook connectors."
    ),
)
@click.option(
    "--yes",
    "-y",
    "--non-interactive",
    "--accept-defaults",
    "yes",
    is_flag=True,
    help="Skip the confirmation prompt (aliases: --non-interactive, --accept-defaults).",
)
@click.option(
    "--restart/--no-restart",
    default=True,
    show_default=True,
    help=(
        "Restart defenseclaw-gateway after applying changes "
        "(needed so the connector's hooks are wired)."
    ),
)
@click.option(
    "--with-local-stack/--no-local-stack",
    default=False,
    show_default=True,
    help=(
        "Also bring up the bundled Prom/Loki/Tempo/Grafana stack via "
        "`defenseclaw setup local-observability up` once config is saved."
    ),
)
@click.option(
    "--mode",
    type=click.Choice(["observe", "action"], case_sensitive=False),
    default=None,
    help=(
        "Hook policy mode. observe records only; action returns a deny "
        "verdict from PreToolUse on policy hits so Codex blocks the "
        "tool call inside its own permission flow. No proxy is involved "
        "in either mode. Default: observe on first setup; a re-run keeps "
        "the current mode."
    ),
)
@click.option(
    "--workspace",
    "--workspace-dir",
    "workspace_dir",
    default=None,
    help=_WORKSPACE_OPTION_HELP,
)
@click.option(
    "--replace",
    is_flag=True,
    help=(
        "Replace the currently configured connector(s) with this one instead "
        "of adding alongside them. When other connectors are configured the "
        "default (and the --yes default) is to ADD; pass --replace to switch."
    ),
)
@click.option(
    "--rule-pack",
    type=click.Choice(["default", "strict", "permissive"]),
    default=None,
    help=(
        "Rule-pack profile for THIS connector. In a multi-connector install "
        "this writes a per-connector override so Codex can run a different "
        "pack than its peers (each connector scans against its own pack at "
        "boot); when Codex is the only connector it sets the global pack, "
        "matching `setup guardrail --rule-pack`. Omit to leave unchanged "
        "(inherits the global pack)."
    ),
)
@_hook_guardrail_options
@pass_ctx
def setup_codex(
    app: AppContext,
    yes: bool,
    restart: bool,
    with_local_stack: bool,
    mode: str,
    workspace_dir: str | None,
    replace: bool,
    rule_pack: str | None,
    enable_judge: bool | None,
    judge_hook_connectors: str | None,
    human_approval: bool | None,
    hilt_min_severity: str | None,
    block_message: str | None,
    fail_mode: str | None,
) -> None:
    """Configure DefenseClaw for Codex via the hook bus.

    Alias for the hook-driven path of ``setup guardrail`` with
    ``--connector codex``. Configures Codex in the hook connector set
    so inventory follows Codex's current ``.agents`` asset layouts and
    user/project ``.codex/config.toml`` layers.

    Wires Codex's lifecycle hooks at gateway boot:

    \b
      • Hooks   — version-selected lifecycle contract: six events on
                  0.124-0.128, eight on 0.129-0.132, ten on
                  0.133-0.144, and eleven from 0.145 (with SessionEnd
                  advisory-only)

    A host install registers no native OTel exporter and no notify
    bridge (setup removes the OTel entries older releases wrote).
    An OpenShell sandbox adds both; Secure Client adds only the
    notify bridge.

    Default mode is ``observe`` (record only); re-running setup keeps
    the current mode. Pass ``--mode action``
    to provision hook-driven enforcement: the PreToolUse hook returns
    a deny verdict on policy hits and Codex blocks via its permission
    flow. No proxy listener binds in either mode — Codex talks
    directly to its native upstream.
    """
    _setup_observability_alias(
        app,
        connector="codex",
        yes=yes,
        restart=restart,
        with_local_stack=with_local_stack,
        mode=mode,
        workspace_dir=workspace_dir,
        replace=replace,
        rule_pack=rule_pack,
        block_message=block_message,
        fail_mode=fail_mode,
        human_approval=human_approval,
        hilt_min_severity=hilt_min_severity,
        enable_judge=enable_judge,
        judge_hook_connectors=judge_hook_connectors,
    )


@setup.command(
    "claude-code",
    epilog=(
        "Hook connectors enforce via the agent's PreToolUse deny verdict (no "
        "LLM proxy). The judge/HILT/block-message options here write "
        "per-connector overrides; openclaw/zeptoclaw use the proxy backend "
        "(`setup openclaw --help`) and additionally expose proxy/scanner "
        "options that do not apply to hook connectors."
    ),
)
@click.option(
    "--yes",
    "-y",
    "--non-interactive",
    "--accept-defaults",
    "yes",
    is_flag=True,
    help="Skip the confirmation prompt (aliases: --non-interactive, --accept-defaults).",
)
@click.option(
    "--restart/--no-restart",
    default=True,
    show_default=True,
    help=(
        "Restart defenseclaw-gateway after applying changes "
        "(needed so the connector's hooks are wired)."
    ),
)
@click.option(
    "--with-local-stack/--no-local-stack",
    default=False,
    show_default=True,
    help=(
        "Also bring up the bundled Prom/Loki/Tempo/Grafana stack via "
        "`defenseclaw setup local-observability up` once config is saved."
    ),
)
@click.option(
    "--mode",
    type=click.Choice(["observe", "action"], case_sensitive=False),
    default=None,
    help=(
        "Hook policy mode. observe records only; action returns a deny "
        "verdict from PreToolUse on policy hits so Claude Code blocks "
        "the tool call inside its own permission flow. No proxy is "
        "involved in either mode. Default: observe on first setup; a "
        "re-run keeps the current mode."
    ),
)
@click.option(
    "--workspace",
    "--workspace-dir",
    "workspace_dir",
    default=None,
    help=_WORKSPACE_OPTION_HELP,
)
@click.option(
    "--replace",
    is_flag=True,
    help=(
        "Replace the currently configured connector(s) with this one instead "
        "of adding alongside them. When other connectors are configured the "
        "default (and the --yes default) is to ADD; pass --replace to switch."
    ),
)
@click.option(
    "--rule-pack",
    type=click.Choice(["default", "strict", "permissive"]),
    default=None,
    help=(
        "Rule-pack profile for THIS connector. In a multi-connector install "
        "this writes a per-connector override so Claude Code can run a "
        "different pack than its peers (each connector scans against its own "
        "pack at boot); when it is the only connector it sets the global "
        "pack, matching `setup guardrail --rule-pack`. Omit to leave "
        "unchanged (inherits the global pack)."
    ),
)
@_hook_guardrail_options
@pass_ctx
def setup_claude_code(
    app: AppContext,
    yes: bool,
    restart: bool,
    with_local_stack: bool,
    mode: str,
    workspace_dir: str | None,
    replace: bool,
    rule_pack: str | None,
    enable_judge: bool | None,
    judge_hook_connectors: str | None,
    human_approval: bool | None,
    hilt_min_severity: str | None,
    block_message: str | None,
    fail_mode: str | None,
) -> None:
    """Configure DefenseClaw for Claude Code via the hook bus.

    Alias for the hook-driven path of ``setup guardrail`` with
    ``--connector claudecode``. Configures Claude Code in the hook
    connector set so the TUI, skill scanner, MCP scanner, and plugin
    scanner read from ``~/.claude/`` for Claude-scoped surfaces.

    Wires Claude Code's lifecycle hooks at gateway boot:

    \b
      • Hooks — the exact version-selected Claude Code contract: 28
                events for >=2.1.154,<2.1.219 or 29 events for
                >=2.1.219, including observational DirectoryAdded

    A host install registers no native OTel exporter (setup removes
    the OTEL_* entries older releases wrote). Only an OpenShell
    sandbox adds it.

    Default mode is ``observe`` (record only); re-running setup keeps
    the current mode. Pass ``--mode action``
    to provision hook-driven enforcement: the PreToolUse hook returns
    a deny verdict on policy hits and Claude Code blocks via its
    native permission flow (including HITL when ``--human-approval``
    is on). No proxy listener binds in either mode — Claude Code
    talks directly to its native upstream.
    """
    _setup_observability_alias(
        app,
        connector="claudecode",
        yes=yes,
        restart=restart,
        with_local_stack=with_local_stack,
        mode=mode,
        workspace_dir=workspace_dir,
        replace=replace,
        rule_pack=rule_pack,
        block_message=block_message,
        fail_mode=fail_mode,
        human_approval=human_approval,
        hilt_min_severity=hilt_min_severity,
        enable_judge=enable_judge,
        judge_hook_connectors=judge_hook_connectors,
    )


def _connector_not_shipped(cfg, name: str) -> bool:
    """Report whether neither a built-in connector nor a plugin provides *name*.

    A name that a plugin directory under ``plugin_dir`` declares is a plugin
    connector, even when the plugin currently fails to load, so it keeps the
    normal teardown path and the last-connector ``--force`` gate. An unreadable
    plugin directory counts every name as possibly provided by a plugin.
    """
    normalized = normalize_connector(name)
    if normalized in _CONNECTOR_META:
        return False
    plugin_dir = (getattr(cfg, "plugin_dir", "") or "").strip() or os.path.join(cfg.data_dir, "plugins")
    try:
        declared = connector_paths.declared_plugin_connectors(plugin_dir)
    except OSError:
        return False
    return normalized not in declared and name.strip().lower() not in declared


_COPILOT_MANAGED_PLUGIN_KEY = "defenseclaw@defenseclaw"


def _copilot_machine_managed_settings_path() -> str:
    """Copilot's machine managed-settings file ("" on macOS), as the gateway's
    copilotMachineManagedSettingsPath."""
    if os.name == "nt":
        program_files = (os.environ.get("ProgramFiles") or "").strip()
        if not program_files or not os.path.isabs(program_files):
            program_files = r"C:\Program Files"
        return os.path.join(program_files, "GitHubCopilot", "managed-settings.json")
    if sys.platform.startswith("linux"):
        return "/etc/github-copilot/managed-settings.json"
    return ""


def _warn_leftover_copilot_managed_plugin_key(path: str | None = None) -> bool:
    """Name the leftover Copilot machine key a per-user setup could not remove.

    A managed install before 1.0.4 left enabledPlugins
    ``defenseclaw@defenseclaw`` = true in Copilot's machine managed-settings
    file, so the Copilot CLI warns at every start that the marketplace
    "defenseclaw" is not found (GAP-1254). The gateway's per-user Copilot
    setup and teardown remove it when the account can write the file; a
    standard user cannot, and the gateway's note goes to its own log during
    the restart, so setup said nothing (GAP-1814). This prints the one line
    with the file and the entry after the restart. Nothing on a managed host,
    whose lifecycle owns the key. Returns whether it printed.
    """
    from defenseclaw.upgrade_shim import managed_deployment

    if managed_deployment():
        return False
    path = _copilot_machine_managed_settings_path() if path is None else path
    if not path or os.path.islink(path) or not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as handle:
            raw = handle.read(1 << 20)
        document = _json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError):
        return False
    plugins = document.get("enabledPlugins") if isinstance(document, dict) else None
    if not isinstance(plugins, dict) or plugins.get(_COPILOT_MANAGED_PLUGIN_KEY) is not True:
        return False
    elevated = ", or run this setup from an elevated prompt" if os.name == "nt" else ""
    ux.warn(
        f"{path} still enables the plugin {_COPILOT_MANAGED_PLUGIN_KEY}, left by an earlier managed DefenseClaw "
        'install, so Copilot CLI warns at every start that the marketplace "defenseclaw" is not found. '
        f"Ask an administrator to delete that entry{elevated}."
    )
    return True


# The connectors whose gateway Setup refuses the agent's own settings before it
# changes anything (connector.CheckAgentSettings).
_GATEWAY_RESTART_STEP_RE = re.compile(r"[,;]? then run: defenseclaw-gateway restart\.?$")


def _agent_settings_refusal(
    cfg,
    connector: str,
    *,
    workspace_dir: str | None = None,
    will_restart: bool = False,
    changed: str = "Setup changed nothing",
    rerun: str = "setup command",
) -> str:
    """Why the gateway would refuse *connector*'s agent settings, or "".

    The agent's own settings can refuse DefenseClaw hooks: a Codex
    config.toml that does not parse, ``codex features disable hooks``,
    Claude Code or Copilot ``disableAllHooks``. Setup restarted the gateway
    anyway; the gateway then could not start the connector and the rollback
    left the gateway stopped (GAP-0615). ``defenseclaw-gateway connector
    check-agent-settings`` runs the gateway's own check and changes nothing,
    so setup stops here, before it changes anything, with the file and the
    fix. When the check cannot run, the gateway start still refuses those
    settings and setup's readiness wait reports that reason. Every connector
    is asked: the check also refuses a malformed shared hook config
    (hooks/.hookcfg) that every connector's hooks close on (GAP-1325),
    except one the gateway's own writer repairs when *will_restart*: a null
    fail_modes map its flat records rebuild (GAP-1815). *rerun* names the
    command to run again after the fix, *changed* what the caller did.
    """
    executable = _gateway_lifecycle_executable()
    if not executable:
        return ""
    data_dir = str(cfg.data_dir)
    env = {**os.environ, "DEFENSECLAW_HOME": gateway_home_for_data_dir(data_dir)}
    if connector == "codex":
        selected_root = _selected_codex_setup_root()
        env["CODEX_HOME"] = selected_root
        env["DEFENSECLAW_EXPLICIT_CODEX_SETUP"] = selected_root
    workspace = _resolve_connector_workspace(workspace_dir)
    try:
        result = run_pinned_executable(
            [executable, "connector", "check-agent-settings", "--connector", connector, "--data-dir", data_dir,
             "--workspace-dir", workspace, "--json"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            timeout=60,
            env=env,
        )
    except (UnsafePathError, subprocess.TimeoutExpired, OSError):
        return ""
    lines = (result.stdout or "").strip().splitlines()
    try:
        payload = _json.loads(lines[-1]) if lines else None
    except ValueError:
        payload = None
    if not isinstance(payload, dict) or payload.get("refused") is not True:
        return ""
    if will_restart and payload.get("repaired_by_restart") is True:
        return ""
    reason = str(payload.get("reason") or "").strip()
    if not reason:
        return ""
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    return (
        f"{label}: {_GATEWAY_RESTART_STEP_RE.sub('', reason)}. {changed} and the gateway keeps "
        f"running as it was; after the fix, run the same {rerun} again."
    )


def _selected_codex_setup_root() -> str:
    return os.path.abspath(connector_paths.codex_home())


def _recorded_codex_root(data_dir: str) -> str | None:
    """The Codex folder this data dir's gateway registered or backed up, or None."""
    data_dir = os.path.abspath(os.fspath(data_dir))
    try:
        existed, body, _generation = _capture_protected_setup_file(
            os.path.join(data_dir, _HOOK_CONTRACT_LOCK_FILENAME),
            _HOOK_CONTRACT_LOCK_MAX_BYTES,
            "hook_contract_lock.json",
        )
        registered = _codex_registration_path(body) if existed else None
        if registered:
            return os.path.dirname(registered)
        existed, body, _generation = _capture_protected_setup_file(
            _codex_backup_path(data_dir),
            _SETUP_CODEX_BACKUP_MAX_BYTES,
            "Codex managed backup",
            trust_windows_administrators=True,
        )
        if existed:
            return os.path.dirname(_codex_backup_identity(body)["path"])
    except Exception:  # noqa: BLE001 - an unreadable record proves no folder.
        return None
    return None


def _warn_codex_home_not_applied_without_restart(cfg) -> None:
    """Say when --no-restart leaves this shell's CODEX_HOME unused (GAP-1664).

    Only a setup that restarts the gateway hands it this shell's CODEX_HOME
    (and DEFENSECLAW_EXPLICIT_CODEX_SETUP); with --no-restart the running
    gateway, or the next plain start, keeps the Codex folder it has. Setup
    said "Saved. The running gateway applies it" and the variable was
    silently ignored, for a plain folder as well as a junction. Nothing is
    printed when CODEX_HOME is unset, or when it is the folder already
    registered, or when the gateway is stopped and has no Codex folder yet
    (its next start from this shell uses the variable).
    """
    if not (os.environ.get("CODEX_HOME") or "").strip():
        return
    selected = _selected_codex_setup_root()
    data_dir = str(cfg.data_dir)
    recorded = _recorded_codex_root(data_dir)
    if recorded is not None and (
        os.path.normcase(os.path.normpath(recorded)) == os.path.normcase(os.path.normpath(selected))
    ):
        return
    if recorded is None and not _is_pid_alive(gateway_pid_path(data_dir)):
        return
    kept = f" ({recorded})" if recorded else ""
    ux.warn(
        f"CODEX_HOME={selected} is set in this shell, but with --no-restart the gateway keeps the "
        f"Codex folder it already uses{kept}. To set up Codex in {selected}, run "
        "defenseclaw setup codex --yes again without --no-restart."
    )


@contextmanager
def _temporary_codex_setup_marker(root: str | None) -> Iterator[None]:
    """Select a Codex migration only for its forward gateway restart.

    Rollback clears the marker so the gateway pins the prior registration's
    root, even if an inherited marker happens to match the new root.
    """
    previous = os.environ.get("DEFENSECLAW_EXPLICIT_CODEX_SETUP")
    if root is None:
        os.environ.pop("DEFENSECLAW_EXPLICIT_CODEX_SETUP", None)
    else:
        os.environ["DEFENSECLAW_EXPLICIT_CODEX_SETUP"] = root
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("DEFENSECLAW_EXPLICIT_CODEX_SETUP", None)
        else:
            os.environ["DEFENSECLAW_EXPLICIT_CODEX_SETUP"] = previous


@contextmanager
def _temporary_codex_rollback_root(snapshot: _SetupConfigSnapshot, cfg) -> Iterator[None]:
    """Let the gateway reverse a failed Codex move using its own lifecycle."""
    prior = getattr(snapshot, "codex_rollback", None)
    active = cfg.active_connectors() if hasattr(cfg, "active_connectors") else ()
    root = prior.root if prior is not None and "codex" in active else None
    if root is None:
        yield
        return
    previous_home = os.environ.get("CODEX_HOME")
    os.environ["CODEX_HOME"] = root
    try:
        # Matching the explicit marker to CODEX_HOME makes Go tear down the
        # failed new registration and re-create the prior backup and hooks.
        with _temporary_codex_setup_marker(root):
            yield
    finally:
        if previous_home is None:
            os.environ.pop("CODEX_HOME", None)
        else:
            os.environ["CODEX_HOME"] = previous_home


def _prune_orphaned_connector_hooks(cfg, connector: str) -> tuple[list[str], str]:
    """Remove the DefenseClaw hook entries of *connector*, which is not configured.

    Runs ``defenseclaw-gateway connector prune-orphans`` for this data
    directory, which removes only DefenseClaw-owned entries and never
    touches a connector config.yaml or the runtime state names. Returns the
    agent config files it cleaned and a problem, "" when there was none.
    """
    executable = _gateway_lifecycle_executable()
    if not executable:
        return [], "no verified defenseclaw-gateway executable is installed"
    data_dir = str(cfg.data_dir)
    # The gateway reads the install-home config.yaml that names this data directory.
    env = {**os.environ, "DEFENSECLAW_HOME": gateway_home_for_data_dir(data_dir)}
    try:
        result = run_pinned_executable(
            [executable, "connector", "prune-orphans", "--connector", connector, "--data-dir", data_dir, "--json"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            timeout=120,
            env=env,
        )
    except (UnsafePathError, subprocess.TimeoutExpired, OSError) as exc:
        return [], str(exc)
    lines = (result.stdout or "").strip().splitlines()
    try:
        payload = _json.loads(lines[-1]) if lines else None
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        tail = ((result.stderr or result.stdout or "").strip().splitlines() or [f"exit status {result.returncode}"])[-1]
        return [], tail
    failed = payload.get("failed") or {}
    if failed:
        return [], "; ".join(str(reason) for reason in failed.values())
    removed = payload.get("removed") or {}
    return [str(path) for path in removed.get(connector) or []], ""


def _plugin_teardown_problem(cfg, connector: str) -> str:
    """Why teardown could not prove it removes *connector*'s plugin, else "".

    OpenCode and Amp load DefenseClaw as one plugin file. Teardown removes it
    only when it is unchanged since setup and keeps an edited one, and the
    gateway then refuses to start because the teardown is unverified. Remove
    and every guardrail disable ask this before they save configuration, so
    an edited plugin never leaves a saved disable and a gateway that cannot
    start (GAP-0986).
    """
    if connector not in {"opencode", "amp"}:
        return ""
    from defenseclaw.commands.cmd_doctor import _managed_plugin_drift, managed_backup_target_after_home_move
    from defenseclaw.connector_paths import managed_plugin_path

    try:
        # The receipt binds only the DefenseClaw plugin. The agent's own
        # settings (Amp's settings.json and friends) are not DefenseClaw
        # artifacts and never prove or disprove the teardown.
        candidates = [managed_plugin_path(connector)]
        receipt = os.path.join(cfg.data_dir, "connector_backups", connector, "config.json")
        existed, body, _generation = _capture_protected_setup_file(
            receipt, _SETUP_CONFIG_MAX_BYTES, "plugin backup", trust_windows_administrators=True,
        )
        if existed:
            record = _json.loads(body)
            if (
                not isinstance(record, dict) or type(record.get("version")) is not int or record["version"] != 1
                or record.get("connector") != connector or record.get("logical_name") != "config"
                or type(record.get("existed")) is not bool
                or not isinstance(record.get("path"), str) or not os.path.isabs(record["path"])
                or not re.fullmatch(r"[0-9a-f]{64}", str(record.get("post_sha256") or ""))
            ):
                raise ValueError("invalid plugin backup identity")
            # After a supported home move the receipt still names the
            # old home; it then proves this home's copy, digest included.
            candidates.append(managed_backup_target_after_home_move(receipt, record["path"]) or record["path"])
        for path in set(candidates):
            try:
                os.lstat(path)
            except FileNotFoundError:
                continue
            if problem := _managed_plugin_drift(cfg, path, connector):
                return problem
    except (OSError, ValueError) as exc:
        return str(exc) or exc.__class__.__name__
    return ""


def _remove_can_prompt(connector: str) -> bool:
    """False, with the flag to pass, when ``setup remove`` has no terminal to ask on.

    A script, an MDM step or a service run has no console: the confirmation
    prompt would wait on stdin forever (GAP-1645). ``--yes`` is the explicit
    answer for those runs.
    """
    if _is_interactive():
        return True
    ux.echo(
        f"  ✗ Cannot ask whether to remove {connector!r}: there is no terminal to ask on. "
        f"Re-run with --yes to remove it without a prompt: defenseclaw setup remove {connector} --yes",
        err=True,
    )
    return False


def _remove_connector(
    app: AppContext,
    *,
    connector: str,
    restart: bool,
    force: bool,
    yes: bool,
) -> bool:
    """Remove *connector* from the configured set (WU8, inverse of setup-add).

    Mutation shape mirrors ``_write_connector_identity`` so the two stay
    symmetric:

      * Removing one of several connectors drops it from
        ``guardrail.connectors`` and repoints the singular
        ``guardrail.connector`` / ``claw.mode`` mirror at the new primary
        (sorted-first remaining). The final map entry remains authoritative
        so connector-specific policy is not discarded when one peer remains.
      * Removing the LAST connector is gated (WU8 D2=A): refused unless
        ``--force``, which fully unconfigures enforcement (clears the map
        and the singular mirror). ``defenseclaw uninstall`` remains the
        path for taking DefenseClaw off the machine entirely.

    Teardown is delegated to the gateway boot loop (WU8 D3=A): once the
    connector is gone from config, restarting defenseclaw-gateway lets the
    set-difference reconciliation (``teardownRemovedConnectors``) remove
    exactly that connector's hooks. No per-connector teardown plumbing is
    added here.

    Returns True on success (including an idempotent known-absent request),
    and False on refusal or persistence error.
    """
    cfg = app.cfg
    gc = cfg.guardrail
    requested = (connector or "").strip()
    if not requested:
        ux.echo("  ✗ No connector specified.", err=True)
        return False
    requested_norm = normalize_connector(requested)

    configured = _configured_connector_set(gc)
    # Match against canonical aliases so operators can type `Codex`,
    # `claude-code` interchangeably.
    match = next((c for c in configured if normalize_connector(c) == requested_norm), None)
    if match is None:
        if requested_norm in _CONNECTOR_META:
            # A rollback can leave DefenseClaw hook entries of a connector the
            # restored install never configured; they ran a missing hook
            # script and Claude Code blocked every prompt (GAP-0009).
            cleaned, problem = _prune_orphaned_connector_hooks(cfg, requested_norm)
            if cleaned:
                ux.echo(
                    f"  ✓ Connector {requested_norm!r} is not configured; removed the DefenseClaw hook "
                    f"entries it had left in {', '.join(cleaned)}."
                )
                return True
            if problem and not problem.startswith("no verified"):
                ux.echo(
                    f"  ✗ Connector {requested_norm!r} is not configured, but the DefenseClaw hook entries "
                    f"it may have left could not be removed: {problem}",
                    err=True,
                )
                return False
            ux.echo(f"  ✓ Connector {requested_norm!r} is already absent; no changes made.")
            if problem:
                ux.echo(f"    Its agent settings were not checked for DefenseClaw hook entries: {problem}.")
            return True
        configured_label = ", ".join(configured) if configured else "(none configured)"
        ux.echo(
            f"  ✗ {requested!r} is not a configured connector. Configured: {configured_label}",
            err=True,
        )
        return False

    remaining = [c for c in configured if c != match]
    # A configured name this build does not ship (an older release registered
    # it) has no teardown owner: DefenseClaw drops it from config and its own
    # state, but never guesses at that agent's config files.
    unshipped = _connector_not_shipped(cfg, match)

    # WU8 D2=A — last-connector gate. An unshipped connector already enforces
    # nothing (the gateway refuses to start while config names it), so
    # removing it does not need --force.
    if not remaining:
        if not force and not unshipped:
            ux.echo(
                f"  ✗ Refusing to remove the last connector ({match!r}) — the gateway would enforce nothing.",
                err=True,
            )
            click.echo(
                "    Pass --force to fully unconfigure enforcement (DefenseClaw stays installed),",
                err=True,
            )
            click.echo(
                "    or run `defenseclaw uninstall` to remove DefenseClaw entirely.",
                err=True,
            )
            return False
        if not yes and not _remove_can_prompt(match):
            return False
        if not yes and not click.confirm(
            f"Remove the last connector {match!r} and fully unconfigure enforcement?",
            default=False,
        ):
            # Operator-initiated cancel is a clean no-op (exit 0), matching
            # the setup-add cancel path — not an error.
            click.echo("  Aborted; no changes made.")
            return True
    elif not yes and not _remove_can_prompt(match):
        return False
    elif not yes and not click.confirm(f"Remove connector {match!r}?", default=True):
        click.echo("  Aborted; no changes made.")
        return True

    if problem := _plugin_teardown_problem(cfg, match):
        ux.echo(
            f"  ✗ Cannot remove {match}: its plugin teardown is unverified ({problem}). "
            f"Preserve your edits, then run `defenseclaw setup {match} --yes --restart` "
            "and retry removal. No configuration was saved.", err=True,
        )
        return False

    setup_snapshot: _SetupConfigSnapshot | None = None
    runtime_rollback = _windows_runtime_rollback(restart)
    if runtime_rollback:
        try:
            setup_snapshot = _capture_setup_config_snapshot(cfg, capture_runtime=True)
        except OSError as exc:
            ux.echo(
                f"  ✗ Cannot establish connector removal rollback point [ref {_setup_runtime_ref(type(exc).__name__)}]",
                err=True,
            )
            return False

    # The gateway applies a connector-set change on its config reload, but a
    # new primary (guardrail.connector, claw.mode) waits for a restart.
    previous_primary = (str(getattr(gc, "connector", "") or ""), str(getattr(cfg.claw, "mode", "") or ""))

    # Drop from the multi-connector map (case-insensitive key match).
    if getattr(gc, "connectors", None):
        for key in [k for k in gc.connectors if k.lower() == match.lower()]:
            del gc.connectors[key]

    if not remaining:
        # Fully unconfigured: no connector enforces anything.
        gc.connectors = {}
        gc.connector = ""
        cfg.claw.mode = ""
    elif len(remaining) == 1:
        # Keep the surviving map entry authoritative. Collapsing to the
        # singular mirror here would silently discard per-connector policy.
        gc.connector = remaining[0]
        cfg.claw.mode = remaining[0]
    else:
        # Still multi: keep the map, repoint the primary mirror.
        primary = sorted(remaining)[0]
        gc.connector = primary
        cfg.claw.mode = primary

    try:
        cfg.save()
    except OSError as exc:
        if setup_snapshot is not None:
            _rollback_failed_connector_application(app, setup_snapshot, exc)
        ux.echo(f"  ✗ Failed to save config [ref {_setup_runtime_ref(type(exc).__name__)}]", err=True)
        return False

    ux.echo(f"  ✓ Removed connector {match!r}")
    if unshipped and removed_connectors.is_removed(match):
        # until 1.1: the gateway teardown removes what DefenseClaw wrote for
        # OpenHands/OmniGent in their configs (GAP-1892 class).
        ux.echo(
            f"  {removed_connectors.NOTICE} The gateway removes the entries DefenseClaw wrote in "
            "that agent's config and keeps the rest.",
            err=True,
        )
    elif unshipped:
        ux.echo(
            f"  ⚠ {match!r} is not a connector this DefenseClaw build ships, so DefenseClaw "
            "did not change that agent's config files. Remove any DefenseClaw hook entries "
            "there by hand; see Upgrade → Renamed and removed connectors in the docs.",
            err=True,
        )
    if remaining:
        ux.echo(f"  ✓ Remaining connector(s): {', '.join(sorted(remaining))}")
    else:
        ux.echo("  ✓ No connectors configured — DefenseClaw enforces nothing until you run `setup` again.")

    if restart:
        click.echo()
        if unshipped:
            ux.echo("  Restarting gateway so it drops the removed connector's DefenseClaw state…")
        else:
            ux.echo("  Restarting gateway so the removed connector's hooks are torn down…")
        # The set-difference teardown (WU6b) runs at gateway boot and is
        # connector-agnostic, so a plain defense-gateway bounce is the
        # precise primitive here. _restart_defense_gateway also marks the
        # restart as handled so the group result callback won't bounce
        # again.
        if not runtime_rollback:
            _restart_defense_gateway(cfg.data_dir)
        else:
            try:
                if not _restart_defense_gateway(cfg.data_dir):
                    raise OSError("gateway restart failed during connector removal")
            except Exception as exc:  # noqa: BLE001 - removal shares the Setup transaction boundary.
                if setup_snapshot is None:
                    raise click.ClickException("connector removal restart failed without rollback authority") from None
                _rollback_failed_connector_application(app, setup_snapshot, exc)
        if normalize_connector(match) == "copilot":
            _warn_leftover_copilot_managed_plugin_key()
    else:
        # Suppress the group's auto-restart result callback so --no-restart
        # is honored. A running gateway tears a removed non-primary connector
        # down on its config reload, within seconds; a new primary waits for a
        # restart, and a stopped gateway does it at its next start (GAP-2125).
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True
        click.echo()
        if unshipped:
            click.echo(
                "  --no-restart: config updated; restart defenseclaw-gateway so it drops "
                "the removed connector's DefenseClaw state."
            )
        elif previous_primary == (str(gc.connector or ""), str(cfg.claw.mode or "")):
            click.echo(
                "  --no-restart: config updated. A running defenseclaw-gateway removes the "
                "connector's hooks when it reloads the config (within seconds); a stopped "
                "one removes them when it next starts."
            )
        else:
            click.echo(
                "  --no-restart: config updated, but the removed connector's hooks are "
                "still installed until you restart defenseclaw-gateway."
            )

    if normalize_connector(match) == "claudecode":
        from defenseclaw import cowork

        # The Cowork plugin runs this connector's hook, which the teardown
        # retires, and only the user can remove an account plugin. Printed
        # after the restart: on Windows a failed restart rolls the removal
        # back, and Cowork is then still protected (cowork audit S5).
        if os.path.exists(cowork.state_path(str(cfg.data_dir))):
            click.echo()
            ux.warn("Cowork is no longer protected; remove the DefenseClaw plugin in Claude (Customize > Plugins)")

    if match == "openclaw":
        from defenseclaw.openclaw_plugin_config import openclaw_separate_user_teardown_note

        if note := openclaw_separate_user_teardown_note(cfg):
            click.echo()
            ux.warn(note)

    remaining_label = ",".join(sorted(remaining)) if remaining else "(none)"
    _log_setup_action(
        app,
        ACTION_SETUP_HOOK_CONNECTOR,
        f"connector={match} action=remove remaining={remaining_label}",
        allow_offline=not restart,
    )

    return True


@setup.command("remove")
@click.argument("connector")
@click.option(
    "--restart/--no-restart",
    default=True,
    show_default=True,
    help=(
        "Restart defenseclaw-gateway after removing the connector so its "
        "hooks are torn down via boot-time reconciliation."
    ),
)
@click.option(
    "--force",
    is_flag=True,
    help=(
        "Allow removing the LAST remaining connector, fully unconfiguring "
        "DefenseClaw enforcement (it stays installed). Use `defenseclaw "
        "uninstall` to remove DefenseClaw entirely."
    ),
)
@click.option(
    "--yes",
    "-y",
    "--non-interactive",
    "--accept-defaults",
    "yes",
    is_flag=True,
    help="Skip the confirmation prompt (aliases: --non-interactive, --accept-defaults).",
)
@pass_ctx
def setup_remove(
    app: AppContext,
    connector: str,
    restart: bool,
    force: bool,
    yes: bool,
) -> None:
    """Remove a connector from the configured set.

    The inverse of ``defenseclaw setup <connector>``: drops CONNECTOR from
    ``guardrail.connectors`` and, after a restart, lets the gateway tear
    down its hooks via set-difference reconciliation.

    Removing the last remaining connector is refused unless ``--force`` is
    given (which fully unconfigures enforcement). To take DefenseClaw off
    the machine entirely, use ``defenseclaw uninstall``.
    """
    if not _remove_connector(
        app,
        connector=connector,
        restart=restart,
        force=force,
        yes=yes,
    ):
        raise click.ClickException(f"failed to remove connector {connector!r} — see errors above")


def _make_observability_setup_command(connector: str) -> click.Command:
    """Create a ``defenseclaw setup <connector>`` hook-driven alias."""
    label = _CONNECTOR_META[connector]["label"]
    surface_name = (
        "synchronous policy plugin"
        if connector == "amp"
        else "agent lifecycle hooks"
    )
    platform = platform_support.connector_platform_support(connector)
    platform_note = (
        ""
        if platform.status == platform_support.SUPPORTED
        else (f"\n\nPlatform status on {platform_support.host_os()}: {platform.status} — {platform.reason}")
    )
    product_note = (
        "\n\nCursor scope: DefenseClaw owns only the user hook. Enterprise, Team, "
        "and Project hooks have higher precedence. DefenseClaw cannot safely detect "
        "an actual higher-priority conflict, so none is inferred. Action uses the "
        "documented event-native deny response; native human approval is unsupported."
        if connector == "cursor"
        else ""
    )
    short_help = f"Configure DefenseClaw for {label}."
    if platform.status != platform_support.SUPPORTED:
        short_help = f"{label}: {platform.status} on {platform_support.host_os()}."

    @click.command(
        connector,
        help=(
            f"Configure DefenseClaw for {label} via its {surface_name}.\n\n"
            "Configures this connector in the hook connector set so CLI/TUI "
            "scanners read that agent's documented local surfaces. Default "
            "mode is observe on first setup; a re-run keeps the current mode. "
            "Action may enable agent-native blocking/approval verdicts with "
            "--mode action on supported events. No proxy is involved in either mode."
            f"{product_note}"
            f"{platform_note}"
        ),
        short_help=short_help,
        epilog=(
            "Hook and policy connectors enforce through agent-native lifecycle "
            "verdicts (no LLM proxy). The judge/HILT/block-message options here write "
            "per-connector overrides; openclaw/zeptoclaw use the proxy backend "
            "(`setup openclaw --help`) and additionally expose proxy/scanner "
            "options that do not apply to hook connectors."
        ),
    )
    @click.option(
        "--yes",
        "-y",
        "--non-interactive",
        "--accept-defaults",
        "yes",
        is_flag=True,
        help="Skip the confirmation prompt (aliases: --non-interactive, --accept-defaults).",
    )
    @click.option(
        "--restart/--no-restart",
        default=True,
        show_default=True,
        help=(
            "Restart defenseclaw-gateway after applying changes "
            "(needed so the connector's runtime artifacts and telemetry are wired)."
        ),
    )
    @click.option(
        "--with-local-stack/--no-local-stack",
        default=False,
        show_default=True,
        help=(
            "Also bring up the bundled Prom/Loki/Tempo/Grafana stack via "
            "`defenseclaw setup local-observability up` once config is saved."
        ),
    )
    @click.option(
        "--mode",
        type=click.Choice(["observe", "action"], case_sensitive=False),
        default=None,
        help=(
            "Lifecycle policy mode. observe records only; action requests the connector's "
            "native blocking or approval verdict on supported events. Cursor action uses "
            "event-native deny and does not enable human approval. Default: observe on "
            "first setup; a re-run keeps the current mode."
        ),
    )
    @click.option(
        "--workspace",
        "--workspace-dir",
        "workspace_dir",
        default=None,
        help=_ANTIGRAVITY_WORKSPACE_OPTION_HELP if connector == "antigravity" else _WORKSPACE_OPTION_HELP,
    )
    @click.option(
        "--replace",
        is_flag=True,
        help=(
            "Replace the currently configured connector(s) with this one instead "
            "of adding alongside them. When other connectors are configured the "
            "default (and the --yes default) is to ADD; pass --replace to switch."
        ),
    )
    @click.option(
        "--rule-pack",
        type=click.Choice(["default", "strict", "permissive"]),
        default=None,
        help=(
            f"Rule-pack profile for THIS connector. In a multi-connector "
            f"install this writes a per-connector override so {label} can run "
            "a different pack than its peers (each connector scans against its "
            "own pack at boot); when it is the only connector it sets the "
            "global pack, matching `setup guardrail --rule-pack`. Omit to "
            "leave unchanged (inherits the global pack)."
        ),
    )
    @_hook_guardrail_options
    @_hermes_profile_options(connector)
    @pass_ctx
    def _cmd(
        app: AppContext,
        yes: bool,
        restart: bool,
        with_local_stack: bool,
        mode: str,
        workspace_dir: str | None,
        replace: bool,
        rule_pack: str | None,
        enable_judge: bool | None,
        judge_hook_connectors: str | None,
        human_approval: bool | None,
        hilt_min_severity: str | None,
        block_message: str | None,
        fail_mode: str | None,
        hermes_profiles: tuple[str, ...] = (),
        no_hermes_profiles: bool = False,
    ) -> None:
        _setup_observability_alias(
            app,
            connector=connector,
            yes=yes,
            restart=restart,
            with_local_stack=with_local_stack,
            mode=mode,
            workspace_dir=workspace_dir,
            replace=replace,
            rule_pack=rule_pack,
            block_message=block_message,
            fail_mode=fail_mode,
            human_approval=human_approval,
            hilt_min_severity=hilt_min_severity,
            enable_judge=enable_judge,
            judge_hook_connectors=judge_hook_connectors,
            hermes_profiles=hermes_profiles,
            no_hermes_profiles=no_hermes_profiles,
        )

    _cmd.__name__ = f"setup_{connector}"
    _cmd.__doc__ = (
        f"Configure DefenseClaw for {label} via its {surface_name}.\n\n"
        "Configures this connector in the hook connector set so CLI/TUI "
        "scanners read that agent's documented local surfaces. Default "
        "mode is observe. Action uses agent-native lifecycle verdicts on policy hits; "
        "Cursor does not enable native human approval."
        f"{product_note}"
    )
    return _cmd


for _observability_connector in (
    "hermes",
    "cursor",
    "devin",
    "copilot",
    "antigravity",
    "opencode",
    "amp",
    "kiro",
):
    setup.add_command(_make_observability_setup_command(_observability_connector))


# Claude Cowork has no connector of its own: its account plugin runs the
# Claude Code connector's hook (cmd_setup_cowork).
from defenseclaw.commands.cmd_setup_cowork import setup_cowork as _setup_cowork  # noqa: E402

setup.add_command(_setup_cowork)


# Two orthogonal facts about a connector — split deliberately so the
# wizard, doctor, and TUI can talk about each independently:
#
#   * _PROXY_BACKED_CONNECTORS — connectors whose enforcement path
#     interposes a local HTTP proxy on the LLM data path (port 4000).
#     openclaw and zeptoclaw bind the proxy listener at gateway boot
#     and route requests through Bifrost.
#
#   * _HOOK_ENFORCED_CONNECTORS — connectors whose enforcement path is
#     the agent's own hook bus (PreToolUse / UserPromptSubmit /
#     PostToolUse). The agent talks directly to its native upstream;
#     DefenseClaw observes via hooks + (where the vendor documents it)
#     native OTLP, and BLOCKS by returning a deny verdict from the
#     PreToolUse hook. ``mode=action`` IS supported on this surface —
#     it's hook-driven blocking, not proxy-driven.
#
# Action mode is supported on both surfaces. The difference is the data-path
# topology and the proxy listener binding decision. The
# observability-only label is reserved for installs where the operator
# explicitly picks mode=observe.
_PROXY_BACKED_CONNECTORS = frozenset({"openclaw", "zeptoclaw"})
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

# Kept as separate name for legibility at call sites that mean
# "supports the proxy enforcement surface".
_GUARDRAIL_SUPPORTING_CONNECTORS = _PROXY_BACKED_CONNECTORS


def connector_llm_role(connector: str) -> str:
    """Return the default ``llm_role`` for ``connector``.

    Hook-based connectors (Codex, Claude Code, ...) intercept the
    agent's outbound LLM call via a sidecar hook, so DefenseClaw only
    ever uses an LLM for the judge — ``judge_only``.

    Proxy-backed connectors (OpenClaw, ZeptoClaw) route the agent
    through DefenseClaw's gateway and can therefore either share one
    LLM for judge AND agent or split them. The safer default is
    ``judge_and_agent``; operators who want to keep their agent LLM
    untouched can still pick ``judge_only`` interactively or via
    ``setup guardrail --llm-role judge_only``.

    Unknown connectors fall back to ``judge_only`` to avoid silently
    rerouting their traffic through the proxy.
    """
    if connector in _HOOK_ENFORCED_CONNECTORS:
        return "judge_only"
    if connector in _PROXY_BACKED_CONNECTORS:
        return "judge_and_agent"
    return "judge_only"


def _echo_custom_provider_enforcement(cfg: Any) -> None:
    """Print the honest, per-connector meaning of binding a custom
    provider, keyed on the active connector's LLM traffic mode.

    This closes the UX gap where an operator binds a custom provider
    while guarding a hook connector and believes their agent now runs on
    that model. It does not: on hook connectors a custom provider only
    configures DefenseClaw's judge/aux model; the agent's own model
    calls are never routed through or inspected by DefenseClaw. Only the
    proxy connectors (OpenClaw, ZeptoClaw) enforce it on agent traffic.
    """
    active = getattr(cfg, "active_connector", None)
    connector = connector_paths.normalize(
        active() if callable(active) else getattr(cfg.guardrail, "connector", "")
    )
    if not connector:
        ux.subhead("No agent connector configured; this provider can serve DefenseClaw's judge/aux model only.")
        return
    if connector in _PROXY_BACKED_CONNECTORS:
        ux.subhead(
            f"Enforced: {connector} routes the agent's model traffic through "
            "DefenseClaw, so this custom provider can serve the agent's "
            "upstream model, the judge, or both.",
        )
    else:
        ux.warn(
            f"Judge/aux only: {connector} is a hook connector, so this custom "
            "provider configures DefenseClaw's judge/aux model only. "
            f"{connector}'s own model calls are NOT routed through or "
            "inspected by DefenseClaw.",
        )


def _setup_guardrail_connector_alias(
    app: AppContext,
    *,
    connector: str,
    yes: bool,
    non_interactive: bool,
    guard_mode: str | None,
    scanner_mode: str | None,
    cisco_endpoint: str | None,
    cisco_api_key_env: str | None,
    cisco_timeout_ms: int | None,
    guard_port: int | None,
    block_message: str | None,
    detection_strategy: str | None,
    rule_pack: str | None,
    judge_model: str | None,
    judge_api_base: str | None,
    judge_api_key_env: str | None,
    human_approval: bool | None,
    hilt_min_severity: str | None,
    restart: bool,
    replace: bool = False,
) -> None:
    """Run the full guardrail setup backend for a specific connector."""
    if connector not in _GUARDRAIL_SUPPORTING_CONNECTORS:
        raise click.ClickException(f"{connector!r} is not a guardrail-capable connector")
    _ensure_connector_available(connector)

    label = _CONNECTOR_META.get(connector, {}).get("label", connector)

    # GAP-1455: --replace switches a hook-connector install to the proxy
    # connector in one command; the gateway tears the removed ones down.
    replaced = _hook_peers_of_proxy_connector(app.cfg.guardrail, connector) if replace else []
    if not replace:
        # Refuse before the intro so a refused run never announces a
        # change it does not make (GAP-2407).
        _refuse_proxy_next_to_hook_connectors(app.cfg.guardrail, connector)

    click.echo()
    ux.echo(f"  DefenseClaw — {label} guardrail setup")
    ux.echo("  ─────────────────────────────────────────────────────────")
    click.echo()
    click.echo(f"  Sets up DefenseClaw guardrails for {label}.")
    click.echo()

    if replaced:
        click.echo(f"  --replace removes {len(replaced)} hook connector(s): {', '.join(replaced)}")
        # The gateway tears the hooks down on its next start, so say when
        # that is in every mode, not just in the prompt (GAP-2117).
        if restart:
            click.echo("  Their hooks are torn down when this setup restarts the gateway.")
        else:
            click.echo(
                "  Their hooks stay installed until the gateway restarts "
                "(--no-restart). Remove them now with: defenseclaw-gateway restart"
            )
    if not (yes or non_interactive):
        if replaced:
            question = f"  Replace them with {label}?"
            proceed = click.confirm(question, default=False)
        else:
            proceed = click.confirm(f"  Configure {label} guardrail now?", default=True)
        if not proceed:
            ux.echo("  Aborted — no changes made.")
            return

    if connector == "openclaw" and restart:
        _require_openclaw_gateway_before_setup(app)
    if connector == "openclaw":
        # The OpenClaw preflight (plugin bytes and owners, OpenClaw files,
        # the native floor) runs before anything is saved; before, a failing
        # preflight surfaced only when the restarted gateway set OpenClaw up,
        # and left it down (rel-1-0-10 GAP-0075).
        if refusal := _agent_settings_refusal(app.cfg, "openclaw", workspace_dir="", will_restart=restart):
            raise click.ClickException(refusal)

    # Take the rollback point before switching the connector below: a
    # snapshot taken afterwards restores the requested connector in memory
    # and its picked_connector hint, so a failed setup's rollback restarted
    # and labelled the connector it had just failed to apply (GAP-2473).
    try:
        prior_snapshot = _capture_setup_config_snapshot(app.cfg, capture_runtime=_windows_runtime_rollback(restart))
    except OSError as exc:
        reason, next_step = _setup_rollback_point_failure(exc)
        raise click.ClickException(f"cannot establish guardrail setup rollback point: {reason}\n{next_step}") from exc
    if connector == "openclaw":
        prior_snapshot = _with_openclaw_config_marks(prior_snapshot, app.cfg.claw.config_file)
    if replaced:
        app.cfg.guardrail.connectors = {}
    if connector == "openclaw":
        _adopt_openclaw_gateway_token(app)
        _adopt_openclaw_gateway_port(app)
    app.cfg.claw.mode = connector
    app.cfg.guardrail.connector = connector
    _write_picked_connector_hint(getattr(app.cfg, "data_dir", None), connector)

    ctx = click.get_current_context()
    ctx.invoke(
        setup_guardrail,
        disable=False,
        agent_name=connector,
        guard_mode=guard_mode,
        guard_port=guard_port,
        scanner_mode=scanner_mode,
        cisco_endpoint=cisco_endpoint,
        cisco_api_key_env=cisco_api_key_env,
        cisco_timeout_ms=cisco_timeout_ms,
        block_message=block_message,
        detection_strategy=detection_strategy,
        rule_pack=rule_pack,
        judge_model=judge_model,
        judge_api_base=judge_api_base,
        judge_api_key_env=judge_api_key_env,
        judge_provider=None,
        judge_region=None,
        judge_instance_name=None,
        llm_role=None,
        judge_inherit_from=None,
        judge_inherit_llm=None,
        judge_auth_mode=None,
        judge_bedrock_region=None,
        judge_bedrock_auth_mode=None,
        judge_bedrock_access_key_env=None,
        judge_bedrock_secret_key_env=None,
        judge_bedrock_session_token_env=None,
        judge_bedrock_profile_name=None,
        judge_bedrock_inference_profile=None,
        judge_bedrock_deployment_aliases=(),
        judge_vertex_project_id=None,
        judge_vertex_region=None,
        judge_vertex_auth_mode=None,
        judge_vertex_service_account_json_env=None,
        judge_azure_endpoint=None,
        judge_azure_api_version=None,
        judge_azure_auth_mode=None,
        judge_azure_deployment_aliases=(),
        judge_tls_ca_cert_file=None,
        judge_insecure_skip_verify=False,
        human_approval=human_approval,
        hilt_min_severity=hilt_min_severity,
        restart=restart,
        non_interactive=True,
        _prior_snapshot=prior_snapshot,
    )


def _refuse_proxy_next_to_hook_connectors(gc, connector: str) -> None:
    """Fail when a proxy connector is set up next to configured hook connectors.

    GAP-1178: the gateway's multi-connector mode is hook-only, so pinning
    OpenClaw/ZeptoClaw while ``guardrail.connectors`` lists hook connectors
    left the proxy connector out of the active roster: setup exited 0, no
    plugin was written, and the agent ran unprotected. Refuse instead.
    """
    peers = _hook_peers_of_proxy_connector(gc, connector)
    if not peers:
        return
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    from defenseclaw.platform_support import uses_guardrail_proxy

    why = (
        "is proxy-backed and cannot run next to hook connectors"
        if uses_guardrail_proxy(connector)
        else "runs alone in this release (OpenClaw native hooks next to other connectors are not supported yet)"
    )
    raise click.ClickException(
        f"{label} {why}, and this install has "
        f"{len(peers)} configured ({', '.join(peers)}). No changes made. To switch this install "
        f"to {label} and remove them, run 'defenseclaw setup {connector} --replace' (or remove "
        "them one at a time with 'defenseclaw setup remove <connector>')."
    )


def _guarded_proxy_connector(gc) -> str:
    """The proxy-backed connector this install guards, or ``""`` (GAP-2426)."""
    if not getattr(gc, "enabled", False):
        return ""
    single = normalize_connector((getattr(gc, "connector", "") or "").strip())
    return single if single in _PROXY_BACKED_CONNECTORS else ""


def _refuse_guardrail_for_connector_not_set_up(cfg, connector: str) -> None:
    """Fail when ``setup guardrail --connector X`` names a connector the roster lacks.

    GAP-0371: on an install whose ``guardrail.connectors`` roster held only
    Codex, ``--connector claudecode`` repointed ``guardrail.connector`` without
    adding Claude Code to the roster, and the gateway's restart dropped the
    Codex hook registration while status still listed Codex. ``setup
    <connector>`` adds a connector to the roster (or replaces it with
    ``--replace``); this command tunes one that is on it. A single-connector
    install without a roster still has its singular configured connector;
    proxy connectors keep their own rules.
    """
    gc = cfg.guardrail
    roster = {normalize_connector(name) for name in (gc.connectors or {}) if name.strip()}
    if not roster and cfg.has_connector_configured():
        from defenseclaw import config as cfg_mod

        # An unsaved default config mentions OpenClaw only through its loader
        # default; there is no registered connector to switch away from yet.
        default_openclaw = (
            not gc.connector.strip()
            and normalize_connector(cfg.claw.mode) == "openclaw"
            and not cfg_mod.config_path().exists()
        )
        if not default_openclaw:
            roster.add(cfg.active_connector())
    if not roster:
        return
    if connector in roster or connector in _PROXY_BACKED_CONNECTORS:
        return
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    slug = "claude-code" if connector == "claudecode" else connector
    raise click.ClickException(
        f"{label} is not set up here (set up: {', '.join(sorted(roster))}), so setup guardrail has no "
        f"{label} guardrail to configure. No changes made. Add it next to them with "
        f"'defenseclaw setup {slug}' (or switch to it with 'defenseclaw setup {slug} --replace'), "
        "then run this again."
    )


def _refuse_hook_setup_over_proxy_connector(connector: str, proxy: str) -> None:
    """Fail when a hook connector setup would silently replace a proxy connector."""
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    proxy_label = _CONNECTOR_META.get(proxy, {}).get("label", proxy)
    slug = "claude-code" if connector == "claudecode" else connector
    raise click.ClickException(
        f"this install guards {proxy_label}, which is proxy-backed and cannot run next to hook "
        f"connectors: setting up {label} would remove the DefenseClaw plugin from {proxy_label} "
        f"and leave it unguarded. No changes made. To switch this install to {label}, run "
        f"'defenseclaw setup {slug} --replace'."
    )


def _refuse_hook_switch_over_proxy(gc, connector: str | None) -> None:
    """Refuse switching a guarded OpenClaw/ZeptoClaw install to a hook connector.

    GAP-2455: ``init --connector`` rebuilt the install around the hook
    connector, which removed the DefenseClaw plugin from the proxy connector
    and left it unguarded. Like ``setup <connector>`` (GAP-2426) and
    ``setup guardrail``/``quickstart`` (GAP-2452), it refuses with no changes
    and points at the explicit ``--replace`` switch.
    """
    wanted = normalize_connector((connector or "").strip())
    if not wanted or wanted == "none" or wanted in _PROXY_BACKED_CONNECTORS:
        return
    proxy = _sole_guarded_proxy_connector(gc)
    if proxy:
        _refuse_hook_setup_over_proxy_connector(wanted, proxy)


def _sole_guarded_proxy_connector(gc) -> str:
    """The guarded proxy connector when no hook connector runs next to it, else ``""``."""
    proxy = _guarded_proxy_connector(gc)
    if not proxy:
        return ""
    roster = {normalize_connector(n) for n in (getattr(gc, "connectors", None) or {}) if (n or "").strip()}
    return "" if roster - {proxy} else proxy


def _configured_sole_guarded_proxy_connector() -> str:
    """:func:`_sole_guarded_proxy_connector` for the saved config (GAP-2455)."""
    from defenseclaw import config as cfg_mod

    try:
        if not os.path.exists(cfg_mod.config_path()):
            return ""
        cfg_mod.require_v8_config()
        cfg = cfg_mod.load()
    except Exception:  # noqa: BLE001 - the first-run flow reports config errors itself.
        return ""
    return _sole_guarded_proxy_connector(cfg.guardrail)


def _refuse_hook_switch_over_configured_proxy(connector: str | None) -> None:
    """:func:`_refuse_hook_switch_over_proxy` against the saved config (GAP-2455)."""
    wanted = normalize_connector((connector or "").strip())
    if not wanted or wanted == "none" or wanted in _PROXY_BACKED_CONNECTORS:
        return
    proxy = _configured_sole_guarded_proxy_connector()
    if proxy:
        _refuse_hook_setup_over_proxy_connector(wanted, proxy)


def _refuse_hook_set_over_configured_proxy(connectors) -> None:
    """Refuse a set of hook connectors over a guarded proxy with one message (GAP-2476).

    ``init --observe-all``/``--action-connectors``/discovery can pick several
    hook connectors; the refusal names all of them instead of the first one.
    """
    wanted: list[str] = []
    for connector in connectors:
        name = normalize_connector((connector or "").strip())
        if name and name != "none" and name not in _PROXY_BACKED_CONNECTORS and name not in wanted:
            wanted.append(name)
    if len(wanted) <= 1:
        _refuse_hook_switch_over_configured_proxy(wanted[0] if wanted else None)
        return
    proxy = _configured_sole_guarded_proxy_connector()
    if not proxy:
        return
    proxy_label = _CONNECTOR_META.get(proxy, {}).get("label", proxy)
    labels = sorted(_CONNECTOR_META.get(name, {}).get("label", name) for name in wanted)
    names = ", ".join(labels[:-1]) + f" and {labels[-1]}"
    raise click.ClickException(
        f"this install guards {proxy_label}, which is proxy-backed and cannot run next to hook "
        f"connectors: setting up {names} would remove the DefenseClaw plugin from {proxy_label} "
        f"and leave it unguarded. No changes made. To switch this install to hook connectors, run "
        f"'defenseclaw setup <connector> --replace' for one of them, then run this init command "
        f"again to add the rest."
    )

def _hook_peers_of_proxy_connector(gc, connector: str) -> list[str]:
    """Hook connectors configured next to a proxy-backed *connector*.

    GAP-2067: ``init --connector hermes`` records a single hook connector in
    ``guardrail.connector`` with an empty ``guardrail.connectors`` map, so the
    single value counts as a configured peer too.
    """
    if connector not in _PROXY_BACKED_CONNECTORS:
        return []
    names = {normalize_connector(name) for name in (getattr(gc, "connectors", None) or {}) if name.strip()}
    single = (getattr(gc, "connector", "") or "").strip()
    if single:
        names.add(normalize_connector(single))
    return sorted(name for name in names if name in _HOOK_ENFORCED_CONNECTORS)


def _adopt_openclaw_gateway_token(app: AppContext) -> None:
    """Save OpenClaw's gateway token as the OpenClaw credential (GAP-1179, R-TOK).

    The gateway presents OPENCLAW_GATEWAY_TOKEN only to the OpenClaw
    WebSocket. When OpenClaw was onboarded after DefenseClaw the saved copy is
    outdated, so it is refreshed from openclaw.json before the restart and the
    first connect uses it. The DefenseClaw master (DEFENSECLAW_GATEWAY_TOKEN)
    is a separate value that the OpenClaw account never holds; it does not
    change here, except that a master still equal to the OpenClaw token (a
    1.0.9 adoption copied it under both names) is replaced by a new one.
    """
    detected = (_detect_openclaw_gateway_token(app.cfg.claw.config_file, cfg=app.cfg) or "").strip()
    if not detected:
        return
    data_dir = app.cfg.data_dir
    # The token a running gateway loaded: an older one may still run on a
    # master equal to the OpenClaw token, which resolved_token() skips.
    previous = os.environ.get(_GATEWAY_TOKEN_ENV, "").strip() or app.cfg.gateway.resolved_token()
    if os.environ.get(_OPENCLAW_GATEWAY_TOKEN_ENV, "").strip() != detected:
        _save_secret_to_dotenv(_OPENCLAW_GATEWAY_TOKEN_ENV, detected, data_dir)
        click.echo("  Saved the OpenClaw gateway token from openclaw.json as OPENCLAW_GATEWAY_TOKEN.")
    if _ensure_master_gateway_token(data_dir, openclaw_token=detected):
        keep_running_gateway_token(app.logger, data_dir, previous, app.cfg.gateway.resolved_token())
        click.echo("  Generated a separate DefenseClaw gateway token (DEFENSECLAW_GATEWAY_TOKEN).")


def _openclaw_json_gateway_port(openclaw_config_file: str) -> int | None:
    """gateway.port from a local-mode openclaw.json, or None when it sets none."""
    from defenseclaw.config import _read_openclaw_config

    oc = _read_openclaw_config(openclaw_config_file)
    gw = oc.get("gateway") if isinstance(oc, dict) else None
    if not isinstance(gw, dict) or gw.get("mode", "local") != "local" or "port" not in gw:
        return None
    try:
        port = int(gw["port"])
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _adopt_openclaw_gateway_port(app: AppContext) -> None:
    """Dial the OpenClaw gateway on the port openclaw.json sets (GAP-1524).

    OpenClaw onboarded after DefenseClaw (``openclaw onboard --gateway-port``)
    listens where openclaw.json says, while gateway.port kept the 18789
    default: the sidecar then dialed the wrong port forever. Like the token,
    a local OpenClaw gateway's port is read from openclaw.json.
    """
    gw = app.cfg.gateway
    if (gw.host or "127.0.0.1") not in ("127.0.0.1", "localhost", "::1"):
        return
    port = _openclaw_json_gateway_port(app.cfg.claw.config_file)
    if port is None or port == gw.port:
        return
    click.echo(f"  Using the OpenClaw gateway port from openclaw.json: {port} (was {gw.port}).")
    gw.port = port


_OPENCLAW_PRESETUP_WAIT_SECONDS = 30


def _require_openclaw_gateway_before_setup(app: AppContext) -> None:
    """Fail before any write when OpenClaw's own gateway is not running (GAP-0973).

    Setup registers the plugin and then needs OpenClaw's gateway to load it.
    With that gateway down the run could only fail after openclaw.json carried
    DefenseClaw's entries, and the rollback restarts DefenseClaw's gateway on
    the restored configuration, which writes them again when that
    configuration already names OpenClaw. A stopped gateway that has a service
    is started here (the restart the setup would do anyway); a gateway that
    still does not answer leaves every file as it was.
    """
    gw = app.cfg.gateway
    host = gw.host or "127.0.0.1"
    if host not in ("127.0.0.1", "localhost", "::1"):
        return
    port = _openclaw_json_gateway_port(app.cfg.claw.config_file) or gw.port
    if _openclaw_gateway_healthy(host, port):
        return
    import time

    _restart_openclaw_gateway()
    deadline = time.monotonic() + _OPENCLAW_PRESETUP_WAIT_SECONDS
    while not _openclaw_gateway_healthy(host, port):
        if time.monotonic() >= deadline:
            break
        time.sleep(1)
    else:
        return
    raise click.ClickException(
        f"The OpenClaw gateway is not running (nothing answers at {host}:{port}). Start it with "
        "`openclaw gateway run` (or `openclaw gateway restart`), then run the same setup command again. "
        "No changes made."
    )


def _make_guardrail_connector_setup_command(connector: str) -> click.Command:
    """Create ``defenseclaw setup openclaw|zeptoclaw`` aliases."""
    label = _CONNECTOR_META[connector]["label"]
    platform = platform_support.connector_platform_support(connector)
    platform_note = (
        ""
        if platform.status == platform_support.SUPPORTED
        else (f"\n\nPlatform status on {platform_support.host_os()}: {platform.status} — {platform.reason}")
    )
    short_help = f"Configure {label} guardrail setup."
    if platform.status != platform_support.SUPPORTED:
        short_help = f"{label}: {platform.status} on {platform_support.host_os()}."

    @click.command(
        connector,
        help=(
            f"Configure DefenseClaw guardrail for {label}.\n\n"
            "Configures the proxy-backed connector selection, then runs the "
            "same backend as `defenseclaw setup guardrail --connector ...`."
            f"{platform_note}"
        ),
        short_help=short_help,
    )
    @click.option("--yes", "-y", "yes", is_flag=True, help="Skip confirmation prompt.")
    @click.option("--non-interactive", "--accept-defaults", is_flag=True, help="Alias for --yes.")
    @click.option(
        "--mode",
        "guard_mode",
        type=click.Choice(["observe", "action"]),
        default=None,
        help="Guardrail mode.",
    )
    @click.option("--scanner-mode", type=click.Choice(["local", "remote", "both"]), default=None, help="Scanner mode.")
    @click.option("--cisco-endpoint", default=None, help="Cisco AI Defense API endpoint.")
    @click.option("--cisco-api-key-env", default=None, help="Env var name holding Cisco AI Defense API key.")
    @click.option("--cisco-timeout-ms", type=int, default=None, help="Cisco AI Defense timeout (ms).")
    @click.option("--port", "guard_port", type=int, default=None, help="Guardrail proxy port.")
    @click.option("--block-message", default=None, help="Custom block message.")
    @click.option(
        "--detection-strategy",
        type=click.Choice(["regex_only", "regex_judge", "judge_first"]),
        default=None,
        help="Detection strategy.",
    )
    @click.option(
        "--rule-pack",
        type=click.Choice(["default", "strict", "permissive"]),
        default=None,
        help="Guardrail rule-pack profile.",
    )
    @click.option("--judge-model", default=None, help="LLM judge model.")
    @click.option("--judge-api-base", default=None, help="LLM judge API base URL.")
    @click.option("--judge-api-key-env", default=None, help="Env var name for judge API key.")
    @click.option("--human-approval/--no-human-approval", default=None, help="Enable or disable human approval.")
    @click.option(
        "--hilt-min-severity",
        type=click.Choice(_HILT_MIN_SEVERITIES, case_sensitive=False),
        default=None,
        help="Minimum severity that asks for human approval.",
    )
    @click.option("--restart/--no-restart", default=True, show_default=True, help="Restart gateway after setup.")
    @click.option(
        "--replace",
        is_flag=True,
        help=(
            f"Switch to {label}: remove every configured hook connector (it cannot run next to them). "
            "Asks first unless --yes is given."
        ),
    )
    @pass_ctx
    def _cmd(
        app: AppContext,
        yes: bool,
        non_interactive: bool,
        guard_mode: str | None,
        scanner_mode: str | None,
        cisco_endpoint: str | None,
        cisco_api_key_env: str | None,
        cisco_timeout_ms: int | None,
        guard_port: int | None,
        block_message: str | None,
        detection_strategy: str | None,
        rule_pack: str | None,
        judge_model: str | None,
        judge_api_base: str | None,
        judge_api_key_env: str | None,
        human_approval: bool | None,
        hilt_min_severity: str | None,
        restart: bool,
        replace: bool,
    ) -> None:
        if cisco_api_key_env is not None:
            # Refuse a pasted key before the alias writes anything (GAP-2579).
            cisco_api_key_env = _validated_api_key_env_name(cisco_api_key_env, "'--cisco-api-key-env'")
        if judge_api_key_env is not None:
            judge_api_key_env = _validated_api_key_env_name(
                judge_api_key_env, "'--judge-api-key-env'", DEFENSECLAW_LLM_KEY_ENV
            )
        _setup_guardrail_connector_alias(
            app,
            connector=connector,
            yes=yes,
            non_interactive=non_interactive,
            guard_mode=guard_mode,
            scanner_mode=scanner_mode,
            cisco_endpoint=cisco_endpoint,
            cisco_api_key_env=cisco_api_key_env,
            cisco_timeout_ms=cisco_timeout_ms,
            guard_port=guard_port,
            block_message=block_message,
            detection_strategy=detection_strategy,
            rule_pack=rule_pack,
            judge_model=judge_model,
            judge_api_base=judge_api_base,
            judge_api_key_env=judge_api_key_env,
            human_approval=human_approval,
            hilt_min_severity=hilt_min_severity,
            restart=restart,
            replace=replace,
        )

    _cmd.__name__ = f"setup_{connector}"
    return _cmd


for _guardrail_connector in ("openclaw", "zeptoclaw"):
    setup.add_command(_make_guardrail_connector_setup_command(_guardrail_connector))


@setup.command("notifications")
@click.argument(
    "action",
    type=click.Choice(("on", "off", "status"), case_sensitive=False),
    required=False,
)
@click.option(
    "--yes",
    "-y",
    "--non-interactive",
    "--accept-defaults",
    "yes",
    is_flag=True,
    help=(
        "Skip the interactive confirmation prompt and accept the "
        "default answer. Required for non-TTY callers (CI, scripts, "
        "TUI shell-outs); without it the command may hang waiting "
        "on stdin when invoked without an explicit on/off/status "
        "argument."
    ),
)
@click.option(
    "--restart/--no-restart",
    default=True,
    show_default=True,
    help=(
        "Restart defenseclaw-gateway after toggling. The notification "
        "dispatcher is built once at sidecar boot from "
        "``notifications.*`` so a flip without restart leaves the "
        "previous state in effect for the running process. Use "
        "``--no-restart`` only when the sidecar is offline; the "
        "``setup`` group's auto-restart hook will not double-bounce "
        "the gateway because this command marks the restart as "
        "handled."
    ),
)
@pass_ctx
def setup_notifications(
    app: AppContext,
    action: str | None,
    yes: bool,
    restart: bool,
) -> None:
    """Toggle user-session desktop notifications for blocks and HITL approvals.

    \b
    DefenseClaw can surface a desktop notification whenever a hook,
    guardrail verdict, or asset policy blocks a tool call, or when a
    Human-in-the-Loop approval is pending in the chat / TUI. The
    notification is informational only — clicking it does not approve
    or deny anything; the operator still replies in the existing
    chat/CLI surface.
    \b
    With no argument this command is a one-shot Y/n onboarding
    prompt:
    \b
      Show desktop notifications for blocks and approval requests? [Y/n]
    \b
    Use ``on`` / ``off`` to flip ``notifications.enabled`` directly,
    and ``status`` to print the resolved configuration without
    mutating it.
    \b
    Examples:
      defenseclaw setup notifications
      defenseclaw setup notifications on
      defenseclaw setup notifications off --yes
      defenseclaw setup notifications status
    """
    cfg = app.cfg
    nc = cfg.notifications
    current = bool(nc.enabled)
    capability = desktop_notification_capability()

    normalized = action.strip().lower() if action else None

    if normalized == "status":
        ux.section("Notifications state")
        click.echo(f"    {ux.dim('configured (notifications.enabled):')} {'ON' if current else 'OFF'}")
        effective = capability.effective_enabled(current)
        click.echo(f"    {ux.dim('native desktop delivery:')} {'ACTIVE' if effective else 'INACTIVE'}")
        if not capability.supported:
            ux.echo(f"    {ux.dim('capability:')} UNSUPPORTED — {capability.unsupported_reason}")
            if current:
                click.echo("    Legacy configured ON is retained, but native desktop delivery is not active.")
            click.echo("    Delivery failures use a labelled terminal fallback; they are never desktop success.")
        click.echo(f"    {ux.dim('block_enforced:')} {'on' if nc.block_enforced else 'off'}")
        click.echo(f"    {ux.dim('block_would_block:')} {'on' if nc.block_would_block else 'off'}")
        click.echo(f"    {ux.dim('hitl_approval:')} {'on' if nc.hitl_approval else 'off'}")
        click.echo(f"    {ux.dim('sources.hook:')} {'on' if nc.sources.hook else 'off'}")
        click.echo(f"    {ux.dim('sources.guardrail:')} {'on' if nc.sources.guardrail else 'off'}")
        click.echo(f"    {ux.dim('sources.asset_policy:')} {'on' if nc.sources.asset_policy else 'off'}")
        click.echo(f"    {ux.dim('dedup_window:')} {nc.dedup_window or '30s'}")
        click.echo(f"    {ux.dim('max_per_minute:')} {nc.max_per_minute}")
        return

    if not capability.supported and normalized != "off":
        raise click.ClickException(capability.unsupported_reason)

    if normalized in ("on", "off"):
        desired = normalized == "on"
    else:
        # No explicit action -> interactive Y/n onboarding prompt.
        # ``--yes`` short-circuits to the prompt's default (True).
        if yes:
            desired = True
        else:
            desired = click.confirm(
                "  Show desktop notifications for blocks and approval requests?",
                default=True,
            )

    if desired == current:
        state = "ON" if current else "OFF"
        ux.echo(f"  • Notifications are already {state}; nothing to change.")
        return

    nc.enabled = desired

    try:
        cfg.save()
    except OSError as exc:
        nc.enabled = current
        ux.err(f"Failed to save config: {exc}")
        raise click.ClickException("config save failed") from exc

    ux.ok(f"notifications.enabled set to {desired!s} ({'ON' if desired else 'OFF'})")

    if restart:
        ux.subhead("Restarting gateway so the notification dispatcher picks up the new state...")
        # _restart_defense_gateway sets the per-context "restart
        # already handled" flag, so the setup group's
        # _auto_restart_sidecar_after_setup result callback won't
        # bounce the gateway a second time after this one returns.
        _restart_services(
            cfg.data_dir,
            cfg.gateway.host,
            cfg.gateway.port,
            connector=cfg.active_connector(),
            connectors=cfg.active_connectors(),
        )
    else:
        # Operator opted out of the restart explicitly; suppress the
        # group-level auto-restart hook too so the operator sees one
        # consistent "do it yourself" message instead of the hook
        # contradicting us by bouncing the gateway anyway.
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True
        ux.warn(
            "Skipped restart (--no-restart). The running sidecar still "
            "uses the previous notification state. Restart manually:"
        )
        ux.subhead("   defenseclaw-gateway restart")

    _log_setup_action(
        app,
        ACTION_SETUP_NOTIFICATIONS_TOGGLE,
        f"enabled={desired!s}",
        allow_offline=not restart,
    )


# ``setup notifications`` is already a one-shot command (action is a
# positional argument, not a subgroup) so we can't attach
# ``set <key> <value>`` to it without breaking the existing
# ``defenseclaw setup notifications on`` form. A flat sibling command
# keeps the new surface discoverable (``setup --help`` lists it next
# to ``notifications``) and avoids click's argument-vs-subcommand
# parsing ambiguity.
_NOTIFICATION_SLOTS: dict[str, tuple[str, str]] = {
    # slot name (operator-typed)  ->  (object_path, attr)
    # Categories (event types) live on the NotificationsConfig itself.
    "block_enforced": ("", "block_enforced"),
    "block_would_block": ("", "block_would_block"),
    "hitl_approval": ("", "hitl_approval"),
    # Sources live on the nested NotificationSourceFilter struct.
    "sources.hook": ("sources", "hook"),
    "sources.guardrail": ("sources", "guardrail"),
    "sources.asset_policy": ("sources", "asset_policy"),
    # Friendlier short forms for the source toggles. Keep both so
    # ``--help`` callers and operators copying from ``status`` output
    # land on a working invocation either way.
    "hook": ("sources", "hook"),
    "guardrail": ("sources", "guardrail"),
    "asset_policy": ("sources", "asset_policy"),
}


@setup.command("notifications-set")
@click.argument(
    "slot",
    type=click.Choice(sorted(set(_NOTIFICATION_SLOTS.keys())), case_sensitive=False),
)
@click.argument(
    "value",
    type=click.Choice(("on", "off"), case_sensitive=False),
)
@click.option(
    "--restart/--no-restart",
    default=True,
    show_default=True,
    help=(
        "Restart defenseclaw-gateway after the toggle. The notifier "
        "dispatcher reads its filters at sidecar boot, so a flip "
        "without restart leaves the running process on the previous "
        "filter set."
    ),
)
@pass_ctx
def setup_notifications_set(
    app: AppContext,
    slot: str,
    value: str,
    restart: bool,
) -> None:
    """Toggle a single notifications category or source.

    ``slot`` is one of the dotted paths below; ``value`` is ``on`` or
    ``off``. The master switch (``notifications.enabled``) is left
    alone — use ``defenseclaw setup notifications on/off`` for that.

    \b
    Categories (event types):
      block_enforced       Real blocks (default: on).
      block_would_block    Observe-mode would-block / would-ask toasts (default: off).
      hitl_approval        Human-in-the-loop prompts (default: on).

    \b
    Sources (subsystem of origin):
      sources.hook         Per-tool hooks (claude_code / codex / ...).
      sources.guardrail    Guardrail verdicts.
      sources.asset_policy Skill / MCP allow-list blocks.

    \b
    Examples:
      defenseclaw setup notifications-set sources.hook off
      defenseclaw setup notifications-set hitl_approval on --no-restart
      defenseclaw setup notifications-set guardrail off  # short form
    """
    cfg = app.cfg
    nc = cfg.notifications

    obj_path, attr = _NOTIFICATION_SLOTS[slot.lower()]
    target = nc if not obj_path else getattr(nc, obj_path)
    current = bool(getattr(target, attr))
    desired = value.lower() == "on"

    if current == desired:
        ux.subhead(
            f"notifications.{slot} already {value.lower()}; nothing to change.",
        )
        return

    setattr(target, attr, desired)
    try:
        cfg.save()
    except OSError as exc:
        ux.err(f"Failed to save config: {exc}")
        raise click.ClickException("config save failed") from exc

    ux.ok(f"notifications.{slot} = {value.lower()}")
    if not nc.enabled:
        # The dispatcher checks the master switch first, so flipping a
        # sub-toggle with the master OFF is harmless but invisible —
        # surface that so operators don't think their change had no
        # effect.
        ux.warn(
            "notifications.enabled is OFF — this toggle won't have any "
            "user-visible effect until you run "
            "`defenseclaw setup notifications on`.",
        )

    if restart:
        ux.subhead("Restarting gateway so the dispatcher picks up the new filter…")
        _restart_services(
            cfg.data_dir,
            cfg.gateway.host,
            cfg.gateway.port,
            connector=cfg.active_connector(),
            connectors=cfg.active_connectors(),
        )
    else:
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True
        ux.subhead(
            "Skipped restart (--no-restart). Run `defenseclaw-gateway restart` when ready.",
        )

    _log_setup_action(
        app,
        ACTION_SETUP_NOTIFICATIONS_SET,
        f"slot={slot} value={value.lower()}",
        allow_offline=not restart,
    )


# ``setup registry`` — discoverable shortcut that drops the operator
# straight into the registry wizard. The full ``defenseclaw registry``
# group remains the canonical surface for non-onboarding flows
# (``add`` / ``edit`` / ``sync`` / ...); this wrapper exists so a
# first-time operator working through ``defenseclaw setup --help``
# doesn't have to know that registries live in their own top-level
# group.
@setup.command("registry")
@click.pass_context
def setup_registry(ctx: click.Context) -> None:
    """Register an external skill / MCP catalog (interactive wizard).

    Wraps ``defenseclaw registry wizard`` so first-run operators
    discover the registry feature inside ``defenseclaw setup --help``.
    For non-interactive usage and the full subcommand surface
    (``add`` / ``edit`` / ``sync`` / ``approve`` / ``reject`` /
    ``test`` / ``list`` / ``show`` / ``remove`` / ``require``), use
    the top-level ``defenseclaw registry`` group directly.
    """
    # Lazy import to avoid pulling the registry HTTP / YAML deps into
    # setup commands that don't need them, and to dodge a potential
    # circular import (cmd_registry imports config -> ... -> setup
    # in some lint configurations).
    from defenseclaw.commands.cmd_registry import wizard_cmd

    return ctx.invoke(wizard_cmd)


def execute_guardrail_setup(
    app: AppContext,
    *,
    save_config: bool = True,
    workspace_dir: str | None = None,
) -> tuple[bool, list[str]]:
    """Run guardrail setup steps.

    Returns (success, warnings).  When *save_config* is False the caller
    is responsible for calling ``app.cfg.save()`` (used by ``init`` which
    saves once at the end).

    All connector-specific setup (plugin install, config patching, hook
    scripts, subprocess shims/sandbox) is handled by the Go gateway's
    ``Connector.Setup()`` at sidecar startup. This function only persists
    the Python-side config; config.yaml is the sole runtime source.
    """
    gc = app.cfg.guardrail
    warnings: list[str] = []
    connector_name = gc.connector or app.cfg.active_connector()
    if connector_name in _CONNECTOR_NAMES:
        app.cfg.claw.mode = connector_name
    workspace = _configure_connector_workspace(app.cfg, workspace_dir)

    click.echo()

    def _tool_display(m: dict) -> str:
        tool_mode = m["tool_mode"]
        return "pre-execution + response-scan" if tool_mode == "both" else tool_mode

    actives = list(app.cfg.active_connectors()) if hasattr(app.cfg, "active_connectors") else [connector_name]
    if len(actives) > 1:
        # All connectors are peers — confirm every one rather than singling
        # out a primary. (claw.mode above is only a back-compat mirror.)
        ux.ok(f"Connectors: {', '.join(actives)}")
        for c in actives:
            m = _CONNECTOR_META.get(c, {})
            if m:
                policy = _subprocess_policy_display(c, m)
                ux.ok(f"  [{c}] tool inspection: {_tool_display(m)}; subprocess policy: {policy}")
            else:
                ux.ok(f"  [{c}] plugin connector")
    else:
        meta = _CONNECTOR_META.get(connector_name, {})
        if meta:
            ux.ok(f"Connector: {meta.get('label', connector_name)} ({connector_name})")
            ux.ok(f"Tool inspection: {_tool_display(meta)}")
            ux.ok(f"Subprocess policy: {_subprocess_policy_display(connector_name, meta)}")
            if connector_name == "openclaw":
                from defenseclaw.openclaw_plugin_config import openclaw_separate_user_notes

                for note in openclaw_separate_user_notes(app.cfg):
                    ux.warn(note)
        else:
            ux.ok(f"Connector: {connector_name} (plugin)")

    ux.ok("Connector setup will run automatically when the gateway starts")
    if workspace:
        ux.ok(f"Workspace root pinned: {workspace}")
    else:
        ux.ok("Scope: global user config (no workspace pinned)")

    # --- Save DefenseClaw config ---
    if save_config:
        try:
            app.cfg.save()
            ux.ok(f"Config saved to {config_path_for_data_dir(app.cfg.data_dir)}")
        except OSError as exc:
            ux.err(f"Failed to save config: {exc}")
            warnings.append("Config not saved — settings will be lost on next run")

    return True, warnings


def _effective_detection_strategy(gc, connector: str) -> str:
    """The detection strategy that runs for *connector*, as guardrail status shows it.

    A judge strategy runs as regex_only while the judge is off (or not
    selected for the connector); the summary printed the configured
    regex_judge instead (GAP-1647).
    """
    from defenseclaw.commands.cmd_guardrail import _scan_value

    return _scan_value(gc, connector)


def _prompt_hook_fail_mode(gc) -> None:
    """Ask for the gateway-outage choice and save only a typed answer.

    Centralized so every entry point (initial setup, mode change,
    observability-only flow) emits the same wording. Typing 1 or 2 saves
    ``gc.hook_fail_mode`` as the user's explicit choice; Enter keeps what is
    there (a saved choice, or none, so the policy tier decides).
    """
    ux.section("Hook fail mode")
    ux.subhead("How hooks behave when the gateway is down before it answers.")
    click.echo()
    ux.echo("    " + ux.bold("[1] open  ") + " — allow the tool/prompt with a warning and audit entry")
    click.echo("                 " + ux.dim("A stopped gateway lets calls that policy blocks run."))
    ux.echo(
        "    "
        + ux.bold("[2] closed")
        + " — block supported events while the gateway is down"
    )
    click.echo("                 " + ux.dim("Strict policy and managed installs default to closed."))
    click.echo()
    click.echo(
        "  "
        + ux.dim(
            "Note: DEFENSECLAW_STRICT_AVAILABILITY=1 additionally forces "
            "transport and missing-token failures closed, even when this "
            "choice is open."
        )
    )
    # Only a typed choice is saved (owner decision 2026-10-23). Enter keeps
    # what is there: a saved choice, or none, so the policy tier keeps
    # deciding and a later switch to strict still closes the outage.
    saved = str(getattr(gc, "hook_fail_mode", "") or "").strip().lower()
    if not getattr(gc, "_hook_fail_mode_saved", bool(saved)):
        saved = ""
    keep = f"keep {saved}" if saved else "keep the policy default"
    fail_choice = click.prompt(
        f"  Select hook fail mode (1, 2, or Enter to {keep})",
        type=click.Choice(["", "1", "2"]),
        default="",
        show_choices=False,
        show_default=False,
    )
    if fail_choice:
        gc.hook_fail_mode = "open" if fail_choice == "1" else "closed"


def _apply_judge_runtime_defaults(gc) -> None:
    gc.judge.injection = True
    gc.judge.pii = True
    gc.judge.pii_prompt = True
    gc.judge.pii_completion = True
    # Data-exfiltration judge runs alongside injection + PII on every prompt.
    gc.judge.exfil = True
    # Completion-side strategy defaults to regex_only (no judge latency).
    if not getattr(gc, "detection_strategy_completion", None):
        gc.detection_strategy_completion = "regex_only"


def _judge_unconfigured_warning(cfg, judge_llm) -> str:
    """A warning when the judge is on but has no model or no stored key, else "".

    Setup exits 0 either way; this names what is missing and the step that
    fixes it (GAP-2363).
    """
    missing = []
    if not (judge_llm.model or "").strip():
        missing.append("model")
    if judge_llm.needs_api_key():
        key = judge_llm.resolved_api_key()
        if not key:
            from defenseclaw import credentials

            key = credentials.resolve(judge_llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV, cfg.data_dir).value.strip()
        if not key:
            missing.append("API key")
    if not missing:
        return ""
    return (
        f"The LLM judge is on but has no {' and no '.join(missing)}, so it cannot review anything yet. "
        "Run 'defenseclaw setup llm' to set the model, then 'defenseclaw keys set "
        f"{judge_llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV}' for the key."
    )


def _judge_llm_credentials(resolved) -> str:
    """Name what the judge LLM authenticates with (an env var, AWS auth, or nothing)."""
    if resolved.needs_api_key():
        return resolved.api_key_env or DEFENSECLAW_LLM_KEY_ENV
    if resolved.bedrock is not None:
        return f"AWS {resolved.bedrock.auth_mode}"
    return "none needed"


def _guardrail_summary_hook_fail_mode(cfg, connector: str) -> str:
    """The gateway-outage mode the setup summary shows for ``connector`` (GAP-1963).

    It is the mode the hooks use (:meth:`GuardrailConfig.effective_hook_outage_fail_mode`),
    never the raw ``hook_fail_mode`` field, which reads ``closed`` in memory
    when nothing is saved. On a per-user install with no saved choice the row
    also says that the policy tier decides. A disabled connector and a
    proxy-backed one (no hooks) read as ``guardrail status`` shows them
    (GAP-1963 R6-F1).
    """
    gc = cfg.guardrail
    if not (gc.enabled and gc.effective_enabled(connector)):
        return "disabled (no hooks)"
    if normalize_connector(connector) in PROXY_CONNECTORS:
        from defenseclaw.fail_mode import proxy_model_outage_mode, proxy_outage_summary

        return proxy_outage_summary(proxy_model_outage_mode(cfg, connector), connector)
    mode = gc.effective_hook_outage_fail_mode(connector)
    entry = (gc.connectors or {}).get(connector)
    saved = bool(entry is not None and str(entry.hook_fail_mode or "").strip()) or bool(
        getattr(gc, "_hook_fail_mode_saved", False) and str(gc.hook_fail_mode or "").strip()
    )
    if saved or cfg.managed_outside_secure_client() or gc.secure_client_hook_fail_modes():
        return mode
    return f"{mode} (not saved; the {gc.hook_policy_tier(connector)} policy tier decides)"


def _legacy_guardrail_llm_rows(gc) -> list[tuple[str, str]]:
    """The proxy-lane guardrail.{model,model_name,api_key_env} rows that are set.

    Hook connectors leave them empty, and three empty rows read as a missing
    model (GAP-2056).
    """
    return [
        (key, val)
        for key, val in (
            ("guardrail.model", gc.model),
            ("guardrail.model_name", gc.model_name),
            ("guardrail.api_key_env", gc.api_key_env),
        )
        if val
    ]


def _prompt_judge_model_config(
    app: AppContext,
    gc,
    *,
    _pending_secrets: list[_PendingGuardrailSecret] | None = None,
) -> None:
    """Prompt for the judge LLM with the same wizard as ``setup llm --role judge``.

    The answers go to ``guardrail.judge.llm`` (v5). An LLM that already
    resolves for the judge (``setup llm --role judge`` or the unified block) is
    offered first. The deprecated v4 ``guardrail.judge.{model,api_base,
    api_key_env}`` fields are cleared; ``config.load()`` already copied them
    into ``guardrail.judge.llm``.
    """
    ux.subhead("These LLM settings are shared by all connectors with judge enabled.")

    resolved = app.cfg.resolve_llm("guardrail.judge")
    usable = bool(resolved.model) and (bool(resolved.resolved_api_key()) or not resolved.needs_api_key())
    reuse = False
    if usable:
        credentials = _judge_llm_credentials(resolved)
        click.echo("  The judge can use the LLM already configured:")
        click.echo(f"    model:       {resolved.model}")
        if resolved.base_url:
            click.echo(f"    base URL:    {resolved.base_url}")
        click.echo(f"    credentials: {credentials}")
        click.echo()
        reuse = click.confirm("  Use this LLM for the judge?", default=True)

    if reuse:
        ux.echo(f"  ✓ Judge will use {resolved.model}.")
    else:
        _configure_llm(
            app.cfg,
            app.cfg.data_dir,
            target_path="guardrail.judge",
            _pending_secrets=_pending_secrets,
        )
    gc.judge.model = ""
    gc.judge.api_base = ""
    gc.judge.api_key_env = ""

    click.echo()
    if click.confirm("  Configure fallback models?", default=bool(gc.judge.fallbacks)):
        fallbacks: list[str] = []
        for i in range(1, 6):
            fb = click.prompt(f"    Fallback model {i} (blank to finish)", default="", show_default=False)
            if not fb:
                break
            fallbacks.append(fb)
        gc.judge.fallbacks = fallbacks
    else:
        gc.judge.fallbacks = []

    _apply_judge_runtime_defaults(gc)

    # Share a custom judge key into the v5 top-level LLM block only when that
    # block is otherwise unset, matching the guardrail wizard's existing rule.
    judge_key_env = gc.judge.llm.api_key_env
    custom_judge_key = (
        judge_key_env
        and judge_key_env != DEFENSECLAW_LLM_KEY_ENV
        and judge_key_env != (app.cfg.llm.api_key_env or DEFENSECLAW_LLM_KEY_ENV)
    )
    if custom_judge_key and not app.cfg.llm.api_key_env:
        if click.confirm(
            f"  Use {judge_key_env} as the shared LLM key for all scanners too?",
            default=True,
        ):
            app.cfg.llm.api_key_env = judge_key_env


def _interactive_guardrail_setup(
    app: AppContext,
    gc,
    *,
    agent_name: str | None = None,
    default_mode: str | None = None,
    human_approval: bool | None = None,
    hilt_min_severity: str | None = None,
    _pre_mutation_selection=None,
    _pending_secrets: list[_PendingGuardrailSecret] | None = None,
) -> bool:
    # ``default_mode`` is ``setup guardrail --mode``: it preselects the mode
    # prompt instead of being dropped by the interactive path.
    # Snapshot the entry-point ``gc.enabled`` BEFORE any prompt mutates
    # it. The wizard flips ``gc.enabled = True`` after the operator
    # confirms enabling, which means by the time we reach the fail-mode
    # prompt block below the live value no longer tells us whether we
    # are configuring this guardrail for the first time. Without this
    # snapshot the previous ``not bool(gc.mode)`` heuristic was dead
    # code (mode defaults to "observe", never empty) and a fresh-install
    # operator who accepted the default observe mode would never be
    # asked about hook_fail_mode — directly contradicting the
    # operator-defined fail-mode contract.
    was_initial_setup = not bool(gc.enabled)

    ux.section("LLM Guardrail Setup")
    click.echo()
    click.echo("  " + ux.bold("Scans every LLM prompt and response for:"))
    ux.echo("    • " + ux.dim("Prompt injection and jailbreak attempts"))
    ux.echo("    • " + ux.dim("Secrets, API keys, and credentials"))
    ux.echo("    • " + ux.dim("PII leakage (names, emails, SSNs, credit cards)"))
    ux.echo(
        "    • "
        + ux.dim("Data exfiltration: credential-file reads (/etc/passwd, ~/.ssh, ~/.aws), out-of-band channels")
    )
    click.echo()

    # --- Step 0: Connector selection ---
    #
    # The singular "which agent framework?" picker only makes sense at
    # bootstrap (nothing configured yet). Once one or more connectors are
    # active, this command edits PROCESS-GLOBAL guardrail policy (rule
    # pack, HILT, scanner, judge, redaction) that applies to ALL of them,
    # so re-asking a single-connector question is misleading — picking one
    # would only re-point the back-compat primary pointer, not reconfigure
    # the fleet. We therefore run the picker only when nothing is
    # configured AND the operator didn't pass an explicit --connector/
    # --agent override. Connector add/switch stays the job of
    # `setup <connector>`.
    #
    # ``was_initial_setup`` (sampled above, before gc.enabled is flipped)
    # guards the openclaw-default bootstrap: a default "openclaw" with the
    # guardrail never enabled is NOT a real configuration, so the first-
    # ever run still shows the picker.
    configured = _configured_connector_set(gc)
    active_connectors = [] if was_initial_setup else configured
    # A default uninstall turns the guardrail off but keeps the connectors
    # (guardrail.connectors). Turning it back on covers all of them, so say
    # so and skip the first-run picker (GAP-1753).
    resuming_kept = bool(was_initial_setup and getattr(gc, "connectors", None) and configured)
    if resuming_kept:
        active_connectors = configured
    is_multi = len(active_connectors) >= 2
    if agent_name and agent_name in _CONNECTOR_META:
        if _pre_mutation_selection is not None:
            _pre_mutation_selection((agent_name,))
        gc.connector = agent_name
        click.echo()
        _print_connector_info(gc.connector)
        click.echo()
    elif active_connectors:
        if _pre_mutation_selection is not None:
            _pre_mutation_selection(tuple(active_connectors))
        # Global-policy edit across the existing fleet — skip the picker
        # and leave the current primary pointer untouched.
        names = ", ".join(active_connectors)
        click.echo()
        if resuming_kept:
            click.echo(
                "  "
                + ux.dim(
                    f"Turning protection back on for {len(active_connectors)} configured connector(s): {names}."
                )
            )
        else:
            click.echo(
                "  "
                + ux.dim(
                    f"Editing global guardrail policy for {len(active_connectors)} configured connector(s): {names}."
                )
            )
        # Only steer toward per-connector mode when there's genuinely more
        # than one connector — a single active connector still gets the
        # (meaningful, unambiguous) observe/action prompt below, so the
        # guidance would otherwise contradict the prompt we're about to show.
        if is_multi:
            click.echo(
                "  "
                + ux.dim(
                    "Per-connector enforcement mode is managed via "
                    "`defenseclaw setup <connector> --mode observe|action`."
                )
            )
        click.echo()
    else:
        selected_connector = _select_connector_interactive(
            gc.connector or app.cfg.active_connector(),
            data_dir=getattr(app.cfg, "data_dir", None),
        )
        if _pre_mutation_selection is not None:
            # After a default uninstall the guardrail is off but the kept
            # connectors stay configured, and the version check covers all of
            # them; the exact OpenCode selection must cover the same set, or
            # setup aborted with "exact OpenCode selection was not recorded"
            # (GAP-1695).
            kept = sorted(name for name in (getattr(gc, "connectors", None) or {}) if (name or "").strip())
            _pre_mutation_selection(tuple(dict.fromkeys((selected_connector, *kept))))
        gc.connector = selected_connector
        click.echo()
        _print_connector_info(gc.connector)
        click.echo()

    # Codex and Claude Code are hook-enforced — they go through the
    # same mode-prompt flow as the other hook connectors below. The
    # earlier "observability-only vs. guardrail proxy" fork has been
    # retired with the proxy data path; the only remaining question
    # is observe vs. action, which the standard mode prompt asks.

    model_name = gc.model_name or gc.model or ""
    if model_name:
        click.echo(f"  Detected LLM:  {model_name}")
    proxy_port = gc.port or 4000
    if gc.connector in _HOOK_ENFORCED_CONNECTORS:
        # Reach into ``cfg.gateway`` defensively — the wizard is also
        # exercised by tests against a SimpleNamespace cfg that may
        # not carry the gateway sub-config. Falling back to the
        # canonical default (18970) keeps the message accurate
        # everywhere it is rendered.
        gateway_cfg = getattr(app.cfg, "gateway", None)
        api_port = getattr(gateway_cfg, "api_port", 18970) if gateway_cfg else 18970
        ux.echo(
            f"  API port:      {api_port} "
            "(hook endpoint — PreToolUse deny is the enforcement surface; "
            "no LLM proxy binding)"
        )
    else:
        click.echo(f"  Proxy port:    {proxy_port} (traffic rerouted automatically)")
    click.echo()

    if not click.confirm("  Enable guardrail?", default=True):
        gc.enabled = False
        return False

    gc.enabled = True

    if is_multi:
        # Per-connector mode is the source of truth in multi-connector mode;
        # ask once across the active set instead of writing the legacy global
        # gc.mode. When --connector scoped this guardrail run, only that peer is
        # offered here; bare setup guardrail covers the full active set.
        mode_targets = [agent_name] if agent_name and agent_name in active_connectors else list(active_connectors)
        connector_modes = _prompt_batch_connector_modes(
            mode_targets,
            gc,
            default_mode=default_mode,
        )
        mode_changed = _write_per_connector_modes(gc, connector_modes)
    else:
        ux.section("Enforcement mode")
        ux.subhead("Rule/regex scanning applies in both modes.")
        ux.echo(
            "    "
            + ux.bold("[1] observe")
            + " — scan and report findings, never block "
            + ux.dim("(recommended to start)")
        )
        ux.echo("    " + ux.bold("[2] action ") + " — scan and block/confirm when policy requires")
        # The one active connector may carry its own mode (setup <connector>
        # --mode action writes a per-connector override): offer that mode as
        # the default and keep the override in step with the choice, so
        # pressing Enter never turns an action connector into observe.
        mode_connector = active_connectors[0] if len(active_connectors) == 1 else gc.connector
        override = None
        current_mode = gc.mode
        if mode_connector:
            try:
                override = _existing_connector_override(gc, mode_connector)
                if hasattr(gc, "effective_mode"):
                    current_mode = gc.effective_mode(mode_connector)
            except Exception:  # noqa: BLE001 - an unknown name keeps the global mode.
                override = None
        current_mode = current_mode or "observe"
        mode_default = "1" if (default_mode or current_mode) == "observe" else "2"
        mode_choice = click.prompt(
            "  Select mode",
            type=click.Choice(["1", "2"]),
            default=mode_default,
        )
        new_mode = "observe" if mode_choice == "1" else "action"
        mode_changed = new_mode != current_mode
        gc.mode = new_mode
        if override is not None and str(getattr(override, "mode", "") or "").strip():
            override.mode = new_mode

    # Hook fail-mode prompt. Asked on initial setup OR when the
    # operator just flipped between observe and action — those are
    # the moments where the operator is actively making policy-
    # posture decisions and most likely to want to revisit the
    # delivery/response fallback. Otherwise we leave the existing value
    # alone (operator can change it later via
    # `defenseclaw guardrail fail-mode <open|closed>`).
    #
    # ``was_initial_setup`` is sampled at the very top of this function
    # (snapshot of ``gc.enabled`` before the wizard flips it true) — we
    # cannot use the live ``gc.mode`` value here because the dataclass
    # default is "observe" rather than empty, which made the previous
    # detection dead code on every realistic fresh install.
    if was_initial_setup or mode_changed:
        _prompt_hook_fail_mode(gc)

    # Human-In-the-Loop (HILT). Hoisted out of the "Configure
    # advanced options?" branch so operators see the question on
    # every guardrail setup that *can* fire approvals — i.e.,
    # action mode. The previous wiring buried HILT under an opt-in
    # "advanced" gate (default N), which meant first-time users
    # who walked through the wizard never got asked unless they
    # already knew HILT existed and discovered it from docs.
    #
    # Skipped when ``gc.mode == "observe"``: HILT only fires in
    # action mode, so prompting in observe mode is just noise that
    # misleads operators about what their answer does. Their
    # previously-saved ``gc.hilt`` block stays intact for the day
    # they later flip to action via this same wizard or via
    # ``defenseclaw setup <connector> --mode action``.
    #
    # ``_configure_hilt_interactive`` itself emits the
    # action-mode-only short-circuit message when called outside
    # action mode — but we deliberately avoid calling it for
    # observe so the wizard stays terse for the (common) observe-
    # mode operator. The verbose "this is action-only" message
    # was useful when the call lived under "Advanced options" and
    # the operator had explicitly opted in; here, asking and
    # immediately printing "never mind" would feel like a bug.
    # HILT (human approval) is process-global but only fires for
    # action-mode connectors. In multi-connector mode the singular
    # gc.mode is just a back-compat default, so gate on whether ANY
    # configured connector resolves to action mode; otherwise fall back
    # to the singular mode for the bootstrap/single-connector path.
    if is_multi:
        hilt_action_connectors = [c for c in active_connectors if (gc.effective_mode(c) or "").strip() == "action"]
        if agent_name:
            hilt_action_connectors = [c for c in hilt_action_connectors if c == agent_name]
        hilt_applicable = bool(hilt_action_connectors)
    else:
        hilt_action_connectors = None
        hilt_applicable = gc.mode == "action"
    if hilt_applicable:
        _configure_hilt_interactive(
            gc,
            action_connectors=hilt_action_connectors,
            target_connector=agent_name,
            flag_enabled=human_approval,
            flag_min_severity=hilt_min_severity,
        )

    ux.section("Scanner engine")
    ux.echo(
        "    " + ux.bold("[1] local ") + "  — built-in pattern matching, no network calls " + ux.dim("(fastest)")
    )
    ux.echo(
        "    "
        + ux.bold("[2] remote")
        + "  — Cisco AI Defense cloud API "
        + ux.dim("(higher accuracy, requires API key)")
    )
    sm_current = gc.scanner_mode or "local"
    if sm_current == "both":
        sm_current = "local"
    sm_default = "1" if sm_current == "local" else "2"
    sm_choice = click.prompt(
        "  Select engine",
        type=click.Choice(["1", "2"]),
        default=sm_default,
    )
    gc.scanner_mode = "local" if sm_choice == "1" else "remote"

    if gc.scanner_mode in ("remote", "both"):
        ux.section("Cisco AI Defense Configuration")
        aid = app.cfg.cisco_ai_defense
        aid.endpoint = click.prompt(
            "  API endpoint",
            default=aid.endpoint,
        )
        cisco_key_env = aid.api_key_env or "CISCO_AI_DEFENSE_API_KEY"
        try:
            _validated_api_key_env_name(cisco_key_env)
        except click.BadParameter:
            # A key saved here by an older build is neither shown nor offered (GAP-2579).
            cisco_key_env = "CISCO_AI_DEFENSE_API_KEY"
        env_val = os.environ.get(cisco_key_env, "")
        if env_val:
            click.echo(f"  API key env var: {cisco_key_env} ({_mask(env_val)})")
        else:
            click.echo(f"  API key env var: {cisco_key_env} (not set)")
            click.echo(f"    Set it before starting: export {cisco_key_env}=your-key")
        aid.api_key_env = _prompt_cisco_api_key_env_name(cisco_key_env)
        aid.timeout_ms = click.prompt(
            "  Timeout (ms)",
            default=aid.timeout_ms,
            type=int,
        )

    gc.port = proxy_port

    # --- LLM Judge section ---
    #
    # The judge is a gateway-side verification layer that runs on
    # inspectable payloads. Proxy connectors can still opt in here directly;
    # hook connectors only see judge choices for connectors currently in action
    # mode, so the wizard does not imply observe-mode judge enforcement.
    ux.section("Optional LLM judge")
    ux.subhead("Uses an LLM to verify detections and catch novel attacks.")
    ux.subhead("Works with any OpenAI-compatible API (Bifrost, OpenAI, Anthropic, etc.)")
    click.echo()
    click.echo("  " + ux.bold("Three judge kinds run on every prompt when enabled:"))
    ux.echo("    • " + ux.dim("injection — overrides / jailbreaks (kind=injection)"))
    ux.echo("    • " + ux.dim("pii       — names, emails, SSNs, secrets (kind=pii)"))
    ux.echo("    • " + ux.dim("exfil     — credential-file reads & out-of-band channels (kind=exfil)"))
    click.echo("  " + ux.dim("Tool calls additionally run the tool_injection judge."))
    click.echo()

    hook_judge_scope = [
        c
        for c in (mode_targets if is_multi else [gc.connector or app.cfg.active_connector()])
        if c in _HOOK_ENFORCED_CONNECTORS
    ]
    judge_targets = [
        c for c in hook_judge_scope if (gc.effective_mode(c) if hasattr(gc, "effective_mode") else gc.mode) == "action"
    ]

    if hook_judge_scope and not judge_targets:
        _prune_judge_gate_to_action_scope(gc, hook_judge_scope)
        click.echo("  " + ux.dim("LLM judge: skipped because no selected connector is in action mode."))
    else:
        judge_kwargs = {"preserve_outside_targets": True} if agent_name and is_multi else {}
        _prompt_guardrail_judge_enablement(gc, judge_targets, **judge_kwargs)
    if not getattr(gc, "detection_strategy", None):
        gc.detection_strategy = "regex_only"
    if not getattr(gc, "detection_strategy_completion", None):
        gc.detection_strategy_completion = "regex_only"
    if gc.judge.enabled:
        if not getattr(gc, "detection_strategy_completion", None):
            gc.detection_strategy_completion = "regex_only"

        # Connector-aware LLM role branching.
        #
        # Hook-based connectors (Codex, Claude Code, …) keep their own
        # agent LLM — DefenseClaw only uses an LLM for the judge. Proxy-
        # backed connectors (OpenClaw, ZeptoClaw) can either share one
        # LLM for judge + agent or split them. We surface the decision
        # here so saved configs declare intent rather than relying on
        # implicit defaults.
        default_role = gc.llm_role or connector_llm_role(gc.connector or "")
        if connector_llm_role(gc.connector or "") == "judge_only":
            ux.echo(
                "  "
                + ux.dim(
                    "This connector uses its own LLM — DefenseClaw will use the LLM "
                    "you configure here only for the judge."
                )
            )
            gc.llm_role = "judge_only"
        else:
            click.echo("  " + ux.bold("How should DefenseClaw use the LLM?"))
            ux.echo(
                "    "
                + ux.bold("[1] Judge only          ")
                + ux.dim("— keep your existing agent LLM, use DefenseClaw only for the judge")
            )
            ux.echo(
                "    "
                + ux.bold("[2] Judge AND agent     ")
                + ux.dim("— route the agent's LLM through DefenseClaw too (recommended)")
            )
            role_default = "2" if default_role == "judge_and_agent" else "1"
            role_choice = click.prompt(
                "  Select role",
                type=click.Choice(["1", "2"]),
                default=role_default,
            )
            gc.llm_role = "judge_only" if role_choice == "1" else "judge_and_agent"
            click.echo()

        _apply_judge_runtime_defaults(gc)
        click.echo()
        _prompt_judge_model_config(
            app,
            gc,
            _pending_secrets=_pending_secrets,
        )

    if bool(gc.judge.enabled):
        click.echo()

    if click.confirm("  Configure advanced options?", default=False):
        gc.port = click.prompt("  Guardrail proxy port", default=gc.port, type=int)
        if gc.mode == "action":
            click.echo()
            if gc.block_message:
                preview = gc.block_message[:80] + ("..." if len(gc.block_message) > 80 else "")
                click.echo(f'  Current block message: "{preview}"')
            else:
                click.echo('  Default block message: "I\'m unable to process this request. DefenseClaw detected..."')
            if click.confirm("  Use a custom block message?", default=bool(gc.block_message)):
                gc.block_message = click.prompt("  Block message", default=gc.block_message or "")
            else:
                gc.block_message = ""
        # NOTE: HILT was previously asked here. As of the
        # always-ask-when-action change it lives inline in
        # ``_interactive_guardrail_setup`` right after the hook
        # fail-mode prompt, so we don't double-prompt under
        # advanced. Operators who want to revisit HILT specifically
        # can re-run ``defenseclaw setup guardrail`` (no flag
        # needed) and walk through to the action-mode block.

    return True


def _disable_guardrail(app: AppContext, gc, *, restart: bool = False) -> None:
    connector_name = gc.connector or app.cfg.active_connector()
    meta = _CONNECTOR_META.get(connector_name, {})

    click.echo()
    click.echo("  Disabling LLM guardrail...")
    if meta:
        click.echo(f"  Connector: {meta.get('label', connector_name)} ({connector_name})")

    gc.enabled = False

    try:
        app.cfg.save()
        ux.echo("  ✓ Config saved (guardrail.enabled = false)")
    except OSError as exc:
        ux.echo(f"  ✗ Failed to save config: {exc}")
        click.echo("    Guardrail may re-enable on next run")

    # Restart the gateway so it runs conn.Teardown() — the sidecar checks
    # guardrail.enabled on boot and calls Teardown instead of Setup when
    # disabled. This restores agent configs (hooks, api_base, plugins,
    # shims) to their pre-DefenseClaw state.
    click.echo()
    click.echo("  Restarting gateway to run connector teardown...")
    _restart_services(
        app.cfg.data_dir,
        app.cfg.gateway.host,
        app.cfg.gateway.port,
        connector=connector_name,
    )
    ux.echo(f"  ✓ {meta.get('label', connector_name)} connector teardown complete")
    click.echo()

    if app.logger:
        app.logger.log_action(ACTION_SETUP_GUARDRAIL, "config", f"disabled connector={connector_name}")


# ---------------------------------------------------------------------------
# Service restart helpers
# ---------------------------------------------------------------------------


def _is_pid_alive(pid_file: str) -> bool:
    """Check whether the process recorded in ``pid_file`` is alive.

    Delegates to :func:`defenseclaw.process_liveness.pid_file_alive`, which
    probes liveness correctly on every OS. The previous inline
    ``os.kill(pid, 0)`` check reported a live gateway as dead on Windows
    (signal 0 is not a liveness probe there), which made
    ``setup --restart`` no-op against the running daemon.

    This predicate is observation only. A positive result never authenticates
    the recorded process or authorizes lifecycle mutation; control paths must
    independently prove gateway identity and custody.
    """
    from defenseclaw.process_liveness import pid_file_alive

    return pid_file_alive(pid_file)


def _gateway_pid_generation_marker(data_dir: str) -> bytes | None:
    """Capture the stable PID-record bytes for one gateway generation."""

    try:
        return read_regular_file_no_follow(
            gateway_pid_path(data_dir),
            max_bytes=_GATEWAY_PID_GENERATION_MAX_BYTES,
        )
    except OSError:
        return None


def _gateway_api_config(data_dir: str) -> Any | None:
    try:
        cfg = load_config(data_dir=data_dir)
        gateway = cfg.gateway
        from defenseclaw.logger import _gateway_api_host

        host = _gateway_api_host(cfg)
        port = int(getattr(gateway, "api_port", 18970) or 18970)
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    if not isinstance(host, str) or not host.strip() or not 1 <= port <= 65535:
        return None
    return cfg


def _read_defense_gateway_health_once(
    cfg: Any,
    *,
    timeout: float,
) -> dict[str, Any] | None:
    # Setup uses this document to decide whether a replacement gateway is
    # ready. Bind the request to the configured gateway's accepted socket, as
    # Doctor does for audit-store and lifecycle decisions.
    from defenseclaw.commands.cmd_doctor import _gateway_health_probe

    code, body = _gateway_health_probe(
        cfg,
        timeout=timeout,
        response_limit=1 << 20,
        allow_truncation=False,
        bypass_proxy=True,
    )
    if code != 200:
        return None
    try:
        health = _json.loads(body)
        return health if isinstance(health, dict) else None
    except (TypeError, ValueError):
        return None


def _gateway_runtime_generation_before_restart(data_dir: str) -> _GatewayRuntimeGeneration:
    """Snapshot enough live evidence to distinguish the replacement API."""

    pid_marker = _gateway_pid_generation_marker(data_dir)
    started_at: str | None = None
    # Without a PID record this data home has no generation to retire. Avoid
    # probing an ambient/default API endpoint that may belong to a different
    # installation while preparing a fresh start.
    config_path = config_path_for_data_dir(data_dir)
    gateway_cfg = (
        _gateway_api_config(data_dir)
        if pid_marker is not None and os.path.isfile(config_path)
        else None
    )
    if gateway_cfg is not None:
        health = _read_defense_gateway_health_once(gateway_cfg, timeout=0.5)
        raw_started_at = health.get("started_at") if health is not None else None
        if isinstance(raw_started_at, str) and raw_started_at.strip():
            started_at = raw_started_at.strip()
    # Capture this after the old health probe. A replacement sidecar admitted
    # by the lifecycle call below must have constructed its health state no
    # earlier than this boundary.
    return _GatewayRuntimeGeneration(pid_marker, started_at, time.time())


def _preflight_opencode_plugin_folder() -> None:
    """Reject an unsafe OpenCode plugin folder before setup writes config."""
    from defenseclaw.connector_paths import (
        connector_config_files,
        opencode_custody_text,
        opencode_unsafe_plugin_paths,
    )

    if unsafe := opencode_unsafe_plugin_paths(connector_config_files("opencode")[:1]):
        advice = opencode_custody_text(unsafe)
        kind = "folder" if os.path.isdir(unsafe[0]) else "file"
        raise click.ClickException(
            f"OpenCode plugin {kind} {advice.named} {advice.why}; {advice.action} and retry setup. No changes made."
        )


def _restart_services(
    data_dir: str,
    oc_host: str = "127.0.0.1",
    oc_port: int = 18789,
    connector: str = "",
    connectors: list[str] | None = None,
    wait_for_connector_ready: bool = False,
    start_if_stopped: bool = True,
    title: str = "Restarting services",
    summary_exclude: frozenset[str] = frozenset(),
    teardown: bool = False,
    required_connectors: frozenset[str] = frozenset(),
    notice_connectors: list[str] | None = None,
) -> None:
    """Restart defenseclaw-gateway and, when OpenClaw is the selected
    connector, restart the OpenClaw gateway too so it picks up the
    freshly-registered defenseclaw plugin. Other connectors manage
    their own processes; defenseclaw-gateway is the only process we
    always need to bounce.

    ``connector`` selects the single connector whose post-restart hint is
    shown (and, for OpenClaw, whether its own gateway is bounced). For a
    GLOBAL change on a multi-connector install (e.g. ``guardrail hilt`` with no
    ``--connector``), pass the full active set as ``connectors`` so the
    hook-bus hint names every affected connector instead of just the primary —
    the gateway restart itself is always global regardless.

    Avarice F-0142/F-0143: a failed gateway restart is fatal. We collect
    every restart failure and raise a ``ClickException`` at the end so the
    setup command exits non-zero (fail closed) instead of reporting
    success while the gateway is down and hooks fail open.

    ``start_if_stopped=False`` preserves the setup result callback's policy
    of never starting a gateway the operator deliberately stopped.

    ``title`` labels the step (a rollback restart says so, GAP-1808).
    ``summary_exclude`` names connectors left out of the closing roster line
    because they stay disabled (GAP-1809); the restart itself is unchanged.
    ``teardown`` marks a ``guardrail disable`` restart: the closing line says
    the hooks were removed instead of announcing enforcement (GAP-1985).
    ``notice_connectors`` limits restore notices to connectors selected by
    this setup; a global setup reports notices for every active connector."""
    ux.section(title)
    ctx = click.get_current_context(silent=True)
    if ctx is not None:
        ctx.meta.pop(_CONFIG_WRITE_REMEDY_KEY, None)

    # Names of services whose restart failed; non-empty ⇒ fail the command.
    failed: list[str] = []
    # OpenClaw restart failed but its gateway answers (GAP-0744); the note that
    # the config is kept is printed at the end, only if nothing else failed.
    kept_note_pending = False

    hook_targets = sorted(
        {
            normalize_connector(name)
            for name in ((connectors or []) if connectors else [connector])
            if name and normalize_connector(name) in _HOOK_ENFORCED_CONNECTORS
        }
    )
    wait_targets = (
        _hook_runtime_wait_targets(hook_targets, data_dir, connector)
        if wait_for_connector_ready and hook_targets
        else []
    )
    connector_state_before = (
        _active_connector_state_marker(data_dir) if wait_for_connector_ready and wait_targets else None
    )
    if wait_for_connector_ready and wait_targets:
        hook_contract_lock_before, hook_contract_publications_before = _hook_contract_lock_progress_baseline(
            data_dir,
            set(wait_targets),
        )
    else:
        hook_contract_lock_before, hook_contract_publications_before = None, {}
    gateway_generation_before = (
        _gateway_runtime_generation_before_restart(data_dir) if wait_for_connector_ready and hook_targets else None
    )

    must_converge = required_connectors or frozenset({normalize_connector(connector)})
    if wait_for_connector_ready and not teardown and title != _ROLLBACK_RESTART_TITLE and "opencode" in must_converge:
        _preflight_opencode_plugin_folder()

    gateway_restarted = (
        _restart_defense_gateway(
            data_dir,
            previous_generation=gateway_generation_before,
        )
        if start_if_stopped
        else _restart_defense_gateway(
            data_dir,
            start_if_stopped=False,
            previous_generation=gateway_generation_before,
        )
    )
    if not gateway_restarted:
        failed.append("defenseclaw-gateway")

    if gateway_restarted and "opencode" in {connector, *(connectors or [])}:
        # OpenCode V2's background server keeps the plugin it loaded (rel-1-0-6
        # GAP-0026). Restarted once the new gateway serves, before the runtime
        # wait, so that wait sees the plugin the restarted server loads.
        from defenseclaw import opencode_service

        opencode_binary = opencode_service.account_binary(data_dir)
        if not teardown:
            # Its default port is shared by every account on a computer
            # (GAP-0053); set before the restart so the server moves now.
            opencode_service.report_port(opencode_service.ensure_account_port())
        opencode_service.report(
            opencode_service.restart_if_running(opencode_binary),
            what="runs the plugin as it is now",
        )

    connector_runtime_pending_reload = False
    # Peers the restarted gateway refused: setup skipped them, so they are
    # not guarded now and the closing roster line leaves them out (GAP-2013).
    runtime_skipped: frozenset[str] = frozenset()
    registration_checked = bool(wait_for_connector_ready and wait_targets and gateway_restarted)
    if registration_checked:
        readiness_label = "connector runtime"
        click.echo(f"  {readiness_label}: waiting for verified setup...", nl=False)
        readiness_kwargs: dict[str, Any] = {}
        # The connector this run is for must converge or fail; only its
        # peers may be skipped.
        unverified_peers: frozenset[str] = frozenset()
        if len(wait_targets) > 1 and connector:
            readiness_kwargs["required"] = set(must_converge)
            unverified_peers = _unverified_setup_peers() - must_converge
            if unverified_peers:
                readiness_kwargs["unverified"] = unverified_peers
        if title == _ROLLBACK_RESTART_TITLE:
            readiness_kwargs["accept_agent_settings_refusals"] = True
        readiness = _wait_for_connector_runtime(
            data_dir,
            wait_targets,
            connector_state_before,
            hook_contract_lock_before,
            previous_lock_publications=hook_contract_publications_before,
            require_gateway_health=True,
            **readiness_kwargs,
        )
        if readiness:
            # Prove that the healthy API is the replacement generation, not an
            # old process that remained reachable while runtime files changed.
            # A peer the restarted gateway refused was skipped by the runtime
            # wait; the API never reports it running either (GAP-1710).
            runtime_skipped = frozenset(getattr(readiness, "skipped", frozenset()))
            not_expected = unverified_peers | runtime_skipped
            if not _wait_for_defense_gateway_api(
                data_dir,
                previous_generation=gateway_generation_before,
                expected_connectors=[name for name in wait_targets if name not in not_expected],
            ):
                readiness = _ConnectorRuntimeReadiness(
                    False,
                    invariant="gateway-generation",
                    detail="replacement gateway API did not become ready",
                )
        diagnostic = ": ".join(
            value
            for value in (
                getattr(readiness, "connector", ""),
                getattr(readiness, "invariant", ""),
                getattr(readiness, "detail", ""),
            )
            if value
        )
        if readiness and getattr(readiness, "invariant", "") == "pending-reload":
            connector_runtime_pending_reload = getattr(readiness, "connector", "") or True
            # Plain words, not the doctor detail with its internal state
            # names (--passive, live=false) (GAP-1782).
            click.echo(f" ! ({_pending_reload_hint(getattr(readiness, 'connector', ''))})")
        elif readiness:
            ux.echo(" ✓")
        else:
            ux.echo(f" ✗{f' ({diagnostic})' if diagnostic else ''}")
            if "registration-launcher-digest-missing" in diagnostic:
                # The native launcher is gone; setup cannot put it back (GAP-0378).
                from defenseclaw.hook_integrity import LAUNCHER_REINSTALL_STEP

                _note_gateway_launcher_missing()
                click.echo(f"  {_LAUNCHER_MISSING_RESTART_TEXT}: {LAUNCHER_REINSTALL_STEP}.")
            failed.append(f"{readiness_label} readiness")
    # A settings file this setup put back or recreated (GAP-0581). Said every
    # time, also when the step did not wait for the connector runtime (a
    # `setup hermes` run said nothing then, GAP-0333).
    if hook_targets and not teardown:
        # A connector setup restarts the shared gateway, but its result is
        # about the selected connector. A peer's earlier restore notice is
        # reported when that peer is set up (or by a global setup).
        notice_targets = (
            sorted({normalize_connector(name) for name in notice_connectors} & set(hook_targets))
            if notice_connectors is not None
            else hook_targets
        )
        agent_config_notice.wait_for_put_back(data_dir, notice_targets)
        for note in agent_config_notice.put_back_notes(data_dir, notice_targets):
            ux.warn(note)
        if notice_connectors is not None and "hermes" in notice_targets:
            # Hook entries a Hermes setup kept: the gateway words this in its own log, which this command does
            # not show. A global change that bounces the gateway does not repeat it.
            from defenseclaw.doctor_hooks import hermes_kept_hook_note

            kept_note = hermes_kept_hook_note(data_dir, connector_paths.hermes_config_path())
            if kept_note:
                ux.warn(kept_note)

    # Multi-connector global change: every active hook connector is affected
    # by the gateway bounce, so enumerate them rather than naming the primary.
    hook_multi = [c for c in (connectors or []) if c in _HOOK_ENFORCED_CONNECTORS]
    if failed and connector != "openclaw":
        # GAP-1508: a failed restart must not end with a line that reads as
        # "protection is current"; the error below says what to run. The
        # OpenClaw path below still restarts its own gateway first.
        click.echo()
        _fail_if_restart_failed(failed)
    if connector != "openclaw" and len(hook_multi) > 1:
        excluded = summary_exclude | runtime_skipped
        names = ", ".join(sorted(c for c in hook_multi if c not in excluded))
        shown = [c for c in hook_multi if c not in excluded]
        roster = f"{_count_label(len(shown))} ({names})"
        if teardown:
            ux.subhead(
                f"{roster}: guardrail hooks removed; DefenseClaw no longer enforces policy for them."
                if shown
                else "No hook connectors were left to tear down."
            )
        elif connector_runtime_pending_reload == "opencode":
            ux.subhead(
                f"{roster}: protected registrations are current "
                "on the sidecar API port; OpenCode loads the managed plugin when it starts, so restart "
                "any OpenCode session that is open now. No proxy listener — each talks "
                "directly to its native upstream."
            )
        elif connector_runtime_pending_reload:
            ux.subhead(
                f"{roster}: protected registrations are current "
                "on the sidecar API port; a Hermes session that is open now keeps its old hooks "
                "until it is restarted. No proxy listener — each talks "
                "directly to its native upstream."
            )
        else:
            ux.subhead(
                f"{roster}: enforcement via native "
                f"lifecycle surfaces on the sidecar API port. No proxy listener — each talks directly "
                f"to its native upstream."
            )
        click.echo()
        _fail_if_restart_failed(failed)
        return

    if connector == "openclaw":
        # GAP-0744: whether OpenClaw is running is decided by the health probe
        # that follows, not by the exit status of `openclaw gateway restart`.
        # That command needs a service manager (launchd GUI domain, systemd
        # --user, a Windows service) and fails on an account that has none
        # while the gateway, run in a terminal, keeps answering. Only a gateway
        # that does not answer fails the step (and rolls the setup back).
        restart_ok = _restart_openclaw_gateway()
        if not _check_openclaw_gateway(oc_host, oc_port):
            failed.append("openclaw-gateway")
        elif not restart_ok:
            kept_note_pending = True
    elif connector in _PROXY_BACKED_CONNECTORS:
        # OpenClaw is the only proxy-backed connector that owns its own
        # gateway process; others (ZeptoClaw today) get the proxy
        # message without the separate openclaw-gateway restart step.
        ux.subhead(f"{connector} connector: traffic will route through defenseclaw-gateway proxy.")
    elif connector in _HOOK_ENFORCED_CONNECTORS:
        # No proxy listener binds for hook-only connectors — the agent
        # talks directly to its native upstream and DefenseClaw
        # observes/enforces via the hook bus on the sidecar API port.
        if teardown:
            ux.subhead(f"{connector} connector: guardrail hooks removed; DefenseClaw no longer enforces policy for it.")
        elif connector == "opencode" and connector_runtime_pending_reload:
            ux.subhead(
                "opencode connector: the managed plugin is current on the sidecar API port; OpenCode "
                "loads it when it starts, so restart any OpenCode session that is open now. "
                "No proxy listener — opencode talks directly to its native upstream."
            )
        elif connector == "hermes" and connector_runtime_pending_reload:
            ux.subhead(
                "hermes connector: the hooks are registered on the sidecar API port; a Hermes session "
                "that is open now keeps its old hooks until it is restarted. "
                "No proxy listener — hermes talks directly to its native upstream."
            )
        else:
            surface = "synchronous policy plugin" if connector == "amp" else "hook bus"
            ux.subhead(
                f"{connector} connector: enforcement via {surface} on the sidecar API port. "
                f"No proxy listener — {connector} talks directly to its native upstream."
            )

    click.echo()
    if kept_note_pending and not failed:
        # Said only when nothing else failed: with a failed defenseclaw-gateway
        # restart the setup rolls back, and the config is not kept.
        # A rollback restart runs on the restored configuration: the attempted
        # new one is not kept there.
        outcome = (
            "the previous configuration stays in place"
            if title == _ROLLBACK_RESTART_TITLE
            else "the new configuration is kept"
        )
        click.echo(
            "  OpenClaw could not restart its gateway through a service manager here, but the "
            f"gateway answers at {oc_host}:{oc_port}, so {outcome}."
        )
        # A config hot reload lists the plugin but does not make the running
        # gateway enforce it (rel-1-0-10 GAP-0060): say that it is not
        # protected yet, in the warning colour.
        ux.warn(
            "OpenClaw is not protected yet: restart the OpenClaw gateway where it runs "
            "(stop `openclaw gateway run` in its terminal and start it again) so it loads the DefenseClaw plugin. "
            "A config hot reload is not enough."
        )
    _fail_if_restart_failed(failed)


def _pending_reload_hint(connector: str) -> str:
    if connector == "opencode":
        return "restart any open OpenCode session so it loads the DefenseClaw plugin"
    if connector == "hermes":
        return "restart any open Hermes session so it loads the DefenseClaw hooks"
    return f"restart any open {connector or 'agent'} session so it loads the DefenseClaw hooks"


def _count_label(count: int) -> str:
    return f"{count} hook connector" + ("" if count == 1 else "s")


class _GatewayRestartFailed(click.ClickException):
    """A setup restart or start of the gateway failed (fixed, secret-free text)."""


class _OpenClawGatewayNotRunning(_GatewayRestartFailed):
    """Only OpenClaw's own gateway did not come up; defenseclaw-gateway did."""


def _fail_if_restart_failed(failed: list[str]) -> None:
    """Raise a ``ClickException`` (non-zero exit) when any service restart
    failed, so setup fails closed instead of silently reporting success
    against a gateway that never came back up (Avarice F-0142/F-0143)."""
    launcher_missing = _take_gateway_launcher_missing()
    if not failed:
        return
    ctx = click.get_current_context(silent=True)
    remedy = ctx.meta.get(_CONFIG_WRITE_REMEDY_KEY) if ctx is not None else None
    if remedy and "defenseclaw-gateway" in failed:
        raise _GatewayRestartFailed(remedy)
    if failed == ["openclaw-gateway"]:
        # GAP-1702: defenseclaw-gateway is running; the generic advice to
        # start it named the wrong gateway.
        raise _OpenClawGatewayNotRunning(
            "The OpenClaw gateway is not running. Start it with `openclaw gateway run` "
            "(or `openclaw gateway restart`), then run the same setup command again."
        )
    if failed == ["defenseclaw-gateway"] and _take_gateway_left_starting():
        # GAP-2080: restarting a slow gateway again would only stop it again.
        raise _GatewayRestartFailed(
            "the gateway is still starting and was kept running, so the change is not confirmed as "
            "applied yet. Check it with: defenseclaw-gateway status. If it does not become healthy, run: "
            "defenseclaw-gateway restart, then defenseclaw doctor."
        )
    if launcher_missing:
        from defenseclaw.hook_integrity import LAUNCHER_REINSTALL_STEP

        # A gateway start cannot fix this; the installer can (GAP-0549).
        next_step = f"{_LAUNCHER_MISSING_RESTART_TEXT}: {LAUNCHER_REINSTALL_STEP}."
    else:
        next_step = "Run `defenseclaw-gateway start`, then `defenseclaw doctor`, before relying on enforcement."
    raise _GatewayRestartFailed(
        "gateway restart/readiness failed for: "
        + ", ".join(failed)
        + ". The requested configuration was not verified as applied, so the agents may not be "
        "protected. " + next_step
    )


def _active_connector_state_marker(data_dir: str) -> int | None:
    return _regular_file_marker(os.path.join(data_dir, "active_connector.json"))


def _hook_runtime_wait_targets(hook_targets: list[str], data_dir: str, focus: str) -> list[str]:
    """Wait for the complete desired roster handed to this restart.

    The gateway publishes that roster atomically. Narrowing it with the prior
    active-state file misclassifies newly staged connectors as unexpected lock
    peers. Lock inspection separately partitions permanently unconvergeable
    peers before polling.
    """

    return sorted(set(hook_targets))


def _regular_file_marker(path: str) -> int | None:
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return info.st_mtime_ns


def _read_stable_regular_json(path: str) -> tuple[Any, int]:
    fd: int | None = None
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{path} is not a regular file")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        opened_info = os.fstat(fd)
        if not stat.S_ISREG(opened_info.st_mode):
            raise OSError(f"opened {path} is not a regular file")
        if not os.path.samestat(info, opened_info):
            raise OSError(f"{path} changed while opening")
        opened_file = os.fdopen(fd, encoding="utf-8")
        fd = None
        with opened_file:
            payload = _json.load(opened_file)
        return payload, opened_info.st_mtime_ns
    finally:
        if fd is not None:
            os.close(fd)


def _hook_contract_lock_covers(
    lock: Any,
    expected: set[str],
    inactive: set[str] | None = None,
    tolerated: frozenset[str] = frozenset(),
) -> bool:
    """``tolerated`` names peers the caller has already skipped.

    A skipped peer keeps its lock entry -- setup must not silently delete one
    connector's recorded authority while configuring another -- so its entry
    would otherwise read as an unexpected peer and fail the whole gate.
    """
    if not isinstance(lock, dict):
        return False
    version = lock.get("version")
    entries = lock.get("connectors")
    if type(version) is not int or version < 1 or version > 2 or not isinstance(entries, dict):
        return False
    if inactive is None:
        actual = {
            normalize_connector(name)
            for name in entries
            if isinstance(name, str) and name.strip()
        }
        if actual != expected:
            return False
    else:
        actual: set[str] = set()
        for raw_name in entries:
            if not isinstance(raw_name, str) or not raw_name.strip():
                return False
            name = normalize_connector(raw_name)
            if not name or name in actual:
                return False
            actual.add(name)
        if not expected.issubset(actual) or not (actual - expected).issubset(inactive | tolerated):
            return False
    for name in expected:
        if not _hook_contract_lock_entry_covers(name, entries.get(name)):
            return False
    return True


def _hook_contract_lock_entry_covers(name: str, entry: Any) -> bool:
    return not connector_lock_contract_invariant(name, entry)


def _validated_hook_contract_lock_publications(lock: Any, expected: set[str]) -> dict[str, str]:
    """Return per-connector publication tokens from a structurally valid lock.

    A token is useful only after the corresponding expected entry satisfies the
    same metadata checks as final readiness. The caller compares these opaque
    RFC3339 timestamps with the protected pre-restart snapshot; timestamp text
    never grants readiness by itself.
    """

    if not isinstance(lock, dict):
        return {}
    version = lock.get("version")
    entries = lock.get("connectors")
    if type(version) is not int or version < 1 or version > 2 or not isinstance(entries, dict):
        return {}
    normalized_names: set[str] = set()
    for raw_name in entries:
        if not isinstance(raw_name, str) or not raw_name.strip():
            return {}
        normalized = normalize_connector(raw_name)
        if not normalized or normalized in normalized_names:
            return {}
        normalized_names.add(normalized)
    publications: dict[str, str] = {}
    for name in expected:
        entry = entries.get(name)
        if not _hook_contract_lock_entry_covers(name, entry):
            continue
        updated_at = entry.get("updated_at")
        if (
            isinstance(updated_at, str)
            and updated_at.strip() == updated_at
            and updated_at
            and not any(char in updated_at for char in "\x00\r\n")
        ):
            publications[name] = updated_at
    return publications


def _hook_contract_lock_progress_baseline(
    data_dir: str,
    expected: set[str],
) -> tuple[int | None, dict[str, str]]:
    try:
        lock, marker = _read_stable_regular_json(os.path.join(data_dir, "hook_contract_lock.json"))
    except (OSError, ValueError):
        return None, {}
    return marker, _validated_hook_contract_lock_publications(lock, expected)


def _connector_runtime_state_sets(state: Any) -> tuple[set[str], set[str] | None] | None:
    """Return active and explicitly inactive connectors for readiness.

    Version 3 is the first runtime-state schema with connector-scoped inactive
    tombstones.  Validate that shape strictly before allowing a preserved lock
    entry to remain alongside the active set.  Earlier state schemas retain the
    historical active-only interpretation.
    """

    if not isinstance(state, dict):
        return None
    version = state.get("version")
    if version == 3:
        if type(version) is not int:
            return None
        # Go omits an empty active roster from the v3 JSON document.  That is
        # distinct from an explicitly null/malformed roster and is valid when
        # the document contains only inactive connector tombstones.
        raw_names = state.get("names", [])
        raw_inactive = state.get("inactive_names", [])
        if not isinstance(raw_names, list) or not isinstance(raw_inactive, list):
            return None

        def _validated_names(raw: list[Any]) -> set[str] | None:
            names: set[str] = set()
            for value in raw:
                if not isinstance(value, str) or not value.strip():
                    return None
                name = normalize_connector(value)
                if not name or name in names:
                    return None
                names.add(name)
            return names

        active = _validated_names(raw_names)
        inactive = _validated_names(raw_inactive)
        if active is None or inactive is None or active & inactive:
            return None
        return active, inactive

    raw_names = state.get("names")
    if isinstance(raw_names, list):
        active = {
            normalize_connector(name)
            for name in raw_names
            if isinstance(name, str) and name.strip()
        }
    else:
        name = state.get("name")
        active = {normalize_connector(name)} if isinstance(name, str) and name.strip() else set()
    return active, None


def _connector_runtime_snapshot_ready(
    state: Any,
    state_marker: int,
    lock: Any,
    lock_marker: int,
    *,
    expected: set[str],
    previous_state_marker: int | None,
    previous_lock_marker: int | None,
    tolerated: frozenset[str] = frozenset(),
) -> bool:
    runtime_sets = _connector_runtime_state_sets(state)
    if runtime_sets is None:
        return False
    active, inactive = runtime_sets
    state_fresh = previous_state_marker is None or state_marker != previous_state_marker
    lock_fresh = previous_lock_marker is None or lock_marker != previous_lock_marker
    return bool(
        expected.issubset(active)
        and state_fresh
        and lock_fresh
        and _hook_contract_lock_covers(lock, expected, inactive, tolerated)
    )


def _lock_contract_failure_detail(connector: str, entry: Any, invariant: str) -> str:
    """Describe why a protected-lock entry failed its contract invariant.

    "protected lock <invariant> is invalid" was the only message this gate
    produced, and it is wrong for the most common cause. When an agent updates
    past the last reviewed hook contract, the lock records that faithfully --
    compatibility_status "unknown" plus "no hook contract matches normalized
    agent version" -- and nothing about the lock is invalid. The connector
    version is simply ungated. Reporting it as lock corruption sends the
    operator looking for tampering instead of at the version they just
    upgraded, and this gate covers the whole desired roster, so the message
    appears while setting up an unrelated connector.
    """

    if removed_connectors.is_removed(connector):
        return (
            f"{connector} was removed in 1.0.4; there is no supported version or setup route. "
            "Its old hook registration cannot be used. Run `defenseclaw doctor` for the "
            "manual cleanup steps for retired connector state."
        )

    raw_version = ""
    if isinstance(entry, dict) and isinstance(entry.get("raw_agent_version"), str):
        raw_version = entry["raw_agent_version"].strip()
    try:
        compatibility = resolve_connector_contract(normalize_connector(connector), raw_version)
    except Exception:  # noqa: BLE001 - diagnostics must not mask the gate result.
        return f"protected lock {invariant} is invalid"
    if (
        not raw_version
        and invariant == "version"
        and compatibility.status == STATUS_UNVERSIONED
        and isinstance(entry, dict)
        and entry.get("compatibility_status") == STATUS_UNVERSIONED
    ):
        # The agent reported no version, most often because it is not
        # installed for this account (GAP-1285): nothing about the lock is
        # invalid.
        return (
            f"DefenseClaw could not read the {connector} version, so no reviewed hook contract applies. "
            f"Check that {connector} is installed and on PATH for this account, "
            f"then run: defenseclaw setup {connector}"
        )
    version = raw_version or "an unreported version"
    if version.casefold().startswith(f"{connector} ".casefold()):
        # Devin's banner starts with its own name ("devin 3000.11.3 (...)").
        version = version[len(connector) + 1 :]
    if (
        compatibility.untested
        and isinstance(entry, dict)
        and entry.get("compatibility_status") == STATUS_UNKNOWN
    ):
        # A lock written before untested newer versions were accepted.
        return (
            f"the protected lock predates this build's support for {connector} {version} "
            f"({compatibility.reason}); run `defenseclaw-gateway restart` to refresh it"
        )
    if compatibility.status == STATUS_NOT_GATED or (compatibility.contract and compatibility.supported):
        return f"protected lock {invariant} is invalid"
    return (
        f"no reviewed hook contract covers {connector} {version}, so DefenseClaw does not guard it. "
        f"Install a supported {connector} version, or remove it from the active roster with: "
        f"defenseclaw guardrail disable --connector {connector}"
    )

def _gateway_refused_peers(
    state: Any,
    state_marker: int,
    lock_marker: int,
    *,
    expected: set[str],
    must_converge: set[str],
    previous_state_marker: int | None,
    previous_lock_marker: int | None,
) -> set[str]:
    """Peers a restarted gateway left out of its fresh active roster.

    The gateway publishes the roster once per generation, after every
    connector setup ran, so a peer missing from a fresh roster was refused
    (Cursor whose version probe failed: "agent version not probed"). Waiting
    can not bring it back, so the connector being set up must not fail and
    roll back for it (GAP-1710). The connectors in ``must_converge`` are
    never returned.
    """
    if not must_converge:
        return set()
    if previous_state_marker is not None and state_marker == previous_state_marker:
        return set()
    if previous_lock_marker is not None and lock_marker == previous_lock_marker:
        return set()
    runtime_sets = _connector_runtime_state_sets(state)
    if runtime_sets is None:
        return set()
    active, _ = runtime_sets
    return expected - active - must_converge


_GATEWAY_REASON_MAX_CHARS = 1200


def _bounded_gateway_reason(reason: str) -> str:
    reason = single_line(reason)
    if len(reason) > _GATEWAY_REASON_MAX_CHARS:
        reason = reason[:_GATEWAY_REASON_MAX_CHARS] + " ... (gateway.log has the rest)"
    return reason


def _agent_not_on_path_hint(connector: str) -> str:
    """Say that *connector*'s agent is not on PATH, or "" (GAP-0620).

    The gateway runs the agent to check its hooks; an agent that discovery
    finds neither on PATH nor in its documented install folders was reported
    only as a roster mismatch.
    """
    if not connector or connector == "openclaw":
        return ""
    try:
        spec = agent_discovery._SPECS.get(connector)
        binary = getattr(spec, "binary_name", "") if spec is not None else ""
        if not binary or agent_discovery._binary_path_for_agent(connector, spec):
            return ""
    except Exception:  # noqa: BLE001 - a hint only; the readiness failure stands.
        return ""
    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    return (
        f"{label} ({binary}) is not on PATH, so the gateway could not start the {connector} connector; "
        f"install {label} or add its folder to PATH, then run the setup command again"
    )


def _connector_not_started_detail(connector: str, reason: str, repair: str = "") -> str:
    # The repair arrives apart from the reason and is shown as recorded (GAP-0731).
    detail = f"the gateway did not start it: {_bounded_gateway_reason(reason)}{repair}"
    if missing := _agent_not_on_path_hint(connector):
        detail = f"{missing}; {detail}"
    return detail


def _connector_runtime_snapshot_failure(
    state: Any,
    state_marker: int,
    lock: Any,
    lock_marker: int,
    *,
    expected: set[str],
    previous_state_marker: int | None,
    previous_lock_marker: int | None,
    tolerated: frozenset[str] = frozenset(),
) -> _ConnectorRuntimeReadiness:
    runtime_sets = _connector_runtime_state_sets(state)
    if runtime_sets is None:
        return _ConnectorRuntimeReadiness(False, invariant="roster", detail="active connector state is malformed")
    active, inactive = runtime_sets
    if not expected.issubset(active):
        peer = next(iter(sorted(expected - active)), "")
        detail = f"active={','.join(sorted(active))}; expected={','.join(sorted(expected))}"
        if missing := _agent_not_on_path_hint(peer):
            detail = f"{missing} ({detail})"
        return _ConnectorRuntimeReadiness(False, peer, "roster", detail)
    if previous_state_marker is not None and state_marker == previous_state_marker:
        return _ConnectorRuntimeReadiness(False, invariant="freshness", detail="active connector state is stale")
    if previous_lock_marker is not None and lock_marker == previous_lock_marker:
        return _ConnectorRuntimeReadiness(False, invariant="freshness", detail="contract lock is stale")
    entries = lock.get("connectors") if isinstance(lock, dict) else None
    if not isinstance(entries, dict):
        return _ConnectorRuntimeReadiness(False, invariant="contract", detail="contract lock is malformed")
    for name in sorted(expected):
        if invariant := connector_lock_contract_invariant(name, entries.get(name)):
            return _ConnectorRuntimeReadiness(
                False, name, invariant, _lock_contract_failure_detail(name, entries.get(name), invariant)
            )
    extra = {normalize_connector(name) for name in entries if isinstance(name, str)} - expected - tolerated
    if inactive is None and extra:
        peer = next(iter(sorted(extra)))
        return _ConnectorRuntimeReadiness(False, peer, "roster", "contract lock contains an unexpected connector")
    if inactive is not None and not extra.issubset(inactive):
        peer = next(iter(sorted(extra - inactive)), "")
        return _ConnectorRuntimeReadiness(False, peer, "roster", "contract lock peer is not inactive")
    return _ConnectorRuntimeReadiness(False, invariant="snapshot", detail="runtime snapshot is not ready")


def _read_gateway_health(data_dir: str, *, timeout: float = 1.0) -> dict[str, Any] | None:
    if not os.path.isfile(config_path_for_data_dir(data_dir)):
        return None
    gateway_cfg = _gateway_api_config(data_dir)
    if gateway_cfg is None:
        return None
    return _read_defense_gateway_health_once(gateway_cfg, timeout=max(0.01, min(timeout, 1.0)))


def _gateway_health_generation(data_dir: str) -> str | None:
    health = _read_gateway_health(data_dir)
    started_at = health.get("started_at") if isinstance(health, dict) else None
    if not isinstance(started_at, str) or not started_at.strip():
        return None
    return started_at.strip()


def _new_gateway_health_is_terminal_failure(data_dir: str, generation: str | None) -> bool:
    """Fail early only for a terminal state from the restarted generation."""

    if not generation:
        return False
    health = _read_gateway_health(data_dir)
    if not isinstance(health, dict) or health.get("started_at") != generation:
        return False
    guardrail = health.get("guardrail")
    state = guardrail.get("state") if isinstance(guardrail, dict) else None
    # ``guardrail`` is initialized as disabled before connector boot begins,
    # so disabled is not terminal for a freshly started generation. Error and
    # stopped cannot converge into a verified connector runtime without a new
    # generation and may fail this wait early.
    return isinstance(state, str) and state.strip().lower() in {"error", "stopped"}


def _partition_unconvergeable_peers(
    lock_path: str,
    expected: set[str],
    *,
    required: set[str] | None,
    unverified: frozenset[str] = frozenset(),
) -> tuple[set[str], frozenset[str]]:
    """Split the desired roster into peers that can converge and ones that cannot.

    A connector whose recorded lock entry already fails its contract invariant
    cannot be made ready by waiting -- the most common cause is an agent that
    updated past its last reviewed hook contract, which no amount of polling
    fixes. Returning it in the skip set lets the rest of the roster converge.

    Connectors in ``required`` are never skipped. Anything unreadable is left
    in ``expected`` so a missing or malformed lock still fails the gate rather
    than being quietly tolerated. ``unverified`` peers were already skipped
    (and reported) because their executable did not verify in this run.
    """

    keep = set(expected)
    must_keep = {normalize_connector(name) for name in (required or set()) if name}
    if not must_keep:
        return keep, frozenset()
    quiet = {normalize_connector(name) for name in unverified if name} - must_keep
    keep -= quiet
    try:
        lock, _ = _read_stable_regular_json(lock_path)
    except (OSError, ValueError):
        return keep, frozenset(quiet)
    entries = lock.get("connectors") if isinstance(lock, dict) else None
    if not isinstance(entries, dict):
        return keep, frozenset(quiet)
    skipped: dict[str, str] = {}
    for name in sorted(expected - must_keep):
        entry = entries.get(name)
        if entry is None:
            # Not yet published. That is ordinary startup timing, not a
            # permanent failure, so keep waiting for it.
            continue
        if invariant := connector_lock_contract_invariant(name, entry):
            skipped[name] = _lock_contract_failure_detail(name, entry, invariant)
    # A connector that has left the roster keeps its lock entry until its own
    # teardown reclaims it. Tolerate only an invalid leftover entry so it
    # cannot block a current connector's setup. Do not print setup advice for
    # it: the config no longer names it and a retired connector has no setup.
    for raw_name in entries:
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        name = normalize_connector(raw_name)
        if not name or name in expected or name in must_keep or name in skipped:
            continue
        if connector_lock_contract_invariant(name, entries[raw_name]):
            quiet.add(name)
    for name in quiet:
        skipped.pop(name, None)
    for name in skipped:
        keep.discard(name)
    if skipped:
        click.echo()
        for name, detail in sorted(skipped.items()):
            ux.warn(f"skipping {name}: {detail}")
        retry = _retryable_setup_peers(skipped)
        if retry:
            ux.subhead(
                "Continuing with the rest of the roster. "
                f"Re-run setup for {', '.join(retry)} after fixing the above."
            )
    return keep, frozenset(skipped) | frozenset(quiet)


def _retryable_setup_peers(names: set[str] | dict[str, str]) -> list[str]:
    """A removed connector has no setup route to re-run."""
    return sorted(name for name in names if not removed_connectors.is_removed(name))


def _opencode_awaiting_restart(readiness: _ConnectorRuntimeReadiness) -> bool:
    """OpenCode's plugin is current, but no OpenCode has loaded it since the restart.

    The managed plugin reports its load when OpenCode starts. A closed OpenCode
    cannot report, and an open one does not report again after Setup restarts
    the gateway, so waiting for the report made `setup opencode` fail every
    time on Linux although the plugin was written and enforced.
    """
    detail = readiness.detail.casefold()
    return (
        readiness.connector == "opencode"
        and readiness.invariant in {"live-runtime", "digest"}
        and "digest current" in detail
        and (
            "no authenticated load heartbeat" in detail
            or "no load heartbeat yet" in detail
            or "load heartbeat predates the current gateway generation" in detail
            # Right after the gateway restart the status has no OpenCode row
            # until OpenCode next starts (GAP-1763).
            or "authenticated status has no opencode connector row" in detail
        )
    )


def _wait_for_connector_runtime(
    data_dir: str,
    connectors: list[str],
    previous_state_marker: int | None,
    previous_lock_marker: int | None,
    timeout: float = _CONNECTOR_RUNTIME_READY_TIMEOUT_SECONDS,
    *,
    previous_lock_publications: dict[str, str] | None = None,
    gateway_generation: str | None = None,
    require_gateway_health: bool = False,
    required: set[str] | None = None,
    unverified: frozenset[str] = frozenset(),
    accept_agent_settings_refusals: bool = False,
) -> _ConnectorRuntimeReadiness:
    """Wait until the restarted gateway runs *connectors* with fresh hooks.

    A connector the gateway refused because its agent's own settings turn its
    hooks off or do not parse kept its earlier hooks, and waiting cannot change
    that (GAP-0578). When it is in ``required`` the wait fails at once with the
    gateway's reason, which names the fix; with
    ``accept_agent_settings_refusals`` (the rollback restart, which restores
    exactly that registration) it is skipped like a refused peer.
    """
    ordered = tuple(dict.fromkeys(normalize_connector(name) for name in connectors if name))
    expected = set(ordered)
    if not expected:
        return _ConnectorRuntimeReadiness(True)
    # A peer that cannot converge must not block the connector being set up.
    # This gate covers the whole desired roster, so one agent that has moved
    # past its last reviewed hook contract used to fail -- or hang -- every
    # `defenseclaw setup <other connector>` run, and the non-convergence
    # rollback then deleted that other connector's freshly written hook files.
    # Skip the peer loudly and converge on what can work. `required` (the
    # connector this setup is for) is never skipped: if it cannot converge,
    # that is a real failure and must stay one.
    expected, tolerated = _partition_unconvergeable_peers(
        os.path.join(data_dir, "hook_contract_lock.json"),
        expected,
        required=required,
        unverified=unverified,
    )
    if not expected:
        return _ConnectorRuntimeReadiness(True)
    must_converge = {normalize_connector(name) for name in (required or set()) if name}
    ordered = tuple(name for name in ordered if name in expected)
    state_path = os.path.join(data_dir, "active_connector.json")
    lock_path = os.path.join(data_dir, "hook_contract_lock.json")
    per_connector_budget = max(0.0, timeout)
    started_at = time.monotonic()
    no_progress_deadline = started_at + per_connector_budget
    absolute_budget = min(
        _CONNECTOR_RUNTIME_READY_ABSOLUTE_CAP_SECONDS,
        per_connector_budget * max(1, len(expected) + 1),
    )
    absolute_deadline = started_at + absolute_budget
    baseline_publications = dict(previous_lock_publications or {})
    observed_fresh_publications: set[str] = set()
    skipped_peers: set[str] = set()
    last_failure = _ConnectorRuntimeReadiness(False, invariant="snapshot", detail="runtime files are not ready")
    agent_settings_refused: dict[str, str] = {}
    not_started_reasons: dict[str, str] = {}
    not_started_repairs: dict[str, str] = {}
    from defenseclaw.commands.cmd_status import (
        _connectors_not_started_reasons,
        _connectors_not_started_repairs,
        _connectors_refused_by_agent_settings,
    )

    def gateway_ready(deadline: float) -> tuple[bool, str | None, _ConnectorRuntimeReadiness]:
        nonlocal gateway_generation, agent_settings_refused, not_started_reasons, not_started_repairs
        if not require_gateway_health and gateway_generation is None:
            return True, gateway_generation, _ConnectorRuntimeReadiness(True)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return (
                False,
                gateway_generation,
                _ConnectorRuntimeReadiness(
                    False,
                    invariant="deadline",
                    detail="readiness deadline expired",
                ),
            )
        health = _read_gateway_health(data_dir, timeout=min(0.2, remaining))
        started_at = health.get("started_at") if isinstance(health, dict) else None
        if not isinstance(started_at, str) or not started_at.strip():
            return (
                False,
                gateway_generation,
                _ConnectorRuntimeReadiness(
                    False,
                    invariant="gateway-health",
                    detail="restarted gateway health is unavailable",
                ),
            )
        started_at = started_at.strip()
        if gateway_generation is None:
            gateway_generation = started_at
        if started_at != gateway_generation:
            return (
                False,
                gateway_generation,
                _ConnectorRuntimeReadiness(
                    False,
                    invariant="gateway-generation",
                    detail="gateway generation changed during readiness",
                ),
            )
        guardrail = health.get("guardrail")
        agent_settings_refused = _connectors_refused_by_agent_settings(health)
        not_started_reasons = _connectors_not_started_reasons(health)
        not_started_repairs = _connectors_not_started_repairs(health)
        state = guardrail.get("state") if isinstance(guardrail, dict) else None
        if isinstance(state, str) and state.strip().lower() in {"error", "stopped"}:
            detail = f"restarted gateway guardrail is {state.strip().lower()}"
            last_error = guardrail.get("last_error")
            if isinstance(last_error, str) and last_error.strip():
                # Name the cause the gateway gave, not only its state (GAP-0620).
                detail += f": {_bounded_gateway_reason(last_error)}"
            return (
                False,
                gateway_generation,
                _ConnectorRuntimeReadiness(False, invariant="gateway-state", detail=detail),
            )
        return True, gateway_generation, _ConnectorRuntimeReadiness(True)

    def validate_transaction(deadline: float, *, accept_opencode_pending: bool = False) -> _ConnectorRuntimeReadiness:
        from defenseclaw.commands.cmd_doctor import _hermes_host_running, connector_setup_readiness

        results: queue.Queue[_ConnectorRuntimeReadiness] = queue.Queue(maxsize=1)
        cancelled = threading.Event()
        current = [ordered[0]]
        skipped_peers: set[str] = set()

        def worker() -> None:
            try:
                cfg = load_config(data_dir=data_dir)
                pending_reload: _ConnectorRuntimeReadiness | None = None
                for name in ordered:
                    current[0] = name
                    if cancelled.is_set() or time.monotonic() >= deadline:
                        return
                    readiness = connector_setup_readiness(cfg, name)
                    if cancelled.is_set() or time.monotonic() >= deadline:
                        return
                    if not readiness:
                        failure = _ConnectorRuntimeReadiness(
                            False,
                            readiness.connector,
                            readiness.invariant,
                            readiness.detail,
                        )
                        detail = failure.detail.casefold()
                        if (
                            failure.connector == "hermes"
                            # The exact Windows detail names its protected
                            # executable before the explicit pending-reload
                            # state, so the generic classifier may report
                            # either invariant. The required detail below is
                            # the narrow deferred-state authority.
                            and failure.invariant in {"live-runtime", "executable"}
                            and "running hermes" in detail
                            and "live=false" in detail
                            and ("pending-reload" in detail or "unverified" in detail)
                        ):
                            # With no Hermes host running there is nothing to
                            # reload: the next host starts with the hooks, as
                            # doctor reports (GAP-1235).
                            if _hermes_host_running() is False:
                                continue
                            # Hermes hosts cache callbacks. A fresh protected
                            # lock plus exact on-disk registration is a valid
                            # committed Setup outcome, but it must remain
                            # explicitly non-live until upstream hosts reload.
                            pending_reload = _ConnectorRuntimeReadiness(
                                True,
                                "hermes",
                                "pending-reload",
                                failure.detail,
                            )
                            continue
                        if accept_opencode_pending and _opencode_awaiting_restart(failure):
                            pending_reload = pending_reload or _ConnectorRuntimeReadiness(
                                True,
                                "opencode",
                                "pending-reload",
                                failure.detail,
                            )
                            continue
                        if (
                            must_converge
                            and failure.connector not in must_converge
                            and _opencode_awaiting_restart(failure)
                        ):
                            # An idle OpenCode peer has a current plugin and
                            # simply has not reported a load: nothing to skip
                            # or re-run (GAP-1271).
                            continue
                        if must_converge and failure.connector not in must_converge:
                            # A peer's own registration problem is not this
                            # connector's failure. Report it and keep going so
                            # the connector being set up can still converge,
                            # instead of failing the transaction and rolling
                            # back the hooks that were just written for it.
                            if removed_connectors.is_removed(failure.connector):
                                ux.warn(
                                    f"skipping {failure.connector}: "
                                    f"{_lock_contract_failure_detail(failure.connector, None, failure.invariant)}"
                                )
                            else:
                                ux.warn(
                                    f"skipping {failure.connector}: "
                                    f"{failure.invariant}: {failure.detail}"
                                )
                            skipped_peers.add(failure.connector)
                            continue
                        results.put_nowait(failure)
                        return
                if not cancelled.is_set() and time.monotonic() < deadline:
                    if skipped_peers:
                        retry = _retryable_setup_peers(skipped_peers)
                        if retry:
                            ux.subhead(
                                "Continuing with the rest of the roster. "
                                f"Re-run setup for {', '.join(retry)} to fix the above."
                            )
                    results.put_nowait(pending_reload or _ConnectorRuntimeReadiness(True))
            except Exception as exc:  # noqa: BLE001 - worker failures are bounded readiness evidence.
                if not cancelled.is_set() and time.monotonic() < deadline:
                    results.put_nowait(_ConnectorRuntimeReadiness(False, current[0], "validation", type(exc).__name__))

        thread = threading.Thread(target=worker, name="defenseclaw-setup-readiness", daemon=True)
        thread.start()
        remaining = max(0.0, deadline - time.monotonic())
        try:
            return results.get(timeout=remaining)
        except queue.Empty:
            cancelled.set()
            return _ConnectorRuntimeReadiness(
                False,
                current[0],
                "deadline",
                "connector validation exceeded the readiness deadline",
            )

    opencode_pending_since: float | None = None
    while True:
        now = time.monotonic()
        if now >= no_progress_deadline or now >= absolute_deadline:
            return last_failure
        if require_gateway_health or gateway_generation is not None:
            health_ok, _, health_failure = gateway_ready(min(no_progress_deadline, absolute_deadline))
            if not health_ok:
                last_failure = health_failure
                if health_failure.invariant == "gateway-state":
                    return health_failure
        settings_refused = {name: reason for name, reason in agent_settings_refused.items() if name in expected}
        blocking = sorted(
            name for name in settings_refused if name in must_converge and not accept_agent_settings_refusals
        )
        if blocking:
            return _ConnectorRuntimeReadiness(False, blocking[0], "agent-settings", settings_refused[blocking[0]])
        # The gateway skipped a connector this setup brings up and said why
        # (GAP-0620): waiting cannot change that, and the roster mismatch the
        # wait ends with does not name the cause.
        not_started = sorted(
            name for name in not_started_reasons
            if name in must_converge and name in expected and name not in settings_refused
        )
        if not_started:
            name = not_started[0]
            return _ConnectorRuntimeReadiness(
                False, name, "not-started",
                _connector_not_started_detail(name, not_started_reasons[name], not_started_repairs.get(name, "")),
            )
        if settings_refused:
            for name in sorted(settings_refused):
                ux.warn(f"skipping {name}: {settings_refused[name]}")
            expected = expected - set(settings_refused)
            skipped_peers.update(settings_refused)
            _remember_runtime_skipped_peers(settings_refused)
            tolerated = frozenset(tolerated | set(settings_refused))
            ordered = tuple(name for name in ordered if name in expected)
            if not expected:
                return _ConnectorRuntimeReadiness(True, skipped=frozenset(skipped_peers))
        try:
            state, state_marker = _read_stable_regular_json(state_path)
            lock, lock_marker = _read_stable_regular_json(lock_path)
        except (OSError, ValueError):
            state = lock = None
        else:
            snapshot_ready = _connector_runtime_snapshot_ready(
                state,
                state_marker,
                lock,
                lock_marker,
                expected=expected,
                previous_state_marker=previous_state_marker,
                previous_lock_marker=previous_lock_marker,
                tolerated=tolerated,
            )
            refused = (
                set()
                if snapshot_ready
                else _gateway_refused_peers(
                    state,
                    state_marker,
                    lock_marker,
                    expected=expected,
                    must_converge=must_converge,
                    previous_state_marker=previous_state_marker,
                    previous_lock_marker=previous_lock_marker,
                )
            )
            if refused:
                for name in sorted(refused):
                    if removed_connectors.is_removed(name):
                        ux.warn(f"skipping {name}: {_lock_contract_failure_detail(name, None, 'roster')}")
                    else:
                        reason = not_started_reasons.get(name)
                        repair = not_started_repairs.get(name, "")
                        ux.warn(
                            f"skipping {name}: the restarted gateway did not activate it "
                            + (f"({_connector_not_started_detail(name, reason, repair)})" if reason
                               else "(gateway.log names the reason)")
                            + ", so it is not guarded now"
                        )
                retry = _retryable_setup_peers(refused)
                if retry:
                    rerun = ", ".join(
                        f"defenseclaw setup {'claude-code' if name == 'claudecode' else name}" for name in retry
                    )
                    ux.subhead(f"Continuing with the rest of the roster. To guard it again, run: {rerun}")
                expected = expected - refused
                skipped_peers.update(refused)
                _remember_runtime_skipped_peers(refused)
                tolerated = frozenset(tolerated | refused)
                ordered = tuple(name for name in ordered if name not in refused)
                snapshot_ready = _connector_runtime_snapshot_ready(
                    state,
                    state_marker,
                    lock,
                    lock_marker,
                    expected=expected,
                    previous_state_marker=previous_state_marker,
                    previous_lock_marker=previous_lock_marker,
                    tolerated=tolerated,
                )
            if not snapshot_ready:
                last_failure = _connector_runtime_snapshot_failure(
                    state,
                    state_marker,
                    lock,
                    lock_marker,
                    expected=expected,
                    previous_state_marker=previous_state_marker,
                    previous_lock_marker=previous_lock_marker,
                    tolerated=tolerated,
                )
            if snapshot_ready:
                # On Windows the complete roster is published before this
                # sequential passive-Doctor pass. Do not make that roster share
                # the residual publication no-progress window; the existing
                # count-aware absolute deadline is its transaction bound.
                # Preserve the established non-Windows timing contract in this
                # Windows-parity change.
                deadline = (
                    absolute_deadline
                    if os.name == "nt"
                    else min(no_progress_deadline, absolute_deadline)
                )
                health_ok, _, health_failure = gateway_ready(deadline)
                if not health_ok:
                    last_failure = health_failure
                    if health_failure.invariant == "gateway-state":
                        return health_failure
                else:
                    validation = validate_transaction(
                        deadline,
                        accept_opencode_pending=opencode_pending_since is not None
                        and time.monotonic() - opencode_pending_since >= _OPENCODE_LOAD_HEARTBEAT_GRACE_SECONDS,
                    )
                    if validation:
                        if time.monotonic() >= deadline:
                            return _ConnectorRuntimeReadiness(
                                False,
                                invariant="deadline",
                                detail="validation completed after the readiness deadline",
                            )
                        health_ok, _, health_failure = gateway_ready(deadline)
                        snapshot_still_ready = False
                        if health_ok and time.monotonic() < deadline:
                            snapshot_still_ready = (
                                _regular_file_marker(state_path) == state_marker
                                and _regular_file_marker(lock_path) == lock_marker
                            )
                        if health_ok and snapshot_still_ready and time.monotonic() < deadline:
                            if skipped_peers and isinstance(validation, _ConnectorRuntimeReadiness):
                                return replace(validation, skipped=frozenset(skipped_peers))
                            return validation
                        last_failure = (
                            health_failure
                            if not health_ok
                            else _ConnectorRuntimeReadiness(
                                False,
                                invariant="snapshot",
                                detail="runtime files changed during validation",
                            )
                        )
                    else:
                        last_failure = validation
                        if opencode_pending_since is None and _opencode_awaiting_restart(validation):
                            opencode_pending_since = time.monotonic()
                        if validation.invariant not in {
                            "deadline",
                            "gateway-health",
                            "live-runtime",
                        }:
                            return validation

            lock_fresh = previous_lock_marker is None or lock_marker != previous_lock_marker
            if lock_fresh:
                publications = _validated_hook_contract_lock_publications(lock, expected)
                freshly_published = {
                    name for name, token in publications.items() if token != baseline_publications.get(name)
                }
                new_progress = freshly_published - observed_fresh_publications
                if new_progress:
                    observed_fresh_publications.update(new_progress)
                    progress_at = time.monotonic()
                    no_progress_deadline = min(absolute_deadline, progress_at + per_connector_budget)

        sleep_for = min(0.2, max(0.0, min(no_progress_deadline, absolute_deadline) - time.monotonic()))
        if sleep_for:
            time.sleep(sleep_for)


def _openclaw_native_here(connector: str) -> bool:
    """OpenClaw on this OS runs the native plugin hooks only (Windows)."""
    from defenseclaw.platform_support import uses_guardrail_proxy

    return connector == "openclaw" and not uses_guardrail_proxy(connector)


def _subprocess_policy_display(connector: str, meta: dict) -> str:
    # Native OpenClaw writes no PATH shims (rel-1-0-10 GAP-0047).
    return "none (native plugin hooks)" if _openclaw_native_here(connector) else str(meta.get("subprocess_policy", ""))


def _openclaw_cli() -> str | None:
    """The openclaw command on PATH, never one in the current folder.

    On Windows Python 3.11 shutil.which also searches the current folder
    first, so setup run from an agent workspace could start a planted
    openclaw.cmd (OC review 3 P3-4).
    """
    found = shutil.which("openclaw", path=os.environ.get("PATH", ""))
    if not found:
        return None
    if os.path.dirname(os.path.abspath(found)) == os.path.abspath(os.getcwd()):
        return None
    return found


def _restart_openclaw_gateway() -> bool:
    """Ask OpenClaw to restart its gateway service so the updated
    plugin registration (written by OpenClawConnector.Setup) takes
    effect.

    Returns True when the restart succeeded, False on any failure
    (missing or unrunnable CLI, timeout, or non-zero exit). Avarice F-0143: this used
    to swallow every failure and return ``None`` so the caller could not
    tell the OpenClaw gateway never came back — setup then reported
    success while traffic kept flowing past a down (fail-open) gateway."""
    from defenseclaw.openclaw_plugin_config import _openclaw_connector_block

    if str(_openclaw_connector_block().get("plugin_account") or "").strip():
        # Separate-user layout: the OpenClaw gateway runs as the OpenClaw
        # account; `openclaw gateway restart` here would name this account's
        # (or another) service (rel-1-0-10 GAP-0207).
        click.echo(
            "  openclaw-gateway: not restarted from this account (separate-user layout); "
            "restart it as the OpenClaw account or with its service unit"
        )
        return False
    click.echo("  openclaw-gateway: restarting...", nl=False)
    try:
        # npm installs OpenClaw on Windows as openclaw.cmd, which
        # CreateProcess does not find by its bare name (GAP-0048 rel-1-0-10);
        # shutil.which applies PATHEXT. The arguments are fixed literals.
        result = subprocess.run(
            [_openclaw_cli() or "openclaw", "gateway", "restart"],
            capture_output=True,
            # Output is only shown to the operator: bytes that do not decode
            # must not turn into an exception that skips the health probe.
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        output = f"{result.stdout or ''}\n{result.stderr or ''}".lower()
        # A gateway started with `openclaw gateway run` has no service to restart:
        # OpenClaw 2026.9 exits non-zero ("Foreground Gateway owner pid N no longer
        # listens ...") while that gateway keeps running (GAP-0191).
        foreground_gateway = result.returncode != 0 and "foreground gateway" in output
        if foreground_gateway or (
            result.returncode == 0
            and (
                "openclaw gateway install" in output
                or re.search(r"service (?:is )?not (?:loaded|enabled|installed|registered|found)", output)
            )
        ):
            # OpenClaw restarted nothing: there is no installed gateway service
            # (for example a foreground `openclaw gateway run`). Don't claim a
            # restart happened (GAP-1408); the health check that follows confirms
            # the gateway answers, and it reloads openclaw.json on its own.
            click.echo(" - (no OpenClaw gateway service to restart)")
            click.echo(
                "    Restart required: a gateway that was already running in a terminal (openclaw gateway run) "
                "must be stopped and started again there so it loads the DefenseClaw plugin at startup; "
                "do not rely on its config hot reload."
            )
            return True
        if result.returncode == 0:
            ux.echo(" ✓")
            return True
        ux.echo(" ✗")
        err = (result.stderr or result.stdout or "").strip()
        if err:
            for line in err.splitlines()[:3]:
                click.echo(f"    {line}")
        from defenseclaw.config import openclaw_config_repair_hint

        if hint := openclaw_config_repair_hint(result.stderr, result.stdout):
            click.echo(f"    {hint}")
        return False
    except FileNotFoundError:
        ux.echo(" ✗ (openclaw CLI not found)")
        click.echo("    Install OpenClaw or restart its gateway manually.")
        return False
    except subprocess.TimeoutExpired:
        # OpenClaw owns this lifecycle and exposes no DefenseClaw pid/data-dir
        # state that we can safely reconcile here.  A timeout is reported as a
        # failed restart; the caller then decides from the gateway health probe
        # (GAP-0744), and the native DefenseClaw gateway helper below performs
        # its own identity-aware timeout reconciliation.
        ux.echo(" ✗ (timed out)")
        return False
    except OSError as exc:
        # Any other failure to start the command (not executable, wrong
        # executable format, no permission) is a failed restart like a missing
        # CLI; the caller decides from the health probe (GAP-0744).
        ux.echo(f" ✗ (could not run the openclaw CLI: {exc.strerror or type(exc).__name__})")
        click.echo("    Fix the openclaw CLI or restart its gateway manually.")
        return False


def _gateway_pid_file_identifies_gateway(pid_file: str) -> bool:
    """Confirm the live process recorded in ``pid_file`` is actually the
    DefenseClaw gateway, not a planted/stale PID pointing at an unrelated
    process. Avarice F-0721: ``_is_pid_alive`` only proves *something* with
    that PID is alive, so a spoofed ``gateway.pid`` made the setup restart
    path treat a foreign process as the running gateway and issue
    ``restart``. We additionally verify the process identity (fail closed)
    before trusting the PID file as "our gateway is up"."""
    from defenseclaw.process_liveness import process_is_gateway, read_pid_file

    pid = read_pid_file(pid_file)
    if pid is None:
        return False
    return process_is_gateway(pid)


def _gateway_lifecycle_executable(
    *,
    native: bool = False,
    search_path: str | None = None,
) -> str | None:
    """Return the selected gateway only when its executable custody is trusted."""
    candidate = _gateway_lifecycle_candidate(native=native, search_path=search_path)
    return _trusted_gateway_lifecycle_executable(candidate) if candidate else None


def _gateway_lifecycle_candidate(
    *,
    native: bool = False,
    search_path: str | None = None,
) -> str | None:
    """Resolve one stable executable for a complete gateway lifecycle call.

    A packaged Windows CLI must use the gateway beside its verified embedded
    runtime.  Passing a bare executable name lets Windows search the current
    directory before ``PATH`` and allowed a stale checkout binary to shadow the
    installed service. Doctor also reaches this helper on POSIX, so every
    lifecycle mutation uses one concrete path resolved before subprocess
    execution rather than searching a potentially changed ``PATH`` later.
    """

    from defenseclaw.gateway import (
        GATEWAY_BIN_NAME,
        _launcher_sibling_gateway,
        canonical_install_path,
        packaged_windows_gateway_path,
        packaged_windows_install_root,
    )

    if packaged_windows_install_root():
        # A corroborated package with a missing sibling is broken; fail closed
        # instead of allowing PATH/current-directory executable shadowing.
        packaged = packaged_windows_gateway_path()
        return str(Path(packaged).resolve()) if packaged else None
    raw_search_path = os.environ.get("PATH", os.defpath) if search_path is None else search_path
    current_directory = os.path.normcase(os.path.realpath(os.curdir))
    search_directories: list[str] = []
    seen_directories: set[str] = set()
    for raw_directory in raw_search_path.split(os.pathsep):
        directory = raw_directory.strip()
        if len(directory) >= 2 and directory.startswith('"') and directory.endswith('"'):
            directory = directory[1:-1]
        if not directory or not os.path.isabs(directory):
            continue
        absolute_directory = os.path.abspath(directory)
        normalized_directory = os.path.normcase(os.path.realpath(absolute_directory))
        if normalized_directory == current_directory or normalized_directory in seen_directories:
            continue
        seen_directories.add(normalized_directory)
        search_directories.append(absolute_directory)
    # Lifecycle mutations deliberately ignore DEFENSECLAW_GATEWAY_BIN. The
    # config loader accepts credential names from .env, so an attacker who
    # could previously write that file could otherwise plant an executable
    # override and have Doctor run it after merely tightening permissions.
    # This install's own gateway comes before PATH: a DefenseClaw Setup 0.8.x
    # folder listed first would otherwise run the lifecycle call (GAP-0100).
    own_gateway = _launcher_sibling_gateway() if search_path is None else None
    # Look in each folder by its full name. A bare name with path= makes
    # shutil.which search the current directory first on Windows, so a stray
    # gateway there (a build left in the checkout) hid the one on the search path.
    executable = own_gateway or next(
        (
            found
            for directory in search_directories
            if (found := shutil.which(os.path.join(directory, GATEWAY_BIN_NAME))) and os.path.isabs(found)
        ),
        None,
    )
    if not executable:
        canonical = canonical_install_path()
        if os.path.isfile(canonical) and os.access(canonical, os.X_OK):
            executable = canonical
    if not executable:
        return None
    resolved = Path(executable).expanduser().resolve()
    if native and os.name == "nt" and resolved.suffix.lower() != ".exe":
        return None
    return str(resolved)


def _gateway_lifecycle_resolution(
    *,
    native: bool = False,
    search_path: str | None = None,
) -> tuple[str | None, str]:
    """Select once and retain the custody result for a lifecycle message."""
    candidate = _gateway_lifecycle_candidate(native=native, search_path=search_path)
    return _trusted_gateway_lifecycle_resolution(candidate) if candidate else (None, "")


def _trusted_gateway_lifecycle_executable(executable: str) -> str | None:
    """Return a custody-checked concrete executable for lifecycle mutation."""
    return _trusted_gateway_lifecycle_resolution(executable)[0]


def _trusted_gateway_lifecycle_resolution(executable: str) -> tuple[str | None, str]:
    """Return the trusted path or the reason the selected path was refused."""
    if not executable or not os.path.isabs(executable):
        return None, ""
    resolved = str(Path(executable).resolve())
    if os.name != "nt":
        from defenseclaw.file_permissions import UnsafePathError, trusted_posix_executable_path, unsafe_gateway_remedy

        try:
            return trusted_posix_executable_path(resolved), ""
        except UnsafePathError as exc:
            return None, f"refusing to run {resolved}: {unsafe_gateway_remedy(exc)}"
        except OSError:
            return None, ""

    custody_problem = _windows_gateway_lifecycle_custody_problem(resolved)
    if custody_problem is not None:
        candidate, problem = custody_problem
        return None, (
            f"refusing to run {resolved}: {candidate}: {problem}. Restore ownership and write access "
            "to this account or a trusted Windows system controller (SYSTEM, BUILTIN Administrators, "
            "TrustedInstaller), then retry. For an installed gateway, rerun the DefenseClaw installer "
            "to restore its permissions"
        )
    return resolved, ""


def _windows_gateway_lifecycle_custody_problem(executable: str) -> tuple[str, str] | None:
    """Check the executable and its folder against the shared Windows custody set."""
    for candidate in (executable, os.path.dirname(executable)):
        problem = windows_acl_custody_write_error(candidate, allow_current_user=True)
        if problem is not None:
            return candidate, problem
    return None


def _refused_gateway_lifecycle_candidate(search_path: str | None = None) -> str:
    """Name the custody reason for the gateway selected by the lifecycle."""
    return _gateway_lifecycle_resolution(search_path=search_path)[1]


# A lifecycle command's own 30 s progress lines go to its captured output, so
# the caller says the same while it waits (GAP-1858).
_GATEWAY_LIFECYCLE_PROGRESS_SECONDS = 30.0
# internal/audit/store.go's pre-1.0 history purge, the one slow audit upgrade
# (also in scripts/keep-pre-1.0-audit-history.py).
_AUDIT_PURGE_MIGRATION = 33


def _audit_upgrade_note(data_dir: str) -> str:
    """The note for a gateway start that first upgrades a 0.x audit database.

    The launcher applies that one-time upgrade before it starts the gateway
    (GAP-1909) and says so, but setup captures its output, so over a large
    history setup printed only "waiting for the gateway" (GAP-2027).
    """
    db = Path(data_dir) / "audit.db"
    if not db.is_file():
        return ""
    try:
        import sqlite3

        conn = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
        try:
            version = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()[0]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- only a progress note; the gateway reports real errors
        return ""
    if 0 < version < _AUDIT_PURGE_MIGRATION:
        return "Upgrading the audit database (one time; a large history can take a few minutes)"
    return ""


class _GatewayLifecycleProgress:
    """Print "still <verb> after Ns" every 30 s while a gateway lifecycle command runs.

    The "defenseclaw-gateway: restarting..." line stays open (nl=False) for
    the final mark; after a progress line, ``reopen`` starts a fresh one.
    """

    def __init__(self, verb: str, interval: float | None = None, note: str = "") -> None:
        self.verb = verb
        self.interval = _GATEWAY_LIFECYCLE_PROGRESS_SECONDS if interval is None else interval
        self.note = note
        self.printed = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = 0.0

    def __enter__(self) -> _GatewayLifecycleProgress:
        if self.note:
            click.echo()
            click.echo(f"    {self.note}...")
            self.printed = True
        self._started = time.monotonic()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
        self.reopen()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            if not self.printed:
                click.echo()
                self.printed = True
            elapsed = int(time.monotonic() - self._started)
            waiting = "waiting for the gateway to start and answer"
            if self.note:
                waiting = "upgrading the audit database, then starting the gateway"
            click.echo(f"    still {self.verb} after {elapsed}s: {waiting}")

    def reopen(self) -> None:
        if self.printed:
            self.printed = False
            click.echo("  defenseclaw-gateway:", nl=False)


def _restart_defense_gateway(
    data_dir: str,
    *,
    start_if_stopped: bool = True,
    child_env: dict[str, str] | None = None,
    lifecycle_executable: str | None = None,
    lifecycle_executable_requires_running: bool = True,
    previous_generation: _GatewayRuntimeGeneration | None = None,
) -> bool:
    # Mark the current Click context as "restart handled" so the
    # `setup` group's auto-restart result callback doesn't bounce the
    # gateway a second time on its way out. Safe to call outside Click.
    #
    # Returns True when the gateway is up afterwards (started/restarted
    # OK, or deliberately left stopped), False when the start/restart
    # failed. Avarice F-0142: this used to print the error and return
    # ``None``, so callers reported setup success even though the gateway
    # never came back (defaulting hooks to fail-open).
    try:
        ctx = click.get_current_context(silent=True)
    except RuntimeError:
        ctx = None
    if ctx is not None:
        ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True
    global _gateway_left_starting
    _gateway_left_starting = False

    if os.name == "nt":
        from defenseclaw.gateway import packaged_windows_install_root

        if packaged_windows_install_root():
            return _restart_defense_gateway_native(
                data_dir,
                start_if_stopped=start_if_stopped,
                previous_generation=previous_generation,
            )

    pid_file = gateway_pid_path(data_dir)
    pid_alive = _is_pid_alive(pid_file)
    # F-0721: only trust a live PID when it actually belongs to the gateway
    # binary. If a PID file points at some live but unverified process, fail
    # closed instead of downgrading to `start`; the Go start path treats a live
    # PID file as already running, which can otherwise report success while the
    # old/stale daemon keeps serving the previous config.
    if pid_alive and not _gateway_pid_file_identifies_gateway(pid_file):
        click.echo("  defenseclaw-gateway: live gateway.pid did not verify as DefenseClaw gateway.")
        click.echo("    Refusing to start/restart; inspect or remove the stale PID file.")
        return False
    was_running = pid_alive
    if not was_running and not start_if_stopped:
        ux.echo("  defenseclaw-gateway: not running — skipping restart.")
        click.echo("    Start it with: defenseclaw-gateway start")
        return True

    action = "restarting" if was_running else "starting"
    click.echo(f"  defenseclaw-gateway: {action}...", nl=False)

    if lifecycle_executable and lifecycle_executable_requires_running and not was_running:
        ux.echo(" ✗ (verified running executable is no longer active)")
        return False
    search_path = child_env.get("PATH", os.defpath) if child_env is not None else None
    executable = (
        _trusted_gateway_lifecycle_executable(lifecycle_executable)
        if lifecycle_executable
        else _gateway_lifecycle_executable(search_path=search_path)
    )
    if not executable:
        refused = "" if lifecycle_executable else _refused_gateway_lifecycle_candidate(search_path)
        if refused:
            ux.echo(" ✗ (untrusted gateway binary)")
            click.echo(f"    {refused}")
            return False
        ux.echo(" ✗ (binary not found)")
        click.echo("    Build with: make gateway")
        return False
    if not os.path.isabs(executable) or not os.path.isfile(executable) or not os.access(executable, os.X_OK):
        ux.echo(" ✗ (binary is not a verified executable file)")
        return False
    executable = str(Path(executable).resolve())
    cmd = [executable, "restart"] if was_running else [executable, "start"]
    generation_before = previous_generation or _gateway_runtime_generation_before_restart(data_dir)
    try:
        # Run the object that passed custody, not whatever the path names now.
        with _GatewayLifecycleProgress(action, note=_audit_upgrade_note(data_dir)):
            result = run_pinned_executable(
                cmd,
                capture_output=True,
                text=True,
                shell=False,
                stdin=subprocess.DEVNULL,
                env=child_env,
                timeout=_DEFENSE_GATEWAY_LAUNCHER_TIMEOUT_SECONDS,
            )
        if result.returncode == 0:
            if _wait_for_defense_gateway_api(
                data_dir,
                previous_generation=generation_before,
            ):
                ux.echo(" ✓")
                return True
            ux.echo(" ✗ (API health timed out)")
            click.echo("    The gateway process started but its sidecar API never became ready.")
            return False
        err = (result.stderr or result.stdout or "").strip()
        # GAP-2022: the gateway missed the launcher's readiness deadline but
        # was left running; give it one more API window before failing.
        if _GATEWAY_LEFT_STARTING_MARKER in err and _wait_for_defense_gateway_api(
            data_dir,
            previous_generation=generation_before,
        ):
            ux.echo(" ✓ (ready after a slow start)")
            return True
        if _GATEWAY_LEFT_STARTING_MARKER in err:
            # Not a failed restart: the gateway is alive and was kept (GAP-2080).
            _gateway_left_starting = True
            ux.echo(" ⚠ (still starting; kept running)")
        else:
            ux.echo(" ✗")
        if err:
            remedy = _setup_config_write_remedy(err)
            if remedy:
                ctx = click.get_current_context(silent=True)
                if ctx is not None:
                    ctx.meta[_CONFIG_WRITE_REMEDY_KEY] = remedy
                click.echo(f"    {remedy}")
            else:
                for line in err.splitlines()[:3]:
                    click.echo(f"    {line}")
        return False
    except UnsafePathError:
        ux.echo(" ✗ (binary is not a verified executable file)")
        return False
    except FileNotFoundError:
        ux.echo(" ✗ (binary not found)")
        click.echo("    Build with: make gateway")
        return False
    except subprocess.TimeoutExpired:
        # A freshly installed Windows executable can spend appreciable time in
        # OS trust/AV inspection before the Go launcher creates its detached
        # daemon.  The launcher may therefore cross this outer Python timeout
        # even though the managed gateway reaches READY immediately afterward.
        # Reconcile once through the real authenticated/ownership-aware status
        # command instead of reporting a false failure.  If an initial start
        # is still unhealthy, issue a bounded managed stop so a late detached
        # child cannot outlive the failed setup command.  On restart, preserve
        # the pre-existing generation rather than stopping an otherwise healthy
        # service whose replacement outcome is uncertain.
        status = _gateway_lifecycle_status(executable, child_env=child_env)
        if status and _wait_for_defense_gateway_api(
            data_dir,
            previous_generation=generation_before,
        ):
            ux.echo(" ✓ (ready after launcher timeout)")
            return True
        if not was_running:
            _cleanup_timed_out_gateway_start(executable, child_env=child_env)
        ux.echo(" ✗ (timed out; final status is not healthy)")
        return False


def _wait_for_defense_gateway_api(
    data_dir: str,
    timeout: float = _GATEWAY_API_READY_TIMEOUT_SECONDS,
    *,
    previous_generation: _GatewayRuntimeGeneration | None = None,
    expected_connectors: list[str] | tuple[str, ...] = (),
) -> bool:
    """Wait for the replacement generation's API and connector runtime.

    The daemon start command returns after spawning its child, before that
    child necessarily binds the sidecar API. Connector setup also observes an
    ``active_connector.json`` marker written earlier in gateway startup, so
    neither signal proves that the API is ready. Returning from setup during
    that window makes the command's own mandatory v8 audit handoff fail with
    ``connection refused``.

    A restart has an additional ABA hazard: the retiring API can still answer
    ``/health`` while the replacement process has already published fresh
    connector marker files. Bind readiness to three observations from one
    replacement window: changed PID-record bytes, a newer ``started_at``
    health generation, and the requested connectors reporting ``running``.
    This also covers the platform socket-reclaim retry in the Go API server,
    which may legitimately take up to 30 seconds.
    """
    gateway_cfg = _gateway_api_config(data_dir)
    if gateway_cfg is None:
        return False
    expected = {normalize_connector(name) for name in expected_connectors if name}

    bounded_timeout = max(0.0, timeout)
    deadline = time.monotonic() + bounded_timeout
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        probe_timeout = min(1.0, bounded_timeout, remaining)
        if probe_timeout <= 0:
            break
        # Subtracting a large monotonic timestamp can round a few ulps above
        # the caller's budget. Clamp to that original budget so a single
        # health probe never receives a longer timeout than setup promised,
        # particularly for short test/automation deadlines.
        health = _read_defense_gateway_health_once(gateway_cfg, timeout=probe_timeout)
        api = health.get("api") if health is not None else None
        state = api.get("state") if isinstance(api, dict) else None
        ready = isinstance(state, str) and state.strip().lower() == "running"

        if ready and previous_generation is not None:
            current_pid_marker = _gateway_pid_generation_marker(data_dir)
            if (
                current_pid_marker is None
                or current_pid_marker == previous_generation.pid_marker
                or not _gateway_pid_file_identifies_gateway(gateway_pid_path(data_dir))
            ):
                ready = False

            raw_started_at = health.get("started_at") if health is not None else None
            started_at = raw_started_at.strip() if isinstance(raw_started_at, str) else ""
            if not started_at:
                ready = False
            elif previous_generation.started_at is not None:
                if started_at == previous_generation.started_at:
                    ready = False
            else:
                try:
                    parsed_started_at = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
                    if parsed_started_at.tzinfo is None or parsed_started_at.utcoffset() is None:
                        raise ValueError("gateway started_at must include a timezone")
                    started_epoch = parsed_started_at.timestamp()
                except (OverflowError, ValueError):
                    ready = False
                else:
                    if started_epoch < previous_generation.replacement_not_before:
                        ready = False

        if ready and expected:
            running: set[str] = set()
            raw_connectors = health.get("connectors") if health is not None else None
            if isinstance(raw_connectors, list):
                for item in raw_connectors:
                    if not isinstance(item, dict):
                        continue
                    name = item.get("name")
                    connector_state = item.get("state")
                    if (
                        isinstance(name, str)
                        and isinstance(connector_state, str)
                        and connector_state.strip().lower() == "running"
                    ):
                        running.add(normalize_connector(name))
            if not expected.issubset(running):
                ready = False

        if ready:
            return True
        sleep_for = min(0.2, max(0.0, deadline - time.monotonic()))
        if sleep_for:
            time.sleep(sleep_for)
    return False


def _restart_defense_gateway_native(
    data_dir: str,
    *,
    start_if_stopped: bool = True,
    previous_generation: _GatewayRuntimeGeneration | None = None,
) -> bool:
    """Reload the gateway with the bounded native process-tree runner."""

    from defenseclaw.observability.local_stack import (
        CommandRunner,
        CommandTimeoutError,
        LocalStackError,
        native_command_environment,
    )

    try:
        ctx = click.get_current_context(silent=True)
    except RuntimeError:
        ctx = None
    if ctx is not None:
        ctx.meta[_SETUP_RESTART_HANDLED_KEY] = True

    executable = _gateway_lifecycle_executable(native=True)
    if not executable:
        click.echo("  defenseclaw-gateway: native executable not found.")
        return False

    pid_file = gateway_pid_path(data_dir)
    pid_alive = _is_pid_alive(pid_file)
    if pid_alive and not _gateway_pid_file_identifies_gateway(pid_file):
        click.echo("  defenseclaw-gateway: live gateway.pid did not verify as DefenseClaw gateway.")
        return False
    was_running = pid_alive
    if not was_running and not start_if_stopped:
        return True

    action = "restart" if was_running else "start"
    generation_before = previous_generation or _gateway_runtime_generation_before_restart(data_dir)
    runner = CommandRunner()
    click.echo(
        f"  defenseclaw-gateway: {'restarting' if was_running else 'starting'}...",
        nl=False,
    )
    try:
        # Hold the installed gateway without write or delete sharing until the
        # lifecycle command exits: its controller starts the long-running
        # gateway from this same path, which then still names this file (#643).
        with pinned_executable(executable), _GatewayLifecycleProgress(
            f"{action}ing", note=_audit_upgrade_note(data_dir)
        ):
            result = runner.run(
                [executable, action],
                timeout=_DEFENSE_GATEWAY_LIFECYCLE_TIMEOUT_SECONDS,
                env=native_command_environment(),
                allow_breakaway=True,
            )
    except UnsafePathError as exc:
        ux.echo(" ✗ (installed gateway could not be held for the launch)")
        click.echo(f"    {exc}")
        return False
    except CommandTimeoutError as exc:
        if _wait_for_defense_gateway_api(
            data_dir,
            previous_generation=generation_before,
        ):
            ux.echo(" ✓ (API ready after launcher timeout)")
            return True
        _echo_native_command_diagnostics(exc.result)
        if not was_running:
            _native_gateway_lifecycle_stop(runner, executable)
        ux.echo(" ✗ (timed out; final API state is not healthy)")
        return False
    except LocalStackError as exc:
        ux.echo(" ✗")
        click.echo(f"    {exc}")
        return False
    if result.returncode == 0 and _wait_for_defense_gateway_api(
        data_dir,
        previous_generation=generation_before,
    ):
        ux.echo(" ✓")
        return True
    ux.echo(" ✗")
    _echo_native_command_diagnostics(result)
    if result.returncode == 0:
        click.echo("    The lifecycle command returned, but the sidecar API did not reach running state.")
    return False


def _echo_native_command_diagnostics(result: Any) -> None:
    detail = (getattr(result, "stderr", "") or getattr(result, "stdout", "") or "").strip()
    remedy = _setup_config_write_remedy(detail)
    if remedy:
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.meta[_CONFIG_WRITE_REMEDY_KEY] = remedy
        click.echo(f"    {remedy}")
    else:
        for line in detail.splitlines()[:3]:
            click.echo(f"    {line}")


def _native_gateway_lifecycle_stop(runner, executable: str) -> bool:
    from defenseclaw.observability.local_stack import LocalStackError

    resolved = str(Path(executable).resolve())
    try:
        with pinned_executable(resolved):
            result = runner.run(
                [resolved, "stop"],
                timeout=_DEFENSE_GATEWAY_STOP_TIMEOUT_SECONDS,
            )
    except (LocalStackError, UnsafePathError):
        return False
    return result.returncode == 0


def _stop_defense_gateway_native(data_dir: str) -> bool:
    from defenseclaw.observability.local_stack import CommandRunner

    executable = _gateway_lifecycle_executable(native=True)
    if not executable:
        return False
    if not _native_gateway_lifecycle_stop(CommandRunner(), executable):
        return False
    return not _is_pid_alive(gateway_pid_path(data_dir))


def _gateway_lifecycle_status(
    executable: str,
    *,
    child_env: dict[str, str] | None = None,
) -> bool:
    try:
        result = run_pinned_executable(
            [executable, "status"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=child_env,
            timeout=_DEFENSE_GATEWAY_STATUS_TIMEOUT_SECONDS,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


def _cleanup_timed_out_gateway_start(
    executable: str,
    *,
    child_env: dict[str, str] | None = None,
) -> None:
    try:
        run_pinned_executable(
            [executable, "stop"],
            capture_output=True,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=child_env,
            timeout=_DEFENSE_GATEWAY_STOP_TIMEOUT_SECONDS,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        # The caller already reports failure. The gateway's native PID and
        # identity checks prevent this best-effort cleanup targeting another
        # process.
        return


@setup.result_callback()
@click.pass_context
def _auto_restart_sidecar_after_setup(ctx: click.Context, *_args, **_kwargs) -> None:
    """Auto-restart the defenseclaw-gateway after any ``setup`` subcommand
    that mutates config.yaml.

    Motivation: the gateway applies a change to most keys from its next
    config generation, but reads a few (listeners, a connector's hooks)
    only at startup. Operators could run e.g. ``defenseclaw setup
    guardrail`` and still see the old behaviour from the running
    sidecar. We trigger a restart whenever a setup subcommand writes
    one of those keys to config.yaml (detected from the file's bytes
    before and after, captured in the group callback above); a hot key
    needs none.

    Skip conditions:
      * ``app.cfg`` isn't loaded (e.g. ``setup --help``, or a recovery
        invocation that bypassed the loader) — nothing to do.
      * ``setup trusted-paths`` updates CLI discovery policy, not live gateway
        state. Skipping also preserves the command's exact ``--json`` output
        contract for bootstrap automation.
      * config.yaml mtime unchanged — the subcommand was read-only
        (``setup llm --show``, etc.). The bare connector batch is the narrow
        exception: its explicit readiness marker always runs the gate.
      * Gateway PID file shows the process is not running — generic setup does
        not auto-start a sidecar an operator deliberately stopped. A bare
        connector batch with restart enabled explicitly requests start plus
        all-target verification; only its ``--no-restart`` form stages offline.
    """
    app = ctx.find_object(AppContext)
    if app is None or app.cfg is None:
        return

    if ctx.invoked_subcommand == "trusted-paths":
        return

    # Subcommand already handled the restart itself (e.g. `setup
    # guardrail --restart`) — don't bounce the gateway a second time.
    if ctx.meta.get(_SETUP_RESTART_HANDLED_KEY):
        return

    cfg_path = _config_yaml_path_from_ctx(ctx)
    before = ctx.meta.get(_SETUP_CFG_MTIME_KEY)
    after = _safe_mtime(cfg_path)
    batch_targets_raw = ctx.meta.get(_SETUP_BATCH_READINESS_KEY)
    batch_targets = (
        [normalize_connector(name) for name in batch_targets_raw if isinstance(name, str) and name]
        if isinstance(batch_targets_raw, list | tuple)
        else []
    )
    batch_audits_raw = ctx.meta.get(_SETUP_BATCH_AUDIT_KEY)
    batch_audits = (
        [
            (normalize_connector(connector), mode)
            for connector, mode in batch_audits_raw
            if isinstance(connector, str) and connector and mode in ("observe", "action")
        ]
        if isinstance(batch_audits_raw, list | tuple)
        and all(isinstance(item, list | tuple) and len(item) == 2 for item in batch_audits_raw)
        else []
    )
    # GAP-2356: a changed key in .env needs the restart too.
    secret_changed = bool(ctx.meta.get(SETUP_SECRET_CHANGED_META_KEY))
    if not batch_targets and not secret_changed and (cfg_path is None or after is None or before == after):
        return

    data_dir = app.cfg.data_dir
    if batch_targets:
        click.echo("")
        ux.echo("  Starting/restarting defenseclaw-gateway and verifying connector readiness…")
        required_raw = ctx.meta.get(_SETUP_BATCH_REQUIRED_KEY)
        focus = [
            name
            for name in (
                normalize_connector(raw) for raw in (required_raw if isinstance(required_raw, list | tuple) else ())
                if isinstance(raw, str) and raw
            )
            if name in batch_targets
        ] or batch_targets
        primary = (
            normalize_connector(app.cfg.active_connector())
            if hasattr(app.cfg, "active_connector") and normalize_connector(app.cfg.active_connector()) in focus
            else focus[0]
        )
        migrate_codex_root = "codex" in focus
        try:
            forward_root = _selected_codex_setup_root() if migrate_codex_root else None
            with _temporary_codex_setup_marker(forward_root) if migrate_codex_root else nullcontext():
                _restart_services(
                    data_dir,
                    app.cfg.gateway.host,
                    app.cfg.gateway.port,
                    connector=primary,
                    connectors=batch_targets,
                    wait_for_connector_ready=True,
                    start_if_stopped=True,
                    required_connectors=frozenset(focus),
                    notice_connectors=focus,
                )
            for connector, audit_mode in batch_audits:
                _log_setup_action(
                    app,
                    ACTION_SETUP_HOOK_CONNECTOR,
                    f"connector={connector} mode={audit_mode} surface=hook",
                    allow_offline=False,
                )
        except Exception as exc:  # noqa: BLE001 — readiness failure rolls the whole batch back.
            snapshot = ctx.meta.get(_SETUP_BATCH_ROLLBACK_KEY)
            if isinstance(snapshot, _SetupConfigSnapshot):
                try:
                    with _temporary_codex_setup_marker(None) if migrate_codex_root else nullcontext():
                        _rollback_failed_connector_application(app, snapshot, exc)
                except click.ClickException as failure:
                    hint = _batch_replace_hint(ctx.meta.get(_SETUP_BATCH_REMOVED_KEY), batch_audits)
                    if hint:
                        # Rerunning the same exact-list batch fails the same
                        # way; the hint gives the command that adds one.
                        base = (
                            failure.format_message()
                            .replace("Fix that error, then run the same setup command again; ", "")
                            .replace(", then run the same setup command again.", ".")
                        )
                        failure.message = f"{base} {hint}"
                    raise
            raise
        ux.echo(
            f"  ✓ Configured {len(focus)} connector(s); runtime roster and hook-contract evidence are ready"
        )
        return

    pid_file = gateway_pid_path(data_dir)
    if not _is_pid_alive(pid_file):
        if ctx.meta.get(_SETUP_OFFLINE_NOTED_KEY):
            return
        click.echo("")
        ux.echo("  Config updated. Gateway is not running — changes will take effect on next start.")
        click.echo("    Start it with: defenseclaw-gateway start")
        return

    click.echo("")
    if not secret_changed and _only_hot_config_changes(ctx, cfg_path):
        # The gateway applies a hot key from its next config generation
        # (a webhook, a destination, a scanner setting); only a key it reads
        # once at start needs the bounce.
        ux.echo("  Config updated. The running gateway applies it without a restart.")
        return
    ux.echo("  Auto-restarting defenseclaw-gateway to apply config changes…")
    if not _restart_defense_gateway(data_dir, start_if_stopped=False):
        # GAP-1573: a failed restart left the change unapplied but exited 0.
        _fail_if_restart_failed(["defenseclaw-gateway"])


def _openclaw_gateway_healthy(host: str, port: int, timeout: float = 5.0) -> bool:
    """Probe the OpenClaw gateway HTTP health endpoint."""
    import urllib.error
    import urllib.request

    url = f"http://{host}:{port}/health"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _check_openclaw_gateway(host: str = "127.0.0.1", port: int = 18789) -> bool:
    """Verify the OpenClaw gateway remains healthy after a config change.

    OpenClaw watches openclaw.json and auto-restarts on certain changes
    (e.g. plugins.allow).  A full restart cycle takes ~30s, so a quick
    health check can give a false positive — the gateway answers, then
    goes down for the restart.  We therefore:

      1. Wait up to 30s for the gateway to become healthy.
      2. Keep monitoring for another 30s to make sure it *stays* healthy
         through any config-triggered restart.
      3. If it goes unhealthy during that window, wait up to 60s for
         recovery before giving up.
    """
    import time

    initial_wait = 30
    stable_window = 30
    recovery_timeout = 60
    poll_interval = 3

    click.echo("  agent gateway: monitoring...", nl=False)

    start = time.monotonic()

    # Phase 1 — wait for initial healthy response
    healthy = False
    while time.monotonic() - start < initial_wait:
        if _openclaw_gateway_healthy(host, port):
            healthy = True
            break
        time.sleep(poll_interval)

    if not healthy:
        # GAP-1524: this is OpenClaw's own gateway, not defenseclaw-gateway.
        click.echo(" not running")
        click.echo(f"    The OpenClaw gateway did not respond at {host}:{port} within 30s.")
        click.echo("    Start it: openclaw gateway run (or, as a service: openclaw gateway restart)")
        click.echo("    If it listens on another port: defenseclaw setup gateway --port <port>")
        return False

    # Phase 2 — confirm stability for stable_window seconds
    click.echo(" up", nl=False)
    stable_start = time.monotonic()
    went_unhealthy = False

    while time.monotonic() - stable_start < stable_window:
        time.sleep(poll_interval)
        if not _openclaw_gateway_healthy(host, port):
            went_unhealthy = True
            ux.echo(" → restarting...", nl=False)
            break

    if not went_unhealthy:
        elapsed = int(time.monotonic() - start)
        ux.echo(f" ✓ (healthy, stable for {elapsed}s)")
        return True

    # Phase 3 — gateway went unhealthy (config-triggered restart);
    #           wait up to recovery_timeout for it to come back
    recovery_start = time.monotonic()
    recovered = False
    while time.monotonic() - recovery_start < recovery_timeout:
        if _openclaw_gateway_healthy(host, port):
            recovered = True
            break
        time.sleep(poll_interval)

    if recovered:
        elapsed = int(time.monotonic() - start)
        ux.echo(f" ✓ (recovered after restart, {elapsed}s)")
        return True
    elapsed = int(time.monotonic() - start)
    ux.echo(f" ✗ (unhealthy after {elapsed}s)")
    click.echo(f"    The OpenClaw gateway at {host}:{port} did not recover after its config-triggered restart.")
    click.echo("    Check: openclaw gateway status")
    return False


def _looks_like_secret(value: str) -> bool:
    """Detect if a value looks like an actual secret rather than an env var name.

    The key shapes come from llm_keys.looks_like_key_shape, which the TUI's
    looks_like_secret_value uses too: a value the TUI redacts as a secret must
    also be refused here (GAP-2581, GAP-2594).
    """
    if not value:
        return False
    from defenseclaw.llm_keys import looks_like_key_shape

    if looks_like_key_shape(value):
        return True
    if "bearer " in value.lower() or "-----BEGIN " in value:
        return True
    if len(value) > 30 and not value.isupper():
        return True
    return False


def _print_gateway_summary(gw, *, openclaw: bool = True, data_dir: str | None = None) -> None:
    click.echo()
    ux.ok(f"Saved to {config_path_for_data_dir(data_dir)}")
    click.echo()

    resolved = gw.resolved_token()
    # gateway.host and gateway.port address the OpenClaw gateway, so a
    # hook-only roster has no use for them.
    rows = [("host", gw.host), ("port", str(gw.port))] if openclaw else []
    rows += [
        ("api_port", str(gw.api_port)),
        (
            "token",
            f"via {gw.token_env or _GATEWAY_TOKEN_ENV} (in .env)" if resolved else "generated at gateway start",
        ),
    ]
    if openclaw:
        rows.append(
            (
                "openclaw token",
                f"via {_OPENCLAW_GATEWAY_TOKEN_ENV} (in .env)"
                if _openclaw_credential_saved()
                else "gateway.auth.token in openclaw.json",
            )
        )

    for key, val in rows:
        label = (f"gateway.{key}:").ljust(20)
        click.echo(f"    {ux._style(label, fg='bright_black', bold=True)} {val}")
    click.echo()

    # The setup restart step that runs after every saved change restarts a
    # running gateway or says the change applies on the next start, so this
    # summary carries no start or "takes effect" line of its own.
    if openclaw and not resolved:
        ux.subhead("(local mode — ensure OpenClaw is running on this machine)")
    click.echo()


# ---------------------------------------------------------------------------
# setup splunk
# ---------------------------------------------------------------------------

_SPLUNK_GENERAL_TERMS_URL = "https://www.splunk.com/en_us/legal/splunk-general-terms.html"

_SPLUNK_LOCAL_HEC_DEFAULTS = {
    "hec_endpoint": "http://127.0.0.1:8088/services/collector/event",
    "index": "defenseclaw_local",
    "source": "defenseclaw",
    "sourcetype": "defenseclaw:json",
}

_SPLUNK_BRIDGE_ENV_REL = os.path.join("splunk-bridge", "env", ".env")
_SPLUNK_BRIDGE_DEFAULT_HEC_URL = "https://127.0.0.1:8088/services/collector/event"

# Every name authored by the current bridge env contract, plus names shipped
# by earlier supported bundles and the native controller's generated token.
# The bridge shell and native controller both overlay their private env file
# after the ambient environment is scrubbed. A configured gateway bearer name
# must therefore never collide with any of these names or a different managed
# value would be reintroduced into Docker/Compose descendants.
_SPLUNK_BRIDGE_MANAGED_ENV_NAMES = frozenset(
    {
        "AWS_ACCESS_KEY_ID",
        "AWS_REGION",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "DEFENSECLAW_HEC_TOKEN",
        "DEFENSECLAW_HEC_URL",
        "DEFENSECLAW_INDEX",
        "DEFENSECLAW_INTEGRATION_ENABLED",
        "DEFENSECLAW_LOCAL_PASSWORD",
        "DEFENSECLAW_LOCAL_SPLUNK_HEC_TOKEN",
        "DEFENSECLAW_LOCAL_USERNAME",
        "DEFENSECLAW_REF",
        "DEFENSECLAW_SOURCE",
        "DEFENSECLAW_SOURCETYPE",
        "DEPLOYMENT_ENVIRONMENT",
        "NEMOCLAW_LOCAL_MODEL",
        "NEMOCLAW_LOCAL_OLLAMA_HOST",
        "NEMOCLAW_LOCAL_POLICY_MODE",
        "NEMOCLAW_LOCAL_PROVIDER",
        "NEMOCLAW_LOCAL_SANDBOX_NAME",
        "NEMOCLAW_REF",
        "PHONE_HOME_ENABLED",
        "PHONE_HOME_HEC_TOKEN",
        "PHONE_HOME_HEC_URL",
        "S3_BUCKET",
        "S3_ENDPOINT_URL",
        "S3_EXPORT_ENABLED",
        "S3_EXPORT_INTERVAL_SECONDS",
        "S3_EXPORT_LOOKBACK_SECONDS",
        "S3_EXPORT_ONCE",
        "S3_EXPORT_WINDOW_SECONDS",
        "S3_PREFIX",
        "S3_SSE",
        "SPLUNK_ENV_FILE",
        "SPLUNK_GENERAL_TERMS",
        "SPLUNK_HEC_TOKEN",
        "SPLUNK_IMAGE",
        "SPLUNK_LICENSE_URI",
        "SPLUNK_PASSWORD",
        "SPLUNK_START_ARGS",
        "TENANT_ID",
        "WORKSPACE_ID",
    }
)


def _native_windows_local_splunk() -> bool:
    """Select the argument-vector native controller only on Windows."""

    return platform_support.host_os() == "windows"


@click.group("splunk", invoke_without_command=True)
@click.pass_context
@click.option(
    "--o11y",
    "enable_o11y",
    is_flag=True,
    default=False,
    help="Enable Splunk Observability Cloud (OTLP traces + metrics)",
)
@click.option(
    "--logs",
    "enable_logs",
    is_flag=True,
    default=False,
    help="Enable local Splunk via Docker (HEC logs + dashboards, Free mode)",
)
@click.option(
    "--s3-export", is_flag=True, default=False, help="Enable local Splunk and start the optional S3 exporter sidecar"
)
@click.option("--s3-bucket", default=None, help="S3 bucket for --s3-export (or set S3_BUCKET)")
@click.option("--s3-prefix", default=None, help="S3 prefix for --s3-export (default: agentwatch/defenseclaw)")
@click.option("--aws-region", default=None, help="AWS region for --s3-export (default: us-west-2)")
@click.option(
    "--enterprise",
    "enable_enterprise",
    is_flag=True,
    default=False,
    help="Enable remote Splunk Enterprise via HEC endpoint + token",
)
@click.option("--realm", default=None, help="Splunk O11y realm (e.g. us1, us0, eu0)")
@click.option(
    "--access-token",
    default=None,
    envvar="DEFENSECLAW_SETUP_SPLUNK_ACCESS_TOKEN",
    show_envvar=True,
    help=(
        "Splunk O11y access token."
        " Command-line values are visible to other local users (ps); prefer the env var."
    ),
)
@click.option("--hec-endpoint", default=None, help="Remote Splunk Enterprise HEC endpoint")
@click.option(
    "--hec-token",
    default=None,
    envvar="DEFENSECLAW_SETUP_SPLUNK_HEC_TOKEN",
    show_envvar=True,
    help=(
        "Remote Splunk Enterprise HEC token."
        " Command-line values are visible to other local users (ps); prefer the env var."
    ),
)
@click.option("--app-name", default=None, help="OTEL service name (default: defenseclaw)")
@click.option(
    "--index",
    "logs_index",
    default=None,
    help=("HEC index for --logs/--enterprise (default: defenseclaw_local for local, defenseclaw for enterprise)"),
)
@click.option("--source", "logs_source", default=None, help="HEC source for --logs/--enterprise (default: defenseclaw)")
@click.option(
    "--sourcetype",
    "logs_sourcetype",
    default=None,
    help="HEC sourcetype for --logs/--enterprise (default: defenseclaw:json for local, _json for enterprise)",
)
@click.option("--traces/--no-traces", "enable_traces", default=None, help="Enable/disable trace export (O11y)")
@click.option("--metrics/--no-metrics", "enable_metrics", default=None, help="Enable/disable metrics export (O11y)")
@click.option(
    "--logs-export/--no-logs-export", "enable_logs_export", default=None, help="Enable/disable logs export (O11y)"
)
@click.option("--disable", is_flag=True, help="Disable Splunk integration(s)")
@click.option(
    "--accept-splunk-license", is_flag=True, help="Acknowledge the Splunk General Terms for local Splunk enablement"
)
@click.option(
    "--skip-test",
    is_flag=True,
    help="Save remote Splunk Enterprise setup without the live HEC probe that otherwise runs first",
)
@click.option(
    "--show-credentials",
    is_flag=True,
    help="Show the generated HEC token and runtime-only Splunk bootstrap secret",
)
@click.option(
    "--refresh-bundle/--no-refresh-bundle",
    "refresh_bundle",
    default=True,
    show_default=True,
    help=(
        "Before starting local Splunk, refresh ~/.defenseclaw/splunk-bridge/ "
        "from the wheel/repo bundle so newly-shipped compose, bin, app, and "
        "s3_exporter changes take effect. Operator secrets (env/.env) are "
        "preserved. If the stack is already running, it will be stopped, "
        "refreshed, and restarted automatically."
    ),
)
@click.option("--non-interactive", is_flag=True, help="Use flags instead of prompts")
def setup_splunk(
    ctx: click.Context,
    enable_o11y: bool,
    enable_logs: bool,
    s3_export: bool,
    s3_bucket: str | None,
    s3_prefix: str | None,
    aws_region: str | None,
    enable_enterprise: bool,
    realm: str | None,
    access_token: str | None,
    hec_endpoint: str | None,
    hec_token: str | None,
    app_name: str | None,
    logs_index: str | None,
    logs_source: str | None,
    logs_sourcetype: str | None,
    enable_traces: bool | None,
    enable_metrics: bool | None,
    enable_logs_export: bool | None,
    disable: bool,
    accept_splunk_license: bool,
    skip_test: bool,
    show_credentials: bool,
    refresh_bundle: bool,
    non_interactive: bool,
) -> None:
    """Configure Splunk integration for DefenseClaw.

    Three independent pipelines are available:

    \b
      --o11y   Splunk Observability Cloud (traces + metrics via OTLP HTTP)
               No local infrastructure needed. Requires a Splunk access token.
    \b
      --logs   Local Splunk (Docker, HEC logs + dashboards)
               Starts the bundled profile in Splunk Free mode from day 1.
               Requires Docker.
    \b
      --enterprise
               Remote Splunk Enterprise HEC endpoint + token.
               No Docker, local bridge, or Splunk-side automation.
               Probes the HEC endpoint before saving; a failed probe
               saves nothing (exit 1). --skip-test saves without it.

    Both can run simultaneously. Without flags, runs an interactive wizard.
    """
    if ctx.invoked_subcommand is not None:
        return

    local_route_requested = enable_logs or s3_export or show_credentials or (disable and enable_logs)
    if local_route_requested and not local_shell_stacks_supported():
        raise click.ClickException(LOCAL_SHELL_STACKS_UNSUPPORTED_REASON)

    app = ctx.find_object(AppContext)
    if app is None:
        raise click.ClickException("App context unavailable")

    if show_credentials:
        _show_splunk_credentials(app.cfg.data_dir)
        return

    if disable:
        _disable_splunk(app, enable_o11y, enable_logs, enable_enterprise, non_interactive)
        return

    if s3_export:
        # The S3 exporter ships as a sidecar to the local Splunk
        # docker compose stack — there is no Docker-free S3 path. Emit
        # a one-line notice so operators are not surprised when the
        # Docker pre-flight checks below run.
        if not enable_logs:
            ux.echo(
                "  note: --s3-export implies --logs (the S3 exporter is a "
                "sidecar to the local Splunk stack). Running Docker pre-flight "
                "checks…"
            )
        enable_logs = True

    if not enable_o11y and not enable_logs and not enable_enterprise and not non_interactive:
        _interactive_splunk_setup(app, realm, access_token, app_name, skip_test=skip_test)
        return

    if not enable_o11y and not enable_logs and not enable_enterprise and non_interactive:
        click.echo(
            "  error: specify --o11y, --logs, --enterprise, or a combination with --non-interactive",
            err=True,
        )
        raise SystemExit(1)

    did_o11y = False
    did_logs = False
    did_enterprise = False

    def configure_o11y() -> None:
        nonlocal did_o11y
        if not enable_o11y:
            return
        _setup_o11y(
            app,
            realm or "us1",
            access_token,
            app_name or "defenseclaw",
            non_interactive=non_interactive,
            traces=enable_traces,
            metrics=enable_metrics,
            logs_export=enable_logs_export,
        )
        did_o11y = True

    def configure_logs() -> None:
        nonlocal did_logs
        if not enable_logs:
            return
        did_logs = _setup_logs(
            app,
            non_interactive=non_interactive,
            accept_splunk_license=accept_splunk_license,
            index=logs_index,
            source=logs_source,
            sourcetype=logs_sourcetype,
            s3_export=s3_export,
            s3_bucket=s3_bucket,
            s3_prefix=s3_prefix,
            aws_region=aws_region,
            refresh_bundle=refresh_bundle,
        )

    def configure_enterprise() -> None:
        nonlocal did_enterprise
        if not enable_enterprise:
            return
        _setup_enterprise(
            app,
            hec_endpoint=hec_endpoint,
            hec_token=hec_token,
            index=logs_index,
            source=logs_source,
            sourcetype=logs_sourcetype,
            non_interactive=non_interactive,
            skip_test=skip_test,
        )
        did_enterprise = True

    native_combined = _native_windows_local_splunk() and enable_logs and (enable_o11y or enable_enterprise)
    if native_combined:
        gateway_token_env = _configured_gateway_token_env_name(app.cfg)
        native_child_env = _splunk_bridge_child_env(
            gateway_token_env,
            platform_name="nt",
        )
        # Resolve every interactive/flag prerequisite and prove the entire
        # native Local Splunk environment before the first remote-pipeline
        # config write. Local Splunk runs last so its gateway reload activates
        # the complete combined generation exactly once.
        if enable_o11y:
            resolved_access_token = access_token or os.environ.get("SPLUNK_ACCESS_TOKEN", "")
            if not resolved_access_token and non_interactive:
                click.echo("  error: --access-token required (or set SPLUNK_ACCESS_TOKEN env var)", err=True)
                raise SystemExit(1)
            if not resolved_access_token:
                resolved_access_token = _prompt_splunk_token(None)
            if not resolved_access_token:
                click.echo("  error: access token is required for Splunk O11y", err=True)
                raise SystemExit(1)
            access_token = resolved_access_token
        if enable_enterprise:
            resolved_hec_endpoint = (hec_endpoint or "").strip()
            if not resolved_hec_endpoint and non_interactive:
                click.echo(
                    "  error: --hec-endpoint is required with --enterprise --non-interactive",
                    err=True,
                )
                raise SystemExit(1)
            if not resolved_hec_endpoint:
                resolved_hec_endpoint = click.prompt(
                    "  HEC endpoint",
                    default="https://splunk.example.com:8088/services/collector/event",
                )
            # Only an explicit input: a saved credential belongs to another destination.
            resolved_hec_token = hec_token or ""
            if not resolved_hec_token and non_interactive:
                click.echo(
                    "  error: --hec-token required (or set DEFENSECLAW_SETUP_SPLUNK_HEC_TOKEN)",
                    err=True,
                )
                raise SystemExit(1)
            if not resolved_hec_token:
                resolved_hec_token = _prompt_splunk_hec_token()
            if not resolved_hec_token:
                click.echo("  error: HEC token is required for Splunk Enterprise", err=True)
                raise SystemExit(1)
            hec_endpoint = resolved_hec_endpoint
            hec_token = resolved_hec_token
        if not _ensure_splunk_license_acceptance(
            accept_splunk_license=accept_splunk_license,
            non_interactive=non_interactive,
        ):
            return
        accept_splunk_license = True
        if s3_export and not (s3_bucket or os.environ.get("S3_BUCKET")):
            click.echo("  error: --s3-bucket is required with --s3-export (or set S3_BUCKET)", err=True)
            raise SystemExit(1)
        from defenseclaw.observability.local_splunk import preflight_native_local_splunk_setup
        from defenseclaw.observability.local_stack import LocalStackError

        try:
            preflight_native_local_splunk_setup(
                app.cfg.data_dir,
                license_accepted=True,
                require_s3=s3_export,
                environment=native_child_env,
            )
        except LocalStackError as exc:
            raise click.ClickException(f"Local Splunk preflight failed: {exc}") from exc

        config_path = str(config_path_for_data_dir(app.cfg.data_dir))
        dotenv_path = os.path.join(app.cfg.data_dir, ".env")
        config_snapshot = _snapshot_regular_file(config_path, what="DefenseClaw config")
        dotenv_snapshot = _snapshot_dotenv(dotenv_path)
        setattr(app, _NATIVE_SPLUNK_CONFIG_SNAPSHOT_ATTR, config_snapshot)
        setattr(app, _NATIVE_SPLUNK_DOTENV_SNAPSHOT_ATTR, dotenv_snapshot)
        try:
            configure_o11y()
            configure_enterprise()
            configure_logs()
        except BaseException as exc:
            rollback_errors: list[str] = []
            try:
                _restore_regular_file_snapshot(
                    config_path,
                    config_snapshot[0],
                    config_snapshot[1],
                    what="DefenseClaw config",
                )
            except Exception as restore_exc:
                rollback_errors.append(f"config restore: {restore_exc}")
            try:
                _restore_dotenv_snapshot(dotenv_path, dotenv_snapshot[0], dotenv_snapshot[1])
            except Exception as restore_exc:
                rollback_errors.append(f"credential restore: {restore_exc}")
            try:
                _reload_cfg_from_data_dir(app)
            except Exception as reload_exc:
                rollback_errors.append(f"config reload after restore: {reload_exc}")
            if rollback_errors:
                raise click.ClickException(
                    "Combined Splunk setup failed and rollback was incomplete: " + "; ".join(rollback_errors)
                ) from exc
            raise
        finally:
            delattr(app, _NATIVE_SPLUNK_CONFIG_SNAPSHOT_ATTR)
            delattr(app, _NATIVE_SPLUNK_DOTENV_SNAPSHOT_ATTR)
    else:
        # Preserve the established macOS/Linux and remote-only sequence.
        configure_o11y()
        configure_logs()
        configure_enterprise()

    if not did_o11y and not did_logs and not did_enterprise:
        return

    # Note: no app.cfg.save() here — the observability writer invoked
    # from _apply_o11y_config / _apply_logs_config already persists to
    # config.yaml atomically. A second cfg.save() would be a no-op
    # round-trip now (Config.save deep-merges over the existing file
    # and preserves unmodelled keys), but it's still
    # wasteful so we skip it to keep this path single-writer.
    click.echo(f"  Config saved to {config_path_for_data_dir(app.cfg.data_dir)}")
    click.echo()
    _print_splunk_status(app)
    print_redaction_status_hint(app.cfg)
    click.echo()
    _print_splunk_next_steps(
        did_o11y, did_logs, did_enterprise,
        local_splunk_free=_local_splunk_license_is_free(app.local_splunk_license_group),
    )

    if app.logger:
        parts: list[str] = []
        if did_o11y:
            parts.append("o11y=enabled")
        if did_logs:
            parts.append("logs=enabled")
            if s3_export:
                parts.append("s3_export=enabled")
        if did_enterprise:
            parts.append("enterprise=enabled")
        _log_setup_action(app, ACTION_SETUP_SPLUNK, " ".join(parts), allow_offline=True)


# Register `defenseclaw setup splunk dashboards` (Terraform-backed dashboard
# and detector provisioning for Splunk Observability Cloud).
setup.add_command(setup_splunk)
setup_splunk.add_command(splunk_o11y_dashboards)


# ---------------------------------------------------------------------------
# Interactive wizard
# ---------------------------------------------------------------------------


def _interactive_splunk_setup(
    app: AppContext,
    realm: str | None,
    access_token: str | None,
    app_name: str | None,
    *,
    skip_test: bool = False,
) -> None:
    click.echo()
    click.echo("  Splunk Integration Setup")
    ux.echo("  ────────────────────────")
    click.echo()
    click.echo("  DefenseClaw supports three Splunk pipelines. You can enable any combination.")
    click.echo()
    click.echo("  1. Splunk Observability Cloud (O11y)")
    click.echo("     Sends traces + metrics + logs via OTLP HTTP directly to Splunk cloud.")
    click.echo("     No local infrastructure needed. Requires a Splunk O11y access token.")
    click.echo()
    click.echo("  2. Local Splunk (Logs)")
    if local_shell_stacks_supported():
        click.echo("     Spins up a local Splunk container via Docker in Free mode from day 1.")
        click.echo("     Audit events are sent via HEC. Includes pre-built dashboards for DefenseClaw.")
        click.echo("     Requires Docker.")
    else:
        click.echo(f"     {LOCAL_SHELL_STACKS_UNSUPPORTED_REASON}")
    click.echo()
    click.echo("  3. Splunk Enterprise (Remote HEC)")
    click.echo("     Sends audit events to an existing Splunk Enterprise HEC endpoint.")
    click.echo("     Requires only a HEC endpoint and HEC token.")
    click.echo()

    did_o11y = False
    did_logs = False
    did_enterprise = False

    if _native_windows_local_splunk():
        enable_o11y = click.confirm("  Enable Splunk Observability Cloud (traces + metrics)?", default=False)
        enable_logs = local_shell_stacks_supported() and click.confirm(
            "  Enable local Splunk (Docker, HEC logs, Free mode)?", default=False
        )
        enable_enterprise = click.confirm("  Enable remote Splunk Enterprise (HEC)?", default=False)
        if enable_logs:
            # Reject an invalid configured variable name before any selected
            # remote integration mutates config in this combined transaction.
            _validated_splunk_gateway_token_env_name(
                _configured_gateway_token_env_name(app.cfg),
                platform_name="nt",
            )
        combined = enable_logs and (enable_o11y or enable_enterprise)
        config_path = str(config_path_for_data_dir(app.cfg.data_dir))
        dotenv_path = os.path.join(app.cfg.data_dir, ".env")
        config_snapshot = None
        dotenv_snapshot = None
        if combined:
            config_snapshot = _snapshot_regular_file(config_path, what="DefenseClaw config")
            dotenv_snapshot = _snapshot_dotenv(dotenv_path)
            setattr(app, _NATIVE_SPLUNK_CONFIG_SNAPSHOT_ATTR, config_snapshot)
            setattr(app, _NATIVE_SPLUNK_DOTENV_SNAPSHOT_ATTR, dotenv_snapshot)
        try:
            if enable_o11y:
                _interactive_o11y(app, realm, access_token, app_name)
                did_o11y = True
                click.echo()
                _interactive_o11y_dashboards(app)
                click.echo()
            # Native Local Splunk is intentionally last: its transactional
            # gateway reload activates every selected pipeline in one runtime
            # generation, and a failure restores the outer snapshots.
            if enable_enterprise:
                _interactive_enterprise(app, skip_test=skip_test)
                did_enterprise = True
            if enable_logs:
                did_logs = _interactive_logs(app)
        except BaseException as exc:
            rollback_errors: list[str] = []
            if combined and config_snapshot is not None and dotenv_snapshot is not None:
                try:
                    _restore_regular_file_snapshot(
                        config_path,
                        config_snapshot[0],
                        config_snapshot[1],
                        what="DefenseClaw config",
                    )
                    _restore_dotenv_snapshot(dotenv_path, dotenv_snapshot[0], dotenv_snapshot[1])
                    _reload_cfg_from_data_dir(app)
                except Exception as restore_exc:
                    rollback_errors.append(str(restore_exc))
            if rollback_errors:
                raise click.ClickException(
                    "Interactive Splunk setup failed and rollback was incomplete: " + "; ".join(rollback_errors)
                ) from exc
            raise
        finally:
            if combined:
                delattr(app, _NATIVE_SPLUNK_CONFIG_SNAPSHOT_ATTR)
                delattr(app, _NATIVE_SPLUNK_DOTENV_SNAPSHOT_ATTR)
    else:
        # Preserve the established macOS/Linux wizard sequence unchanged.
        if click.confirm("  Enable Splunk Observability Cloud (traces + metrics)?", default=False):
            _interactive_o11y(app, realm, access_token, app_name)
            did_o11y = True
            click.echo()
            _interactive_o11y_dashboards(app)
            click.echo()

        if local_shell_stacks_supported() and click.confirm(
            "  Enable local Splunk (Docker, HEC logs, Free mode)?", default=False
        ):
            did_logs = _interactive_logs(app)

        if click.confirm("  Enable remote Splunk Enterprise (HEC)?", default=False):
            _interactive_enterprise(app, skip_test=skip_test)
            did_enterprise = True

    if not did_o11y and not did_logs and not did_enterprise:
        click.echo()
        click.echo("  No Splunk pipelines enabled. Run again to configure.")
        return

    # The canonical v8 destination writer already persisted config.yaml;
    # avoid a second whole-document Config.save() after the surgical write.
    click.echo()
    click.echo(f"  Config saved to {config_path_for_data_dir(app.cfg.data_dir)}")
    click.echo()
    _print_splunk_status(app)
    print_redaction_status_hint(app.cfg)
    click.echo()
    _print_splunk_next_steps(
        did_o11y, did_logs, did_enterprise,
        local_splunk_free=_local_splunk_license_is_free(app.local_splunk_license_group),
    )

    if app.logger:
        parts = []
        if did_o11y:
            parts.append("o11y=enabled")
        if did_logs:
            parts.append("logs=enabled")
        if did_enterprise:
            parts.append("enterprise=enabled")
        _log_setup_action(app, ACTION_SETUP_SPLUNK, " ".join(parts), allow_offline=True)


def _interactive_o11y(
    app: AppContext,
    realm: str | None,
    access_token: str | None,
    app_name: str | None,
) -> None:
    click.echo()
    click.echo("  Splunk Observability Cloud")
    ux.echo("  ──────────────────────────")
    click.echo()

    realm = click.prompt("  Realm (e.g. us1, us0, eu0)", default=realm or "us1")
    access_token = _prompt_splunk_token(access_token)
    app_name = click.prompt("  Service name", default=app_name or "defenseclaw")

    click.echo()
    click.echo("  Signals to export:")
    enable_traces = click.confirm("    Enable traces?", default=True)
    enable_metrics = click.confirm("    Enable metrics?", default=True)
    enable_logs = click.confirm("    Enable logs (to Log Observer)?", default=False)

    _apply_o11y_config(
        app,
        realm,
        access_token,
        app_name,
        enable_traces=enable_traces,
        enable_metrics=enable_metrics,
        enable_logs=enable_logs,
    )


def _interactive_o11y_dashboards(app: AppContext) -> bool:
    click.echo()
    click.echo("  Splunk O11y Dashboards")
    ux.echo("  ──────────────────────")
    click.echo()
    if not click.confirm("  Install Splunk Observability Cloud dashboards now?", default=False):
        return False

    o11y_api_token = click.prompt(
        "  O11y API token (not the ingest token)",
        default="",
        show_default=False,
        hide_input=True,
    )
    if not o11y_api_token:
        click.echo("  error: O11y API token is required to install dashboards", err=True)
        raise SystemExit(1)

    apply_dashboards(
        app,
        api_url=None,
        o11y_api_token=o11y_api_token,
        name_prefix="",
        with_detectors=False,
        enable_detectors=False,
        detector_notifications=(),
        work_dir=None,
        state_path=None,
        terraform_bin="terraform",
        plugin_dir=None,
        skip_init=False,
        skip_validate=False,
        timeout=900,
        yes=True,
    )
    return True


def _prompt_splunk_token(current: str | None) -> str:
    env_val = os.environ.get("SPLUNK_ACCESS_TOKEN", "")
    if current:
        hint = _mask(current)
    elif env_val:
        hint = f"from env: {_mask(env_val)}"
    else:
        hint = "(not set)"

    val = click.prompt(
        f"  O11y ingest access token [{hint}]",
        default="",
        show_default=False,
        hide_input=True,
    )
    if val:
        return val
    return current or env_val


def _prompt_splunk_hec_token() -> str:
    # Each remote Splunk destination has its own credential, so the prompt
    # never offers one saved for another destination.
    return click.prompt("  HEC token", default="", show_default=False, hide_input=True)


def _interactive_logs(app: AppContext) -> bool:
    click.echo()
    click.echo("  Local Splunk")
    ux.echo("  ────────────")
    click.echo()

    if not _accept_splunk_license_interactive():
        click.echo("  Local Splunk enablement cancelled.")
        return False

    if not _native_windows_local_splunk():
        _require_local_splunk_docker()

    index = click.prompt("  Index name", default="defenseclaw_local")
    source = click.prompt("  Source", default="defenseclaw")
    sourcetype = click.prompt("  Sourcetype", default="defenseclaw:json")

    _apply_logs_config(app, index=index, source=source, sourcetype=sourcetype)
    return True


def _interactive_enterprise(app: AppContext, *, skip_test: bool = False) -> None:
    click.echo()
    click.echo("  Splunk Enterprise")
    ux.echo("  ─────────────────")
    click.echo()

    endpoint = click.prompt(
        "  HEC endpoint",
        default="https://splunk.example.com:8088/services/collector/event",
    )
    token = _prompt_splunk_hec_token()
    if not token:
        click.echo("  error: HEC token is required for Splunk Enterprise", err=True)
        raise SystemExit(1)
    index = click.prompt("  Index name", default="defenseclaw")
    source = click.prompt("  Source", default="defenseclaw")
    sourcetype = click.prompt("  Sourcetype", default="_json")

    _apply_enterprise_config(
        app,
        endpoint=endpoint,
        token=token,
        index=index,
        source=source,
        sourcetype=sourcetype,
        skip_test=skip_test,
    )
    click.echo("  Splunk Enterprise configured (HEC)")


# ---------------------------------------------------------------------------
# Non-interactive setup helpers
# ---------------------------------------------------------------------------


def _setup_o11y(
    app: AppContext,
    realm: str,
    access_token: str | None,
    app_name: str,
    *,
    non_interactive: bool,
    traces: bool | None = None,
    metrics: bool | None = None,
    logs_export: bool | None = None,
) -> None:
    token = access_token or os.environ.get("SPLUNK_ACCESS_TOKEN", "")
    if not token and non_interactive:
        click.echo("  error: --access-token required (or set SPLUNK_ACCESS_TOKEN env var)", err=True)
        raise SystemExit(1)
    if not token:
        token = _prompt_splunk_token(None)
    if not token:
        click.echo("  error: access token is required for Splunk O11y", err=True)
        raise SystemExit(1)

    _apply_o11y_config(
        app,
        realm,
        token,
        app_name,
        enable_traces=traces if traces is not None else True,
        enable_metrics=metrics if metrics is not None else True,
        enable_logs=logs_export if logs_export is not None else False,
    )
    click.echo(f"  Splunk O11y configured (realm={realm})")


def _setup_logs(
    app: AppContext,
    *,
    non_interactive: bool,
    accept_splunk_license: bool,
    index: str | None = None,
    source: str | None = None,
    sourcetype: str | None = None,
    s3_export: bool = False,
    s3_bucket: str | None = None,
    s3_prefix: str | None = None,
    aws_region: str | None = None,
    refresh_bundle: bool = True,
) -> bool:
    if not _ensure_splunk_license_acceptance(
        accept_splunk_license=accept_splunk_license,
        non_interactive=non_interactive,
    ):
        return False

    if not _native_windows_local_splunk():
        _require_local_splunk_docker()

    if s3_export and not (s3_bucket or os.environ.get("S3_BUCKET")):
        click.echo("  error: --s3-bucket is required with --s3-export (or set S3_BUCKET)", err=True)
        raise SystemExit(1)

    _apply_logs_config(
        app,
        index=index or "defenseclaw_local",
        source=source or "defenseclaw",
        sourcetype=sourcetype or "defenseclaw:json",
        s3_export=s3_export,
        s3_bucket=s3_bucket,
        s3_prefix=s3_prefix,
        aws_region=aws_region,
        refresh_bundle=refresh_bundle,
    )
    click.echo(_local_splunk_configured_line(app.local_splunk_license_group))
    return True


def _local_splunk_license_is_free(license_group: object) -> bool:
    """Splunk Free has no Web login; every other licence asks for one (GAP-1398, GAP-1750)."""
    return str(license_group or "").strip().lower() == "free"


def _local_splunk_configured_line(license_group: str) -> str:
    if _local_splunk_license_is_free(license_group):
        return "  Local Splunk configured (Free mode from day 1)"
    if license_group:
        return f"  Local Splunk configured (license: {license_group})"
    return "  Local Splunk configured"


def _setup_enterprise(
    app: AppContext,
    *,
    hec_endpoint: str | None,
    hec_token: str | None,
    index: str | None = None,
    source: str | None = None,
    sourcetype: str | None = None,
    non_interactive: bool,
    skip_test: bool = False,
) -> None:
    endpoint = (hec_endpoint or "").strip()
    if not endpoint:
        if non_interactive:
            click.echo(
                "  error: --hec-endpoint is required with --enterprise --non-interactive",
                err=True,
            )
            raise SystemExit(1)
        endpoint = click.prompt(
            "  HEC endpoint",
            default="https://splunk.example.com:8088/services/collector/event",
        )

    # Only an explicit input: a saved credential belongs to another destination.
    token = hec_token or ""
    if not token and non_interactive:
        click.echo(
            "  error: --hec-token required (or set DEFENSECLAW_SETUP_SPLUNK_HEC_TOKEN)",
            err=True,
        )
        raise SystemExit(1)
    if not token:
        token = _prompt_splunk_hec_token()
    if not token:
        click.echo("  error: HEC token is required for Splunk Enterprise", err=True)
        raise SystemExit(1)

    _apply_enterprise_config(
        app,
        endpoint=endpoint,
        token=token,
        index=index or "defenseclaw",
        source=source or "defenseclaw",
        sourcetype=sourcetype or "_json",
        skip_test=skip_test,
    )
    click.echo("  Splunk Enterprise configured (HEC)")


def _print_splunk_license_notice() -> None:
    click.echo("  Local Splunk enablement requires acceptance of the Splunk General Terms:")
    click.echo(f"    {_SPLUNK_GENERAL_TERMS_URL}")
    click.echo("  If you do not agree, do not download, start, access, or use the software.")
    click.echo()


def _accept_splunk_license_interactive() -> bool:
    _print_splunk_license_notice()
    return click.confirm(
        "  Do you accept the Splunk General Terms for this local Splunk workflow?",
        default=False,
    )


def _ensure_splunk_license_acceptance(
    *,
    accept_splunk_license: bool,
    non_interactive: bool,
) -> bool:
    if accept_splunk_license:
        return True

    if non_interactive:
        click.echo("  error: --accept-splunk-license is required with --logs --non-interactive", err=True)
        click.echo(f"         Review the Splunk General Terms: {_SPLUNK_GENERAL_TERMS_URL}", err=True)
        raise SystemExit(1)

    if not _accept_splunk_license_interactive():
        click.echo("  Local Splunk enablement cancelled.")
        return False

    return True


# ---------------------------------------------------------------------------
# Config writers
# ---------------------------------------------------------------------------


def _apply_v8_observability_preset(
    app: AppContext,
    preset_id: str,
    inputs: dict[str, str],
    *,
    name: str | None = None,
    signals: tuple[str, ...] | None = None,
    secret_value: str | None = None,
    local_stack: dict[str, str] | None = None,
    legacy_local_destination: tuple[dict[str, Any], str] | None = None,
    allow_private_networks: bool = False,
    probe_timeout: float | None = None,
) -> str:
    """Write one setup alias through the canonical v8 destination writer.

    Only local Splunk setup passes *local_stack*, the record of the container
    it started; that sink alone uses the isolated local credential reference.
    """

    from defenseclaw.commands.cmd_setup_observability import (
        _add_v8_destination,
        _require_v8_operator_status,
    )
    from defenseclaw.observability import resolve_preset
    from defenseclaw.observability.v8_presets import destination_name, resolve_inputs

    _require_v8_operator_status(app.cfg.data_dir)
    preset = resolve_preset(preset_id)
    resolved = resolve_inputs(preset, inputs)
    resolved_name = destination_name(preset, name, resolved)
    _add_v8_destination(
        app.cfg.data_dir,
        preset,
        resolved,
        name=resolved_name,
        enabled=True,
        signals=signals,
        token_value=secret_value,
        target=None,
        dry_run=False,
        allow_private_networks=allow_private_networks,
        local_stack=local_stack,
        legacy_local_destination=legacy_local_destination,
        probe_timeout=probe_timeout,
    )
    return resolved_name


def _apply_o11y_config(
    app: AppContext,
    realm: str,
    access_token: str,
    app_name: str,
    *,
    enable_traces: bool,
    enable_metrics: bool,
    enable_logs: bool,
) -> None:
    """Keep ``setup splunk --o11y`` as a v8 destination preset alias."""

    signals = tuple(
        s
        for s, on in (
            ("traces", enable_traces),
            ("metrics", enable_metrics),
            ("logs", enable_logs),
        )
        if on
    )
    _apply_v8_observability_preset(
        app,
        "splunk-o11y",
        {"realm": realm},
        name=app_name,
        signals=signals or ("traces",),
        secret_value=access_token or None,
    )
    # OTEL_SERVICE_NAME stays a sibling env var: the OTel SDK env takes
    # precedence over resource.attributes.service.name, so this keeps the
    # effective service name even if the user later edits the YAML.
    _save_secret_to_dotenv("OTEL_SERVICE_NAME", app_name, app.cfg.data_dir)
    # Reload the non-observability Config view after the canonical v8 write.
    # Pin the reload to app.cfg.data_dir (not the default ~/.defenseclaw) so
    # unit tests that point at a temp dir see their own writes — the
    # CLI path always matches because production callers set
    # DEFENSECLAW_HOME to the same dir.
    _reload_cfg_from_data_dir(app)


def _apply_logs_config(
    app: AppContext,
    *,
    index: str,
    source: str,
    sourcetype: str,
    s3_export: bool = False,
    s3_bucket: str | None = None,
    s3_prefix: str | None = None,
    aws_region: str | None = None,
    refresh_bundle: bool = True,
) -> None:
    """Start the local Splunk stack and record its sink as a canonical HEC destination."""
    from defenseclaw.observability.v8_presets import local_splunk_destination_name, local_splunk_record

    native_windows = _native_windows_local_splunk()
    gateway_token_env = _validated_splunk_gateway_token_env_name(
        _configured_gateway_token_env_name(app.cfg),
        platform_name="nt" if native_windows else None,
    )
    if native_windows:
        _apply_native_windows_logs_config(
            app,
            index=index,
            source=source,
            sourcetype=sourcetype,
            s3_export=s3_export,
            s3_bucket=s3_bucket,
            s3_prefix=s3_prefix,
            aws_region=aws_region,
            refresh_bundle=refresh_bundle,
            gateway_token_env=gateway_token_env,
        )
        # Native Windows local Splunk always runs the Free licence.
        app.local_splunk_license_group = "Free"
        return

    # Prove an unrecorded legacy sink belongs to this exact bridge before the
    # stack is refreshed or stopped. A matching name or loopback URL alone is
    # also possible for a remote destination reached through a tunnel.
    preferred = local_splunk_destination_name(_planned_local_splunk_hec_url(app.cfg.data_dir))
    legacy_local_destination = _verified_legacy_local_splunk_destination(
        app.cfg.data_dir, preferred, native_windows=False, gateway_token_env=gateway_token_env,
    )
    _local_splunk_sink_name_or_exit(app, preferred, legacy_local_destination=legacy_local_destination)
    contract = _bootstrap_bridge(
        app.cfg.data_dir,
        gateway_token_env=gateway_token_env,
        s3_export=s3_export,
        s3_bucket=s3_bucket,
        s3_prefix=s3_prefix,
        aws_region=aws_region,
        refresh_bundle=refresh_bundle,
    )
    if not contract:
        raise SystemExit(1)
    app.local_splunk_license_group = str(contract.get("license_group", "") or "")

    hec_url = contract.get("hec_url", _SPLUNK_LOCAL_HEC_DEFAULTS["hec_endpoint"])
    hec_token = contract.get("hec_token", "")
    # The record (the container setup started, with DefenseClaw's marker) is
    # what makes this the local sink; its name and address never do.
    record = local_splunk_record(_local_splunk_container_id(gateway_token_env))
    parsed = urlparse(hec_url)
    host = parsed.hostname or "127.0.0.1"
    port = str(parsed.port or 8088)

    _apply_v8_observability_preset(
        app,
        "splunk-hec",
        {
            "host": host,
            "port": port,
            # Pass the bootstrap URL verbatim so the bridge's chosen
            # scheme (http for local docker-compose free-mode, https
            # otherwise) survives into config.yaml unchanged.
            "endpoint": hec_url,
            "index": index,
            "source": source,
            "sourcetype": sourcetype,
            "verify_tls": "false",
        },
        name=_local_splunk_sink_name_or_exit(
            app, local_splunk_destination_name(hec_url), legacy_local_destination=legacy_local_destination,
        ),
        secret_value=hec_token or None,
        local_stack=record,
        legacy_local_destination=legacy_local_destination,
        # The local Splunk container listens on this computer.
        allow_private_networks=True,
    )
    _reload_cfg_from_data_dir(app)


def _planned_local_splunk_hec_url(data_dir: str) -> str:
    """The HEC address the macOS and Linux bridge will report, read without changing anything.

    The bridge reports ``DEFENSECLAW_HEC_URL`` from its private env file. A
    first setup creates that file from the seeded template.
    """

    env_file = os.path.join(data_dir, _SPLUNK_BRIDGE_ENV_REL)
    reject_symlink(env_file, what="Splunk bridge env file")
    entries = _load_dotenv(env_file) if os.path.isfile(env_file) else _load_splunk_bridge_example_env(data_dir)
    return entries.get("DEFENSECLAW_HEC_URL") or _SPLUNK_BRIDGE_DEFAULT_HEC_URL


def _local_splunk_sink_name_or_exit(
    app: AppContext, preferred: str, *, legacy_local_destination: tuple[dict[str, Any], str] | None = None,
) -> str:
    """The destination local setup writes; refuse one it did not record."""

    from defenseclaw.commands.cmd_setup_observability import _local_splunk_sink_name, _v8_authored_destinations

    try:
        return _local_splunk_sink_name(
            _v8_authored_destinations(app.cfg.data_dir), preferred,
            legacy_local_destination=legacy_local_destination[0] if legacy_local_destination else None,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


def _verified_legacy_local_splunk_destination(
    data_dir: str, preferred: str, *, native_windows: bool, gateway_token_env: str,
) -> tuple[dict[str, Any], str] | None:
    """Identify a pre-record sink only with its bridge contract and exact Docker ownership."""
    verified = _verified_legacy_local_splunk_container(
        data_dir, preferred, native_windows=native_windows, gateway_token_env=gateway_token_env,
    )
    return None if verified is None else (verified[0], verified[1])


def record_legacy_local_splunk_sink(data_dir: str, *, gateway_token_env: str = "") -> str | None:
    """Store the local setup record in a Splunk sink 1.0.3 or earlier local setup created (GAP-2128).

    Those releases wrote no record, so 1.0.4 and later count that sink as
    remote, and its exporter sends the HEC token to whatever account listens
    on its loopback address once the stack is stopped (GAP-2115 checks only a
    recorded sink). The upgrade records the sink only when the bridge contract
    and the exact Docker ownership prove it is this account's local stack, the
    same proof a rerun of local setup uses; every other destination stays
    remote and unchanged. Returns the name of the recorded destination, or
    None when there is nothing to record.
    """
    from defenseclaw import config_writer
    from defenseclaw.commands.cmd_setup_observability import _v8_authored_destination_snapshot
    from defenseclaw.observability.v8_presets import (
        NATIVE_LOCAL_SPLUNK_DESTINATION,
        local_splunk_destination_name,
        local_splunk_record,
    )
    from defenseclaw.observability.v8_writer import mutate_v8_config
    from defenseclaw.observability.v8_yaml import V8YAMLMutation

    if not (Path(data_dir) / "splunk-bridge").is_dir():
        return None
    native_windows = _native_windows_local_splunk()
    preferred = (
        NATIVE_LOCAL_SPLUNK_DESTINATION if native_windows
        else local_splunk_destination_name(_planned_local_splunk_hec_url(data_dir))
    )
    verified = _verified_legacy_local_splunk_container(
        data_dir, preferred, native_windows=native_windows, gateway_token_env=gateway_token_env,
    )
    if verified is None:
        return None
    _, proven_sha256, container_id = verified
    config_path = config_path_for_data_dir(data_dir)
    with config_writer.hold_lock(config_path, timeout_s=None):
        authored, source_sha256 = _v8_authored_destination_snapshot(data_dir)
        if source_sha256 != proven_sha256:
            return None
        index = next(index for index, item in enumerate(authored) if item.get("name") == preferred)
        # One mutation per record key, as local setup writes it: the
        # observability path allowlist names the record's keys, not the block.
        mutate_v8_config(
            config_path,
            [
                V8YAMLMutation.set(("observability", "destinations", index, "local_stack", key), value)
                for key, value in local_splunk_record(container_id).items()
            ],
            data_dir=data_dir,
            expected_before_sha256=source_sha256,
            actor=config_writer.ACTOR_MIGRATION,
        )
    return preferred


def _verified_legacy_local_splunk_container(
    data_dir: str, preferred: str, *, native_windows: bool, gateway_token_env: str,
) -> tuple[dict[str, Any], str, str] | None:
    """The pre-record sink, its config digest and the ID of the container that proves it."""
    from defenseclaw.commands.cmd_setup_observability import _stored_secret, _v8_authored_destination_snapshot
    from defenseclaw.observability.local_splunk import COMPOSE_PROJECT, LOCAL_TOKEN_ENV
    from defenseclaw.observability.local_stack import CommandRunner, LocalStackError
    from defenseclaw.observability.v8_config import load_masked_v8_with_source
    from defenseclaw.observability.v8_presets import is_recorded_local_splunk

    authored, source_sha256 = _v8_authored_destination_snapshot(data_dir)
    masked_existing = next((item for item in authored if item.get("name") == preferred), None)
    if masked_existing is None:
        return None
    source_bytes = config_path_for_data_dir(data_dir).read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != source_sha256:
        return None
    _, source = load_masked_v8_with_source(source_bytes)
    destinations = source.get("observability", {}).get("destinations", [])
    existing = next((item for item in destinations if isinstance(item, dict) and item.get("name") == preferred), None)
    expected_ref = LOCAL_TOKEN_ENV if native_windows else "DEFENSECLAW_SPLUNK_HEC_TOKEN"
    if (
        existing is None or is_recorded_local_splunk(existing) or "local_stack" in existing
        or existing.get("kind") != "splunk_hec" or existing.get("token_env") != expected_ref
    ):
        return None
    stack_dir = Path(data_dir) / "splunk-bridge"
    bin_dir = stack_dir / "bin"
    compose_dir = stack_dir / "compose"
    env_dir = stack_dir / "env"
    bridge = bin_dir / "splunk-claw-bridge"
    compose = compose_dir / "docker-compose.local.yml"
    env_file = env_dir / ".env"
    try:
        for path in (stack_dir, bin_dir, compose_dir, env_dir, bridge, compose, env_file):
            reject_symlink(path, what="local Splunk bridge ownership path")
            if not path.exists():
                return None
        if not all(path.is_dir() for path in (stack_dir, bin_dir, compose_dir, env_dir)):
            return None
        if not all(path.is_file() for path in (bridge, compose, env_file)):
            return None
        contract = _load_dotenv(str(env_file))
        credential = _stored_secret(data_dir, expected_ref)
        if (
            not credential or contract.get("DEFENSECLAW_HEC_TOKEN") != credential
            or existing.get("endpoint") != contract.get("DEFENSECLAW_HEC_URL")
        ):
            return None
        docker = shutil.which("docker")
        if not docker:
            return None
        runner = CommandRunner()
        environment = _splunk_bridge_child_env(gateway_token_env, platform_name="nt" if native_windows else None)
        listed = runner.run(
            [docker, "ps", "--all", "--no-trunc", "--filter", f"label=com.docker.compose.project={COMPOSE_PROJECT}",
             "--filter", "label=com.docker.compose.service=splunk", "--format", "{{.ID}}"],
            timeout=10, env=environment,
        )
        ids = listed.stdout.splitlines() if listed.returncode == 0 else []
        if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{64}", ids[0]):
            return None
        inspected = runner.run(
            [docker, "inspect", "--format", "{{json .Config.Labels}}", ids[0]],
            timeout=8, env=environment,
        )
        labels = _json.loads(inspected.stdout) if inspected.returncode == 0 else None
        if not isinstance(labels, dict):
            return None
        def same_path(raw: str, expected: Path) -> bool:
            return os.path.normcase(os.path.abspath(raw)) == os.path.normcase(os.path.abspath(expected))
        config_files = str(labels.get("com.docker.compose.project.config_files", ""))
        if (
            labels.get("com.docker.compose.project") != COMPOSE_PROJECT
            or labels.get("com.docker.compose.service") != "splunk"
            or not same_path(
                str(labels.get("com.docker.compose.project.working_dir", "")),
                stack_dir if native_windows else compose_dir,
            )
            or not any(same_path(item.strip(), compose) for item in config_files.split(",") if item.strip())
        ):
            return None
    except (OSError, ValueError, LocalStackError):
        return None
    return masked_existing, source_sha256, ids[0]


def _local_splunk_container_id(gateway_token_env: str) -> str:
    """The full ID of the Splunk container the macOS and Linux bridge started."""

    from defenseclaw.observability.local_splunk import running_splunk_container_id
    from defenseclaw.observability.local_stack import CommandRunner, LocalStackError

    docker = shutil.which("docker")
    try:
        if not docker:
            raise LocalStackError("docker is not on PATH")
        return running_splunk_container_id(docker, CommandRunner(), _splunk_bridge_child_env(gateway_token_env))
    except LocalStackError as exc:
        raise click.ClickException(f"could not record the local Splunk container: {exc}") from exc


def _apply_native_windows_logs_config(
    app: AppContext,
    *,
    index: str,
    source: str,
    sourcetype: str,
    s3_export: bool,
    s3_bucket: str | None,
    s3_prefix: str | None,
    aws_region: str | None,
    refresh_bundle: bool,
    gateway_token_env: str,
) -> None:
    """Commit native Local Splunk, its sink, and gateway as one transaction."""

    native_child_env = _splunk_bridge_child_env(
        gateway_token_env,
        platform_name="nt",
    )

    from defenseclaw.observability.local_splunk import (
        LOCAL_TOKEN_ENV,
        NativeSplunkSetupTransaction,
        running_splunk_container_id,
        start_native_local_splunk,
    )
    from defenseclaw.observability.local_stack import LocalStackError
    from defenseclaw.observability.v8_presets import NATIVE_LOCAL_SPLUNK_DESTINATION, local_splunk_record

    config_path = str(config_path_for_data_dir(app.cfg.data_dir))
    dotenv_path = os.path.join(app.cfg.data_dir, ".env")
    config_snapshot = getattr(app, _NATIVE_SPLUNK_CONFIG_SNAPSHOT_ATTR, None)
    if config_snapshot is None:
        config_snapshot = _snapshot_regular_file(config_path, what="DefenseClaw config")
    dotenv_snapshot = getattr(app, _NATIVE_SPLUNK_DOTENV_SNAPSHOT_ATTR, None)
    if dotenv_snapshot is None:
        dotenv_snapshot = _snapshot_dotenv(dotenv_path)
    prior_token_present = LOCAL_TOKEN_ENV in os.environ
    prior_token = os.environ.get(LOCAL_TOKEN_ENV)
    pid_file = gateway_pid_path(app.cfg.data_dir)
    gateway_was_running = _is_pid_alive(pid_file) and _gateway_pid_file_identifies_gateway(pid_file)
    transaction: NativeSplunkSetupTransaction | None = None
    contract = None
    config_mutated = False
    # Refuse a destination local setup did not record before the stack starts.
    legacy_local_destination = _verified_legacy_local_splunk_destination(
        app.cfg.data_dir, NATIVE_LOCAL_SPLUNK_DESTINATION,
        native_windows=True, gateway_token_env=gateway_token_env,
    )
    sink_name = _local_splunk_sink_name_or_exit(
        app, NATIVE_LOCAL_SPLUNK_DESTINATION, legacy_local_destination=legacy_local_destination,
    )
    click.echo("  Pre-flight checks:")
    try:
        transaction = start_native_local_splunk(
            app.cfg.data_dir,
            license_accepted=True,
            index=index,
            source=source,
            sourcetype=sourcetype,
            s3_export=s3_export,
            s3_bucket=s3_bucket,
            s3_prefix=s3_prefix,
            aws_region=aws_region,
            refresh_bundle=refresh_bundle,
            environment=native_child_env,
        )
        contract = transaction.contract
        click.echo("    Docker Desktop, Compose v2, Linux containers, assets, and ports... ok")
        controller = transaction.controller
        # The record of the container started here is what makes this the
        # local sink; its name and address never do.
        record = local_splunk_record(
            running_splunk_container_id(controller.docker_path, controller.runner, controller.environment)
        )

        # Readiness is complete before the first DefenseClaw configuration
        # byte or root dotenv secret is changed.
        config_mutated = True
        _apply_v8_observability_preset(
            app,
            "splunk-hec",
            {
                "host": "127.0.0.1",
                "port": "8088",
                "endpoint": contract.hec_url,
                "index": contract.index,
                "source": contract.source,
                "sourcetype": contract.sourcetype,
                "verify_tls": "false",
            },
            name=sink_name,
            secret_value=contract.hec_token,
            local_stack=record,
            legacy_local_destination=legacy_local_destination,
            allow_private_networks=True,
        )
        _reload_cfg_from_data_dir(app)

        if not _restart_defense_gateway_native(app.cfg.data_dir, start_if_stopped=True):
            raise LocalStackError("DefenseClaw gateway reload failed after Local Splunk configuration")
        transaction.controller.emit_product_telemetry("integration_configured")
        transaction.commit()
    except BaseException as exc:
        # Restore config and the shared dotenv before restoring the prior
        # gateway generation so it can never observe the failed sink.
        rollback_errors: list[str] = []
        if config_mutated:
            try:
                _restore_regular_file_snapshot(
                    config_path,
                    config_snapshot[0],
                    config_snapshot[1],
                    what="DefenseClaw config",
                )
            except Exception as restore_exc:
                rollback_errors.append(f"config restore: {restore_exc}")
            try:
                _restore_dotenv_snapshot(dotenv_path, dotenv_snapshot[0], dotenv_snapshot[1])
            except Exception as restore_exc:
                rollback_errors.append(f"credential restore: {restore_exc}")
            if prior_token_present and prior_token is not None:
                os.environ[LOCAL_TOKEN_ENV] = prior_token
            else:
                os.environ.pop(LOCAL_TOKEN_ENV, None)
        if transaction is not None:
            try:
                transaction.rollback()
            except Exception as rollback_exc:
                rollback_errors.append(f"stack restore: {rollback_exc}")
        if config_mutated:
            try:
                _reload_cfg_from_data_dir(app)
            except Exception as reload_exc:
                rollback_errors.append(f"config reload after restore: {reload_exc}")
            if gateway_was_running:
                if not _restart_defense_gateway_native(app.cfg.data_dir, start_if_stopped=True):
                    rollback_errors.append("prior gateway generation did not restart")
            elif _is_pid_alive(pid_file) and _gateway_pid_file_identifies_gateway(pid_file):
                if not _stop_defense_gateway_native(app.cfg.data_dir):
                    rollback_errors.append("gateway created by the failed attempt did not stop")
        if rollback_errors:
            raise click.ClickException(
                "Local Splunk setup failed and rollback was incomplete: " + "; ".join(rollback_errors)
            ) from exc
        if isinstance(exc, KeyboardInterrupt | SystemExit):
            raise
        if isinstance(exc, click.ClickException):
            raise
        raise click.ClickException(f"Local Splunk setup failed: {exc}") from exc

    click.echo("  Local Splunk is ready")
    click.echo(f"    Web UI: {contract.splunk_web_url}")
    click.echo("    License: Free")
    click.echo("    Web authentication: disabled in Splunk Free mode")
    click.echo("    HEC: ready (token stored securely)")


def _apply_enterprise_config(
    app: AppContext,
    *,
    endpoint: str,
    token: str,
    index: str,
    source: str,
    sourcetype: str,
    skip_test: bool = False,
) -> str:
    """Configure a remote Splunk Enterprise HEC sink.

    This is intentionally config-only: no Docker preflight, local bridge
    bootstrap, Splunk license prompt, or Splunk-side token/index creation.
    Without *skip_test*, one live HEC probe of the validated candidate runs
    before anything is saved; a failed probe stops setup with config.yaml
    and .env unchanged (GAP-1600).
    """
    from defenseclaw.commands.cmd_setup_observability import DestinationProbeFailed

    click.echo("  Live HEC probe skipped." if skip_test else "  Live HEC probe:")
    try:
        name = _apply_v8_observability_preset(
            app,
            "splunk-enterprise",
            {
                "endpoint": endpoint,
                "index": index,
                "source": source,
                "sourcetype": sourcetype,
            },
            secret_value=token or None,
            probe_timeout=None if skip_test else 10.0,
        )
    except DestinationProbeFailed as exc:
        click.echo(f"  error: {exc.message}", err=True)
        click.echo(
            "  Nothing was saved. Fix the HEC endpoint or token, or run again with --skip-test "
            "to save it without the probe.",
            err=True,
        )
        raise SystemExit(1) from exc
    except ValueError as exc:
        message = str(exc)
        if "set allow_private_networks" in message:
            message = (
                "Private HEC collector: use defenseclaw setup observability add "
                "splunk-enterprise --endpoint <url> --allow-private-networks "
                "(plus your index and token options)."
            )
        click.echo(f"  error: {message}", err=True)
        raise SystemExit(2) from exc
    _reload_cfg_from_data_dir(app)
    return name


def _reload_cfg_from_data_dir(app: AppContext) -> None:
    """Reload ``app.cfg`` from ``app.cfg.data_dir``.

    ``config.load()`` only reads from ``DEFENSECLAW_HOME`` (or the
    default ``~/.defenseclaw``). Tests build the ``Config`` directly
    with a temp ``data_dir`` and never set the env var, so a bare
    ``config.load()`` call would read the user's real home and
    overwrite the test's in-memory state. We temporarily pin
    ``DEFENSECLAW_HOME`` to ``app.cfg.data_dir`` across the reload so
    the writer's atomic YAML update is the only input. Production
    callers already set ``DEFENSECLAW_HOME`` to ``data_dir`` so this
    is a no-op there.
    """
    from defenseclaw import config as cfg_mod

    data_dir = app.cfg.data_dir
    previous = os.environ.get("DEFENSECLAW_HOME")
    os.environ["DEFENSECLAW_HOME"] = data_dir
    try:
        app.cfg = cfg_mod.load()
    finally:
        if previous is None:
            os.environ.pop("DEFENSECLAW_HOME", None)
        else:
            os.environ["DEFENSECLAW_HOME"] = previous


# ---------------------------------------------------------------------------
# Bridge bootstrap
# ---------------------------------------------------------------------------


def _resolve_bridge_bin(data_dir: str) -> str | None:
    """Locate the splunk-claw-bridge script. Checks ~/.defenseclaw/splunk-bridge/
    first (seeded by init), then the bundled source."""
    return splunk_bridge_bin(data_dir)


def _validated_gateway_token_env_name(raw_name: Any) -> str:
    """Return one exact portable environment name without normalizing it."""

    if raw_name is None:
        return ""
    if not isinstance(raw_name, str):
        raise click.ClickException("gateway.token_env must be a portable environment variable name")
    if raw_name != raw_name.strip() or (raw_name and not dotenv_key_is_valid(raw_name)):
        raise click.ClickException("gateway.token_env must be a portable environment variable name")
    return raw_name


def _configured_gateway_token_env_name(cfg: Any) -> str:
    """Return the configured gateway token variable name after validation."""

    gateway = getattr(cfg, "gateway", None)
    return _validated_gateway_token_env_name(getattr(gateway, "token_env", ""))


def _validated_splunk_gateway_token_env_name(
    gateway_token_env: Any,
    *,
    platform_name: str | None = None,
) -> str:
    """Reject names that a Local Splunk private env overlay can recreate."""

    configured_name = _validated_gateway_token_env_name(gateway_token_env)
    if not configured_name:
        return ""
    case_insensitive = (platform_name or os.name) == "nt"
    compared_name = configured_name.casefold() if case_insensitive else configured_name
    managed_names = (
        {name.casefold() for name in _SPLUNK_BRIDGE_MANAGED_ENV_NAMES}
        if case_insensitive
        else _SPLUNK_BRIDGE_MANAGED_ENV_NAMES
    )
    if compared_name in managed_names:
        raise click.ClickException(
            "gateway.token_env must not collide with a Local Splunk managed environment variable name"
        )
    return configured_name


def _splunk_bridge_child_env(
    gateway_token_env: str = "",
    *,
    environment: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> dict[str, str]:
    """Return the bridge environment without any gateway bearer variable.

    Iterate names first and fetch values only for retained entries so the
    configured gateway token value is never read while constructing the child
    environment. Windows environment names are case-insensitive.
    """

    configured_name = _validated_splunk_gateway_token_env_name(
        gateway_token_env,
        platform_name=platform_name,
    )
    blocked_names = {
        _GATEWAY_TOKEN_ENV,
        _OPENCLAW_GATEWAY_TOKEN_ENV,
    }
    if configured_name:
        blocked_names.add(configured_name)
    case_insensitive = (platform_name or os.name) == "nt"
    if case_insensitive:
        blocked_names = {name.casefold() for name in blocked_names}

    source = os.environ if environment is None else environment
    child_env: dict[str, str] = {}
    for name in source:
        compared_name = name.casefold() if case_insensitive else name
        if compared_name in blocked_names:
            continue
        child_env[name] = source[name]
    return child_env


def _preflight_splunk_bridge_image(
    env_file: str,
    child_env: dict[str, str],
    *,
    image_override: str | None = None,
) -> None:
    """Resolve an image before changing the private env or running Compose stack."""
    preflight = str(bundled_splunk_bridge_dir() / "bin" / "splunk-claw-bridge")
    preflight_args = [preflight, "preflight-image", "--env-file", env_file]
    if image_override:
        preflight_args.extend(["--image", image_override])
    try:
        preflight_kwargs = {
            "capture_output": True, "text": True, "timeout": 10800, "check": False,
            "env": child_env,
        }
        if click.get_text_stream("stderr").isatty():
            # A registry download may take hours; show daemon progress.
            preflight_kwargs.pop("capture_output")
            preflight_kwargs.update(stdout=subprocess.PIPE, stderr=None)
        checked = subprocess.run(preflight_args, **preflight_kwargs)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        raise click.ClickException(
            f"Local Splunk image preflight failed; local stack was left untouched: {exc}"
        ) from exc
    if checked.returncode != 0:
        _echo_bridge_output_tail(checked)
        raise click.ClickException("Local Splunk image is unavailable; local stack was left untouched")


def _refresh_and_maybe_restart_splunk_bridge(
    data_dir: str,
    *,
    env_file: str | None = None,
    child_env: dict[str, str] | None = None,
    gateway_token_env: str = "",
    image_override: str | None = None,
    image_preflighted: bool = False,
) -> RefreshResult:
    """Resolve the image before stopping a running stack, then refresh its bundle."""
    effective_child_env = _splunk_bridge_child_env(
        gateway_token_env,
        environment=child_env,
    )
    was_running = is_compose_project_running(
        SPLUNK_COMPOSE_PROJECT,
        environment=effective_child_env,
    )
    stopped = False
    if was_running:
        if not image_preflighted:
            _preflight_splunk_bridge_image(
                env_file or os.path.join(data_dir, _SPLUNK_BRIDGE_ENV_REL),
                effective_child_env,
                image_override=image_override,
            )
        ux.echo(f"  {ux.dim('→')} Stopping running local Splunk stack to refresh bundle...")
        bridge = _resolve_bridge_bin(data_dir)
        if bridge:
            try:
                down_args = [bridge, "down"]
                if env_file:
                    down_args.extend(["--env-file", env_file])
                subprocess.run(
                    down_args,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                    env=effective_child_env,
                )
                stopped = True
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
                click.echo(f"    warning: could not stop stack: {exc}")
        else:
            ux.echo(
                "    warning: bridge binary missing — cannot stop stack cleanly. Run 'defenseclaw init' to seed."
            )

    result = refresh_splunk_bridge(data_dir)
    result.was_running = was_running
    result.stopped = stopped

    if result.skipped_reason:
        ux.echo(f"  {ux.dim('→')} Bundle refresh skipped: {result.skipped_reason}")
        return result
    if result.errors:
        for err in result.errors[:3]:
            click.echo(f"  warning: refresh: {err}")
    if result.refreshed:
        count = len(result.refreshed_paths)
        preserved_count = len(result.preserved_paths)
        click.echo(
            f"  {ux.bold('Bundle refreshed:')} {result.seeded_dest}{os.sep} "
            f"({count} file{'s' if count != 1 else ''} updated, "
            f"{preserved_count} preserved)"
        )
    else:
        ux.echo(f"  {ux.dim('→')} Bundle refresh: no changes (seeded copy already matches bundle)")
    return result


def _bootstrap_bridge(
    data_dir: str,
    *,
    gateway_token_env: str = "",
    s3_export: bool = False,
    s3_bucket: str | None = None,
    s3_prefix: str | None = None,
    aws_region: str | None = None,
    refresh_bundle: bool = True,
) -> dict[str, str] | None:
    """Start the local Splunk bridge and return the connection contract.

    When ``refresh_bundle=True`` (the default) we sync
    ``~/.defenseclaw/splunk-bridge/`` from the wheel/repo bundle before
    invoking ``up`` so newly-shipped compose, bin, app, and
    ``s3_exporter/`` changes take effect without requiring the operator
    to ``rm -rf`` the seeded copy. If a docker-compose project for the
    Splunk stack is already running we stop it first (Docker named
    volumes survive ``down``, so user data is preserved) so the new
    bundle is what gets brought back up.
    """
    env = _splunk_bridge_child_env(gateway_token_env)
    env_file = _ensure_private_splunk_bridge_env(data_dir)
    replacement_image = _replacement_splunk_image(env_file)
    if replacement_image:
        _preflight_splunk_bridge_image(env_file, env, image_override=replacement_image)
    # Only this invocation can vouch for the image it verified. Older seeded
    # bridge scripts ignore the marker and run their usual startup check.
    env.pop("DEFENSECLAW_SPLUNK_PREFLIGHTED_IMAGE", None)
    preflighted_image = replacement_image
    if refresh_bundle:
        selected_image = replacement_image or _load_dotenv(env_file).get("SPLUNK_IMAGE")
        refresh = _refresh_and_maybe_restart_splunk_bridge(
            data_dir,
            env_file=env_file,
            child_env=env,
            gateway_token_env=gateway_token_env,
            image_override=replacement_image,
            image_preflighted=bool(replacement_image),
        )
        if refresh.stopped:
            preflighted_image = selected_image
    _migrate_retired_splunk_image(env_file)

    bridge = _resolve_bridge_bin(data_dir)
    if not bridge:
        click.echo("  Splunk bridge runtime not found.")
        click.echo("  Run 'defenseclaw init' to seed it, or install from source.")
        return None

    click.echo("  Starting local Splunk (the first image download may take a while)...")
    # The bridge has its own private env file and never needs the gateway
    # bearer. Supplying the same explicit child environment to refresh/down
    # and up prevents it (and docker/compose descendants) from inheriting the
    # gateway credential.
    if s3_export:
        env["S3_EXPORT_ENABLED"] = "true"
        if s3_bucket:
            env["S3_BUCKET"] = s3_bucket
        if s3_prefix:
            env["S3_PREFIX"] = s3_prefix
        if aws_region:
            env["AWS_REGION"] = aws_region
    # Hoist `result` out of the try so the exception handlers below can
    # surface the bridge's stdout/stderr tails. Without this, a malformed
    # or empty JSON contract was reported only as the bare json module
    # exception ("Expecting value: line 1 column 1 (char 0)"), forcing
    # operators to re-run the bridge by hand to see what actually failed.
    result: subprocess.CompletedProcess[str] | None = None
    try:
        run_kwargs = {"capture_output": True, "text": True, "timeout": 10800, "env": env}
        if click.get_text_stream("stderr").isatty():
            # Keep the JSON contract on stdout while Docker reports image
            # download progress to the operator's terminal.
            run_kwargs.pop("capture_output")
            run_kwargs.update(stdout=subprocess.PIPE, stderr=None)
        if preflighted_image:
            run_kwargs["env"] = {**env, "DEFENSECLAW_SPLUNK_PREFLIGHTED_IMAGE": preflighted_image}
        result = subprocess.run(
            [bridge, "up", "--env-file", env_file, "--output", "json"],
            **run_kwargs,
        )
        if result.returncode != 0:
            click.echo(f"  Bridge startup failed (exit {result.returncode})")
            _echo_bridge_output_tail(result)
            return None

        stdout = (result.stdout or "").strip()
        if not stdout:
            click.echo(
                "  Bridge startup error: bridge exited 0 but produced no JSON "
                "contract on stdout (expected from `splunk-claw-bridge up "
                "--output json`)"
            )
            _echo_bridge_output_tail(result)
            return None
        contract = _json.loads(stdout)
        click.echo("  Local Splunk is ready")
        web_url = contract.get("splunk_web_url", "http://127.0.0.1:8000")
        click.echo(f"    Web UI: {web_url}")
        free = _local_splunk_license_is_free(contract.get("license_group", ""))
        if free:
            click.echo("    License: Free")
        click.echo()
        if free:
            # Splunk Free has no Web login: the UI opens as admin (GAP-1398).
            click.echo("  Splunk Web: no login in Free mode (it opens as admin)")
        else:
            # Any other license asks for the admin login (GAP-1750).
            click.echo(
                "  Splunk Web: log in as admin; show the password with: defenseclaw setup splunk --show-credentials"
            )
        env_file = os.path.join(data_dir, "splunk-bridge", "env", ".env")
        click.echo(f"    Runtime secret: stored in {env_file}")
        return contract
    except subprocess.TimeoutExpired:
        click.echo("  Bridge startup timed out after 3 hours (including image download)")
        return None
    except _json.JSONDecodeError as exc:
        click.echo(f"  Bridge startup error: malformed JSON contract ({exc})")
        if result is not None:
            _echo_bridge_output_tail(result)
        return None
    except OSError as exc:
        click.echo(f"  Bridge startup error: {exc}")
        if result is not None:
            _echo_bridge_output_tail(result)
        return None


def _ensure_private_splunk_bridge_env(data_dir: str) -> str:
    """Create the private bridge env file used by the local Splunk stack.

    The bridge intentionally refuses to fall back to the checked-in
    ``.env.example`` because it contains public placeholders. The CLI
    setup path is responsible for creating an operator-owned copy with
    fresh local credentials, then passing it explicitly to the bridge.
    Existing files are preserved.
    """
    env_file = os.path.join(data_dir, _SPLUNK_BRIDGE_ENV_REL)
    reject_symlink(env_file, what="Splunk bridge env file")
    if os.path.isfile(env_file):
        _chmod_private_best_effort(env_file)
        return env_file

    example = _load_splunk_bridge_example_env(data_dir)
    if not example.get("SPLUNK_IMAGE"):
        raise click.ClickException("Splunk bridge env template is missing SPLUNK_IMAGE")

    env_dir = os.path.dirname(env_file)
    os.makedirs(env_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(env_dir, 0o700)
    except OSError:
        pass

    hec_token = str(uuid.uuid4())
    entries = dict(example)
    entries.update(
        {
            "SPLUNK_START_ARGS": "--accept-license",
            "SPLUNK_LICENSE_URI": "Free",
            "SPLUNK_GENERAL_TERMS": "--accept-sgt-current-at-splunk-com",
            "SPLUNK_PASSWORD": f"DefenseClawLocal-{secrets.token_hex(16)}!",
            "SPLUNK_HEC_TOKEN": hec_token,
            "DEFENSECLAW_HEC_URL": entries.get("DEFENSECLAW_HEC_URL", _SPLUNK_BRIDGE_DEFAULT_HEC_URL),
            "DEFENSECLAW_HEC_TOKEN": hec_token,
            "DEFENSECLAW_INDEX": entries.get("DEFENSECLAW_INDEX", "defenseclaw_local"),
            "DEFENSECLAW_SOURCETYPE": entries.get("DEFENSECLAW_SOURCETYPE", "defenseclaw:json"),
            "DEFENSECLAW_SOURCE": entries.get("DEFENSECLAW_SOURCE", "defenseclaw"),
            "DEFENSECLAW_INTEGRATION_ENABLED": "true",
        }
    )
    _write_dotenv(env_file, entries)
    return env_file


def _migrate_retired_splunk_image(env_file: str) -> None:
    """Upgrade 0.8.10 and 1.0.0-1.0.3 private envs; remove after the 1.0.x bridge."""
    image = _replacement_splunk_image(env_file)
    if image is None:
        return
    entries = _load_dotenv(env_file)
    entries["SPLUNK_IMAGE"] = image
    _write_dotenv(env_file, entries)


def _replacement_splunk_image(env_file: str) -> str | None:
    """Find the retired image's replacement without changing the private env."""
    from defenseclaw.observability.local_splunk import RETIRED_SPLUNK_IMAGE

    entries = _load_dotenv(env_file)
    if entries.get("SPLUNK_IMAGE") != RETIRED_SPLUNK_IMAGE:
        return None
    current_template = _load_dotenv(str(bundled_splunk_bridge_dir() / "env" / ".env.example"))
    image = current_template.get("SPLUNK_IMAGE", "")
    if not image or image == RETIRED_SPLUNK_IMAGE:
        raise click.ClickException("Bundled Splunk image reference is unavailable")
    return image


def _load_splunk_bridge_example_env(data_dir: str) -> dict[str, str]:
    candidates = (
        os.path.join(data_dir, "splunk-bridge", "env", ".env.example"),
        str(bundled_splunk_bridge_dir() / "env" / ".env.example"),
    )
    for path in candidates:
        if os.path.isfile(path):
            return _load_dotenv(path)
    return {}


def _chmod_private_best_effort(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _echo_bridge_output_tail(
    result: subprocess.CompletedProcess[str],
    *,
    max_lines: int = 10,
) -> None:
    """Print the last ``max_lines`` of the bridge's stdout / stderr.

    Used by the failure paths in :func:`_bootstrap_bridge` so an
    operator can tell *why* the bridge failed without re-running it by
    hand. Both streams are emitted under labelled headers when present;
    streams that are empty (or whitespace-only) are skipped silently.
    """
    for label, raw in (
        ("Last bridge stdout", result.stdout),
        ("Last bridge stderr", result.stderr),
    ):
        text = (raw or "").strip()
        if not text:
            continue
        lines = text.splitlines()[-max_lines:]
        click.echo(f"  {label}:")
        for line in lines:
            click.echo(f"    {line}")


# ---------------------------------------------------------------------------
# Docker pre-flight
# ---------------------------------------------------------------------------


def _preflight_docker() -> tuple[bool, str]:
    """Check Docker prerequisites for the local Splunk stack.

    Returns ``(ok, reason)``. ``reason`` is an empty string on success
    and a short, machine-readable failure code on failure
    (``"docker_not_installed"``, ``"docker_daemon_not_running"``,
    ``"docker_socket_permission_denied"``, ``"docker_daemon_no_answer"``,
    ``"port_<n>_in_use"``). Callers surface ``reason`` verbatim in
    non-interactive error output so operators can tell *which* check
    failed without having to re-read the human-readable lines printed
    above (those lines remain the primary signal in interactive mode).
    """
    click.echo("  Pre-flight checks:")
    docker = shutil.which("docker")
    if not docker:
        click.echo("    Docker installed... NOT FOUND")
        click.echo("    Install Docker: https://docs.docker.com/get-docker/")
        return False, "docker_not_installed"
    click.echo("    Docker installed... ok")

    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        click.echo("    Docker installed... NOT FOUND")
        click.echo("    Install Docker: https://docs.docker.com/get-docker/")
        return False, "docker_not_installed"
    except subprocess.TimeoutExpired:
        click.echo("    Docker daemon running... NO ANSWER (docker info did not return within 10 s)")
        return False, "docker_daemon_no_answer"
    if result.returncode != 0:
        # docker info also fails when the daemon runs but this account may
        # not use its socket; say which, as local-observability does (GAP-0529).
        from defenseclaw.observability.local_stack import docker_daemon_unreachable_message

        detail = (result.stderr or result.stdout or "").strip()
        message = docker_daemon_unreachable_message(detail, platform_support.host_os())
        if "permission denied" in message:
            click.echo("    Docker daemon access... PERMISSION DENIED")
            click.echo(f"    {message}.")
            return False, "docker_socket_permission_denied"
        click.echo("    Docker daemon running... NOT RUNNING")
        click.echo(f"    {message}.")
        return False, "docker_daemon_not_running"
    click.echo("    Docker daemon running... ok")

    own_stack: bool | None = None
    for port, label in [(8000, "Splunk Web"), (8088, "HEC")]:
        if _port_in_use(port):
            if own_stack is None:
                own_stack = is_compose_project_running(SPLUNK_COMPOSE_PROJECT, environment=_splunk_bridge_child_env())
            if own_stack:
                # DefenseClaw's own local Splunk holds it, which setup
                # restarts (GAP-0346: a stack whose setup was interrupted).
                click.echo(f"    Port {port} ({label})... used by DefenseClaw's local Splunk, which setup restarts")
                continue
            click.echo(f"    Port {port} ({label})... IN USE")
            click.echo(f"    Free port {port} or stop the existing Splunk instance.")
            return False, f"port_{port}_in_use"
        click.echo(f"    Port {port} ({label})... available")

    return True, ""


def _require_local_splunk_docker() -> None:
    """Refuse setup on a failed prerequisite in both CLI and wizard flows."""
    ok, reason = _preflight_docker()
    if ok:
        return
    detail = {
        "docker_not_installed": "Docker is not installed",
        "docker_daemon_not_running": "Docker daemon is not running",
        "docker_socket_permission_denied": "this account cannot use the Docker daemon socket (permission denied)",
        "docker_daemon_no_answer": "Docker daemon did not answer docker info within 10 s",
    }.get(reason)
    if detail is None and reason.startswith("port_") and reason.endswith("_in_use"):
        port = reason.split("_", 2)[1]
        detail = f"port {port} is already in use — free it (or stop the existing Splunk instance) and re-run"
    if detail is None:
        detail = "pre-flight checks failed (see messages above)"
    raise click.ClickException(f"Local Splunk preflight failed: {detail}")


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


# ---------------------------------------------------------------------------
# Disable
# ---------------------------------------------------------------------------


def _recorded_local_splunk_names(data_dir: str) -> set[str]:
    """Names of the destinations local Splunk setup recorded as its own.

    Every other Splunk destination is remote, whatever its address.
    """

    from defenseclaw.commands.cmd_setup_observability import _v8_authored_destinations
    from defenseclaw.observability.v8_presets import is_recorded_local_splunk

    return {str(item.get("name")) for item in _v8_authored_destinations(data_dir) if is_recorded_local_splunk(item)}


def _splunk_o11y_realm(endpoint: str) -> str:
    """Return the realm for a canonical Splunk O11y ingest endpoint."""

    parsed = urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
    host = (parsed.hostname or "").lower()
    prefix = "ingest."
    suffix = ".observability.splunkcloud.com"
    if not host.startswith(prefix) or not host.endswith(suffix):
        return ""
    realm = host[len(prefix) : -len(suffix)]
    return realm if realm and "." not in realm else ""


def _disable_splunk(
    app: AppContext,
    o11y_only: bool,
    logs_only: bool,
    enterprise_only: bool,
    non_interactive: bool,
) -> None:
    if logs_only and not local_shell_stacks_supported():
        raise click.ClickException(LOCAL_SHELL_STACKS_UNSUPPORTED_REASON)
    disable_both = not o11y_only and not logs_only and not enterprise_only
    manage_local = local_shell_stacks_supported()
    native_windows = _native_windows_local_splunk()
    gateway_token_env = (
        _validated_splunk_gateway_token_env_name(
            _configured_gateway_token_env_name(app.cfg),
            platform_name="nt" if native_windows else None,
        )
        if (disable_both or logs_only) and manage_local
        else ""
    )
    native_disable_requested = native_windows and manage_local and (disable_both or logs_only)
    native_child_env = (
        _splunk_bridge_child_env(gateway_token_env, platform_name="nt") if native_disable_requested else None
    )

    click.echo()
    click.echo("  Disabling Splunk integration...")

    native_controller = None
    native_was_running = False
    native_absent_without_docker = False
    native_s3_export = False
    native_s3_overrides: dict[str, str] = {}
    failed_hec_disable: list[str] = []
    config_snapshot: tuple[bytes | None, int | None] | None = None
    config_path = str(config_path_for_data_dir(app.cfg.data_dir))

    from defenseclaw.commands.cmd_setup_observability import (
        _require_v8_operator_status,
        _set_v8_destination_enabled,
    )

    dests = _require_v8_operator_status(app.cfg.data_dir).destinations
    recorded_local = _recorded_local_splunk_names(app.cfg.data_dir)
    unrecorded_enabled = [
        destination.name
        for destination in dests
        if destination.kind == "splunk_hec" and destination.enabled and destination.name not in recorded_local
    ]
    # Without a recorded local sink, a running stack came from an older setup,
    # and an enabled destination --logs leaves alone may still send to it.
    keep_local_stack = logs_only and manage_local and not recorded_local and bool(unrecorded_enabled)
    managed_assets_path = os.path.join(app.cfg.data_dir, "splunk-bridge")
    native_disable = (
        native_disable_requested
        and not keep_local_stack
        and (
            any(destination.name in recorded_local for destination in dests)
            # Installation seeds the bundle, including .env.example, before a
            # stack exists. Only the runtime credentials indicate a configured
            # stack. lexists also sends unsafe links through the strict preflight.
            or os.path.lexists(os.path.join(managed_assets_path, "env", ".env"))
        )
    )
    if native_disable:
        # Prove Docker, assets, volumes, ports, and exact Compose ownership
        # before either configuration or runtime changes.
        from defenseclaw.observability.local_splunk import prepare_native_local_splunk_stop
        from defenseclaw.observability.local_stack import LocalStackError, resolve_native_docker_executable

        try:
            native_controller, native_was_running = prepare_native_local_splunk_stop(
                app.cfg.data_dir,
                environment=native_child_env,
            )
            if native_controller is not None and native_was_running:
                native_s3_export, native_s3_overrides = native_controller.s3_runtime_state()
        except LocalStackError as exc:
            # An older config can still name the local HEC sink on a Windows
            # host that never had Docker. With no managed assets and neither
            # published port listening, there is no local stack to stop; the
            # sink can be disabled without requiring Docker just to prove a
            # negative. Keep the full ownership preflight for every other
            # case, including a missing CLI with assets or listeners present.
            try:
                docker_missing = (
                    "Docker CLI was not found on PATH" in str(exc)
                    and not resolve_native_docker_executable(os_name="windows")
                )
            except LocalStackError as resolve_exc:
                raise click.ClickException(
                    f"could not validate owned Local Splunk stack: {resolve_exc}"
                ) from resolve_exc
            if docker_missing and not os.path.lexists(managed_assets_path) and not any(
                _port_in_use(port) for port in (8000, 8088)
            ):
                native_absent_without_docker = True
            else:
                raise click.ClickException(f"could not validate owned Local Splunk stack: {exc}") from exc
        config_snapshot = _snapshot_regular_file(config_path, what="DefenseClaw config")

    try:
        if disable_both or o11y_only:
            for destination in dests:
                if destination.kind != "otlp" or not _splunk_o11y_realm(destination.endpoint):
                    continue
                try:
                    _set_v8_destination_enabled(app.cfg.data_dir, destination.name, False)
                except click.ClickException:
                    pass
            click.echo("    Splunk O11y (OTLP): disabled")

        if disable_both or logs_only or enterprise_only:
            disabled_local = False
            disabled_enterprise = False
            for destination in dests:
                if destination.kind != "splunk_hec" or not destination.enabled:
                    continue
                # Only the sink local setup recorded is local; a remote
                # Splunk through a loopback tunnel is remote.
                is_local = destination.name in recorded_local
                if is_local and not manage_local:
                    continue
                if not disable_both:
                    if logs_only and not is_local:
                        continue
                    if enterprise_only and is_local:
                        continue
                try:
                    _set_v8_destination_enabled(app.cfg.data_dir, destination.name, False)
                    if is_local:
                        disabled_local = True
                    else:
                        disabled_enterprise = True
                except click.ClickException:
                    failed_hec_disable.append(destination.name)
                    continue
            if (disable_both or logs_only) and manage_local:
                if any(name in recorded_local for name in failed_hec_disable):
                    click.echo("    Local Splunk (HEC): sink could not be disabled")
                elif disabled_local:
                    click.echo("    Local Splunk (HEC): sink disabled")
                else:
                    click.echo("    Local Splunk (HEC): no active recorded sink found")
                if keep_local_stack:
                    _echo_local_splunk_kept(unrecorded_enabled)
                elif failed_hec_disable:
                    _echo_local_splunk_disable_failed(failed_hec_disable, disable_both=disable_both)
                elif not disabled_local and logs_only and unrecorded_enabled:
                    click.echo(
                        f"    Local setup did not record {', '.join(unrecorded_enabled)}, so it counts as remote; "
                        "disable one with defenseclaw setup observability disable <name>."
                    )
            if disable_both or enterprise_only:
                if any(name not in recorded_local for name in failed_hec_disable):
                    click.echo("    Splunk Enterprise (HEC): some sinks could not be disabled")
                else:
                    suffix = "" if disabled_enterprise else " (no active Enterprise sinks found)"
                    click.echo(f"    Splunk Enterprise (HEC): disabled{suffix}")

        _reload_cfg_from_data_dir(app)
        if native_disable:
            if native_controller is not None and native_was_running and not failed_hec_disable:
                native_controller.down()
            elif native_absent_without_docker:
                click.echo("    Local Splunk stack was not running (Docker absent; no managed assets or listeners)")
        elif (
            (disable_both or logs_only)
            and manage_local
            and not native_windows
            and not keep_local_stack
            and not failed_hec_disable
        ):
            _stop_bridge(
                app.cfg.data_dir,
                gateway_token_env=gateway_token_env,
            )
    except BaseException as exc:
        rollback_errors: list[str] = []
        if config_snapshot is not None:
            try:
                _restore_regular_file_snapshot(
                    config_path,
                    config_snapshot[0],
                    config_snapshot[1],
                    what="DefenseClaw config",
                )
                _reload_cfg_from_data_dir(app)
            except Exception as restore_exc:
                rollback_errors.append(f"config restore: {restore_exc}")
        if native_controller is not None and native_was_running:
            try:
                native_controller.up(
                    s3_export=native_s3_export,
                    overrides=native_s3_overrides,
                    emit_startup_telemetry=False,
                )
            except Exception as restart_exc:
                rollback_errors.append(f"stack restore: {restart_exc}")
        if rollback_errors:
            raise click.ClickException(
                "Splunk disable failed and rollback was incomplete: " + "; ".join(rollback_errors)
            ) from exc
        if isinstance(exc, KeyboardInterrupt | SystemExit | click.ClickException):
            raise
        raise click.ClickException(f"Splunk disable failed: {exc}") from exc

    click.echo("  Config saved")
    click.echo()

    if app.logger:
        parts = []
        if disable_both or o11y_only:
            parts.append("o11y=disabled")
        if disable_both or logs_only:
            parts.append("logs=disabled")
        if disable_both or enterprise_only:
            parts.append("enterprise=disabled")
        _log_setup_action(app, ACTION_SETUP_SPLUNK, " ".join(parts), allow_offline=True)


def _echo_local_splunk_kept(names: list[str]) -> None:
    """Say why --logs left local Splunk running, and how to stop it."""

    click.echo(
        f"    Local Splunk was not stopped: {', '.join(names)} "
        f"{'is' if len(names) == 1 else 'are'} enabled, and local setup did not record "
        f"{'it' if len(names) == 1 else 'them'}, so DefenseClaw cannot tell whether "
        f"{'it sends' if len(names) == 1 else 'they send'} to local Splunk."
    )
    click.echo("    For an older local sink, or once you no longer need a destination, disable it:")
    for name in names:
        click.echo(f"      defenseclaw setup observability disable {name}")
    click.echo("    then run defenseclaw setup splunk --disable --logs again.")
    click.echo(
        "    To keep remote destinations sending, run defenseclaw setup splunk --logs --accept-splunk-license "
        "once so local setup records its own sink, then run defenseclaw setup splunk --disable --logs again."
    )


def _echo_local_splunk_disable_failed(names: list[str], *, disable_both: bool) -> None:
    """Keep a possible local receiver running while any HEC sink remains enabled."""

    click.echo(f"    Local Splunk was not stopped: {', '.join(names)} could not be disabled.")
    for name in names:
        click.echo(f"      defenseclaw setup observability disable {name}")
    command = "defenseclaw setup splunk --disable" + ("" if disable_both else " --logs")
    click.echo(f"    After resolving those destinations, run {command} again.")


def _stop_bridge(data_dir: str, *, gateway_token_env: str = "") -> None:
    if not local_shell_stacks_supported():
        return
    native_windows = _native_windows_local_splunk()
    child_env = _splunk_bridge_child_env(
        gateway_token_env,
        platform_name="nt" if native_windows else None,
    )
    if native_windows:
        from defenseclaw.observability.local_splunk import stop_native_local_splunk
        from defenseclaw.observability.local_stack import LocalStackError

        try:
            stopped = stop_native_local_splunk(
                data_dir,
                environment=child_env,
            )
        except LocalStackError as exc:
            raise click.ClickException(f"could not stop owned Local Splunk stack: {exc}") from exc
        if stopped:
            click.echo("    Local Splunk container stopped (volumes preserved)")
        else:
            click.echo("    Local Splunk container was not running (volumes preserved)")
        return
    bridge = _resolve_bridge_bin(data_dir)
    if not bridge:
        return
    if not is_compose_project_running(SPLUNK_COMPOSE_PROJECT, environment=child_env):
        click.echo("    Local Splunk container was not running")
        return
    # The bridge refuses to run without its env file, which `up` was given
    # too: without it `down` failed while this said "stopped" (GAP-0346).
    down_args = [bridge, "down"]
    env_file = os.path.join(data_dir, _SPLUNK_BRIDGE_ENV_REL)
    if os.path.isfile(env_file):
        down_args.extend(["--env-file", env_file])
    try:
        result = subprocess.run(
            down_args,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env=child_env,
        )
        lines = (result.stderr or result.stdout or "").strip().splitlines()
        failure, stopped = (lines[-1] if lines else f"exit {result.returncode}"), result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        failure, stopped = str(exc), False
    if stopped and not is_compose_project_running(SPLUNK_COMPOSE_PROJECT, environment=child_env):
        click.echo("    Local Splunk container stopped")
        return
    click.echo(f"    Could not stop the local Splunk container: {failure}")
    click.echo(f"    Stop it with: docker compose -p {SPLUNK_COMPOSE_PROJECT} down")


# ---------------------------------------------------------------------------
# Secret storage
# ---------------------------------------------------------------------------


_SECRET_REF_TOKEN_DROPPED = (
    "Removed a gateway token line from ~/.defenseclaw/.env that an earlier DefenseClaw saved from "
    "an OpenClaw secret reference; it was not a token."
)


def _drop_secret_ref_gateway_tokens(data_dir: str) -> str:
    """Remove gateway token lines whose value is SecretRef text (issue #1404).

    DefenseClaw 1.0.5 and 1.0.6 wrote ``OPENCLAW_GATEWAY_TOKEN={'source': ...}``
    before init failed. Drop those lines (and the copies the CLI loaded into
    ``os.environ``) so the text never becomes the gateway token. Returns a
    one-line notice when a line was removed, else "". Never shows the value.
    """
    from defenseclaw.connector_paths import _GATEWAY_TOKEN_ENV_NAMES, is_secret_ref_text

    for name in _GATEWAY_TOKEN_ENV_NAMES:
        if is_secret_ref_text(os.environ.get(name, "")):
            os.environ.pop(name, None)
    if not data_dir:
        return ""
    dotenv_path = os.path.join(data_dir, ".env")
    if not os.path.isfile(dotenv_path):
        return ""
    try:
        return _drop_secret_ref_gateway_tokens_at(dotenv_path)
    except (OSError, click.ClickException):
        # Best effort: an unreadable or unsafe .env keeps its own diagnosis.
        return ""


def _drop_secret_ref_gateway_tokens_at(dotenv_path: str) -> str:
    from defenseclaw.connector_paths import _GATEWAY_TOKEN_ENV_NAMES, is_secret_ref_text

    with locked_file_update(dotenv_path):
        snapshot = _rotate_token_snapshot_locked(dotenv_path)
        if not snapshot.existed:
            return ""
        kept: list[bytes] = []
        removed = False
        for line in snapshot.body.splitlines(keepends=True):
            key, sep, value = line.strip().partition(b"=")
            name = key.strip().decode("utf-8", "replace")
            if os.name == "nt":
                name = name.upper()
            text = value.strip().decode("utf-8", "replace")
            if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
                text = text[1:-1]
            if sep and name in _GATEWAY_TOKEN_ENV_NAMES and is_secret_ref_text(text):
                removed = True
                continue
            kept.append(line)
        if removed:
            atomic_write_private_bytes(dotenv_path, serialize_dotenv(kept, snapshot.body))
    return _SECRET_REF_TOKEN_DROPPED if removed else ""


def _save_secret_to_dotenv(key: str, value: str, data_dir: str) -> None:
    """Write a secret to ~/.defenseclaw/.env (mode 0600).

    Also sets os.environ so that resolver methods (e.g.
    ``resolved_token()``, ``resolved_api_key()``) return the correct
    value within the same process without requiring a restart.
    """
    if not value:
        return
    dotenv_path = os.path.join(data_dir, ".env")
    with locked_file_update(dotenv_path):
        snapshot = _rotate_token_snapshot_locked(dotenv_path)
        _save_secrets_to_dotenv_locked(
            dotenv_path,
            snapshot,
            ((key, value),),
        )
    os.environ[key] = value


def _openclaw_credential_saved() -> bool:
    """True when OPENCLAW_GATEWAY_TOKEN (environment or loaded .env) holds a token."""
    from defenseclaw.connector_paths import is_secret_ref_text

    value = os.environ.get(_OPENCLAW_GATEWAY_TOKEN_ENV, "").strip()
    return bool(value) and not is_secret_ref_text(value)


def _repoint_openclaw_token_env(gw: Any) -> bool:
    """Point a ``gateway.token_env`` naming OPENCLAW_GATEWAY_TOKEN at the canonical name.

    No resolver uses OPENCLAW_GATEWAY_TOKEN as the DefenseClaw master (R-TOK);
    DefenseClaw 1.0.9 and earlier saved it there. Returns True when it changed.
    """
    from defenseclaw.config import is_openclaw_gateway_token_env

    if not is_openclaw_gateway_token_env(str(getattr(gw, "token_env", "") or "")):
        return False
    gw.token_env = _GATEWAY_TOKEN_ENV
    return True


def _ensure_master_gateway_token(data_dir: str, *, openclaw_token: str = "") -> bool:
    """Make sure ``.env`` holds a DefenseClaw master token of its own (R-TOK).

    Mirror of EnsureGatewayToken (internal/gateway/firstboot.go). A usable
    DEFENSECLAW_GATEWAY_TOKEN in the environment or ``.env`` is kept; one that
    is missing, SecretRef text, or equal to the OpenClaw credential
    (OPENCLAW_GATEWAY_TOKEN, or *openclaw_token*, the openclaw.json
    gateway.auth.token) is replaced by a fresh 32-byte CSPRNG hex value, the
    same shape the gateway mints. OPENCLAW_GATEWAY_TOKEN is never changed.
    Returns True when it wrote a new token; the value is never printed.
    """
    import secrets

    from defenseclaw.connector_paths import is_secret_ref_text

    dotenv_path = os.path.join(data_dir, ".env")
    with locked_file_update(dotenv_path):
        snapshot = _rotate_token_snapshot_locked(dotenv_path)
        openclaw = {
            _rotate_token_snapshot_value(snapshot, _OPENCLAW_GATEWAY_TOKEN_ENV).strip(),
            os.environ.get(_OPENCLAW_GATEWAY_TOKEN_ENV, "").strip(),
            (openclaw_token or "").strip(),
        } - {""}

        def usable(value: str) -> bool:
            return bool(value) and not is_secret_ref_text(value) and value not in openclaw

        saved = _rotate_token_snapshot_value(snapshot, _GATEWAY_TOKEN_ENV).strip()
        if usable(saved):
            return False
        exported = os.environ.get(_GATEWAY_TOKEN_ENV, "").strip()
        if not saved and usable(exported):
            # An operator-exported master (for example from a service unit).
            return False
        token = secrets.token_hex(32)
        _save_secrets_to_dotenv_locked(dotenv_path, snapshot, ((_GATEWAY_TOKEN_ENV, token),))
    os.environ[_GATEWAY_TOKEN_ENV] = token
    return True


# ---------------------------------------------------------------------------
# Status display
# ---------------------------------------------------------------------------


def _print_splunk_status(app: AppContext) -> None:
    """Print Splunk integrations from the canonical v8 effective plan."""

    from defenseclaw.commands.cmd_setup_observability import _require_v8_operator_status

    destinations = _require_v8_operator_status(app.cfg.data_dir).destinations
    o11y_destinations = [
        destination
        for destination in destinations
        if destination.kind == "otlp" and _splunk_o11y_realm(destination.endpoint)
    ]
    hec_destinations = [destination for destination in destinations if destination.kind == "splunk_hec"]
    any_route_enabled = any(destination.enabled for destination in (*o11y_destinations, *hec_destinations))

    for destination in o11y_destinations:
        suffix = f" [{destination.name}]" if len(o11y_destinations) > 1 else ""
        click.echo(f"  Splunk Observability Cloud (OTLP){suffix}:")
        click.echo(f"    Status:      {'enabled' if destination.enabled else 'disabled'}")
        click.echo(f"    Destination: {destination.name}")
        click.echo(f"    Realm:       {_splunk_o11y_realm(destination.endpoint)}")
        click.echo(f"    Endpoint:    {destination.endpoint}")
        signals = ", ".join(destination.selected_signals) or "none"
        click.echo(f"    Signals:     {signals}")
        buckets = ", ".join(destination.buckets) or "none"
        click.echo(f"    Buckets:     {buckets}")
        click.echo(f"    Redaction:   {destination.redaction_label}")
        dotenv_path = os.path.join(app.cfg.data_dir, ".env")
        dotenv = _load_dotenv(dotenv_path)
        svc = dotenv.get("OTEL_SERVICE_NAME", os.environ.get("OTEL_SERVICE_NAME", "defenseclaw"))
        click.echo(f"    Service:     {svc}")
        click.echo()

    recorded_local = _recorded_local_splunk_names(app.cfg.data_dir) if hec_destinations else set()
    for destination in hec_destinations:
        hec_label = "Local Splunk (HEC)" if destination.name in recorded_local else "Splunk Enterprise (HEC)"
        suffix = f" [{destination.name}]" if len(hec_destinations) > 1 else ""
        click.echo(f"  {hec_label}{suffix}:")
        click.echo(f"    Status:      {'enabled' if destination.enabled else 'disabled'}")
        click.echo(f"    Destination: {destination.name}")
        click.echo(f"    HEC:         {destination.endpoint}")
        buckets = ", ".join(destination.buckets) or "none"
        click.echo(f"    Buckets:     {buckets}")
        click.echo(f"    Redaction:   {destination.redaction_label}")
        click.echo()

    if not any_route_enabled:
        click.echo("  No Splunk integrations are currently enabled.")
        click.echo()


def _print_splunk_next_steps(
    did_o11y: bool, did_logs: bool, did_enterprise: bool = False, *, local_splunk_free: bool = True,
) -> None:
    click.echo("  Next steps:")
    click.echo("    1. Start (or restart) the DefenseClaw sidecar:")
    click.echo("       defenseclaw-gateway restart")
    if did_logs:
        click.echo("    2. Open local Splunk Web at http://127.0.0.1:8000")
        if local_splunk_free:
            # Splunk Free has no Web login (GAP-1398).
            click.echo("       Web authentication is disabled in Splunk Free mode.")
            click.echo("       To view the HEC/runtime secrets explicitly: defenseclaw setup splunk --show-credentials")
        else:
            # Any other licence asks for the admin login (GAP-2422, same rule as the ready block).
            click.echo("       Log in as admin; show the password with: defenseclaw setup splunk --show-credentials")
        click.echo("    3. Validate data in local Splunk")
    if did_enterprise:
        step = "3" if did_logs else "2"
        click.echo(f"    {step}. Validate data in Splunk Enterprise")
        click.echo("       index=<configured index> source=defenseclaw")
    click.echo()
    click.echo("  To disable:")
    if did_o11y and did_logs and did_enterprise:
        click.echo("    defenseclaw setup splunk --disable                 # all")
        click.echo("    defenseclaw setup splunk --disable --o11y          # O11y only")
        click.echo("    defenseclaw setup splunk --disable --logs          # local only")
        click.echo("    defenseclaw setup splunk --disable --enterprise    # Enterprise only")
    elif did_o11y and did_logs:
        click.echo("    defenseclaw setup splunk --disable            # both")
        click.echo("    defenseclaw setup splunk --disable --o11y     # O11y only")
        click.echo("    defenseclaw setup splunk --disable --logs     # local only")
    elif did_o11y and did_enterprise:
        click.echo("    defenseclaw setup splunk --disable                 # both")
        click.echo("    defenseclaw setup splunk --disable --o11y          # O11y only")
        click.echo("    defenseclaw setup splunk --disable --enterprise    # Enterprise only")
    elif did_logs and did_enterprise:
        click.echo("    defenseclaw setup splunk --disable                 # both")
        click.echo("    defenseclaw setup splunk --disable --logs          # local only")
        click.echo("    defenseclaw setup splunk --disable --enterprise    # Enterprise only")
    elif did_o11y:
        click.echo("    defenseclaw setup splunk --disable --o11y")
    elif did_logs:
        click.echo("    defenseclaw setup splunk --disable --logs")
    elif did_enterprise:
        click.echo("    defenseclaw setup splunk --disable --enterprise")


def _show_splunk_credentials(data_dir: str) -> None:
    """Explicitly display generated HEC and runtime-only bootstrap secrets."""
    env_file = os.path.join(data_dir, "splunk-bridge", "env", ".env")
    values: dict[str, str] = {}
    native = _native_windows_local_splunk()
    try:
        if native:
            from defenseclaw.observability.local_splunk import load_native_local_splunk_credentials

            values = load_native_local_splunk_credentials(data_dir)
        elif os.path.isfile(env_file):
            reject_symlink(env_file, what="Splunk bridge env file")
            values = _load_dotenv(env_file)
    except (OSError, ValueError, RuntimeError):
        values = {}

    password = values.get("SPLUNK_PASSWORD", "")
    hec_token = values.get("DEFENSECLAW_HEC_TOKEN", "")
    if not password and not hec_token:
        click.echo("  Splunk credentials not found.")
        click.echo(f"  Expected env file: {env_file}")
        click.echo("  Run 'defenseclaw setup splunk --logs' to start local Splunk.")
        return

    click.echo()
    if native:
        click.echo("  Local Splunk Generated Secrets")
        ux.echo("  ──────────────────────────────")
        click.echo("    URL:       http://127.0.0.1:8000")
        click.echo("    Web auth:  disabled in Splunk Free mode (no login credentials)")
        if hec_token:
            click.echo(f"    HEC token: {hec_token}")
        if password:
            click.echo(f"    Runtime bootstrap secret: {password}")
            click.echo("    Note: this secret is required by the container at startup; it is not a Web login.")
    else:
        click.echo("  Splunk Web Credentials")
        ux.echo("  ──────────────────────")
        click.echo("    URL:       http://127.0.0.1:8000")
        # Same rule as the bridge (bridge_runs_in_free_mode): only SPLUNK_LICENSE_URI=Free has no Web login (GAP-2423).
        if values.get("SPLUNK_LICENSE_URI", "") == "Free":
            click.echo("    Web auth:  disabled in Splunk Free mode; these apply only if Splunk asks for a login")
        else:
            click.echo("    Web auth:  required (this local Splunk does not run the Free licence); log in with these")
        click.echo("    Username:  admin")
        click.echo(f"    Password:  {password}")
    click.echo()


# ---------------------------------------------------------------------------
# setup routing
# ---------------------------------------------------------------------------


@setup.command("routing")
@click.option("--enable", is_flag=True, help="Enable semantic model routing.")
@click.option("--disable", is_flag=True, help="Disable semantic model routing.")
@click.option("--status", is_flag=True, help="Show routing status.")
@click.option(
    "--yes",
    "-y",
    "--non-interactive",
    "--accept-defaults",
    "yes",
    is_flag=True,
    help="Accepted for compatibility; this command is non-interactive.",
)
@pass_ctx
def setup_routing(app: AppContext, enable: bool, disable: bool, status: bool, yes: bool) -> None:
    """Configure semantic model routing.

    In managed mode, the gateway owns a minimal vLLM Semantic Router Docker
    container. Set routing.remote.endpoint to use an operator-managed router
    instead. Model aliases and decisions live under routing: in config.yaml.

    \b
    Examples:
      defenseclaw setup routing --enable
      defenseclaw setup routing --disable
      defenseclaw setup routing --status
    """
    _ = yes  # retained for command-line compatibility; setup has no prompt
    if enable and disable:
        raise click.UsageError("Cannot use --enable and --disable together.")

    if status or (not enable and not disable):
        _print_routing_status(app)
        return

    if enable and _routing_unsupported_on_host(app.cfg.routing):
        # Only the vllm_sr classifier needs the router container (Docker or a
        # remote router), which native Windows does not run (rel-1-0-4
        # GAP-2260); rules and systemone run inside the gateway there as
        # everywhere (rel-1-0-10 GAP-1724). --disable still works, to turn
        # off a copied config.
        raise click.ClickException(_ROUTING_UNSUPPORTED_ON_WINDOWS)

    if enable:
        from defenseclaw.commands.cmd_routing import DEFAULT_CLASSIFIER, routing_classifier  # noqa: PLC0415

        classifier = routing_classifier(app.cfg.routing)
        # rules and systemone run inside the gateway: no router container,
        # so no Docker, version or port (GAP-1284).
        in_process = classifier != DEFAULT_CLASSIFIER
        app.cfg.routing.enabled = True
        if not in_process:
            if not app.cfg.routing.version:
                app.cfg.routing.version = "0.3.0"
            if not app.cfg.routing.port:
                app.cfg.routing.port = 8080

        _validate_routing_setup_models(app.cfg.routing.models)

        remote_endpoint = str(app.cfg.routing.remote.get("endpoint") or "").strip()
        mode = "remote" if remote_endpoint else "managed Docker"

        click.echo()
        click.echo("  Configuring semantic model routing...")
        click.echo()

        if in_process:
            ux.echo(f"  ✓ {classifier} classifier runs in the gateway (no Docker needed)")
        # Remote routers are operator-owned and do not require local Docker.
        elif not remote_endpoint:
            docker = shutil.which("docker")
            if docker is None:
                raise click.ClickException("Docker is required for managed routing but was not found")
            try:
                docker_result = subprocess.run(
                    [docker, "info"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise click.ClickException(f"failed to check Docker: {exc}") from exc
            if docker_result.returncode != 0:
                detail = (docker_result.stderr or docker_result.stdout).strip()
                suffix = f": {detail}" if detail else ""
                raise click.ClickException(f"Docker is required for managed routing but is not running{suffix}")
            ux.echo("  ✓ Docker is running")
        else:
            ux.echo(f"  ✓ Remote router configured: {remote_endpoint}")

        # Only save after local prerequisites succeed. A failed Docker check
        # must not leave the desired config enabled but inactive.
        try:
            app.cfg.save()
        except OSError as exc:
            raise click.ClickException(f"failed to save config: {exc}") from exc
        click.echo()
        ux.echo("  ✓ Semantic routing configured")
        if in_process:
            click.echo(f"    Classifier: {classifier} (in process, no router container)")
            click.echo(f"    Models:     {len(app.cfg.routing.models)}")
        else:
            click.echo(f"    Mode:       {mode}")
            if not remote_endpoint:
                click.echo(f"    Version:    {app.cfg.routing.version}")
                click.echo(f"    Router API: http://127.0.0.1:{app.cfg.routing.port}")
            click.echo(f"    Models:     {len(app.cfg.routing.models)}")
            click.echo("    Scope:      proxy-mode OpenAI chat-completions traffic")
        click.echo()
        click.echo("  Activation: gateway restart required")
        click.echo("  Restart with: defenseclaw-gateway restart")

        # Keep setup and `keys list` aligned without forcing operators to put
        # enterprise-managed credentials on disk during setup.
        from defenseclaw.credentials import missing_required  # noqa: PLC0415

        missing_routing_keys = [
            item.resolution.env_name
            for item in missing_required(app.cfg)
            if item.spec.feature == "routing.models"
        ]
        if missing_routing_keys:
            click.echo()
            click.echo("  Missing routed-model credentials:")
            for env_name in missing_routing_keys:
                click.echo(f"    - {env_name}")
            click.echo("  Add them with: defenseclaw keys set <ENV_NAME>")

        _log_setup_action(
            app,
            ACTION_SETUP_ROUTING,
            f"enabled=True classifier={classifier}"
            if in_process
            else f"enabled=True version={app.cfg.routing.version} port={app.cfg.routing.port}",
            allow_offline=True,
        )

    if disable:
        app.cfg.routing.enabled = False
        try:
            app.cfg.save()
        except OSError as exc:
            raise click.ClickException(f"failed to save config: {exc}") from exc
        click.echo()
        ux.echo("  ✓ Semantic routing disabled")
        click.echo("    All requests will use the default provider.")
        click.echo("    Activation: gateway restart required")

        _log_setup_action(
            app,
            ACTION_SETUP_ROUTING,
            "enabled=False",
            allow_offline=True,
        )


_ROUTING_UNSUPPORTED_ON_WINDOWS = (
    "The vllm_sr classifier is not available on native Windows: it needs Docker or a remote "
    "router. Routing works here with a classifier that runs in the gateway: "
    "defenseclaw routing setup --classifier rules"
)


def _native_windows() -> bool:
    return os.name == "nt"


def _routing_unsupported_on_host(routing: Any) -> bool:
    """Native Windows has no router container, so only the vllm_sr classifier
    cannot run there; rules and systemone run inside the gateway."""
    from defenseclaw.commands.cmd_routing import DEFAULT_CLASSIFIER, routing_classifier  # noqa: PLC0415

    return _native_windows() and routing_classifier(routing) == DEFAULT_CLASSIFIER


def _print_routing_status(app: AppContext) -> None:
    click.echo()
    click.echo("  Semantic Router Status")
    ux.echo("  ══════════════════════")
    if _routing_unsupported_on_host(app.cfg.routing):
        configured = "enabled" if app.cfg.routing.enabled else "disabled"
        click.echo(f"    Configured: {configured}")
        click.echo(f"    {_ROUTING_UNSUPPORTED_ON_WINDOWS}")
        if app.cfg.routing.enabled:
            click.echo("    Turn it off with: defenseclaw setup routing --disable")
        click.echo()
        return
    if not app.cfg.routing.enabled:
        click.echo("    Configured: disabled")
        click.echo()
        click.echo("    Enable with: defenseclaw setup routing --enable")
        return
    click.echo("    Configured: enabled")
    from defenseclaw.commands.cmd_routing import DEFAULT_CLASSIFIER, routing_classifier  # noqa: PLC0415

    classifier = routing_classifier(app.cfg.routing)
    if classifier != DEFAULT_CLASSIFIER:
        # rules and systemone run inside the gateway: there is no router
        # container or API to probe, so ask the gateway (GAP-1252).
        click.echo(f"    Classifier: {classifier} (in process, no router container)")
        click.echo(f"    Models:     {len(app.cfg.routing.models)}")
        click.echo(f"    Runtime:    {_inprocess_routing_runtime(app)}")
        click.echo("    Changes require a gateway restart.")
        click.echo()
        return
    version = app.cfg.routing.version or "0.3.0 (default)"
    port = app.cfg.routing.port or 8080
    remote_endpoint = str(app.cfg.routing.remote.get("endpoint") or "").strip()
    mode = "remote" if remote_endpoint else "managed Docker"
    endpoint = remote_endpoint or f"http://127.0.0.1:{port}"
    click.echo(f"    Mode:       {mode}")
    if not remote_endpoint:
        click.echo(f"    Version:    {version}")
    click.echo(f"    Router API: {endpoint}")
    click.echo(f"    Models:     {len(app.cfg.routing.models)}")
    click.echo(f"    Algorithm: {app.cfg.routing.algorithm or 'static (default)'}")
    click.echo(f"    Runtime:    {_routing_health_status(endpoint)}")
    click.echo("    Scope:      proxy-mode OpenAI chat-completions traffic")
    click.echo("    Changes require a gateway restart.")
    click.echo()


def _validate_routing_setup_models(models: list[dict[str, Any]]) -> None:
    if not models:
        raise click.ClickException(
            "routing.models must contain at least one backend before routing can be enabled",
        )
    aliases: set[str] = set()
    for index, model in enumerate(models):
        alias = str(model.get("name") or "").strip()
        provider = str(model.get("provider") or "").strip()
        provider_model = str(model.get("model") or "").strip()
        if not alias or not provider or not provider_model:
            raise click.ClickException(
                f"routing.models[{index}] requires non-empty name, provider, and model",
            )
        if alias in aliases:
            raise click.ClickException(f"routing model alias is duplicated: {alias}")
        aliases.add(alias)


def _inprocess_routing_runtime(app: AppContext) -> str:
    """Routing state from the running gateway's /health, the same source
    `defenseclaw routing status` reads."""
    from defenseclaw.commands.cmd_routing import _health_routing  # noqa: PLC0415

    live = _health_routing(app)
    state = str(live.get("state") or "").strip().lower()
    if state == "unreachable":
        return "gateway not reachable (start it with: defenseclaw-gateway start)"
    if state == "error":
        cause = " ".join(str(live.get("last_error") or "").split())[:200]
        return f"error: {cause}" if cause else "error"
    if not state:
        return "not reported by the gateway (restart it with: defenseclaw-gateway restart)"
    return state


def _routing_health_status(endpoint: str) -> str:
    import urllib.error  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415

    try:
        request = urllib.request.Request(endpoint.rstrip("/") + "/health", method="GET")
        with urllib.request.urlopen(request, timeout=2) as response:
            return "healthy" if response.status == 200 else f"unhealthy (HTTP {response.status})"
    except (OSError, urllib.error.URLError, ValueError):
        return "unreachable (gateway may need restart)"
