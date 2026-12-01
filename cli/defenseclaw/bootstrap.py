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

"""Headless bootstrap helpers.

These are the idempotent, non-interactive pieces of ``defenseclaw init``:
directory creation, policy seeding, audit DB initialization, and gateway
default resolution. Factoring them out of ``cmd_init`` lets non-init flows
(``quickstart``, tests, migrations) rerun the setup without re-printing the
banner or prompting the user.

Design rule: *no click.echo in here*. Callers (``cmd_init``, ``quickstart``)
are responsible for rendering any UI. That keeps this module easy to test
and safe to call from background contexts.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from defenseclaw import long_paths, platform_support
from defenseclaw.config import gateway_pid_path
from defenseclaw.connector_paths import (
    amp_policy_plugin_path,
    connector_config_files,
    connector_hook_config_paths,
    hermes_config_path,
    opencode_custody_text,
    opencode_unsafe_plugin_paths,
)
from defenseclaw.doctor_recovery import (
    DEVICE_KEY_UNUSABLE_REASONS,
    DeviceKeyHealthStatus,
    device_identity_leftovers,
    inspect_device_key_usability,
    keyless_identity_message,
    unusable_key_message,
)
from defenseclaw.gateway_path import path_gateway
from defenseclaw.inventory import agent_discovery
from defenseclaw.scanner_binary import MCP_SCANNER_BINARY, SKILL_SCANNER_BINARY, resolve_scanner_binary

if TYPE_CHECKING:
    from defenseclaw.config import Config, PerConnectorGuardrailConfig
    from defenseclaw.logger import Logger


# Canonical HITL severity floors. Duplicated here (not imported from
# cmd_setup.py) so click options on cmd_init / cmd_quickstart can
# reference it without dragging the entire setup wizard module into
# the import graph for ``defenseclaw --help``. The list is small and
# changes rarely; if a fifth severity is ever added, both this and
# ``cmd_setup._HILT_MIN_SEVERITIES`` must move in lockstep.
HILT_MIN_SEVERITIES: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW", "CRITICAL")


@dataclass
class BootstrapReport:
    """Structured result of a bootstrap run.

    Callers use this to drive per-step status lines without having to
    duplicate the underlying logic. Every field is a plain Python type
    so the report serializes cleanly to JSON for ``doctor`` and tests.
    """

    data_dir: str = ""
    config_file: str = ""
    audit_db: str = ""
    is_new_config: bool = False
    dirs_created: list[str] = field(default_factory=list)
    guardrail_profiles_seeded: list[str] = field(default_factory=list)
    guardrail_profiles_preserved: list[str] = field(default_factory=list)
    splunk_bridge_dest: str = ""  # "" if bundle missing, otherwise dest path
    splunk_bridge_preserved: bool = False
    openclaw_token_detected: bool = False
    # Set when openclaw.json holds a gateway token DefenseClaw cannot read
    # (a SecretRef, issue #1404); it never contains the token.
    openclaw_token_notice: str = ""
    # Set when a stale SecretRef gateway token line was removed from .env.
    gateway_token_cleanup: str = ""
    device_key_file: str = ""
    errors: list[str] = field(default_factory=list)
    # Optional seeds that could not be written; they never fail the first run.
    warnings: list[str] = field(default_factory=list)


@dataclass
class StepResult:
    """One setup/readiness outcome rendered by CLI/TUI frontends."""

    name: str
    status: str
    detail: str = ""
    next_command: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "next_command": self.next_command,
        }


@dataclass
class FirstRunOptions:
    """Structured input for the guided first-run backend."""

    connector: str = "none"
    rerun_command: str = "defenseclaw init"
    # Complete ordered connector selection for this first-run transaction.
    # ``None`` preserves single-connector callers by using ``connector``.
    connector_settings: list[dict] | None = None
    profile: str = "observe"  # observe | action
    # A quickstart re-run without --mode: profile is the connector's current
    # mode, so leave guardrail.mode and the connector's override as they are.
    keep_modes: bool = False
    scanner_mode: str = "local"  # local | remote | both
    with_judge: bool = False
    judge_hook_connectors: list[str] | None = None
    skip_install: bool = False
    start_gateway: bool = False
    verify: bool = True
    force: bool = False
    verbose: bool = False
    llm_provider: str = ""
    llm_model: str = ""
    llm_api_key: str = ""
    llm_api_key_env: str = "DEFENSECLAW_LLM_KEY"
    llm_base_url: str = ""
    # Provider-typed LLM settings (bedrock_region, bedrock_auth_mode, ...),
    # passed to cmd_setup._apply_llm_provider_typed_flags.
    llm_provider_typed: dict[str, str] | None = None
    cisco_endpoint: str = ""
    cisco_api_key: str = ""
    cisco_api_key_env: str = "CISCO_AI_DEFENSE_API_KEY"
    # hook_fail_mode is the saved choice for a classified gateway outage.
    # Empty means preserve the current operator choice. A reached gateway's
    # bad answer and authentication failures remain closed on OSS installs;
    # DEFENSECLAW_STRICT_AVAILABILITY=1 also closes transport failures.
    hook_fail_mode: str = ""
    # human_approval is the operator's HITL (Human-In-the-Loop)
    # toggle. ``None`` means "leave whatever was loaded alone" —
    # critical for upgrade flows where the operator already
    # enabled HITL via ``defenseclaw setup guardrail`` and then
    # re-runs init for some unrelated reason. ``True`` /
    # ``False`` set ``cfg.guardrail.hilt.enabled`` explicitly.
    # NOTE: HITL only fires in action mode (the gateway short-
    # circuits in observe mode regardless of this flag); we
    # still persist the operator's choice in observe mode so it
    # takes effect the moment they later flip to action via
    # ``defenseclaw setup guardrail``. Mirrors the contract
    # documented in cmd_setup.py::_configure_hilt_interactive.
    human_approval: bool | None = None
    # hilt_min_severity is the lowest finding severity that
    # triggers a HITL prompt (HIGH / MEDIUM / LOW / CRITICAL).
    # Empty string means "leave the existing value alone" so
    # callers who want to flip HITL on without overriding the
    # severity floor can pass ``human_approval=True`` and an
    # empty severity. Invalid values normalize to ``"HIGH"`` —
    # falling back to a stricter posture is safer than silently
    # promoting a typo into a permissive setting.
    hilt_min_severity: str = ""
    # A pre-init trusted-path bootstrap may have already created config.yaml
    # solely to admit a staged agent runtime. ``init`` snapshots those exact,
    # validated prefixes and passes them here so every first-run save carries
    # the trust decision into the final v8 transaction instead of treating it
    # as transient discovery input. None keeps non-init callers unchanged.
    trusted_binary_prefixes: tuple[str, ...] | None = None
    # init --api-port / --proxy-port (GAP-0053): 0 lets a new config choose.
    api_port: int = 0
    proxy_port: int = 0


@dataclass
class FirstRunReport:
    """Full structured summary returned by ``run_first_run``."""

    status: str
    config_file: str
    data_dir: str
    connector: str
    profile: str
    setup: list[StepResult] = field(default_factory=list)
    readiness: list[StepResult] = field(default_factory=list)
    next_commands: list[str] = field(default_factory=list)
    connector_mode_warnings: list[dict] = field(default_factory=list)
    # Concrete transaction-local selection result. This is deliberately
    # omitted from ``to_dict``; mutation helpers revalidate its records against
    # the exact protected receipt generation before using it.
    _protected_selection: object | None = field(
        default=None,
        repr=False,
        compare=False,
    )

    def to_dict(self) -> dict:
        data = {
            "status": self.status,
            "config_file": self.config_file,
            "data_dir": self.data_dir,
            "connector": self.connector,
            "profile": self.profile,
            "setup": [s.to_dict() for s in self.setup],
            "readiness": [s.to_dict() for s in self.readiness],
            "next_commands": self.next_commands,
        }
        if self.connector_mode_warnings:
            data["connector_mode_warnings"] = self.connector_mode_warnings
        return data



_DEFAULT_API_PORT = 18970
# Step past the sandbox ingress and egress ports (api_port + 1 and + 2).
_FIRST_RUN_API_PORT_STEP = 10
# The gateway's own suggestion (freeGatewayAPIPort, gatewayAPIPortTries) looks
# at the same window, so init, setup gateway, doctor, status and start agree
# on a busy shared host (GAP-1807).
_FIRST_RUN_API_PORT_TRIES = 50


def _api_port_free(host: str, port: int) -> bool:
    """Whether this account could listen on ``host:port`` right now."""
    import socket

    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            if platform_support.host_os() == "windows":
                # On Windows SO_REUSEADDR lets a bind succeed over another
                # account's listener, so ask for the port exclusively instead.
                # Only Windows sockets have the option; elsewhere a plain bind.
                exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if exclusive is not None:
                    sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            else:
                # The gateway listens with SO_REUSEADDR too, so a TIME_WAIT
                # connection does not count as a holder.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
    except OSError:
        return False
    return True


# A per-user gateway start leaves an empty file owned by its account here for
# its API port (internal/cli/gateway_port_claim_unix.go). A stopped or crashed
# gateway frees its port, so init on another account checks these claims too
# (GAP-1261). A claim left by a deleted account counts too: nobody else can
# remove it (GAP-1704). On Windows the claims are in %ProgramData% and hold
# the claiming account's SID (gateway_port_claim_windows.go, GAP-1569).
_API_PORT_CLAIM_DIR = "/var/tmp"
_API_PORT_CLAIM_PREFIX = "defenseclaw-api-port-"
# init claims a guardrail proxy port the same way, so two accounts that run
# init at the same time don't both pick it (GAP-2198). Only init writes these.
_GUARDRAIL_PORT_CLAIM_PREFIX = "defenseclaw-guardrail-port-"
# setup claims the OpenCode V2 background-server port it gives an account
# (opencode_service.PORT_CLAIM_PREFIX, GAP-0053).
_OPENCODE_PORT_CLAIM_PREFIX = "defenseclaw-opencode-port-"
_WINDOWS_CLAIM_SID = re.compile(r"S-1-[0-9]+(?:-[0-9]+)+")


def _windows_port_claims() -> bool:
    return platform_support.host_os() == "windows"


def _api_port_claim_dir() -> str:
    if _windows_port_claims():
        return os.environ.get("ProgramData") or r"C:\ProgramData"
    return _API_PORT_CLAIM_DIR


def _windows_claim_sid(path: str) -> str:
    """The account SID a Windows claim names, or ""."""
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 256:
            return ""
        with open(path, encoding="ascii") as handle:
            sid = handle.read().strip()
    except (OSError, ValueError):
        return ""
    return sid if _WINDOWS_CLAIM_SID.fullmatch(sid) else ""


def _windows_own_sid() -> str:
    try:
        from defenseclaw.file_permissions import _windows_current_user_sid

        return _windows_current_user_sid()
    except OSError:
        return ""


def _api_port_claimed_by_other_account(port: int, prefix: str = _API_PORT_CLAIM_PREFIX) -> bool:
    path = os.path.join(_api_port_claim_dir(), f"{prefix}{port}")
    if _windows_port_claims():
        sid = _windows_claim_sid(path)
        own = _windows_own_sid()
        return bool(sid and own) and sid.upper() != own.upper()
    if os.name == "nt":
        return False
    try:
        info = os.lstat(path)
    except OSError:
        return False
    # No standard account can remove or replace another uid's claim in the
    # sticky /var/tmp, even a deleted account's. Skipping only live owners'
    # claims let two accounts take the same port: the first one's gateway
    # could not claim it, so the next init picked it again (GAP-1704).
    return stat.S_ISREG(info.st_mode) and info.st_uid != os.getuid()


def remove_own_api_port_claims(ports: Collection[int] | None = None) -> None:
    """Drop this account's port claims. Best effort.

    *ports* limits it to the claims of those ports (the ones a stopped gateway
    held); None drops every claim of this account.
    """
    windows = _windows_port_claims()
    if os.name == "nt" and not windows:
        return
    claim_dir = _api_port_claim_dir()
    try:
        names = os.listdir(claim_dir)
    except OSError:
        return
    own = _windows_own_sid() if windows else ""
    for name in names:
        prefix = next(
            (
                p
                for p in (_API_PORT_CLAIM_PREFIX, _GUARDRAIL_PORT_CLAIM_PREFIX, _OPENCODE_PORT_CLAIM_PREFIX)
                if name.startswith(p)
            ),
            "",
        )
        if not prefix:
            continue
        if ports is not None:
            number = name[len(prefix) :]
            if not (number.isascii() and number.isdigit() and int(number) in ports):
                continue
        path = os.path.join(claim_dir, name)
        if windows:
            sid = _windows_claim_sid(path)
            if own and sid.upper() == own.upper():
                with contextlib.suppress(OSError):
                    os.unlink(path)
            continue
        try:
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid():
                os.unlink(path)
        except OSError:
            continue


def _api_port_available(host: str, port: int) -> bool:
    return _api_port_free(host, port) and not _api_port_claimed_by_other_account(port)


def _reserve_api_port(port: int, prefix: str = _API_PORT_CLAIM_PREFIX) -> bool:
    """Claim ``port`` for this account now, as its gateway start would.

    Two accounts running init at the same time could otherwise both pick a
    port neither gateway listens on yet (GAP-1462). O_EXCL makes the claim
    atomic; False only when another account claimed the port first. Windows
    claims carry the account SID and are left to the gateway start.
    """
    if os.name == "nt" or _windows_port_claims():
        return True
    try:
        os.close(
            os.open(
                os.path.join(_API_PORT_CLAIM_DIR, f"{prefix}{port}"),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o644,
            )
        )
    except FileExistsError:
        return not _api_port_claimed_by_other_account(port, prefix)
    except OSError:
        return True  # a claim is only a hint
    return True


def suggest_free_api_port(host: str, port: int) -> int:
    """A port after ``port``, in the first-run steps, this account can use now; 0 if none."""
    host = (host or "127.0.0.1").strip("[]")
    if host in {"", "localhost"}:
        host = "127.0.0.1"
    for step in range(1, _FIRST_RUN_API_PORT_TRIES + 1):
        candidate = port + step * _FIRST_RUN_API_PORT_STEP
        # Like the gateway's own suggestion (freeGatewayAPIPort), the two
        # sandbox ports next to it must be free too, so doctor, status and
        # start name the same port (GAP-1706).
        if (
            candidate + 2 <= 65535
            and _api_port_available(host, candidate)
            and _api_port_free(host, candidate + 1)
            and _api_port_free(host, candidate + 2)
        ):
            return candidate
    return 0


def choose_first_run_api_port(cfg: Config, avoid: frozenset[int] = frozenset()) -> str:
    """Move a new config off the default API port when something holds it.

    Per-user installs of several accounts on one host all default to 18970.
    The account installed second would otherwise send its hook calls, with its
    token, to the first account's gateway, which refuses them. Only a new
    config that still has the default port moves. Returns a line for the
    first-run output, or "" when nothing moved.
    """
    if int(getattr(cfg.gateway, "api_port", 0) or 0) != _DEFAULT_API_PORT:
        return ""
    from defenseclaw.config import api_bind_host

    host = api_bind_host(cfg)
    if host in {"", "localhost"}:
        host = "127.0.0.1"
    host = host.strip("[]")
    # avoid: ports init was given for something else (--proxy-port, GAP-0053);
    # the API port and the two sandbox ports after it stay clear of them.
    def clear(port: int) -> bool:
        return not ({port, port + 1, port + 2} & avoid)

    default = _DEFAULT_API_PORT
    if clear(default) and _api_port_available(host, default) and _reserve_api_port(default):
        return ""
    for step in range(1, _FIRST_RUN_API_PORT_TRIES + 1):
        port = _DEFAULT_API_PORT + step * _FIRST_RUN_API_PORT_STEP
        if clear(port) and _api_port_available(host, port) and _reserve_api_port(port):
            cfg.gateway.api_port = port
            return (
                f"{host}:{_DEFAULT_API_PORT} is in use or configured by another account's DefenseClaw gateway, "
                f"so this account's gateway uses port {port}"
            )
    return (
        f"{host}:{_DEFAULT_API_PORT} and the next {_FIRST_RUN_API_PORT_TRIES} candidate ports are in use or "
        "configured by other accounts; choose a free port with "
        "`defenseclaw setup gateway --api-port <free port> --non-interactive`"
    )


_DEFAULT_GUARDRAIL_PORT = 4000


def _guardrail_port_available(host: str, port: int) -> bool:
    """``port`` is free, not claimed by another account, and now claimed by this one."""
    return (
        _api_port_free(host, port)
        and not _api_port_claimed_by_other_account(port, _GUARDRAIL_PORT_CLAIM_PREFIX)
        and _reserve_api_port(port, _GUARDRAIL_PORT_CLAIM_PREFIX)
    )


def choose_first_run_guardrail_port(cfg: Config, avoid: frozenset[int] = frozenset()) -> str:
    """Move a new config's guardrail proxy port off 4000 when something holds it.

    Like the API port: a second account's proxy (OpenClaw) on the same host
    could not listen on the first account's 4000, so its gateway never
    started (GAP-1701). The chosen port is claimed like the API port, so two
    accounts that run init at the same time get different ports (GAP-2198).
    Returns a line for the first-run output, or "".
    """
    gc = cfg.guardrail
    if int(getattr(gc, "port", 0) or 0) != _DEFAULT_GUARDRAIL_PORT:
        return ""
    host = str(getattr(gc, "host", "") or "").strip().strip("[]")
    if host.lower() in {"", "localhost", "::1"}:
        host = "127.0.0.1"
    if _DEFAULT_GUARDRAIL_PORT not in avoid and _guardrail_port_available(host, _DEFAULT_GUARDRAIL_PORT):
        return ""
    for step in range(1, _FIRST_RUN_API_PORT_TRIES + 1):
        port = _DEFAULT_GUARDRAIL_PORT + step * _FIRST_RUN_API_PORT_STEP
        if port not in avoid and _guardrail_port_available(host, port):
            gc.port = port
            return (
                # A claim by another account's init has no listener yet, so
                # "in use" alone sent users looking for one (GAP-2283).
                f"{host}:{_DEFAULT_GUARDRAIL_PORT} is in use or claimed by another account's DefenseClaw install, "
                f"so this account's guardrail proxy uses port {port}"
            )
    return (
        f"{host}:{_DEFAULT_GUARDRAIL_PORT} and the next {_FIRST_RUN_API_PORT_TRIES} candidate ports are in use or "
        "claimed by other accounts; choose a free guardrail proxy port with "
        "`defenseclaw setup guardrail --port <free port> --non-interactive`"
    )


# OpenClaw's own gateway port (gateway.port); DefenseClaw's ports stay off it.
_DEFAULT_OPENCLAW_GATEWAY_PORT = 18789


def port_layout_conflict(api_port: int, proxy_port: int, openclaw_port: int = 0) -> str:
    """Why these ports cannot all listen on one account, or "" (GAP-0053).

    The gateway API listens on api_port and its two sandbox ports after it;
    the guardrail proxy on proxy_port; OpenClaw's gateway on openclaw_port.
    """
    api_ports = {api_port, api_port + 1, api_port + 2} if api_port else set()
    sandbox = f"({api_port + 1}, {api_port + 2})"
    if api_port and api_port + 2 > 65535:
        return f"API port {api_port} leaves no room for its two sandbox ports {sandbox}; use 65533 or lower"
    if proxy_port and proxy_port in api_ports:
        return (
            f"guardrail proxy port {proxy_port} is the gateway API port {api_port} or one of its "
            f"sandbox ports {sandbox}; choose another"
        )
    if openclaw_port and openclaw_port in api_ports:
        return (
            f"API port {api_port} or a sandbox port after it is OpenClaw's gateway port {openclaw_port}; "
            "choose another"
        )
    if openclaw_port and proxy_port == openclaw_port:
        return f"guardrail proxy port {proxy_port} is OpenClaw's gateway port; choose another"
    return ""


def first_run_port_flags_conflict(api_port: int, proxy_port: int) -> str:
    """Why init --api-port / --proxy-port cannot be used, or "".

    A flag is checked against the other flag, or against the default the
    other port takes when it was not given, and against OpenClaw's gateway
    port. The automatic pick avoids a given flag too (api_port_avoid).
    """
    if not api_port and not proxy_port:
        return ""
    conflict = port_layout_conflict(
        api_port or _DEFAULT_API_PORT, proxy_port or _DEFAULT_GUARDRAIL_PORT, _DEFAULT_OPENCLAW_GATEWAY_PORT
    )
    if not conflict:
        return ""
    flags = " and ".join(name for name, value in (("--api-port", api_port), ("--proxy-port", proxy_port)) if value)
    return f"{flags}: {conflict}"


def api_port_avoid(cfg: Config, proxy_port: int = 0) -> frozenset[int]:
    """Ports the automatic API pick keeps its three ports off."""
    proxy = proxy_port or int(getattr(cfg.guardrail, "port", 0) or 0)
    return frozenset(p for p in (proxy, _DEFAULT_OPENCLAW_GATEWAY_PORT) if p)


def proxy_port_avoid(cfg: Config) -> frozenset[int]:
    """Ports the automatic proxy pick stays off: the API port and its sandbox ports."""
    api = int(getattr(cfg.gateway, "api_port", 0) or 0)
    ports = {api, api + 1, api + 2} if api else set()
    return frozenset(ports | {_DEFAULT_OPENCLAW_GATEWAY_PORT})


def apply_first_run_ports(cfg: Config, api_port: int, proxy_port: int, *, new_config: bool) -> list[StepResult]:
    """Use the ports given to init with --api-port and --proxy-port (GAP-0053).

    A new config takes them instead of the automatic choice, and they are
    claimed like a chosen port. An existing config keeps its ports: moving
    them re-registers every connector, which ``setup gateway --api-port`` and
    ``setup guardrail --port`` do, so the row names that command.
    """
    from defenseclaw.config import api_bind_host

    steps: list[StepResult] = []
    if api_port:
        current = int(getattr(cfg.gateway, "api_port", 0) or 0)
        host = (api_bind_host(cfg) or "127.0.0.1").strip("[]")
        if host == "localhost":
            host = "127.0.0.1"
        if not new_config:
            if api_port != current:
                steps.append(StepResult(
                    "Gateway API port", "warn",
                    f"this configuration keeps API port {current}; init sets ports only in a new configuration",
                    f"defenseclaw setup gateway --api-port {api_port} --non-interactive",
                ))
        else:
            cfg.gateway.api_port = api_port
            if _api_port_available(host, api_port) and _reserve_api_port(api_port):
                steps.append(
                    StepResult("Gateway API port", "pass", f"this account's gateway uses port {api_port} (--api-port)")
                )
            else:
                steps.append(StepResult(
                    "Gateway API port", "warn",
                    f"{host}:{api_port} (--api-port) is in use or claimed by another account; "
                    "the gateway cannot listen there until it is free",
                    "defenseclaw setup gateway --api-port <free port> --non-interactive",
                ))
    if proxy_port:
        gc = cfg.guardrail
        current = int(getattr(gc, "port", 0) or 0)
        host = str(getattr(gc, "host", "") or "").strip().strip("[]")
        if host.lower() in {"", "localhost", "::1"}:
            host = "127.0.0.1"
        if not new_config:
            if proxy_port != current:
                steps.append(StepResult(
                    "Guardrail proxy port", "warn",
                    f"this configuration keeps guardrail proxy port {current}; "
                    "init sets ports only in a new configuration",
                    f"defenseclaw setup guardrail --port {proxy_port} --non-interactive",
                ))
        else:
            gc.port = proxy_port
            if _guardrail_port_available(host, proxy_port):
                detail = f"this account's guardrail proxy uses port {proxy_port} (--proxy-port)"
                steps.append(StepResult("Guardrail proxy port", "pass", detail))
            else:
                steps.append(StepResult(
                    "Guardrail proxy port", "warn",
                    f"{host}:{proxy_port} (--proxy-port) is in use or claimed by another account; "
                    "the guardrail proxy cannot listen there until it is free",
                    "defenseclaw setup guardrail --port <free port> --non-interactive",
                ))
    return steps


def finalize_first_run_config(cfg: Config, *, was_config_absent: bool) -> None:
    """Publish the finalized first-run config.

    ``was_config_absent`` is kept for callers that capture it before guided
    setup saves the config several times; publication is the same either way.
    """
    del was_config_absent
    cfg.save()


def bootstrap_env(cfg: Config, logger: Logger | None = None) -> BootstrapReport:
    """Initialize ``~/.defenseclaw/`` and related state.

    Safe to call repeatedly. Each step is idempotent:

    * directories — private owner/SYSTEM-only creation (idempotent)
    * policy seeding — skipped when destination already exists
    * audit DB — ``Store.init()`` runs ``CREATE TABLE IF NOT EXISTS``
    * gateway token — re-read from ``openclaw.json`` on every call

    Returns a :class:`BootstrapReport` describing what happened so the
    caller can render a user-facing summary. Never raises for
    recoverable failures — those are collected into ``report.errors``.
    """
    from defenseclaw.config import config_path
    from defenseclaw.db import Store
    from defenseclaw.file_permissions import make_private_directory

    report = BootstrapReport(
        data_dir=cfg.data_dir,
        config_file=config_path(),
        audit_db=cfg.audit_db,
    )
    report.is_new_config = not os.path.exists(report.config_file)

    # --- directories ---
    candidates = [cfg.data_dir, cfg.quarantine_dir, cfg.plugin_dir, cfg.policy_dir]
    data_real = os.path.realpath(cfg.data_dir) if cfg.data_dir else ""
    for d in candidates:
        if not d:
            continue
        try:
            make_private_directory(d)
            report.dirs_created.append(d)
        except OSError as exc:
            report.errors.append(f"mkdir {d}: {exc}")

    # Only mkdir skill dirs that sit *inside* our data dir — we don't
    # want bootstrap inadvertently creating OpenClaw's home directory
    # if the user wiped it intentionally.
    try:
        skill_dirs = list(cfg.skill_dirs())
    except Exception:  # pragma: no cover — defensive
        skill_dirs = []
    for d in skill_dirs:
        if not d or not data_real:
            continue
        if os.path.realpath(d).startswith(data_real + os.sep):
            try:
                make_private_directory(d)
                report.dirs_created.append(d)
            except OSError as exc:
                report.errors.append(f"mkdir {d}: {exc}")

    # --- policy seeding ---
    _seed_rego(cfg, report)
    _seed_guardrail_profiles(cfg.policy_dir, report)
    _seed_splunk_bridge(cfg.data_dir, report)

    # --- audit DB ---
    if cfg.audit_db:
        try:
            store = Store(cfg.audit_db)
            store.init()
            store.close()
        except Exception as exc:  # broad because sqlite/file errors all matter
            report.errors.append(f"audit_db init: {exc}")

    # --- gateway defaults (OpenClaw token detection) ---
    try:
        report.openclaw_token_detected = _apply_gateway_defaults(cfg, report.is_new_config, logger, report)
    except Exception as exc:  # pragma: no cover — defensive
        report.errors.append(f"gateway defaults: {exc}")

    report.device_key_file = cfg.gateway.device_key_file

    if logger is not None:
        try:
            logger.log_action(
                "bootstrap",
                cfg.data_dir,
                f"new={report.is_new_config} errors={len(report.errors)}",
            )
        except Exception:  # pragma: no cover — logger shouldn't block bootstrap
            pass

    return report


def remediate_unwritable_sidecar(report: FirstRunReport, *, command: str) -> bool:
    """Replace failed sidecar details and stale wait advice with the file remedy."""
    from defenseclaw.connector_failure import unwritable_config_remedy

    remedy = next(
        (
            found
            for step in report.setup
            if step.name == "Sidecar" and step.status in {"warn", "fail"}
            if (found := unwritable_config_remedy(step.detail, connector=report.connector, command=command))
        ),
        None,
    )
    if remedy is None:
        return False
    for step in report.setup + report.readiness:
        if step.name == "Sidecar":
            step.status = "fail"
            step.detail = remedy
            step.next_command = ""
    report.next_commands = [remedy] + [
        item for item in report.next_commands
        if item != remedy
        and item not in {"defenseclaw-gateway status", "defenseclaw-gateway start"}
        and "in a minute" not in item.lower()
    ]
    report.status = _rollup_status(report.setup, report.readiness)
    return True


def _restore_first_run_selection_transaction(app, setup_snapshot) -> str:
    """Restore the pre-selection desired-state and authority snapshot."""

    if setup_snapshot is None:
        return ""
    from defenseclaw.commands.cmd_setup import _restore_setup_config_snapshot

    try:
        _restore_setup_config_snapshot(app, setup_snapshot)
    except Exception as exc:  # noqa: BLE001 — caller must surface incomplete custody restoration.
        return str(exc)
    return ""


def _restore_first_run_selection_authority(cfg, setup_snapshot) -> str:
    """Restore only receipt/lock files when selection itself is refused."""

    if setup_snapshot is None:
        return ""
    from defenseclaw.commands.cmd_setup import (
        _restore_setup_agent_selection_snapshot,
        _restore_setup_hook_contract_lock_snapshot,
    )

    errors: list[str] = []
    for label, restore in (
        ("agent_selection.json", _restore_setup_agent_selection_snapshot),
        ("hook_contract_lock.json", _restore_setup_hook_contract_lock_snapshot),
    ):
        try:
            restore(cfg, setup_snapshot)
        except Exception as exc:  # noqa: BLE001 — continue restoring independent authority files.
            errors.append(f"{label}: {exc}")
    return "; ".join(errors)


# How long a second init waits for the one that holds the data home before it
# reports that another init is running.
_FIRST_RUN_LOCK_WAIT_SECONDS = 30.0


class InitLockError(Exception):
    """The init lock of the data home could not be taken; the run changed nothing."""


class InitLockBusyError(InitLockError):
    """Another init still held the lock after the wait."""


class InitLocks:
    """The init locks one run holds, one per data folder it initializes."""

    def __init__(self, stack: contextlib.ExitStack) -> None:
        self._stack = stack
        self._held: set[str] = set()

    def take(self, directory: str | os.PathLike[str]) -> None:
        """Take the init lock of one data folder; a folder this run already holds is skipped.

        The lock is one exclusive file lock (init.lock: a byte lock on Windows,
        flock on POSIX). The second run waits for the first and then runs as an
        ordinary re-run of a finished init; if the first is still going after
        _FIRST_RUN_LOCK_WAIT_SECONDS it raises InitLockBusyError. A folder whose
        lock cannot be made or opened raises InitLockError, because without the
        lock the run could race another one into the same half-created state.
        """

        from defenseclaw.file_lock import FileLockTimeoutError, locked_file_update
        from defenseclaw.file_permissions import make_private_directory

        folder = os.fspath(directory)
        try:
            make_private_directory(folder)
            key = os.path.normcase(os.path.realpath(folder))
            if key in self._held:
                return
            self._stack.enter_context(
                locked_file_update(os.path.join(folder, "init"), timeout_seconds=_FIRST_RUN_LOCK_WAIT_SECONDS)
            )
        except FileLockTimeoutError as exc:
            raise InitLockBusyError(
                f"another defenseclaw init is running on {folder}; this run changed nothing"
            ) from exc
        except OSError as exc:
            raise InitLockError(
                f"cannot take the init lock of {folder} ({exc.strerror or type(exc).__name__}); "
                "this run changed nothing"
            ) from exc
        self._held.add(key)


@contextlib.contextmanager
def hold_init_lock() -> Iterator[InitLocks]:
    """Hold the init lock of the data home for one init run.

    Two inits started together on one home used to race through the same seeds
    and device identity and leave it half created (GAP-0927). Every path that
    initializes the home takes the lock before anything is read or written.
    The home is not always where the identity lives: config.yaml can name
    another data_dir, so the caller also takes that folder's lock
    (InitLocks.take) as soon as the config says which it is, and before it
    changes anything there. Two runs that name each other's folders can wait
    on each other; both then stop at the wait limit and change nothing.
    """

    from defenseclaw import config as cfg_mod

    with contextlib.ExitStack() as stack:
        locks = InitLocks(stack)
        locks.take(cfg_mod.default_data_path())
        yield locks


def run_first_run(options: FirstRunOptions) -> FirstRunReport:
    """Run the first-run setup flow while holding the init lock of the data home."""

    try:
        with hold_init_lock() as locks:
            return _run_first_run_locked(options, locks)
    except InitLockError as exc:
        from defenseclaw import config as cfg_mod

        connector = _normalize_connector(options.connector)
        return FirstRunReport(
            status="needs_attention",
            config_file=str(cfg_mod.config_path()),
            data_dir=str(cfg_mod.default_data_path()),
            connector=connector,
            profile=_normalize_profile(options.profile, connector),
            setup=[StepResult("Init lock", "fail", str(exc), options.rerun_command)],
            next_commands=[options.rerun_command],
        )


def _run_first_run_locked(options: FirstRunOptions, locks: InitLocks) -> FirstRunReport:
    """Run the canonical first-run setup flow without rendering UI.

    This is the backend shared by ``defenseclaw init``, ``quickstart``,
    installer handoff, and the Go TUI. It mutates only DefenseClaw-owned
    files unless the selected connector setup later runs inside the
    gateway. Secrets supplied as flags are persisted to ``.env`` and the
    config stores only env-var names.
    """
    from defenseclaw import config as cfg_mod
    from defenseclaw.context import AppContext
    from defenseclaw.db import Store
    from defenseclaw.logger import Logger

    setup: list[StepResult] = []
    rollback_first_run_transaction = False
    connector = _normalize_connector(options.connector)
    profile = _normalize_profile(options.profile, connector)
    scanner_mode = _normalize_scanner_mode(options.scanner_mode)
    connector_mode_warnings: list[dict] = []

    # ``lexists`` keeps a broken symlink or other pre-existing directory entry
    # on the existing-install path.  Fresh bootstrap must never reinterpret an
    # operator-controlled config path merely because its target is unavailable.
    was_config_absent = not os.path.lexists(cfg_mod.config_path())
    new_config = was_config_absent
    if not new_config:
        try:
            cfg_mod.require_v8_config()
        except cfg_mod.ConfigVersionError:
            cfg = cfg_mod.default_config()
            setup.append(
                StepResult(
                    "Config",
                    "fail",
                    "the configuration was written by an older DefenseClaw",
                    "defenseclaw migrate",
                )
            )
            return FirstRunReport(
                status="needs_attention",
                config_file=str(cfg_mod.config_path()),
                data_dir=cfg.data_dir,
                connector=connector,
                profile=profile,
                setup=setup,
                next_commands=["defenseclaw migrate"],
                connector_mode_warnings=connector_mode_warnings,
            )
    try:
        cfg = cfg_mod.load()
    except Exception as exc:
        if connector == "none" and not was_config_absent:
            cfg = cfg_mod.default_config()
            setup.append(
                StepResult(
                    "Config",
                    "fail",
                    f"existing configuration could not be loaded and was preserved: {exc}",
                    "defenseclaw config validate",
                )
            )
            return FirstRunReport(
                status="needs_attention",
                config_file=str(cfg_mod.config_path()),
                data_dir=cfg.data_dir,
                connector=connector,
                profile=profile,
                setup=setup,
                next_commands=["defenseclaw config validate"],
                connector_mode_warnings=connector_mode_warnings,
            )
        cfg = cfg_mod.default_config()
        cfg_mod.prepare_fresh_v8_config(cfg)
        new_config = True
    else:
        # Loading an absent file returns the normal default dataclass rather
        # than raising. Mark that never-persisted object as a fresh v8 source
        # before the first mutation; ordinary Config.save deliberately rejects
        # unversioned/legacy objects after the hard cutover.
        if new_config and getattr(cfg, "_source_config_version", 0) == 0:
            cfg_mod.prepare_fresh_v8_config(cfg)

    # The identity and the stores live in the data folder the config names, which
    # may not be the home locked so far. Lock it before anything is changed there.
    if getattr(cfg, "data_dir", ""):
        locks.take(cfg.data_dir)

    # First step after the config loads, before anything is set aside, written or
    # started: hooks of a DefenseClaw Setup 0.8.x install in the agent's settings
    # (GAP-0101). Init names that install and the next step instead of starting
    # the sidecar and rolling back over the two disagreeing registrations.
    roster = _first_run_connector_roster(options, connector)
    legacy_hooks = _first_run_legacy_hook_refusal(roster, options.rerun_command)
    if legacy_hooks:
        setup.append(StepResult("Older install", "fail", legacy_hooks, "defenseclaw uninstall"))
        return FirstRunReport(
            status="needs_attention",
            config_file=str(cfg_mod.config_path()),
            data_dir=cfg.data_dir,
            connector=connector,
            profile=profile,
            setup=setup,
            next_commands=["defenseclaw uninstall", options.rerun_command],
            connector_mode_warnings=connector_mode_warnings,
        )

    setup.extend(apply_first_run_ports(cfg, options.api_port, options.proxy_port, new_config=new_config))
    if new_config:
        avoid = api_port_avoid(cfg, options.proxy_port)
        port_note = "" if options.api_port else choose_first_run_api_port(cfg, avoid)
        if port_note:
            status = "pass" if cfg.gateway.api_port != _DEFAULT_API_PORT else "warn"
            setup.append(StepResult("Gateway API port", status, port_note))
        proxy_note = "" if options.proxy_port else choose_first_run_guardrail_port(cfg, proxy_port_avoid(cfg))
        if proxy_note:
            status = "pass" if cfg.guardrail.port != _DEFAULT_GUARDRAIL_PORT else "warn"
            setup.append(StepResult("Guardrail proxy port", status, proxy_note))

    transaction_app = AppContext()
    transaction_app.cfg = cfg
    from defenseclaw.commands.cmd_setup import RollbackSourceRefusedError, _capture_setup_config_snapshot

    preserved_trusted_prefixes: tuple[str, ...] | None = None
    if options.trusted_binary_prefixes is not None:
        preserved: list[str] = []
        seen: set[str] = set()
        # See _validated_preinit_trusted_binary_prefixes in cmd_init.py:
        # quarantine entries that fail post-`--force` re-validation with a
        # warning instead of aborting first-run bootstrap. The pruned list
        # is written back to cfg.ai_discovery.trusted_binary_prefixes below
        # and gets persisted by finalize_first_run_config — the offending
        # entries are dropped from the config on this run, not merely
        # skipped. The warning tells the operator WHICH entries were
        # dropped and why, so the same `--force` add doesn't get re-issued
        # blindly; there is no remove-step required after the fact because
        # the entry is already gone by the time the warning renders.
        quarantined_bootstrap: list[tuple[str, str]] = []
        for raw in options.trusted_binary_prefixes:
            resolved, error = agent_discovery.validate_trusted_prefix(raw)
            if not resolved or error:
                quarantined_bootstrap.append((raw, error or "invalid path"))
                continue
            key = agent_discovery._path_key(resolved)
            if key in seen:
                continue
            seen.add(key)
            preserved.append(resolved)
        # Emit via the standard warnings module so long-form test suites
        # can assert with pytest's recwarn / pytest.warns. (caplog only
        # captures logging records — not warnings.warn output — so the
        # earlier justification comment overstated its scope.) The
        # bootstrap runs before click's output stream is bound; stderr
        # would work but warnings.warn threads through pytest cleanly.
        import warnings as _warnings
        for entry, reason in quarantined_bootstrap:
            _warnings.warn(
                f"dropped pre-init trusted binary prefix {entry} "
                f"({reason}) from managed config; the persisted list "
                f"has been pruned on this run so no follow-up remove is "
                f"required",
                stacklevel=2,
            )
        preserved_trusted_prefixes = tuple(preserved)
        cfg.ai_discovery.trusted_binary_prefixes = list(preserved_trusted_prefixes)

    if was_config_absent:
        # Files a removed managed (enterprise) install left in the data
        # folder are moved aside, never read or restored, before the
        # rollback point is taken (cowork-1-0-8 GAP-0045).
        from defenseclaw import managed_leftovers

        try:
            set_aside = managed_leftovers.set_aside_managed_leftovers(cfg.data_dir)
        except OSError as exc:
            setup.append(StepResult("Managed leftovers", "fail", str(exc), "defenseclaw init"))
            return FirstRunReport(
                status="needs_attention",
                config_file=str(cfg_mod.config_path()),
                data_dir=cfg.data_dir,
                connector=connector,
                profile=profile,
                setup=setup,
                next_commands=["defenseclaw init"],
                connector_mode_warnings=connector_mode_warnings,
            )
        if set_aside is not None:
            setup.append(StepResult("Managed leftovers", "pass", set_aside.detail(cfg.data_dir)))

    try:
        setup_snapshot = _capture_setup_config_snapshot(cfg)
    except OSError as exc:
        # The file is in this account's own data folder: name it (GAP-0074).
        reason = exc.for_user("defenseclaw init") if isinstance(exc, RollbackSourceRefusedError) else str(exc)
        setup.append(
            StepResult(
                "First-run transaction",
                "fail",
                f"could not establish the protected first-run rollback point: {reason}",
                "defenseclaw init",
            )
        )
        return FirstRunReport(
            status="needs_attention",
            config_file=str(cfg_mod.config_path()),
            data_dir=cfg.data_dir,
            connector=connector,
            profile=profile,
            setup=setup,
            next_commands=["defenseclaw init"],
            connector_mode_warnings=connector_mode_warnings,
        )

    # Before any write: a connector setup refuses in every mode is not
    # configured in observe either (GAP-0554).
    refusal = ""
    if connector != "none":
        refusal = _first_run_setup_refusal(connector, getattr(cfg, "data_dir", ""), options.rerun_command)
    if refusal:
        setup.append(StepResult("Hook contract", "fail", f"{refusal} Nothing was changed.", options.rerun_command))
        return FirstRunReport(
            status="needs_attention",
            config_file=str(cfg_mod.config_path()),
            data_dir=cfg.data_dir,
            connector=connector,
            profile=profile,
            setup=setup,
            next_commands=[options.rerun_command],
            connector_mode_warnings=connector_mode_warnings,
        )

    selection_targets: tuple[str, ...] | None = None
    if platform_support.host_os() == "windows":
        from defenseclaw.agent_selection import setup_agent_selection_connectors

        selection_targets = setup_agent_selection_connectors(_first_run_connector_roster(options, connector))

    protected_selection, selection_error = _preflight_first_run_agent_selections(
        cfg.data_dir,
        options,
        connector,
        setup_snapshot,
        selected_connectors=selection_targets,
    )
    if selection_error:
        setup.append(StepResult("Agent Selection", "fail", selection_error, "defenseclaw init"))
        rollback_error = _restore_first_run_selection_authority(cfg, setup_snapshot)
        if rollback_error:
            setup.append(StepResult("First-run rollback", "fail", rollback_error, "defenseclaw init"))
        return FirstRunReport(
            status="needs_attention",
            config_file=str(cfg_mod.config_path()),
            data_dir=cfg.data_dir,
            connector=connector,
            profile=profile,
            setup=setup,
            next_commands=["defenseclaw init"],
            connector_mode_warnings=connector_mode_warnings,
        )


    kiro_refusal = ""
    try:
        if protected_selection is not None:
            from defenseclaw.commands.cmd_setup import _revalidate_setup_agent_selections

            try:
                protected_selection = _revalidate_setup_agent_selections(
                    cfg.data_dir,
                    protected_selection,
                    transaction_snapshot=setup_snapshot,
                )
            except OSError:
                protected_selection, selection_error = _preflight_first_run_agent_selections(
                    cfg.data_dir,
                    options,
                    connector,
                    setup_snapshot,
                    selected_connectors=selection_targets,
                )
                if selection_error:
                    raise OSError(selection_error)

        cfg.environment = cfg_mod.detect_environment()
        if connector != "none" and profile == "action":
            exact_windows_opencode = (
                connector == "opencode"
                and platform_support.host_os() == "windows"
                and protected_selection is not None
                and protected_selection.record_for(connector) is not None
            )
            mode_warning = None
            if not exact_windows_opencode:
                mode_warning = _first_run_action_mode_warning(
                    connector,
                    getattr(cfg, "data_dir", ""),
                )
            if mode_warning:
                connector_mode_warnings.append(mode_warning)
                profile = "observe"
        if connector == "kiro" and profile == "observe":
            # GAP-0828: a kiro-cli below its hook floor is refused in every
            # mode, so neither an observe profile nor the observe fallback of
            # a refused action request may configure it. An admitted action
            # check already proved the version, so only observe asks.
            from defenseclaw.commands.cmd_setup import _kiro_setup_refusal

            kiro_refusal = _kiro_setup_refusal(data_dir=getattr(cfg, "data_dir", ""))

        if kiro_refusal:
            pass
        elif connector != "none":
            _apply_first_run_choices(
                cfg,
                options,
                connector,
                profile,
                scanner_mode,
                # A downgraded profile (unverified version) still applies.
                keep_modes=options.keep_modes and profile == _normalize_profile(options.profile, connector),
            )
        else:
            if new_config:
                # A fresh config defaults to OpenClaw. Persist the explicit
                # "no connector" markers (the state `setup remove --force`
                # leaves) so status and uninstall do not treat an uninstalled
                # OpenClaw as the active connector (GAP-1056).
                cfg.claw.mode = ""
                cfg.guardrail.connector = ""
                cfg.guardrail.connectors = {}
            # GAP-2592: no connector still saves the scanner mode and the
            # LLM / Cisco AI Defense flags (llm.* also drives the scanners).
            cfg.guardrail.scanner_mode = scanner_mode
            _apply_first_run_llm_choices(cfg, options)
    except BaseException as exc:
        rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
        if rollback_error:
            raise OSError(
                f"first-run choice application failed ({exc}); rollback was incomplete: {rollback_error}"
            ) from exc
        raise

    if kiro_refusal:
        setup.append(StepResult("Connector version", "fail", kiro_refusal, "defenseclaw init"))
        rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
        if rollback_error:
            setup.append(StepResult("First-run rollback", "fail", rollback_error, "defenseclaw init"))
        return FirstRunReport(
            status="needs_attention",
            config_file=str(cfg_mod.config_path()),
            data_dir=cfg.data_dir,
            connector=connector,
            profile=profile,
            setup=setup,
            next_commands=["defenseclaw init"],
            connector_mode_warnings=connector_mode_warnings,
        )

    try:
        cfg.save()
        setup.append(
            StepResult(
                "Config",
                "pass",
                "created defaults" if new_config else "preserved existing config",
            )
        )
    except OSError as exc:
        setup.append(StepResult("Config", "fail", str(exc), "defenseclaw config validate"))
    except BaseException as exc:
        rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
        if rollback_error:
            raise OSError(f"first-run config save failed ({exc}); rollback was incomplete: {rollback_error}") from exc
        raise

    try:
        store = Store(cfg.audit_db)
    except BaseException as exc:
        rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
        if rollback_error:
            raise OSError(
                f"first-run audit store creation failed ({exc}); rollback was incomplete: {rollback_error}"
            ) from exc
        raise
    logger = None
    try:
        try:
            store.init()
        except Exception as exc:  # broad: sqlite/file errors need to surface
            setup.append(
                StepResult(
                    "Audit DB",
                    "fail",
                    str(exc),
                    "defenseclaw doctor --fix --dry-run",
                )
            )
        # A genuinely new bootstrap has no canonical graph yet. Re-running
        # first-run against v8 must use the live owner and must not silently drop
        # ordinary v8 setup mutations.
        logger = Logger.no_runtime() if new_config else Logger.from_config(cfg)

        bootstrap = bootstrap_env(cfg, logger)
        if bootstrap.errors:
            setup.extend(
                StepResult(
                    "Bootstrap",
                    "fail",
                    e,
                    # A device key gone with its provenance files, or one that cannot be used, is never
                    # replaced by init itself: the message names the manual steps, after which init runs again.
                    options.rerun_command
                    if any(f"({code})" in e for code in ("continuity-evidence-present", *DEVICE_KEY_UNUSABLE_REASONS))
                    else "defenseclaw doctor --fix --dry-run",
                )
                for e in bootstrap.errors
            )
        else:
            setup.append(StepResult("Bootstrap", "pass", cfg.data_dir))
        setup.extend(StepResult("Bootstrap", "warn", w, "defenseclaw init") for w in bootstrap.warnings)
        if bootstrap.gateway_token_cleanup:
            setup.append(StepResult("Gateway token", "pass", bootstrap.gateway_token_cleanup))
        if bootstrap.openclaw_token_notice:
            setup.append(
                StepResult(
                    "OpenClaw token",
                    "warn",
                    bootstrap.openclaw_token_notice,
                    "defenseclaw keys set DEFENSECLAW_GATEWAY_TOKEN",
                )
            )

        _persist_first_run_secrets(cfg, options, setup)

        if options.skip_install:
            setup.append(StepResult("Scanners", "skip", "--skip-install"))
        else:
            scanner_status = _scanner_availability(cfg)
            setup.extend(scanner_status)

        app = AppContext()
        app.cfg = cfg
        app.store = store
        app.logger = logger

        if connector == "none":
            setup.append(StepResult("Guardrail", "skip", "no connector requested" + _kept_connectors_note(cfg)))
        else:
            setup.append(_quiet_guardrail_setup(app, connector, verbose=options.verbose))
        rollback_first_run_transaction = any(step.status == "fail" for step in setup)
        setup.extend(_connector_mode_warning_steps(connector_mode_warnings))

        if options.start_gateway:
            gateway_step = _start_gateway_structured(cfg)
            setup.append(gateway_step)
            if gateway_step.status == "fail":
                rollback_first_run_transaction = True
        else:
            setup.append(
                StepResult(
                    "Sidecar",
                    "skip",
                    "not started (--no-start-gateway)",
                    "defenseclaw-gateway start",
                )
            )

        try:
            if preserved_trusted_prefixes is not None:
                cfg.ai_discovery.trusted_binary_prefixes = list(
                    preserved_trusted_prefixes
                )
            finalize_first_run_config(cfg, was_config_absent=was_config_absent)
            if preserved_trusted_prefixes is not None:
                persisted = cfg_mod.load(data_dir=cfg.data_dir)
                observed = tuple(
                    str(value)
                    for value in (
                        persisted.ai_discovery.trusted_binary_prefixes or []
                    )
                )
                if observed != preserved_trusted_prefixes:
                    raise OSError(
                        "init did not retain the pre-init trusted binary "
                        "prefix transaction"
                    )
        except OSError as exc:
            setup.append(StepResult("Config Save", "fail", str(exc), "defenseclaw config validate"))
            rollback_first_run_transaction = True

        readiness = (
            targeted_readiness(cfg, options)
            if options.verify
            else [StepResult("Readiness", "skip", "--no-verify", "defenseclaw doctor")]
        )
        if any(step.status == "fail" for step in readiness):
            rollback_first_run_transaction = True

        _defer_hooks_to_gateway_start(setup, readiness)
        next_commands = _next_commands(setup, readiness, cfg, profile)
        status = _rollup_status(setup, readiness)
        report = FirstRunReport(
            status=status,
            config_file=str(cfg_mod.config_path()),
            data_dir=cfg.data_dir,
            connector=connector,
            profile=profile,
            setup=setup,
            readiness=readiness,
            next_commands=next_commands,
            connector_mode_warnings=connector_mode_warnings,
            _protected_selection=protected_selection,
        )
    except BaseException as exc:
        rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
        if rollback_error:
            raise OSError(f"first-run failed ({exc}); rollback was incomplete: {rollback_error}") from exc
        raise
    finally:
        close_error: BaseException | None = None
        try:
            if logger is not None:
                logger.close()
        except BaseException as exc:
            close_error = exc
        try:
            store.close()
        except BaseException as exc:
            if close_error is None:
                close_error = exc
        if close_error is not None:
            rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
            if rollback_error:
                raise OSError(
                    f"first-run resource close failed ({close_error}); rollback was incomplete: {rollback_error}"
                ) from close_error
            raise close_error

    if rollback_first_run_transaction:
        rollback_error = _restore_first_run_selection_transaction(transaction_app, setup_snapshot)
        report._protected_selection = None
        if rollback_error:
            report.setup.append(StepResult("First-run rollback", "fail", rollback_error, "defenseclaw init"))
        else:
            # The OK rows above describe the run, not what was kept (GAP-2590).
            report.setup.append(
                StepResult(
                    "First-run rollback",
                    "fail",
                    "a step failed, so init restored the previous config; nothing was saved",
                    "fix the failed step, then run defenseclaw init again",
                )
            )
    remediate_unwritable_sidecar(report, command=options.rerun_command)
    return report


def _until_key_ok(detail: str) -> str:
    """Readiness suffix for a failed key check: a missing key vs a rejected one (GAP-2596)."""
    return "until the key is set" if "not set" in detail else "until a valid key is set"


def _device_key_readiness(cfg: Config, options: FirstRunOptions) -> StepResult:
    """The device key row of first-run readiness, decided on the identity state init and Doctor use.

    A key that cannot be used, or a key gone with its provenance files, is never replaced by a command:
    the row carries the manual steps and the next command is the init rerun they end with.
    """
    device_key = cfg.gateway.device_key_file
    if not device_key:
        return StepResult("Device key", "fail", "(unset)", "defenseclaw init")
    data_dir = cfg.data_dir
    health = inspect_device_key_usability(device_key, data_dir=data_dir)
    if health.status is DeviceKeyHealthStatus.VALID:
        return StepResult("Device key", "pass", device_key)
    if health.status is DeviceKeyHealthStatus.MISSING:
        return StepResult(
            "Device key",
            "fail",
            device_key,
            "defenseclaw doctor --fix --fix-id doctor.identity.device-key.initialize",
        )
    if health.reason_code == "continuity-evidence-present":
        files = device_identity_leftovers(device_key, data_dir)
        return StepResult("Device key", "fail", keyless_identity_message(device_key, files), options.rerun_command)
    if health.reason_code in DEVICE_KEY_UNUSABLE_REASONS:
        return StepResult(
            "Device key",
            "fail",
            unusable_key_message(device_key, data_dir, str(health.reason_code)),
            options.rerun_command,
        )
    # A folder-level custody reason is about the folders, not the key; Doctor reports it. The row keeps
    # its earlier meaning: the key file is there or it is not.
    if os.path.isfile(device_key):
        return StepResult("Device key", "pass", device_key)
    return StepResult(
        "Device key",
        "fail",
        device_key,
        "defenseclaw doctor --fix --fix-id doctor.identity.device-key.initialize",
    )


def targeted_readiness(cfg: Config, options: FirstRunOptions) -> list[StepResult]:
    """Run scoped readiness checks for the choices made during first run."""
    from defenseclaw.config import config_path_for_data_dir

    steps: list[StepResult] = []
    cfg_path = str(config_path_for_data_dir(cfg.data_dir))
    steps.append(
        StepResult(
            "Config file",
            "pass" if os.path.isfile(cfg_path) else "fail",
            cfg_path if os.path.isfile(cfg_path) else "missing",
            "defenseclaw init" if not os.path.isfile(cfg_path) else "",
        )
    )
    steps.append(
        StepResult(
            "Audit database",
            "pass" if os.path.isfile(cfg.audit_db) else "fail",
            cfg.audit_db,
            (
                "defenseclaw doctor --fix --fix-id doctor.state.audit-db.initialize"
                if not os.path.isfile(cfg.audit_db)
                else ""
            ),
        )
    )
    steps.append(_device_key_readiness(cfg, options))

    for s in _scanner_availability(cfg):
        if s.status == "warn":
            s.detail += " — scans are unavailable until this binary is installed"
        steps.append(s)

    connector = _normalize_connector(options.connector)
    steps.append(_connector_readiness(cfg, connector))
    if connector != "none":
        steps.append(_agent_installation_readiness(cfg, connector))

    if options.start_gateway:
        pid_file = gateway_pid_path(cfg.data_dir)
        running = _pid_file_running(pid_file)
        steps.append(
            StepResult(
                "Sidecar",
                "pass" if running else "warn",
                # A slow start on a busy machine is not a failure; say what
                # it means and how to check (GAP-0478).
                "running"
                if running
                else "not answering yet (it may still be starting on a busy machine); "
                "protection is not active until it does",
                "check it in a minute with defenseclaw-gateway status" if not running else "",
            )
        )
        runtime_step = _connector_runtime_readiness(cfg, connector) if running else None
        if runtime_step is not None:
            steps.append(runtime_step)

    llm = cfg.resolve_llm("guardrail")
    if cfg.guardrail.enabled and llm.is_local_provider():
        if llm.base_url:
            steps.append(_tcpish_url_probe("Local LLM", llm.base_url, timeout=3.0))
        else:
            steps.append(StepResult("Local LLM", "warn", "local provider set without base_url"))
    elif cfg.guardrail.enabled and (llm.model or options.llm_api_key or llm.api_key):
        key_step = _doctor_check("_check_llm_api_key", cfg, "LLM API key")
        if key_step.status == "fail":
            # The key is supplied afterwards; a missing or rejected key must not
            # roll back the config and connectors this run just wrote.
            env_name = llm.api_key_env or cfg.guardrail.api_key_env or "DEFENSECLAW_LLM_KEY"
            key_step = StepResult(
                "LLM API key",
                "warn",
                f"{key_step.detail}; the LLM judge stays inactive {_until_key_ok(key_step.detail)}",
                f"defenseclaw keys set {env_name}",
            )
        steps.append(key_step)
    else:
        steps.append(StepResult("LLM API", "skip", "not configured"))

    if cfg.guardrail.enabled and cfg.guardrail.scanner_mode in ("remote", "both"):
        aid_step = _doctor_check("_check_cisco_ai_defense", cfg, "Cisco AI Defense")
        if aid_step.status == "fail":
            # Like the LLM key (GAP-1057): a missing or rejected Cisco key is
            # set afterwards and must not roll back this run's config (GAP-2590).
            env_name = cfg.cisco_ai_defense.api_key_env or "CISCO_AI_DEFENSE_API_KEY"
            aid_step = StepResult(
                "Cisco AI Defense",
                "warn",
                f"{aid_step.detail}; remote scanning stays inactive {_until_key_ok(aid_step.detail)}",
                f"defenseclaw keys set {env_name}",
            )
        steps.append(aid_step)
    else:
        steps.append(StepResult("Cisco AI Defense", "skip", "scanner_mode is local"))

    gateway_binary = path_gateway()
    if gateway_binary is None:
        steps.append(
            StepResult(
                "Gateway binary",
                "warn",
                "defenseclaw-gateway not found next to this defenseclaw or on PATH",
                "make gateway-install",
            )
        )
    elif _gateway_override_missing(gateway_binary):
        steps.append(
            StepResult(
                "Gateway binary",
                "warn",
                f"set by DEFENSECLAW_GATEWAY_BIN, not found: {gateway_binary}",
                "unset DEFENSECLAW_GATEWAY_BIN, or point it at defenseclaw-gateway",
            )
        )
    else:
        steps.append(StepResult("Gateway binary", "pass", f"found at {gateway_binary}"))

    return steps


def _gateway_override_missing(gateway_binary: str) -> bool:
    """True when ``gateway_binary`` came from DEFENSECLAW_GATEWAY_BIN and is not a file."""
    override = os.environ.get("DEFENSECLAW_GATEWAY_BIN", "").strip()
    return bool(override) and gateway_binary == override and not os.path.isfile(override)


def _normalize_connector(raw: str | None) -> str:
    from defenseclaw import connector_paths

    value = (raw or "").strip().lower()
    if value in {"claude", "claude-code", "claude_code"}:
        value = "claudecode"
    if value == "none":
        return "none"
    if value == "":
        return "none"
    try:
        return connector_paths.normalize(value)
    except Exception:
        return value


def _normalize_profile(raw: str, connector: str) -> str:
    value = (raw or "").strip().lower()
    if value == "telemetry":
        return "observe"
    if value in {"observe", "action"}:
        return value
    return "observe"


def _first_run_connector_roster(options: FirstRunOptions, connector: str) -> tuple[str, ...]:
    """Return the complete ordered connector roster carried by first-run."""

    raw_connectors: list[str] = []
    if options.connector_settings is not None:
        raw_connectors.extend(
            str(item.get("connector", "")) for item in options.connector_settings if isinstance(item, dict)
        )
    if not raw_connectors:
        raw_connectors.append(connector)
    normalized = [_normalize_connector(raw) for raw in raw_connectors if raw]
    primary = _normalize_connector(connector)
    if primary and primary not in normalized:
        normalized.insert(0, primary)
    return tuple(dict.fromkeys(normalized))


def _preflight_first_run_agent_selections(
    data_dir: str,
    options: FirstRunOptions,
    connector: str,
    setup_snapshot,
    *,
    selected_connectors: tuple[str, ...] | None = None,
) -> tuple[object | None, str]:
    """Record one complete protected roster before first-run state mutation."""

    host_os = platform_support.host_os()
    if host_os != "windows":
        return None, ""

    from defenseclaw.agent_selection import (
        record_setup_agent_selections,
        setup_agent_selection_connectors,
    )

    selected = (
        selected_connectors
        if selected_connectors is not None
        else setup_agent_selection_connectors(_first_run_connector_roster(options, connector))
    )
    if not selected:
        return None, ""
    try:
        selections, selection_errors = record_setup_agent_selections(data_dir, selected)
    except OSError as exc:
        return None, f"could not protect explicit agent executable selection: {exc}"
    for name in selected:
        if name not in selections and name not in selection_errors:
            selection_errors[name] = "selection was not recorded"
    if selection_errors:
        details = "; ".join(f"{name}: {detail}" for name, detail in sorted(selection_errors.items()))
        return (
            None,
            f"cannot configure native hooks without a freshly verified selected agent executable ({details})",
        )
    from defenseclaw.commands.cmd_setup import _validate_setup_agent_selection_receipt

    try:
        verified = _validate_setup_agent_selection_receipt(
            data_dir,
            selected,
            selections,
            prior_generation=setup_snapshot.agent_selection_generation,
        )
    except OSError as exc:
        return None, f"could not bind selected agent executables to the protected receipt: {exc}"
    return verified, ""


def _first_run_legacy_hook_refusal(connectors: tuple[str, ...], rerun: str) -> str:
    """Say which DefenseClaw Setup 0.8.x install has hooks in the roster's agent settings, or "".

    until the 0.8 bridge retires: only a Windows per-user Setup 0.8.x install
    leaves hooks of its own in an agent's settings.
    """
    from contextlib import suppress

    from defenseclaw.commands import legacy_setup_install

    install = legacy_setup_install.find(sys.platform)
    if install is None:
        return ""
    files: list[str] = []
    for name in connectors:
        if name and name != "none":
            with suppress(Exception):
                files.extend(connector_config_files(name))
    files = legacy_setup_install.hook_entries(install, list(dict.fromkeys(files)))
    return legacy_setup_install.hook_refusal(install, files, rerun) if files else ""


def _first_run_setup_refusal(connector: str, data_dir, rerun: str = "defenseclaw init") -> str:
    """Say why setup refuses *connector* in observe and action mode, or "".

    Setup refuses an installed agent version with no hook contract in both
    modes, and a gateway started with that connector alone refuses it too
    (GAP-0554). First run must not write such a connector in either mode, so
    it is left out instead of downgraded to observe. A version that is only
    unverified (not probed, or outside a trusted prefix) still gets observe.
    *rerun* is the command the refusal names for after the upgrade.

    The probe publishes the version it read to the discovery cache, as setup's
    own version check does (cowork-1-0-8 GAP-0033). The default connector is
    picked from a scan that ran before config.yaml named it, so that scan did
    not run the agent's CLI and cached it unversioned. In observe nothing else
    probes it, so the gateway started on that cache with an unversioned hook
    contract and the first doctor warned that the version was not observed,
    until `agent discover --refresh`.
    """
    from defenseclaw import envvars
    from defenseclaw.agent_selection import codex_setup_version_problem
    from defenseclaw.commands.cmd_setup import (
        _CONNECTOR_META,
        _connector_contract_upgrade_guidance,
        _no_hook_contract_detail,
        _version_scan_persists,
    )
    from defenseclaw.connector_contracts import STATUS_UNKNOWN, resolve_connector_contract

    key = _normalize_connector(connector)
    if key == "none" or envvars.lookup("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") == "1":
        return ""
    if key == "opencode" and platform_support.host_os() == "windows":
        # The exact SST selection gates native-Windows OpenCode.
        return ""
    try:
        discovery = agent_discovery.discover_with_probes(
            [key], use_cache=False, refresh=True, data_dir=data_dir, persist_cache=_version_scan_persists(key)
        )
    except Exception:  # noqa: BLE001 - setup continues in observe without discovery too
        return ""
    signal = discovery.agents.get(key)
    if signal is None or not signal.installed:
        return ""
    raw_version = signal.version or ""
    label = _CONNECTOR_META.get(key, {}).get("label", key)
    if key == "codex" and (problem := codex_setup_version_problem(raw_version)):
        return f"{problem}. Then run: {rerun}."
    compatibility = resolve_connector_contract(key, raw_version)
    if compatibility.status != STATUS_UNKNOWN:
        return ""
    return (
        _no_hook_contract_detail(label, raw_version.rstrip(".") or "(not probed)", compatibility)
        + " Setup refuses it in observe and action mode, and a gateway started with it alone refuses it. "
        + _connector_contract_upgrade_guidance(key, label, compatibility.normalized_version, rerun)
    )


def _first_run_action_mode_warning(
    connector: str,
    data_dir: str,
) -> dict | None:
    """Return structured action-to-observe remediation for first-run flows.

    Called only for a connector :func:`_first_run_setup_refusal` accepted, so
    observe is a mode setup and the gateway run."""
    from defenseclaw.commands.cmd_setup import _check_connector_version_supported_for_setup

    if _check_connector_version_supported_for_setup(
        connector,
        mode="action",
        emit=False,
        data_dir=data_dir,
        _allow_prompt=False,
    ):
        return None

    return _action_downgrade_record(connector, _downgrade_discovery(connector, data_dir))


def _downgrade_discovery(connector: str, data_dir: str | os.PathLike[str] | None, fallback=None):
    """The scan an action downgrade is explained from: the one that probes *connector*.

    A plain refresh probes only the connectors already enrolled, and a
    connector being set up for the first time is not, so it was reported as
    "not being set up" with the real probe failure lost (GAP-1077). Inside a
    guided init this reuses the scan the version gate just made.
    """
    from defenseclaw.commands.cmd_setup import _version_scan_persists

    key = _normalize_connector(connector)
    try:
        return agent_discovery.discover_with_probes(
            [key],
            use_cache=False,
            refresh=True,
            data_dir=data_dir,
            persist_cache=_version_scan_persists(key),
        )
    except Exception:  # noqa: BLE001 - the downgrade is reported with the generic reason
        return fallback


def _action_downgrade_record(connector: str, discovery=None) -> dict:
    """Structured report for an action request that had to fall back to observe."""
    key = _normalize_connector(connector)
    record = {
        "connector": key,
        "requested_mode": "action",
        "actual_mode": "observe",
        "status": "needs_attention",
        "reason": "connector version could not be verified against a known hook contract",
        "next_command": f"defenseclaw setup {key} --mode action",
    }
    signal = getattr(discovery, "agents", {}).get(key) if discovery is not None else None
    if key == "hermes" and not getattr(signal, "binary_path", "") and not _hermes_installed():
        # Its version cannot be checked before it is installed, and setup
        # alone cannot fix that, so name the install first (GAP-2383).
        record["reason"] = "Hermes is not installed, so its version cannot be checked yet"
        record["next_command"] = f"{HERMES_INSTALL_HINT}, then run: defenseclaw setup hermes --mode action"
        return record
    if signal is not None and not getattr(signal, "installed", True) and not getattr(signal, "binary_path", ""):
        # The agent is absent, not its contract unknown (GAP-2339): say so, and
        # put the install ahead of the setup rerun.
        from defenseclaw.commands.cmd_setup import _CONNECTOR_META

        label = _CONNECTOR_META.get(key, {}).get("label", key)
        record["reason"] = f"{label} is not installed, so its version cannot be checked yet"
        record["not_installed"] = True
        record["next_command"] = f"install {label}, then run: defenseclaw setup {key} --mode action"
        return record
    if (
        signal is not None
        and getattr(signal, "error", "") == agent_discovery.UNTRUSTED_PREFIX_ERROR
        and getattr(signal, "binary_path", "")
    ):
        resolved_bin = os.path.realpath(signal.binary_path)
        parent = os.path.dirname(resolved_bin)
        record.update(
            {
                "reason": "binary path outside trusted prefixes; version was not probed",
                "binary_path": resolved_bin,
                "trusted_path": parent,
                "next_command": f"defenseclaw setup trusted-paths add {parent}",
            }
        )
    elif signal is not None and getattr(signal, "error", ""):
        record["reason"] = f"connector version could not be verified: {signal.error}"
    elif signal is not None and getattr(signal, "version", ""):
        from defenseclaw.connector_contracts import resolve_connector_contract

        why = resolve_connector_contract(key, signal.version).reason
        record["reason"] = (
            f"installed version {signal.version} is not covered by a known hook contract ({why})"
        )
        record["installed_version"] = signal.version
    return record


def _connector_mode_warning_steps(warnings: list[dict]) -> list[StepResult]:
    if not warnings:
        return []
    from defenseclaw.commands.cmd_setup import _CONNECTOR_META

    steps: list[StepResult] = []
    for warning in warnings:
        connector = warning.get("connector", "")
        label = _CONNECTOR_META.get(connector, {}).get("label", connector or "Connector")
        detail = (
            f"requested action, configured observe: {warning.get('reason', 'connector version could not be verified')}"
        )
        steps.append(
            StepResult(
                f"{label} mode",
                # A connector that stays in observe is protected but not
                # blocking; it must not fail init/quickstart (and `make all`).
                "warn",
                detail,
                warning.get("next_command", ""),
            )
        )
    return steps


def _normalize_scanner_mode(raw: str) -> str:
    value = (raw or "").strip().lower()
    return value if value in {"local", "remote", "both"} else "local"


def _apply_first_run_choices(
    cfg: Config,
    options: FirstRunOptions,
    connector: str,
    profile: str,
    scanner_mode: str,
    *,
    keep_modes: bool = False,
) -> None:
    # Keep a pinned workspace only when every connector in the new first-run
    # roster was already pinned. Adding a peer starts at global scope as before.
    # The existing-roster check also requires a workspace pin.
    keep_workspace = bool(cfg.claw.workspace_dir) and set(_first_run_connector_roster(options, connector)) <= set(
        cfg.active_connectors()
    )
    cfg.claw.mode = connector
    if not keep_workspace:
        cfg.claw.workspace_dir = ""
    cfg.guardrail.connector = connector
    # A first-run walkthrough that asks for connector selection should not
    # inherit stale peers from a previous multi-connector config. Preserve the
    # selected connector's existing override when present, and let
    # cmd_init._activate_additional_connectors rebuild any selected extras.
    existing_connectors = getattr(cfg.guardrail, "connectors", None) or {}
    if existing_connectors:
        from defenseclaw.config import PerConnectorGuardrailConfig

        selected_override = None
        wanted = _normalize_connector(connector)
        for key, pc in existing_connectors.items():
            if _normalize_connector(str(key)) == wanted:
                selected_override = pc
                break
        cfg.guardrail.connectors = {connector: selected_override or PerConnectorGuardrailConfig()}
    else:
        cfg.guardrail.connectors = {}
    cfg.guardrail.scanner_mode = scanner_mode
    profile_mode = "action" if profile == "action" else "observe"
    if not keep_modes:
        # A scoped action used to become the global mode on a quickstart
        # re-run, and clearing the scope then left it in action (GAP-0115).
        cfg.guardrail.mode = profile_mode
    cfg.guardrail.enabled = True
    if options.with_judge:
        cfg.guardrail.judge.enabled = True
        cfg.guardrail.judge.hook_connectors = (
            list(options.judge_hook_connectors) if options.judge_hook_connectors is not None else ["*"]
        )
        if not cfg.guardrail.detection_strategy or cfg.guardrail.detection_strategy == "regex_only":
            cfg.guardrail.detection_strategy = "regex_judge"
        completion_strategy = (getattr(cfg.guardrail, "detection_strategy_completion", "") or "").strip().lower()
        if completion_strategy in ("", "regex_only"):
            cfg.guardrail.detection_strategy_completion = "regex_judge"
    else:
        cfg.guardrail.judge.enabled = False
    cfg.guardrail.detection_strategy = cfg.guardrail.detection_strategy or "regex_judge"
    _apply_first_run_connector_override(cfg, connector, None if keep_modes else profile_mode)

    # Honor an explicit operator choice supplied via flag/prompt.
    # Empty string means "leave whatever was loaded alone": "closed"
    # from default_config() on a new install, or "open" seeded by
    # _migrate_0_4_0 on an old one. Anything other than the literal "closed"
    # sentinel is silently downgraded to "open" because failing-open
    # on a typo is strictly safer than failing-closed and bricking
    # the agent. Mirrors normalizeHookFailMode in
    # internal/gateway/connector/subprocess.go and
    # _normalize_hook_fail_mode in cli/defenseclaw/config.py.
    desired = (options.hook_fail_mode or "").strip().lower()
    if desired:
        cfg.guardrail.hook_fail_mode = "closed" if desired == "closed" else "open"
        selected = _first_run_selected_connector_override(cfg, connector)
        if selected is not None and (selected.hook_fail_mode or "").strip():
            selected.hook_fail_mode = cfg.guardrail.hook_fail_mode

    # Human-In-the-Loop (HITL). ``None`` is the no-op sentinel so
    # init/quickstart reruns don't clobber an operator who already
    # enabled approvals via ``defenseclaw setup guardrail``.
    if options.human_approval is not None:
        cfg.guardrail.hilt.enabled = bool(options.human_approval)

    # Severity floor: empty string preserves; valid value normalizes
    # to uppercase; anything else falls back to ``"HIGH"``. Mirrors
    # _apply_guardrail_extra_options in cmd_setup.py so the init
    # path and the setup path can never disagree on which
    # severities trigger an approval prompt.
    severity = (options.hilt_min_severity or "").strip().upper()
    if severity:
        cfg.guardrail.hilt.min_severity = severity if severity in HILT_MIN_SEVERITIES else "HIGH"

    # Defensive: if we just enabled HITL but the existing
    # min_severity is empty (default_config seeds "HIGH" but
    # round-tripped configs from older versions may have lost
    # it), backfill the canonical "HIGH" floor. Critical for
    # making sure the prompt actually fires for *something* —
    # an empty floor would let every finding skip the prompt.
    if cfg.guardrail.hilt.enabled and not cfg.guardrail.hilt.min_severity:
        cfg.guardrail.hilt.min_severity = "HIGH"

    selected_pc = _first_run_selected_connector_override(cfg, connector)
    if options.human_approval is not None and selected_pc is not None:
        from defenseclaw.config import HILTConfig

        min_severity = cfg.guardrail.hilt.min_severity or "HIGH"
        if not severity and selected_pc.hilt is not None and selected_pc.hilt.min_severity:
            min_severity = selected_pc.hilt.min_severity
        selected_pc.hilt = HILTConfig(
            enabled=bool(options.human_approval),
            min_severity=min_severity,
        )
    elif severity and selected_pc is not None and selected_pc.hilt is not None:
        selected_pc.hilt.min_severity = cfg.guardrail.hilt.min_severity
    pin_cursor_posture(cfg.guardrail, connector)
    _apply_first_run_llm_choices(cfg, options)


def _apply_first_run_llm_choices(cfg: Config, options: FirstRunOptions) -> None:
    """Save the unified LLM and Cisco AI Defense flags, with or without a connector."""
    if options.llm_provider:
        cfg.llm.provider = options.llm_provider.strip()
    if options.llm_model:
        model = options.llm_model.strip()
        if options.llm_provider and "/" not in model:
            model = f"{options.llm_provider.strip()}/{model}"
        cfg.llm.model = model
    if options.llm_api_key_env:
        cfg.llm.api_key_env = options.llm_api_key_env.strip()
    if options.llm_base_url:
        cfg.llm.base_url = options.llm_base_url.strip()
    if options.llm_provider_typed:
        from defenseclaw.commands.cmd_setup import _apply_llm_provider_typed_flags

        _apply_llm_provider_typed_flags(cfg.llm, **options.llm_provider_typed)

    if options.cisco_endpoint:
        cfg.cisco_ai_defense.endpoint = options.cisco_endpoint.strip()
    if options.cisco_api_key_env:
        cfg.cisco_ai_defense.api_key_env = options.cisco_api_key_env.strip()


def pin_cursor_posture(gc, primary: str = "") -> None:
    """Turn off approvals for Cursor without inventing a saved fail mode.

    Cursor has no native approval prompt. Its outage mode follows the policy
    tier unless the user explicitly chose a fail mode.
    """
    from defenseclaw.config import HILTConfig

    connectors = getattr(gc, "connectors", None) or {}
    key = next((k for k in connectors if _normalize_connector(str(k)) == "cursor"), "")
    if not key and _normalize_connector(primary or gc.connector or "") != "cursor":
        return
    hilt = gc.effective_hilt("cursor")
    if key:
        pc = connectors[key]
        if hilt.enabled:
            pc.hilt = HILTConfig(enabled=False, min_severity=hilt.min_severity or "HIGH")
    else:
        gc.hilt.enabled = False


def _apply_first_run_connector_override(cfg: Config, connector: str, mode: str | None) -> None:
    """Keep an existing multi-connector map aligned with first-run choices.

    ``mode`` None keeps the connector's own mode setting as it is.
    """
    gc = cfg.guardrail
    if not getattr(gc, "connectors", None):
        return

    from defenseclaw.config import PerConnectorGuardrailConfig

    key = connector
    pc = gc.connectors.get(key)
    if pc is None:
        wanted = _normalize_connector(connector)
        for existing_key, existing_pc in gc.connectors.items():
            if _normalize_connector(existing_key) == wanted:
                key = existing_key
                pc = existing_pc
                break
    if pc is None:
        pc = PerConnectorGuardrailConfig()
    if mode is not None:
        pc.mode = "action" if mode == "action" else "observe"
    if pc.enabled is False:
        pc.enabled = True
    gc.connectors[key] = pc


def _first_run_selected_connector_override(
    cfg: Config,
    connector: str,
) -> PerConnectorGuardrailConfig | None:
    gc = cfg.guardrail
    connectors = getattr(gc, "connectors", None)
    if not connectors:
        return None
    pc = connectors.get(connector)
    if pc is not None:
        return pc
    wanted = _normalize_connector(connector)
    for existing_key, existing_pc in connectors.items():
        if _normalize_connector(existing_key) == wanted:
            return existing_pc
    return None


def _persist_first_run_secrets(cfg: Config, options: FirstRunOptions, steps: list[StepResult]) -> None:
    from defenseclaw.commands.cmd_setup import _save_secret_to_dotenv

    secrets = [
        ("LLM API key", options.llm_api_key_env, options.llm_api_key),
        ("Cisco AI Defense key", options.cisco_api_key_env, options.cisco_api_key),
    ]
    for label, env_name, value in secrets:
        env_name = (env_name or "").strip()
        value = value or ""
        if not value:
            continue
        if not _valid_env_name(env_name):
            steps.append(StepResult(label, "fail", f"invalid env var name: {env_name!r}"))
            continue
        try:
            _save_secret_to_dotenv(env_name, value, cfg.data_dir)
            steps.append(StepResult(label, "pass", f"saved to .env as {env_name}"))
        except Exception as exc:
            steps.append(StepResult(label, "fail", str(exc), f"defenseclaw keys set {env_name}"))


def _valid_env_name(value: str) -> bool:
    if not value:
        return False
    if not (value[0].isalpha() or value[0] == "_"):
        return False
    return all(ch.isalnum() or ch == "_" for ch in value)


def _scanner_availability(cfg: Config) -> list[StepResult]:
    scanners = [
        ("Skill scanner", SKILL_SCANNER_BINARY, "defenseclaw setup skill-scanner"),
        ("MCP scanner", MCP_SCANNER_BINARY, "defenseclaw setup mcp-scanner"),
    ]
    out: list[StepResult] = []
    for label, binary, next_command in scanners:
        # This install's own scanner first: a DefenseClaw Setup 0.8.x folder listed
        # first on PATH must not be reported as this release's scanner (GAP-0100).
        path = resolve_scanner_binary(binary)
        if path:
            out.append(StepResult(label, "pass", path))
        else:
            out.append(StepResult(label, "warn", f"{binary!r} not on PATH", next_command))
    return out


def _quiet_guardrail_setup(app, connector: str, *, verbose: bool) -> StepResult:
    from defenseclaw.commands.cmd_setup import execute_guardrail_setup

    # OpenClaw needs no openclaw.json yet: the gateway registers its plugin
    # there (creating the file) when it starts, as for every connector. This
    # step used to skip with a warning that Readiness then contradicted (GAP-1523).
    buf = io.StringIO()
    sink = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(buf)
    port_note = ""
    if connector == "openclaw":
        # GAP-1778: first-run saved config.yaml before bootstrap_env ran, so
        # its new-config port sync never applied and the sidecar dialed
        # 18789 while OpenClaw listened where openclaw.json says. Adopt the
        # port the same way `setup openclaw` does (GAP-1524).
        from defenseclaw.commands.cmd_setup import _adopt_openclaw_gateway_port

        port_before = app.cfg.gateway.port
        with contextlib.redirect_stdout(io.StringIO()):
            _adopt_openclaw_gateway_port(app)
        if app.cfg.gateway.port != port_before:
            port_note = f", OpenClaw gateway port {app.cfg.gateway.port} from openclaw.json"
    if "openclaw" in {connector, *(app.cfg.active_connectors() if hasattr(app.cfg, "active_connectors") else [])}:
        # The OpenClaw preflight runs before quickstart saves, as in setup
        # openclaw and init (rel-1-0-10 GAP-0075, REVIEW-5 N1).
        from defenseclaw.commands.cmd_setup import _agent_settings_refusal

        if refusal := _agent_settings_refusal(
            app.cfg, "openclaw", workspace_dir="", will_restart=True,
            changed="Quickstart saved no guardrail settings", rerun="command",
        ):
            return StepResult("Guardrail", "fail", refusal, "defenseclaw setup openclaw")
    try:
        with sink:
            ok, warnings = execute_guardrail_setup(
                app,
                save_config=True,
                workspace_dir=app.cfg.claw.workspace_dir or None,
            )
    except Exception as exc:
        detail = str(exc)
        if not verbose and buf.getvalue().strip():
            detail += " | " + buf.getvalue().strip().splitlines()[-1]
        return StepResult("Guardrail", "fail", detail, "defenseclaw setup guardrail")
    if ok and not warnings:
        mode = (
            app.cfg.guardrail.effective_mode(connector)
            if hasattr(app.cfg.guardrail, "effective_mode")
            else app.cfg.guardrail.mode
        )
        fail_mode = (
            app.cfg.guardrail.effective_hook_fail_mode(connector)
            if hasattr(app.cfg.guardrail, "effective_hook_fail_mode")
            else app.cfg.guardrail.hook_fail_mode
        )
        return StepResult(
            "Guardrail", "pass", f"{connector}, mode={mode}, fail mode={fail_mode}{port_note}"
        )
    if ok:
        return StepResult("Guardrail", "warn", "; ".join(warnings), "defenseclaw doctor")
    return StepResult("Guardrail", "fail", "setup returned false", "defenseclaw setup guardrail")


def _running_connector_from_state_file(data_dir: str) -> str | None:
    """Return the connector name the running sidecar booted with, or None.

    The sidecar persists its active connector to
    ``<data_dir>/active_connector.json`` after a successful
    ``Connector.Setup`` (see ``internal/gateway/connector/
    connector_state.go::SaveActiveConnector``). Reading that file is
    the cheapest way to learn what the live gateway is actually
    serving without going over HTTP — useful when the gateway is
    healthy but configured to a stale connector because ``init``
    short-circuited on ``Sidecar already running`` instead of
    bouncing it.

    Returns:
        Lowercased, whitespace-trimmed connector name, OR ``None``
        when the file is absent / unreadable / malformed. ``None``
        is the "I don't know" sentinel — callers must treat it as
        "no drift detectable" rather than "drift detected", because
        an older sidecar binary that pre-dates connector_state.go
        won't have written this file at all and we'd rather risk a
        skipped restart than a spurious one that disrupts in-flight
        sessions.
    """
    path = os.path.join(data_dir, "active_connector.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, OSError, ValueError):
        return None
    name = data.get("name") if isinstance(data, dict) else None
    if not isinstance(name, str):
        return None
    name = name.strip().lower()
    return name or None


def _connector_runtime_readiness(cfg: Config, connector: str) -> StepResult | None:
    """Read back whether the running gateway guards *connector* (GAP-1589).

    Setup and "Sidecar already running" only prove the config was written and
    some gateway is up. The gateway can still have refused the connector, or
    its hook files can have drifted, which ``status`` shows as DEGRADED and
    ``doctor`` as a failed hook row. Use the same checks here so first run
    does not report the agent as guarded when it is not.
    """

    if connector in ("", "none"):
        return None
    from defenseclaw.commands.cmd_setup import _CONNECTOR_META
    from defenseclaw.hook_integrity import (
        agent_hook_switch_problems,
        hook_registration_problems,
        hook_runtime_problems,
        repair_command,
        unguarded_tool_call_hooks,
    )

    label = _CONNECTOR_META.get(connector, {}).get("label", connector)
    roster = _running_connectors_from_state_file(cfg.data_dir)
    if roster is not None and connector not in roster:
        return StepResult(
            "Connector runtime",
            "warn",
            f"the running gateway has not loaded {label}, so it is not guarded yet",
            "defenseclaw-gateway restart",
        )
    try:
        problems = hook_runtime_problems(cfg, connector) or hook_registration_problems(cfg, connector)
    except Exception:  # noqa: BLE001 - the doctor hook rows report unreadable state.
        return None
    if not problems:
        return None
    # A hook command the shell cannot run guards nothing (GAP-0382), and an
    # agent setting that turns its hooks off, a hook file another account
    # can change, or a hook entry edited so tool calls run unchecked is not
    # repaired by a gateway restart (rel-1-0-4 GAP-0580, GAP-0600).
    blocking = (
        getattr(problems[0], "blocking", False)
        or problems[0].startswith("hook command ")
        or "another account can change" in problems[0]
        or problems[0] in agent_hook_switch_problems(cfg, connector)
        or problems[0] in unguarded_tool_call_hooks(cfg, connector)
    )
    return StepResult(
        "Connector runtime",
        "fail" if blocking else "warn",
        f"{label} is not guarded: {problems[0]}",
        repair_command(connector, problems[0]),
    )


def _running_connectors_from_state_file(data_dir: str) -> list[str] | None:
    """Return the sorted connector roster the running sidecar booted with.

    Reads ``names`` from ``active_connector.json`` (the v2+ roster), falling
    back to the legacy single ``name``. ``None`` keeps the I-don't-know rule of
    :func:`_running_connector_from_state_file`.
    """
    path = os.path.join(data_dir, "active_connector.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    names = data.get("names")
    if isinstance(names, list) and names:
        roster = sorted({n.strip().lower() for n in names if isinstance(n, str) and n.strip()})
        return roster or None
    single = _running_connector_from_state_file(data_dir)
    return [single] if single else None


# `defenseclaw-gateway start|restart` waits for READY itself (600 s on
# Windows; elsewhere 60 s, extended by setup progress up to 180 s) and only
# then starts the watchdog, so wait past that: killing it earlier left the
# gateway without its watchdog (GAP-1346, GAP-1556, GAP-1850). Before that
# wait it applies a pending one-time audit upgrade, which took minutes on a
# 2 GB 0.x audit.db (GAP-1909).
_GATEWAY_AUDIT_UPGRADE_ALLOWANCE = 600
_GATEWAY_START_TIMEOUT = (660 if os.name == "nt" else 210) + _GATEWAY_AUDIT_UPGRADE_ALLOWANCE

# Progress banners the gateway prints before it fails, e.g.
# "[audit] applying migration 1: initial schema: ...".
_GATEWAY_PROGRESS_LINE = re.compile(r"^\[[\w.-]+\] applying migration \d+")


def gateway_failure_detail(result: subprocess.CompletedProcess, default: str) -> str:
    """The output line that explains a failed gateway start or restart.

    On a fresh home the gateway prints audit migration banners first, so
    the first line hid the real cause (GAP-2341). Use the last ``Error:``
    line, else the first line that is not a migration banner.
    """
    text = "\n".join(part for part in (result.stderr, result.stdout) if part)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    errors = [line for line in lines if line.startswith("Error:")]
    if errors:
        return errors[-1]
    useful = [line for line in lines if not _GATEWAY_PROGRESS_LINE.match(line)]
    return useful[0] if useful else default


def _running_gateway_has_no_connector(cfg: Config) -> bool:
    """True when this account's running gateway says it booted with no connector.

    That boot path writes no ``active_connector.json`` and reports
    ``no connector configured`` on /health (sidecar.go
    ``waitForConnectorSetup``). Any other answer, or none, keeps the
    I-don't-know rule of :func:`_running_connector_from_state_file`.
    """
    try:
        from defenseclaw.gateway import OrchestratorClient, foreign_loopback_listener, gateway_api_client_host

        port = int(getattr(cfg.gateway, "api_port", 0) or 0)
        if not port:
            return False
        host = gateway_api_client_host(cfg)
        # /health takes no token: another account's gateway must not answer.
        if foreign_loopback_listener(host, port):
            return False
        client = OrchestratorClient(host=host, port=port, timeout=3)
        try:
            health = client.health()
        finally:
            client.close()
    except Exception:  # noqa: BLE001 - no answer keeps the no-restart rule.
        return False
    guardrail = health.get("guardrail") if isinstance(health, dict) else None
    return isinstance(guardrail, dict) and guardrail.get("last_error") == "no connector configured"


def _start_gateway_structured(cfg: Config) -> StepResult:
    """Start (or restart) the defenseclaw-gateway sidecar to match
    the on-disk config, returning a structured StepResult.

    Three regimes:

    1. **Not running** → spawn ``defenseclaw-gateway start``.
    2. **Running, configured connector matches the live one** →
       no-op, return ``"already running"``. The cheapest path and
       what most reruns of ``defenseclaw init`` end up doing.
    3. **Running, configured connector differs from the live one** →
       call ``defenseclaw-gateway restart``. This is the path the
       fail-mode/connector-switch UX bug used to short-circuit:
       operators who flipped ``cfg.claw.mode`` from ``codex`` to
       ``openclaw`` via ``init`` would see ``✓ Sidecar already
       running`` and ``defenseclaw status`` would keep reporting
       Codex because the sidecar reads its connector at boot only.

    Drift detection deliberately uses
    ``active_connector.json`` instead of ``/health`` — the file is
    written atomically by the sidecar after a successful
    ``Connector.Setup`` and works even when the gateway is up but
    not yet listening, or when network namespaces / firewalls block
    loopback HTTP. When the file is missing (older sidecar binary,
    fresh post-uninstall reinstall) we conservatively keep the
    legacy "already running" behavior — see
    :func:`_running_connector_from_state_file` for the I-don't-know
    sentinel rule.
    """
    gw = path_gateway(honor_override=False)
    if not gw:
        return StepResult(
            "Sidecar",
            "warn",
            "defenseclaw-gateway not found next to this defenseclaw or on PATH",
            "make gateway-install",
        )
    pid_file = gateway_pid_path(cfg.data_dir)
    if _pid_file_running(pid_file):
        # Compare what the live sidecar booted with against what
        # the just-saved config says it *should* be running. Drift
        # implies init/quickstart/migration changed the connector
        # while the gateway was up — restart so the new config
        # takes effect now instead of "next time the operator
        # bounces the daemon themselves".
        # Compare the whole roster: re-running init to add a connector keeps
        # the same primary, and the gateway only loads (and writes hooks for)
        # the connectors it booted with (GAP-1270).
        desired = cfg.active_connector()
        desired_roster = sorted(
            {str(c).strip().lower() for c in cfg.active_connectors() if str(c).strip()} or {desired}
        )
        roster = _running_connectors_from_state_file(cfg.data_dir)
        running = None
        if roster is None and cfg.active_connectors() and _running_gateway_has_no_connector(cfg):
            # No state file because the gateway booted with no connector
            # (init chose none): it loads one only when it restarts, so
            # "already running" left the agent unguarded (GAP-2342).
            running = "no connector"
            roster = []
        elif roster is not None and roster != desired_roster:
            running = roster[0] if len(roster) == 1 else f"{len(roster)} connectors"
            if len(desired_roster) > 1:
                desired = f"{len(desired_roster)} connectors"
        if running is not None:
            try:
                result = subprocess.run(
                    [gw, "restart"],
                    capture_output=True,
                    text=True,
                    timeout=_GATEWAY_START_TIMEOUT,
                )
            except subprocess.TimeoutExpired:
                return StepResult(
                    "Sidecar",
                    "warn",
                    f"connector drift detected ({running} → {desired}) but restart timed out",
                    "defenseclaw-gateway restart",
                )
            except OSError as exc:
                return StepResult(
                    "Sidecar",
                    "warn",
                    f"connector drift detected ({running} → {desired}): {exc}",
                    "defenseclaw-gateway restart",
                )
            if result.returncode == 0:
                active = cfg.active_connectors()
                detail = (
                    f"restarted (was {running}, now {desired})"
                    if len(active) <= 1
                    else f"restarted to load the {len(active)} selected connectors"
                )
                # GAP-1938: name the connectors this restart stops guarding.
                dropped = sorted(set(roster or ()) - set(desired_roster))
                if dropped and len(active) > 1:
                    detail += f"; no longer guarding {', '.join(dropped)}"
                return StepResult("Sidecar", "pass", detail)
            return StepResult(
                "Sidecar",
                "warn",
                f"connector drift detected ({running} → {desired}) but restart failed: "
                f"{gateway_failure_detail(result, 'restart failed')}",
                "defenseclaw-gateway restart",
            )
        return StepResult("Sidecar", "pass", "already running")
    try:
        result = subprocess.run([gw, "start"], capture_output=True, text=True, timeout=_GATEWAY_START_TIMEOUT)
    except subprocess.TimeoutExpired:
        # GAP-1382: a slow first start (Windows) comes up after init stops waiting.
        if _pid_file_running(pid_file):
            return StepResult(
                "Sidecar",
                "warn",
                f"still starting after {_GATEWAY_START_TIMEOUT} s; check it with defenseclaw-gateway status",
                "defenseclaw-gateway status",
            )
        return StepResult(
            "Sidecar",
            "warn",
            f"did not start within {_GATEWAY_START_TIMEOUT} s",
            "defenseclaw-gateway start",
        )
    except OSError as exc:
        return StepResult("Sidecar", "warn", str(exc), "defenseclaw-gateway status")
    if result.returncode == 0:
        return StepResult("Sidecar", "pass", "started")
    first = gateway_failure_detail(result, "start failed")
    # A port held by another account names its own fix; lead with it.
    port_fix = re.search(r"with: (defenseclaw setup gateway --api-port \d+)", first)
    return StepResult("Sidecar", "warn", first, port_fix.group(1) if port_fix else "defenseclaw-gateway status")


def _pid_file_running(pid_file: str) -> bool:
    """Return True only when pid_file points at a live process whose
    identity looks like the DefenseClaw gateway.

    Liveness is delegated to :func:`defenseclaw.process_liveness.pid_alive`
    so the probe is correct cross-platform. A bare ``os.kill(pid, 0)`` is
    wrong on Windows — signal 0 is routed to a console-control event rather
    than an existence probe, so a running gateway reads as stopped and
    ``init``/``--restart`` decisions break.

    On top of liveness we verify process identity. The legacy implementation
    accepted any PID that passed the liveness probe, so a local process that
    planted or staled gateway.pid could make ``quickstart``/``init`` skip
    starting the sidecar — generated hooks then forwarded uninspected traffic
    because the default fail mode for the inspect hook is "open" until the
    gateway is up. We additionally require the PID's process image to match a
    known gateway binary name. POSIX uses ``/proc`` or ``ps``; Windows uses
    ``QueryFullProcessImageNameW`` through the shared fail-closed identity
    verifier.
    """
    from defenseclaw.process_liveness import pid_alive, read_pid_file

    pid = read_pid_file(pid_file)
    if pid is None or pid <= 1:
        return False
    if not pid_alive(pid):
        return False
    return _pid_looks_like_gateway(pid)


def _pid_looks_like_gateway(pid: int) -> bool:
    """Verify that /proc/<pid>/cmdline (Linux) or `ps -o command=`
    (macOS) advertises the DefenseClaw gateway binary name *exactly*.

    Delegates to the shared, fail-closed identity check in
    ``process_liveness`` so the setup, bootstrap and init paths all agree
    on what "is the gateway" means. Avarice F-0101: the previous check
    accepted any argv0 basename starting with the generic ``defenseclaw``
    prefix, so a planted process named e.g. ``defenseclaw-not-gateway``
    was treated as the live gateway. We now require an exact match against
    the known gateway binary names.
    """
    from defenseclaw.process_liveness import process_is_gateway

    return process_is_gateway(pid)


def _file_mentions_defenseclaw(path: str) -> bool:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return "defenseclaw" in fh.read(1 << 20).lower()
    except OSError:
        return False


# Where to get Hermes when it is missing (GAP-2383).
HERMES_INSTALL_HINT = "install Hermes (https://github.com/NousResearch/hermes-agent)"


def _hermes_installed() -> bool:
    spec = agent_discovery._SPECS["hermes"]
    if agent_discovery._binary_path_for_agent("hermes", spec):
        return True
    # The upstream installer links ~/.local/bin/hermes, which may not be on PATH yet.
    return os.path.isfile(os.path.expanduser("~/.local/bin/hermes"))


def _agent_installation_readiness(cfg: Config, connector: str) -> StepResult:
    """A hook file DefenseClaw created does not prove the agent is installed."""
    try:
        discovery = agent_discovery.discover_agents(
            use_cache=False, refresh=True, data_dir=cfg.data_dir, persist_cache=False
        )
        signal = discovery.agents.get(connector)
    except Exception as exc:
        return StepResult(
            "Agent installation", "warn",
            f"could not verify {connector} installation: {exc}",
            "defenseclaw agent discover --refresh",
        )
    if signal is not None and signal.installed:
        return StepResult("Agent installation", "pass", f"{connector} is installed")
    return StepResult(
        "Agent installation", "warn",
        f"{connector} agent is not installed; generated hook files alone do not make it ready",
        f"install {connector}, then run defenseclaw setup {connector}",
    )


def _kept_connectors_note(cfg: Config) -> str:
    """What a run that names no connector says about the ones already set up.

    A rerun of init to check health left the connector alone but printed that
    none was requested, as if none protected the agent (GAP-2357)."""
    try:
        active = [name for name in cfg.active_connectors() if name and name != "none"]
    except Exception:  # noqa: BLE001 - the note is optional
        return ""
    if not active:
        return ""
    return f"; the configured connector {', '.join(active)} is left as it is"


def _connector_readiness(cfg: Config, connector: str) -> StepResult:
    if connector == "none":
        return StepResult("Connector", "skip", "no connector requested" + _kept_connectors_note(cfg))
    if connector == "openclaw":
        if not shutil.which("openclaw"):
            # The gateway writes openclaw.json even without OpenClaw (GAP-1523).
            return StepResult(
                "Connector",
                "warn",
                "OpenClaw is not installed (openclaw is not on PATH)",
                "defenseclaw setup openclaw",
            )
        path = os.path.expanduser(cfg.claw.config_file)
        if os.path.isfile(path):
            return StepResult("Connector", "pass", f"OpenClaw config found: {cfg.claw.config_file}")
        return StepResult(
            "Connector",
            "warn",
            f"OpenClaw config missing: {cfg.claw.config_file}",
            "defenseclaw setup openclaw",
        )
    if connector == "codex":
        path = connector_config_files("codex")[0]
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "Codex config found")
        return StepResult("Connector", "warn", "Codex config not found yet", "defenseclaw setup codex")
    if connector == "claudecode":
        path = connector_config_files("claudecode")[0]
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "Claude Code settings found")
        return StepResult("Connector", "warn", "Claude Code settings not found yet", "defenseclaw setup claude-code")
    if connector == "zeptoclaw":
        path = os.path.expanduser("~/.zeptoclaw/config.json")
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "ZeptoClaw config found")
        return StepResult("Connector", "warn", "ZeptoClaw config not found yet", "defenseclaw setup zeptoclaw")
    if connector == "hermes":
        if not _hermes_installed():
            # Setup writes Hermes' config.yaml hooks even before Hermes is
            # installed, so the file alone is not readiness (GAP-2354).
            return StepResult(
                "Connector",
                "warn",
                "Hermes is not installed (hermes is not on PATH)",
                f"{HERMES_INSTALL_HINT}, then run: defenseclaw setup hermes",
            )
        path = hermes_config_path()
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "Hermes config found")
        return StepResult("Connector", "warn", "Hermes config not found yet", "defenseclaw setup hermes")
    if connector == "cursor":
        path = connector_hook_config_paths("cursor")[0]
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "Cursor hooks found")
        return StepResult("Connector", "warn", "Cursor hooks not found yet", "defenseclaw setup cursor")
    if connector == "devin":
        workspace = cfg.connector_workspace_dir()
        path = connector_hook_config_paths("devin", workspace)[0]
        if workspace:
            if os.path.isfile(path):
                return StepResult("Connector", "pass", "Devin project hooks found")
        elif _file_mentions_defenseclaw(path):
            # Devin reads user-global hooks from its config.json; only a pinned
            # workspace moves them to <workspace>/.devin/hooks.v1.json.
            return StepResult("Connector", "pass", "Devin hooks found")
        return StepResult("Connector", "warn", "Devin hooks not found yet", "defenseclaw setup devin")
    if connector == "copilot":
        path = connector_hook_config_paths("copilot", cfg.connector_workspace_dir())[0]
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "Copilot hooks found")
        return StepResult("Connector", "warn", "Copilot hooks not found yet", "defenseclaw setup copilot")
    if connector == "antigravity":
        # DefenseClaw owns only the documented global hook file, under the
        # effective Antigravity config home. Workspace .agents/hooks.json is a
        # host customization surface but is not a setup-complete signal here.
        canonical = connector_hook_config_paths("antigravity")[0]
        if os.path.isfile(canonical):
            return StepResult("Connector", "pass", "Antigravity hooks found")
        return StepResult(
            "Connector",
            "warn",
            "Antigravity hooks not found yet",
            "defenseclaw setup antigravity",
        )
    if connector == "opencode":
        # opencode is governed by a bridge plugin DefenseClaw writes into
        # opencode's auto-load plugin directory (no hooks.json to patch).
        # Resolve through the shared path contract so OPENCODE_CONFIG_DIR
        # registrations are reported just like Setup, Doctor, and inventory.
        path = connector_config_files("opencode")[0]
        if os.path.isfile(path):
            return StepResult("Connector", "pass", "OpenCode bridge plugin found")
        if unsafe := opencode_unsafe_plugin_paths([path]):
            # The gateway will not install its plugin there and does not
            # start; `setup opencode` would fail the same way.
            advice = opencode_custody_text(unsafe)
            return StepResult(
                "Connector",
                "warn",
                f"{advice.named} {advice.why}, so the gateway does not install the OpenCode plugin there; "
                f"{advice.action}, then run `defenseclaw-gateway restart`",
                advice.remedy,
            )
        return StepResult(
            "Connector",
            "warn",
            "OpenCode bridge plugin not found yet",
            "defenseclaw setup opencode",
        )
    if connector == "amp":
        # Amp's DefenseClaw plugin is global even when a workspace is set.
        # Do not select it by position from ``connector_config_files``:
        # that list includes optional workspace files and managed settings,
        # so its indices are intentionally not a stable artifact contract.
        path = amp_policy_plugin_path()
        try:
            plugin_text = Path(path).read_text(encoding="utf-8")
            configured = "DefenseClaw" in plugin_text and "/api/v1/amp/hook" in plugin_text
        except (OSError, UnicodeError):
            configured = False
        if configured:
            return StepResult("Connector", "pass", f"Amp system policy plugin found at {path}")
        return StepResult(
            "Connector",
            "warn",
            f"Amp system policy plugin not found at {path}",
            "defenseclaw setup amp",
        )
    if connector == "kiro":
        # Kiro merges hooks from every scope; setup writes the global
        # ~/.kiro/hooks/defenseclaw.json and, with claw.workspace_dir, the
        # project's .kiro/hooks/defenseclaw.json. Either one is enough here.
        candidates = connector_hook_config_paths("kiro", cfg.connector_workspace_dir())
        for path in candidates:
            if os.path.isfile(path):
                return StepResult("Connector", "pass", f"Kiro hooks found at {path}")
        return StepResult("Connector", "warn", "Kiro hooks not found yet", "defenseclaw setup kiro")
    return StepResult("Connector", "warn", f"unknown connector {connector!r}")


def _doctor_check(fn_name: str, cfg: Config, label: str) -> StepResult:
    from defenseclaw.commands import cmd_doctor

    result = cmd_doctor._DoctorResult()
    previous = cmd_doctor._json_mode
    cmd_doctor._json_mode = True
    try:
        getattr(cmd_doctor, fn_name)(cfg, result)
    except Exception as exc:
        return StepResult(label, "warn", str(exc), "defenseclaw doctor")
    finally:
        cmd_doctor._json_mode = previous
    if result.failed:
        status = "fail"
    elif result.warned:
        status = "warn"
    elif result.passed:
        status = "pass"
    else:
        status = "skip"
    detail = ""
    for check in result.checks:
        if check.get("label") == label or not detail:
            detail = check.get("detail", "")
            if check.get("label") == label:
                break
    return StepResult(label, status, detail, "defenseclaw doctor" if status in {"fail", "warn"} else "")


def _tcpish_url_probe(label: str, raw_url: str, *, timeout: float) -> StepResult:
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(raw_url if "://" in raw_url else "http://" + raw_url)
    host = parsed.hostname
    port = parsed.port
    if not host:
        return StepResult(label, "warn", f"invalid URL: {raw_url}")
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return StepResult(label, "pass", f"{host}:{port} reachable")
    except OSError as exc:
        return StepResult(label, "warn", f"{host}:{port} unreachable: {exc}", "defenseclaw doctor")


def _rollup_status(setup: list[StepResult], readiness: list[StepResult]) -> str:
    all_steps = setup + readiness
    if any(s.status == "fail" for s in all_steps):
        return "needs_attention"
    if any(s.status == "warn" for s in all_steps):
        return "partial"
    return "ready"


_PLAIN_SETUP_HINT = re.compile(r"defenseclaw setup [a-z][a-z-]*")


def _defer_hooks_to_gateway_start(setup: list[StepResult], readiness: list[StepResult]) -> None:
    """Point missing connector hooks at the gateway when it did not start.

    The sidecar writes every connector's hooks, plugin or policy when it
    starts, so with the start failed they are missing for that reason alone
    and ``defenseclaw setup <connector>`` would hit the same wall. Rows whose
    hint asks for more than the plain setup command (a workspace, a mode
    fix) keep it.
    """
    failed = any(step.name == "Sidecar" and step.status in ("warn", "fail") for step in setup)
    # GAP-1491: a gateway not started on purpose (--no-start-gateway, or "no"
    # at the prompt) leaves them pending, not broken.
    skipped = any(step.name == "Sidecar" and step.status == "skip" for step in setup)
    if not (failed or skipped):
        return
    for step in readiness:
        if (
            step.name == "Connector"
            and step.status == "warn"
            and _PLAIN_SETUP_HINT.fullmatch(step.next_command or "")
        ):
            step.detail += " — written when the gateway starts"
            step.next_command = "defenseclaw-gateway start"
            if skipped and not failed:
                step.status = "skip"


def _next_commands(
    setup: list[StepResult],
    readiness: list[StepResult],
    cfg: Config,
    profile: str,
) -> list[str]:
    commands: list[str] = []
    seen: set[str] = set()
    for step in setup + readiness:
        if step.next_command and step.next_command not in seen:
            commands.append(step.next_command)
            seen.add(step.next_command)
    # "setup hermes --mode action" already covers a plain "setup hermes"
    # (GAP-1372); the plain one prompts with observe as the default.
    commands = [cmd for cmd in commands if not any(other.startswith(cmd + " --mode ") for other in commands)]
    seen = set(commands)
    if "defenseclaw doctor" not in seen:
        commands.append("defenseclaw doctor")
    if getattr(cfg, "data_dir", "") and "defenseclaw keys list" not in seen:
        commands.append("defenseclaw keys list")
    return commands


# ---------------------------------------------------------------------------
# Step helpers
# ---------------------------------------------------------------------------


def _seed_rego(cfg: Config, report: BootstrapReport) -> None:
    """The shipped Rego modules, as init writes them (rego_policies.seed_rego)."""
    from defenseclaw.enforce.asset_lists import is_secure_client
    from defenseclaw.rego_policies import seed_rego

    result = seed_rego(cfg.policy_dir, os.path.join(cfg.data_dir, "backups"), refresh_stock=not is_secure_client(cfg))
    report.errors.extend(f"seed rego {error}" for error in result.errors)


def _seed_guardrail_profiles(policy_dir: str, report: BootstrapReport) -> None:
    from defenseclaw.paths import bundled_guardrail_profiles_dir

    bundled = bundled_guardrail_profiles_dir()
    if bundled is None or not policy_dir:
        return

    dest_root = os.path.join(policy_dir, "guardrail")
    try:
        os.makedirs(dest_root, exist_ok=True)
    except OSError as exc:
        report.errors.append(f"mkdir {dest_root}: {exc}")
        return

    for profile in bundled.iterdir():
        if not profile.is_dir() or profile.name.startswith("."):
            continue
        dst = os.path.join(dest_root, profile.name)
        if os.path.isdir(dst):
            report.guardrail_profiles_preserved.append(profile.name)
            continue
        try:
            long_paths.copytree(profile, dst)
            report.guardrail_profiles_seeded.append(profile.name)
        except OSError as exc:
            report.errors.append(f"seed guardrail profile {profile.name}: {exc}")


def _seed_splunk_bridge(data_dir: str, report: BootstrapReport) -> None:
    from defenseclaw.paths import bundled_splunk_bridge_dir

    bundled = bundled_splunk_bridge_dir()
    if not bundled or not bundled.is_dir() or not data_dir:
        return

    dest = os.path.join(data_dir, "splunk-bridge")
    if os.path.isdir(dest):
        report.splunk_bridge_dest = dest
        report.splunk_bridge_preserved = True
        return

    # The bridge is optional: it runs from the packaged files when this copy is
    # missing, so a copy that cannot be made is a warning, not a failed init.
    try:
        long_paths.copytree(bundled, dest)
    except OSError as exc:
        report.warnings.append(f"splunk-bridge was not copied to {dest} ({exc}); defenseclaw init tries again")
        return

    bridge_bin = os.path.join(dest, "bin", "splunk-claw-bridge")
    if os.path.isfile(bridge_bin):
        try:
            os.chmod(bridge_bin, 0o755)
        except OSError:
            pass
    from defenseclaw.bundle_refresh import ensure_splunk_bridge_container_access

    report.warnings.extend(f"splunk-bridge: {e}" for e in ensure_splunk_bridge_container_access(dest))
    report.splunk_bridge_dest = dest


def _apply_gateway_defaults(
    cfg: Config,
    is_new_config: bool,
    logger: Logger | None = None,
    report: BootstrapReport | None = None,
) -> bool:
    """Sync gateway host/port/token from ``openclaw.json`` and dotenv.

    Returns True when a gateway token was detected (either from
    OpenClaw's config or from ``~/.defenseclaw/.env``). Mirrors the
    production logic in ``cmd_init._setup_gateway_defaults`` without
    the UI chatter.

    Token policy (R-TOK):

    * A token copied out of ``openclaw.json`` is saved as
      ``OPENCLAW_GATEWAY_TOKEN``: the credential the gateway presents to
      the OpenClaw WebSocket, never the DefenseClaw master. A separate
      ``DEFENSECLAW_GATEWAY_TOKEN`` is generated then when ``.env`` has none
      or it still equals the OpenClaw token.
    * ``token_env`` is the canonical ``DEFENSECLAW_GATEWAY_TOKEN`` (what the
      Go gateway mints on first boot).

    A running gateway keeps the token it loaded until it restarts, so
    *logger* sends this run's audit events with that one (GAP-0490).

    A SecretRef token DefenseClaw cannot read is skipped and its notice goes
    on *report* (issue #1404).
    """
    from defenseclaw.commands.cmd_init import (
        _ensure_device_key,
        _resolve_gateway_for_connector,
    )
    from defenseclaw.commands.cmd_setup import _ensure_master_gateway_token, _save_secret_to_dotenv
    from defenseclaw.logger import keep_running_gateway_token

    # SU-03/ND-2: this used to read openclaw.json unconditionally and pin
    # OPENCLAW_GATEWAY_TOKEN whenever a token was reachable — with NO connector
    # gate at all — leaking a proxy secret (and OpenClaw's gateway endpoint)
    # onto hook-only installs that never touch the proxy. Route through the
    # shared _resolve_gateway_for_connector, which resolves the OpenClaw gateway
    # (host/port/token) only when openclaw is a genuinely active connector and
    # returns loopback defaults with no token otherwise.
    gw = _resolve_gateway_for_connector(cfg)
    if is_new_config:
        cfg.gateway.host = gw["host"]
        cfg.gateway.port = gw["port"]

    token = gw.get("token", "")
    if report is not None:
        report.openclaw_token_notice = str(gw.get("token_notice", "") or "")
        report.gateway_token_cleanup = str(gw.get("token_cleanup", "") or "")
    if token:
        # The token a running gateway loaded (see cmd_init._setup_gateway_defaults).
        previous = os.environ.get("DEFENSECLAW_GATEWAY_TOKEN", "").strip() or cfg.gateway.resolved_token()
        _save_secret_to_dotenv("OPENCLAW_GATEWAY_TOKEN", token, cfg.data_dir)
        if _ensure_master_gateway_token(cfg.data_dir, openclaw_token=token):
            keep_running_gateway_token(logger, cfg.data_dir, previous, cfg.gateway.resolved_token())
    cfg.gateway.token_env = "DEFENSECLAW_GATEWAY_TOKEN"
    token_configured = bool(cfg.gateway.resolved_token())

    if not cfg.gateway.device_key_file:
        cfg.gateway.device_key_file = os.path.join(cfg.data_dir, "device.key")
    _ensure_device_key(cfg.gateway.device_key_file, data_dir=cfg.data_dir)

    return token_configured
