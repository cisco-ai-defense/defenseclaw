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

"""defenseclaw emergency-stop — engage, release or inspect Emergency Stop.

The commands are implemented by the Go ``defenseclaw-gateway emergency-stop``
tree (internal/cli/emergency_stop.go), which owns every state change: the
store lock, the anti-replay floors, the outage latch and the gateway reload.
This module declares the same verbs and flags as Click commands, so ``--help``
and usage errors work without the gateway, and each command runs
``defenseclaw-gateway emergency-stop <verb>`` with the flags the user gave.
Flags left at their default are not forwarded, so the Go defaults apply.

Unlike ``sandbox``, Emergency Stop runs on Linux, macOS and Windows. On Linux
and macOS this process is replaced by the gateway; Windows has no exec, so the
gateway runs as a child and its exit code is this command's.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from typing import Any, NoReturn

import click
from click.core import ParameterSource

# Tests replace these to capture the argv instead of running the gateway.
_execv = os.execv
_run = subprocess.run

# The Go mode ladder (internal/emergencystop/directive.go), weakest first.
MODES = ("deny", "halt", "contain", "terminate")


def run_gateway(argv: Sequence[str]) -> NoReturn:
    """Run ``defenseclaw-gateway <argv>`` and exit with its status."""
    from defenseclaw.file_permissions import UnsafePathError
    from defenseclaw.gateway import GATEWAY_NOT_FOUND_MESSAGE, resolve_trusted_gateway_binary

    try:
        binary = resolve_trusted_gateway_binary()
    except UnsafePathError as exc:
        raise click.ClickException(str(exc)) from exc
    if not binary:
        raise click.ClickException(GATEWAY_NOT_FOUND_MESSAGE)
    # Usage errors then name 'defenseclaw emergency-stop ...', the command the
    # user typed, instead of 'defenseclaw-gateway emergency-stop ...'.
    os.environ["DEFENSECLAW_DELEGATED_FROM"] = "defenseclaw"
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    try:
        if os.name == "nt":
            # Windows has no exec: os.execv starts a new process and exits
            # this one, so a script would lose the gateway's exit code.
            raise SystemExit(_run([binary, *argv], check=False).returncode)
        _execv(binary, [binary, *argv])
    except OSError as exc:
        raise click.ClickException(f"could not start {binary}: {exc.strerror or exc}") from exc
    raise SystemExit(0)  # only reached when a test replaces _execv


def gateway_args(ctx: click.Context) -> list[str]:
    """The flags the user gave, in the order the command declares them.

    Every value goes as ``--name=value``, so a value that starts with ``-``
    (a reason, say) is never read as a flag. A repeated flag stays repeated.
    A flag left at its default is not passed, so the Go default applies.
    """
    out: list[str] = []
    for param in ctx.command.params:
        if not isinstance(param, click.Option) or param.name is None:
            continue
        if ctx.get_parameter_source(param.name) is not ParameterSource.COMMANDLINE:
            continue
        flag = param.opts[0]
        value = ctx.params[param.name]
        if param.is_flag:
            if value:
                out.append(flag)
        elif param.multiple:
            out.extend(f"{flag}={item}" for item in value)
        elif value is not None:
            out.append(f"{flag}={value}")
    return out


def _forward(ctx: click.Context, verb: str) -> NoReturn:
    run_gateway(("emergency-stop", verb, *gateway_args(ctx)))


def _json_option(func: Callable[..., Any]) -> Callable[..., Any]:
    return click.option("--json", "as_json", is_flag=True, help="print the result as JSON")(func)


def _issuer_option(func: Callable[..., Any]) -> Callable[..., Any]:
    return click.option("--issuer", metavar="ISSUER", help="directive issuer identifier (default: local-admin)")(func)


def _reason_option(verb: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    return click.option("--reason", metavar="TEXT", help=f"audit reason for {verb} emergency stop")


@click.group("emergency-stop", short_help="Engage, release or inspect Emergency Stop.")
def emergency_stop() -> None:
    """Engage, release or inspect Emergency Stop.

    Emergency Stop blocks AI agent activity at once. It applies on top of the
    guardrail rules, and a config reload or policy change does not clear it.
    It is not 'defenseclaw guardrail disable', which turns inspection off.

    \b
    Modes, each including the ones before it:
      deny       block tool calls, model requests and ACP requests
      halt       also end turns, refuse ACP sessions and suspend sandboxes
      contain    also stop sandboxes and freeze matching agent processes
      terminate  also gracefully stop then terminate matching agent processes

    \b
    Examples:
      defenseclaw emergency-stop engage --reason "pause every agent"
      defenseclaw emergency-stop engage --connector codex --ttl 2h
      defenseclaw emergency-stop status --verbose
      defenseclaw emergency-stop release --all

    Every command runs 'defenseclaw-gateway emergency-stop' with the same
    options. On a managed computer an administrator runs
    'defenseclaw-gateway enterprise emergency-stop' as root or from an
    elevated prompt.
    """


@emergency_stop.command("engage", short_help="Engage an Emergency Stop directive.")
@click.option(
    "--mode",
    type=click.Choice(MODES, case_sensitive=False),
    help="enforcement mode: deny, halt, contain or terminate (default: deny)",
)
@click.option("--connector", multiple=True, metavar="NAME", help="limit to connector name(s) (repeatable)")
@click.option("--user", multiple=True, metavar="NAME", help="limit to OS username(s) (repeatable)")
@click.option("--uid", multiple=True, metavar="UID", help="limit to POSIX UID(s) (repeatable)")
@click.option("--sid", multiple=True, metavar="SID", help="limit to Windows SID(s) (repeatable)")
@click.option("--ttl", metavar="DURATION", help="auto-expiry duration (e.g. 30m, 2h); default: until released")
@_reason_option("engaging")
@click.option("--id", "directive_id", metavar="ID", help="explicit directive ID (auto-generated if omitted)")
@_issuer_option
@click.option("--stop-sandboxes", is_flag=True, help="also stop running matching sandboxes immediately")
@_json_option
@click.pass_context
def engage(ctx: click.Context, **_params: Any) -> NoReturn:
    """Engage an Emergency Stop directive.

    With no --connector, --user, --uid or --sid the stop covers every agent
    on this computer. Different scope flags combine with AND; the values of
    one flag combine with OR.
    """
    _forward(ctx, "engage")


@emergency_stop.command("release", short_help="Release one or all active Emergency Stop directives.")
@click.option("--id", "directive_ids", multiple=True, metavar="ID", help="directive ID(s) to release (repeatable)")
@click.option("--all", "release_all", is_flag=True, help="release all active emergency-stop directives")
@click.option(
    "--reset-store",
    is_flag=True,
    help="quarantine corrupt state/latch while preserving anti-replay floors (requires --all)",
)
@_reason_option("releasing")
@_issuer_option
@_json_option
@click.pass_context
def release(ctx: click.Context, **_params: Any) -> NoReturn:
    """Release one or all active Emergency Stop directives.

    Pass --id for each directive to release, or --all. A corrupt or untrusted
    store holds a fail-closed stop until 'release --all --reset-store'
    quarantines it.
    """
    _forward(ctx, "release")


@emergency_stop.command("status", short_help="Show current Emergency Stop status.")
@click.option("--verbose", is_flag=True, help="include active directives, latch entries and issuer sequence floors")
@_json_option
@click.pass_context
def status(ctx: click.Context, **_params: Any) -> NoReturn:
    """Show current Emergency Stop status.

    When the gateway cannot be reached, it reads the state on disk and marks
    the view degraded.
    """
    _forward(ctx, "status")


@emergency_stop.command("list", short_help="List active Emergency Stop directives.")
@_json_option
@click.pass_context
def list_cmd(ctx: click.Context, **_params: Any) -> NoReturn:
    """List active Emergency Stop directives."""
    _forward(ctx, "list")


@emergency_stop.command("events", short_help="Show recent Emergency Stop audit events.")
@click.option("--limit", type=click.INT, metavar="N", help="maximum number of events to return (1-500, default 50)")
@_json_option
@click.pass_context
def events(ctx: click.Context, **_params: Any) -> NoReturn:
    """Show recent Emergency Stop audit events."""
    _forward(ctx, "events")


@emergency_stop.command(
    "resync",
    short_help="Advance an issuer's anti-replay sequence floor after a chained sequence gap.",
)
@click.option("--issuer", metavar="ISSUER", help="issuer identifier whose sequence floor to advance (required)")
@click.option(
    "--accept-seq",
    type=click.IntRange(min=0),
    metavar="N",
    help="new anti-replay floor sequence number (cannot lower floor)",
)
@_json_option
@click.pass_context
def resync(ctx: click.Context, **_params: Any) -> NoReturn:
    """Advance an issuer's anti-replay sequence floor after a chained sequence gap.

    A floor is never lowered.
    """
    _forward(ctx, "resync")
