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

"""defenseclaw agent - local agent inventory commands."""

from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import json
import os
import sys
import time
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

import click
import requests

from defenseclaw import legacy_connector
from defenseclaw.config import (
    FULL_RUNTIME_PLANES,
    USER_RUNTIME_PLANES,
    AIRuntimeConfig,
    enable_all_runtime_planes,
    enable_user_runtime_planes,
    gateway_pid_path,
    runtime_planes_for_enable,
)
from defenseclaw.connector_contracts import normalize_connector
from defenseclaw.context import AppContext, pass_ctx
from defenseclaw.gateway import OrchestratorClient, SandboxAPIError
from defenseclaw.inventory import agent_discovery, ai_signatures
from defenseclaw.inventory.claude_desktop import ClaudeDesktopInfo


def _mapping_block(value: Any) -> Mapping[str, Any]:
    """Return JSON object-like values and safely discard malformed blocks."""
    return value if isinstance(value, Mapping) else {}


class _AgentGroup(click.Group):
    """Keep new identity and IDE commands off the Secure Client command tree."""

    def _secure_client(self, ctx: click.Context) -> bool:
        from defenseclaw.commands.cmd_status import _enterprise_profile

        app = ctx.find_object(AppContext)
        cfg = app.cfg if app is not None else None
        if cfg is None:
            # Help is rendered before the root callback loads configuration.
            from defenseclaw.config import load

            try:
                cfg = load()
            except (OSError, ValueError, RuntimeError):
                return False
        return _enterprise_profile(cfg) == "secure_client"

    def list_commands(self, ctx: click.Context) -> list[str]:
        names = super().list_commands(ctx)
        return ([name for name in names if name not in {"ide-plugins", "identities"}]
                if self._secure_client(ctx) else names)

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        if cmd_name in {"ide-plugins", "identities"} and self._secure_client(ctx):
            return None
        return super().get_command(ctx, cmd_name)


@click.group(cls=_AgentGroup)
def agent() -> None:
    """Inspect locally installed agent surfaces."""


def _emit_untrusted_prefix_hint(disc: agent_discovery.AgentDiscovery) -> None:
    """Point operators at the generic remediation when a connector binary
    was skipped for living outside a trusted install prefix.

    Without this, the only signal is the per-row "binary path is not in a
    trusted install prefix" error — accurate but not actionable. The hint
    is connector-agnostic and recommends the same ``trusted-paths`` command
    the setup gate now points at, so discovery and setup stay consistent.
    """
    from defenseclaw import ux

    dirs: list[str] = []
    seen: set[str] = set()
    for sig in disc.agents.values():
        if sig.error == agent_discovery.UNTRUSTED_PREFIX_ERROR and sig.binary_path:
            parent = os.path.dirname(os.path.realpath(sig.binary_path))
            if parent and parent not in seen:
                seen.add(parent)
                dirs.append(parent)
    if not dirs:
        return
    n = len(dirs)
    click.echo()
    ux.warn(
        f"{n} director{'y' if n == 1 else 'ies'} hold connector binaries outside a "
        "trusted install prefix; they were skipped during version discovery."
    )
    for d in dirs:
        ux.subhead(f"  Trust it with: defenseclaw setup trusted-paths add {d}")
    ux.subhead(
        "  Only trust directories you control — a trusted directory lets "
        "DefenseClaw execute any binary placed there during discovery."
    )


@agent.command("discover")
@click.option("--refresh", is_flag=True, help="Refresh cached discovery before rendering.")
@click.option("--no-cache", is_flag=True, help="Bypass the discovery cache for this run.")
@click.option("--json", "as_json", is_flag=True, help="Output discovery as JSON.")
@click.option(
    "--emit-otel/--no-emit-otel",
    default=True,
    show_default=True,
    help="Best-effort emit sanitized discovery telemetry through the sidecar.",
)
@click.option(
    "--require-otel",
    is_flag=True,
    help="Fail when telemetry emission cannot reach the sidecar.",
)
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def discover(
    app: AppContext,
    refresh: bool,
    no_cache: bool,
    as_json: bool,
    emit_otel: bool,
    require_otel: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Run local agent discovery and optionally emit OTel telemetry."""
    # `agent` is in main.SKIP_LOAD_COMMANDS, so the root group never loads
    # config — and thus never hydrates ~/.defenseclaw/.env. Without this, a
    # prefix persisted via `setup trusted-paths add` would be ignored here, so
    # the untrusted-binary hint below would point at a fix this very command
    # then disregards. Hydrate just the .env (cheap; no full config load or
    # validation, keeping `agent` fast) so discovery honours persisted trust.
    from defenseclaw.config import _load_dotenv_into_os, default_data_path  # noqa: PLC0415

    _load_dotenv_into_os(str(default_data_path()))
    started = time.monotonic()
    disc = agent_discovery.discover_agents(use_cache=not no_cache, refresh=refresh)
    _apply_discovery_config_state(app, disc)
    duration_ms = int((time.monotonic() - started) * 1000)

    otel_result = {"attempted": False, "emitted": False, "error": ""}
    if emit_otel:
        report = _sanitized_discovery_report(disc, duration_ms=duration_ms)
        otel_result = _emit_discovery_report(
            app,
            report,
            gateway_host=gateway_host,
            gateway_port=gateway_port,
            gateway_token_env=gateway_token_env,
        )
        if require_otel and not otel_result["emitted"]:
            raise click.ClickException(str(otel_result["error"] or "OTel emission failed"))

    if as_json:
        payload = dataclasses.asdict(disc)
        payload["otel"] = otel_result
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    click.echo(agent_discovery.render_discovery_table(disc).rstrip())
    _emit_untrusted_prefix_hint(disc)
    if emit_otel:
        if otel_result["emitted"]:
            click.echo("  OTel: emitted agent discovery telemetry")
        elif otel_result["error"]:
            click.echo(f"  OTel: not emitted - {otel_result['error']}", err=True)


_AI_USAGE_STATES: tuple[str, ...] = ("new", "changed", "seen", "active", "gone")


def _usage_payload(client: Any, refresh: bool) -> dict[str, Any]:
    """The sidecar's AI usage report, scanned first with ``refresh``.

    The scan answers 503 while AI discovery is off, where the cached view
    says ``enabled: false``: both read the same, so ``--refresh`` gives the
    disabled message and the enable command too (GAP-0150).
    """
    if not refresh:
        return client.ai_usage()
    try:
        return client.scan_ai_usage()
    except requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code == 503:
            return {"enabled": False, "signals": []}
        raise


@agent.command("usage")
@click.option("--refresh", is_flag=True, help="Ask the running sidecar to scan before rendering.")
@click.option("--json", "as_json", is_flag=True, help="Output AI usage visibility as JSON.")
@click.option(
    "--detail",
    "detail",
    is_flag=True,
    help=(
        "Render one row per signal (the full inventory) instead of the grouped "
        "summary. Useful for forensics; expect hundreds of rows on a typical box."
    ),
)
@click.option(
    "--state",
    "states",
    multiple=True,
    type=click.Choice(_AI_USAGE_STATES),
    help=(
        "Filter signals by state. Repeatable; 'active' is a backward-compatible "
        "alias for 'seen'. When omitted, 'gone' is hidden."
    ),
)
@click.option(
    "--category",
    "categories",
    multiple=True,
    help="Filter by signal category (repeatable, case-insensitive exact match).",
)
@click.option(
    "--product",
    "products",
    multiple=True,
    help="Filter by product name (repeatable, case-insensitive substring match).",
)
@click.option(
    "--component",
    "components",
    multiple=True,
    help=(
        "Filter by component/SDK name or discovered local model ID "
        "(repeatable, case-insensitive substring). Falls back to "
        "matching against product when a signal has no component block."
    ),
)
@click.option(
    "--sandbox",
    "sandboxes",
    multiple=True,
    help=(
        "Show only what AI discovery found inside this OpenShell sandbox "
        "(repeatable). Rows found in a sandbox are tagged \"(sandbox NAME)\"."
    ),
)
@click.option(
    "--show-gone",
    is_flag=True,
    help="Include 'gone' signals in the table (suppressed by default to cut noise).",
)
@click.option(
    "--by-detector",
    "by_detector",
    is_flag=True,
    help=(
        "Show one row per (state, category, product, vendor, detector) "
        "instead of the normalized one-row-per-product view. Use this "
        "when triaging WHICH detector saw a product (forensics) — by "
        "default we collapse so e.g. Claude Code doesn't show 7 times "
        "just because it was found by binary, process, mcp, config, "
        "shell-history, and desktop-app detectors."
    ),
)
@click.option(
    "--limit",
    type=int,
    default=0,
    help="Cap rows shown (0 = no cap). Use --json for the unfiltered list.",
)
@click.option(
    "--wide",
    is_flag=True,
    help=(
        "Show every column (model format, version, identity and presence "
        "confidence). The default table keeps the columns that fit."
    ),
)
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def usage(
    app: AppContext,
    refresh: bool,
    as_json: bool,
    detail: bool,
    states: tuple[str, ...],
    categories: tuple[str, ...],
    products: tuple[str, ...],
    components: tuple[str, ...],
    sandboxes: tuple[str, ...],
    show_gone: bool,
    by_detector: bool,
    limit: int,
    wide: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Show continuous AI visibility from the running sidecar.

    By default the rendered table groups signals by
    (state, product, vendor, ecosystem, name) so an SDK / agent /
    CLI shows up exactly ONCE per (state, vendor) -- with the list
    of categories and detectors that found it rolled into two
    columns. Pre-normalization, "Claude Code" routinely showed up
    6-7 times in one operator's report because it was found by the
    binary, process, mcp, config, shell-history, and desktop-app
    detectors all at once -- the operator wanted "where is Claude
    Code", not "by what method was it discovered". Use
    ``--by-detector`` to split rows by detector again (forensics);
    ``--detail`` falls back to the per-signal view; ``--json`` is
    unchanged for tooling.
    """
    if limit < 0:
        raise click.BadParameter("--limit must be >= 0", param_hint="--limit")
    if sandboxes:
        from defenseclaw.platform_support import host_os

        if host_os() == "windows":
            # No sandbox can exist here: say so, as `defenseclaw sandbox`
            # does, instead of an empty table (GAP-0386).
            from defenseclaw import ux
            from defenseclaw.commands.cmd_sandbox import UNSUPPORTED_EXIT_CODE, UNSUPPORTED_PLATFORM_MESSAGE

            ux.echo(f"✗ --sandbox: {UNSUPPORTED_PLATFORM_MESSAGE}", err=True)
            raise SystemExit(UNSUPPORTED_EXIT_CODE)

    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = _usage_payload(client, refresh)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        raise _usage_rejected(exc) from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    if payload.get("enabled") is False and not (payload.get("signals") or []):
        if sandboxes:
            _sandboxes_not_found(client, payload, sandboxes)
        click.echo(
            "AI discovery is disabled, so there is no AI usage to show. "
            "Enable it with: defenseclaw agent discovery enable"
        )
        return

    notes = _sandboxes_not_found(client, payload, sandboxes)
    click.echo(
        _render_ai_usage_table(
            payload,
            detail=detail,
            states=states,
            categories=categories,
            products=products,
            components=components,
            sandboxes=sandboxes,
            show_gone=show_gone,
            by_detector=by_detector,
            limit=limit,
            wide=wide,
        ).rstrip()
    )
    for note in notes:
        click.echo(note)


def _sandboxes_not_found(client: Any, payload: Mapping[str, Any], sandboxes: tuple[str, ...]) -> list[str]:
    """Check each ``--sandbox`` name AI discovery has no signal for (GAP-0386).

    An unknown name was an empty table and exit 0. It is an error now; a
    sandbox that exists but was not scanned yet gets a note on how to scan
    it. A daemon that cannot say leaves the table as it is.
    """
    signals = [sig for sig in payload.get("signals") or [] if isinstance(sig, Mapping)]
    seen = {str(sig.get("sandbox_name") or "").strip().lower() for sig in signals}
    notes: list[str] = []
    for name in dict.fromkeys(s.strip() for s in sandboxes if s.strip()):
        if name.lower() in seen:
            continue
        try:
            client.get_sandbox(name)
        except SandboxAPIError as exc:
            if exc.code == "not_found":
                raise click.ClickException(
                    f"no sandbox {name}: `defenseclaw sandbox list` shows your sandboxes"
                ) from exc
            if exc.code == "disabled":
                raise click.ClickException(
                    f"no sandbox {name}: OpenShell sandboxes are not set up here (`defenseclaw sandbox setup`)"
                ) from exc
            continue
        except requests.RequestException:
            continue
        notes.append(
            f"AI discovery has found nothing in sandbox {name} yet: `defenseclaw sandbox discover {name}` scans it now."
        )
    return notes


_IDE_PLUGIN_ENABLED_LABELS = {
    "enabled": "yes",
    "disabled": "no",
    "client_side_unknown": "client side",
    "unknown": "unknown",
}


# IDE cell suffix for a plugin of a remote install (the TUI mirrors it).
_IDE_REMOTE_LABELS = {"ssh_server": "ssh", "jetbrains_remote_dev": "remote dev"}


def ide_plugin_ide_label(item: Mapping[str, Any]) -> str:
    """IDE cell: the product, plus where it runs for a remote install."""
    product = str(item.get("ide_product") or item.get("ide_family") or "-")
    version = str(item.get("ide_version") or "")
    if version:
        product = f"{product} {version}"
    kind = str(item.get("remote_kind") or "")
    if kind:
        return f"{product} ({_IDE_REMOTE_LABELS.get(kind, 'remote')})"
    return f"{product} (remote)" if item.get("scope") == "remote" else product


def ide_plugin_enabled_label(value: object) -> str:
    """Short Enabled cell for an IDE plugin row (shared with the TUI)."""
    text = str(value or "unknown")
    return _IDE_PLUGIN_ENABLED_LABELS.get(text, text)


def ide_plugin_rows(plugins: list[Any], versions: Mapping[str, str] | None = None) -> list[list[str]]:
    """User | IDE | Plugin | Version | Enabled | AI cells, sorted for reading."""
    rows: list[list[str]] = []
    for item in plugins:
        if not isinstance(item, Mapping):
            continue
        plugin = str(item.get("plugin_id") or "")
        name = str(item.get("display_name") or "")
        if name and name.lower() != plugin.lower():
            plugin = f"{plugin} ({name})" if plugin else name
        rows.append([
            str(item.get("user") or item.get("user_id") or "-"),
            ide_plugin_ide_label({**item, "ide_version": (versions or {}).get(str(item.get("install_id") or ""), "")}),
            plugin or "-",
            str(item.get("version") or "-"),
            ide_plugin_enabled_label(item.get("enabled")),
            "yes" if item.get("is_ai") else "",
        ])
    rows.sort(key=lambda row: (row[0].lower(), row[1], row[2].lower()))
    return rows


@agent.command("ide-plugins")
@click.option("--user", "user", default="", help="Show only this user's plugins (account name or id).")
@click.option("--ide", "ide", default="", help="Show only this IDE product, for example vscode, cursor or pycharm.")
@click.option("--ai-only", "ai_only", is_flag=True, help="Show only AI extensions and plugins.")
@click.option("--json", "as_json", is_flag=True, help="Output the IDE plugin inventory as JSON.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def ide_plugins(
    app: AppContext,
    user: str,
    ide: str,
    ai_only: bool,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """List the extensions and plugins installed in each user's IDEs.

    Covers VS Code and its forks (Cursor, Devin Desktop, Kiro and others,
    including remote SSH servers), JetBrains IDEs, Visual Studio, Zed,
    Eclipse and Vim/Neovim, with each plugin's enabled state and an AI flag.
    The running gateway collects the list during AI discovery.
    """
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = client.ai_usage_ide_plugins_all(
            user=user.strip(),
            ide="devin-desktop" if ide.strip().lower() == legacy_connector.RETIRED_DESKTOP_ID else ide.strip().lower(),
            ai_only=ai_only,
        )
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 404:
            raise click.ClickException(
                "this gateway does not list IDE plugins yet; upgrade it with: defenseclaw upgrade"
            ) from exc
        raise click.ClickException(f"sidecar rejected IDE plugins request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    if payload.get("enabled") is False:
        click.echo(
            "AI discovery is disabled, so there are no IDE plugins to show. "
            "Enable it with: defenseclaw agent discovery enable"
        )
        return
    if str(payload.get("scope") or "") == "off":
        click.echo(
            "The IDE plugin inventory is turned off (ai_discovery.ide_inventory: off). "
            "Turn it on with: defenseclaw config set ai_discovery.ide_inventory all"
        )
        return
    plugins = payload.get("plugins") or []
    versions = {str(inst.get("install_id") or ""): str(inst.get("version") or "")
                for inst in payload.get("installations") or [] if isinstance(inst, Mapping)}
    rows = ide_plugin_rows(plugins if isinstance(plugins, list) else [], versions)
    if not rows:
        filtered = bool(user or ide or ai_only)
        click.echo("No IDE plugins match these filters." if filtered else "No IDE plugins found yet.")
        return
    click.echo(_render_runtime_table(["User", "IDE", "Plugin", "Version", "Enabled", "AI"], rows).rstrip())
    counts = _mapping_block(payload.get("counts"))
    summary = f"{len(rows)} plugin(s)"
    if counts:
        summary += (
            f" shown; {counts.get('total', 0)} in total, {counts.get('ai', 0)} AI, "
            f"{counts.get('disabled', 0)} disabled, {counts.get('users', 0)} user(s)"
        )
    if payload.get("scope") == "ai_only":
        summary += " (the inventory keeps AI plugins only)"
    if payload.get("partial") or any(i.get("partial") for i in payload.get("installations") or []):
        summary += " — partial installation; scan limits were reached"
    click.echo(summary)


# ---------------------------------------------------------------------------
# agent processes / agent components — high-fidelity views over the
# enriched AI inventory the sidecar now collects.
#
# These two siblings of `agent usage` are intentionally narrow:
#   - `processes` answers "what AI processes are alive on this box right
#     now and what are they doing?" — sourced from the
#     `runtime{}` block on every signal that came from the process
#     detector.
#   - `components` answers "what SDKs/frameworks (with version) are
#     installed across the workspaces I scan?" — sourced from the new
#     `GET /api/v1/ai-usage/components` rollup so we don't redo the
#     dedupe logic in the CLI.
# ---------------------------------------------------------------------------


@agent.command("processes")
@click.option("--refresh", is_flag=True, help="Ask the sidecar to scan before rendering.")
@click.option("--json", "as_json", is_flag=True, help="Output the live process list as JSON.")
@click.option(
    "--limit",
    type=int,
    default=0,
    help="Cap rows shown (0 = no cap).",
)
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def processes(
    app: AppContext,
    refresh: bool,
    as_json: bool,
    limit: int,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """List AI processes matched by executable name (PID, user, uptime).

    Only signals whose detector emitted a ``runtime`` block are
    surfaced (i.e. the process detector). Names match exactly or as
    separated name parts. For the broader installed
    surface use ``defenseclaw agent usage`` or
    ``defenseclaw agent components``.
    """
    if limit < 0:
        raise click.BadParameter("--limit must be >= 0", param_hint="--limit")

    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = _usage_payload(client, refresh)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        raise _usage_rejected(exc) from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    raw_signals = payload.get("signals", []) or []
    process_signals = _expand_process_instances([
        s for s in raw_signals
        if s.get("runtime") and str(s.get("state", "")).lower() != "gone"
    ])
    # Most-recently-seen first so an operator hunting a runaway agent
    # sees fresh activity at the top.
    process_signals.sort(
        key=lambda s: str(s.get("last_active_at", "") or s.get("last_seen", "")),
        reverse=True,
    )

    process_error = str(
        ((payload.get("summary") or {}).get("detector_errors") or {}).get("process", "")
    )

    if as_json:
        output: dict[str, Any] = {"processes": process_signals}
        if process_error:
            output["errors"] = [{"detector": "process", "message": process_error}]
        click.echo(json.dumps(output, indent=2, sort_keys=True))
        if process_error:
            raise click.exceptions.Exit(1)
        return

    if process_error:
        raise click.ClickException(f"process snapshot failed: {process_error}")

    if payload.get("enabled") is False and not process_signals:
        # The sidecar answers with an empty list while discovery is off (the
        # default after init); say so instead of "AI processes (0 live)".
        click.echo(_AI_DISCOVERY_OFF_PROCESSES_HINT)
        return

    click.echo(
        _render_ai_processes_table(
            process_signals,
            limit=limit,
            product_last_active=_product_last_active(raw_signals),
        ).rstrip()
    )


_AI_DISCOVERY_OFF_PROCESSES_HINT = (
    "AI discovery is disabled, so no AI processes are observed. "
    "Enable it with: defenseclaw agent discovery enable"
)


_AI_DISCOVERY_DISABLED_HINT = (
    "AI discovery is disabled, so there are no components to show. "
    "Enable it with: defenseclaw agent discovery enable"
)


@agent.group("components", invoke_without_command=True)
@click.option("--refresh", is_flag=True, help="Ask the sidecar to scan before rendering.")
@click.option("--json", "as_json", is_flag=True, help="Output the components rollup as JSON.")
@click.option(
    "--ecosystem",
    "ecosystems",
    multiple=True,
    help="Filter by ecosystem (npm, pypi, go, …). Repeatable, case-insensitive.",
)
@click.option(
    "--name",
    "names",
    multiple=True,
    help="Filter by component name (repeatable, case-insensitive substring).",
)
@click.option(
    "--min-identity",
    "min_identity",
    type=click.FloatRange(0.0, 1.0),
    default=None,
    help=(
        "Filter rows by identity_score (0..1). Useful when triaging "
        "high-confidence components only, e.g. ``--min-identity 0.8``."
    ),
)
@click.option(
    "--min-presence",
    "min_presence",
    type=click.FloatRange(0.0, 1.0),
    default=None,
    help=(
        "Filter rows by presence_score (0..1). Pair with ``--min-identity`` "
        "for the high-id, high-presence subset."
    ),
)
@click.option(
    "--limit",
    type=int,
    default=0,
    help="Cap rows shown (0 = no cap).",
)
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@click.pass_context
@pass_ctx
def components_cmd(
    app: AppContext,
    click_ctx: click.Context,
    refresh: bool,
    as_json: bool,
    ecosystems: tuple[str, ...],
    names: tuple[str, ...],
    min_identity: float | None,
    min_presence: float | None,
    limit: int,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Show the deduped AI components/SDK rollup with versions, install counts, and confidence.

    The running gateway (sidecar) combines what every detector found across
    your workspaces; this command filters and prints it.

    'show NAME' and 'history NAME' drill into one component.
    """
    # Stash the listing options on click_ctx.meta (NOT click_ctx.obj)
    # so children (`components show`, `components history`) can re-use
    # the same gateway plumbing without re-declaring every flag.
    #
    # Why meta and not obj: the rest of the CLI uses
    # ``make_pass_decorator(AppContext, ensure=True)`` (= ``pass_ctx``)
    # which walks up the click context tree looking for an instance of
    # ``AppContext`` in ``ctx.obj``. If we replaced obj with a dict here,
    # any subcommand wrapped with ``@pass_ctx`` would silently get a
    # *fresh* AppContext (because of ``ensure=True``), losing config +
    # logger state. ``ctx.meta`` is reserved for exactly this kind of
    # cross-command piggyback and is invisible to the pass-decorator.
    click_ctx.meta["agent.components.gateway_host"] = gateway_host
    click_ctx.meta["agent.components.gateway_port"] = gateway_port
    click_ctx.meta["agent.components.gateway_token_env"] = gateway_token_env
    click_ctx.meta["agent.components.app"] = app
    if click_ctx.invoked_subcommand is not None:
        # The subcommand owns the network call. ``components show ...``
        # would otherwise pay for one ``ai_usage_components`` round trip
        # plus its own ``ai_usage_component_locations`` for no reason.
        return
    if limit < 0:
        raise click.BadParameter("--limit must be >= 0", param_hint="--limit")

    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        if refresh:
            client.scan_ai_usage()
        payload = client.ai_usage_components()
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 503:
            raise click.ClickException(_AI_DISCOVERY_DISABLED_HINT) from exc
        raise click.ClickException(f"sidecar rejected components request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if payload.get("enabled") is False and not as_json:
        # The sidecar answers with an empty rollup while discovery is off
        # (the default after init); say so instead of an empty table.
        click.echo(_AI_DISCOVERY_DISABLED_HINT)
        return

    rows = _filter_components(
        payload.get("components", []) or [],
        ecosystems=ecosystems,
        names=names,
        min_identity=min_identity,
        min_presence=min_presence,
    )

    if as_json:
        click.echo(json.dumps({"components": rows}, indent=2, sort_keys=True))
        return

    click.echo(_render_ai_components_table(rows, payload=payload, limit=limit).rstrip())


@components_cmd.command("show")
@click.argument("name")
@click.option(
    "--ecosystem",
    "ecosystem",
    default=None,
    help=(
        "Disambiguate when the same component name exists in more "
        "than one ecosystem (npm, pypi, go, …). Optional when the "
        "name is unique across the inventory."
    ),
)
@click.option("--json", "as_json", is_flag=True, help="Output the show payload as JSON.")
@click.pass_context
def components_show(
    click_ctx: click.Context,
    name: str,
    ecosystem: str | None,
    as_json: bool,
) -> None:
    """Print every place one component was detected.

    One row per detection: detector, match quality, workspace, file name,
    and the full path when redaction is off.
    """
    app, host, port, token_env = _components_meta(click_ctx)
    client = _usage_client(
        app,
        gateway_host=host,
        gateway_port=port,
        gateway_token_env=token_env,
    )
    component, error = _resolve_component(client, name=name, ecosystem=ecosystem)
    if error:
        raise click.ClickException(error)
    eco = str(component.get("ecosystem", "")).strip()
    cname = str(component.get("name", "")).strip()
    try:
        loc_payload = client.ai_usage_component_locations(eco, cname)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise click.ClickException(
            f"sidecar rejected locations request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(
            {"component": component, "locations": loc_payload},
            indent=2, sort_keys=True))
        return
    click.echo(_render_component_show(component, loc_payload).rstrip())


@components_cmd.command("history")
@click.argument("name")
@click.option(
    "--ecosystem",
    "ecosystem",
    default=None,
    help="Disambiguate when ``NAME`` exists in multiple ecosystems.",
)
@click.option(
    "--limit",
    type=int,
    default=0,
    help="Cap rows shown (0 = no cap; sidecar caps at 50).",
)
@click.option("--json", "as_json", is_flag=True, help="Output the history payload as JSON.")
@click.pass_context
def components_history(
    click_ctx: click.Context,
    name: str,
    ecosystem: str | None,
    limit: int,
    as_json: bool,
) -> None:
    """Print the confidence trend (last N scans) for one component.

    The values are the confidence scores recorded at each scan.
    """
    if limit < 0:
        raise click.BadParameter("--limit must be >= 0", param_hint="--limit")
    app, host, port, token_env = _components_meta(click_ctx)
    client = _usage_client(
        app,
        gateway_host=host,
        gateway_port=port,
        gateway_token_env=token_env,
    )
    component, error = _resolve_component(client, name=name, ecosystem=ecosystem)
    if error:
        raise click.ClickException(error)
    eco = str(component.get("ecosystem", "")).strip()
    cname = str(component.get("name", "")).strip()
    try:
        hist_payload = client.ai_usage_component_history(eco, cname)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise click.ClickException(
            f"sidecar rejected history request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(
            {"component": component, "history": hist_payload},
            indent=2, sort_keys=True))
        return
    click.echo(_render_component_history(component, hist_payload, limit=limit).rstrip())


# ---------------------------------------------------------------------------
# agent confidence — explain + policy inspection.
#
# `confidence explain NAME` is the operator's debugging tool: it
# fetches the same /components rollup the listing uses and renders
# the per-evidence factor breakdown (the one ConfidenceFactor doc
# comment promises). The policy subcommands call the new
# /confidence/policy endpoints so an operator can show, validate, or
# print-the-default for the YAML the engine actually loaded.
# ---------------------------------------------------------------------------


@agent.group("confidence")
def confidence_group() -> None:
    """Inspect and tune the AI confidence engine."""


@confidence_group.command("explain")
@click.argument("name")
@click.option(
    "--ecosystem",
    "ecosystem",
    default=None,
    help="Disambiguate when ``NAME`` exists in multiple ecosystems.",
)
@click.option("--json", "as_json", is_flag=True, help="Output the explain payload as JSON.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def confidence_explain(
    app: AppContext,
    name: str,
    ecosystem: str | None,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Print the per-evidence confidence breakdown for one component.

    Renders the same identity + presence factor tables the engine
    used to compute the score. Each row shows the detector, evidence
    fingerprint, match quality, likelihood ratio, and the
    percentage-point shift that factor contributed — so an operator
    can audit "why 92% and not 99%" without reading source.
    """
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    component, error = _resolve_component(client, name=name, ecosystem=ecosystem)
    if error:
        raise click.ClickException(error)

    if as_json:
        click.echo(json.dumps({"component": component}, indent=2, sort_keys=True))
        return
    click.echo(_render_confidence_explain(component).rstrip())


@confidence_group.group("policy")
def confidence_policy_group() -> None:
    """Inspect and validate the confidence policy YAML."""


@confidence_policy_group.command("show")
@click.option(
    "--source",
    type=click.Choice(("merged", "default")),
    default="merged",
    show_default=True,
    help=(
        "``merged`` returns whatever the engine actually uses (default + any "
        "operator override deep-merged on top); ``default`` returns the "
        "embedded baseline so you can diff."
    ),
)
@click.option("--json", "as_json", is_flag=True, help="Output as JSON instead of YAML.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def confidence_policy_show(
    app: AppContext,
    source: str,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Print the active confidence policy."""
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = client.ai_usage_confidence_policy(source=source)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise click.ClickException(
            f"sidecar rejected policy request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    click.echo(_render_confidence_policy(payload).rstrip())


@confidence_policy_group.command("default")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON instead of YAML.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def confidence_policy_default(
    app: AppContext,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Print the embedded default policy (a starting point for an override file)."""
    # Convenience alias for `confidence policy show --source default`.
    # Operators redirect this to a file as the canonical "starter
    # template": `defenseclaw agent confidence policy default >
    # ~/.defenseclaw/confidence_policy.yaml`.
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = client.ai_usage_confidence_policy(source="default")
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise click.ClickException(
            f"sidecar rejected policy request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    click.echo(_render_confidence_policy(payload).rstrip())


@confidence_policy_group.command("validate")
@click.argument("path", type=click.Path(exists=True, dir_okay=False, readable=True))
@click.option("--json", "as_json", is_flag=True, help="Output the validate payload as JSON.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def confidence_policy_validate(
    app: AppContext,
    path: str,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Dry-run a candidate policy file against the sidecar's loader.

    Writes nothing to disk on the gateway host. Exits non-zero when
    the file fails to deep-merge cleanly on top of the embedded
    default — the same outcome the operator would see at the next
    sidecar boot, but caught up front.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            yaml_text = fh.read()
    except OSError as exc:
        raise click.ClickException(f"cannot read {path}: {exc}") from exc
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = client.ai_usage_validate_confidence_policy(yaml_text)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise click.ClickException(
            f"sidecar rejected validate request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if payload.get("valid"):
            click.echo(f"OK: {path} (version={payload.get('version', '?')})")
        else:
            click.echo(f"INVALID: {path}: {payload.get('error', 'unknown')}", err=True)
    if not payload.get("valid"):
        # Non-zero exit so `&&` chains in operator scripts halt on
        # validation failure. The error itself is already on
        # stderr/stdout; click would otherwise swallow the contract.
        raise click.exceptions.Exit(1)


# ---------------------------------------------------------------------------
# agent discovery — one-shot toggle for the sidecar AI-discovery service.
#
# Background: a running gateway hot-reloads ``ai_discovery``, but the
# reload is asynchronous, so the operator-friendly path stays "flip +
# save + restart + (optional) scan": the restart waits for the new
# gateway before the scan runs. The previous workflow required three
# separate commands plus
# manual YAML editing. These subcommands fold all of that into one
# step and stay parameter-compatible with ``defenseclaw guardrail
# {enable,disable}`` so muscle memory transfers.
# ---------------------------------------------------------------------------


_AI_DISCOVERY_MODES: tuple[str, ...] = ("passive", "enhanced")

# Bounds for tunable knobs. The sidecar enforces its own minimums
# (config.go viper defaults to 5/60), but the CLI rejects clearly
# nonsense values up front so the operator gets a friendly error
# instead of a silent clamp three days later when the audit log
# shows zero scans.
_SCAN_INTERVAL_MIN_RANGE = (1, 24 * 60)        # 1 minute … 24 hours
_PROCESS_INTERVAL_S_RANGE = (5, 60 * 60)        # 5 seconds … 1 hour
_MAX_FILES_PER_SCAN_RANGE = (10, 100_000)
_RUNTIME_POLL_INTERVAL_S_RANGE = (5, 60 * 60)   # 5 seconds … 1 hour
_RUNTIME_MIN_RISK_RANGE = (1, 100)              # the score band findings are cut at
# 4 KiB up to 16 MiB — anything beyond that almost certainly means
# the operator has a runaway log file in scan_roots and would
# benefit from rejecting the value.
_MAX_FILE_BYTES_RANGE = (4 * 1024, 16 * 1024 * 1024)


@agent.group("discovery")
def discovery() -> None:
    """Toggle and inspect the sidecar AI discovery service."""


@discovery.command("enable")
@click.option(
    "--mode",
    type=click.Choice(_AI_DISCOVERY_MODES),
    default=None,
    help="Discovery mode (defaults to existing config or 'enhanced').",
)
@click.option(
    "--scan-roots",
    "scan_roots",
    default=None,
    help=(
        "Comma-separated roots for artifact scans (overrides existing "
        "ai_discovery.scan_roots). Tildes are kept; the sidecar expands them."
    ),
)
@click.option(
    "--scan-interval-min",
    "scan_interval_min",
    type=click.IntRange(*_SCAN_INTERVAL_MIN_RANGE),
    default=None,
    help=(
        "Minutes between full discovery scans. "
        f"Range {_SCAN_INTERVAL_MIN_RANGE[0]}..{_SCAN_INTERVAL_MIN_RANGE[1]}; default 5."
    ),
)
@click.option(
    "--process-interval-s",
    "process_interval_s",
    type=click.IntRange(*_PROCESS_INTERVAL_S_RANGE),
    default=None,
    help=(
        "Seconds between cheap process-list polls. "
        f"Range {_PROCESS_INTERVAL_S_RANGE[0]}..{_PROCESS_INTERVAL_S_RANGE[1]}; default 60."
    ),
)
@click.option(
    "--max-files-per-scan",
    "max_files_per_scan",
    type=click.IntRange(*_MAX_FILES_PER_SCAN_RANGE),
    default=None,
    help="Cap on number of files inspected per scan (default 1000).",
)
@click.option(
    "--max-file-bytes",
    "max_file_bytes",
    type=click.IntRange(*_MAX_FILE_BYTES_RANGE),
    default=None,
    help="Per-file byte cap when reading manifests/configs (default 524288).",
)
@click.option(
    "--include-shell-history/--no-include-shell-history",
    "include_shell_history",
    default=None,
    help="Inspect shell history for AI CLI invocations (default: on).",
)
@click.option(
    "--include-package-manifests/--no-include-package-manifests",
    "include_package_manifests",
    default=None,
    help="Inspect package.json/pyproject/Cargo.toml/etc. for AI SDKs (default: on).",
)
@click.option(
    "--include-env-var-names/--no-include-env-var-names",
    "include_env_var_names",
    default=None,
    help="Inspect environment variable names for AI provider keys (default: on).",
)
@click.option(
    "--include-network-domains/--no-include-network-domains",
    "include_network_domains",
    default=None,
    help=(
        "Inspect /etc/hosts and SSH configs for AI provider domains, and probe "
        "vetted loopback model metadata APIs (default: on)."
    ),
)
@click.option(
    "--lookup-model-provenance-online/--no-lookup-model-provenance-online",
    "lookup_model_provenance_online",
    default=None,
    help=(
        "Send trusted exact model repository IDs to the fixed Hugging Face "
        "API for lineage enrichment (default: off)."
    ),
)
@click.option(
    "--allow-workspace-signatures/--no-allow-workspace-signatures",
    "allow_workspace_signatures",
    default=None,
    help=(
        "Honor signature packs found inside scanned workspaces. "
        "Off by default (workspace-supplied signatures can override "
        "the operator's intent)."
    ),
)
@click.option(
    "--store-raw-local-paths/--no-store-raw-local-paths",
    "store_raw_local_paths",
    default=None,
    help=(
        "Persist raw local paths in the discovery state file. Off by "
        "default for privacy; only enable for diagnostics on a trusted "
        "machine."
    ),
)
@click.option(
    "--ide-inventory", type=click.Choice(("all", "ai_only", "off")), default=None,
    help="IDE plugin inventory scope (all, ai_only or off).",
)
@click.option(
    "--enable-host-plane/--no-enable-host-plane",
    default=None,
    help=(
        "Opt into privileged kernel process, file, and identity telemetry "
        "(new configurations default off; omitted preserves existing state)."
    ),
)
@click.option("--restart/--no-restart", default=True,
              help="Restart the gateway after enabling so the sidecar wires the discovery service (default: on).")
@click.option("--scan/--no-scan", default=True,
              help="Trigger an immediate scan after restart (default: on).")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@click.option("--gateway-host", default=None, help="Sidecar API host override (for --scan).")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override (for --scan).")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override (for --scan).",
)
@pass_ctx
def discovery_enable(
    app: AppContext,
    mode: str | None,
    scan_roots: str | None,
    scan_interval_min: int | None,
    process_interval_s: int | None,
    max_files_per_scan: int | None,
    max_file_bytes: int | None,
    include_shell_history: bool | None,
    include_package_manifests: bool | None,
    include_env_var_names: bool | None,
    include_network_domains: bool | None,
    lookup_model_provenance_online: bool | None,
    allow_workspace_signatures: bool | None,
    store_raw_local_paths: bool | None,
    enable_host_plane: bool | None,
    ide_inventory: str | None,
    restart: bool,
    scan: bool,
    yes: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Turn on AI discovery in the gateway (sidecar).

    Sets ai_discovery.enabled to true in ~/.defenseclaw/config.yaml and, with
    --restart, restarts the gateway so discovery starts. With --scan (the
    default) it then runs the first scan, so you get an inventory right away.

    Every ai_discovery setting is also a flag here, so this command can be
    scripted. For a guided walkthrough use 'defenseclaw agent discovery setup'.
    """
    cfg = _require_loaded_config(app)
    ad = cfg.ai_discovery

    pending = _build_discovery_overrides(
        mode=mode,
        scan_roots=scan_roots,
        scan_interval_min=scan_interval_min,
        process_interval_s=process_interval_s,
        max_files_per_scan=max_files_per_scan,
        max_file_bytes=max_file_bytes,
        include_shell_history=include_shell_history,
        include_package_manifests=include_package_manifests,
        include_env_var_names=include_env_var_names,
        include_network_domains=include_network_domains,
        lookup_model_provenance_online=lookup_model_provenance_online,
        allow_workspace_signatures=allow_workspace_signatures,
        store_raw_local_paths=store_raw_local_paths,
        ide_inventory=ide_inventory,
    )

    from defenseclaw import ux

    diff = _preview_discovery_changes(ad, pending)
    runtime_diff = _preview_runtime_planes(ad, enable_host_plane=enable_host_plane)
    restart_pending = False
    if ad.enabled and not diff and not runtime_diff:
        # GAP-2260: on in config but the running gateway started before
        # that change, so discovery is not running. Restart instead of
        # answering "already enabled" and scanning a sidecar that 503s.
        restart_pending = _live_discovery_enabled(
            app,
            gateway_host=gateway_host,
            gateway_port=gateway_port,
            gateway_token_env=gateway_token_env,
        ) is False
        if restart_pending and not restart:
            ux.warn(
                "AI discovery is on in config, but the running gateway started "
                "before that change, so it is not running yet.",
                indent="  ",
            )
            ux.subhead("Restart the gateway to start it: defenseclaw-gateway restart", indent="  ")
            return
    if ad.enabled and not diff and not runtime_diff and not restart_pending:
        # If the operator passed tuning flags alongside --yes, treat
        # this as an idempotent "apply these new settings" rather
        # than a no-op. Runtime planes are part of the same enable
        # contract: an already-enabled discovery with planes still
        # off is incomplete.
        click.echo(
            f"  {ux.dim('AI discovery is already enabled')} "
            f"(mode={ad.mode!r}, scan_interval_min={ad.scan_interval_min}).",
        )
        if scan and restart:
            _trigger_post_enable_scan(
                app,
                gateway_host=gateway_host,
                gateway_port=gateway_port,
                gateway_token_env=gateway_token_env,
            )
        return

    if restart_pending:
        ux.section("Starting AI discovery")
        ux.subhead(
            "AI discovery is on in config, but the running gateway started before "
            "that change, so it is not running yet.",
            indent="  ",
        )
    elif ad.enabled:
        ux.section("Updating AI discovery settings")
    else:
        ux.section("Enabling AI discovery")

    for label, before, after in diff:
        ux.subhead(f"{label}: {before!r} → {after!r}", indent="  ")
    for field, before, after in runtime_diff:
        ux.subhead(_runtime_change_line(field, before, after), indent="  ")
    if restart:
        ux.subhead(
            "Will restart the gateway so the sidecar starts the discovery service.",
            indent="  ",
        )
    else:
        ux.subhead(
            "--no-restart specified: enabled flag is persisted but the discovery service "
            "won't run until you restart the gateway manually "
            "('defenseclaw-gateway restart').",
            indent="  ",
        )
    if scan and not restart:
        ux.subhead(
            "--no-restart implies --no-scan (scan would still hit a stale sidecar).",
            indent="  ",
        )
        scan = False

    click.echo()
    if not yes and not click.confirm("  Proceed?", default=True):
        click.echo(f"  {ux.dim('Cancelled.')}")
        raise SystemExit(1)

    was_enabled = bool(ad.enabled)
    _apply_discovery_settings(ad, pending)
    ad.enabled = True
    if not ad.mode:
        ad.mode = "enhanced"
    runtime_changes = _apply_runtime_planes(ad, enable_host_plane=enable_host_plane)
    if any(field == "enable_host_plane" and after is True for field, _before, after in runtime_changes):
        ux.warn(
            "runtime plane C (agent actions) reads kernel process, file, and "
            "identity events. Every signal it raises is gated on an AI agent "
            "in the process lineage.",
            indent="  ",
        )

    try:
        cfg.save()
        ux.ok(
            "Config saved (ai_discovery.enabled = true, "
            f"mode={ad.mode}, scan_interval_min={ad.scan_interval_min}, "
            f"{_runtime_planes_saved_phrase(_discovery_runtime(ad).planes)})",
            indent="  ",
        )
    except OSError as exc:
        ux.err(f"Failed to save config: {exc}", indent="  ")
        ux.subhead("Re-run after fixing the underlying I/O error.", indent="    ")
        raise SystemExit(1)

    connectors = _resolve_connectors_for_restart(cfg)
    connector = _resolve_connector_for_restart(cfg)
    if connector not in connectors:
        connector = connectors[0] if connectors else ""
    if restart:
        from defenseclaw.commands import cmd_setup

        cmd_setup._restart_services(
            cfg.data_dir,
            cfg.gateway.host,
            cfg.gateway.port,
            connector=connector,
            connectors=connectors,
        )
        if len(connectors) > 1:
            ux.ok(
                f"Sidecar restarted for {len(connectors)} active connectors "
                f"({', '.join(connectors)}); AI discovery is live.",
                indent="  ",
            )
        else:
            ux.ok("Sidecar restarted; AI discovery is live.", indent="  ")
        click.echo()

        if scan:
            _trigger_post_enable_scan(
                app,
                gateway_host=gateway_host,
                gateway_port=gateway_port,
                gateway_token_env=gateway_token_env,
            )

    action_suffix = "enable" if not was_enabled else "update"
    _log_discovery_action(
        app,
        action=f"ai_discovery-{action_suffix}",
        details=(
            f"mode={ad.mode} scan_interval_min={ad.scan_interval_min} "
            f"restart={restart} scan={scan} changes={len(diff)} "
            f"connectors={','.join(connectors) or 'none'}"
        ),
    )


@discovery.command("disable")
@click.option("--restart/--no-restart", default=True,
              help="Restart the gateway after disabling so the discovery service stops (default: on).")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@pass_ctx
def discovery_disable(app: AppContext, restart: bool, yes: bool) -> None:
    """Disable the sidecar AI discovery service and its runtime planes.

    Sets ``ai_discovery.enabled = false`` and ``ai_discovery.runtime.enabled
    = false`` in ``~/.defenseclaw/config.yaml`` (``enable`` turned both on;
    the selected planes are kept for the next enable) and (when
    ``--restart`` is on) restarts the gateway so the sidecar drops the
    running discovery service.
    """
    from defenseclaw import ux

    cfg = _require_loaded_config(app)
    ad = cfg.ai_discovery
    runtime = _discovery_runtime(ad)
    runtime_on = bool(getattr(runtime, "enabled", False))

    if not ad.enabled and not runtime_on:
        click.echo(f"  {ux.dim('AI discovery is already disabled.')}")
        return

    ux.section("Disabling AI discovery")
    # GAP-2389: never start a gateway the user stopped. The saved change
    # applies the next time the gateway starts.
    gateway_stopped = not _gateway_running(app)
    if gateway_stopped:
        restart = False
        ux.subhead(
            "The gateway is not running, so it will not be started. AI discovery "
            "stays off when the gateway next starts.",
            indent="  ",
        )
    elif restart:
        ux.subhead(
            "Will restart the gateway so the discovery service stops immediately.",
            indent="  ",
        )
    else:
        ux.subhead(
            "--no-restart specified: gateway will keep scanning until you restart "
            "it manually ('defenseclaw-gateway restart').",
            indent="  ",
        )
    click.echo()

    if not yes and not click.confirm("  Proceed?", default=True):
        click.echo(f"  {ux.dim('Cancelled.')}")
        raise SystemExit(1)

    ad.enabled = False
    if runtime_on:
        # Turn it off undoes what enable turned on, the runtime planes too
        # (GAP-1663).
        runtime.enabled = False
    try:
        cfg.save()
        saved = "ai_discovery.enabled = false" + (", runtime planes off" if runtime_on else "")
        ux.ok(f"Config saved ({saved})", indent="  ")
    except OSError as exc:
        ux.err(f"Failed to save config: {exc}", indent="  ")
        ux.subhead("Re-run after fixing the underlying I/O error.", indent="    ")
        raise SystemExit(1)

    connectors = _resolve_connectors_for_restart(cfg)
    connector = _resolve_connector_for_restart(cfg)
    if connector not in connectors:
        connector = connectors[0] if connectors else ""
    if restart:
        from defenseclaw.commands import cmd_setup

        cmd_setup._restart_services(
            cfg.data_dir,
            cfg.gateway.host,
            cfg.gateway.port,
            connector=connector,
            connectors=connectors,
        )
        if len(connectors) > 1:
            ux.ok(
                f"Sidecar restarted for {len(connectors)} active connectors "
                f"({', '.join(connectors)}); AI discovery is stopped.",
                indent="  ",
            )
        else:
            ux.ok("Sidecar restarted; AI discovery is stopped.", indent="  ")
        click.echo()

    _log_discovery_action(
        app,
        action="ai_discovery-disable",
        details=f"restart={restart} connectors={','.join(connectors) or 'none'}",
    )


@discovery.command("status")
@click.option("--json", "as_json", is_flag=True, help="Output status as JSON.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def discovery_status(
    app: AppContext,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Show AI discovery settings from config.yaml next to the running gateway's.

    A setting that differs from what the gateway (sidecar) reports is shown
    as drift. Settings the gateway does not report are listed as not
    verified in the JSON output.
    """
    cfg = _require_loaded_config(app)
    ad = cfg.ai_discovery
    on_disk = {
        "enabled": bool(ad.enabled),
        "mode": str(ad.mode or ""),
        "scan_interval_min": int(ad.scan_interval_min or 0),
        "process_interval_s": int(ad.process_interval_s or 0),
        "scan_roots": list(ad.scan_roots or []),
        "include_shell_history": bool(ad.include_shell_history),
        "include_package_manifests": bool(ad.include_package_manifests),
        "include_env_var_names": bool(ad.include_env_var_names),
        "include_network_domains": bool(ad.include_network_domains),
        "lookup_model_provenance_online": bool(
            ad.lookup_model_provenance_online
        ),
    }

    pack_total, refused_packs = ai_signatures.refused_packs(cfg)
    packs = {
        "configured": pack_total,
        "not_loaded": [
            {"path": pack.path, "reason": pack.reason, "digest": pack.digest, "pinned": pack.pinned}
            for pack in refused_packs
        ],
    }

    live: dict[str, Any] = {
        "reachable": False,
        "enabled": None,
        "lookup_model_provenance_online": None,
        "summary": None,
        "error": "",
    }
    try:
        client = _usage_client(
            app,
            gateway_host=gateway_host,
            gateway_port=gateway_port,
            gateway_token_env=gateway_token_env,
        )
        try:
            payload = client.ai_usage()
            live["reachable"] = True
            enabled = payload.get("enabled")
            if isinstance(enabled, bool):
                live["enabled"] = enabled
            lookup_model_provenance_online = payload.get(
                "lookup_model_provenance_online"
            )
            if isinstance(lookup_model_provenance_online, bool):
                live["lookup_model_provenance_online"] = (
                    lookup_model_provenance_online
                )
            live["summary"] = payload.get("summary") or {}
        except requests.ConnectionError as exc:
            live["error"] = _sidecar_unavailable(exc)
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            live["error"] = f"sidecar rejected request: HTTP {status}"
        except requests.RequestException as exc:
            live["error"] = f"sidecar request failed: {exc}"
    except click.ClickException as exc:
        live["error"] = str(exc.message)

    checked_fields = tuple(
        key
        for key in ("enabled", "lookup_model_provenance_online")
        if live[key] is not None
    )
    drift_fields = tuple(
        key for key in checked_fields if live[key] != on_disk[key]
    )
    unverified_fields = tuple(key for key in on_disk if key not in checked_fields)
    drift = bool(drift_fields)

    if as_json:
        click.echo(json.dumps(
            {
                "on_disk": on_disk,
                "signature_packs": packs,
                "live": live,
                "drift": drift,
                "comparison": {
                    "checked_fields": checked_fields,
                    "drift_fields": drift_fields,
                    "unverified_fields": unverified_fields,
                },
            },
            indent=2,
            sort_keys=True,
        ))
        return

    from defenseclaw import ux

    ux.section("AI discovery status")
    ux.kv("Configured", "enabled" if on_disk["enabled"] else "disabled", indent="  ")
    ux.kv("Mode", on_disk["mode"] or "(unset)", indent="  ")
    ux.kv("Scan roots", ", ".join(on_disk["scan_roots"]) or "(none)", indent="  ")
    ux.kv("Scan interval", f"{on_disk['scan_interval_min']} min", indent="  ")
    ux.kv(
        "Online model provenance",
        "enabled" if on_disk["lookup_model_provenance_online"] else "disabled",
        indent="  ",
    )
    if pack_total:
        ux.kv(
            "Signature packs",
            f"{pack_total - len(refused_packs)} of {pack_total} loaded"
            + (f", {len(refused_packs)} not loaded" if refused_packs else ""),
            indent="  ",
        )
        for pack in refused_packs:
            ux.warn(f"Not loaded: {pack.path}: {pack.reason}", indent="  ")

    click.echo()
    ux.section("Live (sidecar)")
    if not live["reachable"]:
        ux.warn(live["error"] or "sidecar unreachable", indent="  ")
        ux.subhead(
            "Start it with 'defenseclaw-gateway start' if you expect AI discovery "
            "to be running.",
            indent="  ",
        )
    else:
        if live["enabled"] is None:
            ux.kv("Service", "not reported", indent="  ")
        else:
            ux.kv("Service", "running" if live["enabled"] else "disabled", indent="  ")
        summary = live["summary"] or {}
        last = str(summary.get("scanned_at") or "-")
        if _is_process_refresh(summary):
            # GAP-1482: the 60 s process tick is not the full scan.
            last += f" (process refresh; full scan every {on_disk['scan_interval_min']} min)"
        ux.kv("Last scan", last, indent="  ")
        ux.kv("Active signals", str(summary.get("active_signals", 0)), indent="  ")
        ux.kv("New signals", str(summary.get("new_signals", 0)), indent="  ")
        if live["lookup_model_provenance_online"] is None:
            ux.kv(
                "Online model provenance",
                "not reported (live setting unverified)",
                indent="  ",
            )
        else:
            ux.kv(
                "Online model provenance",
                (
                    "enabled"
                    if live["lookup_model_provenance_online"]
                    else "disabled"
                ),
                indent="  ",
            )

    if drift:
        click.echo()
        ux.warn(
            "Drift: sidecar disagrees with on-disk config for "
            f"{', '.join(drift_fields)} — restart the gateway "
            "('defenseclaw-gateway restart') to sync.",
            indent="  ",
        )


@discovery.command("setup")
@click.option("--yes", is_flag=True,
              help="Skip the final confirmation; still walks the prompts.")
@click.option("--restart/--no-restart", default=True,
              help="Restart the gateway after saving (default: on).")
@click.option("--scan/--no-scan", default=True,
              help="Trigger an immediate scan after restart (default: on).")
@click.option("--gateway-host", default=None, help="Sidecar API host override (for --scan).")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override (for --scan).")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override (for --scan).",
)
@pass_ctx
def discovery_setup(
    app: AppContext,
    yes: bool,
    restart: bool,
    scan: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Walk an interactive wizard for AI discovery settings.

    Each prompt defaults to the current value in ``config.yaml`` so
    pressing Enter on every step is a no-op. The wizard saves the
    config, optionally restarts the gateway, and (by default)
    triggers a fresh scan so the operator sees the inventory in the
    same flow.
    """
    cfg = _require_loaded_config(app)
    ad = cfg.ai_discovery

    from defenseclaw import ux

    ux.section("AI discovery setup")
    ux.subhead(
        "Press Enter on any prompt to keep the current value.",
        indent="  ",
    )
    click.echo()

    # ----- Cadence ---------------------------------------------------------
    ux.section("Cadence")
    enable_pref = click.confirm(
        "  Enable AI discovery?",
        default=bool(ad.enabled) if ad.enabled is not None else True,
    )
    mode_default = ad.mode if ad.mode in _AI_DISCOVERY_MODES else "enhanced"
    mode = click.prompt(
        "  Mode",
        type=click.Choice(_AI_DISCOVERY_MODES, case_sensitive=False),
        default=mode_default,
        show_default=True,
    )
    scan_interval_min = click.prompt(
        "  Scan interval (minutes)",
        type=click.IntRange(*_SCAN_INTERVAL_MIN_RANGE),
        default=int(ad.scan_interval_min or 5),
        show_default=True,
    )
    process_interval_s = click.prompt(
        "  Process-list poll interval (seconds)",
        type=click.IntRange(*_PROCESS_INTERVAL_S_RANGE),
        default=int(ad.process_interval_s or 60),
        show_default=True,
    )

    # ----- Scope -----------------------------------------------------------
    click.echo()
    ux.section("Scope")
    roots_default = ", ".join(ad.scan_roots or ["~"])
    raw_roots = click.prompt(
        "  Scan roots (comma-separated paths)",
        default=roots_default,
        show_default=True,
    )
    scan_roots = _normalize_scan_roots(raw_roots)
    if not scan_roots:
        # Defensive: an empty list disables artifact scanning entirely
        # and the next sidecar restart will produce a confusing
        # "files_scanned=0" report. Push back rather than silently
        # accepting it — the wizard is an interactive surface and we
        # have a friendly UX budget.
        ux.warn(
            "Empty scan roots would disable artifact scanning. "
            "Reverting to the previous list.",
            indent="  ",
        )
        scan_roots = list(ad.scan_roots or ["~"])
    max_files_per_scan = click.prompt(
        "  Max files inspected per scan",
        type=click.IntRange(*_MAX_FILES_PER_SCAN_RANGE),
        default=int(ad.max_files_per_scan or 1000),
        show_default=True,
    )
    max_file_bytes = click.prompt(
        "  Max bytes read per file",
        type=click.IntRange(*_MAX_FILE_BYTES_RANGE),
        default=int(ad.max_file_bytes or 512 * 1024),
        show_default=True,
    )

    # ----- Privacy / detection toggles ------------------------------------
    click.echo()
    ux.section("Detection sources")
    ux.subhead(
        "Each source can be turned off if you'd rather the sidecar "
        "not inspect that artifact class.",
        indent="  ",
    )
    include_shell_history = click.confirm(
        "  Inspect shell history (~/.zsh_history etc.)?",
        default=bool(ad.include_shell_history),
    )
    include_package_manifests = click.confirm(
        "  Inspect package manifests (package.json, pyproject.toml, …)?",
        default=bool(ad.include_package_manifests),
    )
    include_env_var_names = click.confirm(
        "  Inspect environment variable names (no values logged)?",
        default=bool(ad.include_env_var_names),
    )
    include_network_domains = click.confirm(
        "  Inspect provider domains and vetted loopback model metadata APIs?",
        default=bool(ad.include_network_domains),
    )
    lookup_model_provenance_online = click.confirm(
        "  Look up trusted exact model IDs on Hugging Face for provenance?",
        default=bool(ad.lookup_model_provenance_online),
    )

    # ----- Safety ---------------------------------------------------------
    click.echo()
    ux.section("Safety")
    allow_workspace_signatures = click.confirm(
        "  Honor signature packs found inside scanned workspaces? "
        "(off is safer)",
        default=bool(ad.allow_workspace_signatures),
    )
    store_raw_local_paths = click.confirm(
        "  Persist raw local paths in the discovery state file? "
        "(off is safer)",
        default=bool(ad.store_raw_local_paths),
    )

    # ----- Diff + confirm -------------------------------------------------
    pending = _build_discovery_overrides(
        mode=mode,
        scan_roots=scan_roots,
        scan_interval_min=scan_interval_min,
        process_interval_s=process_interval_s,
        max_files_per_scan=max_files_per_scan,
        max_file_bytes=max_file_bytes,
        include_shell_history=include_shell_history,
        include_package_manifests=include_package_manifests,
        include_env_var_names=include_env_var_names,
        include_network_domains=include_network_domains,
        lookup_model_provenance_online=lookup_model_provenance_online,
        allow_workspace_signatures=allow_workspace_signatures,
        store_raw_local_paths=store_raw_local_paths,
    )
    diff = _preview_discovery_changes(ad, pending)
    enabled_changed = bool(ad.enabled) != bool(enable_pref)
    runtime = _discovery_runtime(ad)
    host_plane_requested = bool(
        getattr(runtime, "enable_host_plane", False)
        and "c" in {
            str(plane).strip().lower()
            for plane in (getattr(runtime, "planes", []) or [])
        }
    )
    runtime_diff = (
        _preview_runtime_planes(ad, enable_host_plane=host_plane_requested)
        if enable_pref
        else []
    )

    click.echo()
    ux.section("Summary")
    if enabled_changed:
        ux.subhead(
            f"enabled: {bool(ad.enabled)!r} → {bool(enable_pref)!r}",
            indent="  ",
        )
    if not diff and not enabled_changed and not runtime_diff:
        ux.echo(f"  {ux.dim('No changes — current config already matches your answers.')}")
        return
    for label, before, after in diff:
        ux.subhead(f"{label}: {before!r} → {after!r}", indent="  ")
    for field, before, after in runtime_diff:
        ux.subhead(_runtime_change_line(field, before, after), indent="  ")
    if restart:
        ux.subhead(
            "Will restart the gateway so the sidecar applies these settings.",
            indent="  ",
        )
    else:
        ux.subhead(
            "--no-restart specified: changes are persisted but the sidecar "
            "won't pick them up until you restart manually.",
            indent="  ",
        )

    if scan and not restart:
        ux.subhead("--no-restart implies --no-scan.", indent="  ")
        scan = False
    if scan and not enable_pref:
        ux.subhead(
            "Discovery is being disabled — skipping the post-save scan.",
            indent="  ",
        )
        scan = False

    click.echo()
    if not yes and not click.confirm("  Save and apply?", default=True):
        click.echo(f"  {ux.dim('Cancelled.')}")
        raise SystemExit(1)

    _apply_discovery_settings(ad, pending)
    ad.enabled = bool(enable_pref)
    if not ad.mode:
        ad.mode = "enhanced"
    if enable_pref:
        _apply_runtime_planes(ad, enable_host_plane=host_plane_requested)

    try:
        cfg.save()
        ux.ok(
            "Config saved (ai_discovery.enabled = "
            f"{str(ad.enabled).lower()}, mode={ad.mode}, "
            f"scan_interval_min={ad.scan_interval_min}"
            + (
                f", {_runtime_planes_saved_phrase(_discovery_runtime(ad).planes)}"
                if enable_pref
                else ""
            )
            + ")",
            indent="  ",
        )
    except OSError as exc:
        ux.err(f"Failed to save config: {exc}", indent="  ")
        ux.subhead("Re-run after fixing the underlying I/O error.", indent="    ")
        raise SystemExit(1)

    connector = _resolve_connector_for_restart(cfg)
    if restart:
        from defenseclaw.commands import cmd_setup

        cmd_setup._restart_services(
            cfg.data_dir,
            cfg.gateway.host,
            cfg.gateway.port,
            connector=connector,
        )
        ux.ok("Sidecar restarted; new settings are live.", indent="  ")
        click.echo()

        if scan and ad.enabled:
            _trigger_post_enable_scan(
                app,
                gateway_host=gateway_host,
                gateway_port=gateway_port,
                gateway_token_env=gateway_token_env,
            )

    _log_discovery_action(
        app,
        action="ai_discovery-setup",
        details=(
            f"enabled={ad.enabled} mode={ad.mode} "
            f"scan_interval_min={ad.scan_interval_min} "
            f"changes={len(diff)} restart={restart} scan={scan}"
        ),
    )


@discovery.command("scan")
@click.option("--json", "as_json", is_flag=True, help="Output the post-scan summary as JSON.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def discovery_scan(
    app: AppContext,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Run one AI discovery scan now through the running gateway (sidecar).

    Prints a one-line summary. If AI discovery is turned off in the
    config, it says so and shows how to turn it on
    ('defenseclaw agent discovery enable').
    """
    from defenseclaw import ux

    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = client.scan_ai_usage()
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 503:
            raise click.ClickException(
                "sidecar rejected scan: HTTP 503 (ai_discovery disabled in "
                "config). Run 'defenseclaw agent discovery enable' first."
            ) from exc
        raise click.ClickException(
            f"sidecar rejected scan: HTTP {status}"
        ) from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    summary = payload.get("summary") or {}
    ux.section("AI discovery scan")
    ux.ok(
        f"Scan complete: active={summary.get('active_signals', 0)} "
        f"new={summary.get('new_signals', 0)} "
        f"changed={summary.get('changed_signals', 0)} "
        f"files={summary.get('files_scanned', 0)}",
        indent="  ",
    )
    ux.subhead(
        "Run 'defenseclaw agent usage' for the full table or "
        "'agent discovery status' to confirm config drift.",
        indent="  ",
    )


# ---------------------------------------------------------------------------
# ``agent discovery runtime`` -- the runtime planes.
#
# Nested under ``discovery`` rather than hung off ``agent`` directly because
# presence and behaviour are two halves of one question. An operator who has
# just run ``agent discovery status`` should find "and what actually ran" one
# level down, not in a sibling namespace.
# ---------------------------------------------------------------------------

_RUNTIME_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _runtime_severity_rank(value: object) -> int:
    """Rank a severity from the gateway, treating anything unknown as lowest.

    ``findings`` is a network payload produced by the Go sensor, so the two
    vocabularies can drift -- a new band, a different casing. ``tuple.index``
    raises on a value it does not hold, which would end ``--severity`` in a
    traceback rather than a result. Ranking an unrecognised band last is the
    safe direction: it is excluded from every narrowing filter instead of
    being silently promoted into one.
    """
    text = str(value or "").strip().lower()
    if text in _RUNTIME_SEVERITY_ORDER:
        return _RUNTIME_SEVERITY_ORDER.index(text)
    return len(_RUNTIME_SEVERITY_ORDER)

_RUNTIME_GATEWAY_OPTIONS = (
    click.option("--gateway-host", default=None, help="Sidecar API host override."),
    click.option("--gateway-port", type=int, default=None, help="Sidecar API port override."),
    click.option(
        "--gateway-token-env",
        default=None,
        help="Environment variable containing the sidecar API token override.",
    ),
)


def _runtime_gateway_options(command):
    for option in reversed(_RUNTIME_GATEWAY_OPTIONS):
        command = option(command)
    return command


def _render_runtime_table(headers: list[str], rows: list[list[str]]) -> str:
    """Render a table, falling back to a pipe-delimited form without Rich.

    Mirrors _render_signatures_table: the fallback exists because the CLI runs
    in packaging and CI contexts where Rich is not importable, and a traceback
    there would be a worse outcome than an unaligned table.
    """
    try:
        from io import StringIO

        from rich.console import Console
        from rich.table import Table
    except Exception:
        lines = [" | ".join(headers)]
        lines.extend(" | ".join(row) for row in rows)
        return "\n".join(lines) + "\n"

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=140)
    from rich.text import Text

    table = Table()
    for header in headers:
        table.add_column(header)
    for row in rows:
        table.add_row(*(Text("".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in str(cell))) for cell in row))
    console.print(table)
    return stream.getvalue()


@discovery.group("runtime")
def discovery_runtime() -> None:
    """Inspect the AI discovery runtime planes.

    Where the surrounding ``discovery`` commands inventory what is present,
    these report what actually ran: sustained inference compute, per-process
    egress to a provider, and -- when the host plane is enabled -- the sequence
    of actions an agent took.
    """


def _runtime_snapshot(
    app: AppContext,
    *,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
    refresh: bool = False,
) -> dict:
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        return client.scan_ai_runtime() if refresh else client.ai_runtime()
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 503:
            raise click.ClickException(
                "the runtime planes are disabled in config. Run "
                "'defenseclaw agent discovery runtime enable' first."
            ) from exc
        raise click.ClickException(f"sidecar rejected the request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc


def _render_plane_health(payload: dict, *, indent: str = "  ") -> None:
    """Render the plane strip.

    Always printed, healthy or not. A detector reporting clean because it was
    never able to look is indistinguishable, on a dashboard, from a host that
    is genuinely clean -- so the coverage line is not optional output.
    """
    from defenseclaw import ux

    for plane in payload.get("planes") or []:
        name = str(plane.get("name") or plane.get("plane") or "plane")
        if plane.get("running"):
            via = plane.get("mechanism") or "unknown mechanism"
            if plane.get("reason"):
                # Running with a stated limit is partial coverage (GAP-1377).
                ux.warn(f"{name}: partial, running via {via} -- {plane.get('reason')}", indent=indent)
            else:
                ux.ok(f"{name}: running via {via}", indent=indent)
        elif plane.get("available"):
            ux.warn(f"{name}: available but not running -- {plane.get('reason') or 'no reason given'}", indent=indent)
        else:
            ux.warn(f"{name}: unavailable -- {plane.get('reason') or 'no reason given'}", indent=indent)


def _render_coverage(payload: dict, *, indent: str = "  ") -> None:
    from defenseclaw import ux

    observed = int(payload.get("processes_observed") or 0)
    skipped = int(payload.get("processes_skipped") or 0)
    connections = int(payload.get("connections_observed") or 0)
    unattributed = int(payload.get("connections_unattributed") or 0)
    host_observations = int(payload.get("host_plane_observations") or 0)
    host_gated = int(payload.get("host_plane_gated") or 0)
    ux.subhead(
        f"processes: {observed} read, {skipped} not fully readable | "
        f"connections: {connections} seen, {unattributed} with no owner",
        indent=indent,
    )
    ux.subhead(
        f"host plane: {host_observations} kernel events classified, "
        f"{host_gated} excluded outside AI-agent lineage",
        indent=indent,
    )
    visibility = payload.get("runtime_visibility")
    if isinstance(visibility, dict):
        observed_runtimes = len(visibility.get("observed") or [])
        entered = len(visibility.get("entered") or [])
        left = len(visibility.get("left") or [])
        partial = " (partial coverage)" if visibility.get("partial") else ""
        ux.subhead(
            f"runtime visibility: {observed_runtimes} observed, {entered} newly observed, {left} left{partial}",
            indent=indent,
        )
        lifecycle = visibility.get("lifecycle")
        if isinstance(lifecycle, dict) and isinstance(lifecycle.get("sources"), dict):
            counts = [row for row in lifecycle["sources"].values() if isinstance(row, dict)]
            agents_started = sum(row.get("agent_started", 0) for row in counts)
            agents_finished = sum(row.get("agent_finished", 0) for row in counts)
            tools_started = sum(row.get("tool_started", 0) for row in counts)
            tools_finished = sum(row.get("tool_finished", 0) for row in counts)
            ux.subhead(
                f"lifecycle observations: agents {agents_started} started, {agents_finished} finished | "
                f"tools {tools_started} started, {tools_finished} finished",
                indent=indent,
            )
    if unattributed and connections:
        share = round(100 * unattributed / connections)
        if share >= 50:
            ux.warn(
                f"{share}% of connections could not be attributed to a process. "
                "Run the gateway with elevated privilege for machine-wide egress attribution.",
                indent=indent,
            )


@discovery_runtime.command("status")
@click.option("--json", "as_json", is_flag=True, help="Output status as JSON.")
@_runtime_gateway_options
@pass_ctx
def runtime_status(
    app: AppContext,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Show what the runtime planes can and cannot see right now."""
    from defenseclaw import ux

    payload = _runtime_snapshot(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    ux.section("AI discovery runtime planes")
    if not payload.get("enabled"):
        ux.warn("disabled in config", indent="  ")
        ux.subhead("Enable with 'defenseclaw agent discovery runtime enable'.", indent="  ")
        return
    scanned = payload.get("scanned_at") or "never"
    ux.ok(f"last poll: {scanned}", indent="  ")
    _render_plane_health(payload)
    _render_coverage(payload)
    findings = payload.get("findings") or []
    ux.subhead(f"{len(findings)} finding(s) at or above the reporting floor", indent="  ")


@discovery_runtime.command("findings")
@click.option("--json", "as_json", is_flag=True, help="Output findings as JSON.")
@click.option("--refresh", is_flag=True, help="Poll immediately instead of reading the last snapshot.")
@click.option(
    "--severity",
    type=click.Choice(_RUNTIME_SEVERITY_ORDER),
    default=None,
    help="Only show findings at or above this severity.",
)
@click.option("--limit", type=int, default=50, help="Maximum rows to render.")
@_runtime_gateway_options
@pass_ctx
def runtime_findings(
    app: AppContext,
    as_json: bool,
    refresh: bool,
    severity: str | None,
    limit: int,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """List scored runtime findings."""
    from defenseclaw import ux

    if limit < 0:
        raise click.BadParameter("--limit must not be negative")
    payload = _runtime_snapshot(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
        refresh=refresh,
    )
    if as_json:
        # The JSON is the complete snapshot on purpose. Filtering is a
        # rendering concern; a caller piping to jq wants the raw view, and
        # silently dropping rows from a machine-readable export is how
        # coverage gaps get hidden.
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    ux.section("AI discovery runtime findings")
    if not payload.get("enabled"):
        ux.warn("the runtime planes are disabled in config", indent="  ")
        return

    findings = list(payload.get("findings") or [])
    if severity:
        cutoff = _RUNTIME_SEVERITY_ORDER.index(severity)
        findings = [
            finding for finding in findings
            if _runtime_severity_rank(finding.get("severity")) <= cutoff
        ]
    if not findings:
        ux.ok("no findings at or above the reporting floor", indent="  ")
        # Coverage is printed even with nothing to show, because "nothing
        # found" and "nothing could be looked at" are different results.
        _render_plane_health(payload)
        _render_coverage(payload)
        return

    rows = []
    for finding in findings[:limit]:
        providers = ", ".join(
            str(provider.get("hostname") or "") for provider in (finding.get("providers") or [])
        )
        rows.append([
            str(finding.get("severity") or ""),
            str(finding.get("score") or 0),
            str(finding.get("process") or ""),
            str(finding.get("pid") or ""),
            str(finding.get("agent_name") or "-"),
            providers or "-",
            str((finding.get("correlation") or {}).get("verdict") or ""),
        ])
    click.echo(_render_runtime_table(
        ["Severity", "Score", "Process", "PID", "Agent", "Providers", "Inventory"], rows,
    ), nl=False)
    if len(findings) > limit:
        ux.subhead(f"{len(findings) - limit} more not shown; raise --limit", indent="  ")
    _render_plane_health(payload)
    _render_coverage(payload)


@discovery_runtime.command("selftest")
@click.option("--json", "as_json", is_flag=True, help="Output the capability report as JSON.")
@_runtime_gateway_options
@pass_ctx
def runtime_selftest(
    app: AppContext,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Report what this host's planes can and cannot see, and why.

    Exists because an unprivileged or blinded plane reporting clean is
    indistinguishable, on a dashboard, from a host that is genuinely clean.
    This states the difference out loud before anyone relies on the result.
    """
    from defenseclaw import ux

    payload = _runtime_snapshot(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    if as_json:
        click.echo(json.dumps(
            {
                "enabled": bool(payload.get("enabled")),
                "planes": payload.get("planes") or [],
                "degraded": bool(payload.get("degraded")),
                "degraded_reasons": payload.get("degraded_reasons") or [],
                "processes_observed": payload.get("processes_observed") or 0,
                "processes_skipped": payload.get("processes_skipped") or 0,
                "connections_observed": payload.get("connections_observed") or 0,
                "connections_unattributed": payload.get("connections_unattributed") or 0,
                "host_plane_observations": payload.get("host_plane_observations") or 0,
                "host_plane_gated": payload.get("host_plane_gated") or 0,
            },
            indent=2,
            sort_keys=True,
        ))
        return

    ux.section("AI discovery runtime self-test")
    if not payload.get("enabled"):
        ux.warn("the runtime planes are disabled in config", indent="  ")
        ux.subhead("Enable with 'defenseclaw agent discovery runtime enable'.", indent="  ")
        return
    _render_plane_health(payload)
    _render_coverage(payload)
    reasons = payload.get("degraded_reasons") or []
    if reasons:
        ux.warn("coverage is partial:", indent="  ")
        for reason in reasons:
            ux.subhead(f"- {reason}", indent="    ")
    else:
        ux.ok("every selected plane is running", indent="  ")


def _probe_root() -> bool | None:
    """Whether this process is running with full privilege."""
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001 - an unanswerable probe reports unknown
            return None
    try:
        return os.geteuid() == 0
    except AttributeError:
        return None


def _probe_full_disk_access() -> bool | None:
    """Whether this process holds macOS Full Disk Access.

    TCC.db is readable only with the grant, which makes opening it the
    cheapest honest probe available. It answers for *this* process, which is
    the right question: the grant attaches to the responsible process, so
    asking about anything else would report someone else's permission.
    """
    if sys.platform != "darwin":
        return None
    candidate = Path.home() / "Library/Application Support/com.apple.TCC/TCC.db"
    try:
        with candidate.open("rb") as handle:
            handle.read(1)
        return True
    except PermissionError:
        return False
    except OSError:
        # Missing or unreadable for some other reason: unknown, not denied.
        return None


def _probe_linux_capability(name: str) -> bool | None:
    """Whether this process holds a capability, read from /proc/self/status."""
    if not sys.platform.startswith("linux"):
        return None
    if _probe_root():
        return True
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in status.splitlines():
        if not line.startswith("CapEff:"):
            continue
        try:
            effective = int(line.split()[1], 16)
        except (IndexError, ValueError):
            return None
        bit = _LINUX_CAPABILITY_BITS.get(name)
        if bit is None:
            return None
        return bool(effective & (1 << bit))
    return None


# Capability bit numbers from linux/capability.h. Only the ones the planes
# ask for, because an incomplete map is better than a stale copy of a header.
_LINUX_CAPABILITY_BITS = {
    "CAP_DAC_READ_SEARCH": 2,
    "CAP_NET_ADMIN": 12,
    "CAP_NET_RAW": 13,
    "CAP_SYS_ADMIN": 21,
}


def _probe_windows_audit(subcategory: str) -> bool | None:
    """Whether an audit subcategory is enabled, via auditpol."""
    if sys.platform != "win32":
        return None
    import subprocess  # noqa: PLC0415 - only needed on this path

    try:
        completed = subprocess.run(
            ["auditpol", "/get", f"/subcategory:{subcategory}"],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    for line in completed.stdout.splitlines():
        if subcategory.lower() in line.lower():
            return "success" in line.lower()
    return None


def _probe_windows_cmdline_audit() -> bool | None:
    """Whether process-creation events carry command lines."""
    if sys.platform != "win32":
        return None
    try:
        import winreg  # noqa: PLC0415 - Windows only
    except ImportError:
        return None
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "ProcessCreationIncludeCmdLine_Enabled")
            return bool(value)
    except FileNotFoundError:
        return False
    except OSError:
        return None


# _RUNTIME_GRANTS is what each plane needs, per OS, stated as something an
# operator can actually do.
#
# It is static on purpose. The point of this command is to be answerable
# *before* anything is running -- at install time, or on a host where the
# planes came up blind and the operator needs to know what to change. A
# reason derived from a live snapshot cannot answer "what should I grant
# before I start", which is the question people actually ask.
#
# `check` is a callable returning None when this process cannot tell. It is
# deliberately allowed to be uncertain: claiming a grant is missing when it
# is merely unverifiable would send an operator to change something that was
# already correct.
_RUNTIME_GRANTS: dict[str, list[dict[str, object]]] = {
    "darwin": [
        {
            "plane": "inference heartbeat (A)",
            "needs": "nothing",
            "why": "reads the process table through ps(1), which any user may do",
            "how": None,
        },
        {
            "plane": "shadow egress (B)",
            "needs": "root, for machine-wide attribution",
            "probe": "root",
            "why": (
                "unprivileged lsof returns only this user's sockets, so other users' "
                "egress is invisible rather than merely unattributed"
            ),
            "how": "run the gateway as root (the packaged LaunchDaemon already does)",
        },
        {
            "plane": "shadow egress (B), DNS naming",
            "needs": "root, for /dev/bpf",
            "probe": "root",
            "why": (
                "naming a peer from the answer this host resolved is a direct "
                "observation; without it peers are named by reverse DNS, less "
                "confidently"
            ),
            "how": (
                "run the gateway as root, or turn DNS capture off: "
                "defenseclaw agent discovery runtime enable --no-dns-capture"
            ),
        },
        {
            "plane": "agent actions (C)",
            "needs": "root AND Full Disk Access",
            "probe": "darwin_fda",
            "why": (
                "Endpoint Security refuses a client without the TCC grant, and "
                "refuses it for the *responsible* process -- the terminal or "
                "daemon that launched the gateway, not the gateway binary"
            ),
            "how": (
                "System Settings > Privacy & Security > Full Disk Access, add the "
                "process that launches the gateway. Managed installs ship this as "
                "an MDM PPPC profile"
            ),
        },
    ],
    "linux": [
        {
            "plane": "inference heartbeat (A)",
            "needs": "nothing",
            "why": "reads /proc, which is world-readable for process stat",
            "how": None,
        },
        {
            "plane": "shadow egress (B)",
            "needs": "root or CAP_DAC_READ_SEARCH, for machine-wide attribution",
            "probe": "cap_dac",
            "why": (
                "/proc/net/tcp lists every connection to anyone, but the "
                "/proc/<pid>/fd links that attribute a socket to a process are "
                "readable only by the owner or root"
            ),
            "how": "run the gateway as root, or grant CAP_DAC_READ_SEARCH",
        },
        {
            "plane": "shadow egress (B), DNS naming",
            "needs": "CAP_NET_RAW",
            "probe": "cap_net_raw",
            "why": "AF_PACKET capture needs it; without it peers fall back to reverse DNS",
            "how": "setcap cap_net_raw+ep on the gateway, or run it as root",
        },
        {
            "plane": "agent actions (C), process events",
            "needs": "CAP_NET_ADMIN",
            "probe": "cap_net_admin",
            "why": (
                "the cn_proc netlink connector refuses a subscriber without it "
                "(the bind fails with EPERM), so Plane C sees no exec or exit "
                "events, including the short-lived processes the /proc poll misses"
            ),
            "how": "run the gateway as root, or grant CAP_NET_ADMIN",
        },
        {
            "plane": "agent actions (C), file events",
            "needs": "CAP_SYS_ADMIN",
            "probe": "cap_sys_admin",
            "why": (
                "fanotify needs it. Without it credential reads are inferred from "
                "argv instead of observed, which sees the command but not the read"
            ),
            "how": "run the gateway as root, or grant CAP_SYS_ADMIN",
        },
        {
            "plane": "agent actions (C), Tetragon",
            "needs": "nothing",
            "info": True,
            "why": (
                "per-user installs do not connect to Tetragon: its socket is root-only "
                "and grants kernel policy control. The enterprise sensor helper uses it "
                "on managed Linux hosts"
            ),
            "how": None,
        },
    ],
    "windows": [
        {
            "plane": "inference heartbeat (A)",
            "needs": "nothing for this user's processes; elevation for all",
            "probe": "root",
            "why": "OpenProcess on another user's process needs an elevated token",
            "how": "run the gateway elevated",
        },
        {
            "plane": "shadow egress (B)",
            "needs": "elevated token",
            "probe": "root",
            "why": "GetExtendedTcpTable returns owning pids machine-wide only when elevated",
            "how": "run the gateway elevated",
        },
        {
            "plane": "agent actions (C), process and identity events",
            "needs": "elevated token AND Advanced Audit Policy",
            "probe": "win_audit_proc",
            "why": "the Security channel carries nothing until the subcategories are on",
            "how": (
                'auditpol /set /subcategory:"Process Creation" /success:enable '
                "/failure:enable   (also User Account Management, Sensitive "
                "Privilege Use)"
            ),
        },
        {
            "plane": "agent actions (C), command lines",
            "needs": "the separate command-line audit policy",
            "probe": "win_cmdline",
            "why": (
                "without it lineage still works and every argument-vector tactic "
                "goes undetected, which is most of them"
            ),
            "how": (
                "reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
                "\\Policies\\System\\Audit /v "
                "ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f"
            ),
        },
        {
            "plane": "agent actions (C), file events",
            "needs": "a SACL on each audited object",
            "why": (
                "event 4663 is only emitted for objects with an audit ACE, so "
                "credential reads and persistence writes are not observable without one"
            ),
            "how": "set an audit ACE on the credential paths you care about",
        },
    ],
}


def _evaluate_grant(probe: str | None, for_this_host: bool) -> bool | None:
    """Resolve a grant's current state, or None when it cannot be known.

    Unknown is a real answer and is reported as such. Telling an operator a
    grant is missing when it is merely unverifiable sends them to change
    something that was already correct, which is worse than saying so.
    """
    if not probe or not for_this_host:
        return None
    if probe == "root":
        return _probe_root()
    if probe == "darwin_fda":
        granted = _probe_full_disk_access()
        if granted is None:
            return None
        return bool(granted and _probe_root())
    if probe == "cap_dac":
        return _probe_linux_capability("CAP_DAC_READ_SEARCH")
    if probe == "cap_net_admin":
        return _probe_linux_capability("CAP_NET_ADMIN")
    if probe == "cap_net_raw":
        return _probe_linux_capability("CAP_NET_RAW")
    if probe == "cap_sys_admin":
        return _probe_linux_capability("CAP_SYS_ADMIN")
    if probe == "win_audit_proc":
        return _probe_windows_audit("Process Creation")
    if probe == "win_cmdline":
        return _probe_windows_cmdline_audit()
    return None


# _GRANT_PLANS are the commands that close a gap, per OS.
#
# Every one is idempotent, scoped to exactly what a plane needs, and printed
# before it runs. None of them widens anything beyond the requirement it
# names -- notably there is no blanket SACL on Windows, because auditing
# every object on a filesystem to catch credential reads would generate far
# more exposure than the detection is worth.
#
# macOS is absent on purpose. Its remaining grant is Full Disk Access, which
# TCC does not let any process grant to itself or to another, at any
# privilege level. The command opens the exact settings pane instead and
# waits for the operator, which is the whole of what is achievable.
_LINUX_GRANT_CAPS = "cap_dac_read_search,cap_net_admin,cap_net_raw,cap_sys_admin+ep"

_WINDOWS_AUDIT_SUBCATEGORIES = (
    "Process Creation",
    "User Account Management",
    "Sensitive Privilege Use",
)

_WINDOWS_AUDIT_REG_KEY = (
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
)


def _linux_grant_commands(binary: str, revert: bool) -> list[list[str]]:
    if revert:
        return [["setcap", "-r", binary]]
    return [["setcap", _LINUX_GRANT_CAPS, binary]]


def _windows_grant_commands(revert: bool) -> list[list[str]]:
    setting = "disable" if revert else "enable"
    commands = [
        ["auditpol", "/set", f"/subcategory:{name}",
         f"/success:{setting}", f"/failure:{setting}"]
        for name in _WINDOWS_AUDIT_SUBCATEGORIES
    ]
    commands.append([
        "reg", "add", _WINDOWS_AUDIT_REG_KEY,
        "/v", "ProcessCreationIncludeCmdLine_Enabled",
        "/t", "REG_DWORD", "/d", "0" if revert else "1", "/f",
    ])
    return commands


def _render_command(command: list[str]) -> str:
    return " ".join(part if " " not in part else f'"{part}"' for part in command)


def _run_grant_commands(commands: list[list[str]], *, elevate: bool) -> int:
    """Run the grant commands, returning how many failed."""
    import subprocess  # noqa: PLC0415 - only needed on this path

    from defenseclaw import ux

    failed = 0
    for command in commands:
        runnable = command
        if elevate and sys.platform != "win32":
            # -n so a host with no cached credential fails loudly instead of
            # blocking on a prompt nobody is watching.
            runnable = ["sudo", "-n", *command]
        try:
            completed = subprocess.run(
                runnable, capture_output=True, text=True, timeout=60, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:  # noqa: BLE001
            ux.warn(f"{_render_command(command)}: {exc}", indent="    ")
            failed += 1
            continue
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip().splitlines()
            reason = detail[0] if detail else f"exit {completed.returncode}"
            ux.warn(f"{_render_command(command)}: {reason}", indent="    ")
            failed += 1
            continue
        ux.ok(_render_command(command), indent="    ")
    return failed


def _open_full_disk_access_pane() -> None:
    """Open the Full Disk Access pane, which is as far as automation goes."""
    import subprocess  # noqa: PLC0415 - only needed on this path

    from defenseclaw import ux

    target = (
        "x-apple.systempreferences:com.apple.preference.security"
        "?Privacy_AllFiles"
    )
    try:
        subprocess.run(["open", target], capture_output=True, timeout=15, check=False)
        ux.ok("opened Privacy & Security > Full Disk Access", indent="    ")
    except (OSError, subprocess.SubprocessError) as exc:  # noqa: BLE001
        ux.warn(f"could not open System Settings: {exc}", indent="    ")
    ux.subhead(
        "Add the process that launches the gateway -- the terminal or the "
        "daemon, not the gateway binary. TCC grants to the responsible "
        "process, and no privilege level can set this for you.",
        indent="    ",
    )


@discovery_runtime.command("permissions")
@click.option("--json", "as_json", is_flag=True, help="Output the grants as JSON.")
@click.option("--os", "target_os",
              type=click.Choice(["darwin", "linux", "windows"]),
              default=None, help="Report for another OS instead of this one.")
@click.option("--grant", is_flag=True,
              help="Apply the grants this host is missing. Shows every command first.")
@click.option("--revert", is_flag=True,
              help="Undo what --grant applied.")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@pass_ctx
def runtime_permissions(
    app: AppContext,
    as_json: bool,
    target_os: str | None,
    grant: bool,
    revert: bool,
    yes: bool,
) -> None:
    """What each runtime plane needs, and how to grant it.

    Answerable before anything is running, which is the point: an operator
    installing DefenseClaw needs to know what to grant up front, and
    'runtime selftest' can only explain a gateway that is already up.
    """
    from defenseclaw import ux

    resolved = target_os or sys.platform
    if resolved.startswith("linux"):
        resolved = "linux"
    elif resolved == "win32":
        resolved = "windows"
    grants = _RUNTIME_GRANTS.get(resolved)
    if grants is None:
        raise SystemExit(f"no permission guidance for {resolved}")

    for_this_host = target_os is None
    dns_capture_on = True
    if for_this_host:
        try:
            dns_capture_on = bool(
                _load_config_best_effort(app).ai_discovery.runtime.dns_capture
            )
        except AttributeError:
            dns_capture_on = True
    evaluated = []
    for entry in grants:
        if entry["needs"] == "nothing":
            # Nothing to grant is not an unknown. Rendering it as one would
            # bury the entries that do need action among ones that never will.
            state: bool | None = True
        else:
            state = _evaluate_grant(entry.get("probe"), for_this_host)  # type: ignore[arg-type]
        item = {**entry, "granted": state}
        if not dns_capture_on and "DNS naming" in str(entry["plane"]):
            # dns_capture is off, so nothing is asking for this grant. Calling
            # it missing would send the operator to grant something unused.
            item["off"] = True
        evaluated.append(item)

    if as_json:
        click.echo(json.dumps(
            {"os": resolved, "checked_this_host": for_this_host, "grants": evaluated},
            indent=2, sort_keys=True,
        ))
        return

    ux.section(f"AI discovery runtime permissions ({resolved})")
    ux.subhead(
        "Every plane runs without these and reports what it cannot see. "
        "Granting them is how the coverage gets complete, not how it starts.",
        indent="  ",
    )
    missing = 0
    for entry in evaluated:
        # Deliberately not named `grant`: that is the flag parameter, and
        # shadowing it left the loop's last dict bound to the name, so the
        # command believed --grant had been passed on every invocation.
        state = entry["granted"]
        if entry.get("info"):
            # Nothing to grant and nothing missing: a fact about this
            # platform an operator would otherwise go looking for.
            ux.subhead(f"[info] {entry['plane']}", indent="  ")
            ux.subhead(str(entry["why"]), indent="    ")
            continue
        if entry.get("off"):
            ux.subhead(f"[off] {entry['plane']}", indent="  ")
            ux.subhead(
                "dns_capture is off, so peers are named by reverse DNS. To name them "
                "directly: defenseclaw agent discovery runtime enable --dns-capture "
                f"(needs {entry['needs']})",
                indent="    ",
            )
            continue
        if state is True:
            mark = "[granted]"
        elif state is False:
            mark = "[MISSING]"
            missing += 1
        else:
            mark = "[unknown]"
        ux.subhead(f"{mark} {entry['plane']}", indent="  ")
        ux.subhead(f"needs: {entry['needs']}", indent="    ")
        ux.subhead(f"why:   {entry['why']}", indent="    ")
        if entry["how"] and state is not True:
            ux.subhead(f"grant: {entry['how']}", indent="    ")
    if for_this_host:
        if missing:
            ux.warn(f"{missing} grant(s) missing on this host", indent="  ")
        else:
            ux.ok("nothing this check can see is missing", indent="  ")
        ux.subhead(
            "An [unknown] is not a failure: it is a grant this process cannot "
            "verify from where it is running, and reporting it as missing "
            "would send you to change something already correct.",
            indent="  ",
        )
    ux.subhead(
        "In a managed enterprise install the gateway is deliberately "
        "de-privileged and a separate sensor helper holds these instead; see "
        "the AI Discovery docs.",
        indent="  ",
    )

    if not (grant or revert):
        return
    if not for_this_host:
        raise SystemExit("--grant and --revert only apply to the host you are on")
    _apply_grants(resolved, revert=revert, assume_yes=yes)


def _apply_grants(resolved: str, *, revert: bool, assume_yes: bool) -> None:
    """Apply, or undo, the grants that can be automated on this host.

    Everything here changes privileged machine state, so it prints the exact
    commands first and asks. An operator who cannot see what is about to run
    cannot consent to it, and these are not changes to discover afterwards.
    """
    from defenseclaw import ux
    from defenseclaw.gateway import resolve_gateway_binary

    verb = "revert" if revert else "grant"
    ux.section(f"AI discovery runtime permissions: {verb}")

    commands: list[list[str]] = []
    elevate = False
    manual: list[str] = []

    if resolved == "linux":
        binary = resolve_gateway_binary()
        if not binary:
            raise SystemExit(
                "cannot find defenseclaw-gateway on PATH; capabilities attach to "
                "the binary, so there is nothing to grant them to")
        commands = _linux_grant_commands(binary, revert)
        # _probe_root rather than os.geteuid: that name does not exist on
        # Windows, and this function is reachable there -- both from the
        # tests that assert the Linux plan and from anyone diagnosing a
        # cross-platform deployment. Unknown privilege elevates, because
        # attempting sudo and being refused is recoverable while silently
        # skipping it produces a grant that did not happen.
        elevate = _probe_root() is not True
    elif resolved == "windows":
        commands = _windows_grant_commands(revert)
        if _probe_root() is False:
            raise SystemExit(
                "machine-wide audit policy needs an elevated token; re-run this "
                "from an elevated prompt")
    elif resolved == "darwin":
        # Root is a matter of how the gateway is launched, not something to
        # set here, and Full Disk Access cannot be granted by any process.
        manual.append(
            "run the gateway as root -- the packaged LaunchDaemon already does")
        if not revert:
            manual.append("grant Full Disk Access, opened below")

    if not commands and not manual:
        ux.ok("nothing to do on this platform", indent="  ")
        return

    if commands:
        ux.subhead("These commands will run:", indent="  ")
        for command in commands:
            prefix = "sudo " if elevate and sys.platform != "win32" else ""
            ux.subhead(f"{prefix}{_render_command(command)}", indent="    ")
    for note in manual:
        ux.subhead(f"manual: {note}", indent="    ")

    if commands and not assume_yes and not click.confirm(
        f"Apply {len(commands)} change(s) to this machine?", default=False,
    ):
        raise SystemExit(1)

    failed = _run_grant_commands(commands, elevate=elevate) if commands else 0

    if resolved == "darwin" and not revert:
        _open_full_disk_access_pane()

    if failed:
        raise SystemExit(
            f"{failed} of {len(commands)} change(s) failed; nothing was retried "
            "and the rest were applied. Re-run to see the current state")
    if commands:
        ux.ok(f"{len(commands)} change(s) applied", indent="  ")
    ux.subhead(
        "Re-run 'defenseclaw agent discovery runtime permissions' to confirm, "
        "and restart the gateway so the planes pick the new privilege up.",
        indent="  ",
    )


@discovery_runtime.command("scan")
@click.option("--json", "as_json", is_flag=True, help="Output the poll result as JSON.")
@_runtime_gateway_options
@pass_ctx
def runtime_scan(
    app: AppContext,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """Poll the runtime planes immediately."""
    from defenseclaw import ux

    payload = _runtime_snapshot(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
        refresh=True,
    )
    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    ux.section("AI discovery runtime scan")
    ux.ok(f"poll complete: {len(payload.get('findings') or [])} finding(s)", indent="  ")
    _render_coverage(payload)


@discovery_runtime.command("enable")
@click.option("--enable-host-plane/--no-enable-host-plane", default=None,
              help="Kernel process, file, and identity events. Needs elevated privilege.")
@click.option("--enable-runtime-visibility/--no-enable-runtime-visibility", default=None,
              help="Select agent runtime visibility (Plane D). Omit to keep the current setting.")
@click.option("--dns-capture/--no-dns-capture", default=None,
              help="Passive DNS observation so peers are named rather than inferred.")
@click.option("--poll-interval-s", type=click.IntRange(*_RUNTIME_POLL_INTERVAL_S_RANGE),
              default=None, help="Seconds between polls.")
@click.option("--min-risk-to-report", type=click.IntRange(*_RUNTIME_MIN_RISK_RANGE),
              default=None, help="Reporting floor: the score a finding must reach to be reported.")
@click.option("--restart/--no-restart", default=True, help="Restart the gateway to apply.")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@pass_ctx
def runtime_enable(
    app: AppContext,
    enable_host_plane: bool | None,
    enable_runtime_visibility: bool | None,
    dns_capture: bool | None,
    poll_interval_s: int | None,
    min_risk_to_report: int | None,
    restart: bool,
    yes: bool,
) -> None:
    """Turn on the runtime planes."""
    _apply_runtime_settings(
        app,
        enabled=True,
        enable_host_plane=enable_host_plane,
        enable_runtime_visibility=enable_runtime_visibility,
        dns_capture=dns_capture,
        poll_interval_s=poll_interval_s,
        min_risk_to_report=min_risk_to_report,
        restart=restart,
        yes=yes,
        action="enable",
    )


@discovery_runtime.command("disable")
@click.option("--restart/--no-restart", default=True, help="Restart the gateway to apply.")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@pass_ctx
def runtime_disable(app: AppContext, restart: bool, yes: bool) -> None:
    """Turn off the runtime planes. Recorded findings are preserved."""
    _apply_runtime_settings(
        app, enabled=False, enable_host_plane=None, enable_runtime_visibility=None, dns_capture=None,
        poll_interval_s=None, min_risk_to_report=None,
        restart=restart, yes=yes, action="disable",
    )


def _apply_runtime_settings(
    app: AppContext,
    *,
    enabled: bool,
    enable_host_plane: bool | None,
    enable_runtime_visibility: bool | None,
    dns_capture: bool | None,
    poll_interval_s: int | None,
    min_risk_to_report: int | None,
    restart: bool,
    yes: bool,
    action: str,
) -> None:
    """Preview, confirm, persist, restart -- the same shape as ``discovery enable``."""
    from defenseclaw import ux

    cfg = _require_loaded_config(app)
    runtime = cfg.ai_discovery.runtime

    changes: list[tuple[str, object, object]] = []

    def stage(field: str, value: object) -> None:
        if value is None:
            return
        current = getattr(runtime, field)
        if current != value:
            changes.append((field, current, value))
            setattr(runtime, field, value)

    stage("enabled", enabled)
    if enabled:
        host_plane_requested = _runtime_host_plane_requested(runtime, enable_host_plane)
        desired_planes = runtime_planes_for_enable(
            runtime, host_plane=host_plane_requested, runtime_visibility=enable_runtime_visibility
        )
        stage("planes", desired_planes)
        stage("enable_host_plane", host_plane_requested)
    stage("dns_capture", dns_capture)
    stage("poll_interval_s", poll_interval_s)
    stage("min_risk_to_report", min_risk_to_report)

    ux.section(f"AI discovery runtime {action}")
    if not changes:
        ux.ok("no configuration changes needed", indent="  ")
    else:
        for field, before, after in changes:
            ux.subhead(_runtime_change_line(field, before, after), indent="  ")
        if runtime.enable_host_plane:
            ux.warn(
                "the host plane reads kernel process, file, and identity events. Every "
                "signal it raises is gated on an AI agent in the process lineage.",
                indent="  ",
            )
        if not yes and not click.confirm("Apply these changes?", default=True):
            raise SystemExit(1)
        try:
            cfg.save()
        except Exception as exc:  # noqa: BLE001 - surfaced verbatim to the operator
            raise SystemExit(f"failed to save config: {exc}") from exc
        ux.ok("configuration saved", indent="  ")

    if not changes:
        return

    if not restart:
        ux.subhead(
            "--no-restart specified: the setting is saved but the running gateway keeps "
            "its current planes until you restart it "
            "('defenseclaw-gateway restart').",
            indent="  ",
        )
        return

    # Same restart path the sibling `agent discovery enable/disable` commands
    # use. Printing instructions instead would make --restart, which is on by
    # default, silently mean --no-restart: enabling would not start collecting
    # and, worse, disabling would leave the planes reading argv and sockets.
    from defenseclaw.commands import cmd_setup

    connectors = _resolve_connectors_for_restart(cfg)
    connector = _resolve_connector_for_restart(cfg)
    if connector not in connectors:
        connector = connectors[0] if connectors else ""
    try:
        cmd_setup._restart_services(
            cfg.data_dir,
            cfg.gateway.host,
            cfg.gateway.port,
            connector=connector,
            connectors=connectors,
        )
    except cmd_setup._OpenClawGatewayNotRunning:
        # GAP-2548: defenseclaw-gateway, which runs the runtime planes,
        # restarted fine; only OpenClaw's own gateway is down. That does not
        # stop the planes, so this is not a failed restart.
        ux.warn(
            "The OpenClaw gateway is not running, so OpenClaw traffic is not guarded "
            "until you start it: 'openclaw gateway run'.",
            indent="  ",
        )
    except Exception as exc:  # noqa: BLE001 - the config is already saved
        ux.err(f"Gateway restart failed: {exc}", indent="  ")
        ux.subhead(
            "The configuration is saved. Restart the gateway to apply it: "
            "'defenseclaw-gateway restart'.",
            indent="    ",
        )
        raise SystemExit(1) from exc
    if runtime.enabled:
        ux.ok("Sidecar restarted; the runtime planes are live.", indent="  ")
    else:
        ux.ok("Sidecar restarted; the runtime planes are stopped.", indent="  ")


def _normalize_scan_roots(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


# ---------------------------------------------------------------------------
# Shared mutation pipeline for ``agent discovery enable`` / ``setup``.
#
# Both flows end up writing ``cfg.ai_discovery.*`` and bouncing the
# gateway. The flag-driven enable path and the interactive setup path
# both feed into the same trio of helpers below so:
#
#   1. The diff displayed to the operator is identical regardless of
#      whether they typed ``--scan-interval-min 10`` or answered "10"
#      at the prompt.
#   2. Audit-log lines have the same shape.
#   3. A future test can pin the contract by stubbing one helper
#      instead of two parallel code paths.
# ---------------------------------------------------------------------------


def _build_discovery_overrides(
    *,
    mode: str | None = None,
    scan_roots: str | list[str] | None = None,
    scan_interval_min: int | None = None,
    process_interval_s: int | None = None,
    max_files_per_scan: int | None = None,
    max_file_bytes: int | None = None,
    include_shell_history: bool | None = None,
    include_package_manifests: bool | None = None,
    include_env_var_names: bool | None = None,
    include_network_domains: bool | None = None,
    lookup_model_provenance_online: bool | None = None,
    allow_workspace_signatures: bool | None = None,
    store_raw_local_paths: bool | None = None,
    ide_inventory: str | None = None,
) -> dict[str, Any]:
    """Collect non-None overrides into a stable, ordered mapping.

    ``None`` is the "leave as-is" sentinel — Click default of ``None``
    on every flag means an unset flag never clobbers existing config.
    Returning a dict (not kwargs) keeps the call sites symmetrical and
    lets the diff helper iterate keys deterministically. Order is
    fixed so the diff output is the same shape for the same input on
    every run; reviewers reading two log lines side-by-side don't
    have to debug a dict-iteration reordering.
    """
    overrides: dict[str, Any] = {}
    if mode is not None:
        overrides["mode"] = mode
    if scan_roots is not None:
        overrides["scan_roots"] = (
            list(scan_roots) if isinstance(scan_roots, list)
            else _normalize_scan_roots(scan_roots)
        )
    if scan_interval_min is not None:
        overrides["scan_interval_min"] = int(scan_interval_min)
    if process_interval_s is not None:
        overrides["process_interval_s"] = int(process_interval_s)
    if max_files_per_scan is not None:
        overrides["max_files_per_scan"] = int(max_files_per_scan)
    if max_file_bytes is not None:
        overrides["max_file_bytes"] = int(max_file_bytes)
    if include_shell_history is not None:
        overrides["include_shell_history"] = bool(include_shell_history)
    if include_package_manifests is not None:
        overrides["include_package_manifests"] = bool(include_package_manifests)
    if include_env_var_names is not None:
        overrides["include_env_var_names"] = bool(include_env_var_names)
    if include_network_domains is not None:
        overrides["include_network_domains"] = bool(include_network_domains)
    if lookup_model_provenance_online is not None:
        overrides["lookup_model_provenance_online"] = bool(
            lookup_model_provenance_online
        )
    if allow_workspace_signatures is not None:
        overrides["allow_workspace_signatures"] = bool(allow_workspace_signatures)
    if store_raw_local_paths is not None:
        overrides["store_raw_local_paths"] = bool(store_raw_local_paths)
    if ide_inventory is not None:
        overrides["ide_inventory"] = ide_inventory
    return overrides


def _discovery_runtime(ad: Any) -> AIRuntimeConfig:
    """Return the AI discovery runtime block, creating one if missing."""

    runtime = getattr(ad, "runtime", None)
    if isinstance(runtime, AIRuntimeConfig):
        return runtime
    created = AIRuntimeConfig()
    if runtime is not None:
        for field_name in ("enabled", "planes", "enable_host_plane", "enable_file_drop_detection"):
            if hasattr(runtime, field_name):
                setattr(created, field_name, getattr(runtime, field_name))
    try:
        ad.runtime = created
    except Exception:  # noqa: BLE001 - fixtures may be read-only namespaces
        pass
    return created


# Plain names for the AI Discovery runtime planes.
_RUNTIME_PLANE_NAMES = {
    "a": "A inference heartbeat",
    "b": "B per-process egress",
    "c": "C agent actions",
    "d": "D agent runtime visibility",
}


def _on_off(value: object) -> str:
    return "on" if value else "off"


def _runtime_planes_phrase(planes: object) -> str:
    names = [
        _RUNTIME_PLANE_NAMES.get(str(plane).strip().lower(), str(plane))
        for plane in (planes or [])  # type: ignore[union-attr]
    ]
    return ", ".join(names) if names else "none"


def _runtime_change_line(field: str, before: object, after: object) -> str:
    """One preview line for a runtime-plane config change, in plain words."""
    if field == "enabled":
        return f"Runtime monitoring: {_on_off(before)} → {_on_off(after)}"
    if field == "planes":
        return f"Runtime planes: {_runtime_planes_phrase(before)} → {_runtime_planes_phrase(after)}"
    if field == "enable_host_plane":
        return f"Plane C (agent actions, kernel events): {_on_off(before)} → {_on_off(after)}"
    if field == "dns_capture":
        return f"DNS capture: {_on_off(before)} → {_on_off(after)}"
    return f"{field}: {before!r} → {after!r}"


def _runtime_planes_saved_phrase(planes: list[str]) -> str:
    return f"runtime planes on: {_runtime_planes_phrase(planes)}"


def _preview_runtime_planes(
    ad: Any, *, enable_host_plane: bool | None
) -> list[tuple[str, object, object]]:
    """Diff the requested runtime planes without mutating the live config."""

    runtime = getattr(ad, "runtime", None)
    host_plane_requested = _runtime_host_plane_requested(runtime, enable_host_plane)
    if runtime is None:
        return [
            ("enabled", False, True),
            ("planes", [], list(FULL_RUNTIME_PLANES if host_plane_requested else USER_RUNTIME_PLANES)),
            ("enable_host_plane", False, host_plane_requested),
        ]
    probe = AIRuntimeConfig(
        enabled=bool(getattr(runtime, "enabled", False)),
        planes=list(getattr(runtime, "planes", []) or []),
        enable_host_plane=bool(getattr(runtime, "enable_host_plane", False)),
    )
    if host_plane_requested:
        return enable_all_runtime_planes(probe)
    return enable_user_runtime_planes(probe)


def _apply_runtime_planes(
    ad: Any, *, enable_host_plane: bool | None
) -> list[tuple[str, object, object]]:
    """Turn on the requested runtime planes on the live config and return the diff."""

    runtime = _discovery_runtime(ad)
    if _runtime_host_plane_requested(runtime, enable_host_plane):
        return enable_all_runtime_planes(runtime)
    return enable_user_runtime_planes(runtime)


def _runtime_host_plane_requested(runtime: Any, requested: bool | None) -> bool:
    """Resolve an explicit Plane C flag or preserve a complete prior opt-in."""

    if requested is not None:
        return requested
    if runtime is None:
        return False
    planes = {str(plane).strip().lower() for plane in (getattr(runtime, "planes", None) or [])}
    return bool(getattr(runtime, "enable_host_plane", False) and "c" in planes)


def _preview_discovery_changes(
    ad: Any,
    overrides: dict[str, Any],
) -> list[tuple[str, Any, Any]]:
    """Return a list of (label, before, after) tuples for the diff line.

    Skips no-op overrides (where the value already matches the on-disk
    config). The label ordering matches ``_build_discovery_overrides``
    so a reader scanning a transcript can correlate entries by row.
    Lists are compared element-wise after the ``_normalize_scan_roots``
    pass so " ~ , /workspace" is detected as a no-op against ["~",
    "/workspace"].
    """
    diff: list[tuple[str, Any, Any]] = []
    for key, after in overrides.items():
        before = getattr(ad, key, None)
        if isinstance(before, list) and isinstance(after, list):
            if list(before) == list(after):
                continue
        elif before == after:
            continue
        diff.append((key, before, after))
    return diff


def _apply_discovery_settings(ad: Any, overrides: dict[str, Any]) -> None:
    """Mutate the AIDiscoveryConfig dataclass in place.

    Kept tiny on purpose so tests can assert on either the diff
    helper or the applier independently. We never set ``enabled``
    here — the enable/disable commands own that flag explicitly.
    """
    for key, value in overrides.items():
        if key == "enabled":
            continue
        setattr(ad, key, value)


def _resolve_connector_for_restart(cfg: Any) -> str:
    """Return the active connector name in lower-kebab form.

    Mirrors :func:`cmd_guardrail._resolve_active_connector` so the
    restart helper teardowns/setups the configured adapter. A Config that
    explicitly reports no connector cannot fall through to a raw mode default.
    """
    configured = getattr(cfg, "has_connector_configured", None)
    if callable(configured) and not configured():
        return ""
    try:
        active = cfg.active_connector()
        if active:
            return normalize_connector(str(active))
    except Exception:
        pass
    gc = getattr(cfg, "guardrail", None)
    if gc is not None:
        connector = getattr(gc, "connector", "")
        if connector:
            return normalize_connector(str(connector))
    claw = getattr(cfg, "claw", None)
    if claw is not None:
        mode = getattr(claw, "mode", "")
        if mode:
            return normalize_connector(str(mode))
    return ""


def _resolve_connectors_for_restart(cfg: Any) -> list[str]:
    """Return the authoritative active connector roster for a restart.

    Config.active_connectors() is authoritative when present, including its
    explicit empty-list result for an unconfigured install. The singular
    resolver remains only as compatibility for older Config-like objects.
    """
    resolver = getattr(cfg, "active_connectors", None)
    if callable(resolver):
        try:
            raw_connectors = resolver()
        except Exception:
            pass
        else:
            roster: list[str] = []
            seen: set[str] = set()
            for raw in raw_connectors or []:
                connector = normalize_connector(str(raw))
                if not connector or connector in seen:
                    continue
                seen.add(connector)
                roster.append(connector)
            return roster

    connector = normalize_connector(_resolve_connector_for_restart(cfg))
    return [connector] if connector else []


def _gateway_running(app: AppContext) -> bool:
    """Whether this user's gateway is running (same probe as cmd_setup._is_pid_alive)."""
    from defenseclaw.process_liveness import pid_file_alive

    try:
        return pid_file_alive(gateway_pid_path(app.cfg.data_dir))
    except Exception:  # noqa: BLE001 - an unreadable PID file means "not running".
        return False


def _live_discovery_enabled(
    app: AppContext,
    *,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> bool | None:
    """Return the running gateway's ai_discovery state; None when it can't be read."""

    try:
        client = _usage_client(
            app,
            gateway_host=gateway_host,
            gateway_port=gateway_port,
            gateway_token_env=gateway_token_env,
        )
        payload = client.ai_usage()
    except Exception:  # noqa: BLE001 - best-effort probe; callers keep the old path.
        return None
    enabled = payload.get("enabled") if isinstance(payload, dict) else None
    return enabled if isinstance(enabled, bool) else None


def _trigger_post_enable_scan(
    app: AppContext,
    *,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """POST /api/v1/ai-usage/scan with bounded retries.

    The sidecar is in the middle of restarting when this is called, so
    a single shot would race with the listener bind. Retry a handful
    of times with a short backoff; surface the final failure as a
    warning rather than aborting — the user can always retry with
    ``defenseclaw agent usage --refresh``.
    """
    from defenseclaw import ux

    delays = (0.5, 1.0, 2.0, 3.0)
    last_err = ""
    discovery_off = False
    for delay in delays:
        time.sleep(delay)
        # Only the latest attempt can establish why the scan did not run.
        discovery_off = False
        try:
            client = _usage_client(
                app,
                gateway_host=gateway_host,
                gateway_port=gateway_port,
                gateway_token_env=gateway_token_env,
            )
            payload = client.scan_ai_usage()
            summary = payload.get("summary") or {}
            ux.ok(
                "Initial scan complete: "
                f"active={summary.get('active_signals', 0)} "
                f"new={summary.get('new_signals', 0)} "
                f"files={summary.get('files_scanned', 0)}",
                indent="  ",
            )
            return
        except (requests.ConnectionError, requests.Timeout) as exc:
            last_err = _sidecar_unavailable(exc)
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            last_err = f"sidecar rejected scan: HTTP {status}"
            # 503 is the endpoint's "AI discovery is off in this gateway".
            # The restart already waited for the new gateway, so a 503 that
            # survives the retries is a config disagreement, not a slow start.
            discovery_off = status == 503
            if not discovery_off:
                break
        except requests.RequestException as exc:
            last_err = f"sidecar request failed: {exc}"
            break
        except click.ClickException as exc:
            last_err = str(exc.message)
            break
    if discovery_off:
        ux.warn(
            "Could not run an initial scan: the restarted gateway reports AI "
            "discovery as disabled. Run 'defenseclaw agent discovery status' "
            "to compare the saved config with the gateway.",
            indent="  ",
        )
        return
    ux.warn(
        f"Could not run an initial scan ({last_err or 'sidecar unreachable'}). "
        "Re-run with 'defenseclaw agent usage --refresh' once the sidecar is up.",
        indent="  ",
    )


def _log_discovery_action(app: AppContext, *, action: str, details: str) -> None:
    """Best-effort audit-log of an AI-discovery toggle.

    Routes through the AppContext logger when available; tolerates
    pre-init contexts where ``app.logger`` is None (init flows reuse
    these commands).
    """
    logger = getattr(app, "logger", None)
    if logger is None:
        return
    try:
        # The gateway admits only registered audit actions, so the
        # toggle is recorded as config-update with the operation named
        # in the details (for example "ai_discovery-enable mode=...").
        logger.log_action("config-update", "config", f"{action} {details}")
    except Exception:
        # Audit failures must never block a config flip.
        pass


@agent.group("signatures")
def signatures() -> None:
    """Manage AI discovery signature packs."""


def _signature_catalog(cfg, disabled: list[str]):
    """Load the merged signature catalog the way ``signatures list`` shows it."""
    from defenseclaw.commands.cmd_status import _enterprise_profile

    secure_client = _enterprise_profile(cfg) == "secure_client"
    pins, require_pins = ai_signatures.pack_pins(cfg)
    configured = list(cfg.ai_discovery.signature_packs)
    if secure_client:
        # Secure Client v8 still discovers every pack in this directory. An
        # empty or absent directory is not an error there, so list the files
        # that exist instead of a pattern that must match.
        pack_dir = ai_signatures.signature_pack_dir(cfg.data_dir)
        configured[:0] = [str(path) for path in sorted(pack_dir.glob("*.json")) if path.is_file()]
    try:
        sigs, refused = ai_signatures.load_ai_signature_catalog(
            signature_packs=configured,
            allow_workspace_signatures=cfg.ai_discovery.allow_workspace_signatures,
            scan_roots=cfg.ai_discovery.scan_roots,
            disabled_signature_ids=disabled,
            pack_digests=pins,
            require_digests=require_pins,
            secure_client=secure_client,
        )
    except ai_signatures.SignaturePackError as exc:
        raise click.ClickException(str(exc)) from exc
    return sigs, refused


def _require_known_signature(cfg, normalized: str) -> None:
    """Refuse a signature ID that no loaded pack defines (GAP-0557)."""
    sigs, _ = _signature_catalog(cfg, [])
    if normalized not in {ai_signatures.normalize_signature_id(sig.id) for sig in sigs}:
        raise click.ClickException(
            f"unknown AI signature ID: {normalized}. Run 'defenseclaw agent signatures list "
            "--include-disabled' to find the ID."
        )


@signatures.command("list")
@click.option("--json", "as_json", is_flag=True, help="Output merged signatures as JSON.")
@click.option("--include-disabled", is_flag=True, help="Include configured disabled signatures.")
@pass_ctx
def signatures_list(app: AppContext, as_json: bool, include_disabled: bool) -> None:
    """List the merged AI discovery signature catalog."""
    cfg = _load_config_best_effort(app)
    from defenseclaw.commands.cmd_status import _enterprise_profile

    secure_client = _enterprise_profile(cfg) == "secure_client"
    disabled = [] if include_disabled else list(getattr(cfg.ai_discovery, "disabled_signature_ids", []) or [])
    sigs, refused = _signature_catalog(cfg, disabled)

    if as_json:
        payload = [asdict(sig) for sig in sigs]
        if secure_client:
            for sig in payload:
                for field in ai_signatures.IDE_INVENTORY_FIELDS:
                    sig.pop(field, None)
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        click.echo(_render_signatures_table(sigs).rstrip())
    # A pack that fails its pin is not loaded: its signatures are not listed.
    # Say so where the list is read (stderr keeps --json parseable).
    for pack in refused:
        click.echo(f"Not loaded: {pack.path}: {pack.reason}", err=as_json)


@signatures.command("validate")
@click.argument("pack_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Output validation details as JSON.")
def signatures_validate(pack_path: Path, as_json: bool) -> None:
    """Validate a signature pack without installing it."""
    try:
        sigs = ai_signatures.validate_signature_pack(pack_path)
    except ai_signatures.SignaturePackError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        payload = {"ok": True, "path": str(pack_path), "signatures": [asdict(sig) for sig in sigs]}
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    click.echo(f"Signature pack valid: {pack_path} ({len(sigs)} signatures)")


@signatures.command("install")
@click.argument("pack_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--replace", is_flag=True, help="Replace an installed pack with the same pack id.")
@pass_ctx
def signatures_install(app: AppContext, pack_path: Path, replace: bool) -> None:
    """Install a validated pack and configure it for standalone discovery."""
    from defenseclaw import config_writer
    from defenseclaw.commands.cmd_status import _enterprise_profile
    from defenseclaw.config import config_path_for_data_dir
    from defenseclaw.config import load as load_config

    cfg = _require_loaded_config(app)
    secure_client = _enterprise_profile(cfg) == "secure_client"
    if secure_client:
        # Match the v8 command: install into the directory without a config
        # write. The Secure Client gateway discovers that directory itself.
        try:
            legacy_packs = sorted(ai_signatures.signature_pack_dir(cfg.data_dir).glob("*.json"))
            dest = ai_signatures.install_signature_pack(
                pack_path, data_dir=cfg.data_dir, signature_packs=[str(path) for path in legacy_packs],
                replace=replace,
                secure_client=True,
            )
        except ai_signatures.SignaturePackError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Installed signature pack: {dest}")
        return

    config_path = config_path_for_data_dir(cfg.data_dir)
    try:
        # A managed refusal must happen before an existing pack is replaced.
        config_writer.refuse_when_managed(config_path)
        with config_writer.hold_lock(config_path):
            config_writer.refuse_when_managed(config_path)
            # The command may have loaded config before another install committed.
            # Read it again under the writer lock before checking and editing packs.
            current_cfg = load_config(data_dir=cfg.data_dir) if Path(config_path).is_file() else cfg
            configured = list(current_cfg.ai_discovery.signature_packs or [])
            dest = ai_signatures.signature_pack_destination(pack_path, current_cfg.data_dir)
            previous = dest.read_bytes() if dest.exists() else None
            previous_mode = dest.stat().st_mode & 0o777 if previous is not None else None
            dest = ai_signatures.install_signature_pack(
                pack_path, data_dir=current_cfg.data_dir, signature_packs=configured, replace=replace
            )
            original_pins = dict(current_cfg.ai_discovery.signature_pack_digests or {})
            try:
                if str(dest) not in configured:
                    current_cfg.ai_discovery.signature_packs = [*configured, str(dest)]
                pins = dict(original_pins)
                if str(dest) in pins:
                    pins[str(dest)] = "sha256:" + hashlib.sha256(dest.read_bytes()).hexdigest()
                    current_cfg.ai_discovery.signature_pack_digests = pins
                if str(dest) not in configured or str(dest) in pins:
                    current_cfg.save()
                app.cfg = current_cfg
            except Exception:
                if previous is None:
                    dest.unlink()
                else:
                    ai_signatures.restore_signature_pack(dest, previous, previous_mode)
                current_cfg.ai_discovery.signature_packs = configured
                current_cfg.ai_discovery.signature_pack_digests = original_pins
                raise
    except ai_signatures.SignaturePackError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Installed signature pack: {dest} (added to ai_discovery.signature_packs)")


@signatures.command("disable")
@click.argument("signature_id")
@pass_ctx
def signatures_disable(app: AppContext, signature_id: str) -> None:
    """Disable one signature id in ai_discovery.disabled_signature_ids."""
    cfg = _require_loaded_config(app)
    normalized = ai_signatures.normalize_signature_id(signature_id)
    if not normalized:
        raise click.ClickException("signature id must not be empty")
    disabled = list(getattr(cfg.ai_discovery, "disabled_signature_ids", []) or [])
    if normalized not in disabled:
        _require_known_signature(cfg, normalized)
        disabled.append(normalized)
        cfg.ai_discovery.disabled_signature_ids = sorted(disabled)
        cfg.save()
    click.echo(f"Disabled AI signature: {normalized}")


@signatures.command("enable")
@click.argument("signature_id")
@pass_ctx
def signatures_enable(app: AppContext, signature_id: str) -> None:
    """Re-enable one signature id previously disabled in config."""
    cfg = _require_loaded_config(app)
    normalized = ai_signatures.normalize_signature_id(signature_id)
    disabled = list(getattr(cfg.ai_discovery, "disabled_signature_ids", []) or [])
    if normalized in disabled:
        cfg.ai_discovery.disabled_signature_ids = [s for s in disabled if s != normalized]
        cfg.save()
    else:
        _require_known_signature(cfg, normalized)
    click.echo(f"Enabled AI signature: {normalized}")


def _load_config_best_effort(app: AppContext):
    cfg = getattr(app, "cfg", None)
    if cfg is not None:
        return cfg
    from defenseclaw import config as cfg_mod

    try:
        cfg = cfg_mod.load()
    except Exception:
        cfg = cfg_mod.default_config()
    app.cfg = cfg
    return cfg


def _apply_discovery_config_state(
    app: AppContext,
    disc: agent_discovery.AgentDiscovery,
) -> agent_discovery.AgentDiscovery:
    """Annotate discovery with active/mode state when config.yaml exists.

    ``agent discover`` remains safe before ``init``: a missing or invalid
    config simply leaves every connector inactive instead of manufacturing
    the default OpenClaw state.
    """
    cfg = getattr(app, "cfg", None)
    if cfg is None:
        from defenseclaw import config as cfg_mod  # noqa: PLC0415

        cfg_path = cfg_mod.default_data_path() / cfg_mod.CONFIG_FILE_NAME
        if not cfg_path.is_file():
            return disc
        try:
            # Discovery should not mix unrelated migration/deprecation prose
            # into its table or JSON output. Config loading is read-only here;
            # any warning remains available on commands that manage config.
            from contextlib import redirect_stderr  # noqa: PLC0415
            from io import StringIO  # noqa: PLC0415

            with redirect_stderr(StringIO()):
                cfg = cfg_mod.load()
        except Exception:
            return disc
    return agent_discovery.apply_config_state(disc, cfg)


def _require_loaded_config(app: AppContext):
    """Return ``app.cfg``, lazily loading the real ``config.yaml`` when missing.

    The ``agent`` Click group lives in :data:`defenseclaw.main.SKIP_LOAD_COMMANDS`
    so that pre-init commands like ``agent discover`` (which only touches
    the local agent inventory and never persists state) can run before
    the operator has even executed ``defenseclaw init``. The subcommands
    in :func:`discovery_enable` / :func:`discovery_disable` / :func:`discovery_status`,
    however, MUST read and write ``ai_discovery.*`` and would otherwise
    crash with ``AttributeError: 'NoneType' object has no attribute
    'ai_discovery'``.

    Unlike :func:`_load_config_best_effort` we deliberately do NOT fall
    back to :func:`config.default_config` when loading fails — these
    commands persist via ``cfg.save()``, and writing a synthesized
    default config under the operator's real ``~/.defenseclaw/`` would
    silently clobber connector / guardrail settings they rely on.
    Failing fast with a clear "run init first" message is the safer
    UX for toggle commands.
    """
    cfg = getattr(app, "cfg", None)
    if cfg is not None:
        from defenseclaw.config import is_current_schema

        if not is_current_schema(getattr(cfg, "_source_config_version", None)):
            raise click.ClickException(
                "This configuration was written by an older DefenseClaw — run 'defenseclaw migrate' first."
            )
        return cfg
    from defenseclaw import config as cfg_mod

    try:
        cfg_mod.require_v8_config()
        cfg = cfg_mod.load()
    except Exception as exc:
        raise click.ClickException(
            f"unable to load config (run 'defenseclaw init' first): {exc}"
        ) from exc
    app.cfg = cfg
    return cfg


def _render_signatures_table(sigs: list[ai_signatures.AISignature]) -> str:
    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        return _render_signatures_plain(sigs)

    from io import StringIO

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=120)
    table = Table(title=f"AI discovery signatures ({len(sigs)})")
    table.add_column("ID")
    table.add_column("Category")
    table.add_column("Product")
    table.add_column("Vendor")
    table.add_column("Confidence")
    table.add_column("Source")
    for sig in sorted(sigs, key=lambda s: (s.category, s.id)):
        table.add_row(sig.id, sig.category, sig.name, sig.vendor, f"{sig.confidence:.2f}", _source_label(sig.source))
    console.print(table)
    return stream.getvalue()


def _render_signatures_plain(sigs: list[ai_signatures.AISignature]) -> str:
    lines = [f"AI discovery signatures ({len(sigs)})"]
    for sig in sorted(sigs, key=lambda s: (s.category, s.id)):
        parts = [sig.id, sig.category, sig.name, sig.vendor, f"{sig.confidence:.2f}", _source_label(sig.source)]
        lines.append(" | ".join(parts))
    return "\n".join(lines) + "\n"


def _source_label(source: str) -> str:
    if source == "builtin":
        return source
    return os.path.basename(source)


def _emit_discovery_report(
    app: AppContext,
    report: dict[str, Any],
    *,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> dict[str, Any]:
    result = {"attempted": True, "emitted": False, "error": ""}
    host, port, token = _resolve_gateway_target(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    if not token:
        # GAP-1553: the token is created the first time the gateway starts.
        where = f" for {host}:{port}" if host and port else ""
        result["error"] = (
            f"no gateway token yet{where}; start the gateway with 'defenseclaw-gateway start' "
            "(it creates the token), then re-run"
        )
        return result

    try:
        client = OrchestratorClient(host=host, port=port, token=token, timeout=3)
        client.emit_agent_discovery(report)
        result["emitted"] = True
    except (requests.ConnectionError, requests.Timeout) as exc:
        result["error"] = _sidecar_unavailable(exc, host, port)
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        result["error"] = f"sidecar rejected discovery telemetry: HTTP {status}"
    except requests.RequestException as exc:
        result["error"] = f"sidecar request failed: {exc}"
    return result


def _usage_rejected(exc: requests.HTTPError) -> click.ClickException:
    """The error for an AI usage request the sidecar refused.

    A refresh with AI discovery off (503) does not get here: _usage_payload
    reads it as the disabled view, which says how to enable discovery
    (GAP-0150, GAP-0281).
    """
    response = exc.response
    status = response.status_code if response is not None else "unknown"
    return click.ClickException(f"sidecar rejected AI usage request: HTTP {status}")


def _sidecar_unavailable(exc: Exception, host: str | None = None, port: int | None = None) -> str:
    """A plain hint for an unreachable gateway instead of urllib3's text (GAP-1471)."""
    target = f"{host}:{port}" if host and port else ""
    if not target:
        url = getattr(getattr(exc, "request", None), "url", "") or ""
        from urllib.parse import urlparse  # noqa: PLC0415

        target = urlparse(url).netloc if url else ""
    where = f" on {target}" if target else ""
    if isinstance(exc, requests.Timeout) and not isinstance(exc, requests.ConnectTimeout):
        return f"the gateway{where} did not answer in time; check it with 'defenseclaw-gateway status'"
    return f"the gateway is not running{where}; start it with 'defenseclaw-gateway start'"


def _is_loopback_host(host: str) -> bool:
    """Return True when ``host`` is the local loopback interface.

    Mirrors the upgrade health-probe gate (``cmd_upgrade._is_loopback_host``):
    ``localhost`` and any loopback IP literal (IPv4 ``127.0.0.0/8`` or IPv6
    ``::1``) count as loopback; everything else — including ``0.0.0.0`` and
    DNS names — is treated as non-loopback so the bearer token is not leaked.
    """
    candidate = (host or "").strip().lower()
    if not candidate or candidate == "localhost":
        return True
    candidate = candidate.strip("[]")
    if candidate == "localhost":
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def _resolve_gateway_target(
    app: AppContext,
    *,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> tuple[str, int, str]:
    """Resolve (host, port, token) for sidecar/orchestrator calls.

    Token precedence mirrors :meth:`GatewayConfig.resolved_token`
    (Phase 1) so the CLI and the config object can never disagree on
    where credentials come from:

    1. ``--gateway-token-env`` CLI override → ``os.environ[<that>]``.
    2. Falls through to ``cfg.gateway.resolved_token()`` which itself
       checks ``cfg.gateway.token_env`` → ``DEFENSECLAW_GATEWAY_TOKEN``
       → ``cfg.gateway.token`` literal. ``OPENCLAW_GATEWAY_TOKEN`` is the
       OpenClaw credential and never the DefenseClaw token (R-TOK), so an
       override naming it, or a value equal to it, is not used.

    Returns the empty string for the token component when nothing is
    reachable; callers turn that into a friendly ClickException with
    remediation text (see ``_usage_client``).
    """
    host = gateway_host or "127.0.0.1"
    port = gateway_port or 18970
    from defenseclaw.config import OPENCLAW_GATEWAY_TOKEN_ENV, is_openclaw_gateway_token_env

    openclaw = os.environ.get(OPENCLAW_GATEWAY_TOKEN_ENV, "").strip()
    token = ""
    if gateway_token_env and not is_openclaw_gateway_token_env(gateway_token_env):
        token = os.environ.get(gateway_token_env, "")
        if openclaw and token.strip() == openclaw:
            token = ""

    cfg = getattr(app, "cfg", None)
    if cfg is None:
        try:
            from defenseclaw import config as cfg_mod

            cfg = cfg_mod.load()
        except Exception:
            cfg = None

    if cfg is not None:
        gw = getattr(cfg, "gateway", None)
        if gw is not None:
            host = gateway_host or getattr(gw, "host", "") or host
            port = gateway_port or int(getattr(gw, "api_port", 0) or port)
            if not token and hasattr(gw, "resolved_token"):
                token = gw.resolved_token()

    # Last-resort safety net: even when no Config object is reachable
    # (e.g. early-boot smoke tests, doctor pre-config) we still want
    # `defenseclaw agent usage` to succeed if the Go gateway has
    # written its token to the environment. Mirrors the auto-detect
    # ladder in GatewayConfig.resolved_token so the two stay in sync.
    # SecretRef text an earlier build saved as a token is never one (#1404).
    from defenseclaw.connector_paths import is_secret_ref_text

    fallback = os.environ.get("DEFENSECLAW_GATEWAY_TOKEN", "")
    if not token and not is_secret_ref_text(fallback) and not (openclaw and fallback.strip() == openclaw):
        token = fallback

    # The gateway bearer token authenticates to the *local* sidecar. Only
    # ever attach it to a loopback target: a non-loopback ``gw.host`` (a
    # hostile/typo'd config or a hijacked DNS name) would otherwise receive
    # the credential. Drop it so ``_usage_client`` fails closed with a
    # remediation message instead of leaking the token off-box (F-0261).
    if token and not _is_loopback_host(host):
        token = ""

    return host, port, token


def _usage_client(
    app: AppContext,
    *,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> OrchestratorClient:
    host, port, token = _resolve_gateway_target(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    if not token:
        raise click.ClickException(_format_missing_token_error(app))
    return OrchestratorClient(host=host, port=port, token=token, timeout=5)


def _format_missing_token_error(app: AppContext) -> str:
    """Build the operator-facing 'gateway token unavailable' message.

    The pre-fix error was a 3-word string with zero remediation; this
    builds a 3-line message that tells the operator exactly which
    var to set, where it should live, and which one-liner generates
    or persists it. Mirrors the Go gateway's first-boot flow so the
    advice never drifts from what the gateway is actually doing.

    Why include the configured ``cfg.gateway.token_env``: helps the
    operator confirm whether the resolver is looking at the right var
    name. If it points at a custom var they don't recognise, that's
    a signal to re-check ``defenseclaw setup gateway``.

    Pulled into its own helper so Phase 5's regression test can lock
    the wording (presence of remediation hints) without bringing the
    whole click.ClickException raise path into the assertion.
    """
    from defenseclaw import config as config_module

    if not config_module.config_path().is_file():
        return "DefenseClaw is not initialized — run defenseclaw init first."

    configured_env = ""
    cfg = getattr(app, "cfg", None)
    gw = getattr(cfg, "gateway", None) if cfg is not None else None
    if gw is not None:
        configured_env = getattr(gw, "token_env", "") or ""

    configured_clause = (
        f" (cfg.gateway.token_env={configured_env!r})"
        if configured_env
        else ""
    )
    return (
        "gateway token unavailable — the sidecar API requires "
        f"DEFENSECLAW_GATEWAY_TOKEN{configured_clause}.\n"
        "Fix: run `defenseclaw-gateway start` (auto-generates the token "
        "on first boot, persisted to ~/.defenseclaw/.env), OR run "
        "`defenseclaw keys set DEFENSECLAW_GATEWAY_TOKEN <token>` to "
        "set it manually.\n"
        "Then re-run this command. See `defenseclaw doctor` for a "
        "deeper diagnostic if it still fails."
    )


# State weight for stable, "what's new first" sort order in both summary
# and detail views. ``new`` ranks above ``changed`` because that's what an
# operator most wants to triage; ``gone`` is last (and hidden by default).
_AI_USAGE_STATE_ORDER: dict[str, int] = {
    "new": 0,
    "changed": 1,
    "seen": 2,
    "active": 2,
    "gone": 3,
}


def _canonical_ai_usage_state(value: Any) -> str:
    """Normalize the former ``active`` spelling to the gateway's ``seen``.

    ``active`` shipped as the CLI filter spelling before the gateway snapshot
    contract settled on ``seen``. Normalizing both the requested state and the
    payload preserves old scripts and also lets current/legacy sidecars be
    queried with either spelling.
    """
    state = str(value or "").lower()
    return "seen" if state == "active" else state


def _filter_ai_usage_signals(
    signals: list[dict[str, Any]],
    *,
    states: tuple[str, ...],
    categories: tuple[str, ...],
    products: tuple[str, ...],
    show_gone: bool,
    components: tuple[str, ...] = (),
    sandboxes: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Apply the operator-supplied filters to the raw signal list.

    Filtering is intentionally done client-side: the sidecar already
    streamed everything it knows over a single ``GET /api/v1/ai-usage``
    call, so re-querying with different filters would only burn round
    trips. The matching rules:

    * ``states`` — exact, case-insensitive set membership after treating the
      former CLI spelling ``active`` as an alias for gateway state ``seen``.
      When empty, ``gone`` is suppressed unless ``show_gone`` is set; this is
      the "default == not-noisy" behavior the rest of the command relies on.
    * ``categories`` — exact, case-insensitive set membership against
      ``signal.category``.
    * ``products`` — case-insensitive **substring** match against
      ``signal.product``. Substring (not exact) so that operators can
      type ``--product claude`` and catch both ``Claude Code`` and
      ``Claude Desktop`` without memorising the exact catalog spelling.
    * ``components`` — case-insensitive substring match against
      ``signal.component.name`` or ``signal.model.id`` (then
      ``signal.product`` for legacy signatures that carry neither block). Lets the
      operator type ``--component openai`` and pick out every
      OpenAI-named SDK install across npm/pypi/go, or type a local model ID.
    * ``sandboxes`` — exact, case-insensitive match against
      ``signal.sandbox_name``: what AI discovery found inside those OpenShell
      sandboxes, and nothing found on this machine itself.
    """
    state_set = {_canonical_ai_usage_state(s) for s in states} if states else set()
    category_set = {c.lower() for c in categories} if categories else set()
    product_needles = [p.lower() for p in products] if products else []
    component_needles = [c.lower() for c in components] if components else []
    sandbox_set = {s.strip().lower() for s in sandboxes if s.strip()} if sandboxes else set()

    out: list[dict[str, Any]] = []
    for sig in signals or []:
        if sandbox_set and str(sig.get("sandbox_name") or "").lower() not in sandbox_set:
            continue
        state = _canonical_ai_usage_state(sig.get("state", ""))
        if state_set:
            if state not in state_set:
                continue
        elif state == "gone" and not show_gone:
            continue
        if category_set and str(sig.get("category", "")).lower() not in category_set:
            continue
        if product_needles:
            product = str(sig.get("product", "")).lower()
            if not any(needle in product for needle in product_needles):
                continue
        if component_needles:
            comp = _mapping_block(sig.get("component"))
            model = _mapping_block(sig.get("model"))
            comp_name = str(comp.get("name", "")).lower()
            model_id = str(model.get("id", "")).lower()
            haystack = " ".join(item for item in (comp_name, model_id) if item)
            if not haystack:
                haystack = str(sig.get("product", "")).lower()
            if not any(needle in haystack for needle in component_needles):
                continue
        out.append(sig)
    return out


def _summarize_ai_usage_signals(
    signals: list[dict[str, Any]],
    *,
    by_detector: bool = False,
) -> list[tuple[tuple[str, str, str, str, str], int, list[str]]]:
    """Collapse signals to one row per product (default) or per
    (state, category, product, vendor, detector) when
    ``by_detector=True``.

    Returns a list of ``((state, category, product, vendor, detector),
    count, basenames)`` tuples sorted by state weight, then descending
    count, then category/product alphabetically. In the default
    normalized mode the ``category`` and ``detector`` slots in the
    legacy 5-tuple carry comma-joined aggregates ("ai_cli,
    active_process, mcp_server" / "binary, process, mcp") so callers
    that snapshot the tuple shape keep working AND see the roll-up.

    Wide-net detectors emit one signal per evidence file (every
    ``package.json``, every ``pyproject.toml``, every
    ``requirements.txt`` found under any scan root). On a typical
    developer workstation that produces hundreds of
    ``package_dependency`` rows that all share the same
    ``(product, vendor, detector)`` tuple — which is exactly the
    "too noisy" failure mode this view fixes. Grouping keeps the
    information density high and pushes the actual evidence (file
    basenames) into a single column the operator can scan.
    """
    rows = _summarize_ai_usage_signals_full(signals, by_detector=by_detector)
    return [(row["key"], row["count"], row["basenames"]) for row in rows]


def _summarize_ai_usage_signals_full(
    signals: list[dict[str, Any]],
    *,
    by_detector: bool = False,
) -> list[dict[str, Any]]:
    """Internal grouped form that also carries component / version /
    last-active rollups for the new high-fidelity columns.

    Default behavior (``by_detector=False``) collapses by
    ``(state, product, vendor, ecosystem, name, version)`` and
    aggregates the constituent ``categories[]`` / ``detectors[]``
    so a product like "Claude Code" -- which is independently
    discovered by the binary / process / mcp / config / shell
    detectors -- shows up as ONE row tagged "via 7 channels"
    instead of seven near-identical rows.

    ``by_detector=True`` reverts to the legacy
    ``(state, category, product, vendor, detector, ecosystem, name,
    version)`` key for forensics / per-detector inspection. This
    matches what every prior version of the CLI emitted, so
    operators with shell aliases that pipe `agent usage --by-detector`
    into grep/awk see no change.

    The returned dicts are an additive superset; the legacy 5-tuple
    is preserved on the ``key`` field with ``categories`` /
    ``detectors`` joined when in normalized mode.
    """
    # Use a dict keyed on a tuple regardless of mode -- the tuple
    # length differs but Python doesn't care; we just choose which
    # axes to fold into the key.
    groups: dict[tuple, dict[str, Any]] = {}
    for sig in signals:
        comp = _mapping_block(sig.get("component"))
        model = _mapping_block(sig.get("model"))
        ecosystem = str(comp.get("ecosystem", "")).lower()
        comp_name = str(comp.get("name", "")).lower()
        version = str(comp.get("version", "") or sig.get("version", "") or "")
        model_id = str(model.get("id", ""))
        category = str(sig.get("category", ""))
        detector = str(sig.get("detector", ""))
        if by_detector:
            key = (
                str(sig.get("state", "")),
                category,
                str(sig.get("product", "")),
                str(sig.get("vendor", "")),
                detector,
                ecosystem,
                comp_name,
                version,
                model_id.lower(),
            )
        else:
            # Drop category and detector from the key -- "Claude
            # Code" is the same product whether we found it via
            # `binary` or `mcp`. Categories / detectors are
            # aggregated as list columns instead.
            key = (
                str(sig.get("state", "")),
                str(sig.get("product", "")),
                str(sig.get("vendor", "")),
                ecosystem,
                comp_name,
                version,
                model_id.lower(),
            )
        slot = groups.get(key)
        if slot is None:
            slot = {
                # Legacy 5-tuple shape for back-compat. In
                # normalized mode the category / detector slots
                # are filled in below from the joined aggregates
                # (we use the aggregated lists, not just the
                # current sig, so the key the caller sees is
                # stable across signal order).
                "key": (
                    str(sig.get("state", "")),
                    "",  # category(ies) -- filled after loop
                    str(sig.get("product", "")),
                    str(sig.get("vendor", "")),
                    "",  # detector(s) -- filled after loop
                ),
                "count": 0,
                "basenames": [],
                "ecosystem": comp.get("ecosystem", ""),
                "component": comp.get("name", ""),
                "framework": comp.get("framework", ""),
                "version": version,
                "model": model_id,
                "model_statuses": [],
                "model_formats": [],
                "last_active_at": "",
                # Aggregated lists -- we always populate these so
                # downstream renderers can show a "Categories" /
                # "Detectors" column in normalized mode without a
                # second pass over the signals. Insertion order is
                # preserved (most-frequent detectors appear in
                # discovery order) and we dedupe to keep noise
                # down.
                "categories": [],
                "detectors": [],
                # Per-component confidence rolls up identically
                # across every signal in the same (ecosystem,
                # name) group -- `EnrichSignalsWithComponentConfidence`
                # (gateway-side) stamps the same numbers on every
                # row before the API returns them. Capture the
                # first non-empty pair so the default grouped view
                # can render a per-group confidence column without
                # forcing operators into --detail.
                "identity_score": None,
                "identity_band": "",
                "presence_score": None,
                "presence_band": "",
            }
            groups[key] = slot
        slot["count"] += 1
        if category and category not in slot["categories"]:
            slot["categories"].append(category)
        if detector and detector not in slot["detectors"]:
            slot["detectors"].append(detector)
        model_status = str(model.get("status", ""))
        if model_status and model_status not in slot["model_statuses"]:
            slot["model_statuses"].append(model_status)
        model_format = str(model.get("format", ""))
        if model_format and model_format not in slot["model_formats"]:
            slot["model_formats"].append(model_format)
        # Preserve insertion order so the sample reflects what the
        # detector saw first; dedupe so we do not show the same file
        # twice for groups that span multiple matching signatures.
        seen = slot["basenames"]
        for bn in sig.get("basenames", []) or []:
            if bn and bn not in seen:
                seen.append(bn)
        # Track the most recent last_active_at across the group;
        # ISO-8601 strings sort lexicographically, so we can take
        # max() without parsing.
        la = str(sig.get("last_active_at", "") or "")
        if la and la > slot["last_active_at"]:
            slot["last_active_at"] = la
        # First non-empty wins -- subsequent signals in the same
        # group MUST agree (same component => same engine output),
        # but if a future detector starts shipping per-signal
        # variation we still keep the highest-quality observation
        # rather than blindly overwriting.
        if slot["identity_band"] == "" and sig.get("identity_band"):
            slot["identity_band"] = str(sig.get("identity_band", ""))
            slot["identity_score"] = sig.get("identity_score")
        if slot["presence_band"] == "" and sig.get("presence_band"):
            slot["presence_band"] = str(sig.get("presence_band", ""))
            slot["presence_score"] = sig.get("presence_score")

    # Backfill the legacy 5-tuple key now that we know the full
    # aggregated category / detector list. Joining with ", " keeps
    # the format readable when piped through `grep` / `awk`; the
    # raw lists remain on the dict for renderers that want them.
    for slot in groups.values():
        cats_join = ", ".join(slot["categories"])
        dets_join = ", ".join(slot["detectors"])
        legacy = list(slot["key"])
        legacy[1] = cats_join
        legacy[4] = dets_join
        slot["key"] = tuple(legacy)

    rows = list(groups.values())
    rows.sort(
        key=lambda row: (
            _AI_USAGE_STATE_ORDER.get(row["key"][0].lower(), 99),
            -row["count"],
            row["key"][1],
            row["key"][2],
            row.get("model", ""),
        )
    )
    return rows


def _format_runtime(runtime: dict[str, Any], *, live: bool = False) -> str:
    """Render the new ``runtime`` block compactly for the detail view.

    Format: ``pid=1234 user=alice up=3h12m`` — fields are dropped when
    the underlying value is missing so signatures from non-process
    detectors (which won't have a runtime block at all) just render an
    empty string and tests that don't seed runtime data stay stable.
    ``live`` counts the uptime from the process's start: a sandbox's
    process is as of the sandbox's last read, minutes old, and was running
    then (GAP-0392).
    """
    if not runtime:
        return ""
    parts: list[str] = []
    pid = runtime.get("pid")
    if pid:
        parts.append(f"pid={pid}")
    user = runtime.get("user")
    if user:
        parts.append(f"user={user}")
    uptime = runtime.get("uptime_sec")
    started = _parse_iso_ts(runtime.get("started_at")) if live else None
    if started is not None:
        uptime = max(0, int(time.time() - started.timestamp()))
    if isinstance(uptime, (int, float)) and uptime > 0:
        parts.append(f"up={_humanize_seconds(int(uptime))}")
    comm = runtime.get("comm")
    if comm and not parts:
        # If nothing else parsed cleanly, at least show the comm name
        # so the row isn't blank for an active process.
        parts.append(str(comm))
    return " ".join(parts)


def _format_claude_desktop(block: Any) -> str:
    """The ``claude_desktop`` block of a signal as one line, or "" without one."""
    info = ClaudeDesktopInfo.from_mapping(block)
    return info.summary() if info else ""


def _humanize_seconds(seconds: int) -> str:
    """Compact ``[Nd][Nh][Nm][Ns]`` formatting; uses the two largest units."""
    if seconds <= 0:
        return "0s"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    units = [(days, "d"), (hours, "h"), (minutes, "m"), (secs, "s")]
    nonzero = [(v, u) for v, u in units if v > 0]
    if not nonzero:
        return "0s"
    chosen = nonzero[:2]
    return "".join(f"{v}{u}" for v, u in chosen)


def _is_process_refresh(summary: dict[str, Any]) -> bool:
    """True when the report came from the process-only tick, not a full scan."""
    return str(summary.get("source") or "").strip().lower() == "process"


def _discovery_scan_clause(summary: dict[str, Any]) -> str:
    """'scanned <time>, files=N', or say it was a process refresh (GAP-1482).

    The process-only tick reads no files, so its files=0 is not the count of
    the last full scan.
    """
    when = summary.get("scanned_at", "-") or "-"
    if _is_process_refresh(summary):
        return f"process refresh {when}; files are read on full scans"
    return f"scanned {when}, files={summary.get('files_scanned', 0)}"


def _format_relative_time(value: Any) -> str:
    """Render an ISO-8601 timestamp as ``Nm ago`` / ``Nh ago``.

    Operators care about freshness, not the wall-clock value
    (``2026-05-05T03:14:09.123Z`` in a table is just visual noise).
    Falls back to the raw string if parsing fails so we never lose
    ground truth.
    """
    if not value:
        return ""
    text = str(value)
    try:
        from datetime import datetime, timezone
        s = text.replace("Z", "+00:00")
        ts = datetime.fromisoformat(s)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        delta = (now - ts).total_seconds()
        if delta < 0:
            return text
        if delta < 60:
            return f"{int(delta)}s ago"
        if delta < 3600:
            return f"{int(delta // 60)}m ago"
        if delta < 86400:
            return f"{int(delta // 3600)}h ago"
        days = int(delta // 86400)
        if days < 30:
            return f"{days}d ago"
        return ts.strftime("%Y-%m-%d")
    except Exception:
        return text


def _format_evidence_sample(basenames: list[str], *, limit: int = 3) -> str:
    """Render up to ``limit`` basenames with a ``(+N)`` suffix for the rest.

    Empty input yields an empty string so Rich does not pad cells with a
    misleading placeholder. The ``(+N)`` suffix mirrors how the rest of
    the CLI summarises truncated lists (see e.g. ``cmd_doctor`` and the
    guardrail status renderer).
    """
    if not basenames:
        return ""
    head = basenames[:limit]
    sample = ", ".join(head)
    extra = len(basenames) - len(head)
    if extra > 0:
        sample += f" (+{extra})"
    return sample


def _format_csv_truncated(items: list[str], *, limit: int = 2) -> str:
    """Compact "<a>, <b> (+N)" rendering for the rolled-up
    Categories / Detectors columns in the default normalized view.

    Mirrors :func:`_format_evidence_sample` but with a smaller
    default ``limit`` because category / detector names tend to be
    longer than file basenames (e.g. ``provider_history``,
    ``shell_history``, ``application``) and a 3-item cell would
    push the rest of the table off-screen at common widths.
    """
    if not items:
        return ""
    head = items[:limit]
    sample = ", ".join(head)
    extra = len(items) - len(head)
    if extra > 0:
        sample += f" (+{extra})"
    return sample


def _format_ai_usage_scan_diagnostics(summary: dict[str, Any]) -> str:
    """Render bounded detector failures without hiding successful discoveries."""

    result = str(summary.get("result", "") or "").strip().lower()
    detector_errors = _mapping_block(summary.get("detector_errors"))
    try:
        error_count = max(0, int(summary.get("errors", 0) or 0))
    except (TypeError, ValueError, OverflowError):
        error_count = 0
    if result not in {"partial", "failed", "error"} and error_count == 0 and not detector_errors:
        return ""

    label = result if result in {"partial", "failed", "error"} else "partial"
    count = max(error_count, len(detector_errors))
    note = f" Scan {label}"
    if count:
        note += f": {count} detector {_pluralize(count, 'error', 'errors')}"
    details: list[str] = []
    ordered_errors = sorted(detector_errors.items(), key=lambda item: str(item[0]))
    for detector, message in ordered_errors[:3]:
        one_line = " ".join(str(message).split())
        if len(one_line) > 256:
            one_line = one_line[:253] + "..."
        if one_line:
            details.append(f"{detector}: {one_line}")
    if details:
        note += " (" + "; ".join(details)
        hidden = len(detector_errors) - len(details)
        if hidden > 0:
            note += f"; +{hidden} more"
        note += ")"
    return note + "."


def _tag_sandbox_signals(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tag what AI discovery found inside an OpenShell sandbox with its name.

    The product reads "Claude Code (sandbox myapp-7f3a)", so a component
    found in a sandbox never folds into the same product on this machine
    in the grouped view, and every view says where it was found. (Square
    brackets would read as Rich markup in the table.)
    """
    out: list[dict[str, Any]] = []
    for sig in signals:
        name = str(sig.get("sandbox_name") or "").strip()
        if name:
            sig = dict(sig)
            product = str(sig.get("product") or sig.get("name") or "").strip()
            sig["product"] = f"{product} (sandbox {name})" if product else f"(sandbox {name})"
        out.append(sig)
    return out


def _ai_usage_counts(signals: list[dict[str, Any]]) -> dict[str, int]:
    """The summary counts of these signals, counted as the sidecar counts the
    whole machine: active is every signal that is not gone."""
    states = [_canonical_ai_usage_state(sig.get("state", "")) for sig in signals]
    return {
        "active_signals": sum(state != "gone" for state in states),
        "new_signals": states.count("new"),
        "changed_signals": states.count("changed"),
        "gone_signals": states.count("gone"),
    }


def _render_ai_usage_table(
    payload: dict[str, Any],
    *,
    detail: bool = False,
    states: tuple[str, ...] = (),
    categories: tuple[str, ...] = (),
    products: tuple[str, ...] = (),
    components: tuple[str, ...] = (),
    sandboxes: tuple[str, ...] = (),
    show_gone: bool = False,
    by_detector: bool = False,
    limit: int = 0,
    wide: bool = False,
) -> str:
    raw_signals = payload.get("signals", []) or []
    filtered = _tag_sandbox_signals(
        _filter_ai_usage_signals(
            raw_signals,
            states=states,
            categories=categories,
            products=products,
            show_gone=show_gone,
            components=components,
            sandboxes=sandboxes,
        )
    )
    summary = payload.get("summary", {}) or {}
    if sandboxes or categories or products or components:
        # The header counts what the filters select, not the whole machine
        # (GAP-0269: --sandbox showed active=32 above that sandbox's 6).
        summary = {
            **summary,
            **_ai_usage_counts(
                _filter_ai_usage_signals(
                    raw_signals,
                    states=(),
                    categories=categories,
                    products=products,
                    show_gone=True,
                    components=components,
                    sandboxes=sandboxes,
                )
            ),
        }
    enabled = payload.get("enabled", True)

    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        return _render_ai_usage_plain(
            {**payload, "summary": summary},
            signals=filtered,
            detail=detail,
            by_detector=by_detector,
            limit=limit,
        )

    from io import StringIO

    stream = StringIO()
    # Use the real terminal width (never below the historical 120) so a
    # wide terminal is not squeezed into 120 columns.
    import shutil

    term_columns = shutil.get_terminal_size((120, 24)).columns
    # Below 120 columns the default grouped view drops its secondary columns
    # (model status, component, vendor, last active) and draws at the
    # terminal width, so rows stop wrapping; --wide keeps every column
    # (GAP-1284).
    compact = not wide and not detail and term_columns < 120
    width = term_columns if compact else max(160 if wide else 120, term_columns)
    console = Console(file=stream, force_terminal=False, color_system=None, width=width)

    title = "AI visibility"
    if not enabled:
        title += " (disabled)"
    counts_caption = (
        f"active={summary.get('active_signals', 0)} "
        f"new={summary.get('new_signals', 0)} "
        f"changed={summary.get('changed_signals', 0)} "
        f"gone={summary.get('gone_signals', 0)}"
    )
    table_title = f"{title} — {counts_caption}"

    if detail:
        rows = filtered
        displayed = rows[:limit] if limit > 0 else rows
        # Conditionally surface the high-fidelity columns: only show
        # Component/Version/Runtime/Last active when at least one row
        # actually has them. Keeps the legacy detail view compact for
        # operators on signature packs that haven't been promoted to
        # the v2 component schema yet.
        has_component = any(_mapping_block(sig.get("component")).get("name") for sig in displayed)
        has_model = any(_mapping_block(sig.get("model")).get("id") for sig in displayed)
        has_version = any(
            (_mapping_block(sig.get("component")).get("version") or sig.get("version"))
            for sig in displayed
        )
        has_runtime = any(sig.get("runtime") for sig in displayed)
        has_desktop = any(sig.get("claude_desktop") for sig in displayed)
        has_last_active = any(sig.get("last_active_at") for sig in displayed)
        # Identity / Presence columns appear only when the gateway
        # has the two-axis engine wired (v2+). Older sidecars still
        # render cleanly because the column is dropped entirely.
        has_confidence = any(
            sig.get("identity_band") or sig.get("presence_band")
            for sig in displayed
        )
        # The richer Phase-2 evidence records ride alongside the
        # legacy basenames slice so we can pull from whichever the
        # signal carries.
        has_rich_evidence = any(sig.get("evidence") for sig in displayed)

        table = Table(title=table_title)
        table.add_column("State")
        table.add_column("Category")
        table.add_column("Product")
        if has_model:
            table.add_column("Model")
            table.add_column("Model status")
            table.add_column("Format")
        if has_component:
            table.add_column("Component")
        if has_version:
            table.add_column("Version")
        table.add_column("Vendor")
        table.add_column("Detector")
        if has_confidence:
            table.add_column("Identity")
            table.add_column("Presence")
        if has_runtime:
            table.add_column("Runtime")
        if has_desktop:
            table.add_column("Claude Desktop")
        if has_last_active:
            table.add_column("Last active")
        table.add_column("Evidence")
        # Per-component confidence is identical for every signal
        # in the same (ecosystem, name) group -- repeating it on
        # all 685 rows of the same SDK was misleading operators
        # into thinking we computed a per-row score. We sort the
        # detail view (state, then group identity) so signals from
        # the same component are contiguous, then blank the
        # Identity/Presence cells after the first row of each run.
        # Falls back to product/vendor for legacy signals that
        # have no Component block so we still dedup something
        # sensible there too.
        def _conf_group_key(s: dict[str, Any]) -> tuple[str, str, str, str, str]:
            c = _mapping_block(s.get("component"))
            model = _mapping_block(s.get("model"))
            return (
                str(c.get("ecosystem", "")),
                str(c.get("name", "")),
                str(model.get("id", "")),
                str(s.get("product", "")),
                str(s.get("vendor", "")),
            )

        # Stable sort: group by confidence-key but preserve the
        # caller's incoming state/category ordering inside each
        # group so the rest of the table still reads naturally.
        displayed = sorted(displayed, key=_conf_group_key)
        prev_conf_key: tuple[str, str, str, str, str] | None = None
        for sig in displayed:
            comp = _mapping_block(sig.get("component"))
            model = _mapping_block(sig.get("model"))
            runtime = _mapping_block(sig.get("runtime"))
            row: list[str] = [
                str(sig.get("state", "")),
                str(sig.get("category", "")),
                str(sig.get("product", "")),
            ]
            if has_model:
                row.extend([
                    str(model.get("id", "")),
                    str(model.get("status", "")),
                    str(model.get("format", "")),
                ])
            if has_component:
                ecosystem = str(comp.get("ecosystem", ""))
                comp_name = str(comp.get("name", ""))
                if ecosystem and comp_name:
                    row.append(f"{comp_name} ({ecosystem})")
                else:
                    row.append(comp_name)
            if has_version:
                ver = str(comp.get("version", "") or sig.get("version", "") or "")
                row.append(ver)
            row.extend([
                str(sig.get("vendor", "")),
                str(sig.get("detector", "")),
            ])
            if has_confidence:
                conf_key = _conf_group_key(sig)
                if conf_key == prev_conf_key:
                    row.append("")
                    row.append("")
                else:
                    row.append(_format_confidence(
                        sig.get("identity_score"), sig.get("identity_band")))
                    row.append(_format_confidence(
                        sig.get("presence_score"), sig.get("presence_band")))
                    prev_conf_key = conf_key
            if has_runtime:
                row.append(_format_runtime(runtime, live=sig.get("source") == "sandbox"))
            if has_desktop:
                row.append(_format_claude_desktop(sig.get("claude_desktop")))
            if has_last_active:
                row.append(_format_relative_time(sig.get("last_active_at", "")))
            # Prefer the richer evidence records (basename + quality
            # + match_kind) when the gateway included them; older
            # signals only ship the basenames slice so we fall back
            # to the legacy renderer to keep them rendering.
            if has_rich_evidence and sig.get("evidence"):
                row.append(_format_evidence_records(sig.get("evidence") or []))
            else:
                row.append(_format_evidence_sample(sig.get("basenames", []) or []))
            table.add_row(*row)
        console.print(table)
        hidden = len(rows) - len(displayed)
        signal_word = _pluralize(len(rows), "signal", "signals")
        if hidden > 0:
            shown_clause = f"{len(displayed)} of {len(rows)} {signal_word} shown"
        else:
            shown_clause = f"{len(rows)} {signal_word} shown"
        footer = f"{shown_clause} ({_discovery_scan_clause(summary)})."
        if hidden > 0:
            footer += f" {hidden} more hidden by --limit; raise it or use --json for the full list."
        footer += _format_ai_usage_scan_diagnostics(summary)
        console.print(footer)
        return stream.getvalue()

    full_groups = _summarize_ai_usage_signals_full(filtered, by_detector=by_detector)
    displayed_full = full_groups[:limit] if limit > 0 else full_groups
    has_component = not compact and any(g.get("component") for g in displayed_full)
    has_model = any(g.get("model") for g in displayed_full)
    # The default grouped table keeps the columns that fit a normal
    # terminal; model format, version and the identity/presence
    # confidence columns only show with --wide (or --detail / --json).
    has_version = wide and any(g.get("version") for g in displayed_full)
    has_last_active = not compact and any(g.get("last_active_at") for g in displayed_full)
    has_confidence = wide and any(
        g.get("identity_band") or g.get("presence_band") for g in displayed_full
    )

    table = Table(title=table_title)
    table.add_column("State")
    # Column header reflects normalization mode: in the default
    # one-row-per-product mode each row carries multiple categories
    # / detectors so the headers go plural; in --by-detector mode we
    # restore the legacy singular labels (and the legacy 5-tuple
    # contains a single value in each slot, just as before).
    if by_detector:
        cat_header, det_header = "Category", "Detector"
    else:
        cat_header, det_header = "Categories", "Detectors"
    table.add_column(cat_header)
    table.add_column("Product", no_wrap=True)
    if has_model:
        table.add_column("Model")
        if not compact:
            table.add_column("Model status")
        if wide:
            table.add_column("Format")
    if has_component:
        table.add_column("Component")
    if has_version:
        table.add_column("Version")
    if not compact:
        table.add_column("Vendor")
    table.add_column(det_header)
    table.add_column("Count", justify="right")
    if has_confidence:
        table.add_column("Identity")
        table.add_column("Presence")
    if has_last_active:
        table.add_column("Last active")
    table.add_column("Sample evidence")
    for g in displayed_full:
        state, category_join, product, vendor, detector_join = g["key"]
        # In the normalized view we render compact "<first>, <second> (+N)"
        # cells so a product with 5 detectors does not blow up the
        # table width. The legacy 5-tuple already carries the joined
        # form (see backfill at the end of `_summarize_ai_usage_signals_full`)
        # but truncation needs the raw list, so prefer those when
        # they're populated.
        if not by_detector:
            cat_cell = _format_csv_truncated(g.get("categories") or [], limit=2)
            det_cell = _format_csv_truncated(g.get("detectors") or [], limit=2)
        else:
            cat_cell = category_join
            det_cell = detector_join
        row: list[str] = [state, cat_cell, product]
        if has_model:
            row.append(str(g.get("model", "")))
            if not compact:
                row.append(_format_csv_truncated(g.get("model_statuses") or [], limit=2))
            if wide:
                row.append(_format_csv_truncated(g.get("model_formats") or [], limit=2))
        if has_component:
            ecosystem = str(g.get("ecosystem", ""))
            comp_name = str(g.get("component", ""))
            if ecosystem and comp_name:
                row.append(f"{comp_name} ({ecosystem})")
            else:
                row.append(comp_name)
        if has_version:
            row.append(str(g.get("version", "")))
        if not compact:
            row.append(vendor)
        row.extend([det_cell, str(g["count"])])
        if has_confidence:
            row.append(_format_confidence(
                g.get("identity_score"), g.get("identity_band")))
            row.append(_format_confidence(
                g.get("presence_score"), g.get("presence_band")))
        if has_last_active:
            row.append(_format_relative_time(g.get("last_active_at", "")))
        row.append(_format_evidence_sample(g["basenames"]))
        table.add_row(*row)
    console.print(table)
    total_signals = sum(g["count"] for g in full_groups)
    group_word = _pluralize(len(full_groups), "group", "groups")
    signal_word = _pluralize(total_signals, "signal", "signals")
    footer = (
        f"{len(full_groups)} {group_word}, {total_signals} {signal_word} "
        f"({_discovery_scan_clause(summary)})."
    )
    hidden = len(full_groups) - len(displayed_full)
    if hidden > 0:
        footer += f" {hidden} more {_pluralize(hidden, 'group', 'groups')} hidden by --limit."
    footer += _format_ai_usage_scan_diagnostics(summary)
    if compact:
        footer += " Narrow terminal: model status, component, vendor and last active are hidden."
    footer += (
        " Use --wide for every column, --detail for per-signal rows, "
        "--by-detector to split by category/detector, --json for raw, "
        "--state/--category/--product/--component to filter (component "
        "also matches local model IDs)."
    )
    console.print(footer)
    return stream.getvalue()


def _pluralize(n: int, singular: str, plural: str) -> str:
    return singular if n == 1 else plural


def _render_ai_usage_plain(
    payload: dict[str, Any],
    *,
    signals: list[dict[str, Any]] | None = None,
    detail: bool = False,
    by_detector: bool = False,
    limit: int = 0,
) -> str:
    """Rich-free fallback used when the optional ``rich`` import fails.

    Mirrors the rich version's structure (header line, then either
    grouped or per-signal rows, then the counts footer) so log scrapes
    stay parseable across both renderers.
    """
    if signals is None:
        signals = payload.get("signals", []) or []
    summary = payload.get("summary", {}) or {}
    lines = ["AI visibility"]

    if detail:
        rows = signals[:limit] if limit > 0 else signals
        has_model = any(_mapping_block(sig.get("model")).get("id") for sig in rows)
        has_desktop = any(sig.get("claude_desktop") for sig in rows)
        for sig in rows:
            comp = _mapping_block(sig.get("component"))
            model = _mapping_block(sig.get("model"))
            runtime = _mapping_block(sig.get("runtime"))
            ver = str(comp.get("version", "") or sig.get("version", "") or "")
            comp_name = str(comp.get("name", ""))
            ecosystem = str(comp.get("ecosystem", ""))
            comp_label = f"{comp_name} ({ecosystem})" if comp_name and ecosystem else comp_name
            evidence_cell = (
                _format_evidence_records(sig.get("evidence") or [])
                if sig.get("evidence")
                else _format_evidence_sample(sig.get("basenames", []) or [])
            )
            fields = [
                str(sig.get("state", "")),
                str(sig.get("category", "")),
                str(sig.get("product", "")),
            ]
            if has_model:
                fields.extend([
                    str(model.get("id", "")),
                    str(model.get("status", "")),
                    str(model.get("format", "")),
                ])
            fields.extend([
                comp_label,
                ver,
                str(sig.get("vendor", "")),
                str(sig.get("detector", "")),
                _format_confidence(sig.get("identity_score"), sig.get("identity_band")),
                _format_confidence(sig.get("presence_score"), sig.get("presence_band")),
                _format_runtime(runtime, live=sig.get("source") == "sandbox"),
            ])
            if has_desktop:
                fields.append(_format_claude_desktop(sig.get("claude_desktop")))
            fields.extend([
                _format_relative_time(sig.get("last_active_at", "")),
                evidence_cell,
            ])
            lines.append(" | ".join(fields))
    else:
        full_groups = _summarize_ai_usage_signals_full(signals, by_detector=by_detector)
        rows_full = full_groups[:limit] if limit > 0 else full_groups
        has_model = any(g.get("model") for g in rows_full)
        for g in rows_full:
            state, category_join, product, vendor, detector_join = g["key"]
            ecosystem = str(g.get("ecosystem", ""))
            comp_name = str(g.get("component", ""))
            comp_label = f"{comp_name} ({ecosystem})" if comp_name and ecosystem else comp_name
            # Plain renderer keeps the joined string format -- it is
            # log-scrape friendly and operators piping through awk
            # already handle commas inside fields.
            fields = [
                state,
                category_join,
                product,
            ]
            if has_model:
                fields.extend([
                    str(g.get("model", "")),
                    ", ".join(g.get("model_statuses") or []),
                    ", ".join(g.get("model_formats") or []),
                ])
            fields.extend([
                comp_label,
                str(g.get("version", "")),
                vendor,
                detector_join,
                str(g["count"]),
                _format_relative_time(g.get("last_active_at", "")),
                _format_evidence_sample(g["basenames"]),
            ])
            lines.append(" | ".join(fields))

    lines.append(
        f"active={summary.get('active_signals', 0)} "
        f"new={summary.get('new_signals', 0)} "
        f"changed={summary.get('changed_signals', 0)} "
        f"gone={summary.get('gone_signals', 0)}"
    )
    diagnostic = _format_ai_usage_scan_diagnostics(summary).strip()
    if diagnostic:
        lines.append(diagnostic)
    return "\n".join(lines) + "\n"


def _parse_iso_ts(value: Any) -> Any:
    if not value:
        return None
    try:
        from datetime import datetime, timezone

        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _product_last_active(signals: list[dict[str, Any]]) -> dict[str, str]:
    """Newest ``last_active_at`` per product across every live signal.

    GAP-1503: a process signal's own ``last_active_at`` is its start time, so
    the column only repeated Up. Hook and file signals for the same product
    carry the real activity (what ``agent usage`` shows).
    """
    best: dict[str, tuple[Any, str]] = {}
    for sig in signals:
        if str(sig.get("state", "")).lower() == "gone":
            continue
        product = str(sig.get("product", "") or "")
        raw = str(sig.get("last_active_at", "") or "")
        ts = _parse_iso_ts(raw)
        if product and ts is not None and (product not in best or ts > best[product][0]):
            best[product] = (ts, raw)
    return {product: raw for product, (_ts, raw) in best.items()}


def _expand_process_instances(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return one row per live process.

    The sidecar keeps one signal per product and lists that product's other
    live processes in ``runtime.other_instances`` (GAP-2633), so two Claude
    Code sessions are two rows here.
    """
    rows: list[dict[str, Any]] = []
    for sig in signals:
        runtime = _mapping_block(sig.get("runtime"))
        others = runtime.get("other_instances")
        primary = dict(sig)
        primary["runtime"] = {k: v for k, v in runtime.items() if k != "other_instances"}
        rows.append(primary)
        for other in others if isinstance(others, list) else []:
            if not isinstance(other, dict):
                continue
            row = dict(sig)
            row["runtime"] = {k: v for k, v in other.items() if k != "other_instances"}
            if other.get("started_at"):
                row["last_active_at"] = other["started_at"]
            rows.append(row)
    return rows


def _process_last_active(sig: dict[str, Any], product_last_active: dict[str, str] | None) -> str:
    own = str(sig.get("last_active_at", "") or "")
    newer = (product_last_active or {}).get(str(sig.get("product", "") or ""), "")
    own_ts, newer_ts = _parse_iso_ts(own), _parse_iso_ts(newer)
    if newer_ts is not None and (own_ts is None or newer_ts > own_ts):
        return newer
    return own


_PROCESSES_LAST_ACTIVE_NOTE = (
    "Last active is the newest activity seen for that product (as in 'agent usage'); "
    "Up is the process uptime."
)


def _render_ai_processes_table(
    process_signals: list[dict[str, Any]],
    *,
    limit: int = 0,
    product_last_active: dict[str, str] | None = None,
) -> str:
    """Render the live AI processes view: PID/PPID/uptime/user/comm/product."""
    displayed = process_signals[:limit] if limit > 0 else process_signals

    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        return _render_ai_processes_plain(displayed, product_last_active=product_last_active)

    from io import StringIO

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=120)

    title = f"AI processes ({len(process_signals)} live)"
    table = Table(title=title)
    table.add_column("PID", justify="right")
    table.add_column("PPID", justify="right")
    table.add_column("User")
    table.add_column("Up")
    table.add_column("Product")
    table.add_column("Vendor")
    table.add_column("Comm")
    table.add_column("Last active")
    for sig in displayed:
        runtime = _mapping_block(sig.get("runtime"))
        table.add_row(
            str(runtime.get("pid", "") or ""),
            str(runtime.get("ppid", "") or ""),
            str(runtime.get("user", "") or ""),
            _humanize_seconds(int(runtime.get("uptime_sec", 0) or 0)),
            str(sig.get("product", "")),
            str(sig.get("vendor", "")),
            str(runtime.get("comm", "") or ""),
            _format_relative_time(_process_last_active(sig, product_last_active)),
        )
    console.print(table)
    hidden = len(process_signals) - len(displayed)
    footer = f"{len(displayed)} of {len(process_signals)} shown"
    if hidden > 0:
        footer += f" ({hidden} hidden by --limit)"
    footer += ". Use --json for the full list."
    console.print(footer)
    if displayed:
        console.print(_PROCESSES_LAST_ACTIVE_NOTE)
    return stream.getvalue()


def _render_ai_processes_plain(
    process_signals: list[dict[str, Any]],
    *,
    product_last_active: dict[str, str] | None = None,
) -> str:
    lines = [f"AI processes ({len(process_signals)} live)"]
    for sig in process_signals:
        runtime = _mapping_block(sig.get("runtime"))
        lines.append(
            " | ".join([
                str(runtime.get("pid", "") or ""),
                str(runtime.get("ppid", "") or ""),
                str(runtime.get("user", "") or ""),
                _humanize_seconds(int(runtime.get("uptime_sec", 0) or 0)),
                str(sig.get("product", "")),
                str(sig.get("vendor", "")),
                str(runtime.get("comm", "") or ""),
                _format_relative_time(_process_last_active(sig, product_last_active)),
            ])
        )
    return "\n".join(lines) + "\n"


def _render_ai_components_table(
    components: list[dict[str, Any]],
    *,
    payload: dict[str, Any] | None = None,
    limit: int = 0,
) -> str:
    """Render the deduped components rollup. One row per (ecosystem, name)."""
    displayed = components[:limit] if limit > 0 else components

    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        return _render_ai_components_plain(displayed)

    from io import StringIO

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=140)

    # Conditionally surface confidence + detectors columns: only show
    # them when at least one row carries the v2 rollup fields. Keeps
    # the listing compact on older sidecars that have not been
    # upgraded to the two-axis engine yet.
    has_confidence = any(
        c.get("identity_band") or c.get("presence_band") for c in displayed)
    has_detectors = any(c.get("detectors") for c in displayed)

    title = f"AI components ({len(components)} unique)"
    table = Table(title=title)
    table.add_column("Ecosystem")
    table.add_column("Component")
    table.add_column("Versions")
    table.add_column("Framework")
    table.add_column("Vendor")
    table.add_column("Workspaces", justify="right")
    table.add_column("Installs", justify="right")
    if has_confidence:
        table.add_column("Identity")
        table.add_column("Presence")
    if has_detectors:
        table.add_column("Detectors")
    table.add_column("Last seen")
    for c in displayed:
        row: list[str] = [
            str(c.get("ecosystem", "")),
            str(c.get("name", "")),
            _format_versions(c.get("versions") or c.get("version") or ""),
            str(c.get("framework", "")),
            str(c.get("vendor", "")),
            # New rollup uses workspace_count/install_count; fall
            # back to the older "workspaces"/"installs" keys for
            # back-compat with v1 payloads.
            str(c.get("workspace_count", c.get("workspaces", 0)) or 0),
            str(c.get("install_count", c.get("installs", 0)) or 0),
        ]
        if has_confidence:
            row.append(_format_confidence(
                c.get("identity_score"), c.get("identity_band")))
            row.append(_format_confidence(
                c.get("presence_score"), c.get("presence_band")))
        if has_detectors:
            row.append(_format_detectors(c.get("detectors") or []))
        row.append(_format_relative_time(
            c.get("last_active_at") or c.get("last_seen", "")))
        table.add_row(*row)
    console.print(table)
    hidden = len(components) - len(displayed)
    footer = f"{len(displayed)} of {len(components)} shown"
    if hidden > 0:
        footer += f" ({hidden} hidden by --limit)"
    footer += (
        ". Use --json for the full rollup, "
        "`agent components show NAME` for per-install detail, "
        "`agent confidence explain NAME` for the score breakdown."
    )
    console.print(footer)
    return stream.getvalue()


def _render_ai_components_plain(components: list[dict[str, Any]]) -> str:
    lines = [f"AI components ({len(components)} unique)"]
    has_confidence = any(
        c.get("identity_band") or c.get("presence_band") for c in components)
    for c in components:
        cells = [
            str(c.get("ecosystem", "")),
            str(c.get("name", "")),
            _format_versions(c.get("versions") or c.get("version") or ""),
            str(c.get("framework", "")),
            str(c.get("vendor", "")),
            str(c.get("workspace_count", c.get("workspaces", 0)) or 0),
            str(c.get("install_count", c.get("installs", 0)) or 0),
        ]
        if has_confidence:
            cells.append(_format_confidence(
                c.get("identity_score"), c.get("identity_band")))
            cells.append(_format_confidence(
                c.get("presence_score"), c.get("presence_band")))
        cells.append(_format_relative_time(
            c.get("last_active_at") or c.get("last_seen", "")))
        lines.append(" | ".join(cells))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Helpers shared by `agent components`, `agent components show`,
# `agent components history`, and `agent confidence explain`.
# Centralised so the CLI's confidence rendering stays in lockstep
# with what the gateway returns.
# ---------------------------------------------------------------------------


def _format_confidence(score: Any, band: Any) -> str:
    """Render ``band (XX%)`` for the listing tables.

    Tolerates missing inputs (older sidecars, signals without an
    engine result yet) by returning an empty string so the column
    stays visually balanced.
    """
    band_str = str(band or "").strip()
    try:
        pct = round(float(score) * 100) if score is not None else None
    except (TypeError, ValueError):
        pct = None
    if pct is None and not band_str:
        return ""
    if pct is None:
        return band_str
    if not band_str:
        return f"{pct}%"
    return f"{band_str} ({pct}%)"


def _format_logit_delta(pp: Any) -> str:
    """Render a percentage-point shift like ``+12.4pp`` or ``-3.1pp``.

    Used by the confidence explain waterfall so an operator can see
    each evidence row's contribution without converting log-odds in
    their head.
    """
    try:
        v = float(pp)
    except (TypeError, ValueError):
        return ""
    sign = "+" if v >= 0 else ""
    return f"{sign}{v:.1f}pp"


def _format_versions(versions: Any) -> str:
    """Compact version string for the listing column.

    The rollup ships ``versions: []string`` (multiple distinct
    versions seen across installs); the older API shipped a single
    ``version`` scalar. Handle both transparently.
    """
    if isinstance(versions, list):
        cleaned = [str(v).strip() for v in versions if str(v).strip()]
        if not cleaned:
            return ""
        if len(cleaned) <= 3:
            return ", ".join(cleaned)
        return f"{', '.join(cleaned[:3])} (+{len(cleaned) - 3} more)"
    if not versions:
        return ""
    return str(versions)


def _format_detectors(detectors: list[Any], *, limit: int = 4) -> str:
    """Render the detector set as a compact, sorted, deduped list."""
    cleaned = sorted({str(d).strip() for d in detectors if str(d).strip()})
    if not cleaned:
        return ""
    if len(cleaned) <= limit:
        return ", ".join(cleaned)
    return f"{', '.join(cleaned[:limit])} (+{len(cleaned) - limit} more)"


def _format_evidence_records(
    records: list[dict[str, Any]],
    *,
    limit: int = 3,
) -> str:
    """Render Phase-2 ``evidence[]`` rows compactly for a column.

    Each row is shaped as ``basename · q=0.7 · substring`` so an
    operator can see at a glance which detector fed which filename
    and how confident the match was. Falls back gracefully when
    ``quality`` or ``match_kind`` are missing so legacy gateway
    payloads still render.
    """
    cleaned: list[str] = []
    for ev in records or []:
        if not isinstance(ev, dict):
            continue
        basename = str(ev.get("basename", "")).strip()
        if not basename:
            # Path-hash-only evidence still gets surfaced so the
            # operator knows something was scored, just unprintable.
            phash = str(ev.get("path_hash", "")).strip()
            basename = (phash[:14] + "…") if phash else "<no-path>"
        bits = [basename]
        try:
            q = float(ev.get("quality"))
            if q < 1.0 or q > 1.0:
                bits.append(f"q={q:.2g}")
        except (TypeError, ValueError):
            pass
        match_kind = str(ev.get("match_kind", "")).strip()
        if match_kind and match_kind != "exact":
            bits.append(match_kind)
        cleaned.append(" · ".join(bits))
    if not cleaned:
        return ""
    if len(cleaned) <= limit:
        return "; ".join(cleaned)
    extra = len(cleaned) - limit
    return f"{'; '.join(cleaned[:limit])} (+{extra} more)"


def _components_meta(
    click_ctx: click.Context,
) -> tuple[AppContext | None, str | None, int | None, str | None]:
    """Pull the gateway plumbing the parent ``components`` group stashed
    on ``click_ctx.meta``.

    Returns ``(app, gateway_host, gateway_port, gateway_token_env)``.
    Each value falls back to ``None`` so the caller still gets a
    usable client (``_usage_client`` handles ``None`` for every field).
    Falls back to ``current_context().obj`` when meta is empty so
    direct ``defenseclaw agent components show ...`` invocations
    (no parent group context, e.g. in tests) keep working.
    """
    meta = click_ctx.meta if click_ctx is not None else {}
    app = meta.get("agent.components.app")
    if app is None:
        # Last-resort lookup so test harnesses that pass the
        # AppContext via `runner.invoke(..., obj=app)` still get a
        # functioning client.
        obj = (click_ctx.obj if click_ctx is not None else None)
        if isinstance(obj, AppContext):
            app = obj
    return (
        app,
        meta.get("agent.components.gateway_host"),
        meta.get("agent.components.gateway_port"),
        meta.get("agent.components.gateway_token_env"),
    )


def _filter_components(
    components: list[dict[str, Any]],
    *,
    ecosystems: tuple[str, ...] = (),
    names: tuple[str, ...] = (),
    min_identity: float | None = None,
    min_presence: float | None = None,
) -> list[dict[str, Any]]:
    """Apply the operator-supplied filters to the components rollup."""
    eco_set = {e.lower() for e in ecosystems} if ecosystems else set()
    name_needles = [n.lower() for n in names] if names else []
    rows: list[dict[str, Any]] = []
    for c in components:
        if eco_set and str(c.get("ecosystem", "")).lower() not in eco_set:
            continue
        if name_needles:
            cname = str(c.get("name", "")).lower()
            if not any(needle in cname for needle in name_needles):
                continue
        if min_identity is not None:
            try:
                if float(c.get("identity_score", 0) or 0) < min_identity:
                    continue
            except (TypeError, ValueError):
                continue
        if min_presence is not None:
            try:
                if float(c.get("presence_score", 0) or 0) < min_presence:
                    continue
            except (TypeError, ValueError):
                continue
        rows.append(c)
    return rows


def _resolve_component(
    client: OrchestratorClient,
    *,
    name: str,
    ecosystem: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Look up a component by name + (optional) ecosystem.

    Returns ``(component_dict, error_string)``. The error string is
    non-empty when the lookup is ambiguous (multiple ecosystems) or
    the name is not present in the rollup. We push this disambiguation
    server-side rather than into the show/history handlers because
    every drill-down command needs the same lookup.
    """
    try:
        payload = client.ai_usage_components()
    except requests.ConnectionError as exc:
        return {}, _sidecar_unavailable(exc)
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        return {}, f"sidecar rejected components request: HTTP {status}"
    except requests.RequestException as exc:
        return {}, f"sidecar request failed: {exc}"

    needle = name.strip().lower()
    if not needle:
        return {}, "component name is required"
    eco_filter = (ecosystem or "").strip().lower()
    matches: list[dict[str, Any]] = []
    for c in payload.get("components", []) or []:
        if str(c.get("name", "")).lower() != needle:
            continue
        if eco_filter and str(c.get("ecosystem", "")).lower() != eco_filter:
            continue
        matches.append(c)
    if not matches:
        from defenseclaw import ux

        # GAP-1928: name the components there are, like policy show does.
        known = (
            c.get("name")
            for c in payload.get("components", []) or []
            if not eco_filter or str(c.get("ecosystem", "")).lower() == eco_filter
        )
        message = ux.not_found_message(
            "component", name, known, "defenseclaw agent components", empty="No components were found."
        )
        if ecosystem:
            message = message.replace(" not found.", f" not found in ecosystem {ecosystem!r}.", 1)
        return {}, message
    if len(matches) > 1:
        ecos = sorted({str(c.get("ecosystem", "")) for c in matches})
        return {}, (
            f"component {name!r} is ambiguous across ecosystems "
            f"{', '.join(ecos)}; pass --ecosystem to disambiguate"
        )
    return matches[0], None


def _render_component_show(
    component: dict[str, Any],
    locations_payload: dict[str, Any],
) -> str:
    """Render `agent components show NAME`."""
    locs = list(locations_payload.get("locations", []) or [])
    eco = str(component.get("ecosystem", ""))
    name = str(component.get("name", ""))
    header = (
        f"Component: {name} ({eco})\n"
        f"  versions={_format_versions(component.get('versions'))}\n"
        f"  identity={_format_confidence(component.get('identity_score'), component.get('identity_band'))} "
        f"presence={_format_confidence(component.get('presence_score'), component.get('presence_band'))}\n"
        f"  detectors={_format_detectors(component.get('detectors') or [], limit=10)}\n"
    )

    has_raw = any(loc.get("raw_path") for loc in locs)

    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        plain = [header, f"Locations ({len(locs)}):"]
        for loc in locs:
            cells = [
                str(loc.get("detector", "")),
                str(loc.get("state", "")),
                str(loc.get("workspace_hash", "") or "")[:14],
                str(loc.get("basename", "")),
                _format_confidence_quality(loc.get("quality")),
                str(loc.get("match_kind", "")),
                _format_relative_time(loc.get("last_seen", "")),
            ]
            if has_raw:
                cells.append(str(loc.get("raw_path", "")))
            plain.append(" | ".join(cells))
        if not has_raw:
            plain.append("(raw paths hidden — set ai_discovery.store_raw_local_paths=true to surface them)")
        return "\n".join(plain) + "\n"

    from io import StringIO

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=140)
    console.print(header.rstrip())
    table = Table(title=f"Locations ({len(locs)})")
    table.add_column("Detector")
    table.add_column("State")
    table.add_column("Workspace")
    table.add_column("Basename")
    table.add_column("Quality")
    table.add_column("Match")
    table.add_column("Last seen")
    if has_raw:
        table.add_column("Raw path")
    for loc in locs:
        cells = [
            str(loc.get("detector", "")),
            str(loc.get("state", "")),
            str(loc.get("workspace_hash", "") or "")[:14],
            str(loc.get("basename", "")),
            _format_confidence_quality(loc.get("quality")),
            str(loc.get("match_kind", "")),
            _format_relative_time(loc.get("last_seen", "")),
        ]
        if has_raw:
            cells.append(str(loc.get("raw_path", "")))
        table.add_row(*cells)
    console.print(table)
    if not has_raw:
        console.print("(raw paths hidden — set ai_discovery.store_raw_local_paths=true to surface them)")
    return stream.getvalue()


def _format_confidence_quality(quality: Any) -> str:
    """Render the per-evidence quality (a 0..1 float) compactly."""
    try:
        q = float(quality)
    except (TypeError, ValueError):
        return ""
    return f"{q:.2g}"


def _render_component_history(
    component: dict[str, Any],
    history_payload: dict[str, Any],
    *,
    limit: int = 0,
) -> str:
    """Render `agent components history NAME`."""
    rows = list(history_payload.get("history", []) or [])
    if limit > 0:
        rows = rows[:limit]
    eco = str(component.get("ecosystem", ""))
    name = str(component.get("name", ""))
    header = f"Confidence history: {name} ({eco}) — {len(rows)} snapshot(s)"

    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        out = [header]
        for r in rows:
            out.append(" | ".join([
                _history_row_timestamp(r),
                _format_confidence(r.get("identity_score"), r.get("identity_band")),
                _format_confidence(r.get("presence_score"), r.get("presence_band")),
                _format_detectors(_history_row_detectors(r), limit=6),
            ]))
        return "\n".join(out) + "\n"

    from io import StringIO

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=140)
    table = Table(title=header)
    table.add_column("Scanned at")
    table.add_column("Identity")
    table.add_column("Presence")
    table.add_column("Detectors")
    for r in rows:
        table.add_row(
            _history_row_timestamp(r),
            _format_confidence(r.get("identity_score"), r.get("identity_band")),
            _format_confidence(r.get("presence_score"), r.get("presence_band")),
            _format_detectors(_history_row_detectors(r), limit=6),
        )
    console.print(table)
    return stream.getvalue()


def _history_row_timestamp(row: dict[str, Any]) -> str:
    """Pick the timestamp for one history row.

    The Go store ships ``scanned_at`` (the JSON tag on
    ``ComponentHistoryRow.ScannedAt``). Older sidecar versions and
    test stubs sometimes use ``computed_at`` instead, so we accept
    both. ``scanned_at`` wins because that's the production wire
    contract.
    """
    return str(row.get("scanned_at") or row.get("computed_at") or "")


def _history_row_detectors(row: dict[str, Any]) -> list[str]:
    """Normalise the ``detectors`` field to a list of strings.

    ``ComponentHistoryRow.Detectors`` is persisted as a
    comma-separated TEXT column in SQLite and ships as a JSON string
    over the wire. Iterating that string directly (the previous
    behaviour) yielded individual characters and the rendered
    column degenerated to ``,``. Splitting first restores the
    intended one-detector-per-element semantics. A list value is
    accepted too so older payloads / hand-rolled stubs round-trip.
    """
    raw = row.get("detectors")
    if isinstance(raw, list):
        return [str(d) for d in raw if str(d).strip()]
    if isinstance(raw, str):
        return [seg.strip() for seg in raw.split(",") if seg.strip()]
    return []


def _render_confidence_explain(component: dict[str, Any]) -> str:
    """Render `agent confidence explain NAME` waterfall."""
    eco = str(component.get("ecosystem", ""))
    name = str(component.get("name", ""))

    id_score = component.get("identity_score")
    pr_score = component.get("presence_score")
    id_band = component.get("identity_band", "")
    pr_band = component.get("presence_band", "")

    header = (
        f"Confidence: {name} ({eco})\n"
        f"  identity={_format_confidence(id_score, id_band)}  "
        f"presence={_format_confidence(pr_score, pr_band)}\n"
    )

    id_factors = component.get("identity_factors") or []
    pr_factors = component.get("presence_factors") or []

    try:
        from rich.console import Console
        from rich.table import Table
    except Exception:
        # Plain text rendering preserves the same column order so log
        # scrapes stay parseable across both renderers.
        out = [header.rstrip()]
        for axis_name, factors, score in (
            ("Identity factors", id_factors, id_score),
            ("Presence factors", pr_factors, pr_score),
        ):
            out.append(axis_name + ":")
            for f in factors:
                out.append(_format_factor_row(f, score))
        return "\n".join(out) + "\n"

    from io import StringIO

    stream = StringIO()
    console = Console(file=stream, force_terminal=False, color_system=None, width=140)
    console.print(header.rstrip())
    for axis_name, factors, score in (
        ("Identity factors", id_factors, id_score),
        ("Presence factors", pr_factors, pr_score),
    ):
        table = Table(title=axis_name)
        table.add_column("Detector")
        table.add_column("Evidence")
        table.add_column("Match")
        table.add_column("Quality", justify="right")
        # The presence axis re-uses the `specificity` column for
        # `recency`; the engine documents this on
        # ConfidenceFactor.Specificity. We still call the column
        # "Spec/Recency" so an operator sees both axes side-by-side
        # without surprise.
        table.add_column("Spec/Recency", justify="right")
        table.add_column("LR", justify="right")
        table.add_column("Logit Δ", justify="right")
        table.add_column("Shift")
        for f in factors:
            table.add_row(
                str(f.get("detector", "")),
                str(f.get("evidence_id", "")),
                str(f.get("match_kind", "")),
                _format_confidence_quality(f.get("quality")),
                _format_confidence_quality(f.get("specificity")),
                _format_confidence_quality(f.get("lr")),
                _format_confidence_quality(f.get("logit_delta")),
                _format_logit_delta(_factor_pp_shift(f, score)),
            )
        console.print(table)
    return stream.getvalue()


def _factor_pp_shift(factor: dict[str, Any], score: Any) -> float:
    """Mirror inventory.ConfidenceFactor.PercentagePointShift in Python.

    Uses the local derivative of the sigmoid so the shift line on
    the explain table matches what the Go engine would render.
    """
    try:
        delta = float(factor.get("logit_delta", 0) or 0)
        s = float(score or 0)
    except (TypeError, ValueError):
        return 0.0
    return delta * s * (1 - s) * 100


def _format_factor_row(f: dict[str, Any], score: Any) -> str:
    """Plain-text fallback for one factor row."""
    return " | ".join([
        str(f.get("detector", "")),
        str(f.get("evidence_id", "")),
        str(f.get("match_kind", "")),
        _format_confidence_quality(f.get("quality")),
        _format_confidence_quality(f.get("specificity")),
        _format_confidence_quality(f.get("lr")),
        _format_confidence_quality(f.get("logit_delta")),
        _format_logit_delta(_factor_pp_shift(f, score)),
    ])


def _render_confidence_policy(payload: dict[str, Any]) -> str:
    """Render `agent confidence policy {show, default}` as YAML.

    Falls back to indented pretty-print when PyYAML is unavailable.
    """
    policy = payload.get("policy", {}) or {}
    source = payload.get("source", "")
    header = f"# DefenseClaw confidence policy (source={source})"
    try:
        import yaml as pyyaml  # type: ignore
    except Exception:
        return header + "\n" + json.dumps(policy, indent=2, sort_keys=True) + "\n"
    body = pyyaml.safe_dump(policy, sort_keys=False, default_flow_style=False)
    return header + "\n" + body


def _sanitized_discovery_report(disc: agent_discovery.AgentDiscovery, *, duration_ms: int) -> dict[str, Any]:
    agents: dict[str, dict[str, Any]] = {}
    for name, signal in disc.agents.items():
        agents[name] = {
            "installed": bool(signal.installed),
            "has_config": bool(signal.config_path),
            "config_basename": _basename(signal.config_path),
            "config_path_hash": _path_hash(signal.config_path),
            "has_binary": bool(signal.binary_path),
            "binary_basename": _basename(signal.binary_path),
            "binary_path_hash": _path_hash(signal.binary_path),
            "version": _safe_version_label(signal.version, 160),
            "version_probe_status": _probe_status(signal),
            "error_class": _error_class(signal.error),
        }
    return {
        "source": "cli",
        "scanned_at": disc.scanned_at,
        "cache_hit": bool(disc.cache_hit),
        "duration_ms": duration_ms,
        "agents": agents,
    }


def _basename(path: str) -> str:
    return os.path.basename(path) if path else ""


def _path_hash(path: str) -> str:
    if not path:
        return ""
    digest = hashlib.sha256(os.path.abspath(path).encode("utf-8")).hexdigest()
    return "sha256:" + digest


def _bounded(value: str, max_len: int) -> str:
    value = (value or "").replace("\r", " ").replace("\n", " ").strip()
    if len(value) <= max_len:
        return value
    return value[: max_len - 3] + "..."


def _safe_version_label(value: str, max_len: int) -> str:
    """Return a bounded version accepted by the gateway inventory schema.

    Version commands are third-party output and occasionally include Unicode
    decoration (for example Hermes uses a middle dot).  The gateway correctly
    rejects those characters from telemetry labels, so normalize them at the
    CLI trust boundary instead of letting one connector reject the complete
    discovery report.
    """
    allowed_punctuation = " .,_+@():-"
    sanitized = "".join(
        character if character.isascii() and (character.isalnum() or character in allowed_punctuation) else " "
        for character in (value or "")
    )
    sanitized = " ".join(sanitized.split())
    sanitized = sanitized.lstrip(allowed_punctuation)
    return _bounded(sanitized, max_len)


def _probe_status(signal: agent_discovery.AgentSignal) -> str:
    if signal.version:
        return "ok"
    if signal.error:
        return _error_class(signal.error)
    if signal.binary_path:
        return "unknown"
    return "not_probed"


def _error_class(error: str) -> str:
    err = (error or "").lower()
    if not err:
        return ""
    if "timed out" in err or "timeout" in err:
        return "timeout"
    if "exited" in err:
        return "nonzero_exit"
    if "empty" in err:
        return "empty_output"
    if "failed" in err:
        return "probe_failed"
    return "other"


# ---------------------------------------------------------------------------
# agent identities — the stable agt- identity of each harness install
# (one connector for one user on one machine), from inventory.db.
# ---------------------------------------------------------------------------


# LookupAccountNameW answers: the name maps to no account, or the SID buffer
# was too small (the name exists; the size probe asks for that on purpose).
_ERROR_NONE_MAPPED = 1332
_ERROR_INSUFFICIENT_BUFFER = 122
_SID_TYPE_USER = 1


def _windows_account_known(user: str, lookup=None) -> bool | None:
    """Whether *user* names a Windows user account, or None when unknown.

    Asks LookupAccountNameW for the account type: "no mapping" is a definite
    unknown account, any other failure (for example an unreachable domain)
    is not an answer. *lookup* replaces the Win32 call in tests and returns
    ``(ok, last_error, sid_use)``.
    """
    if lookup is None:
        lookup = _win32_lookup_account_name
    try:
        ok, error, use = lookup(user)
    except OSError:
        return None
    if ok:
        return use == _SID_TYPE_USER
    if error == _ERROR_NONE_MAPPED:
        return False
    return None


def _win32_lookup_account_name(user: str) -> tuple[bool, int, int]:
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    lookup = advapi32.LookupAccountNameW
    lookup.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_int),
    ]
    lookup.restype = wintypes.BOOL
    sid_size, domain_size, use = wintypes.DWORD(0), wintypes.DWORD(0), ctypes.c_int(0)
    lookup(None, user, None, ctypes.byref(sid_size), None, ctypes.byref(domain_size), ctypes.byref(use))
    error = ctypes.get_last_error()
    if error != _ERROR_INSUFFICIENT_BUFFER:
        return False, error, 0
    sid = ctypes.create_string_buffer(sid_size.value)
    domain = ctypes.create_unicode_buffer(domain_size.value)
    ok = bool(lookup(None, user, sid, ctypes.byref(sid_size), domain, ctypes.byref(domain_size), ctypes.byref(use)))
    return ok, (0 if ok else ctypes.get_last_error()), use.value


def _account_known(user: str) -> bool | None:
    """Whether *user* is an account on this computer; None when it cannot tell.

    ``agent identities --user`` refuses a name that is definitely not an
    account (GAP-0089, GAP-0944) on Linux, macOS and Windows.
    """
    if os.name == "nt":
        if user.upper().startswith("S-1-"):
            return None  # a SID filter: the gateway matches it as given
        return _windows_account_known(user)
    if os.name == "posix":
        import pwd

        try:
            if user.isdigit():
                pwd.getpwuid(int(user))
            else:
                pwd.getpwnam(user)
        except (KeyError, OverflowError):
            return False
        return True
    return None


@agent.command("identities")
@click.option("--user", "user", default=None, help="Only this user (uid, SID or account name).")
@click.option("--connector", "connector_name", default=None, help="Only this connector.")
@click.option("--limit", type=click.IntRange(min=1), default=None, help="Only the N most recently seen.")
@click.option("--json", "as_json", is_flag=True, help="Output the identities as JSON.")
@click.option("--gateway-host", default=None, help="Sidecar API host override.")
@click.option("--gateway-port", type=int, default=None, help="Sidecar API port override.")
@click.option(
    "--gateway-token-env",
    default=None,
    help="Environment variable containing the sidecar API token override.",
)
@pass_ctx
def identities(
    app: AppContext,
    user: str | None,
    connector_name: str | None,
    limit: int | None,
    as_json: bool,
    gateway_host: str | None,
    gateway_port: int | None,
    gateway_token_env: str | None,
) -> None:
    """List agent identities: one per connector install, per user, per machine.

    The ID (agt-...) is derived from the machine id, the verified user,
    the connector and its config root, so it is stable across sessions
    and gateway restarts. Each session of an agent has its own ais- id.
    Every identity is listed, most recently seen first.
    """
    from defenseclaw.connector_paths import KNOWN_CONNECTORS

    if connector_name:
        raw_connector, connector_name = connector_name, normalize_connector(connector_name)
        if connector_name not in KNOWN_CONNECTORS:
            raise click.BadParameter(
                f"unknown connector {raw_connector!r}; valid names: {', '.join(KNOWN_CONNECTORS)}",
                param_hint="--connector",
            )
    if limit is not None and limit > 1000:
        raise click.BadParameter("limit too large (maximum 1000)", param_hint="--limit")
    client = _usage_client(
        app,
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        gateway_token_env=gateway_token_env,
    )
    try:
        payload = client.agent_identities_all(user=user, connector=connector_name or None, limit=limit or 0)
    except requests.ConnectionError as exc:
        raise click.ClickException(_sidecar_unavailable(exc)) from exc
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise click.ClickException(f"sidecar rejected agent identities request: HTTP {status}") from exc
    except requests.RequestException as exc:
        raise click.ClickException(f"sidecar request failed: {exc}") from exc

    rows = [row for row in payload.get("identities", []) or [] if isinstance(row, Mapping)]
    total = payload.get("total")
    total = total if isinstance(total, int) and total > len(rows) else len(rows)
    next_cursor = str(payload.get("next_cursor") or "")
    if next_cursor:
        hint = "" if limit else " Narrow the list with --user or --connector."
        click.echo(f"Showing the {len(rows)} most recently seen of {total} agent identities.{hint}", err=True)
    persisted = payload.get("persisted")
    persist_error = str(payload.get("persist_error") or "").strip()
    if as_json:
        out: dict[str, Any] = {"enabled": bool(payload.get("enabled", False)), "identities": rows,
                               "total": total, "next_cursor": next_cursor}
        if isinstance(persisted, bool):
            out["persisted"] = persisted
        if persist_error:
            out["persist_error"] = persist_error
        click.echo(json.dumps(out, indent=2, sort_keys=True))
        return
    if persisted is False and payload.get("enabled") is not False:
        # GAP-0393: the list is the gateway's memory only.
        reason = f" ({persist_error})" if persist_error else ""
        click.echo(
            f"Warning: agent identities are not being saved to inventory.db{reason}; session counts and "
            "first-seen times reset at the next gateway restart. Run 'defenseclaw doctor'.",
            err=True,
        )
    if payload.get("enabled") is False:
        click.echo("Agent identities are not recorded on this deployment.")
        return
    if not rows:
        if user or connector_name:
            try:
                existing = client.agent_identities(limit=1).get("total", 0)
            except requests.ConnectionError as exc:
                raise click.ClickException(_sidecar_unavailable(exc)) from exc
            except requests.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else "unknown"
                raise click.ClickException(f"sidecar rejected agent identities request: HTTP {status}") from exc
            except requests.RequestException as exc:
                raise click.ClickException(f"sidecar request failed: {exc}") from exc
            label = f"--user {user}" if user else f"--connector {connector_name}"
            if user and _account_known(user) is False:
                raise click.UsageError(f"unknown account for --user: {user}")
            click.echo(
                f"No agent identity matches {label} "
                f"({existing} identities exist; run without a filter to list them)."
            )
        else:
            click.echo(
                "No agent identities seen yet. They appear after an agent's first hook, "
                "LLM proxy or ACP request."
            )
        return
    click.echo(_render_agent_identities(rows))
    dropped_by_agent: dict[str, int] = {}
    for row in rows:
        agent_id = str(row.get("agent_id") or "")
        raw_dropped = row.get("dropped_roots")
        if agent_id and isinstance(raw_dropped, int) and raw_dropped > 0:
            dropped_by_agent[agent_id] = max(dropped_by_agent.get(agent_id, 0), raw_dropped)
    for agent_id, count in dropped_by_agent.items():
        noun = "root" if count == 1 else "roots"
        click.echo(
            f"Note: {count} older claimed config {noun} dropped past the 8-root limit for {agent_id}.",
            err=True,
        )


def _render_agent_identities(rows: list[Mapping[str, Any]]) -> str:
    headers = ("User", "Connector", "Agent identity", "Sessions", "Last seen", "Config root")
    table = [headers]
    for row in rows:
        user = str(row.get("user_name") or row.get("user_id") or "")
        root = str(row.get("install_fp") or "")
        hint = str(row.get("install_hint") or "")
        if hint:
            root = f"{root} (agent claims {hint})" if root else f"(agent claims {hint})"
        table.append((
            # A retired identity's account no longer holds its uid (GAP-0947).
            _bounded(user, 32) + (" (retired)" if row.get("retired") else ""),
            str(row.get("connector", "")),
            str(row.get("agent_id", "")),
            str(row.get("sessions_seen", 0)),
            _format_relative_time(str(row.get("last_seen", "") or "")),
            root,
        ))
    from rich.cells import cell_len

    table = [
        tuple("".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in cell) for cell in line)
        for line in table
    ]
    widths = [max(cell_len(line[i]) for line in table) for i in range(len(headers) - 1)]
    lines = [
        "  ".join(cell + " " * (width - cell_len(cell)) for cell, width in zip(line[:-1], widths))
        + "  " + line[-1]
        for line in table
    ]
    return "\n".join(line.rstrip() for line in lines)
