"""Initial Textual app shell for the Python TUI backend."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import re
import shutil
import sqlite3
import subprocess
import textwrap
import time
import weakref
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic
from typing import Any

import requests
from rich.console import Group, RenderableType
from rich.errors import MarkupError, MissingStyle, StyleSyntaxError
from rich.measure import Measurement
from rich.panel import Panel
from rich.style import Style
from rich.table import Table
from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Button, DataTable, Input, RichLog, Static, Tab, Tabs

from defenseclaw import __version__
from defenseclaw import config as config_module
from defenseclaw.file_permissions import atomic_write_private_bytes
from defenseclaw.hook_metrics import (
    CONNECTOR_HOOK_ACTION,
    CONNECTOR_HOOK_PAIR_ACTIONS,
    CONNECTOR_HOOK_SYNTHETIC_ACTION,
    HOOK_DECISION_ACTION,
    count_once_hook_rows,
    hook_row_decision,
)
from defenseclaw.scanner_binary import resolve_scanner_binary
from defenseclaw.tui.command_line import (
    CommandLineError,
    ParsedCommand,
    command_result_summary,
    failure_result_summary,
    infer_command_risk,
    is_command_hint,
    is_listing_detail,
    parse_command_line,
    suggested_next_action,
)
from defenseclaw.tui.executor import (
    CommandAlreadyRunningError,
    CommandExecutor,
    captured_subprocess_kwargs,
    resolve_subprocess_argv,
)
from defenseclaw.tui.markup_safe import escape as rich_escape
from defenseclaw.tui.models import HintState, ServiceStatus, StatusModel
from defenseclaw.tui.panels import setup_catalog, setup_center, setup_keys
from defenseclaw.tui.panels.activity import ActivityPanelModel
from defenseclaw.tui.panels.ai_discovery import AIDiscoveryPanelModel, AIUsageSnapshot
from defenseclaw.tui.panels.alerts import AlertPanelAction, AlertsPanelModel
from defenseclaw.tui.panels.audit import AuditPanelModel, _parse_kv_details
from defenseclaw.tui.panels.first_run import FirstRunPanelModel
from defenseclaw.tui.panels.inventory import FAST_SCAN_CATEGORIES, InventoryPanelModel
from defenseclaw.tui.panels.logs import (
    FILTER_HOOKS,
    FILTER_LABELS,
    FILTER_PRESETS,
    LOG_SOURCE_LABELS,
    LOG_SOURCES,
    LogFileReadRequest,
    LogsPanelModel,
)
from defenseclaw.tui.panels.mcps import MCPsPanelModel
from defenseclaw.tui.panels.overview import (
    DoctorCache,
    DoctorCheck,
    DoctorRepairSummary,
    EnforcementCounts,
    OverviewCommandIntent,
    OverviewConfig,
    OverviewPanelModel,
    string_detail,
)
from defenseclaw.tui.panels.plugins import PluginsPanelModel
from defenseclaw.tui.panels.policy import PoliciesPanelModel, policy_keymap_rows, policy_posture_text
from defenseclaw.tui.panels.registries import (
    RegistriesPanelModel,
    RegistriesTab,
    RegistryPanelAction,
    registry_result_summary,
)
from defenseclaw.tui.panels.runtime import RuntimePanelAction, RuntimePanelModel
from defenseclaw.tui.panels.sandboxes import SandboxesPanelModel
from defenseclaw.tui.panels.setup import (
    WIZARD_COMMAND_FAMILIES,
    WIZARD_DESCRIPTIONS,
    SetupPanelAction,
    SetupPanelModel,
    SetupWizard,
    connector_setup_command,
    llm_model_candidates,
    render_wizard_value,
    wizard_field_value,
    wizard_secrets_to_env,
    wizard_state_summary,
)
from defenseclaw.tui.panels.skills import SkillsPanelModel
from defenseclaw.tui.panels.tools import ToolsPanelModel
from defenseclaw.tui.policy_panel import PolicyConsequenceScreen, PolicyPanelMixin
from defenseclaw.tui.registry import CmdEntry, build_registry
from defenseclaw.tui.routing_panel import RoutingPanelMixin
from defenseclaw.tui.sandbox_panel import SandboxPanelMixin
from defenseclaw.tui.screens.command_preview import CommandPreviewScreen, mask_argv
from defenseclaw.tui.screens.config_diff import ConfigDiffModalModel, ConfigDiffScreen
from defenseclaw.tui.screens.consequence import (
    ConsequenceAction,
    ConsequenceModalModel,
    ConsequenceModalScreen,
)
from defenseclaw.tui.screens.detail import DetailScreen
from defenseclaw.tui.screens.field_editor import FieldEditorScreen
from defenseclaw.tui.screens.judge_history import JudgeHistoryScreen
from defenseclaw.tui.screens.mcp_set_form import MCPSetFormScreen
from defenseclaw.tui.screens.mode_picker import ModePickerScreen
from defenseclaw.tui.screens.model_picker import ModelPickerScreen
from defenseclaw.tui.screens.notifications import NotificationsToggleScreen
from defenseclaw.tui.screens.panel_jumper import PanelChoice, PanelJumperScreen
from defenseclaw.tui.screens.setup_picker import SetupPickerScreen
from defenseclaw.tui.screens.setup_resource_editor import (
    SetupResourceEditorScreen,
    SetupResourceResult,
    observability_rows_from_status,
    webhook_rows_from_config,
)
from defenseclaw.tui.screens.theme_picker import ThemePickerScreen
from defenseclaw.tui.screens.trusted_paths_editor import (
    TrustedPathsEditorScreen,
    trusted_paths_rows_from_config,
    untrusted_connector_dir,
)
from defenseclaw.tui.screens.uninstall import UninstallScreen, terminal_command_for_option
from defenseclaw.tui.services import connector_filter as connector_filter_svc
from defenseclaw.tui.services.catalog_state import (
    CatalogCommandIntent,
    CatalogListModel,
    CatalogMenuAction,
    CatalogPanelAction,
    catalog_detail_text,
    friendly_connector_name,
)
from defenseclaw.tui.services.cli_choices import CONNECTORS as _KNOWN_CONNECTORS
from defenseclaw.tui.services.config_watch import (
    CONFIG_POLL_INTERVAL_SECONDS,
    ConfigChangeWatcher,
    ConfigGeneration,
    probe_config_generation,
)
from defenseclaw.tui.services.judge_history import read_judge_response_history
from defenseclaw.tui.services.overview_state import (
    ConnectorHealth,
    ConnectorOverviewRow,
    HealthSnapshot,
    SubsystemHealth,
    _rule_pack_label,
    admission_action_overrides,
    cowork_line,
    cowork_overview_rows,
    format_duration,
)
from defenseclaw.tui.services.read_repository import (
    TUIReadRepository,
    TUIReadResult,
    TUIReadSnapshot,
)
from defenseclaw.tui.services.routing_state import RoutingPanelModel, routing_help_rows
from defenseclaw.tui.services.setup_state import credential_reload_summary, validate_config_field
from defenseclaw.tui.services.substrate_state import substrate_needs_terminal
from defenseclaw.tui.services.table_fit import fit_table
from defenseclaw.tui.services.tui_state import TUIState, TUIStateStore
from defenseclaw.tui.services.vault_state import VaultPanelModel, vault_help_rows
from defenseclaw.tui.theme import DEFAULT_TOKENS, TEXTUAL_CSS, severity_color, state_color
from defenseclaw.tui.vault_panel import VaultPanelMixin
from defenseclaw.tui.widgets.action_menu import ActionMenuScreen, MenuAction
from defenseclaw.tui.widgets.data_table import MeasuredDataTable
from defenseclaw.tui.widgets.fit_columns import FitColumn, FitColumnsTable
from defenseclaw.tui.widgets.hint_bar import HintBar
from defenseclaw.tui.widgets.native_metrics import MetricDatum, MetricTile, OverviewMetrics
from defenseclaw.tui.widgets.panel_split import (
    ASIDE_MIN_WIDTH,
    NAV_MIN_WIDTH,
    NAV_WIDTH,
    NavItem,
    NavSwitcher,
    PanelNav,
    fit_rows,
    nav_switcher,
    split_aside,
    split_layout,
    step_nav,
)
from defenseclaw.tui.widgets.status_strip import render_status_strip, render_status_with_hint
from defenseclaw.tui.widgets.tab_fit import (
    BADGE_RESERVE,
    fit_tab_labels,
    strip_width,
)
from defenseclaw.tui.widgets.toasts import ToastLevel, ToastManager, ToastStack
from defenseclaw.tui.windows_clipboard import ClipboardError, copy_windows_clipboard

# Connectors guarded by the LLM proxy rather than hooks: their calls are
# guardrail inspections (tool inspections and LLM evaluations) (GAP-2496).
_PROXY_CONNECTORS = frozenset({"openclaw", "zeptoclaw"})


def _write_owner_only_text(path: Path, text: str, *, protect_parent: bool = False) -> None:
    """Atomically write sensitive TUI output with the private policy ACL."""
    atomic_write_private_bytes(path, text.encode("utf-8"), protect_parent=protect_parent)


async def _terminate_async_process(process: asyncio.subprocess.Process) -> None:
    """Kill and reap a captured child so Windows closes its pipe handles."""

    if process.returncode is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
    try:
        await process.wait()
    except ProcessLookupError:
        pass
    _close_async_process_transport(process)
    await asyncio.sleep(0)


def _close_async_process_transport(process: asyncio.subprocess.Process) -> None:
    """Close asyncio's process transport before a Windows loop is destroyed."""

    # asyncio.Process has no public close API. Its private transport is the
    # resource owner, and explicitly closing it is required on Proactor loops
    # when a short-lived Textual test/app exits in the same event-loop turn.
    transport = getattr(process, "_transport", None)
    if transport is not None:
        transport.close()


def _inventory_scan_args(
    base_args: tuple[str, ...], config: object | None
) -> tuple[str, ...]:
    """Use IDE-only mode only when the runtime has no active connector."""
    try:
        connectors = config.active_connectors() if config is not None else ()
    except (AttributeError, ValueError, RuntimeError):
        connectors = ()
    return base_args if connectors else ("aibom", "scan", "--json", "--only", "ide_plugins")


def _no_connector_hint(stderr: bytes) -> str:
    """The list commands' "no connector configured" hint from stderr (GAP-2073)."""

    from defenseclaw.commands import NO_CONNECTOR_HINT

    if NO_CONNECTOR_HINT in stderr.decode(errors="replace"):
        return NO_CONNECTOR_HINT[:1].upper() + NO_CONNECTOR_HINT[1:]
    return ""


async def _communicate_captured(
    binary: str,
    args: tuple[str, ...],
) -> tuple[int, bytes, bytes]:
    """Run one captured child and deterministically reap it on cancellation."""

    from defenseclaw import credential_provenance

    process = await asyncio.create_subprocess_exec(
        *resolve_subprocess_argv(binary, args),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=credential_provenance.child_environ(),  # GAP-1176
        **captured_subprocess_kwargs(),
    )
    try:
        stdout, stderr = await process.communicate()
    except BaseException:
        await _terminate_async_process(process)
        raise
    _close_async_process_transport(process)
    await asyncio.sleep(0)
    return process.returncode or 0, stdout, stderr


# On Windows every Textual timer waits out each sleep on a thread of the
# loop's default executor (a high-resolution waitable timer). The TUI keeps
# over a dozen timers running (the pollers, the metric progress bars, the
# strip tick, the screen refresh), more than the stock min(32, CPUs + 4)
# workers of a 4-8 CPU machine, so the screen refresh and the panel render
# threads queued behind 30-60 s poll sleeps and a tab took seconds to paint.
_WINDOWS_EXECUTOR_WORKERS = 64
_WIDENED_LOOPS: weakref.WeakSet[asyncio.AbstractEventLoop] = weakref.WeakSet()


def _widen_windows_default_executor(loop: asyncio.AbstractEventLoop, *, platform: str | None = None) -> None:
    """Give Textual's per-timer sleeper threads room on Windows."""

    if (os.name if platform is None else platform) != "nt" or loop in _WIDENED_LOOPS:
        return
    loop.set_default_executor(
        ThreadPoolExecutor(max_workers=_WINDOWS_EXECUTOR_WORKERS, thread_name_prefix="defenseclaw-tui")
    )
    _WIDENED_LOOPS.add(loop)


TOKENS = DEFAULT_TOKENS


def _config_error_summary(path: Path, error: Exception) -> str:
    """Keep the actionable config failure visible at 80 columns."""

    lines = re.findall(r"\bline (\d+)\b", str(error))
    location = f" line {lines[-1]}" if lines else ""
    return f"{path.name}{location} is invalid; run defenseclaw config validate"


class _ConfigGenerationChangedError(RuntimeError):
    """The watched config moved while a background reload was in flight."""


@dataclass(frozen=True)
class GatewayHealthResult:
    """One sidecar API probe and its optional fresh health payload."""

    state: str
    detail: str = ""
    snapshot: HealthSnapshot | None = None


def _load_config_generation(path: Path, expected: ConfigGeneration) -> object:
    """Load exactly ``expected`` while cooperating writers are excluded."""

    with config_module.locked_config_yaml(str(path)):
        before = probe_config_generation(path)
        if before != expected:
            raise _ConfigGenerationChangedError("config changed before reload")
        loaded = config_module.load()
        after = probe_config_generation(path)
        if after != expected:
            raise _ConfigGenerationChangedError("config changed during reload")
    return loaded


# How long the read-back after an editor save waits for config.yaml.lock.
_SAVE_READ_BACK_LOCK_TIMEOUT_S = 5.0


def _read_back_config_generation(path: Path, timeout_s: float) -> tuple[ConfigGeneration, object]:
    """Load config.yaml and its generation while writers are excluded.

    Waits at most ``timeout_s`` for the writer lock (ConfigLockBusyError
    after that), so a stalled writer cannot hold the caller forever.
    """

    from defenseclaw import config_writer

    with config_writer.hold_lock(str(path), timeout_s=timeout_s):
        generation = probe_config_generation(path)
        if generation is None:
            raise _ConfigGenerationChangedError("config.yaml could not be read")
        loaded = config_module.load()
    return generation, loaded


# Wizard rows whose value changes must re-derive the conditional field groups
# (e.g. picking ``bedrock`` reveals the Bedrock region/auth rows). Keyed by the
# CLI flag for flagged rows, and by the visible label for flag-less rows such as
# the custom-provider ``Action`` selector.
_SETUP_DRIVER_FLAGS: dict[SetupWizard, frozenset[str]] = {
    SetupWizard.LLM: frozenset({"--provider", "--role"}),
    SetupWizard.GUARDRAIL: frozenset({"--connector"}),
    SetupWizard.CUSTOM_PROVIDERS: frozenset({"--base-provider-type"}),
}
_SETUP_DRIVER_LABELS: dict[SetupWizard, frozenset[str]] = {
    SetupWizard.CONNECTOR_SETUP: frozenset({"Connector", "Action"}),
    # The guardrail judge "Provider" row carries no flag (it is emitted as
    # ``--judge-provider`` by the arg builder), so it must be matched by label.
    SetupWizard.GUARDRAIL: frozenset({"Provider", "Scope"}),
    SetupWizard.CUSTOM_PROVIDERS: frozenset({"Action"}),
    # setup shows the harness and consent rows; doctor hides them.
    SetupWizard.SANDBOX: frozenset({"Action"}),
}


_DEFENSECLAW_LOGO = (
    "██████╗ ███████╗███████╗███████╗███╗   ██╗███████╗███████╗ ██████╗██╗      █████╗ ██╗    ██╗\n"
    "██╔══██╗██╔════╝██╔════╝██╔════╝████╗  ██║██╔════╝██╔════╝██╔════╝██║     ██╔══██╗██║    ██║\n"
    "██║  ██║█████╗  █████╗  █████╗  ██╔██╗ ██║███████╗█████╗  ██║     ██║     ███████║██║ █╗ ██║\n"
    "██║  ██║██╔══╝  ██╔══╝  ██╔══╝  ██║╚██╗██║╚════██║██╔══╝  ██║     ██║     ██╔══██║██║███╗██║\n"
    "██████╔╝███████╗██║     ███████╗██║ ╚████║███████║███████╗╚██████╗███████╗██║  ██║╚███╔███╔╝\n"
    "╚═════╝ ╚══════╝╚═╝     ╚══════╝╚═╝  ╚═══╝╚══════╝╚══════╝ ╚═════╝╚══════╝╚═╝  ╚═╝ ╚══╝╚══╝"
)
_DEFENSECLAW_LOGO_WIDTH = max(len(line) for line in _DEFENSECLAW_LOGO.splitlines())
_DEFENSECLAW_WORDMARK = "DEFENSECLAW"


def _overview_banner_lines(width: int) -> int:
    """Rows the Overview banner takes when the body is ``width`` cells wide."""

    if width >= _DEFENSECLAW_LOGO_WIDTH:
        return len(_DEFENSECLAW_LOGO.splitlines())
    return 1


def _hanging_text(head: str, tail: str, style: str) -> Table:
    """``head tail`` whose wrapped lines start under ``tail``, not at the edge (GAP-2550)."""

    grid = Table.grid(padding=(0, 1))
    grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(Text(head, style=style), Text(tail, style=style))
    return grid


class _OverviewBanner:
    """The block-letter logo, or a one-line wordmark where the logo would wrap.

    The logo is 92 cells wide; in an 80-column terminal Rich folded each row
    into two, so the Overview opened on a smear of block glyphs that pushed
    everything useful below the fold. The choice is made at render time, so
    it follows the real body width (including resizes) without the
    snapshot worker needing to know the terminal size.
    """

    def __init__(self, style: str) -> None:
        self.style = style

    def __rich_console__(self, console: Any, options: Any) -> Iterator[Text]:
        if options.max_width >= _DEFENSECLAW_LOGO_WIDTH:
            yield Text(_DEFENSECLAW_LOGO, style=self.style, no_wrap=True)
        else:
            yield Text(_DEFENSECLAW_WORDMARK, style=self.style, no_wrap=True)

    def __rich_measure__(self, console: Any, options: Any) -> Measurement:
        return Measurement(len(_DEFENSECLAW_WORDMARK), _DEFENSECLAW_LOGO_WIDTH)


_ON_PATH_TTL_SECONDS = 15.0
_on_path_cache: dict[str, tuple[float, bool]] = {}


def _on_path(name: str, *, now: float | None = None) -> bool:
    """Whether scanner ``name`` is installed, with a short cache for render paths.

    The scanners DefenseClaw installs live in its own environment's scripts
    directory, which need not be on ``PATH`` (``defenseclaw status`` and
    ``doctor`` look there first, then on ``PATH``): resolve_scanner_binary.
    """

    now = monotonic() if now is None else now
    cached = _on_path_cache.get(name)
    if cached is not None and now - cached[0] < _ON_PATH_TTL_SECONDS:
        return cached[1]
    found = resolve_scanner_binary(name) is not None
    _on_path_cache[name] = (now, found)
    return found


def _detail_pairs_markup(title: str, pairs: Iterable[tuple[object, object]]) -> str:
    """Detail-pane markup for a title and ``key: value`` rows.

    Titles, keys and values are event/registry/inventory data (target
    names, audit details, source ids), so they are escaped: a value such
    as ``[red]x`` or ``[/]`` must show literally instead of restyling or
    breaking the whole pane.
    """

    lines = [f"[bold #A78BFA]{rich_escape(str(title))}[/]"]
    lines.extend(f"{rich_escape(str(key))}: {rich_escape(str(value))}" for key, value in pairs)
    return "\n".join(lines)


def _mini_bar(value: int, max_value: int, width: int = 14) -> str:
    """Return a small block-glyph bar suitable for inline use in panels."""

    if max_value <= 0:
        return ""
    ratio = max(0.0, min(1.0, value / max_value))
    filled = int(round(ratio * width))
    return "▰" * filled + "▱" * (width - filled)


def _wrap_at_separators(value: str, width: int) -> str:
    """``value`` in lines of at most ``width`` cells, broken at spaces or after "." or "/".

    Spaces come first: breaking only after "." or "/" cut "block CRITICAL ·
    al" / "ert MEDIUM+" mid-word (GAP-2501). A piece longer than a line is
    still cut, as ``overflow="fold"`` would.
    """

    if width <= 0 or len(value) <= width:
        return value
    lines: list[str] = []
    line = ""
    for piece in re.split(r"(?<=[./ ])", value):
        while len(piece.rstrip()) > width:
            if line.strip():
                lines.append(line.rstrip())
            line = ""
            lines.append(piece[:width])
            piece = piece[width:]
        if line and len(line) + len(piece.rstrip()) > width:
            lines.append(line.rstrip())
            line = ""
        line += piece
    if line.strip():
        lines.append(line.rstrip())
    return "\n".join(lines)


def _fit_units(units: Sequence[Text], width: int, sep: str = "   ") -> Text:
    """``units`` joined by ``sep``, starting a new line before a unit that would not fit.

    A folding cell breaks at any space, so at 80 columns "0 blocked   0
    allowed" read "0 blocked   0" / "allowed" and "201 processes" lost its
    unit (GAP-2521). Each unit stays whole unless it alone is too wide.
    """

    out = Text()
    used = 0
    for unit in units:
        if used and used + len(sep) + unit.cell_len > width:
            out.append("\n")
            used = 0
        elif used:
            out.append(sep)
            used += len(sep)
        out.append_text(unit)
        used += unit.cell_len
    return out


def _count_unit(count: object, label: str, color: str) -> Text:
    """ "3 blocked" with the number in ``color``."""

    unit = Text(str(count), style=color)
    unit.append(f" {label}")
    return unit


# Stores opened by background readers; shutdown interrupts their queries.
_LIVE_WORKER_STORES: weakref.WeakSet[Any] = weakref.WeakSet()

PANELS = (
    ("overview", "1", "Overview"),
    ("alerts", "2", "Alerts"),
    ("skills", "3", "Skills"),
    ("mcps", "4", "MCPs"),
    ("plugins", "5", "Plugins"),
    ("tools", "T", "Tools"),
    ("inventory", "6", "Inventory"),
    ("sandboxes", "7", "Sandboxes"),
    ("logs", "8", "Logs"),
    ("audit", "9", "Audit"),
    ("activity", "A", "Activity"),
    ("ai", "V", "AI Discovery"),
    ("runtime", "N", "Runtime"),
    ("registries", "R", "Registries"),
    ("policies", "P", "Policies"),
    ("setup", "0", "Setup"),
)

# Panels whose tab shows only where they apply (_panel_hidden): Routing
# while routing is on or routing.admin is set. Kept out of PANELS so the
# tab strip of every other install is unchanged.
# Vault where sandboxes run (Linux and macOS).
OPTIONAL_PANELS = (("routing", "M", "Routing"), ("vault", "K", "Vault"))
ALL_PANELS = PANELS + OPTIONAL_PANELS

# Letter panel keys work only in the case the tab strip and ? help show
# (T A V N R P). Lowercase letters used to switch panels too, so the word
# "krea" typed on Activity went r -> Registries, e -> registry require
# (GAP-2438); lowercase ``t`` was already free for panel-local use.
CASE_SENSITIVE_PANEL_KEYS = frozenset(key for _name, key, _label in ALL_PANELS if key.isalpha())
PANEL_SHORTCUTS = {key.lower(): name for name, key, _label in ALL_PANELS if key not in CASE_SENSITIVE_PANEL_KEYS}
CASE_SENSITIVE_PANEL_SHORTCUTS = {key: name for name, key, _label in ALL_PANELS if key in CASE_SENSITIVE_PANEL_KEYS}
# Panels whose own action takes the capital letter keep the lowercase letter
# as the way to that panel: Sandboxes pulls a copy on P and p opens Policies.
LOWERCASE_PANEL_FALLBACK: dict[str, frozenset[str]] = {"sandboxes": frozenset({"p", "r"})}
# The DISCOVERED AI AGENTS name keeps up to this many cells while the vendor
# and confidence columns are dropped (GAP-2434).
AI_AGENT_NAME_MIN = 40

# How long a successful command's progress strip stays before hiding itself.
STRIP_SUCCESS_SECONDS = 8.0


def _panel_label(panel: str) -> str:
    """The tab label for ``panel`` ("MCPs", not ``"mcps".title()`` = "Mcps")."""

    return next((label for name, _key, label in ALL_PANELS if name == panel), panel.title())


def _catalog_loaded_text(panel: str, model: Any) -> str:
    """How a catalog load ended; rows the agent skips are not counted as loaded (GAP-2531)."""

    label = _panel_label(panel)
    skipped = model.not_loaded_count() if hasattr(model, "not_loaded_count") else 0
    if skipped:
        return f"{label}: {len(model.items)} listed, {skipped} not loaded by the agent (see the row's detail)."
    return f"{label}: {len(model.items)} loaded."


PANEL_NAMES = {name for name, _key, _label in ALL_PANELS}


@dataclass(frozen=True)
class _PanelRenderSnapshot:
    """Immutable, widget-free content prepared for one panel generation."""

    generation: int
    panel: str
    body_text: str
    body_renderable: RenderableType
    table_columns: tuple[str, ...]
    table_rows: tuple[tuple[str, ...], ...]
    detail_text: str
    chip_click_segments: tuple[tuple[int, int, str], ...]


@dataclass(frozen=True)
class _OverviewRenderSnapshot:
    """One coherent Overview sample reused by every visible surface."""

    generation: int
    body_text: str
    body_renderable: RenderableType
    metrics: tuple[MetricDatum, ...]
    connector_rows: tuple[ConnectorOverviewRow, ...]
    enforcement: EnforcementCounts
    body_signature: tuple[object, ...]
    connector_rows_signature: tuple[object, ...]
    live_data_signature: tuple[object, ...]
    scope_text: str
    skill_scanner_available: bool
    audit_version: object | None
    hook_stats: tuple[tuple[str, int, int, int, object | None], ...]
    last_good_hook_stats: tuple[tuple[str, int, int, int, object | None], ...]
    # The terminal size the body was laid out for (_overview_layout_key).
    layout: tuple[int, int]


@dataclass(frozen=True)
class _SignalRefreshSnapshot:
    """Worker-loaded Alerts/Audit/Logs data, free of live sqlite handles."""

    source_token: tuple[str, str]
    alert_events: tuple[Any, ...]
    scan_blocks: tuple[Any, ...]
    egress_events: tuple[Any, ...]
    audit_events: tuple[Any, ...]
    audit_error: str
    log_lines: tuple[tuple[str, tuple[str, ...]], ...]
    log_errors: tuple[tuple[str, str], ...]
    verdict_rows: tuple[Any, ...]
    otel_rows: tuple[Any, ...]
    log_refresh_signatures: tuple[tuple[str, object], ...]
    doctor: DoctorCache | None
    silent_bypass: int


@dataclass(frozen=True)
class _OverviewDiskRefreshSnapshot:
    """Worker-loaded Overview disk data used after passive health polls."""

    source_token: tuple[str, str]
    alert_events: tuple[Any, ...]
    scan_blocks: tuple[Any, ...]
    egress_events: tuple[Any, ...]
    enforcement: EnforcementCounts
    doctor: DoctorCache | None
    silent_bypass: int


class _BodyStatic(Static):
    """The shared ``#body`` Static, made mouse-aware for the connector chip.

    E1: the connector-filter chip is rendered as a line of this Static, and
    Textual's ``@click`` action-link markup crashes the compositor when it is
    painted into this shared body (``Style.meta`` ``UnpicklingError`` — see the
    project memory note). So instead of action links, clicks are mapped from
    coordinates here and handed to :meth:`DefenseClawTUI._handle_body_chip_click`,
    which resolves the click to a chip segment (or opens the filter picker).
    """

    def on_click(self, event: events.Click) -> None:
        handler = getattr(self.app, "_handle_body_chip_click", None)
        if handler is not None and handler(event.x, event.y):
            event.stop()


class _PanelMain(Vertical):
    """``#panel-main``: re-fits an open detail once the pane has its new size.

    A terminal resize renders the detail from ``call_after_refresh``, which
    can still measure the old layout, and a fixed 0.25 s re-check came too
    early on a slow terminal: grown from 80x24 the box kept its old 16 rows
    under blank rows until the next refresh tick (GAP-2603). This pane's own
    Resize arrives after it is laid out at the new size.
    """

    def on_resize(self, event: events.Resize) -> None:
        recheck = getattr(self.app, "_recheck_detail_box", None)
        if recheck is not None:
            self.app.call_after_refresh(recheck)


class DefenseClawTUI(SandboxPanelMixin, PolicyPanelMixin, RoutingPanelMixin, VaultPanelMixin, App[None]):
    """Textual TUI foundation.

    This first slice intentionally implements shell, routing, command
    input, Activity streaming, and placeholder panels. Full panel parity
    is driven by the migration ledger and the design spec.
    """

    # Screen gets "-short" up to 30 rows (see the #body-panel CSS).
    VERTICAL_BREAKPOINTS = [(0, "-short"), (31, "-tall")]

    CSS = TEXTUAL_CSS + """
    Screen {
        background: TOKEN_SURFACE_BASE;
        color: TOKEN_TEXT_PRIMARY;
    }

    #root {
        height: 100%;
        width: 100%;
    }

    /* Two rows: the tabs and their own underline. A border under that
       drew a second full-width rule and cost a row on an 80x24 screen. */
    #header {
        height: 2;
        padding: 0 1;
        background: TOKEN_SURFACE_PANEL;
    }

    #title {
        width: auto;
        margin-right: 1;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    #tabs {
        width: 1fr;
        color: TOKEN_TEXT_SECONDARY;
    }

    #command-button,
    #help-button {
        width: 5;
        min-width: 5;
        height: 1;
        margin: 0 0 0 1;
        border: none;
        background: TOKEN_SURFACE_RAISED;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    #body-panel {
        height: 1fr;
        margin: 1 1 0 1;
        padding: 1 2;
        border: none;
        background: TOKEN_SURFACE_BASE;
    }

    /* On a short terminal (80x24) the blank rows above the body go to content. */
    Screen.-short #body-panel {
        margin: 0 1;
        padding: 0 2 1 2;
    }

    /* ...and so do the blank rows under the header and each button bar, so
       a list keeps its rows under an open detail (GAP-1380, GAP-1541). */
    Screen.-short #body,
    Screen.-short .panel-controls {
        margin-bottom: 0;
    }

    /* The Inventory bars give rows to the table at 80x24 (GAP-2051): no
       scrollbar row under the tabs (the "more" mark on the border says the
       bar scrolls) and no box around the filter chips. */
    Screen.-short #inventory-controls {
        scrollbar-size-horizontal: 0;
    }

    Screen.-short #inventory-filter-controls {
        border: none;
    }

    #body {
        height: auto;
        margin-bottom: 1;
        color: TOKEN_TEXT_PRIMARY;
    }

    /* Wrapper that lets the Overview body scroll. A bare Static can't
       scroll in Textual, so a tall Overview (many connectors + all the
       panels) clipped the CONNECTORS / AI-agents boxes off-screen. Default
       height:auto keeps it a small header for the DataTable panels; the
       ``overview-scroll`` class makes it fill + scroll only on the Overview.
       Elsewhere a scrollbar left over from it took two columns: a line as
       wide as the body wrapped, and the extra row kept the scrollbar. */
    #body-scroll {
        height: auto;
        overflow-y: hidden;
    }

    #body-scroll.overview-scroll {
        height: 1fr;
        overflow-y: auto;
    }

    .panel-controls {
        /* Buttons that don't fit scroll sideways (a scrollbar row appears)
           instead of being cut off mid-word at 80 columns (GAP-1166). */
        height: auto;
        max-height: 4;
        overflow-x: auto;
        overflow-y: hidden;
        scrollbar-size-horizontal: 1;
        margin-bottom: 1;
        padding: 0 1;
        border: round TOKEN_BORDER_MUTED;
        border-subtitle-color: TOKEN_ACCENT_CYAN;
        background: TOKEN_SURFACE_RAISED;
    }

    .panel-controls > .control-row {
        height: 1;
        width: auto;
    }

    .panel-controls Button {
        height: 1;
        min-width: 8;
        margin: 0 1 0 0;
        border: none;
        background: TOKEN_SURFACE_PANEL;
        color: TOKEN_TEXT_PRIMARY;
    }

    .panel-controls Button.active-chip {
        background: TOKEN_SURFACE_SELECTED;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    .panel-controls Button.severity-critical {
        color: TOKEN_ACCENT_RED;
    }

    .panel-controls Button.severity-high {
        color: TOKEN_ACCENT_ORANGE;
    }

    .panel-controls Button.severity-medium {
        color: TOKEN_ACCENT_AMBER;
    }

    .panel-controls Button.severity-low {
        color: TOKEN_ACCENT_BLUE;
    }

    .panel-controls.hidden {
        display: none;
    }

    /* Catalog filter Input widgets need an explicit narrow width or
       they greedily consume the whole row and push every action
       button off the right edge. 24 cells fits "Filter MCPs by name"
       comfortably while leaving room for the seven-to-ten button
       chips that follow. */
    .panel-controls Input {
        width: 24;
        min-width: 16;
        height: 1;
        margin: 0 1 0 0;
    }

    /* Stdin pipe shown only while a command is actually running so
       operators can finish interactive subprocesses (e.g. typing "3"
       at a `Selection [3]:` prompt) with a click instead of trying
       to forward single keystrokes through the panel handler. */
    #activity-stdin {
        display: none;
        height: 3;
        margin: 0 1;
        border: round TOKEN_BORDER_ACTIVE;
        background: TOKEN_SURFACE_RAISED;
    }

    #activity-stdin.open {
        display: block;
    }

    #overview-metrics {
        margin-bottom: 1;
    }

    #overview-scope {
        margin-bottom: 1;
    }

    .hidden {
        display: none;
    }

    #panel-table {
        height: 1fr;
        /* With a detail pane open at 80x24 the list kept only its header
           (or nothing): keep the header and two rows, plus the sideways
           scrollbar a wide table shows (GAP-1380). */
        min-height: 4;
        border: none;
        background: TOKEN_SURFACE_BASE;
        color: TOKEN_TEXT_PRIMARY;
    }

    #panel-table > .datatable--header {
        background: TOKEN_SURFACE_PANEL;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    #panel-table > .datatable--odd-row,
    #panel-table > .datatable--even-row {
        color: TOKEN_TEXT_PRIMARY;
        background: TOKEN_SURFACE_RAISED;
    }

    #panel-table > .datatable--cursor,
    #panel-table:focus > .datatable--cursor {
        color: TOKEN_TEXT_PRIMARY;
        background: TOKEN_SURFACE_SELECTED;
        text-style: bold;
    }

    #panel-table.hidden {
        display: none;
    }

    /* Shared split layout (widgets/panel_split.py). #panel-split fills the
       body under the header and button bar; the nav list and the aside size
       to their content, up to its height. It is hidden on the Overview and
       the help sheet, whose #body fills the panel instead. #panel-nav is
       NAV_WIDTH columns wide. */
    #panel-split {
        height: 1fr;
    }

    #panel-main {
        width: 1fr;
        height: 1fr;
    }

    #panel-nav {
        width: 30;
        height: auto;
        max-height: 100%;
        margin: 0 1 0 0;
        padding: 0 1;
        border: round TOKEN_BORDER_MUTED;
        background: TOKEN_SURFACE_BASE;
        color: TOKEN_TEXT_PRIMARY;
    }

    #panel-aside {
        width: 38%;
        height: auto;
        max-height: 100%;
        margin: 0 0 0 1;
        padding: 0 1;
        border: round TOKEN_BORDER_ACTIVE;
        border-title-color: TOKEN_ACCENT_VIOLET;
        border-title-style: bold;
        background: TOKEN_SURFACE_RAISED;
        color: TOKEN_TEXT_PRIMARY;
    }

    /* The config editor's aside only describes the focused field; a
       narrower one gives the Value column room for whole paths at 160
       columns (GAP-2253). Keep in sync with CONFIG_ASIDE_SHARE. */
    #panel-split.narrow-aside #panel-aside {
        width: 28%;
    }

    /* With a nav list the table gets a box titled with the active item,
       sized to its rows (it scrolls past the split's height, or past 60%
       when the aside sits below it). */
    #panel-split.with-nav #panel-table {
        height: auto;
        max-height: 100%;
        border: round TOKEN_BORDER_MUTED;
        border-title-color: TOKEN_ACCENT_CYAN;
        border-title-style: bold;
    }

    #panel-split.with-nav.aside-below #panel-table {
        max-height: 60%;
    }

    #panel-split.with-nav #panel-table:focus {
        border: round TOKEN_BORDER_ACTIVE;
    }

    #ai-model-table-label,
    #ai-product-table-label {
        height: 1;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    #ai-model-table {
        height: auto;
        min-height: 2;
        max-height: 8;
        margin-bottom: 1;
        border: none;
        background: TOKEN_SURFACE_BASE;
        color: TOKEN_TEXT_PRIMARY;
    }

    #ai-model-table > .datatable--header {
        background: TOKEN_SURFACE_PANEL;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    #ai-model-table > .datatable--odd-row,
    #ai-model-table > .datatable--even-row {
        color: TOKEN_TEXT_PRIMARY;
        background: TOKEN_SURFACE_RAISED;
    }

    #ai-model-table > .datatable--cursor,
    #ai-model-table:focus > .datatable--cursor {
        color: TOKEN_TEXT_PRIMARY;
        background: TOKEN_SURFACE_SELECTED;
        text-style: bold;
    }

    #panel-table.ai-step-aside {
        display: none;
    }

    #ai-model-table.hidden,
    #ai-model-table-label.hidden,
    #ai-product-table-label.hidden {
        display: none;
    }

    #detail-panel {
        height: auto;
        max-height: 16;
        margin-top: 1;
        padding: 1 2;
        border: round TOKEN_BORDER_ACTIVE;
        border-title-color: TOKEN_ACCENT_VIOLET;
        border-title-style: bold;
        background: TOKEN_SURFACE_RAISED;
        color: TOKEN_TEXT_PRIMARY;
        overflow-y: auto;
        scrollbar-size-vertical: 1;
    }

    #detail-panel.hidden {
        display: none;
    }

    /* Short terminals: a 16-row detail pane left the table only its header,
       so the row being described was off screen. */
    #detail-panel.compact {
        max-height: 7;
        margin-top: 0;
        padding: 0 2;
    }

    /* An aside moved below the table keeps the table's first rows on a
       short terminal; it scrolls. */
    #detail-panel.compact.aside-below {
        max-height: 5;
        /* One blank row between the table and the card below it (GAP-2167). */
        margin-top: 1;
    }

    #detail-panel-body {
        height: auto;
        width: 1fr;
        color: TOKEN_TEXT_PRIMARY;
    }

    #activity {
        height: 11;
        margin: 1;
        padding: 0 1;
        border: round TOKEN_BORDER_MUTED;
        background: TOKEN_SURFACE_RAISED;
    }

    #activity.hidden {
        display: none;
    }

    #activity.compact {
        height: 6;
    }

    #command-input {
        display: none;
        margin: 0 1;
        border: round TOKEN_BORDER_ACTIVE;
        background: TOKEN_SURFACE_RAISED;
    }

    #command-input.open {
        display: block;
    }

    #command-palette {
        height: 14fr;
        max-height: 14;
        margin: 0 1 1 1;
        border: round TOKEN_BORDER_ACTIVE;
        background: TOKEN_SURFACE_PANEL;
    }

    #command-palette > .datatable--header {
        background: TOKEN_SURFACE_RAISED;
        color: TOKEN_ACCENT_CYAN;
        text-style: bold;
    }

    #command-palette > .datatable--cursor,
    #command-palette:focus > .datatable--cursor {
        background: TOKEN_SURFACE_SELECTED;
        color: TOKEN_TEXT_PRIMARY;
        text-style: bold;
    }

    #command-palette.hidden {
        display: none;
    }

    /* The command-progress strip is the single source of truth for
       command lifecycle. Hidden when idle; only visible while running
       or after a finish/rejection awaiting dismissal. Five rows tall
       (2 borders + 3 content rows) so we can show: WHAT ran, WHAT it's
       doing now, and WHAT to do next, without cramming. */
    #command-progress {
        height: 5;
        margin: 0 1;
        padding: 0 1;
        border: round TOKEN_BORDER_MUTED;
        background: TOKEN_SURFACE_RAISED;
    }

    #command-progress.hidden {
        display: none;
    }

    #command-progress.running {
        border: round TOKEN_ACCENT_AMBER;
    }

    #command-progress.success {
        border: round TOKEN_ACCENT_GREEN;
    }

    #command-progress.failure {
        border: round TOKEN_ACCENT_RED;
    }

    #command-progress.rejected {
        border: round TOKEN_ACCENT_RED;
    }

    #command-progress-header {
        height: 1;
        width: 1fr;
    }

    #command-progress-icon {
        width: 3;
        content-align: left middle;
    }

    #command-progress-label {
        width: 1fr;
        content-align: left middle;
        color: TOKEN_TEXT_PRIMARY;
        text-style: bold;
    }

    #command-progress-duration {
        width: auto;
        min-width: 8;
        margin-right: 1;
        content-align: right middle;
        color: TOKEN_TEXT_SECONDARY;
    }

    #command-progress-action {
        width: auto;
        min-width: 11;
        height: 1;
        margin: 0;
        padding: 0 1;
    }

    #command-progress-snippet {
        height: 1;
        width: 1fr;
        color: TOKEN_TEXT_SECONDARY;
        text-style: italic;
    }

    #command-progress-hint {
        height: 1;
        width: 1fr;
        color: TOKEN_TEXT_MUTED;
    }

    #status {
        height: 1;
        padding: 0 1;
        background: TOKEN_SURFACE_RAISED;
        color: TOKEN_TEXT_SECONDARY;
        /* A cut status line ends with "…", not mid-word (GAP-1541). */
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }

    #hint {
        height: 2;
        padding: 0 1;
        background: TOKEN_SURFACE_SELECTED;
        color: TOKEN_TEXT_PRIMARY;
        text-style: bold;
    }

    .success {
        color: TOKEN_ACCENT_GREEN;
    }

    .failure {
        color: TOKEN_ACCENT_RED;
    }
    """.replace("TOKEN_SURFACE_BASE", TOKENS.surface_base).replace(
        "TOKEN_TEXT_PRIMARY", TOKENS.text_primary
    ).replace("TOKEN_SURFACE_PANEL", TOKENS.surface_panel).replace(
        "TOKEN_BORDER_MUTED", TOKENS.border_muted
    ).replace("TOKEN_ACCENT_CYAN", TOKENS.accent_cyan).replace(
        "TOKEN_TEXT_SECONDARY", TOKENS.text_secondary
    ).replace(
        "TOKEN_TEXT_MUTED", TOKENS.text_muted
    ).replace("TOKEN_SURFACE_RAISED", TOKENS.surface_raised).replace(
        "TOKEN_SURFACE_SELECTED", TOKENS.surface_selected
    ).replace(
        "TOKEN_BORDER_ACTIVE", TOKENS.border_active
    ).replace("TOKEN_ACCENT_GREEN", TOKENS.accent_green).replace(
        "TOKEN_ACCENT_RED", TOKENS.accent_red
    ).replace("TOKEN_ACCENT_ORANGE", TOKENS.accent_orange).replace(
        "TOKEN_ACCENT_BLUE", TOKENS.accent_blue
    ).replace(
        "TOKEN_ACCENT_AMBER", TOKENS.accent_amber
    ).replace("TOKEN_ACCENT_VIOLET", TOKENS.accent_violet)

    # Textual >=8.2.0: enable cross-container drag-selection with
    # auto-scroll. Operators routinely want to copy log lines, activity
    # entries, and stretches of catalog tables; in 7.x this was widget-
    # bound and clunky. With auto-scroll on, dragging the selection past
    # the viewport edge scrolls the panel so multi-page selections work
    # naturally. Combined with the ``Y`` (yank) hotkey wired earlier,
    # this is the primary copy-to-clipboard workflow.
    #
    # Tuning rationale:
    #   * ``SELECT_AUTO_SCROLL_LINES`` defaults to 1 — too granular for
    #     our wide log panels. 3 lines/frame matches the visual cadence
    #     of our RichLog scroll speed.
    #   * ``SELECT_AUTO_SCROLL_SPEED`` left at default (50 ms) — faster
    #     than that produced a "snap" effect during testing.
    ENABLE_SELECT_AUTO_SCROLL = True
    SELECT_AUTO_SCROLL_LINES = 3
    # Textual's own command palette claims Ctrl+P with priority, which made
    # the advertised Ctrl+P panel jumper unreachable (and offered a second,
    # unrelated theme switcher). DefenseClaw has its own palette (: / Ctrl+K).
    ENABLE_COMMAND_PALETTE = False

    BINDINGS = [
        Binding("ctrl+c", "cancel_or_quit", "Cancel/Quit", priority=True),
        Binding("q", "local_close", "Close or quit", show=False),
        Binding("?", "toggle_help", "Help"),
        Binding(":", "open_command", "Command"),
        Binding("ctrl+k", "open_command", "Command"),
        # Priority, so it wins over Textual's own command palette on Ctrl+P
        # (App.COMMAND_PALETTE_BINDING, itself a priority binding).
        Binding("ctrl+p", "open_panel_jumper", "Jump panel", priority=True),
        # Ctrl+\ opens the theme picker. ``\`` was chosen because it's
        # not claimed by readline / GNU terminal conventions, doesn't
        # collide with the setup-wizard's Ctrl+T (reveal secrets), and
        # is reachable on US/UK/Intl keyboards (next to Enter). Theme
        # switching is low-frequency so a unique-but-discoverable key
        # is more useful than a Ctrl+letter that fights with existing
        # bindings.
        Binding("ctrl+backslash", "open_theme_picker", "Theme", show=False),
        # Y / Ctrl+S target the *most recent* Activity entry's output
        # so they work the same from any panel — no need to switch to
        # Activity first just to grab the log. Both are global and
        # priority=False so Input widgets (command drawer, modal
        # forms) absorb the keystroke when they're focused.
        Binding("Y", "yank_output", "Copy last output", show=False),
        Binding("ctrl+s", "save_last_run_log", "Save log", show=False),
        # ``D`` (uppercase) runs ``defenseclaw doctor`` as a quick
        # background health probe and toasts the summary. Distinct
        # from lowercase ``d`` on Overview (which goes through the
        # full preview/streaming pipeline) so operators on any panel
        # can ask "is everything still OK?" without disturbing the
        # current panel or Activity log.
        Binding("D", "run_diagnose", "Diagnose", show=False),
        Binding("tab", "next_panel", "Next"),
        Binding("shift+tab", "previous_panel", "Previous"),
    ]

    def __init__(
        self,
        *,
        config: object | None = None,
        data_dir: str | Path | None = None,
        alerts_model: AlertsPanelModel | None = None,
        registries_model: RegistriesPanelModel | None = None,
        skills_model: SkillsPanelModel | None = None,
        mcps_model: MCPsPanelModel | None = None,
        plugins_model: PluginsPanelModel | None = None,
        tools_model: ToolsPanelModel | None = None,
        logs_model: LogsPanelModel | None = None,
        audit_model: AuditPanelModel | None = None,
        overview_model: OverviewPanelModel | None = None,
        inventory_model: InventoryPanelModel | None = None,
        ai_discovery_model: AIDiscoveryPanelModel | None = None,
        runtime_model: RuntimePanelModel | None = None,
        sandbox_model: SandboxesPanelModel | None = None,
        policy_model: PoliciesPanelModel | None = None,
        routing_model: RoutingPanelModel | None = None,
        vault_model: VaultPanelModel | None = None,
        setup_model: SetupPanelModel | None = None,
        first_run_model: FirstRunPanelModel | None = None,
        first_run: bool = False,
        config_path: str | Path | None = None,
    ) -> None:
        super().__init__()
        # Textual defaults to two rows per wheel notch, which makes the dense
        # Overview dashboard feel like it is crawling. Keep this moderate so
        # logs/tables are still controllable while trackpad/wheel scrolling
        # moves a visible chunk of content.
        self.scroll_sensitivity_y = 6.0
        self.first_run_model = first_run_model or FirstRunPanelModel(active=first_run)
        self.executor = CommandExecutor()
        self.config = config
        # ``run_textual_tui`` passes the active path explicitly. Keeping the
        # default disabled prevents model-only tests and embedded consumers
        # from accidentally watching the operator's real home config.
        self._config_watcher = ConfigChangeWatcher(config_path) if config_path is not None else None
        self._config_poll_running = False
        # True while the read-back after an editor save runs (GAP-1049).
        self._config_read_back_running = False
        self._config_reload_count = 0
        self._config_error = ""
        # Set on each config-editor save: saved sections the CLI already applies.
        self._setup_cli_live_sections = ""
        self.data_dir = _resolve_data_dir(config, data_dir)
        # Operator's persisted session preferences (palette MRU,
        # per-panel "last seen" cursors, last filter, theme).
        # Stored in ``<data_dir>/tui-state.json`` mode 0600. Tokens
        # never live here — only opaque panel/command names.
        self.state_store = TUIStateStore(self.data_dir)
        self.state = self.state_store.load()
        if self.first_run_model.active:
            self.active_panel = "setup"
        else:
            # Plain ``defenseclaw tui`` should always land on the
            # overview dashboard. ``active_panel`` is still written for
            # older state files and unread-badge bookkeeping, but it is
            # intentionally not a launch preference.
            self.active_panel = "overview"
        self.help_open = False
        # Where the panel was scrolled when the help opened (the help shares
        # the panel's scroller).
        self._help_return_scroll = 0.0
        self.activity_lines: list[str] = []
        # Where the last output line starts in the Activity log while it may
        # still get its rest (GAP-2284); None once anything else is written.
        self._activity_open_line: tuple[bool, int] | None = None
        self.body_text = ""
        # E1: per-render map of clickable connector-chip segments,
        # ``[(col_start, col_end, connector)]`` in visible columns of the chip
        # line (``connector == ""`` is the All segment). Rebuilt by
        # :meth:`_connector_chip_text` and consumed by
        # :meth:`_handle_body_chip_click`; empty when no chip is shown.
        self._chip_click_segments: list[tuple[int, int, str]] = []
        # Shared split layout: the body's one-line nav switcher (panel, body
        # line, click targets), the aside shown below the table on a narrow
        # terminal, and the last aside drawn on the right.
        self._nav_switcher_hit: tuple[str, int, NavSwitcher] | None = None
        self._panel_aside_below: RenderableType | None = None
        self._detail_max_height: int | None = None
        self._aside_box: tuple[int, int, int] = (0, 0, 0)
        self._aside_box_recheck = False
        self._last_aside_signature: tuple[object, ...] | None = None
        self.detail_text = ""
        self.status_text = ""
        # The panel that was on screen when the status line was last set.
        self._status_panel: str | None = None
        self._status_set_at = 0.0
        self.hint_text = ""
        self.command_running = False
        self.command_label = ""
        self._command_started_at: float = 0.0
        # Independent flag for the Shift+D "lightweight doctor" probe.
        # ``command_running`` only tracks the main executor pipeline,
        # so without this we'd let a second Shift+D press spawn a
        # parallel ``defenseclaw doctor`` subprocess.
        self._diagnose_running = False
        self.commands_run = 0
        audit_store = _audit_store(config)
        self._owned_ui_stores: list[object] = [audit_store] if audit_store is not None else []
        self.activity_model = ActivityPanelModel(self.data_dir, store=audit_store)
        self.alerts_model = alerts_model or AlertsPanelModel(self.data_dir, store=audit_store)
        self._registries_model_owned = registries_model is None
        self.registries_model = registries_model or RegistriesPanelModel(config, data_dir=self.data_dir)
        connector = _active_connector(config)
        self.skills_model = skills_model or SkillsPanelModel(connector=connector)
        self.mcps_model = mcps_model or MCPsPanelModel(connector=connector)
        self.plugins_model = plugins_model or PluginsPanelModel(connector=connector)
        self.tools_model = tools_model or ToolsPanelModel(audit_store, config=config)
        self.logs_model = logs_model or LogsPanelModel(self.data_dir, store=audit_store)
        self.audit_model = audit_model or AuditPanelModel(audit_store)
        self.overview_model = overview_model or OverviewPanelModel(_overview_config(config), version=__version__)
        self.overview_model.not_configured = config is None
        self.inventory_model = inventory_model or InventoryPanelModel(connector=connector)
        self.ai_discovery_model = ai_discovery_model or AIDiscoveryPanelModel()
        self._runtime_model_injected = runtime_model is not None
        self.runtime_model = runtime_model or RuntimePanelModel()
        if runtime_model is not None:
            self.overview_model.set_runtime_overview(self.runtime_model.overview())
        self._sandbox_init(sandbox_model)
        self._policy_init(policy_model)
        self._routing_init(routing_model)
        self._vault_init(vault_model)
        self.setup_model = setup_model or SetupPanelModel(config)
        self._catalog_load_seq: dict[str, int] = {}
        self.catalog_models: dict[str, CatalogListModel[Any]] = {
            "skills": self.skills_model,
            "mcps": self.mcps_model,
            "plugins": self.plugins_model,
            "tools": self.tools_model,
        }
        # 8.13: the shared connector filter. ``""`` means "All connectors"
        # (the single-connector default and the multi-connector landing
        # state). When set to an active connector name it scopes the
        # Overview tiles, the Alerts/Audit/Logs rows, and (pass 2) the
        # catalog/inventory rows to that connector. Cycled via the connector
        # chip (``m`` in a multi-connector install). Replaces the old
        # "focus one connector at a time" model.
        self.connector_filter = ""
        # One-shot guard: when a connector is selected on the Overview and its
        # per-connector aibom snapshot isn't loaded yet, we kick off the
        # inventory scan once so ENFORCEMENT can show real per-connector
        # Skills/MCPs/scan numbers instead of gateway-wide totals.
        self._enforcement_inventory_requested = False
        self._table_columns: tuple[str, ...] = ()
        self._table_rows: tuple[tuple[str, ...], ...] = ()
        self._periodic_refresh_running = False
        self._data_refresh_running = False
        self._data_refresh_force_pending = False
        self._raw_log_refresh_running = False
        self._raw_log_refresh_pending = False
        self._read_snapshot: TUIReadSnapshot | None = None
        self._snapshot_panel_revisions: dict[str, int] = {}
        self._last_data_refresh_error = ""
        audit_db = _audit_db_from_config(config)
        self._read_repository = (
            TUIReadRepository(audit_db, config=config) if audit_db else None
        )
        self._set_history_loading(self._read_repository is not None)
        self._slow_refresh_running = False
        self._roster_catalog_refresh_pending = False
        self._credentials_refresh_running = False
        self._health_poll_running = False
        self._ai_usage_poll_running = False
        self._runtime_poll_running = False
        self._observability_status_load_running = False
        self._observability_status_reload_pending = False
        # Fingerprints of the last payload pushed into the body and
        # detail ``Static`` widgets. Textual's ``Static.update`` forces
        # a layout pass even when the content is byte-for-byte
        # identical, so without these guards the 2 s
        # ``_periodic_refresh`` ticker tore the panel body down and
        # rebuilt it every tick — operators saw it as the panel
        # flickering and "switching between Activity and Logs". A
        # ``None`` sentinel means "force a repaint next render".
        self._last_body_signature: tuple[object, ...] | None = None
        self._last_detail_signature: tuple[object, ...] | None = None
        self._last_status_signature: str | None = None
        self._tab_label_cache: dict[str, str] = {}
        # Same idempotence guard for the shared ``#panel-table`` DataTable.
        # ``_render_panel_table`` clears and rebuilds every row, resets the
        # cursor, and refocuses the table on every call. Under the 2 s
        # ``_periodic_refresh`` ticker that meant the Logs / Audit feeds reset
        # their scroll + cursor twice a second, so operators couldn't read or
        # scroll a row before it jumped back to the top (and the constant
        # ``table.focus()`` stole focus, which read as the UI "jumping"). We
        # now skip the rebuild when the panel, columns, and rows are
        # unchanged. Cursor-only changes are applied with ``move_cursor``;
        # rebuilding thousands of unchanged log rows on every Up/Down press
        # was one of the TUI's largest interactive latency sources. ``None``
        # forces a repaint.
        self._last_table_signature: tuple[object, ...] | None = None
        self._rendered_table_row_keys: list[Any] = []
        self._next_table_row_key = 0
        self._last_ai_model_table_signature: tuple[object, ...] | None = None
        self._last_ai_model_scope_label: str | None = None
        # Overview renders ask for the same recent hook-event window several
        # times (header metrics, Enforcement, CONNECTORS rows). Cache it for a
        # single frame so keypresses don't wait behind repeated SQLite reads.
        self._connector_hook_event_cache_enabled = False
        self._recent_connector_hook_events_cache: list[Any] | None = None
        self._recent_connector_hook_scope_cache: dict[tuple[tuple[str, ...], str], dict[str, Any]] = {}
        self._hook_event_connector_cache: dict[int, str] = {}
        self._hook_event_decision_cache: dict[int, str] = {}
        self._hook_event_severity_cache: dict[int, str] = {}
        self._overview_metric_data_render_cache: tuple[MetricDatum, ...] | None = None
        self._overview_connector_rows_render_cache: list[ConnectorOverviewRow] | None = None
        self._overview_session_enforcement_counts_render_cache: EnforcementCounts | None = None
        self._connector_hook_event_stats_cache: dict[str, dict[str, Any]] | None = None
        self._connector_hook_event_stats_last_good: dict[str, dict[str, Any]] | None = None
        self._connector_hook_event_stats_version: object | None = None
        self._connector_hook_event_stats_attempted_version: object | None = None
        self._connector_hook_event_stats_loaded_at: float = 0.0
        self._overview_audit_version_cache: object | None = None
        self._overview_last_render_scroll_y: float | None = None
        self._overview_last_scroll_activity_at: float = 0.0
        self._overview_deferred_render_token: int = 0
        self._overview_sampled_refresh_scheduled = False
        self._overview_connector_rows_signature_cache: tuple[object, ...] | None = None
        self._overview_live_data_signature_cache: tuple[object, ...] | None = None
        # Panel navigation has two phases. The first mutates only lightweight
        # chrome so Textual can paint the selected tab immediately. Content is
        # prepared after that paint and applied only if this generation is
        # still current. Per-panel lanes coalesce repeated refresh requests;
        # Overview and Alerts can therefore prepare independently without a
        # slow SQLite aggregate starving the other panel.
        self._panel_render_generation = 0
        self._panel_render_queued: dict[str, int] = {}
        self._panel_render_running: set[str] = set()
        self._panel_render_pending: dict[str, tuple[int, DefenseClawTUI, tuple[str, object | None]]] = {}
        self._panel_passive_refresh_pending: set[str] = set()
        self._panel_render_workers: dict[str, Any] = {}
        self._panel_content_cache: dict[str, _PanelRenderSnapshot] = {}
        self._overview_render_snapshot: _OverviewRenderSnapshot | None = None
        self._applying_panel_snapshot = False
        self._signal_refresh_running = False
        self._signal_refresh_pending = False
        self._overview_disk_refresh_running = False
        self._overview_disk_refresh_pending = False
        # Cosmetic state writes are atomic but can still be slow on Windows
        # when endpoint protection scans the replacement file. Keep in-memory
        # unread/active-panel state synchronous, then debounce only the disk
        # flush; on_unmount performs the crash-safe final attempt.
        self._state_save_token = 0
        self._state_save_running = False
        self._state_save_pending = False
        self._state_save_worker: Any | None = None
        # Set while ``_render_panel_table`` programmatically restores the
        # DataTable cursor. Textual fires ``RowHighlighted`` for that move just
        # like a real keypress, and the handler would call the model's
        # ``set_cursor`` — which for Logs flips ``paused = True``. That
        # silently paused the live log stream the moment the panel opened. The
        # flag lets the handler ignore cursor changes it caused itself.
        self._restoring_table_cursor = False
        # Command-progress strip state machine. The strip is the single
        # source of truth for command lifecycle messaging — what ran,
        # what it's doing, and what to do next. ``idle`` means hidden;
        # a success hides itself after ``STRIP_SUCCESS_SECONDS`` (its hint
        # says so) and leaves its result on the status line; a failure,
        # cancellation or rejection stays until the user dismisses it.
        self._strip_state: str = "idle"
        self._strip_label: str = ""
        self._strip_started_at: float = 0.0
        self._strip_frozen_duration: float | None = None
        self._strip_last_output: str = ""
        # Every output line of the current run (capped), so a --json result
        # can be summarised instead of showing its last "}" (GAP-1681).
        self._strip_output_lines: list[str] = []
        # The last output line so far, and whether it is the last entry of
        # _strip_output_lines, for a line that gets its rest later (GAP-2284).
        self._strip_open_line: tuple[str, bool] = ("", False)
        self._strip_summary: str = ""
        self._strip_spinner_tick: int = 0
        self._command_registry = build_registry()
        self._command_palette_values: list[str] = []
        # True once Up/Down moved the palette cursor since the last edit:
        # Enter then runs the highlighted row, not the typed filter text.
        self._palette_cursor_moved = False
        self._last_table_click: tuple[str, int] | None = None
        # Textual posts Tabs.TabActivated for programmatic ``tabs.active``
        # changes too. Keep a one-shot count for tab ids that _render_chrome
        # selected on behalf of the app so delayed sync messages cannot bounce
        # the operator back to an older tab after rapid mouse clicks.
        self._suppressed_tab_activations: dict[str, int] = {}
        # When the guardrail profile for this account was last asked for.
        self._guardrail_profile_at = float("-inf")
        self._guardrail_profile_scope = ""
        # The Inventory sub-tab the button bar last scrolled to.
        self._inventory_bar_subtab = ""
        # Auto-dismissing toast queue. Mirrors the Go TUI's
        # ToastManager: cap of MAX_TOASTS (3), TTLs of 4s/4s/6s/8s for
        # info/success/warn/error. The widget itself is mounted in
        # compose() below the activity log; we re-render it whenever
        # push() or tick() mutates the queue.
        self.toasts = ToastManager()
        self._toasts_dirty = False
        # Side-effect probes used by ``_run_command`` to populate
        # ActivityEntry meta. Pre-set to safe defaults so the first
        # command can compare to "before" without crashing on
        # AttributeError when no health poll has fired yet.
        self._last_gateway_started_at: str = ""

    def compose(self) -> ComposeResult:
        # If the startup panel is connector-gated (e.g. embedded first-run
        # setup is hidden by a future gate), fall back to the first visible
        # panel. Otherwise Tabs(active=...) can point at a Tab that is not in
        # the list and Textual raises during validate_active.
        visible_panels = self._visible_panels() or ["overview"]
        if self.active_panel not in visible_panels:
            self.active_panel = visible_panels[0]
        with Vertical(id="root"):
            with Horizontal(id="header"):
                yield Static(f"DefenseClaw {__version__}", id="title")
                yield Tabs(
                    *(
                        Tab(f"{key} {label}", id=f"tab-{name}")
                        for name, key, label in ALL_PANELS
                        if not self._panel_hidden(name)
                    ),
                    active=f"tab-{self.active_panel}",
                    id="tabs",
                )
                yield Button(":", id="command-button", compact=True, tooltip="Open command drawer")
                yield Button("?", id="help-button", compact=True, tooltip="Open help")
            with Vertical(id="body-panel"):
                yield OverviewMetrics(self._overview_metric_data(), id="overview-metrics", classes="hidden")
                yield Static("", id="overview-scope", classes="hidden")
                with VerticalScroll(id="body-scroll"):
                    yield _BodyStatic("", id="body")
                with Horizontal(id="overview-controls", classes="panel-controls hidden"):
                    # Click-first quick-actions that mirror the broken
                    # state of the overview. Each button is shown only
                    # when it would actually do something useful so the
                    # bar doesn't drown the user in disabled chrome.
                    yield Button(
                        "Start Gateway",
                        id="overview-start-gateway",
                        compact=True,
                        variant="success",
                        tooltip="Run `defenseclaw-gateway start`",
                    )
                    yield Button(
                        "Restart Gateway",
                        id="overview-restart-gateway",
                        compact=True,
                        tooltip="Run `defenseclaw-gateway restart`",
                    )
                    yield Button(
                        "Run Doctor",
                        id="overview-run-doctor",
                        compact=True,
                        tooltip="Run `defenseclaw doctor` to refresh health",
                    )
                    yield Button(
                        "Enable AI Discovery",
                        id="overview-enable-ai-discovery",
                        compact=True,
                        variant="success",
                        tooltip="Run `defenseclaw agent discovery enable --yes`",
                    )
                    yield Button(
                        "Run AI Discovery",
                        id="overview-scan-ai-discovery",
                        compact=True,
                        tooltip="Run `defenseclaw agent discovery scan`",
                    )
                    yield Button(
                        "Setup Connector",
                        id="overview-setup-connector",
                        compact=True,
                        tooltip="Open the Connector Setup wizard",
                    )
                    yield Button(
                        "Fill Missing Keys",
                        id="overview-keys-fill",
                        compact=True,
                        tooltip="Run `defenseclaw keys fill-missing`",
                    )
                # Two rows, filters then actions: in one row the bar scrolled
                # at 80 columns and cut "Select all" to "Select al" (GAP-0112).
                with Vertical(id="alerts-controls", classes="panel-controls hidden"):
                    with Horizontal(classes="control-row"):
                        yield Button("Actionable", id="alerts-filter-actionable", compact=True)
                        # h/l step through these chips; the digits stay panel
                        # keys (GAP-1708).
                        yield Button("All", id="alerts-filter-all", compact=True)
                        yield Button(
                            "Critical", id="alerts-filter-critical", compact=True, classes="severity-critical"
                        )
                        yield Button("High", id="alerts-filter-high", compact=True, classes="severity-high")
                        yield Button("Medium", id="alerts-filter-medium", compact=True, classes="severity-medium")
                        yield Button("Low", id="alerts-filter-low", compact=True, classes="severity-low")
                    with Horizontal(classes="control-row"):
                        yield Button("Select all", id="alerts-select-all", compact=True)
                        yield Button("Ack selected", id="alerts-ack-selected", compact=True)
                        yield Button(
                            "Dismiss filtered", id="alerts-dismiss-filtered", compact=True, variant="warning"
                        )
                        yield Button("Dismiss all", id="alerts-dismiss-all", compact=True, variant="error")
                with Horizontal(id="audit-controls", classes="panel-controls hidden"):
                    yield Button("All", id="audit-filter-all", compact=True)
                    yield Button("Risk", id="audit-filter-risk", compact=True, classes="severity-high")
                    yield Button("Blocks", id="audit-filter-blocks", compact=True, classes="severity-critical")
                    yield Button("Scans", id="audit-filter-scans", compact=True, classes="severity-low")
                    yield Button("Credentials", id="audit-filter-credentials", compact=True, classes="severity-medium")
                    yield Button("Same target", id="audit-filter-target", compact=True)
                    yield Button("Same run", id="audit-filter-run", compact=True)
                    yield Button("Export", id="audit-export", compact=True)
                with Horizontal(id="inventory-controls", classes="panel-controls hidden"):
                    yield Button("Summary", id="inventory-tab-summary", compact=True)
                    yield Button("Skills", id="inventory-tab-skills", compact=True)
                    yield Button("Plugins", id="inventory-tab-plugins", compact=True)
                    yield Button("MCPs", id="inventory-tab-mcp", compact=True)
                    yield Button("Agents", id="inventory-tab-agents", compact=True)
                    yield Button("Tools", id="inventory-tab-tools", compact=True)
                    yield Button("Models", id="inventory-tab-models", compact=True)
                    yield Button("Memory", id="inventory-tab-memory", compact=True)
                    yield Button("IDE plugins", id="inventory-tab-ide_plugins", compact=True)
                    yield Button("All scope", id="inventory-scope-all", compact=True)
                    yield Button("Fast", id="inventory-scope-fast", compact=True)
                    yield Button("Refresh", id="inventory-refresh", compact=True)
                with Horizontal(id="inventory-filter-controls", classes="panel-controls hidden"):
                    yield Button("All", id="inventory-filter-all", compact=True)
                    yield Button("Eligible", id="inventory-filter-eligible", compact=True, classes="severity-low")
                    yield Button("Warning", id="inventory-filter-warning", compact=True, classes="severity-medium")
                    yield Button("Blocked", id="inventory-filter-blocked", compact=True, classes="severity-critical")
                    yield Button("Loaded", id="inventory-filter-loaded", compact=True, classes="severity-low")
                    yield Button("Disabled", id="inventory-filter-disabled", compact=True)
                with Horizontal(id="logs-controls", classes="panel-controls hidden"):
                    yield Button("Gateway", id="logs-source-gateway", compact=True)
                    yield Button("Verdicts", id="logs-source-verdicts", compact=True)
                    yield Button("OTEL", id="logs-source-otel", compact=True)
                    yield Button("Watchdog", id="logs-source-watchdog", compact=True)
                    yield Button("Pause", id="logs-toggle-pause", compact=True)
                    yield Button("Detail", id="logs-open-detail", compact=True)
                    yield Button("Notify", id="logs-notifications", compact=True)
                    yield Button("Judge", id="logs-judge-history", compact=True)
                with Horizontal(id="logs-filter-controls", classes="panel-controls hidden"):
                    yield Button("All", id="logs-filter-0", compact=True)
                    yield Button("No Noise", id="logs-filter-1", compact=True)
                    yield Button("Important", id="logs-filter-2", compact=True)
                    yield Button("Errors", id="logs-filter-3", compact=True, classes="severity-critical")
                    yield Button("Warnings+", id="logs-filter-4", compact=True, classes="severity-medium")
                    yield Button("Scan", id="logs-filter-5", compact=True, classes="severity-low")
                    yield Button("Drift", id="logs-filter-6", compact=True)
                    yield Button("Guardrail", id="logs-filter-7", compact=True)
                    yield Button("Hooks", id="logs-filter-8", compact=True)
                with Horizontal(id="registries-controls", classes="panel-controls hidden"):
                    yield Button("Sources", id="registries-tab-sources", compact=True)
                    yield Button("Entries", id="registries-tab-entries", compact=True)
                    yield Button("Approved", id="registries-tab-approved", compact=True)
                    yield Button("Refresh", id="registries-refresh", compact=True)
                    yield Button("Sync", id="registries-sync-source", compact=True)
                    yield Button("Sync all", id="registries-sync-all", compact=True)
                    yield Button("Approve", id="registries-approve", compact=True)
                    yield Button("Reject", id="registries-reject", compact=True)
                    yield Button("Remove", id="registries-remove-source", compact=True, variant="error")
                with Horizontal(id="setup-controls", classes="panel-controls hidden"):
                    yield Button("Wizards", id="setup-mode-wizards", compact=True)
                    yield Button("Edit list", id="setup-edit-list", compact=True)
                    yield Button("Save", id="setup-save", compact=True)
                    yield Button("Revert", id="setup-revert", compact=True)
                    yield Button("Restart", id="setup-restart", compact=True)
                    yield Button("Clear restart", id="setup-clear-restart", compact=True)
                with Horizontal(id="setup-wizard-controls", classes="panel-controls hidden"):
                    # Wizard-form sub-bar. Shows only while a wizard form
                    # is open (`setup_model.form_active`). Buttons route
                    # to the same key handlers as Ctrl+R / Esc / Tab /
                    # Ctrl+T / Ctrl+U so mouse-only operators get the
                    # exact same submission, cancellation, and field
                    # navigation semantics as the keystroke flow.
                    yield Button(
                        "Run",
                        id="setup-wizard-run",
                        compact=True,
                        variant="success",
                        tooltip="Submit the wizard (Ctrl+R)",
                    )
                    yield Button(
                        "Cancel",
                        id="setup-wizard-cancel",
                        compact=True,
                        variant="warning",
                        tooltip="Close the wizard form without running (Esc)",
                    )
                    yield Button(
                        "◂ Field",
                        id="setup-wizard-prev",
                        compact=True,
                        tooltip="Move to the previous field (Shift+Tab / ↑)",
                    )
                    yield Button(
                        "Field ▸",
                        id="setup-wizard-next",
                        compact=True,
                        tooltip="Move to the next field (Tab / ↓)",
                    )
                    yield Button(
                        "Reveal",
                        id="setup-wizard-reveal",
                        compact=True,
                        tooltip="Show/hide secret values (Ctrl+T)",
                    )
                    yield Button(
                        "Clear",
                        id="setup-wizard-clear",
                        compact=True,
                        tooltip="Clear the current field's value (Ctrl+U)",
                    )
                with Horizontal(id="ai-controls", classes="panel-controls hidden"):
                    # AI Discovery panel was view-only — operators had
                    # to leave the panel to enable/disable/scan via the
                    # drawer. These buttons drive the same CLI commands
                    # through `_submit_command_text` so preview gating,
                    # already-running guards, and Activity streaming
                    # keep working. Enable/Disable are mutually
                    # exclusive based on the snapshot's `enabled` flag.
                    yield Button(
                        "Enable AI Discovery",
                        id="ai-enable",
                        compact=True,
                        variant="success",
                        tooltip="Run `defenseclaw agent discovery enable --yes` (d)",
                    )
                    yield Button(
                        "Disable AI Discovery",
                        id="ai-disable",
                        compact=True,
                        variant="warning",
                        tooltip="Run `defenseclaw agent discovery disable --yes` (d)",
                    )
                    yield Button(
                        "Scan now",
                        id="ai-scan",
                        compact=True,
                        tooltip="Run `defenseclaw agent discovery scan` to rescan usage",
                    )
                    yield Button(
                        "Refresh",
                        id="ai-refresh",
                        compact=True,
                        tooltip="Reload the AI usage snapshot (`agent usage --json`)",
                    )
                    yield Button(
                        "Show all models",
                        id="ai-model-scope",
                        compact=True,
                        tooltip="Show every model, including embedded, unknown, and low-confidence artifacts (a)",
                    )
                    yield Button(
                        "Open details",
                        id="ai-open-detail",
                        compact=True,
                        tooltip="Open details for the highlighted product or model",
                    )
                    yield Button(
                        "Export JSON",
                        id="ai-export",
                        compact=True,
                        tooltip="Save the AI usage snapshot to disk (e)",
                    )
                with Horizontal(id="runtime-controls", classes="panel-controls hidden"):
                    yield Button(
                        "Enable Runtime",
                        id="runtime-enable",
                        compact=True,
                        variant="success",
                        tooltip="Turn on the user-level inference and egress planes (`runtime enable --yes --no-enable-host-plane`)",
                    )
                    yield Button(
                        "Poll now",
                        id="runtime-scan",
                        compact=True,
                        tooltip="Poll the runtime planes now (`agent discovery runtime scan`)",
                    )
                    yield Button(
                        "Refresh",
                        id="runtime-refresh",
                        compact=True,
                        tooltip="Re-read the last runtime snapshot",
                    )
                    yield Button(
                        "Permissions",
                        id="runtime-permissions",
                        compact=True,
                        tooltip="Show the host grants each plane needs (`runtime permissions`)",
                    )
                    yield Button(
                        "Open finding",
                        id="runtime-open-detail",
                        compact=True,
                        tooltip="Open the highlighted finding (Enter)",
                    )
                with Horizontal(id="sandboxes-controls", classes="panel-controls hidden"):
                    for button_id, label, tip in (
                        ("sandboxes-view", "View", "Switch Sandboxes / Activity / Asks (t)"),
                        ("sandboxes-new", "New run", "Start a harness in a new sandbox; it gets this terminal (n)"),
                        ("sandboxes-connect", "Connect", "Resume the sandbox and attach the harness (c)"),
                        ("sandboxes-stop", "Stop", "Stop the sandbox (asks first); it is kept for connect (s)"),
                        (
                            "sandboxes-undo",
                            "Undo",
                            "Put the project folder back to its snapshot, or revert a copy's last pull --apply (U)",
                        ),
                        ("sandboxes-review", "Review", "Review changed files that can run code here (R)"),
                        ("sandboxes-pull", "Pull", "Bring a copy's work back: show it, apply it or branch it (P)"),
                        ("sandboxes-delete", "Delete", "Delete the sandbox (d)"),
                        ("sandboxes-unblock", "Unblock", "Unblock the blocked destination (u)"),
                        ("sandboxes-approve", "Approve", "Approve the selected ask (a)"),
                        ("sandboxes-always", "Always", "Approve the selected ask for every sandbox (A)"),
                        ("sandboxes-reject", "Reject", "Reject the selected ask (x)"),
                        ("sandboxes-detail", "Details", "Open the highlighted row (Enter)"),
                        ("sandboxes-wrappers", "Sandboxed on/off", "Make claude/codex run sandboxed by default (w)"),
                        ("sandboxes-refresh", "Refresh", "Re-read the sandboxes now"),
                    ):
                        yield Button(label, id=button_id, compact=True, tooltip=tip)
                # Actions only: the views are switched from the navigation
                # list (or the one-line switcher on narrow screens).
                with Horizontal(id="policies-controls", classes="panel-controls hidden"):
                    for button_id, label, tip in (
                        ("policies-mode", "Mode", "Switch the scope between observe and action (m)"),
                        (
                            "policies-block",
                            "Block at",
                            "Pick the block level of the scope, or of the policy (b)",
                        ),
                        (
                            "policies-alert",
                            "Alert at",
                            "Pick the alert level of the scope, or of the policy (a)",
                        ),
                        ("policies-approval", "Approval", "Pick when the scope asks a human first (h)"),
                        ("policies-rule-pack", "Rule pack", "Switch the scope's rule pack (p)"),
                        ("policies-toggle", "Turn on", "Turn the pack or steering entry on or off for the scope (Space)"),
                        ("policies-steering", "Steering on", "Turn steering on or off for the scope (t)"),
                        ("policies-scope", "Next scope", "Show the next scope: global, then each connector (s)"),
                        ("policies-activate", "Activate", "Pick a policy, preview what changes, activate it (Enter)"),
                        ("policies-change-pack", "Change pack", "Switch the rule pack for all connectors or one (Enter)"),
                        ("policies-details", "Details", "Show the highlighted row (i)"),
                        ("policies-refresh", "Refresh", "Re-read policies, packs and postures (r)"),
                    ):
                        yield Button(label, id=button_id, compact=True, tooltip=tip)
                # ─── Catalog panels (Skills / MCPs / Plugins / Tools) ────────
                # All four panels share ``CatalogListModel`` semantics, so the
                # bars below all map button-id → key → ``handle_key()`` and
                # route through ``_apply_catalog_action``. Each bar carries a
                # visible filter ``Input`` so mouse-only operators get the
                # same ``/ filter`` reach the keyboard flow has. ``j/k``
                # navigation is omitted from the buttons because the
                # underlying ``DataTable`` already handles row clicks +
                # scroll; the bar focuses on the actions that have no
                # equivalent mouse affordance (Scan, Block, Allow, etc.).
                with Horizontal(id="skills-controls", classes="panel-controls hidden"):
                    yield Input(
                        placeholder="Filter skills…",
                        id="skills-filter",
                        compact=True,
                    )
                    yield Button(
                        "Clear",
                        id="skills-filter-clear",
                        compact=True,
                        tooltip="Clear the active filter (same as Esc on the filter prompt)",
                    )
                    yield Button(
                        "Refresh",
                        id="skills-refresh",
                        compact=True,
                        tooltip="Reload skills via `defenseclaw skill list --json` (r)",
                    )
                    yield Button(
                        "Detail",
                        id="skills-detail",
                        compact=True,
                        tooltip="Open detail for the highlighted row (Enter)",
                    )
                    yield Button(
                        "Menu",
                        id="skills-menu",
                        compact=True,
                        tooltip="Open the per-row action menu (o)",
                    )
                    yield Button(
                        "Scan",
                        id="skills-scan",
                        compact=True,
                        tooltip="Run `defenseclaw skill scan <name>` for the highlighted skill (s)",
                    )
                    yield Button(
                        "Block",
                        id="skills-block",
                        compact=True,
                        variant="error",
                        tooltip="Block the highlighted skill (b)",
                    )
                    yield Button(
                        "Allow",
                        id="skills-allow",
                        compact=True,
                        variant="success",
                        tooltip="Allow the highlighted skill (a)",
                    )
                    yield Button(
                        "Registry",
                        id="skills-reveal",
                        compact=True,
                        tooltip="Jump to this skill's entry on the Registries panel (R)",
                    )
                with Horizontal(id="mcps-controls", classes="panel-controls hidden"):
                    yield Input(
                        placeholder="Filter MCPs…",
                        id="mcps-filter",
                        compact=True,
                    )
                    yield Button(
                        "Clear",
                        id="mcps-filter-clear",
                        compact=True,
                        tooltip="Clear the active filter",
                    )
                    yield Button(
                        "Refresh",
                        id="mcps-refresh",
                        compact=True,
                        tooltip="Reload MCPs (r)",
                    )
                    yield Button(
                        "Detail",
                        id="mcps-detail",
                        compact=True,
                        tooltip="Open detail for the highlighted row (Enter)",
                    )
                    yield Button(
                        "Menu",
                        id="mcps-menu",
                        compact=True,
                        tooltip="Open the per-row action menu (o)",
                    )
                    yield Button(
                        "Scan",
                        id="mcps-scan",
                        compact=True,
                        tooltip="Scan the highlighted MCP (s)",
                    )
                    yield Button(
                        "Block",
                        id="mcps-block",
                        compact=True,
                        variant="error",
                        tooltip="Block the highlighted MCP (b)",
                    )
                    yield Button(
                        "Allow",
                        id="mcps-allow",
                        compact=True,
                        variant="success",
                        tooltip="Allow the highlighted MCP (a)",
                    )
                    yield Button(
                        "Add",
                        id="mcps-add",
                        compact=True,
                        variant="primary",
                        tooltip="Open the `mcp set` form to add a new server (n)",
                    )
                    yield Button(
                        "Registry",
                        id="mcps-reveal",
                        compact=True,
                        tooltip="Jump to this MCP's entry on the Registries panel (R)",
                    )
                with Horizontal(id="plugins-controls", classes="panel-controls hidden"):
                    yield Input(
                        placeholder="Filter plugins…",
                        id="plugins-filter",
                        compact=True,
                    )
                    yield Button(
                        "Clear",
                        id="plugins-filter-clear",
                        compact=True,
                        tooltip="Clear the active filter",
                    )
                    yield Button(
                        "Refresh",
                        id="plugins-refresh",
                        compact=True,
                        tooltip="Reload plugins via `defenseclaw plugin list --json` (r)",
                    )
                    yield Button(
                        "Detail",
                        id="plugins-detail",
                        compact=True,
                        tooltip="Open detail for the highlighted row (Enter)",
                    )
                    yield Button(
                        "Menu",
                        id="plugins-menu",
                        compact=True,
                        tooltip="Open the per-row action menu (o)",
                    )
                    yield Button(
                        "Scan",
                        id="plugins-scan",
                        compact=True,
                        tooltip="Scan the highlighted plugin (s)",
                    )
                with Horizontal(id="tools-controls", classes="panel-controls hidden"):
                    yield Input(
                        placeholder="Filter tool policy…",
                        id="tools-filter",
                        compact=True,
                    )
                    yield Button(
                        "Clear",
                        id="tools-filter-clear",
                        compact=True,
                        tooltip="Clear the active filter",
                    )
                    yield Button(
                        "Refresh",
                        id="tools-refresh",
                        compact=True,
                        tooltip="Reload tool policy rows from the audit store (r)",
                    )
                    yield Button(
                        "Detail",
                        id="tools-detail",
                        compact=True,
                        tooltip="Open detail for the highlighted row (Enter)",
                    )
                    yield Button(
                        "Menu",
                        id="tools-menu",
                        compact=True,
                        tooltip="Open the per-row action menu (o)",
                    )
                # Shared table area (widgets/panel_split.py): an optional
                # navigation list, the table + detail, and an optional aside.
                # Panels opt in through _panel_nav / _panel_aside; with
                # neither, #panel-main lays out exactly as before.
                with Horizontal(id="panel-split"):
                    yield PanelNav(id="panel-nav", classes="hidden")
                    with _PanelMain(id="panel-main"):
                        yield Static("LOCAL MODELS", id="ai-model-table-label", classes="hidden")
                        yield MeasuredDataTable(
                            id="ai-model-table",
                            classes="hidden",
                            show_row_labels=False,
                            show_cursor=True,
                            cursor_type="row",
                            zebra_stripes=True,
                        )
                        yield Static("AI PRODUCTS & TOOLS", id="ai-product-table-label", classes="hidden")
                        yield MeasuredDataTable(
                            id="panel-table",
                            classes="hidden",
                            show_row_labels=False,
                            show_cursor=True,
                            cursor_type="row",
                            zebra_stripes=True,
                        )
                        # Scroll container so long alert / audit / log details
                        # are fully reachable. A bare ``Static`` is not
                        # scrollable in Textual (``is_scrollable`` needs a
                        # layout or child nodes), so its ``max-height`` silently
                        # clipped any detail past ~10 lines — the rich gateway
                        # finding + history blocks never showed. The inner
                        # ``Static`` carries the renderable; the wrapper scrolls.
                        with VerticalScroll(id="detail-panel", classes="hidden"):
                            yield Static("", id="detail-panel-body")
                    yield Static("", id="panel-aside", classes="hidden")
            yield Input(
                placeholder="Type defenseclaw version, doctor, or a TUI alias",
                id="command-input",
                disabled=True,
            )
            yield MeasuredDataTable(
                id="command-palette",
                classes="hidden",
                show_row_labels=False,
                show_cursor=True,
                cursor_type="row",
                zebra_stripes=True,
            )
            with Vertical(id="command-progress", classes="hidden"):
                with Horizontal(id="command-progress-header"):
                    yield Static(" ", id="command-progress-icon", markup=True)
                    yield Static("", id="command-progress-label", markup=True)
                    yield Static("", id="command-progress-duration", markup=True)
                    yield Button("✕ Cancel", id="command-progress-action", compact=True)
                yield Static("", id="command-progress-snippet", markup=True)
                yield Static("", id="command-progress-hint", markup=True)
            yield RichLog(id="activity", wrap=True, markup=True, highlight=True)
            with Horizontal(id="activity-controls", classes="panel-controls hidden"):
                # Click-first action bar for the Activity panel. Cancel
                # only appears while a command is running; the rest are
                # always visible so operators can pivot to "save the
                # last output", "rerun the last command", or "wipe the
                # scrollback" without leaving the panel. Keystrokes
                # (! rerun, Ctrl+C cancel) keep working unchanged.
                yield Button(
                    "✕ Cancel",
                    id="activity-cancel",
                    compact=True,
                    variant="error",
                    tooltip="Send SIGINT to the running command (same as Ctrl+C)",
                )
                yield Button(
                    "Clear history",
                    id="activity-clear",
                    compact=True,
                    tooltip="Drop completed Activity entries (keeps any running command)",
                )
                yield Button(
                    "Save output…",
                    id="activity-save",
                    compact=True,
                    tooltip="Write the highlighted command's output to a file",
                )
                yield Button(
                    "Rerun last",
                    id="activity-rerun",
                    compact=True,
                    tooltip="Re-invoke the most recent Activity command (same as !)",
                )
                yield Button(
                    "View in Drawer",
                    id="activity-open-drawer",
                    compact=True,
                    tooltip="Open the command drawer to issue a new command",
                )
            # Stdin pipe stays hidden until the executor reports a live
            # command; the CSS `display: none` keeps it out of the
            # layout flow until `_sync_activity_stdin` flips it on.
            stdin_pipe = Input(
                placeholder="Send to running command (Enter to submit; e.g. type 3 to answer Selection [3])",
                id="activity-stdin",
            )
            stdin_pipe.display = False
            yield stdin_pipe
            yield ToastStack(id="toasts")
            yield HintBar(id="hint")
            yield Static("", id="status")

    async def on_unmount(self) -> None:
        # Signal background pollers to stop spawning fresh subprocess
        # workers; without this guard our 30 s / 60 s tickers can fire
        # during pytest teardown and leak "Event loop is closed"
        # warnings that flake the visual snapshot suite.
        self._app_shutting_down = True
        self._panel_render_generation += 1
        self._panel_render_queued.clear()
        self._panel_render_pending.clear()
        self._panel_passive_refresh_pending.clear()
        for worker in tuple(self._panel_render_workers.values()):
            try:
                worker.cancel()
            except Exception:  # noqa: BLE001 - teardown is best-effort.
                pass
        self._sandbox_unmount()
        # Worker threads can't be cancelled, and the interpreter joins them at
        # exit: stop their running SQLite reads so Ctrl+Q exits promptly with
        # a large audit.db (GAP-1240).
        for store in tuple(_LIVE_WORKER_STORES):
            try:
                store.db.interrupt()
            except Exception:  # noqa: BLE001 - teardown is best-effort.
                pass
        if self._read_repository is not None:
            self._read_repository.close()
        await self.executor.cancel()
        # Textual cancels workers during shutdown, but Windows' Proactor loop
        # must also be given time to run each worker's cancellation cleanup.
        # Otherwise subprocess pipe transports reach __del__ after the event
        # loop closes and emit noisy warnings (and can retain child handles).
        self.workers.cancel_all()
        try:
            await self.workers.wait_for_complete()
        except Exception:  # noqa: BLE001 - final synchronous save remains authoritative.
            pass
        # Best-effort final flush of session state so the next launch
        # keeps palette MRU, theme, filters, and per-panel cursors.
        try:
            self.state_store.save()
        except Exception:  # noqa: BLE001
            pass
        if self._read_repository is not None:
            self._read_repository.close()
        seen_stores: set[int] = set()
        for store in self._owned_ui_stores:
            if id(store) in seen_stores:
                continue
            seen_stores.add(id(store))
            close = getattr(store, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - teardown is best-effort.
                    pass

    def export_screenshot(self, *, title: str | None = None, simplify: bool = False) -> str:
        """Export the selected lightweight panel after applying queued chrome."""

        panel = self.active_panel
        if title is None:
            label = next((label for name, _key, label in ALL_PANELS if name == panel), panel.title())
            title = f"DefenseClaw — {label}"
        generation = self._panel_render_queued.get(panel)
        if panel not in {
            "overview",
            "alerts",
            "audit",
            "logs",
        }:
            if generation == self._panel_render_generation:
                # Lightweight panels render synchronously once their post-paint
                # callback starts. The queued-generation guard makes the later
                # Textual callback a no-op.
                self._start_deferred_panel_render(panel, generation)
            else:
                # The post-paint callback may already have consumed its marker
                # while the final widget refresh is still queued. An explicit
                # screenshot must describe the selected panel, so synchronize
                # its cheap chrome directly instead of exporting the prior
                # frame under a new active-panel value.
                self._render_chrome_if_generation(panel, self._panel_render_generation)
        return super().export_screenshot(title=title, simplify=simplify)

    def on_load(self) -> None:
        # Load runs before compose and mount start any timer.
        _widen_windows_default_executor(asyncio.get_running_loop())

    def on_mount(self) -> None:
        self._app_shutting_down = False
        # Apply the operator's persisted theme (Textual >=8) before
        # rendering anything: starting on the default and snapping to
        # their choice after the first paint produces a visible flash.
        # Best-effort — an unknown theme id (e.g. state file from a
        # newer build with themes this binary doesn't ship) is silently
        # ignored so the app still starts.
        persisted_theme = (getattr(self.state, "theme", "") or "").strip()
        if persisted_theme:
            try:
                self.theme = persisted_theme
            except Exception:  # noqa: BLE001 - theme apply is cosmetic
                pass
        self._refresh_models_from_disk()
        self.set_interval(0.25, self._tick_command_strip)
        self.set_interval(2.0, self._periodic_refresh)
        # Config freshness is independent of gateway health. The watcher
        # hashes a stable file generation in a background thread and parses
        # only after a change, so renders never perform config I/O.
        if self._config_watcher is not None:
            self.set_interval(CONFIG_POLL_INTERVAL_SECONDS, self._schedule_config_poll)
            self._schedule_config_poll()
        self.set_interval(30.0, self._schedule_ai_usage_poll)
        # Poll authenticated /status every 3s so the Overview SERVICES
        # box reflects the actual sidecar state instead of "unknown".
        # Run once immediately so the first render isn't blank, then
        # let the interval keep it fresh.
        self.set_interval(3.0, self._schedule_health_poll)
        self._schedule_health_poll()
        # Runtime coverage is Overview's most useful live signal after
        # sudo-start. Poll it independently of the Runtime tab visit.
        self.set_interval(15.0, self._schedule_runtime_poll)
        self._schedule_runtime_poll()
        # Sandboxes: REST refresh plus, once sandboxes are on, the live
        # activity stream that raises blocked-destination and ask toasts.
        self._sandbox_mount()
        # Policies: read the catalog once so Overview's posture and the
        # status strip name the active policy.
        self._policy_mount()
        self._routing_mount()
        # Native delivery evidence changes while the TUI is open; refresh the
        # same bounded snapshot periodically without coupling it to 3s health.
        self.set_interval(30.0, self._schedule_observability_status_load)
        self._schedule_observability_status_load()
        self._schedule_ai_usage_poll()
        # Mirror Go's loadCredentialsCmd dispatched from Init(): load
        # the credential snapshot once on mount (and again every 60 s)
        # so Setup readiness rows and the Status strip "missing
        # required credentials" warning are accurate without the
        # operator having to hit 'r' first.
        self.set_interval(60.0, self._schedule_credentials_refresh)
        self._schedule_credentials_refresh()
        # Mirror Go's slowRefreshMsg tick: every 60s re-run the load
        # subprocess for any catalog (Skills/MCPs/Plugins/Tools) and
        # the Inventory panel that the operator has already opened
        # at least once. Panels never visited stay quiet so we don't
        # spin up CLI processes for screens the operator doesn't care
        # about.
        self.set_interval(60.0, self._schedule_slow_refresh)
        # (This used to say "Go backend remains available with --backend go",
        # an option `defenseclaw tui` doesn't have.)
        self._write_activity("[#94A3B8]Command output streams here. Press : or Ctrl+K to run a command.[/]")
        if self.first_run_model.active:
            self._write_activity("[#FBBF24]First-run setup[/] config is missing; embedded init flow is active.")
        self.run_worker(self._check_for_update(), exclusive=False, thread=False)
        self._render_chrome()

    async def _check_for_update(self) -> None:
        """Tell the operator once per session when a newer release exists."""

        from defenseclaw.update_notice import available_message

        try:
            message = await asyncio.to_thread(available_message)
        except Exception:  # noqa: BLE001 - the notice is best effort
            return
        if message:
            self.notify_toast("info", message)
            self._write_activity(f"[#FBBF24]Update[/] {message}")

    def _schedule_slow_refresh(self) -> None:
        """Reload catalogs and inventory that the operator has opened.

        Mirrors Go's ``slowRefreshMsg`` ticker. We never refresh a
        catalog the operator has not visited yet — auto-load handles
        that on first visit — to keep the subprocess fan-out
        proportional to actual UI usage.
        """

        if self.config is None or getattr(self, "_app_shutting_down", False):
            return
        if self._slow_refresh_running:
            return
        self._slow_refresh_running = True
        self.run_worker(
            self._run_slow_refresh(),
            exclusive=False,
            thread=False,
        )

    async def _run_slow_refresh(self) -> None:
        try:
            for panel, model in self.catalog_models.items():
                if not getattr(model, "loaded", False):
                    continue
                if panel == "tools":
                    if self._read_repository is not None:
                        self._schedule_data_refresh(force=True)
                    else:
                        self.tools_model.refresh()
                    continue
                await self._load_catalog_model(panel)
            if getattr(self.inventory_model, "loaded", False):
                await self._load_inventory_model()
        finally:
            self._slow_refresh_running = False
            if self._roster_catalog_refresh_pending:
                self._roster_catalog_refresh_pending = False
                self._schedule_slow_refresh()

    def on_paste(self, event: events.Paste) -> None:
        """A paste on a Setup text row opens the text box with the pasted text.

        Without this, pasting an API key into a wizard form or the config
        editor did nothing: the Setup rows only take keys, and the paste
        never reached a text field.
        """

        if len(self.screen_stack) > 1 or self.active_panel != "setup" or not event.text:
            return
        text = event.text.replace("\r\n", "\n").split("\n", 1)[0]
        model = self.setup_model
        if model.form_active and not model.goal_active and model.form_fields:
            index = _clamp_int(getattr(model, "form_cursor", 0), 0, len(model.form_fields) - 1)
            field = model.form_fields[index]
            if _is_setup_form_text_field(field):
                self._open_setup_field_editor("form", field.value + text)
                event.stop()
            return
        if model.mode == "config" and not model.form_active:
            field = self._current_setup_field()
            if field is not None and _is_setup_config_text_field(field):
                self._open_setup_field_editor("config", field.value + text)
                event.stop()

    def on_key(self, event: events.Key) -> None:
        if len(self.screen_stack) > 1:
            # Keys typed in the same burst as the one that opened a Setup text
            # box were routed to the screen underneath first; hand the
            # printable ones to the text box instead of dropping them.
            top = self.screen
            if isinstance(top, FieldEditorScreen) and event.is_printable and event.character:
                top.type_text(event.character)
                event.stop()
            elif isinstance(top, PolicyConsequenceScreen):
                top.on_key(event)  # an Enter of that burst must not confirm
            return

        command = self.query_one("#command-input", Input)
        if command.has_class("open") or self.focused is command:
            if self._handle_command_palette_key(event):
                event.stop()
            return

        if self.help_open and event.key == "escape":
            # The help's footer promises that Esc closes it.
            self._close_help()
            event.stop()
            event.prevent_default()
            return

        table = self.query_one("#panel-table", DataTable)
        if self.focused is table and event.key in {"up", "down"} and not self._active_overlay_blocks_table():
            return

        # Enter, Esc or Down in a catalog filter box hands the keyboard back
        # to the list without clearing the filter, so row keys work on the
        # filtered rows.
        focused = self.focused
        if (
            isinstance(focused, Input)
            and focused.id == f"{self.active_panel}-filter"
            and self.active_panel in self.catalog_models
            and event.key in {"escape", "down", "enter"}
        ):
            table.focus()
            if self.status_text == _CATALOG_FILTER_PROMPT:
                # The prompt stayed after Enter left the box (GAP-1821).
                self._set_status(self._catalog_filter_summary(self.active_panel))
            event.stop()
            event.prevent_default()
            return

        if self._handle_active_panel_key(event):
            # The active panel fully consumed this key, so suppress the
            # focused DataTable's built-in bindings too. Without
            # ``prevent_default`` an ``enter`` press ALSO fires the table's
            # ``enter -> select_cursor`` binding, which posts a second
            # ``RowSelected`` and re-toggles the detail view — the AI
            # Discovery detail visibly flickered open/closed on every Enter.
            event.stop()
            event.prevent_default()
            return

        # Textual treats Tab/Shift+Tab as focus traversal before ordinary
        # bindings can reliably route them.  Handle the advertised panel
        # navigation here, after command-palette and panel-local handlers have
        # had first refusal (Setup forms, for example, use Tab between fields).
        if event.key in {"tab", "shift+tab"}:
            if event.key == "tab":
                self.action_next_panel()
            else:
                self.action_previous_panel()
            event.stop()
            event.prevent_default()
            return

        character = event.character or ""
        panel = CASE_SENSITIVE_PANEL_SHORTCUTS.get(character) or PANEL_SHORTCUTS.get(event.key.lower())
        if panel is None and character in LOWERCASE_PANEL_FALLBACK.get(self.active_panel, frozenset()):
            panel = CASE_SENSITIVE_PANEL_SHORTCUTS.get(character.upper())
        if panel is None:
            return

        # Connector-gated panels (today: Plugins on non-OpenClaw) keep
        # the digit shortcut mapped so muscle memory does not break,
        # but the keystroke becomes a silent no-op instead of opening
        # an empty placeholder. Mirrors the Go TUI's panelHidden check.
        if self._panel_hidden(panel):
            event.stop()
            return

        self.action_switch_panel(panel)
        event.stop()

    def on_mouse_scroll_down(self, event: events.MouseScrollDown) -> None:
        self._mark_overview_scroll_activity()

    def on_mouse_scroll_up(self, event: events.MouseScrollUp) -> None:
        self._mark_overview_scroll_activity()

    def _mark_overview_scroll_activity(self) -> None:
        if self.active_panel == "overview" and not self.help_open and len(self.screen_stack) <= 1:
            self._overview_last_scroll_activity_at = monotonic()

    def _overview_scroll_activity_recent(self) -> bool:
        if not self._overview_last_scroll_activity_at:
            return False
        return monotonic() - self._overview_last_scroll_activity_at < 0.45

    def _overview_scroll_reading_active(self) -> bool:
        """True while Overview scroll position should not be disturbed."""

        if self.active_panel != "overview" or self.help_open or len(self.screen_stack) > 1:
            return False
        if self._overview_scroll_activity_recent():
            return True
        try:
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except Exception:  # noqa: BLE001 - timer may fire while widgets settle.
            return False
        return float(scroller.scroll_y) > 0.0

    def _overview_sampled_refresh_allowed(self, *, allow_scrolled: bool = False) -> bool:
        """True when a passive sampled Overview repaint should run."""

        if self.active_panel != "overview" or self.help_open or len(self.screen_stack) > 1:
            return False
        if self._overview_scroll_activity_recent():
            return False
        try:
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except Exception:  # noqa: BLE001 - timer may fire while widgets settle.
            return False
        return allow_scrolled or float(scroller.scroll_y) <= 0.0

    def _restore_overview_scroll(
        self,
        scroller: VerticalScroll | None,
        scroll_y: float | None,
    ) -> float | None:
        """Keep Overview scroll stable across body relayouts.

        A reader at an interior offset keeps that absolute offset.  A reader
        already pinned to the bottom stays pinned when live rows make the body
        taller; Textual must resolve that target after its next layout because
        ``max_scroll_y`` still describes the old body in this call frame.
        """

        if scroller is None or scroll_y is None:
            return scroll_y
        previous_max = float(scroller.max_scroll_y)
        pinned_to_end = previous_max > 0.0 and float(scroll_y) >= previous_max
        try:
            if pinned_to_end:
                scroller.scroll_end(
                    animate=False,
                    immediate=False,
                    x_axis=False,
                )
                return float(scroll_y)
            target = max(0.0, min(float(scroll_y), previous_max))
            scroller.scroll_to(y=target, animate=False, immediate=True)
        except Exception:  # noqa: BLE001 - scroll restoration is best-effort.
            return scroll_y
        return target

    def _panel_hidden(self, panel: str) -> bool:
        """Return True if ``panel`` should be hidden from tabs + cycling.

        No panel is hidden today. Plugins used to be OpenClaw-only, but
        Amp, Hermes and other connectors have plugins too (``plugin list``
        shows them), so the tab is always reachable and shows each
        connector's plugins or an empty state (GAP-1153). The hook stays so
        a future connector-gated panel has one place to opt out. Routing
        shows while routing is on or routing.admin is set.
        """

        if panel == "routing":
            return not self._routing_tab_wanted()
        if panel == "vault":
            return not self._vault_tab_wanted()
        return False

    def _visible_panels(self) -> list[str]:
        """Ordered list of panel names that should currently be visible.

        Used by tab cycling and the compose-time tab filter so the two
        always agree on what's reachable for the active connector set.
        """

        return [name for name, _key, _label in ALL_PANELS if not self._panel_hidden(name)]

    def _panel_total_count(self, panel: str) -> int:
        """Return the current "interesting items" count for ``panel``.

        Only stream-style panels (alerts, audit, logs, activity, ai)
        return a meaningful count; everything else returns 0 so the
        badge renderer can short-circuit. Defensive ``getattr``
        chains keep this safe to call before models hydrate (e.g.
        during compose() on a brand-new TUI session).
        """

        snapshot = self._read_snapshot
        if panel == "alerts" and snapshot is not None:
            scan_blocks = getattr(self.alerts_model, "scan_blocks", ()) or ()
            legacy_egress = getattr(self.alerts_model, "egress_events", ()) or ()
            return len(snapshot.alert_events) + len(scan_blocks) + len(legacy_egress)
        if panel == "alerts":
            audit_events = getattr(self.alerts_model, "audit_events", ()) or ()
            egress_events = getattr(self.alerts_model, "egress_events", ()) or ()
            return len(audit_events) + len(egress_events)
        if panel == "audit":
            if snapshot is not None:
                return len(snapshot.audit_events)
            return len(getattr(self.audit_model, "items", ()) or ())
        if panel == "activity":
            return getattr(self.activity_model, "count", 0)
        if panel == "sandboxes":
            return self.sandbox_model.total_count()
        if panel == "vault":
            return self.vault_model.total_count()
        if panel == "logs":
            lines = getattr(self.logs_model, "lines", {}) or {}
            if snapshot is not None:
                return (
                    len(lines.get("gateway", ()))
                    + len(lines.get("watchdog", ()))
                    + len(snapshot.log_views.verdict_lines)
                    + len(snapshot.log_views.otel_lines)
                )
            return sum(len(rows) for rows in lines.values())
        if panel == "ai":
            snapshot = getattr(self.ai_discovery_model, "snapshot", None)
            signals = getattr(snapshot, "signals", ()) if snapshot else ()
            return len(signals)
        return 0

    def _panel_unread_count(self, panel: str) -> int:
        """Return ``max(0, total - seen)`` for the tab-badge renderer.

        The tab strip shows the real number (``fit_tab_labels`` writes
        "999+" only above 999), so the Alerts badge never reads 99 while
        Overview says 118 (GAP-0978). Skips badging on the currently
        active panel so the cursor doesn't lap itself (you can't have
        unread content on a panel you're staring at), except Alerts,
        whose badge is the open-alert count.
        """

        if panel == "alerts":
            # Alerts is an inbox: its badge is the open-alert count that
            # Overview and the status bar show, not "new since last visit",
            # so the same number appears everywhere (WIN2-U2-11). It stays
            # on the open Alerts tab too: dropping it there freed two cells
            # and relabelled other tabs ("4 MCP" -> "4 MCPs", GAP-2247).
            # Under a connector scope, the scoped count (GAP-2441).
            return max(0, self.alerts_model.connector_scope_count())
        if panel == self.active_panel:
            return 0
        total = self._panel_total_count(panel)
        if total <= 0:
            return 0
        try:
            seen = self.state_store.get_seen_count(panel)
        except AttributeError:
            seen = 0
        return max(0, total - seen)

    def _update_tab_labels(self) -> None:
        """Refresh Tab labels with "(N)" unread badges in-place.

        Called from ``_render_chrome`` so the badges stay in sync with
        whatever just changed (panel switch, model refresh, command
        finish). Silently no-ops when the Tabs widget isn't mounted
        yet (early compose).
        """

        try:
            tabs = self.query_one("#tabs", Tabs)
        except NoMatches:
            return
        self._sync_header_title()
        visible = [(name, key, label) for name, key, label in ALL_PANELS if not self._panel_hidden(name)]
        # Under ~170 columns fifteen full names don't fit: shorten the
        # inactive tabs (key letters always stay) instead of scrolling.
        labels = fit_tab_labels(
            visible,
            self.active_panel,
            {name: self._panel_unread_count(name) for name, _key, _label in visible},
            self._tab_strip_width(),
        )
        for name, _key, _label in visible:
            text = labels[name]
            # Textual >=8.0 ``Tabs.get_tab(id) -> Tab | None`` returns the tab
            # widget directly and avoids exception-as-control-flow here.
            tab = tabs.get_tab(f"tab-{name}")
            if tab is None:
                continue
            if self._tab_label_cache.get(name) == text:
                continue
            # Textual Tab.label accepts either str or rich Text; str
            # is the simplest and avoids markup escaping issues with
            # panel names that contain brackets.
            tab.label = text
            self._tab_label_cache[name] = text

    def _header_title(self) -> str:
        """The header brand, shortened on narrow terminals so every tab fits."""

        width = int(getattr(self.size, "width", 0) or 0)
        versioned = f"DefenseClaw {__version__}"
        if width <= 0:
            return versioned
        if width >= 120 and self._tabs_fit_next_to(versioned, width):
            return versioned
        if width >= 96 and self._tabs_fit_next_to("DefenseClaw", width):
            # The version is on Overview; its cells go to tab names, so a
            # 200-column screen names every tab instead of a bare "R"
            # (GAP-1283). The brand shows only once every tab keeps its full
            # name beside it: from 140 to 157 columns it kept its 12 cells
            # while five tabs were bare key letters (GAP-1544, GAP-2150), and
            # at 175 columns it turned "3 Skills" (170) back into "3 Skill"
            # (GAP-2517).
            return "DefenseClaw"
        # At 80 columns the brand would push tabs off screen; Overview still
        # shows the wordmark.
        return ""

    def _tabs_fit_next_to(self, title: str, width: int) -> bool:
        """True when every visible tab keeps its full name beside ``title``."""

        strip = max(0, width - 2 - (len(title) + 1 if title else 0) - 12)
        visible = [(name, key, label) for name, key, label in ALL_PANELS if not self._panel_hidden(name)]
        labels = [f"{key} {label}" for _name, key, label in visible]
        if not visible or strip_width(labels) + BADGE_RESERVE > strip:
            return False
        # The brand goes before any tab loses its name, counts and the room
        # for the longest open name included: at 170 columns it stayed while
        # "R" was bare, though 165 columns named every tab (GAP-2491).
        unread = {name: self._panel_unread_count(name) for name, _key, _label in visible}
        widest = max(visible, key=lambda row: len(row[2]))[0]
        fitted = fit_tab_labels(visible, widest, unread, strip)
        # The title also waits until every count keeps its "(n)" form beside
        # it: taking those cells back turned "Alerts (1)" into "Alerts¹" at 215
        # and 221 columns and back at 219 and 225 (GAP-2543). A width of 0
        # gives the full labels.
        return fitted == fit_tab_labels(visible, widest, unread, 0)

    def _sync_header_title(self) -> None:
        title = self._header_title()
        if getattr(self, "_header_title_cache", None) == title:
            return
        try:
            widget = self.query_one("#title", Static)
        except NoMatches:
            return
        widget.update(title)
        widget.display = bool(title)
        self._header_title_cache = title

    def _tab_strip_width(self) -> int:
        """Cells the tab strip gets: the header minus title and buttons."""

        width = int(getattr(self.size, "width", 0) or 0)
        if width <= 0:
            return 0
        title_text = self._header_title()
        title = len(title_text) + 1 if title_text else 0
        # Header padding (2) plus the ":" and "?" buttons (5 wide + 1 margin).
        return max(0, width - 2 - title - 12)

    def on_resize(self, event: events.Resize) -> None:
        self._update_tab_labels()
        self._sync_overview_metrics_compact()
        # Fit again once the new size has settled, so a label chosen for an
        # in-between size does not stay ("R Registry…" with room left, GAP-1751).
        self.call_after_refresh(self._update_tab_labels)
        self.call_after_refresh(self._mark_overflowing_controls)
        # The bars may get their new width only after that refresh: resized
        # on Registries, 80x24 showed no "… more" marker (GAP-2315). Check
        # once more after the layout has settled.
        self.set_timer(0.25, self._mark_overflowing_controls)
        # The nav list and aside appear and disappear at width thresholds.
        if self.is_running and not self.help_open and len(self.screen_stack) <= 1:
            panel = self.active_panel
            # An open detail is sized for the old terminal too: without a
            # re-render it kept that height until the next refresh tick
            # (~15 s), clipped under KEYS or leaving blank rows (GAP-2603).
            if (
                panel == "setup"
                or self._panel_nav(panel)
                or self._panel_aside(panel) is not None
                or self.detail_text
            ):
                # That render can still measure the old layout; #panel-main
                # measures the free rows again once it has its new size.
                self.call_after_refresh(self._render_chrome)
            elif panel == "overview":
                # Overview's cards are built for the current width (GAP-2509).
                self.call_after_refresh(self._update_body_only)

    def _mark_overflowing_controls(self) -> None:
        """Say so on a button bar whose last buttons are cut off.

        At 80 columns the bars scroll sideways and the last visible button was
        cut mid-word ("Open de", "Selec") with nothing to show more exist
        (GAP-1457). The bar's bottom border now reads "… more ▸" (or "◂ more"
        once scrolled to the end).
        """

        try:
            bars = list(self.query(".panel-controls"))
        except Exception:  # noqa: BLE001 - teardown may race the refresh.
            return
        for bar in bars:
            try:
                overflow = bar.display and bar.max_scroll_x > 0
                if not overflow:
                    subtitle = ""
                elif bar.scroll_x >= bar.max_scroll_x:
                    subtitle = "◂ more"
                else:
                    subtitle = "… more ▸"
                if bar.border_subtitle != subtitle:
                    bar.border_subtitle = subtitle
            except Exception:  # noqa: BLE001 - a cosmetic hint never breaks a render.
                continue

    def action_switch_panel(self, panel: str) -> None:
        if panel not in PANEL_NAMES:
            visible = self._visible_panels()
            panel = visible[0] if visible else "overview"
        self._panel_passive_refresh_pending.clear()
        previous_panel = self.active_panel
        if previous_panel != panel:
            # Whatever loaded while you were looking at the panel you leave
            # is seen, so its badge counts only what arrives afterwards. The
            # Logs file tail lands after the switch-in, and recording the
            # count only on entry left "Logs(999+)" behind (GAP-2244).
            try:
                self.state_store.record_seen_count(
                    previous_panel, self._panel_total_count(previous_panel)
                )
            except Exception:  # noqa: BLE001 - persistence is cosmetic
                pass
        self.active_panel = panel
        self.help_open = False
        if self._read_snapshot is not None:
            self._apply_read_snapshot(self._read_snapshot, panel)
        if panel == "logs":
            self._schedule_active_log_file_refresh()
        # Update the in-memory visit cursor before repainting the tab labels so
        # the active panel's unread badge disappears in the acknowledgement
        # frame. The atomic disk write is deliberately deferred below.
        try:
            self.state_store.set_active_panel(panel)
            self.state_store.mark_seen(panel)
            # Record the current item count too — that's what the tab
            # badge compares against to compute "(N) new since last
            # visit". Without this the badge would stick on every
            # panel forever after the first visit.
            self.state_store.record_seen_count(panel, self._panel_total_count(panel))
            self.state = self.state_store.state
        except Exception:  # noqa: BLE001 - persistence is cosmetic
            pass
        self._schedule_state_save()

        # A load message or result from the panel we just left ("MCPs: 0
        # loaded." or "Exported 17 audit row(s) ..." on Sandboxes) is about
        # that panel, not this one (GAP-1166, GAP-1512, GAP-1541). A command
        # result ("Done: ...") follows you only for a few seconds; after that
        # it is old news on every other panel (GAP-1821).
        left = self._status_panel
        fresh_result = (
            _is_command_result(self.status_text)
            and time.monotonic() - self._status_set_at < _COMMAND_RESULT_FOLLOW_S
        )
        if _is_load_status(self.status_text) or (
            left not in (None, panel) and not self.command_running and not fresh_result
        ):
            self._set_status(self._status_text())

        self._panel_render_generation += 1
        generation = self._panel_render_generation
        # This phase intentionally contains no model refresh, SQLite query,
        # table row projection, or Rich dashboard construction. Returning to
        # Textual now lets the selected tab and correct panel visibility paint
        # on the next event-loop opportunity.
        self._acknowledge_panel_switch(panel)
        self._queue_deferred_panel_render(panel, generation)
        if panel == "ai" and self.ai_discovery_model.snapshot is None:
            self.run_worker(self._load_ai_discovery_model(), exclusive=False, thread=False)
        if panel == "sandboxes":
            self.sandbox_model.shown()
            self._schedule_sandbox_poll()
        if panel == "policies":
            model = self.policy_model
            if not model.loaded:
                self._schedule_policy_load()
            if model.view == "sandbox_packs" and not model.sandbox_loaded:
                self._schedule_policy_load(sandbox=True)
            self._schedule_steering_load()
        if panel == "routing":
            self._schedule_routing_load()
        if panel == "vault":
            self._schedule_vault_load()
        if (
            panel == "runtime"
            and not self._runtime_model_injected
            and not self.runtime_model.snapshot.scanned_at
        ):
            self.run_worker(self._load_runtime_model(), exclusive=False, thread=False)
        # Mirror Go TUI: catalog + inventory panels auto-load on first
        # visit so the operator sees "Loading…" then the rows, instead
        # of an empty list with a small "press r to refresh" hint
        # that's easy to miss. Subsequent visits stay quiet — the slow
        # refresh loop keeps the data fresh from then on.
        if panel in self.catalog_models:
            model = self.catalog_models[panel]
            if not getattr(model, "loaded", False):
                self.run_worker(
                    self._load_catalog_model(panel),
                    exclusive=False,
                    thread=False,
                )
        elif panel == "inventory" and not getattr(self.inventory_model, "loaded", False):
            self.run_worker(
                self._load_inventory_model(),
                exclusive=False,
                thread=False,
            )

    def _schedule_state_save(self, *, delay: float = 0.25) -> None:
        """Coalesce cosmetic state writes without weakening final persistence."""

        self._state_save_token += 1
        token = self._state_save_token

        def save_if_current() -> None:
            if token != self._state_save_token or getattr(self, "_app_shutting_down", False):
                return
            if self._state_save_running:
                self._state_save_pending = True
                return
            state_snapshot = copy.deepcopy(self.state_store.state)
            store_snapshot = copy.copy(self.state_store)
            self._state_save_running = True
            try:
                self._state_save_worker = self.run_worker(
                    self._run_state_save(store_snapshot, state_snapshot, token),
                    name=f"state-save-{token}",
                    group="state-save",
                    exclusive=False,
                    thread=False,
                    exit_on_error=False,
                )
            except Exception:  # noqa: BLE001 - direct tests may lack a worker loop.
                self._state_save_running = False
                try:
                    store_snapshot.save(state_snapshot)
                except Exception:  # noqa: BLE001 - session persistence is cosmetic.
                    pass

        if not self.is_running:
            if token == self._state_save_token:
                try:
                    self.state_store.save()
                except Exception:  # noqa: BLE001 - session persistence is cosmetic.
                    pass
            return
        try:
            self.set_timer(delay, save_if_current)
        except Exception:  # noqa: BLE001 - outside a running app, save synchronously.
            save_if_current()

    async def _run_state_save(
        self,
        store_snapshot: TUIStateStore,
        state_snapshot: TUIState,
        token: int,
    ) -> None:
        """Persist one immutable cosmetic state generation off the UI loop."""

        try:
            await asyncio.to_thread(store_snapshot.save, state_snapshot)
        finally:
            self._state_save_running = False
            self._state_save_worker = None
            pending = self._state_save_pending or token != self._state_save_token
            self._state_save_pending = False
            if pending and not getattr(self, "_app_shutting_down", False):
                self._schedule_state_save(delay=0.01)

    def _acknowledge_panel_switch(self, panel: str) -> None:
        """Paint only the tab, visibility, and already-cached panel content."""

        try:
            tabs = self.query_one("#tabs", Tabs)
        except NoMatches:
            return
        tab_id = f"tab-{panel}"
        if tabs.active != tab_id and tabs.query(f"#{tab_id}"):
            self._suppressed_tab_activations[tab_id] = (
                self._suppressed_tab_activations.get(tab_id, 0) + 1
            )
            tabs.active = tab_id
        self._update_tab_labels()
        try:
            activity = self.query_one("#activity", RichLog)
            body_widget = self.query_one("#body", Static)
            scroller = self.query_one("#body-scroll", VerticalScroll)
            table = self.query_one("#panel-table", DataTable)
            detail = self.query_one("#detail-panel", VerticalScroll)
        except NoMatches:
            return

        self._set_widget_hidden(activity, panel != "activity" or self.activity_model.shows_finished_output)
        overview_visible = panel == "overview"
        scroller.set_class(overview_visible or self.help_open, "overview-scroll")
        # The acknowledgement frame is intentionally cheap, but any control
        # bar it reveals must already reflect the current model.  Deferring
        # button visibility/disabled state to the later content snapshot made
        # Activity briefly offer Cancel with no command and AI Discovery show
        # both Enable and Disable on slower Windows renders.
        self._render_panel_controls()

        cached_overview = self._overview_render_snapshot if overview_visible else None
        cached_panel = self._panel_content_cache.get(panel)
        expected_table_panel = (
            self._last_table_signature[0]
            if self._last_table_signature is not None and self._last_table_signature
            else None
        )

        if cached_overview is not None:
            self.body_text = cached_overview.body_text
            body_widget.update(cached_overview.body_renderable)
            self._last_body_signature = cached_overview.body_signature
            self._set_overview_metrics_visible(True)
            self._apply_overview_scope_text(cached_overview.scope_text)
        elif cached_panel is not None:
            self.body_text = cached_panel.body_text
            self._chip_click_segments = list(cached_panel.chip_click_segments)
            body_widget.update(cached_panel.body_renderable)
            self._last_body_signature = (panel, False, cached_panel.body_text)
        elif panel == "activity":
            self.body_text = ""
            body_widget.update("")
            self._last_body_signature = (panel, False, "")
        else:
            label = next(label for name, _key, label in ALL_PANELS if name == panel)
            loading = f"[bold #22D3EE]{label}[/]\n\nLoading current data…"
            self.body_text = loading
            body_widget.update(self._safe_body_renderable(loading))
            self._last_body_signature = (panel, False, loading)

        # Never expose another panel's rows or detail while the requested
        # generation is preparing. If the retained table already belongs to
        # this panel, reveal it immediately without clear/add_row churn.
        if cached_panel is not None and expected_table_panel == panel and cached_panel.table_columns:
            self._set_widget_hidden(table, False)
        else:
            self._set_widget_hidden(table, True)
        self._set_widget_hidden(detail, True)
        self._hide_panel_split_parts(panel)

        if not overview_visible:
            self._set_overview_metrics_visible(False)
            self._apply_overview_scope_text("")
        self._render_command_strip()
        acknowledgement_status = self.status_text or self._status_text()
        self.status_text = acknowledgement_status
        # Through _set_status so the health strip stays: painting the bare
        # text left _last_status_signature on the full line, so later
        # refreshes skipped the repaint and the bar read only "Ready." until
        # a segment changed, 10-45 s later (GAP-2612).
        self._set_status(acknowledgement_status)

    def _queue_deferred_panel_render(self, panel: str, generation: int) -> None:
        """Track work before its post-paint callback enters the render lane."""

        self._panel_render_queued[panel] = generation
        try:
            self.call_after_refresh(self._start_deferred_panel_render, panel, generation)
        except Exception:  # noqa: BLE001 - direct unit calls may not have an active loop.
            self._start_deferred_panel_render(panel, generation)

    def _start_deferred_panel_render(self, panel: str, generation: int) -> None:
        """Start content preparation only after the acknowledgement paint."""

        # A newer request can replace this generation before Textual delivers
        # the post-paint callback. Only the callback that still owns the queued
        # marker may enter the lane; this also gives tests and diagnostics an
        # exact idle signal instead of a scheduler-dependent pause.
        if self._panel_render_queued.get(panel) != generation:
            return
        self._panel_render_queued.pop(panel, None)
        if (
            generation != self._panel_render_generation
            or panel != self.active_panel
            or self.help_open
            or getattr(self, "_app_shutting_down", False)
        ):
            return
        if panel not in {"overview", "alerts", "audit", "logs"}:
            self._render_chrome_if_generation(panel, generation)
            return

        # Synchronize cheap filter state after the acknowledgement frame, then
        # copy the pure model inputs. Worker code never touches live widgets or
        # mutable live model collections.
        if panel in {"alerts", "audit", "logs"}:
            self._sync_signal_connector_filters()
        template = self._detached_render_context(panel)
        store_source = self._worker_audit_store_source()
        request = (generation, template, store_source)
        if panel in self._panel_render_running:
            self._panel_render_pending[panel] = request
            return
        self._launch_deferred_panel_render(panel, request)

    def _render_chrome_if_generation(self, panel: str, generation: int) -> None:
        if generation != self._panel_render_generation or panel != self.active_panel:
            return
        self._applying_panel_snapshot = True
        try:
            self._render_chrome()
        finally:
            self._applying_panel_snapshot = False

    def _launch_deferred_panel_render(
        self,
        panel: str,
        request: tuple[int, DefenseClawTUI, tuple[str, object | None]],
    ) -> None:
        generation, template, store_source = request
        if generation != self._panel_render_generation or panel != self.active_panel:
            return
        self._panel_render_running.add(panel)
        try:
            worker = self.run_worker(
                self._run_deferred_panel_render(panel, generation, template, store_source),
                name=f"render-{panel}-{generation}",
                group=f"panel-render-{panel}",
                exclusive=False,
                thread=False,
                exit_on_error=False,
            )
        except Exception:  # noqa: BLE001 - teardown may race worker creation.
            self._panel_render_running.discard(panel)
            return
        self._panel_render_workers[panel] = worker

    def _launch_pending_panel_render(
        self,
        panel: str,
        request: tuple[int, DefenseClawTUI, tuple[str, object | None]],
    ) -> None:
        """Promote one still-current coalesced request without an idle gap."""

        if self._panel_render_pending.get(panel) != request:
            return
        self._panel_render_pending.pop(panel, None)
        self._launch_deferred_panel_render(panel, request)

    async def _run_deferred_panel_render(
        self,
        panel: str,
        generation: int,
        template: DefenseClawTUI,
        store_source: tuple[str, object | None],
    ) -> None:
        try:
            if panel == "overview":
                snapshot: _OverviewRenderSnapshot | _PanelRenderSnapshot = await asyncio.to_thread(
                    self._build_overview_render_snapshot,
                    template,
                    generation,
                    store_source,
                )
            else:
                snapshot = await asyncio.to_thread(
                    self._build_panel_render_snapshot,
                    template,
                    panel,
                    generation,
                )
            if isinstance(snapshot, _OverviewRenderSnapshot):
                self._apply_overview_render_snapshot(snapshot)
            else:
                await self._apply_panel_render_snapshot(snapshot)
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001 - a panel must degrade, never WorkerFailed.
            if (
                generation == self._panel_render_generation
                and panel == self.active_panel
                and not self._refresh_error_is_teardown(exc)
            ):
                self._set_status(f"{panel.title()} refresh deferred after transient error: {exc}")
        finally:
            self._panel_render_running.discard(panel)
            self._panel_render_workers.pop(panel, None)
            pending = self._panel_render_pending.get(panel)
            relaunch_scheduled = False
            if pending is not None and not getattr(self, "_app_shutting_down", False):
                pending_generation = pending[0]
                if pending_generation == self._panel_render_generation and panel == self.active_panel:
                    # Keep the request visible as pending until the next-turn
                    # launcher promotes it to running. Consumers waiting for a
                    # stable panel must never observe a false idle window.
                    self.call_later(self._launch_pending_panel_render, panel, pending)
                    relaunch_scheduled = True
            if not relaunch_scheduled:
                self._panel_render_pending.pop(panel, None)
                # A passive tick that overlaps a coherent sample is satisfied
                # by allowing that sample to become visible. The unchanged
                # two-second cadence will take the next sample; immediately
                # launching another here recreates a permanent render loop when
                # preparation itself approaches the polling interval.
                self._panel_passive_refresh_pending.discard(panel)
            else:
                self._panel_passive_refresh_pending.discard(panel)

    def _detached_render_context(self, panel: str) -> DefenseClawTUI:
        """Freeze render inputs without traversing large collections on the UI loop."""

        detached = copy.copy(self)
        detached.active_panel = panel
        detached.help_open = False
        detached.body_text = ""
        detached._table_columns = ()
        detached._table_rows = ()
        detached._chip_click_segments = []
        detached._enforcement_inventory_requested = True

        # Model refreshes replace their large row lists rather than mutating
        # them. A shallow model copy therefore retains one coherent old list
        # while the live model may move on. Copy only the small sets/maps that
        # keyboard and mouse handlers mutate in place; expensive row projection
        # and tuple construction happens later in the worker thread.
        detached.overview_model = copy.copy(self.overview_model)

        alerts = copy.copy(self.alerts_model)
        alerts.store = None
        alerts.expanded = set(self.alerts_model.expanded)
        alerts.selected_ids = set(self.alerts_model.selected_ids)
        if self.alerts_model._severity_counts_cache is not None:
            alerts._severity_counts_cache = dict(self.alerts_model._severity_counts_cache)
        detached.alerts_model = alerts

        audit = copy.copy(self.audit_model)
        audit.store = None
        detached.audit_model = audit

        logs = copy.copy(self.logs_model)
        logs.lines = dict(self.logs_model.lines)
        logs.error_messages = dict(self.logs_model.error_messages)
        logs.cursor = dict(self.logs_model.cursor)
        logs.cursor_moved = dict(self.logs_model.cursor_moved)
        logs.scroll = dict(self.logs_model.scroll)
        logs._pause_baseline = dict(self.logs_model._pause_baseline)
        logs._refresh_signatures = dict(self.logs_model._refresh_signatures)
        logs._filtered_lines_cache = dict(self.logs_model._filtered_lines_cache)
        detached.logs_model = logs

        detached.inventory_model = copy.copy(self.inventory_model)
        audit_version = self._current_audit_data_version()
        detached._connector_hook_event_stats_cache = (
            copy.deepcopy(self._connector_hook_event_stats_cache)
            if audit_version is not None
            else None
        )
        detached._connector_hook_event_stats_last_good = copy.deepcopy(
            self._connector_hook_event_stats_last_good
        )
        detached._connector_hook_event_stats_version = self._connector_hook_event_stats_version
        detached._connector_hook_event_stats_loaded_at = (
            self._connector_hook_event_stats_loaded_at if audit_version is not None else 0.0
        )
        detached._worker_audit_version_override = audit_version
        detached._overview_audit_version_cache = self._overview_audit_version_cache
        detached._overview_connector_rows_signature_cache = None
        detached._overview_live_data_signature_cache = None
        return detached

    def _current_audit_data_version(self) -> object | None:
        """Return the persistent reader's cheap cross-process change token."""

        store = getattr(self.audit_model, "store", None) or getattr(
            self.alerts_model, "store", None
        )
        loader = getattr(store, "audit_data_version", None)
        if not callable(loader):
            return None
        try:
            return loader()
        except Exception:  # noqa: BLE001 - an unavailable token only disables reuse.
            return None

    def _worker_audit_store_source(self) -> tuple[str, object | None]:
        """Describe a worker-safe audit reader without sharing sqlite handles."""

        store = getattr(self.audit_model, "store", None) or getattr(self.alerts_model, "store", None)
        database = getattr(store, "db", None)
        if isinstance(database, sqlite3.Connection):
            try:
                row = database.execute("PRAGMA database_list").fetchone()
                path = str(row[2] or "") if row is not None else ""
            except Exception:  # noqa: BLE001 - in-memory model rows remain available.
                path = ""
            return ("path", path or None)
        # Pure Python test doubles are safe to share; real sqlite connections
        # are handled above and are never crossed between threads.
        return ("shared", store)

    @staticmethod
    def _worker_store_source_token(source: tuple[str, object | None]) -> tuple[str, str]:
        kind, value = source
        return (kind, str(value) if kind == "path" else str(id(value)))

    @staticmethod
    def _attach_worker_audit_store(
        detached: DefenseClawTUI,
        source: tuple[str, object | None],
    ) -> object | None:
        kind, value = source
        if kind == "path" and value:
            from defenseclaw.db import Store

            worker_store = Store(str(value))
            _LIVE_WORKER_STORES.add(worker_store)
            detached.audit_model.store = worker_store
            detached.alerts_model.store = worker_store
            return worker_store
        if kind == "shared" and value is not None:
            detached.audit_model.store = value
            detached.alerts_model.store = value
        return None

    def _build_overview_render_snapshot(
        self,
        detached: DefenseClawTUI,
        generation: int,
        store_source: tuple[str, object | None],
    ) -> _OverviewRenderSnapshot:
        """Build exactly one coherent Overview sample off the UI thread."""

        worker_store = self._attach_worker_audit_store(detached, store_source)
        try:
            # Read before the render: the copy shares the live driver size,
            # so a resize while this runs changes it mid-render.
            layout = detached._overview_layout_key()
            with detached._connector_hook_event_render_cache():
                renderable = detached._overview_renderable()
                metrics = detached._overview_metric_data()
                connector_rows = tuple(detached._overview_connector_rows())
                enforcement = detached._overview_session_enforcement_counts()
                body_signature = detached._overview_body_signature()
                connector_signature = detached._overview_connector_rows_signature()
                live_signature = detached._overview_live_data_signature()
                scope_text = detached._overview_connector_scope_text().strip()
            return _OverviewRenderSnapshot(
                generation=generation,
                body_text=detached.body_text,
                body_renderable=renderable,
                metrics=metrics,
                connector_rows=connector_rows,
                enforcement=enforcement,
                body_signature=body_signature,
                connector_rows_signature=connector_signature,
                live_data_signature=live_signature,
                scope_text=scope_text,
                skill_scanner_available=detached.overview_model.skill_scanner_available,
                audit_version=detached._connector_hook_event_stats_version,
                hook_stats=tuple(
                    (
                        connector,
                        int(values.get("calls", 0)),
                        int(values.get("blocks", 0)),
                        int(values.get("alerts", 0)),
                        values.get("newest"),
                    )
                    for connector, values in (
                        detached._connector_hook_event_stats_cache or {}
                    ).items()
                ),
                last_good_hook_stats=tuple(
                    (
                        connector,
                        int(values.get("calls", 0)),
                        int(values.get("blocks", 0)),
                        int(values.get("alerts", 0)),
                        values.get("newest"),
                    )
                    for connector, values in (
                        detached._connector_hook_event_stats_last_good or {}
                    ).items()
                ),
                layout=layout,
            )
        finally:
            if worker_store is not None:
                _LIVE_WORKER_STORES.discard(worker_store)
                try:
                    worker_store.close()
                except Exception:  # noqa: BLE001 - reader teardown is best-effort.
                    pass

    def _capture_current_overview_snapshot(
        self,
        renderable: RenderableType,
        body_signature: tuple[object, ...],
        connector_signature: tuple[object, ...],
        live_signature: tuple[object, ...],
    ) -> _OverviewRenderSnapshot:
        """Retain the already-rendered Overview as the immediate return frame."""

        return _OverviewRenderSnapshot(
            generation=self._panel_render_generation,
            body_text=self.body_text,
            body_renderable=renderable,
            metrics=self._overview_metric_data(),
            connector_rows=tuple(self._overview_connector_rows()),
            enforcement=self._overview_session_enforcement_counts(),
            body_signature=body_signature,
            connector_rows_signature=connector_signature,
            live_data_signature=live_signature,
            scope_text=self._overview_connector_scope_text().strip(),
            skill_scanner_available=self.overview_model.skill_scanner_available,
            audit_version=self._connector_hook_event_stats_version,
            hook_stats=tuple(
                (
                    connector,
                    int(values.get("calls", 0)),
                    int(values.get("blocks", 0)),
                    int(values.get("alerts", 0)),
                    values.get("newest"),
                )
                for connector, values in (
                    self._connector_hook_event_stats_cache or {}
                ).items()
            ),
            last_good_hook_stats=tuple(
                (
                    connector,
                    int(values.get("calls", 0)),
                    int(values.get("blocks", 0)),
                    int(values.get("alerts", 0)),
                    values.get("newest"),
                )
                for connector, values in (
                    self._connector_hook_event_stats_last_good or {}
                ).items()
            ),
            layout=self._overview_layout_key(),
        )

    @staticmethod
    def _build_panel_render_snapshot(
        detached: DefenseClawTUI,
        panel: str,
        generation: int,
    ) -> _PanelRenderSnapshot:
        """Project cached signal rows without touching Textual widgets."""

        body_text = detached._body_text()
        detail_text = detached._detail_text()
        return _PanelRenderSnapshot(
            generation=generation,
            panel=panel,
            body_text=body_text,
            body_renderable=detached._safe_body_renderable(body_text),
            table_columns=detached._table_columns,
            table_rows=detached._table_rows,
            detail_text=detail_text,
            chip_click_segments=tuple(detached._chip_click_segments),
        )

    async def _apply_panel_render_snapshot(self, snapshot: _PanelRenderSnapshot) -> None:
        """Apply a prepared signal panel generation on Textual's UI thread."""

        if (
            snapshot.generation != self._panel_render_generation
            or snapshot.panel != self.active_panel
            or getattr(self, "_app_shutting_down", False)
        ):
            return
        try:
            body_widget = self.query_one("#body", Static)
        except NoMatches:
            return
        self._applying_panel_snapshot = True
        try:
            self.body_text = snapshot.body_text
            self._chip_click_segments = list(snapshot.chip_click_segments)
            body_signature = (snapshot.panel, False, snapshot.body_text)
            if body_signature != self._last_body_signature:
                body_widget.update(snapshot.body_renderable)
                self._last_body_signature = body_signature
            self._table_columns = snapshot.table_columns
            self._table_rows = snapshot.table_rows
            self._render_native_widgets()
            self._render_panel_controls()
        finally:
            # Input handlers must be able to invalidate this generation while
            # a large immutable row snapshot is yielding between batches.
            self._applying_panel_snapshot = False

        if not await self._render_panel_table_responsive(snapshot):
            return
        if (
            snapshot.generation != self._panel_render_generation
            or snapshot.panel != self.active_panel
            or getattr(self, "_app_shutting_down", False)
        ):
            return
        self._applying_panel_snapshot = True
        try:
            self._apply_detail_text(snapshot.detail_text)
            self._render_command_strip()
            self._set_status(self.status_text or self._status_text())
            self._refresh_hint()
            self._panel_content_cache[snapshot.panel] = snapshot
        finally:
            self._applying_panel_snapshot = False

    def _apply_overview_render_snapshot(self, snapshot: _OverviewRenderSnapshot) -> None:
        """Apply a coherent Overview generation, discarding stale workers."""

        if (
            snapshot.generation != self._panel_render_generation
            or self.active_panel != "overview"
            or self.help_open
            or getattr(self, "_app_shutting_down", False)
        ):
            return
        try:
            body_widget = self.query_one("#body", Static)
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except NoMatches:
            return
        self._applying_panel_snapshot = True
        try:
            current_scroll_y = float(scroller.scroll_y)
            # A sample prepared before a resize is laid out for the old size.
            # Landing after 80x45 -> 80x24 it put the wrapped notice back
            # under the button bar until the next sample (slow Windows
            # runners). The resize renders the body for the new size itself.
            if snapshot.layout == self._overview_layout_key():
                self.body_text = snapshot.body_text
                if (
                    snapshot.body_signature != self._last_body_signature
                    or snapshot.connector_rows_signature != self._overview_connector_rows_signature_cache
                    or snapshot.live_data_signature != self._overview_live_data_signature_cache
                ):
                    body_widget.update(snapshot.body_renderable)
                    current_scroll_y = self._restore_overview_scroll(scroller, current_scroll_y) or 0.0
                self._last_body_signature = snapshot.body_signature
                self._overview_connector_rows_signature_cache = snapshot.connector_rows_signature
                self._overview_live_data_signature_cache = snapshot.live_data_signature
            self._overview_last_render_scroll_y = current_scroll_y
            self._overview_audit_version_cache = snapshot.audit_version
            self._connector_hook_event_stats_version = snapshot.audit_version
            self._connector_hook_event_stats_cache = {
                connector: {
                    "calls": calls,
                    "blocks": blocks,
                    "alerts": alerts,
                    "newest": newest,
                }
                for connector, calls, blocks, alerts, newest in snapshot.hook_stats
            }
            self._connector_hook_event_stats_last_good = {
                connector: {
                    "calls": calls,
                    "blocks": blocks,
                    "alerts": alerts,
                    "newest": newest,
                }
                for connector, calls, blocks, alerts, newest in snapshot.last_good_hook_stats
            }
            self._connector_hook_event_stats_loaded_at = monotonic()
            self.overview_model.set_skill_scanner_available(snapshot.skill_scanner_available)
            self._apply_overview_metric_snapshot(snapshot.metrics)
            self._apply_overview_scope_text(snapshot.scope_text)
            self._table_columns = ()
            self._table_rows = ()
            self._render_panel_controls()
            self._render_panel_table()
            self._apply_detail_text("")
            self._render_command_strip()
            self._set_status(self.status_text or self._status_text())
            self._refresh_hint()
            self._overview_render_snapshot = snapshot
        finally:
            self._applying_panel_snapshot = False

    def _set_widget_hidden(self, widget: Widget, hidden: bool) -> None:
        """Apply the node-only hidden rules without restyling its children."""

        if widget.has_class("hidden") == hidden:
            return
        # Our hidden selectors affect only the node's display. Textual's
        # default class update also matches every descendant, repeating the
        # work for whole metric tiles and control bars during a tab switch.
        widget.set_class(hidden, "hidden", update=False)
        self.stylesheet.update_nodes([widget], animate=False)

    def _set_overview_metrics_visible(self, visible: bool) -> None:
        try:
            metrics = self.query_one("#overview-metrics", OverviewMetrics)
        except NoMatches:
            return
        self._set_widget_hidden(metrics, not visible)

    def _apply_overview_metric_snapshot(self, metrics_data: tuple[MetricDatum, ...]) -> None:
        try:
            metrics = self.query_one("#overview-metrics", OverviewMetrics)
        except NoMatches:
            return
        visible = self.active_panel == "overview" and not self.help_open
        metrics.set_class(not visible, "hidden")
        self._sync_overview_metrics_compact(metrics)
        if visible:
            metrics.refresh_metrics(metrics_data)

    def _sync_overview_metrics_compact(self, metrics: OverviewMetrics | None = None) -> None:
        """4-row KPI cards on a short terminal, so the Overview body shows more than a few lines (GAP-0048)."""

        if metrics is None:
            try:
                metrics = self.query_one("#overview-metrics", OverviewMetrics)
            except NoMatches:
                return
        metrics.set_compact(overview_metrics_compact(int(getattr(self.size, "height", 0) or 0)))

    def _apply_overview_scope_text(self, text: str) -> None:
        try:
            scope = self.query_one("#overview-scope", Static)
        except NoMatches:
            return
        visible = self.active_panel == "overview" and not self.help_open and bool(text)
        self._set_widget_hidden(scope, not visible)
        if visible:
            scope.update(self._safe_body_renderable(text))

    def _apply_detail_text(self, detail: str) -> None:
        try:
            panel = self.query_one("#detail-panel", VerticalScroll)
            body = self.query_one("#detail-panel-body", Static)
        except NoMatches:
            return
        self.detail_text = detail
        panel.border_title = None
        panel.remove_class("aside-below")
        if not detail:
            panel.add_class("hidden")
            self._last_detail_signature = None
            return
        panel.remove_class("hidden")
        signature = (self.active_panel, detail)
        if signature != self._last_detail_signature:
            body.update(self._safe_body_renderable(detail))
            panel.scroll_home(animate=False)
            self._last_detail_signature = signature

    def action_next_panel(self) -> None:
        visible = self._visible_panels()
        if not visible:
            return
        try:
            idx = visible.index(self.active_panel)
        except ValueError:
            # Active panel is currently hidden (e.g. operator landed on
            # Plugins, then the connector flipped). Treat "next" as
            # "first visible" so the operator gets unstuck immediately.
            idx = -1
        self.action_switch_panel(visible[(idx + 1) % len(visible)])

    def action_previous_panel(self) -> None:
        visible = self._visible_panels()
        if not visible:
            return
        try:
            idx = visible.index(self.active_panel)
        except ValueError:
            idx = 0
        self.action_switch_panel(visible[(idx - 1) % len(visible)])

    def action_open_command(self) -> None:
        # Refuse to open the palette while a subprocess is in flight.
        # Otherwise an operator who hit `:` (or Ctrl+K) on top of an
        # interactive ``defenseclaw setup`` ends up with the picker
        # buried under the prompt, types something into the drawer,
        # gets a confusing ``A command is already running`` error, and
        # has no obvious way to forward ``3<Enter>`` to the live
        # stdin. Bouncing them to Activity with explicit instructions
        # is the only safe path that doesn't drop their keystrokes on
        # the floor or fork a second subprocess.
        if self.command_running:
            label = self.command_label or "Previous command"
            if self.active_panel != "activity":
                self.action_switch_panel("activity")
            self._set_status(
                f"{label} is still running. Type its answer here (e.g. a number + Enter) "
                "or press Ctrl+C to cancel before opening a new command."
            )
            return
        command = self.query_one("#command-input", Input)
        command.disabled = False
        command.add_class("open")
        command.display = True
        command.value = ""
        self._render_command_palette("")
        command.focus()
        # Don't carry stale finish/rejection state into a fresh command
        # entry. Idle = strip is hidden, exactly what we want here.
        self._strip_clear()
        self._set_status("Command palette. Type or pick.")
        self._refresh_hint()

    def action_open_panel_jumper(self) -> None:
        """Open the Ctrl+P fuzzy panel jumper modal.

        Builds a ``PanelChoice`` per *visible* panel (so the modal
        respects connector gating — no offering Plugins on Claude
        Code) and pushes the modal. The dismiss value is the panel
        name to switch to, or ``None`` to cancel.
        """

        if len(self.screen_stack) > 1:
            # A priority binding reaches modals too; never stack a jumper on one.
            return
        visible = [
            PanelChoice(name=name, label=label, hotkey=key)
            for name, key, label in ALL_PANELS
            if not self._panel_hidden(name)
        ]
        if not visible:
            return

        def _on_dismiss(target: str | None) -> None:
            if not target:
                return
            self.action_switch_panel(target)

        self.push_screen(PanelJumperScreen(tuple(visible)), _on_dismiss)

    def action_open_theme_picker(self) -> None:
        """Open the Ctrl+\\ theme picker modal.

        The picker live-previews each theme as the operator scrolls;
        Enter persists the choice to ``TUIState.theme`` and Esc rolls
        back to whatever was active when the modal opened. We pass
        the *currently active* theme into the picker so it opens with
        the cursor on the operator's existing choice rather than the
        list head.
        """

        current = getattr(self, "theme", "") or "textual-dark"

        def _on_dismiss(choice: str | None) -> None:
            if not choice:
                return
            try:
                self.theme = choice
            except Exception:  # noqa: BLE001 - theme apply is cosmetic
                return
            # Persist so the next TUI launch starts with the same
            # palette. Failures are swallowed: theme persistence is
            # ergonomic, not security-critical.
            try:
                self.state_store.set_theme(choice)
                self.state = self.state_store.state
                self.state_store.save()
            except Exception:  # noqa: BLE001 - persistence is cosmetic
                pass
            self.notify_toast("info", f"Theme set to {choice}.")

        self.push_screen(ThemePickerScreen(current_theme=current), _on_dismiss)

    def action_toggle_help(self) -> None:
        if self.help_open:
            self._close_help()
            return
        try:
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except NoMatches:
            scroller = None
        self._help_return_scroll = scroller.scroll_y if scroller is not None else 0.0
        self.help_open = True
        self._render_chrome()
        if scroller is not None:
            scroller.scroll_home(animate=False)

    def _close_help(self) -> None:
        self.help_open = False
        self._render_chrome()
        # The first render runs on the help's layout: the Setup task detail
        # was fitted to no box and kept its full text (lost "… i details"
        # behind a scrollbar) until the next key (GAP-2072). Fit it again
        # once the panel is laid out.
        self.call_after_refresh(self._render_chrome)
        # Scrolling the help moved the shared scroller; put the panel back
        # where it was once its content is laid out again.
        try:
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except NoMatches:
            return
        self.call_after_refresh(scroller.scroll_to, y=self._help_return_scroll, animate=False)

    @on(Tabs.TabActivated, "#tabs")
    def _on_tab_activated(self, event: Tabs.TabActivated) -> None:
        if event.tab.id is None:
            return
        suppressed = self._suppressed_tab_activations.get(event.tab.id, 0)
        if suppressed > 0:
            if suppressed == 1:
                self._suppressed_tab_activations.pop(event.tab.id, None)
            else:
                self._suppressed_tab_activations[event.tab.id] = suppressed - 1
            return
        panel = event.tab.id.removeprefix("tab-")
        if panel == self.active_panel:
            return
        self.action_switch_panel(panel)

    @on(Button.Pressed, "#command-button")
    def _on_command_button_pressed(self) -> None:
        self.action_open_command()

    @on(Button.Pressed, "#help-button")
    def _on_help_button_pressed(self) -> None:
        self.action_toggle_help()

    @on(Button.Pressed)
    def _on_panel_control_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if button_id.startswith("overview-"):
            event.stop()
            self._handle_overview_control(button_id)
            return
        if button_id.startswith("alerts-"):
            event.stop()
            self._handle_alert_control(button_id)
            return
        if button_id.startswith("audit-"):
            event.stop()
            self._handle_audit_control(button_id)
            return
        if button_id.startswith("inventory-"):
            event.stop()
            self._handle_inventory_control(button_id)
            return
        if button_id.startswith("logs-"):
            event.stop()
            self._handle_logs_control(button_id)
            return
        if button_id.startswith("registries-"):
            event.stop()
            self._handle_registries_control(button_id)
            return
        if button_id.startswith("setup-"):
            event.stop()
            self._handle_setup_control(button_id)
            return
        if button_id.startswith("activity-"):
            event.stop()
            self._handle_activity_control(button_id)
            return
        if button_id.startswith("ai-"):
            event.stop()
            self._handle_ai_control(button_id)
            return
        if button_id.startswith("runtime-"):
            event.stop()
            self._handle_runtime_control(button_id)
            return
        if button_id.startswith("sandboxes-"):
            event.stop()
            self._handle_sandbox_control(button_id)
            return
        if button_id.startswith("policies-"):
            event.stop()
            self._handle_policy_control(button_id)
            return
        # All four catalog panels share ``CatalogListModel`` and the
        # ``_apply_catalog_action`` dispatcher, so the button-id →
        # handle_key mapping is uniform. Routing each prefix into its
        # own dispatcher keeps the per-panel intent clear (e.g. mcps
        # has an extra "Add server" key that the others don't).
        if button_id.startswith("skills-"):
            event.stop()
            self._handle_catalog_control("skills", button_id)
            return
        if button_id.startswith("mcps-"):
            event.stop()
            self._handle_catalog_control("mcps", button_id)
            return
        if button_id.startswith("plugins-"):
            event.stop()
            self._handle_catalog_control("plugins", button_id)
            return
        if button_id.startswith("tools-"):
            event.stop()
            self._handle_catalog_control("tools", button_id)
            return

    def action_local_close(self) -> None:
        command = self.query_one("#command-input", Input)
        if command.has_class("open"):
            self._close_command_palette()
            self._set_status("Command drawer closed.")
            return
        if self.help_open:
            self._close_help()
            return
        # `q` doubles as the strip's keyboard dismiss: a failure stays until
        # dismissed, a success hides itself after STRIP_SUCCESS_SECONDS.
        if self._strip_state != "idle" and self.active_panel != "activity":
            self._strip_clear()
            self._set_status("Cleared command status.")
            return
        if self._panel_detail_open():
            # q closes an open detail the way Esc does; a second q quits.
            self._handle_active_panel_key(events.Key("escape", None))
            return
        if self.command_running or self.executor.is_running:
            # q never cancels a running command; Ctrl+C does.
            self._set_status("A command is running. Press Ctrl+C to cancel it, then q to quit.")
            return
        # Nothing to close: q quits, as the hint bar and ? help say (GAP-0048).
        self.exit()

    def _panel_detail_open(self) -> bool:
        """True while the active panel shows a row's detail that Esc closes."""

        panel = self.active_panel
        if panel in self.catalog_models:
            return bool(self.catalog_models[panel].detail_open)
        model = {
            "alerts": self.alerts_model,
            "registries": self.registries_model,
            "audit": self.audit_model,
            "inventory": self.inventory_model,
            "ai": self.ai_discovery_model,
            "runtime": self.runtime_model,
        }.get(panel)
        return bool(getattr(model, "detail_open", False))

    def action_cancel_or_quit(self) -> None:
        if self.command_running or self.executor.is_running:
            self.run_worker(self._cancel_running_command(), exclusive=False, thread=False)
            return
        self.exit()

    def _close_command_palette(self) -> None:
        command = self.query_one("#command-input", Input)
        command.remove_class("open")
        command.disabled = True
        command.display = False
        palette = self.query_one("#command-palette", DataTable)
        palette.add_class("hidden")
        palette.clear(columns=True)
        self._command_palette_values = []
        self.set_focus(None)
        self._refresh_hint()

    def _handle_command_palette_key(self, event: events.Key) -> bool:
        palette = self.query_one("#command-palette", DataTable)
        command = self.query_one("#command-input", Input)
        if event.key == "escape":
            self._close_command_palette()
            self._set_status("Command drawer closed.")
            return True
        if event.key in {"up", "down"} and self._command_palette_values:
            delta = -1 if event.key == "up" else 1
            target = max(0, min(palette.cursor_row + delta, len(self._command_palette_values) - 1))
            palette.move_cursor(row=target, column=0, animate=False)
            self._palette_cursor_moved = True
            return True
        if event.key == "tab" and self._command_palette_values:
            selected = self._selected_palette_value()
            if selected:
                command.value = selected + " "
                command.cursor_position = len(command.value)
                self._render_command_palette(command.value)
            return True
        return False

    def _render_command_palette(self, query: str) -> None:
        palette = self.query_one("#command-palette", DataTable)
        matches = self._palette_matches(query)
        self._command_palette_values = [entry.tui_name for entry in matches]
        self._palette_cursor_moved = False
        palette.remove_class("hidden")
        palette.clear(columns=True)
        # New 4-column layout: command | cat/risk badge | argv preview
        # | hint. Mirrors the Go TUI's palette so operators get the
        # full "what would actually run" picture before pressing Enter.
        palette.add_columns("Command", "Risk", "Would run", "Needs")
        for index, entry in enumerate(matches):
            name, badge, preview, hint = _palette_row_for_entry(entry)
            # Plain strings in a DataTable are parsed as markup, which ate
            # the whole "[diagnostics/read-only]" badge: the Risk column was
            # always blank. Text cells are drawn literally.
            palette.add_row(
                Text(name),
                Text(badge, style=_palette_risk_style(badge)),
                Text(preview),
                Text(hint),
                key=str(index),
            )
        if matches:
            palette.move_cursor(row=0, column=0, animate=False)
        else:
            # Short cells: at 80 columns the long first cell pushed the hint
            # past the right border ("Keep typing or use raw de").
            palette.add_row(*_PALETTE_NO_MATCH_ROW)

    def _palette_matches(self, query: str, *, limit: int = 12) -> tuple[CmdEntry, ...]:
        normalized = query.strip().lower()
        if normalized.startswith("defenseclaw "):
            normalized = normalized.removeprefix("defenseclaw ").strip()
        if normalized.startswith("defenseclaw-gateway "):
            normalized = normalized.removeprefix("defenseclaw-gateway ").strip()
        terms = tuple(term for term in normalized.split() if term)
        if not terms:
            # Empty query → MRU first, then a small "starter pack" of
            # high-value commands, then the registry tail. MRU lookup
            # is best-effort: a missing palette_mru attribute (e.g. in
            # tests that bypass the state store) falls back to the
            # legacy hardcoded preferred set.
            mru = tuple(getattr(self.state, "palette_mru", ()) or ())
            preferred = ("doctor", "status", "alerts", "scan skill --all", "setup codex", "keys list")
            by_name = {entry.tui_name: entry for entry in self._command_registry}
            seen: set[str] = set()
            head: list[CmdEntry] = []
            for name in (*mru, *preferred):
                if name in seen or name not in by_name:
                    continue
                head.append(by_name[name])
                seen.add(name)
            tail = [entry for entry in self._command_registry if entry.tui_name not in seen]
            return tuple((*head, *tail))[:limit]

        def score(entry: CmdEntry) -> tuple[int, int, str] | None:
            haystack = f"{entry.tui_name} {entry.description} {entry.category}".lower()
            if not all(term in haystack for term in terms):
                return None
            if entry.tui_name.lower().startswith(normalized):
                rank = 0
            elif all(term in entry.tui_name.lower() for term in terms):
                rank = 1
            else:
                rank = 2
            return (rank, len(entry.tui_name), entry.tui_name)

        scored = ((rank, entry) for entry in self._command_registry if (rank := score(entry)) is not None)
        matches = tuple(entry for _rank, entry in sorted(scored, key=lambda item: item[0])[:limit])
        return matches or self._palette_command_with_args(query)

    def _palette_command_with_args(self, query: str) -> tuple[CmdEntry, ...]:
        """The command a query starts with, when the rest are its arguments.

        "tool block Write --connector claudecode" matched no row ("No
        matching DefenseClaw command") although Enter runs it (GAP-1486); show
        the command with the typed arguments as the row that will run.
        """

        typed = query.strip()
        for prefix in ("defenseclaw-gateway ", "defenseclaw "):
            if typed.lower().startswith(prefix):
                typed = typed[len(prefix) :].strip()
                break
        tokens = typed.split()
        lowered = [token.lower() for token in tokens]
        best: CmdEntry | None = None
        for entry in self._command_registry:
            name = entry.tui_name.lower().split()
            if len(name) < len(tokens) and lowered[: len(name)] == name:
                if best is None or len(name) > len(best.tui_name.split()):
                    best = entry
        if best is None:
            return ()
        extra = tuple(tokens[len(best.tui_name.split()) :])
        return (replace(best, tui_name=" ".join(tokens), cli_args=(*best.cli_args, *extra), needs_arg=False),)

    def _selected_palette_value(self) -> str:
        palette = self.query_one("#command-palette", DataTable)
        return self._palette_value_at(palette.cursor_row)

    def _palette_value_at(self, row: int) -> str:
        if 0 <= row < len(self._command_palette_values):
            return self._command_palette_values[row]
        return ""

    @on(Input.Submitted, "#activity-stdin")
    def _on_activity_stdin_submitted(self, event: Input.Submitted) -> None:
        """Forward Activity-pipe input to the running subprocess.

        Every submission appends ``\n`` so we mirror how a real terminal
        delivers the line — interactive prompts like ``Selection [3]:``
        expect to see a newline before they advance. Empty submissions
        just send the newline (equivalent to "press Enter to accept the
        default") instead of silently dropping the event, which matches
        what an operator hitting Enter on a blank prompt expects.
        """

        if not (self.command_running or self.executor.is_running):
            self._set_status("No command is running — nothing to send.")
            event.input.value = ""
            return
        payload = (event.value or "") + "\n"
        try:
            self.executor.write_stdin(payload)
        except Exception as exc:  # noqa: BLE001 - executor failure should not crash TUI
            self._set_status(f"Send failed: {exc}")
            return
        sent_label = repr(event.value) if event.value else "(blank line)"
        self._set_status(f"Sent {sent_label} to running command.")
        event.input.value = ""
        # Keep focus in the input so the operator can answer multiple
        # prompts in a row (e.g. interactive setup picker with several
        # questions) without re-clicking.
        self.set_focus(event.input)

    @on(Input.Submitted, "#command-input")
    async def _on_command_submitted(self, event: Input.Submitted) -> None:
        # If the operator highlighted a palette suggestion (via ↓ or
        # by clicking a row), prefer that over the raw input text.
        # Otherwise hitting Enter after pressing Down would just run
        # whatever fragment was typed (e.g. ``agent discover`` would
        # invoke ``defenseclaw agent discover enable`` with an extra
        # positional and explode with "Got unexpected extra argument",
        # which was the exact failure mode the user reported).
        self._submit_command_text(self._effective_submit_text(event.value))

    def _effective_submit_text(self, raw_value: str) -> str:
        """Resolve the text to submit, preferring an autocompleted row.

        When the palette is open and a suggestion is highlighted, the
        intent is "run this suggestion" — autocomplete-shell muscle
        memory (fzf, zsh menu-select, IDE pickers all behave this way).
        We only override when the highlighted suggestion *extends* what
        the user typed, so raw ``defenseclaw doctor``-style commands
        still win over an unrelated palette row sitting at row 0.
        """

        typed = raw_value.strip()
        try:
            command = self.query_one("#command-input", Input)
        except Exception:  # noqa: BLE001 - palette teardown can race
            return raw_value
        if not command.has_class("open"):
            return raw_value
        suggestion = self._selected_palette_value().strip()
        if not suggestion or suggestion == typed:
            return raw_value
        # The operator moved the cursor onto a row (Down x4 on the
        # "discovery" matches): run that row (GAP-1154).
        if self._palette_cursor_moved:
            return suggestion
        # Only override when the suggestion is an extension of the
        # filter typed so far. That covers the autocomplete intent
        # ("agent discov" → highlighted "agent discovery enable")
        # without silently overriding raw commands that happen to land
        # in the palette by coincidence.
        if typed and not suggestion.lower().startswith(typed.lower()):
            return raw_value
        return suggestion

    @on(Input.Changed, "#command-input")
    def _on_command_changed(self, event: Input.Changed) -> None:
        command = self.query_one("#command-input", Input)
        if command.has_class("open"):
            self._render_command_palette(event.value)
            command.focus()

    # Catalog filter Input widgets — keep them all in one place so the
    # pattern (live filter on every keystroke, no Enter required) is
    # uniform across Skills / MCPs / Plugins / Tools. Each handler is a
    # one-line shim because all the panel-specific work lives in
    # ``_on_catalog_filter_input_changed``.
    @on(Input.Changed, "#skills-filter")
    def _on_skills_filter_changed(self, event: Input.Changed) -> None:
        self._on_catalog_filter_input_changed("skills", event.value)

    @on(Input.Changed, "#mcps-filter")
    def _on_mcps_filter_changed(self, event: Input.Changed) -> None:
        self._on_catalog_filter_input_changed("mcps", event.value)

    @on(Input.Changed, "#plugins-filter")
    def _on_plugins_filter_changed(self, event: Input.Changed) -> None:
        self._on_catalog_filter_input_changed("plugins", event.value)

    @on(Input.Changed, "#tools-filter")
    def _on_tools_filter_changed(self, event: Input.Changed) -> None:
        self._on_catalog_filter_input_changed("tools", event.value)

    def _clear_catalog_filter(self, panel: str) -> None:
        model = self.catalog_models.get(panel)
        if model is None:
            return
        model.clear_filter()
        try:
            self.query_one(f"#{panel}-filter", Input).value = ""
        except NoMatches:
            pass
        self._set_status(f"{panel.title()} filter cleared.")
        self._render_chrome()

    def _focus_catalog_filter(self, panel: str) -> bool:
        """``/`` on a catalog puts the cursor in its filter box.

        The key used to fall through unhandled, so the letters typed next
        ran row actions (``/al`` opened "skill allow alpha").
        """

        try:
            self.query_one(f"#{panel}-filter", Input).focus()
        except NoMatches:
            return False
        self._set_status(_CATALOG_FILTER_PROMPT)
        return True

    def _catalog_filter_summary(self, panel: str) -> str:
        """Status after the filter box hands the keyboard back to the list."""

        model = self.catalog_models.get(panel)
        text = str(getattr(model, "filter_text", "") or "")
        if model is None or not text:
            return self._status_text()
        shown = len(getattr(model, "filtered", ()) or ())
        total = len(getattr(model, "items", ()) or ())
        return f"Filter \"{text}\": {shown} of {total} {_panel_label(panel)} shown. Esc clears it."

    @on(DataTable.RowSelected, "#command-palette")
    def _on_command_palette_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        selected = self._palette_value_at(event.cursor_row)
        if selected:
            self._submit_command_text(selected)

    def _submit_command_text(self, value: str) -> None:
        # Read the highlighted row before closing: closing clears the rows,
        # which made the "typed text did not parse" fallback below a no-op.
        highlighted = self._selected_palette_value()
        self._close_command_palette()
        stripped = value.strip()
        if not stripped:
            # An empty Enter just dismisses the drawer — don't bother
            # the user with a scary "Rejected: …" toast for nothing.
            self._set_status("Command palette closed (nothing entered).")
            return
        try:
            parsed = parse_command_line(value)
        except CommandLineError as exc:
            selected = highlighted
            if selected and selected != stripped:
                try:
                    parsed = parse_command_line(selected)
                except CommandLineError:
                    selected = ""
            if not selected or selected == stripped:
                # Append an actionable hint instead of just echoing the
                # parser's "Unknown TUI command: defen". Operators were
                # hitting Enter mid-typing (e.g. ``defen``) and getting
                # a bare rejection with no clue what to do next.
                hint = (
                    "type a full command like `defenseclaw doctor`, pick a "
                    "highlighted palette row with Tab/Enter, or Esc to close"
                )
                # Both ``exc`` and ``hint`` flow into a markup-parsed
                # RichLog; either piece may quote argv tokens like ``[skill]``
                # that Rich would mis-parse as a style name and crash the
                # whole TUI mid-frame. Escape both.
                self._write_activity(
                    f"[#F87171]Rejected:[/] {rich_escape(str(exc))}  "
                    f"[#9FB2CC]({rich_escape(hint)})[/]"
                )
                self._strip_rejected(str(exc))
                self._set_status(f"Command rejected — {hint}.")
                return

        # Bare ``defenseclaw setup`` (no subcommand) launches the
        # interactive connector picker, which blocks on stdin and
        # leaves the user stranded in front of a "Selection [3]:"
        # prompt they can't easily answer from inside the TUI. Route
        # those requests to the Connector Setup wizard form, which
        # produces an equivalent non-interactive ``setup <connector>
        # --yes …`` invocation. (The risk classifier still tags this
        # as "setup" risk so the preview path covers any future caller
        # that bypasses this shortcut.)
        if (
            parsed.binary == "defenseclaw"
            and parsed.args == ("setup",)
        ):
            self.action_switch_panel("setup")
            self.setup_model.active_wizard = SetupWizard.CONNECTOR_SETUP
            self.setup_model.open_wizard_form(SetupWizard.CONNECTOR_SETUP)
            self._render_chrome()
            self._set_status(
                "Opened Connector Setup wizard instead of launching the "
                "interactive picker. Pick a connector with ←/→, press Ctrl+R to run."
            )
            return

        if parsed.needs_preview:
            self.run_worker(self._confirm_and_run_parsed(parsed), exclusive=False, thread=False)
            return

        self.run_worker(self._run_and_report(parsed), exclusive=False, thread=False)

    @on(DataTable.RowHighlighted, "#panel-table")
    def _on_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        # Ignore highlight events that match the cursor the model already
        # holds. Textual fires RowHighlighted both for genuine user
        # navigation AND for the programmatic move_cursor()/clear() that
        # _render_panel_table issues every render. Routing the latter into a
        # model set_cursor() would (for Logs) flip paused=True the moment the
        # panel renders or a filter is applied, silently pausing the live
        # stream. ``_restoring_table_cursor`` covers the synchronous restore;
        # the per-panel current-cursor comparison covers the async highlight
        # events Textual delivers a tick later (e.g. after clear()+add_row()).
        if self._restoring_table_cursor:
            return
        if event.cursor_row != event.data_table.cursor_row:
            # A stale highlight: the table cursor already moved on (a render
            # added rows, highlighting row 0, then restored the cursor). For
            # Logs it paused the stream and showed the oldest lines after a
            # source switch (GAP-1216).
            return
        if self.active_panel == "ai" and self.focused is not event.control:
            # The AI panel has two simultaneously mounted tables. A delayed
            # product-table refresh must not take selection away from the
            # model table that still visibly owns keyboard focus.
            return
        if event.cursor_row == self._active_table_cursor():
            return
        if self.active_panel == "alerts":
            self.alerts_model.set_cursor(event.cursor_row)
        elif self.active_panel == "registries":
            self.registries_model.set_cursor(event.cursor_row)
        elif self.active_panel in self.catalog_models:
            self.catalog_models[self.active_panel].set_cursor(event.cursor_row)
        elif self.active_panel == "logs":
            self.logs_model.set_cursor(event.cursor_row)
        elif self.active_panel == "audit":
            self.audit_model.set_cursor(event.cursor_row)
        elif self.active_panel == "inventory":
            self.inventory_model.set_cursor(event.cursor_row)
        elif self.active_panel == "runtime":
            self.runtime_model.cursor = event.cursor_row
            self._sync_runtime_controls()
        elif self.active_panel == "sandboxes":
            self.sandbox_model.cursor = event.cursor_row
            self._sync_sandbox_controls()
        elif self.active_panel == "routing":
            self.routing_model.cursor = event.cursor_row
        elif self.active_panel == "vault":
            self.vault_model.cursor = event.cursor_row
        elif self.active_panel == "policies":
            self.policy_model.cursor = event.cursor_row
            if self.policy_model.cursor != event.cursor_row:
                # A chain group header: the model moved on to a chain row,
                # so put the table cursor there too.
                self._render_chrome()
            else:
                self._update_body_only()
        elif self.active_panel == "ai":
            self.ai_discovery_model.set_cursor(event.cursor_row)
        elif self.active_panel == "setup":
            self._set_setup_cursor(event.cursor_row)
            # The detail follows the selected task.
            self._update_body_only()
            if self._setup_cursor() != event.cursor_row:
                with self._programmatic_table_update():
                    event.data_table.move_cursor(row=self._setup_cursor(), animate=False)

    @on(events.DescendantFocus, "#panel-table")
    def _on_panel_table_focused(self, event: events.DescendantFocus) -> None:
        """Keep AI row actions aligned with the table that owns focus."""

        if (
            self.active_panel != "ai"
            or not isinstance(event.widget, DataTable)
            or self.focused is not event.widget
        ):
            return
        self.ai_discovery_model.set_cursor(event.widget.cursor_row)
        self._sync_ai_controls()

    @on(events.DescendantFocus, "#ai-model-table")
    def _on_ai_model_table_focused(self, event: events.DescendantFocus) -> None:
        """Select the model viewport when keyboard focus enters its table."""

        if (
            self.active_panel != "ai"
            or not isinstance(event.widget, DataTable)
            or self.focused is not event.widget
        ):
            return
        self.ai_discovery_model.set_model_cursor(event.widget.cursor_row)
        self._sync_ai_controls()

    @on(DataTable.RowHighlighted, "#ai-model-table")
    def _on_ai_model_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self._restoring_table_cursor or self.active_panel != "ai":
            return
        # ``move_cursor`` posts RowHighlighted after a render as well as after
        # user navigation. A late programmatic event from the unfocused model
        # table must not steal the active viewport from the product table.
        if self.focused is not event.control:
            return
        if event.cursor_row == self.ai_discovery_model.model_cursor:
            if self.ai_discovery_model.active_table != "models":
                self.ai_discovery_model.set_model_cursor(event.cursor_row)
            return
        self.ai_discovery_model.set_model_cursor(event.cursor_row)
        self._sync_ai_controls()

    @on(DataTable.RowSelected, "#panel-table")
    def _on_table_row_selected(self, event: DataTable.RowSelected) -> None:
        repeated_click = self._last_table_click == (self.active_panel, event.cursor_row)
        self._last_table_click = (self.active_panel, event.cursor_row)
        if self.active_panel == "alerts":
            self.alerts_model.set_cursor(event.cursor_row)
            if repeated_click:
                self._apply_alert_action(self.alerts_model.handle_key("enter"))
            else:
                self._update_body_only()
        elif self.active_panel == "registries":
            self.registries_model.set_cursor(event.cursor_row)
            if repeated_click:
                self._apply_registry_action(self.registries_model.handle_key("enter"))
            else:
                self._update_body_only()
        elif self.active_panel in self.catalog_models:
            self.catalog_models[self.active_panel].set_cursor(event.cursor_row)
            if repeated_click:
                action = self.catalog_models[self.active_panel].handle_key("enter")
                self._apply_catalog_action(self.active_panel, action)
            else:
                self._update_body_only()
        elif self.active_panel == "logs":
            self.logs_model.set_cursor(event.cursor_row)
            if self.logs_model.source in {"verdicts", "otel"} or repeated_click:
                self._open_logs_detail()
            else:
                self._update_body_only()
        elif self.active_panel == "audit":
            self.audit_model.set_cursor(event.cursor_row)
            if repeated_click:
                self._apply_audit_action(self.audit_model.handle_key("enter"))
            else:
                self._update_body_only()
        elif self.active_panel == "inventory":
            self.inventory_model.set_cursor(event.cursor_row)
            if repeated_click:
                self._apply_inventory_action(self.inventory_model.handle_key("enter"))
            else:
                self._update_body_only()
        elif self.active_panel == "ai":
            self.ai_discovery_model.set_cursor(event.cursor_row)
            if repeated_click:
                self._apply_ai_discovery_action(self.ai_discovery_model.handle_key("enter"))
            else:
                self._update_body_only()
        elif self.active_panel == "policies":
            self.policy_model.cursor = event.cursor_row
            if repeated_click:
                self._apply_policy_action(self.policy_model.handle_key("enter"))
            else:
                self._update_body_only()
        elif self.active_panel == "setup":
            self._set_setup_cursor(event.cursor_row)
            if repeated_click:
                self._apply_setup_action(self._handle_setup_key("enter"))
            else:
                self._update_body_only()

    @on(DataTable.RowSelected, "#ai-model-table")
    def _on_ai_model_row_selected(self, event: DataTable.RowSelected) -> None:
        if self.active_panel != "ai":
            return
        repeated_click = self._last_table_click == ("ai-model", event.cursor_row)
        self._last_table_click = ("ai-model", event.cursor_row)
        self.ai_discovery_model.set_model_cursor(event.cursor_row)
        if repeated_click:
            self._apply_ai_discovery_action(self.ai_discovery_model.handle_key("enter"))
        else:
            self._update_body_only()

    async def _run_command(
        self,
        binary: str,
        args: tuple[str, ...],
        *,
        display_name: str | None = None,
        stdin_input: str | None = None,
        env_overrides: tuple[tuple[str, str], ...] | Mapping[str, str] | None = None,
    ) -> int | None:
        """Stream a command through the executor and reflect state in the UI.

        Returns the exit code (130 when cancelled), or ``None`` when the
        command never ran (another command was in flight, or the executor
        crashed). ``stdin_input`` (a secret for ``keys set --value-stdin``)
        and ``env_overrides`` go to the child only; neither is logged.

        ``display_name`` is the human-readable label surfaced in the
        command-progress strip (the bordered box above the activity log).
        Without it the user only ever saw ``exit 0 in 1.23s`` and could
        not tell which command had finished — the strip looked like an
        empty colored box. Falling back to ``<binary> <args[0]>`` keeps
        the contract simple for callers that don't have a ParsedCommand.
        """

        label = display_name or _derive_command_label(binary, args)
        # Snapshot side-effect probes BEFORE the executor fires so we
        # can decide after the fact whether this command actually
        # reloaded config, restarted the gateway, or refreshed the
        # doctor cache — mirrors Go TUI's CommandResultMeta plumbing.
        masked_argv = tuple(
            (binary, *mask_argv(tuple(args)))
        )
        if binary == "defenseclaw":
            # A typed --token/--api-key goes to the child's env, as the
            # wizards do (GAP-1888, GAP-2010): argv is visible to local users.
            args, secret_env = wizard_secrets_to_env(args)
            if secret_env:
                env_overrides = (*(tuple(dict(env_overrides).items()) if env_overrides else ()), *secret_env)
        pre_started_at = self._last_gateway_started_at
        pre_doctor_mtime = self._doctor_cache_mtime()
        run_kwargs: dict[str, Any] = {}
        if stdin_input is not None:
            run_kwargs["stdin_input"] = stdin_input
        if env_overrides:
            run_kwargs["env_overrides"] = dict(env_overrides)
        result: int | None = None
        try:
            async for event in self.executor.run(binary, args, **run_kwargs):
                if event.kind == "start":
                    self.command_running = True
                    self.command_label = label
                    self._command_started_at = time.monotonic()
                    self.commands_run += 1
                    # Activity, the drawer and Save output show the redacted
                    # argv, as the confirm dialog does (GAP-1889); Rerun keeps
                    # the real command and hidden inputs in memory.
                    shown = " ".join(masked_argv)
                    self.activity_model.add_entry(
                        shown,
                        masked_argv=masked_argv,
                        rerun_command=event.text,
                        rerun_stdin=stdin_input,
                        rerun_env=tuple(dict(env_overrides).items()) if env_overrides else (),
                    )
                    # The command text routinely contains brackets (e.g.
                    # ``defenseclaw scan skill[0]``). Escape so the
                    # markup-parsed RichLog never crashes.
                    self._write_activity(
                        f"[#FBBF24]running[/] {rich_escape(shown)}"
                    )
                    # The strip is the single source of truth for command
                    # lifecycle. Status text shows the ambient hint so we
                    # don't double up on "running …" in two places.
                    self._strip_running(label)
                    # "Command cancelled." from an earlier preview is not
                    # about this run (GAP-1606).
                    if _is_command_result(self.status_text) or self.status_text == "Uninstall cancelled.":
                        self._set_status(self._status_text())
                    self._refresh_hint()
                elif event.kind == "output":
                    self.activity_model.append_output(event.text, continues=event.continues)
                    # Subprocess stdout/stderr is the highest-volume crash
                    # source: ``Selection [3]:`` / ``[INFO] foo`` / colored
                    # progress bars all break Rich's markup parser. Hand
                    # the line to the safe writer which escapes brackets.
                    self._write_activity_safe(event.text, continues=event.continues)
                    # Surface a live tail so users on Overview can see the
                    # wizard prompt or scanner progress without switching
                    # panels. ``_strip_output`` filters whitespace.
                    self._strip_output(event.text, continues=event.continues)
                elif event.kind == "done":
                    self.command_running = False
                    self.command_label = ""
                    self._command_started_at = 0.0
                    exit_code = event.exit_code or 0
                    result = 130 if event.cancelled and exit_code == 0 else exit_code
                    # Re-probe side-effect signals AFTER the command
                    # finished. We compare to the snapshot taken before
                    # the executor loop, so a "restart" command that
                    # bumped gateway started_at lights up
                    # ``restart_completed=True`` while a no-op rerun
                    # leaves the flag off.
                    post_started_at = self._last_gateway_started_at
                    post_doctor_mtime = self._doctor_cache_mtime()
                    restart_completed = bool(
                        post_started_at
                        and post_started_at != pre_started_at
                        and exit_code == 0
                    )
                    config_reloaded = restart_completed or (
                        exit_code == 0
                        and binary == "defenseclaw"
                        and args
                        and args[0] in {"setup", "guardrail", "settings", "init", "registry"}
                    )
                    doctor_cache_refreshed = bool(
                        post_doctor_mtime
                        and post_doctor_mtime != pre_doctor_mtime
                        and exit_code == 0
                    )
                    next_hint = suggested_next_action(label, exit_code, lines=self._strip_output_lines)
                    self.activity_model.finish_entry(
                        exit_code,
                        # The header said "exit 0 (0:00:00)" for a 13 s run
                        # because the duration was never passed (GAP-1160).
                        timedelta(seconds=float(event.duration or 0.0)),
                        cancelled=event.cancelled,
                        config_reloaded=config_reloaded,
                        restart_completed=restart_completed,
                        doctor_cache_refreshed=doctor_cache_refreshed,
                        suggested_next_action=next_hint,
                    )
                    if event.cancelled:
                        self._write_activity(
                            f"[#FBBF24]cancelled[/] in {event.duration:.2f}s"
                        )
                    else:
                        color = "#34D399" if event.exit_code == 0 else "#F87171"
                        self._write_activity(f"[{color}]exit {event.exit_code}[/] in {event.duration:.2f}s")
                    self._strip_finished(
                        event.exit_code or 0,
                        event.duration or 0.0,
                        cancelled=event.cancelled,
                    )
                    # Every run path says how it ended (the uninstall chooser,
                    # palette reruns and panel info commands did not); a
                    # refresh status set below still wins (GAP-1606).
                    self._report_command_result(label, result)
                    if event.exit_code == 0 and not event.cancelled:
                        await self._handle_successful_command(binary, args)
                    elif binary == "defenseclaw" and args and args[0] in WIZARD_COMMAND_FAMILIES:
                        # A setup-family run failed (non-zero exit). Clear the
                        # "running..." badge so the Setup panel reflects the
                        # actual outcome and the user can retry without first
                        # closing/reopening the wizard.
                        self.setup_model.mark_wizard_complete(args, success=False, cancelled=bool(event.cancelled))
                    self._refresh_models_from_disk()
                    self._render_chrome()
                    self._refresh_hint()
        except CommandAlreadyRunningError as exc:
            # Be explicit about how to resolve the collision. The bare
            # "A command is already running." toast was leaving people
            # stranded in front of an interactive ``defenseclaw setup``
            # picker with no idea how to either answer its prompt or
            # cancel it before launching something else.
            in_flight = self.command_label or "Previous command"
            guidance = (
                f"{in_flight} is still in flight — switch to Activity (press A) to "
                "answer its prompt, or press Ctrl+C to cancel it before starting a "
                "new one."
            )
            # ``exc`` may include user argv (``defenseclaw scan skill[a]``)
            # and ``guidance`` echoes the operator's own command label;
            # both must be escaped before markup parsing.
            self._write_activity(
                f"[#FBBF24]{rich_escape(str(exc))}[/]  "
                f"[#9FB2CC]{rich_escape(guidance)}[/]"
            )
            self._strip_rejected(f"{exc} — {guidance}")
            # The submit code optimistically flagged the wizard row as
            # "running..." before the executor rejected the new run; clear
            # it so the panel doesn't show two spinning wizards forever.
            if binary == "defenseclaw" and args and args[0] in WIZARD_COMMAND_FAMILIES:
                self.setup_model.mark_wizard_complete(args, success=False)
            self._refresh_hint()
        except Exception as exc:  # noqa: BLE001
            # Any unexpected executor failure (process spawn error,
            # asyncio cancellation, etc.) must still release the
            # wizard's running badge so operators can retry instead of
            # being stuck staring at a permanently spinning row.
            self.command_running = False
            self.command_label = ""
            self._command_started_at = 0.0
            # The history entry kept "running" after a crash (GAP-1552).
            entries = self.activity_model.entries
            if entries and not entries[-1].done:
                self.activity_model.finish_entry(1, datetime.now(timezone.utc) - entries[-1].started_at)
            # Exception messages routinely include argv fragments; escape.
            self._write_activity(
                f"[#F87171]command crashed: {rich_escape(str(exc))}[/]"
            )
            # Treat a crash as finished-but-failed: same dismissable strip,
            # same "press A for full output" affordance. The label stays
            # bound to the original command so users see what blew up.
            self._strip_label = label
            self._strip_last_output = str(exc)
            self._strip_finished(exit_code=1, duration=0.0)
            if binary == "defenseclaw" and args and args[0] in WIZARD_COMMAND_FAMILIES:
                self.setup_model.mark_wizard_complete(args, success=False)
            self._refresh_hint()
            return None
        return result

    def _render_chrome(self) -> None:
        # Textual clears ``is_running`` before it starts removing screen
        # widgets. A catalog worker can finish in that shutdown window; no UI
        # update is valid once the app has left its running lifecycle.
        if not self.is_running or getattr(self, "_app_shutting_down", False):
            return
        if not self._applying_panel_snapshot:
            # A direct render represents newer UI/model state than any queued
            # background projection (for example a filter key pressed while an
            # Alerts snapshot was computing). Invalidate that work before it
            # can apply over the interaction.
            self._panel_render_generation += 1
            self._panel_render_pending.pop(self.active_panel, None)
        try:
            tabs = self.query_one("#tabs", Tabs)
        except NoMatches:
            return
        tab_id = f"tab-{self.active_panel}"
        if tabs.active != tab_id and tabs.query(f"#{tab_id}"):
            self._suppressed_tab_activations[tab_id] = (
                self._suppressed_tab_activations.get(tab_id, 0) + 1
            )
            tabs.active = tab_id
        # Refresh unread "(N)" badges on every tab whenever chrome
        # re-renders. Cheap (≤ 14 string updates) and keeps the tab
        # strip honest after refresh loops add new alerts / audit
        # entries while the operator is parked on a different panel.
        self._update_tab_labels()
        self.call_after_refresh(self._mark_overflowing_controls)
        # A catalog-load worker (or the periodic refresh) can reach here
        # after the screen has begun tearing down, at which point #activity
        # and #body are gone and query_one raises NoMatches — surfacing as
        # WorkerFailed and intermittently failing the TUI catalog tests.
        # Bail out quietly; there is nothing left to render.
        try:
            activity = self.query_one("#activity", RichLog)
            body_widget = self.query_one("#body", Static)
        except NoMatches:
            return
        activity.set_class(
            self.active_panel != "activity" or self.activity_model.shows_finished_output, "hidden"
        )
        # On short terminals the 11-row output log left the Activity history
        # (the 1/2 tabs, command list and gateway activity) no rows at all.
        activity.set_class(0 < self.size.height < 30, "compact")
        try:
            self.query_one("#detail-panel", VerticalScroll).set_class(0 < self.size.height < 30, "compact")
        except NoMatches:
            pass
        self._render_overview_scope_indicator()
        # The Overview body can exceed the viewport (metric tiles + notices +
        # SERVICES/CONFIG/ENFORCEMENT/SCANNERS + the CONNECTORS roster), so let
        # its wrapper scroll. DataTable panels keep #body as a short, auto-sized
        # header (the table does its own scrolling), so the class is overview-only.
        overview_active = self.active_panel == "overview" and not self.help_open
        body_scroller: VerticalScroll | None = None
        try:
            body_scroller = self.query_one("#body-scroll", VerticalScroll)
            # The help sheet is taller than 80x24 too, so it scrolls the same way.
            body_scroller.set_class(overview_active or self.help_open, "overview-scroll")
        except Exception:  # noqa: BLE001 - the wrapper is always present; never break a render.
            pass
        if overview_active:
            current_scroll_y = body_scroller.scroll_y if body_scroller is not None else None
            scrolling_now = (
                current_scroll_y is not None
                and self._overview_last_render_scroll_y is not None
                and current_scroll_y != self._overview_last_render_scroll_y
                and self._last_body_signature is not None
            )
            wheel_active = self._overview_scroll_activity_recent() and self._last_body_signature is not None
            # Change detection and rendering consume the same sampled event
            # window. Previously the change check opened one cache scope and
            # the render opened another, so a single passive repaint could
            # query and classify the same hook rows twice on Textual's event
            # loop. Keeping one scope makes each repaint one bounded sample.
            with self._connector_hook_event_render_cache():
                live_data_changed = (
                    False if wheel_active else self._overview_live_data_changed_since_render()
                )
                if (scrolling_now or wheel_active) and not live_data_changed:
                    self._overview_last_render_scroll_y = current_scroll_y
                    self._table_columns = ()
                    self._table_rows = ()
                else:
                    renderable = self._overview_renderable()
                    body_signature = self._overview_body_signature()
                    connector_rows_signature = self._overview_connector_rows_signature()
                    live_data_signature = self._overview_live_data_signature()
                    if (
                        body_signature != self._last_body_signature
                        or connector_rows_signature != self._overview_connector_rows_signature_cache
                        or live_data_signature != self._overview_live_data_signature_cache
                    ):
                        body_widget.update(renderable)
                        self._last_body_signature = body_signature
                        self._overview_connector_rows_signature_cache = connector_rows_signature
                        current_scroll_y = self._restore_overview_scroll(
                            body_scroller, current_scroll_y
                        )
                    self._overview_live_data_signature_cache = live_data_signature
                    self._overview_last_render_scroll_y = current_scroll_y
                    # Overview has no DataTable of its own and skips _body_text()
                    # (the only place these are reset), so clear the panel-table
                    # state here. Otherwise the columns/rows left over from the
                    # previously-viewed Audit/Logs panel survive and
                    # _render_panel_table() paints that stale feed at the bottom
                    # of the overview.
                    self._table_columns = ()
                    self._table_rows = ()
                    self._render_native_widgets()
                    self._overview_render_snapshot = self._capture_current_overview_snapshot(
                        renderable,
                        body_signature,
                        connector_rows_signature,
                        live_data_signature,
                    )
        else:
            text = self._body_text()
            # Skip the layout-triggering ``Static.update`` when the body
            # content is byte-for-byte unchanged. Logs panel bodies
            # were the worst offender — 5000 lines of streaming text
            # being re-encoded into a Rich ``Text`` and pushed into
            # ``#body`` every 2 s tick is what operators saw as the
            # panel flickering and "switching between Activity and
            # Logs". The fingerprint includes ``help_open`` because
            # toggling the help overlay swaps to a different body
            # without changing ``active_panel``.
            body_signature = (self.active_panel, self.help_open, text)
            if body_signature != self._last_body_signature:
                body_widget.update(self._safe_body_renderable(text))
                self._last_body_signature = body_signature
            self._render_native_widgets()
        self._render_panel_controls()
        self._render_panel_table()
        self._render_panel_split()
        self._render_detail_panel()
        # The strip's visibility depends on active_panel (it stays hidden
        # on Activity since the live stream is right there), so any panel
        # switch must re-render it.
        self._render_command_strip()
        self._set_status(self.status_text or self._status_text())
        self._refresh_hint()
        if self.active_panel in {"alerts", "audit", "logs"} and not self.help_open:
            self._panel_content_cache[self.active_panel] = _PanelRenderSnapshot(
                generation=self._panel_render_generation,
                panel=self.active_panel,
                body_text=self.body_text,
                body_renderable=self._safe_body_renderable(self.body_text),
                table_columns=self._table_columns,
                table_rows=self._table_rows,
                detail_text=self.detail_text,
                chip_click_segments=tuple(self._chip_click_segments),
            )

    @staticmethod
    def _safe_body_renderable(content: str) -> Text:
        """Render a panel body string without ever crashing on markup.

        Panels emit a mix of intentional Rich markup (e.g. the help
        cheatsheet's ``[bold #22D3EE]…[/]`` styles) and untrusted
        characters that happen to use square brackets — literal
        keymap labels like ``[Esc]``, tab labels like ``[1] Commands``,
        and streamed subprocess stdout that can contain *anything*
        (think ``Selection [3]:`` from an interactive picker). The
        latter routinely confuses Rich's markup parser, which then
        raises ``MarkupError`` mid-frame and tears down the periodic
        refresh — that's the crash the operator hit after clicking
        a quick-action button on the overview.

        We first try strict markup parsing (so the intentional styles
        in help/overview keep working) and fall back to a plain-text
        rendering with markup disabled when parsing fails. The
        fallback path also escapes the brackets so downstream
        consumers won't try to re-parse them.

        ``MarkupError`` fires during ``from_markup`` itself, but bad
        style names (``[e] export`` -> style ``e``) only blow up later
        when the renderer calls ``Console.get_style`` and surfaces
        ``MissingStyle``. We catch that too — by validating each span's
        style up front against ``Style.parse`` — so a bogus style in
        any panel body falls back to plain text instead of taking down
        the whole TUI several frames later.
        """

        try:
            text = Text.from_markup(content)
        except MarkupError:
            return Text(content, no_wrap=False)
        try:
            for span in text.spans:
                style = span.style
                if isinstance(style, str) and style:
                    Style.parse(style)
        except (MissingStyle, StyleSyntaxError):
            return Text(content, no_wrap=False)
        return text

    def _help_sections(self) -> list[tuple[str, list[tuple[str, str]]]]:
        """Return the (section title, [(key, description), …]) layout
        for the ``?`` help overlay.

        Sections in display order:
          1. Global — always-available shortcuts (panel switching,
             command drawer, help toggle, quit).
          2. Active panel — context-specific hints for the panel the
             operator is currently looking at. Mirrors what would
             otherwise live in a per-panel inline cheat sheet.
          3. While command running — the small set of keys that work
             only while ``executor.is_running`` is true (e.g. cancel,
             yank output, save log). Showing them in a fixed slot
             means operators don't have to remember which keys "wake
             up" during a subprocess.
        """

        global_section: list[tuple[str, str]] = [
            ("1-9 0 A V N R P T", "Switch panel (Tab / Ctrl+P where digits are taken)"),
            ("Tab / Shift+Tab", "Next / previous panel"),
            (": or Ctrl+K", "Open command palette"),
            ("Ctrl+P", "Fuzzy panel jumper"),
            ("?", "Toggle this help (j/k or PgUp/PgDn scroll it)"),
            ("Ctrl+\\", "Pick a colour theme"),
            ("Y / Ctrl+S", "Copy / save the last command's output"),
            ("D", "Run doctor in the background"),
            ("Ctrl+C", "Quit DefenseClaw (cancels the running command first)"),
            ("q", "Close the drawer, overlay or detail; quit when nothing is open"),
        ]

        # ``m`` filters by connector only when more than one is set up; with
        # one, Overview's ``m`` switches the connector and the signal panes
        # say there is nothing to filter (GAP-1986).
        if len(self._active_connector_names()) > 1:
            overview_m = f"Filter by connector (applies to {_CONNECTOR_FILTER_PANELS})"
            signal_m = ("m", "Filter by connector")
        else:
            overview_m = "Switch the active connector (re-runs its setup after a confirm)"
            signal_m = ("m", "Filter by connector (once two or more are set up)")

        # Per-active-panel cheat sheets. Anything we don't have a
        # tailored block for falls through to a "no extra shortcuts"
        # placeholder so the overlay never goes blank on weird panels.
        panel_sheets: dict[str, list[tuple[str, str]]] = {
            "overview": [
                ("j/k or PgUp/PgDn", "Scroll the dashboard"),
                ("s", "Scan all skills"),
                ("d", "Run doctor"),
                ("G", "Start or restart the gateway"),
                ("z", "Enable or run AI Discovery"),
                ("g", "Setup guardrail"),
                ("m", overview_m),
                ("i / l / p", "Jump to Inventory / Logs / Policies"),
                ("b", "Turn desktop notifications on or off"),
                ("u", "Upgrade: checks the latest release first; nothing changes when up to date"),
                ("X", "Uninstall (preview first)"),
            ],
            "alerts": [
                ("j/k or Up/Down", "Navigate alerts"),
                ("Enter", "Toggle detail pane"),
                ("h/l", "Previous / next severity chip (Actionable, All, Critical, High, Medium, Low)"),
                ("/", "Search target / action / details"),
                ("Space", "Mark / unmark the current alert"),
                ("a / X", "Select all filtered / deselect all"),
                ("x", "Acknowledge selected alerts"),
                ("d", "Dismiss marked alerts (or the highlighted one)"),
                ("c / C", "Dismiss filtered / dismiss ALL alerts"),
                ("y", "Copy alert details to clipboard"),
                ("r", "Refresh"),
                ("PgUp / PgDn", "Scroll the open alert detail"),
                ("Esc", "Close detail / clear search / clear severity filter"),
                signal_m,
            ],
            "skills": [
                ("j/k or Up/Down", "Navigate items"),
                ("Enter / Esc", "Open / close the detail pane"),
                ("PgUp / PgDn", "Scroll the open detail"),
                ("/", "Filter (Enter or Esc returns to the list)"),
                ("s / b / a / u", "Scan / block / allow / unblock selected"),
                ("o", "Open the action menu (every action for the row)"),
                ("R", "Show the row's registry entry"),
                ("r", "Refresh"),
            ],
            "mcps": [
                ("j/k or Up/Down", "Navigate items"),
                ("Enter / Esc", "Open / close the detail pane"),
                ("PgUp / PgDn", "Scroll the open detail"),
                ("/", "Filter (Enter or Esc returns to the list)"),
                ("s / b / a / u", "Scan / block / allow / unblock selected"),
                ("n", "Add or update an MCP server"),
                ("o", "Open the action menu (every action for the row)"),
                ("R", "Show the row's registry entry"),
                ("r", "Refresh"),
            ],
            "plugins": [
                ("j/k or Up/Down", "Navigate items"),
                ("Enter / Esc", "Open / close the detail pane"),
                ("PgUp / PgDn", "Scroll the open detail"),
                ("/", "Filter (Enter or Esc returns to the list)"),
                ("s / b / a / u", "Scan / block / allow / unblock selected"),
                ("o", "Open the action menu (every action for the row)"),
                ("r", "Refresh"),
            ],
            "inventory": [
                ("h/l", "Switch sub-tab (Tab moves to the next panel)"),
                ("j/k or Up/Down", "Navigate items and Summary metrics"),
                ("PgUp/PgDn or Home/End", "Jump through Summary metrics or a list; PgUp/PgDn scroll the open detail"),
                ("Enter / Esc", "Open / close the detail pane"),
                ("1 / 2-4", "Skills and Plugins sub-tabs: show all / filter (elsewhere digits switch panel)"),
                ("o", "Toggle a faster scan of skills and plugins only"),
                ("r", "Scan inventory"),
            ],
            "logs": [
                ("h/l", "Switch source (Gateway / Verdicts / OTEL / Watchdog)"),
                ("j/k or Up/Down", "Select a line"),
                ("Enter", "Open the selected line"),
                ("f", "Cycle filter presets (or click a filter chip)"),
                ("e / w", "Errors only / warnings and worse"),
                ("Space", "Pause / resume auto-scroll"),
                ("/", "Search"),
                ("G / g", "Jump to end / start"),
                ("a / t / s", "Verdicts: filter action / event type / severity"),
                ("J", "Verdicts: judge response history"),
                ("b", "Turn desktop notifications on or off"),
                signal_m,
            ],
            "audit": [
                ("j/k or Up/Down", "Navigate entries"),
                ("Enter", "Open detail"),
                ("h/l", "Previous / next filter chip (All, Risk, Blocks, Scans, Credentials)"),
                ("/", "Search with field:value terms"),
                ("t / u", "Same target / same run as the selected event"),
                ("e", "Export to JSON"),
                ("r", "Refresh"),
                signal_m,
            ],
            "activity": [
                ("h / l", "Commands / gateway activity (Mutations)"),
                ("j/k or Up/Down", "Navigate entries"),
                ("Enter", "Expand / collapse output"),
                ("t / Esc", "Terminal view / back to the history"),
                ("!", "Rerun last command"),
            ],
            "ai": [
                ("j/k or Up/Down", "Navigate the selected table"),
                ("t", "Switch product / model table"),
                ("Enter", "Open detail"),
                ("/", "Search vendor / product / component"),
                ("a", "Show all / recommended models"),
                ("s", "Scan now"),
                ("r", "Refresh discovery"),
                ("e", "Export the snapshot to JSON"),
                ("d", "Turn AI Discovery on / off"),
            ],
            "runtime": [
                ("j/k or Up/Down", "Navigate findings"),
                ("Enter / Esc", "Open / close a finding"),
                ("/", "Filter findings (Enter keeps it, Esc clears it)"),
                ("e", "Enable the user-level planes"),
                ("s", "Poll the planes now"),
                ("p", "Expand / collapse the plane list"),
                ("r", "Refresh"),
            ],
            "sandboxes": (
                [
                    ("j/k or Up/Down", "Navigate the selected view"),
                    ("t", "Switch Sandboxes / Activity / Asks"),
                    ("Enter", "Open the highlighted row"),
                    ("u", "Unblock the selected sandbox's blocked destination (this sandbox or always)"),
                    ("a / A / x", "Approve / always approve / reject an ask"),
                    ("c / n", "Connect / new run (the harness gets the terminal)"),
                    ("s / d", "Stop / delete the sandbox (both ask first)"),
                    ("U / R", "Undo the session / review its changes"),
                    ("P", "Pull a copy's work back (show, apply or branch); U then reverts the last apply"),
                    ("w", "Sandboxed on/off for claude and codex (shell wrapper)"),
                    ("e", "On a managed computer: your own sandbox policy (what is required, allowed and blocked for you)"),
                    ("r", "Refresh"),
                ]
                if self._sandbox_supported()
                else [("(no panel-specific shortcuts)", "OpenShell sandboxes run on Linux and macOS only")]
            ),
            "registries": [
                ("h/l", "Sources / entries / approved sub-tab"),
                ("j/k or Up/Down", "Navigate rows"),
                ("Enter / Esc", "Open / close detail"),
                ("PgUp / PgDn", "Scroll the open detail"),
                ("s / S", "Sync the selected source / sync all"),
                ("a / x", "Approve / reject the selected entry"),
                ("e", "Require (or stop requiring) registry approval for the entry's type"),
                ("d", "Remove the selected source"),
                ("r", "Refresh"),
                # The compact column headers had no legend (GAP-2229).
                ("C/W/B/E", "Sources column: clean / warning / blocked / error entries (rejected ones are not counted)"),
                ("A/R", "Entries column: A approved, R rejected, - neither"),
            ],
            "routing": [
                *routing_help_rows(self.routing_model.managed),
            ],
            "vault": [
                *vault_help_rows(),
            ],
            "policies": [
                *((keys, what) for keys, what, _views in policy_keymap_rows(self.policy_model.views())),
                ("A", "Activity panel (a is the alert level on Posture and Policies)"),
                ("p (Overview)", "Opens this panel; Runtime keeps p for its planes"),
            ],
            "setup": setup_keys.help_rows(self._setup_view(), setup_keys.setup_conditions(self.setup_model)),
        }
        active_keys = panel_sheets.get(
            self.active_panel,
            [("(no panel-specific shortcuts)", "")],
        )
        panel_label = next(
            (label for name, _key, label in ALL_PANELS if name == self.active_panel),
            self.active_panel.title(),
        )
        if self.active_panel == "setup":
            panel_label = f"{panel_label} ({_SETUP_VIEW_TITLES[self._setup_view()]})"

        running_section: list[tuple[str, str]] = [
            ("Ctrl+C", "Send SIGINT to the running subprocess"),
            ("A", "Open Activity to watch the output live"),
            ("Y / Ctrl+S", "Copy / save its output (~/.defenseclaw/last-run.log)"),
        ]

        return [
            ("Global", global_section),
            (f"Active panel — {panel_label}", active_keys),
            ("While a command is running", running_section),
        ]

    def _render_help_body(self) -> str:
        """Compose the ``?`` help overlay as Rich-markup text.

        Keep the renderer separate from the data so the section list
        can be unit-tested without spinning up the Textual app shell.
        """

        lines: list[str] = [
            # Single-space title — preserves the legacy
            # ``"DefenseClaw Keybindings"`` substring the
            # app-shell test asserts on, while keeping the
            # bold-cyan styling.
            "[bold #22D3EE]DefenseClaw Keybindings[/]",
            "[#475569]" + ("─" * 48) + "[/]",
            "",
        ]
        # Wrap each description here so its continuation lines start
        # under the description column, not at column 3 (GAP-1912). The
        # body scrolls, so leave room for its 2-column scrollbar.
        desc_width = max(20, self._body_width() - _HELP_DESC_INDENT - 2)
        for title, entries in self._help_sections():
            lines.append(f"[bold #FBBF24]{title}[/]")
            for key, desc in entries:
                # Pad the key column to 22 chars so descriptions
                # line up vertically and the cheat sheet stays
                # scannable at a glance.
                key_text = key.ljust(22)
                if desc:
                    # Never split a path at its hyphen (last-/run.log, GAP-2033).
                    rows = textwrap.wrap(desc, desc_width, break_on_hyphens=False)
                    wrapped = ("\n" + " " * _HELP_DESC_INDENT).join(rows or [desc])
                    lines.append(f"  [#22D3EE]{key_text}[/] {wrapped}")
                else:
                    lines.append(f"  {key_text}")
            lines.append("")
        lines.append(
            "[#94A3B8]Press [bold]?[/bold] again to close · "
            "[bold]Esc[/bold] also closes overlays.[/]"
        )
        return "\n".join(lines)

    def _body_text(self) -> str:
        self._table_columns = ()
        self._table_rows = ()
        # E1: clear last render's chip click-map; panels that draw the chip
        # repopulate it via :meth:`_connector_chip_text`.
        self._chip_click_segments = []
        # Same for a one-line nav switcher (_body_nav_switcher).
        self._nav_switcher_hit = None
        if self.help_open:
            self.body_text = self._render_help_body()
            return self.body_text
        label = next(label for name, _key, label in ALL_PANELS if name == self.active_panel)
        if self.active_panel == "overview":
            service_cards = self.overview_model.service_cards()
            self.body_text = self._overview_body_text(service_cards)
            return self.body_text
        if self.active_panel == "activity":
            self.body_text = self.activity_model.render_text()
            return self.body_text
        if self.active_panel == "alerts":
            self._sync_signal_connector_filters()
            self._table_columns, self._table_rows = self._fit_to_screen(
                self.alerts_model.data_table_columns(), self.alerts_model.data_table_rows()
            )
            empty = self.alerts_model.empty_state()
            suffix = f"\n\n{empty}" if empty else ""
            self.body_text = self._connector_chip_text() + self.alerts_model.summary_text() + suffix
            return self.body_text
        if self.active_panel == "registries":
            self._table_columns = self.registries_model.data_table_columns()
            # The table spans the body (6 columns of borders and padding).
            width = int(getattr(self.size, "width", 0) or 0)
            self._table_rows = self.registries_model.data_table_rows(max(0, width - 6))
            tab = self.registries_model.current_tab.name.title()
            empty = self.registries_model.empty_state()
            suffix = f"\n{rich_escape(empty)}" if empty else ""
            note = self.registries_model.status_note()
            suffix += f"  [dim]·  {rich_escape(note)}[/]" if note else ""
            # Keys are in the hint bar and the ? sheet; the body stays one
            # line so the table is on screen at 80x24.
            self.body_text = f"[bold #22D3EE]Registries[/]  {tab}{suffix}"
            return self.body_text
        if self.active_panel == "inventory":
            self._sync_catalog_connector_filters()
            # The IDE plugins table fits its cells to the terminal width.
            self.inventory_model.set_size(
                int(getattr(self.size, "width", 0) or 0), int(getattr(self.size, "height", 0) or 0)
            )
            # Every sub-tab fits the terminal width with an ellipsis, so a long
            # Source value never makes the table scroll sideways and draw a
            # scrollbar of block glyphs (GAP-2051). The detail card has the value.
            self._table_columns, self._table_rows = self._fit_to_screen(
                self.inventory_model.data_table_columns(), self.inventory_model.data_table_rows()
            )
            empty = self.inventory_model.empty_state()
            suffix = f"\n\n{empty}" if empty else ""
            self.body_text = self._inventory_body_text() + suffix
            return self.body_text
        if self.active_panel == "ai":
            self._table_columns, self._table_rows = self._fit_to_screen(
                self.ai_discovery_model.data_table_columns(),
                self.ai_discovery_model.data_table_rows(compact=0 < self.size.width < 100),
                drop=("Detectors", "Vendor", "Identity", "Version", "Categories"),
            )
            empty = self.ai_discovery_model.empty_state()
            # "active=0" -> "active 0": the header is for people, not a log line.
            header = " · ".join(
                part.replace("model-lookup", "model lookup").replace("=", " ")
                for part in self.ai_discovery_model.header_parts()
            )
            filter_prompt = ""
            if self.ai_discovery_model.filtering:
                filter_prompt = f"\nFilter: / {rich_escape(self.ai_discovery_model.filter_text)}"
            elif self.ai_discovery_model.filter_text:
                filter_prompt = f"\nFilter: {rich_escape(self.ai_discovery_model.filter_text)}"
            # The open row's detail is drawn once, in the detail pane below
            # the tables; it used to be repeated here, which squeezed the
            # product table down to its header. Keys are in the hint bar
            # and the ? sheet.
            suffix = f"\n{rich_escape(empty)}" if empty else ""
            self.body_text = f"[bold #22D3EE]AI Discovery[/]  {rich_escape(header)}{filter_prompt}{suffix}"
            return self.body_text
        if self.active_panel == "runtime":
            self._table_columns = self.runtime_model.data_table_columns()
            self._table_rows = self.runtime_model.data_table_rows()
            self.body_text = self._runtime_body_text()
            return self.body_text
        if self.active_panel == "sandboxes":
            if self._sandbox_supported():
                # Under 100 columns the table leaves out what Enter's detail shows.
                compact = 0 < self.size.width < 100
                self.sandbox_model.set_alert_events(self.alerts_model.audit_events)
                self._table_columns = self.sandbox_model.data_table_columns(compact)
                # The table spans the body (6 columns of borders and padding).
                self._table_rows = self.sandbox_model.data_table_rows(compact, max(0, self.size.width - 6))
            self.body_text = self._sandbox_body_text()
            return self.body_text
        if self.active_panel == "routing":
            compact = self.size.width < 100
            self._table_columns = self.routing_model.data_table_columns(compact)
            self._table_rows = self.routing_model.data_table_rows(compact)
            self.body_text = self._routing_body_text()
            return self.body_text
        if self.active_panel == "vault":
            compact = self.size.width < 100
            self._table_columns = self.vault_model.data_table_columns(compact)
            self._table_rows = self.vault_model.data_table_rows(compact)
            self.body_text = self._vault_body_text()
            return self.body_text
        if self.active_panel == "policies":
            self._table_columns, self._table_rows = self.policy_model.table(self._policy_table_width())
            self.body_text = self._policies_body_text()
            return self.body_text
        if self.active_panel == "setup":
            self._table_columns, self._table_rows = self._setup_table()
            self.body_text = self._setup_body_text()
            return self.body_text
        if self.active_panel in self.catalog_models:
            model = self.catalog_models[self.active_panel]
            self._sync_catalog_connector_filters()
            # The table spans the body less its borders, padding and the
            # vertical scrollbar a long list shows (9 columns, GAP-2624).
            width = int(getattr(self.size, "width", 0) or 0)
            self._table_columns = model.data_table_columns(max(0, width - 9))
            self._table_rows = model.data_table_rows(max(0, width - 9))
            detail = catalog_detail_text(model.selected()) if model.detail_open else ""
            message = model.message or model.empty_state()
            suffix = f"\n\n{rich_escape(message)}" if message and not detail and not model.filtered else ""
            # 8.13: a multi-connector install shows the shared connector
            # filter chip so the operator knows the catalog's current scope
            # and how to change it. Empty for single-connector installs.
            self.body_text = self._connector_chip_text() + model.summary_text(label) + suffix
            return self.body_text
        if self.active_panel == "logs":
            self._sync_signal_connector_filters()
            self._table_columns = self.logs_model.data_table_columns()
            self._table_rows = self.logs_model.data_table_rows()
            self.body_text = self._connector_chip_text() + self._logs_body_text()
            return self.body_text
        if self.active_panel == "audit":
            self._sync_signal_connector_filters()
            self._table_columns, self._table_rows = self._fit_to_screen(
                self.audit_model.data_table_columns(), self.audit_model.data_table_rows()
            )
            self.body_text = self._connector_chip_text() + self._audit_body_text()
            return self.body_text
        self.body_text = (
            f"[bold #22D3EE]{label}[/]\n\n"
            "Panel placeholder. This panel is reserved in the correct Go TUI order "
            "and will be filled by its parity wave.\n"
            "Keyboard routing, command drawer, Activity, theme, and status strip are already shared foundation."
        )
        return self.body_text

    def _status_text(self) -> str:
        """Status line text when no action has reported a result yet."""

        return "Ready."

    def _runtime_body_text(self) -> str:
        """Colored Runtime header: health first, then planes, coverage, findings."""

        model = self.runtime_model
        model.short_screen = 0 < self.size.height < 32
        state = model.health_state()
        title = model.health_title()
        color = {
            "off": TOKENS.text_muted,
            "waiting": TOKENS.accent_blue,
            "degraded": TOKENS.accent_amber,
            "partial": TOKENS.accent_cyan,
            "healthy": TOKENS.accent_green,
        }[state]
        badge_color = {
            "up": TOKENS.accent_green,
            "partial": TOKENS.accent_amber,
            "idle": TOKENS.accent_amber,
            "blind": TOKENS.accent_red,
        }
        snap = model.snapshot
        meta: list[str] = [
            f"[{TOKENS.text_secondary}]{len(model.filtered)}/{len(snap.rows)} findings[/]"
        ]
        if snap.scanned_at:
            meta.append(f"[{TOKENS.text_muted}]polled {rich_escape(snap.scanned_at)}[/]")

        # One header line and one sentence of health, then only what adds
        # information: at 80x24 the old layout (blank spacer rows, a COVERAGE
        # block of zeros, a "Keys:" line and "Click Enable Runtime" four
        # times) pushed the findings table and the buttons off the screen.
        lines = [
            f"[bold {TOKENS.accent_cyan}]Runtime[/]  "
            f"[bold {color}]● {title}[/]  "
            + "  ".join(meta),
            f"[{TOKENS.text_secondary}]{rich_escape(model.health_explanation(short=model.short_screen))}[/]",
        ]
        if not snap.planes:
            if snap.enabled:
                lines.append(f"[{TOKENS.text_muted}]Planes: the gateway has not reported any yet.[/]")
        elif model.planes_shown_expanded():
            # Short terminals start on the one-line plane strip (p expands
            # it) so the findings table stays on screen.
            lines.append(f"[bold {TOKENS.text_primary}]PLANES[/]")
            for plane in snap.planes:
                badge = plane.badge.upper()
                hue = badge_color.get(plane.badge, TOKENS.text_muted)
                if plane.running:
                    detail = f"watching via {plane.mechanism or 'unknown mechanism'}"
                    if plane.reason:
                        detail += f"; {plane.reason}"
                else:
                    detail = plane.reason or "no reason reported"
                lines.append(
                    f"  [bold {hue}]● {badge:<5}[/]  [bold]{rich_escape(plane.name)}[/]  "
                    f"[{TOKENS.text_secondary}]{rich_escape(detail)}[/]"
                )
                fix = model.plane_fix(plane)
                if fix:
                    lines.append(f"           [{TOKENS.accent_cyan}]→ {rich_escape(fix)}[/]")
        else:
            strip = "  ·  ".join(rich_escape(compact) for compact in model.plane_strip())
            lines.append(f"[{TOKENS.text_secondary}]Planes: {strip}[/]")

        if not snap.enabled:
            lines.append(
                f"[{TOKENS.text_muted}]Or run:[/] defenseclaw agent discovery runtime enable --no-enable-host-plane"
            )
        else:
            skipped = f" ({snap.processes_skipped} partial)" if snap.processes_skipped else ""
            unattrib = f" ({snap.connections_unattributed} unattributed)" if snap.connections_unattributed else ""
            coverage = (
                f"Watching [{TOKENS.accent_cyan}]{snap.processes_observed}[/] processes{skipped} · "
                f"[{TOKENS.accent_cyan}]{snap.connections_observed}[/] connections{unattrib}"
            )
            if snap.scanned_at:
                # The findings context already says how much was watched.
                coverage = f"[{TOKENS.text_secondary}]{rich_escape(model.findings_context())}[/]"
            if snap.host_plane_observations or snap.host_plane_gated:
                coverage += (
                    f" · [{TOKENS.accent_cyan}]{snap.host_plane_observations}[/] kernel events from AI agents"
                    f" [{TOKENS.text_muted}]({snap.host_plane_gated} from other processes ignored)[/]"
                )
            lines.append(coverage)
            next_action = model.next_action()
            if next_action:
                lines.append(f"[{TOKENS.accent_cyan}]→ {rich_escape(next_action)}[/]")

        if model.filtering:
            lines.append(f"Filter: / {rich_escape(model.filter_text)}")
        elif model.filter_text:
            lines.append(f"Filter: {rich_escape(model.filter_text)}")
        if model.filter_text and not model.filtered:
            lines.append(f"[{TOKENS.text_muted}]No findings match the filter. Esc clears it.[/]")

        if model.detail_open:
            detail = model.detail_text()
            if detail:
                lines.extend(["", rich_escape(detail)])
        return "\n".join(lines)

    def _render_native_widgets(self) -> None:
        self._render_overview_metrics()
        self._render_ai_model_table()

    def _render_ai_model_table(self) -> None:
        """Render the compact provenance table above the normal product rows."""

        try:
            table = self.query_one("#ai-model-table", DataTable)
            model_label = self.query_one("#ai-model-table-label", Static)
            product_label = self.query_one("#ai-product-table-label", Static)
        except NoMatches:
            return

        ai_visible = self.active_panel == "ai" and not self.help_open
        # The models table fits the body like the products table, so Format and the other right-hand columns are not clipped at 80
        # columns (GAP-0908); Format is the first to go, Enter's detail shows it.
        columns, rows = self._fit_to_screen(
            self.ai_discovery_model.model_table_columns(),
            self.ai_discovery_model.model_table_rows(),
            drop=("Format", "Status", "Owner"),
        )
        # At 80x24 an open product detail left the products table no rows
        # under the models table (GAP-1380); the models table steps aside
        # until the detail closes.
        product_detail_short = (
            0 < self.size.height < 30
            and self.ai_discovery_model.detail_open
            and self.ai_discovery_model.active_table == "agents"
        )
        model_visible = ai_visible and bool(rows) and not product_detail_short
        model_label_visible = (
            ai_visible and bool(self.ai_discovery_model.model_rows) and not product_detail_short
        )
        # The same at 80x24 for a local-model detail: the products table
        # left the detail only its top border (GAP-2321), so it steps aside.
        model_detail_short = (
            ai_visible
            and 0 < self.size.height < 30
            and self.ai_discovery_model.detail_open
            and self.ai_discovery_model.active_table == "models"
            and bool(rows)
        )
        try:
            self.query_one("#panel-table", DataTable).set_class(model_detail_short, "ai-step-aside")
        except NoMatches:
            pass
        product_label.set_class(not ai_visible or model_detail_short, "hidden")
        model_label.set_class(not model_label_visible, "hidden")
        if model_label_visible:
            scope_label = self.ai_discovery_model.model_scope_label()
            if scope_label != self._last_ai_model_scope_label:
                model_label.update(scope_label)
                self._last_ai_model_scope_label = scope_label
        table.set_class(not model_visible, "hidden")

        if not model_visible:
            if self.focused is table:
                self.set_focus(None)
            if self._last_ai_model_table_signature is not None:
                with self._programmatic_table_update():
                    table.clear(columns=True)
            self._last_ai_model_table_signature = None
            if not model_label_visible:
                self._last_ai_model_scope_label = None
            return

        cursor_row = max(0, min(self.ai_discovery_model.model_cursor, len(rows) - 1))
        signature = (columns, rows, cursor_row)
        if signature == self._last_ai_model_table_signature:
            return

        with self._programmatic_table_update():
            table.clear(columns=True)
            table.add_columns(*columns)
            for index, row in enumerate(rows):
                cells = (
                    _styled_cell(column, value)
                    for column, value in zip(columns, row, strict=True)
                )
                table.add_row(*cells, key=f"ai-model-row-{index}")
            table.move_cursor(row=cursor_row, column=0, animate=False)
            if not self.ai_discovery_model.filtered and self.focused is None:
                table.focus()
        self._last_ai_model_table_signature = signature

    def _render_overview_metrics(self) -> None:
        """Refresh only the native Overview metric tiles."""

        try:
            metrics = self.query_one("#overview-metrics", OverviewMetrics)
        except NoMatches:
            return
        overview_visible = self.active_panel == "overview" and not self.help_open
        metrics.set_class(not overview_visible, "hidden")
        self._sync_overview_metrics_compact(metrics)
        if overview_visible:
            if self._connector_hook_event_cache_enabled:
                metric_data = self._overview_metric_data()
            else:
                with self._connector_hook_event_render_cache():
                    metric_data = self._overview_metric_data()
            metrics.refresh_metrics(metric_data)

    def _render_overview_scope_indicator(self) -> None:
        try:
            scope = self.query_one("#overview-scope", Static)
        except NoMatches:
            return
        overview_visible = self.active_panel == "overview" and not self.help_open
        text = self._overview_connector_scope_text().strip() if overview_visible else ""
        scope.set_class(not bool(text), "hidden")
        if text:
            scope.update(self._safe_body_renderable(text))

    def _render_panel_control_visibility(self) -> None:
        overview = self.query_one("#overview-controls", Horizontal)
        alerts = self.query_one("#alerts-controls", Vertical)
        audit = self.query_one("#audit-controls", Horizontal)
        inventory = self.query_one("#inventory-controls", Horizontal)
        inventory_filters = self.query_one("#inventory-filter-controls", Horizontal)
        logs = self.query_one("#logs-controls", Horizontal)
        logs_filters = self.query_one("#logs-filter-controls", Horizontal)
        registries = self.query_one("#registries-controls", Horizontal)
        setup = self.query_one("#setup-controls", Horizontal)
        setup_wizard = self.query_one("#setup-wizard-controls", Horizontal)
        activity = self.query_one("#activity-controls", Horizontal)
        ai = self.query_one("#ai-controls", Horizontal)
        runtime = self.query_one("#runtime-controls", Horizontal)
        sandboxes = self.query_one("#sandboxes-controls", Horizontal)
        policies = self.query_one("#policies-controls", Horizontal)
        # Catalog control bars — Skills/MCPs/Plugins/Tools are independent
        # ``Horizontal`` containers (rather than one shared bar keyed on
        # active_panel) so each panel can advertise the action keys it
        # actually exposes — MCPs has "Add server", Tools omits Scan,
        # etc. Visibility flips identically; per-button availability is
        # handled in ``_sync_catalog_controls``.
        skills = self.query_one("#skills-controls", Horizontal)
        mcps = self.query_one("#mcps-controls", Horizontal)
        plugins = self.query_one("#plugins-controls", Horizontal)
        tools = self.query_one("#tools-controls", Horizontal)
        self._set_widget_hidden(overview, self.active_panel != "overview" or self.help_open)
        self._set_widget_hidden(alerts, self.active_panel != "alerts" or self.help_open)
        self._set_widget_hidden(audit, self.active_panel != "audit" or self.help_open)
        self._set_widget_hidden(inventory, self.active_panel != "inventory" or self.help_open)
        self._set_widget_hidden(
            inventory_filters,
            self.active_panel != "inventory"
            or self.help_open
            or self.inventory_model.active_sub not in {"skills", "plugins"}
            or self._inventory_detail_short(),
        )
        self._set_widget_hidden(logs, self.active_panel != "logs" or self.help_open)
        self._set_widget_hidden(logs_filters, self.active_panel != "logs" or self.help_open)
        self._set_widget_hidden(registries, self.active_panel != "registries" or self.help_open)
        # Each Setup bar shows only when the current Setup view uses one of
        # its buttons (first-run and the goal menu use none).
        setup_buttons = (
            self._setup_visible_buttons() if self.active_panel == "setup" and not self.help_open else frozenset()
        )
        self._set_widget_hidden(setup, not setup_buttons.intersection(setup_keys.SETUP_BUTTON_IDS))
        self._set_widget_hidden(setup_wizard, not setup_buttons.intersection(setup_keys.SETUP_WIZARD_BUTTON_IDS))
        self._set_widget_hidden(activity, self.active_panel != "activity" or self.help_open)
        self._set_widget_hidden(ai, self.active_panel != "ai" or self.help_open)
        self._set_widget_hidden(runtime, self.active_panel != "runtime" or self.help_open)
        # Under 100 columns the KEYS line carries the Sandboxes keys and the
        # rows get the bar's rows.
        self._set_widget_hidden(
            sandboxes,
            self.active_panel != "sandboxes"
            or self.help_open
            or self._sandbox_button_bar_collapsed()
            or not self._sandbox_supported(),
        )
        self._set_widget_hidden(policies, self.active_panel != "policies" or self.help_open)
        self._set_widget_hidden(skills, self.active_panel != "skills" or self.help_open)
        self._set_widget_hidden(mcps, self.active_panel != "mcps" or self.help_open)
        # Keep the plugins bar panel-scoped. When a connector cannot
        # load plugins, the body renders an explanatory notice and the
        # buttons naturally disable because no row is selected.
        self._set_widget_hidden(plugins, self.active_panel != "plugins" or self.help_open)
        self._set_widget_hidden(tools, self.active_panel != "tools" or self.help_open)

    def _render_panel_controls(self) -> None:
        self._render_panel_control_visibility()
        # Stdin pipe is panel-scoped to Activity but command-state-scoped
        # to "executor is busy" — handle it after the per-panel sync so
        # the visibility check sees the freshest state.
        self._sync_activity_stdin()
        if self.active_panel == "overview" and not self.help_open:
            self._sync_overview_controls()
        if self.active_panel == "alerts" and not self.help_open:
            self._sync_alert_controls()
        if self.active_panel == "audit" and not self.help_open:
            self._sync_audit_controls()
        if self.active_panel == "inventory" and not self.help_open:
            self._sync_inventory_controls()
        if self.active_panel == "logs" and not self.help_open:
            self._sync_logs_controls()
        if self.active_panel == "registries" and not self.help_open:
            self._sync_registries_controls()
        if self.active_panel == "setup" and not self.help_open:
            self._sync_setup_controls()
            if self.setup_model.form_active:
                self._sync_setup_wizard_controls()
        if self.active_panel == "activity" and not self.help_open:
            self._sync_activity_controls()
        if self.active_panel == "ai" and not self.help_open:
            self._sync_ai_controls()
        if self.active_panel == "runtime" and not self.help_open:
            self._sync_runtime_controls()
        if self.active_panel == "sandboxes" and not self.help_open:
            self._sync_sandbox_controls()
        if self.active_panel == "policies" and not self.help_open:
            self._sync_policy_controls()
        if self.active_panel in self.catalog_models and not self.help_open:
            self._sync_catalog_controls(self.active_panel)

    def _sync_overview_controls(self) -> None:
        """Light up the click-first quick actions for the Overview panel.

        Each button is shown only when it would actually do something
        useful right now (e.g. "Enable AI Discovery" appears only when
        discovery is disabled or offline). Buttons that wouldn't make
        sense for the current state are hidden so the bar doesn't read
        like a static palette dump.
        """

        gateway_state = self.overview_model.gateway_availability().state.strip().lower()
        gateway_offline = gateway_state in {"down", "stopped", "offline"}
        gateway_running = gateway_state in {"running", "ok", "healthy", "up"}

        ai_box = self.overview_model.ai_discovery_box()
        ai_status = (ai_box.status or "").lower()
        ai_can_enable = ai_status in {"disabled", "offline"}
        ai_can_scan = ai_status in {"empty", "ready"}

        doctor = getattr(self.overview_model, "doctor", None)
        doctor_failed = bool(doctor and getattr(doctor, "failed", 0))

        connector_present = bool(self.overview_model.active_connector_name())

        keys = self.overview_model.keys_status()
        keys_missing = bool(getattr(keys, "missing", None))

        self._set_button_visible("#overview-start-gateway", gateway_offline)
        self._set_button_visible("#overview-restart-gateway", gateway_running)
        self._set_button_visible("#overview-run-doctor", True)
        self._set_button_active("#overview-run-doctor", doctor_failed)
        self._set_button_visible("#overview-enable-ai-discovery", ai_can_enable)
        self._set_button_visible("#overview-scan-ai-discovery", ai_can_scan)
        self._set_button_visible("#overview-setup-connector", not connector_present)
        self._set_button_visible("#overview-keys-fill", keys_missing)

    def _set_button_visible(self, selector: str, visible: bool) -> None:
        try:
            button = self.query_one(selector, Button)
        except Exception:  # noqa: BLE001 - button missing during teardown
            return
        button.set_class(not visible, "hidden")
        # Disable hidden buttons too so they can't steal keyboard focus.
        button.disabled = not visible

    def _sync_alert_controls(self) -> None:
        active = self.alerts_model.active_scope_key()
        for key in ("actionable", "all", "critical", "high", "medium", "low"):
            self._set_button_active(f"#alerts-filter-{key}", active == key)
        selected = len(self.alerts_model.selected_ids)
        filtered = len(self.alerts_model.filtered_ids())
        self.query_one("#alerts-ack-selected", Button).disabled = selected == 0
        self.query_one("#alerts-dismiss-filtered", Button).disabled = filtered == 0
        self.query_one("#alerts-dismiss-all", Button).disabled = not self.alerts_model.filtered

    def _sync_audit_controls(self) -> None:
        active = self.audit_model.common_filter or "all"
        for key in ("all", "risk", "blocks", "scans", "credentials"):
            self._set_button_active(f"#audit-filter-{key}", active == key)
        self._set_button_active("#audit-filter-target", bool(self.audit_model.correlation_target))
        self._set_button_active("#audit-filter-run", bool(self.audit_model.correlation_run_id))
        selected = self.audit_model.selected()
        self.query_one("#audit-filter-target", Button).disabled = selected is None or not bool(selected.target)
        self.query_one("#audit-filter-run", Button).disabled = selected is None or not bool(selected.run_id)
        self.query_one("#audit-export", Button).disabled = not bool(self.audit_model.filtered)

    def _sync_inventory_controls(self) -> None:
        for tab in self.inventory_model.subtab_info():
            self._set_button_active(f"#inventory-tab-{tab.subtab}", tab.active)
        # At 80 columns the bar scrolls sideways and IDE plugins, All scope,
        # Fast and Refresh sat behind "… more" (GAP-0020). Bring the active
        # sub-tab into view when it changes; a manual scroll stays put.
        if self._inventory_bar_subtab != self.inventory_model.active_sub:
            self._inventory_bar_subtab = self.inventory_model.active_sub
            self.call_after_refresh(self._scroll_inventory_bar_to_active)
        self._set_button_active("#inventory-scope-all", not bool(self.inventory_model.category_scope))
        self._set_button_active("#inventory-scope-fast", self.inventory_model.is_fast_scan())
        active_filter = self.inventory_model.filter or "all"
        for key in ("all", "eligible", "warning", "blocked", "loaded", "disabled"):
            self._set_button_active(f"#inventory-filter-{key}", active_filter == key)
        skills_mode = self.inventory_model.active_sub == "skills"
        plugins_mode = self.inventory_model.active_sub == "plugins"
        self.query_one("#inventory-filter-eligible", Button).disabled = not skills_mode
        self.query_one("#inventory-filter-warning", Button).disabled = not skills_mode
        self.query_one("#inventory-filter-loaded", Button).disabled = not plugins_mode
        self.query_one("#inventory-filter-disabled", Button).disabled = not plugins_mode

    def _sync_logs_controls(self) -> None:
        for source in LOG_SOURCES:
            self._set_button_active(f"#logs-source-{source}", self.logs_model.source == source)
        self._set_button_active("#logs-toggle-pause", self.logs_model.paused)
        self.query_one("#logs-judge-history", Button).disabled = self.logs_model.source != "verdicts"
        for index, preset in enumerate(FILTER_PRESETS):
            self._set_button_active(f"#logs-filter-{index}", self.logs_model.filter_mode == preset)

    def _sync_registries_controls(self) -> None:
        active = self.registries_model.current_tab.name.lower()
        for key in ("sources", "entries", "approved"):
            self._set_button_active(f"#registries-tab-{key}", active == key)
        selected_source = self.registries_model.selected_source()
        selected_entry = self.registries_model.selected_entry()
        entry_tab = active in {"entries", "approved"}
        self.query_one("#registries-sync-source", Button).disabled = not bool(selected_source or selected_entry)
        self.query_one("#registries-approve", Button).disabled = not entry_tab or selected_entry is None
        self.query_one("#registries-reject", Button).disabled = not entry_tab or selected_entry is None
        self.query_one("#registries-remove-source", Button).disabled = active != "sources" or selected_source is None

    def _setup_view(self) -> setup_keys.SetupView:
        return setup_keys.setup_view(self.setup_model, first_run=self.first_run_model.active)

    def _setup_visible_buttons(self) -> frozenset[str]:
        """Setup buttons the current Setup view uses (from its keymap)."""

        view = self._setup_view()
        visible = setup_keys.visible_buttons(view, setup_keys.setup_conditions(self.setup_model))
        if self._setup_nav_shown():
            # The nav list's "‹ Setup tasks" does what Wizards does.
            visible = visible - {"setup-mode-wizards"}
        return visible

    def _sync_setup_controls(self) -> None:
        # Each Setup view shows only the buttons its keymap names; buttons
        # that don't apply are hidden, not greyed out.
        visible = self._setup_visible_buttons()
        for button_id in (*setup_keys.SETUP_BUTTON_IDS, *setup_keys.SETUP_WIZARD_BUTTON_IDS):
            self._set_button_visible(f"#{button_id}", button_id in visible)

    def _sync_setup_wizard_controls(self) -> None:
        """Light up the wizard form action bar to match the live form state.

        Run is disabled when there are still required fields to fill
        in — the same gate ``submit_wizard_form()`` enforces — so the
        button can't pretend to work when it would only surface an
        error. Toggle reveal is enabled iff the focused field's kind
        is ``password``, matching Ctrl+T's no-op behaviour elsewhere.
        Clear is enabled only on free-text-ish kinds the keystroke
        handler accepts text into. Prev/Next are always enabled while
        the form is open (Tab/Shift+Tab parity).
        """

        model = self.setup_model
        missing = model.missing_required_fields()
        try:
            run_button = self.query_one("#setup-wizard-run", Button)
        except NoMatches:
            return
        run_button.disabled = bool(missing)
        run_button.tooltip = (
            f"Missing required field(s): {', '.join(missing)}"
            if missing
            else "Submit the wizard (Ctrl+R)"
        )
        self.query_one("#setup-wizard-cancel", Button).disabled = False
        has_navigable = any(field.kind != "section" for field in model.form_fields)
        self.query_one("#setup-wizard-prev", Button).disabled = not has_navigable
        self.query_one("#setup-wizard-next", Button).disabled = not has_navigable
        # Field kinds: see ``WizardFieldKind`` in panels/setup.py —
        # only "password" surfaces secret-reveal semantics, and only
        # the typed-input kinds accept Ctrl+U as a meaningful clear.
        focused = model.focused_row_metadata()
        focused_kind = getattr(focused, "kind", "") if focused is not None else ""
        self.query_one("#setup-wizard-reveal", Button).disabled = focused_kind != "password"
        clearable_kinds = {"string", "password", "int"}
        self.query_one("#setup-wizard-clear", Button).disabled = focused_kind not in clearable_kinds

    def _sync_activity_controls(self) -> None:
        """Toggle Activity action-bar buttons to match the live state.

        Cancel only appears while a command is running so the bar
        doesn't read like a fake offer when there's nothing to cancel.
        Save/Rerun are disabled (greyed) instead of hidden when there's
        no history yet — they're permanent fixtures and disappearing
        them on every fresh launch would feel jittery.
        """

        running = bool(self.command_running or self.executor.is_running)
        self._set_button_visible("#activity-cancel", running)
        has_history = bool(self.activity_model.entries)
        self.query_one("#activity-clear", Button).disabled = not has_history
        self.query_one("#activity-save", Button).disabled = not has_history
        rerun_disabled = (not self.activity_model.last_command) or running
        self.query_one("#activity-rerun", Button).disabled = rerun_disabled

    def _sync_activity_stdin(self) -> None:
        """Show the send-to-stdin Input only while a command is running.

        The pipe forwards bytes through ``executor.write_stdin`` so the
        operator can answer interactive prompts (e.g. ``Selection [3]:``)
        with a click rather than trying to type individual keystrokes
        through ``_forward_activity_stdin``. We only show it on Activity
        — operators monitoring Logs or Audit don't need an input field
        hanging around.
        """

        try:
            stdin = self.query_one("#activity-stdin", Input)
        except NoMatches:
            return
        running = bool(self.command_running or self.executor.is_running)
        want_open = running and self.active_panel == "activity" and not self.help_open
        is_open = stdin.has_class("open")
        if want_open and not is_open:
            stdin.add_class("open")
            stdin.display = True
        elif not want_open and is_open:
            stdin.remove_class("open")
            stdin.display = False
            stdin.value = ""

    def _sync_ai_controls(self) -> None:
        """Toggle AI Discovery action-bar buttons to match the snapshot.

        Enable/Disable are mutually exclusive — we hide the one that
        doesn't apply so the bar reads as "what can I do right now?"
        instead of "here's every button, half of them are a no-op".
        Open agent details / Export are disabled (greyed) when there's
        no row highlighted / no snapshot loaded — they're permanent
        fixtures so disappearing them on every load would feel jittery.
        """

        snapshot = self.ai_discovery_model.snapshot
        enabled = bool(snapshot and snapshot.enabled)
        # When the snapshot is missing entirely (offline / never loaded)
        # we don't know whether discovery is on, so default to offering
        # Enable; the existing CLI flag is idempotent so this is safe.
        snapshot_known = snapshot is not None
        self._set_button_visible("#ai-enable", (not enabled) or (not snapshot_known))
        # On in config but the gateway predates it: the same command restarts
        # the gateway, so say that, as the hint and the d key do (GAP-2320).
        enable_button = self.query_one("#ai-enable", Button)
        if getattr(snapshot, "restart_pending", False):
            enable_button.label = "Apply (restart gateway)"
            enable_button.tooltip = (
                "Restart the gateway so AI discovery starts: "
                "`defenseclaw agent discovery enable --yes` (d)"
            )
        else:
            enable_button.label = "Enable AI Discovery"
            enable_button.tooltip = "Run `defenseclaw agent discovery enable --yes` (d)"
        self._set_button_visible("#ai-disable", enabled)
        # Scan only makes sense when discovery is on — discover requires
        # the daemon to be running, otherwise the CLI errors out.
        self._set_button_visible("#ai-scan", enabled)
        self.query_one("#ai-refresh", Button).disabled = False
        model_scope = self.query_one("#ai-model-scope", Button)
        model_scope.disabled = not bool(self.ai_discovery_model.model_rows)
        if self.ai_discovery_model.show_all_models:
            model_scope.label = "Recommended models"
            model_scope.tooltip = "Return to recommended local models (a)"
        else:
            model_scope.label = "Show all models"
            model_scope.tooltip = (
                "Show every model, including embedded, unknown, and low-confidence artifacts (a)"
            )
        # Open agent details requires a highlighted row.
        self.query_one("#ai-open-detail", Button).disabled = self.ai_discovery_model.selected() is None
        # Export needs an actual snapshot.
        self.query_one("#ai-export", Button).disabled = snapshot is None

    def _sync_runtime_controls(self) -> None:
        """Show Enable Runtime only when planes are off or not selected."""

        try:
            refresh = self.query_one("#runtime-refresh", Button)
            detail = self.query_one("#runtime-open-detail", Button)
        except NoMatches:
            return
        model = self.runtime_model
        enabled = bool(model.snapshot.enabled)
        self._set_button_visible("#runtime-enable", model.needs_enable())
        self._set_button_visible("#runtime-scan", enabled)
        self._set_button_visible("#runtime-permissions", model.health_state() in ("degraded", "partial"))
        refresh.disabled = False
        detail.disabled = model.selected() is None

    # Per-catalog-panel button-id → key map. Each catalog panel routes
    # its action bar through ``handle_key`` so the click flow is
    # byte-for-byte equivalent to the keystroke flow (preview gating,
    # already-running guards, action-menu opening, etc. all share the
    # same code path). Buttons that don't have a key equivalent
    # (e.g. ``Detail`` opens a row instead of toggling the model's
    # filter prompt) are routed through ``_apply_catalog_action`` as
    # if they were the corresponding key. ``filter-clear`` is special-
    # cased because it has no key shortcut — it directly calls
    # ``CatalogListModel.clear_filter()``.
    _CATALOG_BUTTON_KEYS: dict[str, dict[str, str]] = {
        "skills": {
            "refresh": "r",
            "detail": "enter",
            "menu": "o",
            "scan": "s",
            "block": "b",
            "allow": "a",
            "reveal": "R",
        },
        "mcps": {
            "refresh": "r",
            "detail": "enter",
            "menu": "o",
            "scan": "s",
            "block": "b",
            "allow": "a",
            "add": "n",
            "reveal": "R",
        },
        "plugins": {
            "refresh": "r",
            "detail": "enter",
            "menu": "o",
            "scan": "s",
        },
        "tools": {
            "refresh": "r",
            "detail": "enter",
            "menu": "o",
        },
    }

    def _handle_catalog_control(self, panel: str, button_id: str) -> None:
        """Translate a catalog control-bar click into a model key dispatch.

        Mirrors how ``_handle_logs_control`` works for the Logs panel —
        the bar is just a click-first façade over the same
        ``handle_key`` surface the keyboard uses, so any action a user
        runs from the bar also lands in Activity, also obeys the
        preview gate, and also rolls into Audit identically.
        """

        keys = self._CATALOG_BUTTON_KEYS.get(panel, {})
        prefix = f"{panel}-"
        suffix = button_id.removeprefix(prefix)
        # "filter-clear" has no key shortcut on the catalog model — wipe
        # the filter text directly so the body and table both repaint.
        if suffix == "filter-clear":
            self._clear_catalog_filter(panel)
            return
        key = keys.get(suffix)
        if key is None:
            return
        model = self.catalog_models.get(panel)
        if model is None:
            return
        self._sync_catalog_cursor_from_table(panel)
        action = model.handle_key(key)
        self._apply_catalog_action(panel, action)

    def _sync_catalog_cursor_from_table(self, panel: str) -> None:
        """Use the visible table cursor as source of truth before row actions."""

        if panel != self.active_panel:
            return
        model = self.catalog_models.get(panel)
        if model is None or not self._table_rows:
            return
        try:
            table = self.query_one("#panel-table", DataTable)
        except NoMatches:
            return
        if table.has_class("hidden"):
            return
        cursor_row = getattr(table, "cursor_row", -1)
        if 0 <= cursor_row < model.filtered_count():
            model.set_cursor(cursor_row)

    def _sync_catalog_controls(self, panel: str) -> None:
        """Toggle catalog control-bar buttons to match panel state.

        Buttons that require a highlighted row (``Detail``, ``Scan``,
        ``Block``, ``Allow``, ``Reveal``) are greyed when the table is
        empty so a click can't fall into a silent ``(no skill selected)``
        no-op. The filter ``Clear`` button is greyed when no filter is
        active so the bar honestly advertises "nothing to clear".
        """

        model = self.catalog_models.get(panel)
        if model is None:
            return
        has_row = model.selected() is not None
        has_filter = bool(model.filter_text)
        # Common controls present on every catalog bar.
        row_only_suffixes = ("detail", "menu", "scan", "block", "allow", "reveal")
        for suffix in row_only_suffixes:
            try:
                button = self.query_one(f"#{panel}-{suffix}", Button)
            except NoMatches:
                continue
            button.disabled = not has_row
        # Filter-clear depends on whether a filter is set, not on row
        # selection.
        try:
            self.query_one(f"#{panel}-filter-clear", Button).disabled = not has_filter
        except NoMatches:
            pass
        # Keep the Input widget's value in sync with the model so an
        # external mutation (e.g. ``/`` keyboard flow or a filter
        # cleared programatically) shows up in the box.
        try:
            filter_input = self.query_one(f"#{panel}-filter", Input)
        except NoMatches:
            return
        if filter_input.value != model.filter_text:
            if filter_input.has_focus:
                # Initial catalog auto-loads can complete a repaint between
                # Input.value changing and Textual delivering Input.Changed.
                # Preserve fresh text only while this exact widget owns input
                # focus. A failed/slow loader can otherwise repaint after the
                # operator clicked Clear and resurrect a stale value from an
                # unfocused or replaced Input. Input.Changed remains the
                # canonical model update once Textual delivers it. Loaded
                # catalogs repaint too (a block-triggered reload, the 2 s
                # timer): writing the model's older text back dropped fast-
                # typed characters ("ws1-notes" became "ws", GAP-1379).
                model.set_filter(filter_input.value)
            else:
                filter_input.value = model.filter_text

    def _on_catalog_filter_input_changed(self, panel: str, value: str) -> None:
        """Live-filter the catalog model as the user types in the Input.

        We treat the Input as the canonical source of truth while it's
        focused; the model's ``set_filter`` re-applies the filter and
        re-clamps the cursor, which makes the body text + table reflect
        the typed query without the operator pressing Enter.
        """

        model = self.catalog_models.get(panel)
        if model is None:
            return
        model.set_filter(value)
        self._render_chrome()

    def _scroll_inventory_bar_to_active(self) -> None:
        try:
            bar = self.query_one("#inventory-controls", Horizontal)
            button = self.query_one(f"#inventory-tab-{self.inventory_model.active_sub}", Button)
        except NoMatches:
            return
        # Leave a fully visible tab alone; otherwise put it at the left edge,
        # which at the end of the bar shows the last buttons whole.
        region = button.virtual_region
        left = bar.scroll_x
        if not (left <= region.x and region.right <= left + bar.scrollable_content_region.width):
            bar.scroll_to(x=region.x, animate=False)
        self.call_after_refresh(self._mark_overflowing_controls)

    def _set_button_active(self, selector: str, active: bool) -> None:
        try:
            self.query_one(selector, Button).set_class(active, "active-chip")
        except NoMatches:
            return

    def _handle_overview_control(self, button_id: str) -> None:
        """Route an Overview quick-action button to the matching command.

        Each button is a thin wrapper around a single ``defenseclaw``
        invocation — this hands off to the same drawer pipeline a
        keystroke would use so preview gating, "already running"
        guards, and Activity-panel output streaming all keep working.
        """

        # Gateway lifecycle.
        if button_id == "overview-start-gateway":
            self._submit_command_text("defenseclaw-gateway start")
            return
        if button_id == "overview-restart-gateway":
            self._submit_command_text("defenseclaw-gateway restart")
            return
        # Diagnostics.
        if button_id == "overview-run-doctor":
            self._submit_command_text("defenseclaw doctor")
            return
        # AI Discovery quick actions — equivalent to the registry
        # palette rows, but one click away from the overview itself.
        if button_id == "overview-enable-ai-discovery":
            self._submit_command_text("defenseclaw agent discovery enable --yes")
            return
        if button_id == "overview-scan-ai-discovery":
            self._submit_command_text("defenseclaw agent discovery scan")
            return
        # Setup shortcuts: route to the in-TUI wizard, not the
        # interactive picker subprocess.
        if button_id == "overview-setup-connector":
            self.action_switch_panel("setup")
            self.setup_model.active_wizard = SetupWizard.CONNECTOR_SETUP
            self.setup_model.open_wizard_form(SetupWizard.CONNECTOR_SETUP)
            self._render_chrome()
            self._set_status(
                "Opened Connector Setup wizard — pick a connector with ←/→, "
                "Tab between fields, Ctrl+R to run."
            )
            return
        if button_id == "overview-keys-fill":
            self._submit_command_text("defenseclaw keys fill-missing")
            return

    def _open_setup_guardrail_goals(self) -> None:
        """Overview g: open Setup's Guardrail goals.

        It ran the interactive ``setup guardrail`` wizard, whose connector
        checkbox reads the terminal, not the Activity input, so the command
        hung until Ctrl+C (GAP-2323). The goal forms run it non-interactively.
        """

        self.action_switch_panel("setup")
        self.setup_model.active_wizard = SetupWizard.GUARDRAIL
        opened = self.setup_model.open_goal_menu(SetupWizard.GUARDRAIL)
        self._render_chrome()
        if opened:
            self._set_status("Guardrail setup: choose what you want to do, then Enter.")
        elif self.setup_model.form_active:
            self._set_status("Guardrail setup form opened. Tab between fields, Ctrl+R to run.")
        else:
            self._set_status(self.setup_model.form_error or "Guardrail setup is not available.")

    def _handle_alert_control(self, button_id: str) -> None:
        if button_id == "alerts-filter-actionable":
            self.alerts_model.set_actionable_scope()
            self._set_status("Showing actionable alerts.")
            self._render_chrome()
            return
        severity_by_button = {
            "alerts-filter-all": "",
            "alerts-filter-critical": "CRITICAL",
            "alerts-filter-high": "HIGH",
            "alerts-filter-medium": "MEDIUM",
            "alerts-filter-low": "LOW",
        }
        if button_id in severity_by_button:
            self.alerts_model.set_severity_filter_exact(severity_by_button[button_id])  # type: ignore[arg-type]
            self._set_status(self.alerts_model.active_filter_label() or "Showing all alerts.")
            self._render_chrome()
            return
        key_by_button = {
            "alerts-select-all": "a",
            "alerts-ack-selected": "x",
            "alerts-dismiss-filtered": "c",
            "alerts-dismiss-all": "C",
        }
        if button_id in key_by_button:
            self._apply_alert_action(self.alerts_model.handle_key(key_by_button[button_id]))

    def _handle_audit_control(self, button_id: str) -> None:
        preset_by_button = {
            "audit-filter-all": "",
            "audit-filter-risk": "risk",
            "audit-filter-blocks": "blocks",
            "audit-filter-scans": "scans",
            "audit-filter-credentials": "credentials",
        }
        if button_id in preset_by_button:
            self.audit_model.set_common_filter(preset_by_button[button_id])  # type: ignore[arg-type]
            self._set_status(self.audit_model.active_filter_label() or "Showing all audit events.")
            self._render_chrome()
            return
        key_by_button = {
            "audit-filter-target": "t",
            "audit-filter-run": "u",
            "audit-export": "e",
        }
        if button_id in key_by_button:
            self._apply_audit_action(self.audit_model.handle_key(key_by_button[button_id]))

    def _handle_inventory_control(self, button_id: str) -> None:
        tab_prefix = "inventory-tab-"
        if button_id.startswith(tab_prefix):
            self.inventory_model.set_active_subtab(button_id.removeprefix(tab_prefix))  # type: ignore[arg-type]
            self._render_chrome()
            return
        if button_id == "inventory-scope-all":
            self.inventory_model.set_category_scope(())
            self._set_status("Inventory scope: all categories.")
            self._render_chrome()
            return
        if button_id == "inventory-scope-fast":
            if self.inventory_model.is_fast_scan():
                self.inventory_model.set_category_scope(())
            else:
                self.inventory_model.set_category_scope(FAST_SCAN_CATEGORIES)
            self._set_status(f"Inventory scope: {','.join(self.inventory_model.category_scope) or 'all'}.")
            self._render_chrome()
            return
        if button_id == "inventory-refresh":
            self._apply_inventory_action(self.inventory_model.handle_key("r"))
            return
        filter_by_button = {
            "inventory-filter-all": "",
            "inventory-filter-eligible": "eligible",
            "inventory-filter-warning": "warning",
            "inventory-filter-blocked": "blocked",
            "inventory-filter-loaded": "loaded",
            "inventory-filter-disabled": "disabled",
        }
        if button_id in filter_by_button:
            self.inventory_model.set_filter(filter_by_button[button_id])  # type: ignore[arg-type]
            self._set_status(f"Inventory filter: {self.inventory_model.filter or 'all'}.")
            self._render_chrome()

    def _handle_logs_control(self, button_id: str) -> None:
        source_prefix = "logs-source-"
        if button_id.startswith(source_prefix):
            source = button_id.removeprefix(source_prefix)
            self.logs_model.set_source(source)  # type: ignore[arg-type]
            self._set_status(f"Logs source: {LOG_SOURCE_LABELS.get(source, source)}.")
            self._render_chrome()
            return
        filter_prefix = "logs-filter-"
        if button_id.startswith(filter_prefix):
            try:
                index = int(button_id.removeprefix(filter_prefix))
            except ValueError:
                return
            if 0 <= index < len(FILTER_PRESETS):
                self.logs_model.set_filter(FILTER_PRESETS[index])
                label = FILTER_LABELS.get(FILTER_PRESETS[index], FILTER_PRESETS[index])
                self._set_status(f"Logs filter: {label}.")
                self._render_chrome()
            return
        if button_id == "logs-open-detail":
            self._open_logs_detail()
            return
        key_by_button = {
            "logs-toggle-pause": "space",
            "logs-notifications": "b",
            "logs-judge-history": "J",
        }
        if button_id in key_by_button:
            self._apply_logs_action(self.logs_model.handle_key(key_by_button[button_id]))

    def _handle_registries_control(self, button_id: str) -> None:
        tab_by_button = {
            "registries-tab-sources": RegistriesTab.SOURCES,
            "registries-tab-entries": RegistriesTab.ENTRIES,
            "registries-tab-approved": RegistriesTab.APPROVED,
        }
        if button_id in tab_by_button:
            self.registries_model.set_tab(tab_by_button[button_id])
            self._render_chrome()
            return
        key_by_button = {
            "registries-refresh": "r",
            "registries-sync-source": "s",
            "registries-sync-all": "S",
            "registries-approve": "a",
            "registries-reject": "x",
            "registries-remove-source": "d",
        }
        key = key_by_button.get(button_id)
        if key is not None:
            self._apply_registry_action(self.registries_model.handle_key(key))

    def _handle_setup_control(self, button_id: str) -> None:
        if button_id == "setup-mode-wizards":
            self.setup_model.mode = "wizards"
            self._render_chrome()
            return
        # Wizard-form buttons share the keystroke handler so we get
        # `submit_wizard_form()` validation, secret-reveal toggling,
        # and field navigation for free. Routing through the same
        # `_apply_setup_action` pipe means CommandPreviewScreen,
        # CommandPreview gating, and `mark_wizard_complete` callbacks
        # all fire identically to Ctrl+R / Esc / Tab paths.
        if button_id in setup_keys.SETUP_WIZARD_BUTTON_IDS:
            if not self.setup_model.form_active:
                self._set_status("Open a wizard first, then use these controls.")
                return
        key = _SETUP_BUTTON_KEYS.get(button_id)
        if key is not None:
            self._apply_setup_action(self._handle_setup_key(key))

    def _handle_activity_control(self, button_id: str) -> None:
        """Route an Activity action-bar button to the matching helper.

        These buttons sit alongside the existing keyboard shortcuts
        (``!`` rerun, ``Ctrl+C`` cancel) so operators on a mouse-only
        terminal aren't locked out of the panel's lifecycle controls.
        Cancel and Rerun both reuse the exact code paths the keystroke
        version exercises so we don't accumulate a second implementation
        of "send SIGINT" or "rerun last".
        """

        if button_id == "activity-cancel":
            if self.command_running or self.executor.is_running:
                self.run_worker(self._cancel_running_command(), exclusive=False, thread=False)
            else:
                self._set_status("No command is running.")
            return
        if button_id == "activity-clear":
            removed = self.activity_model.clear_history()
            try:
                self.query_one("#activity", RichLog).clear()
            except NoMatches:
                pass
            self.activity_lines = []
            self._activity_open_line = None
            self._render_chrome()
            self._set_status(
                f"Cleared {removed} Activity entr{'y' if removed == 1 else 'ies'}."
                if removed
                else "Activity history is already empty."
            )
            return
        if button_id == "activity-save":
            # Synchronous write — the typical Activity output is a few
            # KB and `Path.write_text` is fast enough that spinning up
            # a worker just to call it would hide failures behind the
            # exception-swallowing default of `run_worker(thread=False)`.
            self._save_activity_output_interactive()
            return
        if button_id == "activity-rerun":
            # Reuse the existing "!" handler so we share validation,
            # preview gating, and toast messaging with the keystroke.
            self._handle_activity_key("!")
            return
        if button_id == "activity-open-drawer":
            self.action_open_command()
            return

    # ------------------------------------------------------------------
    # Yank / save-log helpers (Step 10).
    #
    # ``Y`` copies the most recent Activity entry's output to the OS
    # clipboard; ``Ctrl+S`` writes that same output to a stable path
    # (``~/.defenseclaw/last-run.log``) so the operator can ``tail
    # -f`` it from another terminal or attach it to a bug report
    # without scrolling the TUI back to the start of a long run.
    # ------------------------------------------------------------------

    def _clipboard_copy(self, text: str, *, platform: str | None = None) -> tuple[bool, str]:
        """Push ``text`` to the OS clipboard, returning ``(ok, transport)``.

        Windows uses the native Unicode clipboard API. Other platforms try
        pbcopy (macOS) → wl-copy (Wayland) → xclip → xsel (X11). If
        the native/API transport is unavailable, we fall back to a
        last-resort file at ``~/.defenseclaw/tui/last-copy.txt`` so
        operators on headless boxes still have *some* way to recover
        the payload. Failure here never crashes the TUI — the caller
        toasts the outcome.
        """

        current_platform = os.name if platform is None else platform
        if current_platform == "nt":
            try:
                copy_windows_clipboard(text)
            except (ClipboardError, OSError):
                pass
            else:
                return True, "Windows"
        else:
            candidates: tuple[tuple[str, tuple[str, ...]], ...] = (
                ("pbcopy", ("pbcopy",)),
                ("wl-copy", ("wl-copy",)),
                ("xclip", ("xclip", "-selection", "clipboard")),
                ("xsel", ("xsel", "--clipboard", "--input")),
            )
            payload = text.encode("utf-8", errors="replace")
            for name, argv in candidates:
                if shutil.which(argv[0]) is None:
                    continue
                try:
                    proc = subprocess.run(
                        argv,
                        input=payload,
                        check=False,
                        capture_output=True,
                        timeout=4,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if proc.returncode == 0:
                    return True, name
        # File fallback: still useful — operators can ``cat`` it from
        # another shell. Mode 0600 so the contents stay scoped to the
        # current user; activity output frequently contains tokens
        # and secrets that the masker may not have caught upstream.
        target = (self.data_dir or Path.home() / ".defenseclaw" / "tui") / "last-copy.txt"
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            _write_owner_only_text(target, text, protect_parent=True)
        except OSError:
            return False, ""
        return True, f"file:{target}"

    def _last_run_output_payload(self) -> tuple[str, str] | None:
        """Return ``(header, body)`` for the most recent Activity entry.

        Both Y and Ctrl+S share the same source so they always agree
        on "what is the last command". Returns ``None`` when there is
        no Activity history yet (fresh TUI session). ``body`` is the
        raw output stream joined with newlines; ``header`` describes
        the run (command label, status, timestamp) for the saved log
        — kept out of the clipboard payload so the operator only
        pastes the actual output, not the metadata.
        """

        if not self.activity_model.entries:
            return None
        entry = self.activity_model.entries[-1]
        stamp = entry.started_at.astimezone(timezone.utc).isoformat()
        status = entry.status_label or ("running" if not entry.done else f"exit {entry.exit_code}")
        header = (
            f"# {entry.command}\n"
            f"# {status}\n"
            f"# started {stamp}\n"
            f"# saved   {datetime.now(timezone.utc).isoformat()}\n"
            "\n"
        )
        # Plain text: colour codes made the saved log and the clipboard
        # unreadable outside a terminal (GAP-1772).
        body = "\n".join(_strip_ansi(line) for line in entry.output)
        return header, body

    def action_yank_output(self) -> None:
        """Copy the last Activity entry's output to the OS clipboard."""

        payload = self._last_run_output_payload()
        if payload is None:
            self.notify_toast("warn", "No command output to copy yet.")
            return
        _, body = payload
        if not body.strip():
            self.notify_toast("warn", "Last command produced no output.")
            return
        ok, transport = self._clipboard_copy(body)
        if ok:
            if transport.startswith("file:"):
                # File fallback transports the *target path* in ``transport``;
                # surface that so the operator knows where to ``cat`` from.
                self.notify_toast(
                    "info",
                    f"Clipboard unavailable · wrote output to fallback file {transport[5:]}",
                )
            else:
                self.notify_toast("success", f"Copied last output to clipboard ({transport}).")
        else:
            self.notify_toast(
                "error",
                "Clipboard unavailable and fallback write failed.",
            )

    def action_run_diagnose(self) -> None:
        """Spawn ``defenseclaw doctor`` in the background, toast result.

        Designed as a "tap D, get answer" health probe — distinct from
        the lowercase ``d`` shortcut on Overview, which routes through
        the full preview/streaming pipeline and takes over the Activity
        panel. This variant stays out of the way: it doesn't switch
        panels, doesn't write to the RichLog, and reports the outcome
        through a single toast so operators don't lose their place.

        If another command is already running through the main
        executor we toast a warn instead of fighting for the slot;
        the doctor probe is best-effort.
        """

        if self.command_running:
            self.notify_toast(
                "warn",
                "Cannot diagnose while another command is running. "
                "Wait for it to finish or press Ctrl+C to cancel.",
            )
            return
        if self._diagnose_running:
            # Second Shift+D while the first probe is still going.
            # Without this guard ``run_worker`` would happily spawn a
            # parallel ``defenseclaw doctor`` subprocess — two
            # concurrent probes write to the same toast lane and race
            # on stdout pipes.
            self.notify_toast("warn", "Diagnose already running — waiting for current probe to finish.")
            return
        self._diagnose_running = True
        self.notify_toast("info", "Running defenseclaw doctor…")
        self.run_worker(
            self._run_diagnose_background(),
            exclusive=False,
            thread=False,
        )

    async def _run_diagnose_background(self) -> None:
        """Run ``defenseclaw doctor`` and toast a one-line summary.

        Output is captured but intentionally NOT written to Activity —
        Step 11's whole point is "lightweight probe". If the operator
        wants the full streamed view they have lowercase ``d`` on
        Overview. The toast's summary line is the first non-empty
        stdout line for read-only success, or a short failure tail
        for non-zero exits.

        Always clears ``_diagnose_running`` in a ``finally`` so a
        crashed probe can't permanently lock subsequent Shift+D
        presses behind the "already running" guard.
        """

        try:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *resolve_subprocess_argv("defenseclaw", ("doctor",)),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    **captured_subprocess_kwargs(),
                )
            except (FileNotFoundError, OSError) as exc:
                # Most common failure here: ``defenseclaw`` binary not on
                # PATH (e.g. running the TUI from a checkout without
                # ``uv pip install -e .``). Surface clearly so the user
                # knows it's a setup issue, not a doctor verdict.
                self.notify_toast("error", f"Diagnose failed to launch: {exc}")
                return

            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60.0)
            except asyncio.TimeoutError:
                await _terminate_async_process(proc)
                self.notify_toast(
                    "error",
                    "Diagnose timed out after 60s — run `defenseclaw doctor` manually.",
                )
                return
            except asyncio.CancelledError:
                await _terminate_async_process(proc)
                raise
            except OSError as exc:
                await _terminate_async_process(proc)
                self.notify_toast("error", f"Diagnose failed while reading output: {exc}")
                return
            except BaseException:
                await _terminate_async_process(proc)
                raise

            _close_async_process_transport(proc)
            await asyncio.sleep(0)

            text = (stdout or b"").decode("utf-8", errors="replace")
            # Strip ANSI color codes so the toast doesn't render escape
            # sequences as literal characters — the doctor CLI emits
            # bracketed colour codes for the section headers.
            clean = _ANSI_RE.sub("", text)
            lines = [line.rstrip() for line in clean.splitlines() if line.strip()]
            summary = _diagnose_summary_line(lines)
            if proc.returncode == 0:
                self.notify_toast("success", f"Doctor OK · {summary}" if summary else "Doctor OK")
            else:
                # Non-zero exit: prefer the *last* non-empty line because
                # CLI tooling almost universally writes the "failure
                # reason" as the final pre-exit line.
                tail = lines[-1] if lines else ""
                self.notify_toast(
                    "warn",
                    f"Doctor exit {proc.returncode} · {tail}" if tail else f"Doctor exit {proc.returncode}",
                )
        finally:
            self._diagnose_running = False

    def action_save_last_run_log(self) -> None:
        """Write the last Activity entry's output to ``last-run.log``."""

        payload = self._last_run_output_payload()
        if payload is None:
            self.notify_toast("warn", "No command output to save yet.")
            return
        header, body = payload
        target = (self.data_dir or Path.home() / ".defenseclaw" / "tui") / "last-run.log"
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            _write_owner_only_text(target, header + body + "\n", protect_parent=True)
        except OSError as exc:
            self.notify_toast("error", f"Save failed: {exc}")
            return
        self.notify_toast("success", f"Wrote last-run.log → {target}")

    def _save_activity_output_interactive(self) -> None:
        """Write the highlighted Activity entry's output to a file.

        Uses the data_dir convention (same as ``_export_audit``) and
        falls back to the working directory when no data_dir is wired
        yet. The filename embeds the command's timestamp so repeated
        saves don't clobber previous artifacts. Synchronous — Activity
        outputs are bounded by ``Executor`` ring-buffer size so this
        always completes in single-digit milliseconds for typical use.
        """

        if not self.activity_model.entries:
            self._set_status("No Activity entries to save.")
            return
        cursor = max(0, min(self.activity_model.cursor, len(self.activity_model.entries) - 1))
        entry = self.activity_model.entries[cursor]
        stamp = entry.started_at.strftime("%Y%m%d-%H%M%S")
        safe_command = "".join(c if c.isalnum() else "-" for c in entry.command)[:40].strip("-") or "command"
        filename = f"defenseclaw-activity-{stamp}-{safe_command}.txt"
        target = (self.data_dir or Path.cwd()) / filename
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            header = (
                f"# {entry.command}\n"
                f"# {entry.status_label}\n"
                f"# saved {datetime.now(timezone.utc).isoformat()}\n\n"
            )
            _write_owner_only_text(
                target,
                header + "\n".join(_strip_ansi(line) for line in entry.output) + "\n",
                protect_parent=self.data_dir is not None,
            )
            # F-0782: command output frequently contains tokens/secrets, so
            # the saved transcript must be owner-only, not world-readable.
            os.chmod(target, 0o600)
        except OSError as exc:
            self._set_status(f"Save failed: {exc}")
            return
        self._set_status(f"Saved Activity output to {target}")

    def _handle_ai_control(self, button_id: str) -> None:
        """Route an AI Discovery action-bar button to the matching helper.

        Enable/Disable/Scan/Refresh are thin wrappers around the CLI
        the existing keystroke shortcuts already exercise — sharing
        `_submit_command_text` means preview gating, "already running"
        guards, and Activity-panel streaming keep working unchanged.
        Open agent details routes to the panel's own toggle so the
        detail surface stays in sync regardless of how it was opened.
        """

        if button_id == "ai-enable":
            self._submit_command_text("defenseclaw agent discovery enable --yes")
            return
        if button_id == "ai-disable":
            self._submit_command_text("defenseclaw agent discovery disable --yes")
            return
        if button_id == "ai-scan":
            self._submit_command_text("defenseclaw agent discovery scan")
            return
        if button_id == "ai-refresh":
            # Same as the ``r`` key: reload the panel. Running the command
            # through the palette printed JSON to Activity and left the
            # panel stale until the next poll.
            self.run_worker(self._load_ai_discovery_model(), exclusive=False, thread=False)
            return
        if button_id == "ai-model-scope":
            self._apply_ai_discovery_action(
                self.ai_discovery_model.toggle_model_scope_action()
            )
            return
        if button_id == "ai-open-detail":
            if self.ai_discovery_model.selected() is None:
                self._set_status("Highlight an agent row first (↑/↓), then click Open agent details.")
                return
            self.ai_discovery_model.toggle_detail()
            self._render_chrome()
            return
        if button_id == "ai-export":
            self._export_ai_discovery_snapshot()
            return

    def _runtime_enable_command(self) -> str:
        """Enable user-level planes; Endpoint Security stays an explicit opt-in."""

        intent = self.runtime_model.command_for(RuntimePanelAction.ENABLE)
        if intent is None:
            return "defenseclaw agent discovery runtime enable --yes --no-enable-host-plane"
        return "defenseclaw " + " ".join(intent.argv)

    def _handle_runtime_control(self, button_id: str) -> None:
        """Route a Runtime action-bar button to the matching CLI command."""

        if button_id == "runtime-enable":
            self._submit_command_text(self._runtime_enable_command())
            return
        if button_id == "runtime-scan":
            self._apply_runtime_action(RuntimePanelAction.SCAN)
            return
        if button_id == "runtime-refresh":
            self._apply_runtime_action(RuntimePanelAction.REFRESH)
            return
        if button_id == "runtime-permissions":
            self._submit_command_text("defenseclaw agent discovery runtime permissions")
            return
        if button_id == "runtime-open-detail":
            if self.runtime_model.selected() is None:
                self._set_status("Highlight a finding first (↑/↓), then click Open finding.")
                return
            self.runtime_model.detail_open = True
            self._render_chrome()

    def _export_ai_discovery_snapshot(self) -> None:
        """Write the loaded AI usage snapshot to a JSON file on disk.

        Mirrors the ``_export_audit`` pattern so operators have a
        single mental model for "Export" buttons across panels: target
        lives under ``data_dir`` and the response is surfaced via the
        status line. We use ``dataclasses.asdict`` over a custom field
        list so future additions to ``AIUsageSnapshot`` automatically
        appear in the export — bespoke field plucking has bitrotted in
        this codebase before.

        Filename embeds a UTC timestamp so back-to-back exports don't
        silently overwrite each other (operators routinely scan twice
        to diff before/after enabling/disabling AI discovery).
        """

        snapshot = self.ai_discovery_model.snapshot
        if snapshot is None:
            self._set_status("No AI usage snapshot loaded — try Refresh first.")
            return
        # `replace(microsecond=0)` keeps the suffix short and stable;
        # second-level resolution is fine because a human can't click
        # Export twice in one second.
        stamp = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y%m%dT%H%M%SZ")
        target = (self.data_dir or Path.cwd()) / f"defenseclaw-ai-usage-{stamp}.json"
        payload = asdict(snapshot)
        try:
            atomic_write_private_bytes(
                target,
                json.dumps(payload, indent=2, default=self._json_default).encode("utf-8"),
                protect_parent=self.data_dir is not None,
            )
        except OSError as exc:
            self._set_status(f"AI export failed: {exc}")
            return
        self._set_status(f"Exported AI usage snapshot to {target}")

    @staticmethod
    def _json_default(value: Any) -> Any:
        """Coerce datetime / Path / set / tuple into JSON-safe shapes.

        Returns ``Any`` rather than ``str`` because the ``default=``
        callback for ``json.dumps`` is allowed (and here, expected) to
        return non-string types — sets and tuples become lists, which
        ``json.dumps`` then encodes recursively.
        """

        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, (set, frozenset, tuple)):
            return list(value)
        return repr(value)

    def _overview_metric_data(self) -> tuple[MetricDatum, ...]:
        """Build the metric-tile row for the Overview header.

        For every known connector (see KNOWN_CONNECTORS) the tiles
        surface what an operator actually wants to know about the
        integration: how many tool calls have been seen, how many were
        blocked, the severity breakdown of recent findings, and the
        AI-agent count. The label tracks the active connector name so a
        cursor deployment reads "Hook Calls (cursor)", not a stale
        default. When no connector is configured we fall back to the
        generic alert / scan / guardrail / agent set.
        """

        if (
            self._connector_hook_event_cache_enabled
            and self._overview_metric_data_render_cache is not None
        ):
            return self._overview_metric_data_render_cache

        counts = self._overview_session_enforcement_counts()
        state_by_key = {
            card.key: card.state.strip().lower()
            for card in self.overview_model.service_cards()
        }
        guardrail_running = state_by_key.get("guardrail") in {"running", "enabled", "active"}
        guardrail_enabled = bool(self.overview_model.cfg and self.overview_model.cfg.guardrail_enabled)
        ai_box = self.overview_model.ai_discovery_box()
        ai_count = len(ai_box.rows) + ai_box.overflow

        selected_connector = self._connector_filter()
        multi_connectors = self._active_connector_names()
        scope_connectors = (selected_connector,) if selected_connector else tuple(multi_connectors)
        connector = selected_connector or self.overview_model.active_connector_name()
        connector_health = (
            None
            if multi_connectors and not selected_connector
            else self._connector_health_for_metric(connector, use_single=not multi_connectors or bool(selected_connector))
        )
        gateway_state = self.overview_model.gateway_availability().state.strip().lower()
        gateway_online = gateway_state in {"running", "ready", "healthy", "ok"}
        gateway_unavailable_label = {
            "starting": "gateway starting",
            "reconnecting": "gateway reconnecting",
            "error": "gateway health error",
            "failed": "gateway health error",
            "unknown": "gateway status pending",
            "": "gateway status pending",
        }.get(gateway_state, "gateway offline")

        # Unfiltered, the Findings card counts every alert, as the Alerts
        # panel (scope All) does: a connector-less alert (galileo export,
        # gateway) is not "outside" any roster (GAP-2088).
        fleet_sev = self._alert_severity_counts("")
        sev = self._alert_severity_counts(selected_connector) if selected_connector else fleet_sev
        critical = sev.get("CRITICAL", 0)
        high = sev.get("HIGH", 0)
        medium = sev.get("MEDIUM", 0)
        low = sev.get("LOW", 0)
        total_findings = critical + high + medium + low
        fleet_findings = sum(fleet_sev.values())

        cfg = self.overview_model.cfg
        # Per-connector modes: "observe, 1 action", or the filtered connector's
        # own mode (GAP-1220).
        guardrail_mode = self.overview_model.guardrail_mode_label(selected_connector) or "observe"
        guardrail_active = guardrail_running or guardrail_enabled
        guardrail_value_text = "ON" if guardrail_active else "OFF"
        # The gateway enforces the guardrail. With it stopped, "ON / action"
        # read as live protection beside an all-offline SERVICES list
        # (GAP-2248).
        guardrail_gateway_down = guardrail_active and self.overview_model.gateway_down()
        if guardrail_gateway_down:
            guardrail_active = False
            guardrail_value_text = "DOWN"
            guardrail_detail = f"[{TOKENS.accent_amber}]{guardrail_mode} · gateway not running[/]"
        elif guardrail_active:
            guardrail_bits: list[str] = [
                f"[{TOKENS.accent_green}]{guardrail_mode}[/]"
            ]
            if cfg and cfg.guardrail_port and cfg.uses_guardrail_proxy_port():
                guardrail_bits.append(f":{cfg.guardrail_port}")
            llm_label = self._compact_llm_provider(
                cfg.llm_provider if cfg else "",
                cfg.llm_model if cfg else "",
            )
            if llm_label:
                guardrail_bits.append(f"[{TOKENS.accent_violet}]{llm_label}[/]")
            extras: list[str] = []
            if cfg and cfg.hilt_enabled:
                extras.append(f"[{TOKENS.accent_amber}]HITL[/]")
            if cfg and cfg.guardrail_judge_enabled:
                extras.append(f"[{TOKENS.accent_blue}]judge[/]")
            if extras:
                guardrail_bits.append("·".join(extras))
            if fallbacks := self.overview_model.judge_fallbacks():
                # First, so the 80x24 card (14 cells) shows it whole
                # ("fallbacks 44 …"; 1000+ is written short, GAP-0341): the
                # SERVICES box is below the fold there (GAP-0180).
                guardrail_bits.insert(0, f"[{TOKENS.accent_amber}]fallbacks {fallbacks}[/]")
            guardrail_detail = " · ".join(guardrail_bits)
        else:
            guardrail_detail = f"[{TOKENS.accent_amber}]press g to enable[/]"

        ai_detail = self._ai_agents_metric_detail(ai_box)

        is_hook_connector = (
            self.overview_model.cfg is not None
            and connector in _KNOWN_CONNECTORS
        )

        if is_hook_connector:
            if connector_health is not None:
                requests = connector_health.requests
                inspections = connector_health.tool_inspections
                errors = connector_health.errors
            else:
                requests = inspections = errors = 0
            # The newest-500-row window only gates the split and names the top
            # event; the allowed/warned/blocked numbers use the persisted
            # totals below so they add up to the headline past 500 (GAP-2583).
            allow_count, alert_count, block_decisions, top_hook = self._connector_hook_breakdown_for_connectors(
                scope_connectors
            )
            total_allow, total_alert, total_block, _total_newest = (
                self._connector_hook_stats_for_connectors(scope_connectors)
            )
            fleet_total_allow, fleet_total_alert, fleet_total_block, _fleet_total_newest = (
                self._connector_hook_stats_for_connectors()
            )

            # Persisted audit aggregates are the counter source of truth.
            # /health describes process/session status only; substituting its
            # restart-scoped counters here made Overview jump between
            # incompatible all-time and live-session windows.
            hook_timestamps = self._hook_event_timestamps_for_connectors(scope_connectors)
            total_hook_calls = total_allow + total_alert + total_block
            fleet_total_hook_calls = fleet_total_allow + fleet_total_alert + fleet_total_block
            fleet_hook_calls = fleet_total_hook_calls
            hook_calls = total_hook_calls
            outside_roster_hook_calls = max(fleet_hook_calls - hook_calls, 0) if scope_connectors and not selected_connector else 0
            block_timestamps = self._block_event_timestamps_for_connectors(scope_connectors)
            blocks_value = total_block
            fleet_blocks_value = fleet_total_block
            outside_roster_blocks = max(fleet_blocks_value - blocks_value, 0) if scope_connectors and not selected_connector else 0
            finding_timestamps = self._finding_event_timestamps_for_connectors((selected_connector,) if selected_connector else ())

            proxy_scope = self._proxy_only_scope(scope_connectors or (connector,))
            calls_word = "Inspections" if proxy_scope else "Hook Calls"
            call_detail_parts: list[str] = []
            if allow_count or alert_count or block_decisions:
                # Words, not "recent a136 w1 b2" codes (GAP-1545).
                call_detail_parts.append(
                    f"allowed [{TOKENS.accent_green}]{total_allow}[/] · "
                    f"warned [{TOKENS.accent_amber}]{total_alert}[/] · "
                    f"blocked [{TOKENS.accent_red}]{total_block}[/]"
                )
                if top_hook:
                    call_detail_parts.append(f"top event: [{TOKENS.accent_cyan}]{top_hook}[/]")
                if selected_connector:
                    call_detail_parts.append(f"all connectors {fleet_hook_calls}")
                elif outside_roster_hook_calls:
                    call_detail_parts.append(f"outside roster {outside_roster_hook_calls}")
            elif proxy_scope and hook_calls and (requests or inspections):
                # The count is tool inspections plus LLM evaluations; name both
                # instead of "3 inspected" under a larger number (GAP-2496).
                if requests:
                    call_detail_parts.append(f"[{TOKENS.accent_blue}]{requests}[/] LLM req")
                if inspections:
                    call_detail_parts.append(f"[{TOKENS.accent_blue}]{inspections}[/] tool calls")
            elif inspections or errors:
                if inspections:
                    call_detail_parts.append(f"[{TOKENS.accent_blue}]{inspections}[/] inspected")
                if errors:
                    call_detail_parts.append(f"[{TOKENS.accent_red}]{errors}[/] errors")
            elif not gateway_online:
                call_detail_parts.append(f"[{TOKENS.accent_amber}]{gateway_unavailable_label}[/]")
            elif requests == 0:
                # 12 cells: the 80x24 card caption holds 13 (GAP-0341).
                call_detail_parts.append("no calls yet")
            else:
                call_detail_parts.append("agent active")
                if selected_connector:
                    call_detail_parts.append(f"all connectors {fleet_hook_calls}")
            calls_detail = " · ".join(call_detail_parts)

            top_blocked_target, top_blocked_count = self._top_block_target_for_connectors(scope_connectors)
            block_detail_parts: list[str] = []
            if top_blocked_target:
                short_target = top_blocked_target if len(top_blocked_target) <= 22 else top_blocked_target[:21] + "…"
                block_detail_parts.append(
                    f"most blocked: [{TOKENS.accent_cyan}]{short_target}[/] x{top_blocked_count}"
                )
            if not block_detail_parts:
                if blocks_value:
                    block_detail_parts.append(
                        f"[{TOKENS.accent_red}]{blocks_value}[/] recorded"
                    )
                elif not gateway_online:
                    block_detail_parts.append(
                        f"[{TOKENS.text_muted}]none recorded · {gateway_unavailable_label}[/]"
                    )
                else:
                    block_detail_parts.append("no blocks yet")
            if selected_connector:
                block_detail_parts.append(f"all connectors {fleet_blocks_value}")
            elif outside_roster_blocks:
                block_detail_parts.append(f"outside roster {outside_roster_blocks}")
            blocks_detail = " · ".join(block_detail_parts)

            # D1=B: in multi-connector installs the aggregate counts above
            # would be mislabelled under the single primary connector, so
            # replace the detail sub-lines with a per-connector split and
            # relabel the Hook Calls tile to the connector count. No-op for
            # single-connector installs (helpers return empty).
            hook_calls_label = f"{calls_word} ({connector})"
            blocks_label = "Blocks"
            findings_label = "Findings"
            if selected_connector:
                hook_calls_label = f"{calls_word} ({selected_connector})"
                blocks_label = f"Blocks ({selected_connector})"
                findings_label = f"Findings ({selected_connector})"
            elif multi_connectors:
                multi_calls_detail, multi_blocks_detail = self._multi_connector_tile_details()
                if multi_calls_detail:
                    calls_detail = multi_calls_detail
                if multi_blocks_detail:
                    blocks_detail = multi_blocks_detail
                if outside_roster_hook_calls and "outside roster" not in calls_detail:
                    calls_detail = (
                        f"{calls_detail} · outside roster {outside_roster_hook_calls}"
                        if calls_detail
                        else f"outside roster {outside_roster_hook_calls}"
                    )
                if outside_roster_blocks and "outside roster" not in blocks_detail:
                    blocks_detail = (
                        f"{blocks_detail} · outside roster {outside_roster_blocks}"
                        if blocks_detail
                        else f"outside roster {outside_roster_blocks}"
                    )
                hook_calls_label = f"Hook Calls ({len(multi_connectors)} connectors)"

            findings_detail = self._findings_metric_detail(
                critical,
                high,
                medium,
                low,
                connector=selected_connector,
            )
            if selected_connector:
                findings_detail = f"{findings_detail} · all connectors {fleet_findings}"

            metrics = (
                MetricDatum(
                    key="hook_calls",
                    label=hook_calls_label,
                    value=hook_calls,
                    progress=min(float(hook_calls), 100.0),
                    detail=calls_detail,
                    trend=self._metric_history(hook_timestamps),
                    state="ok" if hook_calls else ("error" if not gateway_online else "warn"),
                    target_panel="logs",
                ),
                MetricDatum(
                    key="blocks",
                    label=blocks_label,
                    value=blocks_value,
                    progress=min(float(blocks_value) * 5, 100.0),
                    detail=blocks_detail,
                    trend=self._metric_history(block_timestamps),
                    state="error" if blocks_value else ("ok" if hook_calls else "warn"),
                    target_panel="audit",
                ),
                MetricDatum(
                    key="findings",
                    label=findings_label,
                    value=total_findings,
                    progress=min(float(total_findings) * 5, 100.0),
                    detail=findings_detail,
                    trend=self._metric_history(finding_timestamps),
                    state="error" if critical or high else ("warn" if medium else "ok"),
                    target_panel="alerts",
                ),
                MetricDatum(
                    key="guardrail",
                    label="Guardrail",
                    value=1 if guardrail_active else 0,
                    progress=100.0 if guardrail_active else 0.0,
                    detail=guardrail_detail,
                    trend=(20, 40, 65, 80, 100) if guardrail_active else (0, 0, 8, 4, 0),
                    state="ok" if guardrail_active else "warn",
                    target_panel="audit",
                    value_text=guardrail_value_text,
                ),
            )
            if self._connector_hook_event_cache_enabled:
                self._overview_metric_data_render_cache = metrics
            return metrics

        metrics = (
            MetricDatum(
                key="risk",
                label="Alert Risk",
                value=counts.active_alerts,
                progress=min(float(counts.active_alerts), 100.0),
                detail=self._findings_metric_detail(critical, high, medium, low),
                trend=self._metric_history(self._finding_event_timestamps()),
                state="error" if (critical or high) else ("warn" if medium else "ok"),
                target_panel="alerts",
            ),
            MetricDatum(
                key="scans",
                label="Scans",
                value=counts.total_scans,
                progress=min(float(counts.total_scans), 100.0),
                detail=(
                    "skill+mcp scans · "
                    f"[{TOKENS.accent_red}]{counts.blocked_skills + counts.blocked_mcps}[/] blocked"
                ),
                trend=self._metric_history(self._scan_event_timestamps()),
                state="ok" if counts.total_scans else "warn",
                target_panel="audit",
            ),
            MetricDatum(
                key="guardrail",
                label="Guardrail",
                value=1 if guardrail_active else 0,
                progress=100.0 if guardrail_active else 0.0,
                detail=guardrail_detail,
                trend=(20, 40, 65, 80, 100) if guardrail_active else (0, 0, 8, 4, 0),
                state="ok" if guardrail_active else "warn",
                target_panel="audit",
                value_text=guardrail_value_text,
            ),
            MetricDatum(
                key="ai",
                label="AI Agents",
                value=ai_count,
                progress=min(float(ai_count * 12), 100.0),
                detail=ai_detail,
                trend=_metric_trend(ai_count),
                state="ok" if ai_count else "warn",
                target_panel="ai",
            ),
        )
        if self._connector_hook_event_cache_enabled:
            self._overview_metric_data_render_cache = metrics
        return metrics

    @contextmanager
    def _connector_hook_event_render_cache(self):
        previous_enabled = self._connector_hook_event_cache_enabled
        previous_cache = self._recent_connector_hook_events_cache
        previous_scope_cache = self._recent_connector_hook_scope_cache
        previous_connector_cache = self._hook_event_connector_cache
        previous_decision_cache = self._hook_event_decision_cache
        previous_severity_cache = self._hook_event_severity_cache
        previous_metrics_cache = self._overview_metric_data_render_cache
        previous_rows_cache = self._overview_connector_rows_render_cache
        previous_counts_cache = self._overview_session_enforcement_counts_render_cache
        previous_stats_attempt = self._connector_hook_event_stats_attempted_version
        self._connector_hook_event_cache_enabled = True
        self._recent_connector_hook_events_cache = None
        self._recent_connector_hook_scope_cache = {}
        self._hook_event_connector_cache = {}
        self._hook_event_decision_cache = {}
        self._hook_event_severity_cache = {}
        self._overview_metric_data_render_cache = None
        self._overview_connector_rows_render_cache = None
        self._overview_session_enforcement_counts_render_cache = None
        self._connector_hook_event_stats_attempted_version = None
        try:
            yield
        finally:
            self._connector_hook_event_cache_enabled = previous_enabled
            self._recent_connector_hook_events_cache = previous_cache
            self._recent_connector_hook_scope_cache = previous_scope_cache
            self._hook_event_connector_cache = previous_connector_cache
            self._hook_event_decision_cache = previous_decision_cache
            self._hook_event_severity_cache = previous_severity_cache
            self._overview_metric_data_render_cache = previous_metrics_cache
            self._overview_connector_rows_render_cache = previous_rows_cache
            self._overview_session_enforcement_counts_render_cache = previous_counts_cache
            self._connector_hook_event_stats_attempted_version = previous_stats_attempt

    def _connector_health_for_metric(self, connector: str, *, use_single: bool) -> Any | None:
        """Live health row for a metric's connector scope."""

        health = self.overview_model.health
        if health is None:
            return None
        want = connector.strip().lower()
        for conn in health.connectors:
            if conn.name.strip().lower() == want:
                return conn
        if use_single and health.connector is not None:
            if not want or health.connector.name.strip().lower() == want:
                return health.connector
        return None

    def _overview_session_enforcement_counts(self) -> EnforcementCounts:
        """Persisted Overview enforcement counts independent of health.

        The historical method name is retained for compatibility with focused
        callers, but these values deliberately no longer follow a gateway
        session boundary.  Status and uptime remain health-derived; audit and
        scan statistics remain stable when that health endpoint restarts or
        disappears.
        """

        if (
            self._connector_hook_event_cache_enabled
            and self._overview_session_enforcement_counts_render_cache is not None
        ):
            return self._overview_session_enforcement_counts_render_cache

        current = self.overview_model.enforcement
        scope = tuple(self._active_connector_names())
        total_scans = current.total_scans
        if self._read_snapshot is not None:
            total_scans = self._read_snapshot.session_scan_count
            loader = None
        elif self._read_repository is None:
            store = getattr(self.alerts_model, "store", None) or getattr(self.audit_model, "store", None)
            loader = getattr(store, "count_scan_results_since", None)
        else:
            loader = None
        if callable(loader):
            try:
                total_scans = int(loader(None))
            except Exception:  # noqa: BLE001 - retain the last known count.
                total_scans = current.total_scans
        if scope:
            _allow, active_alerts, _block, _newest = self._connector_hook_stats_for_connectors(
                scope
            )
        else:
            active_alerts = current.active_alerts
        # Connector hook stats count blocks apart from alerts, while the
        # Alerts tab lists blocks and scan alerts too; never show fewer
        # alerts here than that tab and the critical/high banner do.
        active_alerts = max(active_alerts, self.alerts_model.total_count())
        counts = EnforcementCounts(
            blocked_skills=current.blocked_skills,
            allowed_skills=current.allowed_skills,
            blocked_mcps=current.blocked_mcps,
            allowed_mcps=current.allowed_mcps,
            total_scans=total_scans,
            active_alerts=active_alerts,
        )
        if self._connector_hook_event_cache_enabled:
            self._overview_session_enforcement_counts_render_cache = counts
        return counts

    @staticmethod
    def _event_count_key(event: Any) -> tuple[str, ...]:
        event_id = str(getattr(event, "id", "") or "").strip()
        if event_id:
            return ("id", event_id)
        timestamp = getattr(event, "timestamp", None)
        timestamp_key = timestamp.isoformat() if isinstance(timestamp, datetime) else ""
        return (
            "event",
            timestamp_key,
            str(getattr(event, "action", "") or ""),
            str(getattr(event, "target", "") or ""),
            str(getattr(event, "details", "") or ""),
        )

    @staticmethod
    def _event_in_session(event: Any, since: datetime | None) -> bool:
        if since is None:
            return True
        ts = getattr(event, "timestamp", None)
        if not isinstance(ts, datetime):
            return False
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts >= since

    def _alert_severity_counts(self, connector: str = "") -> dict[str, int]:
        """Severity counts for the active Overview metric scope."""

        return self._alert_severity_counts_for_connectors((connector,) if connector else ())

    def _alert_severity_counts_for_connectors(self, connectors: Iterable[str] = ()) -> dict[str, int]:
        """Severity counts for a connector roster scope."""

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        scope = self._normalize_connector_scope(connectors)
        since = None
        seen: set[tuple[str, ...]] = set()
        if self.alerts_model is not None:
            for row in self.alerts_model.flat_rows():
                if row.kind == "scan_finding":
                    continue
                if not self._event_in_session(row.event, since):
                    continue
                if not self._cached_event_matches_scope(row.event, scope):
                    continue
                bucket = self._cached_event_metric_severity_bucket(row.event)
                if bucket in counts:
                    seen.add(self._event_count_key(row.event))
                    counts[bucket] += 1
        for event in self._supplemental_hook_finding_events(scope, since):
            key = self._event_count_key(event)
            if key in seen:
                continue
            bucket = self._cached_event_metric_severity_bucket(event)
            if bucket in counts:
                seen.add(key)
                counts[bucket] += 1
        return counts

    def _alerts_view_is_canonical(self) -> bool:
        """True when the Alerts model reads the audit store's alert view.

        That view already lists every hook block and rule finding once (a
        block that a finding explains is the finding row), so the Overview
        must count its rows and not add connector-hook rows on top: each
        block was counted twice (GAP-2088).
        """

        return self.alerts_model is not None and getattr(self.alerts_model, "store", None) is not None

    def _supplemental_hook_finding_events(self, scope: tuple[str, ...], since: datetime | None) -> list[Any]:
        """Hook rows that stand in for alerts when no alert view is loaded."""

        if self._alerts_view_is_canonical():
            return []
        return list(self._recent_hook_scope_summary(scope, since=since)["finding_events"])

    def _connector_alert_count(self, connector: str, hook_alerts: int) -> int:
        """ALERTS for one CONNECTORS row: what its Alerts scope lists (GAP-2089)."""

        if not self._alerts_view_is_canonical():
            return hook_alerts
        scope = (connector.strip().lower(),)
        return sum(
            1
            for row in self.alerts_model.flat_rows()
            if row.kind != "scan_finding" and self._cached_event_matches_scope(row.event, scope)
        )

    @staticmethod
    def _normalize_connector_scope(connectors: Iterable[str]) -> tuple[str, ...]:
        return tuple(connector.strip().lower() for connector in connectors if connector.strip())

    @staticmethod
    def _event_connector(event: Any) -> str:
        connector = str(getattr(event, "connector", "") or "").strip().lower()
        if connector:
            return connector
        structured = getattr(event, "structured", None)
        if isinstance(structured, dict):
            connector = str(structured.get("connector") or "").strip().lower()
            if connector:
                return connector
        return _parse_kv_details(getattr(event, "details", "") or "").get("connector", "").strip().lower()

    @staticmethod
    def _event_metric_severity_bucket(event: Any) -> str:
        bucket = _metric_severity_bucket(getattr(event, "severity", "") or "")
        if bucket in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return bucket
        if str(getattr(event, "action", "") or "").strip().lower() == "connector-hook":
            structured = getattr(event, "structured", None)
            if isinstance(structured, dict):
                structured_bucket = _metric_severity_bucket(str(structured.get("severity") or ""))
                if structured_bucket in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                    return structured_bucket
            detail_bucket = _metric_severity_bucket(
                _parse_kv_details(getattr(event, "details", "") or "").get("severity", "")
            )
            if detail_bucket in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                return detail_bucket
        return bucket

    @staticmethod
    def _event_matches_connector(event: Any, connector: str) -> bool:
        return DefenseClawTUI._event_matches_connectors(event, (connector,) if connector else ())

    @staticmethod
    def _event_matches_connectors(event: Any, connectors: Iterable[str]) -> bool:
        scope = DefenseClawTUI._normalize_connector_scope(connectors)
        if not scope:
            return True
        got = DefenseClawTUI._event_connector(event)
        return got in scope

    def _cached_event_connector(self, event: Any) -> str:
        if not self._connector_hook_event_cache_enabled:
            return self._event_connector(event)
        key = id(event)
        if key not in self._hook_event_connector_cache:
            self._hook_event_connector_cache[key] = self._event_connector(event)
        return self._hook_event_connector_cache[key]

    def _cached_event_metric_severity_bucket(self, event: Any) -> str:
        if not self._connector_hook_event_cache_enabled:
            return self._event_metric_severity_bucket(event)
        key = id(event)
        if key not in self._hook_event_severity_cache:
            self._hook_event_severity_cache[key] = self._event_metric_severity_bucket(event)
        return self._hook_event_severity_cache[key]

    def _cached_hook_decision(self, event: Any) -> str:
        if not self._connector_hook_event_cache_enabled:
            return self._hook_decision(event)
        key = id(event)
        if key not in self._hook_event_decision_cache:
            self._hook_event_decision_cache[key] = self._hook_decision(event)
        return self._hook_event_decision_cache[key]

    def _cached_event_matches_scope(self, event: Any, scope: Iterable[str]) -> bool:
        normalized = self._normalize_connector_scope(scope)
        if not normalized:
            return True
        got = self._cached_event_connector(event)
        return got in normalized

    @staticmethod
    def _hook_decision(event: Any) -> str:
        # A hook decision is a connector-hook row, or a hook_decision row
        # when that is its only local row (S8 R4, #1384).
        return hook_row_decision(
            getattr(event, "action", "") or CONNECTOR_HOOK_ACTION,
            getattr(event, "details", "") or "",
            getattr(event, "structured", None),
            getattr(event, "enforced", None),
        )

    def _connector_hook_event_stats(self) -> dict[str, dict[str, Any]]:
        """All-time connector-hook counts plus latest timestamps.

        The recent event window is intentionally capped for render speed and
        trend sparklines. These grouped totals power user-facing counters so a
        busy connector does not appear stuck at ``498`` just because the latest
        500 rows also include two old rows from another connector.
        """

        stats_ttl_seconds = 1.5
        stats: dict[str, dict[str, Any]] = {}
        aggregate_failed = False
        snapshot_rows = None
        if self._read_snapshot is not None:
            current_version: object | None = self._read_snapshot.data_version
            snapshot_rows = self._read_snapshot.connector_hook_stats
            loader = None
        elif self._read_repository is None:
            store = getattr(self.audit_model, "store", None) if self.audit_model is not None else None
            loader = getattr(store, "connector_hook_event_stats", None)
            version_loader = getattr(store, "audit_data_version", None)
            if hasattr(self, "_worker_audit_version_override"):
                current_version = self._worker_audit_version_override
            elif callable(version_loader):
                try:
                    current_version = version_loader()
                except Exception:  # noqa: BLE001 - an unavailable token only disables reuse.
                    current_version = None
            else:
                current_version = None
        else:
            # The repository owns the SQLite connection. Until its first
            # immutable snapshot arrives, fall back to recent in-memory rows.
            loader = None
            current_version = None

        cached = self._connector_hook_event_stats_cache
        if cached is not None:
            if (
                current_version is not None
                and current_version
                in (
                    self._connector_hook_event_stats_version,
                    self._connector_hook_event_stats_attempted_version,
                )
            ):
                return cached
            if (
                current_version is None
                and monotonic() - self._connector_hook_event_stats_loaded_at < stats_ttl_seconds
            ):
                return cached

        if snapshot_rows is not None:
            for row in snapshot_rows:
                calls = _coerce_nonnegative_int(row.calls)
                stats[row.connector] = {
                    "calls": calls,
                    "blocks": min(_coerce_nonnegative_int(row.blocks), calls),
                    "alerts": min(_coerce_nonnegative_int(row.alerts), calls),
                    "newest": _parse_timestamp(row.newest),
                }
        if callable(loader):
            self._connector_hook_event_stats_attempted_version = current_version
            try:
                raw_stats = loader() or {}
            except Exception:  # noqa: BLE001 - preserve authoritative last-good totals.
                raw_stats = {}
                aggregate_failed = True
            for raw_connector, raw in raw_stats.items():
                connector = str(raw_connector or "").strip().lower()
                if not connector or not isinstance(raw, dict):
                    continue
                calls = _coerce_nonnegative_int(raw.get("calls"))
                blocks = min(_coerce_nonnegative_int(raw.get("blocks")), calls)
                alerts = min(
                    _coerce_nonnegative_int(raw.get("alerts")),
                    max(calls - blocks, 0),
                )
                stats[connector] = {
                    "calls": calls,
                    "blocks": blocks,
                    "alerts": alerts,
                    "newest": _parse_timestamp(raw.get("newest")),
                }
        if aggregate_failed and self._connector_hook_event_stats_last_good is not None:
            stats = copy.deepcopy(self._connector_hook_event_stats_last_good)
        if not stats:
            for event in self._recent_connector_hook_events():
                connector = self._event_connector(event) or "__unattributed__"
                entry = stats.setdefault(
                    connector,
                    {"calls": 0, "blocks": 0, "alerts": 0, "newest": None},
                )
                entry["calls"] = int(entry["calls"]) + 1
                decision = self._hook_decision(event)
                if decision in {"block", "deny"}:
                    entry["blocks"] = int(entry["blocks"]) + 1
                elif decision in {"alert", "warn"}:
                    entry["alerts"] = int(entry["alerts"]) + 1
                ts = getattr(event, "timestamp", None)
                if isinstance(ts, datetime):
                    newest = entry.get("newest")
                    if newest is None or ts > newest:
                        entry["newest"] = ts
        if (snapshot_rows is not None or callable(loader)) and not aggregate_failed:
            # The source version is captured before the aggregate. A writer
            # racing this query therefore forces one more exact sample on the
            # next tick instead of allowing a possibly older result to latch.
            self._connector_hook_event_stats_last_good = copy.deepcopy(stats)
            self._connector_hook_event_stats_version = current_version
            self._overview_audit_version_cache = current_version
        self._connector_hook_event_stats_cache = stats
        self._connector_hook_event_stats_loaded_at = monotonic()
        return stats

    def _connector_hook_stats_for_connectors(
        self, connectors: Iterable[str] = (),
    ) -> tuple[int, int, int, datetime | None]:
        """Return ``(allow, alert, block, newest)`` for the connector scope."""

        scope = self._normalize_connector_scope(connectors)
        allow = alert = block = 0
        newest: datetime | None = None
        for connector, row in self._connector_hook_event_stats().items():
            if scope and connector not in scope:
                continue
            calls = _coerce_nonnegative_int(row.get("calls"))
            row_alerts = min(_coerce_nonnegative_int(row.get("alerts")), calls)
            row_blocks = min(_coerce_nonnegative_int(row.get("blocks")), calls)
            alert += row_alerts
            block += row_blocks
            allow += max(calls - row_alerts - row_blocks, 0)
            ts = row.get("newest")
            if isinstance(ts, datetime) and (newest is None or ts > newest):
                newest = ts
        return allow, alert, block, newest

    def _recent_hook_scope_summary(
        self,
        connectors: Iterable[str] = (),
        *,
        since: datetime | None = None,
    ) -> dict[str, Any]:
        """One-pass summary of recent connector-hook rows for an Overview scope."""

        scope = self._normalize_connector_scope(connectors)
        since_key = since.isoformat() if isinstance(since, datetime) else ""
        cache_key = (scope, since_key)
        if self._connector_hook_event_cache_enabled:
            cached = self._recent_connector_hook_scope_cache.get(cache_key)
            if cached is not None:
                return cached

        allow = alert = block = 0
        events_by_target: dict[str, int] = {}
        hook_timestamps: list[datetime] = []
        alert_events: list[Any] = []
        block_events: list[Any] = []
        finding_events: list[Any] = []
        for event in self._recent_connector_hook_events():
            if not self._event_in_session(event, since):
                continue
            if not self._cached_event_matches_scope(event, scope):
                continue
            ts = getattr(event, "timestamp", None)
            if isinstance(ts, datetime):
                hook_timestamps.append(ts)
            decision = self._cached_hook_decision(event)
            if decision == "allow":
                allow += 1
            elif decision in {"alert", "warn"}:
                alert += 1
                alert_events.append(event)
            elif decision in {"block", "deny"}:
                block += 1
                block_events.append(event)
            target = (getattr(event, "target", "") or "").strip()
            if target:
                events_by_target[target] = events_by_target.get(target, 0) + 1
            if decision in {"alert", "warn", "block"}:
                bucket = self._cached_event_metric_severity_bucket(event)
                if bucket in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                    finding_events.append(event)

        top_event = ""
        if events_by_target:
            top_event, _count = max(events_by_target.items(), key=lambda kv: kv[1])
        summary = {
            "allow": allow,
            "alert": alert,
            "block": block,
            "top_event": top_event,
            "hook_timestamps": hook_timestamps,
            "alert_events": alert_events,
            "block_events": block_events,
            "finding_events": finding_events,
        }
        if self._connector_hook_event_cache_enabled:
            self._recent_connector_hook_scope_cache[cache_key] = summary
        return summary

    @staticmethod
    def _is_block_event(event: Any) -> bool:
        action = (getattr(event, "action", "") or "").lower()
        if action == "connector-hook":
            return DefenseClawTUI._hook_decision(event) == "block"
        return action in {"block", "guardrail-block", "inspect-tool-block", "deny", "quarantine"}

    def _findings_metric_detail(
        self,
        critical: int,
        high: int,
        medium: int,
        low: int,
        *,
        connector: str = "",
        connectors: Iterable[str] = (),
    ) -> str:
        """Severity breakdown plus the top severity event target (if any).

        The breakdown is the primary signal; the top target gives one
        more piece of context (e.g. ``top: skill:foo H``) so users can
        glance at what kind of thing is firing alerts without opening
        the Alerts panel.
        """

        breakdown = _severity_breakdown_markup(critical, high, medium, low)
        if connector:
            target, severity_letter_src = self._top_finding_target(connector)
        elif self._normalize_connector_scope(connectors):
            target, severity_letter_src = self._top_finding_target_for_connectors(connectors)
        else:
            target, severity_letter_src = self._top_finding_target()
        if not target:
            return breakdown
        short_target = target if len(target) <= 18 else target[:17] + "…"
        sev_letter = (severity_letter_src or "")[:1] or "·"
        # ``short_target`` comes from raw audit events and may contain
        # bracket characters; escape before Rich parses the markup.
        return (
            f"{breakdown} · top: [{TOKENS.accent_cyan}]"
            f"{rich_escape(short_target)}[/] ({sev_letter})"
        )

    def _ai_agents_metric_detail(self, ai_box: Any) -> str:
        if not ai_box.rows:
            return ai_box.message or "no agents detected"
        vendors: dict[str, int] = {}
        for row in ai_box.rows:
            vendor = (row.vendor or "unknown").strip()
            vendors[vendor] = vendors.get(vendor, 0) + 1
        top_vendor, top_count = max(vendors.items(), key=lambda kv: kv[1])
        # Vendor strings come from arbitrary AI Discovery rows; escape.
        safe_vendor = rich_escape(top_vendor)
        if len(vendors) == 1:
            return (
                f"[{TOKENS.accent_violet}]{safe_vendor}[/] · {top_count} agent"
                + ("s" if top_count != 1 else "")
            )
        return (
            f"[{TOKENS.accent_violet}]{safe_vendor}[/] "
            f"x{top_count} · {len(vendors)} vendors"
        )

    def _connector_hook_breakdown(self, connector: str = "") -> tuple[int, int, int, str]:
        """Scan recent audit events for connector-hook action breakdown.

        Returns ``(allow, alert, block, top_event_name)`` where the top
        event is the most-frequent hook target (e.g. ``postToolUse``).
        Counts are derived from the ``action=<x>`` token embedded in the
        event details by ``logConnectorHookAudit``.

        When ``connector`` is non-empty the scan is restricted to events
        whose ``connector=<name>`` detail token matches (case-insensitive)
        — the per-connector split feeding the Overview tiles in
        multi-connector installs. The default empty value preserves the
        original aggregate behaviour for single-connector installs.
        """

        return self._connector_hook_breakdown_for_connectors((connector,) if connector else ())

    def _connector_hook_breakdown_for_connectors(
        self,
        connectors: Iterable[str] = (),
        *,
        since: datetime | None = None,
    ) -> tuple[int, int, int, str]:
        """Hook decision breakdown for a connector roster scope."""

        summary = self._recent_hook_scope_summary(connectors, since=since)
        return (
            int(summary["allow"]),
            int(summary["alert"]),
            int(summary["block"]),
            str(summary["top_event"]),
        )

    def _enforcement_connector_breakdown(self, connector: str) -> tuple[int, int, int]:
        """``(calls, alerts, blocks)`` for ``connector`` from the hook stream.

        Reuses :meth:`_connector_hook_breakdown` — the same connector-attributed
        source feeding the CONNECTORS table — so the ENFORCEMENT panel and the
        per-connector roster never disagree. ``calls`` is the total decisions
        (allow + alert + block) the connector's hooks produced.
        """

        return self._enforcement_scope_breakdown((connector,))

    def _proxy_only_scope(self, connectors: Iterable[str]) -> bool:
        """True when every connector in scope is guarded by the LLM proxy."""

        names = {str(name or "").strip().lower() for name in connectors} - {""}
        return bool(names) and names <= _PROXY_CONNECTORS

    def _enforcement_calls_label(self, connectors: Iterable[str]) -> str:
        """ENFORCEMENT row label: proxy connectors count inspections, not hooks."""

        scope = tuple(connectors) or (self.overview_model.active_connector_name(),)
        return "Inspections" if self._proxy_only_scope(scope) else "Hook calls"

    def _enforcement_scope_breakdown(self, connectors: Iterable[str]) -> tuple[int, int, int]:
        """Authoritative persisted ``(calls, alerts, blocks)`` for a scope."""

        allow, alert, block, _newest = self._connector_hook_stats_for_connectors(connectors)
        return allow + alert + block, alert, block

    _BLOCK_VERDICTS = frozenset({"block", "blocked", "deny", "denied", "quarantine", "quarantined"})
    _ALLOW_VERDICTS = frozenset({"allow", "allowed", "clean", "ok", "pass"})

    def _connector_scan_metrics(self, connector: str) -> dict[str, int] | None:
        """Per-connector Skills/MCPs/scan numbers from the aibom snapshot.

        Sourced from ``inventory_model.connector_snapshots`` — the per-connector
        ``aibom scan --connector`` results we already merge in multi-connector
        mode. Returns ``None`` when that connector hasn't been scanned yet so the
        ENFORCEMENT panel can show "scan pending" rather than a wrong number
        (and trigger a one-shot load). Skills/Plugins carry policy verdicts;
        MCPs only carry a count, so no blocked/allowed split is reported for them.
        """

        model = getattr(self, "inventory_model", None)
        snapshots = getattr(model, "connector_snapshots", ()) if model is not None else ()
        want = connector.strip().lower()
        snap = next((s for name, s in snapshots if name.strip().lower() == want), None)
        if snap is None:
            return None

        def _verdict(entity: object) -> str:
            return (getattr(entity, "verdict", "") or "").strip().lower()

        def _scanned(entity: object) -> bool:
            return bool(
                getattr(entity, "scan_target", "")
                or getattr(entity, "scan_findings", 0)
                or getattr(entity, "scan_severity", "")
            )

        skills = snap.skills
        plugins = snap.plugins
        return {
            "skills": len(skills),
            "skills_blocked": sum(1 for sk in skills if _verdict(sk) in self._BLOCK_VERDICTS),
            "skills_allowed": sum(1 for sk in skills if _verdict(sk) in self._ALLOW_VERDICTS),
            "plugins": len(plugins),
            "plugins_blocked": sum(1 for pl in plugins if _verdict(pl) in self._BLOCK_VERDICTS),
            "mcps": len(snap.mcps),
            "scanned": sum(1 for e in (*skills, *plugins) if _scanned(e)),
            "scannable": len(skills) + len(plugins),
        }

    def _request_enforcement_inventory(self, connector: str) -> None:
        """Kick off the per-connector inventory scan once for ENFORCEMENT.

        Only fires when a connector is selected, more than one connector is
        active, and no per-connector snapshot is loaded yet. Guarded so the
        Overview's render loop can call it idempotently without re-dispatching.
        """

        if (
            self._enforcement_inventory_requested
            or not connector
            or len(self._active_connector_names()) <= 1
            or getattr(self.inventory_model, "connector_snapshots", ())
        ):
            return
        self._enforcement_inventory_requested = True
        try:
            self.run_worker(self._load_inventory_model(), exclusive=False, thread=False)
        except Exception:  # noqa: BLE001 - outside a running app (tests) there's no worker; ignore.
            pass

    def _connector_policy_label(self, connector: str) -> str:
        """``<mode> · <rule pack>`` policy context for a connector.

        Surfaced in the SCANNERS box when a connector is selected so the
        operator sees *which* enforcement policy the (machine-wide) scanners
        apply for that connector. Empty when there's nothing to show.
        """

        cfg = self.overview_model.cfg
        if cfg is None or not connector:
            return ""
        mode = (dict(cfg.connector_modes).get(connector) or "").strip()
        pack = (dict(cfg.connector_packs).get(connector) or "").strip()
        return " · ".join(part for part in (mode, pack) if part)

    def _overview_connector_row(self, connector: str) -> ConnectorOverviewRow | None:
        """Return the rendered Overview row for ``connector`` if it is active."""

        want = (connector or "").strip().lower()
        if not want:
            return None
        for row in self._overview_connector_rows():
            if row.connector.strip().lower() == want:
                return row
        return None

    def _overview_cowork_rows(self) -> tuple[tuple[str, str], ...]:
        """The Cowork rows of ``defenseclaw status`` for CONFIGURATION, or ()."""

        return cowork_overview_rows(self.overview_model.cowork_status, home=str(Path.home()))

    def _connector_configuration_lines(self, connector: str) -> tuple[tuple[str, str], ...]:
        """Connector-scoped CONFIGURATION rows for the filtered Overview."""

        cfg = self.overview_model.cfg
        row = self._overview_connector_row(connector)
        mode = (row.mode if row else dict(cfg.connector_modes).get(connector, "")) if cfg else ""
        rule_pack = (row.rule_pack if row else dict(cfg.connector_packs).get(connector, "")) if cfg else ""
        status = (row.status if row else "") or "unknown"
        last_activity = (row.last_activity if row else "") or "none"
        disabled = bool(cfg and (cfg.connector_is_disabled(connector) or not cfg.guardrail_enabled))
        guardrail_state = "disabled" if disabled else "enabled"
        redaction = _v8_redaction_summary(self.overview_model.observability_status)
        if cfg and cfg.hilt_enabled:
            approval = f"ON (global min {cfg.hilt_min_severity or 'HIGH'})"
        else:
            approval = "OFF (global)"
        lines = [
            ("Connector", f"{friendly_connector_name(connector)} ({connector})"),
            ("Mode", mode or "?"),
            ("Rule pack", rule_pack or "default"),
            ("Guardrail", guardrail_state),
            ("Status", status),
            ("Last activity", last_activity),
            ("Redaction", redaction),
            ("Human approval", approval),
        ]
        if connector == "claudecode":
            cowork_status = getattr(self.overview_model, "cowork_status", None)
            if cowork_rows := cowork_overview_rows(cowork_status, home=str(Path.home())):
                lines.extend(cowork_rows)
            elif cowork := cowork_line(self.overview_model.health):
                lines.append(("Cowork", cowork))
        if cfg and cfg.environment:
            lines.append(("Environment", f"{cfg.environment} (global)"))
        return tuple(lines)

    def _active_connector_names(self) -> list[str]:
        """Names of every active connector when more than one is configured.

        Sourced from ``OverviewConfig.connector_modes`` (populated by the
        adapter from ``Config.active_connectors()``), so it is empty for
        the common single-connector install and the Overview tiles keep
        their original aggregate presentation untouched.
        """

        cfg = self.overview_model.cfg
        modes = list(cfg.connector_modes) if cfg else []
        if len(modes) <= 1:
            return []
        return [
            connector
            for connector, _mode in modes
            if connector
        ]

    def _connector_filter(self) -> str:
        """The active connector filter (``""`` = All connectors).

        Returns ``""`` for single-connector installs (nothing to filter) and
        for the multi-connector "All" landing state. When the operator has
        picked a connector via the chip it returns that name, clamped to a
        still-active connector (a torn-down connector silently falls back to
        All). This is the single source of truth honoured by the Overview
        tiles, the Alerts/Audit/Logs row filters, and the connector chip.
        """

        return connector_filter_svc.normalize_filter(
            self.connector_filter, self._active_connector_names()
        )

    def _set_connector_filter(self, connector: str) -> None:
        """Set the shared connector filter to ``connector`` (``""`` = All).

        8.13 pass 2: the catalog/inventory panels load *every* active connector
        up-front (merged, with a CONNECTOR column), so changing the filter only
        re-filters the already-loaded rows in-memory — no reload churn. The
        model-level ``connector`` is still pointed at the filtered connector
        (or the primary under All) so per-row actions (scan/info/install) target
        the right connector. The Alerts/Audit/Logs rows and Overview tiles read
        :meth:`_connector_filter` directly at render time.
        """

        connector = connector_filter_svc.normalize_filter(
            connector, self._active_connector_names()
        )
        self.connector_filter = connector
        focus_enabled = bool(connector)
        action_connector = connector or self.overview_model.active_connector_name()
        for model in (
            self.skills_model,
            self.mcps_model,
            self.plugins_model,
            self.tools_model,
            self.inventory_model,
        ):
            try:
                # Keep action intents (scan/info/install) pointed at the
                # filtered connector; under All they target the primary.
                model.set_connector(action_connector)
            except AttributeError:
                pass
            if hasattr(model, "connector_focus_enabled"):
                model.connector_focus_enabled = focus_enabled
        # The status bar and the Alerts tab badge count the alerts in this
        # scope, so both change as the scope is picked (GAP-2441).
        multi = len(self._active_connector_names()) > 1
        self.alerts_model.set_connector_filter(connector if multi else "")
        if connector:
            friendly = friendly_connector_name(connector)
            self._set_status(f"Filtered to {friendly} ({connector}).")
        else:
            self._set_status("Showing all connectors.")
        # Keep connector-chip clicks responsive: the active panel syncs its
        # model filters during render, and hidden panels sync when opened.
        # Eagerly refiltering Logs/Audit/catalog data here made an Overview
        # chip click pay for every table in the app.
        overview_active = self.active_panel == "overview" and not self.help_open
        if overview_active:
            self._render_overview_scope_indicator()
            self._update_tab_labels()
            self._schedule_overview_deferred_render()
            return
        self._render_chrome()

    def _sync_catalog_connector_filters(self) -> None:
        """Push the shared connector filter + column flag to catalog/inventory.

        Mirrors :meth:`_sync_signal_connector_filters`: in a multi-connector
        install the merged rows show a CONNECTOR column and narrow to the
        active filter; single-connector installs reset to "All / no column"
        so the original presentation is untouched. Cheap + idempotent (the
        model setters early-return when unchanged), so it is safe per render.
        """

        multi = len(self._active_connector_names()) > 1
        selected = self._connector_filter()
        for model in (
            self.skills_model,
            self.mcps_model,
            self.plugins_model,
            self.tools_model,
            self.inventory_model,
        ):
            if hasattr(model, "show_connector_column"):
                model.show_connector_column = multi
            if hasattr(model, "set_connector_filter"):
                model.set_connector_filter(selected if multi else "")

    def _connector_chip_text(self) -> str:
        """Rich-markup connector filter chip, or ``""`` for ≤1 connector.

        Renders ``Connector: [All] antigravity codex`` with the active
        segment highlighted, plus a hint that ``m`` cycles the filter. Shown
        at the top of every filterable pane so the operator always knows the
        current scope and how to change it.

        E1: as it builds the markup it also records each segment's visible
        column span in ``self._chip_click_segments`` so a mouse click on the
        chip can be resolved back to a connector (see
        :meth:`_handle_body_chip_click`) without the crash-prone ``@click``
        action-link markup. Labels are plain ASCII and the style tags are
        zero-width, so the visible column == character offset.
        """

        self._chip_click_segments = []
        segments = connector_filter_svc.chip_segments(
            self._connector_filter(), self._active_connector_names()
        )
        if not segments:
            return ""
        cfg = self.overview_model.cfg
        rendered: list[str] = []
        click_segments: list[tuple[int, int, str]] = []
        # The chip line starts with the literal "Connector: " label.
        col = len("Connector: ")
        for index, (label, is_active) in enumerate(segments):
            if index > 0:
                col += 2  # the "  " join between rendered segments
            disabled = cfg is not None and cfg.connector_is_disabled(label)
            text = f"{label} (off)" if disabled else label
            escaped_text = rich_escape(text)
            if is_active:
                rendered.append(
                    f"[{TOKENS.surface_base} on {TOKENS.accent_cyan}] {escaped_text} [/]"
                )
                visible = f" {text} "
            elif disabled:
                rendered.append(f"[{TOKENS.text_muted}]{escaped_text}[/]")
                visible = text
            else:
                rendered.append(f"[{TOKENS.text_secondary}]{escaped_text}[/]")
                visible = text
            value = "" if label == connector_filter_svc.ALL_LABEL else label
            click_segments.append((col, col + len(visible), value))
            col += len(visible)
        self._chip_click_segments = click_segments
        chip = "  ".join(rendered)
        return (
            f"[{TOKENS.text_secondary}]Connector:[/] {chip}  "
            f"[{TOKENS.text_muted}](press [bold]m[/] to filter)[/]\n\n"
        )

    def _overview_connector_scope_text(self) -> str:
        """Compact Overview connector scope label.

        Overview is the expensive dashboard path, so it avoids the full
        clickable connector chip used by table panes. Operators can still
        change scope with ``m``, which opens the connector picker.
        """

        self._chip_click_segments = []
        if len(self._active_connector_names()) <= 1:
            return ""
        selected = self._connector_filter()
        label = (
            f"{friendly_connector_name(selected)} ({selected})"
            if selected
            else "All connectors"
        )
        return (
            f"[{TOKENS.text_secondary}]Connector scope:[/] "
            f"[{TOKENS.accent_cyan} bold]{rich_escape(label)}[/]  "
            f"[{TOKENS.text_muted}](press [bold]m[/] to switch)[/]\n\n"
        )

    def _schedule_overview_deferred_render(self) -> None:
        """Debounce expensive Overview repaints after connector-scope changes."""

        self._overview_deferred_render_token += 1
        token = self._overview_deferred_render_token

        def render_if_current() -> None:
            if token != self._overview_deferred_render_token:
                return
            if self.active_panel != "overview" or self.help_open or len(self.screen_stack) > 1:
                return
            self._schedule_active_panel_refresh("connector-filter")

        self.set_timer(0.2, render_if_current)

    def _schedule_overview_sampled_refresh(
        self,
        *,
        delay: float = 0.25,
        allow_scrolled: bool = False,
    ) -> None:
        """Refresh Overview on an interval without colliding with interaction."""

        if self._overview_sampled_refresh_scheduled:
            return
        if not self._overview_sampled_refresh_allowed(allow_scrolled=allow_scrolled):
            return
        self._overview_sampled_refresh_scheduled = True

        def refresh_if_still_allowed() -> None:
            self._overview_sampled_refresh_scheduled = False
            if not self._overview_sampled_refresh_allowed(allow_scrolled=allow_scrolled):
                return
            self._schedule_active_panel_refresh("overview-sample")

        self.set_timer(delay, refresh_if_still_allowed)

    def _schedule_active_panel_refresh(self, reason: str = "") -> int:
        """Invalidate/coalesce the active panel through the deferred pipeline.

        External config refresh can call this after installing its new config
        generation. The render generation is intentionally independent of the
        config generation: whichever config update wins simply schedules the
        latest immutable panel snapshot, and older work is discarded here.
        """

        if getattr(self, "_app_shutting_down", False):
            return self._panel_render_generation
        panel = self.active_panel
        passive = reason in {
            "overview-sample",
            "periodic-audit",
            "signal-data",
        }
        if passive and (
            panel in self._panel_render_queued
            or panel in self._panel_render_running
            or panel in self._panel_render_pending
        ):
            self._panel_passive_refresh_pending.add(panel)
            return self._panel_render_generation
        self._panel_render_generation += 1
        generation = self._panel_render_generation
        self._queue_deferred_panel_render(panel, generation)
        return generation

    def _invalidate_panel_render_generation(self, panel: str) -> None:
        """Make any in-flight snapshot for *panel* stale after live input."""

        if getattr(self, "_app_shutting_down", False):
            return
        self._panel_render_generation += 1
        self._panel_render_queued.pop(panel, None)
        self._panel_render_pending.pop(panel, None)
        self._panel_passive_refresh_pending.discard(panel)

    def _handle_setup_section_nav_click(self, x: int, y: int) -> bool:
        """Clicks on the config breadcrumb's ``◂ prev | next ▸``."""

        if (
            self.active_panel != "setup"
            or self.help_open
            or self._setup_view() != "config"
            or y != 0
        ):
            return False
        try:
            first = Text.from_markup(self.body_text.split("\n", 1)[0]).plain
        except Exception:  # noqa: BLE001 - malformed markup: no click target
            return False
        start = first.rfind(_SETUP_SECTION_NAV)
        if start < 0 or not start <= x < start + len(_SETUP_SECTION_NAV):
            return False
        divider = start + _SETUP_SECTION_NAV.index("|")
        self._move_setup_section(-1 if x < divider else 1)
        self._render_chrome()
        return True

    def _handle_body_chip_click(self, x: int, y: int) -> bool:
        """Resolve a click on the ``#body`` Static to a connector chip action.

        E1: returns True (and applies the filter) when ``(x, y)`` lands on a
        chip segment of the connector chip. The clicked line is validated by
        content — its plain text must begin with ``Connector:`` — so a click on
        any other body line is ignored regardless of the chip's line offset
        (it is line 0 on catalog/signal panes but follows a header elsewhere,
        e.g. Inventory). A click on the chip line but outside a labelled
        segment (the trailing hint) opens the filter picker as a fallback.
        """

        if self._handle_nav_switcher_click(x, y):
            return True
        if self._handle_setup_section_nav_click(x, y):
            return True
        segments = self._chip_click_segments
        if not segments:
            return False
        lines = self.body_text.split("\n")
        if y < 0 or y >= len(lines):
            return False
        plain = re.sub(r"\[/?[^\[\]]*\]", "", lines[y])
        if not plain.startswith("Connector:") and not self._overview_chip_visual_line(y):
            return False
        for start, end, value in segments:
            if start <= x < end:
                self._set_connector_filter(value)
                return True
        # On the chip line but between/after segments — offer the picker so the
        # click is never a dead no-op.
        if len(self._active_connector_names()) > 1:
            self.run_worker(self._open_mode_picker(), exclusive=False, thread=False)
            return True
        return False

    def _overview_chip_visual_line(self, y: int) -> bool:
        """True when ``y`` is the rendered Overview connector-chip line."""

        if self.active_panel != "overview" or self.help_open:
            return False
        try:
            if self.query_one("#body-scroll", VerticalScroll).scroll_y > 0:
                return False
        except NoMatches:
            pass
        # ``_overview_renderable`` paints the logo, the tagline, and
        # one spacer before the connector chip. The fallback ``body_text`` has
        # a different line layout, so content validation alone misses clicks on
        # the visible chip.
        try:
            body_width = self.query_one("#body", Static).content_region.width
        except NoMatches:
            body_width = _DEFENSECLAW_LOGO_WIDTH
        return y == _overview_banner_lines(body_width) + 2

    def _sync_signal_connector_filters(self) -> None:
        """Push the shared connector filter + column flag to the signal panes.

        Idempotent and cheap (the model setters early-return when unchanged),
        so it is safe to call on every render. In a single-connector install
        this resets the panes to "All / no column", preserving the original
        presentation.
        """

        multi = len(self._active_connector_names()) > 1
        selected = self._connector_filter()
        for model in (self.alerts_model, self.audit_model, self.logs_model):
            model.show_connector_column = multi
            model.set_connector_filter(selected if multi else "")

    def _multi_connector_tile_details(self) -> tuple[str, str]:
        """Per-connector split lines for the Hook Calls and Blocks tiles.

        Returns ``(calls_detail, blocks_detail)``. Each active connector is
        scored independently via the persisted grouped aggregate so the
        single tile row stays intact (D1=B) while the detail sub-line
        attributes complete activity to the right connector — e.g.
        ``codex 15 · cursor 10 · 2 with no calls``. ``blocks_detail`` lists
        only connectors that actually blocked something. Returns ``("", "")``
        when fewer than two connectors are active, leaving the
        single-connector detail lines unchanged.
        """

        connectors = self._active_connector_names()
        if not connectors:
            return "", ""
        # Busiest connectors first, with their hook-call totals; idle ones
        # are counted, not listed ("persisted amp a0 w0 b0 · persist…" named
        # only the first of nine connectors; GAP-1545).
        calls: list[tuple[int, str]] = []
        block_parts: list[str] = []
        for connector in connectors:
            allow, alert, block, _newest = self._connector_hook_stats_for_connectors(
                (connector,)
            )
            calls.append((allow + alert + block, connector))
            if block:
                block_parts.append(
                    f"[{TOKENS.accent_cyan}]{connector}[/] [{TOKENS.accent_red}]{block}[/]"
                )
        busy = sorted((item for item in calls if item[0]), key=lambda item: (-item[0], item[1]))
        call_parts = [f"[{TOKENS.accent_cyan}]{name}[/] {total}" for total, name in busy]
        idle = len(calls) - len(busy)
        if idle:
            # Not "idle": the Agent row uses that for an agent that is not
            # open, so one word meant two things on one screen (GAP-2005).
            call_parts.append(f"[{TOKENS.text_muted}]{idle} with no calls[/]")
        return " · ".join(call_parts), " · ".join(block_parts)

    def _connector_status_map(self) -> dict[str, str]:
        """Map of ``connector_name_lower -> live state`` from ``/health``.

        Sourced from the gateway's ``connectors[]`` array (parsed into
        ``HealthSnapshot.connectors``). Empty when the gateway predates the
        array, in which case the Overview table falls back to the gateway
        state for every connector (they share one process).
        """

        health = self.overview_model.health
        out: dict[str, str] = {}
        if health is not None:
            for conn in health.connectors:
                if conn.name:
                    out[conn.name.strip().lower()] = self.overview_model._effective_connector_runtime(conn)[0]
            if not out and health.connector is not None and health.connector.name:
                out[health.connector.name.strip().lower()] = self.overview_model._effective_connector_runtime(
                    health.connector
                )[0]
        return out

    def _connector_last_activity(
        self,
        connector: str,
        *,
        health_row: ConnectorHealth | None = None,
    ) -> datetime | None:
        """Most recent live or audit timestamp attributed to ``connector``.

        New gateways publish ``last_activity_at`` alongside their live hook
        counters. Older gateways omit it, so the grouped audit timestamp
        remains the compatibility fallback even when live counters exist.
        """

        want = connector.strip().lower()
        stats_newest = self._connector_hook_event_stats().get(want, {}).get("newest")
        persisted = stats_newest if isinstance(stats_newest, datetime) else None
        live = _parse_timestamp(health_row.last_activity_at) if health_row is not None else None
        if persisted is None:
            return live
        if live is None:
            return persisted
        return max(persisted, live)

    def _overview_connector_rows(self) -> list[ConnectorOverviewRow]:
        """Per-connector rows for the Overview CONNECTORS table.

        One row per active connector with its effective mode + rule pack
        (config), live status (``/health`` connectors[] or a gateway-state
        fallback), last activity, and CALLS/BLOCKS/ALERTS counts derived from
        the audit store. Empty for single-connector installs.
        """

        if (
            self._connector_hook_event_cache_enabled
            and self._overview_connector_rows_render_cache is not None
        ):
            return self._overview_connector_rows_render_cache

        cfg = self.overview_model.cfg
        if cfg is None or len(cfg.connector_modes) <= 1:
            rows: list[ConnectorOverviewRow] = []
            if self._connector_hook_event_cache_enabled:
                self._overview_connector_rows_render_cache = rows
            return rows
        packs = dict(cfg.connector_packs)
        status_map = self._connector_status_map()
        # Fallback status when the gateway doesn't expose connectors[] yet:
        # the gateway runs every connector in one process, so the gateway
        # state stands in for each connector.
        gateway_state = self.overview_model.gateway_availability().state
        fallback_status = "active" if gateway_state.strip().lower() == "running" else gateway_state
        now = datetime.now(timezone.utc)
        rows: list[ConnectorOverviewRow] = []
        for connector, mode in cfg.connector_modes:
            if not connector:
                continue
            health_row = self._connector_health_for_metric(connector, use_single=True)
            allow, hook_alerts, blocks, _newest = self._connector_hook_stats_for_connectors(
                (connector,)
            )
            calls = allow + hook_alerts + blocks
            alerts = self._connector_alert_count(connector, hook_alerts)
            last = self._connector_last_activity(
                connector,
                health_row=health_row,
            )
            # A guardrail-disabled connector keeps its historical counts (so
            # the row still tells the story) but its STATUS is forced to
            # "disabled" — the gateway drops it from connectors[], so without
            # this override it would inherit the running gateway state and
            # look active.
            if cfg.connector_is_disabled(connector):
                status = "disabled"
            elif self.overview_model.gateway_down():
                # connectors[] in the last /health kept every row a green
                # "running" with the gateway stopped (GAP-2586).
                status = "offline (gateway not running)"
            elif connector.strip().lower() == "opencode" and connector.strip().lower() not in status_map:
                # A running gateway is not proof that OpenCode loaded its
                # managed plugin. Older/malformed health without an OpenCode
                # row therefore stays unverified instead of inheriting the
                # process-wide green state.
                status = "degraded"
            else:
                status = status_map.get(connector.strip().lower(), fallback_status) or "unknown"
            rows.append(
                ConnectorOverviewRow(
                    connector=connector,
                    mode=mode or "",
                    rule_pack=(packs.get(connector) or "").strip(),
                    last_activity=_relative_time_label(last, now),
                    calls=calls,
                    blocks=blocks,
                    alerts=alerts,
                    status=status,
                    last_activity_at=last,
                )
            )
        if self._connector_hook_event_cache_enabled:
            self._overview_connector_rows_render_cache = rows
        return rows

    def _overview_connector_rows_signature(self) -> tuple[object, ...]:
        """Stable fingerprint for real CONNECTORS table data changes."""

        rows = self._overview_connector_rows()
        now = datetime.now(timezone.utc)
        return tuple(
            (
                row.connector,
                row.mode,
                row.rule_pack,
                _activity_timestamp_key(row.last_activity_at),
                _activity_refresh_bucket(row.last_activity_at, now),
                row.calls,
                row.blocks,
                row.alerts,
                row.status,
            )
            for row in rows
        )

    def _overview_connector_rows_changed_since_render(self) -> bool:
        """True when the lower CONNECTORS table has new non-clock data."""

        if self._connector_hook_event_cache_enabled:
            signature = self._overview_connector_rows_signature()
        else:
            with self._connector_hook_event_render_cache():
                signature = self._overview_connector_rows_signature()
        return signature != self._overview_connector_rows_signature_cache

    def _overview_live_data_signature(self) -> tuple[object, ...]:
        """Fingerprint every live value shared across the Overview surfaces.

        CONNECTORS, ENFORCEMENT, and the large metric tiles are rendered from
        one sampled generation. Keeping their source values in a single
        signature prevents one surface from advancing while another remains
        stale, without adding any hook-triggered polling.
        """

        counts = self._overview_session_enforcement_counts()
        metrics = self._overview_metric_data()
        selected = self._connector_filter()
        scope = (selected,) if selected else tuple(self._active_connector_names())
        enforcement = self._enforcement_scope_breakdown(scope)
        return (
            self._overview_connector_rows_signature(),
            enforcement,
            (
                counts.active_alerts,
                counts.total_scans,
                counts.blocked_skills,
                counts.allowed_skills,
                counts.blocked_mcps,
                counts.allowed_mcps,
            ),
            tuple(
                (
                    metric.key,
                    metric.label,
                    metric.value,
                    metric.value_text,
                    metric.detail,
                    metric.state,
                )
                for metric in metrics
            ),
        )

    def _overview_live_data_changed_since_render(self) -> bool:
        """Whether a sampled Overview value or age bucket has advanced."""

        if self._connector_hook_event_cache_enabled:
            signature = self._overview_live_data_signature()
        else:
            with self._connector_hook_event_render_cache():
                signature = self._overview_live_data_signature()
        return signature != self._overview_live_data_signature_cache

    def _hook_event_timestamps(self, connector: str = "") -> list[datetime]:
        """Timestamps of recent connector-hook audit events.

        The bounded series feeds only the sparkline.  Authoritative numeric
        totals come from :meth:`_connector_hook_event_stats`.
        """

        return self._hook_event_timestamps_for_connectors((connector,) if connector else ())

    def _hook_event_timestamps_for_connectors(self, connectors: Iterable[str] = ()) -> list[datetime]:
        """Timestamps of recent connector-hook audit events for a roster scope."""

        return list(self._recent_hook_scope_summary(connectors)["hook_timestamps"])

    def _recent_connector_hook_events(self) -> list[Any]:
        """Recent connector-hook events, bypassing the Audit panel's noise filter."""

        if self._connector_hook_event_cache_enabled and self._recent_connector_hook_events_cache is not None:
            return self._recent_connector_hook_events_cache
        if self._read_snapshot is not None:
            events = list(self._read_snapshot.connector_hook_events)
        else:
            events = []
        if self.audit_model is None:
            if self._connector_hook_event_cache_enabled:
                self._recent_connector_hook_events_cache = []
            return []
        if self._read_repository is None:
            store = getattr(self.audit_model, "store", None)
            loader = getattr(store, "list_connector_hook_event_summaries", None)
            if callable(loader):
                try:
                    events = list(loader(500))
                except Exception:  # noqa: BLE001 - metric tiles should degrade to cached panel rows.
                    events = []
        if not events:
            # A synthetic Stop pairs its hook_decision row but is not a
            # counted decision itself.
            events = [
                event
                for event in count_once_hook_rows(
                    event
                    for event in self.audit_model.items
                    if getattr(event, "action", "") in {*CONNECTOR_HOOK_PAIR_ACTIONS, HOOK_DECISION_ACTION}
                )
                if getattr(event, "action", "") != CONNECTOR_HOOK_SYNTHETIC_ACTION
            ]

        def sort_key(event: Any) -> datetime:
            ts = getattr(event, "timestamp", None)
            if not isinstance(ts, datetime):
                return datetime.min.replace(tzinfo=timezone.utc)
            if ts.tzinfo is None:
                return ts.replace(tzinfo=timezone.utc)
            return ts

        events = sorted(events, key=sort_key)
        if self._connector_hook_event_cache_enabled:
            self._recent_connector_hook_events_cache = events
        return events

    def _recent_block_events(self, connector: str = "") -> list[Any]:
        """Recent block/deny events, including unfiltered connector-hook blocks."""

        return self._recent_block_events_for_connectors((connector,) if connector else ())

    def _recent_block_events_for_connectors(self, connectors: Iterable[str] = ()) -> list[Any]:
        """Recent block/deny events for a connector roster scope."""

        scope = self._normalize_connector_scope(connectors)
        since = None
        events: list[Any] = list(self._recent_hook_scope_summary(scope, since=since)["block_events"])
        if self._read_snapshot is not None:
            events.extend(self._read_snapshot.audit_events)
        elif self.audit_model is not None:
            events.extend(self.audit_model.items)
        out: list[Any] = []
        seen: set[str] = set()
        for event in events:
            key = str(getattr(event, "id", "") or id(event))
            if key in seen:
                continue
            seen.add(key)
            if not self._event_in_session(event, since):
                continue
            if not self._cached_event_matches_scope(event, scope):
                continue
            if self._is_block_event(event):
                out.append(event)
        return out[-200:]

    def _block_event_timestamps(self, connector: str = "") -> list[datetime]:
        """Timestamps of recent block / deny / quarantine audit events."""

        return self._block_event_timestamps_for_connectors((connector,) if connector else ())

    def _block_event_timestamps_for_connectors(self, connectors: Iterable[str] = ()) -> list[datetime]:
        """Timestamps of recent block / deny / quarantine events for a roster scope."""

        return [
            event.timestamp
            for event in self._recent_block_events_for_connectors(connectors)
            if event.timestamp is not None
        ]

    def _finding_event_timestamps(self, connector: str = "") -> list[datetime]:
        """Timestamps of recent severity-bearing alert events."""

        return self._finding_event_timestamps_for_connectors((connector,) if connector else ())

    def _finding_event_timestamps_for_connectors(self, connectors: Iterable[str] = ()) -> list[datetime]:
        """Timestamps of recent severity-bearing alert events for a roster scope."""

        if self.alerts_model is None:
            alert_events: list[Any] = []
        else:
            alert_events = list(self.alerts_model.audit_events)
        scope = self._normalize_connector_scope(connectors)
        since = None
        stamps: list[datetime] = []
        seen: set[tuple[str, ...]] = set()
        for event in alert_events:
            if (
                event.timestamp is not None
                and self._event_in_session(event, since)
                and self._cached_event_matches_scope(event, scope)
                and self._cached_event_metric_severity_bucket(event) in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
            ):
                stamps.append(event.timestamp)
                seen.add(self._event_count_key(event))
        for event in self._supplemental_hook_finding_events(scope, since):
            key = self._event_count_key(event)
            if key in seen:
                continue
            if self._cached_event_metric_severity_bucket(event) not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                continue
            if event.timestamp is not None:
                stamps.append(event.timestamp)
                seen.add(key)
        return stamps

    def _scan_event_timestamps(self) -> list[datetime]:
        """Timestamps of recent scan / finding audit events."""

        if self._read_snapshot is not None:
            audit_events = self._read_snapshot.audit_events
        elif self.audit_model is not None:
            audit_events = self.audit_model.items
        else:
            return []
        since = None
        stamps: list[datetime] = []
        for event in audit_events:
            action = (event.action or "").lower()
            if (
                ("scan" in action or "finding" in action)
                and event.timestamp is not None
                and self._event_in_session(event, since)
            ):
                stamps.append(event.timestamp)
        return stamps

    def _metric_history(self, timestamps: Iterable[datetime]) -> tuple[float, ...]:
        """Build a per-tile time-bucketed sparkline from event timestamps.

        Anchored on the current wall clock so the rightmost bars are the
        most recent buckets; empty windows render as a flat baseline.
        """

        return _event_histogram(timestamps, now=datetime.now(timezone.utc))

    def _top_block_target(self, connector: str = "") -> tuple[str, int]:
        """Most-frequently blocked audit target across recent events."""

        return self._top_block_target_for_connectors((connector,) if connector else ())

    def _top_block_target_for_connectors(self, connectors: Iterable[str] = ()) -> tuple[str, int]:
        """Most-frequently blocked audit target for a connector roster scope."""

        blocked: dict[str, int] = {}
        for event in self._recent_block_events_for_connectors(connectors):
            target = (event.target or "").strip() or "(unknown)"
            blocked[target] = blocked.get(target, 0) + 1
        if not blocked:
            return "", 0
        top, count = max(blocked.items(), key=lambda kv: kv[1])
        return top, count

    def _top_finding_target(self, connector: str = "") -> tuple[str, str]:
        """Highest-severity recent alert's target + severity letter."""

        return self._top_finding_target_for_connectors((connector,) if connector else ())

    def _top_finding_target_for_connectors(self, connectors: Iterable[str] = ()) -> tuple[str, str]:
        """Highest-severity recent alert target for a connector roster scope."""

        alert_events: list[Any] = [] if self.alerts_model is None else list(self.alerts_model.audit_events[-200:])
        scope = self._normalize_connector_scope(connectors)
        since = None
        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        best: tuple[int, str, str] = (0, "", "")
        seen: set[tuple[str, ...]] = set()

        def consider(event: Any) -> None:
            nonlocal best
            if not self._event_in_session(event, since):
                return
            if not self._cached_event_matches_scope(event, scope):
                return
            severity = self._cached_event_metric_severity_bucket(event)
            rank = severity_rank.get(severity, 0)
            if rank <= best[0]:
                return
            target = (event.target or "").strip() or "(unknown)"
            best = (rank, target, severity)

        for event in alert_events:
            seen.add(self._event_count_key(event))
            consider(event)
        for event in self._supplemental_hook_finding_events(scope, since):
            key = self._event_count_key(event)
            if key in seen:
                continue
            seen.add(key)
            consider(event)
        return best[1], best[2]

    @staticmethod
    def _compact_llm_provider(provider: str, model: str) -> str:
        """Short ``provider/model-tail`` label for tile details."""

        provider = (provider or "").strip().lower()
        model = (model or "").strip()
        if not provider and not model:
            return ""
        if not model:
            return provider
        # Trim long vendor-prefixed model ids (e.g. ``us.anthropic.claude-3-5-haiku-20241022-v1:0``)
        tail = model.split(".")[-1].split(":")[0]
        if len(tail) > 18:
            tail = tail[:18] + "…"
        return f"{provider}·{tail}" if provider else tail

    @on(MetricTile.Clicked)
    def _on_metric_tile_clicked(self, event: MetricTile.Clicked) -> None:
        """Drill into the panel that backs the clicked tile."""

        event.stop()
        target = event.target_panel
        if not target:
            return
        # The Hook Calls tile drills into the Logs panel pre-filtered to
        # connector-hook events (OTEL stream + Hooks filter) so the click
        # lands directly on the hook calls the tile is counting.
        if event.key == "hook_calls" and target == "logs":
            self.logs_model.set_source("otel")
            self.logs_model.set_filter(FILTER_HOOKS)
        if target == self.active_panel:
            self._render_chrome()
            self._set_status("Logs filtered to connector hooks.")
            return
        self.action_switch_panel(target)
        if event.key == "hook_calls" and target == "logs":
            self._set_status("Opened Logs filtered to connector hooks.")
        else:
            self._set_status(f"Opened {target} (clicked {event.key} tile).")

    # ------------------------------------------------------------------
    # Command-progress strip — single source of truth for command lifecycle
    # ------------------------------------------------------------------
    #
    # The strip is a 5-row Vertical with three lines of content:
    #   row 1: <icon> <label>          <duration> [✕ Cancel]
    #   row 2: live snippet / final summary / error reason
    #   row 3: state-specific hint (press A · q to dismiss · Ctrl+C cancel)
    #
    # State transitions are driven by:
    #   _strip_running(label)   on executor "start"
    #   _strip_output(line)     on each non-empty stdout/stderr line
    #   _strip_finished(...)    on executor "done"
    #   _strip_rejected(reason) on parse-error or already-running
    #   _strip_clear()          on q-dismiss
    #
    # Per user request:
    #   * a success hides itself after STRIP_SUCCESS_SECONDS (the hint says
    #     so) and leaves its result on the status line; the rest stay
    #     until the user presses q (GAP-2058)
    #   * snippet on success is a summary, not a raw last line
    #   * strip is hidden when the user is on the Activity panel (live
    #     stream is right there, the strip would be redundant)
    #   * the action button doubles as Cancel during running and Dismiss
    #     after a finish/rejection
    _SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")

    def _set_command_progress(self, state: str, label: str, *, progress: float | None = None) -> None:
        """Compatibility shim for the legacy lifecycle entrypoint.

        Older callers (and a couple of tests we haven't migrated yet)
        still invoke ``_set_command_progress`` directly. Forward to the
        state machine so we have one source of truth, ignoring the
        ``progress`` arg — the strip no longer renders a fake percent.
        """

        del progress
        normalized = state.lower().strip()
        if normalized == "running":
            self._strip_running(label)
        elif normalized == "success":
            self._strip_label = label or self._strip_label or "command"
            self._strip_finished(exit_code=0, duration=self._strip_frozen_duration or 0.0)
        elif normalized == "failure":
            self._strip_label = label or self._strip_label or "command"
            self._strip_finished(exit_code=1, duration=self._strip_frozen_duration or 0.0)
        elif normalized == "rejected":
            self._strip_rejected(label)
        else:
            self._strip_clear()

    def _hide_command_progress(self, *, force: bool = False) -> None:
        del force
        self._strip_clear()

    def _tick_command_strip(self) -> None:
        """Periodic tick: advance spinner glyph + live elapsed timer.

        Cheap no-op when the strip is idle. While a setup wizard is mid-run
        we also refresh the panel table so the per-row "running 12s..."
        badge counts up — `_periodic_refresh` is paused while a command
        is running, and without this poke the timer would freeze and look
        like a hang.

        Also drives toast expiry. Toast TTLs (4–8s) are short enough that
        piggy-backing on the existing 250ms strip tick keeps the visible
        list within ~250ms of the manager's notion of "now" without
        adding a second timer.
        """

        # Textual clears ``is_running`` before it dismantles the screen, but
        # an interval task may already be entering one final callback while
        # shutdown awaits widget removal. Stop at that lifecycle boundary so
        # the tick never queries a partially unmounted command strip. While
        # mounted, render failures still propagate and expose real DOM drift.
        if not self.is_running:
            return

        if self.toasts.tick():
            self._toasts_dirty = True
        if self._toasts_dirty:
            self._render_toasts()
        if self._strip_state != "running":
            return
        self._strip_spinner_tick = (self._strip_spinner_tick + 1) % len(self._SPINNER_FRAMES)
        self._render_command_strip()
        if (
            self.active_panel == "setup"
            and not self.first_run_model.active
            and self.setup_model.any_wizard_running()
        ):
            self._render_panel_table()
            self._refresh_hint()

    def _strip_running(self, label: str) -> None:
        """Enter the running state. Captures start time for live elapsed."""

        self._strip_state = "running"
        self._strip_label = label or "command"
        self._strip_started_at = monotonic()
        self._strip_frozen_duration = None
        self._strip_last_output = ""
        self._strip_output_lines = []
        self._strip_open_line = ("", False)
        self._strip_summary = ""
        self._strip_spinner_tick = 0
        self._render_command_strip()

    def _strip_output(self, line: str, *, continues: bool = False) -> None:
        """Record the most recent meaningful output line for live snippet.

        ``continues`` is the rest of the line recorded last, such as the
        mark after "restarting..." (GAP-2284): that line is replaced.
        """

        head, recorded = self._strip_open_line if continues else ("", False)
        line = head + line
        text = _strip_ansi(line).strip()
        self._strip_open_line = (line, bool(text))
        if not text:
            return
        self._strip_last_output = text
        if recorded and self._strip_output_lines:
            self._strip_output_lines[-1] = text
        elif len(self._strip_output_lines) < STRIP_OUTPUT_LINE_CAP:
            self._strip_output_lines.append(text)
        else:
            self._strip_open_line = (line, False)
        if self._strip_state == "running":
            self._render_command_strip()

    def _strip_finished(
        self, exit_code: int, duration: float, *, cancelled: bool = False
    ) -> None:
        """Move running → success/failure. A success hides itself after
        ``STRIP_SUCCESS_SECONDS``; a failure stays until dismissed."""

        self._strip_state = (
            "cancelled" if cancelled else ("success" if exit_code == 0 else "failure")
        )
        self._strip_frozen_duration = duration
        # Build a one-line summary: for success use the last output line if
        # it's short and looks like a result, otherwise just acknowledge
        # exit code; for failure show the last (likely error) line so the
        # user sees the actual reason without leaving the panel.
        result = self._strip_json_result_summary()
        if self._strip_state == "cancelled":
            self._strip_summary = "cancelled by operator"
        elif self._strip_state == "success":
            tail = self._strip_last_output
            result = result or command_result_summary(self._strip_label, self._strip_output_lines)
            if result:
                self._strip_summary = result
            elif (
                tail
                and len(tail) <= 120
                and not _is_bare_json_punctuation(tail)
                and not is_command_hint(tail)
                and not is_listing_detail(tail)
            ):
                self._strip_summary = tail
            else:
                self._strip_summary = "exit 0 · finished cleanly"
        else:
            tail = self._strip_last_output
            if _is_bare_json_punctuation(tail):
                tail = ""
            result = result or failure_result_summary(self._strip_label, self._strip_output_lines)
            self._strip_summary = result or tail or f"exit {exit_code} · no output captured"
        # Append a contextual "next thing to try" hint when we have a
        # confident suggestion (e.g. the readiness key after `setup
        # guardrail`). Empty string means "no hint" — skip the footer
        # rather than rendering an awkward dangling separator.
        label = self._strip_label or "command"
        hint = (
            ""
            if cancelled
            else suggested_next_action(label, exit_code, panel=self.active_panel, lines=self._strip_output_lines)
        )
        if hint:
            self._strip_summary = f"{self._strip_summary} · next: {hint}"
        # Fire a transient toast as well so operators on a different
        # panel still notice the result without having to switch back to
        # Activity. Strip is the persistent receipt; toast is the nudge.
        if cancelled:
            self.notify_toast("warn", f"{label} cancelled in {duration:.1f}s")
        elif exit_code == 0:
            self.notify_toast("success", f"{label} finished in {duration:.1f}s")
        else:
            failure_msg = f"{label} failed (exit {exit_code}) — {self._strip_summary}"
            if hint and f"next: {hint}" not in failure_msg:
                # Defensive: keep the toast self-contained when the
                # summary didn't already absorb the hint.
                failure_msg = f"{failure_msg} · next: {hint}"
            self.notify_toast("error", failure_msg)
        self._render_command_strip()
        if self._strip_state == "success":
            # The toast already announced the success; don't leave the receipt
            # over the next screen (it hides about five rows at 80x24).
            # Failures and cancellations stay until dismissed.
            token = object()
            self._strip_auto_hide_token = token
            try:
                self.set_timer(STRIP_SUCCESS_SECONDS, lambda: self._auto_hide_success_strip(token))
            except Exception:  # noqa: BLE001 - no timer before mount; the strip just stays.
                pass

    def _auto_hide_success_strip(self, token: object) -> None:
        if self._strip_state == "success" and getattr(self, "_strip_auto_hide_token", None) is token:
            # The result and its "next:" step stay readable on the status
            # line once the receipt goes (GAP-2058).
            done = f"Done: {self._strip_label} · {self._strip_summary}" if self._strip_summary else ""
            if done:
                # The status line cuts at its right edge, which took the
                # next step first at 80x24 (GAP-2133). Textual drops the last
                # cell of a line that fills the status row exactly, so leave one.
                done = _fit_keeping_next_step(done, max(24, self.size.width - 3))
            self._strip_clear()
            if done:
                self._set_status(done)

    def _strip_json_result_summary(self) -> str:
        """Readable result of a registry ``--json`` run, or "" (GAP-1681)."""

        if not self._strip_label.startswith("registry ") or not self._strip_output_lines:
            return ""
        return registry_result_summary("\n".join(self._strip_output_lines))

    def _strip_rejected(self, reason: str) -> None:
        """Strip enters rejected state for parse errors or busy-executor."""

        self._strip_state = "rejected"
        self._strip_label = "command rejected"
        self._strip_frozen_duration = None
        self._strip_last_output = ""
        self._strip_summary = reason or "command did not parse"
        self.notify_toast("warn", f"Rejected: {self._strip_summary}")
        self._render_command_strip()

    def _strip_clear(self) -> None:
        """Dismiss the strip and return to idle."""

        self._strip_state = "idle"
        self._strip_label = ""
        self._strip_started_at = 0.0
        self._strip_frozen_duration = None
        self._strip_last_output = ""
        self._strip_summary = ""
        self._render_command_strip()

    def notify_toast(self, level: ToastLevel, message: str) -> None:
        """Push a toast and re-render the stack.

        Mirrors the Go TUI's ``ToastManager.Push``: keep this the single
        funnel so every caller (executor finish, audit export, rerun,
        gateway-restart detector, …) gets the same eviction policy and
        TTL behaviour. Failures are swallowed because a toast that
        can't render must never block a real workflow.
        """

        try:
            self.toasts.push(level, message)
            self._toasts_dirty = True
            self._render_toasts()
        except Exception:  # noqa: BLE001 - cosmetic UI affordance
            pass

    def _render_toasts(self) -> None:
        """Sync the ToastStack widget with the current ToastManager queue."""

        try:
            stack = self.query_one("#toasts", ToastStack)
        except NoMatches:
            return
        stack.render_items(list(self.toasts.items))
        self._toasts_dirty = False

    def _render_command_strip(self) -> None:
        """Push current command-progress state into the DOM.

        Tolerates being invoked before the app is mounted (Textual raises
        ``ScreenStackError`` from ``query_one`` when there's no screen
        yet) and after the panel widget has been removed (``NoMatches``).
        Both cases are non-fatal — we just skip the render.
        """

        try:
            panel = self.query_one("#command-progress", Vertical)
        except Exception:  # noqa: BLE001 - DOM not mounted / panel removed
            return

        # Hide entirely on idle, OR when the user is already on the
        # Activity panel — the live stream there is the strip's content
        # in a richer form, so the strip is just clutter.
        hidden = self._strip_state == "idle" or self.active_panel == "activity"
        panel.set_class(hidden, "hidden")
        panel.display = not hidden
        if hidden:
            return

        # The #command-progress container can briefly exist without its child
        # widgets during a panel-switch re-render: Textual mounts the parent
        # before (re)attaching the composed children, and the 0.25s
        # _tick_command_strip timer can fire inside that window. The child
        # queries below would then raise NoMatches and take down the worker
        # (the parent guard above only covers the container). Probe the first
        # child up front and bail if the inner DOM isn't ready yet — the
        # children compose as one unit and this method is synchronous, so once
        # the probe resolves they all stay mounted for the rest of the render.
        # The next tick repaints cleanly once the DOM settles.
        try:
            self.query_one("#command-progress-icon", Static)
        except NoMatches:
            return

        panel.set_class(self._strip_state == "running", "running")
        panel.set_class(self._strip_state == "success", "success")
        panel.set_class(self._strip_state in {"failure", "cancelled"}, "failure")
        panel.set_class(self._strip_state == "rejected", "rejected")

        icon, icon_color, header_color = {
            "running": (self._SPINNER_FRAMES[self._strip_spinner_tick], TOKENS.accent_amber, TOKENS.accent_amber),
            "success": ("✓", TOKENS.accent_green, TOKENS.accent_green),
            "failure": ("✗", TOKENS.accent_red, TOKENS.accent_red),
            "cancelled": ("■", TOKENS.accent_amber, TOKENS.accent_amber),
            "rejected": ("✗", TOKENS.accent_red, TOKENS.accent_red),
        }.get(self._strip_state, (" ", TOKENS.text_secondary, TOKENS.text_primary))

        # The icon Static cycles through Unicode braille frames during
        # ``running`` (more reliable than Textual's LoadingIndicator in
        # cramped 1-row layouts) and shows a check/cross afterwards.
        self.query_one("#command-progress-icon", Static).update(f"[{icon_color} bold]{icon}[/]")
        self.query_one("#command-progress-label", Static).update(
            Text(self._strip_label, style=f"{header_color} bold")
        )

        # Elapsed-time tracker replaces the fake progress bar. The bar
        # was meaningless because the executor doesn't emit percent
        # complete; a live timer at least honestly tells the user how
        # long they've been waiting.
        if self._strip_state == "running":
            elapsed = max(0.0, monotonic() - self._strip_started_at)
            duration_text = _format_elapsed(elapsed)
        elif self._strip_frozen_duration is not None:
            duration_text = _format_elapsed(self._strip_frozen_duration)
        else:
            duration_text = ""
        self.query_one("#command-progress-duration", Static).update(
            f"[{TOKENS.text_secondary}]{duration_text}[/]" if duration_text else ""
        )

        action_button = self.query_one("#command-progress-action", Button)
        if self._strip_state == "running":
            action_button.label = "✕ Cancel"
        else:
            action_button.label = "✕ Dismiss"
        action_button.display = True

        # Snippet: live tail during running, summary afterwards.
        if self._strip_state == "running":
            snippet = self._strip_last_output or "started — waiting for output…"
            snippet_color = TOKENS.text_secondary
        elif self._strip_state == "success":
            snippet = self._strip_summary
            snippet_color = TOKENS.accent_green
        elif self._strip_state == "cancelled":
            snippet = self._strip_summary
            snippet_color = TOKENS.accent_amber
        else:
            snippet = self._strip_summary
            snippet_color = TOKENS.accent_red
        truncated = _truncate_for_strip(snippet, panel.size.width or 120)
        # ``truncated`` is live subprocess tail (``Selection [3]:`` etc.).
        # Render it as plain Text: rich_escape leaves ``[90m... a=b-c`` (an
        # SGR code whose ESC was lost) unescaped and Textual's markup parser
        # crashed the doctor run on it (GAP-1543).
        self.query_one("#command-progress-snippet", Static).update(Text(truncated, style=snippet_color))

        hint = {
            "running": "press A for live output  ·  Ctrl+C or click Cancel to stop",
            "success": f"press A for full output  ·  hides in {STRIP_SUCCESS_SECONDS:.0f}s  ·  q or Dismiss clears now",
            "failure": "press A for full output  ·  q or click Dismiss to clear",
            "cancelled": "press A for full output  ·  q or click Dismiss to clear",
            "rejected": "press : to retry  ·  q or click Dismiss to clear",
        }.get(self._strip_state, "")
        self.query_one("#command-progress-hint", Static).update(
            f"[{TOKENS.text_muted}]{hint}[/]"
        )

    @on(Button.Pressed, "#command-progress-action")
    def _on_command_strip_action(self, event: Button.Pressed) -> None:
        """The strip's action button doubles as Cancel and Dismiss."""

        event.stop()
        if self._strip_state == "running":
            self.action_cancel_or_quit()
        else:
            self._strip_clear()

    def _overview_renderable(self) -> RenderableType:
        """Build the multi-panel overview matching the Go TUI layout.

        Renders the ASCII banner, attention notices, a two-column grid of
        bordered Panels (Services + Configuration on the left; Enforcement,
        Scanners, and Doctor on the right), a full-width Discovered AI Agents
        panel, and a quick-action footer. Each panel uses its own accent color
        so sections are visually distinct instead of one cyan wall of text.
        ``self.body_text`` is still populated with the plain-text fallback so
        existing tests that grep substrings out of it keep passing.
        """

        service_cards = self.overview_model.service_cards()
        self.body_text = self._overview_body_text(service_cards)

        notices = self.overview_model.build_notices(connector=self._connector_filter())
        doctor = self.overview_model.doctor_box()
        ai_box = self.overview_model.ai_discovery_box()
        cfg = self.overview_model.cfg
        counts = self._overview_session_enforcement_counts()
        health = self.overview_model.health
        state_by_key = {card.key: card.state or "unknown" for card in service_cards}
        detail_by_key = {card.key: card.detail or card.last_error for card in service_cards}

        banner = _OverviewBanner(f"bold {TOKENS.accent_cyan}")
        uptime_suffix = ""
        # The last /health payload is kept while the gateway is down, so its
        # uptime would read "uptime=91s" frozen beside "gateway not running"
        # (GAP-2302). It reads "up 7m" like the SERVICES Gateway row and the
        # status bar, not "uptime=445s" (GAP-2360).
        if health is not None and health.uptime_ms and not self.overview_model.gateway_down():
            uptime_suffix = f"  up {format_duration(timedelta(milliseconds=health.uptime_ms))}"
        tagline = Text(
            f"  Enterprise AI Governance  v{__version__}{uptime_suffix}",
            style=f"italic {TOKENS.text_secondary}",
        )

        # Build the notice lines via ``Text.append`` rather than
        # ``Text.from_markup``: the icons (``[!]`` / ``[*]`` / ``[>]``)
        # and the literal ``[OK]`` would be parsed as style names ``!`` /
        # ``OK`` etc. and crash the overview the moment any notice is
        # emitted. ``notice.message`` also routinely includes bracketed
        # tokens (``[skill] missing scan``) — same crash class.
        notice_block: list[RenderableType] = []
        for notice in notices[:4]:
            if notice.level == "error":
                icon, color = "[!]", TOKENS.accent_red
            elif notice.level == "warn":
                icon, color = "[*]", TOKENS.accent_amber
            elif notice.level == "info":
                icon, color = "[>]", TOKENS.accent_blue
            else:
                icon, color = "[-]", TOKENS.accent_green
            # A grid so wrapped lines hang under the text, not under the icon
            # (GAP-2533). The Overview body scrolls, so keep the full action
            # visible on narrow terminals instead of cutting its last words.
            line = Table.grid(expand=True)
            line.add_column(no_wrap=True, width=len(icon) + 2)
            line.add_column(ratio=1, overflow="fold")
            line.add_row(Text.assemble(" ", (icon, f"{color} bold"), " "), Text(notice.message))
            notice_block.append(line)
        if not notice_block:
            quiet = Text(" ")
            review = self._overview_alert_review_notice()
            if review:
                quiet.append("[*]", style=f"{TOKENS.accent_amber} bold")
                quiet.append(" " + review)
            else:
                quiet.append("[OK]", style=f"{TOKENS.accent_green} bold")
                quiet.append(" Runtime signals are quiet.")
            notice_block.append(quiet)

        # Below 100 columns the card is too narrow for a detail column (it
        # folded "canonical destination plan loading" four letters a line),
        # so the detail goes under the state instead.
        narrow_services = self.size.width < 100
        # The detail column of the narrow layout: the card's inner width (as
        # for CONFIGURATION) minus the dot, the label and the grid padding.
        services_detail_width = max(20, (int(getattr(self.size, "width", 0) or 0) - 8) // 2 - 5) - 16
        services_table = Table.grid(padding=(0, 1), expand=True)
        services_table.add_column(no_wrap=True, width=2)
        # 13 = the longest label ("AI Discovery") plus a space, so it never
        # touches its state (GAP-2391). At 80 columns the card is 31 wide and
        # that extra space cut the API address to "127.0.0.1:193…", so the
        # narrow layout keeps 12; the grid padding still leaves a space
        # (GAP-2412).
        services_table.add_column(no_wrap=True, width=12 if narrow_services else 13)
        # The last column takes ratio=1 so only it absorbs the spare width.
        # Without a ratio, an expanded grid spreads it over every column, so
        # with short details (gateway stopped) the label and state columns
        # widened and jumped right (GAP-2391).
        if narrow_services:
            # fold, not "…": a detail longer than the column (an address)
            # wraps instead of losing its end (GAP-2412).
            services_table.add_column(overflow="fold", ratio=1)
        else:
            services_table.add_column(no_wrap=True, width=10)
            services_table.add_column(overflow="fold", ratio=1)
        services_layout = (
            ("Gateway", "gateway"),
            ("Agent", "agent"),
            ("Watchdog", "watcher"),
            ("Guardrail", "guardrail"),
            ("API", "api"),
            ("Sinks", "sinks"),
            ("Telemetry", "telemetry"),
            ("AI Discovery", "ai_discovery"),
            ("Sandbox", "sandbox"),
        )
        for display_name, key in services_layout:
            state = state_by_key.get(key, "unknown")
            # The gateway does not report sink health yet; a permanent
            # "unknown" row only adds noise (GAP-1158).
            if key == "sinks" and not _service_reported(state):
                continue
            color = state_color(state)
            normalized = (state or "").strip().lower()
            dot = "●" if normalized in {"running", "active", "enabled", "clean", "allowed"} else "○"
            detail = detail_by_key.get(key, "") or ""
            if narrow_services:
                state_cell = Text(state or "unknown", style=color)
                if detail:
                    # Break between ", " items, as ENFORCEMENT does: a folding
                    # cell broke at any space, so "2 skill dirs, 2" / "plugin
                    # dirs" and "25 active, 0" / "new, enhanced" (GAP-2546).
                    items = [Text(item) for item in re.split(r"(?<=,) ", detail)]
                    state_cell.append("\n" + _fit_units(items, services_detail_width, sep=" ").plain, style=TOKENS.text_secondary)
                services_table.add_row(
                    Text(dot, style=color), Text(display_name, style=TOKENS.text_primary), state_cell
                )
                continue
            services_table.add_row(
                Text(dot, style=color),
                Text(display_name, style=TOKENS.text_primary),
                Text(state or "unknown", style=color),
                Text(detail, style=TOKENS.text_secondary),
            )

        selected_connector = self._connector_filter()
        selected_scan: dict[str, int] | None = None

        cfg_table = Table.grid(padding=(0, 2), expand=True)
        if narrow_services:
            # Below 100 columns the value column was about 12 wide, so values
            # broke mid-word and mid-path ("per-connecto|r packs"); a value
            # that does not fit beside its label goes on the line under it
            # (GAP-2324).
            cfg_table.add_column(overflow="fold")
        else:
            cfg_table.add_column(width=17, no_wrap=True)
            cfg_table.add_column(overflow="fold")
        if selected_connector:
            cfg_rows: list[tuple[str, RenderableType]] = [
                (label, Text(value)) for label, value in self._connector_configuration_lines(selected_connector)
            ]
        else:
            cfg_rows = [
                ("Agent", Text(self.overview_model.active_connector_name())),
                (
                    "Redaction",
                    Text.from_markup(rich_escape(_v8_redaction_summary(self.overview_model.observability_status))),
                ),
                ("Policy posture", Text(_policy_posture(cfg, getattr(self.overview_model, "active_policy", None)))),
                ("Enforcement", Text(_enforcement_label(cfg))),
                (
                    "Human approval",
                    Text.from_markup(
                        f"[{TOKENS.accent_green}]ON[/] (min {cfg.hilt_min_severity or 'HIGH'})"
                        if cfg and cfg.hilt_enabled
                        else f"[{TOKENS.text_muted}]OFF[/]"
                    ),
                ),
                ("Environment", Text((cfg.environment if cfg else "") or "unknown")),
                ("Policy dir", Text(_home_short((cfg.policy_dir if cfg else "") or "—"))),
                ("Data dir", Text(_home_short((cfg.data_dir if cfg else "") or "—"))),
            ]
            # 8.13: when more than one connector is active, replace the
            # primary-only "Agent: <connector>" line with a concise
            # "Agents: N active" header. The full per-connector roster (mode,
            # rule pack, status, live counts) now lives in the dedicated
            # CONNECTORS table below, so we don't duplicate it here. No-op for
            # the common single-connector install.
        overview_connector_rows = self._overview_connector_rows()
        if overview_connector_rows and not selected_connector:
            cfg_rows[0] = (
                "Agents",
                Text(
                    _agents_summary(cfg, len(overview_connector_rows), self.overview_model.gateway_down()),
                    style=TOKENS.text_secondary,
                ),
            )
        if not selected_connector:
            # Cowork is a Claude Code surface: its row sits under the agent (GAP-0046).
            cowork_status = self.overview_model.cowork_status
            cowork_style = TOKENS.accent_green if getattr(cowork_status, "protected", False) else TOKENS.accent_amber
            cfg_rows[1:1] = [
                (label, Text(value, style=cowork_style if label == "Cowork" else TOKENS.text_secondary))
                for label, value in self._overview_cowork_rows()
            ]
        llm_provider = (cfg.llm_provider if cfg else "") or (cfg.inspect_llm_provider if cfg else "")
        llm_model = (cfg.llm_model if cfg else "") or (cfg.inspect_llm_model if cfg else "")
        if llm_provider:
            label = f"{llm_provider} (global)" if selected_connector else llm_provider
            cfg_rows.append(("LLM provider", Text(label)))
        if llm_model:
            label = f"{llm_model} (global)" if selected_connector else llm_model
            cfg_rows.append(("LLM model", Text(label)))
        if cfg and cfg.cisco_ai_defense_endpoint:
            label = (
                f"{cfg.cisco_ai_defense_endpoint} (global)"
                if selected_connector
                else cfg.cisco_ai_defense_endpoint
            )
            cfg_rows.append(("AI Defense", Text(label)))
        if health is not None:
            api_addr = string_detail(health.api.details, "addr")
            if api_addr:
                cfg_rows.append(("API", Text(api_addr)))
        # The CONFIGURATION card's inner width: half the body less borders.
        cfg_inner = max(20, (int(getattr(self.size, "width", 0) or 0) - 8) // 2 - 5)
        for label, value in cfg_rows:
            if not narrow_services:
                cfg_table.add_row(Text(label, style=TOKENS.text_secondary), value)
                continue
            value_text = value if isinstance(value, Text) else Text(str(value))
            if len(label) + 2 + value_text.cell_len <= cfg_inner:
                cell = Text(label, style=TOKENS.text_secondary)
                cell.append("  ")
                cell.append_text(value_text)
                cfg_table.add_row(cell)
                continue
            if not value_text.spans and value_text.cell_len > cfg_inner - 2:
                # Break at a space, or a URL or path after "." or "/", not
                # mid-word ("https://us.api.inspect.aidefe" / "nse...",
                # GAP-2443; "block CRITICAL · al" / "ert", GAP-2501).
                value_text = Text(_wrap_at_separators(value_text.plain, cfg_inner - 2), style=value_text.style)
            indented = Table.grid()
            indented.add_column(width=2)
            indented.add_column(overflow="fold")
            indented.add_row("", value_text)
            cfg_table.add_row(Group(Text(label, style=TOKENS.text_secondary), indented))

        enf_table = Table.grid(padding=(0, 2), expand=True)
        enf_table.add_column(width=12, no_wrap=True)
        enf_value_width = cfg_inner - 14
        enf_table.add_column(overflow="fold")
        # 8.13: when a connector is selected the ENFORCEMENT panel narrows to
        # that connector's real Alerts/Hook calls/Blocks (the connector-
        # attributed hook stream — same source as the CONNECTORS table) plus
        # per-connector inventory scan coverage. "All" keeps the original
        # global numbers.
        enf_selected = selected_connector
        if enf_selected:
            calls_n, alert_n, block_n = self._enforcement_connector_breakdown(enf_selected)
            # Same count as the Alerts panel in this scope, not only the
            # hook "alert" verdicts: blocks with findings read "Alerts 0"
            # next to "Critical 8" (GAP-2183).
            alert_n = self._connector_alert_count(enf_selected, alert_n)
            alerts_color = TOKENS.accent_red if alert_n else TOKENS.accent_green
            enf_table.add_row(
                Text("Alerts", style=TOKENS.text_secondary),
                Text.from_markup(f"[{alerts_color} bold]{alert_n:<3}[/] {_mini_bar(alert_n, 20)}"),
            )
            enf_table.add_row(
                Text(self._enforcement_calls_label((enf_selected,)), style=TOKENS.text_secondary),
                Text.from_markup(f"[{TOKENS.accent_green}]{calls_n}[/]"),
            )
            blocks_color = TOKENS.accent_red if block_n else TOKENS.text_secondary
            enf_table.add_row(
                Text("Blocks", style=TOKENS.text_secondary),
                Text.from_markup(f"[{blocks_color} bold]{block_n}[/]"),
            )
        else:
            calls_n, _hook_alert_n, block_n = self._enforcement_scope_breakdown(
                self._active_connector_names()
            )
            alerts_color = TOKENS.accent_red if counts.active_alerts else TOKENS.accent_green
            enf_table.add_row(
                Text("Alerts", style=TOKENS.text_secondary),
                Text.from_markup(
                    f"[{alerts_color} bold]{counts.active_alerts:<3}[/] {_mini_bar(counts.active_alerts, 20)}"
                ),
            )
            enf_table.add_row(
                Text(
                    self._enforcement_calls_label(self._active_connector_names()),
                    style=TOKENS.text_secondary,
                ),
                Text.from_markup(f"[{TOKENS.accent_green}]{calls_n}[/]"),
            )
            blocks_color = TOKENS.accent_red if block_n else TOKENS.text_secondary
            enf_table.add_row(
                Text("Blocks", style=TOKENS.text_secondary),
                Text.from_markup(f"[{blocks_color} bold]{block_n}[/]"),
            )
        if self.overview_model.silent_bypass > 0:
            enf_table.add_row(
                Text("Silent bypass", style=TOKENS.accent_amber),
                Text.from_markup(
                    f"[{TOKENS.accent_red} bold]{self.overview_model.silent_bypass}[/] "
                    f"[{TOKENS.text_muted}](see Alerts -> egress)[/]"
                ),
            )
        if enf_selected:
            # Per-connector Skills/MCPs/scan coverage from that connector's own
            # aibom snapshot (not the gateway-wide audit totals). Loads lazily,
            # so show "scan pending" + trigger a one-shot load until it lands.
            self._request_enforcement_inventory(enf_selected)
            selected_scan = self._connector_scan_metrics(enf_selected)
            if selected_scan is None:
                enf_table.add_row(
                    Text("Skills", style=TOKENS.text_secondary),
                    Text.from_markup(f"[{TOKENS.text_muted}]scan pending — loading inventory…[/]"),
                )
            else:
                enf_table.add_row(
                    Text("Skills", style=TOKENS.text_secondary),
                    _fit_units(
                        (
                            Text(str(selected_scan["skills"]), style=TOKENS.text_primary),
                            _count_unit(selected_scan["skills_blocked"], "blocked", TOKENS.accent_red),
                            _count_unit(selected_scan["skills_allowed"], "allowed", TOKENS.accent_green),
                        ),
                        enf_value_width,
                    ),
                )
                enf_table.add_row(
                    Text("MCPs", style=TOKENS.text_secondary),
                    Text.from_markup(f"[{TOKENS.text_primary}]{selected_scan['mcps']}[/] configured"),
                )
                enf_table.add_row(
                    Text("Scanned", style=TOKENS.text_secondary),
                    Text.from_markup(
                        f"[{TOKENS.accent_green}]{selected_scan['scanned']}[/]/{selected_scan['scannable']} assets"
                    ),
                )
        else:
            enf_table.add_row(
                Text("Total scans", style=TOKENS.text_secondary),
                Text.from_markup(f"[{TOKENS.accent_green}]{counts.total_scans}[/]"),
            )
            for label, blocked, allowed in (
                ("Skills", counts.blocked_skills, counts.allowed_skills),
                ("MCPs", counts.blocked_mcps, counts.allowed_mcps),
            ):
                enf_table.add_row(
                    Text(label, style=TOKENS.text_secondary),
                    _fit_units(
                        (
                            _count_unit(blocked, "blocked", TOKENS.accent_red),
                            _count_unit(allowed, "allowed", TOKENS.accent_green),
                        ),
                        enf_value_width,
                    ),
                )

        keys = self.overview_model.keys_status()
        sc_table = Table.grid(padding=(0, 2), expand=True)
        sc_table.add_column(width=2, no_wrap=True)
        sc_table.add_column(width=14, no_wrap=True)
        sc_table.add_column(overflow="fold")
        # Probe the scanners as `defenseclaw status` does: DefenseClaw's own
        # environment first, then PATH, so an operator who runs
        # `brew install skill-scanner` sees the row flip from "missing" to
        # "installed". The probe is cached for a few seconds: a PATH walk
        # on every 2 s repaint is disk I/O on the UI thread.
        # Built-ins (aibom + codeguard) ship inside the CLI and are
        # always available. Note: the field is named `aibom` (AI Bill
        # Of Materials) — historic copies of this list spelled it
        # "aibon", which is a typo.
        skill_available = _on_path("skill-scanner")
        mcp_available = _on_path("mcp-scanner")
        scanner_rows: list[tuple[str, str, str, str]] = [
            (
                "skill-scanner",
                "installed" if skill_available else "missing",
                TOKENS.accent_green if skill_available else TOKENS.accent_red,
                "●" if skill_available else "○",
            ),
            (
                "mcp-scanner",
                "installed" if mcp_available else "missing",
                TOKENS.accent_green if mcp_available else TOKENS.accent_red,
                "●" if mcp_available else "○",
            ),
            ("aibom", "built-in", TOKENS.text_secondary, "●"),
            ("codeguard", "built-in", TOKENS.text_secondary, "●"),
            (
                "guardrail",
                detail_by_key.get("guardrail", "") or (state_by_key.get("guardrail", "unknown")),
                state_color(state_by_key.get("guardrail", "unknown")),
                "●" if state_by_key.get("guardrail", "") == "running" else "○",
            ),
        ]
        self.overview_model.set_skill_scanner_available(skill_available)
        if keys.available:
            keys_label = keys.label or "all required set"
            keys_color = TOKENS.accent_green
            keys_dot = "●"
        else:
            keys_label = keys.label or "not checked"
            keys_color = TOKENS.accent_amber
            keys_dot = "●"
        scanner_rows.append(("keys", keys_label, keys_color, keys_dot))
        admission_overrides = self.overview_model.scanner_overrides_summary()
        if admission_overrides:
            scanner_rows.append(("overrides", admission_overrides, TOKENS.accent_cyan, "●"))
        # 8.13: scanner *binaries* are machine-wide (same for every connector),
        # so the rows above don't change with the filter. What IS per-connector
        # is the enforcement policy the scanners apply — surface that as a
        # context row when a connector is selected.
        if enf_selected:
            context_rows: list[tuple[str, str, str, str]] = []
            policy_label = self._connector_policy_label(enf_selected)
            if policy_label:
                context_rows.append(("policy", policy_label, TOKENS.accent_cyan, "●"))
            if selected_scan is None:
                context_rows.append(("coverage", "scan pending", TOKENS.text_muted, "○"))
            else:
                scannable = selected_scan["scannable"]
                scanned = selected_scan["scanned"]
                complete = scannable > 0 and scanned >= scannable
                context_rows.append(
                    (
                        "coverage",
                        f"{scanned}/{scannable} assets",
                        TOKENS.accent_green if complete else TOKENS.accent_amber,
                        "●" if complete else "○",
                    ),
                )
            scanner_rows = [*context_rows, *scanner_rows]
        for label, value, color, dot in scanner_rows:
            sc_table.add_row(
                Text(dot, style=color),
                Text(label, style=TOKENS.text_primary),
                Text(value, style=color),
            )

        if doctor.empty:
            doctor_body: RenderableType = Text.from_markup(
                f"[{TOKENS.text_secondary}]not yet run — press [/]"
                f"[bold {TOKENS.accent_cyan}]d[/]"
                f"[{TOKENS.text_secondary}] to run doctor.[/]"
            )
        else:
            part_colors = {
                "pass": TOKENS.accent_green,
                "fail": TOKENS.accent_red,
                "warn": TOKENS.accent_amber,
                "stale": TOKENS.accent_blue,
                "skip": TOKENS.text_muted,
            }
            colored_parts: list[str] = []
            for part in doctor.summary_parts:
                bits = part.split()
                color = TOKENS.text_primary
                if len(bits) == 2:
                    color = part_colors.get(bits[1].lower(), TOKENS.text_primary)
                    colored_parts.append(
                        f"[{color} bold]{bits[0]}[/] [{TOKENS.text_secondary}]{bits[1]}[/]"
                    )
                else:
                    colored_parts.append(f"[{color}]{part}[/]")
            header_units = colored_parts or [f"[{TOKENS.text_secondary}]no data[/]"]
            if doctor.age_label:
                header_units.append(f"[{TOKENS.text_muted}]· {doctor.age_label}[/]")
            if doctor.stale:
                header_units.append(
                    f"[{TOKENS.accent_amber}](stale — [/]"
                    f"[{TOKENS.accent_amber} bold]\\[d][/]"
                    f"[{TOKENS.accent_amber}] to rerun)[/]"
                )
            # Whole "N pass" / "· 2m ago" items per line: a plain wrap at 80
            # columns left "· 2m" / "ago" (GAP-2546).
            doctor_lines: list[RenderableType] = [
                _fit_units([Text.from_markup(unit) for unit in header_units], cfg_inner, sep="  ")
            ]
            if doctor.run_outcome:
                outcome_color = {
                    "healthy": TOKENS.accent_green,
                    "warning": TOKENS.accent_amber,
                    "failed": TOKENS.accent_red,
                    "stale": TOKENS.accent_blue,
                }.get(doctor.run_outcome, TOKENS.accent_amber)
                doctor_lines.append(
                    Text.from_markup(
                        f"[{TOKENS.text_secondary}]Outcome[/]  "
                        f"[{outcome_color} bold]{doctor.run_outcome.upper()}[/]"
                    )
                )
            if doctor.repair_summary_parts:
                repair_colors = {
                    "applied": TOKENS.accent_green,
                    "failed": TOKENS.accent_red,
                    "blocked": TOKENS.accent_red,
                    "manual": TOKENS.accent_amber,
                    "awaiting approval": TOKENS.accent_amber,
                    "declined": TOKENS.text_muted,
                    "planned": TOKENS.accent_amber,
                    "no-op": TOKENS.text_muted,
                }
                repair_parts: list[str] = []
                for part in doctor.repair_summary_parts:
                    count, _, label = part.partition(" ")
                    color = repair_colors.get(label, TOKENS.accent_amber)
                    repair_parts.append(
                        f"[{color} bold]{count}[/] [{TOKENS.text_secondary}]{label}[/]"
                    )
                doctor_lines.append(
                    Text.from_markup(
                        f"[{TOKENS.text_secondary}]Repairs[/]  " + "  ".join(repair_parts)
                    )
                )
            if doctor.checks:
                doctor_lines.append(
                    Text("─" * 40, style=TOKENS.border_muted)
                )
            for check in doctor.checks[:3]:
                if check.badge == "FAIL":
                    badge_color = TOKENS.accent_red
                elif check.badge == "WARN":
                    badge_color = TOKENS.accent_amber
                elif check.badge == "STALE":
                    badge_color = TOKENS.accent_blue
                else:
                    badge_color = TOKENS.text_secondary
                detail_text = rich_escape(check.detail) if check.detail else ""
                detail = f"  [{TOKENS.text_muted}]{detail_text}[/]" if detail_text else ""
                badge_text = rich_escape(check.badge)
                label_text = rich_escape(check.label)
                doctor_lines.append(
                    Text.from_markup(
                        f"[{badge_color} bold]\\[{badge_text}][/] "
                        f"[{TOKENS.text_primary}]{label_text}[/]{detail}"
                    )
                )
            if doctor.all_green and not doctor.checks:
                doctor_lines.append(
                    Text.from_markup(
                        f"[{TOKENS.accent_green}]All checks passing — nothing to address.[/]"
                    )
                )
            if doctor.note:
                doctor_lines.append(Text(doctor.note, style=TOKENS.text_secondary))
            doctor_body = Group(*doctor_lines)

        if ai_box.rows:
            # Fixed 26/20-wide columns overflowed 80 columns, so Rich shrank
            # them all ("[OK…", "s…" / "3m" / "a…"). Like CONNECTORS, the rows
            # stay one line and drop vendor, then confidence (GAP-2414). The
            # name counts in full while they are dropped: a 12-cell minimum
            # cut "Tabby Terminal AI Integra…" beside the vendor (GAP-2434).
            ai_columns = (
                FitColumn("STATE"),
                FitColumn("AGENT", flex_min=AI_AGENT_NAME_MIN),
                FitColumn("VENDOR", priority=1),
                FitColumn("CONF", priority=2, justify="right"),
                FitColumn("LAST SEEN"),
            )
            ai_rows = [
                (
                    Text(row.state_badge),
                    Text(row.name, style=TOKENS.text_primary),
                    Text(row.vendor, style=TOKENS.text_secondary),
                    Text(row.confidence),
                    Text(row.seen_label, style=TOKENS.text_muted),
                )
                for row in ai_box.rows[:6]
            ]
            if ai_box.overflow:
                ai_rows.append(
                    (Text(""), Text(f"+{ai_box.overflow} more", style=TOKENS.text_secondary), Text(""), Text(""), Text(""))
                )
            ai_body: RenderableType = FitColumnsTable(ai_columns, ai_rows, show_header=False)
        else:
            ai_body = Text(
                ai_box.message or "ai discovery offline — run: defenseclaw agent discovery status",
                style=TOKENS.text_secondary,
            )

        services_panel = Panel(
            services_table,
            title=Text("SERVICES", style=f"bold {TOKENS.accent_cyan}"),
            title_align="left",
            border_style=TOKENS.accent_cyan,
            padding=(0, 1),
        )
        cfg_panel = Panel(
            cfg_table,
            title=Text(
                f"CONFIGURATION · {selected_connector}" if selected_connector else "CONFIGURATION",
                style=f"bold {TOKENS.accent_blue}",
            ),
            title_align="left",
            border_style=TOKENS.accent_blue,
            padding=(0, 1),
        )
        enf_panel = Panel(
            enf_table,
            title=Text(
                f"ENFORCEMENT · {enf_selected}" if enf_selected else "ENFORCEMENT",
                style=f"bold {TOKENS.accent_amber}",
            ),
            title_align="left",
            border_style=TOKENS.accent_amber,
            padding=(0, 1),
        )
        sc_panel = Panel(
            sc_table,
            title=Text(
                f"SCANNERS · {selected_connector}" if selected_connector else "SCANNERS",
                style=f"bold {TOKENS.accent_orange}",
            ),
            title_align="left",
            border_style=TOKENS.accent_orange,
            padding=(0, 1),
        )
        doc_panel = Panel(
            doctor_body,
            title=Text("DOCTOR", style=f"bold {TOKENS.accent_pink}"),
            title_align="left",
            border_style=TOKENS.accent_pink,
            padding=(0, 1),
        )
        ai_panel = Panel(
            ai_body,
            title=Text("DISCOVERED AI AGENTS", style=f"bold {TOKENS.accent_violet}"),
            title_align="left",
            border_style=TOKENS.accent_violet,
            padding=(0, 1),
        )

        runtime_panel = self._overview_runtime_panel()

        columns = Table.grid(expand=True, padding=(0, 1))
        columns.add_column(ratio=1)
        columns.add_column(ratio=1)
        columns.add_row(
            Group(services_panel, cfg_panel),
            Group(enf_panel, runtime_panel, sc_panel, doc_panel),
        )

        observability_panel = self._overview_observability_panel()

        # 8.13: dedicated per-connector CONNECTORS table for multi-connector
        # installs. Empty for single-connector (panel omitted from the Group).
        connectors_panel = self._overview_connectors_panel(overview_connector_rows)

        quick_actions = [
            ("s", "Scan all"),
            ("d", "Doctor"),
            ("G", "Gateway"),
            ("z", "AI Discovery"),
            ("i", "Inventory"),
            ("g", "Guardrail"),
            ("m", "Connector"),
            ("p", "Policies"),
            ("l", "Logs"),
            ("b", "Notify"),
            ("u", "Upgrade"),
            ("X", "Uninstall"),
            ("?", "Help"),
        ]
        quick_text = Text()
        for idx, (key, label) in enumerate(quick_actions):
            if idx > 0:
                quick_text.append("  ")
            quick_text.append("[", style=TOKENS.text_secondary)
            quick_text.append(key, style=f"bold {TOKENS.accent_cyan}")
            quick_text.append("] ", style=TOKENS.text_secondary)
            quick_text.append(label, style=TOKENS.text_primary)

        footer_hint = Text(
            "Use the tabs or number keys to drill into Alerts, Audit, Logs, and Setup.",
            style=f"italic {TOKENS.text_muted}",
        )

        connectors_block: list[RenderableType] = []
        if connectors_panel is not None:
            connectors_block = [connectors_panel, Text("")]

        if overview_metrics_compact(int(getattr(self.size, "height", 0) or 0)):
            # A short terminal gets the wordmark and the tagline on one row
            # (GAP-0048): the logo or two header rows pushed SERVICES below the fold.
            header: tuple[RenderableType, ...] = (
                Text.assemble((_DEFENSECLAW_WORDMARK, f"bold {TOKENS.accent_cyan}"), tagline, no_wrap=True, overflow="ellipsis"),
            )
        else:
            header = (banner, tagline)
        return Group(
            *header,
            # At 24 rows, two notices need the line otherwise used by
            # this spacer (Doctor recovery plus Runtime details).
            *([] if self.size.height <= 24 and len(notice_block) > 1 else [Text("")]),
            *notice_block,
            Text(""),
            columns,
            Text(""),
            observability_panel,
            Text(""),
            *connectors_block,
            ai_panel,
            Text(""),
            quick_text,
            footer_hint,
        )

    def _overview_body_signature(self) -> tuple[object, ...]:
        """Fingerprint Overview content without volatile clock-only labels."""

        stable_text = re.sub(r"\buptime=\d+s\b", "uptime=<live>", self.body_text)
        stable_text = re.sub(r"\b\d+(?:s|m|h|d) ago\b", "<live> ago", stable_text)
        return ("overview", self.help_open, *self._overview_layout_key(), stable_text)

    def _overview_layout_key(self) -> tuple[int, int]:
        """The part of the terminal size the Overview layout depends on."""

        # The CONFIGURATION card is laid out for the width at render time, so
        # a new width is new content: after a resize it kept the old width's
        # wrapping until the next data change (GAP-2509).
        width = int(getattr(self.size, "width", 0) or 0)
        # Multiple notices use compact spacing at 24 rows. A height-only
        # resize must invalidate a render prepared for the other layout.
        height = int(getattr(self.size, "height", 0) or 0)
        # Under 32 rows the KPI cards and the header are compact (GAP-0048).
        return (width, int(height <= 24) + int(overview_metrics_compact(height)))

    def _runtime_sample_time(self) -> str:
        """When the last runtime sample was taken ("14:02:11", "Oct 02 14:02"), or "".

        A clock time, not an age: Overview redraws only when its content
        changes, so "34s ago" stayed "34s ago" while the gateway was down
        (GAP-2302).
        """

        raw = getattr(getattr(self.runtime_model, "snapshot", None), "scanned_at", "") or ""
        try:
            stamp = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        except ValueError:
            return ""
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        local = stamp.astimezone()
        if local.date() == datetime.now(local.tzinfo).date():
            return local.strftime("%H:%M:%S")
        return local.strftime("%b %d %H:%M")

    def _overview_runtime_panel(self) -> RenderableType:
        """Always-visible Runtime coverage so Overview is not a services-only wall."""

        runtime = self.overview_model.runtime
        title_color = {
            "HEALTHY": TOKENS.accent_green,
            "DEGRADED": TOKENS.accent_amber,
            "STARTING": TOKENS.accent_blue,
            "OFF": TOKENS.text_muted,
        }.get(runtime.health_title, TOKENS.text_secondary)
        table = Table.grid(padding=(0, 1), expand=True)
        table.add_column(overflow="fold")
        # The card's inner width, as for CONFIGURATION in the same columns.
        card_inner = max(20, (int(getattr(self.size, "width", 0) or 0) - 8) // 2 - 5)
        if self.overview_model.gateway_down():
            # Runtime data comes from the gateway. With it stopped the last
            # sample ("DEGRADED · 17 processes · inference heartbeat: up")
            # read as live beside an all-offline SERVICES list (GAP-2248).
            table.add_row(Text("○ NO DATA - gateway not running", style=f"bold {TOKENS.text_muted}"))
            taken = self._runtime_sample_time()
            last = f"Last sample at {taken}; it" if taken else "Runtime coverage"
            table.add_row(
                Text(
                    f"{last} updates again once the gateway runs: press : and run \"start\".",
                    style=TOKENS.text_muted,
                )
            )
            return Panel(
                table,
                title=Text("RUNTIME", style=f"bold {TOKENS.accent_cyan}"),
                title_align="left",
                border_style=TOKENS.accent_cyan,
                padding=(0, 1),
            )
        if runtime.health_title:
            header = Text()
            header.append(f"● {runtime.health_title}", style=f"bold {title_color}")
            units = [header]
            if runtime.processes or runtime.connections or runtime.findings:
                units += [
                    Text(f"{runtime.findings} findings", style=TOKENS.text_secondary),
                    Text(f"{runtime.processes} processes", style=TOKENS.text_secondary),
                    Text(f"{runtime.connections} connections", style=TOKENS.text_secondary),
                ]
            table.add_row(_fit_units(units, card_inner))
        if runtime.plane_summary:
            planes = [Text(plane, style=TOKENS.text_secondary) for plane in runtime.plane_summary.split("  ")]
            table.add_row(_fit_units(planes, card_inner, sep="  "))
        if runtime.host_observations or runtime.host_gated:
            table.add_row(
                Text(
                    f"Plane C: {runtime.host_observations} classified kernel events; "
                    f"{runtime.host_gated} excluded outside AI-agent lineage",
                    style=TOKENS.text_secondary,
                )
            )
        if runtime.context:
            table.add_row(Text(runtime.context, style=TOKENS.text_primary))
        for line in runtime.top_findings:
            table.add_row(Text(f"  {line}", style=TOKENS.text_secondary))
        if runtime.next_action:
            table.add_row(Text(f"→ {runtime.next_action}", style=TOKENS.accent_cyan))
        if not runtime.health_title and not runtime.context:
            table.add_row(
                Text(
                    "Runtime snapshot pending. The TUI polls /ai-usage/runtime every 15s.",
                    style=TOKENS.text_muted,
                )
            )
        return Panel(
            table,
            title=Text("RUNTIME", style=f"bold {TOKENS.accent_cyan}"),
            title_align="left",
            border_style=TOKENS.accent_cyan,
            padding=(0, 1),
        )

    def _overview_connectors_panel(
        self, rows: list[ConnectorOverviewRow]
    ) -> RenderableType | None:
        """Build the Rich CONNECTORS table panel, or ``None`` for ≤1 connector.

        Columns: CONNECTOR, MODE, RULE PACK, LAST ACTIVITY, CALLS, BLOCKS,
        ALERTS, STATUS. The STATUS cell shows a colored live-health dot;
        BLOCKS/ALERTS are tinted when non-zero so risk pops. Selecting a row
        and pressing Enter drills into Alerts filtered to that connector.
        """

        if not rows:
            return None
        # Rich cut every column at 80 ("MO…", "C…" and "3…" for 303 calls):
        # the least useful columns are dropped first and the numbers stay
        # whole (GAP-2385).
        columns = (
            FitColumn("CONNECTOR"),
            FitColumn("MODE", priority=3),
            FitColumn("RULE PACK", priority=1),
            FitColumn("LAST ACTIVITY", priority=2),
            FitColumn("CALLS", justify="right"),
            FitColumn("BLOCKS", justify="right"),
            FitColumn("ALERTS", justify="right"),
            FitColumn("STATUS", priority=4),
        )
        table_rows: list[tuple[Text, ...]] = []
        selected = self._connector_filter()
        disclosure_lines: list[RenderableType] = []
        for row in rows:
            normalized = row.status.strip().lower() or "unknown"
            color_dot = state_color(normalized)
            dot = "●" if normalized in {"running", "active", "enabled"} else "○"
            status_cell = Text()
            status_cell.append(f"{dot} ", style=color_dot)
            status_cell.append(row.status or "unknown", style=color_dot)
            name = friendly_connector_name(row.connector)
            # Highlight the row matching the current filter selection.
            name_style = (
                f"bold {TOKENS.accent_cyan}"
                if selected and selected == row.connector.strip().lower()
                else TOKENS.text_primary
            )
            color_blocks = TOKENS.accent_red if row.blocks else TOKENS.text_muted
            color_alerts = TOKENS.accent_amber if row.alerts else TOKENS.text_muted
            notice = self.overview_model.connector_priority_conflict_notice(row.connector)
            if notice:
                # Wrapped lines start under the sentence (GAP-2561).
                disclosure_lines.append(_hanging_text(f"{name}:", notice, TOKENS.text_muted))
            table_rows.append(
                (
                    Text(f"{name} ({row.connector})", style=name_style),
                    Text(row.mode or "?", style=TOKENS.text_secondary),
                    Text(row.rule_pack or "default", style=TOKENS.text_secondary),
                    Text(row.last_activity, style=TOKENS.text_muted),
                    Text(str(row.calls), style=TOKENS.text_primary),
                    Text(str(row.blocks), style=color_blocks),
                    Text(str(row.alerts), style=color_alerts),
                    status_cell,
                )
            )
        table = FitColumnsTable(columns, table_rows, header_style=f"bold {TOKENS.text_secondary}")
        hint = Text(
            "Press m to filter every view by connector · with one selected, Enter opens its Alerts.",
            style=f"italic {TOKENS.text_muted}",
        )
        return Panel(
            Group(table, *disclosure_lines, hint),
            title=Text("CONNECTORS", style=f"bold {TOKENS.accent_green}"),
            title_align="left",
            border_style=TOKENS.accent_green,
            padding=(0, 1),
        )

    def _overview_native_delivery_renderables(self) -> list[RenderableType]:
        """Render bounded native acceptance separately from runtime health."""

        summary = self.overview_model.native_delivery_summary
        if summary is None:
            return [
                _hanging_text(
                    "Native connector OTLP delivery ·",
                    "bounded evidence loading · collector/runtime health does not prove accepted delivery",
                    TOKENS.text_muted,
                )
            ]
        from defenseclaw.observability.custody_status import native_evidence_scope

        scope = native_evidence_scope(summary.observation_window_hours, summary.event_rows_truncated)
        lines: list[RenderableType] = [
            _hanging_text(
                "Native connector OTLP delivery ·",
                f"{scope} · collector/runtime health does not prove accepted delivery",
                TOKENS.text_secondary,
            )
        ]
        if not summary.connectors:
            reason = f" · {summary.reason.replace('_', ' ')}" if summary.reason else ""
            lines.append(Text(f"  no evidence{reason}", style=TOKENS.text_muted))
            return lines
        from defenseclaw.observability.custody_status import native_delivery_display_rows

        # The detail already names the state ("accepted native delivery
        # observed ..."), so the state word is only a color here, and a
        # grid gives wrapped detail a hanging indent instead of lines flush
        # with the panel edge (GAP-2545).
        rows = Table.grid(padding=(0, 1))
        rows.add_column(width=1)
        rows.add_column(no_wrap=True)
        rows.add_column(overflow="fold")
        for label, item in native_delivery_display_rows(summary.connectors):
            instance = f" · {label}" if label else ""
            style = {
                "all_drop_only": TOKENS.accent_red,
                "partial_drop_only": TOKENS.accent_amber,
                "accepted": TOKENS.accent_green,
            }.get(item.state, TOKENS.text_muted)
            rows.add_row(
                "",
                Text(f"{friendly_connector_name(item.connector)} ({item.connector}){instance}:", style=style),
                Text(item.detail, style=style),
            )
        lines.append(rows)
        return lines

    def _overview_observability_panel(self) -> RenderableType:
        """Full-width inventory of runtime-loaded telemetry destinations."""

        rows = self.overview_model.observability_destination_rows()
        storage = self.overview_model.observability_storage_status()
        status_error = self.overview_model.observability_status_error
        if rows:
            # Fixed minimum widths wider than the screen made Rich drop NAME
            # and KIND at 80 columns, so the rows read "healthy (acti…" with
            # no name (GAP-2385). Low-value columns now go first.
            if storage is not None:
                columns = (
                    FitColumn("NAME"),
                    FitColumn("KIND", priority=9),
                    FitColumn("POLICY", priority=5),
                    FitColumn("HEALTH"),
                    FitColumn("SIGNALS", priority=8),
                    FitColumn("BUCKETS", priority=2),
                    FitColumn("REDACTION", priority=6),
                    FitColumn("QUEUE", priority=7),
                    FitColumn("CONFIGURED LIMITS", priority=1),
                    FitColumn("LAST RESULT", priority=4),
                    FitColumn("TARGET", priority=3, flex_min=16),
                )
                table_rows: list[tuple[Text, ...]] = []
                for row in rows:
                    health = row.health_label
                    table_rows.append(
                        (
                            Text(row.name, style=TOKENS.text_primary),
                            Text(row.kind, style=TOKENS.text_secondary),
                            Text(row.policy_state, style=state_color(row.policy_state)),
                            Text(health, style=state_color(row.state)),
                            Text(row.signals, style=TOKENS.text_secondary),
                            Text(row.buckets, style=TOKENS.text_secondary),
                            Text(row.redaction, style=TOKENS.accent_cyan),
                            Text(row.queue, style=TOKENS.text_secondary),
                            Text(row.limits, style=TOKENS.text_secondary),
                            Text(row.activity, style=TOKENS.text_secondary),
                            Text(row.endpoint, style=TOKENS.text_muted),
                        )
                    )
            else:
                columns = (
                    FitColumn("NAME"),
                    FitColumn("TARGET", priority=6),
                    FitColumn("SCOPE", priority=4),
                    FitColumn("KIND/PRESET", priority=7),
                    FitColumn("STATE"),
                    FitColumn("SIGNALS", priority=5),
                    FitColumn("ROUTING", priority=3),
                    FitColumn("ENDPOINT", priority=2, flex_min=16),
                )
                table_rows = [
                    (
                        Text(row.name, style=TOKENS.text_primary),
                        Text(row.target, style=TOKENS.text_secondary),
                        Text(row.scope, style=TOKENS.text_secondary),
                        Text(row.kind, style=TOKENS.text_secondary),
                        Text(row.state, style=state_color(row.state)),
                        Text(row.signals, style=TOKENS.text_secondary),
                        Text(row.routing or "—", style=TOKENS.accent_cyan),
                        Text(row.endpoint, style=TOKENS.text_muted),
                    )
                    for row in rows
                ]
            table = FitColumnsTable(columns, table_rows, header_style=TOKENS.text_secondary)
            prefix: list[RenderableType] = []
            if storage is not None:
                retention_health = storage.retention_health or "unavailable"
                if storage.retention_failure:
                    retention_health += f" ({storage.retention_failure})"
                # Wraps under its text like the lines below it (GAP-2567).
                prefix.append(
                    _hanging_text(
                        "Local SQLite ·",
                        f"retention={storage.retention} · controller={retention_health} · "
                        f"judge capture={storage.judge_capture}",
                        TOKENS.text_secondary,
                    )
                )
                prefix.append(
                    _hanging_text(
                        "Event history:",
                        f"{storage.local_path} · Judge bodies: {storage.judge_bodies_path}",
                        TOKENS.text_muted,
                    )
                )
            body: RenderableType = Group(
                *prefix,
                *self._overview_native_delivery_renderables(),
                table,
                Text(
                    "Names are identities: a new name adds a route; the same name updates it. "
                    "Manage in 0 Setup → Alerts & telemetry → Export telemetry.",
                    style=f"italic {TOKENS.text_muted}",
                ),
            )
        else:
            message = (
                f"Telemetry status unavailable: {status_error}"
                if status_error
                else "No runtime-loaded destinations. Configure one in 0 Setup → "
                "Alerts & telemetry → Export telemetry, then restart the gateway."
            )
            body = Group(
                *self._overview_native_delivery_renderables(),
                Text(message, style=TOKENS.text_secondary),
            )
        return Panel(
            body,
            title=Text(
                "OBSERVABILITY DESTINATIONS · RUNTIME",
                style=f"bold {TOKENS.accent_cyan}",
            ),
            title_align="left",
            border_style=TOKENS.accent_cyan,
            padding=(0, 1),
        )

    def _overview_connectors_text(self, rows: list[ConnectorOverviewRow]) -> str:
        """Plain-text CONNECTORS section for the fallback body (or "")."""

        if not rows:
            return ""
        lines = [
            f"  [{TOKENS.text_secondary}]"
            f"{'CONNECTOR':<22}{'MODE':<10}{'PACK':<12}{'LAST':<10}"
            f"{'CALLS':>6}{'BLOCKS':>8}{'ALERTS':>8}  STATUS[/]"
        ]
        for row in rows:
            normalized = row.status.strip().lower() or "unknown"
            color_dot = state_color(normalized)
            dot = "●" if normalized in {"running", "active", "enabled"} else "○"
            name = f"{friendly_connector_name(row.connector)} ({row.connector})"
            color_blocks = TOKENS.accent_red if row.blocks else TOKENS.text_muted
            color_alerts = TOKENS.accent_amber if row.alerts else TOKENS.text_muted
            lines.append(
                f"  {name[:21]:<22}{(row.mode or '?'):<10}"
                f"{(row.rule_pack or 'default')[:11]:<12}{row.last_activity:<10}"
                f"{row.calls:>6}"
                f"[{color_blocks}]{row.blocks:>8}[/]"
                f"[{color_alerts}]{row.alerts:>8}[/]"
                f"  [{color_dot}]{dot} {row.status or 'unknown'}[/]"
            )
            notice = self.overview_model.connector_priority_conflict_notice(row.connector)
            if notice:
                lines.append(f"  [{TOKENS.text_muted}]{friendly_connector_name(row.connector)}: {notice}[/]")
        body = "\n".join(lines)
        return f"[bold {TOKENS.accent_green}]CONNECTORS[/]\n{body}\n\n"

    def _overview_observability_text(self) -> str:
        """Plain-text equivalent of the observability destination panel."""

        rows = self.overview_model.observability_destination_rows()
        storage = self.overview_model.observability_storage_status()
        summary = self.overview_model.native_delivery_summary
        delivery_lines: list[str] = []
        if summary is None:
            delivery_lines.append(
                "  Native connector OTLP delivery · bounded evidence loading · "
                "collector/runtime health does not prove accepted delivery"
            )
        else:
            from defenseclaw.observability.custody_status import native_evidence_scope

            scope = native_evidence_scope(summary.observation_window_hours, summary.event_rows_truncated)
            delivery_lines.append(
                f"  Native connector OTLP delivery · {scope} · "
                "collector/runtime health does not prove accepted delivery"
            )
            if not summary.connectors:
                reason = f" · {summary.reason.replace('_', ' ')}" if summary.reason else ""
                delivery_lines.append(f"    no evidence{reason}")
            from defenseclaw.observability.custody_status import native_delivery_display_rows

            for label, item in native_delivery_display_rows(summary.connectors):
                instance = f" · {label}" if label else ""
                delivery_lines.append(
                    f"    {friendly_connector_name(item.connector)} ({item.connector}){instance}: {item.detail}"
                )
        delivery_text = "\n".join(delivery_lines)
        if not rows:
            message = (
                f"Telemetry status unavailable: "
                f"{rich_escape(self.overview_model.observability_status_error)}"
                if self.overview_model.observability_status_error
                else "No runtime-loaded destinations. Configure one in 0 Setup → "
                "Alerts & telemetry → Export telemetry, then restart the gateway."
            )
            return (
                f"[bold {TOKENS.accent_cyan}]OBSERVABILITY DESTINATIONS · RUNTIME[/]\n{delivery_text}\n  {message}\n\n"
            )
        if storage is not None:
            retention_health = storage.retention_health or "unavailable"
            if storage.retention_failure:
                retention_health += f" ({storage.retention_failure})"
            lines = [
                "  Local SQLite · "
                f"retention={storage.retention} · controller={retention_health} · "
                f"judge capture={storage.judge_capture}",
                f"  Event history: {rich_escape(storage.local_path)} · "
                f"Judge bodies: {rich_escape(storage.judge_bodies_path)}",
                "",
                f"  {'NAME':<20}{'KIND':<14}{'POLICY':<11}{'HEALTH':<22}"
                f"{'SIGNALS':<20}{'BUCKETS':<10}{'REDACTION':<24}{'QUEUE':<22}"
                f"{'CONFIGURED LIMITS':<30}LAST RESULT / TARGET",
            ]
            for row in rows:
                health = row.health_label
                lines.append(
                    f"  {rich_escape(row.name[:19]):<20}{rich_escape(row.kind[:13]):<14}"
                    f"{rich_escape(row.policy_state[:10]):<11}{rich_escape(health[:21]):<22}"
                    f"{rich_escape(row.signals[:19]):<20}{rich_escape(row.buckets[:9]):<10}"
                    f"{rich_escape(row.redaction[:23]):<24}{rich_escape(row.queue[:21]):<22}"
                    f"{rich_escape(row.limits[:29]):<30}"
                    f"{rich_escape(row.activity)} · {rich_escape(row.endpoint)}"
                )
            lines.append(
                "  Missing live queue/timestamp fields are shown as unavailable; configured "
                "queue/batch limits come from the compiled plan and do not imply health."
            )
            return (
                f"[bold {TOKENS.accent_cyan}]OBSERVABILITY DESTINATIONS · RUNTIME[/]\n"
                + delivery_text
                + "\n"
                + "\n".join(lines)
                + "\n\n"
            )
        lines = [
            f"  {'NAME':<20}{'TARGET':<14}{'SCOPE':<20}{'KIND/PRESET':<16}{'STATE':<11}"
            f"{'SIGNALS':<20}{'ROUTING':<16}ENDPOINT"
        ]
        for row in rows:
            color = state_color(row.state)
            name = rich_escape(row.name[:19])
            target = rich_escape(row.target[:13])
            scope = rich_escape(row.scope[:19])
            kind = rich_escape(row.kind[:15])
            state = rich_escape(row.state[:10])
            signals = rich_escape(row.signals[:19])
            routing = rich_escape((row.routing or "—")[:15])
            lines.append(
                f"  {name:<20}{target:<14}{scope:<20}{kind:<16}"
                f"[{color}]{state:<11}[/]{signals:<20}"
                f"{routing:<16}{rich_escape(row.endpoint)}"
            )
        lines.append(
            "  Names are identities: a new name adds; the same name updates. "
            "Manage in 0 Setup → Alerts & telemetry → Export telemetry."
        )
        return (
            f"[bold {TOKENS.accent_cyan}]OBSERVABILITY DESTINATIONS · RUNTIME[/]\n"
            + delivery_text
            + "\n"
            + "\n".join(lines)
            + "\n\n"
        )

    def _overview_alert_review_notice(self) -> str:
        """Replaces "Runtime signals are quiet" while critical/high alerts wait (GAP-2496)."""

        model = getattr(self, "alerts_model", None)
        count = model.critical_count() if model is not None else 0
        if not count:
            return ""
        noun = "alert needs" if count == 1 else "alerts need"
        return f"{count} critical/high {noun} review - press 2 for Alerts."

    def _overview_body_text(self, service_cards: tuple[Any, ...]) -> str:
        notices = self.overview_model.build_notices(connector=self._connector_filter())
        doctor = self.overview_model.doctor_box()
        ai_box = self.overview_model.ai_discovery_box()
        cfg = self.overview_model.cfg
        counts = self._overview_session_enforcement_counts()
        state_by_key = {card.key: card.state or "unknown" for card in service_cards}
        detail_by_key = {card.key: card.detail or card.last_error for card in service_cards}
        health = self.overview_model.health
        connector_scope = self._overview_connector_scope_text()

        notice_lines = []
        if self._config_error:
            notice_lines.append(f"[{TOKENS.accent_red}][ERROR][/] {rich_escape(self._config_error)}")
        for notice in notices[:4]:
            color = TOKENS.accent_red if notice.level == "error" else TOKENS.accent_amber
            if notice.level == "info":
                color = TOKENS.accent_blue
            # Escape ``notice.message``: notice strings are operator-
            # facing prose (``press [g] to set up``) that may contain
            # bracketed tokens. Without the escape Rich parses them as
            # style tags and silently drops the bracketed text from
            # the rendered overview body.
            notice_lines.append(
                f"[{color}][{notice.level.upper()}][/] {rich_escape(notice.message)}"
            )
        if not notice_lines:
            review = self._overview_alert_review_notice()
            if review:
                notice_lines.append(f"[{TOKENS.accent_amber}][WARN][/] {review}")
            else:
                notice_lines.append(f"[{TOKENS.accent_green}][OK][/] Runtime signals are quiet.")

        enf_selected = self._connector_filter()
        if enf_selected:
            config_lines = list(self._connector_configuration_lines(enf_selected))
        else:
            config_lines = [
                ("Agent", self.overview_model.active_connector_name()),
                (
                    "Redaction",
                    _v8_redaction_summary(self.overview_model.observability_status),
                ),
                ("Policy posture", _policy_posture(cfg, getattr(self.overview_model, "active_policy", None))),
                ("Enforcement", _enforcement_label(cfg)),
                ("Environment", (cfg.environment if cfg else "") or "unknown"),
                ("LLM provider", (cfg.llm_provider if cfg else "") or "-"),
                ("LLM model", (cfg.llm_model if cfg else "") or "-"),
            ]
        overview_connector_rows = self._overview_connector_rows()
        if overview_connector_rows and not enf_selected:
            # Multi: replace the redundant "Agent: <primary>" line (index 0)
            # with a unified "Agents: N active" header. The per-connector
            # detail lives in the CONNECTORS section appended below.
            config_lines[0] = (
                "Agents",
                _agents_summary(cfg, len(overview_connector_rows), self.overview_model.gateway_down()),
            )
        if not enf_selected:
            # Cowork is a Claude Code surface: its row sits under the agent (GAP-0046).
            config_lines[1:1] = list(self._overview_cowork_rows())
        config_text = "\n".join(f"  {key:<16} {value}" for key, value in config_lines)

        connectors_text = self._overview_connectors_text(overview_connector_rows)
        observability_text = self._overview_observability_text()
        runtime = self.overview_model.runtime
        runtime_lines = []
        if runtime.health_title:
            runtime_lines.append(
                f"  {rich_escape(runtime.health_title)}  {runtime.findings} findings  "
                f"{runtime.processes} processes  {runtime.connections} connections"
            )
        if runtime.plane_summary:
            runtime_lines.append(f"  {rich_escape(runtime.plane_summary)}")
        if runtime.host_observations or runtime.host_gated:
            runtime_lines.append(
                f"  Plane C: {runtime.host_observations} classified kernel events; "
                f"{runtime.host_gated} excluded outside AI-agent lineage"
            )
        if runtime.context:
            runtime_lines.append(f"  {rich_escape(runtime.context)}")
        for line in runtime.top_findings:
            runtime_lines.append(f"  {rich_escape(line)}")
        if runtime.next_action:
            runtime_lines.append(f"  -> {rich_escape(runtime.next_action)}")
        if not runtime_lines:
            runtime_lines.append("  Runtime snapshot pending")
        runtime_text = "\n".join(runtime_lines)

        scanner_lines = [
            ("Gateway", state_by_key.get("gateway", "unknown"), detail_by_key.get("gateway", "")),
            ("Watchdog", state_by_key.get("watcher", "unknown"), detail_by_key.get("watcher", "")),
            ("Guardrail", state_by_key.get("guardrail", "unknown"), detail_by_key.get("guardrail", "")),
            ("API", state_by_key.get("api", "unknown"), detail_by_key.get("api", "")),
            *(
                (("Sinks", state_by_key["sinks"], detail_by_key.get("sinks", "")),)
                if _service_reported(state_by_key.get("sinks", ""))
                else ()
            ),
            ("Telemetry", state_by_key.get("telemetry", "unknown"), detail_by_key.get("telemetry", "")),
            ("AI Discovery", state_by_key.get("ai_discovery", "unknown"), detail_by_key.get("ai_discovery", "")),
        ]
        services_text = "\n".join(_overview_state_line(name, state, detail) for name, state, detail in scanner_lines)

        silent_line = (
            f"  Silent bypass   [{TOKENS.accent_red} bold]{self.overview_model.silent_bypass}[/] "
            f"[{TOKENS.text_muted}](see Alerts -> egress)[/]\n"
            if self.overview_model.silent_bypass > 0
            else ""
        )
        selected_scan: dict[str, int] | None = None
        if enf_selected:
            # Per-connector: hook decisions from the audit stream + Skills/MCPs/
            # scan coverage from this connector's own aibom snapshot (loads
            # lazily, so show "scan pending" + trigger a one-shot load).
            self._request_enforcement_inventory(enf_selected)
            calls_n, alert_n, block_n = self._enforcement_connector_breakdown(enf_selected)
            alert_n = self._connector_alert_count(enf_selected, alert_n)  # GAP-2183
            alert_color = TOKENS.accent_red if alert_n else TOKENS.accent_green
            block_color = TOKENS.accent_red if block_n else TOKENS.text_secondary
            selected_scan = self._connector_scan_metrics(enf_selected)
            if selected_scan is None:
                scan_lines = f"  Skills           [{TOKENS.text_muted}]scan pending — loading inventory…[/]\n"
            else:
                scan_lines = (
                    f"  Skills           [{TOKENS.text_primary}]{selected_scan['skills']}[/]   "
                    f"[{TOKENS.accent_red}]{selected_scan['skills_blocked']}[/] blocked   "
                    f"[{TOKENS.accent_green}]{selected_scan['skills_allowed']}[/] allowed\n"
                    f"  MCPs             [{TOKENS.text_primary}]{selected_scan['mcps']}[/] configured\n"
                    f"  Scanned          [{TOKENS.accent_green}]{selected_scan['scanned']}[/]/{selected_scan['scannable']} assets\n"
                )
            enforcement_text = (
                f"  Alerts           [{alert_color} bold]{alert_n}[/]   "
                f"{self._enforcement_calls_label((enf_selected,))} [{TOKENS.accent_green}]{calls_n}[/]   "
                f"Blocks [{block_color} bold]{block_n}[/]\n"
                + silent_line
                + scan_lines
            ).rstrip("\n")
        else:
            calls_n, _hook_alert_n, block_n = self._enforcement_scope_breakdown(
                self._active_connector_names()
            )
            alert_color = TOKENS.accent_red if counts.active_alerts else TOKENS.accent_green
            block_color = TOKENS.accent_red if block_n else TOKENS.text_secondary
            enforcement_text = (
                f"  Active alerts    [{alert_color} bold]{counts.active_alerts}[/]   "
                f"Total scans [{TOKENS.accent_green}]{counts.total_scans}[/]\n"
                + silent_line
                + f"  {self._enforcement_calls_label(self._active_connector_names()):<17}"
                f"[{TOKENS.accent_green}]{calls_n}[/]   "
                f"Blocks [{block_color} bold]{block_n}[/]\n"
                + f"  Skills           [{TOKENS.accent_red}]{counts.blocked_skills}[/] blocked   "
                f"[{TOKENS.accent_green}]{counts.allowed_skills}[/] allowed\n"
                f"  MCPs             [{TOKENS.accent_red}]{counts.blocked_mcps}[/] blocked   "
                f"[{TOKENS.accent_green}]{counts.allowed_mcps}[/] allowed"
            )

        doctor_summary = "not yet run"
        doctor_lines: list[str] = []
        if not doctor.empty:
            doctor_summary = "  ".join(doctor.summary_parts) or "no data"
            doctor_summary += f"  {doctor.age_label}"
            if doctor.run_outcome:
                outcome_color = {
                    "healthy": TOKENS.accent_green,
                    "warning": TOKENS.accent_amber,
                    "failed": TOKENS.accent_red,
                    "stale": TOKENS.accent_blue,
                }.get(doctor.run_outcome, TOKENS.accent_amber)
                doctor_summary += (
                    f"  [{outcome_color} bold]outcome={doctor.run_outcome}[/]"
                )
            if doctor.stale:
                doctor_summary += " (stale)"
            if doctor.repair_summary_parts:
                doctor_lines.append(
                    "  Repairs  " + "  ".join(doctor.repair_summary_parts)
                )
            for check in doctor.checks[:2]:
                color = TOKENS.accent_red if check.badge == "FAIL" else TOKENS.accent_amber
                if check.badge == "STALE":
                    color = TOKENS.accent_blue
                doctor_lines.append(f"  [{color}][{check.badge}][/] {check.label} {check.detail}".rstrip())
        if not doctor_lines:
            doctor_lines.append("  Press d to run doctor.")

        ai_lines: list[str] = []
        if ai_box.rows:
            ai_lines.extend(
                f"  {row.state_badge} {row.name:<24} {row.vendor:<20} {row.confidence} {row.seen_label}"
                for row in ai_box.rows[:4]
            )
            if ai_box.overflow:
                ai_lines.append(f"  +{ai_box.overflow} more")
        else:
            ai_lines.append(f"  {ai_box.message or 'no AI agents detected yet'}")

        uptime = ""
        if health is not None and health.uptime_ms and not self.overview_model.gateway_down():
            uptime = f"  up {format_duration(timedelta(milliseconds=health.uptime_ms))}"
        keys = self.overview_model.keys_status()
        if keys.available:
            keys_line = keys.label or "all required set"
        else:
            keys_line = "not checked yet - press 0 for Setup, then r to refresh credentials"
        scanner_override_summary = self.overview_model.scanner_overrides_summary()
        scanner_override_line = (
            f"  overrides      {rich_escape(scanner_override_summary)}\n" if scanner_override_summary else ""
        )
        scanner_context = ""
        if enf_selected:
            policy_label = self._connector_policy_label(enf_selected)
            if policy_label:
                scanner_context += f"  policy         {policy_label}\n"
            if selected_scan is None:
                scanner_context += "  coverage       scan pending\n"
            else:
                scanner_context += (
                    f"  coverage       {selected_scan['scanned']}/{selected_scan['scannable']} assets\n"
                )
        # Escape the lowercase hotkey labels: Rich parses ``[s]`` /
        # ``[d]`` / ``[i]`` / ``[g]`` / ``[m]`` / ``[l]`` as opening
        # style tags and silently drops the bracketed text from the
        # rendered overview, so the operator sees ``Scan all`` with
        # no key to press.
        quick = (
            "\\[s] Scan  \\[d] Doctor  \\[G] Gateway  \\[z] AI Discovery  "
            "\\[i] Inventory  \\[g] Setup"
        )
        return (
            "[bold #22D3EE]Overview[/]  [#9FB2CC]Command center for live risk, setup health, and next actions.[/]\n"
            f"[italic]DefenseClaw v{__version__}{uptime}[/]\n\n"
            f"{connector_scope}"
            f"[bold {TOKENS.accent_green}]WHAT NEEDS ATTENTION[/]\n"
            + "\n".join(notice_lines)
            + "\n\n"
            f"[bold {TOKENS.accent_blue}]SERVICES[/]\n{services_text}\n\n"
            f"[bold {TOKENS.accent_cyan}]RUNTIME[/]\n{runtime_text}\n\n"
            + observability_text
            + (
                f"[bold {TOKENS.accent_amber}]ENFORCEMENT · {enf_selected}[/]\n"
                if enf_selected
                else f"[bold {TOKENS.accent_amber}]ENFORCEMENT[/]\n"
            )
            + f"{enforcement_text}\n\n"
            + (
                f"[bold {TOKENS.accent_green}]CONFIGURATION · {enf_selected}[/]\n"
                if enf_selected
                else f"[bold {TOKENS.accent_green}]CONFIGURATION[/]\n"
            )
            + f"{config_text}\n\n"
            + connectors_text
            + (
                f"[bold {TOKENS.accent_orange}]SCANNERS · {enf_selected}[/]\n"
                if enf_selected
                else f"[bold {TOKENS.accent_orange}]SCANNERS[/]\n"
            )
            + scanner_context
            + scanner_override_line
            + f"  skill-scanner  {'installed' if self.overview_model.skill_scanner_available else 'missing'}\n"
            f"  credentials    {keys_line}\n\n"
            f"[bold {TOKENS.accent_pink}]DOCTOR[/]  {doctor_summary}\n" + "\n".join(doctor_lines) + "\n\n"
            f"[bold {TOKENS.accent_cyan}]DISCOVERED AI AGENTS[/]\n" + "\n".join(ai_lines) + "\n\n"
            f"[bold {TOKENS.text_primary}]ACTIONS[/]  {quick}\n"
            "[#9FB2CC]Use the tabs or number keys to drill into Alerts, Audit, Logs, and Setup.[/]"
        )

    def _inventory_detail_short(self) -> bool:
        """An open Inventory detail on a short terminal (up to 30 rows).

        At 80x24 the filter chips and the multi-connector strip left the
        detail card one row, its top border, and PgDn showed nothing (B-32).
        While a detail is open those two give their rows to it; the sub-tab
        bar stays, and Esc brings them back.
        """

        height = int(getattr(self.size, "height", 0) or 0)
        return bool(self.inventory_model.detail_open) and 0 < height <= 30

    def _inventory_body_text(self) -> str:
        # The sub-tabs are the button bar right below, so they are not repeated
        # here: the text copy took two rows at 80x24 and left the table 3 to 6
        # rows (GAP-2051). The per-tab counts are in the Summary table.
        scope = self.inventory_model.scope_state()
        scanned = [chip.category for chip in scope.chips if chip.active]
        scan_scope = (
            "all categories"
            if not self.inventory_model.category_scope
            else ", ".join(scanned) + (" (fast)" if self.inventory_model.is_fast_scan() else "")
        )
        filter_text = (
            f"  [{TOKENS.text_muted}]showing:[/] {self.inventory_model.filter}" if self.inventory_model.filter else ""
        )
        if (self.inventory_model.active_sub == "ide_plugins"
                and self.inventory_model.inventory is not None
                and self.inventory_model.inventory.ide_partial):
            scan_scope += " · partial installation"

        # 8.13: surface the shared connector filter chip (multi-connector
        # installs) so it's explicit which connector's inventory is shown and
        # how to change it. Empty for single-connector installs.
        connector_chip = self._connector_chip_text()
        # Keys are in the hint bar and the ? sheet; a "Keys:" line here
        # pushed the table below the fold at 80x24.
        return (
            f"[bold #22D3EE]Inventory[/]  [{TOKENS.text_muted}]r scans:[/] {scan_scope}{filter_text}\n"
            f"{connector_chip}"
        ).rstrip("\n")

    def _logs_body_text(self) -> str:
        """Header, search and (for Verdicts) the extra filter rows.

        The source tabs and filter presets are the two button bars right
        below, so they are not repeated here. They were, with numbers
        ("2 Verdicts") that read as shortcuts although digits switch
        panels, and at 80x24 those rows hid every log line.
        """

        header = self.logs_model.header_state()
        source = next((tab.label for tab in header.tabs if tab.active), "")
        status_color = TOKENS.accent_green if header.status.style_key == "live" else TOKENS.accent_amber
        lines = [
            f"[bold #22D3EE]Logs[/]  [{TOKENS.accent_violet} bold]{rich_escape(source)}[/]  "
            f"[{status_color} bold]{header.status.label}[/]  {header.line_count_label}",
        ]
        if header.search_label:
            lines.append(f"[{TOKENS.accent_cyan}]{rich_escape(header.search_label)}[/]")
        if header.search_prompt:
            lines.append(f"[{TOKENS.accent_cyan}]{rich_escape(header.search_prompt)}[/]")
        for group in self.logs_model.chip_groups():
            if group.group == "preset":
                continue
            chips = "  ".join(
                f"[{TOKENS.accent_violet} bold]{chip.label}[/]"
                if chip.active
                else f"[{TOKENS.text_secondary}]{chip.label}[/]"
                for chip in group.chips
            )
            lines.append(f"{group.shortcut} {group.label} {chips}")
        if not self._table_rows:
            error = self.logs_model.error_messages.get(self.logs_model.source, "")
            if error:
                lines.append(f"[{TOKENS.accent_amber}]{rich_escape(error)}[/]")
            elif self.logs_model.lines.get(self.logs_model.source):
                lines.append(f"[{TOKENS.text_muted}]No lines match this filter. Press 1 for All.[/]")
            else:
                lines.append(
                    f"[{TOKENS.text_muted}]No {rich_escape(source)} lines yet. They appear here once "
                    "the gateway is running (run doctor from : if it isn't).[/]"
                )
        return "\n".join(lines)

    def _audit_body_text(self) -> str:
        toolbar = self.audit_model.toolbar_state()
        # Escape the literal brackets around each action key so Rich
        # treats ``[e] export`` as plain text. Without the backslashes
        # the toolbar emitted a string like ``[e] export filter`` that
        # Rich's markup parser interpreted as an opening tag with
        # style ``e``; the renderer then raised
        # ``MissingStyle: 'e' is not a valid color`` and crashed the
        # whole TUI the moment the Audit panel was rendered (which
        # happens on every panel switch, every health poll, and every
        # ``_render_chrome`` call after a setup change like toggling
        # redaction).
        actions = "  ".join(f"\\[{action.key}] {action.label}" for action in toolbar.actions)
        # The rest of the keys are in the hint bar and the ? sheet; the body
        # keeps to one header line, the active filter and the search prompt
        # so the event table stays on screen at 80x24.
        lines = [f"[bold #22D3EE]Audit Trail[/]  {toolbar.summary_label}  [{TOKENS.text_muted}]{actions}[/]"]
        # ``filter_label`` and ``search_prompt`` are operator-supplied:
        # the filter chip and the ``/`` search field both echo whatever
        # the user typed (e.g. ``target:[skill]``). Without escaping,
        # ``[skill]`` parses as a style tag named ``skill`` and the
        # render path re-trips the same ``MissingStyle`` /
        # ``StyleSyntaxError`` crash the action-key fix above closed.
        # ``_safe_body_renderable`` catches the fallout defensively,
        # but escaping at source means we never waste a render frame.
        if toolbar.filter_label:
            lines.append(rich_escape(toolbar.filter_label))
        if toolbar.search_prompt:
            lines.append(f"[{TOKENS.accent_cyan}]{rich_escape(toolbar.search_prompt)}[/]")
            lines.append(
                f"[{TOKENS.text_muted}]Search by field: severity:HIGH action:block target:skill run:<id>. "
                "Enter applies, Esc clears.[/]"
            )
        if self.audit_model.error_message:
            lines.append(
                f"[{TOKENS.accent_amber}]{rich_escape(self.audit_model.error_message)}; "
                "showing the last successful snapshot.[/]"
            )
        if not self.audit_model.items and not self.audit_model.error_message:
            if self.audit_model.loading:
                lines.append(
                    f"[{TOKENS.text_muted}]Loading audit events... a large audit database can take "
                    "a minute to read.[/]"
                )
            else:
                lines.append(
                    f"[{TOKENS.text_muted}]No audit events yet. Scans, blocks, approvals and config "
                    "changes are recorded here as they happen.[/]"
                )
        elif not self.audit_model.filtered and not self.audit_model.filtering:
            if not self.audit_model.filter_text and self.audit_model.hidden_routine_count():
                lines.append(f"[{TOKENS.text_muted}]Only routine events exist. Press l to show them.[/]")
            else:
                # A search with no matches showed an empty table and no text
                # (GAP-1631).
                lines.append(f"[{TOKENS.text_muted}]No events match the search or filter. Esc clears it.[/]")
        return "\n".join(lines)

    def _set_status(self, text: str) -> None:
        # Re-renders pass the current text back in (a resize, a panel
        # render). Only new text restarts the clock and changes the owning
        # panel, or a "Done: ..." stayed on every panel after a resize
        # (GAP-1821).
        if text != self.status_text or self._status_panel is None:
            self._status_panel = self.active_panel
            self._status_set_at = time.monotonic()
        self.status_text = text
        width = int(getattr(self.size, "width", 0) or 0)
        # The strip gets the cells the line has left after the text, the
        # padding (2) and the separator (5), so it ends on a whole segment.
        status_model = self._hint_status_model()
        strip = render_status_strip(
            status_model,
            width=width - 2 - _status_text_cells(text) - 5 if width > 0 else None,
        )
        rendered = f"{text}  [#444444]│[/]  {strip}" if strip else text
        shortened = False
        if any(
            service.label not in strip
            for service in (status_model.gateway, status_model.watchdog, status_model.guardrail)
        ):
            # The 80-column footer keeps Gateway, Watchdog and Guardrail and
            # lets the digest, then "gen N", give way. A command result
            # ("Command cancelled.", "Done: ...") goes through it too while
            # it stays whole; it kept gen and digest and dropped Watchdog
            # and Guardrail (GAP-0524).
            narrow = render_status_with_hint(status_model, text, max(0, width - 2))
            if not _is_command_result(text) or _keeps_whole_text(narrow, text):
                rendered = narrow
            else:
                # A failed command's "<command> failed (exit 2). Activity
                # shows the output." filled the 80-column line, so Gateway,
                # Watchdog and Guardrail went (GAP-0524). Say the same thing
                # shorter until it fits whole beside them.
                for shorter in _shorter_command_results(text):
                    narrow = render_status_with_hint(status_model, shorter, max(0, width - 2))
                    if _keeps_whole_text(narrow, shorter):
                        rendered = narrow
                        shortened = True
                        break
        if self._config_error:
            rendered = f"[bold {TOKENS.accent_red}]{rich_escape(self._config_error)}[/]"
        elif not shortened and _is_command_result(text) and _status_text_fills_line(text, self.size.width):
            # A "Done: ..." fitted to the line lost its last cell to the "…"
            # of the cut-off health strip ("press i for readines…", GAP-2133).
            rendered = text
        # ``text`` is operator-supplied via every ``_set_status`` caller —
        # including ``self.audit_model.active_filter_label()`` and the
        # logs search prompt — both of which echo whatever was typed
        # into the ``/`` field. Without ``_safe_body_renderable`` the
        # f-string below would feed ``Static.update`` markup like
        # ``[red] │ …`` and Textual's renderer would later trip
        # ``MissingStyle`` (same root cause as the audit toolbar
        # crash). Build a Text object via the defensive wrapper so a
        # hostile filter degrades to plain text instead of tearing
        # down the status strip mid-frame.
        try:
            status = self.query_one("#status", Static)
        except NoMatches:
            return
        if rendered == self._last_status_signature:
            return
        status.update(self._safe_body_renderable(rendered))
        self._last_status_signature = rendered

    def _write_activity(self, text: str) -> None:
        self._activity_open_line = None
        self.activity_lines.append(text)
        self._activity_log_write(self.query_one("#activity", RichLog), text)

    def _activity_log_write(self, log: RichLog, content: object) -> None:
        width = self._activity_write_width(log)
        if width is None:
            log.write(content)
        else:
            log.write(content, width=width)

    def _activity_write_width(self, log: RichLog) -> int | None:
        """Wrap width for a line written while the Activity log is hidden.

        A hidden RichLog has no width, so it wrapped each line at its
        78-column minimum and kept that wrap when shown in a 160-column
        terminal (GAP-1911). Use the width the log gets when shown: the
        screen less the log's margin, border, padding and scrollbar.
        """

        region = getattr(log, "scrollable_content_region", None)
        if region is None or region.width > 0:
            return None
        width = self.size.width - 8
        return width if width > log.min_width else None

    def _write_activity_safe(self, text: str, *, continues: bool = False) -> None:
        """Write subprocess output to the Activity RichLog without ever
        crashing the markup parser AND honouring terminal ANSI colors.

        Two failure modes this closes:

        1. Markup crash. The Activity RichLog is created with
           ``markup=True`` so the intentional-style writes
           (``[#FBBF24]running[/] foo``) light up with color. That
           makes raw subprocess stdout the single biggest source of
           MarkupError / MissingStyle frames in the TUI — a progress
           bar like ``Selection [3]:`` or an installer's ``[INFO]``
           prefix takes down the whole frame and never refreshes
           again until the panel is re-mounted.
        2. ANSI leak. ``defenseclaw`` subprocess output flows through
           ``ux.warn`` / ``ux.ok`` / ``click.style`` etc., all of
           which emit raw ANSI escape sequences (``\\x1b[1;33m``).
           ``rich_escape`` (the previous implementation) preserved
           those bytes verbatim, so the renderer showed them as
           literal text — operators saw ``[1;33m\u25b3 warning:[0m``
           in the panel instead of an actual yellow warning.

        Fix: route the text through :meth:`rich.text.Text.from_ansi`
        which both interprets SGR codes as Rich styles AND treats
        the resulting content as opaque (no further markup parsing
        re-trips the bracket crash). One call covers both problems
        without needing a separate ``rich_escape`` step.

        ``continues`` adds ``text`` to the output line written last, which
        was shown before its newline arrived ("restarting..." and then its
        mark): that line is written again whole (GAP-2284).
        """

        log = self.query_one("#activity", RichLog)
        if continues and self.activity_lines and self._activity_log_drop_open_line(log):
            text = self.activity_lines.pop() + text
        self.activity_lines.append(text)
        self._activity_open_line = self._activity_log_mark(log)
        self._activity_log_write(log, Text.from_ansi(text))

    @staticmethod
    def _activity_log_mark(log: RichLog) -> tuple[bool, int]:
        """Where the next write lands: (still deferred, index)."""

        deferred = getattr(log, "_deferred_renders", None)
        if not getattr(log, "_size_known", True) and deferred is not None:
            return True, len(deferred)
        return False, len(getattr(log, "lines", ()))

    def _activity_log_drop_open_line(self, log: RichLog) -> bool:
        """Remove the open output line from the Activity log; False if it can't."""

        if self._activity_open_line is None or log.max_lines is not None:
            return False
        deferred, start = self._activity_open_line
        if deferred != self._activity_log_mark(log)[0]:
            return False  # the log got its size since, so the line moved
        if deferred:
            queue = log._deferred_renders
            if len(queue) <= start:
                return False
            while len(queue) > start:
                queue.pop()
            return True
        if len(log.lines) <= start:
            return False
        del log.lines[start:]
        cache = getattr(log, "_line_cache", None)
        if cache is not None:
            cache.clear()
        log.refresh()
        return True

    def _export_audit(self, path: Path | None) -> Path:
        target = path or Path("defenseclaw-audit-export.json")
        if not target.is_absolute():
            target = (self.data_dir or Path.cwd()) / target
        target = target.resolve(strict=False)
        # Each export is a new timestamped file; the fixed name silently
        # replaced the previous export (GAP-1533).
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        candidate = target.with_name(f"{target.stem}-{stamp}{target.suffix}")
        counter = 2
        while candidate.exists():
            candidate = target.with_name(f"{target.stem}-{stamp}-{counter}{target.suffix}")
            counter += 1
        target = candidate
        managed_data_dir = self.data_dir.resolve(strict=False) if self.data_dir is not None else None
        protect_parent = managed_data_dir is not None and target.parent.is_relative_to(managed_data_dir)
        rows = []
        store = getattr(self.audit_model, "store", None)
        for event in self.audit_model.filtered:
            full_event = event
            if store is not None and hasattr(store, "get_event"):
                try:
                    full_event = store.get_event(event.id) or event  # type: ignore[attr-defined]
                except Exception:  # noqa: BLE001 - export the visible row if hydration fails.
                    full_event = event
            rows.append(
                {
                    "id": full_event.id,
                    "timestamp": full_event.timestamp.isoformat(),
                    "action": full_event.action,
                    "target": full_event.target,
                    "actor": full_event.actor,
                    "details": full_event.details,
                    "severity": full_event.severity,
                    "run_id": full_event.run_id,
                }
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_owner_only_text(target, json.dumps(rows, indent=2), protect_parent=protect_parent)
        # F-0781: audit exports can carry sensitive identifiers (targets,
        # actors, run ids), so the file must be owner-only rather than
        # world-readable under the operator's umask.
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    def _refresh_hint(self) -> None:
        hint = self.query_one("#hint", HintBar)
        active_panel = (
            "first-run" if self.active_panel == "setup" and self.first_run_model.active else self.active_panel
        )
        elapsed_secs = (
            int(time.monotonic() - self._command_started_at)
            if self.command_running and self._command_started_at
            else 0
        )
        critical_alerts = self.alerts_model.critical_count()
        hidden_critical = 0
        connector_filter = self._connector_filter() if active_panel in {"overview", "alerts"} else ""
        if connector_filter:
            # Alerts opens filtered to the connector, so count what it will
            # show; an alert with no connector is outside the filter (GAP-1253).
            # The Alerts hint counts the same rows as its list (GAP-1582).
            self._sync_signal_connector_filters()
            scoped = self.alerts_model.scope_severity_counts()
            scoped_critical = scoped["CRITICAL"] + scoped["HIGH"]
            hidden_critical = max(critical_alerts - scoped_critical, 0)
            critical_alerts = scoped_critical
        hint_state = HintState(
            active_panel=active_panel,
            filter_active=self._active_filter_label(),
            critical_alerts=critical_alerts,
            total_alerts=sum(self.alerts_model.severity_counts().values()),
            commands_run=self.commands_run,
            command_running=self.command_running,
            command_label=self.command_label,
            command_elapsed_secs=elapsed_secs,
            logs_paused=bool(self.logs_model.paused),
            new_lines_since_pause=int(self.logs_model.new_lines_since_pause),
            panel_view=self._hint_panel_view(active_panel),
            panel_keys=self._hint_panel_keys(active_panel),
            panel_conditions=self._hint_panel_conditions(active_panel),
            panel_has_rows=bool(self._table_rows) if active_panel == "sandboxes" else True,
            not_configured=self.config is None,
            connector_filter=friendly_connector_name(connector_filter) if connector_filter else "",
            hidden_critical_alerts=hidden_critical,
            palette_open=self.query_one("#command-input", Input).has_class("open"),
        )
        hint.refresh_hint(hint_state, self._hint_status_model())
        self.hint_text = str(getattr(hint, "content", ""))

    def _hint_panel_keys(self, active_panel: str) -> str:
        if active_panel == "sandboxes":
            return self._sandbox_keys_line()
        return self.policy_model.keys_hint() if active_panel == "policies" else ""

    def _hint_panel_conditions(self, active_panel: str) -> tuple[str, ...]:
        if self.active_panel == "setup":
            return tuple(sorted(setup_keys.setup_conditions(self.setup_model)))
        if active_panel == "ai":
            return self.ai_discovery_model.hint_conditions()
        return ()

    def _hint_panel_view(self, active_panel: str) -> str:
        if active_panel == "sandboxes":
            return self.sandbox_model.view
        if active_panel == "routing":
            return self.routing_model.view + ("-managed" if self.routing_model.managed else "")
        if active_panel == "vault":
            return "vault-rows" if self.vault_model.entries else "vault"
        if active_panel == "policies":
            return self.policy_model.view
        if self.active_panel == "setup":
            return self._setup_view()
        if active_panel == "registries" and self.registries_model.detail_open:
            return "detail"
        if active_panel == "inventory" and self.inventory_model.detail_open:
            return "detail"
        if active_panel == "alerts" and self.alerts_model.detail_open:
            return "detail"
        return ""

    def _active_filter_label(self) -> str:
        if self.active_panel == "alerts":
            alerts = self.alerts_model
            if not (alerts.filter_text or alerts.severity_filter or alerts.show_all_severities):
                # The default actionable queue is not a filter to clear.
                return ""
            return alerts.active_filter_label()
        if self.active_panel == "audit":
            return self.audit_model.active_filter_label()
        if self.active_panel == "logs":
            return self.logs_model.search_text or self.logs_model.filter_mode
        if self.active_panel == "inventory":
            return self.inventory_model.filter
        if self.active_panel == "ai":
            return self.ai_discovery_model.filter_text
        if self.active_panel in self.catalog_models:
            return self.catalog_models[self.active_panel].filter_text
        return ""

    def _hint_status_model(self) -> StatusModel:
        # Missing required credentials surface on a dedicated "Keys"
        # pill instead of being overlaid onto Guardrail. The previous
        # design lit Guardrail red while the SERVICES box showed
        # Guardrail green, because Guardrail can be live even when
        # the gateway-side ``OPENCLAW_GATEWAY_TOKEN`` is absent. The
        # two pills now report distinct, non-conflicting facts.
        missing_keys: tuple[str, ...] = ()
        if not self.first_run_model.active:
            snapshot = getattr(self.setup_model, "credential_snapshot", None)
            missing_required = tuple(getattr(snapshot, "missing_required", ()) or ())
            missing_keys = tuple(row.env_name for row in missing_required if row.env_name)

        guardrail_state = self.overview_model.subsystem_state("guardrail") or "disabled"
        guardrail_detail = self.overview_model.service_detail("guardrail")
        guardrail = ServiceStatus("Guardrail", guardrail_state, guardrail_detail)

        # Gateway reports authenticated sidecar API availability, not the
        # optional fleet uplink in ``/health.gateway``.  The latter is
        # intentionally disabled in healthy hook-only deployments.
        gateway_availability = self.overview_model.gateway_availability()
        gateway_state = gateway_availability.state or "unknown"
        gateway_detail = gateway_availability.last_error or self.overview_model.service_detail("gateway")

        # Context pills (connector / redaction / policy) only render
        # when we have a loaded configuration to draw from. Before
        # config is loaded ``cfg`` is None, and claiming "Redaction
        # ON" or a policy posture in that window would be a lie — so
        # we suppress those pills entirely and let the operator see
        # the bare subsystem strip until config loads.
        cfg = self.overview_model.cfg
        connector_name = ""
        redaction_label = ""
        redaction_on = True
        policy_posture = ""
        if cfg is not None:
            connector_name = self.overview_model.active_connector_name() or (cfg.claw_mode or "").strip()
            # E4: in a multi-connector install the single connector pill
            # would name only the primary, hiding the fact that N
            # connectors are live. Surface the active connector filter — the
            # selected connector when filtered, else "All connectors (N)" —
            # so the strip stays honest. Single-connector installs keep the
            # bare name.
            actives = self._active_connector_names()
            if len(actives) > 1:
                selected = self._connector_filter()
                if selected:
                    connector_name = f"{selected} (filtered)"
                else:
                    connector_name = f"All connectors ({len(actives)})"
            redaction_on = True
            redaction_label = _v8_redaction_summary(self.overview_model.observability_status)
            mode = (cfg.guardrail_mode or "").strip().lower()
            active_policy = self.policy_model.active_policy()
            if not cfg.guardrail_enabled:
                # "policy default · action" implied enforcement while the
                # guardrail was off (GAP-1561).
                policy_posture = "guardrail off"
            elif active_policy is not None:
                policy_posture = f"policy {active_policy.name}" + (f" · {mode}" if mode else "")
            elif mode:
                policy_posture = f"policy {mode}"

        # The applied generation and digest sit next to the gateway in the
        # strip, so the one-line bar cuts the ambient pills, not this, on a
        # narrow terminal (GAP-0042); an 80-column bar gets a shorter digest.
        health = self.overview_model.health
        compact = int(getattr(self.size, "width", 0) or 0) < 100
        applied = health.applied_policy_label(8 if compact else 12) if health is not None else ""

        return StatusModel(
            gateway=ServiceStatus("Gateway", gateway_state, gateway_detail),
            watchdog=ServiceStatus("Watchdog", self.overview_model.subsystem_state("watcher")),
            guardrail=guardrail,
            missing_keys=missing_keys,
            connector=connector_name,
            redaction_label=redaction_label,
            redaction_on=redaction_on,
            policy_posture=policy_posture,
            applied_policy=applied,
            commands_run=int(self.commands_run),
            active_alerts=(
                self.alerts_model.connector_scope_count()
                if self.alerts_model.connector_filter
                else self.alerts_model.total_count() or self.overview_model.enforcement.active_alerts
            ),
            command_running=self.command_running,
            version=__version__,
        )

    def _panel_table_shape(self) -> object:
        """What besides its columns identifies the shared table's layout.

        A change rebuilds the table instead of patching its rows. Setup's
        task groups (and config sections) share one column set, and patching
        rows kept the previous group's column widths painted on a real
        terminal, cutting off a longer task name.
        """

        if self.active_panel == "registries" or self.active_panel in self.catalog_models:
            # Auto-width columns never shrink when rows are patched, so a
            # status that got shorter after a good sync kept its wide column
            # until a restart (GAP-2347), and a Skills refresh after the data
            # changed kept the old rows' widths beside the new fitted cells,
            # 4 cells wider than the body with Details cut (GAP-2642). The
            # widest cell per column decides.
            return tuple(max((len(cell) for cell in column), default=0) for column in zip(*self._table_rows))
        if self.active_panel != "setup":
            return False
        model = self.setup_model
        if model.form_active:
            # Textual's auto-width columns never shrink when rows are patched,
            # but the hint is wrapped to the room the current rows leave. When
            # a connector change dropped the long "Verify After Setup" row the
            # hint was cut at the edge instead of wrapping (GAP-2131), so the
            # cells that size the columns before the hint rebuild the table.
            return ("form", tuple(row[:-1] for row in self._table_rows))
        view = self._setup_view()
        if view == "wizards":
            # The Status cells wrap to the width (GAP-2502), and patched rows
            # keep their old column widths, so a resize rebuilds the table.
            return (view, setup_center.active_group(model), int(getattr(self.size, "width", 0) or 0))
        if view == "config":
            # The column sizes depend on the width (narrow screens ellipsize
            # values), so a resize rebuilds the table instead of keeping the
            # wide layout's column widths (GAP-1166).
            return (view, model.active_section, int(getattr(self.size, "width", 0) or 0))
        return view

    def _fit_to_screen(
        self,
        columns: tuple[str, ...],
        rows: tuple[tuple[str, ...], ...],
        *,
        drop: tuple[str, ...] = (),
    ) -> tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]:
        """Columns and rows that fit the body, so no column is clipped at the edge (GAP-0908).

        The table spans the body less its borders, padding and the vertical
        scrollbar a long list shows (9 cells, GAP-2624).
        """

        width = int(getattr(self.size, "width", 0) or 0)
        return fit_table(columns, rows, max(0, width - 9), drop=drop) if width else (columns, rows)

    def _render_panel_table(self) -> None:
        table = self.query_one("#panel-table", DataTable)
        if not self._table_columns:
            with self._programmatic_table_update():
                table.add_class("hidden")
            # Retain the hidden table and its signature. Overview/Activity do
            # not own table rows, and clearing here forced an unchanged Alerts
            # feed to rebuild all 500 rows merely because the operator glanced
            # at Overview. A different table panel still rebuilds (its panel id
            # changes the signature), while returning directly can reveal the
            # cached table with no mutation at all.
            return

        # Idempotence guard: cursor-only changes and small streaming deltas
        # stay on fast paths below; a full teardown is the fallback for a new
        # panel/shape or a large content rewrite. Without this the 2 s refresh
        # ticker cleared every row, reset the cursor, and re-stole focus — so
        # the Logs/Audit feeds jumped while operators tried to read them.
        cursor_row = self._active_table_cursor() if self._table_rows else -1
        signature = (
            self.active_panel,
            self._table_columns,
            self._table_rows,
            cursor_row,
            self._panel_table_shape(),
        )
        if signature == self._last_table_signature:
            table.remove_class("hidden")
            return

        # A cursor move does not change table content. Keep Textual's
        # existing row/cell caches intact and move only the cursor instead of
        # clearing and re-adding every row. This matters most for Logs (up to
        # 5,000 rows), but also keeps Audit/Alerts navigation consistently
        # responsive as their histories grow.
        previous = self._last_table_signature
        if previous is not None and (
            signature[0],
            signature[1],
            signature[2],
            signature[4],
        ) == (
            previous[0],
            previous[1],
            previous[2],
            previous[4],
        ):
            with self._programmatic_table_update():
                self._position_panel_table_cursor(table, cursor_row)
            self._last_table_signature = signature
            return

        # Streaming tails usually change by only a handful of rows. Reuse
        # the retained middle of the DataTable and apply that small delta;
        # clearing/re-adding the full 5,000-row tail caused a visible hitch
        # on every two-second log refresh.
        same_table_shape = previous is not None and (
            signature[0],
            signature[1],
            signature[4],
        ) == (
            previous[0],
            previous[1],
            previous[4],
        )
        delta_applied = False
        if same_table_shape:
            with self._programmatic_table_update():
                delta_applied = self._update_panel_table_delta(table, previous[2], self._table_rows)
                if delta_applied:
                    table.remove_class("hidden")
                    self._position_panel_table_cursor(table, cursor_row)
        if delta_applied:
            self._last_table_signature = signature
            return

        with self._programmatic_table_update():
            table.remove_class("hidden")
            table.clear(columns=True)
            self._rendered_table_row_keys.clear()
            table.add_columns(*self._table_columns)
            for row in self._table_rows:
                self._append_panel_table_row(table, row)
            if self._table_rows:
                self._position_panel_table_cursor(table, cursor_row)
        self._last_table_signature = signature

    async def _render_panel_table_responsive(self, snapshot: _PanelRenderSnapshot) -> bool:
        """Apply a large immutable table snapshot without starving input."""

        if (
            snapshot.generation != self._panel_render_generation
            or snapshot.panel != self.active_panel
            or getattr(self, "_app_shutting_down", False)
        ):
            return False
        table = self.query_one("#panel-table", DataTable)
        columns = snapshot.table_columns
        rows = snapshot.table_rows
        if not columns:
            self._render_panel_table()
            return True

        cursor_row = self._active_table_cursor() if rows else -1
        signature = (
            snapshot.panel,
            columns,
            rows,
            cursor_row,
            self._panel_table_shape(),
        )
        previous = self._last_table_signature
        if signature == previous:
            table.remove_class("hidden")
            return True

        if previous is not None and (
            signature[0],
            signature[1],
            signature[2],
            signature[4],
        ) == (
            previous[0],
            previous[1],
            previous[2],
            previous[4],
        ):
            with self._programmatic_table_update():
                self._position_panel_table_cursor(table, cursor_row)
            self._last_table_signature = signature
            return True

        same_table_shape = previous is not None and (
            signature[0],
            signature[1],
            signature[4],
        ) == (
            previous[0],
            previous[1],
            previous[4],
        )
        if same_table_shape:
            with self._programmatic_table_update():
                delta_applied = self._update_panel_table_delta(table, previous[2], rows)
                if delta_applied:
                    table.remove_class("hidden")
                    self._position_panel_table_cursor(table, cursor_row)
            if delta_applied:
                self._last_table_signature = signature
                return True

        if len(rows) <= 128 and table.row_count <= 128:
            self._render_panel_table()
            return True

        # A canceled partial commit has no valid signature. Keep it hidden and
        # bulk-clear its internal maps once; row-by-row teardown is quadratic
        # in Textual and was itself a major Windows stall source.
        self._last_table_signature = None
        with self._programmatic_table_update():
            table.add_class("hidden")
            table.clear(columns=True)
            self._rendered_table_row_keys.clear()
            table.add_columns(*columns)

        batch_size = 16
        for start in range(0, len(rows), batch_size):
            if (
                snapshot.generation != self._panel_render_generation
                or snapshot.panel != self.active_panel
                or getattr(self, "_app_shutting_down", False)
            ):
                return False
            with self._programmatic_table_update():
                for row in rows[start : start + batch_size]:
                    self._append_panel_table_row(table, row, columns=columns)
            await asyncio.sleep(0)

        if (
            snapshot.generation != self._panel_render_generation
            or snapshot.panel != self.active_panel
            or getattr(self, "_app_shutting_down", False)
        ):
            return False
        with self._programmatic_table_update():
            table.remove_class("hidden")
            if rows:
                self._position_panel_table_cursor(table, cursor_row)
        self._last_table_signature = signature
        return True

    @contextmanager
    def _programmatic_table_update(self) -> Iterator[None]:
        """Suppress model cursor writes during passive table mutations."""

        was_restoring = self._restoring_table_cursor
        self._restoring_table_cursor = True
        try:
            yield
        finally:
            self._restoring_table_cursor = was_restoring

    def _position_panel_table_cursor(self, table: DataTable[Any], cursor_row: int) -> None:
        """Move/focus the shared table without feeding the move back to models."""

        if not self._table_rows:
            return
        # move_cursor fires RowHighlighted; suppress the handler's model
        # write so restoring the cursor here can't pause the Logs stream.
        table.move_cursor(row=cursor_row, column=0, animate=False)
        if self.active_panel == "logs" and not self.logs_model.paused and cursor_row >= len(self._table_rows) - 1:
            # Following the tail: scroll again once the layout settles and the
            # horizontal scrollbar exists, so the newest line sits above it
            # rather than hidden under it (GAP-1216).
            table.call_after_refresh(lambda: table.scroll_to(y=table.max_scroll_y, animate=False))
        # Textual's DataTable binds left/right/enter to its own cursor
        # actions, which silently swallows the keys the setup wizard form
        # relies on. Keep its visual cursor but relinquish focus in that mode.
        if self.active_panel == "setup" and self.setup_model.form_active:
            if self.focused is table:
                self.set_focus(None)
        elif self.focused is None:
            table.focus()

    def _append_panel_table_row(
        self,
        table: DataTable[Any],
        row: tuple[str, ...],
        *,
        columns: tuple[str, ...] | None = None,
    ) -> None:
        active_columns = columns or self._table_columns
        cells = (
            _styled_cell(column, value)
            for column, value in zip(active_columns, row, strict=True)
        )
        key = f"panel-row-{self._next_table_row_key}"
        self._next_table_row_key += 1
        # A wrapped cell (a setup hint) makes its row as tall as it needs.
        height = None if any(isinstance(value, str) and "\n" in value for value in row) else 1
        self._rendered_table_row_keys.append(table.add_row(*cells, key=key, height=height))

    def _update_panel_table_delta(
        self,
        table: DataTable[Any],
        previous_rows: object,
        next_rows: tuple[tuple[str, ...], ...],
    ) -> bool:
        """Apply a small append/sliding-tail delta, or request a full rebuild."""

        if not isinstance(previous_rows, tuple):
            return False
        old_rows = previous_rows
        if len(self._rendered_table_row_keys) != len(old_rows) or table.row_count != len(old_rows):
            return False
        if not old_rows:
            return False

        max_delta = 256
        max_removals = 16
        remove_front = 0
        keep = 0

        # Growing file below the tail cap: retain everything and append.
        if len(next_rows) >= len(old_rows) and next_rows[: len(old_rows)] == old_rows:
            keep = len(old_rows)
        elif next_rows:
            # Sliding capped tail: find the old suffix that became the new
            # prefix. Limit the search to a small batch; larger rewrites are
            # cheaper and safer through DataTable.clear().
            search_limit = min(len(old_rows), max_removals)
            first = next_rows[0]
            for candidate in range(1, search_limit + 1):
                if candidate >= len(old_rows) or old_rows[candidate] != first:
                    continue
                candidate_keep = min(len(old_rows) - candidate, len(next_rows))
                additions = len(next_rows) - candidate_keep
                trailing_removals = len(old_rows) - candidate - candidate_keep
                if (
                    candidate + trailing_removals > max_removals
                    or candidate + trailing_removals + additions > max_delta
                ):
                    continue
                if old_rows[candidate : candidate + candidate_keep] == next_rows[:candidate_keep]:
                    remove_front = candidate
                    keep = candidate_keep
                    break

        # A small changed suffix (for example a final partial log line that
        # was completed) is also safe to patch without rebuilding columns.
        if keep == 0:
            prefix = 0
            for old_row, new_row in zip(old_rows, next_rows):
                if old_row != new_row:
                    break
                prefix += 1
            removals = len(old_rows) - prefix
            if removals <= max_removals and removals + (len(next_rows) - prefix) <= max_delta:
                keep = prefix
            else:
                return False

        remove_back = len(old_rows) - remove_front - keep
        additions = len(next_rows) - keep
        if remove_front + remove_back + additions > max_delta:
            return False

        old_keys = self._rendered_table_row_keys
        for key in old_keys[:remove_front]:
            table.remove_row(key)
        if remove_back:
            for key in old_keys[len(old_keys) - remove_back :]:
                table.remove_row(key)
        self._rendered_table_row_keys = old_keys[remove_front : len(old_keys) - remove_back if remove_back else None]
        for row in next_rows[keep:]:
            self._append_panel_table_row(table, row)
        return True

    # --- shared split layout (widgets/panel_split.py) ------------------------
    #
    # Three hooks, if-chains like the rest of the panel touchpoints. They run
    # on every render (the 2 s refresh too), so they must be pure and cheap.

    def _panel_nav(self, panel: str) -> tuple[NavItem, ...]:
        """The navigation list for ``panel``; empty when it has none.

        Shown left of the table from ``NAV_MIN_WIDTH`` columns. Narrower
        terminals rely on the panel's own one-line switcher in ``#body``
        (``_body_nav_switcher`` draws one from the same items).
        """

        if panel == "setup":
            return self._setup_panel_nav()
        if panel == "policies":
            return self._policy_panel_nav()
        return ()

    def _panel_aside(self, panel: str) -> RenderableType | None:
        """Detail for the selected row of ``panel``; None when it has none.

        Shown right of the table from ``ASIDE_MIN_WIDTH`` columns, otherwise
        in ``#detail-panel`` below the table when ``_detail_text()`` is
        empty. Return ``Aside(title, body)`` to title the pane.
        """

        if panel == "setup":
            return self._setup_panel_aside()
        if panel == "policies":
            return self._policy_panel_aside()
        return None

    def _select_panel_nav(self, panel: str, key: str) -> bool:
        """Choose the nav item whose ``NavItem.key`` is ``key``.

        Called for a click on the nav list or the body switcher; panels call
        it from their own keys too. Return True when something changed (the
        caller re-renders).
        """

        if panel == "setup":
            return self._select_setup_nav(key)
        if panel == "policies":
            return self._select_policy_nav(key)
        return False

    def _body_nav_switcher(self, items: tuple[NavItem, ...], line: int) -> str:
        """One-line switcher markup for body line ``line``; clicks select items."""

        switcher = nav_switcher(items, max(20, self._body_width()))
        self._nav_switcher_hit = (self.active_panel, line, switcher)
        return switcher.markup

    def _body_width(self) -> int:
        # #body-panel has a 1-column margin and 2 columns of padding per side.
        width = int(getattr(self.size, "width", 0) or 0)
        return (width if width > 0 else 80) - 6

    def _handle_nav_switcher_click(self, x: int, y: int) -> bool:
        hit = self._nav_switcher_hit
        if hit is None or self.help_open:
            return False
        panel, line, switcher = hit
        if panel != self.active_panel or y != line:
            return False
        key = switcher.key_at(x)
        if key is None:
            return False
        if self._select_panel_nav(panel, key):
            self._render_chrome()
        return True

    @on(PanelNav.Selected)
    def _on_panel_nav_selected(self, event: PanelNav.Selected) -> None:
        event.stop()
        if len(self.screen_stack) > 1 or self.help_open:
            return
        if self._select_panel_nav(self.active_panel, event.key):
            self._render_chrome()

    def _render_panel_split(self) -> None:
        """Show the active panel's nav list and aside where the width allows."""

        self._panel_aside_below = None
        try:
            split = self.query_one("#panel-split", Horizontal)
            nav = self.query_one("#panel-nav", PanelNav)
            aside_widget = self.query_one("#panel-aside", Static)
            table = self.query_one("#panel-table", DataTable)
        except NoMatches:
            return
        panel = self.active_panel
        # The Overview and the help sheet fill the panel with #body instead.
        idle = self.help_open or panel == "overview"
        split.set_class(idle, "hidden")
        items = () if idle else tuple(self._panel_nav(panel))
        aside = None if idle else self._panel_aside(panel)
        width = int(getattr(self.size, "width", 0) or 0)
        layout = split_layout(width, has_nav=bool(items), has_aside=aside is not None)
        split.set_class(layout.nav, "with-nav")
        split.set_class(layout.aside_below, "aside-below")
        nav.set_class(not layout.nav, "hidden")
        table_title = ""
        if layout.nav:
            nav.show_items(items)
            current = next((item for item in items if item.active), None)
            table_title = rich_escape(current.label) if current is not None else ""
        else:
            nav.clear_items()
        if (table.border_title or "") != table_title:
            table.border_title = table_title or None
        aside_widget.set_class(not layout.aside, "hidden")
        narrow_aside = layout.aside and panel == "setup" and self._setup_view() == "config"
        if split.has_class("narrow-aside") != narrow_aside:
            split.set_class(narrow_aside, "narrow-aside")
            # The config editor fits its Value column to #panel-main's width:
            # fit it again once the narrower aside is laid out (GAP-2253).
            self.call_after_refresh(self._render_chrome)
        if layout.aside and aside is not None:
            title, body = split_aside(aside)
            signature = (panel, title, body)
            if signature != self._last_aside_signature:
                aside_widget.border_title = rich_escape(title) if title else None
                aside_widget.update(self._safe_body_renderable(body) if isinstance(body, str) else body)
                self._last_aside_signature = signature
        elif self._last_aside_signature is not None:
            aside_widget.border_title = None
            aside_widget.update("")
            self._last_aside_signature = None
        if layout.aside_below:
            self._panel_aside_below = aside

    def _hide_panel_split_parts(self, panel: str) -> None:
        """Panel switch: drop the previous panel's nav, aside and titles."""

        self._panel_aside_below = None
        self._last_aside_signature = None
        try:
            split = self.query_one("#panel-split", Horizontal)
            nav = self.query_one("#panel-nav", PanelNav)
            aside_widget = self.query_one("#panel-aside", Static)
            table = self.query_one("#panel-table", DataTable)
            detail = self.query_one("#detail-panel", VerticalScroll)
        except NoMatches:
            return
        split.update_classes(
            {
                "hidden": panel == "overview" or self.help_open,
                "with-nav": False,
                "aside-below": False,
                "narrow-aside": False,
            },
            animate=False,
        )
        self._set_widget_hidden(nav, True)
        nav.clear_items()
        self._set_widget_hidden(aside_widget, True)
        aside_widget.border_title = None
        table.border_title = None
        detail.border_title = None
        detail.remove_class("aside-below")

    def _render_detail_panel(self) -> None:
        panel = self.query_one("#detail-panel", VerticalScroll)
        body = self.query_one("#detail-panel-body", Static)
        detail = self._detail_text()
        self.detail_text = detail
        # A panel's own detail wins; otherwise a narrow terminal shows the
        # aside here (see _render_panel_split).
        below = None if detail else self._panel_aside_below
        panel.set_class(below is not None, "aside-below")
        height, rows, width = self._aside_below_box() if below is not None else (0, 0, 0)
        self._aside_box = (height, rows, width)
        if detail:
            height = self._detail_box_height()
        if below is not None and not self._aside_box_recheck:
            # The box is measured before a panel switch's layout settles (the
            # Setup card took the old panel's height, then grew by a row the
            # next time help closed, GAP-2167). Measure again once it has.
            self._aside_box_recheck = True
            self.call_after_refresh(self._recheck_aside_below_box)
        if self._detail_max_height != (height or None):
            # Inline beats the CSS cap; None hands the cap back to the CSS.
            panel.styles.max_height = height or None
            self._detail_max_height = height or None
        if not detail and below is None:
            if not panel.has_class("hidden"):
                panel.add_class("hidden")
                body.update("")
            panel.border_title = None
            self._last_detail_signature = None
            return
        panel.remove_class("hidden")
        if below is not None:
            title, content = split_aside(below)
            more = getattr(below, "more", "")
            if more and rows > 0 and isinstance(content, Text):
                # Fit one column narrower than the box: text that filled the
                # box exactly got a scrollbar after the help overlay closed,
                # re-wrapped one column narrower, and lost its "… i details"
                # ending behind the scrollbar (GAP-2072).
                content = fit_rows(content, self.console, max(1, width - 1), rows, more)
            signature = (self.active_panel, "aside", title, content)
            if signature != self._last_detail_signature:
                panel.border_title = rich_escape(title) if title else None
                body.update(self._safe_body_renderable(content) if isinstance(content, str) else content)
                panel.scroll_home(animate=False)
                self._last_detail_signature = signature
            return
        panel.border_title = None
        # Same idempotence guard as the body widget. Detail panes are
        # rendered identically every tick when nothing changed (e.g.
        # an alert row is selected and Activity is streaming); the
        # ``Static.update`` was the visible flicker source.
        detail_signature = (self.active_panel, detail)
        if detail_signature != self._last_detail_signature:
            # Detail strings can contain hostile-looking markup the
            # same way bodies do — judge history rows prefix labels
            # with ``[1] Timestamp`` and webhook summaries say
            # ``[enabled] https://…`` — both of which Rich would try
            # to parse as styles ``1`` / ``enabled`` and crash on
            # render. Route every detail update through the same
            # safety wrapper the body uses so a bogus span never
            # tears down the TUI.
            body.update(self._safe_body_renderable(detail))
            # New row / new panel: start at the top so the detail's
            # title and highest-signal lines are visible rather than
            # whatever scroll offset the previous (longer) detail left
            # behind.
            panel.scroll_home(animate=False)
            self._last_detail_signature = detail_signature
            # The detail takes rows from the table: scroll the selected row
            # back into view once the layout settles, or at 80x24 AI
            # Discovery showed Codex while OpenCode's detail was open
            # (GAP-1596).
            self.call_after_refresh(self._keep_table_cursor_visible)

    def _detail_box_height(self) -> int:
        """Inline max height for an open panel detail; 0 keeps the CSS cap."""

        try:
            main = self.query_one("#panel-main")
            panel = self.query_one("#detail-panel", VerticalScroll)
        except NoMatches:
            return 0
        if not panel.has_class("compact"):
            # A tall terminal left ~17 rows empty above a 16-row detail whose
            # last lines (Registries Blocked/Errors/Rejected) were hidden with
            # only a one-cell scrollbar thumb as a cue (GAP-2600): grow into
            # the rows the table does not need, never below the CSS cap.
            return max(16, self._aside_below_box()[0])
        # At 80x24 the Alerts connector strip and a wrapped heading left
        # #panel-main 10 rows: the table's 4-row minimum plus the 7-row
        # compact cap pushed the box's bottom border off the panel (GAP-2606).
        # Shrink the box to what is left so it closes and scrolls.
        main_height = int(main.content_size.height or 0)
        room = main_height - 4 - panel.styles.margin.top
        return max(3, room) if 0 < main_height and room < 7 else 0

    def _recheck_detail_box(self) -> None:
        if not self.is_running or self.help_open or not self.detail_text:
            return
        if (self._detail_box_height() or None) != self._detail_max_height:
            self._render_detail_panel()

    def _recheck_aside_below_box(self) -> None:
        self._aside_box_recheck = False
        if self._panel_aside_below is None or self.help_open:
            return
        if self._aside_below_box() != self._aside_box:
            self._render_detail_panel()

    def _aside_below_box(self) -> tuple[int, int, int]:
        """``(height, rows, width)`` of ``#detail-panel`` showing an aside.

        The CSS caps the pane at 5 rows on a short terminal (16 on a tall
        one). At 80x24 that cut every Setup task detail mid-sentence while the
        short task lists left rows empty above it (GAP-1999), so the pane
        takes every row the table's own rows don't need. ``rows`` and
        ``width`` are the text area inside the border and padding; all three
        are 0 before the first layout.
        """

        try:
            main = self.query_one("#panel-main")
            split = self.query_one("#panel-split", Horizontal)
            table = self.query_one("#panel-table", DataTable)
            panel = self.query_one("#detail-panel", VerticalScroll)
        except NoMatches:
            return 0, 0, 0
        main_height = int(main.content_size.height or 0)
        if main_height <= 0:
            return 0, 0, 0
        # Header row, the rows, a border with a nav, a sideways scrollbar; the
        # CSS keeps at least 4 (and at most 60% with a nav).
        table_rows = table.row_count + 1 + table.styles.gutter.height
        if table.show_horizontal_scrollbar:
            table_rows += 1
        table_rows = max(4, table_rows)
        margin = panel.styles.margin.top
        if split.has_class("with-nav"):
            # The boxed table keeps its height (up to 60%), so the pane gets
            # only what is left or its bottom border falls off the screen.
            height = max(3, main_height - min(table_rows, main_height * 60 // 100) - margin)
        else:
            # The plain table gives up rows (down to 4) for the CSS cap.
            height = max(5 if panel.has_class("compact") else 16, main_height - table_rows - margin)
        gutter = panel.styles.gutter
        return height, height - gutter.height, int(main.content_size.width or 0) - gutter.width

    def _keep_table_cursor_visible(self) -> None:
        try:
            table = self.query_one("#panel-table", DataTable)
        except NoMatches:
            return
        scroll = getattr(table, "_scroll_cursor_into_view", None)
        if table.row_count and callable(scroll):
            scroll(animate=False)

    def _detail_text(self) -> str:
        if self.active_panel == "alerts":
            return self.alerts_model.detail_text()
        if self.active_panel == "policies":
            # The aside hook carries the Policies detail (right of the table,
            # or below it once opened with i on a narrow terminal).
            return ""
        if self.active_panel == "registries" and self.registries_model.detail_open:
            detail = self.registries_model.selected_detail_info()
            if detail is None:
                return ""
            return _detail_pairs_markup(detail.title, detail.fields)
        if self.active_panel == "audit" and self.audit_model.detail_open:
            pairs = self.audit_model.detail_pairs()
            if not pairs:
                return ""
            return _detail_pairs_markup("EVENT", pairs[:18])
        if self.active_panel == "inventory" and self.inventory_model.detail_open:
            detail = self.inventory_model.detail_info()
            if detail is None:
                return ""
            return _detail_pairs_markup(detail.title, detail.fields)
        if self.active_panel in self.catalog_models:
            model = self.catalog_models[self.active_panel]
            if model.detail_open:
                return catalog_detail_text(model.selected())
        if self.active_panel == "ai" and self.ai_discovery_model.detail_open:
            return self._ai_discovery_detail_text()
        if self.active_panel == "logs" and self.logs_model.source in {"verdicts", "otel"}:
            pairs = self.logs_model.selected_detail_pairs()
            if pairs:
                return _detail_pairs_markup("LOG DETAIL", pairs[:14])
        return ""

    def _ai_discovery_detail_text(self) -> str:
        # Product, signal and detector text come from the scanned host.
        lines = [self.ai_discovery_model.detail_header(), *self.ai_discovery_model.detail_lines(limit=8)]
        return "\n".join(rich_escape(line) for line in lines if line)

    def _update_body_only(self) -> None:
        body_widget = self.query_one("#body", Static)
        if self.active_panel == "overview" and not self.help_open:
            try:
                current_scroll_y = self.query_one("#body-scroll", VerticalScroll).scroll_y
            except NoMatches:
                current_scroll_y = None
            with self._connector_hook_event_render_cache():
                renderable = self._overview_renderable()
                body_signature = self._overview_body_signature()
                if body_signature != self._last_body_signature:
                    body_widget.update(renderable)
                    self._last_body_signature = body_signature
                    try:
                        scroller = self.query_one("#body-scroll", VerticalScroll)
                    except NoMatches:
                        scroller = None
                    current_scroll_y = self._restore_overview_scroll(scroller, current_scroll_y)
                self._overview_last_render_scroll_y = current_scroll_y
        else:
            # Same defense-in-depth as ``_render_chrome`` — any panel's
            # body string can contain malformed markup (the audit
            # toolbar's ``[e] export`` was the canonical case) and we
            # must never let a single bad span crash the renderer
            # mid-frame and tear down the TUI.
            text = self._body_text()
            body_signature = (self.active_panel, self.help_open, text)
            if body_signature != self._last_body_signature:
                body_widget.update(self._safe_body_renderable(text))
                self._last_body_signature = body_signature
        self._render_panel_controls()
        self._render_panel_split()
        self._render_detail_panel()

    def _active_table_cursor(self) -> int:
        if self.active_panel == "alerts":
            return self.alerts_model.cursor
        if self.active_panel == "registries":
            return self.registries_model.cursor
        if self.active_panel in self.catalog_models:
            return self.catalog_models[self.active_panel].cursor
        if self.active_panel == "logs":
            return self.logs_model.table_cursor_row()
        if self.active_panel == "audit":
            return self.audit_model.cursor
        if self.active_panel == "inventory":
            return self.inventory_model.cursor
        if self.active_panel == "ai":
            return self.ai_discovery_model.cursor
        if self.active_panel == "sandboxes":
            return self.sandbox_model.cursor
        if self.active_panel == "routing":
            return self.routing_model.cursor
        if self.active_panel == "vault":
            return self.vault_model.cursor
        if self.active_panel == "policies":
            return self.policy_model.cursor
        if self.active_panel == "runtime":
            return self.runtime_model.cursor
        if self.active_panel == "setup":
            return self._setup_cursor()
        return 0

    def _panel_search_active(self) -> bool:
        """Whether the active panel's ``/`` search box is taking typed text."""

        model = {
            "alerts": self.alerts_model,
            "audit": self.audit_model,
            "ai": self.ai_discovery_model,
            "runtime": self.runtime_model,
        }.get(self.active_panel)
        if model is not None:
            return bool(getattr(model, "filtering", False))
        if self.active_panel == "logs":
            return bool(self.logs_model.searching)
        return False

    def _handle_active_panel_key(self, event: events.Key) -> bool:
        if self.help_open:
            return self._scroll_help_body(_panel_key(event))
        key = _panel_key(event)
        # While a panel search box is open, a printable key is text: pass the
        # character exactly as typed. _panel_key folds most capitals for the
        # shortcuts, so typing "MARKER-ASK" showed "MARkER-ASk" (GAP-1214).
        searching = self._panel_search_active()
        if searching and (typed := _typed_character(event)) is not None:
            key = typed
        # 8.13: the connector filter is shared, so ``m`` opens the filter
        # picker on the signal panes too (Alerts/Audit/Logs). These panes
        # don't otherwise bind ``m``. Catalog/Overview/Inventory route ``m``
        # in their own branches below.
        if not searching and key == "m" and self.active_panel in {"alerts", "audit", "logs"}:
            actives = self._active_connector_names()
            if len(actives) > 1:
                self.run_worker(self._open_mode_picker(), exclusive=False, thread=False)
            else:
                # ``m`` did nothing here with one connector (GAP-1986).
                current = _active_connector(self.config)
                only = friendly_connector_name(current) if current else "one connector"
                self._set_status(
                    f"Only {only} is set up, so there is nothing to filter by connector. "
                    "Add one in 0 Setup > Protect an agent."
                )
            return True
        if self.active_panel == "runtime":
            self.runtime_model.short_screen = 0 < self.size.height < 32
            return self._apply_runtime_action(self.runtime_model.handle_key(key))
        if self.active_panel == "sandboxes":
            if not self._sandbox_supported():
                # Nothing runs here: n and w say why, every other key is left alone.
                return key in {"n", "w"} and self._apply_sandbox_action(self.sandbox_model.handle_key(key))
            # ``U`` (undo) differs from ``u`` (unblock); _panel_key folds it.
            if event.character == "U":
                key = "U"
            return self._apply_sandbox_action(self.sandbox_model.handle_key(key))
        if self.active_panel == "routing":
            return self._apply_routing_action(self.routing_model.handle_key(_vim_key(key)))
        if self.active_panel == "vault":
            return self._apply_vault_action(self.vault_model.handle_key(_vim_key(key)))
        if self.active_panel == "policies":
            if key in {"pagedown", "page_down", "pageup", "page_up"} and self._panel_aside_below is not None:
                # The detail under the table shows four lines at 80x24;
                # PgUp/PgDn read the rest (GAP-0022).
                return self._scroll_detail_panel(key)
            return self._apply_policy_action(self.policy_model.handle_key(_vim_key(key)))
        if self.active_panel == "alerts":
            if self.alerts_model.detail_open and key in {"pagedown", "page_down", "pageup", "page_up"}:
                # At 80x24 the detail pane shows five lines; PgUp/PgDn read
                # the rest without leaving the table (GAP-0999).
                return self._scroll_detail_panel(key)
            action = self.alerts_model.handle_key(key)
            return self._apply_alert_action(action)
        if self.active_panel == "registries":
            if self.registries_model.detail_open and key in {"pagedown", "page_down", "pageup", "page_up"}:
                # The source/entry detail cut its last lines (Blocked/Errors/
                # Rejected, Approved/URL) and no key moved it (GAP-2591).
                return self._scroll_detail_panel(key)
            action = self.registries_model.handle_key(key)
            return self._apply_registry_action(action)
        if self.active_panel in self.catalog_models:
            # 8.13: the catalog chip advertises "press m to filter". In a
            # multi-connector install route `m` to the shared connector
            # filter picker so it works consistently across panes.
            if key == "m" and len(self._active_connector_names()) > 1:
                self.run_worker(self._open_mode_picker(), exclusive=False, thread=False)
                return True
            if key == "/":
                return self._focus_catalog_filter(self.active_panel)
            catalog_key = _catalog_key(key)
            model = self.catalog_models[self.active_panel]
            if model.detail_open and key in {"pagedown", "page_down", "pageup", "page_up"}:
                # At 80x24 the detail pane stops after the Scan line; PgUp/PgDn
                # reach the verdict, findings and Actions lines (GAP-2087).
                return self._scroll_detail_panel(key)
            if catalog_key == "esc" and not model.detail_open and model.filter_text:
                # The hint says "Esc clears the filter"; Esc on the list did
                # nothing (GAP-1379, GAP-1402).
                self._clear_catalog_filter(self.active_panel)
                return True
            if catalog_key not in {"j", "k", "up", "down", "esc", "r"}:
                self._sync_catalog_cursor_from_table(self.active_panel)
            action = self.catalog_models[self.active_panel].handle_key(catalog_key)
            return self._apply_catalog_action(self.active_panel, action)
        if self.active_panel == "logs":
            if key == "enter" and not self.logs_model.searching:
                return self._open_logs_detail()
            action = self.logs_model.handle_key(_vim_key(key))
            return self._apply_logs_action(action)
        if self.active_panel == "audit":
            action = self.audit_model.handle_key(_vim_key(key))
            return self._apply_audit_action(action)
        if self.active_panel == "overview":
            if key == "G":
                command = "start" if self.overview_model.gateway_down() else "restart"
                self._submit_command_text(f"defenseclaw-gateway {command}")
                return True
            if key == "z":
                ai_status = (self.overview_model.ai_discovery_box().status or "").lower()
                command = "enable --yes" if ai_status in {"disabled", "offline"} else "scan"
                self._submit_command_text(f"defenseclaw agent discovery {command}")
                return True
            if key == "m":
                self.run_worker(self._open_mode_picker(), exclusive=False, thread=False)
                return True
            if self._scroll_overview_body(key):
                return True
            # 8.13 drill-down: with a connector selected in the shared filter,
            # Enter jumps to that connector's Alerts (already pre-filtered).
            # With no selection in a multi-connector install, Enter opens the
            # filter picker first so the operator can choose one.
            if key == "enter" and len(self._active_connector_names()) > 1:
                if self._connector_filter():
                    self.action_switch_panel("alerts")
                else:
                    self.run_worker(self._open_mode_picker(), exclusive=False, thread=False)
                return True
            if key in {"i", "l", "p"}:
                self.action_switch_panel({"i": "inventory", "l": "logs", "p": "policies"}[key])
                return True
            if key == "g":
                self._open_setup_guardrail_goals()
                return True
            # ``b`` (bell), not ``N``: N is the Runtime tab key (GAP-1159).
            if key in {"b", "X"}:
                if key == "b":
                    self.run_worker(self._open_notifications_toggle(), exclusive=False, thread=False)
                else:
                    self.run_worker(self._open_uninstall_modal(), exclusive=False, thread=False)
                return True
            intent = self.overview_model.action_intent(key)
            if intent is None:
                return False
            # One rule with the action-bar buttons and the palette: a
            # read-only command (d doctor, s skill scan) runs at once; the
            # rest show the preview first. d asked to confirm while the Run
            # Doctor button ran it straight away (GAP-2350).
            try:
                parsed = parse_command_line(" ".join(intent.argv))
            except CommandLineError:
                parsed = None
            if parsed is not None and not parsed.needs_preview:
                # Named after the key's task ("Done: Scan all · ..."), not the
                # raw argv (GAP-2388).
                parsed = replace(parsed, display_name=intent.label)
                self.run_worker(self._run_and_report(parsed), exclusive=False, thread=False)
                return True
            self.run_worker(self._confirm_and_run_intent(intent), exclusive=False, thread=False)
            return True
        if self.active_panel == "inventory":
            # Inventory honors the shared connector filter too, so `m`
            # opens the same filter picker in a multi-connector install.
            if key == "m" and len(self._active_connector_names()) > 1:
                self.run_worker(self._open_mode_picker(), exclusive=False, thread=False)
                return True
            if self.inventory_model.detail_open and key in {"pagedown", "page_down", "pageup", "page_up"}:
                # At 80x24 the card shows two of an IDE plugin's eleven lines
                # and no key reached the rest (GAP-0090).
                return self._scroll_detail_panel(key)
            action = self._handle_inventory_key(key)
            return self._apply_inventory_action(action)

        if self.active_panel == "ai":
            if not self.ai_discovery_model.filtering and key in {"e", "d"}:
                # GAP-2103: Export JSON and Enable/Disable had no key.
                if key == "e":
                    self._handle_ai_control("ai-export")
                else:
                    snapshot = self.ai_discovery_model.snapshot
                    enabled = bool(snapshot and snapshot.enabled)
                    self._handle_ai_control("ai-disable" if enabled else "ai-enable")
                return True
            action = self.ai_discovery_model.handle_key(_vim_key(key))
            return self._apply_ai_discovery_action(action)
        if self.active_panel == "activity":
            return self._handle_activity_key(key)
        if self.active_panel == "setup":
            if self.first_run_model.active:
                action = self.first_run_model.handle_key(_vim_key(key))
                return self._apply_first_run_action(action)
            action = self._handle_setup_key(_vim_key(key), character=_typed_character(event))
            return self._apply_setup_action(action)
        return False

    def _scroll_detail_panel(self, key: str) -> bool:
        try:
            scroller = self.query_one("#detail-panel", VerticalScroll)
        except NoMatches:
            return False
        if key in {"pagedown", "page_down"}:
            scroller.scroll_page_down(animate=False)
        else:
            scroller.scroll_page_up(animate=False)
        return True

    def _scroll_help_body(self, key: str) -> bool:
        """Scroll the ``?`` sheet; at 80x24 most of it is below the fold."""

        try:
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except NoMatches:
            return False
        key = key.lower()
        if key in {"down", "j"}:
            scroller.scroll_relative(y=3, animate=False, immediate=True)
        elif key in {"up", "k"}:
            scroller.scroll_relative(y=-3, animate=False, immediate=True)
        elif key in {"pagedown", "page_down", "space", "ctrl+f"}:
            scroller.scroll_page_down(animate=False)
        elif key in {"pageup", "page_up", "ctrl+b"}:
            scroller.scroll_page_up(animate=False)
        elif key == "home":
            scroller.scroll_to(y=0, animate=False, immediate=True)
        elif key == "end":
            scroller.scroll_to(y=scroller.max_scroll_y, animate=False, immediate=True)
        else:
            return False
        return True

    def _scroll_overview_body(self, key: str) -> bool:
        """Handle fast keyboard scrolling for the dense Overview dashboard."""

        if self.active_panel != "overview" or self.help_open or len(self.screen_stack) > 1:
            return False
        # Named keys only: a capital letter is a panel shortcut (K Vault),
        # never the vim move of its lowercase form.
        if len(key) > 1:
            key = key.lower()
        scroll_line_keys = {"down", "j"}
        scroll_up_keys = {"up", "k"}
        page_down_keys = {"pagedown", "page_down", "ctrl+f"}
        page_up_keys = {"pageup", "page_up", "ctrl+b"}
        try:
            scroller = self.query_one("#body-scroll", VerticalScroll)
        except NoMatches:
            return False
        # Step 6 rows on a tall dashboard, but never more than the viewport
        # minus one overlap row: at 80x24 only ~4 rows show, and a fixed
        # 6-row step skipped rows that could then never be seen (GAP-2270).
        step = max(1, min(6, scroller.scrollable_content_region.height - 1))
        if key in scroll_line_keys:
            self._mark_overview_scroll_activity()
            scroller.scroll_relative(y=step, animate=False, immediate=True)
            return True
        if key in scroll_up_keys:
            self._mark_overview_scroll_activity()
            scroller.scroll_relative(y=-step, animate=False, immediate=True)
            return True
        if key in page_down_keys:
            self._mark_overview_scroll_activity()
            scroller.scroll_page_down(animate=False)
            return True
        if key in page_up_keys:
            self._mark_overview_scroll_activity()
            scroller.scroll_page_up(animate=False)
            return True
        if key == "home":
            self._mark_overview_scroll_activity()
            scroller.scroll_to(y=0, animate=False, immediate=True)
            return True
        if key == "end":
            self._mark_overview_scroll_activity()
            scroller.scroll_to(y=scroller.max_scroll_y, animate=False, immediate=True)
            return True
        return False

    def _apply_alert_action(self, action: AlertPanelAction) -> bool:
        if not action.handled:
            return False
        if self.active_panel == "alerts":
            self._invalidate_panel_render_generation("alerts")
        if action.copy_text:
            # The alerts panel signals "copy this to the clipboard" by
            # populating ``copy_text``. Without this branch the hint
            # said "Alert detail copied." but nothing actually landed
            # in the system clipboard — pure lie. Reusing the shared
            # ``_clipboard_copy`` helper means the alert ``y`` flow
            # benefits from the same native/command transport and protected
            # file fallback chain as the global ``Y`` binding.
            ok, transport = self._clipboard_copy(action.copy_text)
            if ok and not transport.startswith("file:"):
                message = f"Copied alert detail to clipboard ({transport})."
                self.notify_toast("success", message)
            elif ok:
                # File fallback — surface where the bytes went.
                message = f"Wrote alert detail to fallback file {transport[5:]}."
                self.notify_toast("info", message)
            else:
                message = "Clipboard unavailable and fallback write failed."
                self.notify_toast("error", message)
            self._set_status(message)
        elif action.hint:
            self._set_status(action.hint)
        if action.intent is not None:
            self.run_worker(self._confirm_and_run_intent(action.intent), exclusive=False, thread=False)
        self._render_chrome()
        return True

    def _apply_registry_action(self, action: RegistryPanelAction) -> bool:
        if not action.handled:
            return False
        if action.hint:
            self._set_status(action.hint)
        elif _is_registry_focus_status(self.status_text):
            # The jump from Skills/MCPs is done; the next move on this panel
            # (a sub-tab, another row) clears it (GAP-1597).
            self._set_status(self._status_text())
        if action.intent is not None:
            self.run_worker(self._confirm_and_run_intent(action.intent), exclusive=False, thread=False)
        self._render_chrome()
        return True

    def _apply_catalog_action(self, panel: str, action: CatalogPanelAction) -> bool:
        if not action.handled:
            return False
        if action.hint:
            self._set_status(action.hint)
        if action.registry_focus is not None:
            focus = action.registry_focus
            found = self.registries_model.focus_entry(focus.entry_type, focus.name)
            self.action_switch_panel("registries")
            # codeguard is a local skill, not a registry entry: don't claim
            # it was focused (GAP-1597).
            self._set_status(
                _REGISTRY_FOCUS_FOUND.format(name=focus.name)
                if found
                else _REGISTRY_FOCUS_MISSING.format(name=focus.name)
            )
            return True
        if action.open_mcp_set_form:
            self.run_worker(self._open_mcp_set_form(), exclusive=False, thread=False)
        elif action.open_action_menu:
            self.run_worker(self._open_catalog_action_menu(panel), exclusive=False, thread=False)
        elif action.reload_requested:
            if panel == "tools":
                if self._read_repository is not None:
                    self._schedule_data_refresh(force=True)
                else:
                    self.tools_model.refresh()
            else:
                self.run_worker(self._load_catalog_model(panel, announce=True), exclusive=False, thread=False)
        elif action.intent is not None:
            self._run_catalog_intent(action.intent)
        self._render_chrome()
        return True

    def _apply_simple_action(self, action: Any) -> bool:
        if not action.handled:
            return False
        if getattr(action, "hint", ""):
            self._set_status(action.hint)
        self._render_chrome()
        return True

    def _apply_logs_action(self, action: Any) -> bool:
        if not action.handled:
            return False
        if getattr(action, "hint", ""):
            self._set_status(action.hint)
        modal = getattr(action, "modal", None)
        if modal == "notifications":
            self.run_worker(self._open_notifications_toggle(), exclusive=False, thread=False)
        elif modal == "judge-history":
            self.run_worker(self._open_judge_history_detail(), exclusive=False, thread=False)
        self._schedule_active_log_file_refresh()
        self._render_chrome()
        return True

    def _open_logs_detail(self) -> bool:
        pairs = self.logs_model.selected_detail_pairs()
        if not pairs:
            self._set_status("No log row selected.")
            return True
        title_by_source = {
            "gateway": "Gateway log line",
            "watchdog": "Watchdog log line",
            "verdicts": "Gateway event",
            "otel": "OTEL event",
        }
        self.run_worker(
            self._open_detail_screen(title_by_source.get(self.logs_model.source, "Log detail"), pairs),
            exclusive=False,
            thread=False,
        )
        return True

    def _apply_audit_action(self, action: Any) -> bool:
        if not action.handled:
            return False
        if getattr(action, "intent", None) is not None and action.intent.kind == "export":
            rows = len(self.audit_model.filtered)
            view = self.audit_model.active_filter_label() or "all loaded events"
            path = self._export_audit(action.intent.path)
            self._render_chrome()
            # Say what was written: the rows of the current view, named, in a
            # new file (GAP-1215, GAP-1533).
            self._set_status(f"Exported {rows} audit row(s) ({view}) to {path}.")
            return True
        if getattr(action, "hint", ""):
            self._set_status(action.hint)
        self._render_chrome()
        return True

    def _handle_inventory_key(self, key: str) -> Any:
        return self.inventory_model.handle_key(_vim_key(key))

    def _apply_inventory_action(self, action: Any) -> bool:
        if not action.handled:
            return False
        if getattr(action, "hint", ""):
            self._set_status(action.hint)
        if getattr(action, "intent", None) is not None:
            self.run_worker(self._load_inventory_model(announce=True), exclusive=False, thread=False)
        self._render_chrome()
        return True

    def _apply_runtime_action(self, action: RuntimePanelAction) -> bool:
        """Apply a Runtime panel keypress."""
        if action is RuntimePanelAction.NONE:
            self._update_body_only()
            return False
        if action is RuntimePanelAction.REFRESH:
            self.run_worker(self._load_runtime_model(), exclusive=False, thread=False)
            return True
        if action is RuntimePanelAction.SCAN:
            self._submit_command_text("defenseclaw agent discovery runtime scan")
            return True
        if action is RuntimePanelAction.ENABLE:
            self._submit_command_text(self._runtime_enable_command())
            return True
        if action is RuntimePanelAction.START_FILTER:
            self._set_status("Filter runtime findings: type to narrow, esc to clear.")
            self._render_chrome()
            return True
        self._render_chrome()
        return True

    def _apply_ai_discovery_action(self, action: Any) -> bool:
        if not action.handled:
            return False
        if getattr(action, "hint", ""):
            self._set_status(action.hint)
        intent = getattr(action, "intent", None)
        if intent is not None:
            if tuple(intent.args) == ("agent", "usage", "--json"):
                self.run_worker(self._load_ai_discovery_model(), exclusive=False, thread=False)
            else:
                self.run_worker(
                    self._run_command(
                        intent.binary,
                        intent.args,
                        display_name=getattr(intent, "label", None),
                    ),
                    exclusive=False,
                    thread=False,
                )
        self._render_chrome()
        if getattr(action, "table_changed", False):
            selector = (
                "#ai-model-table"
                if self.ai_discovery_model.active_table == "models"
                else "#panel-table"
            )
            try:
                self.query_one(selector, DataTable).focus()
            except NoMatches:
                pass
        return True

    def _apply_setup_action(self, action: SetupPanelAction) -> bool:
        if not action.handled:
            return False
        status_message = action.hint
        if action.hint:
            self._set_status(action.hint)
        if action.clear_restart_queue:
            self.setup_model.clear_restart_queue()
        if action.open_diff:
            self.run_worker(self._open_config_diff(), exclusive=False, thread=False)
        if action.open_resource_editor:
            self.run_worker(
                self._open_setup_resource_editor(action.open_resource_editor),
                exclusive=False,
                thread=False,
            )
        if action.refresh_credentials:
            self.run_worker(self._reload_setup_credentials(action.hint), exclusive=False, thread=False)
        if action.open_model_picker:
            self.run_worker(self._open_model_picker(), exclusive=False, thread=False)
        if action.open_field_editor:
            # Pushed synchronously (not from a worker) so the very next key
            # already lands in the text box when someone types quickly.
            self._open_setup_field_editor(action.open_field_editor, action.field_editor_value)
        if action.open_picker:
            self.run_worker(self._open_setup_picker(action.open_picker), exclusive=False, thread=False)
        if action.intent is not None:
            self.run_worker(self._confirm_and_run_intent(action.intent), exclusive=False, thread=False)
        if self.setup_model.sandbox_machine_wanted():
            self._schedule_sandbox_machine_check()
        self._render_chrome()
        if status_message:
            self._set_status(status_message)
        return True

    async def _open_setup_picker(self, kind: str) -> None:
        """``i`` task detail, ``g`` grouped sections, ``/`` field finder."""

        model = self.setup_model
        if kind == "detail":
            info = model.active_wizard_info()
            await self._open_detail_screen(
                f"Setup · {setup_catalog.wizard_label(info.wizard)}",
                setup_catalog.setup_detail_pairs(model),
            )
            return
        if kind == "sections":
            if not model.sections:
                self._set_status("No config sections to show.")
                return
            choice = await self.push_screen_wait(
                SetupPickerScreen(
                    "Config sections",
                    setup_catalog.section_picker_rows(model.sections, model.active_section),
                    selected_id=str(model.active_section),
                )
            )
            if choice is None:
                return
            model.select_section(int(choice))
            self._set_status(f"Config · {model.sections[model.active_section].name}")
            self._render_chrome()
            return
        if kind == "fields":
            entries = setup_catalog.field_entries(model.sections)

            def rows(query: str) -> tuple[Any, ...]:
                return setup_catalog.field_picker_rows(setup_catalog.filter_field_entries(query, entries))

            choice = await self.push_screen_wait(
                SetupPickerScreen(
                    "Find a config field",
                    rows,
                    filterable=True,
                    placeholder="Field name or key, e.g. port or guardrail.mode",
                )
            )
            if choice is None:
                return
            section_text, line_text = choice.split(":", 1)
            model.select_section(int(section_text))
            model.active_line = int(line_text)
            field = model.current_field()
            self._set_status(f"Found {field.label}." if field is not None else "Field found.")
            self._render_chrome()

    def _apply_first_run_action(self, action: Any) -> bool:
        if not action.handled:
            return False
        if action.intent is not None:
            self.run_worker(self._confirm_and_run_intent(action.intent), exclusive=False, thread=False)
        self._render_chrome()
        return True

    def _handle_activity_key(self, key: str) -> bool:
        if self.command_running:
            sent = self._forward_activity_stdin(key)
            if sent:
                return True
        if key == "!":
            entry = self.activity_model.entries[-1] if self.activity_model.entries else None
            last = (entry.rerun_command or entry.command) if entry is not None else ""
            if not last:
                self._set_status("No Activity command to rerun.")
                return True
            try:
                parsed = parse_command_line(last)
            except CommandLineError as exc:
                self._set_status(f"Cannot rerun command: {exc}")
                return True
            if entry is not None and (entry.rerun_stdin is not None or entry.rerun_env):
                parsed = replace(parsed, stdin_input=entry.rerun_stdin, env_overrides=entry.rerun_env)
            if parsed.needs_preview:
                self.run_worker(self._confirm_and_run_parsed(parsed), exclusive=False, thread=False)
            else:
                self.run_worker(
                    self._run_command(
                        parsed.binary,
                        parsed.args,
                        display_name=parsed.display_name,
                        stdin_input=parsed.stdin_input,
                        env_overrides=parsed.env_overrides,
                    ),
                    exclusive=False,
                    thread=False,
                )
            return True
        self.activity_model.handle_key(_vim_key(key))
        self._render_chrome()
        return key in {"h", "l", "left", "right", "up", "down", "j", "k", "enter", "t", "q", "esc"}

    def _forward_activity_stdin(self, key: str) -> bool:
        if key in {"up", "down", "j", "k", "esc", "q"}:
            return False
        if key == "enter":
            self.executor.write_stdin("\n")
        elif key == "backspace":
            self.executor.write_stdin("\x7f")
        elif key == "tab":
            self.executor.write_stdin("\t")
        elif key == "space":
            self.executor.write_stdin(" ")
        elif len(key) == 1:
            self.executor.write_stdin(key)
        else:
            return False
        self._set_status("Sent input to running command.")
        return True

    def _wrap_last_table_column(
        self,
        columns: tuple[str, ...],
        rows: tuple[tuple[str, ...], ...],
        *,
        main_width: int = 0,
    ) -> tuple[tuple[str, ...], ...]:
        """Wrap the last cell (a hint) to the room the other columns leave.

        A table row is one line, so a long hint was cut at the screen edge;
        wrapped, its row grows instead (``_append_panel_table_row``).
        """
        width = int(getattr(self.size, "width", 0) or 0) if self.is_running else 0
        if width <= 0 or not rows:
            return rows
        # One column of padding each side per cell, plus the panel's border,
        # padding and scrollbar. A wrapped cell is as wide as its longest line.
        others = sum(
            max(len(column), *(_longest_line(str(row[index])) for row in rows)) + 2
            for index, column in enumerate(columns[:-1])
        )
        room = width - others - 2 - 8
        if main_width:
            # Beside the Setup nav the table has only the main column; the
            # screen width cut the goal descriptions at the border (GAP-1775).
            room = main_width - others - 2 - 4
        if room < 24:
            # Too narrow to wrap: end the hint with "…" instead of cutting it
            # mid-word at the edge ("The connector wh", GAP-2386). The
            # focused field's full hint is in the body line above.
            return tuple((*row[:-1], _truncate_ellipsis(row[-1], max(room, 1))) for row in rows)
        return tuple(
            (*row[:-1], "\n".join(textwrap.wrap(row[-1], room)) if len(row[-1]) > room else row[-1])
            for row in rows
        )

    def _fit_setup_section_values(self, rows: tuple[tuple[str, ...], ...]) -> tuple[tuple[str, ...], ...]:
        """Fit a section row's value (Field, Value, Kind, Hint) to the room the Field column leaves.

        A section's value is read-only text, such as the sandbox wizard's
        machine check (one line per check). A line wider than the room was
        cut at the screen edge, and on one line the machine check hid the
        checks after it.
        """
        width = int(getattr(self.size, "width", 0) or 0) if self.is_running else 0
        if width <= 0 or not rows:
            return rows
        room = width - (max(len("Field"), *(len(row[0]) for row in rows)) + 2) - 2 - 8
        if room < 24:
            return rows
        return tuple(
            (row[0], _fit_section_value(row[1], room), *row[2:]) if row[2] == "section" else row for row in rows
        )

    def _setup_table(self) -> tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]:
        if self.first_run_model.active:
            columns = ("Field", "Value", "Hint")
            rows = tuple((field.label, field.display_value, field.hint) for field in self.first_run_model.fields)
            return columns, self._wrap_last_table_column(columns, rows)
        if self.setup_model.goal_active:
            columns = ("Goal", "What it does")
            labels = [goal.label for goal in self.setup_model.goals]
            # On a narrow terminal long goal names ("Set up a proxy connector
            # with the local stack") wrap too, so the description keeps room
            # to be read in full.
            # The goal menu has the nav on its left and no aside: the body's
            # margins and padding, then the nav and its gap (GAP-1775).
            main_width = self._setup_width() - 6 - NAV_WIDTH - 1 if self._setup_nav_shown() else 0
            width = int(getattr(self.size, "width", 0) or 0) if self.is_running else 0
            if width and ((main_width + 8) if main_width else width) - max(map(len, labels), default=0) - 12 < 36:
                labels = ["\n".join(textwrap.wrap(label, 30)) if len(label) > 30 else label for label in labels]
            rows = tuple(zip(labels, (goal.summary for goal in self.setup_model.goals), strict=True))
            return columns, self._wrap_last_table_column(columns, rows, main_width=main_width)
        if self.setup_model.form_active:
            columns = ("Field", "Value", "Kind", "Hint")
            rows = tuple(
                (
                    field.label,
                    render_wizard_value(field, reveal=self.setup_model.form_reveal),
                    str(field.kind),
                    field.hint,
                )
                for field in self.setup_model.form_fields
            )
            return columns, self._wrap_last_table_column(columns, self._fit_setup_section_values(rows))
        if self.setup_model.mode == "config":
            if not self.setup_model.sections:
                return ("Field", "Value", "Hint"), ()
            section = self.setup_model.sections[self.setup_model.active_section]
            if self._setup_nav_shown():
                # Next to the section nav the focused field's hint is in the
                # body (or the aside), so the table keeps Field and Value room.
                # Values longer than the room left end with "…": a path cut
                # at the edge ("/Users/dcm-fc3/.defensecl") looked like a
                # wrong path (GAP-1554).
                # Group headers (".. Unified LLM (for scanners ...) ..")
                # sized the Field column, cutting paths to "/Users/dcm-fc3/.d…"
                # at 160 columns (GAP-2253): they take the fields' width.
                fields_width = max(
                    (len(field.label) for field in section.fields if not field.label.startswith("..")), default=34
                )
                header_room = max(20, min(34, fields_width))
                # A long group header continues in its empty Value cell
                # (".. Unified LLM .." + "for scanners + guardrail")
                # instead of ".. Unified LLM (sha…" (GAP-2362).
                cells = [_config_label_cells(field, header_room, 34) for field in section.fields]
                labels = [label for label, _value in cells]
                checks = [_truncate_ellipsis(_validation_label(field), 30) for field in section.fields]
                value_room = self._setup_config_value_room(labels, checks)
                return (
                    ("Field", "Value", "Validation"),
                    tuple(
                        (label, _truncate_ellipsis(value, value_room), check)
                        for (label, value), check in zip(cells, checks, strict=True)
                    ),
                )
            # Long group headers (".. Unified LLM (for scanners ...) ..") would
            # size the Field column and push values off an 80-column screen;
            # the focused field's full label is in the body line above.
            width = int(getattr(getattr(self, "size", None), "width", 0) or 0)
            if 0 < width < 100:
                # Narrow: the hint is already in the body line, and long values
                # end with "…" so the Validation column stays on screen (GAP-1166).
                value_room = max(12, width - 34 - 12 - 10)
                return (
                    ("Field", "Value", "Validation"),
                    tuple(
                        (
                            label,
                            _truncate_ellipsis(value, value_room),
                            _truncate_ellipsis(_validation_label(field), 12),
                        )
                        for field in section.fields
                        for label, value in (_config_label_cells(field, 30, 30),)
                    ),
                )
            return (
                ("Field", "Value", "Validation", "Hint"),
                tuple(
                    (
                        label,
                        value,
                        _validation_label(field),
                        field.hint,
                    )
                    for field in section.fields
                    for label, value in (_config_label_cells(field, 34, 34),)
                ),
            )
        # Task list: the selected group's tasks (the nav or the body switcher
        # picks the group). What a task runs is in its detail.
        rows = setup_center.task_rows(self.setup_model, self._setup_task_statuses())
        return ("Task", "Status"), self._wrap_setup_task_status(rows)

    def _setup_panel_nav(self) -> tuple[NavItem, ...]:
        """Setup's side of ``_panel_nav``: task groups, or config sections."""

        if self.first_run_model.active:
            return ()
        view = self._setup_view()
        if view == "config":
            return setup_center.config_nav(self.setup_model)
        if view in {"wizards", "goals"}:
            return setup_center.task_nav(self.setup_model, self._setup_task_statuses())
        return ()

    def _setup_nav_shown(self) -> bool:
        """True when the nav list is on screen (it replaces the body switcher)."""

        if self._setup_width() < NAV_MIN_WIDTH or self.first_run_model.active:
            return False
        return self._setup_view() in {"wizards", "goals", "config"}

    def _setup_panel_aside(self) -> RenderableType | None:
        """Setup's side of ``_panel_aside``.

        The task list always has a detail (below the table when narrow). The
        config editor's body already describes the focused field, so it only
        uses the pane on the right; the goal menu's table needs the width.
        """

        if self.first_run_model.active:
            return None
        view = self._setup_view()
        if view == "wizards":
            return setup_center.task_aside(self.setup_model, self._setup_task_statuses())
        if view == "config" and self._setup_width() >= ASIDE_MIN_WIDTH:
            return setup_center.config_aside(self.setup_model)
        return None

    def _select_setup_nav(self, key: str) -> bool:
        """Setup's side of ``_select_panel_nav`` (a nav or switcher click)."""

        if self.first_run_model.active:
            return False
        return setup_center.select_nav(self.setup_model, key)

    def _setup_width(self) -> int:
        width = int(getattr(self.size, "width", 0) or 0)
        return width if width > 0 else 80

    def _wrap_setup_task_status(self, rows: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
        """Wrap a task's Status to the room the Task column leaves.

        Beside the nav and the task detail the table is 64 cells wide at 160
        columns, so "✓ on · action, 1 observe · ran ok" was cut to "… · ran"
        at the border (GAP-2502). Wrapped, its row grows instead.
        """

        if not rows:
            return rows
        width = self._setup_width()
        # The body (margins and padding), then the nav and the task detail on
        # the right, as the split's CSS lays them out.
        split = width - 6
        main = split
        if self._setup_nav_shown():
            main -= NAV_WIDTH + 1
        if width >= ASIDE_MIN_WIDTH:
            main -= int(split * TASK_ASIDE_SHARE) + 1
        # Table border and scrollbar, the Task column with its two padding
        # cells, then the Status padding.
        task = max(len("Task"), *(len(label) for label, _status in rows))
        room = main - 4 - (task + 2) - 2
        if room < 12:
            return rows
        return tuple(
            (label, "\n".join(textwrap.wrap(status, room)) if len(status) > room else status)
            for label, status in rows
        )

    def _setup_config_value_room(self, labels: Sequence[str], checks: Sequence[str]) -> int:
        """Cells the config editor's Value column has beside the section nav."""

        try:
            main = int(self.query_one("#panel-main").size.width)
        except NoMatches:
            main = 0
        if main <= 0:
            # Before the first layout: the body (margins and padding), the
            # nav and, from ASIDE_MIN_WIDTH, the config editor's narrower aside.
            split = self._setup_width() - 6
            main = split - NAV_WIDTH - 1
            if self._setup_width() >= ASIDE_MIN_WIDTH:
                main -= int(split * CONFIG_ASIDE_SHARE) + 1
        # Table border and scrollbar, then each column's text plus its
        # two padding cells.
        # The column titles count too: "Validation" was cut to "Valid".
        label_width = max((len(text) for text in labels), default=0)
        check_width = max(len("Validation"), *(len(text) for text in checks))
        return max(12, main - 4 - (label_width + 2) - (check_width + 2) - 2)

    def _setup_line(self, text: str, *, style: str = "", indent: int = 7) -> str:
        """One body line: plain ``text`` cut to the body width, escaped, styled."""

        plain = _truncate_ellipsis(" ".join(text.split()), max(20, self._setup_width() - indent))
        escaped = rich_escape(plain)
        return "[" + style + "]" + escaped + "[/]" if style else escaped

    def _setup_wrapped_line(self, text: str, *, style: str = "", indent: int = 7) -> str:
        """``text`` wrapped to at most two body lines (the second one cut).

        The focused field's hint was cut to one line, so at 80x24 it read
        "Choose an active connector policy targe…" (GAP-2352).
        """

        room = max(20, self._setup_width() - indent)
        lines = textwrap.wrap(" ".join(text.split()), room) or [""]
        if len(lines) > 2:
            lines = [lines[0], _truncate_ellipsis(" ".join(lines[1:]), room)]
        escaped = "\n".join(rich_escape(line) for line in lines)
        return "[" + style + "]" + escaped + "[/]" if style else escaped

    def _setup_task_statuses(self) -> dict[SetupWizard, setup_catalog.TaskStatus]:
        return setup_center.task_statuses(self.setup_model)

    def _setup_header(self) -> str:
        """``Setup · 19 tasks ok · 1 needs attention — i task details``.

        Tasks by status (see setup_catalog.task_status), then the ``i`` hint
        when it fits. The count says "tasks": "11 ok — i readiness details"
        read as the number of readiness checks, which differs (GAP-2444).
        """

        statuses = self._setup_task_statuses()
        ok, attention = setup_center.header_counts(statuses)
        parts = [(f"{ok} task{'' if ok == 1 else 's'} ok", TOKENS.accent_green)]
        if attention:
            parts.append((f"{attention} need{'s' if attention == 1 else ''} attention", TOKENS.accent_amber))
        if self.setup_model.restart_queue.pending:
            parts.append(("gateway restart queued", TOKENS.accent_amber))
        room = self._body_width() - len("Setup · ")
        plain = " · ".join(text for text, _style in parts)
        tail = next(
            (tail for tail in (" — i task details", " — i details", "") if len(plain) + len(tail) <= room),
            "",
        )
        counts = " · ".join("[" + style + "]" + rich_escape(text) + "[/]" for text, style in parts)
        return f"[bold {TOKENS.accent_cyan}]Setup[/] · {counts}" + (f"[{TOKENS.text_muted}]{tail}[/]" if tail else "")

    def _setup_body_text(self) -> str:
        self._chip_click_segments = []
        model = self.setup_model
        if self.first_run_model.active:
            return (
                "[bold #22D3EE]DefenseClaw first-run setup[/]\n"
                + self._setup_line(self.first_run_model.empty_state(), style=TOKENS.text_secondary)
            )
        if model.goal_active:
            label = setup_catalog.wizard_label(model.active_wizard)
            summary = wizard_state_summary(model.active_wizard, model.config, model.observability_status)
            head = f"[bold #22D3EE]Setup[/] · [bold]{rich_escape(label)}[/] · What do you want to do?"
            return head + (f"\n{self._setup_line(summary, style=TOKENS.text_secondary)}" if summary else "")
        if model.form_active:
            label = setup_catalog.wizard_label(model.active_wizard)
            description = WIZARD_DESCRIPTIONS[int(model.active_wizard)]
            goal = model.active_goal
            if goal is not None and goal.label:
                # The wizard-wide line ("See which API keys are missing and
                # set them.") misdescribed a picked goal such as "Remove a
                # stored credential" (GAP-1395).
                description = f"{goal.label}. {goal.summary}" if goal.summary else f"{goal.label}."
                # The line is one row: a goal whose summary does not fit shows
                # its label whole, not cut mid-word (GAP-0908). The goal list
                # shows every summary.
                if len(f"— {description}") > max(20, self._setup_width() - (9 + len(label))):
                    description = f"{goal.label}."
            focused = model.focused_row_metadata()
            head = (
                f"[bold #22D3EE]{rich_escape(label)}[/] "
                + self._setup_line(f"— {description}", style=TOKENS.text_muted, indent=9 + len(label))
            )
            will_run = "[bold]Will run:[/] " + self._setup_line(
                f"$ {model.wizard_command_preview()}", style=TOKENS.accent_green, indent=17
            )
            # Third line: the most urgent fact wins — a submit error, a
            # config change on disk, missing required fields, then the
            # focused field's hint.
            if form_error := model.current_form_error():
                third = self._setup_line(form_error, style="#F87171")
            elif model.disk_change_pending:
                third = self._setup_line(
                    "Config changed on disk. Your unsaved form values were preserved; "
                    "run or cancel this form to use refreshed defaults.",
                    style="#FBBF24",
                )
            else:
                missing = model.missing_required_fields()
                prefix = f"Required: {', '.join(missing)} · " if missing else ""
                hint = focused.hint or (focused.action.description if focused.action else "")
                third = self._setup_wrapped_line(
                    f"{prefix}{focused.label}: {hint}" if hint else f"{prefix}{focused.label}",
                    style="#FBBF24" if missing else TOKENS.text_secondary,
                )
            return f"{head}\n{will_run}\n{third}"
        if model.mode == "config":
            return self._setup_config_body_text()
        head = self._setup_header()
        if self._setup_nav_shown():
            return head
        # No room for the nav list: a one-line group switcher instead.
        return head + "\n" + self._body_nav_switcher(self._setup_panel_nav(), 1)

    def _setup_config_body_text(self) -> str:
        model = self.setup_model
        section = model.current_section()
        if section is None:
            return "[bold #22D3EE]Config[/] · no sections"
        hints = model.save_restart_hints()
        blocking = len(getattr(hints, "blocking_errors", hints.validation_errors))
        counts = f"{hints.changes} changed · {blocking} blocking"
        if self._setup_nav_shown():
            # The nav list names the open section; no breadcrumb needed.
            head = "[bold #22D3EE]Config[/] · " + self._setup_line(counts, indent=16)
        else:
            position, total = setup_catalog.section_position(model.sections, model.active_section)
            crumb = f"{section.name} ({position}/{total}) · {counts}"
            head = (
                "[bold #22D3EE]Config[/] · "
                + self._setup_line(crumb, indent=7 + 9 + len(_SETUP_SECTION_NAV) + 3)
                + f"   [{TOKENS.accent_cyan}]{rich_escape(_SETUP_SECTION_NAV)}[/]"
            )
        focused = model.focused_row_metadata()
        name = f"{focused.label} ({focused.key})" if focused.key else focused.label
        if focused.validation.severity == "error" and focused.validation.message:
            second = self._setup_line(f"{name} · {focused.validation.message}", style="#F87171")
        else:
            detail = focused.hint or (focused.action.description if focused.action else "")
            second = self._setup_line(f"{name} · {detail}" if detail else name, style=TOKENS.text_secondary)
        facts: list[str] = []
        if model.disk_change_pending:
            facts.append("Config changed on disk; your draft is kept (save merges edited fields, revert reloads)")
        # "Saved 12:08 UTC · Restart the gateway (G) to apply it" (GAP-1554).
        if hints.saved_hint:
            facts.append(hints.saved_hint)
        if hints.restart_pending:
            reason = hints.restart_reason
            cli_live = self._setup_cli_live_sections
            if reason and reason != "config saved in the TUI":
                facts.append(f"Restart the gateway (G) to apply: {reason}")
            elif cli_live:
                facts.append(f"CLI uses {cli_live} now · G: restart gateway")
            else:
                facts.append("Restart the gateway (G) to apply it")
        # From the aside width up, the aside describes the focused field.
        lines = [head] if self._setup_width() >= ASIDE_MIN_WIDTH else [head, second]
        if facts:
            lines.append(self._setup_line(" · ".join(facts), style="#FBBF24"))
        return "\n".join(lines)

    def _setup_cursor(self) -> int:
        if self.first_run_model.active:
            return self.first_run_model.cursor
        if self.setup_model.goal_active:
            return getattr(self.setup_model, "goal_cursor", 0)
        if self.setup_model.form_active:
            return getattr(self.setup_model, "form_cursor", 0)
        if self.setup_model.mode == "config":
            return self.setup_model.active_line
        return setup_catalog.task_row(self.setup_model.active_wizard)

    def _set_setup_cursor(self, row: int) -> None:
        if row < 0:
            return
        if self.first_run_model.active:
            self.first_run_model.cursor = min(row, max(0, len(self.first_run_model.fields) - 1))
        elif self.setup_model.goal_active:
            self.setup_model.goal_cursor = min(row, max(0, len(self.setup_model.goals) - 1))
        elif self.setup_model.form_active:
            self.setup_model.form_cursor = min(row, max(0, len(self.setup_model.form_fields) - 1))
        elif self.setup_model.mode == "config":
            if self.setup_model.sections:
                section = self.setup_model.sections[self.setup_model.active_section]
                self.setup_model.active_line = min(row, max(0, len(section.fields) - 1))
        else:
            wizard = setup_catalog.task_at(setup_center.active_group(self.setup_model), row)
            if wizard is not None:
                self.setup_model.active_wizard = wizard

    def _move_setup_form_cursor(self, delta: int) -> None:
        fields = self.setup_model.form_fields
        if not fields:
            self.setup_model.form_cursor = 0
            return
        cursor = getattr(self.setup_model, "form_cursor", 0)
        for _ in fields:
            cursor = (cursor + delta) % len(fields)
            if fields[cursor].kind != "section":
                self.setup_model.form_cursor = cursor
                return
        self.setup_model.form_cursor = cursor

    def _replace_setup_form_value(self, index: int, value: str) -> None:
        fields = self.setup_model.form_fields
        if 0 <= index < len(fields):
            field = fields[index]
            fields[index] = field.with_value(value)
            # When a "driver" row (provider / role / action / family)
            # changes, re-derive the conditional field groups so e.g. the
            # Bedrock rows appear the moment provider flips to bedrock.
            wizard = self.setup_model.active_wizard
            driver_flags = _SETUP_DRIVER_FLAGS.get(wizard, frozenset())
            driver_labels = _SETUP_DRIVER_LABELS.get(wizard, frozenset())
            if (field.flag and field.flag in driver_flags) or field.label in driver_labels:
                self.setup_model.recompute_dependent_fields()

    def _setup_on_first_section(self) -> bool:
        order = setup_catalog.section_order(self.setup_model.sections)
        return bool(order) and self.setup_model.active_section == order[0]

    def _move_setup_section(self, delta: int) -> None:
        if not self.setup_model.sections:
            return
        # Walk sections in the grouped order the breadcrumb counts in
        # (Core ... Legacy), not raw build order.
        self.setup_model.select_section(
            setup_catalog.step_section(self.setup_model.sections, self.setup_model.active_section, delta)
        )

    def _cycle_setup_config_field(self, delta: int) -> bool:
        field = self._current_setup_field()
        if field is None or not field.interactive:
            return False
        if field.kind == "bool":
            value = "false" if str(field.value).lower() == "true" else "true"
            return self._set_setup_config_text(value)
        if field.options:
            return self._set_setup_config_text(_cycle_value(field.value, field.options, delta))
        return False

    def _set_setup_config_text(self, value: str) -> bool:
        if not self.setup_model.sections:
            return False
        section_index = self.setup_model.active_section
        section = self.setup_model.sections[section_index]
        field_index = self.setup_model.active_line
        if not (0 <= field_index < len(section.fields)):
            return False
        field = section.fields[field_index]
        if not field.interactive:
            return False
        fields = section.fields[:field_index] + (field.with_value(value),) + section.fields[field_index + 1 :]
        new_section = section.__class__(section.name, fields, section.summary, section.help)
        self.setup_model.sections = (
            self.setup_model.sections[:section_index]
            + (new_section,)
            + self.setup_model.sections[section_index + 1 :]
        )
        return True

    def _current_setup_field(self) -> Any | None:
        if not self.setup_model.sections:
            return None
        section = self.setup_model.sections[self.setup_model.active_section]
        if not (0 <= self.setup_model.active_line < len(section.fields)):
            return None
        return section.fields[self.setup_model.active_line]

    def _active_overlay_blocks_table(self) -> bool:
        """True when ↑/↓ on the focused table belong to the panel handler."""

        if self.active_panel == "setup":
            # The goal menu and form skip rows; the task list walks on into
            # the next group, past the end of the table.
            return self.setup_model.form_active or self.setup_model.goal_active or self._setup_view() == "wizards"
        return False

    def _handle_setup_key(self, key: str, *, character: str | None = None) -> SetupPanelAction:
        """Route a Setup key. ``character`` is the raw printable character
        (case and spaces intact) when the key typed one."""

        # ``?`` (help) and ``:`` (command palette) are global in every Setup
        # view; they never type into a field.
        if key in {"?", ":"}:
            return SetupPanelAction(False)
        if self.setup_model.goal_active:
            return self._handle_setup_goal_key(key)
        if self.setup_model.form_active:
            return self._handle_setup_form_key(key, character=character)
        if key == "S":
            return self.setup_model.review_save_action()
        if key == "G":
            intent = self.setup_model.restart_now_intent()
            if intent is None:
                return SetupPanelAction(True, hint="No gateway restart is queued.")
            return SetupPanelAction(True, intent, hint="Restarting queued gateway.")
        if key == "C":
            if self.setup_model.restart_queue.pending:
                return SetupPanelAction(True, hint="Restart queue cleared.", clear_restart_queue=True)
            return SetupPanelAction(True, hint="No restart is queued.")
        if key == "R":
            # R is the global Registries key, as the tab strip and ? show.
            # It used to revert the config from every Setup view, dropping
            # unsaved edits; the config editor reverts on r (GAP-2151).
            return SetupPanelAction(False)
        if self.setup_model.mode == "config":
            return self._handle_setup_config_key(key, character=character)
        return self._handle_setup_wizard_key(key)

    def _handle_setup_wizard_key(self, key: str) -> SetupPanelAction:
        # Up/down walk the tasks in display order and carry on into the next
        # or previous group; left/right switch group. Digits are left alone
        # so they always switch panels.
        if key in {"up", "k"}:
            self.setup_model.active_wizard = setup_catalog.step_wizard(self.setup_model.active_wizard, -1)
            return SetupPanelAction(True)
        if key in {"down", "j"}:
            self.setup_model.active_wizard = setup_catalog.step_wizard(self.setup_model.active_wizard, 1)
            return SetupPanelAction(True)
        if key in {"left", "[", "right", "]"}:
            # Step through the nav as it is listed, so Right on the last
            # group reaches "Config editor" instead of wrapping past it
            # (GAP-2060).
            delta = -1 if key in {"left", "["} else 1
            items = setup_center.task_nav(self.setup_model, self._setup_task_statuses())
            target = step_nav(items, delta)
            if target == setup_center.NAV_CONFIG:
                setup_center.select_nav(self.setup_model, target)
                if delta > 0:
                    # Right enters on the first section, so Left there steps
                    # straight back to the group it came from (GAP-2559).
                    order = setup_catalog.section_order(self.setup_model.sections)
                    if order:
                        self.setup_model.select_section(order[0])
                return SetupPanelAction(True, hint="Config editor. Esc/w: tasks.")
            self.setup_model.active_wizard = setup_catalog.step_group(self.setup_model.active_wizard, delta)
            return SetupPanelAction(True)
        if key == "i":
            return SetupPanelAction(True, open_picker="detail")
        if key in {"enter", "e", "space"}:
            if not self.setup_model.wizard_available(self.setup_model.active_wizard):
                return SetupPanelAction(
                    True,
                    hint=self.setup_model.wizard_unavailable_reason(self.setup_model.active_wizard),
                )
            opened = self.setup_model.open_goal_menu(self.setup_model.active_wizard)
            if opened:
                return SetupPanelAction(True, hint="Choose what you want to do.")
            return SetupPanelAction(True, open_form=True, hint="Setup wizard form opened.")
        if key in {"c", "`"}:
            self.setup_model.mode = "config"
            self.setup_model.active_line = self.setup_model.first_editable_line()
            return SetupPanelAction(True, hint="Config editor. Esc/w: tasks.")
        if key == "r":
            return SetupPanelAction(True, refresh_credentials=True, hint="Reloading API keys...")
        if self.setup_model.active_wizard == SetupWizard.CREDENTIALS and key in {"f", "s"}:
            return self.setup_model.credential_action(key)
        return SetupPanelAction(False)

    def _handle_setup_goal_key(self, key: str) -> SetupPanelAction:
        goals = self.setup_model.goals
        if not goals:
            self.setup_model.close_wizard_form()
            return SetupPanelAction(True)
        if key in {"esc", "escape", "q", "left"}:
            self.setup_model.goal_active = False
            self.setup_model.goals = ()
            self.setup_model.active_goal = None
            return SetupPanelAction(True, hint="Back to the wizard list.")
        if key in {"up", "k", "shift+tab"}:
            self.setup_model.move_goal_cursor(-1)
            return SetupPanelAction(True)
        if key in {"down", "j", "tab"}:
            self.setup_model.move_goal_cursor(1)
            return SetupPanelAction(True)
        # Digits switch panels here too; only an open form types them.
        if key in {"enter", "space", "e", "right"}:
            self.setup_model.select_active_goal()
            return SetupPanelAction(True, open_form=True, hint="Setup wizard form opened.")
        return SetupPanelAction(False)

    def _handle_setup_form_key(self, key: str, *, character: str | None = None) -> SetupPanelAction:
        fields = self.setup_model.form_fields
        if not fields:
            self.setup_model.close_wizard_form()
            return SetupPanelAction(True)
        cursor = _clamp_int(getattr(self.setup_model, "form_cursor", 0), 0, len(fields) - 1)
        self.setup_model.form_cursor = cursor
        text_row = _is_setup_form_text_field(fields[cursor])
        # ``q`` on a text row starts typing (a value can begin with q);
        # elsewhere it closes the form like Esc.
        if key in {"esc", "escape"} or (key == "q" and not text_row):
            if self.setup_model.back_to_goal_menu():
                return SetupPanelAction(True, hint="Back to the goal list.")
            self.setup_model.close_wizard_form()
            return SetupPanelAction(True, hint="Setup wizard form closed.")
        if key in {"tab", "down"}:
            self._move_setup_form_cursor(1)
            return SetupPanelAction(True)
        if key in {"shift+tab", "up"}:
            self._move_setup_form_cursor(-1)
            return SetupPanelAction(True)
        if key == "ctrl+u":
            self._replace_setup_form_value(cursor, "")
            return SetupPanelAction(True)
        if key == "backspace":
            if text_row:
                return SetupPanelAction(True, open_field_editor="form", field_editor_value=fields[cursor].value[:-1])
            return SetupPanelAction(True)
        if key == "ctrl+t":
            if self.setup_model.toggle_form_reveal():
                return SetupPanelAction(True, hint="Secret reveal toggled.")
            return SetupPanelAction(True, hint="No secret field in this setup form.")
        if key == "ctrl+r":
            return self.setup_model.submit_wizard_form()

        field = fields[cursor]
        if key in {"enter", "space", "left", "right"}:
            if field.kind == "bool":
                self._replace_setup_form_value(cursor, "no" if field.value == "yes" else "yes")
                return SetupPanelAction(True)
            if field.options:
                delta = -1 if key == "left" else 1
                self._replace_setup_form_value(cursor, _cycle_value(field.value, field.options, delta))
                return SetupPanelAction(True)
            if key == "enter" and getattr(field, "picker", ""):
                # Searchable model picker instead of submitting the form.
                return SetupPanelAction(True, open_model_picker=True)
            if key == "enter" and text_row:
                return SetupPanelAction(True, open_field_editor="form")
            if key == "enter":
                return self.setup_model.submit_wizard_form()
        if text_row and (seed := _typed_seed(key, character)):
            # A printable key opens the text box with that key applied.
            return SetupPanelAction(True, open_field_editor="form", field_editor_value=field.value + seed)
        return SetupPanelAction(True)

    def _handle_setup_config_key(self, key: str, *, character: str | None = None) -> SetupPanelAction:
        # Navigation pickers: ``g`` lists sections by group, ``/`` finds a
        # field in any section.
        if key == "g":
            return SetupPanelAction(True, open_picker="sections")
        if key == "/":
            return SetupPanelAction(True, open_picker="fields")
        if key in {"w", "`", "esc"}:
            # Esc goes back like every other Setup view (GAP-2222). Unsaved
            # edits stay in the editor, so say so instead of dropping them.
            self.setup_model.mode = "wizards"
            changed = len(self.setup_model.config_diff())
            if changed:
                noun = "change" if changed == 1 else "changes"
                return SetupPanelAction(
                    True,
                    hint=f"Back to the Setup tasks. {changed} unsaved config {noun} kept: c reopens the editor, S saves.",
                )
            return SetupPanelAction(True, hint="Back to the Setup tasks.")
        if key in {"tab", "right", "]"}:
            self._move_setup_section(1)
            return SetupPanelAction(True)
        if key in {"left", "["} and self._setup_on_first_section():
            # Left mirrors the Right that opened the editor: back to the last
            # task group instead of wrapping to the last section (GAP-2559).
            items = setup_center.task_nav(self.setup_model, self._setup_task_statuses())
            group = items[-2] if len(items) > 1 else None
            if group is not None and setup_center.select_nav(self.setup_model, group.key):
                return SetupPanelAction(True, hint=f"Back to {group.label}. Tab/Shift+Tab switch config sections.")
        if key in {"shift+tab", "left", "["}:
            self._move_setup_section(-1)
            return SetupPanelAction(True)
        if key == "E":
            section = self.setup_model.current_section()
            if section is not None and section.name == "Observability":
                return SetupPanelAction(
                    True,
                    hint="Opening the Observability destination editor.",
                    open_resource_editor="observability",
                )
            if section is not None and section.name == "Webhooks":
                return SetupPanelAction(True, hint="Opening Webhooks editor.", open_resource_editor="webhooks")
            if section is not None and section.name == "Trusted Paths":
                return SetupPanelAction(
                    True, hint="Opening Trusted Paths editor.", open_resource_editor="trusted_paths"
                )
            return SetupPanelAction(True, hint="No list editor is available for this setup section.")
        if key in {"up", "k"}:
            self.setup_model.active_line = max(0, self.setup_model.active_line - 1)
            return SetupPanelAction(True)
        if key in {"down", "j"}:
            section = self.setup_model.sections[self.setup_model.active_section]
            self.setup_model.active_line = min(len(section.fields) - 1, self.setup_model.active_line + 1)
            return SetupPanelAction(True)
        field = self._current_setup_field()
        text_row = _is_setup_config_text_field(field)
        if key in {"enter", "space"}:
            if field is not None and not field.interactive:
                # A read-only row says why (an admin lock names the policy).
                return SetupPanelAction(True, hint=field.hint or "This field is read-only.")
            if text_row and field is not None:
                seed = field.value + " " if key == "space" else None
                return SetupPanelAction(True, open_field_editor="config", field_editor_value=seed)
            self._cycle_setup_config_field(1)
            return SetupPanelAction(True)
        if key == "backspace":
            if text_row and field is not None:
                return SetupPanelAction(True, open_field_editor="config", field_editor_value=field.value[:-1])
            return SetupPanelAction(True)
        if key == "ctrl+u":
            self._set_setup_config_text("")
            return SetupPanelAction(True)
        if key == "s":
            return self.setup_model.review_save_action()
        if key == "r":
            self.setup_model.set_config(self.config)
            return SetupPanelAction(True, hint="Config edits reverted.")
        if len(key) == 1 and key.isdigit():
            # Digits are panel keys, as the tab bar shows. They used to open
            # the selected field's editor with the digit appended (30 -> 301);
            # Enter edits a field (GAP-1282).
            return SetupPanelAction(False)
        if key == "q" or (character or key) in CASE_SENSITIVE_PANEL_KEYS:
            # q closes the drawer or overlay, as the ? sheet says, and T, A, V,
            # N and P switch panels like the digits. q typed "30q" into the
            # selected Timeout field (GAP-2520).
            return SetupPanelAction(False)
        seed = _typed_seed(key, character)
        if seed:
            # Letters the editor uses as commands (j k s r w ...) were
            # handled above. Other printable keys never type into a field:
            # "c" then "q" gave "30cq"; the hint bar says Enter edits (GAP-2520).
            if text_row and field is not None:
                return SetupPanelAction(True, hint="Press Enter to edit this value.")
            if field is not None and field.interactive:
                return SetupPanelAction(True, hint="Press Enter or Space to change this value.")
            reason = field.hint if field is not None else ""
            return SetupPanelAction(True, hint=reason or "This field is read-only.")
        return SetupPanelAction(False)

    def _save_setup_config(self, restart_reason: str = "config saved in the TUI") -> SetupPanelAction:
        # Only errors on fields the operator changed block the save; an
        # untouched questionable value is written back exactly as loaded.
        errors = self.setup_model.blocking_validation_errors()
        if errors:
            return SetupPanelAction(True, hint=f"Fix config validation: {errors[0]}")
        if not self.setup_model.has_changes():
            return SetupPanelAction(True, hint="No config changes to save.")
        saved_entries = self.setup_model.config_diff()
        restart_keys: list[str] | None = None
        check_saveable = getattr(self.config, "check_saveable", None)
        if callable(check_saveable):
            from defenseclaw.config_writer import ConfigUnparseableError

            try:
                check_saveable()
            except ConfigUnparseableError as exc:
                # Saving would replace the file with only the edited fields
                # (GAP-0370); the draft stays for a save once the file is fixed.
                return SetupPanelAction(
                    True, hint=f"Config not saved: {exc}. Your draft is kept: fix the file and press S again, or r to discard it."
                )
        original_config = self.config
        try:
            # Stage the draft so a failed write cannot change the authoritative
            # config that the editor uses when the operator discards edits.
            staged_config = copy.deepcopy(original_config)
            self.setup_model.config = staged_config
            self.setup_model.apply_changes_to_config(mark_applied=False)
            save = getattr(staged_config, "save", None)
            if callable(save):
                from defenseclaw.config_writer import ACTOR_PREFIX_TUI, current_actor

                result = save(actor=current_actor(ACTOR_PREFIX_TUI), reason=restart_reason)
                restart_keys = getattr(result, "restart_required", None)
            self.setup_model.accept_applied_changes()
            from defenseclaw.enforce import asset_lists

            secure_client = asset_lists.is_secure_client(staged_config)
            if secure_client:
                # A Secure Client gateway reads its policy at start, so every
                # save keeps the restart of main (issue #1092).
                restart_keys = None
            roster_changed, storage_changed = self._apply_config_snapshot(
                staged_config,
                external=False,
                refresh_disk=False,
            )
            if self._config_watcher is not None and not self._schedule_saved_config_read_back(staged_config):
                self._config_watcher.sync_to_disk()
            if roster_changed:
                self._schedule_roster_catalog_refresh()
            if storage_changed:
                self._schedule_signal_data_refresh()
            self._schedule_active_panel_refresh("config-save")
            # Record the gateway's current start time so the next health poll
            # can clear the banner once the gateway really restarted. The
            # writer names the changed keys that need a restart; the gateway
            # applies every other key from the new config generation.
            if restart_keys is None or restart_keys:
                self.setup_model.queue_restart(
                    restart_reason, last_started_at=str(getattr(self, "_last_gateway_started_at", "") or "")
                )
            self.setup_model.mark_saved()
        except Exception as exc:  # noqa: BLE001 - user feedback belongs in status.
            if self.config is original_config:
                self.setup_model.config = original_config
            return SetupPanelAction(True, hint=f"Config save failed: {exc}")
        self._schedule_config_save_audit(saved_entries)
        self._setup_cli_live_sections = _cli_live_config_sections(saved_entries) if secure_client else ""
        if self._setup_cli_live_sections:
            return SetupPanelAction(
                True,
                hint=(
                    f"Config changes saved; CLI commands (mcp set, skill and plugin install) use the new "
                    f"{self._setup_cli_live_sections} now; the gateway applies it after a restart (G)."
                ),
            )
        # Say what happens next for the gateway state the TUI knows, not
        # "restart queued if gateway is running" (GAP-2433).
        if self.overview_model.gateway_down():
            return SetupPanelAction(True, hint="Config changes saved; they apply when the gateway starts.")
        if restart_keys is not None and not restart_keys:
            return SetupPanelAction(True, hint="Config changes saved; the gateway applies them without a restart.")
        return SetupPanelAction(True, hint="Config changes saved. Restart the gateway (G) to apply them.")

    def _schedule_config_save_audit(self, entries: tuple[Any, ...]) -> None:
        """Record the saved keys as a config-update audit event (GAP-2121).

        The gateway hand-off is an HTTP call, so it runs in a thread worker;
        before the app is mounted (model-level callers) it runs inline.
        """

        from defenseclaw.tui.services.config_audit import record_config_save

        cfg = self.config

        def record() -> None:
            if not record_config_save(cfg, entries) and self.is_running:
                self.call_from_thread(
                    self._set_status,
                    "Config changes saved; the audit event was not recorded (is the gateway running?).",
                )

        if not entries:
            return
        if not self.is_running:
            record_config_save(cfg, entries)
            return
        self.run_worker(record, thread=True, exclusive=False, group="config-save-audit")

    async def _open_config_diff(self) -> None:
        from defenseclaw.enforce import asset_lists

        diff = ConfigDiffModalModel.from_entries(
            self.setup_model.config_diff(), secure_client=asset_lists.is_secure_client(self.config)
        )
        result = await self.push_screen_wait(ConfigDiffScreen(diff))
        if result is None:
            self._set_status("Config save cancelled.")
            return
        action = self._save_setup_config(result.queue_restart_reason)
        self._render_chrome()
        if action.hint:
            self._set_status(action.hint)

    def _open_setup_field_editor(self, target: str, seed: str | None = None) -> None:
        """Edit the focused wizard-form or config-editor row in a text box."""

        if target == "form":
            fields = self.setup_model.form_fields
            if not self.setup_model.form_active or not fields:
                return
            index = _clamp_int(getattr(self.setup_model, "form_cursor", 0), 0, len(fields) - 1)
            form_field = fields[index]

            def apply_form_value(result: str | None) -> None:
                if result is None:
                    self._set_status("Edit cancelled.")
                    return
                # The form may have closed or been rebuilt while the box was open.
                current = self.setup_model.form_fields
                if (
                    not self.setup_model.form_active
                    or index >= len(current)
                    or current[index].label != form_field.label
                ):
                    self._set_status("The form changed while editing; nothing was applied.")
                    return
                self._replace_setup_form_value(index, result)
                self._render_chrome()

            self.push_screen(
                FieldEditorScreen(
                    form_field.label,
                    value=form_field.value if seed is None else seed,
                    hint=form_field.hint,
                    password=form_field.kind == "password",
                    validator=_setup_form_validator(form_field),
                ),
                apply_form_value,
            )
            return
        config_field = self._current_setup_field()
        if not _is_setup_config_text_field(config_field):
            return
        section_index = self.setup_model.active_section
        line = self.setup_model.active_line

        def apply_config_value(result: str | None) -> None:
            if result is None:
                self._set_status("Edit cancelled.")
                return
            current = self._current_setup_field()
            if (
                self.setup_model.active_section != section_index
                or self.setup_model.active_line != line
                or current is None
                or current.key != config_field.key
            ):
                self._set_status("The config editor changed while editing; nothing was applied.")
                return
            self._set_setup_config_text(result)
            self._render_chrome()

        self.push_screen(
            FieldEditorScreen(
                config_field.label,
                value=config_field.value if seed is None else seed,
                hint=config_field.hint or config_field.key,
                password=config_field.kind == "password",
                validator=_setup_config_validator(config_field),
            ),
            apply_config_value,
        )

    async def _open_model_picker(self) -> None:
        fields = self.setup_model.form_fields
        cursor = _clamp_int(getattr(self.setup_model, "form_cursor", 0), 0, max(0, len(fields) - 1))
        if not fields or cursor >= len(fields):
            return
        field = fields[cursor]
        if not getattr(field, "picker", ""):
            return
        provider = (wizard_field_value(fields, "Provider") or "provider").strip()
        candidates = llm_model_candidates(fields, self.config)
        choice = await self.push_screen_wait(
            ModelPickerScreen(candidates, current=field.value, provider=provider)
        )
        if choice is None:
            self._set_status("Model selection cancelled.")
            return
        self._replace_setup_form_value(cursor, choice)
        self._render_chrome()
        self._set_status(f"Model set to {choice}.")

    async def _open_mcp_set_form(self) -> None:
        model = self.mcps_model
        selected = model.selected()
        initial_name = selected.name if selected is not None else ""
        # B10: scope the add/update to the focused connector. ``action_connector``
        # prefers the selected row's owning connector (editing an existing MCP)
        # and falls back to the active filter (adding under a filtered view),
        # ultimately "" under the merged "All" view, so the form writes
        # ``--connector`` instead of silently defaulting to the primary.
        connector = model.action_connector(selected)
        result = await self.push_screen_wait(
            MCPSetFormScreen(initial_name=initial_name, connector=connector)
        )
        if result is None:
            self._set_status("MCP set cancelled.")
            return
        parsed = ParsedCommand(
            binary=result.binary,
            args=result.argv,
            display_name=result.display_name,
            category="enforce",
            risk="mutation",
            needs_preview=True,
            env_overrides=tuple(result.env),
        )
        await self._confirm_and_run_parsed(parsed)

    async def _open_detail_screen(self, title: str, pairs: tuple[tuple[str, str], ...]) -> None:
        await self.push_screen_wait(DetailScreen(title, pairs))

    async def _open_judge_history_detail(self) -> None:
        rows, error = self._judge_response_history()
        await self.push_screen_wait(JudgeHistoryScreen(rows, error=error))

    async def _open_setup_resource_editor(self, resource_kind: str) -> None:
        if resource_kind == "observability":
            rows = observability_rows_from_status(self.setup_model.observability_status)
            screen = SetupResourceEditorScreen("observability", rows)
        elif resource_kind == "webhooks":
            rows = webhook_rows_from_config(self.config)
            screen = SetupResourceEditorScreen("webhooks", rows)
        elif resource_kind == "trusted_paths":
            screen = TrustedPathsEditorScreen(
                trusted_paths_rows_from_config(self.config),
                data_dir=getattr(self.config, "data_dir", None),
            )
        else:
            self._set_status(f"Unknown setup editor: {resource_kind}")
            return

        result = await self.push_screen_wait(screen)
        if result is None:
            self._set_status("Setup editor closed.")
            return
        self._handle_setup_resource_result(result)

    def _handle_setup_resource_result(self, result: SetupResourceResult) -> None:
        if result.opens_wizard == "observability":
            self.setup_model.mode = "wizards"
            self.setup_model.open_wizard_form(SetupWizard.OBSERVABILITY)
            self._render_chrome()
            self._set_status(result.hint or "Observability setup wizard opened.")
            return
        if result.opens_wizard == "webhooks":
            self.setup_model.mode = "wizards"
            self.setup_model.open_wizard_form(SetupWizard.WEBHOOKS)
            self._render_chrome()
            self._set_status(result.hint or "Webhook setup wizard opened.")
            return
        if not result.args:
            self._set_status(result.hint or "No setup editor command selected.")
            return
        parsed = ParsedCommand(
            binary=result.binary,  # type: ignore[arg-type]
            args=result.args,
            display_name=result.display_name or " ".join(result.args),
            category=result.category,
            risk="setup",
            needs_preview=True,
        )
        self.run_worker(self._confirm_and_run_parsed(parsed), exclusive=False, thread=False)

    async def _route_untrusted_binary_to_panel(self, connector: str) -> bool:
        """Open the Trusted Paths editor when a connector binary is untrusted.

        Returns ``True`` when setup may proceed (binary already trusted, or the
        connector/discovery is unknown), or ``False`` when we routed the
        operator into the editor instead. This is the TUI equivalent of the
        CLI's "trust this directory?" prompt — it surfaces the same decision in
        the panel rather than firing ``click.confirm`` under a full-screen TUI.
        """
        # Discovery runs every agent binary; keep it off the UI thread.
        parent = await asyncio.to_thread(untrusted_connector_dir, connector, getattr(self.config, "data_dir", None))
        if not parent:
            return True
        rows = trusted_paths_rows_from_config(self.config)
        context = (
            f"{friendly_connector_name(connector)} binary is outside a trusted "
            f"prefix ({parent}). Trust it below, then re-run setup."
        )
        result = await self.push_screen_wait(
            TrustedPathsEditorScreen(rows, prefill=parent, context=context)
        )
        if result is None:
            self._set_status(f"{connector} setup paused — '{parent}' was not trusted.")
            return False
        self._handle_setup_resource_result(result)
        label = friendly_connector_name(connector)
        self._set_status(
            f"{label}: trusted-paths command queued — when it finishes, press m again to re-run setup."
        )
        return False

    async def _cancel_running_command(self) -> None:
        # Snapshot the running command before cancellation so we can
        # release the matching wizard's "running…" badge if it was a
        # setup-family run.
        cancelled_label = self.command_label
        cancelled = await self.executor.cancel()
        if not cancelled:
            return
        self._set_status("Running command cancelled.")
        # Map back to argv if the label looks like one of the setup
        # commands so the wizard table doesn't keep spinning after the
        # user explicitly cancelled. The label is the same string built
        # by _derive_command_label, e.g. "defenseclaw setup claudecode".
        if cancelled_label.startswith("defenseclaw "):
            argv = tuple(cancelled_label.split()[1:])
            if argv and argv[0] in WIZARD_COMMAND_FAMILIES:
                self.setup_model.mark_wizard_complete(argv, success=False, cancelled=True)
        self._refresh_hint()

    async def _handle_successful_command(self, binary: str, args: tuple[str, ...]) -> None:
        if binary == "defenseclaw-gateway" and args[:1] in {("restart",), ("start",)}:
            # A successful restart (G on the queued-restart banner) applies the
            # queued config; the banner used to stay up afterwards (GAP-1161).
            self.setup_model.clear_restart_queue()
            return
        if binary != "defenseclaw" or not args:
            return
        command = args[0]
        if command in WIZARD_COMMAND_FAMILIES:
            # Every family a Setup task runs, guardrail / agent / acp too:
            # those tasks' rows otherwise kept spinning "running".
            self.setup_model.mark_wizard_complete(args, success=True)
        if command == "init":
            self.first_run_model.active = False
            self.active_panel = "overview"
            self._refresh_cached_config()
        elif command == "setup":
            self._refresh_cached_config()
            self.setup_model.clear_restart_queue()
        elif command == "keys":
            await self._load_setup_credentials()
        elif command in {"sandbox", "registry"}:
            self._refresh_cached_config()
            if command == "sandbox" and args[1:2] == ("vault",):
                self._vault_command_done()
        elif command == "doctor":
            self._load_doctor_cache()
        elif command == "routing":
            self._routing_command_done()
        elif command == "policy" or (
            command == "guardrail"
            and len(args) > 1
            and args[1]
            in {"use-pack", "enable", "disable", "mode", "block-at", "alert-at", "hilt", "protection", "steer"}
        ):
            if command == "guardrail":
                self._refresh_cached_config()
            self._policy_steering_changed()
            self._schedule_policy_load(sandbox=self.policy_model.sandbox_loaded)
        elif command == "agent":
            # Enable/disable/scan (and runtime enable/scan) change what the AI
            # Discovery and Runtime panels show; reload now instead of leaving
            # the old state (and the old Enable/Disable buttons) up until the
            # next 15-30 s poll.
            if tuple(args[1:3]) == ("discovery", "runtime"):
                await self._load_runtime_model()
            else:
                await self._load_ai_discovery_model()
        elif panel := _catalog_panel_invalidated_by_command(args):
            await self._refresh_loaded_catalog_after_mutation(panel)

    async def _refresh_loaded_catalog_after_mutation(self, panel: str) -> None:
        """Reload an already-opened catalog after a successful row mutation."""

        model = self.catalog_models.get(panel)
        if model is None or not getattr(model, "loaded", False):
            return
        if panel == "tools":
            if self._read_repository is not None:
                self._schedule_data_refresh(force=True)
            else:
                self.tools_model.refresh()
                self._render_chrome()
            return
        await self._load_catalog_model(panel)

    def _schedule_config_poll(self) -> None:
        """Probe the active config without depending on gateway health."""

        if (
            self._config_watcher is None
            or self._config_poll_running
            # The save read-back applies that generation itself.
            or self._config_read_back_running
            or getattr(self, "_app_shutting_down", False)
        ):
            return
        self._config_poll_running = True
        self.run_worker(
            self._poll_config_once(),
            exclusive=False,
            thread=False,
        )

    async def _poll_config_once(self, *, now: float | None = None) -> None:
        """Apply one changed, stable config generation if one is available."""

        watcher = self._config_watcher
        if watcher is None:
            self._config_poll_running = False
            return
        try:
            generation = await asyncio.to_thread(watcher.poll, now=now)
            if generation is None:
                return
            try:
                new_cfg = await asyncio.to_thread(
                    _load_config_generation,
                    watcher.path,
                    generation,
                )
            except _ConfigGenerationChangedError:
                # Atomic replacement or an in-place writer advanced again
                # while this worker waited for the config lock. The next poll
                # evaluates the new generation; the current snapshot remains.
                return
            except Exception as exc:  # noqa: BLE001 - malformed/locked config is retryable.
                summary = _config_error_summary(watcher.path, exc)
                if summary != self._config_error:
                    self._config_error = summary
                    self._render_chrome()
                if watcher.reject(generation, now=now):
                    self._write_activity(
                        f"[#FBBF24]external config reload deferred:[/] "
                        f"{rich_escape(str(exc))}; keeping the last valid snapshot."
                    )
                return

            try:
                roster_changed, storage_changed = self._apply_config_snapshot(
                    new_cfg,
                    external=True,
                    refresh_disk=False,
                )
            except Exception as exc:  # noqa: BLE001 - never replace the accepted generation on failure.
                if watcher.reject(generation, now=now):
                    self._write_activity(
                        f"[#FBBF24]external config refresh failed:[/] "
                        f"{rich_escape(str(exc))}; keeping the last valid snapshot."
                    )
                return

            watcher.accept(generation)
            self._config_error = ""
            self._config_reload_count += 1
            self._set_status("Configuration refreshed from disk.")
            self._schedule_active_panel_refresh("config-generation")
            if storage_changed:
                self._schedule_signal_data_refresh()
            if roster_changed or storage_changed:
                self._schedule_roster_catalog_refresh()
        finally:
            self._config_poll_running = False

    def _schedule_roster_catalog_refresh(self) -> None:
        """Reload already-open catalogs when connector membership changes."""

        loaded = any(getattr(model, "loaded", False) for model in self.catalog_models.values())
        loaded = loaded or bool(getattr(self.inventory_model, "loaded", False))
        if not loaded:
            return
        if self._slow_refresh_running:
            self._roster_catalog_refresh_pending = True
            return
        try:
            self._schedule_slow_refresh()
        except Exception:  # noqa: BLE001 - direct model tests have no running Textual app.
            pass

    def _refresh_cached_config(self) -> None:
        """Full reload-from-disk after ``setup``/``init``/``sandbox``/``registry``.

        Mirrors Go's ``reloadConfigAfterSetupCommand``
        (``internal/tui/app.go::3800-3816``) line-for-line:

        1. Re-read config from disk via ``defenseclaw.config.load()``
           — the file the just-finished wizard wrote is the source of
           truth, not the in-memory snapshot from start-up.
        2. Push the fresh ``cfg`` into every panel that caches one
           (overview, setup, registries).
        3. Re-bind ``data_dir`` on every panel that tails files
           (logs, activity, alerts) so a setup-time relocation of
           ``~/.defenseclaw/data`` doesn't strand the JSONL tail at
           the old path.
        4. Re-open the audit SQLite handle and inject it into the
           alerts + audit panels — setup may have moved the DB to
           a fresh path (e.g. on first-run install).
        5. Re-apply the last known health snapshot so the SERVICES
           tile doesn't briefly flip to "unknown" while waiting for
           the next 3s poll.
        6. Propagate the connector + registry attribution so the
           catalog "Source: …" banners agree with the new cfg.
        7. Run the standard refresh pipeline (alerts/logs/audit/
           tools/doctor/silent-bypass/activity-mutations) and
           rebuild Setup readiness so every row reflects the new
           state immediately.

        Falls back to the prior in-memory ``self.config`` if the
        on-disk reload raises, so a malformed user edit doesn't
        wedge the TUI mid-setup.
        """

        try:
            new_cfg: object | None = config_module.load()
        except Exception as exc:  # noqa: BLE001 — bad YAML must not crash the TUI.
            if self._config_watcher is not None:
                self._config_error = _config_error_summary(self._config_watcher.path, exc)
                self._render_chrome()
            self._write_activity(
                f"[#FBBF24]config reload failed:[/] {rich_escape(str(exc))}; keeping current snapshot."
            )
            return

        roster_changed, storage_changed = self._apply_config_snapshot(
            new_cfg,
            external=False,
            refresh_disk=True,
        )
        self._config_error = ""
        if self._config_watcher is not None:
            self._config_watcher.sync_to_disk()
        self._schedule_active_panel_refresh("internal-config-generation")
        if storage_changed:
            self._schedule_signal_data_refresh()
        if roster_changed or storage_changed:
            self._schedule_roster_catalog_refresh()

    def _schedule_saved_config_read_back(self, staged: object) -> bool:
        """Read config.yaml back after an editor save, off the event loop.

        A save merges only this editor's changes into config.yaml, so a key
        another writer changed since the TUI loaded is kept on disk but is
        still old in ``staged``; marking that generation seen showed the old
        value until restart (GAP-1049). The worker loads the file under the
        writer lock and marks exactly that generation seen. Returns False
        when nothing was scheduled (no running app, or not a real Config);
        the caller then marks the current generation seen as before.
        """

        if self._config_watcher is None or not isinstance(staged, config_module.Config) or not self.is_running:
            return False
        self._config_read_back_running = True
        self.run_worker(self._read_back_saved_config(), exclusive=False, thread=False, group="config-read-back")
        return True

    async def _read_back_saved_config(self) -> None:
        """Load the saved config.yaml and apply it (see _schedule_saved_config_read_back).

        The lock wait is bounded: a writer that holds config.yaml.lock longer
        leaves the generation unseen, and the next config poll loads it.
        """

        watcher = self._config_watcher
        try:
            if watcher is None:
                return
            try:
                generation, saved = await asyncio.to_thread(
                    _read_back_config_generation, watcher.path, _SAVE_READ_BACK_LOCK_TIMEOUT_S
                )
            except Exception as exc:  # noqa: BLE001 - the save succeeded; the next poll loads the file.
                self._write_activity(
                    f"[#FBBF24]config read-back after save deferred:[/] {rich_escape(str(exc))}; "
                    "the next config check loads the saved file."
                )
                return
            # A draft started since the save is kept and rebased (external).
            roster_changed, storage_changed = self._apply_config_snapshot(
                saved, external=self.setup_model.has_changes(), refresh_disk=False
            )
            watcher.accept(generation)
            self._schedule_active_panel_refresh("config-save-read-back")
            if storage_changed:
                self._schedule_signal_data_refresh()
            if roster_changed or storage_changed:
                self._schedule_roster_catalog_refresh()
        finally:
            self._config_read_back_running = False

    def _apply_config_snapshot(
        self,
        new_cfg: object | None,
        *,
        external: bool,
        refresh_disk: bool,
    ) -> tuple[bool, bool]:
        """Swap the authoritative config and all config-derived TUI state.

        The method is synchronous and contains no event-loop yield, so every
        model sees one generation before the next render. Returns whether the
        configured connector roster and its backing storage changed. Callers
        feed those invalidations into the deferred rendering/data pipelines so
        a config write in another process cannot block Textual's event loop.
        """

        old_cfg = self.config
        old_overview_cfg = self.overview_model.cfg
        new_overview_cfg = _overview_config(new_cfg)
        old_roster = _overview_connector_names(old_overview_cfg)
        new_roster = _overview_connector_names(new_overview_cfg)
        old_data_dir = self.data_dir
        new_data_dir = _resolve_data_dir(new_cfg, None)
        data_dir_changed = new_data_dir != old_data_dir
        storage_changed = (
            refresh_disk
            or data_dir_changed
            or _audit_db_path(old_cfg) != _audit_db_path(new_cfg)
        )

        new_store = _audit_store(new_cfg) if storage_changed else None
        old_stores: list[object] = []
        if storage_changed:
            for model in (self.alerts_model, self.audit_model, self.tools_model):
                prior = getattr(model, "store", None)
                if prior is not None and prior is not new_store and prior not in old_stores:
                    old_stores.append(prior)

        self.config = new_cfg
        self.data_dir = new_data_dir
        self.overview_model.not_configured = new_cfg is None
        self.overview_model.set_cfg(new_overview_cfg)
        self.setup_model.set_config(new_cfg, external=external)
        self.sandbox_model.set_config(new_cfg)
        self.policy_model.set_config(new_cfg)
        self._policy_steering_changed()
        self.tools_model.config = new_cfg
        if self.policy_model.loaded:
            # Scope postures (mode, approval, packs) come from config.yaml.
            self._schedule_policy_load()
        if hasattr(self.registries_model, "set_config"):
            self.registries_model.set_config(new_cfg)
        if (
            data_dir_changed
            and self._registries_model_owned
            and hasattr(self.registries_model, "set_data_dir")
        ):
            self.registries_model.set_data_dir(new_data_dir)

        if data_dir_changed and hasattr(self.state_store, "set_data_dir"):
            self.state_store.set_data_dir(new_data_dir)
        if hasattr(self.logs_model, "set_data_dir"):
            self.logs_model.set_data_dir(new_data_dir)
        if hasattr(self.activity_model, "set_data_dir"):
            self.activity_model.set_data_dir(new_data_dir)
        if hasattr(self.alerts_model, "set_data_dir"):
            self.alerts_model.set_data_dir(new_data_dir)

        old_store_ids = {id(store) for store in old_stores}
        if storage_changed:
            # Activity and Logs also hold the v8 audit store. Capture their
            # previous handles before swapping all models, and dedupe shared
            # Store instances by identity before closing them below.
            for model in (self.activity_model, self.logs_model):
                prior = getattr(model, "store", None)
                if prior is not None and prior is not new_store and id(prior) not in old_store_ids:
                    old_stores.append(prior)
                    old_store_ids.add(id(prior))
            for model in (
                self.alerts_model,
                self.audit_model,
                self.activity_model,
                self.logs_model,
            ):
                setter = getattr(model, "set_store", None)
                if callable(setter):
                    setter(new_store)
            if hasattr(self.tools_model, "set_store"):
                self.tools_model.set_store(new_store)
            else:
                self.tools_model.store = new_store
            self._connector_hook_event_stats_cache = None
            self._connector_hook_event_stats_last_good = None
            self._connector_hook_event_stats_version = None
            self._connector_hook_event_stats_loaded_at = 0.0
            self._overview_audit_version_cache = None

        for stale in old_stores:
            close = getattr(stale, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 — best-effort cleanup; never block the reload.
                    pass
        self._owned_ui_stores = [
            store for store in self._owned_ui_stores if id(store) not in old_store_ids
        ]
        if new_store is not None and all(store is not new_store for store in self._owned_ui_stores):
            self._owned_ui_stores.append(new_store)

        # A setup command can relocate or replace the audit database. Reopen
        # the worker-owned read connection too; otherwise the UI models point
        # at the new Store while periodic snapshots silently continue reading
        # the old inode/path.
        old_repository = self._read_repository
        if old_repository is not None:
            old_repository.close()
        new_audit_db = _audit_db_from_config(new_cfg)
        self._read_repository = (
            TUIReadRepository(new_audit_db, config=new_cfg)
            if new_audit_db
            else None
        )
        self._read_snapshot = None
        self._set_history_loading(self._read_repository is not None)
        self._snapshot_panel_revisions.clear()
        self._last_data_refresh_error = ""
        if self.status_text.startswith("Data refresh stale:"):
            self.status_text = ""

        # Clamp a removed connector selection before propagating the new
        # action target. Multi-connector removals fall back predictably to All.
        self.connector_filter = connector_filter_svc.normalize_filter(
            self.connector_filter,
            self._active_connector_names(),
        )
        self._overview_connector_rows_render_cache = None
        self._overview_metric_data_render_cache = None
        self._overview_session_enforcement_counts_render_cache = None
        self._overview_connector_rows_signature_cache = None
        self._overview_live_data_signature_cache = None
        self._last_body_signature = None

        # Keep the last health sample, but do not use health availability as
        # the freshness trigger. Config is authoritative for connector scope.
        self.overview_model.set_health(self.overview_model.health)
        self._propagate_connector(self.overview_model.health)
        self._sync_catalog_connector_filters()
        self._sync_setup_readiness()
        self.overview_model.set_observability_status(None)
        self.overview_model.set_native_delivery_summary(None)
        self._schedule_observability_status_load()

        if self.first_run_model.active and new_cfg is not None:
            self.first_run_model.active = False
            if self.active_panel == "setup":
                self.active_panel = "overview"
        return old_roster != new_roster, storage_changed

    def _schedule_credentials_refresh(self) -> None:
        """Dispatch a credential refresh as a Textual worker.

        Mirrors Go's mount-time + slow-tick ``loadCredentialsCmd``. We
        skip the dispatch when the first-run flow is active, there's
        no config, the app is shutting down, or the gateway has no
        configured API port — the last guard keeps tests that stand
        up a partial config (no ``gateway`` attribute) from spawning
        ``defenseclaw keys list`` subprocesses that outlive the
        Textual event loop and surface as "Event loop is closed"
        flakes in CI.
        """

        if self.config is None or getattr(self, "_app_shutting_down", False):
            return
        if getattr(self, "first_run_model", None) and self.first_run_model.active:
            return
        if _gateway_api_port(self.config) <= 0:
            return
        if self._credentials_refresh_running:
            return
        self._credentials_refresh_running = True
        self.run_worker(
            self._refresh_credentials_once(),
            exclusive=False,
            thread=False,
        )

    async def _refresh_credentials_once(self) -> None:
        try:
            await self._load_setup_credentials()
        finally:
            self._credentials_refresh_running = False

    async def _reload_setup_credentials(self, hint: str) -> None:
        """Reload the API keys, then say it finished (GAP-2255).

        "Refreshing credential snapshot." stayed in the status bar for good.
        """

        await self._load_setup_credentials()
        if not hint or self.status_text == hint:
            self._set_status(credential_reload_summary(self.setup_model.credential_snapshot))

    async def _load_setup_credentials(self) -> None:
        try:
            returncode, stdout, stderr = await _communicate_captured(
                "defenseclaw", ("keys", "list", "--json")
            )
        except OSError as exc:
            self.setup_model.set_credential_snapshot((), error=exc)
            self._render_chrome()
            return
        if returncode != 0:
            self.setup_model.set_credential_snapshot((), error=stderr.decode(errors="replace").strip())
            self._render_chrome()
            return
        try:
            from defenseclaw.tui.services.setup_state import parse_credential_rows

            rows = parse_credential_rows(stdout)
        except Exception as exc:  # noqa: BLE001 - parser failures should stay in-panel.
            self.setup_model.set_credential_snapshot((), error=exc)
            self._render_chrome()
            return
        self.setup_model.set_credential_snapshot(rows)
        self._render_chrome()

    async def _load_inventory_model(self, *, announce: bool | None = None) -> None:
        if announce is None:
            # Quiet background refreshes, as for the catalogs (GAP-1581).
            announce = not getattr(self.inventory_model, "loaded", False)
        names = self._active_connector_names()
        # 8.13 pass 2: a multi-connector install inventories every connector and
        # merges the snapshots into one view with a CONNECTOR column. Single-
        # connector installs keep the original one-shot ``aibom scan``.
        if len(names) > 1:
            self.inventory_model.show_connector_column = True
            await self._load_inventory_merged(names, announce=announce)
            return
        self.inventory_model.show_connector_column = False
        # The Overview roster is empty for both zero and one connector; use
        # the runtime config to decide whether an IDE-only scan is needed.
        intent = self.inventory_model.load_intent()
        intent = replace(intent, args=_inventory_scan_args(intent.args, self.config))
        loading = intent.hint or "Loading inventory..."
        if announce and self.active_panel == "inventory":
            self._set_status(loading)
        try:
            returncode, stdout, stderr = await _communicate_captured(intent.binary, intent.args)
        except OSError as exc:
            self.inventory_model.apply_loaded(None, exc)
            self._end_load("inventory", loading, announce, self.inventory_model.message, self.inventory_model.message)
            self._render_chrome()
            return
        if returncode != 0:
            self.inventory_model.apply_loaded(
                None,
                stderr.decode(errors="replace").strip() or f"exit {returncode}",
            )
            self._end_load("inventory", loading, announce, self.inventory_model.message, self.inventory_model.message)
            self._render_chrome()
            return
        try:
            self.inventory_model.apply_json(stdout.decode(errors="replace"))
        except Exception as exc:  # noqa: BLE001 - parser errors are panel state.
            self.inventory_model.apply_loaded(None, exc)
        if hint := _no_connector_hint(stderr):
            self.inventory_model.message = hint
        self._end_load("inventory", loading, announce, self.inventory_model.message, "Inventory updated.")
        self._render_chrome()
        # After the inventory is on screen: this call may wait on the gateway.
        await self._load_agent_identities()
        self._render_chrome()

    async def _load_agent_identities(self) -> None:
        """Add stable agent ids to the Agents sub-tab, quietly.

        ``defenseclaw agent identities`` is newer than this panel; when it is
        missing or fails the Agents sub-tab simply shows the inventory rows.
        """
        intent = self.inventory_model.identities_intent()
        try:
            returncode, stdout, _stderr = await _communicate_captured(intent.binary, intent.args)
        except OSError:
            self.inventory_model.apply_agent_identities(None)
            return
        self.inventory_model.apply_agent_identities(stdout.decode(errors="replace") if returncode == 0 else None)

    async def _load_inventory_merged(self, names: list[str], *, announce: bool = True) -> None:
        """Inventory every active connector and merge the snapshots.

        Each connector's ``aibom scan`` runs with ``--connector <name>`` so its
        entities can be attributed; failures for one connector are skipped
        rather than blanking the whole inventory. The merged view is then
        narrowed to the active connector filter in-memory.
        """

        loading = f"Loading inventory for {len(names)} connectors..."
        # A background load of another panel ("Loading plugins for 5
        # connectors..." on Tools) is not about the panel on screen (GAP-1402).
        if announce and self.active_panel == "inventory":
            self._set_status(loading)
        results: list[tuple[str, str | None]] = []
        for name in names:
            intent = self.inventory_model.load_intent_for(name)
            try:
                returncode, stdout, _stderr = await _communicate_captured(intent.binary, intent.args)
            except OSError:
                results.append((name, None))
                continue
            if returncode != 0:
                results.append((name, None))
            else:
                results.append((name, stdout.decode(errors="replace")))
        self.inventory_model.apply_merged(results)
        if not any(text for _name, text in results):
            self.inventory_model.message = self._config_error or "Could not load inventory for any connector."
        self.inventory_model.set_connector_filter(self._connector_filter())
        self._end_load("inventory", loading, announce, self.inventory_model.message, "Inventory updated.")
        self._render_chrome()
        # After the inventory is on screen: this call may wait on the gateway.
        await self._load_agent_identities()
        self._render_chrome()

    async def _load_runtime_model(self) -> None:
        """Fetch the runtime-plane snapshot into the panel."""
        loading = "Loading runtime planes..."
        self._set_status(loading)
        answered = await self._refresh_runtime_snapshot(render=True)
        self._finish_load_status(
            loading,
            "Runtime updated." if answered else "Runtime: the gateway did not answer; showing the last snapshot.",
        )

    def _schedule_runtime_poll(self) -> None:
        if getattr(self, "_app_shutting_down", False):
            return
        if self._runtime_model_injected:
            return
        if getattr(self, "_runtime_poll_running", False):
            return
        self._runtime_poll_running = True
        self.run_worker(self._poll_runtime_once(), exclusive=False, thread=False)

    async def _poll_runtime_once(self) -> None:
        try:
            await self._refresh_runtime_snapshot(render=self.active_panel in {"overview", "runtime"})
        finally:
            self._runtime_poll_running = False

    async def _refresh_runtime_snapshot(self, *, render: bool) -> bool:
        """Fetch the runtime snapshot; True when the gateway answered."""

        payload = await asyncio.to_thread(_fetch_ai_runtime, self.config)
        if payload is not None:
            self.runtime_model.set_snapshot(payload)
            self.overview_model.set_runtime_overview(self.runtime_model.overview())
        if render and not self.help_open:
            if self.active_panel == "overview":
                self._schedule_overview_sampled_refresh()
            else:
                self._render_chrome()
        return payload is not None

    async def _load_ai_discovery_model(self) -> None:
        intent = self.ai_discovery_model.load_intent()
        previous = self.status_text
        hint = intent.hint or "Loading AI discovery..."
        self._set_status(hint)
        loaded = await self._poll_ai_usage(force_render=True)
        # The hint stayed up for minutes after the snapshot was in (GAP-1821).
        if self.status_text == hint:
            if not loaded:
                self._set_status("AI discovery did not refresh: the gateway is offline or refused the token.")
            elif _is_command_result(previous):
                self._set_status(previous)
            else:
                self._set_status("AI discovery refreshed.")

    async def _open_catalog_action_menu(self, panel: str) -> None:
        model = self.catalog_models[panel]
        actions = model.menu_actions()
        selected = model.selected()
        subtitle = getattr(selected, "name", "") if selected is not None else ""
        choice = await self.push_screen_wait(
            ActionMenuScreen(
                f"{_panel_label(panel)} actions",
                tuple(_menu_action(action) for action in actions),
                subtitle=subtitle,
            )
        )
        if choice is None:
            self._set_status("Action cancelled.")
            return
        intent = model.action_intent(choice, origin="action-menu")
        if intent is None:
            self._set_status("No action available for this row.")
            return
        self._run_catalog_intent(intent)

    async def _open_mode_picker(self) -> None:
        # 8.13: in a multi-connector install all connectors are already
        # active, so "switch mode" makes no sense — ``m`` instead opens the
        # shared connector filter picker (All + each connector).
        # Single-connector installs keep the original behaviour (re-run setup
        # to switch the active connector).
        actives = self._active_connector_names()
        if len(actives) > 1:
            await self._open_connector_filter_picker(actives)
            return
        choice = await self.push_screen_wait(ModePickerScreen(_active_connector(self.config)))
        if choice is None:
            self._set_status("Mode switch cancelled.")
            return
        args, display = connector_setup_command(choice)
        if not args:
            self._set_status(f"No setup command available for connector {choice}.")
            return
        # When the connector binary is outside a trusted prefix, route the
        # operator into the Trusted Paths editor instead of running a setup the
        # trust gate would refuse (the TUI replacement for the CLI prompt).
        if not await self._route_untrusted_binary_to_panel(choice):
            return
        intent = OverviewCommandIntent(
            label=display,
            args=args,
            binary="defenseclaw",
            category="setup",
            hint=f"Switch active connector to {choice}.",
        )
        await self._confirm_and_run_intent(intent)

    async def _open_connector_filter_picker(self, connectors: list[str]) -> None:
        """Pick the shared connector filter: All connectors or a specific one.

        Multi-connector only. Does not re-run setup — every connector is
        already active; it just narrows (or clears) the shared filter via
        :meth:`_set_connector_filter`, which every pane honours.
        """

        current = self._connector_filter()
        selected_index = connectors.index(current) + 1 if current in connectors else 0
        actions: list[MenuAction] = []
        all_marker = "  ← current" if not current else ""
        actions.append(
            MenuAction(
                "0",
                f"All connectors{all_marker}",
                "Show activity across every active connector",
            )
        )
        cfg = self.overview_model.cfg
        for index, conn in enumerate(connectors, start=1):
            label = friendly_connector_name(conn)
            marker = "  ← current" if conn == current else ""
            disabled = cfg is not None and cfg.connector_is_disabled(conn)
            disabled_tag = " — disabled" if disabled else ""
            hint = (
                f"Filter every view to {conn} (enforcement off — history only)"
                if disabled
                else f"Filter every view to {conn}"
            )
            actions.append(
                MenuAction(
                    str(index),
                    f"{label} ({conn}){disabled_tag}{marker}",
                    hint,
                )
            )
        choice = await self.push_screen_wait(
            ActionMenuScreen(
                "Filter by Connector",
                tuple(actions),
                subtitle=f"Applies to {_CONNECTOR_FILTER_PANELS}",
                selected_index=selected_index,
            )
        )
        if choice is None:
            self._set_status("Connector filter unchanged.")
            return
        if not choice.isdigit():
            return
        index = int(choice)
        if index == 0:
            self._set_connector_filter("")
            return
        index -= 1
        if not (0 <= index < len(connectors)):
            return
        self._set_connector_filter(connectors[index])

    async def _open_notifications_toggle(self) -> None:
        currently_enabled = _notifications_currently_enabled(self.config)
        action = await self.push_screen_wait(NotificationsToggleScreen(currently_enabled))
        if action is None:
            self._set_status("Notifications toggle cancelled.")
            return
        command = action.command
        if command is None:
            self._set_status("Notifications toggle has no command.")
            return
        _set_notifications_enabled(self.config, command.args[2] == "on")
        self.active_panel = "activity"
        self._render_chrome()
        self.run_worker(
            self._run_command(
                command.binary,
                command.args,
                display_name=getattr(command, "label", "notifications toggle"),
            ),
            exclusive=False,
            thread=False,
        )

    async def _open_uninstall_modal(self) -> None:
        action = await self.push_screen_wait(UninstallScreen())
        if action is None:
            self._set_status("Uninstall cancelled.")
            return
        command = action.command
        if command is None:
            self._set_status("Uninstall action has no command.")
            return
        terminal_command = terminal_command_for_option(action.action_id)
        if terminal_command:
            # Removing ~/.defenseclaw is refused while this TUI is open, so
            # name the terminal command instead of running it (GAP-2585).
            self._set_status(f"Quit the TUI (Ctrl+C), then run: {terminal_command}")
            self.notify(
                f"This TUI keeps ~/.defenseclaw open. Quit it (Ctrl+C), then run in a terminal: {terminal_command}",
                timeout=12,
            )
            return
        self.active_panel = "activity"
        self._render_chrome()
        self.run_worker(
            self._run_command(
                command.binary,
                command.args,
                # CommandSpec carries display_name ("uninstall dry-run"), not
                # label, so the footer read "Done: uninstall." (GAP-1709).
                display_name=getattr(command, "display_name", "") or "uninstall",
            ),
            exclusive=False,
            thread=False,
        )

    def _run_catalog_intent(self, intent: CatalogCommandIntent) -> None:
        if intent.category == "info":
            self.run_worker(
                self._run_command(
                    intent.binary,
                    intent.args,
                    display_name=getattr(intent, "label", None),
                ),
                exclusive=False,
                thread=False,
            )
        else:
            self.run_worker(self._confirm_and_run_intent(intent), exclusive=False, thread=False)

    async def _load_catalog_model(self, panel: str, *, announce: bool | None = None) -> None:
        """Load one catalog panel.

        ``announce`` puts "Loading ..." on the status line. By default only a
        first load does: the slow refresh and post-action reloads of a loaded
        table are quiet, or the status line read "Loading plugins for 8
        connectors..." for minutes and hid "Done: ..." (GAP-1581).
        """

        model = self.catalog_models[panel]
        if announce is None:
            announce = not getattr(model, "loaded", False)
        model.loading = True
        # Only the newest load of a panel may apply its rows: an older one
        # (the slow refresh, an earlier r) finishing last put the previous
        # enforcement state back on screen (GAP-1921).
        seq = self._catalog_load_seq.get(panel, 0) + 1
        self._catalog_load_seq[panel] = seq
        names = self._active_connector_names()
        asset_panel = panel in {"skills", "mcps", "plugins"}
        # 8.13 pass 2: Skills/MCPs/Plugins merge every active connector's list
        # into one table with a CONNECTOR column. Tools is a process-global
        # enforcement view, so it never merges. Single-connector installs keep
        # the original one-shot load (no column, no per-connector fan-out).
        if len(names) > 1 and asset_panel:
            model.show_connector_column = True
            await self._load_catalog_merged(panel, model, names, announce=announce, seq=seq)
            return
        model.show_connector_column = False
        intent = model.load_intent_for(names[0]) if asset_panel and names else model.load_intent()
        loading = intent.hint or f"Loading {panel}..."
        if announce and self.active_panel == panel:
            self._set_status(loading)
        try:
            returncode, stdout, stderr = await _communicate_captured(intent.binary, intent.args)
        except OSError as exc:
            if self._catalog_load_seq.get(panel) != seq:
                return
            model.apply_loaded([], exc)
            self._end_load(panel, loading, announce, model.message, model.message)
            self._render_chrome()
            return

        if self._catalog_load_seq.get(panel) != seq:
            return
        if returncode != 0:
            model.apply_loaded([], stderr.decode(errors="replace").strip() or f"exit {returncode}")
        else:
            try:
                model.apply_json(stdout.decode(errors="replace"))  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001 - parser errors are panel state.
                model.apply_loaded([], exc)
            if hint := _no_connector_hint(stderr):
                model.message = hint
        self._end_load(panel, loading, announce, model.message, _catalog_loaded_text(panel, model))
        self._render_chrome()

    def _end_load(self, panel: str, loading: str, announce: bool, error: str, done: str) -> None:
        """Say how a load ended: always for a failure, else only if announced."""

        if announce:
            self._finish_load_status(loading, error or done)
        elif error and self.active_panel == panel:
            self._set_status(error)

    def _finish_load_status(self, loading: str, result: str) -> None:
        """Replace a "Loading ..." status with how the load ended.

        Loads used to leave "Loading skills..." on the status line forever,
        even after an error. Only the load's own message is replaced, so a
        status the operator caused meanwhile is kept.
        """

        if self.status_text == loading:
            self._set_status(result)

    async def _load_catalog_merged(
        self, panel: str, model: Any, names: list[str], *, announce: bool = True, seq: int | None = None
    ) -> None:
        """Load ``panel`` once per active connector and merge the rows.

        Each connector's ``list --json`` runs with ``--connector <name>`` so
        rows can be tagged with their origin; failures for one connector are
        skipped (None payload) rather than blanking the whole table. The merged
        rows are then narrowed to the active connector filter in-memory.
        """

        loading = f"Loading {panel} for {len(names)} connectors..."
        if announce and self.active_panel == panel:
            self._set_status(loading)
        async def load_one(name: str, intent: Any) -> tuple[str, str | None]:
            try:
                returncode, stdout, _stderr = await _communicate_captured(intent.binary, intent.args)
            except OSError:
                return name, None
            return name, stdout.decode(errors="replace") if returncode == 0 else None

        # All connectors at once: one after another, four CLI starts on
        # Windows kept the old rows on screen for ~30 s after r (GAP-1921).
        intents = [(name, model.load_intent_for(name)) for name in names]
        results = list(await asyncio.gather(*(load_one(name, intent) for name, intent in intents)))
        if seq is not None and self._catalog_load_seq.get(panel) != seq:
            return
        model.apply_merged(results)
        if not any(text for _name, text in results):
            model.message = self._config_error or f"Could not load {panel} for any connector."
        model.set_connector_filter(self._connector_filter())
        self._end_load(panel, loading, announce, model.message, _catalog_loaded_text(panel, model))
        self._render_chrome()

    async def _confirm_and_run_intent(self, intent: Any) -> int | None:
        # N1: a catalog intent that flags itself ``risk="destructive"`` (today
        # only plugin remove, which deletes files from disk) is confirmed
        # through the C1 consequence danger-modal — red border + an explicit
        # second confirm (re-press) — instead of the one-step command preview,
        # so a single keypress/click can't delete. Typed/palette destructive
        # commands keep the standard preview path (they reach
        # ``_confirm_and_run_parsed`` directly, not through here).
        if getattr(intent, "risk", "read-only") == "destructive":
            return await self._confirm_and_run_destructive_intent(intent)
        if getattr(intent, "terminal", False):
            await self._confirm_and_run_terminal_intent(intent)
            return None
        parsed = ParsedCommand(
            binary=intent.binary,
            args=tuple(intent.args),
            display_name=intent.label,
            category=intent.category,
            risk=getattr(intent, "risk", "read-only"),
            needs_preview=True,
            stdin_input=getattr(intent, "secret_stdin", None),
            env_overrides=tuple(getattr(intent, "env_overrides", ()) or ()),
            consequence=str(getattr(intent, "consequence", "") or ""),
        )
        exit_code = await self._confirm_and_run_parsed(
            parsed, stay_on_panel=bool(getattr(intent, "stay_on_panel", False))
        )
        return await self._run_follow_ups(intent, exit_code)

    async def _run_follow_ups(self, intent: Any, exit_code: int | None) -> int | None:
        """Run ``intent.follow_up`` one at a time after the first command.

        Setup wizards (Registry, Splunk, notification routing) queue extra
        commands. Each one goes through the same preview/run path, starts
        only after the previous command finished, and only if it exited 0.
        """

        follow_ups = tuple(getattr(intent, "follow_up", ()) or ())
        for index, follow_up in enumerate(follow_ups):
            if exit_code != 0:
                remaining = len(follow_ups) - index
                reason = "was cancelled" if exit_code is None else f"exited {exit_code}"
                noun = "command" if remaining == 1 else "commands"
                self._write_activity(
                    f"[#FBBF24]Skipped {remaining} follow-up {noun}[/]: "
                    f"{rich_escape(str(getattr(intent, 'label', 'the previous command')))} {reason}."
                )
                return exit_code
            exit_code = await self._confirm_and_run_intent(follow_up)
        return exit_code

    def _destructive_intent_modal(self, intent: Any) -> ConsequenceModalModel:
        """Build the C1 consequence modal for a destructive catalog intent (N1).

        A safe "Go back" action is preselected, so stray Enter presses close
        the modal. The ``danger`` action carries the command: it has to be
        picked (its ``d`` hotkey or the arrow keys) and then confirmed twice,
        because the consequence modal re-asks before a danger action runs.
        """

        command_line = " ".join((intent.binary, *intent.args))
        consequence = getattr(intent, "consequence", "") or ""
        return ConsequenceModalModel(
            title=f"Confirm: {intent.label}",
            summary="This is a destructive action and cannot be undone.",
            details=(f"Will run: {command_line}",),
            consequence=consequence or "This deletes files from disk.",
            actions=(
                ConsequenceAction(
                    action_id="back",
                    hotkey="b",
                    label="Go back",
                    description="Closes this without running anything.",
                ),
                ConsequenceAction(
                    action_id="run",
                    hotkey="d",
                    label=intent.label,
                    description=(
                        "Runs the command." if consequence else "Runs the command and deletes the files from disk."
                    ),
                    variant="error",
                    danger=True,
                ),
            ),
            default_action_id="back",
            border_color=TOKENS.accent_red,
        )

    async def _confirm_and_run_destructive_intent(self, intent: Any) -> int | None:
        chosen = await self.push_screen_wait(
            ConsequenceModalScreen(self._destructive_intent_modal(intent))
        )
        if chosen is None or chosen.action_id != "run":
            self._write_activity(f"[#FBBF24]Cancelled:[/] {intent.label}")
            self._set_status("Command cancelled.")
            self._release_cancelled_wizard(intent.binary, tuple(intent.args))
            return None
        # Confirmed (and danger-re-pressed): jump to Activity where the live
        # output is visible, record the alias in the palette MRU, then run.
        if self.active_panel != "activity":
            self.action_switch_panel("activity")
        try:
            self.state_store.record_command(intent.label)
            self.state = self.state_store.state
            self.state_store.save()
        except Exception:  # noqa: BLE001 - palette MRU is cosmetic
            pass
        exit_code = await self._run_command(
            intent.binary,
            tuple(intent.args),
            display_name=intent.label,
            stdin_input=getattr(intent, "secret_stdin", None),
            env_overrides=tuple(getattr(intent, "env_overrides", ()) or ()),
        )
        self._report_command_result(intent.label, exit_code)
        return await self._run_follow_ups(intent, exit_code)

    async def _confirm_and_run_parsed(self, parsed: ParsedCommand, *, stay_on_panel: bool = False) -> int | None:
        """Preview ``parsed``, then run it and wait for it to finish.

        Returns the exit code, or ``None`` when the preview was cancelled or
        the command never started. Callers already run inside a worker, so
        awaiting here keeps follow-up commands from racing this one.
        """

        confirmed = await self.push_screen_wait(CommandPreviewScreen(parsed))
        if not confirmed:
            self._write_activity(f"[#FBBF24]Cancelled:[/] {parsed.display_name}")
            self._set_status("Command cancelled.")
            self._release_cancelled_wizard(parsed.binary, parsed.args)
            return None
        if parsed.binary == "defenseclaw" and substrate_needs_terminal(parsed.args):
            # Sign-in, a new agent, connect and pull ask questions or take
            # the screen: they run on this terminal, as the Sandboxes panel's rows do.
            handed_over = self._run_substrate_in_terminal(parsed)
            if handed_over is not None:
                return handed_over
        # Any command that needed a preview is non-read-only (setup,
        # mutation, destructive, …) — most of them are interactive
        # wizards. The user just confirmed they want to run it, so jump
        # to Activity where the live output and stdin prompts are visible.
        # Without this jump the user sat on Overview staring at an empty
        # yellow "running" strip with no clue the wizard was waiting on
        # them.
        if parsed.risk != "read-only" and not stay_on_panel and self.active_panel != "activity":
            self.action_switch_panel("activity")
        # Record the TUI alias in the palette MRU so the next time the
        # operator opens the palette without a query, the things they
        # actually use float to the top. Best-effort: persistence
        # failures (read-only home, missing data dir) never block the
        # actual command.
        try:
            self.state_store.record_command(parsed.display_name)
            self.state = self.state_store.state
            self.state_store.save()
        except Exception:  # noqa: BLE001 - palette MRU is cosmetic
            pass
        exit_code = await self._run_command(
            parsed.binary,
            parsed.args,
            display_name=parsed.display_name,
            stdin_input=parsed.stdin_input,
            env_overrides=parsed.env_overrides,
        )
        self._report_command_result(parsed.display_name, exit_code)
        return exit_code

    def _release_cancelled_wizard(self, binary: str, args: tuple[str, ...]) -> None:
        """A Setup task whose confirm was cancelled kept "running Ns" (GAP-1478)."""

        if binary == "defenseclaw" and args and args[0] in WIZARD_COMMAND_FAMILIES:
            self.setup_model.mark_wizard_complete(args, success=False, cancelled=True)
            self._render_chrome()

    def _report_command_result(self, display_name: str, exit_code: int | None) -> None:
        """Say how a command ended in the status bar.

        The status bar kept "Command cancelled." from an earlier cancel after
        a later run succeeded (GAP-1213, GAP-1354), on every run path: the
        preview, the destructive consequence modal and a typed read-only
        command.
        """

        # The same result text from a re-run is still a new result.
        self.status_text = ""
        if exit_code == 0:
            dry_run = "dry-run" in display_name or "dry run" in display_name
            self._set_status(f"Done: {display_name}{' (nothing changed)' if dry_run else ''}.")
        elif exit_code == 130:
            self._set_status(f"Cancelled: {display_name}.")
        elif exit_code is not None:
            self._set_status(f"{display_name} failed (exit {exit_code}). Activity shows the output.")

    async def _run_and_report(self, parsed: ParsedCommand) -> int | None:
        exit_code = await self._run_command(parsed.binary, parsed.args, display_name=parsed.display_name)
        self._report_command_result(parsed.display_name, exit_code)
        return exit_code

    def _schedule_data_refresh(self, *, force: bool = False) -> None:
        """Schedule one generation-aware SQLite refresh off the UI loop."""

        if self._read_repository is None or getattr(self, "_app_shutting_down", False):
            return
        if self._data_refresh_running:
            self._data_refresh_force_pending = self._data_refresh_force_pending or force
            return
        self._data_refresh_running = True
        self.run_worker(
            self._run_data_refresh(force=force),
            exclusive=False,
            thread=False,
        )

    async def _run_data_refresh(self, *, force: bool) -> None:
        pending_force = False
        try:
            repository = self._read_repository
            if repository is None:
                return
            # Canonical v8 audit and scan counts are persisted history, not a
            # gateway-session window.  A gateway restart must not make those
            # rows disappear, so repository refreshes deliberately remain
            # unbounded by the current connector health timestamps.
            result = await repository.refresh(force=force, scan_since=None)
            if (
                getattr(self, "_app_shutting_down", False)
                or repository is not self._read_repository
            ):
                return
            self._handle_data_refresh_result(result, force=force)
        finally:
            self._data_refresh_running = False
            pending_force = self._data_refresh_force_pending
            self._data_refresh_force_pending = False
        if pending_force and not getattr(self, "_app_shutting_down", False):
            self._schedule_data_refresh(force=True)

    def _schedule_active_log_file_refresh(self) -> None:
        """Schedule the visible gateway/watchdog tail without blocking Textual."""

        if self.active_panel != "logs" or self.logs_model.source not in {"gateway", "watchdog"}:
            return
        request = self.logs_model.pending_file_refresh(self.logs_model.source)
        if request is None:
            return
        if self._raw_log_refresh_running:
            self._raw_log_refresh_pending = True
            return
        self._raw_log_refresh_running = True
        self.run_worker(
            self._run_log_file_refresh(request),
            exclusive=False,
            thread=False,
        )

    def _mark_log_tail_seen(self, before: int) -> None:
        """Count a raw-log tail read for the Logs visit as seen (GAP-2244).

        Every tail read is started from the Logs panel. Lines it brings in
        were loaded for that visit, so they never become an unread badge,
        even when the read lands just after you switch away.
        """

        try:
            after = self._panel_total_count("logs")
            if self.active_panel == "logs":
                seen = after
            else:
                seen = self.state_store.get_seen_count("logs") + max(0, after - before)
            self.state_store.record_seen_count("logs", seen)
        except Exception:  # noqa: BLE001 - persistence is cosmetic
            pass

    async def _run_log_file_refresh(self, request: LogFileReadRequest) -> None:
        """Read a bounded raw-log tail on a worker, then atomically apply it."""

        try:
            snapshot = await asyncio.to_thread(self.logs_model.read_file_request, request)
            if getattr(self, "_app_shutting_down", False):
                return
            before = self._panel_total_count("logs")
            changed = self.logs_model.apply_file_snapshot(snapshot)
            if changed:
                self._mark_log_tail_seen(before)
            if changed and self.logs_model.source == request.source:
                self.logs_model._clamp_cursor()  # noqa: SLF001 - snapshot boundary.
                if self.screen_stack and len(self.screen_stack) <= 1:
                    try:
                        self._render_chrome()
                    except NoMatches:
                        pass
        finally:
            self._raw_log_refresh_running = False
            pending = self._raw_log_refresh_pending
            self._raw_log_refresh_pending = False
        if pending and not getattr(self, "_app_shutting_down", False):
            self._schedule_active_log_file_refresh()

    def _set_history_loading(self, loading: bool) -> None:
        """Say "loading" instead of "no events" until the first read lands."""

        self.overview_model.history_loading = loading
        self.audit_model.loading = loading

    def _handle_data_refresh_result(self, result: TUIReadResult, *, force: bool) -> None:
        snapshot = result.snapshot
        should_render = False
        if self.audit_model.loading and (snapshot is not None or result.error):
            self._set_history_loading(False)
            should_render = True
        if snapshot is not None and (result.changed or force or self._read_snapshot is None):
            self._read_snapshot = snapshot
            self._apply_read_snapshot(snapshot, self.active_panel)
            # Persistent snapshots replace the previous render-local DB cache.
            # Drop derived frame caches so the next pure render sees the new
            # revision, but do not execute SQL here.
            self._recent_connector_hook_events_cache = None
            self._recent_connector_hook_scope_cache = {}
            self._connector_hook_event_stats_cache = None
            self._connector_hook_event_stats_loaded_at = 0.0
            should_render = True

        if result.error:
            if result.error != self._last_data_refresh_error:
                self._last_data_refresh_error = result.error
                self.status_text = f"Data refresh stale: {result.error}"
                should_render = True
        elif self._last_data_refresh_error:
            self._last_data_refresh_error = ""
            if self.status_text.startswith("Data refresh stale:"):
                self.status_text = ""
            should_render = True

        if should_render and self.screen_stack and len(self.screen_stack) <= 1:
            try:
                self._render_chrome()
            except NoMatches:
                pass

    def _apply_read_snapshot(self, snapshot: TUIReadSnapshot, panel: str) -> None:
        """Swap immutable snapshot data into only global + visible models."""

        if self._snapshot_panel_revisions.get("alerts") != snapshot.revision:
            self.alerts_model.set_events(list(snapshot.alert_events))
            self.alerts_model.detection_only = snapshot.detection_only
            self._snapshot_panel_revisions["alerts"] = snapshot.revision

        self._apply_enforcement_counts(snapshot)
        self._load_silent_bypass_count(snapshot.egress_events)

        if self._snapshot_panel_revisions.get(panel) == snapshot.revision:
            return
        if panel == "logs":
            changed = self.logs_model.apply_v8_views(snapshot.log_views)
            if self.logs_model.source in changed:
                self.logs_model._clamp_cursor()  # noqa: SLF001 - model snapshot boundary.
        elif panel == "audit":
            self.audit_model.set_events(list(snapshot.audit_events))
        elif panel == "activity":
            self.activity_model.apply_mutations(snapshot.mutations)
        elif panel == "tools":
            self.tools_model.apply_action_entries(snapshot.tool_actions)
        self._snapshot_panel_revisions[panel] = snapshot.revision

    def _apply_enforcement_counts(self, snapshot: TUIReadSnapshot) -> None:
        current = snapshot.enforcement_counts
        self.overview_model.set_enforcement_counts(
            EnforcementCounts(
                blocked_skills=current.blocked_skills,
                allowed_skills=current.allowed_skills,
                blocked_mcps=current.blocked_mcps,
                allowed_mcps=current.allowed_mcps,
                total_scans=current.total_scans,
                active_alerts=self.alerts_model.alert_count(),
            )
        )

    def _periodic_refresh(self) -> None:
        if self._periodic_refresh_running or self.command_running or self.executor.is_running:
            return
        if len(self.screen_stack) > 1:
            return
        if self._read_repository is not None:
            # File-backed process logs use cheap mtime/size signatures and can
            # stay live independently. Canonical SQLite history is scheduled on
            # the dedicated repository thread and only renders on change.
            if self.active_panel == "logs" and self.logs_model.source in {"gateway", "watchdog"}:
                self._schedule_active_log_file_refresh()
            self._schedule_data_refresh()
            return
        if self.active_panel == "overview" and not self.help_open:
            # The worker-owned Overview snapshot checks the audit generation
            # and grouped totals. Never touch the UI thread's sqlite handle in
            # this timer turn: an external writer or transient lock must not
            # delay the next keyboard/mouse event.
            self._schedule_active_panel_refresh("periodic-audit")
            return
        if self.active_panel in {"alerts", "audit", "logs"} and not self.help_open:
            self._schedule_signal_data_refresh()
            return
        self._periodic_refresh_running = True
        try:
            self._refresh_models_from_disk()
            try:
                self._render_chrome()
            except NoMatches:
                return
        finally:
            self._periodic_refresh_running = False

    def _schedule_signal_data_refresh(self) -> None:
        """Coalesce file/SQLite refreshes for Alerts, Audit, and Logs."""

        # Model-level callers and unit tests can apply a config snapshot before
        # Textual mounts the app. Do not manufacture an unowned Worker/coroutine
        # in that state; the mount/periodic refresh will load the current source.
        if not self.is_running or getattr(self, "_app_shutting_down", False):
            return
        if self._signal_refresh_running:
            self._signal_refresh_pending = True
            return
        self._signal_refresh_running = True
        detached = self._detached_render_context(self.active_panel)
        source = self._worker_audit_store_source()
        try:
            worker = self.run_worker(
                self._run_signal_data_refresh(detached, source),
                name="signal-data-refresh",
                group="signal-data-refresh",
                exclusive=False,
                thread=False,
                exit_on_error=False,
            )
        except Exception:  # noqa: BLE001 - teardown may race the timer.
            self._signal_refresh_running = False
            return
        self._panel_render_workers["__signals__"] = worker

    def _refresh_error_is_teardown(self, exc: BaseException) -> bool:
        """True when a background refresh failed because the screen is going away.

        The app sets ``_app_shutting_down`` in ``on_unmount``, after its
        widgets are already gone, so a refresh that finishes in between hits
        ``NoMatches`` ("No nodes match '#hint'"). That is not a transient data
        error and must not replace the status line (the sandbox panel test
        saw it overwrite a command result).
        """

        return getattr(self, "_app_shutting_down", False) or isinstance(exc, NoMatches)

    async def _run_signal_data_refresh(
        self,
        detached: DefenseClawTUI,
        source: tuple[str, object | None],
    ) -> None:
        try:
            snapshot = await asyncio.to_thread(self._build_signal_refresh_snapshot, detached, source)
            self._apply_signal_refresh_snapshot(snapshot)
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001 - cached data remains visible.
            if not self._refresh_error_is_teardown(exc):
                self._set_status(f"Signal refresh deferred after transient error: {exc}")
        finally:
            self._signal_refresh_running = False
            self._panel_render_workers.pop("__signals__", None)
            if self._signal_refresh_pending and not getattr(self, "_app_shutting_down", False):
                self._signal_refresh_pending = False
                self.call_later(self._schedule_signal_data_refresh)

    def _build_signal_refresh_snapshot(
        self,
        detached: DefenseClawTUI,
        source: tuple[str, object | None],
    ) -> _SignalRefreshSnapshot:
        worker_store = self._attach_worker_audit_store(detached, source)
        try:
            detached.alerts_model.refresh()
            detached.audit_model.refresh()
            detached.logs_model.refresh()
            detached._load_doctor_cache()
            detached._load_silent_bypass_count()
            return _SignalRefreshSnapshot(
                source_token=self._worker_store_source_token(source),
                alert_events=tuple(detached.alerts_model.audit_events),
                scan_blocks=tuple(detached.alerts_model.scan_blocks),
                egress_events=tuple(detached.alerts_model.egress_events),
                audit_events=tuple(detached.audit_model.items),
                audit_error=detached.audit_model.error_message,
                log_lines=tuple(
                    (source_name, tuple(rows))
                    for source_name, rows in detached.logs_model.lines.items()
                ),
                log_errors=tuple(detached.logs_model.error_messages.items()),
                verdict_rows=tuple(detached.logs_model.verdict_rows),
                otel_rows=tuple(detached.logs_model.otel_rows),
                log_refresh_signatures=tuple(detached.logs_model._refresh_signatures.items()),
                doctor=detached.overview_model.doctor,
                silent_bypass=detached.overview_model.silent_bypass,
            )
        finally:
            if worker_store is not None:
                _LIVE_WORKER_STORES.discard(worker_store)
                try:
                    worker_store.close()
                except Exception:  # noqa: BLE001 - reader teardown is best-effort.
                    pass

    def _apply_signal_refresh_snapshot(self, snapshot: _SignalRefreshSnapshot) -> None:
        """Install refreshed model data on the UI thread, preserving controls."""

        if getattr(self, "_app_shutting_down", False):
            return
        if snapshot.source_token != self._worker_store_source_token(self._worker_audit_store_source()):
            return
        alerts = self.alerts_model
        alert_sources_changed = (
            tuple(alerts.audit_events) != snapshot.alert_events
            or tuple(alerts.scan_blocks) != snapshot.scan_blocks
            or tuple(alerts.egress_events) != snapshot.egress_events
        )
        if alert_sources_changed:
            alerts.audit_events = list(snapshot.alert_events)
            alerts.scan_blocks = list(snapshot.scan_blocks)
            alerts.egress_events = list(snapshot.egress_events)
            alerts._invalidate_row_caches()
            alerts.apply_filter()

        audit = self.audit_model
        if tuple(audit.items) != snapshot.audit_events or audit.error_message != snapshot.audit_error:
            audit.items = list(snapshot.audit_events)
            audit.error_message = snapshot.audit_error
            audit.apply_filter()

        logs = self.logs_model
        next_lines = {source: list(rows) for source, rows in snapshot.log_lines}
        next_errors = dict(snapshot.log_errors)
        if (
            logs.lines != next_lines
            or logs.error_messages != next_errors
            or tuple(logs.verdict_rows) != snapshot.verdict_rows
            or tuple(logs.otel_rows) != snapshot.otel_rows
        ):
            logs.lines = next_lines  # type: ignore[assignment]
            logs.error_messages = next_errors  # type: ignore[assignment]
            logs.verdict_rows = list(snapshot.verdict_rows)
            logs.otel_rows = list(snapshot.otel_rows)
            logs._refresh_signatures = dict(snapshot.log_refresh_signatures)
            logs._filtered_lines_cache.clear()
            logs._clamp_cursor()

        self.overview_model.set_doctor_cache(snapshot.doctor)
        self.overview_model.set_silent_bypass_count(snapshot.silent_bypass)
        self._update_tab_labels()
        if self.active_panel in {"alerts", "audit", "logs", "overview"} and not self.help_open:
            self._schedule_active_panel_refresh("signal-data")

    def _schedule_overview_disk_refresh(self) -> None:
        """Refresh Overview's disk-backed counts without blocking input."""

        if getattr(self, "_app_shutting_down", False):
            return
        if self._read_repository is not None:
            # The repository snapshot already carries alerts, counts and
            # egress. Reading them again here ran the full alert query on a
            # second thread after every 3 s health poll (GAP-1816).
            self._load_doctor_cache()
            return
        if not self.is_running:
            self._refresh_overview_disk_models()
            return
        if self._overview_disk_refresh_running:
            self._overview_disk_refresh_pending = True
            return
        self._overview_disk_refresh_running = True
        detached = self._detached_render_context("overview")
        source = self._worker_audit_store_source()
        try:
            worker = self.run_worker(
                self._run_overview_disk_refresh(detached, source),
                name="overview-disk-refresh",
                group="overview-disk-refresh",
                exclusive=False,
                thread=False,
                exit_on_error=False,
            )
        except Exception:  # noqa: BLE001 - teardown may race the timer.
            self._overview_disk_refresh_running = False
            return
        self._panel_render_workers["__overview_disk__"] = worker

    async def _run_overview_disk_refresh(
        self,
        detached: DefenseClawTUI,
        source: tuple[str, object | None],
    ) -> None:
        try:
            snapshot = await asyncio.to_thread(self._build_overview_disk_refresh_snapshot, detached, source)
            self._apply_overview_disk_refresh_snapshot(snapshot)
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001 - cached Overview data remains visible.
            if not self._refresh_error_is_teardown(exc):
                self._set_status(f"Overview refresh deferred after transient error: {exc}")
        finally:
            self._overview_disk_refresh_running = False
            self._panel_render_workers.pop("__overview_disk__", None)
            if self._overview_disk_refresh_pending and not getattr(self, "_app_shutting_down", False):
                self._overview_disk_refresh_pending = False
                self.call_later(self._schedule_overview_disk_refresh)

    def _build_overview_disk_refresh_snapshot(
        self,
        detached: DefenseClawTUI,
        source: tuple[str, object | None],
    ) -> _OverviewDiskRefreshSnapshot:
        worker_store = self._attach_worker_audit_store(detached, source)
        try:
            detached._refresh_overview_disk_models()
            return _OverviewDiskRefreshSnapshot(
                source_token=self._worker_store_source_token(source),
                alert_events=tuple(detached.alerts_model.audit_events),
                scan_blocks=tuple(detached.alerts_model.scan_blocks),
                egress_events=tuple(detached.alerts_model.egress_events),
                enforcement=detached.overview_model.enforcement,
                doctor=detached.overview_model.doctor,
                silent_bypass=detached.overview_model.silent_bypass,
            )
        finally:
            if worker_store is not None:
                _LIVE_WORKER_STORES.discard(worker_store)
                try:
                    worker_store.close()
                except Exception:  # noqa: BLE001 - reader teardown is best-effort.
                    pass

    def _apply_overview_disk_refresh_snapshot(self, snapshot: _OverviewDiskRefreshSnapshot) -> None:
        """Install refreshed Overview disk data on Textual's UI thread."""

        if getattr(self, "_app_shutting_down", False):
            return
        if snapshot.source_token != self._worker_store_source_token(self._worker_audit_store_source()):
            return
        alerts = self.alerts_model
        if (
            tuple(alerts.audit_events) != snapshot.alert_events
            or tuple(alerts.scan_blocks) != snapshot.scan_blocks
            or tuple(alerts.egress_events) != snapshot.egress_events
        ):
            alerts.audit_events = list(snapshot.alert_events)
            alerts.scan_blocks = list(snapshot.scan_blocks)
            alerts.egress_events = list(snapshot.egress_events)
            alerts._invalidate_row_caches()
            alerts.apply_filter()

        self.overview_model.set_enforcement_counts(snapshot.enforcement)
        self.overview_model.set_doctor_cache(snapshot.doctor)
        self.overview_model.set_silent_bypass_count(snapshot.silent_bypass)
        self._sync_setup_readiness()
        self._update_tab_labels()
        if self.active_panel == "overview" and not self.help_open:
            self._schedule_overview_sampled_refresh(allow_scrolled=True)

    def _poll_overview_audit_stats(self) -> None:
        """Invalidate/repaint Overview when persisted hook totals change."""

        store = getattr(self.audit_model, "store", None) if self.audit_model is not None else None
        version_loader = getattr(store, "audit_data_version", None)
        if callable(version_loader):
            try:
                version = version_loader()
            except Exception:  # noqa: BLE001 - fall back to the grouped query.
                version = None
            if version is not None and version == self._overview_audit_version_cache:
                return
            self._overview_audit_version_cache = version
        previous = self._connector_hook_event_stats_cache
        self._connector_hook_event_stats_cache = None
        self._connector_hook_event_stats_loaded_at = 0.0
        current = self._connector_hook_event_stats()
        if previous is None or current != previous:
            self._schedule_overview_sampled_refresh(allow_scrolled=True)

    def _refresh_models_from_disk(self) -> None:
        if self._read_repository is not None:
            self.registries_model.refresh()
            self._schedule_active_log_file_refresh()
            self.alerts_model.refresh_gateway_scans()
            self._load_doctor_cache()
            self._schedule_data_refresh(force=True)
            return
        self._refresh_overview_disk_models()
        self.registries_model.refresh()
        self.logs_model.refresh()
        self.audit_model.refresh()
        self.tools_model.refresh()
        self._load_activity_mutations()

    def _refresh_overview_disk_models(self) -> None:
        """Refresh disk-backed models needed while Overview owns the timer."""
        self._refresh_alerts()
        self._load_doctor_cache()
        self._load_silent_bypass_count()

    def _refresh_alerts(self) -> None:
        """Single entry point for refreshing alerts from disk + audit DB.

        Mirrors Go's ``alerts.Refresh(store, dataDir)`` which loads
        gateway scan-blocks (file-backed) and audit alerts (sqlite)
        in one call. Splitting these into two call sites caused at
        least one regression where ``_load_audit_alerts`` was missed
        after a setup-driven config swap; consolidating here keeps
        every refresh path identical.
        """

        self.alerts_model.refresh()
        self._load_audit_alerts()

    def _load_silent_bypass_count(self, events: Iterable[object] | None = None) -> None:
        """Surface the gateway's silent-bypass count on Overview.

        Mirrors Go's ``LoadGatewayEgress`` + ``CountRecentSilentBypass``
        called from ``app.go::refresh()``. Without this the Overview
        AI Agents / enforcement tiles can't warn an operator when an
        LLM-shaped request slipped past the guardrail's known-host
        list, which is one of the highest-value early signals the
        TUI exposes.
        """

        from defenseclaw.tui.services.event_models import count_recent_silent_bypass
        from defenseclaw.tui.services.v8_event_history import load_v8_egress_events

        if events is None:
            data_dir = self.data_dir or _data_dir_from_config(self.config)
            if data_dir is None:
                return
            events = load_v8_egress_events(getattr(self.alerts_model, "store", None))
        if not events:
            self.overview_model.set_silent_bypass_count(0)
            return
        self.overview_model.set_silent_bypass_count(
            count_recent_silent_bypass(events, window_seconds=300)
        )

    def _load_activity_mutations(self) -> None:
        """Hydrate Activity mutations from canonical v8 SQLite history."""

        data_dir = self.data_dir or _data_dir_from_config(self.config)
        if data_dir is None:
            return
        self.activity_model.set_data_dir(str(data_dir))
        try:
            self.activity_model.load_mutations()
        except Exception as exc:  # noqa: BLE001 - degrade silently.
            self._write_activity(f"[#FBBF24]mutations unavailable:[/] {exc}")

    def _schedule_health_poll(self) -> None:
        """Kick off a non-blocking authenticated ``/status`` fetch.

        The Go TUI runs ``fetchHealth`` on a ticker (see
        ``internal/tui/health.go`` + ``app.go`` ``pollHealth``) and
        feeds the result into ``OverviewPanel.SetHealth``. Without an
        equivalent loop the Python TUI's SERVICES box stays pinned at
        "unknown" for every subsystem.

        We dispatch the actual fetch to a worker thread so the 3s
        HTTP timeout never blocks Textual's event loop. Failed probes update
        the explicit availability state while retaining the last live health
        payload, so connector activity survives transient restarts.
        """

        if self.config is None or getattr(self, "_app_shutting_down", False):
            return
        api_port = _gateway_api_port(self.config)
        if api_port <= 0:
            self.overview_model.set_gateway_probe("error", "sidecar API port is not configured")
            self._sync_setup_readiness()
            return
        if self._health_poll_running:
            return
        self._health_poll_running = True
        self.run_worker(
            self._poll_health_once(),
            exclusive=False,
            thread=False,
        )

    def _schedule_observability_status_load(self) -> None:
        """Load the canonical masked v8 plan off the Textual event loop."""

        if self.config is None or getattr(self, "_app_shutting_down", False):
            return
        if self._observability_status_load_running:
            self._observability_status_reload_pending = True
            return
        self._observability_status_load_running = True
        self.run_worker(
            self._load_observability_status_once(),
            exclusive=False,
            thread=False,
        )

    def _schedule_ai_usage_poll(self) -> None:
        """Kick off a non-blocking ``/api/v1/ai-usage`` fetch."""

        if self.config is None or getattr(self, "_app_shutting_down", False):
            return
        api_port = _gateway_api_port(self.config)
        if api_port <= 0:
            return
        if self._ai_usage_poll_running:
            return
        self._ai_usage_poll_running = True
        self.run_worker(
            self._poll_ai_usage_once(force_render=False),
            exclusive=False,
            thread=False,
        )

    async def _poll_health_once(self) -> None:
        try:
            await self._poll_health()
        finally:
            self._health_poll_running = False

    async def _load_observability_status_once(self) -> None:
        try:
            status, error = await asyncio.to_thread(
                _fetch_v8_operator_status,
                self.config,
                self.data_dir,
            )
            delivery_summary = await asyncio.to_thread(
                _fetch_native_delivery_summary,
                self.config,
                self.data_dir,
                status,
            )
            if not self._observability_status_reload_pending:
                self.overview_model.set_observability_status(status, error=error)
                self.overview_model.set_native_delivery_summary(delivery_summary)
                self.setup_model.set_observability_status(status, error=error)
                if self.active_panel in {"overview", "setup"} and not self.help_open:
                    if self.active_panel == "overview":
                        self._schedule_overview_sampled_refresh()
                    else:
                        self._render_chrome()
        finally:
            self._observability_status_load_running = False
            if self._observability_status_reload_pending and not getattr(
                self,
                "_app_shutting_down",
                False,
            ):
                self._observability_status_reload_pending = False
                self._schedule_observability_status_load()

    async def _poll_ai_usage_once(self, *, force_render: bool) -> None:
        try:
            await self._poll_ai_usage(force_render=force_render)
        finally:
            self._ai_usage_poll_running = False

    async def _refresh_guardrail_profile(self) -> None:
        """Ask, at most once a minute, which guardrail profile decides for you."""

        now = monotonic()
        connector = self._connector_filter()
        if now - self._guardrail_profile_at < 60 and connector == self._guardrail_profile_scope:
            return
        self._guardrail_profile_at = now
        self._guardrail_profile_scope = connector
        from defenseclaw.gateway import current_user_guardrail_profile

        try:
            result = await asyncio.to_thread(current_user_guardrail_profile, self.config, connector=connector)
        except Exception:  # noqa: BLE001 - the profile line is informational.
            result = None
        self.overview_model.set_guardrail_profile(result, connector)

    async def _poll_health(self) -> None:
        result = await asyncio.to_thread(_fetch_gateway_health, self.config)
        # Compatibility for tests/extensions that replace the fetcher with
        # the pre-WIN-AUD-047 return type.
        if isinstance(result, HealthSnapshot):
            result = GatewayHealthResult(
                state=_gateway_state_from_snapshot(result),
                snapshot=result,
            )
        elif result is None:
            result = GatewayHealthResult("offline", "sidecar API is unreachable")
        self.overview_model.set_gateway_probe(result.state, result.detail)
        snapshot = result.snapshot
        # A transient failed probe changes availability immediately but does
        # not erase the last connector/activity payload.  The next successful
        # poll replaces it and clears the failure without any latch.
        if snapshot is not None:
            self.overview_model.set_health(snapshot)
            self._propagate_connector(snapshot)
            await self._refresh_guardrail_profile()
        # The Cowork row reads the plugin state and the gateway's Cowork
        # activity file, so it loads here, off the render path (GAP-0046).
        self.overview_model.set_cowork_status(
            await asyncio.to_thread(_fetch_cowork_status, self.config, self.overview_model.health, result.state)
        )
        # Mirror Go: clear the queued-restart banner once the gateway
        # has actually restarted (its StartedAt moved). Without this
        # the banner sticks around forever even though the restart
        # already finished, since we never call mark_restart_started.
        if snapshot is not None:
            self._mark_restart_if_gateway_restarted(snapshot)
        # Rebuild Setup readiness now that we have a fresh health
        # snapshot (the gateway/api/guardrail rows depend on it).
        self._sync_setup_readiness()
        # Passive health polls update the model but do not force a full
        # Overview repaint. The dashboard render is expensive enough that a
        # 3s timer can block the first wheel/key event after idle. Schedule one
        # sampled generation and let the sampler defer while the wheel is
        # active. It may repaint a scrolled dashboard after interaction stops,
        # preserving live counts without performing a synchronous signature
        # pass here on the event loop.
        if self.active_panel == "overview" and not self.help_open:
            self._schedule_overview_disk_refresh()
            self._render_overview_scope_indicator()
            self._schedule_overview_sampled_refresh(
                allow_scrolled=True,
            )

    async def _poll_ai_usage(self, *, force_render: bool) -> bool:
        snapshot = await asyncio.to_thread(_fetch_ai_usage, self.config)
        if snapshot is None:
            if self.ai_discovery_model.snapshot is None:
                self.ai_discovery_model.message = "ai discovery offline or unauthorized"
            if not force_render and self.active_panel == "overview":
                self._schedule_overview_sampled_refresh()
            if force_render or self.active_panel == "ai":
                self._render_chrome()
            return False
        self.overview_model.set_ai_usage(snapshot)
        self.ai_discovery_model.set_snapshot(snapshot)
        self.ai_discovery_model.message = ""
        if not force_render and self.active_panel == "overview":
            self._schedule_overview_sampled_refresh()
        if force_render or self.active_panel == "ai":
            self._render_chrome()
        return True

    def _sync_setup_readiness(self) -> None:
        """Rebuild the Setup readiness rows from current inputs.

        Mirrors Go's ``syncSetupDerivedState``. Called from every
        upstream change (mount, health poll, doctor load, credential
        load, setup wizard completion) so the rows always reflect the
        latest cfg/health/doctor/credentials in one place.
        """

        try:
            self.setup_model.rebuild_readiness_checks(
                health=self.overview_model.health,
                doctor=self.overview_model.doctor,
                credentials=tuple(
                    getattr(self.setup_model.credential_snapshot, "rows", ()) or ()
                ),
                gateway_status=self.overview_model.gateway_availability(),
            )
        except AttributeError:
            # Older SetupPanelModel — silently skip; the readiness
            # rows will stay at their __init__ baseline.
            pass

    def _propagate_connector(self, snapshot: HealthSnapshot | None) -> None:
        """Push the live connector name + registry attribution to every catalog model.

        Mirrors Go's ``propagateConnector`` + ``propagateRegistryAttribution``
        (``internal/tui/app.go::313-329, 412-455``). Without it the
        Skills/MCPs/Plugins/Inventory panels keep showing the
        connector name captured at TUI start — stale once the operator
        switches connectors via Setup.
        """

        cfg = self.overview_model.cfg
        mode = (cfg.claw_mode if cfg else "") or ""
        # 8.13: in a multi-connector install the operator can filter every
        # view to a specific connector (via the chip / ``m``); that selection
        # must survive health polls, so it takes precedence over the
        # live/primary connector for the catalog list scoping.
        # ``_connector_filter`` returns "" for single-connector installs and
        # the All state, preserving the original behaviour.
        selected = self._connector_filter()
        configured = self.overview_model.active_connector_name()
        connector_name = selected or configured or _resolve_active_connector(snapshot, mode)
        focus_enabled = bool(selected)
        for model in (
            self.skills_model,
            self.mcps_model,
            self.plugins_model,
            self.tools_model,
            self.inventory_model,
        ):
            setter = getattr(model, "set_connector", None)
            if callable(setter):
                setter(connector_name)
            elif hasattr(model, "connector"):
                model.connector = connector_name
            if hasattr(model, "connector_focus_enabled"):
                model.connector_focus_enabled = focus_enabled

        skill_attr = _registry_attribution_from_config(self.config, "skill")
        mcp_attr = _registry_attribution_from_config(self.config, "mcp")
        if hasattr(self.skills_model, "set_registry_attribution"):
            self.skills_model.set_registry_attribution(skill_attr)
        if hasattr(self.mcps_model, "set_registry_attribution"):
            self.mcps_model.set_registry_attribution(mcp_attr)

    def _mark_restart_if_gateway_restarted(self, snapshot: HealthSnapshot | None) -> None:
        """If the gateway's ``started_at`` advanced, clear the queued restart.

        Mirrors Go's check in ``internal/tui/app.go::615-618`` where a
        ``healthUpdateMsg`` whose ``StartedAt`` differs from the last
        seen value resets the restart queue and posts a toast. Without
        this the "Restart queued" banner persists across the actual
        restart, confusing operators into clicking restart twice.
        """

        if snapshot is None or not snapshot.started_at:
            return
        last_seen = getattr(self, "_last_gateway_started_at", "")
        if last_seen and snapshot.started_at != last_seen:
            try:
                # SetupPanelModel.mark_restart_started requires the new
                # ``started_at`` so it can compare against the timestamp
                # captured when the restart was queued. Calling it with
                # no args raised ``TypeError`` and crashed the
                # ``_poll_health`` worker on every poll, so the moment
                # the operator changed any setting that triggers a
                # restart (e.g. toggling redaction off via setup) the
                # whole TUI tore down.
                if self.setup_model.mark_restart_started(snapshot.started_at) and self.status_text.startswith(
                    "Config changes saved"
                ):
                    # The status line still asked for the restart that just
                    # happened (GAP-0342).
                    self._set_status("Gateway restarted; it applies the saved config changes.")
            except (AttributeError, TypeError):
                # Older SetupPanelModel without this method (or with a
                # different signature) — fall back to clearing the
                # local queue directly so the banner doesn't get stuck.
                if hasattr(self.setup_model, "clear_restart_queue"):
                    self.setup_model.clear_restart_queue()
        self._last_gateway_started_at = snapshot.started_at

    def _doctor_cache_mtime(self) -> float:
        """Return the doctor_cache.json mtime, 0 when missing/unreadable.

        ``_run_command`` snapshots this before/after every execution to
        detect ``doctor`` runs that successfully refreshed the cache
        and surface the ``doctor cache refreshed`` meta footer in the
        Activity panel. Mtime is preferred over content hashing because
        it survives both no-op runs (mtime unchanged) and runs that
        rewrite the same JSON content (mtime advances). Returning 0 on
        any error keeps the caller's diff logic simple — pre == post,
        so we don't claim a refresh that didn't happen.
        """

        data_dir = self.data_dir or _data_dir_from_config(self.config)
        if data_dir is None:
            return 0.0
        try:
            return (data_dir / "doctor_cache.json").stat().st_mtime
        except OSError:
            return 0.0

    def _load_doctor_cache(self) -> None:
        """Hydrate the Overview DOCTOR box from the on-disk cache.

        ``defenseclaw doctor`` writes ``<data_dir>/doctor_cache.json`` after
        every run. The Textual TUI reads it on startup so the dashboard shows
        real health and repair summaries instead of "not yet run — press d to
        run doctor". Schema-v2 repair state is deliberately not folded into
        the legacy health counters.
        """

        data_dir = self.data_dir or _data_dir_from_config(self.config)
        if data_dir is None:
            return
        path = data_dir / "doctor_cache.json"
        if not path.exists():
            previous = self.overview_model.doctor
            if previous is None or previous.is_empty():
                return
            cache = _invalid_doctor_cache(
                "Doctor cache no longer exists; run defenseclaw doctor to refresh it."
            )
            self.overview_model.set_doctor_cache(cache)
            self._sync_setup_readiness()
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except OSError:
            cache = _invalid_doctor_cache(
                "Doctor cache could not be read; run defenseclaw doctor to refresh it."
            )
        except UnicodeDecodeError:
            cache = _invalid_doctor_cache(
                "Doctor cache is not valid UTF-8 JSON; run defenseclaw doctor to refresh it."
            )
        except json.JSONDecodeError:
            cache = _invalid_doctor_cache(
                "Doctor cache contains malformed JSON; run defenseclaw doctor to refresh it."
            )
        else:
            cache = _doctor_cache_from_payload(raw)
            if cache is None:
                cache = _invalid_doctor_cache(
                    "Doctor cache must contain a JSON object; run defenseclaw doctor to refresh it."
                )
        self.overview_model.set_doctor_cache(cache)
        # Doctor results feed several readiness rows (credential
        # presence, registry sync, sandbox check) so rebuild now.
        self._sync_setup_readiness()

    def _judge_response_history(self) -> tuple[tuple[object, ...], str]:
        rows, error = read_judge_response_history(
            self.config,
            data_dir=self.data_dir,
            limit=20,
        )
        return tuple(rows), error

    def _load_audit_alerts(self) -> None:
        """Mirror loaded alert counts into Overview without heavy DB scans."""

        active_alerts = self.alerts_model.alert_count()
        current = self.overview_model.enforcement
        store = getattr(self.alerts_model, "store", None) or getattr(self.audit_model, "store", None)
        if store is not None and hasattr(store, "get_enforcement_counts"):
            try:
                current = store.get_enforcement_counts(cfg=self.config)  # type: ignore[attr-defined]
            except Exception as count_exc:  # noqa: BLE001 - degraded counts must not break alerts.
                self._write_activity(
                    f"[#FBBF24]enforcement counts unavailable:[/] {count_exc}"
                )
        self.overview_model.set_enforcement_counts(
            EnforcementCounts(
                blocked_skills=current.blocked_skills,
                allowed_skills=current.allowed_skills,
                blocked_mcps=current.blocked_mcps,
                allowed_mcps=current.allowed_mcps,
                total_scans=current.total_scans,
                active_alerts=active_alerts,
            )
        )


def _resolve_active_connector(snapshot: HealthSnapshot | None, mode: str) -> str:
    """Mirror Go's ``ActiveConnectorName``: live health wins, fall back to mode.

    Kept as a thin module-level helper so the catalog auto-load path
    and the health-poll callback both call the same resolver — the Go
    side has a single ``ActiveConnectorName`` function for exactly the
    same reason.
    """

    if snapshot is not None and snapshot.connector is not None:
        name = snapshot.connector.name.strip()
        if name:
            return name
    if mode and mode.strip():
        return mode.strip()
    return ""


def _registry_attribution_from_config(config: object | None, kind: str) -> dict[str, str] | None:
    """Build a ``name -> source-id`` map for registry-promoted assets.

    Mirrors Go's ``registryAttributionFromRules`` (``internal/tui/app.go:439``).
    Only rules whose ``reason`` looks like ``registry:<id>`` count —
    operator-authored entries are skipped so the badge surfaces *only*
    assets promoted by a registry sync. Returns ``None`` (not an empty
    dict) when there's nothing to attribute so callers can pass the
    result straight to ``set_registry_attribution``.
    """

    asset_policy = getattr(config, "asset_policy", None)
    if asset_policy is None:
        return None
    bucket = getattr(asset_policy, kind, None)
    if bucket is None:
        return None
    rules = getattr(bucket, "registry", None) or ()
    out: dict[str, str] = {}
    for rule in rules:
        reason = (getattr(rule, "reason", "") or "").strip()
        name = (getattr(rule, "name", "") or "").strip()
        if not reason or not name or not reason.startswith("registry:"):
            continue
        source_id = reason[len("registry:") :].strip()
        if source_id:
            out[name] = source_id
    return out or None


def _gateway_api_port(config: object | None) -> int:
    """Return the sidecar API port from config, with the Go default.

    The Go TUI falls back to 9090 in ``pollHealth`` if the config is
    missing, but the Python CLI's ``setup gateway`` defaults to 18970.
    We honor whatever the operator has actually configured; if there
    is no config (very early startup), 0 disables the poll until one
    arrives.
    """

    gw = getattr(config, "gateway", None)
    if gw is None:
        return 0
    try:
        port = int(getattr(gw, "api_port", 0) or 0)
    except (TypeError, ValueError):
        return 0
    return port if port > 0 else 0


def _gateway_state_from_snapshot(snapshot: HealthSnapshot) -> str:
    """Classify sidecar readiness using the Go daemon's required states."""

    api_state = snapshot.api.state.strip().lower()
    gateway_state = snapshot.gateway.state.strip().lower()
    api_running = api_state in {"", "running", "ready", "healthy", "ok"}
    gateway_running = gateway_state in {"", "running", "ready", "healthy", "ok", "disabled"}
    if api_running and gateway_running:
        return "running"
    if api_state in {"stopped", "offline", "down"}:
        return "offline"
    if api_state in {"error", "failed"}:
        return "error"
    if gateway_state in {"stopped", "offline", "down"}:
        return "offline"
    if api_state in {"starting", "reconnecting"} or gateway_state in {"starting", "reconnecting", "error", "failed"}:
        return "starting"
    return "starting"


def _gateway_snapshot_detail(snapshot: HealthSnapshot, state: str) -> str:
    """Return a concise, non-secret diagnostic for a classified snapshot."""

    if state == "running" and snapshot.gateway.state.strip().lower() == "disabled":
        summary = snapshot.gateway.details.get("summary", "")
        return summary.strip() if isinstance(summary, str) else ""
    for name, subsystem in (("API", snapshot.api), ("gateway", snapshot.gateway)):
        raw_state = subsystem.state.strip().lower()
        if state == "starting" and raw_state in {"starting", "reconnecting", "error", "failed"}:
            return subsystem.last_error.strip() or f"{name} {raw_state}"
        if state in {"offline", "error"} and raw_state in {
            "stopped",
            "offline",
            "down",
            "error",
            "failed",
        }:
            return subsystem.last_error.strip() or f"{name} {raw_state}"
    return ""




_GATEWAY_STARTUP_GRACE_SECONDS = 90


def _gateway_listener_pending(trust: object, *, now: float | None = None) -> bool:
    """True when the managed gateway started recently and has no API listener yet."""

    if getattr(trust, "code", "") != "missing_listener":
        return False
    record = getattr(trust, "record", None)
    try:
        started = int(getattr(record, "start_time", "") or 0)
    except (TypeError, ValueError):
        return False
    if started <= 0:
        return False
    age = (time.time() if now is None else now) - started
    return 0 <= age <= _GATEWAY_STARTUP_GRACE_SECONDS


def _refreshed_gateway_token(config: object, token: str) -> str:
    """The gateway token after rereading ``<data_dir>/.env``; "" when it did not change."""

    data_dir = str(getattr(config, "data_dir", "") or "")
    resolve_token = getattr(getattr(config, "gateway", None), "resolved_token", None)
    if not data_dir or not callable(resolve_token):
        return ""
    try:
        config_module._load_dotenv_into_os(data_dir)  # noqa: SLF001 - the loader's refresh rule
        fresh = str(resolve_token() or "")
    except Exception:  # noqa: BLE001 - an unreadable .env keeps the original 401.
        return ""
    return fresh if fresh != token else ""


def _fetch_gateway_health(config: object | None) -> GatewayHealthResult:
    """Probe the configured authenticated sidecar status without using proxy state.

    ``gateway.api_bind`` / ``api_port`` identify the REST listener;
    ``gateway.host`` / ``port`` identify the optional fleet uplink and must not
    influence TUI liveness.  Authentication, configuration, startup, and
    transport failures remain distinct so the footer can give useful guidance.
    """

    if config is None:
        return GatewayHealthResult("error", "sidecar API configuration is unavailable")
    gateway_cfg = getattr(config, "gateway", None)
    if gateway_cfg is None:
        return GatewayHealthResult("error", "sidecar API configuration is unavailable")
    try:
        port = int(getattr(gateway_cfg, "api_port", 0) or 0)
    except (TypeError, ValueError):
        return GatewayHealthResult("error", "sidecar API port is invalid")
    if port <= 0:
        return GatewayHealthResult("error", "sidecar API port is not configured")

    try:
        from defenseclaw.gateway import OrchestratorClient, applied_config_generation, gateway_api_client_host

        host = gateway_api_client_host(config)
        resolve_token = getattr(gateway_cfg, "resolved_token", None)
        token = resolve_token() if callable(resolve_token) else str(getattr(gateway_cfg, "token", "") or "")
        client = OrchestratorClient(host=host, port=port, token=token, timeout=3)
    except Exception:  # noqa: BLE001 - configuration/import errors must not kill the TUI.
        return GatewayHealthResult("error", "sidecar API client configuration is invalid")

    try:
        from defenseclaw.commands.cmd_doctor import (
            _authenticated_runtime_matches,
            _trusted_gateway_listener,
        )

        trust = _trusted_gateway_listener(config)
    except Exception:  # noqa: BLE001 - trust discovery failures remain probe errors.
        return GatewayHealthResult("error", "gateway listener identity is unavailable")
    if not trust.trusted:
        if getattr(trust, "code", "") == "missing":
            # No PID file: the gateway was never started or was stopped.
            # Report it as offline so the Overview gives the start command
            # instead of an identity error (GAP-1110).
            return GatewayHealthResult("offline", "the gateway is not running")
        if _gateway_listener_pending(trust):
            # Our gateway process is up but has not bound its API port yet:
            # right after a restart that is startup, not an identity
            # problem (GAP-2513).
            return GatewayHealthResult("starting", "starting")
        return GatewayHealthResult("error", f"gateway listener identity is unverified: {trust.detail}")

    try:
        try:
            document = client.status()
        except requests.HTTPError as exc:
            # The gateway rotated its token (a restart or an OpenClaw token
            # refresh rewrites ~/.defenseclaw/.env), but this process still
            # holds the copy it read at launch: reread .env and retry once
            # instead of a lasting 401 until the TUI restarts (GAP-2547).
            rejected = exc.response is not None and exc.response.status_code in {401, 403}
            fresh = _refreshed_gateway_token(config, token) if rejected else ""
            if not fresh:
                raise
            document = OrchestratorClient(host=host, port=port, token=fresh, timeout=3).status()
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else 0
        if status in {401, 403}:
            return GatewayHealthResult(
                "error",
                f"authentication error: sidecar rejected the configured token (HTTP {status})",
            )
        label = f"HTTP {status}" if status else "HTTP error"
        return GatewayHealthResult("error", f"sidecar status request failed ({label})")
    except (requests.ConnectionError, requests.Timeout, OSError):
        return GatewayHealthResult("offline", "sidecar API is unreachable")
    except (requests.RequestException, ValueError):
        return GatewayHealthResult("error", "sidecar status response is invalid")
    except Exception:  # noqa: BLE001 - unexpected probe failures are errors, not outages.
        return GatewayHealthResult("error", "sidecar status probe failed")

    if not isinstance(document, dict):
        return GatewayHealthResult("error", "authenticated sidecar status is invalid")
    payload = document.get("health")
    if not isinstance(payload, dict):
        return GatewayHealthResult("error", "authenticated sidecar status is invalid")
    try:
        runtime_ok, runtime_detail = _authenticated_runtime_matches(
            config,
            trust.pid,
            json.dumps(document),
        )
    except (TypeError, ValueError):
        runtime_ok, runtime_detail = False, "authenticated runtime metadata is malformed"
    if not runtime_ok:
        return GatewayHealthResult("error", runtime_detail)

    snapshot = _health_snapshot_from_mapping(payload)
    if snapshot is None:
        return GatewayHealthResult("error", "authenticated sidecar health is invalid")
    policy = document.get("policy")
    if isinstance(policy, dict) and policy.get("effective_digest"):
        snapshot = replace(
            snapshot,
            policy_generation=applied_config_generation(policy),
            policy_digest=_coerce_str(policy.get("effective_digest")),
        )
    state = _gateway_state_from_snapshot(snapshot)
    detail = _gateway_snapshot_detail(snapshot, state)
    return GatewayHealthResult(state, detail, snapshot)


def _fetch_v8_operator_status(
    config: object | None,
    data_dir: str | Path | None,
) -> tuple[Any | None, str]:
    """Return canonical masked v8 policy, preserving legacy TUI behavior.

    The Go helper may take several seconds on a cold install, so callers run
    this function in a worker thread. Exact non-v8 sources return ``(None,
    "")`` and continue through the established runtime-health rendering path.
    """

    if config is None:
        return None, ""
    try:
        from defenseclaw.config import config_path_for_data_dir
        from defenseclaw.observability.v8_status import (
            inspect_v8_operator_status,
            source_is_v8,
        )

        path = config_path_for_data_dir(data_dir)
        if not source_is_v8(path):
            return None, ""
        return inspect_v8_operator_status(path), ""
    except Exception as exc:  # noqa: BLE001 - Overview degrades to a bounded diagnostic.
        # Configuration errors can contain an offending endpoint or scalar.
        # Keep only the validator-owned path/keyword; arbitrary exception text
        # never crosses into the TUI.
        path = getattr(exc, "path", "")
        keyword = getattr(exc, "keyword", "")
        if isinstance(path, str) and isinstance(keyword, str) and path and keyword:
            safe_path = re.sub(r"[^A-Za-z0-9_.$\[\]-]", "?", path)[:256]
            safe_keyword = re.sub(r"[^A-Za-z0-9_.-]", "?", keyword)[:64]
            return None, f"invalid configuration at {safe_path} ({safe_keyword})"
        return None, "telemetry status could not be loaded; run defenseclaw observability validate"


def _fetch_native_delivery_summary(
    config: object | None,
    data_dir: str | Path | None,
    status: object | None = None,
):
    """Return the same bounded, redacted native-delivery truth as Doctor."""

    from defenseclaw.observability.custody_status import (
        NativeDeliverySummary,
        gateway_api_addr,
        inspect_connector_custody,
        summarize_native_delivery,
    )

    if config is None:
        return NativeDeliverySummary("no_evidence", "config_unavailable", 24)
    root = str(data_dir or getattr(config, "data_dir", "") or "")
    database = str(getattr(status, "local_path", "") or "")
    if not database:
        database = str(getattr(config, "audit_db", "") or "")
    if not database:
        database = str(Path(root) / "audit.db")
    try:
        return summarize_native_delivery(
            inspect_connector_custody(database, root, api_addr=gateway_api_addr(config))
        )
    except Exception:  # noqa: BLE001 - TUI absence is bounded evidence, never a failure.
        return NativeDeliverySummary("no_evidence", "evidence_unavailable", 24)


def _fetch_ai_usage(config: object | None) -> AIUsageSnapshot | None:
    """Blocking ``/api/v1/ai-usage`` fetcher for Overview + AI Discovery.

    This mirrors the Go TUI's ``fetchAIUsage`` path: use the configured
    gateway API port and resolved bearer token, request JSON over loopback,
    and return ``None`` on transient gateway/auth failures so the previous
    good snapshot is not cleared during restarts.
    """

    if config is None:
        return None
    gateway_cfg = getattr(config, "gateway", None)
    if gateway_cfg is None:
        return None
    try:
        port = int(getattr(gateway_cfg, "api_port", 0) or 0)
    except (TypeError, ValueError):
        return None
    if port <= 0:
        return None
    resolve_token = getattr(gateway_cfg, "resolved_token", None)
    token = resolve_token() if callable(resolve_token) else str(getattr(gateway_cfg, "token", "") or "")

    try:
        from defenseclaw.gateway import OrchestratorClient, gateway_api_client_host
    except Exception:  # noqa: BLE001
        return None

    host = gateway_api_client_host(config)
    client = OrchestratorClient(host=host, port=port, token=token, timeout=3)
    client._session.headers["Accept"] = "application/json"  # noqa: SLF001 - mirrors Go fetchAIUsage.
    try:
        payload = client.ai_usage()
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(payload, dict):
        return None
    payload = dict(payload)
    payload.setdefault("fetched_at", datetime.now(timezone.utc).isoformat())
    # GAP-2260: tell "off in config" apart from "on in config, gateway not restarted".
    ai_cfg = getattr(config, "ai_discovery", None)
    if ai_cfg is not None:
        payload.setdefault("configured_enabled", bool(getattr(ai_cfg, "enabled", False)))
    try:
        return AIUsageSnapshot.from_mapping(payload)
    except Exception:  # noqa: BLE001
        return None


def _fetch_ai_runtime(config: object | None) -> dict | None:
    """Blocking ``/api/v1/ai-usage/runtime`` fetcher for the Runtime panel.

    Returns None on a transient gateway or auth failure so the previous good
    snapshot is not cleared during a restart. Clearing it would replace a
    stale-but-true coverage report with an empty one, which reads as a clean
    host rather than as a lost connection.
    """
    if config is None:
        return None
    gateway_cfg = getattr(config, "gateway", None)
    if gateway_cfg is None:
        return None
    try:
        port = int(getattr(gateway_cfg, "api_port", 0) or 0)
    except (TypeError, ValueError):
        return None
    if port <= 0:
        return None
    resolve_token = getattr(gateway_cfg, "resolved_token", None)
    token = resolve_token() if callable(resolve_token) else str(getattr(gateway_cfg, "token", "") or "")
    try:
        from defenseclaw.gateway import OrchestratorClient, gateway_api_client_host
    except Exception:  # noqa: BLE001
        return None
    host = gateway_api_client_host(config)
    client = OrchestratorClient(host=host, port=port, token=token, timeout=3)
    client._session.headers["Accept"] = "application/json"  # noqa: SLF001 - mirrors _fetch_ai_usage.
    try:
        payload = client.ai_runtime()
    except Exception:  # noqa: BLE001
        return None
    return payload if isinstance(payload, dict) else None


def _resolve_data_dir(config: object | None, data_dir: str | Path | None) -> Path | None:
    if data_dir is not None:
        return Path(data_dir)
    return _data_dir_from_config(config)


def _data_dir_from_config(config: object | None) -> Path | None:
    value = getattr(config, "data_dir", "")
    return Path(value) if value else None


def _parse_timestamp(value: object) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _doctor_cache_count(value: object) -> int | None:
    if type(value) is not int or value < 0:
        return None
    return value


def _invalid_doctor_cache(detail: str) -> DoctorCache:
    """Return a visible, fail-closed replacement for an unreadable cache."""

    return DoctorCache(
        warned=1,
        checks=(DoctorCheck(status="warn", label="Doctor cache", detail=detail),),
        outcome="warning",
        cache_valid=False,
    )


def _doctor_cache_from_payload(raw: object) -> DoctorCache | None:
    """Parse legacy and schema-v2 cache payloads without conflating repairs."""

    if not isinstance(raw, dict):
        return None

    raw_schema = raw.get("schema_version")
    schema_version = raw_schema if type(raw_schema) is int and raw_schema > 0 else 1
    captured_at = _parse_timestamp(raw.get("captured_at"))
    raw_summary = raw.get("summary")
    health_summary = raw_summary if schema_version >= 2 and isinstance(raw_summary, dict) else {}
    cache_valid = bool(
        raw_schema is None
        and captured_at is not None
        and all(
            _doctor_cache_count(raw.get(name)) is not None
            for name in ("passed", "failed", "warned", "skipped")
        )
        and isinstance(raw.get("checks"), (list, tuple))
        and all(isinstance(item, dict) for item in raw.get("checks", ()))
    )

    def health_count(name: str) -> int:
        value = _doctor_cache_count(health_summary.get(name))
        if value is None:
            value = _doctor_cache_count(raw.get(name))
        return value or 0

    raw_checks = raw.get("checks")
    check_items = raw_checks if isinstance(raw_checks, (list, tuple)) else ()
    checks = tuple(
        DoctorCheck(
            status=str(item.get("status") or ""),
            label=str(item.get("label") or ""),
            detail=str(item.get("detail") or ""),
        )
        for item in check_items
        if isinstance(item, dict)
    )

    raw_repair_summary = raw.get("repair_summary")
    repair_counts = raw_repair_summary if isinstance(raw_repair_summary, dict) else {}

    def repair_count(name: str) -> int:
        return _doctor_cache_count(repair_counts.get(name)) or 0

    raw_repairs = raw.get("repairs")
    repair_items = raw_repairs if isinstance(raw_repairs, (list, tuple)) else ()
    repair_states = tuple(
        str(item.get("state") or "").strip().lower()
        for item in repair_items
        if isinstance(item, dict)
    )

    raw_exit_code = raw.get("exit_code")
    exit_code = raw_exit_code if type(raw_exit_code) is int else 0
    if schema_version >= 2:
        health_fields = ("passed", "failed", "warned", "skipped")
        repair_fields = (
            "planned",
            "applied",
            "failed",
            "blocked",
            "manual",
            "noop",
            "declined",
            "requires_confirmation",
        )
        cache_valid = bool(
            type(raw_schema) is int
            and schema_version == 2
            and captured_at is not None
            and isinstance(raw_summary, dict)
            and all(_doctor_cache_count(raw_summary.get(name)) is not None for name in health_fields)
            and isinstance(raw_repair_summary, dict)
            and all(_doctor_cache_count(raw_repair_summary.get(name)) is not None for name in repair_fields)
            and isinstance(raw_checks, (list, tuple))
            and all(isinstance(item, dict) for item in raw_checks)
            and isinstance(raw_repairs, (list, tuple))
            and all(isinstance(item, dict) for item in raw_repairs)
            and all(str(item.get("state") or "").strip() for item in raw_repairs)
            and str(raw.get("outcome") or "").strip().lower() in {"healthy", "warning", "failed"}
            and type(raw_exit_code) is int
            and raw_exit_code in {0, 1}
        )
    return DoctorCache(
        captured_at=captured_at,
        passed=health_count("passed"),
        failed=health_count("failed"),
        warned=health_count("warned"),
        skipped=health_count("skipped"),
        checks=checks,
        schema_version=schema_version,
        mode=str(raw.get("mode") or "").strip().lower(),
        outcome=str(raw.get("outcome") or "").strip().lower(),
        exit_code=exit_code,
        repair_summary=DoctorRepairSummary(
            planned=repair_count("planned"),
            applied=repair_count("applied"),
            failed=repair_count("failed"),
            blocked=repair_count("blocked"),
            manual=repair_count("manual"),
            noop=repair_count("noop"),
            declined=repair_count("declined"),
            requires_confirmation=repair_count("requires_confirmation"),
        ),
        repair_states=repair_states,
        cache_valid=cache_valid,
    )


def _no_connector_configured(config: object) -> bool:
    """True when ``config`` reports that it configures no connector.

    A ``claw.mode`` that only implies an OpenClaw the machine does not have
    configures none (GAP-0568), so the TUI names no agent for it.
    """
    configured = getattr(config, "has_connector_configured", None)
    if not callable(configured):
        return False
    try:
        return not configured()
    except Exception:  # noqa: BLE001 - connector name is cosmetic in the shell.
        return False


def _active_connector(config: object | None) -> str:
    if config is None or _no_connector_configured(config):
        return ""
    active = getattr(config, "active_connector", None)
    if callable(active):
        try:
            return str(active() or "").strip()
        except Exception:  # noqa: BLE001 - connector name is cosmetic in the shell.
            return ""
    guardrail = getattr(config, "guardrail", None)
    connector = str(getattr(guardrail, "connector", "") or "").strip()
    if connector:
        return connector
    claw = getattr(config, "claw", None)
    return str(getattr(claw, "mode", "") or "").strip()


def _v8_redaction_summary(status: object | None) -> str:
    """Return an aggregate label without inventing a global v8 switch."""

    if status is None:
        return "per-route (loading)"
    profiles: set[str] = set()
    for destination in getattr(status, "destinations", ()):
        profiles.update(str(value) for value in getattr(destination, "redaction_profiles", ()) if value)
    for bucket in getattr(status, "buckets", ()):
        profile = str(getattr(bucket, "redaction_profile", "") or "")
        if profile:
            profiles.add(profile)
    if not profiles or profiles == {"none"}:
        return "per-route · unredacted"
    if profiles == {"whole"}:
        return "per-route · whole-content"
    return "per-route · " + ",".join(sorted(profiles))


def _notifications_currently_enabled(config: object | None) -> bool:
    if isinstance(config, dict):
        notifications = config.get("notifications")
        if isinstance(notifications, dict):
            return bool(notifications.get("enabled"))
        return False
    notifications = getattr(config, "notifications", None)
    return bool(getattr(notifications, "enabled", False))


def _set_notifications_enabled(config: object | None, enabled: bool) -> None:
    if isinstance(config, dict):
        notifications = config.setdefault("notifications", {})
        if isinstance(notifications, dict):
            notifications["enabled"] = enabled
        return
    notifications = getattr(config, "notifications", None)
    if notifications is not None and hasattr(notifications, "enabled"):
        setattr(notifications, "enabled", enabled)


def _audit_db_from_config(config: object | None) -> str:
    """Return the configured audit database path without opening SQLite."""

    if isinstance(config, dict):
        audit_db = str(config.get("audit_db", "") or "")
    else:
        audit_db = str(getattr(config, "audit_db", "") or "")
    return audit_db


def _audit_store(config: object | None) -> object | None:
    audit_db = _audit_db_from_config(config)
    if not audit_db or not Path(audit_db).exists():
        return None
    try:
        from defenseclaw.db import Store

        return Store(audit_db)
    except Exception:  # noqa: BLE001 - panels render empty state when audit is unavailable.
        return None


def _audit_db_path(config: object | None) -> str:
    if isinstance(config, dict):
        return str(config.get("audit_db", "") or "")
    return str(getattr(config, "audit_db", "") or "")


def _overview_connector_names(cfg: OverviewConfig | None) -> tuple[str, ...]:
    """Configured connector membership for reload invalidation."""

    if cfg is None:
        return ()
    roster = tuple(name.strip().lower() for name, _mode in cfg.connector_modes if name.strip())
    if roster:
        return roster
    active = cfg.guardrail_connector.strip().lower() or cfg.claw_mode.strip().lower()
    return (active,) if active else ()


def _overview_config(config: object | None) -> OverviewConfig | None:
    if config is None:
        return None
    claw = getattr(config, "claw", None)
    guardrail = getattr(config, "guardrail", None)
    llm = getattr(config, "llm", None)
    inspect_llm = getattr(config, "inspect_llm", None)
    cisco = getattr(config, "cisco_ai_defense", None)
    hilt = getattr(guardrail, "hilt", None)
    # Multi-connector roster (WU10): only when more than one connector is
    # active. Config-derived (mirrors `defenseclaw status`) since /health
    # reports just the primary connector. Defensive — any resolver gap
    # falls back to an empty roster so the single "Agent" line still shows.
    connector_modes: tuple[tuple[str, str], ...] = ()
    connector_packs: tuple[tuple[str, str], ...] = ()
    connector_disabled: tuple[str, ...] = ()
    # A2: resolve the active set in its own guarded step. `active_connectors()`
    # normalizes every key, so a single malformed/alias key can raise — and the
    # previous single broad `except` then collapsed the whole roster to (),
    # silently dropping the connector chip, stopping `m` cycling, and hiding
    # every per-connector tile. Guard the enumeration here; if it fails we
    # degrade to a single-connector view instead of swallowing the roster
    # together with any later error. The TUI subtree has no stderr logger, so
    # rather than fail silently we stash the reason in `OverviewConfig.roster_error`
    # and the Overview surfaces it as a visible error notice (build_notices).
    roster_error = ""
    try:
        actives = config.active_connectors() if hasattr(config, "active_connectors") else []
        actives = [c for c in actives if c]
    except Exception as exc:  # noqa: BLE001 - a bad connector key must not blank the roster.
        actives = []
        roster_error = f"Connector roster unavailable: {exc}"
    display_claw_mode = "" if _no_connector_configured(config) else str(getattr(claw, "mode", "") or "")
    display_guardrail_connector = str(getattr(guardrail, "connector", "") or "")

    # A one-entry ``guardrail.connectors`` map is still connector-scoped.
    # Project its effective values into the legacy singular Overview fields;
    # otherwise an external CLI write can correctly set Claude Code to action
    # while the TUI keeps rendering the inherited global observe/defaults.
    effective_guardrail_enabled = bool(getattr(guardrail, "enabled", False))
    effective_guardrail_mode = str(getattr(guardrail, "mode", "") or "observe")
    effective_rule_pack_dir = ""
    if hasattr(guardrail, "effective_rule_pack_dir"):
        try:
            # The global pack: its config_version 9 rule_pack.
            effective_rule_pack_dir = str(guardrail.effective_rule_pack_dir() or "")
        except Exception:  # noqa: BLE001 - leave the pack unset.
            pass
    effective_hilt = hilt
    if len(actives) == 1 and guardrail is not None:
        connector = actives[0]
        if hasattr(guardrail, "effective_enabled"):
            try:
                effective_guardrail_enabled = effective_guardrail_enabled and bool(
                    guardrail.effective_enabled(connector)
                )
            except Exception:  # noqa: BLE001 - retain the global fallback.
                pass
        if hasattr(guardrail, "effective_mode"):
            try:
                effective_guardrail_mode = str(
                    guardrail.effective_mode(connector) or effective_guardrail_mode
                )
            except Exception:  # noqa: BLE001 - retain the global fallback.
                pass
        if hasattr(guardrail, "effective_rule_pack_dir"):
            try:
                effective_rule_pack_dir = str(
                    guardrail.effective_rule_pack_dir(connector) or effective_rule_pack_dir
                )
            except Exception:  # noqa: BLE001 - retain the global fallback.
                pass
        if hasattr(guardrail, "effective_hilt"):
            try:
                effective_hilt = guardrail.effective_hilt(connector)
            except Exception:  # noqa: BLE001 - retain the global fallback.
                pass
    if len(actives) > 1:
        pairs: list[tuple[str, str]] = []
        packs: list[tuple[str, str]] = []
        disabled: list[str] = []
        # Build the roster incrementally: each connector is processed in its
        # own guard so one bad connector is skipped, not fatal to the rest
        # (the partial roster survives instead of zeroing).
        for conn in actives:
            try:
                norm = conn.strip().lower()
                # A connector turned off via `guardrail disable --connector X`
                # stays in the roster (so its history is filterable) but is
                # marked DISABLED. effective_enabled honors the per-connector
                # kill switch; unset/True means enforcing.
                is_disabled = False
                if guardrail is not None and hasattr(guardrail, "effective_enabled"):
                    try:
                        is_disabled = not guardrail.effective_enabled(conn)
                    except Exception:
                        is_disabled = False
                mode = ""
                if guardrail is not None and hasattr(guardrail, "effective_mode"):
                    try:
                        mode = (guardrail.effective_mode(conn) or "").strip()
                    except Exception:
                        mode = ""
                # Effective rule-pack label = basename of the connector's
                # pack directory (falling back to the global one), so the
                # roster shows "strict"/"permissive"/"default" per connector.
                pack = ""
                if guardrail is not None and hasattr(guardrail, "effective_rule_pack_dir"):
                    try:
                        pack_dir = (guardrail.effective_rule_pack_dir(conn) or "").strip()
                    except Exception:
                        pack_dir = ""
                    pack = os.path.basename(pack_dir.rstrip("/")) if pack_dir else "default"
            except Exception:  # noqa: BLE001 - skip one bad connector, keep the rest.
                continue
            # Append together so connector_modes/packs/disabled stay aligned.
            pairs.append((conn, mode))
            packs.append((conn, pack))
            if is_disabled:
                disabled.append(norm)
        connector_modes = tuple(pairs)
        connector_packs = tuple(packs)
        connector_disabled = tuple(disabled)
    return OverviewConfig(
        data_dir=str(getattr(config, "data_dir", "") or ""),
        environment=str(getattr(config, "environment", "") or ""),
        policy_dir=str(getattr(config, "policy_dir", "") or ""),
        # A1 (display-only, Root R1): pass the real `claw.mode` through — do NOT
        # collapse an empty mode to "openclaw". OverviewPanelModel.active_connector_name()
        # then resolves the genuinely-zero-connector case to "" (no phantom
        # connector) instead of fabricating "openclaw". The Go-parity
        # The config resolver and Overview both leave an absent agent empty.
        claw_mode=display_claw_mode,
        guardrail_enabled=effective_guardrail_enabled,
        guardrail_connector=display_guardrail_connector,
        guardrail_mode=effective_guardrail_mode,
        guardrail_rule_pack_dir=effective_rule_pack_dir,
        guardrail_port=int(getattr(guardrail, "port", 0) or 0),
        guardrail_model=str(getattr(guardrail, "model", "") or ""),
        guardrail_judge_enabled=bool(getattr(guardrail, "judge_enabled", False)),
        guardrail_judge_model=str(getattr(guardrail, "judge_model", "") or ""),
        hilt_enabled=bool(getattr(effective_hilt, "enabled", False)),
        hilt_min_severity=str(getattr(effective_hilt, "min_severity", "") or ""),
        llm_provider=str(getattr(llm, "provider", "") or ""),
        llm_model=str(getattr(llm, "model", "") or ""),
        inspect_llm_provider=str(getattr(inspect_llm, "provider", "") or ""),
        inspect_llm_model=str(getattr(inspect_llm, "model", "") or ""),
        cisco_ai_defense_endpoint=str(getattr(cisco, "endpoint", "") or ""),
        connector_modes=connector_modes,
        connector_packs=connector_packs,
        connector_disabled=connector_disabled,
        # A sandbox that is not set up reads "disabled" with the gateway
        # down too, not "offline" (GAP-2361). Identity check, as status.
        sandbox_enabled=getattr(getattr(config, "sandbox", None), "enabled", False) is True,
        # AI discovery that is off reads "disabled" with the gateway down
        # too, not "offline" (GAP-2378).
        ai_discovery_enabled=getattr(getattr(config, "ai_discovery", None), "enabled", False) is True,
        # A2: visible diagnostic when the roster enumeration failed.
        roster_error=roster_error,
        # N3: per-type admission actions, so the Overview/status surface a
        # policy that changes one asset type's enforcement.
        scanner_overrides=admission_action_overrides(config),
    )


def _menu_action(action: CatalogMenuAction) -> MenuAction:
    return MenuAction(
        action_id=action.key,
        label=action.label,
        description=action.description,
        disabled=action.disabled,
    )


def _panel_key(event: events.Key) -> str:
    if event.key == "space":
        return "space"
    if event.key == "enter":
        return "enter"
    if event.key == "escape":
        return "escape"
    if event.key in {"up", "down"}:
        return event.key
    # Textual supplies Tab's control character (\t) in ``event.character``.
    # Preserve the logical key before generic character handling so Setup
    # forms and menus can consume Tab/Shift+Tab locally.
    if event.key in {"tab", "shift+tab"}:
        return event.key
    # Normalize backspace/delete BEFORE the event.character branch. Textual
    # delivers the DEL control char (\x7f) as event.character, so without this
    # a backspace in a panel search field appended a literal \x7f instead of
    # deleting (the alerts search showed "critical\x7f\x7f..."). Panels expect
    # the logical key name "backspace".
    if event.key in {"backspace", "delete"} or event.character in {"\x7f", "\x08"}:
        return "backspace"
    # A terminal delivers Ctrl+<letter> with its control character (Ctrl+R
    # is "\x12"); panels match the key name ("ctrl+r"), as tests' synthetic
    # keys spell it.
    if event.key.startswith("ctrl+") and event.character and not event.character.isprintable():
        return event.key
    if event.character:
        # Capital-letter keys that panels distinguish from their
        # lowercase form (e.g. ``M`` materialize bundled vs ``m`` no-op,
        # ``T`` Tools panel vs ``t`` activity transcript). Anything
        # outside this set is lowercased so global vim-style shortcuts
        # ignore Shift/CapsLock state.
        # ``D`` (background doctor) and ``Y`` (copy last output) are global
        # bindings: folding them to ``d``/``y`` let Alerts turn Shift+D into
        # "dismiss alert" and Overview into a foreground doctor preview.
        # ``P`` is the Policies shortcut; Runtime keeps ``p`` for its planes.
        # ``K`` is the Vault shortcut; ``k`` stays the vim move.
        if event.character in {"A", "C", "D", "E", "G", "J", "K", "M", "N", "P", "R", "S", "T", "V", "X", "Y"}:
            return event.character
        return event.character.lower()
    return event.key


def _catalog_key(key: str) -> str:
    return "esc" if key == "escape" else key


def _catalog_panel_invalidated_by_command(args: tuple[str, ...]) -> str | None:
    """Return the catalog panel whose loaded rows are stale after ``args``."""

    if len(args) < 2:
        return None
    command, verb = args[0], args[1]
    catalog_mutations = {
        "skill": (
            "skills",
            {
                "allow",
                "block",
                "disable",
                "enable",
                "install",
                "quarantine",
                "restore",
                "scan",
                "unblock",
            },
        ),
        "mcp": (
            "mcps",
            {"allow", "block", "scan", "set", "unblock", "unset"},
        ),
        "plugin": (
            "plugins",
            {
                "allow",
                "block",
                "disable",
                "enable",
                "quarantine",
                "remove",
                "restore",
                "scan",
                "unblock",
            },
        ),
        "tool": (
            "tools",
            {"allow", "block", "unblock"},
        ),
    }
    entry = catalog_mutations.get(command)
    if entry is None:
        return None
    panel, verbs = entry
    return panel if verb in verbs else None


def _vim_key(key: str) -> str:
    return "esc" if key == "escape" else key


def _typed_character(event: events.Key) -> str | None:
    """The printable character a key typed, with its case, or None."""

    character = event.character
    if character and len(character) == 1 and character.isprintable():
        return character
    return None


# Config keys the CLI reads from config.yaml on every command, so CLI
# admission (mcp set, skill and plugin install) enforces a saved change at
# once (GAP-2145). Only a Secure Client gateway waits for a restart to apply
# them; every other gateway reloads asset_policy hot (GAP-0056).
_CLI_LIVE_CONFIG_SECTIONS = ("asset_policy",)


def _cli_live_config_sections(entries: Iterable[Any]) -> str:
    """The saved sections the CLI already applies ("asset_policy"), or ""."""

    saved = {str(getattr(entry, "key", "")).split(".", 1)[0] for entry in entries}
    return ", ".join(section for section in _CLI_LIVE_CONFIG_SECTIONS if section in saved)


def _typed_seed(key: str, character: str | None) -> str:
    """Text a Setup key should add to a field: the raw character, else ""."""

    if character is not None:
        return character
    if key == "space":
        return " "
    return key if len(key) == 1 and key.isprintable() else ""


_SETUP_FORM_NON_TEXT_KINDS = frozenset({"bool", "section", "preset", "whtype", "regid"})


def _is_setup_form_text_field(field: Any) -> bool:
    return field is not None and field.kind not in _SETUP_FORM_NON_TEXT_KINDS and not field.options


def _is_setup_config_text_field(field: Any) -> bool:
    return (
        field is not None
        and field.interactive
        and field.kind not in {"bool", "choice", "header"}
        and not field.options
    )


def _setup_form_validator(field: Any) -> Callable[[str], str | None] | None:
    if field.kind != "int":
        return None

    def validate(value: str) -> str | None:
        text = value.strip()
        if not text:
            return None
        try:
            int(text)
        except ValueError:
            return "Enter a whole number."
        return None

    return validate


def _setup_config_validator(field: Any) -> Callable[[str], str | None]:
    def validate(value: str) -> str | None:
        result = validate_config_field(field.with_value(value))
        return result.message if result.severity == "error" else None

    return validate


# "  " + the 22-column key + " " in the ? help overlay.
_HELP_DESC_INDENT = 25

_SETUP_VIEW_TITLES = {
    "wizards": "task list",
    "goals": "goal menu",
    "form": "wizard form",
    "config": "config editor",
    "first-run": "first-run",
}

# The key each Setup button presses. Wizard-form buttons share the keystroke
# handler so submit validation, reveal and field moves match Ctrl+R / Esc /
# Tab exactly; test_setup_keys.py checks these against the Setup keymaps.
_SETUP_BUTTON_KEYS = {
    "setup-mode-wizards": "w",
    "setup-edit-list": "E",
    "setup-save": "S",
    "setup-revert": "r",
    "setup-restart": "G",
    "setup-clear-restart": "C",
    "setup-wizard-run": "ctrl+r",
    "setup-wizard-cancel": "esc",
    "setup-wizard-prev": "shift+tab",
    "setup-wizard-next": "tab",
    "setup-wizard-reveal": "ctrl+t",
    "setup-wizard-clear": "ctrl+u",
}

# Clickable section arrows on the config editor's breadcrumb line.
_SETUP_SECTION_NAV = "◂ prev | next ▸"


def _truncate_ellipsis(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    if width <= 1:
        return value[:width]
    return value[: width - 1] + "…"


def _longest_line(value: str) -> int:
    return max(len(line) for line in value.split("\n"))


# The Setup table shows five lines at 80x24: a section value of at most four
# stays on screen with the field below it.
_SECTION_VALUE_MAX_LINES = 4


def _fit_section_value(value: str, width: int) -> str:
    """Wrap each line of ``value`` to ``width`` if it all fits in four lines, else cut each line."""
    lines = value.split("\n")
    wrapped = [part for line in lines for part in textwrap.wrap(line, width, subsequent_indent="  ") or [line]]
    if len(wrapped) <= _SECTION_VALUE_MAX_LINES:
        return "\n".join(wrapped)
    return "\n".join(_truncate_ellipsis(line, width) for line in lines)


def _styled_cell(column: str, value: str) -> Text:
    text = Text(value)
    normalized = value.strip().lower()
    column_key = column.strip().lower()
    if column_key == "status" and (glyph_style := setup_center.glyph_style(value)):
        # Setup task states: ✓ set up, ! needs attention, ○ not set up, – n/a.
        text.stylize(glyph_style)
        if value.startswith("!"):
            text.stylize("bold")
        return text
    if column_key in {"state", "status", "active", "enabled"} or normalized in {
        "active",
        "allowed",
        "blocked",
        "clean",
        "disabled",
        "enabled",
        "error",
        "offline",
        "rejected",
        "running",
        "stopped",
        "unknown",
        "warn",
        "warning",
        "degraded",
        "healthy",
    }:
        text.stylize(state_color(value))
        if normalized in {"running", "active", "enabled", "allowed", "blocked", "error", "stopped"}:
            text.stylize("bold")
    elif column_key in {"severity", "sev"} or normalized in {"critical", "crit", "high", "medium", "med", "low", "info"}:
        text.stylize(severity_color(value))
        if normalized in {"critical", "crit", "high"}:
            text.stylize("bold")
    elif column_key in {"sel", "selected"} and value.strip():
        text.stylize(TOKENS.accent_violet)
        text.stylize("bold")
    return text


def _relative_time_label(when: datetime | None, now: datetime) -> str:
    """Compact "Ns/Nm/Nh/Nd ago" label, or "—" when there is no activity."""

    if when is None:
        return "—"
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    delta = now - when
    seconds = int(delta.total_seconds())
    if seconds < 0:
        seconds = 0
    if seconds < 60:
        return f"{seconds}s ago"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours}h ago"
    return f"{hours // 24}d ago"


def _activity_refresh_bucket(
    when: datetime | None,
    now: datetime,
) -> tuple[str, int]:
    """Bound relative-time repaints without hiding fresh activity.

    The raw timestamp is a separate part of the Overview signature and changes
    for every sampled hook event. This bucket controls clock-only repaints:
    ten-second steps for the first minute, then minute/hour/day steps.
    """

    if when is None:
        return ("none", 0)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    seconds = max(int((now - when).total_seconds()), 0)
    if seconds < 60:
        return ("10s", seconds // 10)
    if seconds < 3600:
        return ("minute", seconds // 60)
    if seconds < 86400:
        return ("hour", seconds // 3600)
    return ("day", seconds // 86400)


def _activity_timestamp_key(when: datetime | None) -> str:
    """Stable UTC key for detecting a newly sampled activity timestamp."""

    if when is None:
        return ""
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).isoformat()


def _overview_state_line(name: str, state: str, detail: str) -> str:
    normalized = state.strip().lower() or "unknown"
    dot = "●" if normalized in {"running", "active", "enabled"} else "○"
    color = state_color(normalized)
    suffix = f" {detail}" if detail else ""
    return f"  [{color}]{dot}[/] {name:<12} [{color}]{state or 'unknown'}[/]{suffix}"


def _coerce_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _coerce_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _coerce_nonnegative_int(value: Any) -> int:
    return max(_coerce_int(value), 0)


def _subsystem_from_mapping(raw: Any) -> SubsystemHealth:
    """Build a SubsystemHealth from a permissive dict payload.

    The gateway's ``/health`` JSON sometimes returns ``null`` for a
    subsystem when it hasn't started yet; we treat that as the default
    empty state instead of raising so the Overview can render a
    consistent table.
    """

    if not isinstance(raw, dict):
        return SubsystemHealth()
    details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
    return SubsystemHealth(
        state=_coerce_str(raw.get("state")),
        since=_coerce_str(raw.get("since")),
        last_error=_coerce_str(raw.get("last_error") or raw.get("lastError")),
        details=dict(details),
    )


def _connector_from_mapping(raw: Any) -> ConnectorHealth | None:
    if not isinstance(raw, dict):
        return None
    return ConnectorHealth(
        name=_coerce_str(raw.get("name")),
        state=_coerce_str(raw.get("state")),
        source=raw.get("source") if isinstance(raw.get("source"), str) else "",
        since=_coerce_str(raw.get("since")),
        last_activity_at=_coerce_str(
            raw.get("last_activity_at") or raw.get("lastActivityAt")
        ),
        load_heartbeat_at=_coerce_str(raw.get("load_heartbeat_at") or raw.get("loadHeartbeatAt")),
        tool_inspection_mode=_coerce_str(
            raw.get("tool_inspection_mode") or raw.get("toolInspectionMode")
        ),
        subprocess_policy=_coerce_str(
            raw.get("subprocess_policy") or raw.get("subprocessPolicy")
        ),
        requests=_coerce_int(raw.get("requests")),
        errors=_coerce_int(raw.get("errors")),
        tool_inspections=_coerce_int(
            raw.get("tool_inspections") or raw.get("toolInspections")
        ),
        tool_blocks=_coerce_int(raw.get("tool_blocks") or raw.get("toolBlocks")),
        subprocess_blocks=_coerce_int(
            raw.get("subprocess_blocks") or raw.get("subprocessBlocks")
        ),
        **_cowork_surface_from_mapping(raw),
    )


def _fetch_cowork_status(config: object | None, health: HealthSnapshot | None, gateway_state: str) -> Any | None:
    """The Cowork row ``defenseclaw status`` prints (cowork.cowork_status), or None.

    Reads small local files (the plugin state, the gateway's Cowork activity
    record, the Claude Desktop install), so it runs in a worker thread.
    *health* is the last authenticated /health snapshot; its Claude Code
    connector carries the live Cowork activity.
    """

    if config is None or not callable(getattr(config, "active_connectors", None)):
        return None
    from defenseclaw import cowork

    authenticated = health is not None and gateway_state not in {"offline", "error"}
    raw: dict[str, Any] | None = None
    if authenticated and health is not None:
        rows = [*health.connectors, *((health.connector,) if health.connector is not None else ())]
        raw = {
            "connectors": [
                {"name": row.name, "surfaces": {"cowork": {"last_activity_at": row.cowork_last_activity_at}}}
                for row in rows
                if row.cowork_last_activity_at
            ]
        }
    try:
        return cowork.cowork_status(
            config,
            raw,
            gateway_running=gateway_state != "offline",
            health_authenticated=authenticated,
        )
    except Exception:  # noqa: BLE001 - the Cowork row is best effort, like status
        return None


def overview_metrics_compact(height: int) -> bool:
    """True when the Overview KPI cards use their 4-row layout (terminals under 32 rows)."""

    return 0 < height < 32


def _cowork_surface_from_mapping(raw: dict[str, Any]) -> dict[str, Any]:
    """``surfaces.cowork`` of a /health connector entry, as ConnectorHealth fields."""
    surfaces = raw.get("surfaces")
    cowork = surfaces.get("cowork") if isinstance(surfaces, dict) else None
    if not isinstance(cowork, dict):
        return {}
    return {
        "cowork_requests": max(_coerce_int(cowork.get("requests")), 0),
        "cowork_last_activity_at": _coerce_str(cowork.get("last_activity_at")),
    }


def _connectors_from_mapping(raw: Any) -> tuple[ConnectorHealth, ...]:
    """Parse the status health ``connectors[]`` array into per-connector health.

    The gateway emits one entry per active connector with its own live
    counters (``internal/gateway/health.go``). Tolerant of a missing/null
    array (older gateways) — returns ``()`` so callers fall back to the
    config-derived roster. Entries that don't map cleanly are skipped.
    """

    if not isinstance(raw, list):
        return ()
    out: list[ConnectorHealth] = []
    for item in raw:
        conn = _connector_from_mapping(item)
        if conn is not None and conn.name:
            out.append(conn)
    return tuple(out)


def _health_snapshot_from_mapping(raw: Any) -> HealthSnapshot | None:
    """Convert a status health payload into a ``HealthSnapshot``.

    Returns ``None`` when the response is unusable. The mapper is
    deliberately tolerant of missing / camelCased fields so a gateway
    that's slightly out of sync with the Python schema still feeds
    *something* into the Overview instead of leaving every row as
    ``unknown``.
    """

    if not isinstance(raw, dict):
        return None
    sandbox_raw = raw.get("sandbox")
    sandbox = _subsystem_from_mapping(sandbox_raw) if isinstance(sandbox_raw, dict) else None
    return HealthSnapshot(
        started_at=_coerce_str(raw.get("started_at") or raw.get("startedAt")),
        uptime_ms=_coerce_int(raw.get("uptime_ms") or raw.get("uptimeMs")),
        gateway=_subsystem_from_mapping(raw.get("gateway")),
        watcher=_subsystem_from_mapping(raw.get("watcher")),
        api=_subsystem_from_mapping(raw.get("api")),
        guardrail=_subsystem_from_mapping(raw.get("guardrail")),
        telemetry=_subsystem_from_mapping(raw.get("telemetry")),
        ai_discovery=_subsystem_from_mapping(raw.get("ai_discovery") or raw.get("aiDiscovery")),
        sinks=_subsystem_from_mapping(raw.get("sinks")),
        sandbox=sandbox,
        connector=_connector_from_mapping(raw.get("connector")),
        connectors=_connectors_from_mapping(raw.get("connectors")),
    )


_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _strip_ansi(value: str) -> str:
    return _ANSI_RE.sub("", value)


def _format_elapsed(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, remaining = divmod(int(seconds), 60)
    return f"{minutes}m{remaining:02d}s"


STRIP_OUTPUT_LINE_CAP = 2000


def _is_bare_json_punctuation(text: str) -> bool:
    """True for the closing ``]`` / ``}`` of --json output: no use as a summary."""

    stripped = text.strip()
    return bool(stripped) and not stripped.strip("[]{},")


def _truncate_for_strip(value: str, width: int) -> str:
    # The snippet has a row of its own in the card, so it may use the card's
    # width; "width - 38" cut the registry summary at 80 columns (GAP-1754).
    return _fit_keeping_next_step(value, max(24, width - 2))


_NEXT_STEP_SEP = " · next: "


def _status_text_cells(text: str) -> int:
    """Cells the status text takes on screen (markup removed)."""

    try:
        return Text.from_markup(text).cell_len
    except Exception:  # noqa: BLE001 - text that is not valid markup shows as typed.
        return Text(text).cell_len


def _status_text_fills_line(text: str, width: int) -> bool:
    """True when ``text`` leaves no room for the status line's health strip."""

    cells = _status_text_cells(text)
    # The status line pads one cell on each side; the strip needs its
    # "  │  " separator and a few cells to say anything.
    return cells + 12 > max(0, width - 2)


def _fit_keeping_next_step(value: str, limit: int) -> str:
    """Cut ``value`` to ``limit`` cells, shortening the result before its
    "· next: ..." step so the step stays readable at 80x24 (GAP-2133)."""

    cleaned = value.replace("\n", " ").strip()
    if len(cleaned) <= limit:
        return cleaned
    head, sep, step = cleaned.rpartition(_NEXT_STEP_SEP)
    room = limit - len(sep) - len(step)
    if sep and room >= 12:
        return f"{head[: room - 1].rstrip()}…{sep}{step}"
    return cleaned[: max(0, limit - 3)] + "..."


_LOAD_STATUS_RE = re.compile(r"^(Loading .+\.\.\.|.+: \d+ loaded\.|Inventory updated\.)$")


def _is_load_status(text: object) -> bool:
    return bool(_LOAD_STATUS_RE.match(str(text or "")))


# How a command ended (``_report_command_result`` and the cancel paths).
_COMMAND_RESULT_RE = re.compile(
    r"^(Done: .+|Cancelled: .+|Command cancelled\.|.+ failed \(exit \d+\)\. Activity shows the output\.)$"
)


_REGISTRY_FOCUS_FOUND = "Showing registry entry {name}."
_REGISTRY_FOCUS_MISSING = "{name} is not from a registry source. Showing all registry entries."


def _is_registry_focus_status(text: str) -> bool:
    return text.startswith("Showing registry entry ") or text.endswith(
        " is not from a registry source. Showing all registry entries."
    )


# Panels the shared connector filter (``m``) narrows; the help overlay and
# the picker's subtitle both name them (GAP-1986).
_CONNECTOR_FILTER_PANELS = "Overview, Alerts, Audit, Logs, Skills, MCPs, Plugins, Tools, Inventory"

_CATALOG_FILTER_PROMPT = "Type to filter. Enter or Esc goes back to the list."

# Seconds a command result keeps showing after you switch panels (GAP-1821).
_COMMAND_RESULT_FOLLOW_S = 15.0


def _is_command_result(text: object) -> bool:
    return bool(_COMMAND_RESULT_RE.match(str(text or "")))


_FAILED_RESULT_RE = re.compile(r"^(?P<name>.+) failed \(exit (?P<code>\d+)\)\. Activity shows the output\.$")


def _shorter_command_results(text: str) -> list[str]:
    """Shorter ways to say a failed command result, longest first (GAP-0524).

    "failed (exit N)" always stays; the pointer to Activity goes first, then
    the end of a long command name.
    """

    match = _FAILED_RESULT_RE.match(text)
    if not match:
        return []
    name, code = match["name"], match["code"]
    tail = f" failed (exit {code})."
    shorter = [f"{name} failed (exit {code}). See Activity.", f"{name}{tail}"]
    shorter.extend(f"{name[:keep].rstrip()}…{tail}" for keep in range(len(name) - 1, 7, -1))
    return shorter


def _keeps_whole_text(rendered: str, text: str) -> bool:
    """Whether the footer ``rendered`` starts with all of ``text``."""
    from rich.text import Text

    try:
        plain = Text.from_markup(text).plain
    except Exception:  # noqa: BLE001 - malformed operator text stays literal
        plain = text
    try:
        return Text.from_markup(rendered).plain.startswith(plain)
    except Exception:  # noqa: BLE001
        return False


def _service_reported(state: str) -> bool:
    return (state or "").strip().lower() not in {"", "unknown"}


def _palette_risk_style(badge: str) -> str:
    """Colour for a palette category/risk badge: danger stands out."""

    risk = badge.rstrip("]").rpartition("/")[2]
    if risk == "destructive":
        return f"bold {TOKENS.accent_red}"
    if risk in {"restart", "secret"}:
        return TOKENS.accent_amber
    if risk == "read-only":
        return TOKENS.text_muted
    return TOKENS.text_secondary


# The palette row for a query that matches no command. It fits an 80-column
# terminal: Enter still runs a full command typed as is.
_PALETTE_NO_MATCH_ROW = ("No match", "", "", "Keep typing, or type a full command")


def _palette_row_for_entry(entry: CmdEntry) -> tuple[str, str, str, str]:
    """Return ``(name, badge, preview, hint)`` for a palette row.

    Pure helper so the row layout is unit-testable without spinning
    up Textual. Mirrors the Go TUI's palette visual contract:

    * ``name``    — the operator-facing TUI alias (e.g. ``setup guardrail``)
    * ``badge``   — ``[category/risk]``, computed via
      :func:`infer_command_risk`, so destructive vs read-only is
      visible at a glance.
    * ``preview`` — exact argv that will run when the operator
      presses Enter (``defenseclaw setup guardrail``). Joined with
      spaces; argv tokens are NOT shell-quoted because the registry
      never contains shell metacharacters.
    * ``hint``    — for ``needs_arg`` entries, the ``arg_hint`` string;
      empty string otherwise so the column collapses visually.
    """

    risk = infer_command_risk(entry.category, entry.cli_args)
    badge = f"[{entry.category}/{risk}]"
    preview = entry.cli_binary
    if entry.cli_args:
        preview = preview + " " + " ".join(entry.cli_args)
    hint = entry.arg_hint if entry.needs_arg else ""
    return entry.tui_name, badge, preview, hint


def _home_short(path: str) -> str:
    """``path`` with the home directory shown as ``~`` (display only)."""

    home = os.path.expanduser("~").rstrip("/\\")
    if home and len(home) > 1 and (path == home or path.startswith((home + "/", home + "\\"))):
        return "~" + path[len(home) :]
    return path


def _diagnose_summary_line(lines: list[str]) -> str:
    """Pick the most informative summary line from ``defenseclaw doctor``.

    The CLI prints a multi-line report; for the toast we want the
    single line that best answers "what's the state?". Preference
    order:
        1. Lines containing the word ``summary`` (matches Go TUI
           parity which keys off the same string).
        2. The last "verdict" line — typically ``All checks passed``
           or ``N issue(s) detected``.
        3. The first non-empty line as a last resort.

    Returns an empty string for empty input so the caller can
    distinguish "no output" from a real summary.
    """

    if not lines:
        return ""
    for line in reversed(lines):
        if "summary" in line.lower():
            return line.strip(": -=").strip()
    for needle in ("checks passed", "issues detected", "issue(s)", "failures", "errors", "OK"):
        for line in reversed(lines):
            if needle.lower() in line.lower():
                return line.strip(": -=").strip()
    return lines[0].strip(": -=").strip()


def _derive_command_label(binary: str, args: tuple[str, ...]) -> str:
    """Best-effort display label for a (binary, args) tuple.

    Used when a caller doesn't supply ``display_name`` to ``_run_command``.
    We trim the binary down to its basename and join the first two
    non-flag args, which is enough for users to recognize what just ran
    (e.g. ``defenseclaw scan all``).
    """

    head = Path(binary).name or binary or "command"
    parts = [head]
    for arg in args:
        if arg.startswith("-"):
            continue
        parts.append(arg)
        if len(parts) >= 3:
            break
    return " ".join(parts)


def _severity_breakdown_markup(critical: int, high: int, medium: int, low: int) -> str:
    """Render a ``Critical 5 · High 2`` breakdown in colored markup.

    Used in metric-tile detail rows so users can see severity context at
    a glance without opening the Alerts panel. Only non-zero severities are
    listed, in words: the old ``C5 H2 M0 L0`` codes were not explained
    anywhere (GAP-1545).
    """

    cells = [
        f"[{accent} bold]{word} {count}[/]"
        for word, count, accent in (
            ("Critical", critical, TOKENS.accent_red),
            ("High", high, TOKENS.accent_orange),
            ("Medium", medium, TOKENS.accent_amber),
            ("Low", low, TOKENS.accent_blue),
        )
        if count > 0
    ]
    return " · ".join(cells) if cells else f"[{TOKENS.text_muted}]none open[/]"


def _metric_severity_bucket(severity: str) -> str:
    normalized = (severity or "").strip().upper()
    if normalized == "WARNING":
        return "MEDIUM"
    return normalized


def _metric_trend(value: int, *, invert: bool = False) -> tuple[float, ...]:
    bounded = max(0, min(value, 100))
    if bounded == 0:
        return (2, 1, 3, 2, 1) if invert else (0, 0, 0, 0, 0)
    steps = (0.2, 0.35, 0.5, 0.7, 1.0)
    return tuple(max(1.0, bounded * step) for step in steps)


# Each metric sparkline shows the last ``_METRIC_HISTORY_WINDOW`` of
# activity split into ``_METRIC_HISTORY_BUCKETS`` equal time buckets.
# Bar height is the number of events that landed in that bucket, so the
# tile reads as a live "events per unit of time" histogram rather than a
# decorative ramp. The Sparkline widget auto-scales to the tallest bar.
_METRIC_HISTORY_BUCKETS = 24
_METRIC_HISTORY_WINDOW = timedelta(minutes=5)


def _event_histogram(
    timestamps: Iterable[datetime],
    *,
    now: datetime,
    buckets: int = _METRIC_HISTORY_BUCKETS,
    window: timedelta = _METRIC_HISTORY_WINDOW,
) -> tuple[float, ...]:
    """Bucket event timestamps into a fixed-width time histogram.

    Returns ``buckets`` counts ordered oldest -> newest, each bar
    spanning ``window / buckets`` and ending at ``now``. Events outside
    ``[now - window, now]`` are dropped. Naive datetimes are treated as
    UTC so demo fixtures and live gateway events bucket consistently.
    """

    if buckets <= 0 or window <= timedelta(0):
        return tuple(0.0 for _ in range(max(buckets, 0)))
    counts = [0.0] * buckets
    span = window / buckets
    start = now - window
    for raw in timestamps:
        if raw is None:
            continue
        moment = raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
        moment = moment.astimezone(timezone.utc)
        if moment < start or moment > now:
            continue
        index = int((moment - start) / span)
        index = max(0, min(index, buckets - 1))
        counts[index] += 1.0
    return tuple(counts)


def _policy_posture(cfg: OverviewConfig | None, active: object | None = None) -> str:
    """Overview's "Policy posture": the active named policy's real thresholds.

    ``active`` is the ``policy_catalog.PolicySummary`` the Policies loader read
    (``strict · block MEDIUM+ · alert LOW+``). Until it arrives (or when the
    catalog can't be read) the wording falls back to the guardrail mode and
    rule pack. A multi-connector install whose connectors diverge says so.
    """

    if cfg is None and active is None:
        return "unknown"
    if active is not None:
        posture = policy_posture_text(active)
        if cfg is not None and len(cfg.connector_modes) > 1:
            packs = {p for _conn, p in cfg.connector_packs if p}
            modes = {m for _conn, m in cfg.connector_modes if m}
            if len(packs) > 1 or len(modes) > 1:
                posture += " · per-connector packs (see roster)"
        return posture
    if cfg is None:
        return "unknown"
    mode = cfg.guardrail_mode or "observe"
    rule_pack = _rule_pack_label(cfg.guardrail_rule_pack_dir) or "default"
    # Multi-connector: each connector can carry its own rule pack (and thus
    # its own block threshold), so naming one global pack would be wrong.
    # Detect whether the connectors actually diverge; if they do, point the
    # operator at the roster instead of asserting a single posture.
    packs = {p for _conn, p in cfg.connector_packs if p}
    if len(cfg.connector_modes) > 1:
        modes = {m for _conn, m in cfg.connector_modes if m}
        if len(packs) > 1 or len(modes) > 1:
            return "per-connector (see roster)"
        only_pack = next(iter(packs)) if packs else rule_pack
        only_mode = next(iter(modes)) if modes else mode
        return f"all connectors: {only_mode} ({only_pack})"
    if mode == "action":
        return f"action: block CRIT, alert MED+ ({rule_pack})"
    return f"balanced: block CRIT, alert MED+ ({rule_pack})"


def _enforcement_label(cfg: OverviewConfig | None) -> str:
    if cfg is None:
        return "not configured"
    if not cfg.guardrail_enabled and cfg.connector_modes:
        # After "defenseclaw uninstall" the connectors stay in the config
        # but nothing is enforced (GAP-1561).
        return "off - guardrail disabled, nothing is guarded"
    # Multi-connector: naming a single primary connector ("antigravity hook
    # observability") hides the other active connectors. Report the count
    # instead; the per-connector modes live in the roster below.
    if len(cfg.connector_modes) > 1:
        n = len(cfg.connector_modes)
        return f"{n} connectors (per-connector modes)"
    connector = cfg.guardrail_connector or cfg.claw_mode
    mode = cfg.guardrail_mode or "observe"
    if not connector:
        return f"not configured ({mode})"
    if connector in {"openclaw", "zeptoclaw"}:
        return f"{connector} proxy guardrail ({mode})"
    surface = "policy plugin" if connector == "amp" else "hook"
    posture = "enforcement" if mode == "action" else "observability"
    return f"{connector} {surface} {posture} ({mode})"


def _agents_summary(cfg: OverviewConfig | None, count: int, gateway_down: bool = False) -> str:
    """``"6 active"``, or the CLI status wording when the guardrail is off.

    With the gateway stopped nothing is live, so the row says so beside the
    offline SERVICES list instead of "9 active" (GAP-2492).
    """

    if cfg is not None and not cfg.guardrail_enabled:
        return f"{count} configured, guardrail off (nothing is guarded)"
    if gateway_down:
        return f"{count} configured (gateway not running)"
    return f"{count} active"


def _cycle_value(current: str, options: tuple[str, ...], delta: int) -> str:
    if not options:
        return current
    try:
        index = options.index(current)
    except ValueError:
        # Nothing picked yet (Remove a connector, GAP-2387): → picks the
        # first option, ← the last.
        return options[0] if delta > 0 else options[-1]
    return options[(index + delta) % len(options)]


def _clamp_int(value: int, lower: int, upper: int) -> int:
    if upper < lower:
        return lower
    return max(lower, min(value, upper))


# Share of the split the config editor's aside takes (the
# "#panel-split.narrow-aside #panel-aside" CSS rule; GAP-2253).
CONFIG_ASIDE_SHARE = 0.28
# The task detail beside the Setup task table (the #panel-aside CSS width).
TASK_ASIDE_SHARE = 0.38


def _config_display_value(field: Any) -> str:
    value = str(getattr(field, "value", "") or "")
    if getattr(field, "kind", "") == "password":
        return "(empty)" if not value else "****"
    # Paths under the home directory read "~/..." so they fit the Value
    # column ("/Users/dcm-fc3/.d…" at 160 columns, GAP-2253); the side
    # pane and the edit box keep the full path.
    return _home_short(value)


def _config_label_cells(field: Any, header_room: int, label_room: int) -> tuple[str, str]:
    """The config editor's Field and Value cells for one row.

    A group header (".. Unified LLM (for scanners + guardrail) ..") has
    no value, so the words that do not fit the Field column move to the Value
    cell at a word boundary instead of ending in "…" (GAP-2362). A trailing
    "(...)" note moves whole: ".. Unified LLM .." and "for scanners +
    guardrail", as a phrase split at the column gap read ".. Unified LLM
    (shared by" with a run of spaces in it (GAP-2493).
    """

    label = str(getattr(field, "label", "") or "")
    is_group = getattr(field, "kind", "") == "header" and label.startswith("..")
    if not is_group or str(getattr(field, "value", "") or ""):
        return _truncate_ellipsis(label, label_room), _config_display_value(field)
    if len(label) <= header_room:
        return label, ""
    name, paren, note = label.removesuffix("..").rstrip().partition(" (")
    if paren and note.endswith(")") and len(f"{name} ..") <= header_room:
        return f"{name} ..", note[:-1]
    cut = label.rfind(" ", 0, header_room + 1)
    if cut <= 2:
        return _truncate_ellipsis(label, header_room), ""
    return label[:cut], label[cut + 1 :]


def _validation_label(field: Any) -> str:
    if getattr(field, "kind", "") == "header":
        # A group header has nothing to validate; a read-only row says so
        # here, not in its Value (GAP-2253).
        return "" if str(getattr(field, "label", "")).startswith("..") else "read-only"
    result = validate_config_field(field)
    if result.message:
        return f"{result.severity}: {result.message}"
    return result.severity
