# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Pure Registries panel model for the Textual TUI migration."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any

from defenseclaw.tui.services.registry_cache import (
    RegistryEntryRow,
    SourceIndex,
    load_registry_index,
    registry_index_path,
)


class RegistriesTab(IntEnum):
    """Registries sub-tab indices, matching the Go TUI panel."""

    SOURCES = 0
    ENTRIES = 1
    APPROVED = 2


TAB_NAMES: tuple[str, ...] = ("Sources", "Entries", "Approved")


@dataclass(frozen=True)
class RegistryCommandIntent:
    """A mutation command the app shell can preview and dispatch."""

    label: str
    args: tuple[str, ...]
    hint: str = ""
    binary: str = "defenseclaw"
    category: str = "registries"
    # Every registry command writes state (sync promotes rules into
    # asset_policy, approve/reject/require change policy), so the preview
    # must never call it read-only (GAP-1152).
    risk: str = "mutation"
    # Plain-words effect the confirm modal shows (GAP-1281).
    consequence: str = ""
    # Registry commands never prompt (--json/--non-interactive), so the
    # panel stays in front and refreshes; jumping to Activity showed only
    # their raw JSON (GAP-1485).
    stay_on_panel: bool = True

    @property
    def argv(self) -> tuple[str, ...]:
        return (self.binary, *self.args)


@dataclass(frozen=True)
class RegistryPanelAction:
    """Result of a panel-local key/action handler."""

    handled: bool
    intent: RegistryCommandIntent | None = None
    hint: str = ""


@dataclass(frozen=True)
class RegistryDetailInfo:
    """Full selected source/entry details for Textual detail panes."""

    title: str
    fields: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class RegistrySourceRow:
    """Source table row with cached index summary attached."""

    id: str
    kind: str = ""
    content: str = ""
    url: str = ""
    enabled: bool = True
    last_sync: str = ""
    last_status: str = ""
    fetched_at: str = ""
    publisher: str = ""
    entry_count: int = 0
    clean_count: int = 0
    warning_count: int = 0
    blocked_count: int = 0
    error_count: int = 0
    rejected_count: int = 0
    index_error: str = ""

    @property
    def enabled_label(self) -> str:
        return "yes" if self.enabled else "no"

    @property
    def status_label(self) -> str:
        if self.index_error:
            return f"cache error: {self.index_error}"
        return self.last_status or "-"

    @property
    def table_status_label(self) -> str:
        """The Sources table shows only "error" or "cache error" for a failure.

        A full sync error in the Status column pushed Entries, C/W/B/E and
        Last Sync off an 80-column screen (GAP-2347). Enter (the detail view)
        and the A output keep the whole message.
        """

        label = self.status_label
        head, sep, _rest = label.partition(":")
        return head.strip() if sep and head.strip() else label


class RegistriesPanelModel:
    """State and parity helpers for the Registries panel.

    The full Textual widget can consume this model without owning any
    command execution. Key handlers return command intents as data.
    """

    def __init__(
        self,
        config: object | None = None,
        *,
        data_dir: str | Path | None = None,
        sources: tuple[object, ...] | list[object] | None = None,
    ) -> None:
        self.config = config
        self._explicit_sources = tuple(sources) if sources is not None else None
        self._explicit_data_dir = str(data_dir) if data_dir is not None else None
        self.data_dir = self._explicit_data_dir or _config_data_dir(config)
        self.current_tab = RegistriesTab.SOURCES
        self.cursor = 0
        self._filter_entry_key: tuple[str, str] | None = None
        self.sources: tuple[RegistrySourceRow, ...] = ()
        self.indexes: dict[str, SourceIndex] = {}
        self.index_errors: dict[str, str] = {}
        self.detail_open = False
        self.refresh()

    def set_config(self, config: object | None) -> None:
        """Late-bind the cached config after a setup-driven reload.

        Mirrors Go's ``m.registries.SetConfig(cfg)`` — without it the
        Sources tab keeps showing rows from the snapshot captured at
        startup even after ``defenseclaw setup registry add`` writes
        a new entry. The next :meth:`refresh` resolves the data_dir
        from the new config (unless explicitly overridden in __init__).
        """

        self.config = config
        if self._explicit_data_dir is None:
            self.data_dir = _config_data_dir(config)
        self.refresh()

    def set_data_dir(self, data_dir: str | Path | None) -> None:
        """Rebind an app-owned model after the authoritative config moves."""

        self._explicit_data_dir = str(data_dir) if data_dir is not None else None
        self.data_dir = self._explicit_data_dir or _config_data_dir(self.config)
        self.refresh()

    def refresh(self) -> None:
        """Reload source config and registry cache indexes."""

        if self._explicit_data_dir is None:
            self.data_dir = _config_data_dir(self.config)
        source_rows = tuple(sorted((_source_row(source) for source in self._source_objects()), key=lambda row: row.id))

        indexes: dict[str, SourceIndex] = {}
        errors: dict[str, str] = {}
        for row in source_rows:
            if not self.data_dir:
                errors[row.id] = "missing data_dir"
                continue
            try:
                indexes[row.id] = load_registry_index(self.data_dir, row.id)
            except FileNotFoundError:
                continue
            except Exception as exc:  # noqa: BLE001 - cache errors are rendered as panel state.
                errors[row.id] = str(exc)

        self.indexes = indexes
        self.index_errors = errors
        self.sources = tuple(_attach_index(row, indexes.get(row.id), errors.get(row.id, "")) for row in source_rows)
        self._clamp_cursor()

    def set_tab(self, tab: RegistriesTab | int) -> None:
        next_tab = RegistriesTab(tab)
        if next_tab != self.current_tab:
            self.cursor = 0
            self._filter_entry_key = None
            self.detail_open = False
        self.current_tab = next_tab
        self._clamp_cursor()

    def cursor_up(self) -> None:
        if self.cursor > 0:
            self.cursor -= 1

    def cursor_down(self) -> None:
        if self.cursor < self.row_count() - 1:
            self.cursor += 1

    def scroll_by(self, delta: int) -> None:
        self.cursor += delta
        self._clamp_cursor()

    def set_cursor(self, cursor: int) -> None:
        self.cursor = cursor
        self._clamp_cursor()

    def row_count(self) -> int:
        if self.current_tab == RegistriesTab.SOURCES:
            return len(self.sources)
        return len(self.visible_entries())

    def selected_source(self) -> RegistrySourceRow | None:
        if self.current_tab != RegistriesTab.SOURCES:
            return None
        if self.cursor < 0 or self.cursor >= len(self.sources):
            return None
        return self.sources[self.cursor]

    def selected_entry(self) -> RegistryEntryRow | None:
        if self.current_tab == RegistriesTab.SOURCES:
            return None
        rows = self.visible_entries()
        if self.cursor < 0 or self.cursor >= len(rows):
            return None
        return rows[self.cursor]

    def focus_entry(self, entry_type: str, name: str) -> bool:
        """Switch to Entries and focus a registry-backed Skills/MCP row."""

        self.current_tab = RegistriesTab.ENTRIES
        self._filter_entry_key = None
        for row in self._entry_rows(apply_focus_filter=False):
            if row.type == entry_type and row.name == name:
                self._filter_entry_key = (entry_type, name)
                filtered = self.visible_entries()
                for index, filtered_row in enumerate(filtered):
                    if filtered_row.type == entry_type and filtered_row.name == name:
                        self.cursor = index
                        return True
                self.cursor = 0
                return True
        self.cursor = 0
        return False

    def visible_entries(self) -> tuple[RegistryEntryRow, ...]:
        rows = self._entry_rows(apply_focus_filter=True)
        if self.current_tab == RegistriesTab.APPROVED:
            rows = tuple(row for row in rows if row.approved)
        return rows

    def handle_key(self, key: str) -> RegistryPanelAction:
        if key in {"j", "down"}:
            self.cursor_down()
            return RegistryPanelAction(True)
        if key in {"k", "up"}:
            self.cursor_up()
            return RegistryPanelAction(True)
        # h/l switch the sub-tabs (as on Activity and Inventory); the digits
        # stay panel keys, so 1 opens Overview from here too (GAP-1700).
        if key in {"h", "left", "l", "right"}:
            step = -1 if key in {"h", "left"} else 1
            self.set_tab(max(0, min(int(self.current_tab) + step, len(RegistriesTab) - 1)))
            return RegistryPanelAction(True)
        if key == "enter":
            if self.row_count() == 0:
                return RegistryPanelAction(True, hint="(no registry row selected)")
            self.detail_open = True
            return RegistryPanelAction(True)
        if key in {"esc", "escape", "q"} and self.detail_open:
            self.detail_open = False
            return RegistryPanelAction(True)
        if key == "r":
            self.refresh()
            return RegistryPanelAction(True, hint="Refreshed.")
        if key == "s":
            source_id = self._cursor_source_id()
            if not source_id:
                return RegistryPanelAction(True, hint="(no source selected)")
            return RegistryPanelAction(True, sync_source_intent(source_id))
        if key == "S":
            return RegistryPanelAction(True, sync_all_intent())
        if key == "a":
            row = self.selected_entry()
            if row is None:
                return RegistryPanelAction(True, hint="(no entry selected)")
            return RegistryPanelAction(True, approve_entry_intent(row))
        if key == "x":
            row = self.selected_entry()
            if row is None:
                return RegistryPanelAction(True, hint="(no entry selected)")
            return RegistryPanelAction(True, reject_entry_intent(row))
        if key == "e":
            # E4h: toggle asset_policy.<type>.registry_required for the
            # selected entry's asset type (parity with `registry require`).
            # Not on ``R``: that is the Registries tab key, and pressing it
            # again must never start a policy change (GAP-1152).
            # Approval is required per content type, so on Sources the
            # selected source's content type is enough (GAP-2051).
            row = self.selected_entry()
            source = self.selected_source()
            asset_type = row.type if row is not None else (source.content if source is not None else "")
            if not asset_type:
                return RegistryPanelAction(True, hint="(no entry or source selected)")
            if asset_type not in {"skill", "mcp"}:
                return RegistryPanelAction(True, hint="(registry require supports skill/mcp only)")
            return RegistryPanelAction(
                True,
                require_type_intent(
                    asset_type,
                    currently_required=self._registry_required(asset_type),
                    **self._asset_policy_state(),
                ),
            )
        if key == "d":
            if self.current_tab != RegistriesTab.SOURCES:
                return RegistryPanelAction(False)
            source = self.selected_source()
            if source is None:
                return RegistryPanelAction(True, hint="(no source selected)")
            return RegistryPanelAction(True, remove_source_intent(source.id))
        return RegistryPanelAction(False)

    def data_table_columns(self) -> tuple[str, ...]:
        if self.current_tab == RegistriesTab.SOURCES:
            # Verdict counts share one clean/warn/block/error ("C/W/B/E") column so the
            # table fits 80 columns instead of clipping "Error" (GAP-1166). The
            # counts come before Last Sync: at 80 columns a sync time cut
            # them to "1/0" (GAP-2315); the detail has the full time.
            return ("ID", "Kind", "Content", "On", "Status", "Entries", "C/W/B/E", "Last Sync")
        return ("Source", "Name", "Type", "Status", "Severity", "A/R", "Location")

    def data_table_rows(self, width: int = 0) -> tuple[tuple[str, ...], ...]:
        """Table rows; ``width`` (cells, 0 = unknown) fits the Sources table."""

        if self.current_tab == RegistriesTab.SOURCES:
            rows = tuple(
                (
                    row.id,
                    row.kind,
                    row.content,
                    row.enabled_label,
                    row.table_status_label,
                    str(row.entry_count),
                    f"{row.clean_count}/{row.warning_count}/{row.blocked_count}/{row.error_count}",
                    _short_sync_time(row.last_sync) or "(never)",
                )
                for row in self.sources
            )
            return _fit_source_rows(self.data_table_columns(), rows, width)
        return tuple(
            (
                row.source_id,
                row.name,
                row.type,
                row.status or "-",
                entry_severity_label(row),
                row.approval_marker,
                row.location,
            )
            for row in self.visible_entries()
        )

    def status_note(self) -> str:
        """Where to read a failed source's full status (GAP-2347)."""

        if self.current_tab == RegistriesTab.SOURCES and any(
            row.table_status_label != row.status_label for row in self.sources
        ):
            return "Enter on a source shows its full error."
        return ""

    def empty_state(self) -> str:
        if self.row_count() > 0:
            return ""
        if self.current_tab == RegistriesTab.SOURCES:
            return "No registry sources configured. Run `defenseclaw registry add` or use the Setup wizard."
        if self.current_tab == RegistriesTab.APPROVED:
            return "No entries approved yet. Press 'a' on the Entries tab to approve one."
        return "Sync a source to populate this view."

    def selected_detail_info(self) -> RegistryDetailInfo | None:
        if self.current_tab == RegistriesTab.SOURCES:
            source = self.selected_source()
            return source_detail_info(source, self.data_dir) if source is not None else None
        entry = self.selected_entry()
        return entry_detail_info(entry) if entry is not None else None

    def _entry_rows(self, *, apply_focus_filter: bool) -> tuple[RegistryEntryRow, ...]:
        rows: list[RegistryEntryRow] = []
        for source in self.sources:
            index = self.indexes.get(source.id)
            if index is None:
                continue
            rows.extend(index.verdicts)
        if apply_focus_filter and self._filter_entry_key is not None:
            entry_type, name = self._filter_entry_key
            rows = [row for row in rows if row.type == entry_type and row.name == name]
        return tuple(rows)

    def _asset_policy_state(self) -> dict[str, Any]:
        """The live asset policy on/off, mode and active connector count."""
        asset_policy = _get_attr(self.config, "asset_policy", "AssetPolicy", default=None)
        enabled = bool(_get_attr(asset_policy, "enabled", "Enabled", default=False))
        effective_mode = getattr(asset_policy, "effective_mode", None)
        try:
            mode = str(effective_mode("") if callable(effective_mode) else "observe")
        except (AttributeError, TypeError, ValueError):
            mode = "observe"
        active_connectors = getattr(self.config, "active_connectors", None)
        try:
            count = len(tuple(active_connectors())) if callable(active_connectors) else 0
        except (AttributeError, TypeError, ValueError):
            count = 0
        return {"policy_enabled": enabled, "policy_mode": mode, "connector_count": count}

    def _registry_required(self, asset_type: str) -> bool:
        """Return whether every active connector effectively requires it.

        Tolerant of a missing/partial config (None → False) so the require
        toggle still produces a sensible ``--enabled`` intent on a fresh
        install where the asset-policy block hasn't been materialized yet. A
        mixed roster returns False, so the next broad toggle enables and
        reconciles every active connector instead of trusting only the global
        default while an opposite override remains live.
        """
        asset_policy = _get_attr(self.config, "asset_policy", "AssetPolicy", default=None)
        active_connectors = getattr(self.config, "active_connectors", None)
        effective_policy = getattr(asset_policy, "effective_asset_type_policy", None)
        if callable(active_connectors) and callable(effective_policy):
            try:
                connectors = tuple(active_connectors())
                if connectors:
                    return all(
                        bool(effective_policy(connector, asset_type).registry_required)
                        for connector in connectors
                    )
            except (AttributeError, TypeError, ValueError):
                pass
        target = _get_attr(asset_policy, asset_type, asset_type.capitalize(), default=None)
        return bool(_get_attr(target, "registry_required", "RegistryRequired", default=False))

    def _cursor_source_id(self) -> str:
        if self.current_tab == RegistriesTab.SOURCES:
            source = self.selected_source()
            return source.id if source is not None else ""
        entry = self.selected_entry()
        return entry.source_id if entry is not None else ""

    def _clamp_cursor(self) -> None:
        max_cursor = self.row_count() - 1
        if max_cursor < 0:
            self.cursor = 0
            return
        if self.cursor < 0:
            self.cursor = 0
        elif self.cursor > max_cursor:
            self.cursor = max_cursor

    def _source_objects(self) -> tuple[object, ...]:
        if self._explicit_sources is not None:
            return self._explicit_sources
        registries = _get_attr(self.config, "registries", "Registries")
        sources = _get_attr(registries, "sources", "Sources", default=())
        return tuple(sources or ())


# Sync scans every entry; a remote MCP scan connects to the server and runs
# the MCP scanner, so a one-entry source can take most of a minute while
# approve/reject take seconds (GAP-1681).
SYNC_CONSEQUENCE = (
    "Fetches the source, scans each entry and promotes clean or approved entries into policy. "
    "A remote MCP scan connects to the server and runs the MCP scanner, so it can take up to a minute."
)
# Sync all names every source and the per-entry cost (GAP-2542).
SYNC_ALL_CONSEQUENCE = (
    "Fetches every enabled source, scans each entry and promotes clean or approved entries into policy. "
    "A remote MCP scan connects to the server and runs the MCP scanner, so it can take up to a minute "
    "per remote MCP entry."
)


def _short_sync_time(value: str) -> str:
    """``2026-10-03T06:17:21Z`` as ``2026-10-03 06:17Z`` for the Sources table."""

    text = (value or "").strip()
    if len(text) >= 16 and text[10:11] == "T" and text.endswith("Z"):
        return f"{text[:10]} {text[11:16]}Z"
    return text


# Shortest ID the Sources table cuts to; the detail (Enter) has the full ID.
_MIN_ID_CELLS = 8


def _fit_source_rows(
    columns: tuple[str, ...], rows: tuple[tuple[str, ...], ...], width: int
) -> tuple[tuple[str, ...], ...]:
    """Sources rows that fit ``width`` cells: a longer ID cut Last Sync to
    "2026-10-03 07:" at 80 columns (GAP-2365). The time drops its year
    first ("10-03 07:45Z"), then the ID is cut ("rs3r8-lon…"). The detail
    view keeps both in full.
    """

    def need(table: tuple[tuple[str, ...], ...]) -> int:
        # DataTable pads every cell by one column on each side; the last
        # column's right pad may be cut.
        return sum(max(map(len, column)) + 2 for column in zip(columns, *table, strict=True)) - 1

    if width <= 0 or not rows or need(rows) <= width:
        return rows
    last = len(columns) - 1
    rows = tuple((*row[:last], row[last][5:] if row[last][4:5] == "-" else row[last]) for row in rows)
    over = need(rows) - width
    if over <= 0:
        return rows
    cells = max(_MIN_ID_CELLS, max(len(row[0]) for row in rows) - over)
    return tuple((row[0] if len(row[0]) <= cells else f"{row[0][: cells - 1]}…", *row[1:]) for row in rows)


def sync_source_intent(source_id: str) -> RegistryCommandIntent:
    return RegistryCommandIntent(
        label=f"registry sync {source_id}",
        args=("registry", "sync", source_id, "--json"),
        hint=f"Syncing {source_id} ...",
        consequence=SYNC_CONSEQUENCE,
    )


def sync_all_intent() -> RegistryCommandIntent:
    return RegistryCommandIntent(
        label="registry sync --all",
        args=("registry", "sync", "--all", "--json"),
        hint="Syncing all enabled sources ...",
        consequence=SYNC_ALL_CONSEQUENCE,
    )


def approve_entry_intent(row: RegistryEntryRow) -> RegistryCommandIntent:
    return RegistryCommandIntent(
        label=f"registry approve {row.source_id} {row.name}",
        args=("registry", "approve", row.source_id, row.name, "--type", row.type, "--json"),
        hint=f"Approving {row.name}",
        # The modal names the effect, as Sync and Require do (GAP-2051).
        consequence=(
            f"Approved entries are promoted even without a clean scan and stay approved across syncs; "
            f"{row.name} is promoted into policy now."
        ),
    )


def reject_entry_intent(row: RegistryEntryRow) -> RegistryCommandIntent:
    return RegistryCommandIntent(
        label=f"registry reject {row.source_id} {row.name}",
        args=("registry", "reject", row.source_id, row.name, "--type", row.type, "--json"),
        hint=f"Rejecting {row.name}",
        consequence=(
            f"Rejected entries are never promoted; any policy rule this source gave {row.name} is cleared now."
        ),
    )


def remove_source_intent(source_id: str) -> RegistryCommandIntent:
    return RegistryCommandIntent(
        label=f"registry remove {source_id}",
        args=("registry", "remove", source_id, "--non-interactive", "--json"),
        hint=f"Removing {source_id}",
        # Say what goes with the source, as Sync and Approve do (GAP-2229).
        consequence=(
            f"Removes source {source_id} from config, drops the policy rules it promoted "
            "and deletes its cached entries. Add and sync it again to bring them back."
        ),
    )


def require_entry_intent(row: RegistryEntryRow, *, currently_required: bool) -> RegistryCommandIntent:
    return require_type_intent(row.type, currently_required=currently_required)


def require_type_intent(
    asset_type: str,
    *,
    currently_required: bool,
    policy_enabled: bool = True,
    policy_mode: str = "action",
    connector_count: int = 0,
) -> RegistryCommandIntent:
    """Toggle ``asset_policy.<type>.registry_required`` for the row's asset type (E4h).

    Parity with the ``registry require`` CLI (``cmd_registry.py``): the TUI
    already exposes approve (``a``) / reject (``x``) but had no way to arm or
    relax the registry-required default-deny — a security-relevant lever. The
    flag mirrors the row's current state so the key acts as a toggle:
    ``--disabled`` when the requirement is already armed, ``--enabled``
    otherwise. ``registry require`` only supports skill/mcp (the sync/promote
    pipeline never populates the plugin registry), so the caller gates on the
    asset type before building this intent.

    ``policy_enabled``/``policy_mode`` are the live asset policy: the
    requirement only refuses anything while the policy is on in action mode,
    so the confirm says so as the CLI does (GAP-2119, GAP-2512).
    """
    flag = "--disabled" if currently_required else "--enabled"
    enforcing = policy_enabled and policy_mode.strip().lower() == "action"
    scope = (
        f" Applies to every active connector ({connector_count})." if connector_count > 1 else ""
    )
    if currently_required:
        hint = f"Making registry approval optional for {asset_type} assets"
        consequence = f"{hint}.{scope}"
    elif enforcing:
        hint = f"Requiring registry approval: any {asset_type} not approved in a registry will be refused"
        consequence = f"{hint}.{scope}"
    else:
        hint = f"Requiring registry approval for {asset_type} assets"
        noun = "an MCP server" if asset_type == "mcp" else f"a {asset_type}"
        if not policy_enabled:
            state = "Asset policy is off: nothing is blocked yet, and"
        else:
            state = f"Asset policy mode is {policy_mode or 'observe'}: nothing is blocked yet, and"
        consequence = (
            f"{hint}.{scope} {state} {noun} not in a registry is still added. "
            f"Turn enforcement on with: defenseclaw registry require --type {asset_type} --enabled --enforce"
        )
    return RegistryCommandIntent(
        label=f"registry require --type {asset_type} {flag}",
        args=("registry", "require", "--type", asset_type, flag, "--json"),
        hint=hint,
        # The status bar is hidden behind the modal, so the modal itself
        # names the consequence (GAP-1281).
        consequence=consequence,
    )


def registry_badge(source_id: str, *, max_id_chars: int = 18) -> str:
    source = source_id.strip()
    if not source:
        return ""
    if len(source) > max_id_chars:
        source = source[: max(0, max_id_chars - 3)] + "..."
    return f"registry:{source}"


def source_detail_info(source: RegistrySourceRow, data_dir: str | Path | None = None) -> RegistryDetailInfo:
    # The title already names the source (GAP-2402).
    fields: list[tuple[str, str]] = [
        ("Kind", source.kind),
        ("Content", source.content),
        ("Enabled", source.enabled_label),
    ]
    if source.url:
        fields.append(("URL", source.url))
    fields.extend(
        (
            ("Last Sync", source.last_sync or "(never)"),
            ("Status", source.status_label),
            ("Fetched At", source.fetched_at or "-"),
            ("Publisher", source.publisher or "-"),
            ("Entries", str(source.entry_count)),
            ("Clean", str(source.clean_count)),
            ("Warnings", str(source.warning_count)),
            ("Blocked", str(source.blocked_count)),
            ("Errors", str(source.error_count)),
            ("Rejected", str(source.rejected_count)),
        )
    )
    if source.index_error:
        fields.append(("Index Error", source.index_error))
    if data_dir:
        try:
            fields.append(("Cache Path", str(registry_index_path(data_dir, source.id))))
        except Exception as exc:  # noqa: BLE001 - detail view should surface unsafe configured IDs.
            fields.append(("Cache Safety", str(exc)))
    return RegistryDetailInfo(f"SOURCE: {source.id}", tuple(fields))


def entry_severity_label(entry: RegistryEntryRow) -> str:
    """The severity word ``mcp list`` uses: CLEAN, not INFO, with no findings (GAP-2402)."""

    severity = (entry.severity or "").strip()
    if entry.findings == 0 and severity.upper() in {"", "INFO", "NONE", "CLEAN"}:
        return "CLEAN" if entry.status == "clean" else "-"
    return severity or "-"


def entry_status_label(status: str) -> str:
    """Say what a ``pending`` entry waits on: a scan (GAP-1681)."""
    if status == "pending":
        return "pending (no scan verdict yet; sync the source to scan it)"
    return status or "-"


def registry_result_summary(output: str) -> str:
    """One readable line for a registry command's ``--json`` result.

    The TUI runs registry commands with ``--json``, so the last output line
    is a bare ``]`` or ``}`` (GAP-1681). Returns "" when ``output`` is not a
    registry result.

    The output also holds stderr, so a change to asset_policy adds the
    gateway restart line next to the JSON; the summary keeps the result and
    adds the restart outcome (GAP-2499).
    """
    found = _json_document(output)
    if found is None:
        return ""
    data, other = found
    text = _registry_data_summary(data)
    if not text:
        return ""
    if "gateway restart failed" in other:
        return f"{text} · gateway restart failed; run: defenseclaw-gateway restart"
    if "defenseclaw-gateway: restarting" in other:
        return f"{text} · gateway restarted"
    return text


def _json_document(output: str) -> tuple[Any, str] | None:
    """The first JSON document in ``output`` and the text around it."""
    decoder = json.JSONDecoder()
    offset = 0
    for line in output.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped[:1] in ("{", "["):
            start = offset + len(line) - len(stripped)
            try:
                data, end = decoder.raw_decode(output, start)
            except ValueError:
                pass
            else:
                return data, output[:start] + output[end:]
        offset += len(line)
    return None


def _registry_data_summary(data: Any) -> str:
    if isinstance(data, list):
        if not data:
            return "nothing to sync"
        parts = [_sync_report_summary(r) for r in data if isinstance(r, dict) and "source_id" in r]
        return "; ".join(parts)
    if not isinstance(data, dict):
        return ""
    action = str(data.get("action") or "")
    verdict = data.get("verdict")
    if isinstance(verdict, dict):
        done = {"approve": "approved", "reject": "rejected"}.get(action, action)
        text = f"{verdict.get('type', '')}:{verdict.get('name', '')} {done}".strip()
        if "promoted_skills" in data or "promoted_mcps" in data:
            promoted = _promoted_words(data.get("promoted_skills"), data.get("promoted_mcps"))
            text += f" · policy now has {promoted} from this source"
        if data.get("warning"):
            text += f" · {data['warning']}"
        elif verdict.get("status") == "pending":
            text += " · status pending until the next sync scans it"
        return text
    if action == "remove" and data.get("source_id"):
        return f"removed source {data['source_id']}"
    if "registry_required" in data and data.get("asset_type"):
        state = "required" if data["registry_required"] else "optional"
        text = f"registry approval now {state} for {data['asset_type']} assets"
        if data["registry_required"] and data.get("enforcing") is False:
            # GAP-2512: nothing is refused while asset policy is off/observe.
            if data.get("asset_policy_enabled") is False:
                text += " · not enforced: asset policy is off"
            else:
                text += f" · not enforced: asset policy mode is {data.get('asset_policy_mode') or 'observe'}"
        return text
    return ""


def _sync_report_summary(report: dict[str, Any]) -> str:
    promoted = _promoted_words(report.get("promoted_skills"), report.get("promoted_mcps"))
    text = (
        f"{report.get('source_id')}: fetched {_int(report.get('fetched'))}, "
        f"scanned {_int(report.get('scanned'))}, promoted {promoted}, "
        f"blocked {_int(report.get('blocked'))}"
    )
    errors = [str(e) for e in report.get("errors") or ()]
    if errors:
        text += f" · {len(errors)} error{'' if len(errors) == 1 else 's'}: {errors[0]}"
    return text


def _promoted_words(skills: object, mcps: object) -> str:
    parts = []
    for count, noun in ((_int(skills), "skill"), (_int(mcps), "MCP")):
        if count:
            parts.append(f"{count} {noun}{'' if count == 1 else 's'}")
    return ", ".join(parts) or "0"


def _int(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def entry_detail_info(entry: RegistryEntryRow) -> RegistryDetailInfo:
    fields: list[tuple[str, str]] = [
        # The title already names the entry (GAP-2229).
        ("Source ID", entry.source_id),
        ("Type", entry.type),
        ("Status", entry_status_label(entry.status)),
        ("Severity", entry_severity_label(entry)),
        ("Findings", str(entry.findings)),
        ("Approved", "yes" if entry.approved else "no"),
        ("Rejected", "yes" if entry.rejected else "no"),
        ("Transport", entry.transport or "-"),
    ]
    if entry.command:
        fields.append(("Command", entry.command))
    if entry.args:
        fields.append(("Args", " ".join(entry.args)))
    if entry.url:
        fields.append(("URL", entry.url))
    if entry.source_url:
        fields.append(("Source URL", entry.source_url))
    if entry.location and entry.location != entry.url:
        fields.append(("Location", entry.location))
    raw_error = getattr(entry, "error", "") or ""
    collapsed_error = " ".join(str(raw_error).split())
    if collapsed_error:
        err_detail = "".join(
            f"\\x{ord(ch):02x}" if (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F) else ch
            for ch in collapsed_error
        )
        fields.append(("Error", err_detail))
    fields.append(("Keys", "a approve | x reject | e require approval | Esc close"))
    return RegistryDetailInfo(f"{entry.type.upper()}: {entry.name}", tuple(fields))


def _attach_index(row: RegistrySourceRow, index: SourceIndex | None, index_error: str) -> RegistrySourceRow:
    if index is None:
        return RegistrySourceRow(
            id=row.id,
            kind=row.kind,
            content=row.content,
            url=row.url,
            enabled=row.enabled,
            last_sync=row.last_sync,
            last_status=row.last_status,
            index_error=index_error,
        )
    return RegistrySourceRow(
        id=row.id,
        kind=row.kind,
        content=row.content,
        url=row.url,
        enabled=row.enabled,
        last_sync=row.last_sync,
        last_status=row.last_status,
        fetched_at=index.fetched_at,
        publisher=index.publisher,
        entry_count=index.entry_count,
        clean_count=index.clean_count,
        warning_count=index.warning_count,
        blocked_count=index.blocked_count,
        error_count=index.error_count,
        rejected_count=index.rejected_count,
        index_error=index_error,
    )


def _source_row(source: object) -> RegistrySourceRow:
    return RegistrySourceRow(
        id=str(_get_attr(source, "id", "ID")),
        kind=str(_get_attr(source, "kind", "Kind")),
        content=str(_get_attr(source, "content", "Content")),
        url=str(_get_attr(source, "url", "URL")),
        enabled=bool(_get_attr(source, "enabled", "Enabled", default=True)),
        last_sync=str(_get_attr(source, "last_sync", "LastSync")),
        last_status=str(_get_attr(source, "last_status", "LastStatus")),
    )


def _config_data_dir(config: object | None) -> str:
    return str(_get_attr(config, "data_dir", "DataDir"))


def _get_attr(obj: object | None, *names: str, default: Any = "") -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        for name in names:
            if name in obj:
                return obj[name]
        return default
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    return default
