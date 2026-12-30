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

"""Secret-safe bridge to the canonical Go configuration-v8 compiler.

The Python CLI owns command ergonomics and rendering only. Effective policy,
defaults, destination capabilities, profile expansion, and validation remain
owned by ``defenseclaw-gateway config-v8``. This module never places source or
secret values on argv and never falls back to an independent Python compiler.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from defenseclaw.file_permissions import UnsafePathError, unsafe_gateway_remedy
from defenseclaw.gateway import resolve_trusted_gateway_binary
from defenseclaw.pinned_exec import run_pinned_executable

CONFIG_V8_WIRE_VERSION: Final = 2
# A loaded Windows host took more than 15 s (GAP-1621).
CONFIG_V8_HELPER_TIMEOUT_SECONDS: Final = 60
_OPERATIONS: Final = frozenset({"validate", "effective"})
_REFERENCE_FORMATS: Final = frozenset({"yaml", "markdown"})
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DIAGNOSTIC_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXEC_CONTROL_ENVIRONMENT_NAMES = frozenset(
    {
        "PATH",
        "NODE_PATH",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
    }
)
_EXEC_CONTROL_ENVIRONMENT_PREFIXES = ("LD_", "DYLD_")


class ConfigInspectError(RuntimeError):
    """A bounded, display-safe helper invocation or protocol failure."""

    def __init__(
        self, message: str, *, field_path: str | None = None, reason: str | None = None, note: str = ""
    ) -> None:
        self.field_path = field_path
        self.reason = reason
        # Extra advice the plain-words rewrite of field_path/reason would drop.
        self.note = note
        super().__init__(message)


class ConfigInspectTimeoutError(ConfigInspectError):
    """The helper did not finish in time; the configuration was not judged."""


@dataclass(frozen=True)
class ConfigV8WireResult:
    wire_version: int
    kind: str
    config_version: int
    source: str
    data_dir: str
    plan_digest: str
    network_validation: str
    gateway_api_port: int = 18970
    valid: bool | None = None
    effective: dict[str, Any] | None = None
    warnings: tuple[str, ...] = ()


def inspect_v8_config(
    operation: str,
    *,
    config_path: str,
    data_dir: str | None = None,
    environment_overrides: Mapping[str, str] | None = None,
    gateway_binary: str | None = None,
) -> ConfigV8WireResult:
    """Run one versioned Go helper operation and validate its JSON wire."""

    if operation not in _OPERATIONS:
        raise ValueError(f"unsupported config-v8 operation {operation!r}")
    argv = _helper_argv(
        operation,
        config_path=config_path,
        data_dir=data_dir,
        gateway_binary=gateway_binary,
    )
    completed = _run(argv, environment_overrides=environment_overrides)
    if completed.returncode != 0:
        failure = _decode_validation_failure(completed.stdout, operation)
        if failure is not None:
            field_path, reason = failure
            note = _older_gateway_note(argv[0])
            raise ConfigInspectError(
                f"candidate field={field_path}; reason={reason}{note}",
                field_path=field_path,
                reason=reason,
                note=note,
            )
        note = _older_gateway_note(argv[0])
        raise ConfigInspectError(_helper_failure(completed.stderr, operation) + note, note=note)
    try:
        payload = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ConfigInspectError("configuration helper returned malformed JSON; run defenseclaw upgrade") from exc
    if not isinstance(payload, dict):
        raise ConfigInspectError("configuration helper returned an invalid response; run defenseclaw upgrade")
    return _decode_wire(payload, operation)


def migrate_config_v10(
    *,
    config_path: str,
    dry_run: bool = False,
    gateway_binary: str | None = None,
) -> dict[str, Any]:
    """Run the one migration to config_version 10 (``defenseclaw-gateway config
    migrate --to 10``): 9 -> 10 moves openshell to sandbox, and a config_version
    8 file gets 8 -> 9 first (its record is ``prior_record``). Returns the JSON
    result, as :func:`migrate_config_v9`.
    """
    return _gateway_config_migrate(10, config_path=config_path, dry_run=dry_run, gateway_binary=gateway_binary)


def migrate_config_v9(
    *,
    config_path: str,
    dry_run: bool = False,
    ack: bool = False,
    gateway_binary: str | None = None,
) -> dict[str, Any]:
    """Run the one v8 -> v9 migration (``defenseclaw-gateway config migrate``).

    Returns the JSON result (``migrated``, ``dry_run``, ``written`` and the
    migration-v9.json ``record``). ``ack`` marks the record as read and
    returns ``{"message": ...}``, the helper's own sentence (it also says
    when there is no record to acknowledge, GAP-1677).
    """
    return _gateway_config_migrate(9, config_path=config_path, dry_run=dry_run, ack=ack, gateway_binary=gateway_binary)


def _gateway_config_migrate(
    to: int,
    *,
    config_path: str,
    dry_run: bool = False,
    ack: bool = False,
    gateway_binary: str | None = None,
) -> dict[str, Any]:
    """``defenseclaw-gateway config migrate --to <to>`` and its JSON result."""
    try:
        binary = gateway_binary if gateway_binary is not None else resolve_trusted_gateway_binary()
    except UnsafePathError as exc:
        raise ConfigInspectError(unsafe_gateway_remedy(exc)) from exc
    if not binary:
        raise ConfigInspectError("defenseclaw-gateway is required to migrate config.yaml; run defenseclaw upgrade")
    argv = [binary, "config", "migrate", "--to", str(to), "--config", config_path]
    if ack:
        argv.append("--ack")
    else:
        argv.append("--json")
        if dry_run:
            argv.append("--dry-run")
    completed = _run(argv)
    if completed.returncode != 0:
        raise ConfigInspectError(_helper_failure(completed.stderr, "migrate"))
    if ack:
        return {"message": (completed.stdout or "").strip()}
    try:
        payload = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ConfigInspectError("the config migration returned malformed JSON; run defenseclaw upgrade") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("record"), dict):
        raise ConfigInspectError("the config migration returned an invalid response; run defenseclaw upgrade")
    return payload


HILT_PREVIEW_WIRE_VERSION: Final = 1
_HOOK_MODES: Final = frozenset({"action", "observe"})
_MAX_PREVIEW_PROFILES: Final = 100_000
_PREVIEW_TEXT = re.compile(r"^[^\x00-\x1f\x7f]{0,256}$")


@dataclass(frozen=True)
class HILTPreviewScope:
    """The hook mode and HILT block one set of accounts gets for a connector.

    *profile* is "" for the accounts no guardrail profile matches.
    *follows_connector_hilt* is False when the profile's own HILT block
    replaces the connector's.
    """

    profile: str
    mode: str
    enabled: bool
    min_severity: str
    follows_connector_hilt: bool


@dataclass(frozen=True)
class ConnectorHILTPreview:
    connector: str
    base: HILTPreviewScope
    profiles: tuple[HILTPreviewScope, ...]


def connector_hilt_preview(
    connector: str,
    *,
    enabled: bool,
    min_severity: str,
    config_path: str,
    gateway_binary: str | None = None,
) -> ConnectorHILTPreview:
    """What saving a connector HILT block does, as the gateway resolves it.

    Runs ``defenseclaw-gateway connector hilt-preview``: it loads config.yaml
    as the gateway does and resolves the hook mode and HILT of the accounts no
    guardrail profile matches, and of each profile, with the hook path's own
    resolvers (the legacy claude_code, codex and connector_hooks modes and the
    profile overrides included). There is no Python fallback: callers say the
    preview is unavailable instead.
    """

    try:
        binary = gateway_binary if gateway_binary is not None else resolve_trusted_gateway_binary()
    except UnsafePathError as exc:
        raise ConfigInspectError(unsafe_gateway_remedy(exc)) from exc
    if not binary:
        raise ConfigInspectError("defenseclaw-gateway is not installed; run defenseclaw upgrade")
    argv = [
        binary,
        "connector",
        "hilt-preview",
        "--connector",
        connector,
        "--enabled=" + ("true" if enabled else "false"),
        "--min-severity",
        min_severity,
        "--config",
        config_path,
    ]
    completed = _run(argv)
    if completed.returncode != 0:
        lines = _safe_detail(completed.stderr).splitlines()
        raise ConfigInspectError(
            (lines[0].removeprefix("Error: ").strip() if lines else "")
            or "defenseclaw-gateway could not resolve the preview; run defenseclaw upgrade"
        )
    try:
        payload = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        # An older gateway has no hilt-preview and prints its help instead.
        raise ConfigInspectError(
            "this defenseclaw-gateway cannot resolve the preview; run defenseclaw upgrade"
        ) from exc
    return _decode_hilt_preview(payload)


def _decode_hilt_preview(payload: Any) -> ConnectorHILTPreview:
    def incompatible() -> ConfigInspectError:
        return ConfigInspectError("defenseclaw-gateway returned an incompatible preview; run defenseclaw upgrade")

    def text(value: Any) -> str:
        if not isinstance(value, str) or _PREVIEW_TEXT.fullmatch(value) is None:
            raise incompatible()
        return value

    def scope(value: Any, *, profile: bool) -> HILTPreviewScope:
        if not isinstance(value, dict):
            raise incompatible()
        hilt = value.get("hilt")
        mode = value.get("mode")
        follows = value.get("follows_connector_hilt")
        if not isinstance(hilt, dict) or mode not in _HOOK_MODES or not isinstance(follows, bool):
            raise incompatible()
        enabled = hilt.get("enabled")
        if not isinstance(enabled, bool):
            raise incompatible()
        name = text(value.get("profile")) if profile else ""
        if profile and not name:
            raise incompatible()
        return HILTPreviewScope(
            profile=name,
            mode=mode,
            enabled=enabled,
            min_severity=text(hilt.get("min_severity")).strip().upper(),
            follows_connector_hilt=follows,
        )

    if not isinstance(payload, dict) or payload.get("wire_version") != HILT_PREVIEW_WIRE_VERSION:
        raise ConfigInspectError("defenseclaw-gateway preview protocol is incompatible; run defenseclaw upgrade")
    profiles = payload.get("profiles")
    if not isinstance(profiles, list) or len(profiles) > _MAX_PREVIEW_PROFILES:
        raise incompatible()
    return ConnectorHILTPreview(
        connector=text(payload.get("connector")),
        base=scope(payload.get("base"), profile=False),
        profiles=tuple(scope(item, profile=True) for item in profiles),
    )


STEERING_WIRE_VERSION: Final = 1


@dataclass(frozen=True)
class SteeringScope:
    """What one scope gets: steering itself, or one entry of it.

    *set* is the scope's own switch (None inherits), and *follows* is whether
    a change of the report's scope reaches this one.
    """

    connector: str
    profile: str
    on: bool
    follows: bool
    set: bool | None = None


@dataclass(frozen=True)
class SteeringEntryView:
    """One composed steering entry.

    *block_text* is what a block that carries it says, *note_text* its line in
    the session note. *apart* are the narrower scopes that differ, or that a
    change of the report's scope doesn't reach.
    """

    id: str
    on: bool
    source: str
    finding_pattern: str
    preventive: bool
    why: str
    instead: str
    block_text: str
    note_text: str
    apart: tuple[SteeringScope, ...]


@dataclass(frozen=True)
class SteeringNotice:
    """Why the gateway leaves an entry out, or a soft warning about it."""

    id: str
    reason: str
    note_only: bool = False


def steering_change(rows: Iterable[SteeringScope], on: bool) -> tuple[list[SteeringScope], list[SteeringScope]]:
    """The scopes of *rows* that turning the report's scope *on*, or off, changes, and those it leaves the other way."""
    other = [row for row in rows if row.on is not on]
    return [row for row in other if row.follows], [row for row in other if not row.follows]


# The connectors the gateway steers (steeredHookBlocks) and those whose sessions start with the
# session note (sessionNoteConnectors), both in internal/gateway, for an answer it isn't asked for.
STEERED_CONNECTORS = frozenset(
    {
        "amp", "antigravity", "claudecode", "codex", "copilot", "cursor", "devin", "hermes", "kiro", "openclaw",
        "opencode",
    }
)
SESSION_NOTE_CONNECTORS = frozenset({"claudecode", "codex"})


@dataclass(frozen=True)
class SteeringReport:
    steered_connectors: tuple[str, ...]
    connector: str
    profile: str
    scopes: tuple[SteeringScope, ...]
    entries: tuple[SteeringEntryView, ...]
    session_note: str
    invalid: tuple[SteeringNotice, ...]
    warnings: tuple[SteeringNotice, ...]
    payload: dict[str, Any]

    @property
    def unsteered_device(self) -> bool:
        """The gateway names no connector it steers: a managed device, which is never steered."""
        return not self.steered_connectors

    @property
    def new_session(self) -> str:
        """The sessions of the scope that start with the session note."""
        return "session" if self.connector else "Codex or Claude Code session"

    @property
    def inside(self) -> tuple[SteeringScope, ...]:
        """The rows of the scope, first, and of the narrower ones in it."""
        return tuple(
            row
            for row in self.scopes
            if self.connector in ("", row.connector) and self.profile in ("", row.profile)
        )

    def names(self, rows: Iterable[SteeringScope], words: Callable[[str, str], str]) -> list[str]:
        """Exactly the agents of *rows*, scopes in this one, in few names; ``words(connector, profile)`` is one name."""
        steered = [(row.connector, row.profile) for row in self.inside if row.connector in self.steered_connectors]
        picked = {(row.connector, row.profile) for row in rows}
        named = []
        for connector, profile in [(row.connector, row.profile) for row in self.inside]:
            if (connector, profile) not in picked or connector and (connector, profile) not in steered:
                continue
            if connector and profile:
                if not {(connector, ""), ("", profile)} & picked:
                    named.append(words(connector, profile))
                continue
            # One agent, or one profile: whole, but for the scopes in it that *rows* leaves out.
            whole = [(c, p) for c, p in steered if (c == connector if connector else p == profile)]
            but = [words("", p) if connector else words(c, "") for c, p in whole if (c, p) not in picked]
            if len(but) < len(whole):
                left_out = f" (not {'in ' if connector else ''}{', '.join(but)})" if but else ""
                named.append(words(connector, profile) + left_out)
        return named

    def told(self, entry: SteeringEntryView, *, note_label: str | None = None) -> list[str]:
        """Who is told what by an entry that is on."""
        said = []
        if entry.block_text:
            # One with a warning is in no block the gateway knows of.
            warned = any(notice.id == entry.id for notice in self.warnings)
            said.append(f"{'Its text' if warned else 'A blocked agent is told'}: {entry.block_text}")
        if entry.note_text:
            label = note_label or f"A new {self.new_session} is told"
            said.append(f"{label}: {entry.note_text}")
        if not said and not self.session_note:
            said.append("This agent's sessions get no note, so this entry does nothing.")
        return said


def steering_report(
    *,
    config_path: str,
    connector: str = "",
    profile: str = "",
    proposed: Mapping[str, Any] | None = None,
    gateway_binary: str | None = None,
) -> SteeringReport:
    """The steering of one scope, as the gateway composes and words it.

    Runs ``defenseclaw-gateway rulepack steering``, which reads config.yaml and
    the rule packs and writes nothing; the gateway need not be running. With
    *proposed*, the answer is the scope with that one entry added to it.
    """

    try:
        binary = gateway_binary if gateway_binary is not None else resolve_trusted_gateway_binary()
    except UnsafePathError as exc:
        raise ConfigInspectError(unsafe_gateway_remedy(exc)) from exc
    if not binary:
        raise ConfigInspectError("defenseclaw-gateway is not installed; run defenseclaw upgrade")
    argv = [binary, "rulepack", "steering", "--json", "--config", config_path]
    if connector:
        argv += ["--connector", connector]
    if profile:
        argv += ["--profile", profile]
    if proposed is not None:
        argv += ["--proposed", json.dumps(dict(proposed), separators=(",", ":"))]
    completed = _run(argv)
    older = "this defenseclaw-gateway is older than this defenseclaw and cannot show steering; run defenseclaw upgrade"
    if completed.returncode != 0:
        # The gateway can log lines before its error.
        stderr = completed.stderr or ""
        error = next((line for line in stderr.splitlines() if line.startswith("Error: ")), stderr)
        lines = _safe_detail(error).splitlines()
        reason = lines[0].removeprefix("Error: ").removeprefix("rulepack steering: ").strip() if lines else ""
        # A gateway without the command stops at its first flag.
        if reason.startswith(("unknown flag", "unknown command")):
            raise ConfigInspectError(older)
        raise ConfigInspectError(reason or "defenseclaw-gateway could not read the steering; run defenseclaw doctor")
    try:
        payload = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ConfigInspectError(older) from exc
    return decode_steering(payload)


def decode_steering(payload: Any) -> SteeringReport:
    """The parsed answer of ``rulepack steering --json``, which ``guardrail steer list --json`` prints on."""
    if not isinstance(payload, dict) or payload.get("wire_version") != STEERING_WIRE_VERSION:
        raise ConfigInspectError("defenseclaw-gateway steering protocol is incompatible; run defenseclaw upgrade")

    def field(value: Any, name: str, *kinds: type) -> Any:
        found = value.get(name) if isinstance(value, dict) else None
        if type(found) not in kinds:
            raise ConfigInspectError("defenseclaw-gateway returned incompatible steering; run defenseclaw upgrade")
        return _CONTROL_CHARACTERS.sub("", found) if isinstance(found, str) else found

    def scope(row: Any, own: bool | None = None) -> SteeringScope:
        return SteeringScope(
            connector=field(row, "connector", str),
            profile=field(row, "profile", str),
            on=field(row, "on", bool),
            follows=field(row, "follows", bool),
            set=own,
        )

    return SteeringReport(
        steered_connectors=tuple(str(name) for name in field(payload, "steered_connectors", list)),
        connector=field(field(payload, "scope", dict), "connector", str),
        profile=field(field(payload, "scope", dict), "profile", str),
        scopes=tuple(scope(row, field(row, "set", bool, type(None))) for row in field(payload, "scopes", list)),
        entries=tuple(
            SteeringEntryView(
                id=field(row, "id", str),
                on=field(row, "on", bool),
                source=field(row, "from", str),
                finding_pattern=field(row, "finding_pattern", str),
                preventive=field(row, "preventive", bool),
                why=field(row, "why", str),
                instead=field(row, "instead", str),
                block_text=field(row, "block_text", str),
                note_text=field(row, "note_text", str),
                apart=tuple(scope(inner) for inner in field(row, "apart", list)),
            )
            for row in field(payload, "entries", list)
        ),
        session_note=field(payload, "session_note", str),
        invalid=tuple(
            SteeringNotice(field(row, "id", str), field(row, "reason", str), field(row, "note_only", bool))
            for row in field(payload, "invalid", list)
        ),
        warnings=tuple(
            SteeringNotice(field(row, "id", str), field(row, "reason", str))
            for row in field(payload, "warnings", list)
        ),
        payload=payload,
    )


def config_v8_schema() -> str:
    """Return the exact embedded canonical JSON Schema from the Go binary."""

    completed = _run(_helper_argv("schema"))
    if completed.returncode != 0:
        raise ConfigInspectError(_helper_failure(completed.stderr, "schema"))
    try:
        schema = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ConfigInspectError(
            "configuration helper returned malformed JSON Schema; run defenseclaw upgrade"
        ) from exc
    if not isinstance(schema, dict) or schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ConfigInspectError("configuration helper returned an incompatible JSON Schema; run defenseclaw upgrade")
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def config_v8_reference(fmt: str, *, section: str = "observability") -> str:
    """Return a generated reference artifact embedded in the Go binary."""

    normalized = fmt.strip().lower()
    if normalized not in _REFERENCE_FORMATS:
        raise ValueError(f"unsupported reference format {fmt!r}")
    argv = _helper_argv("reference", extra=("--section", section, "--format", normalized))
    completed = _run(argv)
    if completed.returncode != 0:
        raise ConfigInspectError(_helper_failure(completed.stderr, "reference"))
    if not (completed.stdout or "").strip():
        raise ConfigInspectError("configuration helper returned an empty reference; run defenseclaw upgrade")
    return completed.stdout


def _helper_argv(
    operation: str,
    *,
    config_path: str | None = None,
    data_dir: str | None = None,
    gateway_binary: str | None = None,
    extra: tuple[str, ...] = (),
) -> list[str]:
    try:
        binary = gateway_binary if gateway_binary is not None else resolve_trusted_gateway_binary()
    except UnsafePathError as exc:
        raise ConfigInspectError(unsafe_gateway_remedy(exc)) from exc
    if not binary:
        raise ConfigInspectError(
            "defenseclaw-gateway is required for configuration inspection; run defenseclaw upgrade"
        )
    argv = [binary, "config-v8", operation]
    if config_path:
        argv.extend(("--config", config_path))
    if data_dir:
        argv.extend(("--data-dir", data_dir))
    argv.extend(extra)
    return argv


def _run(
    argv: list[str],
    *,
    environment_overrides: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    environment = None
    if environment_overrides is not None:
        environment = _validation_environment(environment_overrides)
    # Run the checked gateway file itself, as the lifecycle does: running it
    # by path let a swap after the custody check run another file. The helper
    # always writes UTF-8 (the YAML reference has box-drawing characters); the
    # locale code page on Windows can't decode them and left stdout as None
    # (GAP-1414).
    try:
        if environment is None:
            return run_pinned_executable(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=CONFIG_V8_HELPER_TIMEOUT_SECONDS,
                check=False,
            )
        return run_pinned_executable(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=CONFIG_V8_HELPER_TIMEOUT_SECONDS,
            check=False,
            env=environment,
        )
    except subprocess.TimeoutExpired as exc:
        raise ConfigInspectTimeoutError(
            f"the configuration check did not finish within {CONFIG_V8_HELPER_TIMEOUT_SECONDS} s "
            "(the host may be busy), so config.yaml was not judged valid or invalid"
        ) from exc
    except UnsafePathError as exc:
        raise ConfigInspectError(unsafe_gateway_remedy(exc)) from exc
    except OSError as exc:
        raise ConfigInspectError("configuration helper could not be started; run defenseclaw upgrade") from exc


def _validation_environment(overrides: Mapping[str, str]) -> dict[str, str]:
    """Merge protected validator values without placing them on argv.

    The observability-v8 activation transaction supplies only secret values
    promoted from legacy inline/header configuration. Names are validated and
    values containing NUL are rejected before ``subprocess`` sees them. Error
    text never contains a name or value.
    """

    if len(overrides) > 4_096:
        raise ConfigInspectError("configuration helper environment overrides are invalid")
    result = {
        name: value
        for name, value in os.environ.items()
        if not _is_exec_control_environment_name(name)
    }
    for name in overrides:
        value = overrides[name]
        if (
            not isinstance(name, str)
            or _ENVIRONMENT_NAME.fullmatch(name) is None
            or not isinstance(value, str)
            or "\x00" in value
        ):
            raise ConfigInspectError("configuration helper environment overrides are invalid")
        if _is_exec_control_environment_name(name):
            continue
        result[name] = value
    return result


def _is_exec_control_environment_name(name: str) -> bool:
    upper = name.upper()
    return upper in _EXEC_CONTROL_ENVIRONMENT_NAMES or upper.startswith(
        _EXEC_CONTROL_ENVIRONMENT_PREFIXES
    )


def _decode_wire(payload: dict[str, Any], operation: str) -> ConfigV8WireResult:
    expected_kind = "validation" if operation == "validate" else "effective"
    if payload.get("wire_version") != CONFIG_V8_WIRE_VERSION:
        raise ConfigInspectError("configuration helper protocol is incompatible; run defenseclaw upgrade")
    if payload.get("kind") != expected_kind or payload.get("config_version") not in (8, 9, 10):
        raise ConfigInspectError("configuration helper returned an incompatible response; run defenseclaw upgrade")
    effective = payload.get("effective")
    if operation == "effective" and not isinstance(effective, dict):
        raise ConfigInspectError("configuration helper omitted the effective plan; run defenseclaw upgrade")
    valid = payload.get("valid")
    if operation == "validate" and valid is not True:
        raise ConfigInspectError(
            "configuration helper returned an invalid validation response; run defenseclaw upgrade"
        )
    for field in ("source", "data_dir", "plan_digest", "network_validation"):
        if not isinstance(payload.get(field), str):
            raise ConfigInspectError("configuration helper returned an incomplete response; run defenseclaw upgrade")
    gateway_api_port = payload.get("gateway_api_port")
    if (
        isinstance(gateway_api_port, bool)
        or not isinstance(gateway_api_port, int)
        or not 1 <= gateway_api_port <= 65535
    ):
        raise ConfigInspectError("configuration helper returned an incomplete response; run defenseclaw upgrade")
    return ConfigV8WireResult(
        wire_version=CONFIG_V8_WIRE_VERSION,
        kind=expected_kind,
        config_version=payload["config_version"],
        source=payload["source"],
        data_dir=payload["data_dir"],
        plan_digest=payload["plan_digest"],
        network_validation=payload["network_validation"],
        gateway_api_port=gateway_api_port,
        valid=valid if isinstance(valid, bool) else None,
        effective=effective,
        warnings=tuple(
            item for item in payload.get("warnings", [])
            if isinstance(item, str) and len(item) <= 1024 and _DIAGNOSTIC_CONTROL_CHARACTERS.search(item) is None
        ) if isinstance(payload.get("warnings", []), list) else (),
    )


def _decode_validation_failure(value: str | None, operation: str) -> tuple[str, str] | None:
    """Decode the target compiler's value-free structured failure."""

    if operation != "validate" or not value:
        return None
    try:
        payload = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return None
    if (
        not isinstance(payload, dict)
        or payload.get("wire_version") != CONFIG_V8_WIRE_VERSION
        or payload.get("kind") != "validation_error"
        or payload.get("config_version") not in (8, 9, 10)
    ):
        return None
    field_path = payload.get("path")
    reason = payload.get("reason")
    if (
        not isinstance(field_path, str)
        or not field_path.startswith("$")
        or len(field_path) > 512
        or _DIAGNOSTIC_CONTROL_CHARACTERS.search(field_path) is not None
        or not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > 1_000
        or _DIAGNOSTIC_CONTROL_CHARACTERS.search(reason) is not None
    ):
        return None
    return field_path, reason.strip()


_GATEWAY_VERSION = re.compile(r"\bversion\s+(\d+)\.(\d+)\.(\d+)")


def _older_gateway_note(binary: str) -> str:
    """Name the gateway that judged the config when it is an older release than this CLI.

    A terminal opened before an install can list an older DefenseClaw (a
    0.8.x Setup install) first on PATH; its gateway then reports this release's
    config as newer than it supports (GAP-0099). Asked only after a failure.
    "" when the binary is this release or newer, or cannot be asked.
    """
    from defenseclaw import __version__

    # As the check itself ran: the pinned file, without the loader variables.
    environment = {k: v for k, v in os.environ.items() if not _is_exec_control_environment_name(k)}
    try:
        out = run_pinned_executable(
            [binary, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            env=environment,
        ).stdout
    except (OSError, subprocess.SubprocessError, UnsafePathError):
        return ""
    found = _GATEWAY_VERSION.search(out or "")
    mine = re.match(r"(\d+)\.(\d+)\.(\d+)", __version__)
    if not found or not mine:
        return ""
    theirs = tuple(int(part) for part in found.groups())
    if theirs >= tuple(int(part) for part in mine.groups()):
        return ""
    version = ".".join(found.groups())
    note = (
        f" [the gateway that ran this check is DefenseClaw {version}, at {binary}, an older release than this "
        f"defenseclaw ({__version__}); put the folder of this defenseclaw first on PATH or set "
        "DEFENSECLAW_GATEWAY_BIN to the gateway beside it"
    )
    if theirs[0] == 0:
        note += ", and run `defenseclaw uninstall` to remove the DefenseClaw Setup 0.8.x install"
    return note + "]"


def _helper_failure(stderr: str | None, operation: str) -> str:
    detail = _safe_detail(stderr)
    if detail:
        # The helper prints "Error: ..." and click adds its own prefix.
        return detail.removeprefix("Error: ")
    return f"canonical configuration {operation} failed; correct config.yaml and retry"


def _safe_detail(value: str | None) -> str:
    """Bound helper diagnostics and strip terminal-control payloads."""

    if not value:
        return ""
    cleaned = _CONTROL_CHARACTERS.sub("", value).strip()
    if len(cleaned) > 2_000:
        cleaned = cleaned[:2_000] + "…"
    return cleaned
